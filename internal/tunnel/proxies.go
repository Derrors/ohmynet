package tunnel

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// Proxy CRUD & 批量启停
// -----------------------------------------------------------------------------

// ListProxies 列出指定服务器下的全部代理。
func (s *Service) ListProxies(_ context.Context, serverID string) ([]ProxyDTO, error) {
	if _, err := s.findServerRecord(serverID); err != nil {
		return nil, err
	}
	recs, err := s.listProxyRecords(serverID)
	if err != nil {
		return nil, err
	}
	out := make([]ProxyDTO, 0, len(recs))
	for _, r := range recs {
		dto, dtoErr := s.recordToProxyDTO(r)
		if dtoErr != nil {
			return nil, dtoErr
		}
		out = append(out, dto)
	}
	return out, nil
}

// CreateProxy 在指定服务器下新建一条代理期望配置（不立即生效，需经预览与应用发布）。
func (s *Service) CreateProxy(ctx context.Context, actor, ip, serverID string, in ProxyInput) (*ProxyDTO, error) {
	cleanSrvID := strings.TrimSpace(serverID)
	unlock := s.lockServer(cleanSrvID)
	if err := s.ensureServerNotPublishing(cleanSrvID); err != nil {
		unlock()
		return nil, err
	}
	srv, err := s.findServerRecord(cleanSrvID)
	if err != nil {
		unlock()
		return nil, err
	}
	if srv.GetBool("pending_delete") {
		unlock()
		return nil, fmt.Errorf("%w: server %q is pending deletion", ErrConflict, srv.GetString("name"))
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	norm, err := s.validateProxyInput(ctx, in, enabled)
	if err != nil {
		unlock()
		return nil, err
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		unlock()
		return nil, err
	}
	rec := core.NewRecord(col)
	rec.Set("server", srv.Id)
	applyProxyFields(rec, norm, enabled)
	rec.Set("boot_status", "offline")
	rec.Set("last_error", "")
	rec.Set("owned_by", "")
	rec.Set("applied", "")
	rec.Set("pending_delete", false)

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := ensureUniqueProxyNameTx(txApp, srv.Id, norm.Name, ""); err != nil {
			return err
		}
		if err := checkProxyConflicts(txApp, rec); err != nil {
			return err
		}
		return txApp.Save(rec)
	}); err != nil {
		unlock()
		return nil, mapSaveError(err, "proxy name already exists on this server")
	}
	unlock()

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.proxy.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id":  srv.Id,
			"name":       norm.Name,
			"proxy_type": norm.ProxyType,
			"enabled":    enabled,
		},
		IP: ip,
	})
	dto, err := s.recordToProxyDTO(rec)
	if err != nil {
		return nil, err
	}
	return &dto, nil
}

// UpdateProxy 更新单条代理期望配置（不立即热加载；清理已不再被期望或 applied 引用的旧密钥）。
// 拒绝手动修改 owned_by 非空或待删除的代理。
func (s *Service) UpdateProxy(ctx context.Context, actor, ip, id string, in ProxyInput) (*ProxyDTO, error) {
	initialRec, err := s.findProxyRecord(id)
	if err != nil {
		return nil, err
	}
	serverID := initialRec.GetString("server")
	unlock := s.lockServer(serverID)
	if err := s.ensureServerNotPublishing(serverID); err != nil {
		unlock()
		return nil, err
	}

	rec, err := s.findProxyRecord(id)
	if err != nil {
		unlock()
		return nil, err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		unlock()
		return nil, fmt.Errorf("%w: proxy %q is owned by %q and cannot be modified manually", ErrOwnedByReadOnly, rec.GetString("name"), owner)
	}
	if rec.GetBool("pending_delete") {
		unlock()
		return nil, fmt.Errorf("%w: proxy %q is pending deletion", ErrConflict, rec.GetString("name"))
	}
	if srv, serr := s.findServerRecord(serverID); serr == nil && srv.GetBool("pending_delete") {
		unlock()
		return nil, fmt.Errorf("%w: server %q is pending deletion", ErrConflict, srv.GetString("name"))
	}

	enabled := rec.GetBool("enabled")
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	norm, err := s.validateProxyInput(ctx, in, enabled)
	if err != nil {
		unlock()
		return nil, err
	}

	oldSecrets := proxySecretIDs(rec)
	applyProxyFields(rec, norm, enabled)
	proxyCols := proxyConfigCols(norm, enabled)

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := ensureUniqueProxyNameTx(txApp, serverID, norm.Name, rec.Id); err != nil {
			return err
		}
		if err := checkProxyConflicts(txApp, rec); err != nil {
			return err
		}
		return updateProxyColsTx(txApp, rec.Id, proxyCols)
	}); err != nil {
		unlock()
		return nil, mapSaveError(err, "proxy name already exists on this server")
	}
	if reloaded, rerr := s.findProxyRecord(rec.Id); rerr == nil {
		rec = reloaded
	}
	unlock()

	// 若某些密钥引用从期望配置中解绑且未被 applied 引用，清理孤儿密钥。
	newSecretSet := toStringSet(proxySecretIDs(rec))
	detached := make([]string, 0)
	for _, oldID := range oldSecrets {
		if _, kept := newSecretSet[oldID]; !kept {
			detached = append(detached, oldID)
		}
	}
	if len(detached) > 0 {
		s.cleanupUnreferencedSecrets(ctx, actor, ip, detached)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.proxy.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id":  serverID,
			"name":       norm.Name,
			"proxy_type": norm.ProxyType,
			"enabled":    enabled,
		},
		IP: ip,
	})
	dto, err := s.recordToProxyDTO(rec)
	if err != nil {
		return nil, err
	}
	return &dto, nil
}

// DeleteProxy 删除单条手动代理：从未发布的行直接物理删除；已发布的行仅标记 pending_delete，发布后物理删除。
func (s *Service) DeleteProxy(ctx context.Context, actor, ip, id string) error {
	initialRec, err := s.findProxyRecord(id)
	if err != nil {
		return err
	}
	serverID := initialRec.GetString("server")
	unlock := s.lockServer(serverID)
	if err := s.ensureServerNotPublishing(serverID); err != nil {
		unlock()
		return err
	}

	rec, err := s.findProxyRecord(id)
	if err != nil {
		unlock()
		return err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		unlock()
		return fmt.Errorf("%w: owned by %q", ErrOwnedByReadOnly, owner)
	}
	name := rec.GetString("name")
	secretIDs := proxySecretIDs(rec)

	appliedProxy, decErr := decodeAppliedProxy(rec)
	if decErr != nil {
		unlock()
		return decErr
	}
	mode := "pending_delete"
	if appliedProxy == nil {
		mode = "immediate"
		if err := s.app.Delete(rec); err != nil {
			unlock()
			return fmt.Errorf("delete frp proxy: %w", err)
		}
		unlock()
		s.cleanupUnreferencedSecrets(ctx, actor, ip, secretIDs)
	} else {
		if err := updateProxyColsTx(s.app, rec.Id, map[string]any{"pending_delete": true}); err != nil {
			unlock()
			return fmt.Errorf("mark frp proxy pending_delete: %w", err)
		}
		unlock()
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.proxy.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id": serverID,
			"name":      name,
			"mode":      mode,
		},
		IP: ip,
	})
	return nil
}

// BatchSetProxiesEnabled 批量启用或禁用手动代理的期望状态（不立即热加载，全事务原子校验冲突）。
func (s *Service) BatchSetProxiesEnabled(ctx context.Context, actor, ip string, in BatchEnableInput) (*BatchEnableResult, error) {
	ids := dedupeNonEmpty(in.IDs)
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: ids is required", ErrInvalidInput)
	}

	// 按排序后的 serverID 顺序加锁，避免与预览/应用/Exposure 并发交错。
	serverSet := make(map[string]struct{})
	for _, id := range ids {
		rec, err := s.findProxyRecord(id)
		if err != nil {
			return nil, fmt.Errorf("%w: proxy %s", ErrNotFound, id)
		}
		serverSet[rec.GetString("server")] = struct{}{}
	}
	lockedServers := make([]string, 0, len(serverSet))
	for sid := range serverSet {
		lockedServers = append(lockedServers, sid)
	}
	// 保持升序加锁顺序，杜绝死锁。
	for i := 0; i < len(lockedServers); i++ {
		for j := i + 1; j < len(lockedServers); j++ {
			if lockedServers[j] < lockedServers[i] {
				lockedServers[i], lockedServers[j] = lockedServers[j], lockedServers[i]
			}
		}
	}
	unlocks := make([]func(), 0, len(lockedServers))
	for _, sid := range lockedServers {
		unlocks = append(unlocks, s.lockServer(sid))
	}
	defer func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}()
	for _, sid := range lockedServers {
		if err := s.ensureServerNotPublishing(sid); err != nil {
			return nil, err
		}
	}

	updated := 0
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		for _, id := range ids {
			rec, err := txApp.FindRecordById(collections.CollectionFRPProxies, id)
			if err != nil {
				return fmt.Errorf("%w: proxy %s", ErrNotFound, id)
			}
			if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
				return fmt.Errorf("%w: proxy %q is owned by %q and cannot be toggled manually", ErrOwnedByReadOnly, rec.GetString("name"), owner)
			}
			if rec.GetBool("pending_delete") {
				return fmt.Errorf("%w: proxy %q is pending deletion", ErrConflict, rec.GetString("name"))
			}
			if srv, serr := txApp.FindRecordById(collections.CollectionFRPServers, rec.GetString("server")); serr == nil && srv.GetBool("pending_delete") {
				return fmt.Errorf("%w: server %q is pending deletion", ErrConflict, srv.GetString("name"))
			}
			if in.Enabled {
				if reason := proxyUnsupportedReason(rec.GetString("proxy_type"), rec.GetString("local_ip"), decodeJSONMap(rec, "plugin")); reason != "" {
					return fmt.Errorf("%w: proxy %q: %s", ErrUnsupportedAtRuntime, rec.GetString("name"), reason)
				}
			}
			if rec.GetBool("enabled") == in.Enabled {
				continue
			}
			rec.Set("enabled", in.Enabled)
			if err := checkProxyConflicts(txApp, rec); err != nil {
				return err
			}
			if err := updateProxyColsTx(txApp, rec.Id, map[string]any{"enabled": in.Enabled}); err != nil {
				return err
			}
			updated++
		}
		return nil
	}); err != nil {
		return nil, err
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.proxy.batch_enable",
		Target: fmt.Sprintf("count:%d", updated),
		Result: audit.ResultOK,
		Detail: map[string]any{
			"enabled": in.Enabled,
			"ids":     ids,
			"updated": updated,
		},
		IP: ip,
	})
	return &BatchEnableResult{Updated: updated}, nil
}

func (s *Service) validateProxyInput(ctx context.Context, in ProxyInput, enabled bool) (ProxyInput, error) {
	return s.validateProxyInputCore(ctx, in, enabled, false)
}

func (s *Service) validateProxyInputCore(ctx context.Context, in ProxyInput, enabled, fromImport bool) (ProxyInput, error) {
	out := in
	out.Name = strings.TrimSpace(in.Name)
	out.ProxyType = strings.ToLower(strings.TrimSpace(in.ProxyType))
	if out.ProxyType == "" {
		out.ProxyType = "tcp"
	}
	out.LocalIP = strings.TrimSpace(in.LocalIP)
	out.Subdomain = strings.TrimSpace(in.Subdomain)
	out.Description = strings.TrimSpace(in.Description)

	if out.Name == "" || len(out.Name) > 128 {
		return out, fmt.Errorf("%w: proxy name is required (max 128 chars)", ErrInvalidInput)
	}
	if !frpengine.AllStoredProxyTypes[out.ProxyType] {
		return out, fmt.Errorf("%w: unsupported proxy_type %q", ErrInvalidInput, out.ProxyType)
	}
	if out.LocalPort < 0 || out.LocalPort > 65535 {
		return out, fmt.Errorf("%w: local_port must be 0-65535", ErrInvalidInput)
	}
	if out.RemotePort < 0 || out.RemotePort > 65535 {
		return out, fmt.Errorf("%w: remote_port must be 0-65535", ErrInvalidInput)
	}

	// API 校验时始终拒绝域名 local_ip；导入遇域名时已设为 enabled=false（由导入层标记禁用并提示）
	if out.LocalIP != "" && (!fromImport || enabled) {
		if err := frpengine.ValidateLocalTargetHost(out.LocalIP); err != nil {
			return out, fmt.Errorf("%w: local_ip: %v", ErrInvalidInput, err)
		}
	}

	if err := canonicalizeAndCheckProxyMaps(&out); err != nil {
		return out, err
	}
	if err := validateProxyPluginMap(out.Plugin, enabled, fromImport); err != nil {
		return out, err
	}
	if enabled {
		if reason := proxyUnsupportedReason(out.ProxyType, out.LocalIP, out.Plugin); reason != "" {
			return out, fmt.Errorf("%w: %s", ErrUnsupportedAtRuntime, reason)
		}
	}

	var err error
	// 校验全部 4 个代理凭据引用
	if out.SecretKey, err = s.validateFRPSecretRef(ctx, "secret_key", out.SecretKey); err != nil {
		return out, err
	}
	if out.HTTPPassword, err = s.validateFRPSecretRef(ctx, "http_password", out.HTTPPassword); err != nil {
		return out, err
	}
	if out.PluginPassword, err = s.validateFRPSecretRef(ctx, "plugin_password", out.PluginPassword); err != nil {
		return out, err
	}
	if out.PluginTLSKey, err = s.validateFRPSecretRef(ctx, "plugin_tls_key", out.PluginTLSKey); err != nil {
		return out, err
	}

	// 若未启用（或属于运行期禁用但保留模型的类型），跳过运行期 frp 校验；否则用 BuildProxyConfig 做完整结构校验
	if enabled {
		if err := validateEnabledProxyBuild(out); err != nil {
			return out, err
		}
	}

	initEmptyProxyInputCollections(&out)
	return out, nil
}

// canonicalizeAndCheckProxyMaps 在凭据/字段校验前统一按去下划线/连字符并转小写规整键名，
// 防止大小写变体绕过 localAddr/crtPath 等校验，并严禁 JSON 字段携带明文凭据。
func canonicalizeAndCheckProxyMaps(out *ProxyInput) error {
	var err error
	if len(out.Transport) > 0 {
		out.Transport, err = frpengine.CanonicalizeTransportMap(out.Transport)
		if err != nil {
			return fmt.Errorf("%w: transport: %v", ErrInvalidInput, err)
		}
	}
	if len(out.Plugin) > 0 {
		out.Plugin, err = frpengine.CanonicalizePluginMap(out.Plugin)
		if err != nil {
			return fmt.Errorf("%w: plugin: %v", ErrInvalidInput, err)
		}
	}
	if len(out.HealthCheck) > 0 {
		out.HealthCheck, err = frpengine.CanonicalizeHealthCheckMap(out.HealthCheck)
		if err != nil {
			return fmt.Errorf("%w: health_check: %v", ErrInvalidInput, err)
		}
	}
	if len(out.Options) > 0 {
		out.Options, err = frpengine.CanonicalizeOptionsMap(out.Options)
		if err != nil {
			return fmt.Errorf("%w: options: %v", ErrInvalidInput, err)
		}
	}
	if err := checkNoPlaintextSecretsInJSON("transport", out.Transport); err != nil {
		return err
	}
	if err := checkNoPlaintextSecretsInJSON("plugin", out.Plugin); err != nil {
		return err
	}
	if err := checkNoPlaintextSecretsInJSON("health_check", out.HealthCheck); err != nil {
		return err
	}
	return checkNoPlaintextSecretsInJSON("options", out.Options)
}

// validateProxyPluginMap 校验插件字段：localAddr 仅接受 IP/localhost；static_file localPath 必须绝对路径；crtPath 只接受 CERTIFICATE PEM。
func validateProxyPluginMap(plugin map[string]any, enabled, fromImport bool) error {
	if len(plugin) == 0 {
		return nil
	}
	if rawType, ok := plugin["type"].(string); ok && strings.TrimSpace(rawType) != "" {
		pt := strings.ToLower(strings.TrimSpace(rawType))
		plugin["type"] = pt
		if !frpengine.AllStoredPlugins[pt] {
			return fmt.Errorf("%w: unsupported plugin type %q", ErrInvalidInput, pt)
		}
		if pt == "static_file" && (!fromImport || enabled) {
			lp, _ := plugin["localPath"].(string)
			lp = strings.TrimSpace(lp)
			if lp == "" || !filepath.IsAbs(lp) {
				return fmt.Errorf("%w: static_file plugin requires an absolute localPath", ErrInvalidInput)
			}
		}
	}
	if rawAddr, ok := plugin["localAddr"].(string); ok && strings.TrimSpace(rawAddr) != "" && (!fromImport || enabled) {
		if err := frpengine.ValidateLocalAddr(rawAddr); err != nil {
			return fmt.Errorf("%w: plugin.localAddr: %v", ErrInvalidInput, err)
		}
	}
	if rawCrt, ok := plugin["crtPath"].(string); ok && strings.Contains(strings.ToUpper(rawCrt), "-----BEGIN") {
		if err := checkNoPrivateKeyInPublicPEM("plugin.crtPath", rawCrt); err != nil {
			return err
		}
	}
	return nil
}

func validateEnabledProxyBuild(out ProxyInput) error {
	spec := frpengine.ProxySpec{
		ID:             "validate",
		Name:           out.Name,
		ProxyType:      out.ProxyType,
		LocalIP:        out.LocalIP,
		LocalPort:      out.LocalPort,
		RemotePort:     out.RemotePort,
		Subdomain:      out.Subdomain,
		CustomDomains:  out.CustomDomains,
		Transport:      out.Transport,
		Plugin:         out.Plugin,
		AllowUsers:     out.AllowUsers,
		HealthCheck:    out.HealthCheck,
		Options:        out.Options,
		SecretKey:      placeholderIfSet(out.SecretKey),
		HTTPPassword:   placeholderIfSet(out.HTTPPassword),
		PluginPassword: placeholderIfSet(out.PluginPassword),
		PluginTLSKey:   placeholderIfSet(out.PluginTLSKey),
	}
	if _, err := frpengine.BuildProxyConfig(spec); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return nil
}

func initEmptyProxyInputCollections(out *ProxyInput) {
	if out.CustomDomains == nil {
		out.CustomDomains = []string{}
	}
	if out.AllowUsers == nil {
		out.AllowUsers = []string{}
	}
	if out.Transport == nil {
		out.Transport = map[string]any{}
	}
	if out.Plugin == nil {
		out.Plugin = map[string]any{}
	}
	if out.HealthCheck == nil {
		out.HealthCheck = map[string]any{}
	}
	if out.Options == nil {
		out.Options = map[string]any{}
	}
}

func (s *Service) findProxyRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionFRPProxies, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) listProxyRecords(serverID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"server": serverID}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	return recs, nil
}

func ensureUniqueProxyNameTx(txApp core.App, serverID, name, excludeID string) error {
	exprs := []dbx.Expression{dbx.HashExp{"server": serverID, "name": name}}
	if excludeID != "" {
		exprs = append(exprs, dbx.Not(dbx.HashExp{"id": excludeID}))
	}
	recs, err := txApp.FindAllRecords(collections.CollectionFRPProxies, exprs...)
	if err != nil {
		return err
	}
	if len(recs) > 0 {
		return fmt.Errorf("%w: proxy name %q already exists on this server", ErrConflict, name)
	}
	return nil
}

func applyProxyFields(rec *core.Record, in ProxyInput, enabled bool) {
	rec.Set("name", in.Name)
	rec.Set("proxy_type", in.ProxyType)
	rec.Set("local_ip", in.LocalIP)
	rec.Set("local_port", in.LocalPort)
	rec.Set("remote_port", in.RemotePort)
	rec.Set("subdomain", in.Subdomain)
	rec.Set("custom_domains", mustJSON(in.CustomDomains))
	rec.Set("transport", mustJSON(in.Transport))
	rec.Set("plugin", mustJSON(in.Plugin))
	rec.Set("secret_key", in.SecretKey)
	rec.Set("http_password", in.HTTPPassword)
	rec.Set("plugin_password", in.PluginPassword)
	rec.Set("plugin_tls_key", in.PluginTLSKey)
	rec.Set("allow_users", mustJSON(in.AllowUsers))
	rec.Set("health_check", mustJSON(in.HealthCheck))
	rec.Set("options", mustJSON(in.Options))
	rec.Set("description", in.Description)
	rec.Set("enabled", enabled)
}

// proxyConfigCols 构造仅含配置列的 SQL 更新集（绝不覆盖运行态 boot_status / last_error）。
func proxyConfigCols(in ProxyInput, enabled bool) map[string]any {
	return map[string]any{
		"name":            in.Name,
		"proxy_type":      in.ProxyType,
		"local_ip":        in.LocalIP,
		"local_port":      in.LocalPort,
		"remote_port":     in.RemotePort,
		"subdomain":       in.Subdomain,
		"custom_domains":  mustJSON(in.CustomDomains),
		"transport":       mustJSON(in.Transport),
		"plugin":          mustJSON(in.Plugin),
		"secret_key":      in.SecretKey,
		"http_password":   in.HTTPPassword,
		"plugin_password": in.PluginPassword,
		"plugin_tls_key":  in.PluginTLSKey,
		"allow_users":     mustJSON(in.AllowUsers),
		"health_check":    mustJSON(in.HealthCheck),
		"options":         mustJSON(in.Options),
		"description":     in.Description,
		"enabled":         enabled,
	}
}

func (s *Service) recordToProxyDTO(r *core.Record) (ProxyDTO, error) {
	plug := frpengine.RedactPrivateKeyPEMInMap(decodeJSONMap(r, "plugin"))
	boot := r.GetString("boot_status")
	if boot == "" {
		boot = "offline"
	}
	ap, err := decodeAppliedProxy(r)
	if err != nil {
		return ProxyDTO{}, err
	}
	pendingAction, err := proxyPendingAction(r)
	if err != nil {
		return ProxyDTO{}, err
	}
	return ProxyDTO{
		ID:                r.Id,
		ServerID:          r.GetString("server"),
		Name:              r.GetString("name"),
		ProxyType:         r.GetString("proxy_type"),
		LocalIP:           r.GetString("local_ip"),
		LocalPort:         r.GetInt("local_port"),
		RemotePort:        r.GetInt("remote_port"),
		Subdomain:         r.GetString("subdomain"),
		CustomDomains:     decodeStringSlice(r, "custom_domains"),
		Transport:         decodeJSONMap(r, "transport"),
		Plugin:            plug,
		SecretKey:         r.GetString("secret_key"),
		HTTPPassword:      r.GetString("http_password"),
		PluginPassword:    r.GetString("plugin_password"),
		PluginTLSKey:      r.GetString("plugin_tls_key"),
		AllowUsers:        decodeStringSlice(r, "allow_users"),
		HealthCheck:       decodeJSONMap(r, "health_check"),
		Options:           decodeJSONMap(r, "options"),
		Description:       r.GetString("description"),
		Enabled:           r.GetBool("enabled"),
		BootStatus:        boot,
		LastError:         r.GetString("last_error"),
		OwnedBy:           r.GetString("owned_by"),
		Published:         ap != nil,
		PendingAction:     pendingAction,
		UnsupportedReason: proxyUnsupportedReason(r.GetString("proxy_type"), r.GetString("local_ip"), plug),
		Created:           r.GetString("created"),
		Updated:           r.GetString("updated"),
	}, nil
}
