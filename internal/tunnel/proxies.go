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
		out = append(out, s.recordToProxyDTO(r))
	}
	return out, nil
}

// CreateProxy 在指定服务器下新建一条代理，并在服务器运行时触发 300ms 合并热加载。
func (s *Service) CreateProxy(ctx context.Context, actor, ip, serverID string, in ProxyInput) (*ProxyDTO, error) {
	srv, err := s.findServerRecord(serverID)
	if err != nil {
		return nil, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	norm, err := s.validateProxyInput(ctx, in, enabled)
	if err != nil {
		return nil, err
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		return nil, err
	}
	rec := core.NewRecord(col)
	rec.Set("server", srv.Id)
	applyProxyFields(rec, norm, enabled)
	rec.Set("boot_status", "offline")
	rec.Set("last_error", "")
	rec.Set("owned_by", "")

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := ensureUniqueProxyNameTx(txApp, srv.Id, norm.Name, ""); err != nil {
			return err
		}
		if err := checkProxyConflicts(txApp, rec); err != nil {
			return err
		}
		return txApp.Save(rec)
	}); err != nil {
		return nil, mapSaveError(err, "proxy name already exists on this server")
	}

	if s.engine.IsRunning(srv.Id) {
		s.engine.RequestReload(srv.Id)
	}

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
	dto := s.recordToProxyDTO(rec)
	return &dto, nil
}

// UpdateProxy 更新单条代理配置，触发热加载，并清理被替换掉且不再被引用的旧密钥（Q3 #3）。
// 拒绝手动修改 owned_by 非空的代理（M3d D4）。
func (s *Service) UpdateProxy(ctx context.Context, actor, ip, id string, in ProxyInput) (*ProxyDTO, error) {
	rec, err := s.findProxyRecord(id)
	if err != nil {
		return nil, err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return nil, fmt.Errorf("%w: proxy %q is owned by %q and cannot be modified manually", ErrOwnedByReadOnly, rec.GetString("name"), owner)
	}
	serverID := rec.GetString("server")
	enabled := rec.GetBool("enabled")
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	norm, err := s.validateProxyInput(ctx, in, enabled)
	if err != nil {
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
		return nil, mapSaveError(err, "proxy name already exists on this server")
	}
	if reloaded, rerr := s.findProxyRecord(rec.Id); rerr == nil {
		rec = reloaded
	}

	// 若某些密钥引用被解绑，清理孤儿密钥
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

	if s.engine.IsRunning(serverID) {
		s.engine.RequestReload(serverID)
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
	dto := s.recordToProxyDTO(rec)
	return &dto, nil
}

// DeleteProxy 删除单条代理（拒绝手动删除 owned_by 非空记录）并级联清理不再被引用的密钥（Q3 #3）。
func (s *Service) DeleteProxy(ctx context.Context, actor, ip, id string) error {
	rec, err := s.findProxyRecord(id)
	if err != nil {
		return err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return fmt.Errorf("%w: owned by %q", ErrOwnedByReadOnly, owner)
	}
	serverID := rec.GetString("server")
	name := rec.GetString("name")
	secretIDs := proxySecretIDs(rec)

	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete frp proxy: %w", err)
	}
	s.cleanupUnreferencedSecrets(ctx, actor, ip, secretIDs)

	if s.engine.IsRunning(serverID) {
		s.engine.RequestReload(serverID)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.proxy.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id": serverID,
			"name":      name,
		},
		IP: ip,
	})
	return nil
}

// BatchSetProxiesEnabled 批量启用或禁用代理（全事务原子校验端口/域名冲突与 Q1 限制）。
func (s *Service) BatchSetProxiesEnabled(ctx context.Context, actor, ip string, in BatchEnableInput) (*BatchEnableResult, error) {
	ids := dedupeNonEmpty(in.IDs)
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: ids is required", ErrInvalidInput)
	}

	affectedServers := make(map[string]struct{})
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
			if in.Enabled {
				if reason := proxyUnsupportedReason(rec.GetString("proxy_type"), rec.GetString("local_ip"), decodeJSONMap(rec, "plugin")); reason != "" {
					return fmt.Errorf("%w: proxy %q: %s", ErrUnsupportedAtRuntime, rec.GetString("name"), reason)
				}
			}
			if rec.GetBool("enabled") == in.Enabled {
				continue
			}
			rec.Set("enabled", in.Enabled)
			if !in.Enabled {
				rec.Set("boot_status", "offline")
				rec.Set("last_error", "")
			}
			if err := checkProxyConflicts(txApp, rec); err != nil {
				return err
			}
			if err := txApp.Save(rec); err != nil {
				return err
			}
			affectedServers[rec.GetString("server")] = struct{}{}
			updated++
		}
		return nil
	}); err != nil {
		return nil, err
	}

	for srvID := range affectedServers {
		if s.engine.IsRunning(srvID) {
			s.engine.RequestReload(srvID)
		}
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

	// Q1 #4：API 校验时始终拒绝域名 local_ip；导入遇域名时已设为 enabled=false（由导入层标记禁用并提示）
	if out.LocalIP != "" && (!fromImport || enabled) {
		if err := frpengine.ValidateLocalTargetHost(out.LocalIP); err != nil {
			return out, fmt.Errorf("%w: local_ip: %v", ErrInvalidInput, err)
		}
	}

	// M1：在凭据/字段校验前统一按去下划线/连字符并转小写规整键名，防止大小写变体绕过 localAddr/crtPath 等校验。
	var err error
	if len(out.Transport) > 0 {
		out.Transport, err = frpengine.CanonicalizeTransportMap(out.Transport)
		if err != nil {
			return out, fmt.Errorf("%w: transport: %v", ErrInvalidInput, err)
		}
	}
	if len(out.Plugin) > 0 {
		out.Plugin, err = frpengine.CanonicalizePluginMap(out.Plugin)
		if err != nil {
			return out, fmt.Errorf("%w: plugin: %v", ErrInvalidInput, err)
		}
	}
	if len(out.HealthCheck) > 0 {
		out.HealthCheck, err = frpengine.CanonicalizeHealthCheckMap(out.HealthCheck)
		if err != nil {
			return out, fmt.Errorf("%w: health_check: %v", ErrInvalidInput, err)
		}
	}
	if len(out.Options) > 0 {
		out.Options, err = frpengine.CanonicalizeOptionsMap(out.Options)
		if err != nil {
			return out, fmt.Errorf("%w: options: %v", ErrInvalidInput, err)
		}
	}

	// Q3：严禁 JSON 字段携带明文凭据（不回显哨兵值，API 与导入共享同一校验，review-1 B4）
	if err := checkNoPlaintextSecretsInJSON("transport", out.Transport); err != nil {
		return out, err
	}
	if err := checkNoPlaintextSecretsInJSON("plugin", out.Plugin); err != nil {
		return out, err
	}
	if err := checkNoPlaintextSecretsInJSON("health_check", out.HealthCheck); err != nil {
		return out, err
	}
	if err := checkNoPlaintextSecretsInJSON("options", out.Options); err != nil {
		return out, err
	}

	// 校验插件字段：localAddr 仅接受 IP/localhost；static_file localPath 必须绝对路径；crtPath 只接受 CERTIFICATE PEM（B5/M1）
	if len(out.Plugin) > 0 {
		if rawType, ok := out.Plugin["type"].(string); ok && strings.TrimSpace(rawType) != "" {
			pt := strings.ToLower(strings.TrimSpace(rawType))
			out.Plugin["type"] = pt
			if !frpengine.AllStoredPlugins[pt] {
				return out, fmt.Errorf("%w: unsupported plugin type %q", ErrInvalidInput, pt)
			}
			if pt == "static_file" && (!fromImport || enabled) {
				lp, _ := out.Plugin["localPath"].(string)
				lp = strings.TrimSpace(lp)
				if lp == "" || !filepath.IsAbs(lp) {
					return out, fmt.Errorf("%w: static_file plugin requires an absolute localPath", ErrInvalidInput)
				}
			}
		}
		if rawAddr, ok := out.Plugin["localAddr"].(string); ok && strings.TrimSpace(rawAddr) != "" && (!fromImport || enabled) {
			if err := frpengine.ValidateLocalAddr(rawAddr); err != nil {
				return out, fmt.Errorf("%w: plugin.localAddr: %v", ErrInvalidInput, err)
			}
		}
		if rawCrt, ok := out.Plugin["crtPath"].(string); ok && strings.Contains(strings.ToUpper(rawCrt), "-----BEGIN") {
			if err := checkNoPrivateKeyInPublicPEM("plugin.crtPath", rawCrt); err != nil {
				return out, err
			}
		}
	}

	if enabled {
		if reason := proxyUnsupportedReason(out.ProxyType, out.LocalIP, out.Plugin); reason != "" {
			return out, fmt.Errorf("%w: %s", ErrUnsupportedAtRuntime, reason)
		}
	}

	// 校验全部 4 个代理凭据引用（Q3）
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

	// 若未启用（或属于 Q1 禁用但保留模型的类型），跳过运行期 frp 校验；否则用 BuildProxyConfig 做完整结构校验
	if enabled {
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
			return out, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
	}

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
	return out, nil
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

// proxyConfigCols 构造仅含配置列的 SQL 更新集（enabled=true 时不碰 boot_status / last_error，避免覆写 OnProxiesObserved 回调）。
func proxyConfigCols(in ProxyInput, enabled bool) map[string]any {
	cols := map[string]any{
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
	if !enabled {
		cols["boot_status"] = "offline"
		cols["last_error"] = ""
	}
	return cols
}

func (s *Service) recordToProxyDTO(r *core.Record) ProxyDTO {
	plug := frpengine.RedactPrivateKeyPEMInMap(decodeJSONMap(r, "plugin"))
	boot := r.GetString("boot_status")
	if boot == "" {
		boot = "offline"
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
		UnsupportedReason: proxyUnsupportedReason(r.GetString("proxy_type"), r.GetString("local_ip"), plug),
		Created:           r.GetString("created"),
		Updated:           r.GetString("updated"),
	}
}
