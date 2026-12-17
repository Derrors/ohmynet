package tunnel

import (
	"context"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// Server CRUD & 运行控制
// -----------------------------------------------------------------------------

// ListServers 返回所有 frp 服务器及其代理/访问者计数。
func (s *Service) ListServers(_ context.Context) ([]ServerDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]ServerDTO, 0, len(recs))
	for _, r := range recs {
		dto, dtoErr := s.recordToServerDTO(r)
		if dtoErr != nil {
			return nil, dtoErr
		}
		out = append(out, dto)
	}
	return out, nil
}

// GetServer 返回单个服务器详情。
func (s *Service) GetServer(_ context.Context, id string) (*ServerDTO, error) {
	rec, err := s.findServerRecord(id)
	if err != nil {
		return nil, err
	}
	dto, err := s.recordToServerDTO(rec)
	if err != nil {
		return nil, err
	}
	return &dto, nil
}

// CreateServer 创建 frp 服务器期望配置（不立即解析或写入 TUN 排除，需经预览与应用发布）。
func (s *Service) CreateServer(ctx context.Context, actor, ip string, in ServerInput) (*ServerDTO, error) {
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	autoStart := false
	if in.AutoStart != nil {
		autoStart = *in.AutoStart
	}

	// 关联 agent 时按全局 6 层偏序先取 agentSyncLock，再取 linkLock
	//（agent.lockAgent < tunnel.lockAgentSync < tunnel.lockServer < agent.LockAgentLink < SQLite TX < 叶锁），
	// 与 OnAgentFRPSConfigApplied 热同步及 agent.DeleteAgent 引用检查严格串行化。
	agentID := strings.TrimSpace(in.AgentID)
	unlockAgentSync := func() {}
	unlockLink := func() {}
	locksReleased := false
	releaseLocks := func() {
		if locksReleased {
			return
		}
		locksReleased = true
		unlockLink()
		unlockAgentSync()
	}
	defer releaseLocks()
	if agentID != "" {
		unlockAgentSync = s.lockAgentSync(agentID)
		if prov := s.getAgentProvider(); prov != nil {
			unlockLink = prov.LockAgentLink(agentID)
		}
	}

	in, err := s.applyAgentDerivedInput(ctx, in)
	if err != nil {
		return nil, err
	}

	norm, err := s.validateServerInput(ctx, in, enabled)
	if err != nil {
		return nil, err
	}
	norm.AgentID = in.AgentID

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return nil, err
	}
	if err := s.ensureServerNameNotPublishing(norm.Name); err != nil {
		return nil, err
	}
	if err := s.ensureUniqueServerNameForPlan(s.app, norm.Name, "", nil); err != nil {
		return nil, err
	}

	rec := core.NewRecord(col)
	applyServerFields(rec, norm, enabled, autoStart)
	rec.Set("status", string(frpengine.ServerStateStopped))
	rec.Set("last_error", "")
	rec.Set("resolved_ips", "[]")
	rec.Set("resolved_at", "")
	rec.Set("bound_local_ip", "")
	rec.Set("applied", "")
	rec.Set("pending_delete", false)

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := s.ensureServerNameNotPublishing(norm.Name); err != nil {
			return err
		}
		if err := s.ensureUniqueServerNameForPlan(txApp, norm.Name, "", nil); err != nil {
			return err
		}
		if err := txApp.Save(rec); err != nil {
			return mapSaveError(err, "server name already exists")
		}
		return nil
	}); err != nil {
		return nil, err
	}
	releaseLocks()

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":                     rec.GetString("name"),
			"server_addr":              rec.GetString("server_addr"),
			"server_port":              rec.GetInt("server_port"),
			"auth_method":              rec.GetString("auth_method"),
			"enabled":                  enabled,
			"auto_start":               autoStart,
			"tls_insecure_skip_verify": norm.TLSInsecureSkipVerify,
		},
		IP: ip,
	})
	if norm.TLSInsecureSkipVerify {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "tunnel.server.tls_insecure_changed",
			Target: rec.Id,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"name": rec.GetString("name"),
				"from": false,
				"to":   true,
			},
			IP: ip,
		})
	}

	dto, err := s.recordToServerDTO(rec)
	if err != nil {
		return nil, err
	}
	if isServerTLSEnabled(norm.Transport) && norm.TLSTrustedCA != "" && norm.TLSInsecureSkipVerify {
		dto.Warnings = append(dto.Warnings, "同时设置了 frps CA 与跳过证书校验，运行期将以 CA 严格校验为准")
	}
	return &dto, nil
}

// UpdateServer 更新 frp 服务器期望配置（不立即触发 DNS 解析、TUN 排除或 frpc 重载，需经预览与应用发布）。
func (s *Service) UpdateServer(ctx context.Context, actor, ip, id string, in ServerInput) (*ServerDTO, error) {
	// 关联 agent 时按全局 6 层偏序在 lockServer 之前获取 lockAgentSync，持有至写事务结束。
	agentID := strings.TrimSpace(in.AgentID)
	unlockAgentSync := func() {}
	if agentID != "" {
		unlockAgentSync = s.lockAgentSync(agentID)
	}
	unlock := s.lockServer(id)
	unlockLink := func() {}
	locksReleased := false
	releaseLocks := func() {
		if locksReleased {
			return
		}
		locksReleased = true
		unlockLink()
		unlock()
		unlockAgentSync()
	}
	defer releaseLocks()

	if err := s.ensureServerNotPublishing(id); err != nil {
		return nil, err
	}
	rec, err := s.findServerRecord(id)
	if err != nil {
		return nil, err
	}
	if rec.GetBool("pending_delete") {
		return nil, fmt.Errorf("%w: server %q is pending deletion", ErrConflict, rec.GetString("name"))
	}

	prevEnabled := rec.GetBool("enabled")
	prevAddr := strings.TrimSpace(rec.GetString("server_addr"))
	prevInsecure := rec.GetBool("tls_insecure_skip_verify")
	oldSecrets := dedupeNonEmpty([]string{rec.GetString("auth_secret"), rec.GetString("tls_client_key")})

	enabled := prevEnabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	autoStart := rec.GetBool("auto_start")
	if in.AutoStart != nil {
		autoStart = *in.AutoStart
	}

	// 持有 agentSyncLock -> serverLock 后再取 linkLock（严格满足 6 层全局偏序）。
	if agentID != "" {
		if prov := s.getAgentProvider(); prov != nil {
			unlockLink = prov.LockAgentLink(agentID)
		}
	}

	in, err = s.applyAgentDerivedInput(ctx, in)
	if err != nil {
		return nil, err
	}

	norm, err := s.validateServerInput(ctx, in, enabled)
	if err != nil {
		return nil, err
	}
	norm.AgentID = in.AgentID
	if err := s.ensureServerNameNotPublishing(norm.Name); err != nil {
		return nil, err
	}
	if err := s.ensureUniqueServerNameForPlan(s.app, norm.Name, rec.Id, nil); err != nil {
		return nil, err
	}

	applyServerFields(rec, norm, enabled, autoStart)
	addrChanged := !strings.EqualFold(prevAddr, norm.ServerAddr)
	// 仅更新期望配置列，不覆写已生效的 resolved_ips / applied 与运行态字段。
	configCols := serverConfigCols(norm, enabled, autoStart, false)
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := s.ensureServerNameNotPublishing(norm.Name); err != nil {
			return err
		}
		if err := s.ensureUniqueServerNameForPlan(txApp, norm.Name, rec.Id, nil); err != nil {
			return err
		}
		if err := updateServerColsTx(txApp, rec.Id, configCols); err != nil {
			return mapSaveError(err, "server name already exists")
		}
		return nil
	}); err != nil {
		return nil, err
	}

	if reloaded, rerr := s.findServerRecord(rec.Id); rerr == nil {
		rec = reloaded
	}
	releaseLocks()

	// 清理已不再被期望或 applied 引用的旧密钥（被 applied 引用的密钥会被 FindSecretReferences 保护）。
	newSecretSet := toStringSet([]string{rec.GetString("auth_secret"), rec.GetString("tls_client_key")})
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
		Action: "tunnel.server.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":                     rec.GetString("name"),
			"server_addr":              rec.GetString("server_addr"),
			"server_port":              rec.GetInt("server_port"),
			"enabled":                  enabled,
			"addr_changed":             addrChanged,
			"tls_insecure_skip_verify": norm.TLSInsecureSkipVerify,
		},
		IP: ip,
	})
	if prevInsecure != norm.TLSInsecureSkipVerify {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "tunnel.server.tls_insecure_changed",
			Target: rec.Id,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"name": rec.GetString("name"),
				"from": prevInsecure,
				"to":   norm.TLSInsecureSkipVerify,
			},
			IP: ip,
		})
	}

	dto, err := s.recordToServerDTO(rec)
	if err != nil {
		return nil, err
	}
	if isServerTLSEnabled(norm.Transport) && norm.TLSTrustedCA != "" && norm.TLSInsecureSkipVerify {
		dto.Warnings = append(dto.Warnings, "同时设置了 frps CA 与跳过证书校验，运行期将以 CA 严格校验为准")
	}
	return &dto, nil
}

// DeleteServer 删除 frp 服务器：从未发布的服务器直接物理删除；已发布的服务器仅标记 pending_delete，经预览与应用后再停止运行实例并物理删除。
func (s *Service) DeleteServer(ctx context.Context, actor, ip, id string) error {
	unlock := s.lockServer(id)
	if err := s.ensureServerNotPublishing(id); err != nil {
		unlock()
		return err
	}
	rec, err := s.findServerRecord(id)
	if err != nil {
		unlock()
		return err
	}

	proxies, err := s.listProxyRecords(rec.Id)
	if err != nil {
		unlock()
		return err
	}
	if err := s.checkServerDeleteAllowed(ctx, rec.Id, proxies); err != nil {
		unlock()
		return err
	}

	visitors, err := s.listVisitorRecords(rec.Id)
	if err != nil {
		unlock()
		return err
	}

	serverName := rec.GetString("name")
	appliedSrv, decErr := decodeAppliedServer(rec)
	if decErr != nil {
		unlock()
		return decErr
	}
	mode := "pending_delete"
	if appliedSrv == nil {
		mode = "immediate"
		secretIDs, secErr := collectServerSecretIDs(rec, proxies, visitors)
		if secErr != nil {
			unlock()
			return secErr
		}
		if err := s.app.RunInTransaction(func(txApp core.App) error {
			for _, v := range visitors {
				if err := txApp.Delete(v); err != nil {
					return err
				}
			}
			for _, p := range proxies {
				if err := txApp.Delete(p); err != nil {
					return err
				}
			}
			return txApp.Delete(rec)
		}); err != nil {
			unlock()
			return fmt.Errorf("delete frp server: %w", err)
		}
		unlock()
		s.cleanupUnreferencedSecrets(ctx, actor, ip, secretIDs)
	} else {
		if err := updateServerColsTx(s.app, rec.Id, map[string]any{"pending_delete": true}); err != nil {
			unlock()
			return fmt.Errorf("mark frp server pending_delete: %w", err)
		}
		unlock()
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":             serverName,
			"mode":             mode,
			"deleted_proxies":  len(proxies),
			"deleted_visitors": len(visitors),
		},
		IP: ip,
	})
	return nil
}

// StartServer 手动启动指定服务器的 frpc 实例（仅按已发布的 applied 配置校验与启动）。
func (s *Service) StartServer(ctx context.Context, actor, ip, id string) (*ServerDTO, error) {
	rec, err := s.findServerRecord(id)
	if err != nil {
		return nil, err
	}
	applied, err := decodeAppliedServer(rec)
	if err != nil {
		return nil, err
	}
	if applied == nil {
		return nil, fmt.Errorf("%w: server %q has not been published yet; apply pending changes first", ErrConflict, rec.GetString("name"))
	}
	if !applied.Enabled {
		return nil, fmt.Errorf("%w: server %q is disabled", ErrConflict, applied.Name)
	}
	tr := applied.Transport
	if reason := serverUnsupportedReason(applied.AuthMethod, tr); reason != "" {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAtRuntime, reason)
	}
	if isServerTLSMissingCA(tr, applied.TLSTrustedCA, applied.TLSInsecureSkipVerify) {
		_ = s.updateServerRuntimeCols(rec.Id, map[string]any{
			"status":     string(frpengine.ServerStateError),
			"last_error": frpengine.ErrTLSCAUnverified.Error(),
		})
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "tunnel.server.start",
			Target: rec.Id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"name":  applied.Name,
				"error": frpengine.ErrTLSCAUnverified.Error(),
			},
			IP: ip,
		})
		return nil, frpengine.ErrTLSCAUnverified
	}

	s.engine.ResetFailoverBackoff(rec.Id)
	startErr := s.engine.Start(rec.Id)
	if startErr == nil && applied.AutoStart {
		s.engine.EnsureSupervised(rec.Id)
	}
	res := audit.ResultOK
	detail := map[string]any{"name": applied.Name}
	if startErr != nil {
		res = audit.ResultError
		detail["error"] = truncateErr(startErr.Error())
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.start",
		Target: rec.Id,
		Result: res,
		Detail: detail,
		IP:     ip,
	})
	if startErr != nil {
		return nil, startErr
	}
	reloaded, err := s.findServerRecord(rec.Id)
	if err != nil {
		return nil, err
	}
	dto, err := s.recordToServerDTO(reloaded)
	if err != nil {
		return nil, err
	}
	return &dto, nil
}

// StopServer 手动停止指定服务器的 frpc 实例与监管协程，并持久化 stopped 状态。
func (s *Service) StopServer(ctx context.Context, actor, ip, id string) (*ServerDTO, error) {
	rec, err := s.findServerRecord(id)
	if err != nil {
		return nil, err
	}
	stopErr := s.engine.Stop(rec.Id)
	s.clearLastTargetIP(rec.Id)
	if stopErr == nil {
		unlock := s.lockServer(rec.Id)
		if !s.engine.IsRunning(rec.Id) && !s.engine.IsSupervised(rec.Id) {
			s.OnServerState(rec.Id, frpengine.ServerStateStopped, "", "")
		}
		unlock()
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.stop",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": rec.GetString("name")},
		IP:     ip,
	})
	if stopErr != nil {
		return nil, stopErr
	}
	reloaded, err := s.findServerRecord(rec.Id)
	if err != nil {
		return nil, err
	}
	dto, err := s.recordToServerDTO(reloaded)
	if err != nil {
		return nil, err
	}
	return &dto, nil
}

// RestartServer 重启指定服务器的 frpc 实例（仅按已发布的 applied 配置校验与启动）。
func (s *Service) RestartServer(ctx context.Context, actor, ip, id string) (*ServerDTO, error) {
	rec, err := s.findServerRecord(id)
	if err != nil {
		return nil, err
	}
	applied, err := decodeAppliedServer(rec)
	if err != nil {
		return nil, err
	}
	if applied == nil {
		return nil, fmt.Errorf("%w: server %q has not been published yet; apply pending changes first", ErrConflict, rec.GetString("name"))
	}
	if !applied.Enabled {
		return nil, fmt.Errorf("%w: server %q is disabled", ErrConflict, applied.Name)
	}
	s.engine.ResetFailoverBackoff(rec.Id)
	if s.engine.IsRunning(rec.Id) {
		s.engine.RequestRestart(rec.Id)
	} else if err := s.engine.Start(rec.Id); err != nil {
		return nil, err
	}
	if applied.AutoStart {
		s.engine.EnsureSupervised(rec.Id)
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.restart",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": applied.Name},
		IP:     ip,
	})
	reloaded, err := s.findServerRecord(rec.Id)
	if err != nil {
		return nil, err
	}
	dto, err := s.recordToServerDTO(reloaded)
	if err != nil {
		return nil, err
	}
	return &dto, nil
}

func (s *Service) validateServerInput(ctx context.Context, in ServerInput, enabled bool) (ServerInput, error) {
	out := in
	out.Name = strings.TrimSpace(in.Name)
	out.ServerAddr = strings.TrimSpace(in.ServerAddr)
	out.User = strings.TrimSpace(in.User)
	out.Description = strings.TrimSpace(in.Description)
	out.TLSClientCert = strings.TrimSpace(in.TLSClientCert)
	out.TLSTrustedCA = strings.TrimSpace(in.TLSTrustedCA)

	if out.Name == "" || len(out.Name) > 128 {
		return out, fmt.Errorf("%w: server name is required (max 128 chars)", ErrInvalidInput)
	}
	if out.ServerAddr == "" || len(out.ServerAddr) > 255 {
		return out, fmt.Errorf("%w: server_addr is required", ErrInvalidInput)
	}
	if out.ServerPort == 0 {
		out.ServerPort = 7000
	}
	if out.ServerPort < 1 || out.ServerPort > 65535 {
		return out, fmt.Errorf("%w: server_port must be 1-65535", ErrInvalidInput)
	}

	am := strings.ToLower(strings.TrimSpace(in.AuthMethod))
	if am == "" {
		am = "token"
	}
	if !frpengine.AllStoredAuthMethods[am] {
		return out, fmt.Errorf("%w: unsupported auth_method %q", ErrInvalidInput, am)
	}
	out.AuthMethod = am

	proto := strings.ToLower(strings.TrimSpace(in.Transport.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	if !frpengine.AllStoredProtocols[proto] {
		return out, fmt.Errorf("%w: unsupported transport protocol %q", ErrInvalidInput, proto)
	}
	out.Transport.Protocol = proto

	if strings.TrimSpace(out.Transport.ProxyURL) != "" {
		return out, fmt.Errorf("%w: transport.proxy_url is forbidden", ErrInvalidInput)
	}

	if enabled {
		if reason := serverUnsupportedReason(out.AuthMethod, out.Transport); reason != "" {
			return out, fmt.Errorf("%w: %s", ErrUnsupportedAtRuntime, reason)
		}
	}

	// Q3：拒绝 JSON 字段中的明文凭据与公开证书字段中的私钥 PEM
	if err := checkNoPlaintextSecretsInJSON("auth_config", out.AuthConfig); err != nil {
		return out, err
	}
	if err := checkNoPlaintextSecretsInJSON("metadatas", stringMapToAny(out.Metadatas)); err != nil {
		return out, err
	}
	if err := checkNoPrivateKeyInPublicPEM("tls_client_cert", out.TLSClientCert); err != nil {
		return out, err
	}
	if err := checkNoPrivateKeyInPublicPEM("tls_trusted_ca", out.TLSTrustedCA); err != nil {
		return out, err
	}

	// 校验密钥库引用作用域（仅允许 kind="frp"）
	authSec, err := s.validateFRPSecretRef(ctx, "auth_secret", out.AuthSecret)
	if err != nil {
		return out, err
	}
	out.AuthSecret = authSec

	tlsKeySec, err := s.validateFRPSecretRef(ctx, "tls_client_key", out.TLSClientKey)
	if err != nil {
		return out, err
	}
	out.TLSClientKey = tlsKeySec

	if out.AuthConfig == nil {
		out.AuthConfig = map[string]any{}
	}
	if out.Metadatas == nil {
		out.Metadatas = map[string]string{}
	}
	if out.LogConfig.Level == "" {
		out.LogConfig.Level = "info"
	}
	if out.LogConfig.MaxDays <= 0 {
		out.LogConfig.MaxDays = 3
	}
	return out, nil
}

func (s *Service) findServerRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionFRPServers, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func applyServerFields(rec *core.Record, in ServerInput, enabled, autoStart bool) {
	rec.Set("name", in.Name)
	rec.Set("agent", strings.TrimSpace(in.AgentID))
	rec.Set("server_addr", in.ServerAddr)
	rec.Set("server_port", in.ServerPort)
	rec.Set("user", in.User)
	rec.Set("auth_method", in.AuthMethod)
	rec.Set("auth_secret", in.AuthSecret)
	rec.Set("auth_config", mustJSON(in.AuthConfig))
	rec.Set("transport", mustJSON(in.Transport))
	rec.Set("log_config", mustJSON(in.LogConfig))
	rec.Set("metadatas", mustJSON(in.Metadatas))
	rec.Set("tls_client_key", in.TLSClientKey)
	rec.Set("tls_client_cert", in.TLSClientCert)
	rec.Set("tls_trusted_ca", in.TLSTrustedCA)
	rec.Set("tls_insecure_skip_verify", in.TLSInsecureSkipVerify)
	rec.Set("description", in.Description)
	rec.Set("enabled", enabled)
	rec.Set("auto_start", autoStart)
}

// serverConfigCols 构造仅含配置列的 SQL 更新集（不碰 status / last_error / bound_local_ip，仅在地址变化时清空 resolved_*）。
func serverConfigCols(in ServerInput, enabled, autoStart, addrChanged bool) map[string]any {
	cols := map[string]any{
		"name":                     in.Name,
		"agent":                    strings.TrimSpace(in.AgentID),
		"server_addr":              in.ServerAddr,
		"server_port":              in.ServerPort,
		"user":                     in.User,
		"auth_method":              in.AuthMethod,
		"auth_secret":              in.AuthSecret,
		"auth_config":              mustJSON(in.AuthConfig),
		"transport":                mustJSON(in.Transport),
		"log_config":               mustJSON(in.LogConfig),
		"metadatas":                mustJSON(in.Metadatas),
		"tls_client_key":           in.TLSClientKey,
		"tls_client_cert":          in.TLSClientCert,
		"tls_trusted_ca":           in.TLSTrustedCA,
		"tls_insecure_skip_verify": in.TLSInsecureSkipVerify,
		"description":              in.Description,
		"enabled":                  enabled,
		"auto_start":               autoStart,
	}
	if addrChanged {
		cols["resolved_ips"] = "[]"
		cols["resolved_at"] = ""
	}
	return cols
}

func (s *Service) recordToServerDTO(r *core.Record) (ServerDTO, error) {
	tr := decodeTransportSpec(r)
	am := r.GetString("auth_method")

	proxies, err := s.listProxyRecords(r.Id)
	if err != nil {
		return ServerDTO{}, err
	}
	onlineCount := 0
	for _, p := range proxies {
		if p.GetString("boot_status") == "online" {
			onlineCount++
		}
	}
	visitors, err := s.listVisitorRecords(r.Id)
	if err != nil {
		return ServerDTO{}, err
	}

	appliedSrv, err := decodeAppliedServer(r)
	if err != nil {
		return ServerDTO{}, err
	}
	pendingAction, err := serverPendingAction(r)
	if err != nil {
		return ServerDTO{}, err
	}
	pendingCount, err := countServerPendingChanges(r, proxies, visitors)
	if err != nil {
		return ServerDTO{}, err
	}

	status := r.GetString("status")
	if status == "" {
		status = string(frpengine.ServerStateStopped)
	}
	boundIP := r.GetString("bound_local_ip")
	if liveIP := s.engine.BoundLocalIP(r.Id); liveIP != "" {
		boundIP = liveIP
	}

	rawCert := r.GetString("tls_client_cert")
	rawCA := r.GetString("tls_trusted_ca")
	insecureSkip := r.GetBool("tls_insecure_skip_verify")
	agentID := strings.TrimSpace(r.GetString("agent"))
	agentName := ""
	agentCAChangedAt := ""
	if agentID != "" {
		if prov := s.getAgentProvider(); prov != nil {
			if spec, err := prov.ResolveLinkedServerConfig(context.Background(), agentID); err == nil && spec != nil {
				agentName = spec.AgentName
				agentCAChangedAt = spec.FRPSCAChangedAt
			}
		}
	}

	publishedUnsupportedReason := ""
	if appliedSrv != nil {
		publishedUnsupportedReason = serverUnsupportedReason(appliedSrv.AuthMethod, appliedSrv.Transport)
	}

	return ServerDTO{
		ID:                         r.Id,
		Name:                       r.GetString("name"),
		ServerAddr:                 r.GetString("server_addr"),
		ServerPort:                 r.GetInt("server_port"),
		User:                       r.GetString("user"),
		AuthMethod:                 am,
		AuthSecret:                 r.GetString("auth_secret"),
		AuthConfig:                 decodeJSONMap(r, "auth_config"),
		Transport:                  tr,
		LogConfig:                  decodeLogSpec(r),
		Metadatas:                  decodeStringMap(r, "metadatas"),
		TLSClientKey:               r.GetString("tls_client_key"),
		TLSClientCert:              frpengine.RedactPublicPEM(rawCert),
		TLSTrustedCA:               frpengine.RedactPublicPEM(rawCA),
		TLSInsecureSkipVerify:      insecureSkip,
		TLSUnverified:              isServerTLSUnverified(tr, rawCA, insecureSkip),
		Description:                r.GetString("description"),
		Enabled:                    r.GetBool("enabled"),
		AutoStart:                  r.GetBool("auto_start"),
		AgentID:                    agentID,
		AgentName:                  agentName,
		AgentFRPSCAChangedAt:       agentCAChangedAt,
		Status:                     status,
		LastError:                  r.GetString("last_error"),
		ResolvedIPs:                decodeStringSlice(r, "resolved_ips"),
		ResolvedAt:                 r.GetString("resolved_at"),
		BoundLocalIP:               boundIP,
		ProxyCount:                 len(proxies),
		OnlineProxyCount:           onlineCount,
		VisitorCount:               len(visitors),
		Published:                  appliedSrv != nil,
		PublishedEnabled:           appliedSrv != nil && appliedSrv.Enabled,
		PendingAction:              pendingAction,
		PendingChangesCount:        pendingCount,
		UnsupportedReason:          serverUnsupportedReason(am, tr),
		PublishedUnsupportedReason: publishedUnsupportedReason,
		Created:                    r.GetString("created"),
		Updated:                    r.GetString("updated"),
	}, nil
}
