package tunnel

import (
	"context"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// Server CRUD & 运行控制
// -----------------------------------------------------------------------------

// ListServers 返回所有 frp 服务器及其代理/访问者计数。
func (s *Service) ListServers(_ context.Context) ([]ServerDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPServers)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]ServerDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToServerDTO(r))
	}
	return out, nil
}

// GetServer 返回单个服务器详情。
func (s *Service) GetServer(_ context.Context, id string) (*ServerDTO, error) {
	rec, err := s.findServerRecord(id)
	if err != nil {
		return nil, err
	}
	dto := s.recordToServerDTO(rec)
	return &dto, nil
}

// CreateServer 创建 frp 服务器配置；若 enabled=true 则立即经由 netx.Resolver 解析（5s 超时）并同步 TUN 排除（Q4 #2）。
func (s *Service) CreateServer(ctx context.Context, actor, ip string, in ServerInput) (*ServerDTO, error) {
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	autoStart := false
	if in.AutoStart != nil {
		autoStart = *in.AutoStart
	}

	// S4: 关联 agent 时持有 linkLock（锁序：agentLock -> serverLock -> linkLock），
	// 与 agent.DeleteAgent 的引用检查和删除串行化，防止并发绕过 409 保护。
	unlockLink := func() {}
	if agentID := strings.TrimSpace(in.AgentID); agentID != "" {
		if prov := s.getAgentProvider(); prov != nil {
			unlockLink = prov.LockAgentLink(agentID)
		}
	}

	in, err := s.applyAgentDerivedInput(ctx, in)
	if err != nil {
		unlockLink()
		return nil, err
	}

	norm, err := s.validateServerInput(ctx, in, enabled)
	if err != nil {
		unlockLink()
		return nil, err
	}
	norm.AgentID = in.AgentID

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPServers)
	if err != nil {
		unlockLink()
		return nil, err
	}
	if err := s.ensureUniqueServerName(norm.Name, ""); err != nil {
		unlockLink()
		return nil, err
	}

	rec := core.NewRecord(col)
	applyServerFields(rec, norm, enabled, autoStart)
	rec.Set("owned_by", "")
	rec.Set("status", string(frpengine.ServerStateStopped))
	rec.Set("last_error", "")
	rec.Set("resolved_ips", "[]")
	rec.Set("resolved_at", "")
	rec.Set("bound_local_ip", "")

	if err := s.app.Save(rec); err != nil {
		unlockLink()
		return nil, mapSaveError(err, "server name already exists")
	}
	unlockLink()

	// Q4 #2：启用状态下立即执行一次解析（5s 超时）；解析失败或 fake-ip 不阻塞保存，不写 TUN 排除条目。
	if enabled {
		_ = s.refreshSingleServerByID(ctx, rec.Id, nil)
		if reloaded, rerr := s.findServerRecord(rec.Id); rerr == nil {
			rec = reloaded
		}
	}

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

	dto := s.recordToServerDTO(rec)
	if isServerTLSEnabled(norm.Transport) && norm.TLSTrustedCA != "" && norm.TLSInsecureSkipVerify {
		dto.Warnings = append(dto.Warnings, "同时设置了 frps CA 与跳过证书校验，运行期将以 CA 严格校验为准")
	}
	return &dto, nil
}

// UpdateServer 更新 frp 服务器配置，按需立即重新解析、更新 TUN 排除并热重启运行中的 frpc。
func (s *Service) UpdateServer(ctx context.Context, actor, ip, id string, in ServerInput) (*ServerDTO, error) {
	unlock := s.lockServer(id)
	rec, err := s.findServerRecord(id)
	if err != nil {
		unlock()
		return nil, err
	}

	prevEnabled := rec.GetBool("enabled")
	prevAutoStart := rec.GetBool("auto_start")
	prevStatus := rec.GetString("status")
	prevAddr := strings.TrimSpace(rec.GetString("server_addr"))
	prevIPs := decodeStringSlice(rec, "resolved_ips")
	prevInsecure := rec.GetBool("tls_insecure_skip_verify")

	enabled := prevEnabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	autoStart := rec.GetBool("auto_start")
	if in.AutoStart != nil {
		autoStart = *in.AutoStart
	}

	// S4: 持有 serverLock 后再取 linkLock（严格满足锁序 agentLock -> serverLock -> linkLock）。
	unlockLink := func() {}
	if agentID := strings.TrimSpace(in.AgentID); agentID != "" {
		if prov := s.getAgentProvider(); prov != nil {
			unlockLink = prov.LockAgentLink(agentID)
		}
	}

	in, err = s.applyAgentDerivedInput(ctx, in)
	if err != nil {
		unlockLink()
		unlock()
		return nil, err
	}

	norm, err := s.validateServerInput(ctx, in, enabled)
	if err != nil {
		unlockLink()
		unlock()
		return nil, err
	}
	norm.AgentID = in.AgentID
	if err := s.ensureUniqueServerName(norm.Name, rec.Id); err != nil {
		unlockLink()
		unlock()
		return nil, err
	}

	applyServerFields(rec, norm, enabled, autoStart)
	addrChanged := !strings.EqualFold(prevAddr, norm.ServerAddr)
	configCols := serverConfigCols(norm, enabled, autoStart, addrChanged)
	if err := updateServerColsTx(s.app, rec.Id, configCols); err != nil {
		unlockLink()
		unlock()
		return nil, mapSaveError(err, "server name already exists")
	}
	unlockLink()

	var droppedForHandoff []string
	if !enabled {
		if prevEnabled || len(prevIPs) > 0 {
			droppedForHandoff = s.syncServerTUNExcludeOwnedLocked(ctx, rec.Id, norm.Name, norm.ServerAddr, false, nil, prevIPs)
		}
		unlock()
		// 在锁外停止运行实例与监管协程，避免与后台 loadRuntimeBundle 获取 per-server 锁发生锁序反转。
		_ = s.engine.Stop(rec.Id)
		s.clearLastTargetIP(rec.Id)
		if len(droppedForHandoff) > 0 {
			s.handoffSharedIPs(ctx, rec.Id, droppedForHandoff)
		}
	} else {
		wasRunning := s.engine.IsRunning(rec.Id)
		wasSupervised := s.engine.IsSupervised(rec.Id)
		unlock()
		if !autoStart {
			s.engine.CancelSupervision(rec.Id)
		} else if wasRunning || (!prevAutoStart && prevStatus == string(frpengine.ServerStateError)) {
			s.engine.EnsureSupervised(rec.Id)
		}
		if addrChanged {
			s.clearLastTargetIP(rec.Id)
		}
		switch {
		case addrChanged || !prevEnabled || len(prevIPs) == 0:
			// 把修改前的 prevIPs 透传给 refreshSingleServerByID，确保改地址成功后共享 IP 交给其他同 IP 服务器。
			resErr := s.refreshSingleServerByID(ctx, rec.Id, prevIPs)
			if resErr != nil && addrChanged {
				// 地址变更后新地址解析失败（或命中 fake-ip）：清掉旧地址的 TUN 排除、触发共享 IP 交接并停止旧连接。
				// 若开启了 auto_start 且此前处于运行或受监管状态，仅停止当前旧实例并保留后台监管继续重试。
				u2 := s.lockServer(rec.Id)
				var dropped []string
				if cur, cerr := s.app.FindRecordById(migrations.CollectionFRPServers, rec.Id); cerr == nil && strings.EqualFold(strings.TrimSpace(cur.GetString("server_addr")), norm.ServerAddr) {
					dropped = s.syncServerTUNExcludeOwnedLocked(ctx, rec.Id, cur.GetString("name"), norm.ServerAddr, false, nil, prevIPs)
				}
				u2()
				if len(dropped) > 0 {
					s.handoffSharedIPs(ctx, rec.Id, dropped)
				}
				if autoStart && (wasRunning || wasSupervised) {
					_ = s.engine.StopInstance(rec.Id)
					u3 := s.lockServer(rec.Id)
					if cur, cerr := s.app.FindRecordById(migrations.CollectionFRPServers, rec.Id); cerr == nil &&
						strings.EqualFold(strings.TrimSpace(cur.GetString("server_addr")), norm.ServerAddr) &&
						!s.engine.IsRunning(rec.Id) {
						s.OnServerState(rec.Id, frpengine.ServerStateError, "", resErr.Error())
					}
					u3()
					s.engine.EnsureSupervised(rec.Id)
				} else {
					_ = s.engine.Stop(rec.Id)
				}
			} else if resErr == nil {
				if s.engine.IsRunning(rec.Id) {
					s.engine.RequestRestart(rec.Id)
				} else if s.engine.IsSupervised(rec.Id) {
					s.engine.WakeSupervisor(rec.Id)
				}
			}
		default:
			// 地址未变且本来就已启用：若正在运行，通过 Reconcile 检测 common 变更触发重启或热重载；
			// 若正处于受监管退避等待，则立即重置退避并唤醒重试最新配置。
			if s.engine.IsRunning(rec.Id) {
				s.engine.RequestReload(rec.Id)
			} else if s.engine.IsSupervised(rec.Id) {
				s.engine.WakeSupervisor(rec.Id)
			}
		}
	}

	if reloaded, rerr := s.findServerRecord(rec.Id); rerr == nil {
		rec = reloaded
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

	dto := s.recordToServerDTO(rec)
	if isServerTLSEnabled(norm.Transport) && norm.TLSTrustedCA != "" && norm.TLSInsecureSkipVerify {
		dto.Warnings = append(dto.Warnings, "同时设置了 frps CA 与跳过证书校验，运行期将以 CA 严格校验为准")
	}
	return &dto, nil
}

// DeleteServer 停止 frpc、级联删除所属 proxies/visitors、移除 TUN 排除条目并清理不再被引用的关联密钥（§2、§5、Q3 #3、review-1 B3/S3）。
func (s *Service) DeleteServer(ctx context.Context, actor, ip, id string) error {
	unlock := s.lockServer(id)
	rec, err := s.findServerRecord(id)
	if err != nil {
		unlock()
		return err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		unlock()
		return fmt.Errorf("%w: owned by %q", ErrOwnedByReadOnly, owner)
	}

	// 检查子代理/访问者是否有 owned_by 保护
	proxies, err := s.listProxyRecords(rec.Id)
	if err != nil {
		unlock()
		return err
	}
	for _, p := range proxies {
		if owner := strings.TrimSpace(p.GetString("owned_by")); owner != "" {
			unlock()
			return fmt.Errorf("%w: proxy %q is owned by %q", ErrOwnedByReadOnly, p.GetString("name"), owner)
		}
	}
	visitors, err := s.listVisitorRecords(rec.Id)
	if err != nil {
		unlock()
		return err
	}
	for _, v := range visitors {
		if owner := strings.TrimSpace(v.GetString("owned_by")); owner != "" {
			unlock()
			return fmt.Errorf("%w: visitor %q is owned by %q", ErrOwnedByReadOnly, v.GetString("name"), owner)
		}
	}

	s.serverRefCheckersMu.RLock()
	refCheckers := append([]func(ctx context.Context, serverID string) ([]string, error)(nil), s.serverRefCheckers...)
	s.serverRefCheckersMu.RUnlock()
	for _, fn := range refCheckers {
		extRefs, extErr := fn(ctx, rec.Id)
		if extErr != nil {
			unlock()
			return fmt.Errorf("check external references for frp server %s: %w", rec.Id, extErr)
		}
		if len(extRefs) > 0 {
			unlock()
			return fmt.Errorf("%w: frp server is still referenced by %s", ErrConflict, strings.Join(extRefs, ", "))
		}
	}

	// 在释放 per-server 锁后停止运行中的 frpc 与后台监管协程，避免与 loadRuntimeBundle 产生锁序反转；
	// 若停止超时失败则中止删除，避免遗留孤儿 frpc 实例。
	serverID := rec.Id
	unlock()
	if stopErr := s.engine.Stop(serverID); stopErr != nil {
		return fmt.Errorf("stop frpc before delete: %w", stopErr)
	}

	unlock = s.lockServer(id)
	rec, err = s.findServerRecord(id)
	if err != nil {
		unlock()
		return err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		unlock()
		return fmt.Errorf("%w: owned by %q", ErrOwnedByReadOnly, owner)
	}
	proxies, err = s.listProxyRecords(rec.Id)
	if err != nil {
		unlock()
		return err
	}
	for _, p := range proxies {
		if owner := strings.TrimSpace(p.GetString("owned_by")); owner != "" {
			unlock()
			return fmt.Errorf("%w: proxy %q is owned by %q", ErrOwnedByReadOnly, p.GetString("name"), owner)
		}
	}
	visitors, err = s.listVisitorRecords(rec.Id)
	if err != nil {
		unlock()
		return err
	}
	for _, v := range visitors {
		if owner := strings.TrimSpace(v.GetString("owned_by")); owner != "" {
			unlock()
			return fmt.Errorf("%w: visitor %q is owned by %q", ErrOwnedByReadOnly, v.GetString("name"), owner)
		}
	}
	for _, fn := range refCheckers {
		extRefs, extErr := fn(ctx, rec.Id)
		if extErr != nil {
			unlock()
			return fmt.Errorf("check external references for frp server %s: %w", rec.Id, extErr)
		}
		if len(extRefs) > 0 {
			unlock()
			return fmt.Errorf("%w: frp server is still referenced by %s", ErrConflict, strings.Join(extRefs, ", "))
		}
	}
	if s.engine.IsRunning(rec.Id) || s.engine.IsSupervised(rec.Id) {
		unlock()
		return fmt.Errorf("%w: frpc was restarted concurrently", ErrConflict)
	}

	prevIPs := decodeStringSlice(rec, "resolved_ips")
	serverName := rec.GetString("name")
	secretIDs := collectServerSecretIDs(rec, proxies, visitors)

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

	s.clearLastTargetIP(rec.Id)

	// 在持有 per-server 锁内同步清空 TUN 排除条目，彻底杜绝并发解析复活条目。
	if s.mihomoManaged != nil {
		if _, err := s.mihomoManaged.OwnerSync(ctx, SystemActorTunnel, ownerKeyForServer(rec.Id), nil); err != nil {
			s.logger.Warn("clear mihomo TUN exclude for deleted frp server failed", "server_id", rec.Id, "error", err)
		}
	}
	unlock()

	// 删除记录并释放 per-server 锁后再兜底停止任何窗口期内挂载的监管协程，随后清理证书目录与计数桶。
	_ = s.engine.Stop(rec.Id)
	if cleanErr := s.engine.CleanupServerDir(rec.Id); cleanErr != nil {
		s.logger.Warn("cleanup frpc certificate directory for deleted server failed", "server_id", rec.Id, "error", cleanErr)
	}
	s.engine.MarkServerDeleted(rec.Id)

	// 锁外触发共享 IP 交接（M5）与未引用密钥清理（Q3 #3）
	if len(prevIPs) > 0 {
		s.handoffSharedIPs(ctx, rec.Id, prevIPs)
	}
	s.cleanupUnreferencedSecrets(ctx, actor, ip, secretIDs)

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":             serverName,
			"deleted_proxies":  len(proxies),
			"deleted_visitors": len(visitors),
		},
		IP: ip,
	})
	return nil
}

// StartServer 手动启动指定服务器的 frpc 实例。
func (s *Service) StartServer(ctx context.Context, actor, ip, id string) (*ServerDTO, error) {
	rec, err := s.findServerRecord(id)
	if err != nil {
		return nil, err
	}
	if !rec.GetBool("enabled") {
		return nil, fmt.Errorf("%w: server %q is disabled", ErrConflict, rec.GetString("name"))
	}
	tr := decodeTransportSpec(rec)
	if reason := serverUnsupportedReason(rec.GetString("auth_method"), tr); reason != "" {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAtRuntime, reason)
	}
	if isServerTLSMissingCA(tr, rec.GetString("tls_trusted_ca"), rec.GetBool("tls_insecure_skip_verify")) {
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
				"name":  rec.GetString("name"),
				"error": frpengine.ErrTLSCAUnverified.Error(),
			},
			IP: ip,
		})
		return nil, frpengine.ErrTLSCAUnverified
	}

	s.engine.ResetFailoverBackoff(rec.Id)
	startErr := s.engine.Start(rec.Id)
	if startErr == nil && rec.GetBool("auto_start") {
		s.engine.EnsureSupervised(rec.Id)
	}
	res := audit.ResultOK
	detail := map[string]any{"name": rec.GetString("name")}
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
	dto := s.recordToServerDTO(reloaded)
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
	dto := s.recordToServerDTO(reloaded)
	return &dto, nil
}

// RestartServer 重启指定服务器的 frpc 实例（若未运行则直接启动）。
func (s *Service) RestartServer(ctx context.Context, actor, ip, id string) (*ServerDTO, error) {
	rec, err := s.findServerRecord(id)
	if err != nil {
		return nil, err
	}
	if !rec.GetBool("enabled") {
		return nil, fmt.Errorf("%w: server %q is disabled", ErrConflict, rec.GetString("name"))
	}
	s.engine.ResetFailoverBackoff(rec.Id)
	if s.engine.IsRunning(rec.Id) {
		s.engine.RequestRestart(rec.Id)
	} else if err := s.engine.Start(rec.Id); err != nil {
		return nil, err
	}
	if rec.GetBool("auto_start") {
		s.engine.EnsureSupervised(rec.Id)
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.restart",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": rec.GetString("name")},
		IP:     ip,
	})
	reloaded, err := s.findServerRecord(rec.Id)
	if err != nil {
		return nil, err
	}
	dto := s.recordToServerDTO(reloaded)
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
	rec, err := s.app.FindRecordById(migrations.CollectionFRPServers, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) ensureUniqueServerName(name, excludeID string) error {
	exprs := []dbx.Expression{dbx.HashExp{"name": name}}
	if excludeID != "" {
		exprs = append(exprs, dbx.Not(dbx.HashExp{"id": excludeID}))
	}
	recs, err := s.app.FindAllRecords(migrations.CollectionFRPServers, exprs...)
	if err != nil {
		return err
	}
	if len(recs) > 0 {
		return fmt.Errorf("%w: server name %q already exists", ErrConflict, name)
	}
	return nil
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

func (s *Service) recordToServerDTO(r *core.Record) ServerDTO {
	tr := decodeTransportSpec(r)
	am := r.GetString("auth_method")

	proxies, _ := s.listProxyRecords(r.Id)
	onlineCount := 0
	for _, p := range proxies {
		if p.GetString("boot_status") == "online" {
			onlineCount++
		}
	}
	visitors, _ := s.listVisitorRecords(r.Id)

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

	return ServerDTO{
		ID:                    r.Id,
		Name:                  r.GetString("name"),
		ServerAddr:            r.GetString("server_addr"),
		ServerPort:            r.GetInt("server_port"),
		User:                  r.GetString("user"),
		AuthMethod:            am,
		AuthSecret:            r.GetString("auth_secret"),
		AuthConfig:            decodeJSONMap(r, "auth_config"),
		Transport:             tr,
		LogConfig:             decodeLogSpec(r),
		Metadatas:             decodeStringMap(r, "metadatas"),
		TLSClientKey:          r.GetString("tls_client_key"),
		TLSClientCert:         frpengine.RedactPublicPEM(rawCert),
		TLSTrustedCA:          frpengine.RedactPublicPEM(rawCA),
		TLSInsecureSkipVerify: insecureSkip,
		TLSUnverified:         isServerTLSUnverified(tr, rawCA, insecureSkip),
		Description:           r.GetString("description"),
		Enabled:               r.GetBool("enabled"),
		AutoStart:             r.GetBool("auto_start"),
		OwnedBy:               r.GetString("owned_by"),
		AgentID:               agentID,
		AgentName:             agentName,
		AgentFRPSCAChangedAt:  agentCAChangedAt,
		Status:                status,
		LastError:             r.GetString("last_error"),
		ResolvedIPs:           decodeStringSlice(r, "resolved_ips"),
		ResolvedAt:            r.GetString("resolved_at"),
		BoundLocalIP:          boundIP,
		ProxyCount:            len(proxies),
		OnlineProxyCount:      onlineCount,
		VisitorCount:          len(visitors),
		UnsupportedReason:     serverUnsupportedReason(am, tr),
		Created:               r.GetString("created"),
		Updated:               r.GetString("updated"),
	}
}
