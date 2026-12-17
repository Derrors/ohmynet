package tunnel

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	v1 "github.com/fatedier/frp/pkg/config/v1"
)

// -----------------------------------------------------------------------------
// 生命周期管理（M3b §4 #7、§3 #4）
// -----------------------------------------------------------------------------

// updateServerColsTx 仅更新 frp_servers 指定的列（用于运行时列或配置列分别更新，互不覆写，M3b review-2 §2 #1）。
func updateServerColsTx(dbApp core.App, serverID string, cols map[string]any) error {
	if strings.TrimSpace(serverID) == "" || len(cols) == 0 {
		return nil
	}
	sets := make([]string, 0, len(cols)+1)
	params := dbx.Params{
		"id":  serverID,
		"upd": time.Now().UTC().Format("2006-01-02 15:04:05.000Z"),
	}
	for k, v := range cols {
		sets = append(sets, fmt.Sprintf("[[%s]] = {:%s}", k, k))
		params[k] = v
	}
	sets = append(sets, "[[updated]] = {:upd}")
	q := fmt.Sprintf("UPDATE {{%s}} SET %s WHERE [[id]] = {:id}", collections.CollectionFRPServers, strings.Join(sets, ", "))
	_, err := dbApp.DB().NewQuery(q).Bind(params).Execute()
	return err
}

func (s *Service) updateServerRuntimeCols(serverID string, cols map[string]any) error {
	return updateServerColsTx(s.app, serverID, cols)
}

// updateProxyColsTx 仅更新 frp_proxies 指定的列（用于运行时列或配置列分别更新，互不覆写）。
func updateProxyColsTx(dbApp core.App, proxyID string, cols map[string]any) error {
	if strings.TrimSpace(proxyID) == "" || len(cols) == 0 {
		return nil
	}
	sets := make([]string, 0, len(cols)+1)
	params := dbx.Params{
		"id":  proxyID,
		"upd": time.Now().UTC().Format("2006-01-02 15:04:05.000Z"),
	}
	for k, v := range cols {
		sets = append(sets, fmt.Sprintf("[[%s]] = {:%s}", k, k))
		params[k] = v
	}
	sets = append(sets, "[[updated]] = {:upd}")
	q := fmt.Sprintf("UPDATE {{%s}} SET %s WHERE [[id]] = {:id}", collections.CollectionFRPProxies, strings.Join(sets, ", "))
	_, err := dbApp.DB().NewQuery(q).Bind(params).Execute()
	return err
}

// updateProxyRuntimeCols 仅更新 frp_proxies 的运行时列（boot_status / last_error），绝不覆盖配置列（review-1 B2）。
func (s *Service) updateProxyRuntimeCols(proxyID string, cols map[string]any) error {
	return updateProxyColsTx(s.app, proxyID, cols)
}

// ResetRuntimeStatus 在进程启动时将所有 server 状态重置为 stopped、所有代理状态重置为 offline。
func (s *Service) ResetRuntimeStatus() error {
	upd := time.Now().UTC().Format("2006-01-02 15:04:05.000Z")
	_, _ = s.app.DB().NewQuery(
		fmt.Sprintf("UPDATE {{%s}} SET [[status]] = {:st}, [[bound_local_ip]] = '', [[updated]] = {:upd} WHERE [[status]] != {:st} OR [[bound_local_ip]] != ''", collections.CollectionFRPServers),
	).Bind(dbx.Params{"st": string(frpengine.ServerStateStopped), "upd": upd}).Execute()
	_, _ = s.app.DB().NewQuery(
		fmt.Sprintf("UPDATE {{%s}} SET [[boot_status]] = 'offline', [[updated]] = {:upd} WHERE [[boot_status]] != 'offline'", collections.CollectionFRPProxies),
	).Bind(dbx.Params{"upd": upd}).Execute()
	return nil
}

// Start 校验必需依赖、重置运行状态、兜底清理孤儿 TUN 排除条目与残留证书目录、启动定时重新解析循环，并异步监管启动所有 auto_start=true 的已启用服务器。
func (s *Service) Start(ctx context.Context) error {
	if err := s.ValidateRequiredDeps(); err != nil {
		return err
	}
	if err := s.ResetRuntimeStatus(); err != nil {
		s.logger.Warn("reset tunnel runtime status failed", "error", err)
	}
	s.reconcileOrphanTUNExcludeOwners(ctx)
	s.cleanupOrphanServerDirs()

	s.schedRunner.Start(ctx, "tunnel.refresh", s.logger, func(runCtx context.Context) {
		s.autoStartServers(runCtx)

		ticker := time.NewTicker(s.resolveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				s.RefreshAllServers(runCtx)
			}
		}
	})
	return nil
}

func (s *Service) cleanupOrphanServerDirs() {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).All(&recs); err != nil {
		s.logger.Warn("query frp servers for orphan certificate directory cleanup failed", "error", err)
		return
	}
	validIDs := make(map[string]struct{}, len(recs))
	for _, r := range recs {
		validIDs[r.Id] = struct{}{}
	}
	removed, err := s.engine.CleanupOrphanServerDirs(validIDs)
	if err != nil {
		s.logger.Warn("cleanup orphan frpc certificate directories failed", "error", err)
		return
	}
	if len(removed) > 0 {
		s.logger.Info("cleaned up orphan frpc certificate directories", "count", len(removed), "server_ids", removed)
	}
}

// Stop 先优雅关闭全部在途 SSE 日志流，再停止所有运行中的 frpc 实例并退出后台定时解析协程。
func (s *Service) Stop() {
	if s.streamGuard != nil {
		s.streamGuard.Close()
	}
	s.engine.StopAll()
	s.schedRunner.Stop()
}

func (s *Service) autoStartServers(ctx context.Context) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		s.logger.Warn("query auto_start frp servers failed", "error", err)
		return
	}
	for _, r := range recs {
		select {
		case <-ctx.Done():
			return
		default:
		}
		applied, decErr := decodeAppliedServer(r)
		if decErr != nil {
			s.logger.Error("skip auto-start for frp server with corrupt applied JSON", "server_id", r.Id, "error", decErr)
			continue
		}
		if applied == nil || !applied.Enabled || !applied.AutoStart {
			continue
		}
		if err := s.engine.StartSupervised(r.Id); err != nil {
			s.logger.Warn("auto-start supervised frp server failed",
				"server_id", r.Id,
				"name", applied.Name,
				"error", err,
			)
		}
	}
}

// -----------------------------------------------------------------------------
// frpengine.Observer 实现（写回 DB 状态、写审计与日志）
// -----------------------------------------------------------------------------

// OnServerState 在 frpc 状态迁移时仅写回运行时列（不覆写用户并发编辑的配置列，review-1 B2）。
func (s *Service) OnServerState(serverID string, state frpengine.ServerState, boundLocalIP string, lastErr string) {
	s.serverStateMu.Lock()
	if s.serverLastState == nil {
		s.serverLastState = make(map[string]frpengine.ServerState)
	}
	if s.serverStateChangedAt == nil {
		s.serverStateChangedAt = make(map[string]time.Time)
	}
	if prev, ok := s.serverLastState[serverID]; !ok || prev != state {
		s.serverLastState[serverID] = state
		s.serverStateChangedAt[serverID] = time.Now().UTC()
	}
	s.serverStateMu.Unlock()

	cols := map[string]any{
		"status":         string(state),
		"bound_local_ip": strings.TrimSpace(boundLocalIP),
	}
	if lastErr != "" || state == frpengine.ServerStateRunning || state == frpengine.ServerStateStarting || state == frpengine.ServerStateStopped {
		cols["last_error"] = truncateErr(lastErr)
	}
	if err := s.updateServerRuntimeCols(serverID, cols); err != nil {
		s.logger.Warn("persist frp server state failed", "server_id", serverID, "state", state, "error", err)
	}
}

// OnProxiesObserved 在代理在线/离线/错误状态变化时仅写回运行时列并写入审计日志（M3b §4 #5、review-1 B2）。
func (s *Service) OnProxiesObserved(serverID string, states []frpengine.ProxyRuntimeState) {
	for _, st := range states {
		if st.ID == "" {
			continue
		}
		rec, err := s.app.FindRecordById(collections.CollectionFRPProxies, st.ID)
		if err != nil {
			continue
		}
		nextStatus := "offline"
		if st.Online {
			nextStatus = "online"
		} else if st.LastError != "" || strings.Contains(strings.ToLower(st.Phase), "err") {
			nextStatus = "error"
		}
		prevStatus := rec.GetString("boot_status")
		prevErr := rec.GetString("last_error")
		nextErr := truncateErr(st.LastError)
		if prevStatus == nextStatus && prevErr == nextErr {
			continue
		}
		if err := s.updateProxyRuntimeCols(st.ID, map[string]any{
			"boot_status": nextStatus,
			"last_error":  nextErr,
		}); err != nil {
			s.logger.Warn("persist frp proxy state failed", "proxy_id", st.ID, "error", err)
			continue
		}
		if prevStatus != nextStatus {
			s.logger.Info("frp proxy status changed",
				"server_id", serverID,
				"proxy_id", st.ID,
				"name", rec.GetString("name"),
				"from", prevStatus,
				"to", nextStatus,
			)
			audit.RecordOrWarn(context.Background(), s.audit, s.logger, audit.Event{
				Actor:  SystemActorTunnel,
				Action: "tunnel.proxy.status_change",
				Target: st.ID,
				Result: audit.ResultOK,
				Detail: map[string]any{
					"server_id": serverID,
					"name":      rec.GetString("name"),
					"from":      prevStatus,
					"to":        nextStatus,
					"phase":     st.Phase,
				},
			})
		}
	}
}

// OnUnexpectedExit 记录 frpc 意外退出日志与审计（M3b §4 #5）。
func (s *Service) OnUnexpectedExit(serverID string, exitErr error) {
	errMsg := ""
	if exitErr != nil {
		errMsg = truncateErr(exitErr.Error())
	}
	s.logger.Warn("frpc exited unexpectedly", "server_id", serverID, "error", errMsg)
	audit.RecordOrWarn(context.Background(), s.audit, s.logger, audit.Event{
		Actor:  SystemActorTunnel,
		Action: "tunnel.server.unexpected_exit",
		Target: serverID,
		Result: audit.ResultError,
		Detail: map[string]any{
			"error": errMsg,
		},
	})
}

// OnStopped 在 frpc 正常停止后记录回调。
func (s *Service) OnStopped(serverID string) {
	s.logger.Info("frpc stopped", "server_id", serverID)
}

// -----------------------------------------------------------------------------
// frpengine.ConfigLoader（运行期组装：netx 解析、物理源 IP、密钥库解密、Q1/Q5 校验）
// -----------------------------------------------------------------------------

func isServerTLSEnabled(tr frpengine.TransportSpec) bool {
	proto := strings.ToLower(strings.TrimSpace(tr.Protocol))
	if proto == "wss" {
		return true
	}
	if tr.TLS.Enable == nil {
		return true
	}
	return *tr.TLS.Enable
}

func isServerTLSUnverified(tr frpengine.TransportSpec, caPEM string, insecureSkip bool) bool {
	return isServerTLSEnabled(tr) && strings.TrimSpace(caPEM) == "" && insecureSkip
}

func isServerTLSMissingCA(tr frpengine.TransportSpec, caPEM string, insecureSkip bool) bool {
	return isServerTLSEnabled(tr) && strings.TrimSpace(caPEM) == "" && !insecureSkip
}

func (s *Service) loadRuntimeBundle(ctx context.Context, serverID string) (*frpengine.RuntimeBundle, error) {
	unlock := s.lockServer(serverID)
	rec, err := s.findServerRecord(serverID)
	if err != nil {
		unlock()
		if errors.Is(err, ErrNotFound) {
			return nil, errors.Join(err, frpengine.ErrServerDeleted)
		}
		return nil, err
	}
	appliedSrv, decErr := decodeAppliedServer(rec)
	if decErr != nil {
		unlock()
		return nil, decErr
	}
	if appliedSrv == nil {
		name := rec.GetString("name")
		unlock()
		return nil, fmt.Errorf("%w: server %q has not been published yet", ErrConflict, name)
	}
	if !appliedSrv.Enabled {
		name := appliedSrv.Name
		unlock()
		return nil, fmt.Errorf("%w: server %q is disabled", ErrConflict, name)
	}
	transportSpec := appliedSrv.Transport
	authMethod := strings.ToLower(strings.TrimSpace(appliedSrv.AuthMethod))
	if reason := serverUnsupportedReason(authMethod, transportSpec); reason != "" {
		_ = s.updateServerRuntimeCols(serverID, map[string]any{"last_error": truncateErr(reason)})
		unlock()
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAtRuntime, reason)
	}
	// 开启 TLS（含 wss）但无 CA 且未显式开启不校验时拒绝启动。
	if isServerTLSMissingCA(transportSpec, appliedSrv.TLSTrustedCA, appliedSrv.TLSInsecureSkipVerify) {
		_ = s.updateServerRuntimeCols(serverID, map[string]any{
			"status":     string(frpengine.ServerStateError),
			"last_error": frpengine.ErrTLSCAUnverified.Error(),
		})
		unlock()
		return nil, frpengine.ErrTLSCAUnverified
	}
	addr := strings.TrimSpace(appliedSrv.ServerAddr)
	oldIPs := decodeStringSlice(rec, "resolved_ips")
	unlock()

	// 在锁外执行网络 DNS 解析，拒绝 fake-ip。
	resolvedAddrs, resErr := s.resolveServerAddr(ctx, addr)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	unlock = s.lockServer(serverID)
	fresh, err := s.app.FindRecordById(collections.CollectionFRPServers, serverID)
	if err != nil {
		unlock()
		return nil, errors.Join(fmt.Errorf("%w: server deleted during startup", ErrNotFound), frpengine.ErrServerDeleted)
	}
	freshApplied, decErr := decodeAppliedServer(fresh)
	if decErr != nil {
		unlock()
		return nil, decErr
	}
	if freshApplied == nil {
		name := fresh.GetString("name")
		unlock()
		return nil, fmt.Errorf("%w: server %q has not been published yet", ErrConflict, name)
	}
	if !freshApplied.Enabled {
		name := freshApplied.Name
		unlock()
		return nil, fmt.Errorf("%w: server %q is disabled", ErrConflict, name)
	}
	if !strings.EqualFold(strings.TrimSpace(freshApplied.ServerAddr), addr) {
		unlock()
		return nil, fmt.Errorf("%w: server_addr changed during resolution", ErrConflict)
	}
	freshOldIPs := decodeStringSlice(fresh, "resolved_ips")

	var droppedIPs []string
	if resErr != nil {
		if errors.Is(resErr, ErrFakeIPRejected) {
			_ = s.updateServerRuntimeCols(serverID, map[string]any{"last_error": truncateErr(resErr.Error())})
			unlock()
			return nil, resErr
		}
		// 瞬时解析失败时，如已有上次有效且非 fake-ip 的缓存地址，沿用并告警。
		cachedAddrs := parseNonFakeIPs(freshOldIPs)
		if len(cachedAddrs) == 0 {
			_ = s.updateServerRuntimeCols(serverID, map[string]any{"last_error": truncateErr(resErr.Error())})
			unlock()
			return nil, fmt.Errorf("resolve server_addr %q: %w", addr, resErr)
		}
		s.logger.Warn("re-resolution before frpc connect failed; falling back to last resolved_ips",
			"server_id", serverID,
			"server_addr", addr,
			"fallback_ips", freshOldIPs,
			"error", resErr,
		)
		resolvedAddrs = cachedAddrs
	} else {
		newIPs := addrsToStrings(resolvedAddrs)
		_ = s.updateServerRuntimeCols(serverID, map[string]any{
			"resolved_ips": mustJSON(newIPs),
			"resolved_at":  time.Now().UTC().Format(time.RFC3339),
		})
		effectivePrev := dedupeNonEmpty(append(append([]string(nil), oldIPs...), freshOldIPs...))
		droppedIPs = s.syncServerTUNExcludeOwnedLocked(ctx, serverID, freshApplied.Name, addr, true, newIPs, effectivePrev)
	}
	appliedSrv = freshApplied
	transportSpec = appliedSrv.Transport
	unlock()

	if len(droppedIPs) > 0 {
		s.handoffSharedIPs(ctx, serverID, droppedIPs)
	}

	targetIP, sourceIP, err := s.chooseTargetAndSourceIP(serverID, resolvedAddrs)
	if err != nil {
		_ = s.updateServerRuntimeCols(serverID, map[string]any{"last_error": truncateErr(err.Error())})
		return nil, err
	}

	sentinels := make([]string, 0, 8)
	authSpec, authSecretVal, err := s.buildAuthSpecFromApplied(ctx, *appliedSrv, true)
	if err != nil {
		return nil, err
	}
	if authSecretVal != "" {
		sentinels = append(sentinels, authSecretVal)
	}

	tlsKeyPEM := ""
	if keyID := strings.TrimSpace(appliedSrv.TLSClientKey); keyID != "" {
		val, err := s.resolveFRPSecret(ctx, keyID)
		if err != nil {
			return nil, fmt.Errorf("resolve tls_client_key: %w", err)
		}
		tlsKeyPEM = val
		sentinels = append(sentinels, val)
	}

	serverSpec := frpengine.ServerSpec{
		OriginalAddr:          strings.TrimSpace(appliedSrv.ServerAddr),
		ResolvedIP:            targetIP.String(),
		ConnectLocalIP:        sourceIP.String(),
		ServerPort:            appliedSrv.ServerPort,
		User:                  strings.TrimSpace(appliedSrv.User),
		Auth:                  authSpec,
		Transport:             transportSpec,
		Log:                   appliedSrv.LogConfig,
		Metadatas:             appliedSrv.Metadatas,
		TLSClientCert:         appliedSrv.TLSClientCert,
		TLSClientKey:          tlsKeyPEM,
		TLSTrustedCA:          appliedSrv.TLSTrustedCA,
		TLSInsecureSkipVerify: appliedSrv.TLSInsecureSkipVerify,
	}

	commonCfg, err := frpengine.BuildClientCommonConfig(serverSpec)
	if err != nil {
		return nil, err
	}

	// 仅按已发布的 applied 加载代理：pending_delete 行在发布前照常按 applied 运行；从未发布行不进入引擎。
	proxyRecs, err := s.listProxyRecords(serverID)
	if err != nil {
		return nil, err
	}
	proxyItems := make([]frpengine.ProxyItem, 0, len(proxyRecs))
	monitored := make([]frpengine.ProxyIdentity, 0, len(proxyRecs))
	for _, p := range proxyRecs {
		ap, pErr := decodeAppliedProxy(p)
		if pErr != nil {
			return nil, pErr
		}
		if ap == nil || !ap.Enabled {
			continue
		}
		if reason := proxyUnsupportedReason(ap.ProxyType, ap.LocalIP, ap.Plugin); reason != "" {
			s.markProxyRuntimeError(p, reason)
			continue
		}
		pSpec, pSentinels, err := s.buildProxySpecFromApplied(ctx, p.Id, *ap, true, false)
		if err != nil {
			s.markProxyRuntimeError(p, err.Error())
			continue
		}
		cfg, err := frpengine.BuildProxyConfig(pSpec)
		if err != nil {
			s.markProxyRuntimeError(p, err.Error())
			continue
		}
		sentinels = append(sentinels, pSentinels...)
		proxyItems = append(proxyItems, frpengine.ProxyItem{ID: p.Id, Config: cfg})
		monitored = append(monitored, frpengine.ProxyIdentity{ID: p.Id, Name: pSpec.Name, Enabled: true})
	}

	// 仅按已发布的 applied 加载访问者。
	visitorRecs, err := s.listVisitorRecords(serverID)
	if err != nil {
		return nil, err
	}
	visitorNameByID := make(map[string]string, len(visitorRecs))
	for _, v := range visitorRecs {
		av, vErr := decodeAppliedVisitor(v)
		if vErr != nil {
			return nil, vErr
		}
		if av != nil {
			visitorNameByID[v.Id] = strings.TrimSpace(av.Name)
		}
	}
	visitorCfgs := make([]v1.VisitorConfigurer, 0, len(visitorRecs))
	for _, v := range visitorRecs {
		av, vErr := decodeAppliedVisitor(v)
		if vErr != nil {
			return nil, vErr
		}
		if av == nil || !av.Enabled {
			continue
		}
		if reason := visitorUnsupportedReason(av.VisitorType, av.BindAddr); reason != "" {
			s.logger.Warn("skipping disabled visitor type at runtime",
				"server_id", serverID,
				"visitor_id", v.Id,
				"name", av.Name,
				"reason", reason,
			)
			continue
		}
		vSpec, vSentinels, err := s.buildVisitorSpecFromApplied(ctx, v.Id, *av, visitorNameByID, true, false)
		if err != nil {
			s.logger.Warn("skipping invalid visitor at runtime", "server_id", serverID, "visitor_id", v.Id, "error", err)
			continue
		}
		cfg, err := frpengine.BuildVisitorConfig(vSpec)
		if err != nil {
			s.logger.Warn("skipping invalid visitor config at runtime", "server_id", serverID, "visitor_id", v.Id, "error", err)
			continue
		}
		sentinels = append(sentinels, vSentinels...)
		visitorCfgs = append(visitorCfgs, cfg)
	}

	return &frpengine.RuntimeBundle{
		ServerID:        rec.Id,
		ServerName:      appliedSrv.Name,
		Common:          commonCfg,
		CommonHash:      frpengine.CommonConfigHash(commonCfg),
		BoundLocalIP:    sourceIP.String(),
		Proxies:         proxyItems,
		Visitors:        visitorCfgs,
		MonitoredProxy:  monitored,
		SecretSentinels: sentinels,
	}, nil
}

func (s *Service) markProxyRuntimeError(p *core.Record, reason string) {
	_ = s.updateProxyRuntimeCols(p.Id, map[string]any{
		"boot_status": "error",
		"last_error":  truncateErr(reason),
	})
}

// -----------------------------------------------------------------------------
// 导出 frpc.toml & 日志查询/SSE 票据（M3b §4 #3、#6、Q2、Q3）
// -----------------------------------------------------------------------------

// ExportServerToml 导出指定服务器的 frpc.toml；默认脱敏（includeSecrets=false），
// 勾选 includeSecrets=true 时需由 HTTP 层校验管理员身份，并在此写入审计日志。
func (s *Service) ExportServerToml(ctx context.Context, actor, ip, serverID string, includeSecrets bool) (*ExportResponse, error) {
	rec, err := s.findServerRecord(serverID)
	if err != nil {
		return nil, err
	}

	authSpec, _, err := s.buildAuthSpec(ctx, rec, includeSecrets)
	if err != nil {
		return nil, err
	}
	tlsKeyPEM := ""
	if keyID := strings.TrimSpace(rec.GetString("tls_client_key")); keyID != "" {
		if includeSecrets {
			val, err := s.resolveFRPSecret(ctx, keyID)
			if err != nil {
				return nil, fmt.Errorf("resolve tls_client_key: %w", err)
			}
			tlsKeyPEM = val
		} else {
			tlsKeyPEM = frpengine.RedactedValue
		}
	}

	srvSpec := frpengine.ServerSpec{
		OriginalAddr:          strings.TrimSpace(rec.GetString("server_addr")),
		ServerPort:            rec.GetInt("server_port"),
		User:                  strings.TrimSpace(rec.GetString("user")),
		Auth:                  authSpec,
		Transport:             decodeTransportSpec(rec),
		Log:                   decodeLogSpec(rec),
		Metadatas:             decodeStringMap(rec, "metadatas"),
		TLSClientCert:         rec.GetString("tls_client_cert"),
		TLSClientKey:          tlsKeyPEM,
		TLSTrustedCA:          rec.GetString("tls_trusted_ca"),
		TLSInsecureSkipVerify: rec.GetBool("tls_insecure_skip_verify"),
		ForExport:             true,
	}

	proxyRecs, err := s.listProxyRecords(serverID)
	if err != nil {
		return nil, err
	}
	proxySpecs := make([]frpengine.ProxySpec, 0, len(proxyRecs))
	for _, p := range proxyRecs {
		if p.GetBool("pending_delete") {
			continue
		}
		spec, _, err := s.buildProxySpec(ctx, p, includeSecrets, true)
		if err != nil {
			return nil, err
		}
		proxySpecs = append(proxySpecs, spec)
	}

	visitorRecs, err := s.listVisitorRecords(serverID)
	if err != nil {
		return nil, err
	}
	visitorNameByID := make(map[string]string, len(visitorRecs))
	for _, v := range visitorRecs {
		if !v.GetBool("pending_delete") {
			visitorNameByID[v.Id] = strings.TrimSpace(v.GetString("name"))
		}
	}
	visitorSpecs := make([]frpengine.VisitorSpec, 0, len(visitorRecs))
	for _, v := range visitorRecs {
		if v.GetBool("pending_delete") {
			continue
		}
		spec, _, err := s.buildVisitorSpec(ctx, v, visitorNameByID, includeSecrets, true)
		if err != nil {
			return nil, err
		}
		visitorSpecs = append(visitorSpecs, spec)
	}

	out, err := frpengine.ExportToml(frpengine.ExportInput{
		Server:         srvSpec,
		Proxies:        proxySpecs,
		Visitors:       visitorSpecs,
		IncludeSecrets: includeSecrets,
	})
	if err != nil {
		return nil, err
	}

	// 导出带凭据时强制记录审计日志（M3b §4 #6）
	if includeSecrets {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "tunnel.server.export_with_secrets",
			Target: rec.Id,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"name":            rec.GetString("name"),
				"include_secrets": true,
				"proxy_count":     len(proxySpecs),
				"visitor_count":   len(visitorSpecs),
			},
			IP: ip,
		})
	}

	return &ExportResponse{
		ServerID:       rec.Id,
		ServerName:     rec.GetString("name"),
		IncludeSecrets: includeSecrets,
		TOML:           string(out.TOML),
		CertFiles:      out.CertFiles,
	}, nil
}

// TailLogs 返回指定服务器（或 "all"）的最近日志行。
func (s *Service) TailLogs(_ context.Context, serverID, minLevel string, limit int) (*LogsResponse, error) {
	if serverID != frpengine.AllServers {
		if _, err := s.findServerRecord(serverID); err != nil {
			return nil, err
		}
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	entries, err := s.engine.TailLogEntries(serverID, minLevel, s.serverNameMap(), limit)
	if err != nil {
		if errors.Is(err, frpengine.ErrLogNotFound) {
			return &LogsResponse{ServerID: serverID, Lines: []string{}, Entries: []frpengine.LogEntry{}}, nil
		}
		return nil, err
	}
	lines := make([]string, len(entries))
	for i, ent := range entries {
		lines[i] = ent.Line
	}
	return &LogsResponse{
		ServerID: serverID,
		Lines:    lines,
		Entries:  entries,
	}, nil
}

// SetStreamIngressToken 设置本机 ingress 转发协议校验令牌。
func (s *Service) SetStreamIngressToken(token string) {
	if s.streamGuard != nil {
		s.streamGuard.SetIngressToken(token)
	}
}

// SetSSEHeartbeatInterval 配置隧道日志 SSE 注释心跳保活间隔。
func (s *Service) SetSSEHeartbeatInterval(d time.Duration) {
	if s.streamGuard != nil {
		s.streamGuard.SetSSEHeartbeatInterval(d)
	}
	if s.engine != nil {
		s.engine.SetSSEHeartbeatInterval(d)
	}
}

// SetSSEWriteTimeout 配置隧道日志 SSE 单次写入与刷出截止时间（<=0 时使用默认值）。
func (s *Service) SetSSEWriteTimeout(d time.Duration) {
	if s == nil {
		return
	}
	s.sseWriteTimeout.Store(int64(d))
}

func (s *Service) sseWriteTimeoutValue() time.Duration {
	if s != nil {
		if d := time.Duration(s.sseWriteTimeout.Load()); d > 0 {
			return d
		}
	}
	return streamguard.DefaultSSEWriteTimeout
}

// ActiveLogStreamCount 返回当前活跃的隧道日志 SSE 连接数。
func (s *Service) ActiveLogStreamCount() int {
	if s == nil || s.streamGuard == nil {
		return 0
	}
	return s.streamGuard.ActiveConnCount()
}

// IssueLogTicket 为当前登录用户签发 30 秒有效、绑定登录会话 tokenKey 的一次性 SSE 日志流票据。
func (s *Service) IssueLogTicket(userID, tokenKey string) (*LogTicketResponse, error) {
	res, err := s.streamGuard.IssueTicket(userID, tokenKey, "")
	if err != nil {
		return nil, err
	}
	return &LogTicketResponse{
		Ticket:           res.Ticket,
		ExpiresInSeconds: res.ExpiresIn,
	}, nil
}

// RevokeUser 断开指定用户的全部活跃隧道日志 SSE 流并作废其所有待用票据（如删除用户时调用）。
func (s *Service) RevokeUser(userID string) int {
	if s == nil || s.streamGuard == nil {
		return 0
	}
	return s.streamGuard.RevokeUser(userID)
}

// RevokeUserIfTokenKeyChanged 在用户登出或改密导致 tokenKey 变更时，断开旧会话 SSE 流并作废旧票据。
func (s *Service) RevokeUserIfTokenKeyChanged(userID, currentTokenKey string) int {
	if s == nil || s.streamGuard == nil {
		return 0
	}
	return s.streamGuard.RevokeUserIfTokenKeyChanged(userID, currentTokenKey)
}

func (s *Service) serverNameMap() map[string]string {
	out := make(map[string]string)
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return out
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).All(&recs); err != nil {
		return out
	}
	for _, r := range recs {
		out[r.Id] = r.GetString("name")
	}
	return out
}

func (s *Service) buildAuthSpec(ctx context.Context, rec *core.Record, resolveSecrets bool) (frpengine.AuthSpec, string, error) {
	return s.buildAuthSpecFromApplied(ctx, desiredServerConfigFromRecord(rec), resolveSecrets)
}

func (s *Service) buildAuthSpecFromApplied(ctx context.Context, srv AppliedServerConfig, resolveSecrets bool) (frpengine.AuthSpec, string, error) {
	am := strings.ToLower(strings.TrimSpace(srv.AuthMethod))
	if am == "" {
		am = "token"
	}
	cfg := srv.AuthConfig
	spec := frpengine.AuthSpec{
		Method: am,
	}
	if rawScopes, ok := cfg["additional_scopes"]; ok {
		spec.AdditionalScopes = toStringSlice(rawScopes)
	} else if rawScopes, ok := cfg["additionalScopes"]; ok {
		spec.AdditionalScopes = toStringSlice(rawScopes)
	}
	spec.OIDCClientID = firstString(cfg, "oidc_client_id", "clientID", "client_id")
	spec.OIDCAudience = firstString(cfg, "oidc_audience", "audience")
	spec.OIDCScope = firstString(cfg, "oidc_scope", "scope")
	spec.OIDCTokenEndpointURL = firstString(cfg, "oidc_token_endpoint_url", "tokenEndpointURL", "token_endpoint_url")
	spec.OIDCTrustedCAPEM = firstString(cfg, "oidc_trusted_ca", "trustedCaFile", "trusted_ca")
	if v, ok := cfg["oidc_insecure_skip_verify"].(bool); ok {
		spec.OIDCInsecureSkipVerify = v
	} else if v, ok := cfg["insecureSkipVerify"].(bool); ok {
		spec.OIDCInsecureSkipVerify = v
	}
	if rawParams, ok := cfg["oidc_additional_params"].(map[string]any); ok {
		spec.OIDCAdditionalParams = anyMapToStringMap(rawParams)
	} else if rawParams, ok := cfg["additionalEndpointParams"].(map[string]any); ok {
		spec.OIDCAdditionalParams = anyMapToStringMap(rawParams)
	}

	secVal := ""
	secID := strings.TrimSpace(srv.AuthSecret)
	if secID != "" && am != "none" {
		if resolveSecrets {
			val, err := s.resolveFRPSecret(ctx, secID)
			if err != nil {
				return spec, "", fmt.Errorf("resolve auth_secret: %w", err)
			}
			secVal = val
		} else {
			secVal = frpengine.RedactedValue
		}
		if am == "oidc" {
			spec.OIDCClientSecret = secVal
		} else {
			spec.Token = secVal
		}
	}
	return spec, secVal, nil
}

func (s *Service) buildProxySpec(ctx context.Context, p *core.Record, resolveSecrets, forExport bool) (frpengine.ProxySpec, []string, error) {
	return s.buildProxySpecFromApplied(ctx, p.Id, desiredProxyConfigFromRecord(p), resolveSecrets, forExport)
}

func (s *Service) buildProxySpecFromApplied(ctx context.Context, proxyID string, p AppliedProxyConfig, resolveSecrets, forExport bool) (frpengine.ProxySpec, []string, error) {
	var sentinels []string
	getSec := func(field, id string) (string, error) {
		id = strings.TrimSpace(id)
		if id == "" {
			return "", nil
		}
		if !resolveSecrets {
			return frpengine.RedactedValue, nil
		}
		val, err := s.resolveFRPSecret(ctx, id)
		if err != nil {
			return "", fmt.Errorf("resolve proxy %s: %w", field, err)
		}
		sentinels = append(sentinels, val)
		return val, nil
	}

	secKey, err := getSec("secret_key", p.SecretKey)
	if err != nil {
		return frpengine.ProxySpec{}, nil, err
	}
	httpPwd, err := getSec("http_password", p.HTTPPassword)
	if err != nil {
		return frpengine.ProxySpec{}, nil, err
	}
	plugPwd, err := getSec("plugin_password", p.PluginPassword)
	if err != nil {
		return frpengine.ProxySpec{}, nil, err
	}
	plugKey, err := getSec("plugin_tls_key", p.PluginTLSKey)
	if err != nil {
		return frpengine.ProxySpec{}, nil, err
	}

	return frpengine.ProxySpec{
		ID:             proxyID,
		Name:           strings.TrimSpace(p.Name),
		ProxyType:      strings.TrimSpace(p.ProxyType),
		LocalIP:        strings.TrimSpace(p.LocalIP),
		LocalPort:      p.LocalPort,
		RemotePort:     p.RemotePort,
		Subdomain:      strings.TrimSpace(p.Subdomain),
		CustomDomains:  p.CustomDomains,
		Transport:      p.Transport,
		Plugin:         p.Plugin,
		SecretKey:      secKey,
		HTTPPassword:   httpPwd,
		PluginPassword: plugPwd,
		PluginTLSKey:   plugKey,
		AllowUsers:     p.AllowUsers,
		HealthCheck:    p.HealthCheck,
		Options:        p.Options,
		ForExport:      forExport,
	}, sentinels, nil
}

func (s *Service) buildVisitorSpec(ctx context.Context, v *core.Record, visitorNameByID map[string]string, resolveSecrets, forExport bool) (frpengine.VisitorSpec, []string, error) {
	return s.buildVisitorSpecFromApplied(ctx, v.Id, desiredVisitorConfigFromRecord(v), visitorNameByID, resolveSecrets, forExport)
}

func (s *Service) buildVisitorSpecFromApplied(ctx context.Context, visitorID string, v AppliedVisitorConfig, visitorNameByID map[string]string, resolveSecrets, forExport bool) (frpengine.VisitorSpec, []string, error) {
	var sentinels []string
	secKey := ""
	if id := strings.TrimSpace(v.SecretKey); id != "" {
		if resolveSecrets {
			val, err := s.resolveFRPSecret(ctx, id)
			if err != nil {
				return frpengine.VisitorSpec{}, nil, fmt.Errorf("resolve visitor secret_key: %w", err)
			}
			secKey = val
			sentinels = append(sentinels, val)
		} else {
			secKey = frpengine.RedactedValue
		}
	}

	fallbackName := ""
	if fbID := strings.TrimSpace(v.FallbackTo); fbID != "" {
		fallbackName = visitorNameByID[fbID]
	}

	return frpengine.VisitorSpec{
		ID:                visitorID,
		Name:              strings.TrimSpace(v.Name),
		VisitorType:       strings.TrimSpace(v.VisitorType),
		ServerName:        strings.TrimSpace(v.ServerName),
		ServerUser:        strings.TrimSpace(v.ServerUser),
		SecretKey:         secKey,
		BindAddr:          strings.TrimSpace(v.BindAddr),
		BindPort:          v.BindPort,
		KeepTunnelOpen:    v.KeepTunnelOpen,
		FallbackToName:    fallbackName,
		FallbackTimeoutMs: v.FallbackTimeoutMs,
		Transport:         v.Transport,
		ForExport:         forExport,
	}, sentinels, nil
}
