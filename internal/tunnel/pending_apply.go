package tunnel

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ApplyPendingPlan 经由统一 Reconciler 执行待确认的手动 frp 配置变更计划：
//   - 消费一次性 Plan（actor 与过期校验）；
//   - 在整个执行与潜在逆序回滚窗口内锁定涉及服务器的发布态，阻止并发手动编辑或并发二次发布；
//   - 执行前复检全部涉及服务器的期望与已发布双指纹；
//   - 任一步失败由 Reconciler 按逆序回滚，并撤销已回滚步骤产生的 applied 快照；
//   - 仅当整个 Plan 全部成功后再清理脱离引用的旧密钥。
func (s *Service) ApplyPendingPlan(ctx context.Context, actor, ip, planID string) (*TunnelPlanApplyResponse, error) {
	if s.reconciler == nil {
		return nil, errors.New("tunnel reconciler unavailable")
	}
	cleanID := strings.TrimSpace(planID)
	if cleanID == "" {
		return nil, ErrPlanExpired
	}
	now := time.Now().UTC()
	pending, err := s.plans.ConsumeIf(cleanID, strings.TrimSpace(actor), func(p *pendingTunnelPlan) error {
		if p == nil || now.After(p.ExpiresAt) {
			return ErrPlanExpired
		}
		return s.acquireManualPublish(cleanID, collectManualPlanReservations(p.ServerIDs, p.Plan.Changes))
	})
	if err != nil {
		if errors.Is(err, planstore.ErrNotFound) {
			return nil, ErrPlanExpired
		}
		return nil, err
	}
	var releaseOnce sync.Once
	releasePublish := func() {
		releaseOnce.Do(func() {
			deferredAgents := s.releaseManualPublish(cleanID)
			if len(deferredAgents) > 0 {
				syncCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
				defer cancel()
				for _, aid := range deferredAgents {
					s.OnAgentFRPSConfigApplied(syncCtx, aid)
				}
			}
		})
	}
	defer releasePublish()

	// 执行前预检所有服务器的期望与已发布双指纹，任一漂移则立即返回 409，不启动部分写入。
	for _, sid := range pending.ServerIDs {
		unlock := s.lockServer(sid)
		curFP, fpErr := computeServerManualFingerprints(s.app, sid)
		unlock()
		if fpErr != nil {
			if errors.Is(fpErr, ErrNotFound) {
				return nil, fmt.Errorf("%w: server %s no longer exists", ErrPlanDrifted, sid)
			}
			return nil, fpErr
		}
		wantFP := pending.Fingerprints[sid]
		if curFP.Desired != wantFP.Desired || curFP.Applied != wantFP.Applied {
			return nil, fmt.Errorf("%w: server %s changed since preview", ErrPlanDrifted, sid)
		}
	}

	snapIDs := make(map[string]string, len(pending.ServerIDs))
	var snapMu sync.Mutex
	var deferredSecretsMu sync.Mutex
	var deferredSecrets []string
	for i := range pending.Plan.Changes {
		if pl, ok := pending.Plan.Changes[i].Payload[tunnelManualPayloadKey].(*manualPlanStepPayload); ok && pl != nil {
			pl.Actor = actor
			pl.IP = ip
			pl.SnapshotIDs = snapIDs
			pl.SnapshotMu = &snapMu
			pl.DeferredSecretsMu = &deferredSecretsMu
			pl.DeferredSecrets = &deferredSecrets
		}
	}

	res, execErr := s.reconciler.Execute(ctx, actor, pending.Plan)
	planSuccess := execErr == nil && res != nil && res.Success
	// 整个 Plan 已执行完毕（全部提交或全部回滚），先释放在途保留集合并补重放延迟 Agent 同步，
	// 再清理已脱离引用的旧密钥，避免在途保留集合拦住本步成功后的合法孤儿密钥清理。
	releasePublish()
	if planSuccess && len(deferredSecrets) > 0 {
		// 仅在整个 Plan 全部步骤成功后才执行不可逆的脱离引用密钥清理，避免后续步骤失败回滚后出现悬空密钥引用。
		s.cleanupUnreferencedSecrets(ctx, actor, ip, dedupeNonEmpty(deferredSecrets))
	}
	appliedCount := 0
	if res != nil {
		for _, st := range res.Steps {
			if st.Status == reconcile.StatusApplied {
				appliedCount++
			}
		}
	}
	resp := &TunnelPlanApplyResponse{
		PlanID:         pending.Plan.ID,
		Success:        planSuccess,
		ServersApplied: appliedCount,
		SnapshotIDs:    snapIDs,
		Result:         res,
	}
	if execErr != nil {
		return resp, execErr
	}
	return resp, nil
}

func collectManualPlanReservations(serverIDs []string, changes []reconcile.Change) manualPublishReservations {
	var names, agentIDs, secretIDs []string
	appendServerCfg := func(cfg *AppliedServerConfig) {
		if cfg == nil {
			return
		}
		if name := strings.TrimSpace(cfg.Name); name != "" {
			names = append(names, name)
		}
		if aid := strings.TrimSpace(cfg.Agent); aid != "" {
			agentIDs = append(agentIDs, aid)
		}
		secretIDs = append(secretIDs, cfg.AuthSecret, cfg.TLSClientKey)
	}
	appendProxyCfg := func(cfg AppliedProxyConfig) {
		secretIDs = append(secretIDs, cfg.SecretKey, cfg.HTTPPassword, cfg.PluginPassword, cfg.PluginTLSKey)
	}
	appendState := func(raw any) {
		st, isManual, _ := decodeManualServerChangeState(raw)
		if !isManual || st == nil {
			return
		}
		appendServerCfg(st.Server)
		appendServerCfg(st.DesiredServer)
		for _, p := range st.Proxies {
			appendProxyCfg(p.Config)
			if p.DesiredConfig != nil {
				appendProxyCfg(*p.DesiredConfig)
			}
		}
		for _, v := range st.Visitors {
			secretIDs = append(secretIDs, v.Config.SecretKey)
			if v.DesiredConfig != nil {
				secretIDs = append(secretIDs, v.DesiredConfig.SecretKey)
			}
		}
	}
	for _, ch := range changes {
		appendState(ch.Before)
		appendState(ch.After)
	}
	return manualPublishReservations{
		ServerIDs: dedupeNonEmpty(serverIDs),
		Names:     dedupeNonEmpty(names),
		AgentIDs:  dedupeNonEmpty(agentIDs),
		SecretIDs: dedupeNonEmpty(secretIDs),
	}
}

func decodeManualServerChangeState(v any) (*ManualServerChangeState, bool, error) {
	if v == nil {
		return nil, false, nil
	}
	switch st := v.(type) {
	case *ManualServerChangeState:
		if st == nil {
			return nil, false, nil
		}
		return st, true, nil
	case *OwnedProxyChangeState, OwnedProxyChangeState:
		return nil, false, nil
	default:
		return nil, false, nil
	}
}

func collectManualStateSecretIDs(st *ManualServerChangeState) []string {
	if st == nil {
		return nil
	}
	var ids []string
	if st.Server != nil {
		ids = append(ids, st.Server.AuthSecret, st.Server.TLSClientKey)
	}
	for _, p := range st.Proxies {
		if p.Unpublished {
			continue
		}
		ids = append(ids, p.Config.SecretKey, p.Config.HTTPPassword, p.Config.PluginPassword, p.Config.PluginTLSKey)
	}
	for _, v := range st.Visitors {
		if v.Unpublished {
			continue
		}
		ids = append(ids, v.Config.SecretKey)
	}
	return dedupeNonEmpty(ids)
}

// manualServerAppliedMatchesState 判断数据库当前的已发布状态（服务器 + 手动代理 + 访问者）是否已与目标 after 状态完全一致，
// 用于支持 ApplyChange 幂等重复执行。
func manualServerAppliedMatchesState(srv *core.Record, proxies, visitors []*core.Record, after *ManualServerChangeState) (bool, error) {
	if after == nil || after.Server == nil || srv == nil {
		return false, nil
	}
	if srv.GetBool("pending_delete") {
		return false, nil
	}
	apSrv, err := decodeAppliedServer(srv)
	if err != nil {
		return false, err
	}
	if apSrv == nil || canonicalJSONString(*apSrv) != canonicalJSONString(normalizeAppliedServer(*after.Server)) {
		return false, nil
	}

	type proxyKey struct {
		ID  string
		Cfg string
	}
	var curProxies []proxyKey
	for _, p := range proxies {
		if strings.TrimSpace(p.GetString("owned_by")) != "" {
			continue
		}
		if p.GetBool("pending_delete") {
			return false, nil
		}
		ap, err := decodeAppliedProxy(p)
		if err != nil {
			return false, err
		}
		if ap == nil {
			return false, nil
		}
		norm := normalizeAppliedProxy(*ap)
		norm.Plugin = frpengine.RedactPrivateKeyPEMInMap(norm.Plugin)
		curProxies = append(curProxies, proxyKey{ID: p.Id, Cfg: canonicalJSONString(norm)})
	}
	wantProxies := make([]proxyKey, 0, len(after.Proxies))
	for _, p := range after.Proxies {
		norm := normalizeAppliedProxy(p.Config)
		norm.Plugin = frpengine.RedactPrivateKeyPEMInMap(norm.Plugin)
		wantProxies = append(wantProxies, proxyKey{ID: p.ID, Cfg: canonicalJSONString(norm)})
	}
	if len(curProxies) != len(wantProxies) {
		return false, nil
	}
	sort.Slice(curProxies, func(i, j int) bool { return curProxies[i].ID < curProxies[j].ID })
	sort.Slice(wantProxies, func(i, j int) bool { return wantProxies[i].ID < wantProxies[j].ID })
	for i := range curProxies {
		if curProxies[i] != wantProxies[i] {
			return false, nil
		}
	}

	type visKey struct {
		ID  string
		Cfg string
	}
	curVisitors := make([]visKey, 0, len(visitors))
	for _, v := range visitors {
		if v.GetBool("pending_delete") {
			return false, nil
		}
		av, err := decodeAppliedVisitor(v)
		if err != nil {
			return false, err
		}
		if av == nil {
			return false, nil
		}
		curVisitors = append(curVisitors, visKey{ID: v.Id, Cfg: canonicalJSONString(normalizeAppliedVisitor(*av))})
	}
	wantVisitors := make([]visKey, 0, len(after.Visitors))
	for _, v := range after.Visitors {
		wantVisitors = append(wantVisitors, visKey{ID: v.ID, Cfg: canonicalJSONString(normalizeAppliedVisitor(v.Config))})
	}
	if len(curVisitors) != len(wantVisitors) {
		return false, nil
	}
	sort.Slice(curVisitors, func(i, j int) bool { return curVisitors[i].ID < curVisitors[j].ID })
	sort.Slice(wantVisitors, func(i, j int) bool { return wantVisitors[i].ID < wantVisitors[j].ID })
	for i := range curVisitors {
		if curVisitors[i] != wantVisitors[i] {
			return false, nil
		}
	}
	return true, nil
}

func (s *Service) applyManualServerChange(ctx context.Context, c reconcile.Change, before, after *ManualServerChangeState) error {
	if after == nil || strings.TrimSpace(after.ServerID) == "" {
		return fmt.Errorf("%w: missing manual server change after state", ErrInvalidInput)
	}
	serverID := strings.TrimSpace(after.ServerID)
	payload, _ := c.Payload[tunnelManualPayloadKey].(*manualPlanStepPayload)
	actor := SystemActorTunnel
	ip := ""
	effectiveBefore := before
	if payload != nil {
		if strings.TrimSpace(payload.Actor) != "" {
			actor = payload.Actor
		}
		ip = payload.IP
		if payload.RevertBefore != nil {
			effectiveBefore = payload.RevertBefore
		}
	}

	if hook := s.getBeforeManualApplyLockHook(); hook != nil {
		hook(serverID)
	}

	if after.Deleted {
		return s.applyManualServerDelete(ctx, actor, ip, serverID, effectiveBefore, after, payload)
	}
	return s.applyManualServerUpsert(ctx, actor, ip, serverID, effectiveBefore, after, payload)
}

func (s *Service) applyManualServerDelete(
	ctx context.Context,
	actor, ip, serverID string,
	before, after *ManualServerChangeState,
	payload *manualPlanStepPayload,
) error {
	unlock := s.lockServer(serverID)
	srv, err := s.findServerRecord(serverID)
	if err != nil {
		unlock()
		if errors.Is(err, ErrNotFound) {
			// 目标服务器已被删除：幂等视为成功。
			return nil
		}
		return err
	}
	proxies, err := s.listProxyRecords(serverID)
	if err != nil {
		unlock()
		return err
	}
	visitors, err := s.listVisitorRecords(serverID)
	if err != nil {
		unlock()
		return err
	}
	if payload != nil {
		curFP, fpErr := computeFingerprintsFromRecords(srv, proxies, visitors)
		if fpErr != nil {
			unlock()
			return fpErr
		}
		if curFP.Desired != payload.Expected.Desired || curFP.Applied != payload.Expected.Applied {
			unlock()
			return fmt.Errorf("%w: server %s changed before apply", ErrPlanDrifted, serverID)
		}
		payload.mu.Lock()
		payload.WasRunning = s.engine.IsRunning(serverID)
		payload.WasSupervised = s.engine.IsSupervised(serverID)
		payload.PrevResolvedIPs = decodeStringSlice(srv, "resolved_ips")
		payload.mu.Unlock()
	}
	if err := s.checkServerDeleteAllowed(ctx, serverID, proxies); err != nil {
		unlock()
		return err
	}
	unlock()

	if stopErr := s.engine.Stop(serverID); stopErr != nil {
		return fmt.Errorf("stop frpc before deleting server %s: %w", serverID, stopErr)
	}

	unlock = s.lockServer(serverID)
	srv, err = s.findServerRecord(serverID)
	if err != nil {
		unlock()
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	proxies, err = s.listProxyRecords(serverID)
	if err != nil {
		unlock()
		return err
	}
	visitors, err = s.listVisitorRecords(serverID)
	if err != nil {
		unlock()
		return err
	}
	if payload != nil {
		curFP, fpErr := computeFingerprintsFromRecords(srv, proxies, visitors)
		if fpErr != nil {
			unlock()
			return fpErr
		}
		if curFP.Desired != payload.Expected.Desired || curFP.Applied != payload.Expected.Applied {
			unlock()
			return fmt.Errorf("%w: server %s changed while stopping", ErrPlanDrifted, serverID)
		}
	}
	if err := s.checkServerDeleteAllowed(ctx, serverID, proxies); err != nil {
		unlock()
		return err
	}
	if s.engine.IsRunning(serverID) || s.engine.IsSupervised(serverID) {
		unlock()
		return fmt.Errorf("%w: frpc was restarted concurrently", ErrConflict)
	}

	s.ensureBaselineSnapshot(ctx, actor, serverID, before)
	prevIPs := decodeStringSlice(srv, "resolved_ips")
	serverName := srv.GetString("name")
	srvSecrets, secErr := collectServerSecretIDs(srv, proxies, visitors)
	if secErr != nil {
		unlock()
		return secErr
	}
	secretIDs := dedupeNonEmpty(append(srvSecrets, collectManualStateSecretIDs(before)...))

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
		return txApp.Delete(srv)
	}); err != nil {
		unlock()
		return fmt.Errorf("delete frp server %s in apply: %w", serverID, err)
	}

	if payload != nil {
		payload.mu.Lock()
		payload.DBCommitted = true
		payload.mu.Unlock()
	}
	s.clearLastTargetIP(serverID)
	if s.mihomoManaged != nil {
		if _, err := s.mihomoManaged.OwnerSync(ctx, SystemActorTunnel, ownerKeyForServer(serverID), nil); err != nil {
			s.logger.Warn("clear mihomo TUN exclude for deleted frp server failed", "server_id", serverID, "error", err)
		}
	}
	unlock()

	if hook := s.getAfterManualApplyDBHook(); hook != nil {
		hook(serverID)
	}
	if hook := s.getBeforeManualApplyReloadHook(); hook != nil {
		if hookErr := hook(serverID); hookErr != nil {
			return hookErr
		}
	}

	_ = s.engine.Stop(serverID)
	if cleanErr := s.engine.CleanupServerDir(serverID); cleanErr != nil {
		s.logger.Warn("cleanup frpc certificate directory for deleted server failed", "server_id", serverID, "error", cleanErr)
	}
	s.engine.MarkServerDeleted(serverID)
	if len(prevIPs) > 0 {
		s.handoffSharedIPs(ctx, serverID, prevIPs)
	}
	if len(secretIDs) > 0 {
		if payload != nil && payload.DeferredSecrets != nil && payload.DeferredSecretsMu != nil {
			payload.DeferredSecretsMu.Lock()
			*payload.DeferredSecrets = append(*payload.DeferredSecrets, secretIDs...)
			payload.DeferredSecretsMu.Unlock()
		} else {
			s.cleanupUnreferencedSecrets(ctx, actor, ip, secretIDs)
		}
	}

	appliedNow := time.Now().UTC()
	snap, snapCreated, snapErr := s.saveServerSnapshot(ctx, actor, serverID, ServerSnapshotContent{
		Server:   nil,
		Proxies:  []ManualProxySnapshotEntry{},
		Visitors: []ManualVisitorSnapshotEntry{},
	}, &appliedNow, fmt.Sprintf("deleted server %s", serverName))
	if snapErr != nil {
		s.logger.Warn("failed to save post-delete frp server snapshot", "server_id", serverID, "error", snapErr)
		reconcile.AddStepWarningCode(ctx, WarnSnapshotSaveFailed, map[string]any{
			"server_id": serverID,
			"error":     redact.TextWithKey(nil, snapErr.Error()),
		})
	} else if snap != nil {
		reconcile.SetStepDetail(ctx, "snapshot_id", snap.ID)
		if payload != nil {
			if snapCreated {
				payload.mu.Lock()
				payload.AppliedSnapshotID = snap.ID
				payload.mu.Unlock()
			}
			if payload.SnapshotIDs != nil && payload.SnapshotMu != nil {
				payload.SnapshotMu.Lock()
				payload.SnapshotIDs[serverID] = snap.ID
				payload.SnapshotMu.Unlock()
			}
		}
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.plan.apply_server",
		Target: serverID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":    serverName,
			"op":      reconcile.OpDelete,
			"proxies": len(proxies),
		},
		IP: ip,
	})
	return nil
}

func (s *Service) applyManualServerUpsert(
	ctx context.Context,
	actor, ip, serverID string,
	before, after *ManualServerChangeState,
	payload *manualPlanStepPayload,
) error {
	if after.Server == nil {
		return fmt.Errorf("%w: missing server config in apply", ErrInvalidInput)
	}

	unlock := s.lockServer(serverID)
	srv, err := s.findServerRecord(serverID)
	if err != nil {
		unlock()
		return err
	}
	proxies, err := s.listProxyRecords(serverID)
	if err != nil {
		unlock()
		return err
	}
	visitors, err := s.listVisitorRecords(serverID)
	if err != nil {
		unlock()
		return err
	}
	// 幂等判定：若当前数据库中的已发布状态已与 After 一致，则视为已应用并直接返回 nil。
	if alreadyApplied, mErr := manualServerAppliedMatchesState(srv, proxies, visitors, after); mErr != nil {
		unlock()
		return mErr
	} else if alreadyApplied {
		unlock()
		return nil
	}
	if payload != nil {
		curFP, fpErr := computeFingerprintsFromRecords(srv, proxies, visitors)
		if fpErr != nil {
			unlock()
			return fpErr
		}
		if curFP.Desired != payload.Expected.Desired || curFP.Applied != payload.Expected.Applied {
			unlock()
			return fmt.Errorf("%w: server %s changed before apply", ErrPlanDrifted, serverID)
		}
	}
	if err := s.validateServerDesiredState(ctx, s.app, srv, proxies, visitors, map[string]bool{serverID: true}); err != nil {
		unlock()
		return err
	}

	wasRunning := s.engine.IsRunning(serverID)
	wasSupervised := s.engine.IsSupervised(serverID)
	prevAppliedSrv, err := decodeAppliedServer(srv)
	if err != nil {
		unlock()
		return err
	}
	prevEnabled := prevAppliedSrv != nil && prevAppliedSrv.Enabled
	prevAutoStart := prevAppliedSrv != nil && prevAppliedSrv.AutoStart
	prevAddr := ""
	if prevAppliedSrv != nil {
		prevAddr = strings.TrimSpace(prevAppliedSrv.ServerAddr)
	}
	prevIPs := decodeStringSlice(srv, "resolved_ips")
	prevStatus := srv.GetString("status")
	desiredSrv := desiredServerConfigFromRecord(srv)
	addrChanged := !strings.EqualFold(prevAddr, desiredSrv.ServerAddr)

	// 预先序列化并校验所有 applied JSON 大小，与 PocketBase Save 的 MaxSize 保持一致。
	srvAppliedJSON, err := encodeAppliedJSON(desiredSrv)
	if err != nil {
		unlock()
		return err
	}
	proxyAppliedJSONByID := make(map[string]string, len(proxies))
	for _, p := range proxies {
		if strings.TrimSpace(p.GetString("owned_by")) != "" || p.GetBool("pending_delete") {
			continue
		}
		pj, pErr := encodeAppliedJSON(desiredProxyConfigFromRecord(p))
		if pErr != nil {
			unlock()
			return fmt.Errorf("proxy %q: %w", p.GetString("name"), pErr)
		}
		proxyAppliedJSONByID[p.Id] = pj
	}
	visitorAppliedJSONByID := make(map[string]string, len(visitors))
	for _, v := range visitors {
		if v.GetBool("pending_delete") {
			continue
		}
		vj, vErr := encodeAppliedJSON(desiredVisitorConfigFromRecord(v))
		if vErr != nil {
			unlock()
			return fmt.Errorf("visitor %q: %w", v.GetString("name"), vErr)
		}
		visitorAppliedJSONByID[v.Id] = vj
	}

	if payload != nil {
		payload.mu.Lock()
		payload.WasRunning = wasRunning
		payload.WasSupervised = wasSupervised
		payload.PrevResolvedIPs = append([]string(nil), prevIPs...)
		payload.mu.Unlock()
	}

	s.ensureBaselineSnapshot(ctx, actor, serverID, before)
	beforeSecrets := collectManualStateSecretIDs(before)

	var snapshotProxies []ManualProxySnapshotEntry
	var snapshotVisitors []ManualVisitorSnapshotEntry
	visitorNameByID := make(map[string]string, len(visitors))
	for _, v := range visitors {
		if !v.GetBool("pending_delete") {
			visitorNameByID[v.Id] = strings.TrimSpace(v.GetString("name"))
		}
	}

	// 单事务原子写入该服务器全部手动行的 applied 并物理删除 pending_delete 行（绝不触碰 owned 代理）。
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		for _, v := range visitors {
			if v.GetBool("pending_delete") {
				if err := txApp.Delete(v); err != nil {
					return err
				}
			}
		}
		for _, p := range proxies {
			if strings.TrimSpace(p.GetString("owned_by")) != "" {
				continue
			}
			if p.GetBool("pending_delete") {
				if err := txApp.Delete(p); err != nil {
					return err
				}
			}
		}

		srvCols := map[string]any{
			"applied":        srvAppliedJSON,
			"pending_delete": false,
		}
		if addrChanged {
			srvCols["resolved_ips"] = "[]"
			srvCols["resolved_at"] = ""
		}
		if err := updateServerColsTx(txApp, serverID, srvCols); err != nil {
			return err
		}

		for _, p := range proxies {
			if strings.TrimSpace(p.GetString("owned_by")) != "" || p.GetBool("pending_delete") {
				continue
			}
			dp := desiredProxyConfigFromRecord(p)
			pCols := map[string]any{
				"applied":        proxyAppliedJSONByID[p.Id],
				"pending_delete": false,
			}
			if !dp.Enabled {
				pCols["boot_status"] = "offline"
				pCols["last_error"] = ""
			}
			if err := updateProxyColsTx(txApp, p.Id, pCols); err != nil {
				return err
			}
			snapshotProxies = append(snapshotProxies, ManualProxySnapshotEntry{
				ID:     p.Id,
				Config: dp,
			})
		}

		for _, v := range visitors {
			if v.GetBool("pending_delete") {
				continue
			}
			dv := desiredVisitorConfigFromRecord(v)
			if err := applyVisitorColsTx(txApp, v.Id, map[string]any{
				"applied":        visitorAppliedJSONByID[v.Id],
				"pending_delete": false,
			}); err != nil {
				return err
			}
			snapshotVisitors = append(snapshotVisitors, ManualVisitorSnapshotEntry{
				ID:             v.Id,
				Config:         dv,
				FallbackToName: visitorNameByID[dv.FallbackTo],
			})
		}
		return nil
	}); err != nil {
		unlock()
		return fmt.Errorf("apply frp server %s changes in transaction: %w", serverID, err)
	}

	if payload != nil {
		payload.mu.Lock()
		payload.DBCommitted = true
		payload.mu.Unlock()
	}

	var droppedForHandoff []string
	if !desiredSrv.Enabled {
		if prevEnabled || len(prevIPs) > 0 {
			droppedForHandoff = s.syncServerTUNExcludeOwnedLocked(ctx, serverID, desiredSrv.Name, desiredSrv.ServerAddr, false, nil, prevIPs)
		}
	}
	unlock()

	if hook := s.getAfterManualApplyDBHook(); hook != nil {
		hook(serverID)
	}
	if hook := s.getBeforeManualApplyReloadHook(); hook != nil {
		if hookErr := hook(serverID); hookErr != nil {
			return hookErr
		}
	}

	// 锁外同步运行时引擎、DNS 解析与 TUN 排除。
	if !desiredSrv.Enabled {
		_ = s.engine.Stop(serverID)
		s.clearLastTargetIP(serverID)
		if len(droppedForHandoff) > 0 {
			s.handoffSharedIPs(ctx, serverID, droppedForHandoff)
		}
	} else {
		if !desiredSrv.AutoStart {
			s.engine.CancelSupervision(serverID)
		} else if wasRunning || (!prevAutoStart && prevStatus == string(frpengine.ServerStateError)) {
			s.engine.EnsureSupervised(serverID)
		}
		if addrChanged {
			s.clearLastTargetIP(serverID)
		}
		switch {
		case addrChanged || !prevEnabled || len(prevIPs) == 0:
			resErr := s.refreshSingleServerByID(ctx, serverID, prevIPs)
			if resErr != nil && addrChanged {
				u2 := s.lockServer(serverID)
				var dropped []string
				if cur, cerr := s.app.FindRecordById(collections.CollectionFRPServers, serverID); cerr == nil {
					if curApplied, aErr := decodeAppliedServer(cur); aErr == nil && curApplied != nil && strings.EqualFold(curApplied.ServerAddr, desiredSrv.ServerAddr) {
						dropped = s.syncServerTUNExcludeOwnedLocked(ctx, serverID, curApplied.Name, desiredSrv.ServerAddr, false, nil, prevIPs)
					}
				}
				u2()
				if len(dropped) > 0 {
					s.handoffSharedIPs(ctx, serverID, dropped)
				}
				if desiredSrv.AutoStart && (wasRunning || wasSupervised) {
					_ = s.engine.StopInstance(serverID)
					u3 := s.lockServer(serverID)
					if cur, cerr := s.app.FindRecordById(collections.CollectionFRPServers, serverID); cerr == nil {
						if curApplied, aErr := decodeAppliedServer(cur); aErr == nil && curApplied != nil &&
							strings.EqualFold(curApplied.ServerAddr, desiredSrv.ServerAddr) &&
							!s.engine.IsRunning(serverID) {
							s.OnServerState(serverID, frpengine.ServerStateError, "", resErr.Error())
						}
					}
					u3()
					s.engine.EnsureSupervised(serverID)
				} else {
					_ = s.engine.Stop(serverID)
				}
			} else if resErr == nil {
				if s.engine.IsRunning(serverID) {
					if err := s.engine.Reconcile(serverID); err != nil {
						return fmt.Errorf("reload running frpc %s: %w", serverID, err)
					}
				} else if s.engine.IsSupervised(serverID) {
					s.engine.WakeSupervisor(serverID)
				}
			}
		default:
			if s.engine.IsRunning(serverID) {
				if err := s.engine.Reconcile(serverID); err != nil {
					return fmt.Errorf("reload running frpc %s: %w", serverID, err)
				}
			} else if s.engine.IsSupervised(serverID) {
				s.engine.WakeSupervisor(serverID)
			}
		}
	}

	// 收集已解除引用的旧密钥，统一推迟到整个 Plan 成功后再清理。
	afterSecrets := toStringSet(collectManualStateSecretIDs(after))
	var detached []string
	for _, oldID := range beforeSecrets {
		if _, kept := afterSecrets[oldID]; !kept {
			detached = append(detached, oldID)
		}
	}
	if len(detached) > 0 {
		if payload != nil && payload.DeferredSecrets != nil && payload.DeferredSecretsMu != nil {
			payload.DeferredSecretsMu.Lock()
			*payload.DeferredSecrets = append(*payload.DeferredSecrets, detached...)
			payload.DeferredSecretsMu.Unlock()
		} else {
			s.cleanupUnreferencedSecrets(ctx, actor, ip, detached)
		}
	}

	appliedNow := time.Now().UTC()
	desiredSrvCopy := desiredSrv
	snap, snapCreated, snapErr := s.saveServerSnapshot(ctx, actor, serverID, ServerSnapshotContent{
		Server:   &desiredSrvCopy,
		Proxies:  snapshotProxies,
		Visitors: snapshotVisitors,
	}, &appliedNow, fmt.Sprintf("applied (%d proxies, %d visitors)", len(snapshotProxies), len(snapshotVisitors)))
	if snapErr != nil {
		s.logger.Warn("failed to save post-apply frp server snapshot", "server_id", serverID, "error", snapErr)
		reconcile.AddStepWarningCode(ctx, WarnSnapshotSaveFailed, map[string]any{
			"server_id": serverID,
			"error":     redact.TextWithKey(nil, snapErr.Error()),
		})
	} else if snap != nil {
		reconcile.SetStepDetail(ctx, "snapshot_id", snap.ID)
		if payload != nil {
			if snapCreated {
				payload.mu.Lock()
				payload.AppliedSnapshotID = snap.ID
				payload.mu.Unlock()
			}
			if payload.SnapshotIDs != nil && payload.SnapshotMu != nil {
				payload.SnapshotMu.Lock()
				payload.SnapshotIDs[serverID] = snap.ID
				payload.SnapshotMu.Unlock()
			}
		}
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.plan.apply_server",
		Target: serverID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":     desiredSrv.Name,
			"enabled":  desiredSrv.Enabled,
			"proxies":  len(snapshotProxies),
			"visitors": len(snapshotVisitors),
		},
		IP: ip,
	})
	return nil
}

func (s *Service) revertManualServerChange(ctx context.Context, c reconcile.Change, before *ManualServerChangeState) error {
	payload, _ := c.Payload[tunnelManualPayloadKey].(*manualPlanStepPayload)
	effectiveBefore := before
	if payload != nil {
		payload.mu.Lock()
		committed := payload.DBCommitted
		if payload.RevertBefore != nil {
			effectiveBefore = payload.RevertBefore
		}
		payload.mu.Unlock()
		if !committed {
			return nil
		}
	}
	if effectiveBefore == nil || strings.TrimSpace(effectiveBefore.ServerID) == "" {
		return nil
	}

	serverID := strings.TrimSpace(effectiveBefore.ServerID)
	actor := SystemActorTunnel
	ip := ""
	wasRunning := false
	wasSupervised := false
	var prevResolvedIPs []string
	var appliedSnapID string
	if payload != nil {
		payload.mu.Lock()
		if strings.TrimSpace(payload.Actor) != "" {
			actor = payload.Actor
		}
		ip = payload.IP
		wasRunning = payload.WasRunning
		wasSupervised = payload.WasSupervised
		prevResolvedIPs = append([]string(nil), payload.PrevResolvedIPs...)
		appliedSnapID = payload.AppliedSnapshotID
		payload.AppliedSnapshotID = ""
		payload.mu.Unlock()
	}

	if hook := s.getBeforeManualRevertHook(); hook != nil {
		if err := hook(serverID); err != nil {
			return err
		}
	}

	unlock := s.lockServer(serverID)
	var curResolvedIPs []string
	if existingSrv, err := s.findServerRecord(serverID); err == nil && existingSrv != nil {
		curResolvedIPs = decodeStringSlice(existingSrv, "resolved_ips")
	}
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		// 1. 恢复服务器记录（若此前被删除则按原 ID 重建，并还原 applied 与 pending_delete）。
		srvCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPServers)
		if err != nil {
			return err
		}
		srvAppliedJSON := ""
		if effectiveBefore.Server != nil {
			encoded, encErr := encodeAppliedJSON(normalizeAppliedServer(*effectiveBefore.Server))
			if encErr != nil {
				return encErr
			}
			srvAppliedJSON = encoded
		}
		_, fErr := txApp.FindRecordById(collections.CollectionFRPServers, serverID)
		if fErr != nil {
			desiredSrv := effectiveBefore.DesiredServer
			if desiredSrv == nil {
				desiredSrv = effectiveBefore.Server
			}
			if desiredSrv == nil {
				return fmt.Errorf("cannot recreate server %s during revert: missing server state", serverID)
			}
			norm := normalizeAppliedServer(*desiredSrv)
			rec := core.NewRecord(srvCol)
			rec.Id = serverID
			applyServerFields(rec, appliedServerToInput(norm), norm.Enabled, norm.AutoStart)
			rec.Set("status", string(frpengine.ServerStateStopped))
			rec.Set("last_error", "")
			rec.Set("resolved_ips", mustJSON(nonNilStrings(prevResolvedIPs)))
			rec.Set("resolved_at", "")
			rec.Set("bound_local_ip", "")
			rec.Set("applied", srvAppliedJSON)
			rec.Set("pending_delete", effectiveBefore.ServerPendingDelete)
			if err := txApp.Save(rec); err != nil {
				return fmt.Errorf("recreate frp server %s during revert: %w", serverID, err)
			}
		} else {
			cols := map[string]any{
				"applied":        srvAppliedJSON,
				"pending_delete": effectiveBefore.ServerPendingDelete,
			}
			if len(prevResolvedIPs) > 0 {
				cols["resolved_ips"] = mustJSON(prevResolvedIPs)
			} else {
				cols["resolved_ips"] = "[]"
				cols["resolved_at"] = ""
				cols["bound_local_ip"] = ""
			}
			if err := updateServerColsTx(txApp, serverID, cols); err != nil {
				return fmt.Errorf("restore frp server %s applied during revert: %w", serverID, err)
			}
		}

		// 2. 恢复手动代理（不触碰任何 owned_by != "" 代理）。
		pxyCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPProxies)
		if err != nil {
			return err
		}
		for _, entry := range effectiveBefore.Proxies {
			appliedJSON := ""
			if !entry.Unpublished {
				encoded, encErr := encodeAppliedJSON(normalizeAppliedProxy(entry.Config))
				if encErr != nil {
					return encErr
				}
				appliedJSON = encoded
			}
			existing, fErr := txApp.FindRecordById(collections.CollectionFRPProxies, entry.ID)
			if fErr != nil {
				rec := core.NewRecord(pxyCol)
				rec.Id = entry.ID
				rec.Set("server", serverID)
				desired := entry.Config
				if entry.DesiredConfig != nil {
					desired = *entry.DesiredConfig
				}
				norm := normalizeAppliedProxy(desired)
				applyProxyFields(rec, appliedProxyToInput(norm), norm.Enabled)
				rec.Set("boot_status", "offline")
				rec.Set("last_error", "")
				rec.Set("owned_by", "")
				rec.Set("applied", appliedJSON)
				rec.Set("pending_delete", entry.PendingDelete)
				if err := txApp.Save(rec); err != nil {
					return fmt.Errorf("recreate frp proxy %s during revert: %w", entry.ID, err)
				}
			} else if strings.TrimSpace(existing.GetString("owned_by")) == "" {
				if err := updateProxyColsTx(txApp, existing.Id, map[string]any{
					"applied":        appliedJSON,
					"pending_delete": entry.PendingDelete,
				}); err != nil {
					return fmt.Errorf("restore frp proxy %s applied during revert: %w", entry.ID, err)
				}
			}
		}

		// 3. 恢复访问者：先写入所有访问者记录，再统一回填 fallback_to（普通文本字段，避免相互引用时的写入顺序依赖）。
		visCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
		if err != nil {
			return err
		}
		var restoreFallbacks []struct {
			id         string
			fallbackTo string
		}
		for _, entry := range effectiveBefore.Visitors {
			appliedJSON := ""
			if !entry.Unpublished {
				encoded, encErr := encodeAppliedJSON(normalizeAppliedVisitor(entry.Config))
				if encErr != nil {
					return encErr
				}
				appliedJSON = encoded
			}
			existing, fErr := txApp.FindRecordById(collections.CollectionFRPVisitors, entry.ID)
			if fErr != nil {
				rec := core.NewRecord(visCol)
				rec.Id = entry.ID
				rec.Set("server", serverID)
				desired := entry.Config
				if entry.DesiredConfig != nil {
					desired = *entry.DesiredConfig
				}
				norm := normalizeAppliedVisitor(desired)
				origFB := norm.FallbackTo
				norm.FallbackTo = ""
				applyVisitorFields(rec, appliedVisitorToInput(norm), norm.Enabled)
				rec.Set("applied", appliedJSON)
				rec.Set("pending_delete", entry.PendingDelete)
				if err := txApp.Save(rec); err != nil {
					return fmt.Errorf("recreate frp visitor %s during revert: %w", entry.ID, err)
				}
				if origFB != "" {
					restoreFallbacks = append(restoreFallbacks, struct {
						id         string
						fallbackTo string
					}{id: entry.ID, fallbackTo: origFB})
				}
			} else {
				if err := applyVisitorColsTx(txApp, existing.Id, map[string]any{
					"applied":        appliedJSON,
					"pending_delete": entry.PendingDelete,
				}); err != nil {
					return fmt.Errorf("restore frp visitor %s applied during revert: %w", entry.ID, err)
				}
			}
		}
		for _, fb := range restoreFallbacks {
			if err := applyVisitorColsTx(txApp, fb.id, map[string]any{"fallback_to": fb.fallbackTo}); err != nil {
				return fmt.Errorf("restore frp visitor %s fallback_to during revert: %w", fb.id, err)
			}
		}
		return nil
	}); err != nil {
		unlock()
		return err
	}

	var droppedForHandoff []string
	if effectiveBefore.Server == nil || !effectiveBefore.Server.Enabled {
		droppedForHandoff = s.syncServerTUNExcludeOwnedLocked(ctx, serverID, "", "", false, nil, curResolvedIPs)
	} else {
		droppedForHandoff = s.syncServerTUNExcludeOwnedLocked(ctx, serverID, effectiveBefore.Server.Name, effectiveBefore.Server.ServerAddr, true, prevResolvedIPs, curResolvedIPs)
	}
	unlock()
	if len(droppedForHandoff) > 0 {
		s.handoffSharedIPs(ctx, serverID, droppedForHandoff)
	}

	// 仅删除确系本步新建的 applied 快照（校验归属 module 与 target），避免误删去重命中的既有历史快照。
	if appliedSnapID != "" && s.snapshots != nil {
		if delErr := s.snapshots.Delete(ctx, ModuleName, serverTarget(serverID), appliedSnapID); delErr != nil && s.logger != nil {
			s.logger.Warn("failed to delete rolled-back frp applied snapshot", "server_id", serverID, "snapshot_id", appliedSnapID, "error", delErr)
		}
		if payload != nil && payload.SnapshotIDs != nil && payload.SnapshotMu != nil {
			payload.SnapshotMu.Lock()
			if payload.SnapshotIDs[serverID] == appliedSnapID {
				delete(payload.SnapshotIDs, serverID)
			}
			payload.SnapshotMu.Unlock()
		}
	}

	// 锁外将 frpc 引擎恢复至 Before 状态。
	if effectiveBefore.Server == nil || !effectiveBefore.Server.Enabled {
		_ = s.engine.Stop(serverID)
		s.clearLastTargetIP(serverID)
	} else {
		if s.engine.IsRunning(serverID) {
			if err := s.engine.Reconcile(serverID); err != nil {
				return fmt.Errorf("reconcile frpc %s back to before state: %w", serverID, err)
			}
		} else if wasRunning {
			if err := s.engine.Start(serverID); err != nil {
				return fmt.Errorf("restart frpc %s during revert: %w", serverID, err)
			}
		}
		if wasSupervised && effectiveBefore.Server.AutoStart {
			s.engine.EnsureSupervised(serverID)
		}
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.plan.revert_server",
		Target: serverID,
		Result: audit.ResultOK,
		IP:     ip,
	})
	return nil
}

// -----------------------------------------------------------------------------
// 测试同步/故障注入钩子（用于确定性并发测试与失败回滚测试）
// -----------------------------------------------------------------------------

// SetBeforeManualApplyLockHookForTest 仅供并发测试在手动服务器 Apply 获取 serverLock 前注入同步点。
func (s *Service) SetBeforeManualApplyLockHookForTest(fn func(serverID string)) {
	s.testHooksMu.Lock()
	s.beforeManualApplyLockHook = fn
	s.testHooksMu.Unlock()
}

// SetAfterManualApplyDBHookForTest 仅供并发测试在手动服务器 Apply 提交数据库事务并释放锁后、热加载前注入同步点。
func (s *Service) SetAfterManualApplyDBHookForTest(fn func(serverID string)) {
	s.testHooksMu.Lock()
	s.afterManualApplyDBHook = fn
	s.testHooksMu.Unlock()
}

// SetBeforeManualApplyReloadHookForTest 仅供测试在手动服务器 Apply 提交数据库事务后、热加载前注入故障以验证逆序回滚。
func (s *Service) SetBeforeManualApplyReloadHookForTest(fn func(serverID string) error) {
	s.testHooksMu.Lock()
	s.beforeManualApplyReloadHook = fn
	s.testHooksMu.Unlock()
}

// SetBeforeOwnedUpsertLockHookForTest 仅供并发测试在 Exposure owned 代理写入获取 serverLock 前注入同步点。
func (s *Service) SetBeforeOwnedUpsertLockHookForTest(fn func(serverID string)) {
	s.testHooksMu.Lock()
	s.beforeOwnedUpsertLockHook = fn
	s.testHooksMu.Unlock()
}

// SetBeforeAgentSyncScanHookForTest 仅供并发测试在 OnAgentFRPSConfigApplied 查询 frp_servers 表前注入同步点。
func (s *Service) SetBeforeAgentSyncScanHookForTest(fn func(agentID string)) {
	s.testHooksMu.Lock()
	s.beforeAgentSyncScanHook = fn
	s.testHooksMu.Unlock()
}

// SetOnAgentSyncLockContendedHookForTest 仅供并发测试观察同 Agent 并发热同步进入按 agentID 串行锁等待。
func (s *Service) SetOnAgentSyncLockContendedHookForTest(fn func(agentID string)) {
	s.testHooksMu.Lock()
	s.onAgentSyncLockContendedHook = fn
	s.testHooksMu.Unlock()
}

func (s *Service) getBeforeAgentSyncScanHook() func(agentID string) {
	s.testHooksMu.RLock()
	defer s.testHooksMu.RUnlock()
	return s.beforeAgentSyncScanHook
}

func (s *Service) getOnAgentSyncLockContendedHook() func(agentID string) {
	s.testHooksMu.RLock()
	defer s.testHooksMu.RUnlock()
	return s.onAgentSyncLockContendedHook
}

func (s *Service) getBeforeManualApplyLockHook() func(serverID string) {
	s.testHooksMu.RLock()
	defer s.testHooksMu.RUnlock()
	return s.beforeManualApplyLockHook
}

func (s *Service) getAfterManualApplyDBHook() func(serverID string) {
	s.testHooksMu.RLock()
	defer s.testHooksMu.RUnlock()
	return s.afterManualApplyDBHook
}

// SetBeforeManualRevertHookForTest 仅供测试在手动服务器 Revert 阶段注入故障以验证回滚失败处理与错误脱敏。
func (s *Service) SetBeforeManualRevertHookForTest(fn func(serverID string) error) {
	s.testHooksMu.Lock()
	s.beforeManualRevertHook = fn
	s.testHooksMu.Unlock()
}

func (s *Service) getBeforeManualRevertHook() func(serverID string) error {
	s.testHooksMu.RLock()
	fn := s.beforeManualRevertHook
	s.testHooksMu.RUnlock()
	return fn
}

func (s *Service) getBeforeManualApplyReloadHook() func(serverID string) error {
	s.testHooksMu.RLock()
	defer s.testHooksMu.RUnlock()
	return s.beforeManualApplyReloadHook
}

func (s *Service) getBeforeOwnedUpsertLockHook() func(serverID string) {
	s.testHooksMu.RLock()
	defer s.testHooksMu.RUnlock()
	return s.beforeOwnedUpsertLockHook
}
