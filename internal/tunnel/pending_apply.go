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

type manualDeleteCommitResult struct {
	alreadyDeleted bool
	prevIPs        []string
	serverName     string
	secretIDs      []string
	proxyCount     int
}

func (s *Service) applyManualServerDelete(
	ctx context.Context,
	actor, ip, serverID string,
	before, _ *ManualServerChangeState,
	payload *manualPlanStepPayload,
) error {
	alreadyDeleted, err := s.preflightManualServerDeleteLocked(ctx, serverID, payload)
	if err != nil || alreadyDeleted {
		return err
	}

	if stopErr := s.engine.Stop(serverID); stopErr != nil {
		return fmt.Errorf("stop frpc before deleting server %s: %w", serverID, stopErr)
	}

	committed, err := s.commitManualServerDeleteLocked(ctx, actor, serverID, before, payload)
	if err != nil || committed.alreadyDeleted {
		return err
	}

	if hook := s.getAfterManualApplyDBHook(); hook != nil {
		hook(serverID)
	}
	if hook := s.getBeforeManualApplyReloadHook(); hook != nil {
		if hookErr := hook(serverID); hookErr != nil {
			return hookErr
		}
	}

	s.finalizeManualServerDelete(ctx, actor, ip, serverID, payload, committed)
	return nil
}

func (s *Service) preflightManualServerDeleteLocked(ctx context.Context, serverID string, payload *manualPlanStepPayload) (bool, error) {
	unlock := s.lockServer(serverID)
	defer unlock()

	srv, err := s.findServerRecord(serverID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// 目标服务器已被删除：幂等视为成功。
			return true, nil
		}
		return false, err
	}
	proxies, err := s.listProxyRecords(serverID)
	if err != nil {
		return false, err
	}
	visitors, err := s.listVisitorRecords(serverID)
	if err != nil {
		return false, err
	}
	if payload != nil {
		curFP, fpErr := computeFingerprintsFromRecords(srv, proxies, visitors)
		if fpErr != nil {
			return false, fpErr
		}
		if curFP.Desired != payload.Expected.Desired || curFP.Applied != payload.Expected.Applied {
			return false, fmt.Errorf("%w: server %s changed before apply", ErrPlanDrifted, serverID)
		}
		payload.mu.Lock()
		payload.WasRunning = s.engine.IsRunning(serverID)
		payload.WasSupervised = s.engine.IsSupervised(serverID)
		payload.PrevResolvedIPs = decodeStringSlice(srv, "resolved_ips")
		payload.mu.Unlock()
	}
	if err := s.checkServerDeleteAllowed(ctx, serverID, proxies); err != nil {
		return false, err
	}
	return false, nil
}

func (s *Service) commitManualServerDeleteLocked(
	ctx context.Context,
	actor, serverID string,
	before *ManualServerChangeState,
	payload *manualPlanStepPayload,
) (manualDeleteCommitResult, error) {
	unlock := s.lockServer(serverID)
	defer unlock()

	srv, err := s.findServerRecord(serverID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return manualDeleteCommitResult{alreadyDeleted: true}, nil
		}
		return manualDeleteCommitResult{}, err
	}
	proxies, err := s.listProxyRecords(serverID)
	if err != nil {
		return manualDeleteCommitResult{}, err
	}
	visitors, err := s.listVisitorRecords(serverID)
	if err != nil {
		return manualDeleteCommitResult{}, err
	}
	if payload != nil {
		curFP, fpErr := computeFingerprintsFromRecords(srv, proxies, visitors)
		if fpErr != nil {
			return manualDeleteCommitResult{}, fpErr
		}
		if curFP.Desired != payload.Expected.Desired || curFP.Applied != payload.Expected.Applied {
			return manualDeleteCommitResult{}, fmt.Errorf("%w: server %s changed while stopping", ErrPlanDrifted, serverID)
		}
	}
	if err := s.checkServerDeleteAllowed(ctx, serverID, proxies); err != nil {
		return manualDeleteCommitResult{}, err
	}
	if s.engine.IsRunning(serverID) || s.engine.IsSupervised(serverID) {
		return manualDeleteCommitResult{}, fmt.Errorf("%w: frpc was restarted concurrently", ErrConflict)
	}

	s.ensureBaselineSnapshot(ctx, actor, serverID, before)
	prevIPs := decodeStringSlice(srv, "resolved_ips")
	serverName := srv.GetString("name")
	srvSecrets, secErr := collectServerSecretIDs(srv, proxies, visitors)
	if secErr != nil {
		return manualDeleteCommitResult{}, secErr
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
		return manualDeleteCommitResult{}, fmt.Errorf("delete frp server %s in apply: %w", serverID, err)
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

	return manualDeleteCommitResult{
		prevIPs:    prevIPs,
		serverName: serverName,
		secretIDs:  secretIDs,
		proxyCount: len(proxies),
	}, nil
}

func (s *Service) finalizeManualServerDelete(
	ctx context.Context,
	actor, ip, serverID string,
	payload *manualPlanStepPayload,
	committed manualDeleteCommitResult,
) {
	_ = s.engine.Stop(serverID)
	if cleanErr := s.engine.CleanupServerDir(serverID); cleanErr != nil {
		s.logger.Warn("cleanup frpc certificate directory for deleted server failed", "server_id", serverID, "error", cleanErr)
	}
	s.engine.MarkServerDeleted(serverID)
	if len(committed.prevIPs) > 0 {
		s.handoffSharedIPs(ctx, serverID, committed.prevIPs)
	}
	s.deferOrCleanupManualSecrets(ctx, actor, ip, payload, committed.secretIDs)

	s.recordManualApplySnapshot(ctx, actor, serverID, payload, ServerSnapshotContent{
		Server:   nil,
		Proxies:  []ManualProxySnapshotEntry{},
		Visitors: []ManualVisitorSnapshotEntry{},
	}, fmt.Sprintf("deleted server %s", committed.serverName), "failed to save post-delete frp server snapshot")

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.plan.apply_server",
		Target: serverID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":    committed.serverName,
			"op":      reconcile.OpDelete,
			"proxies": committed.proxyCount,
		},
		IP: ip,
	})
}

func (s *Service) deferOrCleanupManualSecrets(ctx context.Context, actor, ip string, payload *manualPlanStepPayload, secretIDs []string) {
	if len(secretIDs) == 0 {
		return
	}
	if payload != nil && payload.DeferredSecrets != nil && payload.DeferredSecretsMu != nil {
		payload.DeferredSecretsMu.Lock()
		*payload.DeferredSecrets = append(*payload.DeferredSecrets, secretIDs...)
		payload.DeferredSecretsMu.Unlock()
		return
	}
	s.cleanupUnreferencedSecrets(ctx, actor, ip, secretIDs)
}

func (s *Service) recordManualApplySnapshot(
	ctx context.Context,
	actor, serverID string,
	payload *manualPlanStepPayload,
	content ServerSnapshotContent,
	note, errLogMsg string,
) {
	appliedNow := time.Now().UTC()
	snap, snapCreated, snapErr := s.saveServerSnapshot(ctx, actor, serverID, content, &appliedNow, note)
	if snapErr != nil {
		s.logger.Warn(errLogMsg, "server_id", serverID, "error", snapErr)
		reconcile.AddStepWarningCode(ctx, WarnSnapshotSaveFailed, map[string]any{
			"server_id": serverID,
			"error":     redact.TextWithKey(nil, snapErr.Error()),
		})
		return
	}
	if snap == nil {
		return
	}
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
