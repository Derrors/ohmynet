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

type manualUpsertPrepared struct {
	wasRunning             bool
	wasSupervised          bool
	prevEnabled            bool
	prevAutoStart          bool
	prevIPs                []string
	prevStatus             string
	desiredSrv             AppliedServerConfig
	addrChanged            bool
	srvAppliedJSON         string
	proxyAppliedJSONByID   map[string]string
	visitorAppliedJSONByID map[string]string
	visitorNameByID        map[string]string
}

type manualUpsertCommitResult struct {
	alreadyApplied    bool
	wasRunning        bool
	wasSupervised     bool
	prevEnabled       bool
	prevAutoStart     bool
	prevIPs           []string
	prevStatus        string
	desiredSrv        AppliedServerConfig
	addrChanged       bool
	beforeSecrets     []string
	snapshotProxies   []ManualProxySnapshotEntry
	snapshotVisitors  []ManualVisitorSnapshotEntry
	droppedForHandoff []string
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

	committed, err := s.commitManualServerUpsertLocked(ctx, actor, serverID, before, after, payload)
	if err != nil || committed.alreadyApplied {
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

	if err := s.syncManualServerUpsertRuntime(ctx, serverID, committed); err != nil {
		return err
	}

	s.finalizeManualServerUpsert(ctx, actor, ip, serverID, after, payload, committed)
	return nil
}

func (s *Service) commitManualServerUpsertLocked(
	ctx context.Context,
	actor, serverID string,
	before, after *ManualServerChangeState,
	payload *manualPlanStepPayload,
) (manualUpsertCommitResult, error) {
	unlock := s.lockServer(serverID)
	defer unlock()

	srv, err := s.findServerRecord(serverID)
	if err != nil {
		return manualUpsertCommitResult{}, err
	}
	proxies, err := s.listProxyRecords(serverID)
	if err != nil {
		return manualUpsertCommitResult{}, err
	}
	visitors, err := s.listVisitorRecords(serverID)
	if err != nil {
		return manualUpsertCommitResult{}, err
	}

	prep, alreadyApplied, err := s.prepareManualServerUpsertLocked(ctx, serverID, srv, proxies, visitors, after, payload)
	if err != nil {
		return manualUpsertCommitResult{}, err
	}
	if alreadyApplied {
		return manualUpsertCommitResult{alreadyApplied: true}, nil
	}

	if payload != nil {
		payload.mu.Lock()
		payload.WasRunning = prep.wasRunning
		payload.WasSupervised = prep.wasSupervised
		payload.PrevResolvedIPs = append([]string(nil), prep.prevIPs...)
		payload.mu.Unlock()
	}

	s.ensureBaselineSnapshot(ctx, actor, serverID, before)
	beforeSecrets := collectManualStateSecretIDs(before)

	var snapshotProxies []ManualProxySnapshotEntry
	var snapshotVisitors []ManualVisitorSnapshotEntry
	// 单事务原子写入该服务器全部手动行的 applied 并物理删除 pending_delete 行（绝不触碰 owned 代理）。
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		sp, sv, txErr := writeManualServerUpsertTx(txApp, serverID, proxies, visitors, prep)
		if txErr != nil {
			return txErr
		}
		snapshotProxies = sp
		snapshotVisitors = sv
		return nil
	}); err != nil {
		return manualUpsertCommitResult{}, fmt.Errorf("apply frp server %s changes in transaction: %w", serverID, err)
	}

	if payload != nil {
		payload.mu.Lock()
		payload.DBCommitted = true
		payload.mu.Unlock()
	}

	var droppedForHandoff []string
	if !prep.desiredSrv.Enabled {
		if prep.prevEnabled || len(prep.prevIPs) > 0 {
			droppedForHandoff = s.syncServerTUNExcludeOwnedLocked(ctx, serverID, prep.desiredSrv.Name, prep.desiredSrv.ServerAddr, false, nil, prep.prevIPs)
		}
	}

	return manualUpsertCommitResult{
		wasRunning:        prep.wasRunning,
		wasSupervised:     prep.wasSupervised,
		prevEnabled:       prep.prevEnabled,
		prevAutoStart:     prep.prevAutoStart,
		prevIPs:           prep.prevIPs,
		prevStatus:        prep.prevStatus,
		desiredSrv:        prep.desiredSrv,
		addrChanged:       prep.addrChanged,
		beforeSecrets:     beforeSecrets,
		snapshotProxies:   snapshotProxies,
		snapshotVisitors:  snapshotVisitors,
		droppedForHandoff: droppedForHandoff,
	}, nil
}

func (s *Service) prepareManualServerUpsertLocked(
	ctx context.Context,
	serverID string,
	srv *core.Record,
	proxies, visitors []*core.Record,
	after *ManualServerChangeState,
	payload *manualPlanStepPayload,
) (manualUpsertPrepared, bool, error) {
	// 幂等判定：若当前数据库中的已发布状态已与 After 一致，则视为已应用并直接返回 nil。
	if alreadyApplied, mErr := manualServerAppliedMatchesState(srv, proxies, visitors, after); mErr != nil {
		return manualUpsertPrepared{}, false, mErr
	} else if alreadyApplied {
		return manualUpsertPrepared{}, true, nil
	}
	if payload != nil {
		curFP, fpErr := computeFingerprintsFromRecords(srv, proxies, visitors)
		if fpErr != nil {
			return manualUpsertPrepared{}, false, fpErr
		}
		if curFP.Desired != payload.Expected.Desired || curFP.Applied != payload.Expected.Applied {
			return manualUpsertPrepared{}, false, fmt.Errorf("%w: server %s changed before apply", ErrPlanDrifted, serverID)
		}
	}
	if err := s.validateServerDesiredState(ctx, s.app, srv, proxies, visitors, map[string]bool{serverID: true}); err != nil {
		return manualUpsertPrepared{}, false, err
	}

	prevAppliedSrv, err := decodeAppliedServer(srv)
	if err != nil {
		return manualUpsertPrepared{}, false, err
	}
	prevAddr := ""
	if prevAppliedSrv != nil {
		prevAddr = strings.TrimSpace(prevAppliedSrv.ServerAddr)
	}
	desiredSrv := desiredServerConfigFromRecord(srv)

	// 预先序列化并校验所有 applied JSON 大小，与 PocketBase Save 的 MaxSize 保持一致。
	srvAppliedJSON, err := encodeAppliedJSON(desiredSrv)
	if err != nil {
		return manualUpsertPrepared{}, false, err
	}
	proxyAppliedJSONByID := make(map[string]string, len(proxies))
	for _, p := range proxies {
		if strings.TrimSpace(p.GetString("owned_by")) != "" || p.GetBool("pending_delete") {
			continue
		}
		pj, pErr := encodeAppliedJSON(desiredProxyConfigFromRecord(p))
		if pErr != nil {
			return manualUpsertPrepared{}, false, fmt.Errorf("proxy %q: %w", p.GetString("name"), pErr)
		}
		proxyAppliedJSONByID[p.Id] = pj
	}
	visitorAppliedJSONByID := make(map[string]string, len(visitors))
	visitorNameByID := make(map[string]string, len(visitors))
	for _, v := range visitors {
		if v.GetBool("pending_delete") {
			continue
		}
		vj, vErr := encodeAppliedJSON(desiredVisitorConfigFromRecord(v))
		if vErr != nil {
			return manualUpsertPrepared{}, false, fmt.Errorf("visitor %q: %w", v.GetString("name"), vErr)
		}
		visitorAppliedJSONByID[v.Id] = vj
		visitorNameByID[v.Id] = strings.TrimSpace(v.GetString("name"))
	}

	return manualUpsertPrepared{
		wasRunning:             s.engine.IsRunning(serverID),
		wasSupervised:          s.engine.IsSupervised(serverID),
		prevEnabled:            prevAppliedSrv != nil && prevAppliedSrv.Enabled,
		prevAutoStart:          prevAppliedSrv != nil && prevAppliedSrv.AutoStart,
		prevIPs:                decodeStringSlice(srv, "resolved_ips"),
		prevStatus:             srv.GetString("status"),
		desiredSrv:             desiredSrv,
		addrChanged:            !strings.EqualFold(prevAddr, desiredSrv.ServerAddr),
		srvAppliedJSON:         srvAppliedJSON,
		proxyAppliedJSONByID:   proxyAppliedJSONByID,
		visitorAppliedJSONByID: visitorAppliedJSONByID,
		visitorNameByID:        visitorNameByID,
	}, false, nil
}

func writeManualServerUpsertTx(
	txApp core.App,
	serverID string,
	proxies, visitors []*core.Record,
	prep manualUpsertPrepared,
) ([]ManualProxySnapshotEntry, []ManualVisitorSnapshotEntry, error) {
	for _, v := range visitors {
		if v.GetBool("pending_delete") {
			if err := txApp.Delete(v); err != nil {
				return nil, nil, err
			}
		}
	}
	for _, p := range proxies {
		if strings.TrimSpace(p.GetString("owned_by")) != "" {
			continue
		}
		if p.GetBool("pending_delete") {
			if err := txApp.Delete(p); err != nil {
				return nil, nil, err
			}
		}
	}

	srvCols := map[string]any{
		"applied":        prep.srvAppliedJSON,
		"pending_delete": false,
	}
	if prep.addrChanged {
		srvCols["resolved_ips"] = "[]"
		srvCols["resolved_at"] = ""
	}
	if err := updateServerColsTx(txApp, serverID, srvCols); err != nil {
		return nil, nil, err
	}

	var snapshotProxies []ManualProxySnapshotEntry
	for _, p := range proxies {
		if strings.TrimSpace(p.GetString("owned_by")) != "" || p.GetBool("pending_delete") {
			continue
		}
		dp := desiredProxyConfigFromRecord(p)
		pCols := map[string]any{
			"applied":        prep.proxyAppliedJSONByID[p.Id],
			"pending_delete": false,
		}
		if !dp.Enabled {
			pCols["boot_status"] = "offline"
			pCols["last_error"] = ""
		}
		if err := updateProxyColsTx(txApp, p.Id, pCols); err != nil {
			return nil, nil, err
		}
		snapshotProxies = append(snapshotProxies, ManualProxySnapshotEntry{
			ID:     p.Id,
			Config: dp,
		})
	}

	var snapshotVisitors []ManualVisitorSnapshotEntry
	for _, v := range visitors {
		if v.GetBool("pending_delete") {
			continue
		}
		dv := desiredVisitorConfigFromRecord(v)
		if err := applyVisitorColsTx(txApp, v.Id, map[string]any{
			"applied":        prep.visitorAppliedJSONByID[v.Id],
			"pending_delete": false,
		}); err != nil {
			return nil, nil, err
		}
		snapshotVisitors = append(snapshotVisitors, ManualVisitorSnapshotEntry{
			ID:             v.Id,
			Config:         dv,
			FallbackToName: prep.visitorNameByID[dv.FallbackTo],
		})
	}
	return snapshotProxies, snapshotVisitors, nil
}

// syncManualServerUpsertRuntime 锁外同步运行时引擎、DNS 解析与 TUN 排除。
func (s *Service) syncManualServerUpsertRuntime(ctx context.Context, serverID string, committed manualUpsertCommitResult) error {
	if !committed.desiredSrv.Enabled {
		_ = s.engine.Stop(serverID)
		s.clearLastTargetIP(serverID)
		if len(committed.droppedForHandoff) > 0 {
			s.handoffSharedIPs(ctx, serverID, committed.droppedForHandoff)
		}
		return nil
	}

	if !committed.desiredSrv.AutoStart {
		s.engine.CancelSupervision(serverID)
	} else if committed.wasRunning || (!committed.prevAutoStart && committed.prevStatus == string(frpengine.ServerStateError)) {
		s.engine.EnsureSupervised(serverID)
	}
	if committed.addrChanged {
		s.clearLastTargetIP(serverID)
	}

	switch {
	case committed.addrChanged || !committed.prevEnabled || len(committed.prevIPs) == 0:
		resErr := s.refreshSingleServerByID(ctx, serverID, committed.prevIPs)
		if resErr != nil && committed.addrChanged {
			s.handleAddrChangedResolveFailure(ctx, serverID, committed, resErr)
		} else if resErr == nil {
			return s.reconcileOrWakeRunningServer(serverID)
		}
	default:
		return s.reconcileOrWakeRunningServer(serverID)
	}
	return nil
}

func (s *Service) handleAddrChangedResolveFailure(ctx context.Context, serverID string, committed manualUpsertCommitResult, resErr error) {
	u2 := s.lockServer(serverID)
	var dropped []string
	if cur, cerr := s.app.FindRecordById(collections.CollectionFRPServers, serverID); cerr == nil {
		if curApplied, aErr := decodeAppliedServer(cur); aErr == nil && curApplied != nil && strings.EqualFold(curApplied.ServerAddr, committed.desiredSrv.ServerAddr) {
			dropped = s.syncServerTUNExcludeOwnedLocked(ctx, serverID, curApplied.Name, committed.desiredSrv.ServerAddr, false, nil, committed.prevIPs)
		}
	}
	u2()
	if len(dropped) > 0 {
		s.handoffSharedIPs(ctx, serverID, dropped)
	}
	if committed.desiredSrv.AutoStart && (committed.wasRunning || committed.wasSupervised) {
		_ = s.engine.StopInstance(serverID)
		u3 := s.lockServer(serverID)
		if cur, cerr := s.app.FindRecordById(collections.CollectionFRPServers, serverID); cerr == nil {
			if curApplied, aErr := decodeAppliedServer(cur); aErr == nil && curApplied != nil &&
				strings.EqualFold(curApplied.ServerAddr, committed.desiredSrv.ServerAddr) &&
				!s.engine.IsRunning(serverID) {
				s.OnServerState(serverID, frpengine.ServerStateError, "", resErr.Error())
			}
		}
		u3()
		s.engine.EnsureSupervised(serverID)
	} else {
		_ = s.engine.Stop(serverID)
	}
}

func (s *Service) reconcileOrWakeRunningServer(serverID string) error {
	if s.engine.IsRunning(serverID) {
		if err := s.engine.Reconcile(serverID); err != nil {
			return fmt.Errorf("reload running frpc %s: %w", serverID, err)
		}
	} else if s.engine.IsSupervised(serverID) {
		s.engine.WakeSupervisor(serverID)
	}
	return nil
}

func (s *Service) finalizeManualServerUpsert(
	ctx context.Context,
	actor, ip, serverID string,
	after *ManualServerChangeState,
	payload *manualPlanStepPayload,
	committed manualUpsertCommitResult,
) {
	// 收集已解除引用的旧密钥，统一推迟到整个 Plan 成功后再清理。
	afterSecrets := toStringSet(collectManualStateSecretIDs(after))
	var detached []string
	for _, oldID := range committed.beforeSecrets {
		if _, kept := afterSecrets[oldID]; !kept {
			detached = append(detached, oldID)
		}
	}
	s.deferOrCleanupManualSecrets(ctx, actor, ip, payload, detached)

	desiredSrvCopy := committed.desiredSrv
	s.recordManualApplySnapshot(ctx, actor, serverID, payload, ServerSnapshotContent{
		Server:   &desiredSrvCopy,
		Proxies:  committed.snapshotProxies,
		Visitors: committed.snapshotVisitors,
	}, fmt.Sprintf("applied (%d proxies, %d visitors)", len(committed.snapshotProxies), len(committed.snapshotVisitors)), "failed to save post-apply frp server snapshot")

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.plan.apply_server",
		Target: serverID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":     committed.desiredSrv.Name,
			"enabled":  committed.desiredSrv.Enabled,
			"proxies":  len(committed.snapshotProxies),
			"visitors": len(committed.snapshotVisitors),
		},
		IP: ip,
	})
}
