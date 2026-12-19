package tunnel

import (
	"context"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type manualRevertContext struct {
	serverID        string
	actor           string
	ip              string
	effectiveBefore *ManualServerChangeState
	wasRunning      bool
	wasSupervised   bool
	prevResolvedIPs []string
	appliedSnapID   string
	payload         *manualPlanStepPayload
}

func extractManualRevertContext(c reconcile.Change, before *ManualServerChangeState) (*manualRevertContext, bool) {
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
			return nil, false
		}
	}
	if effectiveBefore == nil || strings.TrimSpace(effectiveBefore.ServerID) == "" {
		return nil, false
	}

	rc := &manualRevertContext{
		serverID:        strings.TrimSpace(effectiveBefore.ServerID),
		actor:           SystemActorTunnel,
		effectiveBefore: effectiveBefore,
		payload:         payload,
	}
	if payload != nil {
		payload.mu.Lock()
		if strings.TrimSpace(payload.Actor) != "" {
			rc.actor = payload.Actor
		}
		rc.ip = payload.IP
		rc.wasRunning = payload.WasRunning
		rc.wasSupervised = payload.WasSupervised
		rc.prevResolvedIPs = append([]string(nil), payload.PrevResolvedIPs...)
		rc.appliedSnapID = payload.AppliedSnapshotID
		payload.AppliedSnapshotID = ""
		payload.mu.Unlock()
	}
	return rc, true
}

func (s *Service) revertManualServerChange(ctx context.Context, c reconcile.Change, before *ManualServerChangeState) error {
	rc, ok := extractManualRevertContext(c, before)
	if !ok {
		return nil
	}

	if hook := s.getBeforeManualRevertHook(); hook != nil {
		if err := hook(rc.serverID); err != nil {
			return err
		}
	}

	droppedForHandoff, err := s.revertManualServerStateLocked(ctx, rc.serverID, rc.effectiveBefore, rc.prevResolvedIPs)
	if err != nil {
		return err
	}
	if len(droppedForHandoff) > 0 {
		s.handoffSharedIPs(ctx, rc.serverID, droppedForHandoff)
	}

	// 仅删除确系本步新建的 applied 快照（校验归属 module 与 target），避免误删去重命中的既有历史快照。
	if rc.appliedSnapID != "" && s.snapshots != nil {
		if delErr := s.snapshots.Delete(ctx, ModuleName, serverTarget(rc.serverID), rc.appliedSnapID); delErr != nil && s.logger != nil {
			s.logger.Warn("failed to delete rolled-back frp applied snapshot", "server_id", rc.serverID, "snapshot_id", rc.appliedSnapID, "error", delErr)
		}
	}
	// 无论本步新建快照还是命中去重快照，步骤回滚后均应从本次失败响应的 SnapshotIDs 中移除该服务器条目。
	if rc.payload != nil && rc.payload.SnapshotIDs != nil && rc.payload.SnapshotMu != nil {
		rc.payload.SnapshotMu.Lock()
		delete(rc.payload.SnapshotIDs, rc.serverID)
		rc.payload.SnapshotMu.Unlock()
	}

	if err := s.restoreEngineAfterManualRevert(rc.serverID, rc.effectiveBefore, rc.wasRunning, rc.wasSupervised); err != nil {
		return err
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  rc.actor,
		Action: "tunnel.plan.revert_server",
		Target: rc.serverID,
		Result: audit.ResultOK,
		IP:     rc.ip,
	})
	return nil
}

func (s *Service) revertManualServerStateLocked(
	ctx context.Context,
	serverID string,
	effectiveBefore *ManualServerChangeState,
	prevResolvedIPs []string,
) ([]string, error) {
	unlock := s.lockServer(serverID)
	defer unlock()

	var curResolvedIPs []string
	if existingSrv, err := s.findServerRecord(serverID); err == nil && existingSrv != nil {
		curResolvedIPs = decodeStringSlice(existingSrv, "resolved_ips")
	}
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := revertServerRecordTx(txApp, serverID, effectiveBefore, prevResolvedIPs); err != nil {
			return err
		}
		if err := revertManualProxiesTx(txApp, serverID, effectiveBefore.Proxies); err != nil {
			return err
		}
		return revertVisitorsTx(txApp, serverID, effectiveBefore.Visitors)
	}); err != nil {
		return nil, err
	}

	if effectiveBefore.Server == nil || !effectiveBefore.Server.Enabled {
		return s.syncServerTUNExcludeOwnedLocked(ctx, serverID, "", "", false, nil, curResolvedIPs), nil
	}
	return s.syncServerTUNExcludeOwnedLocked(ctx, serverID, effectiveBefore.Server.Name, effectiveBefore.Server.ServerAddr, true, prevResolvedIPs, curResolvedIPs), nil
}

// revertServerRecordTx 恢复服务器记录（若此前被删除则按原 ID 重建，并还原 applied 与 pending_delete）。
func revertServerRecordTx(txApp core.App, serverID string, effectiveBefore *ManualServerChangeState, prevResolvedIPs []string) error {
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
		return nil
	}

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
	return nil
}

// revertManualProxiesTx 恢复手动代理（不触碰任何 owned_by != "" 代理）。
func revertManualProxiesTx(txApp core.App, serverID string, entries []ManualProxySnapshotEntry) error {
	pxyCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		return err
	}
	for _, entry := range entries {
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
	return nil
}

// revertVisitorsTx 恢复访问者：先写入所有访问者记录，再统一回填 fallback_to（普通文本字段，避免相互引用时的写入顺序依赖）。
func revertVisitorsTx(txApp core.App, serverID string, entries []ManualVisitorSnapshotEntry) error {
	visCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
	if err != nil {
		return err
	}
	var restoreFallbacks []struct {
		id         string
		fallbackTo string
	}
	for _, entry := range entries {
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
}

// restoreEngineAfterManualRevert 锁外将 frpc 引擎恢复至 Before 状态。
func (s *Service) restoreEngineAfterManualRevert(serverID string, effectiveBefore *ManualServerChangeState, wasRunning, wasSupervised bool) error {
	if effectiveBefore.Server == nil || !effectiveBefore.Server.Enabled {
		_ = s.engine.Stop(serverID)
		s.clearLastTargetIP(serverID)
		return nil
	}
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
	return nil
}
