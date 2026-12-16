package tunnel

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// 共用两阶段安全重命名辅助（供放弃变更与快照回滚复用，避免同服务器内名称互换触发唯一索引冲突）
// -----------------------------------------------------------------------------

type renamePair struct {
	record     *core.Record
	targetName string
}

func twoPhaseRenameProxiesTx(txApp core.App, pairs []renamePair) error {
	for _, item := range pairs {
		if item.record != nil && strings.TrimSpace(item.record.GetString("name")) != item.targetName {
			if err := updateProxyColsTx(txApp, item.record.Id, map[string]any{"name": tempRestoreNamePrefix + item.record.Id}); err != nil {
				return err
			}
		}
	}
	return nil
}

func twoPhaseRenameVisitorsTx(txApp core.App, pairs []renamePair) error {
	for _, item := range pairs {
		if item.record != nil && strings.TrimSpace(item.record.GetString("name")) != item.targetName {
			if err := applyVisitorColsTx(txApp, item.record.Id, map[string]any{"name": tempRestoreNamePrefix + item.record.Id}); err != nil {
				return err
			}
		}
	}
	return nil
}

// -----------------------------------------------------------------------------
// 原子放弃待发布变更（全部服务器先统一校验、后在单事务内提交，确保审计与密钥清理与提交范围完全一致）
// -----------------------------------------------------------------------------

// DiscardPendingChanges 放弃全部（或指定服务器）的手动待发布变更：
//   - applied 为空的未发布行直接物理删除；
//   - 已发布行恢复为 applied，并清除 pending_delete；
//   - owned_by 非空的代理不受影响；
//   - 多服务器范围时先按 serverID 升序加锁并完成全部校验，再在单个数据库事务内原子提交。
func (s *Service) DiscardPendingChanges(ctx context.Context, actor, ip, serverID string) (*DiscardPendingResult, error) {
	scopeID := strings.TrimSpace(serverID)
	var srvIDs []string
	if scopeID != "" {
		if _, err := s.findServerRecord(scopeID); err != nil {
			return nil, err
		}
		srvIDs = []string{scopeID}
	} else {
		col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
		if err != nil {
			return nil, err
		}
		var recs []*core.Record
		if err := s.app.RecordQuery(col).OrderBy("id ASC").All(&recs); err != nil {
			return nil, err
		}
		for _, r := range recs {
			srvIDs = append(srvIDs, r.Id)
		}
	}
	sort.Strings(srvIDs)

	// 按 serverID 升序获取所有涉及服务器的锁，严格遵守全局锁序，并在函数结束时逆序释放。
	unlocks := make([]func(), 0, len(srvIDs))
	for _, sid := range srvIDs {
		unlocks = append(unlocks, s.lockServer(sid))
	}
	unlockAll := func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
		unlocks = nil
	}
	defer unlockAll()

	type proxyRestoreItem struct {
		rec     *core.Record
		applied AppliedProxyConfig
	}
	type visitorRestoreItem struct {
		rec     *core.Record
		applied AppliedVisitorConfig
	}
	type serverDiscardPlan struct {
		srv             *core.Record
		appliedSrv      *AppliedServerConfig
		deleteServer    bool
		srvChanged      bool
		allProxies      []*core.Record
		allVisitors     []*core.Record
		deleteProxies   []*core.Record
		restoreProxies  []proxyRestoreItem
		deleteVisitors  []*core.Record
		restoreVisitors []visitorRestoreItem
	}

	plans := make([]serverDiscardPlan, 0, len(srvIDs))
	var orphanSecrets []string

	// 1. 先对全部目标服务器完成发布态、JSON 完整性与删除引用校验，任一失败则整批中止不写库。
	for _, sid := range srvIDs {
		if err := s.ensureServerNotPublishing(sid); err != nil {
			return nil, err
		}
		srv, err := s.findServerRecord(sid)
		if err != nil {
			if errors.Is(err, ErrNotFound) && scopeID == "" {
				continue
			}
			return nil, err
		}
		proxies, err := s.listProxyRecords(sid)
		if err != nil {
			return nil, err
		}
		visitors, err := s.listVisitorRecords(sid)
		if err != nil {
			return nil, err
		}
		pendingCount, err := countServerPendingChanges(srv, proxies, visitors)
		if err != nil {
			return nil, err
		}
		if pendingCount == 0 {
			continue
		}

		appliedSrv, err := decodeAppliedServer(srv)
		if err != nil {
			return nil, err
		}
		if appliedSrv == nil {
			if err := s.checkServerDeleteAllowed(ctx, sid, proxies); err != nil {
				return nil, err
			}
			secIDs, err := collectServerSecretIDs(srv, proxies, visitors)
			if err != nil {
				return nil, err
			}
			orphanSecrets = append(orphanSecrets, secIDs...)
			plans = append(plans, serverDiscardPlan{
				srv:          srv,
				deleteServer: true,
				allProxies:   proxies,
				allVisitors:  visitors,
			})
			continue
		}

		sp := serverDiscardPlan{
			srv:        srv,
			appliedSrv: appliedSrv,
		}
		srvAct, err := serverPendingAction(srv)
		if err != nil {
			return nil, err
		}
		if srvAct != PendingActionNone {
			sp.srvChanged = true
			orphanSecrets = append(orphanSecrets, srv.GetString("auth_secret"), srv.GetString("tls_client_key"))
		}
		for _, p := range proxies {
			if strings.TrimSpace(p.GetString("owned_by")) != "" {
				continue
			}
			ap, err := decodeAppliedProxy(p)
			if err != nil {
				return nil, err
			}
			if ap == nil {
				sp.deleteProxies = append(sp.deleteProxies, p)
				orphanSecrets = append(orphanSecrets, proxySecretIDs(p)...)
				continue
			}
			pa, err := proxyPendingAction(p)
			if err != nil {
				return nil, err
			}
			if pa != PendingActionNone {
				sp.restoreProxies = append(sp.restoreProxies, proxyRestoreItem{rec: p, applied: *ap})
				orphanSecrets = append(orphanSecrets, proxySecretIDs(p)...)
			}
		}
		for _, v := range visitors {
			av, err := decodeAppliedVisitor(v)
			if err != nil {
				return nil, err
			}
			if av == nil {
				sp.deleteVisitors = append(sp.deleteVisitors, v)
				if sec := strings.TrimSpace(v.GetString("secret_key")); sec != "" {
					orphanSecrets = append(orphanSecrets, sec)
				}
				continue
			}
			va, err := visitorPendingAction(v)
			if err != nil {
				return nil, err
			}
			if va != PendingActionNone {
				sp.restoreVisitors = append(sp.restoreVisitors, visitorRestoreItem{rec: v, applied: *av})
				if sec := strings.TrimSpace(v.GetString("secret_key")); sec != "" {
					orphanSecrets = append(orphanSecrets, sec)
				}
			}
		}
		plans = append(plans, sp)
	}

	out := &DiscardPendingResult{}
	if len(plans) == 0 {
		return out, nil
	}

	// 2. 在单个数据库事务中原子提交全部服务器的放弃操作。
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		for _, sp := range plans {
			if sp.deleteServer {
				for _, v := range sp.allVisitors {
					if err := txApp.Delete(v); err != nil {
						return fmt.Errorf("discard unpublished visitor %s: %w", v.Id, err)
					}
					out.DeletedItems++
				}
				for _, p := range sp.allProxies {
					if err := txApp.Delete(p); err != nil {
						return fmt.Errorf("discard unpublished proxy %s: %w", p.Id, err)
					}
					out.DeletedItems++
				}
				if err := txApp.Delete(sp.srv); err != nil {
					return fmt.Errorf("discard unpublished server %s: %w", sp.srv.Id, err)
				}
				out.DeletedItems++
				out.DiscardedServers++
				continue
			}

			for _, p := range sp.deleteProxies {
				if err := txApp.Delete(p); err != nil {
					return fmt.Errorf("discard unpublished proxy %s: %w", p.Id, err)
				}
				out.DeletedItems++
			}
			for _, v := range sp.deleteVisitors {
				if err := txApp.Delete(v); err != nil {
					return fmt.Errorf("discard unpublished visitor %s: %w", v.Id, err)
				}
				out.DeletedItems++
			}

			if sp.srvChanged {
				cols := serverConfigCols(appliedServerToInput(*sp.appliedSrv), sp.appliedSrv.Enabled, sp.appliedSrv.AutoStart, false)
				cols["pending_delete"] = false
				if err := updateServerColsTx(txApp, sp.srv.Id, cols); err != nil {
					return fmt.Errorf("restore server %s: %w", sp.srv.Id, err)
				}
				out.RestoredItems++
			}

			proxyPairs := make([]renamePair, 0, len(sp.restoreProxies))
			for _, item := range sp.restoreProxies {
				proxyPairs = append(proxyPairs, renamePair{record: item.rec, targetName: item.applied.Name})
			}
			if err := twoPhaseRenameProxiesTx(txApp, proxyPairs); err != nil {
				return fmt.Errorf("two-phase rename proxies on server %s: %w", sp.srv.Id, err)
			}
			for _, item := range sp.restoreProxies {
				cols := proxyConfigCols(appliedProxyToInput(item.applied), item.applied.Enabled)
				cols["pending_delete"] = false
				if err := updateProxyColsTx(txApp, item.rec.Id, cols); err != nil {
					return fmt.Errorf("restore proxy %s: %w", item.rec.Id, err)
				}
				out.RestoredItems++
			}

			visPairs := make([]renamePair, 0, len(sp.restoreVisitors))
			for _, item := range sp.restoreVisitors {
				visPairs = append(visPairs, renamePair{record: item.rec, targetName: item.applied.Name})
			}
			if err := twoPhaseRenameVisitorsTx(txApp, visPairs); err != nil {
				return fmt.Errorf("two-phase rename visitors on server %s: %w", sp.srv.Id, err)
			}
			for _, item := range sp.restoreVisitors {
				cols := visitorConfigCols(item.applied)
				cols["pending_delete"] = false
				if err := applyVisitorColsTx(txApp, item.rec.Id, cols); err != nil {
					return fmt.Errorf("restore visitor %s: %w", item.rec.Id, err)
				}
				out.RestoredItems++
			}

			out.DiscardedServers++
		}
		return nil
	}); err != nil {
		return nil, err
	}

	unlockAll()

	if len(orphanSecrets) > 0 {
		s.cleanupUnreferencedSecrets(ctx, actor, ip, dedupeNonEmpty(orphanSecrets))
	}

	target := scopeID
	if target == "" {
		target = "all"
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.plan.discard",
		Target: target,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"discarded_servers": out.DiscardedServers,
			"deleted_items":     out.DeletedItems,
			"restored_items":    out.RestoredItems,
		},
		IP: ip,
	})
	return out, nil
}
