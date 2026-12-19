package tunnel

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// 共用两阶段安全重命名辅助（供放弃变更与快照回滚复用，避免同服务器内名称互换触发唯一索引冲突）
// -----------------------------------------------------------------------------

type renamePair struct {
	record     *core.Record
	targetName string
}

func twoPhaseRenameServersTx(txApp core.App, pairs []renamePair) error {
	for _, item := range pairs {
		if item.record != nil && strings.TrimSpace(item.record.GetString("name")) != item.targetName {
			if err := updateServerColsTx(txApp, item.record.Id, map[string]any{"name": tempRestoreNamePrefix + item.record.Id}); err != nil {
				return err
			}
		}
	}
	return nil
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

// DiscardPendingChanges 放弃全部（或指定服务器）的手动待发布变更：
//   - applied 为空的未发布行直接物理删除；
//   - 已发布行恢复为 applied，并清除 pending_delete；
//   - owned_by 非空的代理不受影响；
//   - 多服务器范围时先按 serverID 升序加锁并完成全部校验，再在单个数据库事务内原子提交。
func (s *Service) DiscardPendingChanges(ctx context.Context, actor, ip, serverID string) (*DiscardPendingResult, error) {
	if err := s.ensureNoManualPublishActive(); err != nil {
		return nil, err
	}
	scopeID := strings.TrimSpace(serverID)
	srvIDs, err := s.resolveDiscardTargetServerIDs(scopeID)
	if err != nil {
		return nil, err
	}

	// 按 serverID 升序获取所有涉及服务器的锁，严格遵守全局锁序，并在函数结束时逆序释放。
	unlockAll := s.lockServersOrdered(srvIDs)
	defer unlockAll()

	// 1. 先对全部目标服务器完成发布态、JSON 完整性与删除引用校验，任一失败则整批中止不写库。
	if err := s.ensureNoManualPublishActive(); err != nil {
		return nil, err
	}
	plans, orphanSecrets, err := s.buildServerDiscardPlansLocked(ctx, srvIDs, scopeID)
	if err != nil {
		return nil, err
	}

	out := &DiscardPendingResult{}
	if len(plans) == 0 {
		return out, nil
	}

	// 2. 在单个数据库事务中原子提交全部服务器的放弃操作：
	//    先删除所有未发布服务器（释放其占用的服务器名），再核对范围外服务器名冲突并对需恢复的已发布服务器执行两阶段改名，
	//    最后恢复每台服务器的代理与访问者，避免服务器互换改名或新建草稿重用原名触发唯一索引 500 错误。
	if err := s.executeDiscardPlansTx(plans, out); err != nil {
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

func (s *Service) resolveDiscardTargetServerIDs(scopeID string) ([]string, error) {
	if scopeID != "" {
		if _, err := s.findServerRecord(scopeID); err != nil {
			return nil, err
		}
		return []string{scopeID}, nil
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("id ASC").All(&recs); err != nil {
		return nil, err
	}
	srvIDs := make([]string, 0, len(recs))
	for _, r := range recs {
		srvIDs = append(srvIDs, r.Id)
	}
	sort.Strings(srvIDs)
	return srvIDs, nil
}

func (s *Service) lockServersOrdered(srvIDs []string) func() {
	unlocks := make([]func(), 0, len(srvIDs))
	for _, sid := range srvIDs {
		unlocks = append(unlocks, s.lockServer(sid))
	}
	return func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
		unlocks = nil
	}
}

func (s *Service) buildServerDiscardPlansLocked(ctx context.Context, srvIDs []string, scopeID string) ([]serverDiscardPlan, []string, error) {
	plans := make([]serverDiscardPlan, 0, len(srvIDs))
	var orphanSecrets []string
	for _, sid := range srvIDs {
		sp, secrets, hasPlan, err := s.planSingleServerDiscardLocked(ctx, sid, scopeID)
		if err != nil {
			return nil, nil, err
		}
		if !hasPlan {
			continue
		}
		plans = append(plans, sp)
		orphanSecrets = append(orphanSecrets, secrets...)
	}
	return plans, orphanSecrets, nil
}

func (s *Service) planSingleServerDiscardLocked(ctx context.Context, sid, scopeID string) (serverDiscardPlan, []string, bool, error) {
	if err := s.ensureServerNotPublishing(sid); err != nil {
		return serverDiscardPlan{}, nil, false, err
	}
	srv, err := s.findServerRecord(sid)
	if err != nil {
		if errors.Is(err, ErrNotFound) && scopeID == "" {
			return serverDiscardPlan{}, nil, false, nil
		}
		return serverDiscardPlan{}, nil, false, err
	}
	proxies, err := s.listProxyRecords(sid)
	if err != nil {
		return serverDiscardPlan{}, nil, false, err
	}
	visitors, err := s.listVisitorRecords(sid)
	if err != nil {
		return serverDiscardPlan{}, nil, false, err
	}
	pendingCount, err := countServerPendingChanges(srv, proxies, visitors)
	if err != nil {
		return serverDiscardPlan{}, nil, false, err
	}
	if pendingCount == 0 {
		return serverDiscardPlan{}, nil, false, nil
	}

	appliedSrv, err := decodeAppliedServer(srv)
	if err != nil {
		return serverDiscardPlan{}, nil, false, err
	}
	if appliedSrv == nil {
		if err := s.checkServerDeleteAllowed(ctx, sid, proxies); err != nil {
			return serverDiscardPlan{}, nil, false, err
		}
		secIDs, err := collectServerSecretIDs(srv, proxies, visitors)
		if err != nil {
			return serverDiscardPlan{}, nil, false, err
		}
		return serverDiscardPlan{
			srv:          srv,
			deleteServer: true,
			allProxies:   proxies,
			allVisitors:  visitors,
		}, secIDs, true, nil
	}

	sp := serverDiscardPlan{
		srv:        srv,
		appliedSrv: appliedSrv,
	}
	var orphanSecrets []string
	srvAct, err := serverPendingAction(srv)
	if err != nil {
		return serverDiscardPlan{}, nil, false, err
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
			return serverDiscardPlan{}, nil, false, err
		}
		if ap == nil {
			sp.deleteProxies = append(sp.deleteProxies, p)
			orphanSecrets = append(orphanSecrets, proxySecretIDs(p)...)
			continue
		}
		pa, err := proxyPendingAction(p)
		if err != nil {
			return serverDiscardPlan{}, nil, false, err
		}
		if pa != PendingActionNone {
			sp.restoreProxies = append(sp.restoreProxies, proxyRestoreItem{rec: p, applied: *ap})
			orphanSecrets = append(orphanSecrets, proxySecretIDs(p)...)
		}
	}
	for _, v := range visitors {
		av, err := decodeAppliedVisitor(v)
		if err != nil {
			return serverDiscardPlan{}, nil, false, err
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
			return serverDiscardPlan{}, nil, false, err
		}
		if va != PendingActionNone {
			sp.restoreVisitors = append(sp.restoreVisitors, visitorRestoreItem{rec: v, applied: *av})
			if sec := strings.TrimSpace(v.GetString("secret_key")); sec != "" {
				orphanSecrets = append(orphanSecrets, sec)
			}
		}
	}
	return sp, orphanSecrets, true, nil
}

func (s *Service) executeDiscardPlansTx(plans []serverDiscardPlan, out *DiscardPendingResult) error {
	return s.app.RunInTransaction(func(txApp core.App) error {
		if err := s.ensureNoManualPublishActive(); err != nil {
			return err
		}

		// 阶段 1：优先删除全部未发布服务器及其子资源。
		deletedServerIDs, err := discardUnpublishedServersTx(txApp, plans, out)
		if err != nil {
			return err
		}

		// 阶段 2 & 3：校验范围外服务器名冲突，执行两阶段重命名并恢复所有需还原的已发布服务器配置。
		if err := restorePublishedServersTx(txApp, plans, deletedServerIDs, out); err != nil {
			return err
		}

		// 阶段 4：删除未发布代理/访问者，并对已发布代理/访问者执行两阶段重命名与恢复。
		for _, sp := range plans {
			if sp.deleteServer {
				continue
			}
			if err := discardPublishedServerChildrenTx(txApp, sp, out); err != nil {
				return err
			}
		}
		return nil
	})
}

func discardUnpublishedServersTx(txApp core.App, plans []serverDiscardPlan, out *DiscardPendingResult) (map[string]bool, error) {
	deletedServerIDs := make(map[string]bool)
	for _, sp := range plans {
		if !sp.deleteServer {
			continue
		}
		for _, v := range sp.allVisitors {
			if err := txApp.Delete(v); err != nil {
				return nil, fmt.Errorf("discard unpublished visitor %s: %w", v.Id, err)
			}
			out.DeletedItems++
		}
		for _, p := range sp.allProxies {
			if err := txApp.Delete(p); err != nil {
				return nil, fmt.Errorf("discard unpublished proxy %s: %w", p.Id, err)
			}
			out.DeletedItems++
		}
		if err := txApp.Delete(sp.srv); err != nil {
			return nil, fmt.Errorf("discard unpublished server %s: %w", sp.srv.Id, err)
		}
		deletedServerIDs[sp.srv.Id] = true
		out.DeletedItems++
		out.DiscardedServers++
	}
	return deletedServerIDs, nil
}

func restorePublishedServersTx(txApp core.App, plans []serverDiscardPlan, deletedServerIDs map[string]bool, out *DiscardPendingResult) error {
	restoringServerIDs := make(map[string]bool)
	serverPairs := make([]renamePair, 0, len(plans))
	for _, sp := range plans {
		if sp.deleteServer || !sp.srvChanged {
			continue
		}
		restoringServerIDs[sp.srv.Id] = true
		serverPairs = append(serverPairs, renamePair{record: sp.srv, targetName: sp.appliedSrv.Name})
	}
	if len(serverPairs) > 0 {
		srvCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPServers)
		if err != nil {
			return err
		}
		var allRemaining []*core.Record
		if err := txApp.RecordQuery(srvCol).All(&allRemaining); err != nil {
			return err
		}
		occupiedByOutside := make(map[string]string, len(allRemaining))
		for _, r := range allRemaining {
			if deletedServerIDs[r.Id] || restoringServerIDs[r.Id] {
				continue
			}
			exactName := strings.TrimSpace(r.GetString("name"))
			occupiedByOutside[exactName] = exactName
		}
		for _, sp := range plans {
			if sp.deleteServer || !sp.srvChanged {
				continue
			}
			targetName := strings.TrimSpace(sp.appliedSrv.Name)
			if conflictName, taken := occupiedByOutside[targetName]; taken {
				return fmt.Errorf("%w: cannot restore frp server name %q because it is currently used by another server %q", ErrConflict, sp.appliedSrv.Name, conflictName)
			}
		}
	}

	if err := twoPhaseRenameServersTx(txApp, serverPairs); err != nil {
		return mapSaveError(fmt.Errorf("two-phase rename servers: %w", err), "cannot restore frp server name due to conflict")
	}
	for _, sp := range plans {
		if sp.deleteServer || !sp.srvChanged {
			continue
		}
		cols := serverConfigCols(appliedServerToInput(*sp.appliedSrv), sp.appliedSrv.Enabled, sp.appliedSrv.AutoStart, false)
		cols["pending_delete"] = false
		if err := updateServerColsTx(txApp, sp.srv.Id, cols); err != nil {
			return mapSaveError(fmt.Errorf("restore server %s: %w", sp.srv.Id, err), "cannot restore frp server due to name conflict")
		}
		out.RestoredItems++
	}
	return nil
}

func discardPublishedServerChildrenTx(txApp core.App, sp serverDiscardPlan, out *DiscardPendingResult) error {
	// 预检同服务器 owned 代理名称冲突，确保与受管代理重名时返回结构化 409 OwnerConflictError。
	if len(sp.restoreProxies) > 0 {
		pxyCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPProxies)
		if err != nil {
			return err
		}
		var srvProxies []*core.Record
		if err := txApp.RecordQuery(pxyCol).Where(dbx.HashExp{"server": sp.srv.Id}).All(&srvProxies); err != nil {
			return err
		}
		ownedByExactName := make(map[string]*core.Record)
		for _, p := range srvProxies {
			if strings.TrimSpace(p.GetString("owned_by")) != "" {
				ownedByExactName[strings.TrimSpace(p.GetString("name"))] = p
			}
		}
		for _, item := range sp.restoreProxies {
			wantName := strings.TrimSpace(item.applied.Name)
			if op, exists := ownedByExactName[wantName]; exists {
				owner := strings.TrimSpace(op.GetString("owned_by"))
				return &OwnerConflictError{
					ConflictID:    op.Id,
					ConflictOwner: owner,
					Resource:      "frp_proxy",
					ConflictName:  wantName,
					ConflictField: "name",
					Detail:        fmt.Sprintf("cannot restore manual frp proxy %q because name is occupied by owned proxy %q (owned by %s)", wantName, op.GetString("name"), owner),
				}
			}
		}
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

	proxyPairs := make([]renamePair, 0, len(sp.restoreProxies))
	for _, item := range sp.restoreProxies {
		proxyPairs = append(proxyPairs, renamePair{record: item.rec, targetName: item.applied.Name})
	}
	if err := twoPhaseRenameProxiesTx(txApp, proxyPairs); err != nil {
		return mapSaveError(fmt.Errorf("two-phase rename proxies on server %s: %w", sp.srv.Id, err), "cannot restore frp proxy name due to conflict")
	}
	for _, item := range sp.restoreProxies {
		cols := proxyConfigCols(appliedProxyToInput(item.applied), item.applied.Enabled)
		cols["pending_delete"] = false
		if err := updateProxyColsTx(txApp, item.rec.Id, cols); err != nil {
			return mapSaveError(fmt.Errorf("restore proxy %s: %w", item.rec.Id, err), "cannot restore frp proxy due to name conflict")
		}
		out.RestoredItems++
	}

	visPairs := make([]renamePair, 0, len(sp.restoreVisitors))
	for _, item := range sp.restoreVisitors {
		visPairs = append(visPairs, renamePair{record: item.rec, targetName: item.applied.Name})
	}
	if err := twoPhaseRenameVisitorsTx(txApp, visPairs); err != nil {
		return mapSaveError(fmt.Errorf("two-phase rename visitors on server %s: %w", sp.srv.Id, err), "cannot restore frp visitor name due to conflict")
	}
	for _, item := range sp.restoreVisitors {
		cols := visitorConfigCols(item.applied)
		cols["pending_delete"] = false
		if err := applyVisitorColsTx(txApp, item.rec.Id, cols); err != nil {
			return mapSaveError(fmt.Errorf("restore visitor %s: %w", item.rec.Id, err), "cannot restore frp visitor due to name conflict")
		}
		out.RestoredItems++
	}

	out.DiscardedServers++
	return nil
}
