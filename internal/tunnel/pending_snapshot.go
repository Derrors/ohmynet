package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// 服务器快照归档、列表与回滚载入期望状态
// -----------------------------------------------------------------------------

func (s *Service) saveServerSnapshot(ctx context.Context, actor, serverID string, content ServerSnapshotContent, appliedAt *time.Time, note string) (*snapshot.Snapshot, bool, error) {
	if s.snapshots == nil {
		return nil, false, nil
	}
	content.Version = tunnelSnapshotVersion
	content.ServerID = serverID
	raw, err := json.Marshal(content)
	if err != nil {
		return nil, false, fmt.Errorf("marshal tunnel server snapshot: %w", err)
	}
	snap, created, err := s.snapshots.Save(ctx, snapshot.SaveInput{
		Module:    ModuleName,
		Target:    serverTarget(serverID),
		Content:   string(raw),
		Encrypted: false,
		CreatedBy: actor,
		AppliedAt: appliedAt,
		Note:      note,
	})
	if err != nil {
		return nil, false, err
	}
	return snap, created, nil
}

func (s *Service) ensureBaselineSnapshot(ctx context.Context, actor, serverID string, before *ManualServerChangeState) {
	if s.snapshots == nil || before == nil || before.Server == nil {
		return
	}
	existing, err := s.snapshots.List(ctx, serverTarget(serverID))
	if err != nil || len(existing) > 0 {
		return
	}
	proxies := make([]ManualProxySnapshotEntry, 0, len(before.Proxies))
	for _, p := range before.Proxies {
		if p.Unpublished {
			continue
		}
		proxies = append(proxies, ManualProxySnapshotEntry{
			ID:     p.ID,
			Config: p.Config,
		})
	}
	visitors := make([]ManualVisitorSnapshotEntry, 0, len(before.Visitors))
	for _, v := range before.Visitors {
		if v.Unpublished {
			continue
		}
		visitors = append(visitors, ManualVisitorSnapshotEntry{
			ID:             v.ID,
			Config:         v.Config,
			FallbackToName: v.FallbackToName,
		})
	}
	if _, _, err := s.saveServerSnapshot(ctx, actor, serverID, ServerSnapshotContent{
		Server:   before.Server,
		Proxies:  proxies,
		Visitors: visitors,
	}, nil, "pre-apply baseline"); err != nil && s.logger != nil {
		s.logger.Warn("save pre-apply tunnel baseline snapshot failed", "server_id", serverID, "error", err)
	}
}

// ListServerSnapshots 列出指定 frp 服务器的历史快照摘要（按最新在前排序，含结构化 action 字段供前端国际化展示）。
func (s *Service) ListServerSnapshots(ctx context.Context, serverID string) ([]ServerSnapshotSummary, error) {
	cleanID := strings.TrimSpace(serverID)
	if cleanID == "" {
		return nil, fmt.Errorf("%w: server_id is required", ErrInvalidInput)
	}
	if _, err := s.findServerRecord(cleanID); err != nil {
		return nil, err
	}
	if s.snapshots == nil {
		return []ServerSnapshotSummary{}, nil
	}
	snaps, err := s.snapshots.List(ctx, serverTarget(cleanID))
	if err != nil {
		return nil, err
	}
	actorCache := make(map[string][2]string)
	out := make([]ServerSnapshotSummary, 0, len(snaps))
	for _, sn := range snaps {
		if sn.Module != ModuleName {
			continue
		}
		actorKind, actorLabel := s.resolveSnapshotActor(sn.CreatedBy, actorCache)
		summary := ServerSnapshotSummary{
			ID:          sn.ID,
			Target:      sn.Target,
			ContentHash: sn.ContentHash,
			Parent:      sn.Parent,
			CreatedBy:   sn.CreatedBy,
			ActorKind:   actorKind,
			ActorLabel:  actorLabel,
			Note:        sn.Note,
			Action:      "baseline",
			Created:     sn.Created.UTC().Format(time.RFC3339),
		}
		if sn.AppliedAt != nil && !sn.AppliedAt.IsZero() {
			summary.AppliedAt = sn.AppliedAt.UTC().Format(time.RFC3339)
			summary.Action = "applied"
		}
		var content ServerSnapshotContent
		if err := json.Unmarshal([]byte(sn.Content), &content); err == nil {
			if content.Server != nil {
				summary.ServerName = content.Server.Name
			} else {
				summary.Deleted = true
				summary.Action = "deleted"
			}
			summary.ProxyCount = len(content.Proxies)
			summary.VisitorCount = len(content.Visitors)
		}
		out = append(out, summary)
	}
	return out, nil
}

// resolveSnapshotActor 将快照 created_by 解析为结构化操作者类型与可读展示名，绝不向前端暴露裸用户记录 ID。
func (s *Service) resolveSnapshotActor(createdBy string, cache map[string][2]string) (string, string) {
	raw := strings.TrimSpace(createdBy)
	if raw == "" || raw == "anonymous" {
		return "unknown", ""
	}
	if cached, ok := cache[raw]; ok {
		return cached[0], cached[1]
	}
	var kind, label string
	switch {
	case strings.HasPrefix(raw, "system:"):
		kind = "system"
		label = strings.TrimSpace(strings.TrimPrefix(raw, "system:"))
		if label == "" {
			label = ModuleName
		}
	case raw == "admin":
		kind = "admin"
	default:
		if s.actorDisplayLookup != nil {
			disp, role, found, err := s.actorDisplayLookup(raw)
			if err != nil {
				s.logger.Warn("lookup snapshot actor display failed", "error", err)
				kind = "unknown"
			} else if !found {
				kind = "deleted_user"
			} else {
				if strings.EqualFold(strings.TrimSpace(role), "admin") {
					kind = "admin"
				} else {
					kind = "user"
				}
				label = strings.TrimSpace(disp)
			}
		} else {
			kind = "unknown"
		}
	}
	cache[raw] = [2]string{kind, label}
	return kind, label
}

// checkSnapshotSecretsExist 校验快照中所有仍需使用的密钥在密钥库中均存在；
// 若密钥已在历史密钥轮换或清理中被删除，返回清晰说明缺失密钥标识与处理建议的错误。
func (s *Service) checkSnapshotSecretsExist(
	ctx context.Context,
	srv AppliedServerConfig,
	proxies []ManualProxySnapshotEntry,
	visitors []ManualVisitorSnapshotEntry,
) error {
	if s.secrets == nil {
		return nil
	}
	type secretRef struct {
		loc string
		id  string
	}
	var refs []secretRef
	add := func(loc, id string) {
		id = strings.TrimSpace(id)
		if id != "" {
			refs = append(refs, secretRef{loc: loc, id: id})
		}
	}
	// 若关联 Agent，auth_secret 将从当前 Agent 重新派生，仅检查非 Agent 场景的 auth_secret 与 tls_client_key。
	if strings.TrimSpace(srv.Agent) == "" {
		add("server.auth_secret", srv.AuthSecret)
	}
	add("server.tls_client_key", srv.TLSClientKey)
	for _, p := range proxies {
		prefix := fmt.Sprintf("proxy[%s]", p.Config.Name)
		add(prefix+".secret_key", p.Config.SecretKey)
		add(prefix+".http_password", p.Config.HTTPPassword)
		add(prefix+".plugin_password", p.Config.PluginPassword)
		add(prefix+".plugin_tls_key", p.Config.PluginTLSKey)
	}
	for _, v := range visitors {
		prefix := fmt.Sprintf("visitor[%s]", v.Config.Name)
		add(prefix+".secret_key", v.Config.SecretKey)
	}

	var missing []string
	seen := make(map[string]struct{})
	for _, r := range refs {
		if _, checked := seen[r.id]; checked {
			continue
		}
		seen[r.id] = struct{}{}
		if _, err := s.secrets.Get(ctx, r.id); err != nil {
			if errors.Is(err, secret.ErrNotFound) {
				missing = append(missing, fmt.Sprintf("%s=%s", r.loc, r.id))
				continue
			}
			return fmt.Errorf("verify snapshot secret %s (%s): %w", r.loc, r.id, err)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf(
			"%w: snapshot cannot be rolled back because referenced secret(s) were deleted (%s); recreate the credentials and update the configuration manually, or choose a newer snapshot whose secrets still exist",
			ErrInvalidInput,
			strings.Join(missing, ", "),
		)
	}
	return nil
}

type normalizedServerSnapshot struct {
	server   AppliedServerConfig
	proxies  []ManualProxySnapshotEntry
	visitors []ManualVisitorSnapshotEntry
}

// RollbackServerFromSnapshot 将选中快照载入该服务器手动行的期望配置（不动 applied，不动 owned 行），
// 之后用户按常规流程预览并应用。
//   - 与 UpdateServer 遵守相同的锁序（serverLock -> agent.LockAgentLink）和校验逻辑；
//   - 若快照关联 Agent，校验 Agent 仍存在并按当前 Agent 重新派生只读字段；
//   - 经由 PocketBase Save 写入服务器记录以保留关系字段校验；
//   - 提交后清理被本次回滚替换掉且仅被旧期望列引用的孤儿密钥。
func (s *Service) RollbackServerFromSnapshot(ctx context.Context, actor, ip, serverID, snapshotID string) (*RollbackServerResult, error) {
	cleanSrvID := strings.TrimSpace(serverID)
	cleanSnapID := strings.TrimSpace(snapshotID)
	snap, err := s.loadAndPrecheckServerSnapshot(ctx, cleanSrvID, cleanSnapID)
	if err != nil {
		return nil, err
	}

	// 快照恢复关联 Agent 时按全局 6 层偏序在 lockServer 之前获取 lockAgentSync，持有至写事务结束。
	agentID := strings.TrimSpace(snap.server.Agent)
	unlockAgentSync := func() {}
	if agentID != "" {
		unlockAgentSync = s.lockAgentSync(agentID)
	}
	unlock := s.lockServer(cleanSrvID)
	unlockLink := func() {}
	released := false
	releaseLocks := func() {
		if released {
			return
		}
		released = true
		unlockLink()
		unlock()
		unlockAgentSync()
	}
	defer releaseLocks()

	if err := s.ensureServerNotPublishing(cleanSrvID); err != nil {
		return nil, err
	}
	srv, err := s.findServerRecord(cleanSrvID)
	if err != nil {
		return nil, err
	}
	proxies, err := s.listProxyRecords(cleanSrvID)
	if err != nil {
		return nil, err
	}
	visitors, err := s.listVisitorRecords(cleanSrvID)
	if err != nil {
		return nil, err
	}

	// 2. 持有 agentSyncLock -> serverLock 后按相同锁序获取 agent linkLock，校验关联 Agent 仍存在并按当前 Agent 重新派生只读连接字段。
	if agentID != "" {
		if prov := s.getAgentProvider(); prov != nil {
			unlockLink = prov.LockAgentLink(agentID)
		}
	}

	normSrvInput, manualProxies, oldDesiredSecrets, err := s.validateSnapshotForServerLocked(ctx, srv, proxies, visitors, snap)
	if err != nil {
		return nil, err
	}

	// 4. 在单事务中将快照载入手动行的期望配置（绝不修改 applied，绝不触碰 owned 代理），
	// 服务器记录走 PocketBase Save 以保留 relation 校验。
	if err := s.applySnapshotDesiredTx(ctx, srv.Id, normSrvInput, snap, manualProxies, visitors); err != nil {
		return nil, err
	}

	pendingCount, detached, err := s.collectRollbackPostStateLocked(cleanSrvID, oldDesiredSecrets)
	if err != nil {
		return nil, err
	}
	releaseLocks()

	if len(detached) > 0 {
		s.cleanupUnreferencedSecrets(ctx, actor, ip, detached)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.rollback_load",
		Target: cleanSrvID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"snapshot_id":           cleanSnapID,
			"pending_changes_count": pendingCount,
		},
		IP: ip,
	})
	return &RollbackServerResult{
		ServerID:            cleanSrvID,
		SnapshotID:          cleanSnapID,
		PendingChangesCount: pendingCount,
	}, nil
}

func (s *Service) loadAndPrecheckServerSnapshot(ctx context.Context, cleanSrvID, cleanSnapID string) (*normalizedServerSnapshot, error) {
	if cleanSrvID == "" || cleanSnapID == "" {
		return nil, fmt.Errorf("%w: server_id and snapshot_id are required", ErrInvalidInput)
	}
	if s.snapshots == nil {
		return nil, errors.New("snapshot store unavailable")
	}

	snap, err := s.snapshots.Get(ctx, cleanSnapID)
	if err != nil {
		if errors.Is(err, snapshot.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if snap.Module != ModuleName || snap.Target != serverTarget(cleanSrvID) {
		return nil, ErrNotFound
	}
	var content ServerSnapshotContent
	if err := json.Unmarshal([]byte(snap.Content), &content); err != nil {
		return nil, fmt.Errorf("parse tunnel server snapshot %s: %w", cleanSnapID, err)
	}
	if content.Server == nil {
		return nil, fmt.Errorf("%w: cannot roll back to a server deletion snapshot", ErrInvalidInput)
	}

	targetSrv := normalizeAppliedServer(*content.Server)
	normProxies := make([]ManualProxySnapshotEntry, 0, len(content.Proxies))
	for _, entry := range content.Proxies {
		normProxies = append(normProxies, ManualProxySnapshotEntry{
			ID:     entry.ID,
			Config: normalizeAppliedProxy(entry.Config),
		})
	}
	normVisitors := make([]ManualVisitorSnapshotEntry, 0, len(content.Visitors))
	for _, entry := range content.Visitors {
		normVisitors = append(normVisitors, ManualVisitorSnapshotEntry{
			ID:             entry.ID,
			Config:         normalizeAppliedVisitor(entry.Config),
			FallbackToName: entry.FallbackToName,
		})
	}

	// 1. 先检查快照引用的密钥是否仍存在，若已被清理则给出明确缺失密钥与处理指引。
	if err := s.checkSnapshotSecretsExist(ctx, targetSrv, normProxies, normVisitors); err != nil {
		return nil, err
	}
	return &normalizedServerSnapshot{
		server:   targetSrv,
		proxies:  normProxies,
		visitors: normVisitors,
	}, nil
}

func (s *Service) validateSnapshotForServerLocked(
	ctx context.Context,
	srv *core.Record,
	proxies, visitors []*core.Record,
	snap *normalizedServerSnapshot,
) (ServerInput, []*core.Record, []string, error) {
	srvIn, err := s.applyAgentDerivedInput(ctx, appliedServerToInput(snap.server))
	if err != nil {
		return ServerInput{}, nil, nil, fmt.Errorf("snapshot linked agent invalid or deleted: %w", err)
	}
	normSrvInput, err := s.validateServerInput(ctx, srvIn, snap.server.Enabled)
	if err != nil {
		return ServerInput{}, nil, nil, fmt.Errorf("snapshot server config invalid: %w", err)
	}
	normSrvInput.AgentID = srvIn.AgentID
	for _, sp := range snap.proxies {
		if _, err := s.validateProxyInput(ctx, appliedProxyToInput(sp.Config), sp.Config.Enabled); err != nil {
			return ServerInput{}, nil, nil, fmt.Errorf("snapshot proxy %q invalid: %w", sp.Config.Name, err)
		}
	}
	for _, sv := range snap.visitors {
		if _, err := s.validateVisitorInput(ctx, "", "", appliedVisitorToInput(sv.Config), sv.Config.Enabled); err != nil {
			return ServerInput{}, nil, nil, fmt.Errorf("snapshot visitor %q invalid: %w", sv.Config.Name, err)
		}
	}

	// 记录回滚前的期望列密钥，用于提交后清理被回滚替换掉且已不再被期望或 applied 引用的孤儿密钥。
	oldDesiredSecrets := collectDesiredManualSecrets(srv, proxies, visitors)

	// 3. 检查快照中的手动代理是否与现存 owned 代理发生名称或域名冲突（拒绝回滚并给出清晰说明）。
	ownedProxies := make([]*core.Record, 0)
	manualProxies := make([]*core.Record, 0, len(proxies))
	for _, p := range proxies {
		if strings.TrimSpace(p.GetString("owned_by")) != "" {
			ownedProxies = append(ownedProxies, p)
		} else {
			manualProxies = append(manualProxies, p)
		}
	}
	if err := checkSnapshotOwnedProxyConflicts(snap.proxies, ownedProxies); err != nil {
		return ServerInput{}, nil, nil, err
	}

	if err := s.ensureServerNameNotPublishing(normSrvInput.Name); err != nil {
		return ServerInput{}, nil, nil, err
	}
	if err := s.ensureUniqueServerNameForPlan(s.app, normSrvInput.Name, srv.Id, map[string]bool{srv.Id: true}); err != nil {
		return ServerInput{}, nil, nil, err
	}
	return normSrvInput, manualProxies, oldDesiredSecrets, nil
}

func checkSnapshotOwnedProxyConflicts(normProxies []ManualProxySnapshotEntry, ownedProxies []*core.Record) error {
	for _, sp := range normProxies {
		for _, op := range ownedProxies {
			owner := strings.TrimSpace(op.GetString("owned_by"))
			if strings.TrimSpace(op.GetString("name")) == sp.Config.Name {
				return &OwnerConflictError{
					ConflictID:    op.Id,
					ConflictOwner: owner,
					Resource:      "frp_proxy",
					ConflictName:  sp.Config.Name,
					ConflictField: "name",
					Detail:        fmt.Sprintf("snapshot proxy %q conflicts with existing owned proxy %q (owned by %s)", sp.Config.Name, op.GetString("name"), owner),
				}
			}
			if len(sp.Config.CustomDomains) > 0 {
				ownedDomains := lowerNonEmpty(decodeStringSlice(op, "custom_domains"))
				for _, d := range lowerNonEmpty(sp.Config.CustomDomains) {
					if slices.Contains(ownedDomains, d) {
						return &OwnerConflictError{
							ConflictID:    op.Id,
							ConflictOwner: owner,
							Resource:      "frp_proxy",
							ConflictName:  d,
							ConflictField: "custom_domains",
							Detail:        fmt.Sprintf("snapshot proxy %q domain %q conflicts with existing owned proxy %q (owned by %s)", sp.Config.Name, d, op.GetString("name"), owner),
						}
					}
				}
			}
		}
	}
	return nil
}

func collectDesiredManualSecrets(srv *core.Record, proxies, visitors []*core.Record) []string {
	ids := []string{srv.GetString("auth_secret"), srv.GetString("tls_client_key")}
	for _, p := range proxies {
		if strings.TrimSpace(p.GetString("owned_by")) == "" {
			ids = append(ids, proxySecretIDs(p)...)
		}
	}
	for _, v := range visitors {
		ids = append(ids, v.GetString("secret_key"))
	}
	return dedupeNonEmpty(ids)
}

func (s *Service) applySnapshotDesiredTx(
	ctx context.Context,
	srvID string,
	normSrvInput ServerInput,
	snap *normalizedServerSnapshot,
	manualProxies, visitors []*core.Record,
) error {
	return s.app.RunInTransaction(func(txApp core.App) error {
		if err := s.ensureServerNameNotPublishing(normSrvInput.Name); err != nil {
			return err
		}
		if err := s.ensureUniqueServerNameForPlan(txApp, normSrvInput.Name, srvID, map[string]bool{srvID: true}); err != nil {
			return err
		}
		txSrv, fErr := txApp.FindRecordById(collections.CollectionFRPServers, srvID)
		if fErr != nil {
			return fErr
		}
		applyServerFields(txSrv, normSrvInput, snap.server.Enabled, snap.server.AutoStart)
		txSrv.Set("pending_delete", false)
		if err := txApp.Save(txSrv); err != nil {
			return mapSaveError(err, "server configuration violates relation or unique constraint")
		}

		if err := applySnapshotProxiesTx(txApp, srvID, manualProxies, snap.proxies); err != nil {
			return err
		}
		if err := applySnapshotVisitorsTx(txApp, srvID, visitors, snap.visitors); err != nil {
			return err
		}

		// 事务内复检完整期望冲突（包含跨服务器访问者端口冲突）。
		reloadedSrv, err := txApp.FindRecordById(collections.CollectionFRPServers, srvID)
		if err != nil {
			return err
		}
		reloadedProxies, err := listProxyRecordsFromApp(txApp, srvID)
		if err != nil {
			return err
		}
		reloadedVisitors, err := listVisitorRecordsFromApp(txApp, srvID)
		if err != nil {
			return err
		}
		if err := s.validateServerDesiredState(ctx, txApp, reloadedSrv, reloadedProxies, reloadedVisitors, map[string]bool{srvID: true}); err != nil {
			return err
		}
		// 与手动编辑访问者路径对齐：同步校验与全库其他服务器未发布草稿访问者的本地监听端口冲突。
		for _, v := range reloadedVisitors {
			if v.GetBool("pending_delete") {
				continue
			}
			if err := checkVisitorConflicts(txApp, v); err != nil {
				return err
			}
		}
		return nil
	})
}

func applySnapshotProxiesTx(txApp core.App, srvID string, manualProxies []*core.Record, normProxies []ManualProxySnapshotEntry) error {
	// 匹配手动代理：优先按 Name 复用（复用已存在的同名行并取消 pending_delete），其次按 ID 复用。
	manualByID := make(map[string]*core.Record, len(manualProxies))
	manualByName := make(map[string]*core.Record, len(manualProxies))
	for _, mp := range manualProxies {
		manualByID[mp.Id] = mp
		manualByName[strings.TrimSpace(mp.GetString("name"))] = mp
	}
	matchedProxyIDs := make(map[string]bool, len(normProxies))
	type proxyPlan struct {
		existing *core.Record
		entry    ManualProxySnapshotEntry
	}
	pPlans := make([]proxyPlan, len(normProxies))
	for i, sp := range normProxies {
		pPlans[i] = proxyPlan{entry: sp}
		if m, ok := manualByName[sp.Config.Name]; ok && !matchedProxyIDs[m.Id] {
			pPlans[i].existing = m
			matchedProxyIDs[m.Id] = true
		}
	}
	for i, sp := range normProxies {
		if pPlans[i].existing != nil || sp.ID == "" {
			continue
		}
		if m, ok := manualByID[sp.ID]; ok && !matchedProxyIDs[m.Id] {
			pPlans[i].existing = m
			matchedProxyIDs[m.Id] = true
		}
	}

	// 快照中不再存在的手动代理：未发布行直接物理删除，已发布行标记 pending_delete；
	// 若快照需要重建与旧 pending_delete 行同名的代理，上方按 Name 匹配已直接复用该行并取消 pending_delete。
	for _, mp := range manualProxies {
		if matchedProxyIDs[mp.Id] {
			continue
		}
		ap, aErr := decodeAppliedProxy(mp)
		if aErr != nil {
			return aErr
		}
		if ap == nil {
			if err := txApp.Delete(mp); err != nil {
				return err
			}
		} else {
			if err := updateProxyColsTx(txApp, mp.Id, map[string]any{"pending_delete": true}); err != nil {
				return err
			}
		}
	}

	proxyPairs := make([]renamePair, 0, len(pPlans))
	for _, pl := range pPlans {
		if pl.existing != nil {
			proxyPairs = append(proxyPairs, renamePair{record: pl.existing, targetName: pl.entry.Config.Name})
		}
	}
	if err := twoPhaseRenameProxiesTx(txApp, proxyPairs); err != nil {
		return err
	}

	pxyCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		return err
	}
	for _, pl := range pPlans {
		if pl.existing != nil {
			cols := proxyConfigCols(appliedProxyToInput(pl.entry.Config), pl.entry.Config.Enabled)
			cols["pending_delete"] = false
			if err := updateProxyColsTx(txApp, pl.existing.Id, cols); err != nil {
				return err
			}
		} else {
			rec := core.NewRecord(pxyCol)
			if pl.entry.ID != "" {
				if _, existsErr := txApp.FindRecordById(collections.CollectionFRPProxies, pl.entry.ID); existsErr != nil {
					rec.Id = pl.entry.ID
				}
			}
			rec.Set("server", srvID)
			applyProxyFields(rec, appliedProxyToInput(pl.entry.Config), pl.entry.Config.Enabled)
			rec.Set("boot_status", "offline")
			rec.Set("last_error", "")
			rec.Set("owned_by", "")
			rec.Set("applied", "")
			rec.Set("pending_delete", false)
			if err := txApp.Save(rec); err != nil {
				return err
			}
		}
	}
	return nil
}

func applySnapshotVisitorsTx(txApp core.App, srvID string, visitors []*core.Record, normVisitors []ManualVisitorSnapshotEntry) error {
	// 匹配访问者：优先按 Name 复用，其次按 ID 复用。
	visByID := make(map[string]*core.Record, len(visitors))
	visByName := make(map[string]*core.Record, len(visitors))
	for _, v := range visitors {
		visByID[v.Id] = v
		visByName[strings.TrimSpace(v.GetString("name"))] = v
	}
	matchedVisIDs := make(map[string]bool, len(normVisitors))
	type visPlan struct {
		existing *core.Record
		entry    ManualVisitorSnapshotEntry
		finalID  string
	}
	vPlans := make([]visPlan, len(normVisitors))
	for i, sv := range normVisitors {
		vPlans[i] = visPlan{entry: sv}
		if m, ok := visByName[sv.Config.Name]; ok && !matchedVisIDs[m.Id] {
			vPlans[i].existing = m
			matchedVisIDs[m.Id] = true
		}
	}
	for i, sv := range normVisitors {
		if vPlans[i].existing != nil || sv.ID == "" {
			continue
		}
		if m, ok := visByID[sv.ID]; ok && !matchedVisIDs[m.Id] {
			vPlans[i].existing = m
			matchedVisIDs[m.Id] = true
		}
	}

	for _, v := range visitors {
		if matchedVisIDs[v.Id] {
			continue
		}
		av, aErr := decodeAppliedVisitor(v)
		if aErr != nil {
			return aErr
		}
		if av == nil {
			if err := txApp.Delete(v); err != nil {
				return err
			}
		} else {
			if err := applyVisitorColsTx(txApp, v.Id, map[string]any{"pending_delete": true}); err != nil {
				return err
			}
		}
	}

	visPairs := make([]renamePair, 0, len(vPlans))
	for _, pl := range vPlans {
		if pl.existing != nil {
			visPairs = append(visPairs, renamePair{record: pl.existing, targetName: pl.entry.Config.Name})
		}
	}
	if err := twoPhaseRenameVisitorsTx(txApp, visPairs); err != nil {
		return err
	}

	visCol, err := txApp.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
	if err != nil {
		return err
	}
	finalVisIDByOrigID := make(map[string]string, len(vPlans))
	finalVisIDByName := make(map[string]string, len(vPlans))
	for i := range vPlans {
		pl := &vPlans[i]
		cfgNoFB := pl.entry.Config
		cfgNoFB.FallbackTo = ""
		if pl.existing != nil {
			cols := visitorConfigCols(cfgNoFB)
			cols["pending_delete"] = false
			if err := applyVisitorColsTx(txApp, pl.existing.Id, cols); err != nil {
				return err
			}
			pl.finalID = pl.existing.Id
		} else {
			rec := core.NewRecord(visCol)
			if pl.entry.ID != "" {
				if _, existsErr := txApp.FindRecordById(collections.CollectionFRPVisitors, pl.entry.ID); existsErr != nil {
					rec.Id = pl.entry.ID
				}
			}
			rec.Set("server", srvID)
			applyVisitorFields(rec, appliedVisitorToInput(cfgNoFB), cfgNoFB.Enabled)
			rec.Set("applied", "")
			rec.Set("pending_delete", false)
			if err := txApp.Save(rec); err != nil {
				return err
			}
			pl.finalID = rec.Id
		}
		if pl.entry.ID != "" {
			finalVisIDByOrigID[pl.entry.ID] = pl.finalID
		}
		finalVisIDByName[pl.entry.Config.Name] = pl.finalID
	}
	// 回填访问者 fallback_to 文本引用。
	for _, pl := range vPlans {
		fb := ""
		if pl.entry.Config.FallbackTo != "" {
			fb = finalVisIDByOrigID[pl.entry.Config.FallbackTo]
		}
		if fb == "" && pl.entry.FallbackToName != "" {
			fb = finalVisIDByName[pl.entry.FallbackToName]
		}
		if fb != "" && fb != pl.finalID {
			if err := applyVisitorColsTx(txApp, pl.finalID, map[string]any{"fallback_to": fb}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) collectRollbackPostStateLocked(cleanSrvID string, oldDesiredSecrets []string) (int, []string, error) {
	reSrv, err := s.findServerRecord(cleanSrvID)
	if err != nil {
		return 0, nil, err
	}
	reProxies, err := s.listProxyRecords(cleanSrvID)
	if err != nil {
		return 0, nil, err
	}
	reVisitors, err := s.listVisitorRecords(cleanSrvID)
	if err != nil {
		return 0, nil, err
	}
	pendingCount, err := countServerPendingChanges(reSrv, reProxies, reVisitors)
	if err != nil {
		return 0, nil, err
	}

	// 收集回滚后期望列仍在引用的密钥，释放锁后清理被替换掉且不再被任何期望或 applied 引用的旧密钥。
	newSet := toStringSet(collectDesiredManualSecrets(reSrv, reProxies, reVisitors))
	var detached []string
	for _, oldID := range oldDesiredSecrets {
		if _, kept := newSet[oldID]; !kept {
			detached = append(detached, oldID)
		}
	}
	return pendingCount, detached, nil
}
