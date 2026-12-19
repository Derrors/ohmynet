package managed

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// OwnerEntrySpec / OwnerSync* / ManagedStatus* / OwnerEntryStatus 复用 managedspec 共享值类型。
type (
	OwnerEntrySpec          = managedspec.OwnerEntrySpec
	OwnerSyncInstanceResult = managedspec.OwnerSyncInstanceResult
	OwnerSyncResult         = managedspec.OwnerSyncResult
	ManagedStatusInstance   = managedspec.ManagedStatusInstance
	ManagedStatusSummary    = managedspec.ManagedStatusSummary
	OwnerEntryStatus        = managedspec.OwnerEntryStatus
)

type normalizedOwnerEntry struct {
	kind  string
	value string
	note  string
}

func normalizeOwnerEntries(entries []OwnerEntrySpec) ([]normalizedOwnerEntry, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	seen := make(map[entryKey]struct{}, len(entries))
	out := make([]normalizedOwnerEntry, 0, len(entries))
	for _, raw := range entries {
		kind, normVal, err := ValidateAndNormalizeEntry(raw.Kind, raw.Value)
		if err != nil {
			return nil, err
		}
		k := entryKey{kind: kind, value: normVal}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, normalizedOwnerEntry{
			kind:  kind,
			value: normVal,
			note:  strings.TrimSpace(raw.Note),
		})
	}
	return out, nil
}

// OwnerSync 将指定外部所有者（例如 "frp_server:<id>"）的期望托管条目同步到所有开启 manage_config=true 的 mihomo 实例。
//   - 不直接允许外部模块读写 mihomo_managed_entries 表（遵循 docs/design.md §9 模块边界）；
//   - 对 manage_config=false 的实例跳过且不写库；
//   - 默认仅写库并生成 Plan 供用户预览确认，不自动 Apply；
//   - 若某实例显式开启了 auto_apply_owned=true 且 Plan 有变更，则以 actor（如 "system:tunnel"）经由 Reconciler 自动 Apply 并写审计。
func (s *Service) OwnerSync(ctx context.Context, actor, owner string, entries []OwnerEntrySpec) (*OwnerSyncResult, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	if strings.TrimSpace(actor) == "" {
		actor = "system:" + cleanOwner
	}
	normEntries, err := normalizeOwnerEntries(entries)
	if err != nil {
		return nil, err
	}

	instCol, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		return nil, err
	}
	var instances []*core.Record
	if err := s.app.RecordQuery(instCol).OrderBy("created ASC", "id ASC").All(&instances); err != nil {
		return nil, err
	}

	res := &OwnerSyncResult{
		Owner:     cleanOwner,
		Instances: make([]OwnerSyncInstanceResult, 0, len(instances)),
	}
	var syncErrs []error
	for _, inst := range instances {
		if !inst.GetBool("manage_config") {
			res.UnmanagedCount++
			continue
		}
		res.ManagedCount++
		instRes, syncErr := s.syncOwnerForInstance(ctx, actor, inst, cleanOwner, normEntries)
		if syncErr != nil {
			syncErrs = append(syncErrs, fmt.Errorf("instance %s (%s): %w", inst.Id, inst.GetString("name"), syncErr))
			res.Instances = append(res.Instances, OwnerSyncInstanceResult{
				InstanceID:   inst.Id,
				InstanceName: inst.GetString("name"),
				SyncError:    syncErr.Error(),
			})
			continue
		}
		res.Instances = append(res.Instances, *instRes)
	}
	return res, errors.Join(syncErrs...)
}

// ListOwnersByPrefix 返回所有托管条目中 owned_by 以指定前缀开头的去重有序列表（供外部模块兜底清理孤儿条目）。
func (s *Service) ListOwnersByPrefix(_ context.Context, prefix string) ([]string, error) {
	p := strings.TrimSpace(prefix)
	if p == "" {
		return nil, fmt.Errorf("%w: owner prefix is required", ErrInvalidInput)
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoManagedEntries)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.NewExp("[[owned_by]] LIKE {:prefix}", dbx.Params{"prefix": p + "%"})).
		All(&recs); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(recs))
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		owner := strings.TrimSpace(r.GetString("owned_by"))
		if owner == "" || !strings.HasPrefix(owner, p) {
			continue
		}
		if _, dup := seen[owner]; dup {
			continue
		}
		seen[owner] = struct{}{}
		out = append(out, owner)
	}
	sort.Strings(out)
	return out, nil
}

// OwnerSyncInstance 将指定外部所有者的期望条目同步到单个 mihomo 实例（常用于实例从 manage_config=false 切到 true 时补齐）。
func (s *Service) OwnerSyncInstance(ctx context.Context, actor, instanceID, owner string, entries []OwnerEntrySpec) (*OwnerSyncInstanceResult, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	if strings.TrimSpace(actor) == "" {
		actor = "system:" + cleanOwner
	}
	normEntries, err := normalizeOwnerEntries(entries)
	if err != nil {
		return nil, err
	}
	inst, err := s.findInstanceRecord(instanceID)
	if err != nil {
		return nil, err
	}
	if !inst.GetBool("manage_config") {
		return &OwnerSyncInstanceResult{
			InstanceID:   inst.Id,
			InstanceName: inst.GetString("name"),
		}, nil
	}
	return s.syncOwnerForInstance(ctx, actor, inst, cleanOwner, normEntries)
}

func (s *Service) syncOwnerForInstance(
	ctx context.Context,
	actor string,
	inst *core.Record,
	owner string,
	desired []normalizedOwnerEntry,
) (*OwnerSyncInstanceResult, error) {
	out := &OwnerSyncInstanceResult{
		InstanceID:   inst.Id,
		InstanceName: inst.GetString("name"),
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoManagedEntries)
	if err != nil {
		return nil, err
	}

	// 若开启 auto_apply_owned，在写入本次 owner 变更前先检查当前配置文件是否与现有托管条目完全同步。
	// 若同步前就已经存在未确认的手动改动（或其他未应用的变更），严禁自动 Apply 将其一并写入 mihomo。
	autoApplyEligibleBefore := false
	if inst.GetBool("auto_apply_owned") {
		if beforePlan, beforeErr := s.buildApplyPlan(ctx, inst.Id); beforeErr == nil && beforePlan != nil && beforePlan.preview != nil && beforePlan.preview.Noop {
			autoApplyEligibleBefore = true
		}
	}

	if err := s.reconcileOwnerEntriesTx(col, inst.Id, owner, desired, out); err != nil {
		return nil, err
	}

	if out.Added > 0 || out.Removed > 0 {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "mihomo.managed.owner_sync",
			Target: targetForInstance(inst.GetString("name")),
			Result: audit.ResultOK,
			Detail: map[string]any{
				"instance_id":      inst.Id,
				"owner":            owner,
				"added":            out.Added,
				"removed":          out.Removed,
				"skipped_conflict": out.SkippedConflict,
				"desired_count":    len(desired),
			},
			IP: "127.0.0.1",
		})
	}

	// 只生成 Plan，不自动 Apply（除非实例显式开启 auto_apply_owned=true）
	preview, planErr := s.PreviewApply(ctx, inst.Id)
	if planErr != nil {
		out.PlanError = planErr.Error()
		return out, nil
	}
	out.PlanID = preview.PlanID
	out.HasChanges = !preview.Noop
	out.Warnings = preview.Warnings

	managedAutoApplied, managedSkipped, applyStepWarns := s.maybeAutoApplyManagedOwnerSync(
		ctx, actor, inst, owner, preview, autoApplyEligibleBefore, out,
	)

	if err := s.syncFullModeDirectRulesAfterOwnerSync(
		ctx, actor, inst, owner, managedAutoApplied, managedSkipped, applyStepWarns, out,
	); err != nil {
		return nil, err
	}
	return out, nil
}

// reconcileOwnerEntriesTx 在单次写事务内对指定 owner 持有的托管条目执行删除过期项与新增/更新期望项。
func (s *Service) reconcileOwnerEntriesTx(
	col *core.Collection,
	instanceID, owner string,
	desired []normalizedOwnerEntry,
	out *OwnerSyncInstanceResult,
) error {
	desiredMap := make(map[entryKey]normalizedOwnerEntry, len(desired))
	for _, d := range desired {
		desiredMap[entryKey{kind: d.kind, value: d.value}] = d
	}

	return s.app.RunInTransaction(func(txApp core.App) error {
		var existingAll []*core.Record
		if err := txApp.RecordQuery(col).
			Where(dbx.HashExp{"instance": instanceID}).
			OrderBy("created ASC", "id ASC").
			All(&existingAll); err != nil {
			return err
		}

		byKey := make(map[entryKey]*core.Record, len(existingAll))
		ownedByMe := make(map[entryKey]*core.Record)
		for _, r := range existingAll {
			k := entryKey{kind: r.GetString("kind"), value: r.GetString("value")}
			byKey[k] = r
			if strings.TrimSpace(r.GetString("owned_by")) == owner {
				ownedByMe[k] = r
			}
		}

		// 1. 删除本 owner 不再需要的条目
		for k, r := range ownedByMe {
			if _, stillWanted := desiredMap[k]; !stillWanted {
				if err := txApp.Delete(r); err != nil {
					return fmt.Errorf("delete stale owned entry (%s, %s): %w", k.kind, k.value, err)
				}
				delete(byKey, k)
				out.Removed++
			}
		}

		// 2. 新增或更新期望条目；若同 (instance, kind, value) 已由手动或其他 owner 持有，跳过避免冲突与覆盖
		for _, d := range desired {
			k := entryKey{kind: d.kind, value: d.value}
			if existing, exists := byKey[k]; exists {
				if strings.TrimSpace(existing.GetString("owned_by")) != owner {
					out.SkippedConflict++
					continue
				}
				if existing.GetString("note") != d.note || !existing.GetBool("enabled") {
					existing.Set("note", d.note)
					existing.Set("enabled", true)
					if err := txApp.Save(existing); err != nil {
						return fmt.Errorf("update owned entry (%s, %s): %w", d.kind, d.value, err)
					}
				}
				continue
			}

			rec := core.NewRecord(col)
			rec.Set("instance", instanceID)
			rec.Set("kind", d.kind)
			rec.Set("value", d.value)
			rec.Set("owned_by", owner)
			rec.Set("note", d.note)
			rec.Set("enabled", true)
			if err := txApp.Save(rec); err != nil {
				return fmt.Errorf("create owned entry (%s, %s): %w", d.kind, d.value, err)
			}
			byKey[k] = rec
			out.Added++
		}
		return nil
	})
}

// maybeAutoApplyManagedOwnerSync 在开启 auto_apply_owned 且仅包含当前 owner 变更时自动执行托管块 Apply。
func (s *Service) maybeAutoApplyManagedOwnerSync(
	ctx context.Context,
	actor string,
	inst *core.Record,
	owner string,
	preview *PlanPreviewResponse,
	autoApplyEligibleBefore bool,
	out *OwnerSyncInstanceResult,
) (autoApplied bool, skipped bool, stepWarns []reconcile.StepWarning) {
	if !inst.GetBool("auto_apply_owned") || !out.HasChanges {
		return false, false, nil
	}
	allOwnedBySelf := len(preview.Changes) > 0
	for _, ch := range preview.Changes {
		if strings.TrimSpace(ch.OwnedBy) != owner {
			allOwnedBySelf = false
			break
		}
	}
	if !autoApplyEligibleBefore || !allOwnedBySelf {
		out.AutoApplySkipped = true
		out.AutoApplySkipReason = "pending_unconfirmed_changes"
		return false, true, nil
	}
	applyRes, applyErr := s.ApplyPlan(ctx, actor, "127.0.0.1", inst.Id, preview.PlanID)
	if applyErr != nil {
		out.ApplyError = applyErr.Error()
		return false, false, nil
	}
	out.AutoApplied = true
	out.HasChanges = false
	if sw := collectReconcileStepWarnings(applyRes); len(sw) > 0 {
		stepWarns = append(stepWarns, sw...)
		for _, w := range sw {
			out.Warnings = append(out.Warnings, WarningItem{Code: w.Code, Params: w.Params})
		}
	}
	return true, false, stepWarns
}

// syncFullModeDirectRulesAfterOwnerSync 在 proxy_mode=full 时通过桥接协同 rule_direct 变更并合并两段状态与告警。
func (s *Service) syncFullModeDirectRulesAfterOwnerSync(
	ctx context.Context,
	actor string,
	inst *core.Record,
	owner string,
	managedAutoApplied, managedSkipped bool,
	applyStepWarns []reconcile.StepWarning,
	out *OwnerSyncInstanceResult,
) error {
	// proxy_mode=full 时，rule_direct 由 proxy 编译器负责；
	// 上方托管块 Apply（如 fake-ip-filter / tun）已同步推进已部署哈希，
	// 此处再经由 proxy 接口核对接管模式并通知桥接完成 rule_direct 协同，保证合并后的标志绝不自相矛盾。
	ps, err := s.requireProxyStateBridge()
	if err != nil {
		return err
	}
	proxyState, err := ps.GetProxyState(ctx, inst.Id)
	if err != nil {
		return fmt.Errorf("read proxy mode for owner sync: %w", err)
	}
	proxyAutoApplied := false
	if strings.EqualFold(strings.TrimSpace(proxyState.ProxyMode), "full") {
		if bridge := s.getFullModeProxyBridge(); bridge != nil {
			pRes, bErr := bridge.OnManagedDirectRulesChanged(ctx, actor, inst.Id, owner, inst.GetBool("auto_apply_owned"))
			if bErr != nil {
				if out.ApplyError == "" {
					out.ApplyError = bErr.Error()
				}
				out.AutoApplied = false
			} else if pRes != nil {
				if pRes.PlanError != "" && out.PlanError == "" {
					out.PlanError = pRes.PlanError
				}
				if pRes.ApplyError != "" && out.ApplyError == "" {
					out.ApplyError = pRes.ApplyError
				}
				if len(pRes.WarningCodes) > 0 {
					applyStepWarns = append(applyStepWarns, pRes.WarningCodes...)
					for _, w := range pRes.WarningCodes {
						out.Warnings = append(out.Warnings, WarningItem{Code: w.Code, Params: w.Params})
					}
				}
				if pRes.HasChanges {
					out.HasChanges = true
					if pRes.PlanID != "" {
						out.PlanID = pRes.PlanID
					}
				}
				proxyAutoApplied = pRes.AutoApplied
				proxySkipped := pRes.AutoApplySkipped
				if proxySkipped {
					out.AutoApplySkipped = true
					if pRes.AutoApplySkipReason != "" {
						out.AutoApplySkipReason = pRes.AutoApplySkipReason
					}
				}
				// 标志不得自相矛盾——只有两段都没有跳过、没有报错且无残余待应用变更，并至少有一段自动应用时，AutoApplied 才为 true。
				if managedSkipped || proxySkipped || out.HasChanges || out.PlanError != "" || out.ApplyError != "" {
					out.AutoApplied = false
				} else if managedAutoApplied || pRes.AutoApplied {
					out.AutoApplied = true
					out.AutoApplySkipped = false
					out.AutoApplySkipReason = ""
				}
			}
		}
	}
	// 当托管块与代理全量两段均执行了自动应用且存在步骤告警时，将合并后的结构化告警统一写入实例状态
	//（0 告警时两段已在各自持锁执行内清过告警，不再在锁外做冗余清空），并附带路径及 full 模式基线防止覆盖并发复位或模式切换。
	if managedAutoApplied && proxyAutoApplied && len(applyStepWarns) > 0 {
		if recErr := ps.RecordApplyWarnings(ctx, inst.Id, applyStepWarns, ApplyWarningsBaseline{
			CheckPaths:      true,
			ConfigPath:      strings.TrimSpace(inst.GetString("config_path")),
			ReloadPath:      strings.TrimSpace(inst.GetString("reload_path")),
			RequireFullMode: true,
		}); recErr != nil {
			s.logger.Warn("failed to persist merged auto-apply warnings to proxy instance settings", "instance_id", inst.Id, "error", recErr)
		}
	}
	return nil
}

// ManagedStatusSummary 汇总全部 mihomo 实例的托管状态与待应用变更（只读，不修改配置文件也不产生额外 pendingPlan）。
func (s *Service) ManagedStatusSummary(ctx context.Context) (*ManagedStatusSummary, error) {
	instCol, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		return nil, err
	}
	var instances []*core.Record
	if err := s.app.RecordQuery(instCol).OrderBy("created ASC", "id ASC").All(&instances); err != nil {
		return nil, err
	}

	summary := &ManagedStatusSummary{
		TotalInstances: len(instances),
		Instances:      make([]ManagedStatusInstance, 0, len(instances)),
	}

	for _, inst := range instances {
		item := ManagedStatusInstance{
			InstanceID:     inst.Id,
			InstanceName:   inst.GetString("name"),
			ManageConfig:   inst.GetBool("manage_config"),
			AutoApplyOwned: inst.GetBool("auto_apply_owned"),
			Enabled:        inst.GetBool("enabled"),
		}
		if !item.ManageConfig {
			summary.UnmanagedInstances++
			summary.Instances = append(summary.Instances, item)
			continue
		}
		summary.ManagedInstances++
		pending, err := s.buildApplyPlan(ctx, inst.Id)
		if err != nil {
			item.Error = err.Error()
		} else if pending != nil && pending.preview != nil {
			item.HasPendingChanges = !pending.preview.Noop
			item.PendingChangeCount = len(pending.preview.Changes)
			item.Warnings = pending.preview.Warnings
			if item.HasPendingChanges {
				summary.PendingInstances++
				summary.HasAnyPendingChanges = true
			}
		}
		summary.Instances = append(summary.Instances, item)
	}
	return summary, nil
}

// OwnerManagedStatus 只读核对指定外部所有者（如 exposure:<id>）的期望条目在各开启 manage_config=true 的
// mihomo 实例上是否均已写入数据库并应用到配置文件（绝不修改数据库或配置文件）。
func (s *Service) OwnerManagedStatus(ctx context.Context, owner string, expected []OwnerEntrySpec) (*OwnerEntryStatus, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	normExpected, err := normalizeOwnerEntries(expected)
	if err != nil {
		return nil, err
	}
	wantKeys := make(map[entryKey]struct{}, len(normExpected))
	for _, e := range normExpected {
		wantKeys[entryKey{kind: e.kind, value: e.value}] = struct{}{}
	}

	ps, err := s.requireProxyStateBridge()
	if err != nil {
		return nil, err
	}
	instCol, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		return nil, err
	}
	entryCol, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoManagedEntries)
	if err != nil {
		return nil, err
	}

	var instances []*core.Record
	if err := s.app.RecordQuery(instCol).OrderBy("created ASC", "id ASC").All(&instances); err != nil {
		return nil, err
	}

	out := &OwnerEntryStatus{Owner: cleanOwner}
	for _, inst := range instances {
		if !inst.GetBool("manage_config") {
			continue
		}
		out.ManagedInstances++
		instName := inst.GetString("name")
		if instName == "" {
			instName = inst.Id
		}

		// 1. 核对数据库 mihomo_managed_entries 中该 owner 的期望条目是否完整存在（允许被同名手动/其他条目跳过冲突的不误判？若完全缺失必须报 missing）
		var recs []*core.Record
		if err := s.app.RecordQuery(entryCol).
			Where(dbx.HashExp{"instance": inst.Id, "enabled": true}).
			All(&recs); err != nil {
			out.ErrorInstances = append(out.ErrorInstances, fmt.Sprintf("%s: %v", instName, err))
			continue
		}
		haveKeys := make(map[entryKey]struct{}, len(recs))
		for _, r := range recs {
			k := entryKey{kind: r.GetString("kind"), value: r.GetString("value")}
			if strings.TrimSpace(r.GetString("owned_by")) == cleanOwner {
				haveKeys[k] = struct{}{}
			} else if _, wanted := wantKeys[k]; wanted {
				// 若用户此前手动写了完全同 kind+value 的条目（OwnerSync 跳过冲突），条目本身已存在，不误报缺失
				haveKeys[k] = struct{}{}
			}
		}
		missing := false
		for wk := range wantKeys {
			if _, ok := haveKeys[wk]; !ok {
				missing = true
				break
			}
		}
		if missing {
			out.MissingInstances = append(out.MissingInstances, instName)
			continue
		}

		// 2. 核对这些条目是否已应用到配置文件
		pending, pErr := s.buildApplyPlan(ctx, inst.Id)
		if pErr != nil {
			out.ErrorInstances = append(out.ErrorInstances, fmt.Sprintf("%s: %v", instName, pErr))
			continue
		}
		ownerPending := false
		if pending != nil && pending.preview != nil && !pending.preview.Noop {
			for _, chg := range pending.preview.Changes {
				if strings.TrimSpace(chg.OwnedBy) == cleanOwner {
					ownerPending = true
					break
				}
				if _, ok := wantKeys[entryKey{kind: chg.Kind, value: chg.Value}]; ok {
					ownerPending = true
					break
				}
			}
		}
		// proxy_mode=full 时，buildApplyPlan 跳过了 rules 段，
		// 因此需双向核对配置文件 rules：
		//   1. 期望的 rule_direct 均已生效（若存在同名非托管用户规则，视同去重跳过不误报待确认）；
		//   2. 配置文件中任何带 owner=<cleanOwner> 的托管 rule_direct 行，若已不在期望集合中（残留条目），均判为待确认。
		if !ownerPending {
			proxyState, stateErr := ps.GetProxyState(ctx, inst.Id)
			if stateErr != nil {
				out.ErrorInstances = append(out.ErrorInstances, fmt.Sprintf("%s: %v", instName, stateErr))
				continue
			}
			if strings.EqualFold(strings.TrimSpace(proxyState.ProxyMode), "full") {
				_, cfgPath, cfgErr := s.requireManagedInstance(inst.Id)
				if cfgErr != nil {
					out.ErrorInstances = append(out.ErrorInstances, fmt.Sprintf("%s: %v", instName, cfgErr))
					continue
				}
				rawCfg, _, rErr := ReadRegularConfigWithFS(s.getFS(), cfgPath)
				if rErr != nil {
					out.ErrorInstances = append(out.ErrorInstances, fmt.Sprintf("%s: %v", instName, rErr))
					continue
				}
				inspected, iErr := InspectConfig(rawCfg)
				if iErr != nil {
					out.ErrorInstances = append(out.ErrorInstances, fmt.Sprintf("%s: %v", instName, iErr))
					continue
				}
				presentDirect := make(map[string]bool)
				for _, item := range inspected.ManagedItems {
					if item.Kind != KindRuleDirect {
						continue
					}
					presentDirect[item.Value] = true
					if strings.TrimSpace(item.OwnedBy) == cleanOwner {
						if _, stillWanted := wantKeys[entryKey{kind: KindRuleDirect, value: item.Value}]; !stillWanted {
							ownerPending = true
							break
						}
					}
				}
				if !ownerPending {
					unmanagedDirect := collectUnmanagedDirectRuleDomains(rawCfg)
					for wk := range wantKeys {
						if wk.kind == KindRuleDirect && !presentDirect[wk.value] && !unmanagedDirect[wk.value] {
							ownerPending = true
							break
						}
					}
				}
			}
		}
		if ownerPending {
			out.PendingInstances++
		} else {
			out.SyncedInstances++
		}
	}
	return out, nil
}

// collectUnmanagedDirectRuleDomains 扫描配置文件 rules 列表中不带 # ohmynet:managed 标记的 DOMAIN,<domain>,DIRECT 规则，
// 用于在 full 模式下与重复规则过滤逻辑保持一致。
func collectUnmanagedDirectRuleDomains(rawCfg []byte) map[string]bool {
	out := make(map[string]bool)
	doc, lines, _, err := parseSingleYAMLDoc(rawCfg)
	if err != nil || doc == nil || len(doc.Content) == 0 {
		return out
	}
	root := doc.Content[0]
	_, seqVal := findMapKey(root, "rules")
	if seqVal == nil {
		return out
	}
	for _, item := range seqVal.Content {
		if item.Line >= 1 && item.Line <= len(lines) {
			if ok, _ := parseManagedMarker(lines[item.Line-1].text); ok {
				continue
			}
		}
		eq := canonicalEquivKey(KindRuleDirect, item.Value)
		if strings.HasPrefix(eq, "DOMAIN,") && strings.HasSuffix(eq, ",DIRECT") {
			dom := strings.TrimSuffix(strings.TrimPrefix(eq, "DOMAIN,"), ",DIRECT")
			if dom != "" {
				out[dom] = true
			}
		}
	}
	return out
}
