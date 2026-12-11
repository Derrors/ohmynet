package managed

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// OwnerEntrySpec 描述由外部模块（如 tunnel 的 frp_server:<id>）声明的一条期望托管条目。
type OwnerEntrySpec struct {
	Kind  string
	Value string
	Note  string
}

// OwnerSyncInstanceResult 描述单个受管 mihomo 实例同步外部所有者条目后的结果。
type OwnerSyncInstanceResult struct {
	InstanceID          string        `json:"instance_id"`
	InstanceName        string        `json:"instance_name"`
	Added               int           `json:"added"`
	Removed             int           `json:"removed"`
	SkippedConflict     int           `json:"skipped_conflict"`
	PlanID              string        `json:"plan_id,omitempty"`
	HasChanges          bool          `json:"has_changes"`
	AutoApplied         bool          `json:"auto_applied"`
	AutoApplySkipped    bool          `json:"auto_apply_skipped,omitempty"`
	AutoApplySkipReason string        `json:"auto_apply_skip_reason,omitempty"`
	Warnings            []WarningItem `json:"warnings,omitempty"`
	SyncError           string        `json:"sync_error,omitempty"`
	PlanError           string        `json:"plan_error,omitempty"`
	ApplyError          string        `json:"apply_error,omitempty"`
}

// OwnerSyncResult 汇总一次 OwnerSync 对全部 mihomo 实例的同步结果。
type OwnerSyncResult struct {
	Owner          string                    `json:"owner"`
	ManagedCount   int                       `json:"managed_count"`
	UnmanagedCount int                       `json:"unmanaged_count"`
	Instances      []OwnerSyncInstanceResult `json:"instances"`
}

// ManagedStatusInstance 描述单个 mihomo 实例的托管状态与待应用变更摘要。
type ManagedStatusInstance struct {
	InstanceID         string        `json:"instance_id"`
	InstanceName       string        `json:"instance_name"`
	ManageConfig       bool          `json:"manage_config"`
	AutoApplyOwned     bool          `json:"auto_apply_owned"`
	Enabled            bool          `json:"enabled"`
	HasPendingChanges  bool          `json:"has_pending_changes"`
	PendingChangeCount int           `json:"pending_change_count"`
	Warnings           []WarningItem `json:"warnings,omitempty"`
	Error              string        `json:"error,omitempty"`
}

// ManagedStatusSummary 汇总全局 mihomo 托管配置状态，供 tunnel 页和托管页展示「有待应用的变更」或「未启用托管」提示。
type ManagedStatusSummary struct {
	TotalInstances       int                     `json:"total_instances"`
	ManagedInstances     int                     `json:"managed_instances"`
	UnmanagedInstances   int                     `json:"unmanaged_instances"`
	PendingInstances     int                     `json:"pending_instances"`
	HasAnyPendingChanges bool                    `json:"has_any_pending_changes"`
	Instances            []ManagedStatusInstance `json:"instances"`
}

// OwnerEntryStatus 描述指定外部所有者（如 exposure:<id>）的期望托管条目在所有受管 mihomo 实例上的落库与生效状态（M3d M3）。
type OwnerEntryStatus struct {
	Owner            string   `json:"owner"`
	ManagedInstances int      `json:"managed_instances"`
	SyncedInstances  int      `json:"synced_instances"`
	PendingInstances int      `json:"pending_instances"`
	MissingInstances []string `json:"missing_instances,omitempty"`
	ErrorInstances   []string `json:"error_instances,omitempty"`
}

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
//   - 不直接允许外部模块读写 mihomo_managed_entries 表（遵循 design §9 模块边界）；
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

	instCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionMihomoInstances)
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

// ListOwnersByPrefix 返回所有托管条目中 owned_by 以指定前缀开头的去重有序列表（供外部模块兜底清理孤儿条目，review-1 B3/S4）。
func (s *Service) ListOwnersByPrefix(_ context.Context, prefix string) ([]string, error) {
	p := strings.TrimSpace(prefix)
	if p == "" {
		return nil, fmt.Errorf("%w: owner prefix is required", ErrInvalidInput)
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionMihomoManagedEntries)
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

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionMihomoManagedEntries)
	if err != nil {
		return nil, err
	}

	// M6：若开启 auto_apply_owned，在写入本次 owner 变更前先检查当前配置文件是否与现有托管条目完全同步。
	// 若同步前就已经存在未确认的手动改动（或其他未应用的变更），严禁自动 Apply 将其一并写入 mihomo。
	autoApplyEligibleBefore := false
	if inst.GetBool("auto_apply_owned") {
		if beforePlan, beforeErr := s.buildApplyPlan(ctx, inst.Id); beforeErr == nil && beforePlan != nil && beforePlan.preview != nil && beforePlan.preview.Noop {
			autoApplyEligibleBefore = true
		}
	}

	desiredMap := make(map[entryKey]normalizedOwnerEntry, len(desired))
	for _, d := range desired {
		desiredMap[entryKey{kind: d.kind, value: d.value}] = d
	}

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		var existingAll []*core.Record
		if err := txApp.RecordQuery(col).
			Where(dbx.HashExp{"instance": inst.Id}).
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
			rec.Set("instance", inst.Id)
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
	}); err != nil {
		return nil, err
	}

	if out.Added > 0 || out.Removed > 0 {
		s.recordAudit(ctx, audit.Event{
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

	m3aAutoApplied := false
	m3aSkipped := false
	if inst.GetBool("auto_apply_owned") && out.HasChanges {
		allOwnedBySelf := len(preview.Changes) > 0
		for _, ch := range preview.Changes {
			if strings.TrimSpace(ch.OwnedBy) != owner {
				allOwnedBySelf = false
				break
			}
		}
		if !autoApplyEligibleBefore || !allOwnedBySelf {
			m3aSkipped = true
			out.AutoApplySkipped = true
			out.AutoApplySkipReason = "pending_unconfirmed_changes"
		} else if _, applyErr := s.ApplyPlan(ctx, actor, "127.0.0.1", inst.Id, preview.PlanID); applyErr != nil {
			out.ApplyError = applyErr.Error()
		} else {
			m3aAutoApplied = true
			out.AutoApplied = true
			out.HasChanges = false
		}
	}

	// M4a A5 #2 / B1：proxy_mode=full 时，rule_direct 由 proxy 编译器负责；
	// 上方托管块 Apply（如 fake-ip-filter / tun）已同步推进 last_proxy_apply_sha256，
	// 此处再通知 proxy 桥接完成 rule_direct 协同，并保证合并后的 AutoApplied / AutoApplySkipped 标志绝不自相矛盾。
	if strings.EqualFold(strings.TrimSpace(inst.GetString("proxy_mode")), "full") {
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
				if pRes.HasChanges {
					out.HasChanges = true
					if pRes.PlanID != "" {
						out.PlanID = pRes.PlanID
					}
				}
				proxySkipped := pRes.AutoApplySkipped
				if proxySkipped {
					out.AutoApplySkipped = true
					if pRes.AutoApplySkipReason != "" {
						out.AutoApplySkipReason = pRes.AutoApplySkipReason
					}
				}
				// B1：标志不得自相矛盾——只有两段都没有跳过、没有报错且无残余待应用变更，并至少有一段自动应用时，AutoApplied 才为 true。
				if m3aSkipped || proxySkipped || out.HasChanges || out.PlanError != "" || out.ApplyError != "" {
					out.AutoApplied = false
				} else if m3aAutoApplied || pRes.AutoApplied {
					out.AutoApplied = true
					out.AutoApplySkipped = false
					out.AutoApplySkipReason = ""
				}
			}
		}
	}
	return out, nil
}

// ManagedStatusSummary 汇总全部 mihomo 实例的托管状态与待应用变更（只读，不修改配置文件也不产生额外 pendingPlan）。
func (s *Service) ManagedStatusSummary(ctx context.Context) (*ManagedStatusSummary, error) {
	instCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionMihomoInstances)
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
// mihomo 实例上是否均已写入数据库并应用到配置文件（M3d M3，绝不修改数据库或配置文件）。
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

	instCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionMihomoInstances)
	if err != nil {
		return nil, err
	}
	entryCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionMihomoManagedEntries)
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
		// M4a A5 #3 / M1：proxy_mode=full 时，buildApplyPlan 跳过了 rules 段，
		// 因此需双向核对配置文件 rules：
		//   1. 期望的 rule_direct 均已生效（若存在同名非托管用户规则，视同 M2 去重跳过不误报待确认）；
		//   2. 配置文件中任何带 owner=<cleanOwner> 的托管 rule_direct 行，若已不在期望集合中（残留条目），均判为待确认！
		if !ownerPending && strings.EqualFold(strings.TrimSpace(inst.GetString("proxy_mode")), "full") {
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
				// M1：检查该 owner 在配置文件中是否存在已删除但尚未移除的残留托管行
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
		if ownerPending {
			out.PendingInstances++
		} else {
			out.SyncedInstances++
		}
	}
	return out, nil
}

// collectUnmanagedDirectRuleDomains 扫描配置文件 rules 列表中不带 # ohmynet:managed 标记的 DOMAIN,<domain>,DIRECT 规则，
// 用于在 full 模式下与 M2 重复规则过滤保持一致。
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
