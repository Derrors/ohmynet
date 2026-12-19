package managed

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/snapshot"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// Plan 预览（应用与回滚）
// -----------------------------------------------------------------------------

// PreviewApply 为指定实例生成应用托管条目的 Plan 预览（只读，不修改文件，绝不含正文或 diff 上下文）。
func (s *Service) PreviewApply(ctx context.Context, instanceID string) (*PlanPreviewResponse, error) {
	pending, err := s.buildApplyPlan(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	s.storePendingPlan(pending)
	return pending.preview, nil
}

// PreviewRollback 为指定实例生成「回滚到指定加密快照」的 Plan 预览（同样经由 Executor、审计与前置哈希校验）。
func (s *Service) PreviewRollback(ctx context.Context, instanceID, snapshotID string) (*PlanPreviewResponse, error) {
	ps, err := s.requireProxyStateBridge()
	if err != nil {
		return nil, err
	}
	inst, configPath, err := s.requireManagedInstance(instanceID)
	if err != nil {
		return nil, err
	}
	// full 模式下禁用整文件托管回滚（避免漏还原 provider 文件或破坏已部署状态），
	// 请改用 proxy 配置快照回滚接口（支持 scope=proxy_keys 或 scope=full_file）。
	proxyState, err := ps.GetProxyState(ctx, inst.Id)
	if err != nil {
		return nil, fmt.Errorf("read proxy mode before rollback preview: %w", err)
	}
	if strings.EqualFold(strings.TrimSpace(proxyState.ProxyMode), "full") {
		return nil, fmt.Errorf("%w: instance is in proxy_mode=full; use proxy snapshot rollback (scope=proxy_keys or full_file) instead", ErrConflict)
	}
	target := targetForInstance(inst.GetString("name"))
	snapTarget := snapshotTargetForInstance(inst.Id)

	origBytes, curInspected, snapID, snapBytes, targetInspected, err := s.loadRollbackConfigs(ctx, inst, configPath, snapTarget, snapshotID)
	if err != nil {
		return nil, err
	}

	latestSnapID := s.latestSnapshotID(ctx, snapTarget)
	changes, warnings, noop, unmanagedChangedLines, expectedDirect := computeRollbackDiffAndWarnings(origBytes, snapBytes, curInspected, targetInspected)
	pending := buildRollbackPendingPlan(
		inst, configPath, target, snapTarget, snapID, latestSnapID,
		curInspected, targetInspected, snapBytes, changes, warnings, noop, unmanagedChangedLines, expectedDirect,
	)
	s.storePendingPlan(pending)
	return pending.preview, nil
}

// loadRollbackConfigs 读取当前磁盘配置与目标快照并解析托管条目，校验快照归属关系。
func (s *Service) loadRollbackConfigs(
	ctx context.Context,
	inst *core.Record,
	configPath, snapTarget, snapshotID string,
) (origBytes []byte, curInspected *InspectResult, snapID string, snapBytes []byte, targetInspected *InspectResult, err error) {
	origBytes, _, err = readRegularConfigFile(configPath)
	if err != nil {
		return nil, nil, "", nil, nil, err
	}
	curInspected, err = InspectConfig(origBytes)
	if err != nil {
		return nil, nil, "", nil, nil, err
	}

	snap, plainContent, err := s.snapshots.GetDecrypted(ctx, snapshotID)
	if err != nil {
		if errors.Is(err, snapshot.ErrNotFound) {
			return nil, nil, "", nil, nil, ErrNotFound
		}
		return nil, nil, "", nil, nil, err
	}
	if snap.Module != ModuleName || snap.Target != snapTarget {
		return nil, nil, "", nil, nil, fmt.Errorf("%w: snapshot %q does not belong to instance %q", ErrInvalidInput, snapshotID, inst.GetString("name"))
	}

	bundle, _ := DecodeSnapshotBundle(plainContent)
	snapBytes = []byte(bundle.ConfigYAML)
	targetInspected, err = InspectConfig(snapBytes)
	if err != nil {
		return nil, nil, "", nil, nil, fmt.Errorf("snapshot content is not valid YAML: %w", err)
	}
	return origBytes, curInspected, snap.ID, snapBytes, targetInspected, nil
}

// computeRollbackDiffAndWarnings 计算当前配置与目标快照之间的托管差异、非托管变动行数与结构化告警。
func computeRollbackDiffAndWarnings(
	origBytes, snapBytes []byte,
	curInspected, targetInspected *InspectResult,
) (changes []EntryChange, warnings []WarningItem, noop bool, unmanagedChangedLines int, expectedDirect []string) {
	changes = diffManagedSnapshots(curInspected.ManagedItems, targetInspected.ManagedItems)
	noop = curInspected.SHA256 == targetInspected.SHA256
	warnings = make([]WarningItem, 0, 4)
	if !noop {
		warnings = append(warnings, WarningItem{Code: WarnReloadTunInterrupt})
	}
	if !targetInspected.StoreSelected {
		warnings = append(warnings, WarningItem{Code: WarnRollbackStoreSelectedOff})
	}

	// 比较去掉托管行后的非托管正文哈希，若有差异则仅返回变动行数（绝不返回正文内容），并提示数据库条目不同步。
	curUnmanaged := StripManagedLinesBytes(origBytes)
	targetUnmanaged := StripManagedLinesBytes(snapBytes)
	if SHA256Hex(curUnmanaged) != SHA256Hex(targetUnmanaged) {
		unmanagedChangedLines = countChangedLines(string(curUnmanaged), string(targetUnmanaged))
		if unmanagedChangedLines < 1 {
			unmanagedChangedLines = 1
		}
		warnings = append(warnings, WarningItem{
			Code:   WarnRollbackRevertsUnmanaged,
			Params: map[string]any{"lines": unmanagedChangedLines},
		})
	}

	if !noop {
		warnings = append(warnings, WarningItem{Code: WarnRollbackDBOutOfSync})
	}

	for _, m := range targetInspected.ManagedItems {
		if m.Kind == KindRuleDirect {
			expectedDirect = append(expectedDirect, m.Value)
		}
	}
	return changes, warnings, noop, unmanagedChangedLines, expectedDirect
}

func buildRollbackPendingPlan(
	inst *core.Record,
	configPath, target, snapTarget, snapID, latestSnapID string,
	curInspected, targetInspected *InspectResult,
	snapBytes []byte,
	changes []EntryChange,
	warnings []WarningItem,
	noop bool,
	unmanagedChangedLines int,
	expectedDirect []string,
) *pendingPlan {
	planID := core.GenerateDefaultRandomId()
	op := reconcile.OpUpdate
	if noop {
		op = reconcile.OpNoop
	}

	preview := &PlanPreviewResponse{
		PlanID:                planID,
		InstanceID:            inst.Id,
		InstanceName:          inst.GetString("name"),
		Target:                target,
		Mode:                  "rollback",
		RollbackSnapshotID:    snapID,
		BeforeSHA256:          curInspected.SHA256,
		AfterSHA256:           targetInspected.SHA256,
		Noop:                  noop,
		UnmanagedChangedLines: unmanagedChangedLines,
		Changes:               nonNilChanges(changes),
		Warnings:              warnings,
	}

	pending := &pendingPlan{
		id:                 planID,
		instanceID:         inst.Id,
		instanceName:       inst.GetString("name"),
		target:             target,
		snapshotTarget:     snapTarget,
		configPath:         configPath,
		reloadPath:         strings.TrimSpace(inst.GetString("reload_path")),
		mode:               "rollback",
		rollbackSnapshotID: snapID,
		beforeSHA256:       curInspected.SHA256,
		afterSHA256:        targetInspected.SHA256,
		newBytes:           snapBytes,
		expectedDirectVals: expectedDirect,
		snapNote:           fmt.Sprintf("backup before rollback to %s", snapID),
		preview:            preview,
	}

	change := reconcile.Change{
		Module: ModuleName,
		Target: target,
		Op:     op,
		Before: map[string]any{
			"sha256":      curInspected.SHA256,
			"snapshot_id": latestSnapID,
		},
		After: map[string]any{
			"sha256":                  targetInspected.SHA256,
			"rollback_to_snapshot_id": snapID,
			"unmanaged_changed_lines": unmanagedChangedLines,
			"entries":                 summarizeManagedItems(targetInspected.ManagedItems),
			"changes":                 changes,
		},
		Reversible: true,
		Payload: map[string]any{
			payloadKeyPendingPlan: pending,
		},
	}

	pending.plan = &reconcile.Plan{
		ID:      planID,
		Source:  fmt.Sprintf("mihomo_config:rollback:%s:%s", inst.Id, snapID),
		Changes: []reconcile.Change{change},
		Warns:   FormatPlanWarns(warnings),
	}
	return pending
}

func (s *Service) buildApplyPlan(ctx context.Context, instanceID string) (*pendingPlan, error) {
	ps, err := s.requireProxyStateBridge()
	if err != nil {
		return nil, err
	}
	inst, configPath, err := s.requireManagedInstance(instanceID)
	if err != nil {
		return nil, err
	}
	proxyState, err := ps.GetProxyState(ctx, inst.Id)
	if err != nil {
		return nil, fmt.Errorf("read proxy mode for managed plan: %w", err)
	}
	target := targetForInstance(inst.GetString("name"))
	snapTarget := snapshotTargetForInstance(inst.Id)

	origBytes, _, err := readRegularConfigFile(configPath)
	if err != nil {
		return nil, err
	}
	entries, err := s.listEntriesByInstance(inst.Id)
	if err != nil {
		return nil, err
	}

	editOpts := EditOptions{
		SkipRules: strings.EqualFold(strings.TrimSpace(proxyState.ProxyMode), "full"),
	}
	editRes, err := EditConfigWithOptions(origBytes, entries, editOpts)
	if err != nil {
		return nil, err
	}

	latestSnapID := s.latestSnapshotID(ctx, snapTarget)
	planID := core.GenerateDefaultRandomId()
	noop := editRes.BeforeSHA256 == editRes.AfterSHA256
	op := reconcile.OpUpdate
	if noop {
		op = reconcile.OpNoop
	}

	addCount, removeCount := countChanges(editRes.Changes)
	snapNote := fmt.Sprintf("backup before apply (+%d / -%d)", addCount, removeCount)

	previewWarnings := editRes.Warnings
	if noop {
		filtered := make([]WarningItem, 0, len(editRes.Warnings))
		for _, w := range editRes.Warnings {
			if w.Code == WarnReloadTunInterrupt {
				continue
			}
			filtered = append(filtered, w)
		}
		previewWarnings = filtered
	}

	preview := &PlanPreviewResponse{
		PlanID:       planID,
		InstanceID:   inst.Id,
		InstanceName: inst.GetString("name"),
		Target:       target,
		Mode:         "apply",
		BeforeSHA256: editRes.BeforeSHA256,
		AfterSHA256:  editRes.AfterSHA256,
		Noop:         noop,
		Changes:      nonNilChanges(editRes.Changes),
		Warnings:     previewWarnings,
	}

	pending := &pendingPlan{
		id:                 planID,
		instanceID:         inst.Id,
		instanceName:       inst.GetString("name"),
		target:             target,
		snapshotTarget:     snapTarget,
		configPath:         configPath,
		reloadPath:         strings.TrimSpace(inst.GetString("reload_path")),
		mode:               "apply",
		beforeSHA256:       editRes.BeforeSHA256,
		afterSHA256:        editRes.AfterSHA256,
		newBytes:           editRes.NewBytes,
		expectedDirectVals: editRes.EffectiveDirectVals,
		snapNote:           snapNote,
		preview:            preview,
	}

	change := reconcile.Change{
		Module: ModuleName,
		Target: target,
		Op:     op,
		Before: map[string]any{
			"sha256":      editRes.BeforeSHA256,
			"snapshot_id": latestSnapID,
		},
		After: map[string]any{
			"sha256":  editRes.AfterSHA256,
			"entries": summarizeManagedItems(editRes.AfterManaged),
			"changes": nonNilChanges(editRes.Changes),
		},
		Reversible: true,
		Payload: map[string]any{
			payloadKeyPendingPlan: pending,
		},
	}

	pending.plan = &reconcile.Plan{
		ID:      planID,
		Source:  fmt.Sprintf("mihomo_config:apply:%s", inst.Id),
		Changes: []reconcile.Change{change},
		Warns:   FormatPlanWarns(previewWarnings),
	}
	return pending, nil
}

// -----------------------------------------------------------------------------
// Apply、写后校验与回滚
// -----------------------------------------------------------------------------

// ApplyPlan 通过 Reconciler Executor 执行之前预览生成的 Plan（带实例级互斥锁与完整审计）。
func (s *Service) ApplyPlan(ctx context.Context, actor, ip, instanceID, planID string) (*reconcile.Result, error) {
	pending, err := s.consumePendingPlan(instanceID, planID)
	if err != nil {
		return nil, err
	}

	lock := s.instanceLock(pending.instanceID)
	lock.Lock()
	defer lock.Unlock()

	// 持实例锁后先复核实例托管状态、路径一致性以及 OpNoop 下的磁盘文件哈希，
	// 防止 Executor 短路 OpNoop 导致过期/被篡改的计划返回 200 并误清并发新产生的告警。
	var preErr error
	inst, configPath, reqErr := s.requireManagedInstance(pending.instanceID)
	if reqErr != nil {
		preErr = reqErr
	} else {
		curReloadPath := strings.TrimSpace(inst.GetString("reload_path"))
		if configPath != strings.TrimSpace(pending.configPath) || curReloadPath != strings.TrimSpace(pending.reloadPath) {
			preErr = fmt.Errorf("%w: instance config path changed since preview, please re-preview plan", ErrConfigModifiedExternally)
		} else if isPendingPlanNoop(pending) {
			curHash, _, hErr := HashRegularConfigWithFS(s.getFS(), configPath)
			if hErr != nil {
				preErr = hErr
			} else if curHash != pending.beforeSHA256 {
				preErr = fmt.Errorf("%w: config file was modified externally, please re-preview plan", ErrConfigModifiedExternally)
			}
		}
	}
	if preErr != nil {
		changesCount := 0
		if pending.preview != nil {
			changesCount = len(pending.preview.Changes)
		}
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "mihomo.managed." + pending.mode,
			Target: pending.target,
			Result: audit.ResultError,
			Detail: map[string]any{
				"plan_id":              pending.id,
				"instance_id":          pending.instanceID,
				"before_sha256":        pending.beforeSHA256,
				"after_sha256":         pending.afterSHA256,
				"changes_count":        changesCount,
				"rollback_snapshot_id": pending.rollbackSnapshotID,
				"error":                preErr.Error(),
			},
			IP: ip,
		})
		return nil, preErr
	}

	// 通过 reconcile.Change.Payload 显式传递运行时执行载荷与操作者，避免 context.WithValue 隐式旁路。
	execPlan := *pending.plan
	execChanges := make([]reconcile.Change, len(pending.plan.Changes))
	for i, ch := range pending.plan.Changes {
		ch.Payload = map[string]any{
			payloadKeyPendingPlan: pending,
			payloadKeyActor:       actor,
		}
		execChanges[i] = ch
	}
	execPlan.Changes = execChanges

	res, execErr := s.reconciler.Execute(ctx, actor, &execPlan)

	// 托管块手动或自动应用成功时，持实例锁同步记录/清除结构化告警（无告警时清除历史告警），
	// 并携带本次应用的路径基线防止覆盖并发实例复位。
	if execErr == nil {
		if ps, psErr := s.requireProxyStateBridge(); psErr == nil {
			stepWarns := collectReconcileStepWarnings(res)
			if recErr := ps.RecordApplyWarnings(ctx, pending.instanceID, stepWarns, ApplyWarningsBaseline{
				CheckPaths: true,
				ConfigPath: pending.configPath,
				ReloadPath: pending.reloadPath,
			}); recErr != nil {
				s.logger.Warn("failed to persist managed apply warnings to proxy instance settings", "instance_id", pending.instanceID, "error", recErr)
			}
		}
	}

	// 额外记录一条含操作者 IP 的摘要审计（绝不含正文）
	auditResult := audit.ResultOK
	if execErr != nil {
		auditResult = audit.ResultError
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "mihomo.managed." + pending.mode,
		Target: pending.target,
		Result: auditResult,
		Detail: map[string]any{
			"plan_id":              pending.id,
			"instance_id":          pending.instanceID,
			"before_sha256":        pending.beforeSHA256,
			"after_sha256":         pending.afterSHA256,
			"changes_count":        len(pending.preview.Changes),
			"rollback_snapshot_id": pending.rollbackSnapshotID,
		},
		IP: ip,
	})
	return res, execErr
}

func isPendingPlanNoop(pending *pendingPlan) bool {
	if pending == nil {
		return false
	}
	if pending.preview != nil && pending.preview.Noop {
		return true
	}
	if pending.plan == nil || len(pending.plan.Changes) == 0 {
		return false
	}
	for _, ch := range pending.plan.Changes {
		if ch.Op != reconcile.OpNoop {
			return false
		}
	}
	return true
}

// ApplyChange 实现 reconcile.Module：执行单步配置文件修改、加密快照、原子写回、重载、写后校验与策略组恢复。
func (s *Service) ApplyChange(ctx context.Context, c reconcile.Change) error {
	if proxyPayload, ok := c.Payload[payloadKeyProxyFull].(*proxyFullExecPayload); ok && proxyPayload != nil {
		return s.applyProxyFullChange(ctx, c, proxyPayload)
	}
	pending, _ := c.Payload[payloadKeyPendingPlan].(*pendingPlan)
	if pending == nil {
		return fmt.Errorf("%w: missing pending plan payload for %s", ErrPlanExpired, c.Target)
	}

	inst, configPath, err := s.requireManagedInstance(pending.instanceID)
	if err != nil {
		return err
	}
	pending.configPath = configPath
	pending.reloadPath = strings.TrimSpace(inst.GetString("reload_path"))

	// 第 1 步：前置哈希检查（同时读取权限与属主，拒绝符号链接）
	origBytes, origStat, err := readRegularConfigFile(configPath)
	if err != nil {
		return err
	}
	origMode := origStat.Mode().Perm()
	origUID, origGID, hasOrigOwner := extractFileOwner(origStat)

	curHash := SHA256Hex(origBytes)
	if curHash != pending.beforeSHA256 {
		return fmt.Errorf("%w: config file was modified externally, please re-preview plan", ErrConfigModifiedExternally)
	}

	ps, err := s.requireProxyStateBridge()
	if err != nil {
		return err
	}
	proxyState, err := ps.GetProxyState(ctx, inst.Id)
	if err != nil {
		return fmt.Errorf("read proxy state before managed apply: %w", err)
	}

	// 第 2 步：加密保存当前全文快照（按实例 ID 归档 mihomo_config:<instance_id>）；
	// full 模式下连同当前 provider 文件一起打包为 Bundle 快照，保持与 proxy 回滚路径一致。
	now := s.now().UTC()
	snapContent := string(origBytes)
	isFullMode := strings.EqualFold(strings.TrimSpace(proxyState.ProxyMode), "full")
	if isFullMode {
		if origProvs, _, pErr := ReadAllManagedProviderFiles(s.getFS(), configPath); pErr == nil {
			if bJSON, bErr := EncodeSnapshotBundleWithManaged(origBytes, origProvs, proxyState.LastApplyState.ManagedProviderFiles); bErr == nil {
				snapContent = bJSON
			}
		}
	}
	snapRec, _, err := s.snapshots.Save(ctx, snapshot.SaveInput{
		Module:    ModuleName,
		Target:    pending.snapshotTarget,
		Content:   snapContent,
		Encrypted: true,
		CreatedBy: payloadActor(c.Payload),
		AppliedAt: &now,
		Note:      pending.snapNote,
	})
	if err != nil {
		return fmt.Errorf("save encrypted backup snapshot: %w", err)
	}
	reconcile.SetStepDetail(ctx, "backup_snapshot_id", snapRec.ID)

	// 提前解析 controller 凭据并记录重载前策略组选择（只读 GET /proxies）
	controllerURL := inst.GetString("controller_url")
	reloadPath := strings.TrimSpace(inst.GetString("reload_path"))
	secretID := strings.TrimSpace(inst.GetString("secret"))
	secretPlain, err := s.resolveInstanceSecret(ctx, secretID)
	if err != nil {
		return err
	}

	beforeProxies, err := s.client.GetProxies(ctx, controllerURL, secretPlain)
	if err != nil {
		return fmt.Errorf("query selector groups before reload: %w", err)
	}
	beforeSelectors := extractSelectorChoices(beforeProxies)

	// 第 3 步：同目录临时文件 + fsync + rename 原子写入，保留原权限位与属主（尽力 chown）
	if err := atomicWriteFilePreserveMode(configPath, pending.newBytes, origMode, origUID, origGID, hasOrigOwner); err != nil {
		return fmt.Errorf("atomic write mihomo config: %w", err)
	}

	// 记录已写入状态，供失败时的 RevertChange 使用
	stateKey := writeStateKey(c.Target, pending.beforeSHA256, pending.afterSHA256)
	s.setWrittenState(stateKey, &writtenState{
		instanceID:       inst.Id,
		configPath:       configPath,
		reloadPath:       reloadPath,
		controllerURL:    controllerURL,
		secretID:         secretID,
		origMode:         origMode,
		origUID:          origUID,
		origGID:          origGID,
		hasOrigOwner:     hasOrigOwner,
		writtenHash:      pending.afterSHA256,
		backupSnapshotID: snapRec.ID,
		wroteFile:        true,
		beforeSelectors:  beforeSelectors,
	})

	// 第 4 步：PUT /configs 重载
	if err := s.client.ReloadConfig(ctx, controllerURL, secretPlain, reloadPath); err != nil {
		return fmt.Errorf("reload mihomo config: %w", err)
	}

	// 第 5 步：GET /rules 写后校验（确认每条 rule_direct 已生效）
	rules, err := s.client.GetRules(ctx, controllerURL, secretPlain)
	if err != nil {
		return fmt.Errorf("%w: query GET /rules after reload: %v", ErrVerifyFailed, err)
	}
	if missing := findMissingDirectRules(rules, pending.expectedDirectVals); len(missing) > 0 {
		joined := strings.Join(missing, ", ")
		return reconcile.WrapCodedError(
			fmt.Errorf("%w: direct rules missing after mihomo reload: %s", ErrVerifyFailed, joined),
			ErrCodeVerifyMissingDirectRules,
			map[string]any{"missing": joined},
		)
	}

	// 写入与校验全部通过，清理回滚暂存态
	s.popWrittenState(stateKey)

	// full 模式下若托管块写入前的哈希等于已部署哈希，经由 proxy 接口以 CAS 语义推进到写入后哈希，
	// 防止后续漂移检测或自动应用误判为外部修改；若保存失败则返回结构化告警。
	if isFullMode {
		if saveErr := ps.AdvanceProxyApplySHA(ctx, inst.Id, pending.beforeSHA256, pending.afterSHA256); saveErr != nil {
			s.logger.Warn("failed to advance proxy last_apply_sha256 after managed apply", "instance_id", inst.Id, "error", saveErr)
			reconcile.AddStepWarningCode(ctx, WarnProxyApplyStateSaveFailed, map[string]any{
				"error": redact.TextWithKey(s.redactKey, saveErr.Error()),
			})
		}
	}

	// 第 6 步：恢复 Selector 策略组选择（失败仅告警，不回滚）
	s.restoreSelectors(ctx, controllerURL, secretPlain, beforeSelectors)

	return nil
}

// RevertChange 实现 reconcile.Module：仅当当前文件哈希等于本次写入后的哈希时，才从加密快照写回并重载；
// 否则说明文件又被外部修改，返回错误以由 Executor 记录 ManualAction。
func (s *Service) RevertChange(ctx context.Context, c reconcile.Change) error {
	beforeHash := mapString(c.Before, "sha256")
	afterHash := mapString(c.After, "sha256")
	stateKey := writeStateKey(c.Target, beforeHash, afterHash)

	kind := mapString(c.After, "kind")
	if kind == ChangeKindProxyFull || kind == ChangeKindProxyRollback {
		pst := s.popProxyWrittenState(stateKey)
		return s.revertProxyFullChange(ctx, pst)
	}

	st := s.popWrittenState(stateKey)
	if st == nil || !st.wroteFile {
		// Apply 在写盘之前就已失败（如前置哈希检查不通过），无需回滚磁盘文件。
		return nil
	}

	if s.beforeRevertHook != nil {
		s.beforeRevertHook(st.configPath)
	}

	curBytes, _, err := readRegularConfigFile(st.configPath)
	if err != nil {
		return reconcile.WrapCodedError(
			fmt.Errorf("%w: failed to read config file; restore manually from encrypted snapshot %s (%v)",
				ErrManualRollbackRequired, st.backupSnapshotID, err),
			ErrCodeManualRollbackReadFailed,
			map[string]any{
				"snapshot_id": st.backupSnapshotID,
				"error":       err.Error(),
			},
		)
	}
	if SHA256Hex(curBytes) != st.writtenHash {
		return reconcile.WrapCodedError(
			fmt.Errorf("%w: config file was modified externally after write; refusing automatic overwrite — restore manually from encrypted snapshot %s",
				ErrManualRollbackRequired, st.backupSnapshotID),
			ErrCodeManualRollbackExternalEdit,
			map[string]any{
				"snapshot_id": st.backupSnapshotID,
			},
		)
	}

	_, origContent, err := s.snapshots.GetDecrypted(ctx, st.backupSnapshotID)
	if err != nil {
		return fmt.Errorf("decrypt backup snapshot %s: %w", st.backupSnapshotID, err)
	}
	if err := atomicWriteFilePreserveMode(st.configPath, []byte(origContent), st.origMode, st.origUID, st.origGID, st.hasOrigOwner); err != nil {
		return fmt.Errorf("restore backup snapshot %s to disk: %w", st.backupSnapshotID, err)
	}

	secretPlain, err := s.resolveInstanceSecret(ctx, st.secretID)
	if err != nil {
		return fmt.Errorf("resolve secret for rollback reload: %w", err)
	}
	if err := s.client.ReloadConfig(ctx, st.controllerURL, secretPlain, st.reloadPath); err != nil {
		return fmt.Errorf("reload mihomo after rollback (restored from snapshot %s): %w", st.backupSnapshotID, err)
	}
	s.restoreSelectors(ctx, st.controllerURL, secretPlain, st.beforeSelectors)
	return nil
}

func (s *Service) restoreSelectors(ctx context.Context, controllerURL, secretPlain string, beforeSelectors map[string]string) {
	if len(beforeSelectors) == 0 {
		return
	}
	afterProxies, err := s.client.GetProxies(ctx, controllerURL, secretPlain)
	if err != nil {
		reconcile.AddStepWarningCode(ctx, WarnSelectorQueryFailed, map[string]any{
			"error": err.Error(),
		})
		return
	}

	groups := make([]string, 0, len(beforeSelectors))
	for g := range beforeSelectors {
		groups = append(groups, g)
	}
	sort.Strings(groups)

	var restored []string
	for _, group := range groups {
		prevNow := beforeSelectors[group]
		afterInfo, exists := afterProxies[group]
		if !exists || !strings.EqualFold(afterInfo.Type, "Selector") {
			continue
		}
		if afterInfo.Now == prevNow {
			continue
		}
		if !containsString(afterInfo.All, prevNow) {
			reconcile.AddStepWarningCode(ctx, WarnSelectorOptionMissing, map[string]any{
				"group":  group,
				"option": prevNow,
			})
			continue
		}
		if err := s.client.SelectProxy(ctx, controllerURL, secretPlain, group, prevNow); err != nil {
			reconcile.AddStepWarningCode(ctx, WarnSelectorRestoreFailed, map[string]any{
				"group":  group,
				"option": prevNow,
				"error":  err.Error(),
			})
			continue
		}
		restored = append(restored, fmt.Sprintf("%s=%s", group, prevNow))
	}
	if len(restored) > 0 {
		reconcile.SetStepDetail(ctx, "restored_selectors", restored)
	}
}

func extractSelectorChoices(proxies map[string]ProxyInfo) map[string]string {
	out := make(map[string]string)
	for name, info := range proxies {
		if strings.EqualFold(info.Type, "Selector") && info.Now != "" {
			key := name
			if key == "" {
				key = info.Name
			}
			out[key] = info.Now
		}
	}
	return out
}

func findMissingDirectRules(rules []RuleInfo, expectedDomains []string) []string {
	if len(expectedDomains) == 0 {
		return nil
	}
	present := make(map[string]bool, len(rules))
	for _, r := range rules {
		if strings.EqualFold(strings.TrimSpace(r.Type), "DOMAIN") && strings.EqualFold(strings.TrimSpace(r.Proxy), "DIRECT") {
			payload := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Payload), "."))
			present[payload] = true
		}
	}
	var missing []string
	for _, dom := range expectedDomains {
		norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
		if !present[norm] {
			missing = append(missing, norm)
		}
	}
	sort.Strings(missing)
	return missing
}

// countChangedLines 计算两份非托管正文之间的差异行数（仅统计增删行总数，绝不返回任何正文内容）。
func countChangedLines(a, b string) int {
	diff := snapshot.UnifiedDiff("current", a, "snapshot", b)
	if diff == "" {
		return 0
	}
	count := 0
	for _, line := range strings.Split(diff, "\n") {
		if len(line) == 0 {
			continue
		}
		if (line[0] == '+' && !strings.HasPrefix(line, "+++")) || (line[0] == '-' && !strings.HasPrefix(line, "---")) {
			count++
		}
	}
	return count
}

func summarizeManagedItems(items []ManagedItem) []map[string]string {
	out := make([]map[string]string, 0, len(items))
	for _, m := range items {
		row := map[string]string{
			"section":  m.Section,
			"kind":     m.Kind,
			"value":    m.Value,
			"rendered": m.Rendered,
		}
		if m.OwnedBy != "" {
			row["owned_by"] = m.OwnedBy
		}
		out = append(out, row)
	}
	return out
}

func diffManagedSnapshots(cur, target []ManagedItem) []EntryChange {
	type k struct {
		kind    string
		value   string
		ownedBy string
	}
	curMap := make(map[k]ManagedItem, len(cur))
	for _, m := range cur {
		curMap[k{m.Kind, m.Value, m.OwnedBy}] = m
	}
	tarMap := make(map[k]ManagedItem, len(target))
	for _, m := range target {
		tarMap[k{m.Kind, m.Value, m.OwnedBy}] = m
	}

	var out []EntryChange
	for key, m := range curMap {
		if _, exists := tarMap[key]; !exists {
			out = append(out, EntryChange{
				Section:  m.Section,
				Kind:     m.Kind,
				Action:   "remove",
				Value:    m.Value,
				Rendered: m.Rendered,
				OwnedBy:  m.OwnedBy,
			})
		}
	}
	for key, m := range tarMap {
		if _, exists := curMap[key]; !exists {
			out = append(out, EntryChange{
				Section:  m.Section,
				Kind:     m.Kind,
				Action:   "add",
				Value:    m.Value,
				Rendered: m.Rendered,
				OwnedBy:  m.OwnedBy,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Section != out[j].Section {
			return out[i].Section < out[j].Section
		}
		if out[i].Action != out[j].Action {
			return out[i].Action < out[j].Action
		}
		return out[i].Value < out[j].Value
	})
	return out
}

func countChanges(changes []EntryChange) (adds, removes int) {
	for _, c := range changes {
		if c.Action == "add" {
			adds++
		} else if c.Action == "remove" {
			removes++
		}
	}
	return adds, removes
}

func nonNilChanges(in []EntryChange) []EntryChange {
	if in == nil {
		return []EntryChange{}
	}
	return in
}
