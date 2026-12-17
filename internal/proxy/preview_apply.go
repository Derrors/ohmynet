package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/snapshot"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"gopkg.in/yaml.v3"
)

// SourceDiffSummary 描述预览中单个 provider 文件的节点增删摘要（§7）。
type SourceDiffSummary struct {
	SourceID     string   `json:"source_id,omitempty"`
	SourceName   string   `json:"source_name"`
	Filename     string   `json:"filename"`
	Action       string   `json:"action"` // create | update | delete | unchanged
	BeforeCount  int      `json:"before_count"`
	AfterCount   int      `json:"after_count"`
	AddedNodes   []string `json:"added_nodes,omitempty"`
	RemovedNodes []string `json:"removed_nodes,omitempty"`
}

// SectionChangeSummary 描述预览中组、规则等按部分分组的变更摘要（§7）。
type SectionChangeSummary struct {
	Sources       []SourceDiffSummary `json:"sources"`
	GroupsAdded   []string            `json:"groups_added,omitempty"`
	GroupsRemoved []string            `json:"groups_removed,omitempty"`
	GroupsChanged []string            `json:"groups_changed,omitempty"`
	RulesDiff     string              `json:"rules_diff,omitempty"`
	RuleCountFrom int                 `json:"rule_count_from"`
	RuleCountTo   int                 `json:"rule_count_to"`
}

// PreviewResponse 是预览（Apply 或历史快照回滚）接口的返回体（全文 diff 已彻底脱敏，§7）。
type PreviewResponse struct {
	PlanID             string                `json:"plan_id"`
	InstanceID         string                `json:"instance_id"`
	InstanceName       string                `json:"instance_name"`
	Mode               string                `json:"mode"`  // apply | rollback
	Scope              string                `json:"scope"` // proxy_keys | full_file
	RollbackSnapshotID string                `json:"rollback_snapshot_id,omitempty"`
	Noop               bool                  `json:"noop"`
	BeforeConfigSHA256 string                `json:"before_config_sha256"`
	AfterConfigSHA256  string                `json:"after_config_sha256"`
	ExternallyModified bool                  `json:"externally_modified"`
	ExternalEditDiff   string                `json:"external_edit_diff,omitempty"`
	Summary            SectionChangeSummary  `json:"summary"`
	RedactedConfigDiff string                `json:"redacted_config_diff"`
	Warnings           []CompileWarning      `json:"warnings,omitempty"`
	AutoApply          *AutoApplyCheckResult `json:"auto_apply,omitempty"`
	ExpiresAt          string                `json:"expires_at"`
}

// ApplyResponse 是执行 Apply 或历史回滚后的响应体。
type ApplyResponse struct {
	PlanID            string                  `json:"plan_id"`
	InstanceID        string                  `json:"instance_id"`
	Mode              string                  `json:"mode"`
	Success           bool                    `json:"success"`
	AfterConfigSHA256 string                  `json:"after_config_sha256"`
	Warnings          []string                `json:"warnings,omitempty"`
	WarningCodes      []reconcile.StepWarning `json:"warning_codes,omitempty"`
	ReconcileResult   *reconcile.Result       `json:"reconcile_result,omitempty"`
}

func collectReconcileStepWarningCodes(res *reconcile.Result) []reconcile.StepWarning {
	if res == nil || len(res.Steps) == 0 {
		return nil
	}
	var out []reconcile.StepWarning
	for _, st := range res.Steps {
		if len(st.WarningCodes) > 0 {
			out = append(out, st.WarningCodes...)
		}
	}
	return out
}

type pendingProxyPlan struct {
	id                     string
	instanceID             string
	mode                   string // proxy_full | proxy_rollback
	scope                  string // proxy_keys | full_file
	rollbackSnapshotID     string
	beforeConfigSHA        string
	afterConfigSHA         string
	beforeProviderSHAs     map[string]string
	newConfigBytes         []byte
	desiredProviderFiles   map[string][]byte
	expectedProviderCounts map[string]int
	expectedRuleCount      int
	preview                *PreviewResponse
	expiresAt              time.Time
}

func (p *pendingProxyPlan) toConfigApplySpec(note, auditAction string, auditDetail map[string]any) ConfigApplySpec {
	return ConfigApplySpec{
		PlanID:                 p.id,
		InstanceID:             p.instanceID,
		Mode:                   p.mode,
		ExpectedConfigSHA256:   p.beforeConfigSHA,
		ExpectedProviderSHA256: p.beforeProviderSHAs,
		NewConfigBytes:         p.newConfigBytes,
		DesiredProviderFiles:   p.desiredProviderFiles,
		ExpectedProviderCounts: p.expectedProviderCounts,
		ExpectedRuleCount:      p.expectedRuleCount,
		SnapshotNote:           note,
		AuditAction:            auditAction,
		AuditDetail:            auditDetail,
	}
}

// PreviewApply 为指定实例编译当前代理配置并生成脱敏预览 Plan。
func (s *Service) PreviewApply(ctx context.Context, instanceID string) (*PreviewResponse, error) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if !inst.ManageConfig {
		return nil, ErrManageConfigRequired
	}
	if s.mihomoConfig == nil {
		return nil, errors.New("mihomo config bridge unavailable")
	}

	lock := s.instanceLock(inst.ID)
	lock.Lock()
	defer lock.Unlock()

	pending, err := s.buildPendingApplyPlanLocked(ctx, inst.ID)
	if err != nil {
		return nil, err
	}
	if pending.preview != nil && pending.preview.Noop {
		s.clearInstanceDirty(inst.ID)
	}
	s.storePendingPlan(pending)
	return pending.preview, nil
}

// ApplyPlan 经由 mihomo_config Reconciler 执行先前预览生成的 Plan。
func (s *Service) ApplyPlan(ctx context.Context, actor, ip, instanceID, planID string) (*ApplyResponse, error) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	// 持 proxy 实例锁覆盖「ExecuteProxyFull + 保存已部署记录」整段，
	// 与 RefreshSource / OnManagedDirectRulesChanged 的锁序（proxy.instanceLock -> managed.instanceLock）保持严格一致，
	// 防止手动 Apply 与自动应用交错导致旧内容覆盖新的已部署记录。
	lock := s.instanceLock(inst.ID)
	lock.Lock()
	defer lock.Unlock()

	inst, err = s.getInstance(ctx, inst.ID)
	if err != nil {
		return nil, err
	}
	if !inst.ManageConfig {
		return nil, ErrManageConfigRequired
	}
	instSettings, err := s.getInstanceSettings(s.app, inst.ID)
	if err != nil {
		return nil, fmt.Errorf("read proxy instance settings: %w", err)
	}
	if instSettings.ProxyMode != ProxyModeFull {
		return nil, ErrReadOnlyMode
	}
	if s.mihomoConfig == nil {
		return nil, errors.New("mihomo config bridge unavailable")
	}

	pending, err := s.consumePendingPlan(inst.ID, planID)
	if err != nil {
		return nil, err
	}

	note := fmt.Sprintf("backup before proxy %s (%d providers)", pending.mode, len(pending.desiredProviderFiles))
	if pending.rollbackSnapshotID != "" {
		note = fmt.Sprintf("backup before proxy rollback (%s) to snapshot %s", pending.scope, pending.rollbackSnapshotID)
	}
	spec := pending.toConfigApplySpec(note, "proxy."+pending.mode, map[string]any{
		"scope":                pending.scope,
		"rollback_snapshot_id": pending.rollbackSnapshotID,
	})
	res, err := s.mihomoConfig.ExecuteProxyFull(ctx, actor, ip, spec)
	if err != nil {
		return &ApplyResponse{
			PlanID:            pending.id,
			InstanceID:        inst.ID,
			Mode:              pending.mode,
			Success:           false,
			AfterConfigSHA256: pending.afterConfigSHA,
			WarningCodes:      collectReconcileStepWarningCodes(res),
			ReconcileResult:   res,
		}, err
	}
	// Apply（含 noop Apply 与 proxy_rollback）成功后，将实际部署内容加密保存为已部署记录；
	// 若保存失败，saveDeployedArtifactLocked 已清空 deployed_ref 并写审计，此处在响应与实例状态中附带结构化告警，后续 /sub 将按哈希补建。
	var warnings []string
	warningCodes := collectReconcileStepWarningCodes(res)
	if s.secrets != nil {
		if _, saveErr := s.saveDeployedArtifactLocked(ctx, actor, ip, inst.ID, pending.mode, pending.newConfigBytes, pending.desiredProviderFiles); saveErr != nil {
			if s.logger != nil {
				s.logger.Warn("failed to persist encrypted deployed proxy artifact", "instance_id", inst.ID, "mode", pending.mode, "error", saveErr)
			}
			warnings = append(warnings, fmt.Sprintf("已应用配置，但已部署记录保存失败（旧引用已清空，后续按设备订阅拉取将自动按哈希补建）：%v", saveErr))
			warningCodes = append(warningCodes, reconcile.StepWarning{
				Code: WarnDeployedArtifactSaveFailed,
				Params: map[string]any{
					"error": redact.TextWithKey(s.redactKey, saveErr.Error()),
				},
			})
		}
	}
	s.recordApplyWarningsBestEffort(ctx, inst.ID, warningCodes, ApplyWarningsBaseline{
		CheckPaths:      true,
		ConfigPath:      inst.ConfigPath,
		ReloadPath:      inst.ReloadPath,
		RequireFullMode: true,
	})
	s.markInstanceApplied(inst.ID)
	return &ApplyResponse{
		PlanID:            pending.id,
		InstanceID:        inst.ID,
		Mode:              pending.mode,
		Success:           res == nil || res.Success,
		AfterConfigSHA256: pending.afterConfigSHA,
		Warnings:          warnings,
		WarningCodes:      warningCodes,
		ReconcileResult:   res,
	}, nil
}

// ListConfigSnapshots 列出该实例由 mihomo_config 归档的加密快照历史（不含正文）。
func (s *Service) ListConfigSnapshots(ctx context.Context, instanceID string) ([]ConfigSnapshotSummary, error) {
	if _, err := s.getInstance(ctx, instanceID); err != nil {
		return nil, err
	}
	if s.mihomoConfig == nil {
		return nil, errors.New("mihomo config bridge unavailable")
	}
	return s.mihomoConfig.ListSnapshots(ctx, instanceID)
}

// PreviewRollback 为从历史快照回滚生成预览 Plan：
//   - scope="" 或 "proxy_keys"（默认）：仅恢复快照中的 5 个接管键和 provider 文件，保留当前文件的 dns/tun 等非接管部分；
//   - scope="full_file"（需用户明确选择）：恢复整个 config.yaml 与 provider 文件，并附加覆盖非接管键告警。
func (s *Service) PreviewRollback(ctx context.Context, instanceID, snapshotID, scope string) (*PreviewResponse, error) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if !inst.ManageConfig {
		return nil, ErrManageConfigRequired
	}
	if s.mihomoConfig == nil {
		return nil, errors.New("mihomo config bridge unavailable")
	}
	cleanScope := strings.ToLower(strings.TrimSpace(scope))
	if cleanScope == "" {
		cleanScope = "proxy_keys"
	}
	if cleanScope != "proxy_keys" && cleanScope != "full_file" {
		return nil, fmt.Errorf("%w: rollback scope must be 'proxy_keys' or 'full_file'", ErrInvalidInput)
	}

	lock := s.instanceLock(inst.ID)
	lock.Lock()
	defer lock.Unlock()

	curCfg, curCfgSHA, curProvs, curProvSHAs, err := s.mihomoConfig.ReadConfigAndProviders(ctx, inst.ID)
	if err != nil {
		return nil, err
	}
	bundle, _, err := s.mihomoConfig.ReadSnapshotBundle(ctx, inst.ID, strings.TrimSpace(snapshotID))
	if err != nil {
		return nil, err
	}

	var targetCfgBytes []byte
	var afterCfgSHA string
	var warnings []CompileWarning

	if cleanScope == "proxy_keys" {
		sections, present, err := s.mihomoConfig.ExtractTopLevelSections([]byte(bundle.ConfigYAML), ManagedTopLevelKeys)
		if err != nil {
			return nil, fmt.Errorf("extract 5 managed sections from snapshot: %w", err)
		}
		targetCfgBytes, afterCfgSHA, err = s.mihomoConfig.ReplaceTopLevelSections(curCfg, sections, present)
		if err != nil {
			return nil, fmt.Errorf("merge snapshot 5 sections into current config: %w", err)
		}
	} else {
		targetCfgBytes = []byte(bundle.ConfigYAML)
		afterCfgSHA = sha256HexBytes(targetCfgBytes)
		warnings = append(warnings, CompileWarning{
			Code:    "rollback_full_file_overwrites_unmanaged",
			Message: "将恢复整个 config.yaml，覆盖 dns、tun 等非接管部分的当前修改",
		})
	}

	desiredProvs := make(map[string][]byte, len(bundle.ProviderFiles))
	if bundle.ProviderFiles != nil {
		for k, v := range bundle.ProviderFiles {
			desiredProvs[k] = []byte(v)
		}
	} else {
		// M3a 纯文本快照不含 provider_files 时，保持当前 provider 文件不变。
		for k, v := range curProvs {
			desiredProvs[k] = append([]byte(nil), v...)
		}
	}

	// 每份 YAML 仅解析一次，复用 AST 计算段摘要、规则条数与脱敏 diff，避免重复解析。
	curDoc, curRoot, _, curParseErr := parseYAMLDocWithLines(curCfg)
	if curParseErr != nil {
		return nil, fmt.Errorf("redact before config: %w", curParseErr)
	}
	var targetDoc, targetRoot *yaml.Node
	if bytes.Equal(curCfg, targetCfgBytes) {
		targetDoc, targetRoot = curDoc, curRoot
	} else {
		var targetParseErr error
		targetDoc, targetRoot, _, targetParseErr = parseYAMLDocWithLines(targetCfgBytes)
		if targetParseErr != nil {
			return nil, fmt.Errorf("redact after config: %w", targetParseErr)
		}
	}

	summary := computeSectionChangeSummaryParsed(curRoot, targetRoot, curProvs, desiredProvs, nil)
	expRuleCount := len(extractRulesListFromRoot(targetRoot))

	redactedDiff := ""
	if curDoc != targetDoc {
		beforeRedacted, rErr := redactParsedYAMLDocInPlace(s.redactKey, curDoc)
		if rErr != nil {
			return nil, fmt.Errorf("redact before config: %w", rErr)
		}
		afterRedacted, rErr := redactParsedYAMLDocInPlace(s.redactKey, targetDoc)
		if rErr != nil {
			return nil, fmt.Errorf("redact after config: %w", rErr)
		}
		redactedDiff = snapshot.UnifiedDiff("current/config.yaml", beforeRedacted, "rollback/config.yaml", afterRedacted)
	}

	desiredProvSHAs := make(map[string]string, len(desiredProvs))
	for k, v := range desiredProvs {
		desiredProvSHAs[k] = sha256HexBytes(v)
	}
	noop := curCfgSHA == afterCfgSHA && equalStringMaps(curProvSHAs, desiredProvSHAs)

	planID := "prx_" + core.GenerateDefaultRandomId()
	expiresAt := s.now().UTC().Add(s.planTTL)
	preview := &PreviewResponse{
		PlanID:             planID,
		InstanceID:         inst.ID,
		InstanceName:       inst.Name,
		Mode:               "rollback",
		Scope:              cleanScope,
		RollbackSnapshotID: strings.TrimSpace(snapshotID),
		Noop:               noop,
		BeforeConfigSHA256: curCfgSHA,
		AfterConfigSHA256:  afterCfgSHA,
		Summary:            summary,
		RedactedConfigDiff: redactedDiff,
		Warnings:           warnings,
		ExpiresAt:          expiresAt.Format(time.RFC3339),
	}

	pending := &pendingProxyPlan{
		id:                     planID,
		instanceID:             inst.ID,
		mode:                   "proxy_rollback",
		scope:                  cleanScope,
		rollbackSnapshotID:     strings.TrimSpace(snapshotID),
		beforeConfigSHA:        curCfgSHA,
		afterConfigSHA:         afterCfgSHA,
		beforeProviderSHAs:     curProvSHAs,
		newConfigBytes:         targetCfgBytes,
		desiredProviderFiles:   desiredProvs,
		expectedProviderCounts: nil, // 历史快照回滚校验 rules 条数，不强依赖当前 sources 表映射
		expectedRuleCount:      expRuleCount,
		preview:                preview,
		expiresAt:              expiresAt,
	}
	s.storePendingPlan(pending)
	return preview, nil
}

// OnManagedDirectRulesChanged 实现托管直连规则协同入口（由组合根桥接注入 managed.Service）：
// 当 proxy_mode=full 的实例收到 OwnerSync 更新 rule_direct 时：
//   - 编译当前模型生成 Plan；
//   - 若 autoApplyOwned=true 且配置文件哈希等于 last_apply_sha256、provider 文件与其余 4 个顶层键均无变化、
//     且 rules 中变动仅属于该 owner 的 # ohmynet:managed 行，则经由 proxy_full 自动应用；
//   - 否则保留待确认 Plan 并返回 AutoApplySkipped 提示。
func (s *Service) OnManagedDirectRulesChanged(ctx context.Context, actor, instanceID, owner string, autoApplyOwned bool) (
	planID string,
	hasChanges bool,
	autoApplied bool,
	autoApplySkipped bool,
	skipReason string,
	planErrStr string,
	applyErrStr string,
	warningCodes []reconcile.StepWarning,
) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return "", false, false, false, "", err.Error(), "", nil
	}
	instSettings, err := s.getInstanceSettings(s.app, inst.ID)
	if err != nil {
		return "", false, false, false, "", err.Error(), "", nil
	}
	if instSettings.ProxyMode != ProxyModeFull || s.mihomoConfig == nil {
		return "", false, false, false, "", "", "", nil
	}

	lock := s.instanceLock(inst.ID)
	lock.Lock()
	defer lock.Unlock()

	// 持锁后重读设置，防止在等锁期间已切出 full 模式或更新了基线哈希。
	instSettings, err = s.getInstanceSettings(s.app, inst.ID)
	if err != nil {
		return "", false, false, false, "", err.Error(), "", nil
	}
	if instSettings.ProxyMode != ProxyModeFull {
		return "", false, false, false, "", "", "", nil
	}

	pending, err := s.buildPendingApplyPlanLocked(ctx, inst.ID)
	if err != nil {
		return "", false, false, false, "", err.Error(), "", nil
	}
	if pending.preview.Noop {
		return pending.id, false, false, false, "", "", "", nil
	}

	if !autoApplyOwned {
		s.markInstanceModelChanged(inst.ID)
		s.storePendingPlan(pending)
		return pending.id, true, false, false, "", "", "", nil
	}

	// 检查是否满足自动应用条件：
	// 1. config.yaml 未被外部修改（当前哈希 == last_apply_sha256）；
	// 2. provider 文件无任何变化；
	// 3. 仅 rules 变化，且全部变化行均为该 owner 的 # ohmynet:managed owner=<owner> 行。
	lastApplied := instSettings.LastApplySHA256
	if lastApplied == "" || lastApplied != pending.beforeConfigSHA {
		s.markInstanceModelChanged(inst.ID)
		s.storePendingPlan(pending)
		return pending.id, true, false, true, "config_modified_externally", "", "", nil
	}
	desiredProvSHAs := make(map[string]string, len(pending.desiredProviderFiles))
	for k, v := range pending.desiredProviderFiles {
		desiredProvSHAs[k] = sha256HexBytes(v)
	}
	if !equalStringMaps(pending.beforeProviderSHAs, desiredProvSHAs) {
		s.markInstanceModelChanged(inst.ID)
		s.storePendingPlan(pending)
		return pending.id, true, false, true, "pending_unconfirmed_proxy_changes", "", "", nil
	}
	curCfg, _, _, _, rErr := s.mihomoConfig.ReadConfigAndProviders(ctx, inst.ID)
	if rErr != nil || !onlyOwnerDirectRulesChanged(curCfg, pending.newConfigBytes, owner) {
		s.markInstanceModelChanged(inst.ID)
		s.storePendingPlan(pending)
		return pending.id, true, false, true, "pending_unconfirmed_proxy_changes", "", "", nil
	}

	spec := pending.toConfigApplySpec(
		fmt.Sprintf("auto apply owned rule_direct for %s", owner),
		"proxy.owned.auto_apply",
		map[string]any{"owner": owner, "auto_applied": true},
	)
	execRes, aErr := s.mihomoConfig.ExecuteProxyFull(ctx, actor, "127.0.0.1", spec)
	if aErr != nil {
		s.storePendingPlan(pending)
		return pending.id, true, false, false, "", "", aErr.Error(), collectReconcileStepWarningCodes(execRes)
	}
	stepWarns := collectReconcileStepWarningCodes(execRes)
	if s.secrets != nil {
		if _, saveErr := s.saveDeployedArtifactLocked(ctx, actor, "127.0.0.1", inst.ID, "owned_auto_apply", pending.newConfigBytes, pending.desiredProviderFiles); saveErr != nil {
			if s.logger != nil {
				s.logger.Warn("failed to persist deployed artifact after owned auto-apply", "instance_id", inst.ID, "error", saveErr)
			}
			stepWarns = append(stepWarns, reconcile.StepWarning{
				Code: WarnDeployedArtifactSaveFailed,
				Params: map[string]any{
					"error": redact.TextWithKey(s.redactKey, saveErr.Error()),
				},
			})
		}
	}
	s.recordApplyWarningsBestEffort(ctx, inst.ID, stepWarns, ApplyWarningsBaseline{
		CheckPaths:      true,
		ConfigPath:      inst.ConfigPath,
		ReloadPath:      inst.ReloadPath,
		RequireFullMode: true,
	})
	s.markInstanceApplied(inst.ID)
	return pending.id, false, true, false, "", "", "", stepWarns
}

// -----------------------------------------------------------------------------
// 内部 Plan 构造与 Diff 统计
// -----------------------------------------------------------------------------

func (s *Service) buildPendingApplyPlanLocked(ctx context.Context, instanceID string) (*pendingProxyPlan, error) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	instSettings, err := s.getInstanceSettings(s.app, inst.ID)
	if err != nil {
		return nil, fmt.Errorf("read proxy instance settings: %w", err)
	}
	compileIn, err := s.assembleCompileInput(ctx, inst.ID)
	if err != nil {
		return nil, err
	}
	compiled, err := Compile(compileIn)
	if err != nil {
		return nil, err
	}

	curCfg, curCfgSHA, curProvs, curProvSHAs, err := s.mihomoConfig.ReadConfigAndProviders(ctx, inst.ID)
	if err != nil {
		return nil, err
	}
	newCfgBytes, afterCfgSHA, err := s.mihomoConfig.ReplaceTopLevelSections(curCfg, compiled.Sections, compiled.SectionPresent)
	if err != nil {
		return nil, err
	}

	desiredProvs := make(map[string][]byte, len(compiled.ProviderFiles))
	desiredProvSHAs := make(map[string]string, len(compiled.ProviderFiles))
	desiredFileSet := make(map[string]bool, len(compiled.ProviderFiles))
	sourceIDByFile := make(map[string]struct{ id, name string }, len(compiled.ProviderFiles))
	for fname, pf := range compiled.ProviderFiles {
		desiredProvs[fname] = pf.Content
		desiredProvSHAs[fname] = pf.SHA256
		desiredFileSet[fname] = true
		sourceIDByFile[fname] = struct{ id, name string }{id: pf.SourceID, name: pf.SourceName}
	}

	// 仅将受 ohmynet 管理的 provider 文件纳入变更摘要与 noop 比较；目录中用户自行放置的未知文件不删除，并在预览中告警。
	lastApplyState := instSettings.LastApplyState
	managedFileSet := make(map[string]bool, len(lastApplyState.ManagedProviderFiles)+len(desiredFileSet))
	for _, fn := range lastApplyState.ManagedProviderFiles {
		managedFileSet[fn] = true
	}
	for fn := range desiredFileSet {
		managedFileSet[fn] = true
	}
	curManagedProvs := make(map[string][]byte, len(curProvs))
	curManagedProvSHAs := make(map[string]string, len(curProvSHAs))
	for fn, data := range curProvs {
		if managedFileSet[fn] {
			curManagedProvs[fn] = data
			curManagedProvSHAs[fn] = curProvSHAs[fn]
		}
	}

	warnings := append([]CompileWarning(nil), compiled.Warnings...)
	if unknownFiles, uErr := s.mihomoConfig.ListUnknownProviderFiles(ctx, inst.ID, desiredFileSet); uErr == nil && len(unknownFiles) > 0 {
		warnings = append(warnings, CompileWarning{
			Code:    "unknown_provider_dir_files",
			Message: fmt.Sprintf("ohmynet-providers/ 目录中存在未知文件，ohmynet 不会删除它们：%s", strings.Join(unknownFiles, ", ")),
			Detail:  map[string]any{"files": unknownFiles},
		})
	}

	// 单次解析 curCfg 与 newCfgBytes 为 *yaml.Node，全程复用于语义等价判定、段摘要统计与脱敏 diff，
	// 将原先 7-9 次重复 YAML 解析降为至多各 1 次。
	curDoc, curRoot, curLines, curParseErr := parseYAMLDocWithLines(curCfg)
	if curParseErr != nil {
		return nil, fmt.Errorf("redact before config: %w", curParseErr)
	}
	var (
		newDoc   *yaml.Node
		newRoot  *yaml.Node
		newLines []string
	)
	if bytes.Equal(curCfg, newCfgBytes) {
		newDoc, newRoot, newLines = curDoc, curRoot, curLines
	} else {
		var newParseErr error
		newDoc, newRoot, newLines, newParseErr = parseYAMLDocWithLines(newCfgBytes)
		if newParseErr != nil {
			return nil, fmt.Errorf("redact after config: %w", newParseErr)
		}
	}

	// 若受管 provider 文件无变更，且新旧 config.yaml 在 5 个接管键语义、键序、空键与托管 rule_direct 标记上完全一致
	// （仅存在受管区内的普通注释差异），保持原 config.yaml 字节不变，使导入后首次预览 Plan 为 noop 且 redacted_config_diff 为空。
	if equalStringMaps(curManagedProvSHAs, desiredProvSHAs) && semanticEqualManagedConfigsParsed(curRoot, curLines, newRoot, newLines) {
		newCfgBytes = curCfg
		afterCfgSHA = curCfgSHA
		newDoc, newRoot, newLines = curDoc, curRoot, curLines
	}

	// 先在只读 AST 上计算段级变更摘要（后续脱敏会原地改写 curDoc/newDoc 标量值与注释）。
	summary := computeSectionChangeSummaryParsed(curRoot, newRoot, curManagedProvs, desiredProvs, sourceIDByFile)

	lastApplied := instSettings.LastApplySHA256
	extMod := lastApplied != "" && lastApplied != curCfgSHA

	var (
		beforeRedacted string
		hasBeforeRed   bool
		redactedDiff   string
	)
	if curDoc != newDoc {
		var rErr error
		beforeRedacted, rErr = redactParsedYAMLDocInPlace(s.redactKey, curDoc)
		if rErr != nil {
			return nil, fmt.Errorf("redact before config: %w", rErr)
		}
		hasBeforeRed = true
		afterRedacted, rErr := redactParsedYAMLDocInPlace(s.redactKey, newDoc)
		if rErr != nil {
			return nil, fmt.Errorf("redact after config: %w", rErr)
		}
		redactedDiff = snapshot.UnifiedDiff("current/config.yaml", beforeRedacted, "compiled/config.yaml", afterRedacted)
	}

	extDiff := ""
	if extMod {
		// 若存在外部修改，尝试对照最近一次 Apply 快照给出脱敏的外部修改 diff，复用已脱敏的 beforeRedacted。
		if snaps, sErr := s.mihomoConfig.ListSnapshots(ctx, inst.ID); sErr == nil && len(snaps) > 0 {
			if b, _, bErr := s.mihomoConfig.ReadSnapshotBundle(ctx, inst.ID, snaps[0].ID); bErr == nil && b != nil {
				if !hasBeforeRed {
					if br, rErr := redactParsedYAMLDocInPlace(s.redactKey, curDoc); rErr == nil {
						beforeRedacted = br
						hasBeforeRed = true
					}
				}
				if hasBeforeRed {
					if snapRedacted, rErr := RedactYAMLForPreviewWithKey(s.redactKey, []byte(b.ConfigYAML)); rErr == nil {
						extDiff = snapshot.UnifiedDiff("last-snapshot/config.yaml", snapRedacted, "current-external/config.yaml", beforeRedacted)
					}
				}
			}
		}
	}

	noop := curCfgSHA == afterCfgSHA && equalStringMaps(curManagedProvSHAs, desiredProvSHAs)
	autoApplyCheck := evaluatePreviewD6Status(
		instSettings.AutoApplySubscriptions,
		lastApplied,
		curCfgSHA,
		afterCfgSHA,
		noop,
		summary.Sources,
		lastApplyState.ProviderNodeCounts,
	)
	planID := "prx_" + core.GenerateDefaultRandomId()
	expiresAt := s.now().UTC().Add(s.planTTL)
	preview := &PreviewResponse{
		PlanID:             planID,
		InstanceID:         inst.ID,
		InstanceName:       inst.Name,
		Mode:               "apply",
		Scope:              "proxy_keys",
		Noop:               noop,
		BeforeConfigSHA256: curCfgSHA,
		AfterConfigSHA256:  afterCfgSHA,
		ExternallyModified: extMod,
		ExternalEditDiff:   extDiff,
		Summary:            summary,
		RedactedConfigDiff: redactedDiff,
		Warnings:           warnings,
		AutoApply:          autoApplyCheck,
		ExpiresAt:          expiresAt.Format(time.RFC3339),
	}

	return &pendingProxyPlan{
		id:                     planID,
		instanceID:             inst.ID,
		mode:                   "proxy_full",
		scope:                  "proxy_keys",
		beforeConfigSHA:        curCfgSHA,
		afterConfigSHA:         afterCfgSHA,
		beforeProviderSHAs:     curProvSHAs,
		newConfigBytes:         newCfgBytes,
		desiredProviderFiles:   desiredProvs,
		expectedProviderCounts: compiled.ProviderNodeCounts,
		expectedRuleCount:      compiled.ExpectedRuleCount,
		preview:                preview,
		expiresAt:              expiresAt,
	}, nil
}

func (s *Service) assembleCompileInput(ctx context.Context, instanceID string) (CompileInput, error) {
	in := CompileInput{
		PlaceholderKeywords: s.placeholderKeywords,
		Now:                 s.now().UTC(),
	}
	if instSettings, err := s.getInstanceSettings(s.app, instanceID); err == nil {
		in.Layout = instSettings.ImportLayout
	}

	srcRecs, err := s.listSourceRecords(instanceID)
	if err != nil {
		return in, err
	}
	for _, r := range srcRecs {
		cs := CompileSourceInput{
			ID:            r.Id,
			Name:          r.GetString("name"),
			Kind:          r.GetString("kind"),
			Enabled:       r.GetBool("enabled"),
			Order:         r.GetInt("order"),
			Filter:        r.GetString("filter"),
			ExcludeFilter: r.GetString("exclude_filter"),
			RenameRules:   decodeJSONField[[]RenameRule](r, "rename_rules"),
			NamePrefix:    r.GetString("name_prefix"),
			HealthCheck:   decodeJSONField[map[string]any](r, "health_check"),
			Override:      decodeJSONField[map[string]any](r, "override"),
			RawOptions:    decodeJSONField[map[string]any](r, "raw_options"),
			LocalPath:     r.GetString("local_path"),
			UserInfo:      decodeJSONField[*UserInfo](r, "userinfo"),
		}
		if cs.Kind == SourceKindPassthroughHTTP {
			if urlSec := strings.TrimSpace(r.GetString("url_secret")); urlSec != "" {
				u, err := s.resolveProxySecret(ctx, urlSec)
				if err != nil {
					return in, fmt.Errorf("resolve passthrough_http source %q url secret: %w", cs.Name, err)
				}
				cs.ResolvedURL = u
			}
			if hdrSec := strings.TrimSpace(r.GetString("headers_secret")); hdrSec != "" {
				hJSON, err := s.resolveProxySecret(ctx, hdrSec)
				if err != nil {
					return in, fmt.Errorf("resolve passthrough_http source %q headers secret: %w", cs.Name, err)
				}
				var hm map[string]any
				if err := json.Unmarshal([]byte(hJSON), &hm); err == nil {
					cs.ResolvedHdrs = hm
				}
			}
		} else {
			nodes, hasSnap, err := s.loadLatestSnapshotNodes(ctx, r)
			if err != nil {
				return in, err
			}
			cs.HasSnapshot = hasSnap
			cs.SnapshotNodes = nodes
		}
		in.Sources = append(in.Sources, cs)
	}

	mnRecs, err := s.listManualNodeRecords(instanceID)
	if err != nil {
		return in, err
	}
	for _, r := range mnRecs {
		node, err := s.decryptManualNode(r)
		if err != nil {
			return in, err
		}
		in.ManualNodes = append(in.ManualNodes, CompileManualNodeInput{
			ID:      r.Id,
			Name:    r.GetString("name"),
			Order:   r.GetInt("order"),
			Enabled: r.GetBool("enabled"),
			Node:    node,
		})
	}

	grpRecs, err := s.listGroupRecords(instanceID)
	if err != nil {
		return in, err
	}
	for _, r := range grpRecs {
		in.Groups = append(in.Groups, CompileGroupInput{
			ID:            r.Id,
			Name:          r.GetString("name"),
			Type:          r.GetString("type"),
			Members:       decodeJSONField[[]string](r, "members"),
			Use:           decodeJSONField[[]string](r, "use"),
			Filter:        r.GetString("filter"),
			ExcludeFilter: r.GetString("exclude_filter"),
			Options:       decodeJSONField[map[string]any](r, "options"),
			Order:         r.GetInt("order"),
		})
	}

	rpRecs, err := s.listRuleProviderRecords(instanceID)
	if err != nil {
		return in, err
	}
	for _, r := range rpRecs {
		crp := CompileRuleProviderInput{
			ID:         r.Id,
			Name:       r.GetString("name"),
			Order:      r.GetInt("order"),
			Definition: decodeJSONField[map[string]any](r, "definition"),
		}
		if urlSec := strings.TrimSpace(r.GetString("url_secret")); urlSec != "" {
			u, err := s.resolveProxySecret(ctx, urlSec)
			if err != nil {
				return in, fmt.Errorf("resolve rule-provider %q url secret: %w", crp.Name, err)
			}
			crp.ResolvedURL = u
		}
		if hdrSec := strings.TrimSpace(r.GetString("headers_secret")); hdrSec != "" {
			hJSON, err := s.resolveProxySecret(ctx, hdrSec)
			if err != nil {
				return in, fmt.Errorf("resolve rule-provider %q headers secret: %w", crp.Name, err)
			}
			var hm map[string]any
			if err := json.Unmarshal([]byte(hJSON), &hm); err == nil {
				crp.ResolvedHdrs = hm
			}
		}
		in.RuleProviders = append(in.RuleProviders, crp)
	}

	ruleRecs, err := s.listRuleRecords(instanceID)
	if err != nil {
		return in, err
	}
	for _, r := range ruleRecs {
		in.Rules = append(in.Rules, CompileRuleInput{
			ID:      r.Id,
			Order:   r.GetInt("order"),
			Raw:     r.GetString("raw"),
			Enabled: r.GetBool("enabled"),
			Note:    r.GetString("note"),
		})
	}

	if s.mihomoConfig != nil {
		mds, err := s.mihomoConfig.ListEnabledDirectRules(ctx, instanceID)
		if err != nil {
			return in, fmt.Errorf("load managed direct rules: %w", err)
		}
		in.ManagedDirectRules = mds
	}
	return in, nil
}

func computeSectionChangeSummaryParsed(
	beforeRoot, afterRoot *yaml.Node,
	beforeProvs, afterProvs map[string][]byte,
	metaByFile map[string]struct{ id, name string },
) SectionChangeSummary {
	var out SectionChangeSummary

	// 1. provider 文件节点增删统计（§7）
	fileNames := make(map[string]struct{}, len(beforeProvs)+len(afterProvs))
	for k := range beforeProvs {
		fileNames[k] = struct{}{}
	}
	for k := range afterProvs {
		fileNames[k] = struct{}{}
	}
	sortedFiles := make([]string, 0, len(fileNames))
	for k := range fileNames {
		sortedFiles = append(sortedFiles, k)
	}
	sort.Strings(sortedFiles)

	for _, fn := range sortedFiles {
		bRaw, hadB := beforeProvs[fn]
		aRaw, hadA := afterProvs[fn]
		bNodes := extractNodeNamesFromProviderYAML(bRaw)
		aNodes := extractNodeNamesFromProviderYAML(aRaw)
		action := "unchanged"
		if !hadB && hadA {
			action = "create"
		} else if hadB && !hadA {
			action = "delete"
		} else if !bytes.Equal(bRaw, aRaw) {
			action = "update"
		}
		added, removed := diffStringSets(bNodes, aNodes)
		meta := metaByFile[fn]
		name := meta.name
		if name == "" {
			name = strings.TrimSuffix(fn, ".yaml")
		}
		out.Sources = append(out.Sources, SourceDiffSummary{
			SourceID:     meta.id,
			SourceName:   name,
			Filename:     fn,
			Action:       action,
			BeforeCount:  len(bNodes),
			AfterCount:   len(aNodes),
			AddedNodes:   added,
			RemovedNodes: removed,
		})
	}
	if out.Sources == nil {
		out.Sources = []SourceDiffSummary{}
	}

	// 2. 策略组增删改统计（按已解析 AST 语义比较，键序/格式变化不误报为 groups_changed，M4b §4 #1）
	beforeGroups := extractGroupNodesByNameFromRoot(beforeRoot)
	afterGroups := extractGroupNodesByNameFromRoot(afterRoot)
	if beforeRoot != afterRoot {
		for name, aNode := range afterGroups {
			if bNode, ok := beforeGroups[name]; !ok {
				out.GroupsAdded = append(out.GroupsAdded, name)
			} else if !semanticEqualYAMLNode(bNode, aNode) {
				out.GroupsChanged = append(out.GroupsChanged, name)
			}
		}
		for name := range beforeGroups {
			if _, ok := afterGroups[name]; !ok {
				out.GroupsRemoved = append(out.GroupsRemoved, name)
			}
		}
		sort.Strings(out.GroupsAdded)
		sort.Strings(out.GroupsRemoved)
		sort.Strings(out.GroupsChanged)
	}

	// 3. 规则逐行 diff（直接读取已解析 AST）
	bRules := extractRulesListFromRoot(beforeRoot)
	aRules := bRules
	if beforeRoot != afterRoot {
		aRules = extractRulesListFromRoot(afterRoot)
	}
	out.RuleCountFrom = len(bRules)
	out.RuleCountTo = len(aRules)
	if beforeRoot != afterRoot && !equalStringSlices(bRules, aRules) {
		out.RulesDiff = snapshot.UnifiedDiff("before/rules", strings.Join(bRules, "\n")+"\n", "after/rules", strings.Join(aRules, "\n")+"\n")
	}
	return out
}

func onlyOwnerDirectRulesChanged(beforeCfg, afterCfg []byte, owner string) bool {
	bRoot, bLines, err1 := parseRootMappingWithLines(beforeCfg)
	aRoot, aLines, err2 := parseRootMappingWithLines(afterCfg)
	if err1 != nil || err2 != nil {
		return false
	}
	// 检查除 rules 以外的其余 4 个顶层键语义是否完全一致。
	for _, k := range []string{"proxies", "proxy-providers", "proxy-groups", "rule-providers"} {
		bv := findYAMLMapValue(bRoot, k)
		av := findYAMLMapValue(aRoot, k)
		if isYAMLNodeEmptySection(bv) && isYAMLNodeEmptySection(av) {
			continue
		}
		tmp := &RoundTripResult{}
		compareYAMLNodesSemantic(k, bv, av, tmp)
		if len(tmp.DisallowedDiffs) > 0 {
			return false
		}
	}
	// 检查 rules 中，除去 `# ohmynet:managed owner=<owner>` 的行之外，其余所有行（含其他 owner 与用户规则）逐行完全一致！
	stripOwner := func(root *yaml.Node, lines []string) []string {
		seq := findYAMLMapValue(root, "rules")
		if seq == nil {
			return nil
		}
		var kept []string
		for _, item := range seq.Content {
			comment := ""
			if item.Line >= 1 && item.Line <= len(lines) {
				comment = extractInlineComment(lines[item.Line-1])
			}
			if ok, ob := parseManagedRuleComment(comment); ok && ob == strings.TrimSpace(owner) {
				continue
			}
			kept = append(kept, strings.TrimSpace(item.Value)+"|"+comment)
		}
		return kept
	}
	return equalStringSlices(stripOwner(bRoot, bLines), stripOwner(aRoot, aLines))
}

func extractNodeNamesFromProviderYAML(raw []byte) []string {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	parsed, err := ParseSubscription(raw)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(parsed.Nodes))
	for _, n := range parsed.Nodes {
		out = append(out, n.Name())
	}
	return out
}

func extractRulesListFromRoot(root *yaml.Node) []string {
	if root == nil {
		return nil
	}
	seq := findYAMLMapValue(root, "rules")
	if seq == nil {
		return nil
	}
	out := make([]string, 0, len(seq.Content))
	for _, item := range seq.Content {
		out = append(out, strings.TrimSpace(item.Value))
	}
	return out
}

func diffStringSets(before, after []string) (added, removed []string) {
	bSet := make(map[string]int, len(before))
	for _, s := range before {
		bSet[s]++
	}
	aSet := make(map[string]int, len(after))
	for _, s := range after {
		aSet[s]++
	}
	for _, s := range after {
		if bSet[s] > 0 {
			bSet[s]--
		} else {
			added = append(added, s)
		}
	}
	for _, s := range before {
		if aSet[s] > 0 {
			aSet[s]--
		} else {
			removed = append(removed, s)
		}
	}
	return added, removed
}

func pendingProxyPlanSize(p *pendingProxyPlan) int64 {
	if p == nil {
		return 0
	}
	var total int64
	total += int64(len(p.newConfigBytes))
	for name, data := range p.desiredProviderFiles {
		total += int64(len(name)) + int64(len(data))
	}
	if p.preview != nil {
		total += int64(len(p.preview.RedactedConfigDiff))
		total += int64(len(p.preview.ExternalEditDiff))
	}
	return total
}

func (s *Service) storePendingPlan(p *pendingProxyPlan) {
	s.plans.Put(p.id, p.instanceID, "", p)
}

func (s *Service) consumePendingPlan(instanceID, planID string) (*pendingProxyPlan, error) {
	pid := strings.TrimSpace(planID)
	if pid == "" {
		return nil, fmt.Errorf("%w: plan_id is required", ErrInvalidInput)
	}
	p, err := s.plans.ConsumeIf(pid, "", func(p *pendingProxyPlan) error {
		if p == nil || p.instanceID != instanceID {
			return fmt.Errorf("%w: plan does not match instance", ErrPlanExpired)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, planstore.ErrNotFound) {
			return nil, ErrPlanExpired
		}
		return nil, err
	}
	return p, nil
}

func equalStringMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || vb != va {
			return false
		}
	}
	return true
}

// evaluatePreviewD6Status 为预览页面计算当前 Plan 的 D6 订阅自动应用判定结果（§7、B4）。
func evaluatePreviewD6Status(
	enabled bool,
	lastAppliedSHA, currentConfigSHA, afterConfigSHA string,
	noop bool,
	sources []SourceDiffSummary,
	lastAppliedCounts map[string]int,
) *AutoApplyCheckResult {
	out := &AutoApplyCheckResult{Enabled: enabled}
	if noop {
		out.Reason = "no effective changes to apply"
		return out
	}
	eligible, reason := checkD6PlanAllProviders(lastAppliedSHA, currentConfigSHA, afterConfigSHA, sources, lastAppliedCounts)
	out.Eligible = eligible
	if !eligible {
		out.Reason = reason
		return out
	}
	if !enabled {
		out.Reason = "auto_apply_subscriptions is disabled; awaiting manual confirmation"
	} else {
		out.Reason = "all D6 conditions satisfied"
	}
	return out
}
