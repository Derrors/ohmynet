package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/snapshot"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"gopkg.in/yaml.v3"
)

// SourceDiffSummary 描述预览中单个 provider 文件的节点增删摘要。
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

// SectionChangeSummary 描述预览中组、规则等按部分分组的变更摘要。
type SectionChangeSummary struct {
	Sources       []SourceDiffSummary `json:"sources"`
	GroupsAdded   []string            `json:"groups_added,omitempty"`
	GroupsRemoved []string            `json:"groups_removed,omitempty"`
	GroupsChanged []string            `json:"groups_changed,omitempty"`
	RulesDiff     string              `json:"rules_diff,omitempty"`
	RuleCountFrom int                 `json:"rule_count_from"`
	RuleCountTo   int                 `json:"rule_count_to"`
}

// PreviewResponse 是预览（Apply 或历史快照回滚）接口的返回体（全文 diff 已彻底脱敏）。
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
		// 单文件纯文本快照不含 provider_files 时，保持当前 provider 文件不变。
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
