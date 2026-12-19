package managed

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/snapshot"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ProxyApplyState 描述上次成功 Apply 写入的托管 provider 文件清单、各文件节点数基线
// 以及加密已部署记录的密钥库引用（持久化在 proxy 模块自有的 proxy_instance_settings 中）。
type ProxyApplyState struct {
	ManagedProviderFiles []string       `json:"managed_provider_files,omitempty"`
	ProviderNodeCounts   map[string]int `json:"provider_node_counts,omitempty"`
	DeployedRef          string         `json:"deployed_ref,omitempty"`
	DeployedAt           string         `json:"deployed_at,omitempty"`
}

// ProxyInstanceState 表示 managed 模块经由 proxy 接口读取的实例代理接管模式与已部署状态。
type ProxyInstanceState struct {
	ProxyMode       string
	LastApplySHA256 string
	LastApplyState  ProxyApplyState
}

// ApplyWarningsBaseline 描述产生告警的该次托管/代理应用所基于的实例状态基线，
// 供 proxy 模块在写入非空告警时在写事务内防并发复位覆盖。
type ApplyWarningsBaseline struct {
	CheckPaths      bool
	ConfigPath      string
	ReloadPath      string
	RequireFullMode bool
}

// ProxyStateBridge 由组合根注入（由 proxy 模块实现），供 managed 模块读取接管模式与已部署状态，
// 并在成功写入配置后推进已部署状态，确保 managed 不直接读写 proxy_instance_settings。
// 该接口为 managed.Service 的必需依赖。
type ProxyStateBridge interface {
	GetProxyState(ctx context.Context, instanceID string) (ProxyInstanceState, error)
	AdvanceProxyApplySHA(ctx context.Context, instanceID, expectedBeforeSHA, afterSHA string) error
	SaveProxyFullApplyState(ctx context.Context, instanceID, afterSHA string, nextState *ProxyApplyState) error
	RecordApplyWarnings(ctx context.Context, instanceID string, warnings []reconcile.StepWarning, baseline ApplyWarningsBaseline) error
}

const (
	// ChangeKindProxyFull 表示代理全量接管的多文件原子写入变更类型。
	ChangeKindProxyFull = "proxy_full"
	// ChangeKindProxyRollback 表示从历史快照回滚代理配置的变更类型。
	ChangeKindProxyRollback = "proxy_rollback"
)

// FullModeOwnerSyncResult 表示 full 模式下 OwnerSync 委托 proxy 模块处理 rule_direct 变更后的回执。
type FullModeOwnerSyncResult struct {
	PlanID              string
	HasChanges          bool
	AutoApplied         bool
	AutoApplySkipped    bool
	AutoApplySkipReason string
	PlanError           string
	ApplyError          string
	WarningCodes        []reconcile.StepWarning
}

// FullModeProxyBridge 由 core/server 注入，在 proxy_mode=full 时连接 managed.Service 与 proxy.Service，
// 避免两个模块互相 import 破坏隔离守卫。
type FullModeProxyBridge interface {
	OnManagedDirectRulesChanged(ctx context.Context, actor, instanceID, owner string, autoApplyOwned bool) (*FullModeOwnerSyncResult, error)
}

// ProxyFullApplySpec 描述一次经由 mihomo_config Reconciler 执行的多文件写入规范。
// 所有文件正文仅驻留内存并在写入前加密归档快照，绝不进入 Change / Audit 明文。
type ProxyFullApplySpec struct {
	PlanID                 string
	InstanceID             string
	Mode                   string            // ChangeKindProxyFull | ChangeKindProxyRollback
	ExpectedConfigSHA256   string            // Plan 时的 config.yaml 哈希
	ExpectedProviderSHA256 map[string]string // Plan 时已存在的 ohmynet-providers/*.yaml 哈希
	NewConfigBytes         []byte            // 期望写入的 config.yaml 完整字节
	DesiredProviderFiles   map[string][]byte // 期望存在于 ohmynet-providers/ 下的全部 .yaml 文件
	ExpectedProviderCounts map[string]int    // 写后校验：每个 ohmynet file provider 期望节点数
	ExpectedRuleCount      int               // 写后校验：期望 rules 总条数（<0 表示跳过条数校验）
	SnapshotNote           string
	AuditAction            string
	AuditDetail            map[string]any
}

type proxyFullExecPayload struct {
	spec           ProxyFullApplySpec
	snapshotTarget string
	afterConfigSHA string
	afterProvSHAs  map[string]string
}

type touchedProviderFile struct {
	filename      string
	fullPath      string
	existedBefore bool
	writtenHash   string
}

type proxyWrittenState struct {
	instanceID         string
	configPath         string
	providerDir        string
	createdProviderDir bool
	reloadPath         string
	controllerURL      string
	secretID           string
	origMode           os.FileMode
	origUID            int
	origGID            int
	hasOrigOwner       bool
	backupSnapshotID   string
	wroteConfig        bool
	writtenConfigSHA   string
	touchedProviders   []touchedProviderFile
	beforeSelectors    map[string]string
}

// SetFullModeProxyBridge 注入 full 模式下的 proxy 协同桥接（由组合根装配）。
func (s *Service) SetFullModeProxyBridge(bridge FullModeProxyBridge) {
	s.bridgeMu.Lock()
	s.proxyBridge = bridge
	s.bridgeMu.Unlock()
}

func (s *Service) getFullModeProxyBridge() FullModeProxyBridge {
	s.bridgeMu.RLock()
	defer s.bridgeMu.RUnlock()
	return s.proxyBridge
}

// SetProxyStateBridge 注入用于读写实例代理接管模式与已部署状态的桥接（必需依赖，由组合根装配）。
func (s *Service) SetProxyStateBridge(bridge ProxyStateBridge) {
	s.bridgeMu.Lock()
	s.proxyState = bridge
	s.bridgeMu.Unlock()
}

// ValidateRequiredDeps 检查 managed 服务必需的延迟注入依赖均已配置。
func (s *Service) ValidateRequiredDeps() error {
	if _, err := s.requireProxyStateBridge(); err != nil {
		return err
	}
	return nil
}

func (s *Service) requireProxyStateBridge() (ProxyStateBridge, error) {
	s.bridgeMu.RLock()
	ps := s.proxyState
	s.bridgeMu.RUnlock()
	if ps == nil {
		return nil, fmt.Errorf("%w: proxy state bridge is required", ErrDependencyMissing)
	}
	return ps, nil
}

// ReadConfigAndProviders 只读读取指定实例的 config.yaml 与 ohmynet-providers/*.yaml 及各自 SHA-256（拒绝符号链接）。
func (s *Service) ReadConfigAndProviders(_ context.Context, instanceID string) (
	configBytes []byte,
	configSHA string,
	providerFiles map[string][]byte,
	providerSHAs map[string]string,
	err error,
) {
	_, configPath, err := s.requireManagedInstance(instanceID)
	if err != nil {
		return nil, "", nil, nil, err
	}
	raw, _, err := ReadRegularConfigWithFS(s.getFS(), configPath)
	if err != nil {
		return nil, "", nil, nil, err
	}
	provFiles, provSHAs, err := ReadAllManagedProviderFiles(s.getFS(), configPath)
	if err != nil {
		return nil, "", nil, nil, err
	}
	return raw, SHA256Hex(raw), provFiles, provSHAs, nil
}

// ReadConfigAndProviderSHAs 只读流式计算指定实例的 config.yaml 与 ohmynet-providers/*.yaml 的 SHA-256（拒绝符号链接，不保留文件内容）。
func (s *Service) ReadConfigAndProviderSHAs(_ context.Context, instanceID string) (
	configSHA string,
	providerSHAs map[string]string,
	err error,
) {
	_, configPath, err := s.requireManagedInstance(instanceID)
	if err != nil {
		return "", nil, err
	}
	cfgSHA, _, err := HashRegularConfigWithFS(s.getFS(), configPath)
	if err != nil {
		return "", nil, err
	}
	provSHAs, err := HashAllManagedProviderFiles(s.getFS(), configPath)
	if err != nil {
		return "", nil, err
	}
	return cfgSHA, provSHAs, nil
}

// ReadSnapshotBundle 读取并解密属于指定实例的历史快照，自动兼容单文件纯文本快照与多文件 Bundle 快照。
func (s *Service) ReadSnapshotBundle(ctx context.Context, instanceID, snapshotID string) (*SnapshotBundle, *SnapshotSummary, error) {
	inst, err := s.findInstanceRecord(instanceID)
	if err != nil {
		return nil, nil, err
	}
	snapTarget := snapshotTargetForInstance(inst.Id)
	snap, plain, err := s.snapshots.GetDecrypted(ctx, snapshotID)
	if err != nil {
		if errors.Is(err, snapshot.ErrNotFound) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	if snap.Module != ModuleName || snap.Target != snapTarget {
		return nil, nil, fmt.Errorf("%w: snapshot %q does not belong to instance %q", ErrInvalidInput, snapshotID, inst.GetString("name"))
	}
	bundle, _ := DecodeSnapshotBundle(plain)
	summary := &SnapshotSummary{
		ID:          snap.ID,
		Target:      snap.Target,
		ContentHash: snap.ContentHash,
		Encrypted:   snap.Encrypted,
		Parent:      snap.Parent,
		CreatedBy:   snap.CreatedBy,
		Note:        snap.Note,
		Created:     snap.Created.UTC().Format("2006-01-02T15:04:05Z07:00"),
	}
	if snap.AppliedAt != nil {
		summary.AppliedAt = snap.AppliedAt.UTC().Format("2006-01-02T15:04:05Z07:00")
	}
	return bundle, summary, nil
}

// ListUnknownProviderFiles 列出 ohmynet-providers/ 中非 ohmynet 管理的未知文件（供预览告警）。
func (s *Service) ListUnknownProviderFiles(ctx context.Context, instanceID string, desiredFiles map[string]bool) ([]string, error) {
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
		return nil, fmt.Errorf("read proxy apply state: %w", err)
	}
	prevState := proxyState.LastApplyState
	known := make(map[string]bool, len(prevState.ManagedProviderFiles)+len(desiredFiles))
	for _, fn := range prevState.ManagedProviderFiles {
		known[fn] = true
	}
	for fn := range desiredFiles {
		known[fn] = true
	}
	return ListUnknownProviderDirFiles(s.getFS(), configPath, known)
}

// ListEnabledDirectRules 只读返回指定实例已启用的 rule_direct 托管条目（供 proxy 编译器使用，proxy 不直接查表）。
func (s *Service) ListEnabledDirectRules(_ context.Context, instanceID string) ([]Entry, error) {
	entries, err := s.listEntriesByInstance(instanceID)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		if e.Enabled && e.Kind == KindRuleDirect {
			out = append(out, e)
		}
	}
	return out, nil
}

// ExecuteProxyFull 经由 mihomo_config Reconciler 执行代理配置多文件写入、重载、写后校验与精确回滚。
func (s *Service) ExecuteProxyFull(ctx context.Context, actor, ip string, spec ProxyFullApplySpec) (*reconcile.Result, error) {
	ps, err := s.requireProxyStateBridge()
	if err != nil {
		return nil, err
	}
	inst, target, mode, planID, plan, op, afterConfigSHA, err := s.buildProxyFullPlan(actor, spec)
	if err != nil {
		return nil, err
	}

	lock := s.instanceLock(inst.Id)
	lock.Lock()
	defer lock.Unlock()

	var noopStateWarn *reconcile.StepWarning
	if op == reconcile.OpNoop {
		noopStateWarn, err = s.verifyAndSyncProxyNoopApply(ctx, ps, inst, spec, afterConfigSHA)
		if err != nil {
			return nil, err
		}
	}

	var execOpts reconcile.ExecuteOptions
	if noopStateWarn != nil {
		execOpts.PreStepWarnings = map[int][]reconcile.StepWarning{
			0: {*noopStateWarn},
		}
	}
	res, execErr := s.reconciler.ExecuteWithOptions(ctx, actor, plan, execOpts)

	// 记录脱敏审计日志（仅含哈希与计数，绝不含配置正文、订阅 URL 或节点密码）。
	action := strings.TrimSpace(spec.AuditAction)
	if action == "" {
		action = "mihomo.proxy." + mode
	}
	auditResult := audit.ResultOK
	if execErr != nil {
		auditResult = audit.ResultError
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: action,
		Target: target,
		Result: auditResult,
		Detail: buildProxyFullAuditDetail(planID, inst.Id, mode, afterConfigSHA, spec, res, execErr),
		IP:     ip,
	})
	return res, execErr
}

func (s *Service) buildProxyFullPlan(actor string, spec ProxyFullApplySpec) (
	inst *core.Record,
	target, mode, planID string,
	plan *reconcile.Plan,
	op string,
	afterConfigSHA string,
	err error,
) {
	inst, _, err = s.requireManagedInstance(spec.InstanceID)
	if err != nil {
		return nil, "", "", "", nil, "", "", err
	}
	mode = strings.TrimSpace(spec.Mode)
	if mode == "" {
		mode = ChangeKindProxyFull
	}
	planID = strings.TrimSpace(spec.PlanID)
	if planID == "" {
		planID = core.GenerateDefaultRandomId()
	}

	target = targetForInstance(inst.GetString("name"))
	snapTarget := snapshotTargetForInstance(inst.Id)
	afterConfigSHA = SHA256Hex(spec.NewConfigBytes)
	afterProvSHAs := make(map[string]string, len(spec.DesiredProviderFiles))
	for name, content := range spec.DesiredProviderFiles {
		if err := ValidateProviderFilename(name); err != nil {
			return nil, "", "", "", nil, "", "", err
		}
		afterProvSHAs[name] = SHA256Hex(content)
	}

	op = reconcile.OpUpdate
	if spec.ExpectedConfigSHA256 == afterConfigSHA && mapsEqualString(spec.ExpectedProviderSHA256, afterProvSHAs) {
		op = reconcile.OpNoop
	}

	payload := &proxyFullExecPayload{
		spec:           spec,
		snapshotTarget: snapTarget,
		afterConfigSHA: afterConfigSHA,
		afterProvSHAs:  afterProvSHAs,
	}

	change := reconcile.Change{
		Module: ModuleName,
		Target: target,
		Op:     op,
		Before: map[string]any{
			"kind":            mode,
			"sha256":          spec.ExpectedConfigSHA256,
			"provider_hashes": spec.ExpectedProviderSHA256,
		},
		After: map[string]any{
			"kind":            mode,
			"sha256":          afterConfigSHA,
			"provider_hashes": afterProvSHAs,
		},
		Reversible: true,
		Payload: map[string]any{
			payloadKeyProxyFull: payload,
			payloadKeyActor:     actor,
		},
	}

	plan = &reconcile.Plan{
		ID:      planID,
		Source:  fmt.Sprintf("proxy:%s:%s", mode, inst.Id),
		Changes: []reconcile.Change{change},
	}
	return inst, target, mode, planID, plan, op, afterConfigSHA, nil
}

// verifyAndSyncProxyNoopApply 在 noop Apply 时流式复核磁盘哈希并同步已部署配置哈希。
func (s *Service) verifyAndSyncProxyNoopApply(
	ctx context.Context,
	ps ProxyStateBridge,
	inst *core.Record,
	spec ProxyFullApplySpec,
	afterConfigSHA string,
) (*reconcile.StepWarning, error) {
	// 即使 Plan 为无变更，也必须在 Apply 时流式复核磁盘文件哈希（不留存正文），确保外部修改仍返回 409。
	fs := s.getFS()
	configPath := strings.TrimSpace(inst.GetString("config_path"))
	origConfigSHA, _, rErr := HashRegularConfigWithFS(fs, configPath)
	if rErr != nil {
		return nil, rErr
	}
	if origConfigSHA != spec.ExpectedConfigSHA256 {
		return nil, fmt.Errorf("%w: config.yaml was modified externally since plan preview", ErrConfigModifiedExternally)
	}
	origProvSHAs, pErr := HashAllManagedProviderFiles(fs, configPath)
	if pErr != nil {
		return nil, pErr
	}
	if !mapsEqualString(origProvSHAs, spec.ExpectedProviderSHA256) {
		return nil, fmt.Errorf("%w: provider files were modified externally since plan preview", ErrConfigModifiedExternally)
	}
	// 导入或重新导入后首次 Apply 为 noop 时，磁盘哈希已核对与 Plan 完全一致，
	// 经由 proxy 接口同步更新已部署配置哈希，若读取或保存失败则向 Apply 结果与审计返回结构化告警。
	curState, stateErr := ps.GetProxyState(ctx, inst.Id)
	if stateErr != nil {
		s.logger.Warn("failed to read proxy apply state on noop apply", "instance_id", inst.Id, "error", stateErr)
		return &reconcile.StepWarning{
			Code: WarnProxyApplyStateReadFailed,
			Params: map[string]any{
				"error": redact.TextWithKey(s.redactKey, stateErr.Error()),
			},
		}, nil
	}
	if strings.TrimSpace(curState.LastApplySHA256) != afterConfigSHA {
		if saveErr := ps.SaveProxyFullApplyState(ctx, inst.Id, afterConfigSHA, nil); saveErr != nil {
			s.logger.Warn("failed to sync proxy last_apply_sha256 on noop apply", "instance_id", inst.Id, "error", saveErr)
			return &reconcile.StepWarning{
				Code: WarnProxyApplyStateSaveFailed,
				Params: map[string]any{
					"error": redact.TextWithKey(s.redactKey, saveErr.Error()),
				},
			}, nil
		}
	}
	return nil, nil
}

func buildProxyFullAuditDetail(
	planID, instanceID, mode, afterConfigSHA string,
	spec ProxyFullApplySpec,
	res *reconcile.Result,
	execErr error,
) map[string]any {
	detail := map[string]any{
		"plan_id":             planID,
		"instance_id":         instanceID,
		"mode":                mode,
		"before_sha256":       spec.ExpectedConfigSHA256,
		"after_sha256":        afterConfigSHA,
		"provider_file_count": len(spec.DesiredProviderFiles),
		"expected_rule_count": spec.ExpectedRuleCount,
	}
	for k, v := range spec.AuditDetail {
		detail[k] = v
	}
	if stepWarns := collectReconcileStepWarnings(res); len(stepWarns) > 0 {
		detail["warning_codes"] = stepWarns
	}
	if execErr != nil {
		detail["error"] = execErr.Error()
	}
	return detail
}

func collectReconcileStepWarnings(res *reconcile.Result) []reconcile.StepWarning {
	if res == nil {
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

func (s *Service) getFS() FileSystem {
	if s.fs == nil {
		return osFileSystem{}
	}
	return s.fs
}

func mapsEqualString(a, b map[string]string) bool {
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
