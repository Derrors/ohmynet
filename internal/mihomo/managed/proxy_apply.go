package managed

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/snapshot"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"gopkg.in/yaml.v3"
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

func countYAMLProviderNodes(raw []byte) int {
	if len(bytes.TrimSpace(raw)) == 0 {
		return 0
	}
	var doc struct {
		Proxies []any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return 0
	}
	return len(doc.Proxies)
}

const (
	// ChangeKindProxyFull 表示 M4a 代理全量接管的多文件原子写入变更类型（§5 #1）。
	ChangeKindProxyFull = "proxy_full"
	// ChangeKindProxyRollback 表示从历史快照回滚代理配置的变更类型（A4 #2）。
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
// 避免两个模块互相 import 破坏隔离守卫（D2、A5）。
type FullModeProxyBridge interface {
	OnManagedDirectRulesChanged(ctx context.Context, actor, instanceID, owner string, autoApplyOwned bool) (*FullModeOwnerSyncResult, error)
}

// ProxyFullApplySpec 描述一次经由 mihomo_config Reconciler 执行的多文件写入规范（§5 #1-#4）。
// 所有文件正文仅驻留内存并在写入前加密归档快照，绝不进入 Change / Audit 明文。
type ProxyFullApplySpec struct {
	PlanID                 string
	InstanceID             string
	Mode                   string            // ChangeKindProxyFull | ChangeKindProxyRollback
	ExpectedConfigSHA256   string            // Plan 时的 config.yaml 哈希
	ExpectedProviderSHA256 map[string]string // Plan 时已存在的 ohmynet-providers/*.yaml 哈希
	NewConfigBytes         []byte            // 期望写入的 config.yaml 完整字节
	DesiredProviderFiles   map[string][]byte // 期望存在于 ohmynet-providers/ 下的全部 .yaml 文件
	ExpectedProviderCounts map[string]int    // 写后校验：每个 ohmynet file provider 期望节点数（§5 #3）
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

// SetFileSystem 替换底层文件系统实现（供单元测试验证多文件写入与目录 fsync 顺序及注入写盘故障，§9 #8）。
func (s *Service) SetFileSystem(fs FileSystem) {
	if fs == nil {
		s.fs = osFileSystem{}
		return
	}
	s.fs = fs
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

// ReadSnapshotBundle 读取并解密属于指定实例的历史快照，自动兼容 M3a 纯文本与 M4a Bundle（A4 #2）。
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

// ListEnabledDirectRules 只读返回指定实例已启用的 rule_direct 托管条目（供 proxy 编译器使用，proxy 不直接查表，A4 #3）。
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
	inst, _, err := s.requireManagedInstance(spec.InstanceID)
	if err != nil {
		return nil, err
	}
	mode := strings.TrimSpace(spec.Mode)
	if mode == "" {
		mode = ChangeKindProxyFull
	}
	planID := strings.TrimSpace(spec.PlanID)
	if planID == "" {
		planID = core.GenerateDefaultRandomId()
	}

	target := targetForInstance(inst.GetString("name"))
	snapTarget := snapshotTargetForInstance(inst.Id)
	afterConfigSHA := SHA256Hex(spec.NewConfigBytes)
	afterProvSHAs := make(map[string]string, len(spec.DesiredProviderFiles))
	for name, content := range spec.DesiredProviderFiles {
		if err := ValidateProviderFilename(name); err != nil {
			return nil, err
		}
		afterProvSHAs[name] = SHA256Hex(content)
	}

	op := reconcile.OpUpdate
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

	plan := &reconcile.Plan{
		ID:      planID,
		Source:  fmt.Sprintf("proxy:%s:%s", mode, inst.Id),
		Changes: []reconcile.Change{change},
	}

	lock := s.instanceLock(inst.Id)
	lock.Lock()
	defer lock.Unlock()

	var noopStateWarn *reconcile.StepWarning
	if op == reconcile.OpNoop {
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
			noopStateWarn = &reconcile.StepWarning{
				Code: WarnProxyApplyStateReadFailed,
				Params: map[string]any{
					"error": redact.TextWithKey(s.redactKey, stateErr.Error()),
				},
			}
		} else if strings.TrimSpace(curState.LastApplySHA256) != afterConfigSHA {
			if saveErr := ps.SaveProxyFullApplyState(ctx, inst.Id, afterConfigSHA, nil); saveErr != nil {
				s.logger.Warn("failed to sync proxy last_apply_sha256 on noop apply", "instance_id", inst.Id, "error", saveErr)
				noopStateWarn = &reconcile.StepWarning{
					Code: WarnProxyApplyStateSaveFailed,
					Params: map[string]any{
						"error": redact.TextWithKey(s.redactKey, saveErr.Error()),
					},
				}
			}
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
	detail := map[string]any{
		"plan_id":             planID,
		"instance_id":         inst.Id,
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
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: action,
		Target: target,
		Result: auditResult,
		Detail: detail,
		IP:     ip,
	})
	return res, execErr
}

// applyProxyFullChange 在 ApplyChange 中执行 M4a 多文件写入与校验流程（§5 #3）：
//  1. 校验 config.yaml 与全部已有 provider 文件哈希（防外部修改 -> 409）；
//  2. 加密保存多文件 Bundle 快照（含 config.yaml 与当前全部 ohmynet-providers/*.yaml）；
//  3. 读取重载前 Selector 选择；
//  4. 按固定顺序原子写入每个 provider 文件（temp+fsync+rename+dir fsync）；
//  5. 原子写入 config.yaml（temp+fsync+rename+dir fsync）；
//  6. 调用 PUT /configs?force=true 重载；
//  7. 调用 GET /providers/proxies 校验各 ohmynet provider 节点数，调用 GET /rules 校验规则条数；
//  8. 全部通过后清理不再被引用的旧 provider 文件（已在第 2 步入快照），更新 last_apply_sha256 并恢复 Selector。
func (s *Service) applyProxyFullChange(ctx context.Context, c reconcile.Change, payload *proxyFullExecPayload) error {
	spec := payload.spec
	inst, configPath, err := s.requireManagedInstance(spec.InstanceID)
	if err != nil {
		return err
	}
	fs := s.getFS()

	// 第 1 步：前置哈希检查（config.yaml 与全部已存在的托管 provider 文件，拒绝符号链接）。
	origConfig, origStat, err := ReadRegularConfigWithFS(fs, configPath)
	if err != nil {
		return err
	}
	if SHA256Hex(origConfig) != spec.ExpectedConfigSHA256 {
		return fmt.Errorf("%w: config.yaml was modified externally since plan preview", ErrConfigModifiedExternally)
	}
	origProviders, origProvSHAs, err := ReadAllManagedProviderFiles(fs, configPath)
	if err != nil {
		return err
	}
	if !mapsEqualString(origProvSHAs, spec.ExpectedProviderSHA256) {
		return fmt.Errorf("%w: provider files were modified externally since plan preview", ErrConfigModifiedExternally)
	}

	origMode := origStat.Mode().Perm()
	origUID, origGID, hasOrigOwner := extractFileOwner(origStat)

	// 预先校验全部目标 provider 路径安全性（拒绝逃逸与符号链接），在写盘之前失败。
	desiredNames := make([]string, 0, len(spec.DesiredProviderFiles))
	for name := range spec.DesiredProviderFiles {
		desiredNames = append(desiredNames, name)
	}
	sort.Strings(desiredNames)

	provDir, err := ProviderDirForConfig(fs, configPath)
	if err != nil {
		return err
	}
	for _, name := range desiredNames {
		if _, _, err := ValidateProviderTargetPath(fs, configPath, name); err != nil {
			return err
		}
	}

	ps, err := s.requireProxyStateBridge()
	if err != nil {
		return err
	}
	curProxyState, err := ps.GetProxyState(ctx, inst.Id)
	if err != nil {
		return fmt.Errorf("read proxy apply state before full apply: %w", err)
	}
	prevApplyState := curProxyState.LastApplyState
	prevManagedSet := make(map[string]bool, len(prevApplyState.ManagedProviderFiles))
	for _, fn := range prevApplyState.ManagedProviderFiles {
		prevManagedSet[fn] = true
	}

	// 第 2 步：加密保存多文件 Bundle 快照（覆盖 config.yaml + 当前全部托管 provider 文件及管理清单，M9）。
	bundleJSON, err := EncodeSnapshotBundleWithManaged(origConfig, origProviders, prevApplyState.ManagedProviderFiles)
	if err != nil {
		return fmt.Errorf("encode backup snapshot bundle: %w", err)
	}
	now := s.now().UTC()
	snapNote := strings.TrimSpace(spec.SnapshotNote)
	if snapNote == "" {
		snapNote = fmt.Sprintf("backup before %s (%d providers)", spec.Mode, len(spec.DesiredProviderFiles))
	}
	snapRec, _, err := s.snapshots.Save(ctx, snapshot.SaveInput{
		Module:    ModuleName,
		Target:    payload.snapshotTarget,
		Content:   bundleJSON,
		Encrypted: true,
		CreatedBy: payloadActor(c.Payload),
		AppliedAt: &now,
		Note:      snapNote,
	})
	if err != nil {
		return fmt.Errorf("save encrypted backup snapshot bundle: %w", err)
	}
	reconcile.SetStepDetail(ctx, "backup_snapshot_id", snapRec.ID)

	// 第 3 步：解析 controller 凭据并读取重载前 Selector 选择。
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

	// 提前登记本步写盘状态，确保写入任意第 k 个文件失败时 RevertChange 只恢复前 k-1 个本步写过的文件！
	stateKey := writeStateKey(c.Target, spec.ExpectedConfigSHA256, payload.afterConfigSHA)
	wState := &proxyWrittenState{
		instanceID:       inst.Id,
		configPath:       configPath,
		providerDir:      provDir,
		reloadPath:       reloadPath,
		controllerURL:    controllerURL,
		secretID:         secretID,
		origMode:         origMode,
		origUID:          origUID,
		origGID:          origGID,
		hasOrigOwner:     hasOrigOwner,
		backupSnapshotID: snapRec.ID,
		beforeSelectors:  beforeSelectors,
	}
	s.setProxyWrittenState(stateKey, wState)

	// 第 4 步：先写 provider 文件（若存在需要写入/更新的文件，先确保目录存在）。
	if len(desiredNames) > 0 {
		if _, statErr := fs.Lstat(provDir); errors.Is(statErr, os.ErrNotExist) {
			if mkErr := fs.MkdirAll(provDir, 0o750); mkErr != nil {
				return fmt.Errorf("create provider directory: %w", mkErr)
			}
			wState.createdProviderDir = true
			if syncErr := fs.SyncDir(filepath.Dir(provDir)); syncErr != nil {
				return fmt.Errorf("fsync parent directory of provider dir: %w", syncErr)
			}
		}
	}
	for _, name := range desiredNames {
		desiredContent := spec.DesiredProviderFiles[name]
		origContent, existed := origProviders[name]
		if existed && bytes.Equal(origContent, desiredContent) {
			continue // 内容完全一致，不产生无谓写盘
		}
		_, fullPath, pathErr := ValidateProviderTargetPath(fs, configPath, name)
		if pathErr != nil {
			return pathErr
		}
		if wErr := fs.AtomicWritePreserveMode(fullPath, desiredContent, origMode, origUID, origGID, hasOrigOwner); wErr != nil {
			return fmt.Errorf("atomic write provider file %s: %w", name, wErr)
		}
		wState.touchedProviders = append(wState.touchedProviders, touchedProviderFile{
			filename:      name,
			fullPath:      fullPath,
			existedBefore: existed,
			writtenHash:   SHA256Hex(desiredContent),
		})
	}

	// 第 5 步：再原子写入 config.yaml（仅在字节变化时写盘）。
	if !bytes.Equal(origConfig, spec.NewConfigBytes) {
		if wErr := fs.AtomicWritePreserveMode(configPath, spec.NewConfigBytes, origMode, origUID, origGID, hasOrigOwner); wErr != nil {
			return fmt.Errorf("atomic write mihomo config: %w", wErr)
		}
		wState.wroteConfig = true
		wState.writtenConfigSHA = payload.afterConfigSHA
	}

	// 第 6 步：PUT /configs?force=true 重载 mihomo。
	if rErr := s.client.ReloadConfig(ctx, controllerURL, secretPlain, reloadPath); rErr != nil {
		return fmt.Errorf("%w: reload mihomo config: %v", ErrVerifyFailed, rErr)
	}

	// 第 7 步：写后校验（§5 #3）：校验 ohmynet provider 节点数与 rules 总条数。
	if len(spec.ExpectedProviderCounts) > 0 {
		liveProviders, pErr := s.client.GetProxyProviders(ctx, controllerURL, secretPlain)
		if pErr != nil {
			return fmt.Errorf("%w: query GET /providers/proxies after reload: %v", ErrVerifyFailed, pErr)
		}
		provNames := make([]string, 0, len(spec.ExpectedProviderCounts))
		for k := range spec.ExpectedProviderCounts {
			provNames = append(provNames, k)
		}
		sort.Strings(provNames)
		for _, pName := range provNames {
			wantCount := spec.ExpectedProviderCounts[pName]
			live, ok := liveProviders[pName]
			if !ok {
				return fmt.Errorf("%w: provider %q missing from GET /providers/proxies after reload", ErrVerifyFailed, pName)
			}
			if len(live.Proxies) != wantCount {
				return fmt.Errorf("%w: provider %q node count mismatch after reload (got %d, want %d)", ErrVerifyFailed, pName, len(live.Proxies), wantCount)
			}
		}
	}

	if spec.ExpectedRuleCount >= 0 {
		liveRules, rErr := s.client.GetRules(ctx, controllerURL, secretPlain)
		if rErr != nil {
			return fmt.Errorf("%w: query GET /rules after reload: %v", ErrVerifyFailed, rErr)
		}
		if len(liveRules) != spec.ExpectedRuleCount {
			return fmt.Errorf("%w: rule count mismatch after reload (got %d, want %d)", ErrVerifyFailed, len(liveRules), spec.ExpectedRuleCount)
		}
	}

	// 第 8 步：全部校验通过 -> 清理回滚态、仅删除先前由 ohmynet 写过且不再被引用的旧 provider 文件、
	// 更新 last_apply_sha256 与 last_apply_state、恢复 Selector。
	s.popProxyWrittenState(stateKey)

	removedAnyObsolete := false
	for oldName := range origProviders {
		if _, stillNeeded := spec.DesiredProviderFiles[oldName]; stillNeeded {
			continue
		}
		// M9：仅删除 ohmynet 先前写过的托管 provider 文件；用户自行放入 ohmynet-providers/ 的文件一律保留不动。
		if !prevManagedSet[oldName] {
			continue
		}
		_, oldPath, pathErr := ValidateProviderTargetPath(fs, configPath, oldName)
		if pathErr != nil {
			s.logger.Warn("skip removing unsafe obsolete provider path", "file", oldName, "error", pathErr)
			continue
		}
		if rmErr := fs.Remove(oldPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			s.logger.Warn("failed to remove obsolete provider file", "file", oldName, "error", rmErr)
			continue
		}
		removedAnyObsolete = true
	}
	if removedAnyObsolete {
		_ = fs.SyncDir(provDir)
	}

	// 构造本次成功 Apply 后的托管文件清单与各 provider 文件节点数基线，
	// 经由 proxy 接口持久化至 proxy_instance_settings（保留最新 deployed_ref/deployed_at）；
	// 若保存失败，除写日志外向 Apply 结果返回结构化告警，提示后续操作。
	nextApplyState := ProxyApplyState{
		ManagedProviderFiles: desiredNames,
		ProviderNodeCounts:   make(map[string]int, len(desiredNames)),
		DeployedRef:          prevApplyState.DeployedRef,
		DeployedAt:           prevApplyState.DeployedAt,
	}
	for _, fn := range desiredNames {
		nextApplyState.ProviderNodeCounts[fn] = countYAMLProviderNodes(spec.DesiredProviderFiles[fn])
	}
	if saveErr := ps.SaveProxyFullApplyState(ctx, inst.Id, payload.afterConfigSHA, &nextApplyState); saveErr != nil {
		s.logger.Warn("failed to update proxy last_apply_sha256/state", "instance_id", inst.Id, "error", saveErr)
		reconcile.AddStepWarningCode(ctx, WarnProxyApplyStateSaveFailed, map[string]any{
			"error": redact.TextWithKey(s.redactKey, saveErr.Error()),
		})
	}

	// 恢复 Selector 选择（组改名/删除或旧选项不存在时跳过并告警，不报错）。
	s.restoreSelectors(ctx, controllerURL, secretPlain, beforeSelectors)
	return nil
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

// revertProxyFullChange 仅撤销本步实际写过的文件（§5 #3、S3）：
//   - 若本步未写任何文件（例如前置哈希检查或首个文件写入前失败），仅在新建了空 provider 目录时清理该空目录，不重载 mihomo；
//   - 回滚前校验本步写过的 config.yaml 与每个 provider 文件未被外部二次修改（S3）；
//   - 对本步新建的 provider 文件：直接删除并 fsync 目录；
//   - 对本步覆盖的 provider 文件和 config.yaml：从加密 Bundle 快照还原旧内容；
//   - 若确实恢复了磁盘文件，重载 mihomo 一次并恢复 Selector 选择。
func (s *Service) revertProxyFullChange(ctx context.Context, st *proxyWrittenState) error {
	if st == nil {
		return nil
	}
	fs := s.getFS()
	if !st.wroteConfig && len(st.touchedProviders) == 0 {
		// S3：本步未写任何文件但新建了空的 ohmynet-providers/ 目录时，清理该空目录且不触发重载。
		if st.createdProviderDir {
			if rmErr := fs.Remove(st.providerDir); rmErr == nil {
				_ = fs.SyncDir(filepath.Dir(st.providerDir))
			}
		}
		return nil
	}
	if s.beforeRevertHook != nil {
		s.beforeRevertHook(st.configPath)
	}

	// 若写过 config.yaml，先核对未被外部二次篡改，避免覆盖用户手工救急修改。
	if st.wroteConfig {
		curBytes, _, err := ReadRegularConfigWithFS(fs, st.configPath)
		if err != nil {
			return reconcile.WrapCodedError(
				fmt.Errorf("%w: failed to read config file during rollback; restore manually from snapshot %s (%v)",
					ErrManualRollbackRequired, st.backupSnapshotID, err),
				ErrCodeManualRollbackReadFailed,
				map[string]any{"snapshot_id": st.backupSnapshotID, "error": err.Error()},
			)
		}
		if SHA256Hex(curBytes) != st.writtenConfigSHA {
			return reconcile.WrapCodedError(
				fmt.Errorf("%w: config file was modified externally after write; refusing automatic overwrite — restore manually from snapshot %s",
					ErrManualRollbackRequired, st.backupSnapshotID),
				ErrCodeManualRollbackExternalEdit,
				map[string]any{"snapshot_id": st.backupSnapshotID},
			)
		}
	}

	// S3：核对本步写过的每个 provider 文件同样未被外部二次修改。
	for _, tp := range st.touchedProviders {
		curProv, err := fs.ReadFile(tp.fullPath)
		if err != nil {
			return reconcile.WrapCodedError(
				fmt.Errorf("%w: failed to read provider file %s during rollback; restore manually from snapshot %s (%v)",
					ErrManualRollbackRequired, tp.filename, st.backupSnapshotID, err),
				ErrCodeManualRollbackReadFailed,
				map[string]any{"snapshot_id": st.backupSnapshotID, "file": tp.filename, "error": err.Error()},
			)
		}
		if SHA256Hex(curProv) != tp.writtenHash {
			return reconcile.WrapCodedError(
				fmt.Errorf("%w: provider file %s was modified externally after write; refusing automatic overwrite — restore manually from snapshot %s",
					ErrManualRollbackRequired, tp.filename, st.backupSnapshotID),
				ErrCodeManualRollbackExternalEdit,
				map[string]any{"snapshot_id": st.backupSnapshotID, "file": tp.filename},
			)
		}
	}

	_, plainSnapshot, err := s.snapshots.GetDecrypted(ctx, st.backupSnapshotID)
	if err != nil {
		return fmt.Errorf("decrypt backup snapshot %s: %w", st.backupSnapshotID, err)
	}
	bundle, _ := DecodeSnapshotBundle(plainSnapshot)

	// 逆序恢复本步触碰过的 provider 文件：新建的删除，覆盖的恢复原内容。
	needProvDirSync := false
	for i := len(st.touchedProviders) - 1; i >= 0; i-- {
		tp := st.touchedProviders[i]
		if !tp.existedBefore {
			if rmErr := fs.Remove(tp.fullPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return fmt.Errorf("remove newly created provider file %s during rollback: %w", tp.filename, rmErr)
			}
			needProvDirSync = true
			continue
		}
		origContent, ok := bundle.ProviderFiles[tp.filename]
		if !ok {
			return fmt.Errorf("backup snapshot %s missing original provider file %s", st.backupSnapshotID, tp.filename)
		}
		if wErr := fs.AtomicWritePreserveMode(tp.fullPath, []byte(origContent), st.origMode, st.origUID, st.origGID, st.hasOrigOwner); wErr != nil {
			return fmt.Errorf("restore provider file %s from snapshot %s: %w", tp.filename, st.backupSnapshotID, wErr)
		}
	}
	if needProvDirSync {
		_ = fs.SyncDir(st.providerDir)
	}
	if st.createdProviderDir {
		if rmErr := fs.Remove(st.providerDir); rmErr == nil {
			_ = fs.SyncDir(filepath.Dir(st.providerDir))
		}
	}

	// 恢复 config.yaml（仅当本步确实改写过 config.yaml）。
	if st.wroteConfig {
		if wErr := fs.AtomicWritePreserveMode(st.configPath, []byte(bundle.ConfigYAML), st.origMode, st.origUID, st.origGID, st.hasOrigOwner); wErr != nil {
			return fmt.Errorf("restore config.yaml from snapshot %s: %w", st.backupSnapshotID, wErr)
		}
	}

	// 恢复文件后重载一次 mihomo，使运行态回到原配置。
	secretPlain, err := s.resolveInstanceSecret(ctx, st.secretID)
	if err != nil {
		return fmt.Errorf("resolve secret for proxy rollback reload: %w", err)
	}
	if err := s.client.ReloadConfig(ctx, st.controllerURL, secretPlain, st.reloadPath); err != nil {
		return fmt.Errorf("reload mihomo after proxy rollback (snapshot %s): %w", st.backupSnapshotID, err)
	}
	s.restoreSelectors(ctx, st.controllerURL, secretPlain, st.beforeSelectors)
	return nil
}

func (s *Service) getFS() FileSystem {
	if s.fs == nil {
		return osFileSystem{}
	}
	return s.fs
}

func (s *Service) setProxyWrittenState(key string, st *proxyWrittenState) {
	s.writesMu.Lock()
	if s.activeProxyWrites == nil {
		s.activeProxyWrites = make(map[string]*proxyWrittenState)
	}
	s.activeProxyWrites[key] = st
	s.writesMu.Unlock()
}

func (s *Service) popProxyWrittenState(key string) *proxyWrittenState {
	s.writesMu.Lock()
	defer s.writesMu.Unlock()
	if s.activeProxyWrites == nil {
		return nil
	}
	st := s.activeProxyWrites[key]
	delete(s.activeProxyWrites, key)
	return st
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
