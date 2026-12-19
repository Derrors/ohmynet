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

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/snapshot"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"gopkg.in/yaml.v3"
)

type proxyFullApplyPrep struct {
	origConfig     []byte
	origProviders  map[string][]byte
	origMode       os.FileMode
	origUID        int
	origGID        int
	hasOrigOwner   bool
	desiredNames   []string
	provDir        string
	ps             ProxyStateBridge
	prevApplyState ProxyApplyState
	prevManagedSet map[string]bool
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

// applyProxyFullChange 在 ApplyChange 中执行代理全量接管的多文件写入与校验流程：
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

	// 第 1 步：前置哈希检查、路径安全性预检与既有托管状态读取。
	prep, err := s.prepareProxyFullApply(ctx, fs, inst, configPath, spec)
	if err != nil {
		return err
	}

	// 第 2 步：加密保存多文件 Bundle 快照（覆盖 config.yaml + 当前全部托管 provider 文件及管理清单）。
	snapRecID, err := s.saveProxyFullBackupSnapshot(ctx, c, payload, prep)
	if err != nil {
		return err
	}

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
		providerDir:      prep.provDir,
		reloadPath:       reloadPath,
		controllerURL:    controllerURL,
		secretID:         secretID,
		origMode:         prep.origMode,
		origUID:          prep.origUID,
		origGID:          prep.origGID,
		hasOrigOwner:     prep.hasOrigOwner,
		backupSnapshotID: snapRecID,
		beforeSelectors:  beforeSelectors,
	}
	s.setProxyWrittenState(stateKey, wState)

	// 第 4~5 步：按固定顺序原子写入 provider 文件与 config.yaml。
	if err := s.writeProxyFullFiles(fs, configPath, prep, spec, payload.afterConfigSHA, wState); err != nil {
		return err
	}

	// 第 6~7 步：重载 mihomo 并执行写后校验（provider 节点数与 rules 总条数）。
	if err := s.reloadAndVerifyProxyFull(ctx, controllerURL, secretPlain, reloadPath, spec); err != nil {
		return err
	}

	// 第 8 步：清理回滚态、删除废弃托管 provider 文件、保存部署状态并恢复 Selector。
	s.finalizeProxyFullApply(ctx, fs, inst.Id, configPath, stateKey, prep, spec, payload.afterConfigSHA, controllerURL, secretPlain, beforeSelectors)
	return nil
}

// prepareProxyFullApply 执行前置哈希校验、全部目标 provider 路径预检以及已有托管状态读取。
func (s *Service) prepareProxyFullApply(
	ctx context.Context,
	fs FileSystem,
	inst *core.Record,
	configPath string,
	spec ProxyFullApplySpec,
) (*proxyFullApplyPrep, error) {
	origConfig, origStat, err := ReadRegularConfigWithFS(fs, configPath)
	if err != nil {
		return nil, err
	}
	if SHA256Hex(origConfig) != spec.ExpectedConfigSHA256 {
		return nil, fmt.Errorf("%w: config.yaml was modified externally since plan preview", ErrConfigModifiedExternally)
	}
	origProviders, origProvSHAs, err := ReadAllManagedProviderFiles(fs, configPath)
	if err != nil {
		return nil, err
	}
	if !mapsEqualString(origProvSHAs, spec.ExpectedProviderSHA256) {
		return nil, fmt.Errorf("%w: provider files were modified externally since plan preview", ErrConfigModifiedExternally)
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
		return nil, err
	}
	for _, name := range desiredNames {
		if _, _, err := ValidateProviderTargetPath(fs, configPath, name); err != nil {
			return nil, err
		}
	}

	ps, err := s.requireProxyStateBridge()
	if err != nil {
		return nil, err
	}
	curProxyState, err := ps.GetProxyState(ctx, inst.Id)
	if err != nil {
		return nil, fmt.Errorf("read proxy apply state before full apply: %w", err)
	}
	prevApplyState := curProxyState.LastApplyState
	prevManagedSet := make(map[string]bool, len(prevApplyState.ManagedProviderFiles))
	for _, fn := range prevApplyState.ManagedProviderFiles {
		prevManagedSet[fn] = true
	}

	return &proxyFullApplyPrep{
		origConfig:     origConfig,
		origProviders:  origProviders,
		origMode:       origMode,
		origUID:        origUID,
		origGID:        origGID,
		hasOrigOwner:   hasOrigOwner,
		desiredNames:   desiredNames,
		provDir:        provDir,
		ps:             ps,
		prevApplyState: prevApplyState,
		prevManagedSet: prevManagedSet,
	}, nil
}

func (s *Service) saveProxyFullBackupSnapshot(
	ctx context.Context,
	c reconcile.Change,
	payload *proxyFullExecPayload,
	prep *proxyFullApplyPrep,
) (string, error) {
	spec := payload.spec
	bundleJSON, err := EncodeSnapshotBundleWithManaged(prep.origConfig, prep.origProviders, prep.prevApplyState.ManagedProviderFiles)
	if err != nil {
		return "", fmt.Errorf("encode backup snapshot bundle: %w", err)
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
		return "", fmt.Errorf("save encrypted backup snapshot bundle: %w", err)
	}
	reconcile.SetStepDetail(ctx, "backup_snapshot_id", snapRec.ID)
	return snapRec.ID, nil
}

func (s *Service) writeProxyFullFiles(
	fs FileSystem,
	configPath string,
	prep *proxyFullApplyPrep,
	spec ProxyFullApplySpec,
	afterConfigSHA string,
	wState *proxyWrittenState,
) error {
	// 先写 provider 文件（若存在需要写入/更新的文件，先确保目录存在）。
	if len(prep.desiredNames) > 0 {
		if _, statErr := fs.Lstat(prep.provDir); errors.Is(statErr, os.ErrNotExist) {
			if mkErr := fs.MkdirAll(prep.provDir, 0o750); mkErr != nil {
				return fmt.Errorf("create provider directory: %w", mkErr)
			}
			wState.createdProviderDir = true
			if syncErr := fs.SyncDir(filepath.Dir(prep.provDir)); syncErr != nil {
				return fmt.Errorf("fsync parent directory of provider dir: %w", syncErr)
			}
		}
	}
	for _, name := range prep.desiredNames {
		desiredContent := spec.DesiredProviderFiles[name]
		origContent, existed := prep.origProviders[name]
		if existed && bytes.Equal(origContent, desiredContent) {
			continue // 内容完全一致，不产生无谓写盘
		}
		_, fullPath, pathErr := ValidateProviderTargetPath(fs, configPath, name)
		if pathErr != nil {
			return pathErr
		}
		if wErr := fs.AtomicWritePreserveMode(fullPath, desiredContent, prep.origMode, prep.origUID, prep.origGID, prep.hasOrigOwner); wErr != nil {
			return fmt.Errorf("atomic write provider file %s: %w", name, wErr)
		}
		wState.touchedProviders = append(wState.touchedProviders, touchedProviderFile{
			filename:      name,
			fullPath:      fullPath,
			existedBefore: existed,
			writtenHash:   SHA256Hex(desiredContent),
		})
	}

	// 再原子写入 config.yaml（仅在字节变化时写盘）。
	if !bytes.Equal(prep.origConfig, spec.NewConfigBytes) {
		if wErr := fs.AtomicWritePreserveMode(configPath, spec.NewConfigBytes, prep.origMode, prep.origUID, prep.origGID, prep.hasOrigOwner); wErr != nil {
			return fmt.Errorf("atomic write mihomo config: %w", wErr)
		}
		wState.wroteConfig = true
		wState.writtenConfigSHA = afterConfigSHA
	}
	return nil
}

func (s *Service) reloadAndVerifyProxyFull(
	ctx context.Context,
	controllerURL, secretPlain, reloadPath string,
	spec ProxyFullApplySpec,
) error {
	if rErr := s.client.ReloadConfig(ctx, controllerURL, secretPlain, reloadPath); rErr != nil {
		return fmt.Errorf("%w: reload mihomo config: %v", ErrVerifyFailed, rErr)
	}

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
	return nil
}

func (s *Service) finalizeProxyFullApply(
	ctx context.Context,
	fs FileSystem,
	instanceID, configPath, stateKey string,
	prep *proxyFullApplyPrep,
	spec ProxyFullApplySpec,
	afterConfigSHA, controllerURL, secretPlain string,
	beforeSelectors map[string]string,
) {
	s.popProxyWrittenState(stateKey)

	removedAnyObsolete := false
	for oldName := range prep.origProviders {
		if _, stillNeeded := spec.DesiredProviderFiles[oldName]; stillNeeded {
			continue
		}
		// 仅删除 ohmynet 先前写过的托管 provider 文件；用户自行放入 ohmynet-providers/ 的文件一律保留不动。
		if !prep.prevManagedSet[oldName] {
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
		_ = fs.SyncDir(prep.provDir)
	}

	// 构造本次成功 Apply 后的托管文件清单与各 provider 文件节点数基线，
	// 经由 proxy 接口持久化至 proxy_instance_settings（保留最新 deployed_ref/deployed_at）；
	// 若保存失败，除写日志外向 Apply 结果返回结构化告警，提示后续操作。
	nextApplyState := ProxyApplyState{
		ManagedProviderFiles: prep.desiredNames,
		ProviderNodeCounts:   make(map[string]int, len(prep.desiredNames)),
		DeployedRef:          prep.prevApplyState.DeployedRef,
		DeployedAt:           prep.prevApplyState.DeployedAt,
	}
	for _, fn := range prep.desiredNames {
		nextApplyState.ProviderNodeCounts[fn] = countYAMLProviderNodes(spec.DesiredProviderFiles[fn])
	}
	if saveErr := prep.ps.SaveProxyFullApplyState(ctx, instanceID, afterConfigSHA, &nextApplyState); saveErr != nil {
		s.logger.Warn("failed to update proxy last_apply_sha256/state", "instance_id", instanceID, "error", saveErr)
		reconcile.AddStepWarningCode(ctx, WarnProxyApplyStateSaveFailed, map[string]any{
			"error": redact.TextWithKey(s.redactKey, saveErr.Error()),
		})
	}

	// 恢复 Selector 选择（组改名/删除或旧选项不存在时跳过并告警，不报错）。
	s.restoreSelectors(ctx, controllerURL, secretPlain, beforeSelectors)
}

// revertProxyFullChange 仅撤销本步实际写过的文件：
//   - 若本步未写任何文件（例如前置哈希检查或首个文件写入前失败），仅在新建了空 provider 目录时清理该空目录，不重载 mihomo；
//   - 回滚前校验本步写过的 config.yaml 与每个 provider 文件未被外部二次修改；
//   - 对本步新建的 provider 文件：直接删除并 fsync 目录；
//   - 对本步覆盖的 provider 文件和 config.yaml：从加密 Bundle 快照还原旧内容；
//   - 若确实恢复了磁盘文件，重载 mihomo 一次并恢复 Selector 选择。
func (s *Service) revertProxyFullChange(ctx context.Context, st *proxyWrittenState) error {
	if st == nil {
		return nil
	}
	fs := s.getFS()
	if !st.wroteConfig && len(st.touchedProviders) == 0 {
		// 本步未写任何文件但新建了空的 ohmynet-providers/ 目录时，清理该空目录且不触发重载。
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

	// 核对本步写过的每个 provider 文件同样未被外部二次修改。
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
