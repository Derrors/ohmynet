package proxy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/mihomo"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// MihomoInstanceReader 定义 proxy 模块读取 mihomo 实例元数据的最小只读接口，
// 避免 proxy 直接查询 mihomo_instances 表。
type MihomoInstanceReader interface {
	GetInstance(ctx context.Context, id string) (*mihomo.InstanceDTO, error)
	GetInstanceInTx(ctx context.Context, txApp core.App, id string) (*mihomo.InstanceDTO, error)
}

// InstanceSettings 表示单个 mihomo 实例在 proxy_instance_settings 中持久化的代理设置与已部署状态。
type InstanceSettings struct {
	RecordID               string
	InstanceID             string
	ProxyMode              string
	AutoApplySubscriptions bool
	SpeedtestURL           string
	ImportLayout           *ImportLayout
	LastApplyState         ProxyApplyState
	LastApplySHA256        string
	Updated                string
	Exists                 bool
}

// ProxyInstanceStateSnapshot 表示供 mihomo 托管配置模块经桥接读取的实例代理状态快照。
type ProxyInstanceStateSnapshot struct {
	ProxyMode       string
	LastApplySHA256 string
	LastApplyState  ProxyApplyState
}

func defaultInstanceSettings(instanceID string) InstanceSettings {
	return InstanceSettings{
		InstanceID: strings.TrimSpace(instanceID),
		ProxyMode:  ProxyModeOff,
		Exists:     false,
	}
}

func decodeInstanceSettingsRecord(rec *core.Record) InstanceSettings {
	if rec == nil {
		return InstanceSettings{ProxyMode: ProxyModeOff}
	}
	return InstanceSettings{
		RecordID:               rec.Id,
		InstanceID:             strings.TrimSpace(rec.GetString("instance")),
		ProxyMode:              normalizeProxyMode(rec.GetString("proxy_mode")),
		AutoApplySubscriptions: rec.GetBool("auto_apply_subscriptions"),
		SpeedtestURL:           strings.TrimSpace(rec.GetString("speedtest_url")),
		ImportLayout:           decodeJSONField[*ImportLayout](rec, "import_layout"),
		LastApplyState:         decodeProxyApplyState(rec.GetRaw("last_apply_state")),
		LastApplySHA256:        strings.TrimSpace(rec.GetString("last_apply_sha256")),
		Updated:                strings.TrimSpace(rec.GetString("updated")),
		Exists:                 true,
	}
}

func cloneStepWarnings(in []reconcile.StepWarning) []reconcile.StepWarning {
	if len(in) == 0 {
		return nil
	}
	out := make([]reconcile.StepWarning, len(in))
	for i, w := range in {
		var params map[string]any
		if len(w.Params) > 0 {
			params = make(map[string]any, len(w.Params))
			for k, v := range w.Params {
				params[k] = v
			}
		}
		out[i] = reconcile.StepWarning{Code: w.Code, Params: params}
	}
	return out
}

// ApplyWarningsBaseline 描述产生告警的该次应用所基于的实例状态基线。
// RecordApplyWarnings 在写入非空告警前会在同一写事务内重读实例与设置并核对基线，
// 防止覆盖并发路径变更、关闭 manage_config 或退出接管模式触发的复位。
type ApplyWarningsBaseline struct {
	CheckPaths      bool
	ConfigPath      string
	ReloadPath      string
	RequireFullMode bool
}

func (s *Service) getMemoryApplyWarnings(instanceID string) ([]reconcile.StepWarning, string) {
	s.applyWarningsMu.RLock()
	defer s.applyWarningsMu.RUnlock()
	ent, ok := s.applyWarnings[strings.TrimSpace(instanceID)]
	if !ok || len(ent.warnings) == 0 {
		return nil, ""
	}
	return cloneStepWarnings(ent.warnings), ent.at
}

func (s *Service) getMemoryApplyWarningsGen(instanceID string) uint64 {
	s.applyWarningsMu.RLock()
	defer s.applyWarningsMu.RUnlock()
	return s.applyWarningsGen[strings.TrimSpace(instanceID)]
}

func (s *Service) clearMemoryApplyWarnings(instanceID string) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return
	}
	s.applyWarningsMu.Lock()
	defer s.applyWarningsMu.Unlock()
	if s.applyWarningsGen == nil {
		s.applyWarningsGen = make(map[string]uint64)
	}
	s.applyWarningsGen[id]++
	delete(s.applyWarnings, id)
}

func (s *Service) clearMemoryApplyWarningsIfGen(instanceID string, expectedGen uint64) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return
	}
	s.applyWarningsMu.Lock()
	defer s.applyWarningsMu.Unlock()
	if s.applyWarningsGen[id] != expectedGen {
		return
	}
	delete(s.applyWarnings, id)
}

func (s *Service) setMemoryApplyWarningsIfGen(instanceID string, expectedGen uint64, warnings []reconcile.StepWarning, at string) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return
	}
	s.applyWarningsMu.Lock()
	defer s.applyWarningsMu.Unlock()
	if s.applyWarningsGen[id] != expectedGen {
		return
	}
	if s.applyWarnings == nil {
		s.applyWarnings = make(map[string]applyWarningsEntry)
	}
	if len(warnings) == 0 {
		delete(s.applyWarnings, id)
		return
	}
	s.applyWarnings[id] = applyWarningsEntry{
		warnings: cloneStepWarnings(warnings),
		at:       at,
	}
}

// findInstanceSettingsRecord 按实例 ID 查找 proxy_instance_settings 记录；不存在时返回 nil, nil。
func (s *Service) findInstanceSettingsRecord(qApp core.App, instanceID string) (*core.Record, error) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil, fmt.Errorf("%w: instance id is required", ErrInvalidInput)
	}
	col, err := qApp.FindCollectionByNameOrId(collections.CollectionProxyInstanceSettings)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := qApp.RecordQuery(col).
		Where(dbx.HashExp{"instance": id}).
		Limit(1).
		All(&recs); err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	return recs[0], nil
}

// getInstanceSettings 读取实例的代理设置与已部署状态；记录不存在时返回默认值（off、false、空）。
func (s *Service) getInstanceSettings(qApp core.App, instanceID string) (InstanceSettings, error) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return defaultInstanceSettings(""), fmt.Errorf("%w: instance id is required", ErrInvalidInput)
	}
	rec, err := s.findInstanceSettingsRecord(qApp, id)
	if err != nil {
		return defaultInstanceSettings(id), err
	}
	if rec == nil {
		return defaultInstanceSettings(id), nil
	}
	return decodeInstanceSettingsRecord(rec), nil
}

// upsertInstanceSettingsInTx 在给定数据库写事务内读取或首次创建 proxy_instance_settings 并执行变更。
// 调用方不要求持有 proxy.instanceLock（例如托管块应用后的 RecordApplyWarnings 为避免锁序环不持该锁），
// 并发首次创建由 SQLite 写事务串行化及 instance 唯一索引共同保证一致性。
func (s *Service) upsertInstanceSettingsInTx(
	txApp core.App,
	instanceID string,
	mutate func(rec *core.Record, cur InstanceSettings) (save bool, err error),
) (InstanceSettings, error) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return defaultInstanceSettings(""), fmt.Errorf("%w: instance id is required", ErrInvalidInput)
	}
	col, err := txApp.FindCollectionByNameOrId(collections.CollectionProxyInstanceSettings)
	if err != nil {
		return defaultInstanceSettings(id), err
	}

	rec, err := s.findInstanceSettingsRecord(txApp, id)
	if err != nil {
		return defaultInstanceSettings(id), err
	}
	var cur InstanceSettings
	if rec == nil {
		rec = core.NewRecord(col)
		rec.Set("instance", id)
		rec.Set("proxy_mode", ProxyModeOff)
		rec.Set("auto_apply_subscriptions", false)
		rec.Set("speedtest_url", "")
		rec.Set("last_apply_sha256", "")
		cur = defaultInstanceSettings(id)
	} else {
		cur = decodeInstanceSettingsRecord(rec)
	}

	save, mErr := mutate(rec, cur)
	if mErr != nil {
		return cur, mErr
	}
	if !save {
		return cur, nil
	}
	if saveErr := txApp.Save(rec); saveErr != nil {
		return cur, saveErr
	}
	return decodeInstanceSettingsRecord(rec), nil
}

// updateInstanceSettingsIfExistsInTx 仅当 proxy_instance_settings 记录已存在时在事务内执行变更。
func (s *Service) updateInstanceSettingsIfExistsInTx(
	txApp core.App,
	instanceID string,
	mutate func(rec *core.Record, cur InstanceSettings) (save bool, err error),
) (InstanceSettings, bool, error) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return defaultInstanceSettings(""), false, fmt.Errorf("%w: instance id is required", ErrInvalidInput)
	}
	rec, err := s.findInstanceSettingsRecord(txApp, id)
	if err != nil {
		return defaultInstanceSettings(id), false, err
	}
	if rec == nil {
		return defaultInstanceSettings(id), false, nil
	}
	cur := decodeInstanceSettingsRecord(rec)
	save, mErr := mutate(rec, cur)
	if mErr != nil {
		return cur, true, mErr
	}
	if !save {
		return cur, true, nil
	}
	if saveErr := txApp.Save(rec); saveErr != nil {
		return cur, true, saveErr
	}
	return decodeInstanceSettingsRecord(rec), true, nil
}

// GetProxyInstanceState 只读返回实例的接管模式与已部署状态（供 mihomo 托管配置模块经桥接调用）。
func (s *Service) GetProxyInstanceState(_ context.Context, instanceID string) (ProxyInstanceStateSnapshot, error) {
	st, err := s.getInstanceSettings(s.app, instanceID)
	if err != nil {
		return ProxyInstanceStateSnapshot{}, err
	}
	return ProxyInstanceStateSnapshot{
		ProxyMode:       st.ProxyMode,
		LastApplySHA256: st.LastApplySHA256,
		LastApplyState:  st.LastApplyState,
	}, nil
}

// AdvanceProxyApplySHA 在 full 模式下以 CAS 语义推进已部署配置哈希：
// 仅当实例仍处于 full 模式且当前 last_apply_sha256 == expectedBeforeSHA（非空）时更新为 afterSHA，
// 绝不覆盖并发实例更新触发的复位状态；且不获取 proxy 实例锁，避免与 managed 实例锁形成锁序环。
func (s *Service) AdvanceProxyApplySHA(_ context.Context, instanceID, expectedBeforeSHA, afterSHA string) error {
	id := strings.TrimSpace(instanceID)
	wantBefore := strings.TrimSpace(expectedBeforeSHA)
	nextSHA := strings.TrimSpace(afterSHA)
	if id == "" || wantBefore == "" || nextSHA == "" {
		return nil
	}
	if s.beforeAdvanceApplySHAHook != nil {
		s.beforeAdvanceApplySHAHook(id)
	}
	return s.app.RunInTransaction(func(txApp core.App) error {
		_, _, err := s.updateInstanceSettingsIfExistsInTx(txApp, id, func(rec *core.Record, cur InstanceSettings) (bool, error) {
			if cur.ProxyMode != ProxyModeFull {
				return false, nil
			}
			if cur.LastApplySHA256 != wantBefore {
				return false, nil
			}
			rec.Set("last_apply_sha256", nextSHA)
			return true, nil
		})
		return err
	})
}

// SaveProxyFullApplyState 在 full 模式写入或 noop 复核成功后持久化已部署配置哈希与托管文件/节点数基线：
// 调用方已持有 managed.instanceLock（代理全量写入路径同时沿 proxy.instanceLock -> managed.instanceLock 持锁），
// 同一实例的代理写入已由锁串行化；因此仅在事务内重读并确认仍处于 full 模式（防止覆盖不持进程锁的
// mihomo.UpdateInstance 同事务复位），不对 last_apply_sha256 做等值前置比较（首次应用或用户确认覆盖外部修改时旧哈希允许为空或不同于写前磁盘哈希）。
func (s *Service) SaveProxyFullApplyState(_ context.Context, instanceID, afterSHA string, nextState *ProxyApplyState) error {
	id := strings.TrimSpace(instanceID)
	nextSHA := strings.TrimSpace(afterSHA)
	if id == "" || nextSHA == "" {
		return nil
	}
	if s.beforeSaveFullApplyStateHook != nil {
		s.beforeSaveFullApplyStateHook(id)
	}
	return s.app.RunInTransaction(func(txApp core.App) error {
		_, _, err := s.updateInstanceSettingsIfExistsInTx(txApp, id, func(rec *core.Record, cur InstanceSettings) (bool, error) {
			if cur.ProxyMode != ProxyModeFull {
				return false, nil
			}
			rec.Set("last_apply_sha256", nextSHA)
			if nextState != nil {
				merged := ProxyApplyState{
					ManagedProviderFiles: append([]string(nil), nextState.ManagedProviderFiles...),
					ProviderNodeCounts:   make(map[string]int, len(nextState.ProviderNodeCounts)),
					DeployedRef:          cur.LastApplyState.DeployedRef,
					DeployedAt:           cur.LastApplyState.DeployedAt,
					LastApplyWarnings:    cloneStepWarnings(cur.LastApplyState.LastApplyWarnings),
					LastApplyWarningsAt:  cur.LastApplyState.LastApplyWarningsAt,
				}
				for k, v := range nextState.ProviderNodeCounts {
					merged.ProviderNodeCounts[k] = v
				}
				rec.Set("last_apply_state", merged)
			}
			return true, nil
		})
		return err
	})
}

// RecordApplyWarnings 持久化最近一次应用（含后台自动应用与手动应用）的结构化告警及时间：
//   - 当 warnings 非空时，在写事务内重读实例并校验 manage_config=true 及可选的状态基线（路径与接管模式），
//     防止覆盖并发实例复位或删实例操作；落库成功则直接以数据库为准并清理内存兜底，仅当基线通过但落库瞬时失败时写入内存兜底镜像；
//   - 当 warnings 为空时，同时清空数据库与内存中的历史告警。
//
// 不获取 proxy 实例锁，可在托管块或代理写入完成后安全调用。
func (s *Service) RecordApplyWarnings(ctx context.Context, instanceID string, warnings []reconcile.StepWarning, baseline ...ApplyWarningsBaseline) error {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil
	}
	var base ApplyWarningsBaseline
	if len(baseline) > 0 {
		base = baseline[0]
	}
	cleaned := cloneStepWarnings(warnings)
	if len(cleaned) == 0 {
		startGen := s.getMemoryApplyWarningsGen(id)
		baselineRejected := false
		err := s.app.RunInTransaction(func(txApp core.App) error {
			if base.CheckPaths || base.RequireFullMode {
				txInst, iErr := s.getInstanceInTx(ctx, txApp, id)
				if iErr != nil {
					if errors.Is(iErr, ErrNotFound) {
						baselineRejected = true
						return nil
					}
					return iErr
				}
				if !txInst.ManageConfig {
					baselineRejected = true
					return nil
				}
				if base.CheckPaths {
					if strings.TrimSpace(txInst.ConfigPath) != strings.TrimSpace(base.ConfigPath) ||
						strings.TrimSpace(txInst.ReloadPath) != strings.TrimSpace(base.ReloadPath) {
						baselineRejected = true
						return nil
					}
				}
			}
			_, found, uErr := s.updateInstanceSettingsIfExistsInTx(txApp, id, func(rec *core.Record, cur InstanceSettings) (bool, error) {
				if base.RequireFullMode && cur.ProxyMode != ProxyModeFull {
					baselineRejected = true
					return false, nil
				}
				if len(cur.LastApplyState.LastApplyWarnings) == 0 && cur.LastApplyState.LastApplyWarningsAt == "" {
					return false, nil
				}
				st := cur.LastApplyState
				st.LastApplyWarnings = nil
				st.LastApplyWarningsAt = ""
				rec.Set("last_apply_state", st)
				return true, nil
			})
			if uErr == nil && !found && base.RequireFullMode {
				baselineRejected = true
			}
			return uErr
		})
		if baselineRejected {
			return nil
		}
		if err == nil {
			s.clearMemoryApplyWarningsIfGen(id, startGen)
		}
		return err
	}

	nowStr := s.now().UTC().Format(time.RFC3339)
	startGen := s.getMemoryApplyWarningsGen(id)
	if s.beforeRecordApplyWarningsTxHook != nil {
		s.beforeRecordApplyWarningsTxHook(id)
	}

	baselineRejected := false
	baselineVerified := false
	txErr := s.app.RunInTransaction(func(txApp core.App) error {
		txInst, iErr := s.getInstanceInTx(ctx, txApp, id)
		if iErr != nil {
			if errors.Is(iErr, ErrNotFound) {
				baselineRejected = true
				return nil
			}
			return iErr
		}
		if !txInst.ManageConfig {
			baselineRejected = true
			return nil
		}
		if base.CheckPaths {
			if strings.TrimSpace(txInst.ConfigPath) != strings.TrimSpace(base.ConfigPath) ||
				strings.TrimSpace(txInst.ReloadPath) != strings.TrimSpace(base.ReloadPath) {
				baselineRejected = true
				return nil
			}
		}
		_, err := s.upsertInstanceSettingsInTx(txApp, id, func(rec *core.Record, cur InstanceSettings) (bool, error) {
			if base.RequireFullMode && cur.ProxyMode != ProxyModeFull {
				baselineRejected = true
				return false, nil
			}
			baselineVerified = true
			st := cur.LastApplyState
			st.LastApplyWarnings = cleaned
			st.LastApplyWarningsAt = nowStr
			rec.Set("last_apply_state", st)
			return true, nil
		})
		return err
	})
	if baselineRejected {
		return nil
	}
	if txErr != nil {
		if baselineVerified {
			s.setMemoryApplyWarningsIfGen(id, startGen, cleaned, nowStr)
		}
		return txErr
	}
	s.clearMemoryApplyWarningsIfGen(id, startGen)
	return nil
}

func (s *Service) recordApplyWarningsBestEffort(ctx context.Context, instanceID string, warnings []reconcile.StepWarning, baseline ...ApplyWarningsBaseline) {
	if err := s.RecordApplyWarnings(ctx, instanceID, warnings, baseline...); err != nil && s.logger != nil {
		s.logger.Warn("failed to persist proxy apply warnings", "instance_id", instanceID, "error", err)
	}
}

// OnMihomoInstanceUpdatedInTx 实现 mihomo.InstanceHooks.OnInstanceUpdatedInTx：
// 在 mihomo.UpdateInstance 的同一数据库事务内完成实例设置复位（严禁获取任何进程内锁）：
//   - 关闭 manage_config：proxy_mode 与 auto_apply_subscriptions 复位为关闭；
//   - 修改 config_path 或 reload_path：同上复位，并清空已部署状态与 import_layout，同时使 proxy_imports 的 round_trip_ok 置为 false。
//
// 任一步保存失败都会返回错误以回滚整个实例更新事务。
func (s *Service) OnMihomoInstanceUpdatedInTx(_ context.Context, txApp core.App, before, after mihomo.InstanceDTO) error {
	id := strings.TrimSpace(after.ID)
	if id == "" {
		return nil
	}
	configPathChanged := strings.TrimSpace(before.ConfigPath) != strings.TrimSpace(after.ConfigPath) ||
		strings.TrimSpace(before.ReloadPath) != strings.TrimSpace(after.ReloadPath)
	manageDisabled := !after.ManageConfig
	if !manageDisabled && !configPathChanged {
		return nil
	}

	if _, _, err := s.updateInstanceSettingsIfExistsInTx(txApp, id, func(rec *core.Record, cur InstanceSettings) (bool, error) {
		dirty := false
		if cur.ProxyMode != ProxyModeOff {
			rec.Set("proxy_mode", ProxyModeOff)
			dirty = true
		}
		if cur.AutoApplySubscriptions {
			rec.Set("auto_apply_subscriptions", false)
			dirty = true
		}
		if configPathChanged {
			if cur.LastApplySHA256 != "" {
				rec.Set("last_apply_sha256", "")
				dirty = true
			}
			if cur.LastApplyState.DeployedRef != "" ||
				cur.LastApplyState.DeployedAt != "" ||
				len(cur.LastApplyState.ManagedProviderFiles) > 0 ||
				len(cur.LastApplyState.ProviderNodeCounts) > 0 ||
				len(cur.LastApplyState.LastApplyWarnings) > 0 ||
				cur.LastApplyState.LastApplyWarningsAt != "" {
				rec.Set("last_apply_state", nil)
				dirty = true
			}
			if cur.ImportLayout != nil {
				rec.Set("import_layout", nil)
				dirty = true
			}
		} else if manageDisabled && (len(cur.LastApplyState.LastApplyWarnings) > 0 || cur.LastApplyState.LastApplyWarningsAt != "") {
			st := cur.LastApplyState
			st.LastApplyWarnings = nil
			st.LastApplyWarningsAt = ""
			rec.Set("last_apply_state", st)
			dirty = true
		}
		return dirty, nil
	}); err != nil {
		return fmt.Errorf("reset proxy instance settings in transaction: %w", err)
	}

	if configPathChanged {
		col, err := txApp.FindCollectionByNameOrId(collections.CollectionProxyImports)
		if err != nil {
			return fmt.Errorf("find %s in transaction: %w", collections.CollectionProxyImports, err)
		}
		var recs []*core.Record
		if err := txApp.RecordQuery(col).
			Where(dbx.HashExp{"instance": id, "round_trip_ok": true}).
			All(&recs); err != nil {
			return fmt.Errorf("list %s in transaction: %w", collections.CollectionProxyImports, err)
		}
		for _, r := range recs {
			r.Set("round_trip_ok", false)
			if err := txApp.Save(r); err != nil {
				return fmt.Errorf("invalidate proxy import %s in transaction: %w", r.Id, err)
			}
		}
	}
	return nil
}

// OnMihomoInstanceChanged 在实例创建或更新事务提交后执行内存缓存失效
// （仅触碰叶子锁，不获取 proxy 实例锁，确保与 mihomo.notifyLock 及并发设置更新无锁序环）。
func (s *Service) OnMihomoInstanceChanged(dto mihomo.InstanceDTO) {
	id := strings.TrimSpace(dto.ID)
	if id == "" {
		return
	}
	s.markInstanceModelChanged(id)
	s.invalidateDeviceSubCacheForInstance(id)
}

// OnMihomoInstanceUpdated 在 UpdateInstance 事务成功提交后执行：
// 严格比较本事务提交的 before/after 实例状态：
//   - 当 config_path/reload_path 实际变更或 manage_config 关闭时清理内存告警兜底；
//   - 当 config_path 或 reload_path 实际变更时，按全局锁序（mihomo.notifyLock < proxy.instanceLock）
//     获取 proxy 实例锁，与 saveDeployedArtifactLocked 严格串行后读取最新 DeployedRef，
//     仅清理已脱离数据库引用的孤儿 proxy-deployed-* 密钥。
func (s *Service) OnMihomoInstanceUpdated(before, after mihomo.InstanceDTO) {
	id := strings.TrimSpace(after.ID)
	if id == "" {
		return
	}
	configPathChanged := strings.TrimSpace(before.ConfigPath) != strings.TrimSpace(after.ConfigPath) ||
		strings.TrimSpace(before.ReloadPath) != strings.TrimSpace(after.ReloadPath)
	manageDisabled := !after.ManageConfig
	if configPathChanged || manageDisabled {
		s.clearMemoryApplyWarnings(id)
	}
	if !configPathChanged || s.secrets == nil {
		return
	}
	lock := s.instanceLock(id)
	s.acquireInstanceLock(id, lock)
	defer lock.Unlock()

	// 在 proxy 实例锁内读取已提交的当前 DeployedRef，保护任何并发已生效或正在保存的新密钥，仅清理脱离引用的旧孤儿密钥。
	keepRef := ""
	if cur, err := s.getInstanceSettings(s.app, id); err == nil {
		keepRef = strings.TrimSpace(cur.LastApplyState.DeployedRef)
	}
	if cleanErr := s.cleanupDeployedArtifactSecrets(context.Background(), audit.SystemActor(ModuleName), "127.0.0.1", id, keepRef); cleanErr != nil && s.logger != nil {
		s.logger.Warn("failed to delete orphaned proxy deployed artifact secrets after instance path change", "instance_id", id, "error", cleanErr)
	}
}

// SetBeforeRecordApplyWarningsTxHookForTest 仅供并发测试在 RecordApplyWarnings 进入写事务前注入同步点。
func (s *Service) SetBeforeRecordApplyWarningsTxHookForTest(fn func(instanceID string)) {
	s.beforeRecordApplyWarningsTxHook = fn
}

// SetBeforeApplySettingsTxHookForTest 仅供并发测试在 ApplyInstanceSettings 持锁后、进入写事务前注入同步点。
func (s *Service) SetBeforeApplySettingsTxHookForTest(fn func(instanceID string)) {
	s.beforeApplySettingsTxHook = fn
}

// SetOnInstanceLockContendedHookForTest 仅供并发测试观察第二个调用方在实例锁上进入阻塞等待。
func (s *Service) SetOnInstanceLockContendedHookForTest(fn func(instanceID string)) {
	s.onInstanceLockContendedHook = fn
}

// SetBeforeAdvanceApplySHAHookForTest 仅供并发测试在 AdvanceProxyApplySHA 进入写事务前注入同步点。
func (s *Service) SetBeforeAdvanceApplySHAHookForTest(fn func(instanceID string)) {
	s.beforeAdvanceApplySHAHook = fn
}

// SetBeforeSaveFullApplyStateHookForTest 仅供并发测试在 SaveProxyFullApplyState 进入写事务前注入同步点。
func (s *Service) SetBeforeSaveFullApplyStateHookForTest(fn func(instanceID string)) {
	s.beforeSaveFullApplyStateHook = fn
}

// SetBeforeImportRoundTripSaveHookForTest 仅供并发测试在导入往返结果写回前注入同步点。
func (s *Service) SetBeforeImportRoundTripSaveHookForTest(fn func(instanceID string)) {
	s.beforeImportRoundTripSaveHook = fn
}

func (s *Service) getInstance(ctx context.Context, instanceID string) (*mihomo.InstanceDTO, error) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil, fmt.Errorf("%w: instance id is required", ErrInvalidInput)
	}
	if s.instances == nil {
		return nil, errors.New("mihomo instance reader unavailable")
	}
	inst, err := s.instances.GetInstance(ctx, id)
	if err != nil {
		if errors.Is(err, mihomo.ErrNotFound) || errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return inst, nil
}

func (s *Service) getInstanceInTx(ctx context.Context, txApp core.App, instanceID string) (*mihomo.InstanceDTO, error) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil, fmt.Errorf("%w: instance id is required", ErrInvalidInput)
	}
	if s.instances == nil {
		return nil, errors.New("mihomo instance reader unavailable")
	}
	inst, err := s.instances.GetInstanceInTx(ctx, txApp, id)
	if err != nil {
		if errors.Is(err, mihomo.ErrNotFound) || errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return inst, nil
}
