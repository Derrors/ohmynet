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
	"github.com/Derrors/ohmynet/internal/core/secret"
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

func (s *Service) getMemoryApplyWarnings(instanceID string) ([]reconcile.StepWarning, string) {
	s.applyWarningsMu.RLock()
	defer s.applyWarningsMu.RUnlock()
	ent, ok := s.applyWarnings[strings.TrimSpace(instanceID)]
	if !ok || len(ent.warnings) == 0 {
		return nil, ""
	}
	return cloneStepWarnings(ent.warnings), ent.at
}

func (s *Service) setMemoryApplyWarnings(instanceID string, warnings []reconcile.StepWarning, at string) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return
	}
	s.applyWarningsMu.Lock()
	defer s.applyWarningsMu.Unlock()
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

func (s *Service) recordOrphanDeployedRef(instanceID, secretID string) {
	id := strings.TrimSpace(instanceID)
	sid := strings.TrimSpace(secretID)
	if id == "" || sid == "" {
		return
	}
	s.orphanDeployedRefsMu.Lock()
	defer s.orphanDeployedRefsMu.Unlock()
	if s.orphanDeployedRefs == nil {
		s.orphanDeployedRefs = make(map[string][]string)
	}
	s.orphanDeployedRefs[id] = append(s.orphanDeployedRefs[id], sid)
}

func (s *Service) takeOrphanDeployedRefs(instanceID string) []string {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil
	}
	s.orphanDeployedRefsMu.Lock()
	defer s.orphanDeployedRefsMu.Unlock()
	refs := s.orphanDeployedRefs[id]
	delete(s.orphanDeployedRefs, id)
	return refs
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

// upsertInstanceSettingsInTx 在给定事务内读取或首次创建 proxy_instance_settings 并执行变更。
// 所有创建该记录的写入路径均在 SQLite 单写事务内执行且受 proxy.instanceLock 串行化
// （事务内复位钩子仅经由 updateInstanceSettingsIfExistsInTx 更新既有行），因此不会发生并发首次创建冲突。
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
// 当 warnings 非空时写入 proxy_instance_settings.last_apply_state 并同步内存兜底镜像，保留至下一次无告警成功应用；
// 当 warnings 为空时同时清空数据库与内存中的历史告警。不获取 proxy 实例锁，可在托管块或代理写入完成后安全调用。
func (s *Service) RecordApplyWarnings(_ context.Context, instanceID string, warnings []reconcile.StepWarning) error {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil
	}
	nowStr := ""
	cleaned := cloneStepWarnings(warnings)
	if len(cleaned) > 0 {
		nowStr = s.now().UTC().Format(time.RFC3339)
	}
	s.setMemoryApplyWarnings(id, cleaned, nowStr)

	return s.app.RunInTransaction(func(txApp core.App) error {
		if len(cleaned) == 0 {
			_, _, err := s.updateInstanceSettingsIfExistsInTx(txApp, id, func(rec *core.Record, cur InstanceSettings) (bool, error) {
				if len(cur.LastApplyState.LastApplyWarnings) == 0 && cur.LastApplyState.LastApplyWarningsAt == "" {
					return false, nil
				}
				st := cur.LastApplyState
				st.LastApplyWarnings = nil
				st.LastApplyWarningsAt = ""
				rec.Set("last_apply_state", st)
				return true, nil
			})
			return err
		}
		_, err := s.upsertInstanceSettingsInTx(txApp, id, func(rec *core.Record, cur InstanceSettings) (bool, error) {
			st := cur.LastApplyState
			st.LastApplyWarnings = cleaned
			st.LastApplyWarningsAt = nowStr
			rec.Set("last_apply_state", st)
			return true, nil
		})
		return err
	})
}

func (s *Service) recordApplyWarningsBestEffort(ctx context.Context, instanceID string, warnings []reconcile.StepWarning) {
	if err := s.RecordApplyWarnings(ctx, instanceID, warnings); err != nil && s.logger != nil {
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
			if oldRef := strings.TrimSpace(cur.LastApplyState.DeployedRef); oldRef != "" {
				s.recordOrphanDeployedRef(id, oldRef)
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

// OnMihomoInstanceChanged 在实例更新事务提交后执行内存缓存失效并清理路径变更复位留下的孤儿已部署密钥
// （仅触碰叶子锁，不获取 proxy 实例锁，确保与 mihomo.notifyLock 及并发设置更新无锁序环）。
func (s *Service) OnMihomoInstanceChanged(dto mihomo.InstanceDTO) {
	id := strings.TrimSpace(dto.ID)
	if id == "" {
		return
	}
	s.markInstanceModelChanged(id)
	s.invalidateDeviceSubCacheForInstance(id)
	if refs := s.takeOrphanDeployedRefs(id); len(refs) > 0 {
		s.setMemoryApplyWarnings(id, nil, "")
		if s.secrets != nil {
			for _, ref := range refs {
				if delErr := s.secrets.Delete(context.Background(), audit.SystemActor(ModuleName), "127.0.0.1", ref); delErr != nil && !errors.Is(delErr, secret.ErrNotFound) && !errors.Is(delErr, secret.ErrInUse) {
					if s.logger != nil {
						s.logger.Warn("failed to delete orphaned proxy deployed artifact secret after instance update", "instance_id", id, "secret_id", ref, "error", delErr)
					}
				}
			}
		}
	}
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
