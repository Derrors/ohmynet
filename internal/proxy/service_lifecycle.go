package proxy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/mihomo"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// OnBeforeDeleteInstance 在删除 mihomo 实例记录之前先持久化待清理标记：
// 若删库成功但后续清理失败或进程中断，下次启动可据此补完；若删库失败则由 OnDeleteAbortedInstance 撤销。
func (s *Service) OnBeforeDeleteInstance(_ context.Context, instanceID string, _ bool) error {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil
	}
	if err := s.markPendingInstanceCleanup(id); err != nil {
		return fmt.Errorf("persist pending proxy cleanup marker for instance %s: %w", id, err)
	}
	return nil
}

// OnDeleteAbortedInstance 在删除 mihomo 实例记录失败时撤销先前登记的待清理标记。
func (s *Service) OnDeleteAbortedInstance(dto mihomo.InstanceDTO) {
	id := strings.TrimSpace(dto.ID)
	if id == "" {
		return
	}
	if err := s.unmarkPendingInstanceCleanup(id); err != nil && s.logger != nil {
		s.logger.Warn("failed to clear pending proxy cleanup marker after aborted instance delete", "instance_id", id, "error", err)
	}
}

// OnAfterDeleteInstance 在 mihomo 实例被删除后级联清理该实例关联的全部 proxy_* 数据、加密已部署记录及未执行 Plan。
// 任意表查询/删除或密钥清理失败都会汇总返回、在审计日志中记录 ResultError，并保留待清理标记待下次启动补完。
func (s *Service) OnAfterDeleteInstance(ctx context.Context, instanceID string, _ bool) error {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil
	}
	return s.cleanupInstanceData(ctx, id, "after_delete")
}

// RecoverPendingInstanceCleanups 在启动时扫描并补完上次实例删除后未完成（或被中断）的 proxy 级联清理任务。
// 若标记对应的 mihomo 实例记录仍存在（说明在删库前崩溃），仅清除无效标记而不触碰任何数据。
func (s *Service) RecoverPendingInstanceCleanups(ctx context.Context) error {
	pending, err := s.listPendingInstanceCleanups()
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("failed to load pending proxy instance cleanups", "error", err)
		}
		return err
	}
	if len(pending) == 0 {
		return nil
	}
	var errs []error
	for _, id := range pending {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if _, findErr := s.getInstance(ctx, id); findErr == nil {
			// 实例记录仍在，说明删除未落库；撤销残留标记并保留业务数据。
			if clearErr := s.unmarkPendingInstanceCleanup(id); clearErr != nil {
				errs = append(errs, fmt.Errorf("clear stale proxy cleanup marker for live instance %s: %w", id, clearErr))
			}
			continue
		} else if !errors.Is(findErr, ErrNotFound) {
			errs = append(errs, fmt.Errorf("check mihomo instance %s existence before proxy cleanup recovery: %w", id, findErr))
			continue
		}
		if cleanErr := s.cleanupInstanceData(ctx, id, "startup_recovery"); cleanErr != nil {
			errs = append(errs, fmt.Errorf("recover proxy cleanup for instance %s: %w", id, cleanErr))
		}
	}
	return errors.Join(errs...)
}

func (s *Service) cleanupInstanceData(ctx context.Context, id, trigger string) error {
	lock := s.instanceLock(id)
	lock.Lock()
	defer lock.Unlock()

	var errs []error

	// 先按最小列分批删除该实例下全部来源关联的快照，再删其他表；单步失败不中断其余表的尽力清理，但所有错误均汇总上报。
	srcs, srcErr := s.listSourceRecords(id)
	if srcErr != nil {
		errs = append(errs, fmt.Errorf("list proxy_sources for instance %s: %w", id, srcErr))
	} else if len(srcs) > 0 {
		for _, src := range srcs {
			if delErr := s.deleteAllSnapshotsForSource(s.app, src.Id, false); delErr != nil {
				errs = append(errs, delErr)
			}
		}
	}

	for _, colName := range []string{
		collections.CollectionProxyInstanceSettings,
		collections.CollectionProxyDeviceSubscriptions,
		collections.CollectionProxyImports,
		collections.CollectionProxyRules,
		collections.CollectionProxyRuleProviders,
		collections.CollectionProxyGroups,
		collections.CollectionProxyNodesManual,
		collections.CollectionProxySources,
	} {
		col, colErr := s.app.FindCollectionByNameOrId(colName)
		if colErr != nil {
			errs = append(errs, fmt.Errorf("find %s collection: %w", colName, colErr))
			continue
		}
		var recs []*core.Record
		if qErr := s.app.RecordQuery(col).Where(dbx.HashExp{"instance": id}).All(&recs); qErr != nil {
			errs = append(errs, fmt.Errorf("list %s for instance %s: %w", colName, id, qErr))
			continue
		}
		for _, r := range recs {
			if delErr := s.app.Delete(r); delErr != nil && !errors.Is(delErr, sql.ErrNoRows) {
				errs = append(errs, fmt.Errorf("delete %s %s: %w", colName, r.Id, delErr))
			}
		}
	}

	s.plans.DeleteScope(id)
	s.clearMemoryApplyWarningsUpTo(id, mihomo.NextInstanceMutationSeq())
	s.invalidateDeviceSubCacheForInstance(id)
	s.clearInstanceDirty(id)

	// 清理密钥库中属于该实例的加密已部署记录（proxy-deployed-<id>*），不留孤儿密钥。
	if secErr := s.cleanupDeployedArtifactSecrets(ctx, audit.SystemActor(ModuleName), "127.0.0.1", id, ""); secErr != nil {
		errs = append(errs, secErr)
	}

	cleanupErr := errors.Join(errs...)
	if cleanupErr != nil {
		// 确保待清理标记已落盘（即使 OnAfterDeleteInstance 被直接调用而未经 OnBeforeDeleteInstance），以便重启后自动补完。
		if markErr := s.markPendingInstanceCleanup(id); markErr != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("persist pending proxy cleanup marker: %w", markErr))
		}
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  audit.SystemActor(ModuleName),
			Action: "proxy.instance.cleanup",
			Target: id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"instance_id": id,
				"trigger":     trigger,
				"error":       redact.SanitizeAndRedactDisplayString(s.redactKey, cleanupErr.Error(), 512),
			},
			IP: "127.0.0.1",
		})
		return cleanupErr
	}

	if unmarkErr := s.unmarkPendingInstanceCleanup(id); unmarkErr != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  audit.SystemActor(ModuleName),
			Action: "proxy.instance.cleanup",
			Target: id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"instance_id": id,
				"trigger":     trigger,
				"error":       redact.SanitizeAndRedactDisplayString(s.redactKey, unmarkErr.Error(), 512),
			},
			IP: "127.0.0.1",
		})
		return fmt.Errorf("clear pending proxy cleanup marker for instance %s: %w", id, unmarkErr)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  audit.SystemActor(ModuleName),
		Action: "proxy.instance.cleanup",
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id": id,
			"trigger":     trigger,
		},
		IP: "127.0.0.1",
	})
	return nil
}

func (s *Service) listPendingInstanceCleanups() ([]string, error) {
	s.pendingCleanupMu.Lock()
	defer s.pendingCleanupMu.Unlock()
	ids, found, err := settings.Get[[]string](s.app, pendingInstanceCleanupsSettingsKey)
	if err != nil {
		return nil, err
	}
	if !found || len(ids) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

func (s *Service) markPendingInstanceCleanup(instanceID string) error {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil
	}
	s.pendingCleanupMu.Lock()
	defer s.pendingCleanupMu.Unlock()
	ids, _, err := settings.Get[[]string](s.app, pendingInstanceCleanupsSettingsKey)
	if err != nil {
		return err
	}
	for _, cur := range ids {
		if strings.TrimSpace(cur) == id {
			return nil
		}
	}
	ids = append(ids, id)
	return settings.Set(s.app, pendingInstanceCleanupsSettingsKey, ids)
}

func (s *Service) unmarkPendingInstanceCleanup(instanceID string) error {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil
	}
	s.pendingCleanupMu.Lock()
	defer s.pendingCleanupMu.Unlock()
	ids, found, err := settings.Get[[]string](s.app, pendingInstanceCleanupsSettingsKey)
	if err != nil {
		return err
	}
	if !found || len(ids) == 0 {
		return nil
	}
	filtered := make([]string, 0, len(ids))
	changed := false
	for _, cur := range ids {
		if strings.TrimSpace(cur) == id {
			changed = true
			continue
		}
		if trimmed := strings.TrimSpace(cur); trimmed != "" {
			filtered = append(filtered, trimmed)
		}
	}
	if !changed {
		return nil
	}
	return settings.Set(s.app, pendingInstanceCleanupsSettingsKey, filtered)
}

// -----------------------------------------------------------------------------
// 轻量状态脏标记与设备订阅缓存失效辅助
// -----------------------------------------------------------------------------

// DeviceSubCacheStats 返回 /sub/{token} 编译缓存的统计指标（条目数、字节数、命中次数、编译次数）。
func (s *Service) DeviceSubCacheStats() (entries int, totalBytes int64, hits int64, compiles int64) {
	if s == nil || s.subCache == nil {
		return 0, 0, 0, 0
	}
	return s.subCache.Stats()
}

func (s *Service) invalidateDeviceSubCacheForInstance(instanceID string) {
	if s != nil && s.subCache != nil {
		s.subCache.InvalidateInstance(strings.TrimSpace(instanceID))
	}
}

func (s *Service) invalidateDeviceSubCacheForSub(subID string) {
	if s != nil && s.subCache != nil {
		s.subCache.InvalidateSub(strings.TrimSpace(subID))
	}
}

func (s *Service) markInstanceModelChanged(instanceID string) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return
	}
	s.dirtyMu.Lock()
	s.dirtyInst[id] = true
	s.cleanKnown[id] = true
	s.dirtyMu.Unlock()
	s.invalidateDeviceSubCacheForInstance(id)
}

func (s *Service) markInstanceApplied(instanceID string) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return
	}
	s.dirtyMu.Lock()
	delete(s.dirtyInst, id)
	s.cleanKnown[id] = true
	s.dirtyMu.Unlock()
	s.invalidateDeviceSubCacheForInstance(id)
}

func (s *Service) clearInstanceDirty(instanceID string) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return
	}
	s.dirtyMu.Lock()
	delete(s.dirtyInst, id)
	s.cleanKnown[id] = true
	s.dirtyMu.Unlock()
}

func (s *Service) hasLightweightPendingChanges(
	inst *mihomo.InstanceDTO,
	instSettings InstanceSettings,
	st *InstanceProxyStatus,
	curProvSHAs map[string]string,
	srcs, mns, grps, rps, rules []*core.Record,
) bool {
	if st.ExternallyModified {
		return true
	}

	s.dirtyMu.RLock()
	dirty := s.dirtyInst[inst.ID]
	known := s.cleanKnown[inst.ID]
	s.dirtyMu.RUnlock()
	if dirty {
		return true
	}

	// 检查受管 provider 文件集合是否与磁盘不一致（无需解析 YAML 内容）。
	lastState := instSettings.LastApplyState
	for _, fn := range lastState.ManagedProviderFiles {
		if _, ok := curProvSHAs[fn]; !ok {
			return true
		}
	}
	for _, src := range srcs {
		if src.GetBool("enabled") && src.GetString("kind") == SourceKindSubscription && strings.TrimSpace(src.GetString("last_success_snapshot")) != "" {
			if _, ok := curProvSHAs[src.Id+".yaml"]; !ok {
				return true
			}
		}
	}

	// 服务重启后尚未建立内存态时，按同一时钟域（PocketBase updated 时间戳）比对各业务表记录与代理设置最近一次保存时间。
	if !known {
		baselineUpdated := instSettings.Updated
		if baselineUpdated == "" {
			baselineUpdated = inst.Updated
		}
		if instUpdated, ok := parsePBTimestamp(baselineUpdated); ok {
			for _, recs := range [][]*core.Record{srcs, mns, grps, rps, rules} {
				for _, r := range recs {
					if t, tOK := parsePBTimestamp(r.GetString("updated")); tOK && t.After(instUpdated) {
						return true
					}
				}
			}
		}
	}
	return false
}

func parsePBTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.000Z",
		"2006-01-02 15:04:05Z",
		"2006-01-02 15:04:05.000-07:00",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// -----------------------------------------------------------------------------
// 内部通用辅助函数
// -----------------------------------------------------------------------------

type sourceRefreshSlot struct {
	ch   chan struct{}
	refs int
}

// acquireSourceRefreshLock 按订阅源粒度串行化刷新（不占用实例锁），等待期间响应 ctx 取消，引用归零时回收槽位。
// 锁序固定为 sourceRefreshLock(sourceID) -> instanceLock(instanceID) -> managed.instanceLock(instanceID)。
func (s *Service) acquireSourceRefreshLock(ctx context.Context, sourceID string) (func(), error) {
	s.sourceRefreshMu.Lock()
	slot, ok := s.sourceRefreshLocks[sourceID]
	if !ok {
		slot = &sourceRefreshSlot{ch: make(chan struct{}, 1)}
		s.sourceRefreshLocks[sourceID] = slot
	}
	slot.refs++
	s.sourceRefreshMu.Unlock()

	select {
	case slot.ch <- struct{}{}:
		return func() {
			<-slot.ch
			s.sourceRefreshMu.Lock()
			slot.refs--
			if slot.refs == 0 && s.sourceRefreshLocks[sourceID] == slot {
				delete(s.sourceRefreshLocks, sourceID)
			}
			s.sourceRefreshMu.Unlock()
		}, nil
	case <-ctx.Done():
		s.sourceRefreshMu.Lock()
		slot.refs--
		if slot.refs == 0 && s.sourceRefreshLocks[sourceID] == slot {
			delete(s.sourceRefreshLocks, sourceID)
		}
		s.sourceRefreshMu.Unlock()
		return nil, ctx.Err()
	}
}

func (s *Service) instanceLock(instanceID string) *sync.Mutex {
	s.instLocksMu.Lock()
	defer s.instLocksMu.Unlock()
	m, ok := s.instLocks[instanceID]
	if !ok {
		m = &sync.Mutex{}
		s.instLocks[instanceID] = m
	}
	return m
}

func (s *Service) acquireInstanceLock(instanceID string, lock *sync.Mutex) {
	if !lock.TryLock() {
		if h := s.onInstanceLockContendedHook; h != nil {
			h(instanceID)
		}
		lock.Lock()
	}
}

func normalizeProxyMode(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), ProxyModeFull) {
		return ProxyModeFull
	}
	return ProxyModeOff
}

func (s *Service) resolveProxySecret(ctx context.Context, secretID string) (string, error) {
	sid := strings.TrimSpace(secretID)
	if sid == "" {
		return "", nil
	}
	if s.secrets == nil {
		return "", errors.New("secret store unavailable")
	}
	return s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), sid)
}

func (s *Service) resolveProxySecretWithRevision(ctx context.Context, secretID string) (string, secret.ValueRevision, error) {
	sid := strings.TrimSpace(secretID)
	if sid == "" {
		return "", secret.ValueRevision{}, nil
	}
	if s.secrets == nil {
		return "", secret.ValueRevision{}, errors.New("secret store unavailable")
	}
	return s.secrets.ResolveWithRevision(secret.WithCaller(ctx, ModuleName), sid)
}

func (s *Service) validateProxySecretRef(ctx context.Context, secretID string) error {
	sid := strings.TrimSpace(secretID)
	if sid == "" {
		return nil
	}
	if s.secrets == nil {
		return errors.New("secret store unavailable")
	}
	meta, err := s.secrets.Get(ctx, sid)
	if err != nil || meta == nil {
		return fmt.Errorf("%w: secret %q not found", ErrInvalidInput, sid)
	}
	if !secret.IsKindAllowedForModule(ModuleName, meta.Kind) {
		return fmt.Errorf("%w: %w", ErrInvalidInput, secret.ScopeMismatchError(ModuleName, sid, meta.Kind))
	}
	return nil
}

// createOrUpdateManagedSecret 将订阅 URL 或 Header JSON 写入 kind="proxy" 密钥库，永不落明文到业务表。
func (s *Service) createOrUpdateManagedSecret(ctx context.Context, actor, ip, existingID, namePrefix, plainVal string) (string, error) {
	if s.secrets == nil {
		return "", errors.New("secret store unavailable")
	}
	if strings.TrimSpace(existingID) != "" {
		kind := secret.KindProxy
		val := plainVal
		if _, err := s.secrets.Update(ctx, actor, ip, existingID, secret.UpdateInput{
			Kind:  &kind,
			Value: &val,
		}); err != nil {
			return "", err
		}
		return existingID, nil
	}
	meta, err := s.secrets.Create(ctx, actor, ip, secret.CreateInput{
		Name:  fmt.Sprintf("%s-%s", namePrefix, core.GenerateDefaultRandomId()[:8]),
		Kind:  secret.KindProxy,
		Value: plainVal,
	})
	if err != nil {
		return "", err
	}
	return meta.ID, nil
}

func decodeJSONField[T any](rec *core.Record, field string) T {
	var zero T
	raw := rec.GetRaw(field)
	if raw == nil {
		return zero
	}
	var b []byte
	switch x := raw.(type) {
	case string:
		b = []byte(x)
	case []byte:
		b = x
	default:
		b, _ = json.Marshal(x)
	}
	if len(strings.TrimSpace(string(b))) == 0 || strings.TrimSpace(string(b)) == "null" {
		return zero
	}
	// 对于动态 map[string]any 字段，使用 json.Decoder.UseNumber() 保留 64 位整数（如 > 2^53）的完整精度，
	// 防止 JSON 反序列化为 float64 造成落库重编译与原文件失真。
	var out T
	if _, isAnyMap := any(out).(map[string]any); isAnyMap {
		if m, err := decodeJSONMapWithExactNumbers(b); err == nil {
			return any(m).(T)
		}
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return zero
	}
	return out
}

func decodeJSONMapWithExactNumbers(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	norm := normalizeJSONNumbers(raw)
	if norm == nil {
		return nil, nil
	}
	m, ok := norm.(map[string]any)
	if !ok {
		return nil, errors.New("expected JSON object")
	}
	return m, nil
}

func normalizeJSONNumbers(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeJSONNumbers(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = normalizeJSONNumbers(item)
		}
		return out
	case json.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
				if iv >= math.MinInt && iv <= math.MaxInt {
					return int(iv)
				}
				return iv
			}
			if uv, err := strconv.ParseUint(s, 10, 64); err == nil {
				return uv
			}
		}
		if fv, err := x.Float64(); err == nil {
			return fv
		}
		return s
	default:
		return x
	}
}

func decodeProxyApplyState(raw any) ProxyApplyState {
	var out ProxyApplyState
	if raw == nil {
		return out
	}
	var b []byte
	switch x := raw.(type) {
	case string:
		b = []byte(x)
	case []byte:
		b = x
	default:
		b, _ = json.Marshal(x)
	}
	if len(bytes.TrimSpace(b)) == 0 || string(bytes.TrimSpace(b)) == "null" {
		return out
	}
	_ = json.Unmarshal(b, &out)
	return out
}
