package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type scheduledResolveKey struct {
	kind       string
	family     int
	paramsJSON string
	normalized bool
}

type scheduledResolveResult struct {
	ip  netip.Addr
	err error
}

// scheduledResolveCache 仅存活于单次 RunScheduledSync 调用内，
// 共享同一轮中完全等价的未变更 IP 来源解析结果（含成功与普通失败），绝不跨轮或跨手工操作复用。
type scheduledResolveCache struct {
	entries map[scheduledResolveKey]scheduledResolveResult
}

func newScheduledResolveCache() *scheduledResolveCache {
	return &scheduledResolveCache{
		entries: make(map[scheduledResolveKey]scheduledResolveResult),
	}
}

func makeScheduledResolveKey(cfg ipsource.Config) scheduledResolveKey {
	kind := strings.ToLower(strings.TrimSpace(cfg.Kind))
	rawParams := cfg.Params
	if len(strings.TrimSpace(string(rawParams))) == 0 {
		rawParams = json.RawMessage(`{}`)
	}
	if normParams, err := ipsource.ValidateConfig(kind, cfg.Family, rawParams); err == nil {
		return scheduledResolveKey{
			kind:       kind,
			family:     cfg.Family,
			paramsJSON: string(normParams),
			normalized: true,
		}
	}
	var compact bytes.Buffer
	rawKey := strings.TrimSpace(string(rawParams))
	if json.Compact(&compact, []byte(rawKey)) == nil {
		rawKey = compact.String()
	}
	return scheduledResolveKey{
		kind:       kind,
		family:     cfg.Family,
		paramsJSON: rawKey,
		normalized: false,
	}
}

func (s *Service) resolveIPSource(ctx context.Context, srcCfg ipsource.Config, cache *scheduledResolveCache) (netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, err
	}
	if cache == nil {
		return s.ipResolver.Resolve(ctx, srcCfg)
	}
	key := makeScheduledResolveKey(srcCfg)
	if cached, ok := cache.entries[key]; ok {
		return cached.ip, cached.err
	}
	ip, err := s.ipResolver.Resolve(ctx, srcCfg)
	if err == nil || (ctx.Err() == nil && !errors.Is(err, context.Canceled)) {
		cache.entries[key] = scheduledResolveResult{ip: ip, err: err}
	}
	return ip, err
}

// SyncRecord 手动立即同步单条已有记录（与 Apply 和定时同步共用记录锁）。
// 拒绝手动同步 owned_by 非空的记录（定时调度器 RunScheduledSync 仍可按 IP 来源刷新）。
func (s *Service) SyncRecord(ctx context.Context, actor, ip, recordID string) (*SyncResponse, error) {
	rec, err := s.app.FindRecordById(collections.CollectionDNSRecords, recordID)
	if err != nil {
		return nil, ErrNotFound
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return nil, fmt.Errorf("%w: dns record is managed by %q and cannot be manually synced", ErrOwnedByReadOnly, owner)
	}
	return s.syncSingleRecord(ctx, rec, actor, ip, true, nil)
}

// RunScheduledSync 执行一轮定时巡检：仅处理已启用且不在退避冷却中的记录，只在 IP 变化时更新远端。
// 单轮内对相同有效配置的 IP 来源共享解析结果，下一轮以及手工 SyncRecord / Preview 均独立重新解析。
func (s *Service) RunScheduledSync(ctx context.Context) error {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDNSRecords)
	if err != nil {
		return err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"enabled": true}).All(&recs); err != nil {
		return err
	}

	roundCache := newScheduledResolveCache()
	now := s.now().UTC()
	for _, r := range recs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if nextStr := strings.TrimSpace(r.GetString("next_retry_at")); nextStr != "" {
			if nextTime, err := time.Parse(time.RFC3339, nextStr); err == nil && now.Before(nextTime) {
				continue
			}
		}
		if _, err := s.syncSingleRecord(ctx, r, audit.SystemActor(ModuleName), "", false, roundCache); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			s.logger.Warn("scheduled ddns sync failed",
				"record_id", r.Id,
				"name", r.GetString("name"),
				"error", err,
			)
		}
	}
	return nil
}

func (s *Service) syncSingleRecord(ctx context.Context, initialRec *core.Record, actor, ip string, forceCheckRemote bool, resolveCache *scheduledResolveCache) (*SyncResponse, error) {
	rec, heldKey, unlock, err := s.lockRecordForSync(initialRec)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if s.onSyncLockedHook != nil {
		s.onSyncLockedHook(heldKey, rec.GetString("name"))
	}

	// 定时同步在持稳锁后重新检查 enabled 与退避时间 next_retry_at，避免刚停用或刚进入退避的记录仍被同步。
	if !forceCheckRemote && s.shouldSkipScheduledSync(rec) {
		dto := s.enrichRecordDTO(rec)
		return &SyncResponse{Changed: false, Record: &dto}, nil
	}

	provRec, err := s.app.FindRecordById(collections.CollectionDNSProviders, rec.GetString("provider"))
	if err != nil {
		s.markSyncFailure(ctx, rec, actor, ip, fmt.Errorf("provider not found: %w", err))
		return nil, err
	}
	if !provRec.GetBool("enabled") {
		err := fmt.Errorf("provider %q is disabled", provRec.GetString("name"))
		s.markSyncFailure(ctx, rec, actor, ip, err)
		return nil, err
	}

	srcRec, err := s.app.FindRecordById(collections.CollectionIPSources, rec.GetString("source"))
	if err != nil {
		s.markSyncFailure(ctx, rec, actor, ip, fmt.Errorf("ip source not found: %w", err))
		return nil, err
	}
	srcCfg := ipsource.Config{
		ID:     srcRec.Id,
		Name:   srcRec.GetString("name"),
		Kind:   srcRec.GetString("kind"),
		Family: srcRec.GetInt("family"),
		Params: json.RawMessage(srcRec.GetString("params")),
	}

	resolvedIP, err := s.resolveIPSource(ctx, srcCfg, resolveCache)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		s.markSyncFailure(ctx, rec, actor, ip, err)
		return nil, err
	}

	// 定时同步优化：IP 未变化且上次同步无错误、已有 remote_id 时不写远端也不产生无意义 Plan。
	if !forceCheckRemote &&
		rec.GetString("last_ip") == resolvedIP.String() &&
		rec.GetString("remote_id") != "" &&
		rec.GetString("last_error") == "" {
		dto := s.enrichRecordDTO(rec)
		return &SyncResponse{Changed: false, Record: &dto}, nil
	}

	plan, err := s.Plan(ctx, PlanDesired{
		Source:        "ddns:" + rec.Id,
		ProviderID:    provRec.Id,
		ProviderType:  provRec.GetString("type"),
		Zone:          rec.GetString("zone"),
		Name:          rec.GetString("name"),
		Type:          rec.GetString("type"),
		Value:         resolvedIP.String(),
		TTL:           rec.GetInt("ttl"),
		Proxied:       rec.GetBool("proxied"),
		KnownRemoteID: rec.GetString("remote_id"),
	})
	if err != nil {
		s.markSyncFailure(ctx, rec, actor, ip, err)
		return nil, err
	}

	if len(plan.Changes) == 0 || (len(plan.Changes) == 1 && plan.Changes[0].Op == reconcile.OpNoop) {
		return s.applyNoopSyncResult(rec, plan, resolvedIP.String()), nil
	}

	res, execErr := s.reconciler.Execute(ctx, actor, plan)
	if execErr != nil || !res.Success {
		if execErr == nil && res != nil {
			execErr = res.Err
		}
		s.markSyncFailure(ctx, rec, actor, ip, execErr)
		return nil, execErr
	}
	return s.finalizeExecutedSync(ctx, rec, provRec.Id, actor, ip, resolvedIP.String(), res)
}

func (s *Service) lockRecordForSync(initialRec *core.Record) (*core.Record, string, func(), error) {
	// 加锁后必须重新加载记录并核对锁键：若记录在加锁前被改名/改区/改类型/换服务商，
	// 释放旧锁并以最新键重试，确保写入远端时严格持有最新键的互斥锁。
	cur := initialRec
	for attempt := 0; attempt < maxSyncRelockAttempts; attempt++ {
		lockKey := recordLockKey(cur.GetString("provider"), cur.GetString("zone"), cur.GetString("name"), cur.GetString("type"))
		if s.beforeSyncLockHook != nil {
			s.beforeSyncLockHook(cur.Id, lockKey)
		}
		u := s.lockKeys([]string{lockKey})

		fresh, err := s.app.FindRecordById(collections.CollectionDNSRecords, cur.Id)
		if err != nil {
			u()
			return nil, "", nil, ErrNotFound
		}
		freshKey := recordLockKey(fresh.GetString("provider"), fresh.GetString("zone"), fresh.GetString("name"), fresh.GetString("type"))
		if freshKey == lockKey {
			return fresh, lockKey, u, nil
		}
		u()
		cur = fresh
	}
	return nil, "", nil, fmt.Errorf("%w: record lock key kept changing during sync", ErrConflict)
}

func (s *Service) shouldSkipScheduledSync(rec *core.Record) bool {
	if !rec.GetBool("enabled") {
		return true
	}
	if nextStr := strings.TrimSpace(rec.GetString("next_retry_at")); nextStr != "" {
		if nextTime, err := time.Parse(time.RFC3339, nextStr); err == nil && s.now().UTC().Before(nextTime) {
			return true
		}
	}
	return false
}

func (s *Service) applyNoopSyncResult(rec *core.Record, plan *reconcile.Plan, resolvedIP string) *SyncResponse {
	remoteID := rec.GetString("remote_id")
	if len(plan.Changes) == 1 {
		if st, decErr := decodeChangeState(plan.Changes[0].Before); decErr == nil && st.RemoteID != "" {
			remoteID = st.RemoteID
		}
	}
	nowStr := s.now().UTC().Format(time.RFC3339)
	rec.Set("last_ip", resolvedIP)
	rec.Set("last_sync", nowStr)
	rec.Set("last_error", "")
	rec.Set("fail_count", 0)
	rec.Set("next_retry_at", "")
	if remoteID != "" {
		rec.Set("remote_id", remoteID)
	}
	_ = s.app.Save(rec)
	dto := s.enrichRecordDTO(rec)
	return &SyncResponse{Changed: false, Record: &dto}
}

func (s *Service) finalizeExecutedSync(
	ctx context.Context,
	rec *core.Record,
	providerID, actor, ip, resolvedIP string,
	res *reconcile.Result,
) (*SyncResponse, error) {
	remoteID := s.takeAppliedRemoteID(providerID, rec.GetString("zone"), rec.GetString("name"), rec.GetString("type"))
	if remoteID == "" {
		remoteID = rec.GetString("remote_id")
	}

	nowStr := s.now().UTC().Format(time.RFC3339)
	rec.Set("last_ip", resolvedIP)
	rec.Set("last_sync", nowStr)
	rec.Set("last_error", "")
	rec.Set("fail_count", 0)
	rec.Set("next_retry_at", "")
	if remoteID != "" {
		rec.Set("remote_id", remoteID)
	}
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("save synced ddns record: %w", err)
	}

	dto := s.enrichRecordDTO(rec)
	resp := &SyncResponse{
		Changed: true,
		Record:  &dto,
		Result:  res,
	}
	if dto.VerifyNS {
		ok, warn := s.VerifyAuthoritativeNS(ctx, dto.Zone, dto.Name, dto.Type, resolvedIP)
		resp.NSVerified = &ok
		if warn != "" {
			resp.Warnings = append(resp.Warnings, warn)
		}
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ddns.sync",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":        dto.Name,
			"type":        dto.Type,
			"ip":          resolvedIP,
			"warnings":    resp.Warnings,
			"ns_verified": resp.NSVerified,
		},
		IP: ip,
	})
	return resp, nil
}

func (s *Service) markSyncFailure(ctx context.Context, rec *core.Record, actor, ip string, syncErr error) {
	failCount := rec.GetInt("fail_count") + 1
	backoff := computeBackoff(failCount)
	nextRetry := s.now().UTC().Add(backoff).Format(time.RFC3339)
	cleanErr := redact.TextWithKey(nil, syncErr.Error())

	rec.Set("fail_count", failCount)
	rec.Set("last_error", cleanErr)
	rec.Set("next_retry_at", nextRetry)
	_ = s.app.Save(rec)

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ddns.sync",
		Target: rec.Id,
		Result: audit.ResultError,
		Detail: map[string]any{
			"name":          rec.GetString("name"),
			"type":          rec.GetString("type"),
			"fail_count":    failCount,
			"next_retry_at": nextRetry,
			"error":         cleanErr,
		},
		IP: ip,
	})
}

// ComputeBackoff 计算指数退避时长（1m, 2m, 4m, 8m, 16m, 32m, 上限 1h）。
func computeBackoff(failCount int) time.Duration {
	if failCount <= 1 {
		return MinBackoff
	}
	shift := failCount - 1
	if shift > 10 {
		return MaxBackoff
	}
	d := MinBackoff << shift
	if d > MaxBackoff || d <= 0 {
		return MaxBackoff
	}
	return d
}

// Start 校验必需依赖后启动 DDNS 定时巡检循环（默认每 5 分钟）；重复调用幂等。
func (s *Service) Start(ctx context.Context) error {
	if err := s.ValidateRequiredDeps(); err != nil {
		return err
	}
	s.schedRunner.StartLoop(ctx, schedule.LoopOptions{
		Name:     "ddns.sync",
		Interval: s.syncInterval,
		Logger:   s.logger,
	}, func(runCtx context.Context) {
		if err := s.RunScheduledSync(runCtx); err != nil && !errors.Is(err, context.Canceled) {
			s.logger.Warn("ddns scheduled sync pass error", "error", err)
		}
	})
	return nil
}

// Stop 优雅停止 DDNS 定时巡检循环。
func (s *Service) Stop() {
	s.schedRunner.Stop()
}
