// Package buffer 实现线程安全、崩溃不丢数据的流量批量聚合缓冲器。
//
// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/collector/batch-buffer.ts
package buffer

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

// GeoResult 表示异步 GeoIP 查询返回后待刷盘的国家维度增量。
type GeoResult struct {
	IP          string
	Geo         *geoip.Location
	Upload      int64
	Download    int64
	Connections int64
	TimestampMS int64
}

// FlushOutcome 描述一次 Flush 的执行结果。
type FlushOutcome struct {
	TrafficCount      int
	CountryCount      int
	UniqueDomains     int
	UniqueRules       int
	TrafficOK         bool
	CountryOK         bool
	HasTrafficUpdates bool
	HasCountryUpdates bool
	TrafficErr        error
	CountryErr        error
}

// TrafficWriter 抽象写落库器接口，便于测试注入失败场景。
type TrafficWriter interface {
	WriteTrafficBatch(ctx context.Context, instanceID string, updates []writer.TrafficUpdate) error
	WriteCountryBatch(ctx context.Context, instanceID string, updates []writer.CountryUpdate) error
}

// CommitAwareWriter 为支持自定义提交临界区的写落库器扩展接口（M1：使事务提交与内存实时清空原子化）。
type CommitAwareWriter interface {
	WriteTrafficBatchWithCommit(ctx context.Context, instanceID string, updates []writer.TrafficUpdate, commitFn func(commit func() error) error) error
	WriteCountryBatchWithCommit(ctx context.Context, instanceID string, updates []writer.CountryUpdate, commitFn func(commit func() error) error) error
}

// DefaultMaxGeoQueueSize 为待刷盘国家增量缓冲的硬容量上限（按分钟 × 国家合并后的最大条目数），
// 防止慢速 GeoIP 源或扫描风暴导致内存无界增长。
const DefaultMaxGeoQueueSize = 4096

// BatchBuffer 在内存中按分钟桶与全维度键聚合待刷盘的流量增量与国家增量。
// 刷盘时使用 swap-and-restore：若落库事务失败，未提交的批次会无损合并回内存缓冲，等待下次重试。
type BatchBuffer struct {
	mu            sync.Mutex
	entries       map[string]writer.TrafficUpdate
	geoQueue      map[string]GeoResult
	maxGeoEntries int
	geoDropped    int64
}

// New 创建空批量缓冲器。
func New() *BatchBuffer {
	return &BatchBuffer{
		entries:       make(map[string]writer.TrafficUpdate),
		geoQueue:      make(map[string]GeoResult),
		maxGeoEntries: DefaultMaxGeoQueueSize,
	}
}

// SetMaxGeoQueueSize 配置国家增量缓冲的硬容量上限（主要用于单元测试）。
func (b *BatchBuffer) SetMaxGeoQueueSize(n int) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.maxGeoEntries = n
	b.mu.Unlock()
}

// GeoDropped 返回因触发国家队列硬上限而被丢弃的新增条目数。
func (b *BatchBuffer) GeoDropped() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.geoDropped
}

// Add 将一条流量增量合并进缓冲。
func (b *BatchBuffer) Add(instanceID string, upd writer.TrafficUpdate) {
	b.AddWithHook(instanceID, upd, nil)
}

// AddWithHook 在持有缓冲锁期间写入流量增量并执行可选同步回调（例如同步写入 realtime.Store），
// 与 FlushWithHooks 的清空重放配合，保证刷盘并发窗口内既不漏记也不重复计数。
func (b *BatchBuffer) AddWithHook(instanceID string, upd writer.TrafficUpdate, onAdded func(writer.TrafficUpdate)) {
	tsMS := upd.TimestampMS
	if tsMS <= 0 {
		tsMS = time.Now().UTC().UnixMilli()
		upd.TimestampMS = tsMS
	}
	conns := writer.NormalizeConnections(upd.Connections)
	upd.Connections = writer.Int64Ptr(conns)

	minuteKey := normalize.ToMinuteKey(time.UnixMilli(tsMS).UTC())
	fullChain := strings.Join(upd.Chains, normalize.ChainSeparator)
	key := makeEntryKey(instanceID, minuteKey, upd.Domain, upd.IP, upd.Chain, fullChain, upd.Rule, upd.RulePayload, upd.SourceIP)

	b.mu.Lock()
	b.mergeLocked(key, upd)
	if onAdded != nil {
		onAdded(upd)
	}
	b.mu.Unlock()
}

func (b *BatchBuffer) mergeLocked(key string, upd writer.TrafficUpdate) {
	if existing, ok := b.entries[key]; ok {
		existing.Upload += upd.Upload
		existing.Download += upd.Download
		existingConns := writer.NormalizeConnections(existing.Connections) + writer.NormalizeConnections(upd.Connections)
		existing.Connections = writer.Int64Ptr(existingConns)
		if upd.TimestampMS > existing.TimestampMS {
			existing.TimestampMS = upd.TimestampMS
		}
		b.entries[key] = existing
		return
	}
	cp := upd
	if len(upd.Chains) > 0 {
		cp.Chains = append([]string(nil), upd.Chains...)
	}
	conns := writer.NormalizeConnections(upd.Connections)
	cp.Connections = writer.Int64Ptr(conns)
	b.entries[key] = cp
}

// AddGeoResult 将一条 GeoIP 异步查询结果按「分钟 × 国家」合并加入待刷盘国家队列（有界）。
func (b *BatchBuffer) AddGeoResult(res GeoResult) {
	b.AddGeoResultWithHook(res, nil)
}

// AddGeoResultWithHook 在持有缓冲锁期间合并写入国家维度增量并执行可选同步回调；
// 当队列达到硬容量上限且为新键时丢弃并返回，不触发 onAdded 以保持实时视图一致。
func (b *BatchBuffer) AddGeoResultWithHook(res GeoResult, onAdded func(GeoResult)) {
	if res.Geo == nil {
		return
	}
	b.mu.Lock()
	accepted := b.mergeGeoLocked(res)
	if accepted && onAdded != nil {
		onAdded(res)
	}
	b.mu.Unlock()
}

func (b *BatchBuffer) mergeGeoLocked(res GeoResult) bool {
	if res.Geo == nil {
		return false
	}
	tsMS := res.TimestampMS
	if tsMS <= 0 {
		tsMS = time.Now().UTC().UnixMilli()
		res.TimestampMS = tsMS
	}
	if res.Connections < 0 {
		res.Connections = 0
	}
	country := res.Geo.Country
	if country == "" {
		country = "Unknown"
	}
	countryName := res.Geo.CountryName
	if countryName == "" {
		countryName = country
	}
	continent := res.Geo.Continent
	if continent == "" {
		continent = "Unknown"
	}
	minuteKey := normalize.ToMinuteKey(time.UnixMilli(tsMS).UTC())
	key := makeEntryKey(minuteKey, country)

	if existing, ok := b.geoQueue[key]; ok {
		existing.Upload += res.Upload
		existing.Download += res.Download
		existing.Connections += res.Connections
		if tsMS > existing.TimestampMS {
			existing.TimestampMS = tsMS
		}
		b.geoQueue[key] = existing
		return true
	}

	limit := b.maxGeoEntries
	if limit <= 0 {
		limit = DefaultMaxGeoQueueSize
	}
	if len(b.geoQueue) >= limit {
		b.geoDropped++
		return false
	}

	locCopy := *res.Geo
	locCopy.Country = country
	locCopy.CountryName = countryName
	locCopy.Continent = continent
	res.Geo = &locCopy
	b.geoQueue[key] = res
	return true
}

// Size 返回当前待刷盘流量聚合条目数。
func (b *BatchBuffer) Size() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.entries)
}

// GeoSize 返回当前待刷盘国家增量条目数。
func (b *BatchBuffer) GeoSize() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.geoQueue)
}

// HasPending 判断是否有待刷盘的流量或国家增量。
func (b *BatchBuffer) HasPending() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.entries) > 0 || len(b.geoQueue) > 0
}

// Clear 清空内存缓冲。
func (b *BatchBuffer) Clear() {
	b.mu.Lock()
	b.entries = make(map[string]writer.TrafficUpdate)
	b.geoQueue = make(map[string]GeoResult)
	b.mu.Unlock()
}

// FlushHooks 定义刷盘提交成功后的原子回调（在持有缓冲锁时触发，参数为刷盘期间新到达尚未落库的条目）。
// 锁序约束：始终为 storage.writeMu -> CommitLock(W) -> BatchBuffer.mu -> RealtimeStore.mu，
// 回调内禁止再次调用 BatchBuffer 方法。
type FlushHooks struct {
	// CommitLock 在提交 DB 事务与清理实时增量期间持有（通常为按实例的写锁），
	// 使并发查询在「读 DB + 读实时增量」时绝不会观测到半提交状态（M1）。
	CommitLock         func() (unlock func())
	OnTrafficCommitted func(remaining []writer.TrafficUpdate)
	OnCountryCommitted func(remaining []GeoResult)
}

func (b *BatchBuffer) fireTrafficCommitted(cb func(remaining []writer.TrafficUpdate)) {
	b.mu.Lock()
	var remaining []writer.TrafficUpdate
	if len(b.entries) > 0 {
		remaining = make([]writer.TrafficUpdate, 0, len(b.entries))
		for _, upd := range b.entries {
			remaining = append(remaining, upd)
		}
	}
	cb(remaining)
	b.mu.Unlock()
}

func (b *BatchBuffer) fireCountryCommitted(cb func(remaining []GeoResult)) {
	b.mu.Lock()
	var remaining []GeoResult
	if len(b.geoQueue) > 0 {
		remaining = make([]GeoResult, 0, len(b.geoQueue))
		for _, g := range b.geoQueue {
			remaining = append(remaining, g)
		}
	}
	cb(remaining)
	b.mu.Unlock()
}

// Flush 将当前内存缓冲中的流量与国家增量落库；任一路径写入失败时将未提交批次无损合并回缓冲。
func (b *BatchBuffer) Flush(ctx context.Context, w TrafficWriter, instanceID string) FlushOutcome {
	return b.FlushWithHooks(ctx, w, instanceID, FlushHooks{})
}

// FlushWithHooks 执行刷盘，并在每个提交成功路径上原子回调 FlushHooks 以同步清理并重放实时增量。
func (b *BatchBuffer) FlushWithHooks(ctx context.Context, w TrafficWriter, instanceID string, hooks FlushHooks) FlushOutcome {
	// 原子摘取当前待刷盘快照，避免阻塞采集循环写入新数据。
	// 空映射时不保留底层引用，避免解锁后新写入与 taken* 共享同一 map 引发数据竞争与重复刷盘。
	b.mu.Lock()
	var takenEntries map[string]writer.TrafficUpdate
	if len(b.entries) > 0 {
		takenEntries = b.entries
		b.entries = make(map[string]writer.TrafficUpdate)
	}
	var takenGeo map[string]GeoResult
	if len(b.geoQueue) > 0 {
		takenGeo = b.geoQueue
		b.geoQueue = make(map[string]GeoResult)
	}
	b.mu.Unlock()

	out := FlushOutcome{
		TrafficOK: true,
		CountryOK: true,
	}

	if len(takenEntries) > 0 {
		updates := make([]writer.TrafficUpdate, 0, len(takenEntries))
		domains := make(map[string]struct{})
		rules := make(map[string]struct{})
		for _, upd := range takenEntries {
			updates = append(updates, upd)
			if upd.Domain != "" {
				domains[upd.Domain] = struct{}{}
			}
			rn := normalize.BuildRuleName(normalize.RuleNameInput{
				Rule:        upd.Rule,
				RulePayload: upd.RulePayload,
				Chains:      upd.Chains,
			})
			if rn == "" {
				rn = "DIRECT"
			}
			rules[rn] = struct{}{}
		}
		out.HasTrafficUpdates = true
		out.TrafficCount = len(updates)
		out.UniqueDomains = len(domains)
		out.UniqueRules = len(rules)

		var err error
		hookRan := false
		if cw, ok := w.(CommitAwareWriter); ok && (hooks.CommitLock != nil || hooks.OnTrafficCommitted != nil) {
			err = cw.WriteTrafficBatchWithCommit(ctx, instanceID, updates, func(commit func() error) error {
				if hooks.CommitLock != nil {
					unlock := hooks.CommitLock()
					defer unlock()
				}
				if cErr := commit(); cErr != nil {
					return cErr
				}
				if hooks.OnTrafficCommitted != nil {
					b.fireTrafficCommitted(hooks.OnTrafficCommitted)
				}
				hookRan = true
				return nil
			})
		} else {
			err = w.WriteTrafficBatch(ctx, instanceID, updates)
		}

		if err != nil {
			out.TrafficOK = false
			out.TrafficErr = err
			// 写失败：无损合并回当前缓冲，确保不丢数据且下次重试可合并新增量。
			b.mu.Lock()
			for k, upd := range takenEntries {
				b.mergeLocked(k, upd)
			}
			b.mu.Unlock()
		} else if !hookRan && hooks.OnTrafficCommitted != nil {
			if hooks.CommitLock != nil {
				unlock := hooks.CommitLock()
				b.fireTrafficCommitted(hooks.OnTrafficCommitted)
				unlock()
			} else {
				b.fireTrafficCommitted(hooks.OnTrafficCommitted)
			}
		}
	}

	if len(takenGeo) > 0 {
		countryUpdates := make([]writer.CountryUpdate, 0, len(takenGeo))
		for _, g := range takenGeo {
			if g.Geo == nil {
				continue
			}
			country := g.Geo.Country
			if country == "" {
				country = "Unknown"
			}
			countryName := g.Geo.CountryName
			if countryName == "" {
				countryName = country
			}
			continent := g.Geo.Continent
			if continent == "" {
				continent = "Unknown"
			}
			c := g.Connections
			if c < 0 {
				c = 0
			}
			countryUpdates = append(countryUpdates, writer.CountryUpdate{
				Country:     country,
				CountryName: countryName,
				Continent:   continent,
				Upload:      g.Upload,
				Download:    g.Download,
				Connections: writer.Int64Ptr(c),
				TimestampMS: g.TimestampMS,
			})
		}

		if len(countryUpdates) > 0 {
			out.HasCountryUpdates = true
			out.CountryCount = len(countryUpdates)
			var err error
			hookRan := false
			if cw, ok := w.(CommitAwareWriter); ok && (hooks.CommitLock != nil || hooks.OnCountryCommitted != nil) {
				err = cw.WriteCountryBatchWithCommit(ctx, instanceID, countryUpdates, func(commit func() error) error {
					if hooks.CommitLock != nil {
						unlock := hooks.CommitLock()
						defer unlock()
					}
					if cErr := commit(); cErr != nil {
						return cErr
					}
					if hooks.OnCountryCommitted != nil {
						b.fireCountryCommitted(hooks.OnCountryCommitted)
					}
					hookRan = true
					return nil
				})
			} else {
				err = w.WriteCountryBatch(ctx, instanceID, countryUpdates)
			}

			if err != nil {
				out.CountryOK = false
				out.CountryErr = err
				// 国家落库失败：按同一硬上限合并回缓冲等待下次重试。
				b.mu.Lock()
				for _, g := range takenGeo {
					b.mergeGeoLocked(g)
				}
				b.mu.Unlock()
			} else if !hookRan && hooks.OnCountryCommitted != nil {
				if hooks.CommitLock != nil {
					unlock := hooks.CommitLock()
					b.fireCountryCommitted(hooks.OnCountryCommitted)
					unlock()
				} else {
					b.fireCountryCommitted(hooks.OnCountryCommitted)
				}
			}
		}
	}

	return out
}

func makeEntryKey(parts ...string) string {
	return strings.Join(parts, "\x00")
}
