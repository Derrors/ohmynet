// Package buffer 实现线程安全、崩溃不丢数据的流量批量聚合缓冲器。
//
// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/collector/batch-buffer.ts
package buffer

import (
	"context"
	"log/slog"
	"sort"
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

// CommitAwareWriter 为支持自定义提交临界区的写落库器扩展接口（使事务提交与内存实时清空原子化）。
type CommitAwareWriter interface {
	WriteTrafficBatchWithCommit(ctx context.Context, instanceID string, updates []writer.TrafficUpdate, commitFn func(commit func() error) error) error
	WriteCountryBatchWithCommit(ctx context.Context, instanceID string, updates []writer.CountryUpdate, commitFn func(commit func() error) error) error
}

const (
	// DefaultMaxTrafficEntries 为待刷盘出站流量（与入站待重试）缓冲的硬容量上限（按聚合条目计），
	// 超限时按最旧分钟桶丢弃，防止持续写失败时内存无界增长。
	DefaultMaxTrafficEntries = 20000
	// DefaultMaxGeoQueueSize 为待刷盘国家增量缓冲的硬容量上限（按分钟 × 国家合并后的最大条目数），
	// 防止慢速 GeoIP 源或扫描风暴导致内存无界增长。
	DefaultMaxGeoQueueSize = 4096

	defaultDropLogInterval = 30 * time.Second
)

// EvictedTraffic 表示因触及缓冲硬上限而被驱逐的条目及其最后归属的实时分钟桶代次与贡献字节。
type EvictedTraffic struct {
	Update         writer.TrafficUpdate
	MinuteGen      uint64
	MinuteUpload   int64
	MinuteDownload int64
}

type bufferedEntry struct {
	upd        writer.TrafficUpdate
	minuteGen  uint64
	minuteUp   int64
	minuteDown int64
}

// BatchBuffer 在内存中按分钟桶与全维度键聚合待刷盘的流量增量与国家增量。
// 刷盘时使用 swap-and-restore：若落库事务失败，未提交的批次会无损合并回内存缓冲，等待下次重试；
// 当缓冲达到硬容量上限时，优先按最旧分钟桶驱逐并记录去重告警。
type BatchBuffer struct {
	mu                       sync.Mutex
	entries                  map[string]bufferedEntry
	minuteIndex              map[string]map[string]struct{}
	geoQueue                 map[string]GeoResult
	maxEntries               int
	maxGeoEntries            int
	trafficDropped           int64
	droppedSinceLog          int64
	lastDropLog              time.Time
	dropLogInterval          time.Duration
	clock                    func() time.Time
	logger                   *slog.Logger
	geoDropped               int64
	onTrafficEvicted         func(evicted []writer.TrafficUpdate)
	onTrafficEvictedDetailed func(evicted []EvictedTraffic)
}

// New 创建空批量缓冲器。
func New() *BatchBuffer {
	return &BatchBuffer{
		entries:         make(map[string]bufferedEntry),
		minuteIndex:     make(map[string]map[string]struct{}),
		geoQueue:        make(map[string]GeoResult),
		maxEntries:      DefaultMaxTrafficEntries,
		maxGeoEntries:   DefaultMaxGeoQueueSize,
		dropLogInterval: defaultDropLogInterval,
		clock:           time.Now,
		logger:          slog.Default(),
	}
}

// SetOnTrafficEvicted 注册因触及硬容量上限被驱逐条目时的同步回调（在持有缓冲锁期间触发，
// 供调用方同步扣减内存实时增量，保持与待刷盘缓冲一致）。
func (b *BatchBuffer) SetOnTrafficEvicted(fn func(evicted []writer.TrafficUpdate)) {
	b.mu.Lock()
	b.onTrafficEvicted = fn
	b.mu.Unlock()
}

// SetOnTrafficEvictedDetailed 注册携带分钟桶代次与归属字节的同步驱逐回调（在持有缓冲锁期间触发），
// 供调用方在扣减汇总与维度表的同时按桶代次精确维护实时分钟桶，防止旧代次项误扣重建桶。
func (b *BatchBuffer) SetOnTrafficEvictedDetailed(fn func(evicted []EvictedTraffic)) {
	b.mu.Lock()
	b.onTrafficEvictedDetailed = fn
	b.mu.Unlock()
}

func (b *BatchBuffer) notifyTrafficEvictedLocked(evicted []EvictedTraffic) {
	if len(evicted) == 0 {
		return
	}
	if b.onTrafficEvictedDetailed != nil {
		b.onTrafficEvictedDetailed(evicted)
	}
	if b.onTrafficEvicted != nil {
		raw := make([]writer.TrafficUpdate, len(evicted))
		for i, ev := range evicted {
			raw[i] = ev.Update
		}
		b.onTrafficEvicted(raw)
	}
}

// SetMaxEntries 配置流量缓冲的硬容量上限。
func (b *BatchBuffer) SetMaxEntries(n int) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.maxEntries = n
	evicted := b.evictOldestMinutesLocked()
	b.notifyTrafficEvictedLocked(evicted)
	b.mu.Unlock()
}

// SetClock 注入时钟函数（用于丢弃告警去重与确定性测试）。
func (b *BatchBuffer) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	b.mu.Lock()
	b.clock = fn
	b.mu.Unlock()
}

// SetLogger 注入日志记录器（用于超限丢弃的去重告警）。
func (b *BatchBuffer) SetLogger(l *slog.Logger) {
	if l == nil {
		return
	}
	b.mu.Lock()
	b.logger = l
	b.mu.Unlock()
}

// TrafficDropped 返回因触发流量缓冲硬上限而被按最旧分钟驱逐的条目总数。
func (b *BatchBuffer) TrafficDropped() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.trafficDropped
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
	var hook func(writer.TrafficUpdate) uint64
	if onAdded != nil {
		hook = func(u writer.TrafficUpdate) uint64 {
			onAdded(u)
			return 0
		}
	}
	b.AddWithMinuteHook(instanceID, upd, hook)
}

// AddWithMinuteHook 在持有缓冲锁期间执行可选同步回调并记录其返回的分钟桶代次（0 表示未归属任何桶），
// 随后将流量增量与该代次的分钟贡献原子合并进缓冲并按需触发硬上限裁剪。
func (b *BatchBuffer) AddWithMinuteHook(instanceID string, upd writer.TrafficUpdate, onAdded func(writer.TrafficUpdate) uint64) {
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
	var minuteGen uint64
	if onAdded != nil {
		minuteGen = onAdded(upd)
	}
	ent := bufferedEntry{upd: upd, minuteGen: minuteGen}
	if minuteGen != 0 {
		ent.minuteUp = upd.Upload
		ent.minuteDown = upd.Download
	}
	b.mergeBufferedEntryLocked(key, minuteKey, ent)
	evicted := b.evictOldestMinutesLocked()
	b.notifyTrafficEvictedLocked(evicted)
	b.mu.Unlock()
}

func (b *BatchBuffer) mergeBufferedEntryLocked(key, minuteKey string, incoming bufferedEntry) {
	if existing, ok := b.entries[key]; ok {
		existing.upd.Upload += incoming.upd.Upload
		existing.upd.Download += incoming.upd.Download
		existingConns := writer.NormalizeConnections(existing.upd.Connections) + writer.NormalizeConnections(incoming.upd.Connections)
		existing.upd.Connections = writer.Int64Ptr(existingConns)
		if incoming.upd.TimestampMS > existing.upd.TimestampMS {
			existing.upd.TimestampMS = incoming.upd.TimestampMS
		}
		if incoming.minuteGen != 0 {
			switch {
			case existing.minuteGen == incoming.minuteGen:
				existing.minuteUp += incoming.minuteUp
				existing.minuteDown += incoming.minuteDown
			case incoming.minuteGen > existing.minuteGen:
				existing.minuteGen = incoming.minuteGen
				existing.minuteUp = incoming.minuteUp
				existing.minuteDown = incoming.minuteDown
			}
		}
		b.entries[key] = existing
		return
	}
	cp := incoming.upd
	if len(incoming.upd.Chains) > 0 {
		cp.Chains = append([]string(nil), incoming.upd.Chains...)
	}
	conns := writer.NormalizeConnections(incoming.upd.Connections)
	cp.Connections = writer.Int64Ptr(conns)
	b.entries[key] = bufferedEntry{
		upd:        cp,
		minuteGen:  incoming.minuteGen,
		minuteUp:   incoming.minuteUp,
		minuteDown: incoming.minuteDown,
	}
	if minuteKey == "" {
		minuteKey = extractEntryMinuteKey(key, cp)
	}
	if b.minuteIndex == nil {
		b.minuteIndex = make(map[string]map[string]struct{})
	}
	bucket := b.minuteIndex[minuteKey]
	if bucket == nil {
		bucket = make(map[string]struct{})
		b.minuteIndex[minuteKey] = bucket
	}
	bucket[key] = struct{}{}
}

func extractEntryMinuteKey(key string, upd writer.TrafficUpdate) string {
	// key 格式：instanceID\x00minuteKey\x00...
	if i := strings.IndexByte(key, '\x00'); i >= 0 {
		rest := key[i+1:]
		if j := strings.IndexByte(rest, '\x00'); j > 0 {
			return rest[:j]
		}
	}
	return normalize.ToMinuteKey(time.UnixMilli(upd.TimestampMS).UTC())
}

func (b *BatchBuffer) evictOldestMinutesLocked() []EvictedTraffic {
	if b.maxEntries <= 0 || len(b.entries) <= b.maxEntries {
		return nil
	}

	var (
		evicted        []EvictedTraffic
		droppedNow     int64
		lastEvictedMin string
	)

	for len(b.entries) > b.maxEntries && len(b.minuteIndex) > 0 {
		oldestMin := ""
		for mk := range b.minuteIndex {
			if oldestMin == "" || mk < oldestMin {
				oldestMin = mk
			}
		}
		bucket := b.minuteIndex[oldestMin]
		if len(bucket) == 0 {
			delete(b.minuteIndex, oldestMin)
			continue
		}

		if len(b.minuteIndex) >= 2 {
			// 多分钟存在时直接按分钟索引整批丢弃最旧分钟桶，摊还复杂度 O(1)。
			lastEvictedMin = oldestMin
			for k := range bucket {
				if ent, ok := b.entries[k]; ok {
					evicted = append(evicted, EvictedTraffic{
						Update:         ent.upd,
						MinuteGen:      ent.minuteGen,
						MinuteUpload:   ent.minuteUp,
						MinuteDownload: ent.minuteDown,
					})
					delete(b.entries, k)
					droppedNow++
				}
			}
			delete(b.minuteIndex, oldestMin)
			continue
		}

		// 仅剩单个分钟桶仍超过硬上限时，一次裁剪至留有余量（90% 上限）的目标容量，
		// 避免后续每个新键重复触发全量排序，将单分钟溢出的摊还复杂度压至 O(log n)。
		type kv struct {
			key string
			ts  int64
		}
		items := make([]kv, 0, len(bucket))
		for k := range bucket {
			if ent, ok := b.entries[k]; ok {
				items = append(items, kv{key: k, ts: ent.upd.TimestampMS})
			}
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].ts != items[j].ts {
				return items[i].ts < items[j].ts
			}
			return items[i].key < items[j].key
		})
		headroom := b.maxEntries / 10
		target := b.maxEntries - headroom
		if target < 1 {
			target = 1
		}
		trimCount := len(items) - target
		if trimCount < 1 {
			trimCount = 1
		}
		if trimCount > len(items) {
			trimCount = len(items)
		}
		lastEvictedMin = oldestMin
		for i := 0; i < trimCount; i++ {
			k := items[i].key
			if ent, ok := b.entries[k]; ok {
				evicted = append(evicted, EvictedTraffic{
					Update:         ent.upd,
					MinuteGen:      ent.minuteGen,
					MinuteUpload:   ent.minuteUp,
					MinuteDownload: ent.minuteDown,
				})
				delete(b.entries, k)
				droppedNow++
			}
			delete(bucket, k)
		}
		if len(bucket) == 0 {
			delete(b.minuteIndex, oldestMin)
		}
	}

	if droppedNow > 0 {
		b.trafficDropped += droppedNow
		b.droppedSinceLog += droppedNow
		clock := b.clock
		if clock == nil {
			clock = time.Now
		}
		now := clock().UTC()
		interval := b.dropLogInterval
		if interval <= 0 {
			interval = defaultDropLogInterval
		}
		if b.lastDropLog.IsZero() || now.Sub(b.lastDropLog) >= interval {
			if b.logger != nil {
				b.logger.Warn("traffic batch buffer exceeded hard cap; evicted oldest minute entries",
					"evicted_minute", lastEvictedMin,
					"dropped_since_last_log", b.droppedSinceLog,
					"total_dropped", b.trafficDropped,
					"buffer_size", len(b.entries),
					"max_entries", b.maxEntries,
				)
			}
			b.droppedSinceLog = 0
			b.lastDropLog = now
		}
	}
	return evicted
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
	b.entries = make(map[string]bufferedEntry)
	b.minuteIndex = make(map[string]map[string]struct{})
	b.geoQueue = make(map[string]GeoResult)
	b.mu.Unlock()
}

// FlushHooks 定义刷盘提交成功后的原子回调（在持有缓冲锁时触发，参数为刷盘期间新到达尚未落库的条目）。
// 锁序约束：始终为 storage.writeMu -> CommitLock(W) -> BatchBuffer.mu -> RealtimeStore.mu，
// 回调内禁止再次调用 BatchBuffer 方法。
type FlushHooks struct {
	// CommitLock 在提交 DB 事务与清理实时增量期间持有（通常为按实例的写锁），
	// 使并发查询在「读 DB + 读实时增量」时绝不会观测到半提交状态。
	CommitLock                func() (unlock func())
	OnTrafficCommitted        func(remaining []writer.TrafficUpdate)
	OnTrafficCommittedTracked func(remaining []writer.TrafficUpdate) []uint64
	OnCountryCommitted        func(remaining []GeoResult)
}

func (b *BatchBuffer) hasTrafficCommittedHook(hooks FlushHooks) bool {
	return hooks.OnTrafficCommittedTracked != nil || hooks.OnTrafficCommitted != nil
}

func (b *BatchBuffer) fireTrafficCommitted(hooks FlushHooks) {
	b.mu.Lock()
	if hooks.OnTrafficCommittedTracked != nil {
		var keys []string
		var remaining []writer.TrafficUpdate
		if len(b.entries) > 0 {
			keys = make([]string, 0, len(b.entries))
			remaining = make([]writer.TrafficUpdate, 0, len(b.entries))
			for k, ent := range b.entries {
				keys = append(keys, k)
				remaining = append(remaining, ent.upd)
			}
		}
		assignedGens := hooks.OnTrafficCommittedTracked(remaining)
		for i, k := range keys {
			ent := b.entries[k]
			if i < len(assignedGens) && assignedGens[i] != 0 {
				ent.minuteGen = assignedGens[i]
				ent.minuteUp = ent.upd.Upload
				ent.minuteDown = ent.upd.Download
			} else {
				ent.minuteGen = 0
				ent.minuteUp = 0
				ent.minuteDown = 0
			}
			b.entries[k] = ent
		}
		b.mu.Unlock()
		return
	}
	if hooks.OnTrafficCommitted != nil {
		var remaining []writer.TrafficUpdate
		if len(b.entries) > 0 {
			remaining = make([]writer.TrafficUpdate, 0, len(b.entries))
			for _, ent := range b.entries {
				remaining = append(remaining, ent.upd)
			}
		}
		hooks.OnTrafficCommitted(remaining)
	}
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
	var takenEntries map[string]bufferedEntry
	if len(b.entries) > 0 {
		takenEntries = b.entries
		b.entries = make(map[string]bufferedEntry)
		b.minuteIndex = make(map[string]map[string]struct{})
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
		for _, ent := range takenEntries {
			upd := ent.upd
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
		hasCommitHook := b.hasTrafficCommittedHook(hooks)
		if cw, ok := w.(CommitAwareWriter); ok && (hooks.CommitLock != nil || hasCommitHook) {
			err = cw.WriteTrafficBatchWithCommit(ctx, instanceID, updates, func(commit func() error) error {
				if hooks.CommitLock != nil {
					unlock := hooks.CommitLock()
					defer unlock()
				}
				if cErr := commit(); cErr != nil {
					return cErr
				}
				if hasCommitHook {
					b.fireTrafficCommitted(hooks)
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
			// 写失败：先全量无损合并回缓冲，再统一执行一次按分钟索引的超限裁剪与实时同步扣减。
			b.mu.Lock()
			for k, ent := range takenEntries {
				b.mergeBufferedEntryLocked(k, "", ent)
			}
			evicted := b.evictOldestMinutesLocked()
			b.notifyTrafficEvictedLocked(evicted)
			b.mu.Unlock()
		} else if !hookRan && hasCommitHook {
			if hooks.CommitLock != nil {
				unlock := hooks.CommitLock()
				b.fireTrafficCommitted(hooks)
				unlock()
			} else {
				b.fireTrafficCommitted(hooks)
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
