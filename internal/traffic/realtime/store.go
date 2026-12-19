// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/realtime/realtime.store.ts
package realtime

import (
	"log/slog"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
)

type summaryDelta struct {
	upload      int64
	download    int64
	connections int64
	lastUpdated int64
}

type minuteBucket struct {
	upload      int64
	download    int64
	lastUpdated int64
	gen         uint64
}

type proxyDelta struct {
	chain            string
	totalUpload      int64
	totalDownload    int64
	totalConnections int64
	lastSeen         string
}

type deviceDelta struct {
	sourceIP         string
	totalUpload      int64
	totalDownload    int64
	totalConnections int64
	lastSeen         string
}

type ruleDelta struct {
	rule             string
	finalProxy       string
	totalUpload      int64
	totalDownload    int64
	totalConnections int64
	lastSeen         string
}

type ruleChainDelta struct {
	rule             string
	chain            string
	totalUpload      int64
	totalDownload    int64
	totalConnections int64
	lastSeen         string
}

type countryDelta struct {
	country          string
	countryName      string
	continent        string
	totalUpload      int64
	totalDownload    int64
	totalConnections int64
	lastSeen         string
}

type domainDelta struct {
	domain           string
	totalUpload      int64
	totalDownload    int64
	totalConnections int64
	lastSeen         string
	ips              cappedRefSet
	rules            cappedRefSet
	chains           cappedRefSet
}

type ipDelta struct {
	ip               string
	totalUpload      int64
	totalDownload    int64
	totalConnections int64
	lastSeen         string
	domains          cappedRefSet
	chains           cappedRefSet
	rules            cappedRefSet
}

type trafficEpoch struct {
	summary summaryDelta
	minutes map[string]*minuteBucket
	// 热路径分钟键缓存与保留窗口水位，随 trafficEpoch 整体替换（ClearTraffic）自动复位；
	// 仅缓存 UTC 分钟键字符串而不缓存 *minuteBucket 指针，避免向已被减量删除或淘汰的桶写入。
	lastMinuteUnix      int64
	lastMinuteKey       string
	highWaterMinute     int64
	hasHighWaterMinute  bool
	lastPrunedWaterMin  int64
	hasPrunedWaterMin   bool
	rollbackGuardActive bool
	nextMinuteGen       uint64

	domains            map[string]*domainDelta
	ips                map[string]*ipDelta
	proxies            map[string]*proxyDelta
	devices            map[string]*deviceDelta
	deviceDomains      map[string]map[string]*domainDelta
	totalDeviceDomains int
	deviceIPs          map[string]map[string]*ipDelta
	totalDeviceIPs     int
	rules              map[string]*ruleDelta
	ruleChains         map[string]*ruleChainDelta
}

type countryEpoch struct {
	countries map[string]*countryDelta
}

type instanceDeltas struct {
	*trafficEpoch
	*countryEpoch
}

func newTrafficEpoch() *trafficEpoch {
	return &trafficEpoch{
		minutes:       make(map[string]*minuteBucket),
		nextMinuteGen: 1,
		domains:       make(map[string]*domainDelta),
		ips:           make(map[string]*ipDelta),
		proxies:       make(map[string]*proxyDelta),
		devices:       make(map[string]*deviceDelta),
		deviceDomains: make(map[string]map[string]*domainDelta),
		deviceIPs:     make(map[string]map[string]*ipDelta),
		rules:         make(map[string]*ruleDelta),
		ruleChains:    make(map[string]*ruleChainDelta),
	}
}

func newCountryEpoch() *countryEpoch {
	return &countryEpoch{
		countries: make(map[string]*countryDelta),
	}
}

func newInstanceDeltas() *instanceDeltas {
	return &instanceDeltas{
		trafficEpoch: newTrafficEpoch(),
		countryEpoch: newCountryEpoch(),
	}
}

// Store 维护所有实例尚未刷盘的实时流量增量，并提供线程安全的查询合并与清空通知。
type Store struct {
	mu         sync.RWMutex
	maxMinutes int
	limits     storeLimits
	logger     *slog.Logger
	clock      func() time.Time
	byInstance map[string]*instanceDeltas

	listenerMu   sync.Mutex
	nextListener uint64
	listeners    map[uint64]func(instanceID string)
}

// NewStore 创建实时增量存储。
func NewStore(maxMinutes int, logger *slog.Logger) *Store {
	if maxMinutes < 30 {
		maxMinutes = defaultMaxMinutes
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Store{
		maxMinutes: maxMinutes,
		limits:     defaultStoreLimits(maxMinutes),
		logger:     logger,
		clock:      time.Now,
		byInstance: make(map[string]*instanceDeltas),
		listeners:  make(map[uint64]func(string)),
	}
}

// SetClock 注入自定义时钟（默认 time.Now），用于与上层采集时钟保持一致并在时钟回拨校正时准确识别当前分钟窗口。
func (s *Store) SetClock(fn func() time.Time) {
	s.mu.Lock()
	if fn == nil {
		s.clock = time.Now
	} else {
		s.clock = fn
	}
	s.mu.Unlock()
}

func (s *Store) now() time.Time {
	s.mu.RLock()
	fn := s.clock
	s.mu.RUnlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
}

func (s *Store) nowLocked() time.Time {
	if s.clock == nil {
		return time.Now()
	}
	return s.clock()
}

// OnCleared 注册内存增量清空回调（供 WS 缓存失效使用），返回取消订阅函数。
// 单个监听器的 panic 会被安全捕获，绝不影响其他监听器或调用方。
func (s *Store) OnCleared(fn func(instanceID string)) func() {
	if fn == nil {
		return func() {}
	}
	s.listenerMu.Lock()
	s.nextListener++
	id := s.nextListener
	s.listeners[id] = fn
	s.listenerMu.Unlock()

	return func() {
		s.listenerMu.Lock()
		delete(s.listeners, id)
		s.listenerMu.Unlock()
	}
}

func (s *Store) notifyCleared(instanceID string) {
	s.listenerMu.Lock()
	fns := make([]func(string), 0, len(s.listeners))
	for _, fn := range s.listeners {
		fns = append(fns, fn)
	}
	s.listenerMu.Unlock()

	for _, fn := range fns {
		func() {
			defer func() {
				if r := recover(); r != nil {
					s.logger.Warn("realtime cleared listener panicked", "instance_id", instanceID, "panic", r)
				}
			}()
			fn(instanceID)
		}()
	}
}

func (s *Store) getOrCreateLocked(instanceID string) *instanceDeltas {
	d := s.byInstance[instanceID]
	if d == nil {
		d = newInstanceDeltas()
		s.byInstance[instanceID] = d
	}
	return d
}

// RecordTraffic 将一次未刷盘的连接增量写入内存实时视图，并对每个子 map 施加严格硬上限保护，
// 返回该样本实际归属的存活分钟桶代次（0 表示未落入任何存活分钟桶）。
func (s *Store) RecordTraffic(instanceID string, meta TrafficMeta, connections int64, tsMS int64) uint64 {
	return s.recordTrafficWithRef(instanceID, meta, connections, tsMS, time.Time{})
}

// RecordTrafficTracked 写入一次未刷盘的连接增量，并返回该样本实际归属的存活分钟桶代次（0 表示未落入任何存活分钟桶）。
// 若提供非零 refNow，则在校时回拨检测时以 refNow 作为参考墙钟（否则使用 Store 自身时钟），
// 同分钟热路径不触发墙钟读取与全表扫描。
func (s *Store) RecordTrafficTracked(instanceID string, meta TrafficMeta, connections int64, tsMS int64, refNow time.Time) uint64 {
	return s.recordTrafficWithRef(instanceID, meta, connections, tsMS, refNow)
}

func (s *Store) recordTrafficWithRef(instanceID string, meta TrafficMeta, connections int64, tsMS int64, refNow time.Time) uint64 {
	if meta.Upload <= 0 && meta.Download <= 0 {
		return 0
	}
	if connections < 0 {
		connections = 0
	}
	if tsMS <= 0 {
		if !refNow.IsZero() {
			tsMS = refNow.UTC().UnixMilli()
		} else {
			tsMS = s.now().UTC().UnixMilli()
		}
	}
	t := time.UnixMilli(tsMS).UTC()
	iso := normalize.FormatCanonicalUTC(t)
	minuteSec := t.Truncate(time.Minute).Unix()

	chains := normalize.NormalizeChains(meta.Chains)
	fullChain := normalize.FullChain(chains, "DIRECT")
	finalProxy := normalize.FinalProxy(chains)
	ruleName := normalize.BuildRuleName(normalize.RuleNameInput{
		Rule:        meta.Rule,
		RulePayload: meta.RulePayload,
		Chains:      chains,
	})

	s.mu.Lock()
	defer s.mu.Unlock()

	inst := s.getOrCreateLocked(instanceID)
	lim := s.limits

	applyNonMinuteTrafficLocked(inst.trafficEpoch, lim, meta, connections, tsMS, iso, fullChain, finalProxy, ruleName)

	// Minute bucket：同分钟热路径（minuteSec == highWaterMinute）复用已格式化的 UTC 键，零墙钟调用与零全表扫描。
	// 当样本早于历史高水位时检测墙钟：无论回拨幅度是否超过窗口宽度，只要 highWaterMinute > nowMin 且样本处于合法当前/过去时间，
	// 立即回调高水位、激活回拨保护并一次性淘汰超前未来桶；回拨保护激活后，后续迟到的未来偏斜样本不再入桶或推高水位。
	clockCorrected := false
	windowAdvanced := false
	futureRejected := false

	if inst.hasHighWaterMinute && minuteSec == inst.highWaterMinute {
		// 热路径：保持高水位不变，直接写入对应分钟桶。
	} else if inst.hasHighWaterMinute && minuteSec < inst.highWaterMinute {
		var nowMin int64
		if !refNow.IsZero() {
			nowMin = refNow.UTC().Truncate(time.Minute).Unix()
		} else {
			nowMin = s.nowLocked().UTC().Truncate(time.Minute).Unix()
		}
		if inst.highWaterMinute > nowMin && minuteSec <= nowMin {
			inst.highWaterMinute = nowMin
			inst.hasPrunedWaterMin = false
			inst.rollbackGuardActive = true
			clockCorrected = true
		} else if inst.rollbackGuardActive && minuteSec > nowMin {
			futureRejected = true
		}
	} else {
		if inst.rollbackGuardActive {
			var nowMin int64
			if !refNow.IsZero() {
				nowMin = refNow.UTC().Truncate(time.Minute).Unix()
			} else {
				nowMin = s.nowLocked().UTC().Truncate(time.Minute).Unix()
			}
			if minuteSec > nowMin {
				futureRejected = true
			}
		}
		if !futureRejected {
			windowAdvanced = true
			inst.highWaterMinute = minuteSec
			inst.hasHighWaterMinute = true
		}
	}

	if futureRejected {
		return 0
	}

	var bucketGen uint64
	cutoffSec := inst.highWaterMinute - int64(s.maxMinutes)*60
	if minuteSec >= cutoffSec {
		var minuteKey string
		if inst.lastMinuteKey != "" && inst.lastMinuteUnix == minuteSec {
			minuteKey = inst.lastMinuteKey
		} else {
			minuteKey = normalize.ToMinuteKey(time.Unix(minuteSec, 0).UTC())
			inst.lastMinuteUnix = minuteSec
			inst.lastMinuteKey = minuteKey
		}
		mb := inst.minutes[minuteKey]
		isNewBucket := mb == nil
		if isNewBucket {
			gen := inst.nextMinuteGen
			if gen == 0 {
				gen = 1
			}
			inst.nextMinuteGen = gen + 1
			mb = &minuteBucket{gen: gen}
			inst.minutes[minuteKey] = mb
		}
		mb.upload += meta.Upload
		mb.download += meta.Download
		mb.lastUpdated = tsMS
		bucketGen = mb.gen
		if clockCorrected || (windowAdvanced && len(inst.minutes) > 1) || (isNewBucket && len(inst.minutes) > lim.maxMinuteBuckets) {
			s.pruneOldBucketsLocked(inst.trafficEpoch, inst.highWaterMinute)
			if cur := inst.minutes[minuteKey]; cur == nil || cur.gen != bucketGen {
				bucketGen = 0
			}
		}
	} else if clockCorrected {
		// 即使本样本仍早于回调后的新窗口下界，也立即淘汰超前未来桶，避免后续新样本触发容量上限时误删当前有效分钟。
		s.pruneOldBucketsLocked(inst.trafficEpoch, inst.highWaterMinute)
	}
	return bucketGen
}

// RecordCountryTraffic 将未刷盘的国家维度流量增量写入内存实时视图（受硬上限约束）。
func (s *Store) RecordCountryTraffic(instanceID string, loc *geoip.Location, upload, download, connections, tsMS int64) {
	if loc == nil || (upload <= 0 && download <= 0) {
		return
	}
	if connections < 0 {
		connections = 0
	}
	if tsMS <= 0 {
		tsMS = s.now().UTC().UnixMilli()
	}
	country := loc.Country
	if country == "" {
		country = "Unknown"
	}
	countryName := loc.CountryName
	if countryName == "" {
		countryName = country
	}
	continent := loc.Continent
	if continent == "" {
		continent = "Unknown"
	}
	iso := normalize.FormatCanonicalUTC(time.UnixMilli(tsMS))

	s.mu.Lock()
	defer s.mu.Unlock()
	inst := s.getOrCreateLocked(instanceID)
	cd := inst.countries[country]
	isNew := cd == nil
	if isNew {
		cd = &countryDelta{
			country:     country,
			countryName: countryName,
			continent:   continent,
		}
		inst.countries[country] = cd
	}
	cd.totalUpload += upload
	cd.totalDownload += download
	cd.totalConnections += connections
	cd.lastSeen = iso
	if isNew && len(inst.countries) > s.limits.maxCountries {
		evictMap(inst.countries, s.limits.maxCountries, func(v *countryDelta) int64 { return v.totalUpload + v.totalDownload })
	}
}

// ClearTraffic 清空实例的全部流量未刷盘增量（刷盘成功后调用）。
// 通过整体替换 trafficEpoch 实现 O(1) 隔离：被换下的旧 epoch 不再接收后续写入，
// 已通过 PinInstance 钉住该 epoch 的并发慢查询可在 Store 读锁保护下继续读取旧视图，
// 既不阻塞写路径，也不会因并发刷盘发生撕裂或被迫重试；同时延续单调递进的分钟桶代次计数器防止跨刷盘代次复用。
func (s *Store) ClearTraffic(instanceID string) {
	s.mu.Lock()
	if inst := s.byInstance[instanceID]; inst != nil {
		nextEpoch := newTrafficEpoch()
		if inst.trafficEpoch != nil && inst.trafficEpoch.nextMinuteGen > nextEpoch.nextMinuteGen {
			nextEpoch.nextMinuteGen = inst.trafficEpoch.nextMinuteGen
		}
		inst.trafficEpoch = nextEpoch
	}
	s.mu.Unlock()
	s.notifyCleared(instanceID)
}

// ClearCountries 清空实例的国家维度未刷盘增量并触发通知（O(1) 替换 countryEpoch 隔离已钉住读视图）。
func (s *Store) ClearCountries(instanceID string) {
	s.mu.Lock()
	if inst := s.byInstance[instanceID]; inst != nil {
		inst.countryEpoch = newCountryEpoch()
	}
	s.mu.Unlock()
	s.notifyCleared(instanceID)
}

// ClearInstance 清除指定实例的全部实时内存数据（实例删除或停用时调用）。
func (s *Store) ClearInstance(instanceID string) {
	s.mu.Lock()
	delete(s.byInstance, instanceID)
	s.mu.Unlock()
	s.notifyCleared(instanceID)
}

// InstanceView 为指定实例在 Store 读锁保护下的零拷贝只读视图，
// 仅允许在 WithInstanceRead 或 PinnedInstance.WithRead 回调内部使用，避免为查询深拷贝全量实时增量。
type InstanceView struct {
	inst *instanceDeltas
}

// PinnedInstance 表示与某次一致性读绑定的实例 epoch 句柄。
// PinInstance 在持有 Store 读锁时立即执行调用方的代数校验并抓取当前 epoch 指针（O(1)、零拷贝）：
//   - 在发生刷盘替换之前，所指向的仍是当前活动 epoch，会继续接收新的实时写入，因此任何读取都必须通过 WithRead 持有 Store 读锁，绝不可在锁外访问；
//   - 一旦并发刷盘调用 ClearTraffic/ClearCountries 将其换下，被换下的旧 epoch 不再被修改，
//     从而与该 SQLite WAL 读事务保持一致且无需重试。
type PinnedInstance struct {
	store *Store
	view  *instanceDeltas
}

// PinInstance 获取 Store 读锁并立即调用 verify（用于 seqlock 提交代核对）；
// 若 verify 返回 false 则立即释放读锁并返回 false，否则返回绑定当前 epoch 的零拷贝句柄。
func (s *Store) PinInstance(instanceID string, verify func() bool) (PinnedInstance, bool) {
	s.mu.RLock()
	if verify != nil && !verify() {
		s.mu.RUnlock()
		return PinnedInstance{}, false
	}
	var snap *instanceDeltas
	if inst := s.byInstance[instanceID]; inst != nil {
		snap = &instanceDeltas{
			trafficEpoch: inst.trafficEpoch,
			countryEpoch: inst.countryEpoch,
		}
	}
	s.mu.RUnlock()
	return PinnedInstance{store: s, view: snap}, true
}

// WithRead 在 Store 读锁保护下读取已钉住的实例 epoch 视图。
func (p *PinnedInstance) WithRead(fn func(v *InstanceView)) {
	if p == nil || p.store == nil || fn == nil {
		return
	}
	p.store.mu.RLock()
	defer p.store.mu.RUnlock()
	fn(&InstanceView{inst: p.view})
}

// WithInstanceRead 持有 Store 读锁并向回调提供指定实例的零拷贝只读视图；
// 同一次推送或复合查询可在单次读锁内完成所有维度合并，避免反复全量深拷贝与跨维度撕裂。
func (s *Store) WithInstanceRead(instanceID string, fn func(v *InstanceView)) {
	if fn == nil {
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	fn(&InstanceView{inst: s.byInstance[instanceID]})
}
