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

func applyNonMinuteTrafficLocked(
	epoch *trafficEpoch,
	lim storeLimits,
	meta TrafficMeta,
	connections int64,
	tsMS int64,
	iso string,
	fullChain string,
	finalProxy string,
	ruleName string,
) {
	// Summary
	epoch.summary.upload += meta.Upload
	epoch.summary.download += meta.Download
	epoch.summary.connections += connections
	if tsMS > epoch.summary.lastUpdated {
		epoch.summary.lastUpdated = tsMS
	}

	// Domain
	weight := meta.Upload + meta.Download
	if meta.Domain != "" {
		dd := epoch.domains[meta.Domain]
		isNew := dd == nil
		if isNew {
			dd = &domainDelta{domain: meta.Domain}
			epoch.domains[meta.Domain] = dd
		}
		dd.totalUpload += meta.Upload
		dd.totalDownload += meta.Download
		dd.totalConnections += connections
		if iso > dd.lastSeen {
			dd.lastSeen = iso
		}
		dd.ips.add(meta.IP, weight, lim.maxNestedSetEntries)
		dd.rules.add(ruleName, weight, lim.maxNestedSetEntries)
		dd.chains.add(fullChain, weight, lim.maxNestedSetEntries)
		if isNew && len(epoch.domains) > lim.maxDomains {
			evictMap(epoch.domains, lim.maxDomains, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
		}
	}

	// IP
	if meta.IP != "" {
		id := epoch.ips[meta.IP]
		isNew := id == nil
		if isNew {
			id = &ipDelta{ip: meta.IP}
			epoch.ips[meta.IP] = id
		}
		id.totalUpload += meta.Upload
		id.totalDownload += meta.Download
		id.totalConnections += connections
		if iso > id.lastSeen {
			id.lastSeen = iso
		}
		id.domains.add(meta.Domain, weight, lim.maxNestedSetEntries)
		id.chains.add(fullChain, weight, lim.maxNestedSetEntries)
		id.rules.add(ruleName, weight, lim.maxNestedSetEntries)
		if isNew && len(epoch.ips) > lim.maxIPs {
			evictMap(epoch.ips, lim.maxIPs, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
		}
	}

	// Proxy
	pd := epoch.proxies[fullChain]
	isNewProxy := pd == nil
	if isNewProxy {
		pd = &proxyDelta{chain: fullChain}
		epoch.proxies[fullChain] = pd
	}
	pd.totalUpload += meta.Upload
	pd.totalDownload += meta.Download
	pd.totalConnections += connections
	if iso > pd.lastSeen {
		pd.lastSeen = iso
	}
	if isNewProxy && len(epoch.proxies) > lim.maxProxies {
		evictMap(epoch.proxies, lim.maxProxies, func(v *proxyDelta) int64 { return v.totalUpload + v.totalDownload })
	}

	// Rule & RuleChain
	if ruleName != "" {
		rd := epoch.rules[ruleName]
		isNewRule := rd == nil
		if isNewRule {
			rd = &ruleDelta{rule: ruleName}
			epoch.rules[ruleName] = rd
		}
		rd.finalProxy = finalProxy
		rd.totalUpload += meta.Upload
		rd.totalDownload += meta.Download
		rd.totalConnections += connections
		if iso > rd.lastSeen {
			rd.lastSeen = iso
		}
		if isNewRule && len(epoch.rules) > lim.maxRules {
			evictMap(epoch.rules, lim.maxRules, func(v *ruleDelta) int64 { return v.totalUpload + v.totalDownload })
		}

		rcKey := ruleName + "\x00" + fullChain
		rcd := epoch.ruleChains[rcKey]
		isNewRC := rcd == nil
		if isNewRC {
			rcd = &ruleChainDelta{rule: ruleName, chain: fullChain}
			epoch.ruleChains[rcKey] = rcd
		}
		rcd.totalUpload += meta.Upload
		rcd.totalDownload += meta.Download
		rcd.totalConnections += connections
		if iso > rcd.lastSeen {
			rcd.lastSeen = iso
		}
		if isNewRC && len(epoch.ruleChains) > lim.maxRuleChains {
			evictMap(epoch.ruleChains, lim.maxRuleChains, func(v *ruleChainDelta) int64 { return v.totalUpload + v.totalDownload })
		}
	}

	// Device & Device × Domain / IP
	if meta.SourceIP != "" {
		dev := epoch.devices[meta.SourceIP]
		isNewDev := dev == nil
		if isNewDev {
			dev = &deviceDelta{sourceIP: meta.SourceIP}
			epoch.devices[meta.SourceIP] = dev
		}
		dev.totalUpload += meta.Upload
		dev.totalDownload += meta.Download
		dev.totalConnections += connections
		if iso > dev.lastSeen {
			dev.lastSeen = iso
		}
		if isNewDev && len(epoch.devices) > lim.maxDeviceSources {
			evictMap(epoch.devices, lim.maxDeviceSources, func(v *deviceDelta) int64 { return v.totalUpload + v.totalDownload })
		}

		if meta.Domain != "" {
			sub := epoch.deviceDomains[meta.SourceIP]
			isNewOuter := sub == nil
			if isNewOuter {
				sub = make(map[string]*domainDelta)
				epoch.deviceDomains[meta.SourceIP] = sub
			}
			dd := sub[meta.Domain]
			isNewInner := dd == nil
			if isNewInner {
				dd = &domainDelta{domain: meta.Domain}
				sub[meta.Domain] = dd
				epoch.totalDeviceDomains++
			}
			dd.totalUpload += meta.Upload
			dd.totalDownload += meta.Download
			dd.totalConnections += connections
			if iso > dd.lastSeen {
				dd.lastSeen = iso
			}
			dd.ips.add(meta.IP, weight, lim.maxNestedSetEntries)
			dd.rules.add(ruleName, weight, lim.maxNestedSetEntries)
			dd.chains.add(fullChain, weight, lim.maxNestedSetEntries)

			if isNewOuter && len(epoch.deviceDomains) > lim.maxDeviceSources {
				removed := evictOuterMap(epoch.deviceDomains, lim.maxDeviceSources, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
				epoch.totalDeviceDomains -= removed
				if epoch.totalDeviceDomains < 0 {
					epoch.totalDeviceDomains = 0
				}
			}
			if isNewInner && len(sub) > lim.maxDeviceDetailEntries {
				removed := evictMap(sub, lim.maxDeviceDetailEntries, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
				epoch.totalDeviceDomains -= removed
				if epoch.totalDeviceDomains < 0 {
					epoch.totalDeviceDomains = 0
				}
			}
			if isNewInner && epoch.totalDeviceDomains > lim.maxTotalDeviceDetails {
				epoch.totalDeviceDomains = evictGlobalNestedMap(epoch.deviceDomains, lim.maxTotalDeviceDetails, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
			}
		}

		if meta.IP != "" {
			sub := epoch.deviceIPs[meta.SourceIP]
			isNewOuter := sub == nil
			if isNewOuter {
				sub = make(map[string]*ipDelta)
				epoch.deviceIPs[meta.SourceIP] = sub
			}
			id := sub[meta.IP]
			isNewInner := id == nil
			if isNewInner {
				id = &ipDelta{ip: meta.IP}
				sub[meta.IP] = id
				epoch.totalDeviceIPs++
			}
			id.totalUpload += meta.Upload
			id.totalDownload += meta.Download
			id.totalConnections += connections
			if iso > id.lastSeen {
				id.lastSeen = iso
			}
			id.domains.add(meta.Domain, weight, lim.maxNestedSetEntries)
			id.chains.add(fullChain, weight, lim.maxNestedSetEntries)
			id.rules.add(ruleName, weight, lim.maxNestedSetEntries)

			if isNewOuter && len(epoch.deviceIPs) > lim.maxDeviceSources {
				removed := evictOuterMap(epoch.deviceIPs, lim.maxDeviceSources, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
				epoch.totalDeviceIPs -= removed
				if epoch.totalDeviceIPs < 0 {
					epoch.totalDeviceIPs = 0
				}
			}
			if isNewInner && len(sub) > lim.maxDeviceDetailEntries {
				removed := evictMap(sub, lim.maxDeviceDetailEntries, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
				epoch.totalDeviceIPs -= removed
				if epoch.totalDeviceIPs < 0 {
					epoch.totalDeviceIPs = 0
				}
			}
			if isNewInner && epoch.totalDeviceIPs > lim.maxTotalDeviceDetails {
				epoch.totalDeviceIPs = evictGlobalNestedMap(epoch.deviceIPs, lim.maxTotalDeviceDetails, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
			}
		}
	}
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

// ReplaceTraffic 在单次写锁内以全新 trafficEpoch 原子替换指定实例的实时流量增量，并按与顺序无关的两阶段窗口规则
// 重放刷盘期间剩余的待落库增量：
//   - 所有正增量均无损计入 summary 与各维度表；
//   - 分钟桶仅承接在替换前 prevEpoch 中仍处于存活代次（prevMB.gen == d.MinuteBucketGen）的有效分钟份额
//     （MinuteUpload/MinuteDownload），且不晚于参考时刻 refNow 并落于最新有效窗口内，
//     避免旧代已排除贡献或同键跨代合并后的历史部分被重新灌回新桶；
//   - 返回与 deltas 一一对应的存活分钟桶新代次切片（0 表示未落入存活分钟桶），供调用方同步缓冲归属代次。
func (s *Store) ReplaceTraffic(instanceID string, deltas []TrafficDelta, refNow time.Time) []uint64 {
	if len(deltas) == 0 {
		s.ClearTraffic(instanceID)
		return nil
	}

	type preparedDelta struct {
		valid      bool
		meta       TrafficMeta
		conns      int64
		tsMS       int64
		iso        string
		minuteSec  int64
		minuteKey  string
		minuteGen  uint64
		minuteUp   int64
		minuteDown int64
		fullChain  string
		finalProxy string
		ruleName   string
	}

	fallbackNow := refNow
	if fallbackNow.IsZero() {
		fallbackNow = s.now()
	}
	fallbackNowUTC := fallbackNow.UTC()
	fallbackNowMS := fallbackNowUTC.UnixMilli()

	prepped := make([]preparedDelta, len(deltas))
	for i, d := range deltas {
		if d.Meta.Upload <= 0 && d.Meta.Download <= 0 {
			continue
		}
		conns := d.Connections
		if conns < 0 {
			conns = 0
		}
		tsMS := d.TimestampMS
		if tsMS <= 0 {
			tsMS = fallbackNowMS
		}
		t := time.UnixMilli(tsMS).UTC()
		minTime := t.Truncate(time.Minute)
		chains := normalize.NormalizeChains(d.Meta.Chains)
		prepped[i] = preparedDelta{
			valid:      true,
			meta:       d.Meta,
			conns:      conns,
			tsMS:       tsMS,
			iso:        normalize.FormatCanonicalUTC(t),
			minuteSec:  minTime.Unix(),
			minuteKey:  normalize.ToMinuteKey(minTime),
			minuteGen:  d.MinuteBucketGen,
			minuteUp:   d.MinuteUpload,
			minuteDown: d.MinuteDownload,
			fullChain:  normalize.FullChain(chains, "DIRECT"),
			finalProxy: normalize.FinalProxy(chains),
			ruleName: normalize.BuildRuleName(normalize.RuleNameInput{
				Rule:        d.Meta.Rule,
				RulePayload: d.Meta.RulePayload,
				Chains:      chains,
			}),
		}
	}

	assignedGens := make([]uint64, len(deltas))

	s.mu.Lock()
	inst := s.byInstance[instanceID]
	var prevEpoch *trafficEpoch
	prevRollbackActive := false
	if inst != nil {
		prevEpoch = inst.trafficEpoch
		if prevEpoch != nil {
			prevRollbackActive = prevEpoch.rollbackGuardActive
		}
	}

	nowMin := fallbackNowUTC.Truncate(time.Minute).Unix()
	if refNow.IsZero() {
		nowMin = s.nowLocked().UTC().Truncate(time.Minute).Unix()
	}

	enforceFutureCap := !refNow.IsZero() || prevRollbackActive
	if !enforceFutureCap {
		hasLE := false
		hasGT := false
		for i := range prepped {
			if !prepped[i].valid {
				continue
			}
			if prepped[i].minuteSec <= nowMin {
				hasLE = true
			} else {
				hasGT = true
			}
			if hasLE && hasGT {
				enforceFutureCap = true
				break
			}
		}
	}

	nextEpoch := newTrafficEpoch()
	if prevEpoch != nil && prevEpoch.nextMinuteGen > nextEpoch.nextMinuteGen {
		nextEpoch.nextMinuteGen = prevEpoch.nextMinuteGen
	}
	lim := s.limits

	eligible := make([]bool, len(deltas))
	var (
		hasEligible bool
		maxValidMin int64
		sawFuture   bool
	)
	for i := range prepped {
		p := &prepped[i]
		if !p.valid {
			continue
		}
		applyNonMinuteTrafficLocked(nextEpoch, lim, p.meta, p.conns, p.tsMS, p.iso, p.fullChain, p.finalProxy, p.ruleName)
		if p.minuteGen == 0 || (p.minuteUp <= 0 && p.minuteDown <= 0) {
			continue
		}
		if prevEpoch == nil {
			continue
		}
		prevMB := prevEpoch.minutes[p.minuteKey]
		if prevMB == nil || prevMB.gen != p.minuteGen {
			continue
		}
		if enforceFutureCap && p.minuteSec > nowMin {
			sawFuture = true
			continue
		}
		eligible[i] = true
		if !hasEligible || p.minuteSec > maxValidMin {
			maxValidMin = p.minuteSec
			hasEligible = true
		}
	}

	nextEpoch.rollbackGuardActive = prevRollbackActive || sawFuture
	if hasEligible {
		nextEpoch.highWaterMinute = maxValidMin
		nextEpoch.hasHighWaterMinute = true
		nextEpoch.lastPrunedWaterMin = maxValidMin
		nextEpoch.hasPrunedWaterMin = true

		cutoffSec := maxValidMin - int64(s.maxMinutes)*60
		entryMinuteKeys := make([]string, len(deltas))
		for i := range prepped {
			if !eligible[i] {
				continue
			}
			p := &prepped[i]
			if p.minuteSec < cutoffSec {
				continue
			}
			mk := p.minuteKey
			nextEpoch.lastMinuteUnix = p.minuteSec
			nextEpoch.lastMinuteKey = mk
			mb := nextEpoch.minutes[mk]
			if mb == nil {
				gen := nextEpoch.nextMinuteGen
				if gen == 0 {
					gen = 1
				}
				nextEpoch.nextMinuteGen = gen + 1
				mb = &minuteBucket{gen: gen}
				nextEpoch.minutes[mk] = mb
			}
			mb.upload += p.minuteUp
			mb.download += p.minuteDown
			if p.tsMS > mb.lastUpdated {
				mb.lastUpdated = p.tsMS
			}
			entryMinuteKeys[i] = mk
		}
		if len(nextEpoch.minutes) > lim.maxMinuteBuckets {
			evictOldestMinuteBuckets(nextEpoch.minutes, lim.maxMinuteBuckets)
		}
		for i, mk := range entryMinuteKeys {
			if mk == "" {
				continue
			}
			if mb := nextEpoch.minutes[mk]; mb != nil {
				assignedGens[i] = mb.gen
			}
		}
	}

	if inst == nil {
		inst = s.getOrCreateLocked(instanceID)
	}
	inst.trafficEpoch = nextEpoch
	s.mu.Unlock()

	s.notifyCleared(instanceID)
	return assignedGens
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

// TrafficDelta 表示一条用于刷盘重放或硬上限裁剪扣减的流量记录。
// Meta 携带汇总与各维度的完整字节量；MinuteBucketGen/MinuteUpload/MinuteDownload 严格记录
// 该记录当前归属的存活分钟桶代次及有效分钟份额（0 表示未归属任何存活分钟桶，不触碰当前分钟桶）。
type TrafficDelta struct {
	Meta            TrafficMeta
	Connections     int64
	TimestampMS     int64
	MinuteBucketGen uint64
	MinuteUpload    int64
	MinuteDownload  int64
}

func subClamp(cur, delta int64) int64 {
	v := cur - delta
	if v < 0 {
		return 0
	}
	return v
}

// SubtractTrafficBatch 在单次写锁内批量扣减因缓冲触发硬上限而被丢弃的流量增量，
// 保证实时摘要与各维度视图始终与待刷盘缓冲及最终落库数据保持一致；
// 分钟桶仅在代次严格匹配（mb.gen == d.MinuteBucketGen）时按对应有效分钟份额扣减。
func (s *Store) SubtractTrafficBatch(instanceID string, deltas []TrafficDelta) {
	if len(deltas) == 0 {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	inst := s.byInstance[instanceID]
	if inst == nil {
		return
	}

	for _, d := range deltas {
		meta := d.Meta
		if meta.Upload <= 0 && meta.Download <= 0 {
			continue
		}
		conns := d.Connections
		if conns < 0 {
			conns = 0
		}

		inst.summary.upload = subClamp(inst.summary.upload, meta.Upload)
		inst.summary.download = subClamp(inst.summary.download, meta.Download)
		inst.summary.connections = subClamp(inst.summary.connections, conns)

		if d.TimestampMS > 0 && d.MinuteBucketGen != 0 && (d.MinuteUpload > 0 || d.MinuteDownload > 0) {
			minuteKey := normalize.ToMinuteKey(time.UnixMilli(d.TimestampMS).UTC())
			if mb := inst.minutes[minuteKey]; mb != nil && mb.gen == d.MinuteBucketGen {
				mb.upload = subClamp(mb.upload, d.MinuteUpload)
				mb.download = subClamp(mb.download, d.MinuteDownload)
				if mb.upload == 0 && mb.download == 0 {
					delete(inst.minutes, minuteKey)
				}
			}
		}

		chains := normalize.NormalizeChains(meta.Chains)
		fullChain := normalize.FullChain(chains, "DIRECT")
		ruleName := normalize.BuildRuleName(normalize.RuleNameInput{
			Rule:        meta.Rule,
			RulePayload: meta.RulePayload,
			Chains:      chains,
		})

		weight := meta.Upload + meta.Download
		if meta.Domain != "" {
			if dd := inst.domains[meta.Domain]; dd != nil {
				dd.totalUpload = subClamp(dd.totalUpload, meta.Upload)
				dd.totalDownload = subClamp(dd.totalDownload, meta.Download)
				dd.totalConnections = subClamp(dd.totalConnections, conns)
				dd.ips.sub(meta.IP, weight)
				dd.rules.sub(ruleName, weight)
				dd.chains.sub(fullChain, weight)
				if dd.totalUpload == 0 && dd.totalDownload == 0 {
					delete(inst.domains, meta.Domain)
				}
			}
		}

		if meta.IP != "" {
			if id := inst.ips[meta.IP]; id != nil {
				id.totalUpload = subClamp(id.totalUpload, meta.Upload)
				id.totalDownload = subClamp(id.totalDownload, meta.Download)
				id.totalConnections = subClamp(id.totalConnections, conns)
				id.domains.sub(meta.Domain, weight)
				id.chains.sub(fullChain, weight)
				id.rules.sub(ruleName, weight)
				if id.totalUpload == 0 && id.totalDownload == 0 {
					delete(inst.ips, meta.IP)
				}
			}
		}

		if pd := inst.proxies[fullChain]; pd != nil {
			pd.totalUpload = subClamp(pd.totalUpload, meta.Upload)
			pd.totalDownload = subClamp(pd.totalDownload, meta.Download)
			pd.totalConnections = subClamp(pd.totalConnections, conns)
			if pd.totalUpload == 0 && pd.totalDownload == 0 {
				delete(inst.proxies, fullChain)
			}
		}

		if ruleName != "" {
			if rd := inst.rules[ruleName]; rd != nil {
				rd.totalUpload = subClamp(rd.totalUpload, meta.Upload)
				rd.totalDownload = subClamp(rd.totalDownload, meta.Download)
				rd.totalConnections = subClamp(rd.totalConnections, conns)
				if rd.totalUpload == 0 && rd.totalDownload == 0 {
					delete(inst.rules, ruleName)
				}
			}
			rcKey := ruleName + "\x00" + fullChain
			if rcd := inst.ruleChains[rcKey]; rcd != nil {
				rcd.totalUpload = subClamp(rcd.totalUpload, meta.Upload)
				rcd.totalDownload = subClamp(rcd.totalDownload, meta.Download)
				rcd.totalConnections = subClamp(rcd.totalConnections, conns)
				if rcd.totalUpload == 0 && rcd.totalDownload == 0 {
					delete(inst.ruleChains, rcKey)
				}
			}
		}

		if meta.SourceIP != "" {
			if dev := inst.devices[meta.SourceIP]; dev != nil {
				dev.totalUpload = subClamp(dev.totalUpload, meta.Upload)
				dev.totalDownload = subClamp(dev.totalDownload, meta.Download)
				dev.totalConnections = subClamp(dev.totalConnections, conns)
				if dev.totalUpload == 0 && dev.totalDownload == 0 {
					delete(inst.devices, meta.SourceIP)
				}
			}
			if meta.Domain != "" {
				if sub := inst.deviceDomains[meta.SourceIP]; sub != nil {
					if dd := sub[meta.Domain]; dd != nil {
						dd.totalUpload = subClamp(dd.totalUpload, meta.Upload)
						dd.totalDownload = subClamp(dd.totalDownload, meta.Download)
						dd.totalConnections = subClamp(dd.totalConnections, conns)
						dd.ips.sub(meta.IP, weight)
						dd.rules.sub(ruleName, weight)
						dd.chains.sub(fullChain, weight)
						if dd.totalUpload == 0 && dd.totalDownload == 0 {
							delete(sub, meta.Domain)
							if inst.totalDeviceDomains > 0 {
								inst.totalDeviceDomains--
							}
							if len(sub) == 0 {
								delete(inst.deviceDomains, meta.SourceIP)
							}
						}
					}
				}
			}
			if meta.IP != "" {
				if sub := inst.deviceIPs[meta.SourceIP]; sub != nil {
					if id := sub[meta.IP]; id != nil {
						id.totalUpload = subClamp(id.totalUpload, meta.Upload)
						id.totalDownload = subClamp(id.totalDownload, meta.Download)
						id.totalConnections = subClamp(id.totalConnections, conns)
						id.domains.sub(meta.Domain, weight)
						id.chains.sub(fullChain, weight)
						id.rules.sub(ruleName, weight)
						if id.totalUpload == 0 && id.totalDownload == 0 {
							delete(sub, meta.IP)
							if inst.totalDeviceIPs > 0 {
								inst.totalDeviceIPs--
							}
							if len(sub) == 0 {
								delete(inst.deviceIPs, meta.SourceIP)
							}
						}
					}
				}
			}
		}
	}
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
