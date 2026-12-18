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
	lastMinuteUnix     int64
	lastMinuteKey      string
	highWaterMinute    int64
	hasHighWaterMinute bool
	lastPrunedWaterMin int64
	hasPrunedWaterMin  bool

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

// RecordTraffic 将一次未刷盘的连接增量写入内存实时视图，并对每个子 map 施加严格硬上限保护。
func (s *Store) RecordTraffic(instanceID string, meta TrafficMeta, connections int64, tsMS int64) {
	if meta.Upload <= 0 && meta.Download <= 0 {
		return
	}
	if connections < 0 {
		connections = 0
	}
	if tsMS <= 0 {
		tsMS = s.now().UTC().UnixMilli()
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

	// Summary
	inst.summary.upload += meta.Upload
	inst.summary.download += meta.Download
	inst.summary.connections += connections
	inst.summary.lastUpdated = tsMS

	// Minute bucket：同一分钟复用已格式化的 UTC 键，仅在保留窗口前移或新建桶触发容量上限时执行清理。
	var minuteKey string
	if inst.lastMinuteKey != "" && inst.lastMinuteUnix == minuteSec {
		minuteKey = inst.lastMinuteKey
	} else {
		minuteKey = normalize.ToMinuteKey(time.Unix(minuteSec, 0).UTC())
		inst.lastMinuteUnix = minuteSec
		inst.lastMinuteKey = minuteKey
	}
	clockCorrected := false
	if inst.hasHighWaterMinute {
		cutoffSec := inst.highWaterMinute - int64(s.maxMinutes)*60
		if minuteSec < cutoffSec {
			// 仅当样本即将被历史高水位窗口拒绝时检查当前墙钟：
			// 若高水位严格超前于当前墙钟，说明宿主机时钟从过快向回校正，将高水位回调至当前墙钟，
			// 允许校正后的真实采样进入对应分钟桶并一次性淘汰范围外（含未来偏斜）分钟桶；
			// 若高水位未超前于墙钟，则按乱序过期事件拒绝。
			nowMin := s.nowLocked().UTC().Truncate(time.Minute).Unix()
			if inst.highWaterMinute > nowMin {
				if minuteSec > nowMin {
					inst.highWaterMinute = minuteSec
				} else {
					inst.highWaterMinute = nowMin
				}
				inst.hasPrunedWaterMin = false
				clockCorrected = true
			}
		}
	}
	windowAdvanced := !inst.hasHighWaterMinute || minuteSec > inst.highWaterMinute
	if windowAdvanced {
		inst.highWaterMinute = minuteSec
		inst.hasHighWaterMinute = true
	}
	cutoffSec := inst.highWaterMinute - int64(s.maxMinutes)*60
	if minuteSec >= cutoffSec {
		mb := inst.minutes[minuteKey]
		isNewBucket := mb == nil
		if isNewBucket {
			mb = &minuteBucket{}
			inst.minutes[minuteKey] = mb
		}
		mb.upload += meta.Upload
		mb.download += meta.Download
		mb.lastUpdated = tsMS
		if clockCorrected || (windowAdvanced && len(inst.minutes) > 1) || (isNewBucket && len(inst.minutes) > lim.maxMinuteBuckets) {
			s.pruneOldBucketsLocked(inst.trafficEpoch, inst.highWaterMinute)
		}
	} else if clockCorrected {
		// 即使本样本仍早于回调后的新窗口下界，也立即淘汰超前未来桶，避免后续新样本触发容量上限时误删当前有效分钟。
		s.pruneOldBucketsLocked(inst.trafficEpoch, inst.highWaterMinute)
	}

	// Domain
	weight := meta.Upload + meta.Download
	if meta.Domain != "" {
		dd := inst.domains[meta.Domain]
		isNew := dd == nil
		if isNew {
			dd = &domainDelta{domain: meta.Domain}
			inst.domains[meta.Domain] = dd
		}
		dd.totalUpload += meta.Upload
		dd.totalDownload += meta.Download
		dd.totalConnections += connections
		dd.lastSeen = iso
		dd.ips.add(meta.IP, weight, lim.maxNestedSetEntries)
		dd.rules.add(ruleName, weight, lim.maxNestedSetEntries)
		dd.chains.add(fullChain, weight, lim.maxNestedSetEntries)
		if isNew && len(inst.domains) > lim.maxDomains {
			evictMap(inst.domains, lim.maxDomains, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
		}
	}

	// IP
	if meta.IP != "" {
		id := inst.ips[meta.IP]
		isNew := id == nil
		if isNew {
			id = &ipDelta{ip: meta.IP}
			inst.ips[meta.IP] = id
		}
		id.totalUpload += meta.Upload
		id.totalDownload += meta.Download
		id.totalConnections += connections
		id.lastSeen = iso
		id.domains.add(meta.Domain, weight, lim.maxNestedSetEntries)
		id.chains.add(fullChain, weight, lim.maxNestedSetEntries)
		id.rules.add(ruleName, weight, lim.maxNestedSetEntries)
		if isNew && len(inst.ips) > lim.maxIPs {
			evictMap(inst.ips, lim.maxIPs, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
		}
	}

	// Proxy
	pd := inst.proxies[fullChain]
	isNewProxy := pd == nil
	if isNewProxy {
		pd = &proxyDelta{chain: fullChain}
		inst.proxies[fullChain] = pd
	}
	pd.totalUpload += meta.Upload
	pd.totalDownload += meta.Download
	pd.totalConnections += connections
	pd.lastSeen = iso
	if isNewProxy && len(inst.proxies) > lim.maxProxies {
		evictMap(inst.proxies, lim.maxProxies, func(v *proxyDelta) int64 { return v.totalUpload + v.totalDownload })
	}

	// Rule & RuleChain
	if ruleName != "" {
		rd := inst.rules[ruleName]
		isNewRule := rd == nil
		if isNewRule {
			rd = &ruleDelta{rule: ruleName}
			inst.rules[ruleName] = rd
		}
		rd.finalProxy = finalProxy
		rd.totalUpload += meta.Upload
		rd.totalDownload += meta.Download
		rd.totalConnections += connections
		rd.lastSeen = iso
		if isNewRule && len(inst.rules) > lim.maxRules {
			evictMap(inst.rules, lim.maxRules, func(v *ruleDelta) int64 { return v.totalUpload + v.totalDownload })
		}

		rcKey := ruleName + "\x00" + fullChain
		rcd := inst.ruleChains[rcKey]
		isNewRC := rcd == nil
		if isNewRC {
			rcd = &ruleChainDelta{rule: ruleName, chain: fullChain}
			inst.ruleChains[rcKey] = rcd
		}
		rcd.totalUpload += meta.Upload
		rcd.totalDownload += meta.Download
		rcd.totalConnections += connections
		rcd.lastSeen = iso
		if isNewRC && len(inst.ruleChains) > lim.maxRuleChains {
			evictMap(inst.ruleChains, lim.maxRuleChains, func(v *ruleChainDelta) int64 { return v.totalUpload + v.totalDownload })
		}
	}

	// Device & Device × Domain / IP
	if meta.SourceIP != "" {
		dev := inst.devices[meta.SourceIP]
		isNewDev := dev == nil
		if isNewDev {
			dev = &deviceDelta{sourceIP: meta.SourceIP}
			inst.devices[meta.SourceIP] = dev
		}
		dev.totalUpload += meta.Upload
		dev.totalDownload += meta.Download
		dev.totalConnections += connections
		dev.lastSeen = iso
		if isNewDev && len(inst.devices) > lim.maxDeviceSources {
			evictMap(inst.devices, lim.maxDeviceSources, func(v *deviceDelta) int64 { return v.totalUpload + v.totalDownload })
		}

		if meta.Domain != "" {
			sub := inst.deviceDomains[meta.SourceIP]
			isNewOuter := sub == nil
			if isNewOuter {
				sub = make(map[string]*domainDelta)
				inst.deviceDomains[meta.SourceIP] = sub
			}
			dd := sub[meta.Domain]
			isNewInner := dd == nil
			if isNewInner {
				dd = &domainDelta{domain: meta.Domain}
				sub[meta.Domain] = dd
				inst.totalDeviceDomains++
			}
			dd.totalUpload += meta.Upload
			dd.totalDownload += meta.Download
			dd.totalConnections += connections
			dd.lastSeen = iso
			dd.ips.add(meta.IP, weight, lim.maxNestedSetEntries)
			dd.rules.add(ruleName, weight, lim.maxNestedSetEntries)
			dd.chains.add(fullChain, weight, lim.maxNestedSetEntries)

			if isNewOuter && len(inst.deviceDomains) > lim.maxDeviceSources {
				removed := evictOuterMap(inst.deviceDomains, lim.maxDeviceSources, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
				inst.totalDeviceDomains -= removed
				if inst.totalDeviceDomains < 0 {
					inst.totalDeviceDomains = 0
				}
			}
			if isNewInner && len(sub) > lim.maxDeviceDetailEntries {
				removed := evictMap(sub, lim.maxDeviceDetailEntries, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
				inst.totalDeviceDomains -= removed
				if inst.totalDeviceDomains < 0 {
					inst.totalDeviceDomains = 0
				}
			}
			if isNewInner && inst.totalDeviceDomains > lim.maxTotalDeviceDetails {
				inst.totalDeviceDomains = evictGlobalNestedMap(inst.deviceDomains, lim.maxTotalDeviceDetails, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
			}
		}

		if meta.IP != "" {
			sub := inst.deviceIPs[meta.SourceIP]
			isNewOuter := sub == nil
			if isNewOuter {
				sub = make(map[string]*ipDelta)
				inst.deviceIPs[meta.SourceIP] = sub
			}
			id := sub[meta.IP]
			isNewInner := id == nil
			if isNewInner {
				id = &ipDelta{ip: meta.IP}
				sub[meta.IP] = id
				inst.totalDeviceIPs++
			}
			id.totalUpload += meta.Upload
			id.totalDownload += meta.Download
			id.totalConnections += connections
			id.lastSeen = iso
			id.domains.add(meta.Domain, weight, lim.maxNestedSetEntries)
			id.chains.add(fullChain, weight, lim.maxNestedSetEntries)
			id.rules.add(ruleName, weight, lim.maxNestedSetEntries)

			if isNewOuter && len(inst.deviceIPs) > lim.maxDeviceSources {
				removed := evictOuterMap(inst.deviceIPs, lim.maxDeviceSources, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
				inst.totalDeviceIPs -= removed
				if inst.totalDeviceIPs < 0 {
					inst.totalDeviceIPs = 0
				}
			}
			if isNewInner && len(sub) > lim.maxDeviceDetailEntries {
				removed := evictMap(sub, lim.maxDeviceDetailEntries, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
				inst.totalDeviceIPs -= removed
				if inst.totalDeviceIPs < 0 {
					inst.totalDeviceIPs = 0
				}
			}
			if isNewInner && inst.totalDeviceIPs > lim.maxTotalDeviceDetails {
				inst.totalDeviceIPs = evictGlobalNestedMap(inst.deviceIPs, lim.maxTotalDeviceDetails, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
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
// 既不阻塞写路径，也不会因并发刷盘发生撕裂或被迫重试。
func (s *Store) ClearTraffic(instanceID string) {
	s.mu.Lock()
	if inst := s.byInstance[instanceID]; inst != nil {
		inst.trafficEpoch = newTrafficEpoch()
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

// TrafficDelta 表示一条用于批量同步扣减实时增量的流量记录。
type TrafficDelta struct {
	Meta        TrafficMeta
	Connections int64
	TimestampMS int64
}

func subClamp(cur, delta int64) int64 {
	v := cur - delta
	if v < 0 {
		return 0
	}
	return v
}

// SubtractTrafficBatch 在单次写锁内批量扣减因缓冲触发硬上限而被丢弃的流量增量，
// 保证实时摘要与各维度视图始终与待刷盘缓冲及最终落库数据保持一致。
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

		if d.TimestampMS > 0 {
			minuteKey := normalize.ToMinuteKey(time.UnixMilli(d.TimestampMS).UTC())
			if mb := inst.minutes[minuteKey]; mb != nil {
				mb.upload = subClamp(mb.upload, meta.Upload)
				mb.download = subClamp(mb.download, meta.Download)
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
