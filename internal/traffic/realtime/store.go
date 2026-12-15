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
	ips              map[string]int64
	rules            map[string]int64
	chains           map[string]int64
}

type ipDelta struct {
	ip               string
	totalUpload      int64
	totalDownload    int64
	totalConnections int64
	lastSeen         string
	domains          map[string]int64
	chains           map[string]int64
	rules            map[string]int64
}

type trafficEpoch struct {
	summary            summaryDelta
	minutes            map[string]*minuteBucket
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
		byInstance: make(map[string]*instanceDeltas),
		listeners:  make(map[uint64]func(string)),
	}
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
		tsMS = time.Now().UTC().UnixMilli()
	}
	t := time.UnixMilli(tsMS).UTC()
	iso := t.Format(time.RFC3339Nano)
	minuteKey := normalize.ToMinuteKey(t)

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

	// Minute bucket
	mb := inst.minutes[minuteKey]
	if mb == nil {
		mb = &minuteBucket{}
		inst.minutes[minuteKey] = mb
	}
	mb.upload += meta.Upload
	mb.download += meta.Download
	mb.lastUpdated = tsMS
	s.pruneOldBucketsLocked(inst.minutes, tsMS)

	// Domain
	weight := meta.Upload + meta.Download
	if meta.Domain != "" {
		dd := inst.domains[meta.Domain]
		isNew := dd == nil
		if isNew {
			dd = &domainDelta{
				domain: meta.Domain,
				ips:    make(map[string]int64),
				rules:  make(map[string]int64),
				chains: make(map[string]int64),
			}
			inst.domains[meta.Domain] = dd
		}
		dd.totalUpload += meta.Upload
		dd.totalDownload += meta.Download
		dd.totalConnections += connections
		dd.lastSeen = iso
		addCappedRefSet(dd.ips, meta.IP, weight, lim.maxNestedSetEntries)
		addCappedRefSet(dd.rules, ruleName, weight, lim.maxNestedSetEntries)
		addCappedRefSet(dd.chains, fullChain, weight, lim.maxNestedSetEntries)
		if isNew && len(inst.domains) > lim.maxDomains {
			evictMap(inst.domains, lim.maxDomains, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
		}
	}

	// IP
	if meta.IP != "" {
		id := inst.ips[meta.IP]
		isNew := id == nil
		if isNew {
			id = &ipDelta{
				ip:      meta.IP,
				domains: make(map[string]int64),
				chains:  make(map[string]int64),
				rules:   make(map[string]int64),
			}
			inst.ips[meta.IP] = id
		}
		id.totalUpload += meta.Upload
		id.totalDownload += meta.Download
		id.totalConnections += connections
		id.lastSeen = iso
		addCappedRefSet(id.domains, meta.Domain, weight, lim.maxNestedSetEntries)
		addCappedRefSet(id.chains, fullChain, weight, lim.maxNestedSetEntries)
		addCappedRefSet(id.rules, ruleName, weight, lim.maxNestedSetEntries)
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
				dd = &domainDelta{
					domain: meta.Domain,
					ips:    make(map[string]int64),
					rules:  make(map[string]int64),
					chains: make(map[string]int64),
				}
				sub[meta.Domain] = dd
				inst.totalDeviceDomains++
			}
			dd.totalUpload += meta.Upload
			dd.totalDownload += meta.Download
			dd.totalConnections += connections
			dd.lastSeen = iso
			addCappedRefSet(dd.ips, meta.IP, weight, lim.maxNestedSetEntries)
			addCappedRefSet(dd.rules, ruleName, weight, lim.maxNestedSetEntries)
			addCappedRefSet(dd.chains, fullChain, weight, lim.maxNestedSetEntries)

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
				id = &ipDelta{
					ip:      meta.IP,
					domains: make(map[string]int64),
					chains:  make(map[string]int64),
					rules:   make(map[string]int64),
				}
				sub[meta.IP] = id
				inst.totalDeviceIPs++
			}
			id.totalUpload += meta.Upload
			id.totalDownload += meta.Download
			id.totalConnections += connections
			id.lastSeen = iso
			addCappedRefSet(id.domains, meta.Domain, weight, lim.maxNestedSetEntries)
			addCappedRefSet(id.chains, fullChain, weight, lim.maxNestedSetEntries)
			addCappedRefSet(id.rules, ruleName, weight, lim.maxNestedSetEntries)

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
		tsMS = time.Now().UTC().UnixMilli()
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
	iso := time.UnixMilli(tsMS).UTC().Format(time.RFC3339Nano)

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

// SeedMinuteBucketForTest 仅供单元测试注入分钟桶数据。
func (s *Store) SeedMinuteBucketForTest(instanceID, minuteKey string, upload, download, lastUpdatedMS int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inst := s.getOrCreateLocked(instanceID)
	inst.minutes[minuteKey] = &minuteBucket{upload: upload, download: download, lastUpdated: lastUpdatedMS}
}

// ClearTrafficSummary 清空汇总与分钟趋势未刷盘增量并触发通知。
func (s *Store) ClearTrafficSummary(instanceID string) {
	s.mu.Lock()
	if inst := s.byInstance[instanceID]; inst != nil {
		inst.summary = summaryDelta{}
		inst.minutes = make(map[string]*minuteBucket)
	}
	s.mu.Unlock()
	s.notifyCleared(instanceID)
}

// ClearTrafficDimensions 清空各维度明细未刷盘增量并触发通知。
func (s *Store) ClearTrafficDimensions(instanceID string) {
	s.mu.Lock()
	if inst := s.byInstance[instanceID]; inst != nil {
		inst.domains = make(map[string]*domainDelta)
		inst.ips = make(map[string]*ipDelta)
		inst.proxies = make(map[string]*proxyDelta)
		inst.devices = make(map[string]*deviceDelta)
		inst.deviceDomains = make(map[string]map[string]*domainDelta)
		inst.totalDeviceDomains = 0
		inst.deviceIPs = make(map[string]map[string]*ipDelta)
		inst.totalDeviceIPs = 0
		inst.rules = make(map[string]*ruleDelta)
		inst.ruleChains = make(map[string]*ruleChainDelta)
	}
	s.mu.Unlock()
	s.notifyCleared(instanceID)
}

// ClearTraffic 清空实例的全部流量未刷盘增量（刷盘成功后调用）。
// 通过整体替换 trafficEpoch 实现 O(1) 隔离：已通过 PinInstance 钉住旧 epoch 的并发慢查询
// 继续读取不可变的旧视图，既不阻塞写路径，也不会因并发刷盘发生撕裂或被迫重试。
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
				subRefSet(dd.ips, meta.IP, weight)
				subRefSet(dd.rules, ruleName, weight)
				subRefSet(dd.chains, fullChain, weight)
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
				subRefSet(id.domains, meta.Domain, weight)
				subRefSet(id.chains, fullChain, weight)
				subRefSet(id.rules, ruleName, weight)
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
						subRefSet(dd.ips, meta.IP, weight)
						subRefSet(dd.rules, ruleName, weight)
						subRefSet(dd.chains, fullChain, weight)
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
						subRefSet(id.domains, meta.Domain, weight)
						subRefSet(id.chains, fullChain, weight)
						subRefSet(id.rules, ruleName, weight)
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
// PinInstance 在持有 Store 读锁时立即执行调用方的代数校验并抓取当前 epoch 指针（O(1)、零拷贝），
// 后续即使在 SQL 查询期间发生刷盘提交（ClearTraffic/ClearCountries 替换为新 epoch），
// 已钉住的旧 epoch 保持不可变并与同一 SQLite WAL 读事务严格一致。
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
