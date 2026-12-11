// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/realtime/realtime.store.ts
//   - apps/collector/src/modules/realtime/realtime.merger.ts
package realtime

import (
	"log/slog"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
)

const (
	defaultMaxMinutes      = 180
	maxDomainEntries       = 50_000
	maxIPEntries           = 50_000
	maxRuleChainEntries    = 50_000
	maxDeviceDetailEntries = 10_000
	maxDeviceSources       = 10_000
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
	ips              map[string]struct{}
	rules            map[string]struct{}
	chains           map[string]struct{}
}

type ipDelta struct {
	ip               string
	totalUpload      int64
	totalDownload    int64
	totalConnections int64
	lastSeen         string
	domains          map[string]struct{}
	chains           map[string]struct{}
	rules            map[string]struct{}
}

type instanceDeltas struct {
	summary       summaryDelta
	minutes       map[string]*minuteBucket
	domains       map[string]*domainDelta
	ips           map[string]*ipDelta
	proxies       map[string]*proxyDelta
	devices       map[string]*deviceDelta
	deviceDomains map[string]map[string]*domainDelta
	deviceIPs     map[string]map[string]*ipDelta
	rules         map[string]*ruleDelta
	ruleChains    map[string]*ruleChainDelta
	countries     map[string]*countryDelta
}

func newInstanceDeltas() *instanceDeltas {
	return &instanceDeltas{
		minutes:       make(map[string]*minuteBucket),
		domains:       make(map[string]*domainDelta),
		ips:           make(map[string]*ipDelta),
		proxies:       make(map[string]*proxyDelta),
		devices:       make(map[string]*deviceDelta),
		deviceDomains: make(map[string]map[string]*domainDelta),
		deviceIPs:     make(map[string]map[string]*ipDelta),
		rules:         make(map[string]*ruleDelta),
		ruleChains:    make(map[string]*ruleChainDelta),
		countries:     make(map[string]*countryDelta),
	}
}

// Store 维护所有实例尚未刷盘的实时流量增量，并提供线程安全的查询合并与清空通知。
type Store struct {
	mu         sync.RWMutex
	maxMinutes int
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

// RecordTraffic 将一次未刷盘的连接增量写入内存实时视图。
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
	if meta.Domain != "" {
		dd := inst.domains[meta.Domain]
		if dd == nil {
			dd = &domainDelta{
				domain: meta.Domain,
				ips:    make(map[string]struct{}),
				rules:  make(map[string]struct{}),
				chains: make(map[string]struct{}),
			}
			inst.domains[meta.Domain] = dd
		}
		dd.totalUpload += meta.Upload
		dd.totalDownload += meta.Download
		dd.totalConnections += connections
		dd.lastSeen = iso
		if meta.IP != "" {
			dd.ips[meta.IP] = struct{}{}
		}
		if ruleName != "" {
			dd.rules[ruleName] = struct{}{}
		}
		dd.chains[fullChain] = struct{}{}
	}

	// IP
	if meta.IP != "" {
		id := inst.ips[meta.IP]
		if id == nil {
			id = &ipDelta{
				ip:      meta.IP,
				domains: make(map[string]struct{}),
				chains:  make(map[string]struct{}),
				rules:   make(map[string]struct{}),
			}
			inst.ips[meta.IP] = id
		}
		id.totalUpload += meta.Upload
		id.totalDownload += meta.Download
		id.totalConnections += connections
		id.lastSeen = iso
		if meta.Domain != "" {
			id.domains[meta.Domain] = struct{}{}
		}
		id.chains[fullChain] = struct{}{}
		if ruleName != "" {
			id.rules[ruleName] = struct{}{}
		}
	}

	// Proxy
	pd := inst.proxies[fullChain]
	if pd == nil {
		pd = &proxyDelta{chain: fullChain}
		inst.proxies[fullChain] = pd
	}
	pd.totalUpload += meta.Upload
	pd.totalDownload += meta.Download
	pd.totalConnections += connections
	pd.lastSeen = iso

	// Rule & RuleChain
	if ruleName != "" {
		rd := inst.rules[ruleName]
		if rd == nil {
			rd = &ruleDelta{rule: ruleName}
			inst.rules[ruleName] = rd
		}
		rd.finalProxy = finalProxy
		rd.totalUpload += meta.Upload
		rd.totalDownload += meta.Download
		rd.totalConnections += connections
		rd.lastSeen = iso

		rcKey := ruleName + "\x00" + fullChain
		rcd := inst.ruleChains[rcKey]
		if rcd == nil {
			rcd = &ruleChainDelta{rule: ruleName, chain: fullChain}
			inst.ruleChains[rcKey] = rcd
		}
		rcd.totalUpload += meta.Upload
		rcd.totalDownload += meta.Download
		rcd.totalConnections += connections
		rcd.lastSeen = iso
	}

	// Device & Device × Domain / IP
	if meta.SourceIP != "" {
		dev := inst.devices[meta.SourceIP]
		if dev == nil {
			dev = &deviceDelta{sourceIP: meta.SourceIP}
			inst.devices[meta.SourceIP] = dev
		}
		dev.totalUpload += meta.Upload
		dev.totalDownload += meta.Download
		dev.totalConnections += connections
		dev.lastSeen = iso

		if meta.Domain != "" {
			sub := inst.deviceDomains[meta.SourceIP]
			if sub == nil {
				sub = make(map[string]*domainDelta)
				inst.deviceDomains[meta.SourceIP] = sub
			}
			dd := sub[meta.Domain]
			if dd == nil {
				dd = &domainDelta{
					domain: meta.Domain,
					ips:    make(map[string]struct{}),
					rules:  make(map[string]struct{}),
					chains: make(map[string]struct{}),
				}
				sub[meta.Domain] = dd
			}
			dd.totalUpload += meta.Upload
			dd.totalDownload += meta.Download
			dd.totalConnections += connections
			dd.lastSeen = iso
			if meta.IP != "" {
				dd.ips[meta.IP] = struct{}{}
			}
			if ruleName != "" {
				dd.rules[ruleName] = struct{}{}
			}
			dd.chains[fullChain] = struct{}{}
		}

		if meta.IP != "" {
			sub := inst.deviceIPs[meta.SourceIP]
			if sub == nil {
				sub = make(map[string]*ipDelta)
				inst.deviceIPs[meta.SourceIP] = sub
			}
			id := sub[meta.IP]
			if id == nil {
				id = &ipDelta{
					ip:      meta.IP,
					domains: make(map[string]struct{}),
					chains:  make(map[string]struct{}),
					rules:   make(map[string]struct{}),
				}
				sub[meta.IP] = id
			}
			id.totalUpload += meta.Upload
			id.totalDownload += meta.Download
			id.totalConnections += connections
			id.lastSeen = iso
			if meta.Domain != "" {
				id.domains[meta.Domain] = struct{}{}
			}
			id.chains[fullChain] = struct{}{}
			if ruleName != "" {
				id.rules[ruleName] = struct{}{}
			}
		}
	}
}

// RecordCountryTraffic 将未刷盘的国家维度流量增量写入内存实时视图。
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
	if cd == nil {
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
		inst.deviceIPs = make(map[string]map[string]*ipDelta)
		inst.rules = make(map[string]*ruleDelta)
		inst.ruleChains = make(map[string]*ruleChainDelta)
	}
	s.mu.Unlock()
	s.notifyCleared(instanceID)
}

// ClearTraffic 清空实例的全部流量未刷盘增量（刷盘成功后调用）。
func (s *Store) ClearTraffic(instanceID string) {
	s.mu.Lock()
	if inst := s.byInstance[instanceID]; inst != nil {
		inst.summary = summaryDelta{}
		inst.minutes = make(map[string]*minuteBucket)
		inst.domains = make(map[string]*domainDelta)
		inst.ips = make(map[string]*ipDelta)
		inst.proxies = make(map[string]*proxyDelta)
		inst.devices = make(map[string]*deviceDelta)
		inst.deviceDomains = make(map[string]map[string]*domainDelta)
		inst.deviceIPs = make(map[string]map[string]*ipDelta)
		inst.rules = make(map[string]*ruleDelta)
		inst.ruleChains = make(map[string]*ruleChainDelta)
	}
	s.mu.Unlock()
	s.notifyCleared(instanceID)
}

// ClearCountries 清空实例的国家维度未刷盘增量并触发通知。
func (s *Store) ClearCountries(instanceID string) {
	s.mu.Lock()
	if inst := s.byInstance[instanceID]; inst != nil {
		inst.countries = make(map[string]*countryDelta)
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

// PruneIfNeeded 检查各维度内存表容量上限，超限时淘汰按总流量排序最低的 25%。
func (s *Store) PruneIfNeeded(instanceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inst := s.byInstance[instanceID]
	if inst == nil {
		return
	}

	evictMap(inst.domains, maxDomainEntries, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
	evictMap(inst.ips, maxIPEntries, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
	evictMap(inst.ruleChains, maxRuleChainEntries, func(v *ruleChainDelta) int64 { return v.totalUpload + v.totalDownload })

	evictOuterMap(inst.deviceDomains, maxDeviceSources, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
	for _, sub := range inst.deviceDomains {
		evictMap(sub, maxDeviceDetailEntries, func(v *domainDelta) int64 { return v.totalUpload + v.totalDownload })
	}

	evictOuterMap(inst.deviceIPs, maxDeviceSources, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
	for _, sub := range inst.deviceIPs {
		evictMap(sub, maxDeviceDetailEntries, func(v *ipDelta) int64 { return v.totalUpload + v.totalDownload })
	}
}

func (s *Store) pruneOldBucketsLocked(minutes map[string]*minuteBucket, nowMS int64) {
	cutoff := normalize.ToMinuteKey(time.UnixMilli(nowMS - int64(s.maxMinutes)*60*1000).UTC())
	for k := range minutes {
		if k < cutoff {
			delete(minutes, k)
		}
	}
}

func evictMap[V any](m map[string]V, maxEntries int, weight func(V) int64) {
	if len(m) <= maxEntries {
		return
	}
	type kv struct {
		key string
		w   int64
	}
	items := make([]kv, 0, len(m))
	for k, v := range m {
		items = append(items, kv{key: k, w: weight(v)})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].w < items[j].w })
	removeCount := int(math.Ceil(float64(len(items)) * 0.25))
	for i := 0; i < removeCount && i < len(items); i++ {
		delete(m, items[i].key)
	}
}

func evictOuterMap[V any](outer map[string]map[string]V, maxSources int, weight func(V) int64) {
	if len(outer) <= maxSources {
		return
	}
	type kv struct {
		key string
		w   int64
	}
	items := make([]kv, 0, len(outer))
	for k, sub := range outer {
		var sum int64
		for _, v := range sub {
			sum += weight(v)
		}
		items = append(items, kv{key: k, w: sum})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].w < items[j].w })
	removeCount := int(math.Ceil(float64(len(items)) * 0.25))
	for i := 0; i < removeCount && i < len(items); i++ {
		delete(outer, items[i].key)
	}
}

// -----------------------------------------------------------------------------
// Merge 方法（将 SQLite 查询结果与未刷盘实时内存增量合并）
// -----------------------------------------------------------------------------

// SummaryDelta 返回实例当前的汇总未刷盘增量 (upload, download, connections)。
func (s *Store) SummaryDelta(instanceID string) (int64, int64, int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	inst := s.byInstance[instanceID]
	if inst == nil {
		return 0, 0, 0
	}
	return inst.summary.upload, inst.summary.download, inst.summary.connections
}

// GlobalSummaryDelta 返回所有实例的未刷盘汇总增量之和。
func (s *Store) GlobalSummaryDelta() (int64, int64, int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var up, down, conns int64
	for _, inst := range s.byInstance {
		up += inst.summary.upload
		down += inst.summary.download
		conns += inst.summary.connections
	}
	return up, down, conns
}

// TodayDelta 返回指定实例今日（UTC 日期前缀匹配）尚未刷盘的上传与下载字节增量。
func (s *Store) TodayDelta(instanceID string, now time.Time) (int64, int64) {
	if now.IsZero() {
		now = time.Now()
	}
	todayPrefix := now.UTC().Format("2006-01-02")

	s.mu.RLock()
	defer s.mu.RUnlock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.minutes) == 0 {
		return 0, 0
	}
	var up, down int64
	for mKey, b := range inst.minutes {
		if strings.HasPrefix(mKey, todayPrefix) {
			up += b.upload
			down += b.download
		}
	}
	return up, down
}

// RuleChainDeltas 返回指定实例未刷盘的 rule × chain 增量快照（供规则流向图合并）。
func (s *Store) RuleChainDeltas(instanceID string) []RuleChainRow {
	s.mu.RLock()
	defer s.mu.RUnlock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.ruleChains) == 0 {
		return nil
	}
	out := make([]RuleChainRow, 0, len(inst.ruleChains))
	for _, rc := range inst.ruleChains {
		out = append(out, RuleChainRow{
			Rule:             rc.rule,
			Chain:            rc.chain,
			TotalUpload:      rc.totalUpload,
			TotalDownload:    rc.totalDownload,
			TotalConnections: rc.totalConnections,
		})
	}
	return out
}

// BucketMinuteKey 将 UTC 分钟桶键按 bucketMinutes 与本地时区偏移对齐（移植自 realtime.merger.ts）。
func BucketMinuteKey(minuteKey string, bucketMinutes, tzOffsetMinutes int) string {
	if bucketMinutes <= 1 {
		return minuteKey
	}
	t, err := normalize.ParseBucketTime(minuteKey)
	if err != nil {
		return minuteKey
	}
	tsMS := t.UnixMilli()
	if bucketMinutes >= 1440 && tzOffsetMinutes != 0 {
		const dayMS int64 = 1440 * 60 * 1000
		offsetMS := int64(tzOffsetMinutes) * 60 * 1000
		floored := floorDiv(tsMS+offsetMS, dayMS)*dayMS - offsetMS
		return normalize.ToMinuteKey(time.UnixMilli(floored).UTC())
	}
	bucketMS := int64(bucketMinutes) * 60 * 1000
	floored := floorDiv(tsMS, bucketMS) * bucketMS
	return normalize.ToMinuteKey(time.UnixMilli(floored).UTC())
}

func floorDiv(a, b int64) int64 {
	q := a / b
	r := a % b
	if r < 0 {
		q--
	}
	return q
}

// MergeTrend 将未刷盘的分钟增量按分桶规则合并进趋势点列表（支持本地时区日桶对齐）。
func (s *Store) MergeTrend(instanceID string, base []TrafficTrendPoint, windowMinutes, bucketMinutes int, nowMS int64, tzOffsetMinutes int) []TrafficTrendPoint {
	if nowMS <= 0 {
		nowMS = time.Now().UTC().UnixMilli()
	}
	if bucketMinutes <= 0 {
		bucketMinutes = 1
	}

	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.minutes) == 0 {
		s.mu.RUnlock()
		out := make([]TrafficTrendPoint, len(base))
		copy(out, base)
		return out
	}

	cutoffKey := normalize.ToMinuteKey(time.UnixMilli(nowMS - int64(windowMinutes)*60*1000).UTC())
	merged := make(map[string]TrafficTrendPoint, len(base)+len(inst.minutes))
	for _, pt := range base {
		merged[pt.Time] = pt
	}
	for mKey, b := range inst.minutes {
		if windowMinutes > 0 && mKey < cutoffKey {
			continue
		}
		bKey := BucketMinuteKey(mKey, bucketMinutes, tzOffsetMinutes)
		pt := merged[bKey]
		pt.Time = bKey
		pt.Upload += b.upload
		pt.Download += b.download
		merged[bKey] = pt
	}
	s.mu.RUnlock()

	out := make([]TrafficTrendPoint, 0, len(merged))
	for _, pt := range merged {
		out = append(out, pt)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time < out[j].Time })
	return out
}

// MergeHourly 将未刷盘的分钟增量按小时合并进小时统计列表。
func (s *Store) MergeHourly(instanceID string, base []HourlyStats, limit int) []HourlyStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.minutes) == 0 {
		s.mu.RUnlock()
		return base
	}
	merged := make(map[string]HourlyStats, len(base)+4)
	for _, h := range base {
		merged[h.Hour] = h
	}
	for mKey, b := range inst.minutes {
		if len(mKey) < 13 {
			continue
		}
		hKey := mKey[:13] + ":00:00"
		cur := merged[hKey]
		cur.Hour = hKey
		cur.Upload += b.upload
		cur.Download += b.download
		merged[hKey] = cur
	}
	s.mu.RUnlock()

	out := make([]HourlyStats, 0, len(merged))
	for _, h := range merged {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hour > out[j].Hour })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// MergeDomains 合并域名统计并按总流量降序截取 limit 条。
func (s *Store) MergeDomains(instanceID string, base []DomainStats, limit int) []DomainStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.domains) == 0 {
		s.mu.RUnlock()
		return base
	}
	merged := make(map[string]DomainStats, len(base)+len(inst.domains))
	for _, d := range base {
		merged[d.Domain] = d
	}
	for dom, delta := range inst.domains {
		cur, exists := merged[dom]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			cur.IPs = mergeStringSet(cur.IPs, delta.ips)
			cur.Rules = mergeStringSet(cur.Rules, delta.rules)
			cur.Chains = mergeStringSet(cur.Chains, delta.chains)
			merged[dom] = cur
		} else {
			merged[dom] = DomainStats{
				Domain:           dom,
				IPs:              setToSlice(delta.ips),
				TotalUpload:      delta.totalUpload,
				TotalDownload:    delta.totalDownload,
				TotalConnections: delta.totalConnections,
				LastSeen:         delta.lastSeen,
				Rules:            setToSlice(delta.rules),
				Chains:           setToSlice(delta.chains),
			}
		}
	}
	s.mu.RUnlock()

	out := make([]DomainStats, 0, len(merged))
	for _, d := range merged {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		ti, tj := out[i].TotalUpload+out[i].TotalDownload, out[j].TotalUpload+out[j].TotalDownload
		if ti != tj {
			return ti > tj
		}
		return out[i].Domain < out[j].Domain
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// MergeDomainsPage 将未刷盘域名增量合并到数据库分页结果中（严格对齐 neko-master realtime.store.ts:823-887）：
// 数据库已按 offset/limit 取出当页，实时增量合并进当页已存在的键；
// 仅在第 0 页（offset==0）注入实时新出现的键以避免翻页边界漂移，总数为 dbTotal + addedCount（B1）。
func (s *Store) MergeDomainsPage(instanceID string, base PaginatedDomainStats, opts PageOptions) PaginatedDomainStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.domains) == 0 {
		s.mu.RUnlock()
		return base
	}

	offset := opts.Offset
	if offset < 0 {
		offset = 0
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = len(base.Data)
	}
	if limit <= 0 {
		limit = 50
	}
	search := strings.ToLower(strings.TrimSpace(opts.Search))

	merged := make(map[string]DomainStats, len(base.Data))
	for _, d := range base.Data {
		if search != "" && !strings.Contains(strings.ToLower(d.Domain), search) {
			continue
		}
		if opts.OwnServiceOnly && !matchesOwnDomainSet(d.Domain, opts.OwnDomains) {
			continue
		}
		merged[d.Domain] = d
	}

	addedCount := 0
	for dom, delta := range inst.domains {
		if search != "" && !strings.Contains(strings.ToLower(dom), search) {
			continue
		}
		if opts.OwnServiceOnly && !matchesOwnDomainSet(dom, opts.OwnDomains) {
			continue
		}
		cur, exists := merged[dom]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			cur.IPs = mergeStringSet(cur.IPs, delta.ips)
			cur.Rules = mergeStringSet(cur.Rules, delta.rules)
			cur.Chains = mergeStringSet(cur.Chains, delta.chains)
			merged[dom] = cur
			continue
		}
		// 非首页不注入实时新增键，避免后续页边界漂移（对齐 neko-master）。
		if offset > 0 {
			continue
		}
		merged[dom] = DomainStats{
			Domain:           dom,
			IPs:              setToSlice(delta.ips),
			TotalUpload:      delta.totalUpload,
			TotalDownload:    delta.totalDownload,
			TotalConnections: delta.totalConnections,
			LastSeen:         delta.lastSeen,
			Rules:            setToSlice(delta.rules),
			Chains:           setToSlice(delta.chains),
		}
		addedCount++
	}
	s.mu.RUnlock()

	all := make([]DomainStats, 0, len(merged))
	for _, d := range merged {
		all = append(all, d)
	}
	sortDomains(all, opts.SortBy, opts.SortOrder)
	if len(all) > limit {
		all = all[:limit]
	}
	return PaginatedDomainStats{Data: all, Total: base.Total + addedCount}
}

func matchesOwnDomainSet(domain string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	_, ok := set[norm]
	return ok
}

// MergeIPs 合并目标 IP 统计并按总流量降序截取 limit 条。
func (s *Store) MergeIPs(instanceID string, base []IPStats, limit int) []IPStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.ips) == 0 {
		s.mu.RUnlock()
		return base
	}
	merged := make(map[string]IPStats, len(base)+len(inst.ips))
	for _, item := range base {
		merged[item.IP] = item
	}
	for ip, delta := range inst.ips {
		cur, exists := merged[ip]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			cur.Domains = mergeStringSet(cur.Domains, delta.domains)
			cur.Chains = mergeStringSet(cur.Chains, delta.chains)
			cur.Rules = mergeStringSet(cur.Rules, delta.rules)
			merged[ip] = cur
		} else {
			merged[ip] = IPStats{
				IP:               ip,
				Domains:          setToSlice(delta.domains),
				TotalUpload:      delta.totalUpload,
				TotalDownload:    delta.totalDownload,
				TotalConnections: delta.totalConnections,
				LastSeen:         delta.lastSeen,
				Chains:           setToSlice(delta.chains),
				Rules:            setToSlice(delta.rules),
			}
		}
	}
	s.mu.RUnlock()

	out := make([]IPStats, 0, len(merged))
	for _, item := range merged {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		ti, tj := out[i].TotalUpload+out[i].TotalDownload, out[j].TotalUpload+out[j].TotalDownload
		if ti != tj {
			return ti > tj
		}
		return out[i].IP < out[j].IP
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// MergeIPsPage 将未刷盘 IP 增量合并到数据库分页结果中（严格对齐 neko-master realtime.store.ts:889-950，B1）。
func (s *Store) MergeIPsPage(instanceID string, base PaginatedIPStats, opts PageOptions) PaginatedIPStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.ips) == 0 {
		s.mu.RUnlock()
		return base
	}

	offset := opts.Offset
	if offset < 0 {
		offset = 0
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = len(base.Data)
	}
	if limit <= 0 {
		limit = 50
	}
	search := strings.ToLower(strings.TrimSpace(opts.Search))

	merged := make(map[string]IPStats, len(base.Data))
	for _, item := range base.Data {
		if !matchesIPSearch(item.IP, item.Domains, search) {
			continue
		}
		merged[item.IP] = item
	}

	addedCount := 0
	for ip, delta := range inst.ips {
		if !matchesIPSearchSet(ip, delta.domains, search) {
			continue
		}
		cur, exists := merged[ip]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			cur.Domains = mergeStringSet(cur.Domains, delta.domains)
			cur.Chains = mergeStringSet(cur.Chains, delta.chains)
			cur.Rules = mergeStringSet(cur.Rules, delta.rules)
			merged[ip] = cur
			continue
		}
		// 非首页不注入实时新增键，避免后续页边界漂移（对齐 neko-master）。
		if offset > 0 {
			continue
		}
		merged[ip] = IPStats{
			IP:               ip,
			Domains:          setToSlice(delta.domains),
			TotalUpload:      delta.totalUpload,
			TotalDownload:    delta.totalDownload,
			TotalConnections: delta.totalConnections,
			LastSeen:         delta.lastSeen,
			Chains:           setToSlice(delta.chains),
			Rules:            setToSlice(delta.rules),
		}
		addedCount++
	}
	s.mu.RUnlock()

	all := make([]IPStats, 0, len(merged))
	for _, item := range merged {
		all = append(all, item)
	}
	sortIPs(all, opts.SortBy, opts.SortOrder)
	if len(all) > limit {
		all = all[:limit]
	}
	return PaginatedIPStats{Data: all, Total: base.Total + addedCount}
}

// MergeProxies 合并代理统计。
func (s *Store) MergeProxies(instanceID string, base []ProxyStats) []ProxyStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.proxies) == 0 {
		s.mu.RUnlock()
		return base
	}
	merged := make(map[string]ProxyStats, len(base)+len(inst.proxies))
	for _, p := range base {
		merged[p.Chain] = p
	}
	for chain, delta := range inst.proxies {
		cur, exists := merged[chain]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			merged[chain] = cur
		} else {
			merged[chain] = ProxyStats{
				Chain:            chain,
				TotalUpload:      delta.totalUpload,
				TotalDownload:    delta.totalDownload,
				TotalConnections: delta.totalConnections,
				LastSeen:         delta.lastSeen,
			}
		}
	}
	s.mu.RUnlock()

	out := make([]ProxyStats, 0, len(merged))
	for _, p := range merged {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].TotalUpload + out[i].TotalDownload) > (out[j].TotalUpload + out[j].TotalDownload)
	})
	return out
}

// MergeRules 合并规则统计。
func (s *Store) MergeRules(instanceID string, base []RuleStats) []RuleStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.rules) == 0 {
		s.mu.RUnlock()
		return base
	}
	merged := make(map[string]RuleStats, len(base)+len(inst.rules))
	for _, r := range base {
		merged[r.Rule] = r
	}
	for rule, delta := range inst.rules {
		cur, exists := merged[rule]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.finalProxy != "" {
				cur.FinalProxy = delta.finalProxy
			}
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			merged[rule] = cur
		} else {
			merged[rule] = RuleStats{
				Rule:             rule,
				FinalProxy:       delta.finalProxy,
				TotalUpload:      delta.totalUpload,
				TotalDownload:    delta.totalDownload,
				TotalConnections: delta.totalConnections,
				LastSeen:         delta.lastSeen,
			}
		}
	}
	s.mu.RUnlock()

	out := make([]RuleStats, 0, len(merged))
	for _, r := range merged {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].TotalUpload + out[i].TotalDownload) > (out[j].TotalUpload + out[j].TotalDownload)
	})
	return out
}

// MergeCountries 合并国家统计。
func (s *Store) MergeCountries(instanceID string, base []CountryStats, limit int) []CountryStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.countries) == 0 {
		s.mu.RUnlock()
		return base
	}
	merged := make(map[string]CountryStats, len(base)+len(inst.countries))
	for _, c := range base {
		merged[c.Country] = c
	}
	for country, delta := range inst.countries {
		cur, exists := merged[country]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if cur.CountryName == "" {
				cur.CountryName = delta.countryName
			}
			if cur.Continent == "" {
				cur.Continent = delta.continent
			}
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			merged[country] = cur
		} else {
			merged[country] = CountryStats{
				Country:          country,
				CountryName:      delta.countryName,
				Continent:        delta.continent,
				TotalUpload:      delta.totalUpload,
				TotalDownload:    delta.totalDownload,
				TotalConnections: delta.totalConnections,
				LastSeen:         delta.lastSeen,
			}
		}
	}
	s.mu.RUnlock()

	out := make([]CountryStats, 0, len(merged))
	for _, c := range merged {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].TotalUpload + out[i].TotalDownload) > (out[j].TotalUpload + out[j].TotalDownload)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// MergeDevices 合并设备统计。
func (s *Store) MergeDevices(instanceID string, base []DeviceStats, limit int) []DeviceStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.devices) == 0 {
		s.mu.RUnlock()
		return base
	}
	merged := make(map[string]DeviceStats, len(base)+len(inst.devices))
	for _, d := range base {
		merged[d.SourceIP] = d
	}
	for src, delta := range inst.devices {
		cur, exists := merged[src]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			merged[src] = cur
		} else {
			merged[src] = DeviceStats{
				SourceIP:         src,
				TotalUpload:      delta.totalUpload,
				TotalDownload:    delta.totalDownload,
				TotalConnections: delta.totalConnections,
				LastSeen:         delta.lastSeen,
			}
		}
	}
	s.mu.RUnlock()

	out := make([]DeviceStats, 0, len(merged))
	for _, d := range merged {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].TotalUpload + out[i].TotalDownload) > (out[j].TotalUpload + out[j].TotalDownload)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// MergeDeviceDomains 合并某设备的域名统计。
func (s *Store) MergeDeviceDomains(instanceID, sourceIP string, base []DomainStats, limit int) []DomainStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.deviceDomains[sourceIP]) == 0 {
		s.mu.RUnlock()
		return base
	}
	merged := make(map[string]DomainStats, len(base))
	for _, d := range base {
		merged[d.Domain] = d
	}
	for dom, delta := range inst.deviceDomains[sourceIP] {
		cur, exists := merged[dom]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			cur.IPs = mergeStringSet(cur.IPs, delta.ips)
			cur.Rules = mergeStringSet(cur.Rules, delta.rules)
			cur.Chains = mergeStringSet(cur.Chains, delta.chains)
			merged[dom] = cur
		} else {
			merged[dom] = DomainStats{
				Domain:           dom,
				IPs:              setToSlice(delta.ips),
				TotalUpload:      delta.totalUpload,
				TotalDownload:    delta.totalDownload,
				TotalConnections: delta.totalConnections,
				LastSeen:         delta.lastSeen,
				Rules:            setToSlice(delta.rules),
				Chains:           setToSlice(delta.chains),
			}
		}
	}
	s.mu.RUnlock()

	out := make([]DomainStats, 0, len(merged))
	for _, d := range merged {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].TotalUpload + out[i].TotalDownload) > (out[j].TotalUpload + out[j].TotalDownload)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// MergeDeviceIPs 合并某设备的目标 IP 统计。
func (s *Store) MergeDeviceIPs(instanceID, sourceIP string, base []IPStats, limit int) []IPStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.deviceIPs[sourceIP]) == 0 {
		s.mu.RUnlock()
		return base
	}
	merged := make(map[string]IPStats, len(base))
	for _, item := range base {
		merged[item.IP] = item
	}
	for ip, delta := range inst.deviceIPs[sourceIP] {
		cur, exists := merged[ip]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			cur.Domains = mergeStringSet(cur.Domains, delta.domains)
			cur.Chains = mergeStringSet(cur.Chains, delta.chains)
			merged[ip] = cur
		} else {
			merged[ip] = IPStats{
				IP:               ip,
				Domains:          setToSlice(delta.domains),
				TotalUpload:      delta.totalUpload,
				TotalDownload:    delta.totalDownload,
				TotalConnections: delta.totalConnections,
				LastSeen:         delta.lastSeen,
				Chains:           setToSlice(delta.chains),
			}
		}
	}
	s.mu.RUnlock()

	out := make([]IPStats, 0, len(merged))
	for _, item := range merged {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].TotalUpload + out[i].TotalDownload) > (out[j].TotalUpload + out[j].TotalDownload)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// MergeProxyDomains 合并指定代理链下的域名统计。
func (s *Store) MergeProxyDomains(instanceID, chain string, base []DomainStats, limit int) []DomainStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.domains) == 0 {
		s.mu.RUnlock()
		return base
	}
	merged := make(map[string]DomainStats, len(base))
	for _, d := range base {
		merged[d.Domain] = d
	}
	for dom, delta := range inst.domains {
		if !setMatchesChain(delta.chains, chain) {
			continue
		}
		cur, exists := merged[dom]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			merged[dom] = cur
		} else {
			merged[dom] = DomainStats{
				Domain:           dom,
				IPs:              setToSlice(delta.ips),
				TotalUpload:      delta.totalUpload,
				TotalDownload:    delta.totalDownload,
				TotalConnections: delta.totalConnections,
				LastSeen:         delta.lastSeen,
				Rules:            setToSlice(delta.rules),
				Chains:           setToSlice(delta.chains),
			}
		}
	}
	s.mu.RUnlock()

	out := make([]DomainStats, 0, len(merged))
	for _, d := range merged {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].TotalUpload + out[i].TotalDownload) > (out[j].TotalUpload + out[j].TotalDownload)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// MergeProxyIPs 合并指定代理链下的 IP 统计。
func (s *Store) MergeProxyIPs(instanceID, chain string, base []IPStats, limit int) []IPStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.ips) == 0 {
		s.mu.RUnlock()
		return base
	}
	merged := make(map[string]IPStats, len(base))
	for _, item := range base {
		merged[item.IP] = item
	}
	for ip, delta := range inst.ips {
		if !setMatchesChain(delta.chains, chain) {
			continue
		}
		cur, exists := merged[ip]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			merged[ip] = cur
		} else {
			merged[ip] = IPStats{
				IP:               ip,
				Domains:          setToSlice(delta.domains),
				TotalUpload:      delta.totalUpload,
				TotalDownload:    delta.totalDownload,
				TotalConnections: delta.totalConnections,
				LastSeen:         delta.lastSeen,
				Chains:           setToSlice(delta.chains),
			}
		}
	}
	s.mu.RUnlock()

	out := make([]IPStats, 0, len(merged))
	for _, item := range merged {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].TotalUpload + out[i].TotalDownload) > (out[j].TotalUpload + out[j].TotalDownload)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// MergeRuleDomains 合并指定规则下的域名统计。
func (s *Store) MergeRuleDomains(instanceID, rule string, base []DomainStats, limit int) []DomainStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.domains) == 0 {
		s.mu.RUnlock()
		return base
	}
	merged := make(map[string]DomainStats, len(base))
	for _, d := range base {
		merged[d.Domain] = d
	}
	for dom, delta := range inst.domains {
		if _, ok := delta.rules[rule]; !ok {
			continue
		}
		cur, exists := merged[dom]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			merged[dom] = cur
		} else {
			merged[dom] = DomainStats{
				Domain:           dom,
				IPs:              setToSlice(delta.ips),
				TotalUpload:      delta.totalUpload,
				TotalDownload:    delta.totalDownload,
				TotalConnections: delta.totalConnections,
				LastSeen:         delta.lastSeen,
				Rules:            setToSlice(delta.rules),
				Chains:           setToSlice(delta.chains),
			}
		}
	}
	s.mu.RUnlock()

	out := make([]DomainStats, 0, len(merged))
	for _, d := range merged {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].TotalUpload + out[i].TotalDownload) > (out[j].TotalUpload + out[j].TotalDownload)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// MergeRuleIPs 合并指定规则下的 IP 统计。
func (s *Store) MergeRuleIPs(instanceID, rule string, base []IPStats, limit int) []IPStats {
	s.mu.RLock()
	inst := s.byInstance[instanceID]
	if inst == nil || len(inst.ips) == 0 {
		s.mu.RUnlock()
		return base
	}
	merged := make(map[string]IPStats, len(base))
	for _, item := range base {
		merged[item.IP] = item
	}
	for ip, delta := range inst.ips {
		if _, ok := delta.rules[rule]; !ok {
			continue
		}
		cur, exists := merged[ip]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.lastSeen > cur.LastSeen {
				cur.LastSeen = delta.lastSeen
			}
			merged[ip] = cur
		} else {
			merged[ip] = IPStats{
				IP:               ip,
				Domains:          setToSlice(delta.domains),
				TotalUpload:      delta.totalUpload,
				TotalDownload:    delta.totalDownload,
				TotalConnections: delta.totalConnections,
				LastSeen:         delta.lastSeen,
				Chains:           setToSlice(delta.chains),
			}
		}
	}
	s.mu.RUnlock()

	out := make([]IPStats, 0, len(merged))
	for _, item := range merged {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		return (out[i].TotalUpload + out[i].TotalDownload) > (out[j].TotalUpload + out[j].TotalDownload)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// -----------------------------------------------------------------------------
// 辅助函数
// -----------------------------------------------------------------------------

func setMatchesChain(chains map[string]struct{}, target string) bool {
	if target == "" {
		return true
	}
	for full := range chains {
		if full == target || strings.HasPrefix(full, target+normalize.ChainSeparator) {
			return true
		}
	}
	return false
}

func setToSlice(m map[string]struct{}) []string {
	if len(m) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func mergeStringSet(existing []string, extra map[string]struct{}) []string {
	seen := make(map[string]struct{}, len(existing)+len(extra))
	for _, s := range existing {
		if s != "" {
			seen[s] = struct{}{}
		}
	}
	for s := range extra {
		if s != "" {
			seen[s] = struct{}{}
		}
	}
	return setToSlice(seen)
}

func matchesIPSearch(ip string, domains []string, search string) bool {
	if search == "" {
		return true
	}
	if strings.Contains(strings.ToLower(ip), search) {
		return true
	}
	for _, d := range domains {
		if strings.Contains(strings.ToLower(d), search) {
			return true
		}
	}
	return false
}

func matchesIPSearchSet(ip string, domains map[string]struct{}, search string) bool {
	if search == "" {
		return true
	}
	if strings.Contains(strings.ToLower(ip), search) {
		return true
	}
	for d := range domains {
		if strings.Contains(strings.ToLower(d), search) {
			return true
		}
	}
	return false
}

func sortDomains(items []DomainStats, sortBy, sortOrder string) {
	asc := strings.EqualFold(sortOrder, "asc")
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		var cmp int
		switch sortBy {
		case "domain":
			cmp = strings.Compare(a.Domain, b.Domain)
		case "totalTraffic":
			cmp = cmpInt64(a.TotalDownload+a.TotalUpload, b.TotalDownload+b.TotalUpload)
		case "totalUpload":
			cmp = cmpInt64(a.TotalUpload, b.TotalUpload)
		case "totalConnections":
			cmp = cmpInt64(a.TotalConnections, b.TotalConnections)
		case "lastSeen":
			cmp = strings.Compare(a.LastSeen, b.LastSeen)
		default: // totalDownload
			cmp = cmpInt64(a.TotalDownload, b.TotalDownload)
		}
		if cmp == 0 {
			return a.Domain < b.Domain
		}
		if asc {
			return cmp < 0
		}
		return cmp > 0
	})
}

func sortIPs(items []IPStats, sortBy, sortOrder string) {
	asc := strings.EqualFold(sortOrder, "asc")
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		var cmp int
		switch sortBy {
		case "ip":
			cmp = strings.Compare(a.IP, b.IP)
		case "totalTraffic":
			cmp = cmpInt64(a.TotalDownload+a.TotalUpload, b.TotalDownload+b.TotalUpload)
		case "totalUpload":
			cmp = cmpInt64(a.TotalUpload, b.TotalUpload)
		case "totalConnections":
			cmp = cmpInt64(a.TotalConnections, b.TotalConnections)
		case "lastSeen":
			cmp = strings.Compare(a.LastSeen, b.LastSeen)
		default: // totalDownload
			cmp = cmpInt64(a.TotalDownload, b.TotalDownload)
		}
		if cmp == 0 {
			return a.IP < b.IP
		}
		if asc {
			return cmp < 0
		}
		return cmp > 0
	})
}

func cmpInt64(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func slicePage[T any](items []T, offset, limit int) []T {
	if offset < 0 {
		offset = 0
	}
	if offset >= len(items) {
		return []T{}
	}
	if limit <= 0 {
		return items[offset:]
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end]
}
