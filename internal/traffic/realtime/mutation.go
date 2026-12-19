// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/realtime/realtime.store.ts
package realtime

import (
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
)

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

	weight := meta.Upload + meta.Download
	applyDomainAndIPTrafficLocked(epoch, lim, meta, connections, weight, iso, fullChain, ruleName)
	applyProxyAndRuleTrafficLocked(epoch, lim, meta, connections, iso, fullChain, finalProxy, ruleName)
	if meta.SourceIP != "" {
		applyDeviceTrafficLocked(epoch, lim, meta, connections, weight, iso, fullChain, ruleName)
	}
}

func applyDomainAndIPTrafficLocked(
	epoch *trafficEpoch,
	lim storeLimits,
	meta TrafficMeta,
	connections int64,
	weight int64,
	iso string,
	fullChain string,
	ruleName string,
) {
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
}

func applyProxyAndRuleTrafficLocked(
	epoch *trafficEpoch,
	lim storeLimits,
	meta TrafficMeta,
	connections int64,
	iso string,
	fullChain string,
	finalProxy string,
	ruleName string,
) {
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
}

func applyDeviceTrafficLocked(
	epoch *trafficEpoch,
	lim storeLimits,
	meta TrafficMeta,
	connections int64,
	weight int64,
	iso string,
	fullChain string,
	ruleName string,
) {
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

type preparedTrafficDelta struct {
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

func prepareTrafficDeltas(deltas []TrafficDelta, fallbackNowMS int64) []preparedTrafficDelta {
	prepped := make([]preparedTrafficDelta, len(deltas))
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
		prepped[i] = preparedTrafficDelta{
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
	return prepped
}

func shouldEnforceFutureCap(prepped []preparedTrafficDelta, nowMin int64, refNowZero, prevRollbackActive bool) bool {
	if !refNowZero || prevRollbackActive {
		return true
	}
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
			return true
		}
	}
	return false
}

func replayEligibleMinuteBucketsLocked(
	nextEpoch *trafficEpoch,
	lim storeLimits,
	maxMinutes int,
	prepped []preparedTrafficDelta,
	eligible []bool,
	maxValidMin int64,
	assignedGens []uint64,
) {
	nextEpoch.highWaterMinute = maxValidMin
	nextEpoch.hasHighWaterMinute = true
	nextEpoch.lastPrunedWaterMin = maxValidMin
	nextEpoch.hasPrunedWaterMin = true

	cutoffSec := maxValidMin - int64(maxMinutes)*60
	entryMinuteKeys := make([]string, len(prepped))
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

	fallbackNow := refNow
	if fallbackNow.IsZero() {
		fallbackNow = s.now()
	}
	fallbackNowUTC := fallbackNow.UTC()
	prepped := prepareTrafficDeltas(deltas, fallbackNowUTC.UnixMilli())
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
	enforceFutureCap := shouldEnforceFutureCap(prepped, nowMin, refNow.IsZero(), prevRollbackActive)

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
		if p.minuteGen == 0 || (p.minuteUp <= 0 && p.minuteDown <= 0) || prevEpoch == nil {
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
		replayEligibleMinuteBucketsLocked(nextEpoch, lim, s.maxMinutes, prepped, eligible, maxValidMin, assignedGens)
	}

	if inst == nil {
		inst = s.getOrCreateLocked(instanceID)
	}
	inst.trafficEpoch = nextEpoch
	s.mu.Unlock()

	s.notifyCleared(instanceID)
	return assignedGens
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
		subtractTrafficDeltaLocked(inst, d)
	}
}

func subtractTrafficDeltaLocked(inst *instanceDeltas, d TrafficDelta) {
	meta := d.Meta
	if meta.Upload <= 0 && meta.Download <= 0 {
		return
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
		subtractDeviceTrafficLocked(inst, meta, conns, weight, fullChain, ruleName)
	}
}

func subtractDeviceTrafficLocked(inst *instanceDeltas, meta TrafficMeta, conns, weight int64, fullChain, ruleName string) {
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
