// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/realtime/realtime.merger.ts
package realtime

import (
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
)

// topKCollector 维护前 limit 项的最小堆（items[0] 为当前堆中最差项），
// 在大规模实时增量上以 O(N log K) 且零落选分配的方式筛选 Top-K 候选项。
type topKCollector[T any] struct {
	limit  int
	better func(a, b T) bool // true 表示 a 排在 b 之前（更优）
	items  []T
}

func newTopKCollector[T any](limit int, better func(a, b T) bool) topKCollector[T] {
	return topKCollector[T]{
		limit:  limit,
		better: better,
		items:  make([]T, 0, limit),
	}
}

func (c *topKCollector[T]) push(x T) {
	if c.limit <= 0 {
		return
	}
	if len(c.items) < c.limit {
		c.items = append(c.items, x)
		c.siftUp(len(c.items) - 1)
		return
	}
	if !c.better(x, c.items[0]) {
		return
	}
	c.items[0] = x
	c.siftDown(0)
}

func (c *topKCollector[T]) siftUp(i int) {
	for i > 0 {
		p := (i - 1) / 2
		// 堆顶为最差项：若 i 比父节点更差（即父节点更优），则将更差项上浮。
		if !c.better(c.items[p], c.items[i]) {
			break
		}
		c.items[p], c.items[i] = c.items[i], c.items[p]
		i = p
	}
}

func (c *topKCollector[T]) siftDown(i int) {
	n := len(c.items)
	for {
		l := 2*i + 1
		if l >= n {
			break
		}
		worst := l
		if r := l + 1; r < n && c.better(c.items[l], c.items[r]) {
			worst = r
		}
		if !c.better(c.items[i], c.items[worst]) {
			break
		}
		c.items[i], c.items[worst] = c.items[worst], c.items[i]
		i = worst
	}
}

func domainDeltaToStats(dom string, delta *domainDelta) DomainStats {
	return DomainStats{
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

func ipDeltaToStats(ip string, delta *ipDelta, includeRules bool) IPStats {
	st := IPStats{
		IP:               ip,
		Domains:          setToSlice(delta.domains),
		TotalUpload:      delta.totalUpload,
		TotalDownload:    delta.totalDownload,
		TotalConnections: delta.totalConnections,
		LastSeen:         delta.lastSeen,
		Chains:           setToSlice(delta.chains),
	}
	if includeRules {
		st.Rules = setToSlice(delta.rules)
	}
	return st
}

func domainDeltaTotalBetter(a, b *domainDelta) bool {
	ta, tb := a.totalUpload+a.totalDownload, b.totalUpload+b.totalDownload
	if ta != tb {
		return ta > tb
	}
	return a.domain < b.domain
}

func ipDeltaTotalBetter(a, b *ipDelta) bool {
	ta, tb := a.totalUpload+a.totalDownload, b.totalUpload+b.totalDownload
	if ta != tb {
		return ta > tb
	}
	return a.ip < b.ip
}

func domainDeltaPageBetter(sortBy string, asc bool) func(a, b *domainDelta) bool {
	return func(a, b *domainDelta) bool {
		var cmp int
		switch sortBy {
		case "domain":
			cmp = strings.Compare(a.domain, b.domain)
		case "totalTraffic":
			cmp = cmpInt64(a.totalDownload+a.totalUpload, b.totalDownload+b.totalUpload)
		case "totalUpload":
			cmp = cmpInt64(a.totalUpload, b.totalUpload)
		case "totalConnections":
			cmp = cmpInt64(a.totalConnections, b.totalConnections)
		case "lastSeen":
			cmp = normalize.CompareTimestamp(a.lastSeen, b.lastSeen)
		default: // totalDownload
			cmp = cmpInt64(a.totalDownload, b.totalDownload)
		}
		if cmp == 0 {
			return a.domain < b.domain
		}
		if asc {
			return cmp < 0
		}
		return cmp > 0
	}
}

func ipDeltaPageBetter(sortBy string, asc bool) func(a, b *ipDelta) bool {
	return func(a, b *ipDelta) bool {
		var cmp int
		switch sortBy {
		case "ip":
			cmp = strings.Compare(a.ip, b.ip)
		case "totalTraffic":
			cmp = cmpInt64(a.totalDownload+a.totalUpload, b.totalDownload+b.totalUpload)
		case "totalUpload":
			cmp = cmpInt64(a.totalUpload, b.totalUpload)
		case "totalConnections":
			cmp = cmpInt64(a.totalConnections, b.totalConnections)
		case "lastSeen":
			cmp = normalize.CompareTimestamp(a.lastSeen, b.lastSeen)
		default: // totalDownload
			cmp = cmpInt64(a.totalDownload, b.totalDownload)
		}
		if cmp == 0 {
			return a.ip < b.ip
		}
		if asc {
			return cmp < 0
		}
		return cmp > 0
	}
}

// -----------------------------------------------------------------------------
// InstanceView 零拷贝读视图合并方法（调用方须处于 Store.WithInstanceRead 读锁内）
// -----------------------------------------------------------------------------

// SummaryDelta 返回实例当前的汇总未刷盘增量 (upload, download, connections)。
func (v *InstanceView) SummaryDelta() (int64, int64, int64) {
	if v == nil || v.inst == nil {
		return 0, 0, 0
	}
	return v.inst.summary.upload, v.inst.summary.download, v.inst.summary.connections
}

// RangeDelta 返回指定实例在闭区间 [startKey, endKey] 内尚未刷盘的上传与下载字节增量。
// 当 hourly=true 时按分钟桶对应的小时键（YYYY-MM-DDTHH:00:00）过滤，与 SQLite hourly_stats 路由口径一致；
// 当 hourly=false 时按分钟键（YYYY-MM-DDTHH:MM:00）过滤，与 minute_stats 及默认今日窗口口径一致。
func (v *InstanceView) RangeDelta(startKey, endKey string, hourly bool) (int64, int64) {
	if v == nil || v.inst == nil || len(v.inst.minutes) == 0 {
		return 0, 0
	}
	var up, down int64
	for mKey, b := range v.inst.minutes {
		cmpKey := mKey
		if hourly {
			if len(mKey) < 13 {
				continue
			}
			cmpKey = mKey[:13] + ":00:00"
		}
		if (startKey != "" && cmpKey < startKey) || (endKey != "" && cmpKey > endKey) {
			continue
		}
		up += b.upload
		down += b.download
	}
	return up, down
}

// TodayDelta 返回指定实例在 UTC 今日 [00:00, now 所在分钟] 窗口内尚未刷盘的上传与下载字节增量，
// 与持久化查询共享同一精确分钟上界，不提前计入同日未来分钟。
func (v *InstanceView) TodayDelta(now time.Time) (int64, int64) {
	if now.IsZero() {
		now = time.Now()
	}
	nowUTC := now.UTC()
	dayStart := normalize.ToMinuteKey(time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC))
	endMin := normalize.ToMinuteKey(nowUTC)
	return v.RangeDelta(dayStart, endMin, false)
}

// RuleChainDeltas 返回指定实例未刷盘的 rule × chain 增量快照（供规则流向图合并）。
func (v *InstanceView) RuleChainDeltas() []RuleChainRow {
	if v == nil || v.inst == nil || len(v.inst.ruleChains) == 0 {
		return nil
	}
	out := make([]RuleChainRow, 0, len(v.inst.ruleChains))
	for _, rc := range v.inst.ruleChains {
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

// MergeTrendInWindow 将未刷盘的分钟增量按与 SQLite 完全一致的闭区间 [startKey, endKey] 及桶口径合并进趋势点列表。
// 当 hourly=true 时按分钟对应小时键（YYYY-MM-DDTHH:00:00）过滤与分桶，使跨 6 小时或超分钟保留期的趋势与 hourly_stats 逐字节对齐；
// 当 hourly=false 时按分钟键（YYYY-MM-DDTHH:MM:00）过滤与分桶，与 minute_stats 对齐。
func (v *InstanceView) MergeTrendInWindow(
	base []TrafficTrendPoint,
	startKey, endKey string,
	hourly bool,
	bucketMinutes int,
	tzOffsetMinutes int,
) []TrafficTrendPoint {
	if bucketMinutes <= 0 {
		bucketMinutes = 1
	}
	if v == nil || v.inst == nil || len(v.inst.minutes) == 0 {
		out := make([]TrafficTrendPoint, len(base))
		copy(out, base)
		return out
	}

	merged := make(map[string]TrafficTrendPoint, len(base)+len(v.inst.minutes))
	for _, pt := range base {
		merged[pt.Time] = pt
	}
	for mKey, b := range v.inst.minutes {
		cmpKey := mKey
		if hourly {
			if len(mKey) < 13 {
				continue
			}
			cmpKey = mKey[:13] + ":00:00"
		}
		if (startKey != "" && cmpKey < startKey) || (endKey != "" && cmpKey > endKey) {
			continue
		}
		bKey := BucketMinuteKey(cmpKey, bucketMinutes, tzOffsetMinutes)
		pt := merged[bKey]
		pt.Time = bKey
		pt.Upload += b.upload
		pt.Download += b.download
		merged[bKey] = pt
	}

	out := make([]TrafficTrendPoint, 0, len(merged))
	for _, pt := range merged {
		out = append(out, pt)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time < out[j].Time })
	return out
}

// MergeTrend 将未刷盘的分钟增量按默认闭区间 [now-windowMinutes, now] 与分桶规则合并进趋势点列表（支持本地时区日桶对齐）。
func (v *InstanceView) MergeTrend(base []TrafficTrendPoint, windowMinutes, bucketMinutes int, nowMS int64, tzOffsetMinutes int) []TrafficTrendPoint {
	if nowMS <= 0 {
		nowMS = time.Now().UTC().UnixMilli()
	}
	startKey := ""
	if windowMinutes > 0 {
		startKey = normalize.ToMinuteKey(time.UnixMilli(nowMS - int64(windowMinutes)*60*1000).UTC())
	}
	endKey := normalize.ToMinuteKey(time.UnixMilli(nowMS).UTC())
	return v.MergeTrendInWindow(base, startKey, endKey, false, bucketMinutes, tzOffsetMinutes)
}

// MergeHourly 将未刷盘的分钟增量按小时合并进小时统计列表。
func (v *InstanceView) MergeHourly(base []HourlyStats, limit int) []HourlyStats {
	if v == nil || v.inst == nil || len(v.inst.minutes) == 0 {
		return base
	}
	merged := make(map[string]HourlyStats, len(base)+4)
	for _, h := range base {
		merged[h.Hour] = h
	}
	for mKey, b := range v.inst.minutes {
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

func mergeDomainMapWithTopK(
	src map[string]*domainDelta,
	base []DomainStats,
	limit int,
	mergeSetsOnExisting bool,
	filter func(delta *domainDelta) bool,
) []DomainStats {
	mergedBase := make(map[string]DomainStats, len(base))
	for _, d := range base {
		mergedBase[d.Domain] = d
	}

	var (
		topK     topKCollector[*domainDelta]
		unlimNew []*domainDelta
	)
	if limit > 0 {
		topK = newTopKCollector(limit, domainDeltaTotalBetter)
	}
	for dom, delta := range src {
		if filter != nil && !filter(delta) {
			continue
		}
		if cur, exists := mergedBase[dom]; exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			cur.LastSeen = normalize.MaxTimestamp(cur.LastSeen, delta.lastSeen)
			if mergeSetsOnExisting {
				cur.IPs = mergeStringSet(cur.IPs, delta.ips)
				cur.Rules = mergeStringSet(cur.Rules, delta.rules)
				cur.Chains = mergeStringSet(cur.Chains, delta.chains)
			}
			mergedBase[dom] = cur
			continue
		}
		if limit > 0 {
			topK.push(delta)
		} else {
			unlimNew = append(unlimNew, delta)
		}
	}

	extra := topK.items
	if limit <= 0 {
		extra = unlimNew
	}
	out := make([]DomainStats, 0, len(mergedBase)+len(extra))
	for _, d := range mergedBase {
		out = append(out, d)
	}
	for _, delta := range extra {
		out = append(out, domainDeltaToStats(delta.domain, delta))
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

func mergeIPMapWithTopK(
	src map[string]*ipDelta,
	base []IPStats,
	limit int,
	mergeSetsOnExisting bool,
	includeRules bool,
	filter func(delta *ipDelta) bool,
) []IPStats {
	mergedBase := make(map[string]IPStats, len(base))
	for _, item := range base {
		mergedBase[item.IP] = item
	}

	var (
		topK     topKCollector[*ipDelta]
		unlimNew []*ipDelta
	)
	if limit > 0 {
		topK = newTopKCollector(limit, ipDeltaTotalBetter)
	}
	for ip, delta := range src {
		if filter != nil && !filter(delta) {
			continue
		}
		if cur, exists := mergedBase[ip]; exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			cur.LastSeen = normalize.MaxTimestamp(cur.LastSeen, delta.lastSeen)
			if mergeSetsOnExisting {
				cur.Domains = mergeStringSet(cur.Domains, delta.domains)
				cur.Chains = mergeStringSet(cur.Chains, delta.chains)
				if includeRules {
					cur.Rules = mergeStringSet(cur.Rules, delta.rules)
				}
			}
			mergedBase[ip] = cur
			continue
		}
		if limit > 0 {
			topK.push(delta)
		} else {
			unlimNew = append(unlimNew, delta)
		}
	}

	extra := topK.items
	if limit <= 0 {
		extra = unlimNew
	}
	out := make([]IPStats, 0, len(mergedBase)+len(extra))
	for _, item := range mergedBase {
		out = append(out, item)
	}
	for _, delta := range extra {
		out = append(out, ipDeltaToStats(delta.ip, delta, includeRules))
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

// MergeDomains 合并域名统计并按总流量降序截取 limit 条。
func (v *InstanceView) MergeDomains(base []DomainStats, limit int) []DomainStats {
	if v == nil || v.inst == nil || len(v.inst.domains) == 0 {
		return base
	}
	return mergeDomainMapWithTopK(v.inst.domains, base, limit, true, nil)
}

// MergeDomainsPage 将未刷盘域名增量合并到数据库分页结果中（严格对齐 neko-master realtime.store.ts:823-887）：
// 数据库已按 offset/limit 取出当页，实时增量合并进当页已存在的键；
// 仅在第 0 页（offset==0）注入实时新出现的键以避免翻页边界漂移，总数为 dbTotal + addedCount。
func (v *InstanceView) MergeDomainsPage(base PaginatedDomainStats, opts PageOptions) PaginatedDomainStats {
	if v == nil || v.inst == nil || len(v.inst.domains) == 0 {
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
	asc := strings.EqualFold(opts.SortOrder, "asc")

	mergedBase := make(map[string]DomainStats, len(base.Data))
	for _, d := range base.Data {
		if search != "" && !strings.Contains(strings.ToLower(d.Domain), search) {
			continue
		}
		if opts.OwnServiceOnly && !matchesOwnDomainSet(d.Domain, opts.OwnDomains) {
			continue
		}
		mergedBase[d.Domain] = d
	}

	topK := newTopKCollector(limit, domainDeltaPageBetter(opts.SortBy, asc))
	addedCount := 0
	for dom, delta := range v.inst.domains {
		if search != "" && !strings.Contains(strings.ToLower(dom), search) {
			continue
		}
		if opts.OwnServiceOnly && !matchesOwnDomainSet(dom, opts.OwnDomains) {
			continue
		}
		if cur, exists := mergedBase[dom]; exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			cur.LastSeen = normalize.MaxTimestamp(cur.LastSeen, delta.lastSeen)
			cur.IPs = mergeStringSet(cur.IPs, delta.ips)
			cur.Rules = mergeStringSet(cur.Rules, delta.rules)
			cur.Chains = mergeStringSet(cur.Chains, delta.chains)
			mergedBase[dom] = cur
			continue
		}
		// 非首页不注入实时新增键，避免后续页边界漂移（对齐 neko-master）。
		if offset > 0 {
			continue
		}
		addedCount++
		topK.push(delta)
	}

	all := make([]DomainStats, 0, len(mergedBase)+len(topK.items))
	for _, d := range mergedBase {
		all = append(all, d)
	}
	for _, delta := range topK.items {
		all = append(all, domainDeltaToStats(delta.domain, delta))
	}
	sortDomains(all, opts.SortBy, opts.SortOrder)
	if len(all) > limit {
		all = all[:limit]
	}
	return PaginatedDomainStats{Data: all, Total: base.Total + addedCount}
}

// MergeIPs 合并目标 IP 统计并按总流量降序截取 limit 条。
func (v *InstanceView) MergeIPs(base []IPStats, limit int) []IPStats {
	if v == nil || v.inst == nil || len(v.inst.ips) == 0 {
		return base
	}
	return mergeIPMapWithTopK(v.inst.ips, base, limit, true, true, nil)
}

// MergeIPsPage 将未刷盘 IP 增量合并到数据库分页结果中（严格对齐 neko-master realtime.store.ts:889-950）。
func (v *InstanceView) MergeIPsPage(base PaginatedIPStats, opts PageOptions) PaginatedIPStats {
	if v == nil || v.inst == nil || len(v.inst.ips) == 0 {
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
	asc := strings.EqualFold(opts.SortOrder, "asc")

	mergedBase := make(map[string]IPStats, len(base.Data))
	for _, item := range base.Data {
		if !matchesIPSearch(item.IP, item.Domains, search) {
			continue
		}
		mergedBase[item.IP] = item
	}

	topK := newTopKCollector(limit, ipDeltaPageBetter(opts.SortBy, asc))
	addedCount := 0
	for ip, delta := range v.inst.ips {
		if !matchesIPSearchSet(ip, delta.domains, search) {
			continue
		}
		if cur, exists := mergedBase[ip]; exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			cur.LastSeen = normalize.MaxTimestamp(cur.LastSeen, delta.lastSeen)
			cur.Domains = mergeStringSet(cur.Domains, delta.domains)
			cur.Chains = mergeStringSet(cur.Chains, delta.chains)
			cur.Rules = mergeStringSet(cur.Rules, delta.rules)
			mergedBase[ip] = cur
			continue
		}
		// 非首页不注入实时新增键，避免后续页边界漂移（对齐 neko-master）。
		if offset > 0 {
			continue
		}
		addedCount++
		topK.push(delta)
	}

	all := make([]IPStats, 0, len(mergedBase)+len(topK.items))
	for _, item := range mergedBase {
		all = append(all, item)
	}
	for _, delta := range topK.items {
		all = append(all, ipDeltaToStats(delta.ip, delta, true))
	}
	sortIPs(all, opts.SortBy, opts.SortOrder)
	if len(all) > limit {
		all = all[:limit]
	}
	return PaginatedIPStats{Data: all, Total: base.Total + addedCount}
}

// MergeProxies 合并代理统计。
func (v *InstanceView) MergeProxies(base []ProxyStats) []ProxyStats {
	if v == nil || v.inst == nil || len(v.inst.proxies) == 0 {
		return base
	}
	merged := make(map[string]ProxyStats, len(base)+len(v.inst.proxies))
	for _, p := range base {
		merged[p.Chain] = p
	}
	for chain, delta := range v.inst.proxies {
		cur, exists := merged[chain]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			cur.LastSeen = normalize.MaxTimestamp(cur.LastSeen, delta.lastSeen)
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
func (v *InstanceView) MergeRules(base []RuleStats) []RuleStats {
	if v == nil || v.inst == nil || len(v.inst.rules) == 0 {
		return base
	}
	merged := make(map[string]RuleStats, len(base)+len(v.inst.rules))
	for _, r := range base {
		merged[r.Rule] = r
	}
	for rule, delta := range v.inst.rules {
		cur, exists := merged[rule]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			if delta.finalProxy != "" {
				cur.FinalProxy = delta.finalProxy
			}
			cur.LastSeen = normalize.MaxTimestamp(cur.LastSeen, delta.lastSeen)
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
func (v *InstanceView) MergeCountries(base []CountryStats, limit int) []CountryStats {
	if v == nil || v.inst == nil || len(v.inst.countries) == 0 {
		return base
	}
	merged := make(map[string]CountryStats, len(base)+len(v.inst.countries))
	for _, c := range base {
		merged[c.Country] = c
	}
	for country, delta := range v.inst.countries {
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
			cur.LastSeen = normalize.MaxTimestamp(cur.LastSeen, delta.lastSeen)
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
func (v *InstanceView) MergeDevices(base []DeviceStats, limit int) []DeviceStats {
	if v == nil || v.inst == nil || len(v.inst.devices) == 0 {
		return base
	}
	merged := make(map[string]DeviceStats, len(base)+len(v.inst.devices))
	for _, d := range base {
		merged[d.SourceIP] = d
	}
	for src, delta := range v.inst.devices {
		cur, exists := merged[src]
		if exists {
			cur.TotalUpload += delta.totalUpload
			cur.TotalDownload += delta.totalDownload
			cur.TotalConnections += delta.totalConnections
			cur.LastSeen = normalize.MaxTimestamp(cur.LastSeen, delta.lastSeen)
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
func (v *InstanceView) MergeDeviceDomains(sourceIP string, base []DomainStats, limit int) []DomainStats {
	if v == nil || v.inst == nil || len(v.inst.deviceDomains[sourceIP]) == 0 {
		return base
	}
	return mergeDomainMapWithTopK(v.inst.deviceDomains[sourceIP], base, limit, true, nil)
}

// MergeDeviceIPs 合并某设备的目标 IP 统计。
func (v *InstanceView) MergeDeviceIPs(sourceIP string, base []IPStats, limit int) []IPStats {
	if v == nil || v.inst == nil || len(v.inst.deviceIPs[sourceIP]) == 0 {
		return base
	}
	return mergeIPMapWithTopK(v.inst.deviceIPs[sourceIP], base, limit, true, false, nil)
}

// MergeProxyDomains 合并指定代理链下的域名统计。
func (v *InstanceView) MergeProxyDomains(chain string, base []DomainStats, limit int) []DomainStats {
	if v == nil || v.inst == nil || len(v.inst.domains) == 0 {
		return base
	}
	return mergeDomainMapWithTopK(v.inst.domains, base, limit, false, func(d *domainDelta) bool {
		return setMatchesChain(d.chains, chain)
	})
}

// MergeProxyIPs 合并指定代理链下的 IP 统计。
func (v *InstanceView) MergeProxyIPs(chain string, base []IPStats, limit int) []IPStats {
	if v == nil || v.inst == nil || len(v.inst.ips) == 0 {
		return base
	}
	return mergeIPMapWithTopK(v.inst.ips, base, limit, false, false, func(d *ipDelta) bool {
		return setMatchesChain(d.chains, chain)
	})
}

// MergeRuleDomains 合并指定规则下的域名统计。
func (v *InstanceView) MergeRuleDomains(rule string, base []DomainStats, limit int) []DomainStats {
	if v == nil || v.inst == nil || len(v.inst.domains) == 0 {
		return base
	}
	return mergeDomainMapWithTopK(v.inst.domains, base, limit, false, func(d *domainDelta) bool {
		return d.rules.has(rule)
	})
}

// MergeRuleIPs 合并指定规则下的 IP 统计。
func (v *InstanceView) MergeRuleIPs(rule string, base []IPStats, limit int) []IPStats {
	if v == nil || v.inst == nil || len(v.inst.ips) == 0 {
		return base
	}
	return mergeIPMapWithTopK(v.inst.ips, base, limit, false, false, func(d *ipDelta) bool {
		return d.rules.has(rule)
	})
}

// -----------------------------------------------------------------------------
// Store 便捷方法（单次读锁包装 InstanceView）
// -----------------------------------------------------------------------------

// SummaryDelta 返回实例当前的汇总未刷盘增量 (upload, download, connections)。
func (s *Store) SummaryDelta(instanceID string) (int64, int64, int64) {
	var up, down, conns int64
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		up, down, conns = v.SummaryDelta()
	})
	return up, down, conns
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
	var up, down int64
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		up, down = v.TodayDelta(now)
	})
	return up, down
}

// RuleChainDeltas 返回指定实例未刷盘的 rule × chain 增量快照（供规则流向图合并）。
func (s *Store) RuleChainDeltas(instanceID string) []RuleChainRow {
	var out []RuleChainRow
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.RuleChainDeltas()
	})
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
	var out []TrafficTrendPoint
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeTrend(base, windowMinutes, bucketMinutes, nowMS, tzOffsetMinutes)
	})
	return out
}

// MergeHourly 将未刷盘的分钟增量按小时合并进小时统计列表。
func (s *Store) MergeHourly(instanceID string, base []HourlyStats, limit int) []HourlyStats {
	var out []HourlyStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeHourly(base, limit)
	})
	return out
}

// MergeDomains 合并域名统计并按总流量降序截取 limit 条。
func (s *Store) MergeDomains(instanceID string, base []DomainStats, limit int) []DomainStats {
	var out []DomainStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeDomains(base, limit)
	})
	return out
}

// MergeDomainsPage 将未刷盘域名增量合并到数据库分页结果中。
func (s *Store) MergeDomainsPage(instanceID string, base PaginatedDomainStats, opts PageOptions) PaginatedDomainStats {
	var out PaginatedDomainStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeDomainsPage(base, opts)
	})
	return out
}

// MergeIPs 合并目标 IP 统计并按总流量降序截取 limit 条。
func (s *Store) MergeIPs(instanceID string, base []IPStats, limit int) []IPStats {
	var out []IPStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeIPs(base, limit)
	})
	return out
}

// MergeIPsPage 将未刷盘 IP 增量合并到数据库分页结果中。
func (s *Store) MergeIPsPage(instanceID string, base PaginatedIPStats, opts PageOptions) PaginatedIPStats {
	var out PaginatedIPStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeIPsPage(base, opts)
	})
	return out
}

// MergeProxies 合并代理统计。
func (s *Store) MergeProxies(instanceID string, base []ProxyStats) []ProxyStats {
	var out []ProxyStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeProxies(base)
	})
	return out
}

// MergeRules 合并规则统计。
func (s *Store) MergeRules(instanceID string, base []RuleStats) []RuleStats {
	var out []RuleStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeRules(base)
	})
	return out
}

// MergeCountries 合并国家统计。
func (s *Store) MergeCountries(instanceID string, base []CountryStats, limit int) []CountryStats {
	var out []CountryStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeCountries(base, limit)
	})
	return out
}

// MergeDevices 合并设备统计。
func (s *Store) MergeDevices(instanceID string, base []DeviceStats, limit int) []DeviceStats {
	var out []DeviceStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeDevices(base, limit)
	})
	return out
}

// MergeDeviceDomains 合并某设备的域名统计。
func (s *Store) MergeDeviceDomains(instanceID, sourceIP string, base []DomainStats, limit int) []DomainStats {
	var out []DomainStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeDeviceDomains(sourceIP, base, limit)
	})
	return out
}

// MergeDeviceIPs 合并某设备的目标 IP 统计。
func (s *Store) MergeDeviceIPs(instanceID, sourceIP string, base []IPStats, limit int) []IPStats {
	var out []IPStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeDeviceIPs(sourceIP, base, limit)
	})
	return out
}

// MergeProxyDomains 合并指定代理链下的域名统计。
func (s *Store) MergeProxyDomains(instanceID, chain string, base []DomainStats, limit int) []DomainStats {
	var out []DomainStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeProxyDomains(chain, base, limit)
	})
	return out
}

// MergeProxyIPs 合并指定代理链下的 IP 统计。
func (s *Store) MergeProxyIPs(instanceID, chain string, base []IPStats, limit int) []IPStats {
	var out []IPStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeProxyIPs(chain, base, limit)
	})
	return out
}

// MergeRuleDomains 合并指定规则下的域名统计。
func (s *Store) MergeRuleDomains(instanceID, rule string, base []DomainStats, limit int) []DomainStats {
	var out []DomainStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeRuleDomains(rule, base, limit)
	})
	return out
}

// MergeRuleIPs 合并指定规则下的 IP 统计。
func (s *Store) MergeRuleIPs(instanceID, rule string, base []IPStats, limit int) []IPStats {
	var out []IPStats
	s.WithInstanceRead(instanceID, func(v *InstanceView) {
		out = v.MergeRuleIPs(rule, base, limit)
	})
	return out
}

// -----------------------------------------------------------------------------
// 辅助函数
// -----------------------------------------------------------------------------

func matchesOwnDomainSet(domain string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	_, ok := set[norm]
	return ok
}

func setMatchesChain(chains cappedRefSet, target string) bool {
	if target == "" {
		return true
	}
	for full := range chains.entries {
		if full == target || strings.HasPrefix(full, target+normalize.ChainSeparator) {
			return true
		}
	}
	return false
}

func setToSlice(m cappedRefSet) []string {
	if len(m.entries) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(m.entries))
	for k := range m.entries {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func mergeStringSet(existing []string, extra cappedRefSet) []string {
	seen := make(map[string]struct{}, len(existing)+len(extra.entries))
	for _, s := range existing {
		if s != "" {
			seen[s] = struct{}{}
		}
	}
	for s := range extra.entries {
		if s != "" {
			seen[s] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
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

func matchesIPSearchSet(ip string, domains cappedRefSet, search string) bool {
	if search == "" {
		return true
	}
	if strings.Contains(strings.ToLower(ip), search) {
		return true
	}
	for d := range domains.entries {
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
			cmp = normalize.CompareTimestamp(a.LastSeen, b.LastSeen)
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
			cmp = normalize.CompareTimestamp(a.LastSeen, b.LastSeen)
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
