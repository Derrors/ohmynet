// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/realtime/realtime.merger.ts
package realtime

import (
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
)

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
