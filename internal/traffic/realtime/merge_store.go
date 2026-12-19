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
