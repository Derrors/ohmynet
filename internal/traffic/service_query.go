package traffic

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
)

// -----------------------------------------------------------------------------
// Instance Resolution & Query Facade (DB + Realtime Merge)
// -----------------------------------------------------------------------------

// ResolveInstance 按 ID 或名称解析目标实例；raw 为空时按 created ASC, id ASC 选首个已启用采集实例。
func (s *Service) ResolveInstance(ctx context.Context, raw string) (*mihomo.InstanceDTO, error) {
	if s.mihomo == nil {
		return nil, ErrInstanceNotFound
	}
	dto, err := s.mihomo.ResolveInstance(ctx, raw)
	if err != nil {
		if errors.Is(err, mihomo.ErrNotFound) {
			return nil, ErrInstanceNotFound
		}
		return nil, err
	}
	return dto, nil
}

func (s *Service) trackedConnectionsCount(instanceID string) int {
	s.colMu.Lock()
	c := s.collectors[instanceID]
	s.colMu.Unlock()
	if c == nil {
		return 0
	}
	return c.Status().TrackedConnections
}

// GetSummary 查询单实例概览统计并合并实时内存增量。
func (s *Service) GetSummary(ctx context.Context, inst *mihomo.InstanceDTO, tr query.TimeRange) (realtime.StatsSummary, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	refNow := s.clock().UTC()
	includeRT := s.repo.Router().ShouldIncludeRealtimeAt(tr, refNow)
	var (
		sum         query.SummaryTotals
		topDomains  []realtime.DomainStats
		topIPs      []realtime.IPStats
		proxyStats  []realtime.ProxyStats
		ruleStats   []realtime.RuleStats
		hourlyStats []realtime.HourlyStats
		todayUp     int64
		todayDown   int64
	)

	if err := s.withConsistentRead(qCtx, inst.ID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		dbSum, err := txRepo.GetSummary(txCtx, inst.ID, tr.Start, tr.End)
		if err != nil {
			return err
		}
		dbTopDomains, err := txRepo.GetTopDomainsLight(txCtx, inst.ID, 10, tr.Start, tr.End)
		if err != nil {
			return err
		}
		dbTopIPs, err := txRepo.GetTopIPsLight(txCtx, inst.ID, 10, tr.Start, tr.End)
		if err != nil {
			return err
		}
		dbProxyStats, err := txRepo.GetProxyStats(txCtx, inst.ID, tr.Start, tr.End)
		if err != nil {
			return err
		}
		dbRuleStats, err := txRepo.GetRuleStats(txCtx, inst.ID, tr.Start, tr.End)
		if err != nil {
			return err
		}
		// hourlyStats 与 neko-master stats.service.ts:277 保持一致，直接读取落库小时统计（不合并未刷盘内存增量）。
		dbHourlyStats, err := txRepo.GetHourlyStats(txCtx, inst.ID, 24, tr.Start, tr.End)
		if err != nil {
			return err
		}
		dbTodayUp, dbTodayDown, todayWin, err := txRepo.GetTrafficInRangeAt(txCtx, inst.ID, tr.Start, tr.End, refNow)
		if err != nil {
			return err
		}

		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				up, down, conns := v.SummaryDelta()
				dbSum.TotalUpload += up
				dbSum.TotalDownload += down
				dbSum.TotalConnections += conns
				dbTopDomains = v.MergeDomains(dbTopDomains, 10)
				dbTopIPs = v.MergeIPs(dbTopIPs, 10)
				dbProxyStats = mergeProxyStatsFirstHop(v.MergeProxies(dbProxyStats))
				dbRuleStats = v.MergeRules(dbRuleStats)
				dUp, dDown := v.RangeDelta(todayWin.StartKey, todayWin.EndKey, todayWin.Hourly)
				dbTodayUp += dUp
				dbTodayDown += dDown
			})
			dbTopIPs = txRepo.PopulateGeoIPs(txCtx, dbTopIPs)
		}

		sum = dbSum
		topDomains = dbTopDomains
		topIPs = dbTopIPs
		proxyStats = dbProxyStats
		ruleStats = dbRuleStats
		hourlyStats = dbHourlyStats
		todayUp = dbTodayUp
		todayDown = dbTodayDown
		return nil
	}); err != nil {
		return realtime.StatsSummary{}, err
	}
	s.annotateOwnServiceDomains(qCtx, topDomains)

	return realtime.StatsSummary{
		Instance: &realtime.InstanceSummaryInfo{
			ID:             inst.ID,
			Name:           inst.Name,
			Enabled:        inst.Enabled,
			CollectTraffic: inst.CollectTraffic,
		},
		TotalConnections:  sum.TotalConnections,
		TotalUpload:       sum.TotalUpload,
		TotalDownload:     sum.TotalDownload,
		TotalDomains:      sum.UniqueDomains,
		TotalIPs:          sum.UniqueIPs,
		TotalRules:        len(ruleStats),
		TotalProxies:      len(proxyStats),
		TodayUpload:       todayUp,
		TodayDownload:     todayDown,
		ActiveConnections: s.trackedConnectionsCount(inst.ID),
		TopDomains:        topDomains,
		TopIPs:            topIPs,
		ProxyStats:        proxyStats,
		RuleStats:         ruleStats,
		HourlyStats:       hourlyStats,
	}, nil
}

// GetGlobalSummary 查询所有实例的全局流量汇总（与 neko-master stats.service.ts:464 一致，直接读库不合并实时增量）。
func (s *Service) GetGlobalSummary(ctx context.Context) (realtime.GlobalSummary, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	instCount := 0
	if s.mihomo != nil {
		if list, err := s.mihomo.ListInstances(qCtx); err == nil {
			instCount = len(list)
		}
	}
	var out realtime.GlobalSummary
	if err := s.withReadTx(qCtx, func(txCtx context.Context, txRepo *query.Repository) error {
		var err error
		out, err = txRepo.GetGlobalSummary(txCtx, instCount)
		return err
	}); err != nil {
		return realtime.GlobalSummary{}, err
	}
	return out, nil
}

// GetDomainsPaginated 分页查询域名统计并按需合并实时增量（对齐 neko-master stats.service.ts:470-490；支持 own_service 标注与过滤）。
func (s *Service) GetDomainsPaginated(ctx context.Context, instanceID string, tr query.TimeRange, opts realtime.PageOptions) (realtime.PaginatedDomainStats, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	ownSet := s.getOwnDomains(qCtx)
	if opts.OwnServiceOnly {
		if len(ownSet) == 0 {
			return realtime.PaginatedDomainStats{Data: []realtime.DomainStats{}, Total: 0}, nil
		}
		opts.OwnDomains = ownSet
	}

	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var res realtime.PaginatedDomainStats
	if err := s.withConsistentRead(qCtx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		dbRes, err := txRepo.GetDomainStatsPaginated(txCtx, instanceID, opts, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				res = v.MergeDomainsPage(dbRes, opts)
			})
			return nil
		}
		res = dbRes
		return nil
	}); err != nil {
		return realtime.PaginatedDomainStats{Data: []realtime.DomainStats{}}, err
	}
	if len(ownSet) > 0 {
		for i := range res.Data {
			norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(res.Data[i].Domain), "."))
			_, res.Data[i].OwnService = ownSet[norm]
		}
	}
	return res, nil
}

// GetIPsPaginated 分页查询目标 IP 统计并按需合并实时增量与 GeoIP 缓存（对齐 neko-master stats.service.ts:537-557）。
func (s *Service) GetIPsPaginated(ctx context.Context, instanceID string, tr query.TimeRange, opts realtime.PageOptions) (realtime.PaginatedIPStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out realtime.PaginatedIPStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		dbRes, err := txRepo.GetIPStatsPaginated(txCtx, instanceID, opts, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			var merged realtime.PaginatedIPStats
			rt.WithRead(func(v *realtime.InstanceView) {
				merged = v.MergeIPsPage(dbRes, opts)
			})
			merged.Data = txRepo.PopulateGeoIPs(txCtx, merged.Data)
			out = merged
			return nil
		}
		out = dbRes
		return nil
	}); err != nil {
		return realtime.PaginatedIPStats{Data: []realtime.IPStats{}}, err
	}
	return out, nil
}

// GetProxyStats 查询代理统计并按首跳合并实时增量。
func (s *Service) GetProxyStats(ctx context.Context, instanceID string, tr query.TimeRange) ([]realtime.ProxyStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.ProxyStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetProxyStats(txCtx, instanceID, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = mergeProxyStatsFirstHop(v.MergeProxies(base))
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetProxyDomains 查询某代理链下域名排行并合并实时增量。
func (s *Service) GetProxyDomains(ctx context.Context, instanceID, chain string, tr query.TimeRange, limit int) ([]realtime.DomainStats, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.DomainStats
	if err := s.withConsistentRead(qCtx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetProxyDomains(txCtx, instanceID, chain, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeProxyDomains(chain, base, limit)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	s.annotateOwnServiceDomains(qCtx, out)
	return out, nil
}

// GetProxyIPs 查询某代理链下 IP 排行并合并实时增量。
func (s *Service) GetProxyIPs(ctx context.Context, instanceID, chain string, tr query.TimeRange, limit int) ([]realtime.IPStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.IPStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetProxyIPs(txCtx, instanceID, chain, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			var merged []realtime.IPStats
			rt.WithRead(func(v *realtime.InstanceView) {
				merged = v.MergeProxyIPs(chain, base, limit)
			})
			out = txRepo.PopulateGeoIPs(txCtx, merged)
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetRuleStats 查询规则统计并合并实时增量。
func (s *Service) GetRuleStats(ctx context.Context, instanceID string, tr query.TimeRange) ([]realtime.RuleStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.RuleStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetRuleStats(txCtx, instanceID, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeRules(base)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetRuleDomains 查询某规则下域名排行并合并实时增量。
func (s *Service) GetRuleDomains(ctx context.Context, instanceID, rule string, tr query.TimeRange, limit int) ([]realtime.DomainStats, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.DomainStats
	if err := s.withConsistentRead(qCtx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetRuleDomains(txCtx, instanceID, rule, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeRuleDomains(rule, base, limit)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	s.annotateOwnServiceDomains(qCtx, out)
	return out, nil
}

// GetRuleIPs 查询某规则下 IP 排行并合并实时增量。
func (s *Service) GetRuleIPs(ctx context.Context, instanceID, rule string, tr query.TimeRange, limit int) ([]realtime.IPStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.IPStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetRuleIPs(txCtx, instanceID, rule, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			var merged []realtime.IPStats
			rt.WithRead(func(v *realtime.InstanceView) {
				merged = v.MergeRuleIPs(rule, base, limit)
			})
			out = txRepo.PopulateGeoIPs(txCtx, merged)
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetRuleChainFlow 查询单规则链流向图并按需合并实时增量。
func (s *Service) GetRuleChainFlow(ctx context.Context, instanceID, rule string, tr query.TimeRange) (realtime.RuleChainFlow, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out realtime.RuleChainFlow
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		var rtRows []realtime.RuleChainRow
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				rtRows = v.RuleChainDeltas()
			})
		}
		var err error
		out, err = txRepo.GetRuleChainFlow(txCtx, instanceID, rule, tr.Start, tr.End, rtRows)
		return err
	}); err != nil {
		return realtime.RuleChainFlow{}, err
	}
	return out, nil
}

// GetAllRuleChainFlows 查询全量规则链流向 DAG 并按需合并实时增量。
func (s *Service) GetAllRuleChainFlows(ctx context.Context, instanceID string, tr query.TimeRange) (realtime.RuleChainFlowAll, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out realtime.RuleChainFlowAll
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		var rtRows []realtime.RuleChainRow
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				rtRows = v.RuleChainDeltas()
			})
		}
		var err error
		out, err = txRepo.GetAllRuleChainFlows(txCtx, instanceID, tr.Start, tr.End, rtRows)
		return err
	}); err != nil {
		return realtime.RuleChainFlowAll{}, err
	}
	return out, nil
}

// GetCountryStats 查询国家/地区流量统计并合并实时增量。
func (s *Service) GetCountryStats(ctx context.Context, instanceID string, tr query.TimeRange, limit int) ([]realtime.CountryStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.CountryStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetCountryStats(txCtx, instanceID, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeCountries(base, limit)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetDeviceStats 查询设备流量统计并合并实时增量。
func (s *Service) GetDeviceStats(ctx context.Context, instanceID string, tr query.TimeRange, limit int) ([]realtime.DeviceStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.DeviceStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetDevices(txCtx, instanceID, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeDevices(base, limit)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// RecentSourceIPs 返回最近 window 时间窗口内所有已启用 mihomo 实例上观测到的去重源 IP 列表。
// 仅暴露源 IP 字符串，不包含任何连接明细、域名或流量计数；供 device 模块经最小接口只读消费。
func (s *Service) RecentSourceIPs(ctx context.Context, window time.Duration) ([]string, error) {
	if window <= 0 {
		window = 10 * time.Minute
	}
	if window > 24*time.Hour {
		window = 24 * time.Hour
	}
	if s.mihomo == nil {
		return []string{}, nil
	}
	instances, err := s.mihomo.ListInstances(ctx)
	if err != nil {
		return nil, fmt.Errorf("list mihomo instances for recent source IPs: %w", err)
	}
	now := s.clock().UTC()
	tr := query.TimeRange{
		Start: now.Add(-window).Format(time.RFC3339),
		End:   now.Format(time.RFC3339),
	}
	seen := make(map[string]struct{})
	for _, inst := range instances {
		if !inst.Enabled {
			continue
		}
		devs, err := s.GetDeviceStats(ctx, inst.ID, tr, 500)
		if err != nil {
			continue
		}
		for _, d := range devs {
			ip := strings.TrimSpace(d.SourceIP)
			if ip != "" {
				seen[ip] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out, nil
}

// GetDeviceDomains 查询指定设备的域名排行并合并实时增量。
func (s *Service) GetDeviceDomains(ctx context.Context, instanceID, sourceIP string, tr query.TimeRange, limit int) ([]realtime.DomainStats, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.DomainStats
	if err := s.withConsistentRead(qCtx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetDeviceDomains(txCtx, instanceID, sourceIP, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeDeviceDomains(sourceIP, base, limit)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	s.annotateOwnServiceDomains(qCtx, out)
	return out, nil
}

// GetDeviceIPs 查询指定设备的 IP 排行并合并实时增量。
func (s *Service) GetDeviceIPs(ctx context.Context, instanceID, sourceIP string, tr query.TimeRange, limit int) ([]realtime.IPStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.IPStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetDeviceIPs(txCtx, instanceID, sourceIP, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			var merged []realtime.IPStats
			rt.WithRead(func(v *realtime.InstanceView) {
				merged = v.MergeDeviceIPs(sourceIP, base, limit)
			})
			out = txRepo.PopulateGeoIPs(txCtx, merged)
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetHourlyStats 查询小时统计（与 neko-master stats.service.ts:1428 一致，直接读库）。
func (s *Service) GetHourlyStats(ctx context.Context, instanceID string, tr query.TimeRange, hours int) ([]realtime.HourlyStats, error) {
	var out []realtime.HourlyStats
	if err := s.withReadTx(ctx, func(txCtx context.Context, txRepo *query.Repository) error {
		var err error
		out, err = txRepo.GetHourlyStats(txCtx, instanceID, hours, tr.Start, tr.End)
		return err
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetTrafficTrend 查询原始粒度流量趋势并合并实时增量（统一参考时刻、闭区间及分钟/小时桶口径）。
func (s *Service) GetTrafficTrend(ctx context.Context, instanceID string, tr query.TimeRange, minutes int) ([]realtime.TrafficTrendPoint, error) {
	refNow := s.clock().UTC()
	includeRT := s.repo.Router().ShouldIncludeRealtimeAt(tr, refNow)
	var out []realtime.TrafficTrendPoint
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, effBucket, win, err := txRepo.GetTrafficTrendAt(txCtx, instanceID, minutes, tr.Start, tr.End, refNow)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeTrendInWindow(base, win.StartKey, win.EndKey, win.Hourly, effBucket, 0)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetTrafficTrendAggregated 查询分桶聚合流量趋势；当实际分桶与请求分桶不同（如超过分钟保留期自动升档至 60m）
// 时在每个点上标注 bucketMinutes（对照 stats.service.test.ts），并以统一参考时刻对齐 SQLite 与实时窗口。
func (s *Service) GetTrafficTrendAggregated(
	ctx context.Context,
	instanceID string,
	tr query.TimeRange,
	minutes int,
	bucketMinutes int,
	tzOffsetMinutes int,
) ([]realtime.TrafficTrendPoint, error) {
	refNow := s.clock().UTC()
	includeRT := s.repo.Router().ShouldIncludeRealtimeAt(tr, refNow)
	var (
		points          []realtime.TrafficTrendPoint
		effectiveBucket int
	)
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, effBucket, win, err := txRepo.GetTrafficTrendAggregatedAt(txCtx, instanceID, minutes, bucketMinutes, tr.Start, tr.End, tzOffsetMinutes, refNow)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				base = v.MergeTrendInWindow(base, win.StartKey, win.EndKey, win.Hourly, effBucket, tzOffsetMinutes)
			})
		}
		points = base
		effectiveBucket = effBucket
		return nil
	}); err != nil {
		return nil, err
	}
	if effectiveBucket != bucketMinutes {
		out := make([]realtime.TrafficTrendPoint, len(points))
		for i, pt := range points {
			pt.BucketMinutes = effectiveBucket
			out[i] = pt
		}
		return out, nil
	}
	return points, nil
}

func mergeProxyStatsFirstHop(rows []realtime.ProxyStats) []realtime.ProxyStats {
	merged := make(map[string]realtime.ProxyStats, len(rows))
	for _, r := range rows {
		hop := strings.TrimSpace(strings.Split(r.Chain, ">")[0])
		if hop == "" {
			hop = "DIRECT"
		}
		cur, exists := merged[hop]
		if exists {
			cur.TotalUpload += r.TotalUpload
			cur.TotalDownload += r.TotalDownload
			cur.TotalConnections += r.TotalConnections
			cur.LastSeen = normalize.MaxTimestamp(cur.LastSeen, r.LastSeen)
			merged[hop] = cur
		} else {
			r.Chain = hop
			r.LastSeen = normalize.CanonicalizeTimestamp(r.LastSeen)
			merged[hop] = r
		}
	}
	out := make([]realtime.ProxyStats, 0, len(merged))
	for _, p := range merged {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		ti := out[i].TotalUpload + out[i].TotalDownload
		tj := out[j].TotalUpload + out[j].TotalDownload
		if ti != tj {
			return ti > tj
		}
		return out[i].Chain < out[j].Chain
	})
	return out
}
