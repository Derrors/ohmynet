// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/websocket/websocket.server.ts
//   - apps/collector/src/modules/websocket/message.parser.ts
package traffic

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
)

type wsStatsSnapshot struct {
	local          realtime.StatsSummary
	sumTotals      query.SummaryTotals
	hasSumTotals   bool
	todayUp        int64
	todayDown      int64
	todayWin       query.TrafficWindow
	hasToday       bool
	topDomains     []realtime.DomainStats
	hasTopDomains  bool
	topIPs         []realtime.IPStats
	hasTopIPs      bool
	proxyStats     []realtime.ProxyStats
	hasProxyStats  bool
	ruleStats      []realtime.RuleStats
	hasRuleStats   bool
	countryStats   []realtime.CountryStats
	hasCountries   bool
	deviceStats    []realtime.DeviceStats
	hasDevices     bool
	trendBase      []realtime.TrafficTrendPoint
	trendEffBucket int
	trendWin       query.TrafficWindow
	hasTrend       bool
	devDomains     []realtime.DomainStats
	hasDevDomains  bool
	devIPs         []realtime.IPStats
	hasDevIPs      bool
	prxDomains     []realtime.DomainStats
	hasPrxDomains  bool
	prxIPs         []realtime.IPStats
	hasPrxIPs      bool
	rlDomains      []realtime.DomainStats
	hasRlDomains   bool
	rlIPs          []realtime.IPStats
	hasRlIPs       bool
	domPage        realtime.PaginatedDomainStats
	domPageOpts    realtime.PageOptions
	hasDomPage     bool
	ipPage         realtime.PaginatedIPStats
	hasIPPage      bool
	ruleChainRT    []realtime.RuleChainRow
}

func (s *WSServer) buildStatsPayload(ctx context.Context, inst *mihomo.InstanceDTO, st wsClientState, now time.Time) ([]byte, bool) {
	if ctx.Err() != nil || inst == nil {
		return nil, false
	}

	qCtx, cancel := s.svc.withQueryTimeout(ctx)
	defer cancel()

	// 预先读取自有服务域名集合（不持实时锁与 DB 读事务），供多个域名维度复用。
	needOwnDomains := (st.includeSummary && st.summaryFields.topDomains) ||
		st.deviceSourceIP != "" ||
		st.proxyChain != "" ||
		st.ruleName != "" ||
		st.domainsPage != nil
	var ownSet map[string]struct{}
	if needOwnDomains {
		ownSet = s.svc.getOwnDomains(qCtx)
	}

	refNow := s.svc.clock().UTC()
	includeRT := s.svc.repo.Router().ShouldIncludeRealtimeAt(st.timeRange, refNow)

	var summary realtime.StatsSummary
	var hasTrend bool
	buildErr := s.svc.withConsistentRead(qCtx, inst.ID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		snap := newWSStatsSnapshot(inst)
		readWSSummaryAndTrend(txCtx, txRepo, inst.ID, st, refNow, &snap)
		readWSDetailsAndPages(txCtx, txRepo, inst.ID, st, ownSet, &snap)
		mergeWSRealtimeAndEnrich(txCtx, txRepo, inst.ID, st, ownSet, includeRT, rt, &snap)
		summary = s.assembleWSStatsSummary(inst.ID, st, &snap)
		hasTrend = snap.hasTrend
		return nil
	})
	if buildErr != nil || ctx.Err() != nil {
		return nil, false
	}

	annotateWSOwnDomains(&summary, ownSet)

	msg := WSMessage{
		Type:      "stats",
		Instance:  inst.ID,
		Data:      &summary,
		Timestamp: now.Format(time.RFC3339Nano),
	}
	if st.timeRange.Active {
		start := st.timeRange.Start
		end := st.timeRange.End
		msg.Start = &start
		msg.End = &end
	}
	if hasTrend {
		trendMinutes := st.trendMinutes
		trendBucketMinutes := st.trendBucketMinutes
		tzOffsetMinutes := st.tzOffsetMinutes
		msg.TrendMinutes = &trendMinutes
		msg.TrendBucketMinutes = &trendBucketMinutes
		msg.TZOffsetMinutes = &tzOffsetMinutes
	}

	payload, err := json.Marshal(msg)
	if err != nil {
		return nil, false
	}
	return payload, true
}

func newWSStatsSnapshot(inst *mihomo.InstanceDTO) wsStatsSnapshot {
	return wsStatsSnapshot{
		local: realtime.StatsSummary{
			Instance: &realtime.InstanceSummaryInfo{
				ID:             inst.ID,
				Name:           inst.Name,
				Enabled:        inst.Enabled,
				CollectTraffic: inst.CollectTraffic,
			},
			TopDomains:  []realtime.DomainStats{},
			TopIPs:      []realtime.IPStats{},
			ProxyStats:  []realtime.ProxyStats{},
			HourlyStats: []realtime.HourlyStats{},
		},
	}
}

func readWSSummaryAndTrend(
	txCtx context.Context,
	txRepo *query.Repository,
	instanceID string,
	st wsClientState,
	refNow time.Time,
	snap *wsStatsSnapshot,
) {
	tr := st.timeRange
	if st.includeSummary {
		if st.summaryFields.totals {
			if v, err := txRepo.GetSummary(txCtx, instanceID, tr.Start, tr.End); err == nil {
				snap.sumTotals = v
				snap.hasSumTotals = true
			}
			if up, down, win, err := txRepo.GetTrafficInRangeAt(txCtx, instanceID, tr.Start, tr.End, refNow); err == nil {
				snap.todayUp, snap.todayDown, snap.todayWin = up, down, win
				snap.hasToday = true
			}
		}
		if st.summaryFields.topDomains {
			if v, err := txRepo.GetTopDomainsLight(txCtx, instanceID, 10, tr.Start, tr.End); err == nil {
				snap.topDomains = v
				snap.hasTopDomains = true
			}
		}
		if st.summaryFields.topIPs {
			if v, err := txRepo.GetTopIPsLight(txCtx, instanceID, 10, tr.Start, tr.End); err == nil {
				snap.topIPs = v
				snap.hasTopIPs = true
			}
		}
		if st.summaryFields.proxyStats || st.summaryFields.totals {
			if v, err := txRepo.GetProxyStats(txCtx, instanceID, tr.Start, tr.End); err == nil {
				snap.proxyStats = v
				snap.hasProxyStats = true
			}
		}
		if st.summaryFields.ruleStats || st.summaryFields.totals {
			if v, err := txRepo.GetRuleStats(txCtx, instanceID, tr.Start, tr.End); err == nil {
				snap.ruleStats = v
				snap.hasRuleStats = true
			}
		}
		if st.summaryFields.hourlyStats {
			if v, err := txRepo.GetHourlyStats(txCtx, instanceID, 24, tr.Start, tr.End); err == nil {
				snap.local.HourlyStats = v
			}
		}
		if st.summaryFields.countryStats {
			if v, err := txRepo.GetCountryStats(txCtx, instanceID, 50, tr.Start, tr.End); err == nil {
				snap.countryStats = v
				snap.hasCountries = true
			}
		}
		if st.summaryFields.deviceStats {
			if v, err := txRepo.GetDevices(txCtx, instanceID, 50, tr.Start, tr.End); err == nil {
				snap.deviceStats = v
				snap.hasDevices = true
			}
		}
	}

	if st.includeTrend {
		if base, effBucket, win, err := txRepo.GetTrafficTrendAggregatedAt(txCtx, instanceID, st.trendMinutes, st.trendBucketMinutes, tr.Start, tr.End, st.tzOffsetMinutes, refNow); err == nil {
			snap.trendBase = base
			snap.trendEffBucket = effBucket
			snap.trendWin = win
			snap.hasTrend = true
		}
	}
}

func readWSDetailsAndPages(
	txCtx context.Context,
	txRepo *query.Repository,
	instanceID string,
	st wsClientState,
	ownSet map[string]struct{},
	snap *wsStatsSnapshot,
) {
	tr := st.timeRange
	if st.deviceSourceIP != "" {
		snap.local.DeviceDetailSourceIP = st.deviceSourceIP
		if v, err := txRepo.GetDeviceDomains(txCtx, instanceID, st.deviceSourceIP, st.deviceDetailLimit, tr.Start, tr.End); err == nil {
			snap.devDomains = v
			snap.hasDevDomains = true
		}
		if v, err := txRepo.GetDeviceIPs(txCtx, instanceID, st.deviceSourceIP, st.deviceDetailLimit, tr.Start, tr.End); err == nil {
			snap.devIPs = v
			snap.hasDevIPs = true
		}
	}
	if st.proxyChain != "" {
		snap.local.ProxyDetailChain = st.proxyChain
		if v, err := txRepo.GetProxyDomains(txCtx, instanceID, st.proxyChain, st.proxyDetailLimit, tr.Start, tr.End); err == nil {
			snap.prxDomains = v
			snap.hasPrxDomains = true
		}
		if v, err := txRepo.GetProxyIPs(txCtx, instanceID, st.proxyChain, st.proxyDetailLimit, tr.Start, tr.End); err == nil {
			snap.prxIPs = v
			snap.hasPrxIPs = true
		}
	}
	if st.ruleName != "" {
		snap.local.RuleDetailName = st.ruleName
		if v, err := txRepo.GetRuleDomains(txCtx, instanceID, st.ruleName, st.ruleDetailLimit, tr.Start, tr.End); err == nil {
			snap.rlDomains = v
			snap.hasRlDomains = true
		}
		if v, err := txRepo.GetRuleIPs(txCtx, instanceID, st.ruleName, st.ruleDetailLimit, tr.Start, tr.End); err == nil {
			snap.rlIPs = v
			snap.hasRlIPs = true
		}
	}
	if st.domainsPage != nil {
		snap.domPageOpts = *st.domainsPage
		if snap.domPageOpts.OwnServiceOnly && len(ownSet) == 0 {
			snap.domPage = realtime.PaginatedDomainStats{Data: []realtime.DomainStats{}, Total: 0}
			snap.hasDomPage = true
		} else {
			if snap.domPageOpts.OwnServiceOnly {
				snap.domPageOpts.OwnDomains = ownSet
			}
			if v, err := txRepo.GetDomainStatsPaginated(txCtx, instanceID, snap.domPageOpts, tr.Start, tr.End); err == nil {
				snap.domPage = v
				snap.hasDomPage = true
			}
		}
	}
	if st.ipsPage != nil {
		if v, err := txRepo.GetIPStatsPaginated(txCtx, instanceID, *st.ipsPage, tr.Start, tr.End); err == nil {
			snap.ipPage = v
			snap.hasIPPage = true
		}
	}
}

func mergeWSRealtimeAndEnrich(
	txCtx context.Context,
	txRepo *query.Repository,
	instanceID string,
	st wsClientState,
	ownSet map[string]struct{},
	includeRT bool,
	rt *realtime.PinnedInstance,
	snap *wsStatsSnapshot,
) {
	// 在单次实时读锁内原子合并所有已订阅维度，避免重复克隆与跨组件撕裂。
	if includeRT && rt != nil {
		rt.WithRead(func(v *realtime.InstanceView) {
			if snap.hasSumTotals {
				up, down, conns := v.SummaryDelta()
				snap.sumTotals.TotalUpload += up
				snap.sumTotals.TotalDownload += down
				snap.sumTotals.TotalConnections += conns
			}
			if snap.hasToday {
				dUp, dDown := v.RangeDelta(snap.todayWin.StartKey, snap.todayWin.EndKey, snap.todayWin.Hourly)
				snap.todayUp += dUp
				snap.todayDown += dDown
			}
			if snap.hasTopDomains {
				snap.topDomains = v.MergeDomains(snap.topDomains, 10)
			}
			if snap.hasTopIPs {
				snap.topIPs = v.MergeIPs(snap.topIPs, 10)
			}
			if snap.hasProxyStats {
				snap.proxyStats = mergeProxyStatsFirstHop(v.MergeProxies(snap.proxyStats))
			}
			if snap.hasRuleStats {
				snap.ruleStats = v.MergeRules(snap.ruleStats)
			}
			if snap.hasCountries {
				snap.countryStats = v.MergeCountries(snap.countryStats, 50)
			}
			if snap.hasDevices {
				snap.deviceStats = v.MergeDevices(snap.deviceStats, 50)
			}
			if snap.hasTrend {
				snap.trendBase = v.MergeTrendInWindow(snap.trendBase, snap.trendWin.StartKey, snap.trendWin.EndKey, snap.trendWin.Hourly, snap.trendEffBucket, st.tzOffsetMinutes)
			}
			if snap.hasDevDomains {
				snap.devDomains = v.MergeDeviceDomains(st.deviceSourceIP, snap.devDomains, st.deviceDetailLimit)
			}
			if snap.hasDevIPs {
				snap.devIPs = v.MergeDeviceIPs(st.deviceSourceIP, snap.devIPs, st.deviceDetailLimit)
			}
			if snap.hasPrxDomains {
				snap.prxDomains = v.MergeProxyDomains(st.proxyChain, snap.prxDomains, st.proxyDetailLimit)
			}
			if snap.hasPrxIPs {
				snap.prxIPs = v.MergeProxyIPs(st.proxyChain, snap.prxIPs, st.proxyDetailLimit)
			}
			if snap.hasRlDomains {
				snap.rlDomains = v.MergeRuleDomains(st.ruleName, snap.rlDomains, st.ruleDetailLimit)
			}
			if snap.hasRlIPs {
				snap.rlIPs = v.MergeRuleIPs(st.ruleName, snap.rlIPs, st.ruleDetailLimit)
			}
			if st.includeRuleChainFlow {
				snap.ruleChainRT = v.RuleChainDeltas()
			}
			if snap.hasDomPage && !(snap.domPageOpts.OwnServiceOnly && len(ownSet) == 0) {
				snap.domPage = v.MergeDomainsPage(snap.domPage, snap.domPageOpts)
			}
			if snap.hasIPPage {
				snap.ipPage = v.MergeIPsPage(snap.ipPage, *st.ipsPage)
			}
		})
	}

	if includeRT {
		if snap.hasTopIPs {
			snap.topIPs = txRepo.PopulateGeoIPs(txCtx, snap.topIPs)
		}
		if snap.hasDevIPs {
			snap.devIPs = txRepo.PopulateGeoIPs(txCtx, snap.devIPs)
		}
		if snap.hasPrxIPs {
			snap.prxIPs = txRepo.PopulateGeoIPs(txCtx, snap.prxIPs)
		}
		if snap.hasRlIPs {
			snap.rlIPs = txRepo.PopulateGeoIPs(txCtx, snap.rlIPs)
		}
		if snap.hasIPPage {
			snap.ipPage.Data = txRepo.PopulateGeoIPs(txCtx, snap.ipPage.Data)
		}
	}

	if st.includeRuleChainFlow {
		if dag, err := txRepo.GetAllRuleChainFlows(txCtx, instanceID, st.timeRange.Start, st.timeRange.End, snap.ruleChainRT); err == nil {
			snap.local.RuleChainFlowAll = &dag
		}
	}
}

func (s *WSServer) assembleWSStatsSummary(instanceID string, st wsClientState, snap *wsStatsSnapshot) realtime.StatsSummary {
	local := snap.local
	if st.includeSummary {
		if st.summaryFields.totals && snap.hasSumTotals {
			local.TotalUpload = snap.sumTotals.TotalUpload
			local.TotalDownload = snap.sumTotals.TotalDownload
			local.TotalConnections = snap.sumTotals.TotalConnections
			local.TotalDomains = snap.sumTotals.UniqueDomains
			local.TotalIPs = snap.sumTotals.UniqueIPs
			local.TotalProxies = len(snap.proxyStats)
			local.TotalRules = len(snap.ruleStats)
			if snap.hasToday {
				local.TodayUpload = snap.todayUp
				local.TodayDownload = snap.todayDown
			}
			local.ActiveConnections = s.svc.trackedConnectionsCount(instanceID)
		}
		if st.summaryFields.topDomains && snap.hasTopDomains {
			local.TopDomains = snap.topDomains
		}
		if st.summaryFields.topIPs && snap.hasTopIPs {
			local.TopIPs = snap.topIPs
		}
		if st.summaryFields.proxyStats && snap.hasProxyStats {
			local.ProxyStats = snap.proxyStats
		}
		if st.summaryFields.ruleStats && snap.hasRuleStats {
			local.RuleStats = snap.ruleStats
		}
		if st.summaryFields.countryStats && snap.hasCountries {
			local.CountryStats = snap.countryStats
		}
		if st.summaryFields.deviceStats && snap.hasDevices {
			local.DeviceStats = snap.deviceStats
		}
	}
	if snap.hasTrend {
		if snap.trendEffBucket != st.trendBucketMinutes {
			pts := make([]realtime.TrafficTrendPoint, len(snap.trendBase))
			for i, pt := range snap.trendBase {
				pt.BucketMinutes = snap.trendEffBucket
				pts[i] = pt
			}
			local.TrendStats = pts
		} else {
			local.TrendStats = snap.trendBase
		}
	}
	if snap.hasDevDomains {
		local.DeviceDomains = snap.devDomains
	}
	if snap.hasDevIPs {
		local.DeviceIPs = snap.devIPs
	}
	if snap.hasPrxDomains {
		local.ProxyDomains = snap.prxDomains
	}
	if snap.hasPrxIPs {
		local.ProxyIPs = snap.prxIPs
	}
	if snap.hasRlDomains {
		local.RuleDomains = snap.rlDomains
	}
	if snap.hasRlIPs {
		local.RuleIPs = snap.rlIPs
	}
	if snap.hasDomPage {
		domPage := snap.domPage
		local.DomainsPage = &domPage
		cp := *st.domainsPage
		local.DomainsPageQuery = &cp
	}
	if snap.hasIPPage {
		ipPage := snap.ipPage
		local.IPsPage = &ipPage
		cp := *st.ipsPage
		local.IPsPageQuery = &cp
	}
	return local
}

func annotateWSOwnDomains(summary *realtime.StatsSummary, ownSet map[string]struct{}) {
	if len(ownSet) == 0 {
		return
	}
	annotate := func(rows []realtime.DomainStats) {
		for i := range rows {
			norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rows[i].Domain), "."))
			_, rows[i].OwnService = ownSet[norm]
		}
	}
	annotate(summary.TopDomains)
	annotate(summary.DeviceDomains)
	annotate(summary.ProxyDomains)
	annotate(summary.RuleDomains)
	if summary.DomainsPage != nil {
		annotate(summary.DomainsPage.Data)
	}
}
