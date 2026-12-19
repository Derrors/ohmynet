// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/shared/utils/fact-table-routing.test.ts
//   - apps/collector/src/database/repositories/timeseries.repository.test.ts
//   - apps/collector/src/database/repositories/geoip-array.test.ts
package query_test

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

func openTestRepo(t *testing.T, clock func() time.Time) (*storage.DB, *writer.Writer, *query.Repository) {
	t.Helper()
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	w := writer.New(db, clock)
	t.Cleanup(w.Close)
	return db, w, query.NewRepository(db, clock)
}

// -----------------------------------------------------------------------------
// Ported: fact-table-routing.test.ts
// -----------------------------------------------------------------------------

func TestFactTableRouting(t *testing.T) {
	const hourMS = int64(time.Hour / time.Millisecond)
	const dayMS = 24 * hourMS
	nowMS := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC).UnixMilli()

	router := query.NewRouter(func() time.Time { return time.UnixMilli(nowMS).UTC() })

	t.Run("uses minute tables for short recent ranges", func(t *testing.T) {
		if router.ShouldUseHourlyTables(nowMS-4*hourMS, nowMS, nowMS) {
			t.Fatalf("expected minute tables for 4h recent range")
		}
	})

	t.Run("uses hourly tables for ranges longer than six hours", func(t *testing.T) {
		if !router.ShouldUseHourlyTables(nowMS-7*hourMS, nowMS, nowMS) {
			t.Fatalf("expected hourly tables for 7h range")
		}
	})

	t.Run("uses hourly tables for short ranges older than minute retention", func(t *testing.T) {
		start := nowMS - 8*dayMS
		if !router.ShouldUseHourlyTables(start, start+4*hourMS, nowMS) {
			t.Fatalf("expected hourly tables for 8d-old short range with 7d retention")
		}
		router.SetMinuteRetentionDays(30)
		defer router.SetMinuteRetentionDays(7)
		if router.ShouldUseHourlyTables(start, start+4*hourMS, nowMS) {
			t.Fatalf("expected minute tables when retention expanded to 30d")
		}
	})

	t.Run("ignores invalid retention values", func(t *testing.T) {
		router.SetMinuteRetentionDays(0)
		router.SetMinuteRetentionDays(-5)
		start := nowMS - 8*dayMS
		if !router.ShouldUseHourlyTables(start, start+hourMS, nowMS) {
			t.Fatalf("invalid retention values should be ignored")
		}
	})

	t.Run("keeps small buckets from minute_stats for a recent 24h range", func(t *testing.T) {
		ctx := context.Background()
		now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
		db, _, repo := openTestRepo(t, func() time.Time { return now })

		minute := normalize.ToMinuteKey(now.Add(-2 * time.Hour))
		if _, err := db.WriteDB().Exec(`INSERT INTO minute_stats (instance_id, minute, upload, download, connections) VALUES ('inst-1', ?, 5, 50, 1)`, minute); err != nil {
			t.Fatal(err)
		}
		// hourly_stats deliberately empty: 24h range with 10-minute buckets must still read minute_stats.
		start := now.Add(-24 * time.Hour).Format(time.RFC3339)
		end := now.Format(time.RFC3339)
		rows, effBucket, err := repo.GetTrafficTrendAggregated(ctx, "inst-1", 1440, 10, start, end, 0)
		if err != nil {
			t.Fatal(err)
		}
		if effBucket != 10 {
			t.Fatalf("expected effective bucket 10, got %d", effBucket)
		}
		var sumDown int64
		for _, r := range rows {
			sumDown += r.Download
		}
		if sumDown != 50 {
			t.Fatalf("expected download 50 from minute_stats, got %d", sumDown)
		}
	})

	t.Run("old short ranges after minute retention cleanup read hourly_stats instead of zero", func(t *testing.T) {
		ctx := context.Background()
		now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
		db, _, repo := openTestRepo(t, func() time.Time { return now })

		day := now.Add(-10 * 24 * time.Hour).Format("2006-01-02")
		hourKey := day + "T14:00:00"
		if _, err := db.WriteDB().Exec(`INSERT INTO hourly_stats (instance_id, hour, upload, download, connections) VALUES ('inst-1', ?, 100, 900, 3)`, hourKey); err != nil {
			t.Fatal(err)
		}

		start := day + "T14:00:00Z"
		end := day + "T18:00:00Z"

		up, down, err := repo.GetTrafficInRange(ctx, "inst-1", start, end)
		if err != nil || up != 100 || down != 900 {
			t.Fatalf("GetTrafficInRange mismatch: (%d, %d, %v)", up, down, err)
		}

		trend, err := repo.GetTrafficTrend(ctx, "inst-1", 240, start, end)
		if err != nil || !reflect.DeepEqual(trend, []realtime.TrafficTrendPoint{{Time: hourKey, Upload: 100, Download: 900}}) {
			t.Fatalf("GetTrafficTrend mismatch: %+v err=%v", trend, err)
		}

		agg, effBucket, err := repo.GetTrafficTrendAggregated(ctx, "inst-1", 240, 5, start, end, 0)
		if err != nil || effBucket != 60 || !reflect.DeepEqual(agg, []realtime.TrafficTrendPoint{{Time: hourKey, Upload: 100, Download: 900}}) {
			t.Fatalf("GetTrafficTrendAggregated mismatch: agg=%+v eff=%d err=%v", agg, effBucket, err)
		}
	})
}

// -----------------------------------------------------------------------------
// Ported: timeseries.repository.test.ts
// -----------------------------------------------------------------------------

func TestTimeseriesRepositoryDailyTrendBuckets(t *testing.T) {
	ctx := context.Background()
	const start = "2026-10-07T00:00:00Z"
	const end = "2026-10-10T00:00:00Z"
	fixedNow := time.Date(2026, 10, 10, 1, 0, 0, 0, time.UTC)

	setup := func(t *testing.T) (*writer.Writer, *query.Repository) {
		_, w, repo := openTestRepo(t, func() time.Time { return fixedNow })
		return w, repo
	}

	writeTraffic := func(t *testing.T, w *writer.Writer, instID, hourStr string, up, down int64) {
		t.Helper()
		ts, err := time.Parse("2006-01-02T15:04:05", hourStr)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.WriteTrafficBatch(ctx, instID, []writer.TrafficUpdate{{
			Domain:      "example.com",
			IP:          "203.0.113.4",
			Chain:       "DIRECT",
			Chains:      []string{"DIRECT"},
			Rule:        "Match",
			Upload:      up,
			Download:    down,
			TimestampMS: ts.UTC().UnixMilli(),
		}}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("returns UTC start of local day for positive/negative/half-hour offsets", func(t *testing.T) {
		cases := []struct {
			offset int
			want   string
		}{
			{480, "2026-10-08T16:00:00"},
			{330, "2026-10-08T18:30:00"},
			{-300, "2026-10-08T05:00:00"},
			{-210, "2026-10-08T03:30:00"},
		}
		for _, tc := range cases {
			t.Run(fmt.Sprintf("offset_%d", tc.offset), func(t *testing.T) {
				w, repo := setup(t)
				writeTraffic(t, w, "inst-1", "2026-10-08T20:00:00", 10, 20)
				got, _, err := repo.GetTrafficTrendAggregated(ctx, "inst-1", 4320, 1440, start, end, tc.offset)
				if err != nil {
					t.Fatal(err)
				}
				want := []realtime.TrafficTrendPoint{{Time: tc.want, Upload: 10, Download: 20}}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("offset %d mismatch:\ngot:  %+v\nwant: %+v", tc.offset, got, want)
				}
			})
		}
	})

	t.Run("preserves UTC bucket when offset is zero", func(t *testing.T) {
		w, repo := setup(t)
		writeTraffic(t, w, "inst-1", "2026-10-08T20:00:00", 10, 20)
		got, _, err := repo.GetTrafficTrendAggregated(ctx, "inst-1", 4320, 1440, start, end, 0)
		if err != nil {
			t.Fatal(err)
		}
		want := []realtime.TrafficTrendPoint{{Time: "2026-10-08T00:00:00", Upload: 10, Download: 20}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("zero offset mismatch:\ngot:  %+v\nwant: %+v", got, want)
		}
	})

	t.Run("splits at local midnight, sums each day, and isolates instances", func(t *testing.T) {
		w, repo := setup(t)
		writeTraffic(t, w, "inst-1", "2026-10-08T15:00:00", 1, 2)
		writeTraffic(t, w, "inst-1", "2026-10-08T16:00:00", 3, 4)
		writeTraffic(t, w, "inst-1", "2026-10-08T20:00:00", 5, 6)
		writeTraffic(t, w, "inst-other", "2026-10-08T20:00:00", 100, 200)

		got, _, err := repo.GetTrafficTrendAggregated(ctx, "inst-1", 4320, 1440, start, end, 480)
		if err != nil {
			t.Fatal(err)
		}
		want := []realtime.TrafficTrendPoint{
			{Time: "2026-10-07T16:00:00", Upload: 1, Download: 2},
			{Time: "2026-10-08T16:00:00", Upload: 8, Download: 10},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("midnight split mismatch:\ngot:  %+v\nwant: %+v", got, want)
		}
	})

	t.Run("uses daily boundaries for buckets larger than one day", func(t *testing.T) {
		w, repo := setup(t)
		writeTraffic(t, w, "inst-1", "2026-10-08T20:00:00", 10, 20)
		got, _, err := repo.GetTrafficTrendAggregated(ctx, "inst-1", 4320, 2880, start, end, 480)
		if err != nil {
			t.Fatal(err)
		}
		want := []realtime.TrafficTrendPoint{{Time: "2026-10-08T16:00:00", Upload: 10, Download: 20}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("2880m mismatch:\ngot:  %+v\nwant: %+v", got, want)
		}
	})

	t.Run("ignores offsets for sub-day buckets", func(t *testing.T) {
		w, repo := setup(t)
		writeTraffic(t, w, "inst-1", "2026-10-08T20:00:00", 10, 20)
		for _, bm := range []int{1, 5, 60, 120, 1439} {
			base, _, err := repo.GetTrafficTrendAggregated(ctx, "inst-1", 4320, bm, start, end, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(base) != 1 {
				t.Fatalf("bucket %d: expected 1 point, got %d", bm, len(base))
			}
			pos, _, _ := repo.GetTrafficTrendAggregated(ctx, "inst-1", 4320, bm, start, end, 480)
			neg, _, _ := repo.GetTrafficTrendAggregated(ctx, "inst-1", 4320, bm, start, end, -210)
			if !reflect.DeepEqual(pos, base) || !reflect.DeepEqual(neg, base) {
				t.Fatalf("bucket %d should ignore tzOffset: base=%+v pos=%+v neg=%+v", bm, base, pos, neg)
			}
		}
	})
}

// -----------------------------------------------------------------------------
// Ported: geoip-array.test.ts
// -----------------------------------------------------------------------------

func TestRepositoryGeoIPArraysPreserveEmptyCity(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 7, 23, 11, 0, 0, 0, time.UTC)
	db, w, repo := openTestRepo(t, func() time.Time { return fixedNow })

	if err := db.SaveGeoIPCache(ctx, "203.0.113.8", &geoip.Location{
		Country:       "US",
		CountryName:   "United States",
		City:          "",
		ASN:           "AS15169",
		ASName:        "Example Transit LLC",
		ASDomain:      "example.com",
		Continent:     "NA",
		ContinentName: "North America",
	}); err != nil {
		t.Fatal(err)
	}

	ts, _ := time.Parse(time.RFC3339, "2026-07-23T10:30:00Z")
	if err := w.WriteTrafficBatch(ctx, "inst-1", []writer.TrafficUpdate{{
		Domain:      "example.com",
		IP:          "203.0.113.8",
		Chain:       "ProxyA",
		Chains:      []string{"ProxyA", "RuleA"},
		Rule:        "Match",
		Upload:      100,
		Download:    200,
		SourceIP:    "192.168.1.10",
		TimestampMS: ts.UnixMilli(),
	}}); err != nil {
		t.Fatal(err)
	}

	ranges := []struct {
		name       string
		start, end string
	}{
		{"all-time", "", ""},
		{"time-range", "2026-07-23T10:00:00Z", "2026-07-23T11:00:00Z"},
	}

	wantArr := []string{"US", "United States", "", "Example Transit LLC"}
	wantInfo := &geoip.GeoIPInfo{
		CountryCode:    "US",
		CountryName:    "United States",
		City:           "",
		ASOrganization: "Example Transit LLC",
	}

	for _, rng := range ranges {
		t.Run(rng.name, func(t *testing.T) {
			checks := []struct {
				label string
				fn    func() ([]query.IPStatsWithRawGeo, error)
			}{
				{"rule", func() ([]query.IPStatsWithRawGeo, error) {
					return repo.GetRuleIPsWithRawGeo(ctx, "inst-1", "RuleA", 10, rng.start, rng.end)
				}},
				{"proxy", func() ([]query.IPStatsWithRawGeo, error) {
					return repo.GetProxyIPsWithRawGeo(ctx, "inst-1", "ProxyA", 10, rng.start, rng.end)
				}},
				{"device", func() ([]query.IPStatsWithRawGeo, error) {
					return repo.GetDeviceIPsWithRawGeo(ctx, "inst-1", "192.168.1.10", 10, rng.start, rng.end)
				}},
			}
			for _, chk := range checks {
				t.Run(chk.label, func(t *testing.T) {
					rows, err := chk.fn()
					if err != nil {
						t.Fatal(err)
					}
					if len(rows) != 1 || rows[0].IP != "203.0.113.8" {
						t.Fatalf("unexpected rows: %+v", rows)
					}
					if !reflect.DeepEqual(rows[0].GeoIPArray, wantArr) {
						t.Fatalf("GeoIPArray mismatch: got=%#v want=%#v", rows[0].GeoIPArray, wantArr)
					}
					if !reflect.DeepEqual(rows[0].GeoIP, wantInfo) {
						t.Fatalf("normalized GeoIP mismatch: got=%+v want=%+v", rows[0].GeoIP, wantInfo)
					}
				})
			}
		})
	}
}

// -----------------------------------------------------------------------------
// Comprehensive Dimension, Pagination, Country Fallbacks & Rule Chain Flow DAG
// -----------------------------------------------------------------------------

func TestRepositoryFullDimensionsAndRuleChainFlowDAG(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 10, 30, 0, 0, time.UTC)
	db, w, repo := openTestRepo(t, func() time.Time { return now })

	if err := db.SaveGeoIPCache(ctx, "203.0.113.10", &geoip.Location{
		Country:     "US",
		CountryName: "United States",
		City:        "Seattle",
		ASN:         "AS64500",
		ASName:      "Example Net",
		Continent:   "NA",
	}); err != nil {
		t.Fatal(err)
	}

	if err := w.WriteTrafficBatch(ctx, "inst-1", []writer.TrafficUpdate{
		{
			Domain:      "api.example.com",
			IP:          "203.0.113.10",
			Chain:       "NodeUS",
			Chains:      []string{"NodeUS", "AutoUS", "Proxy"},
			Rule:        "RuleSet",
			RulePayload: "Apps",
			Upload:      500,
			Download:    3000,
			SourceIP:    "192.168.1.10",
			TimestampMS: now.UnixMilli(),
		},
		{
			Domain:      "cdn.example.com",
			IP:          "198.51.100.20",
			Chain:       "DIRECT",
			Chains:      []string{"DIRECT"},
			Rule:        "Match",
			Upload:      100,
			Download:    800,
			SourceIP:    "192.168.1.20",
			TimestampMS: now.UnixMilli(),
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Summary & GlobalSummary
	sum, err := repo.GetSummary(ctx, "inst-1", "", "")
	if err != nil || sum.TotalUpload != 600 || sum.TotalDownload != 3800 || sum.UniqueDomains != 2 || sum.UniqueIPs != 2 {
		t.Fatalf("unexpected summary: %+v err=%v", sum, err)
	}
	glob, err := repo.GetGlobalSummary(ctx, 1)
	if err != nil || glob.TotalUpload != 600 || glob.UniqueDomains != 2 || glob.InstanceCount != 1 {
		t.Fatalf("unexpected global summary: %+v err=%v", glob, err)
	}

	// Paginated domains + search + sort
	domPage, err := repo.GetDomainStatsPaginated(ctx, "inst-1", realtime.PageOptions{
		Offset: 0, Limit: 1, SortBy: "totalDownload", SortOrder: "desc",
	}, "", "")
	if err != nil || domPage.Total != 2 || len(domPage.Data) != 1 || domPage.Data[0].Domain != "api.example.com" {
		t.Fatalf("unexpected domain page: %+v err=%v", domPage, err)
	}
	domSearch, err := repo.GetDomainStatsPaginated(ctx, "inst-1", realtime.PageOptions{
		Offset: 0, Limit: 10, Search: "cdn",
	}, "", "")
	if err != nil || domSearch.Total != 1 || domSearch.Data[0].Domain != "cdn.example.com" {
		t.Fatalf("unexpected domain search: %+v err=%v", domSearch, err)
	}

	// Paginated IPs + domain details + proxy stats
	ipPage, err := repo.GetIPStatsPaginated(ctx, "inst-1", realtime.PageOptions{
		Offset: 0, Limit: 10, Search: "api.example",
	}, "", "")
	if err != nil || ipPage.Total != 1 || ipPage.Data[0].IP != "203.0.113.10" || ipPage.Data[0].GeoIP == nil || ipPage.Data[0].GeoIP.CountryCode != "US" {
		t.Fatalf("unexpected IP search page: %+v err=%v", ipPage, err)
	}
	domProxies, err := repo.GetDomainProxyStats(ctx, "inst-1", "api.example.com", "", "", "", "")
	if err != nil || len(domProxies) != 1 || domProxies[0].TotalDownload != 3000 {
		t.Fatalf("unexpected domain proxy stats: %+v err=%v", domProxies, err)
	}
	domIPs, err := repo.GetDomainIPDetails(ctx, "inst-1", "api.example.com", "", "", 10, "", "")
	if err != nil || len(domIPs) != 1 || domIPs[0].IP != "203.0.113.10" {
		t.Fatalf("unexpected domain IP details: %+v err=%v", domIPs, err)
	}
	ipDoms, err := repo.GetIPDomainDetails(ctx, "inst-1", "203.0.113.10", "", "", 10, "", "")
	if err != nil || len(ipDoms) != 1 || ipDoms[0].Domain != "api.example.com" {
		t.Fatalf("unexpected IP domain details: %+v err=%v", ipDoms, err)
	}

	// Rule chain flow (single & unified DAG): Proxy -> AutoUS -> NodeUS
	flow, err := repo.GetRuleChainFlow(ctx, "inst-1", "Proxy", "", "", nil)
	if err != nil || len(flow.Nodes) != 3 || len(flow.Links) != 2 {
		t.Fatalf("unexpected single rule chain flow: %+v err=%v", flow, err)
	}
	dag, err := repo.GetAllRuleChainFlows(ctx, "inst-1", "", "", nil)
	if err != nil || dag.MaxLayer != 2 || len(dag.Nodes) < 4 || len(dag.RulePaths["Proxy"].NodeIndices) != 3 {
		t.Fatalf("unexpected all rule chain flow DAG: %+v err=%v", dag, err)
	}

	// Country stats fallback 1 (minute_country_stats empty -> derives from minute_dim_stats + geoip_cache)
	start := now.Add(-10 * time.Minute).Format(time.RFC3339)
	end := now.Add(10 * time.Minute).Format(time.RFC3339)
	countries, err := repo.GetCountryStats(ctx, "inst-1", 10, start, end)
	if err != nil || len(countries) != 2 || countries[0].Country != "US" || countries[0].TotalDownload != 3000 {
		t.Fatalf("unexpected country fallback stats: %+v err=%v", countries, err)
	}

	// RuleProxyMap + Devices
	rpm, err := repo.GetRuleProxyMap(ctx, "inst-1")
	if err != nil || len(rpm) != 2 {
		t.Fatalf("unexpected rule-proxy-map: %+v err=%v", rpm, err)
	}
	devs, err := repo.GetDevices(ctx, "inst-1", 10, "", "")
	if err != nil || len(devs) != 2 || devs[0].SourceIP != "192.168.1.10" {
		t.Fatalf("unexpected devices: %+v err=%v", devs, err)
	}
}

// TestAllTimeIPsExpandShortChainsAndNFKCRuleFlow 验证全量 /ips 展开短链与 NFKC 规则流向标签规范化。
func TestAllTimeIPsExpandShortChainsAndNFKCRuleFlow(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// 1. ip_stats 存的是短链 "NodeUS" + rule "Proxy"，rule_chain_traffic 中存有完整链 "NodeUS > AutoUS > Proxy"。
	if _, err := db.WriteDB().Exec(`
		INSERT INTO ip_stats (instance_id, ip, domains, total_upload, total_download, total_connections, last_seen, chains, rules)
		VALUES ('inst-1', '203.0.113.42', 'app.example.com', 100, 2000, 3, '2026-12-10T00:00:00Z', 'NodeUS', 'Proxy')
	`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.WriteDB().Exec(`
		INSERT INTO rule_chain_traffic (instance_id, rule, chain, total_upload, total_download, total_connections, last_seen)
		VALUES ('inst-1', 'Proxy', 'NodeUS > AutoUS > Proxy', 100, 2000, 3, '2026-12-10T00:00:00Z')
	`); err != nil {
		t.Fatal(err)
	}

	repo := query.NewRepository(db, nil)
	page, err := repo.GetIPStatsPaginated(ctx, "inst-1", realtime.PageOptions{Offset: 0, Limit: 10}, "", "")
	if err != nil || len(page.Data) != 1 {
		t.Fatalf("all-time GetIPStatsPaginated failed: %+v err=%v", page, err)
	}
	if len(page.Data[0].Chains) != 1 || page.Data[0].Chains[0] != "NodeUS > AutoUS > Proxy" {
		t.Fatalf("expected all-time /ips to expand short chain to full chain, got %v", page.Data[0].Chains)
	}

	// 2. 全角字符 "Ｐｒｏｘｙ" 经 NFKC 规范化后与 "Proxy" 等价，建图时不应重复拆成两个节点。
	if _, err := db.WriteDB().Exec(`
		INSERT INTO rule_chain_traffic (instance_id, rule, chain, total_upload, total_download, total_connections, last_seen)
		VALUES ('inst-1', 'Proxy', 'NodeJP > Ｐｒｏｘｙ', 50, 500, 1, '2026-12-10T00:00:00Z')
	`); err != nil {
		t.Fatal(err)
	}
	flow, err := repo.GetRuleChainFlow(ctx, "inst-1", "Proxy", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	// 链 "NodeJP > Ｐｒｏｘｙ" 应识别尾节点与规则 "Proxy" 等价，不额外添加重复前缀节点。
	for _, n := range flow.Nodes {
		if n.Name == "Proxy" && n.Layer != 0 {
			t.Fatalf("unexpected non-root Proxy node: %+v", flow.Nodes)
		}
	}
	if len(flow.Links) < 3 {
		t.Fatalf("expected links covering both NodeUS and NodeJP paths, got %+v", flow)
	}
}

func TestSameSecondMixedPrecisionLastSeenReadAndRealtimeMerge(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	const (
		tsWholeCanon    = "2026-12-18T12:00:03.000000000Z"
		tsHalfCanon     = "2026-12-18T12:00:03.500000000Z"
		tsStrippedWhole = "2026-12-18T12:00:03Z"
	)

	// 在同一个 proxy 首跳 NodeA 下分别写入整秒（.000000000Z）与半秒（.500000000Z）两行；
	// 以及在 domain_stats / ip_stats 写入整秒行。
	for _, stmt := range []string{
		`INSERT INTO proxy_stats (instance_id, chain, total_upload, total_download, total_connections, last_seen) VALUES ('inst-1', 'NodeA > Group1', 10, 20, 1, '` + tsWholeCanon + `')`,
		`INSERT INTO proxy_stats (instance_id, chain, total_upload, total_download, total_connections, last_seen) VALUES ('inst-1', 'NodeA > Group2', 30, 40, 2, '` + tsHalfCanon + `')`,
		`INSERT INTO domain_stats (instance_id, domain, ips, total_upload, total_download, total_connections, last_seen, rules, chains) VALUES ('inst-1', 'a.example.com', '203.0.113.1', 10, 20, 1, '` + tsWholeCanon + `', 'Proxy', 'NodeA > Proxy')`,
		`INSERT INTO ip_stats (instance_id, ip, domains, total_upload, total_download, total_connections, last_seen, asn, geoip, chains, rules) VALUES ('inst-1', '203.0.113.1', 'a.example.com', 10, 20, 1, '` + tsWholeCanon + `', '', '', 'NodeA > Proxy', 'Proxy')`,
	} {
		if _, err := db.WriteDB().Exec(stmt); err != nil {
			t.Fatalf("seed %q: %v", stmt, err)
		}
	}

	repo := query.NewRepository(db, nil)

	// 1. 读路径与首跳聚合必须保留定长规范时间并正确选出 .500000000Z（而非被去尾零 "...03Z" > "...03.5Z" 反转）。
	proxies, err := repo.GetProxyStats(ctx, "inst-1", "", "")
	if err != nil || len(proxies) != 1 {
		t.Fatalf("GetProxyStats: got %+v err=%v", proxies, err)
	}
	if proxies[0].LastSeen != tsHalfCanon {
		t.Fatalf("GetProxyStats LastSeen = %q, want %q", proxies[0].LastSeen, tsHalfCanon)
	}

	domPage, err := repo.GetDomainStatsPaginated(ctx, "inst-1", realtime.PageOptions{Limit: 10}, "", "")
	if err != nil || len(domPage.Data) != 1 {
		t.Fatalf("GetDomainStatsPaginated: got %+v err=%v", domPage, err)
	}
	if domPage.Data[0].LastSeen != tsWholeCanon {
		t.Fatalf("domain_stats read stripped trailing zeros: got %q, want %q", domPage.Data[0].LastSeen, tsWholeCanon)
	}

	// 2. 实时合并即使面对已被去尾零的 "...03Z" 基准值，也必须正确选出同秒内更晚的 "...03.500000000Z"，
	//    且按 lastSeen 排序时精确按真实时刻排序。
	rt := realtime.NewStore(60, nil)
	halfTime := time.Date(2026, 12, 18, 12, 0, 3, 500_000_000, time.UTC)
	rt.RecordTraffic("inst-1", realtime.TrafficMeta{
		Domain:   "a.example.com",
		IP:       "203.0.113.1",
		SourceIP: "192.168.1.10",
		Chains:   []string{"NodeA", "Proxy"},
		Rule:     "Proxy",
		Upload:   5,
		Download: 5,
	}, 1, halfTime.UnixMilli())

	mergedDoms := rt.MergeDomains("inst-1", []realtime.DomainStats{{
		Domain:           "a.example.com",
		TotalUpload:      10,
		TotalDownload:    20,
		TotalConnections: 1,
		LastSeen:         tsStrippedWhole,
	}}, 10)
	if len(mergedDoms) != 1 || mergedDoms[0].LastSeen != tsHalfCanon {
		t.Fatalf("MergeDomains mixed-precision LastSeen = %+v, want %q", mergedDoms, tsHalfCanon)
	}

	mergedPage := rt.MergeDomainsPage("inst-1", realtime.PaginatedDomainStats{
		Data: []realtime.DomainStats{
			{Domain: "whole.example.com", TotalUpload: 10, TotalDownload: 10, LastSeen: tsStrippedWhole},
			{Domain: "a.example.com", TotalUpload: 10, TotalDownload: 20, LastSeen: tsStrippedWhole},
		},
		Total: 2,
	}, realtime.PageOptions{Limit: 10, SortBy: "lastSeen", SortOrder: "desc"})
	if len(mergedPage.Data) != 2 || mergedPage.Data[0].Domain != "a.example.com" || mergedPage.Data[0].LastSeen != tsHalfCanon {
		t.Fatalf("MergeDomainsPage sortBy=lastSeen desc inverted same-second precision: %+v", mergedPage.Data)
	}
}

func TestGetTodayTrafficExcludesFutureSameHourAndCrossDaySkewUsingPrimaryKey(t *testing.T) {
	ctx := context.Background()
	refNow := time.Date(2026, 12, 19, 12, 10, 30, 0, time.UTC)
	db, w, repo := openTestRepo(t, func() time.Time { return refNow })

	seed := func(ts time.Time, up, down int64, domain string) {
		t.Helper()
		if err := w.WriteTrafficBatch(ctx, "inst-1", []writer.TrafficUpdate{{
			Domain:      domain,
			IP:          "192.0.2.10",
			Chain:       "DIRECT",
			Chains:      []string{"DIRECT"},
			Rule:        "MATCH",
			Upload:      up,
			Download:    down,
			Connections: writer.Int64Ptr(1),
			TimestampMS: ts.UnixMilli(),
		}}); err != nil {
			t.Fatalf("WriteTrafficBatch(%s): %v", ts.Format(time.RFC3339), err)
		}
	}

	// 昨日、今日已完成小时、当前小时 <= now、当前小时未来分钟、今日未来小时、跨日未来日期。
	seed(time.Date(2026, 12, 18, 23, 30, 0, 0, time.UTC), 100, 200, "yesterday.example.com")
	seed(time.Date(2026, 12, 19, 11, 30, 0, 0, time.UTC), 50, 60, "earlier-hour.example.com")
	seed(time.Date(2026, 12, 19, 12, 5, 0, 0, time.UTC), 7, 8, "cur-hour-past.example.com")
	seed(time.Date(2026, 12, 19, 12, 10, 0, 0, time.UTC), 11, 23, "cur-hour-now.example.com")
	seed(time.Date(2026, 12, 19, 12, 20, 0, 0, time.UTC), 13, 27, "cur-hour-future.example.com")
	seed(time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC), 300, 400, "later-hour-future.example.com")
	seed(time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC), 500, 600, "tomorrow-future.example.com")

	// 默认今日查询仅统计 [2026-12-19T00:00:00, 2026-12-19T12:10:00]：50+7+11=68, 60+8+23=91。
	up, down, err := repo.GetTodayTraffic(ctx, "inst-1")
	if err != nil {
		t.Fatalf("GetTodayTraffic: %v", err)
	}
	if up != 68 || down != 91 {
		t.Fatalf("GetTodayTraffic = (%d, %d), want (68, 91)", up, down)
	}

	rUp, rDown, err := repo.GetTrafficInRange(ctx, "inst-1", "", "")
	if err != nil {
		t.Fatalf("GetTrafficInRange empty: %v", err)
	}
	if rUp != 68 || rDown != 91 {
		t.Fatalf("GetTrafficInRange empty = (%d, %d), want (68, 91)", rUp, rDown)
	}

	// 已落库的偏斜历史事实未被删除，显式时间范围查询仍按原契约完整可读。
	exUp, exDown, err := repo.GetTrafficInRange(ctx, "inst-1", "2026-12-19T12:00:00Z", "2026-12-19T12:30:00Z")
	if err != nil {
		t.Fatalf("GetTrafficInRange explicit same hour: %v", err)
	}
	if exUp != 31 || exDown != 58 {
		t.Fatalf("GetTrafficInRange explicit same hour = (%d, %d), want (31, 58)", exUp, exDown)
	}
	tomUp, tomDown, err := repo.GetTrafficInRange(ctx, "inst-1", "2026-12-20T00:00:00Z", "2026-12-20T02:00:00Z")
	if err != nil {
		t.Fatalf("GetTrafficInRange tomorrow: %v", err)
	}
	if tomUp != 500 || tomDown != 600 {
		t.Fatalf("GetTrafficInRange tomorrow = (%d, %d), want (500, 600)", tomUp, tomDown)
	}

	// 正常时钟下的今日拼接查询必须命中两张表主键索引，不得退化为全表扫描。
	rows, err := db.ReadDB().QueryContext(ctx, `
		EXPLAIN QUERY PLAN
		SELECT COALESCE(SUM(upload), 0), COALESCE(SUM(download), 0)
		FROM (
			SELECT upload, download
			FROM hourly_stats
			WHERE instance_id = ? AND hour >= ? AND hour < ?
			UNION ALL
			SELECT upload, download
			FROM minute_stats
			WHERE instance_id = ? AND minute >= ? AND minute <= ?
		)
	`, "inst-1", "2026-12-19T00:00:00", "2026-12-19T12:00:00",
		"inst-1", "2026-12-19T12:00:00", "2026-12-19T12:10:00")
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	defer rows.Close()
	var planLines []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		planLines = append(planLines, detail)
	}
	planText := strings.Join(planLines, "\n")
	if strings.Contains(planText, "SCAN hourly_stats") || strings.Contains(planText, "SCAN minute_stats") {
		t.Fatalf("today query regressed to full table scan:\n%s", planText)
	}
	if !strings.Contains(planText, "SEARCH hourly_stats") || !strings.Contains(planText, "SEARCH minute_stats") {
		t.Fatalf("expected index SEARCH on both hourly_stats and minute_stats, got:\n%s", planText)
	}
}
