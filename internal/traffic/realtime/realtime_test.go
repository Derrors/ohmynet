// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/realtime/realtime.cleared.test.ts
//   - apps/collector/src/modules/realtime/realtime.trend.test.ts
package realtime

import (
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
)

func newQuietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRealtimeStoreOnCleared(t *testing.T) {
	t.Run("notifies listeners when persisted deltas are dropped", func(t *testing.T) {
		store := NewStore(180, newQuietLogger())
		var calls []string
		store.OnCleared(func(id string) {
			calls = append(calls, id)
		})

		store.ClearTraffic("inst-7")
		store.ClearCountries("inst-7")
		store.ClearInstance("inst-8")

		if len(calls) != 3 {
			t.Fatalf("expected 3 notifications, got %d (%v)", len(calls), calls)
		}
		if calls[0] != "inst-7" || calls[1] != "inst-7" || calls[2] != "inst-8" {
			t.Fatalf("unexpected notification sequence: %v", calls)
		}
	})

	t.Run("stops notifying after unsubscribe and survives a panicking listener", func(t *testing.T) {
		store := NewStore(180, newQuietLogger())
		goodCalls := 0
		store.OnCleared(func(string) {
			panic("boom")
		})
		off := store.OnCleared(func(string) {
			goodCalls++
		})

		store.ClearTraffic("inst-1")
		if goodCalls != 1 {
			t.Fatalf("expected good listener to be called once, got %d", goodCalls)
		}

		off()
		store.ClearTraffic("inst-1")
		if goodCalls != 1 {
			t.Fatalf("expected unsubscribed listener not to be called again, got %d", goodCalls)
		}
	})
}

func TestRealtimeTrendBucketing(t *testing.T) {
	const instID = "inst-1"
	nowTime, err := time.Parse(time.RFC3339, "2026-07-23T15:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	nowMS := nowTime.UnixMilli()

	store := NewStore(24*60, newQuietLogger())
	t1, _ := time.Parse(time.RFC3339, "2026-07-23T03:37:00Z")
	t2, _ := time.Parse(time.RFC3339, "2026-07-23T14:37:00Z")
	store.RecordTraffic(instID, TrafficMeta{Domain: "a.example.com", Upload: 1, Download: 2}, 1, t1.UnixMilli())
	store.RecordTraffic(instID, TrafficMeta{Domain: "a.example.com", Upload: 3, Download: 4}, 1, t2.UnixMilli())

	got := store.MergeTrend(instID, nil, 24*60, 24*60, nowMS, 0)
	want := []TrafficTrendPoint{{Time: "2026-07-23T00:00:00", Upload: 4, Download: 6}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MergeTrend UTC daily mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
}

func TestRealtimeLocalDailyTrendBuckets(t *testing.T) {
	const instID = "inst-1"
	sampleNow, _ := time.Parse(time.RFC3339, "2026-10-09T00:00:00Z")
	sampleNowMS := sampleNow.UnixMilli()

	makeStore := func(minuteKeys ...string) *Store {
		if len(minuteKeys) == 0 {
			minuteKeys = []string{"2026-10-08T20:00:00"}
		}
		s := NewStore(24*60*2, newQuietLogger())
		for _, mk := range minuteKeys {
			ts, err := time.Parse("2006-01-02T15:04:05", mk)
			if err != nil {
				t.Fatalf("parse %s: %v", mk, err)
			}
			s.RecordTraffic(instID, TrafficMeta{Domain: "a.example.com", Upload: 3, Download: 4}, 1, ts.UTC().UnixMilli())
		}
		return s
	}

	t.Run("aligns daily bucket with positive/negative and half-hour timezone offsets", func(t *testing.T) {
		cases := []struct {
			offset int
			want   string
		}{
			{480, "2026-10-08T16:00:00"},
			{-300, "2026-10-08T05:00:00"},
			{330, "2026-10-08T18:30:00"},
			{-210, "2026-10-08T03:30:00"},
		}
		for _, tc := range cases {
			t.Run(fmt.Sprintf("offset_%d", tc.offset), func(t *testing.T) {
				got := makeStore().MergeTrend(instID, nil, 1440, 1440, sampleNowMS, tc.offset)
				want := []TrafficTrendPoint{{Time: tc.want, Upload: 3, Download: 4}}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("offset %d mismatch:\ngot:  %+v\nwant: %+v", tc.offset, got, want)
				}
			})
		}
	})

	t.Run("merges into existing local-day buckets and splits at local midnight", func(t *testing.T) {
		s := makeStore("2026-10-08T15:59:00", "2026-10-08T16:00:00", "2026-10-08T20:00:00")
		base := []TrafficTrendPoint{
			{Time: "2026-10-07T16:00:00", Upload: 10, Download: 20},
			{Time: "2026-10-08T16:00:00", Upload: 30, Download: 40},
		}
		got := s.MergeTrend(instID, base, 1440, 1440, sampleNowMS, 480)
		want := []TrafficTrendPoint{
			{Time: "2026-10-07T16:00:00", Upload: 13, Download: 24},
			{Time: "2026-10-08T16:00:00", Upload: 36, Download: 48},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("local midnight split mismatch:\ngot:  %+v\nwant: %+v", got, want)
		}
	})

	t.Run("keeps zero offset identical to UTC daily output", func(t *testing.T) {
		got := makeStore().MergeTrend(instID, nil, 1440, 1440, sampleNowMS, 0)
		want := []TrafficTrendPoint{{Time: "2026-10-08T00:00:00", Upload: 3, Download: 4}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("zero offset mismatch:\ngot:  %+v\nwant: %+v", got, want)
		}
	})

	t.Run("ignores offsets for sub-day buckets", func(t *testing.T) {
		for _, bucketMinutes := range []int{1, 60, 1439} {
			s := makeStore()
			want := s.MergeTrend(instID, nil, 1440, bucketMinutes, sampleNowMS, 0)
			got := s.MergeTrend(instID, nil, 1440, bucketMinutes, sampleNowMS, 330)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("bucket %d mismatch:\ngot:  %+v\nwant: %+v", bucketMinutes, got, want)
			}
		}
	})

	t.Run("uses a local day when requested bucket is longer than a day", func(t *testing.T) {
		got := makeStore().MergeTrend(instID, nil, 2880, 2880, sampleNowMS, 480)
		want := []TrafficTrendPoint{{Time: "2026-10-08T16:00:00", Upload: 3, Download: 4}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("2880m local day mismatch:\ngot:  %+v\nwant: %+v", got, want)
		}
	})
}

func TestRealtimeRecordAndMergeDimensions(t *testing.T) {
	store := NewStore(180, newQuietLogger())
	ts := time.Date(2026, 10, 8, 12, 15, 0, 0, time.UTC).UnixMilli()

	store.RecordTraffic("inst-1", TrafficMeta{
		Domain:      "api.example.com",
		IP:          "203.0.113.10",
		SourceIP:    "192.168.1.50",
		Chains:      []string{"NodeA", "Proxy"},
		Rule:        "RuleSet",
		RulePayload: "test",
		Upload:      100,
		Download:    400,
	}, 1, ts)
	store.RecordCountryTraffic("inst-1", &geoip.Location{
		Country:     "US",
		CountryName: "United States",
		Continent:   "NA",
	}, 100, 400, 1, ts)

	up, down, conns := store.SummaryDelta("inst-1")
	if up != 100 || down != 400 || conns != 1 {
		t.Fatalf("unexpected summary delta: (%d, %d, %d)", up, down, conns)
	}

	domains := store.MergeDomains("inst-1", nil, 10)
	if len(domains) != 1 || domains[0].Domain != "api.example.com" || domains[0].TotalDownload != 400 {
		t.Fatalf("unexpected merged domains: %+v", domains)
	}
	if len(domains[0].Rules) != 1 || domains[0].Rules[0] != "Proxy" {
		t.Fatalf("expected multi-hop rule to normalize to Proxy, got %v", domains[0].Rules)
	}

	countries := store.MergeCountries("inst-1", nil, 10)
	if len(countries) != 1 || countries[0].Country != "US" || countries[0].TotalDownload != 400 {
		t.Fatalf("unexpected merged countries: %+v", countries)
	}

	store.ClearTraffic("inst-1")
	if u, d, c := store.SummaryDelta("inst-1"); u != 0 || d != 0 || c != 0 {
		t.Fatalf("expected summary delta cleared, got (%d, %d, %d)", u, d, c)
	}
	// ClearTraffic must not clear country deltas.
	if countries := store.MergeCountries("inst-1", nil, 10); len(countries) != 1 {
		t.Fatalf("expected countries to remain until ClearCountries, got %+v", countries)
	}
	store.ClearCountries("inst-1")
	if countries := store.MergeCountries("inst-1", nil, 10); len(countries) != 0 {
		t.Fatalf("expected countries cleared, got %+v", countries)
	}
}

func TestRealtimeStoreAllSubMapsStrictlyBounded(t *testing.T) {
	store := NewStore(60, newQuietLogger())
	store.limits = storeLimits{
		maxMinuteBuckets:       6,
		maxDomains:             8,
		maxIPs:                 8,
		maxProxies:             6,
		maxRules:               6,
		maxRuleChains:          8,
		maxCountries:           5,
		maxDeviceSources:       6,
		maxDeviceDetailEntries: 5,
		maxTotalDeviceDetails:  10,
		maxNestedSetEntries:    4,
	}

	baseTS := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 40; i++ {
		ts := baseTS.Add(time.Duration(i%12) * time.Minute).UnixMilli()
		store.RecordTraffic("inst-cap", TrafficMeta{
			Domain:      fmt.Sprintf("dom-%02d.example.com", i),
			IP:          fmt.Sprintf("203.0.113.%d", (i%200)+1),
			SourceIP:    fmt.Sprintf("198.51.100.%d", (i%12)+1),
			Chains:      []string{fmt.Sprintf("Node-%02d", i%12), "Proxy"},
			Rule:        "RuleSet",
			RulePayload: fmt.Sprintf("R-%02d", i%12),
			Upload:      int64(i+1) * 10,
			Download:    int64(i+1) * 20,
		}, 1, ts)
		store.RecordCountryTraffic("inst-cap", &geoip.Location{
			Country:     fmt.Sprintf("C%02d", i%12),
			CountryName: fmt.Sprintf("Country-%02d", i%12),
			Continent:   "EU",
		}, int64(i+1)*10, int64(i+1)*20, 1, ts)
	}

	// 同一个热门域名写入 20 个不同 IP，验证嵌套集合受 maxNestedSetEntries=4 限制。
	for i := 0; i < 20; i++ {
		store.RecordTraffic("inst-cap", TrafficMeta{
			Domain:   "hot.example.com",
			IP:       fmt.Sprintf("192.0.2.%d", i+1),
			SourceIP: "198.51.100.1",
			Chains:   []string{"HotNode"},
			Rule:     "Match",
			Upload:   1000,
			Download: 2000,
		}, 1, baseTS.UnixMilli())
	}

	store.mu.RLock()
	inst := store.byInstance["inst-cap"]
	if inst == nil {
		store.mu.RUnlock()
		t.Fatal("missing inst-cap")
	}
	if len(inst.minutes) > store.limits.maxMinuteBuckets {
		t.Errorf("minutes exceeded cap: %d > %d", len(inst.minutes), store.limits.maxMinuteBuckets)
	}
	if len(inst.domains) > store.limits.maxDomains {
		t.Errorf("domains exceeded cap: %d > %d", len(inst.domains), store.limits.maxDomains)
	}
	if len(inst.ips) > store.limits.maxIPs {
		t.Errorf("ips exceeded cap: %d > %d", len(inst.ips), store.limits.maxIPs)
	}
	if len(inst.proxies) > store.limits.maxProxies {
		t.Errorf("proxies exceeded cap: %d > %d", len(inst.proxies), store.limits.maxProxies)
	}
	if len(inst.devices) > store.limits.maxDeviceSources {
		t.Errorf("devices exceeded cap: %d > %d", len(inst.devices), store.limits.maxDeviceSources)
	}
	if len(inst.rules) > store.limits.maxRules {
		t.Errorf("rules exceeded cap: %d > %d", len(inst.rules), store.limits.maxRules)
	}
	if len(inst.ruleChains) > store.limits.maxRuleChains {
		t.Errorf("ruleChains exceeded cap: %d > %d", len(inst.ruleChains), store.limits.maxRuleChains)
	}
	if len(inst.countries) > store.limits.maxCountries {
		t.Errorf("countries exceeded cap: %d > %d", len(inst.countries), store.limits.maxCountries)
	}
	if len(inst.deviceDomains) > store.limits.maxDeviceSources {
		t.Errorf("deviceDomains outer exceeded cap: %d > %d", len(inst.deviceDomains), store.limits.maxDeviceSources)
	}
	totalDD := 0
	for src, sub := range inst.deviceDomains {
		if len(sub) > store.limits.maxDeviceDetailEntries {
			t.Errorf("deviceDomains[%s] exceeded per-device cap: %d > %d", src, len(sub), store.limits.maxDeviceDetailEntries)
		}
		totalDD += len(sub)
	}
	if totalDD > store.limits.maxTotalDeviceDetails {
		t.Errorf("deviceDomains total exceeded global cap: %d > %d", totalDD, store.limits.maxTotalDeviceDetails)
	}
	if len(inst.deviceIPs) > store.limits.maxDeviceSources {
		t.Errorf("deviceIPs outer exceeded cap: %d > %d", len(inst.deviceIPs), store.limits.maxDeviceSources)
	}
	totalDI := 0
	for src, sub := range inst.deviceIPs {
		if len(sub) > store.limits.maxDeviceDetailEntries {
			t.Errorf("deviceIPs[%s] exceeded per-device cap: %d > %d", src, len(sub), store.limits.maxDeviceDetailEntries)
		}
		totalDI += len(sub)
	}
	if totalDI > store.limits.maxTotalDeviceDetails {
		t.Errorf("deviceIPs total exceeded global cap: %d > %d", totalDI, store.limits.maxTotalDeviceDetails)
	}
	hotDom := inst.domains["hot.example.com"]
	if hotDom == nil {
		t.Errorf("expected high-traffic hot.example.com to survive eviction")
	} else if hotDom.ips.len() > store.limits.maxNestedSetEntries {
		t.Errorf("nested ips set exceeded cap: %d > %d", hotDom.ips.len(), store.limits.maxNestedSetEntries)
	}
	store.mu.RUnlock()
}

func TestSubtractTrafficBatchCleansNestedAssociationSets(t *testing.T) {
	store := NewStore(60, nil)
	ts1 := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC).UnixMilli()
	ts2 := time.Date(2026, 12, 16, 1, 1, 0, 0, time.UTC).UnixMilli()

	// 同一个域名经历两条流量：
	// m1 经 IP 192.0.2.1 / RuleA / ProxyA（合计 10+90=100B），随后被缓冲聚合后整条驱逐；
	// m2 经 IP 198.51.100.2 / RuleB / ProxyB（合计 20+180=200B），保留。
	store.RecordTraffic("inst-1", TrafficMeta{
		Domain: "shared.example.com", IP: "192.0.2.1", SourceIP: "192.168.1.10",
		Rule: "DOMAIN", RulePayload: "a.example.com", Chains: []string{"ProxyA"},
		Upload: 4, Download: 36,
	}, 1, ts1)
	store.RecordTraffic("inst-1", TrafficMeta{
		Domain: "shared.example.com", IP: "192.0.2.1", SourceIP: "192.168.1.10",
		Rule: "DOMAIN", RulePayload: "a.example.com", Chains: []string{"ProxyA"},
		Upload: 6, Download: 54,
	}, 1, ts1)
	store.RecordTraffic("inst-1", TrafficMeta{
		Domain: "shared.example.com", IP: "198.51.100.2", SourceIP: "192.168.1.10",
		Rule: "MATCH", Chains: []string{"ProxyB"},
		Upload: 20, Download: 180,
	}, 1, ts2)

	// 模拟 BatchBuffer 聚合后一次性驱逐 m1 的汇总记录（up=10, down=90）。
	store.SubtractTrafficBatch("inst-1", []TrafficDelta{{
		Meta: TrafficMeta{
			Domain: "shared.example.com", IP: "192.0.2.1", SourceIP: "192.168.1.10",
			Rule: "DOMAIN", RulePayload: "a.example.com", Chains: []string{"ProxyA"},
			Upload: 10, Download: 90,
		},
		Connections: 2,
		TimestampMS: ts1,
	}})

	doms := store.MergeDomains("inst-1", nil, 10)
	if len(doms) != 1 {
		t.Fatalf("expected 1 surviving domain, got %+v", doms)
	}
	if doms[0].TotalUpload != 20 || doms[0].TotalDownload != 180 {
		t.Fatalf("unexpected totals after subtraction: %+v", doms[0])
	}
	for _, ip := range doms[0].IPs {
		if ip == "192.0.2.1" {
			t.Fatalf("evicted IP 192.0.2.1 remained in domain nested IPs set: %v", doms[0].IPs)
		}
	}
	for _, ch := range doms[0].Chains {
		if ch == "ProxyA" {
			t.Fatalf("evicted chain ProxyA remained in domain nested Chains set: %v", doms[0].Chains)
		}
	}
	for _, rl := range doms[0].Rules {
		if rl == "DOMAIN(a.example.com)" {
			t.Fatalf("evicted rule remained in domain nested Rules set: %v", doms[0].Rules)
		}
	}
}

func TestCappedNestedRefSetDoesNotPrematurelyDeleteUnflushedAfterOverflow(t *testing.T) {
	store := NewStore(60, nil)
	store.limits.maxNestedSetEntries = 2
	ts := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC).UnixMilli()

	// 1. 填满 2 项上限：ip1(10B)、ip2(10B)。
	store.RecordTraffic("inst-1", TrafficMeta{
		Domain: "cdn.example.com", IP: "192.0.2.1", Upload: 5, Download: 5, Chains: []string{"ProxyA"},
	}, 1, ts)
	store.RecordTraffic("inst-1", TrafficMeta{
		Domain: "cdn.example.com", IP: "192.0.2.2", Upload: 5, Download: 5, Chains: []string{"ProxyA"},
	}, 1, ts)

	// 2. 触顶后新项 ip3(100B) 未进入集合（触发 overflow）。
	store.RecordTraffic("inst-1", TrafficMeta{
		Domain: "cdn.example.com", IP: "192.0.2.3", Upload: 50, Download: 50, Chains: []string{"ProxyA"},
	}, 1, ts)

	// 3. 驱逐 ip1(10B)，腾出一个空位。
	store.SubtractTrafficBatch("inst-1", []TrafficDelta{{
		Meta: TrafficMeta{
			Domain: "cdn.example.com", IP: "192.0.2.1", Upload: 5, Download: 5, Chains: []string{"ProxyA"},
		},
		Connections: 1,
		TimestampMS: ts,
	}})

	// 4. ip3 再次到来（50B）进入腾出的空位。
	store.RecordTraffic("inst-1", TrafficMeta{
		Domain: "cdn.example.com", IP: "192.0.2.3", Upload: 25, Download: 25, Chains: []string{"ProxyA"},
	}, 1, ts)

	// 5. 较早被上限丢弃的那条 ip3(100B) 被缓冲驱逐扣减：ip3 仍有 50B 未刷盘，绝不能提前删掉。
	store.SubtractTrafficBatch("inst-1", []TrafficDelta{{
		Meta: TrafficMeta{
			Domain: "cdn.example.com", IP: "192.0.2.3", Upload: 50, Download: 50, Chains: []string{"ProxyA"},
		},
		Connections: 1,
		TimestampMS: ts,
	}})

	doms := store.MergeDomains("inst-1", nil, 10)
	if len(doms) != 1 {
		t.Fatalf("expected 1 domain, got %+v", doms)
	}
	if doms[0].TotalUpload != 30 || doms[0].TotalDownload != 30 {
		t.Fatalf("expected exact remaining totals 30/30, got %d/%d", doms[0].TotalUpload, doms[0].TotalDownload)
	}
	hasIP2, hasIP3 := false, false
	for _, ip := range doms[0].IPs {
		if ip == "192.0.2.2" {
			hasIP2 = true
		}
		if ip == "192.0.2.3" {
			hasIP3 = true
		}
	}
	if !hasIP2 || !hasIP3 {
		t.Fatalf("expected both 192.0.2.2 and unflushed 192.0.2.3 retained in nested IPs, got %v", doms[0].IPs)
	}

	// 触顶前已精确追踪的 ip2(10B) 被完全驱逐时，仍应被精确清理。
	store.SubtractTrafficBatch("inst-1", []TrafficDelta{{
		Meta: TrafficMeta{
			Domain: "cdn.example.com", IP: "192.0.2.2", Upload: 5, Download: 5, Chains: []string{"ProxyA"},
		},
		Connections: 1,
		TimestampMS: ts,
	}})
	domsAfter := store.MergeDomains("inst-1", nil, 10)
	for _, ip := range domsAfter[0].IPs {
		if ip == "192.0.2.2" {
			t.Fatalf("pre-overflow evicted IP 192.0.2.2 should still be removed, got %v", domsAfter[0].IPs)
		}
	}
}
