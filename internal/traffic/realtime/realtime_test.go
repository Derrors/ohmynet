// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/realtime/realtime.cleared.test.ts
//   - apps/collector/src/modules/realtime/realtime.trend.test.ts
package realtime

import (
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"sync"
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
	gen1 := store.RecordTraffic("inst-1", TrafficMeta{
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
		Connections:     2,
		TimestampMS:     ts1,
		MinuteBucketGen: gen1,
		MinuteUpload:    10,
		MinuteDownload:  90,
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
	gen := store.RecordTraffic("inst-1", TrafficMeta{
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
		Connections:     1,
		TimestampMS:     ts,
		MinuteBucketGen: gen,
		MinuteUpload:    5,
		MinuteDownload:  5,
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
		Connections:     1,
		TimestampMS:     ts,
		MinuteBucketGen: gen,
		MinuteUpload:    50,
		MinuteDownload:  50,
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
		Connections:     1,
		TimestampMS:     ts,
		MinuteBucketGen: gen,
		MinuteUpload:    5,
		MinuteDownload:  5,
	}})
	domsAfter := store.MergeDomains("inst-1", nil, 10)
	for _, ip := range domsAfter[0].IPs {
		if ip == "192.0.2.2" {
			t.Fatalf("pre-overflow evicted IP 192.0.2.2 should still be removed, got %v", domsAfter[0].IPs)
		}
	}
}

func TestRealtimeMinuteBucketCachingAndPruneBoundaries(t *testing.T) {
	const instID = "inst-min-cache"
	base := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	t.Run("same_minute_cross_minute_and_out_of_order_samples", func(t *testing.T) {
		store := NewStore(60, newQuietLogger())

		// 同分钟多次写入（含不同秒偏移）应聚合至同一分钟桶并精确更新摘要。
		store.RecordTraffic(instID, TrafficMeta{Domain: "a.example.com", Upload: 10, Download: 20}, 1, base.Add(5*time.Second).UnixMilli())
		store.RecordTraffic(instID, TrafficMeta{Domain: "a.example.com", Upload: 15, Download: 25}, 1, base.Add(45*time.Second).UnixMilli())

		// 跨分钟推进至 +65m，应精确淘汰 12:00 桶（早于 12:05 截止线）。
		tLater := base.Add(65 * time.Minute)
		store.RecordTraffic(instID, TrafficMeta{Domain: "a.example.com", Upload: 30, Download: 40}, 1, tLater.UnixMilli())

		// 窗口内乱序旧样本（+30m >= cutoff 12:05）应被正常合并。
		tInWindow := base.Add(30 * time.Minute)
		store.RecordTraffic(instID, TrafficMeta{Domain: "a.example.com", Upload: 5, Download: 7}, 1, tInWindow.UnixMilli())

		// 窗口外乱序旧样本（-10m < cutoff 12:05）不应复活已过期分钟桶，但摘要计数仍保持准确。
		tOutOfWindow := base.Add(-10 * time.Minute)
		store.RecordTraffic(instID, TrafficMeta{Domain: "a.example.com", Upload: 2, Download: 3}, 1, tOutOfWindow.UnixMilli())

		u, d, c := store.SummaryDelta(instID)
		if u != 62 || d != 95 || c != 5 {
			t.Fatalf("unexpected SummaryDelta: got (%d,%d,%d), want (62,95,5)", u, d, c)
		}

		// 检查实际驻留分钟桶仅包含 12:30 与 13:05。
		store.mu.RLock()
		gotKeys := make([]string, 0, len(store.byInstance[instID].minutes))
		for k := range store.byInstance[instID].minutes {
			gotKeys = append(gotKeys, k)
		}
		store.mu.RUnlock()
		if len(gotKeys) != 2 {
			t.Fatalf("expected exactly 2 retained minute buckets, got %v", gotKeys)
		}

		gotTrend := store.MergeTrend(instID, nil, 60, 1, tLater.UnixMilli(), 0)
		wantTrend := []TrafficTrendPoint{
			{Time: "2026-12-16T12:30:00", Upload: 5, Download: 7},
			{Time: "2026-12-16T13:05:00", Upload: 30, Download: 40},
		}
		if !reflect.DeepEqual(gotTrend, wantTrend) {
			t.Fatalf("MergeTrend mismatch:\ngot:  %+v\nwant: %+v", gotTrend, wantTrend)
		}
	})

	t.Run("subtract_to_zero_then_rewrite_same_minute_creates_fresh_bucket", func(t *testing.T) {
		store := NewStore(60, newQuietLogger())
		ts := base.Add(10 * time.Second).UnixMilli()
		meta := TrafficMeta{Domain: "sub.example.com", IP: "203.0.113.7", Upload: 100, Download: 200}

		gen := store.RecordTraffic(instID, meta, 1, ts)
		store.SubtractTrafficBatch(instID, []TrafficDelta{{
			Meta:            meta,
			Connections:     1,
			TimestampMS:     ts,
			MinuteBucketGen: gen,
			MinuteUpload:    meta.Upload,
			MinuteDownload:  meta.Download,
		}})

		if got := store.MergeTrend(instID, nil, 60, 1, base.UnixMilli(), 0); len(got) != 0 {
			t.Fatalf("expected minute bucket removed after zero subtraction, got %+v", got)
		}

		// 再次写入同一分钟：不得命中已被删除的旧桶指针，必须重新建桶并被 MergeTrend 观测到。
		store.RecordTraffic(instID, TrafficMeta{Domain: "sub.example.com", IP: "203.0.113.7", Upload: 11, Download: 22}, 1, base.Add(20*time.Second).UnixMilli())

		u, d, c := store.SummaryDelta(instID)
		if u != 11 || d != 22 || c != 1 {
			t.Fatalf("unexpected SummaryDelta after rewrite: got (%d,%d,%d), want (11,22,1)", u, d, c)
		}
		got := store.MergeTrend(instID, nil, 60, 1, base.UnixMilli(), 0)
		want := []TrafficTrendPoint{{Time: "2026-12-16T12:00:00", Upload: 11, Download: 22}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("MergeTrend after same-minute rewrite mismatch:\ngot:  %+v\nwant: %+v", got, want)
		}
	})

	t.Run("clear_traffic_and_clear_instance_reset_high_water_and_cache", func(t *testing.T) {
		store := NewStore(60, newQuietLogger())
		tHigh := base.Add(120 * time.Minute)
		tEarlier := base.Add(10 * time.Minute)

		store.RecordTraffic(instID, TrafficMeta{Domain: "a.example.com", Upload: 50, Download: 60}, 1, tHigh.UnixMilli())
		store.ClearTraffic(instID)

		// ClearTraffic 之后写入较早时间戳，不得被旧 epoch 的高水位拒绝。
		store.RecordTraffic(instID, TrafficMeta{Domain: "a.example.com", Upload: 7, Download: 9}, 1, tEarlier.UnixMilli())
		got := store.MergeTrend(instID, nil, 60, 1, tEarlier.UnixMilli(), 0)
		want := []TrafficTrendPoint{{Time: "2026-12-16T12:10:00", Upload: 7, Download: 9}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("MergeTrend after ClearTraffic mismatch:\ngot:  %+v\nwant: %+v", got, want)
		}

		store.ClearInstance(instID)
		store.RecordTraffic(instID, TrafficMeta{Domain: "a.example.com", Upload: 3, Download: 4}, 1, base.UnixMilli())
		got = store.MergeTrend(instID, nil, 60, 1, base.UnixMilli(), 0)
		want = []TrafficTrendPoint{{Time: "2026-12-16T12:00:00", Upload: 3, Download: 4}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("MergeTrend after ClearInstance mismatch:\ngot:  %+v\nwant: %+v", got, want)
		}
	})

	t.Run("local_timezone_daily_and_utc_minute_keys_remain_consistent", func(t *testing.T) {
		store := NewStore(24*60, newQuietLogger())
		// 2026-12-16T15:59:10Z 与 15:59:50Z（同分钟缓存命中）属于 UTC+8 的 12-16；
		// 2026-12-16T16:00:10Z 属于 UTC+8 的 12-17。
		m1 := time.Date(2026, 12, 16, 15, 59, 10, 0, time.UTC)
		m1b := time.Date(2026, 12, 16, 15, 59, 50, 0, time.UTC)
		m2 := time.Date(2026, 12, 16, 16, 0, 10, 0, time.UTC)
		store.RecordTraffic(instID, TrafficMeta{Domain: "tz.example.com", Upload: 4, Download: 6}, 1, m1.UnixMilli())
		store.RecordTraffic(instID, TrafficMeta{Domain: "tz.example.com", Upload: 6, Download: 14}, 1, m1b.UnixMilli())
		store.RecordTraffic(instID, TrafficMeta{Domain: "tz.example.com", Upload: 20, Download: 30}, 1, m2.UnixMilli())

		gotUTC := store.MergeTrend(instID, nil, 60, 1, m2.UnixMilli(), 0)
		wantUTC := []TrafficTrendPoint{
			{Time: "2026-12-16T15:59:00", Upload: 10, Download: 20},
			{Time: "2026-12-16T16:00:00", Upload: 20, Download: 30},
		}
		if !reflect.DeepEqual(gotUTC, wantUTC) {
			t.Fatalf("UTC minute trend mismatch:\ngot:  %+v\nwant: %+v", gotUTC, wantUTC)
		}

		gotLocal := store.MergeTrend(instID, nil, 1440, 1440, m2.UnixMilli(), 480)
		wantLocal := []TrafficTrendPoint{
			{Time: "2026-12-15T16:00:00", Upload: 10, Download: 20},
			{Time: "2026-12-16T16:00:00", Upload: 20, Download: 30},
		}
		if !reflect.DeepEqual(gotLocal, wantLocal) {
			t.Fatalf("local daily trend mismatch:\ngot:  %+v\nwant: %+v", gotLocal, wantLocal)
		}
	})

	t.Run("clock_backwards_correction_accepts_current_samples_while_rejecting_stale_events", func(t *testing.T) {
		store := NewStore(60, newQuietLogger())
		var clockMu sync.Mutex
		now := time.Date(2026, 12, 19, 2, 0, 0, 0, time.UTC)
		store.SetClock(func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		})

		// 1. 时钟偏快（次日 02:00 UTC）写入样本，把历史高水位推至 2026-12-19T02:00。
		store.RecordTraffic(instID, TrafficMeta{Domain: "skew.example.com", Upload: 100, Download: 200}, 1, now.UnixMilli())

		// 2. 宿主机校时回退至真实当前时间 2026-12-18T12:00 UTC（未发生刷盘/ClearTraffic）。
		corrected := time.Date(2026, 12, 18, 12, 0, 15, 0, time.UTC)
		clockMu.Lock()
		now = corrected
		clockMu.Unlock()

		// 3. 校时后的当前采样（11/23）必须立即进入当前分钟桶，无需等待刷盘重置 epoch。
		store.RecordTraffic(instID, TrafficMeta{Domain: "real.example.com", Upload: 11, Download: 23}, 1, corrected.UnixMilli())

		up, down := store.TodayDelta(instID, corrected)
		if up != 11 || down != 23 {
			t.Fatalf("TodayDelta after clock backwards correction = (%d,%d), want (11,23)", up, down)
		}
		trend := store.MergeTrend(instID, nil, 60, 1, corrected.UnixMilli(), 0)
		foundReal := false
		for _, pt := range trend {
			if pt.Time == "2026-12-18T12:00:00" && pt.Upload == 11 && pt.Download == 23 {
				foundReal = true
			}
		}
		if !foundReal {
			t.Fatalf("expected corrected current minute in MergeTrend, got %+v", trend)
		}

		// 4. 校时后真正过时的乱序事件（早于当前窗口 60m，如 09:00）仍必须被拒绝入桶。
		stale := corrected.Add(-3 * time.Hour)
		store.RecordTraffic(instID, TrafficMeta{Domain: "stale.example.com", Upload: 7, Download: 9}, 1, stale.UnixMilli())
		upAfterStale, downAfterStale := store.TodayDelta(instID, corrected)
		if upAfterStale != 11 || downAfterStale != 23 {
			t.Fatalf("stale out-of-order sample after clock correction polluted minute buckets: got (%d,%d), want (11,23)", upAfterStale, downAfterStale)
		}
		// Summary 仍完整计入全部样本字节。
		su, sd, sc := store.SummaryDelta(instID)
		if su != 118 || sd != 232 || sc != 3 {
			t.Fatalf("SummaryDelta mismatch: got (%d,%d,%d), want (118,232,3)", su, sd, sc)
		}
	})

	t.Run("default_wall_clock_recovers_after_future_skew_sample", func(t *testing.T) {
		store := NewStore(60, newQuietLogger())
		realNow := time.Now().UTC().Truncate(time.Minute).Add(10 * time.Second)
		futureSkew := realNow.Add(24 * time.Hour)

		store.RecordTraffic(instID, TrafficMeta{Domain: "skew.example.com", Upload: 50, Download: 60}, 1, futureSkew.UnixMilli())
		store.RecordTraffic(instID, TrafficMeta{Domain: "real.example.com", Upload: 11, Download: 23}, 1, realNow.UnixMilli())

		up, down := store.TodayDelta(instID, realNow)
		if up != 11 || down != 23 {
			t.Fatalf("TodayDelta with default wall clock after future-skew sample = (%d,%d), want (11,23)", up, down)
		}
	})
}

// TestRealtimeStoreClockCorrectionEvictsFutureBucketsAtCapacity 验证：
//  1. 生产默认 180 分钟 / 240 桶上限下，先积累 181 个未来一天偏斜桶再校时并写入 70 个当前分钟，
//     未来桶被一次性淘汰而不挤占容量池，TodayDelta 精确为 770/1610，趋势仅含有效当前窗口且摘要不变；
//  2. 小于窗口宽度的未来偏斜（+2h 积累 120 个未来桶）在后续触及 240 桶上限时同样优先淘汰未来桶，
//     保留全部当前有效分钟；
//  3. 校时后真正早于窗口下界的乱序旧样本仍被拒绝。
func TestRealtimeStoreClockCorrectionEvictsFutureBucketsAtCapacity(t *testing.T) {
	t.Run("large_forward_skew_beyond_window_cleared_on_correction", func(t *testing.T) {
		const instID = "inst-clock-cap"
		store := NewStore(180, newQuietLogger()) // 生产默认 180 分钟窗口，硬上限 240 桶

		baseNow := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
		curClock := baseNow.Add(24 * time.Hour)
		store.SetClock(func() time.Time { return curClock })

		// 1. 时钟超前 1 天，写入 181 个未来分钟桶（每分 1/2）。
		futureStart := curClock.Add(-180 * time.Minute)
		for i := 0; i < 181; i++ {
			ts := futureStart.Add(time.Duration(i) * time.Minute)
			store.RecordTraffic(instID, TrafficMeta{Domain: "future.example.com", Upload: 1, Download: 2}, 1, ts.UnixMilli())
		}

		// 2. 时钟校正回真实当前时间，持续写入 70 个当前分钟（每分 11/23）。
		curClock = baseNow
		for i := 0; i < 70; i++ {
			ts := baseNow.Add(time.Duration(i) * time.Minute)
			curClock = ts
			store.RecordTraffic(instID, TrafficMeta{Domain: "real.example.com", Upload: 11, Download: 23}, 1, ts.UnixMilli())
		}

		// 3. 喂入一个早于当前窗口下界（>180m 前）的乱序旧样本，必须被拒绝入桶。
		stale := curClock.Add(-200 * time.Minute)
		store.RecordTraffic(instID, TrafficMeta{Domain: "stale.example.com", Upload: 99, Download: 88}, 1, stale.UnixMilli())

		up, down := store.TodayDelta(instID, curClock)
		if up != 770 || down != 1610 {
			t.Fatalf("TodayDelta after clock correction at capacity = (%d,%d), want (770,1610)", up, down)
		}

		trend := store.MergeTrend(instID, nil, 180, 1, curClock.UnixMilli(), 0)
		var trendUp, trendDown int64
		nonZeroPoints := 0
		for _, pt := range trend {
			if pt.Upload > 0 || pt.Download > 0 {
				nonZeroPoints++
				trendUp += pt.Upload
				trendDown += pt.Download
			}
		}
		if nonZeroPoints != 70 || trendUp != 770 || trendDown != 1610 {
			t.Fatalf("MergeTrend mismatch after clock correction: points=%d up=%d down=%d, want 70/770/1610", nonZeroPoints, trendUp, trendDown)
		}

		// 确认实例内部分钟桶数仅为 70，未残留未来偏斜桶。
		store.mu.RLock()
		bucketCount := len(store.byInstance[instID].minutes)
		store.mu.RUnlock()
		if bucketCount != 70 {
			t.Fatalf("expected 70 live minute buckets with all future-skew buckets cleared, got %d", bucketCount)
		}

		// 确认累计未刷盘摘要完全未被分钟桶清理篡改。
		su, sd, sc := store.SummaryDelta(instID)
		wantSumUp := int64(181*1 + 70*11 + 99)
		wantSumDown := int64(181*2 + 70*23 + 88)
		wantSumConns := int64(181 + 70 + 1)
		if su != wantSumUp || sd != wantSumDown || sc != wantSumConns {
			t.Fatalf("SummaryDelta altered unexpectedly: got (%d,%d,%d), want (%d,%d,%d)", su, sd, sc, wantSumUp, wantSumDown, wantSumConns)
		}
	})

	t.Run("sub_window_forward_skew_evicted_before_current_minutes_at_cap", func(t *testing.T) {
		const instID = "inst-subwindow-skew"
		store := NewStore(180, newQuietLogger()) // 180 分钟窗口，硬上限 240 桶

		baseNow := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
		curClock := baseNow.Add(2 * time.Hour)
		store.SetClock(func() time.Time { return curClock })

		// 1. 时钟仅超前 2 小时（小于 180m 窗口），积累 120 个未来桶 [10:01 .. 12:00]。
		for i := 1; i <= 120; i++ {
			ts := baseNow.Add(time.Duration(i) * time.Minute)
			store.RecordTraffic(instID, TrafficMeta{Domain: "future.example.com", Upload: 1, Download: 1}, 1, ts.UnixMilli())
		}

		// 2. 时钟校回 08:00 并写入 140 个当前有效分钟 [08:00 .. 10:19]，中途越过 240 桶上限。
		//    未来偏斜桶应被优先淘汰，不得裁剪前 60 个有效当前分钟。
		curStart := baseNow.Add(-2 * time.Hour)
		for i := 0; i < 140; i++ {
			ts := curStart.Add(time.Duration(i) * time.Minute)
			curClock = ts
			store.RecordTraffic(instID, TrafficMeta{Domain: "real.example.com", Upload: 10, Download: 20}, 1, ts.UnixMilli())
		}

		// 10:01..10:19 共 19 个分钟同时叠加了阶段 1（1/1）与阶段 2（10/20），
		// 其余 121 个分钟为阶段 2（10/20）；所有严格晚于 10:19 的未来桶必须已淘汰。
		up, down := store.TodayDelta(instID, curClock)
		if up < 1400 || down < 2800 {
			t.Fatalf("expected all 140 current minutes preserved (>=1400/2800), got (%d,%d)", up, down)
		}
		store.mu.RLock()
		highKey := curClock.UTC().Format("2006-01-02T15:04:00")
		for k := range store.byInstance[instID].minutes {
			if k > highKey {
				store.mu.RUnlock()
				t.Fatalf("found leftover future minute bucket %q > %q after cap eviction", k, highKey)
			}
		}
		store.mu.RUnlock()
	})
}

// TestRealtimeShortClockRollbackEvictsFutureTrendWithoutCapacityPressure 验证未触发容量上限时，
// 小于窗口宽度（例如 10 分钟 < 180 分钟）的真实时钟回拨仍会立即淘汰超前未来分钟桶，
// 且校时后迟到的未来样本不会重新引入未来趋势点，同时保持摘要精确与本地日桶展示正常。
func TestRealtimeShortClockRollbackEvictsFutureTrendWithoutCapacityPressure(t *testing.T) {
	const instID = "inst-short-rollback"
	store := NewStore(180, newQuietLogger())
	var clockMu sync.Mutex
	curClock := time.Date(2026, 12, 19, 12, 0, 10, 0, time.UTC)
	store.SetClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curClock
	})
	setClock := func(ts time.Time) {
		clockMu.Lock()
		curClock = ts
		clockMu.Unlock()
	}

	// 1. 时钟处于 12:00，写入 13/27。
	t1200 := curClock
	store.RecordTraffic(instID, TrafficMeta{Domain: "skew.example.com", Upload: 13, Download: 27}, 1, t1200.UnixMilli())

	// 2. 时钟短回拨 10 分钟至 11:50（远小于 180 分钟窗口，且仅 2 个桶未达容量上限），写入 50/70。
	t1150 := time.Date(2026, 12, 19, 11, 50, 10, 0, time.UTC)
	setClock(t1150)
	store.RecordTraffic(instID, TrafficMeta{Domain: "real.example.com", Upload: 50, Download: 70}, 1, t1150.UnixMilli())

	trend := store.MergeTrend(instID, nil, 60, 1, t1150.UnixMilli(), 0)
	wantTrend := []TrafficTrendPoint{{Time: "2026-12-19T11:50:00", Upload: 50, Download: 70}}
	if !reflect.DeepEqual(trend, wantTrend) {
		t.Fatalf("MergeTrend after 10m rollback mismatch (future point leaked?):\ngot:  %+v\nwant: %+v", trend, wantTrend)
	}
	up, down := store.TodayDelta(instID, t1150)
	if up != 50 || down != 70 {
		t.Fatalf("TodayDelta after 10m rollback = (%d,%d), want (50,70)", up, down)
	}

	// 3. 校时后时钟仍停在 11:50，若迟到一条 12:00 未来样本，绝不得重新引入 12:00 未来点。
	store.RecordTraffic(instID, TrafficMeta{Domain: "late-skew.example.com", Upload: 9, Download: 11}, 1, t1200.UnixMilli())
	trendAfterLate := store.MergeTrend(instID, nil, 60, 1, t1150.UnixMilli(), 0)
	if !reflect.DeepEqual(trendAfterLate, wantTrend) {
		t.Fatalf("late future sample re-introduced future point:\ngot:  %+v\nwant: %+v", trendAfterLate, wantTrend)
	}

	// Summary 仍完整记录全部累计流量（13+50+9=72, 27+70+11=108）。
	su, sd, sc := store.SummaryDelta(instID)
	if su != 72 || sd != 108 || sc != 3 {
		t.Fatalf("SummaryDelta mismatch = (%d,%d,%d), want (72,108,3)", su, sd, sc)
	}

	// 4. 时钟自然前进至 12:00 后，新写入的 111/222 正常重建 12:00 桶；
	//    本地时区日桶（UTC+8）与 UTC 趋势均保持精确。
	t1200Real := time.Date(2026, 12, 19, 12, 0, 20, 0, time.UTC)
	setClock(t1200Real)
	store.RecordTraffic(instID, TrafficMeta{Domain: "new.example.com", Upload: 111, Download: 222}, 1, t1200Real.UnixMilli())
	trendNow := store.MergeTrend(instID, nil, 60, 1, t1200Real.UnixMilli(), 0)
	wantNow := []TrafficTrendPoint{
		{Time: "2026-12-19T11:50:00", Upload: 50, Download: 70},
		{Time: "2026-12-19T12:00:00", Upload: 111, Download: 222},
	}
	if !reflect.DeepEqual(trendNow, wantNow) {
		t.Fatalf("MergeTrend after advancing back to 12:00 mismatch:\ngot:  %+v\nwant: %+v", trendNow, wantNow)
	}
	localDaily := store.MergeTrend(instID, nil, 1440, 1440, t1200Real.UnixMilli(), 480)
	wantLocal := []TrafficTrendPoint{{Time: "2026-12-18T16:00:00", Upload: 161, Download: 292}}
	if !reflect.DeepEqual(localDaily, wantLocal) {
		t.Fatalf("local daily trend mismatch:\ngot:  %+v\nwant: %+v", localDaily, wantLocal)
	}
}

func BenchmarkRecordTrafficSameMinuteHotPath(b *testing.B) {
	for _, numBuckets := range []int{60, 1440} {
		b.Run(fmt.Sprintf("buckets_%d", numBuckets), func(b *testing.B) {
			store := NewStore(1440, newQuietLogger())
			base := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
			meta := TrafficMeta{
				Domain:      "hot.example.com",
				IP:          "203.0.113.9",
				SourceIP:    "192.168.1.9",
				Chains:      []string{"NodeA", "Proxy"},
				Rule:        "DOMAIN",
				RulePayload: "hot.example.com",
				Upload:      128,
				Download:    512,
			}
			for i := 0; i < numBuckets; i++ {
				ts := base.Add(time.Duration(i) * time.Minute).UnixMilli()
				store.RecordTraffic("inst-bench", meta, 1, ts)
			}
			hotTS := base.Add(time.Duration(numBuckets-1)*time.Minute + 30*time.Second).UnixMilli()

			b.ReportAllocs()
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				store.RecordTraffic("inst-bench", meta, 0, hotTS)
			}
		})
	}
}
