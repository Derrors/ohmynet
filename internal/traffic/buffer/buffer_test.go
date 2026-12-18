package buffer_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/buffer"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

func TestBatchBufferMergeAndCrashSafeRetry(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	w := writer.New(db, nil)
	defer w.Close()

	buf := buffer.New()
	nowMS := time.Date(2026, 12, 10, 1, 20, 5, 0, time.UTC).UnixMilli()

	// 同分钟同维度合并两条流量增量（1 条连接计数 + 后续 0 连接计数）
	buf.Add("inst-1", writer.TrafficUpdate{
		Domain:      "app.example.com",
		IP:          "203.0.113.10",
		Chain:       "ProxyA",
		Chains:      []string{"ProxyA", "GroupA"},
		Rule:        "RuleSet",
		RulePayload: "Apps",
		Upload:      100,
		Download:    200,
		Connections: writer.Int64Ptr(1),
		SourceIP:    "192.168.1.5",
		TimestampMS: nowMS,
	})
	buf.Add("inst-1", writer.TrafficUpdate{
		Domain:      "app.example.com",
		IP:          "203.0.113.10",
		Chain:       "ProxyA",
		Chains:      []string{"ProxyA", "GroupA"},
		Rule:        "RuleSet",
		RulePayload: "Apps",
		Upload:      50,
		Download:    80,
		Connections: writer.Int64Ptr(0),
		SourceIP:    "192.168.1.5",
		TimestampMS: nowMS + 1000,
	})
	buf.AddGeoResult(buffer.GeoResult{
		IP:          "203.0.113.10",
		Geo:         &geoip.Location{Country: "US", CountryName: "United States", Continent: "NA"},
		Upload:      150,
		Download:    280,
		Connections: 1,
		TimestampMS: nowMS,
	})

	if buf.Size() != 1 || buf.GeoSize() != 1 {
		t.Fatalf("expected merged size=1 geoSize=1, got %d/%d", buf.Size(), buf.GeoSize())
	}

	// 1. 注入事务提交失败 -> 缓冲绝不丢失，数据库 0 行残留！
	w.SetBeforeCommitHookForTest(func(_ *sql.Tx) error {
		return errors.New("injected tx abort")
	})
	outFail := buf.Flush(context.Background(), w, "inst-1")
	if outFail.TrafficOK || outFail.CountryOK {
		t.Fatalf("expected both traffic and country flush to fail, got %+v", outFail)
	}
	if buf.Size() != 1 || buf.GeoSize() != 1 {
		t.Fatalf("buffer must retain pending data after failed flush, got size=%d geo=%d", buf.Size(), buf.GeoSize())
	}

	// 失败后又新到一条同维度增量，应与保留的旧增量累加！
	buf.Add("inst-1", writer.TrafficUpdate{
		Domain:      "app.example.com",
		IP:          "203.0.113.10",
		Chain:       "ProxyA",
		Chains:      []string{"ProxyA", "GroupA"},
		Rule:        "RuleSet",
		RulePayload: "Apps",
		Upload:      25,
		Download:    20,
		Connections: writer.Int64Ptr(0),
		SourceIP:    "192.168.1.5",
		TimestampMS: nowMS + 2000,
	})

	// 2. 故障恢复后重试刷盘 -> 合并后总额 175/300/1 精确落库，缓冲清空。
	w.SetBeforeCommitHookForTest(nil)
	outOK := buf.Flush(context.Background(), w, "inst-1")
	if !outOK.TrafficOK || !outOK.CountryOK {
		t.Fatalf("expected retry flush to succeed, got %+v", outOK)
	}
	if buf.HasPending() {
		t.Fatalf("expected empty buffer after successful flush")
	}

	var up, down, conns int64
	if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-1'`).Scan(&up, &down, &conns); err != nil {
		t.Fatal(err)
	}
	if up != 175 || down != 300 || conns != 1 {
		t.Fatalf("expected exact merged totals 175/300/1, got %d/%d/%d", up, down, conns)
	}

	var cUp, cDown int64
	if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download FROM country_stats WHERE instance_id='inst-1' AND country='US'`).Scan(&cUp, &cDown); err != nil {
		t.Fatal(err)
	}
	if cUp != 150 || cDown != 280 {
		t.Fatalf("expected country totals 150/280, got %d/%d", cUp, cDown)
	}
}

func TestBatchBufferGeoQueueCoalescingAndHardCap(t *testing.T) {
	buf := buffer.New()
	buf.SetMaxGeoQueueSize(2)
	baseMS := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC).UnixMilli()

	// 同分钟同国家多次上报应合并为 1 条，不占用额外槽位。
	hookCalls := 0
	for i := 0; i < 10; i++ {
		buf.AddGeoResultWithHook(buffer.GeoResult{
			IP:          "198.51.100.1",
			Geo:         &geoip.Location{Country: "US", CountryName: "United States", Continent: "NA"},
			Upload:      10,
			Download:    20,
			Connections: 1,
			TimestampMS: baseMS + int64(i)*1000,
		}, func(buffer.GeoResult) { hookCalls++ })
	}
	if buf.GeoSize() != 1 || hookCalls != 10 {
		t.Fatalf("expected 1 coalesced geo entry and 10 hook calls, got size=%d hooks=%d", buf.GeoSize(), hookCalls)
	}

	// 第二个国家占用第 2 个槽位；第 3 个新国家超出硬上限 2 应被丢弃且不触发 hook。
	buf.AddGeoResultWithHook(buffer.GeoResult{
		IP:          "198.51.100.2",
		Geo:         &geoip.Location{Country: "JP", CountryName: "Japan", Continent: "AS"},
		Upload:      5,
		Download:    6,
		Connections: 1,
		TimestampMS: baseMS,
	}, func(buffer.GeoResult) { hookCalls++ })
	buf.AddGeoResultWithHook(buffer.GeoResult{
		IP:          "198.51.100.3",
		Geo:         &geoip.Location{Country: "DE", CountryName: "Germany", Continent: "EU"},
		Upload:      7,
		Download:    8,
		Connections: 1,
		TimestampMS: baseMS,
	}, func(buffer.GeoResult) { hookCalls++ })

	if buf.GeoSize() != 2 {
		t.Fatalf("expected geo queue strictly capped at 2, got %d", buf.GeoSize())
	}
	if buf.GeoDropped() != 1 {
		t.Fatalf("expected 1 dropped geo entry, got %d", buf.GeoDropped())
	}
	if hookCalls != 11 {
		t.Fatalf("expected dropped geo entry not to fire onAdded hook, got %d calls", hookCalls)
	}

	// 已存在的键在达到上限后仍可继续合并累加。
	buf.AddGeoResult(buffer.GeoResult{
		IP:          "198.51.100.9",
		Geo:         &geoip.Location{Country: "US", CountryName: "United States", Continent: "NA"},
		Upload:      50,
		Download:    60,
		Connections: 2,
		TimestampMS: baseMS + 5000,
	})
	if buf.GeoSize() != 2 || buf.GeoDropped() != 1 {
		t.Fatalf("expected existing key to coalesce without dropping, got size=%d dropped=%d", buf.GeoSize(), buf.GeoDropped())
	}

	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	w := writer.New(db, nil)
	defer w.Close()

	out := buf.Flush(context.Background(), w, "inst-geo-cap")
	if !out.CountryOK || out.CountryCount != 2 {
		t.Fatalf("expected 2 coalesced country rows flushed, got %+v", out)
	}
	var usUp, usDown, usConns int64
	if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM country_stats WHERE instance_id='inst-geo-cap' AND country='US'`).Scan(&usUp, &usDown, &usConns); err != nil {
		t.Fatal(err)
	}
	if usUp != 150 || usDown != 260 || usConns != 12 {
		t.Fatalf("unexpected coalesced US totals: (%d,%d,%d), want (150,260,12)", usUp, usDown, usConns)
	}
}

type hookTrafficWriter struct {
	onTraffic func(instanceID string, updates []writer.TrafficUpdate) error
	countryUp int64
	countryDn int64
	countryCn int64
	countryN  int
}

func (w *hookTrafficWriter) WriteTrafficBatch(_ context.Context, instanceID string, updates []writer.TrafficUpdate) error {
	if w.onTraffic != nil {
		return w.onTraffic(instanceID, updates)
	}
	return nil
}

func (w *hookTrafficWriter) WriteCountryBatch(_ context.Context, _ string, updates []writer.CountryUpdate) error {
	w.countryN++
	for _, u := range updates {
		w.countryUp += u.Upload
		w.countryDn += u.Download
		w.countryCn += writer.NormalizeConnections(u.Connections)
	}
	return nil
}

func TestBatchBufferHardCapEvictsOldestMinuteWithDedupedWarnLog(t *testing.T) {
	now := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer

	buf := buffer.New()
	buf.SetMaxEntries(4)
	buf.SetClock(func() time.Time { return now })
	buf.SetLogger(slog.New(slog.NewTextHandler(&logBuf, nil)))

	// 分钟 m0 写入 3 条，分钟 m1 写入 1 条 -> 刚好达到上限 4，无丢弃。
	m0 := now.UnixMilli()
	m1 := now.Add(1 * time.Minute).UnixMilli()
	m2 := now.Add(2 * time.Minute).UnixMilli()
	for i := 0; i < 3; i++ {
		buf.Add("inst-cap", writer.TrafficUpdate{
			Domain: fmt.Sprintf("m0-%d.example.com", i), IP: "192.0.2.1",
			Chain: "DIRECT", Chains: []string{"DIRECT"}, Rule: "MATCH",
			Download: 100, TimestampMS: m0,
		})
	}
	buf.Add("inst-cap", writer.TrafficUpdate{
		Domain: "m1-0.example.com", IP: "192.0.2.1",
		Chain: "DIRECT", Chains: []string{"DIRECT"}, Rule: "MATCH",
		Download: 200, TimestampMS: m1,
	})
	if buf.Size() != 4 || buf.TrafficDropped() != 0 {
		t.Fatalf("expected size=4 dropped=0, got size=%d dropped=%d", buf.Size(), buf.TrafficDropped())
	}

	// 分钟 m2 写入第 5 条 -> 超过上限 4，整批驱逐最旧分钟 m0（3 条），保留 m1 与 m2 共 2 条，输出第 1 条告警。
	buf.Add("inst-cap", writer.TrafficUpdate{
		Domain: "m2-0.example.com", IP: "192.0.2.1",
		Chain: "DIRECT", Chains: []string{"DIRECT"}, Rule: "MATCH",
		Download: 300, TimestampMS: m2,
	})
	if buf.Size() != 2 || buf.TrafficDropped() != 3 {
		t.Fatalf("expected size=2 dropped=3 after evicting m0, got size=%d dropped=%d", buf.Size(), buf.TrafficDropped())
	}
	warnCount1 := strings.Count(logBuf.String(), "traffic batch buffer exceeded hard cap")
	if warnCount1 != 1 {
		t.Fatalf("expected 1 warn log on first eviction, got %d: %s", warnCount1, logBuf.String())
	}

	// 10s 内（去重窗口 30s 内）再次触发驱逐（写入 3 条 m3 使总量超 4 -> 驱逐 m1），计数增加但日志被去重抑制。
	now = now.Add(10 * time.Second)
	m3 := now.Add(3 * time.Minute).UnixMilli()
	for i := 0; i < 3; i++ {
		buf.Add("inst-cap", writer.TrafficUpdate{
			Domain: fmt.Sprintf("m3-%d.example.com", i), IP: "192.0.2.1",
			Chain: "DIRECT", Chains: []string{"DIRECT"}, Rule: "MATCH",
			Download: 400, TimestampMS: m3,
		})
	}
	if buf.Size() != 4 || buf.TrafficDropped() != 4 {
		t.Fatalf("expected size=4 dropped=4 after evicting m1, got size=%d dropped=%d", buf.Size(), buf.TrafficDropped())
	}
	if got := strings.Count(logBuf.String(), "traffic batch buffer exceeded hard cap"); got != 1 {
		t.Fatalf("expected warn log deduped within 30s window, got %d", got)
	}

	// 推进超过 30s 并触发再次驱逐 -> 保留最新条目且触发第 2 条告警。
	now = now.Add(35 * time.Second)
	m4 := now.Add(4 * time.Minute).UnixMilli()
	buf.Add("inst-cap", writer.TrafficUpdate{
		Domain: "m4-0.example.com", IP: "192.0.2.1",
		Chain: "DIRECT", Chains: []string{"DIRECT"}, Rule: "MATCH",
		Download: 500, TimestampMS: m4,
	})
	if got := strings.Count(logBuf.String(), "traffic batch buffer exceeded hard cap"); got != 2 {
		t.Fatalf("expected 2nd warn log after dedupe window elapsed, got %d", got)
	}

	// 验证剩余条目全部属于最新分钟（m3 与 m4），m0/m1/m2 均已按最旧分钟丢弃。
	var flushed []writer.TrafficUpdate
	out := buf.Flush(context.Background(), &hookTrafficWriter{
		onTraffic: func(_ string, updates []writer.TrafficUpdate) error {
			flushed = append(flushed, updates...)
			return nil
		},
	}, "inst-cap")
	if !out.TrafficOK || len(flushed) != 4 {
		t.Fatalf("expected 4 newest entries flushed, got ok=%v len=%d", out.TrafficOK, len(flushed))
	}
	for _, u := range flushed {
		if !strings.HasPrefix(u.Domain, "m3-") && !strings.HasPrefix(u.Domain, "m4-") {
			t.Fatalf("unexpected older-minute entry survived eviction: %+v", u)
		}
	}
}

func TestBatchBufferFlushDoesNotAliasEmptyGeoQueue(t *testing.T) {
	buf := buffer.New()
	nowMS := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC).UnixMilli()

	// 仅放入流量增量，此时 geoQueue 为空。
	buf.Add("inst-alias", writer.TrafficUpdate{
		Domain:      "svc.example.com",
		IP:          "203.0.113.55",
		Chain:       "Proxy",
		Chains:      []string{"Proxy"},
		Rule:        "RuleSet",
		Upload:      1000,
		Download:    2500,
		Connections: writer.Int64Ptr(1),
		TimestampMS: nowMS,
	})

	// 在第一次刷盘写流量期间（geoQueue 摘取解锁之后）并发写入一条 GeoResult：
	// 旧实现因 takenGeo 别名了空 b.geoQueue，会导致本次顺带刷出且 b.geoQueue 未清空，下一次再次重复刷盘。
	hw := &hookTrafficWriter{
		onTraffic: func(_ string, _ []writer.TrafficUpdate) error {
			buf.AddGeoResult(buffer.GeoResult{
				IP:          "203.0.113.55",
				Geo:         &geoip.Location{Country: "SG", CountryName: "Singapore", Continent: "AS"},
				Upload:      1000,
				Download:    2500,
				Connections: 1,
				TimestampMS: nowMS,
			})
			return nil
		},
	}

	out1 := buf.Flush(context.Background(), hw, "inst-alias")
	if !out1.TrafficOK || !out1.HasTrafficUpdates {
		t.Fatalf("expected traffic flush on first pass, got %+v", out1)
	}
	if out1.HasCountryUpdates || hw.countryN != 0 {
		t.Fatalf("first flush must not observe geo results added after snapshot: out=%+v countryWrites=%d", out1, hw.countryN)
	}
	if buf.GeoSize() != 1 {
		t.Fatalf("expected newly arrived geo entry to remain pending, got GeoSize=%d", buf.GeoSize())
	}

	out2 := buf.Flush(context.Background(), hw, "inst-alias")
	if !out2.CountryOK || !out2.HasCountryUpdates || hw.countryN != 1 {
		t.Fatalf("expected exactly one country flush on second pass, got out=%+v countryWrites=%d", out2, hw.countryN)
	}
	if hw.countryUp != 1000 || hw.countryDn != 2500 || hw.countryCn != 1 {
		t.Fatalf("country totals must not be double-counted: got (%d,%d,%d), want (1000,2500,1)", hw.countryUp, hw.countryDn, hw.countryCn)
	}
}

func TestBatchBufferSingleMinuteOverflowPerformance(t *testing.T) {
	buf := buffer.New()
	buf.SetMaxEntries(buffer.DefaultMaxTrafficEntries)
	baseTS := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC).UnixMilli()

	var evictBatches int64
	var evictedItems int64
	buf.SetOnTrafficEvicted(func(evicted []buffer.TrackedTraffic) {
		if len(evicted) > 0 {
			evictBatches++
			evictedItems += int64(len(evicted))
		}
	})

	// 先填满单一分钟 20000 条，尚未触顶不应发生驱逐。
	for i := 0; i < buffer.DefaultMaxTrafficEntries; i++ {
		buf.Add("inst-perf", writer.TrafficUpdate{
			Domain:      fmt.Sprintf("seed-%d.example.com", i),
			IP:          "192.0.2.1",
			Chain:       "DIRECT",
			Chains:      []string{"DIRECT"},
			Rule:        "MATCH",
			Download:    100,
			TimestampMS: baseTS + int64(i%50000),
		})
	}
	if buf.Size() != buffer.DefaultMaxTrafficEntries {
		t.Fatalf("expected size=%d, got %d", buffer.DefaultMaxTrafficEntries, buf.Size())
	}
	if evictBatches != 0 {
		t.Fatalf("expected 0 eviction batches before cap exceeded, got %d", evictBatches)
	}

	// 同分钟再写入 2500 个新键：按 10% 余量（headroom=2000）整批裁剪时最多触发 2 次排序驱逐，
	// 而若退化为每键一次全量排序则会触发 2500 次驱逐批次。
	const overflowKeys = 2500
	for i := 0; i < overflowKeys; i++ {
		buf.Add("inst-perf", writer.TrafficUpdate{
			Domain:      fmt.Sprintf("overflow-%d.example.com", i),
			IP:          "192.0.2.2",
			Chain:       "DIRECT",
			Chains:      []string{"DIRECT"},
			Rule:        "MATCH",
			Download:    200,
			TimestampMS: baseTS + 50000 + int64(i),
		})
	}
	if buf.Size() > buffer.DefaultMaxTrafficEntries {
		t.Fatalf("buffer size %d exceeded hard cap %d", buf.Size(), buffer.DefaultMaxTrafficEntries)
	}
	if buf.TrafficDropped() < overflowKeys {
		t.Fatalf("expected at least %d dropped entries, got %d", overflowKeys, buf.TrafficDropped())
	}
	if evictedItems != buf.TrafficDropped() {
		t.Fatalf("evicted callback items %d != TrafficDropped %d", evictedItems, buf.TrafficDropped())
	}
	headroom := buffer.DefaultMaxTrafficEntries / 10
	maxExpectedBatches := int64((overflowKeys+headroom-1)/headroom) + 1
	if evictBatches == 0 || evictBatches > maxExpectedBatches {
		t.Fatalf("single-minute overflow of %d keys triggered %d eviction batches (want 1..%d via headroom trimming)",
			overflowKeys, evictBatches, maxExpectedBatches)
	}

	// 同样覆盖刷盘失败后将整批条目合并回已存在条目的单分钟缓冲路径：
	// 当前缓冲余量约 18498 条，在途新增 4500 条（时间戳落在 55000..59499ms 仍在同一分钟内），
	// 合并后超出上限约 2998 条（> 10% 余量 2000 条）：
	// 先全量合并再统一裁剪仅触发 1 次驱逐批次（evictBatches == 1），
	// 若退化为合并循环内逐条检查驱逐则会触发至少 2 次驱逐批次。
	evictBatches = 0
	evictedItems = 0
	const inflightKeys = 4500
	out := buf.Flush(context.Background(), &hookTrafficWriter{
		onTraffic: func(_ string, _ []writer.TrafficUpdate) error {
			// 在刷盘写库期间模拟新到达 4500 个同分钟键，随后写库失败触发大批量合并回缓冲。
			for i := 0; i < inflightKeys; i++ {
				buf.Add("inst-perf", writer.TrafficUpdate{
					Domain:      fmt.Sprintf("inflight-%d.example.com", i),
					IP:          "203.0.113.10",
					Chain:       "DIRECT",
					Chains:      []string{"DIRECT"},
					Rule:        "MATCH",
					Download:    300,
					TimestampMS: baseTS + 55000 + int64(i),
				})
			}
			return errors.New("simulated write failure")
		},
	}, "inst-perf")
	if out.TrafficOK {
		t.Fatal("expected simulated flush failure")
	}
	if buf.Size() > buffer.DefaultMaxTrafficEntries {
		t.Fatalf("buffer size %d exceeded hard cap after failed flush merge-back", buf.Size())
	}
	if evictBatches != 1 {
		t.Fatalf("failed-flush merge-back overflow triggered %d eviction batches (want exactly 1 consolidated trim)", evictBatches)
	}
	if evictedItems < 4500 {
		t.Fatalf("expected failed-flush merge-back to actually trim overflow entries, evicted=%d", evictedItems)
	}
}
