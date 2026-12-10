package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/storage"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
	_ "modernc.org/sqlite"
)

func createSyntheticNekoFixture(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	stmts := []string{
		`CREATE TABLE backend_configs (id INTEGER PRIMARY KEY, name TEXT, is_active INTEGER, listening INTEGER)`,
		`INSERT INTO backend_configs VALUES (1, 'home', 1, 1)`,
		`CREATE TABLE minute_stats (backend_id INTEGER, minute TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, minute))`,
		`CREATE TABLE hourly_stats (backend_id INTEGER, hour TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, hour))`,
		`CREATE TABLE minute_dim_stats (backend_id INTEGER, minute TEXT, domain TEXT, ip TEXT, source_ip TEXT, chain TEXT, rule TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, minute, domain, ip, source_ip, chain, rule))`,
		`CREATE TABLE hourly_dim_stats (backend_id INTEGER, hour TEXT, domain TEXT, ip TEXT, source_ip TEXT, chain TEXT, rule TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, hour, domain, ip, source_ip, chain, rule))`,
		`CREATE TABLE minute_country_stats (backend_id INTEGER, minute TEXT, country TEXT, country_name TEXT, continent TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, minute, country))`,
		`CREATE TABLE hourly_country_stats (backend_id INTEGER, hour TEXT, country TEXT, country_name TEXT, continent TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, hour, country))`,
		`CREATE TABLE geoip_cache (ip TEXT PRIMARY KEY, country TEXT, country_name TEXT, city TEXT, asn TEXT, as_name TEXT, as_domain TEXT, continent TEXT, continent_name TEXT)`,

		// Window: 2026-12-10 CST = [2026-12-09T16:00:00Z, 2026-12-10T16:00:00Z)
		`INSERT INTO minute_stats VALUES (1, '2026-12-09T18:10:00', 1000, 9000, 10)`,
		`INSERT INTO hourly_stats VALUES (1, '2026-12-09T18:00:00', 1000, 9000, 10)`,

		// Known IP (US) = 900/8100 (90%) + Unknown-in-ohmynet IP (neko resolved JP online!) = 100/900 (10%)
		`INSERT INTO minute_dim_stats VALUES (1, '2026-12-09T18:10:00', 'app.example.com', '203.0.113.10', '192.168.1.10', 'NodeUS > Proxy', 'Proxy', 900, 8100, 9)`,
		`INSERT INTO minute_dim_stats VALUES (1, '2026-12-09T18:10:00', 'cdn.example.com', '198.51.100.20', '192.168.1.10', 'NodeJP > Proxy', 'Proxy', 100, 900, 1)`,
		`INSERT INTO hourly_dim_stats VALUES (1, '2026-12-09T18:00:00', 'app.example.com', '203.0.113.10', '192.168.1.10', 'NodeUS > Proxy', 'Proxy', 900, 8100, 9)`,
		`INSERT INTO hourly_dim_stats VALUES (1, '2026-12-09T18:00:00', 'cdn.example.com', '198.51.100.20', '192.168.1.10', 'NodeJP > Proxy', 'Proxy', 100, 900, 1)`,
		`INSERT INTO minute_country_stats VALUES (1, '2026-12-09T18:10:00', 'US', 'United States', 'NA', 900, 8100, 9)`,
		`INSERT INTO minute_country_stats VALUES (1, '2026-12-09T18:10:00', 'JP', 'Japan', 'AS', 100, 900, 1)`,
		`INSERT INTO geoip_cache VALUES ('203.0.113.10', 'US', 'United States', '', 'AS64500', 'Example US', 'example.com', 'NA', 'North America')`,
		`INSERT INTO geoip_cache VALUES ('198.51.100.20', 'JP', 'Japan', '', 'AS64501', 'Example JP', 'example.com', 'AS', 'Asia')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
}

func TestRunCompareExactMatchAndCountryUnknownExclusion(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	nekoPath := filepath.Join(tmp, "neko-copy.db")
	ohmPath := filepath.Join(tmp, "traffic.db")

	createSyntheticNekoFixture(t, nekoPath)

	ohmDB, err := storage.Open(ohmPath)
	if err != nil {
		t.Fatal(err)
	}
	w := writer.New(ohmDB, nil)
	ts, _ := time.Parse(time.RFC3339, "2026-12-09T18:10:00Z")
	if err := w.WriteTrafficBatch(ctx, "inst-1", []writer.TrafficUpdate{
		{
			Domain: "app.example.com", IP: "203.0.113.10", SourceIP: "192.168.1.10",
			Chain: "NodeUS", Chains: []string{"NodeUS", "Proxy"}, Rule: "RuleSet", RulePayload: "US",
			Upload: 900, Download: 8100, Connections: writer.Int64Ptr(9), TimestampMS: ts.UnixMilli(),
		},
		{
			Domain: "cdn.example.com", IP: "198.51.100.20", SourceIP: "192.168.1.10",
			Chain: "NodeJP", Chains: []string{"NodeJP", "Proxy"}, Rule: "RuleSet", RulePayload: "JP",
			Upload: 100, Download: 900, Connections: writer.Int64Ptr(1), TimestampMS: ts.UnixMilli(),
		},
	}); err != nil {
		t.Fatal(err)
	}
	// ohmynet strict local mode knows US IP, marks 198.51.100.20 as Unknown!
	if err := w.WriteCountryBatch(ctx, "inst-1", []writer.CountryUpdate{
		{Country: "US", CountryName: "United States", Continent: "NA", Upload: 900, Download: 8100, Connections: writer.Int64Ptr(9), TimestampMS: ts.UnixMilli()},
		{Country: "Unknown", CountryName: "Unknown", Continent: "Unknown", Upload: 100, Download: 900, Connections: writer.Int64Ptr(1), TimestampMS: ts.UnixMilli()},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ohmDB.WriteDB().Exec(`INSERT INTO geoip_cache (ip, country, country_name, city, asn, as_name, as_domain, continent, continent_name) VALUES ('203.0.113.10', 'US', 'United States', '', 'AS64500', 'Example US', 'example.com', 'NA', 'North America')`); err != nil {
		t.Fatal(err)
	}
	w.Close()
	_ = ohmDB.Close()

	loc := time.FixedZone("Asia/Shanghai", 8*3600)
	startUTC, endUTC, err := resolveWindow("2026-12-10", "", "", loc)
	if err != nil {
		t.Fatal(err)
	}

	rep, err := RunCompare(ctx, CompareOptions{
		NekoDBPath:    nekoPath,
		OhmynetDBPath: ohmPath,
		StartUTC:      startUTC,
		EndUTC:        endUTC,
		Location:      loc,
		TopN:          50,
		TableMode:     "auto",
	})
	if err != nil {
		t.Fatalf("RunCompare failed: %v", err)
	}

	if !rep.AllPassed {
		t.Fatalf("expected AllPassed=true, got failures=%v\n%s", rep.FailureReasons, rep.FormatTextSummary())
	}
	if rep.Totals.Upload.RelDiffPct != 0 || rep.Totals.Download.RelDiffPct != 0 || rep.Totals.Connections.RelDiffPct != 0 {
		t.Fatalf("expected 0%% totals diff, got %+v", rep.Totals)
	}
	// Verify qa.md Q1: ohmynet Unknown share = 10% (1000 / 10000), neko excluded share = 10%,
	// raw country overlap failed (US vs JP/Unknown), adjusted country overlap = 100% (US == US)!
	if rep.CountryDetail.OhmUnknownSharePct != 10.0 || rep.CountryDetail.NekoExcludedSharePct != 10.0 {
		t.Fatalf("unexpected country unknown adjustment: %+v", rep.CountryDetail)
	}
	if rep.CountryDetail.RawCountryComparison.OverlapPct >= 95.0 {
		t.Fatalf("expected raw country comparison to show mismatch before exclusion, got %.2f%%", rep.CountryDetail.RawCountryComparison.OverlapPct)
	}
	if !rep.CountryDetail.AdjustedCountryCompare.Pass || rep.CountryDetail.AdjustedCountryCompare.OverlapPct != 100.0 {
		t.Fatalf("expected adjusted country comparison to pass at 100%%, got %+v", rep.CountryDetail.AdjustedCountryCompare)
	}
}

// TestQ6GroundTruthBurstCrossingSampleNoFalsePositive 验证 qa.md Q6 补充要求 5（用例 1）：
// 构造整点突发下载恰好跨越真值采样时刻（06:00:00.4 CST，前 8MB 计入前窗口真值、后 7MB 计入后窗口真值，
// ohmynet 将完整 15MB 记入 06:00 分钟）。断言：
// 1. 上限判据仅统计严格内部分钟 (minA, minB)，两个窗口均不会误判超限；
// 2. 捕获率按 [minA, minB) 无重叠累加，跨窗口求和后边界误差精确抵消（捕获率 100%）。
func TestQ6GroundTruthBurstCrossingSampleNoFalsePositive(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	// 2026-12-10 05:50..06:10 CST == 2026-12-09 21:50..22:10 UTC
	startUTC := time.Date(2026, 12, 9, 21, 50, 0, 0, time.UTC)
	endUTC := time.Date(2026, 12, 9, 22, 10, 0, 0, time.UTC)

	ohmMin := make(map[string]minuteRow)
	nekoMin := make(map[string]minuteRow)
	// 21:50..21:59 UTC：每分钟稳定 1MB 下载 / 100KB 上传（10 分钟共 10MB / 1MB）
	for m := 50; m < 60; m++ {
		key := time.Date(2026, 12, 9, 21, m, 0, 0, time.UTC).Format("2006-01-02T15:04:00")
		ohmMin[key] = minuteRow{up: 100_000, down: 1_000_000, conns: 5}
		nekoMin[key] = minuteRow{up: 100_000, down: 1_000_000, conns: 5}
	}
	// 22:00 UTC（06:00 CST）：15MB 突发在 06:00:00.1..06:00:00.9 内完成；
	// ohmynet 采到全部 15MB，neko 因相位差仅采到 2MB。
	ohmMin["2026-12-09T22:00:00"] = minuteRow{up: 100_000, down: 15_000_000, conns: 2}
	nekoMin["2026-12-09T22:00:00"] = minuteRow{up: 100_000, down: 2_000_000, conns: 2}
	// 22:01..22:09 UTC：每分钟稳定 1MB 下载 / 100KB 上传（9 分钟共 9MB / 900KB）
	for m := 1; m < 10; m++ {
		key := time.Date(2026, 12, 9, 22, m, 0, 0, time.UTC).Format("2006-01-02T15:04:00")
		ohmMin[key] = minuteRow{up: 100_000, down: 1_000_000, conns: 5}
		nekoMin[key] = minuteRow{up: 100_000, down: 1_000_000, conns: 5}
	}

	// 真值采样落在 21:50:00.4Z、22:00:00.4Z（恰在 15MB 突发中途：前 8MB 已进 B，后 7MB 进 C-B）、22:10:00.4Z。
	// 若旧逻辑用整小时/含边界分钟 [22:00, 22:10) 比较，ohmynet=24MB > truth(C-B)=16MB (150%) 会误判！
	jsonlPath := filepath.Join(t.TempDir(), "truth-burst.jsonl")
	content := `{"ts_utc":"2026-12-09T21:50:00.400Z","ok":true,"uploadTotal":5000000,"downloadTotal":100000000,"reset":false}
{"ts_utc":"2026-12-09T22:00:00.400Z","ok":true,"uploadTotal":6050000,"downloadTotal":118000000,"reset":false}
{"ts_utc":"2026-12-09T22:10:00.400Z","ok":true,"uploadTotal":7000000,"downloadTotal":134000000,"reset":false}
`
	if err := os.WriteFile(jsonlPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	gt, err := evaluateGroundTruth(jsonlPath, nekoMin, ohmMin, startUTC, endUTC, loc)
	if err != nil {
		t.Fatalf("evaluateGroundTruth failed: %v", err)
	}
	if !gt.AllWindowsWithinCeiling || !gt.Q6CriteriaPass || len(gt.ExceededWindows) != 0 {
		t.Fatalf("burst crossing sample boundary must NOT trigger false ceiling failure: %+v", gt)
	}
	if gt.ValidWindows != 2 || gt.InvalidWindows != 0 {
		t.Fatalf("expected 2 valid windows, got valid=%d invalid=%d", gt.ValidWindows, gt.InvalidWindows)
	}
	for i, w := range gt.Windows {
		if w.InteriorMinutes != 9 || w.CaptureMinutes != 10 {
			t.Fatalf("window %d unexpected minute counts: interior=%d capture=%d", i, w.InteriorMinutes, w.CaptureMinutes)
		}
		if w.OhmInteriorDownload != 9_000_000 {
			t.Fatalf("window %d interior download should exclude boundary minutes (want 9000000), got %d", i, w.OhmInteriorDownload)
		}
		if !w.WithinCeiling {
			t.Fatalf("window %d unexpectedly failed ceiling: %+v", i, w)
		}
	}
	// 跨两个窗口合计捕获量：ohmynet=34MB 与 truth=34MB 完全相等，边界拆分误差完全抵消。
	if gt.TruthDownload != 34_000_000 || gt.OhmDownload != 34_000_000 || gt.OhmDownloadCapturePct != 100.0 {
		t.Fatalf("expected boundary split to cancel across adjacent windows (34MB == 34MB), got truth=%d ohm=%d pct=%.2f",
			gt.TruthDownload, gt.OhmDownload, gt.OhmDownloadCapturePct)
	}
	if gt.CaptureDeltaPP <= 0 {
		t.Fatalf("expected ohmynet capture rate higher than neko, got delta=%.2fpp", gt.CaptureDeltaPP)
	}
}

// TestQ6GroundTruthDoubleWriteDetected 验证 qa.md Q6 补充要求 5（用例 2）：
// 构造「同一批数据写了两次」的样例（含下载重复写、上传重复写，以及经真实 SQLite 写入两次的端到端 RunCompare），
// 断言上限判据能稳定检出重复计数并判为不通过。
func TestQ6GroundTruthDoubleWriteDetected(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	startUTC := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
	endUTC := time.Date(2026, 12, 10, 2, 10, 0, 0, time.UTC)

	jsonlPath := filepath.Join(t.TempDir(), "truth-double.jsonl")
	// 窗口 [02:00:00.2Z, 02:10:00.2Z] 真值增量：upload=1_200_000, download=12_000_000
	content := `{"ts_utc":"2026-12-10T02:00:00.200Z","ok":true,"uploadTotal":1000000,"downloadTotal":10000000,"reset":false}
{"ts_utc":"2026-12-10T02:10:00.200Z","ok":true,"uploadTotal":2200000,"downloadTotal":22000000,"reset":false}
`
	if err := os.WriteFile(jsonlPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	makeBaseline := func() (map[string]minuteRow, map[string]minuteRow) {
		n := make(map[string]minuteRow)
		o := make(map[string]minuteRow)
		for m := 0; m < 10; m++ {
			key := time.Date(2026, 12, 10, 2, m, 0, 0, time.UTC).Format("2006-01-02T15:04:00")
			row := minuteRow{up: 100_000, down: 1_000_000, conns: 4}
			if m == 5 {
				// 02:05 内部分钟存在一批 300KB/3MB 流量，总计恰好等于真值 1.2MB/12MB
				row = minuteRow{up: 300_000, down: 3_000_000, conns: 8}
			}
			n[key] = row
			o[key] = row
		}
		return n, o
	}

	// 1. 正常基线（未重复写入）：内部分钟 02:01..02:09 = 1.1MB / 11MB <= 1.2MB / 12MB * 1.001 -> 通过
	nekoOK, ohmOK := makeBaseline()
	gtOK, err := evaluateGroundTruth(jsonlPath, nekoOK, ohmOK, startUTC, endUTC, loc)
	if err != nil {
		t.Fatal(err)
	}
	if !gtOK.AllWindowsWithinCeiling || !gtOK.Q6CriteriaPass {
		t.Fatalf("expected normal baseline to pass Q6, got %+v", gtOK)
	}

	// 2. 下载同一批数据写了两次（02:05 的 3MB 写了两遍 -> 6MB，内部分钟=14MB > 12MB*1.001）-> 必须检出
	nekoDupDn, ohmDupDn := makeBaseline()
	rDn := ohmDupDn["2026-12-10T02:05:00"]
	rDn.down += 3_000_000
	ohmDupDn["2026-12-10T02:05:00"] = rDn
	gtDupDn, err := evaluateGroundTruth(jsonlPath, nekoDupDn, ohmDupDn, startUTC, endUTC, loc)
	if err != nil {
		t.Fatal(err)
	}
	if gtDupDn.AllWindowsWithinCeiling || gtDupDn.Q6CriteriaPass || len(gtDupDn.ExceededWindows) != 1 {
		t.Fatalf("expected download double-write to fail ceiling check, got %+v", gtDupDn)
	}
	if gtDupDn.Hours[0].WithinCeiling || gtDupDn.Hours[0].ExceededWindows != 1 {
		t.Fatalf("expected hourly summary to flag exceeded window, got %+v", gtDupDn.Hours[0])
	}

	// 3. 上传同一批数据写了两次（02:05 的 300KB 写了两遍 -> 600KB，内部分钟=1.4MB > 1.2MB*1.001）-> 必须检出
	nekoDupUp, ohmDupUp := makeBaseline()
	rUp := ohmDupUp["2026-12-10T02:05:00"]
	rUp.up += 300_000
	ohmDupUp["2026-12-10T02:05:00"] = rUp
	gtDupUp, err := evaluateGroundTruth(jsonlPath, nekoDupUp, ohmDupUp, startUTC, endUTC, loc)
	if err != nil {
		t.Fatal(err)
	}
	if gtDupUp.AllWindowsWithinCeiling || gtDupUp.Q6CriteriaPass || len(gtDupUp.ExceededWindows) != 1 {
		t.Fatalf("expected upload double-write to fail ceiling check, got %+v", gtDupUp)
	}

	// 4. 端到端通过真实 SQLite 写入同一批 TrafficUpdate 两次，再经 RunCompare(TotalsJSONLPath) 检出
	ctx := context.Background()
	tmp := t.TempDir()
	nekoPath := filepath.Join(tmp, "neko-dup.db")
	ohmPath := filepath.Join(tmp, "ohm-dup.db")
	createSyntheticNekoFixture(t, nekoPath)

	ohmDB, err := storage.Open(ohmPath)
	if err != nil {
		t.Fatal(err)
	}
	w := writer.New(ohmDB, nil)
	batchTS := time.Date(2026, 12, 9, 18, 10, 0, 0, time.UTC)
	dupBatch := []writer.TrafficUpdate{
		{
			Domain: "app.example.com", IP: "203.0.113.10", SourceIP: "192.168.1.10",
			Chain: "NodeUS", Chains: []string{"NodeUS", "Proxy"}, Rule: "RuleSet", RulePayload: "US",
			Upload: 1000, Download: 9000, Connections: writer.Int64Ptr(10), TimestampMS: batchTS.UnixMilli(),
		},
	}
	// 模拟刷盘重复写两次同一批次
	if err := w.WriteTrafficBatch(ctx, "inst-dup", dupBatch); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteTrafficBatch(ctx, "inst-dup", dupBatch); err != nil {
		t.Fatal(err)
	}
	_ = ohmDB.Close()

	e2eTruth := filepath.Join(tmp, "e2e-truth.jsonl")
	// 窗口 [18:05:00.1Z, 18:15:00.1Z]，真值恰好为 1000/9000；18:10 为严格内部分钟，但被写入了 2000/18000
	e2eContent := `{"ts_utc":"2026-12-09T18:05:00.100Z","ok":true,"uploadTotal":50000,"downloadTotal":500000,"reset":false}
{"ts_utc":"2026-12-09T18:15:00.100Z","ok":true,"uploadTotal":51000,"downloadTotal":509000,"reset":false}
`
	if err := os.WriteFile(e2eTruth, []byte(e2eContent), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := RunCompare(ctx, CompareOptions{
		NekoDBPath:      nekoPath,
		OhmynetDBPath:   ohmPath,
		TotalsJSONLPath: e2eTruth,
		StartUTC:        time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC),
		EndUTC:          time.Date(2026, 12, 9, 19, 0, 0, 0, time.UTC),
		Location:        loc,
		TopN:            50,
		TableMode:       "minute",
	})
	if err != nil {
		t.Fatalf("RunCompare e2e failed: %v", err)
	}
	if rep.GroundTruth == nil || rep.GroundTruth.AllWindowsWithinCeiling || rep.GroundTruth.Q6CriteriaPass {
		t.Fatalf("expected e2e RunCompare to detect double-written batch, got %+v", rep.GroundTruth)
	}
}

// TestQ6GroundTruthDelayedSampleResetInvalidationAndCaptureFloor 验证 qa.md Q6 补充要求 3 & 4：
// 1. 偏离 :x0 超过 30s 的采样点照常使用、不丢弃，且捕获率按 [minA, minB) 无重叠抵消；
// 2. 同一窗口内发生累计值回退时，该窗口与回退点另一侧相邻窗口双双作废；
// 3. 跨查询起始边界的回退同样作废紧邻右侧窗口；
// 4. 上限通过但捕获率落后 neko 超过 0.5pp 时 Q6CriteriaPass 判为 false。
func TestQ6GroundTruthDelayedSampleResetInvalidationAndCaptureFloor(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	startUTC := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
	endUTC := time.Date(2026, 12, 10, 2, 50, 0, 0, time.UTC)

	ohmMin := make(map[string]minuteRow)
	nekoMin := make(map[string]minuteRow)
	for m := 0; m < 50; m++ {
		key := time.Date(2026, 12, 10, 2, m, 0, 0, time.UTC).Format("2006-01-02T15:04:00")
		ohmMin[key] = minuteRow{up: 100, down: 1000, conns: 1}
		nekoMin[key] = minuteRow{up: 100, down: 1000, conns: 1}
	}

	// 场景 1：02:10:45Z 偏离 :10 达 45s（>30s），仍作为普通采样点参与切分；
	// 02:30:00Z 发生累计值回退 -> (02:20, 02:30) 与 (02:30, 02:40) 两个窗口作废，其余 3 个窗口有效。
	jsonlReset := filepath.Join(t.TempDir(), "truth-delayed-reset.jsonl")
	contentReset := `{"ts_utc":"2026-12-10T02:00:00.100Z","ok":true,"uploadTotal":10000,"downloadTotal":100000,"reset":false}
{"ts_utc":"2026-12-10T02:10:45.000Z","ok":true,"uploadTotal":11075,"downloadTotal":110750,"reset":false}
{"ts_utc":"2026-12-10T02:20:00.100Z","ok":true,"uploadTotal":12000,"downloadTotal":120000,"reset":false}
{"ts_utc":"2026-12-10T02:30:00.100Z","ok":true,"uploadTotal":200,"downloadTotal":2000,"reset":true}
{"ts_utc":"2026-12-10T02:40:00.100Z","ok":true,"uploadTotal":1200,"downloadTotal":12000,"reset":false}
{"ts_utc":"2026-12-10T02:50:00.100Z","ok":true,"uploadTotal":2200,"downloadTotal":22000,"reset":false}
`
	if err := os.WriteFile(jsonlReset, []byte(contentReset), 0o600); err != nil {
		t.Fatal(err)
	}
	gt, err := evaluateGroundTruth(jsonlReset, nekoMin, ohmMin, startUTC, endUTC, loc)
	if err != nil {
		t.Fatal(err)
	}
	if gt.ValidWindows != 3 || gt.InvalidWindows != 2 {
		t.Fatalf("expected 3 valid + 2 invalidated reset windows, got valid=%d invalid=%d", gt.ValidWindows, gt.InvalidWindows)
	}
	if gt.Windows[2].Valid || gt.Windows[3].Valid {
		t.Fatalf("expected windows around reset (idx 2 & 3) invalidated, got w2=%v w3=%v", gt.Windows[2].Valid, gt.Windows[3].Valid)
	}
	if !gt.AllWindowsWithinCeiling || !gt.Q6CriteriaPass {
		t.Fatalf("expected delayed-sample + valid windows to pass Q6, got %+v", gt)
	}
	// 有效窗口覆盖 30 分钟：truth=30000 down, ohm=30000 down（02:10:45 偏离的 750 字节在相邻窗口精确抵消！）
	if gt.TruthDownload != 30_000 || gt.OhmDownload != 30_000 || gt.OhmDownloadCapturePct != 100.0 {
		t.Fatalf("expected delayed sample boundary delta to cancel (30000 == 30000), got truth=%d ohm=%d pct=%.2f",
			gt.TruthDownload, gt.OhmDownload, gt.OhmDownloadCapturePct)
	}

	// 场景 2：跨查询起点边界发生回退（01:50 -> 02:00 下降，即使 JSONL 未显式设 reset:true）-> (02:00, 02:10) 必须作废。
	jsonlPreReset := filepath.Join(t.TempDir(), "truth-pre-reset.jsonl")
	contentPreReset := `{"ts_utc":"2026-12-10T01:50:00.100Z","ok":true,"uploadTotal":50000,"downloadTotal":500000,"reset":false}
{"ts_utc":"2026-12-10T02:00:00.100Z","ok":true,"uploadTotal":500,"downloadTotal":5000,"reset":false}
{"ts_utc":"2026-12-10T02:10:00.100Z","ok":true,"uploadTotal":1500,"downloadTotal":15000,"reset":false}
{"ts_utc":"2026-12-10T02:20:00.100Z","ok":true,"uploadTotal":2500,"downloadTotal":25000,"reset":false}
`
	if err := os.WriteFile(jsonlPreReset, []byte(contentPreReset), 0o600); err != nil {
		t.Fatal(err)
	}
	gtPre, err := evaluateGroundTruth(jsonlPreReset, nekoMin, ohmMin, startUTC, time.Date(2026, 12, 10, 2, 20, 0, 0, time.UTC), loc)
	if err != nil {
		t.Fatal(err)
	}
	if gtPre.ValidWindows != 1 || gtPre.InvalidWindows != 1 || gtPre.Windows[0].Valid {
		t.Fatalf("expected first window after pre-boundary reset to be invalidated, got valid=%d invalid=%d w0=%v",
			gtPre.ValidWindows, gtPre.InvalidWindows, gtPre.Windows[0].Valid)
	}

	// 场景 3：上限通过但 ohmynet 捕获率落后 neko 超过 0.5pp -> Q6CriteriaPass 必须为 false。
	ohmLag := make(map[string]minuteRow, len(ohmMin))
	for k, v := range ohmMin {
		ohmLag[k] = minuteRow{up: v.up, down: v.down - 20, conns: v.conns} // -1.8% 落后 neko
	}
	gtLag, err := evaluateGroundTruth(jsonlReset, nekoMin, ohmLag, startUTC, endUTC, loc)
	if err != nil {
		t.Fatal(err)
	}
	if !gtLag.AllWindowsWithinCeiling || gtLag.Q6CriteriaPass || gtLag.CaptureDeltaPP >= Q6CaptureFloorDeltaPP {
		t.Fatalf("expected Q6CriteriaPass=false when ohmynet lags neko by >0.5pp, got %+v", gtLag)
	}
}

func createEmptyNekoSchema(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE backend_configs (id INTEGER PRIMARY KEY, name TEXT, is_active INTEGER, listening INTEGER)`,
		`INSERT INTO backend_configs VALUES (1, 'home', 1, 1)`,
		`CREATE TABLE minute_stats (backend_id INTEGER, minute TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, minute))`,
		`CREATE TABLE hourly_stats (backend_id INTEGER, hour TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, hour))`,
		`CREATE TABLE minute_dim_stats (backend_id INTEGER, minute TEXT, domain TEXT, ip TEXT, source_ip TEXT, chain TEXT, rule TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, minute, domain, ip, source_ip, chain, rule))`,
		`CREATE TABLE hourly_dim_stats (backend_id INTEGER, hour TEXT, domain TEXT, ip TEXT, source_ip TEXT, chain TEXT, rule TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, hour, domain, ip, source_ip, chain, rule))`,
		`CREATE TABLE minute_country_stats (backend_id INTEGER, minute TEXT, country TEXT, country_name TEXT, continent TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, minute, country))`,
		`CREATE TABLE hourly_country_stats (backend_id INTEGER, hour TEXT, country TEXT, country_name TEXT, continent TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, hour, country))`,
		`CREATE TABLE domain_stats (backend_id INTEGER, domain TEXT, total_upload INTEGER, total_download INTEGER, total_connections INTEGER, last_seen TEXT, PRIMARY KEY (backend_id, domain))`,
		`CREATE TABLE geoip_cache (ip TEXT PRIMARY KEY, country TEXT, country_name TEXT, city TEXT, asn TEXT, as_name TEXT, as_domain TEXT, continent TEXT, continent_name TEXT)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	return db
}

// TestBurstMinuteExclusionBidirectionalAndConstraints 验证 qa.md Q7：
// 1. 双向判定（ohm > neko 与 neko > ohm 且 |diff| >= 5 MiB）同时在双库排除，总量和全部 6 个维度均重算达标；
// 2. 排除分钟附带 Q6 真值采样窗口上限判据结果与相位证据；
// 3. 超出每 24h 最多 10 分钟或被排除字节 > 5% 任一约束时，排除无效并回退原始结果。
func TestBurstMinuteExclusionBidirectionalAndConstraints(t *testing.T) {
	ctx := context.Background()
	loc := time.FixedZone("CST", 8*3600)
	// 2026-12-10 full day CST = [2026-12-09T16:00:00Z, 2026-12-10T16:00:00Z)
	startUTC := time.Date(2026, 12, 9, 16, 0, 0, 0, time.UTC)
	endUTC := startUTC.Add(24 * time.Hour)

	insertPair := func(nekoDB *sql.DB, w *writer.Writer, ts time.Time, domain, ip, chain, country string, nUp, nDn, oUp, oDn, conns int64) {
		t.Helper()
		minKey := ts.UTC().Format("2006-01-02T15:04:00")
		hourKey := ts.UTC().Truncate(time.Hour).Format("2006-01-02T15:00:00")
		_, err := nekoDB.Exec(`INSERT INTO minute_stats VALUES (1, ?, ?, ?, ?) ON CONFLICT(backend_id, minute) DO UPDATE SET upload=upload+excluded.upload, download=download+excluded.download, connections=connections+excluded.connections`, minKey, nUp, nDn, conns)
		if err != nil {
			t.Fatal(err)
		}
		_, err = nekoDB.Exec(`INSERT INTO hourly_stats VALUES (1, ?, ?, ?, ?) ON CONFLICT(backend_id, hour) DO UPDATE SET upload=upload+excluded.upload, download=download+excluded.download, connections=connections+excluded.connections`, hourKey, nUp, nDn, conns)
		if err != nil {
			t.Fatal(err)
		}
		_, err = nekoDB.Exec(`INSERT INTO minute_dim_stats VALUES (1, ?, ?, ?, '192.168.1.10', ?, 'Proxy', ?, ?, ?) ON CONFLICT DO UPDATE SET upload=upload+excluded.upload, download=download+excluded.download, connections=connections+excluded.connections`, minKey, domain, ip, chain+" > Proxy", nUp, nDn, conns)
		if err != nil {
			t.Fatal(err)
		}
		_, err = nekoDB.Exec(`INSERT INTO minute_country_stats VALUES (1, ?, ?, ?, 'NA', ?, ?, ?) ON CONFLICT DO UPDATE SET upload=upload+excluded.upload, download=download+excluded.download, connections=connections+excluded.connections`, minKey, country, country, nUp, nDn, conns)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = nekoDB.Exec(`INSERT OR IGNORE INTO geoip_cache VALUES (?, ?, ?, '', 'AS64500', 'Example', 'example.com', 'NA', 'North America')`, ip, country, country)

		if err := w.WriteTrafficBatch(ctx, "inst-q7", []writer.TrafficUpdate{{
			Domain: domain, IP: ip, SourceIP: "192.168.1.10",
			Chain: chain, Chains: []string{chain, "Proxy"}, Rule: "RuleSet", RulePayload: "Proxy",
			Upload: oUp, Download: oDn, Connections: writer.Int64Ptr(conns), TimestampMS: ts.UnixMilli(),
		}}); err != nil {
			t.Fatal(err)
		}
		if err := w.WriteCountryBatch(ctx, "inst-q7", []writer.CountryUpdate{{
			Country: country, CountryName: country, Continent: "NA",
			Upload: oUp, Download: oDn, Connections: writer.Int64Ptr(conns), TimestampMS: ts.UnixMilli(),
		}}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("valid_bidirectional_exclusion_passes_and_attaches_truth", func(t *testing.T) {
		tmp := t.TempDir()
		nekoPath := filepath.Join(tmp, "neko.db")
		ohmPath := filepath.Join(tmp, "ohm.db")
		nekoDB := createEmptyNekoSchema(t, nekoPath)
		ohmDB, err := storage.Open(ohmPath)
		if err != nil {
			t.Fatal(err)
		}
		w := writer.New(ohmDB, nil)
		if _, err := ohmDB.WriteDB().Exec(`INSERT OR IGNORE INTO geoip_cache (ip, country, country_name, city, asn, as_name, as_domain, continent, continent_name) VALUES ('203.0.113.10', 'US', 'US', '', 'AS64500', 'Ex', '', 'NA', 'NA')`); err != nil {
			t.Fatal(err)
		}
		if _, err := ohmDB.WriteDB().Exec(`INSERT OR IGNORE INTO geoip_cache (ip, country, country_name, city, asn, as_name, as_domain, continent, continent_name) VALUES ('198.51.100.20', 'JP', 'JP', '', 'AS64501', 'Ex', '', 'AS', 'AS')`); err != nil {
			t.Fatal(err)
		}

		// 基线流量：100 个正常分钟，每分钟 5 MiB（总计 500 MiB），确保 2 个突发分钟（共 ~20 MiB）占比 < 5%。
		const miB int64 = 1024 * 1024
		for i := 0; i < 100; i++ {
			ts := startUTC.Add(time.Duration(i) * time.Minute)
			insertPair(nekoDB, w, ts, "steady.example.com", "203.0.113.10", "NodeUS", "US", 1*miB, 4*miB, 1*miB, 4*miB, 10)
		}
		// 突发分钟 1（22:02 UTC = 06:02 CST）：ohmynet 比 neko 多采 +10 MiB（下载，正向突发）
		burst1 := time.Date(2026, 12, 9, 22, 2, 0, 0, time.UTC)
		insertPair(nekoDB, w, burst1, "burst-pos.example.com", "198.51.100.20", "NodeJP", "JP", 0, 2*miB, 0, 12*miB, 4)

		// 突发分钟 2（23:05 UTC = 07:05 CST）：neko 比 ohmynet 多采 +6 MiB（下载，反向突发，验证双向排除）
		burst2 := time.Date(2026, 12, 9, 23, 5, 0, 0, time.UTC)
		insertPair(nekoDB, w, burst2, "burst-neg.example.com", "198.51.100.20", "NodeJP", "JP", 0, 7*miB, 0, 1*miB, 3)

		// 非突发差异分钟（23:20 UTC）：差异仅 500 KiB (< 5 MiB)，不得被排除
		smallDiff := time.Date(2026, 12, 9, 23, 20, 0, 0, time.UTC)
		insertPair(nekoDB, w, smallDiff, "steady.example.com", "203.0.113.10", "NodeUS", "US", 0, 1*miB, 0, 1*miB+512*1024, 2)

		_ = nekoDB.Close()
		w.Close()
		_ = ohmDB.Close()

		// 覆盖 burst1 的 Q6 真值采样窗口 [22:00Z, 22:10Z)
		truthPath := filepath.Join(tmp, "truth.jsonl")
		truthBody := fmt.Sprintf(
			"{\"ts_utc\":\"2026-12-09T22:00:00.100Z\",\"ok\":true,\"uploadTotal\":1000000,\"downloadTotal\":10000000,\"reset\":false}\n"+
				"{\"ts_utc\":\"2026-12-09T22:10:00.100Z\",\"ok\":true,\"uploadTotal\":1000000,\"downloadTotal\":%d,\"reset\":false}\n",
			10000000+13*miB,
		)
		if err := os.WriteFile(truthPath, []byte(truthBody), 0o600); err != nil {
			t.Fatal(err)
		}

		rep, err := RunCompare(ctx, CompareOptions{
			NekoDBPath:          nekoPath,
			OhmynetDBPath:       ohmPath,
			TotalsJSONLPath:     truthPath,
			BackendID:           1,
			InstanceID:          "inst-q7",
			StartUTC:            startUTC,
			EndUTC:              endUTC,
			Location:            loc,
			ExcludeBurstMinutes: true,
		})
		if err != nil {
			t.Fatalf("RunCompare failed: %v", err)
		}
		if rep.RawAllPassed {
			t.Fatalf("expected raw comparison to fail before burst exclusion (download +10MiB -6MiB on 409MiB + dim fails)")
		}
		if rep.BurstExclusion == nil || !rep.BurstExclusion.ConstraintsMet || !rep.BurstExclusion.Applied {
			t.Fatalf("expected burst exclusion valid & applied, got %+v", rep.BurstExclusion)
		}
		if rep.BurstExclusion.ExcludedCount != 2 || rep.BurstExclusion.MaxCountInAny24h != 2 {
			t.Fatalf("expected exactly 2 bidirectional burst minutes excluded, got %+v", rep.BurstExclusion)
		}
		if rep.BurstExclusion.Minutes[0].TotalDiff <= 0 || rep.BurstExclusion.Minutes[1].TotalDiff >= 0 {
			t.Fatalf("expected one positive and one negative burst minute, got %+v", rep.BurstExclusion.Minutes)
		}
		if rep.BurstExclusion.Minutes[0].TruthWindow == nil || !rep.BurstExclusion.Minutes[0].TruthWindow.WithinCeiling {
			t.Fatalf("expected TruthWindow ceiling check attached to burst1, got %+v", rep.BurstExclusion.Minutes[0].TruthWindow)
		}
		if !rep.AllPassed || !rep.BurstExclusion.AllPassed {
			t.Fatalf("expected post-exclusion verdict to PASS, failures=%v summary=\n%s", rep.FailureReasons, rep.FormatTextSummary())
		}
		txt := rep.FormatTextSummary()
		if !strings.Contains(txt, "7. Burst-Minute Exclusion (qa.md Q7) [APPLIED -> PASS]") || !strings.Contains(txt, "ceil=OK") {
			t.Fatalf("unexpected text summary:\n%s", txt)
		}
	})

	t.Run("exceeding_10_minutes_per_24h_invalidates_exclusion", func(t *testing.T) {
		tmp := t.TempDir()
		nekoPath := filepath.Join(tmp, "neko-11.db")
		ohmPath := filepath.Join(tmp, "ohm-11.db")
		nekoDB := createEmptyNekoSchema(t, nekoPath)
		ohmDB, err := storage.Open(ohmPath)
		if err != nil {
			t.Fatal(err)
		}
		w := writer.New(ohmDB, nil)
		const miB int64 = 1024 * 1024
		// 大基线 3000 MiB，确保 11 个突发分钟总字节（约 66 MiB = 2.2%）未超 5%，专门触发 >10 分钟/24h 约束！
		for i := 0; i < 60; i++ {
			ts := startUTC.Add(time.Duration(i) * time.Minute)
			insertPair(nekoDB, w, ts, "steady.example.com", "203.0.113.10", "NodeUS", "US", 10*miB, 40*miB, 10*miB, 40*miB, 10)
		}
		for i := 0; i < 11; i++ {
			ts := startUTC.Add(time.Duration(120+i) * time.Minute)
			insertPair(nekoDB, w, ts, "burst.example.com", "203.0.113.10", "NodeUS", "US", 0, 0, 0, 6*miB, 1)
		}
		_ = nekoDB.Close()
		w.Close()
		_ = ohmDB.Close()

		rep, err := RunCompare(ctx, CompareOptions{
			NekoDBPath:          nekoPath,
			OhmynetDBPath:       ohmPath,
			BackendID:           1,
			InstanceID:          "inst-q7",
			StartUTC:            startUTC,
			EndUTC:              endUTC,
			Location:            loc,
			ExcludeBurstMinutes: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if rep.BurstExclusion == nil || rep.BurstExclusion.ConstraintsMet || rep.BurstExclusion.Applied {
			t.Fatalf("expected exclusion invalid when 11 burst minutes in 24h, got %+v", rep.BurstExclusion)
		}
		if rep.BurstExclusion.MaxCountInAny24h != 11 {
			t.Fatalf("expected MaxCountInAny24h=11, got %d", rep.BurstExclusion.MaxCountInAny24h)
		}
		if rep.AllPassed {
			t.Fatalf("expected fallback to failing raw verdict when exclusion invalid")
		}
	})

	t.Run("exceeding_5_percent_bytes_invalidates_exclusion", func(t *testing.T) {
		tmp := t.TempDir()
		nekoPath := filepath.Join(tmp, "neko-5pct.db")
		ohmPath := filepath.Join(tmp, "ohm-5pct.db")
		nekoDB := createEmptyNekoSchema(t, nekoPath)
		ohmDB, err := storage.Open(ohmPath)
		if err != nil {
			t.Fatal(err)
		}
		w := writer.New(ohmDB, nil)
		const miB int64 = 1024 * 1024
		// 基线 100 MiB，仅 1 个突发分钟占 10 MiB（> 5%）-> count=1 <= 10 但字节占比超 5%，排除必须无效！
		for i := 0; i < 10; i++ {
			ts := startUTC.Add(time.Duration(i) * time.Minute)
			insertPair(nekoDB, w, ts, "steady.example.com", "203.0.113.10", "NodeUS", "US", 2*miB, 8*miB, 2*miB, 8*miB, 5)
		}
		burstTS := startUTC.Add(60 * time.Minute)
		insertPair(nekoDB, w, burstTS, "burst.example.com", "203.0.113.10", "NodeUS", "US", 0, 2*miB, 0, 10*miB, 1)
		_ = nekoDB.Close()
		w.Close()
		_ = ohmDB.Close()

		rep, err := RunCompare(ctx, CompareOptions{
			NekoDBPath:          nekoPath,
			OhmynetDBPath:       ohmPath,
			BackendID:           1,
			InstanceID:          "inst-q7",
			StartUTC:            startUTC,
			EndUTC:              endUTC,
			Location:            loc,
			ExcludeBurstMinutes: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if rep.BurstExclusion == nil || rep.BurstExclusion.ConstraintsMet || rep.BurstExclusion.Applied {
			t.Fatalf("expected exclusion invalid when excluded bytes > 5%%, got %+v", rep.BurstExclusion)
		}
		if rep.AllPassed {
			t.Fatalf("expected fallback to failing raw verdict when excluded bytes > 5%%")
		}
	})
}

// TestHourlyReferenceClippedToWindowAndAnnotated 验证 qa.md Q7 #4：
// 非整点起止窗口（如 02:30–04:15 CST）的第 4 节「小时参考」必须严格裁剪到窗口内，
// 不混入 02:00–02:29 窗口前流量，且标注不完整小时覆盖分钟数；hourly 模式下则标注未裁剪的不完整小时。
func TestHourlyReferenceClippedToWindowAndAnnotated(t *testing.T) {
	ctx := context.Background()
	loc := time.FixedZone("CST", 8*3600)
	tmp := t.TempDir()
	nekoPath := filepath.Join(tmp, "neko-clip.db")
	ohmPath := filepath.Join(tmp, "ohm-clip.db")

	nekoDB := createEmptyNekoSchema(t, nekoPath)
	ohmDB, err := storage.Open(ohmPath)
	if err != nil {
		t.Fatal(err)
	}
	w := writer.New(ohmDB, nil)

	// 02:05 CST (18:05Z) —— 落在窗口 02:30 之前：neko 有 100MB 历史流量，ohmynet 尚未启动（0 字节）！
	_, _ = nekoDB.Exec(`INSERT INTO minute_stats VALUES (1, '2026-12-09T18:05:00', 10000000, 90000000, 500)`)
	_, _ = nekoDB.Exec(`INSERT INTO hourly_stats VALUES (1, '2026-12-09T18:00:00', 11000000, 91000000, 510)`)
	// 02:35 CST (18:35Z) —— 窗口内：两边完全一致 1MB/1MB
	_, _ = nekoDB.Exec(`INSERT INTO minute_stats VALUES (1, '2026-12-09T18:35:00', 1000000, 1000000, 10)`)
	// 03:10 CST (19:10Z) —— 完整小时内：两边完全一致 2MB/2MB
	_, _ = nekoDB.Exec(`INSERT INTO minute_stats VALUES (1, '2026-12-09T19:10:00', 2000000, 2000000, 20)`)
	_, _ = nekoDB.Exec(`INSERT INTO hourly_stats VALUES (1, '2026-12-09T19:00:00', 2000000, 2000000, 20)`)
	// 04:05 CST (20:05Z) —— 窗口末尾 04:00..04:15 内：两边完全一致 500KB/500KB
	_, _ = nekoDB.Exec(`INSERT INTO minute_stats VALUES (1, '2026-12-09T20:05:00', 500000, 500000, 5)`)
	_, _ = nekoDB.Exec(`INSERT INTO hourly_stats VALUES (1, '2026-12-09T20:00:00', 500000, 500000, 5)`)
	_ = nekoDB.Close()

	for _, item := range []struct {
		ts            time.Time
		up, dn, conns int64
	}{
		{time.Date(2026, 12, 9, 18, 35, 0, 0, time.UTC), 1000000, 1000000, 10},
		{time.Date(2026, 12, 9, 19, 10, 0, 0, time.UTC), 2000000, 2000000, 20},
		{time.Date(2026, 12, 9, 20, 5, 0, 0, time.UTC), 500000, 500000, 5},
	} {
		if err := w.WriteTrafficBatch(ctx, "inst-clip", []writer.TrafficUpdate{{
			Domain: "clip.example.com", IP: "203.0.113.10", SourceIP: "192.168.1.10",
			Chain: "DIRECT", Chains: []string{"DIRECT"}, Rule: "Match",
			Upload: item.up, Download: item.dn, Connections: writer.Int64Ptr(item.conns), TimestampMS: item.ts.UnixMilli(),
		}}); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	_ = ohmDB.Close()

	// 窗口 [02:30 CST, 04:15 CST) == [18:30Z, 20:15Z)
	startUTC := time.Date(2026, 12, 9, 18, 30, 0, 0, time.UTC)
	endUTC := time.Date(2026, 12, 9, 20, 15, 0, 0, time.UTC)

	repMin, err := RunCompare(ctx, CompareOptions{
		NekoDBPath:    nekoPath,
		OhmynetDBPath: ohmPath,
		BackendID:     1,
		InstanceID:    "inst-clip",
		StartUTC:      startUTC,
		EndUTC:        endUTC,
		Location:      loc,
		TableMode:     "minute",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(repMin.Hourly) != 3 {
		t.Fatalf("expected 3 clipped hourly rows (02:00, 03:00, 04:00), got %+v", repMin.Hourly)
	}
	// 02:00 CST 裁剪掉 02:05 的窗口前 100MB，两侧严格为 1MB/1MB（0% 差）并标记 partial: 30m！
	h0 := repMin.Hourly[0]
	if !h0.Partial || !h0.Clipped || h0.MinutesCovered != 30 || h0.NekoDownload != 1000000 || h0.DownDiffPct != 0 {
		t.Fatalf("expected clipped partial 02:00 hour (30m, 0%% diff), got %+v", h0)
	}
	h1 := repMin.Hourly[1]
	if h1.Partial || h1.MinutesCovered != 60 {
		t.Fatalf("expected full 03:00 hour (60m), got %+v", h1)
	}
	h2 := repMin.Hourly[2]
	if !h2.Partial || !h2.Clipped || h2.MinutesCovered != 15 || h2.NekoDownload != 500000 {
		t.Fatalf("expected clipped partial 04:00 hour (15m), got %+v", h2)
	}
	txtMin := repMin.FormatTextSummary()
	if !strings.Contains(txtMin, "[partial: 30m]") || !strings.Contains(txtMin, "[partial: 15m]") {
		t.Fatalf("expected partial annotations in text summary:\n%s", txtMin)
	}

	// hourly 模式下，不完整小时应明确标注 unclipped hourly row
	repHourly, err := RunCompare(ctx, CompareOptions{
		NekoDBPath:    nekoPath,
		OhmynetDBPath: ohmPath,
		BackendID:     1,
		InstanceID:    "inst-clip",
		StartUTC:      startUTC,
		EndUTC:        endUTC,
		Location:      loc,
		TableMode:     "hourly",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(repHourly.Hourly) != 3 || !repHourly.Hourly[0].Partial || repHourly.Hourly[0].Clipped {
		t.Fatalf("expected unclipped partial annotation in hourly mode, got %+v", repHourly.Hourly)
	}
	if !strings.Contains(repHourly.FormatTextSummary(), "unclipped hourly row") {
		t.Fatalf("expected unclipped partial label in hourly mode summary:\n%s", repHourly.FormatTextSummary())
	}
}

// TestFastFewConnEventExclusionQ9 验证 qa.md Q9 高速少连接按事件排除（覆盖第 6 条全部 5 种场景 + 不豁免项 + 适用顺序）：
//  1. 两边逐字节相等的大下载（|Σohm - Σneko| < 5 MiB）被识别为锚点但【不排除】；
//  2. 锚点 + 下一分钟 connections=0 续传行合并为同一事件（11:54/11:55 形态），合计差 < 5 MiB 时【不排除】；
//  3. 锚点差很小 + 下一分钟 connections=0 续传行差很大（04:25/04:26 形态），合并后合计差 >= 5 MiB，【整段排除】；
//  4. 锚点仅在 neko 一侧满足时同样成立并整段排除；
//  5. 超出 10 事件/24h 或 20% 下载总量约束时判为无效并回退原始判定；
//  6. 不豁免项（原始上传/连接数、Q6 原始上限判据、扣除排除事件后 Q6 捕获率差 >= -0.5pp）严格生效；
//  7. 与 Q7 同开且 Q7 无效时，裁定自动落到 Q9 并列出 Raw / Q7 / Q9 三套结果。
func TestFastFewConnEventExclusionQ9(t *testing.T) {
	ctx := context.Background()
	loc := time.FixedZone("Asia/Shanghai", 8*3600)
	startUTC := time.Date(2026, 12, 9, 16, 0, 0, 0, time.UTC)
	endUTC := startUTC.Add(24 * time.Hour)
	const miB int64 = 1024 * 1024

	insertOneSide := func(
		nekoDB *sql.DB, w *writer.Writer, ts time.Time,
		domain, nekoIP, ohmIP, srcIP, chain, country string,
		nUp, nDn, nConns, oUp, oDn, oConns int64,
	) {
		t.Helper()
		minStr := ts.UTC().Format("2006-01-02T15:04:00")
		if nUp+nDn > 0 || nConns > 0 {
			if _, err := nekoDB.Exec(
				`INSERT INTO minute_stats (backend_id, minute, upload, download, connections) VALUES (1, ?, ?, ?, ?)
				 ON CONFLICT(backend_id, minute) DO UPDATE SET upload=upload+excluded.upload, download=download+excluded.download, connections=connections+excluded.connections`,
				minStr, nUp, nDn, nConns,
			); err != nil {
				t.Fatal(err)
			}
			if _, err := nekoDB.Exec(
				`INSERT INTO minute_dim_stats (backend_id, minute, domain, ip, source_ip, chain, rule, upload, download, connections) VALUES (1, ?, ?, ?, ?, ?, 'Proxy', ?, ?, ?)
				 ON CONFLICT(backend_id, minute, domain, ip, source_ip, chain, rule) DO UPDATE SET upload=upload+excluded.upload, download=download+excluded.download, connections=connections+excluded.connections`,
				minStr, domain, nekoIP, srcIP, chain, nUp, nDn, nConns,
			); err != nil {
				t.Fatal(err)
			}
			if _, err := nekoDB.Exec(
				`INSERT INTO minute_country_stats (backend_id, minute, country, country_name, continent, upload, download, connections) VALUES (1, ?, ?, ?, 'NA', ?, ?, ?)
				 ON CONFLICT(backend_id, minute, country) DO UPDATE SET upload=upload+excluded.upload, download=download+excluded.download, connections=connections+excluded.connections`,
				minStr, country, country, nUp, nDn, nConns,
			); err != nil {
				t.Fatal(err)
			}
			if _, err := nekoDB.Exec(
				`INSERT OR IGNORE INTO geoip_cache (ip, country, country_name, city, asn, as_name, as_domain, continent, continent_name) VALUES (?, ?, ?, '', 'AS64500', 'Ex', '', 'NA', 'NA')`,
				nekoIP, country, country,
			); err != nil {
				t.Fatal(err)
			}
		}
		if oUp+oDn > 0 || oConns > 0 {
			if err := w.WriteTrafficBatch(ctx, "inst-q9", []writer.TrafficUpdate{{
				Domain: domain, IP: ohmIP, SourceIP: srcIP,
				Chain: chain, Chains: []string{chain}, Rule: "Proxy",
				Upload: oUp, Download: oDn, Connections: writer.Int64Ptr(oConns), TimestampMS: ts.UnixMilli(),
			}}); err != nil {
				t.Fatal(err)
			}
			if err := w.WriteCountryBatch(ctx, "inst-q9", []writer.CountryUpdate{{
				Country: country, CountryName: country, Continent: "NA",
				Upload: oUp, Download: oDn, Connections: writer.Int64Ptr(oConns), TimestampMS: ts.UnixMilli(),
			}}); err != nil {
				t.Fatal(err)
			}
		}
	}

	seedGeo := func(ohmDB *storage.DB) {
		t.Helper()
		for _, pair := range [][2]string{
			{"203.0.113.10", "US"},
			{"198.51.100.20", "JP"},
			{"198.51.100.21", "JP"},
		} {
			if _, err := ohmDB.WriteDB().Exec(
				`INSERT OR IGNORE INTO geoip_cache (ip, country, country_name, city, asn, as_name, as_domain, continent, continent_name) VALUES (?, ?, ?, '', 'AS64500', 'Ex', '', 'NA', 'NA')`,
				pair[0], pair[1], pair[1],
			); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("q9_event_semantics_equal_skip_crossmin_cancel_0425_0426_and_neko_only_anchor", func(t *testing.T) {
		tmp := t.TempDir()
		nekoPath := filepath.Join(tmp, "neko-q9.db")
		ohmPath := filepath.Join(tmp, "ohm-q9.db")
		nekoDB := createEmptyNekoSchema(t, nekoPath)
		ohmDB, err := storage.Open(ohmPath)
		if err != nil {
			t.Fatal(err)
		}
		seedGeo(ohmDB)
		w := writer.New(ohmDB, nil)

		// 基线普通流量：100 分钟 × 20 MiB = 2000 MiB 下载，10 连接/分钟（非锚点），确保被排除事件总下载 <= 20%
		for i := 0; i < 100; i++ {
			ts := startUTC.Add(time.Duration(i) * time.Minute)
			insertOneSide(nekoDB, w, ts, "steady.example.com", "203.0.113.10", "203.0.113.10", "192.168.1.10", "NodeUS", "US",
				2*miB, 20*miB, 10, 2*miB, 20*miB, 10)
		}

		// 场景 1：两边完全相等的大下载（conns=1, 300 MiB, diff=0）-> 识别为锚点事件，但 diff < 5 MiB，不得排除！
		equalTS := time.Date(2026, 12, 9, 19, 10, 0, 0, time.UTC)
		insertOneSide(nekoDB, w, equalTS, "equal-big.example.com", "203.0.113.10", "203.0.113.10", "192.168.1.10", "NodeUS", "US",
			0, 300*miB, 1, 0, 300*miB, 1)

		// 场景 2：锚点 + 次分钟 conns=0 续传行合并成一个事件，合计差仅 +0.3 MiB (< 5 MiB，11:54/11:55 形态) -> 不得排除！
		cancelMin1 := time.Date(2026, 12, 9, 20, 0, 0, 0, time.UTC)
		cancelMin2 := cancelMin1.Add(time.Minute)
		insertOneSide(nekoDB, w, cancelMin1, "cross-cancel.example.com", "203.0.113.10", "203.0.113.10", "192.168.1.20", "NodeUS", "US",
			0, 72*miB, 1, 0, 86*miB, 1) // +14 MiB
		insertOneSide(nekoDB, w, cancelMin2, "cross-cancel.example.com", "203.0.113.10", "203.0.113.10", "192.168.1.20", "NodeUS", "US",
			0, 145*miB, 0, 0, 131*miB+300*1024, 0) // -13.7 MiB -> 合计差 +0.3 MiB < 5 MiB

		// 场景 3：04:25/04:26 形态 —— 锚点分钟差很小 (-16 KiB)，次分钟 conns=0 续传行差很大 (+20 MiB) -> 整段 2 分钟合并后一起排除！
		contMin1 := time.Date(2026, 12, 9, 21, 25, 0, 0, time.UTC)
		contMin2 := contMin1.Add(time.Minute)
		insertOneSide(nekoDB, w, contMin1, "cont-loss.example.com", "198.51.100.20", "198.51.100.20", "192.168.1.30", "NodeJP", "JP",
			0, 22*miB+16*1024, 2, 0, 22*miB, 2)
		insertOneSide(nekoDB, w, contMin2, "cont-loss.example.com", "198.51.100.20", "198.51.100.20", "192.168.1.30", "NodeJP", "JP",
			0, 80*miB, 0, 0, 100*miB, 0) // 合计 diff = +19.98 MiB >= 5 MiB

		// 场景 4：锚点仅在 neko 一侧满足（neko conns=2, dn=60 MiB -> 30 MiB/conn >= 10 MiB；
		//        ohmynet 同一分钟仅捕到 14 MiB -> 7 MiB/conn < 10 MiB，未达锚点线，且 IP 不同）-> 必须识别为 neko 锚点事件并双库排除！
		//        同时该事件 + cont-loss 合计造成原始下载差及维度超标，且 Q7 因包含 cancelMin1/2 等大分钟字节 >5% 无效，自动回落 Q9！
		nekoOnlyTS := time.Date(2026, 12, 9, 22, 2, 0, 0, time.UTC)
		insertOneSide(nekoDB, w, nekoOnlyTS, "neko-anchor.example.com", "198.51.100.21", "198.51.100.20", "192.168.1.40", "NodeJP", "JP",
			0, 60*miB, 2, 0, 14*miB, 2)

		_ = nekoDB.Close()
		w.Close()
		_ = ohmDB.Close()

		// Q6 真值窗口 [22:00Z, 22:10Z) 覆盖 nekoOnlyTS（真值 80 MiB，ohm 捕 14 MiB，neko 捕 60 MiB；扣除 nekoOnlyTS 后两边均 0，差 0.00pp >= -0.5pp）
		truthPath := filepath.Join(tmp, "truth-q9.jsonl")
		truthBody := fmt.Sprintf(
			"{\"ts_utc\":\"2026-12-09T22:00:00.100Z\",\"ok\":true,\"uploadTotal\":0,\"downloadTotal\":1000000,\"reset\":false}\n"+
				"{\"ts_utc\":\"2026-12-09T22:10:00.100Z\",\"ok\":true,\"uploadTotal\":0,\"downloadTotal\":%d,\"reset\":false}\n",
			1000000+80*miB,
		)
		if err := os.WriteFile(truthPath, []byte(truthBody), 0o600); err != nil {
			t.Fatal(err)
		}

		rep, err := RunCompare(ctx, CompareOptions{
			NekoDBPath:               nekoPath,
			OhmynetDBPath:            ohmPath,
			TotalsJSONLPath:          truthPath,
			BackendID:                1,
			InstanceID:               "inst-q9",
			StartUTC:                 startUTC,
			EndUTC:                   endUTC,
			Location:                 loc,
			ExcludeBurstMinutes:      true,
			ExcludeFastFewConnEvents: true,
		})
		if err != nil {
			t.Fatalf("RunCompare failed: %v", err)
		}
		if rep.RawAllPassed {
			t.Fatalf("expected raw comparison to FAIL before Q9 exclusion")
		}
		if rep.BurstExclusion == nil || rep.BurstExclusion.Applied {
			t.Fatalf("expected Q7 burst exclusion to be INVALID (>5%% bytes), got %+v", rep.BurstExclusion)
		}

		qe := rep.FastFewConnExclusion
		if qe == nil || !qe.ConstraintsMet || !qe.Applied {
			t.Fatalf("expected Q9 exclusion valid & applied, got %+v", qe)
		}
		// 共检出 4 个锚点事件：2 个跳过（equal-big、cross-cancel），2 个排除（cont-loss 2分钟整段、neko-anchor 1分钟）
		if qe.DetectedEventCount != 4 || qe.ExcludedEventCount != 2 || qe.SkippedEventCount != 2 {
			t.Fatalf("expected detected=4 excluded=2 skipped=2, got detected=%d excluded=%d skipped=%d events=%+v",
				qe.DetectedEventCount, qe.ExcludedEventCount, qe.SkippedEventCount, qe.Events)
		}

		byDomain := make(map[string]FastFewConnEventDetail, len(qe.Events))
		for _, ev := range qe.Events {
			byDomain[ev.Domain] = ev
		}
		// 1) equal-big: 检测到了但未排除
		if ev, ok := byDomain["equal-big.example.com"]; !ok || ev.Excluded || ev.MinuteCount != 1 {
			t.Fatalf("expected equal-big detected and NOT excluded, got %+v", ev)
		}
		// 2) cross-cancel: 2 分钟合并成一个事件且未排除
		if ev, ok := byDomain["cross-cancel.example.com"]; !ok || ev.Excluded || ev.MinuteCount != 2 || ev.AnchorCount != 1 {
			t.Fatalf("expected cross-cancel merged into 2m event and NOT excluded, got %+v", ev)
		}
		// 3) cont-loss (04:25/04:26): 2 分钟整段合并且已排除
		if ev, ok := byDomain["cont-loss.example.com"]; !ok || !ev.Excluded || ev.MinuteCount != 2 || ev.AnchorCount != 1 || ev.Minutes[1].Role != "continuation" {
			t.Fatalf("expected cont-loss merged into 2m event (anchor+continuation) and excluded, got %+v", ev)
		}
		// 4) neko-anchor: 仅 neko 侧满足锚点条件，同样已排除且附带真值窗口
		if ev, ok := byDomain["neko-anchor.example.com"]; !ok || !ev.Excluded || ev.Minutes[0].AnchorSides != "neko" || ev.Minutes[0].TruthWindow == nil {
			t.Fatalf("expected neko-anchor detected via neko side with truth window and excluded, got %+v", ev)
		}

		// 确认未排除的两个事件（equal-big 和 cross-cancel）依然保留在排除后 domain 维度中，而被排除的两个事件已完全移除
		postDom := qe.Dimensions["domain"]
		foundEqual, foundCancel, foundCont, foundNekoOnly := false, false, false, false
		for _, it := range postDom.Items {
			switch it.Key {
			case "equal-big.example.com":
				foundEqual = it.OhmBytes == 300*miB && it.NekoBytes == 300*miB
			case "cross-cancel.example.com":
				foundCancel = it.OhmBytes == 217*miB+300*1024 && it.NekoBytes == 217*miB
			case "cont-loss.example.com":
				foundCont = true
			case "neko-anchor.example.com":
				foundNekoOnly = true
			}
		}
		if !foundEqual || !foundCancel || foundCont || foundNekoOnly {
			t.Fatalf("unexpected post-Q9 domain membership: equal=%v cancel=%v cont=%v nekoOnly=%v",
				foundEqual, foundCancel, foundCont, foundNekoOnly)
		}

		if !rep.AllPassed || rep.VerdictSource != "q9_fast_few_conn_events" {
			t.Fatalf("expected final verdict PASS via q9_fast_few_conn_events, got pass=%v source=%q failures=%v",
				rep.AllPassed, rep.VerdictSource, rep.FailureReasons)
		}
		txt := rep.FormatTextSummary()
		for _, want := range []string{
			"8. Fast Few-Connection Event Exclusion (qa.md Q9) [APPLIED -> PASS]",
			"q7=INVALID, q9=PASS",
			"[SKIPPED]",
			"equal-big.example.com",
			"cross-cancel.example.com",
			"[EXCLUDED]",
			"cont-loss.example.com",
			"neko-anchor.example.com",
			"anchor:neko",
		} {
			if !strings.Contains(txt, want) {
				t.Fatalf("expected %q in Q9 text summary:\n%s", want, txt)
			}
		}
	})

	t.Run("constraint_violations_invalidate_q9_and_fallback_to_raw", func(t *testing.T) {
		cases := []struct {
			name        string
			events      int
			evDownMiB   int64
			baseDownMiB int64
			wantSubstr  string
		}{
			{
				name:        "exceeds_10_events_per_24h",
				events:      11,
				evDownMiB:   10,
				baseDownMiB: 2000, // 110 / 2110 = 5.2% <= 20%, triggers >10 events/24h
				wantSubstr:  "excluded fast few-conn events in a 24h span = 11 > max 10",
			},
			{
				name:        "exceeds_20_percent_download",
				events:      1,
				evDownMiB:   30,
				baseDownMiB: 100, // 30 / 130 = 23.08% > 20%
				wantSubstr:  "> 20.0%",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				nekoPath := filepath.Join(tmp, "neko.db")
				ohmPath := filepath.Join(tmp, "ohm.db")
				nekoDB := createEmptyNekoSchema(t, nekoPath)
				ohmDB, err := storage.Open(ohmPath)
				if err != nil {
					t.Fatal(err)
				}
				seedGeo(ohmDB)
				w := writer.New(ohmDB, nil)

				perMin := tc.baseDownMiB / 10
				for i := 0; i < 10; i++ {
					ts := startUTC.Add(time.Duration(i) * time.Minute)
					insertOneSide(nekoDB, w, ts, "base.example.com", "203.0.113.10", "203.0.113.10", "192.168.1.10", "NodeUS", "US",
						1*miB, perMin*miB, 20, 1*miB, perMin*miB, 20)
				}
				// 间隔 2 分钟写入彼此独立的事件，确保各成独立事件
				for e := 0; e < tc.events; e++ {
					ts := startUTC.Add(time.Duration(120+e*2) * time.Minute)
					dom := fmt.Sprintf("fast-ev-%d.example.com", e)
					insertOneSide(nekoDB, w, ts, dom, "198.51.100.20", "198.51.100.20", "192.168.1.50", "NodeJP", "JP",
						0, 0, 0, 0, tc.evDownMiB*miB, 1)
				}
				_ = nekoDB.Close()
				w.Close()
				_ = ohmDB.Close()

				rep, err := RunCompare(ctx, CompareOptions{
					NekoDBPath:               nekoPath,
					OhmynetDBPath:            ohmPath,
					BackendID:                1,
					InstanceID:               "inst-q9",
					StartUTC:                 startUTC,
					EndUTC:                   endUTC,
					Location:                 loc,
					ExcludeFastFewConnEvents: true,
				})
				if err != nil {
					t.Fatal(err)
				}
				qe := rep.FastFewConnExclusion
				if qe == nil || qe.ConstraintsMet || qe.Applied {
					t.Fatalf("expected Q9 invalid for %s, got %+v", tc.name, qe)
				}
				joined := strings.Join(qe.ConstraintViolations, "; ")
				if !strings.Contains(joined, tc.wantSubstr) {
					t.Fatalf("expected violation containing %q, got %q", tc.wantSubstr, joined)
				}
				if rep.AllPassed || rep.VerdictSource != "raw" {
					t.Fatalf("expected fallback to raw FAIL, got pass=%v source=%q", rep.AllPassed, rep.VerdictSource)
				}
			})
		}
	})

	t.Run("non_exempt_raw_upload_and_q6_ceiling_and_capture_delta_enforced", func(t *testing.T) {
		tmp := t.TempDir()
		nekoPath := filepath.Join(tmp, "neko-nonexempt.db")
		ohmPath := filepath.Join(tmp, "ohm-nonexempt.db")
		nekoDB := createEmptyNekoSchema(t, nekoPath)
		ohmDB, err := storage.Open(ohmPath)
		if err != nil {
			t.Fatal(err)
		}
		seedGeo(ohmDB)
		w := writer.New(ohmDB, nil)

		for i := 0; i < 10; i++ {
			ts := startUTC.Add(time.Duration(i) * time.Minute)
			insertOneSide(nekoDB, w, ts, "steady.example.com", "203.0.113.10", "203.0.113.10", "192.168.1.10", "NodeUS", "US",
				10*miB, 50*miB, 10, 10*miB, 50*miB, 10)
		}
		fastTS := time.Date(2026, 12, 9, 20, 2, 0, 0, time.UTC)
		insertOneSide(nekoDB, w, fastTS, "fast-up.example.com", "198.51.100.20", "198.51.100.20", "192.168.1.50", "NodeJP", "JP",
			0, 30*miB, 1, 5*miB, 20*miB, 1)

		midTS := time.Date(2026, 12, 9, 20, 5, 0, 0, time.UTC)
		insertOneSide(nekoDB, w, midTS, "steady.example.com", "203.0.113.10", "203.0.113.10", "192.168.1.10", "NodeUS", "US",
			0, 10*miB, 10, 0, 5*miB, 10)

		_ = nekoDB.Close()
		w.Close()
		_ = ohmDB.Close()

		truthPath := filepath.Join(tmp, "truth-nonexempt.jsonl")
		truthBody := fmt.Sprintf(
			"{\"ts_utc\":\"2026-12-09T20:00:00.100Z\",\"ok\":true,\"uploadTotal\":0,\"downloadTotal\":0,\"reset\":false}\n"+
				"{\"ts_utc\":\"2026-12-09T20:10:00.100Z\",\"ok\":true,\"uploadTotal\":%d,\"downloadTotal\":%d,\"reset\":false}\n",
			5*miB, 20*miB,
		)
		if err := os.WriteFile(truthPath, []byte(truthBody), 0o600); err != nil {
			t.Fatal(err)
		}

		rep, err := RunCompare(ctx, CompareOptions{
			NekoDBPath:               nekoPath,
			OhmynetDBPath:            ohmPath,
			TotalsJSONLPath:          truthPath,
			BackendID:                1,
			InstanceID:               "inst-q9",
			StartUTC:                 startUTC,
			EndUTC:                   endUTC,
			Location:                 loc,
			ExcludeFastFewConnEvents: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		qe := rep.FastFewConnExclusion
		if qe == nil || !qe.Applied {
			t.Fatalf("expected Q9 constraints met and applied, got %+v", qe)
		}
		if qe.AllPassed || rep.AllPassed {
			t.Fatalf("expected Q9 to FAIL due to non-exempt raw upload, Q6 ceiling, and Q6 capture delta")
		}
		joined := strings.Join(qe.FailureReasons, "; ")
		for _, want := range []string{
			"non-exempt raw upload diff",
			"non-exempt Q6 ground-truth interior ceiling exceeded",
			"non-exempt Q6 adjusted capture delta",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected non-exempt failure %q in %q", want, joined)
			}
		}
	})
}

func TestSignedRelDiffPctAndThresholds(t *testing.T) {
	if got := relDiffPct(1000, 987); got != -1.30 {
		t.Fatalf("expected -1.30 when ohm < neko, got %v", got)
	}
	if got := relDiffPct(1000, 1013); got != 1.30 {
		t.Fatalf("expected +1.30 when ohm > neko, got %v", got)
	}
	if got := relDiffPct(1000000, 999999); got != 0 {
		t.Fatalf("expected 0 (no -0.0) for tiny negative diff, got %v", got)
	}
	negFail := compareMetric(1000, 980, 1.0)
	if negFail.RelDiffPct != -2.0 || negFail.Pass {
		t.Fatalf("expected negative -2.0%% to fail 1.0%% threshold, got %+v", negFail)
	}
	negPass := compareMetric(1000, 995, 1.0)
	if negPass.RelDiffPct != -0.5 || !negPass.Pass {
		t.Fatalf("expected negative -0.5%% to pass 1.0%% threshold, got %+v", negPass)
	}
}
