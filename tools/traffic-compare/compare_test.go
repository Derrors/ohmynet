package main

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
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
