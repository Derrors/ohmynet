package main

import (
	"context"
	"database/sql"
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
