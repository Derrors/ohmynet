// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/database/rule-name-cleanup.test.ts
package normalize_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
)

const (
	testInstanceID = "inst-1"
	groupChain     = "HK 01 > Media Group"
)

func seedChainRow(t *testing.T, db *storage.DB, rule, chain string, up, down, conn int64) {
	t.Helper()
	_, err := db.WriteDB().Exec(`
		INSERT INTO rule_chain_traffic (instance_id, rule, chain, total_upload, total_download, total_connections, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, '2026-06-01T00:00:00.000Z')
	`, testInstanceID, rule, chain, up, down, conn)
	if err != nil {
		t.Fatalf("seed rule_chain_traffic: %v", err)
	}
}

func TestBuildRuleNameContract(t *testing.T) {
	// Multi-hop chains use the top-level policy group (last hop).
	got := normalize.BuildRuleName(normalize.RuleNameInput{
		Rule:        "RULE-SET",
		RulePayload: "OpenAI",
		Chains:      []string{"HK 01", "Media Group"},
	})
	if got != "Media Group" {
		t.Fatalf("multi-hop rule name: got %q, want %q", got, "Media Group")
	}

	// Single-hop chains preserve rule(payload).
	gotSingle := normalize.BuildRuleName(normalize.RuleNameInput{
		Rule:        "RuleSet",
		RulePayload: "ChinaDomain",
		Chains:      []string{"DIRECT"},
	})
	if gotSingle != "RuleSet(ChinaDomain)" {
		t.Fatalf("single-hop rule name: got %q, want %q", gotSingle, "RuleSet(ChinaDomain)")
	}

	// Surge-style multi-hop where last hop already matches rule.
	gotSurge := normalize.BuildRuleName(normalize.RuleNameInput{
		Rule:        "YouTube|Media",
		RulePayload: "RULE-SET",
		Chains:      []string{"JP-Sakura", "Manual|Select", "YouTube|Media"},
	})
	if gotSurge != "YouTube|Media" {
		t.Fatalf("surge-style rule name: got %q, want %q", gotSurge, "YouTube|Media")
	}
}

func TestCleanupMisattributedRuleNamesPortedFromNekoMaster(t *testing.T) {
	ctx := context.Background()

	t.Run("remaps rule-type keys on multi-hop chains back to the policy group and merges totals", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		seedChainRow(t, db, "RuleSet(OpenAI)", groupChain, 100, 200, 3)
		seedChainRow(t, db, "Media Group", groupChain, 10, 20, 1)

		_, err = db.WriteDB().Exec(`
			INSERT INTO rule_stats (instance_id, rule, final_proxy, total_upload, total_download, total_connections, last_seen)
			VALUES (?, 'RuleSet(OpenAI)', 'HK 01', 100, 200, 3, '2026-06-01T00:00:00.000Z'),
			       (?, 'Media Group', 'HK 01', 10, 20, 1, '2026-05-01T00:00:00.000Z')
		`, testInstanceID, testInstanceID)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = db.WriteDB().Exec(`
			INSERT INTO rule_domain_traffic (instance_id, rule, domain, total_upload, total_download, total_connections, last_seen)
			VALUES (?, 'RuleSet(OpenAI)', 'media.example.com', 100, 200, 3, '2026-06-01T00:00:00.000Z')
		`, testInstanceID)
		_, _ = db.WriteDB().Exec(`
			INSERT INTO rule_ip_traffic (instance_id, rule, ip, total_upload, total_download, total_connections, last_seen)
			VALUES (?, 'RuleSet(OpenAI)', '203.0.113.8', 100, 200, 3, '2026-06-01T00:00:00.000Z')
		`, testInstanceID)
		_, _ = db.WriteDB().Exec(`
			INSERT INTO rule_proxy_map (instance_id, rule, proxy)
			VALUES (?, 'RuleSet(OpenAI)', 'HK 01'), (?, 'Media Group', 'HK 01')
		`, testInstanceID, testInstanceID)
		_, _ = db.WriteDB().Exec(`
			INSERT INTO minute_dim_stats (instance_id, minute, domain, ip, source_ip, chain, rule, upload, download, connections)
			VALUES (?, '2026-06-01T00:00:00', 'media.example.com', '203.0.113.8', '192.168.1.8', ?, 'RuleSet(OpenAI)', 100, 200, 3)
		`, testInstanceID, groupChain)
		_, _ = db.WriteDB().Exec(`
			INSERT INTO hourly_dim_stats (instance_id, hour, domain, ip, source_ip, chain, rule, upload, download, connections)
			VALUES (?, '2026-06-01T00:00:00', 'media.example.com', '203.0.113.8', '192.168.1.8', ?, 'RuleSet(OpenAI)', 100, 200, 3)
		`, testInstanceID, groupChain)

		if _, err := normalize.CleanupMisattributedRuleNames(ctx, db.WriteDB()); err != nil {
			t.Fatal(err)
		}

		var rule, fp string
		var up, down, conn int64
		if err := db.ReadDB().QueryRow(`SELECT rule, total_upload, total_download, total_connections FROM rule_chain_traffic`).Scan(&rule, &up, &down, &conn); err != nil {
			t.Fatal(err)
		}
		if rule != "Media Group" || up != 110 || down != 220 || conn != 4 {
			t.Fatalf("unexpected rule_chain_traffic: rule=%q up=%d down=%d conn=%d", rule, up, down, conn)
		}

		if err := db.ReadDB().QueryRow(`SELECT rule, final_proxy, total_upload, total_download FROM rule_stats`).Scan(&rule, &fp, &up, &down); err != nil {
			t.Fatal(err)
		}
		if rule != "Media Group" || fp != "HK 01" || up != 110 || down != 220 {
			t.Fatalf("unexpected rule_stats: rule=%q fp=%q up=%d down=%d", rule, fp, up, down)
		}

		for _, tbl := range []string{"rule_domain_traffic", "rule_ip_traffic", "rule_proxy_map", "minute_dim_stats", "hourly_dim_stats"} {
			var gotRule string
			if err := db.ReadDB().QueryRow(`SELECT DISTINCT rule FROM ` + tbl).Scan(&gotRule); err != nil {
				t.Fatalf("query %s: %v", tbl, err)
			}
			if gotRule != "Media Group" {
				t.Fatalf("%s rule=%q, want Media Group", tbl, gotRule)
			}
		}

		var flag string
		if err := db.ReadDB().QueryRow(`SELECT value FROM traffic_meta WHERE key = ?`, normalize.RuleCleanupFlagKey).Scan(&flag); err != nil || flag != "1" {
			t.Fatalf("expected cleanup flag = 1, got %q err=%v", flag, err)
		}
	})

	t.Run("leaves single-hop rows and Surge-style rows untouched", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		seedChainRow(t, db, "RuleSet(ChinaDomain)", "DIRECT", 10, 20, 1)
		seedChainRow(t, db, "YouTube|Media", "JP-Sakura > Manual|Select > YouTube|Media", 5, 5, 1)

		if _, err := normalize.CleanupMisattributedRuleNames(ctx, db.WriteDB()); err != nil {
			t.Fatal(err)
		}

		rows, err := db.ReadDB().Query(`SELECT rule FROM rule_chain_traffic ORDER BY rule`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []string
		for rows.Next() {
			var r string
			_ = rows.Scan(&r)
			got = append(got, r)
		}
		if len(got) != 2 || got[0] != "RuleSet(ChinaDomain)" || got[1] != "YouTube|Media" {
			t.Fatalf("unexpected remaining rules: %v", got)
		}
	})

	t.Run("is idempotent: second run is a no-op", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		seedChainRow(t, db, "RuleSet(OpenAI)", groupChain, 100, 200, 3)
		if _, err := normalize.CleanupMisattributedRuleNames(ctx, db.WriteDB()); err != nil {
			t.Fatal(err)
		}
		seedChainRow(t, db, "RuleSet(Telegram)", groupChain, 1, 1, 1)
		if _, err := normalize.CleanupMisattributedRuleNames(ctx, db.WriteDB()); err != nil {
			t.Fatal(err)
		}

		rows, err := db.ReadDB().Query(`SELECT rule FROM rule_chain_traffic ORDER BY rule`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []string
		for rows.Next() {
			var r string
			_ = rows.Scan(&r)
			got = append(got, r)
		}
		if len(got) != 2 || got[0] != "Media Group" || got[1] != "RuleSet(Telegram)" {
			t.Fatalf("expected second run to be no-op, got %v", got)
		}
	})

	t.Run("assigns rule-only tables to the dominant policy group when a name maps to several", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		seedChainRow(t, db, "Match", "HK 01 > FallbackGroup", 1000, 2000, 5)
		seedChainRow(t, db, "Match", "US 01 > OtherGroup", 1, 2, 1)
		_, _ = db.WriteDB().Exec(`
			INSERT INTO rule_stats (instance_id, rule, final_proxy, total_upload, total_download, total_connections, last_seen)
			VALUES (?, 'Match', 'HK 01', 1001, 2002, 6, '2026-06-01T00:00:00.000Z')
		`, testInstanceID)

		if _, err := normalize.CleanupMisattributedRuleNames(ctx, db.WriteDB()); err != nil {
			t.Fatal(err)
		}

		var gotRule string
		if err := db.ReadDB().QueryRow(`SELECT rule FROM rule_stats`).Scan(&gotRule); err != nil {
			t.Fatal(err)
		}
		if gotRule != "FallbackGroup" {
			t.Fatalf("expected dominant group FallbackGroup, got %q", gotRule)
		}
	})

	t.Run("merges rule_proxy_map and rule tables keeping newer valid last_seen across mixed formats", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		// 构造误归属规则与目标规则并存的混合时间格式与损坏时间：
		// - rule_proxy_map (Media Group, HK 01) 已有旧时间，而误归属行有带时区偏移的较新时间 -> 合并后取较新合法时间；
		// - rule_proxy_map (Media Group, JP 01) 已有较新时间，而误归属行时间为损坏文本 -> 保留目标行合法时间；
		// - rule_stats 混合 SQLite 空格格式与 RFC3339Nano -> 合并后取较新规范 UTC。
		seedChainRow(t, db, "RuleSet(OpenAI)", groupChain, 100, 200, 3)
		_, err = db.WriteDB().Exec(`
			INSERT INTO rule_stats (instance_id, rule, final_proxy, total_upload, total_download, total_connections, last_seen)
			VALUES (?, 'RuleSet(OpenAI)', 'HK 01', 100, 200, 3, '2026-06-02 15:00:00'),
			       (?, 'Media Group', 'HK 01', 10, 20, 1, '2026-06-02T14:00:00Z')
		`, testInstanceID, testInstanceID)
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.WriteDB().Exec(`
			INSERT INTO rule_proxy_map (instance_id, rule, proxy, last_seen)
			VALUES (?, 'RuleSet(OpenAI)', 'HK 01', '2026-06-05T20:00:00+08:00'),
			       (?, 'Media Group', 'HK 01', '2026-06-05 11:00:00'),
			       (?, 'RuleSet(OpenAI)', 'JP 01', 'not-a-timestamp'),
			       (?, 'Media Group', 'JP 01', '2026-06-04T09:00:00Z'),
			       (?, 'RuleSet(OpenAI)', 'SG 01', '2026-06-03 08:30:00')
		`, testInstanceID, testInstanceID, testInstanceID, testInstanceID, testInstanceID)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := normalize.CleanupMisattributedRuleNames(ctx, db.WriteDB()); err != nil {
			t.Fatal(err)
		}

		var ruleTS sql.NullString
		if err := db.ReadDB().QueryRow(`SELECT CAST(last_seen AS TEXT) FROM rule_stats WHERE instance_id=? AND rule='Media Group'`, testInstanceID).Scan(&ruleTS); err != nil {
			t.Fatal(err)
		}
		if ruleTS.String != "2026-06-02T15:00:00.000000000Z" {
			t.Fatalf("rule_stats merged last_seen = %q, want 2026-06-02T15:00:00.000000000Z", ruleTS.String)
		}

		wantProxyTS := map[string]string{
			"HK 01": "2026-06-05T12:00:00.000000000Z", // +08:00 20:00 == UTC 12:00 > UTC 11:00
			"JP 01": "2026-06-04T09:00:00.000000000Z", // 损坏时间不覆盖已有合法时间
			"SG 01": "2026-06-03T08:30:00.000000000Z", // 无冲突行规整为规范 UTC
		}
		for proxy, want := range wantProxyTS {
			var got sql.NullString
			if err := db.ReadDB().QueryRow(`SELECT CAST(last_seen AS TEXT) FROM rule_proxy_map WHERE instance_id=? AND rule='Media Group' AND proxy=?`, testInstanceID, proxy).Scan(&got); err != nil {
				t.Fatalf("query rule_proxy_map %s: %v", proxy, err)
			}
			if got.String != want {
				t.Fatalf("rule_proxy_map proxy=%s last_seen=%q, want %q", proxy, got.String, want)
			}
		}
		var leftover int
		if err := db.ReadDB().QueryRow(`SELECT COUNT(*) FROM rule_proxy_map WHERE rule='RuleSet(OpenAI)'`).Scan(&leftover); err != nil || leftover != 0 {
			t.Fatalf("expected 0 leftover misattributed rule_proxy_map rows, got %d (err=%v)", leftover, err)
		}
	})
}

func TestCanonicalUTCTimestampParsingAndOrdering(t *testing.T) {
	grace := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		raw       string
		want      string
		wantGrace bool
	}{
		{"2026-06-01 12:30:45", "2026-06-01T12:30:45.000000000Z", false},
		{"2026-06-01T20:30:45+08:00", "2026-06-01T12:30:45.000000000Z", false},
		{"2026-06-01T12:30:45Z", "2026-06-01T12:30:45.000000000Z", false},
		{"2026-06-01T12:30:45.5Z", "2026-06-01T12:30:45.500000000Z", false},
		{"2026-06-01T12:30:45.000000001Z", "2026-06-01T12:30:45.000000001Z", false},
		{"2024-01-01 00:00:00 +0000 UTC", "2024-01-01T00:00:00.000000000Z", false},
		{"2024-01-01 08:00:00.5 +0800 CST", "2024-01-01T00:00:00.500000000Z", false},
		{"2024-01-01 08:00:00.25 +0800 +0800 m=+1.2345", "2024-01-01T00:00:00.250000000Z", false},
		{"2024-01-01 08:00:00 +0800 UTC extra", "2026-12-18T12:00:00.000000000Z", true},
		{"", "2026-12-18T12:00:00.000000000Z", true},
		{"not-a-timestamp", "2026-12-18T12:00:00.000000000Z", true},
	}
	for _, tc := range cases {
		got, usedGrace := normalize.NormalizeTimestampOrGrace(tc.raw, grace)
		if got != tc.want || usedGrace != tc.wantGrace {
			t.Errorf("NormalizeTimestampOrGrace(%q) = (%q, %v), want (%q, %v)", tc.raw, got, usedGrace, tc.want, tc.wantGrace)
		}
		if !normalize.IsCanonicalUTC(got) {
			t.Errorf("result %q is not canonical UTC", got)
		}
	}

	// 验证纳秒级字典序严格单调（避免无补零 RFC3339Nano 中 'Z' > '.' 导致的比较错误）。
	t0 := normalize.FormatCanonicalUTC(time.Date(2026, 6, 1, 12, 30, 45, 0, time.UTC))
	t1 := normalize.FormatCanonicalUTC(time.Date(2026, 6, 1, 12, 30, 45, 1, time.UTC))
	t5 := normalize.FormatCanonicalUTC(time.Date(2026, 6, 1, 12, 30, 45, 500_000_000, time.UTC))
	if !(t0 < t1 && t1 < t5) {
		t.Fatalf("canonical UTC strings not strictly ordered: %q < %q < %q", t0, t1, t5)
	}

	// 验证同秒内混合精度（去尾零 "...03Z" 与定长 "...03.500000000Z"）比较与取最大值绝不反转。
	strippedWhole := "2026-12-18T12:00:03Z"
	canonicalHalf := "2026-12-18T12:00:03.500000000Z"
	strippedHalf := "2026-12-18T12:00:03.5Z"
	canonicalWhole := "2026-12-18T12:00:03.000000000Z"
	if got := normalize.CompareTimestamp(strippedWhole, canonicalHalf); got >= 0 {
		t.Fatalf("CompareTimestamp(%q, %q) = %d, want < 0", strippedWhole, canonicalHalf, got)
	}
	if got := normalize.CompareTimestamp(strippedHalf, canonicalHalf); got != 0 {
		t.Fatalf("CompareTimestamp(%q, %q) = %d, want 0", strippedHalf, canonicalHalf, got)
	}
	if got := normalize.MaxTimestamp(strippedWhole, canonicalHalf); got != canonicalHalf {
		t.Fatalf("MaxTimestamp(%q, %q) = %q, want %q", strippedWhole, canonicalHalf, got, canonicalHalf)
	}
	if got := normalize.MaxTimestamp(canonicalWhole, strippedHalf); got != canonicalHalf {
		t.Fatalf("MaxTimestamp(%q, %q) = %q, want %q", canonicalWhole, strippedHalf, got, canonicalHalf)
	}
}
