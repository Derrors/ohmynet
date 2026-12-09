// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/database/rule-name-cleanup.test.ts
package normalize_test

import (
	"context"
	"testing"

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
}
