// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/database/repositories/retention.test.ts
package retention_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/retention"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
)

const instID = "inst-ret"

func seedDimRows(t *testing.T, db *storage.DB, isoMinute string) {
	t.Helper()
	hour := isoMinute[:13] + ":00:00"
	_, err := db.WriteDB().Exec(`
		INSERT INTO minute_dim_stats (instance_id, minute, domain, ip, source_ip, chain, rule, upload, download, connections)
		VALUES (?, ?, 'a.example.com', '203.0.113.1', '', 'ProxyA', 'RuleA', 1, 1, 1)
	`, instID, isoMinute)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.WriteDB().Exec(`
		INSERT INTO hourly_dim_stats (instance_id, hour, domain, ip, source_ip, chain, rule, upload, download, connections)
		VALUES (?, ?, 'a.example.com', '203.0.113.1', '', 'ProxyA', 'RuleA', 1, 1, 1)
	`, instID, hour)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.WriteDB().Exec(`
		INSERT INTO hourly_country_stats (instance_id, hour, country, country_name, continent, upload, download, connections)
		VALUES (?, ?, 'US', 'United States', 'NA', 1, 1, 1)
	`, instID, hour)
	if err != nil {
		t.Fatal(err)
	}
}

func countTable(t *testing.T, db *storage.DB, table string) int {
	t.Helper()
	var c int
	if err := db.ReadDB().QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&c); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return c
}

func TestTieredRetentionPortedFromNekoMaster(t *testing.T) {
	ctx := context.Background()

	t.Run("minute cutoff must not touch hourly dim/country tables", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		seedDimRows(t, db, "2026-06-01T00:00:00")
		svc := retention.New(db, retention.Config{AutoCleanup: true}, nil, nil, nil)

		if err := svc.DeleteOldMinuteStats(ctx, "2026-06-20T00:00:00.000Z", nil); err != nil {
			t.Fatal(err)
		}
		if c := countTable(t, db, "minute_dim_stats"); c != 0 {
			t.Fatalf("expected minute_dim_stats=0, got %d", c)
		}
		if c := countTable(t, db, "hourly_dim_stats"); c != 1 {
			t.Fatalf("expected hourly_dim_stats=1 untouched, got %d", c)
		}
		if c := countTable(t, db, "hourly_country_stats"); c != 1 {
			t.Fatalf("expected hourly_country_stats=1 untouched, got %d", c)
		}
	})

	t.Run("hourly cutoff cleans hourly_stats plus hourly dim/country tables", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		seedDimRows(t, db, "2026-06-01T00:00:00")
		_, _ = db.WriteDB().Exec(`INSERT INTO hourly_stats (instance_id, hour, upload, download, connections) VALUES (?, '2026-06-01T00:00:00', 1, 1, 1)`, instID)
		svc := retention.New(db, retention.Config{AutoCleanup: true}, nil, nil, nil)

		if err := svc.DeleteOldHourlyStats(ctx, "2026-06-20T00:00:00", nil); err != nil {
			t.Fatal(err)
		}
		if countTable(t, db, "hourly_stats") != 0 || countTable(t, db, "hourly_dim_stats") != 0 || countTable(t, db, "hourly_country_stats") != 0 {
			t.Fatalf("expected all hourly tables cleared")
		}
	})

	t.Run("hourly cutoff keeps rows newer than the window", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		seedDimRows(t, db, "2026-06-25T00:00:00")
		svc := retention.New(db, retention.Config{AutoCleanup: true}, nil, nil, nil)

		if err := svc.DeleteOldHourlyStats(ctx, "2026-06-20T00:00:00", nil); err != nil {
			t.Fatal(err)
		}
		if c := countTable(t, db, "hourly_dim_stats"); c != 1 {
			t.Fatalf("expected newer hourly_dim_stats kept, got %d", c)
		}
	})

	t.Run("autoCleanup=false skips cleanup and UpdateConfig syncs minute retention callback", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		seedDimRows(t, db, "2026-06-01T00:00:00")
		var observedDays int
		now := time.Date(2026, 6, 20, 0, 0, 0, 0, time.UTC)
		svc := retention.New(db, retention.Config{MinuteDays: 7, HourlyDays: 30, AutoCleanup: false}, nil, func() time.Time { return now }, func(d int) {
			observedDays = d
		})
		if observedDays != 7 {
			t.Fatalf("expected callback synced 7, got %d", observedDays)
		}
		if _, err := svc.RunCleanup(ctx); err != nil {
			t.Fatal(err)
		}
		if c := countTable(t, db, "minute_dim_stats"); c != 1 {
			t.Fatalf("expected autoCleanup=false to skip delete, got count=%d", c)
		}
		svc.UpdateConfig(retention.Config{MinuteDays: 14, HourlyDays: 60, AutoCleanup: true})
		if observedDays != 14 {
			t.Fatalf("expected callback updated to 14, got %d", observedDays)
		}
		if _, err := svc.RunCleanup(ctx); err != nil {
			t.Fatal(err)
		}
		if c := countTable(t, db, "minute_dim_stats"); c != 0 {
			t.Fatalf("expected old minute row cleaned after enabling autoCleanup, got %d", c)
		}
	})

	t.Run("batched deletion deletes all expired rows across multiple batches without touching fresh rows", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		for i := 0; i < 25; i++ {
			m := fmt.Sprintf("2026-06-01T00:%02d:00", i)
			if _, err := db.WriteDB().Exec(`
				INSERT INTO minute_dim_stats (instance_id, minute, domain, ip, source_ip, chain, rule, upload, download, connections)
				VALUES (?, ?, ?, '203.0.113.1', '', 'ProxyA', 'RuleA', 1, 1, 1)
			`, instID, m, fmt.Sprintf("old-%d.example.com", i)); err != nil {
				t.Fatal(err)
			}
		}
		for i := 0; i < 3; i++ {
			m := fmt.Sprintf("2026-06-19T00:%02d:00", i)
			if _, err := db.WriteDB().Exec(`
				INSERT INTO minute_dim_stats (instance_id, minute, domain, ip, source_ip, chain, rule, upload, download, connections)
				VALUES (?, ?, ?, '203.0.113.2', '', 'ProxyA', 'RuleA', 1, 1, 1)
			`, instID, m, fmt.Sprintf("new-%d.example.com", i)); err != nil {
				t.Fatal(err)
			}
		}

		now := time.Date(2026, 6, 20, 0, 0, 0, 0, time.UTC)
		svc := retention.New(db, retention.Config{MinuteDays: 7, HourlyDays: 30, AutoCleanup: true}, nil, func() time.Time { return now }, nil)
		svc.SetBatchSize(6) // 25 行需要 5 个独立事务批次完成删除
		res, err := svc.RunCleanup(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if res.MinuteDimDeleted != 25 {
			t.Fatalf("expected 25 expired rows deleted across batches, got %d", res.MinuteDimDeleted)
		}
		if c := countTable(t, db, "minute_dim_stats"); c != 3 {
			t.Fatalf("expected 3 fresh rows preserved, got %d", c)
		}
	})

	t.Run("cleans expired inbound minute and hourly tables while preserving fresh rows", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		for _, stmt := range []string{
			`INSERT INTO inbound_route_minute_stats (route_id, exposure_id, listener_type, minute, requests, bytes_in, bytes_out) VALUES ('r1', 'e1', 'direct', '2026-06-01T00:00:00', 10, 100, 200)`,
			`INSERT INTO inbound_route_minute_stats (route_id, exposure_id, listener_type, minute, requests, bytes_in, bytes_out) VALUES ('r1', 'e1', 'direct', '2026-06-19T12:00:00', 5, 50, 80)`,
			`INSERT INTO inbound_tunnel_minute_stats (server_id, proxy_name, proxy_type, minute, conns, bytes_in, bytes_out) VALUES ('s1', 'p1', 'tcp', '2026-06-01T00:00:00', 2, 10, 20)`,
			`INSERT INTO inbound_tunnel_minute_stats (server_id, proxy_name, proxy_type, minute, conns, bytes_in, bytes_out) VALUES ('s1', 'p1', 'tcp', '2026-06-19T12:00:00', 1, 5, 10)`,
			`INSERT INTO inbound_route_hourly_stats (route_id, exposure_id, listener_type, hour, requests, bytes_in, bytes_out) VALUES ('r1', 'e1', 'direct', '2026-05-01T00:00:00', 100, 1000, 2000)`,
			`INSERT INTO inbound_route_hourly_stats (route_id, exposure_id, listener_type, hour, requests, bytes_in, bytes_out) VALUES ('r1', 'e1', 'direct', '2026-06-01T00:00:00', 10, 100, 200)`,
			`INSERT INTO inbound_tunnel_hourly_stats (server_id, proxy_name, proxy_type, hour, conns, bytes_in, bytes_out) VALUES ('s1', 'p1', 'tcp', '2026-05-01T00:00:00', 20, 100, 200)`,
			`INSERT INTO inbound_tunnel_hourly_stats (server_id, proxy_name, proxy_type, hour, conns, bytes_in, bytes_out) VALUES ('s1', 'p1', 'tcp', '2026-06-01T00:00:00', 2, 10, 20)`,
		} {
			if _, err := db.WriteDB().Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}

		now := time.Date(2026, 6, 20, 0, 0, 0, 0, time.UTC)
		svc := retention.New(db, retention.Config{MinuteDays: 7, HourlyDays: 30, AutoCleanup: true}, nil, func() time.Time { return now }, nil)
		res, err := svc.RunCleanup(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if res.InboundRouteMinuteDeleted != 1 || res.InboundTunnelMinuteDeleted != 1 || res.InboundRouteHourlyDeleted != 1 || res.InboundTunnelHourlyDeleted != 1 {
			t.Fatalf("unexpected inbound cleanup result: %+v", res)
		}
		for _, tbl := range []string{"inbound_route_minute_stats", "inbound_tunnel_minute_stats", "inbound_route_hourly_stats", "inbound_tunnel_hourly_stats"} {
			if c := countTable(t, db, tbl); c != 1 {
				t.Fatalf("table %s expected 1 fresh row remaining, got %d", tbl, c)
			}
		}
	})

	t.Run("runs incremental_vacuum and passive checkpoint after large deletion batch", func(t *testing.T) {
		db, err := storage.Open(t.TempDir() + "/traffic-vac.db")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		for i := 0; i < 30; i++ {
			m := fmt.Sprintf("2026-06-01T00:%02d:00", i)
			if _, err := db.WriteDB().Exec(`
				INSERT INTO minute_dim_stats (instance_id, minute, domain, ip, source_ip, chain, rule, upload, download, connections)
				VALUES (?, ?, ?, '203.0.113.1', '', 'ProxyA', 'RuleA', 1, 1, 1)
			`, instID, m, fmt.Sprintf("vac-%d.example.com", i)); err != nil {
				t.Fatal(err)
			}
		}

		now := time.Date(2026, 6, 20, 0, 0, 0, 0, time.UTC)
		svc := retention.New(db, retention.Config{MinuteDays: 7, HourlyDays: 30, AutoCleanup: true}, nil, func() time.Time { return now }, nil)
		svc.SetCheckpointThreshold(10)
		res, err := svc.RunCleanup(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if res.MinuteDimDeleted != 30 {
			t.Fatalf("expected 30 deleted rows, got %d", res.MinuteDimDeleted)
		}
		if !res.IncrementalVacuumed || !res.Checkpointed {
			t.Fatalf("expected IncrementalVacuumed=true and Checkpointed=true, got %+v", res)
		}
	})
}

// TestCumulativeRetentionAllTablesBoundariesConcurrentUpdateAndVacuum 验证：
// 1. 固定时钟、双实例，覆盖全部 13 张累计计数表 + rule_proxy_map 的严格早于/精确边界/较新保留；
// 2. 同规则下不同出口在 rule_proxy_map 可分别过期，活跃键早年累计流量不被扣减；
// 3. traffic_meta 与 10 张分钟/小时事实表（含 4 张入站表）不受累计清理影响；
// 4. CumulativeDays=0 跳过累计清理但不关闭时序清理；AutoCleanup=false 跳过全部统计表清理但仍收敛 geoip_cache；
// 5. 批间并发更新不会因较早选出的 rowid 误删已刷新的行；
// 6. 累计删除行数纳入 CleanupResult 并触发 IncrementalVacuum 与 CheckpointPassive；
// 7. 全部 14 张累计/映射表实际清理谓词的 EXPLAIN QUERY PLAN 均走前导 last_seen 索引。
func TestCumulativeRetentionAllTablesBoundariesConcurrentUpdateAndVacuum(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cutoff := now.AddDate(0, 0, -90) // 2026-09-19T12:00:00.000000000Z
	oldTS := normalize.FormatCanonicalUTC(cutoff.Add(-time.Nanosecond))
	boundaryTS := normalize.FormatCanonicalUTC(cutoff)
	freshTS := normalize.FormatCanonicalUTC(cutoff.Add(time.Second))

	t.Run("all 13 cumulative stat tables plus rule_proxy_map across two instances with exact boundary and active totals intact", func(t *testing.T) {
		db, err := storage.OpenWithClock(":memory:", func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		// 写入 traffic_meta 与时序表哨兵行，验证 DeleteOldCumulativeStats 绝不触碰它们
		if _, err := db.WriteDB().Exec(`INSERT INTO traffic_meta (key, value) VALUES ('keep-meta', '1')`); err != nil {
			t.Fatal(err)
		}
		for _, stmt := range []string{
			`INSERT INTO minute_stats VALUES ('inst-1', '2025-01-01T00:00:00', 1, 1, 1)`,
			`INSERT INTO minute_dim_stats VALUES ('inst-1', '2025-01-01T00:00:00', 'm.example.com', '192.0.2.1', '', 'DIRECT', 'Match', 1, 1, 1)`,
			`INSERT INTO minute_country_stats VALUES ('inst-1', '2025-01-01T00:00:00', 'US', 'United States', 'NA', 1, 1, 1)`,
			`INSERT INTO hourly_stats VALUES ('inst-1', '2025-01-01T00:00:00', 1, 1, 1)`,
			`INSERT INTO hourly_dim_stats VALUES ('inst-1', '2025-01-01T00:00:00', 'h.example.com', '192.0.2.1', '', 'DIRECT', 'Match', 1, 1, 1)`,
			`INSERT INTO hourly_country_stats VALUES ('inst-1', '2025-01-01T00:00:00', 'US', 'United States', 'NA', 1, 1, 1)`,
			`INSERT INTO inbound_route_minute_stats (route_id, exposure_id, listener_type, minute, requests, bytes_in, bytes_out) VALUES ('r1', 'e1', 'direct', '2025-01-01T00:00:00', 1, 1, 1)`,
			`INSERT INTO inbound_route_hourly_stats (route_id, exposure_id, listener_type, hour, requests, bytes_in, bytes_out) VALUES ('r1', 'e1', 'direct', '2025-01-01T00:00:00', 1, 1, 1)`,
			`INSERT INTO inbound_tunnel_minute_stats (server_id, proxy_name, proxy_type, minute, conns, bytes_in, bytes_out) VALUES ('s1', 'p1', 'tcp', '2025-01-01T00:00:00', 1, 1, 1)`,
			`INSERT INTO inbound_tunnel_hourly_stats (server_id, proxy_name, proxy_type, hour, conns, bytes_in, bytes_out) VALUES ('s1', 'p1', 'tcp', '2025-01-01T00:00:00', 1, 1, 1)`,
		} {
			if _, err := db.WriteDB().Exec(stmt); err != nil {
				t.Fatalf("seed timeseries %q: %v", stmt, err)
			}
		}

		// 在两个实例中分别为全部 13 张累计计数表 + rule_proxy_map 插入 3 行：strictly older / exact boundary / fresh（活跃行带大额历史累计值）
		type rowVariant struct {
			suffix string
			ts     string
			up     int64
			down   int64
		}
		variants := []rowVariant{
			{"old", oldTS, 10, 20},
			{"boundary", boundaryTS, 30, 40},
			{"fresh", freshTS, 999999, 888888},
		}
		for _, inst := range []string{"inst-1", "inst-2"} {
			for i, v := range variants {
				ip := fmt.Sprintf("192.0.2.%d", i+1)
				srcIP := fmt.Sprintf("192.168.1.%d", i+10)
				dom := fmt.Sprintf("%s.example.com", v.suffix)
				chain := fmt.Sprintf("Node-%s > SharedRule", v.suffix)
				rule := fmt.Sprintf("Rule-%s", v.suffix)
				country := []string{"AA", "BB", "CC"}[i]

				execs := []struct {
					sql  string
					args []any
				}{
					{`INSERT INTO domain_stats (instance_id, domain, ips, total_upload, total_download, total_connections, last_seen, rules, chains) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)`, []any{inst, dom, ip, v.up, v.down, v.ts, rule, chain}},
					{`INSERT INTO ip_stats (instance_id, ip, domains, total_upload, total_download, total_connections, last_seen, chains, rules) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)`, []any{inst, ip, dom, v.up, v.down, v.ts, chain, rule}},
					{`INSERT INTO proxy_stats (instance_id, chain, total_upload, total_download, total_connections, last_seen) VALUES (?, ?, ?, ?, 1, ?)`, []any{inst, chain, v.up, v.down, v.ts}},
					{`INSERT INTO rule_stats (instance_id, rule, final_proxy, total_upload, total_download, total_connections, last_seen) VALUES (?, ?, ?, ?, ?, 1, ?)`, []any{inst, rule, "Node-" + v.suffix, v.up, v.down, v.ts}},
					{`INSERT INTO country_stats (instance_id, country, country_name, continent, total_upload, total_download, total_connections, last_seen) VALUES (?, ?, ?, 'EU', ?, ?, 1, ?)`, []any{inst, country, country, v.up, v.down, v.ts}},
					{`INSERT INTO device_stats (instance_id, source_ip, total_upload, total_download, total_connections, last_seen) VALUES (?, ?, ?, ?, 1, ?)`, []any{inst, srcIP, v.up, v.down, v.ts}},
					{`INSERT INTO device_domain_stats (instance_id, source_ip, domain, total_upload, total_download, total_connections, last_seen) VALUES (?, ?, ?, ?, ?, 1, ?)`, []any{inst, srcIP, dom, v.up, v.down, v.ts}},
					{`INSERT INTO device_ip_stats (instance_id, source_ip, ip, total_upload, total_download, total_connections, last_seen) VALUES (?, ?, ?, ?, ?, 1, ?)`, []any{inst, srcIP, ip, v.up, v.down, v.ts}},
					{`INSERT INTO domain_proxy_stats (instance_id, domain, chain, total_upload, total_download, total_connections, last_seen) VALUES (?, ?, ?, ?, ?, 1, ?)`, []any{inst, dom, chain, v.up, v.down, v.ts}},
					{`INSERT INTO ip_proxy_stats (instance_id, ip, chain, total_upload, total_download, total_connections, last_seen, domains) VALUES (?, ?, ?, ?, ?, 1, ?, ?)`, []any{inst, ip, chain, v.up, v.down, v.ts, dom}},
					{`INSERT INTO rule_chain_traffic (instance_id, rule, chain, total_upload, total_download, total_connections, last_seen) VALUES (?, ?, ?, ?, ?, 1, ?)`, []any{inst, rule, chain, v.up, v.down, v.ts}},
					{`INSERT INTO rule_domain_traffic (instance_id, rule, domain, total_upload, total_download, total_connections, last_seen) VALUES (?, ?, ?, ?, ?, 1, ?)`, []any{inst, rule, dom, v.up, v.down, v.ts}},
					{`INSERT INTO rule_ip_traffic (instance_id, rule, ip, total_upload, total_download, total_connections, last_seen) VALUES (?, ?, ?, ?, ?, 1, ?)`, []any{inst, rule, ip, v.up, v.down, v.ts}},
					// 同一父规则 SharedRule 下挂载 3 个不同出口（old / boundary / fresh），验证各出口独立过期
					{`INSERT INTO rule_proxy_map (instance_id, rule, proxy, last_seen) VALUES (?, 'SharedRule', ?, ?)`, []any{inst, "Proxy-" + v.suffix, v.ts}},
				}
				for _, e := range execs {
					if _, err := db.WriteDB().Exec(e.sql, e.args...); err != nil {
						t.Fatalf("seed %s: %v", e.sql, err)
					}
				}
			}
		}

		svc := retention.New(db, retention.Config{MinuteDays: 7, HourlyDays: 30, CumulativeDays: 90, AutoCleanup: true}, nil, func() time.Time { return now }, nil)
		res := &retention.CleanupResult{}
		if err := svc.DeleteOldCumulativeStats(ctx, cutoff, res); err != nil {
			t.Fatalf("DeleteOldCumulativeStats: %v", err)
		}

		// 每张表在两个实例中各有 1 条严格早于截止点的行 -> 每张表精确删除 2 行，合计 28 行
		if res.CumulativeDeleted() != 28 ||
			res.DomainStatsDeleted != 2 || res.IPStatsDeleted != 2 || res.ProxyStatsDeleted != 2 ||
			res.RuleStatsDeleted != 2 || res.CountryStatsDeleted != 2 || res.DeviceStatsDeleted != 2 ||
			res.DeviceDomainStatsDeleted != 2 || res.DeviceIPStatsDeleted != 2 ||
			res.DomainProxyStatsDeleted != 2 || res.IPProxyStatsDeleted != 2 ||
			res.RuleChainTrafficDeleted != 2 || res.RuleDomainTrafficDeleted != 2 ||
			res.RuleIPTrafficDeleted != 2 || res.RuleProxyMapDeleted != 2 {
			t.Fatalf("unexpected per-table cumulative cleanup counts: %+v", res)
		}

		// 每张表保留 boundary + fresh（两实例合计 4 行）；活跃键早年大额累计值丝毫未截短
		for _, tbl := range storage.CumulativeRetentionTables {
			if c := countTable(t, db, tbl); c != 4 {
				t.Fatalf("table %s expected 4 remaining rows (boundary+fresh x 2 instances), got %d", tbl, c)
			}
		}
		var activeUp, activeDown int64
		if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download FROM domain_stats WHERE instance_id='inst-1' AND domain='fresh.example.com'`).Scan(&activeUp, &activeDown); err != nil {
			t.Fatal(err)
		}
		if activeUp != 999999 || activeDown != 888888 {
			t.Fatalf("active row historical cumulative totals altered: up=%d down=%d", activeUp, activeDown)
		}

		// 校验同规则 SharedRule 仅删除 Proxy-old，保留 Proxy-boundary 与 Proxy-fresh
		var remProxies []string
		rows, err := db.ReadDB().Query(`SELECT proxy FROM rule_proxy_map WHERE instance_id='inst-1' AND rule='SharedRule' ORDER BY proxy`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var p string
			_ = rows.Scan(&p)
			remProxies = append(remProxies, p)
		}
		rows.Close()
		if strings.Join(remProxies, ",") != "Proxy-boundary,Proxy-fresh" {
			t.Fatalf("unexpected remaining rule_proxy_map proxies: %v", remProxies)
		}

		// 校验 traffic_meta 与 10 张时序事实表丝毫未受影响
		if countTable(t, db, "traffic_meta") != 1 {
			t.Fatalf("traffic_meta was modified by cumulative cleanup")
		}
		for _, tsTbl := range []string{
			"minute_stats", "minute_dim_stats", "minute_country_stats",
			"hourly_stats", "hourly_dim_stats", "hourly_country_stats",
			"inbound_route_minute_stats", "inbound_route_hourly_stats",
			"inbound_tunnel_minute_stats", "inbound_tunnel_hourly_stats",
		} {
			if c := countTable(t, db, tsTbl); c != 1 {
				t.Fatalf("timeseries table %s should not be touched by cumulative cleanup, got %d", tsTbl, c)
			}
		}
	})

	t.Run("cumulativeDays=0 skips cumulative cleanup while keeping timeseries cleanup; autoCleanup=false skips stats but bounds geoip_cache", func(t *testing.T) {
		db, err := storage.OpenWithClock(":memory:", func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		seedDimRows(t, db, "2026-06-01T00:00:00")
		if _, err := db.WriteDB().Exec(`INSERT INTO domain_stats (instance_id, domain, total_upload, total_download, total_connections, last_seen) VALUES (?, 'ancient.example.com', 100, 200, 1, ?)`, instID, oldTS); err != nil {
			t.Fatal(err)
		}
		if err := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{{
			IP:        "203.0.113.55",
			Location:  &geoip.Location{Country: "US", City: "Old"},
			QueriedAt: now.Add(-45 * 24 * time.Hour),
		}}); err != nil {
			t.Fatal(err)
		}

		// 1. AutoCleanup=false：跳过所有时序与累计统计清理，但仍独立收敛过期的 geoip_cache
		svc := retention.New(db, retention.Config{MinuteDays: 7, HourlyDays: 30, CumulativeDays: 90, AutoCleanup: false}, nil, func() time.Time { return now }, nil)
		resOff, err := svc.RunCleanup(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if resOff.MinuteDimDeleted != 0 || resOff.HourlyDimDeleted != 0 || resOff.CumulativeDeleted() != 0 {
			t.Fatalf("AutoCleanup=false must not delete any stats: %+v", resOff)
		}
		if resOff.GeoIPCacheExpiredDeleted != 1 || countTable(t, db, "geoip_cache") != 0 {
			t.Fatalf("expected geoip_cache still bounded independently of AutoCleanup=false: %+v", resOff)
		}

		// 2. AutoCleanup=true + CumulativeDays=0（永久）：清理过期分钟/小时表，保留累计表
		svc.UpdateConfig(retention.Config{MinuteDays: 7, HourlyDays: 30, CumulativeDays: 0, AutoCleanup: true})
		resPerm, err := svc.RunCleanup(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if resPerm.MinuteDimDeleted != 1 || resPerm.HourlyDimDeleted != 1 {
			t.Fatalf("expected timeseries still cleaned when CumulativeDays=0, got %+v", resPerm)
		}
		if resPerm.CumulativeDeleted() != 0 || countTable(t, db, "domain_stats") != 1 {
			t.Fatalf("expected cumulative rows preserved when CumulativeDays=0, got %+v", resPerm)
		}
	})

	t.Run("concurrent update between batches is never mis-deleted and cumulative deletions trigger vacuum+checkpoint", func(t *testing.T) {
		db, err := storage.OpenWithClock(t.TempDir()+"/traffic-cum-conc.db", func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()

		// 插入 7 条过期 domain_stats，设置 batchSize=2、checkpointThreshold=4；
		// 在第 1 批（删除 2 条）提交释放写锁后，并发把剩下的 target-5 刷新为当前时刻 now；
		// 后续批次绝不得因为较早计划而误删 target-5，且总删除 6 条 > 阈值 4 应触发 IncrementalVacuum + CheckpointPassive。
		for i := 0; i < 7; i++ {
			dom := fmt.Sprintf("target-%d.example.com", i)
			ts := normalize.FormatCanonicalUTC(cutoff.Add(-time.Duration(7-i) * time.Hour))
			if _, err := db.WriteDB().Exec(`
				INSERT INTO domain_stats (instance_id, domain, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, 100, 200, 1, ?)
			`, instID, dom, ts); err != nil {
				t.Fatal(err)
			}
		}

		svc := retention.New(db, retention.Config{MinuteDays: 7, HourlyDays: 30, CumulativeDays: 90, AutoCleanup: true}, nil, func() time.Time { return now }, nil)
		svc.SetBatchSize(2)
		svc.SetCheckpointThreshold(4)

		refreshed := false
		svc.SetAfterBatchHook(func(table string, batchNum int) {
			if table == "domain_stats" && batchNum == 1 && !refreshed {
				refreshed = true
				_, err := db.WriteDB().Exec(`
					UPDATE domain_stats
					SET total_upload = total_upload + 500, last_seen = ?
					WHERE instance_id = ? AND domain = 'target-5.example.com'
				`, normalize.FormatCanonicalUTC(now), instID)
				if err != nil {
					t.Errorf("concurrent refresh failed: %v", err)
				}
			}
		})

		res, err := svc.RunCleanup(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !refreshed {
			t.Fatal("expected concurrent refresh hook to run after batch 1")
		}
		if res.DomainStatsDeleted != 6 {
			t.Fatalf("expected 6 expired rows deleted (leaving concurrently refreshed target-5), got %d", res.DomainStatsDeleted)
		}
		var up int64
		var gotTS string
		if err := db.ReadDB().QueryRow(`SELECT total_upload, CAST(last_seen AS TEXT) FROM domain_stats WHERE instance_id=? AND domain='target-5.example.com'`, instID).Scan(&up, &gotTS); err != nil {
			t.Fatalf("concurrently refreshed row target-5 was mis-deleted: %v", err)
		}
		if up != 600 || gotTS != normalize.FormatCanonicalUTC(now) {
			t.Fatalf("unexpected target-5 state after cleanup: up=%d last_seen=%q", up, gotTS)
		}
		if !res.IncrementalVacuumed || !res.Checkpointed {
			t.Fatalf("expected cumulative deletions (%d > 4) to trigger IncrementalVacuum and CheckpointPassive: %+v", res.TotalDeleted(), res)
		}
	})
}
