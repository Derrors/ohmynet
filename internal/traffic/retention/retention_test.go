// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/database/repositories/retention.test.ts
package retention_test

import (
	"context"
	"fmt"
	"testing"
	"time"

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

	t.Run("cleans expired M7 inbound minute and hourly tables while preserving fresh rows", func(t *testing.T) {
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
