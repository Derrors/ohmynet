package importer_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/traffic/importer"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
	_ "modernc.org/sqlite"
)

func createFakeNekoDB(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	stmts := []string{
		`CREATE TABLE hourly_stats (backend_id INTEGER, hour TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, hour))`,
		`CREATE TABLE minute_stats (backend_id INTEGER, minute TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, minute))`,
		`CREATE TABLE minute_dim_stats (backend_id INTEGER, minute TEXT, domain TEXT, ip TEXT, source_ip TEXT, chain TEXT, rule TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, minute, domain, ip, source_ip, chain, rule))`,
		`CREATE TABLE hourly_dim_stats (backend_id INTEGER, hour TEXT, domain TEXT, ip TEXT, source_ip TEXT, chain TEXT, rule TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, hour, domain, ip, source_ip, chain, rule))`,
		`CREATE TABLE domain_stats (backend_id INTEGER, domain TEXT, ips TEXT, total_upload INTEGER, total_download INTEGER, total_connections INTEGER, last_seen TEXT, rules TEXT, chains TEXT, PRIMARY KEY (backend_id, domain))`,
		`CREATE TABLE ip_stats (backend_id INTEGER, ip TEXT, domains TEXT, total_upload INTEGER, total_download INTEGER, total_connections INTEGER, last_seen TEXT, asn TEXT, geoip TEXT, chains TEXT, PRIMARY KEY (backend_id, ip))`,
		`CREATE TABLE country_stats (backend_id INTEGER, country TEXT, country_name TEXT, continent TEXT, total_upload INTEGER, total_download INTEGER, total_connections INTEGER, last_seen TEXT, PRIMARY KEY (backend_id, country))`,
		`CREATE TABLE geoip_cache (ip TEXT PRIMARY KEY, country TEXT, country_name TEXT, city TEXT, asn TEXT, as_name TEXT, as_domain TEXT, continent TEXT, continent_name TEXT, queried_at TEXT)`,
		`CREATE TABLE asn_cache (ip TEXT PRIMARY KEY, asn TEXT, org TEXT, queried_at TEXT)`,
		// Ignored legacy/excluded tables (must NOT be imported)
		`CREATE TABLE connection_logs (id INTEGER PRIMARY KEY, backend_id INTEGER, domain TEXT)`,
		`INSERT INTO connection_logs VALUES (1, 1, 'ignored.example.com')`,

		// Backend 1 data
		`INSERT INTO hourly_stats VALUES (1, '2026-12-09T10:00:00', 1000, 5000, 3)`,
		`INSERT INTO minute_stats VALUES (1, '2026-12-09T10:15:00', 1000, 5000, 3)`,
		`INSERT INTO minute_dim_stats VALUES (1, '2026-12-09T10:15:00', 'app.example.com', '203.0.113.10', '192.168.1.5', 'NodeUS > Proxy', 'Proxy', 1000, 5000, 3)`,
		`INSERT INTO hourly_dim_stats VALUES (1, '2026-12-09T10:00:00', 'app.example.com', '203.0.113.10', '192.168.1.5', 'NodeUS > Proxy', 'Proxy', 1000, 5000, 3)`,
		`INSERT INTO domain_stats VALUES (1, 'app.example.com', '203.0.113.10', 1000, 5000, 3, '2026-12-09T10:15:00Z', 'Proxy', 'NodeUS > Proxy')`,
		`INSERT INTO ip_stats VALUES (1, '203.0.113.10', 'app.example.com', 1000, 5000, 3, '2026-12-09T10:15:00Z', 'AS64500', NULL, 'NodeUS > Proxy')`,
		`INSERT INTO country_stats VALUES (1, 'US', 'United States', 'NA', 1000, 5000, 3, '2026-12-09T10:15:00Z')`,
		`INSERT INTO geoip_cache VALUES ('203.0.113.10', 'US', 'United States', 'Seattle', 'AS64500', 'Example Org', 'example.com', 'NA', 'North America', '2026-12-09T10:00:00Z')`,
		`INSERT INTO asn_cache VALUES ('203.0.113.10', 'AS64500', 'Example Org', '2026-12-09T10:00:00Z')`,

		// Backend 2 data (must be excluded when importing backend 1)
		`INSERT INTO hourly_stats VALUES (2, '2026-12-09T10:00:00', 99999, 99999, 99)`,
		`INSERT INTO domain_stats VALUES (2, 'other.example.com', '198.51.100.9', 99999, 99999, 99, '2026-12-09T10:15:00Z', 'DIRECT', 'DIRECT')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
}

func TestImportNekoReadOnlyAtomicAndForceGuard(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcPath := filepath.Join(tmp, "neko-copy.db")
	dstPath := filepath.Join(tmp, "traffic.db")

	createFakeNekoDB(t, srcPath)
	// Make source file read-only at filesystem level to verify strictly read-only open!
	if err := os.Chmod(srcPath, 0o444); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(srcPath, 0o644) }()

	dstDB, err := storage.Open(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	defer dstDB.Close()

	// 1. Clean import into empty instance succeeds
	rep, err := importer.ImportNeko(ctx, dstDB, importer.Options{
		FromPath:   srcPath,
		BackendID:  1,
		InstanceID: "inst-import-1",
	})
	if err != nil {
		t.Fatalf("ImportNeko failed: %v", err)
	}
	if rep.HourlyUpload != 1000 || rep.HourlyDownload != 5000 || rep.HourlyConnections != 3 {
		t.Fatalf("unexpected hourly totals: %+v", rep)
	}
	if rep.TableRows["geoip_cache"] != 1 || rep.TableRows["asn_cache"] != 1 || rep.TableRows["domain_stats"] != 1 {
		t.Fatalf("unexpected table counts: %+v", rep.TableRows)
	}
	if !strings.Contains(rep.FormatSummary(), "instance_id=inst-import-1") {
		t.Fatalf("unexpected summary output: %s", rep.FormatSummary())
	}

	// Verify backend 2 rows were NOT imported
	var domCount int
	if err := dstDB.ReadDB().QueryRow(`SELECT COUNT(*) FROM domain_stats WHERE instance_id='inst-import-1'`).Scan(&domCount); err != nil || domCount != 1 {
		t.Fatalf("expected 1 domain row for inst-import-1, got %d (err=%v)", domCount, err)
	}

	// 2. Re-importing into non-empty instance without --force MUST fail
	_, err = importer.ImportNeko(ctx, dstDB, importer.Options{
		FromPath:   srcPath,
		BackendID:  1,
		InstanceID: "inst-import-1",
		Force:      false,
	})
	if !errors.Is(err, importer.ErrTargetNotEmpty) {
		t.Fatalf("expected ErrTargetNotEmpty without --force, got %v", err)
	}

	// 3. Re-importing with --force replaces cleanly without duplicating totals
	rep2, err := importer.ImportNeko(ctx, dstDB, importer.Options{
		FromPath:   srcPath,
		BackendID:  1,
		InstanceID: "inst-import-1",
		Force:      true,
	})
	if err != nil {
		t.Fatalf("ImportNeko --force failed: %v", err)
	}
	if rep2.HourlyUpload != 1000 || rep2.HourlyDownload != 5000 {
		t.Fatalf("force re-import changed totals: %+v", rep2)
	}
}
