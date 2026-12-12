package storage_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
)

func TestTrafficDBWALSchemaVersionAndGeoCache(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "traffic.db")
	db, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("open traffic.db: %v", err)
	}
	defer db.Close()

	// 1. 验证 WAL 模式和 PRAGMA user_version 版本号
	mode, err := db.JournalMode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(mode, "wal") {
		t.Fatalf("expected WAL journal mode, got %q", mode)
	}
	ver, err := db.SchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	if ver != storage.CurrentSchemaVersion {
		t.Fatalf("expected user_version=%d, got %d", storage.CurrentSchemaVersion, ver)
	}

	// 2. 验证废弃/不移植的表均未创建
	for _, excluded := range []string{
		"backend_configs",
		"agent_heartbeats",
		"agent_snapshots",
		"auth_config",
		"app_config",
		"surge_policy_cache",
		"backend_health_logs",
		"connection_logs",
	} {
		var name string
		err := db.ReadDB().QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, excluded).Scan(&name)
		if err == nil {
			t.Fatalf("table %q must NOT exist in traffic.db", excluded)
		}
	}

	// 3. 验证 geoip_cache 与 asn_cache 读写和批量查询
	ctx := context.Background()
	loc := &geoip.Location{
		Country:       "US",
		CountryName:   "United States",
		City:          "",
		ASN:           "AS15169",
		ASName:        "Google LLC",
		ASDomain:      "google.com",
		Continent:     "NA",
		ContinentName: "North America",
	}
	if err := db.SaveGeoIPCache(ctx, "8.8.8.8", loc); err != nil {
		t.Fatalf("save geoip cache: %v", err)
	}
	got, err := db.GetGeoIPCache(ctx, "8.8.8.8")
	if err != nil || got == nil || got.Country != "US" || got.ASN != "AS15169" || got.City != "" {
		t.Fatalf("unexpected cached geoip: %+v err=%v", got, err)
	}
	batch, err := db.GetGeoIPCacheBatch(ctx, []string{"8.8.8.8", "1.1.1.1"})
	if err != nil || len(batch) != 1 || batch["8.8.8.8"].ASName != "Google LLC" {
		t.Fatalf("unexpected batch cache: %+v err=%v", batch, err)
	}
	var asnOrg string
	if err := db.ReadDB().QueryRow(`SELECT org FROM asn_cache WHERE ip = '8.8.8.8'`).Scan(&asnOrg); err != nil || asnOrg != "Google LLC" {
		t.Fatalf("expected asn_cache populated, got %q err=%v", asnOrg, err)
	}

	// 4. 关闭后重开应幂等通过迁移且数据保留
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db2, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen traffic.db: %v", err)
	}
	defer db2.Close()
	if got2, _ := db2.GetGeoIPCache(ctx, "8.8.8.8"); got2 == nil || got2.Country != "US" {
		t.Fatalf("expected persisted cache after reopen, got %+v", got2)
	}
}

func TestOpenHandlesQuestionMarkInPath(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "traffic?v1.db")
	db, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("open traffic.db with '?' in path: %v", err)
	}
	defer db.Close()

	ver, err := db.SchemaVersion()
	if err != nil || ver != storage.CurrentSchemaVersion {
		t.Fatalf("expected schema version %d on path with '?', got %d err=%v", storage.CurrentSchemaVersion, ver, err)
	}
}

// TestSchemaV2InboundColumnWhitelist 验证 M7 D4 & D8（C4）：
// 使用 PRAGMA table_info 严格断言 4 张入站新表的列名白名单，确保不存在任何 IP、hostname、域名、远端端口或 User-Agent 列。
func TestSchemaV2InboundColumnWhitelist(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	expected := map[string][]string{
		"inbound_route_minute_stats": {
			"route_id", "exposure_id", "listener_type", "minute",
			"requests", "bytes_in", "bytes_out",
			"status_2xx", "status_3xx", "status_4xx", "status_5xx",
			"ws_upgrades", "ws_bytes_in", "ws_bytes_out",
		},
		"inbound_route_hourly_stats": {
			"route_id", "exposure_id", "listener_type", "hour",
			"requests", "bytes_in", "bytes_out",
			"status_2xx", "status_3xx", "status_4xx", "status_5xx",
			"ws_upgrades", "ws_bytes_in", "ws_bytes_out",
		},
		"inbound_tunnel_minute_stats": {
			"server_id", "proxy_name", "proxy_type", "minute",
			"conns", "bytes_in", "bytes_out",
		},
		"inbound_tunnel_hourly_stats": {
			"server_id", "proxy_name", "proxy_type", "hour",
			"conns", "bytes_in", "bytes_out",
		},
	}

	for table, wantCols := range expected {
		rows, err := db.ReadDB().Query(`PRAGMA table_info(` + table + `)`)
		if err != nil {
			t.Fatalf("PRAGMA table_info(%s): %v", table, err)
		}
		var gotCols []string
		for rows.Next() {
			var (
				cid     int
				name    string
				ctype   string
				notnull int
				dflt    sql.NullString
				pk      int
			)
			if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
				rows.Close()
				t.Fatalf("scan table_info(%s): %v", table, err)
			}
			gotCols = append(gotCols, name)
		}
		rows.Close()
		if !slices.Equal(gotCols, wantCols) {
			t.Fatalf("table %s columns = %v, want exact whitelist %v", table, gotCols, wantCols)
		}
	}
}

// TestSchemaV1ToV2UpgradePreservesExistingDataAndRejectsNewerSchema 验证 M7 D4（C3）：
// 1. 构造真实 v1 traffic.db 并写入出站数据后，以 v2 打开升级；
// 2. 升级后 PRAGMA user_version == 2，4 张入站表已创建，所有 v1 原有数据逐行不变；
// 3. 当数据库 user_version > CurrentSchemaVersion 时拒绝打开（模拟旧二进制打开新版库）。
func TestSchemaV1ToV2UpgradePreservesExistingDataAndRejectsNewerSchema(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "traffic-v1.db")

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	v1Init := []string{
		`CREATE TABLE traffic_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);`,
		`CREATE TABLE minute_stats (instance_id TEXT NOT NULL, minute TEXT NOT NULL, upload INTEGER DEFAULT 0, download INTEGER DEFAULT 0, connections INTEGER DEFAULT 0, PRIMARY KEY (instance_id, minute));`,
		`CREATE TABLE hourly_stats (instance_id TEXT NOT NULL, hour TEXT NOT NULL, upload INTEGER DEFAULT 0, download INTEGER DEFAULT 0, connections INTEGER DEFAULT 0, PRIMARY KEY (instance_id, hour));`,
		`CREATE TABLE domain_stats (instance_id TEXT NOT NULL, domain TEXT NOT NULL, ips TEXT, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, rules TEXT, chains TEXT, PRIMARY KEY (instance_id, domain));`,
		`INSERT INTO traffic_meta (key, value) VALUES ('origin', 'v1-sentinel');`,
		`INSERT INTO minute_stats (instance_id, minute, upload, download, connections) VALUES ('inst-1', '2026-12-12T10:00:00', 1234, 5678, 9);`,
		`INSERT INTO hourly_stats (instance_id, hour, upload, download, connections) VALUES ('inst-1', '2026-12-12T10:00:00', 1234, 5678, 9);`,
		`INSERT INTO domain_stats (instance_id, domain, ips, total_upload, total_download, total_connections, rules, chains) VALUES ('inst-1', 'example.com', '["198.51.100.1"]', 1234, 5678, 9, '["MATCH"]', '["DIRECT"]');`,
		`PRAGMA user_version = 1;`,
	}
	for _, stmt := range v1Init {
		if _, err := rawDB.Exec(stmt); err != nil {
			rawDB.Close()
			t.Fatalf("seed v1 stmt %q: %v", stmt, err)
		}
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close raw v1 db: %v", err)
	}

	db, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("upgrade v1 -> v2 failed: %v", err)
	}
	ver, err := db.SchemaVersion()
	if err != nil || ver != 2 {
		db.Close()
		t.Fatalf("upgraded schema version = %d (err=%v), want 2", ver, err)
	}

	var metaVal string
	if err := db.ReadDB().QueryRow(`SELECT value FROM traffic_meta WHERE key='origin'`).Scan(&metaVal); err != nil || metaVal != "v1-sentinel" {
		db.Close()
		t.Fatalf("v1 traffic_meta altered: %q err=%v", metaVal, err)
	}
	var up, down, conns int64
	if err := db.ReadDB().QueryRow(`SELECT upload, download, connections FROM minute_stats WHERE instance_id='inst-1' AND minute='2026-12-12T10:00:00'`).Scan(&up, &down, &conns); err != nil || up != 1234 || down != 5678 || conns != 9 {
		db.Close()
		t.Fatalf("v1 minute_stats altered: (%d,%d,%d) err=%v", up, down, conns, err)
	}
	var domUp, domDown, domConns int64
	var domIPs string
	if err := db.ReadDB().QueryRow(`SELECT ips, total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-1' AND domain='example.com'`).Scan(&domIPs, &domUp, &domDown, &domConns); err != nil || domIPs != `["198.51.100.1"]` || domUp != 1234 || domDown != 5678 || domConns != 9 {
		db.Close()
		t.Fatalf("v1 domain_stats altered: ips=%q (%d,%d,%d) err=%v", domIPs, domUp, domDown, domConns, err)
	}

	for _, tbl := range []string{"inbound_route_minute_stats", "inbound_route_hourly_stats", "inbound_tunnel_minute_stats", "inbound_tunnel_hourly_stats"} {
		var cnt int
		if err := db.ReadDB().QueryRow(`SELECT COUNT(*) FROM ` + tbl).Scan(&cnt); err != nil {
			db.Close()
			t.Fatalf("new v2 table %s missing after upgrade: %v", tbl, err)
		}
	}

	if _, err := db.WriteDB().Exec(`PRAGMA user_version = 3`); err != nil {
		db.Close()
		t.Fatalf("set user_version=3: %v", err)
	}
	_ = db.Close()

	if dbFuture, err := storage.Open(dbPath); err == nil {
		_ = dbFuture.Close()
		t.Fatalf("expected storage.Open to reject newer schema version 3")
	}
}
