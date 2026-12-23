package storage_test

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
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

	// 3. 验证 geoip_cache 读写和批量查询，且已退役的 asn_cache 不再存在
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
	var retiredName string
	if err := db.ReadDB().QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='asn_cache'`).Scan(&retiredName); err == nil {
		t.Fatalf("retired table asn_cache must NOT exist in traffic.db")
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

// TestSchemaV2InboundColumnWhitelist 验证：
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

// TestSchemaV1ToV2UpgradePreservesExistingDataAndRejectsNewerSchema 验证：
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
		t.Fatalf("upgrade v1 -> v%d failed: %v", storage.CurrentSchemaVersion, err)
	}
	ver, err := db.SchemaVersion()
	if err != nil || ver != storage.CurrentSchemaVersion {
		db.Close()
		t.Fatalf("upgraded schema version = %d (err=%v), want %d", ver, err, storage.CurrentSchemaVersion)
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

	futureVer := storage.CurrentSchemaVersion + 1
	if _, err := db.WriteDB().Exec(fmt.Sprintf(`PRAGMA user_version = %d`, futureVer)); err != nil {
		db.Close()
		t.Fatalf("set user_version=%d: %v", futureVer, err)
	}
	_ = db.Close()

	if dbFuture, err := storage.Open(dbPath); err == nil {
		_ = dbFuture.Close()
		t.Fatalf("expected storage.Open to reject newer schema version %d", futureVer)
	}
}

func TestTrafficDBIncrementalAutoVacuumAndOptimizedIndexes(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "traffic-opt.db")
	db, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("open traffic.db: %v", err)
	}
	defer db.Close()

	// 1. 新建数据库应开启 PRAGMA auto_vacuum = INCREMENTAL (2)。
	avMode, err := db.AutoVacuumMode()
	if err != nil {
		t.Fatalf("AutoVacuumMode: %v", err)
	}
	if avMode != 2 {
		t.Fatalf("expected auto_vacuum=2 (INCREMENTAL), got %d", avMode)
	}

	// 2. 检查所有显式二级索引集合：无冗余主键前缀索引，且包含 6 个前导时间保留索引。
	rows, err := db.ReadDB().Query(`SELECT name FROM sqlite_master WHERE type='index' AND sql IS NOT NULL`)
	if err != nil {
		t.Fatalf("query sqlite_master indexes: %v", err)
	}
	gotIdx := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		gotIdx[name] = true
	}
	rows.Close()

	for _, dropped := range []string{
		"idx_device_domain_source_ip",
		"idx_device_ip_source_ip",
		"idx_rule_chain_traffic",
		"idx_rule_domain_traffic",
		"idx_rule_ip_traffic",
		"idx_domain_stats_instance",
		"idx_ip_stats_instance",
		"idx_proxy_stats_instance",
		"idx_rule_stats_instance",
		"idx_rule_proxy_map",
		"idx_country_stats_instance",
		"idx_hourly_stats_instance",
		"idx_minute_stats_instance_minute",
		"idx_minute_dim_instance_minute",
		"idx_minute_dim_instance_minute_domain",
		"idx_minute_dim_instance_minute_ip",
		"idx_minute_dim_instance_minute_chain",
		"idx_minute_dim_instance_minute_rule",
		"idx_minute_dim_instance_minute_source",
		"idx_minute_country_instance_minute",
		"idx_hourly_dim_instance_hour",
		"idx_hourly_dim_instance_hour_domain",
		"idx_hourly_dim_instance_hour_ip",
		"idx_hourly_dim_instance_hour_chain",
		"idx_hourly_dim_instance_hour_rule",
		"idx_hourly_dim_instance_hour_source",
		"idx_hourly_country_instance_hour",
	} {
		if gotIdx[dropped] {
			t.Errorf("redundant PK-prefix index %q should have been dropped", dropped)
		}
	}

	for _, required := range []string{
		"idx_minute_stats_minute",
		"idx_minute_dim_minute",
		"idx_minute_country_minute",
		"idx_hourly_stats_hour",
		"idx_hourly_dim_hour",
		"idx_hourly_country_hour",
		"idx_domain_proxy_chain",
		"idx_ip_proxy_chain",
	} {
		if !gotIdx[required] {
			t.Errorf("required index %q missing from traffic.db", required)
		}
	}

	// 3. EXPLAIN QUERY PLAN 确认 retention 清理子查询走前导时间索引而非全表 SCAN。
	planCases := []struct {
		table   string
		timeCol string
		wantIdx string
	}{
		{"minute_stats", "minute", "idx_minute_stats_minute"},
		{"minute_dim_stats", "minute", "idx_minute_dim_minute"},
		{"minute_country_stats", "minute", "idx_minute_country_minute"},
		{"hourly_stats", "hour", "idx_hourly_stats_hour"},
		{"hourly_dim_stats", "hour", "idx_hourly_dim_hour"},
		{"hourly_country_stats", "hour", "idx_hourly_country_hour"},
	}
	for _, tc := range planCases {
		q := `EXPLAIN QUERY PLAN SELECT rowid FROM ` + tc.table + ` WHERE ` + tc.timeCol + ` < '2026-01-01T00:00:00' LIMIT 100`
		pr, err := db.ReadDB().Query(q)
		if err != nil {
			t.Fatalf("EXPLAIN %s: %v", tc.table, err)
		}
		var details []string
		for pr.Next() {
			var id, parent, notused int
			var detail string
			if err := pr.Scan(&id, &parent, &notused, &detail); err != nil {
				pr.Close()
				t.Fatal(err)
			}
			details = append(details, detail)
		}
		pr.Close()
		joined := strings.Join(details, " | ")
		if !strings.Contains(joined, tc.wantIdx) {
			t.Errorf("retention query on %s did not use %s: plan=%s", tc.table, tc.wantIdx, joined)
		}
	}
}

// TestSchemaV2ToV3UpgradeASNRetirementGraceAndGeoIPBatchPrune 验证：
//  1. 完整 v2 数据库升级到 v3 后：asn_cache 退役删除，仅对已有 geoip_cache 缺字段行回填非空 ASN/as_name，
//     不覆盖既有有效值、不刷新 queried_at、不为纯 ASN 行虚构 geoip_cache；
//  2. rule_proxy_map 新增 last_seen 并获得一次性迁移宽限；13 张累计表与 geoip_cache 保留旧合法时间语义
//     （兼容 SQLite 空格格式、RFC3339Nano、带时区偏移），NULL/空/损坏时间获得一次性宽限且重复打开不延长；
//  3. 迁移不顺便按年龄删行，全部累计与时序数值不变；
//  4. SaveGeoIPCacheBatch 单事务合并去重且不让旧批覆写较新有效值；PruneGeoIPCache 先清严格早于截止点的过期行，
//     再按 (queried_at ASC, ip ASC) 确定性淘汰超限条目；所有清理谓词均走对应索引而非全表 SCAN。
func TestSchemaV2ToV3UpgradeASNRetirementGraceAndGeoIPBatchPrune(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "traffic-v2-full.db")

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw v2 db: %v", err)
	}
	v2DDL := []string{
		`CREATE TABLE traffic_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);`,
		`CREATE TABLE domain_stats (instance_id TEXT NOT NULL, domain TEXT NOT NULL, ips TEXT, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, rules TEXT, chains TEXT, PRIMARY KEY (instance_id, domain));`,
		`CREATE TABLE ip_stats (instance_id TEXT NOT NULL, ip TEXT NOT NULL, domains TEXT, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, asn TEXT, geoip TEXT, chains TEXT, rules TEXT, PRIMARY KEY (instance_id, ip));`,
		`CREATE TABLE proxy_stats (instance_id TEXT NOT NULL, chain TEXT NOT NULL, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, PRIMARY KEY (instance_id, chain));`,
		`CREATE TABLE rule_stats (instance_id TEXT NOT NULL, rule TEXT NOT NULL, final_proxy TEXT, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, PRIMARY KEY (instance_id, rule));`,
		`CREATE TABLE rule_proxy_map (instance_id TEXT NOT NULL, rule TEXT NOT NULL, proxy TEXT NOT NULL, PRIMARY KEY (instance_id, rule, proxy));`,
		`CREATE TABLE asn_cache (ip TEXT PRIMARY KEY, asn TEXT, org TEXT, queried_at DATETIME DEFAULT CURRENT_TIMESTAMP);`,
		`CREATE TABLE geoip_cache (ip TEXT PRIMARY KEY, country TEXT, country_name TEXT, city TEXT, asn TEXT, as_name TEXT, as_domain TEXT, continent TEXT, continent_name TEXT, queried_at DATETIME DEFAULT CURRENT_TIMESTAMP);`,
		`CREATE TABLE country_stats (instance_id TEXT NOT NULL, country TEXT NOT NULL, country_name TEXT, continent TEXT, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, PRIMARY KEY (instance_id, country));`,
		`CREATE TABLE device_stats (instance_id TEXT NOT NULL, source_ip TEXT NOT NULL, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, PRIMARY KEY (instance_id, source_ip));`,
		`CREATE TABLE device_domain_stats (instance_id TEXT NOT NULL, source_ip TEXT NOT NULL, domain TEXT NOT NULL, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, PRIMARY KEY (instance_id, source_ip, domain));`,
		`CREATE TABLE device_ip_stats (instance_id TEXT NOT NULL, source_ip TEXT NOT NULL, ip TEXT NOT NULL, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, PRIMARY KEY (instance_id, source_ip, ip));`,
		`CREATE TABLE hourly_stats (instance_id TEXT NOT NULL, hour TEXT NOT NULL, upload INTEGER DEFAULT 0, download INTEGER DEFAULT 0, connections INTEGER DEFAULT 0, PRIMARY KEY (instance_id, hour));`,
		`CREATE TABLE minute_stats (instance_id TEXT NOT NULL, minute TEXT NOT NULL, upload INTEGER DEFAULT 0, download INTEGER DEFAULT 0, connections INTEGER DEFAULT 0, PRIMARY KEY (instance_id, minute));`,
		`CREATE TABLE minute_dim_stats (instance_id TEXT NOT NULL, minute TEXT NOT NULL, domain TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', source_ip TEXT NOT NULL DEFAULT '', chain TEXT NOT NULL, rule TEXT NOT NULL, upload INTEGER DEFAULT 0, download INTEGER DEFAULT 0, connections INTEGER DEFAULT 0, PRIMARY KEY (instance_id, minute, domain, ip, source_ip, chain, rule));`,
		`CREATE TABLE minute_country_stats (instance_id TEXT NOT NULL, minute TEXT NOT NULL, country TEXT NOT NULL, country_name TEXT, continent TEXT, upload INTEGER DEFAULT 0, download INTEGER DEFAULT 0, connections INTEGER DEFAULT 0, PRIMARY KEY (instance_id, minute, country));`,
		`CREATE TABLE hourly_dim_stats (instance_id TEXT NOT NULL, hour TEXT NOT NULL, domain TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', source_ip TEXT NOT NULL DEFAULT '', chain TEXT NOT NULL, rule TEXT NOT NULL, upload INTEGER DEFAULT 0, download INTEGER DEFAULT 0, connections INTEGER DEFAULT 0, PRIMARY KEY (instance_id, hour, domain, ip, source_ip, chain, rule));`,
		`CREATE TABLE hourly_country_stats (instance_id TEXT NOT NULL, hour TEXT NOT NULL, country TEXT NOT NULL, country_name TEXT, continent TEXT, upload INTEGER DEFAULT 0, download INTEGER DEFAULT 0, connections INTEGER DEFAULT 0, PRIMARY KEY (instance_id, hour, country));`,
		`CREATE TABLE domain_proxy_stats (instance_id TEXT NOT NULL, domain TEXT NOT NULL, chain TEXT NOT NULL, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, PRIMARY KEY (instance_id, domain, chain));`,
		`CREATE TABLE ip_proxy_stats (instance_id TEXT NOT NULL, ip TEXT NOT NULL, chain TEXT NOT NULL, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, domains TEXT, PRIMARY KEY (instance_id, ip, chain));`,
		`CREATE TABLE rule_chain_traffic (instance_id TEXT NOT NULL, rule TEXT NOT NULL, chain TEXT NOT NULL, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, PRIMARY KEY (instance_id, rule, chain));`,
		`CREATE TABLE rule_domain_traffic (instance_id TEXT NOT NULL, rule TEXT NOT NULL, domain TEXT NOT NULL, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, PRIMARY KEY (instance_id, rule, domain));`,
		`CREATE TABLE rule_ip_traffic (instance_id TEXT NOT NULL, rule TEXT NOT NULL, ip TEXT NOT NULL, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, PRIMARY KEY (instance_id, rule, ip));`,
		`CREATE TABLE inbound_route_minute_stats (route_id TEXT NOT NULL, exposure_id TEXT NOT NULL, listener_type TEXT NOT NULL, minute TEXT NOT NULL, requests INTEGER NOT NULL DEFAULT 0, bytes_in INTEGER NOT NULL DEFAULT 0, bytes_out INTEGER NOT NULL DEFAULT 0, status_2xx INTEGER NOT NULL DEFAULT 0, status_3xx INTEGER NOT NULL DEFAULT 0, status_4xx INTEGER NOT NULL DEFAULT 0, status_5xx INTEGER NOT NULL DEFAULT 0, ws_upgrades INTEGER NOT NULL DEFAULT 0, ws_bytes_in INTEGER NOT NULL DEFAULT 0, ws_bytes_out INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (route_id, exposure_id, listener_type, minute));`,
		`CREATE TABLE inbound_route_hourly_stats (route_id TEXT NOT NULL, exposure_id TEXT NOT NULL, listener_type TEXT NOT NULL, hour TEXT NOT NULL, requests INTEGER NOT NULL DEFAULT 0, bytes_in INTEGER NOT NULL DEFAULT 0, bytes_out INTEGER NOT NULL DEFAULT 0, status_2xx INTEGER NOT NULL DEFAULT 0, status_3xx INTEGER NOT NULL DEFAULT 0, status_4xx INTEGER NOT NULL DEFAULT 0, status_5xx INTEGER NOT NULL DEFAULT 0, ws_upgrades INTEGER NOT NULL DEFAULT 0, ws_bytes_in INTEGER NOT NULL DEFAULT 0, ws_bytes_out INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (route_id, exposure_id, listener_type, hour));`,
		`CREATE TABLE inbound_tunnel_minute_stats (server_id TEXT NOT NULL, proxy_name TEXT NOT NULL, proxy_type TEXT NOT NULL, minute TEXT NOT NULL, conns INTEGER NOT NULL DEFAULT 0, bytes_in INTEGER NOT NULL DEFAULT 0, bytes_out INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (server_id, proxy_name, proxy_type, minute));`,
		`CREATE TABLE inbound_tunnel_hourly_stats (server_id TEXT NOT NULL, proxy_name TEXT NOT NULL, proxy_type TEXT NOT NULL, hour TEXT NOT NULL, conns INTEGER NOT NULL DEFAULT 0, bytes_in INTEGER NOT NULL DEFAULT 0, bytes_out INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (server_id, proxy_name, proxy_type, hour));`,

		// 种子数据：包含混合时间格式、极旧时间（迁移期间不应被删除）、NULL、空串、损坏时间及 3 种 asn_cache 情况
		`INSERT INTO traffic_meta VALUES ('sentinel', 'keep-me');`,
		`INSERT INTO minute_stats VALUES ('inst-1', '2025-01-01T00:00:00', 111, 222, 3);`,
		`INSERT INTO hourly_stats VALUES ('inst-1', '2025-01-01T00:00:00', 333, 444, 5);`,
		`INSERT INTO domain_stats VALUES ('inst-1', 'space.example.com', '192.0.2.1', 100, 200, 2, '2025-02-01 12:30:45', 'Proxy', 'NodeA > Proxy');`,
		`INSERT INTO domain_stats VALUES ('inst-1', 'tz.example.com', '192.0.2.2', 10, 20, 1, '2026-06-01T20:30:45+08:00', 'Proxy', 'NodeA > Proxy');`,
		`INSERT INTO domain_stats VALUES ('inst-1', 'null.example.com', '192.0.2.3', 5, 6, 1, NULL, 'Proxy', 'NodeA > Proxy');`,
		`INSERT INTO domain_stats VALUES ('inst-1', 'corrupt.example.com', '192.0.2.4', 7, 8, 1, 'corrupt-ts', 'Proxy', 'NodeA > Proxy');`,
		`INSERT INTO country_stats VALUES ('inst-1', 'US', 'United States', 'NA', 1000, 2000, 10, '2025-03-04 05:06:07');`,
		`INSERT INTO rule_proxy_map VALUES ('inst-1', 'Proxy', 'NodeA'), ('inst-1', 'Proxy', 'NodeB');`,
		// GeoIP 情况 1：缺 asn/as_name，由 asn_cache 回填，queried_at 保持不变（规整为规范 UTC）
		`INSERT INTO geoip_cache VALUES ('192.0.2.10', 'US', 'United States', 'Austin', '', '', '', 'NA', 'North America', '2026-05-01 08:00:00');`,
		`INSERT INTO asn_cache VALUES ('192.0.2.10', 'AS64510', 'Backfilled Org', '2026-06-01 09:00:00');`,
		// GeoIP 情况 2：已有有效 asn/as_name，绝不被 asn_cache 覆盖，queried_at 不刷新
		`INSERT INTO geoip_cache VALUES ('192.0.2.20', 'JP', 'Japan', 'Tokyo', 'AS64520', 'Existing Org', 'existing.example.com', 'AS', 'Asia', '2026-05-02T08:00:00+08:00');`,
		`INSERT INTO asn_cache VALUES ('192.0.2.20', 'AS64999', 'Stale ASN Org', '2026-06-02 09:00:00');`,
		// GeoIP 情况 3：纯 ASN 行（无 geoip_cache 行），不得虚构 geoip_cache 记录
		`INSERT INTO asn_cache VALUES ('192.0.2.30', 'AS64530', 'ASN Only Org', '2026-06-03 09:00:00');`,
		`PRAGMA user_version = 2;`,
	}
	for _, stmt := range v2DDL {
		if _, err := rawDB.Exec(stmt); err != nil {
			rawDB.Close()
			t.Fatalf("seed v2 stmt %q: %v", stmt, err)
		}
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}

	migTime := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	wantGrace := normalize.FormatCanonicalUTC(migTime)

	db, err := storage.OpenWithClock(dbPath, func() time.Time { return migTime })
	if err != nil {
		t.Fatalf("upgrade v2 -> v3 failed: %v", err)
	}
	ver, err := db.SchemaVersion()
	if err != nil || ver != storage.CurrentSchemaVersion {
		db.Close()
		t.Fatalf("schema version = %d (err=%v), want %d", ver, err, storage.CurrentSchemaVersion)
	}

	// 1. asn_cache 已退役；geoip_cache 精确回填缺字段且不覆盖已有值、不刷新 queried_at、不虚构纯 ASN 行
	var asnTbl string
	if err := db.ReadDB().QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='asn_cache'`).Scan(&asnTbl); err == nil {
		db.Close()
		t.Fatal("asn_cache must be dropped in v3")
	}
	var geoCount int
	if err := db.ReadDB().QueryRow(`SELECT COUNT(*) FROM geoip_cache`).Scan(&geoCount); err != nil || geoCount != 2 {
		db.Close()
		t.Fatalf("expected exactly 2 geoip_cache rows (no fabricated ASN-only row), got %d (err=%v)", geoCount, err)
	}
	var asn1, org1, q1 string
	if err := db.ReadDB().QueryRow(`SELECT asn, as_name, CAST(queried_at AS TEXT) FROM geoip_cache WHERE ip='192.0.2.10'`).Scan(&asn1, &org1, &q1); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if asn1 != "AS64510" || org1 != "Backfilled Org" || q1 != "2026-05-01T08:00:00.000000000Z" {
		db.Close()
		t.Fatalf("unexpected backfilled geoip row: asn=%q org=%q queried_at=%q", asn1, org1, q1)
	}
	var asn2, org2, q2 string
	if err := db.ReadDB().QueryRow(`SELECT asn, as_name, CAST(queried_at AS TEXT) FROM geoip_cache WHERE ip='192.0.2.20'`).Scan(&asn2, &org2, &q2); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if asn2 != "AS64520" || org2 != "Existing Org" || q2 != "2026-05-02T00:00:00.000000000Z" {
		db.Close()
		t.Fatalf("existing geoip row was altered: asn=%q org=%q queried_at=%q", asn2, org2, q2)
	}

	// 2. 验证混合时间规整语义、极旧行未被迁移删除、NULL/损坏/rule_proxy_map 获得一次性宽限
	wantDomTS := map[string]string{
		"space.example.com":   "2025-02-01T12:30:45.000000000Z",
		"tz.example.com":      "2026-06-01T12:30:45.000000000Z",
		"null.example.com":    wantGrace,
		"corrupt.example.com": wantGrace,
	}
	for dom, want := range wantDomTS {
		var got string
		if err := db.ReadDB().QueryRow(`SELECT CAST(last_seen AS TEXT) FROM domain_stats WHERE instance_id='inst-1' AND domain=?`, dom).Scan(&got); err != nil {
			db.Close()
			t.Fatalf("query domain_stats %s: %v", dom, err)
		}
		if got != want {
			db.Close()
			t.Fatalf("domain %s last_seen = %q, want %q", dom, got, want)
		}
	}
	var countryTS string
	if err := db.ReadDB().QueryRow(`SELECT CAST(last_seen AS TEXT) FROM country_stats WHERE instance_id='inst-1' AND country='US'`).Scan(&countryTS); err != nil || countryTS != "2025-03-04T05:06:07.000000000Z" {
		db.Close()
		t.Fatalf("country_stats last_seen = %q (err=%v)", countryTS, err)
	}
	for _, proxy := range []string{"NodeA", "NodeB"} {
		var rpmTS string
		if err := db.ReadDB().QueryRow(`SELECT CAST(last_seen AS TEXT) FROM rule_proxy_map WHERE instance_id='inst-1' AND rule='Proxy' AND proxy=?`, proxy).Scan(&rpmTS); err != nil || rpmTS != wantGrace {
			db.Close()
			t.Fatalf("rule_proxy_map %s last_seen = %q (err=%v), want grace %q", proxy, rpmTS, err, wantGrace)
		}
	}
	// 验证累计/时序数值丝毫未变
	var mUp, hUp, dUp int64
	_ = db.ReadDB().QueryRow(`SELECT upload FROM minute_stats WHERE instance_id='inst-1'`).Scan(&mUp)
	_ = db.ReadDB().QueryRow(`SELECT upload FROM hourly_stats WHERE instance_id='inst-1'`).Scan(&hUp)
	_ = db.ReadDB().QueryRow(`SELECT total_upload FROM domain_stats WHERE instance_id='inst-1' AND domain='space.example.com'`).Scan(&dUp)
	if mUp != 111 || hUp != 333 || dUp != 100 {
		db.Close()
		t.Fatalf("traffic totals changed across v3 migration: minute=%d hourly=%d domain=%d", mUp, hUp, dUp)
	}

	// 3. 20 天后重复打开不得延长首次迁移赋予的宽限时间
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopenTime := migTime.AddDate(0, 0, 20)
	db2, err := storage.OpenWithClock(dbPath, func() time.Time { return reopenTime })
	if err != nil {
		t.Fatalf("reopen v3 db failed: %v", err)
	}
	defer db2.Close()

	var afterReopenGrace string
	if err := db2.ReadDB().QueryRow(`SELECT CAST(last_seen AS TEXT) FROM rule_proxy_map WHERE instance_id='inst-1' AND rule='Proxy' AND proxy='NodeA'`).Scan(&afterReopenGrace); err != nil {
		t.Fatal(err)
	}
	if afterReopenGrace != wantGrace {
		t.Fatalf("reopen extended grace timestamp! got %q, want original %q", afterReopenGrace, wantGrace)
	}

	// 4. 验证全部 14 张累计/关系表及 geoip_cache 清理查询计划走索引而非全表 SCAN
	for _, tbl := range storage.CumulativeRetentionTables {
		wantIdx := "idx_" + tbl + "_last_seen"
		q := fmt.Sprintf(`EXPLAIN QUERY PLAN SELECT rowid FROM %s WHERE last_seen >= '%s' AND last_seen < '2026-09-01T00:00:00.000000000Z' AND LENGTH(last_seen) = 30 AND SUBSTR(last_seen, 11, 1) = 'T' AND SUBSTR(last_seen, 20, 1) = '.' AND SUBSTR(last_seen, 30, 1) = 'Z' LIMIT 5000`, tbl, normalize.CanonicalUTCMin)
		plan := explainQueryPlan(t, db2.ReadDB(), q)
		if !strings.Contains(plan, wantIdx) || strings.Contains(plan, "SCAN "+tbl) {
			t.Errorf("cumulative retention query on %s must use %s without table scan: %s", tbl, wantIdx, plan)
		}
	}
	geoAgePlan := explainQueryPlan(t, db2.ReadDB(), fmt.Sprintf(`EXPLAIN QUERY PLAN SELECT rowid FROM geoip_cache WHERE queried_at >= '%s' AND queried_at < '2026-09-01T00:00:00.000000000Z' AND LENGTH(queried_at) = 30 AND SUBSTR(queried_at, 11, 1) = 'T' AND SUBSTR(queried_at, 20, 1) = '.' AND SUBSTR(queried_at, 30, 1) = 'Z' LIMIT 5000`, normalize.CanonicalUTCMin))
	if !strings.Contains(geoAgePlan, "idx_geoip_cache_queried_at") {
		t.Errorf("geoip_cache age prune query must use idx_geoip_cache_queried_at: %s", geoAgePlan)
	}
	geoCapPlan := explainQueryPlan(t, db2.ReadDB(), `EXPLAIN QUERY PLAN SELECT rowid FROM geoip_cache ORDER BY queried_at ASC, ip ASC LIMIT 100`)
	if !strings.Contains(geoCapPlan, "idx_geoip_cache_queried_at") || strings.Contains(geoCapPlan, "TEMP B-TREE") {
		t.Errorf("geoip_cache cap eviction query must use covering index without TEMP B-TREE: %s", geoCapPlan)
	}

	// 5. 验证 SaveGeoIPCacheBatch 合并去重 + 迟到旧批不覆盖较新结果 + PruneGeoIPCache 过期优先与确定性平手淘汰
	tNew := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	tOld := tNew.Add(-40 * 24 * time.Hour)
	tCutoff := tNew.Add(-30 * 24 * time.Hour)
	if err := db2.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
		{IP: "198.51.100.1", Location: &geoip.Location{Country: "US", City: "OldCity"}, QueriedAt: tNew.Add(-time.Hour)},
		{IP: "198.51.100.1", Location: &geoip.Location{Country: "US", City: "NewCity"}, QueriedAt: tNew},
		{IP: "198.51.100.2", Location: &geoip.Location{Country: "DE", City: "Expired"}, QueriedAt: tOld},
		{IP: "198.51.100.3", Location: &geoip.Location{Country: "GB", City: "Boundary"}, QueriedAt: tCutoff},
		{IP: "198.51.100.4", Location: &geoip.Location{Country: "FR", City: "TieB"}, QueriedAt: tCutoff.Add(time.Hour)},
		{IP: "198.51.100.5", Location: &geoip.Location{Country: "FR", City: "TieA"}, QueriedAt: tCutoff.Add(time.Hour)},
	}); err != nil {
		t.Fatalf("SaveGeoIPCacheBatch: %v", err)
	}
	// 迟到的旧批次不得覆写 198.51.100.1 的较新结果
	if err := db2.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
		{IP: "198.51.100.1", Location: &geoip.Location{Country: "XX", City: "StaleOverwrite"}, QueriedAt: tNew.Add(-10 * time.Minute)},
	}); err != nil {
		t.Fatalf("SaveGeoIPCacheBatch stale: %v", err)
	}
	got1, err := db2.GetGeoIPCache(ctx, "198.51.100.1")
	if err != nil || got1 == nil || got1.City != "NewCity" {
		t.Fatalf("stale batch overwrote newer geoip entry! got=%+v err=%v", got1, err)
	}

	// 当前 geoip_cache 有 7 行：2 行 2026-05-01/02 + 198.51.100.2 (40d old) 共 3 行严格早于 tCutoff；
	// 198.51.100.3 (正好在 tCutoff)、198.51.100.4 & .5 (同时间 tCutoff+1h)、198.51.100.1 (tNew) 共 4 行未过期。
	// 设置 maxEntries=2：先清 3 条过期，再按 (queried_at ASC, ip ASC) 淘汰 198.51.100.3（最早）和 198.51.100.4（平手 ip 更小），保留 .5 和 .1！
	expDel, evictDel, err := db2.PruneGeoIPCache(ctx, tCutoff, 2)
	if err != nil {
		t.Fatalf("PruneGeoIPCache: %v", err)
	}
	if expDel != 3 || evictDel != 2 {
		t.Fatalf("PruneGeoIPCache = (expired=%d, evicted=%d), want (3, 2)", expDel, evictDel)
	}
	rem, err := db2.GetGeoIPCacheBatch(ctx, []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rem) != 2 || rem["198.51.100.1"] == nil || rem["198.51.100.5"] == nil {
		t.Fatalf("unexpected remaining geoip_cache entries after prune: %+v", rem)
	}
}

func explainQueryPlan(t *testing.T, db *sql.DB, query string) string {
	t.Helper()
	rows, err := db.Query(query)
	if err != nil {
		t.Fatalf("EXPLAIN %q: %v", query, err)
	}
	defer rows.Close()
	var parts []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		parts = append(parts, detail)
	}
	return strings.Join(parts, " | ")
}

// TestMigrateV3LegacyGoTimeStringAndMultiPageKeysetRollback 验证：
//  1. 模拟旧版导入器按 any 扫描 DATETIME 回绑产生的 Go time.Time.String() 文本（含非 UTC 偏移、小数、UTC），
//     升级 v3 后必须保留真实历史年龄，不得误走宽限时间；仅 NULL/空/损坏行获得一次性升级宽限；
//  2. 多页（4500 行、跨越 2000 行 keyset 页边界且含删除导致的 rowid 空洞）按 keyset 游标全量规整无遗漏，
//     且查询计划走 INTEGER PRIMARY KEY (rowid>?) 而非 OFFSET 或全表扫描；
//  3. 迁移中后段（第 3 页）触发写故障时，单事务整库回滚（user_version 保持 2、asn_cache 仍在、前两页未半提交），
//     移除故障后重新打开可 cleanly 重试并全部规整成功。
func TestMigrateV3LegacyGoTimeStringAndMultiPageKeysetRollback(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy-v2-multipage.db")
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}

	// 构造真实 v2 结构（含 DATETIME 列与旧版 asn_cache）
	for _, stmt := range []string{
		`PRAGMA journal_mode=WAL;`,
		`CREATE TABLE domain_stats (instance_id TEXT NOT NULL, domain TEXT NOT NULL, ips TEXT, total_upload INTEGER DEFAULT 0, total_download INTEGER DEFAULT 0, total_connections INTEGER DEFAULT 0, last_seen DATETIME, rules TEXT, chains TEXT, PRIMARY KEY (instance_id, domain));`,
		`CREATE TABLE geoip_cache (ip TEXT PRIMARY KEY, country TEXT, country_name TEXT, city TEXT, asn TEXT, as_name TEXT, as_domain TEXT, continent TEXT, continent_name TEXT, queried_at DATETIME DEFAULT CURRENT_TIMESTAMP);`,
		`CREATE TABLE asn_cache (ip TEXT PRIMARY KEY, asn TEXT, org TEXT, queried_at DATETIME DEFAULT CURRENT_TIMESTAMP);`,
		`CREATE TABLE rule_proxy_map (instance_id TEXT NOT NULL, rule TEXT NOT NULL, proxy TEXT NOT NULL, PRIMARY KEY (instance_id, rule, proxy));`,
		`PRAGMA user_version = 2;`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			raw.Close()
			t.Fatalf("seed v2 schema %q: %v", stmt, err)
		}
	}

	// 写入 4500 行跨越 3 个 keyset 页（pageSize=2000），混入多种旧时间格式（含 Go time.Time.String()、非 UTC 偏移、小数、NULL、损坏）
	tx, err := raw.Begin()
	if err != nil {
		raw.Close()
		t.Fatal(err)
	}
	ins, err := tx.Prepare(`INSERT INTO domain_stats (instance_id, domain, ips, total_upload, total_download, total_connections, last_seen, rules, chains) VALUES ('inst-1', ?, '203.0.113.1', 10, 20, 1, ?, 'DIRECT', 'DIRECT')`)
	if err != nil {
		raw.Close()
		t.Fatal(err)
	}
	for i := 1; i <= 4500; i++ {
		var rawTS any
		switch i {
		case 1:
			rawTS = "2024-01-01 00:00:00 +0000 UTC"
		case 2:
			rawTS = "2024-06-15 08:30:00.25 +0800 CST"
		case 2000:
			rawTS = "2024-07-01 12:00:00.5 +0000 +0000"
		case 2001:
			rawTS = "2024-07-02T20:00:00+08:00"
		case 4000:
			rawTS = "2024-08-01 00:00:00"
		case 4001:
			rawTS = nil
		case 4500:
			rawTS = "corrupt-ts-value"
		default:
			rawTS = "2024-03-10 00:00:00 +0000 UTC"
		}
		if _, err := ins.Exec(fmt.Sprintf("d%05d.example.com", i), rawTS); err != nil {
			raw.Close()
			t.Fatalf("insert row %d: %v", i, err)
		}
	}
	_ = ins.Close()
	// 在页边界制造 rowid 空洞（删除 rowid=1999 与 3999），验证 keyset 游标对稀疏 rowid 同样不漏行。
	if _, err := tx.Exec(`DELETE FROM domain_stats WHERE domain IN ('d01999.example.com', 'd03999.example.com')`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO geoip_cache VALUES ('203.0.113.9', 'US', 'United States', 'Austin', '', '', '', 'NA', 'North America', '2024-01-01 00:00:00 +0000 UTC')`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO asn_cache VALUES ('203.0.113.9', 'AS64599', 'Legacy Org', '2024-01-01 00:00:00 +0000 UTC')`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO rule_proxy_map VALUES ('inst-1', 'Proxy', 'NodeA')`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	// 安装第 3 页（rowid > 4100）故障触发器，强制中后段失败以验证单事务整库回滚。
	if _, err := tx.Exec(`CREATE TRIGGER fail_late_v3_page BEFORE UPDATE ON domain_stats WHEN NEW.rowid > 4100 BEGIN SELECT RAISE(ABORT, 'injected mid-migration fault'); END;`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	_ = raw.Close()

	migNow := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	wantGrace := normalize.FormatCanonicalUTC(migNow)

	// 1. 首次打开因第 3 页故障失败：必须整事务回滚，不留半个 v3 状态。
	if failedDB, openErr := storage.OpenWithClock(dbPath, func() time.Time { return migNow }); openErr == nil {
		_ = failedDB.Close()
		t.Fatal("expected v3 migration to fail on injected page-3 trigger")
	}

	checkRaw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var uv int
	if err := checkRaw.QueryRow(`PRAGMA user_version`).Scan(&uv); err != nil || uv != 2 {
		checkRaw.Close()
		t.Fatalf("failed v3 migration did not keep user_version=2: got %d err=%v", uv, err)
	}
	var asnExists string
	if err := checkRaw.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='asn_cache'`).Scan(&asnExists); err != nil || asnExists != "asn_cache" {
		checkRaw.Close()
		t.Fatalf("failed v3 migration dropped asn_cache before rollback: got %q err=%v", asnExists, err)
	}
	var page1TS string
	if err := checkRaw.QueryRow(`SELECT CAST(last_seen AS TEXT) FROM domain_stats WHERE domain='d00001.example.com'`).Scan(&page1TS); err != nil || page1TS != "2024-01-01 00:00:00 +0000 UTC" {
		checkRaw.Close()
		t.Fatalf("page-1 update leaked past failed v3 transaction rollback: got %q err=%v", page1TS, err)
	}
	// 移除故障触发器后重试打开。
	if _, err := checkRaw.Exec(`DROP TRIGGER fail_late_v3_page`); err != nil {
		checkRaw.Close()
		t.Fatal(err)
	}
	_ = checkRaw.Close()

	// 2. 重试升级必须单事务完整通过。
	db, err := storage.OpenWithClock(dbPath, func() time.Time { return migNow })
	if err != nil {
		t.Fatalf("retry OpenWithClock failed: %v", err)
	}
	defer db.Close()

	if ver, err := db.SchemaVersion(); err != nil || ver != storage.CurrentSchemaVersion {
		t.Fatalf("expected schema version %d after retry, got %d (err=%v)", storage.CurrentSchemaVersion, ver, err)
	}

	// 验证全部 4498 行均已规整为 30 字节规范 UTC（无任何页边界漏行）。
	var nonCanonical int
	if err := db.ReadDB().QueryRow(`
		SELECT COUNT(*) FROM domain_stats
		WHERE last_seen IS NULL
		   OR LENGTH(CAST(last_seen AS TEXT)) != 30
		   OR SUBSTR(CAST(last_seen AS TEXT), 11, 1) != 'T'
		   OR SUBSTR(CAST(last_seen AS TEXT), 20, 1) != '.'
		   OR SUBSTR(CAST(last_seen AS TEXT), 30, 1) != 'Z'
	`).Scan(&nonCanonical); err != nil || nonCanonical != 0 {
		t.Fatalf("expected 0 non-canonical rows across all 3 keyset pages, got %d (err=%v)", nonCanonical, err)
	}

	wantDomains := map[string]string{
		"d00001.example.com": "2024-01-01T00:00:00.000000000Z",
		"d00002.example.com": "2024-06-15T00:30:00.250000000Z",
		"d02000.example.com": "2024-07-01T12:00:00.500000000Z",
		"d02001.example.com": "2024-07-02T12:00:00.000000000Z",
		"d04000.example.com": "2024-08-01T00:00:00.000000000Z",
		"d04001.example.com": wantGrace,
		"d04500.example.com": wantGrace,
	}
	for dom, want := range wantDomains {
		var got string
		if err := db.ReadDB().QueryRow(`SELECT CAST(last_seen AS TEXT) FROM domain_stats WHERE domain=?`, dom).Scan(&got); err != nil {
			t.Fatalf("read %s: %v", dom, err)
		}
		if got != want {
			t.Fatalf("domain %s last_seen = %q, want %q", dom, got, want)
		}
	}

	var geoQ, geoASN string
	if err := db.ReadDB().QueryRow(`SELECT CAST(queried_at AS TEXT), asn FROM geoip_cache WHERE ip='203.0.113.9'`).Scan(&geoQ, &geoASN); err != nil {
		t.Fatalf("read geoip_cache: %v", err)
	}
	if geoQ != "2024-01-01T00:00:00.000000000Z" || geoASN != "AS64599" {
		t.Fatalf("geoip_cache legacy Go time string + ASN backfill mismatch: queried_at=%q asn=%q", geoQ, geoASN)
	}

	// 验证 keyset 分页查询走 INTEGER PRIMARY KEY 索引而非全表扫描。
	keysetPlan := explainQueryPlan(t, db.ReadDB(), `EXPLAIN QUERY PLAN SELECT rowid, CAST(last_seen AS TEXT) FROM domain_stats WHERE rowid > 2000 ORDER BY rowid ASC LIMIT 2000`)
	if !strings.Contains(keysetPlan, "INTEGER PRIMARY KEY") || strings.Contains(keysetPlan, "TEMP B-TREE") {
		t.Fatalf("keyset migration query must seek INTEGER PRIMARY KEY without temp sort: %s", keysetPlan)
	}
}

// TestSchemaV3ToV4DropsRedundantDimIndexesAndReclaimsSpace 验证老库从 v3 升级到 v4 时：
//  1. 8 个被联合主键前缀覆盖的 minute_dim_stats / hourly_dim_stats 冗余二级索引全部删除；
//  2. 前导时间索引与表内全部流量行完好保留；
//  3. 维度范围查询走主键索引且在 INCREMENTAL auto_vacuum 模式下空闲页得到回收。
func TestSchemaV3ToV4DropsRedundantDimIndexesAndReclaimsSpace(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "traffic-v3.db")

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw v3 db: %v", err)
	}
	setup := []string{
		`PRAGMA auto_vacuum = INCREMENTAL;`,
		`PRAGMA journal_mode = WAL;`,
		`CREATE TABLE minute_dim_stats (instance_id TEXT NOT NULL, minute TEXT NOT NULL, domain TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', source_ip TEXT NOT NULL DEFAULT '', chain TEXT NOT NULL, rule TEXT NOT NULL, upload INTEGER DEFAULT 0, download INTEGER DEFAULT 0, connections INTEGER DEFAULT 0, PRIMARY KEY (instance_id, minute, domain, ip, source_ip, chain, rule));`,
		`CREATE TABLE hourly_dim_stats (instance_id TEXT NOT NULL, hour TEXT NOT NULL, domain TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', source_ip TEXT NOT NULL DEFAULT '', chain TEXT NOT NULL, rule TEXT NOT NULL, upload INTEGER DEFAULT 0, download INTEGER DEFAULT 0, connections INTEGER DEFAULT 0, PRIMARY KEY (instance_id, hour, domain, ip, source_ip, chain, rule));`,
		`CREATE INDEX idx_minute_dim_minute ON minute_dim_stats(minute);`,
		`CREATE INDEX idx_hourly_dim_hour ON hourly_dim_stats(hour);`,
		`CREATE INDEX idx_minute_dim_instance_minute_ip ON minute_dim_stats(instance_id, minute, ip);`,
		`CREATE INDEX idx_minute_dim_instance_minute_chain ON minute_dim_stats(instance_id, minute, chain);`,
		`CREATE INDEX idx_minute_dim_instance_minute_rule ON minute_dim_stats(instance_id, minute, rule);`,
		`CREATE INDEX idx_minute_dim_instance_minute_source ON minute_dim_stats(instance_id, minute, source_ip);`,
		`CREATE INDEX idx_hourly_dim_instance_hour_ip ON hourly_dim_stats(instance_id, hour, ip);`,
		`CREATE INDEX idx_hourly_dim_instance_hour_chain ON hourly_dim_stats(instance_id, hour, chain);`,
		`CREATE INDEX idx_hourly_dim_instance_hour_rule ON hourly_dim_stats(instance_id, hour, rule);`,
		`CREATE INDEX idx_hourly_dim_instance_hour_source ON hourly_dim_stats(instance_id, hour, source_ip);`,
		`PRAGMA user_version = 3;`,
	}
	for _, stmt := range setup {
		if _, err := rawDB.Exec(stmt); err != nil {
			rawDB.Close()
			t.Fatalf("exec %q: %v", stmt, err)
		}
	}
	for i := 0; i < 400; i++ {
		if _, err := rawDB.Exec(
			`INSERT INTO minute_dim_stats VALUES ('inst-1', '2026-12-20T10:00:00', ?, ?, '192.168.1.10', 'PROXY', 'Rule', 100, 200, 1)`,
			fmt.Sprintf("d%03d.example.com", i),
			fmt.Sprintf("198.51.100.%d", i%250),
		); err != nil {
			rawDB.Close()
			t.Fatal(err)
		}
	}
	_ = rawDB.Close()

	db, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("open upgraded v4 db: %v", err)
	}
	defer db.Close()

	ver, err := db.SchemaVersion()
	if err != nil || ver != storage.CurrentSchemaVersion {
		t.Fatalf("schema version = %d (err=%v), want %d", ver, err, storage.CurrentSchemaVersion)
	}

	var cnt int
	if err := db.ReadDB().QueryRow(`SELECT COUNT(*) FROM minute_dim_stats`).Scan(&cnt); err != nil || cnt != 400 {
		t.Fatalf("minute_dim_stats count = %d (err=%v), want 400", cnt, err)
	}

	for _, dropped := range []string{
		"idx_minute_dim_instance_minute_ip",
		"idx_minute_dim_instance_minute_chain",
		"idx_minute_dim_instance_minute_rule",
		"idx_minute_dim_instance_minute_source",
		"idx_hourly_dim_instance_hour_ip",
		"idx_hourly_dim_instance_hour_chain",
		"idx_hourly_dim_instance_hour_rule",
		"idx_hourly_dim_instance_hour_source",
	} {
		var name string
		err := db.ReadDB().QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name=?`, dropped).Scan(&name)
		if err != sql.ErrNoRows {
			t.Fatalf("expected redundant index %q to be dropped, got name=%q err=%v", dropped, name, err)
		}
	}

	var freelist int
	if err := db.ReadDB().QueryRow(`PRAGMA freelist_count`).Scan(&freelist); err != nil {
		t.Fatalf("read freelist_count: %v", err)
	}
	if freelist != 0 {
		t.Fatalf("expected incremental_vacuum to reclaim freelist after v4 index drop, got freelist_count=%d", freelist)
	}

	plan := explainQueryPlan(t, db.ReadDB(), `EXPLAIN QUERY PLAN SELECT domain, SUM(upload) FROM minute_dim_stats WHERE instance_id='inst-1' AND minute>='2026-12-20T00:00:00' AND minute<='2026-12-21T00:00:00' AND chain='PROXY' GROUP BY domain`)
	if !strings.Contains(plan, "sqlite_autoindex_minute_dim_stats_1") {
		t.Fatalf("expected dim range query to use primary key index, got plan=%s", plan)
	}
}
