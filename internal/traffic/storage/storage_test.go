package storage_test

import (
	"context"
	"path/filepath"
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
