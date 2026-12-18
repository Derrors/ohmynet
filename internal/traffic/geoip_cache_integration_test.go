package traffic_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

type countingSQLiteGeoStore struct {
	*storage.DB
	singleCalls atomic.Int64
	batchCalls  atomic.Int64
	pruneCalls  atomic.Int64
}

func (c *countingSQLiteGeoStore) SaveGeoIPCache(ctx context.Context, ip string, loc *geoip.Location) error {
	c.singleCalls.Add(1)
	return c.DB.SaveGeoIPCache(ctx, ip, loc)
}

func (c *countingSQLiteGeoStore) SaveGeoIPCacheBatch(ctx context.Context, entries []geoip.CacheEntry) error {
	c.batchCalls.Add(1)
	return c.DB.SaveGeoIPCacheBatch(ctx, entries)
}

func (c *countingSQLiteGeoStore) PruneGeoIPCache(ctx context.Context, cutoff time.Time, maxEntries int) (int64, int64, error) {
	c.pruneCalls.Add(1)
	return c.DB.PruneGeoIPCache(ctx, cutoff, maxEntries)
}

// TestGeoIPSQLiteBatchPersistPruneSharedIPAndStatsIntegrity 在真实临时 SQLite traffic.db 上验证：
//  1. N 次本地 MMDB 命中合并为少数 SQLite 写事务（非 1 IP = 1 事务）；
//  2. 过期优先 + 最旧容量淘汰在批次边界与显式维护下收敛，且不会覆盖同 IP 较新有效值；
//  3. 两个实例共用同一 IP 时共享 geoip_cache；清理缓存导致缺失后，两实例的流量统计行完整保留，
//     且 local 模式不会因缓存缺失触发未经允许的在线查询。
func TestGeoIPSQLiteBatchPersistPruneSharedIPAndStatsIntegrity(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "traffic.db")

	var clockMu sync.Mutex
	curNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	db, err := storage.OpenWithClock(dbPath, nowFn)
	if err != nil {
		t.Fatalf("open traffic.db: %v", err)
	}
	defer db.Close()

	// 准备最小合法本地 MMDB（City + ASN）
	mmdbDir := filepath.Join(tmpDir, "mmdb")
	if err := os.MkdirAll(mmdbDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mmdbDir, geoip.CityMMDBFile), buildMinimalCityMMDB("US", "United States", "Seattle", "NA", "North America"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mmdbDir, geoip.ASNMMDBFile), buildMinimalASNMMDB(64520, "Example Backbone"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 启动本地探测服确认严格 local 模式绝不外发在线请求
	var onlineHits atomic.Int64
	onlineSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		onlineHits.Add(1)
		http.Error(w, "must not be called", http.StatusForbidden)
	}))
	defer onlineSrv.Close()

	// 预置 5 条已过期缓存（40 天前）和 1 条边界缓存（正好 30 天前）
	oldTime := curNow.Add(-40 * 24 * time.Hour)
	boundaryTime := curNow.Add(-30 * 24 * time.Hour)
	seedEntries := make([]geoip.CacheEntry, 0, 6)
	for i := 1; i <= 5; i++ {
		seedEntries = append(seedEntries, geoip.CacheEntry{
			IP:        fmt.Sprintf("203.0.113.%d", i),
			Location:  &geoip.Location{Country: "DE", CountryName: "Germany", City: "Old", ASN: "AS64501", ASName: "OldOrg"},
			QueriedAt: oldTime,
		})
	}
	seedEntries = append(seedEntries, geoip.CacheEntry{
		IP:        "203.0.113.100",
		Location:  &geoip.Location{Country: "GB", CountryName: "United Kingdom", City: "Boundary", ASN: "AS64502", ASName: "BoundaryOrg"},
		QueriedAt: boundaryTime,
	})
	if err := db.SaveGeoIPCacheBatch(ctx, seedEntries); err != nil {
		t.Fatalf("seed old geoip_cache: %v", err)
	}

	wrappedStore := &countingSQLiteGeoStore{DB: db}
	geoSvc := geoip.NewService(geoip.ServiceOptions{
		Config: geoip.Config{
			Mode:         geoip.ModeLocal,
			MMDBDir:      mmdbDir,
			OnlineAPIURL: onlineSrv.URL,
		},
		NetMgr:                  netx.NewManager(netx.Config{}),
		Cache:                   wrappedStore,
		Now:                     nowFn,
		PersistBatchSize:        6,
		PersistFlushInterval:    5 * time.Second,
		PersistMaxPending:       64,
		PersistPruneEveryWrites: 6,
		DiskCacheMaxAge:         30 * 24 * time.Hour,
		DiskCacheMaxEntries:     4,
	})

	// 1. 使用仓库约定允许用于公网 IP 分类测试的 6 个知名公共 DNS 地址各查 5 轮（共 30 次本地 MMDB 命中），
	//    验证全部合并为单个 SQLite 批量写事务（而非 6 次或 30 次独立写事务），并在批次边界自动收敛缓存。
	publicTestIPs := []string{"8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9", "223.5.5.5", "119.29.29.29"}
	for round := 0; round < 5; round++ {
		for _, ip := range publicTestIPs {
			clockMu.Lock()
			curNow = curNow.Add(time.Second)
			clockMu.Unlock()
			loc := geoSvc.Lookup(ctx, ip)
			if loc == nil || loc.Country != "US" || loc.ASN != "AS64520" {
				t.Fatalf("unexpected local lookup for %s: %+v", ip, loc)
			}
		}
	}
	geoSvc.Close()

	if got := wrappedStore.singleCalls.Load(); got != 0 {
		t.Fatalf("expected 0 single-IP writes, got %d", got)
	}
	batchTxs := wrappedStore.batchCalls.Load()
	if batchTxs != 1 {
		t.Fatalf("expected 6 unique local MMDB hits (30 total lookups) to coalesce into 1 SQLite batch tx, got %d", batchTxs)
	}
	if wrappedStore.pruneCalls.Load() == 0 {
		t.Fatalf("expected batch-boundary disk prune to run on real SQLite")
	}

	// 验证磁盘缓存已在批次边界自动收敛至 DiskCacheMaxEntries=4，且 5 条 40 天前过期行与旧边界行均被清理
	var cacheRows int
	if err := db.ReadDB().QueryRow(`SELECT COUNT(*) FROM geoip_cache`).Scan(&cacheRows); err != nil {
		t.Fatal(err)
	}
	if cacheRows != 4 {
		t.Fatalf("expected exactly 4 geoip_cache entries after batch-boundary prune, got %d", cacheRows)
	}
	var oldRemaining int
	if err := db.ReadDB().QueryRow(`SELECT COUNT(*) FROM geoip_cache WHERE ip LIKE '203.0.113.%'`).Scan(&oldRemaining); err != nil {
		t.Fatal(err)
	}
	if oldRemaining != 0 {
		t.Fatalf("expected old/evicted 203.0.113.* rows removed, got %d remaining", oldRemaining)
	}

	// 2. 两个实例共用同一 IP：先写入共享缓存并校验两实例查询均能通过 LEFT JOIN 获得归属信息，
	//    随后清理 geoip_cache 制造缓存缺失，校验两实例流量统计行完整保留且不会触发在线请求。
	sharedIP := "198.51.100.77"
	w := writer.New(db, nowFn)
	defer w.Close()
	for _, inst := range []string{"inst-one", "inst-two"} {
		if err := w.WriteTrafficBatch(ctx, inst, []writer.TrafficUpdate{{
			Domain:      "shared.example.com",
			IP:          sharedIP,
			Chain:       "NodeA > Proxy",
			Chains:      []string{"NodeA", "Proxy"},
			Rule:        "RULE-SET",
			RulePayload: "Apps",
			Upload:      1234,
			Download:    5678,
			SourceIP:    "192.168.1.20",
			TimestampMS: nowFn().UnixMilli(),
		}}); err != nil {
			t.Fatalf("write traffic for %s: %v", inst, err)
		}
	}
	if err := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{{
		IP:        sharedIP,
		Location:  &geoip.Location{Country: "JP", CountryName: "Japan", City: "Tokyo", ASN: "AS64577", ASName: "Shared ISP"},
		QueriedAt: nowFn().Add(-35 * 24 * time.Hour),
	}}); err != nil {
		t.Fatal(err)
	}

	repo := query.NewRepository(db, nowFn)
	for _, inst := range []string{"inst-one", "inst-two"} {
		page, err := repo.GetIPStatsPaginated(ctx, inst, realtime.PageOptions{Limit: 10}, "", "")
		if err != nil {
			t.Fatalf("GetIPStatsPaginated(%s) before prune: %v", inst, err)
		}
		if len(page.Data) != 1 || page.Data[0].IP != sharedIP || page.Data[0].ASN != "AS64577" || page.Data[0].GeoIP == nil || page.Data[0].GeoIP.CountryCode != "JP" {
			t.Fatalf("expected shared geoip_cache hit for %s, got %+v", inst, page.Data)
		}
	}

	// 清理过期 geoip_cache（sharedIP 为 35 天前，严格早于 30 天截止点）
	expDel, _, err := db.PruneGeoIPCache(ctx, nowFn().Add(-30*24*time.Hour), 100000)
	if err != nil || expDel < 1 {
		t.Fatalf("expected sharedIP cache row expired and pruned, expDel=%d err=%v", expDel, err)
	}

	// 缓存缺失后：两个实例的 ip_stats 流量统计行必须丝毫无损，仅 GeoIP/ASN 归属字段为空；
	// 且 local 模式在无 MMDB 目录下查询不得发往在线服务。
	for _, inst := range []string{"inst-one", "inst-two"} {
		page, err := repo.GetIPStatsPaginated(ctx, inst, realtime.PageOptions{Limit: 10}, "", "")
		if err != nil {
			t.Fatalf("GetIPStatsPaginated(%s) after prune: %v", inst, err)
		}
		if len(page.Data) != 1 || page.Data[0].IP != sharedIP || page.Data[0].TotalUpload != 1234 || page.Data[0].TotalDownload != 5678 || page.Data[0].TotalConnections != 1 {
			t.Fatalf("traffic stats lost or corrupted after geoip_cache prune for %s: %+v", inst, page.Data)
		}
		if page.Data[0].GeoIP != nil {
			t.Fatalf("expected nil GeoIP on cache miss for %s, got %+v", inst, page.Data[0].GeoIP)
		}
	}

	// 验证 local 模式在缓存缺失且无 MMDB 文件时绝不触发在线查询
	emptyMMDBDir := filepath.Join(tmpDir, "empty-mmdb")
	_ = os.MkdirAll(emptyMMDBDir, 0o755)
	strictLocal := geoip.NewService(geoip.ServiceOptions{
		Config: geoip.Config{
			Mode:         geoip.ModeLocal,
			MMDBDir:      emptyMMDBDir,
			OnlineAPIURL: onlineSrv.URL,
		},
		NetMgr: netx.NewManager(netx.Config{}),
		Cache:  db,
		Now:    nowFn,
	})
	defer strictLocal.Close()
	if loc := strictLocal.Lookup(ctx, "8.8.8.8"); loc != nil {
		t.Fatalf("expected nil in local mode on cache+MMDB miss, got %+v", loc)
	}
	if onlineHits.Load() != 0 {
		t.Fatalf("strict local mode must never issue online requests on cache miss, got %d hits", onlineHits.Load())
	}
}

// -----------------------------------------------------------------------------
// 最小合法 MaxMind DB 构造辅助（仅用于本集成测试，与 geoip_test.go 保持同格式）
// -----------------------------------------------------------------------------

func buildMinimalCityMMDB(countryCode, countryName, cityName, continentCode, continentName string) []byte {
	var data bytes.Buffer
	writeMMDBMapLocal(&data, [][2]any{
		{"country", [][2]any{
			{"iso_code", countryCode},
			{"names", [][2]any{{"en", countryName}}},
		}},
		{"continent", [][2]any{
			{"code", continentCode},
			{"names", [][2]any{{"en", continentName}}},
		}},
		{"city", [][2]any{
			{"names", [][2]any{{"en", cityName}}},
		}},
	})
	return assembleMinimalMMDBLocal("GeoLite2-City", data.Bytes())
}

func buildMinimalASNMMDB(asn uint32, org string) []byte {
	var data bytes.Buffer
	writeMMDBMapLocal(&data, [][2]any{
		{"autonomous_system_number", asn},
		{"autonomous_system_organization", org},
	})
	return assembleMinimalMMDBLocal("GeoLite2-ASN", data.Bytes())
}

func assembleMinimalMMDBLocal(dbType string, dataSection []byte) []byte {
	var out bytes.Buffer
	const nodeCount = 1
	const recordBytes = 6
	const dataRecord = nodeCount + 16
	var rec [recordBytes]byte
	rec[0] = byte(dataRecord >> 16)
	rec[1] = byte(dataRecord >> 8)
	rec[2] = byte(dataRecord)
	rec[3] = byte(dataRecord >> 16)
	rec[4] = byte(dataRecord >> 8)
	rec[5] = byte(dataRecord)
	out.Write(rec[:])
	out.Write(make([]byte, 16))
	out.Write(dataSection)
	out.Write([]byte("\xab\xcd\xefMaxMind.com"))
	var meta bytes.Buffer
	writeMMDBMapLocal(&meta, [][2]any{
		{"node_count", uint32(nodeCount)},
		{"record_size", uint16(24)},
		{"ip_version", uint16(6)},
		{"database_type", dbType},
		{"binary_format_major_version", uint16(2)},
		{"binary_format_minor_version", uint16(0)},
		{"build_epoch", uint64(1700000000)},
	})
	out.Write(meta.Bytes())
	return out.Bytes()
}

func writeMMDBMapLocal(buf *bytes.Buffer, entries [][2]any) {
	writeMMDBCtrlLocal(buf, 7, len(entries))
	for _, kv := range entries {
		writeMMDBStringLocal(buf, kv[0].(string))
		switch v := kv[1].(type) {
		case string:
			writeMMDBStringLocal(buf, v)
		case uint16:
			writeMMDBUintLocal(buf, 5, uint64(v))
		case uint32:
			writeMMDBUintLocal(buf, 6, uint64(v))
		case uint64:
			writeMMDBUintLocal(buf, 9, v)
		case [][2]any:
			writeMMDBMapLocal(buf, v)
		}
	}
}

func writeMMDBStringLocal(buf *bytes.Buffer, s string) {
	writeMMDBCtrlLocal(buf, 2, len(s))
	buf.WriteString(s)
}

func writeMMDBUintLocal(buf *bytes.Buffer, typ byte, val uint64) {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], val)
	trimmed := raw[:]
	for len(trimmed) > 0 && trimmed[0] == 0 {
		trimmed = trimmed[1:]
	}
	writeMMDBCtrlLocal(buf, typ, len(trimmed))
	buf.Write(trimmed)
}

func writeMMDBCtrlLocal(buf *bytes.Buffer, typ byte, size int) {
	if typ <= 7 {
		if size < 29 {
			buf.WriteByte((typ << 5) | byte(size))
			return
		}
		buf.WriteByte((typ << 5) | 29)
		buf.WriteByte(byte(size - 29))
		return
	}
	ext := typ - 7
	if size < 29 {
		buf.WriteByte(byte(size))
		buf.WriteByte(ext)
		return
	}
	buf.WriteByte(29)
	buf.WriteByte(ext)
	buf.WriteByte(byte(size - 29))
}
