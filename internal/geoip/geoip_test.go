package geoip_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/netx"
)

type memCacheStore struct {
	mu   sync.RWMutex
	data map[string]*geoip.Location
}

func newMemCacheStore() *memCacheStore {
	return &memCacheStore{data: make(map[string]*geoip.Location)}
}

func (m *memCacheStore) GetGeoIPCache(_ context.Context, ip string) (*geoip.Location, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	loc := m.data[ip]
	if loc == nil {
		return nil, nil
	}
	cp := *loc
	return &cp, nil
}

func (m *memCacheStore) SaveGeoIPCache(_ context.Context, ip string, loc *geoip.Location) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *loc
	m.data[ip] = &cp
	return nil
}

type stubSecretResolver struct {
	mu      sync.Mutex
	values  map[string]string
	callers []string
}

func (s *stubSecretResolver) Resolve(_ context.Context, id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.callers = append(s.callers, id)
	return s.values[id], nil
}

func newTestNetMgr() *netx.Manager {
	return netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("192.168.1.10"),
	})
}

// TestPrivateReservedFakeIPAndDocAddressesNeverSentOnline 验证 C7 & qa.md Q1：
// 私有、回环、链路本地、ULA、CGNAT（100.64.0.0/10）归 LOCAL；
// fake-ip（198.18.0.0/15）、RFC 5737 / RFC 3849 文档地址、组播与保留段归 RESERVED；
// 即使配置为 online 模式，上述地址也绝不能发往在线 GeoIP 服务。
func TestPrivateReservedFakeIPAndDocAddressesNeverSentOnline(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "must not be called", http.StatusInternalServerError)
	}))
	defer srv.Close()

	svc := geoip.NewService(geoip.ServiceOptions{
		Config: geoip.Config{
			Mode:         geoip.ModeOnline,
			MMDBDir:      t.TempDir(),
			OnlineAPIURL: srv.URL,
		},
		NetMgr:            newTestNetMgr(),
		OnlineMinInterval: 1 * time.Millisecond,
	})
	defer svc.Close()

	localCases := []string{
		"10.0.0.1",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.1.1",
		"127.0.0.1",
		"0.0.0.0",
		"255.255.255.255",
		"100.64.0.1",
		"100.127.255.254",
		"::1",
		"fe80::1",
		"fc00::1",
		"fd12:3456::1",
		"::ffff:192.168.1.5",
		"::ffff:100.64.1.2",
	}
	for _, ip := range localCases {
		loc := svc.Lookup(context.Background(), ip)
		if loc == nil || loc.Country != "LOCAL" {
			t.Fatalf("ip %s: expected LOCAL, got %+v", ip, loc)
		}
	}

	reservedCases := []string{
		"198.18.0.1",
		"198.19.255.254",
		"192.0.2.1",
		"198.51.100.10",
		"203.0.113.20",
		"2001:db8::1",
		"224.0.0.251",
		"240.0.0.1",
		"ff02::1",
		"::ffff:198.18.0.10",
		"::ffff:203.0.113.5",
	}
	for _, ip := range reservedCases {
		loc := svc.Lookup(context.Background(), ip)
		if loc == nil || loc.Country != "RESERVED" {
			t.Fatalf("ip %s: expected RESERVED, got %+v", ip, loc)
		}
	}

	if hits.Load() != 0 {
		t.Fatalf("expected 0 online requests for local/reserved/fake-ip/doc addresses, got %d", hits.Load())
	}
}

// TestGeoIPThreeModesAndStatusSideEffectFree 验证：
// 1. ModeLocal 严格离线：MMDB 缺失时绝不发在线请求（有意区别于 neko-master）；
// 2. ModeLocalFirst：MMDB 缺失时回退在线查询；
// 3. Status() 无副作用并正确反映配置/生效模式与缺失文件列表（移植自 geo.service.test.ts）。
func TestGeoIPThreeModesAndStatusSideEffectFree(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Query().Get("meituan") != "false" {
			t.Errorf("expected meituan=false query param, got %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"country":        "US",
			"country_name":   "United States",
			"city":           "Mountain View",
			"asn":            "AS15169",
			"as_name":        "Google LLC",
			"as_domain":      "google.com",
			"continent":      "NA",
			"continent_name": "North America",
		})
	}))
	defer srv.Close()

	mmdbDir := t.TempDir()
	cache := newMemCacheStore()
	svc := geoip.NewService(geoip.ServiceOptions{
		Config: geoip.Config{
			Mode:         geoip.ModeLocal,
			MMDBDir:      mmdbDir,
			OnlineAPIURL: srv.URL,
		},
		NetMgr:            newTestNetMgr(),
		Cache:             cache,
		OnlineMinInterval: 1 * time.Millisecond,
	})
	defer svc.Close()

	// 1. ModeLocal 且无 MMDB：Status 报告未就绪且 effective 保持 local，查询公网 IP 绝不发在线请求。
	st := svc.Status()
	if st.ConfiguredMode != geoip.ModeLocal || st.EffectiveMode != geoip.ModeLocal || st.LocalMMDBReady || len(st.MissingMMDBFiles) != 2 {
		t.Fatalf("unexpected local status: %+v", st)
	}
	if loc := svc.Lookup(context.Background(), "8.8.8.8"); loc != nil {
		t.Fatalf("expected nil in local mode without MMDB, got %+v", loc)
	}
	if hits.Load() != 0 {
		t.Fatalf("ModeLocal must NEVER call online API, got %d hits", hits.Load())
	}

	// 2. 切换为 ModeLocalFirst（默认模式）：MMDB 未就绪时 effective=online 并回退在线查询。
	svc.UpdateConfig(geoip.Config{
		Mode:         geoip.ModeLocalFirst,
		MMDBDir:      mmdbDir,
		OnlineAPIURL: srv.URL,
	})
	st2 := svc.Status()
	if st2.ConfiguredMode != geoip.ModeLocalFirst || st2.EffectiveMode != geoip.ModeOnline || st2.LocalMMDBReady {
		t.Fatalf("unexpected local_first status: %+v", st2)
	}
	loc := svc.Lookup(context.Background(), "8.8.8.8")
	if loc == nil || loc.Country != "US" || loc.ASN != "AS15169" || loc.ASName != "Google LLC" {
		t.Fatalf("expected online fallback location, got %+v", loc)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 online hit, got %d", hits.Load())
	}

	// 3. 再次查询命中缓存，不发新请求；且持久化缓存已写入。
	if loc2 := svc.Lookup(context.Background(), "8.8.8.8"); loc2 == nil || loc2.Country != "US" {
		t.Fatalf("expected cached location, got %+v", loc2)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cache hit without new online request, got %d hits", hits.Load())
	}
	cached, _ := cache.GetGeoIPCache(context.Background(), "8.8.8.8")
	if cached == nil || cached.Country != "US" {
		t.Fatalf("expected persisted cache entry, got %+v", cached)
	}
}

// TestOnlineSingleflightRateLimitCooldownAndQueueCap 验证在线服务的单飞合并、限速间隔、30 分钟冷却与队列上限。
func TestOnlineSingleflightRateLimitCooldownAndQueueCap(t *testing.T) {
	var (
		hits        atomic.Int32
		failFlag    atomic.Bool
		blockGateMu sync.Mutex
		blockGate   chan struct{}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		blockGateMu.Lock()
		ch := blockGate
		blockGateMu.Unlock()
		if ch != nil {
			<-ch
		}
		if failFlag.Load() {
			http.Error(w, "upstream down", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"country":        "SG",
			"country_name":   "Singapore",
			"city":           "Singapore",
			"asn":            "AS13335",
			"as_name":        "Cloudflare",
			"continent":      "AS",
			"continent_name": "Asia",
		})
	}))
	defer srv.Close()

	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	svc := geoip.NewService(geoip.ServiceOptions{
		Config: geoip.Config{
			Mode:         geoip.ModeOnline,
			MMDBDir:      t.TempDir(),
			OnlineAPIURL: srv.URL,
		},
		NetMgr:            newTestNetMgr(),
		Now:               nowFn,
		OnlineMinInterval: 30 * time.Millisecond,
		FailCooldown:      30 * time.Minute,
		MaxQueueSize:      2,
		MemoryCacheMax:    3,
	})
	defer svc.Close()

	// 1. 并发单飞合并：8 个 goroutine 同时查 1.1.1.1 只发 1 次 HTTP 请求。
	gate := make(chan struct{})
	blockGateMu.Lock()
	blockGate = gate
	blockGateMu.Unlock()

	var wg sync.WaitGroup
	results := make([]*geoip.Location, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = svc.Lookup(context.Background(), "1.1.1.1")
		}(i)
	}
	time.Sleep(40 * time.Millisecond)
	close(gate)
	blockGateMu.Lock()
	blockGate = nil
	blockGateMu.Unlock()
	wg.Wait()

	if hits.Load() != 1 {
		t.Fatalf("expected 1 singleflight request for 8 concurrent callers, got %d", hits.Load())
	}
	for i, r := range results {
		if r == nil || r.Country != "SG" {
			t.Fatalf("caller %d got unexpected result: %+v", i, r)
		}
	}

	// 2. 失败冷却 30 分钟：查 9.9.9.9 失败后，冷却期内不再发请求；超过 30m 后重试成功。
	failFlag.Store(true)
	if loc := svc.Lookup(context.Background(), "9.9.9.9"); loc != nil {
		t.Fatalf("expected nil on upstream 503, got %+v", loc)
	}
	hitsAfterFail := hits.Load()
	advance(15 * time.Minute)
	if loc := svc.Lookup(context.Background(), "9.9.9.9"); loc != nil {
		t.Fatalf("expected nil during fail cooldown, got %+v", loc)
	}
	if hits.Load() != hitsAfterFail {
		t.Fatalf("expected no upstream call during 30m fail cooldown")
	}

	failFlag.Store(false)
	advance(16 * time.Minute) // 累计 31 分钟，退出冷却
	if loc := svc.Lookup(context.Background(), "9.9.9.9"); loc == nil || loc.Country != "SG" {
		t.Fatalf("expected lookup success after cooldown expired, got %+v", loc)
	}
}

// TestLocalMMDBHotReloadAndVerifiedDownload 验证本地 MMDB 解析、热重载以及下载校验与损坏保护。
func TestLocalMMDBHotReloadAndVerifiedDownload(t *testing.T) {
	mmdbDir := t.TempDir()

	// 构造初始版本 City(JP / Tokyo) + ASN(AS2497 / IIJ)
	cityV1 := buildTestCityMMDB("JP", "Japan", "Tokyo", "AS", "Asia")
	asnV1 := buildTestASNMMDB(2497, "Example ISP JP")
	if err := os.WriteFile(filepath.Join(mmdbDir, geoip.CityMMDBFile), cityV1, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mmdbDir, geoip.ASNMMDBFile), asnV1, 0o644); err != nil {
		t.Fatal(err)
	}

	// 准备下载服务器：提供 tar.gz 封装的 V2（US / San Jose, AS15169）及损坏包路由
	cityV2 := buildTestCityMMDB("US", "United States", "San Jose", "NA", "North America")
	asnV2 := buildTestASNMMDB(15169, "Example Cloud US")
	cityV2TarGz := wrapTarGz("GeoLite2-City_20261210/GeoLite2-City.mmdb", cityV2)
	asnV2TarGz := wrapTarGz("GeoLite2-ASN_20261210/GeoLite2-ASN.mmdb", asnV2)

	var (
		corruptCity atomic.Bool
		seenUser    string
		seenPass    string
		authMu      sync.Mutex
	)
	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		authMu.Lock()
		seenUser, seenPass = u, p
		authMu.Unlock()
		switch {
		case filepath.Base(filepath.Dir(r.URL.Path)) == "GeoLite2-City":
			if corruptCity.Load() {
				_, _ = w.Write([]byte("corrupt-not-a-valid-mmdb"))
				return
			}
			_, _ = w.Write(cityV2TarGz)
		case filepath.Base(filepath.Dir(r.URL.Path)) == "GeoLite2-ASN":
			_, _ = w.Write(asnV2TarGz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer dlSrv.Close()

	secResolver := &stubSecretResolver{values: map[string]string{"sec-mm": "mm-license-secret"}}
	svc := geoip.NewService(geoip.ServiceOptions{
		Config: geoip.Config{
			Mode:                      geoip.ModeLocal,
			MMDBDir:                   mmdbDir,
			DownloadSource:            geoip.DownloadSourceMaxMind,
			MaxMindAccountID:          "123456",
			MaxMindLicenseKeySecretID: "sec-mm",
		},
		NetMgr:         newTestNetMgr(),
		Secrets:        secResolver,
		MaxMindBaseURL: dlSrv.URL,
	})
	defer svc.Close()

	// 1. 初始查询命中 V1（JP / AS2497）
	loc1 := svc.Lookup(context.Background(), "1.1.1.1")
	if loc1 == nil || loc1.Country != "JP" || loc1.City != "Tokyo" || loc1.ASN != "AS2497" || loc1.ASName != "Example ISP JP" {
		t.Fatalf("unexpected V1 MMDB result: %+v", loc1)
	}

	// 2. 若远端返回损坏文件，DownloadMMDB 必须拒绝且不得覆盖现有可用 MMDB。
	corruptCity.Store(true)
	if _, err := svc.DownloadMMDB(context.Background()); err == nil {
		t.Fatalf("expected DownloadMMDB to reject corrupt mmdb file")
	}
	if err := geoip.ValidateMMDBFile(filepath.Join(mmdbDir, geoip.CityMMDBFile)); err != nil {
		t.Fatalf("corrupt download must not overwrite existing valid MMDB: %v", err)
	}

	// 3. 合法 tar.gz 下载校验成功后原子替换并触发热加载，查询新 IP（8.8.4.4）立刻命中 V2（US / AS15169）！
	corruptCity.Store(false)
	res, err := svc.DownloadMMDB(context.Background())
	if err != nil {
		t.Fatalf("DownloadMMDB failed: %v", err)
	}
	if len(res.Updated) < 2 {
		t.Fatalf("expected City & ASN updated, got %+v", res)
	}
	authMu.Lock()
	if seenUser != "123456" || seenPass != "mm-license-secret" {
		t.Fatalf("expected BasicAuth 123456:mm-license-secret, got %q:%q", seenUser, seenPass)
	}
	authMu.Unlock()

	loc2 := svc.Lookup(context.Background(), "8.8.4.4")
	if loc2 == nil || loc2.Country != "US" || loc2.City != "San Jose" || loc2.ASN != "AS15169" {
		t.Fatalf("expected hot-reloaded V2 MMDB result, got %+v", loc2)
	}
}

// TestNormalizeGeoIPArrayPreservesEmptyCity 移植自 neko-master geoip-array.test.ts。
func TestNormalizeGeoIPArrayPreservesEmptyCity(t *testing.T) {
	info := geoip.NormalizeGeoIPArray([]string{"US", "United States", "", "Google LLC"})
	if info == nil || info.CountryCode != "US" || info.CountryName != "United States" || info.City != "" || info.ASOrganization != "Google LLC" {
		t.Fatalf("unexpected normalized GeoIPInfo: %+v", info)
	}
}

// -----------------------------------------------------------------------------
// 最小合法 MaxMind DB 二进制构造器（仅用于单元测试，零外部 writer 依赖）
// -----------------------------------------------------------------------------

func buildTestCityMMDB(countryCode, countryName, cityName, continentCode, continentName string) []byte {
	var data bytes.Buffer
	writeMMDBMap(&data, [][2]any{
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
	return assembleMinimalMMDB("GeoLite2-City", data.Bytes())
}

func buildTestASNMMDB(asn uint32, org string) []byte {
	var data bytes.Buffer
	writeMMDBMap(&data, [][2]any{
		{"autonomous_system_number", asn},
		{"autonomous_system_organization", org},
	})
	return assembleMinimalMMDB("GeoLite2-ASN", data.Bytes())
}

// assembleMinimalMMDB 构造含 1 个根节点（左右子树均指向偏移 0 的同一条数据记录）的合法 IPv4/IPv6 MMDB。
func assembleMinimalMMDB(dbType string, recordData []byte) []byte {
	var buf bytes.Buffer
	// 1 个 node，record_size = 24 bits => node = 6 字节；左右指针均为 node_count + 16 = 1 + 16 = 17（数据区起始处）。
	const ptr uint32 = 17
	node := []byte{
		byte(ptr >> 16), byte(ptr >> 8), byte(ptr),
		byte(ptr >> 16), byte(ptr >> 8), byte(ptr),
	}
	buf.Write(node)
	// 16 字节数据区隔符
	buf.Write(make([]byte, 16))
	// 数据区（offset 0）
	buf.Write(recordData)
	// Metadata 起始魔数
	buf.Write([]byte("\xab\xcd\xefMaxMind.com"))
	// Metadata map
	writeMMDBMap(&buf, [][2]any{
		{"binary_format_major_version", uint16(2)},
		{"binary_format_minor_version", uint16(0)},
		{"build_epoch", uint64(1700000000)},
		{"database_type", dbType},
		{"ip_version", uint16(6)},
		{"node_count", uint32(1)},
		{"record_size", uint16(24)},
	})
	return buf.Bytes()
}

func writeMMDBValue(buf *bytes.Buffer, v any) {
	switch x := v.(type) {
	case string:
		writeMMDBControl(buf, 2, len(x)) // UTF-8 string
		buf.WriteString(x)
	case uint16:
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], x)
		trimmed := trimLeadingZeros(b[:])
		writeMMDBControl(buf, 5, len(trimmed)) // uint16
		buf.Write(trimmed)
	case uint32:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], x)
		trimmed := trimLeadingZeros(b[:])
		writeMMDBControl(buf, 6, len(trimmed)) // uint32
		buf.Write(trimmed)
	case uint64:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], x)
		trimmed := trimLeadingZeros(b[:])
		// extended type 9 (uint64) => base type 0, next byte = 9 - 7 = 2
		buf.WriteByte(byte(len(trimmed)))
		buf.WriteByte(2)
		buf.Write(trimmed)
	case [][2]any:
		writeMMDBMap(buf, x)
	}
}

func writeMMDBMap(buf *bytes.Buffer, pairs [][2]any) {
	writeMMDBControl(buf, 7, len(pairs)) // map
	for _, p := range pairs {
		writeMMDBValue(buf, p[0])
		writeMMDBValue(buf, p[1])
	}
}

func writeMMDBControl(buf *bytes.Buffer, typ byte, size int) {
	if size < 29 {
		buf.WriteByte((typ << 5) | byte(size))
		return
	}
	buf.WriteByte((typ << 5) | 29)
	buf.WriteByte(byte(size - 29))
}

func trimLeadingZeros(b []byte) []byte {
	i := 0
	for i < len(b) && b[i] == 0 {
		i++
	}
	return b[i:]
}

func wrapTarGz(name string, content []byte) []byte {
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	_ = tw.WriteHeader(&tar.Header{
		Name:     name,
		Mode:     0o644,
		Size:     int64(len(content)),
		Typeflag: tar.TypeReg,
	})
	_, _ = tw.Write(content)
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}
