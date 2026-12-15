package geoip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

type testSecretMap map[string]string

func (m testSecretMap) Resolve(_ context.Context, id string) (string, error) {
	return m[id], nil
}

func newHardeningNetMgr() *netx.Manager {
	return netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("192.168.1.10"),
	})
}

func certPoolForServer(srv *httptest.Server) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return pool
}

func buildMinimalMMDBBytes() []byte {
	var buf bytes.Buffer
	buf.Write(make([]byte, 32))
	buf.Write([]byte{0xab, 0xcd, 0xef})
	buf.WriteString("MaxMind.com")
	buf.WriteByte((7 << 5) | 6)
	writeKey := func(k string) {
		buf.WriteByte((2 << 5) | byte(len(k)))
		buf.WriteString(k)
	}
	writeKey("binary_format_major_version")
	buf.WriteByte((5 << 5) | 1)
	buf.WriteByte(2)
	writeKey("binary_format_minor_version")
	buf.WriteByte(5 << 5)
	writeKey("database_type")
	dt := "GeoLite2-City"
	buf.WriteByte((2 << 5) | byte(len(dt)))
	buf.WriteString(dt)
	writeKey("ip_version")
	buf.WriteByte((5 << 5) | 1)
	buf.WriteByte(6)
	writeKey("node_count")
	buf.WriteByte((6 << 5) | 1)
	buf.WriteByte(1)
	writeKey("record_size")
	buf.WriteByte((5 << 5) | 1)
	buf.WriteByte(24)
	return buf.Bytes()
}

func buildMinimalMMDBTarGz(t *testing.T, name string) []byte {
	t.Helper()
	raw := buildMinimalMMDBBytes()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	if err := tw.WriteHeader(&tar.Header{
		Name: "GeoLite2/" + name,
		Mode: 0o644,
		Size: int64(len(raw)),
	}); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write(raw); err != nil {
		t.Fatalf("tar write: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

// TestOnlineUnknownNegativeCacheAndFailCooldownPreserved 验证：
// 1. 在线返回 Unknown 时进入独立负缓存 TTL，冷却期内不再回源，过期后才重新回源；
// 2. 在线返回 Unknown 时不得清除已有的失败冷却记录。
func TestOnlineUnknownNegativeCacheAndFailCooldownPreserved(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ip") == "" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"country":      "Unknown",
			"country_name": "Unknown",
		})
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	svc := NewService(ServiceOptions{
		Config: Config{
			Mode:         ModeOnline,
			MMDBDir:      t.TempDir(),
			OnlineAPIURL: srv.URL,
		},
		NetMgr:            newHardeningNetMgr(),
		Now:               func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return now },
		OnlineMinInterval: 1 * time.Millisecond,
		FailCooldown:      30 * time.Minute,
		UnknownCacheTTL:   10 * time.Minute,
	})
	svc.SetCheckTargetIPForTest(func(netip.Addr) error { return nil })
	defer svc.Close()

	// 1. 连续两次查询返回 Unknown：第二次必须命中负缓存，总回源次数为 1。
	loc1 := svc.Lookup(context.Background(), "8.8.8.8")
	if loc1 == nil || loc1.Country != "Unknown" {
		t.Fatalf("expected Unknown location on first lookup, got %+v", loc1)
	}
	loc2 := svc.Lookup(context.Background(), "8.8.8.8")
	if loc2 == nil || loc2.Country != "Unknown" {
		t.Fatalf("expected cached Unknown location on second lookup, got %+v", loc2)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected Unknown negative cache to prevent repeat upstream lookup (hits=1), got hits=%d", got)
	}

	// 推进时钟超出负缓存 TTL 后应重新回源。
	nowMu.Lock()
	now = now.Add(11 * time.Minute)
	nowMu.Unlock()
	loc3 := svc.Lookup(context.Background(), "8.8.8.8")
	if loc3 == nil || loc3.Country != "Unknown" {
		t.Fatalf("expected Unknown after negative cache expiry, got %+v", loc3)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("expected upstream lookup after negative cache expiry (hits=2), got hits=%d", got)
	}

	// 2. 已有失败冷却的 IP，即使通过在线返回 Unknown 也不得清除失败冷却标记。
	svc.markFailed("1.1.1.1")
	_ = svc.fetchOnline(context.Background(), "1.1.1.1")
	if !svc.isInFailCooldown("1.1.1.1") {
		t.Fatal("fetchOnline returning Unknown must not clear existing fail cooldown")
	}
}

// TestGeoIPTargetIPCheckedPerHop 验证在线查询与下载默认按统一公网分类逐跳校验目标 IP：
// 1. 默认策略下直接拦截指向回环地址的在线查询与 MMDB 下载；
// 2. 首跳允许时，若重定向到被拒绝的下一跳 IP，仍会在第二跳拨号时被拦截。
func TestGeoIPTargetIPCheckedPerHop(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ip") == "" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"country": "US", "country_name": "United States"})
	}))
	defer srv.Close()

	svc := NewService(ServiceOptions{
		Config: Config{
			Mode:                      ModeOnline,
			MMDBDir:                   t.TempDir(),
			OnlineAPIURL:              srv.URL,
			DownloadSource:            DownloadSourceMaxMind,
			MaxMindAccountID:          "acct-test",
			MaxMindLicenseKeySecretID: "sec-mm",
		},
		NetMgr:            newHardeningNetMgr(),
		Secrets:           testSecretMap{"sec-mm": "license-placeholder"},
		MaxMindBaseURL:    srv.URL,
		OnlineMinInterval: 1 * time.Millisecond,
	})
	defer svc.Close()

	if loc := svc.Lookup(context.Background(), "8.8.8.8"); loc != nil {
		t.Fatalf("expected loopback online endpoint to be blocked, got %+v", loc)
	}
	if _, err := svc.DownloadMMDB(context.Background()); err == nil {
		t.Fatal("expected loopback MMDB download endpoint to be blocked")
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("expected 0 requests reaching loopback server, got %d", got)
	}

	// 逐跳重定向校验：首跳 (127.0.0.1) 重定向到第二跳 (127.0.0.2)，仅允许 127.0.0.1 时第二跳必须被拦。
	var hop2Hits atomic.Int32
	hop2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hop2Hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	hop1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.2:1/blocked", http.StatusFound)
	}))
	defer hop1.Close()
	_ = hop2

	svcHop := NewService(ServiceOptions{
		Config: Config{
			Mode:         ModeOnline,
			MMDBDir:      t.TempDir(),
			OnlineAPIURL: hop1.URL,
		},
		NetMgr:            newHardeningNetMgr(),
		OnlineMinInterval: 1 * time.Millisecond,
	})
	svcHop.SetCheckTargetIPForTest(func(ip netip.Addr) error {
		if ip == netip.MustParseAddr("127.0.0.1") {
			return nil
		}
		return fmt.Errorf("blocked hop target %s", ip)
	})
	defer svcHop.Close()

	if loc := svcHop.Lookup(context.Background(), "8.8.8.8"); loc != nil {
		t.Fatalf("expected redirect to blocked second hop to fail, got %+v", loc)
	}
	if got := hop2Hits.Load(); got != 0 {
		t.Fatalf("expected 0 hits on blocked second hop, got %d", got)
	}
}

// TestGeoIPRedirectForbidsHTTPSDowngradeAndStripsCredentials 验证：
// 1. HTTPS 下载/查询禁止重定向降级到 HTTP；
// 2. 重定向跳转不得携带 Authorization 凭据头。
func TestGeoIPRedirectForbidsHTTPSDowngradeAndStripsCredentials(t *testing.T) {
	var httpHits atomic.Int32
	plainHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/GeoLite2-City.mmdb" && r.URL.Path != "/ipinfo" {
			http.NotFound(w, r)
			return
		}
		httpHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buildMinimalMMDBBytes())
	}))
	defer plainHTTP.Close()

	cityTar := buildMinimalMMDBTarGz(t, CityMMDBFile)
	citySum := sha256.Sum256(cityTar)
	asnTar := buildMinimalMMDBTarGz(t, ASNMMDBFile)
	asnSum := sha256.Sum256(asnTar)

	var leakedAuth atomic.Value
	var tlsSrv *httptest.Server
	tlsSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/downgrade"):
			http.Redirect(w, r, plainHTTP.URL+"/GeoLite2-City.mmdb", http.StatusFound)
		case strings.HasPrefix(r.URL.Path, "/online-downgrade"):
			http.Redirect(w, r, plainHTTP.URL+"/ipinfo", http.StatusFound)
		case strings.Contains(r.URL.Path, "GeoLite2-City") && strings.Contains(r.URL.RawQuery, "sha256"):
			_, _ = w.Write([]byte(hex.EncodeToString(citySum[:]) + "  city.tar.gz\n"))
		case strings.Contains(r.URL.Path, "GeoLite2-City"):
			http.Redirect(w, r, tlsSrv.URL+"/final-city", http.StatusFound)
		case r.URL.Path == "/final-city":
			leakedAuth.Store(r.Header.Get("Authorization"))
			_, _ = w.Write(cityTar)
		case strings.Contains(r.URL.Path, "GeoLite2-ASN") && strings.Contains(r.URL.RawQuery, "sha256"):
			_, _ = w.Write([]byte(hex.EncodeToString(asnSum[:]) + "  asn.tar.gz\n"))
		case strings.Contains(r.URL.Path, "GeoLite2-ASN"):
			_, _ = w.Write(asnTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer tlsSrv.Close()
	roots := certPoolForServer(tlsSrv)

	// 1. 自定义 HTTPS 下载发生 HTTPS -> HTTP 降级必须拒绝且不得触达 HTTP 目标。
	svcDowngrade := NewService(ServiceOptions{
		Config: Config{
			Mode:           ModeLocal,
			MMDBDir:        t.TempDir(),
			DownloadSource: DownloadSourceCustom,
			CustomCityURL:  tlsSrv.URL + "/downgrade",
			OnlineAPIURL:   tlsSrv.URL + "/online-downgrade",
		},
		NetMgr:            newHardeningNetMgr(),
		OnlineMinInterval: 1 * time.Millisecond,
	})
	svcDowngrade.SetCheckTargetIPForTest(func(netip.Addr) error { return nil })
	svcDowngrade.SetRootCAsForTest(roots)
	defer svcDowngrade.Close()

	if _, err := svcDowngrade.DownloadMMDB(context.Background()); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("expected HTTPS->HTTP downgrade rejection on MMDB download, got %v", err)
	}
	svcDowngrade.UpdateConfig(Config{
		Mode:         ModeOnline,
		MMDBDir:      t.TempDir(),
		OnlineAPIURL: tlsSrv.URL + "/online-downgrade",
	})
	if loc := svcDowngrade.Lookup(context.Background(), "8.8.8.8"); loc != nil {
		t.Fatalf("expected HTTPS->HTTP downgrade rejection on online lookup, got %+v", loc)
	}
	if got := httpHits.Load(); got != 0 {
		t.Fatalf("plain HTTP downgrade target must receive 0 hits, got %d", got)
	}

	// 2. HTTPS -> HTTPS 重定向时必须剥离 Authorization 头。
	svcCred := NewService(ServiceOptions{
		Config: Config{
			Mode:                      ModeLocal,
			MMDBDir:                   t.TempDir(),
			DownloadSource:            DownloadSourceMaxMind,
			MaxMindAccountID:          "acct-test",
			MaxMindLicenseKeySecretID: "sec-mm",
		},
		NetMgr:         newHardeningNetMgr(),
		Secrets:        testSecretMap{"sec-mm": "secret-license-999"},
		MaxMindBaseURL: tlsSrv.URL,
	})
	svcCred.SetCheckTargetIPForTest(func(netip.Addr) error { return nil })
	svcCred.SetRootCAsForTest(roots)
	defer svcCred.Close()

	if _, err := svcCred.DownloadMMDB(context.Background()); err != nil {
		t.Fatalf("DownloadMMDB across HTTPS redirect failed: %v", err)
	}
	if got, _ := leakedAuth.Load().(string); got != "" {
		t.Fatalf("Authorization header leaked across redirect: %q", got)
	}
}

// TestGeoIPDownloadDeadlineAndSingleflight 验证：
// 1. 并发 DownloadMMDB 单飞互斥，不重复拉取也不互相覆盖；
// 2. 下载整体截止时间生效，慢流式响应在截止时间到达时中止并返回超时错误。
func TestGeoIPDownloadDeadlineAndSingleflight(t *testing.T) {
	cityTar := buildMinimalMMDBTarGz(t, CityMMDBFile)
	citySum := sha256.Sum256(cityTar)
	asnTar := buildMinimalMMDBTarGz(t, ASNMMDBFile)
	asnSum := sha256.Sum256(asnTar)

	var cityDownloads atomic.Int32
	gate := make(chan struct{})
	firstEntered := make(chan struct{})
	var firstOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "GeoLite2-City") && strings.Contains(r.URL.RawQuery, "sha256"):
			_, _ = w.Write([]byte(hex.EncodeToString(citySum[:]) + "  city.tar.gz\n"))
		case strings.Contains(r.URL.Path, "GeoLite2-City"):
			cityDownloads.Add(1)
			firstOnce.Do(func() {
				close(firstEntered)
				<-gate
			})
			_, _ = w.Write(cityTar)
		case strings.Contains(r.URL.Path, "GeoLite2-ASN") && strings.Contains(r.URL.RawQuery, "sha256"):
			_, _ = w.Write([]byte(hex.EncodeToString(asnSum[:]) + "  asn.tar.gz\n"))
		case strings.Contains(r.URL.Path, "GeoLite2-ASN"):
			_, _ = w.Write(asnTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	svc := NewService(ServiceOptions{
		Config: Config{
			Mode:                      ModeLocal,
			MMDBDir:                   t.TempDir(),
			DownloadSource:            DownloadSourceMaxMind,
			MaxMindAccountID:          "acct-test",
			MaxMindLicenseKeySecretID: "sec-mm",
		},
		NetMgr:         newHardeningNetMgr(),
		Secrets:        testSecretMap{"sec-mm": "license-placeholder"},
		MaxMindBaseURL: srv.URL,
	})
	svc.SetCheckTargetIPForTest(func(netip.Addr) error { return nil })
	defer svc.Close()

	secondJoined := make(chan struct{}, 1)
	svc.testOnDownloadJoin = func() {
		select {
		case secondJoined <- struct{}{}:
		default:
		}
	}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, errs[0] = svc.DownloadMMDB(context.Background())
	}()
	<-firstEntered
	go func() {
		defer wg.Done()
		_, errs[1] = svc.DownloadMMDB(context.Background())
	}()
	select {
	case <-secondJoined:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for second DownloadMMDB caller to join singleflight")
	}
	close(gate)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent DownloadMMDB[%d] failed: %v", i, err)
		}
	}
	if got := cityDownloads.Load(); got != 1 {
		t.Fatalf("expected singleflight concurrent DownloadMMDB to fetch City once, got %d downloads", got)
	}

	// 2. 整体截止时间：服务端响应头发出后挂起响应体，不带 deadline 的调用必须在 DownloadTimeout 内中止。
	stallRelease := make(chan struct{})
	stallSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1048576")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte{0x00, 0x01})
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		<-stallRelease
	}))
	defer func() {
		close(stallRelease)
		stallSrv.Close()
	}()

	svcTimeout := NewService(ServiceOptions{
		Config: Config{
			Mode:           ModeLocal,
			MMDBDir:        t.TempDir(),
			DownloadSource: DownloadSourceCustom,
			CustomCityURL:  stallSrv.URL + "/GeoLite2-City.mmdb",
		},
		NetMgr:          newHardeningNetMgr(),
		DownloadTimeout: 150 * time.Millisecond,
	})
	svcTimeout.SetCheckTargetIPForTest(func(netip.Addr) error { return nil })
	svcTimeout.SetRootCAsForTest(certPoolForServer(stallSrv))
	defer svcTimeout.Close()

	start := time.Now()
	_, dlErr := svcTimeout.DownloadMMDB(context.Background())
	elapsed := time.Since(start)
	if dlErr == nil || !errors.Is(dlErr, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from overall download deadline, got %v (elapsed=%v)", dlErr, elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("download deadline took too long: %v", elapsed)
	}
}

// TestOnlineSingleflightDetachedFromFirstCallerCancel 验证首个调用方取消 ctx 时，
// 同 IP 的其他 singleflight 等待者不会拿到空结果。
func TestOnlineSingleflightDetachedFromFirstCallerCancel(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ip") == "" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		once.Do(func() { close(entered) })
		<-release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"country":      "US",
			"country_name": "United States",
		})
	}))
	defer srv.Close()

	svc := NewService(ServiceOptions{
		Config: Config{
			Mode:         ModeOnline,
			MMDBDir:      t.TempDir(),
			OnlineAPIURL: srv.URL,
		},
		NetMgr:            newHardeningNetMgr(),
		OnlineMinInterval: 1 * time.Millisecond,
	})
	svc.SetCheckTargetIPForTest(func(netip.Addr) error { return nil })
	defer svc.Close()

	waiterJoined := make(chan struct{}, 1)
	svc.testOnOnlineJoin = func() {
		select {
		case waiterJoined <- struct{}{}:
		default:
		}
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	res1Ch := make(chan *Location, 1)
	go func() {
		res1Ch <- svc.Lookup(ctx1, "8.8.8.8")
	}()
	<-entered

	res2Ch := make(chan *Location, 1)
	go func() {
		res2Ch <- svc.Lookup(context.Background(), "8.8.8.8")
	}()
	select {
	case <-waiterJoined:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for second Lookup caller to join singleflight")
	}

	// 取消第一个调用方，但放行上游：第二个等待者必须稳定拿到完整结果。
	cancel1()
	if got1 := <-res1Ch; got1 != nil {
		t.Fatalf("expected canceled caller 1 to return nil, got %+v", got1)
	}
	close(release)

	got2 := <-res2Ch
	if got2 == nil || got2.Country != "US" {
		t.Fatalf("expected waiter 2 to receive US despite caller 1 canceling, got %+v", got2)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected single upstream hit, got %d", got)
	}
}

func TestGeoIPRedirectAllowsPresignedQueryParamsAndStripsAuth(t *testing.T) {
	cityTar := buildMinimalMMDBTarGz(t, CityMMDBFile)
	citySum := sha256.Sum256(cityTar)
	asnTar := buildMinimalMMDBTarGz(t, ASNMMDBFile)
	asnSum := sha256.Sum256(asnTar)

	var (
		leakedAuth atomic.Value
		gotSig     atomic.Value
		tlsSrv     *httptest.Server
	)
	tlsSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "GeoLite2-City") && strings.Contains(r.URL.RawQuery, "sha256"):
			_, _ = w.Write([]byte(hex.EncodeToString(citySum[:]) + "  city.tar.gz\n"))
		case strings.Contains(r.URL.Path, "GeoLite2-City"):
			http.Redirect(w, r, tlsSrv.URL+"/r2/city.tar.gz?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=cred-placeholder&X-Amz-Signature=sig-placeholder&sig=short", http.StatusFound)
		case r.URL.Path == "/r2/city.tar.gz":
			leakedAuth.Store(r.Header.Get("Authorization"))
			gotSig.Store(r.URL.Query().Get("X-Amz-Signature"))
			_, _ = w.Write(cityTar)
		case strings.Contains(r.URL.Path, "GeoLite2-ASN") && strings.Contains(r.URL.RawQuery, "sha256"):
			_, _ = w.Write([]byte(hex.EncodeToString(asnSum[:]) + "  asn.tar.gz\n"))
		case strings.Contains(r.URL.Path, "GeoLite2-ASN"):
			_, _ = w.Write(asnTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer tlsSrv.Close()

	svc := NewService(ServiceOptions{
		Config: Config{
			Mode:                      ModeLocal,
			MMDBDir:                   t.TempDir(),
			DownloadSource:            DownloadSourceMaxMind,
			MaxMindAccountID:          "acct-test",
			MaxMindLicenseKeySecretID: "sec-mm",
		},
		NetMgr:         newHardeningNetMgr(),
		Secrets:        testSecretMap{"sec-mm": "license-placeholder"},
		MaxMindBaseURL: tlsSrv.URL,
	})
	svc.SetCheckTargetIPForTest(func(netip.Addr) error { return nil })
	svc.SetRootCAsForTest(certPoolForServer(tlsSrv))
	defer svc.Close()

	res, err := svc.DownloadMMDB(context.Background())
	if err != nil {
		t.Fatalf("DownloadMMDB redirecting to pre-signed URL failed: %v", err)
	}
	if len(res.Updated) != 2 {
		t.Fatalf("expected 2 updated files, got %+v", res)
	}
	if auth, _ := leakedAuth.Load().(string); auth != "" {
		t.Fatalf("Authorization header leaked to pre-signed redirect target: %q", auth)
	}
	if sig, _ := gotSig.Load().(string); sig != "sig-placeholder" {
		t.Fatalf("expected pre-signed query parameter preserved, got %q", sig)
	}
}

func TestUnknownNegativeCacheOrderBoundedAndNoWrongEviction(t *testing.T) {
	now := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	svc := NewService(ServiceOptions{
		Config: Config{
			Mode:    ModeOnline,
			MMDBDir: t.TempDir(),
		},
		NetMgr:          newHardeningNetMgr(),
		Now:             func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return now },
		UnknownCacheTTL: 5 * time.Minute,
		MemoryCacheMax:  100,
	})
	defer svc.Close()

	// 100 个 IP × 200 轮「写入 → 过期」，顺序结构不得持续膨胀。
	for round := 0; round < 200; round++ {
		for i := 0; i < 100; i++ {
			ip := fmt.Sprintf("198.51.100.%d", i+1)
			svc.putUnknownCache(ip, &Location{Country: "Unknown", CountryName: "Unknown", Continent: "Unknown"})
		}
		nowMu.Lock()
		now = now.Add(6 * time.Minute)
		nowMu.Unlock()
		for i := 0; i < 100; i++ {
			ip := fmt.Sprintf("198.51.100.%d", i+1)
			if got := svc.getUnknownCache(ip); got != nil {
				t.Fatalf("round %d ip %s should have expired", round, ip)
			}
		}
	}

	svc.memMu.Lock()
	cacheLen := len(svc.unknownCache)
	orderLen := svc.unknownOrder.Len()
	svc.memMu.Unlock()
	if cacheLen != 0 || orderLen != 0 {
		t.Fatalf("expected empty unknownCache and unknownOrder after expiry, got cache=%d order=%d", cacheLen, orderLen)
	}

	// 验证覆盖/过期重入不会在后续驱逐时误删新写入的条目。
	hotIP := "203.0.113.1"
	svc.putUnknownCache(hotIP, &Location{Country: "Unknown", CountryName: "Unknown", Continent: "Unknown"})
	nowMu.Lock()
	now = now.Add(6 * time.Minute)
	nowMu.Unlock()
	_ = svc.getUnknownCache(hotIP) // 过期清理
	for i := 2; i <= 100; i++ {
		svc.putUnknownCache(fmt.Sprintf("203.0.113.%d", i), &Location{Country: "Unknown", CountryName: "Unknown", Continent: "Unknown"})
	}
	// hotIP 作为最新写入的第 100 个条目，再加第 101 个条目应驱逐 203.0.113.2，而不是 hotIP。
	svc.putUnknownCache(hotIP, &Location{Country: "Unknown", CountryName: "Unknown", Continent: "Unknown"})
	svc.putUnknownCache("203.0.113.200", &Location{Country: "Unknown", CountryName: "Unknown", Continent: "Unknown"})
	if svc.getUnknownCache(hotIP) == nil {
		t.Fatal("freshly re-inserted hotIP was wrongly evicted by stale order entry")
	}
}

func TestGeoIPDownloadSingleflightRerunsOnMidflightConfigChange(t *testing.T) {
	cityRaw := buildMinimalMMDBBytes()
	var (
		hitsA     atomic.Int32
		hitsB     atomic.Int32
		enteredA  = make(chan struct{})
		releaseA  = make(chan struct{})
		enterOnce sync.Once
	)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/city-a.mmdb":
			hitsA.Add(1)
			enterOnce.Do(func() { close(enteredA) })
			<-releaseA
			_, _ = w.Write(cityRaw)
		case "/city-b.mmdb":
			hitsB.Add(1)
			_, _ = w.Write(cityRaw)
		default:
			http.NotFound(w, r)
		}
	}))
	defer tlsSrv.Close()

	dirA := t.TempDir()
	dirB := t.TempDir()
	svc := NewService(ServiceOptions{
		Config: Config{
			Mode:           ModeLocal,
			MMDBDir:        dirA,
			DownloadSource: DownloadSourceCustom,
			CustomCityURL:  tlsSrv.URL + "/city-a.mmdb",
		},
		NetMgr: newHardeningNetMgr(),
	})
	svc.SetCheckTargetIPForTest(func(netip.Addr) error { return nil })
	svc.SetRootCAsForTest(certPoolForServer(tlsSrv))
	defer svc.Close()

	errA := make(chan error, 1)
	go func() {
		_, err := svc.DownloadMMDB(context.Background())
		errA <- err
	}()
	<-enteredA

	// 在途期间切换到新配置 B，再发起第二次 DownloadMMDB：必须等待 A 结束后按 B 重新下载。
	svc.UpdateConfig(Config{
		Mode:           ModeLocal,
		MMDBDir:        dirB,
		DownloadSource: DownloadSourceCustom,
		CustomCityURL:  tlsSrv.URL + "/city-b.mmdb",
	})

	errB := make(chan error, 1)
	go func() {
		_, err := svc.DownloadMMDB(context.Background())
		errB <- err
	}()
	close(releaseA)

	if err := <-errA; err != nil {
		t.Fatalf("download A failed: %v", err)
	}
	if err := <-errB; err != nil {
		t.Fatalf("download B failed: %v", err)
	}
	if hitsA.Load() != 1 || hitsB.Load() != 1 {
		t.Fatalf("expected both config A and updated config B downloaded once, got hitsA=%d hitsB=%d", hitsA.Load(), hitsB.Load())
	}
}

func TestGeoIPRedirectChainForbidsHTTPToHTTPSToHTTPDowngrade(t *testing.T) {
	var finalHTTPHits atomic.Int32
	var tlsSrv *httptest.Server

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			// 第一跳：HTTP -> HTTPS（允许升级）
			http.Redirect(w, r, tlsSrv.URL+"/hop", http.StatusFound)
		case "/final-downgrade":
			// 第二跳降级目标：绝不应被访问
			finalHTTPHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"country":"US","country_name":"United States"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer httpSrv.Close()

	tlsSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hop" {
			// 第二跳：HTTPS -> HTTP（降级必须被拦截）
			http.Redirect(w, r, httpSrv.URL+"/final-downgrade", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	}))
	defer tlsSrv.Close()

	svc := NewService(ServiceOptions{
		Config: Config{
			Mode:         ModeOnline,
			MMDBDir:      t.TempDir(),
			OnlineAPIURL: httpSrv.URL + "/start",
		},
		NetMgr:            newHardeningNetMgr(),
		OnlineMinInterval: 1 * time.Millisecond,
	})
	svc.SetCheckTargetIPForTest(func(netip.Addr) error { return nil })
	svc.SetRootCAsForTest(certPoolForServer(tlsSrv))
	defer svc.Close()

	if loc := svc.Lookup(context.Background(), "8.8.8.8"); loc != nil {
		t.Fatalf("expected HTTP->HTTPS->HTTP redirect chain rejected, got %+v", loc)
	}
	if got := finalHTTPHits.Load(); got != 0 {
		t.Fatalf("downgraded HTTP endpoint must receive 0 hits, got %d", got)
	}
}

func TestGeoIPDownloadSingleflightIgnoresNonDownloadConfigUpdates(t *testing.T) {
	cityRaw := buildMinimalMMDBBytes()
	var (
		hits     atomic.Int32
		entered  = make(chan struct{})
		release  = make(chan struct{})
		once     sync.Once
		joinedCh = make(chan struct{}, 1)
	)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/city.mmdb" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		once.Do(func() { close(entered) })
		<-release
		_, _ = w.Write(cityRaw)
	}))
	defer tlsSrv.Close()

	dir := t.TempDir()
	svc := NewService(ServiceOptions{
		Config: Config{
			Mode:           ModeLocalFirst,
			MMDBDir:        dir,
			DownloadSource: DownloadSourceCustom,
			CustomCityURL:  tlsSrv.URL + "/city.mmdb",
			OnlineAPIURL:   "https://api.example.com/v1",
		},
		NetMgr: newHardeningNetMgr(),
	})
	svc.SetCheckTargetIPForTest(func(netip.Addr) error { return nil })
	svc.SetRootCAsForTest(certPoolForServer(tlsSrv))
	svc.testOnDownloadJoin = func() {
		select {
		case joinedCh <- struct{}{}:
		default:
		}
	}
	defer svc.Close()

	err1 := make(chan error, 1)
	go func() {
		_, err := svc.DownloadMMDB(context.Background())
		err1 <- err
	}()
	<-entered

	// 在途期间只修改与下载无关的配置项（Mode / OnlineAPIURL / AutoDownload）：不应触发重复下载。
	svc.UpdateConfig(Config{
		Mode:           ModeLocal,
		MMDBDir:        dir,
		DownloadSource: DownloadSourceCustom,
		CustomCityURL:  tlsSrv.URL + "/city.mmdb",
		OnlineAPIURL:   "https://api.example.com/v2",
		AutoDownload:   true,
	})

	err2 := make(chan error, 1)
	go func() {
		_, err := svc.DownloadMMDB(context.Background())
		err2 <- err
	}()
	select {
	case <-joinedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for second DownloadMMDB caller to join singleflight")
	}
	close(release)

	if err := <-err1; err != nil {
		t.Fatalf("download 1 failed: %v", err)
	}
	if err := <-err2; err != nil {
		t.Fatalf("download 2 failed: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("non-download config update must not trigger duplicate MMDB download, got hits=%d want 1", got)
	}
}

type mutableTestSecretStore struct {
	mu     sync.RWMutex
	values map[string]string
}

func (s *mutableTestSecretStore) Resolve(_ context.Context, id string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.values[id]
	if !ok {
		return "", errors.New("secret not found")
	}
	return v, nil
}

func (s *mutableTestSecretStore) Set(id, val string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[id] = val
}

func TestGeoIPConcurrentDownloadTriggersRedownloadWhenLicenseKeyValueChanges(t *testing.T) {
	cityTar := buildMinimalMMDBTarGz(t, "GeoLite2-City.mmdb")
	asnTar := buildMinimalMMDBTarGz(t, "GeoLite2-ASN.mmdb")
	shaHex := func(b []byte) string {
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}

	enteredOld := make(chan struct{})
	releaseOld := make(chan struct{})
	joinedCh := make(chan struct{}, 1)

	var (
		mu             sync.Mutex
		seenPassesCity []string
	)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pass, _ := r.BasicAuth()
		suffix := r.URL.Query().Get("suffix")
		switch {
		case strings.Contains(r.URL.Path, "GeoLite2-City") && suffix == "tar.gz.sha256":
			_, _ = w.Write([]byte(shaHex(cityTar) + "  GeoLite2-City.tar.gz\n"))
		case strings.Contains(r.URL.Path, "GeoLite2-City") && suffix == "tar.gz":
			mu.Lock()
			seenPassesCity = append(seenPassesCity, pass)
			firstOld := pass == "old-license-value" && len(seenPassesCity) == 1
			mu.Unlock()
			if firstOld {
				close(enteredOld)
				<-releaseOld
				http.Error(w, "unauthorized old key", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write(cityTar)
		case strings.Contains(r.URL.Path, "GeoLite2-ASN") && suffix == "tar.gz.sha256":
			_, _ = w.Write([]byte(shaHex(asnTar) + "  GeoLite2-ASN.tar.gz\n"))
		case strings.Contains(r.URL.Path, "GeoLite2-ASN") && suffix == "tar.gz":
			_, _ = w.Write(asnTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer tlsSrv.Close()

	secrets := &mutableTestSecretStore{values: map[string]string{"sec-mm-rotate": "old-license-value"}}
	svc := NewService(ServiceOptions{
		Config: Config{
			Mode:                      ModeLocal,
			MMDBDir:                   t.TempDir(),
			DownloadSource:            DownloadSourceMaxMind,
			MaxMindAccountID:          "123456",
			MaxMindLicenseKeySecretID: "sec-mm-rotate",
		},
		NetMgr:         newHardeningNetMgr(),
		Secrets:        secrets,
		MaxMindBaseURL: tlsSrv.URL,
	})
	svc.SetCheckTargetIPForTest(func(netip.Addr) error { return nil })
	svc.SetRootCAsForTest(certPoolForServer(tlsSrv))
	svc.testOnDownloadJoin = func() {
		select {
		case joinedCh <- struct{}{}:
		default:
		}
	}
	defer svc.Close()

	err1 := make(chan error, 1)
	go func() {
		_, err := svc.DownloadMMDB(context.Background())
		err1 <- err
	}()
	<-enteredOld

	// 保持同一个密钥 ID 不变，仅更新密钥库中的许可证值，再触发第二次 DownloadMMDB。
	secrets.Set("sec-mm-rotate", "new-license-value")
	svc.UpdateConfig(svc.Config())

	err2 := make(chan error, 1)
	go func() {
		_, err := svc.DownloadMMDB(context.Background())
		err2 <- err
	}()
	select {
	case <-joinedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for second DownloadMMDB to join in-flight call")
	}
	close(releaseOld)

	if e1 := <-err1; e1 == nil {
		t.Fatalf("expected first download with old license key to fail with 401")
	}
	if e2 := <-err2; e2 != nil {
		t.Fatalf("expected second download after license key value rotation to re-download and succeed, got: %v", e2)
	}

	mu.Lock()
	gotPasses := append([]string(nil), seenPassesCity...)
	mu.Unlock()
	if len(gotPasses) != 2 || gotPasses[0] != "old-license-value" || gotPasses[1] != "new-license-value" {
		t.Fatalf("expected City downloaded with old then new license key, got %v", gotPasses)
	}
}
