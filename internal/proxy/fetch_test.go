package proxy_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/proxy"
)

func TestValidateSubscriptionTargetIPSSRFTable(t *testing.T) {
	t.Parallel()
	// 覆盖每类被拒的 SSRF 地址，以及 allow_private 放行范围。
	strictDenied := []string{
		"127.0.0.1",
		"127.255.255.254",
		"::1",
		"10.0.0.1",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.1.10",
		"fc00::1",
		"fd12:3456::1",
		"169.254.1.1",
		"169.254.169.254", // AWS/GCP/Azure metadata
		"100.100.100.200", // Alibaba Cloud metadata
		"fd00:ec2::254",   // AWS IPv6 metadata
		"fe80::1",
		"100.64.0.1",      // CGNAT
		"198.18.0.1",      // fake-ip
		"198.19.255.254",  // fake-ip
		"224.0.0.1",       // multicast
		"ff02::1",         // IPv6 multicast
		"0.0.0.0",         // unspecified
		"::",              // unspecified
		"240.0.0.1",       // reserved
		"255.255.255.255", // broadcast
		"::ffff:127.0.0.1",
		"::ffff:192.0.2.1",
		"64:ff9b::192.0.2.1",
		"2002:c000:0201::1",
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2",
	}
	for _, raw := range strictDenied {
		ip := netip.MustParseAddr(raw)
		if err := proxy.ValidateSubscriptionTargetIP(ip, false); !errors.Is(err, proxy.ErrForbiddenSSRF) {
			t.Errorf("strict SSRF expected ErrForbiddenSSRF for %s, got %v", raw, err)
		}
	}

	strictAllowed := []string{
		"192.0.2.10",
		"198.51.100.20",
		"203.0.113.30",
		"2001:db8::10",
	}
	for _, raw := range strictAllowed {
		ip := netip.MustParseAddr(raw)
		if err := proxy.ValidateSubscriptionTargetIP(ip, false); err != nil {
			t.Errorf("strict SSRF expected %s allowed, got %v", raw, err)
		}
	}

	// allow_private=true 放行回环、RFC 1918 私网与非 fake-ip IPv6 ULA，但仍拦截云元数据、组播、未指定与 IPv4/IPv6 fake-ip。
	for _, raw := range []string{"127.0.0.1", "::1", "10.0.0.5", "172.31.89.10", "192.168.1.20", "fd12:3456::1"} {
		if err := proxy.ValidateSubscriptionTargetIP(netip.MustParseAddr(raw), true); err != nil {
			t.Errorf("allow_private expected %s allowed, got %v", raw, err)
		}
	}
	for _, raw := range []string{"169.254.169.254", "100.100.100.200", "fd00:ec2::254", "198.18.0.1", "fc00::1", "0.0.0.0", "224.0.0.1"} {
		if err := proxy.ValidateSubscriptionTargetIP(netip.MustParseAddr(raw), true); !errors.Is(err, proxy.ErrForbiddenSSRF) {
			t.Errorf("allow_private expected %s still rejected, got %v", raw, err)
		}
	}
}

type noRouteTestSysNet struct{}

func (noRouteTestSysNet) Links() ([]netx.LinkInfo, error)         { return nil, nil }
func (noRouteTestSysNet) Addrs(string) ([]netx.IPAddrInfo, error) { return nil, nil }
func (noRouteTestSysNet) Routes(int, int) ([]netx.RouteInfo, error) {
	return nil, nil
}
func (noRouteTestSysNet) Rules(int) ([]netx.RuleInfo, error) { return nil, nil }
func (noRouteTestSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{}, errors.New("no route in test")
}
func (noRouteTestSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return nil, nil }

func TestSubscriptionFetcherSSRFRedirectsTimeoutLimitAndUserInfo(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var nonLoopbackDials atomic.Int32
	netMgr := netx.NewManager(netx.Config{
		Sys: noRouteTestSysNet{},
		Tracer: netx.NewTracer(true, nil, func(ev netx.TraceEvent) {
			if ev.Kind == "dial" && !strings.HasPrefix(ev.RemoteAddr, "127.0.0.1:") && !strings.HasPrefix(ev.RemoteAddr, "[::1]:") {
				nonLoopbackDials.Add(1)
			}
		}),
	})
	t.Cleanup(func() {
		if got := nonLoopbackDials.Load(); got != 0 {
			t.Errorf("SSRF test unexpectedly dialed %d non-loopback target(s)", got)
		}
	})

	// 1. 严格模式下禁止直接访问回环或解析到私网的域名（绝不触达服务端）。
	var unexpectedHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			if r.Header.Get("User-Agent") != proxy.DefaultUserAgent {
				http.Error(w, "bad ua", http.StatusBadRequest)
				return
			}
			if r.Header.Get("X-Custom") != "hello" {
				http.Error(w, "missing custom header", http.StatusBadRequest)
				return
			}
			w.Header().Set("Subscription-Userinfo", "upload=100; download=200; total=10000; expire=1893456000")
			_, _ = w.Write([]byte("proxies:\n  - {name: HK-1, type: ss, server: 192.0.2.1, port: 443, cipher: aes-256-gcm, password: p}\n"))
		case "/redirect-meta":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
		case "/redirect-private-domain":
			http.Redirect(w, r, "http://internal.example.com/sub", http.StatusFound)
		case "/redirect-loop":
			http.Redirect(w, r, "/redirect-loop", http.StatusFound)
		case "/oversize":
			_, _ = w.Write(bytes.Repeat([]byte("x"), 2048))
		case "/slow":
			time.Sleep(250 * time.Millisecond)
			_, _ = w.Write([]byte("ok"))
		default:
			unexpectedHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	// 解析器：internal.example.com 解析到私网 10.0.0.9，public.example.com 解析到 127.0.0.1（模拟）。
	privResolver := func(_ context.Context, host string, _ int) ([]netip.Addr, error) {
		if strings.EqualFold(host, "internal.example.com") {
			return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
		}
		if strings.EqualFold(host, "fakeip.example.com") {
			return []netip.Addr{netip.MustParseAddr("198.18.0.55")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}

	fetcher := proxy.NewSubscriptionFetcher(netMgr, privResolver)

	// 1a. allow_private=false 拦截回环与 DNS 解析到私网/fake-ip（服务端不应收到请求）。
	for _, u := range []string{
		srv.URL + "/blocked",
		"http://internal.example.com/sub",
		"http://fakeip.example.com/sub",
		"http://localhost/sub",
		"http://169.254.169.254/latest/meta-data",
	} {
		_, err := fetcher.Fetch(ctx, proxy.FetchRequest{URL: u, AllowPrivate: false})
		if !errors.Is(err, proxy.ErrForbiddenSSRF) {
			t.Errorf("expected ErrForbiddenSSRF for %s, got %v", u, err)
		}
	}
	if unexpectedHits.Load() != 0 {
		t.Fatalf("expected 0 hits on server for SSRF-blocked URLs, got %d", unexpectedHits.Load())
	}

	// 1b. 错误消息脱敏：包含私密 query token 的 URL 绝不能出现在错误文本中。
	secretToken := "TOP_SECRET_SUB_TOKEN_999"
	_, err := fetcher.Fetch(ctx, proxy.FetchRequest{
		URL:          srv.URL + "/blocked?token=" + secretToken,
		AllowPrivate: false,
	})
	if err == nil || strings.Contains(err.Error(), secretToken) {
		t.Fatalf("expected error without secret token, got: %v", err)
	}

	// 2. allow_private=true 正常抓取 + User-Agent + 自定义 Header + subscription-userinfo 解析。
	res, err := fetcher.Fetch(ctx, proxy.FetchRequest{
		URL:          srv.URL + "/ok",
		Headers:      map[string]string{"X-Custom": "hello"},
		AllowPrivate: true,
	})
	if err != nil {
		t.Fatalf("Fetch(/ok): %v", err)
	}
	if res.UserInfo == nil || res.UserInfo.Upload != 100 || res.UserInfo.Download != 200 || res.UserInfo.Total != 10000 || res.UserInfo.Expire != 1893456000 {
		t.Fatalf("unexpected UserInfo: %+v", res.UserInfo)
	}

	// 3. 重定向到云元数据（169.254.169.254）即便 allow_private=true 也必须被 SSRF 拦截。
	_, err = fetcher.Fetch(ctx, proxy.FetchRequest{
		URL:          srv.URL + "/redirect-meta",
		AllowPrivate: true,
	})
	if !errors.Is(err, proxy.ErrForbiddenSSRF) {
		t.Fatalf("expected ErrForbiddenSSRF on redirect to metadata, got %v", err)
	}

	// 4. 超过 5 次重定向被拒绝。
	_, err = fetcher.Fetch(ctx, proxy.FetchRequest{
		URL:          srv.URL + "/redirect-loop",
		AllowPrivate: true,
	})
	if !errors.Is(err, proxy.ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects, got %v", err)
	}

	// 5. 响应体超过上限中止报错。
	_, err = fetcher.Fetch(ctx, proxy.FetchRequest{
		URL:          srv.URL + "/oversize",
		AllowPrivate: true,
		MaxBytes:     1024,
	})
	if !errors.Is(err, proxy.ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got %v", err)
	}

	// 6. 超时返回错误。
	_, err = fetcher.Fetch(ctx, proxy.FetchRequest{
		URL:          srv.URL + "/slow",
		AllowPrivate: true,
		Timeout:      60 * time.Millisecond,
	})
	if err == nil {
		t.Fatalf("expected timeout error")
	}

	// 7. HTTPS -> HTTP 降级重定向被拒绝。
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/ok", http.StatusFound)
	}))
	defer tlsSrv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())
	tlsFetcher := proxy.NewSubscriptionFetcher(netMgr, nil)
	tlsFetcher.SetRootCAs(pool)

	_, err = tlsFetcher.Fetch(ctx, proxy.FetchRequest{
		URL:          tlsSrv.URL + "/downgrade",
		AllowPrivate: true,
	})
	if !errors.Is(err, proxy.ErrHTTPSDowngrade) {
		t.Fatalf("expected ErrHTTPSDowngrade on https->http redirect, got %v", err)
	}
}

func loopbackFetchResolver(_ context.Context, _ string, _ int) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// 跨源重定向时不得把自定义认证请求头带到第三方主机。
func TestSubscriptionFetchStripsAuthHeadersOnCrossOriginRedirect(t *testing.T) {
	t.Parallel()
	var gotB http.Header
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotB = r.Header.Clone()
		_, _ = w.Write([]byte("proxies: []\n"))
	}))
	defer b.Close()
	bu, _ := url.Parse(b.URL)
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://third-party.example.org:"+bu.Port()+"/x", http.StatusFound)
	}))
	defer a.Close()
	au, _ := url.Parse(a.URL)

	f := proxy.NewSubscriptionFetcher(netx.NewManager(netx.Config{Sys: noRouteTestSysNet{}}), loopbackFetchResolver)
	_, err := f.Fetch(context.Background(), proxy.FetchRequest{
		URL:          "http://sub.example.com:" + au.Port() + "/s",
		Headers:      map[string]string{"X-Token": "SENTINEL-HDR", "Authorization": "Bearer SENTINEL-AUTH", "Proxy-Authorization": "Basic SENTINEL-PA"},
		AllowPrivate: true,
	})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	for _, k := range []string{"X-Token", "Authorization", "Proxy-Authorization"} {
		if v := gotB.Get(k); v != "" {
			t.Errorf("cross-origin redirect target received %s=%q", k, v)
		}
	}
}

// gzip 压缩炸弹（解压后超过响应体积上限）必须被拒绝。
func TestSubscriptionFetchRejectsGzipBomb(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	chunk := make([]byte, 1<<20)
	for i := range chunk {
		chunk[i] = 'a'
	}
	_, _ = zw.Write([]byte("proxies:\n# "))
	for i := 0; i < 64; i++ {
		_, _ = zw.Write(chunk)
	}
	_ = zw.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(buf.Bytes())
	}))
	defer srv.Close()
	f := proxy.NewSubscriptionFetcher(netx.NewManager(netx.Config{Sys: noRouteTestSysNet{}}), nil)
	_, err := f.Fetch(context.Background(), proxy.FetchRequest{URL: srv.URL, AllowPrivate: true})
	if !errors.Is(err, proxy.ErrResponseTooLarge) {
		t.Errorf("gzip bomb not rejected as too large: %v", err)
	}
}

// 十进制/八进制/十六进制 IPv4 与回环 IPv6 变体主机写法均须被拒绝，绝不能连接到本地回环。
func TestSubscriptionFetchRejectsNumericLoopbackHostForms(t *testing.T) {
	t.Parallel()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("proxies: []\n"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	f := proxy.NewSubscriptionFetcher(netx.NewManager(netx.Config{Sys: noRouteTestSysNet{}, DNSUpstreams: []string{"127.0.0.1:1"}, LocalHostLookup: func(_ context.Context, _ string) ([]netip.Addr, error) {
		return nil, errors.New("blocked in test")
	}}), nil)
	for _, h := range []string{"2130706433", "0177.0.0.1", "0x7f.1", "[::ffff:127.0.0.1]", "[::1]", "127.1"} {
		if _, err := f.Fetch(context.Background(), proxy.FetchRequest{URL: "http://" + h + ":" + u.Port() + "/"}); err == nil {
			t.Errorf("expected numeric/loopback host %q rejected, got nil", h)
		}
	}
	if hits != 0 {
		t.Errorf("loopback reached %d times via numeric host forms", hits)
	}
}
