package proxy_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"

	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/proxy"
)

func zzLoopResolver(_ context.Context, host string, _ int) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// 审阅探针：跨源重定向是否把 headers_secret 中的自定义认证头带到第三方主机。
func TestZZReviewCrossOriginCustomHeaderLeak(t *testing.T) {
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

	f := proxy.NewSubscriptionFetcher(netx.NewManager(netx.Config{Sys: noRouteTestSysNet{}}), zzLoopResolver)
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

// 审阅探针：gzip 压缩炸弹（解压后 > 10 MiB）是否被拒绝。
func TestZZReviewGzipBomb(t *testing.T) {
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
	t.Logf("compressed size=%d", buf.Len())
	f := proxy.NewSubscriptionFetcher(netx.NewManager(netx.Config{Sys: noRouteTestSysNet{}}), nil)
	_, err := f.Fetch(context.Background(), proxy.FetchRequest{URL: srv.URL, AllowPrivate: true})
	if !errors.Is(err, proxy.ErrResponseTooLarge) {
		t.Errorf("gzip bomb not rejected as too large: %v", err)
	}
}

// 审阅探针：十进制 / 八进制 IPv4 主机写法（应在拨号阶段被拒或无法解析，不能连到回环）。
func TestZZReviewNumericHostForms(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("proxies: []\n"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	f := proxy.NewSubscriptionFetcher(netx.NewManager(netx.Config{Sys: noRouteTestSysNet{}, DNSUpstreams: []string{"127.0.0.1:1"}, LocalHostLookup: func(_ context.Context, h string) ([]netip.Addr, error) {
		t.Logf("local lookup %q", h)
		return nil, errors.New("blocked in probe")
	}}), nil)
	for _, h := range []string{"2130706433", "0177.0.0.1", "0x7f.1", "[::ffff:127.0.0.1]", "[::1]", "127.1"} {
		_, err := f.Fetch(context.Background(), proxy.FetchRequest{URL: "http://" + h + ":" + u.Port() + "/"})
		t.Logf("%s -> %v", h, err)
	}
	if hits != 0 {
		t.Errorf("loopback reached %d times via numeric host forms", hits)
	}
}
