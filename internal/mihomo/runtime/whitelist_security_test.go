package runtime_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	mruntime "github.com/Derrors/ohmynet/internal/mihomo/runtime"
	"github.com/Derrors/ohmynet/internal/netx"
)

type recordedWhitelistReq struct {
	method string
	path   string
	query  string
}

const whitelistTestSecret = "runtime-whitelist-test-secret"

func newWhitelistRecorder(t *testing.T, expectedSecret string) (*httptest.Server, func() []recordedWhitelistReq) {
	t.Helper()
	var mu sync.Mutex
	var got []recordedWhitelistReq
	wantAuth := "Bearer " + expectedSecret
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != wantAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		got = append(got, recordedWhitelistReq{r.Method, r.URL.Path, r.URL.RawQuery})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []recordedWhitelistReq {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedWhitelistReq(nil), got...)
	}
}

// controller_url 携带路径或 query 时，任何运行时调用都不得到达白名单以外的路径（尤其是 PUT /configs）。
func TestControllerURLQueryCannotEscapeWhitelist(t *testing.T) {
	srv, recorded := newWhitelistRecorder(t, whitelistTestSecret)
	c := mruntime.NewClient(netx.NewManager(netx.Config{}))
	ctx := context.Background()

	_ = c.SelectProxy(ctx, srv.URL+"/configs?x=", whitelistTestSecret, "PROXY", "HK-01")
	_ = c.UpdateProxyProvider(ctx, srv.URL+"/configs?force=true&x=", whitelistTestSecret, "sub-a")
	_, _ = c.GetProxies(ctx, srv.URL+"/dns/query?name=example.com&x=", whitelistTestSecret)

	for _, r := range recorded() {
		switch r.path {
		case "/proxies", "/providers/proxies":
			continue
		}
		if strings.HasPrefix(r.path, "/proxies/") || strings.HasPrefix(r.path, "/providers/proxies/") {
			continue
		}
		t.Errorf("runtime client reached non-whitelisted endpoint: %s %s?%s", r.method, r.path, r.query)
	}
}

// mihomo 返回 3xx 时不得跟随重定向到白名单以外的路径。
func TestRuntimeRedirectNotFollowed(t *testing.T) {
	var hitConfigs bool
	var mu sync.Mutex
	wantAuth := "Bearer " + whitelistTestSecret
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != wantAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/configs" {
			mu.Lock()
			hitConfigs = true
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Redirect(w, r, "/configs", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c := mruntime.NewClient(netx.NewManager(netx.Config{}))
	err := c.SelectProxy(context.Background(), srv.URL, whitelistTestSecret, "PROXY", "HK-01")
	if err == nil {
		t.Error("expected error on 307 redirect")
	}
	if _, err := c.DialLogsWS(context.Background(), srv.URL, whitelistTestSecret, "info"); err == nil {
		t.Error("expected logs WS dial to fail on redirect")
	}
	mu.Lock()
	defer mu.Unlock()
	if hitConfigs {
		t.Error("redirect was followed to /configs")
	}
}

// 名称中的特殊字符经 PathEscape 后不会拼出白名单外的端点。
func TestRuntimeSegmentEscaping(t *testing.T) {
	srv, recorded := newWhitelistRecorder(t, whitelistTestSecret)
	c := mruntime.NewClient(netx.NewManager(netx.Config{}))
	ctx := context.Background()
	names := []string{"a?b=c", "a#frag", "a;b", "%2e%2e", "%252F", "a b", "香港 01", "..", ".", "", "a/../../configs", "a%2Fb", "x\x00"}
	for _, n := range names {
		_ = c.SelectProxy(ctx, srv.URL, whitelistTestSecret, n, "m")
		_, _ = c.DelayProxy(ctx, srv.URL, whitelistTestSecret, n, "http://example.com/204", 1000)
	}
	for _, r := range recorded() {
		segs := strings.Split(strings.TrimPrefix(r.path, "/"), "/")
		if segs[0] != "proxies" || len(segs) < 2 || len(segs) > 3 {
			t.Errorf("unexpected endpoint %s %s?%s", r.method, r.path, r.query)
		}
		if r.method == http.MethodPut && r.query != "" {
			t.Errorf("PUT carried query: %s %s?%s", r.method, r.path, r.query)
		}
	}
}
