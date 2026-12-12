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

type reviewRecorded struct {
	method string
	path   string
	query  string
}

const reviewTestSecret = "zz-review-whitelist-secret"

func newReviewRecorder(t *testing.T, expectedSecret string) (*httptest.Server, func() []reviewRecorded) {
	t.Helper()
	var mu sync.Mutex
	var got []reviewRecorded
	wantAuth := "Bearer " + expectedSecret
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != wantAuth {
			t.Logf("ignoring external probe without test secret: %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		got = append(got, reviewRecorded{r.Method, r.URL.Path, r.URL.RawQuery})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []reviewRecorded {
		mu.Lock()
		defer mu.Unlock()
		return append([]reviewRecorded(nil), got...)
	}
}

// 审阅探针：controller_url 中携带 query（ValidateControllerURL 只拒绝 token/secret/auth 等键名）时，
// doWhitelistedJSON 以字符串拼接 baseURL+pathWithQuery，白名单路径被吞进 query，实际请求打到 controller_url 自身的路径。
// 期望：任何运行时调用都不得到达白名单以外的路径（尤其是 PUT /configs）。
func TestReviewControllerURLQueryEscapesWhitelist(t *testing.T) {
	srv, recorded := newReviewRecorder(t, reviewTestSecret)
	c := mruntime.NewClient(netx.NewManager(netx.Config{}))
	ctx := context.Background()

	// 1) SelectProxy（PUT）→ 实际为 PUT /configs，mihomo 收到空 path/payload 时会从默认路径重载配置。
	_ = c.SelectProxy(ctx, srv.URL+"/configs?x=", reviewTestSecret, "PROXY", "HK-01")
	// 2) UpdateProxyProvider（PUT）同理。
	_ = c.UpdateProxyProvider(ctx, srv.URL+"/configs?force=true&x=", reviewTestSecret, "sub-a")
	// 3) GET 型调用可被引到 /dns/query 等非白名单只读接口。
	_, _ = c.GetProxies(ctx, srv.URL+"/dns/query?name=example.com&x=", reviewTestSecret)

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

// 审阅探针：mihomo 返回 3xx 时不得跟随到白名单以外（预期通过，作为已检查项证据）。
func TestReviewRuntimeRedirectNotFollowed(t *testing.T) {
	var hitConfigs bool
	var mu sync.Mutex
	wantAuth := "Bearer " + reviewTestSecret
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != wantAuth {
			t.Logf("ignoring external probe without test secret: %s %s", r.Method, r.URL.RequestURI())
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
	err := c.SelectProxy(context.Background(), srv.URL, reviewTestSecret, "PROXY", "HK-01")
	if err == nil {
		t.Error("expected error on 307 redirect")
	}
	if _, err := c.DialLogsWS(context.Background(), srv.URL, reviewTestSecret, "info"); err == nil {
		t.Error("expected logs WS dial to fail on redirect")
	}
	mu.Lock()
	defer mu.Unlock()
	if hitConfigs {
		t.Error("redirect was followed to /configs")
	}
}

// 审阅探针：名称中的特殊字符经 PathEscape 后不会拼出其他端点（预期通过）。
func TestReviewSegmentEscaping(t *testing.T) {
	srv, recorded := newReviewRecorder(t, reviewTestSecret)
	c := mruntime.NewClient(netx.NewManager(netx.Config{}))
	ctx := context.Background()
	names := []string{"a?b=c", "a#frag", "a;b", "%2e%2e", "%252F", "a b", "香港 01", "..", ".", "", "a/../../configs", "a%2Fb", "x\x00"}
	for _, n := range names {
		_ = c.SelectProxy(ctx, srv.URL, reviewTestSecret, n, "m")
		_, _ = c.DelayProxy(ctx, srv.URL, reviewTestSecret, n, "http://example.com/204", 1000)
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
