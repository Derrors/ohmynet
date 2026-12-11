package managed

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Derrors/ohmynet/internal/netx"
)

func TestConfigClientWhitelistEnforcement(t *testing.T) {
	var (
		mu   sync.Mutex
		hits []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer tok" {
			mu.Lock()
			hits = append(hits, r.Method+" "+r.URL.RequestURI())
			mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := newConfigClient(netx.NewManager(netx.Config{}))
	ctx := context.Background()

	// 允许列表
	allowed := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/proxies"},
		{http.MethodGet, "/rules"},
		{http.MethodGet, "/providers/proxies"},
		{http.MethodPut, "/configs"},
		{http.MethodPut, "/configs?force=true"},
		{http.MethodPut, "/proxies/Proxy"},
	}
	for _, tc := range allowed {
		if err := c.DoJSON(ctx, tc.method, srv.URL, tc.path, "tok", nil, nil); err != nil {
			t.Errorf("expected allowed %s %s to succeed, got %v", tc.method, tc.path, err)
		}
	}
	mu.Lock()
	gotAllowed := len(hits)
	mu.Unlock()
	if gotAllowed != len(allowed) {
		t.Fatalf("expected %d hits for allowed requests, got %d (%v)", len(allowed), gotAllowed, hits)
	}

	// 拒绝列表（绝不能发出网络请求）
	beforeHits := gotAllowed
	forbidden := []struct {
		method string
		path   string
	}{
		{http.MethodDelete, "/connections"},
		{http.MethodDelete, "/connections/123"},
		{http.MethodPost, "/configs"},
		{http.MethodPatch, "/configs"},
		{http.MethodPut, "/configs?force=false&other=1"},
		{http.MethodPut, "/providers/proxies/sub1"},
		{http.MethodPut, "/proxies/"},
		{http.MethodPut, "/proxies/a/b"},
		{http.MethodPut, "/proxies/.."},
		{http.MethodGet, "/version"},
		{http.MethodGet, "/connections"},
		{http.MethodGet, "/proxies?extra=1"},
		{http.MethodPost, "/restart"},
	}
	for _, tc := range forbidden {
		err := c.DoJSON(ctx, tc.method, srv.URL, tc.path, "tok", nil, nil)
		if !errors.Is(err, ErrWriteMethodForbidden) {
			t.Errorf("expected ErrWriteMethodForbidden for %s %s, got %v", tc.method, tc.path, err)
		}
	}
	mu.Lock()
	afterHits := len(hits)
	mu.Unlock()
	if afterHits != beforeHits {
		t.Fatalf("forbidden endpoints unexpectedly hit HTTP server (%d extra calls: %v)", afterHits-beforeHits, hits[beforeHits:])
	}
}

// TestConfigClientRejectsControllerURLQueryAndFragment 覆盖 B1 #4：
// 配置写客户端（mihomo/managed）对含 ?x=、?、#x、# 的 controller_url 一律拒绝且零网络请求。
func TestConfigClientRejectsControllerURLQueryAndFragment(t *testing.T) {
	var (
		mu   sync.Mutex
		hits []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := newConfigClient(netx.NewManager(netx.Config{}))
	ctx := context.Background()

	badBaseURLs := []string{
		srv.URL + "/configs?x=",
		srv.URL + "/configs?",
		srv.URL + "?x=1",
		srv.URL + "?",
		srv.URL + "#frag",
		srv.URL + "#",
	}
	for _, base := range badBaseURLs {
		if err := c.DoJSON(ctx, http.MethodPut, base, "/proxies/Proxy", "tok", map[string]string{"name": "A"}, nil); err == nil {
			t.Errorf("ConfigClient PUT /proxies/Proxy with base %q expected error, got nil", base)
		}
		if err := c.DoJSON(ctx, http.MethodPut, base, "/configs?force=true", "tok", map[string]string{"path": "/etc/mihomo/config.yaml"}, nil); err == nil {
			t.Errorf("ConfigClient PUT /configs?force=true with base %q expected error, got nil", base)
		}
		if err := c.DoJSON(ctx, http.MethodGet, base, "/proxies", "tok", nil, nil); err == nil {
			t.Errorf("ConfigClient GET /proxies with base %q expected error, got nil", base)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 0 {
		t.Fatalf("ConfigClient unexpectedly sent %d requests for invalid base URLs: %v", len(hits), hits)
	}
}

// TestConfigClientRedactsUpstreamErrorBody 覆盖 M4b review-1 B1：
// PUT /configs 返回 400 且 body 带明文订阅 URL 时，错误信息必须保留已脱敏的 URL 且不含明文哨兵。
func TestConfigClientRedactsUpstreamErrorBody(t *testing.T) {
	const sentinel = "SENTINEL_MANAGED_CLIENT_TOK_400"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"Get \"http://sub.example.com/s?token=` + sentinel + `\": EOF"}`))
	}))
	defer srv.Close()

	c := newConfigClient(netx.NewManager(netx.Config{}))
	err := c.DoJSON(context.Background(), http.MethodPut, srv.URL, "/configs?force=true", "tok", map[string]string{"path": "/etc/mihomo/config.yaml"}, nil)
	if err == nil {
		t.Fatal("expected error for HTTP 400")
	}
	msg := err.Error()
	if strings.Contains(msg, sentinel) {
		t.Fatalf("sentinel leaked in ConfigClient error: %s", msg)
	}
	if !strings.Contains(msg, "HTTP 400") || !strings.Contains(msg, "http://sub.example.com/«redacted:") {
		t.Fatalf("expected HTTP 400 + redacted URL in ConfigClient error, got: %s", msg)
	}
}
