package managed

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Derrors/ohmynet/internal/netx"
)

func TestConfigClientWhitelistEnforcement(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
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
		{http.MethodPut, "/configs"},
		{http.MethodPut, "/configs?force=true"},
		{http.MethodPut, "/proxies/Proxy"},
	}
	for _, tc := range allowed {
		if err := c.DoJSON(ctx, tc.method, srv.URL, tc.path, "tok", nil, nil); err != nil {
			t.Errorf("expected allowed %s %s to succeed, got %v", tc.method, tc.path, err)
		}
	}
	if hits != len(allowed) {
		t.Fatalf("expected %d hits for allowed requests, got %d", len(allowed), hits)
	}

	// 拒绝列表（绝不能发出网络请求）
	beforeHits := hits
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
	if hits != beforeHits {
		t.Fatalf("forbidden endpoints unexpectedly hit HTTP server (%d extra calls)", hits-beforeHits)
	}
}
