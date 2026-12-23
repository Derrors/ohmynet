package server_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Derrors/ohmynet/internal/core/server"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func setupPBAdminTestMux(t *testing.T, enablePBAdmin bool) http.Handler {
	t.Helper()
	app, svcs, _ := setupServerTestEnv(t)

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	// 模拟 PocketBase apis.Serve 默认挂载的 /_/{path...} 后台静态路由。
	pbRouter.GET("/_/{path...}", func(e *core.RequestEvent) error {
		return e.HTML(http.StatusOK, "<html>pocketbase-admin-ui</html>")
	})

	webFS := fstest.MapFS{
		"index.html": {Data: []byte("<!doctype html><div id=\"root\">ohmynet-spa</div>")},
	}
	se := &core.ServeEvent{App: app, Router: pbRouter}
	server.RegisterRoutesWithOptions(se, svcs, webFS, server.RouteOptions{
		EnablePBAdmin: enablePBAdmin,
	})

	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}
	return mux
}

func TestPBAdminBlockedByDefaultAndAllowableViaOption(t *testing.T) {
	t.Parallel()

	// 1. 默认配置下 /_ 及 /_/* 一律返回 404，不得暴露 PocketBase 内置管理后台或发 307 重定向。
	blockedMux := setupPBAdminTestMux(t, false)
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/_"},
		{http.MethodHead, "/_"},
		{http.MethodGet, "/_/"},
		{http.MethodGet, "/_/index.html"},
		{http.MethodGet, "/_/assets/index.js"},
		{http.MethodPost, "/_/"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		blockedMux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("default %s %q expected 404, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "pocketbase-admin-ui") {
			t.Fatalf("default %s %q leaked PocketBase admin UI", tc.method, tc.path)
		}
	}

	// 非 /_/ 的正常 SPA 路径不受影响。
	spaReq := httptest.NewRequest(http.MethodGet, "/", nil)
	spaRec := httptest.NewRecorder()
	blockedMux.ServeHTTP(spaRec, spaReq)
	if spaRec.Code != http.StatusOK || !strings.Contains(spaRec.Body.String(), "ohmynet-spa") {
		t.Fatalf("root SPA expected 200, got %d: %s", spaRec.Code, spaRec.Body.String())
	}

	// 2. 显式 EnablePBAdmin=true 时放行 /_/ 管理后台。
	allowedMux := setupPBAdminTestMux(t, true)
	req := httptest.NewRequest(http.MethodGet, "/_/", nil)
	rec := httptest.NewRecorder()
	allowedMux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "pocketbase-admin-ui") {
		t.Fatalf("enabled /_/ expected 200 with admin UI, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. 验证 serve --help 暴露 --enable-pb-admin 且声明默认关闭。
	rt := server.NewRuntime([]string{"serve", "--dir", filepath.Join(t.TempDir(), "data")}, nil)
	var out bytes.Buffer
	rt.RootCmd.SetOut(&out)
	rt.RootCmd.SetErr(&out)
	if err := rt.Execute([]string{"serve", "--help"}); err != nil {
		t.Fatalf("serve --help error: %v", err)
	}
	if !strings.Contains(out.String(), "--enable-pb-admin") || !strings.Contains(out.String(), "OHMYNET_ENABLE_PB_ADMIN") {
		t.Fatalf("serve --help missing --enable-pb-admin flag:\n%s", out.String())
	}
}
