package server_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/core/version"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func setupServerTestMux(t *testing.T) (core.App, http.Handler) {
	t.Helper()
	rootDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(rootDir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	svcs, err := server.NewServices(app, mk, nil)
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	t.Cleanup(svcs.Stop)
	server.RegisterHooks(svcs)

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	webFS := fstest.MapFS{
		"index.html":    {Data: []byte("<!doctype html><div id=\"root\">ohmynet-spa</div>")},
		"assets/app.js": {Data: []byte("console.log('ok');")},
	}
	se := &core.ServeEvent{App: app, Router: pbRouter}
	server.RegisterRoutes(se, svcs, webFS)

	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}
	return app, mux
}

func TestHealthEndpointGuestAndSuperuser(t *testing.T) {
	origVer, origCommit, origTime := version.Version, version.Commit, version.BuildTime
	version.Version = "0.1.0-test"
	version.Commit = "abc1234"
	version.BuildTime = "2026-12-09T12:00:00Z"
	t.Cleanup(func() {
		version.Version = origVer
		version.Commit = origCommit
		version.BuildTime = origTime
	})

	app, mux := setupServerTestMux(t)

	// 1. 未登录可访问 /api/health，保留 PocketBase 外壳并在 data 中含版本三字段。
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("guest /api/health status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var guestResp struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &guestResp); err != nil {
		t.Fatalf("unmarshal guest health: %v", err)
	}
	if guestResp.Code != 200 || guestResp.Message == "" {
		t.Fatalf("expected PocketBase envelope {code, message, data}, got: %+v", guestResp)
	}
	if guestResp.Data["version"] != "0.1.0-test" || guestResp.Data["commit"] != "abc1234" || guestResp.Data["build_time"] != "2026-12-09T12:00:00Z" {
		t.Fatalf("unexpected version fields in guest health data: %+v", guestResp.Data)
	}
	if _, exists := guestResp.Data["canBackup"]; exists {
		t.Fatalf("guest response should not expose superuser-only canBackup field")
	}

	// 2. Superuser 请求 /api/health 时，PocketBase 原有字段（canBackup、realIP、possibleProxyHeader）与版本三字段均存在。
	suCol, err := app.FindCollectionByNameOrId(core.CollectionNameSuperusers)
	if err != nil {
		t.Fatal(err)
	}
	su := core.NewRecord(suCol)
	su.SetEmail("super@example.com")
	su.SetPassword("SuperPass123!")
	if err := app.Save(su); err != nil {
		t.Fatal(err)
	}
	suToken, err := su.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.Header.Set("Authorization", "Bearer "+suToken)
	req.Header.Set("X-Forwarded-For", "192.0.2.50")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("superuser /api/health status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var suResp struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &suResp); err != nil {
		t.Fatalf("unmarshal superuser health: %v", err)
	}
	for _, field := range []string{"canBackup", "realIP", "possibleProxyHeader", "version", "commit", "build_time"} {
		if _, ok := suResp.Data[field]; !ok {
			t.Fatalf("superuser /api/health data missing field %q: %+v", field, suResp.Data)
		}
	}
	if suResp.Data["possibleProxyHeader"] != "X-Forwarded-For" {
		t.Fatalf("expected possibleProxyHeader=X-Forwarded-For, got %v", suResp.Data["possibleProxyHeader"])
	}
}

func TestHealthReportsMasterKeyMismatch(t *testing.T) {
	rootDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(rootDir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	// 首次初始化写入第一把主密钥指纹。
	mk1, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.NewServices(app, mk1, nil); err != nil {
		t.Fatal(err)
	}

	// 换用另一把主密钥启动服务：不崩溃，且 /api/health 返回 secrets_key_mismatch: true。
	raw2 := make([]byte, 32)
	_, _ = rand.Read(raw2)
	mk2, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		EnvKey:         base64.StdEncoding.EncodeToString(raw2),
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	svcs2, err := server.NewServices(app, mk2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !svcs2.Secret.KeyMismatch() {
		t.Fatalf("expected KeyMismatch=true")
	}

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	server.RegisterRoutes(&core.ServeEvent{App: app, Router: pbRouter}, svcs2, nil)
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Data["secrets_key_mismatch"] != true {
		t.Fatalf("expected secrets_key_mismatch=true in /api/health data, got %+v", resp.Data)
	}
}

func TestSPAFallbackExcludesAPIAndAdminPaths(t *testing.T) {
	_, mux := setupServerTestMux(t)

	// 客户端路由回退到 index.html。
	for _, p := range []string{"/", "/settings/secrets", "/traffic"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ohmynet-spa") {
			t.Fatalf("path %q expected SPA fallback 200, got %d: %s", p, rec.Code, rec.Body.String())
		}
	}

	// 静态资源直出。
	req := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "console.log") {
		t.Fatalf("static asset failed: %d %s", rec.Code, rec.Body.String())
	}

	// 未匹配的 /api/* 和 /_/* 不得回退到 index.html，必须返回 404。
	for _, p := range []string{"/api/does-not-exist", "/api/v1/unknown", "/_/nonexistent-page"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("path %q must return 404 (not SPA fallback), got %d: %s", p, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "ohmynet-spa") {
			t.Fatalf("path %q leaked SPA index.html", p)
		}
	}
}

func TestCLIDefaultFlagsAndDataDirMapping(t *testing.T) {
	customDir := filepath.Join(t.TempDir(), "custom-root")
	rt := server.NewRuntime([]string{"serve", "--dir", customDir}, nil)

	if rt.DataRootDir != customDir {
		t.Fatalf("DataRootDir = %q, want %q", rt.DataRootDir, customDir)
	}
	wantPBDir := filepath.Join(customDir, "pb_data")
	if rt.App.DataDir() != wantPBDir {
		t.Fatalf("App.DataDir() = %q, want %q", rt.App.DataDir(), wantPBDir)
	}

	// 验证 serve --help 展示唯一 --dir 与默认 127.0.0.1:8787。
	var out bytes.Buffer
	rt.RootCmd.SetOut(&out)
	rt.RootCmd.SetErr(&out)
	if err := rt.Execute([]string{"serve", "--help"}); err != nil {
		t.Fatalf("serve --help error: %v", err)
	}
	help := out.String()
	if !strings.Contains(help, "127.0.0.1:8787") {
		t.Fatalf("serve --help missing default 127.0.0.1:8787:\n%s", help)
	}
	if !strings.Contains(help, "<dir>/pb_data") {
		t.Fatalf("serve --help missing data root dir layout description:\n%s", help)
	}
	if strings.Count(help, "--dir ") != 1 {
		t.Fatalf("expected exactly one --dir flag in serve --help, got %d:\n%s", strings.Count(help, "--dir "), help)
	}
	// M3：不得暴露 --https 或域名参数。
	if strings.Contains(help, "--https") || strings.Contains(help, "domain(s)") {
		t.Fatalf("serve --help must not include --https or domain args:\n%s", help)
	}
	if !strings.Contains(help, "disabled by default") {
		t.Fatalf("serve --help should state CORS is disabled by default:\n%s", help)
	}

	// 验证传入域名位置参数时 serve 拒绝执行（M3）。
	rt2 := server.NewRuntime([]string{"serve", "--dir", customDir, "example.com"}, nil)
	var errOut bytes.Buffer
	rt2.RootCmd.SetOut(&errOut)
	rt2.RootCmd.SetErr(&errOut)
	if err := rt2.Execute([]string{"serve", "--dir", customDir, "example.com"}); err == nil {
		t.Fatalf("expected serve to reject positional domain argument")
	}
}

func TestCORSDisabledByDefaultAndExplicitOriginsWork(t *testing.T) {
	rootDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(rootDir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	svcs, err := server.NewServices(app, mk, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 1. 默认配置：即使模拟 apis.Serve 预先挂载了 PocketBase 默认通配 CORS，RegisterRoutes 也必须卸载它。
	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	pbRouter.Bind(apis.CORS(apis.CORSConfig{}))
	server.RegisterRoutes(&core.ServeEvent{App: app, Router: pbRouter}, svcs, nil)
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	preflight := httptest.NewRequest(http.MethodOptions, "/api/auth/setup", nil)
	preflight.Header.Set("Origin", "https://evil.example.com")
	preflight.Header.Set("Access-Control-Request-Method", "POST")
	preflight.Header.Set("Access-Control-Request-Headers", "content-type,authorization")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, preflight)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("default preflight must NOT return Access-Control-Allow-Origin, got %q", got)
	}

	healthReq := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	healthReq.Header.Set("Origin", "https://evil.example.com")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, healthReq)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("default GET must NOT return Access-Control-Allow-Origin, got %q", got)
	}

	// 2. 显式传入 AllowedOrigins 时仅放行白名单来源。
	pbRouter2, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	pbRouter2.Bind(apis.CORS(apis.CORSConfig{}))
	server.RegisterRoutesWithOptions(&core.ServeEvent{App: app, Router: pbRouter2}, svcs, nil, server.RouteOptions{
		AllowedOrigins: []string{"https://trusted.example.com"},
	})
	mux2, err := pbRouter2.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	trustedPreflight := httptest.NewRequest(http.MethodOptions, "/api/auth/setup", nil)
	trustedPreflight.Header.Set("Origin", "https://trusted.example.com")
	trustedPreflight.Header.Set("Access-Control-Request-Method", "POST")
	rec = httptest.NewRecorder()
	mux2.ServeHTTP(rec, trustedPreflight)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://trusted.example.com" {
		t.Fatalf("expected trusted origin allowed, got %q", got)
	}

	evilPreflight := httptest.NewRequest(http.MethodOptions, "/api/auth/setup", nil)
	evilPreflight.Header.Set("Origin", "https://evil.example.com")
	evilPreflight.Header.Set("Access-Control-Request-Method", "POST")
	rec = httptest.NewRecorder()
	mux2.ServeHTTP(rec, evilPreflight)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("untrusted origin must NOT be allowed, got %q", got)
	}
}

func TestM1RoutesRegisteredAndFakeProviderVisibility(t *testing.T) {
	rootDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(rootDir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 默认配置：fake_provider_enabled 必须为 false，且未登录访问 netdiag/ddns 均返回 401。
	svcsDefault, err := server.NewServices(app, mk, nil)
	if err != nil {
		t.Fatal(err)
	}
	if svcsDefault.DDNS.FakeProviderEnabled() {
		t.Fatalf("expected fake DNS disabled by default")
	}

	r1, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	server.RegisterRoutes(&core.ServeEvent{App: app, Router: r1}, svcsDefault, nil)
	mux1, err := r1.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/api/netdiag/latest", "/api/netdiag/reports", "/api/ddns/meta", "/api/ddns/records"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		mux1.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on unauthenticated %s, got %d", path, w.Code)
		}
	}

	// 2. 启用 EnableFakeDNS 后，meta 暴露 fake 服务商。
	svcsDev, err := server.NewServicesWithOptions(app, mk, nil, server.ServiceOptions{EnableFakeDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	if !svcsDev.DDNS.FakeProviderEnabled() {
		t.Fatalf("expected fake DNS enabled when EnableFakeDNS=true")
	}
}
