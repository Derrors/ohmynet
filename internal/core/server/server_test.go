package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/core/version"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/coder/websocket"
)

func setupServerTestEnv(t *testing.T) (core.App, *server.Services, http.Handler) {
	t.Helper()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	svcs, err := server.NewServicesWithOptions(app, mk, nil, server.ServiceOptions{
		SysNet: staticMCPTestSysNet{},
	})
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
	server.RegisterRoutesWithOptions(se, svcs, webFS, server.RouteOptions{})

	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}
	return app, svcs, mux
}

func setupServerTestMux(t *testing.T) (core.App, http.Handler) {
	t.Helper()
	app, _, mux := setupServerTestEnv(t)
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
	t.Parallel()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

	// 首次初始化写入第一把主密钥指纹。
	mk1, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.NewServicesWithOptions(app, mk1, nil, server.ServiceOptions{SysNet: staticMCPTestSysNet{}}); err != nil {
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
	svcs2, err := server.NewServicesWithOptions(app, mk2, nil, server.ServiceOptions{SysNet: staticMCPTestSysNet{}})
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
	server.RegisterRoutesWithOptions(&core.ServeEvent{App: app, Router: pbRouter}, svcs2, nil, server.RouteOptions{})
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	svcs, err := server.NewServicesWithOptions(app, mk, nil, server.ServiceOptions{
		SysNet: staticMCPTestSysNet{},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 默认配置：即使模拟 apis.Serve 预先挂载了 PocketBase 默认通配 CORS，RegisterRoutes 也必须卸载它。
	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	pbRouter.Bind(apis.CORS(apis.CORSConfig{}))
	server.RegisterRoutesWithOptions(&core.ServeEvent{App: app, Router: pbRouter}, svcs, nil, server.RouteOptions{})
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
	t.Parallel()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 默认配置：fake_provider_enabled 必须为 false，且未登录访问 netdiag/ddns 均返回 401。
	svcsDefault, err := server.NewServicesWithOptions(app, mk, nil, server.ServiceOptions{SysNet: staticMCPTestSysNet{}})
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
	server.RegisterRoutesWithOptions(&core.ServeEvent{App: app, Router: r1}, svcsDefault, nil, server.RouteOptions{})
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
	svcsDev, err := server.NewServicesWithOptions(app, mk, nil, server.ServiceOptions{EnableFakeDNS: true, SysNet: staticMCPTestSysNet{}})
	if err != nil {
		t.Fatal(err)
	}
	if !svcsDev.DDNS.FakeProviderEnabled() {
		t.Fatalf("expected fake DNS enabled when EnableFakeDNS=true")
	}
}

// TestTrafficWSRevokedOnRealLogoutAndUserDeleteAndTicketRedactedInLogs 验证 B3 & S3：
// 1. 真正调用 POST /api/auth/logout 后，已建连流量 WS 立即收到 Close Code 4003，且登出前签发的票据不能再兑换（401）；
// 2. 修改非鉴权字段（name）不会误断开已建连的 WS；
// 3. 删除用户记录后，活跃 WS 立即收到 4003，未用票据返回 401；
// 4. PocketBase 请求日志不会记录明文 ?ticket=。
func TestTrafficWSRevokedOnRealLogoutAndUserDeleteAndTicketRedactedInLogs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app, mux := setupServerTestMux(t)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 创建业务用户并签发登录 JWT
	usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatal(err)
	}
	createUser := func(email, role string) (*core.Record, string) {
		rec := core.NewRecord(usersCol)
		rec.SetEmail(email)
		rec.SetPassword("StrongPass123!")
		rec.Set("name", "Tester")
		rec.Set("role", role)
		if err := app.Save(rec); err != nil {
			t.Fatal(err)
		}
		tok, err := rec.NewAuthToken()
		if err != nil {
			t.Fatal(err)
		}
		return rec, tok
	}

	userA, tokA := createUser("usera@example.com", "viewer")
	userB, tokB := createUser("userb@example.com", "viewer")

	issueTicket := func(jwt string) string {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/traffic/ws-ticket", nil)
		req.Header.Set("Authorization", "Bearer "+jwt)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/traffic/ws-ticket status=%d", resp.StatusCode)
		}
		var out struct {
			Ticket string `json:"ticket"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out.Ticket
	}

	wsBase := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/traffic/ws"
	dialWS := func(ticket string) (*websocket.Conn, *http.Response, error) {
		return websocket.Dial(ctx, wsBase, &websocket.DialOptions{
			HTTPClient:   srv.Client(),
			Subprotocols: []string{"ohmynet-ticket." + ticket},
			HTTPHeader:   http.Header{"Origin": []string{srv.URL}},
		})
	}

	// 1. userA 签发两张票据：ticketA1 建连，ticketA2 保留待登出后测试兑换。
	ticketA1 := issueTicket(tokA)
	ticketA2 := issueTicket(tokA)
	connA, _, err := dialWS(ticketA1)
	if err != nil {
		t.Fatalf("dial WS for userA failed: %v", err)
	}
	defer connA.CloseNow()

	// 先验证仅修改 name（未改 tokenKey）不会断开 connA
	userA.Set("name", "TesterRenamed")
	if err := app.Save(userA); err != nil {
		t.Fatal(err)
	}
	if err := connA.Write(ctx, websocket.MessageText, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatalf("connA should remain open after non-auth update: %v", err)
	}
	rCtx0, c0 := context.WithTimeout(ctx, 2*time.Second)
	_, pongMsg, err := connA.Read(rCtx0)
	c0()
	if err != nil || !strings.Contains(string(pongMsg), `"pong"`) {
		t.Fatalf("expected pong after name update, got %q err=%v", string(pongMsg), err)
	}

	// 2. 真正调用 POST /api/auth/logout -> RegisterHooks 触发 RevokeUserIfTokenKeyChanged -> connA 收到 4003！
	logoutReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/auth/logout", nil)
	logoutReq.Header.Set("Authorization", "Bearer "+tokA)
	logoutResp, err := srv.Client().Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusOK && logoutResp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /api/auth/logout unexpected status=%d", logoutResp.StatusCode)
	}

	rCtx1, c1 := context.WithTimeout(ctx, 2*time.Second)
	_, _, readErr := connA.Read(rCtx1)
	c1()
	if gotCode := websocket.CloseStatus(readErr); gotCode != websocket.StatusCode(4003) {
		t.Fatalf("expected WS close code 4003 after /api/auth/logout, got code=%d err=%v", gotCode, readErr)
	}

	// 登出前签发的 ticketA2 不得再兑换！
	_, respA2, errA2 := dialWS(ticketA2)
	if errA2 == nil || respA2 == nil || respA2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for pre-logout ticket, got resp=%v err=%v", respA2, errA2)
	}

	// 3. 删除 userB -> 活跃 WS 收到 4003，未用票据返回 401！
	ticketB1 := issueTicket(tokB)
	ticketB2 := issueTicket(tokB)
	connB, _, err := dialWS(ticketB1)
	if err != nil {
		t.Fatalf("dial WS for userB failed: %v", err)
	}
	defer connB.CloseNow()

	if err := app.Delete(userB); err != nil {
		t.Fatal(err)
	}
	rCtx2, c2 := context.WithTimeout(ctx, 2*time.Second)
	_, _, readErrB := connB.Read(rCtx2)
	c2()
	if gotCode := websocket.CloseStatus(readErrB); gotCode != websocket.StatusCode(4003) {
		t.Fatalf("expected WS close code 4003 after user delete, got code=%d err=%v", gotCode, readErrB)
	}
	_, respB2, errB2 := dialWS(ticketB2)
	if errB2 == nil || respB2 == nil || respB2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for pre-delete ticket, got resp=%v err=%v", respB2, errB2)
	}

	// 4. S3：检查 PocketBase _logs 中不含明文票据值。
	var leaked int
	if err := app.AuxDB().NewQuery(`SELECT COUNT(*) FROM _logs WHERE data LIKE {:q1} OR data LIKE {:q2}`).
		Bind(map[string]any{"q1": "%" + ticketA1 + "%", "q2": "%" + ticketB1 + "%"}).
		Row(&leaked); err == nil && leaked > 0 {
		t.Fatalf("found %d PocketBase request log entries containing plaintext WS ticket!", leaked)
	}
}

// TestTrafficWSHandshakeLogoutAndDeleteRaceReturns4003 验证 R1：
// 握手卡在 websocket.Accept 完成、连接尚未登记进 clients 期间发生并发登出、删号或 DB tokenKey 轮换时，
// 连接必须在首帧推送之前收到 Close Code 4003；而并发修改非鉴权字段（name）则不受影响。
func TestTrafficWSHandshakeLogoutAndDeleteRaceReturns4003(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app, svcs, mux := setupServerTestEnv(t)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatal(err)
	}
	createUser := func(email string) (*core.Record, string) {
		rec := core.NewRecord(usersCol)
		rec.SetEmail(email)
		rec.SetPassword("StrongPass123!")
		rec.Set("name", "RaceTester")
		rec.Set("role", "viewer")
		if err := app.Save(rec); err != nil {
			t.Fatal(err)
		}
		tok, err := rec.NewAuthToken()
		if err != nil {
			t.Fatal(err)
		}
		return rec, tok
	}

	issueTicket := func(jwt string) string {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/traffic/ws-ticket", nil)
		req.Header.Set("Authorization", "Bearer "+jwt)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/traffic/ws-ticket status=%d", resp.StatusCode)
		}
		var out struct {
			Ticket string `json:"ticket"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out.Ticket
	}

	wsBase := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/traffic/ws"
	dialWS := func(ticket string) *websocket.Conn {
		conn, _, err := websocket.Dial(ctx, wsBase, &websocket.DialOptions{
			HTTPClient:   srv.Client(),
			Subprotocols: []string{"ohmynet-ticket." + ticket},
			HTTPHeader:   http.Header{"Origin": []string{srv.URL}},
		})
		if err != nil {
			t.Fatalf("dial WS failed: %v", err)
		}
		return conn
	}

	// 场景 1：握手卡在 Accept 之后、登记之前 -> 并发 POST /api/auth/logout -> 放行后立刻收到 4003（无数据帧）。
	t.Run("logout_during_accept_returns_4003", func(t *testing.T) {
		_, tok := createUser("race-logout@example.com")
		ticket := issueTicket(tok)

		entered := make(chan struct{})
		release := make(chan struct{})
		svcs.Traffic.WS().GuardForTest().SetAfterAcceptHookForTest(func(_ string) {
			close(entered)
			<-release
		})
		defer svcs.Traffic.WS().GuardForTest().SetAfterAcceptHookForTest(nil)

		conn := dialWS(ticket)
		defer conn.CloseNow()

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for server to reach afterAcceptHook")
		}

		// 在连接尚未登记进 clients 时执行真正登出
		logoutReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/auth/logout", nil)
		logoutReq.Header.Set("Authorization", "Bearer "+tok)
		resp, err := srv.Client().Do(logoutReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
			t.Fatalf("logout failed: status=%d", resp.StatusCode)
		}

		close(release)

		rCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_, msg, readErr := conn.Read(rCtx)
		if readErr == nil {
			t.Fatalf("expected 4003 close before any frame, unexpectedly received message: %s", string(msg))
		}
		if code := websocket.CloseStatus(readErr); code != websocket.StatusCode(4003) {
			t.Fatalf("expected close code 4003 after concurrent logout during accept, got code=%d err=%v", code, readErr)
		}
	})

	// 场景 2：握手卡在 Accept 之后 -> 并发删号 -> 放行后收到 4003。
	t.Run("delete_during_accept_returns_4003", func(t *testing.T) {
		userRec, tok := createUser("race-delete@example.com")
		ticket := issueTicket(tok)

		entered := make(chan struct{})
		release := make(chan struct{})
		svcs.Traffic.WS().GuardForTest().SetAfterAcceptHookForTest(func(_ string) {
			close(entered)
			<-release
		})
		defer svcs.Traffic.WS().GuardForTest().SetAfterAcceptHookForTest(nil)

		conn := dialWS(ticket)
		defer conn.CloseNow()
		<-entered

		if err := app.Delete(userRec); err != nil {
			t.Fatal(err)
		}
		close(release)

		rCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_, msg, readErr := conn.Read(rCtx)
		if readErr == nil {
			t.Fatalf("expected 4003 close before any frame, unexpectedly received message: %s", string(msg))
		}
		if code := websocket.CloseStatus(readErr); code != websocket.StatusCode(4003) {
			t.Fatalf("expected close code 4003 after concurrent delete during accept, got code=%d err=%v", code, readErr)
		}
	})

	// 场景 3：握手卡在 Accept 之后 -> 模拟 DB 已轮换 tokenKey 但钩子尚未执行 -> 登记后复核必须以 4003 拦截。
	t.Run("db_tokenkey_rotated_before_hook_caught_by_post_register_check", func(t *testing.T) {
		userRec, tok := createUser("race-dbonly@example.com")
		ticket := issueTicket(tok)

		entered := make(chan struct{})
		release := make(chan struct{})
		svcs.Traffic.WS().GuardForTest().SetAfterAcceptHookForTest(func(_ string) {
			close(entered)
			<-release
		})
		defer svcs.Traffic.WS().GuardForTest().SetAfterAcceptHookForTest(nil)

		conn := dialWS(ticket)
		defer conn.CloseNow()
		<-entered

		// 绕过 PocketBase Update Hook 直接在数据库修改 tokenKey，模拟「DB 已提交但钩子尚未入锁」的最坏交错。
		if _, err := app.DB().NewQuery(`UPDATE users SET tokenKey = {:tk} WHERE id = {:id}`).
			Bind(map[string]any{"tk": "rotated-without-hook-yet-0123456789", "id": userRec.Id}).
			Execute(); err != nil {
			t.Fatal(err)
		}
		close(release)

		rCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_, msg, readErr := conn.Read(rCtx)
		if readErr == nil {
			t.Fatalf("expected 4003 close from post-register DB tokenKey check, received message: %s", string(msg))
		}
		if code := websocket.CloseStatus(readErr); code != websocket.StatusCode(4003) {
			t.Fatalf("expected close code 4003, got code=%d err=%v", code, readErr)
		}
	})

	// 场景 4：握手卡在 Accept 之后 -> 仅修改非鉴权字段 name（tokenKey 不变）-> 连接不得被误杀，ping 正常返回 pong。
	t.Run("non_auth_update_during_accept_stays_open", func(t *testing.T) {
		userRec, tok := createUser("race-name@example.com")
		ticket := issueTicket(tok)

		entered := make(chan struct{})
		release := make(chan struct{})
		svcs.Traffic.WS().GuardForTest().SetAfterAcceptHookForTest(func(_ string) {
			close(entered)
			<-release
		})
		defer svcs.Traffic.WS().GuardForTest().SetAfterAcceptHookForTest(nil)

		conn := dialWS(ticket)
		defer conn.CloseNow()
		<-entered

		userRec.Set("name", "UpdatedDisplayName")
		if err := app.Save(userRec); err != nil {
			t.Fatal(err)
		}
		close(release)

		if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"ping"}`)); err != nil {
			t.Fatalf("write ping failed: %v", err)
		}
		rCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_, msg, err := conn.Read(rCtx)
		if err != nil || !strings.Contains(string(msg), `"pong"`) {
			t.Fatalf("expected pong on live WS after non-auth update, got %q err=%v", string(msg), err)
		}
	})
}

// TestLegacyEmptyKindSecretUpgradeBackfillAndScopeMismatchHubStatus 验证 R2 端到端：
//  1. 升级前库中存在空 kind 的密钥且被 mihomo_instances 引用；运行迁移 1700000004 后启动服务，
//     迁移将其补写为 "mihomo"，Hub 正常建连 mock mihomo 并采集流量；
//  2. 若实例引用的密钥 kind 不符（如双模块共用被迁移跳过），Hub 状态（/api/traffic/status）与
//     /api/mihomo/instances/{id}/test 必须明确显示 secret_scope_mismatch 及「密钥类型不符，请把 kind 改为 mihomo」；
//  3. 管理员通过 PATCH /api/secrets/{id} 将 kind 改为 "mihomo" 后，Hub 自动重连并恢复采集。
func TestLegacyEmptyKindSecretUpgradeBackfillAndScopeMismatchHubStatus(t *testing.T) {
	t.Parallel()
	const wantSecret = "legacy-mihomo-token-777"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 启动模拟 mihomo controller（校验 Authorization: Bearer 头）
	mockMihomo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"v1.18.0-mock","meta":true}`))
			return
		}
		if r.URL.Path == "/connections" {
			conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer conn.CloseNow()
			snap := map[string]any{
				"downloadTotal": 4096,
				"uploadTotal":   512,
				"connections": []map[string]any{
					{
						"id":       "conn-legacy-1",
						"upload":   512,
						"download": 4096,
						"start":    time.Now().UTC().Format(time.RFC3339Nano),
						"chains":   []string{"NodeUS", "Proxy"},
						"rule":     "RuleSet",
						"metadata": map[string]any{
							"host":          "upgrade.example.com",
							"destinationIP": "203.0.113.10",
							"sourceIP":      "192.168.1.10",
						},
					},
				},
			}
			raw, _ := json.Marshal(snap)
			_ = conn.Write(r.Context(), websocket.MessageText, raw)
			// 保持连接直到客户端断开或测试结束
			<-r.Context().Done()
			return
		}
		http.NotFound(w, r)
	}))
	defer mockMihomo.Close()

	// 1. 构造「迁移 1700000004 之前」的旧数据库：存在空 kind 的密钥并被 mihomo_instances 引用。
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))
	// 清除 1700000004 迁移记录以模拟升级前状态（不依赖后续迁移数量）
	if _, err := app.DB().NewQuery(`DELETE FROM {{_migrations}} WHERE [[file]] LIKE '1700000004_%'`).Execute(); err != nil {
		t.Fatal(err)
	}

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	preSecSvc, err := secret.NewService(app, mk, nil)
	if err != nil {
		t.Fatal(err)
	}
	legacySec, err := preSecSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "legacy-mihomo-sec",
		Kind:  secret.KindGeneric,
		Value: wantSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	// 强制将数据库里的 kind 改为空字符串，精确复现 M2a 之前自由文本留空的旧记录。
	secRec, err := app.FindRecordById(collections.CollectionSecrets, legacySec.ID)
	if err != nil {
		t.Fatal(err)
	}
	secRec.Set("kind", "")
	if err := app.Save(secRec); err != nil {
		t.Fatal(err)
	}

	mihomoCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatal(err)
	}
	instRec := core.NewRecord(mihomoCol)
	instRec.Set("name", "legacy-home-mihomo")
	instRec.Set("controller_url", mockMihomo.URL)
	instRec.Set("secret", legacySec.ID)
	instRec.Set("enabled", true)
	instRec.Set("collect_traffic", true)
	if err := app.Save(instRec); err != nil {
		t.Fatal(err)
	}

	// 同时创建一条 kind=cloudflare 的密钥并被第二个实例引用（模拟双模块共用、迁移跳过后仍不匹配的场景）。
	wrongSec, err := preSecSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "shared-wrong-kind-sec",
		Kind:  secret.KindCloudflare,
		Value: wantSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	dnsCol, err := app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	if err != nil {
		t.Fatal(err)
	}
	dnsRec := core.NewRecord(dnsCol)
	dnsRec.Set("name", "shared-cf-provider")
	dnsRec.Set("type", "cloudflare")
	dnsRec.Set("credential", wrongSec.ID)
	dnsRec.Set("enabled", true)
	if err := app.Save(dnsRec); err != nil {
		t.Fatal(err)
	}
	badInstRec := core.NewRecord(mihomoCol)
	badInstRec.Set("name", "mismatch-mihomo")
	badInstRec.Set("controller_url", mockMihomo.URL)
	badInstRec.Set("secret", wrongSec.ID)
	badInstRec.Set("enabled", true)
	badInstRec.Set("collect_traffic", true)
	if err := app.Save(badInstRec); err != nil {
		t.Fatal(err)
	}

	// 2. 模拟新版本启动：执行全部迁移（1700000004 生效）并启动全部服务与采集。
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("upgrade RunAllMigrations failed: %v", err)
	}

	reloadedLegacy, err := app.FindRecordById(collections.CollectionSecrets, legacySec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedLegacy.GetString("kind") != secret.KindMihomo {
		t.Fatalf("expected legacy empty-kind secret backfilled to mihomo, got %q", reloadedLegacy.GetString("kind"))
	}
	reloadedWrong, err := app.FindRecordById(collections.CollectionSecrets, wrongSec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedWrong.GetString("kind") != secret.KindCloudflare {
		t.Fatalf("expected multi-module shared secret kind left untouched (cloudflare), got %q", reloadedWrong.GetString("kind"))
	}

	svcs, err := server.NewServicesWithOptions(app, mk, nil, server.ServiceOptions{
		DataRootDir: rootDir,
		SysNet:      staticMCPTestSysNet{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svcs.Stop()
	server.RegisterHooks(svcs)

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: app, Router: pbRouter}
	server.RegisterRoutesWithOptions(se, svcs, fstest.MapFS{"index.html": {Data: []byte("ok")}}, server.RouteOptions{})
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	// 创建管理员 token 用于调用 API
	usersCol, _ := app.FindCollectionByNameOrId(collections.CollectionUsers)
	adminRec := core.NewRecord(usersCol)
	adminRec.SetEmail("r2-admin@example.com")
	adminRec.SetPassword("StrongPass123!")
	adminRec.Set("role", "admin")
	if err := app.Save(adminRec); err != nil {
		t.Fatal(err)
	}
	adminTok, err := adminRec.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	if err := svcs.Traffic.Start(ctx); err != nil {
		t.Fatal(err)
	}

	// 3. 轮询验证：
	//    - instRec（迁移补写后）正常建连并采到 4096B 下载流量；
	//    - badInstRec（kind 不符）在 Hub / /api/traffic/status 显示 secret_scope_mismatch 及明确修复提示。
	deadline := time.Now().Add(5 * time.Second)
	for {
		req := httptest.NewRequest(http.MethodGet, "/api/traffic/status", nil)
		req.Header.Set("Authorization", "Bearer "+adminTok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/traffic/status: %d %s", rec.Code, rec.Body.String())
		}
		var st struct {
			Instances []struct {
				InstanceID    string `json:"instance_id"`
				Connected     bool   `json:"connected"`
				LastError     string `json:"last_error"`
				LastErrorCode string `json:"last_error_code"`
			} `json:"instances"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}

		legacyOK, mismatchOK := false, false
		for _, inst := range st.Instances {
			if inst.InstanceID == instRec.Id && inst.Connected && inst.LastError == "" && inst.LastErrorCode == "" {
				legacyOK = true
			}
			if inst.InstanceID == badInstRec.Id &&
				!inst.Connected &&
				inst.LastErrorCode == mihomo.ErrorCodeSecretScopeMismatch &&
				strings.Contains(inst.LastError, "密钥类型不符，请把 kind 改为 mihomo") {
				mismatchOK = true
			}
		}

		if legacyOK && mismatchOK {
			// 再确认 legacy 实例的流量已进入 summary
			sReq := httptest.NewRequest(http.MethodGet, "/api/traffic/summary?instance="+instRec.Id, nil)
			sReq.Header.Set("Authorization", "Bearer "+adminTok)
			sRec := httptest.NewRecorder()
			mux.ServeHTTP(sRec, sReq)
			var sum struct {
				TotalDownload int64 `json:"totalDownload"`
				TotalUpload   int64 `json:"totalUpload"`
			}
			_ = json.Unmarshal(sRec.Body.Bytes(), &sum)
			if sum.TotalDownload >= 4096 && sum.TotalUpload >= 512 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for migrated instance traffic and scope mismatch status; last status=%s", rec.Body.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 4. 验证 POST /api/mihomo/instances/{badInst}/test 也返回明确指引而非泛泛的解析失败。
	testReq := httptest.NewRequest(http.MethodPost, "/api/mihomo/instances/"+badInstRec.Id+"/test", nil)
	testReq.Header.Set("Authorization", "Bearer "+adminTok)
	testRec := httptest.NewRecorder()
	mux.ServeHTTP(testRec, testReq)
	if testRec.Code != http.StatusOK || !strings.Contains(testRec.Body.String(), "密钥类型不符，请把 kind 改为 mihomo") {
		t.Fatalf("expected TestInstance to surface scope mismatch guidance, got %d %s", testRec.Code, testRec.Body.String())
	}

	// 5. 管理员将 wrongSec 的 kind 改为 "mihomo" 后，Hub 通过 secrets 更新钩子立即重连并恢复正常。
	patchReq := httptest.NewRequest(http.MethodPatch, "/api/secrets/"+wrongSec.ID, strings.NewReader(`{"kind":"mihomo"}`))
	patchReq.Header.Set("Authorization", "Bearer "+adminTok)
	patchReq.Header.Set("Content-Type", "application/json")
	patchRec := httptest.NewRecorder()
	mux.ServeHTTP(patchRec, patchReq)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH /api/secrets/%s failed: %d %s", wrongSec.ID, patchRec.Code, patchRec.Body.String())
	}

	reconnectDeadline := time.Now().Add(5 * time.Second)
	for {
		hs := svcs.Mihomo.HubStatus(badInstRec.Id)
		if hs.Connected && hs.LastError == "" && hs.LastErrorCode == "" {
			break
		}
		if time.Now().After(reconnectDeadline) {
			t.Fatalf("expected badInst to reconnect after fixing secret kind, got status=%+v", hs)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestFrontendHTMLCSPHeaderAndDeviceRouteWiring 验证 M2b §3.3 与 §4.2：
// 1. 前端 HTML 响应（根路径、SPA 路由回退）带有严格 Content-Security-Policy 头，含全部必选指令且不含 unsafe-eval；
// 2. connect-src 按请求 Host 动态补齐 ws:/wss:，且恶意 Host 头被过滤防止 CSP 注入；
// 3. /api/devices 路由已正确装配。
func TestFrontendHTMLCSPHeaderAndDeviceRouteWiring(t *testing.T) {
	t.Parallel()
	_, mux := setupServerTestMux(t)

	for _, p := range []string{"/", "/traffic", "/traffic/domains", "/devices"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787"+p, nil)
		req.Host = "127.0.0.1:8787"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, rec.Code)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if csp == "" {
			t.Fatalf("GET %s missing Content-Security-Policy header", p)
		}
		for _, directive := range []string{
			"default-src 'self'",
			"img-src 'self' data:",
			"connect-src 'self' ws://127.0.0.1:8787 wss://127.0.0.1:8787",
			"style-src 'self' 'unsafe-inline'",
			"object-src 'none'",
			"base-uri 'self'",
			"frame-ancestors 'none'",
		} {
			if !strings.Contains(csp, directive) {
				t.Fatalf("GET %s CSP missing directive %q: %s", p, directive, csp)
			}
		}
		if strings.Contains(csp, "unsafe-eval") {
			t.Fatalf("GET %s CSP must NOT contain unsafe-eval: %s", p, csp)
		}
	}

	// 服务端 TLS 请求仅下发 wss://；明文 HTTP 上客户端伪造的 X-Forwarded-Proto=https 不受信任
	reqHTTPS := httptest.NewRequest(http.MethodGet, "https://nas.example.com/traffic", nil)
	reqHTTPS.Host = "nas.example.com"
	recHTTPS := httptest.NewRecorder()
	mux.ServeHTTP(recHTTPS, reqHTTPS)
	if csp := recHTTPS.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src 'self' wss://nas.example.com;") {
		t.Fatalf("expected wss-only connect-src under TLS request, got: %s", csp)
	}
	reqSpoofedHTTPS := httptest.NewRequest(http.MethodGet, "http://nas.example.com/traffic", nil)
	reqSpoofedHTTPS.Host = "nas.example.com"
	reqSpoofedHTTPS.Header.Set("X-Forwarded-Proto", "https")
	recSpoofedHTTPS := httptest.NewRecorder()
	mux.ServeHTTP(recSpoofedHTTPS, reqSpoofedHTTPS)
	if csp := recSpoofedHTTPS.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src 'self' ws://nas.example.com wss://nas.example.com;") {
		t.Fatalf("expected plain HTTP request to ignore untrusted X-Forwarded-Proto=https, got: %s", csp)
	}

	// 恶意 Host 头（含分号/空格试图注入指令）必须被忽略回退到 'self'
	reqEvil := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/", nil)
	reqEvil.Host = "evil.example.com; script-src 'unsafe-eval'"
	recEvil := httptest.NewRecorder()
	mux.ServeHTTP(recEvil, reqEvil)
	if csp := recEvil.Header().Get("Content-Security-Policy"); strings.Contains(csp, "evil.example.com") || strings.Contains(csp, "unsafe-eval") {
		t.Fatalf("malicious Host header injected into CSP: %s", csp)
	}

	// /api/devices 已挂载并要求登录（未登录返回 401 而非 SPA 200）
	reqDev := httptest.NewRequest(http.MethodGet, "/api/devices", nil)
	recDev := httptest.NewRecorder()
	mux.ServeHTTP(recDev, reqDev)
	if recDev.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/devices without auth expected 401, got %d", recDev.Code)
	}
}

// TestAPICreatedMihomoInstanceExactReconciliation 验证 R2-M1：
// 通过 HTTP POST /api/mihomo/instances 动态创建并启用实例后，仅建立 1 条 Hub WS 订阅、
// 仅运行 1 个采集器，且 summary 与 chain-flow-all DAG 每个节点的字节与连接数与上游流精确对账（零重复计数）。
func TestAPICreatedMihomoInstanceExactReconciliation(t *testing.T) {
	t.Parallel()
	app, svcs, mux := setupServerTestEnv(t)

	usersCol, _ := app.FindCollectionByNameOrId(collections.CollectionUsers)
	adminRec := core.NewRecord(usersCol)
	adminRec.SetEmail("r2m1-admin@example.com")
	adminRec.SetPassword("StrongPass123!")
	adminRec.Set("role", "admin")
	if err := app.Save(adminRec); err != nil {
		t.Fatal(err)
	}
	adminTok, err := adminRec.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	var wsConnects atomic.Int64
	var activeWS atomic.Int64
	var maxConcurrentWS atomic.Int64
	allSent := make(chan struct{})
	var closeSent atomic.Bool
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"mock-r2m1","meta":true}`))
			return
		}
		if r.URL.Path != "/connections" {
			http.NotFound(w, r)
			return
		}
		wsConnects.Add(1)
		cur := activeWS.Add(1)
		for {
			prev := maxConcurrentWS.Load()
			if cur <= prev || maxConcurrentWS.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer activeWS.Add(-1)

		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()

		// 使用略晚于建连的时间戳，确保全部 3 条连接均被正常计入（而非基线化）
		start := time.Now().UTC().Add(50 * time.Millisecond).Format(time.RFC3339Nano)
		frames := []string{
			`{"downloadTotal":30000,"uploadTotal":3000,"connections":[` +
				`{"id":"c1","metadata":{"network":"tcp","sourceIP":"192.0.2.10","destinationIP":"198.51.100.1","host":"a.example.com"},"upload":1000,"download":10000,"start":"` + start + `","chains":["NodeUS-01","Auto","Proxy"],"rule":"RuleSet","rulePayload":"Global"},` +
				`{"id":"c2","metadata":{"network":"tcp","sourceIP":"192.0.2.10","destinationIP":"198.51.100.2","host":"b.example.com"},"upload":1000,"download":10000,"start":"` + start + `","chains":["NodeJP-02","Auto","Proxy"],"rule":"RuleSet","rulePayload":"Media"},` +
				`{"id":"c3","metadata":{"network":"tcp","sourceIP":"192.0.2.11","destinationIP":"198.51.100.3","host":"c.example.com"},"upload":1000,"download":10000,"start":"` + start + `","chains":["DIRECT"],"rule":"Match","rulePayload":""}` +
				`]}`,
			`{"downloadTotal":60000,"uploadTotal":6000,"connections":[` +
				`{"id":"c1","metadata":{"network":"tcp","sourceIP":"192.0.2.10","destinationIP":"198.51.100.1","host":"a.example.com"},"upload":3000,"download":30000,"start":"` + start + `","chains":["NodeUS-01","Auto","Proxy"],"rule":"RuleSet","rulePayload":"Global"},` +
				`{"id":"c2","metadata":{"network":"tcp","sourceIP":"192.0.2.10","destinationIP":"198.51.100.2","host":"b.example.com"},"upload":2000,"download":20000,"start":"` + start + `","chains":["NodeJP-02","Auto","Proxy"],"rule":"RuleSet","rulePayload":"Media"},` +
				`{"id":"c3","metadata":{"network":"tcp","sourceIP":"192.0.2.11","destinationIP":"198.51.100.3","host":"c.example.com"},"upload":1000,"download":10000,"start":"` + start + `","chains":["DIRECT"],"rule":"Match","rulePayload":""}` +
				`]}`,
		}
		for _, f := range frames {
			if err := conn.Write(r.Context(), websocket.MessageText, []byte(f)); err != nil {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		if closeSent.CompareAndSwap(false, true) {
			close(allSent)
		}
		for {
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	defer mockSrv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svcs.Traffic.Start(ctx); err != nil {
		t.Fatal(err)
	}

	// 1. 通过 HTTP API 动态创建并启用 mihomo 实例
	createBody := `{"name":"API Created Mock","controller_url":"` + mockSrv.URL + `","enabled":true,"collect_traffic":true}`
	createReq := httptest.NewRequest(http.MethodPost, "/api/mihomo/instances", strings.NewReader(createBody))
	createReq.Header.Set("Authorization", "Bearer "+adminTok)
	createReq.Header.Set("Content-Type", "application/json")
	createRec := httptest.NewRecorder()
	mux.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/mihomo/instances failed: %d %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("invalid create response: %s", createRec.Body.String())
	}

	// 等待 2 帧全部发出并被采集器处理
	select {
	case <-allSent:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for mock frames")
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		sReq := httptest.NewRequest(http.MethodGet, "/api/traffic/summary?instance="+created.ID, nil)
		sReq.Header.Set("Authorization", "Bearer "+adminTok)
		sRec := httptest.NewRecorder()
		mux.ServeHTTP(sRec, sReq)
		var sum struct {
			TotalDownload    int64 `json:"totalDownload"`
			TotalUpload      int64 `json:"totalUpload"`
			TotalConnections int64 `json:"totalConnections"`
		}
		if err := json.Unmarshal(sRec.Body.Bytes(), &sum); err == nil && sum.TotalDownload == 60000 {
			if sum.TotalUpload != 6000 || sum.TotalConnections != 3 {
				t.Fatalf("unexpected summary totals: %+v", sum)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for exact summary 60000/6000/3, last=%s", sRec.Body.String())
		}
		time.Sleep(30 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)

	// 2. 断言创建后仅存在 1 次 WS 连接且最大并发连接数为 1（绝无重复采集器或重复订阅）
	if got := wsConnects.Load(); got != 1 {
		t.Fatalf("expected exactly 1 WS connect after POST create, got %d", got)
	}
	if got := maxConcurrentWS.Load(); got != 1 {
		t.Fatalf("expected max concurrent WS == 1, got %d", got)
	}

	// 3. 验证 chain-flow-all DAG 每个节点的非对称字节分配与连接数完全精确
	dagReq := httptest.NewRequest(http.MethodGet, "/api/traffic/rules/chain-flow-all?instance="+created.ID, nil)
	dagReq.Header.Set("Authorization", "Bearer "+adminTok)
	dagRec := httptest.NewRecorder()
	mux.ServeHTTP(dagRec, dagReq)
	if dagRec.Code != http.StatusOK {
		t.Fatalf("GET chain-flow-all failed: %d %s", dagRec.Code, dagRec.Body.String())
	}
	var dag struct {
		Nodes []struct {
			Name             string `json:"name"`
			TotalDownload    int64  `json:"totalDownload"`
			TotalUpload      int64  `json:"totalUpload"`
			TotalConnections int64  `json:"totalConnections"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(dagRec.Body.Bytes(), &dag); err != nil {
		t.Fatalf("decode chain-flow-all: %v", err)
	}
	wantNodes := map[string][3]int64{
		"Proxy":     {50000, 5000, 2},
		"Auto":      {50000, 5000, 2},
		"NodeUS-01": {30000, 3000, 1},
		"NodeJP-02": {20000, 2000, 1},
		"Match":     {10000, 1000, 1},
		"DIRECT":    {10000, 1000, 1},
	}
	if len(dag.Nodes) != len(wantNodes) {
		t.Fatalf("expected %d DAG nodes, got %d: %+v", len(wantNodes), len(dag.Nodes), dag.Nodes)
	}
	for _, n := range dag.Nodes {
		want, ok := wantNodes[n.Name]
		if !ok {
			t.Fatalf("unexpected DAG node %q", n.Name)
		}
		got := [3]int64{n.TotalDownload, n.TotalUpload, n.TotalConnections}
		if got != want {
			t.Fatalf("DAG node %q mismatch: got (down=%d, up=%d, conns=%d), want %+v",
				n.Name, got[0], got[1], got[2], want)
		}
	}

	// 4. 更新实例元数据（PUT）只触发单连接重载，重载后活跃 WS 连接数仍保持 1（旧连接被关闭，不会叠加双连接）
	updateBody := `{"name":"API Created Mock Renamed","controller_url":"` + mockSrv.URL + `","enabled":true,"collect_traffic":true}`
	updReq := httptest.NewRequest(http.MethodPut, "/api/mihomo/instances/"+created.ID, strings.NewReader(updateBody))
	updReq.Header.Set("Authorization", "Bearer "+adminTok)
	updReq.Header.Set("Content-Type", "application/json")
	updRec := httptest.NewRecorder()
	mux.ServeHTTP(updRec, updReq)
	if updRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/mihomo/instances failed: %d %s", updRec.Code, updRec.Body.String())
	}
	reloadDeadline := time.Now().Add(3 * time.Second)
	for {
		if activeWS.Load() == 1 && wsConnects.Load() == 2 {
			break
		}
		if time.Now().After(reloadDeadline) {
			t.Fatalf("expected activeWS==1 and wsConnects==2 after PUT reload, got active=%d total=%d", activeWS.Load(), wsConnects.Load())
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// TestM3aCrossModuleWiringAndHTTPEndpoints 验证 M3a 第 1 轮跨模块装配与 HTTP 合约：
//   - M3：删除 mihomo 实例经由 InstanceHooks 级联清理 mihomo_managed_entries 与 snapshots；
//   - M11：POST /api/acme/certificates/{id}/apply 畸形 JSON 或空 plan_id 均返回 400；
//   - M12：DELETE /api/ddns/providers/{id} 在被 ACME 证书或待清理 TXT 引用时返回 409 并列出引用对象；
//   - S2：系统托管密钥（acme_account / tls_key）禁止通过 API 修改 kind/value（403），普通密钥禁止改为这两种 kind（403）；
//   - S13：被 mihomo / ddns / acme / ingress 引用的密钥通过 DELETE /api/secrets/{id} 删除时返回 409。
func TestM3aCrossModuleWiringAndHTTPEndpoints(t *testing.T) {
	t.Parallel()
	app, svcs, mux := setupServerTestEnv(t)
	ctx := context.Background()

	usersCol, _ := app.FindCollectionByNameOrId(collections.CollectionUsers)
	adminRec := core.NewRecord(usersCol)
	adminRec.SetEmail("m3a-wire-admin@example.com")
	adminRec.SetPassword("StrongPass123!")
	adminRec.Set("role", "admin")
	if err := app.Save(adminRec); err != nil {
		t.Fatal(err)
	}
	adminTok, err := adminRec.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	doJSON := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+adminTok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. S2 + S13：创建各类密钥并引用到业务对象
	mihomoSec, err := svcs.Secret.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name: "wire-mihomo-sec", Kind: secret.KindMihomo, Value: "tok-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfSec, err := svcs.Secret.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name: "wire-cf-sec", Kind: secret.KindCloudflare, Value: "cf-tok-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	basicSec, err := svcs.Secret.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name: "wire-basic-sec", Kind: secret.KindBasicAuth, Value: "alice:pass-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	acmeAccKey, err := svcs.Secret.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name: "wire-acme-acc-key", Kind: secret.KindACMEAccount, Value: "fake-acc-pem",
	})
	if err != nil {
		t.Fatal(err)
	}
	tlsKey, err := svcs.Secret.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name: "wire-tls-key", Kind: secret.KindTLSKey, Value: "fake-tls-pem",
	})
	if err != nil {
		t.Fatal(err)
	}

	// S2：PATCH 修改系统托管密钥 kind/value 返回 403；将普通密钥改成 tls_key 也返回 403
	if rec := doJSON(http.MethodPatch, "/api/secrets/"+tlsKey.ID, `{"kind":"mihomo"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("S2: expected 403 changing tls_key kind, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(http.MethodPatch, "/api/secrets/"+acmeAccKey.ID, `{"value":"hijacked"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("S2: expected 403 changing acme_account value, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(http.MethodPatch, "/api/secrets/"+mihomoSec.ID, `{"kind":"tls_key"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("S2: expected 403 changing secret kind to tls_key, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. 创建 mihomo 实例、托管条目和快照，验证 S13 拦截删除 mihomoSec，以及 M3 删实例级联清理
	instCol, _ := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	instRec := core.NewRecord(instCol)
	instRec.Set("name", "wire-mihomo")
	instRec.Set("controller_url", "http://127.0.0.1:19999")
	instRec.Set("secret", mihomoSec.ID)
	instRec.Set("enabled", false)
	if err := app.Save(instRec); err != nil {
		t.Fatal(err)
	}
	entryCol, _ := app.FindCollectionByNameOrId(collections.CollectionMihomoManagedEntries)
	entRec := core.NewRecord(entryCol)
	entRec.Set("instance", instRec.Id)
	entRec.Set("kind", "rule_direct")
	entRec.Set("value", "cascade.example.com")
	entRec.Set("enabled", true)
	if err := app.Save(entRec); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svcs.Snapshot.Save(ctx, snapshot.SaveInput{
		Module:    "mihomo_config",
		Target:    "mihomo_config:" + instRec.Id,
		Content:   "mixed-port: 7890\n",
		Encrypted: true,
		CreatedBy: "admin",
	}); err != nil {
		t.Fatal(err)
	}

	// S13：mihomoSec 被实例引用 -> DELETE 返回 409
	if rec := doJSON(http.MethodDelete, "/api/secrets/"+mihomoSec.ID, ""); rec.Code != http.StatusConflict {
		t.Fatalf("S13: expected 409 deleting secret referenced by mihomo instance, got %d %s", rec.Code, rec.Body.String())
	}

	// M3：DELETE /api/mihomo/instances/{id} 必须级联删除托管条目和加密快照
	if rec := doJSON(http.MethodDelete, "/api/mihomo/instances/"+instRec.Id, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("M3: DELETE mihomo instance failed: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := app.FindRecordById(collections.CollectionMihomoManagedEntries, entRec.Id); err == nil {
		t.Fatalf("M3: expected managed entry deleted when mihomo instance is deleted")
	}
	snaps, err := svcs.Snapshot.List(ctx, "mihomo_config:"+instRec.Id)
	if err != nil || len(snaps) != 0 {
		t.Fatalf("M3: expected 0 snapshots remaining after instance deletion, got %d err=%v", len(snaps), err)
	}
	// 实例删除后，不再被引用的 mihomoSec 现在可以成功删除
	if rec := doJSON(http.MethodDelete, "/api/secrets/"+mihomoSec.ID, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("S13: expected 204 deleting unreferenced mihomo secret, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. M12 + M11 + S13：DNS 服务商、ACME 账户、证书、待清理 TXT、Ingress 路由
	provCol, _ := app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	provRec := core.NewRecord(provCol)
	provRec.Set("name", "wire-cf-provider")
	provRec.Set("type", "cloudflare")
	provRec.Set("credential", cfSec.ID)
	provRec.Set("enabled", true)
	if err := app.Save(provRec); err != nil {
		t.Fatal(err)
	}
	accCol, _ := app.FindCollectionByNameOrId(collections.CollectionACMEAccounts)
	accRec := core.NewRecord(accCol)
	accRec.Set("ca", "custom")
	accRec.Set("directory_url", "https://127.0.0.1:14000/dir")
	accRec.Set("email", "wire@example.com")
	accRec.Set("key", acmeAccKey.ID)
	if err := app.Save(accRec); err != nil {
		t.Fatal(err)
	}
	certCol, _ := app.FindCollectionByNameOrId(collections.CollectionCertificates)
	certRec := core.NewRecord(certCol)
	certRec.Set("domains", `["wire.example.com"]`)
	certRec.Set("account", accRec.Id)
	certRec.Set("dns_provider", provRec.Id)
	certRec.Set("key_type", "ec256")
	certRec.Set("status", "pending")
	certRec.Set("key", tlsKey.ID)
	if err := app.Save(certRec); err != nil {
		t.Fatal(err)
	}
	routeCol, _ := app.FindCollectionByNameOrId(collections.CollectionIngressRoutes)
	routeRec := core.NewRecord(routeCol)
	routeRec.Set("hostname", "wire.example.com")
	routeRec.Set("upstream", "http://127.0.0.1:9099")
	routeRec.Set("access", "basic_auth")
	routeRec.Set("basic_auth", basicSec.ID)
	routeRec.Set("enabled", true)
	if err := app.Save(routeRec); err != nil {
		t.Fatal(err)
	}

	// M11：POST /api/acme/certificates/{id}/apply 畸形 JSON 或缺失 plan_id 返回 400
	if rec := doJSON(http.MethodPost, "/api/acme/certificates/"+certRec.Id+"/apply", `{bad-json`); rec.Code != http.StatusBadRequest {
		t.Fatalf("M11: expected 400 for malformed JSON body on /apply, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(http.MethodPost, "/api/acme/certificates/"+certRec.Id+"/apply", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("M11: expected 400 for empty plan_id on /apply, got %d %s", rec.Code, rec.Body.String())
	}

	// M12：删除被 ACME 证书引用的 DNS 服务商 -> 409 且响应含 acme_certificate
	recProv409 := doJSON(http.MethodDelete, "/api/ddns/providers/"+provRec.Id, "")
	if recProv409.Code != http.StatusConflict || !strings.Contains(recProv409.Body.String(), "acme_certificate") {
		t.Fatalf("M12: expected 409 with acme_certificate reference, got %d %s", recProv409.Code, recProv409.Body.String())
	}

	// S13：仍被引用的 tls_key、ddns、acme_account、ingress basic_auth 密钥均返回 409
	for name, secID := range map[string]string{
		"tls_key":      tlsKey.ID,
		"ddns":         cfSec.ID,
		"acme_account": acmeAccKey.ID,
		"ingress":      basicSec.ID,
	} {
		if rec := doJSON(http.MethodDelete, "/api/secrets/"+secID, ""); rec.Code != http.StatusConflict {
			t.Fatalf("S13: expected 409 deleting referenced %s secret, got %d %s", name, rec.Code, rec.Body.String())
		}
	}

	// 删掉证书但保留一条 acme_pending_txt 引用 -> 删除 DNS 服务商仍返回 409 且含 acme_pending_txt
	if err := app.Delete(certRec); err != nil {
		t.Fatal(err)
	}
	txtCol, _ := app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
	txtRec := core.NewRecord(txtCol)
	txtRec.Set("provider", provRec.Id)
	txtRec.Set("zone", "example.com")
	txtRec.Set("fqdn", "_acme-challenge.wire.example.com")
	txtRec.Set("value", "pending-val")
	if err := app.Save(txtRec); err != nil {
		t.Fatal(err)
	}
	recProvTXT409 := doJSON(http.MethodDelete, "/api/ddns/providers/"+provRec.Id, "")
	if recProvTXT409.Code != http.StatusConflict || !strings.Contains(recProvTXT409.Body.String(), "acme_pending_txt") {
		t.Fatalf("M12: expected 409 with acme_pending_txt reference, got %d %s", recProvTXT409.Code, recProvTXT409.Body.String())
	}
}

// TestM3bTunnelHTTPRoutesRBACAndSentinelNoLeak 验证 M3b 跨模块装配与 HTTP 合约：
//   - GET /api/tunnel/capabilities 与 GET /api/mihomo/managed/status 正常响应；
//   - POST /api/tunnel/servers/{id}/proxies 含哨兵明文凭据返回 400 且 HTTP 响应体不含哨兵；
//   - GET /api/tunnel/servers/{id}/export?include_secrets=true 对 viewer 返回 403、对 admin 返回 200；
//   - DELETE /api/secrets/{id} 对被 tunnel 引用的 frp 密钥返回 409；
//   - SSE ticket 接口签发一次性票据，重复使用返回 401。
func TestM3bTunnelHTTPRoutesRBACAndSentinelNoLeak(t *testing.T) {
	t.Parallel()
	app, svcs, mux := setupServerTestEnv(t)
	ctx := context.Background()

	usersCol, _ := app.FindCollectionByNameOrId(collections.CollectionUsers)
	adminRec := core.NewRecord(usersCol)
	adminRec.SetEmail("m3b-admin@example.com")
	adminRec.SetPassword("StrongPass123!")
	adminRec.Set("role", "admin")
	if err := app.Save(adminRec); err != nil {
		t.Fatal(err)
	}
	adminTok, err := adminRec.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	viewerRec := core.NewRecord(usersCol)
	viewerRec.SetEmail("m3b-viewer@example.com")
	viewerRec.SetPassword("StrongPass123!")
	viewerRec.Set("role", "viewer")
	if err := app.Save(viewerRec); err != nil {
		t.Fatal(err)
	}
	viewerTok, err := viewerRec.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(tok, method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	if rec := doReq(viewerTok, http.MethodGet, "/api/tunnel/capabilities", ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/tunnel/capabilities: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(viewerTok, http.MethodGet, "/api/mihomo/managed/status", ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/mihomo/managed/status: %d %s", rec.Code, rec.Body.String())
	}

	const authSentinel = "HTTP-M3B-AUTH-SENTINEL-555"
	frpSec, err := svcs.Secret.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name: "m3b-http-frp-auth", Kind: secret.KindFRP, Value: authSentinel,
	})
	if err != nil {
		t.Fatal(err)
	}

	// viewer 创建 server 返回 403
	createBody := `{"name":"http-srv","server_addr":"127.0.0.1","server_port":7000,"auth_method":"token","auth_secret":"` + frpSec.ID + `"}`
	if rec := doReq(viewerTok, http.MethodPost, "/api/tunnel/servers", createBody); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer creating server, got %d %s", rec.Code, rec.Body.String())
	}
	createRec := doReq(adminTok, http.MethodPost, "/api/tunnel/servers", createBody)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/tunnel/servers failed: %d %s", createRec.Code, createRec.Body.String())
	}
	var createdSrv struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &createdSrv); err != nil {
		t.Fatal(err)
	}

	// RefChecker：删除被 tunnel 引用的 frp 密钥返回 409
	if rec := doReq(adminTok, http.MethodDelete, "/api/secrets/"+frpSec.ID, ""); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting frp secret referenced by tunnel server, got %d %s", rec.Code, rec.Body.String())
	}

	// Q3 HTTP 哨兵测试：含明文 httpPassword 的代理返回 400 且响应体绝不含哨兵明文
	const pwdSentinel = "HTTP-M3B-PLAINTEXT-SENTINEL-888"
	badProxyBody := `{"name":"bad-http","proxy_type":"http","local_ip":"127.0.0.1","local_port":80,"custom_domains":["a.example.test"],"options":{"httpPassword":"` + pwdSentinel + `"}}`
	badProxyRec := doReq(adminTok, http.MethodPost, "/api/tunnel/servers/"+createdSrv.ID+"/proxies", badProxyBody)
	if badProxyRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for plaintext httpPassword, got %d %s", badProxyRec.Code, badProxyRec.Body.String())
	}
	if strings.Contains(badProxyRec.Body.String(), pwdSentinel) {
		t.Fatalf("HTTP error response leaked plaintext sentinel: %s", badProxyRec.Body.String())
	}

	// 导出 RBAC：viewer 脱敏导出 200（无哨兵），viewer 带凭据导出 403，admin 带凭据导出 200
	expViewer := doReq(viewerTok, http.MethodGet, "/api/tunnel/servers/"+createdSrv.ID+"/export", "")
	if expViewer.Code != http.StatusOK || strings.Contains(expViewer.Body.String(), authSentinel) {
		t.Fatalf("viewer redacted export failed or leaked secret: %d %s", expViewer.Code, expViewer.Body.String())
	}
	if rec := doReq(viewerTok, http.MethodGet, "/api/tunnel/servers/"+createdSrv.ID+"/export?include_secrets=true", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer include_secrets export, got %d %s", rec.Code, rec.Body.String())
	}
	// S9：viewer 导出凭据被 403 拒绝时必须记入审计日志
	deniedAudit, err := svcs.Audit.Query(ctx, audit.QueryFilter{Action: "tunnel.server.export_with_secrets", Page: 1, PerPage: 10})
	if err != nil || len(deniedAudit.Items) == 0 || deniedAudit.Items[0].Result != audit.ResultError {
		t.Fatalf("S9: expected denied export audit log with result=error, got %+v err=%v", deniedAudit, err)
	}
	expAdmin := doReq(adminTok, http.MethodGet, "/api/tunnel/servers/"+createdSrv.ID+"/export?include_secrets=true", "")
	if expAdmin.Code != http.StatusOK || !strings.Contains(expAdmin.Body.String(), authSentinel) {
		t.Fatalf("admin include_secrets export failed: %d %s", expAdmin.Code, expAdmin.Body.String())
	}

	// M3：导入预览/确认超过 1 MiB 限制必须在读取前由 BodyLimit 拦截并返回 413（绝不报 invalid JSON）
	oversizeJSON := `{"filename":"huge.toml","toml_content":"` + strings.Repeat("a", (1<<20)+(80<<10)) + `"}`
	if rec := doReq(adminTok, http.MethodPost, "/api/tunnel/import/preview", oversizeJSON); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("M3: expected 413 for oversized JSON import preview, got %d %s", rec.Code, rec.Body.String())
	} else if strings.Contains(strings.ToLower(rec.Body.String()), "invalid json") {
		t.Fatalf("M3: oversized import must not report invalid JSON: %s", rec.Body.String())
	}

	// SSE 日志流无票据返回 401
	if rec := doReq("", http.MethodGet, "/api/tunnel/servers/"+createdSrv.ID+"/logs/stream", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated SSE log stream, got %d", rec.Code)
	}
}
