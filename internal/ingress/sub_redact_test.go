package ingress_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func setupIngressWithCapturedLogs(t *testing.T, adminAddr string) (*ingressTestEnv, *syncBuffer, *syncBuffer) {
	t.Helper()
	dir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: dir})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrations: %v", err)
	}

	auditSvc := audit.NewService(app, nil)
	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	mk := &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	netMgr := netx.NewManager(netx.Config{})

	accessBuf := &syncBuffer{}
	errBuf := &syncBuffer{}
	accessLogger := slog.New(slog.NewJSONHandler(accessBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	errLogger := slog.New(slog.NewJSONHandler(errBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	env := &ingressTestEnv{
		app:        app,
		secrets:    secSvc,
		auditSvc:   auditSvc,
		netMgr:     netMgr,
		v6Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")},
	}

	svc, err := ingress.NewService(ingress.ServiceConfig{
		App:               app,
		NetMgr:            netMgr,
		Secrets:           secSvc,
		Audit:             auditSvc,
		AdminHTTPAddr:     adminAddr,
		Logger:            errLogger,
		AccessLogger:      accessLogger,
		LANPrefixCacheTTL: 0,
		LocalV6Prefixes: func() ([]netip.Prefix, error) {
			return append([]netip.Prefix(nil), env.v6Prefixes...), nil
		},
		LocalAllIPs: func() ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("127.0.0.1"),
				netip.MustParseAddr("::1"),
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	env.svc = svc
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)

	st, err := svc.UpdateSettings(context.Background(), "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"127.0.0.1:0"},
		FRPListen:    "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}
	for _, ln := range st.Listeners {
		if !ln.Listening {
			t.Fatalf("listener %s failed to listen: %s", ln.Type, ln.Error)
		}
		if ln.Type == ingress.ListenerDirect {
			env.directAddr = ln.BoundAddr
		}
		if ln.Type == ingress.ListenerFRP {
			env.frpAddr = ln.BoundAddr
		}
	}
	return env, accessBuf, errBuf
}

func TestIngressRedactsSubTokenInAccessAndErrorLogs(t *testing.T) {
	ctx := context.Background()

	// 1. 正常上游（仅记录经由 ingress 反代转发的请求，忽略本机端口探测器的直连请求，验证反代转发不破坏原路径）
	var mu sync.Mutex
	var forwardedPaths []string
	goodUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-Host") == "sub.example.com" {
			mu.Lock()
			forwardedPaths = append(forwardedPaths, r.URL.RequestURI())
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer goodUpstream.Close()

	// 2. 不可达上游（关闭的本地端口，触发 ReverseProxy ErrorHandler 502 日志）
	closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	// 3. 模拟管理界面地址，触发 ErrAdminUIProtected（ErrorHandler 403 日志）
	adminLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	adminAddr := adminLn.Addr().String()
	defer func() { _ = adminLn.Close() }()

	env, accessBuf, errBuf := setupIngressWithCapturedLogs(t, adminAddr)
	_, pool := env.insertValidCert(t, []string{
		"sub.example.com",
		"dead.example.com",
		"admin-block.example.com",
		"base-sub.example.com",
		"base-dead-sub.example.com",
	}, 9101, true)

	enabled := true
	for _, tc := range []struct {
		host     string
		upstream string
	}{
		{"sub.example.com", goodUpstream.URL},
		{"dead.example.com", "http://" + deadAddr},
		{"base-sub.example.com", goodUpstream.URL + "/sub"},
		{"base-dead-sub.example.com", "http://" + deadAddr + "/sub"},
	} {
		if _, err := env.svc.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
			Hostname: tc.host,
			Upstream: tc.upstream,
			Access:   ingress.AccessPublic,
			Enabled:  &enabled,
		}); err != nil {
			t.Fatalf("CreateRoute %s failed: %v", tc.host, err)
		}
	}

	// 直接插入指向管理端口的路由记录并重载，以触发拨号期 ErrAdminUIProtected ErrorHandler 分支。
	col, err := env.app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes)
	if err != nil {
		t.Fatal(err)
	}
	adminRoute := core.NewRecord(col)
	adminRoute.Set("hostname", "admin-block.example.com")
	adminRoute.Set("upstream", "http://"+adminAddr)
	adminRoute.Set("access", ingress.AccessPublic)
	adminRoute.Set("allow_admin_ui", false)
	adminRoute.Set("enabled", true)
	if err := env.app.Save(adminRoute); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.ReloadRoutes(ctx); err != nil {
		t.Fatal(err)
	}

	const secretToken = "subtok-sensitive-9f8e7d6c5b4a"

	// A. 正常 200 路径：大小写、百分号编码、矩阵参数变体均须在访问日志脱敏，且转发到上游的路径保持原样
	subVariants := []string{
		"/sub/" + secretToken,
		"/SUB/" + secretToken,
		"/%73ub/" + secretToken,
		"/sub%2F" + secretToken,
		"/sub;v=1/" + secretToken,
	}
	for _, p := range subVariants {
		resp, _, _, reqErr := env.doTLSRequest(t, env.directAddr, "sub.example.com", "sub.example.com", p, nil, pool, nil)
		if reqErr != nil {
			t.Fatalf("request %s failed: %v", p, reqErr)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %s: want 200, got %d", p, resp.StatusCode)
		}
	}

	// 验证普通非 /sub 路径原样记录
	resp, _, _, err := env.doTLSRequest(t, env.directAddr, "sub.example.com", "sub.example.com", "/submissions/list", nil, pool, nil)
	if err != nil {
		t.Fatalf("normal request failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("normal request: want 200, got %d", resp.StatusCode)
	}

	// B. 上游建连失败（502 ErrorHandler 路径）
	for _, p := range []string{"/sub/" + secretToken, "/%73ub/" + secretToken} {
		resp, _, _, reqErr := env.doTLSRequest(t, env.directAddr, "dead.example.com", "dead.example.com", p, nil, pool, nil)
		if reqErr != nil {
			t.Fatalf("dead upstream request %s failed: %v", p, reqErr)
		}
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("dead upstream %s: want 502, got %d", p, resp.StatusCode)
		}
	}

	// C. 命中管理界面保护（403 ErrorHandler 路径）
	resp, _, _, err = env.doTLSRequest(t, env.directAddr, "admin-block.example.com", "admin-block.example.com", "/sub/"+secretToken, nil, pool, nil)
	if err != nil {
		t.Fatalf("admin-blocked request failed: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin-blocked request: want 403, got %d", resp.StatusCode)
	}

	// D. 上游 URL 自带 /sub 前缀时，客户端请求 /<token> 拼接后命中 /sub/<token>，访问日志与错误日志均不得泄露 token。
	const baseToken = "basetok-sensitive-1a2b3c4d5e6f"
	resp, _, _, err = env.doTLSRequest(t, env.directAddr, "base-sub.example.com", "base-sub.example.com", "/"+baseToken, nil, pool, nil)
	if err != nil {
		t.Fatalf("base-sub request failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("base-sub request: want 200, got %d", resp.StatusCode)
	}
	resp, _, _, err = env.doTLSRequest(t, env.directAddr, "base-dead-sub.example.com", "base-dead-sub.example.com", "/"+baseToken, nil, pool, nil)
	if err != nil {
		t.Fatalf("base-dead-sub request failed: %v", err)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("base-dead-sub request: want 502, got %d", resp.StatusCode)
	}

	// 断言上游真实收到原始 /sub/<token>（反代未破坏业务请求）
	mu.Lock()
	gotForwarded := append([]string(nil), forwardedPaths...)
	mu.Unlock()
	if len(gotForwarded) == 0 || gotForwarded[0] != "/sub/"+secretToken {
		t.Fatalf("expected upstream to still receive original /sub/<token>, got %v", gotForwarded)
	}

	accessLogs := accessBuf.String()
	errLogs := errBuf.String()

	if strings.Contains(accessLogs, secretToken) || strings.Contains(accessLogs, baseToken) {
		t.Fatalf("access logs leaked subscription token:\n%s", accessLogs)
	}
	if strings.Contains(errLogs, secretToken) || strings.Contains(errLogs, baseToken) {
		t.Fatalf("error logs leaked subscription token:\n%s", errLogs)
	}
	if !strings.Contains(accessLogs, `"/sub/[redacted]"`) {
		t.Fatalf("expected access logs to record redacted path /sub/[redacted], got:\n%s", accessLogs)
	}
	if !strings.Contains(accessLogs, `"/submissions/list"`) {
		t.Fatalf("expected non-/sub path /submissions/list preserved in access logs, got:\n%s", accessLogs)
	}
	if !strings.Contains(errLogs, `"/sub/[redacted]"`) {
		t.Fatalf("expected error logs to record redacted path /sub/[redacted], got:\n%s", errLogs)
	}
}

func TestAllowAdminUIRouteInjectsIngressTokenOnlyForVerifiedAdminListener(t *testing.T) {
	ctx := context.Background()

	var (
		adminGotProto string
		adminGotToken string
		adminMu       sync.Mutex
	)
	mockAdmin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/health" {
			http.NotFound(w, r)
			return
		}
		adminMu.Lock()
		adminGotProto = r.Header.Get(streamguard.HeaderIngressProto)
		adminGotToken = r.Header.Get(streamguard.HeaderIngressToken)
		adminMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("admin-ok"))
	}))
	defer mockAdmin.Close()

	var (
		otherGotProto string
		otherGotToken string
		otherGotBody  string
		otherMu       sync.Mutex
	)
	nonAdminUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.NotFound(w, r)
			return
		}
		bodyBytes, _ := io.ReadAll(r.Body)
		otherMu.Lock()
		otherGotProto = r.Header.Get(streamguard.HeaderIngressProto)
		otherGotToken = r.Header.Get(streamguard.HeaderIngressToken)
		otherGotBody = string(bodyBytes)
		otherMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("other-ok:" + string(bodyBytes)))
	}))
	defer nonAdminUpstream.Close()

	adminAddr := strings.TrimPrefix(mockAdmin.URL, "http://")
	env, _, _ := setupIngressWithCapturedLogs(t, adminAddr)
	const expectedToken = "ingress-internal-token-test-999"
	env.svc.SetIngressProtoToken(expectedToken)

	_, pool := env.insertValidCert(t, []string{"admin-real.example.com", "admin-misconf.example.com"}, 9102, true)

	col, err := env.app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes)
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []struct {
		host     string
		upstream string
	}{
		{"admin-real.example.com", mockAdmin.URL},
		{"admin-misconf.example.com", nonAdminUpstream.URL},
	} {
		rec := core.NewRecord(col)
		rec.Set("hostname", spec.host)
		rec.Set("upstream", spec.upstream)
		rec.Set("access", ingress.AccessPublic)
		rec.Set("allow_admin_ui", true)
		rec.Set("enabled", true)
		if err := env.app.Save(rec); err != nil {
			t.Fatalf("save route %s: %v", spec.host, err)
		}
	}
	if err := env.svc.ReloadRoutes(ctx); err != nil {
		t.Fatalf("ReloadRoutes: %v", err)
	}

	respReal, bodyReal, _, err := env.doTLSRequest(t, env.directAddr, "admin-real.example.com", "admin-real.example.com", "/api/health", nil, pool, nil)
	if err != nil {
		t.Fatalf("request to real admin route failed: %v", err)
	}
	if respReal.StatusCode != http.StatusOK || string(bodyReal) != "admin-ok" {
		t.Fatalf("real admin route unexpected response: %d %q", respReal.StatusCode, string(bodyReal))
	}
	adminMu.Lock()
	gotAP, gotAT := adminGotProto, adminGotToken
	adminMu.Unlock()
	if gotAP != "https" || gotAT != expectedToken {
		t.Fatalf("verified admin listener expected proto=https token=%q, got proto=%q token=%q", expectedToken, gotAP, gotAT)
	}

	respOther, bodyOther, _, err := env.doTLSRequest(t, env.directAddr, "admin-misconf.example.com", "admin-misconf.example.com", "/anything", nil, pool, nil)
	if err != nil {
		t.Fatalf("request to misconfigured non-admin route failed: %v", err)
	}
	if respOther.StatusCode != http.StatusOK || string(bodyOther) != "other-ok:" {
		t.Fatalf("misconfigured non-admin route unexpected response: %d %q", respOther.StatusCode, string(bodyOther))
	}
	otherMu.Lock()
	gotOP, gotOT := otherGotProto, otherGotToken
	otherMu.Unlock()
	if gotOP != "" || gotOT != "" {
		t.Fatalf("non-admin upstream MUST NOT receive internal ingress headers, got proto=%q token=%q", gotOP, gotOT)
	}

	// 误配路由上带请求体的 POST 请求必须正常透传请求体返回 200（不得因浅拷贝关闭 Body 而 502），且上游收不到令牌头。
	tlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				ServerName: "admin-misconf.example.com",
			},
			DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dctx, network, env.directAddr)
			},
		},
	}
	defer tlsClient.CloseIdleConnections()

	const payload = `{"action":"save","value":42}`
	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://admin-misconf.example.com/api/save", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	postReq.Header.Set("Content-Type", "application/json")
	postResp, err := tlsClient.Do(postReq)
	if err != nil {
		t.Fatalf("POST to misconfigured non-admin route failed: %v", err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST to misconfigured non-admin route returned %d (body=%q), want 200", postResp.StatusCode, string(postBody))
	}
	otherMu.Lock()
	gotOP, gotOT, gotOB := otherGotProto, otherGotToken, otherGotBody
	otherMu.Unlock()
	if gotOB != payload {
		t.Fatalf("POST body corrupted: got %q want %q", gotOB, payload)
	}
	if gotOP != "" || gotOT != "" {
		t.Fatalf("non-admin upstream MUST NOT receive internal ingress headers on POST, got proto=%q token=%q", gotOP, gotOT)
	}
}

// TestSingleLabelAdminHostnameTokenInjectionProtectionDualStackAndCache 验证：
//  1. 单标签主机名（如 http://nas:<adminPort>）经 netx.ResolveHost（localHostLookup）解析，
//     保存路由时能触发 ErrAdminUIProtected，代理请求时能正确注入管理令牌；
//  2. 双栈主机名同时返回本机 IPv4 与本机 AAAA 地址（管理监听仅绑 IPv4）时仍允许注入令牌，
//     而包含非本机外部地址的混合解析（DNS 重绑定）仍被拒绝；
//  3. 30 秒 TTL 缓存使同 host:port 连续请求复用预判结果，不重复触发解析。
func TestSingleLabelAdminHostnameTokenInjectionProtectionDualStackAndCache(t *testing.T) {
	ctx := context.Background()

	var adminMu sync.Mutex
	var gotProtos, gotTokens []string
	mockAdmin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 仅统计测试目标路径 /api/health，忽略宿主机本地端口探测器发往 GET / 的无关请求。
		if r.URL.Path != "/api/health" {
			http.NotFound(w, r)
			return
		}
		adminMu.Lock()
		gotProtos = append(gotProtos, r.Header.Get(streamguard.HeaderIngressProto))
		gotTokens = append(gotTokens, r.Header.Get(streamguard.HeaderIngressToken))
		adminMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("nas-admin-ok"))
	}))
	defer mockAdmin.Close()

	adminAddr := strings.TrimPrefix(mockAdmin.URL, "http://")
	_, adminPortStr, err := net.SplitHostPort(adminAddr)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: dir})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	auditSvc := audit.NewService(app, nil)
	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	mk := &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}

	localV6 := netip.MustParseAddr("2001:db8:1::50")
	var lookupCount atomic.Int32
	netMgr := netx.NewManager(netx.Config{
		LocalHostLookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			lookupCount.Add(1)
			switch strings.ToLower(strings.TrimSpace(host)) {
			case "nas":
				// 双栈本机主机名：本机回环 IPv4（匹配管理监听）+ 本机全局 IPv6（不监听管理端口但属于本机）。
				return []netip.Addr{netip.MustParseAddr("127.0.0.1"), localV6}, nil
			case "rebind":
				// 混合解析：包含非本机外部地址，必须拒绝注入令牌。
				return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("198.51.100.77")}, nil
			default:
				return nil, fmt.Errorf("unknown test host %q", host)
			}
		},
	})

	svc, err := ingress.NewService(ingress.ServiceConfig{
		App:               app,
		NetMgr:            netMgr,
		Secrets:           secSvc,
		Audit:             auditSvc,
		AdminHTTPAddr:     adminAddr,
		LANPrefixCacheTTL: 0,
		LocalV6Prefixes: func() ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")}, nil
		},
		LocalAllIPs: func() ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("127.0.0.1"),
				netip.MustParseAddr("::1"),
				localV6,
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)

	st, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"127.0.0.1:0"},
		FRPListen:    "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	var directAddr string
	for _, ln := range st.Listeners {
		if ln.Type == ingress.ListenerDirect && ln.Listening {
			directAddr = ln.BoundAddr
		}
	}
	if directAddr == "" {
		t.Fatal("direct listener not listening")
	}

	const expectedToken = "single-label-ingress-tok-777"
	svc.SetIngressProtoToken(expectedToken)

	env := &ingressTestEnv{
		app:        app,
		secrets:    secSvc,
		auditSvc:   auditSvc,
		netMgr:     netMgr,
		svc:        svc,
		directAddr: directAddr,
	}
	_, pool := env.insertValidCert(t, []string{"nas-ui.example.com", "rebind-ui.example.com"}, 9109, true)

	// 1. 保存路由时，单标签主机名 http://nas:<adminPort> 必须触发 ErrAdminUIProtected。
	allowFalse, allowTrue, enabledTrue := false, true, true
	_, err = svc.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
		Hostname:     "nas-ui.example.com",
		Upstream:     "http://nas:" + adminPortStr,
		Access:       ingress.AccessPublic,
		AllowAdminUI: &allowFalse,
		Enabled:      &enabledTrue,
	})
	if !errors.Is(err, ingress.ErrAdminUIProtected) {
		t.Fatalf("CreateRoute for http://nas:%s without allow_admin_ui: got err=%v, want ErrAdminUIProtected", adminPortStr, err)
	}

	// 2. 开启 allow_admin_ui=true 后允许保存。
	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
		Hostname:     "nas-ui.example.com",
		Upstream:     "http://nas:" + adminPortStr,
		Access:       ingress.AccessPublic,
		AllowAdminUI: &allowTrue,
		Enabled:      &enabledTrue,
	}); err != nil {
		t.Fatalf("CreateRoute with allow_admin_ui=true failed: %v", err)
	}

	// 3. 连续发起两次代理请求：均须注入令牌（含双栈本机 AAAA 放行），且第二次命中 30s 缓存不增加解析次数。
	lookupsBeforeProxy := lookupCount.Load()
	for i := range 2 {
		resp, body, _, reqErr := env.doTLSRequest(t, directAddr, "nas-ui.example.com", "nas-ui.example.com", "/api/health", nil, pool, nil)
		if reqErr != nil {
			t.Fatalf("proxy request #%d failed: %v", i+1, reqErr)
		}
		if resp.StatusCode != http.StatusOK || string(body) != "nas-admin-ok" {
			t.Fatalf("proxy request #%d unexpected: %d %q", i+1, resp.StatusCode, string(body))
		}
	}
	adminMu.Lock()
	protos := append([]string(nil), gotProtos...)
	tokens := append([]string(nil), gotTokens...)
	adminMu.Unlock()
	if len(protos) != 2 || protos[0] != "https" || protos[1] != "https" || tokens[0] != expectedToken || tokens[1] != expectedToken {
		t.Fatalf("single-label dual-stack admin host must receive ingress token on both requests: protos=%v tokens=%v", protos, tokens)
	}
	if delta := lookupCount.Load() - lookupsBeforeProxy; delta != 1 {
		t.Fatalf("expected 30s cache to resolve nas once across 2 proxy requests (plus pinned dial), got %d lookups", delta)
	}

	// 4. 包含非本机外部地址的混合解析主机名（rebind）不得注入管理令牌。
	col, err := app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes)
	if err != nil {
		t.Fatal(err)
	}
	rebindRec := core.NewRecord(col)
	rebindRec.Set("hostname", "rebind-ui.example.com")
	rebindRec.Set("upstream", "http://rebind:"+adminPortStr)
	rebindRec.Set("access", ingress.AccessPublic)
	rebindRec.Set("allow_admin_ui", true)
	rebindRec.Set("enabled", true)
	if err := app.Save(rebindRec); err != nil {
		t.Fatal(err)
	}
	if err := svc.ReloadRoutes(ctx); err != nil {
		t.Fatal(err)
	}
	adminMu.Lock()
	gotProtos = nil
	gotTokens = nil
	adminMu.Unlock()
	respRebind, _, _, err := env.doTLSRequest(t, directAddr, "rebind-ui.example.com", "rebind-ui.example.com", "/api/health", nil, pool, nil)
	if err != nil {
		t.Fatalf("rebind request failed: %v", err)
	}
	if respRebind.StatusCode == http.StatusOK {
		adminMu.Lock()
		rp, rt := append([]string(nil), gotProtos...), append([]string(nil), gotTokens...)
		adminMu.Unlock()
		for _, tok := range rt {
			if tok != "" {
				t.Fatalf("mixed external-IP host must NOT receive ingress token: protos=%v tokens=%v", rp, rt)
			}
		}
	}
}

func TestAdminTargetNegativeCacheUsesShortTTL(t *testing.T) {
	ctx := context.Background()

	var (
		adminMu   sync.Mutex
		gotTokens []string
	)
	mockAdmin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/health" {
			http.NotFound(w, r)
			return
		}
		adminMu.Lock()
		gotTokens = append(gotTokens, r.Header.Get(streamguard.HeaderIngressToken))
		adminMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ttl-admin-ok"))
	}))
	defer mockAdmin.Close()

	adminAddr := strings.TrimPrefix(mockAdmin.URL, "http://")
	_, adminPortStr, err := net.SplitHostPort(adminAddr)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: dir})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	auditSvc := audit.NewService(app, nil)
	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	mk := &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}

	var (
		clockMu        sync.Mutex
		now            = time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)
		dynAdminActive atomic.Bool
		dynLookups     atomic.Int32
		posLookups     atomic.Int32
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	netMgr := netx.NewManager(netx.Config{
		LocalHostLookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch strings.ToLower(strings.TrimSpace(host)) {
			case "dynnas":
				dynLookups.Add(1)
				if dynAdminActive.Load() {
					return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
				}
				// 初始解析包含外部地址，触发否定判定（isAdmin=false）。
				return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("198.51.100.88")}, nil
			case "posnas":
				posLookups.Add(1)
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			default:
				return nil, fmt.Errorf("unknown host %q", host)
			}
		},
	})

	svc, err := ingress.NewService(ingress.ServiceConfig{
		App:           app,
		NetMgr:        netMgr,
		Secrets:       secSvc,
		Audit:         auditSvc,
		AdminHTTPAddr: adminAddr,
		Now:           nowFn,
		LocalAllIPs: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)

	st, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"127.0.0.1:0"},
		FRPListen:    "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	var directAddr string
	for _, ln := range st.Listeners {
		if ln.Type == ingress.ListenerDirect && ln.Listening {
			directAddr = ln.BoundAddr
		}
	}
	const expectedToken = "short-neg-ttl-tok-123"
	svc.SetIngressProtoToken(expectedToken)

	env := &ingressTestEnv{
		app:        app,
		secrets:    secSvc,
		auditSvc:   auditSvc,
		netMgr:     netMgr,
		svc:        svc,
		directAddr: directAddr,
	}
	_, pool := env.insertValidCert(t, []string{"dyn-ui.example.com", "pos-ui.example.com"}, 9110, true)

	col, err := app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		host     string
		upstream string
	}{
		{host: "dyn-ui.example.com", upstream: "http://dynnas:" + adminPortStr},
		{host: "pos-ui.example.com", upstream: "http://posnas:" + adminPortStr},
	} {
		rec := core.NewRecord(col)
		rec.Set("hostname", item.host)
		rec.Set("upstream", item.upstream)
		rec.Set("access", ingress.AccessPublic)
		rec.Set("allow_admin_ui", true)
		rec.Set("enabled", true)
		if err := app.Save(rec); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.ReloadRoutes(ctx); err != nil {
		t.Fatal(err)
	}

	// 1. 首次请求 posnas（肯定结果）与 dynnas（否定结果）。
	if resp, _, _, err := env.doTLSRequest(t, directAddr, "pos-ui.example.com", "pos-ui.example.com", "/api/health", nil, pool, nil); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("posnas first request failed: resp=%v err=%v", resp, err)
	}
	_, _, _, _ = env.doTLSRequest(t, directAddr, "dyn-ui.example.com", "dyn-ui.example.com", "/api/health", nil, pool, nil)
	posLookupsAfterFirst := posLookups.Load()

	// 2. 切换 dynnas 为纯本机管理地址，仅推进 6 秒（> 5s 否定 TTL，但 < 30s 肯定 TTL）：
	//    - dynnas 否定缓存必须已过期并重新解析，成功注入管理令牌；
	//    - posnas 肯定缓存仍未过期（不增加解析次数）。
	dynAdminActive.Store(true)
	advance(6 * time.Second)

	adminMu.Lock()
	gotTokens = nil
	adminMu.Unlock()

	respDyn, _, _, err := env.doTLSRequest(t, directAddr, "dyn-ui.example.com", "dyn-ui.example.com", "/api/health", nil, pool, nil)
	if err != nil || respDyn.StatusCode != http.StatusOK {
		t.Fatalf("dynnas after 6s failed: resp=%v err=%v", respDyn, err)
	}
	adminMu.Lock()
	dynToks := append([]string(nil), gotTokens...)
	adminMu.Unlock()
	if len(dynToks) != 1 || dynToks[0] != expectedToken {
		t.Fatalf("negative cache must expire after ~5s and inject token on updated DNS, got tokens=%v", dynToks)
	}

	// 肯定结果在 6s 后（以及推进到 20s 时）仍保持缓存，不重复解析。
	advance(14 * time.Second)
	if resp, _, _, err := env.doTLSRequest(t, directAddr, "pos-ui.example.com", "pos-ui.example.com", "/api/health", nil, pool, nil); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("posnas cached request at 20s failed: resp=%v err=%v", resp, err)
	}
	if got := posLookups.Load(); got != posLookupsAfterFirst {
		t.Fatalf("positive cache must remain valid for 30s (at 20s expected %d lookups, got %d)", posLookupsAfterFirst, got)
	}
}
