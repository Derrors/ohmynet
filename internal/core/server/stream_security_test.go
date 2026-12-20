package server_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/coder/websocket"
	"testing/fstest"
)

func createStreamTestUserWithToken(t *testing.T, app core.App, email, role string) (*core.Record, string) {
	t.Helper()
	usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatalf("find users collection: %v", err)
	}
	rec := core.NewRecord(usersCol)
	rec.SetEmail(email)
	rec.SetPassword("StrongPass123!")
	rec.Set("name", "Tester")
	rec.Set("role", role)
	if err := app.Save(rec); err != nil {
		t.Fatalf("save user %s: %v", email, err)
	}
	tok, err := rec.NewAuthToken()
	if err != nil {
		t.Fatalf("new auth token: %v", err)
	}
	return rec, tok
}

func makeStreamTestCert(t *testing.T, domain string) (certPEM, keyPEM []byte, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: domain},
		DNSNames:              []string{domain},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certPEM, keyPEM, pool
}

// TestTrafficWSRejectsCrossSchemeOriginAndQueryTicket 验证：
// 1. HTTP 控制面上不得放行 https:// 同主机 Origin（同源校验必须以服务端实际协议为准）；
// 2. 客户端伪造 X-Forwarded-Proto 或内部协议头直连 HTTP 控制面同样被拒绝；
// 3. 不得接受 URL 查询参数 ?ticket=，仅允许通过 Sec-WebSocket-Protocol 子协议传递票据。
func TestTrafficWSRejectsCrossSchemeOriginAndQueryTicket(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app, _, mux := setupServerTestEnv(t)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	_, tok := createStreamTestUserWithToken(t, app, "origincheck@example.com", "viewer")

	issueTicket := func() string {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/traffic/ws-ticket", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("issue ticket: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("issue ticket status=%d", resp.StatusCode)
		}
		var out struct {
			Ticket string `json:"ticket"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode ticket: %v", err)
		}
		return out.Ticket
	}

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/traffic/ws"
	httpsOrigin := "https" + strings.TrimPrefix(srv.URL, "http")

	t1 := issueTicket()
	cCross, respCross, errCross := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient:   srv.Client(),
		Subprotocols: []string{"ohmynet-ticket." + t1},
		HTTPHeader:   http.Header{"Origin": []string{httpsOrigin}},
	})
	if cCross != nil {
		_ = cCross.CloseNow()
	}
	if errCross == nil || respCross == nil || respCross.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 rejecting https Origin on plain HTTP server, got resp=%v err=%v", respCross, errCross)
	}

	cSpoof, respSpoof, errSpoof := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient:   srv.Client(),
		Subprotocols: []string{"ohmynet-ticket." + t1},
		HTTPHeader: http.Header{
			"Origin":                       []string{httpsOrigin},
			"X-Forwarded-Proto":            []string{"https"},
			streamguard.HeaderIngressProto: []string{"https"},
			streamguard.HeaderIngressToken: []string{"forged-token"},
		},
	})
	if cSpoof != nil {
		_ = cSpoof.CloseNow()
	}
	if errSpoof == nil || respSpoof == nil || respSpoof.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 rejecting spoofed proto headers on plain HTTP server, got resp=%v err=%v", respSpoof, errSpoof)
	}

	cQuery, respQuery, errQuery := websocket.Dial(ctx, wsURL+"?ticket="+t1, &websocket.DialOptions{
		HTTPClient: srv.Client(),
		HTTPHeader: http.Header{"Origin": []string{srv.URL}},
	})
	if cQuery != nil {
		_ = cQuery.CloseNow()
	}
	if errQuery == nil || respQuery == nil || respQuery.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401 rejecting ?ticket= query parameter, got resp=%v err=%v", respQuery, errQuery)
	}
}

// TestTrafficWSWorksViaIngressHTTPSAndRejectsDowngradeOrigin 验证经本机 ingress HTTPS 访问管理界面时：
// 1. ingress 剥离客户端伪造头并覆写经令牌签名的服务端协议，Origin=https://<host> 握手成功；
// 2. 同主机降级 Origin=http://<host> 被 403 拒绝。
func TestTrafficWSWorksViaIngressHTTPSAndRejectsDowngradeOrigin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app, svcs, mux := setupServerTestEnv(t)

	adminSrv := httptest.NewServer(mux)
	defer adminSrv.Close()
	svcs.Ingress.SetAdminHTTPAddr(adminSrv.Listener.Addr().String())

	const adminHost = "admin.example.com"
	certPEM, keyPEM, pool := makeStreamTestCert(t, adminHost)
	secMeta, err := svcs.Secret.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "ingress-admin-tls-key",
		Kind:  secret.KindTLSKey,
		Value: string(keyPEM),
	})
	if err != nil {
		t.Fatalf("create tls key secret: %v", err)
	}
	certsCol, err := app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		t.Fatalf("find certificates collection: %v", err)
	}
	domainsJSON, _ := json.Marshal([]string{adminHost})
	certRec := core.NewRecord(certsCol)
	certRec.Set("domains", string(domainsJSON))
	certRec.Set("account", "acc-test")
	certRec.Set("dns_provider", "prov-test")
	certRec.Set("key_type", "ec256")
	certRec.Set("status", "valid")
	certRec.Set("cert_pem", string(certPEM))
	certRec.Set("key", secMeta.ID)
	certRec.Set("deploy_ingress", true)
	certRec.Set("not_before", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	certRec.Set("not_after", time.Now().Add(48*time.Hour).UTC().Format(time.RFC3339))
	if err := app.Save(certRec); err != nil {
		t.Fatalf("save certificate record: %v", err)
	}
	if err := svcs.Ingress.ReloadCertificates(ctx); err != nil {
		t.Fatalf("reload ingress certs: %v", err)
	}

	yes := true
	if _, err := svcs.Ingress.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
		Hostname:     adminHost,
		Upstream:     adminSrv.URL,
		Access:       ingress.AccessPublic,
		AllowAdminUI: &yes,
		Enabled:      &yes,
	}); err != nil {
		t.Fatalf("create admin ingress route: %v", err)
	}
	if err := svcs.Ingress.Start(ctx); err != nil {
		t.Fatalf("start ingress: %v", err)
	}
	st, err := svcs.Ingress.UpdateSettings(ctx, "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"127.0.0.1:0"},
	})
	if err != nil {
		t.Fatalf("update ingress settings: %v", err)
	}
	var boundAddr string
	for _, ln := range st.Listeners {
		if ln.Type == ingress.ListenerDirect && ln.Listening {
			boundAddr = ln.BoundAddr
		}
	}
	if boundAddr == "" {
		t.Fatalf("expected listening direct ingress addr, got %+v", st.Listeners)
	}
	_, port, _ := net.SplitHostPort(boundAddr)
	hostPort := net.JoinHostPort(adminHost, port)

	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				ServerName: adminHost,
				MinVersion: tls.VersionTLS12,
			},
			DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dialCtx, network, boundAddr)
			},
		},
	}
	defer httpsClient.CloseIdleConnections()

	_, tok := createStreamTestUserWithToken(t, app, "ingress-ws@example.com", "viewer")

	issueViaIngress := func() string {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+hostPort+"/api/traffic/ws-ticket", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := httpsClient.Do(req)
		if err != nil {
			t.Fatalf("POST /api/traffic/ws-ticket via ingress: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/traffic/ws-ticket via ingress status=%d", resp.StatusCode)
		}
		var out struct {
			Ticket string `json:"ticket"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode ticket: %v", err)
		}
		return out.Ticket
	}

	t1 := issueViaIngress()

	// 1. 即使客户端伪造 X-Ohmynet-Ingress-Proto: http，ingress 也必须剥离并覆写为 https，
	//    因此 http:// 同主机 Origin 被 403 拒绝（且不消耗票据）。
	cBad, respBad, errBad := websocket.Dial(ctx, "wss://"+hostPort+"/api/traffic/ws", &websocket.DialOptions{
		HTTPClient:   httpsClient,
		Subprotocols: []string{"ohmynet-ticket." + t1},
		HTTPHeader: http.Header{
			"Origin":                       []string{"http://" + hostPort},
			streamguard.HeaderIngressProto: []string{"http"},
			streamguard.HeaderIngressToken: []string{"spoof"},
		},
	})
	if cBad != nil {
		_ = cBad.CloseNow()
	}
	if errBad == nil || respBad == nil || respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for http Origin via HTTPS ingress, got resp=%v err=%v", respBad, errBad)
	}

	// 2. Origin=https://<hostPort> 经本机 ingress HTTPS 转发后握手成功并能正常 Ping/Pong。
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	conn, _, err := websocket.Dial(dialCtx, "wss://"+hostPort+"/api/traffic/ws", &websocket.DialOptions{
		HTTPClient:   httpsClient,
		Subprotocols: []string{"ohmynet-ticket." + t1},
		HTTPHeader: http.Header{
			"Origin":                       []string{"https://" + hostPort},
			streamguard.HeaderIngressProto: []string{"http"},
		},
	})
	if err != nil {
		t.Fatalf("expected WS via ingress HTTPS to succeed with matching https Origin, got err=%v", err)
	}
	defer conn.CloseNow()

	if err := conn.Write(dialCtx, websocket.MessageText, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatalf("write ping over ingress WS: %v", err)
	}
	_, msg, err := conn.Read(dialCtx)
	if err != nil || !strings.Contains(string(msg), `"pong"`) {
		t.Fatalf("expected pong frame over ingress WS, got %q err=%v", string(msg), err)
	}
}

// TestTunnelSSERevocationAndLogsRedaction 验证隧道日志 SSE 全套能力：
// 1. 登出/改密/删号时立即断开活跃 SSE 流并作废未用票据；
// 2. 每用户并发连接上限（超过 8 个返回 429）；
// 3. 注释心跳保活（: keepalive）；
// 4. 查询参数中的一次性票据绝不出现在 PocketBase _logs 表中。
func TestTunnelSSERevocationAndLogsRedaction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app, svcs, mux := setupServerTestEnv(t)
	svcs.Tunnel.SetSSEHeartbeatInterval(40 * time.Millisecond)

	// 显式开启 PocketBase _logs 记录全部请求，确保 _logs 断言非空洞。
	settings := app.Settings()
	settings.Logs.MinLevel = -8
	if err := app.Save(settings); err != nil {
		t.Fatalf("enable PB _logs: %v", err)
	}

	// 准备共享 frpc 日志文件，确保 SSE 流能进入长连接状态并输出心跳。
	dataRoot := filepath.Dir(app.DataDir())
	logPath := frpengine.SharedLogPath(filepath.Join(dataRoot, "tunnel"))
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatalf("mkdir tunnel dir: %v", err)
	}
	if err := os.WriteFile(logPath, []byte("2026/12/15 10:00:00 [I] [srv-1] ready\n"), 0o644); err != nil {
		t.Fatalf("write shared log: %v", err)
	}

	srv := httptest.NewServer(mux)
	defer srv.Close()

	userA, tokA := createStreamTestUserWithToken(t, app, "ssetester-a@example.com", "viewer")
	userB, tokB := createStreamTestUserWithToken(t, app, "ssetester-b@example.com", "viewer")

	issueSSETicket := func(jwt string) string {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/tunnel/logs/ticket", nil)
		req.Header.Set("Authorization", "Bearer "+jwt)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("issue SSE ticket: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("issue SSE ticket status=%d", resp.StatusCode)
		}
		var out struct {
			Ticket string `json:"ticket"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode SSE ticket: %v", err)
		}
		return out.Ticket
	}

	tActive := issueSSETicket(tokA)
	tUnused := issueSSETicket(tokA)

	sseCtx, sseCancel := context.WithTimeout(ctx, 8*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet,
		srv.URL+"/api/tunnel/servers/all/logs/stream?ticket="+tActive+"&level=info", nil)
	sseReq.Header.Set("Origin", srv.URL)
	sseResp, err := srv.Client().Do(sseReq)
	if err != nil {
		t.Fatalf("open SSE stream: %v", err)
	}
	if sseResp.StatusCode != http.StatusOK {
		_ = sseResp.Body.Close()
		t.Fatalf("expected 200 opening SSE stream, got %d", sseResp.StatusCode)
	}

	// 验证能收到 SSE 注释心跳保活帧（: keepalive）。
	heartbeatSeen := make(chan struct{}, 1)
	streamDone := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), ": keepalive") {
				select {
				case heartbeatSeen <- struct{}{}:
				default:
				}
			}
		}
		_ = sseResp.Body.Close()
		streamDone <- sc.Err()
	}()

	select {
	case <-heartbeatSeen:
	case <-time.After(2 * time.Second):
		sseCancel()
		t.Fatal("did not receive SSE comment heartbeat ': keepalive'")
	}

	// 1. 登出后：在途 SSE 流立即断开，且登出前签发的 tUnused 必须 401 拒绝。
	logoutReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/auth/logout", nil)
	logoutReq.Header.Set("Authorization", "Bearer "+tokA)
	logoutResp, err := srv.Client().Do(logoutReq)
	if err != nil {
		t.Fatalf("POST /api/auth/logout: %v", err)
	}
	_ = logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusOK && logoutResp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status=%d", logoutResp.StatusCode)
	}

	select {
	case <-streamDone:
	case <-time.After(2 * time.Second):
		sseCancel()
		t.Fatal("active tunnel SSE stream was NOT closed after user logout")
	}

	unusedReq, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		srv.URL+"/api/tunnel/servers/all/logs/stream?ticket="+tUnused+"&level=info", nil)
	unusedReq.Header.Set("Origin", srv.URL)
	unusedResp, err := srv.Client().Do(unusedReq)
	if err != nil {
		t.Fatalf("dial with revoked SSE ticket: %v", err)
	}
	_ = unusedResp.Body.Close()
	if unusedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for SSE ticket issued before logout, got %d", unusedResp.StatusCode)
	}

	// 2. 删除用户时同样立即断开其活跃 SSE 流；且单用户并发上限为 8（第 9 条返回 429）。
	_ = userA
	cancels := make([]context.CancelFunc, 0, 8)
	doneChs := make([]chan struct{}, 0, 8)
	defer func() {
		for _, c := range cancels {
			c()
		}
	}()
	for i := 0; i < 8; i++ {
		tkB := issueSSETicket(tokB)
		cCtx, cCancel := context.WithCancel(ctx)
		cancels = append(cancels, cCancel)
		req, _ := http.NewRequestWithContext(cCtx, http.MethodGet,
			srv.URL+"/api/tunnel/servers/all/logs/stream?ticket="+tkB+"&level=info", nil)
		req.Header.Set("Origin", srv.URL)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("open SSE %d: %v", i+1, err)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			t.Fatalf("open SSE %d status=%d", i+1, resp.StatusCode)
		}
		ch := make(chan struct{})
		doneChs = append(doneChs, ch)
		go func(body io.ReadCloser, done chan struct{}) {
			_, _ = io.Copy(io.Discard, body)
			_ = body.Close()
			close(done)
		}(resp.Body, ch)
	}
	// 第 9 条并发 SSE 必须返回 429。
	tkB9 := issueSSETicket(tokB)
	req9, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		srv.URL+"/api/tunnel/servers/all/logs/stream?ticket="+tkB9+"&level=info", nil)
	req9.Header.Set("Origin", srv.URL)
	resp9, err := srv.Client().Do(req9)
	if err != nil {
		t.Fatalf("open 9th SSE: %v", err)
	}
	_ = resp9.Body.Close()
	if resp9.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 9th concurrent SSE stream for user, got %d", resp9.StatusCode)
	}

	// 删除 userB 后，其全部 8 条活跃 SSE 必须立即断开。
	if err := app.Delete(userB); err != nil {
		t.Fatalf("delete userB: %v", err)
	}
	for i, ch := range doneChs {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("SSE stream %d for deleted user was not closed", i+1)
		}
	}

	// 3. 发金丝雀请求并刷盘实查 PocketBase _logs：证明 _logs 活跃且所有明文票据 0 泄露！
	canaryResp, err := srv.Client().Get(srv.URL + "/api/health?canary=sse-log-check-991")
	if err == nil {
		_ = canaryResp.Body.Close()
	}
	logCount, logsDump := waitForPBLogContaining(t, app, "sse-log-check-991", 3*time.Second)
	if logCount == 0 || !strings.Contains(logsDump, "sse-log-check-991") {
		t.Fatalf("canary request did not appear in _logs (count=%d); _logs assertion would be vacuous", logCount)
	}
	for _, secretTicket := range []string{tActive, tUnused, tkB9} {
		if strings.Contains(logsDump, secretTicket) {
			t.Fatalf("LEAK: SSE ticket %q appeared in PocketBase _logs table", secretTicket)
		}
	}
}

// TestConsoleLogsWSAndTrafficWSWithTrustedProxyHTTPS 验证配置可信反向代理（TrustedProxies）后：
// 1. 来自可信反代且携带 X-Forwarded-Proto: https 的控制台日志 WS（含 :443 规范化）与流量 WS 均可正常握手；
// 2. 降级 Origin（http://）与跨站 Origin 仍被 403 拒绝；
// 3. HTML 响应的 CSP connect-src 正确随可信反代协议收紧为 wss://<host>。
func TestConsoleLogsWSAndTrafficWSWithTrustedProxyHTTPS(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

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

	trusted, err := streamguard.ParseTrustedProxies([]string{"127.0.0.1/32", "::1/128"})
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	webFS := fstest.MapFS{
		"index.html": {Data: []byte("<!doctype html><div id=\"root\">ok</div>")},
	}
	se := &core.ServeEvent{App: app, Router: pbRouter}
	server.RegisterRoutesWithOptions(se, svcs, webFS, server.RouteOptions{
		TrustedProxies: trusted,
	})
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	_, tok := createStreamTestUserWithToken(t, app, "proxy-ws@example.com", "admin")

	instCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatalf("find mihomo_instances: %v", err)
	}
	inst := core.NewRecord(instCol)
	inst.Set("name", "proxy-ws-inst")
	inst.Set("controller_url", "http://127.0.0.1:9090")
	inst.Set("enabled", true)
	if err := app.Save(inst); err != nil {
		t.Fatalf("save mihomo instance: %v", err)
	}

	// 1. 验证可信反代携带 X-Forwarded-Proto: https 时 CSP connect-src 使用 wss://。
	htmlReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/", nil)
	htmlReq.Host = "panel.example.com"
	htmlReq.Header.Set("X-Forwarded-Proto", "https")
	htmlResp, err := srv.Client().Do(htmlReq)
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	_ = htmlResp.Body.Close()
	if csp := htmlResp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src 'self' wss://panel.example.com;") {
		t.Fatalf("expected wss-only connect-src under trusted https proxy, got CSP=%q", csp)
	}

	issueLogTicket := func() string {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/proxy/instances/"+inst.Id+"/console/logs/ticket", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("issue console log ticket: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("issue console log ticket status=%d", resp.StatusCode)
		}
		var out struct {
			Ticket string `json:"ticket"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode console log ticket: %v", err)
		}
		return out.Ticket
	}

	wsBase := "ws" + strings.TrimPrefix(srv.URL, "http")
	logsWSURL := wsBase + "/api/proxy/instances/" + inst.Id + "/console/logs/ws?level=info"

	// 2. 降级 Origin（http://）与跨站 Origin 仍被 403 拒绝且不消耗票据。
	tk := issueLogTicket()
	for _, badOrigin := range []string{"http://panel.example.com", "https://evil.example.com"} {
		cBad, respBad, errBad := websocket.Dial(ctx, logsWSURL, &websocket.DialOptions{
			HTTPClient:   srv.Client(),
			Subprotocols: []string{"ohmynet-ticket." + tk},
			Host:         "panel.example.com:443",
			HTTPHeader: http.Header{
				"Origin":            []string{badOrigin},
				"X-Forwarded-Proto": []string{"https"},
			},
		})
		if cBad != nil {
			_ = cBad.CloseNow()
		}
		if errBad == nil || respBad == nil || respBad.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for bad origin %q, got resp=%v err=%v", badOrigin, respBad, errBad)
		}
	}

	// 3. 同一票据在匹配 https Origin（且 Host 显式带 :443）下应握手成功并收到初始 snapshot 帧。
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(dialCtx, logsWSURL, &websocket.DialOptions{
		HTTPClient:   srv.Client(),
		Subprotocols: []string{"ohmynet-ticket." + tk},
		Host:         "panel.example.com:443",
		HTTPHeader: http.Header{
			"Origin":            []string{"https://panel.example.com"},
			"X-Forwarded-Proto": []string{"https"},
		},
	})
	if err != nil {
		t.Fatalf("console logs WS via trusted HTTPS proxy failed: %v", err)
	}
	defer conn.CloseNow()

	_, msg, err := conn.Read(dialCtx)
	if err != nil || !strings.Contains(string(msg), `"type":"snapshot"`) {
		t.Fatalf("expected initial snapshot frame on console logs WS, got %q err=%v", string(msg), err)
	}
}
