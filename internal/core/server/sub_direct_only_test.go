package server_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type mutableSubTestSysNet struct {
	mu         sync.RWMutex
	addrs      []netx.IPAddrInfo
	addrsCalls int
	addrsErr   error
}

func (s *mutableSubTestSysNet) Links() ([]netx.LinkInfo, error) {
	return []netx.LinkInfo{
		{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true},
		{Index: 2, Name: "eth0", Type: "device", HardwareAddr: "02:00:00:00:00:10", IsUp: true},
		{Index: 3, Name: "docker0", Type: "bridge", HardwareAddr: "02:00:00:00:00:20", IsUp: true},
	}, nil
}

func (s *mutableSubTestSysNet) Addrs(linkName string) ([]netx.IPAddrInfo, error) {
	s.mu.Lock()
	s.addrsCalls++
	err := s.addrsErr
	addrs := append([]netx.IPAddrInfo(nil), s.addrs...)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	out := make([]netx.IPAddrInfo, 0, len(addrs))
	for _, a := range addrs {
		if linkName == "" || a.LinkName == linkName {
			out = append(out, a)
		}
	}
	return out, nil
}

func (s *mutableSubTestSysNet) AddrsCallCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.addrsCalls
}

func (s *mutableSubTestSysNet) SetAddrsErr(err error) {
	s.mu.Lock()
	s.addrsErr = err
	s.mu.Unlock()
}

func (s *mutableSubTestSysNet) SetAddrs(addrs []netx.IPAddrInfo) {
	s.mu.Lock()
	s.addrs = append([]netx.IPAddrInfo(nil), addrs...)
	s.mu.Unlock()
}

func (s *mutableSubTestSysNet) Routes(int, int) ([]netx.RouteInfo, error)       { return nil, nil }
func (s *mutableSubTestSysNet) Rules(int) ([]netx.RuleInfo, error)              { return nil, nil }
func (s *mutableSubTestSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return nil, nil }
func (s *mutableSubTestSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{}, nil
}

func setupSubDirectTestEnv(t *testing.T, sys netx.SysNet) (
	app core.App,
	svcs *server.Services,
	wrapped http.Handler,
	muxHits *atomic.Int64,
	logBuf *syncLogBuffer,
	sub proxy.DeviceSubscriptionWithTokenDTO,
) {
	t.Helper()
	tmpDir := t.TempDir()
	cfgDir := filepath.Join(tmpDir, "mihomo")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatalf("mkdir mihomo: %v", err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	initialYAML := `mixed-port: 7890
proxies:
  - name: Node-Direct-Test
    type: ss
    server: 198.51.100.31
    port: 8388
    cipher: aes-128-gcm
    password: direct-test-node-pass
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - Node-Direct-Test
      - DIRECT
rules:
  - MATCH,PROXY
`
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
	_, fakeCtrl := newFakeMihomoController(t, "", cfgDir, map[string]string{"PROXY": "DIRECT"})

	app = pbtest.NewApp(t)
	app.Settings().Logs.MaxDays = 7
	app.Settings().Logs.MinLevel = -8

	logBuf = &syncLogBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    tmpDir,
		UseExplicitEnv: true,
		Logger:         logger,
	})
	if err != nil {
		t.Fatalf("LoadOrGenerateMasterKey: %v", err)
	}

	svcs, err = server.NewServicesWithOptions(app, mk, logger, server.ServiceOptions{
		DataRootDir: tmpDir,
		SysNet:      sys,
	})
	if err != nil {
		t.Fatalf("NewServices: %v", err)
	}
	t.Cleanup(svcs.Stop)

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	se := &core.ServeEvent{App: app, Router: pbRouter}
	server.RegisterRoutesWithOptions(se, svcs, nil, server.RouteOptions{})
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}
	muxHits = &atomic.Int64{}
	observedMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		muxHits.Add(1)
		mux.ServeHTTP(w, r)
	})
	wrapped = proxy.WrapSubHTTPHandler(observedMux, svcs.Proxy, logger)

	ctx := context.Background()
	secMeta, err := svcs.Secret.Create(ctx, "admin", "192.0.2.1", secret.CreateInput{
		Name:  "ctrl-secret-sub-direct",
		Kind:  secret.KindMihomo,
		Value: "ctrl-secret-direct-value",
	})
	if err != nil {
		t.Fatalf("create controller secret: %v", err)
	}
	instCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatalf("find mihomo_instances: %v", err)
	}
	inst := core.NewRecord(instCol)
	inst.Set("name", "sub-direct-lab")
	inst.Set("controller_url", fakeCtrl.URL)
	inst.Set("secret", secMeta.ID)
	inst.Set("enabled", true)
	inst.Set("manage_config", true)
	inst.Set("config_path", cfgPath)
	inst.Set("reload_path", cfgPath)
	if err := app.Save(inst); err != nil {
		t.Fatalf("save instance: %v", err)
	}
	if _, err := svcs.Proxy.ImportInstanceConfig(ctx, "admin", "192.0.2.1", inst.Id, proxy.ImportOptions{}); err != nil {
		t.Fatalf("ImportInstanceConfig: %v", err)
	}
	if _, err := svcs.Proxy.SwitchProxyMode(ctx, "admin", "192.0.2.1", inst.Id, proxy.ProxyModeFull); err != nil {
		t.Fatalf("SwitchProxyMode(full): %v", err)
	}
	prev, err := svcs.Proxy.PreviewApply(ctx, inst.Id)
	if err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	if _, err := svcs.Proxy.ApplyPlan(ctx, "admin", "192.0.2.1", inst.Id, prev.PlanID); err != nil {
		t.Fatalf("ApplyPlan: %v", err)
	}

	created, err := svcs.Proxy.CreateDeviceSubscription(ctx, "admin", "192.0.2.1", inst.Id, proxy.DeviceSubscriptionInput{
		Name:   "lan-phone",
		Format: proxy.DeviceSubFormatProfile,
	})
	if err != nil {
		t.Fatalf("CreateDeviceSubscription: %v", err)
	}
	return app, svcs, wrapped, muxHits, logBuf, *created
}

// TestSubForwardedViaIngressRejectedAndNoTokenLeak 验证经本机 ingress 转发访问 /sub/{token} 时：
// 1. 一律被拒绝（403），不解析 token、不增加拉取统计、不计入失败限速；
// 2. 告警日志去重；
// 3. token 明文不出现在 PocketBase _logs、ingress 访问日志、slog 或审计日志中。
func TestSubForwardedViaIngressRejectedAndNoTokenLeak(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	sys := &mutableSubTestSysNet{
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		},
	}
	app, svcs, wrapped, muxHits, logBuf, sub := setupSubDirectTestEnv(t, sys)

	adminSrv := httptest.NewServer(wrapped)
	defer adminSrv.Close()
	svcs.Ingress.SetAdminHTTPAddr(adminSrv.Listener.Addr().String())

	// 正对照：先触发一条正常 API 金丝雀请求，验证 observedMux 与 PocketBase _logs 链路连通并落盘。
	_, adminTok := createStreamTestUserWithToken(t, app, "sub-ingress-admin@example.com", "admin")
	canaryReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, adminSrv.URL+"/api/proxy/instances/canary-sub-direct-9911/status", nil)
	canaryReq.Header.Set("Authorization", "Bearer "+adminTok)
	canaryResp, err := adminSrv.Client().Do(canaryReq)
	if err != nil {
		t.Fatalf("canary request failed: %v", err)
	}
	_ = canaryResp.Body.Close()
	if hits := muxHits.Load(); hits != 1 {
		t.Fatalf("expected control canary request to reach PocketBase mux once, got %d", hits)
	}
	if cnt, dump := waitForPBLogContaining(t, app, "canary-sub-direct-9911", 5*time.Second); cnt == 0 || !strings.Contains(dump, "canary-sub-direct-9911") {
		t.Fatalf("canary did not land in _logs (count=%d)", cnt)
	}

	// 配置真实 TLS ingress 路由（allow_admin_ui=true）转发至管理监听。
	const adminHost = "admin-sub.example.com"
	certPEM, keyPEM, pool := makeStreamTestCert(t, adminHost)
	certCol, err := app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		t.Fatalf("find certificates: %v", err)
	}
	keySec, err := svcs.Secret.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "admin-sub-cert-key",
		Kind:  secret.KindTLSKey,
		Value: string(keyPEM),
	})
	if err != nil {
		t.Fatalf("create cert key secret: %v", err)
	}
	domainsJSON, _ := json.Marshal([]string{adminHost})
	certRec := core.NewRecord(certCol)
	certRec.Set("domains", string(domainsJSON))
	certRec.Set("account", "acct-sub-test")
	certRec.Set("dns_provider", "fake")
	certRec.Set("key_type", "ec256")
	certRec.Set("status", "valid")
	certRec.Set("cert_pem", string(certPEM))
	certRec.Set("key", keySec.ID)
	certRec.Set("deploy_ingress", true)
	certRec.Set("not_before", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	certRec.Set("not_after", time.Now().Add(48*time.Hour).UTC().Format(time.RFC3339))
	if err := app.Save(certRec); err != nil {
		t.Fatalf("save cert record: %v", err)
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
		t.Fatalf("create ingress route: %v", err)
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
		t.Fatalf("expected direct ingress listener addr, got %+v", st.Listeners)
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

	const badTokSentinel = "FORWARDED_BAD_TOKEN_SENTINEL_7788"
	for i := 0; i < 6; i++ {
		tok := sub.Token
		if i%2 == 1 {
			tok = badTokSentinel
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+hostPort+"/sub/"+tok, nil)
		resp, err := httpsClient.Do(req)
		if err != nil {
			t.Fatalf("GET /sub via ingress #%d failed: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("GET /sub via ingress #%d expected 403 Forbidden, got %d body=%q", i, resp.StatusCode, string(body))
		}
		if strings.Contains(string(body), tok) {
			t.Fatalf("403 response body leaked token")
		}
	}

	// token 未被解析/计数，且失败限速器未被本机转发请求污染。
	rec, err := app.FindRecordById(collections.CollectionProxyDeviceSubscriptions, sub.ID)
	if err != nil {
		t.Fatalf("reload subscription: %v", err)
	}
	if fc := rec.GetInt("fetch_count"); fc != 0 {
		t.Fatalf("expected fetch_count=0 when forwarded via ingress, got %d", fc)
	}
	if keys := svcs.Proxy.SubRateLimiterKeyCount(); keys != 0 {
		t.Fatalf("expected sub failure rate limiter untouched (0 keys) for forwarded requests, got %d", keys)
	}

	// 告警日志按来源去重（6 次同源转发只打 1 条告警），且包含 /sub/[redacted]。
	logsText := logBuf.String()
	warnCount := strings.Count(logsText, "rejected non-direct device subscription request")
	if warnCount != 1 {
		t.Fatalf("expected 1 deduplicated warning log for 6 forwarded requests, got %d; logs:\n%s", warnCount, logsText)
	}
	if !strings.Contains(logsText, `"/sub/[redacted]"`) {
		t.Fatalf("expected redacted /sub path in ingress/proxy logs, got:\n%s", logsText)
	}

	// 同步边界断言：6 次经 ingress 转发的 /sub/{token} 请求全部在 WrapSubHTTPHandler 层被拦截，
	// 无一进入 PocketBase mux / activityLogger（muxHits 保持为前置金丝雀的 1 次）。
	if hits := muxHits.Load(); hits != 1 {
		t.Fatalf("expected all 6 forwarded /sub requests intercepted before PocketBase mux (hits=1), got %d", hits)
	}

	// 刷盘核验 _logs、slog/ingress 日志与审计表均不含明文 token。
	flushPBLogs(t, app)
	_, pbLogs := queryAllPBLogsText(t, app)
	audits, err := svcs.Audit.Query(ctx, audit.QueryFilter{PerPage: 200})
	if err != nil {
		t.Fatalf("query audits: %v", err)
	}
	auditJSON, _ := json.Marshal(audits.Items)
	for _, sentinel := range []string{sub.Token, badTokSentinel} {
		if strings.Contains(pbLogs, sentinel) {
			t.Fatalf("token sentinel %q leaked into PocketBase _logs", sentinel)
		}
		if strings.Contains(logsText, sentinel) {
			t.Fatalf("token sentinel %q leaked into slog/ingress logs", sentinel)
		}
		if strings.Contains(string(auditJSON), sentinel) {
			t.Fatalf("token sentinel %q leaked into audit_logs", sentinel)
		}
	}

	// 经 ingress 访问订阅管理列表应返回 via_ingress=true；直连管理监听则返回 via_ingress=false。
	listPath := "/api/proxy/instances/" + sub.Instance + "/device-subscriptions"
	ingListReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+hostPort+listPath, nil)
	ingListReq.Header.Set("Authorization", "Bearer "+adminTok)
	ingListResp, err := httpsClient.Do(ingListReq)
	if err != nil {
		t.Fatalf("GET device-subscriptions via ingress: %v", err)
	}
	var ingListOut proxy.DeviceSubscriptionListResponse
	if err := json.NewDecoder(ingListResp.Body).Decode(&ingListOut); err != nil {
		_ = ingListResp.Body.Close()
		t.Fatalf("decode ingress list response: %v", err)
	}
	_ = ingListResp.Body.Close()
	if ingListResp.StatusCode != http.StatusOK || !ingListOut.ViaIngress {
		t.Fatalf("expected 200 and via_ingress=true via ingress, got status=%d via_ingress=%v", ingListResp.StatusCode, ingListOut.ViaIngress)
	}

	directListReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, adminSrv.URL+listPath, nil)
	directListReq.Header.Set("Authorization", "Bearer "+adminTok)
	directListResp, err := adminSrv.Client().Do(directListReq)
	if err != nil {
		t.Fatalf("GET device-subscriptions direct: %v", err)
	}
	var directListOut proxy.DeviceSubscriptionListResponse
	if err := json.NewDecoder(directListResp.Body).Decode(&directListOut); err != nil {
		_ = directListResp.Body.Close()
		t.Fatalf("decode direct list response: %v", err)
	}
	_ = directListResp.Body.Close()
	if directListResp.StatusCode != http.StatusOK || directListOut.ViaIngress {
		t.Fatalf("expected 200 and via_ingress=false direct, got status=%d via_ingress=%v", directListResp.StatusCode, directListOut.ViaIngress)
	}
}

// TestSubDirectLANWorksAndLocalInterfaceOrForgedXFFHandled 验证：
// 1. 局域网直连（IPv4/IPv6）正常返回 200；
// 2. 伪造 X-Forwarded-For 的局域网直连请求仍按真实 TCP 对端计（既不因伪造 127.0.0.1 被误拒，也不能靠变换 XFF 绕过失败限速）；
// 3. 来自本机实时网卡地址（含动态新增地址）、回环地址、或无真实对端地址（进程内直接调用）的请求一律拒绝，不解析 token、不计入失败限速。
func TestSubDirectLANWorksAndLocalInterfaceOrForgedXFFHandled(t *testing.T) {
	t.Parallel()
	sys := &mutableSubTestSysNet{
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8::10"), PrefixLen: 64, Scope: netx.ScopeGlobal},
		},
	}
	app, svcs, wrapped, _, logBuf, sub := setupSubDirectTestEnv(t, sys)

	doReq := func(path, remoteAddr string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = remoteAddr
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		return rec
	}

	// 1. 局域网直连正常（IPv4 与 IPv6）
	if rec := doReq("/sub/"+sub.Token, "192.168.1.50:40001", nil); rec.Code != http.StatusOK {
		t.Fatalf("direct LAN IPv4 expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq("/sub/"+sub.Token, "[2001:db8::50]:40002", nil); rec.Code != http.StatusOK {
		t.Fatalf("direct LAN IPv6 expected 200, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. 从本机网卡地址、回环地址或空/非 IP 对端（进程内直接调用）发起请求一律 403 且不计入限速
	rejectedPeers := []string{
		"127.0.0.1:41001",
		"127.0.0.2:41002",
		"[::1]:41003",
		"[::ffff:127.0.0.1]:41004",
		"192.168.1.10:41005",
		"[2001:db8::10]:41006",
		"",
		"in-process",
	}
	for _, peer := range rejectedPeers {
		rec := doReq("/sub/"+sub.Token, peer, map[string]string{
			"X-Forwarded-For": "192.168.1.88",
		})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("local/non-direct peer %q expected 403, got %d body=%q", peer, rec.Code, rec.Body.String())
		}
		// 非规范路径同样在解析与限速前被拒绝
		recBad := doReq("/SUB/INVALID_LOCAL_PATH_TOK", peer, nil)
		if recBad.Code != http.StatusForbidden {
			t.Fatalf("invalid path from local peer %q expected 403, got %d", peer, recBad.Code)
		}
	}

	// 动态新增本机网卡地址 192.168.1.25：必须实时读取 netx 接口信息并立即拒绝（无陈旧缓存）
	if rec := doReq("/sub/"+sub.Token, "192.168.1.25:42001", nil); rec.Code != http.StatusOK {
		t.Fatalf("192.168.1.25 before becoming local NIC expected 200, got %d", rec.Code)
	}
	sys.SetAddrs([]netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.25"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8::10"), PrefixLen: 64, Scope: netx.ScopeGlobal},
	})
	if rec := doReq("/sub/"+sub.Token, "192.168.1.25:42002", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("192.168.1.25 after becoming live local NIC expected 403, got %d", rec.Code)
	}

	// 所有本机拒绝均不得污染失败限速器，且 fetch_count 只计入前面的 3 次有效直连。
	if keys := svcs.Proxy.SubRateLimiterKeyCount(); keys != 0 {
		t.Fatalf("expected 0 rate limiter keys after local rejections, got %d", keys)
	}
	subRec, err := app.FindRecordById(collections.CollectionProxyDeviceSubscriptions, sub.ID)
	if err != nil {
		t.Fatalf("reload sub: %v", err)
	}
	if fc := subRec.GetInt("fetch_count"); fc != 3 {
		t.Fatalf("expected fetch_count=3 (only direct LAN successes), got %d", fc)
	}

	// 3. 伪造 X-Forwarded-For 的局域网直连请求：
	//    - 伪造 XFF=127.0.0.1 不会被误判为本机转发，合法 token 仍返回 200；
	//    - 连续 11 次错误 token 即使每次变换 XFF，仍按真实 TCP 对端 192.168.1.60 限速在第 11 次返回 429。
	recSpoofOK := doReq("/sub/"+sub.Token, "192.168.1.60:43001", map[string]string{
		"X-Forwarded-For":   "127.0.0.1, 192.168.1.10",
		"X-Real-IP":         "127.0.0.1",
		"X-Forwarded-Proto": "https",
		"X-Forwarded-Host":  "spoof.example.com",
	})
	if recSpoofOK.Code != http.StatusOK {
		t.Fatalf("direct LAN request with forged XFF=127.0.0.1 expected 200, got %d", recSpoofOK.Code)
	}
	for i := 1; i <= 11; i++ {
		rec := doReq("/sub/unknown-xff-test-tok", "192.168.1.60:43010", map[string]string{
			"X-Forwarded-For": "203.0.113." + strconv.Itoa(i),
		})
		if i <= 10 && rec.Code != http.StatusNotFound {
			t.Fatalf("forged XFF bad token #%d expected 404, got %d", i, rec.Code)
		}
		if i == 11 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("forged XFF bad token #11 expected 429 by real peer IP, got %d", rec.Code)
		}
	}

	if strings.Contains(logBuf.String(), sub.Token) || strings.Contains(logBuf.String(), "INVALID_LOCAL_PATH_TOK") {
		t.Fatalf("logs leaked subscription token")
	}
}

// TestSubDirectLANCriteriaZoneAndBanOrder 验证 /sub 的局域网判据、链路本地 zone 比较、
// 网卡失败闭环拒绝以及先查封禁再枚举网卡的顺序。
func TestSubDirectLANCriteriaZoneAndBanOrder(t *testing.T) {
	t.Parallel()
	sys := &mutableSubTestSysNet{
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:1::10"), PrefixLen: 64, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fe80::10"), PrefixLen: 64, Scope: 0x20},
			{LinkIndex: 3, LinkName: "docker0", IP: netip.MustParseAddr("172.17.0.1"), PrefixLen: 16, Scope: netx.ScopeGlobal},
			{LinkIndex: 3, LinkName: "docker0", IP: netip.MustParseAddr("fe80::42"), PrefixLen: 64, Scope: 0x20},
		},
	}
	_, svcs, wrapped, _, _, sub := setupSubDirectTestEnv(t, sys)

	doReq := func(path, remoteAddr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		return rec
	}

	// 1. 不在物理在链前缀内的公网 IPv6、公网 IPv4 及 docker0 虚拟网桥对端一律 403 拒绝且不污染限速器。
	for _, peer := range []string{"[2001:db8:99::50]:40001", "203.0.113.50:40002", "172.17.0.5:40003"} {
		if rec := doReq("/sub/"+sub.Token, peer); rec.Code != http.StatusForbidden {
			t.Fatalf("non-LAN public peer %q expected 403, got %d body=%q", peer, rec.Code, rec.Body.String())
		}
	}
	if keys := svcs.Proxy.SubRateLimiterKeyCount(); keys != 0 {
		t.Fatalf("non-LAN rejections must not enter rate limiter, got %d keys", keys)
	}

	// 2. 落在本机网卡在链前缀（2001:db8:1::/64）内的全局 IPv6 局域网设备放行。
	if rec := doReq("/sub/"+sub.Token, "[2001:db8:1::50]:40003"); rec.Code != http.StatusOK {
		t.Fatalf("on-link global IPv6 LAN peer expected 200, got %d body=%q", rec.Code, rec.Body.String())
	}

	// 3. IPv6 ULA（fc00::/7）局域网设备放行。
	if rec := doReq("/sub/"+sub.Token, "[fd00:db8::50]:40004"); rec.Code != http.StatusOK {
		t.Fatalf("ULA IPv6 LAN peer expected 200, got %d body=%q", rec.Code, rec.Body.String())
	}

	// 4. 链路本地 IPv6 按 zone 比较：eth0 对端 fe80::42%eth0 与 docker0 的 fe80::42 不冲突应放行；
	//    而命中同网卡 zone 的 fe80::42%docker0 或 fe80::10%eth0 视为本机地址返回 403。
	if rec := doReq("/sub/"+sub.Token, "[fe80::42%eth0]:40005"); rec.Code != http.StatusOK {
		t.Fatalf("link-local peer fe80::42%%eth0 must not collide with docker0 fe80::42, expected 200 got %d body=%q", rec.Code, rec.Body.String())
	}
	for _, localLL := range []string{"[fe80::42%docker0]:40006", "[fe80::10%eth0]:40007"} {
		if rec := doReq("/sub/"+sub.Token, localLL); rec.Code != http.StatusForbidden {
			t.Fatalf("local link-local peer %q expected 403, got %d", localLL, rec.Code)
		}
	}

	// 5. 网卡枚举失败时必须闭环拒绝（403）。
	sys.SetAddrsErr(errors.New("simulated netlink failure"))
	if rec := doReq("/sub/"+sub.Token, "192.168.1.50:40008"); rec.Code != http.StatusForbidden {
		t.Fatalf("interface lookup failure expected 403, got %d", rec.Code)
	}
	sys.SetAddrsErr(nil)

	// 6. 先检查封禁再枚举网卡：被封禁来源的后续请求直接 429 且不再调用 sys.Addrs。
	for i := 1; i <= 11; i++ {
		rec := doReq("/sub/ban-order-bad-tok", "192.168.1.88:40009")
		if i <= 10 && rec.Code != http.StatusNotFound {
			t.Fatalf("ban warmup #%d expected 404, got %d", i, rec.Code)
		}
		if i == 11 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("ban trigger #11 expected 429, got %d", rec.Code)
		}
	}
	callsBefore := sys.AddrsCallCount()
	for i := 0; i < 5; i++ {
		if rec := doReq("/sub/ban-order-bad-tok", "192.168.1.88:40009"); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("banned request #%d expected 429, got %d", i, rec.Code)
		}
	}
	if callsAfter := sys.AddrsCallCount(); callsAfter != callsBefore {
		t.Fatalf("banned requests must not enumerate NICs: Addrs calls went %d -> %d", callsBefore, callsAfter)
	}
}
