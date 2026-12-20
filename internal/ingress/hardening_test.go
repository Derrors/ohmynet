package ingress

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	proxyproto "github.com/pires/go-proxyproto"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type staticIngressInternalSysNet struct{}

func (staticIngressInternalSysNet) Links() ([]netx.LinkInfo, error) {
	return []netx.LinkInfo{{Index: 2, Name: "eth0", Type: "device", IsUp: true}}, nil
}
func (staticIngressInternalSysNet) Addrs(string) ([]netx.IPAddrInfo, error) {
	return []netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8::10"), PrefixLen: 64, Scope: netx.ScopeGlobal, Permanent: true},
	}, nil
}
func (staticIngressInternalSysNet) Routes(table, family int) ([]netx.RouteInfo, error) {
	if table != 0 && table != netx.RouteTableMain {
		return nil, nil
	}
	if family == netx.FamilyV6 {
		return nil, nil
	}
	return []netx.RouteInfo{
		{Table: netx.RouteTableMain, Family: netx.FamilyV4, Dst: netip.MustParsePrefix("0.0.0.0/0"), IsDefault: true, Gw: netip.MustParseAddr("192.168.1.1"), Src: netip.MustParseAddr("192.168.1.10"), LinkIndex: 2, LinkName: "eth0", Metric: 100},
	}, nil
}
func (staticIngressInternalSysNet) Rules(int) ([]netx.RuleInfo, error) { return nil, nil }
func (staticIngressInternalSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1"), Src: netip.MustParseAddr("192.168.1.10"), Table: netx.RouteTableMain}, nil
}
func (staticIngressInternalSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) {
	return nil, nil
}

func setupInternalIngressService(t *testing.T, netMgr *netx.Manager) (*Service, *core.BaseApp, *secret.Service) {
	return setupInternalIngressServiceWithNow(t, netMgr, nil)
}

func setupInternalIngressServiceWithNow(t *testing.T, netMgr *netx.Manager, nowFn func() time.Time) (*Service, *core.BaseApp, *secret.Service) {
	t.Helper()
	app := pbtest.NewApp(t)

	keyBytes := make([]byte, secret.MasterKeySize)
	_, _ = rand.Read(keyBytes)
	secSvc, err := secret.NewService(app, &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{
			Sys:              staticIngressInternalSysNet{},
			OverrideSourceV4: netip.MustParseAddr("192.168.1.10"),
		})
	}
	svc, err := NewService(ServiceConfig{
		App:           app,
		NetMgr:        netMgr,
		Secrets:       secSvc,
		CertProvider:  &dbInternalTestCertProvider{app: app},
		AdminHTTPAddr: "127.0.0.1:8787",
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	return svc, app, secSvc
}

func insertInternalTestCert(t *testing.T, app *core.BaseApp, secSvc *secret.Service, svc *Service, domain string) *x509.CertPool {
	t.Helper()
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9001),
		Subject:               pkix.Name{CommonName: domain},
		DNSNames:              []string{domain},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	keySec, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "tls-" + domain,
		Kind:  secret.KindTLSKey,
		Value: string(keyPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	col, err := app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		t.Fatal(err)
	}
	rec := core.NewRecord(col)
	rec.Set("account", "acc-test")
	rec.Set("dns_provider", "prov-test")
	rec.Set("key_type", "ec256")
	rec.Set("domains", fmt.Sprintf("[%q]", domain))
	rec.Set("cert_pem", string(certPEM))
	rec.Set("key", keySec.ID)
	rec.Set("not_before", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	rec.Set("not_after", tmpl.NotAfter.UTC().Format(time.RFC3339))
	rec.Set("status", "valid")
	rec.Set("deploy_ingress", true)
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}
	if err := svc.ReloadCertificates(ctx); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return pool
}

func TestBasicAuthSignedBypassCookiePreventsBruteForceAndStripsFromUpstream(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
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

	svc, app, secSvc := setupInternalIngressServiceWithNow(t, nil, nowFn)
	var verifyCalls atomic.Int64
	svc.verifyBasicAuthFn = func(_ string, user, pass string) bool {
		verifyCalls.Add(1)
		return user == "alice" && pass == "pw-0421"
	}
	poolA := insertInternalTestCert(t, app, secSvc, svc, "auth.example.com")
	poolB := insertInternalTestCert(t, app, secSvc, svc, "other.example.com")

	var (
		backendMu          sync.Mutex
		lastBackendCookies []string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendMu.Lock()
		lastBackendCookies = append([]string(nil), r.Header.Values("Cookie")...)
		backendMu.Unlock()
		_, _ = w.Write([]byte("secret-ok"))
	}))
	defer upstream.Close()

	baSec, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "portal-ba",
		Kind:  secret.KindBasicAuth,
		Value: "alice:pw-0421",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
		Hostname:          "auth.example.com",
		Upstream:          upstream.URL,
		Access:            AccessBasicAuth,
		BasicAuthSecretID: baSec.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
		Hostname:          "other.example.com",
		Upstream:          upstream.URL,
		Access:            AccessBasicAuth,
		BasicAuthSecretID: baSec.ID,
	}); err != nil {
		t.Fatal(err)
	}

	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
		DirectListen: []string{"127.0.0.1:0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := st.Listeners[0].BoundAddr

	newClient := func(host string, pool *x509.CertPool) *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{ServerName: host, RootCAs: pool},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				},
			},
		}
	}
	clientA := newClient("auth.example.com", poolA)
	defer clientA.CloseIdleConnections()
	clientB := newClient("other.example.com", poolB)
	defer clientB.CloseIdleConnections()

	doReq := func(cl *http.Client, host, userPass, cookieHdr string) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodGet, "https://"+host+"/", nil)
		if err != nil {
			return nil, err
		}
		if userPass != "" {
			req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(userPass)))
		}
		if cookieHdr != "" {
			req.Header.Set("Cookie", cookieHdr)
		}
		return cl.Do(req)
	}

	// 1. 合法用户登录成功：下发签名 Cookie（HttpOnly / Secure / SameSite=Lax / 12h）
	resp1, err := doReq(clientA, "auth.example.com", "alice:pw-0421", "")
	if err != nil {
		t.Fatalf("initial valid login: %v", err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on initial login, got %d", resp1.StatusCode)
	}
	var bypassCookie *http.Cookie
	for _, c := range resp1.Cookies() {
		if c.Name == basicAuthBypassCookieName {
			bypassCookie = c
			break
		}
	}
	if bypassCookie == nil {
		t.Fatalf("expected %s cookie on successful basic auth, got cookies=%+v", basicAuthBypassCookieName, resp1.Cookies())
	}
	if !bypassCookie.HttpOnly || !bypassCookie.Secure || bypassCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected cookie security attributes: %+v", bypassCookie)
	}
	if bypassCookie.MaxAge != int(basicAuthBypassCookieTTL/time.Second) {
		t.Fatalf("expected cookie MaxAge=%d (12h), got %d", int(basicAuthBypassCookieTTL/time.Second), bypassCookie.MaxAge)
	}

	// 2. 攻击者从同出口 IP 触发限流，再尝试穷举包含已缓存真实密码 pw-0421 在内的候选口令：全部必须返回 429！
	for i := 0; i < 12; i++ {
		r, err := doReq(clientA, "auth.example.com", "alice:wrong-init", "")
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
	}
	for i := 415; i <= 430; i++ {
		guess := fmt.Sprintf("alice:pw-%04d", i)
		r, err := doReq(clientA, "auth.example.com", guess, "")
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("rate-limited probe without cookie guessed %q and got %d (must be 429)", guess, r.StatusCode)
		}
	}

	// 3. 携带有效签名 Cookie 且凭据一致的合法客户端在限流期间仍返回 200，且后端收不到内部 Cookie（但保留业务 Cookie）
	validCookieHdr := fmt.Sprintf("app_session=keep-me; %s=%s; theme=dark", bypassCookie.Name, bypassCookie.Value)
	respLegit, err := doReq(clientA, "auth.example.com", "alice:pw-0421", validCookieHdr)
	if err != nil {
		t.Fatal(err)
	}
	_ = respLegit.Body.Close()
	if respLegit.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for legitimate client with valid signed cookie during rate limit, got %d", respLegit.StatusCode)
	}
	backendMu.Lock()
	gotCookies := strings.Join(lastBackendCookies, "; ")
	backendMu.Unlock()
	if strings.Contains(gotCookies, basicAuthBypassCookieName) || strings.Contains(gotCookies, bypassCookie.Value) {
		t.Fatalf("internal bypass cookie leaked to upstream backend: %q", gotCookies)
	}
	if !strings.Contains(gotCookies, "app_session=keep-me") || !strings.Contains(gotCookies, "theme=dark") {
		t.Fatalf("expected non-internal cookies preserved for backend, got %q", gotCookies)
	}

	// 仅带内部 Cookie 时，转发到后端后不应残留空 Cookie 头
	respOnlyInternal, err := doReq(clientA, "auth.example.com", "alice:pw-0421", bypassCookie.Name+"="+bypassCookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	_ = respOnlyInternal.Body.Close()
	if respOnlyInternal.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", respOnlyInternal.StatusCode)
	}
	backendMu.Lock()
	gotOnly := append([]string(nil), lastBackendCookies...)
	backendMu.Unlock()
	if len(gotOnly) != 0 {
		t.Fatalf("expected Cookie header stripped completely when only bypass cookie sent, got %v", gotOnly)
	}

	// 4. 篡改 Cookie（改中间字节）、仅改 base64 尾字符填充位、换路由、换凭据（均在限流窗口内）：一律不能跳过限流（返回 429）
	expPart, sigPart, hasDot := strings.Cut(bypassCookie.Value, ".")
	if !hasDot {
		t.Fatalf("unexpected bypass cookie format: %q", bypassCookie.Value)
	}
	sigBytes, err := base64.RawURLEncoding.Strict().DecodeString(sigPart)
	if err != nil {
		t.Fatalf("strict decode bypass cookie signature: %v", err)
	}
	midFlipped := append([]byte(nil), sigBytes...)
	midFlipped[len(midFlipped)/2] ^= 0x55
	tampered := bypassCookie.Name + "=" + expPart + "." + base64.RawURLEncoding.EncodeToString(midFlipped)
	if r, err := doReq(clientA, "auth.example.com", "alice:pw-0421", tampered); err != nil {
		t.Fatal(err)
	} else {
		_ = r.Body.Close()
		if r.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("tampered cookie (middle byte flipped) must not bypass rate limit, got %d", r.StatusCode)
		}
	}

	// 仅翻转 32 字节 RawURL base64 尾字符的低位填充比特：非 Strict 解码会还原出完全相同的 32 字节，
	// 启用 RawURLEncoding.Strict() 后必须拒绝这种非规范编码（返回 429）。
	const urlB64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	lastIdx := strings.IndexByte(urlB64Alphabet, sigPart[len(sigPart)-1])
	if lastIdx < 0 {
		t.Fatalf("unexpected last base64 char %q", sigPart[len(sigPart)-1])
	}
	nonCanonicalSig := sigPart[:len(sigPart)-1] + string(urlB64Alphabet[lastIdx^1])
	if looseDecoded, err := base64.RawURLEncoding.DecodeString(nonCanonicalSig); err != nil || string(looseDecoded) != string(sigBytes) {
		t.Fatalf("test setup bug: expected non-strict decode to match original bytes (err=%v)", err)
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(nonCanonicalSig); err == nil {
		t.Fatal("test setup bug: expected Strict decode to reject non-canonical padding bits")
	}
	paddingTampered := bypassCookie.Name + "=" + expPart + "." + nonCanonicalSig
	if r, err := doReq(clientA, "auth.example.com", "alice:pw-0421", paddingTampered); err != nil {
		t.Fatal(err)
	} else {
		_ = r.Body.Close()
		if r.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("non-canonical padding-bit tampered cookie must be rejected with 429, got %d", r.StatusCode)
		}
	}
	if r, err := doReq(clientB, "other.example.com", "alice:pw-0421", bypassCookie.Name+"="+bypassCookie.Value); err != nil {
		t.Fatal(err)
	} else {
		_ = r.Body.Close()
		if r.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("cookie from another route must not bypass rate limit, got %d", r.StatusCode)
		}
	}
	if r, err := doReq(clientA, "auth.example.com", "alice:other-pass", bypassCookie.Name+"="+bypassCookie.Value); err != nil {
		t.Fatal(err)
	} else {
		_ = r.Body.Close()
		if r.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("cookie with mismatched Authorization credentials must not bypass rate limit, got %d", r.StatusCode)
		}
	}

	// 5. 推进时钟超过 12 小时令 Cookie 过期，重新触发限流后，过期 Cookie 无法再跳过限流（返回 429）
	advance(basicAuthBypassCookieTTL + time.Minute)
	for i := 0; i < 12; i++ {
		r, err := doReq(clientA, "auth.example.com", "alice:wrong-after-exp", "")
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
	}
	if r, err := doReq(clientA, "auth.example.com", "alice:pw-0421", bypassCookie.Name+"="+bypassCookie.Value); err != nil {
		t.Fatal(err)
	} else {
		_ = r.Body.Close()
		if r.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expired cookie must not bypass rate limit, got %d", r.StatusCode)
		}
	}

	// 6. 限流窗口过后重新签发 Cookie，随后密钥缓存失效（模拟密码轮换调用 InvalidateSecretCache），
	// 旧 Cookie 立即失效且不得触发 bcrypt 校验
	advance(2 * time.Minute)
	respFresh, err := doReq(clientA, "auth.example.com", "alice:pw-0421", "")
	if err != nil {
		t.Fatal(err)
	}
	_ = respFresh.Body.Close()
	if respFresh.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after rate limit window elapsed, got %d", respFresh.StatusCode)
	}
	var freshCookie *http.Cookie
	for _, c := range respFresh.Cookies() {
		if c.Name == basicAuthBypassCookieName {
			freshCookie = c
			break
		}
	}
	if freshCookie == nil {
		t.Fatalf("expected fresh bypass cookie, got %+v", respFresh.Cookies())
	}
	for i := 0; i < 12; i++ {
		r, err := doReq(clientA, "auth.example.com", "alice:wrong-before-rotate", "")
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
	}
	svc.InvalidateSecretCache()
	callsBeforeInvalidated := verifyCalls.Load()
	if r, err := doReq(clientA, "auth.example.com", "alice:pw-0421", freshCookie.Name+"="+freshCookie.Value); err != nil {
		t.Fatal(err)
	} else {
		_ = r.Body.Close()
		if r.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("cookie issued before InvalidateSecretCache must not bypass rate limit, got %d", r.StatusCode)
		}
	}
	if verifyCalls.Load() != callsBeforeInvalidated {
		t.Fatalf("invalidated cookie triggered verifyBasicAuthFn (%d -> %d)", callsBeforeInvalidated, verifyCalls.Load())
	}
}

func TestApplyListenersDiffPreservesUnchangedListenerAndActiveSSE(t *testing.T) {
	ctx := context.Background()
	svc, app, secSvc := setupInternalIngressService(t, nil)
	pool := insertInternalTestCert(t, app, secSvc, svc, "sse.example.com")

	sseReady := make(chan struct{})
	var sseReadyOnce sync.Once
	sseSendSecond := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "data: event-1\n\n")
		flusher.Flush()
		sseReadyOnce.Do(func() { close(sseReady) })

		select {
		case <-sseSendSecond:
		case <-r.Context().Done():
			return
		}
		_, _ = fmt.Fprint(w, "data: event-2\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
		Hostname: "sse.example.com",
		Upstream: upstream.URL,
		Access:   AccessPublic,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}

	// 找三个空闲端口用于显式配置地址（因为 diff 按 configAddr 匹配）
	allocFreeAddr := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		a := ln.Addr().String()
		_ = ln.Close()
		return a
	}
	addrKeep := allocFreeAddr()
	addrOld := allocFreeAddr()
	addrNew := allocFreeAddr()

	if _, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
		DirectListen: []string{addrKeep, addrOld},
	}); err != nil {
		t.Fatal(err)
	}

	svc.listenerMu.Lock()
	if len(svc.listeners) != 2 {
		svc.listenerMu.Unlock()
		t.Fatalf("expected 2 listeners, got %d", len(svc.listeners))
	}
	origKeepListener := svc.listeners[0]
	svc.listenerMu.Unlock()

	// 在 addrKeep 上建立一条活跃的 SSE 长连接
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "sse.example.com", RootCAs: pool},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addrKeep)
			},
		},
	}
	defer client.CloseIdleConnections()

	req, _ := http.NewRequest(http.MethodGet, "https://sse.example.com/events", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("open SSE on addrKeep: %v", err)
	}
	defer resp.Body.Close()

	reader := bufio.NewReader(resp.Body)
	select {
	case <-sseReady:
	case <-time.After(2 * time.Second):
		t.Fatal("SSE stream did not produce first event")
	}
	line1, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line1, "event-1") {
		t.Fatalf("read first SSE event failed: line=%q err=%v", line1, err)
	}
	_, _ = reader.ReadString('\n') // blank line

	// 修改第二个地址（addrOld -> addrNew），保留 addrKeep
	stAfter, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
		DirectListen: []string{addrKeep, addrNew},
	})
	if err != nil {
		t.Fatalf("UpdateSettings diff failed: %v", err)
	}
	if len(stAfter.Listeners) != 2 || stAfter.Listeners[0].Address != addrKeep || stAfter.Listeners[1].Address != addrNew {
		t.Fatalf("unexpected listener order after diff update: %+v", stAfter.Listeners)
	}

	// 断言 addrKeep 仍是同一个 activeListener 实例
	svc.listenerMu.Lock()
	afterKeepListener := svc.listeners[0]
	svc.listenerMu.Unlock()
	if afterKeepListener != origKeepListener {
		t.Fatalf("unchanged listener %s was recreated instead of preserved", addrKeep)
	}

	// 释放第二个 SSE 事件，断言原有长连接仍然完好收到 event-2
	close(sseSendSecond)
	line2, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line2, "event-2") {
		t.Fatalf("active SSE connection on unchanged listener was broken during UpdateSettings: line=%q err=%v", line2, err)
	}

	// 验证失败占位项会在后续重载时被重试，且保持配置顺序。
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conflictAddr := blocker.Addr().String()
	stFail, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
		DirectListen: []string{addrKeep, conflictAddr},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(stFail.Listeners) != 2 || !stFail.Listeners[0].Listening || stFail.Listeners[1].Listening || stFail.Listeners[1].Error == "" {
		t.Fatalf("expected failed placeholder for occupied port, got %+v", stFail.Listeners)
	}
	_ = blocker.Close()

	stRetry, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
		DirectListen: []string{addrKeep, conflictAddr},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(stRetry.Listeners) != 2 || !stRetry.Listeners[0].Listening || !stRetry.Listeners[1].Listening || stRetry.Listeners[1].Address != conflictAddr {
		t.Fatalf("expected previously failed listener to succeed on retry in order, got %+v", stRetry.Listeners)
	}
}

func TestIngressListenerResourceLimitsAndSlowHeaderTimeout(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("default_limits_applied_to_direct_and_frp_without_overall_rw_timeout", func(t *testing.T) {
		svc, app, secSvc := setupInternalIngressService(t, nil)
		_ = insertInternalTestCert(t, app, secSvc, svc, "cfg.example.com")
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
			DirectListen: []string{"127.0.0.1:0"},
			FRPListen:    "127.0.0.1:0",
		}); err != nil {
			t.Fatal(err)
		}

		svc.listenerMu.Lock()
		listeners := append([]*activeListener(nil), svc.listeners...)
		svc.listenerMu.Unlock()
		if len(listeners) != 2 {
			t.Fatalf("expected 2 listeners (direct+frp), got %d", len(listeners))
		}
		for _, al := range listeners {
			srv := al.server
			if srv == nil {
				t.Fatalf("listener %s has nil http.Server", al.listenerType)
			}
			if srv.ReadHeaderTimeout != ingressReadHeaderTimeout {
				t.Errorf("%s ReadHeaderTimeout=%v want %v", al.listenerType, srv.ReadHeaderTimeout, ingressReadHeaderTimeout)
			}
			if srv.IdleTimeout != ingressIdleTimeout {
				t.Errorf("%s IdleTimeout=%v want %v", al.listenerType, srv.IdleTimeout, ingressIdleTimeout)
			}
			if srv.ReadTimeout != 0 || srv.WriteTimeout != 0 {
				t.Errorf("%s must not set overall ReadTimeout/WriteTimeout, got read=%v write=%v", al.listenerType, srv.ReadTimeout, srv.WriteTimeout)
			}
			if srv.HTTP2 == nil || srv.HTTP2.MaxConcurrentStreams != ingressMaxConcurrentStreams {
				t.Errorf("%s HTTP2.MaxConcurrentStreams=%+v want %d", al.listenerType, srv.HTTP2, ingressMaxConcurrentStreams)
			}
		}
	})

	t.Run("http2_settings_frame_advertises_max_concurrent_streams_100", func(t *testing.T) {
		svc, app, secSvc := setupInternalIngressService(t, nil)
		pool := insertInternalTestCert(t, app, secSvc, svc, "h2.example.com")
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		st, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
			DirectListen: []string{"127.0.0.1:0"},
		})
		if err != nil {
			t.Fatal(err)
		}
		addr := st.Listeners[0].BoundAddr

		conn, err := tls.Dial("tcp", addr, &tls.Config{
			ServerName: "h2.example.com",
			RootCAs:    pool,
			NextProtos: []string{"h2"},
		})
		if err != nil {
			t.Fatalf("h2 tls dial: %v", err)
		}
		defer conn.Close()
		if proto := conn.ConnectionState().NegotiatedProtocol; proto != "h2" {
			t.Fatalf("expected negotiated protocol h2, got %q", proto)
		}

		// 发送 HTTP/2 客户端序言与空 SETTINGS 帧，读取服务端首个非 ACK SETTINGS 帧并核对 MAX_CONCURRENT_STREAMS=100。
		const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
		emptySettings := []byte{0, 0, 0, 0x04, 0x00, 0, 0, 0, 0}
		if _, err := conn.Write(append([]byte(h2Preface), emptySettings...)); err != nil {
			t.Fatalf("write h2 preface: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))

		var foundMaxStreams bool
		var gotMaxStreams uint32
		for frameIdx := 0; frameIdx < 4 && !foundMaxStreams; frameIdx++ {
			hdr := make([]byte, 9)
			if _, err := io.ReadFull(conn, hdr); err != nil {
				t.Fatalf("read h2 frame header %d: %v", frameIdx, err)
			}
			length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
			frameType := hdr[3]
			flags := hdr[4]
			payload := make([]byte, length)
			if length > 0 {
				if _, err := io.ReadFull(conn, payload); err != nil {
					t.Fatalf("read h2 frame payload %d: %v", frameIdx, err)
				}
			}
			if frameType == 0x04 && (flags&0x01) == 0 {
				for i := 0; i+6 <= len(payload); i += 6 {
					id := binary.BigEndian.Uint16(payload[i : i+2])
					val := binary.BigEndian.Uint32(payload[i+2 : i+6])
					if id == 0x03 {
						foundMaxStreams = true
						gotMaxStreams = val
					}
				}
			}
		}
		if !foundMaxStreams || gotMaxStreams != ingressMaxConcurrentStreams {
			t.Fatalf("HTTP/2 SETTINGS MAX_CONCURRENT_STREAMS = (%v, %d), want (true, %d)", foundMaxStreams, gotMaxStreams, ingressMaxConcurrentStreams)
		}
	})

	t.Run("global_limit_full_with_idle_connections_evicts_earliest_idle_for_new_connection", func(t *testing.T) {
		svc, app, secSvc := setupInternalIngressService(t, nil)
		svc.maxConnectionsOverride = 2
		svc.maxConnsPerSourceOverride = 10
		pool := insertInternalTestCert(t, app, secSvc, svc, "evict.example.com")

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		defer upstream.Close()
		if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
			Hostname: "evict.example.com",
			Upstream: upstream.URL,
			Access:   AccessPublic,
		}); err != nil {
			t.Fatal(err)
		}
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		st, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
			DirectListen: []string{"127.0.0.1:0"},
		})
		if err != nil {
			t.Fatal(err)
		}
		addr := st.Listeners[0].BoundAddr

		doH1Req := func(conn *tls.Conn, br *bufio.Reader) error {
			if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: evict.example.com\r\n\r\n"); err != nil {
				return err
			}
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("unexpected status %d", resp.StatusCode)
			}
			return nil
		}

		tlsCfg := &tls.Config{ServerName: "evict.example.com", RootCAs: pool, NextProtos: []string{"http/1.1"}}
		c1, err := tls.Dial("tcp", addr, tlsCfg)
		if err != nil {
			t.Fatalf("dial c1: %v", err)
		}
		defer c1.Close()
		br1 := bufio.NewReader(c1)
		if err := doH1Req(c1, br1); err != nil {
			t.Fatalf("c1 first req: %v", err)
		}
		// 确定性等待 c1 已登记进入 StateIdle，确保其位于 idleList 队头（严格早于 c2）
		waitForListenerState(t, svc, "c1 idle (active=1, idle=1)", func(lim *connLimiter) bool {
			return lim.activeTotal == 1 && lim.idleList.Len() == 1
		})

		c2, err := tls.Dial("tcp", addr, tlsCfg)
		if err != nil {
			t.Fatalf("dial c2: %v", err)
		}
		defer c2.Close()
		br2 := bufio.NewReader(c2)
		if err := doH1Req(c2, br2); err != nil {
			t.Fatalf("c2 first req: %v", err)
		}
		waitForListenerState(t, svc, "c1+c2 idle (active=2, idle=2)", func(lim *connLimiter) bool {
			return lim.activeTotal == 2 && lim.idleList.Len() == 2
		})

		// 全局名额已满（2/2）且 c1/c2 均为空闲保持连接：c3 必须在 2 秒期限内淘汰最早进入空闲的 c1 并成功获得 200，
		// 同时 c2 保持存活；若去掉 ConnState 驱逐，c3 会卡在 2 秒超时失败而非苦等 120 秒 IdleTimeout。
		c3, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, tlsCfg)
		if err != nil {
			t.Fatalf("dial c3 within 2s deadline: %v", err)
		}
		defer c3.Close()
		_ = c3.SetDeadline(time.Now().Add(2 * time.Second))
		br3 := bufio.NewReader(c3)
		if err := doH1Req(c3, br3); err != nil {
			t.Fatalf("c3 should succeed within 2s by evicting earliest idle conn c1: %v", err)
		}
		_ = c3.SetDeadline(time.Time{})

		// c1 应已被服务端关闭（必须观察到真实关闭/EOF，绝不能把读超时当作已关闭）
		_ = c1.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, c1ReadErr := br1.ReadByte()
		if c1ReadErr == nil {
			t.Fatal("expected earliest idle connection c1 to be closed upon eviction")
		}
		if ne, ok := c1ReadErr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("expected earliest idle connection c1 to be closed upon eviction, got read timeout: %v", c1ReadErr)
		}
		// c2 仍保持可用
		if err := doH1Req(c2, br2); err != nil {
			t.Fatalf("newer idle connection c2 must stay alive after c1 eviction: %v", err)
		}
	})

	t.Run("max_connections_queues_excess_when_active_connections_occupy_all_slots", func(t *testing.T) {
		svc, app, secSvc := setupInternalIngressService(t, nil)
		svc.maxConnectionsOverride = 2
		svc.maxConnsPerSourceOverride = 10
		pool := insertInternalTestCert(t, app, secSvc, svc, "cap.example.com")

		releaseActive := make(chan struct{})
		var activeEntered atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/hold" {
				activeEntered.Add(1)
				select {
				case <-releaseActive:
				case <-r.Context().Done():
					return
				}
			}
			_, _ = w.Write([]byte("ok"))
		}))
		defer upstream.Close()
		if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
			Hostname: "cap.example.com",
			Upstream: upstream.URL,
			Access:   AccessPublic,
		}); err != nil {
			t.Fatal(err)
		}
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		st, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
			DirectListen: []string{"127.0.0.1:0"},
		})
		if err != nil {
			t.Fatal(err)
		}
		addr := st.Listeners[0].BoundAddr

		tlsCfg := &tls.Config{ServerName: "cap.example.com", RootCAs: pool, NextProtos: []string{"http/1.1"}}
		holdClient := func(path string) (chan error, func()) {
			c, err := tls.Dial("tcp", addr, tlsCfg)
			if err != nil {
				t.Fatalf("dial %s: %v", path, err)
			}
			done := make(chan error, 1)
			go func() {
				defer c.Close()
				if _, wErr := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: cap.example.com\r\nConnection: close\r\n\r\n", path); wErr != nil {
					done <- wErr
					return
				}
				resp, rErr := http.ReadResponse(bufio.NewReader(c), nil)
				if rErr != nil {
					done <- rErr
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					done <- fmt.Errorf("status=%d", resp.StatusCode)
					return
				}
				done <- nil
			}()
			return done, func() { _ = c.Close() }
		}

		c1Done, closeC1 := holdClient("/hold")
		defer closeC1()
		c2Done, closeC2 := holdClient("/hold")
		defer closeC2()

		deadline := time.Now().Add(2 * time.Second)
		for activeEntered.Load() < 2 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if activeEntered.Load() < 2 {
			t.Fatalf("expected 2 active in-flight requests, got %d", activeEntered.Load())
		}

		// 两条连接均处于活跃请求中（无空闲连接可腾退），第 3 条连接必须排队等待空槽。
		c3Done := make(chan error, 1)
		go func() {
			c3, dErr := tls.Dial("tcp", addr, tlsCfg)
			if dErr != nil {
				c3Done <- dErr
				return
			}
			defer c3.Close()
			if _, wErr := fmt.Fprintf(c3, "GET /fast HTTP/1.1\r\nHost: cap.example.com\r\nConnection: close\r\n\r\n"); wErr != nil {
				c3Done <- wErr
				return
			}
			resp, rErr := http.ReadResponse(bufio.NewReader(c3), nil)
			if rErr != nil {
				c3Done <- rErr
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				c3Done <- fmt.Errorf("status=%d", resp.StatusCode)
				return
			}
			c3Done <- nil
		}()

		select {
		case err := <-c3Done:
			t.Fatalf("expected 3rd connection to wait while 2 active connections hold all slots, finished early: %v", err)
		case <-time.After(120 * time.Millisecond):
		}

		// 释放活跃请求后，c1/c2 正常完成且 c3 立刻获得名额并返回 200。
		close(releaseActive)
		for name, ch := range map[string]chan error{"c1": c1Done, "c2": c2Done, "c3": c3Done} {
			select {
			case err := <-ch:
				if err != nil {
					t.Fatalf("%s failed: %v", name, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("%s did not complete after releasing active slots", name)
			}
		}
	})

	t.Run("direct_per_source_limit_blocks_excess_from_same_ip_while_other_source_succeeds", func(t *testing.T) {
		svc, app, secSvc := setupInternalIngressService(t, nil)
		svc.maxConnectionsOverride = 10
		svc.maxConnsPerSourceOverride = 2
		pool := insertInternalTestCert(t, app, secSvc, svc, "src.example.com")

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		defer upstream.Close()
		if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
			Hostname: "src.example.com",
			Upstream: upstream.URL,
			Access:   AccessPublic,
		}); err != nil {
			t.Fatal(err)
		}
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		st, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
			DirectListen: []string{"127.0.0.1:0"},
		})
		if err != nil {
			t.Fatal(err)
		}
		addr := st.Listeners[0].BoundAddr
		tlsCfg := &tls.Config{ServerName: "src.example.com", RootCAs: pool, NextProtos: []string{"http/1.1"}}

		dialFrom := func(localIP string) (*tls.Conn, error) {
			d := &net.Dialer{
				LocalAddr: &net.TCPAddr{IP: net.ParseIP(localIP)},
				Timeout:   2 * time.Second,
			}
			raw, err := d.Dial("tcp", addr)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(raw, tlsCfg)
			_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
			if err := tc.Handshake(); err != nil {
				_ = raw.Close()
				return nil, err
			}
			_ = tc.SetDeadline(time.Time{})
			return tc, nil
		}
		sendReq := func(tc *tls.Conn) error {
			if _, err := fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: src.example.com\r\n\r\n"); err != nil {
				return err
			}
			resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
			if err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("status=%d", resp.StatusCode)
			}
			return nil
		}

		// 来源 127.0.0.1 占满单来源上限（2）
		c1, err := dialFrom("127.0.0.1")
		if err != nil {
			t.Fatalf("127.0.0.1 conn 1: %v", err)
		}
		defer c1.Close()
		if err := sendReq(c1); err != nil {
			t.Fatalf("c1 req: %v", err)
		}
		c2, err := dialFrom("127.0.0.1")
		if err != nil {
			t.Fatalf("127.0.0.1 conn 2: %v", err)
		}
		defer c2.Close()
		if err := sendReq(c2); err != nil {
			t.Fatalf("c2 req: %v", err)
		}

		// 来源 127.0.0.1 第 3 条连接应被拒绝关闭
		if c3, err := dialFrom("127.0.0.1"); err == nil {
			reqErr := sendReq(c3)
			_ = c3.Close()
			if reqErr == nil {
				t.Fatal("expected 3rd connection from 127.0.0.1 to be rejected by per-source limit")
			}
		}

		// 另一来源 127.0.0.2 不受影响，仍可正常连接并得到 200
		other, err := dialFrom("127.0.0.2")
		if err != nil {
			t.Fatalf("other source 127.0.0.2 must still connect when 127.0.0.1 hits per-source limit: %v", err)
		}
		defer other.Close()
		if err := sendReq(other); err != nil {
			t.Fatalf("other source 127.0.0.2 request failed: %v", err)
		}
	})

	t.Run("frp_per_source_limit_counts_by_proxy_header_source_ip_and_ipv6_64", func(t *testing.T) {
		svc, app, secSvc := setupInternalIngressService(t, nil)
		svc.maxConnectionsOverride = 16
		svc.maxConnsPerSourceOverride = 2
		pool := insertInternalTestCert(t, app, secSvc, svc, "frp.example.com")

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("frp-ok"))
		}))
		defer upstream.Close()
		if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
			Hostname: "frp.example.com",
			Upstream: upstream.URL,
			Access:   AccessPublic,
		}); err != nil {
			t.Fatal(err)
		}
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		st, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
			FRPListen: "127.0.0.1:0",
		})
		if err != nil {
			t.Fatal(err)
		}
		addr := st.Listeners[0].BoundAddr
		_, portStr, _ := net.SplitHostPort(addr)
		var dstPort int
		_, _ = fmt.Sscanf(portStr, "%d", &dstPort)
		tlsCfg := &tls.Config{ServerName: "frp.example.com", RootCAs: pool, NextProtos: []string{"http/1.1"}}

		dialFRP := func(proxySrcIP string) (*tls.Conn, error) {
			raw, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			ip := net.ParseIP(proxySrcIP)
			tp := proxyproto.TCPv4
			dstIP := net.ParseIP("127.0.0.1")
			if ip.To4() == nil {
				tp = proxyproto.TCPv6
				dstIP = net.ParseIP("::1")
			}
			hdr := &proxyproto.Header{
				Version:           2,
				Command:           proxyproto.PROXY,
				TransportProtocol: tp,
				SourceAddr:        &net.TCPAddr{IP: ip, Port: 50000},
				DestinationAddr:   &net.TCPAddr{IP: dstIP, Port: dstPort},
			}
			if _, err := hdr.WriteTo(raw); err != nil {
				_ = raw.Close()
				return nil, err
			}
			tc := tls.Client(raw, tlsCfg)
			_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
			if err := tc.Handshake(); err != nil {
				_ = raw.Close()
				return nil, err
			}
			_ = tc.SetDeadline(time.Time{})
			return tc, nil
		}
		sendReq := func(tc *tls.Conn) error {
			if _, err := fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: frp.example.com\r\n\r\n"); err != nil {
				return err
			}
			resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
			if err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("status=%d", resp.StatusCode)
			}
			return nil
		}

		// 所有 TCP 连接都来自 127.0.0.1，但按 PROXY 头中的源地址分别计数：
		// 198.51.100.10 占满 2 条连接，第 3 条被拒；198.51.100.20 仍可正常连接。
		a1, err := dialFRP("198.51.100.10")
		if err != nil {
			t.Fatalf("frp A1: %v", err)
		}
		defer a1.Close()
		if err := sendReq(a1); err != nil {
			t.Fatal(err)
		}
		a2, err := dialFRP("198.51.100.10")
		if err != nil {
			t.Fatalf("frp A2: %v", err)
		}
		defer a2.Close()
		if err := sendReq(a2); err != nil {
			t.Fatal(err)
		}
		if a3, err := dialFRP("198.51.100.10"); err == nil {
			rErr := sendReq(a3)
			_ = a3.Close()
			if rErr == nil {
				t.Fatal("expected 3rd frp connection from PROXY source 198.51.100.10 to be rejected")
			}
		}

		b1, err := dialFRP("198.51.100.20")
		if err != nil {
			t.Fatalf("frp other PROXY source 198.51.100.20 must succeed: %v", err)
		}
		defer b1.Close()
		if err := sendReq(b1); err != nil {
			t.Fatalf("frp other-source req: %v", err)
		}

		// IPv6 按 /64 聚合：2001:db8:abcd::1 与 ::2 共享同一 /64 桶，::3 被拒；另一 /64（2001:db8:beef::1）放行。
		v6a, err := dialFRP("2001:db8:abcd::1")
		if err != nil {
			t.Fatalf("frp v6a: %v", err)
		}
		defer v6a.Close()
		if err := sendReq(v6a); err != nil {
			t.Fatal(err)
		}
		v6b, err := dialFRP("2001:db8:abcd::2")
		if err != nil {
			t.Fatalf("frp v6b: %v", err)
		}
		defer v6b.Close()
		if err := sendReq(v6b); err != nil {
			t.Fatal(err)
		}
		if v6c, err := dialFRP("2001:db8:abcd::3"); err == nil {
			rErr := sendReq(v6c)
			_ = v6c.Close()
			if rErr == nil {
				t.Fatal("expected 3rd frp connection in same IPv6 /64 (2001:db8:abcd::/64) to be rejected")
			}
		}
		v6other, err := dialFRP("2001:db8:beef::1")
		if err != nil {
			t.Fatalf("frp other IPv6 /64 must succeed: %v", err)
		}
		defer v6other.Close()
		if err := sendReq(v6other); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("slow_request_header_closed_after_read_header_timeout", func(t *testing.T) {
		svc, app, secSvc := setupInternalIngressService(t, nil)
		svc.readHeaderTimeoutOverride = 120 * time.Millisecond
		pool := insertInternalTestCert(t, app, secSvc, svc, "slow.example.com")

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		defer upstream.Close()
		if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
			Hostname: "slow.example.com",
			Upstream: upstream.URL,
			Access:   AccessPublic,
		}); err != nil {
			t.Fatal(err)
		}
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		st, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", Settings{
			DirectListen: []string{"127.0.0.1:0"},
		})
		if err != nil {
			t.Fatal(err)
		}
		addr := st.Listeners[0].BoundAddr

		conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: "slow.example.com", RootCAs: pool})
		if err != nil {
			t.Fatalf("dial slow header test: %v", err)
		}
		defer conn.Close()

		// 只发送不完整的 HTTP 请求头，不发终止空行。
		if _, err := fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: slow.example.com\r\n"); err != nil {
			t.Fatalf("write partial headers: %v", err)
		}

		_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		buf := make([]byte, 64)
		_, readErr := conn.Read(buf)
		if readErr == nil {
			t.Fatal("expected server to close connection after slow request header timeout")
		}
		if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("client read timed out before server closed slow-header connection: %v", readErr)
		}
	})
}

type controllableIdleConn struct {
	net.Conn
	slot       *connSlot
	closeCalls atomic.Int32
	closedCh   chan struct{}
	closeOnce  sync.Once
	closeErr   error
}

func newControllableIdleConn(slot *connSlot, closeErr error) *controllableIdleConn {
	return &controllableIdleConn{
		slot:     slot,
		closedCh: make(chan struct{}),
		closeErr: closeErr,
	}
}

func (c *controllableIdleConn) connSlot() *connSlot { return c.slot }

func (c *controllableIdleConn) SetDeadline(time.Time) error { return nil }

func (c *controllableIdleConn) Close() error {
	c.closeCalls.Add(1)
	c.closeOnce.Do(func() { close(c.closedCh) })
	return c.closeErr
}

type pausedCloseIdleConn struct {
	*controllableIdleConn
	pauseCh <-chan struct{}
}

func (c *pausedCloseIdleConn) Close() error {
	err := c.controllableIdleConn.Close()
	if c.pauseCh != nil {
		<-c.pauseCh
	}
	return err
}

type fakeTLSWrapperConn struct {
	net.Conn
	inner net.Conn
}

func (w *fakeTLSWrapperConn) NetConn() net.Conn { return w.inner }

func (w *fakeTLSWrapperConn) SetDeadline(t time.Time) error { return w.Conn.SetDeadline(t) }

func (w *fakeTLSWrapperConn) Close() error { return w.Conn.Close() }

func TestConnLimiterEvictsOnlyRequiredSlotWhenCloseAndReleaseAreSeparated(t *testing.T) {
	t.Parallel()
	t.Run("delayed_release_evicts_only_c1_and_preserves_c2", func(t *testing.T) {
		lim := newConnLimiter(2, 10)
		defer lim.close()
		k1 := connSourceKeys{primary: "192.0.2.1"}
		k2 := connSourceKeys{primary: "192.0.2.2"}
		k3 := connSourceKeys{primary: "192.0.2.3"}

		s1, ok, err := lim.acquireGlobalWithSource(k1, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire c1: ok=%v err=%v", ok, err)
		}
		s2, ok, err := lim.acquireGlobalWithSource(k2, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire c2: ok=%v err=%v", ok, err)
		}

		// 模拟并发 tls.Conn.Close() 返回 net.ErrClosed 时，c1.Close() 立即返回但底层名额尚未归还。
		c1 := newControllableIdleConn(s1, net.ErrClosed)
		c2 := newControllableIdleConn(s2, nil)
		lim.onConnState(c1, http.StateIdle)
		lim.onConnState(c2, http.StateIdle)

		enteredWait := make(chan struct{})
		var waitOnce sync.Once
		lim.mu.Lock()
		lim.beforeWaitSelect = func() {
			waitOnce.Do(func() { close(enteredWait) })
		}
		lim.mu.Unlock()

		type res struct {
			slot *connSlot
			ok   bool
			err  error
		}
		doneCh := make(chan res, 1)
		go func() {
			slot, ok, err := lim.acquireGlobalWithSource(k3, nil, time.Now().Add(2*time.Second))
			doneCh <- res{slot: slot, ok: ok, err: err}
		}()

		select {
		case <-c1.closedCh:
		case r := <-doneCh:
			t.Fatalf("c3 returned unexpectedly before c1 close: %+v", r)
		case <-time.After(time.Second):
			t.Fatal("expected c1 to be closed during eviction")
		}
		select {
		case <-enteredWait:
		case r := <-doneCh:
			t.Fatalf("c3 returned unexpectedly before entering wait: %+v", r)
		case <-time.After(time.Second):
			t.Fatal("expected c3 to wait for c1 slot release rather than evicting c2")
		}

		if got := c1.closeCalls.Load(); got != 1 {
			t.Fatalf("expected c1 Close called once, got %d", got)
		}
		if got := c2.closeCalls.Load(); got != 0 {
			t.Fatalf("newer idle conn c2 must not be evicted while c1 release is pending (closeCalls=%d)", got)
		}
		lim.mu.Lock()
		_, c2StillIdle := lim.idleMap[c2]
		lim.mu.Unlock()
		if !c2StillIdle {
			t.Fatal("expected c2 to remain registered in idleMap while c1 release is pending")
		}

		// 延迟归还 c1 名额后，c3 应立即准入且 c2 始终保持存活。
		lim.releaseGlobal(s1, k1)
		select {
		case r := <-doneCh:
			if !r.ok || r.err != nil || r.slot == nil {
				t.Fatalf("expected c3 to acquire slot after c1 release, got %+v", r)
			}
			lim.releaseGlobal(r.slot, k3)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for c3 admission after c1 release")
		}
		if got := c2.closeCalls.Load(); got != 0 {
			t.Fatalf("newer idle conn c2 must remain alive after c3 admission (closeCalls=%d)", got)
		}
		lim.releaseGlobal(s2, k2)
	})

	t.Run("unrelated_release_and_reacquire_does_not_allow_evicting_c2", func(t *testing.T) {
		lim := newConnLimiter(3, 10)
		defer lim.close()
		k1 := connSourceKeys{primary: "192.0.2.31"}
		k2 := connSourceKeys{primary: "192.0.2.32"}
		kX := connSourceKeys{primary: "192.0.2.33"}
		k3 := connSourceKeys{primary: "192.0.2.34"}
		k4 := connSourceKeys{primary: "192.0.2.35"}

		s1, ok, err := lim.acquireGlobalWithSource(k1, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire c1: ok=%v err=%v", ok, err)
		}
		s2, ok, err := lim.acquireGlobalWithSource(k2, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire c2: ok=%v err=%v", ok, err)
		}
		sX, ok, err := lim.acquireGlobalWithSource(kX, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire cX: ok=%v err=%v", ok, err)
		}

		c1 := newControllableIdleConn(s1, net.ErrClosed)
		c2 := newControllableIdleConn(s2, nil)
		lim.onConnState(c1, http.StateIdle)
		lim.onConnState(c2, http.StateIdle)

		firstWait := make(chan struct{})
		resumeFirstWait := make(chan struct{})
		var resumeFirstOnce sync.Once
		unblockFirstWait := func() { resumeFirstOnce.Do(func() { close(resumeFirstWait) }) }
		secondWait := make(chan struct{})
		var waitCalls atomic.Int32
		lim.mu.Lock()
		lim.beforeWaitSelect = func() {
			switch waitCalls.Add(1) {
			case 1:
				close(firstWait)
				<-resumeFirstWait
			case 2:
				close(secondWait)
			}
		}
		lim.mu.Unlock()

		type res struct {
			slot *connSlot
			ok   bool
			err  error
		}
		doneCh := make(chan res, 1)
		drained := false
		defer func() {
			unblockFirstWait()
			lim.close()
			if !drained {
				<-doneCh
			}
		}()
		go func() {
			slot, ok, err := lim.acquireGlobalWithSource(k3, nil, time.Now().Add(2*time.Second))
			doneCh <- res{slot: slot, ok: ok, err: err}
		}()

		select {
		case <-firstWait:
		case r := <-doneCh:
			drained = true
			t.Fatalf("c3 returned unexpectedly before first wait: %+v", r)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for c3 to enter first wait")
		}

		// c1 名额仍未归还；一条无关连接 cX 归还并立刻被 c4 占用，同时唤醒了等待中的 c3。
		// 放行 c3 后，c3 必须确认自己驱逐的 s1 仍未归还，不得因为其他连接归还而再次驱逐 c2。
		lim.releaseGlobal(sX, kX)
		s4, ok, err := lim.acquireGlobalWithSource(k4, nil, time.Now().Add(time.Second))
		if !ok || err != nil {
			t.Fatalf("c4 acquire unrelated freed slot: ok=%v err=%v", ok, err)
		}
		unblockFirstWait()

		select {
		case <-secondWait:
		case r := <-doneCh:
			drained = true
			t.Fatalf("c3 returned unexpectedly before re-entering wait: %+v", r)
		case <-time.After(time.Second):
			t.Fatal("expected c3 to re-enter wait without evicting c2 when unrelated slot was released and taken")
		}

		if got := c1.closeCalls.Load(); got != 1 {
			t.Fatalf("expected c1 Close called once, got %d", got)
		}
		if got := c2.closeCalls.Load(); got != 0 {
			t.Fatalf("unrelated slot release must not authorize evicting c2 while c1 is still unreleased (closeCalls=%d)", got)
		}
		lim.mu.Lock()
		_, c2StillIdle := lim.idleMap[c2]
		lim.mu.Unlock()
		if !c2StillIdle {
			t.Fatal("expected c2 to remain in idleMap after unrelated slot release")
		}

		// 最终 c1 真正归还后，c3 拿到名额且 c2 仍保持存活。
		lim.releaseGlobal(s1, k1)
		select {
		case r := <-doneCh:
			drained = true
			if !r.ok || r.err != nil || r.slot == nil {
				t.Fatalf("expected c3 to acquire slot once s1 released, got %+v", r)
			}
			lim.releaseGlobal(r.slot, k3)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for c3 after s1 release")
		}
		if got := c2.closeCalls.Load(); got != 0 {
			t.Fatalf("c2 must remain untouched after c3 acquired s1 slot (closeCalls=%d)", got)
		}
		lim.releaseGlobal(s2, k2)
		lim.releaseGlobal(s4, k4)
	})

	t.Run("slot_stolen_after_c1_release_allows_c3_to_evict_c2", func(t *testing.T) {
		lim := newConnLimiter(2, 10)
		defer lim.close()
		k1 := connSourceKeys{primary: "192.0.2.11"}
		k2 := connSourceKeys{primary: "192.0.2.12"}
		k3 := connSourceKeys{primary: "192.0.2.13"}
		k4 := connSourceKeys{primary: "192.0.2.14"}

		s1, ok, err := lim.acquireGlobalWithSource(k1, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire c1: ok=%v err=%v", ok, err)
		}
		s2, ok, err := lim.acquireGlobalWithSource(k2, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire c2: ok=%v err=%v", ok, err)
		}
		c1 := newControllableIdleConn(s1, net.ErrClosed)
		c2 := newControllableIdleConn(s2, nil)
		lim.onConnState(c1, http.StateIdle)
		lim.onConnState(c2, http.StateIdle)

		enteredWait := make(chan struct{})
		releaseC3Wake := make(chan struct{})
		var releaseC3Once sync.Once
		unblockC3 := func() { releaseC3Once.Do(func() { close(releaseC3Wake) }) }
		var waitCalls atomic.Int32
		lim.mu.Lock()
		lim.beforeWaitSelect = func() {
			if waitCalls.Add(1) == 1 {
				close(enteredWait)
				<-releaseC3Wake
			}
		}
		lim.mu.Unlock()

		type res struct {
			slot *connSlot
			err  error
		}
		doneCh := make(chan res, 1)
		drained := false
		defer func() {
			unblockC3()
			lim.close()
			if !drained {
				<-doneCh
			}
		}()
		go func() {
			slot, ok, err := lim.acquireGlobalWithSource(k3, nil, time.Now().Add(2*time.Second))
			if err != nil {
				doneCh <- res{err: err}
				return
			}
			if !ok {
				doneCh <- res{err: fmt.Errorf("unexpected source rejection")}
				return
			}
			doneCh <- res{slot: slot}
		}()

		select {
		case <-enteredWait:
		case r := <-doneCh:
			drained = true
			t.Fatalf("c3 returned unexpectedly before entering wait barrier: %+v", r)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for c3 to enter wait barrier")
		}

		// c1 归还名额后立刻被新到达的 c4 抢占，随后才放行 c3：c3 观测到自身驱逐的 s1 已归还，转而驱逐 c2 避免死等。
		lim.releaseGlobal(s1, k1)
		s4, ok, err := lim.acquireGlobalWithSource(k4, nil, time.Now().Add(time.Second))
		if !ok || err != nil {
			t.Fatalf("c4 steal slot: ok=%v err=%v", ok, err)
		}
		unblockC3()

		select {
		case <-c2.closedCh:
		case r := <-doneCh:
			drained = true
			t.Fatalf("c3 returned unexpectedly before c2 eviction: %+v", r)
		case <-time.After(time.Second):
			t.Fatal("expected c3 to evict c2 after c4 stole c1 slot")
		}
		lim.releaseGlobal(s2, k2)
		select {
		case r := <-doneCh:
			drained = true
			if r.err != nil || r.slot == nil {
				t.Fatalf("c3 acquire after c2 eviction: %+v", r)
			}
			lim.releaseGlobal(r.slot, k3)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for c3 after c2 release")
		}
		lim.releaseGlobal(s4, k4)
	})

	t.Run("release_atomically_purges_idle_entry_and_blocks_late_idle_registration", func(t *testing.T) {
		lim := newConnLimiter(2, 10)
		defer lim.close()
		k1 := connSourceKeys{primary: "192.0.2.21"}
		k2 := connSourceKeys{primary: "192.0.2.22"}
		k3 := connSourceKeys{primary: "192.0.2.23"}
		k4 := connSourceKeys{primary: "192.0.2.24"}

		s1, ok, err := lim.acquireGlobalWithSource(k1, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire c1: ok=%v err=%v", ok, err)
		}
		s2, ok, err := lim.acquireGlobalWithSource(k2, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire c2: ok=%v err=%v", ok, err)
		}
		inner1 := newControllableIdleConn(s1, net.ErrClosed)
		wrapped1 := &fakeTLSWrapperConn{Conn: inner1, inner: inner1}
		c2 := newControllableIdleConn(s2, nil)
		lim.onConnState(wrapped1, http.StateIdle)
		lim.onConnState(c2, http.StateIdle)

		// c1 底层名额归还时，即使 http.Server 尚未回调 onConnState(StateClosed)，
		// releaseGlobal 也必须在同一临界区内将其从 idleList/idleMap 移除并标记 s1.released=true；
		// 随后的迟到 StateIdle 回调也不得把已归还连接重新放回空闲队列。
		lim.releaseGlobal(s1, k1)
		lim.mu.Lock()
		_, wrapped1StillIdle := lim.idleMap[wrapped1]
		lim.mu.Unlock()
		if wrapped1StillIdle {
			t.Fatal("expected releaseGlobal to atomically purge wrapped1 from idleMap")
		}
		lim.onConnState(wrapped1, http.StateIdle)
		lim.mu.Lock()
		_, wrapped1Readded := lim.idleMap[wrapped1]
		lim.mu.Unlock()
		if wrapped1Readded {
			t.Fatal("late StateIdle for released slot must not re-add wrapped1 to idleMap")
		}

		s4, ok, err := lim.acquireGlobalWithSource(k4, nil, time.Now().Add(time.Second))
		if !ok || err != nil {
			t.Fatalf("c4 acquire after c1 release: ok=%v err=%v", ok, err)
		}

		type res struct {
			slot *connSlot
			err  error
		}
		doneCh := make(chan res, 1)
		go func() {
			slot, ok, err := lim.acquireGlobalWithSource(k3, nil, time.Now().Add(2*time.Second))
			if err != nil {
				doneCh <- res{err: err}
				return
			}
			if !ok {
				doneCh <- res{err: fmt.Errorf("unexpected source rejection")}
				return
			}
			doneCh <- res{slot: slot}
		}()

		// c3 应直接驱逐真正存活的 c2，既不卡死也不重复关闭已释放的 wrapped1。
		select {
		case <-c2.closedCh:
		case r := <-doneCh:
			t.Fatalf("c3 returned unexpectedly before c2 eviction: %+v", r)
		case <-time.After(time.Second):
			t.Fatal("expected c3 to directly evict live c2 without stalling on released c1")
		}
		if got := inner1.closeCalls.Load(); got != 0 {
			t.Fatalf("released wrapped1 should not be closed again during eviction, got closeCalls=%d", got)
		}
		lim.releaseGlobal(s2, k2)
		select {
		case r := <-doneCh:
			if r.err != nil || r.slot == nil {
				t.Fatalf("c3 acquire after c2 release: %+v", r)
			}
			lim.releaseGlobal(r.slot, k3)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for c3 after c2 release")
		}
		lim.releaseGlobal(s4, k4)
	})

	t.Run("blocked_evictor_does_not_swallow_idle_wakeup_for_subsequent_waiter", func(t *testing.T) {
		lim := newConnLimiter(2, 10)
		defer lim.close()
		k1 := connSourceKeys{primary: "192.0.2.41"}
		k2 := connSourceKeys{primary: "192.0.2.42"}
		k3 := connSourceKeys{primary: "192.0.2.43"}
		k4 := connSourceKeys{primary: "192.0.2.44"}

		s1, ok, err := lim.acquireGlobalWithSource(k1, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire c1: ok=%v err=%v", ok, err)
		}
		s2, ok, err := lim.acquireGlobalWithSource(k2, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire c2: ok=%v err=%v", ok, err)
		}
		// 初始仅 c1 处于空闲，c2 仍为活跃连接。
		c1 := newControllableIdleConn(s1, net.ErrClosed)
		c2 := newControllableIdleConn(s2, nil)
		lim.onConnState(c1, http.StateIdle)

		type res struct {
			slot *connSlot
			ok   bool
			err  error
		}
		w1Done := make(chan res, 1)
		w2Done := make(chan res, 1)
		w1Drained, w2Drained, w2Started := false, false, false
		defer func() {
			lim.close()
			if !w1Drained {
				<-w1Done
			}
			if w2Started && !w2Drained {
				<-w2Done
			}
		}()
		go func() {
			slot, ok, err := lim.acquireGlobalWithSource(k3, nil, time.Now().Add(2*time.Second))
			w1Done <- res{slot: slot, ok: ok, err: err}
		}()

		select {
		case <-c1.closedCh:
		case r := <-w1Done:
			w1Drained = true
			t.Fatalf("W1 returned unexpectedly before c1 close: %+v", r)
		case <-time.After(time.Second):
			t.Fatal("expected W1 to close c1")
		}
		waitForConnLimiterState(t, lim, "W1 queued waiting for s1", func(l *connLimiter) bool {
			return l.waitQueue.Len() == 1 && s1.evictorCount == 1 && s1.evictorElem != nil && s1.evictorElem.Value.(*connWaiter).evicted == s1
		})

		// W2 排在 W1 之后（无可用空闲连接，且尚未驱逐任何连接）。
		w2Started = true
		go func() {
			slot, ok, err := lim.acquireGlobalWithSource(k4, nil, time.Now().Add(2*time.Second))
			w2Done <- res{slot: slot, ok: ok, err: err}
		}()
		waitForConnLimiterState(t, lim, "W1 and W2 both queued", func(l *connLimiter) bool {
			return l.waitQueue.Len() == 2
		})

		// 此时 c2 进入 StateIdle：W1 仍在等自己的 s1，不具备再次驱逐资格；
		// onConnState 必须跳过 W1 直接唤醒 W2，由 W2 立即驱逐 c2 而不被 W1 吞掉唤醒。
		lim.onConnState(c2, http.StateIdle)

		select {
		case <-c2.closedCh:
		case r := <-w1Done:
			w1Drained = true
			t.Fatalf("W1 returned unexpectedly while s1 unreleased: %+v", r)
		case r := <-w2Done:
			w2Drained = true
			t.Fatalf("W2 returned unexpectedly before c2 eviction: %+v", r)
		case <-time.After(time.Second):
			t.Fatal("W2 starved: blocked evictor W1 swallowed StateIdle wakeup for c2")
		}

		// 确认第二个等待者已返回准入循环并在 lim.mu 下登记等待 s2 后再归还 s2，以确定性检验定向唤醒（而非在入队前触发合法的 FIFO 回退唤醒首位等待者）。
		waitForConnLimiterState(t, lim, "W2 queued waiting for s2", func(l *connLimiter) bool {
			return s2.evictorCount == 1 && s2.evictorElem != nil && s2.evictorElem.Value.(*connWaiter).evicted == s2
		})

		// 释放 c2 名额：signalSlotLocked 通过 s2.evictorElem O(1) 定向唤醒 W2，而 W1 仍在等待 s1。
		lim.releaseGlobal(s2, k2)
		var sW2 *connSlot
		select {
		case r := <-w2Done:
			w2Drained = true
			if !r.ok || r.err != nil || r.slot == nil {
				t.Fatalf("expected W2 to acquire slot after c2 release, got %+v", r)
			}
			sW2 = r.slot
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for W2 admission after s2 release")
		}

		// 最后释放 c1 名额：W1 获得名额且整个账本（含 evictorCount/evictorElem）回归干净。
		lim.releaseGlobal(s1, k1)
		var sW1 *connSlot
		select {
		case r := <-w1Done:
			w1Drained = true
			if !r.ok || r.err != nil || r.slot == nil {
				t.Fatalf("expected W1 to acquire slot after s1 release, got %+v", r)
			}
			sW1 = r.slot
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for W1 admission after s1 release")
		}

		lim.mu.Lock()
		idleLen := lim.idleList.Len()
		qLen := lim.waitQueue.Len()
		active := lim.activeTotal
		s1Cnt, s2Cnt := s1.evictorCount, s2.evictorCount
		s1Elem, s2Elem := s1.evictorElem, s2.evictorElem
		lim.mu.Unlock()
		if idleLen != 0 || qLen != 0 || active != 2 || lim.waiters.Load() != 0 || s1Cnt != 0 || s2Cnt != 0 || s1Elem != nil || s2Elem != nil {
			t.Fatalf("unexpected final limiter state: idle=%d queue=%d active=%d waiters=%d s1=(%d,%v) s2=(%d,%v)",
				idleLen, qLen, active, lim.waiters.Load(), s1Cnt, s1Elem, s2Cnt, s2Elem)
		}
		if got := c1.closeCalls.Load(); got != 1 {
			t.Fatalf("expected c1 Close called once, got %d", got)
		}
		if got := c2.closeCalls.Load(); got != 1 {
			t.Fatalf("expected c2 Close called once, got %d", got)
		}
		lim.releaseGlobal(sW1, k3)
		lim.releaseGlobal(sW2, k4)
	})

	t.Run("release_s2_before_w2_enqueues_falls_back_to_fifo_without_extra_eviction", func(t *testing.T) {
		lim := newConnLimiter(2, 10)
		defer lim.close()
		k1 := connSourceKeys{primary: "192.0.2.51"}
		k2 := connSourceKeys{primary: "192.0.2.52"}
		k3 := connSourceKeys{primary: "192.0.2.53"}
		k4 := connSourceKeys{primary: "192.0.2.54"}

		s1, ok, err := lim.acquireGlobalWithSource(k1, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire c1: ok=%v err=%v", ok, err)
		}
		s2, ok, err := lim.acquireGlobalWithSource(k2, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire c2: ok=%v err=%v", ok, err)
		}
		c1 := newControllableIdleConn(s1, net.ErrClosed)
		// c2 在 Close 返回前经通道暂停，确定性模拟「s2 在 W2 尚未重新入队等待 s2 前即完成归还」的合法调度。
		c2Pause := make(chan struct{})
		var c2ResumeOnce sync.Once
		resumeC2 := func() { c2ResumeOnce.Do(func() { close(c2Pause) }) }
		c2 := &pausedCloseIdleConn{
			controllableIdleConn: newControllableIdleConn(s2, nil),
			pauseCh:              c2Pause,
		}
		lim.onConnState(c1, http.StateIdle)

		type res struct {
			slot *connSlot
			ok   bool
			err  error
		}
		w1Done := make(chan res, 1)
		w2Done := make(chan res, 1)
		w1Drained, w2Drained, w2Started := false, false, false
		defer func() {
			resumeC2()
			lim.close()
			if !w1Drained {
				<-w1Done
			}
			if w2Started && !w2Drained {
				<-w2Done
			}
		}()

		go func() {
			slot, ok, err := lim.acquireGlobalWithSource(k3, nil, time.Now().Add(2*time.Second))
			w1Done <- res{slot: slot, ok: ok, err: err}
		}()
		select {
		case <-c1.closedCh:
		case r := <-w1Done:
			w1Drained = true
			t.Fatalf("W1 returned unexpectedly before c1 close: %+v", r)
		case <-time.After(time.Second):
			t.Fatal("expected W1 to close c1")
		}
		waitForConnLimiterState(t, lim, "W1 queued waiting for s1", func(l *connLimiter) bool {
			return l.waitQueue.Len() == 1 && s1.evictorCount == 1
		})

		w2Started = true
		go func() {
			slot, ok, err := lim.acquireGlobalWithSource(k4, nil, time.Now().Add(2*time.Second))
			w2Done <- res{slot: slot, ok: ok, err: err}
		}()
		waitForConnLimiterState(t, lim, "W1 and W2 queued", func(l *connLimiter) bool {
			return l.waitQueue.Len() == 2
		})

		lim.onConnState(c2, http.StateIdle)
		select {
		case <-c2.closedCh:
		case r := <-w1Done:
			w1Drained = true
			t.Fatalf("W1 returned unexpectedly before c2 close: %+v", r)
		case r := <-w2Done:
			w2Drained = true
			t.Fatalf("W2 returned unexpectedly before c2 close: %+v", r)
		case <-time.After(time.Second):
			t.Fatal("expected W2 to start closing c2")
		}

		// W2 仍停留在 c2.Close() 内（s2.evictorCount==0），此时归还 s2 触发 O(1) FIFO 回退先唤醒 W1。
		lim.releaseGlobal(s2, k2)
		var sW1 *connSlot
		select {
		case r := <-w1Done:
			w1Drained = true
			if !r.ok || r.err != nil || r.slot == nil {
				t.Fatalf("expected FIFO fallback to admit W1 first, got %+v", r)
			}
			sW1 = r.slot
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for W1 under FIFO fallback")
		}

		// 放行 W2 并在 s1 归还后确认 W2 正常准入，且 c1/c2 各自仅关闭一次。
		resumeC2()
		lim.releaseGlobal(s1, k1)
		var sW2 *connSlot
		select {
		case r := <-w2Done:
			w2Drained = true
			if !r.ok || r.err != nil || r.slot == nil {
				t.Fatalf("expected W2 to acquire slot once s1 released, got %+v", r)
			}
			sW2 = r.slot
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for W2 after s1 release")
		}
		if got := c1.closeCalls.Load(); got != 1 {
			t.Fatalf("expected c1 Close called once, got %d", got)
		}
		if got := c2.closeCalls.Load(); got != 1 {
			t.Fatalf("expected c2 Close called once, got %d", got)
		}
		lim.releaseGlobal(sW1, k3)
		lim.releaseGlobal(sW2, k4)
	})

	t.Run("shared_slot_reenqueue_preserves_fifo_order", func(t *testing.T) {
		lim := newConnLimiter(2, 10)
		defer lim.close()
		k1 := connSourceKeys{primary: "192.0.2.61"}
		kX := connSourceKeys{primary: "192.0.2.62"}
		k3 := connSourceKeys{primary: "192.0.2.63"}
		k4 := connSourceKeys{primary: "192.0.2.64"}
		kSteal := connSourceKeys{primary: "192.0.2.65"}

		s1, ok, err := lim.acquireGlobalWithSource(k1, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire c1: ok=%v err=%v", ok, err)
		}
		sX, ok, err := lim.acquireGlobalWithSource(kX, nil, time.Time{})
		if !ok || err != nil {
			t.Fatalf("acquire cX: ok=%v err=%v", ok, err)
		}
		c1 := newControllableIdleConn(s1, net.ErrClosed)
		lim.onConnState(c1, http.StateIdle)

		firstWait := make(chan struct{})
		resumeFirst := make(chan struct{})
		var resumeOnce sync.Once
		unblockFirst := func() { resumeOnce.Do(func() { close(resumeFirst) }) }
		var waitCalls atomic.Int32
		lim.mu.Lock()
		lim.beforeWaitSelect = func() {
			if waitCalls.Add(1) == 1 {
				close(firstWait)
				<-resumeFirst
			}
		}
		lim.mu.Unlock()

		type res struct {
			slot *connSlot
			ok   bool
			err  error
		}
		w1Done := make(chan res, 1)
		w2Done := make(chan res, 1)
		w1Drained, w2Drained, w2Started := false, false, false
		defer func() {
			unblockFirst()
			lim.close()
			if !w1Drained {
				<-w1Done
			}
			if w2Started && !w2Drained {
				<-w2Done
			}
		}()

		// 1. 首位等待者驱逐 c1 并停在首次等待屏障处（队列：[first(s1)]，s1.evictorCount=1，s1.evictorElem=first）；
		//    顺序测试不设置业务准入期限（由测试侧超时与 defer lim.close() 兜底），避免短期限早于状态等待触发。
		go func() {
			slot, ok, err := lim.acquireGlobalWithSource(k3, nil, time.Time{})
			w1Done <- res{slot: slot, ok: ok, err: err}
		}()
		select {
		case <-firstWait:
		case r := <-w1Done:
			w1Drained = true
			t.Fatalf("first waiter returned unexpectedly before wait barrier: %+v", r)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for first waiter to enqueue")
		}

		// 2. 模拟 c1 在归还前重新进入空闲，由第二个等待者也选中同一未归还名额 s1 并排在其后（队列：[first(s1), second(s1)]）。
		lim.onConnState(c1, http.StateIdle)
		w2Started = true
		go func() {
			slot, ok, err := lim.acquireGlobalWithSource(k4, nil, time.Time{})
			w2Done <- res{slot: slot, ok: ok, err: err}
		}()
		waitForConnLimiterState(t, lim, "both waiters queued on shared slot s1", func(l *connLimiter) bool {
			return l.waitQueue.Len() == 2 && s1.evictorCount == 2
		})

		// 3. 无关连接 sX 归还按 FIFO 唤醒并出队首位等待者（s1.evictorElem 清空、s1.evictorCount 降为 1），
		//    名额随即被新请求占走；放行首位等待者后其重新排到队尾，队列变为 [second(s1), first(s1)]。
		lim.releaseGlobal(sX, kX)
		sSteal, ok, err := lim.acquireGlobalWithSource(kSteal, nil, time.Now().Add(time.Second))
		if !ok || err != nil {
			t.Fatalf("steal unrelated slot: ok=%v err=%v", ok, err)
		}
		unblockFirst()
		waitForConnLimiterState(t, lim, "first waiter re-enqueued behind second waiter on s1", func(l *connLimiter) bool {
			return l.waitQueue.Len() == 2 && s1.evictorCount == 2
		})

		lim.mu.Lock()
		indexedElem := s1.evictorElem
		lim.mu.Unlock()
		if indexedElem != nil {
			t.Fatal("re-enqueuing behind an earlier same-slot waiter must leave evictorElem nil to preserve FIFO scan")
		}

		// 4. 归还 s1：因队列次序为 [second, first]，必须优先唤醒更早留在队列中的第二个等待者。
		lim.releaseGlobal(s1, k1)
		var sW2 *connSlot
		select {
		case r := <-w2Done:
			w2Drained = true
			if !r.ok || r.err != nil || r.slot == nil {
				t.Fatalf("expected earlier queued second waiter to acquire s1 first, got %+v", r)
			}
			sW2 = r.slot
		case r := <-w1Done:
			w1Drained = true
			t.Fatalf("re-enqueued tail waiter jumped ahead of earlier same-slot waiter: %+v", r)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for earlier same-slot waiter after s1 release")
		}

		// 5. 再归还抢占名额：队尾重新入队的等待者随后获得名额，队列与索引彻底归零。
		lim.releaseGlobal(sSteal, kSteal)
		var sW1 *connSlot
		select {
		case r := <-w1Done:
			w1Drained = true
			if !r.ok || r.err != nil || r.slot == nil {
				t.Fatalf("expected re-enqueued waiter to acquire slot second, got %+v", r)
			}
			sW1 = r.slot
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for re-enqueued waiter after second release")
		}

		lim.mu.Lock()
		qLen, cnt, elem := lim.waitQueue.Len(), s1.evictorCount, s1.evictorElem
		lim.mu.Unlock()
		if qLen != 0 || cnt != 0 || elem != nil || lim.waiters.Load() != 0 {
			t.Fatalf("unexpected final state after shared-slot wakeup: queue=%d count=%d elem=%v waiters=%d",
				qLen, cnt, elem, lim.waiters.Load())
		}
		lim.releaseGlobal(sW1, k3)
		lim.releaseGlobal(sW2, k4)
	})
}

func waitForConnLimiterState(t *testing.T, lim *connLimiter, desc string, pred func(*connLimiter) bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		lim.mu.Lock()
		ok := pred(lim)
		lim.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	lim.mu.Lock()
	active, idle := lim.activeTotal, lim.idleList.Len()
	lim.mu.Unlock()
	t.Fatalf("timed out waiting for connLimiter state %q (active=%d idle=%d)", desc, active, idle)
}

func waitForListenerState(t *testing.T, svc *Service, desc string, pred func(*connLimiter) bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		svc.listenerMu.Lock()
		var lim *connLimiter
		if len(svc.listeners) > 0 && svc.listeners[0] != nil {
			lim = svc.listeners[0].limiter
		}
		svc.listenerMu.Unlock()
		if lim != nil {
			lim.mu.Lock()
			ok := pred(lim)
			lim.mu.Unlock()
			if ok {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for listener state %q", desc)
}
