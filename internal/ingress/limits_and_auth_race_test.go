package ingress

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/secret"
	proxyproto "github.com/pires/go-proxyproto"
)

type blockingSecretStore struct {
	inner SecretStore

	mu           sync.Mutex
	targetID     string
	overrideVal  string
	blockNext    bool
	enteredCh    chan struct{}
	releaseCh    chan struct{}
	resolveCount atomic.Int64
}

func (b *blockingSecretStore) Get(ctx context.Context, id string) (*secret.Metadata, error) {
	return b.inner.Get(ctx, id)
}

func (b *blockingSecretStore) Resolve(ctx context.Context, id string) (string, error) {
	b.mu.Lock()
	isTarget := id == b.targetID
	if !isTarget {
		b.mu.Unlock()
		return b.inner.Resolve(ctx, id)
	}
	b.resolveCount.Add(1)
	valAtEntry := b.overrideVal
	shouldBlock := b.blockNext
	if shouldBlock {
		b.blockNext = false
	}
	entered := b.enteredCh
	release := b.releaseCh
	b.mu.Unlock()

	if shouldBlock {
		close(entered)
		<-release
		// 模拟在 Resolve 阻塞期间密钥已被轮换，但本次调用仍返回进入时读到的旧值。
		return valAtEntry, nil
	}
	b.mu.Lock()
	cur := b.overrideVal
	b.mu.Unlock()
	return cur, nil
}

func (b *blockingSecretStore) setValue(val string) {
	b.mu.Lock()
	b.overrideVal = val
	b.mu.Unlock()
}

func TestBasicAuthRotationDuringResolveRejectsStaleCredentialsAndIssuesNoCookie(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc, app, secSvc := setupInternalIngressService(t, nil)

	baSec, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "ba-race-sec",
		Kind:  secret.KindBasicAuth,
		Value: "alice:old-pw",
	})
	if err != nil {
		t.Fatal(err)
	}

	enteredCh := make(chan struct{})
	releaseCh := make(chan struct{})
	store := &blockingSecretStore{
		inner:       secSvc,
		targetID:    baSec.ID,
		overrideVal: "alice:old-pw",
		blockNext:   true,
		enteredCh:   enteredCh,
		releaseCh:   releaseCh,
	}
	svc.secrets = store
	svc.verifyBasicAuthFn = func(stored, user, pass string) bool {
		return stored == user+":"+pass
	}

	pool := insertInternalTestCert(t, app, secSvc, svc, "race-auth.example.com")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("secret-body"))
	}))
	defer upstream.Close()

	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
		Hostname:          "race-auth.example.com",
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

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "race-auth.example.com", RootCAs: pool},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		},
	}
	defer client.CloseIdleConnections()

	doReq := func(userPass string) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodGet, "https://race-auth.example.com/", nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(userPass)))
		return client.Do(req)
	}

	type respResult struct {
		status  int
		cookies []*http.Cookie
		err     error
	}
	firstDone := make(chan respResult, 1)
	go func() {
		r, err := doReq("alice:old-pw")
		if err != nil {
			firstDone <- respResult{err: err}
			return
		}
		defer r.Body.Close()
		firstDone <- respResult{status: r.StatusCode, cookies: r.Cookies()}
	}()

	select {
	case <-enteredCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Resolve to block")
	}

	// 在 Resolve 阻塞期间完成凭据轮换并失效缓存。
	store.setValue("alice:new-pw")
	svc.InvalidateSecretCache()
	close(releaseCh)

	var first respResult
	select {
	case first = <-firstDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for in-flight request to finish")
	}
	if first.err != nil {
		t.Fatalf("in-flight request failed: %v", first.err)
	}
	if first.status != http.StatusUnauthorized {
		t.Fatalf("stale credentials during concurrent rotation must get 401, got %d", first.status)
	}
	for _, c := range first.cookies {
		if c.Name == basicAuthBypassCookieName {
			t.Fatalf("stale credentials must never receive bypass cookie, got %+v", c)
		}
	}

	// 旧值不得被写回 authCache：后续再用旧密码仍得 401，新密码返回 200 并签发有效 Cookie。
	rOld, err := doReq("alice:old-pw")
	if err != nil {
		t.Fatal(err)
	}
	_ = rOld.Body.Close()
	if rOld.StatusCode != http.StatusUnauthorized {
		t.Fatalf("subsequent old credential must still get 401 (stale value leaked into authCache?), got %d", rOld.StatusCode)
	}
	rNew, err := doReq("alice:new-pw")
	if err != nil {
		t.Fatal(err)
	}
	_ = rNew.Body.Close()
	if rNew.StatusCode != http.StatusOK {
		t.Fatalf("rotated new credential should succeed with 200, got %d", rNew.StatusCode)
	}
}

func TestBasicAuthCookieFallbackReverifiesAfterCacheInvalidationAndReloadRoutesKeepsCookie(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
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
	baSec, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "ba-fallback-sec",
		Kind:  secret.KindBasicAuth,
		Value: "alice:pw-v1",
	})
	if err != nil {
		t.Fatal(err)
	}

	store := &blockingSecretStore{
		inner:       secSvc,
		targetID:    baSec.ID,
		overrideVal: "alice:pw-v1",
	}
	svc.secrets = store
	svc.verifyBasicAuthFn = func(stored, user, pass string) bool {
		return stored == user+":"+pass
	}

	pool := insertInternalTestCert(t, app, secSvc, svc, "cookie-reverify.example.com")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
		Hostname:          "cookie-reverify.example.com",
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

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "cookie-reverify.example.com", RootCAs: pool},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		},
	}
	defer client.CloseIdleConnections()

	doReq := func(userPass, cookieHdr string) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodGet, "https://cookie-reverify.example.com/", nil)
		if err != nil {
			return nil, err
		}
		if userPass != "" {
			req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(userPass)))
		}
		if cookieHdr != "" {
			req.Header.Set("Cookie", cookieHdr)
		}
		return client.Do(req)
	}

	// 1. 首次合法登录获取签名 Cookie。
	r1, err := doReq("alice:pw-v1", "")
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", r1.StatusCode)
	}
	var bypassCookie *http.Cookie
	for _, c := range r1.Cookies() {
		if c.Name == basicAuthBypassCookieName {
			bypassCookie = c
			break
		}
	}
	if bypassCookie == nil {
		t.Fatal("expected bypass cookie")
	}
	cookieHdr := bypassCookie.Name + "=" + bypassCookie.Value

	// 2. 触发限流后新增一条无关路由触发 ReloadRoutes：
	//    缓存被清空，但 Cookie epoch 不变，未轮换凭据的合法 Cookie 仍能穿过限流返回 200。
	for i := 0; i < 12; i++ {
		r, err := doReq("alice:wrong-rl", "")
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
	}
	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
		Hostname: "unrelated-public.example.com",
		Upstream: upstream.URL,
		Access:   AccessPublic,
	}); err != nil {
		t.Fatal(err)
	}
	rAfterReload, err := doReq("alice:pw-v1", cookieHdr)
	if err != nil {
		t.Fatal(err)
	}
	_ = rAfterReload.Body.Close()
	if rAfterReload.StatusCode != http.StatusOK {
		t.Fatalf("unrelated route reload must not invalidate valid basic_auth cookie, got %d", rAfterReload.StatusCode)
	}

	// 3. 推进时间让验证缓存过期（仍在 12h Cookie 有效期内），并在密钥库中轮换密码（不调用 InvalidateSecretCache），
	//    强制进入 Cookie 路径的凭据复核分支：必须回查密钥库并返回 401。
	advance(basicAuthVerifiedCacheTTL + time.Minute)
	// 清空 authCache（模拟重启或路由重载后的冷缓存），保证回查读到轮换后的新值。
	svc.clearAuthCache()
	store.setValue("alice:pw-v2")

	rRotated, err := doReq("alice:pw-v1", cookieHdr)
	if err != nil {
		t.Fatal(err)
	}
	_ = rRotated.Body.Close()
	if rRotated.StatusCode != http.StatusUnauthorized {
		t.Fatalf("valid cookie with expired/cleared cache and rotated secret must return 401 on re-verification, got %d", rRotated.StatusCode)
	}
}

func TestIngressStripsSpoofedBypassSetCookieFromBackend(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc, app, secSvc := setupInternalIngressService(t, nil)
	svc.verifyBasicAuthFn = func(_ string, user, pass string) bool {
		return user == "alice" && pass == "pw-ok"
	}

	poolPub := insertInternalTestCert(t, app, secSvc, svc, "spoof-pub.example.com")
	poolAuth := insertInternalTestCert(t, app, secSvc, svc, "spoof-auth.example.com")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", basicAuthBypassCookieName+"=forged.payload; Path=/; Secure; HttpOnly")
		w.Header().Add("Set-Cookie", strings.ToUpper(basicAuthBypassCookieName)+"=forged.upper; Path=/; Secure; HttpOnly")
		w.Header().Add("Set-Cookie", "  "+strings.ToLower(basicAuthBypassCookieName)+" =forged.lower; Path=/; Secure; HttpOnly")
		w.Header().Add("Set-Cookie", "app_session=backend-legit; Path=/")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	baSec, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "spoof-ba",
		Kind:  secret.KindBasicAuth,
		Value: "alice:pw-ok",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
		Hostname: "spoof-pub.example.com",
		Upstream: upstream.URL,
		Access:   AccessPublic,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
		Hostname:          "spoof-auth.example.com",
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

	// 1. public 路由：后端伪造的 __Host-ohmynet_ba 被剥离，业务 app_session 保留。
	clPub := newClient("spoof-pub.example.com", poolPub)
	defer clPub.CloseIdleConnections()
	respPub, err := clPub.Get("https://spoof-pub.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	_ = respPub.Body.Close()
	if respPub.StatusCode != http.StatusOK {
		t.Fatalf("public route status=%d", respPub.StatusCode)
	}
	foundApp := false
	for _, c := range respPub.Cookies() {
		if strings.EqualFold(c.Name, basicAuthBypassCookieName) {
			t.Fatalf("backend spoofed %s cookie (case variant %q) leaked on public route: %+v", basicAuthBypassCookieName, c.Name, c)
		}
		if c.Name == "app_session" && c.Value == "backend-legit" {
			foundApp = true
		}
	}
	if !foundApp {
		t.Fatalf("expected backend app_session cookie preserved, got %+v", respPub.Cookies())
	}

	// 2. basic_auth 路由：只保留 ingress 自己签发的绕过 Cookie 与后端业务 Cookie，不得出现后端伪造值（含大小写变体）。
	clAuth := newClient("spoof-auth.example.com", poolAuth)
	defer clAuth.CloseIdleConnections()
	req, _ := http.NewRequest(http.MethodGet, "https://spoof-auth.example.com/", nil)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:pw-ok")))
	respAuth, err := clAuth.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = respAuth.Body.Close()
	if respAuth.StatusCode != http.StatusOK {
		t.Fatalf("basic_auth route status=%d", respAuth.StatusCode)
	}
	baCount := 0
	foundApp = false
	for _, c := range respAuth.Cookies() {
		if strings.EqualFold(c.Name, basicAuthBypassCookieName) {
			baCount++
			if strings.HasPrefix(c.Value, "forged.") {
				t.Fatalf("backend forged %s cookie (%q=%q) leaked on basic_auth route", basicAuthBypassCookieName, c.Name, c.Value)
			}
		}
		if c.Name == "app_session" && c.Value == "backend-legit" {
			foundApp = true
		}
	}
	if baCount != 1 || !foundApp {
		t.Fatalf("expected exactly 1 ingress-signed bypass cookie and backend app_session, got %+v", respAuth.Cookies())
	}
}

// syntheticAddrConn 包装 net.Conn 以注入任意 RemoteAddr（用于单元测试 direct 监听器的 IPv6 /64 与 /56 聚合限额）。
type syntheticAddrConn struct {
	net.Conn
	remoteAddr net.Addr
}

func (c *syntheticAddrConn) RemoteAddr() net.Addr { return c.remoteAddr }

type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
	addr net.Addr
}

func newChanListener() *chanListener {
	return &chanListener{
		ch:   make(chan net.Conn, 32),
		done: make(chan struct{}),
		addr: &net.TCPAddr{IP: net.ParseIP("::1"), Port: 8443},
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

func (l *chanListener) inject(remoteIP string) net.Conn {
	clientSide, serverSide := net.Pipe()
	wrapped := &syntheticAddrConn{
		Conn:       serverSide,
		remoteAddr: &net.TCPAddr{IP: net.ParseIP(remoteIP), Port: 51000},
	}
	l.ch <- wrapped
	return clientSide
}

func TestDirectListenerIPv6Slash56AggregateLimitAndIsolation(t *testing.T) {
	t.Parallel()
	// maxTotal=5, maxPerSource=2 -> IPv6 /56 聚合上限为 2*2=4。
	rawLn := newChanListener()
	limiter := newConnLimiter(5, 2)
	tracked := newTrackedListener(rawLn, limiter)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}),
		ConnState: limiter.onConnState,
	}
	defer func() {
		_ = srv.Close()
		_ = tracked.Close()
	}()
	go func() { _ = srv.Serve(tracked) }()

	doKeepAlive := func(c net.Conn, br *bufio.Reader) error {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		defer c.SetDeadline(time.Time{})
		if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: v6.example.com\r\n\r\n"); err != nil {
			return err
		}
		resp, err := http.ReadResponse(br, nil)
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

	dial := func(ip string) (net.Conn, *bufio.Reader, error) {
		c := rawLn.inject(ip)
		br := bufio.NewReader(c)
		if err := doKeepAlive(c, br); err != nil {
			_ = c.Close()
			return nil, nil, err
		}
		return c, br, nil
	}

	// 1. 另一 /56 的空闲连接占位（5 个全局名额中的第 1 个，处于 StateIdle）。
	other56, brOther56, err := dial("2001:db8:1234:5701::1")
	if err != nil {
		t.Fatalf("other /56 conn: %v", err)
	}
	defer other56.Close()

	// 2. 同一 /56（2001:db8:1234:5600::/56）下的两个不同 /64 各建立 2 条连接，合计达到 /56 上限 4（同时全局 5/5 满额）。
	c1, _, err := dial("2001:db8:1234:5601::1")
	if err != nil {
		t.Fatalf("/64 #1 conn 1: %v", err)
	}
	defer c1.Close()
	c2, _, err := dial("2001:db8:1234:5601::2")
	if err != nil {
		t.Fatalf("/64 #1 conn 2: %v", err)
	}
	defer c2.Close()
	c3, _, err := dial("2001:db8:1234:5602::1")
	if err != nil {
		t.Fatalf("/64 #2 conn 1: %v", err)
	}
	defer c3.Close()
	c4, _, err := dial("2001:db8:1234:5602::2")
	if err != nil {
		t.Fatalf("/64 #2 conn 2: %v", err)
	}
	defer c4.Close()

	// 等待全部连接进入 StateIdle。
	waitForConnLimiterState(t, limiter, "all 5 direct conns idle", func(lim *connLimiter) bool {
		return lim.activeTotal == 5 && lim.idleList.Len() == 5
	})

	// 3. 同一 /56 下的第 3 个 /64（自身 /64 计数为 0，但 /56 已达 4/4）：
	//    必须被拒绝，且绝不能驱逐另一 /56 的空闲连接 other56！
	if rejected, _, err := dial("2001:db8:1234:5603::1"); err == nil {
		_ = rejected.Close()
		t.Fatal("expected 3rd /64 under same /56 to be rejected at 2*maxPerSource limit")
	}
	if err := doKeepAlive(other56, brOther56); err != nil {
		t.Fatalf("over-limit /56 must not evict idle connection from another /56: %v", err)
	}

	// 4. 释放 /56 下的 1 条连接后，同一 /56 下的第 3 个 /64 立即恢复可连接（验证计数释放）。
	_ = c1.Close()
	agg56Key := sourceKeysFromAddr(&net.TCPAddr{IP: net.ParseIP("2001:db8:1234:5601::1")}).agg56
	waitForConnLimiterState(t, limiter, "c1 released from /56", func(lim *connLimiter) bool {
		return lim.activeTotal == 4 && lim.perSource56[agg56Key] == 3
	})
	c5, _, err := dial("2001:db8:1234:5603::1")
	if err != nil {
		t.Fatalf("expected /56 quota to release after closing c1: %v", err)
	}
	defer c5.Close()

	// 5. 另一不同 /56（2001:db8:1234:5801::1）不受影响，在全局满额时可在 2 秒内正常腾退最老空闲连接并成功响应。
	other58, _, err := dial("2001:db8:1234:5801::1")
	if err != nil {
		t.Fatalf("different /56 should succeed by evicting oldest idle conn: %v", err)
	}
	defer other58.Close()

	// 6. IPv4 行为不变：不同 IPv4 地址各自按单地址计数，不按前缀聚合。
	v4a, _, err := dial("198.51.100.1")
	if err != nil {
		t.Fatalf("ipv4 .1: %v", err)
	}
	defer v4a.Close()
	v4b, _, err := dial("198.51.100.2")
	if err != nil {
		t.Fatalf("ipv4 .2: %v", err)
	}
	defer v4b.Close()
	v4c, _, err := dial("198.51.100.3")
	if err != nil {
		t.Fatalf("ipv4 .3: %v", err)
	}
	defer v4c.Close()
}

func TestDirectPerSourceReleaseAndOverLimitIsolation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc, app, secSvc := setupInternalIngressService(t, nil)
	// maxTotal=3, maxPerSource=2：127.0.0.2 占 1 条空闲连接，127.0.0.1 占满 2 条连接（全局 3/3），
	// 随后 127.0.0.1 第 3 条连接必须被拒且不得驱逐 127.0.0.2 的空闲连接；
	// 127.0.0.1 关闭连接后，必须能重新用满 2 条配额。
	svc.maxConnectionsOverride = 3
	svc.maxConnsPerSourceOverride = 2
	pool := insertInternalTestCert(t, app, secSvc, svc, "iso.example.com")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
		Hostname: "iso.example.com",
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
	tlsCfg := &tls.Config{ServerName: "iso.example.com", RootCAs: pool, NextProtos: []string{"http/1.1"}}

	dialFrom := func(localIP string) (*tls.Conn, *bufio.Reader, error) {
		raw, err := (&net.Dialer{
			LocalAddr: &net.TCPAddr{IP: net.ParseIP(localIP)},
			Timeout:   2 * time.Second,
		}).Dial("tcp", addr)
		if err != nil {
			return nil, nil, err
		}
		tc := tls.Client(raw, tlsCfg)
		_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
		if err := tc.Handshake(); err != nil {
			_ = raw.Close()
			return nil, nil, err
		}
		br := bufio.NewReader(tc)
		if _, err := fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: iso.example.com\r\n\r\n"); err != nil {
			_ = tc.Close()
			return nil, nil, err
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			_ = tc.Close()
			return nil, nil, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		_ = tc.SetDeadline(time.Time{})
		if resp.StatusCode != http.StatusOK {
			_ = tc.Close()
			return nil, nil, fmt.Errorf("status=%d", resp.StatusCode)
		}
		return tc, br, nil
	}
	sendReq := func(tc *tls.Conn, br *bufio.Reader) error {
		_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
		defer tc.SetDeadline(time.Time{})
		if _, err := fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: iso.example.com\r\n\r\n"); err != nil {
			return err
		}
		resp, err := http.ReadResponse(br, nil)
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

	// 127.0.0.2 先建立一条空闲连接（位于 idleList 队头，最老空闲连接）。
	other, brOther, err := dialFrom("127.0.0.2")
	if err != nil {
		t.Fatalf("127.0.0.2 idle conn: %v", err)
	}
	defer other.Close()
	waitForListenerState(t, svc, "127.0.0.2 idle", func(lim *connLimiter) bool {
		return lim.activeTotal == 1 && lim.idleList.Len() == 1
	})

	// 127.0.0.1 占满自己的 2 个名额（同时填满全局 3/3）。
	a1, _, err := dialFrom("127.0.0.1")
	if err != nil {
		t.Fatalf("127.0.0.1 conn 1: %v", err)
	}
	a2, _, err := dialFrom("127.0.0.1")
	if err != nil {
		_ = a1.Close()
		t.Fatalf("127.0.0.1 conn 2: %v", err)
	}
	waitForListenerState(t, svc, "3 direct conns idle", func(lim *connLimiter) bool {
		return lim.activeTotal == 3 && lim.idleList.Len() == 3
	})

	// 隔离校验：已超限的 127.0.0.1 发起第 3 条连接，必须被拒且不得驱逐 127.0.0.2 的空闲连接！
	if a3, _, err := dialFrom("127.0.0.1"); err == nil {
		_ = a3.Close()
		_ = a1.Close()
		_ = a2.Close()
		t.Fatal("expected over-limit 127.0.0.1 conn 3 to be rejected")
	}
	if err := sendReq(other, brOther); err != nil {
		_ = a1.Close()
		_ = a2.Close()
		t.Fatalf("over-limit source 127.0.0.1 must not evict idle connection of 127.0.0.2: %v", err)
	}

	// 释放校验：关闭 127.0.0.1 的两条连接后，127.0.0.1 必须能重新用满全部 2 个名额。
	_ = a1.Close()
	_ = a2.Close()
	waitForListenerState(t, svc, "127.0.0.1 released", func(lim *connLimiter) bool {
		return lim.activeTotal == 1 && lim.perSource["127.0.0.1"] == 0
	})

	r1, _, err := dialFrom("127.0.0.1")
	if err != nil {
		t.Fatalf("127.0.0.1 refill conn 1 after release: %v", err)
	}
	defer r1.Close()
	r2, _, err := dialFrom("127.0.0.1")
	if err != nil {
		t.Fatalf("127.0.0.1 refill conn 2 after release: %v", err)
	}
	defer r2.Close()
}

func TestFRPListenerIPv6Slash56AggregateLimitIsolationAndRelease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc, app, secSvc := setupInternalIngressService(t, nil)
	// maxTotal=5, maxPerSource=2 -> IPv6 /56 聚合上限 = 4。
	svc.maxConnectionsOverride = 5
	svc.maxConnsPerSourceOverride = 2
	pool := insertInternalTestCert(t, app, secSvc, svc, "frp56.example.com")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("frp56-ok"))
	}))
	defer upstream.Close()
	if _, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", RouteInput{
		Hostname: "frp56.example.com",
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
	tlsCfg := &tls.Config{ServerName: "frp56.example.com", RootCAs: pool, NextProtos: []string{"http/1.1"}}

	dialFRP := func(proxySrcIP string) (*tls.Conn, *bufio.Reader, error) {
		raw, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, nil, err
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
			return nil, nil, err
		}
		tc := tls.Client(raw, tlsCfg)
		_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
		if err := tc.Handshake(); err != nil {
			_ = raw.Close()
			return nil, nil, err
		}
		br := bufio.NewReader(tc)
		if _, err := fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: frp56.example.com\r\n\r\n"); err != nil {
			_ = tc.Close()
			return nil, nil, err
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			_ = tc.Close()
			return nil, nil, err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		_ = tc.SetDeadline(time.Time{})
		if resp.StatusCode != http.StatusOK {
			_ = tc.Close()
			return nil, nil, fmt.Errorf("status=%d", resp.StatusCode)
		}
		return tc, br, nil
	}
	sendReq := func(tc *tls.Conn, br *bufio.Reader) error {
		_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
		defer tc.SetDeadline(time.Time{})
		if _, err := fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: frp56.example.com\r\n\r\n"); err != nil {
			return err
		}
		resp, err := http.ReadResponse(br, nil)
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

	// 1. 另一 /56 的空闲连接位于队头（全局 1/5）。
	otherIdle, brOther, err := dialFRP("2001:db8:aa00:0201::1")
	if err != nil {
		t.Fatalf("frp other /56 idle conn: %v", err)
	}
	defer otherIdle.Close()
	waitForListenerState(t, svc, "frp other /56 idle", func(lim *connLimiter) bool {
		return lim.activeTotal == 1 && lim.idleList.Len() == 1
	})

	// 2. 同一 /56（2001:db8:aa00:0100::/56）下两个 /64 各占满 2 条连接，合计 4 条（达到 /56 上限 4 且全局 5/5）。
	s1a, _, err := dialFRP("2001:db8:aa00:0101::1")
	if err != nil {
		t.Fatalf("frp /64 #1 conn 1: %v", err)
	}
	s1b, _, err := dialFRP("2001:db8:aa00:0101::2")
	if err != nil {
		_ = s1a.Close()
		t.Fatalf("frp /64 #1 conn 2: %v", err)
	}
	s2a, _, err := dialFRP("2001:db8:aa00:0102::1")
	if err != nil {
		_ = s1a.Close()
		_ = s1b.Close()
		t.Fatalf("frp /64 #2 conn 1: %v", err)
	}
	s2b, _, err := dialFRP("2001:db8:aa00:0102::2")
	if err != nil {
		_ = s1a.Close()
		_ = s1b.Close()
		_ = s2a.Close()
		t.Fatalf("frp /64 #2 conn 2: %v", err)
	}
	waitForListenerState(t, svc, "all 5 frp conns idle", func(lim *connLimiter) bool {
		return lim.activeTotal == 5 && lim.idleList.Len() == 5
	})

	// 3. 同一 /56 下的第 3 个 /64（2001:db8:aa00:0103::1）被 /56 聚合上限拒绝，
	//    且 frp 路径先查来源上限再驱逐，因此 otherIdle 必须保持存活！
	if rej, _, err := dialFRP("2001:db8:aa00:0103::1"); err == nil {
		_ = rej.Close()
		t.Fatal("expected frp 3rd /64 under same /56 to be rejected at 2*maxPerSource limit")
	}
	// 同一 /64 超限同样不得驱逐 otherIdle。
	if rej, _, err := dialFRP("2001:db8:aa00:0101::3"); err == nil {
		_ = rej.Close()
		t.Fatal("expected frp 3rd conn in same /64 to be rejected")
	}
	if err := sendReq(otherIdle, brOther); err != nil {
		t.Fatalf("frp over-limit source must not evict idle conn from another /56: %v", err)
	}

	// 4. 另一不同 /56（2001:db8:aa00:0301::1）不受影响，在 2 秒期限内正常驱逐最老空闲连接并成功响应。
	diff56, _, err := dialFRP("2001:db8:aa00:0301::1")
	if err != nil {
		t.Fatalf("frp different /56 should succeed within 2s by evicting oldest idle conn: %v", err)
	}
	defer diff56.Close()

	// 5. 释放校验：关闭 s1a、s1b、s2a、s2b 后，原 /64（2001:db8:aa00:0101::1）与同 /56 下新 /64 均可重新用满配额。
	_ = s1a.Close()
	_ = s1b.Close()
	_ = s2a.Close()
	_ = s2b.Close()
	frpAgg56Key := sourceKeysFromAddr(&net.TCPAddr{IP: net.ParseIP("2001:db8:aa00:0101::1")}).agg56
	waitForListenerState(t, svc, "frp /56 released", func(lim *connLimiter) bool {
		return lim.perSource56[frpAgg56Key] == 0
	})

	refill1, _, err := dialFRP("2001:db8:aa00:0101::10")
	if err != nil {
		t.Fatalf("frp refill conn 1 after release: %v", err)
	}
	defer refill1.Close()
	refill2, _, err := dialFRP("2001:db8:aa00:0101::11")
	if err != nil {
		t.Fatalf("frp refill conn 2 after release: %v", err)
	}
	defer refill2.Close()

	// 6. IPv4 不受 /56 聚合影响，按单地址独立计数且关闭后释放。
	v4a, _, err := dialFRP("198.51.100.11")
	if err != nil {
		t.Fatalf("frp ipv4 .11 conn 1: %v", err)
	}
	v4b, _, err := dialFRP("198.51.100.11")
	if err != nil {
		_ = v4a.Close()
		t.Fatalf("frp ipv4 .11 conn 2: %v", err)
	}
	if rej, _, err := dialFRP("198.51.100.11"); err == nil {
		_ = rej.Close()
		t.Fatal("expected frp ipv4 .11 3rd conn rejected")
	}
	_ = v4a.Close()
	_ = v4b.Close()
	waitForListenerState(t, svc, "frp ipv4 .11 released", func(lim *connLimiter) bool {
		return lim.perSource["198.51.100.11"] == 0
	})
	v4c, _, err := dialFRP("198.51.100.11")
	if err != nil {
		t.Fatalf("frp ipv4 .11 refill conn 1: %v", err)
	}
	defer v4c.Close()
	v4d, _, err := dialFRP("198.51.100.11")
	if err != nil {
		t.Fatalf("frp ipv4 .11 refill conn 2: %v", err)
	}
	defer v4d.Close()
}
