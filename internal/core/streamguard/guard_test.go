package streamguard_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/coder/websocket"
)

func TestVerifySameOriginUsesServerScheme(t *testing.T) {
	t.Parallel()
	tok, err := streamguard.NewIngressProtoToken()
	if err != nil {
		t.Fatalf("NewIngressProtoToken: %v", err)
	}

	newReq := func(host, origin string, isTLS bool, headers map[string]string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://"+host+"/ws", nil)
		r.Host = host
		if isTLS {
			r.TLS = &tls.ConnectionState{}
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return r
	}

	cases := []struct {
		name string
		req  *http.Request
		want bool
	}{
		{
			name: "no origin allowed",
			req:  newReq("127.0.0.1:8787", "", false, nil),
			want: true,
		},
		{
			name: "plain http matching http origin",
			req:  newReq("127.0.0.1:8787", "http://127.0.0.1:8787", false, nil),
			want: true,
		},
		{
			name: "plain http rejects https origin with same host",
			req:  newReq("127.0.0.1:8787", "https://127.0.0.1:8787", false, nil),
			want: false,
		},
		{
			name: "plain http rejects spoofed X-Forwarded-Proto https",
			req: newReq("127.0.0.1:8787", "https://127.0.0.1:8787", false, map[string]string{
				"X-Forwarded-Proto": "https",
			}),
			want: false,
		},
		{
			name: "plain http rejects spoofed internal proto header without valid token",
			req: newReq("admin.example.com", "https://admin.example.com", false, map[string]string{
				streamguard.HeaderIngressProto: "https",
				streamguard.HeaderIngressToken: "wrong-token",
			}),
			want: false,
		},
		{
			name: "direct TLS matching https origin default port",
			req:  newReq("admin.example.com:443", "https://admin.example.com", true, nil),
			want: true,
		},
		{
			name: "direct TLS rejects http origin",
			req:  newReq("admin.example.com", "http://admin.example.com", true, nil),
			want: false,
		},
		{
			name: "trusted ingress https header allows https origin",
			req: newReq("admin.example.com", "https://admin.example.com", false, map[string]string{
				streamguard.HeaderIngressProto: "https",
				streamguard.HeaderIngressToken: tok,
			}),
			want: true,
		},
		{
			name: "trusted ingress https header rejects http origin",
			req: newReq("admin.example.com", "http://admin.example.com", false, map[string]string{
				streamguard.HeaderIngressProto: "https",
				streamguard.HeaderIngressToken: tok,
			}),
			want: false,
		},
		{
			name: "middleware verified scheme in context allows https origin",
			req: streamguard.StripAndVerifyIngressProto(
				newReq("admin.example.com", "https://admin.example.com", false, map[string]string{
					streamguard.HeaderIngressProto: "https",
					streamguard.HeaderIngressToken: tok,
				}),
				tok,
			),
			want: true,
		},
		{
			name: "ipv6 default port normalization",
			req:  newReq("[2001:db8::1]:80", "http://[2001:db8::1]", false, nil),
			want: true,
		},
		{
			name: "cross host rejected",
			req:  newReq("admin.example.com", "https://evil.example.com", true, nil),
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := streamguard.VerifySameOrigin(tc.req, tok); got != tc.want {
				t.Fatalf("VerifySameOrigin = %v, want %v", got, tc.want)
			}
			// 令牌头必须已被剥离，不得残留给下游。
			if tc.req.Header.Get(streamguard.HeaderIngressToken) != "" {
				t.Fatalf("internal ingress token header was not stripped")
			}
		})
	}
}

func TestTicketExtractionScrubsQueryAndRejectsWSQueryTicket(t *testing.T) {
	t.Parallel()

	// 1. WS 仅接受子协议票据，拒绝 ?ticket= 和 ?token=，并擦除 URL。
	rQueryTicket := httptest.NewRequest(http.MethodGet, "/api/traffic/ws?ticket=secret-t1&foo=bar", nil)
	rQueryTicket.RequestURI = "/api/traffic/ws?ticket=secret-t1&foo=bar"
	_, _, err := streamguard.ExtractWSSubprotocolTicket(rQueryTicket)
	if !errors.Is(err, streamguard.ErrForbiddenQueryTicket) {
		t.Fatalf("expected ErrForbiddenQueryTicket, got %v", err)
	}
	if strings.Contains(rQueryTicket.URL.RawQuery, "secret-t1") || strings.Contains(rQueryTicket.RequestURI, "secret-t1") {
		t.Fatalf("query ticket was not scrubbed: raw=%q uri=%q", rQueryTicket.URL.RawQuery, rQueryTicket.RequestURI)
	}

	rSubproto := httptest.NewRequest(http.MethodGet, "/api/traffic/ws", nil)
	rSubproto.Header.Add("Sec-WebSocket-Protocol", "ohmynet-ticket.abc123")
	tk, proto, err := streamguard.ExtractWSSubprotocolTicket(rSubproto)
	if err != nil || tk != "abc123" || proto != "ohmynet-ticket.abc123" {
		t.Fatalf("unexpected subprotocol extraction: tk=%q proto=%q err=%v", tk, proto, err)
	}

	// 2. SSE 提取 ?ticket= 后立即擦除 URL 与 RequestURI。
	rSSE := httptest.NewRequest(http.MethodGet, "/api/tunnel/servers/all/logs/stream?ticket=sse-secret-9&level=info", nil)
	rSSE.RequestURI = "/api/tunnel/servers/all/logs/stream?ticket=sse-secret-9&level=info"
	sseTk, err := streamguard.ExtractAndScrubQueryTicket(rSSE)
	if err != nil || sseTk != "sse-secret-9" {
		t.Fatalf("unexpected SSE ticket extraction: tk=%q err=%v", sseTk, err)
	}
	if strings.Contains(rSSE.URL.RawQuery, "sse-secret-9") || strings.Contains(rSSE.RequestURI, "sse-secret-9") {
		t.Fatalf("SSE query ticket was not scrubbed: raw=%q uri=%q", rSSE.URL.RawQuery, rSSE.RequestURI)
	}
	if rSSE.URL.Query().Get("level") != "info" {
		t.Fatalf("non-sensitive query param should be preserved, got %q", rSSE.URL.RawQuery)
	}
}

func TestGuardRevalidatesUserAndGenAfterActivateAndReleasesSlots(t *testing.T) {
	t.Parallel()
	var alive atomic.Bool
	alive.Store(true)
	var mu sync.Mutex
	tokenKey := "tk-1"
	var lookupErr error

	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	g := streamguard.New(streamguard.Config{
		UserLookup: func(userID string) (string, bool, error) {
			mu.Lock()
			err := lookupErr
			tk := tokenKey
			mu.Unlock()
			if err != nil {
				return "", false, err
			}
			if userID != "u1" || !alive.Load() {
				return "", false, nil
			}
			return tk, true, nil
		},
		Clock:           func() time.Time { return now },
		MaxConnsPerUser: 2,
	})
	defer g.Close()

	// 0. UserLookup 返回数据库故障时，AcquireTicket 与 Activate 都必须返回 ErrUserLookupFailed（非 ErrSessionRevoked）且不泄漏槽位。
	dbErr := errors.New("sqlite disk I/O error")
	tErr1, err := g.IssueTicket("u1", "tk-1", "inst-1")
	if err != nil {
		t.Fatalf("IssueTicket db-err-1: %v", err)
	}
	mu.Lock()
	lookupErr = dbErr
	mu.Unlock()
	if _, err := g.AcquireTicket(tErr1.Ticket, "inst-1"); !errors.Is(err, streamguard.ErrUserLookupFailed) || errors.Is(err, streamguard.ErrSessionRevoked) {
		t.Fatalf("AcquireTicket on DB error: want ErrUserLookupFailed (not ErrSessionRevoked), got %v", err)
	}
	mu.Lock()
	lookupErr = nil
	mu.Unlock()

	tErr2, err := g.IssueTicket("u1", "tk-1", "inst-1")
	if err != nil {
		t.Fatalf("IssueTicket db-err-2: %v", err)
	}
	rErr2, err := g.AcquireTicket(tErr2.Ticket, "inst-1")
	if err != nil {
		t.Fatalf("AcquireTicket db-err-2: %v", err)
	}
	mu.Lock()
	lookupErr = dbErr
	mu.Unlock()
	if h, err := rErr2.Activate(func(streamguard.CloseReason) {}); !errors.Is(err, streamguard.ErrUserLookupFailed) || errors.Is(err, streamguard.ErrSessionRevoked) || h != nil {
		t.Fatalf("Activate on DB error: want ErrUserLookupFailed (not ErrSessionRevoked), got h=%v err=%v", h, err)
	}
	if got := g.ActiveConnCountForUser("u1"); got != 0 {
		t.Fatalf("Activate DB error leaked slot: active=%d want 0", got)
	}
	mu.Lock()
	lookupErr = nil
	mu.Unlock()

	// 1. 建连成功占据 1 个槽位；第二个连接在 Activate 时发现 DB 已删号，立即返回 ErrSessionRevoked 且不泄漏槽位。
	t1, err := g.IssueTicket("u1", "tk-1", "inst-1")
	if err != nil {
		t.Fatalf("IssueTicket 1: %v", err)
	}
	r1, err := g.AcquireTicket(t1.Ticket, "inst-1")
	if err != nil {
		t.Fatalf("AcquireTicket 1: %v", err)
	}
	closed1 := make(chan struct{}, 1)
	h1, err := r1.Activate(func(streamguard.CloseReason) {
		select {
		case closed1 <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatalf("Activate 1: %v", err)
	}
	defer h1.Release()

	t2, err := g.IssueTicket("u1", "tk-1", "inst-1")
	if err != nil {
		t.Fatalf("IssueTicket 2: %v", err)
	}
	r2, err := g.AcquireTicket(t2.Ticket, "inst-1")
	if err != nil {
		t.Fatalf("AcquireTicket 2: %v", err)
	}
	// 模拟在 Accept 期间用户被从 DB 删除（尚未调用 RevokeUser hook）。
	alive.Store(false)
	h2, err := r2.Activate(func(streamguard.CloseReason) {})
	if !errors.Is(err, streamguard.ErrSessionRevoked) || h2 != nil {
		t.Fatalf("expected ErrSessionRevoked after user deletion before Activate, got h=%v err=%v", h2, err)
	}
	if got := g.ActiveConnCountForUser("u1"); got != 1 {
		t.Fatalf("rejected connection leaked slot: active=%d want 1", got)
	}

	// RevokeUser 断开 h1。
	if n := g.RevokeUser("u1"); n != 1 {
		t.Fatalf("expected 1 revoked conn, got %d", n)
	}
	select {
	case <-closed1:
	case <-time.After(time.Second):
		t.Fatal("expected h1 closeFn to be called on RevokeUser")
	}
}

// TestStartWSKeepaliveDisconnectsSilentPeer 验证服务端 WS Ping/Pong 保活：
// 当客户端停止响应 Pong（模拟半开连接）时，服务端在超时后主动断开并触发回调释放资源。
func TestStartWSKeepaliveDisconnectsSilentPeer(t *testing.T) {
	t.Parallel()
	timedOut := make(chan struct{}, 1)
	serverClosed := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(serverClosed)
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()

		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()

		stopKeepalive := streamguard.StartWSKeepalive(ctx, conn, func() {
			select {
			case timedOut <- struct{}{}:
			default:
			}
			cancel()
			_ = conn.CloseNow()
		}, 30*time.Millisecond, 60*time.Millisecond)
		defer stopKeepalive()

		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	// 使用原始 TCP 完成 WS 升级后不再读取也不回 Pong，确定性模拟半开黑洞客户端。
	rawConn, err := net.DialTimeout("tcp", strings.TrimPrefix(srv.URL, "http://"), 2*time.Second)
	if err != nil {
		t.Fatalf("dial raw tcp: %v", err)
	}
	defer rawConn.Close()

	upgradeReq := "GET / HTTP/1.1\r\n" +
		"Host: " + strings.TrimPrefix(srv.URL, "http://") + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := rawConn.Write([]byte(upgradeReq)); err != nil {
		t.Fatalf("write upgrade req: %v", err)
	}
	respBuf := make([]byte, 512)
	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := rawConn.Read(respBuf)
	if err != nil || !strings.Contains(string(respBuf[:n]), "101 Switching Protocols") {
		t.Fatalf("expected 101 upgrade, got %q err=%v", string(respBuf[:n]), err)
	}

	// 此后 rawConn 不再读也不回复任何 Pong 帧：服务端必须在 ~90ms 内判定超时断开！
	select {
	case <-timedOut:
	case <-time.After(2 * time.Second):
		t.Fatal("WS keepalive did not time out silent half-open peer")
	}
	select {
	case <-serverClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("WS server handler did not exit after keepalive timeout")
	}
}

func TestGuardCloseExecutesCloseCallbacksConcurrently(t *testing.T) {
	t.Parallel()
	g := streamguard.New(streamguard.Config{MaxConnsPerUser: 8})

	const connCount = 3
	entered := make(chan struct{}, connCount)
	release := make(chan struct{})
	for i := 0; i < connCount; i++ {
		resv, err := g.AcquireSession("user-concurrent", "tk-1")
		if err != nil {
			t.Fatalf("AcquireSession[%d]: %v", i, err)
		}
		var handle *streamguard.ConnHandle
		handle, err = resv.Activate(func(streamguard.CloseReason) {
			entered <- struct{}{}
			<-release
			handle.Release()
		})
		if err != nil {
			t.Fatalf("Activate[%d]: %v", i, err)
		}
	}

	closeDone := make(chan struct{})
	go func() {
		g.Close()
		close(closeDone)
	}()

	// 若 Guard.Close 串行调用回调，则第 2、3 个回调永远不会进入，屏障会立刻超时失败。
	for i := 0; i < connCount; i++ {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatalf("Guard.Close did not invoke all %d close callbacks concurrently (entered=%d)", connCount, i)
		}
	}
	close(release)
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Guard.Close did not return after all callbacks were released")
	}
}

func TestGuardCloseConcurrentlyClosesUnresponsiveWebSocketsUnderOneSecond(t *testing.T) {
	t.Parallel()
	g := streamguard.New(streamguard.Config{MaxConnsPerUser: 8})

	const connCount = 3
	activated := make(chan struct{}, connCount)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resv, err := g.AcquireSession("user-ws-close", "tk-1")
		if err != nil {
			http.Error(w, err.Error(), http.StatusTooManyRequests)
			return
		}
		defer resv.Release()

		conn, rawConn, err := streamguard.AcceptWS(w, r, nil)
		if err != nil {
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		handle, err := resv.Activate(func(reason streamguard.CloseReason) {
			if reason == streamguard.CloseReasonRevoked {
				streamguard.CloseWSBounded(conn, rawConn, streamguard.CloseCodeSessionRevoked, "Session revoked", 250*time.Millisecond)
			} else {
				streamguard.CloseWSBounded(conn, rawConn, websocket.StatusGoingAway, "server shutting down", 250*time.Millisecond)
			}
			cancel()
		})
		if err != nil {
			cancel()
			_ = conn.CloseNow()
			return
		}
		defer func() {
			cancel()
			_ = conn.CloseNow()
			handle.Release()
		}()
		activated <- struct{}{}
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	// 建立 3 条原始 TCP WebSocket 连接后不再读取任何帧，模拟无响应对端。
	var rawConns []net.Conn
	defer func() {
		for _, c := range rawConns {
			_ = c.Close()
		}
	}()
	addr := strings.TrimPrefix(srv.URL, "http://")
	for i := 0; i < connCount; i++ {
		rawConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial[%d]: %v", i, err)
		}
		rawConns = append(rawConns, rawConn)
		reqText := "GET / HTTP/1.1\r\n" +
			"Host: " + addr + "\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
			"Sec-WebSocket-Version: 13\r\n\r\n"
		if _, err := rawConn.Write([]byte(reqText)); err != nil {
			t.Fatalf("write handshake[%d]: %v", i, err)
		}
		buf := make([]byte, 512)
		_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := rawConn.Read(buf)
		if err != nil || !strings.Contains(string(buf[:n]), "101 Switching Protocols") {
			t.Fatalf("handshake[%d] failed: %q err=%v", i, string(buf[:n]), err)
		}
		select {
		case <-activated:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for ws[%d] activation", i)
		}
	}

	start := time.Now()
	g.Close()
	elapsed := time.Since(start)
	if elapsed >= 1*time.Second {
		t.Fatalf("Guard.Close took %v for %d unresponsive WebSockets (want < 1s)", elapsed, connCount)
	}
	if got := g.ActiveConnCount(); got != 0 {
		t.Fatalf("expected 0 active connections after Guard.Close, got %d", got)
	}
}

func TestParseTrustedProxiesValidation(t *testing.T) {
	t.Parallel()

	parsed, err := streamguard.ParseTrustedProxies([]string{
		"127.0.0.1, ::1",
		"192.168.1.0/24",
		"::ffff:192.0.2.10",
		"127.0.0.1/32", // duplicate
	})
	if err != nil {
		t.Fatalf("ParseTrustedProxies valid inputs failed: %v", err)
	}
	if len(parsed) != 4 {
		t.Fatalf("expected 4 unique prefixes, got %d: %v", len(parsed), parsed)
	}

	for _, bad := range [][]string{
		{"0.0.0.0/0"},
		{"::/0"},
		{"not-an-ip"},
		{"192.168.1.1/99"},
	} {
		if _, err := streamguard.ParseTrustedProxies(bad); err == nil {
			t.Fatalf("expected error for invalid trusted proxy %v, got nil", bad)
		}
	}
}

func TestStripAndVerifyRequestSchemeTrustedProxies(t *testing.T) {
	t.Parallel()
	tok, err := streamguard.NewIngressProtoToken()
	if err != nil {
		t.Fatalf("NewIngressProtoToken: %v", err)
	}
	trusted, err := streamguard.ParseTrustedProxies([]string{"127.0.0.1/32", "192.168.1.0/24"})
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}

	makeReq := func(remoteAddr, host, origin, xfp string, headers map[string]string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://"+host+"/ws", nil)
		r.RemoteAddr = remoteAddr
		r.Host = host
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if xfp != "" {
			r.Header.Set("X-Forwarded-Proto", xfp)
		}
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return r
	}

	// 1. 可信反代发送 X-Forwarded-Proto: https -> 放行 https Origin（含显式 :443 归一化），拒绝 http 降级 Origin，且 IsViaIngress 为 false。
	rTrusted := streamguard.StripAndVerifyRequestScheme(
		makeReq("127.0.0.1:54321", "admin.example.com:443", "https://admin.example.com", "https, http", nil),
		tok, trusted,
	)
	if got := streamguard.RequestScheme(rTrusted, tok); got != "https" {
		t.Fatalf("trusted proxy RequestScheme = %q, want https", got)
	}
	if !streamguard.VerifySameOrigin(rTrusted, tok) {
		t.Fatalf("expected VerifySameOrigin=true for trusted proxy https origin")
	}
	if streamguard.IsViaIngress(rTrusted, tok) {
		t.Fatalf("external trusted proxy must not be marked IsViaIngress=true")
	}

	rDowngrade := streamguard.StripAndVerifyRequestScheme(
		makeReq("192.168.1.10:44444", "admin.example.com", "http://admin.example.com", "https", nil),
		tok, trusted,
	)
	if streamguard.VerifySameOrigin(rDowngrade, tok) {
		t.Fatalf("expected VerifySameOrigin=false for http origin when trusted proxy declared https")
	}

	// 2. 非可信对端伪造 X-Forwarded-Proto: https -> 忽略，继续按 http 判定并拒绝 https Origin。
	rUntrusted := streamguard.StripAndVerifyRequestScheme(
		makeReq("198.51.100.20:12345", "admin.example.com", "https://admin.example.com", "https", nil),
		tok, trusted,
	)
	if got := streamguard.RequestScheme(rUntrusted, tok); got != "http" {
		t.Fatalf("untrusted peer RequestScheme = %q, want http", got)
	}
	if streamguard.VerifySameOrigin(rUntrusted, tok) {
		t.Fatalf("expected VerifySameOrigin=false for untrusted peer spoofing X-Forwarded-Proto")
	}

	// 3. 内置 ingress 令牌优先级高于 X-Forwarded-Proto，且正确设置 IsViaIngress=true。
	rIngress := streamguard.StripAndVerifyRequestScheme(
		makeReq("127.0.0.1:54321", "admin.example.com", "http://admin.example.com", "https", map[string]string{
			streamguard.HeaderIngressProto: "http",
			streamguard.HeaderIngressToken: tok,
		}),
		tok, trusted,
	)
	if got := streamguard.RequestScheme(rIngress, tok); got != "http" {
		t.Fatalf("built-in ingress RequestScheme = %q, want http", got)
	}
	if !streamguard.IsViaIngress(rIngress, tok) {
		t.Fatalf("expected IsViaIngress=true when valid built-in ingress token is present")
	}
}
