package netx

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestValidateLoopbackProxyURL(t *testing.T) {
	good := []struct {
		in   string
		want string
	}{
		{"http://127.0.0.1:7890", "http://127.0.0.1:7890"},
		{"HTTP://127.0.0.1:1080", "http://127.0.0.1:1080"},
		{"socks5://127.0.0.1:7891", "socks5://127.0.0.1:7891"},
		{"socks5://[::1]:7891", "socks5://[::1]:7891"},
		{"http://127.0.1.2:8080", "http://127.0.1.2:8080"},
	}
	for _, tc := range good {
		got, err := ValidateLoopbackProxyURL(tc.in)
		if err != nil {
			t.Fatalf("ValidateLoopbackProxyURL(%q) unexpected err: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ValidateLoopbackProxyURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	bad := []string{
		"",
		"http://localhost:7890",     // A3 #2：拒绝 localhost
		"socks5://localhost:7890",   // A3 #2：拒绝 localhost
		"http://192.168.1.2:7890",   // 非回环私网 IP
		"http://198.51.100.10:7890", // 公网 IP
		"http://example.com:7890",   // 域名
		"https://127.0.0.1:7890",    // 不支持 https 代理协议
		"socks5h://127.0.0.1:7890",  // 仅支持 http/socks5
		"http://127.0.0.1",          // 缺端口
		"http://127.0.0.1:0",        // 端口非法
		"http://127.0.0.1:70000",    // 端口超限
		"http://user:pass@127.0.0.1:7890",
		"http://127.0.0.1:7890/path",
		"http://127.0.0.1:7890/",
		"http://127.0.0.1:7890?a=1",
		"http://127.0.0.1:7890#frag",
		"http://[::1%25lo]:7890",
	}
	for _, raw := range bad {
		if got, err := ValidateLoopbackProxyURL(raw); !errors.Is(err, ErrInvalidProxyURL) {
			t.Fatalf("ValidateLoopbackProxyURL(%q) = (%q, %v), want ErrInvalidProxyURL", raw, got, err)
		}
	}
}

// startFakeDualProxy 在 127.0.0.1 随机端口上同时模拟 HTTP CONNECT 与 SOCKS5 代理，
// 将给定逻辑目标（如 example.com:443）映射到真实本机回环后端地址，并记录收到的原始主机名。
func startFakeDualProxy(t *testing.T, routeMap map[string]string, mode string) (string, *[]string, *sync.Mutex) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake proxy: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu       sync.Mutex
		observed []string
	)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer func() { _ = client.Close() }()
				br := bufio.NewReader(client)
				first, err := br.Peek(1)
				if err != nil {
					return
				}
				if first[0] == 0x05 {
					handleFakeSOCKS5(client, br, routeMap, mode, &mu, &observed)
					return
				}
				handleFakeHTTPConnect(client, br, routeMap, mode, &mu, &observed)
			}(c)
		}
	}()

	return ln.Addr().String(), &observed, &mu
}

func handleFakeHTTPConnect(client net.Conn, br *bufio.Reader, routeMap map[string]string, mode string, mu *sync.Mutex, observed *[]string) {
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return
	}
	mu.Lock()
	*observed = append(*observed, "http:"+req.Host)
	mu.Unlock()

	if mode == "fail_502" {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	if mode == "fail_504" {
		_, _ = io.WriteString(client, "HTTP/1.1 504 Gateway Timeout\r\n\r\n")
		return
	}
	target := req.Host
	if mapped, ok := routeMap[target]; ok {
		target = mapped
	}
	up, err := net.DialTimeout("tcp4", target, 2*time.Second)
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer func() { _ = up.Close() }()

	_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
	pipeBidirectional(client, br, up)
}

func handleFakeSOCKS5(client net.Conn, br *bufio.Reader, routeMap map[string]string, mode string, mu *sync.Mutex, observed *[]string) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	_, _ = client.Write([]byte{0x05, 0x00})

	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
		return
	}
	var host string
	switch reqHdr[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03:
		lb, err := br.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, lb)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(br, pb[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb[:]))
	target := net.JoinHostPort(host, itoa(port))

	mu.Lock()
	*observed = append(*observed, "socks5:"+target)
	mu.Unlock()

	if mode == "fail_refused" {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	dialTarget := target
	if mapped, ok := routeMap[target]; ok {
		dialTarget = mapped
	}
	up, err := net.DialTimeout("tcp4", dialTarget, 2*time.Second)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = up.Close() }()

	_, _ = client.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
	pipeBidirectional(client, br, up)
}

func pipeBidirectional(client net.Conn, br *bufio.Reader, up net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, br)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, up)
		done <- struct{}{}
	}()
	<-done
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func TestProxiedClientHTTPConnectSOCKS5AndIgnoresEnv(t *testing.T) {
	// 启动本地 TLS 服务端，模拟远端 HTTPS 目标（验证主机名经代理原样转发、无本地 DNS）。
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tlsSrv.Close()
	tlsAddr := strings.TrimPrefix(tlsSrv.URL, "https://")

	routeMap := map[string]string{
		"probe.example.com:443": tlsAddr,
	}
	proxyAddr, observed, mu := startFakeDualProxy(t, routeMap, "ok")

	// 设置指向不可达端口的环境变量代理，验证 NewProxiedHTTPClient 绝不读取 HTTP_PROXY / HTTPS_PROXY。
	t.Setenv("HTTP_PROXY", "http://198.51.100.1:9999")
	t.Setenv("HTTPS_PROXY", "http://198.51.100.1:9999")
	t.Setenv("ALL_PROXY", "socks5://198.51.100.1:9999")

	var traceBuf []TraceEvent
	var traceMu sync.Mutex
	tracer := NewTracer(true, nil, func(ev TraceEvent) {
		traceMu.Lock()
		traceBuf = append(traceBuf, ev)
		traceMu.Unlock()
	})
	mgr := NewManager(Config{Tracer: tracer})

	for _, scheme := range []string{"http", "socks5"} {
		t.Run(scheme, func(t *testing.T) {
			pURL := scheme + "://" + proxyAddr
			client, err := mgr.NewProxiedHTTPClient(pURL, HTTPClientOptions{
				Timeout:                5 * time.Second,
				DisableRedirect:        true,
				DisableKeepAlives:      true,
				MaxResponseHeaderBytes: 64 << 10,
				InsecureSkipVerify:     true,
			})
			if err != nil {
				t.Fatalf("NewProxiedHTTPClient(%s): %v", pURL, err)
			}

			var dt DialTrace
			req, err := http.NewRequestWithContext(WithDialTrace(context.Background(), &dt), http.MethodHead, "https://probe.example.com/", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("proxied HEAD via %s: %v", scheme, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("expected 204, got %d", resp.StatusCode)
			}
			if dt.ConnectDuration <= 0 || dt.RemoteIPFamily != 0 {
				t.Fatalf("unexpected DialTrace for proxy: %+v", dt)
			}

			// 同时验证 DialViaProxy 用于 TCP 探测
			conn, err := mgr.DialViaProxy(context.Background(), pURL, "probe.example.com:443", 3*time.Second)
			if err != nil {
				t.Fatalf("DialViaProxy(%s): %v", scheme, err)
			}
			_ = conn.Close()
		})
	}

	mu.Lock()
	obsCopy := append([]string(nil), (*observed)...)
	mu.Unlock()
	if len(obsCopy) != 4 {
		t.Fatalf("expected 4 proxy observations, got %v", obsCopy)
	}
	wantHTTP := "http:probe.example.com:443"
	wantSocks := "socks5:probe.example.com:443"
	if obsCopy[0] != wantHTTP || obsCopy[2] != wantSocks {
		t.Fatalf("expected verbatim hostnames %q and %q, got %v", wantHTTP, wantSocks, obsCopy)
	}

	traceMu.Lock()
	trCopy := append([]TraceEvent(nil), traceBuf...)
	traceMu.Unlock()
	if len(trCopy) < 4 {
		t.Fatalf("expected >=4 proxy trace events, got %d", len(trCopy))
	}
	for _, ev := range trCopy {
		if ev.Kind != "proxy" || ev.RemoteAddr != proxyAddr {
			t.Fatalf("unexpected proxy trace event: %+v (want remote=%s)", ev, proxyAddr)
		}
	}

	// 代理拒绝 / 不可达错误分类测试
	closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()
	if _, err := mgr.DialViaProxy(context.Background(), "http://"+closedAddr, "example.com:443", 2*time.Second); !errors.Is(err, ErrProxyUnreachable) {
		t.Fatalf("expected ErrProxyUnreachable for closed proxy port, got %v", err)
	}

	fail504Addr, _, _ := startFakeDualProxy(t, nil, "fail_504")
	_, err = mgr.DialViaProxy(context.Background(), "http://"+fail504Addr, "example.com:443", 2*time.Second)
	var pte *ProxyTargetError
	if !errors.As(err, &pte) || pte.Category != "timeout" {
		t.Fatalf("expected ProxyTargetError(timeout) for 504, got %v", err)
	}

	failRefusedAddr, _, _ := startFakeDualProxy(t, nil, "fail_refused")
	_, err = mgr.DialViaProxy(context.Background(), "socks5://"+failRefusedAddr, "example.com:443", 2*time.Second)
	if !errors.As(err, &pte) || pte.Category != "refused" {
		t.Fatalf("expected ProxyTargetError(refused) for socks5 0x05, got %v", err)
	}

	// 非回环代理必须被直接拒绝
	if _, err := mgr.NewProxiedHTTPClient("http://198.51.100.1:7890", HTTPClientOptions{}); !errors.Is(err, ErrInvalidProxyURL) {
		t.Fatalf("expected ErrInvalidProxyURL for non-loopback proxy, got %v", err)
	}
}

func TestResolverQueryUDPOnlyNoTCPFallback(t *testing.T) {
	// 启动一个仅在 UDP 侧返回截断标志 TC=1、若收到 TCP 则记数的本地 DNS 服务器，验证 QueryUDPOnly 绝不回退 TCP。
	var (
		pc    net.PacketConn
		tcpLn net.Listener
		addr  string
	)
	var bindErr error
	for attempt := 0; attempt < 32; attempt++ {
		p, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			bindErr = err
			continue
		}
		candAddr := p.LocalAddr().String()
		ln, err := net.Listen("tcp4", candAddr)
		if err != nil {
			_ = p.Close()
			bindErr = err
			continue
		}
		pc, tcpLn, addr = p, ln, candAddr
		break
	}
	if pc == nil || tcpLn == nil {
		t.Fatalf("failed to bind matching UDP+TCP port after 32 attempts: %v", bindErr)
	}

	var tcpHits atomic.Int32
	udpSrv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Truncated = true
			for _, q := range r.Question {
				if q.Qtype == dns.TypeA {
					m.Answer = append(m.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.ParseIP("203.0.113.10"),
					})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	tcpSrv := &dns.Server{
		Listener: tcpLn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			tcpHits.Add(1)
			m := new(dns.Msg)
			m.SetReply(r)
			_ = w.WriteMsg(m)
		}),
	}
	udpReady := make(chan struct{})
	tcpReady := make(chan struct{})
	udpSrv.NotifyStartedFunc = func() { close(udpReady) }
	tcpSrv.NotifyStartedFunc = func() { close(tcpReady) }
	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	<-udpReady
	<-tcpReady
	defer func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	}()

	res := NewResolver([]string{addr}, netip.MustParseAddr("127.0.0.1"), netip.Addr{}, 2*time.Second, nil)
	resp, fam, elapsed, err := res.QueryUDPOnly(context.Background(), addr, "example.com", dns.TypeA, nil)
	if err != nil {
		t.Fatalf("QueryUDPOnly unexpected err: %v", err)
	}
	if resp == nil || !resp.Truncated || fam != FamilyV4 || elapsed <= 0 {
		t.Fatalf("unexpected QueryUDPOnly result: resp=%v fam=%d elapsed=%v", resp, fam, elapsed)
	}
	if tcpHits.Load() != 0 {
		t.Fatalf("D1 violation: QueryUDPOnly fell back to TCP (%d hits) on TC=1", tcpHits.Load())
	}
}

func TestICMPEchoPacketAndCapability(t *testing.T) {
	nonce := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	reqV4 := buildICMPEchoRequest(false, 42, nonce)
	if len(reqV4) != 16 || reqV4[0] != icmpv4TypeEchoRequest || reqV4[1] != 0 {
		t.Fatalf("unexpected ICMPv4 echo request: %x", reqV4)
	}
	// 验证 RFC 1071 校验和：整包再算校验和必须为 0
	if sum := icmpChecksum(reqV4); sum != 0 {
		t.Fatalf("ICMPv4 checksum verification failed: got 0x%04x, want 0", sum)
	}

	replyV4 := append([]byte(nil), reqV4...)
	replyV4[0] = icmpv4TypeEchoReply
	if !matchICMPEchoReply(replyV4, false, 42, nonce) {
		t.Fatal("expected valid ICMPv4 echo reply to match")
	}
	if matchICMPEchoReply(replyV4, false, 43, nonce) {
		t.Fatal("expected mismatched sequence to fail")
	}

	reqV6 := buildICMPEchoRequest(true, 7, nonce)
	replyV6 := append([]byte(nil), reqV6...)
	replyV6[0] = icmpv6TypeEchoReply
	if !matchICMPEchoReply(replyV6, true, 7, nonce) {
		t.Fatal("expected valid ICMPv6 echo reply to match")
	}

	// 在当前宿主机上调用 CheckUnprivilegedICMP 必须安全返回且不触发崩溃
	capInfo := CheckUnprivilegedICMP()
	if !capInfo.Available && !strings.Contains(capInfo.Reason, "ping_group_range") && capInfo.Reason == "" {
		t.Fatalf("expected non-empty reason when ICMP unavailable: %+v", capInfo)
	}
}
