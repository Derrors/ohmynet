package netx

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	maxProxyConnectHeaderBytes = 64 << 10 // 64 KiB
	defaultProxyUserAgent      = "ohmynet-linkprobe/1"
)

var (
	// ErrInvalidProxyURL 表示代理地址不合法（非回环 IP、包含凭据/路径/查询或协议不受支持）。
	ErrInvalidProxyURL = errors.New("invalid loopback proxy URL")
	// ErrProxyUnreachable 表示无法连接到回环代理端口或代理握手协议失败。
	ErrProxyUnreachable = errors.New("loopback proxy unreachable")
)

// ProxyTargetError 表示回环代理本身连通，但代理返回目标建连失败（HTTP CONNECT 非 200 或 SOCKS5 REP != 0）。
type ProxyTargetError struct {
	Category   string // timeout | refused | unreachable | proxy
	StatusCode int
	SOCKSReply byte
	Message    string
}

func (e *ProxyTargetError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.StatusCode != 0 {
		return fmt.Sprintf("proxy CONNECT returned HTTP %d", e.StatusCode)
	}
	return fmt.Sprintf("socks5 CONNECT failed with reply 0x%02x", e.SOCKSReply)
}

type parsedLoopbackProxy struct {
	scheme    string
	ip        netip.Addr
	port      int
	addr      string
	canonical string
}

// ValidateLoopbackProxyURL 严格校验 M6a D2/D5/A3 代理地址：
//   - 仅允许 http:// 或 socks5:// 协议；
//   - 仅允许回环 IP 字面量（127.0.0.0/8 或 [::1]），拒绝 localhost、域名与非回环 IP；
//   - 必须包含显式端口（1–65535），禁止 userinfo、path、query、fragment。
func ValidateLoopbackProxyURL(raw string) (string, error) {
	p, err := parseLoopbackProxyURL(raw)
	if err != nil {
		return "", err
	}
	return p.canonical, nil
}

func parseLoopbackProxyURL(raw string) (parsedLoopbackProxy, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return parsedLoopbackProxy{}, fmt.Errorf("%w: proxy URL is empty", ErrInvalidProxyURL)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return parsedLoopbackProxy{}, fmt.Errorf("%w: %v", ErrInvalidProxyURL, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "socks5" {
		return parsedLoopbackProxy{}, fmt.Errorf("%w: scheme must be http or socks5", ErrInvalidProxyURL)
	}
	if u.User != nil {
		return parsedLoopbackProxy{}, fmt.Errorf("%w: userinfo is not allowed", ErrInvalidProxyURL)
	}
	if u.Opaque != "" || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" {
		return parsedLoopbackProxy{}, fmt.Errorf("%w: path, query, and fragment are not allowed", ErrInvalidProxyURL)
	}
	host := u.Hostname()
	if host == "" {
		return parsedLoopbackProxy{}, fmt.Errorf("%w: host is required", ErrInvalidProxyURL)
	}
	ip, parseErr := netip.ParseAddr(host)
	if parseErr != nil {
		return parsedLoopbackProxy{}, fmt.Errorf("%w: host must be a loopback IP literal (localhost and hostnames are rejected)", ErrInvalidProxyURL)
	}
	if ip.Zone() != "" {
		return parsedLoopbackProxy{}, fmt.Errorf("%w: IPv6 zone is not allowed", ErrInvalidProxyURL)
	}
	ip = ip.Unmap()
	if !ip.IsLoopback() {
		return parsedLoopbackProxy{}, fmt.Errorf("%w: proxy IP %s is not a loopback address", ErrInvalidProxyURL, ip)
	}

	portStr := u.Port()
	if portStr == "" {
		return parsedLoopbackProxy{}, fmt.Errorf("%w: explicit port is required", ErrInvalidProxyURL)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return parsedLoopbackProxy{}, fmt.Errorf("%w: port must be between 1 and 65535", ErrInvalidProxyURL)
	}

	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	return parsedLoopbackProxy{
		scheme:    scheme,
		ip:        ip,
		port:      port,
		addr:      addr,
		canonical: scheme + "://" + addr,
	}, nil
}

// DialViaProxy 经由已校验的本机回环代理（http:// CONNECT 或 socks5://）建立到 targetAddr 的隧道连接（M6a D2/D5/A4）。
// 主机名原样交给代理，绝不在本地解析；绝不读取 HTTP_PROXY/HTTPS_PROXY 环境变量。
func (m *Manager) DialViaProxy(ctx context.Context, proxyURL, targetAddr string, timeout time.Duration) (net.Conn, error) {
	proxySpec, err := parseLoopbackProxyURL(proxyURL)
	if err != nil {
		return nil, err
	}
	targetHost, targetPortStr, err := net.SplitHostPort(strings.TrimSpace(targetAddr))
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", targetAddr, err)
	}
	targetHost = strings.TrimSpace(targetHost)
	if targetHost == "" || strings.ContainsAny(targetHost, " \t\r\n") {
		return nil, fmt.Errorf("invalid target host %q", targetHost)
	}
	targetPort, err := strconv.Atoi(targetPortStr)
	if err != nil || targetPort < 1 || targetPort > 65535 {
		return nil, fmt.Errorf("invalid target port %q", targetPortStr)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	tcpNet := "tcp4"
	if proxySpec.ip.Is6() {
		tcpNet = "tcp6"
	}

	start := time.Now()
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
	}
	var conn net.Conn
	var dialErr error
	if guardErr := checkOutboundDialGuard(tcpNet, proxySpec.addr); guardErr != nil {
		dialErr = guardErr
	} else {
		conn, dialErr = dialer.DialContext(ctx, tcpNet, proxySpec.addr)
	}
	if dialErr != nil {
		if m != nil && m.tracer.Enabled() {
			m.tracer.Log(TraceEvent{
				Kind:       "proxy",
				Proto:      proxySpec.scheme + "-" + tcpNet,
				Host:       targetHost,
				RemoteAddr: proxySpec.addr,
				Err:        dialErr.Error(),
			})
		}
		return nil, fmt.Errorf("%w: %v", ErrProxyUnreachable, dialErr)
	}

	if m != nil && m.tracer.Enabled() {
		m.tracer.Log(TraceEvent{
			Kind:       "proxy",
			Proto:      proxySpec.scheme + "-" + tcpNet,
			Host:       targetHost,
			LocalAddr:  addrString(conn.LocalAddr()),
			RemoteAddr: addrString(conn.RemoteAddr()),
		})
	}

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	var tunConn net.Conn
	if proxySpec.scheme == "http" {
		tunConn, err = handshakeHTTPConnect(conn, net.JoinHostPort(targetHost, strconv.Itoa(targetPort)))
	} else {
		tunConn, err = handshakeSOCKS5Connect(conn, targetHost, targetPort)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	// 取消 deadline 以便上层（TLS/HTTP 客户端）按各自超时管理连接。
	_ = tunConn.SetDeadline(time.Time{})

	if dt := dialTraceFromContext(ctx); dt != nil {
		dt.ConnectDuration = time.Since(start)
		dt.RemoteIPFamily = 0
	}
	return tunConn, nil
}

// NewProxiedHTTPClient 构建仅经由指定回环代理（http:// 或 socks5://）出站的 HTTP 客户端（M6a D5）。
// 显式置 Transport.Proxy = nil，绝不读取 HTTP_PROXY/HTTPS_PROXY 环境变量。
func (m *Manager) NewProxiedHTTPClient(proxyURL string, opts HTTPClientOptions) (*http.Client, error) {
	proxySpec, err := parseLoopbackProxyURL(proxyURL)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	minTLS := opts.TLSMinVersion
	if minTLS == 0 {
		minTLS = tls.VersionTLS12
	}

	canonicalProxy := proxySpec.canonical
	transport := &http.Transport{
		Proxy:                  nil,
		ForceAttemptHTTP2:      false,
		DisableKeepAlives:      opts.DisableKeepAlives,
		MaxResponseHeaderBytes: opts.MaxResponseHeaderBytes,
		MaxIdleConns:           8,
		IdleConnTimeout:        30 * time.Second,
		TLSHandshakeTimeout:    minDuration(timeout, 5*time.Second),
		ResponseHeaderTimeout:  timeout,
		TLSClientConfig: &tls.Config{
			MinVersion:            minTLS,
			RootCAs:               opts.RootCAs,
			ServerName:            opts.TLSServerName,
			InsecureSkipVerify:    opts.InsecureSkipVerify, //nolint:gosec // controlled by explicit test or caller config
			VerifyPeerCertificate: opts.VerifyPeerCertificate,
		},
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return m.DialViaProxy(ctx, canonicalProxy, addr, timeout)
		},
	}

	clientTimeout := timeout
	if opts.DisableClientTimeout {
		clientTimeout = 0
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   clientTimeout,
	}
	if opts.DisableRedirect {
		client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else if opts.CheckRedirect != nil {
		client.CheckRedirect = opts.CheckRedirect
	}
	return client, nil
}

func handshakeHTTPConnect(conn net.Conn, targetHostPort string) (net.Conn, error) {
	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n\r\n",
		targetHostPort, targetHostPort, defaultProxyUserAgent)
	if _, err := io.WriteString(conn, reqStr); err != nil {
		return nil, fmt.Errorf("%w: write CONNECT request: %v", ErrProxyUnreachable, err)
	}

	br := bufio.NewReaderSize(conn, 4096)
	statusLine, err := readBoundedHeaderLine(br, 4096)
	if err != nil {
		if isTimeoutErr(err) {
			return nil, &ProxyTargetError{Category: "timeout", Message: "proxy CONNECT response timed out"}
		}
		return nil, fmt.Errorf("%w: read CONNECT status: %v", ErrProxyUnreachable, err)
	}

	parts := strings.SplitN(strings.TrimRight(statusLine, "\r\n"), " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/1.") {
		return nil, fmt.Errorf("%w: malformed CONNECT response", ErrProxyUnreachable)
	}
	statusCode, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid CONNECT status code", ErrProxyUnreachable)
	}

	totalBytes := len(statusLine)
	for {
		line, rErr := readBoundedHeaderLine(br, 8192)
		if rErr != nil {
			if isTimeoutErr(rErr) {
				return nil, &ProxyTargetError{Category: "timeout", Message: "proxy CONNECT headers timed out"}
			}
			return nil, fmt.Errorf("%w: read CONNECT headers: %v", ErrProxyUnreachable, rErr)
		}
		totalBytes += len(line)
		if totalBytes > maxProxyConnectHeaderBytes {
			return nil, fmt.Errorf("%w: proxy CONNECT response header exceeded 64 KiB", ErrProxyUnreachable)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	if statusCode != http.StatusOK {
		if statusCode == http.StatusProxyAuthRequired || statusCode == http.StatusBadRequest {
			return nil, fmt.Errorf("%w: proxy rejected CONNECT with HTTP %d", ErrProxyUnreachable, statusCode)
		}
		cat := "unreachable"
		switch statusCode {
		case http.StatusGatewayTimeout, http.StatusRequestTimeout:
			cat = "timeout"
		case http.StatusForbidden:
			cat = "proxy"
		}
		return nil, &ProxyTargetError{
			Category:   cat,
			StatusCode: statusCode,
			Message:    fmt.Sprintf("proxy CONNECT failed with HTTP %d", statusCode),
		}
	}

	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func readBoundedHeaderLine(br *bufio.Reader, maxLen int) (string, error) {
	var b strings.Builder
	for {
		frag, err := br.ReadSlice('\n')
		if len(frag) > 0 {
			if b.Len()+len(frag) > maxLen {
				return "", errors.New("header line exceeds maximum length")
			}
			b.Write(frag)
		}
		if err == nil {
			return b.String(), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return "", err
	}
}

func handshakeSOCKS5Connect(conn net.Conn, targetHost string, targetPort int) (net.Conn, error) {
	// 1. 仅协商无认证方式（VER=5, NMETHODS=1, METHOD=0x00）
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return nil, fmt.Errorf("%w: write socks5 greeting: %v", ErrProxyUnreachable, err)
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(conn, methodReply[:]); err != nil {
		return nil, fmt.Errorf("%w: read socks5 greeting reply: %v", ErrProxyUnreachable, err)
	}
	if methodReply[0] != 0x05 || methodReply[1] != 0x00 {
		return nil, fmt.Errorf("%w: socks5 proxy rejected no-auth method (ver=%d method=0x%02x)", ErrProxyUnreachable, methodReply[0], methodReply[1])
	}

	// 2. 构造 CONNECT 请求：主机名严格按 ATYP=0x03 原样发送，不在本地解析（M6a D2/A4）。
	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00)
	if ip, err := netip.ParseAddr(targetHost); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			a4 := ip.As4()
			req = append(req, 0x01)
			req = append(req, a4[:]...)
		} else {
			a16 := ip.As16()
			req = append(req, 0x04)
			req = append(req, a16[:]...)
		}
	} else {
		if len(targetHost) > 255 {
			return nil, fmt.Errorf("socks5 target hostname too long (%d bytes)", len(targetHost))
		}
		req = append(req, 0x03, byte(len(targetHost)))
		req = append(req, targetHost...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(targetPort))
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("%w: write socks5 connect: %v", ErrProxyUnreachable, err)
	}

	// 3. 读取 4 字节响应头 + BND.ADDR + BND.PORT
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		if isTimeoutErr(err) {
			return nil, &ProxyTargetError{Category: "timeout", Message: "socks5 CONNECT response timed out"}
		}
		return nil, fmt.Errorf("%w: read socks5 connect reply: %v", ErrProxyUnreachable, err)
	}
	if hdr[0] != 0x05 {
		return nil, fmt.Errorf("%w: unexpected socks5 version %d", ErrProxyUnreachable, hdr[0])
	}

	var addrLen int
	switch hdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return nil, fmt.Errorf("%w: read socks5 bound domain len: %v", ErrProxyUnreachable, err)
		}
		addrLen = int(lb[0])
	default:
		return nil, fmt.Errorf("%w: unsupported socks5 address type 0x%02x", ErrProxyUnreachable, hdr[3])
	}
	discard := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, discard); err != nil {
		return nil, fmt.Errorf("%w: read socks5 bound address: %v", ErrProxyUnreachable, err)
	}

	if hdr[1] != 0x00 {
		cat := "proxy"
		switch hdr[1] {
		case 0x05:
			cat = "refused"
		case 0x03, 0x04:
			cat = "unreachable"
		case 0x06:
			cat = "timeout"
		}
		return nil, &ProxyTargetError{
			Category:   cat,
			SOCKSReply: hdr[1],
			Message:    fmt.Sprintf("socks5 CONNECT failed with reply 0x%02x", hdr[1]),
		}
	}

	return conn, nil
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
