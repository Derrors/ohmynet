package ingress

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	proxyproto "github.com/pires/go-proxyproto"
)

const (
	// ingressMaxConnections 限制单个监听器（direct 或 frp）的最大并发 TCP 连接数，
	// 防止连接洪泛或大量慢连接耗尽文件描述符与内存。
	ingressMaxConnections = 1024
	// ingressReadHeaderTimeout 限制读取 HTTP 请求头的最长时间（10 秒），抵御慢速请求头攻击；
	// 严禁设置整体 ReadTimeout/WriteTimeout，以免切断 SSE、WebSocket 与大文件传输。
	ingressReadHeaderTimeout = 10 * time.Second
	// ingressIdleTimeout 限制 Keep-Alive 空闲连接的最长存活时间（120 秒），
	// 避免大量空闲连接长期占用并发连接上限。
	ingressIdleTimeout = 120 * time.Second
	// ingressMaxConcurrentStreams 限制单条 HTTP/2 连接的并发流上限（100），
	// 防止单连接多路复用放大后端并发压力与内存开销。
	ingressMaxConcurrentStreams = 100
	// ingressMaxHeaderBytes 限制单条请求头最大字节数（64 KiB）。
	ingressMaxHeaderBytes = 64 * 1024
)

// limitListener 为单个 net.Listener 提供并发连接数上限：达到上限后后续 Accept 阻塞等待空槽，
// 已有连接不受影响；Close() 时立即唤醒等待中的 Accept，避免停机阻塞。
type limitListener struct {
	net.Listener
	sem       chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func newLimitListener(ln net.Listener, maxConns int) net.Listener {
	if maxConns <= 0 {
		return ln
	}
	return &limitListener{
		Listener: ln,
		sem:      make(chan struct{}, maxConns),
		done:     make(chan struct{}),
	}
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case l.sem <- struct{}{}:
	}

	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitListenerConn{
		Conn:    c,
		release: l.release,
	}, nil
}

func (l *limitListener) release() {
	<-l.sem
}

func (l *limitListener) Close() error {
	err := l.Listener.Close()
	l.closeOnce.Do(func() { close(l.done) })
	return err
}

type limitListenerConn struct {
	net.Conn
	release   func()
	closeOnce sync.Once
}

func (c *limitListenerConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(c.release)
	return err
}

type compiledRoute struct {
	id                    string
	hostname              string
	upstreamURL           *url.URL
	upstreamTLSSkipVerify bool
	access                string
	basicAuthSecretID     string
	proxy                 *httputil.ReverseProxy
	// directCounter / frpCounter 指向 InboundStatsRegistry 中按 (route_id, listener_type) 持久保存的计数器，
	// 路由重建后复用同一指针，热路径无需查 map 或加锁（M7 D2）。
	directCounter *RouteCounter
	frpCounter    *RouteCounter
}

func (r *compiledRoute) counterFor(isFRP bool) *RouteCounter {
	if isFRP {
		return r.frpCounter
	}
	return r.directCounter
}

type routeTable struct {
	exact     map[string]*compiledRoute
	wildcards map[string]*compiledRoute // suffix without "*."
	total     int
}

func (rt *routeTable) match(host string) *compiledRoute {
	if rt == nil || host == "" {
		return nil
	}
	if r, ok := rt.exact[host]; ok {
		return r
	}
	if dot := strings.IndexByte(host, '.'); dot > 0 && dot+1 < len(host) {
		if r, ok := rt.wildcards[host[dot+1:]]; ok {
			return r
		}
	}
	return nil
}

type activeListener struct {
	listenerType string
	configAddr   string
	boundAddr    string
	server       *http.Server
	rawListener  net.Listener
	done         chan struct{}
	errMsg       string
}

func (s *Service) buildReverseProxy(targetURL *url.URL, skipVerify bool, stripAuth bool, allowAdminUI bool) *httputil.ReverseProxy {
	var transport http.RoundTripper
	switch {
	case allowAdminUI && skipVerify:
		transport = s.transportSkipVerify
	case allowAdminUI && !skipVerify:
		transport = s.transportSecure
	case !allowAdminUI && skipVerify:
		transport = s.transportSkipVerifyNoAdmin
	default:
		transport = s.transportSecureNoAdmin
	}

	return &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // 支持 SSE / 流式响应实时刷出
		Rewrite: func(pr *httputil.ProxyRequest) {
			// 先删除所有客户端传入的代理来源头与内部协议头，防止伪造源地址、代理链或接入协议。
			stripClientForwardedHeaders(pr.Out.Header)

			pr.SetURL(targetURL)
			pr.SetXForwarded()

			// 显式覆盖而非追加（Go SetXForwarded 会读取 pr.In.Header["X-Forwarded-For"] 并追加）
			clientIP := extractClientIPString(pr.In.RemoteAddr)
			if clientIP != "" {
				pr.Out.Header.Set("X-Forwarded-For", clientIP)
			} else {
				pr.Out.Header.Del("X-Forwarded-For")
			}
			proto := "http"
			if pr.In.TLS != nil {
				proto = "https"
			}
			pr.Out.Header.Set("X-Forwarded-Proto", proto)
			if pr.In.Host != "" {
				pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			}
			// 再次确保 Forwarded 与 X-Real-IP 不被透传
			pr.Out.Header.Del("Forwarded")
			pr.Out.Header.Del("X-Real-IP")

			// 管理界面专属路由：保留原始 Host 以便控制面同源校验与 CSP 匹配访问域名，
			// 仅通过上下文传递接入协议，由 Transport 在拨号确认目标确为管理监听后才注入内部令牌头。
			if allowAdminUI {
				if pr.In.Host != "" {
					pr.Out.Host = pr.In.Host
				}
				pr.Out = pr.Out.WithContext(context.WithValue(pr.Out.Context(), ingressAdminProtoCtxKey{}, proto))
			}

			// basic_auth 路由在转发给上游前必须删除 Authorization 头
			if stripAuth {
				pr.Out.Header.Del("Authorization")
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			safePath := redact.SanitizeSubRequestPathWithBase(targetURL, r)
			if errors.Is(err, ErrAdminUIProtected) {
				s.logger.Warn("ingress blocked upstream request targeting admin UI at dial time",
					"host", stripHostPortLower(r.Host),
					"path", safePath,
				)
				http.Error(w, "forbidden: upstream targets ohmynet admin UI", http.StatusForbidden)
				return
			}
			s.logger.Warn("ingress upstream proxy error",
				"host", stripHostPortLower(r.Host),
				"path", safePath,
				"error", redact.SanitizeSubErrorWithBase(targetURL, r, err),
			)
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
}

func stripClientForwardedHeaders(h http.Header) {
	h.Del("Forwarded")
	h.Del("X-Real-IP")
	h.Del(streamguard.HeaderIngressProto)
	h.Del(streamguard.HeaderIngressToken)
	for k := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-forwarded-") || strings.HasPrefix(lk, "x-ohmynet-ingress-") {
			h.Del(k)
		}
	}
}

func (s *Service) newIngressHandler(listenerType string) http.Handler {
	isFRP := listenerType == ListenerFRP
	var unmatchedCtr *RouteCounter
	if s.inboundStats != nil {
		unmatchedCtr = s.inboundStats.UnmatchedCounter(listenerType)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.now()
		ctr := unmatchedCtr
		var matchedCtr *RouteCounter
		var matchedUpstreamURL *url.URL
		rw := newAccessLogResponseWriter(w, unmatchedCtr)
		clientAddr, clientIPStr := parseClientIP(r.RemoteAddr)
		reqHost := stripHostPortLower(r.Host)

		defer func() {
			status := int(rw.status.Load())
			written := rw.bytes.Load()
			if ctr != nil && !rw.hijacked.Load() {
				ctr.recordResponse(status, false)
			}
			// M7 R1 S1：在 recordResponse（或 Hijack 内 activeWS.Add(1)）之后才递减 inflight，
			// 确保已删除路由上的慢响应或延迟 Hijack 在途请求不会被 SwapDeltas 提前回收。
			if matchedCtr != nil {
				matchedCtr.inflight.Add(-1)
			}
			durMs := s.now().Sub(start).Milliseconds()
			// 访问日志只记录时间、监听类型、客户端 IP、Host、方法、脱敏后的路径（不含查询串与 /sub/* token）、状态码、字节数、耗时
			s.accessLogger.Info("ingress access",
				slog.String("listener", listenerType),
				slog.String("client_ip", clientIPStr),
				slog.String("host", reqHost),
				slog.String("method", r.Method),
				slog.String("path", redact.SanitizeSubRequestPathWithBase(matchedUpstreamURL, r)),
				slog.Int("status", status),
				slog.Int64("bytes", written),
				slog.Int64("duration_ms", durMs),
			)
		}()

		// 1. Host 与 SNI 必须严格一致（忽略端口、不区分大小写），否则返回 421 Misdirected Request（M3a §4.3）
		if r.TLS == nil {
			http.Error(rw, "TLS required", http.StatusMisdirectedRequest)
			return
		}
		sni := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.TLS.ServerName), "."))
		if sni == "" || reqHost == "" || reqHost != sni {
			http.Error(rw, "misdirected request: Host does not match TLS SNI", http.StatusMisdirectedRequest)
			return
		}

		// 2. 匹配已启用路由（精确匹配优先，其次单层通配符）
		table := s.routes.Load()
		route := table.match(reqHost)
		if route == nil {
			http.Error(rw, "route not found", http.StatusNotFound)
			return
		}
		matchedUpstreamURL = route.upstreamURL
		if routeCtr := route.counterFor(isFRP); routeCtr != nil {
			routeCtr.inflight.Add(1)
			matchedCtr = routeCtr
			ctr = routeCtr
			rw.counter = routeCtr
		}

		// 3. 访问控制策略校验
		switch route.access {
		case AccessPublic:
			// 直接放行
		case AccessLANOnly:
			if !s.allowLANOnly(listenerType, clientAddr) {
				http.Error(rw, "forbidden: lan_only access denied", http.StatusForbidden)
				return
			}
		case AccessBasicAuth:
			if !s.checkBasicAuth(r.Context(), rw, r, route, clientIPStr) {
				return
			}
		default:
			http.Error(rw, "forbidden", http.StatusForbidden)
			return
		}

		// 4. 包装请求体并反向代理转发（M7 D2：仅在非空请求体时套入无锁计数包装器）
		if ctr != nil && r.Body != nil && r.Body != http.NoBody {
			r.Body = &countingReadCloser{ReadCloser: r.Body, bytesIn: &ctr.bytesIn}
		}
		route.proxy.ServeHTTP(rw, r)
	})
}

// allowLANOnly 执行 lan_only 访问控制：
//   - frp 监听上一律拒绝（经由 frp 均为外部访客，绝不因 PROXY 头声称私网地址而放行）；
//   - direct 监听复用 netx.Manager.CheckDirectLANPeer，与 /sub 保持完全一致的局域网直连对端判定。
func (s *Service) allowLANOnly(listenerType string, clientAddr netip.Addr) bool {
	if listenerType != ListenerDirect {
		return false
	}
	if s.netMgr == nil {
		return false
	}
	allowed, reason, err := s.netMgr.CheckDirectLANPeer(clientAddr)
	if err != nil {
		s.logger.Warn("ingress lan_only peer check failed; denying request",
			"reason", reason,
			"error", err,
		)
		return false
	}
	return allowed
}

func (s *Service) checkBasicAuth(ctx context.Context, w http.ResponseWriter, r *http.Request, route *compiledRoute, clientIP string) bool {
	// 已通过验证并命中验证缓存的客户端直接放行，不受同出口地址失败限流影响。
	user, pass, ok := r.BasicAuth()
	if ok {
		cacheKey := s.basicAuthCacheKey(route.basicAuthSecretID, user, pass)
		if s.isBasicAuthVerifiedCached(cacheKey) {
			return true
		}
	}

	if s.rateLimiter.IsLimited(clientIP) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
		return false
	}

	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="ohmynet"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return false
	}

	cacheKey := s.basicAuthCacheKey(route.basicAuthSecretID, user, pass)

	// 原子检查并预占失败配额，防止并发暴力破解在 bcrypt 校验完成前绕过限流阈值（TOCTOU）。
	if !s.rateLimiter.Acquire(clientIP) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
		return false
	}

	stored, err := s.resolveBasicAuthSecret(ctx, route.basicAuthSecretID)
	if err != nil {
		s.rateLimiter.Release(clientIP)
		s.logger.Warn("failed to resolve basic_auth secret for ingress route", "route_id", route.id, "error", err)
		w.Header().Set("WWW-Authenticate", `Basic realm="ohmynet"`)
		http.Error(w, "authentication unavailable", http.StatusUnauthorized)
		return false
	}

	if !s.verifyBasicAuthFn(stored, user, pass) {
		w.Header().Set("WWW-Authenticate", `Basic realm="ohmynet"`)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return false
	}
	s.rateLimiter.Release(clientIP)
	s.cacheBasicAuthVerified(cacheKey)
	return true
}

func (s *Service) effectiveMaxConnections() int {
	if s.maxConnectionsOverride > 0 {
		return s.maxConnectionsOverride
	}
	return ingressMaxConnections
}

func (s *Service) effectiveReadHeaderTimeout() time.Duration {
	if s.readHeaderTimeoutOverride > 0 {
		return s.readHeaderTimeoutOverride
	}
	return ingressReadHeaderTimeout
}

func (s *Service) startListener(listenerType, addr string) (*activeListener, error) {
	tcpLn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}

	readHeaderTimeout := s.effectiveReadHeaderTimeout()
	var baseLn net.Listener = newLimitListener(tcpLn, s.effectiveMaxConnections())
	if listenerType == ListenerFRP {
		// frp 监听必须要求每个连接先发 PROXY protocol v1 或 v2 头，否则关闭连接；
		// 仅信任 PROXY 头中的源地址。
		baseLn = &proxyproto.Listener{
			Listener: baseLn,
			ConnPolicy: func(proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
				return proxyproto.REQUIRE, nil
			},
			ReadHeaderTimeout: readHeaderTimeout,
		}
	}
	// direct 监听严禁挂载 proxyproto.Listener，绝不解析客户端发来的 PROXY 头。

	tlsLn := tls.NewListener(baseLn, s.certStore.BuildTLSConfig())

	// 两类监听统一设置并发连接上限（1024）、ReadHeaderTimeout（10s）、IdleTimeout（120s）、
	// HTTP/2 MaxConcurrentStreams（100）与 MaxHeaderBytes（64 KiB）；
	// 不设整体 ReadTimeout / WriteTimeout 以完整支持流式响应、WebSocket 与大文件传输。
	srv := &http.Server{
		Handler:           s.newIngressHandler(listenerType),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       ingressIdleTimeout,
		MaxHeaderBytes:    ingressMaxHeaderBytes,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: ingressMaxConcurrentStreams,
		},
		ErrorLog: slog.NewLogLogger(s.logger.Handler(), slog.LevelDebug),
	}

	al := &activeListener{
		listenerType: listenerType,
		configAddr:   addr,
		boundAddr:    tcpLn.Addr().String(),
		server:       srv,
		rawListener:  tlsLn,
		done:         make(chan struct{}),
	}

	go func() {
		defer close(al.done)
		if serveErr := srv.Serve(tlsLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && !errors.Is(serveErr, net.ErrClosed) {
			s.logger.Warn("ingress listener stopped with error", "type", listenerType, "addr", addr, "error", serveErr)
		}
	}()

	return al, nil
}

func (al *activeListener) stop(ctx context.Context) {
	if al == nil {
		return
	}
	if al.server != nil {
		_ = al.server.Shutdown(ctx)
	}
	if al.rawListener != nil {
		_ = al.rawListener.Close()
	}
	if al.done != nil {
		select {
		case <-al.done:
		case <-ctx.Done():
			if al.server != nil {
				_ = al.server.Close()
			}
		}
	}
}

func parseClientIP(remoteAddr string) (netip.Addr, string) {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	// 保留 IPv6 zone 供 netx.CheckDirectLANPeer 做链路本地物理网卡 zone 校验；
	// 返回给 X-Forwarded-For / 访问日志 / 限流器的字符串则剥离 zone。
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return ip, ip.WithZone("").String()
	}
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	return netip.Addr{}, host
}

func extractClientIPString(remoteAddr string) string {
	_, s := parseClientIP(remoteAddr)
	return s
}

// accessLogResponseWriter 以无锁原子方式记录状态码与响应体字节数，
// 同时完整透传 Flusher、Hijacker 与 Unwrap，保证 SSE 流式响应与 WebSocket 升级不受影响，
// 并在 Hijack() 成功后即时记入 ws_upgrades 并用 wsCountingConn 边传边计双向载荷（M7 D2）。
type accessLogResponseWriter struct {
	http.ResponseWriter
	counter     *RouteCounter
	status      atomic.Int32
	bytes       atomic.Int64
	wroteHeader atomic.Bool
	hijacked    atomic.Bool
}

func newAccessLogResponseWriter(w http.ResponseWriter, ctr *RouteCounter) *accessLogResponseWriter {
	rw := &accessLogResponseWriter{
		ResponseWriter: w,
		counter:        ctr,
	}
	rw.status.Store(http.StatusOK)
	return rw
}

func (w *accessLogResponseWriter) WriteHeader(code int) {
	// 1xx 临时信息响应（100 Continue / 102 Processing / 103 Early Hints 等，不含 101 Switching Protocols）
	// 并非最终 HTTP 响应头，不得锁存 wroteHeader 或覆盖最终状态码。
	isInterim1xx := code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols
	if !isInterim1xx && w.wroteHeader.CompareAndSwap(false, true) {
		w.status.Store(int32(code))
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *accessLogResponseWriter) Write(p []byte) (int, error) {
	w.wroteHeader.Store(true)
	n, err := w.ResponseWriter.Write(p)
	if n > 0 {
		w.bytes.Add(int64(n))
		if w.counter != nil {
			w.counter.bytesOut.Add(int64(n))
		}
	}
	return n, err
}

func (w *accessLogResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *accessLogResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("underlying ResponseWriter does not support Hijack")
	}
	conn, brw, err := h.Hijack()
	if err != nil {
		return nil, nil, err
	}
	if w.hijacked.CompareAndSwap(false, true) {
		w.wroteHeader.Store(true)
		w.status.Store(http.StatusSwitchingProtocols)
		if w.counter != nil {
			// 在升级发生的当分钟即刻记入 requests + ws_upgrades（不计入 status_*），无需等待长连接关闭。
			w.counter.recordResponse(http.StatusSwitchingProtocols, true)
			w.counter.activeWS.Add(1)
			conn = &wsCountingConn{Conn: conn, ctr: w.counter}
		}
	}
	return conn, brw, nil
}

func (w *accessLogResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
