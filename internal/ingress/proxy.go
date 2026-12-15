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
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	proxyproto "github.com/pires/go-proxyproto"
)

const (
	ingressReadHeaderTimeout = 10 * time.Second
	ingressIdleTimeout       = 120 * time.Second
	ingressMaxHeaderBytes    = 64 * 1024
)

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
	var transport *http.Transport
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
			// 并写入经进程内随机令牌签名的受信任协议头（绝不发往非管理外部上游）。
			if allowAdminUI {
				if pr.In.Host != "" {
					pr.Out.Host = pr.In.Host
				}
				if tok := s.ingressProtoTokenValue(); tok != "" {
					pr.Out.Header.Set(streamguard.HeaderIngressProto, proto)
					pr.Out.Header.Set(streamguard.HeaderIngressToken, tok)
				}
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
			if !s.lanChecker.Allow(listenerType, clientAddr) {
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

func (s *Service) checkBasicAuth(ctx context.Context, w http.ResponseWriter, r *http.Request, route *compiledRoute, clientIP string) bool {
	if s.rateLimiter.IsLimited(clientIP) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
		return false
	}

	user, pass, ok := r.BasicAuth()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="ohmynet"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return false
	}

	cacheKey := s.basicAuthCacheKey(route.basicAuthSecretID, user, pass)
	if s.isBasicAuthVerifiedCached(cacheKey) {
		return true
	}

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

func (s *Service) startListener(listenerType, addr string) (*activeListener, error) {
	tcpLn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}

	var baseLn net.Listener = tcpLn
	if listenerType == ListenerFRP {
		// M3a §4.1：frp 监听必须要求每个连接先发 PROXY protocol v1 或 v2 头，否则关闭连接；
		// 仅信任 PROXY 头中的源地址。
		baseLn = &proxyproto.Listener{
			Listener: tcpLn,
			ConnPolicy: func(proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
				return proxyproto.REQUIRE, nil
			},
			ReadHeaderTimeout: ingressReadHeaderTimeout,
		}
	}
	// direct 监听严禁挂载 proxyproto.Listener，绝不解析客户端发来的 PROXY 头。

	tlsLn := tls.NewListener(baseLn, s.certStore.BuildTLSConfig())

	// 两类监听统一设置 ReadHeaderTimeout 10s、IdleTimeout 120s、MaxHeaderBytes 64KB，
	// 严禁设置 WriteTimeout 以完整支持流式响应与 WebSocket。
	srv := &http.Server{
		Handler:           s.newIngressHandler(listenerType),
		ReadHeaderTimeout: ingressReadHeaderTimeout,
		IdleTimeout:       ingressIdleTimeout,
		MaxHeaderBytes:    ingressMaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(s.logger.Handler(), slog.LevelDebug),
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
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return ip, ip.String()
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
