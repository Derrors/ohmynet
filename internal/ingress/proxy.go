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
	"time"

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
			// 先删除所有客户端传入的代理来源头，防止伪造源地址或代理链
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
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			if pr.In.Host != "" {
				pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			}
			// 再次确保 Forwarded 与 X-Real-IP 不被透传
			pr.Out.Header.Del("Forwarded")
			pr.Out.Header.Del("X-Real-IP")

			// M3a §4.6：basic_auth 路由在转发给上游前必须删除 Authorization 头
			if stripAuth {
				pr.Out.Header.Del("Authorization")
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			if errors.Is(err, ErrAdminUIProtected) {
				s.logger.Warn("ingress blocked upstream request targeting admin UI at dial time",
					"host", stripHostPortLower(r.Host),
					"path", r.URL.Path,
				)
				http.Error(w, "forbidden: upstream targets ohmynet admin UI", http.StatusForbidden)
				return
			}
			s.logger.Warn("ingress upstream proxy error",
				"host", stripHostPortLower(r.Host),
				"path", r.URL.Path,
				"error", err.Error(),
			)
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
}

func stripClientForwardedHeaders(h http.Header) {
	h.Del("Forwarded")
	h.Del("X-Real-IP")
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-forwarded-") {
			h.Del(k)
		}
	}
}

func (s *Service) newIngressHandler(listenerType string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.now()
		rw := &accessLogResponseWriter{ResponseWriter: w, status: http.StatusOK}
		clientAddr, clientIPStr := parseClientIP(r.RemoteAddr)
		reqHost := stripHostPortLower(r.Host)

		defer func() {
			durMs := s.now().Sub(start).Milliseconds()
			// M3a §4.4：访问日志只记录时间、监听类型、客户端 IP、Host、方法、路径（不含查询串）、状态码、字节数、耗时
			s.accessLogger.Info("ingress access",
				slog.String("listener", listenerType),
				slog.String("client_ip", clientIPStr),
				slog.String("host", reqHost),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.Int("status", rw.status),
				slog.Int64("bytes", rw.bytes),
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

		// 4. 反向代理转发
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

	stored, err := s.resolveBasicAuthSecret(ctx, route.basicAuthSecretID)
	if err != nil {
		s.logger.Warn("failed to resolve basic_auth secret for ingress route", "route_id", route.id, "error", err)
		w.Header().Set("WWW-Authenticate", `Basic realm="ohmynet"`)
		http.Error(w, "authentication unavailable", http.StatusUnauthorized)
		return false
	}

	if !s.verifyBasicAuthFn(stored, user, pass) {
		exceeded := s.rateLimiter.RecordFailure(clientIP)
		if exceeded {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
			return false
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="ohmynet"`)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return false
	}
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

// accessLogResponseWriter 记录状态码与写入字节数，同时完整透传 Flusher、Hijacker 与 Unwrap，
// 保证 SSE 流式响应与 WebSocket 升级不受影响。
type accessLogResponseWriter struct {
	http.ResponseWriter
	status      int
	bytes       int64
	wroteHeader bool
	mu          sync.Mutex
}

func (w *accessLogResponseWriter) WriteHeader(code int) {
	w.mu.Lock()
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.mu.Unlock()
	w.ResponseWriter.WriteHeader(code)
}

func (w *accessLogResponseWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	w.mu.Unlock()
	n, err := w.ResponseWriter.Write(p)
	w.mu.Lock()
	w.bytes += int64(n)
	w.mu.Unlock()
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
	return h.Hijack()
}

func (w *accessLogResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
