package ingress

import (
	"bufio"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	proxyproto "github.com/pires/go-proxyproto"
)

const (
	// ingressMaxConnections 限制单个监听器（direct 或 frp）的最大并发 TCP 连接总数，
	// 防止连接洪泛或大量慢连接耗尽文件描述符与内存。
	ingressMaxConnections = 1024
	// ingressMaxConnectionsPerSource 限制单个来源（IPv4 按单地址、IPv6 按 /64 前缀；
	// direct 按 TCP 对端计，frp 在 proxyproto 解析头后按 PROXY 源地址计）在单个监听器上的最大并发连接数，
	// 防止单一来源占满全局连接名额。
	ingressMaxConnectionsPerSource = 64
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

	// basicAuthBypassCookieName 为 Basic Auth 验证成功后下发的签名 Cookie 名称；
	// 使用 __Host- 前缀配合 Secure/HttpOnly/SameSite=Lax 约束，转发给后端前一律剥离。
	basicAuthBypassCookieName = "__Host-ohmynet_ba"
	// basicAuthBypassCookieTTL 为免限流签名 Cookie 有效期（12 小时）。
	basicAuthBypassCookieTTL = 12 * time.Hour
)

var errPerSourceConnLimit = errors.New("ingress per-source connection limit exceeded")

// connLimiter 管理单个监听器的全局并发连接数、按来源并发连接数（IPv6 按 /64 聚合）
// 以及按进入空闲时间排序的 Keep-Alive 连接队列；全局名额用满时优先关闭最早进入空闲的连接以腾出名额。
type connLimiter struct {
	maxTotal     int
	maxPerSource int

	mu          sync.Mutex
	activeTotal int
	perSource   map[string]int
	idleList    *list.List
	idleMap     map[net.Conn]*list.Element
	closed      bool

	notifyCh  chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func newConnLimiter(maxTotal, maxPerSource int) *connLimiter {
	if maxTotal <= 0 {
		maxTotal = ingressMaxConnections
	}
	if maxPerSource <= 0 {
		maxPerSource = ingressMaxConnectionsPerSource
	}
	return &connLimiter{
		maxTotal:     maxTotal,
		maxPerSource: maxPerSource,
		perSource:    make(map[string]int),
		idleList:     list.New(),
		idleMap:      make(map[net.Conn]*list.Element),
		notifyCh:     make(chan struct{}, 1),
		done:         make(chan struct{}),
	}
}

func sourceKeyFromAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	_, ipStr := parseClientIP(addr.String())
	if ipStr == "" {
		return ""
	}
	return rateLimitKey(ipStr)
}

func (l *connLimiter) signal() {
	select {
	case l.notifyCh <- struct{}{}:
	default:
	}
}

func (l *connLimiter) close() {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	l.closeOnce.Do(func() { close(l.done) })
	l.signal()
}

// tryAcquireSource 尝试为给定来源占用一个单来源并发连接名额。
func (l *connLimiter) tryAcquireSource(sourceKey string) bool {
	if sourceKey == "" {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.perSource[sourceKey] >= l.maxPerSource {
		return false
	}
	l.perSource[sourceKey]++
	return true
}

func (l *connLimiter) releaseSource(sourceKey string) {
	if sourceKey == "" {
		return
	}
	l.mu.Lock()
	if n := l.perSource[sourceKey]; n <= 1 {
		delete(l.perSource, sourceKey)
	} else {
		l.perSource[sourceKey] = n - 1
	}
	l.mu.Unlock()
}

// acquireGlobalWithOptionalSource 为新到达的连接占用全局名额；若 enforceSource 为真（direct 监听），
// 先校验单来源上限（防止超限来源挤占其他来源的空闲连接），再在全局名额满时优先淘汰最早进入空闲的连接。
// 返回 (accepted, err)：accepted=false 表示被单来源上限拒绝，调用方应关闭连接并继续 Accept。
func (l *connLimiter) acquireGlobalWithOptionalSource(sourceKey string, enforceSource bool) (bool, error) {
	for {
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return false, net.ErrClosed
		}
		if enforceSource && sourceKey != "" && l.perSource[sourceKey] >= l.maxPerSource {
			l.mu.Unlock()
			return false, nil
		}
		if l.activeTotal < l.maxTotal {
			l.activeTotal++
			if enforceSource && sourceKey != "" {
				l.perSource[sourceKey]++
			}
			l.mu.Unlock()
			return true, nil
		}
		// 全局名额已满：优先关闭最早进入空闲状态的 Keep-Alive 连接以腾出名额。
		if front := l.idleList.Front(); front != nil {
			evicted := front.Value.(net.Conn)
			l.idleList.Remove(front)
			delete(l.idleMap, evicted)
			l.mu.Unlock()
			_ = evicted.SetDeadline(time.Now())
			_ = evicted.Close()
			continue
		}
		l.mu.Unlock()

		select {
		case <-l.done:
			return false, net.ErrClosed
		case <-l.notifyCh:
		}
	}
}

func (l *connLimiter) releaseGlobal(sourceKey string) {
	l.mu.Lock()
	if l.activeTotal > 0 {
		l.activeTotal--
	}
	if sourceKey != "" {
		if n := l.perSource[sourceKey]; n <= 1 {
			delete(l.perSource, sourceKey)
		} else {
			l.perSource[sourceKey] = n - 1
		}
	}
	l.mu.Unlock()
	l.signal()
}

// onConnState 接入 http.Server.ConnState，维护按进入空闲时间先后排序的空闲连接队列。
func (l *connLimiter) onConnState(c net.Conn, state http.ConnState) {
	if l == nil || c == nil {
		return
	}
	l.mu.Lock()
	switch state {
	case http.StateIdle:
		if elem, exists := l.idleMap[c]; exists {
			l.idleList.MoveToBack(elem)
		} else {
			l.idleMap[c] = l.idleList.PushBack(c)
		}
		l.mu.Unlock()
		l.signal()
		return
	case http.StateActive, http.StateHijacked, http.StateClosed:
		if elem, exists := l.idleMap[c]; exists {
			l.idleList.Remove(elem)
			delete(l.idleMap, c)
		}
	}
	l.mu.Unlock()
}

// trackedListener 包装底层 TCP 监听器，在新连接到达后执行全局上限（含空闲连接腾退）与 direct 按来源上限控制。
type trackedListener struct {
	net.Listener
	limiter       *connLimiter
	enforceSource bool
}

func newTrackedListener(ln net.Listener, limiter *connLimiter, enforceSource bool) net.Listener {
	return &trackedListener{
		Listener:      ln,
		limiter:       limiter,
		enforceSource: enforceSource,
	}
}

func (l *trackedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		srcKey := ""
		if l.enforceSource {
			srcKey = sourceKeyFromAddr(c.RemoteAddr())
		}
		accepted, err := l.limiter.acquireGlobalWithOptionalSource(srcKey, l.enforceSource)
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		if !accepted {
			_ = c.Close()
			continue
		}
		return &trackedConn{
			Conn:      c,
			limiter:   l.limiter,
			sourceKey: srcKey,
		}, nil
	}
}

func (l *trackedListener) Close() error {
	l.limiter.close()
	return l.Listener.Close()
}

type trackedConn struct {
	net.Conn
	limiter   *connLimiter
	sourceKey string
	closeOnce sync.Once
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		c.limiter.releaseGlobal(c.sourceKey)
	})
	return err
}

// frpSourceLimitListener 位于 proxyproto.Listener 之上，在每条连接完成 PROXY protocol 头解析后
// 按头中的客户端源地址（IPv6 按 /64 聚合）执行单来源并发连接数上限，不阻塞主 Accept 循环。
type frpSourceLimitListener struct {
	net.Listener
	limiter *connLimiter
}

func (l *frpSourceLimitListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	pc, ok := c.(*proxyproto.Conn)
	if !ok {
		return c, nil
	}
	return &frpSourceLimitConn{
		Conn:    pc,
		limiter: l.limiter,
	}, nil
}

type frpSourceLimitConn struct {
	*proxyproto.Conn
	limiter   *connLimiter
	mu        sync.Mutex
	checked   bool
	closed    bool
	sourceKey string
	rejectErr error
}

func (c *frpSourceLimitConn) ensureSourceQuota() error {
	c.mu.Lock()
	if c.checked {
		err := c.rejectErr
		c.mu.Unlock()
		return err
	}
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.mu.Unlock()

	// 在不持锁的情况下解析 PROXY protocol 头（受 proxyproto ReadHeaderTimeout 保护）。
	hdr := c.Conn.ProxyHeader()

	c.mu.Lock()
	if c.checked {
		err := c.rejectErr
		c.mu.Unlock()
		return err
	}
	if c.closed {
		c.checked = true
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.checked = true
	if hdr != nil && !hdr.Command.IsLocal() && hdr.SourceAddr != nil {
		key := sourceKeyFromAddr(hdr.SourceAddr)
		if !c.limiter.tryAcquireSource(key) {
			c.rejectErr = errPerSourceConnLimit
			c.mu.Unlock()
			_ = c.Conn.Close()
			return errPerSourceConnLimit
		}
		c.sourceKey = key
	}
	c.mu.Unlock()
	return nil
}

func (c *frpSourceLimitConn) Read(b []byte) (int, error) {
	if err := c.ensureSourceQuota(); err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

func (c *frpSourceLimitConn) Write(b []byte) (int, error) {
	if err := c.ensureSourceQuota(); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

func (c *frpSourceLimitConn) Close() error {
	c.mu.Lock()
	wasClosed := c.closed
	c.closed = true
	key := c.sourceKey
	c.sourceKey = ""
	c.mu.Unlock()
	if key != "" {
		c.limiter.releaseSource(key)
	}
	if !wasClosed {
		return c.Conn.Close()
	}
	return nil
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

			// 转发给后端前一律剥离 ingress 内部 Basic Auth 免限流 Cookie，防止泄漏给上游服务。
			stripCookieByName(pr.Out.Header, basicAuthBypassCookieName)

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

func stripCookieByName(h http.Header, targetName string) {
	vals := h.Values("Cookie")
	if len(vals) == 0 {
		return
	}
	var keptParts []string
	for _, raw := range vals {
		for _, part := range strings.Split(raw, ";") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			name, _, _ := strings.Cut(trimmed, "=")
			if strings.TrimSpace(name) == targetName {
				continue
			}
			keptParts = append(keptParts, trimmed)
		}
	}
	if len(keptParts) == 0 {
		h.Del("Cookie")
		return
	}
	h.Set("Cookie", strings.Join(keptParts, "; "))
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
		if s.lanTopoWarn == nil || s.lanTopoWarn.ShouldLog(reason, s.now()) {
			s.logger.Warn("ingress lan_only peer check failed; denying request",
				"reason", reason,
				"error", err,
			)
		}
		return false
	}
	return allowed
}

func (s *Service) computeBasicAuthCookieMAC(route *compiledRoute, credDigest [32]byte, expUnix int64) []byte {
	h := hmac.New(sha256.New, s.basicAuthCookieKey[:])
	_, _ = h.Write([]byte("ohmynet-ba-cookie-v1\x00"))
	_, _ = h.Write([]byte(strconv.FormatUint(s.authEpoch.Load(), 10)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(route.id))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(route.hostname))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(route.basicAuthSecretID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(credDigest[:])
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strconv.FormatInt(expUnix, 10)))
	return h.Sum(nil)
}

func (s *Service) signBasicAuthBypassCookie(route *compiledRoute, credDigest [32]byte, expUnix int64) string {
	mac := s.computeBasicAuthCookieMAC(route, credDigest, expUnix)
	return strconv.FormatInt(expUnix, 10) + "." + base64.RawURLEncoding.EncodeToString(mac)
}

func (s *Service) setBasicAuthBypassCookie(w http.ResponseWriter, route *compiledRoute, credDigest [32]byte) {
	exp := s.now().Add(basicAuthBypassCookieTTL)
	http.SetCookie(w, &http.Cookie{
		Name:     basicAuthBypassCookieName,
		Value:    s.signBasicAuthBypassCookie(route, credDigest, exp.Unix()),
		Path:     "/",
		MaxAge:   int(basicAuthBypassCookieTTL / time.Second),
		Expires:  exp.UTC(),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Service) matchBasicAuthBypassCookie(r *http.Request, route *compiledRoute, credDigest [32]byte) (bool, time.Duration) {
	now := s.now()
	nowUnix := now.Unix()
	for _, c := range r.Cookies() {
		if c.Name != basicAuthBypassCookieName {
			continue
		}
		expStr, sigB64, ok := strings.Cut(c.Value, ".")
		if !ok || expStr == "" || sigB64 == "" {
			continue
		}
		expUnix, err := strconv.ParseInt(expStr, 10, 64)
		if err != nil || expUnix <= nowUnix {
			continue
		}
		gotSig, err := base64.RawURLEncoding.DecodeString(sigB64)
		if err != nil || len(gotSig) != sha256.Size {
			continue
		}
		wantSig := s.computeBasicAuthCookieMAC(route, credDigest, expUnix)
		if hmac.Equal(gotSig, wantSig) {
			return true, time.Unix(expUnix, 0).Sub(now)
		}
	}
	return false, 0
}

func (s *Service) checkBasicAuth(ctx context.Context, w http.ResponseWriter, r *http.Request, route *compiledRoute, clientIP string) bool {
	user, pass, hasBasic := r.BasicAuth()

	// 只有同时携带有效签名 Cookie 且 Authorization 与 Cookie 绑定凭据一致的请求，才跳过失败限流；
	// 放行前仍通过验证缓存或密钥库核验当前凭据有效（防止密码轮换后旧 Cookie 继续放行）。
	if hasBasic {
		credDigest := s.basicAuthCacheKey(route.basicAuthSecretID, user, pass)
		if validCookie, remTTL := s.matchBasicAuthBypassCookie(r, route, credDigest); validCookie {
			if !s.isBasicAuthVerifiedCached(credDigest) {
				stored, err := s.resolveBasicAuthSecret(ctx, route.basicAuthSecretID)
				if err != nil {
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
				s.cacheBasicAuthVerified(credDigest)
			}
			if remTTL < basicAuthBypassCookieTTL/2 {
				s.setBasicAuthBypassCookie(w, route, credDigest)
			}
			return true
		}
	}

	// 所有其余请求先过失败限流，再校验凭据；绝不得在限流前探测验证缓存。
	if s.rateLimiter.IsLimited(clientIP) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
		return false
	}

	if !hasBasic {
		w.Header().Set("WWW-Authenticate", `Basic realm="ohmynet"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return false
	}

	// 原子检查并预占失败配额，防止并发暴力破解在 bcrypt 校验完成前绕过限流阈值（TOCTOU）。
	if !s.rateLimiter.Acquire(clientIP) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many authentication failures", http.StatusTooManyRequests)
		return false
	}

	credDigest := s.basicAuthCacheKey(route.basicAuthSecretID, user, pass)
	if s.isBasicAuthVerifiedCached(credDigest) {
		s.rateLimiter.Release(clientIP)
		s.setBasicAuthBypassCookie(w, route, credDigest)
		return true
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
	s.cacheBasicAuthVerified(credDigest)
	s.setBasicAuthBypassCookie(w, route, credDigest)
	return true
}

func (s *Service) effectiveMaxConnections() int {
	if s.maxConnectionsOverride > 0 {
		return s.maxConnectionsOverride
	}
	return ingressMaxConnections
}

func (s *Service) effectiveMaxConnectionsPerSource() int {
	if s.maxConnsPerSourceOverride > 0 {
		return s.maxConnsPerSourceOverride
	}
	return ingressMaxConnectionsPerSource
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
	limiter := newConnLimiter(s.effectiveMaxConnections(), s.effectiveMaxConnectionsPerSource())
	var baseLn net.Listener = newTrackedListener(tcpLn, limiter, listenerType == ListenerDirect)
	if listenerType == ListenerFRP {
		// frp 监听必须要求每个连接先发 PROXY protocol v1 或 v2 头，否则关闭连接；
		// 仅信任 PROXY 头中的源地址，并在 proxyproto 解析完头后按该源地址执行单来源连接上限。
		ppLn := &proxyproto.Listener{
			Listener: baseLn,
			ConnPolicy: func(proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
				return proxyproto.REQUIRE, nil
			},
			ReadHeaderTimeout: readHeaderTimeout,
		}
		baseLn = &frpSourceLimitListener{
			Listener: ppLn,
			limiter:  limiter,
		}
	}
	// direct 监听严禁挂载 proxyproto.Listener，绝不解析客户端发来的 PROXY 头。

	tlsLn := tls.NewListener(baseLn, s.certStore.BuildTLSConfig())

	// 两类监听统一设置并发连接上限（全局 1024 / 单来源 64，满时优先关闭最早空闲连接）、
	// ReadHeaderTimeout（10s）、IdleTimeout（120s）、HTTP/2 MaxConcurrentStreams（100）与 MaxHeaderBytes（64 KiB）；
	// 不设整体 ReadTimeout / WriteTimeout 以完整支持流式响应、WebSocket 与大文件传输。
	srv := &http.Server{
		Handler:           s.newIngressHandler(listenerType),
		ConnState:         limiter.onConnState,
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
