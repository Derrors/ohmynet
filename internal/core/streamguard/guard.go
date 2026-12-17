// Package streamguard 统一实现实时流（流量 WebSocket、控制台日志 WebSocket、隧道日志 SSE）的
// 一次性短时票据、服务端协议同源校验、会话吊销代数、按用户连接槽与服务端保活。
package streamguard

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	// SubprotocolTicketPrefix 为 WebSocket 通过 Sec-WebSocket-Protocol 传递一次性票据的统一子协议前缀。
	SubprotocolTicketPrefix = "ohmynet-ticket."

	// CloseCodeSessionRevoked 为会话登出、改密或删除用户时主动断开 WebSocket 使用的应用关闭码。
	CloseCodeSessionRevoked = websocket.StatusCode(4003)

	// HeaderIngressProto 由本机 ingress 在转发管理界面请求时覆写，标明客户端接入协议（仅在令牌验证通过后采信）。
	HeaderIngressProto = "X-Ohmynet-Ingress-Proto"
	// HeaderIngressToken 为控制面进程启动时生成的随机进程内令牌，防止外部伪造协议头。
	HeaderIngressToken = "X-Ohmynet-Ingress-Token"

	// DefaultTicketTTL 为一次性实时流票据默认有效期。
	DefaultTicketTTL = 30 * time.Second
	// DefaultMaxTicketsPerUserPerMin 为单用户每分钟最多签发的票据次数。
	DefaultMaxTicketsPerUserPerMin = 30
	// DefaultTicketRateWindow 为票据签发滑动限速窗口。
	DefaultTicketRateWindow = 1 * time.Minute
	// DefaultMaxPendingTicketsPerUser 为单用户允许同时保留的未消费票据上限。
	DefaultMaxPendingTicketsPerUser = 10
	// DefaultMaxPendingTicketsGlobal 为全局未消费票据总数上限。
	DefaultMaxPendingTicketsGlobal = 1000
	// DefaultMaxConnsPerUser 为单用户允许同时保持的实时流并发连接数上限。
	DefaultMaxConnsPerUser = 8

	// DefaultWSPingInterval 为 WebSocket 服务端定期发送 Ping 保活帧的间隔。
	DefaultWSPingInterval = 25 * time.Second
	// DefaultWSPongTimeout 为等待客户端回应 Pong 帧的超时上限。
	DefaultWSPongTimeout = 10 * time.Second
	// DefaultSSEHeartbeatInterval 为 SSE 服务端发送注释心跳保活帧的间隔。
	DefaultSSEHeartbeatInterval = 25 * time.Second
)

var (
	// ErrTicketRateLimited 表示单用户短时间内申请过多一次性流票据。
	ErrTicketRateLimited = errors.New("too many stream ticket requests, please retry later")
	// ErrCrossOrigin 表示浏览器 Origin 与服务端实际协议/主机不同源。
	ErrCrossOrigin = errors.New("cross-origin stream connection rejected")
	// ErrTicketRequired 表示缺少一次性流票据。
	ErrTicketRequired = errors.New("stream ticket is required")
	// ErrTicketInvalid 表示票据不存在、已使用、已过期或作用域不匹配。
	ErrTicketInvalid = errors.New("invalid or expired stream ticket")
	// ErrForbiddenQueryToken 表示在 URL 查询参数中非法传递了长期 token。
	ErrForbiddenQueryToken = errors.New("query token is forbidden; use one-time stream ticket")
	// ErrForbiddenQueryTicket 表示 WebSocket 握手在 URL 查询参数中传递票据（仅允许 Sec-WebSocket-Protocol）。
	ErrForbiddenQueryTicket = errors.New("query ticket is forbidden for WebSocket; pass ticket via Sec-WebSocket-Protocol")
	// ErrSessionRevoked 表示用户已被删除或登录会话已变更（登出/改密）。
	ErrSessionRevoked = errors.New("stream session revoked")
	// ErrUserLookupFailed 表示查询用户会话状态时底层存储发生故障，无法完成会话校验。
	ErrUserLookupFailed = errors.New("stream session verification failed")
	// ErrTooManyConns 表示单用户并发实时流连接数达到上限。
	ErrTooManyConns = errors.New("too many concurrent stream connections for user")
	// ErrClosed 表示服务端正在关闭，不再接受新连接。
	ErrClosed = errors.New("server shutting down")
)

// TicketRateLimitError 携带按滑动窗口计算的精确退避等待秒数。
type TicketRateLimitError struct {
	RetryAfterSeconds int
}

func (e *TicketRateLimitError) Error() string { return ErrTicketRateLimited.Error() }
func (e *TicketRateLimitError) Unwrap() error { return ErrTicketRateLimited }

// TicketResponse 为签发一次性流票据的统一返回结构。
type TicketResponse struct {
	Ticket    string `json:"ticket"`
	ExpiresIn int    `json:"expires_in"`
}

// CloseReason 表示服务端主动关闭活跃实时流的原因。
type CloseReason int

const (
	// CloseReasonRevoked 表示用户被删除或登录会话（tokenKey）发生变更。
	CloseReasonRevoked CloseReason = iota + 1
	// CloseReasonShutdown 表示服务端优雅停机。
	CloseReasonShutdown
)

// UserLookupFunc 查询用户是否仍然存在及其当前会话 tokenKey。
// 仅当用户确认不存在时返回 exists=false, err=nil；数据库或 I/O 故障必须返回非空 err，不得伪装为会话吊销。
type UserLookupFunc func(userID string) (tokenKey string, exists bool, err error)

// Config 配置 Guard 的安全限额、时钟、用户校验回调与保活参数。
type Config struct {
	UserLookup               UserLookupFunc
	Clock                    func() time.Time
	IngressToken             string
	TicketTTL                time.Duration
	MaxTicketsPerUserPerMin  int
	MaxPendingTicketsPerUser int
	MaxPendingTicketsGlobal  int
	MaxConnsPerUser          int
	WSPingInterval           time.Duration
	WSPongTimeout            time.Duration
	SSEHeartbeatInterval     time.Duration
}

type verifiedSchemeCtxKey struct{}

// NewIngressProtoToken 生成 256-bit 加密随机十六进制令牌，供进程内 ingress 与控制面校验转发协议头。
func NewIngressProtoToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// WithVerifiedScheme 将经服务端校验可信的客户端接入协议（"http" / "https"）写入请求上下文。
func WithVerifiedScheme(ctx context.Context, scheme string) context.Context {
	s := strings.ToLower(strings.TrimSpace(scheme))
	if s != "http" && s != "https" {
		return ctx
	}
	return context.WithValue(ctx, verifiedSchemeCtxKey{}, s)
}

// VerifiedSchemeFromContext 读取已校验的服务端接入协议；未设置返回空字符串。
func VerifiedSchemeFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	s, _ := ctx.Value(verifiedSchemeCtxKey{}).(string)
	return s
}

// StripAndVerifyIngressProto 读取并立即从请求头剥离内部协议头与令牌头；
// 仅当令牌与 expectedToken 常量时间匹配时，才把该协议写入请求上下文。
func StripAndVerifyIngressProto(r *http.Request, expectedToken string) *http.Request {
	if r == nil {
		return nil
	}
	rawTok := strings.TrimSpace(r.Header.Get(HeaderIngressToken))
	rawProto := strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderIngressProto)))
	r.Header.Del(HeaderIngressToken)
	r.Header.Del(HeaderIngressProto)

	if expectedToken == "" || rawTok == "" {
		return r
	}
	if subtle.ConstantTimeCompare([]byte(rawTok), []byte(expectedToken)) != 1 {
		return r
	}
	if rawProto != "http" && rawProto != "https" {
		return r
	}
	return r.WithContext(WithVerifiedScheme(r.Context(), rawProto))
}

// IsViaIngress 判断请求是否经本机内置 ingress 转发（已通过中间件验证，或携带匹配的内部令牌头）。
func IsViaIngress(r *http.Request, expectedToken string) bool {
	if r == nil {
		return false
	}
	if s := VerifiedSchemeFromContext(r.Context()); s == "http" || s == "https" {
		return true
	}
	if expectedToken != "" {
		rawTok := strings.TrimSpace(r.Header.Get(HeaderIngressToken))
		rawProto := strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderIngressProto)))
		if rawTok != "" &&
			subtle.ConstantTimeCompare([]byte(rawTok), []byte(expectedToken)) == 1 &&
			(rawProto == "http" || rawProto == "https") {
			return true
		}
	}
	return false
}

// RequestScheme 返回服务端判定的实际请求协议（"https" 或 "http"）：
//  1. 若直连为 TLS（r.TLS != nil），返回 "https"；
//  2. 若上下文已有经校验的本机 ingress 协议，返回该协议；
//  3. 若调用方直接传入未经过中间件的请求且携带匹配 expectedToken 的本机 ingress 协议头，校验并剥离后返回；
//  4. 其余情况一律返回 "http"，绝不信任客户端自带的 X-Forwarded-Proto 或 Origin 协议。
func RequestScheme(r *http.Request, expectedToken string) string {
	if r == nil {
		return "http"
	}
	if r.TLS != nil {
		return "https"
	}
	if s := VerifiedSchemeFromContext(r.Context()); s == "http" || s == "https" {
		return s
	}
	if expectedToken != "" {
		rawTok := strings.TrimSpace(r.Header.Get(HeaderIngressToken))
		rawProto := strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderIngressProto)))
		r.Header.Del(HeaderIngressToken)
		r.Header.Del(HeaderIngressProto)
		if rawTok != "" &&
			subtle.ConstantTimeCompare([]byte(rawTok), []byte(expectedToken)) == 1 &&
			(rawProto == "http" || rawProto == "https") {
			return rawProto
		}
	}
	return "http"
}

// VerifySameOrigin 基于服务端判定的实际协议与 Host 校验浏览器 Origin 头，防御跨站与跨协议劫持。
// 非浏览器客户端（未携带 Origin 头）放行；携带 Origin 头时必须同时满足协议一致与主机端口一致。
func VerifySameOrigin(r *http.Request, expectedToken string) bool {
	if r == nil {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	originScheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if originScheme != "http" && originScheme != "https" {
		return false
	}
	if u.Host == "" {
		return false
	}
	reqHost := strings.TrimSpace(r.Host)
	if reqHost == "" {
		return false
	}

	serverScheme := RequestScheme(r, expectedToken)
	if originScheme != serverScheme {
		return false
	}
	return normalizeHostPort(u.Host, serverScheme) == normalizeHostPort(reqHost, serverScheme)
}

func normalizeHostPort(hostport, scheme string) string {
	h := strings.ToLower(strings.TrimSpace(hostport))
	host, port, err := net.SplitHostPort(h)
	if err != nil {
		return strings.Trim(h, "[]")
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		return strings.Trim(host, "[]")
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), port)
}

// ScrubSensitiveQueryParams 从请求 URL 的 RawQuery 与 RequestURI 中立即剥离 ticket 和 token 查询参数，
// 防止一次性票据或误传凭据落入 PocketBase _logs 或其他请求日志。
func ScrubSensitiveQueryParams(r *http.Request) {
	if r == nil || r.URL == nil {
		return
	}
	changed := false
	if r.URL.RawQuery != "" {
		q := r.URL.Query()
		if q.Has("ticket") {
			q.Del("ticket")
			changed = true
		}
		if q.Has("token") {
			q.Del("token")
			changed = true
		}
		if changed {
			r.URL.RawQuery = q.Encode()
			r.RequestURI = r.URL.RequestURI()
		}
	}
	if !changed && strings.Contains(r.RequestURI, "?") {
		lower := strings.ToLower(r.RequestURI)
		if strings.Contains(lower, "ticket=") || strings.Contains(lower, "token=") {
			r.RequestURI = r.URL.RequestURI()
		}
	}
}

// ExtractWSSubprotocolTicket 严格仅从 Sec-WebSocket-Protocol 子协议提取一次性票据。
// 无论成功或拒绝，均第一时间剥离 URL 中的 ?ticket= 和 ?token=；若查询串中携带了 ?token= 或 ?ticket= 一律拒绝。
func ExtractWSSubprotocolTicket(r *http.Request) (ticket string, matchedSubprotocol string, err error) {
	if r == nil {
		return "", "", ErrTicketRequired
	}
	var hadToken, hadTicket bool
	if r.URL != nil && r.URL.RawQuery != "" {
		q := r.URL.Query()
		hadToken = q.Has("token")
		hadTicket = q.Has("ticket")
		if hadToken || hadTicket {
			q.Del("token")
			q.Del("ticket")
			r.URL.RawQuery = q.Encode()
			r.RequestURI = r.URL.RequestURI()
		}
	}
	if hadToken {
		return "", "", ErrForbiddenQueryToken
	}
	if hadTicket {
		return "", "", ErrForbiddenQueryTicket
	}
	for _, hdr := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(hdr, ",") {
			p := strings.TrimSpace(part)
			if strings.HasPrefix(p, SubprotocolTicketPrefix) {
				if t := strings.TrimSpace(strings.TrimPrefix(p, SubprotocolTicketPrefix)); t != "" {
					return t, p, nil
				}
			}
		}
	}
	return "", "", ErrTicketRequired
}

// ExtractAndScrubQueryTicket 从 SSE 请求查询参数提取 ?ticket= 并立即将其从 r.URL 与 r.RequestURI 擦除。
// 若查询参数携带 ?token= 则同样擦除并返回 ErrForbiddenQueryToken。
func ExtractAndScrubQueryTicket(r *http.Request) (string, error) {
	if r == nil || r.URL == nil || r.URL.RawQuery == "" {
		return "", nil
	}
	q := r.URL.Query()
	hadToken := q.Has("token")
	hadTicket := q.Has("ticket")
	ticket := strings.TrimSpace(q.Get("ticket"))
	if hadToken || hadTicket {
		q.Del("token")
		q.Del("ticket")
		r.URL.RawQuery = q.Encode()
		r.RequestURI = r.URL.RequestURI()
	}
	if hadToken {
		return "", ErrForbiddenQueryToken
	}
	return ticket, nil
}

type issuedTicket struct {
	userID    string
	tokenKey  string
	scope     string
	expiresAt time.Time
}

type activeConn struct {
	id       uint64
	userID   string
	tokenKey string
	closeFn  func(CloseReason)
}

// Guard 管理某一类实时流端点的一次性票据、同源协议校验、会话吊销代数与每用户并发连接槽。
type Guard struct {
	userLookup               UserLookupFunc
	clock                    func() time.Time
	ticketTTL                time.Duration
	maxTicketsPerUserPerMin  int
	maxPendingTicketsPerUser int
	maxPendingTicketsGlobal  int
	maxConnsPerUser          int

	cfgMu                sync.RWMutex
	ingressToken         string
	wsPingInterval       time.Duration
	wsPongTimeout        time.Duration
	sseHeartbeatInterval time.Duration

	ticketMu      sync.Mutex
	tickets       map[string]issuedTicket
	ticketOrder   []string
	ticketsByUser map[string][]string
	ticketRate    map[string][]time.Time

	mu              sync.Mutex
	closed          bool
	nextID          uint64
	conns           map[uint64]*activeConn
	pendingConns    map[string]int
	revokeGen       map[string]uint64
	latestTokenKey  map[string]string
	afterAcceptHook func(userID string)
	wg              sync.WaitGroup
}

// New 创建实时流守卫实例。
func New(cfg Config) *Guard {
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	ttl := cfg.TicketTTL
	if ttl <= 0 {
		ttl = DefaultTicketTTL
	}
	rateMax := cfg.MaxTicketsPerUserPerMin
	if rateMax <= 0 {
		rateMax = DefaultMaxTicketsPerUserPerMin
	}
	userPendingMax := cfg.MaxPendingTicketsPerUser
	if userPendingMax <= 0 {
		userPendingMax = DefaultMaxPendingTicketsPerUser
	}
	globalPendingMax := cfg.MaxPendingTicketsGlobal
	if globalPendingMax <= 0 {
		globalPendingMax = DefaultMaxPendingTicketsGlobal
	}
	maxConns := cfg.MaxConnsPerUser
	if maxConns <= 0 {
		maxConns = DefaultMaxConnsPerUser
	}
	pingInt := cfg.WSPingInterval
	if pingInt <= 0 {
		pingInt = DefaultWSPingInterval
	}
	pongTimeout := cfg.WSPongTimeout
	if pongTimeout <= 0 {
		pongTimeout = DefaultWSPongTimeout
	}
	sseInt := cfg.SSEHeartbeatInterval
	if sseInt <= 0 {
		sseInt = DefaultSSEHeartbeatInterval
	}

	return &Guard{
		userLookup:               cfg.UserLookup,
		clock:                    clock,
		ticketTTL:                ttl,
		maxTicketsPerUserPerMin:  rateMax,
		maxPendingTicketsPerUser: userPendingMax,
		maxPendingTicketsGlobal:  globalPendingMax,
		maxConnsPerUser:          maxConns,
		ingressToken:             strings.TrimSpace(cfg.IngressToken),
		wsPingInterval:           pingInt,
		wsPongTimeout:            pongTimeout,
		sseHeartbeatInterval:     sseInt,
		tickets:                  make(map[string]issuedTicket),
		ticketsByUser:            make(map[string][]string),
		ticketRate:               make(map[string][]time.Time),
		conns:                    make(map[uint64]*activeConn),
		pendingConns:             make(map[string]int),
		revokeGen:                make(map[string]uint64),
		latestTokenKey:           make(map[string]string),
	}
}

// SetIngressToken 设置进程内本机 ingress 转发协议校验令牌。
func (g *Guard) SetIngressToken(token string) {
	g.cfgMu.Lock()
	g.ingressToken = strings.TrimSpace(token)
	g.cfgMu.Unlock()
}

// IngressToken 返回当前配置的本机 ingress 转发协议校验令牌。
func (g *Guard) IngressToken() string {
	g.cfgMu.RLock()
	tok := g.ingressToken
	g.cfgMu.RUnlock()
	return tok
}

// SetWSKeepalive 配置 WebSocket 服务端 Ping 间隔与 Pong 超时时间。
func (g *Guard) SetWSKeepalive(pingInterval, pongTimeout time.Duration) {
	g.cfgMu.Lock()
	if pingInterval > 0 {
		g.wsPingInterval = pingInterval
	}
	if pongTimeout > 0 {
		g.wsPongTimeout = pongTimeout
	}
	g.cfgMu.Unlock()
}

// WSKeepalive 返回当前生效的 WebSocket Ping 间隔与 Pong 超时时间。
func (g *Guard) WSKeepalive() (pingInterval, pongTimeout time.Duration) {
	g.cfgMu.RLock()
	pingInterval, pongTimeout = g.wsPingInterval, g.wsPongTimeout
	g.cfgMu.RUnlock()
	return pingInterval, pongTimeout
}

// SetSSEHeartbeatInterval 配置 SSE 注释心跳保活间隔。
func (g *Guard) SetSSEHeartbeatInterval(d time.Duration) {
	if d <= 0 {
		return
	}
	g.cfgMu.Lock()
	g.sseHeartbeatInterval = d
	g.cfgMu.Unlock()
}

// SSEHeartbeatInterval 返回当前生效的 SSE 注释心跳保活间隔。
func (g *Guard) SSEHeartbeatInterval() time.Duration {
	g.cfgMu.RLock()
	d := g.sseHeartbeatInterval
	g.cfgMu.RUnlock()
	return d
}

// SetAfterAcceptHookForTest 仅供测试在握手 Accept 之后、登记活跃连接之前注入确定性同步点。
func (g *Guard) SetAfterAcceptHookForTest(fn func(userID string)) {
	g.mu.Lock()
	g.afterAcceptHook = fn
	g.mu.Unlock()
}

// VerifySameOrigin 使用当前守卫的 ingress 校验令牌执行服务端协议同源校验。
func (g *Guard) VerifySameOrigin(r *http.Request) bool {
	return VerifySameOrigin(r, g.IngressToken())
}

// IssueTicket 为已登录用户签发短时一次性票据，绑定 userID、会话 tokenKey 与可选作用域 scope。
func (g *Guard) IssueTicket(userID, tokenKey, scope string) (TicketResponse, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return TicketResponse{}, errors.New("user ID is required")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return TicketResponse{}, err
	}
	token := hex.EncodeToString(raw[:])
	now := g.clock().UTC()

	g.ticketMu.Lock()
	// 1. 每用户滑动窗口限速，就地前移并清零尾部避免底层数组泄漏。
	cutoff := now.Add(-DefaultTicketRateWindow)
	hist := g.ticketRate[userID]
	keepFrom := 0
	for keepFrom < len(hist) && !hist[keepFrom].After(cutoff) {
		keepFrom++
	}
	if keepFrom > 0 {
		n := copy(hist, hist[keepFrom:])
		clear(hist[n:])
		hist = hist[:n]
	}
	if len(hist) >= g.maxTicketsPerUserPerMin {
		g.ticketRate[userID] = hist
		retrySec := int(DefaultTicketRateWindow.Seconds())
		if len(hist) > 0 {
			rem := hist[0].Add(DefaultTicketRateWindow).Sub(now)
			if sec := int(math.Ceil(rem.Seconds())); sec > 0 && sec <= retrySec {
				retrySec = sec
			} else if sec <= 0 {
				retrySec = 1
			}
		}
		g.ticketMu.Unlock()
		return TicketResponse{}, &TicketRateLimitError{RetryAfterSeconds: retrySec}
	}
	g.ticketRate[userID] = append(hist, now)

	// 2. 均摊 O(1) 清理全局 FIFO 头部过期或已消费票据。
	poppedOrder := false
	for len(g.ticketOrder) > 0 {
		head := g.ticketOrder[0]
		t, exists := g.tickets[head]
		if !exists || !now.Before(t.expiresAt) {
			delete(g.tickets, head)
			g.ticketOrder[0] = ""
			g.ticketOrder = g.ticketOrder[1:]
			poppedOrder = true
			continue
		}
		break
	}

	// 3. 限制单用户待用票据数量上限，淘汰最早未用票据。
	userList := g.ticketsByUser[userID]
	kept := userList[:0]
	for _, tk := range userList {
		if t, ok := g.tickets[tk]; ok && now.Before(t.expiresAt) {
			kept = append(kept, tk)
		} else {
			delete(g.tickets, tk)
		}
	}
	if len(kept) < len(userList) {
		clear(userList[len(kept):])
	}
	if len(kept) >= g.maxPendingTicketsPerUser {
		drop := len(kept) - (g.maxPendingTicketsPerUser - 1)
		for i := 0; i < drop; i++ {
			delete(g.tickets, kept[i])
		}
		n := copy(kept, kept[drop:])
		clear(kept[n:])
		kept = kept[:n]
	}
	if cap(kept) > g.maxPendingTicketsPerUser*2 {
		compacted := make([]string, len(kept), len(kept)+1)
		copy(compacted, kept)
		kept = compacted
	}

	// 4. 限制全局待用票据总数上限。
	for len(g.tickets) >= g.maxPendingTicketsGlobal && len(g.ticketOrder) > 0 {
		evict := g.ticketOrder[0]
		g.ticketOrder[0] = ""
		g.ticketOrder = g.ticketOrder[1:]
		poppedOrder = true
		delete(g.tickets, evict)
	}
	if poppedOrder {
		if len(g.ticketOrder) == 0 {
			g.ticketOrder = nil
		} else if cap(g.ticketOrder) > 64 && len(g.ticketOrder)*2 < cap(g.ticketOrder) {
			compacted := make([]string, len(g.ticketOrder), len(g.ticketOrder)+1)
			copy(compacted, g.ticketOrder)
			g.ticketOrder = compacted
		}
	}

	g.tickets[token] = issuedTicket{
		userID:    userID,
		tokenKey:  tokenKey,
		scope:     scope,
		expiresAt: now.Add(g.ticketTTL),
	}
	g.ticketOrder = append(g.ticketOrder, token)
	g.ticketsByUser[userID] = append(kept, token)
	g.ticketMu.Unlock()

	expiresIn := int(math.Ceil(g.ticketTTL.Seconds()))
	if expiresIn <= 0 {
		expiresIn = 1
	}
	return TicketResponse{
		Ticket:    token,
		ExpiresIn: expiresIn,
	}, nil
}

func (g *Guard) consumeTicket(token, expectedScope string) (issuedTicket, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return issuedTicket{}, false
	}
	now := g.clock().UTC()
	g.ticketMu.Lock()
	t, ok := g.tickets[token]
	if ok {
		delete(g.tickets, token)
	}
	g.ticketMu.Unlock()
	if !ok || !now.Before(t.expiresAt) {
		return issuedTicket{}, false
	}
	if expectedScope != "" && t.scope != expectedScope {
		return issuedTicket{}, false
	}
	return t, true
}

// Reservation 表示已通过握手前鉴权并原子预占单用户连接槽位的待激活连接。
type Reservation struct {
	guard           *Guard
	userID          string
	tokenKey        string
	startGen        uint64
	afterAcceptHook func(userID string)

	mu     sync.Mutex
	active bool // true 表示仍持有 pendingConns 预占槽位
}

// UserID 返回该连接绑定的用户 ID。
func (r *Reservation) UserID() string { return r.userID }

// TokenKey 返回该连接绑定的会话 tokenKey。
func (r *Reservation) TokenKey() string { return r.tokenKey }

// RunAfterAcceptHook 若注册了测试同步钩子则在升级完成后、登记活跃集合前执行。
func (r *Reservation) RunAfterAcceptHook() {
	if r != nil && r.afterAcceptHook != nil {
		r.afterAcceptHook(r.userID)
	}
}

// Release 释放尚未激活的连接预占槽位（幂等；若已 Activate 则为空操作）。
func (r *Reservation) Release() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if !r.active {
		r.mu.Unlock()
		return
	}
	r.active = false
	r.mu.Unlock()

	g := r.guard
	g.mu.Lock()
	if n := g.pendingConns[r.userID] - 1; n <= 0 {
		delete(g.pendingConns, r.userID)
	} else {
		g.pendingConns[r.userID] = n
	}
	g.mu.Unlock()
}

// ConnHandle 表示已正式登记进活跃连接表的实时流句柄，退出时必须调用 Release。
type ConnHandle struct {
	guard *Guard
	id    uint64
	once  sync.Once
}

// Release 从活跃连接集合移除该连接并释放对应并发槽位（幂等）。
func (h *ConnHandle) Release() {
	if h == nil {
		return
	}
	h.once.Do(func() {
		g := h.guard
		g.mu.Lock()
		delete(g.conns, h.id)
		g.mu.Unlock()
		g.wg.Done()
	})
}

// AcquireTicket 消费一次性票据、校验用户与会话状态并原子预占单用户连接槽位。
func (g *Guard) AcquireTicket(ticket, expectedScope string) (*Reservation, error) {
	if strings.TrimSpace(ticket) == "" {
		return nil, ErrTicketRequired
	}
	tk, ok := g.consumeTicket(ticket, expectedScope)
	if !ok {
		return nil, ErrTicketInvalid
	}
	return g.reserveForSession(tk.userID, tk.tokenKey)
}

// AcquireSession 为已认证的直接会话（如 Bearer JWT 访问 SSE）校验用户并原子预占单用户连接槽位。
func (g *Guard) AcquireSession(userID, tokenKey string) (*Reservation, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, ErrSessionRevoked
	}
	return g.reserveForSession(userID, tokenKey)
}

func (g *Guard) reserveForSession(userID, ticketTokenKey string) (*Reservation, error) {
	currentTokenKey := ticketTokenKey
	if g.userLookup != nil {
		liveKey, exists, lookupErr := g.userLookup(userID)
		if lookupErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrUserLookupFailed, lookupErr)
		}
		if !exists {
			return nil, ErrSessionRevoked
		}
		currentTokenKey = liveKey
		if ticketTokenKey != "" && currentTokenKey != ticketTokenKey {
			return nil, ErrSessionRevoked
		}
	}

	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil, ErrClosed
	}
	if latest, ok := g.latestTokenKey[userID]; ok && currentTokenKey != "" && latest != currentTokenKey {
		g.mu.Unlock()
		return nil, ErrSessionRevoked
	}
	startGen := g.revokeGen[userID]
	afterAccept := g.afterAcceptHook
	userConns := g.pendingConns[userID]
	for _, cl := range g.conns {
		if cl.userID == userID {
			userConns++
		}
	}
	if userConns >= g.maxConnsPerUser {
		g.mu.Unlock()
		return nil, ErrTooManyConns
	}
	g.pendingConns[userID]++
	g.mu.Unlock()

	return &Reservation{
		guard:           g,
		userID:          userID,
		tokenKey:        currentTokenKey,
		startGen:        startGen,
		afterAcceptHook: afterAccept,
		active:          true,
	}, nil
}

// Activate 将预占槽位原子转移到活跃连接集合，并在加入连接集合后重新校验用户记录、tokenKey 与吊销代数，
// 彻底消除「删除用户 / 登出改密 与 建连升级」之间的并发竞态窗口。
func (r *Reservation) Activate(closeFn func(CloseReason)) (*ConnHandle, error) {
	if r == nil {
		return nil, ErrClosed
	}
	r.mu.Lock()
	if !r.active {
		r.mu.Unlock()
		return nil, ErrClosed
	}
	r.active = false
	r.mu.Unlock()

	g := r.guard
	g.mu.Lock()
	if n := g.pendingConns[r.userID] - 1; n <= 0 {
		delete(g.pendingConns, r.userID)
	} else {
		g.pendingConns[r.userID] = n
	}

	if g.closed {
		g.mu.Unlock()
		return nil, ErrClosed
	}
	if g.revokeGen[r.userID] != r.startGen {
		g.mu.Unlock()
		return nil, ErrSessionRevoked
	}
	if latest, ok := g.latestTokenKey[r.userID]; ok && r.tokenKey != "" && latest != r.tokenKey {
		g.mu.Unlock()
		return nil, ErrSessionRevoked
	}
	userConns := 0
	for _, cl := range g.conns {
		if cl.userID == r.userID {
			userConns++
		}
	}
	if userConns >= g.maxConnsPerUser {
		g.mu.Unlock()
		return nil, ErrTooManyConns
	}

	g.nextID++
	id := g.nextID
	g.conns[id] = &activeConn{
		id:       id,
		userID:   r.userID,
		tokenKey: r.tokenKey,
		closeFn:  closeFn,
	}
	g.wg.Add(1)
	g.mu.Unlock()

	handle := &ConnHandle{guard: g, id: id}

	// 加入连接集合后重新校验用户存在性、当前 tokenKey 与吊销代数：
	// 若 DB 已删除用户或轮换 tokenKey 但异步钩子尚未执行，立刻注销句柄并拒绝；
	// 若底层查询出错，则以 ErrUserLookupFailed 拒绝，不误报为会话已吊销。
	if g.userLookup != nil {
		liveKey, exists, lookupErr := g.userLookup(r.userID)
		if lookupErr != nil {
			handle.Release()
			return nil, fmt.Errorf("%w: %w", ErrUserLookupFailed, lookupErr)
		}
		if !exists || (r.tokenKey != "" && liveKey != r.tokenKey) {
			handle.Release()
			return nil, ErrSessionRevoked
		}
	}

	g.mu.Lock()
	revoked := g.closed ||
		g.revokeGen[r.userID] != r.startGen ||
		(r.tokenKey != "" && g.latestTokenKey[r.userID] != "" && g.latestTokenKey[r.userID] != r.tokenKey)
	closedNow := g.closed
	g.mu.Unlock()
	if revoked {
		handle.Release()
		if closedNow {
			return nil, ErrClosed
		}
		return nil, ErrSessionRevoked
	}

	return handle, nil
}

// RevokeUser 断开指定用户的全部活跃连接并作废其所有待用票据（如删除用户时调用）。
func (g *Guard) RevokeUser(userID string) int {
	g.ticketMu.Lock()
	for k, v := range g.tickets {
		if v.userID == userID {
			delete(g.tickets, k)
		}
	}
	delete(g.ticketsByUser, userID)
	g.ticketMu.Unlock()

	g.mu.Lock()
	g.revokeGen[userID]++
	delete(g.latestTokenKey, userID)
	var victims []*activeConn
	for _, c := range g.conns {
		if c.userID == userID {
			victims = append(victims, c)
		}
	}
	g.mu.Unlock()

	for _, c := range victims {
		if c.closeFn != nil {
			go c.closeFn(CloseReasonRevoked)
		}
	}
	return len(victims)
}

// RevokeUserIfTokenKeyChanged 仅作废与 currentTokenKey 不匹配的旧票据并断开对应旧会话连接（如登出或改密）。
func (g *Guard) RevokeUserIfTokenKeyChanged(userID, currentTokenKey string) int {
	g.ticketMu.Lock()
	for k, v := range g.tickets {
		if v.userID == userID && (currentTokenKey == "" || v.tokenKey != currentTokenKey) {
			delete(g.tickets, k)
		}
	}
	if list, ok := g.ticketsByUser[userID]; ok {
		kept := list[:0]
		for _, k := range list {
			if _, exists := g.tickets[k]; exists {
				kept = append(kept, k)
			}
		}
		if len(kept) < len(list) {
			clear(list[len(kept):])
		}
		if len(kept) == 0 {
			delete(g.ticketsByUser, userID)
		} else {
			g.ticketsByUser[userID] = kept
		}
	}
	g.ticketMu.Unlock()

	g.mu.Lock()
	if currentTokenKey == "" {
		g.revokeGen[userID]++
		delete(g.latestTokenKey, userID)
	} else {
		g.latestTokenKey[userID] = currentTokenKey
	}
	var victims []*activeConn
	for _, c := range g.conns {
		if c.userID == userID && (currentTokenKey == "" || c.tokenKey != currentTokenKey) {
			victims = append(victims, c)
		}
	}
	g.mu.Unlock()

	for _, c := range victims {
		if c.closeFn != nil {
			go c.closeFn(CloseReasonRevoked)
		}
	}
	return len(victims)
}

// Close 停止接受新连接、清空待用票据、关闭所有活跃连接并等待其清理退出。
func (g *Guard) Close() {
	g.ticketMu.Lock()
	clear(g.tickets)
	g.ticketOrder = nil
	clear(g.ticketsByUser)
	clear(g.ticketRate)
	g.ticketMu.Unlock()

	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	victims := make([]*activeConn, 0, len(g.conns))
	for _, c := range g.conns {
		victims = append(victims, c)
	}
	g.mu.Unlock()

	// Close 停止接受新连接、清空待用票据、并发关闭所有活跃连接并等待其清理退出。
	var closeWG sync.WaitGroup
	for _, c := range victims {
		if c.closeFn != nil {
			closeWG.Add(1)
			go func(fn func(CloseReason)) {
				defer closeWG.Done()
				fn(CloseReasonShutdown)
			}(c.closeFn)
		}
	}
	closeWG.Wait()
	g.wg.Wait()
}

// ActiveConnCount 返回当前已登记的活跃连接总数。
func (g *Guard) ActiveConnCount() int {
	g.mu.Lock()
	n := len(g.conns)
	g.mu.Unlock()
	return n
}

// ActiveConnCountForUser 返回指定用户当前的活跃连接数。
func (g *Guard) ActiveConnCountForUser(userID string) int {
	g.mu.Lock()
	n := 0
	for _, c := range g.conns {
		if c.userID == userID {
			n++
		}
	}
	g.mu.Unlock()
	return n
}

// StartWSKeepalive 启动服务端定期 Ping/Pong 保活协程：
// 每隔 interval 向客户端发送一次 WebSocket Ping 帧，若在 timeout 内未收到 Pong 或写入失败，
// 立即触发 onTimeout 回调（断开半开连接并释放连接槽与上游订阅）。
// 调用方必须有并发 conn.Read 协程运行，以确保 coder/websocket 能接收并处理对端 Pong 帧。
func StartWSKeepalive(
	ctx context.Context,
	conn *websocket.Conn,
	onTimeout func(),
	interval, timeout time.Duration,
) (stop func()) {
	if interval <= 0 {
		interval = DefaultWSPingInterval
	}
	if timeout <= 0 {
		timeout = DefaultWSPongTimeout
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	var stopOnce sync.Once

	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				pingCtx, cancel := context.WithTimeout(ctx, timeout)
				err := conn.Ping(pingCtx)
				cancel()
				if err != nil {
					if onTimeout != nil {
						onTimeout()
					}
					return
				}
			}
		}
	}()

	return func() {
		stopOnce.Do(func() {
			close(stopCh)
			<-doneCh
		})
	}
}

// DefaultWSCloseTimeout 为优雅发送 WebSocket Close 帧的最长等待时间，超时后强制 CloseNow。
const DefaultWSCloseTimeout = 500 * time.Millisecond

// DefaultSSEWriteTimeout 为单次 SSE 帧写入或刷出的最长等待时间，避免对端接收窗口写满时写协程无限阻塞。
const DefaultSSEWriteTimeout = 10 * time.Second

// CloseWSBounded 在限定时间内优雅发送 WebSocket Close 帧；若对端无响应超时，则直接关闭底层连接
// 以立刻打断 coder/websocket 内部长达 5 秒的关闭握手等待，避免拖慢停机或会话吊销流程。
func CloseWSBounded(conn *websocket.Conn, rawConn net.Conn, code websocket.StatusCode, reason string, timeout time.Duration) {
	if conn == nil {
		return
	}
	if timeout <= 0 {
		timeout = DefaultWSCloseTimeout
	}
	done := make(chan struct{})
	go func() {
		_ = conn.Close(code, reason)
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		if rawConn != nil {
			_ = rawConn.Close()
		}
		_ = conn.CloseNow()
		<-done
	}
}

type hijackCaptureWriter struct {
	w       http.ResponseWriter
	rawConn net.Conn
}

func (h *hijackCaptureWriter) Header() http.Header         { return h.w.Header() }
func (h *hijackCaptureWriter) Write(p []byte) (int, error) { return h.w.Write(p) }
func (h *hijackCaptureWriter) WriteHeader(code int)        { h.w.WriteHeader(code) }
func (h *hijackCaptureWriter) Unwrap() http.ResponseWriter { return h.w }
func (h *hijackCaptureWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(h.w).Hijack()
	if err == nil {
		h.rawConn = conn
	}
	return conn, brw, err
}

// AcceptWS 升级 WebSocket 连接并同时捕获底层 net.Conn，供 CloseWSBounded 在对端无响应时
// 强制打断阻塞的关闭握手。
func AcceptWS(w http.ResponseWriter, r *http.Request, opts *websocket.AcceptOptions) (*websocket.Conn, net.Conn, error) {
	hw := &hijackCaptureWriter{w: w}
	conn, err := websocket.Accept(hw, r, opts)
	if err != nil {
		return nil, nil, err
	}
	return conn, hw.rawConn, nil
}

// DeadlineSSEWriter 为长连接 SSE 流清除服务端整体 WriteTimeout，并在每次 Write / Flush 时施加短的单次写截止时间，
// 同时支持在会话吊销或停机时立即通过 Interrupt 唤醒阻塞在满写缓冲上的底层连接。
type DeadlineSSEWriter struct {
	w            http.ResponseWriter
	flusher      http.Flusher
	rc           *http.ResponseController
	writeTimeout time.Duration

	mu     sync.Mutex
	closed bool
}

// Header 委托到底层 http.ResponseWriter。
func (d *DeadlineSSEWriter) Header() http.Header { return d.w.Header() }

// WriteHeader 委托到底层 http.ResponseWriter。
func (d *DeadlineSSEWriter) WriteHeader(code int) { d.w.WriteHeader(code) }

// Unwrap 允许标准库 http.ResponseController 访问底层 ResponseWriter。
func (d *DeadlineSSEWriter) Unwrap() http.ResponseWriter { return d.w }

// NewDeadlineSSEWriter 创建带单次写截止时间保护的 SSE 写入包装器，并立即清除 HTTP 服务端级 WriteTimeout。
func NewDeadlineSSEWriter(w http.ResponseWriter, flusher http.Flusher, writeTimeout time.Duration) *DeadlineSSEWriter {
	if writeTimeout <= 0 {
		writeTimeout = DefaultSSEWriteTimeout
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	return &DeadlineSSEWriter{
		w:            w,
		flusher:      flusher,
		rc:           rc,
		writeTimeout: writeTimeout,
	}
}

func (d *DeadlineSSEWriter) setDeadline(t time.Time) {
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if !closed {
		_ = d.rc.SetWriteDeadline(t)
	}
}

// Interrupt 立即将底层连接写截止时间设为当前时刻，打断卡在 TCP 发送缓冲上的阻塞写入。
func (d *DeadlineSSEWriter) Interrupt() {
	d.mu.Lock()
	if !d.closed {
		_ = d.rc.SetWriteDeadline(time.Now())
	}
	d.mu.Unlock()
}

// Close 标记 SSE 处理器已退出，阻止后续并发 Interrupt 触碰已回收的 ResponseWriter。
func (d *DeadlineSSEWriter) Close() {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
}

// Write 在短的单次写截止时间内写入数据，成功后清除截止时间使空闲长连接不被误切。
func (d *DeadlineSSEWriter) Write(p []byte) (int, error) {
	d.setDeadline(time.Now().Add(d.writeTimeout))
	n, err := d.w.Write(p)
	if err == nil {
		d.setDeadline(time.Time{})
	}
	return n, err
}

// Flush 实现 http.Flusher 接口。
func (d *DeadlineSSEWriter) Flush() {
	_ = d.FlushError()
}

// FlushError 在短的单次写截止时间内刷出缓冲数据并返回底层网络写错误。
func (d *DeadlineSSEWriter) FlushError() error {
	d.setDeadline(time.Now().Add(d.writeTimeout))
	err := d.rc.Flush()
	if errors.Is(err, http.ErrNotSupported) {
		if d.flusher != nil {
			d.flusher.Flush()
		}
		d.setDeadline(time.Time{})
		return nil
	}
	if err == nil {
		d.setDeadline(time.Time{})
	}
	return err
}

// FlushSSE 刷出 SSE 响应缓冲并在底层支持时返回真实写错误（例如对端不读导致的写超时或断连）。
func FlushSSE(w io.Writer, flusher http.Flusher) error {
	if fe, ok := w.(interface{ FlushError() error }); ok {
		return fe.FlushError()
	}
	if flusher != nil {
		flusher.Flush()
	}
	return nil
}

// WriteSSEHeartbeat 向 SSE 响应流写入一条标准注释心跳并立刻 Flush。
func WriteSSEHeartbeat(w io.Writer, flusher http.Flusher) error {
	if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
		return err
	}
	return FlushSSE(w, flusher)
}
