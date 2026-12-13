// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/websocket/websocket.server.ts
//   - apps/collector/src/modules/websocket/message.parser.ts
//
// 安全增强：浏览器 WebSocket 不允许携带长期 JWT（禁止 ?token=），改为通过
// POST /api/traffic/ws-ticket 换取 30 秒一次性、用户绑定的票据，并在握手前强制同源校验。
package traffic

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/coder/websocket"
)

const (
	wsBroadcastMinInterval     = 1 * time.Second
	wsWriteTimeout             = 5 * time.Second
	wsReadLimitBytes           = 64 * 1024
	wsSubprotocolTicketPrefix  = "ohmynet-ticket."
	maxPendingWSTicketsPerUser = 10
	maxWSTicketsPerUserPerMin  = 30
	wsTicketRateWindow         = 1 * time.Minute
	maxWSConnsPerUser          = 8
	wsSubscribeMinPushInterval = 250 * time.Millisecond
)

// ErrWSTicketRateLimited 表示单用户短时间内申请过多一次性 WS 票据（S1）。
var ErrWSTicketRateLimited = errors.New("too many WebSocket ticket requests, please retry later")

// WSTicketRateLimitError 携带按滑动窗口计算的精确退避等待秒数（M6）。
type WSTicketRateLimitError struct {
	RetryAfterSeconds int
}

func (e *WSTicketRateLimitError) Error() string { return ErrWSTicketRateLimited.Error() }
func (e *WSTicketRateLimitError) Unwrap() error { return ErrWSTicketRateLimited }

// WSTicketResponse 为 POST /api/traffic/ws-ticket 返回结构。
type WSTicketResponse struct {
	Ticket    string `json:"ticket"`
	ExpiresIn int    `json:"expires_in"`
}

type wsTicket struct {
	userID    string
	tokenKey  string
	expiresAt time.Time
}

// WSMessage 兼容 neko-master WebSocket 双向消息格式（backendId 替换为 instance）。
type WSMessage struct {
	Type                  string   `json:"type"`
	Instance              string   `json:"instance,omitempty"`
	Start                 *string  `json:"start,omitempty"`
	End                   *string  `json:"end,omitempty"`
	MinPushIntervalMS     *int     `json:"minPushIntervalMs,omitempty"`
	IncludeSummary        *bool    `json:"includeSummary,omitempty"`
	SummaryFields         []string `json:"summaryFields,omitempty"`
	IncludeTrend          *bool    `json:"includeTrend,omitempty"`
	TrendMinutes          *int     `json:"trendMinutes,omitempty"`
	TrendBucketMinutes    *int     `json:"trendBucketMinutes,omitempty"`
	TZOffsetMinutes       *int     `json:"tzOffsetMinutes,omitempty"`
	IncludeDeviceDetails  *bool    `json:"includeDeviceDetails,omitempty"`
	DeviceSourceIP        *string  `json:"deviceSourceIP,omitempty"`
	DeviceDetailLimit     *int     `json:"deviceDetailLimit,omitempty"`
	IncludeProxyDetails   *bool    `json:"includeProxyDetails,omitempty"`
	ProxyChain            *string  `json:"proxyChain,omitempty"`
	ProxyDetailLimit      *int     `json:"proxyDetailLimit,omitempty"`
	IncludeRuleDetails    *bool    `json:"includeRuleDetails,omitempty"`
	RuleName              *string  `json:"ruleName,omitempty"`
	RuleDetailLimit       *int     `json:"ruleDetailLimit,omitempty"`
	IncludeRuleChainFlow  *bool    `json:"includeRuleChainFlow,omitempty"`
	IncludeDomainsPage    *bool    `json:"includeDomainsPage,omitempty"`
	DomainsPageOffset     *int     `json:"domainsPageOffset,omitempty"`
	DomainsPageLimit      *int     `json:"domainsPageLimit,omitempty"`
	DomainsPageSortBy     *string  `json:"domainsPageSortBy,omitempty"`
	DomainsPageSortOrder  *string  `json:"domainsPageSortOrder,omitempty"`
	DomainsPageSearch     *string  `json:"domainsPageSearch,omitempty"`
	DomainsPageOwnService *bool    `json:"domainsPageOwnService,omitempty"`
	IncludeIPsPage        *bool    `json:"includeIPsPage,omitempty"`
	IPsPageOffset         *int     `json:"ipsPageOffset,omitempty"`
	IPsPageLimit          *int     `json:"ipsPageLimit,omitempty"`
	IPsPageSortBy         *string  `json:"ipsPageSortBy,omitempty"`
	IPsPageSortOrder      *string  `json:"ipsPageSortOrder,omitempty"`
	IPsPageSearch         *string  `json:"ipsPageSearch,omitempty"`

	Data      *realtime.StatsSummary `json:"data,omitempty"`
	Timestamp string                 `json:"timestamp,omitempty"`
}

type summaryFieldMask struct {
	totals       bool
	topDomains   bool
	topIPs       bool
	proxyStats   bool
	countryStats bool
	deviceStats  bool
	ruleStats    bool
	hourlyStats  bool
}

func defaultSummaryFieldMask() summaryFieldMask {
	return summaryFieldMask{
		totals: true, topDomains: true, topIPs: true, proxyStats: true,
		countryStats: true, deviceStats: true, ruleStats: true, hourlyStats: true,
	}
}

type wsClientState struct {
	instance             string
	timeRange            query.TimeRange
	minPushIntervalMS    int
	includeSummary       bool
	summaryFields        summaryFieldMask
	includeTrend         bool
	trendMinutes         int
	trendBucketMinutes   int
	tzOffsetMinutes      int
	deviceSourceIP       string
	deviceDetailLimit    int
	proxyChain           string
	proxyDetailLimit     int
	ruleName             string
	ruleDetailLimit      int
	includeRuleChainFlow bool
	domainsPage          *realtime.PageOptions
	ipsPage              *realtime.PageOptions
}

type wsClient struct {
	id            uint64
	userID        string
	tokenKey      string
	conn          *websocket.Conn
	cancel        context.CancelFunc
	sendCh        chan []byte // 1-slot 最新覆盖缓冲，防止慢浏览器撑爆内存或阻塞广播
	mu            sync.Mutex
	state         wsClientState
	lastSentAt    time.Time
	lastSubPushAt time.Time
}

func (c *wsClient) enqueue(payload []byte) {
	select {
	case c.sendCh <- payload:
		return
	default:
	}
	select {
	case <-c.sendCh:
	default:
	}
	select {
	case c.sendCh <- payload:
	default:
	}
}

// WSServer 管理一次性 WS 票据、同源握手与实时统计广播。
type WSServer struct {
	svc    *Service
	ctx    context.Context
	cancel context.CancelFunc

	ticketMu      sync.Mutex
	tickets       map[string]wsTicket
	ticketOrder   []string            // FIFO 顺序，O(1) 均摊淘汰过期/超限票据（S1）
	ticketsByUser map[string][]string // 每用户待用票据 FIFO，限制单用户最多 maxPendingWSTicketsPerUser 张
	ticketRate    map[string][]time.Time

	mu              sync.Mutex
	closed          bool
	nextID          uint64
	clients         map[uint64]*wsClient
	pendingConns    map[string]int    // 握手进行中（websocket.Accept 至登记 clients 之间）按用户预占的并发连接槽位，消除并发超限 TOCTOU
	revokeGen       map[string]uint64 // R1：每用户无条件吊销代数（如删号），防止握手与吊销竞态
	latestTokenKey  map[string]string // R1：每用户最新已观测到的 tokenKey（登出/改密钩子写入）
	afterAcceptHook func(userID string)
	lastPushAt      map[string]time.Time
	unsubClear      func()
	clientWG        sync.WaitGroup
	broadcastWG     sync.WaitGroup

	broadcastRuns   atomic.Int64
	broadcastGroups atomic.Int64
	broadcastPushed atomic.Int64
}

func newWSServer(svc *Service) *WSServer {
	ctx, cancel := context.WithCancel(context.Background())
	s := &WSServer{
		svc:            svc,
		ctx:            ctx,
		cancel:         cancel,
		tickets:        make(map[string]wsTicket),
		ticketsByUser:  make(map[string][]string),
		ticketRate:     make(map[string][]time.Time),
		clients:        make(map[uint64]*wsClient),
		pendingConns:   make(map[string]int),
		revokeGen:      make(map[string]uint64),
		latestTokenKey: make(map[string]string),
		lastPushAt:     make(map[string]time.Time),
	}
	if svc != nil && svc.realtime != nil {
		s.unsubClear = svc.realtime.OnCleared(func(instanceID string) {
			s.NotifyTrafficUpdate(instanceID)
		})
	}
	return s
}

// BroadcastMetrics 返回广播执行次数、去重后的唯一订阅组构建总数以及向客户端推送的总次数。
func (s *WSServer) BroadcastMetrics() (runs, groups, pushed int64) {
	return s.broadcastRuns.Load(), s.broadcastGroups.Load(), s.broadcastPushed.Load()
}

// SetAfterAcceptHook 仅供测试在 websocket.Accept 完成、连接尚未登记进 clients 前注入同步点，
// 用于确定性验证握手与并发登出/删号竞态（R1）。
func (s *WSServer) SetAfterAcceptHook(fn func(userID string)) {
	s.mu.Lock()
	s.afterAcceptHook = fn
	s.mu.Unlock()
}

// IssueTicket 为已登录用户签发 30 秒有效、绑定当前 tokenKey 的一次性 WebSocket 握手票据（B3、S1）。
func (s *WSServer) IssueTicket(userID, tokenKey string) (WSTicketResponse, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return WSTicketResponse{}, errors.New("user ID required")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return WSTicketResponse{}, err
	}
	token := hex.EncodeToString(raw[:])
	now := s.svc.clock().UTC()

	s.ticketMu.Lock()
	// 1. 按用户滑动窗口限速（防止单 viewer 挤爆全局配额）；就地前移并清零尾部，避免底层数组无限增长。
	cutoff := now.Add(-wsTicketRateWindow)
	hist := s.ticketRate[userID]
	keepFrom := 0
	for keepFrom < len(hist) && !hist[keepFrom].After(cutoff) {
		keepFrom++
	}
	if keepFrom > 0 {
		n := copy(hist, hist[keepFrom:])
		clear(hist[n:])
		hist = hist[:n]
	}
	if len(hist) >= maxWSTicketsPerUserPerMin {
		s.ticketRate[userID] = hist
		retrySec := 60
		if len(hist) > 0 {
			rem := hist[0].Add(wsTicketRateWindow).Sub(now)
			if sec := int(math.Ceil(rem.Seconds())); sec > 0 && sec <= 60 {
				retrySec = sec
			} else if sec <= 0 {
				retrySec = 1
			}
		}
		s.ticketMu.Unlock()
		return WSTicketResponse{}, &WSTicketRateLimitError{RetryAfterSeconds: retrySec}
	}
	s.ticketRate[userID] = append(hist, now)

	// 2. 均摊 O(1) 清理全局 FIFO 头部已消费或已过期的条目，弹出时置零并按需压缩底层数组。
	for len(s.ticketOrder) > 0 {
		head := s.ticketOrder[0]
		t, exists := s.tickets[head]
		if !exists || !now.Before(t.expiresAt) {
			delete(s.tickets, head)
			s.ticketOrder[0] = ""
			s.ticketOrder = s.ticketOrder[1:]
			continue
		}
		break
	}

	// 3. 限制单用户待用票据上限（10 张），超出时先清掉过期项，再淘汰该用户最早条目并清零释放引用。
	userList := s.ticketsByUser[userID]
	validUserList := userList[:0]
	for _, tk := range userList {
		if t, ok := s.tickets[tk]; ok && now.Before(t.expiresAt) {
			validUserList = append(validUserList, tk)
		} else {
			delete(s.tickets, tk)
		}
	}
	if len(validUserList) >= maxPendingWSTicketsPerUser {
		drop := len(validUserList) - (maxPendingWSTicketsPerUser - 1)
		for i := 0; i < drop; i++ {
			delete(s.tickets, validUserList[i])
		}
		n := copy(validUserList, validUserList[drop:])
		validUserList = validUserList[:n]
	}
	if len(validUserList) < len(userList) {
		clear(userList[len(validUserList):])
	}

	// 4. 限制全局待用票据总数上限（1000 张），从 FIFO 头部 O(1) 淘汰最早条目。
	for len(s.tickets) >= maxPendingWSTickets && len(s.ticketOrder) > 0 {
		evict := s.ticketOrder[0]
		s.ticketOrder[0] = ""
		s.ticketOrder = s.ticketOrder[1:]
		delete(s.tickets, evict)
	}
	if len(s.ticketOrder) == 0 {
		s.ticketOrder = nil
	} else if cap(s.ticketOrder) > 64 && len(s.ticketOrder)*2 < cap(s.ticketOrder) {
		compacted := make([]string, len(s.ticketOrder))
		copy(compacted, s.ticketOrder)
		s.ticketOrder = compacted
	}

	s.tickets[token] = wsTicket{
		userID:    userID,
		tokenKey:  tokenKey,
		expiresAt: now.Add(wsTicketTTLSeconds * time.Second),
	}
	s.ticketOrder = append(s.ticketOrder, token)
	s.ticketsByUser[userID] = append(validUserList, token)
	s.ticketMu.Unlock()

	return WSTicketResponse{
		Ticket:    token,
		ExpiresIn: wsTicketTTLSeconds,
	}, nil
}

// ConsumeTicket 原子消费一张一次性票据；票据不存在、已使用或已过期均返回 false。
func (s *WSServer) ConsumeTicket(token string) (wsTicket, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return wsTicket{}, false
	}
	now := s.svc.clock().UTC()

	s.ticketMu.Lock()
	t, ok := s.tickets[token]
	if ok {
		delete(s.tickets, token)
	}
	s.ticketMu.Unlock()

	if !ok || !now.Before(t.expiresAt) {
		return wsTicket{}, false
	}
	return t, true
}

// VerifySameOrigin 强制校验浏览器的 Origin 请求头与 Host 同源，防御跨站 WebSocket 劫持（CSWSH）。
// 当请求未携带 Origin 头（非浏览器客户端）时放行；一旦携带 Origin 头则必须与 Host 严格匹配。
func VerifySameOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	if u.Host == "" {
		return false
	}
	reqHost := strings.TrimSpace(r.Host)
	if reqHost == "" {
		return false
	}
	return normalizeHostPort(u.Host, scheme) == normalizeHostPort(reqHost, scheme)
}

func normalizeHostPort(hostport, scheme string) string {
	h := strings.ToLower(strings.TrimSpace(hostport))
	host, port, err := net.SplitHostPort(h)
	if err != nil {
		// 未带端口时保留裸主机（去除 IPv6 方括号便于统一比较）
		return strings.Trim(h, "[]")
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		return strings.Trim(host, "[]")
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), port)
}

// extractAndRedactTicket 提取一次性票据（支持 ?ticket= 或 Sec-WebSocket-Protocol: ohmynet-ticket.<t>），
// 并立即从 r.URL.RawQuery 与 r.RequestURI 中剥离 ticket 参数，避免 PocketBase 请求日志明文记录票据（S3）。
func extractAndRedactTicket(r *http.Request) (ticket string, matchedSubprotocol string) {
	if r.URL != nil && r.URL.RawQuery != "" {
		q := r.URL.Query()
		if v := strings.TrimSpace(q.Get("ticket")); v != "" {
			ticket = v
		}
		if q.Has("ticket") {
			q.Del("ticket")
			r.URL.RawQuery = q.Encode()
			r.RequestURI = r.URL.RequestURI()
		}
	}
	if ticket != "" {
		return ticket, ""
	}
	for _, hdr := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(hdr, ",") {
			p := strings.TrimSpace(part)
			if strings.HasPrefix(p, wsSubprotocolTicketPrefix) {
				if t := strings.TrimSpace(strings.TrimPrefix(p, wsSubprotocolTicketPrefix)); t != "" {
					return t, p
				}
			}
		}
	}
	return "", ""
}

// ServeHTTP 处理 GET /api/traffic/ws 握手与连接生命周期。
func (s *WSServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 0. 无论后续成功或拒绝，第一时间从 URL 中剥离 ?ticket= 避免落入 PocketBase 请求日志（S3）。
	ticket, matchedProto := extractAndRedactTicket(r)

	// 1. 先执行同源校验，避免跨站攻击探测或消耗一次性票据。
	if !VerifySameOrigin(r) {
		http.Error(w, "cross-origin WebSocket connection rejected", http.StatusForbidden)
		return
	}

	// 2. 强制要求一次性 ticket；绝不接受 ?token= 长期凭据。
	if ticket == "" {
		http.Error(w, "WebSocket ticket is required", http.StatusUnauthorized)
		return
	}
	tk, ok := s.ConsumeTicket(ticket)
	if !ok {
		http.Error(w, "invalid or expired WebSocket ticket", http.StatusUnauthorized)
		return
	}

	// 3. 确认绑定用户仍然有效且 tokenKey 未变化（登出/改密/删号后旧票据立即失效，B3）。
	currentTokenKey := tk.tokenKey
	if s.svc.app != nil {
		rec, err := s.svc.app.FindRecordById("users", tk.userID)
		if err != nil {
			http.Error(w, "user no longer valid", http.StatusUnauthorized)
			return
		}
		currentTokenKey = rec.TokenKey()
		if tk.tokenKey != "" && currentTokenKey != tk.tokenKey {
			http.Error(w, "WebSocket ticket revoked after session change", http.StatusUnauthorized)
			return
		}
	}

	// 4. 检查服务关闭状态、并发吊销状态与单用户并发连接上限（R1、S2），并记录握手起始吊销代数。
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		http.Error(w, "server shutting down", http.StatusServiceUnavailable)
		return
	}
	if latest, ok := s.latestTokenKey[tk.userID]; ok && currentTokenKey != "" && latest != currentTokenKey {
		s.mu.Unlock()
		http.Error(w, "WebSocket ticket revoked after session change", http.StatusUnauthorized)
		return
	}
	startGen := s.revokeGen[tk.userID]
	afterAccept := s.afterAcceptHook
	userConns := s.pendingConns[tk.userID]
	for _, cl := range s.clients {
		if cl.userID == tk.userID {
			userConns++
		}
	}
	if userConns >= maxWSConnsPerUser {
		s.mu.Unlock()
		http.Error(w, "too many concurrent WebSocket connections for user", http.StatusTooManyRequests)
		return
	}
	// 在 websocket.Accept 握手前原子预占并发槽位，消除「刚发回 101 尚未登记进 clients 时超限握手也拿到 101」的竞态。
	s.pendingConns[tk.userID]++
	s.mu.Unlock()

	slotPending := true
	releasePendingLocked := func() {
		if !slotPending {
			return
		}
		slotPending = false
		if n := s.pendingConns[tk.userID] - 1; n <= 0 {
			delete(s.pendingConns, tk.userID)
		} else {
			s.pendingConns[tk.userID] = n
		}
	}
	defer func() {
		if slotPending {
			s.mu.Lock()
			releasePendingLocked()
			s.mu.Unlock()
		}
	}()

	acceptOpts := &websocket.AcceptOptions{}
	if matchedProto != "" {
		acceptOpts.Subprotocols = []string{matchedProto}
	}
	conn, err := websocket.Accept(w, r, acceptOpts)
	if err != nil {
		return
	}
	conn.SetReadLimit(wsReadLimitBytes)

	if afterAccept != nil {
		afterAccept(tk.userID)
	}

	connCtx, cancel := context.WithCancel(context.Background())
	client := &wsClient{
		userID:   tk.userID,
		tokenKey: currentTokenKey,
		conn:     conn,
		cancel:   cancel,
		sendCh:   make(chan []byte, 1),
		state: wsClientState{
			includeSummary: true,
			summaryFields:  defaultSummaryFieldMask(),
		},
	}

	s.mu.Lock()
	if s.closed {
		releasePendingLocked()
		s.mu.Unlock()
		cancel()
		_ = conn.CloseNow()
		return
	}
	// R1：若握手 I/O 期间发生用户删号（revokeGen 递增）或登出/改密（latestTokenKey 变化），立即以 4003 拒绝。
	if s.revokeGen[tk.userID] != startGen {
		releasePendingLocked()
		s.mu.Unlock()
		cancel()
		_ = conn.Close(websocket.StatusCode(4003), "Session revoked")
		return
	}
	if latest, ok := s.latestTokenKey[tk.userID]; ok && currentTokenKey != "" && latest != currentTokenKey {
		releasePendingLocked()
		s.mu.Unlock()
		cancel()
		_ = conn.Close(websocket.StatusCode(4003), "Session revoked")
		return
	}
	// 在同一把锁内将预占槽位原子转移到活跃 clients 集合，并兜底复核并发上限。
	releasePendingLocked()
	userConns = 0
	for _, cl := range s.clients {
		if cl.userID == tk.userID {
			userConns++
		}
	}
	if userConns >= maxWSConnsPerUser {
		s.mu.Unlock()
		cancel()
		_ = conn.Close(websocket.StatusPolicyViolation, "too many concurrent connections")
		return
	}
	s.nextID++
	client.id = s.nextID
	s.clients[client.id] = client
	s.clientWG.Add(1)
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.clients, client.id)
		s.mu.Unlock()
		cancel()
		_ = conn.CloseNow()
		s.clientWG.Done()
	}()

	// R1：登记进 clients 之后、启动写协程与首帧推送之前，再复核一次用户记录与 tokenKey，
	// 彻底封死「DB 已轮换 tokenKey 但钩子尚未执行」的窗口。
	if s.svc.app != nil {
		rec, err := s.svc.app.FindRecordById("users", tk.userID)
		if err != nil || (currentTokenKey != "" && rec.TokenKey() != currentTokenKey) {
			_ = conn.Close(websocket.StatusCode(4003), "Session revoked")
			return
		}
	}

	// 启动独立写协程（配合 1-slot 最新覆盖缓冲避免阻塞广播）。
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		for {
			select {
			case <-connCtx.Done():
				return
			case msg := <-client.sendCh:
				wCtx, wCancel := context.WithTimeout(connCtx, wsWriteTimeout)
				err := conn.Write(wCtx, websocket.MessageText, msg)
				wCancel()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()

	// 建立连接后立即推送首帧快照。
	s.pushClientStats(connCtx, client, true)

	// 读循环：处理 ping 与 subscribe 消息（subscribe 触发同步推送受最小间隔节流，S2）。
	for {
		_, data, err := conn.Read(connCtx)
		if err != nil {
			break
		}
		var msg WSMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		switch msg.Type {
		case "ping":
			pong, _ := json.Marshal(WSMessage{
				Type:      "pong",
				Timestamp: s.svc.clock().UTC().Format(time.RFC3339Nano),
			})
			client.enqueue(pong)
		case "subscribe":
			if s.applySubscribe(client, msg) {
				now := s.svc.clock().UTC()
				client.mu.Lock()
				allowPush := client.lastSubPushAt.IsZero() || now.Sub(client.lastSubPushAt) >= wsSubscribeMinPushInterval
				if allowPush {
					client.lastSubPushAt = now
				}
				client.mu.Unlock()
				if allowPush {
					s.pushClientStats(connCtx, client, true)
				}
			}
		}
	}

	cancel()
	<-writeDone
}

func (s *WSServer) applySubscribe(c *wsClient, msg WSMessage) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	changed := false
	if msg.Instance != "" && msg.Instance != c.state.instance {
		c.state.instance = msg.Instance
		changed = true
	}

	if msg.Start != nil || msg.End != nil {
		startStr, endStr := "", ""
		if msg.Start != nil {
			startStr = *msg.Start
		}
		if msg.End != nil {
			endStr = *msg.End
		}
		if tr, err := query.ParseTimeRange(startStr, endStr); err == nil {
			if tr != c.state.timeRange {
				c.state.timeRange = tr
				changed = true
			}
		}
	}

	if msg.MinPushIntervalMS != nil {
		v := *msg.MinPushIntervalMS
		if v < 0 {
			v = 0
		}
		if v > 60_000 {
			v = 60_000
		}
		if v != c.state.minPushIntervalMS {
			c.state.minPushIntervalMS = v
			changed = true
		}
	}

	if msg.IncludeSummary != nil {
		next := *msg.IncludeSummary
		if next != c.state.includeSummary {
			c.state.includeSummary = next
			changed = true
		}
	}

	if msg.SummaryFields != nil {
		next := summaryFieldMask{}
		for _, k := range msg.SummaryFields {
			switch k {
			case "totals":
				next.totals = true
			case "topDomains":
				next.topDomains = true
			case "topIPs":
				next.topIPs = true
			case "proxyStats":
				next.proxyStats = true
			case "countryStats":
				next.countryStats = true
			case "deviceStats":
				next.deviceStats = true
			case "ruleStats":
				next.ruleStats = true
			case "hourlyStats":
				next.hourlyStats = true
			}
		}
		if next != c.state.summaryFields {
			c.state.summaryFields = next
			changed = true
		}
	}

	if msg.IncludeTrend != nil || msg.TrendMinutes != nil || msg.TrendBucketMinutes != nil || msg.TZOffsetMinutes != nil {
		if msg.IncludeTrend != nil && !*msg.IncludeTrend {
			if c.state.includeTrend {
				c.state.includeTrend = false
				changed = true
			}
		} else {
			c.state.includeTrend = true
			if msg.TrendMinutes != nil && *msg.TrendMinutes > 0 {
				m := *msg.TrendMinutes
				if m > 30*24*60 {
					m = 30 * 24 * 60
				}
				c.state.trendMinutes = m
			} else if c.state.trendMinutes <= 0 {
				c.state.trendMinutes = 30
			}
			if msg.TrendBucketMinutes != nil && *msg.TrendBucketMinutes > 0 {
				b := *msg.TrendBucketMinutes
				if b > 24*60 {
					b = 24 * 60
				}
				c.state.trendBucketMinutes = b
			} else if c.state.trendBucketMinutes <= 0 {
				c.state.trendBucketMinutes = 1
			}
			if msg.TZOffsetMinutes != nil {
				tz := *msg.TZOffsetMinutes
				if tz < -840 {
					tz = -840
				}
				if tz > 840 {
					tz = 840
				}
				c.state.tzOffsetMinutes = tz
			}
			changed = true
		}
	}

	if msg.IncludeDeviceDetails != nil {
		if !*msg.IncludeDeviceDetails {
			if c.state.deviceSourceIP != "" {
				c.state.deviceSourceIP = ""
				changed = true
			}
		} else if msg.DeviceSourceIP != nil && strings.TrimSpace(*msg.DeviceSourceIP) != "" {
			c.state.deviceSourceIP = strings.TrimSpace(*msg.DeviceSourceIP)
			c.state.deviceDetailLimit = clampIntPtr(msg.DeviceDetailLimit, 5000, 20000)
			changed = true
		}
	}

	if msg.IncludeProxyDetails != nil {
		if !*msg.IncludeProxyDetails {
			if c.state.proxyChain != "" {
				c.state.proxyChain = ""
				changed = true
			}
		} else if msg.ProxyChain != nil && strings.TrimSpace(*msg.ProxyChain) != "" {
			c.state.proxyChain = strings.TrimSpace(*msg.ProxyChain)
			c.state.proxyDetailLimit = clampIntPtr(msg.ProxyDetailLimit, 5000, 20000)
			changed = true
		}
	}

	if msg.IncludeRuleDetails != nil {
		if !*msg.IncludeRuleDetails {
			if c.state.ruleName != "" {
				c.state.ruleName = ""
				changed = true
			}
		} else if msg.RuleName != nil && strings.TrimSpace(*msg.RuleName) != "" {
			c.state.ruleName = strings.TrimSpace(*msg.RuleName)
			c.state.ruleDetailLimit = clampIntPtr(msg.RuleDetailLimit, 5000, 20000)
			changed = true
		}
	}

	if msg.IncludeRuleChainFlow != nil && *msg.IncludeRuleChainFlow != c.state.includeRuleChainFlow {
		c.state.includeRuleChainFlow = *msg.IncludeRuleChainFlow
		changed = true
	}

	if msg.IncludeDomainsPage != nil {
		if !*msg.IncludeDomainsPage {
			if c.state.domainsPage != nil {
				c.state.domainsPage = nil
				changed = true
			}
		} else {
			c.state.domainsPage = &realtime.PageOptions{
				Offset:         nonNegIntPtr(msg.DomainsPageOffset, 0),
				Limit:          clampIntPtr(msg.DomainsPageLimit, 50, 200),
				SortBy:         strPtrVal(msg.DomainsPageSortBy, "totalDownload"),
				SortOrder:      normalizeSortOrder(strPtrVal(msg.DomainsPageSortOrder, "desc")),
				Search:         strings.TrimSpace(strPtrVal(msg.DomainsPageSearch, "")),
				OwnServiceOnly: msg.DomainsPageOwnService != nil && *msg.DomainsPageOwnService,
			}
			changed = true
		}
	}

	if msg.IncludeIPsPage != nil {
		if !*msg.IncludeIPsPage {
			if c.state.ipsPage != nil {
				c.state.ipsPage = nil
				changed = true
			}
		} else {
			c.state.ipsPage = &realtime.PageOptions{
				Offset:    nonNegIntPtr(msg.IPsPageOffset, 0),
				Limit:     clampIntPtr(msg.IPsPageLimit, 50, 200),
				SortBy:    strPtrVal(msg.IPsPageSortBy, "totalDownload"),
				SortOrder: normalizeSortOrder(strPtrVal(msg.IPsPageSortOrder, "desc")),
				Search:    strings.TrimSpace(strPtrVal(msg.IPsPageSearch, "")),
			}
			changed = true
		}
	}

	return changed
}

type wsPageKey struct {
	enabled        bool
	offset         int
	limit          int
	sortBy         string
	sortOrder      string
	search         string
	ownServiceOnly bool
}

func makeWSPageKey(p *realtime.PageOptions) wsPageKey {
	if p == nil {
		return wsPageKey{}
	}
	return wsPageKey{
		enabled:        true,
		offset:         p.Offset,
		limit:          p.Limit,
		sortBy:         p.SortBy,
		sortOrder:      p.SortOrder,
		search:         p.Search,
		ownServiceOnly: p.OwnServiceOnly,
	}
}

type wsSubKey struct {
	instanceID           string
	timeRange            query.TimeRange
	includeSummary       bool
	summaryFields        summaryFieldMask
	includeTrend         bool
	trendMinutes         int
	trendBucketMinutes   int
	tzOffsetMinutes      int
	deviceSourceIP       string
	deviceDetailLimit    int
	proxyChain           string
	proxyDetailLimit     int
	ruleName             string
	ruleDetailLimit      int
	includeRuleChainFlow bool
	domainsPage          wsPageKey
	ipsPage              wsPageKey
}

func makeWSSubKey(instID string, st wsClientState) wsSubKey {
	k := wsSubKey{
		instanceID:           instID,
		timeRange:            st.timeRange,
		includeSummary:       st.includeSummary,
		includeTrend:         st.includeTrend,
		includeRuleChainFlow: st.includeRuleChainFlow,
		domainsPage:          makeWSPageKey(st.domainsPage),
		ipsPage:              makeWSPageKey(st.ipsPage),
	}
	if st.includeSummary {
		k.summaryFields = st.summaryFields
	}
	if st.includeTrend {
		k.trendMinutes = st.trendMinutes
		k.trendBucketMinutes = st.trendBucketMinutes
		k.tzOffsetMinutes = st.tzOffsetMinutes
	}
	if st.deviceSourceIP != "" {
		k.deviceSourceIP = st.deviceSourceIP
		k.deviceDetailLimit = st.deviceDetailLimit
	}
	if st.proxyChain != "" {
		k.proxyChain = st.proxyChain
		k.proxyDetailLimit = st.proxyDetailLimit
	}
	if st.ruleName != "" {
		k.ruleName = st.ruleName
		k.ruleDetailLimit = st.ruleDetailLimit
	}
	return k
}

// NotifyTrafficUpdate 在某实例收到新流量或刷盘清空时按节流间隔向订阅客户端推送最新快照。
// 相同订阅视图参数的多客户端合并为单次查询与单次 JSON 序列化后扇出；所有后台广播协程受 broadcastWG 跟踪，
// Close() 会取消上下文并等待其全部退出，避免与 traffic.db 关闭竞态。
func (s *WSServer) NotifyTrafficUpdate(instanceID string) {
	now := s.svc.clock().UTC()

	s.mu.Lock()
	if s.closed || len(s.clients) == 0 {
		s.mu.Unlock()
		return
	}
	if last, ok := s.lastPushAt[instanceID]; ok && now.Sub(last) < wsBroadcastMinInterval {
		s.mu.Unlock()
		return
	}
	s.lastPushAt[instanceID] = now

	targets := make([]*wsClient, 0, len(s.clients))
	for _, c := range s.clients {
		targets = append(targets, c)
	}
	s.broadcastWG.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.broadcastWG.Done()
		ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
		defer cancel()
		s.broadcastStats(ctx, instanceID, targets)
	}()
}

func (s *WSServer) broadcastStats(ctx context.Context, updatedInstanceID string, targets []*wsClient) {
	if ctx.Err() != nil {
		return
	}
	now := s.svc.clock().UTC()

	type subGroup struct {
		inst    *mihomo.InstanceDTO
		state   wsClientState
		clients []*wsClient
	}

	resolvedInst := make(map[string]*mihomo.InstanceDTO, 2)
	groups := make(map[wsSubKey]*subGroup)
	groupOrder := make([]wsSubKey, 0, 4)

	for _, c := range targets {
		if ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		if c.state.minPushIntervalMS > 0 && now.Sub(c.lastSentAt) < time.Duration(c.state.minPushIntervalMS)*time.Millisecond {
			c.mu.Unlock()
			continue
		}
		st := c.state
		c.mu.Unlock()

		inst, cached := resolvedInst[st.instance]
		if !cached {
			var err error
			inst, err = s.svc.ResolveInstance(ctx, st.instance)
			if err != nil {
				inst = nil
			}
			resolvedInst[st.instance] = inst
		}
		if inst == nil {
			continue
		}
		if updatedInstanceID != "" && inst.ID != updatedInstanceID {
			continue
		}

		key := makeWSSubKey(inst.ID, st)
		g, ok := groups[key]
		if !ok {
			g = &subGroup{
				inst:  inst,
				state: st,
			}
			groups[key] = g
			groupOrder = append(groupOrder, key)
		}
		g.clients = append(g.clients, c)
	}

	if len(groupOrder) == 0 {
		return
	}
	s.broadcastRuns.Add(1)

	for _, key := range groupOrder {
		if ctx.Err() != nil {
			return
		}
		g := groups[key]
		payload, ok := s.buildStatsPayload(ctx, g.inst, g.state, now)
		if !ok {
			continue
		}
		s.broadcastGroups.Add(1)
		for _, c := range g.clients {
			c.mu.Lock()
			c.lastSentAt = now
			c.mu.Unlock()
			c.enqueue(payload)
			s.broadcastPushed.Add(1)
		}
	}
}

func (s *WSServer) pushClientStats(ctx context.Context, c *wsClient, force bool) {
	now := s.svc.clock().UTC()

	c.mu.Lock()
	if !force && c.state.minPushIntervalMS > 0 && now.Sub(c.lastSentAt) < time.Duration(c.state.minPushIntervalMS)*time.Millisecond {
		c.mu.Unlock()
		return
	}
	st := c.state
	c.lastSentAt = now
	c.mu.Unlock()

	inst, err := s.svc.ResolveInstance(ctx, st.instance)
	if err != nil || inst == nil {
		return
	}

	payload, ok := s.buildStatsPayload(ctx, inst, st, now)
	if !ok {
		return
	}
	c.enqueue(payload)
}

func (s *WSServer) buildStatsPayload(ctx context.Context, inst *mihomo.InstanceDTO, st wsClientState, now time.Time) ([]byte, bool) {
	if ctx.Err() != nil || inst == nil {
		return nil, false
	}

	summary := realtime.StatsSummary{
		Instance: &realtime.InstanceSummaryInfo{
			ID:             inst.ID,
			Name:           inst.Name,
			Enabled:        inst.Enabled,
			CollectTraffic: inst.CollectTraffic,
		},
		TopDomains:  []realtime.DomainStats{},
		TopIPs:      []realtime.IPStats{},
		ProxyStats:  []realtime.ProxyStats{},
		HourlyStats: []realtime.HourlyStats{},
	}

	if st.includeSummary {
		if full, err := s.svc.GetSummary(ctx, inst, st.timeRange); err == nil {
			if st.summaryFields.totals {
				summary.TotalUpload = full.TotalUpload
				summary.TotalDownload = full.TotalDownload
				summary.TotalConnections = full.TotalConnections
				summary.TotalDomains = full.TotalDomains
				summary.TotalIPs = full.TotalIPs
				summary.TotalProxies = full.TotalProxies
				summary.TotalRules = full.TotalRules
				summary.TodayUpload = full.TodayUpload
				summary.TodayDownload = full.TodayDownload
				summary.ActiveConnections = full.ActiveConnections
			}
			if st.summaryFields.topDomains {
				summary.TopDomains = full.TopDomains
			}
			if st.summaryFields.topIPs {
				summary.TopIPs = full.TopIPs
			}
			if st.summaryFields.proxyStats {
				summary.ProxyStats = full.ProxyStats
			}
			if st.summaryFields.ruleStats {
				summary.RuleStats = full.RuleStats
			}
			if st.summaryFields.hourlyStats {
				summary.HourlyStats = full.HourlyStats
			}
		}
		if st.summaryFields.countryStats {
			if countries, err := s.svc.GetCountryStats(ctx, inst.ID, st.timeRange, 50); err == nil {
				summary.CountryStats = countries
			}
		}
		if st.summaryFields.deviceStats {
			if devices, err := s.svc.GetDeviceStats(ctx, inst.ID, st.timeRange, 50); err == nil {
				summary.DeviceStats = devices
			}
		}
	}

	if st.includeTrend {
		if pts, err := s.svc.GetTrafficTrendAggregated(ctx, inst.ID, st.timeRange, st.trendMinutes, st.trendBucketMinutes, st.tzOffsetMinutes); err == nil {
			summary.TrendStats = pts
		}
	}
	if st.deviceSourceIP != "" {
		summary.DeviceDetailSourceIP = st.deviceSourceIP
		if doms, err := s.svc.GetDeviceDomains(ctx, inst.ID, st.deviceSourceIP, st.timeRange, st.deviceDetailLimit); err == nil {
			summary.DeviceDomains = doms
		}
		if ips, err := s.svc.GetDeviceIPs(ctx, inst.ID, st.deviceSourceIP, st.timeRange, st.deviceDetailLimit); err == nil {
			summary.DeviceIPs = ips
		}
	}
	if st.proxyChain != "" {
		summary.ProxyDetailChain = st.proxyChain
		if doms, err := s.svc.GetProxyDomains(ctx, inst.ID, st.proxyChain, st.timeRange, st.proxyDetailLimit); err == nil {
			summary.ProxyDomains = doms
		}
		if ips, err := s.svc.GetProxyIPs(ctx, inst.ID, st.proxyChain, st.timeRange, st.proxyDetailLimit); err == nil {
			summary.ProxyIPs = ips
		}
	}
	if st.ruleName != "" {
		summary.RuleDetailName = st.ruleName
		if doms, err := s.svc.GetRuleDomains(ctx, inst.ID, st.ruleName, st.timeRange, st.ruleDetailLimit); err == nil {
			summary.RuleDomains = doms
		}
		if ips, err := s.svc.GetRuleIPs(ctx, inst.ID, st.ruleName, st.timeRange, st.ruleDetailLimit); err == nil {
			summary.RuleIPs = ips
		}
	}
	if st.includeRuleChainFlow {
		if dag, err := s.svc.GetAllRuleChainFlows(ctx, inst.ID, st.timeRange); err == nil {
			summary.RuleChainFlowAll = &dag
		}
	}
	if st.domainsPage != nil {
		if page, err := s.svc.GetDomainsPaginated(ctx, inst.ID, st.timeRange, *st.domainsPage); err == nil {
			summary.DomainsPage = &page
			cp := *st.domainsPage
			summary.DomainsPageQuery = &cp
		}
	}
	if st.ipsPage != nil {
		if page, err := s.svc.GetIPsPaginated(ctx, inst.ID, st.timeRange, *st.ipsPage); err == nil {
			summary.IPsPage = &page
			cp := *st.ipsPage
			summary.IPsPageQuery = &cp
		}
	}

	if ctx.Err() != nil {
		return nil, false
	}

	payload, err := json.Marshal(WSMessage{
		Type:      "stats",
		Instance:  inst.ID,
		Data:      &summary,
		Timestamp: now.Format(time.RFC3339Nano),
	})
	if err != nil {
		return nil, false
	}
	return payload, true
}

// RevokeUser 断开指定用户的全部活跃 WebSocket 连接并作废其尚未使用的票据（如删号时调用，对应 neko-master websocket.server.auth.test.ts）。
func (s *WSServer) RevokeUser(userID string) int {
	s.ticketMu.Lock()
	for k, v := range s.tickets {
		if v.userID == userID {
			delete(s.tickets, k)
		}
	}
	delete(s.ticketsByUser, userID)
	s.ticketMu.Unlock()

	s.mu.Lock()
	s.revokeGen[userID]++
	delete(s.latestTokenKey, userID)
	var victim []*wsClient
	for _, c := range s.clients {
		if c.userID == userID {
			victim = append(victim, c)
		}
	}
	if !s.closed && len(victim) > 0 {
		s.broadcastWG.Add(len(victim))
		s.mu.Unlock()
		for _, c := range victim {
			go func(cl *wsClient) {
				defer s.broadcastWG.Done()
				_ = cl.conn.Close(websocket.StatusCode(4003), "Session revoked")
				cl.cancel()
			}(c)
		}
		return len(victim)
	}
	s.mu.Unlock()
	return len(victim)
}

// RevokeUserIfTokenKeyChanged 在用户 tokenKey 变更（登出、改密）时断开所有绑定旧 tokenKey 的活跃连接并作废旧票据（B3、R1）。
func (s *WSServer) RevokeUserIfTokenKeyChanged(userID, currentTokenKey string) int {
	s.ticketMu.Lock()
	for k, v := range s.tickets {
		if v.userID == userID && (currentTokenKey == "" || v.tokenKey != currentTokenKey) {
			delete(s.tickets, k)
		}
	}
	if list, ok := s.ticketsByUser[userID]; ok {
		kept := list[:0]
		for _, k := range list {
			if _, exists := s.tickets[k]; exists {
				kept = append(kept, k)
			}
		}
		if len(kept) < len(list) {
			clear(list[len(kept):])
		}
		if len(kept) == 0 {
			delete(s.ticketsByUser, userID)
		} else {
			s.ticketsByUser[userID] = kept
		}
	}
	s.ticketMu.Unlock()

	s.mu.Lock()
	if currentTokenKey == "" {
		s.revokeGen[userID]++
		delete(s.latestTokenKey, userID)
	} else {
		s.latestTokenKey[userID] = currentTokenKey
	}
	var victim []*wsClient
	for _, c := range s.clients {
		if c.userID == userID && (currentTokenKey == "" || c.tokenKey != currentTokenKey) {
			victim = append(victim, c)
		}
	}
	if !s.closed && len(victim) > 0 {
		s.broadcastWG.Add(len(victim))
		s.mu.Unlock()
		for _, c := range victim {
			go func(cl *wsClient) {
				defer s.broadcastWG.Done()
				_ = cl.conn.Close(websocket.StatusCode(4003), "Session revoked")
				cl.cancel()
			}(c)
		}
		return len(victim)
	}
	s.mu.Unlock()
	return len(victim)
}

// ClientCount 返回当前活跃的 WebSocket 订阅连接数。
func (s *WSServer) ClientCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.clients)
}

// Close 优雅关闭所有活跃 WebSocket 客户端、取消全部后台广播协程并等待其彻底退出。
func (s *WSServer) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	clients := make([]*wsClient, 0, len(s.clients))
	for _, c := range s.clients {
		clients = append(clients, c)
	}
	unsub := s.unsubClear
	s.unsubClear = nil
	s.mu.Unlock()

	if unsub != nil {
		unsub()
	}
	s.cancel()
	var closeWG sync.WaitGroup
	for _, c := range clients {
		closeWG.Add(1)
		go func(cl *wsClient) {
			defer closeWG.Done()
			done := make(chan struct{})
			go func() {
				_ = cl.conn.Close(websocket.StatusGoingAway, "server shutting down")
				close(done)
			}()
			timer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-done:
				timer.Stop()
			case <-timer.C:
				_ = cl.conn.CloseNow()
				<-done
			}
			cl.cancel()
		}(c)
	}
	closeWG.Wait()
	s.clientWG.Wait()
	s.broadcastWG.Wait()
}

func clampIntPtr(p *int, fallback, maxVal int) int {
	if p == nil || *p <= 0 {
		return fallback
	}
	if *p > maxVal {
		return maxVal
	}
	return *p
}

func nonNegIntPtr(p *int, fallback int) int {
	if p == nil || *p < 0 {
		return fallback
	}
	return *p
}

func strPtrVal(p *string, fallback string) string {
	if p == nil {
		return fallback
	}
	return *p
}

func normalizeSortOrder(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), "asc") {
		return "asc"
	}
	return "desc"
}

// ParseTZOffsetMinutes 按 neko-master stats.controller.ts 规则解析 tzOffsetMinutes 参数：
// 仅接受有限数字，向零截断并钳位至 [-840, 840]，其余非法串一律回退 0。
func ParseTZOffsetMinutes(raw string) int {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	var f float64
	if err := json.Unmarshal([]byte(s), &f); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0
	}
	n := int(math.Trunc(f))
	if n < -840 {
		return -840
	}
	if n > 840 {
		return 840
	}
	return n
}
