// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/websocket/websocket.server.ts
//   - apps/collector/src/modules/websocket/message.parser.ts
//
// 安全增强：浏览器 WebSocket 不允许携带长期 JWT（禁止 ?token=），改为通过
// POST /api/traffic/ws-ticket 换取 30 秒一次性、用户绑定的票据，并在握手前强制同源校验。
package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/coder/websocket"
)

const (
	wsBroadcastMinInterval     = 1 * time.Second
	wsWriteTimeout             = 5 * time.Second
	wsReadLimitBytes           = 64 * 1024
	wsSubscribeMinPushInterval = 250 * time.Millisecond
)

// WSTicketResponse 为 POST /api/traffic/ws-ticket 返回结构。
type WSTicketResponse = streamguard.TicketResponse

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

// WSServer 负责流量 WebSocket 订阅与实时统计广播，票据、同源、吊销与连接槽统一委托 streamguard。
type WSServer struct {
	svc    *Service
	guard  *streamguard.Guard
	ctx    context.Context
	cancel context.CancelFunc

	mu          sync.Mutex
	closed      bool
	nextID      uint64
	clients     map[uint64]*wsClient
	lastPushAt  map[string]time.Time
	unsubClear  func()
	broadcastWG sync.WaitGroup

	broadcastRuns   atomic.Int64
	broadcastGroups atomic.Int64
	broadcastPushed atomic.Int64
}

func newWSServer(svc *Service) *WSServer {
	ctx, cancel := context.WithCancel(context.Background())
	var userLookup streamguard.UserLookupFunc
	if svc != nil {
		userLookup = svc.userLookup
	}
	var clock func() time.Time
	if svc != nil {
		clock = svc.clock
	}
	s := &WSServer{
		svc: svc,
		guard: streamguard.New(streamguard.Config{
			UserLookup: userLookup,
			Clock:      clock,
		}),
		ctx:        ctx,
		cancel:     cancel,
		clients:    make(map[uint64]*wsClient),
		lastPushAt: make(map[string]time.Time),
	}
	if svc != nil && svc.realtime != nil {
		s.unsubClear = svc.realtime.OnCleared(func(instanceID string) {
			s.NotifyTrafficUpdate(instanceID)
		})
	}
	return s
}

// BroadcastMetrics 返回广播统计指标：
//   - runs：完成全部订阅组构建（构建期间上下文未取消且至少存在一个有效组）并进入入队阶段的广播轮次计数；
//   - groups：完成载荷构建并进入入队阶段的去重订阅组总数；
//   - pushed：向客户端发送队列（1 槽位最新覆盖缓冲）执行入队的累计次数（慢客户端可能覆盖尚未发出的旧帧，并非网络实际发出的帧数）。
//
// 三项指标均先于客户端入队原子更新，客户端收到本轮帧时即可观测到完整计数。
func (s *WSServer) BroadcastMetrics() (runs, groups, pushed int64) {
	return s.broadcastRuns.Load(), s.broadcastGroups.Load(), s.broadcastPushed.Load()
}

// SetIngressToken 设置本机 ingress 转发协议校验令牌。
func (s *WSServer) SetIngressToken(token string) {
	s.guard.SetIngressToken(token)
}

// GuardForTest 仅供跨包测试访问底层 streamguard 实例以注入确定性同步点。
func (s *WSServer) GuardForTest() *streamguard.Guard {
	return s.guard
}

// IssueTicket 为已登录用户签发 30 秒有效、绑定当前 tokenKey 的一次性 WebSocket 握手票据。
func (s *WSServer) IssueTicket(userID, tokenKey string) (WSTicketResponse, error) {
	return s.guard.IssueTicket(userID, tokenKey, "")
}

// ServeHTTP 处理 GET /api/traffic/ws 握手与连接生命周期。
func (s *WSServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 0. 严格仅从 Sec-WebSocket-Protocol 子协议提取票据，同时剥离 URL 中非法出现的 ?ticket= / ?token=。
	ticket, matchedProto, tkErr := streamguard.ExtractWSSubprotocolTicket(r)

	// 1. 先执行服务端协议同源校验，避免跨站攻击探测或消耗一次性票据。
	if !s.guard.VerifySameOrigin(r) {
		if s.svc != nil && s.svc.logger != nil {
			s.svc.logger.Warn("traffic websocket rejected by same-origin check",
				"reason", s.guard.SameOriginMismatchReason(r),
			)
		}
		http.Error(w, "cross-origin WebSocket connection rejected", http.StatusForbidden)
		return
	}

	// 2. 拒绝查询参数中的 token/ticket 或缺失票据。
	if tkErr != nil {
		http.Error(w, tkErr.Error(), http.StatusUnauthorized)
		return
	}

	// 3. 消费一次性票据、校验用户与会话状态并原子预占并发连接槽位。
	resv, err := s.guard.AcquireTicket(ticket, "")
	if err != nil {
		s.writeWSTicketAcquireError(w, err)
		return
	}
	defer resv.Release()

	acceptOpts := &websocket.AcceptOptions{
		// 同源与协议一致性已由上方 streamguard.VerifySameOrigin 严格校验；跳过 coder/websocket
		// 的二次字符串比对，避免默认端口（:80/:443）等合法同源请求被误拒。
		InsecureSkipVerify: true,
	}
	if matchedProto != "" {
		acceptOpts.Subprotocols = []string{matchedProto}
	}
	conn, rawConn, err := streamguard.AcceptWS(w, r, acceptOpts)
	if err != nil {
		if s.svc != nil && s.svc.logger != nil {
			s.svc.logger.Warn("traffic websocket accept failed", "error", err)
		}
		return
	}
	conn.SetReadLimit(wsReadLimitBytes)

	resv.RunAfterAcceptHook()

	connCtx, cancel := context.WithCancel(context.Background())
	client := &wsClient{
		userID:   resv.UserID(),
		tokenKey: resv.TokenKey(),
		conn:     conn,
		cancel:   cancel,
		sendCh:   make(chan []byte, 1),
		state: wsClientState{
			includeSummary: true,
			summaryFields:  defaultSummaryFieldMask(),
		},
	}

	handle, err := resv.Activate(func(reason streamguard.CloseReason) {
		if reason == streamguard.CloseReasonRevoked {
			streamguard.CloseWSBounded(conn, rawConn, streamguard.CloseCodeSessionRevoked, "Session revoked", streamguard.DefaultWSCloseTimeout)
		} else {
			streamguard.CloseWSBounded(conn, rawConn, websocket.StatusGoingAway, "server shutting down", streamguard.DefaultWSCloseTimeout)
		}
		cancel()
	})
	if err != nil {
		cancel()
		s.closeWSActivationError(conn, rawConn, err)
		return
	}

	if !s.registerWSClient(client) {
		handle.Release()
		cancel()
		_ = conn.CloseNow()
		return
	}
	defer func() {
		s.unregisterWSClient(client.id)
		cancel()
		_ = conn.CloseNow()
		handle.Release()
	}()

	s.serveWSClientLoop(connCtx, cancel, conn, client)
}

func (s *WSServer) writeWSTicketAcquireError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, streamguard.ErrTooManyConns):
		http.Error(w, "too many concurrent WebSocket connections for user", http.StatusTooManyRequests)
	case errors.Is(err, streamguard.ErrClosed):
		http.Error(w, "server shutting down", http.StatusServiceUnavailable)
	case errors.Is(err, streamguard.ErrUserLookupFailed):
		if s.svc != nil && s.svc.logger != nil {
			s.svc.logger.Warn("traffic websocket user verification failed", "error", err)
		}
		http.Error(w, "session verification unavailable", http.StatusInternalServerError)
	default:
		http.Error(w, err.Error(), http.StatusUnauthorized)
	}
}

func (s *WSServer) closeWSActivationError(conn *websocket.Conn, rawConn net.Conn, err error) {
	switch {
	case errors.Is(err, streamguard.ErrSessionRevoked):
		streamguard.CloseWSBounded(conn, rawConn, streamguard.CloseCodeSessionRevoked, "Session revoked", streamguard.DefaultWSCloseTimeout)
	case errors.Is(err, streamguard.ErrUserLookupFailed):
		if s.svc != nil && s.svc.logger != nil {
			s.svc.logger.Warn("traffic websocket user verification failed during activation", "error", err)
		}
		streamguard.CloseWSBounded(conn, rawConn, websocket.StatusInternalError, "session verification unavailable", streamguard.DefaultWSCloseTimeout)
	case errors.Is(err, streamguard.ErrTooManyConns):
		streamguard.CloseWSBounded(conn, rawConn, websocket.StatusPolicyViolation, "too many concurrent connections", streamguard.DefaultWSCloseTimeout)
	default:
		_ = conn.CloseNow()
	}
}

func (s *WSServer) registerWSClient(client *wsClient) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.nextID++
	client.id = s.nextID
	s.clients[client.id] = client
	return true
}

func (s *WSServer) unregisterWSClient(clientID uint64) {
	s.mu.Lock()
	delete(s.clients, clientID)
	s.mu.Unlock()
}

func (s *WSServer) serveWSClientLoop(connCtx context.Context, cancel context.CancelFunc, conn *websocket.Conn, client *wsClient) {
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

	// 服务端定期发送 Ping，Pong 超时即主动断开半开连接并释放连接槽。
	pingInt, pongTimeout := s.guard.WSKeepalive()
	stopKeepalive := streamguard.StartWSKeepalive(connCtx, conn, func() {
		cancel()
		_ = conn.CloseNow()
	}, pingInt, pongTimeout)
	defer stopKeepalive()

	// 建立连接后立即推送首帧快照。
	s.pushClientStats(connCtx, client, true)

	// 读循环：处理 ping 与 subscribe 消息（subscribe 触发同步推送受最小间隔节流）。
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

	stopKeepalive()
	cancel()
	<-writeDone
}

func (s *WSServer) applySubscribe(c *wsClient, msg WSMessage) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	changed := applyCoreSubscribe(&c.state, msg)
	if applyTrendSubscribe(&c.state, msg) {
		changed = true
	}
	if applyDetailSubscribe(&c.state, msg) {
		changed = true
	}
	if applyPageSubscribe(&c.state, msg) {
		changed = true
	}
	return changed
}

func applyCoreSubscribe(state *wsClientState, msg WSMessage) bool {
	changed := false
	if msg.Instance != "" && msg.Instance != state.instance {
		state.instance = msg.Instance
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
			if tr != state.timeRange {
				state.timeRange = tr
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
		if v != state.minPushIntervalMS {
			state.minPushIntervalMS = v
			changed = true
		}
	}

	if msg.IncludeSummary != nil {
		next := *msg.IncludeSummary
		if next != state.includeSummary {
			state.includeSummary = next
			changed = true
		}
	}

	if msg.SummaryFields != nil {
		next := parseSummaryFieldMask(msg.SummaryFields)
		if next != state.summaryFields {
			state.summaryFields = next
			changed = true
		}
	}

	return changed
}

func parseSummaryFieldMask(fields []string) summaryFieldMask {
	var next summaryFieldMask
	for _, k := range fields {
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
	return next
}

func applyTrendSubscribe(state *wsClientState, msg WSMessage) bool {
	if msg.IncludeTrend == nil && msg.TrendMinutes == nil && msg.TrendBucketMinutes == nil && msg.TZOffsetMinutes == nil {
		return false
	}
	if msg.IncludeTrend != nil && !*msg.IncludeTrend {
		if state.includeTrend {
			state.includeTrend = false
			return true
		}
		return false
	}
	state.includeTrend = true
	if msg.TrendMinutes != nil && *msg.TrendMinutes > 0 {
		m := *msg.TrendMinutes
		if m > 30*24*60 {
			m = 30 * 24 * 60
		}
		state.trendMinutes = m
	} else if state.trendMinutes <= 0 {
		state.trendMinutes = 30
	}
	if msg.TrendBucketMinutes != nil && *msg.TrendBucketMinutes > 0 {
		b := *msg.TrendBucketMinutes
		if b > 24*60 {
			b = 24 * 60
		}
		state.trendBucketMinutes = b
	} else if state.trendBucketMinutes <= 0 {
		state.trendBucketMinutes = 1
	}
	if msg.TZOffsetMinutes != nil {
		tz := *msg.TZOffsetMinutes
		if tz < -840 {
			tz = -840
		}
		if tz > 840 {
			tz = 840
		}
		state.tzOffsetMinutes = tz
	}
	return true
}

func applyDetailSubscribe(state *wsClientState, msg WSMessage) bool {
	changed := false
	if msg.IncludeDeviceDetails != nil {
		if !*msg.IncludeDeviceDetails {
			if state.deviceSourceIP != "" {
				state.deviceSourceIP = ""
				changed = true
			}
		} else if msg.DeviceSourceIP != nil && strings.TrimSpace(*msg.DeviceSourceIP) != "" {
			state.deviceSourceIP = strings.TrimSpace(*msg.DeviceSourceIP)
			state.deviceDetailLimit = clampIntPtr(msg.DeviceDetailLimit, 5000, 20000)
			changed = true
		}
	}

	if msg.IncludeProxyDetails != nil {
		if !*msg.IncludeProxyDetails {
			if state.proxyChain != "" {
				state.proxyChain = ""
				changed = true
			}
		} else if msg.ProxyChain != nil && strings.TrimSpace(*msg.ProxyChain) != "" {
			state.proxyChain = strings.TrimSpace(*msg.ProxyChain)
			state.proxyDetailLimit = clampIntPtr(msg.ProxyDetailLimit, 5000, 20000)
			changed = true
		}
	}

	if msg.IncludeRuleDetails != nil {
		if !*msg.IncludeRuleDetails {
			if state.ruleName != "" {
				state.ruleName = ""
				changed = true
			}
		} else if msg.RuleName != nil && strings.TrimSpace(*msg.RuleName) != "" {
			state.ruleName = strings.TrimSpace(*msg.RuleName)
			state.ruleDetailLimit = clampIntPtr(msg.RuleDetailLimit, 5000, 20000)
			changed = true
		}
	}

	if msg.IncludeRuleChainFlow != nil && *msg.IncludeRuleChainFlow != state.includeRuleChainFlow {
		state.includeRuleChainFlow = *msg.IncludeRuleChainFlow
		changed = true
	}
	return changed
}

func applyPageSubscribe(state *wsClientState, msg WSMessage) bool {
	changed := false
	if msg.IncludeDomainsPage != nil {
		if !*msg.IncludeDomainsPage {
			if state.domainsPage != nil {
				state.domainsPage = nil
				changed = true
			}
		} else {
			state.domainsPage = &realtime.PageOptions{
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
			if state.ipsPage != nil {
				state.ipsPage = nil
				changed = true
			}
		} else {
			state.ipsPage = &realtime.PageOptions{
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

	type preparedGroup struct {
		clients []*wsClient
		payload []byte
	}
	prepared := make([]preparedGroup, 0, len(groupOrder))
	var totalPushed int64
	for _, key := range groupOrder {
		if ctx.Err() != nil {
			return
		}
		g := groups[key]
		payload, ok := s.buildStatsPayload(ctx, g.inst, g.state, now)
		if !ok {
			continue
		}
		prepared = append(prepared, preparedGroup{
			clients: g.clients,
			payload: payload,
		})
		totalPushed += int64(len(g.clients))
	}
	if ctx.Err() != nil || len(prepared) == 0 {
		return
	}

	// 严格先于向任何客户端发送帧更新指标：一旦客户端读到本轮广播帧，BroadcastMetrics 必然可见完整计数。
	s.broadcastRuns.Add(1)
	s.broadcastGroups.Add(int64(len(prepared)))
	s.broadcastPushed.Add(totalPushed)
	for _, pg := range prepared {
		for _, c := range pg.clients {
			c.mu.Lock()
			c.lastSentAt = now
			c.mu.Unlock()
			c.enqueue(pg.payload)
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

// RevokeUser 断开指定用户的全部活跃 WebSocket 连接并作废其尚未使用的票据。
func (s *WSServer) RevokeUser(userID string) int {
	return s.guard.RevokeUser(userID)
}

// RevokeUserIfTokenKeyChanged 在用户 tokenKey 变更（登出、改密）时断开所有绑定旧 tokenKey 的活跃连接并作废旧票据。
func (s *WSServer) RevokeUserIfTokenKeyChanged(userID, currentTokenKey string) int {
	return s.guard.RevokeUserIfTokenKeyChanged(userID, currentTokenKey)
}

// ClientCount 返回当前活跃的 WebSocket 订阅连接数。
func (s *WSServer) ClientCount() int {
	return s.guard.ActiveConnCount()
}

// Close 优雅关闭所有活跃 WebSocket 客户端、取消全部后台广播协程并等待其彻底退出。
func (s *WSServer) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	unsub := s.unsubClear
	s.unsubClear = nil
	s.mu.Unlock()

	if unsub != nil {
		unsub()
	}
	s.cancel()
	s.guard.Close()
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
