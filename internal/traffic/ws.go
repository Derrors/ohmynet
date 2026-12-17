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

// SetKeepalive 配置服务端 WebSocket Ping 间隔与 Pong 超时时间。
func (s *WSServer) SetKeepalive(pingInterval, pongTimeout time.Duration) {
	s.guard.SetWSKeepalive(pingInterval, pongTimeout)
}

// SetAfterAcceptHook 仅供测试在 websocket.Accept 完成、连接尚未登记前注入确定性同步点。
func (s *WSServer) SetAfterAcceptHook(fn func(userID string)) {
	s.guard.SetAfterAcceptHook(fn)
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
		return
	}
	defer resv.Release()

	acceptOpts := &websocket.AcceptOptions{}
	if matchedProto != "" {
		acceptOpts.Subprotocols = []string{matchedProto}
	}
	conn, rawConn, err := streamguard.AcceptWS(w, r, acceptOpts)
	if err != nil {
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
		return
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		handle.Release()
		cancel()
		_ = conn.CloseNow()
		return
	}
	s.nextID++
	client.id = s.nextID
	s.clients[client.id] = client
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.clients, client.id)
		s.mu.Unlock()
		cancel()
		_ = conn.CloseNow()
		handle.Release()
	}()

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

func (s *WSServer) buildStatsPayload(ctx context.Context, inst *mihomo.InstanceDTO, st wsClientState, now time.Time) ([]byte, bool) {
	if ctx.Err() != nil || inst == nil {
		return nil, false
	}

	qCtx, cancel := s.svc.withQueryTimeout(ctx)
	defer cancel()

	// 预先读取自有服务域名集合（不持实时锁与 DB 读事务），供多个域名维度复用。
	needOwnDomains := (st.includeSummary && st.summaryFields.topDomains) ||
		st.deviceSourceIP != "" ||
		st.proxyChain != "" ||
		st.ruleName != "" ||
		st.domainsPage != nil
	var ownSet map[string]struct{}
	if needOwnDomains {
		ownSet = s.svc.getOwnDomains(qCtx)
	}

	tr := st.timeRange
	includeRT := s.svc.repo.Router().ShouldIncludeRealtime(tr)

	var summary realtime.StatsSummary
	buildErr := s.svc.withConsistentRead(qCtx, inst.ID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		local := realtime.StatsSummary{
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

		var (
			sumTotals      query.SummaryTotals
			hasSumTotals   bool
			todayUp        int64
			todayDown      int64
			hasToday       bool
			topDomains     []realtime.DomainStats
			hasTopDomains  bool
			topIPs         []realtime.IPStats
			hasTopIPs      bool
			proxyStats     []realtime.ProxyStats
			hasProxyStats  bool
			ruleStats      []realtime.RuleStats
			hasRuleStats   bool
			countryStats   []realtime.CountryStats
			hasCountries   bool
			deviceStats    []realtime.DeviceStats
			hasDevices     bool
			trendBase      []realtime.TrafficTrendPoint
			trendEffBucket int
			hasTrend       bool
			devDomains     []realtime.DomainStats
			hasDevDomains  bool
			devIPs         []realtime.IPStats
			hasDevIPs      bool
			prxDomains     []realtime.DomainStats
			hasPrxDomains  bool
			prxIPs         []realtime.IPStats
			hasPrxIPs      bool
			rlDomains      []realtime.DomainStats
			hasRlDomains   bool
			rlIPs          []realtime.IPStats
			hasRlIPs       bool
			domPage        realtime.PaginatedDomainStats
			domPageOpts    realtime.PageOptions
			hasDomPage     bool
			ipPage         realtime.PaginatedIPStats
			hasIPPage      bool
		)

		if st.includeSummary {
			if st.summaryFields.totals {
				if v, err := txRepo.GetSummary(txCtx, inst.ID, tr.Start, tr.End); err == nil {
					sumTotals = v
					hasSumTotals = true
				}
				if up, down, err := txRepo.GetTrafficInRange(txCtx, inst.ID, tr.Start, tr.End); err == nil {
					todayUp, todayDown = up, down
					hasToday = true
				}
			}
			if st.summaryFields.topDomains {
				if v, err := txRepo.GetTopDomainsLight(txCtx, inst.ID, 10, tr.Start, tr.End); err == nil {
					topDomains = v
					hasTopDomains = true
				}
			}
			if st.summaryFields.topIPs {
				if v, err := txRepo.GetTopIPsLight(txCtx, inst.ID, 10, tr.Start, tr.End); err == nil {
					topIPs = v
					hasTopIPs = true
				}
			}
			if st.summaryFields.proxyStats || st.summaryFields.totals {
				if v, err := txRepo.GetProxyStats(txCtx, inst.ID, tr.Start, tr.End); err == nil {
					proxyStats = v
					hasProxyStats = true
				}
			}
			if st.summaryFields.ruleStats || st.summaryFields.totals {
				if v, err := txRepo.GetRuleStats(txCtx, inst.ID, tr.Start, tr.End); err == nil {
					ruleStats = v
					hasRuleStats = true
				}
			}
			if st.summaryFields.hourlyStats {
				if v, err := txRepo.GetHourlyStats(txCtx, inst.ID, 24, tr.Start, tr.End); err == nil {
					local.HourlyStats = v
				}
			}
			if st.summaryFields.countryStats {
				if v, err := txRepo.GetCountryStats(txCtx, inst.ID, 50, tr.Start, tr.End); err == nil {
					countryStats = v
					hasCountries = true
				}
			}
			if st.summaryFields.deviceStats {
				if v, err := txRepo.GetDevices(txCtx, inst.ID, 50, tr.Start, tr.End); err == nil {
					deviceStats = v
					hasDevices = true
				}
			}
		}

		if st.includeTrend {
			if base, effBucket, err := txRepo.GetTrafficTrendAggregated(txCtx, inst.ID, st.trendMinutes, st.trendBucketMinutes, tr.Start, tr.End, st.tzOffsetMinutes); err == nil {
				trendBase = base
				trendEffBucket = effBucket
				hasTrend = true
			}
		}
		if st.deviceSourceIP != "" {
			local.DeviceDetailSourceIP = st.deviceSourceIP
			if v, err := txRepo.GetDeviceDomains(txCtx, inst.ID, st.deviceSourceIP, st.deviceDetailLimit, tr.Start, tr.End); err == nil {
				devDomains = v
				hasDevDomains = true
			}
			if v, err := txRepo.GetDeviceIPs(txCtx, inst.ID, st.deviceSourceIP, st.deviceDetailLimit, tr.Start, tr.End); err == nil {
				devIPs = v
				hasDevIPs = true
			}
		}
		if st.proxyChain != "" {
			local.ProxyDetailChain = st.proxyChain
			if v, err := txRepo.GetProxyDomains(txCtx, inst.ID, st.proxyChain, st.proxyDetailLimit, tr.Start, tr.End); err == nil {
				prxDomains = v
				hasPrxDomains = true
			}
			if v, err := txRepo.GetProxyIPs(txCtx, inst.ID, st.proxyChain, st.proxyDetailLimit, tr.Start, tr.End); err == nil {
				prxIPs = v
				hasPrxIPs = true
			}
		}
		if st.ruleName != "" {
			local.RuleDetailName = st.ruleName
			if v, err := txRepo.GetRuleDomains(txCtx, inst.ID, st.ruleName, st.ruleDetailLimit, tr.Start, tr.End); err == nil {
				rlDomains = v
				hasRlDomains = true
			}
			if v, err := txRepo.GetRuleIPs(txCtx, inst.ID, st.ruleName, st.ruleDetailLimit, tr.Start, tr.End); err == nil {
				rlIPs = v
				hasRlIPs = true
			}
		}
		if st.domainsPage != nil {
			domPageOpts = *st.domainsPage
			if domPageOpts.OwnServiceOnly && len(ownSet) == 0 {
				domPage = realtime.PaginatedDomainStats{Data: []realtime.DomainStats{}, Total: 0}
				hasDomPage = true
			} else {
				if domPageOpts.OwnServiceOnly {
					domPageOpts.OwnDomains = ownSet
				}
				if v, err := txRepo.GetDomainStatsPaginated(txCtx, inst.ID, domPageOpts, tr.Start, tr.End); err == nil {
					domPage = v
					hasDomPage = true
				}
			}
		}
		if st.ipsPage != nil {
			if v, err := txRepo.GetIPStatsPaginated(txCtx, inst.ID, *st.ipsPage, tr.Start, tr.End); err == nil {
				ipPage = v
				hasIPPage = true
			}
		}

		// 在单次实时读锁内原子合并所有已订阅维度，避免重复克隆与跨组件撕裂。
		var ruleChainRT []realtime.RuleChainRow
		if includeRT && rt != nil {
			nowClock := s.svc.clock()
			nowMS := nowClock.UTC().UnixMilli()
			rt.WithRead(func(v *realtime.InstanceView) {
				if hasSumTotals {
					up, down, conns := v.SummaryDelta()
					sumTotals.TotalUpload += up
					sumTotals.TotalDownload += down
					sumTotals.TotalConnections += conns
				}
				if hasToday {
					dUp, dDown := v.TodayDelta(nowClock)
					todayUp += dUp
					todayDown += dDown
				}
				if hasTopDomains {
					topDomains = v.MergeDomains(topDomains, 10)
				}
				if hasTopIPs {
					topIPs = v.MergeIPs(topIPs, 10)
				}
				if hasProxyStats {
					proxyStats = mergeProxyStatsFirstHop(v.MergeProxies(proxyStats))
				}
				if hasRuleStats {
					ruleStats = v.MergeRules(ruleStats)
				}
				if hasCountries {
					countryStats = v.MergeCountries(countryStats, 50)
				}
				if hasDevices {
					deviceStats = v.MergeDevices(deviceStats, 50)
				}
				if hasTrend {
					trendBase = v.MergeTrend(trendBase, st.trendMinutes, trendEffBucket, nowMS, st.tzOffsetMinutes)
				}
				if hasDevDomains {
					devDomains = v.MergeDeviceDomains(st.deviceSourceIP, devDomains, st.deviceDetailLimit)
				}
				if hasDevIPs {
					devIPs = v.MergeDeviceIPs(st.deviceSourceIP, devIPs, st.deviceDetailLimit)
				}
				if hasPrxDomains {
					prxDomains = v.MergeProxyDomains(st.proxyChain, prxDomains, st.proxyDetailLimit)
				}
				if hasPrxIPs {
					prxIPs = v.MergeProxyIPs(st.proxyChain, prxIPs, st.proxyDetailLimit)
				}
				if hasRlDomains {
					rlDomains = v.MergeRuleDomains(st.ruleName, rlDomains, st.ruleDetailLimit)
				}
				if hasRlIPs {
					rlIPs = v.MergeRuleIPs(st.ruleName, rlIPs, st.ruleDetailLimit)
				}
				if st.includeRuleChainFlow {
					ruleChainRT = v.RuleChainDeltas()
				}
				if hasDomPage && !(domPageOpts.OwnServiceOnly && len(ownSet) == 0) {
					domPage = v.MergeDomainsPage(domPage, domPageOpts)
				}
				if hasIPPage {
					ipPage = v.MergeIPsPage(ipPage, *st.ipsPage)
				}
			})
		}

		if includeRT {
			if hasTopIPs {
				topIPs = txRepo.PopulateGeoIPs(txCtx, topIPs)
			}
			if hasDevIPs {
				devIPs = txRepo.PopulateGeoIPs(txCtx, devIPs)
			}
			if hasPrxIPs {
				prxIPs = txRepo.PopulateGeoIPs(txCtx, prxIPs)
			}
			if hasRlIPs {
				rlIPs = txRepo.PopulateGeoIPs(txCtx, rlIPs)
			}
			if hasIPPage {
				ipPage.Data = txRepo.PopulateGeoIPs(txCtx, ipPage.Data)
			}
		}

		if st.includeRuleChainFlow {
			if dag, err := txRepo.GetAllRuleChainFlows(txCtx, inst.ID, tr.Start, tr.End, ruleChainRT); err == nil {
				local.RuleChainFlowAll = &dag
			}
		}

		if st.includeSummary {
			if st.summaryFields.totals && hasSumTotals {
				local.TotalUpload = sumTotals.TotalUpload
				local.TotalDownload = sumTotals.TotalDownload
				local.TotalConnections = sumTotals.TotalConnections
				local.TotalDomains = sumTotals.UniqueDomains
				local.TotalIPs = sumTotals.UniqueIPs
				local.TotalProxies = len(proxyStats)
				local.TotalRules = len(ruleStats)
				if hasToday {
					local.TodayUpload = todayUp
					local.TodayDownload = todayDown
				}
				local.ActiveConnections = s.svc.trackedConnectionsCount(inst.ID)
			}
			if st.summaryFields.topDomains && hasTopDomains {
				local.TopDomains = topDomains
			}
			if st.summaryFields.topIPs && hasTopIPs {
				local.TopIPs = topIPs
			}
			if st.summaryFields.proxyStats && hasProxyStats {
				local.ProxyStats = proxyStats
			}
			if st.summaryFields.ruleStats && hasRuleStats {
				local.RuleStats = ruleStats
			}
			if st.summaryFields.countryStats && hasCountries {
				local.CountryStats = countryStats
			}
			if st.summaryFields.deviceStats && hasDevices {
				local.DeviceStats = deviceStats
			}
		}
		if hasTrend {
			if trendEffBucket != st.trendBucketMinutes {
				pts := make([]realtime.TrafficTrendPoint, len(trendBase))
				for i, pt := range trendBase {
					pt.BucketMinutes = trendEffBucket
					pts[i] = pt
				}
				local.TrendStats = pts
			} else {
				local.TrendStats = trendBase
			}
		}
		if hasDevDomains {
			local.DeviceDomains = devDomains
		}
		if hasDevIPs {
			local.DeviceIPs = devIPs
		}
		if hasPrxDomains {
			local.ProxyDomains = prxDomains
		}
		if hasPrxIPs {
			local.ProxyIPs = prxIPs
		}
		if hasRlDomains {
			local.RuleDomains = rlDomains
		}
		if hasRlIPs {
			local.RuleIPs = rlIPs
		}
		if hasDomPage {
			local.DomainsPage = &domPage
			cp := *st.domainsPage
			local.DomainsPageQuery = &cp
		}
		if hasIPPage {
			local.IPsPage = &ipPage
			cp := *st.ipsPage
			local.IPsPageQuery = &cp
		}

		summary = local
		return nil
	})
	if buildErr != nil || ctx.Err() != nil {
		return nil, false
	}

	if len(ownSet) > 0 {
		annotateWithOwnSet := func(rows []realtime.DomainStats) {
			for i := range rows {
				norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rows[i].Domain), "."))
				_, rows[i].OwnService = ownSet[norm]
			}
		}
		annotateWithOwnSet(summary.TopDomains)
		annotateWithOwnSet(summary.DeviceDomains)
		annotateWithOwnSet(summary.ProxyDomains)
		annotateWithOwnSet(summary.RuleDomains)
		if summary.DomainsPage != nil {
			annotateWithOwnSet(summary.DomainsPage.Data)
		}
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
