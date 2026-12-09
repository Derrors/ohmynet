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
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/coder/websocket"
)

const (
	wsBroadcastMinInterval = 1 * time.Second
	wsWriteTimeout         = 5 * time.Second
	wsReadLimitBytes       = 64 * 1024
)

// WSTicketResponse 为 POST /api/traffic/ws-ticket 返回结构。
type WSTicketResponse struct {
	Ticket    string `json:"ticket"`
	ExpiresIn int    `json:"expires_in"`
}

type wsTicket struct {
	userID    string
	expiresAt time.Time
}

// WSMessage 兼容 neko-master WebSocket 双向消息格式（backendId 替换为 instance）。
type WSMessage struct {
	Type                 string   `json:"type"`
	Instance             string   `json:"instance,omitempty"`
	Start                *string  `json:"start,omitempty"`
	End                  *string  `json:"end,omitempty"`
	MinPushIntervalMS    *int     `json:"minPushIntervalMs,omitempty"`
	IncludeSummary       *bool    `json:"includeSummary,omitempty"`
	SummaryFields        []string `json:"summaryFields,omitempty"`
	IncludeTrend         *bool    `json:"includeTrend,omitempty"`
	TrendMinutes         *int     `json:"trendMinutes,omitempty"`
	TrendBucketMinutes   *int     `json:"trendBucketMinutes,omitempty"`
	TZOffsetMinutes      *int     `json:"tzOffsetMinutes,omitempty"`
	IncludeDeviceDetails *bool    `json:"includeDeviceDetails,omitempty"`
	DeviceSourceIP       *string  `json:"deviceSourceIP,omitempty"`
	DeviceDetailLimit    *int     `json:"deviceDetailLimit,omitempty"`
	IncludeProxyDetails  *bool    `json:"includeProxyDetails,omitempty"`
	ProxyChain           *string  `json:"proxyChain,omitempty"`
	ProxyDetailLimit     *int     `json:"proxyDetailLimit,omitempty"`
	IncludeRuleDetails   *bool    `json:"includeRuleDetails,omitempty"`
	RuleName             *string  `json:"ruleName,omitempty"`
	RuleDetailLimit      *int     `json:"ruleDetailLimit,omitempty"`
	IncludeRuleChainFlow *bool    `json:"includeRuleChainFlow,omitempty"`
	IncludeDomainsPage   *bool    `json:"includeDomainsPage,omitempty"`
	DomainsPageOffset    *int     `json:"domainsPageOffset,omitempty"`
	DomainsPageLimit     *int     `json:"domainsPageLimit,omitempty"`
	DomainsPageSortBy    *string  `json:"domainsPageSortBy,omitempty"`
	DomainsPageSortOrder *string  `json:"domainsPageSortOrder,omitempty"`
	DomainsPageSearch    *string  `json:"domainsPageSearch,omitempty"`
	IncludeIPsPage       *bool    `json:"includeIPsPage,omitempty"`
	IPsPageOffset        *int     `json:"ipsPageOffset,omitempty"`
	IPsPageLimit         *int     `json:"ipsPageLimit,omitempty"`
	IPsPageSortBy        *string  `json:"ipsPageSortBy,omitempty"`
	IPsPageSortOrder     *string  `json:"ipsPageSortOrder,omitempty"`
	IPsPageSearch        *string  `json:"ipsPageSearch,omitempty"`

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
	id         uint64
	userID     string
	conn       *websocket.Conn
	cancel     context.CancelFunc
	sendCh     chan []byte // 1-slot 最新覆盖缓冲，防止慢浏览器撑爆内存或阻塞广播
	mu         sync.Mutex
	state      wsClientState
	lastSentAt time.Time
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
	svc *Service

	ticketMu sync.Mutex
	tickets  map[string]wsTicket

	mu         sync.Mutex
	closed     bool
	nextID     uint64
	clients    map[uint64]*wsClient
	lastPushAt map[string]time.Time
	unsubClear func()
	clientWG   sync.WaitGroup
}

func newWSServer(svc *Service) *WSServer {
	s := &WSServer{
		svc:        svc,
		tickets:    make(map[string]wsTicket),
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

// IssueTicket 为已登录用户签发 30 秒有效的一次性 WebSocket 握手票据。
func (s *WSServer) IssueTicket(userID string) (WSTicketResponse, error) {
	if strings.TrimSpace(userID) == "" {
		return WSTicketResponse{}, errors.New("user ID required")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return WSTicketResponse{}, err
	}
	token := hex.EncodeToString(raw[:])
	now := s.svc.clock().UTC()

	s.ticketMu.Lock()
	for k, v := range s.tickets {
		if !now.Before(v.expiresAt) {
			delete(s.tickets, k)
		}
	}
	if len(s.tickets) >= maxPendingWSTickets {
		// 达到待用票据上限时清理最早过期的条目，防止内存膨胀。
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, v := range s.tickets {
			if first || v.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = v.expiresAt
				first = false
			}
		}
		if oldestKey != "" {
			delete(s.tickets, oldestKey)
		}
	}
	s.tickets[token] = wsTicket{
		userID:    userID,
		expiresAt: now.Add(wsTicketTTLSeconds * time.Second),
	}
	s.ticketMu.Unlock()

	return WSTicketResponse{
		Ticket:    token,
		ExpiresIn: wsTicketTTLSeconds,
	}, nil
}

// ConsumeTicket 原子消费一张一次性票据；票据不存在、已使用或已过期均返回 false。
func (s *WSServer) ConsumeTicket(token string) (string, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", false
	}
	now := s.svc.clock().UTC()

	s.ticketMu.Lock()
	t, ok := s.tickets[token]
	if ok {
		delete(s.tickets, token)
	}
	s.ticketMu.Unlock()

	if !ok || !now.Before(t.expiresAt) {
		return "", false
	}
	return t.userID, true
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

// ServeHTTP 处理 GET /api/traffic/ws 握手与连接生命周期。
func (s *WSServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. 先执行同源校验，避免跨站攻击探测或消耗一次性票据。
	if !VerifySameOrigin(r) {
		http.Error(w, "cross-origin WebSocket connection rejected", http.StatusForbidden)
		return
	}

	// 2. 强制要求一次性 ticket 参数；绝不接受 ?token= 长期凭据。
	ticket := r.URL.Query().Get("ticket")
	if ticket == "" {
		http.Error(w, "WebSocket ticket is required", http.StatusUnauthorized)
		return
	}
	userID, ok := s.ConsumeTicket(ticket)
	if !ok {
		http.Error(w, "invalid or expired WebSocket ticket", http.StatusUnauthorized)
		return
	}

	// 3. 确认绑定用户仍然有效（未被删除）。
	if s.svc.app != nil {
		if _, err := s.svc.app.FindRecordById("users", userID); err != nil {
			http.Error(w, "user no longer valid", http.StatusUnauthorized)
			return
		}
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		http.Error(w, "server shutting down", http.StatusServiceUnavailable)
		return
	}
	s.mu.Unlock()

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{})
	if err != nil {
		return
	}
	conn.SetReadLimit(wsReadLimitBytes)

	connCtx, cancel := context.WithCancel(context.Background())
	client := &wsClient{
		userID: userID,
		conn:   conn,
		cancel: cancel,
		sendCh: make(chan []byte, 1),
		state: wsClientState{
			includeSummary: true,
			summaryFields:  defaultSummaryFieldMask(),
		},
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		_ = conn.CloseNow()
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

	// 读循环：处理 ping 与 subscribe 消息。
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
				s.pushClientStats(connCtx, client, true)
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
				Offset:    nonNegIntPtr(msg.DomainsPageOffset, 0),
				Limit:     clampIntPtr(msg.DomainsPageLimit, 50, 200),
				SortBy:    strPtrVal(msg.DomainsPageSortBy, "totalDownload"),
				SortOrder: normalizeSortOrder(strPtrVal(msg.DomainsPageSortOrder, "desc")),
				Search:    strings.TrimSpace(strPtrVal(msg.DomainsPageSearch, "")),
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

// NotifyTrafficUpdate 在某实例收到新流量或刷盘清空时按节流间隔向订阅客户端推送最新快照。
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
	s.mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, c := range targets {
			s.pushClientStats(ctx, c, false)
		}
	}()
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

	payload, err := json.Marshal(WSMessage{
		Type:      "stats",
		Instance:  inst.ID,
		Data:      &summary,
		Timestamp: now.Format(time.RFC3339Nano),
	})
	if err != nil {
		return
	}
	c.enqueue(payload)
}

// RevokeUser 断开指定用户的全部活跃 WebSocket 连接并作废其尚未使用的票据（如登出或改密时调用，对应 neko-master websocket.server.auth.test.ts）。
func (s *WSServer) RevokeUser(userID string) int {
	s.ticketMu.Lock()
	for k, v := range s.tickets {
		if v.userID == userID {
			delete(s.tickets, k)
		}
	}
	s.ticketMu.Unlock()

	s.mu.Lock()
	var victim []*wsClient
	for _, c := range s.clients {
		if c.userID == userID {
			victim = append(victim, c)
		}
	}
	s.mu.Unlock()

	for _, c := range victim {
		go func(cl *wsClient) {
			_ = cl.conn.Close(websocket.StatusCode(4003), "Session revoked")
			cl.cancel()
		}(c)
	}
	return len(victim)
}

// ClientCount 返回当前活跃的 WebSocket 订阅连接数。
func (s *WSServer) ClientCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.clients)
}

// Close 优雅关闭所有活跃 WebSocket 客户端并清理监听器。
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
	for _, c := range clients {
		_ = c.conn.Close(websocket.StatusGoingAway, "server shutting down")
		c.cancel()
	}
	s.clientWG.Wait()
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
