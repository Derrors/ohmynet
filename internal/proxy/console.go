package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/migrations"
	"github.com/coder/websocket"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// ConsoleSegmentMaxLen 为控制台路径段（组名、节点名、provider 名、连接 ID）的最大字节长度（§2.2）。
	ConsoleSegmentMaxLen = 256
	// ConsoleDelayTimeoutMinMS / Max / Default 为测速超时范围（1000–10000 ms，§2.2）。
	ConsoleDelayTimeoutMinMS     = 1000
	ConsoleDelayTimeoutMaxMS     = 10000
	ConsoleDelayTimeoutDefaultMS = 5000

	// ConsoleMaxConcurrentDelaysPerInstance 为单实例同时允许的最大测速并发数（§2.2）。
	ConsoleMaxConcurrentDelaysPerInstance = 2
	// ConsoleMaxDelaysPerAdminPerMin 为单个管理员每分钟最多发起的测速次数（§2.2）。
	ConsoleMaxDelaysPerAdminPerMin = 30
	// ConsoleMaxWritesPerAdminPerMin 为单个管理员每分钟最多发起的控制台写操作次数（D1）。
	ConsoleMaxWritesPerAdminPerMin = 60
	// consoleRateWindow 为控制台滑动窗口限速周期。
	consoleRateWindow = 1 * time.Minute
	// consoleMaxRateKeys 为限速表键数上限，防内存无界增长。
	consoleMaxRateKeys = 1024

	consoleLogTicketTTLSeconds     = 30
	consoleLogTicketPrefix         = "ohmynet-ticket."
	consoleLogMaxTicketsPerUserMin = 30
	consoleLogMaxPendingPerUser    = 10
	consoleLogMaxPendingGlobal     = 1000
	consoleLogMaxWSConnsPerUser    = 8
	consoleLogWSWriteTimeout       = 5 * time.Second
	consoleLogWSReadLimitBytes     = 16 * 1024
)

// ConsoleProxyItem 为经过字段白名单裁剪的控制台代理组/节点视图（§2.1 / D3）。
// 严禁包含 server、port、password、uuid 等敏感节点定义。
type ConsoleProxyItem struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Now      string   `json:"now,omitempty"`
	All      []string `json:"all,omitempty"`
	Delay    int      `json:"delay"`
	Alive    bool     `json:"alive"`
	UDP      bool     `json:"udp"`
	Provider string   `json:"provider,omitempty"`
}

// ConsoleProviderItem 为经过字段白名单裁剪的控制台 proxy-provider 视图（不含 url、header 或凭据）。
type ConsoleProviderItem struct {
	Name        string             `json:"name"`
	VehicleType string             `json:"vehicle_type"`
	UpdatedAt   string             `json:"updated_at,omitempty"`
	Count       int                `json:"count"`
	Proxies     []ConsoleProxyItem `json:"proxies"`
}

// ConsoleConnectionMetadata 为控制台返回给浏览器的白名单连接元数据（A1：与 traffic 连接 DTO 一致）。
type ConsoleConnectionMetadata struct {
	Network         string `json:"network"`
	Type            string `json:"type"`
	SourceIP        string `json:"source_ip"`
	SourcePort      string `json:"source_port"`
	DestinationIP   string `json:"destination_ip"`
	DestinationPort string `json:"destination_port"`
	Host            string `json:"host"`
	SniffHost       string `json:"sniff_host,omitempty"`
	DNSMode         string `json:"dns_mode,omitempty"`
	Process         string `json:"process,omitempty"`
	InboundName     string `json:"inbound_name,omitempty"`
}

// ConsoleConnectionItem 为控制台返回给浏览器的白名单单条连接 DTO（A1）。
type ConsoleConnectionItem struct {
	ID          string                    `json:"id"`
	Metadata    ConsoleConnectionMetadata `json:"metadata"`
	Upload      int64                     `json:"upload"`
	Download    int64                     `json:"download"`
	Start       string                    `json:"start"`
	Chains      []string                  `json:"chains"`
	Rule        string                    `json:"rule"`
	RulePayload string                    `json:"rule_payload,omitempty"`
}

// ConsoleConnectionsSnapshot 为控制台连接列表响应（A1）。
type ConsoleConnectionsSnapshot struct {
	InstanceID    string                  `json:"instance_id"`
	CapturedAt    string                  `json:"captured_at"`
	DownloadTotal int64                   `json:"download_total"`
	UploadTotal   int64                   `json:"upload_total"`
	Memory        int64                   `json:"memory,omitempty"`
	Connections   []ConsoleConnectionItem `json:"connections"`
}

// ConsoleLogEntry 为经过 URL 脱敏的 mihomo 实时日志条目（§2.1 / §2.3）。
type ConsoleLogEntry struct {
	Seq     uint64 `json:"seq"`
	Time    string `json:"time"`
	Type    string `json:"type"`
	Payload string `json:"payload"`
}

// ConsoleLogSubscription 抽象一次日志流订阅。
type ConsoleLogSubscription interface {
	C() <-chan ConsoleLogEntry
	Unsubscribe()
}

// RuntimeConsoleBridge 定义 proxy 控制台访问 mihomo 运行时客户端、连接 Hub 与日志 Hub 的最小接口（D2）。
// 仅由 core/server 注入适配器实现，internal/proxy 绝不导入 internal/mihomo/runtime。
type RuntimeConsoleBridge interface {
	GetProxies(ctx context.Context, instanceID string) (map[string]ConsoleProxyItem, error)
	GetProxy(ctx context.Context, instanceID, name string) (*ConsoleProxyItem, error)
	SelectProxy(ctx context.Context, instanceID, group, member string) error
	DelayProxy(ctx context.Context, instanceID, name, testURL string, timeoutMS int) (int, error)
	DelayGroup(ctx context.Context, instanceID, group, testURL string, timeoutMS int) (map[string]int, error)
	GetProxyProviders(ctx context.Context, instanceID string) (map[string]ConsoleProviderItem, error)
	UpdateProxyProvider(ctx context.Context, instanceID, name string) error
	HealthCheckProxyProvider(ctx context.Context, instanceID, name string) error
	GetConnectionsSnapshot(ctx context.Context, instanceID string) (*ConsoleConnectionsSnapshot, error)
	GetConnectionsForDeleteCheck(ctx context.Context, instanceID string) (*ConsoleConnectionsSnapshot, error)
	DeleteConnection(ctx context.Context, instanceID, connID string) error
	DeleteAllConnections(ctx context.Context, instanceID string) error
	InvalidateConnectionsCache(instanceID string)
	SubscribeLogs(instanceID, level string) ([]ConsoleLogEntry, ConsoleLogSubscription, error)
}

// ConsoleProxiesResponse 为 GET /api/proxy/instances/{id}/console/proxies 的返回结构。
type ConsoleProxiesResponse struct {
	InstanceID            string                      `json:"instance_id"`
	EffectiveSpeedtestURL string                      `json:"effective_speedtest_url"`
	Groups                []ConsoleProxyItem          `json:"groups"`
	Nodes                 []ConsoleProxyItem          `json:"nodes"`
	Proxies               map[string]ConsoleProxyItem `json:"proxies"`
}

// ConsoleSelectResult 为 PUT /api/proxy/instances/{id}/console/proxies/{name} 的返回结构。
type ConsoleSelectResult struct {
	Group string `json:"group"`
	Old   string `json:"old"`
	Now   string `json:"now"`
}

// ConsoleDelayProxyResult 为单节点测速返回结构。
type ConsoleDelayProxyResult struct {
	Name      string `json:"name"`
	Delay     int    `json:"delay"`
	URL       string `json:"url"`
	TimeoutMS int    `json:"timeout"`
}

// ConsoleDelayGroupResult 为整组测速返回结构。
type ConsoleDelayGroupResult struct {
	Group     string         `json:"group"`
	Delays    map[string]int `json:"delays"`
	URL       string         `json:"url"`
	TimeoutMS int            `json:"timeout"`
}

// ConsoleProviderRefreshResult 为刷新 HTTP provider 的返回结构。
type ConsoleProviderRefreshResult struct {
	Name         string `json:"name"`
	OldCount     int    `json:"old_count"`
	NewCount     int    `json:"new_count"`
	OldUpdatedAt string `json:"old_updated_at,omitempty"`
	UpdatedAt    string `json:"updated_at,omitempty"`
}

// ConsoleLogTicketResponse 为 POST /api/proxy/instances/{id}/console/logs/ticket 的返回结构。
type ConsoleLogTicketResponse struct {
	Ticket    string `json:"ticket"`
	ExpiresIn int    `json:"expires_in"`
}

type consoleLogTicket struct {
	userID     string
	tokenKey   string
	instanceID string
	expiresAt  time.Time
}

type consoleLogWSClient struct {
	id       uint64
	userID   string
	tokenKey string
	conn     *websocket.Conn
	cancel   context.CancelFunc
}

type consoleState struct {
	delayMu          sync.Mutex
	instDelayActive  map[string]int
	groupDelayActive map[string]bool
	adminDelayHist   map[string][]time.Time

	writeMu        sync.Mutex
	adminWriteHist map[string][]time.Time

	ticketMu      sync.Mutex
	tickets       map[string]consoleLogTicket
	ticketOrder   []string
	ticketsByUser map[string][]string
	ticketRate    map[string][]time.Time

	wsMu              sync.Mutex
	wsClosed          bool
	wsNextID          uint64
	wsClients         map[uint64]*consoleLogWSClient
	wsPendingConns    map[string]int // 握手进行中按用户预占的并发连接槽位，消除并发超限 TOCTOU
	wsRevokeGen       map[string]uint64
	wsLatestTokKey    map[string]string
	wsAfterAcceptHook func(userID string)
	wsWG              sync.WaitGroup
}

func newConsoleState() *consoleState {
	return &consoleState{
		instDelayActive:  make(map[string]int),
		groupDelayActive: make(map[string]bool),
		adminDelayHist:   make(map[string][]time.Time),
		adminWriteHist:   make(map[string][]time.Time),
		tickets:          make(map[string]consoleLogTicket),
		ticketsByUser:    make(map[string][]string),
		ticketRate:       make(map[string][]time.Time),
		wsClients:        make(map[uint64]*consoleLogWSClient),
		wsPendingConns:   make(map[string]int),
		wsRevokeGen:      make(map[string]uint64),
		wsLatestTokKey:   make(map[string]string),
	}
}

func validateConsoleSegment(seg string) error {
	if seg == "" {
		return fmt.Errorf("%w: name/id is required", ErrInvalidInput)
	}
	if len(seg) > ConsoleSegmentMaxLen {
		return fmt.Errorf("%w: name/id exceeds %d bytes", ErrInvalidInput, ConsoleSegmentMaxLen)
	}
	if seg == "." || seg == ".." || strings.Contains(seg, "..") {
		return fmt.Errorf("%w: path traversal is forbidden", ErrInvalidInput)
	}
	if strings.ContainsAny(seg, `/\`) {
		return fmt.Errorf("%w: path separator is forbidden", ErrInvalidInput)
	}
	lower := strings.ToLower(seg)
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
		return fmt.Errorf("%w: encoded separator is forbidden", ErrInvalidInput)
	}
	for i := 0; i < len(seg); i++ {
		if seg[i] < 0x20 || seg[i] == 0x7f {
			return fmt.Errorf("%w: control character is forbidden", ErrInvalidInput)
		}
	}
	return nil
}

func validateConsoleLogLevel(level string) (string, error) {
	lv := strings.ToLower(strings.TrimSpace(level))
	if lv == "" {
		return "info", nil
	}
	switch lv {
	case "debug", "info", "warning", "error", "silent":
		return lv, nil
	default:
		return "", fmt.Errorf("%w: invalid log level %q (allowed: debug, info, warning, error, silent)", ErrInvalidInput, level)
	}
}

func validateConsoleDelayTimeout(timeoutMS int) (int, error) {
	if timeoutMS == 0 {
		return ConsoleDelayTimeoutDefaultMS, nil
	}
	if timeoutMS < ConsoleDelayTimeoutMinMS || timeoutMS > ConsoleDelayTimeoutMaxMS {
		return 0, fmt.Errorf("%w: delay timeout must be between %d and %d ms", ErrInvalidInput, ConsoleDelayTimeoutMinMS, ConsoleDelayTimeoutMaxMS)
	}
	return timeoutMS, nil
}

func sanitizeConsoleProxyItem(in ConsoleProxyItem) ConsoleProxyItem {
	var allCopy []string
	if len(in.All) > 0 {
		allCopy = append([]string(nil), in.All...)
	}
	return ConsoleProxyItem{
		Name:     in.Name,
		Type:     in.Type,
		Now:      in.Now,
		All:      allCopy,
		Delay:    in.Delay,
		Alive:    in.Alive,
		UDP:      in.UDP,
		Provider: in.Provider,
	}
}

func sanitizeConsoleProviderItem(in ConsoleProviderItem) ConsoleProviderItem {
	items := make([]ConsoleProxyItem, 0, len(in.Proxies))
	for _, p := range in.Proxies {
		sp := sanitizeConsoleProxyItem(p)
		if sp.Provider == "" {
			sp.Provider = in.Name
		}
		items = append(items, sp)
	}
	count := in.Count
	if count == 0 && len(items) > 0 {
		count = len(items)
	}
	return ConsoleProviderItem{
		Name:        in.Name,
		VehicleType: in.VehicleType,
		UpdatedAt:   in.UpdatedAt,
		Count:       count,
		Proxies:     items,
	}
}

func sanitizeConsoleConnectionsSnapshot(in *ConsoleConnectionsSnapshot) *ConsoleConnectionsSnapshot {
	if in == nil {
		return &ConsoleConnectionsSnapshot{Connections: []ConsoleConnectionItem{}}
	}
	conns := make([]ConsoleConnectionItem, 0, len(in.Connections))
	for _, c := range in.Connections {
		var chains []string
		if len(c.Chains) > 0 {
			chains = append([]string(nil), c.Chains...)
		} else {
			chains = []string{}
		}
		conns = append(conns, ConsoleConnectionItem{
			ID: c.ID,
			Metadata: ConsoleConnectionMetadata{
				Network:         c.Metadata.Network,
				Type:            c.Metadata.Type,
				SourceIP:        c.Metadata.SourceIP,
				SourcePort:      c.Metadata.SourcePort,
				DestinationIP:   c.Metadata.DestinationIP,
				DestinationPort: c.Metadata.DestinationPort,
				Host:            c.Metadata.Host,
				SniffHost:       c.Metadata.SniffHost,
				DNSMode:         c.Metadata.DNSMode,
				Process:         c.Metadata.Process,
				InboundName:     c.Metadata.InboundName,
			},
			Upload:      c.Upload,
			Download:    c.Download,
			Start:       c.Start,
			Chains:      chains,
			Rule:        c.Rule,
			RulePayload: c.RulePayload,
		})
	}
	return &ConsoleConnectionsSnapshot{
		InstanceID:    in.InstanceID,
		CapturedAt:    in.CapturedAt,
		DownloadTotal: in.DownloadTotal,
		UploadTotal:   in.UploadTotal,
		Memory:        in.Memory,
		Connections:   conns,
	}
}

func isConsoleGroupType(t string, hasMembers bool) bool {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "selector", "urltest", "url-test", "fallback", "loadbalance", "load-balance", "relay":
		return true
	default:
		return hasMembers
	}
}

func allowSlidingWindow(histMap map[string][]time.Time, key string, now time.Time, window time.Duration, limit int, maxKeys int) (bool, int) {
	cutoff := now.Add(-window)
	hist := histMap[key]
	keepFrom := 0
	for keepFrom < len(hist) && !hist[keepFrom].After(cutoff) {
		keepFrom++
	}
	hist = hist[keepFrom:]
	if len(hist) >= limit {
		histMap[key] = hist
		retrySec := int(math.Ceil(window.Seconds()))
		if len(hist) > 0 {
			rem := hist[0].Add(window).Sub(now)
			if sec := int(math.Ceil(rem.Seconds())); sec > 0 {
				retrySec = sec
			} else {
				retrySec = 1
			}
		}
		return false, retrySec
	}

	if _, exists := histMap[key]; !exists && len(histMap) >= maxKeys {
		// 先清理已过期的旧键
		for k, times := range histMap {
			if len(times) == 0 || !times[len(times)-1].After(cutoff) {
				delete(histMap, k)
			}
		}
		// 若仍达上限，淘汰最久未活跃的一条键，保证内存严格有界。
		if len(histMap) >= maxKeys {
			var oldestKey string
			var oldestTime time.Time
			first := true
			for k, times := range histMap {
				var ts time.Time
				if len(times) > 0 {
					ts = times[len(times)-1]
				}
				if first || ts.Before(oldestTime) {
					oldestKey = k
					oldestTime = ts
					first = false
				}
			}
			if !first {
				delete(histMap, oldestKey)
			}
		}
	}

	histMap[key] = append(hist, now)
	return true, 0
}

func (s *Service) requireConsoleInstance(instanceID string) (*core.Record, error) {
	if s.runtimeConsole == nil {
		return nil, ErrConsoleUnavailable
	}
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return nil, err
	}
	if !inst.GetBool("enabled") {
		return nil, fmt.Errorf("%w: mihomo instance is disabled", ErrConflict)
	}
	return inst, nil
}

func (s *Service) checkConsoleWriteRateLimit(actor string) error {
	key := strings.TrimSpace(actor)
	if key == "" {
		key = "anonymous"
	}
	now := s.now().UTC()
	s.console.writeMu.Lock()
	ok, retrySec := allowSlidingWindow(s.console.adminWriteHist, key, now, consoleRateWindow, ConsoleMaxWritesPerAdminPerMin, consoleMaxRateKeys)
	s.console.writeMu.Unlock()
	if !ok {
		return &RateLimitError{
			RetryAfterSeconds: retrySec,
			Message:           "too many console write operations, please retry later",
		}
	}
	return nil
}

func (s *Service) acquireDelaySlot(actor, instanceID, groupName string) (func(), error) {
	actorKey := strings.TrimSpace(actor)
	if actorKey == "" {
		actorKey = "anonymous"
	}
	now := s.now().UTC()
	groupKey := ""
	if groupName != "" {
		groupKey = instanceID + "\x00" + groupName
	}

	s.console.delayMu.Lock()
	defer s.console.delayMu.Unlock()

	if groupKey != "" && s.console.groupDelayActive[groupKey] {
		return nil, fmt.Errorf("%w: speedtest already in progress for group %q", ErrConflict, groupName)
	}
	if s.console.instDelayActive[instanceID] >= ConsoleMaxConcurrentDelaysPerInstance {
		return nil, &RateLimitError{
			RetryAfterSeconds: 2,
			Message:           fmt.Sprintf("too many concurrent speedtest requests for instance (max %d)", ConsoleMaxConcurrentDelaysPerInstance),
		}
	}
	ok, retrySec := allowSlidingWindow(s.console.adminDelayHist, actorKey, now, consoleRateWindow, ConsoleMaxDelaysPerAdminPerMin, consoleMaxRateKeys)
	if !ok {
		return nil, &RateLimitError{
			RetryAfterSeconds: retrySec,
			Message:           fmt.Sprintf("speedtest rate limit exceeded (max %d per minute per admin)", ConsoleMaxDelaysPerAdminPerMin),
		}
	}

	s.console.instDelayActive[instanceID]++
	if groupKey != "" {
		s.console.groupDelayActive[groupKey] = true
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			s.console.delayMu.Lock()
			if s.console.instDelayActive[instanceID] > 0 {
				s.console.instDelayActive[instanceID]--
				if s.console.instDelayActive[instanceID] == 0 {
					delete(s.console.instDelayActive, instanceID)
				}
			}
			if groupKey != "" {
				delete(s.console.groupDelayActive, groupKey)
			}
			s.console.delayMu.Unlock()
		})
	}, nil
}

// resolveSpeedtestURL 按 M4b A2 规定解析测速 URL：
//   - 单节点（groupName == ""）：请求参数 → 实例的 speedtest_url → mihomo.DefaultSpeedtestURL；
//   - 整组（groupName != ""）：请求参数 → 组的 url（proxy_groups） → 实例的 speedtest_url → mihomo.DefaultSpeedtestURL。
func (s *Service) resolveSpeedtestURL(inst *core.Record, groupName, reqURL string) (string, error) {
	if trimmed := strings.TrimSpace(reqURL); trimmed != "" {
		u, err := mihomo.ValidateSpeedtestURL(trimmed, false)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		return u, nil
	}
	if groupName != "" {
		if grpURL := s.lookupGroupSpeedtestURL(inst.Id, groupName); grpURL != "" {
			if u, err := mihomo.ValidateSpeedtestURL(grpURL, false); err == nil && u != "" {
				return u, nil
			}
		}
	}
	if instURL := strings.TrimSpace(inst.GetString("speedtest_url")); instURL != "" {
		u, err := mihomo.ValidateSpeedtestURL(instURL, false)
		if err != nil {
			return "", fmt.Errorf("%w: invalid instance speedtest_url: %v", ErrInvalidInput, err)
		}
		return u, nil
	}
	return mihomo.DefaultSpeedtestURL, nil
}

func (s *Service) lookupGroupSpeedtestURL(instanceID, groupName string) string {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionProxyGroups)
	if err != nil {
		return ""
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": instanceID, "name": groupName}).
		Limit(1).
		All(&recs); err != nil || len(recs) == 0 {
		return ""
	}
	opts := decodeJSONField[map[string]any](recs[0], "options")
	for k, v := range opts {
		if NormalizeMihomoKey(k) == "url" {
			if str, ok := v.(string); ok {
				return strings.TrimSpace(str)
			}
		}
	}
	return ""
}

// ConsoleGetProxies 获取经过字段白名单裁剪的策略组、节点列表与完整映射（§2.1 / D3）。
func (s *Service) ConsoleGetProxies(ctx context.Context, instanceID string) (*ConsoleProxiesResponse, error) {
	inst, err := s.requireConsoleInstance(instanceID)
	if err != nil {
		return nil, err
	}
	rawProxies, err := s.runtimeConsole.GetProxies(ctx, inst.Id)
	if err != nil {
		return nil, err
	}

	// 合并 proxy-providers 归属信息（§2.1：返回所属 provider，不因 provider 端点不可用而中断主列表）。
	nodeProvider := make(map[string]string)
	if rawProviders, pErr := s.runtimeConsole.GetProxyProviders(ctx, inst.Id); pErr == nil {
		provNames := make([]string, 0, len(rawProviders))
		for k := range rawProviders {
			provNames = append(provNames, k)
		}
		sort.Strings(provNames)
		for _, pk := range provNames {
			pr := rawProviders[pk]
			pName := pr.Name
			if pName == "" {
				pName = pk
			}
			for _, node := range pr.Proxies {
				if node.Name != "" {
					if _, exists := nodeProvider[node.Name]; !exists {
						nodeProvider[node.Name] = pName
					}
				}
			}
		}
	}

	// 优先按 proxy_groups 表中用户编排顺序排列策略组，其余按字母序（GLOBAL 置底）。
	dbGroupOrder := make(map[string]int)
	if grps, gErr := s.listGroupRecords(inst.Id); gErr == nil {
		for idx, g := range grps {
			dbGroupOrder[g.GetString("name")] = idx + 1
		}
	}

	sanitized := make(map[string]ConsoleProxyItem, len(rawProxies))
	groups := make([]ConsoleProxyItem, 0)
	nodes := make([]ConsoleProxyItem, 0)
	for name, item := range rawProxies {
		sp := sanitizeConsoleProxyItem(item)
		if sp.Name == "" {
			sp.Name = name
		}
		if sp.Provider == "" {
			if pn, ok := nodeProvider[sp.Name]; ok {
				sp.Provider = pn
			}
		}
		sanitized[sp.Name] = sp
		if isConsoleGroupType(sp.Type, len(sp.All) > 0) {
			groups = append(groups, sp)
		} else {
			nodes = append(nodes, sp)
		}
	}

	sort.Slice(groups, func(i, j int) bool {
		if groups[i].Name == "GLOBAL" && groups[j].Name != "GLOBAL" {
			return false
		}
		if groups[j].Name == "GLOBAL" && groups[i].Name != "GLOBAL" {
			return true
		}
		oi, hasI := dbGroupOrder[groups[i].Name]
		oj, hasJ := dbGroupOrder[groups[j].Name]
		if hasI && hasJ && oi != oj {
			return oi < oj
		}
		if hasI != hasJ {
			return hasI
		}
		return groups[i].Name < groups[j].Name
	})
	sort.Slice(nodes, func(i, j int) bool {
		return nodes[i].Name < nodes[j].Name
	})

	effURL := strings.TrimSpace(inst.GetString("speedtest_url"))
	if effURL == "" {
		effURL = mihomo.DefaultSpeedtestURL
	}
	return &ConsoleProxiesResponse{
		InstanceID:            inst.Id,
		EffectiveSpeedtestURL: effURL,
		Groups:                groups,
		Nodes:                 nodes,
		Proxies:               sanitized,
	}, nil
}

// ConsoleSelectProxy 切换 Selector 策略组的当前节点（§2.2 / §2.3）。
// 严格校验实时 GET /proxies 结果中该组类型为 Selector 且 member 属于其成员，成功时写审计。
func (s *Service) ConsoleSelectProxy(ctx context.Context, actor, ip, instanceID, group, member string) (*ConsoleSelectResult, error) {
	inst, err := s.requireConsoleInstance(instanceID)
	if err != nil {
		return nil, err
	}
	if err := s.checkConsoleWriteRateLimit(actor); err != nil {
		return nil, err
	}
	if err := validateConsoleSegment(group); err != nil {
		return nil, fmt.Errorf("%w: group: %v", ErrInvalidInput, err)
	}
	member = strings.TrimSpace(member)
	if member == "" || len(member) > ConsoleSegmentMaxLen {
		return nil, fmt.Errorf("%w: member name is required and must be <= %d bytes", ErrInvalidInput, ConsoleSegmentMaxLen)
	}

	liveProxies, err := s.runtimeConsole.GetProxies(ctx, inst.Id)
	if err != nil {
		return nil, err
	}
	liveGroup, ok := liveProxies[group]
	if !ok {
		return nil, fmt.Errorf("%w: proxy group %q not found on controller", ErrNotFound, group)
	}
	if !strings.EqualFold(strings.TrimSpace(liveGroup.Type), "Selector") {
		return nil, fmt.Errorf("%w: proxy %q has type %q, only Selector groups can be switched", ErrInvalidInput, group, liveGroup.Type)
	}
	if !slices.Contains(liveGroup.All, member) {
		return nil, fmt.Errorf("%w: %q is not a member of Selector group %q", ErrInvalidInput, member, group)
	}

	oldVal := liveGroup.Now
	if err := s.runtimeConsole.SelectProxy(ctx, inst.Id, group, member); err != nil {
		return nil, err
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.console.select",
		Target: inst.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":   inst.Id,
			"instance_name": inst.GetString("name"),
			"group":         group,
			"old":           oldVal,
			"new":           member,
		},
		IP: ip,
	})
	return &ConsoleSelectResult{
		Group: group,
		Old:   oldVal,
		Now:   member,
	}, nil
}

// ConsoleDelayProxy 执行单节点测速（§2.2 / §2.3 / A2）。不写审计，只记 debug 日志。
func (s *Service) ConsoleDelayProxy(ctx context.Context, actor, instanceID, name, reqURL string, timeoutMS int) (*ConsoleDelayProxyResult, error) {
	inst, err := s.requireConsoleInstance(instanceID)
	if err != nil {
		return nil, err
	}
	if err := validateConsoleSegment(name); err != nil {
		return nil, fmt.Errorf("%w: proxy name: %v", ErrInvalidInput, err)
	}
	cleanTimeout, err := validateConsoleDelayTimeout(timeoutMS)
	if err != nil {
		return nil, err
	}
	testURL, err := s.resolveSpeedtestURL(inst, "", reqURL)
	if err != nil {
		return nil, err
	}

	release, err := s.acquireDelaySlot(actor, inst.Id, "")
	if err != nil {
		return nil, err
	}
	defer release()

	displayURL := RedactPublicOrURLWithKey(s.redactKey, testURL)
	delay, err := s.runtimeConsole.DelayProxy(ctx, inst.Id, name, testURL, cleanTimeout)
	if err != nil {
		if s.logger != nil {
			s.logger.Debug("console proxy delay failed",
				"instance_id", inst.Id,
				"actor", actor,
				"proxy", name,
				"url", displayURL,
				"timeout_ms", cleanTimeout,
				"error", err,
			)
		}
		return nil, err
	}

	if s.logger != nil {
		s.logger.Debug("console proxy delay completed",
			"instance_id", inst.Id,
			"actor", actor,
			"proxy", name,
			"url", displayURL,
			"timeout_ms", cleanTimeout,
			"delay_ms", delay,
		)
	}
	return &ConsoleDelayProxyResult{
		Name:      name,
		Delay:     delay,
		URL:       displayURL,
		TimeoutMS: cleanTimeout,
	}, nil
}

// ConsoleDelayGroup 执行整组测速（§2.2 / §2.3 / A2）。同一组正在测速时拒绝重复发起；不写审计，只记 debug 日志。
func (s *Service) ConsoleDelayGroup(ctx context.Context, actor, instanceID, group, reqURL string, timeoutMS int) (*ConsoleDelayGroupResult, error) {
	inst, err := s.requireConsoleInstance(instanceID)
	if err != nil {
		return nil, err
	}
	if err := validateConsoleSegment(group); err != nil {
		return nil, fmt.Errorf("%w: group name: %v", ErrInvalidInput, err)
	}
	cleanTimeout, err := validateConsoleDelayTimeout(timeoutMS)
	if err != nil {
		return nil, err
	}
	testURL, err := s.resolveSpeedtestURL(inst, group, reqURL)
	if err != nil {
		return nil, err
	}

	release, err := s.acquireDelaySlot(actor, inst.Id, group)
	if err != nil {
		return nil, err
	}
	defer release()

	displayURL := RedactPublicOrURLWithKey(s.redactKey, testURL)
	delays, err := s.runtimeConsole.DelayGroup(ctx, inst.Id, group, testURL, cleanTimeout)
	if err != nil {
		if s.logger != nil {
			s.logger.Debug("console group delay failed",
				"instance_id", inst.Id,
				"actor", actor,
				"group", group,
				"url", displayURL,
				"timeout_ms", cleanTimeout,
				"error", err,
			)
		}
		return nil, err
	}
	if delays == nil {
		delays = map[string]int{}
	}

	if s.logger != nil {
		s.logger.Debug("console group delay completed",
			"instance_id", inst.Id,
			"actor", actor,
			"group", group,
			"url", displayURL,
			"timeout_ms", cleanTimeout,
			"tested_count", len(delays),
		)
	}
	return &ConsoleDelayGroupResult{
		Group:     group,
		Delays:    delays,
		URL:       displayURL,
		TimeoutMS: cleanTimeout,
	}, nil
}

// ConsoleGetProviders 获取经过字段白名单裁剪的 proxy-provider 列表（§2.1 / D3）。
func (s *Service) ConsoleGetProviders(ctx context.Context, instanceID string) ([]ConsoleProviderItem, error) {
	inst, err := s.requireConsoleInstance(instanceID)
	if err != nil {
		return nil, err
	}
	raw, err := s.runtimeConsole.GetProxyProviders(ctx, inst.Id)
	if err != nil {
		return nil, err
	}
	out := make([]ConsoleProviderItem, 0, len(raw))
	for k, pr := range raw {
		sp := sanitizeConsoleProviderItem(pr)
		if sp.Name == "" {
			sp.Name = k
		}
		out = append(out, sp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// ConsoleRefreshProvider 刷新 HTTP 类型的 proxy-provider（§2.2 / §2.3）。
// File 类型由 ohmynet 管理，禁止通过控制台刷新。
func (s *Service) ConsoleRefreshProvider(ctx context.Context, actor, ip, instanceID, name string) (*ConsoleProviderRefreshResult, error) {
	inst, err := s.requireConsoleInstance(instanceID)
	if err != nil {
		return nil, err
	}
	if err := s.checkConsoleWriteRateLimit(actor); err != nil {
		return nil, err
	}
	if err := validateConsoleSegment(name); err != nil {
		return nil, fmt.Errorf("%w: provider name: %v", ErrInvalidInput, err)
	}

	providers, err := s.runtimeConsole.GetProxyProviders(ctx, inst.Id)
	if err != nil {
		return nil, err
	}
	pr, ok := providers[name]
	if !ok {
		return nil, fmt.Errorf("%w: proxy provider %q not found on controller", ErrNotFound, name)
	}
	if !strings.EqualFold(strings.TrimSpace(pr.VehicleType), "HTTP") {
		return nil, fmt.Errorf("%w: provider %q has vehicleType %q; only HTTP providers can be refreshed from console", ErrInvalidInput, name, pr.VehicleType)
	}

	oldCount := pr.Count
	oldUpdated := pr.UpdatedAt
	if err := s.runtimeConsole.UpdateProxyProvider(ctx, inst.Id, name); err != nil {
		return nil, err
	}

	newCount := oldCount
	newUpdated := oldUpdated
	if refreshed, rErr := s.runtimeConsole.GetProxyProviders(ctx, inst.Id); rErr == nil {
		if after, ok := refreshed[name]; ok {
			newCount = after.Count
			newUpdated = after.UpdatedAt
		}
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.console.provider_refresh",
		Target: inst.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":    inst.Id,
			"instance_name":  inst.GetString("name"),
			"provider":       name,
			"old_count":      oldCount,
			"new_count":      newCount,
			"old_updated_at": oldUpdated,
			"new_updated_at": newUpdated,
		},
		IP: ip,
	})
	return &ConsoleProviderRefreshResult{
		Name:         name,
		OldCount:     oldCount,
		NewCount:     newCount,
		OldUpdatedAt: oldUpdated,
		UpdatedAt:    newUpdated,
	}, nil
}

// ConsoleHealthCheckProvider 触发 proxy-provider 健康检查（§2.2 / §2.3）。
func (s *Service) ConsoleHealthCheckProvider(ctx context.Context, actor, ip, instanceID, name string) error {
	inst, err := s.requireConsoleInstance(instanceID)
	if err != nil {
		return err
	}
	if err := s.checkConsoleWriteRateLimit(actor); err != nil {
		return err
	}
	if err := validateConsoleSegment(name); err != nil {
		return fmt.Errorf("%w: provider name: %v", ErrInvalidInput, err)
	}

	providers, err := s.runtimeConsole.GetProxyProviders(ctx, inst.Id)
	if err != nil {
		return err
	}
	pr, ok := providers[name]
	if !ok {
		return fmt.Errorf("%w: proxy provider %q not found on controller", ErrNotFound, name)
	}
	if err := s.runtimeConsole.HealthCheckProxyProvider(ctx, inst.Id, name); err != nil {
		return err
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.console.provider_healthcheck",
		Target: inst.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":   inst.Id,
			"instance_name": inst.GetString("name"),
			"provider":      name,
			"vehicle_type":  pr.VehicleType,
			"count":         pr.Count,
		},
		IP: ip,
	})
	return nil
}

// ConsoleGetConnections 获取控制台活动连接快照（A1：优先复用 Hub 5s 内快照，否则 10s 缓存+singleflight HTTP 回退）。
func (s *Service) ConsoleGetConnections(ctx context.Context, instanceID string) (*ConsoleConnectionsSnapshot, error) {
	inst, err := s.requireConsoleInstance(instanceID)
	if err != nil {
		return nil, err
	}
	snap, err := s.runtimeConsole.GetConnectionsSnapshot(ctx, inst.Id)
	if err != nil {
		return nil, err
	}
	out := sanitizeConsoleConnectionsSnapshot(snap)
	if out.InstanceID == "" {
		out.InstanceID = inst.Id
	}
	return out, nil
}

// ConsoleCloseConnection 关闭单条活动连接（§2.2 / §2.3 / A1）。
// 先核对连接 ID 存在于当前快照（允许 10s 过期），审计 old 字段记录 host、rule 与 chains。
func (s *Service) ConsoleCloseConnection(ctx context.Context, actor, ip, instanceID, connID string) error {
	inst, err := s.requireConsoleInstance(instanceID)
	if err != nil {
		return err
	}
	if err := s.checkConsoleWriteRateLimit(actor); err != nil {
		return err
	}
	if err := validateConsoleSegment(connID); err != nil {
		return fmt.Errorf("%w: connection id: %v", ErrInvalidInput, err)
	}

	snap, err := s.runtimeConsole.GetConnectionsForDeleteCheck(ctx, inst.Id)
	if err != nil {
		return err
	}
	var target *ConsoleConnectionItem
	if snap != nil {
		for i := range snap.Connections {
			if snap.Connections[i].ID == connID {
				target = &snap.Connections[i]
				break
			}
		}
	}
	if target == nil {
		return fmt.Errorf("%w: connection %q not found in active connections snapshot", ErrNotFound, connID)
	}

	if err := s.runtimeConsole.DeleteConnection(ctx, inst.Id, connID); err != nil {
		return err
	}
	s.runtimeConsole.InvalidateConnectionsCache(inst.Id)

	host := strings.TrimSpace(target.Metadata.Host)
	if host == "" {
		host = strings.TrimSpace(target.Metadata.SniffHost)
	}
	if host == "" {
		host = strings.TrimSpace(target.Metadata.DestinationIP)
	}
	chains := append([]string(nil), target.Chains...)
	if chains == nil {
		chains = []string{}
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.console.connection_close",
		Target: inst.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":   inst.Id,
			"instance_name": inst.GetString("name"),
			"connection_id": connID,
			"old": map[string]any{
				"host":         host,
				"rule":         target.Rule,
				"rule_payload": target.RulePayload,
				"chains":       chains,
			},
			"new": "closed",
		},
		IP: ip,
	})
	return nil
}

// ConsoleCloseAllConnections 关闭全部活动连接（§2.2 / §2.3）。必须显式传入 confirm=true。
func (s *Service) ConsoleCloseAllConnections(ctx context.Context, actor, ip, instanceID string, confirm bool) (int, error) {
	inst, err := s.requireConsoleInstance(instanceID)
	if err != nil {
		return 0, err
	}
	if err := s.checkConsoleWriteRateLimit(actor); err != nil {
		return 0, err
	}
	if !confirm {
		return 0, fmt.Errorf("%w: confirm=true is required to close all connections", ErrInvalidInput)
	}

	oldCount := 0
	if snap, sErr := s.runtimeConsole.GetConnectionsForDeleteCheck(ctx, inst.Id); sErr == nil && snap != nil {
		oldCount = len(snap.Connections)
	}
	if err := s.runtimeConsole.DeleteAllConnections(ctx, inst.Id); err != nil {
		return 0, err
	}
	s.runtimeConsole.InvalidateConnectionsCache(inst.Id)

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "proxy.console.connections_close_all",
		Target: inst.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":   inst.Id,
			"instance_name": inst.GetString("name"),
			"old_count":     oldCount,
			"new":           "all_closed",
		},
		IP: ip,
	})
	return oldCount, nil
}

// -----------------------------------------------------------------------------
// 实时日志 WebSocket 一次性票据、会话吊销与推送循环（§2.1 / §2.3）
// -----------------------------------------------------------------------------

// IssueConsoleLogTicket 为已登录用户签发 30 秒有效、绑定用户与实例的一次性实时日志 WS 票据。
func (s *Service) IssueConsoleLogTicket(userID, tokenKey, instanceID string) (ConsoleLogTicketResponse, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return ConsoleLogTicketResponse{}, fmt.Errorf("%w: user ID is required", ErrInvalidInput)
	}
	inst, err := s.requireConsoleInstance(instanceID)
	if err != nil {
		return ConsoleLogTicketResponse{}, err
	}

	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ConsoleLogTicketResponse{}, err
	}
	token := hex.EncodeToString(raw[:])
	now := s.now().UTC()

	s.console.ticketMu.Lock()
	ok, retrySec := allowSlidingWindow(s.console.ticketRate, userID, now, consoleRateWindow, consoleLogMaxTicketsPerUserMin, consoleMaxRateKeys)
	if !ok {
		s.console.ticketMu.Unlock()
		return ConsoleLogTicketResponse{}, &RateLimitError{
			RetryAfterSeconds: retrySec,
			Message:           "too many console log ticket requests, please retry later",
		}
	}

	// 均摊 O(1) 清理 FIFO 头部过期/已消费票据（清零弹出槽位并在空余过大时压缩，防止旧票据字符串长期驻留底层数组）
	poppedOrder := false
	for len(s.console.ticketOrder) > 0 {
		head := s.console.ticketOrder[0]
		t, exists := s.console.tickets[head]
		if !exists || !now.Before(t.expiresAt) {
			delete(s.console.tickets, head)
			s.console.ticketOrder[0] = ""
			s.console.ticketOrder = s.console.ticketOrder[1:]
			poppedOrder = true
			continue
		}
		break
	}

	// 单用户最多保留 10 张待用票据
	userList := s.console.ticketsByUser[userID]
	kept := userList[:0]
	for _, tk := range userList {
		if t, exists := s.console.tickets[tk]; exists && now.Before(t.expiresAt) {
			kept = append(kept, tk)
		} else {
			delete(s.console.tickets, tk)
		}
	}
	for i := len(kept); i < len(userList); i++ {
		userList[i] = ""
	}
	for len(kept) >= consoleLogMaxPendingPerUser {
		delete(s.console.tickets, kept[0])
		kept[0] = ""
		kept = kept[1:]
	}
	if cap(kept) > consoleLogMaxPendingPerUser*2 {
		compacted := make([]string, len(kept), len(kept)+1)
		copy(compacted, kept)
		kept = compacted
	}

	// 全局待用票据总数上限 1000
	for len(s.console.tickets) >= consoleLogMaxPendingGlobal && len(s.console.ticketOrder) > 0 {
		evict := s.console.ticketOrder[0]
		s.console.ticketOrder[0] = ""
		s.console.ticketOrder = s.console.ticketOrder[1:]
		poppedOrder = true
		delete(s.console.tickets, evict)
	}
	if poppedOrder && cap(s.console.ticketOrder) > 64 && len(s.console.ticketOrder)*2 < cap(s.console.ticketOrder) {
		compacted := make([]string, len(s.console.ticketOrder), len(s.console.ticketOrder)+1)
		copy(compacted, s.console.ticketOrder)
		s.console.ticketOrder = compacted
	}

	s.console.tickets[token] = consoleLogTicket{
		userID:     userID,
		tokenKey:   tokenKey,
		instanceID: inst.Id,
		expiresAt:  now.Add(consoleLogTicketTTLSeconds * time.Second),
	}
	s.console.ticketOrder = append(s.console.ticketOrder, token)
	s.console.ticketsByUser[userID] = append(kept, token)
	s.console.ticketMu.Unlock()

	return ConsoleLogTicketResponse{
		Ticket:    token,
		ExpiresIn: consoleLogTicketTTLSeconds,
	}, nil
}

func (s *Service) consumeConsoleLogTicket(token, instanceID string) (consoleLogTicket, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return consoleLogTicket{}, false
	}
	now := s.now().UTC()
	s.console.ticketMu.Lock()
	t, ok := s.console.tickets[token]
	if ok {
		delete(s.console.tickets, token)
	}
	s.console.ticketMu.Unlock()
	if !ok || !now.Before(t.expiresAt) || t.instanceID != instanceID {
		return consoleLogTicket{}, false
	}
	return t, true
}

// RevokeConsoleUser 断开指定用户的全部控制台日志 WS 连接并作废待用票据（如删号时调用）。
func (s *Service) RevokeConsoleUser(userID string) int {
	s.console.ticketMu.Lock()
	for k, v := range s.console.tickets {
		if v.userID == userID {
			delete(s.console.tickets, k)
		}
	}
	delete(s.console.ticketsByUser, userID)
	s.console.ticketMu.Unlock()

	s.console.wsMu.Lock()
	s.console.wsRevokeGen[userID]++
	delete(s.console.wsLatestTokKey, userID)
	var victims []*consoleLogWSClient
	for _, c := range s.console.wsClients {
		if c.userID == userID {
			victims = append(victims, c)
		}
	}
	s.console.wsMu.Unlock()

	for _, c := range victims {
		go func(cl *consoleLogWSClient) {
			_ = cl.conn.Close(websocket.StatusCode(4003), "Session revoked")
			cl.cancel()
		}(c)
	}
	return len(victims)
}

// RevokeConsoleUserIfTokenKeyChanged 在用户登出或改密导致 tokenKey 变更时断开旧控制台日志 WS 并作废旧票据。
func (s *Service) RevokeConsoleUserIfTokenKeyChanged(userID, currentTokenKey string) int {
	s.console.ticketMu.Lock()
	for k, v := range s.console.tickets {
		if v.userID == userID && (currentTokenKey == "" || v.tokenKey != currentTokenKey) {
			delete(s.console.tickets, k)
		}
	}
	if list, ok := s.console.ticketsByUser[userID]; ok {
		kept := list[:0]
		for _, k := range list {
			if _, exists := s.console.tickets[k]; exists {
				kept = append(kept, k)
			}
		}
		if len(kept) == 0 {
			delete(s.console.ticketsByUser, userID)
		} else {
			s.console.ticketsByUser[userID] = kept
		}
	}
	s.console.ticketMu.Unlock()

	s.console.wsMu.Lock()
	if currentTokenKey == "" {
		s.console.wsRevokeGen[userID]++
		delete(s.console.wsLatestTokKey, userID)
	} else {
		s.console.wsLatestTokKey[userID] = currentTokenKey
	}
	var victims []*consoleLogWSClient
	for _, c := range s.console.wsClients {
		if c.userID == userID && (currentTokenKey == "" || c.tokenKey != currentTokenKey) {
			victims = append(victims, c)
		}
	}
	s.console.wsMu.Unlock()

	for _, c := range victims {
		go func(cl *consoleLogWSClient) {
			_ = cl.conn.Close(websocket.StatusCode(4003), "Session revoked")
			cl.cancel()
		}(c)
	}
	return len(victims)
}

func (s *Service) closeConsoleLogsWS() {
	if s.console == nil {
		return
	}
	s.console.wsMu.Lock()
	if s.console.wsClosed {
		s.console.wsMu.Unlock()
		return
	}
	s.console.wsClosed = true
	clients := make([]*consoleLogWSClient, 0, len(s.console.wsClients))
	for _, c := range s.console.wsClients {
		clients = append(clients, c)
	}
	s.console.wsMu.Unlock()

	for _, c := range clients {
		_ = c.conn.Close(websocket.StatusGoingAway, "server shutting down")
		c.cancel()
	}
	s.console.wsWG.Wait()
}

// SetConsoleWSAfterAcceptHook 仅供测试在 websocket.Accept 完成、连接尚未登记进 wsClients 前注入同步点，
// 用于确定性验证并发连接上限槽位预占与握手竞态。
func (s *Service) SetConsoleWSAfterAcceptHook(fn func(userID string)) {
	if s.console == nil {
		return
	}
	s.console.wsMu.Lock()
	s.console.wsAfterAcceptHook = fn
	s.console.wsMu.Unlock()
}

// ServeConsoleLogsWS 处理 GET /api/proxy/instances/{id}/console/logs/ws 实时日志 WebSocket 握手与推送。
func (s *Service) ServeConsoleLogsWS(w http.ResponseWriter, r *http.Request, instanceID string) {
	// 0. 立即从 URL 中剥离 ?ticket= 与禁止的 ?token=，避免落入 PocketBase 请求日志。
	ticket, matchedProto, hadForbiddenToken := extractConsoleWSTicket(r)
	if hadForbiddenToken {
		http.Error(w, "query token is forbidden; use one-time WebSocket ticket", http.StatusUnauthorized)
		return
	}

	// 1. 强制同源校验（防 CSWSH）。
	if !verifyConsoleSameOrigin(r) {
		http.Error(w, "cross-origin WebSocket connection rejected", http.StatusForbidden)
		return
	}

	// 2. 校验日志级别（§2.2）。
	level, err := validateConsoleLogLevel(r.URL.Query().Get("level"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// 3. 核验一次性票据。
	if ticket == "" {
		http.Error(w, "WebSocket ticket is required", http.StatusUnauthorized)
		return
	}
	tk, ok := s.consumeConsoleLogTicket(ticket, instanceID)
	if !ok {
		http.Error(w, "invalid or expired WebSocket ticket", http.StatusUnauthorized)
		return
	}

	currentTokenKey := tk.tokenKey
	if s.userLookup != nil {
		liveKey, exists := s.userLookup(tk.userID)
		if !exists {
			http.Error(w, "user no longer valid", http.StatusUnauthorized)
			return
		}
		currentTokenKey = liveKey
		if tk.tokenKey != "" && currentTokenKey != tk.tokenKey {
			http.Error(w, "WebSocket ticket revoked after session change", http.StatusUnauthorized)
			return
		}
	}

	// 4. 校验实例与控制台服务可用性。
	inst, err := s.requireConsoleInstance(instanceID)
	if err != nil {
		status := s.statusForError(err)
		http.Error(w, err.Error(), status)
		return
	}

	// 5. 检查关闭状态、并发会话吊销与单用户连接数上限。
	s.console.wsMu.Lock()
	if s.console.wsClosed {
		s.console.wsMu.Unlock()
		http.Error(w, "server shutting down", http.StatusServiceUnavailable)
		return
	}
	if latest, ok := s.console.wsLatestTokKey[tk.userID]; ok && currentTokenKey != "" && latest != currentTokenKey {
		s.console.wsMu.Unlock()
		http.Error(w, "WebSocket ticket revoked after session change", http.StatusUnauthorized)
		return
	}
	startGen := s.console.wsRevokeGen[tk.userID]
	afterAccept := s.console.wsAfterAcceptHook
	userConns := s.console.wsPendingConns[tk.userID]
	for _, cl := range s.console.wsClients {
		if cl.userID == tk.userID {
			userConns++
		}
	}
	if userConns >= consoleLogMaxWSConnsPerUser {
		s.console.wsMu.Unlock()
		http.Error(w, "too many concurrent console log WebSocket connections for user", http.StatusTooManyRequests)
		return
	}
	// 在 websocket.Accept 握手前原子预占并发槽位，消除并发超限握手短暂返回 101 的竞态。
	s.console.wsPendingConns[tk.userID]++
	s.console.wsMu.Unlock()

	slotPending := true
	releasePendingLocked := func() {
		if !slotPending {
			return
		}
		slotPending = false
		if n := s.console.wsPendingConns[tk.userID] - 1; n <= 0 {
			delete(s.console.wsPendingConns, tk.userID)
		} else {
			s.console.wsPendingConns[tk.userID] = n
		}
	}
	defer func() {
		if slotPending {
			s.console.wsMu.Lock()
			releasePendingLocked()
			s.console.wsMu.Unlock()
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
	conn.SetReadLimit(consoleLogWSReadLimitBytes)

	if afterAccept != nil {
		afterAccept(tk.userID)
	}

	connCtx, cancel := context.WithCancel(context.Background())
	client := &consoleLogWSClient{
		userID:   tk.userID,
		tokenKey: currentTokenKey,
		conn:     conn,
		cancel:   cancel,
	}

	s.console.wsMu.Lock()
	if s.console.wsClosed {
		releasePendingLocked()
		s.console.wsMu.Unlock()
		cancel()
		_ = conn.Close(websocket.StatusGoingAway, "server shutting down")
		return
	}
	if s.console.wsRevokeGen[tk.userID] != startGen {
		releasePendingLocked()
		s.console.wsMu.Unlock()
		cancel()
		_ = conn.Close(websocket.StatusCode(4003), "Session revoked")
		return
	}
	if latest, ok := s.console.wsLatestTokKey[tk.userID]; ok && currentTokenKey != "" && latest != currentTokenKey {
		releasePendingLocked()
		s.console.wsMu.Unlock()
		cancel()
		_ = conn.Close(websocket.StatusCode(4003), "Session revoked")
		return
	}
	releasePendingLocked()
	userConns = 0
	for _, cl := range s.console.wsClients {
		if cl.userID == tk.userID {
			userConns++
		}
	}
	if userConns >= consoleLogMaxWSConnsPerUser {
		s.console.wsMu.Unlock()
		cancel()
		_ = conn.Close(websocket.StatusPolicyViolation, "too many concurrent connections")
		return
	}
	s.console.wsNextID++
	client.id = s.console.wsNextID
	s.console.wsClients[client.id] = client
	s.console.wsWG.Add(1)
	s.console.wsMu.Unlock()

	defer func() {
		cancel()
		s.console.wsMu.Lock()
		delete(s.console.wsClients, client.id)
		s.console.wsMu.Unlock()
		_ = conn.CloseNow()
		s.console.wsWG.Done()
	}()

	backlog, sub, err := s.runtimeConsole.SubscribeLogs(inst.Id, level)
	if err != nil {
		_ = conn.Close(websocket.StatusInternalError, "failed to subscribe logs")
		return
	}
	defer sub.Unsubscribe()

	// 发送内存环形缓冲快照（不含任何明文 URL 凭据）。
	if backlog == nil {
		backlog = []ConsoleLogEntry{}
	}
	if err := writeConsoleWSJSON(connCtx, conn, map[string]any{
		"type":        "snapshot",
		"instance_id": inst.Id,
		"level":       level,
		"entries":     backlog,
	}); err != nil {
		return
	}

	// 启动读取协程以及时感知浏览器关闭帧或断开事件。
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			if _, _, rErr := conn.Read(connCtx); rErr != nil {
				cancel()
				return
			}
		}
	}()

	for {
		select {
		case <-connCtx.Done():
			<-readDone
			return
		case entry, ok := <-sub.C():
			if !ok {
				_ = conn.Close(websocket.StatusNormalClosure, "log stream closed")
				cancel()
				<-readDone
				return
			}
			if err := writeConsoleWSJSON(connCtx, conn, map[string]any{
				"type":  "log",
				"entry": entry,
			}); err != nil {
				cancel()
				<-readDone
				return
			}
		}
	}
}

func writeConsoleWSJSON(ctx context.Context, conn *websocket.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, consoleLogWSWriteTimeout)
	defer cancel()
	return conn.Write(wctx, websocket.MessageText, b)
}

func extractConsoleWSTicket(r *http.Request) (ticket string, matchedSubprotocol string, hadForbiddenToken bool) {
	if r.URL != nil && r.URL.RawQuery != "" {
		q := r.URL.Query()
		if q.Has("token") {
			hadForbiddenToken = true
			q.Del("token")
		}
		if v := strings.TrimSpace(q.Get("ticket")); v != "" {
			ticket = v
		}
		if q.Has("ticket") || hadForbiddenToken {
			q.Del("ticket")
			r.URL.RawQuery = q.Encode()
			r.RequestURI = r.URL.RequestURI()
		}
	}
	if hadForbiddenToken || ticket != "" {
		return ticket, "", hadForbiddenToken
	}
	for _, hdr := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(hdr, ",") {
			p := strings.TrimSpace(part)
			if strings.HasPrefix(p, consoleLogTicketPrefix) {
				if t := strings.TrimSpace(strings.TrimPrefix(p, consoleLogTicketPrefix)); t != "" {
					return t, p, false
				}
			}
		}
	}
	return "", "", false
}

func verifyConsoleSameOrigin(r *http.Request) bool {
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
	return normalizeConsoleHostPort(u.Host, scheme) == normalizeConsoleHostPort(reqHost, scheme)
}

func normalizeConsoleHostPort(hostport, scheme string) string {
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
