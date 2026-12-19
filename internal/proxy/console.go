package proxy

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/mihomo"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// ConsoleSegmentMaxLen 为控制台路径段（组名、节点名、provider 名、连接 ID）的最大字节长度。
	ConsoleSegmentMaxLen = 256
	// ConsoleDelayTimeoutMinMS / Max / Default 为测速超时范围（1000–10000 ms）。
	ConsoleDelayTimeoutMinMS     = 1000
	ConsoleDelayTimeoutMaxMS     = 10000
	ConsoleDelayTimeoutDefaultMS = 5000

	// ConsoleMaxConcurrentDelaysPerInstance 为单实例同时允许的最大测速并发数。
	ConsoleMaxConcurrentDelaysPerInstance = 2
	// ConsoleMaxDelaysPerAdminPerMin 为单个管理员每分钟最多发起的测速次数。
	ConsoleMaxDelaysPerAdminPerMin = 30
	// ConsoleMaxWritesPerAdminPerMin 为单个管理员每分钟最多发起的控制台写操作次数。
	ConsoleMaxWritesPerAdminPerMin = 60
	// consoleRateWindow 为控制台滑动窗口限速周期。
	consoleRateWindow = 1 * time.Minute
	// consoleMaxRateKeys 为限速表键数上限，防内存无界增长。
	consoleMaxRateKeys = 1024

	consoleLogWSWriteTimeout   = 5 * time.Second
	consoleLogWSReadLimitBytes = 16 * 1024
)

// ConsoleProxyItem 为经过字段白名单裁剪的控制台代理组/节点视图。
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

// ConsoleConnectionMetadata 为控制台返回给浏览器的白名单连接元数据（与 traffic 连接 DTO 一致）。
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

// ConsoleConnectionItem 为控制台返回给浏览器的白名单单条连接 DTO。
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

// ConsoleConnectionsSnapshot 为控制台连接列表响应。
type ConsoleConnectionsSnapshot struct {
	InstanceID    string                  `json:"instance_id"`
	CapturedAt    string                  `json:"captured_at"`
	DownloadTotal int64                   `json:"download_total"`
	UploadTotal   int64                   `json:"upload_total"`
	Memory        int64                   `json:"memory,omitempty"`
	Connections   []ConsoleConnectionItem `json:"connections"`
}

// ConsoleLogEntry 为经过 URL 脱敏的 mihomo 实时日志条目。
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

// RuntimeConsoleBridge 定义 proxy 控制台访问 mihomo 运行时客户端、连接 Hub 与日志 Hub 的最小接口。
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
type ConsoleLogTicketResponse = streamguard.TicketResponse

type consoleState struct {
	delayMu          sync.Mutex
	instDelayActive  map[string]int
	groupDelayActive map[string]bool
	adminDelayHist   map[string][]time.Time

	writeMu        sync.Mutex
	adminWriteHist map[string][]time.Time

	logGuard *streamguard.Guard
}

func newConsoleState(userLookup streamguard.UserLookupFunc, clock func() time.Time) *consoleState {
	return &consoleState{
		instDelayActive:  make(map[string]int),
		groupDelayActive: make(map[string]bool),
		adminDelayHist:   make(map[string][]time.Time),
		adminWriteHist:   make(map[string][]time.Time),
		logGuard: streamguard.New(streamguard.Config{
			UserLookup: userLookup,
			Clock:      clock,
		}),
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

func (s *Service) requireConsoleInstance(ctx context.Context, instanceID string) (*mihomo.InstanceDTO, error) {
	if s.runtimeConsole == nil {
		return nil, ErrConsoleUnavailable
	}
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if !inst.Enabled {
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

// resolveSpeedtestURL 按优先级解析测速 URL：
//   - 单节点（groupName == ""）：请求参数 → 实例的 speedtest_url → mihomo.DefaultSpeedtestURL；
//   - 整组（groupName != ""）：请求参数 → 组的 url（proxy_groups） → 实例的 speedtest_url → mihomo.DefaultSpeedtestURL。
func (s *Service) resolveSpeedtestURL(inst *mihomo.InstanceDTO, groupName, reqURL string) (string, error) {
	if trimmed := strings.TrimSpace(reqURL); trimmed != "" {
		u, err := mihomo.ValidateSpeedtestURL(trimmed, false)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		return u, nil
	}
	if groupName != "" {
		if grpURL := s.lookupGroupSpeedtestURL(inst.ID, groupName); grpURL != "" {
			if u, err := mihomo.ValidateSpeedtestURL(grpURL, false); err == nil && u != "" {
				return u, nil
			}
		}
	}
	instSettings, err := s.getInstanceSettings(s.app, inst.ID)
	if err != nil {
		return "", fmt.Errorf("read proxy instance settings: %w", err)
	}
	if instURL := instSettings.SpeedtestURL; instURL != "" {
		u, err := mihomo.ValidateSpeedtestURL(instURL, false)
		if err != nil {
			return "", fmt.Errorf("%w: invalid instance speedtest_url: %v", ErrInvalidInput, err)
		}
		return u, nil
	}
	return mihomo.DefaultSpeedtestURL, nil
}

func (s *Service) lookupGroupSpeedtestURL(instanceID, groupName string) string {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyGroups)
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
