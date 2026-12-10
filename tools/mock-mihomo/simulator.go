// Package main 实现用于 arm 压力测试与总量精确对账的模拟 mihomo controller。
// 仅使用合成数据（example.com 子域名、RFC 5737/RFC 3849 文档地址段与 192.168.1.0/24 内网示例段）。
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// SimConfig 配置模拟 mihomo 连接生成器参数。
type SimConfig struct {
	Secret          string
	ActiveConns     int           // 目标并发活动连接数（压测默认 2000）
	ChurnPerTick    int           // 每 tick 关闭并新建的连接数（压测默认 50）
	TickInterval    time.Duration // 快照推送周期（默认 1s）
	UploadPerTick   int64         // 每条活动连接每 tick 新增上传字节
	DownloadPerTick int64         // 每条活动连接每 tick 新增下载字节
	CloseLossUp     int64         // 连接关闭前最后不足 1 tick 未出现在快照里的理论上传损失
	CloseLossDown   int64         // 连接关闭前最后不足 1 tick 未出现在快照里的理论下载损失
	Logger          *slog.Logger
}

// SimStats 暴露用于 C10 精确对账的累计统计。
// 满足恒等式：
//
//	TotalUploadGenerated   == ObservableUploadEmitted   + TheoreticalCloseLossUp
//	TotalDownloadGenerated == ObservableDownloadEmitted + TheoreticalCloseLossDown
//
// 当 ohmynet 消费完全部已推送快照并完成刷盘后，traffic.db 总字节应与 Observable*Emitted 精确相等。
type SimStats struct {
	StartedAt                 time.Time `json:"started_at,omitempty"`
	Frozen                    bool      `json:"frozen"`
	ConnectedClients          int       `json:"connected_clients"`
	ActiveConnections         int       `json:"active_connections"`
	TicksEmitted              int64     `json:"ticks_emitted"`
	TotalConnectionsCreated   int64     `json:"total_connections_created"`
	TotalConnectionsClosed    int64     `json:"total_connections_closed"`
	ObservableConnections     int64     `json:"observable_connections"`
	TotalUploadGenerated      int64     `json:"total_upload_generated"`
	TotalDownloadGenerated    int64     `json:"total_download_generated"`
	ObservableUploadEmitted   int64     `json:"observable_upload_emitted"`
	ObservableDownloadEmitted int64     `json:"observable_download_emitted"`
	TheoreticalCloseLossUp    int64     `json:"theoretical_close_loss_upload"`
	TheoreticalCloseLossDown  int64     `json:"theoretical_close_loss_download"`
}

type simConnMeta struct {
	Network         string `json:"network"`
	Type            string `json:"type"`
	SourceIP        string `json:"sourceIP"`
	DestinationIP   string `json:"destinationIP"`
	SourcePort      string `json:"sourcePort"`
	DestinationPort string `json:"destinationPort"`
	Host            string `json:"host"`
}

type simConn struct {
	ID          string      `json:"id"`
	Metadata    simConnMeta `json:"metadata"`
	Upload      int64       `json:"upload"`
	Download    int64       `json:"download"`
	Start       string      `json:"start"`
	Chains      []string    `json:"chains"`
	Rule        string      `json:"rule"`
	RulePayload string      `json:"rulePayload"`
}

type simFrame struct {
	DownloadTotal int64     `json:"downloadTotal"`
	UploadTotal   int64     `json:"uploadTotal"`
	Connections   []simConn `json:"connections"`
	Memory        int64     `json:"memory"`
}

var (
	syntheticDomains = buildSyntheticDomains()
	syntheticDestIPs = buildSyntheticDestIPs()
	syntheticSrcIPs  = buildSyntheticSrcIPs()
	syntheticRoutes  = []struct {
		chains      []string
		rule        string
		rulePayload string
	}{
		{[]string{"NodeUS-01", "Auto", "Proxy"}, "RuleSet", "Global"},
		{[]string{"NodeJP-02", "Auto", "Proxy"}, "RuleSet", "Media"},
		{[]string{"NodeSG-03", "Proxy"}, "DomainSuffix", "example.com"},
		{[]string{"DIRECT"}, "Match", ""},
		{[]string{"DIRECT"}, "GeoIP", "LOCAL"},
	}
)

func buildSyntheticDomains() []string {
	out := make([]string, 0, 200)
	prefixes := []string{"app", "api", "cdn", "static", "media"}
	for i := 0; i < 200; i++ {
		out = append(out, fmt.Sprintf("%s-%03d.example.com", prefixes[i%len(prefixes)], i+1))
	}
	return out
}

func buildSyntheticDestIPs() []string {
	// 严格使用 RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) 与 RFC 3849 (2001:db8::/32)
	out := make([]string, 0, 150)
	for i := 1; i <= 50; i++ {
		out = append(out, fmt.Sprintf("192.0.2.%d", i))
		out = append(out, fmt.Sprintf("198.51.100.%d", i))
		out = append(out, fmt.Sprintf("203.0.113.%d", i))
	}
	return out
}

func buildSyntheticSrcIPs() []string {
	out := make([]string, 0, 40)
	for i := 10; i < 50; i++ {
		out = append(out, fmt.Sprintf("192.168.1.%d", i))
	}
	return out
}

// Simulator 管理合成连接状态与 HTTP/WebSocket 服务。
type Simulator struct {
	cfg    SimConfig
	logger *slog.Logger

	mu      sync.Mutex
	nextID  int64
	active  []*simConn
	stats   SimStats
	frozen  bool
	clients map[*wsSub]struct{}

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

type wsSub struct {
	ch chan []byte
}

// NewSimulator 创建模拟 mihomo 控制器并启动后台快照循环。
func NewSimulator(cfg SimConfig) *Simulator {
	if cfg.ActiveConns <= 0 {
		cfg.ActiveConns = 2000
	}
	if cfg.ChurnPerTick < 0 {
		cfg.ChurnPerTick = 50
	}
	if cfg.TickInterval <= 0 {
		cfg.TickInterval = time.Second
	}
	if cfg.UploadPerTick <= 0 {
		cfg.UploadPerTick = 1024
	}
	if cfg.DownloadPerTick <= 0 {
		cfg.DownloadPerTick = 8192
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	s := &Simulator{
		cfg:     cfg,
		logger:  logger,
		active:  make([]*simConn, 0, cfg.ActiveConns),
		clients: make(map[*wsSub]struct{}),
		stopCh:  make(chan struct{}),
	}

	s.wg.Add(1)
	go s.runLoop()
	return s
}

// Close 停止模拟器后台循环。
func (s *Simulator) Close() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	s.wg.Wait()
}

// Freeze 冻结生成新流量与新快照（保持当前统计不变，便于压测结束时等采集端刷盘后精确对账）。
func (s *Simulator) Freeze() SimStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frozen = true
	s.stats.Frozen = true
	return s.stats
}

// Stats 返回当前精确累计统计快照。
func (s *Simulator) Stats() SimStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.Frozen = s.frozen
	st.ActiveConnections = len(s.active)
	st.ConnectedClients = len(s.clients)
	return st
}

// Handler 返回提供 /version、/connections (WS)、/proxies、/rules、/providers/proxies、/stats、/freeze 的 HTTP Handler。
func (s *Simulator) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/version", s.handleVersion)
	mux.HandleFunc("/connections", s.handleConnections)
	mux.HandleFunc("/proxies", s.handleProxies)
	mux.HandleFunc("/rules", s.handleRules)
	mux.HandleFunc("/providers/proxies", s.handleProviderProxies)
	mux.HandleFunc("/stats", s.handleStats)
	mux.HandleFunc("/freeze", s.handleFreeze)
	return mux
}

func (s *Simulator) handleProxies(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.authorize(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	resp := map[string]any{
		"proxies": map[string]any{
			"Proxy": map[string]any{
				"name":  "Proxy",
				"type":  "Selector",
				"alive": true,
				"now":   "Auto",
				"all":   []string{"Auto", "NodeSG-03", "DIRECT"},
			},
			"Auto": map[string]any{
				"name":  "Auto",
				"type":  "URLTest",
				"alive": true,
				"now":   "NodeUS-01",
				"all":   []string{"NodeUS-01", "NodeJP-02"},
			},
			"NodeUS-01": map[string]any{
				"name":    "NodeUS-01",
				"type":    "Shadowsocks",
				"alive":   true,
				"history": []map[string]any{{"time": now, "delay": 145}},
			},
			"NodeJP-02": map[string]any{
				"name":    "NodeJP-02",
				"type":    "Shadowsocks",
				"alive":   true,
				"history": []map[string]any{{"time": now, "delay": 78}},
			},
			"NodeSG-03": map[string]any{
				"name":    "NodeSG-03",
				"type":    "VMess",
				"alive":   true,
				"history": []map[string]any{{"time": now, "delay": 92}},
			},
			"DIRECT": map[string]any{
				"name":  "DIRECT",
				"type":  "Direct",
				"alive": true,
			},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Simulator) handleRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.authorize(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	resp := map[string]any{
		"rules": []map[string]any{
			{"type": "RuleSet", "payload": "Global", "proxy": "Proxy", "size": 1200},
			{"type": "RuleSet", "payload": "Media", "proxy": "Proxy", "size": 450},
			{"type": "DomainSuffix", "payload": "example.com", "proxy": "Proxy"},
			{"type": "GeoIP", "payload": "LOCAL", "proxy": "DIRECT"},
			{"type": "Match", "payload": "", "proxy": "DIRECT"},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Simulator) handleProviderProxies(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.authorize(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	resp := map[string]any{
		"providers": map[string]any{
			"default": map[string]any{
				"name":        "default",
				"type":        "Proxy",
				"vehicleType": "Compatible",
				"proxies": []map[string]any{
					{"name": "NodeUS-01", "type": "Shadowsocks", "alive": true, "history": []map[string]any{{"time": now, "delay": 145}}},
					{"name": "NodeJP-02", "type": "Shadowsocks", "alive": true, "history": []map[string]any{{"time": now, "delay": 78}}},
					{"name": "NodeSG-03", "type": "VMess", "alive": true, "history": []map[string]any{{"time": now, "delay": 92}}},
				},
			},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Simulator) authorize(r *http.Request) bool {
	if s.cfg.Secret == "" {
		return true
	}
	return r.Header.Get("Authorization") == "Bearer "+s.cfg.Secret
}

func (s *Simulator) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.authorize(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"version":"mock-mihomo-1.0.0","meta":true}`))
}

func (s *Simulator) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.Stats())
}

func (s *Simulator) handleFreeze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.Freeze())
}

func (s *Simulator) handleConnections(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()

	sub := &wsSub{ch: make(chan []byte, 4)}
	s.mu.Lock()
	s.clients[sub] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.clients, sub)
		s.mu.Unlock()
	}()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				cancel()
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case frame := <-sub.ch:
			wCtx, wCancel := context.WithTimeout(ctx, 5*time.Second)
			err := conn.Write(wCtx, websocket.MessageText, frame)
			wCancel()
			if err != nil {
				return
			}
		}
	}
}

func (s *Simulator) runLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.cfg.TickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			payload, subs := s.stepAndBuildFrame(now.UTC())
			if len(payload) == 0 || len(subs) == 0 {
				continue
			}
			for _, sub := range subs {
				select {
				case sub.ch <- payload:
				default:
				}
			}
		}
	}
}

func (s *Simulator) stepAndBuildFrame(now time.Time) ([]byte, []*wsSub) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.frozen || len(s.clients) == 0 {
		return nil, nil
	}

	if s.stats.StartedAt.IsZero() {
		s.stats.StartedAt = now
	}

	// 启动时间戳略微置于当前时间之后，避免采集端刚建连的首帧被误判为 preexisting 连接。
	startStr := now.Add(50 * time.Millisecond).Format(time.RFC3339Nano)

	if len(s.active) == 0 {
		// 首帧一次性建立目标并发数
		for i := 0; i < s.cfg.ActiveConns; i++ {
			c := s.newSyntheticConnLocked(startStr)
			s.active = append(s.active, c)
			s.stats.TotalConnectionsCreated++
			s.stats.ObservableConnections++
			s.stats.TotalUploadGenerated += c.Upload
			s.stats.TotalDownloadGenerated += c.Download
			s.stats.ObservableUploadEmitted += c.Upload
			s.stats.ObservableDownloadEmitted += c.Download
		}
	} else {
		// 1. 关闭最早的 ChurnPerTick 条连接：模拟关闭前最后不足 1s 未出现在快照里的理论字节损失。
		toClose := s.cfg.ChurnPerTick
		if toClose > len(s.active) {
			toClose = len(s.active)
		}
		if toClose > 0 {
			for i := 0; i < toClose; i++ {
				s.stats.TotalConnectionsClosed++
				s.stats.TotalUploadGenerated += s.cfg.CloseLossUp
				s.stats.TotalDownloadGenerated += s.cfg.CloseLossDown
				s.stats.TheoreticalCloseLossUp += s.cfg.CloseLossUp
				s.stats.TheoreticalCloseLossDown += s.cfg.CloseLossDown
			}
			s.active = append(s.active[:0], s.active[toClose:]...)
		}

		// 2. 推进仍在活动的连接计数器（这部分增量必然出现在本帧快照中）
		for _, c := range s.active {
			c.Upload += s.cfg.UploadPerTick
			c.Download += s.cfg.DownloadPerTick
			s.stats.TotalUploadGenerated += s.cfg.UploadPerTick
			s.stats.TotalDownloadGenerated += s.cfg.DownloadPerTick
			s.stats.ObservableUploadEmitted += s.cfg.UploadPerTick
			s.stats.ObservableDownloadEmitted += s.cfg.DownloadPerTick
		}

		// 3. 补齐新建连接至目标并发数
		for len(s.active) < s.cfg.ActiveConns {
			c := s.newSyntheticConnLocked(startStr)
			s.active = append(s.active, c)
			s.stats.TotalConnectionsCreated++
			s.stats.ObservableConnections++
			s.stats.TotalUploadGenerated += c.Upload
			s.stats.TotalDownloadGenerated += c.Download
			s.stats.ObservableUploadEmitted += c.Upload
			s.stats.ObservableDownloadEmitted += c.Download
		}
	}

	s.stats.TicksEmitted++
	s.stats.ActiveConnections = len(s.active)

	connsCopy := make([]simConn, len(s.active))
	for i, c := range s.active {
		connsCopy[i] = *c
	}
	frame := simFrame{
		UploadTotal:   s.stats.ObservableUploadEmitted,
		DownloadTotal: s.stats.ObservableDownloadEmitted,
		Connections:   connsCopy,
		Memory:        int64(len(connsCopy)) * 4096,
	}
	payload, err := json.Marshal(frame)
	if err != nil {
		return nil, nil
	}

	subs := make([]*wsSub, 0, len(s.clients))
	for sub := range s.clients {
		subs = append(subs, sub)
	}
	return payload, subs
}

func (s *Simulator) newSyntheticConnLocked(startStr string) *simConn {
	s.nextID++
	idx := int(s.nextID)
	// 用小范围确定性权重模拟真实网络中的长尾分布（前 10 个域名占比高）
	domIdx := idx % len(syntheticDomains)
	if idx%3 == 0 {
		domIdx = idx % 15
	}
	ipIdx := idx % len(syntheticDestIPs)
	srcIdx := idx % len(syntheticSrcIPs)
	route := syntheticRoutes[idx%len(syntheticRoutes)]

	return &simConn{
		ID: fmt.Sprintf("mock-%09d", s.nextID),
		Metadata: simConnMeta{
			Network:         "tcp",
			Type:            "HTTPS",
			SourceIP:        syntheticSrcIPs[srcIdx],
			DestinationIP:   syntheticDestIPs[ipIdx],
			SourcePort:      fmt.Sprintf("%d", 30000+(idx%20000)),
			DestinationPort: "443",
			Host:            syntheticDomains[domIdx],
		},
		Upload:      s.cfg.UploadPerTick,
		Download:    s.cfg.DownloadPerTick,
		Start:       startStr,
		Chains:      append([]string(nil), route.chains...),
		Rule:        route.rule,
		RulePayload: route.rulePayload,
	}
}

func sanitizeAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "0.0.0.0:9090"
	}
	return addr
}
