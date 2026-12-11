package agentd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Derrors/ohmynet/internal/agentproto"

	"github.com/fatedier/frp/pkg/config/types"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/config/v1/validation"
	modelmetrics "github.com/fatedier/frp/pkg/metrics"
	"github.com/fatedier/frp/pkg/metrics/mem"
	frplog "github.com/fatedier/frp/pkg/util/log"
	frpserver "github.com/fatedier/frp/server"
	"github.com/fatedier/frp/server/proxy"
	goliblog "github.com/fatedier/golib/log"
)

const (
	frpsMetricsScopeNote = "今日累计（自 agent 进程启动以来，frps 重启不清零）"
	maxLogScrubWords     = 64 // B1: 日志擦除表设上限，避免内存无界增长
)

var (
	enableMemOnce     sync.Once
	wrapFactoriesOnce sync.Once

	globalGenCounter atomic.Uint64

	proxyRegistryMu  sync.RWMutex
	activeProxyTable *genProxyTable // 当前进程内活跃的 frps 代理代次表

	logScrubMu    sync.RWMutex
	logScrubWords []string
	logInitOnce   sync.Once
)

type trackedProxy struct {
	gen        uint64
	name       string
	proxyType  string
	remotePort int
	user       string
	clientID   string
}

// genProxyTable 按 frps 实例代次记录当前在线代理与已成功绑定的 TCP 端口（Q2 #2 / #3）。
// 每次重启内嵌 frps 时 activeGen 递增，旧代次的 Close 回调不会误删新代次记录，旧代次端口全部作废。
type genProxyTable struct {
	mu        sync.RWMutex
	activeGen uint64
	online    map[string]trackedProxy // proxyName -> trackedProxy (仅保留 activeGen)
}

func newGenProxyTable(gen uint64) *genProxyTable {
	return &genProxyTable{
		activeGen: gen,
		online:    make(map[string]trackedProxy),
	}
}

func (t *genProxyTable) currentGen() uint64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.activeGen
}

func (t *genProxyTable) setGen(gen uint64) {
	t.mu.Lock()
	t.activeGen = gen
	t.online = make(map[string]trackedProxy)
	t.mu.Unlock()
}

func (t *genProxyTable) markOnline(tp trackedProxy) {
	t.mu.Lock()
	if tp.gen == t.activeGen {
		t.online[tp.name] = tp
	}
	t.mu.Unlock()
}

func (t *genProxyTable) markOffline(gen uint64, name string) {
	t.mu.Lock()
	if cur, ok := t.online[name]; ok && cur.gen == gen {
		delete(t.online, name)
	}
	t.mu.Unlock()
}

func (t *genProxyTable) snapshotOnline() map[string]trackedProxy {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string]trackedProxy, len(t.online))
	for k, v := range t.online {
		if v.gen == t.activeGen {
			out[k] = v
		}
	}
	return out
}

func (t *genProxyTable) activeTCPPorts() []int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	seen := make(map[int]struct{})
	for _, v := range t.online {
		if v.gen == t.activeGen && v.proxyType == string(v1.ProxyTypeTCP) && v.remotePort > 0 {
			seen[v.remotePort] = struct{}{}
		}
	}
	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports
}

type observedProxy struct {
	proxy.Proxy
	gen   uint64
	table *genProxyTable
	pType string
	user  string
	cid   string
}

func (o *observedProxy) Run() (string, error) {
	remoteAddr, err := o.Proxy.Run()
	if err != nil {
		return remoteAddr, err
	}
	remotePort := 0
	if tc, ok := o.Proxy.GetConfigurer().(*v1.TCPProxyConfig); ok {
		remotePort = tc.RemotePort
	}
	if o.table != nil {
		o.table.markOnline(trackedProxy{
			gen:        o.gen,
			name:       o.Proxy.GetName(),
			proxyType:  o.pType,
			remotePort: remotePort,
			user:       o.user,
			clientID:   o.cid,
		})
	}
	return remoteAddr, nil
}

func (o *observedProxy) Close() {
	o.Proxy.Close()
	if o.table != nil {
		o.table.markOffline(o.gen, o.Proxy.GetName())
	}
}

func ensureFRPSRuntimeHooks(logger *slog.Logger) {
	// Q2 #1：aggregate.EnableMem 在 frp v0.71.1 中无去重，必须以 sync.Once 仅调用一次。
	enableMemOnce.Do(func() {
		modelmetrics.EnableMem()
	})

	// Q2 #1：包装代理工厂仅在进程内执行一次，通过 Run() 成功后记录真实绑定的端口与在线状态。
	wrapFactoriesOnce.Do(func() {
		wrap := func(confType reflect.Type, baseFactory func(*proxy.BaseProxy) proxy.Proxy) {
			proxy.RegisterProxyFactory(confType, func(bp *proxy.BaseProxy) proxy.Proxy {
				inner := baseFactory(bp)
				if inner == nil {
					return nil
				}
				proxyRegistryMu.RLock()
				tbl := activeProxyTable
				proxyRegistryMu.RUnlock()
				if tbl == nil {
					return inner
				}
				gen := tbl.currentGen()
				pType := ""
				if cfg := inner.GetConfigurer(); cfg != nil && cfg.GetBaseConfig() != nil {
					pType = cfg.GetBaseConfig().Type
				}
				user := ""
				cid := ""
				if lm := inner.GetLoginMsg(); lm != nil {
					user = lm.User
					cid = lm.RunID
				}
				return &observedProxy{
					Proxy: inner,
					gen:   gen,
					table: tbl,
					pType: pType,
					user:  user,
					cid:   cid,
				}
			})
		}

		wrap(reflect.TypeFor[*v1.TCPProxyConfig](), proxy.NewTCPProxy)
		wrap(reflect.TypeFor[*v1.UDPProxyConfig](), proxy.NewUDPProxy)
		wrap(reflect.TypeFor[*v1.HTTPProxyConfig](), proxy.NewHTTPProxy)
		wrap(reflect.TypeFor[*v1.HTTPSProxyConfig](), proxy.NewHTTPSProxy)
		wrap(reflect.TypeFor[*v1.TCPMuxProxyConfig](), proxy.NewTCPMuxProxy)
		wrap(reflect.TypeFor[*v1.STCPProxyConfig](), proxy.NewSTCPProxy)
		wrap(reflect.TypeFor[*v1.XTCPProxyConfig](), proxy.NewXTCPProxy)
		wrap(reflect.TypeFor[*v1.SUDPProxyConfig](), proxy.NewSUDPProxy)
	})

	logInitOnce.Do(func() {
		w := &scrubbingFRPSLogWriter{logger: logger}
		frplog.Logger = goliblog.New(goliblog.WithOutput(w), goliblog.WithLevel(goliblog.InfoLevel))
	})
}

// RegisterLogScrubSecret 注册需从 agent/frps 日志中擦除的敏感凭据（仅允许登记 agent 自己签发或确认过的秘密，B1）。
// 使用写时复制切片并限制最多保留 maxLogScrubWords 条，超出时淘汰最早条目。
func RegisterLogScrubSecret(secret string) {
	s := strings.TrimSpace(secret)
	if len(s) < 6 {
		return
	}
	logScrubMu.Lock()
	defer logScrubMu.Unlock()
	for _, existing := range logScrubWords {
		if existing == s {
			return
		}
	}
	base := logScrubWords
	if len(base) >= maxLogScrubWords {
		base = base[len(base)-maxLogScrubWords+1:]
	}
	next := make([]string, len(base)+1)
	copy(next, base)
	next[len(base)] = s
	logScrubWords = next
}

// UnregisterLogScrubSecret 从日志擦除列表中移除已吊销/换发/作废的旧凭据（B1）。
func UnregisterLogScrubSecret(secret string) {
	s := strings.TrimSpace(secret)
	if s == "" {
		return
	}
	logScrubMu.Lock()
	defer logScrubMu.Unlock()
	idx := -1
	for i, existing := range logScrubWords {
		if existing == s {
			idx = i
			break
		}
	}
	if idx < 0 {
		return
	}
	next := make([]string, 0, len(logScrubWords)-1)
	next = append(next, logScrubWords[:idx]...)
	next = append(next, logScrubWords[idx+1:]...)
	logScrubWords = next
}

// ScrubLogText 擦除日志行中的所有已注册凭据明文。
func ScrubLogText(line string) string {
	logScrubMu.RLock()
	words := logScrubWords
	logScrubMu.RUnlock()
	out := line
	for _, w := range words {
		if w != "" && strings.Contains(out, w) {
			out = strings.ReplaceAll(out, w, "<redacted>")
		}
	}
	return out
}

type scrubbingFRPSLogWriter struct {
	logger *slog.Logger
}

func (w *scrubbingFRPSLogWriter) Write(p []byte) (int, error) {
	line := strings.TrimSpace(ScrubLogText(string(p)))
	if line != "" && w.logger != nil {
		w.logger.Info("frps", "msg_line", line)
	}
	return len(p), nil
}

// FRPSManager 管理内嵌 frps v0.71.1 生命周期、配置应用、启动失败自动回滚与统计读取。
type FRPSManager struct {
	store    *StateStore
	bindAddr string
	logger   *slog.Logger
	table    *genProxyTable

	mu            sync.Mutex
	svr           *frpserver.Service
	cancel        context.CancelFunc
	done          chan struct{}
	running       bool
	generation    uint64
	activeCfg     agentproto.FRPSConfig
	activeToken   string
	activeVersion string
	lastError     string
}

// NewFRPSManager 创建内嵌 frps 管理器。
func NewFRPSManager(store *StateStore, bindAddr string, logger *slog.Logger) *FRPSManager {
	if strings.TrimSpace(bindAddr) == "" {
		bindAddr = "0.0.0.0"
	}
	if logger == nil {
		logger = slog.Default()
	}
	ensureFRPSRuntimeHooks(logger)
	tbl := newGenProxyTable(0)
	proxyRegistryMu.Lock()
	activeProxyTable = tbl
	proxyRegistryMu.Unlock()

	return &FRPSManager{
		store:    store,
		bindAddr: strings.TrimSpace(bindAddr),
		logger:   logger,
		table:    tbl,
	}
}

// StartIfConfigured 在 agent 启动时自动拉起已持久化的 frps 配置。
func (m *FRPSManager) StartIfConfigured() error {
	configured, ver, cfg, token := m.store.SnapshotFRPS()
	if !configured {
		return nil
	}
	RegisterLogScrubSecret(token)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.startLocked(cfg, token, ver); err != nil {
		m.lastError = ScrubLogText(err.Error())
		return err
	}
	return nil
}

// Stop 优雅关闭内嵌 frps 实例。
func (m *FRPSManager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}

// BindAddr 返回启动参数固定的 frps bindAddr（API 不可修改）。
func (m *FRPSManager) BindAddr() string {
	return m.bindAddr
}

// ApplyConfig 校验白名单配置 -> 重启内嵌 frps -> 失败时自动回滚至上一版配置 -> 成功后原子持久化状态文件（§2.3）。
func (m *FRPSManager) ApplyConfig(expectedVersion string, rawCfg agentproto.FRPSConfig, newToken *string) (string, agentproto.FRPSStatusResponse, error) {
	normCfg, err := agentproto.NormalizeAndValidateFRPSConfig(rawCfg)
	if err != nil {
		return "", agentproto.FRPSStatusResponse{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	configured, curVer, prevCfg, prevToken := m.store.SnapshotFRPS()
	if expectedVersion != "" && expectedVersion != curVer {
		return "", agentproto.FRPSStatusResponse{}, ErrVersionConflict
	}

	effectiveToken := prevToken
	if newToken != nil {
		t := strings.TrimSpace(*newToken)
		if t == "" {
			return "", agentproto.FRPSStatusResponse{}, fmt.Errorf("%w: auth_token cannot be empty", agentproto.ErrInvalidFRPSConfig)
		}
		effectiveToken = t
	}
	if effectiveToken == "" {
		return "", agentproto.FRPSStatusResponse{}, fmt.Errorf("%w: auth_token is required on initial frps configuration", agentproto.ErrInvalidFRPSConfig)
	}
	registeredCandidate := effectiveToken != prevToken
	if registeredCandidate {
		RegisterLogScrubSecret(effectiveToken)
	}

	if _, err := m.buildServerConfig(normCfg, effectiveToken); err != nil {
		if registeredCandidate {
			UnregisterLogScrubSecret(effectiveToken)
		}
		return "", agentproto.FRPSStatusResponse{}, fmt.Errorf("%w: %v", agentproto.ErrInvalidFRPSConfig, err)
	}

	wasRunning := m.running
	m.stopLocked()

	nextVerNum, _ := strconv.ParseUint(curVer, 10, 64)
	candidateVer := strconv.FormatUint(nextVerNum+1, 10)

	if startErr := m.startLocked(normCfg, effectiveToken, candidateVer); startErr != nil {
		cleanErr := ScrubLogText(startErr.Error())
		if registeredCandidate {
			UnregisterLogScrubSecret(effectiveToken)
		}
		m.logger.Warn("embedded frps failed to start with new config; rolling back to previous config", "error", cleanErr)
		if wasRunning && configured {
			if rbErr := m.startLocked(prevCfg, prevToken, curVer); rbErr != nil {
				m.lastError = ScrubLogText(rbErr.Error())
				m.logger.Error("embedded frps rollback failed", "error", m.lastError)
			}
		} else {
			m.lastError = cleanErr
		}
		return "", m.statusLocked(), fmt.Errorf("apply frps config failed (rolled back): %s", cleanErr)
	}

	savedVer, saveErr := m.store.SaveFRPSConfig(curVer, normCfg, effectiveToken)
	if saveErr != nil {
		m.stopLocked()
		if registeredCandidate {
			UnregisterLogScrubSecret(effectiveToken)
		}
		if wasRunning && configured {
			_ = m.startLocked(prevCfg, prevToken, curVer)
		}
		return "", m.statusLocked(), saveErr
	}
	if registeredCandidate && prevToken != "" {
		UnregisterLogScrubSecret(prevToken)
	}
	m.activeVersion = savedVer
	return savedVer, m.statusLocked(), nil
}

// ReloadTLSFiles 在 frps TLS 证书轮换后重启当前运行中的内嵌 frps。
func (m *FRPSManager) ReloadTLSFiles() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running {
		return nil
	}
	cfg := m.activeCfg
	tok := m.activeToken
	ver := m.activeVersion
	m.stopLocked()
	return m.startLocked(cfg, tok, ver)
}

// AllowedFRPSPorts 返回当前代次内嵌 frps 真实监听的 TCP 端口集合（Q2 #3：UDP 绝不放行）。
func (m *FRPSManager) AllowedFRPSPorts() []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.allowedPortsLocked()
}

// Status 返回当前内嵌 frps 状态与统计（基于 pkg/metrics/mem + 当前代次在线代理表，Q2）。
func (m *FRPSManager) Status() agentproto.FRPSStatusResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

func (m *FRPSManager) statusLocked() agentproto.FRPSStatusResponse {
	resp := agentproto.FRPSStatusResponse{
		Running:          m.running,
		ConfigVersion:    m.activeVersion,
		Generation:       m.generation,
		LastError:        m.lastError,
		BindAddr:         m.bindAddr,
		BindPort:         m.activeCfg.BindPort,
		VhostHTTPPort:    m.activeCfg.VhostHTTPPort,
		VhostHTTPSPort:   m.activeCfg.VhostHTTPSPort,
		ProxyTypeCounts:  map[string]int64{},
		Proxies:          []agentproto.FRPSProxyStatus{},
		MetricsScopeNote: frpsMetricsScopeNote,
	}
	if m.running {
		resp.ActiveTCPPorts = m.allowedPortsLocked()
	}

	srvStats := mem.StatsCollector.GetServer()
	if srvStats != nil {
		resp.ClientCounts = srvStats.ClientCounts
		resp.CurConns = srvStats.CurConns
		resp.TodayTrafficIn = srvStats.TotalTrafficIn
		resp.TodayTrafficOut = srvStats.TotalTrafficOut
		for k, v := range srvStats.ProxyTypeCounts {
			resp.ProxyTypeCounts[k] = v
		}
	}

	onlineMap := m.table.snapshotOnline()
	seenNames := make(map[string]struct{})
	proxyTypes := []string{
		string(v1.ProxyTypeTCP),
		string(v1.ProxyTypeUDP),
		string(v1.ProxyTypeHTTP),
		string(v1.ProxyTypeHTTPS),
		string(v1.ProxyTypeTCPMUX),
		string(v1.ProxyTypeSTCP),
		string(v1.ProxyTypeXTCP),
		string(v1.ProxyTypeSUDP),
	}
	for _, pt := range proxyTypes {
		for _, ps := range mem.StatsCollector.GetProxiesByType(pt) {
			seenNames[ps.Name] = struct{}{}
			st := "offline"
			remotePort := 0
			if tp, ok := onlineMap[ps.Name]; ok {
				st = "online"
				remotePort = tp.remotePort
			}
			resp.Proxies = append(resp.Proxies, agentproto.FRPSProxyStatus{
				Name:            ps.Name,
				Type:            ps.Type,
				Status:          st,
				User:            ps.User,
				ClientID:        ps.ClientID,
				RemotePort:      remotePort,
				CurConns:        ps.CurConns,
				TodayTrafficIn:  ps.TodayTrafficIn,
				TodayTrafficOut: ps.TodayTrafficOut,
				LastStartAt:     ps.LastStartAt,
				LastCloseAt:     ps.LastCloseAt,
			})
		}
	}
	for name, tp := range onlineMap {
		if _, ok := seenNames[name]; ok {
			continue
		}
		resp.Proxies = append(resp.Proxies, agentproto.FRPSProxyStatus{
			Name:       tp.name,
			Type:       tp.proxyType,
			Status:     "online",
			User:       tp.user,
			ClientID:   tp.clientID,
			RemotePort: tp.remotePort,
		})
	}
	sort.Slice(resp.Proxies, func(i, j int) bool {
		if resp.Proxies[i].Type != resp.Proxies[j].Type {
			return resp.Proxies[i].Type < resp.Proxies[j].Type
		}
		return resp.Proxies[i].Name < resp.Proxies[j].Name
	})
	return resp
}

func (m *FRPSManager) allowedPortsLocked() []int {
	if !m.running {
		return nil
	}
	seen := make(map[int]struct{})
	if m.activeCfg.BindPort > 0 {
		seen[m.activeCfg.BindPort] = struct{}{}
	}
	if m.activeCfg.VhostHTTPPort > 0 {
		seen[m.activeCfg.VhostHTTPPort] = struct{}{}
	}
	if m.activeCfg.VhostHTTPSPort > 0 {
		seen[m.activeCfg.VhostHTTPSPort] = struct{}{}
	}
	for _, p := range m.table.activeTCPPorts() {
		if p > 0 {
			seen[p] = struct{}{}
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func (m *FRPSManager) buildServerConfig(cfg agentproto.FRPSConfig, token string) (*v1.ServerConfig, error) {
	norm, err := agentproto.NormalizeAndValidateFRPSConfig(cfg)
	if err != nil {
		return nil, err
	}
	certPath, keyPath := m.store.FRPSTLSPaths()

	allowPorts := make([]types.PortsRange, 0, len(norm.AllowPorts))
	for _, pr := range norm.AllowPorts {
		allowPorts = append(allowPorts, types.PortsRange{
			Start:  pr.Start,
			End:    pr.End,
			Single: pr.Single,
		})
	}

	sc := &v1.ServerConfig{
		BindAddr:          m.bindAddr,
		ProxyBindAddr:     m.bindAddr,
		BindPort:          norm.BindPort,
		VhostHTTPPort:     norm.VhostHTTPPort,
		VhostHTTPSPort:    norm.VhostHTTPSPort,
		SubDomainHost:     norm.SubDomainHost,
		MaxPortsPerClient: norm.MaxPortsPerClient,
		AllowPorts:        allowPorts,
		Auth: v1.AuthServerConfig{
			Method: v1.AuthMethodToken, // 固定 token（M3b Q1：oidc 禁用）
			Token:  token,
		},
		Transport: v1.ServerTransportConfig{
			MaxPoolCount: norm.MaxPoolCount,
			TLS: v1.TLSServerConfig{
				Force: norm.EffectiveTLSForce(),
				TLSConfig: v1.TLSConfig{
					CertFile: certPath,
					KeyFile:  keyPath,
				},
			},
		},
		Log: v1.LogConfig{
			Level: norm.LogLevel,
		},
		// 显式关闭所有白名单外的能力（§2.3）：
		WebServer:        v1.WebServerConfig{},
		EnablePrometheus: false,
		KCPBindPort:      0,
		QUICBindPort:     0,
		HTTPPlugins:      nil,
		SSHTunnelGateway: v1.SSHTunnelGateway{},
	}

	if err := sc.Complete(); err != nil {
		return nil, err
	}
	sc.SSHTunnelGateway.BindPort = 0
	sc.WebServer = v1.WebServerConfig{}
	sc.EnablePrometheus = false
	sc.KCPBindPort = 0
	sc.QUICBindPort = 0
	sc.HTTPPlugins = nil

	validator := validation.NewConfigValidator(nil)
	if _, valErr := validator.ValidateServerConfig(sc); valErr != nil {
		return nil, valErr
	}
	return sc, nil
}

func (m *FRPSManager) startLocked(cfg agentproto.FRPSConfig, token string, ver string) error {
	sc, err := m.buildServerConfig(cfg, token)
	if err != nil {
		return err
	}

	gen := globalGenCounter.Add(1)
	m.table.setGen(gen)
	proxyRegistryMu.Lock()
	activeProxyTable = m.table
	proxyRegistryMu.Unlock()

	svr, err := frpserver.NewService(sc)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		svr.Run(ctx)
	}()

	m.svr = svr
	m.cancel = cancel
	m.done = done
	m.running = true
	m.generation = gen
	m.activeCfg = cfg
	m.activeToken = token
	m.activeVersion = ver
	m.lastError = ""
	return nil
}

func (m *FRPSManager) stopLocked() {
	if m.cancel != nil {
		m.cancel()
	}
	if m.svr != nil {
		_ = m.svr.Close()
	}
	if m.done != nil {
		<-m.done
	}
	nextGen := globalGenCounter.Add(1)
	m.table.setGen(nextGen)
	m.svr = nil
	m.cancel = nil
	m.done = nil
	m.running = false
}

// ErrFRPSNotRunning 表示内嵌 frps 尚未启动。
var ErrFRPSNotRunning = errors.New("embedded frps is not running")
