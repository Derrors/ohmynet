// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/application/frpc/service.go
//   - internal/application/frpc/reconcile.go
package frpengine

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatedier/frp/client"
	v1 "github.com/fatedier/frp/pkg/config/v1"
)

const (
	defaultStopTimeout                 = 10 * time.Second
	defaultObserverDrainTimeout        = 5 * time.Second
	defaultReloadDelay                 = 300 * time.Millisecond
	defaultStartupStableWindow         = 2 * time.Second
	defaultProxyCheckInterval          = 3 * time.Second
	defaultReconnectRefreshMinInterval = 1 * time.Minute
	defaultRetryInitialDelay           = 5 * time.Second
	defaultRetryMaxDelay               = 5 * time.Minute
	defaultRetryJitter                 = 0.2
	defaultRestartMinInterval          = 2 * time.Second
	defaultConnectFailoverThreshold    = 3
)

var (
	// ErrAlreadyRunning 表示目标 server 的 frpc 已在运行或正在启动中。
	ErrAlreadyRunning = errors.New("frpc is already running for this server")
	// ErrLaunchCancelled 表示启动过程中收到了停止或关闭请求，已中止启动。
	ErrLaunchCancelled = errors.New("frpc launch was cancelled by a stop request")
	// ErrServerDeleted 表示目标服务器记录已被删除，监管协程应立即终止而非继续重试。
	ErrServerDeleted = errors.New("frp server record was deleted")
)

// ServerState 表示 frpc 实例的运行状态。
type ServerState string

const (
	ServerStateStopped  ServerState = "stopped"
	ServerStateStarting ServerState = "starting"
	ServerStateRunning  ServerState = "running"
	ServerStateError    ServerState = "error"
)

// ProxyIdentity 描述需监控运行状态的代理标识。
type ProxyIdentity struct {
	ID      string
	Name    string
	Enabled bool
}

// ProxyRuntimeState 描述 frpc 汇报的单条代理实时状态。
type ProxyRuntimeState struct {
	ID        string
	Name      string
	Online    bool
	Phase     string
	LastError string
}

// RuntimeBundle 由上层 tunnel 模块组装（已解析 IP、绑定源地址、解密凭据），传给 PocketBase 无关的 Engine。
type RuntimeBundle struct {
	ServerID        string
	ServerName      string
	Common          *v1.ClientCommonConfig
	CommonHash      [32]byte
	BoundLocalIP    string
	Proxies         []ProxyItem
	Visitors        []v1.VisitorConfigurer
	MonitoredProxy  []ProxyIdentity
	SecretSentinels []string
}

// ConfigLoader 由上层 tunnel 模块实现，用于按需读取最新服务器配置（启动与热重载时调用）。
type ConfigLoader func(ctx context.Context, serverID string) (*RuntimeBundle, error)

// Observer 接收 frpc 生命周期与代理状态观测回调（调用时不持有任何 Engine 内部锁，允许回调安全重入）。
type Observer interface {
	OnServerState(serverID string, state ServerState, boundLocalIP string, lastErr string)
	OnProxiesObserved(serverID string, states []ProxyRuntimeState)
	OnUnexpectedExit(serverID string, err error)
	OnStopped(serverID string)
}

// Options 配置 frpengine.Engine。
type Options struct {
	DataDir     string
	Loader      ConfigLoader
	Observer    Observer
	Logger      *slog.Logger
	ReloadDelay time.Duration
	StopTimeout time.Duration
	// ObserverDrainTimeout 为 StopAll() 等待在途 observer 回调结束的上限（默认 5s）。
	ObserverDrainTimeout time.Duration
	StartupStableWindow  time.Duration
	ProxyCheckInterval   time.Duration
	// ConnectorCreator 可选覆盖底层 frp Connector 构造器（默认会防御性清零 ProxyURL 与 DNSServer）。
	ConnectorCreator func(context.Context, *v1.ClientCommonConfig) client.Connector
	// OnBeforeReconnect 在 frpc 断线重连（第 2 次及以后建立控制会话）时并行触发，供上层重解析 DNS（地址变化后重启，按 server 去重并限流）。
	OnBeforeReconnect           func(ctx context.Context, serverID string)
	ReconnectRefreshMinInterval time.Duration
	// RetryInitialDelay 为受监管服务器在构建失败或意外退出后的初始退避间隔（默认 5s）。
	RetryInitialDelay time.Duration
	// RetryMaxDelay 为受监管服务器指数退避上限（默认 5m）。
	RetryMaxDelay time.Duration
	// RetryJitter 为退避抖动比例 [0, 0.5]（默认 0.2；负值表示关闭抖动便于测试确定性）。
	RetryJitter float64
	// RestartMinInterval 为同一服务器因配置变化/故障切换触发连续重启的最小间隔（默认 2s）。
	RestartMinInterval time.Duration
	// ConnectFailoverThreshold 为连续建连或登录失败达到该次数后触发 OnConnectFailover 的阈值（默认 3；负值表示关闭）。
	ConnectFailoverThreshold int
	// OnConnectFailover 在同一实例连续连接或登录失败达到阈值时并行触发，供上层在多 A/AAAA 目标间轮换并重启。
	OnConnectFailover func(ctx context.Context, serverID string)
	// Clock 可选注入可控时钟（默认使用标准库真实时钟），用于监管退避、最小重启间隔与重连刷新限流。
	Clock Clock
	// InboundRegistry 可选注入 frpc 线缆入站计数注册表（默认按 Engine 独立创建，便于测试隔离）。
	InboundRegistry *InboundTunnelRegistry
}

type instance struct {
	svr                 *client.Service
	common              *v1.ClientCommonConfig
	boundLocalIP        string
	cancel              context.CancelFunc
	loadCancel          context.CancelFunc
	graceful            bool
	stopped             chan struct{}
	stopCh              chan struct{}
	stopChOnce          sync.Once
	stopRequested       bool
	reloadMu            sync.Mutex
	reloadPending       bool
	restartPending      bool
	buildStarted        bool
	sourceHash          [32]byte
	certFiles           map[string]bool
	monitored           []ProxyIdentity
	restartRequested    bool
	exiting             bool
	everLoggedIn        atomic.Bool
	consecutiveFailures int
}

func (inst *instance) signalStop() {
	if inst == nil || inst.stopCh == nil {
		return
	}
	inst.stopChOnce.Do(func() { close(inst.stopCh) })
}

type supervisorEntry struct {
	cancel context.CancelFunc
	done   chan struct{}
	wakeCh chan struct{}
}

type failoverBackoffState struct {
	rotations     int
	nextAllowedAt time.Time
}

// Engine 管理多个独立的 frpc 客户端生命周期、热加载、受监管指数退避重试、证书落盘、状态监控与日志流。
// 严格不依赖 PocketBase。
type Engine struct {
	mu                          sync.Mutex
	dataDir                     string
	loader                      ConfigLoader
	observer                    Observer
	logger                      *slog.Logger
	clock                       Clock
	reloadDelay                 time.Duration
	stopTimeout                 time.Duration
	observerDrainTimeout        time.Duration
	startupStableWindow         time.Duration
	proxyCheckInterval          time.Duration
	connectorCreator            func(context.Context, *v1.ClientCommonConfig) client.Connector
	onBeforeReconnect           func(context.Context, string)
	reconnectRefreshMinInterval time.Duration
	retryInitialDelay           time.Duration
	retryMaxDelay               time.Duration
	retryJitter                 float64
	restartMinInterval          time.Duration
	connectFailoverThreshold    int
	onConnectFailover           func(context.Context, string)

	obsMu            sync.Mutex // 独立于 e.mu，保护 observerClosed、observerInFlight 与 observerWG.Add，避免重入回调死锁
	observerClosed   bool
	observerWG       sync.WaitGroup
	observerInFlight map[string]int

	reconnectMu       sync.Mutex
	reconnectInFlight map[string]bool
	reconnectLastAt   map[string]time.Time

	failoverMu       sync.Mutex
	failoverInFlight map[string]bool
	failoverStates   map[string]*failoverBackoffState

	instances       map[string]*instance
	reloadTimers    map[string]*time.Timer
	supervisors     map[string]*supervisorEntry
	lastRestartAt   map[string]time.Time
	reconcileCounts map[string]int64
	superWG         sync.WaitGroup
	restartWG       sync.WaitGroup
	ctx             context.Context
	cancel          context.CancelFunc
	closing         bool

	sinkMu  sync.Mutex
	logSink *engineLogSink

	sseHeartbeatNS atomic.Int64

	inboundRegistry *InboundTunnelRegistry
}

// New 创建独立的 frpengine.Engine 实例。
func New(opts Options) (*Engine, error) {
	if opts.DataDir == "" {
		return nil, errors.New("frpengine requires DataDir")
	}
	if opts.Loader == nil {
		return nil, errors.New("frpengine requires ConfigLoader")
	}
	// 进程级一次性安装 frp client ProxyFactory 计数钩子（sync.Once），绝不在 Start(serverID) 中重复注册。
	EnsureInboundProxyFactoriesInstalled()

	inboundReg := opts.InboundRegistry
	if inboundReg == nil {
		inboundReg = NewInboundTunnelRegistry()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	reloadDelay := opts.ReloadDelay
	if reloadDelay <= 0 {
		reloadDelay = defaultReloadDelay
	}
	stopTimeout := opts.StopTimeout
	if stopTimeout <= 0 {
		stopTimeout = defaultStopTimeout
	}
	observerDrainTimeout := opts.ObserverDrainTimeout
	if observerDrainTimeout <= 0 {
		observerDrainTimeout = defaultObserverDrainTimeout
	}
	stableWin := opts.StartupStableWindow
	if stableWin <= 0 {
		stableWin = defaultStartupStableWindow
	}
	checkInterval := opts.ProxyCheckInterval
	if checkInterval <= 0 {
		checkInterval = defaultProxyCheckInterval
	}
	connCreator := opts.ConnectorCreator
	if connCreator == nil {
		connCreator = defaultSafeConnectorCreator
	}
	reconnectMinInterval := opts.ReconnectRefreshMinInterval
	if reconnectMinInterval <= 0 {
		reconnectMinInterval = defaultReconnectRefreshMinInterval
	}
	retryInitial := opts.RetryInitialDelay
	if retryInitial <= 0 {
		retryInitial = defaultRetryInitialDelay
	}
	retryMax := opts.RetryMaxDelay
	if retryMax <= 0 {
		retryMax = defaultRetryMaxDelay
	}
	if retryMax < retryInitial {
		retryMax = retryInitial
	}
	retryJitter := opts.RetryJitter
	if retryJitter == 0 {
		retryJitter = defaultRetryJitter
	} else if retryJitter < 0 {
		retryJitter = 0
	} else if retryJitter > 0.5 {
		retryJitter = 0.5
	}
	restartMin := opts.RestartMinInterval
	if restartMin <= 0 {
		restartMin = defaultRestartMinInterval
	}
	failoverThreshold := opts.ConnectFailoverThreshold
	if failoverThreshold == 0 {
		failoverThreshold = defaultConnectFailoverThreshold
	} else if failoverThreshold < 0 {
		failoverThreshold = 0
	}
	clk := opts.Clock
	if clk == nil {
		clk = realClock{}
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &Engine{
		dataDir:                     opts.DataDir,
		loader:                      opts.Loader,
		observer:                    opts.Observer,
		logger:                      logger,
		clock:                       clk,
		reloadDelay:                 reloadDelay,
		stopTimeout:                 stopTimeout,
		observerDrainTimeout:        observerDrainTimeout,
		startupStableWindow:         stableWin,
		proxyCheckInterval:          checkInterval,
		connectorCreator:            connCreator,
		onBeforeReconnect:           opts.OnBeforeReconnect,
		reconnectRefreshMinInterval: reconnectMinInterval,
		retryInitialDelay:           retryInitial,
		retryMaxDelay:               retryMax,
		retryJitter:                 retryJitter,
		restartMinInterval:          restartMin,
		connectFailoverThreshold:    failoverThreshold,
		onConnectFailover:           opts.OnConnectFailover,
		observerInFlight:            make(map[string]int),
		reconnectInFlight:           make(map[string]bool),
		reconnectLastAt:             make(map[string]time.Time),
		failoverInFlight:            make(map[string]bool),
		failoverStates:              make(map[string]*failoverBackoffState),
		instances:                   make(map[string]*instance),
		reloadTimers:                make(map[string]*time.Timer),
		supervisors:                 make(map[string]*supervisorEntry),
		lastRestartAt:               make(map[string]time.Time),
		ctx:                         ctx,
		cancel:                      cancel,
		inboundRegistry:             inboundReg,
	}, nil
}

// InboundRegistry 返回当前 Engine 绑定的 frpc 入站计数注册表。
func (e *Engine) InboundRegistry() *InboundTunnelRegistry {
	if e == nil {
		return nil
	}
	return e.inboundRegistry
}

// DrainInboundStats 原子交换并取出自上次刷盘以来的全部非零 frpc 入站隧道增量（含兜底 unknown 桶）。
func (e *Engine) DrainInboundStats() []InboundTunnelDelta {
	if e == nil || e.inboundRegistry == nil {
		return nil
	}
	return e.inboundRegistry.SwapDeltas()
}

// MarkServerDeleted 在 frp_server 被删除后标记其计数桶，取消残留监管，并解除日志路由器与凭据脱敏映射，避免删建循环导致内存或协程堆积。
func (e *Engine) MarkServerDeleted(serverID string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	delete(e.lastRestartAt, serverID)
	sup := e.supervisors[serverID]
	if sup != nil {
		delete(e.supervisors, serverID)
	}
	e.mu.Unlock()
	if sup != nil {
		sup.cancel()
	}
	e.reconnectMu.Lock()
	delete(e.reconnectLastAt, serverID)
	e.reconnectMu.Unlock()
	e.ResetFailoverBackoff(serverID)
	e.sinkMu.Lock()
	sink := e.logSink
	e.sinkMu.Unlock()
	if sink != nil {
		logRouter.unbindServer(serverID, sink)
	}
	if e.inboundRegistry == nil {
		return
	}
	unbindServerInboundRegistry(serverID, e.inboundRegistry)
	e.inboundRegistry.MarkServerDeleted(serverID)
}

// defaultSafeConnectorCreator 在拨号前再次确保 Transport.ProxyURL 和 DNSServer 为空，
// 彻底阻断 frp v0.72.1 ClientCommonConfig.Complete() 读取 os.Getenv("http_proxy") 回退到代理的风险。
func defaultSafeConnectorCreator(ctx context.Context, cfg *v1.ClientCommonConfig) client.Connector {
	sanitized := *cfg
	sanitized.Transport.ProxyURL = ""
	sanitized.DNSServer = ""
	return client.NewConnector(ctx, &sanitized)
}

func (e *Engine) ensureLogSink(serverID, levelStr string, maxDays int, secrets []string) {
	e.sinkMu.Lock()
	if e.logSink == nil {
		e.logSink = newEngineLogSink(SharedLogPath(e.dataDir), levelStr, maxDays)
		logRouter.registerSink(e.logSink)
	} else {
		e.logSink.lowerThreshold(levelStr)
	}
	sink := e.logSink
	e.sinkMu.Unlock()
	logRouter.bindServer(serverID, sink, secrets)
}

func (e *Engine) logConfigSummary(serverID, msg string, proxyCount, visitorCount int) {
	summary, _ := Plain(map[string]any{
		"server_id":     serverID,
		"proxy_count":   proxyCount,
		"visitor_count": visitorCount,
	}, false)
	e.logger.Info(msg, "summary", summary)
}

// CleanupServerDir 安全删除指定服务器的落盘证书目录 <dataDir>/frpc/<serverID>（含 certs 与 plugin-certs）。
func (e *Engine) CleanupServerDir(serverID string) error {
	if e == nil {
		return nil
	}
	return RemoveServerDir(e.dataDir, serverID)
}

// CleanupOrphanServerDirs 清理 <dataDir>/frpc 下不在 validIDs 中的孤儿服务器证书目录。
func (e *Engine) CleanupOrphanServerDirs(validIDs map[string]struct{}) ([]string, error) {
	if e == nil {
		return nil, nil
	}
	return CleanupOrphanServerDirs(e.dataDir, validIDs)
}

// IsRunning 返回指定服务器当前是否处于运行或启动中。
func (e *Engine) IsRunning(serverID string) bool {
	e.mu.Lock()
	_, ok := e.instances[serverID]
	e.mu.Unlock()
	return ok
}

// BoundLocalIP 返回指定运行中服务器实际绑定的本地源 IP（未运行返回空串）。
func (e *Engine) BoundLocalIP(serverID string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if inst := e.instances[serverID]; inst != nil {
		return inst.boundLocalIP
	}
	return ""
}

// ProxyStatuses 查询指定运行中服务器的实时代理状态映射（key 为裸 proxy name）。
func (e *Engine) ProxyStatuses(serverID string) map[string]ProxyRuntimeState {
	e.mu.Lock()
	inst := e.instances[serverID]
	var svr *client.Service
	var monitored []ProxyIdentity
	if inst != nil {
		svr = inst.svr
		monitored = append([]ProxyIdentity(nil), inst.monitored...)
	}
	e.mu.Unlock()

	out := make(map[string]ProxyRuntimeState, len(monitored))
	if svr == nil {
		return out
	}
	exp := svr.StatusExporter()
	for _, p := range monitored {
		st := ProxyRuntimeState{ID: p.ID, Name: p.Name, Phase: "offline"}
		if status, exists := exp.GetProxyStatus(p.Name); exists {
			st.Phase = status.Phase
			st.Online = status.Phase == "running"
			st.LastError = sanitizeErrorText(status.Err)
		}
		out[p.Name] = st
	}
	return out
}

func sanitizeErrorText(msg string) string {
	s, ok := Redact(msg).(string)
	if ok {
		return s
	}
	return msg
}
