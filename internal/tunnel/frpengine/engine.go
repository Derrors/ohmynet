// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/application/frpc/service.go
//   - internal/application/frpc/reconcile.go
package frpengine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatedier/frp/client"
	frpcsource "github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/util/xlog"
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
	// ObserverDrainTimeout 为 StopAll() 等待在途 observer 回调结束的上限（默认 5s，M4c R1）。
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
	// RestartMinInterval 为同一服务器连续自动重启之间的最小间隔（默认 2s）。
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

// DrainInboundStats 原子交换并取出自上次刷盘以来的全部非零 frpc 入站隧道增量（含兜底 unknown 桶，M7 D3/D4）。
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
// 彻底阻断 frp v0.71.1 ClientCommonConfig.Complete() 读取 os.Getenv("http_proxy") 回退到代理的风险。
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

// Start 启动指定服务器的 frpc 实例。若已在运行或启动中返回 ErrAlreadyRunning。
func (e *Engine) Start(serverID string) error {
	if !validEntityID.MatchString(serverID) {
		return errors.New("invalid server id")
	}
	inst := &instance{
		stopped: make(chan struct{}),
		stopCh:  make(chan struct{}),
	}
	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		return ErrLaunchCancelled
	}
	if _, exists := e.instances[serverID]; exists {
		e.mu.Unlock()
		return ErrAlreadyRunning
	}
	e.instances[serverID] = inst
	e.mu.Unlock()
	return e.startReserved(serverID, inst)
}

// StartSupervised 启动并持续监管指定服务器的 frpc 实例：
// 若配置加载/构建失败或运行中意外退出，按指数退避加抖动自动重试；
// 调用 Stop、CancelSupervision 或 StopAll 时立即终止监管，无 goroutine 泄漏。
func (e *Engine) StartSupervised(serverID string) error {
	if !validEntityID.MatchString(serverID) {
		return errors.New("invalid server id")
	}
	e.ensureSupervisor(serverID)
	return nil
}

// EnsureSupervised 为已启动或待启动的服务器挂载监管协程（幂等）。
func (e *Engine) EnsureSupervised(serverID string) {
	if !validEntityID.MatchString(serverID) {
		return
	}
	e.ensureSupervisor(serverID)
}

// IsSupervised 返回指定服务器当前是否挂载了后台重试监管协程。
func (e *Engine) IsSupervised(serverID string) bool {
	if !validEntityID.MatchString(serverID) {
		return false
	}
	e.mu.Lock()
	_, ok := e.supervisors[serverID]
	e.mu.Unlock()
	return ok
}

// ResetFailoverBackoff 重置指定服务器的多 IP 故障切换退避状态（用于登录成功、DNS 集合变化、配置更新或手动停机后）。
func (e *Engine) ResetFailoverBackoff(serverID string) {
	if e == nil || serverID == "" {
		return
	}
	e.failoverMu.Lock()
	delete(e.failoverStates, serverID)
	e.failoverMu.Unlock()
}

// WakeSupervisor 唤醒正处于退避等待中的监管协程并重置退避计数，使其立即重试最新配置；
// 无监管或实例已在运行中时返回 false（避免在 wakeCh 中滞留过期唤醒信号导致后续崩溃跳过首次退避）。
func (e *Engine) WakeSupervisor(serverID string) bool {
	if !validEntityID.MatchString(serverID) {
		return false
	}
	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		return false
	}
	entry := e.supervisors[serverID]
	_, running := e.instances[serverID]
	e.mu.Unlock()
	e.ResetFailoverBackoff(serverID)
	if entry == nil || running {
		return false
	}
	select {
	case entry.wakeCh <- struct{}{}:
	default:
	}
	return true
}

// CancelSupervision 立即终止指定服务器的重试监管并等待监管协程退出（不影响当前已在运行的 frpc）。
func (e *Engine) CancelSupervision(serverID string) {
	if !validEntityID.MatchString(serverID) {
		return
	}
	e.mu.Lock()
	entry := e.supervisors[serverID]
	if entry != nil {
		delete(e.supervisors, serverID)
	}
	e.mu.Unlock()
	if entry != nil {
		entry.cancel()
		<-entry.done
	}
}

func (e *Engine) ensureSupervisor(serverID string) {
	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		return
	}
	if _, exists := e.supervisors[serverID]; exists {
		e.mu.Unlock()
		return
	}
	supCtx, supCancel := context.WithCancel(e.ctx)
	entry := &supervisorEntry{
		cancel: supCancel,
		done:   make(chan struct{}),
		wakeCh: make(chan struct{}, 1),
	}
	initialInst := e.instances[serverID]
	e.supervisors[serverID] = entry
	e.superWG.Add(1)
	e.mu.Unlock()

	go e.superviseServer(supCtx, serverID, entry, initialInst)
}

// startForSupervisor 在同一把 e.mu 锁下原子校验监管条目的归属与上下文有效性后再占位插入实例，
// 防止与 Stop/CancelSupervision 交错导致已停止的 frpc 被意外复活。
func (e *Engine) startForSupervisor(serverID string, entry *supervisorEntry, supCtx context.Context) error {
	inst := &instance{
		stopped: make(chan struct{}),
		stopCh:  make(chan struct{}),
	}
	e.mu.Lock()
	if e.closing || supCtx.Err() != nil || e.supervisors[serverID] != entry {
		e.mu.Unlock()
		return ErrLaunchCancelled
	}
	if _, exists := e.instances[serverID]; exists {
		e.mu.Unlock()
		return ErrAlreadyRunning
	}
	e.instances[serverID] = inst
	e.mu.Unlock()
	return e.startReserved(serverID, inst)
}

func (e *Engine) superviseServer(supCtx context.Context, serverID string, entry *supervisorEntry, initialInst *instance) {
	defer func() {
		entry.cancel()
		e.mu.Lock()
		if e.supervisors[serverID] == entry {
			delete(e.supervisors, serverID)
		}
		e.mu.Unlock()
		close(entry.done)
		e.superWG.Done()
	}()

	attempt := 0
	for {
		if supCtx.Err() != nil {
			return
		}

		e.mu.Lock()
		if e.closing || supCtx.Err() != nil || e.supervisors[serverID] != entry {
			e.mu.Unlock()
			return
		}
		inst := initialInst
		initialInst = nil
		if inst == nil {
			inst = e.instances[serverID]
		}
		e.mu.Unlock()

		if inst != nil {
			// 实例已在运行中，清空可能遗留的过期唤醒信号，确保若实例随后异常退出仍按正常退避重试。
			select {
			case <-entry.wakeCh:
			default:
			}
			select {
			case <-inst.stopped:
			case <-supCtx.Done():
				return
			}
			if inst.everLoggedIn.Load() {
				attempt = 0
			}
			if supCtx.Err() != nil {
				return
			}
			// 若实例是通过内部重启切换到下一代实例，则直接继续跟踪新实例，不叠加额外退避。
			e.mu.Lock()
			nextInst := e.instances[serverID]
			closing := e.closing
			stillOwned := e.supervisors[serverID] == entry
			e.mu.Unlock()
			if closing || supCtx.Err() != nil || !stillOwned {
				return
			}
			if nextInst != nil {
				continue
			}
		} else {
			// 消费本次启动前已积压的唤醒信号，保留启动过程中新到达的配置变更唤醒。
			select {
			case <-entry.wakeCh:
				attempt = 0
			default:
			}
			err := e.startForSupervisor(serverID, entry, supCtx)
			if err == nil || errors.Is(err, ErrAlreadyRunning) {
				continue
			}
			if errors.Is(err, ErrLaunchCancelled) || errors.Is(err, ErrServerDeleted) || supCtx.Err() != nil {
				return
			}
			e.logger.Warn("supervised frpc launch failed; scheduling retry with backoff",
				"server_id", serverID,
				"attempt", attempt+1,
				"error", sanitizeErrorText(err.Error()),
			)
		}

		// 若启动失败期间收到配置变更唤醒，立即重置退避并重新尝试。
		select {
		case <-entry.wakeCh:
			attempt = 0
			continue
		default:
		}

		delay := computeRetryBackoff(attempt, e.retryInitialDelay, e.retryMaxDelay, e.retryJitter)
		attempt++
		timer := e.clock.NewTimer(delay)
		select {
		case <-timer.C():
		case <-entry.wakeCh:
			timer.Stop()
			attempt = 0
		case <-supCtx.Done():
			timer.Stop()
			return
		}
	}
}

func computeRetryBackoff(attempt int, initial, max time.Duration, jitter float64) time.Duration {
	if initial <= 0 {
		initial = defaultRetryInitialDelay
	}
	if max < initial {
		max = initial
	}
	delay := initial
	for i := 0; i < attempt && delay < max; i++ {
		if delay > max/2 {
			delay = max
			break
		}
		delay *= 2
	}
	if delay > max {
		delay = max
	}
	if jitter > 0 {
		// 对称抖动：delay * [1-jitter, 1+jitter]，结果限制在 [1ms, max]。
		factor := 1.0 + (rand.Float64()*2.0-1.0)*jitter
		jittered := time.Duration(float64(delay) * factor)
		if jittered < time.Millisecond {
			jittered = time.Millisecond
		}
		if jittered > max {
			jittered = max
		}
		delay = jittered
	}
	return delay
}

// invokeObserver 在不持有任何内部锁的前提下安全调用 observer 回调，并在 Engine 关闭后拒绝新的回调启动（M4c R1）。
// 每次已开始的回调都通过 observerWG 跟踪，供 StopAll() 在返回前等待结束（上限 observerDrainTimeout）。
func (e *Engine) invokeObserver(serverID string, fn func(Observer)) {
	if e.observer == nil || fn == nil {
		return
	}
	e.obsMu.Lock()
	if e.observerClosed {
		e.obsMu.Unlock()
		return
	}
	e.observerWG.Add(1)
	e.observerInFlight[serverID]++
	e.obsMu.Unlock()

	defer func() {
		e.obsMu.Lock()
		if e.observerInFlight[serverID] <= 1 {
			delete(e.observerInFlight, serverID)
		} else {
			e.observerInFlight[serverID]--
		}
		e.obsMu.Unlock()
		e.observerWG.Done()
	}()

	fn(e.observer)
}

func (e *Engine) startReserved(serverID string, inst *instance) error {
	e.mu.Lock()
	if inst.stopRequested || e.closing {
		if e.instances[serverID] == inst {
			delete(e.instances, serverID)
		}
		close(inst.stopped)
		e.mu.Unlock()
		return ErrLaunchCancelled
	}
	loadCtx, loadCancel := context.WithCancel(e.ctx)
	inst.buildStarted = true
	inst.loadCancel = loadCancel
	e.mu.Unlock()
	defer loadCancel()

	e.invokeObserver(serverID, func(obs Observer) {
		obs.OnServerState(serverID, ServerStateStarting, "", "")
	})

	svr, bundle, certFiles, err := e.buildService(loadCtx, serverID)
	if err != nil {
		e.mu.Lock()
		if inst.restartPending && !inst.stopRequested && !e.closing {
			inst.restartPending = false
			inst.restartRequested = true
		}
		e.mu.Unlock()
		e.destroying(serverID, inst, err)
		return err
	}

	ctx, cancel := context.WithCancel(xlog.NewContext(e.ctx, newServerLogger(serverID)))
	e.mu.Lock()
	if inst.stopRequested || e.closing {
		e.mu.Unlock()
		cancel()
		svr.Close()
		e.destroying(serverID, inst, nil)
		return ErrLaunchCancelled
	}
	if inst.restartPending {
		inst.restartPending = false
		inst.restartRequested = true
		e.mu.Unlock()
		cancel()
		svr.Close()
		e.destroying(serverID, inst, nil)
		return nil
	}
	inst.svr = svr
	inst.common = bundle.Common
	inst.boundLocalIP = bundle.BoundLocalIP
	inst.cancel = cancel
	inst.sourceHash = bundle.CommonHash
	inst.certFiles = certFiles
	inst.monitored = append([]ProxyIdentity(nil), bundle.MonitoredProxy...)
	inst.graceful = bundle.Common.Transport.Protocol == "kcp" || bundle.Common.Transport.Protocol == "quic"
	needReconcile := inst.reloadPending
	inst.reloadPending = false
	e.mu.Unlock()

	// 保持 starting 状态并写入已选定的出站源 IP；直到真实控制会话登录成功后才转为 running。
	e.invokeObserver(serverID, func(obs Observer) {
		obs.OnServerState(serverID, ServerStateStarting, bundle.BoundLocalIP, "")
	})

	// 仅当 buildService 期间实际收到过热加载请求时，才立即补跑一次 Reconcile，避免正常启动触发重复 DNS 解析。
	if needReconcile {
		if err := e.Reconcile(serverID); err != nil {
			cancel()
			svr.Close()
			e.destroying(serverID, inst, err)
			return err
		}
	}

	done := make(chan error, 1)
	go func() { done <- svr.Run(ctx) }()
	go e.monitorServiceStatus(serverID, inst, ctx, done)
	return nil
}

func (e *Engine) buildService(loadCtx context.Context, serverID string) (*client.Service, *RuntimeBundle, map[string]bool, error) {
	bundle, err := e.loader(loadCtx, serverID)
	if err != nil {
		return nil, nil, nil, err
	}
	if bundle == nil || bundle.Common == nil {
		return nil, nil, nil, fmt.Errorf("%w: loader returned empty common config", ErrInvalidConfig)
	}
	if bundle.CommonHash == ([32]byte{}) {
		bundle.CommonHash = CommonConfigHash(bundle.Common)
	}

	// 落盘前按 serverID 绑定日志路由器与凭据脱敏集合
	e.ensureLogSink(serverID, bundle.Common.Log.Level, int(bundle.Common.Log.MaxDays), bundle.SecretSentinels)

	if err := materializeCommonCerts(e.dataDir, serverID, bundle.Common); err != nil {
		return nil, nil, nil, err
	}
	if err := writePluginCerts(e.dataDir, serverID, bundle.Proxies); err != nil {
		return nil, nil, nil, err
	}

	e.logConfigSummary(serverID, "FRP configuration prepared", len(bundle.Proxies), len(bundle.Visitors))

	// Complete 后强制清零 ProxyURL 与 DNSServer（防 os.Getenv("http_proxy") 污染）
	if err := bundle.Common.Complete(); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	bundle.Common.Transport.ProxyURL = ""
	bundle.Common.DNSServer = ""

	bindServerInboundRegistry(serverID, e.inboundRegistry)
	proxyCfgs := annotateProxyConfigsForInbound(serverID, bundle.Proxies)

	configSrc := frpcsource.NewConfigSource()
	if err := configSrc.ReplaceAll(proxyCfgs, bundle.Visitors); err != nil {
		return nil, nil, nil, err
	}
	svr, err := client.NewService(client.ServiceOptions{
		Common:                 bundle.Common,
		ConfigSourceAggregator: frpcsource.NewAggregator(configSrc),
		ConnectorCreator:       e.wrapSessionConnector(serverID, bundle.BoundLocalIP),
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return svr, bundle, pluginCertFileNames(bundle.Proxies), nil
}

func (e *Engine) isSessionLive(serverID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	inst := e.instances[serverID]
	return !e.closing && inst != nil && !inst.stopRequested && !inst.restartRequested && !inst.exiting
}

func (e *Engine) reportSessionEstablished(serverID, boundLocalIP string) {
	e.mu.Lock()
	if inst := e.instances[serverID]; inst != nil {
		inst.everLoggedIn.Store(true)
		inst.consecutiveFailures = 0
	}
	e.mu.Unlock()
	e.ResetFailoverBackoff(serverID)

	e.invokeObserver(serverID, func(obs Observer) {
		obs.OnServerState(serverID, ServerStateRunning, boundLocalIP, "")
	})
}

func (e *Engine) reportSessionFailure(serverID, boundLocalIP string, err error, countForFailover bool) {
	if err == nil {
		return
	}
	msg := sanitizeErrorText(err.Error())
	e.invokeObserver(serverID, func(obs Observer) {
		obs.OnServerState(serverID, ServerStateError, boundLocalIP, msg)
	})
	if countForFailover {
		e.recordConnectFailure(serverID)
	}
}

func (e *Engine) recordConnectFailure(serverID string) {
	if e.onConnectFailover == nil || e.connectFailoverThreshold <= 0 {
		return
	}
	e.mu.Lock()
	inst := e.instances[serverID]
	if e.closing || inst == nil || inst.stopRequested || inst.restartRequested || inst.exiting {
		e.mu.Unlock()
		return
	}
	inst.consecutiveFailures++
	reached := inst.consecutiveFailures >= e.connectFailoverThreshold
	e.mu.Unlock()

	if reached {
		e.triggerConnectFailover(serverID)
	}
}

func (e *Engine) triggerConnectFailover(serverID string) {
	now := e.clock.Now()
	e.failoverMu.Lock()
	if e.failoverInFlight[serverID] {
		e.failoverMu.Unlock()
		return
	}
	st := e.failoverStates[serverID]
	if st != nil && now.Before(st.nextAllowedAt) {
		// 处于故障切换指数退避窗口内：保持当前 frpc 使用其自身退避，不触发高频重启风暴。
		e.failoverMu.Unlock()
		return
	}
	if st == nil {
		st = &failoverBackoffState{}
		e.failoverStates[serverID] = st
	}
	st.rotations++
	delay := computeRetryBackoff(st.rotations, e.retryInitialDelay, e.retryMaxDelay, e.retryJitter)
	st.nextAllowedAt = now.Add(delay)
	e.failoverInFlight[serverID] = true
	e.failoverMu.Unlock()

	e.mu.Lock()
	if inst := e.instances[serverID]; inst != nil {
		inst.consecutiveFailures = 0
	}
	e.mu.Unlock()

	e.obsMu.Lock()
	if e.observerClosed {
		e.obsMu.Unlock()
		e.failoverMu.Lock()
		delete(e.failoverInFlight, serverID)
		e.failoverMu.Unlock()
		return
	}
	e.observerWG.Add(1)
	e.observerInFlight[serverID]++
	e.obsMu.Unlock()

	go func() {
		defer func() {
			e.obsMu.Lock()
			if e.observerInFlight[serverID] <= 1 {
				delete(e.observerInFlight, serverID)
			} else {
				e.observerInFlight[serverID]--
			}
			e.obsMu.Unlock()
			e.observerWG.Done()
			e.failoverMu.Lock()
			delete(e.failoverInFlight, serverID)
			e.failoverMu.Unlock()
		}()
		e.onConnectFailover(e.ctx, serverID)
	}()
}

func (e *Engine) markMonitoredProxiesClosed(serverID string) {
	e.mu.Lock()
	var monitored []ProxyIdentity
	if inst := e.instances[serverID]; inst != nil {
		monitored = append([]ProxyIdentity(nil), inst.monitored...)
	}
	e.mu.Unlock()
	if len(monitored) == 0 {
		return
	}
	offline := make([]ProxyRuntimeState, 0, len(monitored))
	for _, p := range monitored {
		offline = append(offline, ProxyRuntimeState{ID: p.ID, Name: p.Name, Online: false, Phase: "closed"})
	}
	e.invokeObserver(serverID, func(obs Observer) {
		obs.OnProxiesObserved(serverID, offline)
	})
}

func (e *Engine) wrapSessionConnector(serverID, boundLocalIP string) func(context.Context, *v1.ClientCommonConfig) client.Connector {
	var attempts atomic.Int64
	return func(ctx context.Context, cfg *v1.ClientCommonConfig) client.Connector {
		if attempts.Add(1) > 1 && e.onBeforeReconnect != nil && e.isSessionLive(serverID) {
			e.triggerReconnectRefresh(ctx, serverID)
		}
		wireProto := ""
		if cfg != nil {
			wireProto = cfg.Transport.WireProtocol
		}
		return newObservedConnector(ctx, wireProto, e.connectorCreator(ctx, cfg), e, serverID, boundLocalIP)
	}
}

// triggerReconnectRefresh 按 server 去重并限流（默认 >= 1 分钟）地并行触发重连 DNS 刷新。
func (e *Engine) triggerReconnectRefresh(ctx context.Context, serverID string) {
	now := e.clock.Now()
	e.reconnectMu.Lock()
	if e.reconnectInFlight[serverID] {
		e.reconnectMu.Unlock()
		return
	}
	if last, ok := e.reconnectLastAt[serverID]; ok && now.Sub(last) < e.reconnectRefreshMinInterval {
		e.reconnectMu.Unlock()
		return
	}
	e.reconnectInFlight[serverID] = true
	e.reconnectLastAt[serverID] = now
	e.reconnectMu.Unlock()

	e.obsMu.Lock()
	if e.observerClosed {
		e.obsMu.Unlock()
		e.reconnectMu.Lock()
		delete(e.reconnectInFlight, serverID)
		e.reconnectMu.Unlock()
		return
	}
	e.observerWG.Add(1)
	e.observerInFlight[serverID]++
	e.obsMu.Unlock()

	go func() {
		defer func() {
			e.obsMu.Lock()
			if e.observerInFlight[serverID] <= 1 {
				delete(e.observerInFlight, serverID)
			} else {
				e.observerInFlight[serverID]--
			}
			e.obsMu.Unlock()
			e.observerWG.Done()
			e.reconnectMu.Lock()
			delete(e.reconnectInFlight, serverID)
			e.reconnectMu.Unlock()
		}()
		e.onBeforeReconnect(ctx, serverID)
	}()
}

// RequestReload 调度 300ms 合并热加载，将批量编辑合并为一次 Reconcile。
func (e *Engine) RequestReload(serverID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	inst := e.instances[serverID]
	if e.closing || inst == nil || inst.stopRequested || inst.exiting {
		return
	}
	if t := e.reloadTimers[serverID]; t != nil {
		t.Stop()
	}
	var timer *time.Timer
	timer = time.AfterFunc(e.reloadDelay, func() {
		e.obsMu.Lock()
		if e.observerClosed {
			e.obsMu.Unlock()
			return
		}
		e.observerWG.Add(1)
		e.observerInFlight[serverID]++
		e.obsMu.Unlock()
		defer func() {
			e.obsMu.Lock()
			if e.observerInFlight[serverID] <= 1 {
				delete(e.observerInFlight, serverID)
			} else {
				e.observerInFlight[serverID]--
			}
			e.obsMu.Unlock()
			e.observerWG.Done()
		}()

		e.mu.Lock()
		if e.reloadTimers[serverID] != timer || e.instances[serverID] != inst || e.closing {
			e.mu.Unlock()
			return
		}
		delete(e.reloadTimers, serverID)
		e.mu.Unlock()
		if err := e.Reconcile(serverID); err != nil {
			// 绝不记录完整配置或可能携带凭据的底层错误原文
			e.logger.Error("Failed to apply frpc configuration; restart required", "server_id", serverID)
		}
	})
	e.reloadTimers[serverID] = timer
}

// Reconcile 对正在运行的 frpc 实例应用最新配置：
//   - 若公共配置（含解析 IP、绑定源 IP、TLS、token）变化，则触发安全重启（手动停止永远优先）；
//   - 若仅代理/访问者变化，则调用 UpdateConfigSource 热加载，不中断其他已有代理连接。
func (e *Engine) Reconcile(serverID string) error {
	e.mu.Lock()
	inst := e.instances[serverID]
	e.mu.Unlock()
	if inst == nil {
		return nil
	}

	inst.reloadMu.Lock()
	defer inst.reloadMu.Unlock()

	e.mu.Lock()
	if e.instances[serverID] != inst || e.closing || inst.stopRequested || inst.exiting {
		e.mu.Unlock()
		return nil
	}
	if inst.svr == nil {
		// 仅在已开始调用 loader 时记录待补跑标记，避免覆盖尚未拉取最新配置的延迟重启等待窗口。
		if inst.buildStarted {
			inst.reloadPending = true
		}
		e.mu.Unlock()
		return nil
	}
	svr, common := inst.svr, inst.common
	e.mu.Unlock()

	bundle, err := e.loader(e.ctx, serverID)
	if err != nil {
		e.requestRestart(serverID, inst)
		return fmt.Errorf("reload server config failed: %w", err)
	}
	if bundle == nil || bundle.Common == nil {
		e.requestRestart(serverID, inst)
		return fmt.Errorf("%w: empty common config on reload", ErrInvalidConfig)
	}
	if bundle.CommonHash == ([32]byte{}) {
		bundle.CommonHash = CommonConfigHash(bundle.Common)
	}
	e.ensureLogSink(serverID, bundle.Common.Log.Level, int(bundle.Common.Log.MaxDays), bundle.SecretSentinels)

	if bundle.CommonHash != inst.sourceHash {
		e.requestRestart(serverID, inst)
		return nil
	}

	if err := writePluginCerts(e.dataDir, serverID, bundle.Proxies); err != nil {
		return err
	}
	files := pluginCertFileNames(bundle.Proxies)

	bindServerInboundRegistry(serverID, e.inboundRegistry)
	proxyCfgs := annotateProxyConfigsForInbound(serverID, bundle.Proxies)

	updateErr := svr.UpdateConfigSource(common, proxyCfgs, bundle.Visitors)
	if pruneErr := prunePluginCerts(e.dataDir, serverID, files, inst.certFiles); pruneErr != nil {
		e.logger.Warn("Could not prune old plugin certificates", "server_id", serverID)
	}
	if updateErr != nil {
		return updateErr
	}
	inst.certFiles = files

	e.mu.Lock()
	inst.monitored = append([]ProxyIdentity(nil), bundle.MonitoredProxy...)
	if e.reconcileCounts == nil {
		e.reconcileCounts = make(map[string]int64)
	}
	e.reconcileCounts[serverID]++
	e.mu.Unlock()

	e.logConfigSummary(serverID, "FRP configuration applied", len(proxyCfgs), len(bundle.Visitors))
	return nil
}

// ReconcileCount 返回指定服务器累计完成热加载（UpdateConfigSource）的次数。
func (e *Engine) ReconcileCount(serverID string) int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.reconcileCounts[serverID]
}

// RequestRestart 主动请求正在运行的某路 frpc 重启（例如 10 分钟定时重解析发现 IP 变化时触发）。
// 若当前未在运行则返回 false。
func (e *Engine) RequestRestart(serverID string) bool {
	e.mu.Lock()
	inst := e.instances[serverID]
	e.mu.Unlock()
	if inst == nil {
		return false
	}
	e.requestRestart(serverID, inst)
	return true
}

func (e *Engine) requestRestart(serverID string, inst *instance) {
	e.mu.Lock()
	if e.instances[serverID] != inst || e.closing || inst.stopRequested || inst.exiting {
		e.mu.Unlock()
		return
	}
	if inst.cancel == nil {
		// 尚在最小重启间隔等待窗口或配置构建阶段：
		//   - 未开始拉取配置时等待窗口结束后会自动读取最新配置，无需置位 restartRequested；
		//   - 已开始拉取配置时可能读到了旧快照，登记 restartPending，待发布后立即补一次重启。
		if inst.buildStarted {
			inst.restartPending = true
		}
		e.mu.Unlock()
		return
	}
	inst.restartRequested = true
	cancel := inst.cancel
	e.mu.Unlock()
	e.logger.Info("Common configuration changed; restarting frpc", "server_id", serverID)
	cancel()
}

func (e *Engine) monitorServiceStatus(serverID string, inst *instance, ctx context.Context, done <-chan error) {
	var exitErr error
	defer func() {
		e.destroying(serverID, inst, exitErr)
	}()

	stableTimer := time.NewTimer(e.startupStableWindow)
	defer stableTimer.Stop()
	select {
	case err := <-done:
		exitErr = err
		e.logger.Error("frpc exited during startup", "server_id", serverID)
		if ctx.Err() == nil {
			e.invokeObserver(serverID, func(obs Observer) {
				obs.OnUnexpectedExit(serverID, err)
			})
		}
		return
	case <-ctx.Done():
		<-done
		e.invokeObserver(serverID, func(obs Observer) {
			obs.OnStopped(serverID)
		})
		return
	case <-stableTimer.C:
		e.logger.Info("frpc is running", "server_id", serverID)
	}

	proxyDone := make(chan struct{})
	go func() {
		defer close(proxyDone)
		e.monitorProxyStatus(serverID, inst, ctx)
	}()
	defer func() {
		inst.cancel()
		<-proxyDone
	}()

	select {
	case err := <-done:
		exitErr = err
		if err != nil {
			e.logger.Error("frpc exited with error", "server_id", serverID)
		} else {
			e.logger.Info("frpc exited normally", "server_id", serverID)
		}
		if ctx.Err() == nil {
			e.invokeObserver(serverID, func(obs Observer) {
				obs.OnUnexpectedExit(serverID, err)
			})
		}
	case <-ctx.Done():
		<-done
		e.invokeObserver(serverID, func(obs Observer) {
			obs.OnStopped(serverID)
		})
	}
}

func (e *Engine) monitorProxyStatus(serverID string, inst *instance, ctx context.Context) {
	exporter := inst.svr.StatusExporter()
	reportOnce := func() {
		e.mu.Lock()
		monitored := append([]ProxyIdentity(nil), inst.monitored...)
		e.mu.Unlock()

		states := make([]ProxyRuntimeState, 0, len(monitored))
		for _, p := range monitored {
			st := ProxyRuntimeState{
				ID:    p.ID,
				Name:  p.Name,
				Phase: "offline",
			}
			if status, exists := exporter.GetProxyStatus(p.Name); exists {
				st.Phase = status.Phase
				st.Online = status.Phase == "running"
				st.LastError = sanitizeErrorText(status.Err)
			}
			states = append(states, st)
		}
		if ctx.Err() == nil {
			e.invokeObserver(serverID, func(obs Observer) {
				obs.OnProxiesObserved(serverID, states)
			})
		}
	}

	reportOnce()
	ticker := time.NewTicker(e.proxyCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reportOnce()
		}
	}
}

func (e *Engine) destroying(serverID string, inst *instance, exitErr error) {
	inst.reloadMu.Lock()
	e.mu.Lock()
	current := e.instances[serverID] == inst
	inst.exiting = true
	stopReq := inst.stopRequested
	restartReq := inst.restartRequested
	closing := e.closing
	e.mu.Unlock()
	inst.reloadMu.Unlock()

	// 在持有 slot 期间、释放所有锁的情况下通知上层写回 stopped/offline 状态，避免回调死锁或竞态覆盖新实例（podux 回归不变量）。
	if current {
		state := ServerStateStopped
		errMsg := ""
		if exitErr != nil && !stopReq && !closing && !restartReq {
			state = ServerStateError
			errMsg = sanitizeErrorText(exitErr.Error())
		}
		e.invokeObserver(serverID, func(obs Observer) {
			obs.OnServerState(serverID, state, "", errMsg)
		})
		e.mu.Lock()
		monitored := append([]ProxyIdentity(nil), inst.monitored...)
		e.mu.Unlock()
		if len(monitored) > 0 {
			offline := make([]ProxyRuntimeState, 0, len(monitored))
			for _, p := range monitored {
				offline = append(offline, ProxyRuntimeState{ID: p.ID, Name: p.Name, Online: false, Phase: "offline"})
			}
			e.invokeObserver(serverID, func(obs Observer) {
				obs.OnProxiesObserved(serverID, offline)
			})
		}
	}

	if inst.cancel != nil {
		inst.cancel()
	}

	e.mu.Lock()
	var next *instance
	var restartWait time.Duration
	if e.instances[serverID] == inst {
		if t := e.reloadTimers[serverID]; t != nil {
			t.Stop()
			delete(e.reloadTimers, serverID)
		}
		if inst.restartRequested && !inst.stopRequested && !e.closing {
			next = &instance{
				stopped: make(chan struct{}),
				stopCh:  make(chan struct{}),
			}
			e.instances[serverID] = next
			if e.restartMinInterval > 0 {
				now := e.clock.Now()
				if last, ok := e.lastRestartAt[serverID]; ok {
					if elapsed := now.Sub(last); elapsed < e.restartMinInterval {
						restartWait = e.restartMinInterval - elapsed
					}
				}
				e.lastRestartAt[serverID] = now.Add(restartWait)
			}
			e.restartWG.Add(1)
		} else {
			delete(e.instances, serverID)
		}
	}
	close(inst.stopped)
	e.mu.Unlock()

	if next != nil {
		go func() {
			defer e.restartWG.Done()
			if restartWait > 0 {
				timer := e.clock.NewTimer(restartWait)
				select {
				case <-timer.C():
				case <-next.stopCh:
					timer.Stop()
					e.abortPendingRestart(serverID, next)
					return
				case <-e.ctx.Done():
					timer.Stop()
					e.abortPendingRestart(serverID, next)
					return
				}
			}
			if err := e.startReserved(serverID, next); err != nil {
				e.logger.Error("frpc restart failed; server stopped", "server_id", serverID)
			}
		}()
	}
}

func (e *Engine) abortPendingRestart(serverID string, inst *instance) {
	e.mu.Lock()
	if e.instances[serverID] == inst {
		delete(e.instances, serverID)
	}
	close(inst.stopped)
	e.mu.Unlock()
}

// StopInstance 仅停止指定服务器当前运行中的 frpc 实例，不取消其后台监管协程。
func (e *Engine) StopInstance(serverID string) error {
	if !validEntityID.MatchString(serverID) {
		return errors.New("invalid server id")
	}
	e.mu.Lock()
	if t := e.reloadTimers[serverID]; t != nil {
		t.Stop()
		delete(e.reloadTimers, serverID)
	}
	inst, exists := e.instances[serverID]
	var cancel, loadCancel context.CancelFunc
	var svr *client.Service
	if exists {
		inst.stopRequested = true
		inst.restartRequested = false
		inst.restartPending = false
		inst.signalStop()
		cancel = inst.cancel
		loadCancel = inst.loadCancel
		svr = inst.svr
	}
	e.mu.Unlock()

	if !exists {
		return nil
	}
	if loadCancel != nil {
		loadCancel()
	}
	if svr != nil {
		svr.Close()
	}
	if cancel != nil {
		cancel()
	}

	timer := time.NewTimer(e.stopTimeout)
	defer timer.Stop()
	select {
	case <-inst.stopped:
		return nil
	case <-timer.C:
		return errors.New("timed out waiting for frpc instance to stop")
	}
}

// Stop 停止指定服务器的 frpc 实例及其监管协程并等待退出（最多 StopTimeout=10s）。手动停止永远覆盖待执行的自动重启与退避重试。
func (e *Engine) Stop(serverID string) error {
	if !validEntityID.MatchString(serverID) {
		return errors.New("invalid server id")
	}
	e.mu.Lock()
	if t := e.reloadTimers[serverID]; t != nil {
		t.Stop()
		delete(e.reloadTimers, serverID)
	}
	sup := e.supervisors[serverID]
	if sup != nil {
		delete(e.supervisors, serverID)
	}
	inst, exists := e.instances[serverID]
	var cancel, loadCancel context.CancelFunc
	var svr *client.Service
	if exists {
		inst.stopRequested = true
		inst.restartRequested = false
		inst.restartPending = false
		inst.signalStop()
		cancel = inst.cancel
		loadCancel = inst.loadCancel
		svr = inst.svr
	}
	e.mu.Unlock()
	e.ResetFailoverBackoff(serverID)

	if sup != nil {
		sup.cancel()
	}
	if loadCancel != nil {
		loadCancel()
	}
	if svr != nil {
		svr.Close()
	}
	if cancel != nil {
		cancel()
	}

	timer := time.NewTimer(e.stopTimeout)
	defer timer.Stop()

	if exists {
		select {
		case <-inst.stopped:
		case <-timer.C:
			return errors.New("timed out waiting for frpc to stop")
		}
	}
	if sup != nil {
		select {
		case <-sup.done:
		case <-timer.C:
			return errors.New("timed out waiting for frpc supervisor to stop")
		}
	}
	// 当服务器正处于监管退避等待（无活跃实例）时手动 Stop，同样上报 stopped 状态并清空旧错误，避免上层状态停留在 error。
	if !exists && sup != nil {
		e.mu.Lock()
		stillStopped := !e.closing && e.instances[serverID] == nil
		e.mu.Unlock()
		if stillStopped {
			e.invokeObserver(serverID, func(obs Observer) {
				obs.OnServerState(serverID, ServerStateStopped, "", "")
				obs.OnStopped(serverID)
			})
		}
	}
	return nil
}

// StopAll 优雅停止所有运行中的 frpc 实例与监管协程、等待在途 observer 回调结束（上限 5s）并释放日志句柄（最多 10s）。
// 一旦设置关闭标志，不再启动新的 observer 回调；返回后不会再有未超时的 observer 回调访问上层状态。
func (e *Engine) StopAll() {
	// 先禁止启动任何新的 observer/reconnect 回调，再关闭实例，确保与 observerWG.Wait() 零竞态。
	e.obsMu.Lock()
	e.observerClosed = true
	e.obsMu.Unlock()

	e.mu.Lock()
	e.closing = true
	for id, t := range e.reloadTimers {
		t.Stop()
		delete(e.reloadTimers, id)
	}
	supCancels := make([]context.CancelFunc, 0, len(e.supervisors))
	for id, sup := range e.supervisors {
		supCancels = append(supCancels, sup.cancel)
		delete(e.supervisors, id)
	}
	instances := make([]*instance, 0, len(e.instances))
	var closers []func()
	var loadCancels []context.CancelFunc
	for _, inst := range e.instances {
		inst.stopRequested = true
		inst.restartRequested = false
		inst.restartPending = false
		inst.signalStop()
		instances = append(instances, inst)
		if inst.loadCancel != nil {
			loadCancels = append(loadCancels, inst.loadCancel)
		}
		if svr := inst.svr; svr != nil {
			if inst.graceful {
				closers = append(closers, func() { svr.GracefulClose(500 * time.Millisecond) })
			} else {
				closers = append(closers, svr.Close)
			}
		}
	}
	e.mu.Unlock()

	for _, cancelFn := range supCancels {
		cancelFn()
	}
	for _, cancelFn := range loadCancels {
		cancelFn()
	}
	for _, closeFn := range closers {
		closeFn()
	}
	e.cancel()

	timer := time.NewTimer(e.stopTimeout)
	defer timer.Stop()
	timedOut := false
	for _, inst := range instances {
		select {
		case <-inst.stopped:
		case <-timer.C:
			timedOut = true
		}
		if timedOut {
			break
		}
	}

	// 等待所有受监管重试与延迟重启协程退出，避免 StopAll 返回后泄漏后台 goroutine。
	if !timedOut {
		bgDone := make(chan struct{})
		go func() {
			defer close(bgDone)
			e.superWG.Wait()
			e.restartWG.Wait()
		}()
		select {
		case <-bgDone:
		case <-timer.C:
			e.logger.Warn("frpengine StopAll timed out waiting for background supervisors",
				"timeout", e.stopTimeout.String(),
			)
		}
	}

	// 等待已经开始的 observer 回调结束，上限 observerDrainTimeout（默认 5s），超时记录仅含 server_id 的 warn 日志后返回。
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		e.observerWG.Wait()
	}()
	drainTimer := time.NewTimer(e.observerDrainTimeout)
	defer drainTimer.Stop()
	select {
	case <-drainDone:
	case <-drainTimer.C:
		e.obsMu.Lock()
		stuckIDs := make([]string, 0, len(e.observerInFlight))
		for sid := range e.observerInFlight {
			stuckIDs = append(stuckIDs, sid)
		}
		e.obsMu.Unlock()
		sort.Strings(stuckIDs)
		if len(stuckIDs) == 0 {
			e.logger.Warn("frpengine StopAll timed out waiting for observer callbacks",
				"timeout", e.observerDrainTimeout.String(),
			)
		} else {
			for _, sid := range stuckIDs {
				e.logger.Warn("frpengine StopAll timed out waiting for observer callback",
					"server_id", sid,
					"timeout", e.observerDrainTimeout.String(),
				)
			}
		}
	}

	e.sinkMu.Lock()
	sink := e.logSink
	e.logSink = nil
	e.sinkMu.Unlock()
	if sink != nil {
		logRouter.unregisterSink(sink)
	}
	unbindAllForInboundRegistry(e.inboundRegistry)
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
