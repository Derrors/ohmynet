// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/modules/collector/gateway.collector.ts
package mihomo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/coder/websocket"
)

const (
	// ErrorCodeSecretScopeMismatch 标识实例引用的密钥 kind 与 mihomo 不匹配（R2）。
	ErrorCodeSecretScopeMismatch = "secret_scope_mismatch"
	// ErrorCodeSecretResolveFailed 标识密钥解析或解密失败。
	ErrorCodeSecretResolveFailed = "secret_resolve_failed"
	// ErrorCodeConnectFailed 标识连接或订阅 mihomo controller 失败。
	ErrorCodeConnectFailed = "connect_failed"
	// ErrorCodeInstanceDisabled 标识实例已禁用。
	ErrorCodeInstanceDisabled = "instance_disabled"
)

const (
	// DefaultHeartbeatInterval 为 WS Ping 心跳周期（与 neko-master 一致：10 秒）。
	DefaultHeartbeatInterval = 10 * time.Second
	// DefaultHeartbeatTimeout 为 WS 静默断线判定超时（与 neko-master 一致：30 秒）。
	DefaultHeartbeatTimeout = 30 * time.Second
	// DefaultReconnectBase 为断线重连基础退避间隔（与 neko-master 一致：5 秒）。
	DefaultReconnectBase = 5 * time.Second
	// DefaultReconnectMax 为断线重连最大退避间隔（与 neko-master 一致：60 秒）。
	DefaultReconnectMax = 60 * time.Second
)

// ConnectionConfig 描述连接单个 mihomo 实例所需的运行时配置（明文 secret 仅在建连时按需解析）。
type ConnectionConfig struct {
	InstanceID    string
	ControllerURL string
	Secret        string
	Enabled       bool
}

// ConfigResolver 向 Hub 按需提供 mihomo 实例连接配置与凭据。
type ConfigResolver interface {
	ResolveConnectionConfig(ctx context.Context, instanceID string) (*ConnectionConfig, error)
}

// Subscription 表示对某个 mihomo 实例 /connections 快照流的单个消费者订阅。
// 每个订阅者拥有独立的 1-slot 最新快照缓冲：慢消费者会被最新快照覆盖并计数，绝不阻塞 WS 读取或其他订阅者。
type Subscription struct {
	hub        *Hub
	instanceID string
	id         uint64

	mu       sync.Mutex
	closed   bool
	ch       chan Snapshot
	dropped  atomic.Int64
	unsubOne sync.Once
}

// C 返回只读快照通道；取消订阅或 Hub 关闭时该通道会关闭。
func (s *Subscription) C() <-chan Snapshot {
	return s.ch
}

// Dropped 返回该订阅者因消费过慢而被新快照覆盖的累计次数。
func (s *Subscription) Dropped() int64 {
	return s.dropped.Load()
}

// Unsubscribe 退订该快照流；若这是该实例的最后一个订阅者，Hub 将立即断开底层 WS 连接。
func (s *Subscription) Unsubscribe() {
	s.unsubOne.Do(func() {
		s.hub.unsubscribe(s.instanceID, s.id)
		s.closeChan()
	})
}

func (s *Subscription) closeChan() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
}

func (s *Subscription) deliver(snap Snapshot) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	select {
	case s.ch <- snap:
		return false
	default:
	}

	var overwritten bool
	select {
	case <-s.ch:
		overwritten = true
		s.dropped.Add(1)
	default:
	}
	select {
	case s.ch <- snap:
	default:
	}
	return overwritten
}

// HubOptions 配置共享连接 Hub 的心跳与退避参数（便于测试调短时间）。
type HubOptions struct {
	Client            *ReadOnlyClient
	Resolver          ConfigResolver
	Logger            *slog.Logger
	HeartbeatInterval time.Duration
	HeartbeatTimeout  time.Duration
	ReconnectBase     time.Duration
	ReconnectMax      time.Duration
}

// Hub 为每个 MihomoInstance 维护最多一条 /connections WebSocket 订阅并扇出给多个消费者。
type Hub struct {
	client            *ReadOnlyClient
	resolver          ConfigResolver
	logger            *slog.Logger
	heartbeatInterval time.Duration
	heartbeatTimeout  time.Duration
	reconnectBase     time.Duration
	reconnectMax      time.Duration

	mu       sync.Mutex
	closed   bool
	nextSub  uint64
	runners  map[string]*instanceRunner
	statDrop map[string]*atomic.Int64
	statRec  map[string]*atomic.Int64
}

type instanceRunner struct {
	hub        *Hub
	instanceID string

	cancel   context.CancelFunc
	done     chan struct{}
	reloadCh chan struct{}

	subMu sync.RWMutex
	subs  map[uint64]*Subscription

	stateMu       sync.RWMutex
	connected     bool
	lastMessageAt time.Time
	lastError     string
	lastErrorCode string
	activeCancel  context.CancelFunc
}

// NewHub 创建 mihomo 共享订阅 Hub。
func NewHub(opts HubOptions) *Hub {
	client := opts.Client
	if client == nil {
		client = NewReadOnlyClient(nil)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	hbInterval := opts.HeartbeatInterval
	if hbInterval <= 0 {
		hbInterval = DefaultHeartbeatInterval
	}
	hbTimeout := opts.HeartbeatTimeout
	if hbTimeout <= 0 {
		hbTimeout = DefaultHeartbeatTimeout
	}
	recBase := opts.ReconnectBase
	if recBase <= 0 {
		recBase = DefaultReconnectBase
	}
	recMax := opts.ReconnectMax
	if recMax <= 0 {
		recMax = DefaultReconnectMax
	}

	return &Hub{
		client:            client,
		resolver:          opts.Resolver,
		logger:            logger,
		heartbeatInterval: hbInterval,
		heartbeatTimeout:  hbTimeout,
		reconnectBase:     recBase,
		reconnectMax:      recMax,
		runners:           make(map[string]*instanceRunner),
		statDrop:          make(map[string]*atomic.Int64),
		statRec:           make(map[string]*atomic.Int64),
	}
}

// Subscribe 订阅指定 mihomo 实例的 /connections 快照流。
// 首个订阅者会触发建立 WS 连接；后续订阅者共享同一条连接。
func (h *Hub) Subscribe(instanceID string) (*Subscription, error) {
	if instanceID == "" {
		return nil, fmt.Errorf("%w: instance id is required", ErrInvalidInput)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, errors.New("mihomo hub is closed")
	}

	h.nextSub++
	sub := &Subscription{
		hub:        h,
		instanceID: instanceID,
		id:         h.nextSub,
		ch:         make(chan Snapshot, 1),
	}

	h.ensureCountersLocked(instanceID)

	runner, ok := h.runners[instanceID]
	if !ok {
		ctx, cancel := context.WithCancel(context.Background())
		runner = &instanceRunner{
			hub:        h,
			instanceID: instanceID,
			cancel:     cancel,
			done:       make(chan struct{}),
			reloadCh:   make(chan struct{}, 1),
			subs:       make(map[uint64]*Subscription),
		}
		runner.subs[sub.id] = sub
		h.runners[instanceID] = runner
		go runner.run(ctx)
		return sub, nil
	}

	runner.subMu.Lock()
	runner.subs[sub.id] = sub
	runner.subMu.Unlock()
	return sub, nil
}

func (h *Hub) unsubscribe(instanceID string, subID uint64) {
	h.mu.Lock()
	runner, ok := h.runners[instanceID]
	if !ok {
		h.mu.Unlock()
		return
	}

	runner.subMu.Lock()
	delete(runner.subs, subID)
	remaining := len(runner.subs)
	runner.subMu.Unlock()

	if remaining > 0 {
		h.mu.Unlock()
		return
	}

	// 最后一个订阅者退订：立刻停止该实例的 WS 连接并等待退出。
	delete(h.runners, instanceID)
	h.mu.Unlock()

	runner.cancel()
	<-runner.done
}

// NotifyInstanceChanged 通知 Hub 某实例的配置（URL、secret、enabled）已发生变化，触发自动重连或断开。
func (h *Hub) NotifyInstanceChanged(instanceID string) {
	h.mu.Lock()
	runner, ok := h.runners[instanceID]
	h.mu.Unlock()
	if !ok {
		return
	}
	runner.triggerReload()
}

// DisconnectInstance 强制断开指定实例的所有订阅并清理其累计指标（供实例删除时调用）。
func (h *Hub) DisconnectInstance(instanceID string) {
	h.mu.Lock()
	runner, ok := h.runners[instanceID]
	delete(h.runners, instanceID)
	delete(h.statDrop, instanceID)
	delete(h.statRec, instanceID)
	h.mu.Unlock()

	if !ok {
		return
	}
	runner.cancel()
	<-runner.done

	runner.subMu.Lock()
	subs := make([]*Subscription, 0, len(runner.subs))
	for _, s := range runner.subs {
		subs = append(subs, s)
	}
	runner.subs = make(map[uint64]*Subscription)
	runner.subMu.Unlock()

	for _, s := range subs {
		s.closeChan()
	}
}

// Status 返回指定实例当前的 Hub 连接与覆盖丢弃统计。
func (h *Hub) Status(instanceID string) HubInstanceStatus {
	h.mu.Lock()
	runner := h.runners[instanceID]
	dropCtr := h.statDrop[instanceID]
	recCtr := h.statRec[instanceID]
	h.mu.Unlock()

	st := HubInstanceStatus{InstanceID: instanceID}
	if dropCtr != nil {
		st.DroppedSnapshots = dropCtr.Load()
	}
	if recCtr != nil {
		st.ReconnectCount = recCtr.Load()
	}
	if runner != nil {
		runner.subMu.RLock()
		st.SubscriberCount = len(runner.subs)
		runner.subMu.RUnlock()

		runner.stateMu.RLock()
		st.Connected = runner.connected
		st.LastMessageAt = runner.lastMessageAt
		st.LastError = runner.lastError
		st.LastErrorCode = runner.lastErrorCode
		runner.stateMu.RUnlock()
	}
	return st
}

// Close 优雅关闭 Hub 及其管理的全部 WS 连接。
func (h *Hub) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	runners := make([]*instanceRunner, 0, len(h.runners))
	for _, r := range h.runners {
		runners = append(runners, r)
	}
	h.runners = make(map[string]*instanceRunner)
	h.mu.Unlock()

	for _, r := range runners {
		r.cancel()
		<-r.done
		r.subMu.Lock()
		for _, s := range r.subs {
			s.closeChan()
		}
		r.subs = make(map[uint64]*Subscription)
		r.subMu.Unlock()
	}
}

func (h *Hub) ensureCountersLocked(instanceID string) {
	if _, ok := h.statDrop[instanceID]; !ok {
		h.statDrop[instanceID] = &atomic.Int64{}
	}
	if _, ok := h.statRec[instanceID]; !ok {
		h.statRec[instanceID] = &atomic.Int64{}
	}
}

func (h *Hub) incDropped(instanceID string) {
	h.mu.Lock()
	ctr := h.statDrop[instanceID]
	h.mu.Unlock()
	if ctr != nil {
		ctr.Add(1)
	}
}

func (h *Hub) incReconnect(instanceID string) {
	h.mu.Lock()
	ctr := h.statRec[instanceID]
	h.mu.Unlock()
	if ctr != nil {
		ctr.Add(1)
	}
}

func (r *instanceRunner) triggerReload() {
	select {
	case r.reloadCh <- struct{}{}:
	default:
	}
	r.stateMu.RLock()
	cancel := r.activeCancel
	r.stateMu.RUnlock()
	if cancel != nil {
		cancel()
	}
}

func (r *instanceRunner) setState(connected bool, errCode, lastErr string) {
	r.stateMu.Lock()
	r.connected = connected
	if lastErr != "" || connected {
		r.lastError = lastErr
		r.lastErrorCode = errCode
	}
	r.stateMu.Unlock()
}

func (r *instanceRunner) run(ctx context.Context) {
	defer close(r.done)

	attempt := 0
	for {
		if ctx.Err() != nil {
			r.setState(false, "", "")
			return
		}

		// 排空尚未处理的 reload 信号，避免旧事件引发多余重连。
		select {
		case <-r.reloadCh:
		default:
		}

		if r.hub.resolver == nil {
			r.setState(false, ErrorCodeConnectFailed, "mihomo config resolver unavailable")
			return
		}

		cfg, err := r.hub.resolver.ResolveConnectionConfig(ctx, r.instanceID)
		if err != nil {
			errCode := ErrorCodeSecretResolveFailed
			if errors.Is(err, secret.ErrScopeMismatch) {
				errCode = ErrorCodeSecretScopeMismatch
				r.hub.logger.Warn("mihomo instance secret kind mismatch; collection paused until secret kind is fixed",
					"instance_id", r.instanceID,
					"error", err,
				)
			}
			r.setState(false, errCode, err.Error())
			if !r.waitBackoffOrReload(ctx, &attempt) {
				return
			}
			continue
		}
		if cfg == nil || !cfg.Enabled {
			r.setState(false, ErrorCodeInstanceDisabled, "instance disabled")
			attempt = 0
			// 停用状态下等待配置变更或取消订阅，不忙等重连。
			select {
			case <-ctx.Done():
				return
			case <-r.reloadCh:
				continue
			}
		}

		sessCtx, sessCancel := context.WithCancel(ctx)
		r.stateMu.Lock()
		r.activeCancel = sessCancel
		r.stateMu.Unlock()

		connectedOnce, runErr := r.runSession(sessCtx, cfg)

		r.stateMu.Lock()
		r.activeCancel = nil
		r.stateMu.Unlock()
		sessCancel()

		if ctx.Err() != nil {
			r.setState(false, "", "")
			return
		}

		// 如果是配置热更新触发的断开，立即无退避重连新配置。
		select {
		case <-r.reloadCh:
			attempt = 0
			r.hub.incReconnect(r.instanceID)
			continue
		default:
		}

		if connectedOnce {
			attempt = 0
		}
		if runErr != nil {
			r.setState(false, ErrorCodeConnectFailed, runErr.Error())
		} else {
			r.setState(false, ErrorCodeConnectFailed, "websocket closed")
		}
		r.hub.incReconnect(r.instanceID)
		if !r.waitBackoffOrReload(ctx, &attempt) {
			return
		}
	}
}

func (r *instanceRunner) waitBackoffOrReload(ctx context.Context, attempt *int) bool {
	delay := CalculateBackoffDelay(*attempt, r.hub.reconnectBase, r.hub.reconnectMax, true)
	*attempt++
	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-r.reloadCh:
		*attempt = 0
		return true
	case <-timer.C:
		return true
	}
}

func (r *instanceRunner) runSession(ctx context.Context, cfg *ConnectionConfig) (bool, error) {
	conn, err := r.hub.client.DialConnections(ctx, cfg.ControllerURL, cfg.Secret)
	if err != nil {
		return false, err
	}

	r.setState(true, "", "")
	r.hub.logger.Info("mihomo /connections websocket connected", "instance_id", r.instanceID)

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	hbCtx, hbCancel := context.WithCancel(ctx)
	var hbWG sync.WaitGroup
	hbWG.Add(1)
	go func() {
		defer hbWG.Done()
		ticker := time.NewTicker(r.hub.heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				idle := time.Since(time.Unix(0, lastActivity.Load()))
				if idle > r.hub.heartbeatTimeout {
					r.hub.logger.Warn("mihomo /connections websocket silent timeout; terminating",
						"instance_id", r.instanceID,
						"idle_ms", idle.Milliseconds(),
						"timeout_ms", r.hub.heartbeatTimeout.Milliseconds(),
					)
					_ = conn.CloseNow()
					return
				}
				pingTimeout := r.hub.heartbeatInterval / 2
				if pingTimeout < 50*time.Millisecond {
					pingTimeout = 50 * time.Millisecond
				}
				if pingTimeout > 5*time.Second {
					pingTimeout = 5 * time.Second
				}
				pCtx, pCancel := context.WithTimeout(hbCtx, pingTimeout)
				err := conn.Ping(pCtx)
				pCancel()
				if err == nil {
					lastActivity.Store(time.Now().UnixNano())
				}
			}
		}
	}()
	defer func() {
		hbCancel()
		_ = conn.CloseNow()
		hbWG.Wait()
	}()

	for {
		msgType, payload, err := conn.Read(ctx)
		if err != nil {
			return true, err
		}
		now := time.Now()
		lastActivity.Store(now.UnixNano())
		if msgType != websocket.MessageText && msgType != websocket.MessageBinary {
			continue
		}

		var data ConnectionsData
		if err := json.Unmarshal(payload, &data); err != nil {
			r.hub.logger.Warn("failed to parse mihomo /connections message", "instance_id", r.instanceID, "error", err)
			continue
		}

		r.stateMu.Lock()
		r.lastMessageAt = now.UTC()
		r.stateMu.Unlock()

		snap := Snapshot{
			InstanceID: r.instanceID,
			ReceivedAt: now,
			Data:       &data,
		}
		r.fanOut(snap)
	}
}

func (r *instanceRunner) fanOut(snap Snapshot) {
	r.subMu.RLock()
	subs := make([]*Subscription, 0, len(r.subs))
	for _, s := range r.subs {
		subs = append(subs, s)
	}
	r.subMu.RUnlock()

	for _, s := range subs {
		if s.deliver(snap) {
			r.hub.incDropped(r.instanceID)
		}
	}
}
