// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/modules/collector/gateway.collector.ts
package mihomo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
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
	// DefaultHubSnapshotFreshness 为复用 Hub WS 缓存快照的最大鲜度（M4b A1：5 秒）。
	DefaultHubSnapshotFreshness = 5 * time.Second
	// DefaultFallbackConnectionsTTL 为 HTTP 回退快照的每实例缓存时间（M4b A1：10 秒）。
	DefaultFallbackConnectionsTTL = 10 * time.Second
)

// ConnectionConfig 描述连接单个 mihomo 实例所需的运行时配置（明文 secret 仅在建连时按需解析）。
type ConnectionConfig struct {
	InstanceID       string
	ControllerURL    string
	Secret           string
	Enabled          bool
	SampleIntervalMS int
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
	NowFn             func() time.Time
}

type fallbackConnCacheEntry struct {
	snap      Snapshot
	fetchedAt time.Time
}

type fallbackConnCall struct {
	done chan struct{}
	snap Snapshot
	err  error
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
	nowFn             func() time.Time

	mu       sync.Mutex
	closed   bool
	nextSub  uint64
	runners  map[string]*instanceRunner
	statDrop map[string]*atomic.Int64
	statRec  map[string]*atomic.Int64

	fbMu       sync.Mutex
	fbCache    map[string]fallbackConnCacheEntry
	fbInflight map[string]*fallbackConnCall
	fbGen      map[string]uint64 // S3：每实例缓存代数，防止失效后旧飞行请求回写过时快照
}

type instanceRunner struct {
	hub        *Hub
	instanceID string
	dropped    *atomic.Int64
	reconnects *atomic.Int64

	cancel   context.CancelFunc
	done     chan struct{}
	reloadCh chan struct{}

	subMu sync.RWMutex
	subs  map[uint64]*Subscription

	stateMu       sync.RWMutex
	connected     bool
	lastMessageAt time.Time
	latestSnap    *Snapshot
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

	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Hub{
		client:            client,
		resolver:          opts.Resolver,
		logger:            logger,
		heartbeatInterval: hbInterval,
		heartbeatTimeout:  hbTimeout,
		reconnectBase:     recBase,
		reconnectMax:      recMax,
		nowFn:             nowFn,
		runners:           make(map[string]*instanceRunner),
		statDrop:          make(map[string]*atomic.Int64),
		statRec:           make(map[string]*atomic.Int64),
		fbCache:           make(map[string]fallbackConnCacheEntry),
		fbInflight:        make(map[string]*fallbackConnCall),
		fbGen:             make(map[string]uint64),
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

	dropCtr, recCtr := h.ensureCountersLocked(instanceID)

	runner, ok := h.runners[instanceID]
	if !ok {
		ctx, cancel := context.WithCancel(context.Background())
		runner = &instanceRunner{
			hub:        h,
			instanceID: instanceID,
			dropped:    dropCtr,
			reconnects: recCtr,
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
	h.InvalidateConnectionsCache(instanceID)
	h.mu.Lock()
	runner, ok := h.runners[instanceID]
	h.mu.Unlock()
	if !ok {
		return
	}
	runner.triggerReload()
}

// InvalidateConnectionsCache 清除指定实例的 HTTP 连接快照回退缓存并递增代数（S3），
// 防止失效前已在飞行中的旧 controller 请求完成后覆盖新缓存。
func (h *Hub) InvalidateConnectionsCache(instanceID string) {
	h.fbMu.Lock()
	h.fbGen[instanceID]++
	delete(h.fbCache, instanceID)
	delete(h.fbInflight, instanceID)
	h.fbMu.Unlock()
}

// GetConnectionsSnapshot 按 M4b A1 回退顺序获取实例连接快照：
//  1. Hub 中存在活跃 runner 且最新 WS 快照距今不超过 5 秒：直接复用（零额外请求）；
//  2. 否则（未开 collect_traffic、runner 重连中或快照已过旧）：通过 ReadOnlyClient 发一次 GET /connections，
//     每实例缓存 10 秒、并发请求合并（singleflight）、超时 5 秒、响应体上限 16 MiB。
func (h *Hub) GetConnectionsSnapshot(ctx context.Context, instanceID string) (*Snapshot, error) {
	return h.getConnectionsSnapshot(ctx, instanceID, DefaultHubSnapshotFreshness)
}

// GetConnectionsForDeleteCheck 获取用于 DELETE /connections/{id} 存在性校验的连接快照（A1：允许最多 10 秒过期）。
func (h *Hub) GetConnectionsForDeleteCheck(ctx context.Context, instanceID string) (*Snapshot, error) {
	return h.getConnectionsSnapshot(ctx, instanceID, DefaultFallbackConnectionsTTL)
}

func (h *Hub) getConnectionsSnapshot(ctx context.Context, instanceID string, runnerMaxAge time.Duration) (*Snapshot, error) {
	if strings.TrimSpace(instanceID) == "" {
		return nil, fmt.Errorf("%w: instance id is required", ErrInvalidInput)
	}
	now := h.nowFn()

	// 1. 优先复用 Hub 中已有 runner 的最新 WS 快照
	h.mu.Lock()
	runner := h.runners[instanceID]
	h.mu.Unlock()
	if runner != nil {
		runner.stateMu.RLock()
		snap := runner.latestSnap
		runner.stateMu.RUnlock()
		if snap != nil && now.Sub(snap.ReceivedAt) <= runnerMaxAge {
			cp := cloneSnapshot(*snap)
			return &cp, nil
		}
	}

	// 2. 回退 HTTP GET /connections（10 秒每实例缓存 + singleflight 并发合并）
	h.fbMu.Lock()
	if ent, ok := h.fbCache[instanceID]; ok && now.Sub(ent.fetchedAt) <= DefaultFallbackConnectionsTTL {
		cp := cloneSnapshot(ent.snap)
		h.fbMu.Unlock()
		return &cp, nil
	}
	if inflight, ok := h.fbInflight[instanceID]; ok {
		h.fbMu.Unlock()
		select {
		case <-inflight.done:
			if inflight.err != nil {
				return nil, inflight.err
			}
			cp := cloneSnapshot(inflight.snap)
			return &cp, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	startGen := h.fbGen[instanceID]
	call := &fallbackConnCall{done: make(chan struct{})}
	h.fbInflight[instanceID] = call
	h.fbMu.Unlock()

	go func() {
		defer close(call.done)
		// 使用与单个等待者解耦的 5s 超时上下文，防止首位调用者取消导致其余 singleflight 合并者全部失败。
		fetchCtx, cancel := context.WithTimeout(context.Background(), connectionsFallbackTimeout)
		defer cancel()

		var fetched Snapshot
		var fetchErr error
		if h.resolver == nil {
			fetchErr = errors.New("mihomo config resolver unavailable")
		} else if cfg, err := h.resolver.ResolveConnectionConfig(fetchCtx, instanceID); err != nil {
			fetchErr = err
		} else if cfg == nil || !cfg.Enabled {
			fetchErr = errors.New("mihomo instance is disabled")
		} else if data, err := h.client.GetConnections(fetchCtx, cfg.ControllerURL, cfg.Secret); err != nil {
			fetchErr = err
		} else {
			fetched = Snapshot{
				InstanceID: instanceID,
				ReceivedAt: h.nowFn(),
				Data:       data,
			}
		}

		call.snap = fetched
		call.err = fetchErr

		h.fbMu.Lock()
		if fetchErr == nil && h.fbGen[instanceID] == startGen {
			h.fbCache[instanceID] = fallbackConnCacheEntry{
				snap:      fetched,
				fetchedAt: fetched.ReceivedAt,
			}
		}
		if h.fbInflight[instanceID] == call {
			delete(h.fbInflight, instanceID)
		}
		h.fbMu.Unlock()
	}()

	select {
	case <-call.done:
		if call.err != nil {
			return nil, call.err
		}
		cp := cloneSnapshot(call.snap)
		return &cp, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func cloneSnapshot(s Snapshot) Snapshot {
	out := Snapshot{
		InstanceID: s.InstanceID,
		ReceivedAt: s.ReceivedAt,
	}
	if s.Data == nil {
		return out
	}
	d := *s.Data
	if len(s.Data.Connections) > 0 {
		d.Connections = make([]Connection, len(s.Data.Connections))
		for i, c := range s.Data.Connections {
			cp := c
			if len(c.Chains) > 0 {
				cp.Chains = append([]string(nil), c.Chains...)
			}
			d.Connections[i] = cp
		}
	}
	out.Data = &d
	return out
}

// DisconnectInstance 强制断开指定实例的所有订阅并清理其累计指标（供实例删除时调用）。
func (h *Hub) DisconnectInstance(instanceID string) {
	h.InvalidateConnectionsCache(instanceID)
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

func (h *Hub) ensureCountersLocked(instanceID string) (*atomic.Int64, *atomic.Int64) {
	dropCtr, ok := h.statDrop[instanceID]
	if !ok {
		dropCtr = &atomic.Int64{}
		h.statDrop[instanceID] = dropCtr
	}
	recCtr, ok := h.statRec[instanceID]
	if !ok {
		recCtr = &atomic.Int64{}
		h.statRec[instanceID] = recCtr
	}
	return dropCtr, recCtr
}

func (r *instanceRunner) incDropped() {
	if r.dropped != nil {
		r.dropped.Add(1)
	}
}

func (r *instanceRunner) incReconnect() {
	if r.reconnects != nil {
		r.reconnects.Add(1)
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
			r.incReconnect()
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
		r.incReconnect()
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
	conn, err := r.hub.client.DialConnectionsWithInterval(ctx, cfg.ControllerURL, cfg.Secret, NormalizeSampleIntervalMS(cfg.SampleIntervalMS))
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
		now := r.hub.nowFn()
		lastActivity.Store(time.Now().UnixNano())
		if msgType != websocket.MessageText && msgType != websocket.MessageBinary {
			continue
		}

		var data ConnectionsData
		if err := json.Unmarshal(payload, &data); err != nil {
			r.hub.logger.Warn("failed to parse mihomo /connections message", "instance_id", r.instanceID, "error", err)
			continue
		}

		snap := Snapshot{
			InstanceID: r.instanceID,
			ReceivedAt: now,
			Data:       &data,
		}

		r.stateMu.Lock()
		r.lastMessageAt = now.UTC()
		snapCopy := snap
		r.latestSnap = &snapCopy
		r.stateMu.Unlock()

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
			r.incDropped()
		}
	}
}
