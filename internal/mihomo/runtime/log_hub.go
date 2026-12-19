package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/coder/websocket"
)

const (
	// MaxLogBufferLines 为单实例内存环形日志缓冲的最大行数（不落库）。
	MaxLogBufferLines = 1000
	// DefaultLogIdleDisconnect 为最后一个订阅者离开后延迟断开上游 WS 的时间（60 秒）。
	DefaultLogIdleDisconnect = 60 * time.Second
	logSubChanSize           = 128
)

// LogEntry 表示单条经过 URL 脱敏的 mihomo 运行时日志。
type LogEntry struct {
	Seq     uint64 `json:"seq"`
	Time    string `json:"time"`
	Type    string `json:"type"`
	Payload string `json:"payload"`
}

// LogSubscription 表示单个浏览器消费者对实例实时日志的订阅。
type LogSubscription struct {
	hub        *LogHub
	instanceID string
	id         uint64
	minRank    int

	mu       sync.Mutex
	closed   bool
	ch       chan LogEntry
	unsubOne sync.Once
}

// C 返回只读日志通道。
func (s *LogSubscription) C() <-chan LogEntry { return s.ch }

// Unsubscribe 退订该日志流；若为最后一个订阅者，将在 IdleDisconnect（默认 60 秒）后自动断开上游 WS。
func (s *LogSubscription) Unsubscribe() {
	s.unsubOne.Do(func() {
		s.hub.unsubscribe(s.instanceID, s.id)
		s.closeChan()
	})
}

func (s *LogSubscription) closeChan() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
}

func (s *LogSubscription) deliver(entry LogEntry) {
	if logLevelRank(entry.Type) < s.minRank {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	select {
	case s.ch <- entry:
	default:
		// 慢消费者丢弃最旧一条再写入最新一条，绝不阻塞上游 WS 读取。
		select {
		case <-s.ch:
		default:
		}
		select {
		case s.ch <- entry:
		default:
		}
	}
}

// LogHubTimer 抽象可取消定时器（便于单测注入可控时钟验证 60 秒断连）。
type LogHubTimer interface {
	Stop() bool
}

// LogHubOptions 配置实时日志共享 Hub。
type LogHubOptions struct {
	Client            *Client
	Resolver          mihomo.ConfigResolver
	Logger            *slog.Logger
	RedactPayload     func(string) string
	IdleDisconnect    time.Duration
	MaxBufferLines    int
	HeartbeatInterval time.Duration
	HeartbeatTimeout  time.Duration
	ReconnectBase     time.Duration
	ReconnectMax      time.Duration
	NowFn             func() time.Time
	AfterFunc         func(d time.Duration, fn func()) LogHubTimer
}

// LogHub 为每个 mihomo 实例维护最多一条 /logs 上游 WS 连接（有订阅时才建连、无订阅 60s 后断开、内存最多 1000 行、入缓冲前脱敏 URL）。
type LogHub struct {
	client            *Client
	resolver          mihomo.ConfigResolver
	logger            *slog.Logger
	redactPayload     func(string) string
	idleDisconnect    time.Duration
	maxBufferLines    int
	heartbeatInterval time.Duration
	heartbeatTimeout  time.Duration
	reconnectBase     time.Duration
	reconnectMax      time.Duration
	nowFn             func() time.Time
	afterFunc         func(d time.Duration, fn func()) LogHubTimer

	mu       sync.Mutex
	closed   bool
	nextSub  uint64
	runners  map[string]*logInstanceRunner
	stopping map[string]chan struct{} // 按实例记录正在收尾的旧 runner 的 done 通道，供新 runner 在锁外串行交接

	// 以下钩子仅供同包单测用于确定性驱动并发通知与心跳节拍。
	afterResolveHook     func(instanceID string)
	heartbeatTickCh      <-chan time.Time
	heartbeatPingTimeout time.Duration
	onHeartbeatPing      func(err error)
}

type logInstanceRunner struct {
	hub        *LogHub
	instanceID string

	mu          sync.Mutex
	subs        map[uint64]*LogSubscription
	ring        []LogEntry
	ringHead    int
	ringCount   int
	nextSeq     uint64
	upstreamLv  string
	idleTimer   LogHubTimer
	idleGen     uint64
	cancel      context.CancelFunc
	prevDone    <-chan struct{} // 同实例前任 runner 的完成通道；锁外等其彻底退出后才允许本 runner 拨号
	done        chan struct{}
	reloadCh    chan struct{}
	reloadGen   uint64
	activeClean func()
	stopped     bool
}

// NewLogHub 创建 mihomo 实时日志共享 Hub。
func NewLogHub(opts LogHubOptions) *LogHub {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	redactFn := opts.RedactPayload
	if redactFn == nil {
		redactFn = redact.StringURLs
	}
	idle := opts.IdleDisconnect
	if idle <= 0 {
		idle = DefaultLogIdleDisconnect
	}
	maxBuf := opts.MaxBufferLines
	if maxBuf <= 0 {
		maxBuf = MaxLogBufferLines
	}
	hbInterval := opts.HeartbeatInterval
	if hbInterval <= 0 {
		hbInterval = mihomo.DefaultHeartbeatInterval
	}
	hbTimeout := opts.HeartbeatTimeout
	if hbTimeout <= 0 {
		hbTimeout = mihomo.DefaultHeartbeatTimeout
	}
	recBase := opts.ReconnectBase
	if recBase <= 0 {
		recBase = mihomo.DefaultReconnectBase
	}
	recMax := opts.ReconnectMax
	if recMax <= 0 {
		recMax = mihomo.DefaultReconnectMax
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	afterFn := opts.AfterFunc
	if afterFn == nil {
		afterFn = func(d time.Duration, fn func()) LogHubTimer {
			return time.AfterFunc(d, fn)
		}
	}
	return &LogHub{
		client:            opts.Client,
		resolver:          opts.Resolver,
		logger:            logger,
		redactPayload:     redactFn,
		idleDisconnect:    idle,
		maxBufferLines:    maxBuf,
		heartbeatInterval: hbInterval,
		heartbeatTimeout:  hbTimeout,
		reconnectBase:     recBase,
		reconnectMax:      recMax,
		nowFn:             nowFn,
		afterFunc:         afterFn,
		runners:           make(map[string]*logInstanceRunner),
		stopping:          make(map[string]chan struct{}),
	}
}

// Subscribe 订阅指定实例的脱敏实时日志，同时返回内存环形缓冲中符合该级别的历史日志快照。
func (h *LogHub) Subscribe(instanceID, level string) (*LogSubscription, []LogEntry, error) {
	if strings.TrimSpace(instanceID) == "" {
		return nil, nil, fmt.Errorf("%w: instance id is required", ErrInvalidParam)
	}
	cleanLv, err := ValidateLogLevel(level)
	if err != nil {
		return nil, nil, err
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, nil, errors.New("mihomo log hub is closed")
	}

	h.nextSub++
	sub := &LogSubscription{
		hub:        h,
		instanceID: instanceID,
		id:         h.nextSub,
		minRank:    logLevelRank(cleanLv),
		ch:         make(chan LogEntry, logSubChanSize),
	}

	runner, ok := h.runners[instanceID]
	if !ok {
		ctx, cancel := context.WithCancel(context.Background())
		runner = &logInstanceRunner{
			hub:        h,
			instanceID: instanceID,
			subs:       map[uint64]*LogSubscription{sub.id: sub},
			upstreamLv: cleanLv,
			cancel:     cancel,
			prevDone:   h.stopping[instanceID],
			done:       make(chan struct{}),
			reloadCh:   make(chan struct{}, 1),
		}
		h.runners[instanceID] = runner
		go runner.run(ctx)
		return sub, nil, nil
	}

	runner.mu.Lock()
	if runner.idleTimer != nil {
		runner.idleTimer.Stop()
		runner.idleTimer = nil
		runner.idleGen++
	}
	runner.subs[sub.id] = sub
	history := runner.filteredHistoryLocked(sub.minRank)
	// 按当前仍在场订阅者的最详细级别收敛上游 WS 订阅级别；实际级别变化才触发重连，等价级别不抖动。
	runner.reconcileUpstreamLevelLocked()
	runner.mu.Unlock()

	return sub, history, nil
}

// BufferedEntries 返回当前实例环形缓冲中保留的脱敏日志独立副本（按从旧到新顺序，供测试与诊断）。
func (h *LogHub) BufferedEntries(instanceID string) []LogEntry {
	h.mu.Lock()
	runner := h.runners[instanceID]
	h.mu.Unlock()
	if runner == nil {
		return nil
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if runner.ringCount == 0 {
		return nil
	}
	out := make([]LogEntry, 0, runner.ringCount)
	capN := len(runner.ring)
	for i := 0; i < runner.ringCount; i++ {
		out = append(out, runner.ring[(runner.ringHead+i)%capN])
	}
	return out
}

// ActiveRunnerCount 返回当前保活上游连接的实例数（供测试验证 60 秒空闲断连）。
func (h *LogHub) ActiveRunnerCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.runners)
}

func (h *LogHub) unsubscribe(instanceID string, subID uint64) {
	h.mu.Lock()
	runner, ok := h.runners[instanceID]
	h.mu.Unlock()
	if !ok {
		return
	}

	runner.mu.Lock()
	if _, exists := runner.subs[subID]; !exists {
		runner.mu.Unlock()
		return
	}
	delete(runner.subs, subID)
	if len(runner.subs) == 0 {
		if !runner.stopped {
			if runner.idleTimer != nil {
				runner.idleTimer.Stop()
			}
			runner.idleGen++
			gen := runner.idleGen
			runner.idleTimer = h.afterFunc(h.idleDisconnect, func() {
				h.stopRunnerIfIdle(instanceID, runner, gen)
			})
		}
	} else if !runner.stopped {
		// 仍有在场订阅者时，如剩余订阅者只需更低详细度级别，则降级重连上游 WS；等价级别不触发重连。
		runner.reconcileUpstreamLevelLocked()
	}
	runner.mu.Unlock()
}

func (h *LogHub) stopRunnerIfIdle(instanceID string, target *logInstanceRunner, expectedGen uint64) {
	h.mu.Lock()
	cur, ok := h.runners[instanceID]
	if !ok || cur != target {
		h.mu.Unlock()
		return
	}
	target.mu.Lock()
	if len(target.subs) > 0 || target.idleGen != expectedGen || target.stopped {
		target.mu.Unlock()
		h.mu.Unlock()
		return
	}
	target.stopped = true
	target.idleTimer = nil
	cancel := target.cancel
	target.mu.Unlock()

	delete(h.runners, instanceID)
	h.stopping[instanceID] = target.done
	cancel()
	h.mu.Unlock()

	<-target.done

	h.mu.Lock()
	if h.stopping[instanceID] == target.done {
		delete(h.stopping, instanceID)
	}
	h.mu.Unlock()
}

// NotifyInstanceChanged 在实例配置变更时触发活跃日志流重连。
func (h *LogHub) NotifyInstanceChanged(instanceID string) {
	h.mu.Lock()
	runner := h.runners[instanceID]
	h.mu.Unlock()
	if runner == nil {
		return
	}
	runner.mu.Lock()
	runner.signalReloadLocked()
	runner.mu.Unlock()
}

// DisconnectInstance 强制断开指定实例的日志上游连接（供实例删除时调用）。
func (h *LogHub) DisconnectInstance(instanceID string) {
	h.mu.Lock()
	runner, ok := h.runners[instanceID]
	if !ok {
		prevDone := h.stopping[instanceID]
		h.mu.Unlock()
		if prevDone != nil {
			<-prevDone
		}
		return
	}
	delete(h.runners, instanceID)
	h.stopping[instanceID] = runner.done
	subs := runner.beginStop()
	h.mu.Unlock()

	<-runner.done
	for _, s := range subs {
		s.closeChan()
	}

	h.mu.Lock()
	if h.stopping[instanceID] == runner.done {
		delete(h.stopping, instanceID)
	}
	h.mu.Unlock()
}

// Close 优雅关闭 LogHub 及其全部上游日志连接。
func (h *LogHub) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	runners := make([]*logInstanceRunner, 0, len(h.runners))
	for _, r := range h.runners {
		runners = append(runners, r)
	}
	stoppingDones := make([]chan struct{}, 0, len(h.stopping))
	for _, d := range h.stopping {
		stoppingDones = append(stoppingDones, d)
	}
	h.runners = make(map[string]*logInstanceRunner)
	h.stopping = make(map[string]chan struct{})
	h.mu.Unlock()

	for _, r := range runners {
		r.stopAndCloseAll()
	}
	for _, d := range stoppingDones {
		<-d
	}
}

func (r *logInstanceRunner) beginStop() []*LogSubscription {
	r.mu.Lock()
	r.stopped = true
	if r.idleTimer != nil {
		r.idleTimer.Stop()
		r.idleTimer = nil
	}
	subs := make([]*LogSubscription, 0, len(r.subs))
	for _, s := range r.subs {
		subs = append(subs, s)
	}
	r.subs = make(map[uint64]*LogSubscription)
	cancel := r.cancel
	r.mu.Unlock()

	cancel()
	return subs
}

func (r *logInstanceRunner) stopAndCloseAll() {
	subs := r.beginStop()
	<-r.done
	for _, s := range subs {
		s.closeChan()
	}
}

func (r *logInstanceRunner) signalReloadLocked() {
	r.reloadGen++
	select {
	case r.reloadCh <- struct{}{}:
	default:
	}
	if r.activeClean != nil {
		r.activeClean()
	}
}

func (r *logInstanceRunner) reconcileUpstreamLevelLocked() {
	if len(r.subs) == 0 || r.stopped {
		return
	}
	bestRank := logLevelRank("silent") + 1
	for _, s := range r.subs {
		if s.minRank < bestRank {
			bestRank = s.minRank
		}
	}
	desired := rankToLogLevel(bestRank)
	if logLevelRank(desired) == logLevelRank(r.upstreamLv) {
		return
	}
	r.upstreamLv = desired
	r.signalReloadLocked()
}

func (r *logInstanceRunner) appendRingLocked(entry LogEntry) {
	capN := r.hub.maxBufferLines
	if capN <= 0 {
		return
	}
	if len(r.ring) != capN {
		r.ring = make([]LogEntry, capN)
		r.ringHead = 0
		r.ringCount = 0
	}
	if r.ringCount < capN {
		r.ring[(r.ringHead+r.ringCount)%capN] = entry
		r.ringCount++
		return
	}
	// 满时直接覆盖最旧槽位并推进头指针，O(1) 无整体搬移。
	r.ring[r.ringHead] = entry
	r.ringHead = (r.ringHead + 1) % capN
}

func (r *logInstanceRunner) filteredHistoryLocked(minRank int) []LogEntry {
	if r.ringCount == 0 {
		return nil
	}
	capN := len(r.ring)
	out := make([]LogEntry, 0, r.ringCount)
	for i := 0; i < r.ringCount; i++ {
		ent := r.ring[(r.ringHead+i)%capN]
		if logLevelRank(ent.Type) >= minRank {
			out = append(out, ent)
		}
	}
	return out
}

func (r *logInstanceRunner) appendAndBroadcast(logType, rawPayload string) {
	// 进入环形缓冲之前先做 URL 脱敏，确保带上游 token 的 provider URL 绝不留存于内存缓冲或推送给浏览器。
	cleanPayload := r.hub.redactPayload(rawPayload)
	cleanType := strings.ToLower(strings.TrimSpace(logType))
	if cleanType == "" {
		cleanType = "info"
	}

	r.mu.Lock()
	r.nextSeq++
	entry := LogEntry{
		Seq:     r.nextSeq,
		Time:    r.hub.nowFn().UTC().Format(time.RFC3339),
		Type:    cleanType,
		Payload: cleanPayload,
	}
	r.appendRingLocked(entry)
	subs := make([]*LogSubscription, 0, len(r.subs))
	for _, s := range r.subs {
		subs = append(subs, s)
	}
	r.mu.Unlock()

	for _, s := range subs {
		s.deliver(entry)
	}
}

func (r *logInstanceRunner) run(ctx context.Context) {
	defer close(r.done)

	// 严格串行化同实例前任 runner 的连接收尾：在 Hub 全局锁外等待前任 runner 彻底关闭旧 WS 并退出后，
	// 才允许新 runner 解析/拨号；即便本 runner 期间已被取消，也先等前任退出再关闭 r.done，保证交接链严格传递。
	if r.prevDone != nil {
		<-r.prevDone
	}

	attempt := 0
	for {
		if ctx.Err() != nil {
			return
		}
		// 在锁内排空旧 reload 信号并记录当前代数，确保配置解析与登记 activeClean 之间的通知不会丢失。
		r.mu.Lock()
		select {
		case <-r.reloadCh:
		default:
		}
		gen := r.reloadGen
		r.mu.Unlock()

		if r.hub.resolver == nil || r.hub.client == nil {
			return
		}
		cfg, err := r.hub.resolver.ResolveConnectionConfig(ctx, r.instanceID)
		if err != nil || cfg == nil || !cfg.Enabled {
			if !r.waitBackoff(ctx, &attempt) {
				return
			}
			continue
		}

		if hook := r.hub.afterResolveHook; hook != nil {
			hook(r.instanceID)
		}

		r.mu.Lock()
		if r.reloadGen != gen {
			r.mu.Unlock()
			attempt = 0
			continue
		}
		level := r.upstreamLv
		sessCtx, sessCancel := context.WithCancel(ctx)
		r.activeClean = sessCancel
		r.mu.Unlock()

		connectedOnce := r.runSession(sessCtx, cfg, level)

		r.mu.Lock()
		r.activeClean = nil
		reloaded := r.reloadGen != gen
		r.mu.Unlock()
		sessCancel()

		if ctx.Err() != nil {
			return
		}
		if connectedOnce {
			attempt = 0
		}
		if reloaded {
			attempt = 0
			continue
		}
		if !r.waitBackoff(ctx, &attempt) {
			return
		}
	}
}

func (r *logInstanceRunner) runSession(ctx context.Context, cfg *mihomo.ConnectionConfig, level string) bool {
	conn, err := r.hub.client.DialLogsWS(ctx, cfg.ControllerURL, cfg.Secret, level)
	if err != nil {
		return false
	}

	hb := mihomo.StartWSHeartbeat(ctx, conn, mihomo.WSHeartbeatOptions{
		Interval:     r.hub.heartbeatInterval,
		Timeout:      r.hub.heartbeatTimeout,
		PingTimeout:  r.hub.heartbeatPingTimeout,
		Logger:       r.hub.logger,
		StreamName:   "/logs",
		InstanceID:   r.instanceID,
		NowFn:        r.hub.nowFn,
		TickCh:       r.hub.heartbeatTickCh,
		OnPingResult: r.hub.onHeartbeatPing,
	})
	defer hb.Stop()

	for {
		msgType, data, err := conn.Read(ctx)
		if err != nil {
			return true
		}
		hb.Touch()
		if msgType != websocket.MessageText && msgType != websocket.MessageBinary {
			continue
		}
		var frame struct {
			Type    string `json:"type"`
			Payload string `json:"payload"`
		}
		if err := json.Unmarshal(data, &frame); err != nil {
			continue
		}
		r.appendAndBroadcast(frame.Type, frame.Payload)
	}
}

func (r *logInstanceRunner) waitBackoff(ctx context.Context, attempt *int) bool {
	delay := mihomo.CalculateBackoffDelay(*attempt, r.hub.reconnectBase, r.hub.reconnectMax, true)
	*attempt++
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-r.reloadCh:
		*attempt = 0
		return true
	case <-t.C:
		return true
	}
}

func logLevelRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return 0
	case "info":
		return 1
	case "warning", "warn":
		return 2
	case "error":
		return 3
	case "silent":
		return 4
	default:
		return 1
	}
}

func rankToLogLevel(rank int) string {
	switch rank {
	case 0:
		return "debug"
	case 1:
		return "info"
	case 2:
		return "warning"
	case 3:
		return "error"
	case 4:
		return "silent"
	default:
		return "info"
	}
}
