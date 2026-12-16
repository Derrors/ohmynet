package mihomo

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// WSHeartbeatOptions 配置 WebSocket 会话的 Ping 心跳与静默超时参数。
type WSHeartbeatOptions struct {
	Interval     time.Duration
	Timeout      time.Duration
	PingTimeout  time.Duration // 可选单次 Ping 超时（为空时按 Interval/2 夹逼至 [20ms, 5s]）
	Logger       *slog.Logger
	StreamName   string
	InstanceID   string
	NowFn        func() time.Time // 可选时钟（为空时使用 time.Now）
	TickCh       <-chan time.Time // 可选心跳节拍通道（为空时内部创建 time.NewTicker）
	OnPingResult func(err error)  // 可选单次 Ping 完成回调（在成功 Touch 之后触发）
}

// WSHeartbeat 管理单条 WebSocket 会话的周期性 Ping 与静默超时强制断连。
// 每次成功读取业务消息时调用 Touch；会话结束时调用 Stop（幂等并等待心跳协程退出）。
type WSHeartbeat struct {
	lastActivity atomic.Int64
	nowFn        func() time.Time
	cancel       context.CancelFunc
	conn         *websocket.Conn
	wg           sync.WaitGroup
	stopOnce     sync.Once
}

// StartWSHeartbeat 启动 WebSocket Ping 心跳与静默超时看门狗。
// 业务消息或成功 Pong 均会刷新活跃时间，因此日志流合法静默时连接保持存活；
// 若对端半开且持续无消息也无 Pong 回应超过 Timeout，则主动 CloseNow 以触发上层重连。
func StartWSHeartbeat(ctx context.Context, conn *websocket.Conn, opts WSHeartbeatOptions) *WSHeartbeat {
	interval := opts.Interval
	if interval <= 0 {
		interval = DefaultHeartbeatInterval
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultHeartbeatTimeout
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	streamName := opts.StreamName
	if streamName == "" {
		streamName = "websocket"
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	hbCtx, hbCancel := context.WithCancel(ctx)
	hb := &WSHeartbeat{
		nowFn:  nowFn,
		cancel: hbCancel,
		conn:   conn,
	}
	hb.Touch()

	hb.wg.Add(1)
	go func() {
		defer hb.wg.Done()
		tickCh := opts.TickCh
		if tickCh == nil {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			tickCh = ticker.C
		}

		checkTimeout := func() bool {
			idle := nowFn().Sub(time.Unix(0, hb.lastActivity.Load()))
			if idle > timeout {
				logger.Warn("mihomo websocket silent timeout; terminating",
					"stream", streamName,
					"instance_id", opts.InstanceID,
					"idle_ms", idle.Milliseconds(),
					"timeout_ms", timeout.Milliseconds(),
				)
				_ = conn.CloseNow()
				return true
			}
			return false
		}

		for {
			select {
			case <-hbCtx.Done():
				return
			case <-tickCh:
				if checkTimeout() {
					return
				}
				pingTimeout := opts.PingTimeout
				if pingTimeout <= 0 {
					pingTimeout = interval / 2
					if pingTimeout < 20*time.Millisecond {
						pingTimeout = 20 * time.Millisecond
					}
					if pingTimeout > 5*time.Second {
						pingTimeout = 5 * time.Second
					}
				}
				pCtx, pCancel := context.WithTimeout(hbCtx, pingTimeout)
				err := conn.Ping(pCtx)
				pCancel()
				if err == nil {
					hb.Touch()
				}
				if opts.OnPingResult != nil {
					opts.OnPingResult(err)
				}
				if err != nil && hbCtx.Err() == nil && checkTimeout() {
					return
				}
			}
		}
	}()

	return hb
}

// Touch 记录最新活跃时间（读取到业务帧或收到 Pong 时调用）。
func (h *WSHeartbeat) Touch() {
	nowFn := h.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	h.lastActivity.Store(nowFn().UnixNano())
}

// Stop 停止心跳协程并关闭底层连接，等待协程完全退出（可安全重复调用）。
func (h *WSHeartbeat) Stop() {
	if h == nil {
		return
	}
	h.stopOnce.Do(func() {
		h.cancel()
		if h.conn != nil {
			_ = h.conn.CloseNow()
		}
		h.wg.Wait()
	})
}
