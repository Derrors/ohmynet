// Package schedule 提供统一的后台定时与循环任务生命周期管理（Start / Stop / Wait、panic 恢复与即时唤醒），
// 用于替代各业务模块重复维护的 schedMu / schedCancel / schedDone 样板代码。
package schedule

import (
	"context"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"
)

// LoopOptions 配置周期循环任务的调度行为。
type LoopOptions struct {
	// Name 用于日志定位任务来源。
	Name string
	// Interval 为周期触发间隔（<=0 时仅运行一次初始任务或仅响应唤醒）。
	Interval time.Duration
	// InitialDelay 为启动后首次执行的延迟；<=0 且 RunImmediately=true 时立即执行。
	InitialDelay time.Duration
	// RunImmediately 控制启动后是否立即执行一次（仅当 InitialDelay <= 0 时生效）。
	RunImmediately bool
	// Wake 可选外部唤醒通道；收到信号时立即触发一次执行。
	Wake <-chan struct{}
	// Logger 可选日志记录器（用于记录 panic 恢复事件）。
	Logger *slog.Logger
}

// Runner 管理单个受控后台循环的启停，支持幂等 Start 与幂等阻塞 Stop。
type Runner struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

// Start 启动一个自定义函数体任务；若当前已在运行则静默忽略。
func (r *Runner) Start(ctx context.Context, name string, logger *slog.Logger, fn func(context.Context)) bool {
	if fn == nil {
		return false
	}
	r.mu.Lock()
	if r.cancel != nil {
		r.mu.Unlock()
		return false
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	r.cancel = cancel
	r.done = done
	r.mu.Unlock()

	go func() {
		defer func() {
			// 先释放子 context 再清空运行态，确保任何观测到 Running()==false 或立即重启的调用方都能稳定看到旧 runCtx 已取消。
			cancel()
			r.mu.Lock()
			if r.done == done {
				r.cancel = nil
				r.done = nil
			}
			r.mu.Unlock()
			close(done)
		}()
		safeCall(name, logger, func() { fn(runCtx) })
	}()
	return true
}

// StartLoop 启动一个带定时、可选初始延迟、可选唤醒通道与 panic 恢复的周期任务。
func (r *Runner) StartLoop(ctx context.Context, opts LoopOptions, tickFn func(context.Context)) bool {
	if tickFn == nil {
		return false
	}
	return r.Start(ctx, opts.Name, opts.Logger, func(runCtx context.Context) {
		if opts.InitialDelay > 0 {
			timer := time.NewTimer(opts.InitialDelay)
			select {
			case <-runCtx.Done():
				timer.Stop()
				return
			case <-opts.Wake:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				safeCall(opts.Name, opts.Logger, func() { tickFn(runCtx) })
			case <-timer.C:
				safeCall(opts.Name, opts.Logger, func() { tickFn(runCtx) })
			}
		} else if opts.RunImmediately {
			safeCall(opts.Name, opts.Logger, func() { tickFn(runCtx) })
		}

		if opts.Interval <= 0 && opts.Wake == nil {
			return
		}

		var ticker *time.Ticker
		var tickCh <-chan time.Time
		if opts.Interval > 0 {
			ticker = time.NewTicker(opts.Interval)
			defer ticker.Stop()
			tickCh = ticker.C
		}

		for {
			select {
			case <-runCtx.Done():
				return
			case <-opts.Wake:
				safeCall(opts.Name, opts.Logger, func() { tickFn(runCtx) })
			case <-tickCh:
				safeCall(opts.Name, opts.Logger, func() { tickFn(runCtx) })
			}
		}
	})
}

// Stop 取消任务并等待后台协程完全退出（可安全重复调用）。
func (r *Runner) Stop() {
	r.mu.Lock()
	cancel := r.cancel
	done := r.done
	r.cancel = nil
	r.done = nil
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// Running 返回当前任务是否处于运行状态。
func (r *Runner) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cancel != nil
}

func safeCall(name string, logger *slog.Logger, fn func()) {
	defer func() {
		if rec := recover(); rec != nil {
			if logger != nil {
				logger.Error("scheduled task panicked and recovered",
					"task", name,
					"panic", rec,
					"stack", string(debug.Stack()),
				)
			}
		}
	}()
	fn()
}
