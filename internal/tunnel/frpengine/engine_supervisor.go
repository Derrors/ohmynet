package frpengine

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"
)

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
