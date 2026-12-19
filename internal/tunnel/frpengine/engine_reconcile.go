// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/application/frpc/reconcile.go
package frpengine

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/fatedier/frp/client"
	v1 "github.com/fatedier/frp/pkg/config/v1"
)

// invokeObserver 在不持有任何内部锁的前提下安全调用 observer 回调，并在 Engine 关闭后拒绝新的回调启动。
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
