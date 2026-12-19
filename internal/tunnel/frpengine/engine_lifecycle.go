// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/application/frpc/service.go
//   - internal/application/frpc/reconcile.go
package frpengine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/fatedier/frp/client"
	frpcsource "github.com/fatedier/frp/pkg/config/source"
	"github.com/fatedier/frp/pkg/util/xlog"
)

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
