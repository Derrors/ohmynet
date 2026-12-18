package proxy

import (
	"crypto/x509"
	"time"
)

// SetRootCAs 仅供包内测试注入本地 TLS 测试服务器信任根。
func (f *SubscriptionFetcher) SetRootCAs(pool *x509.CertPool) {
	f.rootCAs = pool
}

// SetConsoleWSKeepalive 仅供包内测试缩短控制台日志 WebSocket Ping/Pong 周期。
func (s *Service) SetConsoleWSKeepalive(pingInterval, pongTimeout time.Duration) {
	if s.console != nil && s.console.logGuard != nil {
		s.console.logGuard.SetWSKeepalive(pingInterval, pongTimeout)
	}
}

// SetConsoleWSAfterAcceptHook 仅供包内测试在 websocket.Accept 完成、连接尚未登记前注入确定性同步点。
func (s *Service) SetConsoleWSAfterAcceptHook(fn func(userID string)) {
	if s.console == nil || s.console.logGuard == nil {
		return
	}
	s.console.logGuard.SetAfterAcceptHookForTest(fn)
}

// SetBeforeRecordApplyWarningsTxHookForTest 仅供并发测试在 RecordApplyWarnings 进入写事务前注入同步点。
func (s *Service) SetBeforeRecordApplyWarningsTxHookForTest(fn func(instanceID string)) {
	s.beforeRecordApplyWarningsTxHook = fn
}

// SetBeforeApplySettingsTxHookForTest 仅供并发测试在 ApplyInstanceSettings 持锁后、进入写事务前注入同步点。
func (s *Service) SetBeforeApplySettingsTxHookForTest(fn func(instanceID string)) {
	s.beforeApplySettingsTxHook = fn
}

// SetOnInstanceLockContendedHookForTest 仅供并发测试观察第二个调用方在实例锁上进入阻塞等待。
func (s *Service) SetOnInstanceLockContendedHookForTest(fn func(instanceID string)) {
	s.onInstanceLockContendedHook = fn
}

// SetBeforeAdvanceApplySHAHookForTest 仅供并发测试在 AdvanceProxyApplySHA 进入写事务前注入同步点。
func (s *Service) SetBeforeAdvanceApplySHAHookForTest(fn func(instanceID string)) {
	s.beforeAdvanceApplySHAHook = fn
}

// SetBeforeSaveFullApplyStateHookForTest 仅供并发测试在 SaveProxyFullApplyState 进入写事务前注入同步点。
func (s *Service) SetBeforeSaveFullApplyStateHookForTest(fn func(instanceID string)) {
	s.beforeSaveFullApplyStateHook = fn
}

// SetBeforeImportRoundTripSaveHookForTest 仅供并发测试在导入往返结果写回前注入同步点。
func (s *Service) SetBeforeImportRoundTripSaveHookForTest(fn func(instanceID string)) {
	s.beforeImportRoundTripSaveHook = fn
}

// SetBeforeRefreshCommitTxForTest 仅供并发测试在 RefreshSource 提交短事务入口前注入同步点。
func (s *Service) SetBeforeRefreshCommitTxForTest(fn func()) {
	s.beforeRefreshCommitTx = fn
}
