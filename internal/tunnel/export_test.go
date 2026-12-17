package tunnel

import "time"

func (s *Service) serverLockCount() int {
	s.serverLocksMu.Lock()
	defer s.serverLocksMu.Unlock()
	return len(s.serverLocks)
}

// SetSSEWriteTimeout 仅供包内测试配置隧道日志 SSE 单次写入截止时间。
func (s *Service) SetSSEWriteTimeout(d time.Duration) {
	if s == nil {
		return
	}
	s.sseWriteTimeout.Store(int64(d))
}

// SetBeforeManualApplyLockHookForTest 仅供并发测试在手动服务器 Apply 获取 serverLock 前注入同步点。
func (s *Service) SetBeforeManualApplyLockHookForTest(fn func(serverID string)) {
	s.testHooksMu.Lock()
	s.beforeManualApplyLockHook = fn
	s.testHooksMu.Unlock()
}

// SetAfterManualApplyDBHookForTest 仅供并发测试在手动服务器 Apply 提交数据库事务并释放锁后、热加载前注入同步点。
func (s *Service) SetAfterManualApplyDBHookForTest(fn func(serverID string)) {
	s.testHooksMu.Lock()
	s.afterManualApplyDBHook = fn
	s.testHooksMu.Unlock()
}

// SetBeforeManualApplyReloadHookForTest 仅供测试在手动服务器 Apply 提交数据库事务后、热加载前注入故障以验证逆序回滚。
func (s *Service) SetBeforeManualApplyReloadHookForTest(fn func(serverID string) error) {
	s.testHooksMu.Lock()
	s.beforeManualApplyReloadHook = fn
	s.testHooksMu.Unlock()
}

// SetBeforeAgentSyncScanHookForTest 仅供并发测试在 OnAgentFRPSConfigApplied 查询 frp_servers 表前注入同步点。
func (s *Service) SetBeforeAgentSyncScanHookForTest(fn func(agentID string)) {
	s.testHooksMu.Lock()
	s.beforeAgentSyncScanHook = fn
	s.testHooksMu.Unlock()
}

// SetOnAgentSyncLockContendedHookForTest 仅供并发测试观察同 Agent 并发热同步进入按 agentID 串行锁等待。
func (s *Service) SetOnAgentSyncLockContendedHookForTest(fn func(agentID string)) {
	s.testHooksMu.Lock()
	s.onAgentSyncLockContendedHook = fn
	s.testHooksMu.Unlock()
}

// SetBeforeManualRevertHookForTest 仅供测试在手动服务器 Revert 阶段注入故障以验证回滚失败处理与错误脱敏。
func (s *Service) SetBeforeManualRevertHookForTest(fn func(serverID string) error) {
	s.testHooksMu.Lock()
	s.beforeManualRevertHook = fn
	s.testHooksMu.Unlock()
}
