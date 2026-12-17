package exposure

import (
	"context"
	"time"
)

// SetStartupRecoveryTimeout 仅供包内测试设置启动恢复阶段单个 Exposure 的拆除超时上限。
func (s *Service) SetStartupRecoveryTimeout(d time.Duration) {
	if d <= 0 {
		return
	}
	s.lifecycleMu.Lock()
	s.startupRecoveryTimeout = d
	s.lifecycleMu.Unlock()
}

// SetStartupRecoveryContextFactoryForTest 仅供包内测试注入启动恢复阶段超时上下文构造函数。
func (s *Service) SetStartupRecoveryContextFactoryForTest(fn func(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc)) {
	s.lifecycleMu.Lock()
	s.startupRecoveryCtxFactory = fn
	s.lifecycleMu.Unlock()
}
