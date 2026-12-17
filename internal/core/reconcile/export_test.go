package reconcile

import "time"

// WithRollbackTimeout 仅供包内测试设置回滚阶段独立超时时间。
func WithRollbackTimeout(d time.Duration) Option {
	return func(e *Executor) {
		if d > 0 {
			e.rollbackTimeout = d
		}
	}
}
