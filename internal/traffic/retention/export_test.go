package retention

import "time"

// SetBatchSize 仅供包内测试设置单批删除行数以验证多批次删除。
func (s *Service) SetBatchSize(n int) {
	if n > 0 {
		s.batchSize = n
	}
}

// SetCheckpointThreshold 仅供包内测试设置触发 incremental_vacuum 与 checkpoint 的删除行数阈值。
func (s *Service) SetCheckpointThreshold(n int64) {
	if n >= 0 {
		s.checkpointThreshold = n
	}
}

// SetAfterBatchHook 仅供包内测试在每批写事务提交并释放写锁后注入确定性并发更新验证。
func (s *Service) SetAfterBatchHook(fn func(table string, batchNum int)) {
	s.afterBatchHook = fn
}

// SetGeoIPCacheLimits 仅供包内测试缩小 GeoIP 磁盘缓存默认年龄与容量阈值。
func (s *Service) SetGeoIPCacheLimits(maxAge time.Duration, maxEntries int) {
	s.geoIPMaxAge = maxAge
	s.geoIPMaxEntries = maxEntries
}
