package retention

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
