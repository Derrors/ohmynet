package traffic

// SetInboundMaxPendingEntries 仅供包内测试配置入站失败重试缓冲上限。
func (s *Service) SetInboundMaxPendingEntries(maxEntries int) {
	if s.inboundPending != nil {
		s.inboundPending.SetMaxEntries(maxEntries)
	}
}
