package mihomo

// GatewayInflightWaiters 仅在单元测试编译期暴露，返回指定实例与端点当前在途 singleflight 的等待者数量。
func (s *Service) GatewayInflightWaiters(instanceID, endpoint string) int {
	if s.gwCache == nil {
		return 0
	}
	k := s.gwCache.key(instanceID, endpoint)
	s.gwCache.mu.Lock()
	defer s.gwCache.mu.Unlock()
	if cur, ok := s.gwCache.inflight[k]; ok && cur != nil {
		return cur.waiters
	}
	return 0
}
