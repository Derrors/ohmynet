package auth

// SetSetupLimiter 仅供包内测试替换初始化接口专用按 IP 限流器。
func (s *Service) SetSetupLimiter(limiter *LoginLimiter) {
	if limiter == nil {
		limiter = NewLoginLimiter(LimiterConfig{})
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	s.setupLimiter = limiter
}
