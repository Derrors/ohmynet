package acme

// ExportCertificate 仅供包内测试直接验证证书原子导出路径与安全边界。
func ExportCertificate(exportRoot, exportDir string, certPEM, keyPEM []byte) (string, error) {
	return exportCertificateLockedCheck(exportRoot, exportDir, certPEM, keyPEM, nil)
}

// SetOnIssueLockContendedHook 仅供包内并发测试确定性观测第二个签发/续签方在证书签发锁上进入等待。
func (s *Service) SetOnIssueLockContendedHook(fn func(certID string)) {
	s.hookMu.Lock()
	s.onIssueLockContendedHook = fn
	s.hookMu.Unlock()
}
