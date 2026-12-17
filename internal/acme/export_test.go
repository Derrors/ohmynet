package acme

// ExportCertificate 仅供包内测试直接验证证书原子导出路径与安全边界。
func ExportCertificate(exportRoot, exportDir string, certPEM, keyPEM []byte) (string, error) {
	return exportCertificateLockedCheck(exportRoot, exportDir, certPEM, keyPEM, nil)
}
