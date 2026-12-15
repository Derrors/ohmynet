package geoip

import (
	"crypto/x509"
	"net/netip"
)

// SetCheckTargetIPForTest 仅在单元测试编译期暴露，允许本地 127.0.0.1 桩服务器测试正常流程。
func (s *Service) SetCheckTargetIPForTest(fn func(netip.Addr) error) {
	s.testCheckTargetIP = fn
}

// SetRootCAsForTest 仅在单元测试编译期暴露，允许测试本地自签 HTTPS 服务器的重定向与降级拦截。
func (s *Service) SetRootCAsForTest(pool *x509.CertPool) {
	s.testRootCAs = pool
}
