package netdiag

import (
	"net"
	"net/netip"
	"time"
)

// SetCheckTargetIPForTest 仅在单元测试编译期暴露，用于允许本地 127.0.0.1 桩服务器测试多数决与重定向拦截。
func (c *MultiSourceEchoClient) SetCheckTargetIPForTest(fn func(netip.Addr) error) {
	c.testCheckTargetIP = fn
}

// SetCandidateListenHooks 仅供包内测试注入候选端口监听函数与超时，避免测试绑定非回环地址或长等待。
func (s *Service) SetCandidateListenHooks(listenFn func(network, addr string) (net.Listener, error), timeout time.Duration) {
	s.inboundMu.Lock()
	s.listenTCPFn = listenFn
	if timeout > 0 {
		s.candidateTimeout = timeout
	}
	s.inboundMu.Unlock()
}
