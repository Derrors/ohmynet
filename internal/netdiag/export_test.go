package netdiag

import "net/netip"

// SetCheckTargetIPForTest 仅在单元测试编译期暴露，用于允许本地 127.0.0.1 桩服务器测试多数决与重定向拦截。
func (c *MultiSourceEchoClient) SetCheckTargetIPForTest(fn func(netip.Addr) error) {
	c.testCheckTargetIP = fn
}
