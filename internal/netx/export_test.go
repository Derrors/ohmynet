package netx

import (
	"context"
	"net"
)

// SetResolverDialHookForTest 仅在单元测试中替换 Resolver 的底层拨号入口，确保拒绝对非回环地址发包的测试绝不触碰真实网络。
func SetResolverDialHookForTest(r *Resolver, fn func(ctx context.Context, network, addr string, localAddr net.Addr) (net.Conn, error)) {
	if r != nil {
		r.dialContext = fn
	}
}

// SetManagerDialHookForTest 仅在单元测试中替换 Manager.dialResolved 及内部新建 Resolver 的底层拨号入口，防止回归时误向非回环地址发包。
func SetManagerDialHookForTest(m *Manager, fn func(ctx context.Context, network, addr string, localAddr net.Addr) (net.Conn, error)) {
	if m != nil {
		m.dialHook = fn
	}
}
