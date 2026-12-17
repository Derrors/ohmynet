package netx

import "sync/atomic"

// OutboundDialGuard 允许测试拦截所有经由 netx 发起的底层网络拨号（含 DNS 与 HTTP/TCP 拨号）。
// 返回非 nil 错误时立即中止该次拨号，不会发出任何真实网络包。
type OutboundDialGuard func(network, addr string) error

type outboundDialGuardHolder struct {
	fn OutboundDialGuard
}

var outboundDialGuard atomic.Pointer[outboundDialGuardHolder]

func checkOutboundDialGuard(network, addr string) error {
	if h := outboundDialGuard.Load(); h != nil && h.fn != nil {
		return h.fn(network, addr)
	}
	return nil
}

// SetOutboundDialGuardForTest 安装全局出站拨号守卫，返回恢复函数（仅供 internal/netx 测试与
// internal/testutil/netxguard 调用；业务生产代码与其余包测试禁止引用，由 AST 守卫强制校验）。
func SetOutboundDialGuardForTest(fn OutboundDialGuard) func() {
	var next *outboundDialGuardHolder
	if fn != nil {
		next = &outboundDialGuardHolder{fn: fn}
	}
	prev := outboundDialGuard.Swap(next)
	return func() {
		outboundDialGuard.Store(prev)
	}
}
