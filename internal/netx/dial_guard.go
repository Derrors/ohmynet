package netx

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
)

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

// SetOutboundDialGuardForTest 安装全局出站拨号守卫，返回恢复函数（仅供测试验证不出网）。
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

// LoopbackGuardStats 记录非回环出站拨号拦截次数及目标列表（仅供测试断言）。
type LoopbackGuardStats struct {
	count atomic.Int64
	mu    sync.Mutex
	addrs []string
}

// Count 返回被拦截的非回环拨号总次数。
func (s *LoopbackGuardStats) Count() int64 {
	return s.count.Load()
}

// BlockedAddrs 返回被拦截的非回环目标列表副本。
func (s *LoopbackGuardStats) BlockedAddrs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.addrs...)
}

// InstallLoopbackOnlyDialGuardForTest 安装仅放行回环地址（127.0.0.0/8 与 ::1）的全局拨号守卫：
// 任何非回环拨号、非回环系统 DNS 解析以及组播 socket 创建均立即返回错误并递增计数，用于验证测试期间完全不出网。
func InstallLoopbackOnlyDialGuardForTest() (*LoopbackGuardStats, func()) {
	stats := &LoopbackGuardStats{}
	restore := SetOutboundDialGuardForTest(func(network, addr string) error {
		host := strings.TrimSpace(addr)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
		if !strings.HasSuffix(network, "-multicast") {
			if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsLoopback() {
				return nil
			}
			if network == "system-dns" && strings.EqualFold(host, "localhost") {
				return nil
			}
		}
		stats.count.Add(1)
		stats.mu.Lock()
		stats.addrs = append(stats.addrs, network+" "+addr)
		stats.mu.Unlock()
		return fmt.Errorf("outbound non-loopback dial blocked by test guard: %s %s", network, addr)
	})
	return stats, restore
}
