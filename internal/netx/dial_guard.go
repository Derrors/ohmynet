package netx

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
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

// SetOutboundDialGuardForTest 安装全局出站拨号守卫，返回恢复函数（仅供 internal/netx 包内测试使用；
// 包外测试禁止引用此函数，由 AST 守卫强制校验）。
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

// RunWithLoopbackDialGuardForTest 为各测试包的 TestMain 提供统一入口，按固定顺序执行：
//  1. 安装仅放行回环地址的全局出站拨号守卫；
//  2. 运行 m.Run()；
//  3. 若拦截到任意非回环出站拨号，输出诊断信息并有意统一返回退出码 1（不保留 m.Run 原退出码，
//     确保任何外发尝试都作为明确失败信号上报）；
//  4. 无论正常返回或 panic 均恢复安装前的全局守卫。
//
// 参数使用最小接口类型，避免生产包引入 testing 依赖。
//
// 测试外发守卫防护边界：
//   - 防护目标是防止测试无意中发起外网访问；
//   - init()、包级变量初始化在 TestMain 之前执行，以及测试代码故意绕过守卫（例如直接使用系统调用）
//     均不在本机制防护范围内，由代码审阅与隔离网络命名空间门禁（ns-run.sh 零外发包计数）共同兜底。
func RunWithLoopbackDialGuardForTest(m interface{ Run() int }, pkg string) int {
	return runWithLoopbackDialGuardForTest(m, pkg, os.Stderr)
}

func runWithLoopbackDialGuardForTest(m interface{ Run() int }, pkg string, errOut io.Writer) int {
	stats, restore := InstallLoopbackOnlyDialGuardForTest()
	defer restore()

	if m == nil {
		if errOut != nil {
			_, _ = fmt.Fprintf(errOut, "FAIL: %s tests passed nil runner to RunWithLoopbackDialGuardForTest\n", pkg)
		}
		return 1
	}

	code := m.Run()
	if stats.Count() != 0 {
		if errOut != nil {
			_, _ = fmt.Fprintf(errOut, "FAIL: %s tests attempted %d non-loopback outbound dial(s): %v\n", pkg, stats.Count(), stats.BlockedAddrs())
		}
		return 1
	}
	return code
}
