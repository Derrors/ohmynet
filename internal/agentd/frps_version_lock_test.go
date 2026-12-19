package agentd

import (
	"reflect"
	"testing"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	modelmetrics "github.com/fatedier/frp/pkg/metrics"
	"github.com/fatedier/frp/pkg/metrics/mem"
	frpversion "github.com/fatedier/frp/pkg/util/version"
	"github.com/fatedier/frp/server/proxy"
)

// TestFRPVersionAndInternalHookContractLock 为 frp 版本与内部钩子契约锁定测试：
// agentd 依赖 frp v0.72.1 的两个内部行为：
//  1. github.com/fatedier/frp/pkg/metrics/aggregate/server.go:25 中 EnableMem() 无去重，
//     因此不能打开 WebServer，而是由 agentd 以 sync.Once 仅调用一次 modelmetrics.EnableMem()；
//  2. github.com/fatedier/frp/server/proxy/proxy.go:45 的 RegisterProxyFactory 签名与
//     github.com/fatedier/frp/server/proxy/tcp.go:85 在 TCPProxy.Run() 成功后回写 cfg.RemotePort。
//
// 当升级 frp 依赖版本时，本测试会主动失败以提醒人工重新核对上述假设。
func TestFRPVersionAndInternalHookContractLock(t *testing.T) {
	const lockedFRPVersion = "0.72.1"
	if got := frpversion.Full(); got != lockedFRPVersion {
		t.Fatalf("frp version changed from %s to %s: re-audit aggregate.EnableMem deduplication and proxy.RegisterProxyFactory contract in internal/agentd/frps.go", lockedFRPVersion, got)
	}

	// 编译期锁定依赖签名：若上游更改签名将在编译阶段直接报错。
	var _ func() = modelmetrics.EnableMem
	var _ func(reflect.Type, func(*proxy.BaseProxy) proxy.Proxy) = proxy.RegisterProxyFactory
	var _ func(*proxy.BaseProxy) proxy.Proxy = proxy.NewTCPProxy
	var _ func(*proxy.BaseProxy) proxy.Proxy = proxy.NewUDPProxy
	var _ func(*proxy.BaseProxy) proxy.Proxy = proxy.NewHTTPProxy
	var _ func(*proxy.BaseProxy) proxy.Proxy = proxy.NewHTTPSProxy
	var _ func(*proxy.BaseProxy) proxy.Proxy = proxy.NewTCPMuxProxy
	var _ func(*proxy.BaseProxy) proxy.Proxy = proxy.NewSTCPProxy
	var _ func(*proxy.BaseProxy) proxy.Proxy = proxy.NewXTCPProxy
	var _ func(*proxy.BaseProxy) proxy.Proxy = proxy.NewSUDPProxy

	if mem.StatsCollector == nil {
		t.Fatalf("expected non-nil frp mem.StatsCollector")
	}

	// 验证代次隔离表：旧代次的 Close 不得误删新代次的活跃 TCP 端口，UDP 端口不得进入 activeTCPPorts。
	tbl := newGenProxyTable(1)
	tbl.markOnline(trackedProxy{gen: 1, name: "p-tcp", proxyType: string(v1.ProxyTypeTCP), remotePort: 16022})
	tbl.markOnline(trackedProxy{gen: 1, name: "p-udp", proxyType: string(v1.ProxyTypeUDP), remotePort: 16023})
	ports := tbl.activeTCPPorts()
	if len(ports) != 1 || ports[0] != 16022 {
		t.Fatalf("expected only TCP port [16022] (excluding UDP), got %v", ports)
	}

	// 切换到代次 2：旧代次端口全部作废；新代次注册同名代理后，旧代次的延迟 Close 回调不得误删新代次记录。
	tbl.setGen(2)
	if len(tbl.activeTCPPorts()) != 0 {
		t.Fatalf("expected generation switch to invalidate previous generation ports")
	}
	tbl.markOnline(trackedProxy{gen: 2, name: "p-tcp", proxyType: string(v1.ProxyTypeTCP), remotePort: 16024})
	tbl.markOffline(1, "p-tcp") // 模拟旧代次延迟 Close
	ports = tbl.activeTCPPorts()
	if len(ports) != 1 || ports[0] != 16024 {
		t.Fatalf("stale generation Close wrongly removed active generation port: got %v", ports)
	}
}
