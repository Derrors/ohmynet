package discovery_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/discovery"
	"github.com/Derrors/ohmynet/internal/netx"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

type fakeSysNet struct {
	links  []netx.LinkInfo
	addrs  []netx.IPAddrInfo
	routes []netx.RouteInfo
	neighs []netx.NeighInfo
}

func (f *fakeSysNet) Links() ([]netx.LinkInfo, error)                 { return f.links, nil }
func (f *fakeSysNet) Addrs(string) ([]netx.IPAddrInfo, error)         { return f.addrs, nil }
func (f *fakeSysNet) Routes(int, int) ([]netx.RouteInfo, error)       { return f.routes, nil }
func (f *fakeSysNet) Rules(int) ([]netx.RuleInfo, error)              { return nil, nil }
func (f *fakeSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return f.neighs, nil }
func (f *fakeSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{}, nil
}

type fakeTrafficProvider struct {
	ips []string
}

func (f fakeTrafficProvider) RecentSourceIPs(_ context.Context, _ time.Duration) ([]string, error) {
	return f.ips, nil
}

// TestDiscoverNeighborsFilteringAndIPv6PrivacyMerge 覆盖 M5 §7 #1：
// 状态过滤、虚拟网卡排除、链路本地处理、IPv6 隐私地址按 MAC 归并、TTL 过期移除。
func TestDiscoverNeighborsFilteringAndIPv6PrivacyMerge(t *testing.T) {
	sys := &fakeSysNet{
		links: []netx.LinkInfo{
			{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true},
			{Index: 2, Name: "eth0", Type: "device", IsUp: true, HardwareAddr: "00:00:5e:00:53:01"},
			{Index: 3, Name: "utun0", Type: "tun", IsUp: true, IsTUN: true},
			{Index: 4, Name: "docker0", Type: "bridge", IsUp: true},
			{Index: 5, Name: "veth12ab", Type: "veth", IsUp: true},
		},
		neighs: []netx.NeighInfo{
			// 合法物理网卡上的四种允许状态：REACHABLE / STALE / DELAY / PROBE
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), MAC: "00:00:5e:00:53:10", State: discovery.NUDReachable},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8::10a"), MAC: "00:00:5e:00:53:10", State: discovery.NUDStale},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8::10b"), MAC: "00:00:5e:00:53:10", State: discovery.NUDDelay},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.11"), MAC: "00:00:5e:00:53:11", State: discovery.NUDProbe},
			// IPv6 链路本地 fe80:: 仅记为附属信息，绝不进入 discovered_ips
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fe80::5e00:53ff:fe00:5310"), MAC: "00:00:5e:00:53:10", State: discovery.NUDReachable},
			// 拒绝状态：FAILED / INCOMPLETE / NOARP
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.12"), MAC: "00:00:5e:00:53:12", State: discovery.NUDFailed},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.13"), MAC: "00:00:5e:00:53:13", State: discovery.NUDIncomplete},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.14"), MAC: "00:00:5e:00:53:14", State: discovery.NUDNoARP},
			// 拒绝虚拟网卡：TUN / docker0 / veth / lo
			{LinkIndex: 3, LinkName: "utun0", IP: netip.MustParseAddr("198.18.0.10"), MAC: "00:00:5e:00:53:20", State: discovery.NUDReachable},
			{LinkIndex: 4, LinkName: "docker0", IP: netip.MustParseAddr("172.17.0.2"), MAC: "00:00:5e:00:53:21", State: discovery.NUDReachable},
			{LinkIndex: 5, LinkName: "veth12ab", IP: netip.MustParseAddr("172.18.0.2"), MAC: "00:00:5e:00:53:22", State: discovery.NUDReachable},
			// 拒绝组播 IP 与组播 MAC 与 fake-ip
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("224.0.0.251"), MAC: "01:00:5e:00:00:fb", State: discovery.NUDReachable},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("ff02::fb"), MAC: "33:33:00:00:00:fb", State: discovery.NUDReachable},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("198.18.0.55"), MAC: "00:00:5e:00:53:23", State: discovery.NUDReachable},
		},
	}

	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	obs, stats, err := discovery.DiscoverNeighbors(sys, "", t0)
	if err != nil {
		t.Fatalf("DiscoverNeighbors: %v", err)
	}
	if stats.AcceptedRows != 5 || stats.LinkLocalRows != 1 || stats.SkippedVirtual != 3 || stats.SkippedState != 3 {
		t.Fatalf("unexpected neighbor stats: %+v", stats)
	}

	// 端到端合并进 device.Service 验证按 MAC 归并 + IPv6 TTL 过期移除
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	svc, err := device.NewService(device.ServiceConfig{App: app})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	res, err := svc.ApplyObservations(ctx, obs, device.MergeOptions{Now: t0})
	if err != nil {
		t.Fatalf("ApplyObservations: %v", err)
	}
	if res.CreatedDevices != 2 {
		t.Fatalf("expected 2 devices (00:00:5e:00:53:10 and :11), got %d", res.CreatedDevices)
	}

	devs, _ := svc.List(ctx)
	var dev10 *device.DeviceDTO
	for i := range devs {
		if devs[i].MAC == "00:00:5e:00:53:10" {
			dev10 = &devs[i]
		}
	}
	if dev10 == nil {
		t.Fatal("device 00:00:5e:00:53:10 not found")
	}
	if len(dev10.DiscoveredIPs) != 3 {
		t.Fatalf("expected 1 IPv4 + 2 IPv6 privacy addresses (excluding fe80::), got %+v", dev10.DiscoveredIPs)
	}

	// 验证链路本地 fe80:: 记录在 observations.detail["link_local_ipv6"]
	obsList, err := svc.ListObservations(ctx, dev10.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	foundLL := false
	for _, o := range obsList {
		if o.Detail != nil && o.Detail["link_local_ipv6"] == "fe80::5e00:53ff:fe00:5310" {
			foundLL = true
		}
	}
	if !foundLL {
		t.Fatalf("expected fe80:: stored in observation detail, got %+v", obsList)
	}

	// 推进 3 小时：IPv6 TTL(2h) 触发移除，而 IPv4 TTL(24h) 仍保留；同时模拟新 IPv6 隐私地址轮换上来
	t1 := t0.Add(3 * time.Hour)
	sys.neighs = []netx.NeighInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), MAC: "00:00:5e:00:53:10", State: discovery.NUDReachable},
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8::10c"), MAC: "00:00:5e:00:53:10", State: discovery.NUDReachable},
	}
	obs2, _, err := discovery.DiscoverNeighbors(sys, "", t1)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := svc.ApplyObservations(ctx, obs2, device.MergeOptions{Now: t1})
	if err != nil {
		t.Fatal(err)
	}
	if res2.ExpiredIPs != 2 {
		t.Fatalf("expected 2 expired IPv6 addresses pruned after 3h, got %d", res2.ExpiredIPs)
	}
	dev10After, _ := svc.Get(ctx, dev10.ID)
	if len(dev10After.DiscoveredIPs) != 2 {
		t.Fatalf("expected 192.168.1.10 + rotated 2001:db8::10c, got %+v", dev10After.DiscoveredIPs)
	}

	// 测试 traffic 来源观察收集（不创建设备，仅刷新 last_seen 并提示未匹配 IP）
	tObs, err := discovery.CollectTrafficSourceObservations(ctx, fakeTrafficProvider{
		ips: []string{"192.168.1.10", "192.168.1.222", "198.18.0.1", "fe80::1"},
	}, 10*time.Minute, t1)
	if err != nil {
		t.Fatal(err)
	}
	if len(tObs) != 2 {
		t.Fatalf("expected 2 valid traffic source observations (excluding fake-ip and fe80::), got %+v", tObs)
	}
}
