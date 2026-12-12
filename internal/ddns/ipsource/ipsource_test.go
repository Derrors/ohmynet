package ipsource_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"

	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netx"
)

type stubSysNet struct {
	links     []netx.LinkInfo
	routes    []netx.RouteInfo
	addrs     []netx.IPAddrInfo
	neighbors []netx.NeighInfo
}

func (s *stubSysNet) Links() ([]netx.LinkInfo, error) { return s.links, nil }
func (s *stubSysNet) Addrs(linkName string) ([]netx.IPAddrInfo, error) {
	out := make([]netx.IPAddrInfo, 0, len(s.addrs))
	for _, a := range s.addrs {
		if linkName == "" || a.LinkName == linkName {
			out = append(out, a)
		}
	}
	return out, nil
}
func (s *stubSysNet) Routes(table, family int) ([]netx.RouteInfo, error) {
	out := make([]netx.RouteInfo, 0, len(s.routes))
	for _, r := range s.routes {
		if table > 0 && r.Table != table {
			continue
		}
		if family != netx.FamilyAny && r.Family != family {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}
func (s *stubSysNet) Rules(int) ([]netx.RuleInfo, error) { return nil, nil }
func (s *stubSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{}, nil
}
func (s *stubSysNet) Neighbors(linkName string, family int) ([]netx.NeighInfo, error) {
	out := make([]netx.NeighInfo, 0, len(s.neighbors))
	for _, n := range s.neighbors {
		if linkName != "" && n.LinkName != linkName {
			continue
		}
		if family == netx.FamilyV6 && !n.IP.Is6() {
			continue
		}
		out = append(out, n)
	}
	return out, nil
}

type stubUPnP struct {
	ip netip.Addr
}

func (u stubUPnP) DiscoverAndQuery(context.Context) (*netdiag.RouterReport, error) {
	return &netdiag.RouterReport{Discovered: true, WANIPv4: u.ip.String()}, nil
}
func (u stubUPnP) ExternalIPv4(context.Context) (netip.Addr, error) { return u.ip, nil }

type stubEcho struct {
	v4 netip.Addr
	v6 netip.Addr
}

func (e stubEcho) QueryPublicIP(_ context.Context, family int) (netip.Addr, error) {
	if family == netx.FamilyV6 {
		return e.v6, nil
	}
	return e.v4, nil
}

func TestValidatePublicRecordIPRejectsNonPublic(t *testing.T) {
	badV4 := []string{
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.10",
		"100.64.0.5",
		"169.254.1.1",
		"127.0.0.1",
		"198.18.0.10",
		"198.19.255.1",
		"224.0.0.1",
		"0.0.0.0",
	}
	for _, raw := range badV4 {
		ip := netip.MustParseAddr(raw)
		if err := ipsource.ValidatePublicRecordIP(ip, netx.FamilyV4); !errors.Is(err, ipsource.ErrInvalidPublicIP) {
			t.Errorf("expected ErrInvalidPublicIP for IPv4 %s, got %v", raw, err)
		}
	}

	badV6 := []string{
		"fe80::1",
		"fc00::1",
		"fd12:3456::1",
		"::1",
		"ff02::1",
		"::",
	}
	for _, raw := range badV6 {
		ip := netip.MustParseAddr(raw)
		if err := ipsource.ValidatePublicRecordIP(ip, netx.FamilyV6); !errors.Is(err, ipsource.ErrInvalidPublicIP) {
			t.Errorf("expected ErrInvalidPublicIP for IPv6 %s, got %v", raw, err)
		}
	}

	// 地址族不匹配必须拒绝
	if err := ipsource.ValidatePublicRecordIP(netip.MustParseAddr("203.0.113.1"), netx.FamilyV6); !errors.Is(err, ipsource.ErrInvalidPublicIP) {
		t.Errorf("expected family mismatch error, got %v", err)
	}
	if err := ipsource.ValidatePublicRecordIP(netip.MustParseAddr("2001:db8::1"), netx.FamilyV4); !errors.Is(err, ipsource.ErrInvalidPublicIP) {
		t.Errorf("expected family mismatch error, got %v", err)
	}

	// 合法公网地址通过
	if err := ipsource.ValidatePublicRecordIP(netip.MustParseAddr("203.0.113.1"), netx.FamilyV4); err != nil {
		t.Errorf("unexpected error for valid IPv4: %v", err)
	}
	if err := ipsource.ValidatePublicRecordIP(netip.MustParseAddr("2001:db8::1"), netx.FamilyV6); err != nil {
		t.Errorf("unexpected error for valid IPv6: %v", err)
	}
}

func TestInterfaceIPv6SuffixSplicePrefixChangeAndNon64Bits(t *testing.T) {
	// 1. /64 拼接
	got64, err := ipsource.SpliceIPv6PrefixSuffix(
		netip.MustParseAddr("2001:db8:abcd:1234::99"),
		64,
		netip.MustParseAddr("::1234:5678:9abc:def0"), // check-fixtures:ignore (IPv6 interface suffix)
	)
	if err != nil || got64 != netip.MustParseAddr("2001:db8:abcd:1234:1234:5678:9abc:def0") {
		t.Fatalf("/64 splice = %s, err=%v", got64, err)
	}

	// 2. /56 拼接（保留前 56 位，低 72 位来自 suffix）
	got56, err := ipsource.SpliceIPv6PrefixSuffix(
		netip.MustParseAddr("2001:db8:1234:5678::1"),
		56,
		netip.MustParseAddr("::ab:0:0:0:cd"), // check-fixtures:ignore (IPv6 interface suffix)
	)
	if err != nil || got56 != netip.MustParseAddr("2001:db8:1234:56ab::cd") {
		t.Fatalf("/56 splice = %s, err=%v", got56, err)
	}

	// 3. 非字节对齐 /60 拼接（前 60 位来自 base 的 2001:db8:1234:567x，低 68 位来自 suffix）
	got60, err := ipsource.SpliceIPv6PrefixSuffix(
		netip.MustParseAddr("2001:db8:1234:567f::1"),
		60,
		netip.MustParseAddr("::5:1111:2222:3333:4444"), // check-fixtures:ignore (IPv6 interface suffix)
	)
	if err != nil || got60 != netip.MustParseAddr("2001:db8:1234:5675:1111:2222:3333:4444") {
		t.Fatalf("/60 splice = %s, err=%v", got60, err)
	}

	// 4. /48 拼接
	got48, err := ipsource.SpliceIPv6PrefixSuffix(
		netip.MustParseAddr("2001:db8:9999:ffff::1"),
		48,
		netip.MustParseAddr("::12:0:0:0:34"), // check-fixtures:ignore (IPv6 interface suffix)
	)
	if err != nil || got48 != netip.MustParseAddr("2001:db8:9999:12::34") {
		t.Fatalf("/48 splice = %s, err=%v", got48, err)
	}

	// 5. 非法 suffix（前缀位非零、越界 prefix_len、非法字符串）报错
	if _, err := ipsource.SpliceIPv6PrefixSuffix(netip.MustParseAddr("2001:db8:1::1"), 64, netip.MustParseAddr("2001::1")); !errors.Is(err, ipsource.ErrInvalidConfig) {
		t.Fatalf("expected error for non-zero prefix bits in suffix, got %v", err)
	}
	if _, err := ipsource.SpliceIPv6PrefixSuffix(netip.MustParseAddr("2001:db8:1::1"), 32, netip.MustParseAddr("::1")); !errors.Is(err, ipsource.ErrInvalidConfig) {
		t.Fatalf("expected error for prefix_len < 48, got %v", err)
	}
	if _, err := ipsource.ValidateConfig(ipsource.KindInterface, netx.FamilyV6, json.RawMessage(`{"ipv6_suffix":"not-an-ip"}`)); !errors.Is(err, ipsource.ErrInvalidConfig) {
		t.Fatalf("expected error for invalid suffix string, got %v", err)
	}

	// 6. 模拟 ISP PD 前缀变更后，通过 Resolver 解析得到的新地址自动跟随新前缀。
	sys := &stubSysNet{
		links:  []netx.LinkInfo{{Index: 2, Name: "eth0", IsUp: true}},
		routes: []netx.RouteInfo{{Table: netx.RouteTableMain, Family: netx.FamilyV6, IsDefault: true, LinkIndex: 2, LinkName: "eth0"}},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:100::99"), PrefixLen: 64, Scope: netx.ScopeGlobal, Temporary: true, ValidLft: 99999},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:100::10"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 3600},
		},
	}
	res := ipsource.NewResolver(netx.NewManager(netx.Config{Sys: sys}), nil, nil)
	srcCfg := ipsource.Config{
		Kind:   ipsource.KindInterface,
		Family: netx.FamilyV6,
		Params: json.RawMessage(`{"ipv6_suffix":"::cafe:1","prefix_len":64}`), // check-fixtures:ignore (IPv6 suffix, not an IP address)
	}
	ip1, err := res.Resolve(context.Background(), srcCfg)
	if err != nil || ip1 != netip.MustParseAddr("2001:db8:100::cafe:1") {
		t.Fatalf("before prefix change = %s, %v", ip1, err)
	}

	sys.addrs = []netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:200::10"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 3600},
	}
	ip2, err := res.Resolve(context.Background(), srcCfg)
	if err != nil || ip2 != netip.MustParseAddr("2001:db8:200::cafe:1") {
		t.Fatalf("after prefix change = %s, %v", ip2, err)
	}
}

func TestNeighborUPnPEchoAndStaticSources(t *testing.T) {
	sys := &stubSysNet{
		links:  []netx.LinkInfo{{Index: 2, Name: "eth0", IsUp: true}},
		routes: []netx.RouteInfo{{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0"}},
		neighbors: []netx.NeighInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fe80::aa"), MAC: "02:00:00:00:00:aa", State: 0x02},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fd00::aa"), MAC: "02:00:00:00:00:aa", State: 0x02},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:5::aa"), MAC: "02:00:00:00:00:aa", State: 0x02},
		},
	}
	res := ipsource.NewResolver(
		netx.NewManager(netx.Config{Sys: sys}),
		stubUPnP{ip: netip.MustParseAddr("192.168.1.2")}, // 私网 WAN 应在校验阶段被拒
		stubEcho{v4: netip.MustParseAddr("203.0.113.8"), v6: netip.MustParseAddr("2001:db8:5::1")},
	)

	// Neighbor 按 MAC 排除 link-local 和 ULA，取到全局单播 IPv6
	ipN, err := res.Resolve(context.Background(), ipsource.Config{
		Kind:   ipsource.KindNeighbor,
		Family: netx.FamilyV6,
		Params: json.RawMessage(`{"mac":"02:00:00:00:00:AA"}`),
	})
	if err != nil || ipN != netip.MustParseAddr("2001:db8:5::aa") {
		t.Fatalf("neighbor resolve = %s, %v", ipN, err)
	}

	// UPnP 返回私网 WAN 时，公网记录校验必须拒绝
	if _, err := res.Resolve(context.Background(), ipsource.Config{Kind: ipsource.KindUPnPWAN, Family: netx.FamilyV4}); !errors.Is(err, ipsource.ErrInvalidPublicIP) {
		t.Fatalf("expected private UPnP WAN to be rejected with ErrInvalidPublicIP, got %v", err)
	}

	// HTTP Echo 返回公网 IPv4 / IPv6
	ipE4, err := res.Resolve(context.Background(), ipsource.Config{Kind: ipsource.KindHTTPEcho, Family: netx.FamilyV4})
	if err != nil || ipE4 != netip.MustParseAddr("203.0.113.8") {
		t.Fatalf("http_echo v4 = %s, %v", ipE4, err)
	}
	ipE6, err := res.Resolve(context.Background(), ipsource.Config{Kind: ipsource.KindHTTPEcho, Family: netx.FamilyV6})
	if err != nil || ipE6 != netip.MustParseAddr("2001:db8:5::1") {
		t.Fatalf("http_echo v6 = %s, %v", ipE6, err)
	}

	// Static 合法地址通过
	ipS, err := res.Resolve(context.Background(), ipsource.Config{
		Kind:   ipsource.KindStatic,
		Family: netx.FamilyV4,
		Params: json.RawMessage(`{"ip":"198.51.100.7"}`),
	})
	if err != nil || ipS != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("static = %s, %v", ipS, err)
	}
}
