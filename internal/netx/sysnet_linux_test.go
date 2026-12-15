//go:build linux

package netx

import (
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestConvertNetlinkRouteExpandsMultiPathNexthops(t *testing.T) {
	t.Parallel()

	nlRoute := netlink.Route{
		Table:    RouteTableMain,
		Family:   unix.AF_INET,
		Priority: 100,
		MultiPath: []*netlink.NexthopInfo{
			{LinkIndex: 2, Gw: net.ParseIP("172.17.0.1")},
			{LinkIndex: 2, Gw: net.ParseIP("172.17.0.254")},
		},
	}
	linkNames := map[int]string{2: "eth0"}

	got := convertNetlinkRoute(nlRoute, linkNames)
	if len(got) != 2 {
		t.Fatalf("expected 2 expanded multipath RouteInfo entries, got %+v", got)
	}
	for i, wantGW := range []string{"172.17.0.1", "172.17.0.254"} {
		if !got[i].IsDefault || got[i].LinkIndex != 2 || got[i].LinkName != "eth0" || got[i].Gw != netip.MustParseAddr(wantGW) {
			t.Fatalf("entry[%d] = %+v, want default eth0 gw=%s", i, got[i], wantGW)
		}
	}

	// 验证展开后的多路径默认路由能被容器回退出口全部识别并拒绝全部网关对端。
	physFalse := false
	sys := &multiPathStubSysNet{
		links: []LinkInfo{
			{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true, PhysicalDevice: &physFalse},
			{Index: 2, Name: "eth0", Type: "veth", IsUp: true, PhysicalDevice: &physFalse},
		},
		routes: got,
		addrs: []IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("172.17.0.2"), PrefixLen: 16, Scope: ScopeGlobal},
		},
	}
	eg, err := SelectPhysicalEgress(sys)
	if err != nil || eg == nil || eg.Interface != "eth0" || !eg.FallbackUplink {
		t.Fatalf("SelectPhysicalEgress on expanded multipath route failed: eg=%+v err=%v", eg, err)
	}
	if len(eg.FallbackGateways) != 2 {
		t.Fatalf("expected both multipath fallback gateways recorded, got %v", eg.FallbackGateways)
	}

	mgr := NewManager(Config{Sys: sys})
	for _, gw := range []string{"172.17.0.1", "172.17.0.254"} {
		ok, reason, checkErr := mgr.CheckDirectLANPeer(netip.MustParseAddr(gw))
		if checkErr != nil || ok || reason != "fallback_uplink_gateway_peer" {
			t.Fatalf("multipath fallback gateway %s must be denied, got (%v, %q, %v)", gw, ok, reason, checkErr)
		}
	}
	if ok, reason, checkErr := mgr.CheckDirectLANPeer(netip.MustParseAddr("172.17.0.3")); checkErr != nil || !ok {
		t.Fatalf("sibling container 172.17.0.3 must be allowed, got (%v, %q, %v)", ok, reason, checkErr)
	}
}

type multiPathStubSysNet struct {
	links  []LinkInfo
	routes []RouteInfo
	addrs  []IPAddrInfo
}

func (s *multiPathStubSysNet) Links() ([]LinkInfo, error) { return s.links, nil }
func (s *multiPathStubSysNet) Addrs(linkName string) ([]IPAddrInfo, error) {
	if linkName == "" {
		return s.addrs, nil
	}
	var out []IPAddrInfo
	for _, a := range s.addrs {
		if a.LinkName == linkName {
			out = append(out, a)
		}
	}
	return out, nil
}
func (s *multiPathStubSysNet) Routes(table int, family int) ([]RouteInfo, error) {
	var out []RouteInfo
	for _, r := range s.routes {
		if (table == 0 || r.Table == table) && (family == FamilyAny || r.Family == family) {
			out = append(out, r)
		}
	}
	return out, nil
}
func (s *multiPathStubSysNet) Rules(int) ([]RuleInfo, error) { return nil, nil }
func (s *multiPathStubSysNet) RouteGet(netip.Addr, netip.Addr) (RouteLookupResult, error) {
	return RouteLookupResult{}, nil
}
func (s *multiPathStubSysNet) Neighbors(string, int) ([]NeighInfo, error) { return nil, nil }
