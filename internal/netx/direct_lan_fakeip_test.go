package netx_test

import (
	"net/netip"
	"testing"

	"github.com/Derrors/ohmynet/internal/netx"
)

func TestCheckDirectLANPeerRejectsFakeIPv4AndIPv6(t *testing.T) {
	physTrue := true
	physFalse := false
	sys := &fakeSysNet{
		links: []netx.LinkInfo{
			{Index: 1, Name: "lo", Type: "loopback", IsLoopback: true, IsUp: true, PhysicalDevice: &physFalse},
			{Index: 2, Name: "eth0", Type: "device", IsUp: true, PhysicalDevice: &physTrue},
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 1, LinkName: "lo", IP: netip.MustParseAddr("127.0.0.1"), PrefixLen: 8},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fd00:1::10"), PrefixLen: 64, Scope: netx.ScopeGlobal},
		},
		routes: []netx.RouteInfo{
			{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")},
		},
	}
	mgr := netx.NewManager(netx.Config{Sys: sys})

	// mihomo fake-ip IPv4 (198.18.0.0/15) 与 IPv6 (fc00::/18) 均必须拒绝。
	for _, fake := range []string{"fc00::1", "fc00:3fff::1", "198.18.0.1", "198.19.255.254"} {
		ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr(fake))
		if err != nil {
			t.Fatalf("CheckDirectLANPeer(%s) unexpected error: %v", fake, err)
		}
		if ok {
			t.Fatalf("CheckDirectLANPeer(%s) must reject fake-ip, got allowed=true", fake)
		}
		if reason != "fake_ip_peer" {
			t.Fatalf("CheckDirectLANPeer(%s) expected reason=fake_ip_peer, got %q", fake, reason)
		}
	}

	// RFC 4193 局域网 ULA (fd00::/8) 与私网 IPv4 仍应正常放行。
	for _, allow := range []string{"192.168.1.50", "fd00:1::50", "fc00:4000::1"} {
		ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr(allow))
		if err != nil || !ok {
			t.Fatalf("CheckDirectLANPeer(%s) expected allow, got ok=%v reason=%q err=%v", allow, ok, reason, err)
		}
	}
}
