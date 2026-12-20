package discovery_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/discovery"
	"github.com/Derrors/ohmynet/internal/netx"
)

func TestEnumerateSubnetTargetsBoundaries(t *testing.T) {
	t.Parallel()

	// 1. /24 私网子网：254 个可用主机去掉本机 1 个 = 253 个目标，不含 .0/.255 与本机自身。
	self := netip.MustParseAddr("192.168.1.10")
	targets := discovery.EnumerateSubnetTargets(self, 24, 254)
	if len(targets) != 253 {
		t.Fatalf("expected 253 targets for /24, got %d", len(targets))
	}
	for _, ip := range targets {
		if ip == self || ip == netip.MustParseAddr("192.168.1.0") || ip == netip.MustParseAddr("192.168.1.255") {
			t.Fatalf("unexpected target in /24 list: %s", ip)
		}
	}

	// 2. /30 子网：仅 2 个主机（.1/.2），排除本机 .1 后只剩 .2。
	t30 := discovery.EnumerateSubnetTargets(netip.MustParseAddr("192.168.1.1"), 30, 254)
	if len(t30) != 1 || t30[0] != netip.MustParseAddr("192.168.1.2") {
		t.Fatalf("expected only 192.168.1.2 for /30, got %v", t30)
	}

	// 3. 宽掩码 /16 自动收敛到本机所属 /24（最多 253 个目标），防止全网扫描风暴。
	t16 := discovery.EnumerateSubnetTargets(netip.MustParseAddr("10.20.30.40"), 16, 254)
	if len(t16) != 253 {
		t.Fatalf("expected /16 clamped to /24 (253 targets), got %d", len(t16))
	}
	for _, ip := range t16 {
		if !netip.MustParsePrefix("10.20.30.0/24").Contains(ip) {
			t.Fatalf("clamped /16 target escaped local /24: %s", ip)
		}
	}

	// 4. 非私网、CGNAT、fake-ip、/31、/32 一律返回空。
	for _, tc := range []struct {
		ip   string
		bits int
	}{
		{"198.51.100.10", 24},
		{"100.64.0.10", 24},
		{"198.18.0.10", 24},
		{"169.254.1.10", 16},
		{"192.168.1.10", 31},
		{"192.168.1.10", 32},
		{"192.168.1.10", 0},
	} {
		if got := discovery.EnumerateSubnetTargets(netip.MustParseAddr(tc.ip), tc.bits, 254); len(got) != 0 {
			t.Fatalf("expected 0 targets for %s/%d, got %d", tc.ip, tc.bits, len(got))
		}
	}
}

type recordWritePacketConn struct {
	local   net.Addr
	written []*net.UDPAddr
}

func (c *recordWritePacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, net.ErrClosed
}
func (c *recordWritePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if u, ok := addr.(*net.UDPAddr); ok {
		cp := *u
		c.written = append(c.written, &cp)
	}
	return len(p), nil
}
func (c *recordWritePacketConn) Close() error                     { return nil }
func (c *recordWritePacketConn) LocalAddr() net.Addr              { return c.local }
func (c *recordWritePacketConn) SetDeadline(time.Time) error      { return nil }
func (c *recordWritePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recordWritePacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestSubnetScannerSweepBindsPhysicalIPv4AndSendsDiscardProbes(t *testing.T) {
	t.Parallel()

	sys := &fakeSysNet{
		links: []netx.LinkInfo{
			{Index: 2, Name: "eth0", Type: "device", IsUp: true, HardwareAddr: "00:00:5e:00:53:01"},
		},
		routes: []netx.RouteInfo{
			{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")},
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.2"), PrefixLen: 29},
		},
	}
	netMgr := netx.NewManager(netx.Config{Sys: sys})

	var boundSrc netip.Addr
	recConn := &recordWritePacketConn{
		local: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 54321},
	}
	scanner := discovery.NewSubnetScanner(netMgr, discovery.SubnetScanOptions{
		BatchSize:      2,
		PacketInterval: time.Millisecond,
		BatchPause:     time.Millisecond,
		SettleWait:     time.Millisecond,
		OpenUDP4: func(srcIP netip.Addr) (net.PacketConn, error) {
			boundSrc = srcIP
			return recConn, nil
		},
	})

	st, err := scanner.Sweep(context.Background(), "")
	if err != nil {
		t.Fatalf("Sweep failed: %v", err)
	}
	if boundSrc != netip.MustParseAddr("192.168.1.2") {
		t.Fatalf("expected physical source IPv4 192.168.1.2, got %s", boundSrc)
	}
	// /29 共 6 个可用主机（.1..6），排除本机 .2 -> 5 个目标
	if st.Targets != 5 || st.ProbesSent != 5 || st.Errors != 0 {
		t.Fatalf("unexpected sweep stats: %+v", st)
	}
	if len(recConn.written) != 5 {
		t.Fatalf("expected 5 UDP packets sent, got %d", len(recConn.written))
	}
	for _, dst := range recConn.written {
		if dst.Port != 9 {
			t.Fatalf("expected UDP discard port 9, got %d", dst.Port)
		}
		if dst.IP.String() == "192.168.1.2" {
			t.Fatalf("must not probe self IP")
		}
	}
}

func TestDiscoverLocalHostEmitsPhysicalNICObservation(t *testing.T) {
	t.Parallel()

	sys := &fakeSysNet{
		links: []netx.LinkInfo{
			{Index: 2, Name: "eth0", Type: "device", IsUp: true, HardwareAddr: "00:00:5e:00:53:aa"},
		},
		routes: []netx.RouteInfo{
			{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")},
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.100"), PrefixLen: 24},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8::100"), PrefixLen: 64},
		},
	}
	netMgr := netx.NewManager(netx.Config{Sys: sys})
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)

	obs, err := discovery.DiscoverLocalHost(netMgr, "", now)
	if err != nil {
		t.Fatalf("DiscoverLocalHost failed: %v", err)
	}
	if len(obs) != 2 {
		t.Fatalf("expected 2 observations (IPv4+IPv6), got %+v", obs)
	}
	for _, item := range obs {
		if item.MAC != "00:00:5e:00:53:aa" || item.Source != device.ObsSourceNeighbor {
			t.Fatalf("unexpected local host observation: %+v", item)
		}
		if isLocal, _ := item.Detail["local_host"].(bool); !isLocal {
			t.Fatalf("expected detail.local_host=true, got %+v", item.Detail)
		}
	}
}
