package ingress

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
)

type stubIngressSysNet struct {
	mu     sync.RWMutex
	links  []netx.LinkInfo
	addrs  []netx.IPAddrInfo
	routes []netx.RouteInfo
}

func (s *stubIngressSysNet) Links() ([]netx.LinkInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]netx.LinkInfo(nil), s.links...), nil
}

func (s *stubIngressSysNet) Addrs(linkName string) ([]netx.IPAddrInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if linkName == "" {
		return append([]netx.IPAddrInfo(nil), s.addrs...), nil
	}
	var out []netx.IPAddrInfo
	for _, a := range s.addrs {
		if a.LinkName == linkName {
			out = append(out, a)
		}
	}
	return out, nil
}

func (s *stubIngressSysNet) Routes(table int, family int) ([]netx.RouteInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []netx.RouteInfo
	for _, r := range s.routes {
		if (table == 0 || r.Table == table) && (family == 0 || r.Family == family) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *stubIngressSysNet) Rules(_ int) ([]netx.RuleInfo, error) {
	return nil, nil
}

func (s *stubIngressSysNet) RouteGet(_ netip.Addr, _ netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{}, nil
}

func (s *stubIngressSysNet) Neighbors(_ string, _ int) ([]netx.NeighInfo, error) {
	return nil, nil
}

func newTopologyIngressService(t *testing.T, sys netx.SysNet) (*Service, *netx.Manager, *bytes.Buffer) {
	t.Helper()
	app := pbtest.NewApp(t)

	keyBytes := make([]byte, secret.MasterKeySize)
	for i := range keyBytes {
		keyBytes[i] = byte(i + 1)
	}
	secSvc, err := secret.NewService(app, &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	netMgr := netx.NewManager(netx.Config{Sys: sys})
	svc, err := NewService(ServiceConfig{
		App:           app,
		NetMgr:        netMgr,
		Secrets:       secSvc,
		CertProvider:  &dbInternalTestCertProvider{app: app},
		AdminHTTPAddr: "127.0.0.1:8787",
		Logger:        logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	return svc, netMgr, &logBuf
}

func TestIngressLANOnlyMatchesSubAcrossTopologiesFakeIPAndFallbackUplinkWarnings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	physTrue := true
	physFalse := false

	t.Run("host_topology_matches_sub_and_has_no_fallback_warning", func(t *testing.T) {
		sys := &stubIngressSysNet{
			links: []netx.LinkInfo{
				{Index: 1, Name: "lo", Type: "loopback", IsLoopback: true, IsUp: true, PhysicalDevice: &physFalse},
				{Index: 2, Name: "eth0", Type: "device", IsUp: true, PhysicalDevice: &physTrue},
				{Index: 3, Name: "docker0", Type: "bridge", IsUp: true, PhysicalDevice: &physFalse},
				{Index: 4, Name: "wg0", Type: "wireguard", IsUp: true, PhysicalDevice: &physFalse},
				{Index: 5, Name: "mihomo", Type: "tun", IsTUN: true, IsUp: true, PhysicalDevice: &physFalse},
			},
			routes: []netx.RouteInfo{
				{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")},
			},
			addrs: []netx.IPAddrInfo{
				{LinkIndex: 1, LinkName: "lo", IP: netip.MustParseAddr("127.0.0.1"), PrefixLen: 8},
				{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
				{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:100::10"), PrefixLen: 64, Scope: netx.ScopeGlobal},
				{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fe80::10"), PrefixLen: 64, Scope: 0x20},
				{LinkIndex: 3, LinkName: "docker0", IP: netip.MustParseAddr("172.17.0.1"), PrefixLen: 16, Scope: netx.ScopeGlobal},
				{LinkIndex: 4, LinkName: "wg0", IP: netip.MustParseAddr("10.8.0.1"), PrefixLen: 24, Scope: netx.ScopeGlobal},
				{LinkIndex: 5, LinkName: "mihomo", IP: netip.MustParseAddr("198.18.0.1"), PrefixLen: 16, Scope: netx.ScopeGlobal},
			},
		}
		svc, netMgr, logBuf := newTopologyIngressService(t, sys)
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}

		st, err := svc.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if st.FallbackUplinkWarning != nil {
			t.Fatalf("expected nil fallback_uplink_warning on host topology, got %+v", st.FallbackUplinkWarning)
		}
		if strings.Contains(logBuf.String(), "fallback uplink") {
			t.Fatalf("unexpected fallback uplink warning log on host topology: %s", logBuf.String())
		}

		peers := []struct {
			addr string
			want bool
		}{
			{"192.168.1.50", true},
			{"2001:db8:100::42", true},
			{"fd12::1", true},
			{"fe80::42%eth0", true},
			// 回环与本机地址不再视作局域网对端
			{"127.0.0.1", false},
			{"::1", false},
			{"192.168.1.10", false},
			{"2001:db8:100::10", false},
			{"fe80::10%eth0", false},
			// 虚拟接口、公网、CGNAT、fake-ip v4/v6 一律拒绝
			{"172.17.0.5", false},
			{"10.8.0.5", false},
			{"198.18.0.2", false},
			{"fc00::1", false},
			{"fc00:3fff::1", false},
			{"2001:db8:999::1", false},
			{"203.0.113.9", false},
			{"100.64.0.10", false},
		}
		for _, tc := range peers {
			ip := netip.MustParseAddr(tc.addr)
			subOK, _, _ := netMgr.CheckDirectLANPeer(ip)
			lanOK := svc.allowLANOnly(ListenerDirect, ip)
			if lanOK != tc.want || lanOK != subOK {
				t.Errorf("host peer %s: lan_only=%v sub=%v want=%v", tc.addr, lanOK, subOK, tc.want)
			}
			if svc.allowLANOnly(ListenerFRP, ip) {
				t.Errorf("frp listener must always deny peer %s", tc.addr)
			}
		}

		// 验证 parseClientIP 保留 IPv6 zone 以便链路本地物理口判定生效
		parsedAddr, parsedStr := parseClientIP("[fe80::42%eth0]:54321")
		if parsedAddr.Zone() != "eth0" || parsedStr != "fe80::42" {
			t.Fatalf("parseClientIP zone handling mismatch: addr=%v str=%q", parsedAddr, parsedStr)
		}
		if !svc.allowLANOnly(ListenerDirect, parsedAddr) {
			t.Fatalf("expected zoned link-local peer %v allowed on direct", parsedAddr)
		}
	})

	t.Run("docker_bridge_veth_fallback_warns_and_matches_sub", func(t *testing.T) {
		sys := &stubIngressSysNet{
			links: []netx.LinkInfo{
				{Index: 1, Name: "lo", Type: "loopback", IsLoopback: true, IsUp: true, PhysicalDevice: &physFalse},
				{Index: 2, Name: "eth0", Type: "veth", IsUp: true, PhysicalDevice: &physFalse},
			},
			routes: []netx.RouteInfo{
				{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("172.17.0.1")},
			},
			addrs: []netx.IPAddrInfo{
				{LinkIndex: 1, LinkName: "lo", IP: netip.MustParseAddr("127.0.0.1"), PrefixLen: 8},
				{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("172.17.0.2"), PrefixLen: 16, Scope: netx.ScopeGlobal},
			},
		}
		svc, netMgr, logBuf := newTopologyIngressService(t, sys)
		if err := svc.Start(ctx); err != nil {
			t.Fatal(err)
		}

		st, err := svc.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if st.FallbackUplinkWarning == nil {
			t.Fatal("expected fallback_uplink_warning on docker bridge veth")
		}
		if st.FallbackUplinkWarning.Code != "fallback_uplink_veth" || st.FallbackUplinkWarning.UplinkKind != "veth" || st.FallbackUplinkWarning.Interface != "eth0" {
			t.Fatalf("unexpected veth warning payload: %+v", st.FallbackUplinkWarning)
		}
		if !strings.Contains(st.FallbackUplinkWarning.Message, "LXC is bridged directly to the LAN") {
			t.Fatalf("veth warning should note LXC bridged-to-LAN behavior: %q", st.FallbackUplinkWarning.Message)
		}
		if !strings.Contains(logBuf.String(), "fallback_uplink_veth") {
			t.Fatalf("expected startup Warn log for veth fallback uplink, got: %s", logBuf.String())
		}

		for _, tc := range []struct {
			addr string
			want bool
		}{
			{"172.17.0.1", false}, // 默认网关（宿主机/docker-proxy）拒绝
			{"172.17.0.2", false}, // 本机地址拒绝
			{"172.17.0.3", true},  // 同网桥容器与 /sub 一致
			{"198.18.0.1", false},
			{"fc00::1", false},
		} {
			ip := netip.MustParseAddr(tc.addr)
			subOK, _, _ := netMgr.CheckDirectLANPeer(ip)
			lanOK := svc.allowLANOnly(ListenerDirect, ip)
			if lanOK != tc.want || lanOK != subOK {
				t.Errorf("docker-bridge peer %s: lan_only=%v sub=%v want=%v", tc.addr, lanOK, subOK, tc.want)
			}
		}
	})

	for _, kind := range []string{"macvlan", "ipvlan"} {
		t.Run("container_"+kind+"_fallback_warns_without_misleading_nat_copy", func(t *testing.T) {
			sys := &stubIngressSysNet{
				links: []netx.LinkInfo{
					{Index: 1, Name: "lo", Type: "loopback", IsLoopback: true, IsUp: true, PhysicalDevice: &physFalse},
					{Index: 2, Name: "eth0", Type: kind, IsUp: true, PhysicalDevice: &physFalse},
				},
				routes: []netx.RouteInfo{
					{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")},
				},
				addrs: []netx.IPAddrInfo{
					{LinkIndex: 1, LinkName: "lo", IP: netip.MustParseAddr("127.0.0.1"), PrefixLen: 8},
					{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
				},
			}
			svc, netMgr, logBuf := newTopologyIngressService(t, sys)
			if err := svc.Start(ctx); err != nil {
				t.Fatal(err)
			}

			st, err := svc.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if st.FallbackUplinkWarning == nil {
				t.Fatalf("expected fallback_uplink_warning for %s", kind)
			}
			if st.FallbackUplinkWarning.Code != "fallback_uplink_l2_virtual" || st.FallbackUplinkWarning.UplinkKind != kind {
				t.Fatalf("unexpected %s warning payload: %+v", kind, st.FallbackUplinkWarning)
			}
			if !strings.Contains(st.FallbackUplinkWarning.Message, "without NAT rewriting") {
				t.Fatalf("%s warning should explicitly note it does not NAT-rewrite source IP: %q", kind, st.FallbackUplinkWarning.Message)
			}
			if !strings.Contains(logBuf.String(), "fallback_uplink_l2_virtual") {
				t.Fatalf("expected startup Warn log for %s fallback uplink, got: %s", kind, logBuf.String())
			}

			for _, tc := range []struct {
				addr string
				want bool
			}{
				{"192.168.1.50", true},
				{"192.168.1.1", false},  // 回退上联口默认网关拒绝
				{"192.168.1.10", false}, // 本机地址拒绝
				{"198.18.0.1", false},
				{"fc00::1", false},
			} {
				ip := netip.MustParseAddr(tc.addr)
				subOK, _, _ := netMgr.CheckDirectLANPeer(ip)
				lanOK := svc.allowLANOnly(ListenerDirect, ip)
				if lanOK != tc.want || lanOK != subOK {
					t.Errorf("%s peer %s: lan_only=%v sub=%v want=%v", kind, tc.addr, lanOK, subOK, tc.want)
				}
			}
		})
	}

	t.Run("unreliable_topology_fails_closed_for_all_peers_and_deduplicates_warn", func(t *testing.T) {
		sys := &stubIngressSysNet{
			links: []netx.LinkInfo{
				{Index: 1, Name: "lo", Type: "loopback", IsLoopback: true, IsUp: true, PhysicalDevice: &physFalse},
				{Index: 2, Name: "eth0", Type: "device", IsUp: true, TopologyUnreliable: true},
			},
			addrs: []netx.IPAddrInfo{
				{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			},
		}
		svc, netMgr, logBuf := newTopologyIngressService(t, sys)

		for _, addr := range []string{"192.168.1.50", "10.0.0.5", "fd12::1", "fe80::42%eth0"} {
			ip := netip.MustParseAddr(addr)
			subOK, _, subErr := netMgr.CheckDirectLANPeer(ip)
			lanOK := svc.allowLANOnly(ListenerDirect, ip)
			if subErr == nil || subOK || lanOK {
				t.Errorf("unreliable topology peer %s: expected fail-closed, got lan_only=%v sub=%v err=%v", addr, lanOK, subOK, subErr)
			}
		}
		if got := strings.Count(logBuf.String(), "ingress lan_only peer check failed"); got != 1 {
			t.Fatalf("expected topology-failure Warn to be deduplicated to 1 entry within window, got %d:\n%s", got, logBuf.String())
		}
	})
}
