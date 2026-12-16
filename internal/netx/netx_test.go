package netx_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/miekg/dns"
)

type fakeSysNet struct {
	links     []netx.LinkInfo
	addrs     []netx.IPAddrInfo
	routes    []netx.RouteInfo
	rules     []netx.RuleInfo
	neighbors []netx.NeighInfo
	routeGet  func(dst, src netip.Addr) (netx.RouteLookupResult, error)
}

func (f *fakeSysNet) Links() ([]netx.LinkInfo, error) { return f.links, nil }
func (f *fakeSysNet) Addrs(linkName string) ([]netx.IPAddrInfo, error) {
	if linkName == "" {
		return f.addrs, nil
	}
	out := make([]netx.IPAddrInfo, 0, len(f.addrs))
	for _, a := range f.addrs {
		if a.LinkName == linkName {
			out = append(out, a)
		}
	}
	return out, nil
}
func (f *fakeSysNet) Routes(table int, family int) ([]netx.RouteInfo, error) {
	out := make([]netx.RouteInfo, 0, len(f.routes))
	for _, r := range f.routes {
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
func (f *fakeSysNet) Rules(family int) ([]netx.RuleInfo, error) {
	out := make([]netx.RuleInfo, 0, len(f.rules))
	for _, r := range f.rules {
		if family != netx.FamilyAny && r.Family != family {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}
func (f *fakeSysNet) RouteGet(dst, src netip.Addr) (netx.RouteLookupResult, error) {
	if f.routeGet != nil {
		return f.routeGet(dst, src)
	}
	return netx.RouteLookupResult{}, errors.New("not configured")
}
func (f *fakeSysNet) Neighbors(linkName string, family int) ([]netx.NeighInfo, error) {
	out := make([]netx.NeighInfo, 0, len(f.neighbors))
	for _, n := range f.neighbors {
		if linkName != "" && n.LinkName != linkName {
			continue
		}
		if family == netx.FamilyV4 && !n.IP.Is4() {
			continue
		}
		if family == netx.FamilyV6 && !n.IP.Is6() {
			continue
		}
		out = append(out, n)
	}
	return out, nil
}

func referenceFixtureSysNet() *fakeSysNet {
	return &fakeSysNet{
		links: []netx.LinkInfo{
			{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true},
			{Index: 2, Name: "eth0", Type: "device", HardwareAddr: "02:00:00:00:00:01", IsUp: true},
			{Index: 9, Name: "Meta", Type: "tun", IsTUN: true, IsUp: true},
		},
		routes: []netx.RouteInfo{
			{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 9, LinkName: "Meta", Metric: 1},
			{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, Gw: netip.MustParseAddr("192.168.1.1"), LinkIndex: 2, LinkName: "eth0", Metric: 100},
			{Table: netx.RouteTableMain, Family: netx.FamilyV6, IsDefault: true, Gw: netip.MustParseAddr("fe80::1"), LinkIndex: 2, LinkName: "eth0", Metric: 100},
			{Table: 2022, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 9, LinkName: "Meta", Metric: 0},
		},
		rules: []netx.RuleInfo{
			{Family: netx.FamilyV4, Priority: 11, Table: 11, Src: netip.MustParsePrefix("192.168.1.10/32")},
			{Family: netx.FamilyV4, Priority: 9002, Table: 2022, IifName: "lo"},
			{Family: netx.FamilyV4, Priority: 32766, Table: netx.RouteTableMain},
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 9, LinkName: "Meta", IP: netip.MustParseAddr("198.18.0.1"), PrefixLen: 30, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:1::9999"), PrefixLen: 64, Scope: netx.ScopeGlobal, Flags: netx.FlagIPv6Temporary, Temporary: true, ValidLft: 86400},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:1::8888"), PrefixLen: 64, Scope: netx.ScopeGlobal, Flags: netx.FlagIPv6Deprecated, Deprecated: true, ValidLft: 86400},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fd00:1234::10"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 86400},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:1::10"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 1200, PreferedLft: 600},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:1::20"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 7200, PreferedLft: 3600},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fe80::10"), PrefixLen: 64, Scope: 0x20, Permanent: true},
		},
	}
}

func TestSelectPhysicalEgressExcludesTUNAndSelectsStableIPv6(t *testing.T) {
	egress, err := netx.SelectPhysicalEgress(referenceFixtureSysNet())
	if err != nil {
		t.Fatalf("SelectPhysicalEgress: %v", err)
	}
	if egress.Interface != "eth0" {
		t.Fatalf("expected physical interface eth0, got %q", egress.Interface)
	}
	if egress.IPv4 != netip.MustParseAddr("192.168.1.10") {
		t.Fatalf("expected IPv4 192.168.1.10, got %s", egress.IPv4)
	}
	if egress.GatewayV4 != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("expected GatewayV4 192.168.1.1, got %s", egress.GatewayV4)
	}
	if egress.IPv6 != netip.MustParseAddr("2001:db8:1::20") {
		t.Fatalf("expected stable IPv6 2001:db8:1::20, got %s", egress.IPv6)
	}
	if egress.IPv6Prefix != 64 {
		t.Fatalf("expected IPv6 prefix 64, got %d", egress.IPv6Prefix)
	}
}

func TestSelectStableGlobalIPv6TieBreakAndMatchPrefix(t *testing.T) {
	addrs := []netx.IPAddrInfo{
		{IP: netip.MustParseAddr("2001:db8:2::b"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 3600},
		{IP: netip.MustParseAddr("2001:db8:2::a"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 3600},
		{IP: netip.MustParseAddr("2001:db8:9::1"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 9999},
	}

	got, ok := netx.SelectStableGlobalIPv6(addrs, nil)
	if !ok || got.IP != netip.MustParseAddr("2001:db8:9::1") {
		t.Fatalf("expected longest lifetime 2001:db8:9::1, got %+v ok=%v", got, ok)
	}

	prefix := netip.MustParsePrefix("2001:db8:2::/48")
	got, ok = netx.SelectStableGlobalIPv6(addrs, &prefix)
	if !ok || got.IP != netip.MustParseAddr("2001:db8:2::a") {
		t.Fatalf("expected tie-broken 2001:db8:2::a inside 2001:db8:2::/48, got %+v ok=%v", got, ok)
	}
}

func TestParseProcIfInet6(t *testing.T) {
	sample := strings.Join([]string{
		"20010db8000100000000000000000010 02 40 00 00 eth0",
		"20010db8000100000000000000000020 02 40 00 01 eth0",
		"20010db8000100000000000000000030 02 40 00 20 eth0",
		"fe800000000000000000000000000001 02 40 20 80 eth0",
	}, "\n")

	got, err := netx.ParseProcIfInet6(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("ParseProcIfInet6: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("expected 4 entries, got %d", len(got))
	}
	if got[0].IP != netip.MustParseAddr("2001:db8:1::10") || got[0].PrefixLen != 64 || got[0].Temporary || got[0].Deprecated {
		t.Fatalf("unexpected entry[0]: %+v", got[0])
	}
	if !got[1].Temporary {
		t.Fatalf("expected entry[1] Temporary=true, got %+v", got[1])
	}
	if !got[2].Deprecated {
		t.Fatalf("expected entry[2] Deprecated=true, got %+v", got[2])
	}
	if got[3].Scope != 0x20 || !got[3].Permanent {
		t.Fatalf("expected entry[3] link-local permanent, got %+v", got[3])
	}
}

func TestValidateDNSUpstreamRejectsHostnamesAndFakeIP(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"203.0.113.53", "203.0.113.53:53"},
		{"203.0.113.53:5353", "203.0.113.53:5353"},
		{"2001:db8::53", "[2001:db8::53]:53"},
		{"[2001:db8::53]:5353", "[2001:db8::53]:5353"},
	}
	for _, tc := range valid {
		got, _, err := netx.NormalizeDNSUpstream(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("NormalizeDNSUpstream(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}

	invalid := []string{
		"",
		"dns.example.com",
		"dns.example.com:53",
		"198.18.0.2",
		"198.19.1.1:53",
		"203.0.113.53:99999",
		"203.0.113.53:0",
	}
	for _, in := range invalid {
		if got, _, err := netx.NormalizeDNSUpstream(in); err == nil {
			t.Errorf("NormalizeDNSUpstream(%q) unexpectedly succeeded with %q", in, got)
		}
	}
}

func startLocalDNSServer(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	// M6a §3 #7 / S-N1：UDP 分配临时端口后，同一端口偶尔被 TCP 临时占用，遇到绑定冲突时最多重试 5 次。
	var (
		pc    net.PacketConn
		tcpLn net.Listener
		addr  string
		err   error
	)
	const maxBindAttempts = 5
	for attempt := 1; attempt <= maxBindAttempts; attempt++ {
		pc, err = net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		addr = pc.LocalAddr().String()
		tcpLn, err = net.Listen("tcp4", addr)
		if err == nil {
			break
		}
		_ = pc.Close()
		pc = nil
		if attempt == maxBindAttempts {
			t.Fatalf("listen tcp on %s failed after %d attempts: %v", addr, maxBindAttempts, err)
		}
	}

	udpSrv := &dns.Server{PacketConn: pc, Handler: handler}
	tcpSrv := &dns.Server{Listener: tcpLn, Handler: handler}

	udpReady := make(chan struct{})
	tcpReady := make(chan struct{})
	udpSrv.NotifyStartedFunc = func() { close(udpReady) }
	tcpSrv.NotifyStartedFunc = func() { close(tcpReady) }

	go func() { _ = udpSrv.ActivateAndServe() }()
	go func() { _ = tcpSrv.ActivateAndServe() }()
	<-udpReady
	<-tcpReady

	t.Cleanup(func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	})
	return addr
}

func TestCustomResolverA_AAAA_FakeIPAndTrace(t *testing.T) {
	dnsAddr := startLocalDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			switch {
			case q.Name == "real.example.com." && q.Qtype == dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.42"),
				})
			case q.Name == "real.example.com." && q.Qtype == dns.TypeAAAA:
				m.Answer = append(m.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
					AAAA: net.ParseIP("2001:db8::42"),
				})
			case q.Name == "hijacked.example.com." && q.Qtype == dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("198.18.0.99"),
				})
			case q.Name == "example.com." && q.Qtype == dns.TypeNS:
				m.Answer = append(m.Answer, &dns.NS{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60},
					Ns:  "ns1.example.com.",
				})
			}
		}
		_ = w.WriteMsg(m)
	})

	var (
		mu     sync.Mutex
		events []netx.TraceEvent
	)
	tracer := netx.NewTracer(false, nil, func(ev netx.TraceEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})

	res := netx.NewResolver([]string{dnsAddr}, netip.MustParseAddr("127.0.0.1"), netip.Addr{}, 3*time.Second, tracer)

	ips4, err := res.LookupIP(context.Background(), "real.example.com", netx.FamilyV4)
	if err != nil || len(ips4) != 1 || ips4[0] != netip.MustParseAddr("203.0.113.42") {
		t.Fatalf("LookupIP v4 = %v, %v", ips4, err)
	}

	ips6, err := res.LookupIP(context.Background(), "real.example.com", netx.FamilyV6)
	if err != nil || len(ips6) != 1 || ips6[0] != netip.MustParseAddr("2001:db8::42") {
		t.Fatalf("LookupIP v6 via IPv4 upstream = %v, %v", ips6, err)
	}

	if _, err := res.LookupIP(context.Background(), "hijacked.example.com", netx.FamilyV4); !errors.Is(err, netx.ErrDNSFakeIPHijack) {
		t.Fatalf("expected ErrDNSFakeIPHijack, got %v", err)
	}

	ns, err := res.LookupNS(context.Background(), "example.com")
	if err != nil || len(ns) != 1 || ns[0] != "ns1.example.com" {
		t.Fatalf("LookupNS = %v, %v", ns, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) < 3 {
		t.Fatalf("expected trace events for DNS queries, got %d", len(events))
	}
	for _, ev := range events {
		if ev.Kind != "dns" || !strings.HasPrefix(ev.LocalAddr, "127.0.0.1:") || ev.RemoteAddr != dnsAddr {
			t.Fatalf("unexpected DNS trace event (must carry actual kernel socket addr): %+v", ev)
		}
	}
}

func TestHTTPClientUsesCustomResolverAndLogsKernelAddrsWithoutQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "203.0.113.9")
	}))
	defer srv.Close()

	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	dnsAddr := startLocalDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			if q.Name == "echo.example.com." && q.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("127.0.0.1"),
				})
			}
		}
		_ = w.WriteMsg(m)
	})

	var (
		mu     sync.Mutex
		events []netx.TraceEvent
	)
	mgr := netx.NewManager(netx.Config{
		Sys:          referenceFixtureSysNet(),
		DNSUpstreams: []string{dnsAddr},
		Tracer: netx.NewTracer(false, nil, func(ev netx.TraceEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}),
	})

	client := mgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout: 3 * time.Second,
		Family:  netx.FamilyV4,
	})
	resp, err := client.Get("http://echo.example.com:" + port + "/ip?token=super-secret-value")
	if err != nil {
		t.Fatalf("http get via netx client: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "203.0.113.9" {
		t.Fatalf("unexpected response body %q", string(body))
	}

	mu.Lock()
	defer mu.Unlock()
	sawDial := false
	for _, ev := range events {
		if strings.Contains(ev.Host, "super-secret-value") || strings.Contains(ev.Host, "?") {
			t.Fatalf("trace event leaked query/secret: %+v", ev)
		}
		if ev.Kind == "dial" {
			sawDial = true
			if !strings.HasPrefix(ev.LocalAddr, "127.0.0.1:") || !strings.HasPrefix(ev.RemoteAddr, "127.0.0.1:"+port) {
				t.Fatalf("expected actual kernel socket addrs in dial trace, got %+v", ev)
			}
		}
	}
	if !sawDial {
		t.Fatalf("expected at least one dial trace event")
	}
}

// TestSingleLabelLocalHostnameTraceFakeIPRejectionAndDottedCustomDNS 验证 M7：
// 1. 单标签主机名（如 Docker 容器名）走本地解析路径并写入 tracer（OHMYNET_NET_TRACE）；
// 2. 单标签主机名若解析到 fake-ip（198.18.0.0/15），必须被 ErrDNSFakeIPHijack 拒绝连接；
// 3. 带点的域名（如 app.example.com / host.local）绝不走单标签本地分支，仍强制走自建公共 DNS 解析器。
func TestSingleLabelLocalHostnameTraceFakeIPRejectionAndDottedCustomDNS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok-from-container")
	}))
	defer srv.Close()

	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu              sync.Mutex
		customDNSHits   int
		events          []netx.TraceEvent
		localLookupHits []string
		fakeIPHost      = "hijacked-container"
		goodHost        = "mock-mihomo"
	)
	dnsAddr := startLocalDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		mu.Lock()
		customDNSHits++
		mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			if q.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("127.0.0.1"),
				})
			}
		}
		_ = w.WriteMsg(m)
	})

	mgr := netx.NewManager(netx.Config{
		Sys:          referenceFixtureSysNet(),
		DNSUpstreams: []string{dnsAddr},
		Tracer: netx.NewTracer(false, nil, func(ev netx.TraceEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}),
		LocalHostLookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			mu.Lock()
			localLookupHits = append(localLookupHits, host)
			mu.Unlock()
			switch host {
			case fakeIPHost:
				return []netip.Addr{netip.MustParseAddr("198.18.0.55")}, nil
			case goodHost:
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			default:
				return nil, errors.New("unknown local host")
			}
		},
	})
	netx.SetManagerDialHookForTest(mgr, func(ctx context.Context, network, addr string, localAddr net.Addr) (net.Conn, error) {
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr == nil {
			if ip, parseErr := netip.ParseAddr(host); parseErr == nil && !ip.Unmap().IsLoopback() {
				t.Errorf("unexpected non-loopback dial attempt to %s (%s)", addr, network)
				return nil, errors.New("non-loopback dial forbidden in test")
			}
		}
		d := &net.Dialer{Timeout: 3 * time.Second, LocalAddr: localAddr}
		return d.DialContext(ctx, network, addr)
	})

	client := mgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout: 3 * time.Second,
		Family:  netx.FamilyV4,
	})

	// 1. 单标签名解析到 fake-ip -> 拒绝连接并返回 ErrDNSFakeIPHijack，同时已记录 system-local trace。
	if _, err := client.Get("http://" + fakeIPHost + ":" + port + "/version"); !errors.Is(err, netx.ErrDNSFakeIPHijack) {
		t.Fatalf("expected ErrDNSFakeIPHijack for single-label host resolving to fake-ip, got %v", err)
	}

	// 2. 单标签名解析到 127.0.0.1 -> 成功建连并输出 system-local DNS trace + dial trace。
	resp, err := client.Get("http://" + goodHost + ":" + port + "/version")
	if err != nil {
		t.Fatalf("single-label local host dial failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok-from-container" {
		t.Fatalf("unexpected response body %q", string(body))
	}

	// 3. 带点的域名（无论 .local 还是公网域名）绝不能调用 LocalHostLookup，必须走自建解析器。
	respDot, err := client.Get("http://mihomo.local:" + port + "/version")
	if err != nil {
		t.Fatalf("dotted host via custom DNS failed: %v", err)
	}
	_ = respDot.Body.Close()

	mu.Lock()
	defer mu.Unlock()
	if customDNSHits == 0 {
		t.Fatalf("expected dotted hostname to query custom DNS resolver")
	}
	for _, h := range localLookupHits {
		if strings.Contains(h, ".") {
			t.Fatalf("dotted hostname %q unexpectedly entered single-label local lookup path", h)
		}
	}
	sawFakeTrace := false
	sawGoodLocalDNSTrace := false
	for _, ev := range events {
		if ev.Kind == "dns" && ev.Proto == "system-local" && ev.Host == fakeIPHost && ev.RemoteAddr == "198.18.0.55" {
			sawFakeTrace = true
		}
		if ev.Kind == "dns" && ev.Proto == "system-local" && ev.Host == goodHost && ev.RemoteAddr == "127.0.0.1" {
			sawGoodLocalDNSTrace = true
		}
	}
	if !sawFakeTrace || !sawGoodLocalDNSTrace {
		t.Fatalf("expected system-local DNS trace events for single-label hosts, got %+v", events)
	}
}

func TestResolverLookupTXTAtServer(t *testing.T) {
	dnsAddr := startLocalDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			if q.Qtype == dns.TypeTXT && strings.EqualFold(q.Name, "_acme-challenge.example.com.") {
				m.Answer = append(m.Answer,
					&dns.TXT{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
						Txt: []string{"token-one"},
					},
					&dns.TXT{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
						Txt: []string{"token-", "two"},
					},
				)
			}
		}
		_ = w.WriteMsg(m)
	})

	res := netx.NewResolver([]string{dnsAddr}, netip.Addr{}, netip.Addr{}, 2*time.Second, nil)
	vals, err := res.LookupTXTAtServer(context.Background(), dnsAddr, "_acme-challenge.example.com")
	if err != nil {
		t.Fatalf("LookupTXTAtServer failed: %v", err)
	}
	if len(vals) != 2 || vals[0] != "token-one" || vals[1] != "token-two" {
		t.Fatalf("unexpected TXT values: %#v", vals)
	}

	// S7: SERVFAIL 必须返回错误，NXDOMAIN 视为尚无记录（nil, nil）
	errDNSAddr := startLocalDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 && strings.Contains(r.Question[0].Name, "servfail") {
			m.Rcode = dns.RcodeServerFailure
		} else {
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})
	if _, err := res.LookupTXTAtServer(context.Background(), errDNSAddr, "_acme-challenge.servfail.example.com"); err == nil {
		t.Fatalf("expected error on SERVFAIL rcode, got nil")
	}
	nxVals, err := res.LookupTXTAtServer(context.Background(), errDNSAddr, "_acme-challenge.missing.example.com")
	if err != nil || len(nxVals) != 0 {
		t.Fatalf("expected empty nil error on NXDOMAIN, got vals=%v err=%v", nxVals, err)
	}
}

// TestIsVirtualLinkUnifiedWithSelectPhysicalEgressAndOverrideScope 覆盖 M5 review-pre S5 与 S6：
//   - IsVirtualLink 与 SelectPhysicalEgress 使用同一套虚拟网卡判定（含 bridge、ovs-system、macvlan、ipvlan）；
//   - OVS 内部承载宿主机 LAN 的端口（非 ovs-system）被保留为合法物理出口；
//   - PhysicalEgressFor 指定网卡时不套用全局覆盖源 IP，仅空网卡名时套用。
func TestIsVirtualLinkUnifiedWithSelectPhysicalEgressAndOverrideScope(t *testing.T) {
	cases := []struct {
		name        string
		link        netx.LinkInfo
		wantVirtual bool
	}{
		{"physical_eth0", netx.LinkInfo{Name: "eth0", Type: "device", IsUp: true}, false},
		{"ovs_lan_internal", netx.LinkInfo{Name: "enp2s0-ovs", Type: "openvswitch", IsUp: true}, false},
		{"ovs_system_control", netx.LinkInfo{Name: "ovs-system", Type: "openvswitch", IsUp: true}, true},
		{"linux_bridge", netx.LinkInfo{Name: "br0", Type: "bridge", IsUp: true}, true},
		{"docker_bridge", netx.LinkInfo{Name: "docker0", Type: "bridge", IsUp: true}, true},
		{"macvlan", netx.LinkInfo{Name: "macvlan0", Type: "macvlan", IsUp: true}, true},
		{"ipvlan", netx.LinkInfo{Name: "ipvlan0", Type: "ipvlan", IsUp: true}, true},
		{"veth", netx.LinkInfo{Name: "veth12ab", Type: "veth", IsUp: true}, true},
		{"tun", netx.LinkInfo{Name: "Meta", Type: "tun", IsTUN: true, IsUp: true}, true},
		{"loopback", netx.LinkInfo{Name: "lo", Type: "loopback", IsLoopback: true, IsUp: true}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := netx.IsVirtualLink(tc.link); got != tc.wantVirtual {
				t.Fatalf("IsVirtualLink(%+v) = %v, want %v", tc.link, got, tc.wantVirtual)
			}
		})
	}

	// SelectPhysicalEgress 必须同样跳过 bridge/macvlan/ipvlan/ovs-system 默认路由，选中 OVS LAN 内部口
	sys := &fakeSysNet{
		links: []netx.LinkInfo{
			{Index: 1, Name: "lo", Type: "loopback", IsLoopback: true, IsUp: true},
			{Index: 2, Name: "br0", Type: "bridge", IsUp: true},
			{Index: 3, Name: "ovs-system", Type: "openvswitch", IsUp: true},
			{Index: 4, Name: "macvlan0", Type: "macvlan", IsUp: true},
			{Index: 5, Name: "ipvlan0", Type: "ipvlan", IsUp: true},
			{Index: 6, Name: "enp2s0-ovs", Type: "openvswitch", IsUp: true},
			{Index: 7, Name: "eth1", Type: "device", IsUp: true},
		},
		routes: []netx.RouteInfo{
			{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "br0", Metric: 10, Gw: netip.MustParseAddr("192.168.1.1")},
			{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 4, LinkName: "macvlan0", Metric: 20, Gw: netip.MustParseAddr("192.168.1.1")},
			{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 6, LinkName: "enp2s0-ovs", Metric: 100, Gw: netip.MustParseAddr("192.168.1.1")},
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 6, LinkName: "enp2s0-ovs", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			{LinkIndex: 7, LinkName: "eth1", IP: netip.MustParseAddr("192.168.1.20"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		},
	}

	eg, err := netx.SelectPhysicalEgress(sys)
	if err != nil {
		t.Fatalf("SelectPhysicalEgress: %v", err)
	}
	if eg.Interface != "enp2s0-ovs" {
		t.Fatalf("expected enp2s0-ovs, got %q", eg.Interface)
	}

	// S6：显式指定网卡 eth1 时不应被 OverrideSourceV4 覆盖；空网卡名才应用覆盖
	mgr := netx.NewManager(netx.Config{
		Sys:              sys,
		OverrideSourceV4: netip.MustParseAddr("192.168.1.99"),
	})
	defEg, err := mgr.PhysicalEgressFor("")
	if err != nil || defEg.IPv4 != netip.MustParseAddr("192.168.1.99") {
		t.Fatalf("expected override applied for empty iface, got %+v err=%v", defEg, err)
	}
	eth1Eg, err := mgr.PhysicalEgressFor("eth1")
	if err != nil || eth1Eg.IPv4 != netip.MustParseAddr("192.168.1.20") {
		t.Fatalf("S6: explicit interface must keep its own IPv4 192.168.1.20, got %+v err=%v", eth1Eg, err)
	}
}

type countingSysNet struct {
	mu         sync.Mutex
	inner      *fakeSysNet
	linksCalls int
}

func (c *countingSysNet) Links() ([]netx.LinkInfo, error) {
	c.mu.Lock()
	c.linksCalls++
	c.mu.Unlock()
	return c.inner.Links()
}

func (c *countingSysNet) Addrs(linkName string) ([]netx.IPAddrInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.Addrs(linkName)
}

func (c *countingSysNet) Routes(table int, family int) ([]netx.RouteInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.Routes(table, family)
}

func (c *countingSysNet) Rules(family int) ([]netx.RuleInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.Rules(family)
}

func (c *countingSysNet) RouteGet(dst, src netip.Addr) (netx.RouteLookupResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.RouteGet(dst, src)
}

func (c *countingSysNet) Neighbors(linkName string, family int) ([]netx.NeighInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner.Neighbors(linkName, family)
}

func (c *countingSysNet) LinksCalls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.linksCalls
}

func TestPhysicalEgressCacheTTLAndInvalidation(t *testing.T) {
	sys := &countingSysNet{inner: referenceFixtureSysNet()}
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	mgr := netx.NewManager(netx.Config{
		Sys:            sys,
		EgressCacheTTL: 4 * time.Second,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
	})

	eg1, err := mgr.PhysicalEgress()
	if err != nil {
		t.Fatalf("first PhysicalEgress: %v", err)
	}
	if sys.LinksCalls() != 1 {
		t.Fatalf("expected 1 SysNet.Links call, got %d", sys.LinksCalls())
	}
	// 修改返回对象不应污染内部缓存副本。
	eg1.Interface = "mutated"
	if len(eg1.AllIPv4) > 0 {
		eg1.AllIPv4[0].IP = netip.MustParseAddr("192.0.2.254")
	}

	// TTL 内再次调用应直接命中缓存，且返回隔离副本。
	clockMu.Lock()
	now = now.Add(2 * time.Second)
	clockMu.Unlock()
	eg2, err := mgr.PhysicalEgress()
	if err != nil {
		t.Fatalf("cached PhysicalEgress: %v", err)
	}
	if sys.LinksCalls() != 1 {
		t.Fatalf("expected cache hit with 1 Links call, got %d", sys.LinksCalls())
	}
	if eg2.Interface != "eth0" || eg2.IPv4 != netip.MustParseAddr("192.168.1.10") {
		t.Fatalf("cached egress was corrupted: %+v", eg2)
	}

	// 超过 TTL 后应重新枚举并感知底层地址变化。
	sys.mu.Lock()
	sys.inner.addrs = []netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.22"), PrefixLen: 24, Scope: netx.ScopeGlobal},
	}
	sys.mu.Unlock()
	clockMu.Lock()
	now = now.Add(3 * time.Second)
	clockMu.Unlock()

	eg3, err := mgr.PhysicalEgress()
	if err != nil {
		t.Fatalf("expired PhysicalEgress: %v", err)
	}
	if sys.LinksCalls() != 2 {
		t.Fatalf("expected refresh after TTL expiry (2 Links calls), got %d", sys.LinksCalls())
	}
	if eg3.IPv4 != netip.MustParseAddr("192.168.1.22") {
		t.Fatalf("expected refreshed IPv4 192.168.1.22, got %s", eg3.IPv4)
	}

	// 手动 InvalidateEgressCache 应立即失效缓存。
	sys.mu.Lock()
	sys.inner.addrs = []netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.33"), PrefixLen: 24, Scope: netx.ScopeGlobal},
	}
	sys.mu.Unlock()
	mgr.InvalidateEgressCache()

	eg4, err := mgr.PhysicalEgress()
	if err != nil {
		t.Fatalf("invalidated PhysicalEgress: %v", err)
	}
	if sys.LinksCalls() != 3 || eg4.IPv4 != netip.MustParseAddr("192.168.1.33") {
		t.Fatalf("expected immediate refresh after InvalidateEgressCache, calls=%d ip=%s", sys.LinksCalls(), eg4.IPv4)
	}

	// 拨号失败（例如连接被拒）应自动失效缓存，确保下一次查询立即刷新。
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp port: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	_, dialErr := mgr.DialTCP(context.Background(), closedAddr, netx.HTTPClientOptions{
		Timeout: 500 * time.Millisecond,
		Family:  netx.FamilyV4,
	})
	if dialErr == nil {
		t.Fatalf("expected DialTCP to closed port %s to fail", closedAddr)
	}

	sys.mu.Lock()
	sys.inner.addrs = []netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.44"), PrefixLen: 24, Scope: netx.ScopeGlobal},
	}
	sys.mu.Unlock()
	eg5, err := mgr.PhysicalEgress()
	if err != nil {
		t.Fatalf("post-dial-error PhysicalEgress: %v", err)
	}
	if sys.LinksCalls() != 4 || eg5.IPv4 != netip.MustParseAddr("192.168.1.44") {
		t.Fatalf("expected dial error to auto-invalidate egress cache, calls=%d ip=%s", sys.LinksCalls(), eg5.IPv4)
	}
}

func TestHTTPClientTransportPoolingAndCloseIdleConnections(t *testing.T) {
	var acceptedConns atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			acceptedConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	mgr := netx.NewManager(netx.Config{Sys: referenceFixtureSysNet()})

	opts := netx.HTTPClientOptions{
		Timeout: 3 * time.Second,
		Family:  netx.FamilyV4,
	}
	c1 := mgr.NewHTTPClient(opts)
	c2 := mgr.NewHTTPClient(opts)

	tr1, ok1 := c1.Transport.(*http.Transport)
	tr2, ok2 := c2.Transport.(*http.Transport)
	if !ok1 || !ok2 || tr1 != tr2 {
		t.Fatalf("expected identical pooled *http.Transport for equal options, got %p vs %p", tr1, tr2)
	}

	// DisableKeepAlives 或带单次回调/自定义 CA 时不得进入共享池。
	cNoKA := mgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:           3 * time.Second,
		Family:            netx.FamilyV4,
		DisableKeepAlives: true,
	})
	if cNoKA.Transport == c1.Transport {
		t.Fatalf("expected unpooled transport when DisableKeepAlives=true")
	}
	cCustom := mgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout: 3 * time.Second,
		Family:  netx.FamilyV4,
		CheckTargetIP: func(netip.Addr) error {
			return nil
		},
	})
	if cCustom.Transport == c1.Transport {
		t.Fatalf("expected unpooled transport when CheckTargetIP callback is provided")
	}

	// 两个独立的 NewHTTPClient 实例复用底层 Transport 后，连续两次请求应仅建立 1 条 TCP 连接。
	for _, cli := range []*http.Client{c1, c2} {
		resp, err := cli.Get(srv.URL)
		if err != nil {
			t.Fatalf("http GET via pooled client: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	if got := acceptedConns.Load(); got != 1 {
		t.Fatalf("expected 1 reused TCP connection across pooled clients, got %d", got)
	}

	// CloseIdleConnections 应清理池中空闲连接，下一次请求会重新建立新连接且正常工作。
	mgr.CloseIdleConnections()
	resp, err := c1.Get(srv.URL)
	if err != nil {
		t.Fatalf("http GET after CloseIdleConnections: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if got := acceptedConns.Load(); got < 2 {
		t.Fatalf("expected new TCP connection after CloseIdleConnections, got %d", got)
	}
}

func TestResolverHedgedParallelUpstreamsSkipsBlackhole(t *testing.T) {
	// 1. 构造一个静默丢包的黑洞 UDP 端口（绝不回包）作为第一个上游。
	blackholePC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole udp: %v", err)
	}
	defer func() { _ = blackholePC.Close() }()
	// 也占用同一端口的 TCP 监听但不读取/回包，防止快速触发 ECONNREFUSED 掩盖超时路径。
	blackholeTCP, err := net.Listen("tcp4", blackholePC.LocalAddr().String())
	if err == nil {
		defer func() { _ = blackholeTCP.Close() }()
	}
	blackholeAddr := blackholePC.LocalAddr().String()

	// 2. 构造第二个健康上游，立即返回合法公网测试 IP（RFC 5737 TEST-NET-3）。
	var secondHits atomic.Int64
	healthyAddr := startLocalDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		secondHits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			if q.Name == "hedged.example.com." && q.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.77"),
				})
			}
		}
		_ = w.WriteMsg(m)
	})

	// 超时设为 3 秒：若串行尝试黑洞上游会卡顿 3~6 秒；对冲并发应在 <1 秒内由第二个上游返回。
	res := netx.NewResolver([]string{blackholeAddr, healthyAddr}, netip.MustParseAddr("127.0.0.1"), netip.Addr{}, 3*time.Second, nil)
	start := time.Now()
	ips, err := res.LookupIP(context.Background(), "hedged.example.com", netx.FamilyV4)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("hedged LookupIP failed: %v", err)
	}
	if len(ips) != 1 || ips[0] != netip.MustParseAddr("203.0.113.77") {
		t.Fatalf("unexpected hedged IPs: %v", ips)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("expected hedged DNS to bypass blackholed first upstream quickly (<1.2s), took %v", elapsed)
	}
	if secondHits.Load() == 0 {
		t.Fatalf("expected healthy second upstream to answer")
	}

	// 3. 当首个上游健康响应迅速时，不应触发对第二个上游的冗余请求（保持确定性追踪语义）。
	secondHits.Store(0)
	primaryAddr := startLocalDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			if q.Name == "fast.example.com." && q.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.88"),
				})
			}
		}
		_ = w.WriteMsg(m)
	})
	resFast := netx.NewResolver([]string{primaryAddr, healthyAddr}, netip.MustParseAddr("127.0.0.1"), netip.Addr{}, 3*time.Second, nil)
	ipsFast, err := resFast.LookupIP(context.Background(), "fast.example.com", netx.FamilyV4)
	if err != nil || len(ipsFast) != 1 || ipsFast[0] != netip.MustParseAddr("203.0.113.88") {
		t.Fatalf("fast primary LookupIP = %v, %v", ipsFast, err)
	}
	if secondHits.Load() != 0 {
		t.Fatalf("expected healthy primary upstream not to hedge to second upstream, got %d hits", secondHits.Load())
	}
}

func TestManagerDialHookPropagatesToInternalResolver(t *testing.T) {
	dnsAddr := startLocalDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			if q.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("127.0.0.1"),
				})
			}
		}
		_ = w.WriteMsg(m)
	})

	mgr := netx.NewManager(netx.Config{
		Sys:          &fakeSysNet{},
		DNSUpstreams: []string{dnsAddr},
	})

	var hookDNSCalls atomic.Int32
	sentinel := errors.New("intercepted-internal-dns-dial")
	netx.SetManagerDialHookForTest(mgr, func(_ context.Context, network, addr string, _ net.Addr) (net.Conn, error) {
		if addr == dnsAddr {
			hookDNSCalls.Add(1)
			return nil, sentinel
		}
		return nil, errors.New("unexpected dial to " + addr + " (" + network + ")")
	})

	// 1. NewHTTPClient 解析带点域名时内部新建的 Resolver 必须继承 Manager 的拨号钩子。
	cli := mgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:      2 * time.Second,
		DNSUpstreams: []string{dnsAddr},
	})
	resp, err := cli.Get("http://dotted.example.test/")
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil || !errors.Is(err, sentinel) {
		t.Fatalf("expected NewHTTPClient dotted-host DNS dial intercepted by manager dial hook, got err=%v", err)
	}
	if got := hookDNSCalls.Load(); got == 0 {
		t.Fatalf("expected manager dial hook invoked for internal Resolver DNS dial, got 0 calls")
	}

	// 2. Manager.Resolver 与 ResolverWithUpstreams 同样继承拨号钩子。
	before := hookDNSCalls.Load()
	_, err = mgr.Resolver(2*time.Second).LookupIP(context.Background(), "dotted.example.test", netx.FamilyV4)
	if err == nil || !errors.Is(err, sentinel) || hookDNSCalls.Load() <= before {
		t.Fatalf("expected Manager.Resolver to inherit dial hook, got err=%v delta=%d", err, hookDNSCalls.Load()-before)
	}
}

func TestCheckDirectLANPeerAndZoneAwareLocalHostIP(t *testing.T) {
	t.Parallel()

	// 1. nil Manager / nil SysNet 均必须闭环拒绝并返回错误。
	var nilMgr *netx.Manager
	if isLocal, err := nilMgr.IsLocalHostIP(netip.MustParseAddr("192.168.1.50")); err == nil || isLocal {
		t.Fatalf("nil manager IsLocalHostIP expected error, got (%v, %v)", isLocal, err)
	}
	if ok, _, err := nilMgr.CheckDirectLANPeer(netip.MustParseAddr("192.168.1.50")); err == nil || ok {
		t.Fatalf("nil manager CheckDirectLANPeer expected error, got (%v, %v)", ok, err)
	}
	emptyMgr := &netx.Manager{}
	if ok, _, err := emptyMgr.CheckDirectLANPeer(netip.MustParseAddr("192.168.1.50")); err == nil || ok {
		t.Fatalf("nil sys CheckDirectLANPeer expected error, got (%v, %v)", ok, err)
	}

	physTrue := true
	physFalse := false
	sys := &fakeSysNet{
		links: []netx.LinkInfo{
			{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true, PhysicalDevice: &physFalse},
			{Index: 2, Name: "eth0", Type: "device", IsUp: true, PhysicalDevice: &physTrue},
			{Index: 3, Name: "docker0", Type: "bridge", IsUp: true, PhysicalDevice: &physFalse},
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:1::10"), PrefixLen: 64, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fe80::10"), PrefixLen: 64, Scope: 0x20},
			{LinkIndex: 3, LinkName: "docker0", IP: netip.MustParseAddr("fe80::42"), PrefixLen: 64, Scope: 0x20},
		},
	}
	mgr := netx.NewManager(netx.Config{Sys: sys})

	// 2. 链路本地 IPv6 按 zone 比较：fe80::42%eth0 与 docker0 的 fe80::42 不冲突；
	//    fe80::42%docker0 与 fe80::42%3（接口索引）命中本机拒绝。
	eth0Peer := netip.MustParseAddr("fe80::42%eth0")
	if isLocal, err := mgr.IsLocalHostIP(eth0Peer); err != nil || isLocal {
		t.Fatalf("fe80::42%%eth0 must not match docker0 local IP: (%v, %v)", isLocal, err)
	}
	if ok, reason, err := mgr.CheckDirectLANPeer(eth0Peer); err != nil || !ok {
		t.Fatalf("fe80::42%%eth0 expected allowed LAN peer, got (%v, %q, %v)", ok, reason, err)
	}
	for _, localLL := range []string{"fe80::42%docker0", "fe80::42%3", "fe80::10%eth0", "fe80::42"} {
		addr := netip.MustParseAddr(localLL)
		if isLocal, err := mgr.IsLocalHostIP(addr); err != nil || !isLocal {
			t.Fatalf("expected %s to match local NIC, got (%v, %v)", localLL, isLocal, err)
		}
		if ok, reason, err := mgr.CheckDirectLANPeer(addr); err != nil || ok || reason != "local_interface_ip" {
			t.Fatalf("expected %s rejected as local_interface_ip, got (%v, %q, %v)", localLL, ok, reason, err)
		}
	}

	// 3. 在链公网 IPv6、RFC 1918、ULA 放行；前缀外公网 IPv6 与公网 IPv4 拒绝。
	for _, allow := range []string{
		"192.168.1.50",
		"10.0.0.5",
		"fd00:1234::5",
		"2001:db8:1::50",
		"::ffff:192.168.1.50",
		"fe80::99%eth0",
	} {
		ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr(allow))
		if err != nil || !ok {
			t.Fatalf("expected %s allowed, got (%v, %q, %v)", allow, ok, reason, err)
		}
	}
	for _, deny := range []struct {
		ip     string
		reason string
	}{
		{"127.0.0.1", "loopback_or_unspecified"},
		{"::1", "loopback_or_unspecified"},
		{"192.168.1.10", "local_interface_ip"},
		{"2001:db8:1::10", "local_interface_ip"},
		{"2001:db8:99::50", "non_lan_peer"},
		{"203.0.113.50", "non_lan_peer"},
		{"::ffff:203.0.113.50", "non_lan_peer"},
	} {
		ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr(deny.ip))
		if err != nil || ok || reason != deny.reason {
			t.Fatalf("expected %s denied with %q, got (%v, %q, %v)", deny.ip, deny.reason, ok, reason, err)
		}
	}
}

func TestCheckDirectLANPeerExcludesVirtualInterfacesPublicV4AndCGNAT(t *testing.T) {
	t.Parallel()

	// 在临时目录构造真实 sysfs 拓扑（/sys/class/net/<if>/device、brif/*、bonding/slaves），
	// 验证网桥完全按真实拓扑判定，绝不按名称前缀猜测（如 br-lan 挂 eth0 为物理，custombridge 无物理口为虚拟）。
	sysRoot := t.TempDir()
	mustMkdir := func(rel string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(sysRoot, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite := func(rel, content string) {
		t.Helper()
		p := filepath.Join(sysRoot, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustMkdir("lo")
	mustMkdir("eth0/device")
	mustMkdir("br0/brif/eth0")
	mustMkdir("br-lan/brif/eth0")
	mustMkdir("bond0")
	mustWrite("bond0/bonding/slaves", "eth0\n")
	mustMkdir("brbond/brif/bond0")
	mustMkdir("docker0/brif/veth1234")
	mustMkdir("veth1234")
	mustMkdir("custombridge/brif")
	mustWrite("mihomo/tun_flags", "0x1001\n")
	mustMkdir("wg0")

	buildLink := func(idx int, name, typ string, isLoopback, isTUN bool) netx.LinkInfo {
		hasDev, brPorts, lowers, topoErr := netx.InspectSysfsLinkTopology(sysRoot, name)
		if topoErr != nil {
			t.Fatalf("InspectSysfsLinkTopology(%s): %v", name, topoErr)
		}
		phys := hasDev
		return netx.LinkInfo{
			Index:          idx,
			Name:           name,
			Type:           typ,
			IsUp:           true,
			IsLoopback:     isLoopback,
			IsTUN:          isTUN,
			BridgePorts:    brPorts,
			LowerLinks:     lowers,
			PhysicalDevice: &phys,
		}
	}

	sys := &fakeSysNet{
		links: []netx.LinkInfo{
			buildLink(1, "lo", "loopback", true, false),
			buildLink(2, "eth0", "device", false, false),
			buildLink(3, "br0", "bridge", false, false),
			buildLink(4, "docker0", "bridge", false, false),
			buildLink(5, "mihomo", "tun", false, true),
			buildLink(6, "wg0", "wireguard", false, false),
			buildLink(7, "veth1234", "veth", false, false),
			buildLink(8, "br-lan", "bridge", false, false),
			buildLink(9, "custombridge", "bridge", false, false),
			buildLink(10, "bond0", "bond", false, false),
			buildLink(11, "brbond", "bridge", false, false),
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 1, LinkName: "lo", IP: netip.MustParseAddr("127.0.0.1"), PrefixLen: 8},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:1::10"), PrefixLen: 64, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("203.0.113.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("198.51.100.10"), PrefixLen: 31, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("100.64.1.10"), PrefixLen: 16, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fe80::10"), PrefixLen: 64, Scope: 0x20},
			{LinkIndex: 3, LinkName: "br0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			{LinkIndex: 3, LinkName: "br0", IP: netip.MustParseAddr("fe80::30"), PrefixLen: 64, Scope: 0x20},
			{LinkIndex: 4, LinkName: "docker0", IP: netip.MustParseAddr("172.17.0.1"), PrefixLen: 16, Scope: netx.ScopeGlobal},
			{LinkIndex: 4, LinkName: "docker0", IP: netip.MustParseAddr("fe80::42"), PrefixLen: 64, Scope: 0x20},
			{LinkIndex: 5, LinkName: "mihomo", IP: netip.MustParseAddr("198.18.0.1"), PrefixLen: 16, Scope: netx.ScopeGlobal},
			{LinkIndex: 6, LinkName: "wg0", IP: netip.MustParseAddr("100.100.0.1"), PrefixLen: 16, Scope: netx.ScopeGlobal},
			{LinkIndex: 8, LinkName: "br-lan", IP: netip.MustParseAddr("10.10.20.1"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			{LinkIndex: 9, LinkName: "custombridge", IP: netip.MustParseAddr("172.20.0.1"), PrefixLen: 16, Scope: netx.ScopeGlobal},
			{LinkIndex: 11, LinkName: "brbond", IP: netip.MustParseAddr("10.10.30.1"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		},
	}
	mgr := netx.NewManager(netx.Config{Sys: sys})

	// 必须拒绝：虚拟网卡网段（docker0/custombridge/mihomo/wg0）、公网 IPv4（/24 与 /31）、CGNAT、虚拟/无 zone 链路本地。
	for _, peer := range []string{
		"172.17.0.5",
		"172.20.0.5",
		"198.18.0.2",
		"100.100.9.9",
		"100.64.1.99",
		"203.0.113.99",
		"198.51.100.11",
		"fe80::99%docker0",
		"fe80::99%custombridge",
		"fe80::99",
	} {
		ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr(peer))
		if err != nil || ok {
			t.Fatalf("virtual/public-v4/cgnat peer %s must be denied, got allowed=%v reason=%q err=%v", peer, ok, reason, err)
		}
	}

	// 必须放行：挂接物理网卡的网桥（br0、br-lan、brbond）、物理网卡公网 IPv6 /64、路由后的其他 RFC 1918 私网、ULA、物理 zone 链路本地。
	for _, peer := range []string{
		"192.168.1.50",
		"10.10.20.50",
		"10.10.30.50",
		"2001:db8:1::50",
		"10.99.88.77",
		"fd12:3456::50",
		"fe80::99%eth0",
		"fe80::99%br0",
	} {
		ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr(peer))
		if err != nil || !ok {
			t.Fatalf("physical LAN peer %s must be allowed, got allowed=%v reason=%q err=%v", peer, ok, reason, err)
		}
	}
}

func TestCheckDirectLANPeerFailsClosedWhenNoPhysicalLinksIdentified(t *testing.T) {
	t.Parallel()

	t.Run("zero_physical_links_denies_routed_private_and_local_subnet", func(t *testing.T) {
		physFalse := false
		sys := &fakeSysNet{
			links: []netx.LinkInfo{
				{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true, PhysicalDevice: &physFalse},
				{Index: 2, Name: "eth0", Type: "device", IsUp: true, PhysicalDevice: &physFalse},
				{Index: 3, Name: "docker0", Type: "bridge", IsUp: true, PhysicalDevice: &physFalse},
			},
			addrs: []netx.IPAddrInfo{
				{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
				{LinkIndex: 3, LinkName: "docker0", IP: netip.MustParseAddr("172.17.0.1"), PrefixLen: 16, Scope: netx.ScopeGlobal},
			},
		}
		mgr := netx.NewManager(netx.Config{Sys: sys})

		// 无法识别出任何物理网卡时，连经路由可达的私网对端 10.9.9.9 与本网段对端 192.168.1.50 都必须整体拒绝并返回 local_interface_lookup_failed。
		for _, peer := range []string{"10.9.9.9", "192.168.1.50"} {
			ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr(peer))
			if ok || reason != "local_interface_lookup_failed" || err == nil {
				t.Fatalf("with zero physical interfaces, peer %s must fail closed with local_interface_lookup_failed + err, got allowed=%v reason=%q err=%v", peer, ok, reason, err)
			}
		}
	})

	t.Run("unreadable_sysfs_root_fails_closed_for_all_peers", func(t *testing.T) {
		missingRoot := filepath.Join(t.TempDir(), "nonexistent-sys-class-net")
		sys := newUnreadableSysfsStaticAddrsSysNet(missingRoot)
		mgr := netx.NewManager(netx.Config{
			Sys:               sys,
			DirectLANCacheTTL: -1,
		})
		for _, peer := range []string{"10.9.9.9", "192.168.1.50"} {
			ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr(peer))
			if ok || reason != "local_interface_lookup_failed" || err == nil {
				t.Fatalf("unreadable sysfs root must deny peer %s with local_interface_lookup_failed + err, got allowed=%v reason=%q err=%v", peer, ok, reason, err)
			}
		}
		if _, _, _, err := netx.InspectSysfsLinkTopology(missingRoot, "eth0"); err == nil {
			t.Fatal("InspectSysfsLinkTopology on unreadable root must return error")
		}
	})
}

func TestCheckDirectLANPeerTreatsContainerAndLXCEgressAsPhysical(t *testing.T) {
	t.Parallel()
	physFalse := false

	for _, tc := range []struct {
		name     string
		linkType string
	}{
		{name: "lxc_veth_uplink", linkType: "veth"},
		{name: "container_macvlan_uplink", linkType: "macvlan"},
		{name: "container_ipvlan_uplink", linkType: "ipvlan"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys := &fakeSysNet{
				links: []netx.LinkInfo{
					{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true, PhysicalDevice: &physFalse},
					{Index: 2, Name: "eth0", Type: tc.linkType, IsUp: true, PhysicalDevice: &physFalse},
					{Index: 3, Name: "docker0", Type: "bridge", IsUp: true, PhysicalDevice: &physFalse},
					{Index: 4, Name: "wg0", Type: "wireguard", IsUp: true, PhysicalDevice: &physFalse},
					{Index: 5, Name: "mihomo", Type: "tun", IsUp: true, IsTUN: true, PhysicalDevice: &physFalse},
				},
				routes: []netx.RouteInfo{
					{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Metric: 100, Gw: netip.MustParseAddr("192.168.1.1")},
				},
				addrs: []netx.IPAddrInfo{
					{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
					{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:1::10"), PrefixLen: 64, Scope: netx.ScopeGlobal},
					{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fe80::10"), PrefixLen: 64, Scope: 0x20},
					{LinkIndex: 3, LinkName: "docker0", IP: netip.MustParseAddr("172.17.0.1"), PrefixLen: 16, Scope: netx.ScopeGlobal},
					{LinkIndex: 4, LinkName: "wg0", IP: netip.MustParseAddr("100.100.9.1"), PrefixLen: 24, Scope: netx.ScopeGlobal},
					{LinkIndex: 5, LinkName: "mihomo", IP: netip.MustParseAddr("198.18.0.1"), PrefixLen: 16, Scope: netx.ScopeGlobal},
				},
			}
			mgr := netx.NewManager(netx.Config{Sys: sys})

			for _, allow := range []string{"192.168.1.50", "2001:db8:1::50", "fe80::50%eth0", "10.0.0.5"} {
				ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr(allow))
				if err != nil || !ok {
					t.Fatalf("%s: LAN peer %s must be allowed, got allowed=%v reason=%q err=%v", tc.name, allow, ok, reason, err)
				}
			}
			for _, deny := range []string{"172.17.0.5", "100.100.9.9"} {
				ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr(deny))
				if err != nil || ok || reason != "virtual_interface_peer" {
					t.Fatalf("%s: virtual peer %s must be denied with virtual_interface_peer, got allowed=%v reason=%q err=%v", tc.name, deny, ok, reason, err)
				}
			}
			// mihomo fake-ip 地址在拓扑检查前即被拒绝为 fake_ip_peer。
			if ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr("198.18.0.2")); err != nil || ok || reason != "fake_ip_peer" {
				t.Fatalf("%s: fake-ip peer 198.18.0.2 must be denied with fake_ip_peer, got allowed=%v reason=%q err=%v", tc.name, ok, reason, err)
			}
			// 回退上联口的默认网关一律拒绝。
			if ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr("192.168.1.1")); err != nil || ok || reason != "fallback_uplink_gateway_peer" {
				t.Fatalf("%s: fallback uplink gateway 192.168.1.1 must be denied with fallback_uplink_gateway_peer, got (%v, %q, %v)", tc.name, ok, reason, err)
			}
		})
	}

	// 隧道（TUN / WireGuard）默认路由在任何情况下都不能被视为物理出口。
	t.Run("tunnel_only_default_route_never_physical", func(t *testing.T) {
		sys := &fakeSysNet{
			links: []netx.LinkInfo{
				{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true, PhysicalDevice: &physFalse},
				{Index: 2, Name: "wg0", Type: "wireguard", IsUp: true, PhysicalDevice: &physFalse},
				{Index: 3, Name: "mihomo", Type: "tun", IsUp: true, IsTUN: true, PhysicalDevice: &physFalse},
			},
			routes: []netx.RouteInfo{
				{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "wg0", Metric: 10, Gw: netip.MustParseAddr("10.8.0.1")},
				{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 3, LinkName: "mihomo", Metric: 5, Gw: netip.MustParseAddr("198.18.0.1")},
			},
			addrs: []netx.IPAddrInfo{
				{LinkIndex: 2, LinkName: "wg0", IP: netip.MustParseAddr("10.8.0.2"), PrefixLen: 24, Scope: netx.ScopeGlobal},
				{LinkIndex: 3, LinkName: "mihomo", IP: netip.MustParseAddr("198.18.0.2"), PrefixLen: 16, Scope: netx.ScopeGlobal},
			},
		}
		mgr := netx.NewManager(netx.Config{Sys: sys})
		ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr("10.9.9.9"))
		if ok || reason != "local_interface_lookup_failed" || err == nil {
			t.Fatalf("tunnel-only namespace must fail closed with local_interface_lookup_failed, got allowed=%v reason=%q err=%v", ok, reason, err)
		}
	})
}

func TestCheckDirectLANPeerShortTTLCacheAndInvalidation(t *testing.T) {
	t.Parallel()
	physTrue := true
	inner := &fakeSysNet{
		links: []netx.LinkInfo{
			{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true},
			{Index: 2, Name: "eth0", Type: "device", IsUp: true, PhysicalDevice: &physTrue},
		},
		routes: []netx.RouteInfo{
			{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Metric: 100, Gw: netip.MustParseAddr("192.168.1.1")},
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		},
	}
	sys := &countingSysNet{inner: inner}

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	mgr := netx.NewManager(netx.Config{
		Sys:               sys,
		EgressCacheTTL:    5 * time.Second,
		DirectLANCacheTTL: 5 * time.Second,
		Now:               nowFn,
	})

	// 首次校验加载拓扑并缓存；TTL 内的后续请求必须复用缓存，不再重复枚举网卡。
	if ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr("192.168.1.50")); err != nil || !ok {
		t.Fatalf("first CheckDirectLANPeer failed: (%v, %q, %v)", ok, reason, err)
	}
	callsAfterFirst := sys.LinksCalls()
	for range 4 {
		if ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr("192.168.1.51")); err != nil || !ok {
			t.Fatalf("cached CheckDirectLANPeer failed: (%v, %q, %v)", ok, reason, err)
		}
	}
	if got := sys.LinksCalls(); got != callsAfterFirst {
		t.Fatalf("expected direct-LAN topology cache hit within 5s TTL: calls=%d want %d", got, callsAfterFirst)
	}

	// 推进时钟越过 5s TTL 后必须自动刷新。
	clockMu.Lock()
	now = now.Add(6 * time.Second)
	clockMu.Unlock()
	if ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr("192.168.1.52")); err != nil || !ok {
		t.Fatalf("post-TTL CheckDirectLANPeer failed: (%v, %q, %v)", ok, reason, err)
	}
	callsAfterExpiry := sys.LinksCalls()
	if callsAfterExpiry <= callsAfterFirst {
		t.Fatalf("expected refresh after 5s TTL expiry: before=%d after=%d", callsAfterFirst, callsAfterExpiry)
	}

	// 主动失效出口/拓扑缓存后，即使未到 TTL 也必须立刻重读。
	mgr.InvalidateEgressCache()
	if ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr("192.168.1.53")); err != nil || !ok {
		t.Fatalf("post-invalidate CheckDirectLANPeer failed: (%v, %q, %v)", ok, reason, err)
	}
	if sys.LinksCalls() <= callsAfterExpiry {
		t.Fatalf("expected immediate refresh after InvalidateEgressCache: before=%d after=%d", callsAfterExpiry, sys.LinksCalls())
	}

	// TTL 内本机新增地址时，是否本机地址的判定必须实时生效（不滞后于 5s 拓扑缓存），且不重复枚举 Links。
	callsBeforeNewAddr := sys.LinksCalls()
	inner.addrs = append(inner.addrs, netx.IPAddrInfo{
		LinkIndex: 2,
		LinkName:  "eth0",
		IP:        netip.MustParseAddr("192.168.1.99"),
		PrefixLen: 24,
		Scope:     netx.ScopeGlobal,
	})
	if ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr("192.168.1.99")); err != nil || ok || reason != "local_interface_ip" {
		t.Fatalf("newly bound local IP within topology cache TTL must be rejected immediately as local_interface_ip, got (%v, %q, %v)", ok, reason, err)
	}
	if got := sys.LinksCalls(); got != callsBeforeNewAddr {
		t.Fatalf("topology cache should still be reused while checking live Addrs: linksCalls=%d want %d", got, callsBeforeNewAddr)
	}
}

func TestSelectPhysicalEgressAndDirectLANFallbackUplinkRules(t *testing.T) {
	t.Parallel()
	physFalse := false
	physTrue := true

	t.Run("docker_bridge_rejects_v4_and_v6_gateways_and_allows_sibling_container", func(t *testing.T) {
		sys := &fakeSysNet{
			links: []netx.LinkInfo{
				{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true, PhysicalDevice: &physFalse},
				{Index: 2, Name: "eth0", Type: "veth", IsUp: true, PhysicalDevice: &physFalse},
			},
			routes: []netx.RouteInfo{
				{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Metric: 100, Gw: netip.MustParseAddr("172.17.0.1")},
				{Table: netx.RouteTableMain, Family: netx.FamilyV6, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Metric: 100, Gw: netip.MustParseAddr("fd00:17::1")},
				{Table: netx.RouteTableMain, Family: netx.FamilyV6, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Metric: 200, Gw: netip.MustParseAddr("fe80::1")},
			},
			addrs: []netx.IPAddrInfo{
				{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("172.17.0.2"), PrefixLen: 16, Scope: netx.ScopeGlobal},
				{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fd00:17::2"), PrefixLen: 64, Scope: netx.ScopeGlobal},
				{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fe80::2"), PrefixLen: 64, Scope: 0x20},
			},
		}
		mgr := netx.NewManager(netx.Config{Sys: sys})

		for _, gw := range []string{"172.17.0.1", "fd00:17::1", "fe80::1%eth0"} {
			ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr(gw))
			if err != nil || ok || reason != "fallback_uplink_gateway_peer" {
				t.Fatalf("docker bridge fallback gateway %s must be denied with fallback_uplink_gateway_peer, got (%v, %q, %v)", gw, ok, reason, err)
			}
		}
		for _, peer := range []string{"172.17.0.3", "fd00:17::3"} {
			ok, reason, err := mgr.CheckDirectLANPeer(netip.MustParseAddr(peer))
			if err != nil || !ok {
				t.Fatalf("same-bridge sibling container %s must be allowed by topology design, got (%v, %q, %v)", peer, ok, reason, err)
			}
		}
	})

	t.Run("host_with_down_physical_link_never_falls_back_to_veth_or_macvlan", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			linkName string
			linkType string
			gw       string
			ip       string
		}{
			{name: "down_eth0_with_veth_default_route", linkName: "veth0", linkType: "veth", gw: "172.17.0.1", ip: "172.17.0.2"},
			{name: "down_eth0_with_macvlan_default_route", linkName: "macvlan0", linkType: "macvlan", gw: "192.168.1.1", ip: "192.168.1.20"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sys := &fakeSysNet{
					links: []netx.LinkInfo{
						{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true, PhysicalDevice: &physFalse},
						{Index: 2, Name: "eth0", Type: "device", IsUp: false, PhysicalDevice: &physTrue},
						{Index: 3, Name: tc.linkName, Type: tc.linkType, IsUp: true, PhysicalDevice: &physFalse},
					},
					routes: []netx.RouteInfo{
						{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 3, LinkName: tc.linkName, Metric: 100, Gw: netip.MustParseAddr(tc.gw)},
					},
					addrs: []netx.IPAddrInfo{
						{LinkIndex: 3, LinkName: tc.linkName, IP: netip.MustParseAddr(tc.ip), PrefixLen: 24, Scope: netx.ScopeGlobal},
					},
				}
				eg, err := netx.SelectPhysicalEgress(sys)
				if !errors.Is(err, netx.ErrNoPhysicalEgress) {
					t.Fatalf("%s: expected ErrNoPhysicalEgress when host has down non-virtual eth0, got egress=%+v err=%v", tc.name, eg, err)
				}
			})
		}
	})

	t.Run("unreadable_sysfs_root_does_not_break_links_while_denying_direct_lan", func(t *testing.T) {
		missingRoot := filepath.Join(t.TempDir(), "nonexistent-sys-class-net")
		sys := newUnreadableSysfsStaticAddrsSysNet(missingRoot)
		links, err := sys.Links()
		if err != nil {
			t.Fatalf("unreadable sysfs must NOT fail Links() for non-/sub callers, got err=%v", err)
		}
		if len(links) != 2 {
			t.Fatalf("expected 2 enriched links even when sysfs is unreadable, got %d", len(links))
		}
		for _, lk := range links {
			if !lk.TopologyUnreliable {
				t.Fatalf("expected link %q marked TopologyUnreliable when sysfs root is missing", lk.Name)
			}
		}
		mgr := netx.NewManager(netx.Config{
			Sys:               sys,
			DirectLANCacheTTL: -1,
		})
		for _, peer := range []string{"10.9.9.9", "192.168.1.50"} {
			ok, reason, checkErr := mgr.CheckDirectLANPeer(netip.MustParseAddr(peer))
			if ok || reason != "local_interface_lookup_failed" || checkErr == nil {
				t.Fatalf("unreadable sysfs must still fail closed for /sub peer %s, got (%v, %q, %v)", peer, ok, reason, checkErr)
			}
		}
	})

	t.Run("enrich_links_with_sysfs_topology_pure_paths", func(t *testing.T) {
		sysRoot := t.TempDir()
		// 构造物理网卡 eth0、网桥 br0（桥接 eth0）、TUN 网卡 utun0（带 tun_flags）。
		// gone0 在 sysfs 中不存在（模拟 netlink 与 sysfs 之间的瞬时消失 ENOENT）。
		// broken0 的 sysfs 路径是普通文件而非目录（模拟非 ENOENT 读取失败，触发 TopologyUnreliable）。
		if err := os.MkdirAll(filepath.Join(sysRoot, "eth0", "device"), 0o755); err != nil {
			t.Fatalf("mkdir eth0/device: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(sysRoot, "br0", "brif", "eth0"), 0o755); err != nil {
			t.Fatalf("mkdir br0/brif/eth0: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(sysRoot, "utun0"), 0o755); err != nil {
			t.Fatalf("mkdir utun0: %v", err)
		}
		if err := os.WriteFile(filepath.Join(sysRoot, "utun0", "tun_flags"), []byte("0x1001\n"), 0o644); err != nil {
			t.Fatalf("write utun0/tun_flags: %v", err)
		}
		if err := os.WriteFile(filepath.Join(sysRoot, "broken0"), []byte("not-a-dir"), 0o644); err != nil {
			t.Fatalf("write broken0 file: %v", err)
		}

		enriched := netx.EnrichLinksWithSysfsTopology(sysRoot, []netx.LinkInfo{
			{Index: 2, Name: "eth0", Type: "device", IsUp: true},
			{Index: 3, Name: "br0", Type: "bridge", IsUp: true},
			{Index: 4, Name: "utun0", Type: "device", IsUp: true},
			{Index: 5, Name: "gone0", Type: "veth", IsUp: true},
			{Index: 6, Name: "broken0", Type: "device", IsUp: true},
		})
		byName := make(map[string]netx.LinkInfo, len(enriched))
		for _, lk := range enriched {
			byName[lk.Name] = lk
		}
		if _, exists := byName["gone0"]; exists {
			t.Fatalf("expected ENOENT transient link gone0 to be skipped, got %+v", byName["gone0"])
		}
		if eth0, ok := byName["eth0"]; !ok || eth0.PhysicalDevice == nil || !*eth0.PhysicalDevice || eth0.TopologyUnreliable {
			t.Fatalf("expected eth0 physical=true reliable, got %+v", eth0)
		}
		if br0, ok := byName["br0"]; !ok || len(br0.BridgePorts) != 1 || br0.BridgePorts[0] != "eth0" || br0.TopologyUnreliable {
			t.Fatalf("expected br0 bridgePorts=[eth0], got %+v", br0)
		}
		if utun0, ok := byName["utun0"]; !ok || !utun0.IsTUN || utun0.TopologyUnreliable {
			t.Fatalf("expected utun0 IsTUN=true via tun_flags, got %+v", utun0)
		}
		if broken0, ok := byName["broken0"]; !ok || !broken0.TopologyUnreliable {
			t.Fatalf("expected broken0 TopologyUnreliable=true on non-ENOENT sysfs error, got %+v", broken0)
		}
	})

	t.Run("unreliable_topology_keeps_egress_working_and_denies_direct_lan", func(t *testing.T) {
		sys := &fakeSysNet{
			links: []netx.LinkInfo{
				{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true, TopologyUnreliable: true},
				{Index: 2, Name: "eth0", Type: "device", IsUp: true, TopologyUnreliable: true},
			},
			routes: []netx.RouteInfo{
				{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Metric: 100, Gw: netip.MustParseAddr("192.168.1.1")},
			},
			addrs: []netx.IPAddrInfo{
				{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			},
		}
		eg, err := netx.SelectPhysicalEgress(sys)
		if err != nil || eg == nil || eg.Interface != "eth0" || eg.IPv4 != netip.MustParseAddr("192.168.1.10") {
			t.Fatalf("SelectPhysicalEgress must still select eth0 when sysfs topology is unreliable, got egress=%+v err=%v", eg, err)
		}
		physLinks, err := netx.ListPhysicalLinks(sys)
		if err != nil || len(physLinks) != 1 || physLinks[0].Name != "eth0" {
			t.Fatalf("ListPhysicalLinks must still return eth0 when sysfs topology is unreliable, got %+v err=%v", physLinks, err)
		}
		mgr := netx.NewManager(netx.Config{Sys: sys})
		for _, peer := range []string{"192.168.1.50", "10.9.9.9"} {
			ok, reason, checkErr := mgr.CheckDirectLANPeer(netip.MustParseAddr(peer))
			if ok || reason != "local_interface_lookup_failed" || checkErr == nil {
				t.Fatalf("unreliable topology must fail closed for /sub peer %s, got (%v, %q, %v)", peer, ok, reason, checkErr)
			}
		}
	})

	t.Run("container_with_kernel_fallback_tunnels_still_selects_veth_uplink", func(t *testing.T) {
		for _, tc := range []struct {
			ifName string
			ifType string
		}{
			{ifName: "erspan0", ifType: "erspan"},
			{ifName: "ip6erspan0", ifType: "ip6erspan"},
			{ifName: "ip6gretap0", ifType: "ip6gretap"},
			{ifName: "ip_vti0", ifType: "vti"},
			{ifName: "ip6_vti0", ifType: "vti6"},
			{ifName: "geneve0", ifType: "geneve"},
			{ifName: "bareudp0", ifType: "bareudp"},
			{ifName: "gtp0", ifType: "gtp"},
			{ifName: "macvtap0", ifType: "macvtap"},
			{ifName: "ipvtap0", ifType: "ipvtap"},
			{ifName: "nk0", ifType: "netkit"},
		} {
			t.Run(tc.ifType, func(t *testing.T) {
				sys := &fakeSysNet{
					links: []netx.LinkInfo{
						{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true, PhysicalDevice: &physFalse},
						{Index: 2, Name: "eth0", Type: "veth", IsUp: true, PhysicalDevice: &physFalse},
						{Index: 3, Name: tc.ifName, Type: tc.ifType, IsUp: false, PhysicalDevice: &physFalse},
					},
					routes: []netx.RouteInfo{
						{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Metric: 100, Gw: netip.MustParseAddr("192.168.1.1")},
					},
					addrs: []netx.IPAddrInfo{
						{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
					},
				}
				eg, err := netx.SelectPhysicalEgress(sys)
				if err != nil || eg == nil || eg.Interface != "eth0" || !eg.FallbackUplink {
					t.Fatalf("with kernel fallback device %s(%s), expected fallback egress eth0, got egress=%+v err=%v", tc.ifName, tc.ifType, eg, err)
				}
				mgr := netx.NewManager(netx.Config{Sys: sys})
				if ok, reason, checkErr := mgr.CheckDirectLANPeer(netip.MustParseAddr("192.168.1.50")); checkErr != nil || !ok {
					t.Fatalf("with %s(%s), LAN peer must be allowed, got (%v, %q, %v)", tc.ifName, tc.ifType, ok, reason, checkErr)
				}
				if ok, reason, checkErr := mgr.CheckDirectLANPeer(netip.MustParseAddr("192.168.1.1")); checkErr != nil || ok || reason != "fallback_uplink_gateway_peer" {
					t.Fatalf("with %s(%s), fallback gateway must be denied, got (%v, %q, %v)", tc.ifName, tc.ifType, ok, reason, checkErr)
				}
			})
		}
	})
}

// unreadableSysfsStaticAddrsSysNet 使用静态网卡与地址列表叠加指定 sysfs 根目录的拓扑读取，
// 全程不调用真实 LinuxSysNet / netlink，避免测试触碰宿主机网卡表。
type unreadableSysfsStaticAddrsSysNet struct {
	sysNetRoot string
	rawLinks   []netx.LinkInfo
	addrs      []netx.IPAddrInfo
}

func newUnreadableSysfsStaticAddrsSysNet(sysNetRoot string) *unreadableSysfsStaticAddrsSysNet {
	return &unreadableSysfsStaticAddrsSysNet{
		sysNetRoot: sysNetRoot,
		rawLinks: []netx.LinkInfo{
			{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true},
			{Index: 2, Name: "eth0", Type: "device", IsUp: true},
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		},
	}
}

func (s *unreadableSysfsStaticAddrsSysNet) Links() ([]netx.LinkInfo, error) {
	return netx.EnrichLinksWithSysfsTopology(s.sysNetRoot, s.rawLinks), nil
}

func (s *unreadableSysfsStaticAddrsSysNet) Addrs(linkName string) ([]netx.IPAddrInfo, error) {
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

func (s *unreadableSysfsStaticAddrsSysNet) Routes(int, int) ([]netx.RouteInfo, error) {
	return nil, nil
}

func (s *unreadableSysfsStaticAddrsSysNet) Rules(int) ([]netx.RuleInfo, error) { return nil, nil }

func (s *unreadableSysfsStaticAddrsSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{}, nil
}

func (s *unreadableSysfsStaticAddrsSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) {
	return nil, nil
}
