package netx_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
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

func TestManagerLocalGlobalIPv6Prefixes(t *testing.T) {
	sys := referenceFixtureSysNet()
	// S9: 添加非物理出口网卡（docker0/wg0）与过宽前缀（/32），应全部被过滤，仅保留物理出口网卡上的 >= /48 前缀
	sys.links = append(sys.links,
		netx.LinkInfo{Index: 10, Name: "docker0", Type: "bridge", IsUp: true},
		netx.LinkInfo{Index: 11, Name: "wg0", Type: "wireguard", IsUp: true},
	)
	sys.addrs = append(sys.addrs,
		netx.IPAddrInfo{LinkIndex: 10, LinkName: "docker0", IP: netip.MustParseAddr("2001:db8:d0c::1"), PrefixLen: 64, Scope: netx.ScopeGlobal},
		netx.IPAddrInfo{LinkIndex: 11, LinkName: "wg0", IP: netip.MustParseAddr("2001:db8:999::1"), PrefixLen: 64, Scope: netx.ScopeGlobal},
		netx.IPAddrInfo{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:2::1"), PrefixLen: 32, Scope: netx.ScopeGlobal},
	)
	mgr := netx.NewManager(netx.Config{
		Sys: sys,
	})
	prefixes, err := mgr.LocalGlobalIPv6Prefixes()
	if err != nil {
		t.Fatalf("LocalGlobalIPv6Prefixes failed: %v", err)
	}
	if len(prefixes) != 1 || prefixes[0].String() != "2001:db8:1::/64" {
		t.Fatalf("unexpected local global IPv6 prefixes: %v", prefixes)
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
