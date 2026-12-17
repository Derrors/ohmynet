package netdiag_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/miekg/dns"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	pblogger "ganigeorgiev.com/pocketbase/pocketbase/tools/logger"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/router"
)

type fakeSysNet struct {
	mu       sync.RWMutex
	links    []netx.LinkInfo
	addrs    []netx.IPAddrInfo
	routes   []netx.RouteInfo
	rules    []netx.RuleInfo
	routeGet func(dst, src netip.Addr) (netx.RouteLookupResult, error)
}

func (f *fakeSysNet) Links() ([]netx.LinkInfo, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return append([]netx.LinkInfo(nil), f.links...), nil
}

func (f *fakeSysNet) Addrs(linkName string) ([]netx.IPAddrInfo, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]netx.IPAddrInfo, 0, len(f.addrs))
	for _, a := range f.addrs {
		if linkName == "" || a.LinkName == linkName {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakeSysNet) Routes(table, family int) ([]netx.RouteInfo, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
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
	f.mu.RLock()
	defer f.mu.RUnlock()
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
	f.mu.RLock()
	fn := f.routeGet
	f.mu.RUnlock()
	if fn != nil {
		return fn(dst, src)
	}
	return netx.RouteLookupResult{LinkName: "eth0", Table: netx.RouteTableMain}, nil
}

func (f *fakeSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return nil, nil }

type fakeUPnP struct {
	mu     sync.Mutex
	report *netdiag.RouterReport
	err    error
}

func (u *fakeUPnP) DiscoverAndQuery(context.Context) (*netdiag.RouterReport, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.err != nil {
		return nil, u.err
	}
	cp := *u.report
	return &cp, nil
}

func (u *fakeUPnP) ExternalIPv4(ctx context.Context) (netip.Addr, error) {
	r, err := u.DiscoverAndQuery(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	return netip.ParseAddr(r.WANIPv4)
}

type fakeEcho struct {
	mu    sync.Mutex
	v4    netdiag.EchoSummary
	v6    netdiag.EchoSummary
	calls atomic.Int32
	delay time.Duration
}

func (e *fakeEcho) QueryPublicIP(ctx context.Context, family int, _ []string, _, _ netip.Addr, _ []string) netdiag.EchoSummary {
	e.calls.Add(1)
	if e.delay > 0 {
		select {
		case <-time.After(e.delay):
		case <-ctx.Done():
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if family == netx.FamilyV6 {
		return e.v6
	}
	return e.v4
}

func startLocalDNS(t *testing.T, answerV4 string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	addr := pc.LocalAddr().String()
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			for _, q := range r.Question {
				if q.Qtype == dns.TypeA {
					m.Answer = append(m.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.ParseIP(answerV4),
					})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })
	return addr
}

func newTestApp(t *testing.T) core.App {
	t.Helper()
	return pbtest.NewAppAt(t, filepath.Join(t.TempDir(), "pb_data"))
}

func referenceSysNet() *fakeSysNet {
	return &fakeSysNet{
		links: []netx.LinkInfo{
			{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true},
			{Index: 2, Name: "eth0", Type: "device", IsUp: true},
			{Index: 7, Name: "Meta", Type: "tun", IsTUN: true, IsUp: true},
		},
		routes: []netx.RouteInfo{
			{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, Gw: netip.MustParseAddr("192.168.1.1"), LinkIndex: 2, LinkName: "eth0", Metric: 100},
			{Table: netx.RouteTableMain, Family: netx.FamilyV6, IsDefault: true, Gw: netip.MustParseAddr("fe80::1"), LinkIndex: 2, LinkName: "eth0", Metric: 100},
		},
		rules: []netx.RuleInfo{
			{Family: netx.FamilyV4, Priority: 11, Table: 11, Src: netip.MustParsePrefix("192.168.1.10/32")},
			{Family: netx.FamilyV4, Priority: 9002, Table: 2022, IifName: "lo"},
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:1::99"), PrefixLen: 64, Scope: netx.ScopeGlobal, Temporary: true, ValidLft: 99999},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:1::10"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 7200},
		},
		routeGet: func(dst, src netip.Addr) (netx.RouteLookupResult, error) {
			if !src.IsValid() {
				return netx.RouteLookupResult{LinkIndex: 7, LinkName: "Meta", Table: 2022}, nil
			}
			return netx.RouteLookupResult{LinkIndex: 2, LinkName: "eth0", Table: 11, Src: src}, nil
		},
	}
}

func TestReferenceEnvironmentDiagnosisAndPrefixChange(t *testing.T) {
	app := newTestApp(t)
	auditSvc := audit.NewService(app, nil)
	dnsAddr := startLocalDNS(t, "203.0.113.10")
	sys := referenceSysNet()
	netMgr := netx.NewManager(netx.Config{
		Sys:              sys,
		DNSUpstreams:     []string{dnsAddr},
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
	})

	// 持久化测试 DNS 上游避免访问真实公网 DNS。
	cfg := netdiag.DefaultSettings()
	cfg.DNSUpstreams = []string{dnsAddr}
	if _, _, err := netdiag.SaveSettings(app, cfg); err != nil {
		t.Fatalf("save settings: %v", err)
	}

	echo := &fakeEcho{
		v4: netdiag.EchoSummary{Status: netdiag.EchoStatusOK, IP: "203.0.113.50", Consistent: true},
		v6: netdiag.EchoSummary{Status: netdiag.EchoStatusOK, IP: "2001:db8:1::10", Consistent: true},
	}
	upnp := &fakeUPnP{
		report: &netdiag.RouterReport{
			Discovered:       true,
			SenderIP:         "192.168.1.1",
			IsDefaultGateway: true,
			Manufacturer:     "ExampleNet",
			ModelName:        "RouterX",
			WANIPv4:          "192.168.1.2",
			ConnectionStatus: "Connected",
			ConnectionType:   "IP_Routed",
		},
	}

	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	svc := netdiag.NewService(netdiag.ServiceConfig{
		App:    app,
		NetMgr: netMgr,
		UPnP:   upnp,
		Echo:   echo,
		Audit:  auditSvc,
		SystemDNSProber: func(context.Context, string) ([]netip.Addr, bool, error) {
			return []netip.Addr{netip.MustParseAddr("198.18.0.12")}, true, nil
		},
		ManualCooldown: 60 * time.Second,
		Now:            func() time.Time { return now },
	})

	rec1, err := svc.Run(context.Background(), netdiag.TriggerManual, "admin1", "192.0.2.1")
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	p1 := rec1.Profile
	if p1.Egress.Interface != "eth0" {
		t.Fatalf("expected egress eth0, got %q", p1.Egress.Interface)
	}
	if !p1.TUN.Present || !p1.TUN.HijacksUnicast || !p1.TUN.HijacksMulticast || !p1.TUN.BoundRestoresPhysical {
		t.Fatalf("unexpected TUN report: %+v", p1.TUN)
	}
	if p1.NAT.Type != netdiag.NATDoubleNAT || p1.NAT.HasPublicIPv4 {
		t.Fatalf("expected double_nat without public IPv4, got %+v", p1.NAT)
	}
	if !p1.IPv6.Available || p1.IPv6.PreferredStable != "2001:db8:1::10" || !p1.IPv6.EgressMatchesLocal || p1.IPv6.PrefixChanged {
		t.Fatalf("unexpected IPv6 report: %+v", p1.IPv6)
	}
	if p1.DNS.SystemStatus != netdiag.DNSStatusHijacked || !p1.DNS.SystemFakeIPHijacked || !p1.DNS.CustomHealthy {
		t.Fatalf("unexpected DNS report: %+v", p1.DNS)
	}

	// 检查暴露路径结论
	pathMap := map[string]bool{}
	for _, ep := range p1.ExposurePaths {
		pathMap[ep.Path] = ep.Available
	}
	if !pathMap[netdiag.PathFRP] || !pathMap[netdiag.PathIPv6Direct] || pathMap[netdiag.PathPortForward] {
		t.Fatalf("unexpected exposure paths: %+v", p1.ExposurePaths)
	}

	// 检查推荐建议包含双重 NAT、组播劫持、fake-ip DNS
	recCodes := map[string]bool{}
	for _, r := range p1.Recommendations {
		recCodes[r.Code] = true
	}
	for _, want := range []string{netdiag.RecDoubleNATBridgeONT, netdiag.RecTUNHijacksMulticast, netdiag.RecDNSFakeIPDetected} {
		if !recCodes[want] {
			t.Fatalf("missing recommendation code %q in %+v", want, p1.Recommendations)
		}
	}

	// 模拟 ISP 下发新的 IPv6 PD 前缀（2001:db8:2::/64），冷却期过后再次诊断应检测到前缀变化。
	now = now.Add(65 * time.Second)
	sys.mu.Lock()
	sys.addrs = []netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:2::10"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 7200},
	}
	sys.mu.Unlock()
	echo.mu.Lock()
	echo.v6 = netdiag.EchoSummary{Status: netdiag.EchoStatusOK, IP: "2001:db8:2::10", Consistent: true}
	echo.mu.Unlock()

	rec2, err := svc.Run(context.Background(), netdiag.TriggerManual, "admin1", "192.0.2.1")
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if !rec2.Profile.IPv6.PrefixChanged || rec2.Profile.IPv6.PreviousPrefix != "2001:db8:1::/64" || rec2.Profile.IPv6.Prefix != "2001:db8:2::/64" {
		t.Fatalf("expected IPv6 prefix change detection, got %+v", rec2.Profile.IPv6)
	}

	// 验证 Latest(ctx) Go 接口返回最新画像。
	latest, err := svc.Latest(context.Background())
	if err != nil || latest.IPv6.Prefix != "2001:db8:2::/64" {
		t.Fatalf("Latest(ctx) = %+v, %v", latest, err)
	}

	// 验证前缀变化已记录审计日志。
	logs, err := auditSvc.Query(context.Background(), audit.QueryFilter{Action: "netdiag.ipv6_prefix_changed"})
	if err != nil || logs.TotalItems != 1 {
		t.Fatalf("expected 1 ipv6_prefix_changed audit event, got %+v err=%v", logs, err)
	}
}

type handlerRoundTripper struct {
	h http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.h.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func TestReadOnlyUPnPWhitelistAndSOAPAudit(t *testing.T) {
	var (
		mu          sync.Mutex
		seenActions []string
		serverHits  atomic.Int32
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverHits.Add(1)
		switch r.URL.Path {
		case "/desc.xml":
			_, _ = io.WriteString(w, `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Test IGD</friendlyName>
    <manufacturer>ExampleRouter</manufacturer>
    <modelName>ER-100</modelName>
    <deviceList>
      <device>
        <serviceList>
          <service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
            <controlURL>/ctrl/wan</controlURL>
          </service>
        </serviceList>
      </device>
    </deviceList>
  </device>
</root>`)
		case "/ctrl/wan":
			sa := r.Header.Get("SOAPAction")
			mu.Lock()
			seenActions = append(seenActions, sa)
			mu.Unlock()
			switch {
			case strings.Contains(sa, netdiag.ActionGetExternalIPAddress):
				_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewExternalIPAddress>192.168.1.2</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`)
			case strings.Contains(sa, netdiag.ActionGetStatusInfo):
				_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetStatusInfoResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewConnectionStatus>Connected</NewConnectionStatus><NewUptime>3600</NewUptime></u:GetStatusInfoResponse></s:Body></s:Envelope>`)
			case strings.Contains(sa, netdiag.ActionGetConnectionTypeInfo):
				_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetConnectionTypeInfoResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewConnectionType>IP_Routed</NewConnectionType></u:GetConnectionTypeInfoResponse></s:Body></s:Envelope>`)
			default:
				http.Error(w, "unexpected action", http.StatusBadRequest)
			}
		case "/redirect-desc.xml":
			http.Redirect(w, r, "http://127.0.0.1:8787/api/health", http.StatusFound)
		case "/cross-host-ctrl.xml":
			_, _ = io.WriteString(w, `<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>http://127.0.0.1:8787/evil</controlURL></service></serviceList></device></root>`)
		case "/cross-port-ctrl.xml":
			_, _ = io.WriteString(w, `<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>http://192.168.1.1:9999/ctrl/wan</controlURL></service></serviceList></device></root>`)
		case "/redirect-ctrl-desc.xml":
			_, _ = io.WriteString(w, `<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/redirect-ctrl</controlURL></service></serviceList></device></root>`)
		case "/redirect-ctrl":
			http.Redirect(w, r, "http://192.168.1.1:52869/ctrl/wan", http.StatusTemporaryRedirect)
		default:
			http.NotFound(w, r)
		}
	})

	egress := &netx.EgressInfo{
		Interface:  "eth0",
		IPv4:       netip.MustParseAddr("192.168.1.10"),
		IPv4Prefix: 24,
		GatewayV4:  netip.MustParseAddr("192.168.1.1"),
	}
	mgr := netx.NewManager(netx.Config{Sys: referenceSysNet()})
	client := netdiag.NewReadOnlyUPnPClient(mgr, nil)
	client.SetHTTPClientFactoryForTest(func(netip.Addr) *http.Client {
		return &http.Client{Transport: handlerRoundTripper{h: handler}}
	})
	var logged []netdiag.SOAPCallLog
	client.SetSOAPCallHookForTest(func(l netdiag.SOAPCallLog) {
		logged = append(logged, l)
	})

	// 1. 合法默认网关 IGD：来源、子网、网关、同源与只读白名单全部通过
	rep, err := client.QueryDescriptionURL(context.Background(), "http://192.168.1.1:52869/desc.xml", netip.MustParseAddr("192.168.1.1"), egress, true)
	if err != nil {
		t.Fatalf("QueryDescriptionURL valid gateway: %v", err)
	}
	if !rep.Discovered || !rep.IsDefaultGateway || rep.SenderIP != "192.168.1.1" || rep.Manufacturer != "ExampleRouter" || rep.WANIPv4 != "192.168.1.2" || rep.ConnectionStatus != "Connected" || rep.ConnectionType != "IP_Routed" || rep.UptimeSeconds != 3600 {
		t.Fatalf("unexpected UPnP report: %+v", rep)
	}
	if len(logged) != 3 || len(seenActions) != 3 {
		t.Fatalf("expected 3 read-only SOAP calls, got logged=%d server=%d", len(logged), len(seenActions))
	}

	// 2. 验证任何非白名单动作在发包前即被拒绝（服务端不会收到请求）。
	hitsBefore := serverHits.Load()
	_, err = client.CallReadOnlySOAP(context.Background(), nil, "http://192.168.1.1:52869/ctrl/wan", "urn:schemas-upnp-org:service:WANIPConnection:1", "MutateRouterState")
	if !errors.Is(err, netdiag.ErrActionNotAllowed) {
		t.Fatalf("expected ErrActionNotAllowed for non-whitelisted action, got %v", err)
	}
	if serverHits.Load() != hitsBefore {
		t.Fatalf("non-whitelisted SOAP action must be blocked before sending any HTTP request")
	}

	// 3. B1 安全用例：全部伪造来源、主机名、回环 SSRF、跨子网、跨源 controlURL、重定向与非网关 upnp_wan 必须被拒！
	t.Run("B1_rejects_spoofed_sender", func(t *testing.T) {
		before := serverHits.Load()
		_, err := client.QueryDescriptionURL(context.Background(), "http://192.168.1.1:52869/desc.xml", netip.MustParseAddr("192.168.1.50"), egress, false)
		if !errors.Is(err, netdiag.ErrUntrustedSSDPOrigin) {
			t.Fatalf("expected ErrUntrustedSSDPOrigin for mismatched sender, got %v", err)
		}
		if serverHits.Load() != before {
			t.Fatalf("must reject spoofed sender before making HTTP request")
		}
	})

	t.Run("B1_rejects_hostname_location", func(t *testing.T) {
		before := serverHits.Load()
		_, err := client.QueryDescriptionURL(context.Background(), "http://router.example.com:52869/desc.xml", netip.MustParseAddr("192.168.1.1"), egress, false)
		if !errors.Is(err, netdiag.ErrUntrustedSSDPOrigin) {
			t.Fatalf("expected ErrUntrustedSSDPOrigin for hostname LOCATION, got %v", err)
		}
		if serverHits.Load() != before {
			t.Fatalf("must reject hostname LOCATION before making HTTP request")
		}
	})

	t.Run("B1_rejects_loopback_location", func(t *testing.T) {
		before := serverHits.Load()
		_, err := client.QueryDescriptionURL(context.Background(), "http://127.0.0.1:8787/desc.xml", netip.MustParseAddr("127.0.0.1"), egress, false)
		if !errors.Is(err, netdiag.ErrUntrustedSSDPOrigin) {
			t.Fatalf("expected ErrUntrustedSSDPOrigin for loopback LOCATION, got %v", err)
		}
		if serverHits.Load() != before {
			t.Fatalf("must reject loopback LOCATION before making HTTP request")
		}
	})

	t.Run("B1_rejects_out_of_subnet_sender", func(t *testing.T) {
		before := serverHits.Load()
		_, err := client.QueryDescriptionURL(context.Background(), "http://10.0.0.1:52869/desc.xml", netip.MustParseAddr("10.0.0.1"), egress, false)
		if !errors.Is(err, netdiag.ErrUntrustedSSDPOrigin) {
			t.Fatalf("expected ErrUntrustedSSDPOrigin for out-of-subnet sender, got %v", err)
		}
		if serverHits.Load() != before {
			t.Fatalf("must reject out-of-subnet sender before making HTTP request")
		}
	})

	t.Run("B1_rejects_cross_host_and_cross_port_controlURL", func(t *testing.T) {
		for _, path := range []string{"/cross-host-ctrl.xml", "/cross-port-ctrl.xml"} {
			loggedBefore := len(logged)
			_, err := client.QueryDescriptionURL(context.Background(), "http://192.168.1.1:52869"+path, netip.MustParseAddr("192.168.1.1"), egress, false)
			if !errors.Is(err, netdiag.ErrControlURLOriginMismatch) {
				t.Fatalf("%s: expected ErrControlURLOriginMismatch, got %v", path, err)
			}
			if len(logged) != loggedBefore {
				t.Fatalf("%s: must block cross-origin controlURL before issuing any SOAP call", path)
			}
		}
	})

	t.Run("B1_rejects_http_redirects", func(t *testing.T) {
		_, err := client.QueryDescriptionURL(context.Background(), "http://192.168.1.1:52869/redirect-desc.xml", netip.MustParseAddr("192.168.1.1"), egress, false)
		if !errors.Is(err, netdiag.ErrRedirectNotAllowed) {
			t.Fatalf("expected ErrRedirectNotAllowed on description redirect, got %v", err)
		}
		rep2, err := client.QueryDescriptionURL(context.Background(), "http://192.168.1.1:52869/redirect-ctrl-desc.xml", netip.MustParseAddr("192.168.1.1"), egress, false)
		if err != nil {
			t.Fatalf("unexpected top-level error on SOAP redirect: %v", err)
		}
		if rep2.WANIPv4 != "" || !strings.Contains(rep2.Error, netdiag.ErrRedirectNotAllowed.Error()) {
			t.Fatalf("expected SOAP redirect blocked without WAN IP, got %+v", rep2)
		}
	})

	t.Run("B1_non_gateway_rejected_for_upnp_wan_and_flagged_for_netdiag", func(t *testing.T) {
		// requireGateway=true（upnp_wan 来源）必须直接拒绝非网关设备
		_, err := client.QueryDescriptionURL(context.Background(), "http://192.168.1.50:52869/desc.xml", netip.MustParseAddr("192.168.1.50"), egress, true)
		if !errors.Is(err, netdiag.ErrIGDNotDefaultGateway) {
			t.Fatalf("expected ErrIGDNotDefaultGateway for upnp_wan from non-gateway device, got %v", err)
		}
		// requireGateway=false（netdiag 展示）可返回但标记 IsDefaultGateway=false
		repNonGW, err := client.QueryDescriptionURL(context.Background(), "http://192.168.1.50:52869/desc.xml", netip.MustParseAddr("192.168.1.50"), egress, false)
		if err != nil {
			t.Fatalf("expected non-gateway allowed for netdiag display, got %v", err)
		}
		if repNonGW.IsDefaultGateway || repNonGW.SenderIP != "192.168.1.50" {
			t.Fatalf("expected IsDefaultGateway=false and SenderIP=192.168.1.50, got %+v", repNonGW)
		}
	})
}

func TestNonGatewayIGDExcludedFromNATAndSystemDNSTriState(t *testing.T) {
	dnsAddr := startLocalDNS(t, "203.0.113.10")
	netMgr := netx.NewManager(netx.Config{
		Sys:              referenceSysNet(),
		DNSUpstreams:     []string{dnsAddr},
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
	})
	cfg := netdiag.DefaultSettings()
	cfg.DNSUpstreams = []string{dnsAddr}

	// 1. 非默认网关的伪造 IGD 返回公网 IPv4（匹配回显）也不能被判为 public NAT；同时系统 DNS 超时应为 failed 并生成建议。
	eng := netdiag.NewEngine(netdiag.EngineConfig{
		NetMgr: netMgr,
		UPnP: &fakeUPnP{
			report: &netdiag.RouterReport{
				Discovered:       true,
				SenderIP:         "192.168.1.50",
				IsDefaultGateway: false,
				WANIPv4:          "203.0.113.50",
			},
		},
		Echo: &fakeEcho{
			v4: netdiag.EchoSummary{Status: netdiag.EchoStatusOK, IP: "203.0.113.50", Consistent: true},
		},
		SystemDNSProber: func(context.Context, string) ([]netip.Addr, bool, error) {
			return nil, false, errors.New("lookup example.com: i/o timeout")
		},
	})

	p := eng.RunProbe(context.Background(), cfg, nil, nil, netdiag.TriggerManual)
	if p.NAT.Type != netdiag.NATUnknown || p.NAT.HasPublicIPv4 || p.NAT.Basis != "upnp_not_default_gateway" {
		t.Fatalf("non-gateway IGD must not be trusted for NAT classification, got %+v", p.NAT)
	}
	if p.DNS.SystemStatus != netdiag.DNSStatusFailed || p.DNS.SystemFakeIPHijacked || !p.DNS.CustomHealthy {
		t.Fatalf("expected DNS SystemStatus=failed and CustomHealthy=true, got %+v", p.DNS)
	}
	codes := map[string]string{}
	for _, r := range p.Recommendations {
		codes[r.Code] = r.Severity
	}
	if codes[netdiag.RecUPnPNotDefaultGateway] != netdiag.SeverityWarn {
		t.Fatalf("expected warn recommendation %s, got %+v", netdiag.RecUPnPNotDefaultGateway, p.Recommendations)
	}
	if codes[netdiag.RecSystemDNSFailed] != netdiag.SeverityInfo {
		t.Fatalf("expected info recommendation %s, got %+v", netdiag.RecSystemDNSFailed, p.Recommendations)
	}

	// 2. 系统 DNS 正常解析出公网 IP 时应为 ok，不生成 failed 或 fake-ip 建议。
	engOK := netdiag.NewEngine(netdiag.EngineConfig{
		NetMgr: netMgr,
		UPnP:   &fakeUPnP{report: &netdiag.RouterReport{Discovered: false}},
		Echo:   &fakeEcho{v4: netdiag.EchoSummary{Status: netdiag.EchoStatusOK, IP: "203.0.113.50", Consistent: true}},
		SystemDNSProber: func(context.Context, string) ([]netip.Addr, bool, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, false, nil
		},
	})
	pOK := engOK.RunProbe(context.Background(), cfg, nil, nil, netdiag.TriggerManual)
	if pOK.DNS.SystemStatus != netdiag.DNSStatusOK || pOK.DNS.SystemFakeIPHijacked {
		t.Fatalf("expected DNS SystemStatus=ok, got %+v", pOK.DNS)
	}
	for _, r := range pOK.Recommendations {
		if r.Code == netdiag.RecSystemDNSFailed || r.Code == netdiag.RecDNSFakeIPDetected {
			t.Fatalf("unexpected DNS failure/hijack recommendation when status=ok: %+v", r)
		}
	}
}

func TestMultiSourceEchoConsensusLimitsAndInconsistent(t *testing.T) {
	makeSrv := func(body string, status int) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return s
	}

	mgr := netx.NewManager(netx.Config{Sys: referenceSysNet()})
	echo := netdiag.NewMultiSourceEchoClient(mgr)
	echo.SetCheckTargetIPForTest(func(ip netip.Addr) error {
		if ip.Unmap().IsLoopback() {
			return nil
		}
		return errors.New("non-loopback blocked in unit test")
	})

	// 1. 多数决：2 个一致 + 1 个超 4KB + 1 个返回 IPv6（地址族不匹配）+ 1 个备选一致 -> 确定结论。
	s1 := makeSrv("203.0.113.7\n", http.StatusOK)
	s2 := makeSrv(strings.Repeat("a", 4097), http.StatusOK) // >4KB 丢弃
	s3 := makeSrv("2001:db8::1", http.StatusOK)             // 非 IPv4 丢弃
	s4 := makeSrv("203.0.113.7", http.StatusOK)
	s5 := makeSrv("198.51.100.9", http.StatusOK)

	sum := echo.QueryPublicIP(context.Background(), netx.FamilyV4, []string{s1.URL, s2.URL, s3.URL, s4.URL, s5.URL}, netip.MustParseAddr("127.0.0.1"), netip.Addr{}, nil)
	if sum.Status != netdiag.EchoStatusOK || sum.IP != "203.0.113.7" || sum.Consistent {
		t.Fatalf("expected status=ok ip=203.0.113.7 consistent=false, got %+v", sum)
	}

	// 2. 全部不一致 -> 标记 inconsistent 且不给结论 IP。
	d1 := makeSrv("203.0.113.1", http.StatusOK)
	d2 := makeSrv("198.51.100.2", http.StatusOK)
	d3 := makeSrv("192.0.2.3", http.StatusOK)
	inc := echo.QueryPublicIP(context.Background(), netx.FamilyV4, []string{d1.URL, d2.URL, d3.URL}, netip.MustParseAddr("127.0.0.1"), netip.Addr{}, nil)
	if inc.Status != netdiag.EchoStatusInconsistent || inc.IP != "" || len(inc.Results) != 3 {
		t.Fatalf("expected status=inconsistent with empty IP and 3 results, got %+v", inc)
	}

	// 3. fake-ip 响应必须被拒绝。
	if _, err := netdiag.ParseEchoIP("198.18.0.5", netx.FamilyV4); !errors.Is(err, netx.ErrDNSFakeIPHijack) {
		t.Fatalf("expected fake-ip rejection, got %v", err)
	}
}

func TestMultiSourceEchoRejectsRedirectsAndNonPublicTargets(t *testing.T) {
	var internalHits atomic.Int32
	internalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		internalHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "203.0.113.99")
	}))
	defer internalSrv.Close()

	var redirHits atomic.Int32
	redirToLocal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirHits.Add(1)
		http.Redirect(w, r, internalSrv.URL+"/secret", http.StatusFound)
	}))
	defer redirToLocal.Close()

	redirToMeta := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirHits.Add(1)
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusMovedPermanently)
	}))
	defer redirToMeta.Close()

	mgr := netx.NewManager(netx.Config{Sys: referenceSysNet()})
	// 1. 生产默认客户端：直接请求 127.0.0.1 非公网地址必须在拨号前拦截，零触达目标服务。
	prodEcho := netdiag.NewMultiSourceEchoClient(mgr)
	directSum := prodEcho.QueryPublicIP(context.Background(), netx.FamilyV4, []string{internalSrv.URL, redirToLocal.URL}, netip.MustParseAddr("127.0.0.1"), netip.Addr{}, nil)
	if directSum.Status != netdiag.EchoStatusUnavailable {
		t.Fatalf("expected direct loopback echo target to be rejected, got %+v", directSum)
	}
	if got := internalHits.Load(); got != 0 {
		t.Fatalf("expected 0 hits to loopback/internal target, got %d", got)
	}
	if got := redirHits.Load(); got != 0 {
		t.Fatalf("expected 0 hits to loopback redirect server under prod checker, got %d", got)
	}

	// 2. 即使首跳源地址合法（测试放行 127.0.0.1 模拟公网回显源），3xx 重定向也必须被禁用，绝不跟随跳转。
	redirEcho := netdiag.NewMultiSourceEchoClient(mgr)
	redirEcho.SetCheckTargetIPForTest(func(ip netip.Addr) error {
		if ip.Unmap().IsLoopback() {
			return nil
		}
		return errors.New("non-loopback blocked in unit test")
	})
	redirSum := redirEcho.QueryPublicIP(context.Background(), netx.FamilyV4, []string{redirToLocal.URL, redirToMeta.URL}, netip.MustParseAddr("127.0.0.1"), netip.Addr{}, nil)
	if redirSum.Status != netdiag.EchoStatusUnavailable {
		t.Fatalf("expected redirected echo responses to fail, got %+v", redirSum)
	}
	if got := redirHits.Load(); got != 2 {
		t.Fatalf("expected 2 initial hits to redirect servers, got %d", got)
	}
	if got := internalHits.Load(); got != 0 {
		t.Fatalf("expected redirect target NEVER to be reached, got %d hits", got)
	}
	for _, r := range redirSum.Results {
		if !strings.Contains(r.Error, "HTTP status 30") {
			t.Fatalf("expected 3xx rejection error, got %+v", r)
		}
	}

	// 3. 设置校验同样拒绝回环、localhost、云元数据与过渡网段字面量。
	for _, badURL := range []string{
		"http://127.0.0.1/ip",
		"https://localhost/ip",
		"https://sub.localhost/ip",
		"http://169.254.169.254/latest/meta-data",
		"https://[64:ff9b:1::8.8.8.8]/ip",
		"https://[::ffff:0:127.0.0.1]/ip",
	} {
		cfg := netdiag.DefaultSettings()
		cfg.EchoSourcesV4 = []string{badURL, "https://v4.ident.me", "https://ipv4.icanhazip.com"}
		if _, _, err := netdiag.ValidateAndNormalizeSettings(cfg); err == nil {
			t.Fatalf("expected ValidateAndNormalizeSettings to reject %q", badURL)
		}
	}
}

func TestCooldownCoalescingAndPruning(t *testing.T) {
	app := newTestApp(t)
	dnsAddr := startLocalDNS(t, "203.0.113.10")
	sys := referenceSysNet()
	netMgr := netx.NewManager(netx.Config{
		Sys:              sys,
		DNSUpstreams:     []string{dnsAddr},
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
	})
	cfg := netdiag.DefaultSettings()
	cfg.DNSUpstreams = []string{dnsAddr}
	_, _, _ = netdiag.SaveSettings(app, cfg)

	echo := &fakeEcho{
		v4:    netdiag.EchoSummary{Status: netdiag.EchoStatusOK, IP: "203.0.113.10", Consistent: true},
		v6:    netdiag.EchoSummary{Status: netdiag.EchoStatusOK, IP: "2001:db8:1::10", Consistent: true},
		delay: 60 * time.Millisecond,
	}
	upnp := &fakeUPnP{
		report: &netdiag.RouterReport{Discovered: true, WANIPv4: "203.0.113.10"},
	}

	var nowMu sync.Mutex
	now := time.Date(2026, 12, 9, 13, 0, 0, 0, time.UTC)
	svc := netdiag.NewService(netdiag.ServiceConfig{
		App:    app,
		NetMgr: netMgr,
		UPnP:   upnp,
		Echo:   echo,
		SystemDNSProber: func(context.Context, string) ([]netip.Addr, bool, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, false, nil
		},
		ManualCooldown: 60 * time.Second,
		MaxReports:     4,
		Now: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		},
	})

	// 并发 5 次手动触发 -> 合并为同一次执行，返回相同报告 ID。
	const callers = 5
	ids := make([]string, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rec, err := svc.Run(context.Background(), netdiag.TriggerManual, "admin1", "192.0.2.1")
			errs[idx] = err
			if rec != nil {
				ids[idx] = rec.ID
			}
		}(i)
	}
	wg.Wait()
	for i := 0; i < callers; i++ {
		if errs[i] != nil {
			t.Fatalf("caller %d failed: %v", i, errs[i])
		}
		if ids[i] == "" || ids[i] != ids[0] {
			t.Fatalf("expected coalesced report ID %q, caller %d got %q", ids[0], i, ids[i])
		}
	}
	// 单次探测共调 2 次 echo（v4 + v6），而非 5 * 2 = 10 次。
	if echo.calls.Load() != 2 {
		t.Fatalf("expected coalesced execution (2 echo calls total), got %d", echo.calls.Load())
	}

	// 冷却期内再次手动触发返回 ErrCooldownActive。
	if _, err := svc.Run(context.Background(), netdiag.TriggerManual, "admin1", "192.0.2.1"); !errors.Is(err, netdiag.ErrCooldownActive) {
		t.Fatalf("expected ErrCooldownActive during cooldown, got %v", err)
	}

	// 定时触发不受手动冷却限制；连续写入 5 条后最多保留 MaxReports=4 条。
	echo.delay = 0
	for i := 0; i < 5; i++ {
		if _, err := svc.Run(context.Background(), netdiag.TriggerScheduled, "", ""); err != nil {
			t.Fatalf("scheduled run %d: %v", i, err)
		}
	}
	page, err := svc.ListReports(1, 20)
	if err != nil {
		t.Fatalf("ListReports: %v", err)
	}
	if page.TotalItems != 4 {
		t.Fatalf("expected reports pruned to MaxReports=4, got %d", page.TotalItems)
	}
}

func TestSettingsValidationAndHTTPRBAC(t *testing.T) {
	app := newTestApp(t)
	auditSvc := audit.NewService(app, nil)
	authSvc := auth.NewService(app, auditSvc, nil)
	setupTok, _, setupTokErr := authSvc.EnsureSetupToken(context.Background(), t.TempDir(), "127.0.0.1:8787", slog.New(slog.DiscardHandler))
	if setupTokErr != nil {
		t.Fatalf("EnsureSetupToken: %v", setupTokErr)
	}

	adminRes, _, err := authSvc.Setup(context.Background(), "192.0.2.1", auth.SetupInput{
		Token:    setupTok,
		Email:    "admin@example.com",
		Password: "StrongPassword123!",
		Name:     "Admin",
	})
	if err != nil {
		t.Fatal(err)
	}

	usersCol, _ := app.FindCollectionByNameOrId(collections.CollectionUsers)
	viewer := core.NewRecord(usersCol)
	viewer.SetEmail("viewer@example.com")
	viewer.SetPassword("StrongPassword123!")
	viewer.SetVerified(true)
	viewer.Set("role", auth.RoleViewer)
	if err := app.Save(viewer); err != nil {
		t.Fatal(err)
	}
	viewerToken, err := viewer.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	dnsAddr := startLocalDNS(t, "203.0.113.10")
	netMgr := netx.NewManager(netx.Config{
		Sys:              referenceSysNet(),
		DNSUpstreams:     []string{dnsAddr},
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
	})
	svc := netdiag.NewService(netdiag.ServiceConfig{
		App:    app,
		NetMgr: netMgr,
		UPnP:   &fakeUPnP{report: &netdiag.RouterReport{Discovered: true, WANIPv4: "203.0.113.10"}},
		Echo:   &fakeEcho{v4: netdiag.EchoSummary{Status: netdiag.EchoStatusOK, IP: "203.0.113.10", Consistent: true}},
		Audit:  auditSvc,
		SystemDNSProber: func(context.Context, string) ([]netip.Addr, bool, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, false, nil
		},
	})

	r := router.NewRouter(func(w http.ResponseWriter, req *http.Request) (*core.RequestEvent, router.EventCleanupFunc) {
		ev := &core.RequestEvent{App: app}
		ev.Response = w
		ev.Request = req
		return ev, nil
	})
	// 加载认证中间件（模拟 apis.BuildRouter 的 auth token 解析）。
	r.BindFunc(func(e *core.RequestEvent) error {
		if tok := strings.TrimSpace(e.Request.Header.Get("Authorization")); tok != "" {
			tok = strings.TrimPrefix(tok, "Bearer ")
			if rec, err := app.FindAuthRecordByToken(tok, core.TokenTypeAuth); err == nil {
				e.Auth = rec
			}
		}
		return e.Next()
	})
	se := &core.ServeEvent{App: app, Router: r}
	svc.RegisterRoutes(se)
	mux, err := r.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}

	// 未登录访问 -> 401
	if w := doReq(http.MethodGet, "/api/netdiag/latest", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauth latest, got %d", w.Code)
	}
	// viewer 读 -> 200；viewer 写/触发 -> 403
	if w := doReq(http.MethodGet, "/api/netdiag/latest", viewerToken, ""); w.Code != http.StatusOK {
		t.Fatalf("expected 200 for viewer latest, got %d: %s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodPost, "/api/netdiag/run", viewerToken, ""); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer run, got %d", w.Code)
	}
	if w := doReq(http.MethodPut, "/api/netdiag/settings", viewerToken, `{}`); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer put settings, got %d", w.Code)
	}

	// admin 提交域名作为 DNS 上游 -> 400
	badDNSBody := `{"echo_sources_v4":["https://a.example.com","https://b.example.com","https://c.example.com"],"echo_sources_v6":["https://a.example.com","https://b.example.com"],"dns_upstreams":["dns.example.com"],"interval_minutes":30}`
	if w := doReq(http.MethodPut, "/api/netdiag/settings", adminRes.Token, badDNSBody); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for hostname DNS upstream, got %d: %s", w.Code, w.Body.String())
	}

	// admin 提交 interval < 10 -> 400
	badIntBody := `{"echo_sources_v4":["https://a.example.com","https://b.example.com","https://c.example.com"],"echo_sources_v6":["https://a.example.com","https://b.example.com"],"dns_upstreams":["203.0.113.53"],"interval_minutes":5}`
	if w := doReq(http.MethodPut, "/api/netdiag/settings", adminRes.Token, badIntBody); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for interval < 10, got %d: %s", w.Code, w.Body.String())
	}

	// admin 提交含 http:// 回显源的合法配置 -> 200 并返回 plaintext warning
	okBody := `{"echo_sources_v4":["http://a.example.com","https://b.example.com","https://c.example.com"],"echo_sources_v6":["https://a.example.com","https://b.example.com"],"dns_upstreams":["` + dnsAddr + `"],"interval_minutes":15}`
	w := doReq(http.MethodPut, "/api/netdiag/settings", adminRes.Token, okBody)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid settings, got %d: %s", w.Code, w.Body.String())
	}
	var resp struct {
		Settings netdiag.Settings `json:"settings"`
		Warnings []string         `json:"warnings"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Settings.IntervalMinutes != 15 || len(resp.Warnings) == 0 {
		t.Fatalf("expected interval=15 and plaintext warning, got %+v", resp)
	}

	// admin 触发运行 -> 200，立即再次触发 -> 429 + Retry-After
	if w := doReq(http.MethodPost, "/api/netdiag/run", adminRes.Token, ""); w.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin run, got %d: %s", w.Code, w.Body.String())
	}
	w2 := doReq(http.MethodPost, "/api/netdiag/run", adminRes.Token, "")
	if w2.Code != http.StatusTooManyRequests || w2.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After on immediate second run, got %d headers=%v", w2.Code, w2.Header())
	}
}

func TestLoadSettingsUpgradePreservesValidFieldsWhenEchoInvalid(t *testing.T) {
	t.Parallel()
	app := pbtest.NewApp(t)

	// 模拟旧版合法保存但包含被新规则拒绝的回显源（私网字面量与 localhost）的配置。
	legacy := netdiag.Settings{
		EchoSourcesV4: []string{
			"https://a.example.com/ip",
			"https://b.example.com/ip",
			"https://c.example.com/ip",
			"https://192.168.1.1/ip",
		},
		EchoSourcesV6: []string{
			"https://a6.example.com/ip",
			"https://localhost/ip",
		},
		DNSUpstreams:    []string{"203.0.113.53:53"},
		IntervalMinutes: 15,
		Link: &netdiag.LinkSettings{
			Enabled:      true,
			ProxyURL:     "http://127.0.0.1:7890",
			WindowRounds: 10,
			Notify:       false,
		},
	}
	if err := settings.Set(app, netdiag.SettingsKey, legacy); err != nil {
		t.Fatalf("seed legacy settings: %v", err)
	}

	got, warns, err := netdiag.LoadSettings(app)
	if err != nil {
		t.Fatalf("LoadSettings failed: %v", err)
	}
	if len(warns) == 0 {
		t.Fatalf("expected non-empty warnings when invalid echo URLs are stripped, got none")
	}
	// 非回显字段必须完整保留，不得被静默重置为默认值。
	if got.IntervalMinutes != 15 {
		t.Fatalf("IntervalMinutes lost on upgrade: got %d want 15", got.IntervalMinutes)
	}
	if len(got.DNSUpstreams) != 1 || got.DNSUpstreams[0] != "203.0.113.53:53" {
		t.Fatalf("DNSUpstreams lost on upgrade: got %v", got.DNSUpstreams)
	}
	if got.Link == nil || !got.Link.Enabled || got.Link.ProxyURL != "http://127.0.0.1:7890" || got.Link.WindowRounds != 10 || got.Link.Notify {
		t.Fatalf("Link settings lost on upgrade: got %+v", got.Link)
	}
	// V4 剩余 3 条合规源满足下限，仅剔除不合规条目。
	if len(got.EchoSourcesV4) != 3 {
		t.Fatalf("expected 3 kept V4 echo sources, got %v", got.EchoSourcesV4)
	}
	for _, u := range got.EchoSourcesV4 {
		if strings.Contains(u, "192.168.1.1") {
			t.Fatalf("disallowed V4 echo URL was not stripped: %v", got.EchoSourcesV4)
		}
	}
	// V6 仅剩 1 条合规源，保留该条并补齐至最小条数，剔除 localhost。
	if len(got.EchoSourcesV6) < netdiag.MinEchoSourcesV6 {
		t.Fatalf("expected at least %d V6 echo sources, got %v", netdiag.MinEchoSourcesV6, got.EchoSourcesV6)
	}
	hasKeptV6 := false
	for _, u := range got.EchoSourcesV6 {
		if strings.Contains(u, "localhost") {
			t.Fatalf("disallowed V6 echo URL was not stripped: %v", got.EchoSourcesV6)
		}
		if u == "https://a6.example.com/ip" {
			hasKeptV6 = true
		}
	}
	if !hasKeptV6 {
		t.Fatalf("valid V6 echo URL should be preserved, got %v", got.EchoSourcesV6)
	}

	// 全部字段损坏时也不得静默返回 nil 告警，必须返回可见告警且产出有效配置。
	broken := netdiag.Settings{
		EchoSourcesV4:   []string{"https://localhost/ip"},
		EchoSourcesV6:   []string{"https://192.0.2.1/ip"},
		DNSUpstreams:    []string{"not-an-ip.example.com"},
		IntervalMinutes: 1,
		Link: &netdiag.LinkSettings{
			Enabled:      true,
			ProxyURL:     "http://example.com:8080",
			WindowRounds: 999,
			Notify:       true,
		},
	}
	if err := settings.Set(app, netdiag.SettingsKey, broken); err != nil {
		t.Fatalf("seed broken settings: %v", err)
	}
	gotBroken, warnsBroken, err := netdiag.LoadSettings(app)
	if err != nil {
		t.Fatalf("LoadSettings(broken) failed: %v", err)
	}
	if len(warnsBroken) == 0 {
		t.Fatalf("expected visible warnings when persisted settings are invalid, got empty")
	}
	if _, _, vErr := netdiag.ValidateAndNormalizeSettings(gotBroken); vErr != nil {
		t.Fatalf("sanitized settings must be valid, got err: %v", vErr)
	}
}

func TestLoadSettingsSanitizeWarnsOncePerConfigAndRedactsEchoURL(t *testing.T) {
	t.Parallel()
	app := pbtest.NewApp(t)

	type pbLogFlusher interface {
		WriteAll(context.Context) error
	}
	readWarnLogs := func() (int, string) {
		t.Helper()
		if h, ok := app.Logger().Handler().(pbLogFlusher); ok {
			fctx := context.WithValue(context.Background(), pblogger.BlockKey, true)
			if err := h.WriteAll(fctx); err != nil {
				t.Fatalf("flush PocketBase logs: %v", err)
			}
		}
		var rows []*core.Log
		if err := app.LogQuery().OrderBy("created ASC").All(&rows); err != nil {
			t.Fatalf("query _logs: %v", err)
		}
		var sb strings.Builder
		count := 0
		for _, r := range rows {
			if r.Message == "persisted netdiag settings sanitized on load" {
				count++
			}
			b, _ := json.Marshal(r)
			sb.Write(b)
			sb.WriteByte('\n')
		}
		return count, sb.String()
	}

	const secretToken = "SENTINEL_ECHO_TOKEN_98765"
	cfg1 := netdiag.Settings{
		EchoSourcesV4: []string{
			"https://a.example.com/ip",
			"https://b.example.com/ip",
			"https://c.example.com/ip",
			"https://127.0.0.1/ip?token=" + secretToken,
		},
		EchoSourcesV6:   append([]string(nil), netdiag.DefaultEchoSourcesV6...),
		DNSUpstreams:    []string{"203.0.113.53:53"},
		IntervalMinutes: 15,
	}
	if err := settings.Set(app, netdiag.SettingsKey, cfg1); err != nil {
		t.Fatalf("seed cfg1: %v", err)
	}

	// 验证 ValidateAndNormalizeSettings 错误本身也已脱敏 URL 查询参数，不泄露明文 token。
	_, _, valErr := netdiag.ValidateAndNormalizeSettings(cfg1)
	if valErr == nil {
		t.Fatal("expected validation error for loopback echo URL")
	}
	if strings.Contains(valErr.Error(), secretToken) {
		t.Fatalf("ValidateAndNormalizeSettings leaked echo URL token in error: %v", valErr)
	}

	// 连续调用 5 次 LoadSettings，_logs 中仅应出现 1 条告警，且绝不含 token 明文。
	for i := 0; i < 5; i++ {
		_, warns, err := netdiag.LoadSettings(app)
		if err != nil {
			t.Fatalf("LoadSettings[%d]: %v", i, err)
		}
		if len(warns) == 0 {
			t.Fatalf("LoadSettings[%d] expected warnings", i)
		}
		for _, w := range warns {
			if strings.Contains(w, secretToken) {
				t.Fatalf("returned warning leaked echo URL token: %q", w)
			}
		}
	}

	count1, logs1 := readWarnLogs()
	if strings.Contains(logs1, secretToken) {
		t.Fatalf("LoadSettings WARN log leaked echo URL token: %s", logs1)
	}
	if count1 != 1 {
		t.Fatalf("expected exactly 1 WARN log for repeated LoadSettings on same config, got %d:\n%s", count1, logs1)
	}

	// 配置内容变化后，应重新记录 1 条告警（同样不含 token 明文）。
	const secretToken2 = "SENTINEL_ECHO_TOKEN_54321"
	cfg2 := cfg1
	cfg2.EchoSourcesV4 = []string{
		"https://a.example.com/ip",
		"https://b.example.com/ip",
		"https://c.example.com/ip",
		"https://localhost/ip?key=" + secretToken2,
	}
	if err := settings.Set(app, netdiag.SettingsKey, cfg2); err != nil {
		t.Fatalf("seed cfg2: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, _, err := netdiag.LoadSettings(app); err != nil {
			t.Fatalf("LoadSettings(cfg2)[%d]: %v", i, err)
		}
	}
	count2, logs2 := readWarnLogs()
	if strings.Contains(logs2, secretToken2) {
		t.Fatalf("LoadSettings WARN log leaked second echo URL token: %s", logs2)
	}
	if count2 != 2 {
		t.Fatalf("expected 2 total WARN logs after config changed, got %d:\n%s", count2, logs2)
	}
}

func TestValidateAndNormalizeSettingsRedactsDNSUpstreamURLs(t *testing.T) {
	const (
		dnsPass   = "SENTINEL_DNS_URL_PASS"
		dnsTok    = "SENTINEL_DNS_URL_TOKEN"
		proxyPass = "SENTINEL_PROXY_URL_PASS"
		proxyKey  = "SENTINEL_PROXY_URL_KEY"
	)

	cfg := netdiag.DefaultSettings()
	cfg.DNSUpstreams = []string{
		"https://admin:" + dnsPass + "@dns.example.com/dns-query?token=" + dnsTok,
	}
	_, _, err := netdiag.ValidateAndNormalizeSettings(cfg)
	if err == nil {
		t.Fatal("expected error for URL-formatted dns_upstreams")
	}
	if !errors.Is(err, netdiag.ErrInvalidSettings) {
		t.Fatalf("expected ErrInvalidSettings, got: %v", err)
	}
	msg := err.Error()
	if strings.Contains(msg, dnsPass) || strings.Contains(msg, dnsTok) {
		t.Fatalf("ValidateAndNormalizeSettings leaked DNS upstream URL credentials/query: %s", msg)
	}
	if !strings.Contains(msg, "dns.example.com") {
		t.Fatalf("expected redacted DNS upstream host preserved for diagnostics, got: %s", msg)
	}

	linkCfg := netdiag.DefaultLinkSettings()
	linkCfg.ProxyURL = "http://user:" + proxyPass + "@proxy.example.com:7890?key=" + proxyKey
	_, err = netdiag.ValidateAndNormalizeLinkSettings(linkCfg)
	if err == nil {
		t.Fatal("expected error for non-loopback proxy_url")
	}
	if strings.Contains(err.Error(), proxyPass) || strings.Contains(err.Error(), proxyKey) {
		t.Fatalf("ValidateAndNormalizeLinkSettings leaked proxy URL credentials/query: %s", err.Error())
	}
}

// TestStoredReportSummaryAlwaysSerializesEmptyArrays 验证 StoredReportSummary 在空暴露路径、空建议
// 以及 report_json 为空（r.Profile == nil 的失败报告）时始终序列化出非 null 空数组字段
// "exposure_paths":[] 与 "recommendations":[]，避免 omitempty 省略键。
func TestStoredReportSummaryAlwaysSerializesEmptyArrays(t *testing.T) {
	app := pbtest.NewApp(t)
	col, err := app.FindCollectionByNameOrId(collections.CollectionNetdiagReports)
	if err != nil {
		t.Fatalf("find netdiag_reports: %v", err)
	}
	recEmptyArrays := core.NewRecord(col)
	recEmptyArrays.Set("trigger", "manual")
	recEmptyArrays.Set("duration_ms", 12)
	recEmptyArrays.Set("nat_type", "unknown")
	recEmptyArrays.Set("report_json", `{"generated_at":"2026-12-16T00:00:00Z"}`)
	if err := app.Save(recEmptyArrays); err != nil {
		t.Fatalf("save report with empty profile arrays: %v", err)
	}

	recFailed := core.NewRecord(col)
	recFailed.Set("trigger", "scheduled")
	recFailed.Set("duration_ms", 5)
	recFailed.Set("nat_type", "unknown")
	recFailed.Set("error", "probe timeout")
	recFailed.Set("report_json", "")
	if err := app.SaveNoValidate(recFailed); err != nil {
		t.Fatalf("save failed report with empty report_json: %v", err)
	}

	svc := netdiag.NewService(netdiag.ServiceConfig{App: app})
	summaries, total, err := svc.ListReportSummariesStored(10)
	if err != nil {
		t.Fatalf("ListReportSummariesStored: %v", err)
	}
	if total != 2 || len(summaries) != 2 {
		t.Fatalf("expected 2 summaries, got total=%d len=%d", total, len(summaries))
	}
	sawNilProfile := false
	for _, summary := range summaries {
		if summary.ID == recFailed.Id {
			if summary.GeneratedAt != nil {
				t.Fatalf("expected failed report %s with empty report_json to have nil GeneratedAt, got %v", summary.ID, summary.GeneratedAt)
			}
			sawNilProfile = true
		}
		raw, err := json.Marshal(summary)
		if err != nil {
			t.Fatalf("marshal summary %s: %v", summary.ID, err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("unmarshal summary %s: %v", summary.ID, err)
		}
		for _, key := range []string{"exposure_paths", "recommendations"} {
			val, exists := decoded[key]
			if !exists {
				t.Fatalf("summary %s: expected JSON key %q to always be serialized as [], got %s", summary.ID, key, string(raw))
			}
			arr, ok := val.([]any)
			if !ok || len(arr) != 0 {
				t.Fatalf("summary %s: expected JSON key %q to be empty array [], got %#v (raw=%s)", summary.ID, key, val, string(raw))
			}
		}
	}
	if !sawNilProfile {
		t.Fatalf("expected failed report %s in summaries", recFailed.Id)
	}
}
