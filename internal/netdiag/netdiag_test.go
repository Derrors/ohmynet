package netdiag_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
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
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"
	"github.com/miekg/dns"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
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
	app := core.NewBaseApp(core.BaseAppConfig{
		DataDir: filepath.Join(t.TempDir(), "pb_data"),
	})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })
	return app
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
			Manufacturer:     "ExampleNet",
			ModelName:        "RouterX",
			WANIPv4:          "192.168.100.2",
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
	if !p1.DNS.SystemFakeIPHijacked || !p1.DNS.CustomHealthy {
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

func TestReadOnlyUPnPWhitelistAndSOAPAudit(t *testing.T) {
	var (
		mu          sync.Mutex
		seenActions []string
		serverHits  atomic.Int32
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverHits.Add(1)
		if r.URL.Path == "/desc.xml" {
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
			return
		}
		if r.URL.Path == "/ctrl/wan" {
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
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	mgr := netx.NewManager(netx.Config{Sys: referenceSysNet()})
	client := netdiag.NewReadOnlyUPnPClient(mgr, nil)
	var logged []netdiag.SOAPCallLog
	client.SetSOAPCallHook(func(l netdiag.SOAPCallLog) {
		logged = append(logged, l)
	})

	rep, err := client.QueryDescriptionURL(context.Background(), srv.URL+"/desc.xml", netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatalf("QueryDescriptionURL: %v", err)
	}
	if !rep.Discovered || rep.Manufacturer != "ExampleRouter" || rep.WANIPv4 != "192.168.1.2" || rep.ConnectionStatus != "Connected" || rep.ConnectionType != "IP_Routed" || rep.UptimeSeconds != 3600 {
		t.Fatalf("unexpected UPnP report: %+v", rep)
	}
	if len(logged) != 3 || len(seenActions) != 3 {
		t.Fatalf("expected 3 read-only SOAP calls, got logged=%d server=%d", len(logged), len(seenActions))
	}

	// 验证任何非白名单动作在发包前即被拒绝（服务端不会收到请求）。
	hitsBefore := serverHits.Load()
	_, err = client.CallReadOnlySOAP(context.Background(), nil, srv.URL+"/ctrl/wan", "urn:schemas-upnp-org:service:WANIPConnection:1", "MutateRouterState")
	if !errors.Is(err, netdiag.ErrActionNotAllowed) {
		t.Fatalf("expected ErrActionNotAllowed for non-whitelisted action, got %v", err)
	}
	if serverHits.Load() != hitsBefore {
		t.Fatalf("non-whitelisted SOAP action must be blocked before sending any HTTP request")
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

	// 1. 多数决：2 个一致 + 1 个超 4KB + 1 个返回 IPv6（地址族不匹配）+ 1 个备选一致 -> 确定结论。
	s1 := makeSrv("203.0.113.7\n", http.StatusOK)
	s2 := makeSrv(strings.Repeat("a", 4097), http.StatusOK) // >4KB 丢弃
	s3 := makeSrv("2001:db8::1", http.StatusOK)              // 非 IPv4 丢弃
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
	authSvc.SetSetupToken("tok", "")

	adminRes, _, err := authSvc.Setup(context.Background(), "192.0.2.1", auth.SetupInput{
		Token:    "tok",
		Email:    "admin@example.com",
		Password: "StrongPassword123!",
		Name:     "Admin",
	})
	if err != nil {
		t.Fatal(err)
	}

	usersCol, _ := app.FindCollectionByNameOrId(migrations.CollectionUsers)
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
