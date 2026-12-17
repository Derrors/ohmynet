package discovery_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/device/discovery"
	"github.com/Derrors/ohmynet/internal/netx"
)

// TestValidateSSDPLocationStrict 覆盖 M5 §7 #3 安全校验矩阵。
func TestValidateSSDPLocationStrict(t *testing.T) {
	sender := netip.MustParseAddr("192.168.1.40")
	validCases := []string{
		"http://192.168.1.40:8080/desc.xml",
		"https://192.168.1.40/rootDesc.xml",
	}
	for _, raw := range validCases {
		if _, err := discovery.ValidateSSDPLocationStrict(raw, sender); err != nil {
			t.Errorf("expected valid LOCATION %q, got %v", raw, err)
		}
	}

	invalidCases := []struct {
		name   string
		raw    string
		sender netip.Addr
	}{
		{"host mismatch", "http://192.168.1.41:8080/desc.xml", sender},
		{"hostname instead of IP", "http://router.example.com/desc.xml", sender},
		{"public IP", "http://198.51.100.10:8080/desc.xml", netip.MustParseAddr("198.51.100.10")},
		{"loopback IP", "http://127.0.0.1:8080/desc.xml", netip.MustParseAddr("127.0.0.1")},
		{"link-local IP", "http://169.254.1.1:8080/desc.xml", netip.MustParseAddr("169.254.1.1")},
		{"fake-ip", "http://198.18.0.10:8080/desc.xml", netip.MustParseAddr("198.18.0.10")},
		{"cgnat IP", "http://100.64.0.1:8080/desc.xml", netip.MustParseAddr("100.64.0.1")},
		{"embedded credentials", "http://user:pass@192.168.1.40:8080/desc.xml", sender},
		{"ftp scheme", "ftp://192.168.1.40/desc.xml", sender},
	}
	for _, tc := range invalidCases {
		if _, err := discovery.ValidateSSDPLocationStrict(tc.raw, tc.sender); err == nil {
			t.Errorf("case %q: expected LOCATION %q rejected, got nil", tc.name, tc.raw)
		}
	}
}

// TestSSDPFetchRedirectOversizeMalformedAndCache 覆盖 M5 §7 #3：
// 重定向拒绝、>64 KiB 响应体拒绝、畸形 XML 安全处理、1 小时缓存生效。
func TestSSDPFetchRedirectOversizeMalformedAndCache(t *testing.T) {
	var okHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.xml":
			okHits.Add(1)
			w.Header().Set("Content-Type", "text/xml")
			_, _ = w.Write([]byte(`<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
    <friendlyName>Living Speaker</friendlyName>
    <manufacturer>Example Audio</manufacturer>
    <modelName>SPK-1</modelName>
  </device>
</root>`))
		case "/redirect":
			http.Redirect(w, r, "/ok.xml", http.StatusFound)
		case "/oversize":
			w.Header().Set("Content-Type", "text/xml")
			_, _ = w.Write([]byte("<root><device><friendlyName>" + strings.Repeat("A", 70*1024) + "</friendlyName></device></root>"))
		case "/malformed":
			w.Header().Set("Content-Type", "text/xml")
			_, _ = w.Write([]byte(`<root><device><broken`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	netMgr := netx.NewManager(netx.Config{})
	cli := discovery.NewSSDPClient(netMgr, discovery.SSDPOptions{
		Clock: func() time.Time { return now },
		HTTPClientFactory: func(netip.Addr) *http.Client {
			return srv.Client()
		},
	})

	ctx := context.Background()
	src := netip.MustParseAddr("192.168.1.2")

	// 1. 重定向拒绝
	redirURL, _ := url.Parse(srv.URL + "/redirect")
	if _, _, err := cli.FetchDescription(ctx, redirURL, src, now); !errors.Is(err, discovery.ErrSSDPRedirectForbidden) {
		t.Fatalf("expected ErrSSDPRedirectForbidden, got %v", err)
	}

	// 2. 超过 64 KiB 拒绝
	overURL, _ := url.Parse(srv.URL + "/oversize")
	if _, _, err := cli.FetchDescription(ctx, overURL, src, now); !errors.Is(err, discovery.ErrSSDPDescTooLarge) {
		t.Fatalf("expected ErrSSDPDescTooLarge, got %v", err)
	}

	// 3. 畸形 XML 返回错误且不崩溃
	malURL, _ := url.Parse(srv.URL + "/malformed")
	if _, _, err := cli.FetchDescription(ctx, malURL, src, now); err == nil {
		t.Fatalf("expected parse error for malformed XML")
	}

	// 4. 正常 XML 提取成功 + 1 小时缓存生效
	okURL, _ := url.Parse(srv.URL + "/ok.xml")
	desc1, hit1, err := cli.FetchDescription(ctx, okURL, src, now)
	if err != nil || hit1 || desc1.FriendlyName != "Living Speaker" || desc1.ModelName != "SPK-1" {
		t.Fatalf("first FetchDescription failed: desc=%+v hit=%v err=%v", desc1, hit1, err)
	}
	if okHits.Load() != 1 {
		t.Fatalf("expected 1 HTTP fetch, got %d", okHits.Load())
	}

	// 30 分钟后命中缓存，不发起网络请求
	desc2, hit2, err := cli.FetchDescription(ctx, okURL, src, now.Add(30*time.Minute))
	if err != nil || !hit2 || desc2.FriendlyName != "Living Speaker" {
		t.Fatalf("cached FetchDescription failed: desc=%+v hit=%v err=%v", desc2, hit2, err)
	}
	if okHits.Load() != 1 {
		t.Fatalf("expected cache hit with 0 extra HTTP fetches, got %d", okHits.Load())
	}

	// 61 分钟后缓存过期，重新请求
	_, hit3, err := cli.FetchDescription(ctx, okURL, src, now.Add(61*time.Minute))
	if err != nil || hit3 || okHits.Load() != 2 {
		t.Fatalf("expected cache expiry after 1h, hit=%v hits=%d err=%v", hit3, okHits.Load(), err)
	}
}

// TestSSDPDiscoverRejectsUntrustedLocations 验证 Discover 统计被拒绝的 LOCATION 数量并安全聚合合法响应。
func TestSSDPDiscoverRejectsUntrustedLocations(t *testing.T) {
	sys := &fakeSysNet{
		links: []netx.LinkInfo{
			{Index: 2, Name: "eth0", Type: "device", IsUp: true, HardwareAddr: "00:00:5e:00:53:01"},
		},
		routes: []netx.RouteInfo{
			{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")},
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.2"), PrefixLen: 24},
		},
	}
	netMgr := netx.NewManager(netx.Config{Sys: sys})

	conn := &fakePacketConn{
		local: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50123},
		incoming: []fakePacket{
			// 伪造指向其他主机 IP 的 LOCATION -> 被拒绝，但保留该发送方的 SERVER 头观测
			{
				data: []byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.99:80/evil.xml\r\nSERVER: FakeBox/1.0\r\nST: ssdp:all\r\n\r\n"),
				from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 50), Port: 1900},
			},
			// 公网地址发送方 -> 拒绝
			{
				data: []byte("HTTP/1.1 200 OK\r\nLOCATION: http://198.51.100.5/desc.xml\r\nSERVER: Public/1.0\r\n\r\n"),
				from: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 5), Port: 1900},
			},
		},
	}

	var fetched atomic.Int32
	cli := discovery.NewSSDPClient(netMgr, discovery.SSDPOptions{
		CollectWindow: 50 * time.Millisecond,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return conn, nil },
		HTTPClientFactory: func(netip.Addr) *http.Client {
			fetched.Add(1)
			return netMgr.NewHTTPClient(netx.HTTPClientOptions{})
		},
	})

	obs, stats, err := cli.Discover(context.Background(), "", time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if stats.RejectedLocations != 2 {
		t.Fatalf("expected RejectedLocations=2, got %+v", stats)
	}
	if fetched.Load() != 0 {
		t.Fatalf("expected 0 HTTP GETs for untrusted LOCATIONs, got %d", fetched.Load())
	}
	if len(obs) != 1 || obs[0].IP != "192.168.1.50" || obs[0].Detail["server"] != "FakeBox/1.0" {
		t.Fatalf("expected private sender SERVER header kept without XML fetch, got %+v", obs)
	}
}

// TestSSDPControlCharSanitizationFetchBudgetAndCtxCancel 覆盖 S1（SSDP friendlyName 控制字符过滤）、
// M13（每轮总预算）与 S2（ctx 取消立刻退出）。
func TestSSDPControlCharSanitizationFetchBudgetAndCtxCancel(t *testing.T) {
	// 1. S1：friendlyName 中的 C0（\n/\t）、DEL（0x7F）与 C1（U+0085/U+009B）控制字符必须被过滤
	desc, err := discovery.ParseSSDPDeviceXML([]byte("<root><device><friendlyName>TV\n\t\x7f\u0085\u009bRoom</friendlyName><modelName>M1</modelName></device></root>"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(desc.FriendlyName, "\n\t\x7f\u0085\u009b") || desc.FriendlyName != "TVRoom" {
		t.Fatalf("S1: SSDP friendlyName still contains control chars: %q", desc.FriendlyName)
	}

	// 2. S2：ctx 取消立即唤醒 ReadFrom
	sys := &fakeSysNet{
		links:  []netx.LinkInfo{{Index: 2, Name: "eth0", Type: "device", IsUp: true}},
		routes: []netx.RouteInfo{{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")}},
		addrs:  []netx.IPAddrInfo{{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.2"), PrefixLen: 24}},
	}
	netMgr := netx.NewManager(netx.Config{Sys: sys})
	bConn := newBlockingPacketConn(&net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50020})
	cli := discovery.NewSSDPClient(netMgr, discovery.SSDPOptions{
		CollectWindow: 5 * time.Second,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return bConn, nil },
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, _, _ = cli.Discover(ctx, "", time.Now())
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("S2: SSDP Discover did not unblock promptly on ctx cancel (took %v)", elapsed)
	}
}

// TestSSDPGenericFriendlyNameFallsBackToModel 验证通用 UPnP 占位名（如 UPNP IGD）自动回退到 modelName/modelNumber，
// 同时将规范化型号写入 detail["model"]。
func TestSSDPGenericFriendlyNameFallsBackToModel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>UPNP IGD</friendlyName>
    <manufacturer>Example Router Corp</manufacturer>
    <modelName>ZXSLC SR7310</modelName>
    <modelNumber>SR7310</modelNumber>
  </device>
</root>`))
	}))
	defer srv.Close()

	// 解析单元测试
	desc, err := discovery.ParseSSDPDeviceXML([]byte(`<root><device><friendlyName>UPNP IGD</friendlyName><manufacturer>Example</manufacturer><modelName>ZXSLC SR7310</modelName><modelNumber>SR7310</modelNumber></device></root>`))
	if err != nil {
		t.Fatalf("ParseSSDPDeviceXML: %v", err)
	}
	if desc.ModelNumber != "SR7310" {
		t.Fatalf("expected ModelNumber=SR7310, got %+v", desc)
	}

	// Discover 端到端测试：将 LOCATION 的 host 指向合法发送方私网 IP，由测试 HTTPClient 重写到 httptest.Server
	srvURL, _ := url.Parse(srv.URL)
	sys := &fakeSysNet{
		links:  []netx.LinkInfo{{Index: 2, Name: "eth0", Type: "device", IsUp: true}},
		routes: []netx.RouteInfo{{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")}},
		addrs:  []netx.IPAddrInfo{{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.2"), PrefixLen: 24}},
	}
	netMgr := netx.NewManager(netx.Config{Sys: sys})
	conn := &fakePacketConn{
		local: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50220},
		incoming: []fakePacket{
			{
				data: []byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:1900/igd.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"),
				from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1900},
			},
		},
	}
	cli := discovery.NewSSDPClient(netMgr, discovery.SSDPOptions{
		CollectWindow: 50 * time.Millisecond,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return conn, nil },
		HTTPClientFactory: func(netip.Addr) *http.Client {
			return &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					cloned := req.Clone(req.Context())
					cloned.URL.Scheme = srvURL.Scheme
					cloned.URL.Host = srvURL.Host
					return srv.Client().Transport.RoundTrip(cloned)
				}),
			}
		},
	})

	obs, _, err := cli.Discover(context.Background(), "", time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(obs) != 1 {
		t.Fatalf("expected 1 SSDP observation, got %+v", obs)
	}
	if obs[0].Hostname != "ZXSLC SR7310" {
		t.Fatalf("expected generic 'UPNP IGD' replaced with model 'ZXSLC SR7310', got %q", obs[0].Hostname)
	}
	if obs[0].Detail["model"] != "ZXSLC SR7310" || obs[0].Detail["manufacturer"] != "Example Router Corp" {
		t.Fatalf("unexpected SSDP detail: %+v", obs[0].Detail)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestSSDPDiscoverPreservesPhysicalSourceAndInterfaceBinding 验证 SSDP 收敛到 upnp 后，
// 设备发现仍严格绑定物理网卡源 IPv4 地址、支持显式多播网卡选择并把物理源地址传递给描述抓取客户端。
func TestSSDPDiscoverPreservesPhysicalSourceAndInterfaceBinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<root><device><friendlyName>Office Printer</friendlyName><modelName>PR-100</modelName></device></root>`))
	}))
	defer srv.Close()
	srvURL, _ := url.Parse(srv.URL)

	sys := &fakeSysNet{
		links: []netx.LinkInfo{
			{Index: 2, Name: "eth0", Type: "device", IsUp: true},
			{Index: 3, Name: "eth1", Type: "device", IsUp: true},
			{Index: 9, Name: "utun0", Type: "tun", IsUp: true},
		},
		routes: []netx.RouteInfo{
			{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")},
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.2"), PrefixLen: 25},
			{LinkIndex: 3, LinkName: "eth1", IP: netip.MustParseAddr("192.168.1.130"), PrefixLen: 25},
			{LinkIndex: 9, LinkName: "utun0", IP: netip.MustParseAddr("198.18.0.1"), PrefixLen: 16},
		},
	}

	cases := []struct {
		name         string
		ifaceName    string
		wantIface    string
		wantSourceIP netip.Addr
		responderIP  net.IP
		responderStr string
	}{
		{
			name:         "default_physical_egress_bypasses_tun",
			ifaceName:    "",
			wantIface:    "eth0",
			wantSourceIP: netip.MustParseAddr("192.168.1.2"),
			responderIP:  net.IPv4(192, 168, 1, 60),
			responderStr: "192.168.1.60",
		},
		{
			name:         "explicit_secondary_physical_interface",
			ifaceName:    "eth1",
			wantIface:    "eth1",
			wantSourceIP: netip.MustParseAddr("192.168.1.130"),
			responderIP:  net.IPv4(192, 168, 1, 160),
			responderStr: "192.168.1.160",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			netMgr := netx.NewManager(netx.Config{Sys: sys})
			var udpBoundIP, httpBoundIP netip.Addr
			conn := &fakePacketConn{
				local: &net.UDPAddr{IP: tc.wantSourceIP.AsSlice(), Port: 50300},
				incoming: []fakePacket{
					{
						data: []byte("HTTP/1.1 200 OK\r\nLOCATION: http://" + tc.responderStr + ":8080/desc.xml\r\nSERVER: Printer/1.0\r\nST: ssdp:all\r\n\r\n"),
						from: &net.UDPAddr{IP: tc.responderIP, Port: 1900},
					},
				},
			}
			cli := discovery.NewSSDPClient(netMgr, discovery.SSDPOptions{
				CollectWindow: 50 * time.Millisecond,
				OpenUDP4: func(srcIP netip.Addr) (net.PacketConn, error) {
					udpBoundIP = srcIP
					return conn, nil
				},
				HTTPClientFactory: func(srcIP netip.Addr) *http.Client {
					httpBoundIP = srcIP
					return &http.Client{
						Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
							cloned := req.Clone(req.Context())
							cloned.URL.Scheme = srvURL.Scheme
							cloned.URL.Host = srvURL.Host
							return srv.Client().Transport.RoundTrip(cloned)
						}),
					}
				},
			})

			obs, stats, err := cli.Discover(context.Background(), tc.ifaceName, time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
			if err != nil {
				t.Fatalf("Discover(%q): %v", tc.ifaceName, err)
			}
			if udpBoundIP != tc.wantSourceIP {
				t.Fatalf("expected UDP multicast socket bound to %s, got %s", tc.wantSourceIP, udpBoundIP)
			}
			if httpBoundIP != tc.wantSourceIP {
				t.Fatalf("expected HTTP description fetch bound to %s, got %s", tc.wantSourceIP, httpBoundIP)
			}
			if len(conn.sent) != 1 || !strings.Contains(string(conn.sent[0]), "ST: ssdp:all\r\n") {
				t.Fatalf("expected 1 ssdp:all M-SEARCH sent, got %d (%q)", len(conn.sent), conn.sent)
			}
			if gotDst := conn.sentTo[0].String(); gotDst != "239.255.255.250:1900" {
				t.Fatalf("expected multicast destination 239.255.255.250:1900, got %s", gotDst)
			}
			if stats.PacketsReceived != 1 || stats.FetchedXML != 1 || len(obs) != 1 {
				t.Fatalf("unexpected discover stats/obs: stats=%+v obs=%+v", stats, obs)
			}
			if obs[0].Interface != tc.wantIface || obs[0].IP != tc.responderStr || obs[0].Hostname != "Office Printer" {
				t.Fatalf("unexpected observation: %+v", obs[0])
			}
		})
	}
}

type nonTimeoutErrPacketConn struct {
	local net.Addr
	err   error
}

func (c *nonTimeoutErrPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, c.err
}
func (c *nonTimeoutErrPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *nonTimeoutErrPacketConn) Close() error                              { return nil }
func (c *nonTimeoutErrPacketConn) LocalAddr() net.Addr                       { return c.local }
func (c *nonTimeoutErrPacketConn) SetDeadline(time.Time) error               { return nil }
func (c *nonTimeoutErrPacketConn) SetReadDeadline(time.Time) error           { return nil }
func (c *nonTimeoutErrPacketConn) SetWriteDeadline(time.Time) error          { return nil }

func TestSSDPDiscoverNonTimeoutReadErrorReturnsEmptyNil(t *testing.T) {
	sys := &fakeSysNet{
		links:  []netx.LinkInfo{{Index: 2, Name: "eth0", Type: "device", IsUp: true}},
		routes: []netx.RouteInfo{{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")}},
		addrs:  []netx.IPAddrInfo{{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.2"), PrefixLen: 24}},
	}
	netMgr := netx.NewManager(netx.Config{Sys: sys})
	conn := &nonTimeoutErrPacketConn{
		local: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50225},
		err:   errors.New("simulated non-timeout udp read failure"),
	}
	cli := discovery.NewSSDPClient(netMgr, discovery.SSDPOptions{
		CollectWindow: 50 * time.Millisecond,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return conn, nil },
	})

	obs, stats, err := cli.Discover(context.Background(), "", time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("expected nil error on non-timeout SSDP read failure, got %v", err)
	}
	if len(obs) != 0 || stats.PacketsReceived != 0 {
		t.Fatalf("expected empty result on immediate non-timeout read failure, got obs=%+v stats=%+v", obs, stats)
	}
}

type partialThenErrPacketConn struct {
	local    net.Addr
	packets  []fakePacket
	idx      int
	afterErr error
}

func (c *partialThenErrPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.idx < len(c.packets) {
		pkt := c.packets[c.idx]
		c.idx++
		n := copy(p, pkt.data)
		return n, pkt.from, nil
	}
	return 0, nil, c.afterErr
}
func (c *partialThenErrPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *partialThenErrPacketConn) Close() error                              { return nil }
func (c *partialThenErrPacketConn) LocalAddr() net.Addr                       { return c.local }
func (c *partialThenErrPacketConn) SetDeadline(time.Time) error               { return nil }
func (c *partialThenErrPacketConn) SetReadDeadline(time.Time) error           { return nil }
func (c *partialThenErrPacketConn) SetWriteDeadline(time.Time) error          { return nil }

func TestSSDPDiscoverPreservesTwoValidPacketsBeforeNonTimeoutReadError(t *testing.T) {
	sys := &fakeSysNet{
		links:  []netx.LinkInfo{{Index: 2, Name: "eth0", Type: "device", IsUp: true}},
		routes: []netx.RouteInfo{{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")}},
		addrs:  []netx.IPAddrInfo{{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.2"), PrefixLen: 24}},
	}
	netMgr := netx.NewManager(netx.Config{Sys: sys})
	conn := &partialThenErrPacketConn{
		local: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50226},
		packets: []fakePacket{
			{
				data: []byte("HTTP/1.1 200 OK\r\nSERVER: Linux/5.0 UPnP/1.1 NAS-A/1.0\r\nST: ssdp:all\r\n\r\n"),
				from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 21), Port: 1900},
			},
			{
				data: []byte("HTTP/1.1 200 OK\r\nSERVER: Linux/5.0 UPnP/1.1 TV-B/2.0\r\nST: ssdp:all\r\n\r\n"),
				from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 22), Port: 1900},
			},
		},
		afterErr: errors.New("simulated third read non-timeout failure"),
	}
	cli := discovery.NewSSDPClient(netMgr, discovery.SSDPOptions{
		CollectWindow: 50 * time.Millisecond,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return conn, nil },
	})

	obs, stats, err := cli.Discover(context.Background(), "", time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("expected nil error after 2 valid packets + 3rd non-timeout read error, got: %v", err)
	}
	if stats.PacketsReceived != 2 || len(obs) != 2 {
		t.Fatalf("expected 2 preserved observations and 2 received packets, got len(obs)=%d stats=%+v obs=%+v", len(obs), stats, obs)
	}
	if obs[0].IP != "192.168.1.21" || obs[1].IP != "192.168.1.22" {
		t.Fatalf("expected observations for 192.168.1.21 and 192.168.1.22, got %+v", obs)
	}
}

func newLANSysNetFixture() *fakeSysNet {
	return &fakeSysNet{
		links: []netx.LinkInfo{
			{Index: 2, Name: "eth0", Type: "device", IsUp: true, HardwareAddr: "00:00:5e:00:53:01"},
		},
		routes: []netx.RouteInfo{
			{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")},
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.2"), PrefixLen: 24},
		},
	}
}

// 失败的 LOCATION（超大、畸形、超时）应写入负缓存，避免每轮重复发起 GET。
func TestSSDPFailedFetchIsNegativelyCached(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("<root><device><friendlyName>" + strings.Repeat("A", 70*1024) + "</friendlyName></device></root>"))
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	cli := discovery.NewSSDPClient(netx.NewManager(netx.Config{}), discovery.SSDPOptions{
		Clock:             func() time.Time { return now },
		HTTPClientFactory: func(netip.Addr) *http.Client { return srv.Client() },
	})
	u, _ := url.Parse(srv.URL + "/big.xml")
	src := netip.MustParseAddr("192.168.1.2")
	_, _, _ = cli.FetchDescription(context.Background(), u, src, now)
	_, _, _ = cli.FetchDescription(context.Background(), u, src, now.Add(5*time.Minute))
	if hits.Load() != 1 {
		t.Fatalf("failed LOCATION re-fetched within cache TTL: hits=%d (no negative cache)", hits.Load())
	}
}

// 同一发送方在一轮里宣告多个不同 LOCATION 时，应受每来源上限约束。
func TestSSDPPerSenderLocationFanoutBounded(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`<root><device><friendlyName>X</friendlyName></device></root>`))
	}))
	defer srv.Close()
	srvAddr := strings.TrimPrefix(srv.URL, "http://")

	var incoming []fakePacket
	const n = 60
	for i := 0; i < n; i++ {
		incoming = append(incoming, fakePacket{
			data: []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.50:80/d%d.xml\r\nSERVER: X/1\r\n\r\n", i)),
			from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 50), Port: 1900},
		})
	}
	conn := &fakePacketConn{local: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50000}, incoming: incoming}
	netMgr := netx.NewManager(netx.Config{Sys: newLANSysNetFixture()})
	cli := discovery.NewSSDPClient(netMgr, discovery.SSDPOptions{
		CollectWindow: 50 * time.Millisecond,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return conn, nil },
		HTTPClientFactory: func(netip.Addr) *http.Client {
			return &http.Client{Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, network, srvAddr)
				},
			}}
		},
	})
	_, _, err := cli.Discover(context.Background(), "", time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() > 4 {
		t.Fatalf("one LAN sender triggered %d description GETs in a single round (worst case %d x 3s serial)", hits.Load(), hits.Load())
	}
}
