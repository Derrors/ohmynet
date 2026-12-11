package discovery_test

import (
	"context"
	"encoding/binary"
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

func reviewEgressSys() *fakeSysNet {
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

// 审阅探针：失败的 LOCATION（超大、畸形、超时）不进缓存，每轮都会重新 GET。
func TestReviewSSDPFailedFetchIsNotCached(t *testing.T) {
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

// 审阅探针：同一发送方在一轮里宣告多个不同 LOCATION 时，每个都会串行 GET（每个最长 3s），没有每 IP / 每轮上限。
func TestReviewSSDPPerSenderLocationFanout(t *testing.T) {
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
	netMgr := netx.NewManager(netx.Config{Sys: reviewEgressSys()})
	cli := discovery.NewSSDPClient(netMgr, discovery.SSDPOptions{
		CollectWindow: 50 * time.Millisecond,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return conn, nil },
		HTTPClientFactory: func(netip.Addr) *http.Client {
			// 测试中把所有拨号重定向到 httptest（不发真实报文）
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

// 审阅探针：mDNS 主机名中的控制字符（ESC、换行）原样进入观测 Hostname。
func TestReviewMDNSHostnameControlChars(t *testing.T) {
	name := "\x1b[2Jevil\nhost.local"
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[2:4], 0x8400)
	binary.BigEndian.PutUint16(pkt[6:8], 1)
	// 手工编码：标签里允许任意字节
	labels := []string{"\x1b[2Jevil\nhost", "local"}
	for _, l := range labels {
		pkt = append(pkt, byte(len(l)))
		pkt = append(pkt, l...)
	}
	pkt = append(pkt, 0)
	rr := make([]byte, 10)
	binary.BigEndian.PutUint16(rr[0:2], 1)
	binary.BigEndian.PutUint16(rr[2:4], 1)
	binary.BigEndian.PutUint16(rr[8:10], 4)
	pkt = append(pkt, rr...)
	pkt = append(pkt, 192, 168, 1, 77)
	_ = name

	conn := &fakePacketConn{
		local:    &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50001},
		incoming: []fakePacket{{data: pkt, from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 77), Port: 5353}}},
	}
	netMgr := netx.NewManager(netx.Config{Sys: reviewEgressSys()})
	cli := discovery.NewMDNSClient(netMgr, discovery.MDNSOptions{
		CollectWindow: 50 * time.Millisecond,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return conn, nil },
	})
	obs, _, err := cli.Discover(context.Background(), "", time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range obs {
		if strings.ContainsAny(o.Hostname, "\x1b\n") {
			t.Fatalf("hostname with control characters accepted: %q", o.Hostname)
		}
	}
}

// 审阅探针：mDNS 接受任意来源（含非本链路、公网）的单播应答，并把应答中 A 记录的任意 IP 归到该主机名下（RFC 6762 §11 要求只接受本链路来源）。
func TestReviewMDNSAcceptsOffLinkResponder(t *testing.T) {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[2:4], 0x8400)
	binary.BigEndian.PutUint16(pkt[6:8], 1)
	pkt = append(pkt, encodeTestDNSName("spoof.local")...)
	rr := make([]byte, 10)
	binary.BigEndian.PutUint16(rr[0:2], 1)
	binary.BigEndian.PutUint16(rr[2:4], 1)
	binary.BigEndian.PutUint16(rr[8:10], 4)
	pkt = append(pkt, rr...)
	pkt = append(pkt, 192, 168, 1, 1) // 声称网关的地址

	conn := &fakePacketConn{
		local:    &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50002},
		incoming: []fakePacket{{data: pkt, from: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 5353}}},
	}
	netMgr := netx.NewManager(netx.Config{Sys: reviewEgressSys()})
	cli := discovery.NewMDNSClient(netMgr, discovery.MDNSOptions{
		CollectWindow: 50 * time.Millisecond,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return conn, nil },
	})
	obs, _, _ := cli.Discover(context.Background(), "", time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))
	if len(obs) != 0 {
		t.Fatalf("off-link responder 203.0.113.9 accepted, produced %+v", obs)
	}
}
