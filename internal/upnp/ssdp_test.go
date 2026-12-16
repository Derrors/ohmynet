package upnp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubPacket struct {
	data []byte
	from *net.UDPAddr
}

type stubTimeoutErr struct{}

func (stubTimeoutErr) Error() string   { return "i/o timeout" }
func (stubTimeoutErr) Timeout() bool   { return true }
func (stubTimeoutErr) Temporary() bool { return true }

type stubPacketConn struct {
	mu       sync.Mutex
	local    *net.UDPAddr
	sent     [][]byte
	sentTo   []net.Addr
	incoming []stubPacket
	idx      int
	closed   bool
}

func (s *stubPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, nil, net.ErrClosed
	}
	if s.idx >= len(s.incoming) {
		return 0, nil, stubTimeoutErr{}
	}
	pkt := s.incoming[s.idx]
	s.idx++
	n := copy(p, pkt.data)
	return n, pkt.from, nil
}

func (s *stubPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, append([]byte(nil), p...))
	s.sentTo = append(s.sentTo, addr)
	return len(p), nil
}

func (s *stubPacketConn) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return nil
}

func (s *stubPacketConn) LocalAddr() net.Addr              { return s.local }
func (s *stubPacketConn) SetDeadline(time.Time) error      { return nil }
func (s *stubPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (s *stubPacketConn) SetWriteDeadline(time.Time) error { return nil }

type blockingSSDPConn struct {
	local  *net.UDPAddr
	closeC chan struct{}
	once   sync.Once
}

func newBlockingSSDPConn(local *net.UDPAddr) *blockingSSDPConn {
	return &blockingSSDPConn{local: local, closeC: make(chan struct{})}
}

func (b *blockingSSDPConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-b.closeC
	return 0, nil, net.ErrClosed
}

func (b *blockingSSDPConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }

func (b *blockingSSDPConn) Close() error {
	b.once.Do(func() { close(b.closeC) })
	return nil
}

func (b *blockingSSDPConn) LocalAddr() net.Addr              { return b.local }
func (b *blockingSSDPConn) SetDeadline(time.Time) error      { return nil }
func (b *blockingSSDPConn) SetReadDeadline(time.Time) error  { return nil }
func (b *blockingSSDPConn) SetWriteDeadline(time.Time) error { return nil }

func TestExtractXMLElement(t *testing.T) {
	soap := []byte(`<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
      <NewExternalIPAddress>  198.51.100.42  </NewExternalIPAddress>
      <u:NewUptime>3600</u:NewUptime>
    </u:GetExternalIPAddressResponse>
  </s:Body>
</s:Envelope>`)

	if got := ExtractXMLElement(soap, "NewExternalIPAddress"); got != "198.51.100.42" {
		t.Fatalf("unexpected external IP: %q", got)
	}
	if got := ExtractXMLElement(soap, "newuptime"); got != "3600" {
		t.Fatalf("expected case-insensitive namespace match, got %q", got)
	}
	if got := ExtractXMLElement(soap, "MissingField"); got != "" {
		t.Fatalf("expected empty string for missing element, got %q", got)
	}
	if got := ExtractXMLElement([]byte(`<broken`), "NewUptime"); got != "" {
		t.Fatalf("expected empty string for malformed XML, got %q", got)
	}
}

func TestParseSSDPResponseHeaders(t *testing.T) {
	raw := []byte("HTTP/1.1 200 OK\r\n" +
		"CACHE-CONTROL: max-age=1800\r\n" +
		"location: http://192.168.1.1:1900/rootDesc.xml \r\n" +
		"Server: ExampleRouter/1.0 UPnP/1.1\r\n" +
		"st: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" +
		"\r\n")
	loc, srv, st := ParseSSDPResponseHeaders(raw)
	if loc != "http://192.168.1.1:1900/rootDesc.xml" || srv != "ExampleRouter/1.0 UPnP/1.1" || st != SSDPTargetIGD1 {
		t.Fatalf("unexpected parsed headers: loc=%q srv=%q st=%q", loc, srv, st)
	}

	// 非 HTTP 起始行（例如回环收到的 M-SEARCH 或 NOTIFY）必须被忽略
	msearch := []byte("M-SEARCH * HTTP/1.1\r\nHOST: " + ssdpMulticastAddr + "\r\nLOCATION: http://192.168.1.9/bad.xml\r\n\r\n")
	if l, s, target := ParseSSDPResponseHeaders(msearch); l != "" || s != "" || target != "" {
		t.Fatalf("expected M-SEARCH packet ignored, got loc=%q srv=%q st=%q", l, s, target)
	}
}

func TestSearchSSDPTargetsDedupLimitsAndCtxCancel(t *testing.T) {
	srcIP := netip.MustParseAddr("192.168.1.2")
	var capturedSrc netip.Addr
	conn := &stubPacketConn{
		local: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 51000},
		incoming: []stubPacket{
			// 回环 M-SEARCH 请求：应计入收包但不进入响应列表
			{
				data: []byte("M-SEARCH * HTTP/1.1\r\nHOST: " + ssdpMulticastAddr + "\r\nST: ssdp:all\r\n\r\n"),
				from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 51000},
			},
			// 合法应答 1
			{
				data: []byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/desc.xml\r\nSERVER: Router/1\r\nST: " + SSDPTargetIGD1 + "\r\n\r\n"),
				from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1900},
			},
			// 重复的 senderIP|LOCATION：应去重
			{
				data: []byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/desc.xml\r\nSERVER: Router/1\r\nST: " + SSDPTargetIGD2 + "\r\n\r\n"),
				from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1900},
			},
			// 仅有 SERVER 头、无 LOCATION：仍保留给上层决定
			{
				data: []byte("HTTP/1.1 200 OK\r\nSERVER: Speaker/2\r\nST: ssdp:all\r\n\r\n"),
				from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 30), Port: 1900},
			},
			// 第 5 包：受 MaxResponses=4 截断，不应被读取
			{
				data: []byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.99:80/later.xml\r\nSERVER: Extra/1\r\n\r\n"),
				from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 99), Port: 1900},
			},
		},
	}

	res, err := SearchSSDP(context.Background(), SSDPSearchOptions{
		SourceIP:     srcIP,
		Targets:      []string{SSDPTargetIGD1, SSDPTargetIGD2},
		Timeout:      100 * time.Millisecond,
		MaxResponses: 4,
		OpenUDP4: func(src netip.Addr) (net.PacketConn, error) {
			capturedSrc = src
			return conn, nil
		},
	})
	if err != nil {
		t.Fatalf("SearchSSDP: %v", err)
	}
	if capturedSrc != srcIP {
		t.Fatalf("expected physical source IP %s bound, got %s", srcIP, capturedSrc)
	}
	if len(conn.sent) != 2 {
		t.Fatalf("expected 2 M-SEARCH packets sent for 2 targets, got %d", len(conn.sent))
	}
	if !strings.Contains(string(conn.sent[0]), "ST: "+SSDPTargetIGD1+"\r\n") || !strings.Contains(string(conn.sent[1]), "ST: "+SSDPTargetIGD2+"\r\n") {
		t.Fatalf("unexpected M-SEARCH payloads: %q, %q", string(conn.sent[0]), string(conn.sent[1]))
	}
	if gotDst := conn.sentTo[0].String(); gotDst != ssdpMulticastAddr {
		t.Fatalf("expected multicast destination %s, got %s", ssdpMulticastAddr, gotDst)
	}
	if res.PacketsReceived != 4 {
		t.Fatalf("expected MaxResponses cap at 4 packets, got %d", res.PacketsReceived)
	}
	if len(res.Responses) != 2 {
		t.Fatalf("expected 2 deduplicated responses within cap, got %+v", res.Responses)
	}

	// 验证无效源地址与空 Targets 被拒绝
	if _, err := SearchSSDP(context.Background(), SSDPSearchOptions{
		SourceIP: netip.MustParseAddr("2001:db8::1"),
		Targets:  []string{SSDPTargetAll},
	}); err == nil {
		t.Fatal("expected IPv6 source rejected for IPv4 SSDP search")
	}
	if _, err := SearchSSDP(context.Background(), SSDPSearchOptions{
		SourceIP: srcIP,
	}); err == nil {
		t.Fatal("expected empty targets rejected")
	}

	// 验证 ctx 取消立即解除 ReadFrom 阻塞
	bConn := newBlockingSSDPConn(&net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 51001})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err = SearchSSDP(ctx, SSDPSearchOptions{
		SourceIP: srcIP,
		Targets:  []string{SSDPTargetAll},
		Timeout:  5 * time.Second,
		OpenUDP4: func(netip.Addr) (net.PacketConn, error) { return bConn, nil },
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("expected SearchSSDP to unblock immediately on ctx cancel, took %v", elapsed)
	}
}

func TestReadOnlyUPnPClientDiscoverSSDPFiltersNonHTTPScheme(t *testing.T) {
	conn := &stubPacketConn{
		local: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 51002},
		incoming: []stubPacket{
			{
				data: []byte("HTTP/1.1 200 OK\r\nLOCATION: ftp://192.168.1.50/bad.xml\r\nSERVER: Bad/1\r\n\r\n"),
				from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 50), Port: 1900},
			},
			{
				data: []byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:52869/desc.xml\r\nSERVER: Router/1\r\n\r\n"),
				from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1900},
			},
		},
	}

	cli := NewReadOnlyUPnPClient(nil, nil)
	cli.timeout = 100 * time.Millisecond
	cli.openUDP4 = func(netip.Addr) (net.PacketConn, error) { return conn, nil }

	cands, err := cli.discoverSSDP(context.Background(), netip.MustParseAddr("192.168.1.2"))
	if err != nil {
		t.Fatalf("discoverSSDP: %v", err)
	}
	if len(cands) != 1 || cands[0].Location != "http://192.168.1.1:52869/desc.xml" || cands[0].SenderIP != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("unexpected SSDP candidates: %+v", cands)
	}
}
