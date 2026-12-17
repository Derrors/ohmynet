package discovery_test

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/device/discovery"
	"github.com/Derrors/ohmynet/internal/netx"
)

type fakePacket struct {
	data []byte
	from *net.UDPAddr
}

type fakePacketConn struct {
	mu       sync.Mutex
	local    *net.UDPAddr
	sent     [][]byte
	sentTo   []net.Addr
	incoming []fakePacket
	idx      int
}

func (f *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.idx >= len(f.incoming) {
		return 0, nil, timeoutNetErr{}
	}
	pkt := f.incoming[f.idx]
	f.idx++
	n := copy(p, pkt.data)
	return n, pkt.from, nil
}

func (f *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := append([]byte(nil), p...)
	f.sent = append(f.sent, cp)
	f.sentTo = append(f.sentTo, addr)
	return len(p), nil
}

func (f *fakePacketConn) Close() error                     { return nil }
func (f *fakePacketConn) LocalAddr() net.Addr              { return f.local }
func (f *fakePacketConn) SetDeadline(time.Time) error      { return nil }
func (f *fakePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakePacketConn) SetWriteDeadline(time.Time) error { return nil }

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "i/o timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

func encodeTestDNSName(name string) []byte {
	trimmed := strings.TrimSuffix(name, ".")
	parts := strings.Split(trimmed, ".")
	var out []byte
	for _, p := range parts {
		out = append(out, byte(len(p)))
		out = append(out, p...)
	}
	return append(out, 0)
}

func buildTestMDNSResponse(hostName, serviceType, instanceName string, ipv4 [4]byte) []byte {
	pkt := make([]byte, 12)
	// Response flags QR=1, AA=1 (0x8400), ANCOUNT=3 (PTR + SRV + A)
	binary.BigEndian.PutUint16(pkt[2:4], 0x8400)
	binary.BigEndian.PutUint16(pkt[6:8], 3)

	// 1. PTR: serviceType -> instanceName
	ptrRData := encodeTestDNSName(instanceName)
	pkt = append(pkt, encodeTestDNSName(serviceType)...)
	pkt = binary.BigEndian.AppendUint16(pkt, 12) // PTR
	pkt = binary.BigEndian.AppendUint16(pkt, 1)  // IN
	pkt = binary.BigEndian.AppendUint32(pkt, 120)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(ptrRData)))
	pkt = append(pkt, ptrRData...)

	// 2. SRV: instanceName -> hostName
	srvRData := make([]byte, 6)
	binary.BigEndian.PutUint16(srvRData[4:6], 80)
	srvRData = append(srvRData, encodeTestDNSName(hostName)...)
	pkt = append(pkt, encodeTestDNSName(instanceName)...)
	pkt = binary.BigEndian.AppendUint16(pkt, 33) // SRV
	pkt = binary.BigEndian.AppendUint16(pkt, 1)
	pkt = binary.BigEndian.AppendUint32(pkt, 120)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(srvRData)))
	pkt = append(pkt, srvRData...)

	// 3. A: hostName -> ipv4
	pkt = append(pkt, encodeTestDNSName(hostName)...)
	pkt = binary.BigEndian.AppendUint16(pkt, 1) // A
	pkt = binary.BigEndian.AppendUint16(pkt, 1)
	pkt = binary.BigEndian.AppendUint32(pkt, 120)
	pkt = binary.BigEndian.AppendUint16(pkt, 4)
	pkt = append(pkt, ipv4[:]...)

	return pkt
}

// TestMDNSOneShotQuerySemanticsBoundsAndMalformed 覆盖：
// 绝不绑定 5353、查询带 RFC 6762 QU 一次性查询位、响应条数与报文大小上限、畸形报文不崩溃。
func TestMDNSOneShotQuerySemanticsBoundsAndMalformed(t *testing.T) {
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

	// 1. 验证强守卫：若底层返回端口 5353 的 socket，必须拒绝执行（绝不占用 5353）
	badConn := &fakePacketConn{local: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 5353}}
	cliBad := discovery.NewMDNSClient(netMgr, discovery.MDNSOptions{
		ServiceTypes:  []string{"_http._tcp.local."},
		CollectWindow: 50 * time.Millisecond,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return badConn, nil },
	})
	if _, _, err := cliBad.Discover(context.Background(), "", time.Now()); err == nil {
		t.Fatalf("expected error when socket binds port 5353")
	}

	// 2. 正常临时端口回放：包含 1 条合法响应、1 条超长包（> maxPacketSize）、1 条压缩指针死循环畸形包、2 条超 maxResponses 响应
	validPkt := buildTestMDNSResponse("LivingTV.local.", "_airplay._tcp.local.", "LivingTV._airplay._tcp.local.", [4]byte{192, 168, 1, 55})
	loopPkt := []byte{
		0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
		0xC0, 0x0C, // 指向自身 offset 12 的压缩指针死循环
	}
	oversizedPkt := make([]byte, 600)

	conn := &fakePacketConn{
		local: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 49152},
		incoming: []fakePacket{
			{data: oversizedPkt, from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 60), Port: 5353}},
			{data: loopPkt, from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 61), Port: 5353}},
			{data: validPkt, from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 55), Port: 5353}},
			// 额外两条超过 maxResponses=2 上限，应不再读取
			{data: buildTestMDNSResponse("Extra1.local.", "_ssh._tcp.local.", "Extra1._ssh._tcp.local.", [4]byte{192, 168, 1, 62}), from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 62), Port: 5353}},
		},
	}

	cli := discovery.NewMDNSClient(netMgr, discovery.MDNSOptions{
		ServiceTypes:  []string{"_services._dns-sd._udp.local.", "_airplay._tcp.local."},
		CollectWindow: 100 * time.Millisecond,
		MaxPacketSize: 512,
		MaxResponses:  2, // 仅处理 loopPkt + validPkt 两条，不处理 Extra1
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return conn, nil },
	})

	obs, stats, err := cli.Discover(context.Background(), "", time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(conn.sent) != 1 {
		t.Fatalf("expected 1 batched mDNS query sent, got %d", len(conn.sent))
	}
	// 验证发出查询的包头与 QU 位（0x8001）
	qPkt := conn.sent[0]
	if flags := binary.BigEndian.Uint16(qPkt[2:4]); flags != 0 {
		t.Fatalf("expected standard query flags=0, got 0x%04x", flags)
	}
	if qd := binary.BigEndian.Uint16(qPkt[4:6]); qd != 2 {
		t.Fatalf("expected QDCOUNT=2, got %d", qd)
	}
	// 末尾 4 字节为 QTYPE(PTR=12) + QCLASS(IN|QU=0x8001)
	if qtype := binary.BigEndian.Uint16(qPkt[len(qPkt)-4 : len(qPkt)-2]); qtype != 12 {
		t.Fatalf("expected QTYPE=PTR(12), got %d", qtype)
	}
	if qclass := binary.BigEndian.Uint16(qPkt[len(qPkt)-2:]); qclass != 0x8001 {
		t.Fatalf("expected RFC 6762 QU bit QCLASS=0x8001, got 0x%04x", qclass)
	}
	if stats.PacketsReceived != 2 || stats.TruncatedOrSkipped != 2 {
		t.Fatalf("expected PacketsReceived=2 (capped) TruncatedOrSkipped=2 (oversized+loop), got %+v", stats)
	}
	if len(obs) != 1 || obs[0].IP != "192.168.1.55" || obs[0].Hostname != "LivingTV" {
		t.Fatalf("unexpected mDNS observations: %+v", obs)
	}
}

// TestMDNSRejectsCrossHostSpoofedARecordAndRespectsCtxCancel 验证本链路主机不得冒充他机 IP 且 ctx 取消时立刻返回。
func TestMDNSRejectsCrossHostSpoofedARecordAndRespectsCtxCancel(t *testing.T) {
	sys := &fakeSysNet{
		links:  []netx.LinkInfo{{Index: 2, Name: "eth0", Type: "device", IsUp: true}},
		routes: []netx.RouteInfo{{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")}},
		addrs:  []netx.IPAddrInfo{{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.2"), PrefixLen: 24}},
	}
	netMgr := netx.NewManager(netx.Config{Sys: sys})

	// 1. 跨主机 A 记录防伪造：192.168.1.50（本链路内）发送 A 记录声称自己是网关 192.168.1.1 -> 必须丢弃该 A 记录，192.168.1.1 不得获得主机名。
	spoofPkt := buildTestMDNSResponse("FakeGateway.local.", "_http._tcp.local.", "FakeGateway._http._tcp.local.", [4]byte{192, 168, 1, 1})
	conn := &fakePacketConn{
		local:    &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50010},
		incoming: []fakePacket{{data: spoofPkt, from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 50), Port: 5353}}},
	}
	cli := discovery.NewMDNSClient(netMgr, discovery.MDNSOptions{
		ServiceTypes:  []string{"_http._tcp.local."},
		CollectWindow: 50 * time.Millisecond,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return conn, nil },
	})
	obs, _, err := cli.Discover(context.Background(), "", time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range obs {
		if o.IP == "192.168.1.1" {
			t.Fatalf("cross-host spoof check failed: on-link host 192.168.1.50 spoofed A record for gateway 192.168.1.1: %+v", obs)
		}
	}

	// 2. ctx 取消时阻塞中的 ReadFrom 必须被 Close 立刻唤醒，不等待 5 秒 CollectWindow。
	bConn := newBlockingPacketConn(&net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50011})
	cliSlow := discovery.NewMDNSClient(netMgr, discovery.MDNSOptions{
		ServiceTypes:  []string{"_http._tcp.local."},
		CollectWindow: 5 * time.Second,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return bConn, nil },
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, _, _ = cliSlow.Discover(ctx, "", time.Now())
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("mDNS Discover did not unblock promptly on ctx cancel (took %v)", elapsed)
	}
}

type blockingPacketConn struct {
	local  *net.UDPAddr
	closed chan struct{}
	once   sync.Once
}

func newBlockingPacketConn(local *net.UDPAddr) *blockingPacketConn {
	return &blockingPacketConn{local: local, closed: make(chan struct{})}
}
func (b *blockingPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-b.closed
	return 0, nil, net.ErrClosed
}
func (b *blockingPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (b *blockingPacketConn) Close() error                              { b.once.Do(func() { close(b.closed) }); return nil }
func (b *blockingPacketConn) LocalAddr() net.Addr                       { return b.local }
func (b *blockingPacketConn) SetDeadline(time.Time) error               { return nil }
func (b *blockingPacketConn) SetReadDeadline(time.Time) error           { return nil }
func (b *blockingPacketConn) SetWriteDeadline(time.Time) error          { return nil }

// FuzzParseMDNSMessage 覆盖 mDNS 报文解析模糊测试：任意畸形字节输入均不得 panic 或死循环。
func FuzzParseMDNSMessage(f *testing.F) {
	f.Add(buildTestMDNSResponse("NAS.local.", "_http._tcp.local.", "NAS._http._tcp.local.", [4]byte{192, 168, 1, 2}))
	f.Add([]byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 0x0C})
	f.Add([]byte{0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x3f})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = discovery.ParseMDNSMessage(data)
	})
}

func buildTestMDNSTXTRData(entries []string) []byte {
	var out []byte
	for _, s := range entries {
		out = append(out, byte(len(s)))
		out = append(out, s...)
	}
	return out
}

func buildTestMDNSTXTResponse(instanceName string, txtEntries []string, hostName string, ipv4 *[4]byte) []byte {
	pkt := make([]byte, 12)
	anCount := uint16(1)
	if ipv4 != nil && hostName != "" {
		anCount = 2
	}
	binary.BigEndian.PutUint16(pkt[2:4], 0x8400)
	binary.BigEndian.PutUint16(pkt[6:8], anCount)

	txtData := buildTestMDNSTXTRData(txtEntries)
	pkt = append(pkt, encodeTestDNSName(instanceName)...)
	pkt = binary.BigEndian.AppendUint16(pkt, 16) // TXT
	pkt = binary.BigEndian.AppendUint16(pkt, 1)  // IN
	pkt = binary.BigEndian.AppendUint32(pkt, 120)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(len(txtData)))
	pkt = append(pkt, txtData...)

	if ipv4 != nil && hostName != "" {
		pkt = append(pkt, encodeTestDNSName(hostName)...)
		pkt = binary.BigEndian.AppendUint16(pkt, 1) // A
		pkt = binary.BigEndian.AppendUint16(pkt, 1)
		pkt = binary.BigEndian.AppendUint32(pkt, 120)
		pkt = binary.BigEndian.AppendUint16(pkt, 4)
		pkt = append(pkt, ipv4[:]...)
	}
	return pkt
}

// TestMDNSAllowlistedTXTModelExtractionAndSecretDrop 验证：
//  1. 仅提取严格白名单键（model / rpMd / md / fn / manufacturer），token / pk / auth 等敏感键必须被彻底丢弃；
//  2. Apple 硬件型号标识（如 Mac15,6 / iPhone16,2）映射为易读型号并补充 manufacturer=Apple；
//  3. 仅携带 TXT 的应答包（无 A/AAAA 记录）仍可安全归并到 senderIP。
func TestMDNSAllowlistedTXTModelExtractionAndSecretDrop(t *testing.T) {
	ipMac := [4]byte{192, 168, 1, 61}
	pktMac := buildTestMDNSTXTResponse(
		"MacBook-Pro._device-info._tcp.local.",
		[]string{"model=Mac15,6", "token=secret-should-drop", "pk=deadbeef", "rpBA=aa:bb:cc"},
		"MacBook-Pro.local.",
		&ipMac,
	)

	parsed, err := discovery.ParseMDNSMessage(pktMac)
	if err != nil {
		t.Fatalf("ParseMDNSMessage: %v", err)
	}
	foundTXT := false
	for _, rr := range parsed.Records {
		if rr.Type == 16 {
			foundTXT = true
			if rr.TXT["model"] != "Mac15,6" {
				t.Fatalf("expected allowlisted model=Mac15,6, got %+v", rr.TXT)
			}
			for _, forbidden := range []string{"token", "pk", "rpba"} {
				if _, leaked := rr.TXT[forbidden]; leaked {
					t.Fatalf("forbidden TXT key %q leaked into parsed record: %+v", forbidden, rr.TXT)
				}
			}
		}
	}
	if !foundTXT {
		t.Fatalf("expected parsed TXT record in %+v", parsed.Records)
	}

	// TXT-only _companion-link 应答（无 A 记录）+ GoogleCast md/fn 应答
	pktPhone := buildTestMDNSTXTResponse(
		"Phone._companion-link._tcp.local.",
		[]string{"rpMd=iPhone16,2", "rpAD=should-drop"},
		"",
		nil,
	)
	pktCast := buildTestMDNSTXTResponse(
		"Cast._googlecast._tcp.local.",
		[]string{"md=Chromecast Ultra", "fn=Living Room TV", "id=should-drop"},
		"",
		nil,
	)

	sys := &fakeSysNet{
		links:  []netx.LinkInfo{{Index: 2, Name: "eth0", Type: "device", IsUp: true}},
		routes: []netx.RouteInfo{{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1")}},
		addrs:  []netx.IPAddrInfo{{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.2"), PrefixLen: 24}},
	}
	netMgr := netx.NewManager(netx.Config{Sys: sys})
	conn := &fakePacketConn{
		local: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50030},
		incoming: []fakePacket{
			{data: pktMac, from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 61), Port: 5353}},
			{data: pktPhone, from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 62), Port: 5353}},
			{data: pktCast, from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 63), Port: 5353}},
		},
	}
	cli := discovery.NewMDNSClient(netMgr, discovery.MDNSOptions{
		ServiceTypes:  []string{"_device-info._tcp.local."},
		CollectWindow: 50 * time.Millisecond,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return conn, nil },
	})
	obs, _, err := cli.Discover(context.Background(), "", time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(obs) != 3 {
		t.Fatalf("expected 3 mDNS observations, got %+v", obs)
	}
	// 192.168.1.61: MacBook Pro
	if obs[0].IP != "192.168.1.61" || obs[0].Hostname != "MacBook-Pro" ||
		obs[0].Detail["model"] != `MacBook Pro 14" (M3 Pro)` ||
		obs[0].Detail["raw_model"] != "Mac15,6" ||
		obs[0].Detail["manufacturer"] != "Apple" {
		t.Fatalf("unexpected MacBook obs: %+v", obs[0])
	}
	// 192.168.1.62: TXT-only iPhone
	if obs[1].IP != "192.168.1.62" ||
		obs[1].Detail["model"] != "iPhone 15 Pro Max" ||
		obs[1].Detail["manufacturer"] != "Apple" {
		t.Fatalf("unexpected iPhone TXT-only obs: %+v", obs[1])
	}
	// 192.168.1.63: Google Cast fn + md
	if obs[2].IP != "192.168.1.63" || obs[2].Hostname != "Living Room TV" ||
		obs[2].Detail["model"] != "Chromecast Ultra" {
		t.Fatalf("unexpected Cast obs: %+v", obs[2])
	}
}

// mDNS 主机名中的控制字符（ESC、换行）不得原样进入观测 Hostname。
func TestMDNSHostnameRejectsControlChars(t *testing.T) {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[2:4], 0x8400)
	binary.BigEndian.PutUint16(pkt[6:8], 1)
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

	conn := &fakePacketConn{
		local:    &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50001},
		incoming: []fakePacket{{data: pkt, from: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 77), Port: 5353}}},
	}
	netMgr := netx.NewManager(netx.Config{Sys: newLANSysNetFixture()})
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

// mDNS 须按 RFC 6762 §11 仅接受本链路来源，拒绝非本链路公网来源的伪造应答。
func TestMDNSRejectsOffLinkResponder(t *testing.T) {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[2:4], 0x8400)
	binary.BigEndian.PutUint16(pkt[6:8], 1)
	pkt = append(pkt, encodeTestDNSName("spoof.local")...)
	rr := make([]byte, 10)
	binary.BigEndian.PutUint16(rr[0:2], 1)
	binary.BigEndian.PutUint16(rr[2:4], 1)
	binary.BigEndian.PutUint16(rr[8:10], 4)
	pkt = append(pkt, rr...)
	pkt = append(pkt, 192, 168, 1, 1)

	conn := &fakePacketConn{
		local:    &net.UDPAddr{IP: net.IPv4(192, 168, 1, 2), Port: 50002},
		incoming: []fakePacket{{data: pkt, from: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 5353}}},
	}
	netMgr := netx.NewManager(netx.Config{Sys: newLANSysNetFixture()})
	cli := discovery.NewMDNSClient(netMgr, discovery.MDNSOptions{
		CollectWindow: 50 * time.Millisecond,
		OpenUDP4:      func(netip.Addr) (net.PacketConn, error) { return conn, nil },
	})
	obs, _, _ := cli.Discover(context.Background(), "", time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))
	if len(obs) != 0 {
		t.Fatalf("off-link responder 203.0.113.9 accepted, produced %+v", obs)
	}
}
