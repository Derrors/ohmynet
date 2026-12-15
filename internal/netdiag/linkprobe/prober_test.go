package linkprobe

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/miekg/dns"
)

func allowLoopbackForTest(ip netip.Addr) error {
	if ip.IsValid() && ip.Zone() == "" && ip.Unmap().IsLoopback() {
		return nil
	}
	return CheckTargetIP(ip)
}

func newTestNetMgr(t *testing.T, dnsUpstreams []string) *netx.Manager {
	t.Helper()
	return netx.NewManager(netx.Config{
		DNSUpstreams:     dnsUpstreams,
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		OverrideSourceV6: netip.MustParseAddr("::1"),
	})
}

func newTestProber(t *testing.T, mgr *netx.Manager, rootCAs *x509.CertPool) *NetxProber {
	t.Helper()
	p := NewNetxProber(NetxProberConfig{
		NetMgr: mgr,
		ICMPCheckFn: func() netx.ICMPCapability {
			return netx.ICMPCapability{Available: false, Reason: "net.ipv4.ping_group_range"}
		},
	})
	p.testTargetIPCheck = allowLoopbackForTest
	p.testHTTPSRootCAs = rootCAs
	return p
}

// TestCheckTargetIPTable 覆盖 M6a §7 #2 / D4 / A3 #1 的全部禁止与放行地址类别。
func TestCheckTargetIPTable(t *testing.T) {
	blocked := []struct {
		name string
		ip   netip.Addr
	}{
		{"invalid", netip.Addr{}},
		{"v4_unspecified", netip.MustParseAddr("0.0.0.0")},
		{"v4_this_net", netip.MustParseAddr("0.1.2.3")},
		{"v4_rfc1918_10", netip.MustParseAddr("10.0.0.1")},
		{"v4_cgnat_start", netip.MustParseAddr("100.64.0.1")},
		{"v4_cgnat_end", netip.MustParseAddr("100.127.255.254")},
		{"v4_loopback", netip.MustParseAddr("127.0.0.1")},
		{"v4_link_local", netip.MustParseAddr("169.254.1.1")},
		{"v4_rfc1918_172", netip.MustParseAddr("172.16.0.1")},
		{"v4_ietf_192_0_0", netip.MustParseAddr("192.0.0.1")},
		{"v4_test_net_1", netip.MustParseAddr("192.0.2.1")},
		{"v4_6to4_relay_192_88_99", netip.AddrFrom4([4]byte{192, 88, 99, 1})},
		{"v4_rfc1918_192_168", netip.MustParseAddr("192.168.1.1")},
		{"v4_benchmark_fakeip", netip.MustParseAddr("198.18.0.1")},
		{"v4_test_net_2", netip.MustParseAddr("198.51.100.1")},
		{"v4_test_net_3", netip.MustParseAddr("203.0.113.1")},
		{"v4_multicast", netip.MustParseAddr("224.0.0.1")},
		{"v4_reserved_240", netip.MustParseAddr("240.0.0.1")},
		{"v4_broadcast", netip.MustParseAddr("255.255.255.255")},

		{"v6_unspecified", netip.MustParseAddr("::")},
		{"v6_loopback", netip.MustParseAddr("::1")},
		{"v6_ipv4_compat", netip.MustParseAddr("::192.168.1.1")},
		{"v6_v4mapped_private", netip.MustParseAddr("::ffff:192.168.1.1")},
		{"v6_v4mapped_10", netip.MustParseAddr("::ffff:10.0.0.1")},
		{"v6_v4mapped_loopback", netip.MustParseAddr("::ffff:127.0.0.1")},
		{"v6_v4mapped_cgnat", netip.MustParseAddr("::ffff:100.64.0.1")},
		{"v6_v4mapped_fakeip", netip.MustParseAddr("::ffff:198.18.0.1")},
		{"v6_v4mapped_6to4_relay", netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 88, 99, 1})},
		{"v6_discard_100", netip.MustParseAddr("100::1")},
		{"v6_doc_2001_db8", netip.MustParseAddr("2001:db8::1")},
		{"v6_benchmark_2001_2", netip.AddrFrom16([16]byte{0x20, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})},
		{"v6_orchid_2001_10", netip.AddrFrom16([16]byte{0x20, 0x01, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})},
		{"v6_orchidv2_2001_20", netip.AddrFrom16([16]byte{0x20, 0x01, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})},
		{"v6_6to4_wholesale_even_public", netip.MustParseAddr("2002:0101:0101::1")},
		{"v6_ula_fc00", netip.MustParseAddr("fc00::1")},
		{"v6_ula_fd00", netip.MustParseAddr("fd12:3456:789a::1")},
		{"v6_link_local", netip.MustParseAddr("fe80::1")},
		{"v6_link_local_zone", netip.MustParseAddr("fe80::1%eth0")},
		{"v6_global_with_zone", netip.AddrFrom16([16]byte{0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11}).WithZone("eth0")},
		{"v6_sitelocal_fec0", netip.MustParseAddr("fec0::1")},
		{"v6_multicast", netip.MustParseAddr("ff02::1")},
		{"v6_nat64_wkp_private_192", netip.MustParseAddr("64:ff9b::192.168.1.1")},
		{"v6_nat64_wkp_private_10", netip.MustParseAddr("64:ff9b::10.0.0.1")},
		{"v6_nat64_wkp_loopback", netip.MustParseAddr("64:ff9b::127.0.0.1")},
		{"v6_nat64_wkp_cgnat", netip.MustParseAddr("64:ff9b::100.64.0.1")},
		{"v6_nat64_local_96_private", netip.MustParseAddr("64:ff9b:1::192.168.1.1")},
		{"v6_nat64_local_48_private", netip.MustParseAddr("64:ff9b:1:c0a8:0001::")},
		{"v6_nat64_local_zero", netip.MustParseAddr("64:ff9b:1::")},
		{"v6_nat64_local_64_embedded_loopback_bypass", netip.MustParseAddr("64:ff9b:1:0:0:7f00:0001:0808")},
		{"v6_nat64_local_64_public_tail_bypass", netip.MustParseAddr("64:ff9b:1:0:0:7f00:0108:0808")},
		{"v6_nat64_local_wholesale_even_public", netip.MustParseAddr("64:ff9b:1::8.8.8.8")},
		{"v6_teredo_2001_0", netip.MustParseAddr("2001:0:4136:e378:8000:63bf:3fff:fdd2")},
		{"v6_siit_v4_translated_loopback", netip.MustParseAddr("::ffff:0:127.0.0.1")},
		{"v6_siit_v4_translated_public", netip.MustParseAddr("::ffff:0:8.8.8.8")},
	}
	for _, tc := range blocked {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			err := CheckTargetIP(tc.ip)
			if err == nil {
				t.Fatalf("CheckTargetIP(%v) = nil, want ErrBlockedTarget", tc.ip)
			}
			if !errors.Is(err, ErrBlockedTarget) {
				t.Fatalf("CheckTargetIP(%v) err = %v, want ErrBlockedTarget", tc.ip, err)
			}
		})
	}

	allowed := []struct {
		name string
		ip   netip.Addr
	}{
		{"v4_cloudflare", netip.MustParseAddr("1.1.1.1")},
		{"v4_google", netip.MustParseAddr("8.8.8.8")},
		{"v4_alidns", netip.MustParseAddr("223.5.5.5")},
		{"v4_dnspod", netip.MustParseAddr("119.29.29.29")},
		{"v6_v4mapped_public", netip.MustParseAddr("::ffff:1.1.1.1")},
		{"v6_nat64_wkp_public", netip.MustParseAddr("64:ff9b::1.1.1.1")},
		{"v6_public_global", netip.AddrFrom16([16]byte{0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11})},
	}
	for _, tc := range allowed {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			if err := CheckTargetIP(tc.ip); err != nil {
				t.Fatalf("CheckTargetIP(%v) unexpected err: %v", tc.ip, err)
			}
		})
	}
}

// TestValidateTargetSpecAndPort22AndDNSPortRejection 覆盖 D4 / §7 #3 / A3 #3。
func TestValidateTargetSpecAndPort22AndDNSPortRejection(t *testing.T) {
	// A3 #3 反向用例：API 校验层必须拒绝 dns 目标的 ip:port 写法。
	for _, badDNS := range []string{"223.5.5.5:53", "1.1.1.1:5353", "[2001:db8::1]:53", "dns.example.com", "192.168.1.1"} {
		_, err := ValidateTargetSpec(TargetSpec{
			Name:    "DNS",
			Kind:    KindDNS,
			Address: badDNS,
			Paths:   []string{PathDirect},
			Region:  RegionCN,
		})
		if err == nil {
			t.Fatalf("expected ValidateTargetSpec to reject dns address %q", badDNS)
		}
	}

	// 合法 dns 纯公网 IP 应规范化并补齐默认 query_name=example.com、interval_sec=300。
	gotDNS, err := ValidateTargetSpec(TargetSpec{
		Name:    "AliDNS",
		Kind:    KindDNS,
		Address: "223.5.5.5",
		Paths:   []string{PathDirect},
		Region:  RegionCN,
	})
	if err != nil {
		t.Fatalf("valid dns target rejected: %v", err)
	}
	if gotDNS.QueryName != DefaultDNSQueryName || gotDNS.IntervalSec != DefaultIntervalSec {
		t.Fatalf("unexpected normalized dns target: %+v", gotDNS)
	}

	// M1（预审修订）：proxy 路径仅允许 https；dns / tcp / icmp 均禁止走 proxy 路径。
	for _, tc := range []struct {
		kind string
		addr string
	}{
		{KindDNS, "1.1.1.1"},
		{KindICMP, "1.1.1.1"},
		{KindTCP, "1.1.1.1:443"},
	} {
		if _, err := ValidateTargetSpec(TargetSpec{
			Name:    "NoProxy",
			Kind:    tc.kind,
			Address: tc.addr,
			Paths:   []string{PathProxy},
			Region:  RegionIntl,
		}); !errors.Is(err, ErrInvalidTarget) {
			t.Fatalf("expected %s with proxy path to return ErrInvalidTarget, got %v", tc.kind, err)
		}
	}

	// §7 #3：tcp 22 端口在 allow_ssh_port=false 时创建和探测均被拒绝。
	sshTarget := TargetSpec{
		Name:         "VPS SSH",
		Kind:         KindTCP,
		Address:      "1.1.1.1:22",
		Paths:        []string{PathDirect},
		Region:       RegionVPS,
		AllowSSHPort: false,
	}
	if _, err := ValidateTargetSpec(sshTarget); !errors.Is(err, ErrSSHPortDisallowed) {
		t.Fatalf("ValidateTargetSpec(port 22, allow=false) = %v, want ErrSSHPortDisallowed", err)
	}
	prodProber := NewNetxProber(NetxProberConfig{NetMgr: newTestNetMgr(t, nil)})
	res := prodProber.Probe(context.Background(), ProbeRequest{Target: sshTarget, Path: PathDirect})
	if res.OK || res.ErrorCategory != ErrCatBlockedTarget {
		t.Fatalf("Probe(port 22, allow=false) = %+v, want blocked_target", res)
	}

	// allow_ssh_port=true 且地址为公网时允许通过校验。
	sshTarget.AllowSSHPort = true
	if _, err := ValidateTargetSpec(sshTarget); err != nil {
		t.Fatalf("ValidateTargetSpec(port 22, allow=true) unexpected err: %v", err)
	}

	// 频率下限 60 秒校验。
	if _, err := ValidateTargetSpec(TargetSpec{
		Name:        "TooFast",
		Kind:        KindDNS,
		Address:     "1.1.1.1",
		Paths:       []string{PathDirect},
		Region:      RegionIntl,
		IntervalSec: 59,
	}); err == nil {
		t.Fatal("expected interval_sec=59 to be rejected")
	}

	// https 拒绝 http://、userinfo、localhost、单标签主机名与私网 IP。
	for _, badHTTPS := range []string{
		"http://example.com/",
		"https://user:pass@example.com/",
		"https://localhost/",
		"https://sub.localhost/",
		"https://intranet/",
		"https://192.168.1.1/",
		"https://127.0.0.1/",
		"https://example.com:22/",
	} {
		if _, err := ValidateTargetSpec(TargetSpec{
			Name:    "BadHTTPS",
			Kind:    KindHTTPS,
			Address: badHTTPS,
			Paths:   []string{PathDirect},
			Region:  RegionOther,
		}); err == nil {
			t.Fatalf("expected https address %q to be rejected", badHTTPS)
		}
	}

	// §3 #5：HTTPS URL 脱敏去掉 userinfo / query / fragment。
	san := SanitizeAddressForLog(KindHTTPS, "https://user:secret@example.com/path?token=abc#frag")
	if san != "https://example.com/path" {
		t.Fatalf("SanitizeAddressForLog = %q, want https://example.com/path", san)
	}
}

func startFakeUDPOnlyDNSServer(t *testing.T, handler func(w dns.ResponseWriter, r *dns.Msg)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	srv := &dns.Server{
		PacketConn: pc,
		Handler:    dns.HandlerFunc(handler),
	}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// TestProberDNSUDPOnly 覆盖假 UDP DNS 探测的成功、SERVFAIL、TC=1 不回退 TCP、fake-ip 拦截、超时与私网拦截。
func TestProberDNSUDPOnly(t *testing.T) {
	var mode atomic.Int32 // 0=ok, 1=servfail, 2=truncated, 3=fakeip, 4=timeout
	dnsAddr := startFakeUDPOnlyDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		switch mode.Load() {
		case 0:
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("1.1.1.1"),
			})
			_ = w.WriteMsg(m)
		case 1:
			m.Rcode = dns.RcodeServerFailure
			_ = w.WriteMsg(m)
		case 2:
			m.Truncated = true
			_ = w.WriteMsg(m)
		case 3:
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("198.18.0.5"),
			})
			_ = w.WriteMsg(m)
		case 4:
			// 静默丢弃触发 UDP 超时
		}
	})

	p := newTestProber(t, newTestNetMgr(t, []string{dnsAddr}), nil)
	p.testTimeouts.dns = 200 * time.Millisecond

	target := TargetSpec{ID: "t-dns", Kind: KindDNS, Address: dnsAddr, QueryName: "example.com"}

	// 1. 成功
	res := p.Probe(context.Background(), ProbeRequest{Target: target, Path: PathDirect})
	if !res.OK || res.RemoteIPFamily != 4 || res.ErrorCategory != "" {
		t.Fatalf("dns success probe failed: %+v", res)
	}

	// 2. SERVFAIL -> dns
	mode.Store(1)
	res = p.Probe(context.Background(), ProbeRequest{Target: target, Path: PathDirect})
	if res.OK || res.ErrorCategory != ErrCatDNS {
		t.Fatalf("dns SERVFAIL want dns category, got %+v", res)
	}

	// 3. TC=1 截断不回退 TCP -> dns
	mode.Store(2)
	res = p.Probe(context.Background(), ProbeRequest{Target: target, Path: PathDirect})
	if res.OK || res.ErrorCategory != ErrCatDNS {
		t.Fatalf("dns truncated want dns category, got %+v", res)
	}

	// 4. fake-ip 响应 -> dns
	mode.Store(3)
	res = p.Probe(context.Background(), ProbeRequest{Target: target, Path: PathDirect})
	if res.OK || res.ErrorCategory != ErrCatDNS {
		t.Fatalf("dns fake-ip want dns category, got %+v", res)
	}

	// 5. 超时 -> timeout
	mode.Store(4)
	res = p.Probe(context.Background(), ProbeRequest{Target: target, Path: PathDirect})
	if res.OK || res.ErrorCategory != ErrCatTimeout {
		t.Fatalf("dns timeout want timeout category, got %+v", res)
	}

	// 6. 私网目标即使在 testTargetIPCheck 放行回环下仍被拦截 -> blocked_target
	privTarget := TargetSpec{ID: "t-priv", Kind: KindDNS, Address: "192.168.1.1"}
	res = p.Probe(context.Background(), ProbeRequest{Target: privTarget, Path: PathDirect})
	if res.OK || res.ErrorCategory != ErrCatBlockedTarget {
		t.Fatalf("private dns target want blocked_target, got %+v", res)
	}
}

// startFakeDualProxy 在 127.0.0.1 上启动同时支持 HTTP CONNECT 与 SOCKS5（验证 ATYP=0x03）的假代理。
// 为了确保测试绝不连接外部网络，任何目标主机均重定向拨号到本地 allowedDest（127.0.0.1:<port>），
// 并记录收到的原始目标地址以断言主机名原样转发。
func startFakeDualProxy(t *testing.T, allowedDest string, mode *atomic.Int32) (string, func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake proxy: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu   sync.Mutex
		seen []string
	)
	record := func(target string) {
		mu.Lock()
		seen = append(seen, target)
		mu.Unlock()
	}

	dialLocal := func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", addr)
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				first, err := br.Peek(1)
				if err != nil || len(first) == 0 {
					return
				}

				m := mode.Load()
				if first[0] == 0x05 {
					// SOCKS5
					var hdr [2]byte
					if _, err := io.ReadFull(br, hdr[:]); err != nil {
						return
					}
					methods := make([]byte, hdr[1])
					if _, err := io.ReadFull(br, methods); err != nil {
						return
					}
					_, _ = conn.Write([]byte{0x05, 0x00})

					var reqHdr [4]byte
					if _, err := io.ReadFull(br, reqHdr[:]); err != nil {
						return
					}
					var host string
					switch reqHdr[3] {
					case 0x01:
						var ip4 [4]byte
						if _, err := io.ReadFull(br, ip4[:]); err != nil {
							return
						}
						host = net.IP(ip4[:]).String()
					case 0x03:
						l, err := br.ReadByte()
						if err != nil {
							return
						}
						name := make([]byte, l)
						if _, err := io.ReadFull(br, name); err != nil {
							return
						}
						host = string(name)
					case 0x04:
						var ip6 [16]byte
						if _, err := io.ReadFull(br, ip6[:]); err != nil {
							return
						}
						host = net.IP(ip6[:]).String()
					default:
						return
					}
					var portBuf [2]byte
					if _, err := io.ReadFull(br, portBuf[:]); err != nil {
						return
					}
					port := int(binary.BigEndian.Uint16(portBuf[:]))
					record("socks5:" + net.JoinHostPort(host, strconv.Itoa(port)))

					if m == 1 {
						// Connection refused (REP=0x05)
						_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
						return
					}
					if m == 2 {
						// 模拟目标超时
						time.Sleep(400 * time.Millisecond)
						return
					}

					up, dErr := dialLocal(context.Background(), allowedDest)
					if dErr != nil {
						_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
						return
					}
					defer func() { _ = up.Close() }()
					_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
					pipeBoth(conn, br, up)
					return
				}

				// HTTP CONNECT
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				parts := strings.Fields(line)
				if len(parts) < 2 || parts[0] != http.MethodConnect {
					_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\n\r\n")
					return
				}
				target := parts[1]
				for {
					hl, rErr := br.ReadString('\n')
					if rErr != nil || hl == "\r\n" || hl == "\n" {
						break
					}
				}
				record("http:" + target)

				if m == 1 {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				if m == 2 {
					time.Sleep(400 * time.Millisecond)
					return
				}
				up, dErr := dialLocal(context.Background(), allowedDest)
				if dErr != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer func() { _ = up.Close() }()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				pipeBoth(conn, br, up)
			}(c)
		}
	}()

	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func pipeBoth(client net.Conn, clientReader io.Reader, upstream net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, clientReader)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		done <- struct{}{}
	}()
	<-done
}

// TestProberTCPHTTPSAndDualProxy 覆盖 §7 #1：
// TCP、HTTPS（四段耗时 / HEAD / UA / 不跟随重定向 / 0 字节响应体 / TLS 失败 / 非 2xx-3xx / 超时）、
// 双协议代理（HTTP CONNECT + SOCKS5 原样传域名）与代理不可达归类。
func TestProberTCPHTTPSAndDualProxy(t *testing.T) {
	// 1. 启动本地 TCP 监听 + 已关闭端口
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcpLn.Close() })
	go func() {
		for {
			c, aErr := tcpLn.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	// 2. 启动本地 httptest TLS 服务器
	var (
		gotMethod atomic.Value
		gotUA     atomic.Value
		bodySent  atomic.Int32
		httpMode  atomic.Int32 // 0=204, 1=302 redirect, 2=503, 3=slow timeout
	)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod.Store(r.Method)
		gotUA.Store(r.Header.Get("User-Agent"))
		switch httpMode.Load() {
		case 0:
			w.WriteHeader(http.StatusNoContent)
		case 1:
			w.Header().Set("Location", "/should-not-follow")
			w.WriteHeader(http.StatusFound)
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 3:
			time.Sleep(400 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		default:
			bodySent.Add(1)
			_, _ = w.Write([]byte("unexpected-body"))
		}
	}))
	t.Cleanup(tlsSrv.Close)

	rootPool := x509.NewCertPool()
	rootPool.AddCert(tlsSrv.Certificate())

	// 3. 本地 DNS 服务器（仅用于解析 test.example.invalid -> 127.0.0.1，测直连四段耗时中的 DNS 阶段）
	dnsAddr := startFakeUDPOnlyDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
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

	mgr := newTestNetMgr(t, []string{dnsAddr})
	p := newTestProber(t, mgr, rootPool)
	p.testTimeouts.tcp = 250 * time.Millisecond
	p.testTimeouts.https = 250 * time.Millisecond

	// TCP direct 成功
	tcpRes := p.Probe(context.Background(), ProbeRequest{
		Target: TargetSpec{ID: "t-tcp", Kind: KindTCP, Address: tcpLn.Addr().String()},
		Path:   PathDirect,
	})
	if !tcpRes.OK || tcpRes.RemoteIPFamily != 4 || tcpRes.ErrorCategory != "" {
		t.Fatalf("tcp direct success failed: %+v", tcpRes)
	}

	// TCP direct refused
	tcpRefused := p.Probe(context.Background(), ProbeRequest{
		Target: TargetSpec{ID: "t-tcp-ref", Kind: KindTCP, Address: closedAddr},
		Path:   PathDirect,
	})
	if tcpRefused.OK || tcpRefused.ErrorCategory != ErrCatRefused {
		t.Fatalf("tcp refused want refused, got %+v", tcpRefused)
	}

	// HTTPS direct 成功（204）+ HEAD + User-Agent + 四段耗时非负
	httpsRes := p.Probe(context.Background(), ProbeRequest{
		Target: TargetSpec{ID: "t-https", Kind: KindHTTPS, Address: tlsSrv.URL + "/generate_204?secret=xyz"},
		Path:   PathDirect,
	})
	if !httpsRes.OK || httpsRes.HTTPStatus != http.StatusNoContent || httpsRes.RemoteIPFamily != 4 {
		t.Fatalf("https direct 204 failed: %+v", httpsRes)
	}
	if m, _ := gotMethod.Load().(string); m != http.MethodHead {
		t.Fatalf("https method = %q, want HEAD", m)
	}
	if ua, _ := gotUA.Load().(string); ua != UserAgent {
		t.Fatalf("https User-Agent = %q, want %q", ua, UserAgent)
	}
	if httpsRes.TotalMs < 0 || httpsRes.ConnectMs < 0 || httpsRes.TLSMs < 0 || httpsRes.TTFBMs < 0 {
		t.Fatalf("negative stage timings: %+v", httpsRes)
	}

	// HTTPS 302 不跟随重定向且视为 ok（200-399）
	httpMode.Store(1)
	redirRes := p.Probe(context.Background(), ProbeRequest{
		Target: TargetSpec{ID: "t-https-302", Kind: KindHTTPS, Address: tlsSrv.URL + "/redir"},
		Path:   PathDirect,
	})
	if !redirRes.OK || redirRes.HTTPStatus != http.StatusFound {
		t.Fatalf("https 302 should not follow redirect and be ok: %+v", redirRes)
	}

	// HTTPS 503 -> http_status
	httpMode.Store(2)
	errStatusRes := p.Probe(context.Background(), ProbeRequest{
		Target: TargetSpec{ID: "t-https-503", Kind: KindHTTPS, Address: tlsSrv.URL + "/fail"},
		Path:   PathDirect,
	})
	if errStatusRes.OK || errStatusRes.HTTPStatus != http.StatusServiceUnavailable || errStatusRes.ErrorCategory != ErrCatHTTPStatus {
		t.Fatalf("https 503 want http_status, got %+v", errStatusRes)
	}

	// HTTPS 超时 -> timeout 且错误消息脱敏去掉 query
	httpMode.Store(3)
	toRes := p.Probe(context.Background(), ProbeRequest{
		Target: TargetSpec{ID: "t-https-to", Kind: KindHTTPS, Address: tlsSrv.URL + "/slow?api_key=TOPSECRET"},
		Path:   PathDirect,
	})
	if toRes.OK || toRes.ErrorCategory != ErrCatTimeout {
		t.Fatalf("https timeout want timeout, got %+v", toRes)
	}
	if strings.Contains(toRes.ErrorMessage, "TOPSECRET") {
		t.Fatalf("https timeout error leaked query secret: %q", toRes.ErrorMessage)
	}

	// HTTPS TLS 证书校验失败（不注入 rootPool）-> tls
	httpMode.Store(0)
	untrustedProber := newTestProber(t, mgr, nil)
	tlsFail := untrustedProber.Probe(context.Background(), ProbeRequest{
		Target: TargetSpec{ID: "t-https-tls", Kind: KindHTTPS, Address: tlsSrv.URL},
		Path:   PathDirect,
	})
	if tlsFail.OK || tlsFail.ErrorCategory != ErrCatTLS {
		t.Fatalf("https untrusted cert want tls, got %+v", tlsFail)
	}

	// 4. 双协议代理（HTTP CONNECT + SOCKS5）：
	//    M1 反向用例：Prober 遇到 tcp+proxy 必须直接按 other 拒绝且不连接代理；
	//    HTTPS 经代理验证完整 TLS + HEAD 与主机名原样转发（ATYP=0x03 / HTTP CONNECT）。
	var proxyMode atomic.Int32
	tlsHostPort := strings.TrimPrefix(tlsSrv.URL, "https://")
	proxyAddr, seenTargets := startFakeDualProxy(t, tlsHostPort, &proxyMode)

	for _, scheme := range []string{"http", "socks5"} {
		proxyURL := scheme + "://" + proxyAddr
		// M1 反向用例：tcp + proxy 必须拒绝（error_category == "other"），且不向代理发任何请求。
		pTCP := p.Probe(context.Background(), ProbeRequest{
			Target:   TargetSpec{ID: "t-ptcp-denied", Kind: KindTCP, Address: "remote.example.com:443"},
			Path:     PathProxy,
			ProxyURL: proxyURL,
		})
		if pTCP.OK || pTCP.ErrorCategory != ErrCatOther {
			t.Fatalf("M1: tcp via %s proxy must be rejected with other, got %+v", scheme, pTCP)
		}
		if len(seenTargets()) != 0 {
			t.Fatalf("M1: rejected tcp+proxy must not contact proxy, got seen=%v", seenTargets())
		}
	}

	for _, scheme := range []string{"http", "socks5"} {
		proxyURL := scheme + "://" + proxyAddr
		// HTTPS over proxy（通过 httptest TLS 服务器证书的 IP SAN 127.0.0.1 验证完整 TLS + HEAD）
		pHTTPS := p.Probe(context.Background(), ProbeRequest{
			Target:   TargetSpec{ID: "t-phttps", Kind: KindHTTPS, Address: tlsSrv.URL + "/generate_204"},
			Path:     PathProxy,
			ProxyURL: proxyURL,
		})
		if !pHTTPS.OK || pHTTPS.HTTPStatus != http.StatusNoContent {
			t.Fatalf("https via %s proxy failed: %+v", scheme, pHTTPS)
		}

		// HTTPS over proxy（使用 *.example.com 域名触发原样转发至代理，并与 httptest TLS 证书完成完整端到端 TLS + HEAD 握手）
		pDomain := p.Probe(context.Background(), ProbeRequest{
			Target:   TargetSpec{ID: "t-phttps-domain", Kind: KindHTTPS, Address: "https://remote.example.com:443/generate_204"},
			Path:     PathProxy,
			ProxyURL: proxyURL,
		})
		if !pDomain.OK || pDomain.HTTPStatus != http.StatusNoContent {
			t.Fatalf("https domain via %s proxy failed: %+v", scheme, pDomain)
		}
	}

	// 验证代理收到了原始域名（ATYP=0x03 / HTTP CONNECT 均未在本地解析）
	gotSeen := strings.Join(seenTargets(), ",")
	if !strings.Contains(gotSeen, "http:remote.example.com:443") || !strings.Contains(gotSeen, "socks5:remote.example.com:443") {
		t.Fatalf("proxy did not receive verbatim hostname for both http & socks5: %s", gotSeen)
	}

	// 代理连通但远端拒绝/502 -> 不归类为 proxy
	proxyMode.Store(1)
	socksRef := p.Probe(context.Background(), ProbeRequest{
		Target:   TargetSpec{ID: "t-sref", Kind: KindHTTPS, Address: "https://remote.example.com:443/"},
		Path:     PathProxy,
		ProxyURL: "socks5://" + proxyAddr,
	})
	if socksRef.OK || socksRef.ErrorCategory != ErrCatRefused {
		t.Fatalf("socks5 target refused want refused, got %+v", socksRef)
	}
	http502 := p.Probe(context.Background(), ProbeRequest{
		Target:   TargetSpec{ID: "t-h502", Kind: KindHTTPS, Address: "https://remote.example.com:443/"},
		Path:     PathProxy,
		ProxyURL: "http://" + proxyAddr,
	})
	if http502.OK || http502.ErrorCategory != ErrCatUnreachable {
		t.Fatalf("http CONNECT 502 want unreachable, got %+v", http502)
	}

	// 代理本身不可达（已关闭回环端口）-> error_category == "proxy"
	for _, scheme := range []string{"http", "socks5"} {
		deadProxy := p.Probe(context.Background(), ProbeRequest{
			Target:   TargetSpec{ID: "t-deadproxy", Kind: KindHTTPS, Address: "https://remote.example.com:443/"},
			Path:     PathProxy,
			ProxyURL: scheme + "://" + closedAddr,
		})
		if deadProxy.OK || deadProxy.ErrorCategory != ErrCatProxy {
			t.Fatalf("dead %s proxy want proxy category, got %+v", scheme, deadProxy)
		}
	}

	// 代理路径上若目标为私网 IP 字面量，依然在拨号前被拦截（D4）
	privOverProxy := p.Probe(context.Background(), ProbeRequest{
		Target:   TargetSpec{ID: "t-priv-proxy", Kind: KindHTTPS, Address: "https://192.168.1.1/"},
		Path:     PathProxy,
		ProxyURL: "http://" + proxyAddr,
	})
	if privOverProxy.OK || privOverProxy.ErrorCategory != ErrCatBlockedTarget {
		t.Fatalf("private IP literal over proxy must be blocked_target, got %+v", privOverProxy)
	}

	// HTTPS 连接在握手阶段被立即重置（TCP RST / EOF）-> reset
	rstLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rstLn.Close() })
	go func() {
		for {
			c, aErr := rstLn.Accept()
			if aErr != nil {
				return
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
		}
	}()
	rstRes := p.Probe(context.Background(), ProbeRequest{
		Target: TargetSpec{ID: "t-https-rst", Kind: KindHTTPS, Address: "https://" + rstLn.Addr().String() + "/"},
		Path:   PathDirect,
	})
	if rstRes.OK || rstRes.ErrorCategory != ErrCatReset {
		t.Fatalf("https connection reset want reset, got %+v", rstRes)
	}

	// ICMP 能力检测返回注入值且不修改系统状态
	if cap := p.ICMPCapability(); cap.Available || !strings.Contains(cap.Reason, "ping_group_range") {
		t.Fatalf("unexpected ICMP capability: %+v", cap)
	}
}
