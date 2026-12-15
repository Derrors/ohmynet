package netx_test

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"

	"github.com/miekg/dns"
)

// startRawSpoofingUDPServer 启动一个原生 UDP DNS 服务器，对每次查询先注入错 ID、QR=0、错 Question 的脏包，
// 再发送由 buildValid 构造的合法应答包（用于验证解析器严格匹配 ID/QR/Question/Owner）。
func startRawSpoofingUDPServer(t *testing.T, buildValid func(req *dns.Msg) *dns.Msg) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var req dns.Msg
			if err := req.Unpack(buf[:n]); err != nil || len(req.Question) == 0 {
				continue
			}
			q := req.Question[0]

			// 1. 错误 Transaction ID
			wrongID := new(dns.Msg)
			wrongID.SetReply(&req)
			wrongID.Id = req.Id ^ 0x5a5a
			wrongID.Answer = append(wrongID.Answer, spoofRRForType(q.Name, q.Qtype, "192.0.2.91", "2001:db8::91", "spoof-id", "spoof-id.example.com."))
			if raw, pErr := wrongID.Pack(); pErr == nil {
				_, _ = pc.WriteTo(raw, raddr)
			}

			// 2. QR=0（非响应包，假装回声查询包）
			notResp := new(dns.Msg)
			notResp.SetReply(&req)
			notResp.Response = false
			notResp.Answer = append(notResp.Answer, spoofRRForType(q.Name, q.Qtype, "192.0.2.92", "2001:db8::92", "spoof-qr", "spoof-qr.example.com."))
			if raw, pErr := notResp.Pack(); pErr == nil {
				_, _ = pc.WriteTo(raw, raddr)
			}

			// 3. 错误 Question 名称
			wrongQ := new(dns.Msg)
			wrongQ.SetReply(&req)
			wrongQ.Question = []dns.Question{{Name: "evil.example.com.", Qtype: q.Qtype, Qclass: q.Qclass}}
			wrongQ.Answer = append(wrongQ.Answer, spoofRRForType(q.Name, q.Qtype, "192.0.2.93", "2001:db8::93", "spoof-q", "spoof-q.example.com."))
			if raw, pErr := wrongQ.Pack(); pErr == nil {
				_, _ = pc.WriteTo(raw, raddr)
			}

			// 4. 合法应答包（内含合法记录 + 无关 owner 的投毒记录）
			valid := buildValid(&req)
			if valid != nil {
				if raw, pErr := valid.Pack(); pErr == nil {
					_, _ = pc.WriteTo(raw, raddr)
				}
			}
		}
	}()

	return pc.LocalAddr().String()
}

func spoofRRForType(owner string, qtype uint16, ip4, ip6, txt, ns string) dns.RR {
	hdr := dns.RR_Header{Name: owner, Rrtype: qtype, Class: dns.ClassINET, Ttl: 60}
	switch qtype {
	case dns.TypeA:
		return &dns.A{Hdr: hdr, A: net.ParseIP(ip4)}
	case dns.TypeAAAA:
		return &dns.AAAA{Hdr: hdr, AAAA: net.ParseIP(ip6)}
	case dns.TypeTXT:
		return &dns.TXT{Hdr: hdr, Txt: []string{txt}}
	case dns.TypeNS:
		return &dns.NS{Hdr: hdr, Ns: ns}
	default:
		return &dns.A{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip4)}
	}
}

func TestResolverRejectsSpoofedIDQuestionAndOwnerRecords(t *testing.T) {
	srvAddr := startRawSpoofingUDPServer(t, func(req *dns.Msg) *dns.Msg {
		q := req.Question[0]
		m := new(dns.Msg)
		m.SetReply(req)
		switch q.Qtype {
		case dns.TypeA:
			if q.Name == "deep-cname.example.com." {
				// 构造超过链长上限（12 跳）的 CNAME 链，末尾 A 记录必须被拒绝
				cur := q.Name
				for i := 1; i <= 12; i++ {
					next := fmt.Sprintf("hop%d.example.com.", i)
					m.Answer = append(m.Answer, &dns.CNAME{
						Hdr:    dns.RR_Header{Name: cur, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
						Target: next,
					})
					cur = next
				}
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: cur, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.200"),
				})
				return m
			}
			// 合法 1 跳 CNAME + 合法 A + 无关 owner 投毒 A（含 fake-ip 也不应污染合法查询）
			m.Answer = []dns.RR{
				&dns.A{Hdr: dns.RR_Header{Name: "attacker.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.99")},
				&dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "target.example.com."},
				&dns.A{Hdr: dns.RR_Header{Name: "target.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("203.0.113.10")},
			}
		case dns.TypeAAAA:
			m.Answer = []dns.RR{
				&dns.AAAA{Hdr: dns.RR_Header{Name: "attacker.example.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::99")},
				&dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "v6target.example.com."},
				&dns.AAAA{Hdr: dns.RR_Header{Name: "v6target.example.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::10")},
			}
		case dns.TypeTXT:
			m.Answer = []dns.RR{
				&dns.TXT{Hdr: dns.RR_Header{Name: "attacker.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{"poisoned-txt"}},
				&dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "txt-target.example.com."},
				&dns.TXT{Hdr: dns.RR_Header{Name: "txt-target.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{"valid-acme-token"}},
			}
		case dns.TypeNS:
			m.Answer = []dns.RR{
				&dns.NS{Hdr: dns.RR_Header{Name: "attacker.example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60}, Ns: "evil-ns.example.com."},
				&dns.NS{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60}, Ns: "ns1.example.com."},
			}
		}
		return m
	})

	res := netx.NewResolver([]string{srvAddr}, netip.MustParseAddr("127.0.0.1"), netip.Addr{}, 2*time.Second, nil)
	ctx := context.Background()

	// 1. LookupIP (A)
	ips4, err := res.LookupIP(ctx, "app.example.com", netx.FamilyV4)
	if err != nil {
		t.Fatalf("LookupIP v4 failed: %v", err)
	}
	if len(ips4) != 1 || ips4[0] != netip.MustParseAddr("203.0.113.10") {
		t.Fatalf("LookupIP v4 accepted spoofed packet or wrong-owner RR: got %v", ips4)
	}

	// 2. LookupIP (AAAA)
	ips6, err := res.LookupIP(ctx, "app.example.com", netx.FamilyV6)
	if err != nil {
		t.Fatalf("LookupIP v6 failed: %v", err)
	}
	if len(ips6) != 1 || ips6[0] != netip.MustParseAddr("2001:db8::10") {
		t.Fatalf("LookupIP v6 accepted spoofed packet or wrong-owner RR: got %v", ips6)
	}

	// 3. LookupAtServer (A & AAAA)
	at4, err := res.LookupAtServer(ctx, srvAddr, "app.example.com", netx.FamilyV4)
	if err != nil || len(at4) != 1 || at4[0] != netip.MustParseAddr("203.0.113.10") {
		t.Fatalf("LookupAtServer v4 got %v, err=%v", at4, err)
	}
	at6, err := res.LookupAtServer(ctx, srvAddr, "app.example.com", netx.FamilyV6)
	if err != nil || len(at6) != 1 || at6[0] != netip.MustParseAddr("2001:db8::10") {
		t.Fatalf("LookupAtServer v6 got %v, err=%v", at6, err)
	}

	// 4. LookupTXTAtServer
	txts, err := res.LookupTXTAtServer(ctx, srvAddr, "_acme-challenge.example.com")
	if err != nil {
		t.Fatalf("LookupTXTAtServer failed: %v", err)
	}
	if len(txts) != 1 || txts[0] != "valid-acme-token" {
		t.Fatalf("LookupTXTAtServer accepted spoofed packet or wrong-owner RR: got %v", txts)
	}

	// 5. LookupNS
	nsList, err := res.LookupNS(ctx, "example.com")
	if err != nil {
		t.Fatalf("LookupNS failed: %v", err)
	}
	if len(nsList) != 1 || nsList[0] != "ns1.example.com" {
		t.Fatalf("LookupNS accepted spoofed packet or wrong-owner RR: got %v", nsList)
	}

	// 6. QueryUDPOnly 也必须丢弃错 ID/QR/Question 包
	udpResp, _, _, err := res.QueryUDPOnly(ctx, srvAddr, "app.example.com", dns.TypeA, nil)
	if err != nil {
		t.Fatalf("QueryUDPOnly failed: %v", err)
	}
	if udpResp == nil || !udpResp.Response || len(udpResp.Question) != 1 || udpResp.Question[0].Name != "app.example.com." {
		t.Fatalf("QueryUDPOnly returned mismatched DNS message: %+v", udpResp)
	}

	// 7. 超过上限的 CNAME 链目标必须被拒绝
	deepIPs, err := res.LookupIP(ctx, "deep-cname.example.com", netx.FamilyV4)
	if err == nil || len(deepIPs) > 0 {
		t.Fatalf("expected overly deep CNAME chain rejected, got ips=%v err=%v", deepIPs, err)
	}
}

func TestResolverRefusesNonLoopbackUpstreamWithoutMatchingSourceIP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// 仅有 IPv6 源地址、无 IPv4 源地址：严禁向非回环 IPv4 上游裸拨号
	v6OnlyRes := netx.NewResolver([]string{"192.0.2.53:53"}, netip.Addr{}, netip.MustParseAddr("2001:db8::10"), time.Second, nil)

	if _, err := v6OnlyRes.LookupIP(ctx, "example.com", netx.FamilyV4); err == nil || !strings.Contains(err.Error(), "no usable DNS upstream") {
		t.Fatalf("expected LookupIP to refuse non-loopback IPv4 upstream without sourceV4, got: %v", err)
	}
	if _, err := v6OnlyRes.LookupNS(ctx, "example.com"); err == nil || !strings.Contains(err.Error(), "no usable DNS upstream") {
		t.Fatalf("expected LookupNS to refuse non-loopback IPv4 upstream without sourceV4, got: %v", err)
	}
	if _, err := v6OnlyRes.LookupAtServer(ctx, "192.0.2.53:53", "example.com", netx.FamilyV4); err == nil || !strings.Contains(err.Error(), "no physical source IP") {
		t.Fatalf("expected LookupAtServer to refuse unbound IPv4 dial, got: %v", err)
	}
	if _, err := v6OnlyRes.LookupTXTAtServer(ctx, "192.0.2.53:53", "_acme-challenge.example.com"); err == nil || !strings.Contains(err.Error(), "no physical source IP") {
		t.Fatalf("expected LookupTXTAtServer to refuse unbound IPv4 dial, got: %v", err)
	}
	if _, _, _, err := v6OnlyRes.QueryUDPOnly(ctx, "192.0.2.53:53", "example.com", dns.TypeA, nil); err == nil || !strings.Contains(err.Error(), "no physical source IP") {
		t.Fatalf("expected QueryUDPOnly to refuse unbound IPv4 dial, got: %v", err)
	}

	// 对称场景：仅有 IPv4 源地址、无 IPv6 源地址，直连非回环 IPv6 上游必须立即拒绝
	v4OnlyRes := netx.NewResolver([]string{"[2001:db8::53]:53"}, netip.MustParseAddr("192.0.2.10"), netip.Addr{}, time.Second, nil)
	if _, err := v4OnlyRes.LookupAtServer(ctx, "[2001:db8::53]:53", "example.com", netx.FamilyV6); err == nil || !strings.Contains(err.Error(), "no physical source IP") {
		t.Fatalf("expected LookupAtServer to refuse unbound IPv6 dial, got: %v", err)
	}
	if _, err := v4OnlyRes.LookupTXTAtServer(ctx, "[2001:db8::53]:53", "_acme-challenge.example.com"); err == nil || !strings.Contains(err.Error(), "no physical source IP") {
		t.Fatalf("expected LookupTXTAtServer to refuse unbound IPv6 dial, got: %v", err)
	}
	if _, _, _, err := v4OnlyRes.QueryUDPOnly(ctx, "[2001:db8::53]:53", "example.com", dns.TypeAAAA, nil); err == nil || !strings.Contains(err.Error(), "no physical source IP") {
		t.Fatalf("expected QueryUDPOnly to refuse unbound IPv6 dial, got: %v", err)
	}
}

// TestResolverDialingConfinedToExchangeProtoASTGuard 通过 AST 守卫确保 resolver.go 内所有网络拨号与 DNS 报文交换
// 均收口在 (*Resolver).exchangeProto 唯一入口内，防止后续新增查询函数绕过源地址绑定与应答校验。
func TestResolverDialingConfinedToExchangeProtoASTGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to locate test file path")
	}
	resolverPath := filepath.Join(filepath.Dir(thisFile), "resolver.go")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, resolverPath, nil, 0)
	if err != nil {
		t.Fatalf("parse resolver.go: %v", err)
	}

	sawExchangeProto := false
	sawDialInExchangeProto := false
	sawLocalAddrInExchangeProto := false

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		isExchangeProto := fn.Name.Name == "exchangeProto" && fn.Recv != nil
		if isExchangeProto {
			sawExchangeProto = true
		}

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CompositeLit:
				if sel, ok := node.Type.(*ast.SelectorExpr); ok {
					if pkg, ok := sel.X.(*ast.Ident); ok {
						if (pkg.Name == "net" && sel.Sel.Name == "Dialer") || (pkg.Name == "dns" && sel.Sel.Name == "Client") {
							if !isExchangeProto {
								pos := fset.Position(node.Pos())
								t.Errorf("%s:%d: %s.%s forbidden outside (*Resolver).exchangeProto (found in %s)",
									pos.Filename, pos.Line, pkg.Name, sel.Sel.Name, fn.Name.Name)
							}
							for _, elt := range node.Elts {
								if kv, ok := elt.(*ast.KeyValueExpr); ok {
									if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "LocalAddr" {
										sawLocalAddrInExchangeProto = true
									}
								}
							}
						}
					}
				}
			case *ast.CallExpr:
				sel, ok := node.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				name := sel.Sel.Name
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "net" {
					if strings.HasPrefix(name, "Dial") || name == "ListenPacket" {
						pos := fset.Position(node.Pos())
						t.Errorf("%s:%d: direct net.%s forbidden in resolver.go (must go through bound net.Dialer in exchangeProto)",
							pos.Filename, pos.Line, name)
					}
				}
				if name == "DialContext" || name == "Exchange" || name == "ExchangeContext" {
					if !isExchangeProto {
						pos := fset.Position(node.Pos())
						t.Errorf("%s:%d: %s call forbidden outside (*Resolver).exchangeProto (found in %s)",
							pos.Filename, pos.Line, name, fn.Name.Name)
					} else if name == "DialContext" {
						sawDialInExchangeProto = true
					}
				}
			}
			return true
		})
	}

	if !sawExchangeProto || !sawDialInExchangeProto || !sawLocalAddrInExchangeProto {
		t.Fatalf("expected (*Resolver).exchangeProto with LocalAddr-bound DialContext, got exchangeProto=%v dial=%v localAddr=%v",
			sawExchangeProto, sawDialInExchangeProto, sawLocalAddrInExchangeProto)
	}
}

func TestIsFakeIPAndResolverRejectIPv6FakeIPRange(t *testing.T) {
	if !netx.IsFakeIP(netip.MustParseAddr("198.18.0.1")) {
		t.Fatal("expected 198.18.0.1 to be detected as fake-ip")
	}
	if !netx.IsFakeIP(netip.MustParseAddr("fc00::1")) {
		t.Fatal("expected fc00::1 (default IPv6 fake-ip range fc00::/18) to be detected as fake-ip")
	}
	if !netx.IsFakeIP(netip.MustParseAddr("fc00:3fff::1")) {
		t.Fatal("expected fc00:3fff::1 inside fc00::/18 to be detected as fake-ip")
	}
	if netx.IsFakeIP(netip.MustParseAddr("fc00:4000::1")) {
		t.Fatal("expected fc00:4000::1 outside fc00::/18 not to be fake-ip")
	}
	if netx.IsFakeIP(netip.MustParseAddr("fd00::1")) {
		t.Fatal("expected real RFC 4193 ULA fd00::1 not to be fake-ip")
	}
	if _, _, err := netx.NormalizeDNSUpstream("[fc00::1]:53"); err == nil {
		t.Fatal("expected NormalizeDNSUpstream to reject IPv6 fake-ip address")
	}

	dnsAddr := startLocalDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			if q.Qtype == dns.TypeAAAA {
				m.Answer = append(m.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
					AAAA: net.ParseIP("fc00::42"),
				})
			}
		}
		_ = w.WriteMsg(m)
	})

	res := netx.NewResolver([]string{dnsAddr}, netip.MustParseAddr("127.0.0.1"), netip.Addr{}, 2*time.Second, nil)
	ctx := context.Background()

	if _, err := res.LookupIP(ctx, "v6fake.example.com", netx.FamilyV6); !errors.Is(err, netx.ErrDNSFakeIPHijack) {
		t.Fatalf("expected LookupIP v6 to return ErrDNSFakeIPHijack for fc00::42, got %v", err)
	}
	if _, err := res.LookupAtServer(ctx, dnsAddr, "v6fake.example.com", netx.FamilyV6); !errors.Is(err, netx.ErrDNSFakeIPHijack) {
		t.Fatalf("expected LookupAtServer v6 to return ErrDNSFakeIPHijack for fc00::42, got %v", err)
	}
	if _, _, _, err := res.QueryUDPOnly(ctx, dnsAddr, "v6fake.example.com", dns.TypeAAAA, nil); !errors.Is(err, netx.ErrDNSFakeIPHijack) {
		t.Fatalf("expected QueryUDPOnly AAAA to return ErrDNSFakeIPHijack for fc00::42, got %v", err)
	}
}
