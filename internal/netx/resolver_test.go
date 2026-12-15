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
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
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

	var dialCalls atomic.Int32
	forbidDial := func(_ context.Context, network, addr string, _ net.Addr) (net.Conn, error) {
		dialCalls.Add(1)
		t.Errorf("unexpected DNS dial attempt to %s (%s) when matching physical source IP is absent", addr, network)
		return nil, errors.New("dial forbidden in test")
	}

	// 仅有 IPv6 源地址、无 IPv4 源地址：严禁向非回环 IPv4 上游裸拨号
	v6OnlyRes := netx.NewResolver([]string{"192.0.2.53:53"}, netip.Addr{}, netip.MustParseAddr("2001:db8::10"), time.Second, nil)
	netx.SetResolverDialHookForTest(v6OnlyRes, forbidDial)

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
	netx.SetResolverDialHookForTest(v4OnlyRes, forbidDial)

	if _, err := v4OnlyRes.LookupAtServer(ctx, "[2001:db8::53]:53", "example.com", netx.FamilyV6); err == nil || !strings.Contains(err.Error(), "no physical source IP") {
		t.Fatalf("expected LookupAtServer to refuse unbound IPv6 dial, got: %v", err)
	}
	if _, err := v4OnlyRes.LookupTXTAtServer(ctx, "[2001:db8::53]:53", "_acme-challenge.example.com"); err == nil || !strings.Contains(err.Error(), "no physical source IP") {
		t.Fatalf("expected LookupTXTAtServer to refuse unbound IPv6 dial, got: %v", err)
	}
	if _, _, _, err := v4OnlyRes.QueryUDPOnly(ctx, "[2001:db8::53]:53", "example.com", dns.TypeAAAA, nil); err == nil || !strings.Contains(err.Error(), "no physical source IP") {
		t.Fatalf("expected QueryUDPOnly to refuse unbound IPv6 dial, got: %v", err)
	}
	if got := dialCalls.Load(); got != 0 {
		t.Fatalf("expected 0 dial calls for refused non-loopback DNS upstreams, got %d", got)
	}
}

type netxGuardStats struct {
	sawExchangeProtoDial bool
	sawDialResolvedDial  bool
}

func isNilExprAST(expr ast.Expr) bool {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.X
		case *ast.Ident:
			return e.Name == "nil"
		case *ast.CallExpr:
			if len(e.Args) == 1 {
				return isNilExprAST(e.Args[0])
			}
			return false
		default:
			return false
		}
	}
}

func formatFuncKey(relName string, fn *ast.FuncDecl) string {
	if fn == nil {
		return relName + "::<top-level>"
	}
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return relName + "::" + fn.Name.Name
	}
	recv := fn.Recv.List[0].Type
	switch r := recv.(type) {
	case *ast.StarExpr:
		if id, ok := r.X.(*ast.Ident); ok {
			return fmt.Sprintf("%s::(*%s).%s", relName, id.Name, fn.Name.Name)
		}
	case *ast.Ident:
		return fmt.Sprintf("%s::%s.%s", relName, r.Name, fn.Name.Name)
	}
	return relName + "::" + fn.Name.Name
}

// allowedNetxImports 显式白名单限定 internal/netx 非测试源码允许导入的包，
// 拒绝第三方拨号库（如 golang.org/x/net/proxy、websocket 客户端等）或未审查的底层网络包绕过出站绑定。
var allowedNetxImports = map[string]bool{
	"bufio":                          true,
	"bytes":                          true,
	"context":                        true,
	"crypto/rand":                    true,
	"crypto/tls":                     true,
	"crypto/x509":                    true,
	"encoding/binary":                true,
	"encoding/hex":                   true,
	"errors":                         true,
	"fmt":                            true,
	"io":                             true,
	"log/slog":                       true,
	"math":                           true,
	"net":                            true,
	"net/http":                       true,
	"net/netip":                      true,
	"net/url":                        true,
	"os":                             true,
	"path/filepath":                  true,
	"sort":                           true,
	"strconv":                        true,
	"strings":                        true,
	"sync":                           true,
	"sync/atomic":                    true,
	"time":                           true,
	"github.com/miekg/dns":           true,
	"github.com/vishvananda/netlink": true,
	"golang.org/x/sys/unix":          true,
	"syscall":                        true,
}

// restrictedNetxImportFiles 对高权限底层包的导入进一步按文件名收口，禁止在新增或无关文件中导入。
var restrictedNetxImportFiles = map[string]map[string]bool{
	"syscall": {
		"client.go":     true,
		"icmp_linux.go": true,
	},
	"golang.org/x/sys/unix": {
		"icmp_linux.go":   true,
		"sysnet_linux.go": true,
	},
	"github.com/vishvananda/netlink": {
		"sysnet_linux.go": true,
	},
}

func checkNetxDialAndDNSFile(fset *token.FileSet, file *ast.File, relName string) ([]string, netxGuardStats) {
	var violations []string
	var stats netxGuardStats

	pkgAliases := make(map[string]string, len(file.Imports))
	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		pos := fset.Position(imp.Pos())
		if !allowedNetxImports[importPath] {
			violations = append(violations, fmt.Sprintf("%s:%d: import %q is not in internal/netx allowlist", pos.Filename, pos.Line, importPath))
		} else if allowedFiles, restricted := restrictedNetxImportFiles[importPath]; restricted && !allowedFiles[relName] {
			violations = append(violations, fmt.Sprintf("%s:%d: import %q is forbidden in %s", pos.Filename, pos.Line, importPath, relName))
		}
		if imp.Name != nil {
			if imp.Name.Name == "." {
				violations = append(violations, fmt.Sprintf("%s:%d: dot import of %q is forbidden in internal/netx", pos.Filename, pos.Line, importPath))
				continue
			}
			if imp.Name.Name == "_" {
				continue
			}
			pkgAliases[imp.Name.Name] = importPath
			continue
		}
		base := importPath
		if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
			base = base[idx+1:]
		}
		pkgAliases[base] = importPath
	}

	resolveSelectorPkg := func(sel *ast.SelectorExpr) (pkgPath, name string, ok bool) {
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return "", "", false
		}
		p, ok := pkgAliases[id.Name]
		if !ok {
			return "", "", false
		}
		return p, sel.Sel.Name, true
	}

	// unwrapValueType 剥离固定长度数组包装（[N]T 会直接分配零值 T），保留 *T 以允许只声明指针类型。
	unwrapValueType := func(expr ast.Expr) (pkgPath, typeName string, ok bool) {
		for {
			if arr, isArr := expr.(*ast.ArrayType); isArr && arr.Len != nil {
				expr = arr.Elt
				continue
			}
			break
		}
		sel, ok := expr.(*ast.SelectorExpr)
		if !ok {
			return "", "", false
		}
		return resolveSelectorPkg(sel)
	}

	// unwrapAnyType 剥离指针与数组/切片包装，用于禁止通过类型别名或类型定义包装受限网络类型。
	unwrapAnyType := func(expr ast.Expr) (pkgPath, typeName string, ok bool) {
		for {
			switch t := expr.(type) {
			case *ast.StarExpr:
				expr = t.X
			case *ast.ArrayType:
				expr = t.Elt
			case *ast.ParenExpr:
				expr = t.X
			default:
				sel, ok := expr.(*ast.SelectorExpr)
				if !ok {
					return "", "", false
				}
				return resolveSelectorPkg(sel)
			}
		}
	}

	isForbiddenConstructType := func(pkgPath, typeName string) bool {
		switch pkgPath {
		case "net":
			return typeName == "Dialer" || typeName == "ListenConfig" || typeName == "Resolver"
		case "github.com/miekg/dns":
			return typeName == "Client" || typeName == "Conn"
		case "crypto/tls":
			return typeName == "Dialer"
		case "net/http":
			return typeName == "Transport" || typeName == "Client"
		default:
			return false
		}
	}

	hasNonNilKeyedField := func(lit *ast.CompositeLit, fieldName string) bool {
		if len(lit.Elts) == 0 {
			return false
		}
		for _, elt := range lit.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				return false
			}
			key, ok := kv.Key.(*ast.Ident)
			if ok && key.Name == fieldName {
				return !isNilExprAST(kv.Value)
			}
		}
		return false
	}

	const (
		fnExchangeProto    = "resolver.go::(*Resolver).exchangeProto"
		fnProbeSystemDNS   = "resolver.go::ProbeSystemDNS"
		fnResolveHost      = "client.go::(*Manager).ResolveHost"
		fnDialResolved     = "client.go::(*Manager).dialResolved"
		fnSystemHTTPClient = "client.go::(*Manager).NewSystemHTTPClient"
		fnDialViaProxy     = "proxy.go::(*Manager).DialViaProxy"
		fnMulticastUDP4    = "client.go::(*Manager).ListenMulticastUDP4WithTTL"
		fnMulticastUDP6    = "client.go::(*Manager).ListenMulticastUDP6"
		fnCheckICMP        = "icmp_linux.go::CheckUnprivilegedICMP"
		fnPingICMP         = "icmp_linux.go::(*Manager).PingICMP"
	)

	isWhitelistedSystemResolverFn := func(fnKey string) bool {
		return fnKey == fnResolveHost || fnKey == fnDialResolved || fnKey == fnProbeSystemDNS
	}

	isWhitelistedICMPSocketFn := func(fnKey string) bool {
		return fnKey == fnCheckICMP || fnKey == fnPingICMP
	}

	isForbiddenSocketSym := func(name string) bool {
		switch name {
		case "Socket", "Socketpair", "Connect", "Bind", "Sendto", "Recvfrom", "Listen", "Accept", "Accept4", "Dial":
			return true
		default:
			return false
		}
	}

	inspectNode := func(fnKey string, root ast.Node) {
		hasBoundDialer := false
		hasDialCall := false

		ast.Inspect(root, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.TypeSpec:
				// 禁止通过类型别名（type D = net.Dialer）或类型定义（type D net.Dialer）绕过受限类型构造检查。
				if pkgPath, typeName, ok := unwrapAnyType(node.Type); ok && isForbiddenConstructType(pkgPath, typeName) {
					pos := fset.Position(node.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: type alias/definition %s of %s.%s is forbidden in %s", pos.Filename, pos.Line, node.Name.Name, pkgPath, typeName, fnKey))
				}
			case *ast.ValueSpec:
				if node.Type != nil {
					if pkgPath, typeName, ok := unwrapValueType(node.Type); ok && isForbiddenConstructType(pkgPath, typeName) {
						pos := fset.Position(node.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: value declaration of %s.%s is forbidden in %s", pos.Filename, pos.Line, pkgPath, typeName, fnKey))
					}
				}
			case *ast.StructType:
				if node.Fields != nil {
					for _, f := range node.Fields.List {
						if pkgPath, typeName, ok := unwrapValueType(f.Type); ok && isForbiddenConstructType(pkgPath, typeName) {
							pos := fset.Position(f.Pos())
							violations = append(violations, fmt.Sprintf("%s:%d: struct value field of %s.%s is forbidden in %s", pos.Filename, pos.Line, pkgPath, typeName, fnKey))
						}
					}
				}
			case *ast.CompositeLit:
				// 检查复合字面量本身，以及 []T{{}} / map[K]T{k: {}} 的元素类型。
				litType := node.Type
				if arr, ok := litType.(*ast.ArrayType); ok {
					litType = arr.Elt
				} else if mp, ok := litType.(*ast.MapType); ok {
					litType = mp.Value
				}
				if pkgPath, typeName, ok := unwrapValueType(litType); ok && isForbiddenConstructType(pkgPath, typeName) {
					pos := fset.Position(node.Pos())
					switch {
					case pkgPath == "net" && typeName == "Dialer":
						switch fnKey {
						case fnExchangeProto, fnDialResolved:
							if !hasNonNilKeyedField(node, "LocalAddr") {
								violations = append(violations, fmt.Sprintf("%s:%d: net.Dialer in %s must specify a non-nil LocalAddr", pos.Filename, pos.Line, fnKey))
							} else {
								hasBoundDialer = true
							}
						case fnSystemHTTPClient, fnDialViaProxy:
							// 显式白名单：系统自更新代理客户端与本机回环代理连接器。
						default:
							violations = append(violations, fmt.Sprintf("%s:%d: net.Dialer construction is forbidden in %s", pos.Filename, pos.Line, fnKey))
						}
					case pkgPath == "github.com/miekg/dns" && typeName == "Conn":
						if fnKey != fnExchangeProto || !hasNonNilKeyedField(node, "Conn") {
							violations = append(violations, fmt.Sprintf("%s:%d: dns.Conn construction is only allowed with bound Conn inside %s (found in %s)", pos.Filename, pos.Line, fnExchangeProto, fnKey))
						}
					case pkgPath == "net" && typeName == "ListenConfig":
						if fnKey != fnMulticastUDP4 && fnKey != fnMulticastUDP6 {
							violations = append(violations, fmt.Sprintf("%s:%d: net.ListenConfig construction is forbidden in %s", pos.Filename, pos.Line, fnKey))
						}
					case pkgPath == "net/http" && typeName == "Transport":
						if !hasNonNilKeyedField(node, "DialContext") {
							violations = append(violations, fmt.Sprintf("%s:%d: http.Transport in %s must specify a non-nil DialContext", pos.Filename, pos.Line, fnKey))
						}
					case pkgPath == "net/http" && typeName == "Client":
						if !hasNonNilKeyedField(node, "Transport") {
							violations = append(violations, fmt.Sprintf("%s:%d: http.Client in %s must specify a non-nil Transport", pos.Filename, pos.Line, fnKey))
						}
					default:
						violations = append(violations, fmt.Sprintf("%s:%d: %s.%s construction is forbidden in %s", pos.Filename, pos.Line, pkgPath, typeName, fnKey))
					}
				}
			case *ast.CallExpr:
				// 禁止 new(net.Dialer) / new(net.Resolver) / new(dns.Client) / new(dns.Conn) / new(tls.Dialer) / new(net.ListenConfig) / new(http.Transport) / new(http.Client)
				if id, ok := node.Fun.(*ast.Ident); ok && id.Name == "new" && len(node.Args) == 1 {
					if pkgPath, typeName, ok := unwrapValueType(node.Args[0]); ok && isForbiddenConstructType(pkgPath, typeName) {
						pos := fset.Position(node.Pos())
						violations = append(violations, fmt.Sprintf("%s:%d: new(%s.%s) is forbidden in %s", pos.Filename, pos.Line, pkgPath, typeName, fnKey))
					}
				}
			case *ast.SelectorExpr:
				pos := fset.Position(node.Pos())
				// 1. 按选择器引用判定包级符号（同时拦截直接调用与函数值/变量引用，如 var f = net.Dial / http.DefaultClient.Do）。
				if pkgPath, name, isPkgSel := resolveSelectorPkg(node); isPkgSel {
					switch pkgPath {
					case "net/http":
						switch name {
						case "Get", "Post", "PostForm", "Head", "DefaultClient", "DefaultTransport":
							violations = append(violations, fmt.Sprintf("%s:%d: net/http.%s reference is forbidden in %s", pos.Filename, pos.Line, name, fnKey))
						}
					case "net":
						switch {
						case strings.HasPrefix(name, "Dial") && name != "Dialer":
							violations = append(violations, fmt.Sprintf("%s:%d: net.%s reference is forbidden in %s", pos.Filename, pos.Line, name, fnKey))
						case strings.HasPrefix(name, "Listen") && name != "ListenConfig":
							violations = append(violations, fmt.Sprintf("%s:%d: net.%s reference is forbidden in %s", pos.Filename, pos.Line, name, fnKey))
						case strings.HasPrefix(name, "File"):
							violations = append(violations, fmt.Sprintf("%s:%d: net.%s reference is forbidden in %s", pos.Filename, pos.Line, name, fnKey))
						case name == "DefaultResolver" || strings.HasPrefix(name, "Lookup"):
							if !isWhitelistedSystemResolverFn(fnKey) {
								violations = append(violations, fmt.Sprintf("%s:%d: net.%s reference is forbidden outside whitelisted local/probe resolvers (found in %s)", pos.Filename, pos.Line, name, fnKey))
							}
						}
					case "github.com/miekg/dns":
						if strings.HasPrefix(name, "Dial") || strings.HasPrefix(name, "Exchange") {
							violations = append(violations, fmt.Sprintf("%s:%d: dns.%s reference is forbidden in %s", pos.Filename, pos.Line, name, fnKey))
						}
					case "crypto/tls":
						if strings.HasPrefix(name, "Dial") && name != "Dialer" {
							violations = append(violations, fmt.Sprintf("%s:%d: tls.%s reference is forbidden in %s", pos.Filename, pos.Line, name, fnKey))
						}
					case "syscall":
						if isForbiddenSocketSym(name) && !isWhitelistedICMPSocketFn(fnKey) {
							violations = append(violations, fmt.Sprintf("%s:%d: syscall.%s reference is forbidden in %s", pos.Filename, pos.Line, name, fnKey))
						}
					case "golang.org/x/sys/unix":
						if isForbiddenSocketSym(name) {
							violations = append(violations, fmt.Sprintf("%s:%d: unix.%s reference is forbidden in %s", pos.Filename, pos.Line, name, fnKey))
						}
					}
					return true
				}

				// 2. 非包级方法引用/调用（同时拦截 c.ExchangeContext / d.DialContext 调用与方法值逃逸 f := d.DialContext）。
				method := node.Sel.Name
				switch method {
				case "Exchange", "ExchangeContext", "ExchangeWithConn", "ExchangeWithConnContext":
					violations = append(violations, fmt.Sprintf("%s:%d: %s reference is forbidden in internal/netx (found in %s)", pos.Filename, pos.Line, method, fnKey))
				case "Dial", "DialTimeout", "DialContext":
					switch fnKey {
					case fnExchangeProto, fnDialResolved:
						hasDialCall = true
					case fnDialViaProxy, fnSystemHTTPClient:
						// 显式白名单：本机回环代理连接器与系统自更新客户端。
					default:
						violations = append(violations, fmt.Sprintf("%s:%d: %s reference is forbidden outside whitelisted dialers (found in %s)", pos.Filename, pos.Line, method, fnKey))
					}
				}
			}
			return true
		})

		if fnKey == fnExchangeProto && hasBoundDialer && hasDialCall {
			stats.sawExchangeProtoDial = true
		}
		if fnKey == fnDialResolved && hasBoundDialer && hasDialCall {
			stats.sawDialResolvedDial = true
		}
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				inspectNode(formatFuncKey(relName, d), d.Body)
			}
		default:
			inspectNode(relName+"::<top-level>", d)
		}
	}
	return violations, stats
}

// TestNetxDialAndDNSConfinedASTGuard 扫描 internal/netx 全部非测试源码，强制所有出站拨号与 DNS 报文交换
// 收口在显式白名单函数内并绑定非 nil LocalAddr，防止新增文件或替换构造方式绕过源地址绑定。
func TestNetxDialAndDNSConfinedASTGuard(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to locate test file path")
	}
	netxDir := filepath.Dir(thisFile)
	entries, err := os.ReadDir(netxDir)
	if err != nil {
		t.Fatalf("read internal/netx dir: %v", err)
	}

	fset := token.NewFileSet()
	var totalStats netxGuardStats
	scanned := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		fullPath := filepath.Join(netxDir, name)
		file, err := parser.ParseFile(fset, fullPath, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		scanned++
		violations, st := checkNetxDialAndDNSFile(fset, file, name)
		for _, v := range violations {
			t.Error(v)
		}
		if st.sawExchangeProtoDial {
			totalStats.sawExchangeProtoDial = true
		}
		if st.sawDialResolvedDial {
			totalStats.sawDialResolvedDial = true
		}
	}

	if scanned == 0 {
		t.Fatal("expected to scan at least one non-test Go file in internal/netx")
	}
	if !totalStats.sawExchangeProtoDial {
		t.Fatal("expected resolver.go::(*Resolver).exchangeProto with non-nil LocalAddr net.Dialer and DialContext")
	}
	if !totalStats.sawDialResolvedDial {
		t.Fatal("expected client.go::(*Manager).dialResolved with non-nil LocalAddr net.Dialer and DialContext")
	}
}

// TestNetxDialAndDNSASTGuardNegativeCases 用真实绕过反例验证守卫本身不会漏报。
func TestNetxDialAndDNSASTGuardNegativeCases(t *testing.T) {
	cases := []struct {
		name    string
		relName string
		src     string
	}{
		{
			name:    "new_file_new_dns_client_exchange_context",
			relName: "bypass_newfile.go",
			src: `package netx
import (
	"context"
	"github.com/miekg/dns"
)
func probeUnboundExchange(ctx context.Context, srv string, m *dns.Msg) (*dns.Msg, error) {
	c := new(dns.Client)
	r, _, err := c.ExchangeContext(ctx, m, srv)
	return r, err
}`,
		},
		{
			name:    "new_net_dialer",
			relName: "extra.go",
			src: `package netx
import (
	"context"
	"net"
)
func bad(ctx context.Context) {
	d := new(net.Dialer)
	_, _ = d.DialContext(ctx, "tcp", "192.0.2.1:80")
}`,
		},
		{
			name:    "var_net_dialer_value_decl",
			relName: "extra.go",
			src: `package netx
import (
	"context"
	"net"
)
func bad(ctx context.Context) {
	var d net.Dialer
	_, _ = d.DialContext(ctx, "tcp", "192.0.2.1:80")
}`,
		},
		{
			name:    "package_level_var_dns_client",
			relName: "extra.go",
			src: `package netx
import "github.com/miekg/dns"
var globalClient dns.Client
`,
		},
		{
			name:    "direct_dns_dial_and_exchange",
			relName: "extra.go",
			src: `package netx
import "github.com/miekg/dns"
func bad(m *dns.Msg) {
	_, _ = dns.Dial("udp", "192.0.2.53:53")
	_, _ = dns.Exchange(m, "192.0.2.53:53")
}`,
		},
		{
			name:    "direct_net_listen_udp",
			relName: "extra.go",
			src: `package netx
import "net"
func bad() {
	_, _ = net.ListenUDP("udp4", nil)
}`,
		},
		{
			name:    "exchangeProto_with_nil_LocalAddr",
			relName: "resolver.go",
			src: `package netx
import (
	"context"
	"net"
)
type Resolver struct{}
func (r *Resolver) exchangeProto(ctx context.Context) {
	d := &net.Dialer{LocalAddr: nil}
	_, _ = d.DialContext(ctx, "udp4", "192.0.2.53:53")
}`,
		},
		{
			name:    "exchangeProto_missing_LocalAddr",
			relName: "resolver.go",
			src: `package netx
import (
	"context"
	"net"
)
type Resolver struct{}
func (r *Resolver) exchangeProto(ctx context.Context) {
	d := &net.Dialer{}
	_, _ = d.DialContext(ctx, "udp4", "192.0.2.53:53")
}`,
		},
		{
			name:    "dialResolved_with_paren_nil_LocalAddr",
			relName: "client.go",
			src: `package netx
import (
	"context"
	"net"
)
type Manager struct{}
func (m *Manager) dialResolved(ctx context.Context) {
	d := &net.Dialer{LocalAddr: (nil)}
	_, _ = d.DialContext(ctx, "tcp4", "192.0.2.1:443")
}`,
		},
		{
			name:    "aliased_import_dns_conn_outside_exchangeProto",
			relName: "extra.go",
			src: `package netx
import d "github.com/miekg/dns"
func bad() any {
	return &d.Conn{}
}`,
		},
		{
			name:    "dot_import_net_forbidden",
			relName: "extra.go",
			src: `package netx
import . "net"
func bad() { _ = IPv4len }
`,
		},
		{
			name:    "http_get_forbidden",
			relName: "extra.go",
			src: `package netx
import "net/http"
func leak() { _, _ = http.Get("http://192.0.2.1/") }`,
		},
		{
			name:    "http_default_client_forbidden",
			relName: "extra.go",
			src: `package netx
import "net/http"
func leak(r *http.Request) { _, _ = http.DefaultClient.Do(r) }`,
		},
		{
			name:    "http_default_transport_forbidden",
			relName: "extra.go",
			src: `package netx
import "net/http"
func leak() http.RoundTripper { return http.DefaultTransport }`,
		},
		{
			name:    "http_transport_without_dial_context",
			relName: "extra.go",
			src: `package netx
import "net/http"
func leak() *http.Client { return &http.Client{Transport: &http.Transport{}} }`,
		},
		{
			name:    "http_transport_nil_dial_context",
			relName: "extra.go",
			src: `package netx
import "net/http"
func leak() *http.Transport { return &http.Transport{DialContext: nil} }`,
		},
		{
			name:    "http_client_without_transport",
			relName: "extra.go",
			src: `package netx
import "net/http"
func leak() *http.Client { return &http.Client{} }`,
		},
		{
			name:    "net_dial_function_value_reference",
			relName: "extra.go",
			src: `package netx
import "net"
var dialFn = net.Dial
func leak() { _, _ = dialFn("udp", "192.0.2.1:53") }`,
		},
		{
			name:    "syscall_socket_in_new_file",
			relName: "extra.go",
			src: `package netx
import "syscall"
func leak() (int, error) { return syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0) }`,
		},
		{
			name:    "syscall_socket_in_client_go",
			relName: "client.go",
			src: `package netx
import "syscall"
func leak() (int, error) { return syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0) }`,
		},
		{
			name:    "unix_socket_forbidden",
			relName: "icmp_linux.go",
			src: `package netx
import "golang.org/x/sys/unix"
func leak() (int, error) { return unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0) }`,
		},
		{
			name:    "third_party_xnet_proxy_dial_import_rejected",
			relName: "extra.go",
			src: `package netx
import ("context"; "golang.org/x/net/proxy")
func leak() { _, _ = proxy.Dial(context.Background(), "tcp", "192.0.2.1:80") }`,
		},
		{
			name:    "net_lookup_host_outside_whitelist",
			relName: "extra.go",
			src: `package netx
import "net"
func leak() { _, _ = net.LookupHost("example.com") }`,
		},
		{
			name:    "net_default_resolver_outside_whitelist",
			relName: "extra.go",
			src: `package netx
import ("context"; "net")
func leak(ctx context.Context) ([]string, error) { return net.DefaultResolver.LookupHost(ctx, "example.com") }`,
		},
		{
			name:    "net_resolver_literal_forbidden",
			relName: "extra.go",
			src: `package netx
import ("context"; "net")
func leak() { r := &net.Resolver{PreferGo: true}; _, _ = r.LookupHost(context.Background(), "example.com") }`,
		},
		{
			name:    "type_alias_net_dialer_and_method_value",
			relName: "extra.go",
			src: `package netx
import ("context"; "net")
type D = net.Dialer
func leak() { d := D{}; f := d.DialContext; _, _ = f(context.Background(), "tcp", "192.0.2.1:80") }`,
		},
		{
			name:    "net_fileconn_forbidden",
			relName: "extra.go",
			src: `package netx
import ("net"; "os")
func leak(f *os.File) { _, _ = net.FileConn(f) }`,
		},
		{
			name:    "second_unbound_http_get_in_whitelisted_dialResolved",
			relName: "client.go",
			src: `package netx
import ("context"; "net"; "net/http")
type Manager struct{}
func (m *Manager) dialResolved(ctx context.Context) {
	d := &net.Dialer{LocalAddr: &net.TCPAddr{}}
	_, _ = d.DialContext(ctx, "tcp", "192.0.2.1:80")
	_, _ = http.Get("http://192.0.2.1/")
}`,
		},
		{
			name:    "dns_conn_from_conn_outside_exchangeProto",
			relName: "extra.go",
			src: `package netx
import ("net"; "github.com/miekg/dns")
func leak(c net.Conn, m *dns.Msg) error {
	dc := &dns.Conn{Conn: c}
	return dc.WriteMsg(m)
}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, tc.relName, tc.src, 0)
			if err != nil {
				t.Fatalf("parse snippet %s: %v", tc.name, err)
			}
			violations, _ := checkNetxDialAndDNSFile(fset, file, tc.relName)
			if len(violations) == 0 {
				t.Fatalf("expected AST guard violation for bypass case %q, got none", tc.name)
			}
		})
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
