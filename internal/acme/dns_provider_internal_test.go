package acme

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/miekg/dns"
)

type stubTXTProvider struct {
	addErr    error
	removeErr error
	addCalls  int
	remCalls  int
	onAdd     func(zone, fqdn, value string)
}

func (s *stubTXTProvider) Type() string                             { return "stub" }
func (s *stubTXTProvider) ValidateCredential(context.Context) error { return nil }
func (s *stubTXTProvider) List(context.Context, string, string, string) ([]provider.Record, error) {
	return nil, nil
}
func (s *stubTXTProvider) Upsert(context.Context, provider.Record) (provider.Record, error) {
	return provider.Record{}, nil
}
func (s *stubTXTProvider) Delete(context.Context, provider.Record) error { return nil }
func (s *stubTXTProvider) AddTXT(_ context.Context, zone, fqdn, value string, _ int) error {
	s.addCalls++
	if s.onAdd != nil {
		s.onAdd(zone, fqdn, value)
	}
	return s.addErr
}
func (s *stubTXTProvider) RemoveTXT(_ context.Context, _, _, _ string) error {
	s.remCalls++
	return s.removeErr
}

func startLocalUDPServer(t *testing.T, handler dns.HandlerFunc) (addr string, port string) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	_, p, _ := net.SplitHostPort(pc.LocalAddr().String())
	return pc.LocalAddr().String(), p
}

// TestPreCheckTwoAuthoritativeNSAndCancel 覆盖 M7 与 M10 核心要求：
// - 使用两个本地权威 NS 验证 discoverZoneAndNS 与「所有 NS 均返回该值才通过」；
// - 仅一个 NS 有值返回 (false, nil)；
// - 两个 NS 都有值返回 (true, nil)；
// - NS 查找失败返回 (false, nil) 且不 panic；
// - ctx 已取消时返回 (true, context.Canceled) 立即停止 lego 轮询。
type staticACMEInternalSysNet struct{}

func (staticACMEInternalSysNet) Links() ([]netx.LinkInfo, error)           { return nil, nil }
func (staticACMEInternalSysNet) Addrs(string) ([]netx.IPAddrInfo, error)   { return nil, nil }
func (staticACMEInternalSysNet) Routes(int, int) ([]netx.RouteInfo, error) { return nil, nil }
func (staticACMEInternalSysNet) Rules(int) ([]netx.RuleInfo, error)        { return nil, nil }
func (staticACMEInternalSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{}, nil
}
func (staticACMEInternalSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return nil, nil }

func TestPreCheckTwoAuthoritativeNSAndCancel(t *testing.T) {
	var (
		mu         sync.RWMutex
		ns1TXT     []string
		ns2TXT     []string
		ns2Fail    bool
		failNSLook bool
	)

	_, ns1Port := startLocalUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		mu.RLock()
		vals := append([]string(nil), ns1TXT...)
		mu.RUnlock()
		if len(vals) == 0 {
			m.Rcode = dns.RcodeNameError
		} else {
			for _, v := range vals {
				m.Answer = append(m.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
					Txt: []string{v},
				})
			}
		}
		_ = w.WriteMsg(m)
	})

	_, ns2Port := startLocalUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		mu.RLock()
		vals := append([]string(nil), ns2TXT...)
		servfail := ns2Fail
		mu.RUnlock()
		if servfail {
			m.Rcode = dns.RcodeServerFailure
		} else if len(vals) == 0 {
			m.Rcode = dns.RcodeNameError
		} else {
			for _, v := range vals {
				m.Answer = append(m.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
					Txt: []string{v},
				})
			}
		}
		_ = w.WriteMsg(m)
	})

	upstreamAddr, _ := startLocalUDPServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		mu.RLock()
		failNS := failNSLook
		mu.RUnlock()

		for _, q := range r.Question {
			name := strings.ToLower(q.Name)
			switch q.Qtype {
			case dns.TypeNS:
				if failNS {
					m.Rcode = dns.RcodeServerFailure
				} else if name == "example.test." {
					m.Answer = append(m.Answer,
						&dns.NS{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60}, Ns: "ns1.example.test."},
						&dns.NS{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60}, Ns: "ns2.example.test."},
					)
				} else {
					// 子域名 sub.example.test. 无独立 NS，迫使 discoverZoneAndNS 向上查找 example.test
					m.Rcode = dns.RcodeNameError
				}
			case dns.TypeA:
				if name == "ns1.example.test." || name == "ns2.example.test." {
					m.Answer = append(m.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.ParseIP("127.0.0.1"),
					})
				} else {
					m.Rcode = dns.RcodeNameError
				}
			case dns.TypeAAAA:
				m.Rcode = dns.RcodeNameError
			}
		}
		_ = w.WriteMsg(m)
	})

	netMgr := netx.NewManager(netx.Config{
		Sys:              staticACMEInternalSysNet{},
		DNSUpstreams:     []string{upstreamAddr},
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		OverrideSourceV6: netip.MustParseAddr("::1"),
	})

	makeProvider := func(ctx context.Context) *dns01ChallengeProvider {
		p := newDNS01ChallengeProvider(ctx, nil, netMgr, &stubTXTProvider{}, "prov-1", "cloudflare", "cert-1", "", 10*time.Second, 100*time.Millisecond, nil)
		p.nsPortFn = func(nsHost string) string {
			switch nsHost {
			case "ns1.example.test":
				return ns1Port
			case "ns2.example.test":
				return ns2Port
			default:
				return ""
			}
		}
		return p
	}

	// 1. 仅 ns1 有值，ns2 尚无值 -> 必须返回 (false, nil)
	mu.Lock()
	ns1TXT = []string{"expected-token-xyz"}
	ns2TXT = nil
	ns2Fail = false
	failNSLook = false
	mu.Unlock()

	p := makeProvider(context.Background())
	ok, err := p.PreCheck("sub.example.test", "_acme-challenge.sub.example.test.", "expected-token-xyz", nil)
	if err != nil || ok {
		t.Fatalf("case 1 (only ns1 has value): want (false, nil), got (%v, %v)", ok, err)
	}

	// 2. ns2 返回 SERVFAIL -> 必须返回 (false, nil)（不得误判通过）
	mu.Lock()
	ns2Fail = true
	mu.Unlock()
	ok, err = p.PreCheck("sub.example.test", "_acme-challenge.sub.example.test.", "expected-token-xyz", nil)
	if err != nil || ok {
		t.Fatalf("case 2 (ns2 SERVFAIL): want (false, nil), got (%v, %v)", ok, err)
	}

	// 3. 两个 NS 均返回该值 -> 必须返回 (true, nil)
	mu.Lock()
	ns2Fail = false
	ns2TXT = []string{"other-token", "expected-token-xyz"}
	mu.Unlock()
	ok, err = p.PreCheck("sub.example.test", "_acme-challenge.sub.example.test.", "expected-token-xyz", nil)
	if err != nil || !ok {
		t.Fatalf("case 3 (both NS have value): want (true, nil), got (%v, %v)", ok, err)
	}

	// 4. NS 查找失败 -> 返回 (false, nil) 且不 panic
	mu.Lock()
	failNSLook = true
	mu.Unlock()
	ok, err = p.PreCheck("sub.example.test", "_acme-challenge.sub.example.test.", "expected-token-xyz", nil)
	if err != nil || ok {
		t.Fatalf("case 4 (NS lookup failure): want (false, nil), got (%v, %v)", ok, err)
	}

	// 5. M7: ctx 已取消时必须返回 (true, context.Canceled) 立即终止 lego wait.For 轮询
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	pCanceled := makeProvider(canceledCtx)
	stop, err := pCanceled.PreCheck("sub.example.test", "_acme-challenge.sub.example.test.", "expected-token-xyz", nil)
	if !stop || !errors.Is(err, context.Canceled) {
		t.Fatalf("case 5 (canceled ctx): want (true, context.Canceled), got (%v, %v)", stop, err)
	}
}

// TestPresentPersistsPendingTXTBeforeAddTXT 验证 M10：
// Present 必须先持久化 acme_pending_txt 再调用 AddTXT；当 AddTXT 失败且即时回滚也失败时，待清理表必须保留该记录供后续补清。
func TestPresentPersistsPendingTXTBeforeAddTXT(t *testing.T) {
	app := pbtest.NewApp(t)

	pendingCol, err := app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
	if err != nil {
		t.Fatal(err)
	}

	sawPendingDuringAdd := false
	stub := &stubTXTProvider{
		addErr:    errors.New("remote DNS timeout"),
		removeErr: errors.New("remote DNS still unreachable"),
		onAdd: func(_, _, _ string) {
			var rows []*core.Record
			if err := app.RecordQuery(pendingCol).All(&rows); err == nil && len(rows) == 1 {
				sawPendingDuringAdd = true
			}
		},
	}

	p := newDNS01ChallengeProvider(context.Background(), app, nil, stub, "prov-1", provider.TypeFake, "cert-1", "127.0.0.1:8053", 5*time.Second, 100*time.Millisecond, nil)
	if err := p.Present("app.example.com", "tok", "key-auth-1"); err == nil {
		t.Fatalf("expected Present to return AddTXT error")
	}
	if !sawPendingDuringAdd {
		t.Fatalf("expected acme_pending_txt row to exist BEFORE AddTXT was invoked")
	}

	// 因为 RemoveTXT 回滚失败，待清理表必须保留该记录供启动/周期补清
	var remaining []*core.Record
	if err := app.RecordQuery(pendingCol).All(&remaining); err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 1 || remaining[0].GetString("fqdn") != "_acme-challenge.app.example.com" {
		t.Fatalf("expected 1 persisted pending TXT row after failed AddTXT+RemoveTXT, got %d", len(remaining))
	}
}
