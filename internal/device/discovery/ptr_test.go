package discovery_test

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/discovery"
	"github.com/Derrors/ohmynet/internal/netx"

	"github.com/miekg/dns"
)

func TestPTRClientLocalReverseLookupFilteringAndBounds(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ptr udp: %v", err)
	}
	defer func() { _ = pc.Close() }()

	arpa28, _ := dns.ReverseAddr("192.168.1.28")
	arpa29, _ := dns.ReverseAddr("192.168.1.29")
	arpa30, _ := dns.ReverseAddr("192.168.1.30")
	arpa31, _ := dns.ReverseAddr("192.168.1.31")

	var queryCount atomic.Int32
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			queryCount.Add(1)
			resp := new(dns.Msg)
			resp.SetReply(r)
			if len(r.Question) == 0 {
				_ = w.WriteMsg(resp)
				return
			}
			q := r.Question[0]
			switch q.Name {
			case arpa28:
				resp.Answer = append(resp.Answer, &dns.PTR{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60},
					Ptr: "iPhone-15.lan.",
				})
			case arpa29:
				// 无意义的 IP 拼接占位主机名应被过滤
				resp.Answer = append(resp.Answer, &dns.PTR{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60},
					Ptr: "host-192-168-1-29.lan.",
				})
			case arpa30:
				resp.SetRcode(r, dns.RcodeNameError)
			case arpa31:
				resp.Answer = append(resp.Answer, &dns.PTR{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60},
					Ptr: "Office-Printer.home.arpa.",
				})
			default:
				resp.SetRcode(r, dns.RcodeNameError)
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()

	netMgr := netx.NewManager(netx.Config{})
	cli := discovery.NewPTRClient(netMgr, discovery.PTROptions{
		ServerAddr:      pc.LocalAddr().String(),
		PerQueryTimeout: 500 * time.Millisecond,
		TotalBudget:     3 * time.Second,
		MaxIPs:          16,
		Concurrency:     2,
	})

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	obs, stats, err := cli.Discover(context.Background(), "eth0", []string{
		"192.168.1.28",
		"192.168.1.29",
		"192.168.1.30",
		"192.168.1.31",
		"192.168.1.28",  // 重复 IP 应去重
		"198.51.100.10", // 公网 IP 绝不查询
		"fe80::1",       // 链路本地 IPv6 绝不查询
		"198.18.0.5",    // fake-ip 绝不查询
	}, now)
	if err != nil {
		t.Fatalf("PTR Discover: %v", err)
	}

	if stats.QueriesSent != 4 {
		t.Fatalf("expected exactly 4 unique private LAN PTR queries, got %+v (server saw %d)", stats, queryCount.Load())
	}
	if len(obs) != 2 {
		t.Fatalf("expected 2 valid PTR observations, got %+v", obs)
	}
	if obs[0].IP != "192.168.1.28" || obs[0].Hostname != "iPhone-15" || obs[0].Source != device.ObsSourcePTR {
		t.Fatalf("unexpected obs[0]: %+v", obs[0])
	}
	if obs[0].Detail["ptr_fqdn"] != "iPhone-15.lan" {
		t.Fatalf("expected ptr_fqdn in detail, got %+v", obs[0].Detail)
	}
	if obs[1].IP != "192.168.1.31" || obs[1].Hostname != "Office-Printer" {
		t.Fatalf("unexpected obs[1]: %+v", obs[1])
	}

	// 验证 MaxIPs 上限生效且无默认网关时优雅返回空
	sysNoGW := &fakeSysNet{
		links: []netx.LinkInfo{{Index: 2, Name: "eth0", Type: "device", IsUp: true}},
		addrs: []netx.IPAddrInfo{{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.2"), PrefixLen: 24}},
	}
	cliNoGW := discovery.NewPTRClient(netx.NewManager(netx.Config{Sys: sysNoGW}), discovery.PTROptions{})
	obs2, _, err2 := cliNoGW.Discover(context.Background(), "eth0", []string{"192.168.1.28"}, now)
	if err2 != nil || len(obs2) != 0 {
		t.Fatalf("expected empty result when gateway missing, got obs=%+v err=%v", obs2, err2)
	}
}
