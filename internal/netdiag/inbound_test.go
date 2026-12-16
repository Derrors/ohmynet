package netdiag_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/agentd"
	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/internal/upnp"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type mockInboundAgentProber struct {
	mu      sync.Mutex
	agents  []netdiag.InboundAgentInfo
	probeFn func(ctx context.Context, agentID string, targets []agentproto.ProbeTarget) (*agentproto.ProbeResponse, error)
}

func (m *mockInboundAgentProber) ListProbeAgents(_ context.Context) ([]netdiag.InboundAgentInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]netdiag.InboundAgentInfo(nil), m.agents...), nil
}

func (m *mockInboundAgentProber) ProbeTargets(ctx context.Context, agentID string, targets []agentproto.ProbeTarget) (*agentproto.ProbeResponse, error) {
	if m.probeFn != nil {
		return m.probeFn(ctx, agentID, targets)
	}
	return &agentproto.ProbeResponse{}, nil
}

type mockIngressInspector struct {
	items []netdiag.InboundDirectTLSInfo
}

func (m *mockIngressInspector) ActiveDirectTLSInfo() []netdiag.InboundDirectTLSInfo {
	return append([]netdiag.InboundDirectTLSInfo(nil), m.items...)
}

type mockFRPSInspector struct {
	items []netdiag.InboundFRPSProxyTarget
}

func (m *mockFRPSInspector) ListAgentTCPProxyTargets(_ context.Context) ([]netdiag.InboundFRPSProxyTarget, error) {
	return append([]netdiag.InboundFRPSProxyTarget(nil), m.items...), nil
}

func newLoopbackSysNet() *fakeSysNet {
	return &fakeSysNet{
		links: []netx.LinkInfo{
			{Index: 1, Name: "lo", IsUp: true, IsLoopback: true},
			{Index: 2, Name: "eth0", IsUp: true},
		},
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 1, LinkName: "lo", IP: netip.MustParseAddr("127.0.0.1"), PrefixLen: 8},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8::10"), PrefixLen: 64, Scope: netx.ScopeGlobal},
		},
		routes: []netx.RouteInfo{
			{Table: netx.RouteTableMain, Family: netx.FamilyV6, LinkIndex: 2, LinkName: "eth0", IsDefault: true, Dst: netip.MustParsePrefix("::/0")},
		},
	}
}

type noopInboundUPnP struct{}

func (noopInboundUPnP) DiscoverAndQuery(context.Context) (*upnp.RouterReport, error) {
	return &upnp.RouterReport{}, nil
}

func (noopInboundUPnP) ExternalIPv4(context.Context) (netip.Addr, error) {
	return netip.Addr{}, nil
}

type noopInboundEcho struct{}

func (noopInboundEcho) QueryPublicIP(context.Context, int, []string, netip.Addr, netip.Addr, []string) netdiag.EchoSummary {
	return netdiag.EchoSummary{Status: netdiag.EchoStatusUnavailable}
}

func newTestInboundNetdiagService(t *testing.T, sys *fakeSysNet) *netdiag.Service {
	t.Helper()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

	// 注入纯本地回环 DNS 与假 UPnP/Echo/SystemDNS，确保入站诊断单测完全不触碰真实网络。
	st := netdiag.DefaultSettings()
	st.DNSUpstreams = []string{"127.0.0.1:1"}
	st.EchoSourcesV4 = nil
	st.EchoSourcesV6 = nil
	if err := settings.Set(app, netdiag.SettingsKey, st); err != nil {
		t.Fatalf("seed loopback netdiag settings: %v", err)
	}

	netMgr := netx.NewManager(netx.Config{
		Sys:              sys,
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		DNSUpstreams:     []string{"127.0.0.1:1"},
	})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return netdiag.NewService(netdiag.ServiceConfig{
		App:    app,
		NetMgr: netMgr,
		UPnP:   noopInboundUPnP{},
		Echo:   noopInboundEcho{},
		SystemDNSProber: func(context.Context, string) ([]netip.Addr, bool, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.1")}, false, nil
		},
		Audit:          audit.NewService(app, logger),
		Logger:         logger,
		ManualCooldown: time.Millisecond,
	})
}

func reserveFreeLoopbackPortND(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// TestClassifyCandidateProbeResult 验证 Q3 #1：
// refused / timeout -> blocked，open + nonce_matched -> open，nonce 不匹配 -> nonce_mismatch 等分类。
func TestClassifyCandidateProbeResult(t *testing.T) {
	const expectNonce = "0123456789abcdef0123456789abcdef"
	cases := []struct {
		name string
		in   agentproto.ProbeResult
		want string
	}{
		{
			name: "open_nonce_matched",
			in:   agentproto.ProbeResult{Port: 8443, Status: agentproto.ProbeStatusOpen, Nonce: expectNonce},
			want: netdiag.CandidateStatusOpen,
		},
		{
			name: "open_nonce_mismatch",
			in:   agentproto.ProbeResult{Port: 8443, Status: agentproto.ProbeStatusOpen, Nonce: "wrong-nonce"},
			want: netdiag.CandidateStatusNonceMismatch,
		},
		{
			name: "refused_is_blocked",
			in:   agentproto.ProbeResult{Port: 8443, Status: agentproto.ProbeStatusRefused},
			want: netdiag.CandidateStatusBlocked,
		},
		{
			name: "timeout_is_blocked",
			in:   agentproto.ProbeResult{Port: 8443, Status: agentproto.ProbeStatusTimeout},
			want: netdiag.CandidateStatusBlocked,
		},
		{
			name: "unreachable",
			in:   agentproto.ProbeResult{Port: 8443, Status: agentproto.ProbeStatusUnreachable},
			want: netdiag.CandidateStatusUnreachable,
		},
		{
			name: "no_route_family",
			in:   agentproto.ProbeResult{Port: 8443, Status: agentproto.ProbeStatusNoRouteFamily},
			want: netdiag.CandidateStatusNoRouteFamily,
		},
		{
			name: "rejected",
			in:   agentproto.ProbeResult{Port: 8443, Status: agentproto.ProbeStatusRejected},
			want: netdiag.CandidateStatusRejected,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := netdiag.ClassifyCandidateProbeResult(tc.in, expectNonce); got.Status != tc.want {
				t.Fatalf("got %q, want %q (full=%+v)", got.Status, tc.want, got)
			}
		})
	}
}

// TestInboundNoAgentNotAnError 验证 §4.2：未配置 VPS agent 时，诊断报告正常成功，Inbound.Status == "no_agent"。
func TestInboundNoAgentNotAnError(t *testing.T) {
	svc := newTestInboundNetdiagService(t, newLoopbackSysNet())
	svc.SetInboundDeps(&mockInboundAgentProber{agents: nil}, nil, nil)

	rec, err := svc.Run(context.Background(), netdiag.TriggerManual, "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("Run without agent should not fail: %v", err)
	}
	if rec.Profile.Inbound == nil || rec.Profile.Inbound.Status != netdiag.InboundStatusNoAgent {
		t.Fatalf("expected Inbound.Status=no_agent, got %+v", rec.Profile.Inbound)
	}
}

// TestCandidatePortCheckNonceOccupiedTimeoutAndTargetValidation 验证 §7 #6 与 Q3 #2：
// 1. 仅绑定本机网卡上的具体目标 IP（127.0.0.1），成功端口 nonce 匹配返回 open，完成后立即释放监听；
// 2. 已被占用端口跳过返回 skipped_in_use；
// 3. 探测挂起时超过硬超时自动关闭临时监听（本测试注入 200ms 验证 30s 强制关停机制）；
// 4. 非本机网卡 IP 被拒绝；agent 未开启 --allow-private-probe-targets 时私网/回环 IP 被拒绝。
func TestCandidatePortCheckNonceOccupiedTimeoutAndTargetValidation(t *testing.T) {
	ctx := context.Background()
	svc := newTestInboundNetdiagService(t, newLoopbackSysNet())

	// 用真实 agentd Prober 对本地 127.0.0.1 执行 nonce 探测
	realProber := agentd.NewProber(agentd.ProberConfig{
		AllowPrivateTargets: true,
		OwnIPsFn:            func() []netip.Addr { return nil },
		HasFamilyFn:         func(ipv6 bool) bool { return !ipv6 },
	})

	proberMock := &mockInboundAgentProber{
		agents: []netdiag.InboundAgentInfo{
			{ID: "ag1", Name: "test-agent", Status: "online", AllowPrivateProbeTargets: true},
			{ID: "ag-nopriv", Name: "prod-agent", Status: "online", AllowPrivateProbeTargets: false},
		},
		probeFn: func(pctx context.Context, _ string, targets []agentproto.ProbeTarget) (*agentproto.ProbeResponse, error) {
			return realProber.Probe(pctx, agentproto.ProbeRequest{Targets: targets})
		},
	}
	svc.SetInboundDeps(proberMock, nil, nil)

	// 1. 准备 1 个空闲端口 + 1 个已占用端口
	freePort := reserveFreeLoopbackPortND(t)
	occupiedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = occupiedLn.Close() }()
	occupiedPort := occupiedLn.Addr().(*net.TCPAddr).Port

	var firstClosed atomic.Bool
	var firstLn net.Listener
	svc.SetCandidateListenHooks(func(network, addr string) (net.Listener, error) {
		ln, lErr := net.Listen(network, addr)
		if lErr != nil {
			return nil, lErr
		}
		wrapped := &closeTrackingListener{Listener: ln, closed: &firstClosed}
		firstLn = wrapped
		return wrapped, nil
	}, 5*time.Second)

	rep, err := svc.RunCandidatePortCheck(ctx, "admin", "127.0.0.1", netdiag.CandidatePortCheckInput{
		AgentID:  "ag1",
		TargetIP: "127.0.0.1",
		Ports:    []int{freePort, occupiedPort},
	})
	if err != nil {
		t.Fatalf("RunCandidatePortCheck: %v", err)
	}
	if len(rep.Results) != 2 {
		t.Fatalf("expected 2 results, got %+v", rep.Results)
	}
	if rep.Results[0].Port != freePort || rep.Results[0].Status != netdiag.CandidateStatusOpen || !rep.Results[0].NonceMatched {
		t.Fatalf("expected freePort open with nonce_matched, got %+v", rep.Results[0])
	}
	if rep.Results[1].Port != occupiedPort || rep.Results[1].Status != netdiag.CandidateStatusSkippedInUse {
		t.Fatalf("expected occupiedPort skipped_in_use, got %+v", rep.Results[1])
	}
	// 验证完成后临时监听已立即关闭
	if firstLn == nil || !firstClosed.Load() {
		t.Fatalf("expected temporary candidate listener closed immediately after check")
	}
	if _, acceptErr := firstLn.Accept(); !errors.Is(acceptErr, net.ErrClosed) {
		t.Fatalf("expected closed listener Accept() -> net.ErrClosed, got %v", acceptErr)
	}

	// 2. Q3 #2：非本机网卡 IP 被拒绝
	if _, err := svc.RunCandidatePortCheck(ctx, "admin", "127.0.0.1", netdiag.CandidatePortCheckInput{
		AgentID:  "ag1",
		TargetIP: "198.51.100.99",
		Ports:    []int{freePort},
	}); !errors.Is(err, netdiag.ErrInboundInvalid) {
		t.Fatalf("expected ErrInboundInvalid for non-local IP, got %v", err)
	}

	// 3. Q3 #2：agent 未开启 --allow-private-probe-targets 时拒绝回环/私网 IP
	if _, err := svc.RunCandidatePortCheck(ctx, "admin", "127.0.0.1", netdiag.CandidatePortCheckInput{
		AgentID:  "ag-nopriv",
		TargetIP: "127.0.0.1",
		Ports:    []int{freePort},
	}); !errors.Is(err, netdiag.ErrInboundInvalid) {
		t.Fatalf("expected ErrInboundInvalid for private target on non-private agent, got %v", err)
	}

	// 4. 硬超时自动关闭监听测试（注入 200ms 模拟 30s 超时兜底）
	stallPort := reserveFreeLoopbackPortND(t)
	var openedLn net.Listener
	var closedCalled atomic.Bool
	var lnMu sync.Mutex
	svc.SetCandidateListenHooks(func(network, addr string) (net.Listener, error) {
		ln, lErr := net.Listen(network, addr)
		if lErr == nil {
			wrapped := &closeTrackingListener{Listener: ln, closed: &closedCalled}
			lnMu.Lock()
			openedLn = wrapped
			lnMu.Unlock()
			return wrapped, nil
		}
		return nil, lErr
	}, 200*time.Millisecond)

	proberMock.probeFn = func(pctx context.Context, _ string, _ []agentproto.ProbeTarget) (*agentproto.ProbeResponse, error) {
		// 阻塞等待上下文被 200ms 硬超时取消
		<-pctx.Done()
		return nil, pctx.Err()
	}

	start := time.Now()
	_, _ = svc.RunCandidatePortCheck(ctx, "admin", "127.0.0.1", netdiag.CandidatePortCheckInput{
		AgentID:  "ag1",
		TargetIP: "127.0.0.1",
		Ports:    []int{stallPort},
	})
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("hard timeout did not cancel stalled candidate check promptly: elapsed=%v", elapsed)
	}
	lnMu.Lock()
	lnRef := openedLn
	lnMu.Unlock()
	if lnRef == nil {
		t.Fatalf("expected temporary listener to have been opened")
	}
	if !closedCalled.Load() {
		t.Fatalf("expected temporary listener Close() called on timeout")
	}
	if _, acceptErr := lnRef.Accept(); !errors.Is(acceptErr, net.ErrClosed) {
		t.Fatalf("expected temporary listener Accept() to return net.ErrClosed after timeout, got: %v", acceptErr)
	}
}

// TestInboundIngressTLSCertMatchAndFRPSPortCheck 验证 §4.2：
// 1. ingress TLS 探测证书指纹匹配 -> open + cert_matched=true；指纹不匹配 -> cert_mismatch + cert_matched=false；
// 2. frps_port 探测结果汇总入 InboundReport。
func TestInboundIngressTLSCertMatchAndFRPSPortCheck(t *testing.T) {
	ctx := context.Background()
	svc := newTestInboundNetdiagService(t, newLoopbackSysNet())

	// 起一个本地 TLS 监听器并计算其叶子证书 SHA-256
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "direct.example.test"},
		DNSNames:              []string{"direct.example.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	certSum := sha256.Sum256(der)
	realSHA := "sha256:" + hex.EncodeToString(certSum[:])

	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tlsLn.Close() }()
	go func() {
		for {
			c, aErr := tlsLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	tlsPort := tlsLn.Addr().(*net.TCPAddr).Port

	realProber := agentd.NewProber(agentd.ProberConfig{
		AllowPrivateTargets: true,
		OwnIPsFn:            func() []netip.Addr { return nil },
		HasFamilyFn:         func(ipv6 bool) bool { return !ipv6 },
	})

	proberMock := &mockInboundAgentProber{
		agents: []netdiag.InboundAgentInfo{
			{ID: "ag1", Name: "vps-1", Status: "online", AllowPrivateProbeTargets: true},
		},
		probeFn: func(pctx context.Context, _ string, targets []agentproto.ProbeTarget) (*agentproto.ProbeResponse, error) {
			// 把 frps_port 模拟返回 open，其余走真实 Prober 探测本地 TLS 端口
			var out []agentproto.ProbeResult
			for _, tgt := range targets {
				if tgt.Mode == agentproto.ProbeModeFRPSPort {
					out = append(out, agentproto.ProbeResult{IP: tgt.IP, Port: tgt.Port, Mode: tgt.Mode, Status: agentproto.ProbeStatusOpen, DurationMS: 3})
				} else {
					// 模拟远端 VPS 访问本机 2001:db8::10:<tlsPort>，在本地测试中映射回环 TLS 监听端口
					localTgt := tgt
					localTgt.IP = "127.0.0.1"
					r, err := realProber.Probe(pctx, agentproto.ProbeRequest{Targets: []agentproto.ProbeTarget{localTgt}})
					if err != nil {
						return nil, err
					}
					out = append(out, r.Results...)
				}
			}
			return &agentproto.ProbeResponse{Results: out}, nil
		},
	}

	ingMock := &mockIngressInspector{
		items: []netdiag.InboundDirectTLSInfo{
			{ListenAddr: tlsLn.Addr().String(), Port: tlsPort, SNI: "direct.example.test", CertSHA256: realSHA},
			{ListenAddr: tlsLn.Addr().String(), Port: tlsPort, SNI: "direct.example.test", CertSHA256: "sha256:deadbeef"},
		},
	}
	frpMock := &mockFRPSInspector{
		items: []netdiag.InboundFRPSProxyTarget{
			{AgentID: "ag1", ServerID: "srv1", ServerName: "vps-1", ProxyID: "p1", ProxyName: "web", RemotePort: 18080},
		},
	}
	svc.SetInboundDeps(proberMock, ingMock, frpMock)

	rec, err := svc.Run(ctx, netdiag.TriggerManual, "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	inb := rec.Profile.Inbound
	if inb == nil {
		t.Fatalf("expected non-nil Inbound report")
	}
	if len(inb.FRPSPortChecks) != 1 || inb.FRPSPortChecks[0].Status != agentproto.ProbeStatusOpen {
		t.Fatalf("expected 1 open FRPS check, got %+v", inb.FRPSPortChecks)
	}
	if len(inb.IngressChecks) != 2 {
		t.Fatalf("expected 2 ingress TLS checks, got %+v", inb.IngressChecks)
	}
	if !inb.IngressChecks[0].CertMatched || inb.IngressChecks[0].Status != agentproto.ProbeStatusOpen {
		t.Fatalf("expected first ingress check matched & open, got %+v", inb.IngressChecks[0])
	}
	if inb.IngressChecks[1].CertMatched || inb.IngressChecks[1].Status != "cert_mismatch" {
		t.Fatalf("expected second ingress check cert_mismatch, got %+v", inb.IngressChecks[1])
	}
}

type closeTrackingListener struct {
	net.Listener
	closed *atomic.Bool
}

func (l *closeTrackingListener) Close() error {
	l.closed.Store(true)
	return l.Listener.Close()
}

// TestCandidatePortSkippedNonceMismatchAndConcurrentMutex 回归验证 M3、M6 与 S3：
// 1. M3: ProbeStatusSkipped 归类为 CandidateStatusSkipped（未测），绝不误判为 CandidateStatusBlocked；
// 2. M6: open + nonce_matched=false 归类为 CandidateStatusNonceMismatch；
// 3. S3: 并发第二次 RunCandidatePortCheck 返回 ErrCandidateCheckInProgress（而非把第一次监听端口误判为 skipped_in_use）。
func TestCandidatePortSkippedNonceMismatchAndConcurrentMutex(t *testing.T) {
	// M3: skipped -> CandidateStatusSkipped (untested, NOT blocked)
	skippedRes := netdiag.ClassifyCandidateProbeResult(agentproto.ProbeResult{
		Port:   8443,
		Mode:   agentproto.ProbeModeNonce,
		Status: agentproto.ProbeStatusSkipped,
	}, "expected-nonce")
	if skippedRes.Status != netdiag.CandidateStatusSkipped {
		t.Fatalf("M3 violated: expected CandidateStatusSkipped, got %+v", skippedRes)
	}

	// M6: open + nonce_matched=false -> CandidateStatusNonceMismatch
	f := false
	bannerRes := netdiag.ClassifyCandidateProbeResult(agentproto.ProbeResult{
		Port:         8443,
		Mode:         agentproto.ProbeModeNonce,
		Status:       agentproto.ProbeStatusOpen,
		Nonce:        "",
		NonceMatched: &f,
	}, "expected-nonce")
	if bannerRes.Status != netdiag.CandidateStatusNonceMismatch || bannerRes.NonceMatched {
		t.Fatalf("M6 violated: expected CandidateStatusNonceMismatch, got %+v", bannerRes)
	}

	// S3: 并发第二次候选端口检查直接返回 ErrCandidateCheckInProgress
	ctx := context.Background()
	svc := newTestInboundNetdiagService(t, newLoopbackSysNet())
	probeEntered := make(chan struct{})
	releaseProbe := make(chan struct{})
	proberMock := &mockInboundAgentProber{
		agents: []netdiag.InboundAgentInfo{
			{ID: "ag1", Name: "test-agent", Status: "online", AllowPrivateProbeTargets: true},
		},
		probeFn: func(_ context.Context, _ string, targets []agentproto.ProbeTarget) (*agentproto.ProbeResponse, error) {
			close(probeEntered)
			<-releaseProbe
			res := make([]agentproto.ProbeResult, len(targets))
			for i, tg := range targets {
				res[i] = agentproto.ProbeResult{IP: tg.IP, Port: tg.Port, Mode: tg.Mode, Status: agentproto.ProbeStatusSkipped}
			}
			return &agentproto.ProbeResponse{Results: res}, nil
		},
	}
	svc.SetInboundDeps(proberMock, nil, nil)
	svc.SetCandidateListenHooks(net.Listen, 5*time.Second)

	port := reserveFreeLoopbackPortND(t)
	firstDone := make(chan error, 1)
	go func() {
		_, err := svc.RunCandidatePortCheck(ctx, "admin", "127.0.0.1", netdiag.CandidatePortCheckInput{
			AgentID:  "ag1",
			TargetIP: "127.0.0.1",
			Ports:    []int{port},
		})
		firstDone <- err
	}()
	select {
	case <-probeEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("first candidate port check never entered probe")
	}

	_, secondErr := svc.RunCandidatePortCheck(ctx, "admin", "127.0.0.1", netdiag.CandidatePortCheckInput{
		AgentID:  "ag1",
		TargetIP: "127.0.0.1",
		Ports:    []int{port},
	})
	close(releaseProbe)
	if err := <-firstDone; err != nil {
		t.Fatalf("first candidate check failed: %v", err)
	}
	if !errors.Is(secondErr, netdiag.ErrCandidateCheckInProgress) {
		t.Fatalf("S3 violated: expected ErrCandidateCheckInProgress for concurrent check, got %v", secondErr)
	}
}

func TestExposurePathsAndInboundIPv6PortFallback(t *testing.T) {
	app := pbtest.NewAppAt(t, filepath.Join(t.TempDir(), "pb_data"))
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	svc := netdiag.NewService(netdiag.ServiceConfig{
		App:    app,
		NetMgr: netx.NewManager(netx.Config{Sys: newLoopbackSysNet()}),
		Now:    func() time.Time { return now },
	})

	col, err := app.FindCollectionByNameOrId(collections.CollectionNetdiagReports)
	if err != nil {
		t.Fatal(err)
	}
	prof := &netdiag.Profile{
		GeneratedAt: now,
		ExposurePaths: []netdiag.ExposurePath{
			{Path: netdiag.PathIPv6Direct, Available: true, ReasonCode: "ok"},
			{Path: netdiag.PathFRP, Available: true, ReasonCode: "ok"},
		},
		Inbound: &netdiag.InboundReport{
			Status: netdiag.InboundStatusOK,
			IngressChecks: []netdiag.InboundIngressCheck{
				{Port: 8443, Status: agentproto.ProbeStatusOpen, CertMatched: true},
			},
			CandidatePorts: &netdiag.CandidatePortsReport{
				CheckedAt: now.Add(5 * time.Minute),
				Results: []netdiag.CandidatePortResult{
					{Port: 8443, Status: netdiag.CandidateStatusSkippedInUse},
					{Port: 2053, Status: netdiag.CandidateStatusOpen},
					{Port: 443, Status: netdiag.CandidateStatusBlocked},
				},
			},
		},
	}
	raw, _ := json.Marshal(prof)
	rec := core.NewRecord(col)
	rec.Set("report_json", string(raw))
	rec.Set("nat_type", netdiag.NATDoubleNAT)
	rec.Set("has_ipv6", true)
	rec.Set("trigger", netdiag.TriggerManual)
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}

	paths, genAt, ok := svc.ExposurePaths()
	if !ok || len(paths) != 2 || !genAt.Equal(now) {
		t.Fatalf("unexpected ExposurePaths: ok=%v genAt=%v paths=%+v", ok, genAt, paths)
	}
	if open, _, ok := svc.InboundIPv6Port(8443); !ok || !open {
		t.Fatalf("expected 8443 open via IngressChecks fallback, got open=%v ok=%v", open, ok)
	}
	if open, _, ok := svc.InboundIPv6Port(2053); !ok || !open {
		t.Fatalf("expected 2053 open via CandidatePorts, got open=%v ok=%v", open, ok)
	}
	if open, _, ok := svc.InboundIPv6Port(443); !ok || open {
		t.Fatalf("expected 443 blocked via CandidatePorts, got open=%v ok=%v", open, ok)
	}
	if _, _, ok := svc.InboundIPv6Port(9999); ok {
		t.Fatalf("expected unchecked port 9999 ok=false")
	}
}
