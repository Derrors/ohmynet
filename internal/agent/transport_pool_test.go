package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
)

func generateEphemeralAgentTLSCert(t *testing.T, dnsNames []string, ips []net.IP) (tls.Certificate, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("rand serial: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "agent-test.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	spki := agentproto.ComputeSPKISHA256(leaf)
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
	return cert, spki
}

type recordedAgentHTTPReq struct {
	Method     string
	Path       string
	AuthHeader string
	RemoteAddr string
}

type fakeLoopbackAgentServer struct {
	srv      *httptest.Server
	spki     string
	pairCode string

	mu            sync.Mutex
	activeToken   string
	pendingToken  string
	newConns      int
	tls13Conns    int
	requests      []recordedAgentHTTPReq
	onRequestHook func(w http.ResponseWriter, r *http.Request) bool
}

func newFakeLoopbackAgentServer(t *testing.T, pairCode, initialToken string) *fakeLoopbackAgentServer {
	t.Helper()
	cert, spki := generateEphemeralAgentTLSCert(
		t,
		[]string{"agent-loopback.example.com"},
		[]net.IP{net.ParseIP("127.0.0.1")},
	)
	f := &fakeLoopbackAgentServer{
		spki:        spki,
		pairCode:    pairCode,
		activeToken: initialToken,
	}

	ts := httptest.NewUnstartedServer(http.HandlerFunc(f.handle))
	ts.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	ts.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state != http.StateNew {
			return
		}
		f.mu.Lock()
		f.newConns++
		f.mu.Unlock()
	}
	ts.StartTLS()
	f.srv = ts
	t.Cleanup(ts.Close)
	return f
}

func (f *fakeLoopbackAgentServer) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	if r.TLS != nil && r.TLS.Version == tls.VersionTLS13 {
		f.tls13Conns++
	}
	f.requests = append(f.requests, recordedAgentHTTPReq{
		Method:     r.Method,
		Path:       r.URL.Path,
		AuthHeader: r.Header.Get("Authorization"),
		RemoteAddr: r.RemoteAddr,
	})
	hook := f.onRequestHook
	f.mu.Unlock()

	if hook != nil && hook(w, r) {
		return
	}

	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case agentproto.PathPair:
		var req agentproto.PairRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		expectedCode := f.pairCode
		tok := f.activeToken
		f.mu.Unlock()
		if req.PairCode != expectedCode {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(agentproto.ErrorResponse{Code: "unauthorized", Message: "invalid pair code"})
			return
		}
		_ = json.NewEncoder(w).Encode(agentproto.PairResponse{
			Token: tok,
			AgentInfo: agentproto.InfoResponse{
				Version:    "1.0.0-test",
				FRPVersion: "0.65.0",
			},
		})
	case agentproto.PathInfo:
		if !f.requireBearer(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(agentproto.InfoResponse{
			Version:    "1.0.0-test",
			FRPVersion: "0.65.0",
		})
	case agentproto.PathFRPSStatus:
		if !f.requireBearer(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(agentproto.FRPSStatusResponse{
			Running: true,
		})
	case agentproto.PathFRPSConfig:
		if !f.requireBearer(w, r) {
			return
		}
		if r.Method == http.MethodPut {
			_ = json.NewEncoder(w).Encode(agentproto.PutFRPSConfigResponse{
				Version:      "2",
				Config:       agentproto.DefaultFRPSConfig(),
				AuthTokenSet: true,
				Status:       agentproto.FRPSStatusResponse{Running: true},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(agentproto.GetFRPSConfigResponse{
			Configured: true,
			Version:    "1",
			Config:     agentproto.DefaultFRPSConfig(),
		})
	case agentproto.PathProbe:
		if !f.requireBearer(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(agentproto.ProbeResponse{
			Results: []agentproto.ProbeResult{},
		})
	case agentproto.PathTokenRotate:
		if !f.requireBearer(w, r) {
			return
		}
		f.mu.Lock()
		f.pendingToken = f.activeToken + "-rotated"
		nextTok := f.pendingToken
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(agentproto.TokenRotateResponse{Token: nextTok})
	case agentproto.PathTokenConfirm:
		f.mu.Lock()
		pend := f.pendingToken
		if r.Header.Get("Authorization") != "Bearer "+pend || pend == "" {
			f.mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(agentproto.ErrorResponse{Code: "invalid_pending_token", Message: "invalid pending token"})
			return
		}
		f.activeToken = pend
		f.pendingToken = ""
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(agentproto.TokenConfirmResponse{Confirmed: true})
	case agentproto.PathTokenRevoke:
		if !f.requireBearer(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(agentproto.TokenRevokeResponse{Revoked: true})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeLoopbackAgentServer) requireBearer(w http.ResponseWriter, r *http.Request) bool {
	f.mu.Lock()
	expected := "Bearer " + f.activeToken
	f.mu.Unlock()
	if r.Header.Get("Authorization") != expected {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(agentproto.ErrorResponse{Code: "unauthorized", Message: "invalid token"})
		return false
	}
	return true
}

func (f *fakeLoopbackAgentServer) resetCounters() {
	f.mu.Lock()
	f.newConns = 0
	f.tls13Conns = 0
	f.requests = nil
	f.mu.Unlock()
}

func (f *fakeLoopbackAgentServer) snapshot() (newConns int, reqs []recordedAgentHTTPReq) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.newConns, append([]recordedAgentHTTPReq(nil), f.requests...)
}

func withTargetFamily(ctx context.Context, family int) context.Context {
	return context.WithValue(ctx, targetFamilyContextKey{}, family)
}

func (c *Client) poolSize() int {
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	return len(c.pool)
}

func (c *Client) poolSizeFor(agentID string) int {
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	n := 0
	for k := range c.pool {
		if k.agentID == agentID {
			n++
		}
	}
	return n
}

func newWhiteboxAgentService(t *testing.T, netMgr *netx.Manager, resolveFn func(ctx context.Context, host string) ([]netip.Addr, error)) *Service {
	t.Helper()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("LoadOrGenerateMasterKey: %v", err)
	}
	logger := slog.New(slog.DiscardHandler)
	auditSvc := audit.NewService(app, logger)
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatalf("secret.NewService: %v", err)
	}
	svc, err := NewService(ServiceConfig{
		App:             app,
		NetMgr:          netMgr,
		Secrets:         secSvc,
		Audit:           auditSvc,
		Logger:          logger,
		ResolveHostFunc: resolveFn,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	svc.SetFRPServerRefChecker(func(context.Context, string) ([]string, error) { return nil, nil })
	svc.SetOnFRPSConfigApplied(func(context.Context, string) {})
	t.Cleanup(svc.Stop)
	return svc
}

func TestAgentPollReusesSingleTLSConnectionAndIsolatesSecurityIdentity(t *testing.T) {
	ctx := context.Background()
	const (
		pairCode1 = "pair-code-alpha-001"
		token1    = "fake-bearer-token-alpha-001"
		pairCode2 = "pair-code-beta-002"
		token2    = "fake-bearer-token-beta-002"
	)

	srv1 := newFakeLoopbackAgentServer(t, pairCode1, token1)
	srv2 := newFakeLoopbackAgentServer(t, pairCode2, token2)
	netMgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		DNSUpstreams:     []string{"127.0.0.1:1"},
	})
	svc := newWhiteboxAgentService(t, netMgr, nil)

	// 1. 配对失败（错误配对码）绝不能在连接池中留下任何条目。
	if _, err := svc.PairAgent(ctx, "admin", "127.0.0.1", PairInput{
		Name:       "failed-pair-agent",
		URL:        srv1.srv.URL,
		SPKISHA256: srv1.spki,
		PairCode:   "wrong-pair-code",
	}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on bad pair code, got %v", err)
	}
	if got := svc.client.poolSize(); got != 0 {
		t.Fatalf("expected 0 pooled clients after failed pair, got %d", got)
	}

	// 2. 配对成功（无 agent ID 的预落库请求均使用临时连接），配对完成时池中仍应为 0。
	agA, err := svc.PairAgent(ctx, "admin", "127.0.0.1", PairInput{
		Name:       "agent-alpha",
		URL:        srv1.srv.URL,
		SPKISHA256: srv1.spki,
		PairCode:   pairCode1,
	})
	if err != nil {
		t.Fatalf("PairAgent(alpha): %v", err)
	}
	if got := svc.client.poolSize(); got != 0 {
		t.Fatalf("expected 0 pooled clients immediately after PairAgent, got %d", got)
	}

	// 3. 单次 PollAgent（/v1/info + /v1/frps/status）必须在服务端收到 2 次 HTTP 请求且仅建立 1 条 TLS 连接。
	srv1.resetCounters()
	polled, err := svc.PollAgent(ctx, agA.ID)
	if err != nil {
		t.Fatalf("PollAgent(alpha): %v", err)
	}
	if polled.Status != StatusOnline {
		t.Fatalf("expected online status, got %q", polled.Status)
	}
	newConns, reqs := srv1.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("expected 2 HTTP requests during PollAgent, got %d: %+v", len(reqs), reqs)
	}
	if newConns != 1 {
		t.Fatalf("expected exactly 1 TLS connection for PollAgent (info+status), got %d", newConns)
	}
	if reqs[0].Path != agentproto.PathInfo || reqs[1].Path != agentproto.PathFRPSStatus {
		t.Fatalf("unexpected PollAgent paths: %+v", reqs)
	}
	for i, req := range reqs {
		if req.AuthHeader != "Bearer "+token1 {
			t.Fatalf("req[%d] expected Authorization %q, got %q", i, "Bearer "+token1, req.AuthHeader)
		}
	}
	if got := svc.client.poolSizeFor(agA.ID); got != 1 {
		t.Fatalf("expected 1 pooled client for agent A, got %d", got)
	}

	// 4. Token 轮换复用同一连接但绝不缓存旧 Authorization：rotate 用旧 token，confirm 与后续 poll 用新 token。
	srv1.resetCounters()
	if _, err := svc.RotateToken(ctx, "admin", "127.0.0.1", agA.ID); err != nil {
		t.Fatalf("RotateToken(alpha): %v", err)
	}
	if _, err := svc.PollAgent(ctx, agA.ID); err != nil {
		t.Fatalf("PollAgent after rotate: %v", err)
	}
	rotConns, rotReqs := srv1.snapshot()
	if rotConns != 0 {
		t.Fatalf("expected RotateToken + subsequent PollAgent to reuse warm TLS connection (0 new conns), got %d", rotConns)
	}
	if len(rotReqs) != 4 {
		t.Fatalf("expected 4 requests (rotate, confirm, info, status), got %d", len(rotReqs))
	}
	if rotReqs[0].AuthHeader != "Bearer "+token1 ||
		rotReqs[1].AuthHeader != "Bearer "+token1+"-rotated" ||
		rotReqs[2].AuthHeader != "Bearer "+token1+"-rotated" ||
		rotReqs[3].AuthHeader != "Bearer "+token1+"-rotated" {
		t.Fatalf("unexpected Authorization progression across rotation: %+v", rotReqs)
	}

	// 5. SPKI 不匹配绝不能命中已缓存连接，且必须在 TLS 握手阶段即阻断、不进入 HTTP handler，也不污染池。
	srv1.resetCounters()
	if _, err := svc.client.GetInfo(WithAgentID(ctx, agA.ID), srv1.srv.URL, srv2.spki, token1+"-rotated"); !errors.Is(err, agentproto.ErrSPKIMismatch) {
		t.Fatalf("expected ErrSPKIMismatch, got %v", err)
	}
	_, mismatchReqs := srv1.snapshot()
	if len(mismatchReqs) != 0 {
		t.Fatalf("SPKI mismatch must never reach HTTP handler, got %d requests", len(mismatchReqs))
	}
	if got := svc.client.poolSizeFor(agA.ID); got != 1 {
		t.Fatalf("SPKI mismatch must not pollute agent A pool, got %d entries", got)
	}

	// 6. 不同 agent ID 即使指向相同端点与相同 SPKI 也必须完全隔离、不共享连接。
	srv1.resetCounters()
	if _, err := svc.client.GetInfo(WithAgentID(ctx, "agent-other-id"), srv1.srv.URL, srv1.spki, token1+"-rotated"); err != nil {
		t.Fatalf("GetInfo(other agentID): %v", err)
	}
	otherConns, _ := srv1.snapshot()
	if otherConns != 1 {
		t.Fatalf("different agentID must open isolated TLS connection (expected 1 new conn), got %d", otherConns)
	}

	// 7. 不同端点 / 不同 SPKI 同样隔离、不共享连接。
	srv2.resetCounters()
	if _, err := svc.client.GetInfo(WithAgentID(ctx, agA.ID), srv2.srv.URL, srv2.spki, token2); err != nil {
		t.Fatalf("GetInfo(srv2): %v", err)
	}
	srv2Conns, _ := srv2.snapshot()
	if srv2Conns != 1 {
		t.Fatalf("different endpoint/SPKI must establish its own TLS connection, got %d", srv2Conns)
	}

	// 8. 核对池键绝不包含任何 token 或配对码。
	svc.client.poolMu.Lock()
	for k := range svc.client.pool {
		dump := fmt.Sprintf("%+v", k)
		for _, secretStr := range []string{pairCode1, token1, token1 + "-rotated", pairCode2, token2} {
			if strings.Contains(dump, secretStr) {
				svc.client.poolMu.Unlock()
				t.Fatalf("pool key leaked secret %q: %s", secretStr, dump)
			}
		}
	}
	svc.client.poolMu.Unlock()

	// 9. 禁用 agent 立即回收其全部池化连接，重新启用后下一次巡检必须建立新 TLS 连接。
	disabled := false
	if _, err := svc.UpdateAgent(ctx, "admin", "127.0.0.1", agA.ID, UpdateAgentInput{Enabled: &disabled}); err != nil {
		t.Fatalf("UpdateAgent(disable): %v", err)
	}
	if got := svc.client.poolSizeFor(agA.ID); got != 0 {
		t.Fatalf("expected 0 pooled clients for disabled agent A, got %d", got)
	}
	enabled := true
	if _, err := svc.UpdateAgent(ctx, "admin", "127.0.0.1", agA.ID, UpdateAgentInput{Enabled: &enabled}); err != nil {
		t.Fatalf("UpdateAgent(enable): %v", err)
	}
	srv1.resetCounters()
	if _, err := svc.PollAgent(ctx, agA.ID); err != nil {
		t.Fatalf("PollAgent after re-enable: %v", err)
	}
	reEnableConns, reEnableReqs := srv1.snapshot()
	if reEnableConns != 1 || len(reEnableReqs) != 2 {
		t.Fatalf("expected 1 fresh TLS conn & 2 reqs after re-enable, got conns=%d reqs=%d", reEnableConns, len(reEnableReqs))
	}

	// 10. 成功删除 agent 回收并封禁该 agent ID 后续重登记；Stop 清空全部剩余连接池条目。
	if err := svc.DeleteAgent(ctx, "admin", "127.0.0.1", agA.ID, false); err != nil {
		t.Fatalf("DeleteAgent(alpha): %v", err)
	}
	if got := svc.client.poolSizeFor(agA.ID); got != 0 {
		t.Fatalf("expected 0 pooled clients after DeleteAgent, got %d", got)
	}
	if got := svc.client.poolSize(); got == 0 {
		t.Fatalf("expected unrelated agent-other-id entry still in pool before Stop")
	}
	svc.Stop()
	if got := svc.client.poolSize(); got != 0 {
		t.Fatalf("expected 0 pooled clients after Service.Stop, got %d", got)
	}
}

type dynamicEgressSysNet struct {
	mu  sync.RWMutex
	v4  netip.Addr
	v6  netip.Addr
	gw4 netip.Addr
	gw6 netip.Addr
}

func (s *dynamicEgressSysNet) setAddrs(v4, v6 netip.Addr) {
	s.mu.Lock()
	s.v4 = v4
	s.v6 = v6
	s.mu.Unlock()
}

func (s *dynamicEgressSysNet) Links() ([]netx.LinkInfo, error) {
	phys := true
	return []netx.LinkInfo{
		{Index: 2, Name: "eth0", Type: "device", IsUp: true, PhysicalDevice: &phys},
	}, nil
}

func (s *dynamicEgressSysNet) Addrs(_ string) ([]netx.IPAddrInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []netx.IPAddrInfo
	if s.v4.IsValid() {
		out = append(out, netx.IPAddrInfo{
			LinkIndex: 2, LinkName: "eth0", IP: s.v4, PrefixLen: 24, Scope: netx.ScopeGlobal, Permanent: true,
		})
	}
	if s.v6.IsValid() {
		out = append(out, netx.IPAddrInfo{
			LinkIndex: 2, LinkName: "eth0", IP: s.v6, PrefixLen: 64, Scope: netx.ScopeGlobal, Permanent: true,
		})
	}
	return out, nil
}

func (s *dynamicEgressSysNet) Routes(table int, family int) ([]netx.RouteInfo, error) {
	if table != netx.RouteTableMain {
		return nil, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []netx.RouteInfo
	if (family == netx.FamilyAny || family == netx.FamilyV4) && s.v4.IsValid() {
		out = append(out, netx.RouteInfo{
			Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true,
			Gw: s.gw4, Src: s.v4, LinkIndex: 2, LinkName: "eth0", Metric: 100,
		})
	}
	if (family == netx.FamilyAny || family == netx.FamilyV6) && s.v6.IsValid() {
		out = append(out, netx.RouteInfo{
			Table: netx.RouteTableMain, Family: netx.FamilyV6, IsDefault: true,
			Gw: s.gw6, Src: s.v6, LinkIndex: 2, LinkName: "eth0", Metric: 100,
		})
	}
	return out, nil
}

func (s *dynamicEgressSysNet) Rules(int) ([]netx.RuleInfo, error) { return nil, nil }
func (s *dynamicEgressSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{}, errors.New("not used")
}
func (s *dynamicEgressSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return nil, nil }

type inMemoryPipeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	done   chan struct{}
	closed sync.Once
}

func newInMemoryPipeListener(addr string) *inMemoryPipeListener {
	return &inMemoryPipeListener{
		addr:  pipeAddr(addr),
		conns: make(chan net.Conn, 64),
		done:  make(chan struct{}),
	}
}

type pipeAddr string

func (p pipeAddr) Network() string { return "tcp" }
func (p pipeAddr) String() string  { return string(p) }

func (l *inMemoryPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *inMemoryPipeListener) Close() error {
	l.closed.Do(func() { close(l.done) })
	return nil
}

func (l *inMemoryPipeListener) Addr() net.Addr { return l.addr }

func (l *inMemoryPipeListener) dial() (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.conns <- c2:
		return c1, nil
	case <-l.done:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	}
}

type observedDial struct {
	Network    string
	TargetAddr string
	LocalAddr  string
}

func TestAgentTransportPoolNonLoopbackBindingFamilyAndScopeIsolation(t *testing.T) {
	ctx := context.Background()
	cert, spki := generateEphemeralAgentTLSCert(
		t,
		[]string{"vps-dual.example.com"},
		[]net.IP{net.ParseIP("198.51.100.20"), net.ParseIP("2001:db8::20")},
	)

	pipeLn := newInMemoryPipeListener("198.51.100.20:8443")
	var redirectMode atomic.Bool
	var reqCount atomic.Int32
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqCount.Add(1)
			if redirectMode.Load() {
				http.Redirect(w, r, "https://198.51.100.99:8443/redirected", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case agentproto.PathInfo:
				_ = json.NewEncoder(w).Encode(agentproto.InfoResponse{Version: "1.0.0-pipe"})
			case agentproto.PathFRPSStatus:
				_ = json.NewEncoder(w).Encode(agentproto.FRPSStatusResponse{Running: true})
			default:
				http.NotFound(w, r)
			}
		}),
	}
	tlsLn := tls.NewListener(pipeLn, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	})
	go func() { _ = httpSrv.Serve(tlsLn) }()
	t.Cleanup(func() {
		_ = httpSrv.Close()
		_ = pipeLn.Close()
	})

	sys := &dynamicEgressSysNet{
		v4:  netip.MustParseAddr("192.0.2.10"),
		gw4: netip.MustParseAddr("192.0.2.1"),
		v6:  netip.MustParseAddr("2001:db8::10"),
		gw6: netip.MustParseAddr("2001:db8::1"),
	}

	var dialMu sync.Mutex
	var dials []observedDial
	resetDials := func() {
		dialMu.Lock()
		dials = nil
		dialMu.Unlock()
	}
	snapDials := func() []observedDial {
		dialMu.Lock()
		defer dialMu.Unlock()
		return append([]observedDial(nil), dials...)
	}

	netMgr := netx.NewManager(netx.Config{
		Sys:            sys,
		DNSUpstreams:   []string{"203.0.113.53:53"},
		EgressCacheTTL: -1, // 实时观测假 SysNet 源地址变更
		DialFunc: func(_ context.Context, network, addr string, localAddr net.Addr) (net.Conn, error) {
			loc := ""
			if localAddr != nil {
				loc = localAddr.String()
			}
			dialMu.Lock()
			dials = append(dials, observedDial{Network: network, TargetAddr: addr, LocalAddr: loc})
			dialMu.Unlock()
			return pipeLn.dial()
		},
	})

	client := NewClient(netMgr)
	t.Cleanup(client.Close)
	client.SetResolveHostFunc(func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "vps-dual.example.com":
			return []netip.Addr{
				netip.MustParseAddr("198.51.100.20"),
				netip.MustParseAddr("2001:db8::20"),
			}, nil
		case "fakeip.example.com":
			return []netip.Addr{netip.MustParseAddr("198.18.0.55")}, nil
		default:
			return nil, fmt.Errorf("unexpected host %q", host)
		}
	})

	// 1. 非回环 IPv4 端点：同一 agent 连续 info + status 仅拨号 1 次，且精确观测到 tcp4 + 绑定源 192.0.2.10。
	agV4Ctx := WithAgentID(ctx, "ag-nonloop-v4")
	if _, err := client.GetInfo(agV4Ctx, "https://198.51.100.20:8443", spki, "tok-v4"); err != nil {
		t.Fatalf("GetInfo(v4): %v", err)
	}
	if _, err := client.GetFRPSStatus(agV4Ctx, "https://198.51.100.20:8443", spki, "tok-v4"); err != nil {
		t.Fatalf("GetFRPSStatus(v4): %v", err)
	}
	gotDials := snapDials()
	if len(gotDials) != 1 {
		t.Fatalf("expected 1 reused non-loopback IPv4 dial for 2 requests, got %d: %+v", len(gotDials), gotDials)
	}
	if gotDials[0].Network != "tcp4" || gotDials[0].TargetAddr != "198.51.100.20:8443" || gotDials[0].LocalAddr != "192.0.2.10:0" {
		t.Fatalf("unexpected IPv4 dial binding: %+v", gotDials[0])
	}

	// 2. 物理绑定源 IPv4 变更（192.0.2.10 -> 192.0.2.20）：不能命中旧空闲连接，必须按新源地址重新拨号并淘汰旧条目。
	resetDials()
	sys.setAddrs(netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("2001:db8::10"))
	if _, err := client.GetInfo(agV4Ctx, "https://198.51.100.20:8443", spki, "tok-v4"); err != nil {
		t.Fatalf("GetInfo(v4 after source change): %v", err)
	}
	gotDials = snapDials()
	if len(gotDials) != 1 || gotDials[0].LocalAddr != "192.0.2.20:0" {
		t.Fatalf("expected fresh dial bound to new source 192.0.2.20:0, got %+v", gotDials)
	}
	if got := client.poolSizeFor("ag-nonloop-v4"); got != 1 {
		t.Fatalf("expected superseded binding entry to be evicted (pool size 1), got %d", got)
	}

	// 3. 非回环 IPv6 端点：连续两次请求复用 1 条 tcp6 连接且绑定 2001:db8::10。
	resetDials()
	agV6Ctx := WithAgentID(ctx, "ag-nonloop-v6")
	if _, err := client.GetInfo(agV6Ctx, "https://[2001:db8::20]:8443", spki, "tok-v6"); err != nil {
		t.Fatalf("GetInfo(v6): %v", err)
	}
	if _, err := client.GetFRPSStatus(agV6Ctx, "https://[2001:db8::20]:8443", spki, "tok-v6"); err != nil {
		t.Fatalf("GetFRPSStatus(v6): %v", err)
	}
	gotDials = snapDials()
	if len(gotDials) != 1 {
		t.Fatalf("expected 1 reused non-loopback IPv6 dial, got %+v", gotDials)
	}
	if gotDials[0].Network != "tcp6" || gotDials[0].TargetAddr != "[2001:db8::20]:8443" || gotDials[0].LocalAddr != "[2001:db8::10]:0" {
		t.Fatalf("unexpected IPv6 dial binding: %+v", gotDials[0])
	}

	// 4. 目标地址族隔离：同一 agent + 双栈域名在 FamilyV4 与 FamilyV6 之间不串用连接。
	resetDials()
	agDualBase := WithAgentID(ctx, "ag-dual-family")
	if _, err := client.GetInfo(withTargetFamily(agDualBase, netx.FamilyV4), "https://vps-dual.example.com:8443", spki, "tok-dual"); err != nil {
		t.Fatalf("GetInfo(dual FamilyV4): %v", err)
	}
	if _, err := client.GetInfo(withTargetFamily(agDualBase, netx.FamilyV6), "https://vps-dual.example.com:8443", spki, "tok-dual"); err != nil {
		t.Fatalf("GetInfo(dual FamilyV6): %v", err)
	}
	gotDials = snapDials()
	if len(gotDials) != 2 {
		t.Fatalf("expected FamilyV4 and FamilyV6 to dial separately, got %+v", gotDials)
	}
	if gotDials[0].Network != "tcp4" || gotDials[0].LocalAddr != "192.0.2.20:0" ||
		gotDials[1].Network != "tcp6" || gotDials[1].LocalAddr != "[2001:db8::10]:0" {
		t.Fatalf("unexpected dual-stack family dials: %+v", gotDials)
	}

	// 5. DNS 上游变更与替换 resolver 必须使旧池化连接失效并触发新拨号；
	//    而仅刷共享 egress 探测缓存（实际生效绑定源未变）不得打断已有连接复用。
	resetDials()
	netMgr.SetDNSUpstreams([]string{"198.51.100.53:53"})
	if _, err := client.GetInfo(agV4Ctx, "https://198.51.100.20:8443", spki, "tok-v4"); err != nil {
		t.Fatalf("GetInfo after SetDNSUpstreams: %v", err)
	}
	if got := snapDials(); len(got) != 1 {
		t.Fatalf("expected SetDNSUpstreams to invalidate pooled transport (1 dial), got %d", len(got))
	}

	resetDials()
	netMgr.InvalidateEgressCache()
	if _, err := client.GetInfo(agV4Ctx, "https://198.51.100.20:8443", spki, "tok-v4"); err != nil {
		t.Fatalf("GetInfo after InvalidateEgressCache: %v", err)
	}
	if got := snapDials(); len(got) != 0 {
		t.Fatalf("InvalidateEgressCache with unchanged effective source must reuse pooled transport (0 dials), got %d", len(got))
	}

	resetDials()
	client.SetResolveHostFunc(func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "fakeip.example.com" {
			return []netip.Addr{netip.MustParseAddr("198.18.0.55")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("198.51.100.20")}, nil
	})
	if _, err := client.GetInfo(agV4Ctx, "https://198.51.100.20:8443", spki, "tok-v4"); err != nil {
		t.Fatalf("GetInfo after SetResolveHostFunc: %v", err)
	}
	if got := snapDials(); len(got) != 1 {
		t.Fatalf("expected SetResolveHostFunc to invalidate pooled transport (1 dial), got %d", len(got))
	}

	// 6. Fake-IP 过滤仍生效：命中 198.18.0.55 时拨号前即拒绝并返回 ErrDNSFakeIPHijack。
	resetDials()
	if _, err := client.GetInfo(agV4Ctx, "https://fakeip.example.com:8443", spki, "tok-v4"); !errors.Is(err, netx.ErrDNSFakeIPHijack) {
		t.Fatalf("expected ErrDNSFakeIPHijack for fake-ip host, got %v", err)
	}
	if got := snapDials(); len(got) != 0 {
		t.Fatalf("fake-ip host must be rejected before dial, got %+v", got)
	}

	// 7. 禁用重定向仍生效：302 绝不自动跟随到第二目标。
	redirectMode.Store(true)
	beforeReq := reqCount.Load()
	err := client.doJSON(agV4Ctx, http.MethodGet, "https://198.51.100.20:8443", spki, agentproto.PathInfo, "tok-v4", "", nil, nil, 5*time.Second)
	redirectMode.Store(false)
	if err != nil {
		// DisableRedirect returns 302 directly without following; body is HTML redirect notice, respDst=nil succeeds with 1 request.
		t.Fatalf("unexpected error on 302 with DisableRedirect: %v", err)
	}
	if delta := reqCount.Load() - beforeReq; delta != 1 {
		t.Fatalf("expected exactly 1 request with DisableRedirect=true, got %d", delta)
	}
}

func TestAgentTransportPoolPreservesPerOperationDeadlines(t *testing.T) {
	ctx := context.Background()
	const tok = "fake-deadline-token"
	srv := newFakeLoopbackAgentServer(t, "pair-deadline", tok)

	var delayMS atomic.Int64
	srv.mu.Lock()
	srv.onRequestHook = func(w http.ResponseWriter, r *http.Request) bool {
		if d := delayMS.Load(); d > 0 {
			timer := time.NewTimer(time.Duration(d) * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-r.Context().Done():
				// 中止当前响应而不回写隐式 HTTP 200 Content-Length: 0，避免与客户端超时关连接发生竞态。
				panic(http.ErrAbortHandler)
			}
		}
		return false
	}
	srv.mu.Unlock()

	netMgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		DNSUpstreams:     []string{"127.0.0.1:1"},
	})
	client := NewClient(netMgr)
	t.Cleanup(client.Close)
	agCtx := WithAgentID(ctx, "ag-deadline")

	// 1. 短截止时间操作（120ms）先预热连接池。
	var info agentproto.InfoResponse
	if err := client.doJSON(agCtx, http.MethodGet, srv.srv.URL, srv.spki, agentproto.PathInfo, tok, "", nil, &info, 120*time.Millisecond); err != nil {
		t.Fatalf("warmup short-timeout op failed: %v", err)
	}

	// 2. 复用到更长截止时间操作（600ms，服务端延迟 220ms）必须成功，不得被前一次 120ms 截断。
	delayMS.Store(220)
	var st agentproto.FRPSStatusResponse
	if err := client.doJSON(agCtx, http.MethodGet, srv.srv.URL, srv.spki, agentproto.PathFRPSStatus, tok, "", nil, &st, 600*time.Millisecond); err != nil {
		t.Fatalf("longer-timeout op on reused transport failed: %v", err)
	}

	// 3. 在同一复用连接上再次执行短截止时间操作（120ms，服务端延迟 450ms）必须按 120ms 超时，
	// 不得因池化底层 20s ResponseHeaderTimeout 而拖延。
	delayMS.Store(450)
	start := time.Now()
	err := client.doJSON(agCtx, http.MethodGet, srv.srv.URL, srv.spki, agentproto.PathInfo, tok, "", nil, &info, 120*time.Millisecond)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrUnreachable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded wrapped in ErrUnreachable, got %v (elapsed=%v)", err, elapsed)
	}
	if elapsed >= 400*time.Millisecond {
		t.Fatalf("short operation deadline was not honored (elapsed=%v)", elapsed)
	}

	// 4. 不同标准方法（GetInfo 8s / PutFRPSConfig 15s / Probe 20s）复用同一池化传输且仅新建 1 条连接。
	delayMS.Store(0)
	client.DisableAgent("ag-deadline")
	client.EnableAgent("ag-deadline")
	srv.resetCounters()
	if _, err := client.GetInfo(agCtx, srv.srv.URL, srv.spki, tok); err != nil {
		t.Fatalf("GetInfo: %v", err)
	}
	if _, err := client.PutFRPSConfig(agCtx, srv.srv.URL, srv.spki, tok, "1", agentproto.PutFRPSConfigRequest{
		Config: agentproto.DefaultFRPSConfig(),
	}); err != nil {
		t.Fatalf("PutFRPSConfig: %v", err)
	}
	if _, err := client.Probe(agCtx, srv.srv.URL, srv.spki, tok, agentproto.ProbeRequest{}); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	newConns, reqs := srv.snapshot()
	if newConns != 1 || len(reqs) != 3 {
		t.Fatalf("expected 1 TLS connection reused across GetInfo/PutFRPSConfig/Probe, got conns=%d reqs=%d", newConns, len(reqs))
	}
}

func TestAgentDoJSONRejectsEmptySuccessBodyWhenResponseExpected(t *testing.T) {
	ctx := context.Background()
	const tok = "fake-empty-body-token"
	srv := newFakeLoopbackAgentServer(t, "pair-empty-body", tok)
	srv.mu.Lock()
	srv.onRequestHook = func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusOK)
		return true
	}
	srv.mu.Unlock()

	netMgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		DNSUpstreams:     []string{"127.0.0.1:1"},
	})
	client := NewClient(netMgr)
	t.Cleanup(client.Close)
	agCtx := WithAgentID(ctx, "ag-empty-body")

	var info agentproto.InfoResponse
	err := client.doJSON(agCtx, http.MethodGet, srv.srv.URL, srv.spki, agentproto.PathInfo, tok, "", nil, &info, 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "empty response body") {
		t.Fatalf("expected empty response body decode error when respDst!=nil, got %v", err)
	}

	if err := client.doJSON(agCtx, http.MethodGet, srv.srv.URL, srv.spki, agentproto.PathInfo, tok, "", nil, nil, 2*time.Second); err != nil {
		t.Fatalf("expected nil respDst to accept empty 200 body, got %v", err)
	}
}

func TestAgentTransportPoolConcurrencyEvictionDeleteAndBounds(t *testing.T) {
	ctx := context.Background()
	const tok = "fake-race-token"
	srv := newFakeLoopbackAgentServer(t, "pair-race", tok)

	entered := make(chan struct{})
	release := make(chan struct{})
	var blockOnce sync.Once
	srv.mu.Lock()
	srv.onRequestHook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("X-Block-Test") == "1" || r.URL.Path == agentproto.PathFRPSConfig {
			blockOnce.Do(func() {
				close(entered)
				<-release
			})
		}
		return false
	}
	srv.mu.Unlock()

	netMgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		DNSUpstreams:     []string{"127.0.0.1:1"},
	})
	client := NewClient(netMgr)
	t.Cleanup(client.Close)

	// 1. 网络请求必须在锁外执行：ag-blocked 阻塞在服务端时，ag-fast 仍可无阻塞完成。
	errCh := make(chan error, 1)
	go func() {
		_, err := client.GetFRPSConfig(WithAgentID(ctx, "ag-blocked"), srv.srv.URL, srv.spki, tok)
		errCh <- err
	}()

	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight request to reach server")
	}

	if _, err := client.GetInfo(WithAgentID(ctx, "ag-fast"), srv.srv.URL, srv.spki, tok); err != nil {
		t.Fatalf("concurrent request for another agent failed while first was in flight: %v", err)
	}

	// 2. 在途请求完成前删除 ag-blocked：删除完成后放行在途请求，该旧请求绝不能把客户端重新登记进池。
	client.DeleteAgent("ag-blocked")
	close(release)
	if err := <-errCh; err != nil {
		t.Fatalf("in-flight request returned unexpected error: %v", err)
	}
	if got := client.poolSizeFor("ag-blocked"); got != 0 {
		t.Fatalf("in-flight request re-registered deleted agent into pool (entries=%d)", got)
	}

	// 3. 删除之后到达的迟到请求同样不能为已删除 agent 重新登记池化客户端。
	if _, err := client.GetInfo(WithAgentID(ctx, "ag-blocked"), srv.srv.URL, srv.spki, tok); err != nil {
		t.Fatalf("late request after DeleteAgent failed: %v", err)
	}
	if got := client.poolSizeFor("ag-blocked"); got != 0 {
		t.Fatalf("late request after DeleteAgent must not register pooled client (entries=%d)", got)
	}

	// 4. 有界池 LRU 淘汰：容量设为 4，依次访问 8 个不同 agent 后池大小严格不超过 4，最旧 4 个被淘汰。
	bounded := NewClient(netMgr)
	bounded.maxPoolEntries = 4
	t.Cleanup(bounded.Close)
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("ag-lru-%d", i)
		if _, err := bounded.GetInfo(WithAgentID(ctx, id), srv.srv.URL, srv.spki, tok); err != nil {
			t.Fatalf("GetInfo(%s): %v", id, err)
		}
		if sz := bounded.poolSize(); sz > 4 {
			t.Fatalf("bounded pool exceeded cap 4: got %d", sz)
		}
	}
	if sz := bounded.poolSize(); sz != 4 {
		t.Fatalf("expected bounded pool at cap 4, got %d", sz)
	}
	for i := 0; i < 4; i++ {
		if got := bounded.poolSizeFor(fmt.Sprintf("ag-lru-%d", i)); got != 0 {
			t.Fatalf("expected oldest agent ag-lru-%d to be evicted, still has %d entry", i, got)
		}
	}
	for i := 4; i < 8; i++ {
		if got := bounded.poolSizeFor(fmt.Sprintf("ag-lru-%d", i)); got != 1 {
			t.Fatalf("expected newest agent ag-lru-%d to stay pooled, got %d", i, got)
		}
	}

	// 5. Close 之后既有条目清空，后续请求绝不再登记。
	bounded.Close()
	if sz := bounded.poolSize(); sz != 0 {
		t.Fatalf("expected 0 entries after Close, got %d", sz)
	}
	if _, err := bounded.GetInfo(WithAgentID(ctx, "ag-after-close"), srv.srv.URL, srv.spki, tok); err != nil {
		t.Fatalf("ephemeral request after Close failed: %v", err)
	}
	if sz := bounded.poolSize(); sz != 0 {
		t.Fatalf("expected 0 entries after request post-Close, got %d", sz)
	}
}

// TestAgentPoolReusesTLSOnDualStackFallbackAndEgressCacheInvalidation 验证：
//  1. 双栈域名返回 [AAAA, A] 且无 IPv6 源时，首轮回退 IPv4 会触发共享 egress 缓存失效，
//     但后续同 Agent 请求仍复用那条成功的 TLS 连接（总 IPv4 拨号 1 次、总 TLS 连接 1 条，而非 3 次）；
//  2. 双栈域名返回 [AAAA, A] 且 IPv6 有源但拨号失败回退 IPv4 时，后续同 Agent 请求同样复用那条 TLS 连接
//     （允许首轮 1 次失败的 tcp6 候选拨号 + 1 次成功 tcp4 拨号，绝不出现 6 次拨号）；
//  3. 其他模块触发 InvalidateEgressCache 且实际绑定源未变时，已有池化 TLS 连接仍被复用。
func TestAgentPoolReusesTLSOnDualStackFallbackAndEgressCacheInvalidation(t *testing.T) {
	ctx := context.Background()

	runScenario := func(t *testing.T, name string, withV6Source bool, wantV6Fails int) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			srv := newFakeLoopbackAgentServer(t, "pair-ds", "tok-ds")
			srvAddr := srv.srv.Listener.Addr().String()

			var (
				dialMu    sync.Mutex
				v4Dials   int
				v6Dials   int
				rawDialer net.Dialer
			)
			cfg := netx.Config{
				OverrideSourceV4: netip.MustParseAddr("192.0.2.20"),
				DialFunc: func(dCtx context.Context, network, _ string, _ net.Addr) (net.Conn, error) {
					dialMu.Lock()
					if network == "tcp6" {
						v6Dials++
						dialMu.Unlock()
						return nil, errors.New("simulated ipv6 unreachable")
					}
					v4Dials++
					dialMu.Unlock()
					return rawDialer.DialContext(dCtx, "tcp4", srvAddr)
				},
			}
			if withV6Source {
				cfg.OverrideSourceV6 = netip.MustParseAddr("2001:db8::20")
			}

			netMgr := netx.NewManager(cfg)
			client := NewClient(netMgr)
			defer client.Close()
			client.SetResolveHostFunc(func(_ context.Context, _ string) ([]netip.Addr, error) {
				// 刻意将 AAAA 排在 A 前面，强制首轮触发 IPv6 不可用/不可达 -> InvalidateEgressCache -> 回退 IPv4。
				return []netip.Addr{
					netip.MustParseAddr("2001:db8::99"),
					netip.MustParseAddr("198.51.100.99"),
				}, nil
			})

			agCtx := WithAgentID(ctx, "ag-dual-fallback")
			if _, err := client.GetInfo(agCtx, "https://agent-ds.example.com:8443", srv.spki, "tok-ds"); err != nil {
				t.Fatalf("req 1 GetInfo: %v", err)
			}
			if _, err := client.GetFRPSStatus(agCtx, "https://agent-ds.example.com:8443", srv.spki, "tok-ds"); err != nil {
				t.Fatalf("req 2 GetFRPSStatus: %v", err)
			}
			// 模拟其他模块瞬时拨号错误失效共享 egress 探测缓存（实际源 IP 未变）
			netMgr.InvalidateEgressCache()
			if _, err := client.GetInfo(agCtx, "https://agent-ds.example.com:8443", srv.spki, "tok-ds"); err != nil {
				t.Fatalf("req 3 GetInfo after unrelated InvalidateEgressCache: %v", err)
			}

			dialMu.Lock()
			gotV4, gotV6 := v4Dials, v6Dials
			dialMu.Unlock()
			newConns, reqs := srv.snapshot()

			if gotV4 != 1 || gotV6 != wantV6Fails {
				t.Fatalf("unexpected dial counts: v4=%d (want 1), v6=%d (want %d)", gotV4, gotV6, wantV6Fails)
			}
			if newConns != 1 || len(reqs) != 3 {
				t.Fatalf("expected 1 reused TLS conn across 3 requests, got newConns=%d reqs=%d", newConns, len(reqs))
			}
		})
	}

	runScenario(t, "no_v6_source_fallback_to_v4", false, 0)
	runScenario(t, "v6_source_dial_error_fallback_to_v4", true, 1)
}

// TestAgentPoolDisableRaceManualEphemeralAndReenableLifecycle 验证：
//  1. 定时巡检 PollAllAgents 读到 enabled=true 后在等待 agent 锁期间被并发禁用，
//     拿锁复查 enabled=false 后必须直接跳过，既不发请求也不重建常驻池项；
//  2. 允许对已禁用 agent 发起临时手动请求（PollAgent / GetFRPSConfig），但必须走一次性客户端，
//     不得为已禁用 agent 重新登记常驻池项；
//  3. 重新启用后恢复池化复用；删除与停机均清空池项且阻止再登记。
func TestAgentPoolDisableRaceManualEphemeralAndReenableLifecycle(t *testing.T) {
	ctx := context.Background()
	const (
		pairCode = "pair-disable-race-001"
		tok      = "tok-disable-race-0123456789"
	)
	srv := newFakeLoopbackAgentServer(t, pairCode, tok)
	netMgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		DNSUpstreams:     []string{"127.0.0.1:1"},
	})
	svc := newWhiteboxAgentService(t, netMgr, nil)

	ag, err := svc.PairAgent(ctx, "admin1", "192.0.2.1", PairInput{
		Name:       "ag-disable-race",
		URL:        srv.srv.URL,
		SPKISHA256: srv.spki,
		PairCode:   pairCode,
	})
	if err != nil {
		t.Fatalf("PairAgent: %v", err)
	}
	srv.resetCounters()

	// 1. 启用态预热 2 次轮询：共享 1 条 TLS 连接且池中存在 1 项。
	if _, err := svc.PollAgent(ctx, ag.ID); err != nil {
		t.Fatalf("warm poll 1: %v", err)
	}
	if _, err := svc.PollAgent(ctx, ag.ID); err != nil {
		t.Fatalf("warm poll 2: %v", err)
	}
	if got := svc.client.poolSizeFor(ag.ID); got != 1 {
		t.Fatalf("expected 1 pooled entry while enabled, got %d", got)
	}
	if newConns, reqs := srv.snapshot(); newConns != 1 || len(reqs) != 4 {
		t.Fatalf("expected 1 TLS conn for 4 requests while enabled, got conns=%d reqs=%d", newConns, len(reqs))
	}

	// 2. 构造定时巡检与并发禁用的精确竞态屏障：
	//    PollAllAgents 列表阶段看到 enabled=true，停在 lockAgent 之前；期间 UpdateAgent(enabled=false) 完成禁用并清空池。
	srv.resetCounters()
	pollEntered := make(chan struct{})
	releasePoll := make(chan struct{})
	var once sync.Once
	svc.beforeScheduledPollLockHook = func(id string) {
		if id == ag.ID {
			once.Do(func() { close(pollEntered) })
			<-releasePoll
		}
	}

	pollAllDone := make(chan struct{})
	go func() {
		svc.PollAllAgents(ctx)
		close(pollAllDone)
	}()
	<-pollEntered

	disabled := false
	if _, err := svc.UpdateAgent(ctx, "admin1", "192.0.2.1", ag.ID, UpdateAgentInput{Enabled: &disabled}); err != nil {
		close(releasePoll)
		t.Fatalf("UpdateAgent(enabled=false): %v", err)
	}
	if got := svc.client.poolSizeFor(ag.ID); got != 0 {
		close(releasePoll)
		t.Fatalf("expected 0 pooled entries immediately after disable, got %d", got)
	}

	// 放行定时巡检：拿到 agent 锁后复查 enabled=false 必须直接跳过，0 请求、0 池项。
	close(releasePoll)
	<-pollAllDone
	svc.beforeScheduledPollLockHook = nil

	if newConns, reqs := srv.snapshot(); newConns != 0 || len(reqs) != 0 {
		t.Fatalf("scheduled PollAllAgents must not issue requests to agent disabled while waiting for lock: conns=%d reqs=%d", newConns, len(reqs))
	}
	if got := svc.client.poolSizeFor(ag.ID); got != 0 {
		t.Fatalf("scheduled PollAllAgents re-registered pool entry for disabled agent: %d", got)
	}

	// 3. 允许的手动请求访问已禁用 agent：请求可完成，但必须走一次性客户端，绝不重建常驻池项。
	srv.resetCounters()
	if _, err := svc.PollAgent(ctx, ag.ID); err != nil {
		t.Fatalf("manual PollAgent on disabled agent: %v", err)
	}
	if got := svc.client.poolSizeFor(ag.ID); got != 0 {
		t.Fatalf("manual PollAgent on disabled agent must not create pooled client, got %d", got)
	}
	if _, err := svc.ProbeTargets(ctx, ag.ID, nil); err != nil {
		t.Fatalf("manual ProbeTargets on disabled agent: %v", err)
	}
	if got := svc.client.poolSizeFor(ag.ID); got != 0 {
		t.Fatalf("manual ProbeTargets on disabled agent must not create pooled client, got %d", got)
	}
	// 3 次 HTTP 请求（GetInfo + GetFRPSStatus + Probe）均一次性建连（不留常驻连接）。
	if newConns, reqs := srv.snapshot(); newConns != 3 || len(reqs) != 3 {
		t.Fatalf("expected ephemeral one-shot conns (3 conns for 3 reqs) on disabled agent, got conns=%d reqs=%d", newConns, len(reqs))
	}

	// 4. 重新启用后恢复池化复用。
	enabled := true
	if _, err := svc.UpdateAgent(ctx, "admin1", "192.0.2.1", ag.ID, UpdateAgentInput{Enabled: &enabled}); err != nil {
		t.Fatalf("UpdateAgent(enabled=true): %v", err)
	}
	srv.resetCounters()
	if _, err := svc.PollAgent(ctx, ag.ID); err != nil {
		t.Fatalf("poll 1 after re-enable: %v", err)
	}
	if _, err := svc.PollAgent(ctx, ag.ID); err != nil {
		t.Fatalf("poll 2 after re-enable: %v", err)
	}
	if got := svc.client.poolSizeFor(ag.ID); got != 1 {
		t.Fatalf("expected 1 pooled entry after re-enable, got %d", got)
	}
	if newConns, reqs := srv.snapshot(); newConns != 1 || len(reqs) != 4 {
		t.Fatalf("expected 1 reused TLS conn across 4 reqs after re-enable, got conns=%d reqs=%d", newConns, len(reqs))
	}

	// 5. 删除与停机彻底清理池并阻止再登记。
	svc.SetFRPServerRefChecker(func(context.Context, string) ([]string, error) { return nil, nil })
	if err := svc.DeleteAgent(ctx, "admin1", "192.0.2.1", ag.ID, true); err != nil {
		t.Fatalf("DeleteAgent: %v", err)
	}
	if got := svc.client.poolSizeFor(ag.ID); got != 0 {
		t.Fatalf("expected 0 pooled entries after DeleteAgent, got %d", got)
	}
	svc.Stop()
	if got := svc.client.poolSize(); got != 0 {
		t.Fatalf("expected 0 pooled entries after Stop, got %d", got)
	}
}

// TestAgentPoolRepeatedDisableEnableTombstoneAndStaleEpochIsolation 验证：
//  1. 反复 DisableAgent/EnableAgent 同一 ID 超过有界容量后仍保持禁用，再禁用第二个 Agent 时，
//     历史位置绝不会把当前仍有效的禁用标记从集合中误删（不产生 pooled=true）；
//  2. DeleteAgent/RegisterAgent 反复切换同样保持删除集合与顺序链表严格一致；
//  3. 禁用前已开始的在途请求（旧 epoch）即使在 Disable -> Enable 之后才回执，也不得把旧客户端写回连接池；
//  4. 重新启用后的新请求恢复池化复用，Close() 清理全部连接并拒绝再登记。
func TestAgentPoolRepeatedDisableEnableTombstoneAndStaleEpochIsolation(t *testing.T) {
	netMgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("192.0.2.10"),
	})
	client := NewClient(netMgr)
	defer client.Close()

	// 缩小有界集合容量至小值以快速、确定性触发边界，再按默认大值也验证无历史堆积。
	const dummySPKI = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const endpoint = "https://198.51.100.10:8443"
	scope := netMgr.BindingScope()

	// 1. 反复切换 A 超过 maxDeletedAgentTombstones 次后保持禁用，再禁用 B。
	for i := 0; i < maxDeletedAgentTombstones+8; i++ {
		client.DisableAgent("agent-a")
		client.EnableAgent("agent-a")
	}
	client.DisableAgent("agent-a")
	client.DisableAgent("agent-b")

	client.poolMu.Lock()
	disabledOrderLen := client.disabledAgents.order.Len()
	disabledMapLen := len(client.disabledAgents.items)
	client.poolMu.Unlock()
	if disabledOrderLen != 2 || disabledMapLen != 2 {
		t.Fatalf("expected exactly 2 disabled markers without stale duplicates, got order=%d map=%d", disabledOrderLen, disabledMapLen)
	}

	hcA, keyA, stA, epA, pooledA, _, err := client.acquireClientForRequest(WithAgentID(context.Background(), "agent-a"), endpoint, dummySPKI, netx.FamilyAny, scope, defaultAgentHTTPTimeout)
	if err != nil {
		t.Fatalf("acquireClientForRequest(disabled agent-a): %v", err)
	}
	if pooledA {
		t.Fatalf("expected pooled=false for still-disabled agent-a after repeated toggles")
	}
	client.finishClientForRequest(keyA, stA, epA, hcA, false, true)
	if got := client.poolSizeFor("agent-a"); got != 0 {
		t.Fatalf("disabled agent-a must not register pool entry, got %d", got)
	}

	// 2. DeleteAgent / AllowAgent 反复切换同样无历史堆积、不误删有效删除标记。
	for i := 0; i < maxDeletedAgentTombstones+8; i++ {
		client.DeleteAgent("agent-del-a")
		client.AllowAgent("agent-del-a")
	}
	client.DeleteAgent("agent-del-a")
	client.DeleteAgent("agent-del-b")

	client.poolMu.Lock()
	delOrderLen := client.deletedAgents.order.Len()
	delMapLen := len(client.deletedAgents.items)
	client.poolMu.Unlock()
	if delOrderLen != 2 || delMapLen != 2 {
		t.Fatalf("expected exactly 2 deleted markers without stale duplicates, got order=%d map=%d", delOrderLen, delMapLen)
	}
	hcDel, keyDel, stDel, epDel, pooledDel, _, err := client.acquireClientForRequest(WithAgentID(context.Background(), "agent-del-a"), endpoint, dummySPKI, netx.FamilyAny, scope, defaultAgentHTTPTimeout)
	if err != nil {
		t.Fatalf("acquireClientForRequest(deleted agent-del-a): %v", err)
	}
	if pooledDel {
		t.Fatalf("expected pooled=false for still-deleted agent-del-a after repeated toggles")
	}
	client.finishClientForRequest(keyDel, stDel, epDel, hcDel, false, true)

	// 3. 在途旧 epoch 隔离：在 Disable -> Enable 之前已获取的旧回执绝不得写入连接池。
	client.EnableAgent("agent-a")
	hcOld, keyOld, stOld, epOld, pooledOld, _, err := client.acquireClientForRequest(WithAgentID(context.Background(), "agent-a"), endpoint, dummySPKI, netx.FamilyAny, scope, defaultAgentHTTPTimeout)
	if err != nil || !pooledOld {
		t.Fatalf("expected pooled=true for enabled agent-a, pooled=%v err=%v", pooledOld, err)
	}
	// 请求在途期间经历禁用再重新启用。
	client.DisableAgent("agent-a")
	client.EnableAgent("agent-a")
	// 旧回执归还时因 epoch 已变更，绝不得把 hcOld 登记进连接池。
	client.finishClientForRequest(keyOld, stOld, epOld, hcOld, false, true)
	if got := client.poolSizeFor("agent-a"); got != 0 {
		t.Fatalf("stale pre-disable in-flight receipt must not populate pool after re-enable, got %d", got)
	}

	// 4. 重新启用后的新请求可正常入池并在同配置下命中缓存复用。
	hcNew1, keyNew1, stNew1, epNew1, pooledNew1, fromCache1, err := client.acquireClientForRequest(WithAgentID(context.Background(), "agent-a"), endpoint, dummySPKI, netx.FamilyAny, scope, defaultAgentHTTPTimeout)
	if err != nil || !pooledNew1 || fromCache1 {
		t.Fatalf("expected fresh pooled client after re-enable, pooled=%v fromCache=%v err=%v", pooledNew1, fromCache1, err)
	}
	client.finishClientForRequest(keyNew1, stNew1, epNew1, hcNew1, fromCache1, true)
	if got := client.poolSizeFor("agent-a"); got != 1 {
		t.Fatalf("expected 1 pooled client after post-reenable request, got %d", got)
	}
	hcNew2, keyNew2, stNew2, epNew2, pooledNew2, fromCache2, err := client.acquireClientForRequest(WithAgentID(context.Background(), "agent-a"), endpoint, dummySPKI, netx.FamilyAny, scope, defaultAgentHTTPTimeout)
	if err != nil || !pooledNew2 || !fromCache2 || hcNew2 != hcNew1 {
		t.Fatalf("expected cache reuse after re-enable, pooled=%v fromCache=%v same=%v err=%v", pooledNew2, fromCache2, hcNew2 == hcNew1, err)
	}
	client.finishClientForRequest(keyNew2, stNew2, epNew2, hcNew2, fromCache2, true)

	// 5. Close 回收全部池项并阻止后续获取进入连接池。
	client.Close()
	if got := client.poolSize(); got != 0 {
		t.Fatalf("expected empty pool after Close, got %d", got)
	}
	hcClosed, keyClosed, stClosed, epClosed, pooledClosed, _, err := client.acquireClientForRequest(WithAgentID(context.Background(), "agent-a"), endpoint, dummySPKI, netx.FamilyAny, scope, defaultAgentHTTPTimeout)
	if err != nil || pooledClosed {
		t.Fatalf("expected pooled=false after Close, pooled=%v err=%v", pooledClosed, err)
	}
	client.finishClientForRequest(keyClosed, stClosed, epClosed, hcClosed, false, true)
}
