package agent_test

import (
	"bytes"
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
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/agent"
	"github.com/Derrors/ohmynet/internal/agentd"
	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/miekg/dns"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type syncedLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncedLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncedLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fakeOwnerSyncer struct {
	mu      sync.Mutex
	entries map[string][]managedspec.OwnerEntrySpec
}

func newFakeOwnerSyncer() *fakeOwnerSyncer {
	return &fakeOwnerSyncer{entries: make(map[string][]managedspec.OwnerEntrySpec)}
}

func (f *fakeOwnerSyncer) OwnerSync(_ context.Context, _, owner string, entries []managedspec.OwnerEntrySpec) (*managedspec.OwnerSyncResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(entries) == 0 {
		delete(f.entries, owner)
	} else {
		f.entries[owner] = append([]managedspec.OwnerEntrySpec(nil), entries...)
	}
	return &managedspec.OwnerSyncResult{Owner: owner}, nil
}

func (f *fakeOwnerSyncer) ListOwnersByPrefix(_ context.Context, prefix string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for k := range f.entries {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	return out, nil
}

func (f *fakeOwnerSyncer) EntriesFor(owner string) []managedspec.OwnerEntrySpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]managedspec.OwnerEntrySpec(nil), f.entries[owner]...)
}

type failingSecretStore struct {
	inner      *secret.Service
	failCreate atomic.Bool
}

func (f *failingSecretStore) Create(ctx context.Context, actor, ip string, in secret.CreateInput) (*secret.Metadata, error) {
	if f.failCreate.Load() {
		return nil, errors.New("simulated secret store write failure")
	}
	return f.inner.Create(ctx, actor, ip, in)
}

func (f *failingSecretStore) Update(ctx context.Context, actor, ip, id string, in secret.UpdateInput) (*secret.Metadata, error) {
	return f.inner.Update(ctx, actor, ip, id, in)
}

func (f *failingSecretStore) Delete(ctx context.Context, actor, ip, id string) error {
	return f.inner.Delete(ctx, actor, ip, id)
}

func (f *failingSecretStore) Get(ctx context.Context, id string) (*secret.Metadata, error) {
	return f.inner.Get(ctx, id)
}

func (f *failingSecretStore) List(ctx context.Context) ([]secret.Metadata, error) {
	return f.inner.List(ctx)
}

func (f *failingSecretStore) Resolve(ctx context.Context, id string) (string, error) {
	return f.inner.Resolve(ctx, id)
}

type tunnelAgentAdapter struct {
	svc *agent.Service
}

func (a *tunnelAgentAdapter) ResolveLinkedServerConfig(ctx context.Context, agentID string) (*tunnel.AgentLinkedServerSpec, error) {
	cfg, err := a.svc.ResolveLinkedServerConfig(ctx, agentID)
	if err != nil {
		return nil, err
	}
	return &tunnel.AgentLinkedServerSpec{
		AgentID:         cfg.AgentID,
		AgentName:       cfg.AgentName,
		ServerAddr:      cfg.ServerAddr,
		ServerPort:      cfg.ServerPort,
		AuthSecretID:    cfg.AuthSecretID,
		FRPSCACertPEM:   cfg.FRPSCACertPEM,
		FRPSServerName:  cfg.FRPSServerName,
		FRPSCAChangedAt: cfg.FRPSCAChangedAt,
	}, nil
}

func (a *tunnelAgentAdapter) LockAgentLink(agentID string) func() {
	return a.svc.LockAgentLink(agentID)
}

type agentTestEnv struct {
	app         core.App
	rootDir     string
	netMgr      *netx.Manager
	auditSvc    *audit.Service
	secretRaw   *secret.Service
	secretWrap  *failingSecretStore
	snapshotSvc *snapshot.Service
	reconciler  *reconcile.Executor
	ownerSync   *fakeOwnerSyncer
	agentSvc    *agent.Service
	tunnelSvc   *tunnel.Service
	logBuf      *syncedLogBuf
}

func setupAgentTestEnv(t *testing.T, netCfg *netx.Config, resolveFn func(context.Context, string) ([]netip.Addr, error)) *agentTestEnv {
	t.Helper()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	logBuf := &syncedLogBuf{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	var ncfg netx.Config
	if netCfg != nil {
		ncfg = *netCfg
	}
	// 默认锁定本地回环源地址与本地关闭端口 DNS，防止任何未显式注入解析器的用例意外发出真实外网 DNS 请求。
	if !ncfg.OverrideSourceV4.IsValid() {
		ncfg.OverrideSourceV4 = netip.MustParseAddr("127.0.0.1")
	}
	if len(ncfg.DNSUpstreams) == 0 {
		ncfg.DNSUpstreams = []string{"127.0.0.1:1"}
	}
	netMgr := netx.NewManager(ncfg)
	auditSvc := audit.NewService(app, logger)
	secretSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatalf("secret service: %v", err)
	}
	secretWrap := &failingSecretStore{inner: secretSvc}
	snapshotSvc := snapshot.NewServiceWithKey(app, mk)
	reconciler := reconcile.NewExecutor(auditSvc)
	ownerSync := newFakeOwnerSyncer()

	agentSvc, err := agent.NewService(agent.ServiceConfig{
		App:             app,
		NetMgr:          netMgr,
		Secrets:         secretWrap,
		Snapshots:       snapshotSvc,
		Executor:        reconciler,
		MihomoManaged:   ownerSync,
		Audit:           auditSvc,
		Logger:          logger,
		ResolveHostFunc: resolveFn,
	})
	if err != nil {
		t.Fatalf("new agent svc: %v", err)
	}
	if err := reconciler.Register(agentSvc); err != nil {
		t.Fatalf("register agent reconciler: %v", err)
	}

	tunnelSvc, err := tunnel.NewService(tunnel.ServiceConfig{
		App:                 app,
		DataRootDir:         rootDir,
		NetMgr:              netMgr,
		Secrets:             secretSvc,
		Snapshots:           snapshotSvc,
		Reconciler:          reconciler,
		Audit:               auditSvc,
		UserLookup:          func(string) (string, bool, error) { return "", true, nil },
		Logger:              logger,
		ReloadDelay:         30 * time.Millisecond,
		StartupStableWindow: 150 * time.Millisecond,
		ProxyCheckInterval:  50 * time.Millisecond,
		ResolveHostFunc: func(_ context.Context, host string) ([]netip.Addr, error) {
			if ip, err := netip.ParseAddr(host); err == nil {
				return []netip.Addr{ip}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		SelectLocalIPFunc: func(_ netip.Addr) (netip.Addr, error) {
			return netip.MustParseAddr("127.0.0.1"), nil
		},
	})
	if err != nil {
		t.Fatalf("new tunnel svc: %v", err)
	}
	t.Cleanup(tunnelSvc.Stop)

	tunnelSvc.SetAgentProvider(&tunnelAgentAdapter{svc: agentSvc})
	agentSvc.SetFRPServerRefChecker(tunnelSvc.CheckAgentReferences)
	agentSvc.SetOnFRPSConfigApplied(tunnelSvc.OnAgentFRPSConfigApplied)
	secretSvc.RegisterRefCheckerForTest(tunnelSvc.FindSecretReferences)
	secretSvc.RegisterRefCheckerForTest(agentSvc.CheckSecretReferences)

	return &agentTestEnv{
		app:         app,
		rootDir:     rootDir,
		netMgr:      netMgr,
		auditSvc:    auditSvc,
		secretRaw:   secretSvc,
		secretWrap:  secretWrap,
		snapshotSvc: snapshotSvc,
		reconciler:  reconciler,
		ownerSync:   ownerSync,
		agentSvc:    agentSvc,
		tunnelSvc:   tunnelSvc,
		logBuf:      logBuf,
	}
}

var (
	nonEphPortMu     sync.Mutex
	nonEphPortInit   bool
	nonEphPortLo     int
	nonEphPortHi     int
	nonEphPortCursor int
	nonEphPortUsed   = map[int]struct{}{}
)

func initNonEphemeralPortRangeLocked() {
	if nonEphPortInit {
		return
	}
	nonEphPortInit = true
	ephemeralLo := 32768
	if raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 1 {
			if v, pErr := strconv.Atoi(fields[0]); pErr == nil && v >= 20500 {
				ephemeralLo = v
			}
		}
	}
	// 将非临时端口段 [20000, ephemeralLo-1] 的前半段分配给 internal/agent，
	// 与 internal/core/server 测试使用的后半段严格不相交，消除跨包并发测试的端口碰撞窗口。
	fullHi := ephemeralLo - 1
	if fullHi <= 20000+200 {
		fullHi = 32000
	}
	nonEphPortLo = 20000
	nonEphPortHi = nonEphPortLo + (fullHi-nonEphPortLo)/2
	span := nonEphPortHi - nonEphPortLo + 1
	var b [2]byte
	_, _ = rand.Read(b[:])
	offset := int(uint16(b[0])<<8|uint16(b[1])) % span
	nonEphPortCursor = nonEphPortLo + offset
}

type heldLoopbackPort struct {
	Port int
	ln   net.Listener
	once sync.Once
}

func (h *heldLoopbackPort) Release() {
	if h == nil {
		return
	}
	h.once.Do(func() {
		if h.ln != nil {
			_ = h.ln.Close()
		}
	})
}

// reserveHeldLoopbackPorts 在内核临时端口段（ip_local_port_range）之外分配 n 个互异空闲回环端口并持续持有监听，
// 直到调用方在绑定前显式 Release()；即使释放后或重用期间也不会被并发 `:0` 监听或客户端临时源端口抢占。
func reserveHeldLoopbackPorts(t *testing.T, n int) []*heldLoopbackPort {
	t.Helper()
	nonEphPortMu.Lock()
	defer nonEphPortMu.Unlock()
	initNonEphemeralPortRangeLocked()

	span := nonEphPortHi - nonEphPortLo + 1
	held := make([]*heldLoopbackPort, 0, n)
	for len(held) < n {
		var found *heldLoopbackPort
		for tried := 0; tried < span; tried++ {
			cand := nonEphPortCursor
			nonEphPortCursor++
			if nonEphPortCursor > nonEphPortHi {
				nonEphPortCursor = nonEphPortLo
			}
			if _, used := nonEphPortUsed[cand]; used {
				continue
			}
			ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cand))
			if err != nil {
				continue
			}
			nonEphPortUsed[cand] = struct{}{}
			hp := &heldLoopbackPort{Port: cand, ln: ln}
			t.Cleanup(hp.Release)
			found = hp
			break
		}
		if found == nil {
			for _, hp := range held {
				hp.Release()
			}
			t.Fatalf("exhausted non-ephemeral loopback port range [%d,%d]", nonEphPortLo, nonEphPortHi)
		}
		held = append(held, found)
	}
	return held
}

func reserveFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	return reserveDistinctLoopbackPorts(t, 1)[0]
}

// reserveDistinctLoopbackPorts 在内核临时端口段之外分配 n 个互异空闲回环端口后再统一释放，
// 避免并发测试中的 `:0` 监听或客户端临时源端口在 TOCTOU 窗口内抢占导致 bind: address already in use。
func reserveDistinctLoopbackPorts(t *testing.T, n int) []int {
	t.Helper()
	held := reserveHeldLoopbackPorts(t, n)
	ports := make([]int, len(held))
	for i, hp := range held {
		ports[i] = hp.Port
		hp.Release()
	}
	return ports
}

type testAgentD struct {
	*agentd.Server
	store           *agentd.StateStore
	frps            *agentd.FRPSManager
	initialPairCode string
}

func (a *testAgentD) InitialPairCode() string   { return a.initialPairCode }
func (a *testAgentD) Store() *agentd.StateStore { return a.store }
func (a *testAgentD) FRPS() *agentd.FRPSManager { return a.frps }

func startLocalAgentD(t *testing.T, dataDir string, listenAddr string, nowFn func() time.Time, allowPrivate bool) *testAgentD {
	t.Helper()
	if dataDir == "" {
		dataDir = t.TempDir()
	}
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store, initialCode, err := agentd.OpenStateStore(dataDir, nowFn)
	if err != nil {
		t.Fatalf("agentd.OpenStateStore: %v", err)
	}
	if initialCode != "" {
		agentd.RegisterLogScrubSecret(initialCode)
	}
	frpsMgr := agentd.NewFRPSManager(store, "127.0.0.1", logger)
	srv, err := agentd.NewServer(agentd.ServerConfig{
		DataDir:             dataDir,
		ListenAddr:          listenAddr,
		FRPSBindAddr:        "127.0.0.1",
		Version:             "test-v1",
		AllowPrivateTargets: allowPrivate,
		Now:                 nowFn,
		Logger:              logger,
		OwnIPsFn:            func() []netip.Addr { return nil },
		HasFamilyFn:         func(ipv6 bool) bool { return !ipv6 },
		Store:               store,
		FRPS:                frpsMgr,
	})
	if err != nil {
		t.Fatalf("agentd.NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("agentd.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Close(ctx)
	})
	return &testAgentD{
		Server:          srv,
		store:           store,
		frps:            frpsMgr,
		initialPairCode: initialCode,
	}
}

func generateSelfSignedTLS(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "impostor"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

// TestPairWrongSPKISendsZeroRequests 验证 §7 #1：
// 配对时若 SPKI 指纹不匹配，TLS 握手阶段即被中止，agent 侧收到 0 条 HTTP 请求，配对码绝不会被发出。
func TestPairWrongSPKISendsZeroRequests(t *testing.T) {
	env := setupAgentTestEnv(t, nil, nil)

	var reqCount atomic.Int64
	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	tlsSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{generateSelfSignedTLS(t)},
	}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	wrongSPKI := "sha256:" + strings.Repeat("aa", 32)
	_, err := env.agentSvc.PairAgent(context.Background(), "admin", "127.0.0.1", agent.PairInput{
		Name:       "impostor-vps",
		URL:        tlsSrv.URL,
		SPKISHA256: wrongSPKI,
		PairCode:   "NEVER-SEND-THIS-PAIR-CODE",
	})
	if !errors.Is(err, agentproto.ErrSPKIMismatch) {
		t.Fatalf("expected ErrSPKIMismatch, got %v", err)
	}
	if reqCount.Load() != 0 {
		t.Fatalf("SECURITY VIOLATION: wrong SPKI still sent %d HTTP requests!", reqCount.Load())
	}
}

// TestStatusSeparationAndAuditOnSecurityErrors 验证 §5.3：
// 严格区分 online / offline / fingerprint_mismatch / auth_failed，并在指纹不符与认证失败时写审计日志。
func TestStatusSeparationAndAuditOnSecurityErrors(t *testing.T) {
	ctx := context.Background()
	env := setupAgentTestEnv(t, nil, nil)

	agentDir := t.TempDir()
	port := reserveFreeLoopbackPort(t)
	listenAddr := fmt.Sprintf("127.0.0.1:%d", port)
	agSrv := startLocalAgentD(t, agentDir, listenAddr, nil, false)

	dto, err := env.agentSvc.PairAgent(ctx, "admin", "127.0.0.1", agent.PairInput{
		Name:       "status-vps",
		URL:        "https://" + listenAddr,
		SPKISHA256: agSrv.SPKIFingerprint(),
		PairCode:   agSrv.InitialPairCode(),
	})
	if err != nil {
		t.Fatalf("PairAgent: %v", err)
	}
	if dto.Status != agent.StatusOnline {
		t.Fatalf("expected online after pair, got %s", dto.Status)
	}

	// 1. 停止 agent -> Poll 应置为 offline
	stopCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_ = agSrv.Close(stopCtx)
	cancel()

	dtoOffline, pollErr := env.agentSvc.PollAgent(ctx, dto.ID)
	if pollErr == nil {
		t.Fatalf("expected error polling stopped agent")
	}
	if dtoOffline.Status != agent.StatusOffline {
		t.Fatalf("expected status=offline, got %s", dtoOffline.Status)
	}

	// 2. 同端口换成不同证书的 TLS 服务 -> Poll 应置为 fingerprint_mismatch 并写审计
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		t.Fatalf("listen impostor on %s: %v", listenAddr, err)
	}
	impostorSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("impostor received HTTP request despite SPKI pinning")
		}),
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{generateSelfSignedTLS(t)},
	})
	go func() { _ = impostorSrv.Serve(tlsLn) }()

	dtoFP, fpErr := env.agentSvc.PollAgent(ctx, dto.ID)
	_ = impostorSrv.Close()
	if !errors.Is(fpErr, agentproto.ErrSPKIMismatch) {
		t.Fatalf("expected ErrSPKIMismatch, got %v", fpErr)
	}
	if dtoFP.Status != agent.StatusFingerprintMismatch {
		t.Fatalf("expected status=fingerprint_mismatch, got %s", dtoFP.Status)
	}

	// 3. 重启原 agent 但先在 agent 侧吊销该 token -> Poll 应置为 auth_failed 并写审计
	agSrv2 := startLocalAgentD(t, agentDir, listenAddr, nil, false)
	tokPlain, err := env.secretRaw.Resolve(secret.WithCaller(ctx, agent.ModuleName), dto.TokenSecretID)
	if err != nil {
		t.Fatalf("resolve agent token: %v", err)
	}
	clientID, err := agSrv2.Store().AuthenticateActive(tokPlain)
	if err != nil {
		t.Fatalf("authenticate active: %v", err)
	}
	if err := agSrv2.Store().RevokeClient(clientID); err != nil {
		t.Fatalf("revoke client: %v", err)
	}

	dtoAuth, authErr := env.agentSvc.PollAgent(ctx, dto.ID)
	if !errors.Is(authErr, agent.ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed, got %v", authErr)
	}
	if dtoAuth.Status != agent.StatusAuthFailed {
		t.Fatalf("expected status=auth_failed, got %s", dtoAuth.Status)
	}

	// 确认审计日志包含两条安全事件
	logs, err := env.app.FindAllRecords(collections.CollectionAuditLogs)
	if err != nil {
		t.Fatal(err)
	}
	seenFP, seenAuth := false, false
	for _, r := range logs {
		switch r.GetString("action") {
		case "agent.status.fingerprint_mismatch":
			seenFP = true
		case "agent.status.auth_failed":
			seenAuth = true
		}
	}
	if !seenFP || !seenAuth {
		t.Fatalf("expected audit events for fingerprint_mismatch (%v) and auth_failed (%v)", seenFP, seenAuth)
	}
}

// TestFakeIPRejectionInAgentDNSAndClient 验证 §7 #9 与 C5：
// 1. RefreshAgentDNS 遇到 fake-ip（198.18.0.55）直接拒绝且不写 TUN 排除条目；
// 2. PairAgent 通过 netx 解析域名命中 fake-ip 时直接拦截，绝不拨号。
func TestFakeIPRejectionInAgentDNSAndClient(t *testing.T) {
	ctx := context.Background()

	// 起一个本地假 DNS 服务器，把 fake-agent.example.test 解析到 198.18.0.55（mihomo fake-ip 网段）
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := pc.LocalAddr().String()
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			if q.Qtype == dns.TypeA {
				rr, _ := dns.NewRR(fmt.Sprintf("%s 60 IN A 198.18.0.55", q.Name))
				m.Answer = append(m.Answer, rr)
			}
		}
		_ = w.WriteMsg(m)
	})
	dnsSrv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = dnsSrv.ActivateAndServe() }()
	t.Cleanup(func() { _ = dnsSrv.Shutdown() })

	env := setupAgentTestEnv(t, &netx.Config{
		DNSUpstreams:     []string{dnsAddr},
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
	}, func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.0.55")}, nil
	})

	// 1. netx 客户端侧对域名解析出 fake-ip 必须拒绝
	_, err = env.agentSvc.PairAgent(ctx, "admin", "127.0.0.1", agent.PairInput{
		Name:       "fakeip-vps",
		URL:        "https://fake-agent.example.test:9443",
		SPKISHA256: "sha256:" + strings.Repeat("11", 32),
		PairCode:   "FAKE-PAIR-CODE",
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "fake-ip") {
		t.Fatalf("expected fake-ip hijack rejection from netx client, got: %v", err)
	}

	// 2. RefreshAgentDNS 遇到 fake-ip 拒绝且不写入任何 TUN 排除条目
	agSrv := startLocalAgentD(t, "", "", nil, false)
	dto, err := env.agentSvc.PairAgent(ctx, "admin", "127.0.0.1", agent.PairInput{
		Name:       "real-vps-fake-dns",
		URL:        "https://" + agSrv.Addr(),
		SPKISHA256: agSrv.SPKIFingerprint(),
		PairCode:   agSrv.InitialPairCode(),
	})
	if err != nil {
		t.Fatalf("PairAgent: %v", err)
	}
	if rErr := env.agentSvc.RefreshAgentDNS(ctx, dto.ID); !errors.Is(rErr, netx.ErrDNSFakeIPHijack) {
		t.Fatalf("expected ErrDNSFakeIPHijack from RefreshAgentDNS, got: %v", rErr)
	}
	if entries := env.ownerSync.EntriesFor("agent:" + dto.ID); len(entries) != 0 {
		t.Fatalf("expected 0 TUN exclude entries after fake-ip rejection, got %+v", entries)
	}
}

// TestTokenRotationTwoPhaseAndFailureRecovery 验证 §7 #3 与 Q4 #3 全部换发路径：
// (a) 正常换发 -> 旧 token 失效、新 token 正常、旧密钥删除；
// (b) 写密钥库失败 -> 旧 token 完好无损；
// (c) confirm 失败（pending 保留）-> 下次访问自动重试 confirm 并完成切换；
// (d) pending 超时（>10 分钟）-> agent 返回 invalid_pending_token，ohmynet 丢弃 pending 回退到旧 token；
// (e) confirm 已在 agent 提交但本地仍保留 pending -> 下次访问通过幂等 confirm 顺利恢复。
func TestTokenRotationTwoPhaseAndFailureRecovery(t *testing.T) {
	ctx := context.Background()
	env := setupAgentTestEnv(t, nil, nil)

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advanceTime := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	agSrv := startLocalAgentD(t, "", "", nowFn, false)
	dto, err := env.agentSvc.PairAgent(ctx, "admin", "127.0.0.1", agent.PairInput{
		Name:       "rot-vps",
		URL:        "https://" + agSrv.Addr(),
		SPKISHA256: agSrv.SPKIFingerprint(),
		PairCode:   agSrv.InitialPairCode(),
	})
	if err != nil {
		t.Fatalf("PairAgent: %v", err)
	}
	oldSecID := dto.TokenSecretID
	oldToken, err := env.secretRaw.Resolve(secret.WithCaller(ctx, agent.ModuleName), oldSecID)
	if err != nil {
		t.Fatal(err)
	}

	// (a) 正常两阶段换发
	dto2, err := env.agentSvc.RotateToken(ctx, "admin", "127.0.0.1", dto.ID)
	if err != nil {
		t.Fatalf("RotateToken happy path: %v", err)
	}
	if dto2.TokenSecretID == oldSecID || dto2.HasPendingToken {
		t.Fatalf("expected token secret rotated and pending cleared, got %+v", dto2)
	}
	if _, authErr := agSrv.Store().AuthenticateActive(oldToken); authErr == nil {
		t.Fatalf("expected old token to be immediately invalidated after confirm")
	}
	if _, getErr := env.secretRaw.Get(ctx, oldSecID); !errors.Is(getErr, secret.ErrNotFound) {
		t.Fatalf("expected superseded secret deleted, got %v", getErr)
	}

	// (b) 模拟写密钥库失败：旧 token 完好无损
	env.secretWrap.failCreate.Store(true)
	if _, err := env.agentSvc.RotateToken(ctx, "admin", "127.0.0.1", dto.ID); err == nil {
		t.Fatalf("expected RotateToken to fail when secret store Create fails")
	}
	env.secretWrap.failCreate.Store(false)
	if polled, err := env.agentSvc.PollAgent(ctx, dto.ID); err != nil || polled.Status != agent.StatusOnline {
		t.Fatalf("expected old token to still work after secret Create failure, err=%v dto=%+v", err, polled)
	}

	// (c) 模拟 confirm 网络失败后恢复：手动在 agent 侧 rotate 并在 ohmynet 写 pending_token（模拟 confirm 掉线），下次 Poll 自动完成 confirm
	activeTok2, err := env.secretRaw.Resolve(secret.WithCaller(ctx, agent.ModuleName), dto2.TokenSecretID)
	if err != nil {
		t.Fatal(err)
	}
	cid, err := agSrv.Store().AuthenticateActive(activeTok2)
	if err != nil {
		t.Fatal(err)
	}
	pendingTok3, _, err := agSrv.Store().RotateToken(cid)
	if err != nil {
		t.Fatal(err)
	}
	pendingMeta3, err := env.secretRaw.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "pending-tok-3",
		Kind:  secret.KindAgent,
		Value: pendingTok3,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := env.app.FindRecordById(collections.CollectionAgents, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec.Set("pending_token", pendingMeta3.ID)
	if err := env.app.Save(rec); err != nil {
		t.Fatal(err)
	}

	polled3, err := env.agentSvc.PollAgent(ctx, dto.ID)
	if err != nil {
		t.Fatalf("PollAgent auto-recovery from pending_token failed: %v", err)
	}
	if polled3.TokenSecretID != pendingMeta3.ID || polled3.HasPendingToken {
		t.Fatalf("expected pending_token promoted on recovery, got token=%s pending=%v", polled3.TokenSecretID, polled3.HasPendingToken)
	}
	if _, authErr := agSrv.Store().AuthenticateActive(activeTok2); authErr == nil {
		t.Fatalf("expected previous token invalidated after auto-recovered confirm")
	}

	// (d) 模拟 pending_token 超时（>10 分钟）：agent 拒绝 pending，ohmynet 自动丢弃 pending 并继续用旧 token
	pendingTok4, _, err := agSrv.Store().RotateToken(cid)
	if err != nil {
		t.Fatal(err)
	}
	pendingMeta4, err := env.secretRaw.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "pending-tok-4-expired",
		Kind:  secret.KindAgent,
		Value: pendingTok4,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, _ = env.app.FindRecordById(collections.CollectionAgents, dto.ID)
	rec.Set("pending_token", pendingMeta4.ID)
	_ = env.app.Save(rec)

	advanceTime(11 * time.Minute) // 超过 10 分钟 TTL
	polled4, err := env.agentSvc.PollAgent(ctx, dto.ID)
	if err != nil {
		t.Fatalf("PollAgent fallback after expired pending_token failed: %v", err)
	}
	if polled4.TokenSecretID != pendingMeta3.ID || polled4.HasPendingToken {
		t.Fatalf("expected expired pending discarded and old token retained, got token=%s pending=%v", polled4.TokenSecretID, polled4.HasPendingToken)
	}
	if _, getErr := env.secretRaw.Get(ctx, pendingMeta4.ID); !errors.Is(getErr, secret.ErrNotFound) {
		t.Fatalf("expected expired pending secret deleted, got %v", getErr)
	}

	// (e) 模拟 confirm 已在 agent 侧提交但响应丢包：agent 已切到 tok5，ohmynet 仍把 tok5 存在 pending_token，下次 Poll 幂等恢复
	pendingTok5, _, err := agSrv.Store().RotateToken(cid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agSrv.Store().ConfirmToken(pendingTok5); err != nil {
		t.Fatalf("simulate server-side confirm commit: %v", err)
	}
	pendingMeta5, err := env.secretRaw.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "pending-tok-5-idempotent",
		Kind:  secret.KindAgent,
		Value: pendingTok5,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, _ = env.app.FindRecordById(collections.CollectionAgents, dto.ID)
	rec.Set("pending_token", pendingMeta5.ID)
	_ = env.app.Save(rec)

	polled5, err := env.agentSvc.PollAgent(ctx, dto.ID)
	if err != nil {
		t.Fatalf("PollAgent idempotent confirm recovery failed: %v", err)
	}
	if polled5.TokenSecretID != pendingMeta5.ID || polled5.HasPendingToken {
		t.Fatalf("expected idempotent pending promoted, got token=%s pending=%v", polled5.TokenSecretID, polled5.HasPendingToken)
	}
}

// TestDeleteAgentConflictAndUnpairFlow 验证 Q4 #1 与 §3 #6：
// 仍有 frp_server 关联时即使 force=true 也必须返回 InUseError(409)；解除关联后正常解绑会吊销远端 token 并清理密钥/快照/TUN 排除；
// agent 离线时普通删除失败，force=true 允许删除。
func TestDeleteAgentConflictAndUnpairFlow(t *testing.T) {
	ctx := context.Background()
	env := setupAgentTestEnv(t, nil, func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.20")}, nil
	})

	agSrv := startLocalAgentD(t, "", "", nil, false)
	dto, err := env.agentSvc.PairAgent(ctx, "admin", "127.0.0.1", agent.PairInput{
		Name:       "unpair-vps",
		URL:        "https://" + agSrv.Addr(),
		SPKISHA256: agSrv.SPKIFingerprint(),
		PairCode:   agSrv.InitialPairCode(),
	})
	if err != nil {
		t.Fatalf("PairAgent: %v", err)
	}
	if len(env.ownerSync.EntriesFor("agent:"+dto.ID)) != 1 {
		t.Fatalf("expected TUN exclude entry created on pair, got %+v", env.ownerSync.EntriesFor("agent:"+dto.ID))
	}

	// 保存并 Apply frps 配置，然后关联 frp_server
	frpSec, err := env.secretRaw.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "unpair-frp-tok",
		Kind:  secret.KindFRP,
		Value: "frp-secret-for-unpair-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	frpsPort := reserveFreeLoopbackPort(t)
	if _, err := env.agentSvc.SaveDesiredFRPSConfig(ctx, "admin", "127.0.0.1", dto.ID, agent.DesiredFRPSConfigInput{
		Config:            agentproto.FRPSConfig{BindPort: frpsPort, LogLevel: "info"},
		AuthTokenSecretID: frpSec.ID,
	}); err != nil {
		t.Fatal(err)
	}
	prev, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "127.0.0.1", dto.ID, prev.PlanID); err != nil {
		t.Fatal(err)
	}

	disabled := false
	frpSvr, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:      "linked-srv",
		AgentID:   dto.ID,
		Enabled:   &disabled,
		AutoStart: &disabled,
	})
	if err != nil {
		t.Fatalf("CreateServer linked to agent: %v", err)
	}

	// Q4 #1：即使 force=true 也必须返回 409 InUseError
	for _, force := range []bool{false, true} {
		delErr := env.agentSvc.DeleteAgent(ctx, "admin", "127.0.0.1", dto.ID, force)
		var inUse *agent.InUseError
		if !errors.As(delErr, &inUse) || len(inUse.References) == 0 {
			t.Fatalf("Q4 #1: expected InUseError for force=%v while frp_server linked, got %v", force, delErr)
		}
	}

	// 先删除关联 frp_server，再正常解绑
	if err := env.tunnelSvc.DeleteServer(ctx, "admin", "127.0.0.1", frpSvr.ID); err != nil {
		t.Fatal(err)
	}
	tokPlain, _ := env.secretRaw.Resolve(secret.WithCaller(ctx, agent.ModuleName), dto.TokenSecretID)
	if err := env.agentSvc.DeleteAgent(ctx, "admin", "127.0.0.1", dto.ID, false); err != nil {
		t.Fatalf("DeleteAgent after unlink: %v", err)
	}
	if _, authErr := agSrv.Store().AuthenticateActive(tokPlain); authErr == nil {
		t.Fatalf("expected remote token revoked on agent after unpair")
	}
	if _, getErr := env.secretRaw.Get(ctx, dto.TokenSecretID); !errors.Is(getErr, secret.ErrNotFound) {
		t.Fatalf("expected agent token secret cleaned up, got %v", getErr)
	}
	if len(env.ownerSync.EntriesFor("agent:"+dto.ID)) != 0 {
		t.Fatalf("expected TUN exclude cleaned up on delete")
	}

	// 离线 agent：force=false 拒绝，force=true 成功
	agSrvOffline := startLocalAgentD(t, "", "", nil, false)
	dtoOff, err := env.agentSvc.PairAgent(ctx, "admin", "127.0.0.1", agent.PairInput{
		Name:       "offline-vps",
		URL:        "https://" + agSrvOffline.Addr(),
		SPKISHA256: agSrvOffline.SPKIFingerprint(),
		PairCode:   agSrvOffline.InitialPairCode(),
	})
	if err != nil {
		t.Fatal(err)
	}
	stopCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_ = agSrvOffline.Close(stopCtx)
	cancel()

	if err := env.agentSvc.DeleteAgent(ctx, "admin", "127.0.0.1", dtoOff.ID, false); !errors.Is(err, agent.ErrUnreachable) {
		t.Fatalf("expected ErrUnreachable on non-force delete of offline agent, got %v", err)
	}
	if err := env.agentSvc.DeleteAgent(ctx, "admin", "127.0.0.1", dtoOff.ID, true); err != nil {
		t.Fatalf("expected force delete of offline agent to succeed, got %v", err)
	}
}

// TestCredentialSentinelZeroLeak 验证 §7 #4 与 C3：
// 配对码、agent bearer token、frps auth token 哨兵绝不出现在审计日志、API DTO、Plan 预览、快照元数据或日志中。
func TestCredentialSentinelZeroLeak(t *testing.T) {
	ctx := context.Background()
	env := setupAgentTestEnv(t, nil, nil)

	agSrv := startLocalAgentD(t, "", "", nil, false)
	pairSentinel := agSrv.InitialPairCode()
	frpsSentinel := "FRPS-SENTINEL-DO-NOT-LEAK-987654321"

	dto, err := env.agentSvc.PairAgent(ctx, "admin", "127.0.0.1", agent.PairInput{
		Name:       "sentinel-vps",
		URL:        "https://" + agSrv.Addr(),
		SPKISHA256: agSrv.SPKIFingerprint(),
		PairCode:   pairSentinel,
	})
	if err != nil {
		t.Fatal(err)
	}
	agentTokSentinel, err := env.secretRaw.Resolve(secret.WithCaller(ctx, agent.ModuleName), dto.TokenSecretID)
	if err != nil {
		t.Fatal(err)
	}

	frpSec, err := env.secretRaw.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "sentinel-frp-tok",
		Kind:  secret.KindFRP,
		Value: frpsSentinel,
	})
	if err != nil {
		t.Fatal(err)
	}
	port := reserveFreeLoopbackPort(t)
	desiredDTO, err := env.agentSvc.SaveDesiredFRPSConfig(ctx, "admin", "127.0.0.1", dto.ID, agent.DesiredFRPSConfigInput{
		Config:            agentproto.FRPSConfig{BindPort: port, LogLevel: "info"},
		AuthTokenSecretID: frpSec.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	preview, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	applyRes, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "127.0.0.1", dto.ID, preview.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	snaps, err := env.agentSvc.ListFRPSSnapshots(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	agentAfter, err := env.agentSvc.GetAgent(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	auditRecs, err := env.app.FindAllRecords(collections.CollectionAuditLogs)
	if err != nil {
		t.Fatal(err)
	}

	var corpus strings.Builder
	for _, v := range []any{dto, desiredDTO, preview, applyRes, snaps, agentAfter} {
		b, _ := json.Marshal(v)
		corpus.Write(b)
		corpus.WriteByte('\n')
	}
	for _, r := range auditRecs {
		corpus.WriteString(r.GetString("action"))
		corpus.WriteString(r.GetString("detail"))
		corpus.WriteByte('\n')
	}
	corpus.WriteString(env.logBuf.String())

	allText := corpus.String()
	for label, s := range map[string]string{
		"pair_code":   pairSentinel,
		"agent_token": agentTokSentinel,
		"frps_token":  frpsSentinel,
	} {
		if s == "" {
			t.Fatalf("empty sentinel for %s", label)
		}
		if strings.Contains(allText, s) {
			t.Fatalf("SECURITY VIOLATION: %s sentinel leaked into API/audit/plan/snapshot/logs!", label)
		}
	}
}

// TestFRPSApplyFailureDoesNotAlterLinkedServerAndIfMatchConflict 验证 §7 #8：
// 1. Apply 失败时，关联 frp_server 的派生端口与 token 绝不提前切换；
// 2. If-Match 并发版本冲突时拒绝陈旧计划。
func TestFRPSApplyFailureDoesNotAlterLinkedServerAndIfMatchConflict(t *testing.T) {
	ctx := context.Background()
	env := setupAgentTestEnv(t, nil, nil)

	agentDir := t.TempDir()
	apiPort := reserveFreeLoopbackPort(t)
	apiAddr := fmt.Sprintf("127.0.0.1:%d", apiPort)
	agSrv := startLocalAgentD(t, agentDir, apiAddr, nil, false)

	dto, err := env.agentSvc.PairAgent(ctx, "admin", "127.0.0.1", agent.PairInput{
		Name:       "apply-guard-vps",
		URL:        "https://" + apiAddr,
		SPKISHA256: agSrv.SPKIFingerprint(),
		PairCode:   agSrv.InitialPairCode(),
	})
	if err != nil {
		t.Fatal(err)
	}

	sec1, err := env.secretRaw.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{Name: "tok-v1", Kind: secret.KindFRP, Value: "token-version-one"})
	if err != nil {
		t.Fatal(err)
	}
	sec2, err := env.secretRaw.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{Name: "tok-v2", Kind: secret.KindFRP, Value: "token-version-two"})
	if err != nil {
		t.Fatal(err)
	}

	ports := reserveDistinctLoopbackPorts(t, 2)
	port1, port2 := ports[0], ports[1]
	if _, err := env.agentSvc.SaveDesiredFRPSConfig(ctx, "admin", "127.0.0.1", dto.ID, agent.DesiredFRPSConfigInput{
		Config:            agentproto.FRPSConfig{BindPort: port1, LogLevel: "info"},
		AuthTokenSecretID: sec1.ID,
	}); err != nil {
		t.Fatal(err)
	}
	p1, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "127.0.0.1", dto.ID, p1.PlanID); err != nil {
		t.Fatalf("Apply v1: %v", err)
	}

	disabled := false
	srvDTO, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:      "guard-linked-srv",
		AgentID:   dto.ID,
		Enabled:   &disabled,
		AutoStart: &disabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	if srvDTO.ServerPort != port1 || srvDTO.AuthSecret != sec1.ID {
		t.Fatalf("expected linked server on port %d sec %s, got %+v", port1, sec1.ID, srvDTO)
	}

	// 保存新期望配置 port2 + sec2，生成两个并发预览计划
	if _, err := env.agentSvc.SaveDesiredFRPSConfig(ctx, "admin", "127.0.0.1", dto.ID, agent.DesiredFRPSConfigInput{
		Config:            agentproto.FRPSConfig{BindPort: port2, LogLevel: "info"},
		AuthTokenSecretID: sec2.ID,
	}); err != nil {
		t.Fatal(err)
	}
	stalePlan, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	p2Fail, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}

	// 停止 agent 令 Apply 失败
	stopCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	_ = agSrv.Close(stopCtx)
	cancel()

	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "127.0.0.1", dto.ID, p2Fail.PlanID); err == nil {
		t.Fatalf("expected ApplyFRPSPlan to fail while agent stopped")
	}

	// 验证 ResolveLinkedServerConfig 与关联 frp_server 仍停留在 port1 + sec1（绝未提前切到 port2 + sec2）
	resolved, err := env.agentSvc.ResolveLinkedServerConfig(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.ServerPort != port1 || resolved.AuthSecretID != sec1.ID {
		t.Fatalf("§7 #8 VIOLATION: failed apply leaked unapplied port/token into linked server config: %+v", resolved)
	}
	srvAfterFail, err := env.tunnelSvc.GetServer(ctx, srvDTO.ID)
	if err != nil {
		t.Fatal(err)
	}
	if srvAfterFail.ServerPort != port1 || srvAfterFail.AuthSecret != sec1.ID {
		t.Fatalf("linked frp_server mutated after failed Apply: %+v", srvAfterFail)
	}

	// 重启 agent，先成功应用一次，再尝试执行陈旧的 stalePlan -> 必须返回 ErrVersionConflict
	_ = startLocalAgentD(t, agentDir, apiAddr, nil, false)
	freshPlan, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "127.0.0.1", dto.ID, freshPlan.PlanID); err != nil {
		t.Fatalf("Apply fresh v2: %v", err)
	}
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "127.0.0.1", dto.ID, stalePlan.PlanID); !errors.Is(err, agent.ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict for stale If-Match plan, got %v", err)
	}
}

// TestAgentCAChangeAutoUpdatesLinkedServerAndAudits 验证 Q1 #4 与 Q1 #6：
// agent 的 frps CA 证书变化后，PollAgent 自动检测变更、写 agent.frps_ca_changed 审计、
// 设置 frps_ca_changed_at，并自动更新关联 frp_server 的 tls_trusted_ca 并热重载 frpc。
func TestAgentCAChangeAutoUpdatesLinkedServerAndAudits(t *testing.T) {
	ctx := context.Background()
	env := setupAgentTestEnv(t, nil, nil)

	agSrv := startLocalAgentD(t, "", "", nil, false)
	dto, err := env.agentSvc.PairAgent(ctx, "admin", "127.0.0.1", agent.PairInput{
		Name:       "ca-rotate-vps",
		URL:        "https://" + agSrv.Addr(),
		SPKISHA256: agSrv.SPKIFingerprint(),
		PairCode:   agSrv.InitialPairCode(),
	})
	if err != nil {
		t.Fatal(err)
	}
	frpSec, err := env.secretRaw.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "ca-rotate-frp-tok",
		Kind:  secret.KindFRP,
		Value: "ca-rotate-token-value",
	})
	if err != nil {
		t.Fatal(err)
	}
	frpsPort := reserveFreeLoopbackPort(t)
	if _, err := env.agentSvc.SaveDesiredFRPSConfig(ctx, "admin", "127.0.0.1", dto.ID, agent.DesiredFRPSConfigInput{
		Config:            agentproto.FRPSConfig{BindPort: frpsPort, LogLevel: "info"},
		AuthTokenSecretID: frpSec.ID,
	}); err != nil {
		t.Fatal(err)
	}
	prev, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "127.0.0.1", dto.ID, prev.PlanID); err != nil {
		t.Fatal(err)
	}

	enabled := true
	frpSvr, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:      "ca-linked-srv",
		AgentID:   dto.ID,
		Enabled:   &enabled,
		AutoStart: &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	tunPrev, err := env.tunnelSvc.PreviewPendingChanges(ctx, "admin", frpSvr.ID)
	if err != nil {
		t.Fatalf("PreviewPendingChanges: %v", err)
	}
	if _, err := env.tunnelSvc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", tunPrev.PlanID); err != nil {
		t.Fatalf("ApplyPendingPlan: %v", err)
	}
	if _, err := env.tunnelSvc.StartServer(ctx, "admin", "127.0.0.1", frpSvr.ID); err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	waitServerRunning(t, env.tunnelSvc, frpSvr.ID, 6*time.Second)

	oldRec, _ := env.app.FindRecordById(collections.CollectionFRPServers, frpSvr.ID)
	oldCA := oldRec.GetString("tls_trusted_ca")

	// 在 agent 侧轮换 frps CA 证书并重载内嵌 frps TLS
	newCA, err := agSrv.Store().RotateFRPSCACertForTest()
	if err != nil {
		t.Fatalf("RotateFRPSCACertForTest: %v", err)
	}
	agSrv.FRPS().Stop()
	if err := agSrv.FRPS().StartIfConfigured(); err != nil {
		t.Fatalf("restart frps with rotated CA: %v", err)
	}

	// PollAgent 应检测到 CA 变化，写审计、设提示字段、自动更新 frp_server 并热重载 frpc 重连成功
	polled, err := env.agentSvc.PollAgent(ctx, dto.ID)
	if err != nil {
		t.Fatalf("PollAgent after CA rotation: %v", err)
	}
	if polled.FRPSCAChangedAt == "" {
		t.Fatalf("expected frps_ca_changed_at set after CA rotation")
	}

	updatedRec, _ := env.app.FindRecordById(collections.CollectionFRPServers, frpSvr.ID)
	gotCA := updatedRec.GetString("tls_trusted_ca")
	if gotCA == oldCA || strings.TrimSpace(gotCA) != strings.TrimSpace(newCA) {
		t.Fatalf("expected linked frp_server tls_trusted_ca auto-updated to rotated CA")
	}

	// 验证 frpc 用新 CA 热重载后保持运行并连通
	waitServerRunning(t, env.tunnelSvc, frpSvr.ID, 6*time.Second)

	// 验证审计日志包含 agent.frps_ca_changed
	logs, _ := env.app.FindAllRecords(collections.CollectionAuditLogs)
	foundAudit := false
	for _, r := range logs {
		if r.GetString("action") == "agent.frps_ca_changed" && r.GetString("target") == dto.ID {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected agent.frps_ca_changed audit record")
	}

	// 确认用户可清除 CA 变更提示
	ack := true
	cleared, err := env.agentSvc.UpdateAgent(ctx, "admin", "127.0.0.1", dto.ID, agent.UpdateAgentInput{
		AckFRPSCAChanged: &ack,
	})
	if err != nil || cleared.FRPSCAChangedAt != "" {
		t.Fatalf("expected AckFRPSCAChanged to clear notice, err=%v got=%q", err, cleared.FRPSCAChangedAt)
	}
}

// TestAgentFullInProcessE2E 验证 §7 #10 完整端到端闭环：
// 配对 -> Reconciler 推送 frps 配置 -> 关联 frp_server 与 TCP 代理 -> frpc 自动连通（严格 TLS CA 校验）->
// 流量经由内嵌 frps 到达本地 upstream -> /v1/frps/status 显示在线与流量 > 0 -> frps_port 探测 open ->
// 改 bind_port Apply 后 frpc 自动重连到新端口 -> 快照回滚后 frpc 自动回到原端口。
func TestAgentFullInProcessE2E(t *testing.T) {
	ctx := context.Background()
	env := setupAgentTestEnv(t, nil, nil)

	// 本地模拟 upstream HTTP 服务
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello-through-embedded-frps"))
	}))
	defer upstream.Close()
	_, upPortStr, _ := net.SplitHostPort(strings.TrimPrefix(upstream.URL, "http://"))
	upPort, _ := strconv.Atoi(upPortStr)

	agSrv := startLocalAgentD(t, "", "", nil, true)
	dto, err := env.agentSvc.PairAgent(ctx, "admin", "127.0.0.1", agent.PairInput{
		Name:       "e2e-vps",
		URL:        "https://" + agSrv.Addr(),
		SPKISHA256: agSrv.SPKIFingerprint(),
		PairCode:   agSrv.InitialPairCode(),
	})
	if err != nil {
		t.Fatalf("PairAgent: %v", err)
	}

	frpSec, err := env.secretRaw.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "e2e-frp-tok",
		Kind:  secret.KindFRP,
		Value: "e2e-frps-auth-token-123456",
	})
	if err != nil {
		t.Fatal(err)
	}

	ports := reserveDistinctLoopbackPorts(t, 3)
	port1, port2, remotePort := ports[0], ports[1], ports[2]

	// 1. 推送 v1 配置（port1）
	if _, err := env.agentSvc.SaveDesiredFRPSConfig(ctx, "admin", "127.0.0.1", dto.ID, agent.DesiredFRPSConfigInput{
		Config: agentproto.FRPSConfig{
			BindPort: port1,
			LogLevel: "info",
		},
		AuthTokenSecretID: frpSec.ID,
	}); err != nil {
		t.Fatal(err)
	}
	prev1, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "127.0.0.1", dto.ID, prev1.PlanID); err != nil {
		t.Fatalf("Apply v1: %v", err)
	}

	snaps1, err := env.agentSvc.ListFRPSSnapshots(ctx, dto.ID)
	if err != nil || len(snaps1) == 0 {
		t.Fatalf("expected v1 encrypted snapshot saved, err=%v count=%d", err, len(snaps1))
	}
	v1SnapID := snaps1[0].ID

	// 2. 创建关联 agent 的 frp_server（全部连接与 TLS 字段自动派生）+ TCP 代理
	enabled := true
	frpSvr, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:      "e2e-linked-srv",
		AgentID:   dto.ID,
		Enabled:   &enabled,
		AutoStart: &enabled,
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if frpSvr.ServerPort != port1 || frpSvr.AuthSecret != frpSec.ID || strings.TrimSpace(frpSvr.TLSTrustedCA) == "" || frpSvr.TLSInsecureSkipVerify {
		t.Fatalf("unexpected derived linked server fields: %+v", frpSvr)
	}

	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", frpSvr.ID, tunnel.ProxyInput{
		Name:       "web-tcp",
		ProxyType:  "tcp",
		LocalIP:    "127.0.0.1",
		LocalPort:  upPort,
		RemotePort: remotePort,
		Enabled:    &enabled,
	}); err != nil {
		t.Fatalf("CreateProxy: %v", err)
	}

	tunPrev, err := env.tunnelSvc.PreviewPendingChanges(ctx, "admin", frpSvr.ID)
	if err != nil {
		t.Fatalf("PreviewPendingChanges: %v", err)
	}
	if _, err := env.tunnelSvc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", tunPrev.PlanID); err != nil {
		t.Fatalf("ApplyPendingPlan: %v", err)
	}

	if _, err := env.tunnelSvc.StartServer(ctx, "admin", "127.0.0.1", frpSvr.ID); err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	waitHTTPThroughPort(t, remotePort, "hello-through-embedded-frps", 8*time.Second)

	// 3. PollAgent 检查 /v1/frps/status：代理在线且有流量计数（等待短连接关闭后 frp 统计刷入）
	var polled *agent.AgentDTO
	statDeadline := time.Now().Add(3 * time.Second)
	for {
		polled, err = env.agentSvc.PollAgent(ctx, dto.ID)
		if err == nil && polled.LastFRPSStatus != nil && polled.LastFRPSStatus.Running &&
			polled.LastFRPSStatus.TodayTrafficIn+polled.LastFRPSStatus.TodayTrafficOut > 0 {
			break
		}
		if time.Now().After(statDeadline) {
			t.Fatalf("expected non-zero frps traffic stats after HTTP request, err=%v status=%+v", err, polled.LastFRPSStatus)
		}
		time.Sleep(50 * time.Millisecond)
	}
	foundOnline := false
	for _, p := range polled.LastFRPSStatus.Proxies {
		if strings.HasSuffix(p.Name, "web-tcp") && p.Status == "online" {
			foundOnline = true
		}
	}
	if !foundOnline {
		t.Fatalf("expected proxy web-tcp online in frps status, got %+v", polled.LastFRPSStatus.Proxies)
	}

	// 4. frps_port 探测代理远端端口 -> open
	probeResp, err := env.agentSvc.ProbeTargets(ctx, dto.ID, []agentproto.ProbeTarget{
		{Port: remotePort, Mode: agentproto.ProbeModeFRPSPort},
	})
	if err != nil || len(probeResp.Results) != 1 || probeResp.Results[0].Status != agentproto.ProbeStatusOpen {
		t.Fatalf("expected frps_port probe open on %d, err=%v resp=%+v", remotePort, err, probeResp)
	}

	// 5. 修改 frps bind_port -> port2 -> Apply -> 验证 frpc 自动重连到 port2 且流量恢复
	if _, err := env.agentSvc.SaveDesiredFRPSConfig(ctx, "admin", "127.0.0.1", dto.ID, agent.DesiredFRPSConfigInput{
		Config: agentproto.FRPSConfig{
			BindPort: port2,
			LogLevel: "info",
		},
		AuthTokenSecretID: frpSec.ID,
	}); err != nil {
		t.Fatal(err)
	}
	prev2, err := env.agentSvc.PreviewFRPSConfig(ctx, dto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if prev2.Noop {
		t.Fatalf("expected non-noop apply diff from port1=%d to port2=%d", port1, port2)
	}
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "127.0.0.1", dto.ID, prev2.PlanID); err != nil {
		t.Fatalf("Apply v2 (port2): %v", err)
	}

	srvV2, _ := env.tunnelSvc.GetServer(ctx, frpSvr.ID)
	if srvV2.ServerPort != port2 {
		t.Fatalf("expected linked frp_server switched to port2=%d, got %d", port2, srvV2.ServerPort)
	}
	waitHTTPThroughPort(t, remotePort, "hello-through-embedded-frps", 8*time.Second)

	// 6. 从 v1 加密快照 PreviewRevert -> Apply -> 验证 frps 与 frpc 自动回到 port1 且流量恢复
	revPrev, err := env.agentSvc.PreviewRevertFRPSConfig(ctx, dto.ID, v1SnapID)
	if err != nil {
		t.Fatalf("PreviewRevertFRPSConfig: %v", err)
	}
	if revPrev.Noop {
		t.Fatalf("expected non-noop revert diff from port2=%d back to port1=%d (liveVer=%s)", port2, port1, revPrev.CurrentVersion)
	}
	if _, err := env.agentSvc.ApplyFRPSPlan(ctx, "admin", "127.0.0.1", dto.ID, revPrev.PlanID); err != nil {
		t.Fatalf("Apply revert plan: %v", err)
	}

	srvReverted, _ := env.tunnelSvc.GetServer(ctx, frpSvr.ID)
	if srvReverted.ServerPort != port1 {
		t.Fatalf("expected linked frp_server reverted to port1=%d, got %d", port1, srvReverted.ServerPort)
	}
	if st := agSrv.FRPS().Status(); !st.Running || st.BindPort != port1 {
		t.Fatalf("expected embedded frps reverted to port1=%d, got %+v", port1, st)
	}
	waitHTTPThroughPort(t, remotePort, "hello-through-embedded-frps", 8*time.Second)
}

func waitServerRunning(t *testing.T, svc *tunnel.Service, serverID string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		dto, err := svc.GetServer(context.Background(), serverID)
		if err == nil && dto.Status == "running" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	dto, _ := svc.GetServer(context.Background(), serverID)
	t.Fatalf("timed out waiting for frp_server %s running; last=%+v", serverID, dto)
}

func waitHTTPThroughPort(t *testing.T, port int, expectBody string, timeout time.Duration) {
	t.Helper()
	hc := &http.Client{
		Timeout: 1 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/", port)
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := hc.Get(url)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && string(body) == expectBody {
				return
			}
			lastErr = fmt.Errorf("status=%d body=%q", resp.StatusCode, string(body))
		} else {
			lastErr = err
		}
		time.Sleep(80 * time.Millisecond)
	}
	t.Fatalf("timed out reaching upstream via frps port %d: %v", port, lastErr)
}
