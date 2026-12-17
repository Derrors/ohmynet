package exposure_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/agent"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/exposure"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/internal/tunnel"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// stubSysNet 提供可控的网卡 IPv6 地址（用于模拟 NAS 全局稳定 IPv6 与前缀变化）。
type stubSysNet struct {
	mu   sync.RWMutex
	ipv6 string
	ipv4 string
}

func (s *stubSysNet) setIPv6(ip string) {
	s.mu.Lock()
	s.ipv6 = ip
	s.mu.Unlock()
}

func (s *stubSysNet) Links() ([]netx.LinkInfo, error) {
	return []netx.LinkInfo{{Index: 2, Name: "eth0", Type: "device", IsUp: true}}, nil
}

func (s *stubSysNet) Addrs(linkName string) ([]netx.IPAddrInfo, error) {
	s.mu.RLock()
	v4 := s.ipv4
	v6 := s.ipv6
	s.mu.RUnlock()
	if linkName != "eth0" {
		return nil, nil
	}
	var out []netx.IPAddrInfo
	if v4 != "" {
		if a, err := netip.ParseAddr(v4); err == nil {
			out = append(out, netx.IPAddrInfo{
				LinkIndex: 2,
				LinkName:  "eth0",
				IP:        a,
				PrefixLen: 24,
				Scope:     0,
				Permanent: true,
			})
		}
	}
	if v6 != "" {
		if a, err := netip.ParseAddr(v6); err == nil {
			out = append(out, netx.IPAddrInfo{
				LinkIndex: 2,
				LinkName:  "eth0",
				IP:        a,
				PrefixLen: 64,
				Scope:     0,
				Permanent: true,
			})
		}
	}
	return out, nil
}

func (s *stubSysNet) Routes(table int, family int) ([]netx.RouteInfo, error) {
	if table != 254 {
		return nil, nil
	}
	if family == netx.FamilyV6 {
		return []netx.RouteInfo{{Table: 254, Family: netx.FamilyV6, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Dst: netip.MustParsePrefix("::/0"), Gw: netip.MustParseAddr("fe80::1")}}, nil
	}
	return []netx.RouteInfo{{Table: 254, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0", Dst: netip.MustParsePrefix("0.0.0.0/0"), Gw: netip.MustParseAddr("192.168.1.1")}}, nil
}

func (s *stubSysNet) Rules(int) ([]netx.RuleInfo, error) { return nil, nil }
func (s *stubSysNet) RouteGet(dst, src netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{LinkIndex: 2, LinkName: "eth0", Src: src}, nil
}
func (s *stubSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return nil, nil }

// stubNetdiag 模拟网络诊断画像与端口可达性检查（供 §5.2 auto 与 §4.2 预检单元测试控制各分支）。
type stubNetdiag struct {
	mu          sync.RWMutex
	hasProfile  bool
	generatedAt time.Time
	paths       []netdiag.ExposurePath
	ports       map[int]stubPortResult
}

type stubPortResult struct {
	open      bool
	checkedAt time.Time
}

func (d *stubNetdiag) setProfile(genAt time.Time, ipv6Avail bool, reason string) {
	d.mu.Lock()
	d.hasProfile = true
	d.generatedAt = genAt
	d.paths = []netdiag.ExposurePath{
		{Path: "ipv6_direct", Available: ipv6Avail, Reason: reason},
		{Path: "frp", Available: true},
	}
	d.mu.Unlock()
}

func (d *stubNetdiag) setPort(port int, open bool, checkedAt time.Time) {
	d.mu.Lock()
	if d.ports == nil {
		d.ports = make(map[int]stubPortResult)
	}
	d.ports[port] = stubPortResult{open: open, checkedAt: checkedAt}
	d.mu.Unlock()
}

func (d *stubNetdiag) clearPorts() {
	d.mu.Lock()
	d.ports = nil
	d.mu.Unlock()
}

func (d *stubNetdiag) ExposurePaths() ([]netdiag.ExposurePath, time.Time, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.hasProfile {
		return nil, time.Time{}, false
	}
	out := make([]netdiag.ExposurePath, len(d.paths))
	copy(out, d.paths)
	return out, d.generatedAt, true
}

func (d *stubNetdiag) InboundIPv6Port(port int) (bool, time.Time, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	r, ok := d.ports[port]
	if !ok {
		return false, time.Time{}, false
	}
	return r.open, r.checkedAt, true
}

// stubMihomoManaged 记录所有 OwnerSync 调用并可模拟不同托管实例组合（D3 / §9 #10）。
type stubMihomoManaged struct {
	mu           sync.Mutex
	summary      *managedspec.ManagedStatusSummary
	entriesByOwn map[string][]managedspec.OwnerEntrySpec
	syncCalls    []mihomoSyncCall
}

type mihomoSyncCall struct {
	Actor   string
	Owner   string
	Entries []managedspec.OwnerEntrySpec
}

func newStubMihomoManaged() *stubMihomoManaged {
	return &stubMihomoManaged{
		entriesByOwn: make(map[string][]managedspec.OwnerEntrySpec),
		summary: &managedspec.ManagedStatusSummary{
			TotalInstances:   1,
			ManagedInstances: 1,
			Instances: []managedspec.ManagedStatusInstance{
				{
					InstanceID:        "mi1",
					InstanceName:      "nas-mihomo",
					ManageConfig:      true,
					AutoApplyOwned:    false,
					Enabled:           true,
					HasPendingChanges: false,
				},
			},
		},
	}
}

func (m *stubMihomoManaged) OwnerSync(_ context.Context, actor, owner string, entries []managedspec.OwnerEntrySpec) (*managedspec.OwnerSyncResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := append([]managedspec.OwnerEntrySpec(nil), entries...)
	m.syncCalls = append(m.syncCalls, mihomoSyncCall{Actor: actor, Owner: owner, Entries: cp})
	if len(cp) == 0 {
		delete(m.entriesByOwn, owner)
	} else {
		m.entriesByOwn[owner] = cp
	}
	if m.summary != nil && m.summary.ManagedInstances > 0 {
		for i := range m.summary.Instances {
			if m.summary.Instances[i].ManageConfig && !m.summary.Instances[i].AutoApplyOwned {
				m.summary.Instances[i].HasPendingChanges = len(m.entriesByOwn) > 0
				m.summary.Instances[i].PendingChangeCount = len(m.entriesByOwn)
			}
		}
		m.summary.HasAnyPendingChanges = len(m.entriesByOwn) > 0
		if m.summary.HasAnyPendingChanges {
			m.summary.PendingInstances = 1
		} else {
			m.summary.PendingInstances = 0
		}
	}
	return &managedspec.OwnerSyncResult{Owner: owner}, nil
}

func (m *stubMihomoManaged) OwnerSyncInstance(ctx context.Context, actor, _ string, owner string, entries []managedspec.OwnerEntrySpec) (*managedspec.OwnerSyncInstanceResult, error) {
	_, _ = m.OwnerSync(ctx, actor, owner, entries)
	return &managedspec.OwnerSyncInstanceResult{InstanceID: "mi1"}, nil
}

func (m *stubMihomoManaged) ListOwnersByPrefix(_ context.Context, prefix string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for o := range m.entriesByOwn {
		if len(o) >= len(prefix) && o[:len(prefix)] == prefix {
			out = append(out, o)
		}
	}
	return out, nil
}

func (m *stubMihomoManaged) ManagedStatusSummary(_ context.Context) (*managedspec.ManagedStatusSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.summary == nil {
		return &managedspec.ManagedStatusSummary{}, nil
	}
	cp := *m.summary
	cp.Instances = append([]managedspec.ManagedStatusInstance(nil), m.summary.Instances...)
	return &cp, nil
}

func (m *stubMihomoManaged) OwnerManagedStatus(_ context.Context, owner string, expected []managedspec.OwnerEntrySpec) (*managedspec.OwnerEntryStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := &managedspec.OwnerEntryStatus{Owner: owner}
	if m.summary == nil || m.summary.ManagedInstances == 0 {
		return out, nil
	}
	have := m.entriesByOwn[owner]
	hasEntry := func(want managedspec.OwnerEntrySpec) bool {
		for _, h := range have {
			if h.Kind == want.Kind && h.Value == want.Value {
				return true
			}
		}
		return false
	}
	allPresent := true
	for _, want := range expected {
		if !hasEntry(want) {
			allPresent = false
			break
		}
	}
	for _, inst := range m.summary.Instances {
		if !inst.ManageConfig {
			continue
		}
		out.ManagedInstances++
		if !allPresent {
			name := inst.InstanceName
			if name == "" {
				name = inst.InstanceID
			}
			out.MissingInstances = append(out.MissingInstances, name)
			continue
		}
		if inst.HasPendingChanges {
			out.PendingInstances++
		} else {
			out.SyncedInstances++
		}
	}
	return out, nil
}

// testTunnelAdapter 包装真实 tunnel.Service，允许单元测试控制 IsServerRunning 与代理在线状态。
type testTunnelAdapter struct {
	*tunnel.Service
	mu         sync.RWMutex
	running    map[string]bool
	forceOnlin bool
}

func (a *testTunnelAdapter) setRunning(serverID string, running bool) {
	a.mu.Lock()
	if a.running == nil {
		a.running = make(map[string]bool)
	}
	a.running[serverID] = running
	a.mu.Unlock()
}

func (a *testTunnelAdapter) IsServerRunning(serverID string) bool {
	a.mu.RLock()
	r, ok := a.running[serverID]
	a.mu.RUnlock()
	if ok {
		return r
	}
	return a.Service.IsServerRunning(serverID)
}

func (a *testTunnelAdapter) ListOwned(ctx context.Context, owner string) ([]tunnel.ProxyDTO, error) {
	list, err := a.Service.ListOwned(ctx, owner)
	if err != nil {
		return nil, err
	}
	a.mu.RLock()
	force := a.forceOnlin
	a.mu.RUnlock()
	if force {
		for i := range list {
			if list[i].Enabled && a.IsServerRunning(list[i].ServerID) {
				list[i].BootStatus = "online"
			}
		}
	}
	return list, nil
}

// recordingModuleWrapper 包装真实 reconcile.StepApplier，记录执行/回滚顺序并支持按模块+动作注入故障（§9 #4）。
type recordingModuleWrapper struct {
	inner     reconcile.StepApplier
	logMu     *sync.Mutex
	trace     *[]string
	failMu    sync.Mutex
	failApply map[string]error // op -> err (empty op matches any)
}

func (w *recordingModuleWrapper) Name() string { return w.inner.Name() }

func (w *recordingModuleWrapper) setFailApply(op string, err error) {
	w.failMu.Lock()
	if w.failApply == nil {
		w.failApply = make(map[string]error)
	}
	if err == nil {
		delete(w.failApply, op)
	} else {
		w.failApply[op] = err
	}
	w.failMu.Unlock()
}

func (w *recordingModuleWrapper) ApplyChange(ctx context.Context, c reconcile.Change) error {
	w.logMu.Lock()
	*w.trace = append(*w.trace, fmt.Sprintf("apply:%s:%s:%s", w.inner.Name(), c.Op, c.Target))
	w.logMu.Unlock()

	w.failMu.Lock()
	err := w.failApply[c.Op]
	if err == nil {
		err = w.failApply[""]
	}
	w.failMu.Unlock()
	if err != nil {
		return err
	}
	return w.inner.ApplyChange(ctx, c)
}

func (w *recordingModuleWrapper) RevertChange(ctx context.Context, c reconcile.Change) error {
	w.logMu.Lock()
	*w.trace = append(*w.trace, fmt.Sprintf("revert:%s:%s:%s", w.inner.Name(), c.Op, c.Target))
	w.logMu.Unlock()
	return w.inner.RevertChange(ctx, c)
}

type stubAgentManager struct {
	mu      sync.RWMutex
	configs map[string]*agent.LinkedFRPSServerConfig
}

func (a *stubAgentManager) ResolveLinkedServerConfig(_ context.Context, agentID string) (*agent.LinkedFRPSServerConfig, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if cfg, ok := a.configs[agentID]; ok {
		return cfg, nil
	}
	return nil, errors.New("agent not found")
}

type exposureTestEnv struct {
	app        *core.BaseApp
	auditSvc   *audit.Service
	secretSvc  *secret.Service
	reconciler *reconcile.Executor
	netMgr     *netx.Manager
	sysNet     *stubSysNet
	fakeStore  *provider.FakeStore
	ddnsSvc    *ddns.Service
	acmeSvc    *acme.Service
	ingressSvc *ingress.Service
	tunnelSvc  *tunnel.Service
	tunnelWrap *testTunnelAdapter
	deviceSvc  *device.Service
	netdiag    *stubNetdiag
	mihomo     *stubMihomoManaged
	agentStub  *stubAgentManager
	expSvc     *exposure.Service

	logBuf *syncBuffer

	traceMu    sync.Mutex
	trace      []string
	acmeMod    *recordingModuleWrapper
	ingressMod *recordingModuleWrapper
	tunnelMod  *recordingModuleWrapper
	ddnsMod    *recordingModuleWrapper

	clockMu sync.Mutex
	now     time.Time

	issueMu       sync.Mutex
	issueCount    atomic.Int64
	issueFailErr  error
	lastIssuedKey string

	ownDomainsInvalidated atomic.Int64
}

func newExposureTestEnv(t *testing.T) *exposureTestEnv {
	t.Helper()
	dir := t.TempDir()
	app := pbtest.NewAppAt(t, dir)

	logBuf := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	auditSvc := audit.NewService(app, logger)
	keyBytes := make([]byte, secret.MasterKeySize)
	_, _ = rand.Read(keyBytes)
	secSvc, err := secret.NewService(app, &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}, auditSvc)
	if err != nil {
		t.Fatalf("secret service: %v", err)
	}

	sysNet := &stubSysNet{ipv4: "192.168.1.50", ipv6: "2001:db8:3d::10"}
	netMgr := netx.NewManager(netx.Config{
		Sys:          sysNet,
		DNSUpstreams: []string{"127.0.0.1:1"},
	})
	fakeStore := provider.NewFakeStore()
	reg := provider.NewRegistry(provider.RegistryConfig{
		NetMgr:     netMgr,
		EnableFake: true,
		FakeStore:  fakeStore,
	})
	ipRes := ipsource.NewResolver(netMgr, nil, nil)

	env := &exposureTestEnv{
		app:       app,
		auditSvc:  auditSvc,
		secretSvc: secSvc,
		netMgr:    netMgr,
		sysNet:    sysNet,
		fakeStore: fakeStore,
		netdiag:   &stubNetdiag{},
		mihomo:    newStubMihomoManaged(),
		agentStub: &stubAgentManager{configs: make(map[string]*agent.LinkedFRPSServerConfig)},
		logBuf:    logBuf,
		now:       time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC),
	}
	env.netdiag.setProfile(env.now, true, "global IPv6 available")
	env.netdiag.setPort(8443, true, env.now)

	// 先各自不向主 reconciler 自动注册，由我们挂上 recordingModuleWrapper 后统一注册到主 reconciler
	ddnsSvc, err := ddns.NewService(ddns.ServiceConfig{
		App:        app,
		NetMgr:     netMgr,
		Secrets:    secSvc,
		Audit:      auditSvc,
		Reconciler: reconcile.NewExecutor(auditSvc),
		Registry:   reg,
		IPResolver: ipRes,
		Logger:     logger,
		Now:        env.nowFn,
	})
	if err != nil {
		t.Fatalf("ddns service: %v", err)
	}
	env.ddnsSvc = ddnsSvc

	ingressSvc, err := ingress.NewService(ingress.ServiceConfig{
		App:           app,
		NetMgr:        netMgr,
		Secrets:       secSvc,
		Audit:         auditSvc,
		Logger:        logger,
		AdminHTTPAddr: "127.0.0.1:8787",
		Now:           env.nowFn,
	})
	if err != nil {
		t.Fatalf("ingress service: %v", err)
	}
	// 配置默认 direct_listen 与 frp_listen（仅配置设置，不启动真实监听，避免端口冲突）
	if _, err := ingressSvc.UpdateSettings(context.Background(), "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"[::]:8443"},
		FRPListen:    "127.0.0.1:18443",
	}); err != nil {
		t.Fatalf("ingress settings: %v", err)
	}
	env.ingressSvc = ingressSvc

	acmeSvc, err := acme.NewService(acme.ServiceConfig{
		App:              app,
		NetMgr:           netMgr,
		Secrets:          secSvc,
		Audit:            auditSvc,
		Reconciler:       reconcile.NewExecutor(auditSvc),
		Registry:         reg,
		DNSProviders:     testACMEDNSProviderAdapter{svc: ddnsSvc},
		IngressHostnames: testACMEIngressHostnameAdapter{svc: ingressSvc},
		Logger:           logger,
		Now:              env.nowFn,
		OnCertUpdated: func(ctx context.Context) error {
			return ingressSvc.ReloadCertificates(ctx)
		},
		RegisterAccountFunc: func(context.Context, string, string, string, crypto.PrivateKey) (string, error) {
			return "https://acme.test/acct/1", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			env.issueMu.Lock()
			failErr := env.issueFailErr
			env.issueMu.Unlock()
			if failErr != nil {
				return nil, failErr
			}
			env.issueCount.Add(1)
			certPEM, keyPEM := generateTestSelfSignedCert(t, req.Domains, env.nowFn().Add(-time.Hour), env.nowFn().Add(90*24*time.Hour))
			env.issueMu.Lock()
			env.lastIssuedKey = string(keyPEM)
			env.issueMu.Unlock()
			return &acme.IssueResult{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		},
	})
	if err != nil {
		t.Fatalf("acme service: %v", err)
	}
	ingressSvc.SetCertificateProvider(testIngressCertProviderAdapter{svc: acmeSvc})
	env.acmeSvc = acmeSvc

	tunnelSvc, err := tunnel.NewService(tunnel.ServiceConfig{
		App:         app,
		DataRootDir: dir,
		NetMgr:      netMgr,
		Secrets:     secSvc,
		Snapshots:   snapshot.NewServiceWithKey(app, nil),
		Reconciler:  reconcile.NewExecutor(auditSvc),
		Audit:       auditSvc,
		UserLookup:  func(string) (string, bool, error) { return "", true, nil },
		Logger:      logger,
	})
	if err != nil {
		t.Fatalf("tunnel service: %v", err)
	}
	t.Cleanup(tunnelSvc.Stop)
	env.tunnelSvc = tunnelSvc
	env.tunnelWrap = &testTunnelAdapter{Service: tunnelSvc, running: make(map[string]bool), forceOnlin: true}

	deviceSvc, err := device.NewService(device.ServiceConfig{
		App:    app,
		Audit:  auditSvc,
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("device service: %v", err)
	}
	env.deviceSvc = deviceSvc

	mainRec := reconcile.NewExecutor(auditSvc)
	env.acmeMod = &recordingModuleWrapper{inner: acmeSvc, logMu: &env.traceMu, trace: &env.trace}
	env.ingressMod = &recordingModuleWrapper{inner: ingressSvc, logMu: &env.traceMu, trace: &env.trace}
	env.tunnelMod = &recordingModuleWrapper{inner: tunnelSvc, logMu: &env.traceMu, trace: &env.trace}
	env.ddnsMod = &recordingModuleWrapper{inner: ddnsSvc, logMu: &env.traceMu, trace: &env.trace}
	for _, m := range []reconcile.StepApplier{env.acmeMod, env.ingressMod, env.tunnelMod, env.ddnsMod} {
		if err := mainRec.Register(m); err != nil {
			t.Fatalf("register %s: %v", m.Name(), err)
		}
	}
	env.reconciler = mainRec

	expSvc, err := exposure.NewService(exposure.ServiceConfig{
		App:           app,
		Reconciler:    mainRec,
		Audit:         auditSvc,
		Logger:        logger,
		Secrets:       secSvc,
		Devices:       deviceSvc,
		DDNS:          ddnsSvc,
		ACME:          acmeSvc,
		Ingress:       ingressSvc,
		Tunnel:        env.tunnelWrap,
		Agent:         env.agentStub,
		Netdiag:       env.netdiag,
		MihomoManaged: env.mihomo,
		PlanTTL:       10 * time.Minute,
		Now:           env.nowFn,
	})
	if err != nil {
		t.Fatalf("exposure service: %v", err)
	}
	expSvc.SetOnOwnDomainsChanged(func() {
		env.ownDomainsInvalidated.Add(1)
	})
	ddnsSvc.RegisterProviderRefCheckerForTest(expSvc.CheckDNSProviderReferences)
	ddnsSvc.RegisterIPSourceRefChecker(expSvc.CheckIPSourceReferences)
	acmeSvc.RegisterAccountRefChecker(expSvc.CheckACMEAccountReferences)
	tunnelSvc.RegisterServerRefChecker(expSvc.CheckFRPServerReferences)
	secSvc.RegisterRefCheckerForTest(expSvc.FindSecretReferences)

	t.Cleanup(expSvc.Stop)
	env.expSvc = expSvc
	return env
}

func (e *exposureTestEnv) nowFn() time.Time {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	return e.now
}

func (e *exposureTestEnv) advance(d time.Duration) {
	e.clockMu.Lock()
	e.now = e.now.Add(d)
	e.clockMu.Unlock()
}

func (e *exposureTestEnv) clearTrace() {
	e.traceMu.Lock()
	e.trace = nil
	e.traceMu.Unlock()
}

func (e *exposureTestEnv) getTrace() []string {
	e.traceMu.Lock()
	defer e.traceMu.Unlock()
	return append([]string(nil), e.trace...)
}

type testACMEDNSProviderAdapter struct {
	svc *ddns.Service
}

func (a testACMEDNSProviderAdapter) GetDNSProviderInfo(ctx context.Context, id string) (*acme.DNSProviderInfo, error) {
	dto, err := a.svc.GetProvider(ctx, id)
	if err != nil {
		if errors.Is(err, ddns.ErrNotFound) {
			return nil, acme.ErrNotFound
		}
		return nil, err
	}
	if dto == nil {
		return nil, acme.ErrNotFound
	}
	return &acme.DNSProviderInfo{
		ID:           dto.ID,
		Name:         dto.Name,
		Type:         dto.Type,
		CredentialID: dto.Credential,
	}, nil
}

func (a testACMEDNSProviderAdapter) ListDNSProviderInfos(ctx context.Context) ([]acme.DNSProviderInfo, error) {
	list, err := a.svc.ListProviders(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]acme.DNSProviderInfo, 0, len(list))
	for _, p := range list {
		out = append(out, acme.DNSProviderInfo{
			ID:           p.ID,
			Name:         p.Name,
			Type:         p.Type,
			CredentialID: p.Credential,
		})
	}
	return out, nil
}

type testACMEIngressHostnameAdapter struct {
	svc *ingress.Service
}

func (a testACMEIngressHostnameAdapter) ListIngressHostnames(ctx context.Context) ([]string, error) {
	routes, err := a.svc.ListRoutes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		if h := strings.TrimSpace(r.Hostname); h != "" {
			out = append(out, h)
		}
	}
	return out, nil
}

type testIngressCertProviderAdapter struct {
	svc *acme.Service
}

func (a testIngressCertProviderAdapter) ListIngressCertificates(ctx context.Context) ([]ingress.CertificateMaterial, error) {
	certs, err := a.svc.ListDeployableCertificates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ingress.CertificateMaterial, 0, len(certs))
	for _, c := range certs {
		out = append(out, ingress.CertificateMaterial{
			ID:          c.ID,
			CertPEM:     c.CertPEM,
			KeySecretID: c.KeySecretID,
			KeyPEM:      c.KeyPEM,
		})
	}
	return out, nil
}

func (e *exposureTestEnv) seedFakeDNSProvider(t *testing.T, name string, zones []string) string {
	t.Helper()
	p, err := e.ddnsSvc.CreateProvider(context.Background(), "admin", "127.0.0.1", ddns.ProviderInput{
		Name:  name,
		Type:  provider.TypeFake,
		Zones: &zones,
	})
	if err != nil {
		t.Fatalf("seed fake dns provider: %v", err)
	}
	return p.ID
}

func (e *exposureTestEnv) seedACMEAccount(t *testing.T) string {
	t.Helper()
	acc, err := e.acmeSvc.CreateAccount(context.Background(), "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir",
		Email:        "admin@example.com",
	})
	if err != nil {
		t.Fatalf("seed acme account: %v", err)
	}
	return acc.ID
}

func (e *exposureTestEnv) seedFRPServer(t *testing.T, name, tokenVal string, running bool) (serverID, secretID string) {
	t.Helper()
	sec, err := e.secretSvc.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
		Name:  "frp-tok-" + name,
		Kind:  secret.KindFRP,
		Value: tokenVal,
	})
	if err != nil {
		t.Fatalf("seed frp secret: %v", err)
	}
	en := true
	autoStart := false
	srv, err := e.tunnelSvc.CreateServer(context.Background(), "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       name,
		ServerAddr: "198.51.100.10",
		ServerPort: 7000,
		AuthMethod: "token",
		AuthSecret: sec.ID,
		Enabled:    &en,
		AutoStart:  &autoStart,
	})
	if err != nil {
		t.Fatalf("seed frp server: %v", err)
	}
	plan, err := e.tunnelSvc.PreviewPendingChanges(context.Background(), "admin", srv.ID)
	if err != nil {
		t.Fatalf("preview seed frp server: %v", err)
	}
	if _, err := e.tunnelSvc.ApplyPendingPlan(context.Background(), "admin", "127.0.0.1", plan.PlanID); err != nil {
		t.Fatalf("apply seed frp server: %v", err)
	}
	e.tunnelWrap.setRunning(srv.ID, running)
	return srv.ID, sec.ID
}

func (e *exposureTestEnv) seedBasicAuthSecret(t *testing.T, name, userPass string) string {
	t.Helper()
	sec, err := e.secretSvc.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
		Name:  name,
		Kind:  secret.KindBasicAuth,
		Value: userPass,
	})
	if err != nil {
		t.Fatalf("seed basic_auth secret: %v", err)
	}
	return sec.ID
}

func (e *exposureTestEnv) seedService(t *testing.T, name, scheme, host string, port int) *exposure.ServiceDTO {
	t.Helper()
	dto, err := e.expSvc.CreateService(context.Background(), "admin", "127.0.0.1", exposure.ServiceInput{
		Name:   name,
		Scheme: scheme,
		Host:   host,
		Port:   port,
	})
	if err != nil {
		t.Fatalf("seed service %s: %v", name, err)
	}
	return dto
}

func (e *exposureTestEnv) seedValidCert(t *testing.T, accountID, providerID string, domains []string, ownedBy string) string {
	t.Helper()
	certPEM, keyPEM := generateTestSelfSignedCert(t, domains, e.nowFn().Add(-time.Hour), e.nowFn().Add(60*24*time.Hour))
	keySec, err := e.secretSvc.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
		Name:  "tls-key-" + domains[0],
		Kind:  secret.KindTLSKey,
		Value: string(keyPEM),
	})
	if err != nil {
		t.Fatalf("create cert key secret: %v", err)
	}
	col, err := e.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		t.Fatal(err)
	}
	rec := core.NewRecord(col)
	rec.Set("domains", fmt.Sprintf(`["%s"]`, domains[0]))
	rec.Set("account", accountID)
	rec.Set("dns_provider", providerID)
	rec.Set("key_type", acme.KeyTypeEC256)
	rec.Set("status", acme.StatusValid)
	rec.Set("cert_pem", string(certPEM))
	rec.Set("key", keySec.ID)
	rec.Set("not_after", e.nowFn().Add(60*24*time.Hour).UTC().Format(time.RFC3339))
	rec.Set("deploy_ingress", true)
	rec.Set("owned_by", ownedBy)
	if err := e.app.Save(rec); err != nil {
		t.Fatalf("save valid cert: %v", err)
	}
	return rec.Id
}

func (e *exposureTestEnv) applyAndWait(t *testing.T, exposureID, planID string, confirmOverwrite bool) *exposure.JobDTO {
	t.Helper()
	accepted, err := e.expSvc.ApplyPlan(context.Background(), "admin", "127.0.0.1", exposureID, planID, exposure.ApplyRequest{
		ConfirmOverwrite: confirmOverwrite,
	})
	if err != nil {
		t.Fatalf("ApplyPlan(%s): %v", planID, err)
	}
	if accepted.Status != exposure.JobStatusRunning {
		t.Fatalf("expected initial job status running, got %q", accepted.Status)
	}
	return e.waitJob(t, accepted.JobID)
}

func (e *exposureTestEnv) waitJob(t *testing.T, jobID string) *exposure.JobDTO {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		j, err := e.expSvc.GetJob(jobID)
		if err != nil {
			t.Fatalf("GetJob(%s): %v", jobID, err)
		}
		if j.Status != exposure.JobStatusRunning {
			return j
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for job %s", jobID)
	return nil
}

func generateTestSelfSignedCert(t *testing.T, domains []string, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: domains[0]},
		DNSNames:     domains,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func intPtr(v int) *int    { return &v }
func boolPtr(v bool) *bool { return &v }
