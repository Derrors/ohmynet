package acme_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/miekg/dns"
)

type staticACMETestSysNet struct{}

func (staticACMETestSysNet) Links() ([]netx.LinkInfo, error) {
	return []netx.LinkInfo{{Index: 2, Name: "eth0", Type: "device", IsUp: true}}, nil
}
func (staticACMETestSysNet) Addrs(string) ([]netx.IPAddrInfo, error) {
	return []netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8::10"), PrefixLen: 64, Scope: netx.ScopeGlobal, Permanent: true},
	}, nil
}
func (staticACMETestSysNet) Routes(table, family int) ([]netx.RouteInfo, error) {
	if table != 0 && table != netx.RouteTableMain {
		return nil, nil
	}
	if family == netx.FamilyV6 {
		return nil, nil
	}
	return []netx.RouteInfo{
		{Table: netx.RouteTableMain, Family: netx.FamilyV4, Dst: netip.MustParsePrefix("0.0.0.0/0"), IsDefault: true, Gw: netip.MustParseAddr("192.168.1.1"), Src: netip.MustParseAddr("192.168.1.10"), LinkIndex: 2, LinkName: "eth0", Metric: 100},
	}, nil
}
func (staticACMETestSysNet) Rules(int) ([]netx.RuleInfo, error) { return nil, nil }
func (staticACMETestSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{LinkIndex: 2, LinkName: "eth0", Gw: netip.MustParseAddr("192.168.1.1"), Src: netip.MustParseAddr("192.168.1.10"), Table: netx.RouteTableMain}, nil
}
func (staticACMETestSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return nil, nil }

type dbTestDNSProviderReader struct {
	app core.App
}

func (r dbTestDNSProviderReader) GetDNSProviderInfo(_ context.Context, id string) (*acme.DNSProviderInfo, error) {
	rec, err := r.app.FindRecordById(collections.CollectionDNSProviders, strings.TrimSpace(id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, acme.ErrNotFound
		}
		return nil, err
	}
	return &acme.DNSProviderInfo{
		ID:           rec.Id,
		Name:         rec.GetString("name"),
		Type:         rec.GetString("type"),
		CredentialID: rec.GetString("credential"),
	}, nil
}

func (r dbTestDNSProviderReader) ListDNSProviderInfos(_ context.Context) ([]acme.DNSProviderInfo, error) {
	col, err := r.app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := r.app.RecordQuery(col).All(&recs); err != nil {
		return nil, err
	}
	out := make([]acme.DNSProviderInfo, 0, len(recs))
	for _, rec := range recs {
		out = append(out, acme.DNSProviderInfo{
			ID:           rec.Id,
			Name:         rec.GetString("name"),
			Type:         rec.GetString("type"),
			CredentialID: rec.GetString("credential"),
		})
	}
	return out, nil
}

type dbTestIngressHostnameReader struct {
	app core.App
}

func (r dbTestIngressHostnameReader) ListIngressHostnames(_ context.Context) ([]string, error) {
	col, err := r.app.FindCollectionByNameOrId(collections.CollectionIngressRoutes)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := r.app.RecordQuery(col).OrderBy("hostname ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(recs))
	for _, rec := range recs {
		if h := strings.TrimSpace(rec.GetString("hostname")); h != "" {
			out = append(out, h)
		}
	}
	return out, nil
}

type acmeTestEnv struct {
	app        *core.BaseApp
	secrets    *secret.Service
	auditSvc   *audit.Service
	reconciler *reconcile.Executor
	fakeStore  *provider.FakeStore
	registry   *provider.Registry
	netMgr     *netx.Manager
	clockMu    sync.Mutex
	now        time.Time
}

func newACMETestEnv(t *testing.T, netMgr *netx.Manager) *acmeTestEnv {
	t.Helper()
	dir := t.TempDir()
	app := pbtest.NewAppAt(t, dir)

	auditSvc := audit.NewService(app, nil)
	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatalf("master key: %v", err)
	}
	key := &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}
	secSvc, err := secret.NewService(app, key, auditSvc)
	if err != nil {
		t.Fatalf("secret service: %v", err)
	}
	recExec := reconcile.NewExecutor(auditSvc)
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{})
	}
	fakeStore := provider.NewFakeStore()
	reg := provider.NewRegistry(provider.RegistryConfig{
		NetMgr:     netMgr,
		EnableFake: true,
		FakeStore:  fakeStore,
	})

	return &acmeTestEnv{
		app:        app,
		secrets:    secSvc,
		auditSvc:   auditSvc,
		reconciler: recExec,
		fakeStore:  fakeStore,
		registry:   reg,
		netMgr:     netMgr,
		now:        time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC),
	}
}

func (e *acmeTestEnv) nowFn() time.Time {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	return e.now
}

func (e *acmeTestEnv) advance(d time.Duration) {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	e.now = e.now.Add(d)
}

func (e *acmeTestEnv) setNow(ts time.Time) {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	e.now = ts
}

func (e *acmeTestEnv) createFakeDNSProvider(t *testing.T, name string) string {
	t.Helper()
	col, err := e.app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	if err != nil {
		t.Fatal(err)
	}
	rec := core.NewRecord(col)
	rec.Set("name", name)
	rec.Set("type", provider.TypeFake)
	rec.Set("enabled", true)
	if err := e.app.Save(rec); err != nil {
		t.Fatal(err)
	}
	return rec.Id
}

func generateTestCertPair(t *testing.T, domains []string, notBefore, notAfter time.Time) ([]byte, []byte) {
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
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestNormalizeDomainsAndChallengeRecords(t *testing.T) {
	got, err := acme.NormalizeDomains([]string{" Example.COM. ", "*.example.com", "example.com", "App.Example.com."})
	if err != nil {
		t.Fatalf("NormalizeDomains failed: %v", err)
	}
	want := []string{"example.com", "*.example.com", "app.example.com"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}

	challenges := acme.ChallengeRecordsForDomains(got)
	wantCh := []string{"_acme-challenge.example.com", "_acme-challenge.app.example.com"}
	if strings.Join(challenges, ",") != strings.Join(wantCh, ",") {
		t.Fatalf("challenges = %v, want %v", challenges, wantCh)
	}

	for _, bad := range []string{"", "localhost", "192.0.2.1", "*.*.example.com", "a.*.example.com", "bad domain.com"} {
		if _, err := acme.NormalizeDomains([]string{bad}); err == nil {
			t.Fatalf("expected invalid domain %q to be rejected", bad)
		}
	}
}

func TestExportCertificateTraversalSymlinksAndPermissions(t *testing.T) {
	rootDir := t.TempDir()
	outsideDir := t.TempDir()
	certPEM, keyPEM := generateTestCertPair(t, []string{"export.example.com"}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))

	// 1. 未设置导出根目录时禁用
	if _, err := acme.ExportCertificate("", "app", certPEM, keyPEM); !errors.Is(err, acme.ErrExportDisabled) {
		t.Fatalf("expected ErrExportDisabled when exportRoot empty, got %v", err)
	}

	// 2. 拒绝 .. 路径穿越和绝对路径
	for _, badPath := range []string{
		"../escape",
		"sub/../../escape",
		"/etc/ssl/evil",
		outsideDir,
		".",
		"",
		`sub\..\evil`,
	} {
		if _, err := acme.ExportCertificate(rootDir, badPath, certPEM, keyPEM); !errors.Is(err, acme.ErrUnsafeExportPath) {
			t.Fatalf("expected ErrUnsafeExportPath for %q, got %v", badPath, err)
		}
	}

	// 3. 拒绝指向根目录之外的符号链接目录
	symlinkDir := filepath.Join(rootDir, "link-out")
	if err := os.Symlink(outsideDir, symlinkDir); err != nil {
		t.Fatalf("create dir symlink: %v", err)
	}
	if _, err := acme.ExportCertificate(rootDir, "link-out", certPEM, keyPEM); !errors.Is(err, acme.ErrUnsafeExportPath) {
		t.Fatalf("expected ErrUnsafeExportPath for symlink dir escaping root, got %v", err)
	}
	if _, err := acme.ExportCertificate(rootDir, "link-out/nested", certPEM, keyPEM); !errors.Is(err, acme.ErrUnsafeExportPath) {
		t.Fatalf("expected ErrUnsafeExportPath for nested path under escaping symlink, got %v", err)
	}

	// 4. 拒绝目标文件 privkey.pem 为符号链接
	safeDir := filepath.Join(rootDir, "file-link")
	if err := os.MkdirAll(safeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, "stolen.pem"), filepath.Join(safeDir, "privkey.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := acme.ExportCertificate(rootDir, "file-link", certPEM, keyPEM); !errors.Is(err, acme.ErrUnsafeExportPath) {
		t.Fatalf("expected ErrUnsafeExportPath when privkey.pem is a symlink, got %v", err)
	}

	// 5. 合法相对路径成功原子导出，且权限严格为 0600
	outDir, err := acme.ExportCertificate(rootDir, "apps/web", certPEM, keyPEM)
	if err != nil {
		t.Fatalf("valid export failed: %v", err)
	}
	for _, pair := range []struct {
		name string
		want []byte
	}{
		{"fullchain.pem", certPEM},
		{"privkey.pem", keyPEM},
	} {
		p := filepath.Join(outDir, pair.name)
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected mode 0600 for %s, got %o", pair.name, fi.Mode().Perm())
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(pair.want) {
			t.Fatalf("content mismatch for %s", pair.name)
		}
	}
}

func TestPendingTXTCleanupOnFailureAndStartup(t *testing.T) {
	env := newACMETestEnv(t, nil)
	dnsProvID := env.createFakeDNSProvider(t, "fake-dns")

	svc, err := acme.NewService(acme.ServiceConfig{
		App:              env.app,
		NetMgr:           env.netMgr,
		Secrets:          env.secrets,
		Audit:            env.auditSvc,
		Reconciler:       env.reconciler,
		Registry:         env.registry,
		DNSProviders:     dbTestDNSProviderReader{app: env.app},
		IngressHostnames: dbTestIngressHostnameReader{app: env.app},
		Now:              env.nowFn,
		RegisterAccountFunc: func(_ context.Context, dirURL, _, _ string, _ crypto.PrivateKey) (string, error) {
			return dirURL + "/acct/1", nil
		},
		IssueFunc: func(ctx context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			// 模拟在失败路径上已写入 2 条同 FQDN TXT 且持久化了 pending 记录，随后签发失败
			col, err := env.app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
			if err != nil {
				return nil, err
			}
			for _, val := range []string{"fail-txt-1", "fail-txt-2"} {
				r := core.NewRecord(col)
				r.Set("provider", req.ProviderID)
				r.Set("zone", "example.com")
				r.Set("fqdn", "_acme-challenge.example.com")
				r.Set("value", val)
				r.Set("cert_id", req.CertID)
				if err := env.app.Save(r); err != nil {
					return nil, err
				}
				if err := req.TXTProvider.AddTXT(ctx, "example.com", "_acme-challenge.example.com", val, 60); err != nil {
					return nil, err
				}
			}
			return nil, errors.New("simulated CA authorization failure")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir",
		Email:        "ops@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"example.com", "*.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 预先种入一条无关 TXT 值，验证失败清理不会误删其他值
	env.fakeStore.Seed(dnsProvID, provider.Record{
		Zone:  "example.com",
		Name:  "_acme-challenge.example.com",
		Type:  "TXT",
		Value: "keep-other-txt-value",
		TTL:   60,
	})

	// 执行失败签发 -> 失败路径必须清理 fail-txt-1 与 fail-txt-2，并保留 keep-other-txt-value
	if _, err := svc.RenewNow(ctx, "admin", "127.0.0.1", cert.ID); err == nil {
		t.Fatalf("expected RenewNow to fail")
	}

	snap := env.fakeStore.Snapshot(dnsProvID)
	if len(snap) != 1 || snap[0].Value != "keep-other-txt-value" {
		t.Fatalf("expected only keep-other-txt-value after failure cleanup, got %+v", snap)
	}

	pendingCol, _ := env.app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
	var remPending []*core.Record
	_ = env.app.RecordQuery(pendingCol).All(&remPending)
	if len(remPending) != 0 {
		t.Fatalf("expected 0 pending TXT rows after failure cleanup, got %d", len(remPending))
	}

	// 模拟崩溃后重启残留的 acme_pending_txt，调用 CleanupAllPendingTXT 验证启动补清
	env.fakeStore.Seed(dnsProvID, provider.Record{
		Zone:  "example.com",
		Name:  "_acme-challenge.stale.example.com",
		Type:  "TXT",
		Value: "stale-after-crash",
		TTL:   60,
	})
	staleRec := core.NewRecord(pendingCol)
	staleRec.Set("provider", dnsProvID)
	staleRec.Set("zone", "example.com")
	staleRec.Set("fqdn", "_acme-challenge.stale.example.com")
	staleRec.Set("value", "stale-after-crash")
	staleRec.Set("cert_id", cert.ID)
	if err := env.app.Save(staleRec); err != nil {
		t.Fatal(err)
	}

	if cleaned := svc.CleanupAllPendingTXT(ctx); cleaned != 1 {
		t.Fatalf("expected startup cleanup to remove 1 stale TXT record, got %d", cleaned)
	}
	snap2 := env.fakeStore.Snapshot(dnsProvID)
	if len(snap2) != 1 || snap2[0].Value != "keep-other-txt-value" {
		t.Fatalf("expected stale TXT removed and unrelated TXT preserved, got %+v", snap2)
	}
}

func TestAuthoritativeNSPropagationCheckViaNetx(t *testing.T) {
	// 启动两台本地权威 NS（ns1 与 ns2）和一台递归解析器（返回 example.com 的 NS 与 ns1/ns2 的 A 记录）
	var (
		ns1HasTXT atomic.Bool
		ns2HasTXT atomic.Bool
	)
	startUDP := func(handler dns.HandlerFunc) (string, int) {
		t.Helper()
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &dns.Server{PacketConn: pc, Handler: handler}
		go func() { _ = srv.ActivateAndServe() }()
		t.Cleanup(func() { _ = srv.Shutdown() })
		addr := pc.LocalAddr().(*net.UDPAddr)
		return addr.String(), addr.Port
	}

	nsHandler := func(hasFlag *atomic.Bool) dns.HandlerFunc {
		return func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			for _, q := range r.Question {
				if q.Qtype == dns.TypeTXT && strings.EqualFold(q.Name, "_acme-challenge.app.example.com.") && hasFlag.Load() {
					m.Answer = append(m.Answer, &dns.TXT{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
						Txt: []string{"expected-challenge-token"},
					})
				}
			}
			_ = w.WriteMsg(m)
		}
	}

	ns1Addr, _ := startUDP(nsHandler(&ns1HasTXT))
	ns2Addr, _ := startUDP(nsHandler(&ns2HasTXT))

	// 测试单权威覆盖（authNSOverride）：未写入前 false，写入后 true
	netMgr := netx.NewManager(netx.Config{
		Sys:          staticACMETestSysNet{},
		DNSUpstreams: []string{ns1Addr},
	})
	valsBefore, err := netMgr.Resolver(3*time.Second).LookupTXTAtServer(context.Background(), ns1Addr, "_acme-challenge.app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(valsBefore) != 0 {
		t.Fatalf("expected empty TXT before set, got %v", valsBefore)
	}
	ns1HasTXT.Store(true)
	valsAfter, err := netMgr.Resolver(3*time.Second).LookupTXTAtServer(context.Background(), ns1Addr, "_acme-challenge.app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(valsAfter) != 1 || valsAfter[0] != "expected-challenge-token" {
		t.Fatalf("expected TXT on ns1, got %v", valsAfter)
	}
	ns2HasTXT.Store(false)
	valsNS2, err := netMgr.Resolver(3*time.Second).LookupTXTAtServer(context.Background(), ns2Addr, "_acme-challenge.app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(valsNS2) != 0 {
		t.Fatalf("expected empty TXT on ns2, got %v", valsNS2)
	}
}

func TestRenewalSchedulerThresholdBackoffDailyLimitAndSentinel(t *testing.T) {
	env := newACMETestEnv(t, nil)
	dnsProvID := env.createFakeDNSProvider(t, "fake-dns")
	exportRoot := t.TempDir()

	var (
		mu          sync.Mutex
		shouldFail  bool
		issueCalls  int
		reloadCalls int
	)

	svc, err := acme.NewService(acme.ServiceConfig{
		App:              env.app,
		NetMgr:           env.netMgr,
		Secrets:          env.secrets,
		Audit:            env.auditSvc,
		Reconciler:       env.reconciler,
		Registry:         env.registry,
		DNSProviders:     dbTestDNSProviderReader{app: env.app},
		IngressHostnames: dbTestIngressHostnameReader{app: env.app},
		ExportRoot:       exportRoot,
		Now:              env.nowFn,
		OnCertUpdated: func(_ context.Context) error {
			mu.Lock()
			reloadCalls++
			mu.Unlock()
			return nil
		},
		RegisterAccountFunc: func(_ context.Context, dirURL, _, _ string, _ crypto.PrivateKey) (string, error) {
			return dirURL + "/acct/sched", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			mu.Lock()
			issueCalls++
			fail := shouldFail
			mu.Unlock()
			if fail {
				return nil, errors.New("simulated transient DNS failure")
			}
			now := env.nowFn()
			certPEM, keyPEM := generateTestCertPair(t, req.Domains, now.Add(-time.Hour), now.Add(90*24*time.Hour))
			return &acme.IssueResult{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir",
		Email:        "renew@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	deploy := true
	exportSub := "renew-app"
	cert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"renew.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
		DeployIngress: &deploy,
		ExportDir:     &exportSub,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 手动预览 -> 应用签发
	preview, err := svc.PreviewIssue(ctx, cert.ID)
	if err != nil {
		t.Fatalf("PreviewIssue: %v", err)
	}
	rep, err := svc.ApplyIssue(ctx, "admin", "127.0.0.1", cert.ID, preview.PlanID)
	if err != nil || rep == nil || !rep.Success {
		t.Fatalf("ApplyIssue failed: err=%v rep=%+v", err, rep)
	}

	issued, err := svc.GetCertificate(ctx, cert.ID)
	if err != nil {
		t.Fatal(err)
	}
	if issued.Status != acme.StatusValid || issued.KeyID == "" {
		t.Fatalf("expected valid cert with key ID, got %+v", issued)
	}
	firstKeyID := issued.KeyID
	if reloadCalls != 1 {
		t.Fatalf("expected OnCertUpdated called once, got %d", reloadCalls)
	}

	// 哨兵检查（C3）：解密私钥内容，确认 API、Plan、审计中绝不出现私钥或账户私钥
	tlsKeyPlain, err := env.secrets.Resolve(secret.WithCaller(ctx, "acme"), issued.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	accKeyPlain, err := env.secrets.Resolve(secret.WithCaller(ctx, "acme"), acc.KeyID)
	if err != nil {
		t.Fatal(err)
	}
	// 取私钥 PEM 中间一段作为哨兵
	keyLines := strings.Split(strings.TrimSpace(tlsKeyPlain), "\n")
	tlsSentinel := keyLines[len(keyLines)/2]
	accLines := strings.Split(strings.TrimSpace(accKeyPlain), "\n")
	accSentinel := accLines[len(accLines)/2]

	allAccs, _ := svc.ListAccounts(ctx)
	allCerts, _ := svc.ListCertificates(ctx)
	auditCol, _ := env.app.FindCollectionByNameOrId(collections.CollectionAuditLogs)
	var auditRecs []*core.Record
	_ = env.app.RecordQuery(auditCol).All(&auditRecs)
	var auditSummaries []map[string]any
	for _, ar := range auditRecs {
		auditSummaries = append(auditSummaries, map[string]any{
			"actor":  ar.GetString("actor"),
			"action": ar.GetString("action"),
			"target": ar.GetString("target"),
			"result": ar.GetString("result"),
			"detail": ar.GetString("detail"),
		})
	}
	blob, _ := json.Marshal(map[string]any{
		"accounts": allAccs,
		"certs":    allCerts,
		"preview":  preview,
		"report":   rep,
		"audit":    auditSummaries,
	})
	if strings.Contains(string(blob), tlsSentinel) || strings.Contains(string(blob), accSentinel) || strings.Contains(string(blob), "PRIVATE KEY") {
		t.Fatalf("PRIVATE KEY leaked in ACME API / Plan / audit output!")
	}

	// 2. 有效期还剩 90 天（> 30 天阈值）：自动续签应跳过
	sum := svc.RenewDueCertificates(ctx)
	if sum.Attempted != 0 {
		t.Fatalf("expected 0 renewal attempts at 90d remaining, got %+v", sum)
	}

	// 3. 推进到到期前 25 天（<= 30 天阈值），并开启失败模式 -> 测试指数退避与每日 4 次上限
	env.advance(65 * 24 * time.Hour) // 现在是新的一天（+65d，当日尝试计数自动归零）
	mu.Lock()
	shouldFail = true
	mu.Unlock()

	// 第 1 次失败 -> 退避 1h
	sum = svc.RenewDueCertificates(ctx)
	if sum.Attempted != 1 || sum.Failed != 1 {
		t.Fatalf("attempt #1 expected 1 failed, got %+v", sum)
	}
	// 30 分钟内再巡检 -> 仍在退避期，必须跳过
	env.advance(30 * time.Minute)
	if s2 := svc.RenewDueCertificates(ctx); s2.Attempted != 0 {
		t.Fatalf("expected skip during 1h backoff, got %+v", s2)
	}

	// 再推进 31 分钟（累计 > 1h）-> 第 2 次失败 -> 退避 2h
	env.advance(31 * time.Minute)
	if s3 := svc.RenewDueCertificates(ctx); s3.Attempted != 1 || s3.Failed != 1 {
		t.Fatalf("attempt #2 expected 1 failed, got %+v", s3)
	}
	// 1h59m 内跳过
	env.advance(119 * time.Minute)
	if s4 := svc.RenewDueCertificates(ctx); s4.Attempted != 0 {
		t.Fatalf("expected skip during 2h backoff, got %+v", s4)
	}

	// 推进 2m（> 2h）-> 第 3 次失败 -> 退避 4h
	env.advance(2 * time.Minute)
	if s5 := svc.RenewDueCertificates(ctx); s5.Attempted != 1 || s5.Failed != 1 {
		t.Fatalf("attempt #3 expected 1 failed, got %+v", s5)
	}

	// 推进 4h1m -> 第 4 次失败（达到每日 4 次上限！）
	env.advance(4*time.Hour + time.Minute)
	if s6 := svc.RenewDueCertificates(ctx); s6.Attempted != 1 || s6.Failed != 1 {
		t.Fatalf("attempt #4 expected 1 failed, got %+v", s6)
	}

	// 同日内再推进（仍未跨 UTC 日，虽然超过了退避？注意现在约 12:00 + 7h = 19:00 UTC，推进 4h = 23:00 UTC）
	// 即使再手动推进到同一天 23:50 UTC，由于当日已有 4 次尝试，必须被每日上限阻断！
	// 强制把 next_attempt_at 调早，专门验证 daily_attempts==4 单独拦截
	certRec, _ := env.app.FindRecordById(collections.CollectionCertificates, cert.ID)
	certRec.Set("next_attempt_at", env.nowFn().Add(-time.Minute).UTC().Format(time.RFC3339))
	_ = env.app.Save(certRec)
	if sCap := svc.RenewDueCertificates(ctx); sCap.Attempted != 0 {
		t.Fatalf("expected daily limit (4/day) to block 5th attempt on same UTC day, got %+v", sCap)
	}

	// 仍在有效期内，status 必须保持 valid（不中断正在服务的 ingress）且有 last_error
	duringFail, _ := svc.GetCertificate(ctx, cert.ID)
	if duringFail.Status != acme.StatusValid || duringFail.LastError == "" {
		t.Fatalf("expected valid status with last_error during transient renewal failure, got %+v", duringFail)
	}

	// 4. 校验退避封顶：ComputeBackoff(6..10) 全部为 24h
	if acme.ComputeBackoff(1) != time.Hour || acme.ComputeBackoff(2) != 2*time.Hour ||
		acme.ComputeBackoff(3) != 4*time.Hour || acme.ComputeBackoff(4) != 8*time.Hour ||
		acme.ComputeBackoff(5) != 16*time.Hour || acme.ComputeBackoff(6) != 24*time.Hour ||
		acme.ComputeBackoff(10) != 24*time.Hour {
		t.Fatalf("unexpected backoff progression")
	}

	// 5. 推进到次日 UTC，恢复成功模式 -> 自动续签成功，旧私钥被替换并删除，审计记录 actor=system:scheduler
	env.advance(24 * time.Hour)
	mu.Lock()
	shouldFail = false
	mu.Unlock()

	sumOK := svc.RenewDueCertificates(ctx)
	if sumOK.Attempted != 1 || sumOK.Succeeded != 1 {
		t.Fatalf("expected scheduled renewal to succeed next day, got %+v", sumOK)
	}
	renewed, _ := svc.GetCertificate(ctx, cert.ID)
	if renewed.Status != acme.StatusValid || renewed.FailCount != 0 || renewed.LastError != "" || renewed.KeyID == firstKeyID {
		t.Fatalf("unexpected renewed cert state: %+v", renewed)
	}
	if _, err := env.secrets.Get(ctx, firstKeyID); err == nil {
		t.Fatalf("expected old TLS private key secret %s to be deleted after DB update", firstKeyID)
	}
	if reloadCalls != 2 {
		t.Fatalf("expected OnCertUpdated called twice, got %d", reloadCalls)
	}

	// 确认审计日志包含 system:scheduler 执行记录
	var auditRecsAfter []*core.Record
	_ = env.app.RecordQuery(auditCol).All(&auditRecsAfter)
	foundScheduler := false
	for _, lg := range auditRecsAfter {
		if lg.GetString("actor") == "system:scheduler" && lg.GetString("result") == audit.ResultOK {
			foundScheduler = true
			break
		}
	}
	if !foundScheduler {
		t.Fatalf("expected audit log entry from system:scheduler on renewal")
	}
}

func TestSchedulerStartRunsInitialCheckWithoutWaiting12Hours(t *testing.T) {
	env := newACMETestEnv(t, nil)
	dnsProvID := env.createFakeDNSProvider(t, "fake-start")

	var issuedCount atomic.Int32
	renewedCh := make(chan struct{}, 2)

	svc, err := acme.NewService(acme.ServiceConfig{
		App:                env.app,
		NetMgr:             env.netMgr,
		Secrets:            env.secrets,
		Audit:              env.auditSvc,
		Reconciler:         env.reconciler,
		Registry:           env.registry,
		DNSProviders:       dbTestDNSProviderReader{app: env.app},
		IngressHostnames:   dbTestIngressHostnameReader{app: env.app},
		Now:                env.nowFn,
		InitialRenewDelay:  20 * time.Millisecond,
		RenewCheckInterval: 12 * time.Hour,
		RegisterAccountFunc: func(_ context.Context, _, _, _ string, _ crypto.PrivateKey) (string, error) {
			return "https://acme.example.test/acct/start", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			c := issuedCount.Add(1)
			days := 15
			if c > 1 {
				days = 90
			}
			certPEM, keyPEM := generateTestCertPair(t, req.Domains, env.nowFn(), env.nowFn().Add(time.Duration(days)*24*time.Hour))
			if c > 1 {
				select {
				case renewedCh <- struct{}{}:
				default:
				}
			}
			return &acme.IssueResult{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir",
	})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"startup-renew.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
	})
	if err != nil {
		t.Fatal(err)
	}
	prev, err := svc.PreviewIssue(ctx, cert.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyIssue(ctx, "admin", "127.0.0.1", cert.ID, prev.PlanID); err != nil {
		t.Fatal(err)
	}

	svc.SetOnCertUpdated(func(context.Context) error { return nil })
	svc.RegisterAccountRefChecker(func(context.Context, string) ([]string, error) { return nil, nil })

	runCtx, cancel := context.WithCancel(context.Background())
	if err := svc.Start(runCtx); err != nil {
		t.Fatalf("svc.Start: %v", err)
	}
	defer func() {
		cancel()
		svc.Stop()
	}()

	select {
	case <-renewedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("expected Start() initial delayed check to renew expiring cert without waiting 12h")
	}
}

func TestUpdateCertificateStatusResetPartialExportConcurrentEditAndStrictApply(t *testing.T) {
	env := newACMETestEnv(t, nil)
	dnsProvID := env.createFakeDNSProvider(t, "fake-m6m9")
	exportRoot := t.TempDir()

	inIssueCh := make(chan struct{})
	releaseIssueCh := make(chan struct{})
	var blockIssue atomic.Bool
	var reloads atomic.Int32

	svc, err := acme.NewService(acme.ServiceConfig{
		App:              env.app,
		NetMgr:           env.netMgr,
		Secrets:          env.secrets,
		Audit:            env.auditSvc,
		Reconciler:       env.reconciler,
		Registry:         env.registry,
		DNSProviders:     dbTestDNSProviderReader{app: env.app},
		IngressHostnames: dbTestIngressHostnameReader{app: env.app},
		ExportRoot:       exportRoot,
		Now:              env.nowFn,
		OnCertUpdated: func(_ context.Context) error {
			reloads.Add(1)
			return nil
		},
		RegisterAccountFunc: func(_ context.Context, _, _, _ string, _ crypto.PrivateKey) (string, error) {
			return "https://acme.example.test/acct/m6m9", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			if blockIssue.Load() {
				close(inIssueCh)
				<-releaseIssueCh
			}
			certPEM, keyPEM := generateTestCertPair(t, req.Domains, env.nowFn(), env.nowFn().Add(90*24*time.Hour))
			return &acme.IssueResult{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	// S5: custom CA 仅允许 https 且规范化尾斜杠
	if _, _, err := acme.DirectoryURLForCA(acme.CACustom, "http://127.0.0.1:14000/dir"); !errors.Is(err, acme.ErrInvalidInput) {
		t.Fatalf("expected http custom directory_url rejected, got %v", err)
	}
	_, normURL, err := acme.DirectoryURLForCA(acme.CACustom, "https://PEBBLE.TEST:14000/dir/")
	if err != nil || normURL != "https://pebble.test:14000/dir" {
		t.Fatalf("expected normalized https directory_url, got %q err=%v", normURL, err)
	}

	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir/",
	})
	if err != nil {
		t.Fatal(err)
	}

	initDir := "initial-export"
	deployTrue := true
	cert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"a.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
		DeployIngress: &deployTrue,
		ExportDir:     &initDir,
	})
	if err != nil {
		t.Fatal(err)
	}

	// M11: ApplyIssue 不带 plan_id 必须报错，绝不跳过预览
	if _, err := svc.ApplyIssue(ctx, "admin", "127.0.0.1", cert.ID, ""); !errors.Is(err, acme.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when ApplyIssue called without plan_id, got %v", err)
	}

	// M9: 签发期间并发修改 export_dir，签发结束后修改不得丢失且会导出到新目录
	blockIssue.Store(true)
	prev, err := svc.PreviewIssue(ctx, cert.ID)
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 1)
	go func() {
		_, applyErr := svc.ApplyIssue(ctx, "admin", "127.0.0.1", cert.ID, prev.PlanID)
		errCh <- applyErr
	}()

	<-inIssueCh
	updatedDir := "concurrent-export"
	if _, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", cert.ID, acme.CertificateInput{
		ExportDir: &updatedDir,
	}); err != nil {
		t.Fatalf("concurrent UpdateCertificate failed: %v", err)
	}
	close(releaseIssueCh)
	if applyErr := <-errCh; applyErr != nil {
		t.Fatalf("ApplyIssue failed: %v", applyErr)
	}

	afterIssue, err := svc.GetCertificate(ctx, cert.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterIssue.Status != acme.StatusValid || afterIssue.ExportDir != updatedDir {
		t.Fatalf("concurrent export_dir edit lost after issuance: status=%s export_dir=%q", afterIssue.Status, afterIssue.ExportDir)
	}
	if _, err := os.Stat(filepath.Join(exportRoot, updatedDir, "fullchain.pem")); err != nil {
		t.Fatalf("expected cert exported to updated export_dir %q: %v", updatedDir, err)
	}

	// S8: 部分更新省略 ExportDir 时保留原值
	deployFalse := false
	partialUpd, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", cert.ID, acme.CertificateInput{
		DeployIngress: &deployFalse,
	})
	if err != nil {
		t.Fatal(err)
	}
	if partialUpd.ExportDir != updatedDir {
		t.Fatalf("omitting export_dir in UpdateCertificate should preserve %q, got %q", updatedDir, partialUpd.ExportDir)
	}

	// R2/M6: 修改 domains 后状态重置为 pending 且返回 EffectiveOnNextIssue=true；旧证仍保留给 ingress 按 Leaf SAN 服务旧域名
	reUpd, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", cert.ID, acme.CertificateInput{
		Domains: []string{"b.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if reUpd.Status != acme.StatusPending || !reUpd.EffectiveOnNextIssue {
		t.Fatalf("expected status=pending and effective_on_next_issue=true after changing domains, got status=%q eff=%v", reUpd.Status, reUpd.EffectiveOnNextIssue)
	}

	// M11: RenewNow 可以不经预览直接执行签发
	blockIssue.Store(false)
	if rep, err := svc.RenewNow(ctx, "admin", "127.0.0.1", cert.ID); err != nil || rep == nil || !rep.Success {
		t.Fatalf("expected RenewNow to succeed without plan_id, got rep=%+v err=%v", rep, err)
	}

	// R2 裁定：只改 key_type 时保持 valid 状态、不卸载证书，并返回 EffectiveOnNextIssue=true
	reloadsBeforeKey := reloads.Load()
	ktUpd, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", cert.ID, acme.CertificateInput{
		KeyType: acme.KeyTypeEC384,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ktUpd.Status != acme.StatusValid || !ktUpd.EffectiveOnNextIssue {
		t.Fatalf("R2: expected status=valid and effective_on_next_issue=true when only changing key_type, got status=%q eff=%v", ktUpd.Status, ktUpd.EffectiveOnNextIssue)
	}
	if reloads.Load() != reloadsBeforeKey {
		t.Fatalf("R2: changing only key_type must not trigger ingress unload/reload")
	}

	// M12: 通过 ddns.Service 删除被证书或 pending TXT 引用的 DNS 服务商必须被拒绝
	ddnsSvc, err := ddns.NewService(ddns.ServiceConfig{
		App:        env.app,
		NetMgr:     env.netMgr,
		Secrets:    env.secrets,
		Audit:      env.auditSvc,
		Reconciler: env.reconciler,
		Registry:   env.registry,
	})
	if err != nil {
		t.Fatal(err)
	}
	ddnsSvc.RegisterProviderRefCheckerForTest(func(c context.Context, pid string) ([]ddns.RefRecord, error) {
		refs, rErr := svc.FindDNSProviderReferences(c, pid)
		if rErr != nil {
			return nil, rErr
		}
		out := make([]ddns.RefRecord, 0, len(refs))
		for _, r := range refs {
			out = append(out, ddns.RefRecord{ID: r.ID, Zone: r.Zone, Name: r.Name, Type: r.Type})
		}
		return out, nil
	})

	// 1) 有证书引用 -> 拒绝删除
	if err := ddnsSvc.DeleteProvider(ctx, "admin", "127.0.0.1", dnsProvID); !errors.Is(err, ddns.ErrConflict) {
		t.Fatalf("expected ErrConflict deleting DNS provider referenced by certificate, got %v", err)
	}

	// 2) 删除证书但仍存在 acme_pending_txt -> 仍拒绝删除
	if _, err := svc.DeleteCertificate(ctx, "admin", "127.0.0.1", cert.ID); err != nil {
		t.Fatal(err)
	}
	pendingCol, _ := env.app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
	ptRec := core.NewRecord(pendingCol)
	ptRec.Set("provider", dnsProvID)
	ptRec.Set("zone", "example.com")
	ptRec.Set("fqdn", "_acme-challenge.b.example.com")
	ptRec.Set("value", "leftover-val")
	if err := env.app.Save(ptRec); err != nil {
		t.Fatal(err)
	}
	if err := ddnsSvc.DeleteProvider(ctx, "admin", "127.0.0.1", dnsProvID); !errors.Is(err, ddns.ErrConflict) {
		t.Fatalf("expected ErrConflict deleting DNS provider referenced by acme_pending_txt, got %v", err)
	}

	// 3) 清理 pending TXT 后即可正常删除
	_ = env.app.Delete(ptRec)
	if err := ddnsSvc.DeleteProvider(ctx, "admin", "127.0.0.1", dnsProvID); err != nil {
		t.Fatalf("expected DeleteProvider to succeed once no references remain, got %v", err)
	}
}

// TestPeriodicCleanupSkipsActiveIssueLockAndFreshTXT 验证 R1：
// 1. 正在签发中的证书（签发锁被占用）即使 TXT 已超过 propagationTimeout+5m 也不得被定时清理误删；
// 2. 创建时间未超过 propagationTimeout+5m 的新鲜记录即使无锁也不得被定时清理删除；
// 3. 签发结束释放锁且超龄后，定时清理能顺利清除并从远端移除。
func TestPeriodicCleanupSkipsActiveIssueLockAndFreshTXT(t *testing.T) {
	env := newACMETestEnv(t, nil)
	dnsProvID := env.createFakeDNSProvider(t, "fake-r1")

	inIssue := make(chan struct{})
	releaseIssue := make(chan struct{})

	svc, err := acme.NewService(acme.ServiceConfig{
		App:                env.app,
		NetMgr:             env.netMgr,
		Secrets:            env.secrets,
		Audit:              env.auditSvc,
		Reconciler:         env.reconciler,
		Registry:           env.registry,
		DNSProviders:       dbTestDNSProviderReader{app: env.app},
		IngressHostnames:   dbTestIngressHostnameReader{app: env.app},
		PropagationTimeout: 2 * time.Minute,
		Now:                env.nowFn,
		RegisterAccountFunc: func(_ context.Context, _, _, _ string, _ crypto.PrivateKey) (string, error) {
			return "https://acme.example.test/acct/r1", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			close(inIssue)
			<-releaseIssue
			certPEM, keyPEM := generateTestCertPair(t, req.Domains, env.nowFn(), env.nowFn().Add(90*24*time.Hour))
			return &acme.IssueResult{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir",
	})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"lock.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 插入一条与该证书关联的待清理 TXT（同步写入 fake DNS）
	const challengeFQDN = "_acme-challenge.lock.example.com"
	const challengeVal = "active-challenge-token"
	env.fakeStore.Seed(dnsProvID, provider.Record{
		Zone:  "example.com",
		Name:  challengeFQDN,
		Type:  "TXT",
		Value: challengeVal,
		TTL:   60,
	})

	pendingCol, err := env.app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
	if err != nil {
		t.Fatal(err)
	}
	ptRec := core.NewRecord(pendingCol)
	ptRec.Set("provider", dnsProvID)
	ptRec.Set("zone", "example.com")
	ptRec.Set("fqdn", challengeFQDN)
	ptRec.Set("value", challengeVal)
	ptRec.Set("cert_id", cert.ID)
	if err := env.app.Save(ptRec); err != nil {
		t.Fatal(err)
	}

	// 1. 新鲜记录（年龄 < propagationTimeout + 5m = 7m），即便无锁也不清理
	env.setNow(time.Now().UTC().Add(3 * time.Minute))
	if cleaned := svc.CleanupStalePendingTXT(ctx); cleaned != 0 {
		t.Fatalf("R1: expected 0 cleaned for fresh TXT record, got %d", cleaned)
	}
	if len(env.fakeStore.Snapshot(dnsProvID)) != 1 {
		t.Fatalf("R1: fresh TXT record should still exist in fake DNS")
	}

	// 2. 启动签发占用 cert.ID 的签发锁，并将时钟拨快 20 分钟（远超 7m），定时清理必须因 TryLock 失败而跳过
	errCh := make(chan error, 1)
	go func() {
		_, rErr := svc.RenewNow(ctx, "admin", "127.0.0.1", cert.ID)
		errCh <- rErr
	}()
	<-inIssue

	env.setNow(time.Now().UTC().Add(20 * time.Minute))
	if cleaned := svc.CleanupStalePendingTXT(ctx); cleaned != 0 {
		t.Fatalf("R1: expected 0 cleaned while issue lock is held, got %d", cleaned)
	}
	if len(env.fakeStore.Snapshot(dnsProvID)) != 1 {
		t.Fatalf("R1: active challenge TXT must NOT be deleted while issuance is running")
	}

	// 释放签发锁等待完成
	close(releaseIssue)
	if rErr := <-errCh; rErr != nil {
		t.Fatalf("RenewNow failed: %v", rErr)
	}

	// 3. 签发完成后再插入一条超龄陈旧孤儿 TXT（无签发锁占用），定时清理应成功清除
	env.fakeStore.Seed(dnsProvID, provider.Record{
		Zone:  "example.com",
		Name:  challengeFQDN,
		Type:  "TXT",
		Value: "stale-leftover-token",
		TTL:   60,
	})
	ptStale := core.NewRecord(pendingCol)
	ptStale.Set("provider", dnsProvID)
	ptStale.Set("zone", "example.com")
	ptStale.Set("fqdn", challengeFQDN)
	ptStale.Set("value", "stale-leftover-token")
	ptStale.Set("cert_id", cert.ID)
	if err := env.app.Save(ptStale); err != nil {
		t.Fatal(err)
	}
	env.setNow(time.Now().UTC().Add(30 * time.Minute))
	if cleaned := svc.CleanupStalePendingTXT(ctx); cleaned != 1 {
		t.Fatalf("R1: expected 1 cleaned for stale unlocked TXT, got %d", cleaned)
	}
	if len(env.fakeStore.Snapshot(dnsProvID)) != 0 {
		t.Fatalf("R1: stale TXT should have been removed from fake DNS, got %+v", env.fakeStore.Snapshot(dnsProvID))
	}
}

// TestDomainChangeFailureKeyTypeRetentionAndConcurrentKeyChange 验证证书变更边界场景：
// 1. 改 domains 后签发失败，状态不得回到 valid（保留 pending；从未成功签发过为 failed）；
// 2. 只改 key_type 后保持 valid，签发失败也保持 valid；
// 3. 签发期间并发修改 key_type，签发结束后状态必须为 pending（不得为 valid）。
func TestDomainChangeFailureKeyTypeRetentionAndConcurrentKeyChange(t *testing.T) {
	env := newACMETestEnv(t, nil)
	dnsProvID := env.createFakeDNSProvider(t, "fake-r2")

	var failNext atomic.Bool
	var blockOnce atomic.Bool
	inIssue := make(chan struct{})
	releaseIssue := make(chan struct{})

	svc, err := acme.NewService(acme.ServiceConfig{
		App:              env.app,
		NetMgr:           env.netMgr,
		Secrets:          env.secrets,
		Audit:            env.auditSvc,
		Reconciler:       env.reconciler,
		Registry:         env.registry,
		DNSProviders:     dbTestDNSProviderReader{app: env.app},
		IngressHostnames: dbTestIngressHostnameReader{app: env.app},
		Now:              env.nowFn,
		RegisterAccountFunc: func(_ context.Context, _, _, _ string, _ crypto.PrivateKey) (string, error) {
			return "https://acme.example.test/acct/r2", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			if blockOnce.CompareAndSwap(true, false) {
				close(inIssue)
				<-releaseIssue
			}
			if failNext.Load() {
				return nil, errors.New("simulated CA failure")
			}
			certPEM, keyPEM := generateTestCertPair(t, req.Domains, env.nowFn(), env.nowFn().Add(90*24*time.Hour))
			return &acme.IssueResult{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 先签发覆盖 a.example.com 的有效证书
	cert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"a.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RenewNow(ctx, "admin", "127.0.0.1", cert.ID); err != nil {
		t.Fatalf("initial issue failed: %v", err)
	}

	// 场景 1：改 domains 为 b.example.com -> status=pending -> 签发失败 -> 状态必须保持 pending，绝不得回到 valid
	upd, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", cert.ID, acme.CertificateInput{
		Domains: []string{"b.example.com"},
	})
	if err != nil || upd.Status != acme.StatusPending || !upd.EffectiveOnNextIssue {
		t.Fatalf("expected pending + effective_on_next_issue after domain edit, got %+v err=%v", upd, err)
	}
	failNext.Store(true)
	_, _ = svc.RenewNow(ctx, "admin", "127.0.0.1", cert.ID)
	afterFail, err := svc.GetCertificate(ctx, cert.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterFail.Status == acme.StatusValid || afterFail.Status != acme.StatusPending {
		t.Fatalf("R2: after domain change + failed issuance, status must stay pending (never valid), got %q", afterFail.Status)
	}

	// 从未成功签发过的草稿证书改 domains 后签发失败 -> status=failed
	freshDraft, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"never1.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = svc.UpdateCertificate(ctx, "admin", "127.0.0.1", freshDraft.ID, acme.CertificateInput{
		Domains: []string{"never2.example.com"},
	})
	_, _ = svc.RenewNow(ctx, "admin", "127.0.0.1", freshDraft.ID)
	draftAfterFail, _ := svc.GetCertificate(ctx, freshDraft.ID)
	if draftAfterFail.Status != acme.StatusFailed {
		t.Fatalf("R2: never-issued cert after failed issuance should be failed, got %q", draftAfterFail.Status)
	}

	// 先成功签发 b.example.com 使其变为 valid
	failNext.Store(false)
	if _, err := svc.RenewNow(ctx, "admin", "127.0.0.1", cert.ID); err != nil {
		t.Fatalf("issue b.example.com failed: %v", err)
	}

	// 场景 2：只改 key_type -> 保持 valid，即便重新签发失败也保持 valid（旧证仍覆盖 b.example.com）
	ktUpd, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", cert.ID, acme.CertificateInput{
		KeyType: acme.KeyTypeEC384,
	})
	if err != nil || ktUpd.Status != acme.StatusValid || !ktUpd.EffectiveOnNextIssue {
		t.Fatalf("R2: key_type-only edit should keep status=valid and set effective_on_next_issue, got %+v err=%v", ktUpd, err)
	}
	failNext.Store(true)
	_, _ = svc.RenewNow(ctx, "admin", "127.0.0.1", cert.ID)
	afterKTFail, _ := svc.GetCertificate(ctx, cert.ID)
	if afterKTFail.Status != acme.StatusValid {
		t.Fatalf("R2: key_type-only edit + failed reissue must preserve status=valid, got %q", afterKTFail.Status)
	}

	// 场景 3：签发期间并发修改 key_type -> Phase 3 写回时检测到配置变更，状态保持 pending（不得写成 valid）
	// 前述 4 次签发已触及当日 4 次上限，推进时钟跨过 UTC 次日以重置每日计数。
	env.advance(25 * time.Hour)
	failNext.Store(false)
	blockOnce.Store(true)
	doneCh := make(chan error, 1)
	go func() {
		_, rErr := svc.RenewNow(ctx, "admin", "127.0.0.1", cert.ID)
		doneCh <- rErr
	}()
	select {
	case <-inIssue:
	case rErr := <-doneCh:
		t.Fatalf("RenewNow exited before entering IssueFunc: %v", rErr)
	}
	if _, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", cert.ID, acme.CertificateInput{
		KeyType: acme.KeyTypeRSA2048,
	}); err != nil {
		t.Fatalf("concurrent key_type edit during issue failed: %v", err)
	}
	close(releaseIssue)
	if rErr := <-doneCh; rErr != nil {
		t.Fatalf("RenewNow with concurrent key_type edit failed: %v", rErr)
	}
	afterConcurrentKT, err := svc.GetCertificate(ctx, cert.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterConcurrentKT.Status == acme.StatusValid || afterConcurrentKT.Status != acme.StatusPending {
		t.Fatalf("R2: changing key_type during issuance must leave status=pending (not valid), got %q", afterConcurrentKT.Status)
	}
}

// TestDeleteDuringIssueAndSchedulerSkipAlreadyRenewed 验证并发删除与调度去重：
//  1. 签发期间删除证书，结束后不产生孤儿 tls_key 且不复活已删除记录；
//  2. 调度器在进入签发锁前证书已被并发续签为 90 天有效期，调度器重检后返回 StatusSkipped，
//     不重复签发，summary.Skipped 计数且 summary.Succeeded == 0。
func TestDeleteDuringIssueAndSchedulerSkipAlreadyRenewed(t *testing.T) {
	env := newACMETestEnv(t, nil)
	dnsProvID := env.createFakeDNSProvider(t, "fake-m9-extra")

	var blockIssue atomic.Bool
	var issueCalls atomic.Int32
	inIssue := make(chan struct{})
	releaseIssue := make(chan struct{})

	svc, err := acme.NewService(acme.ServiceConfig{
		App:              env.app,
		NetMgr:           env.netMgr,
		Secrets:          env.secrets,
		Audit:            env.auditSvc,
		Reconciler:       env.reconciler,
		Registry:         env.registry,
		DNSProviders:     dbTestDNSProviderReader{app: env.app},
		IngressHostnames: dbTestIngressHostnameReader{app: env.app},
		Now:              env.nowFn,
		RegisterAccountFunc: func(_ context.Context, _, _, _ string, _ crypto.PrivateKey) (string, error) {
			return "https://acme.example.test/acct/m9extra", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			issueCalls.Add(1)
			if blockIssue.CompareAndSwap(true, false) {
				close(inIssue)
				<-releaseIssue
			}
			certPEM, keyPEM := generateTestCertPair(t, req.Domains, env.nowFn(), env.nowFn().Add(90*24*time.Hour))
			return &acme.IssueResult{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 场景 1：签发期间删除证书 -> 不产生孤儿 tls_key，记录不复活
	certDel, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"del-mid-issue.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
	})
	if err != nil {
		t.Fatal(err)
	}
	blockIssue.Store(true)
	delIssueErr := make(chan error, 1)
	go func() {
		_, rErr := svc.RenewNow(ctx, "admin", "127.0.0.1", certDel.ID)
		delIssueErr <- rErr
	}()
	<-inIssue
	if _, err := svc.DeleteCertificate(ctx, "admin", "127.0.0.1", certDel.ID); err != nil {
		t.Fatalf("DeleteCertificate during issue failed: %v", err)
	}
	close(releaseIssue)
	if err := <-delIssueErr; !errors.Is(err, acme.ErrNotFound) {
		t.Fatalf("expected ErrNotFound when cert deleted mid-issue, got %v", err)
	}
	if _, err := svc.GetCertificate(ctx, certDel.ID); !errors.Is(err, acme.ErrNotFound) {
		t.Fatalf("deleted cert must not be resurrected, got err=%v", err)
	}
	secs, err := env.secrets.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secs {
		if s.Kind == secret.KindTLSKey {
			t.Fatalf("orphan tls_key secret left after mid-issue deletion: %+v", s)
		}
	}

	// 场景 2：两张证书（cert1 正在签发阻塞，cert2 已到期但会在调度器轮到它之前被并发续签）
	// 调度器遍历 [cert1, cert2] 时，cert1 的签发期间外部把 cert2 续签为 90 天有效；
	// 调度器轮到 cert2 并重检，发现不再到期 -> 跳过不重复签发；
	// 另外再直接测同一张到期证书：手动签发占用签发锁的同时，调度器排在锁后，拿到锁后重检返回 StatusSkipped（建议 1）。
	certRace, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"race-renew.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// 先签发一张只剩 5 天过期的证书
	if _, err := svc.RenewNow(ctx, "admin", "127.0.0.1", certRace.ID); err != nil {
		t.Fatal(err)
	}
	// 将时钟推进 85 天，使证书只剩 5 天到期（触发调度器续签）
	env.setNow(env.nowFn().Add(85 * 24 * time.Hour))

	issueCalls.Store(0)
	inIssue = make(chan struct{})
	releaseIssue = make(chan struct{})
	blockIssue.Store(true)

	// 手动续签先拿到签发锁（并阻塞在 CA 请求中，此时 DB 里 not_after 仍是 5 天后）
	manualDone := make(chan error, 1)
	go func() {
		_, rErr := svc.RenewNow(ctx, "admin", "127.0.0.1", certRace.ID)
		manualDone <- rErr
	}()
	<-inIssue

	// 调度器启动巡检：在 Phase 0 读到 certRace 仍剩 5 天到期，于是进入 ApplyChange 等待签发锁
	schedContended := make(chan struct{})
	var contendedOnce sync.Once
	svc.SetOnIssueLockContendedHook(func(cid string) {
		if cid == certRace.ID {
			contendedOnce.Do(func() { close(schedContended) })
		}
	})
	defer svc.SetOnIssueLockContendedHook(nil)

	schedDone := make(chan acme.RenewSummary, 1)
	go func() {
		schedDone <- svc.RenewDueCertificates(ctx)
	}()
	select {
	case <-schedContended:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for scheduler to contend on certificate issue lock")
	}

	// 放行手动续签完成（将 not_after 刷新为新的 +90 天），随后调度器拿到签发锁并重检
	close(releaseIssue)
	if err := <-manualDone; err != nil {
		t.Fatalf("manual RenewNow failed: %v", err)
	}
	summary := <-schedDone

	if issueCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 CA issue call (scheduler must skip after recheck), got %d", issueCalls.Load())
	}
	if summary.Succeeded != 0 || summary.Skipped < 1 || summary.Failed != 0 {
		t.Fatalf("S2-1: expected scheduler skip counted in Skipped (Succeeded=0, Failed=0), got %+v", summary)
	}
}

// TestStartupCleanupSkipsConcurrentIssuanceAndPostStartTXT 回归 M3a review-3 建议 2：
// 1. CleanupStartupPendingTXT 只清理早于进程启动时刻的残留 TXT，不触碰启动后新写入的挑战记录；
// 2. 若某证书正在签发（持有签发锁），即使其记录早于启动时刻，启动清理与全量清理也必须 TryLock 跳过。
func TestStartupCleanupSkipsConcurrentIssuanceAndPostStartTXT(t *testing.T) {
	env := newACMETestEnv(t, nil)
	dnsProvID := env.createFakeDNSProvider(t, "fake-startup-race")

	inIssue := make(chan struct{})
	releaseIssue := make(chan struct{})

	svc, err := acme.NewService(acme.ServiceConfig{
		App:              env.app,
		NetMgr:           env.netMgr,
		Secrets:          env.secrets,
		Audit:            env.auditSvc,
		Reconciler:       env.reconciler,
		Registry:         env.registry,
		DNSProviders:     dbTestDNSProviderReader{app: env.app},
		IngressHostnames: dbTestIngressHostnameReader{app: env.app},
		Now:              env.nowFn,
		RegisterAccountFunc: func(_ context.Context, _, _, _ string, _ crypto.PrivateKey) (string, error) {
			return "https://acme.example.test/acct/startup-race", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			close(inIssue)
			<-releaseIssue
			certPEM, keyPEM := generateTestCertPair(t, req.Domains, env.nowFn().Add(-time.Hour), env.nowFn().Add(90*24*time.Hour))
			return &acme.IssueResult{
				CertPEM: certPEM,
				KeyPEM:  keyPEM,
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir",
	})
	if err != nil {
		t.Fatal(err)
	}
	certA, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"stale.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
	})
	if err != nil {
		t.Fatal(err)
	}
	certB, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"active.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
	})
	if err != nil {
		t.Fatal(err)
	}

	col, err := env.app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
	if err != nil {
		t.Fatal(err)
	}

	addPendingAt := func(certID, fqdn, val string, createdAt time.Time) {
		t.Helper()
		env.fakeStore.Seed(dnsProvID, provider.Record{
			Zone:  "example.com",
			Name:  fqdn,
			Type:  "TXT",
			Value: val,
			TTL:   60,
		})
		rec := core.NewRecord(col)
		rec.Set("cert_id", certID)
		rec.Set("provider", dnsProvID)
		rec.Set("zone", "example.com")
		rec.Set("fqdn", fqdn)
		rec.Set("value", val)
		if err := env.app.Save(rec); err != nil {
			t.Fatal(err)
		}
		if _, err := env.app.DB().NewQuery(
			`UPDATE acme_pending_txt SET created = {:ts} WHERE id = {:id}`,
		).Bind(map[string]any{
			"ts": createdAt.UTC().Format("2006-01-02 15:04:05.000Z"),
			"id": rec.Id,
		}).Execute(); err != nil {
			t.Fatal(err)
		}
	}

	hasVal := func(fqdn, val string) bool {
		for _, r := range env.fakeStore.Snapshot(dnsProvID) {
			if r.Name == fqdn && r.Value == val {
				return true
			}
		}
		return false
	}

	startedAt := time.Now().UTC()

	// 1) 早于启动时刻的两条残留记录（certA 无锁，certB 即将进入签发持锁）
	addPendingAt(certA.ID, "_acme-challenge.stale.example.com", "val-before-start", startedAt.Add(-10*time.Second))
	addPendingAt(certB.ID, "_acme-challenge.active.example.com", "val-locked-cert", startedAt.Add(-5*time.Second))

	// 2) 晚于进程启动分界点写入的记录（模拟启动后首次签发产生）
	addPendingAt(certA.ID, "_acme-challenge.stale.example.com", "val-after-start", startedAt.Add(10*time.Second))

	// 3) certB 持有签发锁，并发执行启动清理
	issueDone := make(chan error, 1)
	go func() {
		_, rErr := svc.RenewNow(ctx, "admin", "127.0.0.1", certB.ID)
		issueDone <- rErr
	}()
	<-inIssue

	cleaned := svc.CleanupStartupPendingTXT(ctx, startedAt)
	if cleaned != 1 {
		t.Fatalf("expected exactly 1 pre-start unlocked TXT cleaned, got %d", cleaned)
	}
	if hasVal("_acme-challenge.stale.example.com", "val-before-start") {
		t.Fatalf("pre-start unlocked TXT should have been cleaned")
	}
	if !hasVal("_acme-challenge.stale.example.com", "val-after-start") {
		t.Fatalf("post-start TXT must NOT be deleted by startup cleanup")
	}
	if !hasVal("_acme-challenge.active.example.com", "val-locked-cert") {
		t.Fatalf("locked certB TXT must be skipped during startup cleanup")
	}

	// 4) 即使直接调用 CleanupAllPendingTXT，持锁中的 certB 也不能被误删
	cleanedAll := svc.CleanupAllPendingTXT(ctx)
	if cleanedAll != 1 {
		t.Fatalf("expected CleanupAllPendingTXT to clean remaining unlocked certA record only, got %d", cleanedAll)
	}
	if !hasVal("_acme-challenge.active.example.com", "val-locked-cert") {
		t.Fatalf("locked certB TXT must still be skipped by CleanupAllPendingTXT")
	}

	close(releaseIssue)
	if rErr := <-issueDone; rErr != nil {
		t.Fatalf("certB RenewNow failed: %v", rErr)
	}
}

func TestCreateAccountFailureAuditRedacted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newACMETestEnv(t, netx.NewManager(netx.Config{}))

	const (
		sentinelPass = "SENTINEL_ACME_PASS_201"
		sentinelTok  = "SENTINEL_ACME_TOK_202"
		sentinelPEM  = "SENTINEL_ACME_PEM_203"
	)
	svc, err := acme.NewService(acme.ServiceConfig{
		App:              env.app,
		Secrets:          env.secrets,
		Audit:            env.auditSvc,
		Reconciler:       env.reconciler,
		Registry:         env.registry,
		DNSProviders:     dbTestDNSProviderReader{app: env.app},
		IngressHostnames: dbTestIngressHostnameReader{app: env.app},
		NetMgr:           env.netMgr,
		RegisterAccountFunc: func(context.Context, string, string, string, crypto.PrivateKey) (string, error) {
			pemBlock := "-----BEGIN " + "EC PRIVATE KEY-----\n" + sentinelPEM + "\n-----END " + "EC PRIVATE KEY-----"
			return "", errors.New("ca failed at https://acme:" + sentinelPass + "@ca.example.com/dir?token=" + sentinelTok + " key=" + pemBlock)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = svc.CreateAccount(ctx, "admin1", "192.0.2.1", acme.AccountInput{
		CA:    acme.CALetsEncryptStaging,
		Email: "ops@example.com",
	})
	if err == nil {
		t.Fatal("expected CreateAccount error")
	}

	page, qErr := env.auditSvc.Query(ctx, audit.QueryFilter{Action: "acme.account.create"})
	if qErr != nil || len(page.Items) != 1 {
		t.Fatalf("query acme audit: len=%d err=%v", len(page.Items), qErr)
	}
	raw, _ := json.Marshal(page.Items[0])
	stored := string(raw)
	for _, s := range []string{sentinelPass, sentinelTok, sentinelPEM} {
		if strings.Contains(stored, s) {
			t.Errorf("sentinel %q leaked in acme audit log: %s", s, stored)
		}
	}
}
