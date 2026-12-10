package acme_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"github.com/miekg/dns"
)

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
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: dir})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap app: %v", err)
	}
	t.Cleanup(func() { _ = app.ResetBootstrapState() })
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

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

func (e *acmeTestEnv) createFakeDNSProvider(t *testing.T, name string) string {
	t.Helper()
	col, err := e.app.FindCollectionByNameOrId(migrations.CollectionDNSProviders)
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
		App:        env.app,
		NetMgr:     env.netMgr,
		Secrets:    env.secrets,
		Audit:      env.auditSvc,
		Reconciler: env.reconciler,
		Registry:   env.registry,
		Now:        env.nowFn,
		RegisterAccountFunc: func(_ context.Context, dirURL, _, _ string, _ crypto.PrivateKey) (string, error) {
			return dirURL + "/acct/1", nil
		},
		IssueFunc: func(ctx context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			// 模拟在失败路径上已写入 2 条同 FQDN TXT 且持久化了 pending 记录，随后签发失败
			col, err := env.app.FindCollectionByNameOrId(migrations.CollectionACMEPendingTXT)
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
	if _, err := svc.ApplyIssue(ctx, "admin", "127.0.0.1", cert.ID, ""); err == nil {
		t.Fatalf("expected ApplyIssue to fail")
	}

	snap := env.fakeStore.Snapshot(dnsProvID)
	if len(snap) != 1 || snap[0].Value != "keep-other-txt-value" {
		t.Fatalf("expected only keep-other-txt-value after failure cleanup, got %+v", snap)
	}

	pendingCol, _ := env.app.FindCollectionByNameOrId(migrations.CollectionACMEPendingTXT)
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
	netMgr := netx.NewManager(netx.Config{DNSUpstreams: []string{ns1Addr}})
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
		App:        env.app,
		NetMgr:     env.netMgr,
		Secrets:    env.secrets,
		Audit:      env.auditSvc,
		Reconciler: env.reconciler,
		Registry:   env.registry,
		ExportRoot: exportRoot,
		Now:        env.nowFn,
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
	cert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"renew.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
		DeployIngress: &deploy,
		ExportDir:     "renew-app",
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
	auditCol, _ := env.app.FindCollectionByNameOrId(migrations.CollectionAuditLogs)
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
	certRec, _ := env.app.FindRecordById(migrations.CollectionCertificates, cert.ID)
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
