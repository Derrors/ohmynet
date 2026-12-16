package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type stubDNSReader struct {
	infos   map[string]DNSProviderInfo
	getErr  error
	listErr error
}

func (r *stubDNSReader) GetDNSProviderInfo(_ context.Context, id string) (*DNSProviderInfo, error) {
	if r.getErr != nil {
		return nil, r.getErr
	}
	info, ok := r.infos[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := info
	return &cp, nil
}

func (r *stubDNSReader) ListDNSProviderInfos(_ context.Context) ([]DNSProviderInfo, error) {
	if r.listErr != nil {
		return nil, r.listErr
	}
	out := make([]DNSProviderInfo, 0, len(r.infos))
	for _, info := range r.infos {
		out = append(out, info)
	}
	return out, nil
}

type stubIngressReader struct {
	hosts   []string
	listErr error
}

func (r *stubIngressReader) ListIngressHostnames(_ context.Context) ([]string, error) {
	if r.listErr != nil {
		return nil, r.listErr
	}
	return append([]string(nil), r.hosts...), nil
}

func generateTestCertPEM(t *testing.T, domain string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2026),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(720 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestACMEInjectedReadersAndDeployableCertLookup(t *testing.T) {
	app := pbtest.NewApp(t)

	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	exec := reconcile.NewExecutor(nil)
	reg := provider.NewRegistry(provider.RegistryConfig{EnableFake: true})

	dnsReader := &stubDNSReader{
		infos: map[string]DNSProviderInfo{
			"prov-injected": {ID: "prov-injected", Name: "Injected Fake DNS", Type: provider.TypeFake},
		},
	}
	ingReader := &stubIngressReader{
		hosts: []string{"app.example.com", "other.example.net"},
	}

	certPEM, keyPEM := generateTestCertPEM(t, "app.example.com")
	svc, err := NewService(ServiceConfig{
		App:              app,
		Secrets:          secSvc,
		Reconciler:       exec,
		Registry:         reg,
		DNSProviders:     dnsReader,
		IngressHostnames: ingReader,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		RegisterAccountFunc: func(_ context.Context, _, _, _ string, _ crypto.PrivateKey) (string, error) {
			return "https://acme.example.com/acct/1", nil
		},
		IssueFunc: func(_ context.Context, _ IssueRequest) (*IssueResult, error) {
			return &IssueResult{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", AccountInput{
		CA:    CALetsEncryptStaging,
		Email: "ops@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 数据库 dns_providers 与 ingress_routes 均为空，验证 CreateCertificate/ListCertificates/PreviewIssue 完全经由注入接口工作。
	deployTrue := true
	cert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", CertificateInput{
		Domains:       []string{"app.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: "prov-injected",
		DeployIngress: &deployTrue,
	})
	if err != nil {
		t.Fatalf("CreateCertificate with injected DNS reader: %v", err)
	}
	if cert.DNSProviderName != "Injected Fake DNS" || cert.DNSProviderType != provider.TypeFake {
		t.Fatalf("unexpected injected DNS provider metadata: %+v", cert)
	}
	if len(cert.IngressRoutes) != 1 || cert.IngressRoutes[0] != "app.example.com" {
		t.Fatalf("expected injected ingress route match [app.example.com], got %v", cert.IngressRoutes)
	}

	preview, err := svc.PreviewIssue(ctx, cert.ID)
	if err != nil {
		t.Fatalf("PreviewIssue: %v", err)
	}
	// 用错误 certID 尝试消费不应破坏原计划，随后用正确 certID 应成功签发。
	if _, err := svc.ApplyIssue(ctx, "admin", "127.0.0.1", "wrong-cert-id", preview.PlanID); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for mismatched certID, got %v", err)
	}
	rep, err := svc.ApplyIssue(ctx, "admin", "127.0.0.1", cert.ID, preview.PlanID)
	if err != nil || !rep.Success {
		t.Fatalf("ApplyIssue failed: err=%v rep=%+v", err, rep)
	}

	// 验证暴露给 Wave 3 ingress.CertificateProvider 的 ListDeployableCertificates 与 GetCertificatePEM。
	deployable, err := svc.ListDeployableCertificates(ctx)
	if err != nil {
		t.Fatalf("ListDeployableCertificates: %v", err)
	}
	if len(deployable) != 1 || deployable[0].ID != cert.ID || deployable[0].CertPEM == "" || deployable[0].KeyPEM == "" {
		t.Fatalf("unexpected deployable certs: %+v", deployable)
	}
	gotCert, gotKey, err := svc.GetCertificatePEM(ctx, cert.ID)
	if err != nil || gotCert == "" || gotKey == "" {
		t.Fatalf("GetCertificatePEM failed: err=%v certLen=%d keyLen=%d", err, len(gotCert), len(gotKey))
	}
}

func TestACMERequiredDependenciesRejectMissingWithoutDBFallback(t *testing.T) {
	app := pbtest.NewApp(t)
	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	exec := reconcile.NewExecutor(nil)
	reg := provider.NewRegistry(provider.RegistryConfig{EnableFake: true})

	// 即使底层表里存在 dns_providers 和 ingress_routes，缺少注入接口也绝不得回退直查数据库。
	provCol, err := app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	if err != nil {
		t.Fatal(err)
	}
	provRec := core.NewRecord(provCol)
	provRec.Set("name", "db-fake")
	provRec.Set("type", provider.TypeFake)
	provRec.Set("enabled", true)
	if err := app.Save(provRec); err != nil {
		t.Fatal(err)
	}

	ingCol, err := app.FindCollectionByNameOrId(collections.CollectionIngressRoutes)
	if err != nil {
		t.Fatal(err)
	}
	ingRec := core.NewRecord(ingCol)
	ingRec.Set("hostname", "db.example.com")
	ingRec.Set("upstream", "http://192.0.2.10:8080")
	ingRec.Set("access", "public")
	ingRec.Set("enabled", true)
	if err := app.Save(ingRec); err != nil {
		t.Fatal(err)
	}

	svc, err := NewService(ServiceConfig{
		App:        app,
		Secrets:    secSvc,
		Reconciler: exec,
		Registry:   reg,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		RegisterAccountFunc: func(_ context.Context, _, _, _ string, _ crypto.PrivateKey) (string, error) {
			return "https://acme.example.com/acct/missing-dep", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", AccountInput{
		CA:    CALetsEncryptStaging,
		Email: "ops@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := svc.Start(ctx); !errors.Is(err, ErrDependencyMissing) {
		t.Fatalf("Start with both readers nil: got %v, want ErrDependencyMissing", err)
	}
	if _, err := svc.ListCertificates(ctx); !errors.Is(err, ErrDependencyMissing) {
		t.Fatalf("ListCertificates with nil DNSProviderInfoReader: got %v, want ErrDependencyMissing", err)
	}
	if _, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", CertificateInput{
		Domains:       []string{"db.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: provRec.Id,
	}); !errors.Is(err, ErrDependencyMissing) {
		t.Fatalf("CreateCertificate with nil DNSProviderInfoReader: got %v, want ErrDependencyMissing", err)
	}

	// 仅注入 DNSProviderInfoReader，仍缺少 IngressHostnameReader。
	svc.SetDNSProviderInfoReader(&stubDNSReader{
		infos: map[string]DNSProviderInfo{
			provRec.Id: {ID: provRec.Id, Name: "db-fake", Type: provider.TypeFake},
		},
	})
	if err := svc.Start(ctx); !errors.Is(err, ErrDependencyMissing) {
		t.Fatalf("Start with nil IngressHostnameReader: got %v, want ErrDependencyMissing", err)
	}
	if _, err := svc.ListCertificates(ctx); !errors.Is(err, ErrDependencyMissing) {
		t.Fatalf("ListCertificates with nil IngressHostnameReader: got %v, want ErrDependencyMissing", err)
	}
	if _, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", CertificateInput{
		Domains:       []string{"db.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: provRec.Id,
	}); !errors.Is(err, ErrDependencyMissing) {
		t.Fatalf("CreateCertificate with nil IngressHostnameReader: got %v, want ErrDependencyMissing", err)
	}
}

func TestACMECrossModuleReaderErrorsNotSwallowed(t *testing.T) {
	app := pbtest.NewApp(t)
	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	exec := reconcile.NewExecutor(nil)
	reg := provider.NewRegistry(provider.RegistryConfig{EnableFake: true})

	dnsReader := &stubDNSReader{
		infos: map[string]DNSProviderInfo{
			"prov-1": {ID: "prov-1", Name: "Fake DNS", Type: provider.TypeFake},
		},
	}
	ingReader := &stubIngressReader{
		hosts: []string{"app.example.com", "owned.example.com"},
	}

	certPEM, keyPEM := generateTestCertPEM(t, "app.example.com")
	svc, err := NewService(ServiceConfig{
		App:              app,
		Secrets:          secSvc,
		Reconciler:       exec,
		Registry:         reg,
		DNSProviders:     dnsReader,
		IngressHostnames: ingReader,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		RegisterAccountFunc: func(_ context.Context, _, _, _ string, _ crypto.PrivateKey) (string, error) {
			return "https://acme.example.com/acct/err-prop", nil
		},
		IssueFunc: func(_ context.Context, _ IssueRequest) (*IssueResult, error) {
			return &IssueResult{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", AccountInput{
		CA:    CALetsEncryptStaging,
		Email: "ops@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 先准备一张已签发手动证书和一张 owned 证书，用于验证每处跨模块读取的失败传播语义。
	deployTrue := true
	manualCert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", CertificateInput{
		Domains:       []string{"app.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: "prov-1",
		DeployIngress: &deployTrue,
	})
	if err != nil {
		t.Fatalf("seed manual cert: %v", err)
	}
	prev, err := svc.PreviewIssue(ctx, manualCert.ID)
	if err != nil {
		t.Fatalf("preview manual cert: %v", err)
	}
	if _, err := svc.ApplyIssue(ctx, "admin", "127.0.0.1", manualCert.ID, prev.PlanID); err != nil {
		t.Fatalf("issue manual cert: %v", err)
	}
	if _, err := svc.EnsureOwnedCertificate(ctx, "exposure:exp1", []string{"owned.example.com"}, acc.ID, "prov-1"); err != nil {
		t.Fatalf("seed owned cert: %v", err)
	}

	dnsListErr := errors.New("injected dns list failure")
	dnsGetErr := errors.New("injected dns get failure")
	ingListErr := errors.New("injected ingress list failure")

	// 1. ListCertificates：任一跨模块只读接口失败均返回错误，不得静默返回空元数据。
	dnsReader.listErr = dnsListErr
	if _, err := svc.ListCertificates(ctx); !errors.Is(err, dnsListErr) {
		t.Fatalf("ListCertificates dns list error: got %v, want %v", err, dnsListErr)
	}
	dnsReader.listErr = nil
	ingReader.listErr = ingListErr
	if _, err := svc.ListCertificates(ctx); !errors.Is(err, ingListErr) {
		t.Fatalf("ListCertificates ingress list error: got %v, want %v", err, ingListErr)
	}
	ingReader.listErr = nil

	// 2. GetCertificate：任一跨模块只读接口失败均返回错误。
	dnsReader.listErr = dnsListErr
	if _, err := svc.GetCertificate(ctx, manualCert.ID); !errors.Is(err, dnsListErr) {
		t.Fatalf("GetCertificate dns list error: got %v, want %v", err, dnsListErr)
	}
	dnsReader.listErr = nil
	ingReader.listErr = ingListErr
	if _, err := svc.GetCertificate(ctx, manualCert.ID); !errors.Is(err, ingListErr) {
		t.Fatalf("GetCertificate ingress list error: got %v, want %v", err, ingListErr)
	}
	ingReader.listErr = nil

	// 3. CreateCertificate：GetDNSProviderInfo 非 ErrNotFound 错误必须原样透传（不得误报 ErrInvalidInput），
	//    且 IngressHostnameReader 失败必须在写库前中止，不得产生孤立证书记录。
	dnsReader.getErr = dnsGetErr
	if _, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", CertificateInput{
		Domains:       []string{"new1.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: "prov-1",
	}); !errors.Is(err, dnsGetErr) || errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CreateCertificate dns get error: got %v, want raw %v (not ErrInvalidInput)", err, dnsGetErr)
	}
	dnsReader.getErr = nil

	ingReader.listErr = ingListErr
	if _, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", CertificateInput{
		Domains:       []string{"new2.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: "prov-1",
	}); !errors.Is(err, ingListErr) {
		t.Fatalf("CreateCertificate ingress list error: got %v, want %v", err, ingListErr)
	}
	ingReader.listErr = nil
	allCerts, err := svc.ListCertificates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(allCerts) != 2 {
		t.Fatalf("failed CreateCertificate must not leave persisted record, got %d certs", len(allCerts))
	}

	// 4. UpdateCertificate：跨模块读失败必须在写库前中止，保持原记录未变。
	deployFalse := false
	dnsReader.listErr = dnsListErr
	if _, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", manualCert.ID, CertificateInput{
		DeployIngress: &deployFalse,
	}); !errors.Is(err, dnsListErr) {
		t.Fatalf("UpdateCertificate dns list error: got %v, want %v", err, dnsListErr)
	}
	dnsReader.listErr = nil
	ingReader.listErr = ingListErr
	if _, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", manualCert.ID, CertificateInput{
		DeployIngress: &deployFalse,
	}); !errors.Is(err, ingListErr) {
		t.Fatalf("UpdateCertificate ingress list error: got %v, want %v", err, ingListErr)
	}
	ingReader.listErr = nil
	gotAfterUpdateErr, err := svc.GetCertificate(ctx, manualCert.ID)
	if err != nil || !gotAfterUpdateErr.DeployIngress {
		t.Fatalf("failed UpdateCertificate must not mutate deploy_ingress: got %+v err=%v", gotAfterUpdateErr, err)
	}

	// 5. DeleteCertificate：IngressHostnameReader 失败时必须中止删除，不得把读取失败误判为「无路由引用」而删库。
	ingReader.listErr = ingListErr
	if _, err := svc.DeleteCertificate(ctx, "admin", "127.0.0.1", manualCert.ID); !errors.Is(err, ingListErr) {
		t.Fatalf("DeleteCertificate ingress list error: got %v, want %v", err, ingListErr)
	}
	ingReader.listErr = nil
	if _, err := svc.GetCertificate(ctx, manualCert.ID); err != nil {
		t.Fatalf("failed DeleteCertificate must preserve certificate record, got %v", err)
	}

	// 6. FindCoveringCertificate：匹配到证书后任一读接口失败均返回错误。
	dnsReader.listErr = dnsListErr
	if _, err := svc.FindCoveringCertificate(ctx, "app.example.com"); !errors.Is(err, dnsListErr) {
		t.Fatalf("FindCoveringCertificate dns list error: got %v, want %v", err, dnsListErr)
	}
	dnsReader.listErr = nil
	ingReader.listErr = ingListErr
	if _, err := svc.FindCoveringCertificate(ctx, "app.example.com"); !errors.Is(err, ingListErr) {
		t.Fatalf("FindCoveringCertificate ingress list error: got %v, want %v", err, ingListErr)
	}
	ingReader.listErr = nil

	// 7. EnsureOwnedCertificate：跨模块读失败必须在写库前中止。
	ingReader.listErr = ingListErr
	if _, err := svc.EnsureOwnedCertificate(ctx, "exposure:exp2", []string{"owned2.example.com"}, acc.ID, "prov-1"); !errors.Is(err, ingListErr) {
		t.Fatalf("EnsureOwnedCertificate ingress list error: got %v, want %v", err, ingListErr)
	}
	ingReader.listErr = nil
	ownedExp2, err := svc.ListOwned(ctx, "exposure:exp2")
	if err != nil || len(ownedExp2) != 0 {
		t.Fatalf("failed EnsureOwnedCertificate must not persist record: got %+v err=%v", ownedExp2, err)
	}

	// 8. ListOwned 与 ListAllOwnedByPrefix：任一读接口失败均返回错误。
	dnsReader.listErr = dnsListErr
	if _, err := svc.ListOwned(ctx, "exposure:exp1"); !errors.Is(err, dnsListErr) {
		t.Fatalf("ListOwned dns list error: got %v, want %v", err, dnsListErr)
	}
	if _, err := svc.ListAllOwnedByPrefix(ctx, "exposure:"); !errors.Is(err, dnsListErr) {
		t.Fatalf("ListAllOwnedByPrefix dns list error: got %v, want %v", err, dnsListErr)
	}
	dnsReader.listErr = nil
	ingReader.listErr = ingListErr
	if _, err := svc.ListOwned(ctx, "exposure:exp1"); !errors.Is(err, ingListErr) {
		t.Fatalf("ListOwned ingress list error: got %v, want %v", err, ingListErr)
	}
	if _, err := svc.ListAllOwnedByPrefix(ctx, "exposure:"); !errors.Is(err, ingListErr) {
		t.Fatalf("ListAllOwnedByPrefix ingress list error: got %v, want %v", err, ingListErr)
	}
	ingReader.listErr = nil

	// 9. CleanupStartupPendingTXT：仅在 DNS 服务商明确不存在（ErrNotFound）时删除孤立待清理 TXT；
	//    遇到瞬时查询错误时必须保留待清理 TXT 记录以便后续重试。
	txtCol, err := app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
	if err != nil {
		t.Fatal(err)
	}
	txtRec := core.NewRecord(txtCol)
	txtRec.Set("certificate", manualCert.ID)
	txtRec.Set("provider", "prov-1")
	txtRec.Set("zone", "example.com")
	txtRec.Set("fqdn", "_acme-challenge.app.example.com.")
	txtRec.Set("value", "dummy-txt-token")
	if err := app.Save(txtRec); err != nil {
		t.Fatal(err)
	}

	dnsReader.getErr = dnsGetErr
	if cleaned := svc.CleanupStartupPendingTXT(ctx, time.Now().UTC().Add(time.Minute)); cleaned != 0 {
		t.Fatalf("expected 0 cleaned during transient DNS lookup failure, got %d", cleaned)
	}
	if _, err := app.FindRecordById(collections.CollectionACMEPendingTXT, txtRec.Id); err != nil {
		t.Fatalf("pending TXT record must be preserved on transient DNS provider lookup error, got %v", err)
	}

	// DNS 服务商确实不存在时（ErrNotFound），孤立 TXT 记录应被清理。
	dnsReader.getErr = nil
	delete(dnsReader.infos, "prov-1")
	svc.CleanupStartupPendingTXT(ctx, time.Now().UTC().Add(time.Minute))
	if _, err := app.FindRecordById(collections.CollectionACMEPendingTXT, txtRec.Id); err == nil {
		t.Fatalf("expected orphaned pending TXT record to be deleted when DNS provider returns ErrNotFound")
	}
}
