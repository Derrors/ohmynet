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

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type stubDNSReader struct {
	infos map[string]DNSProviderInfo
}

func (r *stubDNSReader) GetDNSProviderInfo(_ context.Context, id string) (*DNSProviderInfo, error) {
	info, ok := r.infos[id]
	if !ok {
		return nil, errors.New("not found")
	}
	cp := info
	return &cp, nil
}

func (r *stubDNSReader) ListDNSProviderInfos(_ context.Context) ([]DNSProviderInfo, error) {
	out := make([]DNSProviderInfo, 0, len(r.infos))
	for _, info := range r.infos {
		out = append(out, info)
	}
	return out, nil
}

type stubIngressReader struct {
	hosts []string
}

func (r *stubIngressReader) ListIngressHostnames(_ context.Context) ([]string, error) {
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
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ResetBootstrapState() })
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}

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
