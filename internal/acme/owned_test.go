package acme_test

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
	"math/big"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns/provider"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func makeTestLeafPEM(t *testing.T, dnsNames []string, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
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

func TestFindCoveringCertificateAndOwnedLifecycleRollback(t *testing.T) {
	ctx := context.Background()
	env := newACMETestEnv(t, nil)

	provCol, _ := env.app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	provRec := core.NewRecord(provCol)
	provRec.Set("name", "fake-acme")
	provRec.Set("type", provider.TypeFake)
	provRec.Set("enabled", true)
	if err := env.app.Save(provRec); err != nil {
		t.Fatal(err)
	}

	reloadCount := 0
	svc, err := acme.NewService(acme.ServiceConfig{
		App:              env.app,
		NetMgr:           env.netMgr,
		Secrets:          env.secrets,
		Audit:            env.auditSvc,
		Reconciler:       env.reconciler,
		Registry:         env.registry,
		DNSProviders:     dbTestDNSProviderReader{app: env.app},
		IngressHostnames: dbTestIngressHostnameReader{app: env.app},
		Now:              func() time.Time { return env.now },
		OnCertUpdated: func(context.Context) error {
			reloadCount++
			return nil
		},
		RegisterAccountFunc: func(context.Context, string, string, string, crypto.PrivateKey) (string, error) {
			return "https://acme.test/acct/1", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			certPEM, keyPEM := makeTestLeafPEM(t, req.Domains, env.now.Add(-time.Hour), env.now.Add(90*24*time.Hour))
			return &acme.IssueResult{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir",
		Email:        "test@example.com",
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	deployTrue := true
	wildCert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"*.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: provRec.Id,
		DeployIngress: &deployTrue,
	})
	if err != nil {
		t.Fatal(err)
	}
	prev, err := svc.PreviewIssue(ctx, wildCert.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := svc.ApplyIssue(ctx, "admin", "127.0.0.1", wildCert.ID, prev.PlanID); err != nil || !res.Success {
		t.Fatalf("ApplyIssue wildcard: res=%+v err=%v", res, err)
	}

	if found, err := svc.FindCoveringCertificate(ctx, "app.example.com"); err != nil || found == nil || found.ID != wildCert.ID {
		t.Fatalf("expected wildcard cert %s to cover app.example.com, got %+v err=%v", wildCert.ID, found, err)
	}
	if found, err := svc.FindCoveringCertificate(ctx, "a.b.example.com"); err != nil || found != nil {
		t.Fatalf("expected multi-level subdomain NOT covered by *.example.com, got %+v err=%v", found, err)
	}
	if found, err := svc.FindCoveringCertificate(ctx, "example.com"); err != nil || found != nil {
		t.Fatalf("expected apex domain NOT covered by *.example.com, got %+v err=%v", found, err)
	}

	owner := "exposure:e1"
	ch := reconcile.Change{
		Module:     acme.ModuleName,
		Target:     "acme:owned:e1:sub.a.example.com",
		Op:         reconcile.OpCreate,
		Reversible: true,
		After: &acme.OwnedCertChangeState{
			Owner:         owner,
			Domains:       []string{"sub.a.example.com"},
			AccountID:     acc.ID,
			DNSProviderID: provRec.Id,
		},
	}
	if err := svc.ApplyChange(ctx, ch); err != nil {
		t.Fatalf("owned ApplyChange: %v", err)
	}
	ownedList, err := svc.ListOwned(ctx, owner)
	if err != nil || len(ownedList) != 1 || ownedList[0].Status != acme.StatusValid {
		t.Fatalf("expected 1 valid owned cert, got %+v err=%v", ownedList, err)
	}
	keyID := ownedList[0].KeyID

	if _, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", ownedList[0].ID, acme.CertificateInput{KeyType: acme.KeyTypeRSA2048}); !errors.Is(err, acme.ErrConflict) {
		t.Fatalf("expected ErrConflict on manual UpdateCertificate(owned), got %v", err)
	}
	if _, err := svc.DeleteCertificate(ctx, "admin", "127.0.0.1", ownedList[0].ID); !errors.Is(err, acme.ErrConflict) {
		t.Fatalf("expected ErrConflict on manual DeleteCertificate(owned), got %v", err)
	}

	if found, err := svc.FindCoveringCertificate(ctx, "sub.a.example.com"); err != nil || found == nil || found.ID != ownedList[0].ID {
		t.Fatalf("expected exact owned cert to match sub.a.example.com, got %+v err=%v", found, err)
	}

	if err := svc.RevertChange(ctx, ch); err != nil {
		t.Fatalf("RevertChange owned create: %v", err)
	}
	if err := svc.RevertChange(ctx, ch); err != nil {
		t.Fatalf("idempotent RevertChange: %v", err)
	}
	if afterOwned, _ := svc.ListOwned(ctx, owner); len(afterOwned) != 0 {
		t.Fatalf("expected 0 owned certs after revert, got %+v", afterOwned)
	}
	if keyID != "" {
		if _, gErr := env.secrets.Get(ctx, keyID); gErr == nil {
			t.Fatalf("expected private key secret %s to be deleted on owned cert rollback", keyID)
		}
	}
}

// TestOwnedCertRevertPreservesPreexistingValidCert 验证第二次 Apply 的 acme OpCreate 命中已有效幂等分支时，
// 后续步骤失败触发回滚不得删除本步未创建也未签发的既有有效证书。
func TestOwnedCertRevertPreservesPreexistingValidCert(t *testing.T) {
	ctx := context.Background()
	env := newACMETestEnv(t, nil)
	provCol, _ := env.app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	provRec := core.NewRecord(provCol)
	provRec.Set("name", "fake-acme")
	provRec.Set("type", provider.TypeFake)
	provRec.Set("enabled", true)
	if err := env.app.Save(provRec); err != nil {
		t.Fatal(err)
	}
	issues := 0
	svc, err := acme.NewService(acme.ServiceConfig{
		App: env.app, NetMgr: env.netMgr, Secrets: env.secrets, Audit: env.auditSvc, Reconciler: env.reconciler,
		Registry: env.registry, DNSProviders: dbTestDNSProviderReader{app: env.app}, IngressHostnames: dbTestIngressHostnameReader{app: env.app}, Now: func() time.Time { return env.now },
		OnCertUpdated: func(context.Context) error { return nil },
		RegisterAccountFunc: func(context.Context, string, string, string, crypto.PrivateKey) (string, error) {
			return "https://acme.test/acct/1", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			issues++
			c, k := makeTestLeafPEM(t, req.Domains, env.now.Add(-time.Hour), env.now.Add(90*24*time.Hour))
			return &acme.IssueResult{CertPEM: c, KeyPEM: k}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{CA: acme.CACustom, DirectoryURL: "https://127.0.0.1:14000/dir", Email: "test@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	mk := func() reconcile.Change {
		return reconcile.Change{Module: acme.ModuleName, Target: "acme:app.example.com", Op: reconcile.OpCreate, Reversible: true,
			After: &acme.OwnedCertChangeState{Owner: "exposure:e1", Domains: []string{"app.example.com"}, AccountID: acc.ID, DNSProviderID: provRec.Id}}
	}
	if err := svc.ApplyChange(ctx, mk()); err != nil {
		t.Fatal(err)
	}
	ch2 := mk()
	if err := svc.ApplyChange(ctx, ch2); err != nil {
		t.Fatal(err)
	}
	if issues != 1 {
		t.Fatalf("expected exactly 1 certificate issuance across idempotent re-apply, got %d", issues)
	}
	if err := svc.RevertChange(ctx, ch2); err != nil {
		t.Fatalf("RevertChange on idempotent step: %v", err)
	}
	if owned, _ := svc.ListOwned(ctx, "exposure:e1"); len(owned) == 0 {
		t.Fatalf("RevertChange deleted the valid owned cert although this step did not create or issue it")
	}
}
