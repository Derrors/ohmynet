package acme_test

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
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func seedACMEExportTestDeps(t *testing.T, env *acmeTestEnv) (*acme.Service, string, string, string) {
	t.Helper()
	ctx := context.Background()
	exportRoot := t.TempDir()

	svc, err := acme.NewService(acme.ServiceConfig{
		App:        env.app,
		NetMgr:     env.netMgr,
		Secrets:    env.secrets,
		Audit:      env.auditSvc,
		Reconciler: env.reconciler,
		Registry:   env.registry,
		ExportRoot: exportRoot,
		Now:        env.nowFn,
		RegisterAccountFunc: func(_ context.Context, _, _, _ string, _ crypto.PrivateKey) (string, error) {
			return "https://acme.example.com/acct/export-test", nil
		},
	})
	if err != nil {
		t.Fatalf("new acme svc: %v", err)
	}

	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:    acme.CALetsEncryptStaging,
		Email: "ops@example.com",
	})
	if err != nil {
		t.Fatalf("create account: %v", err)
	}

	provCol, err := env.app.FindCollectionByNameOrId(migrations.CollectionDNSProviders)
	if err != nil {
		t.Fatal(err)
	}
	provRec := core.NewRecord(provCol)
	provRec.Set("name", "fake-prov")
	provRec.Set("type", "fake")
	if err := env.app.Save(provRec); err != nil {
		t.Fatal(err)
	}

	return svc, exportRoot, acc.ID, provRec.Id
}

func makeSelfSignedPEM(t *testing.T, domain string, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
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
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestCertificateExportDirUniquenessRejectedOnCreateAndUpdate(t *testing.T) {
	ctx := context.Background()
	env := newACMETestEnv(t, nil)
	svc, _, accID, provID := seedACMEExportTestDeps(t, env)

	dirShared := "site-shared"
	dirOther := "site-other"

	c1, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"one.example.com"},
		AccountID:     accID,
		DNSProviderID: provID,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirShared,
	})
	if err != nil {
		t.Fatalf("create cert 1: %v", err)
	}

	// 同目录（含不同写法 "./site-shared/"）在 CreateCertificate 时必须拒绝并返回 ErrConflict。
	dirDupVariant := "./site-shared/"
	if _, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"two.example.com"},
		AccountID:     accID,
		DNSProviderID: provID,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirDupVariant,
	}); !errors.Is(err, acme.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate export_dir on Create, got: %v", err)
	}

	c2, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"two.example.com"},
		AccountID:     accID,
		DNSProviderID: provID,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirOther,
	})
	if err != nil {
		t.Fatalf("create cert 2 with distinct dir: %v", err)
	}

	// UpdateCertificate 将 cert 2 改成已被 cert 1 占用的目录 -> 拒绝 ErrConflict。
	if _, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", c2.ID, acme.CertificateInput{
		ExportDir: &dirShared,
	}); !errors.Is(err, acme.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate export_dir on Update, got: %v", err)
	}

	// 证书自身保持同一 export_dir 更新应正常成功。
	if _, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", c1.ID, acme.CertificateInput{
		ExportDir: &dirShared,
	}); err != nil {
		t.Fatalf("updating cert 1 keeping its own export_dir should succeed: %v", err)
	}
}

func TestStartupRecoverExportsCleansLeftoversAndReexportsValidCert(t *testing.T) {
	ctx := context.Background()
	env := newACMETestEnv(t, nil)
	svc, exportRoot, accID, provID := seedACMEExportTestDeps(t, env)

	dirValid := "app-valid"
	dirPending := "app-pending"
	cValid, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"valid.example.com"},
		AccountID:     accID,
		DNSProviderID: provID,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirValid,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"pending.example.com"},
		AccountID:     accID,
		DNSProviderID: provID,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirPending,
	}); err != nil {
		t.Fatal(err)
	}

	now := env.nowFn()
	latestCert, latestKey := makeSelfSignedPEM(t, "valid.example.com", now.Add(-time.Hour), now.Add(60*24*time.Hour))
	keySec, err := env.secrets.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "startup-export-key",
		Kind:  secret.KindTLSKey,
		Value: string(latestKey),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := env.app.FindRecordById(migrations.CollectionCertificates, cValid.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec.Set("cert_pem", string(latestCert))
	rec.Set("key", keySec.ID)
	rec.Set("not_before", now.Add(-time.Hour).UTC().Format(time.RFC3339))
	rec.Set("not_after", now.Add(60*24*time.Hour).UTC().Format(time.RFC3339))
	rec.Set("status", acme.StatusValid)
	if err := env.app.Save(rec); err != nil {
		t.Fatal(err)
	}

	// 模拟崩溃残留：
	// 1. app-valid 目录存在两次 rename 之间崩溃的残留（含用户无关 .ohmynet-notes.bak）；
	// 2. app-pending 目录存在首次导出崩溃遗留的孤立 fullchain.pem 与 .ohmynet-privkey-*.tmp。
	validPath := filepath.Join(exportRoot, dirValid)
	pendingPath := filepath.Join(exportRoot, dirPending)
	if err := os.MkdirAll(validPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pendingPath, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		"fullchain.pem":               []byte("CRASHED-NEW-CERT"),
		"privkey.pem":                 []byte("OLD-KEY"),
		".ohmynet-fullchain-1001.bak": []byte("OLD-CERT"),
		".ohmynet-privkey-1001.bak":   []byte("OLD-KEY"),
		".ohmynet-privkey-1001.tmp":   []byte("CRASHED-NEW-KEY"),
		".ohmynet-notes.bak":          []byte("user-keep"),
	} {
		if err := os.WriteFile(filepath.Join(validPath, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string][]byte{
		"fullchain.pem":             []byte("ORPHAN-CERT"),
		".ohmynet-privkey-2002.tmp": []byte("ORPHAN-KEY-TMP"),
	} {
		if err := os.WriteFile(filepath.Join(pendingPath, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if n := svc.RecoverStartupExports(ctx); n != 2 {
		t.Fatalf("expected 2 export directories recovered on startup, got %d", n)
	}

	// app-valid 不仅恢复清理了残留，还重新导出了最新有效证书与私钥，且保留用户文件 .ohmynet-notes.bak。
	gotCert, err := os.ReadFile(filepath.Join(validPath, "fullchain.pem"))
	if err != nil || !bytes.Equal(gotCert, latestCert) {
		t.Fatalf("expected valid cert re-exported on startup, got=%q err=%v", gotCert, err)
	}
	gotKey, err := os.ReadFile(filepath.Join(validPath, "privkey.pem"))
	if err != nil || !bytes.Equal(gotKey, latestKey) {
		t.Fatalf("expected valid key re-exported on startup, got=%q err=%v", gotKey, err)
	}
	gotNotes, err := os.ReadFile(filepath.Join(validPath, ".ohmynet-notes.bak"))
	if err != nil || string(gotNotes) != "user-keep" {
		t.Fatalf("expected unrelated .ohmynet-notes.bak preserved, got=%q err=%v", gotNotes, err)
	}

	// app-pending 孤立 fullchain.pem 与临时文件已全部清空。
	entries, err := os.ReadDir(pendingPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected pending export dir empty after orphan recovery, got %d entries", len(entries))
	}
}
