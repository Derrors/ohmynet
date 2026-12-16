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
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

type acmeSyncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *acmeSyncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *acmeSyncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestCertificateExportDirSymlinkAliasRejectedOnCreateUpdateExportAndStartup(t *testing.T) {
	ctx := context.Background()
	env := newACMETestEnv(t, nil)
	exportRoot := t.TempDir()
	logBuf := &acmeSyncBuf{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	certBNew, keyBNew := makeSelfSignedPEM(t, "post-b.example.com", env.now.Add(-time.Hour), env.now.Add(60*24*time.Hour))
	svc, err := acme.NewService(acme.ServiceConfig{
		App:        env.app,
		NetMgr:     env.netMgr,
		Secrets:    env.secrets,
		Audit:      env.auditSvc,
		Reconciler: env.reconciler,
		Registry:   env.registry,
		ExportRoot: exportRoot,
		Logger:     logger,
		Now:        env.nowFn,
		RegisterAccountFunc: func(_ context.Context, _, _, _ string, _ crypto.PrivateKey) (string, error) {
			return "https://acme.example.com/acct/symlink-test", nil
		},
		IssueFunc: func(_ context.Context, _ acme.IssueRequest) (*acme.IssueResult, error) {
			return &acme.IssueResult{
				CertPEM: certBNew,
				KeyPEM:  keyBNew,
			}, nil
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
		t.Fatal(err)
	}
	provCol, err := env.app.FindCollectionByNameOrId(migrations.CollectionDNSProviders)
	if err != nil {
		t.Fatal(err)
	}
	provRec := core.NewRecord(provCol)
	provRec.Set("name", "fake-prov-sym")
	provRec.Set("type", "fake")
	if err := env.app.Save(provRec); err != nil {
		t.Fatal(err)
	}

	// 1. 预先建立 real/ 与符号链接 alias -> real：创建与更新均必须识别别名冲突并拒绝。
	realDir := filepath.Join(exportRoot, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, filepath.Join(exportRoot, "alias")); err != nil {
		t.Fatal(err)
	}

	dirReal := "real"
	dirAlias := "alias"
	dirRealSub := "real/nested/leaf"
	dirAliasSub := "alias/nested/leaf"
	dirSeparate := "separate"

	if _, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"real.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: provRec.Id,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirReal,
	}); err != nil {
		t.Fatalf("create real cert: %v", err)
	}
	if _, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"alias.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: provRec.Id,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirAlias,
	}); !errors.Is(err, acme.ErrConflict) {
		t.Fatalf("expected ErrConflict creating cert with symlink alias export_dir, got %v", err)
	}

	// 不存在的子路径（real/nested/leaf vs alias/nested/leaf）也必须按最长已存在前缀解析出冲突。
	if _, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"real-sub.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: provRec.Id,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirRealSub,
	}); err != nil {
		t.Fatalf("create real/nested/leaf cert: %v", err)
	}
	if _, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"alias-sub.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: provRec.Id,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirAliasSub,
	}); !errors.Is(err, acme.ErrConflict) {
		t.Fatalf("expected ErrConflict for non-existent nested path under symlink alias, got %v", err)
	}

	// UpdateCertificate 将原本独立目录改为符号链接别名也必须拒绝。
	sepCert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"sep.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: provRec.Id,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirSeparate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", sepCert.ID, acme.CertificateInput{
		Domains:       []string{"sep.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: provRec.Id,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirAlias,
	}); !errors.Is(err, acme.ErrConflict) {
		t.Fatalf("expected ErrConflict updating cert export_dir to symlink alias, got %v", err)
	}

	// 2. 保存之后才在磁盘上制造符号链接别名（post-b -> post-a）：
	//    签发导出阶段必须在目录锁内识别冲突并拒绝覆盖，且发出告警；启动扫描同样必须告警并跳过自动重导。
	dirPostA := "post-a"
	dirPostB := "post-b"
	_, err = svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"post-a.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: provRec.Id,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirPostA,
	})
	if err != nil {
		t.Fatal(err)
	}
	certB, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"post-b.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: provRec.Id,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirPostB,
	})
	if err != nil {
		t.Fatal(err)
	}

	postAPath := filepath.Join(exportRoot, dirPostA)
	if err := os.MkdirAll(postAPath, 0o700); err != nil {
		t.Fatal(err)
	}
	origCertA := []byte("-----BEGIN CERTIFICATE-----\nCERT-A-ORIGINAL\n-----END CERTIFICATE-----\n")
	origKeyA := []byte("-----BEGIN PRIVATE KEY-----\nKEY-A-ORIGINAL\n-----END PRIVATE KEY-----\n")
	if err := os.WriteFile(filepath.Join(postAPath, "fullchain.pem"), origCertA, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(postAPath, "privkey.pem"), origKeyA, 0o600); err != nil {
		t.Fatal(err)
	}
	// 保存后在磁盘上将 post-b 指向 post-a。
	if err := os.Symlink(postAPath, filepath.Join(exportRoot, dirPostB)); err != nil {
		t.Fatal(err)
	}

	// 对 certB 执行签发+导出：导出必须被拒绝，post-a 的原有证书/私钥绝不能被覆盖。
	plan, err := svc.PreviewIssue(ctx, certB.ID)
	if err != nil {
		t.Fatalf("PreviewIssue certB: %v", err)
	}
	res, err := svc.ApplyIssue(ctx, "admin", "127.0.0.1", certB.ID, plan.PlanID)
	if err != nil {
		t.Fatalf("ApplyIssue certB: %v", err)
	}
	var sawExportWarn bool
	for _, st := range res.Steps {
		for _, wc := range st.WarningCodes {
			if wc.Code == acme.WarnExportFailed {
				if errStr, _ := wc.Params["error"].(string); strings.Contains(errStr, "resolves to the same directory") {
					sawExportWarn = true
				}
			}
		}
	}
	if !sawExportWarn {
		t.Fatalf("expected export conflict warning code %q in ApplyIssue result, got steps=%+v", acme.WarnExportFailed, res.Steps)
	}
	gotCertA, _ := os.ReadFile(filepath.Join(postAPath, "fullchain.pem"))
	gotKeyA, _ := os.ReadFile(filepath.Join(postAPath, "privkey.pem"))
	if !bytes.Equal(gotCertA, origCertA) || !bytes.Equal(gotKeyA, origKeyA) {
		t.Fatalf("post-a cert/key must not be overwritten by conflicting symlink export, got cert=%q key=%q", gotCertA, gotKeyA)
	}
	if !strings.Contains(logBuf.String(), "refusing ACME certificate export") {
		t.Fatalf("expected warning log refusing conflicting export, got logs=%s", logBuf.String())
	}

	// 3. 存量重复配置在启动恢复时必须被检测并记录告警，跳过冲突目录的自动重导。
	if err := os.WriteFile(filepath.Join(postAPath, ".ohmynet-privkey-8888.tmp"), []byte("LEFT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := svc.RecoverStartupExports(ctx); n != 0 {
		t.Fatalf("expected 0 recovered dirs when only conflicting duplicate dirs have leftovers, got %d", n)
	}
	if !strings.Contains(logBuf.String(), "detected duplicate ACME export_dir across certificates on startup") {
		t.Fatalf("expected startup duplicate export_dir warning log, got logs=%s", logBuf.String())
	}
}

func TestServiceStartTriggersStartupExportRecovery(t *testing.T) {
	ctx := context.Background()
	env := newACMETestEnv(t, nil)
	svc, exportRoot, accID, provID := seedACMEExportTestDeps(t, env)

	dirStart := "start-recover-app"
	cert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"start-recover.example.com"},
		AccountID:     accID,
		DNSProviderID: provID,
		KeyType:       acme.KeyTypeEC256,
		ExportDir:     &dirStart,
	})
	if err != nil {
		t.Fatal(err)
	}

	latestCert, latestKey := makeSelfSignedPEM(t, "start-recover.example.com", env.now.Add(-time.Hour), env.now.Add(60*24*time.Hour))
	keyMeta, err := env.secrets.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "start-recover-key",
		Kind:  secret.KindTLSKey,
		Value: string(latestKey),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := env.app.FindRecordById(migrations.CollectionCertificates, cert.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec.Set("status", acme.StatusValid)
	rec.Set("cert_pem", string(latestCert))
	rec.Set("key", keyMeta.ID)
	rec.Set("not_before", env.now.Add(-time.Hour).Format(time.RFC3339))
	rec.Set("not_after", env.now.Add(60*24*time.Hour).Format(time.RFC3339))
	if err := env.app.Save(rec); err != nil {
		t.Fatal(err)
	}

	targetPath := filepath.Join(exportRoot, dirStart)
	if err := os.MkdirAll(targetPath, 0o700); err != nil {
		t.Fatal(err)
	}
	leftoverTmp := filepath.Join(targetPath, ".ohmynet-privkey-9999.tmp")
	for name, body := range map[string][]byte{
		"fullchain.pem":               []byte("HALF-CERT"),
		"privkey.pem":                 []byte("OLD-KEY"),
		".ohmynet-fullchain-9999.bak": []byte("OLD-CERT"),
		".ohmynet-privkey-9999.tmp":   []byte("HALF-KEY"),
	} {
		if err := os.WriteFile(filepath.Join(targetPath, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	svc.Start(runCtx)
	defer func() {
		cancel()
		svc.Stop()
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, tmpErr := os.Lstat(leftoverTmp)
		gotCert, certErr := os.ReadFile(filepath.Join(targetPath, "fullchain.pem"))
		gotKey, keyErr := os.ReadFile(filepath.Join(targetPath, "privkey.pem"))
		if errors.Is(tmpErr, os.ErrNotExist) && certErr == nil && keyErr == nil &&
			bytes.Equal(gotCert, latestCert) && bytes.Equal(gotKey, latestKey) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("Service.Start did not trigger startup export recovery within deadline")
}
