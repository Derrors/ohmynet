package acme_test

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
)

// TestAllCertificateLifecyclePathsNotifyIngress 验证所有会变更或删除 TLS 证书与私钥的路径
// （手动签发、定时续签、过期标记、切换 deploy_ingress、删除证书、Exposure 持有的证书创建与销毁清理）
// 都会显式触发 OnCertUpdated 通知 ingress 重载，不依赖密钥保存钩子。
func TestAllCertificateLifecyclePathsNotifyIngress(t *testing.T) {
	ctx := context.Background()
	env := newACMETestEnv(t, nil)
	dnsProvID := env.createFakeDNSProvider(t, "fake-reload-notify")

	var reloadCalls atomic.Int32
	var failIssue atomic.Bool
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
		OnCertUpdated: func(context.Context) error {
			reloadCalls.Add(1)
			return nil
		},
		RegisterAccountFunc: func(context.Context, string, string, string, crypto.PrivateKey) (string, error) {
			return "https://acme.example.test/acct/reload", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			if failIssue.Load() {
				return nil, errors.New("simulated renewal failure after expiry")
			}
			now := env.nowFn()
			certPEM, keyPEM := makeTestLeafPEM(t, req.Domains, now.Add(-time.Hour), now.Add(90*24*time.Hour))
			return &acme.IssueResult{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir",
		Email:        "reload@example.com",
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}

	// 1. 手动签发（deploy_ingress=true）
	deployTrue := true
	cert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"app.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
		DeployIngress: &deployTrue,
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	reloadCalls.Store(0)
	prev, err := svc.PreviewIssue(ctx, cert.ID)
	if err != nil {
		t.Fatalf("PreviewIssue: %v", err)
	}
	if res, err := svc.ApplyIssue(ctx, "admin", "127.0.0.1", cert.ID, prev.PlanID); err != nil || !res.Success {
		t.Fatalf("ApplyIssue: res=%+v err=%v", res, err)
	}
	if got := reloadCalls.Load(); got != 1 {
		t.Fatalf("manual issue: expected OnCertUpdated called 1 time, got %d", got)
	}

	// 2. 定时续签（推进至到期前 20 天触发自动续签）
	reloadCalls.Store(0)
	env.advance(70 * 24 * time.Hour)
	sum := svc.RenewDueCertificates(ctx)
	if sum.Succeeded != 1 {
		t.Fatalf("RenewDueCertificates: expected 1 succeeded, got %+v", sum)
	}
	if got := reloadCalls.Load(); got != 1 {
		t.Fatalf("scheduled renewal: expected OnCertUpdated called 1 time, got %d", got)
	}

	// 3. 切换 deploy_ingress（true -> false -> true）
	reloadCalls.Store(0)
	deployFalse := false
	if _, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", cert.ID, acme.CertificateInput{
		DeployIngress: &deployFalse,
	}); err != nil {
		t.Fatalf("UpdateCertificate deploy=false: %v", err)
	}
	if got := reloadCalls.Load(); got != 1 {
		t.Fatalf("toggle deploy_ingress off: expected OnCertUpdated called 1 time, got %d", got)
	}
	if _, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", cert.ID, acme.CertificateInput{
		DeployIngress: &deployTrue,
	}); err != nil {
		t.Fatalf("UpdateCertificate deploy=true: %v", err)
	}
	if got := reloadCalls.Load(); got != 2 {
		t.Fatalf("toggle deploy_ingress on: expected OnCertUpdated called 2 times total, got %d", got)
	}

	// 3b. 过期标记（推进至超过 NotAfter 且续签失败 -> scheduler 标记为 expired 并通知 ingress）
	reloadCalls.Store(0)
	failIssue.Store(true)
	env.advance(95 * 24 * time.Hour)
	_ = svc.RenewDueCertificates(ctx)
	failIssue.Store(false)
	if got := reloadCalls.Load(); got != 1 {
		t.Fatalf("mark expired: expected OnCertUpdated called 1 time, got %d", got)
	}

	// 4. 手动删除证书
	reloadCalls.Store(0)
	if _, err := svc.DeleteCertificate(ctx, "admin", "127.0.0.1", cert.ID); err != nil {
		t.Fatalf("DeleteCertificate: %v", err)
	}
	if got := reloadCalls.Load(); got != 1 {
		t.Fatalf("DeleteCertificate: expected OnCertUpdated called 1 time, got %d", got)
	}

	// 5. Exposure 托管证书：创建签发 + 删除 Exposure 清理（OpDelete -> ReleaseOwnedCertificate）
	owner := "exposure:exp-reload-test"
	reloadCalls.Store(0)
	createCh := reconcile.Change{
		Module:     acme.ModuleName,
		Target:     "acme:owned:exp-reload-test:svc.example.com",
		Op:         reconcile.OpCreate,
		Reversible: true,
		After: &acme.OwnedCertChangeState{
			Owner:         owner,
			Domains:       []string{"svc.example.com"},
			AccountID:     acc.ID,
			DNSProviderID: dnsProvID,
		},
	}
	if err := svc.ApplyChange(ctx, createCh); err != nil {
		t.Fatalf("ApplyChange(owned create): %v", err)
	}
	if got := reloadCalls.Load(); got != 1 {
		t.Fatalf("owned cert issue: expected OnCertUpdated called 1 time, got %d", got)
	}

	owned, err := svc.ListOwned(ctx, owner)
	if err != nil || len(owned) != 1 {
		t.Fatalf("ListOwned: got %+v err=%v", owned, err)
	}

	reloadCalls.Store(0)
	deleteCh := reconcile.Change{
		Module:     acme.ModuleName,
		Target:     "acme:owned:exp-reload-test:svc.example.com",
		Op:         reconcile.OpDelete,
		Reversible: false,
		Before: &acme.OwnedCertChangeState{
			Owner:         owner,
			CertID:        owned[0].ID,
			Domains:       owned[0].Domains,
			AccountID:     acc.ID,
			DNSProviderID: dnsProvID,
		},
	}
	if err := svc.ApplyChange(ctx, deleteCh); err != nil {
		t.Fatalf("ApplyChange(owned delete): %v", err)
	}
	if got := reloadCalls.Load(); got != 1 {
		t.Fatalf("exposure teardown cert cleanup: expected OnCertUpdated called 1 time, got %d", got)
	}
}

func TestOnCertUpdatedFailureLogsWarnAndSurfacesWarning(t *testing.T) {
	ctx := context.Background()
	env := newACMETestEnv(t, nil)
	dnsProvID := env.createFakeDNSProvider(t, "fake-reload-fail")

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	reloadErr := errors.New("simulated ingress reload failure")
	svc, err := acme.NewService(acme.ServiceConfig{
		App:              env.app,
		NetMgr:           env.netMgr,
		Secrets:          env.secrets,
		Audit:            env.auditSvc,
		Reconciler:       env.reconciler,
		Registry:         env.registry,
		DNSProviders:     dbTestDNSProviderReader{app: env.app},
		IngressHostnames: dbTestIngressHostnameReader{app: env.app},
		Logger:           logger,
		Now:              env.nowFn,
		OnCertUpdated: func(context.Context) error {
			return reloadErr
		},
		RegisterAccountFunc: func(context.Context, string, string, string, crypto.PrivateKey) (string, error) {
			return "https://acme.example.test/acct/reload-fail", nil
		},
	})
	if err != nil {
		t.Fatalf("acme.NewService: %v", err)
	}
	t.Cleanup(svc.Stop)

	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir",
		Email:        "ops@example.com",
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	deployTrue := true
	cert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"reload-fail.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
		DeployIngress: &deployTrue,
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	deployFalse := false
	updated, err := svc.UpdateCertificate(ctx, "admin", "127.0.0.1", cert.ID, acme.CertificateInput{
		Domains:       []string{"reload-fail.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
		DeployIngress: &deployFalse,
	})
	if err != nil {
		t.Fatalf("UpdateCertificate: %v", err)
	}
	if !strings.Contains(logBuf.String(), "simulated ingress reload failure") {
		t.Fatalf("UpdateCertificate: expected Warn log on ingress reload failure, got logs=%q", logBuf.String())
	}
	if len(updated.Warnings) != 1 || updated.Warnings[0].Code != acme.WarnIngressReloadFailed {
		t.Fatalf("UpdateCertificate: expected WarnIngressReloadFailed in DTO.Warnings, got %+v", updated.Warnings)
	}

	logBuf.Reset()
	delRes, err := svc.DeleteCertificate(ctx, "admin", "127.0.0.1", cert.ID)
	if err != nil {
		t.Fatalf("DeleteCertificate: %v", err)
	}
	if !strings.Contains(logBuf.String(), "simulated ingress reload failure") {
		t.Fatalf("DeleteCertificate: expected Warn log on ingress reload failure, got logs=%q", logBuf.String())
	}
	if len(delRes.Warnings) != 1 || delRes.Warnings[0].Code != acme.WarnIngressReloadFailed {
		t.Fatalf("DeleteCertificate: expected WarnIngressReloadFailed in DeleteCertificateResult.Warnings, got %+v", delRes.Warnings)
	}
}

// TestApplyIssueLogsWarnWhenIngressReloadFails 验证证书签发/续签写库成功后，若 notifyCertUpdated 失败，
// 除向步骤结果写入结构化告警码外，还会记录 Warn 日志（确保后台自动续签热重载失败可见）。
func TestApplyIssueLogsWarnWhenIngressReloadFails(t *testing.T) {
	ctx := context.Background()
	env := newACMETestEnv(t, nil)
	dnsProvID := env.createFakeDNSProvider(t, "fake-issue-warn")

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	svc, err := acme.NewService(acme.ServiceConfig{
		App:              env.app,
		NetMgr:           env.netMgr,
		Secrets:          env.secrets,
		Audit:            env.auditSvc,
		Reconciler:       env.reconciler,
		Registry:         env.registry,
		DNSProviders:     dbTestDNSProviderReader{app: env.app},
		IngressHostnames: dbTestIngressHostnameReader{app: env.app},
		Logger:           logger,
		Now:              env.nowFn,
		OnCertUpdated: func(context.Context) error {
			return errors.New("simulated issue-time ingress reload failure")
		},
		RegisterAccountFunc: func(context.Context, string, string, string, crypto.PrivateKey) (string, error) {
			return "https://acme.example.test/acct/issue-warn", nil
		},
		IssueFunc: func(_ context.Context, req acme.IssueRequest) (*acme.IssueResult, error) {
			now := env.nowFn()
			certPEM, keyPEM := makeTestLeafPEM(t, req.Domains, now.Add(-time.Hour), now.Add(90*24*time.Hour))
			return &acme.IssueResult{CertPEM: certPEM, KeyPEM: keyPEM}, nil
		},
	})
	if err != nil {
		t.Fatalf("acme.NewService: %v", err)
	}
	t.Cleanup(svc.Stop)

	acc, err := svc.CreateAccount(ctx, "admin", "127.0.0.1", acme.AccountInput{
		CA:           acme.CACustom,
		DirectoryURL: "https://127.0.0.1:14000/dir",
		Email:        "ops@example.com",
	})
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	deployTrue := true
	cert, err := svc.CreateCertificate(ctx, "admin", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"issue-warn.example.com"},
		AccountID:     acc.ID,
		DNSProviderID: dnsProvID,
		DeployIngress: &deployTrue,
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	preview, err := svc.PreviewIssue(ctx, cert.ID)
	if err != nil {
		t.Fatalf("PreviewIssue: %v", err)
	}
	if _, err := svc.ApplyIssue(ctx, "admin", "127.0.0.1", cert.ID, preview.PlanID); err != nil {
		t.Fatalf("ApplyIssue: %v", err)
	}
	if !strings.Contains(logBuf.String(), "simulated issue-time ingress reload failure") {
		t.Fatalf("ApplyIssue: expected Warn log when ingress reload fails, got logs=%q", logBuf.String())
	}
}
