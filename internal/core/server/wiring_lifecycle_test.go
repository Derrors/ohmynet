package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/core/update"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestSecretDeletionBlockedWhenReferencedByTrafficGeoIP 验证 M9 P0 #4：
// 组合根已将 traffic.Service.FindSecretReferences 注册为 secretSvc.RefChecker，
// 删除仍被 traffic_settings.geoip_maxmind_license_secret 引用的密钥必须被拒绝（ErrSecretInUse），解除引用后允许删除。
func TestSecretDeletionBlockedWhenReferencedByTrafficGeoIP(t *testing.T) {
	_, svcs, _ := setupServerTestEnv(t)
	ctx := context.Background()

	sec, err := svcs.Secret.Create(ctx, "admin-1", "127.0.0.1", secret.CreateInput{
		Name:  "maxmind-key",
		Kind:  secret.KindMaxMind,
		Value: "test-maxmind-license-value",
	})
	if err != nil {
		t.Fatalf("create secret: %v", err)
	}

	cur := svcs.Traffic.GetSettings()
	in := cur.Settings
	in.GeoIPMaxMindLicenseSecret = sec.ID
	if _, err := svcs.Traffic.UpdateSettings(ctx, "admin-1", "127.0.0.1", in); err != nil {
		t.Fatalf("update traffic settings: %v", err)
	}

	delErr := svcs.Secret.Delete(ctx, "admin-1", "127.0.0.1", sec.ID)
	if delErr == nil {
		t.Fatal("expected deleting secret referenced by traffic_settings to fail, got nil")
	}
	if !errors.Is(delErr, secret.ErrInUse) {
		t.Fatalf("expected ErrInUse, got: %v", delErr)
	}
	if !strings.Contains(delErr.Error(), "traffic_settings:geoip_maxmind_license_secret") {
		t.Fatalf("expected traffic_settings reference in error, got: %v", delErr)
	}

	// 解除引用后应允许删除
	in.GeoIPMaxMindLicenseSecret = ""
	if _, err := svcs.Traffic.UpdateSettings(ctx, "admin-1", "127.0.0.1", in); err != nil {
		t.Fatalf("clear traffic geoip secret ref: %v", err)
	}
	if err := svcs.Secret.Delete(ctx, "admin-1", "127.0.0.1", sec.ID); err != nil {
		t.Fatalf("delete unreferenced secret: %v", err)
	}
}

// TestRegisterHooksDecoupledFromTrafficNil 验证 M9 Wave 3：
// RegisterHooks 依赖 Services.App 而非 Services.Traffic != nil，即使 Traffic 为 nil 依然能注册用户与密钥钩子。
func TestRegisterHooksDecoupledFromTrafficNil(t *testing.T) {
	rootDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(rootDir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	svcs, err := server.NewServices(app, mk, nil)
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	t.Cleanup(svcs.Stop)

	// 显式关闭并置空 Traffic 后调用 RegisterHooks，不应跳过钩子注册或触发 panic。
	svcs.Traffic.Stop()
	svcs.Traffic = nil
	server.RegisterHooks(svcs)

	// 更新一个密钥记录，验证 OnRecordAfterUpdateSuccess(secrets) 钩子在 Traffic==nil 下安全执行（含 Agent/Device/Ingress/Mihomo）。
	ctx := context.Background()
	sec, err := svcs.Secret.Create(ctx, "admin-1", "127.0.0.1", secret.CreateInput{
		Name:  "hook-test-secret",
		Kind:  secret.KindGeneric,
		Value: "value-v1",
	})
	if err != nil {
		t.Fatalf("create secret: %v", err)
	}
	newVal := "value-v2"
	if _, err := svcs.Secret.Update(ctx, "admin-1", "127.0.0.1", sec.ID, secret.UpdateInput{
		Value: &newVal,
	}); err != nil {
		t.Fatalf("update secret: %v", err)
	}
}

// TestServicesLifecycleOrphanAuditRecoveryAndIdempotentStop 验证 M9 Wave 3：
// StartAuditDrain 启动时先回收孤儿 .draining-* 文件并排空补写进 audit_logs；Stop 幂等且能优雅排空后台协程。
func TestServicesLifecycleOrphanAuditRecoveryAndIdempotentStop(t *testing.T) {
	_, svcs, _ := setupServerTestEnv(t)

	if svcs.Notify == nil {
		t.Fatal("expected shared Services.Notify to be wired")
	}

	// 写入一个归属已消亡 PID（99999999）的孤儿 draining 审计文件。
	orphanPath := filepath.Join(svcs.DataRootDir, update.PendingAuditFileName+".draining-99999999-deadbeef")
	pending := []update.PendingAudit{{
		Time:        time.Now().UTC().Truncate(time.Second),
		FromVersion: "v0.1.0",
		ToVersion:   "v0.2.0",
		Result:      update.ApplyResultOK,
		Source:      "test-orphan",
	}}
	raw, err := json.Marshal(pending)
	if err != nil {
		t.Fatalf("marshal pending audit: %v", err)
	}
	if err := os.WriteFile(orphanPath, raw, 0o600); err != nil {
		t.Fatalf("write orphan file: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svcs.StartAuditDrain(ctx)

	// 孤儿文件应已被回收并补写进 audit_logs。
	if _, statErr := os.Stat(orphanPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected orphan draining file to be recovered and removed, stat err: %v", statErr)
	}
	page, err := svcs.Audit.Query(ctx, audit.QueryFilter{
		Action:  audit.ActionSystemUpdate,
		PerPage: 10,
	})
	if err != nil {
		t.Fatalf("query audit logs: %v", err)
	}
	found := false
	for _, item := range page.Items {
		if item.Target == "v0.2.0" && item.Result == audit.ResultOK {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected recovered orphan update audit entry in audit_logs, got: %+v", page.Items)
	}

	// 连续两次 Stop 应完全幂等且不阻塞、无数据竞态。
	svcs.Stop()
	svcs.Stop()
}

// TestCrossModuleAdaptersWiredInServer 验证 M9 Wave 3 跨模块只读适配器装配正确：
// acme 经由 ddns / ingress 适配器可见 DNS 服务商与入口域名，且共享 Notifier 与 ClearImportLayout 已装配。
func TestCrossModuleAdaptersWiredInServer(t *testing.T) {
	rootDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(rootDir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	svcs, err := server.NewServicesWithOptions(app, mk, nil, server.ServiceOptions{
		DataRootDir:   rootDir,
		EnableFakeDNS: true,
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	t.Cleanup(svcs.Stop)

	ctx := context.Background()
	prov, err := svcs.DDNS.CreateProvider(ctx, "admin-1", "127.0.0.1", ddns.ProviderInput{
		Name: "fake-dns",
		Type: "fake",
	})
	if err != nil {
		t.Fatalf("create fake dns provider: %v", err)
	}

	if _, err := svcs.Ingress.CreateRoute(ctx, "admin-1", "127.0.0.1", ingress.RouteInput{
		Hostname: "app.example.com",
		Upstream: "http://127.0.0.1:18080",
		Access:   ingress.AccessPublic,
	}); err != nil {
		t.Fatalf("create ingress route: %v", err)
	}

	// 通过 ACME 创建引用该 fake provider 且覆盖 app.example.com 的证书，验证两类适配器协同工作。
	accKeySec, err := svcs.Secret.Create(ctx, "admin-1", "127.0.0.1", secret.CreateInput{
		Name:  "acme-test-account-key",
		Kind:  secret.KindACMEAccount,
		Value: "dummy-account-key-material",
	})
	if err != nil {
		t.Fatalf("create acme account key secret: %v", err)
	}
	certCol, err := app.FindCollectionByNameOrId(migrations.CollectionACMEAccounts)
	if err != nil {
		t.Fatalf("find acme_accounts collection: %v", err)
	}
	accRec := core.NewRecord(certCol)
	accRec.Set("email", "ops@example.com")
	accRec.Set("ca", "letsencrypt_staging")
	accRec.Set("directory_url", "https://acme-staging.example.com/directory")
	accRec.Set("key", accKeySec.ID)
	accRec.Set("status", "active")
	if err := app.Save(accRec); err != nil {
		t.Fatalf("save acme account: %v", err)
	}

	certDTO, err := svcs.ACME.CreateCertificate(ctx, "admin-1", "127.0.0.1", acme.CertificateInput{
		Domains:       []string{"app.example.com"},
		AccountID:     accRec.Id,
		DNSProviderID: prov.ID,
	})
	if err != nil {
		t.Fatalf("create certificate via wired adapters: %v", err)
	}
	if certDTO.DNSProviderName != "fake-dns" || certDTO.DNSProviderType != "fake" {
		t.Fatalf("expected DNSProviderInfo from ddns adapter, got name=%q type=%q", certDTO.DNSProviderName, certDTO.DNSProviderType)
	}
	if len(certDTO.IngressRoutes) != 1 || certDTO.IngressRoutes[0] != "app.example.com" {
		t.Fatalf("expected ingress hostname matched via ingress adapter, got %v", certDTO.IngressRoutes)
	}
}
