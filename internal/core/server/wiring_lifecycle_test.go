package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/core/update"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/exposure"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/tunnel"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestSecretDeletionBlockedWhenReferencedByTrafficGeoIP 验证 M9 P0 #4：
// 组合根已将 traffic.Service.FindSecretReferences 注册为 secretSvc.RefChecker，
// 删除仍被 traffic_settings.geoip_maxmind_license_secret 引用的密钥必须被拒绝（ErrSecretInUse），解除引用后允许删除。
func TestSecretDeletionBlockedWhenReferencedByTrafficGeoIP(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	svcs, err := server.NewServicesWithOptions(app, mk, nil, server.ServiceOptions{
		SysNet: staticMCPTestSysNet{},
	})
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
	t.Parallel()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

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
		SysNet:        staticMCPTestSysNet{},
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
	certCol, err := app.FindCollectionByNameOrId(collections.CollectionACMEAccounts)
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

type hookStepApplier struct {
	inner    reconcile.StepApplier
	onApply  func(ctx context.Context, c reconcile.Change) error
	onRevert func(ctx context.Context, c reconcile.Change) error
}

func (h *hookStepApplier) Name() string { return h.inner.Name() }

func (h *hookStepApplier) ApplyChange(ctx context.Context, c reconcile.Change) error {
	if h.onApply != nil {
		return h.onApply(ctx, c)
	}
	return h.inner.ApplyChange(ctx, c)
}

func (h *hookStepApplier) RevertChange(ctx context.Context, c reconcile.Change) error {
	if h.onRevert != nil {
		return h.onRevert(ctx, c)
	}
	return h.inner.RevertChange(ctx, c)
}

type runningTunnelManager struct {
	exposure.TunnelManager
}

func (runningTunnelManager) IsServerRunning(string) bool { return true }

// TestServicesStopCompletesExposureRollbackBeforeStoppingDependents 验证 Services.Stop() 的关机分层顺序：
// 当 Exposure 扩张 Apply 正在执行时调用 Services.Stop()，Exposure 必须先完成在途任务的逆序回滚，
// 回滚期间下游依赖（Ingress 监听器等）保持活跃；Exposure.Stop() 返回后下游模块才停止。
func TestServicesStopCompletesExposureRollbackBeforeStoppingDependents(t *testing.T) {
	t.Parallel()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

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
		SysNet:        staticMCPTestSysNet{},
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	t.Cleanup(svcs.Stop)

	ctx := context.Background()
	if _, err := svcs.Ingress.UpdateSettings(ctx, "admin-1", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"127.0.0.1:0"},
		FRPListen:    "127.0.0.1:0",
	}); err != nil {
		t.Fatalf("configure ingress loopback listener: %v", err)
	}

	enteredTunnel := make(chan struct{})
	var enteredOnce sync.Once
	var ingressRevertCalled atomic.Bool
	var ingressListeningDuringRevert atomic.Bool

	customRec := reconcile.NewExecutor(svcs.Audit)
	if err := customRec.Register(&hookStepApplier{
		inner: svcs.Ingress,
		onRevert: func(rctx context.Context, c reconcile.Change) error {
			st, stErr := svcs.Ingress.Status(context.Background())
			if stErr == nil && len(st.Listeners) > 0 {
				allUp := true
				for _, ln := range st.Listeners {
					if !ln.Listening {
						allUp = false
						break
					}
				}
				ingressListeningDuringRevert.Store(allUp)
			}
			ingressRevertCalled.Store(true)
			return svcs.Ingress.RevertChange(rctx, c)
		},
	}); err != nil {
		t.Fatalf("register ingress hook: %v", err)
	}
	if err := customRec.Register(&hookStepApplier{
		inner: svcs.Tunnel,
		onApply: func(actx context.Context, _ reconcile.Change) error {
			enteredOnce.Do(func() { close(enteredTunnel) })
			<-actx.Done()
			return actx.Err()
		},
	}); err != nil {
		t.Fatalf("register tunnel hook: %v", err)
	}
	if err := customRec.Register(svcs.DDNS); err != nil {
		t.Fatalf("register ddns: %v", err)
	}
	if err := customRec.Register(&hookStepApplier{
		inner:    svcs.ACME,
		onApply:  func(context.Context, reconcile.Change) error { return nil },
		onRevert: func(context.Context, reconcile.Change) error { return nil },
	}); err != nil {
		t.Fatalf("register acme hook: %v", err)
	}

	expSvc, err := exposure.NewService(exposure.ServiceConfig{
		App:           app,
		Reconciler:    customRec,
		Audit:         svcs.Audit,
		Secrets:       svcs.Secret,
		Devices:       svcs.Device,
		PortMappings:  svcs.Device,
		DDNS:          svcs.DDNS,
		ACME:          svcs.ACME,
		Ingress:       svcs.Ingress,
		Tunnel:        runningTunnelManager{TunnelManager: svcs.Tunnel},
		Agent:         svcs.Agent,
		Netdiag:       svcs.Netdiag,
		MihomoManaged: svcs.MihomoManaged,
	})
	if err != nil {
		t.Fatalf("new custom exposure service: %v", err)
	}
	svcs.Exposure.Stop()
	svcs.Exposure = expSvc

	if err := svcs.Start(ctx); err != nil {
		t.Fatalf("svcs.Start: %v", err)
	}

	stBefore, err := svcs.Ingress.Status(ctx)
	if err != nil || len(stBefore.Listeners) == 0 {
		t.Fatalf("expected ingress listening after Start, got %+v err=%v", stBefore, err)
	}

	zones := []string{"example.com"}
	enabled := true
	prov, err := svcs.DDNS.CreateProvider(ctx, "admin-1", "127.0.0.1", ddns.ProviderInput{
		Name:    "stop-order-dns",
		Type:    "fake",
		Zones:   &zones,
		Enabled: &enabled,
	})
	if err != nil {
		t.Fatalf("create fake dns provider: %v", err)
	}
	frpTok, err := svcs.Secret.Create(ctx, "admin-1", "127.0.0.1", secret.CreateInput{
		Name:  "stop-order-frp-tok",
		Kind:  secret.KindFRP,
		Value: "tok-stop-order",
	})
	if err != nil {
		t.Fatalf("create frp token secret: %v", err)
	}
	autoStart := false
	frpSrv, err := svcs.Tunnel.CreateServer(ctx, "admin-1", "127.0.0.1", tunnel.ServerInput{
		Name:       "stop-order-vps",
		ServerAddr: "198.51.100.20",
		ServerPort: 7000,
		AuthMethod: "token",
		AuthSecret: frpTok.ID,
		Enabled:    &enabled,
		AutoStart:  &autoStart,
	})
	if err != nil {
		t.Fatalf("create frp server: %v", err)
	}
	tunPlan, err := svcs.Tunnel.PreviewPendingChanges(ctx, "admin-1", frpSrv.ID)
	if err != nil {
		t.Fatalf("preview frp server: %v", err)
	}
	if _, err := svcs.Tunnel.ApplyPendingPlan(ctx, "admin-1", "127.0.0.1", tunPlan.PlanID); err != nil {
		t.Fatalf("apply frp server: %v", err)
	}

	accKeySec, err := svcs.Secret.Create(ctx, "admin-1", "127.0.0.1", secret.CreateInput{
		Name:  "stop-order-acme-key",
		Kind:  secret.KindACMEAccount,
		Value: "dummy-acme-key",
	})
	if err != nil {
		t.Fatalf("create acme key secret: %v", err)
	}
	accCol, err := app.FindCollectionByNameOrId(collections.CollectionACMEAccounts)
	if err != nil {
		t.Fatalf("find acme_accounts collection: %v", err)
	}
	accRec := core.NewRecord(accCol)
	accRec.Set("email", "ops@example.com")
	accRec.Set("ca", "letsencrypt_staging")
	accRec.Set("directory_url", "https://acme-staging.example.com/directory")
	accRec.Set("key", accKeySec.ID)
	accRec.Set("status", "active")
	if err := app.Save(accRec); err != nil {
		t.Fatalf("save acme account: %v", err)
	}

	svcDTO, err := svcs.Exposure.CreateService(ctx, "admin-1", "127.0.0.1", exposure.ServiceInput{
		Name:   "stop-order-svc",
		Scheme: "http",
		Host:   "192.168.1.95",
		Port:   8080,
	})
	if err != nil {
		t.Fatalf("create service: %v", err)
	}
	httpsPort := 8443
	expDTO, err := svcs.Exposure.CreateExposure(ctx, "admin-1", "127.0.0.1", exposure.ExposureInput{
		Service:           svcDTO.ID,
		Hostname:          "stop-order.example.com",
		Strategy:          exposure.StrategyFRP,
		TLSMode:           exposure.TLSModeACME,
		Access:            exposure.AccessPublic,
		FRPServer:         frpSrv.ID,
		FRPPublicIPv4:     "198.51.100.20",
		FRPVhostHTTPSPort: &httpsPort,
		DNSProvider:       prov.ID,
		ACMEAccount:       accRec.Id,
	})
	if err != nil {
		t.Fatalf("create exposure: %v", err)
	}

	preview, err := svcs.Exposure.PreviewPlan(ctx, "admin-1", expDTO.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatalf("preview plan: %v", err)
	}
	if _, err := svcs.Exposure.ApplyPlan(ctx, "admin-1", "127.0.0.1", expDTO.ID, preview.PlanID, exposure.ApplyRequest{}); err != nil {
		t.Fatalf("apply plan: %v", err)
	}

	select {
	case <-enteredTunnel:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for apply job to reach tunnel step")
	}

	// 触发整机 Services.Stop()：Exposure 必须先完成回滚，再停止 Ingress 等依赖模块。
	svcs.Stop()

	if !ingressRevertCalled.Load() {
		t.Fatal("expected ingress RevertChange to be invoked during Services.Stop()")
	}
	if !ingressListeningDuringRevert.Load() {
		t.Fatal("expected Ingress listener to remain active while Exposure rollback was executing")
	}
	stAfter, err := svcs.Ingress.Status(ctx)
	if err != nil {
		t.Fatalf("ingress status after stop: %v", err)
	}
	if len(stAfter.Listeners) != 0 {
		t.Fatalf("expected Ingress listeners stopped after Services.Stop(), got %+v", stAfter.Listeners)
	}
	ownedAfter, err := svcs.Ingress.ListOwned(ctx, exposure.OwnerKey(expDTO.ID))
	if err != nil || len(ownedAfter) != 0 {
		t.Fatalf("expected owned ingress route reverted on shutdown, got %d err=%v", len(ownedAfter), err)
	}
}

// TestWiringProxyDeleteBeforeAndAbortHooksManagePendingMarker 验证组合根对 mihomo 实例删除钩子的完整装配：
//  1. OnBeforeDelete 触发时（在 wiring 之后注册的观察者中），settings 中已预先登记该实例的待补清理标记；
//  2. 若删库失败，OnDeleteAborted 会及时撤销该待补清理标记，不留脏标记；
//  3. 若删库成功，OnAfterDelete 清理完成后同样清除待补清理标记。
func TestWiringProxyDeleteBeforeAndAbortHooksManagePendingMarker(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    rootDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("load key: %v", err)
	}
	svcs, err := server.NewServicesWithOptions(app, mk, nil, server.ServiceOptions{
		DataRootDir: rootDir,
		SysNet:      staticMCPTestSysNet{},
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	t.Cleanup(svcs.Stop)

	inst, err := svcs.Mihomo.CreateInstance(ctx, "admin-1", "127.0.0.1", mihomo.InstanceInput{
		Name:          "wiring-del-inst",
		ControllerURL: "http://127.0.0.1:19099",
	})
	if err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}

	const pendingKey = "ohmynet.proxy.pending_instance_cleanups"
	containsID := func(list []string, target string) bool {
		for _, item := range list {
			if item == target {
				return true
			}
		}
		return false
	}

	// 注册一个排在组合根 wiring 之后的 OnBeforeDelete 钩子，断言此时 proxySvc.OnBeforeDeleteInstance 已将标记写入 settings。
	var beforeHookCalls atomic.Int32
	var sawPendingInBefore atomic.Bool
	svcs.Mihomo.RegisterHooks(mihomo.InstanceHooks{
		OnBeforeDelete: func(_ context.Context, instanceID string, _ bool) error {
			if instanceID != inst.ID {
				return nil
			}
			beforeHookCalls.Add(1)
			pending, found, gErr := settings.Get[[]string](app, pendingKey)
			if gErr == nil && found && containsID(pending, inst.ID) {
				sawPendingInBefore.Store(true)
			}
			return nil
		},
	})

	// 注入可控删库失败钩子，验证删库中止时组合根装配的 OnDeleteAborted 撤销待清理标记。
	var failDBDelete atomic.Bool
	app.OnRecordDelete(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil && e.Record.Id == inst.ID && failDBDelete.Load() {
			return errors.New("injected mihomo_instances DB delete failure")
		}
		return e.Next()
	})

	// 1. 删库失败路径：OnBeforeDelete 已登记标记，失败后 OnDeleteAborted 必须撤销标记。
	failDBDelete.Store(true)
	if delErr := svcs.Mihomo.DeleteInstance(ctx, "admin-1", "127.0.0.1", inst.ID, false); delErr == nil {
		t.Fatal("expected DeleteInstance to fail when DB delete fails")
	}
	if beforeHookCalls.Load() != 1 {
		t.Fatalf("expected observer OnBeforeDelete called once, got %d", beforeHookCalls.Load())
	}
	if !sawPendingInBefore.Load() {
		t.Fatalf("expected %s to contain %q inside post-wiring OnBeforeDelete (OnBeforeDelete hook not wired?)", pendingKey, inst.ID)
	}
	pendingAfterAbort, _, err := settings.Get[[]string](app, pendingKey)
	if err != nil {
		t.Fatalf("read pending marker after abort: %v", err)
	}
	if containsID(pendingAfterAbort, inst.ID) {
		t.Fatalf("expected %s to remove %q after aborted DB delete (OnDeleteAborted hook not wired?), got %v", pendingKey, inst.ID, pendingAfterAbort)
	}

	// 2. 删库成功路径：OnBeforeDelete 再次登记标记，删库及 OnAfterDelete 完成后清除标记。
	sawPendingInBefore.Store(false)
	failDBDelete.Store(false)
	if delErr := svcs.Mihomo.DeleteInstance(ctx, "admin-1", "127.0.0.1", inst.ID, false); delErr != nil {
		t.Fatalf("expected DeleteInstance to succeed after clearing fault injection: %v", delErr)
	}
	if !sawPendingInBefore.Load() {
		t.Fatalf("expected %s to contain %q before successful DB delete", pendingKey, inst.ID)
	}
	pendingAfterSuccess, _, err := settings.Get[[]string](app, pendingKey)
	if err != nil {
		t.Fatalf("read pending marker after success: %v", err)
	}
	if containsID(pendingAfterSuccess, inst.ID) {
		t.Fatalf("expected %s cleared after successful delete cleanup, got %v", pendingKey, pendingAfterSuccess)
	}
}

// TestServicesStartFailsWhenRequiredDependencyMissing 验证组合根装配后若缺少任一必需的跨模块延迟依赖或引用检查器，
// Services.Start 必须返回明确错误并中止启动，不得静默降级或回退直查数据库。
func TestServicesStartFailsWhenRequiredDependencyMissing(t *testing.T) {
	noopUserLookup := func(string) (string, bool, error) { return "", true, nil }
	cases := []struct {
		name       string
		breakFn    func(t *testing.T, svcs *server.Services, mk *secret.MasterKey)
		wantErr    error
		wantSubstr string
	}{
		{
			name: "missing_acme_dns_provider_reader",
			breakFn: func(_ *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				svcs.ACME.SetDNSProviderInfoReader(nil)
			},
			wantErr:    acme.ErrDependencyMissing,
			wantSubstr: "DNSProviderInfoReader",
		},
		{
			name: "missing_acme_ingress_hostname_reader",
			breakFn: func(_ *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				svcs.ACME.SetIngressHostnameReader(nil)
			},
			wantErr:    acme.ErrDependencyMissing,
			wantSubstr: "IngressHostnameReader",
		},
		{
			name: "missing_acme_on_cert_updated",
			breakFn: func(_ *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				svcs.ACME.SetOnCertUpdated(nil)
			},
			wantErr:    acme.ErrDependencyMissing,
			wantSubstr: "OnCertUpdated",
		},
		{
			name: "missing_acme_account_ref_checker",
			breakFn: func(t *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				bareACME, err := acme.NewService(acme.ServiceConfig{
					App:           svcs.App,
					NetMgr:        svcs.Netx,
					Secrets:       svcs.Secret,
					Audit:         svcs.Audit,
					Reconciler:    reconcile.NewExecutor(svcs.Audit),
					Registry:      svcs.DDNS.Registry(),
					OnCertUpdated: svcs.Ingress.ReloadCertificates,
				})
				if err != nil {
					t.Fatalf("acme.NewService: %v", err)
				}
				t.Cleanup(bareACME.Stop)
				svcs.ACME = bareACME
			},
			wantErr:    acme.ErrDependencyMissing,
			wantSubstr: "AccountRefChecker",
		},
		{
			name: "missing_ingress_certificate_provider",
			breakFn: func(_ *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				svcs.Ingress.SetCertificateProvider(nil)
			},
			wantErr:    ingress.ErrDependencyMissing,
			wantSubstr: "CertificateProvider",
		},
		{
			name: "missing_mihomo_managed_proxy_state_bridge",
			breakFn: func(_ *testing.T, s *server.Services, _ *secret.MasterKey) {
				s.MihomoManaged.SetProxyStateBridge(nil)
			},
			wantErr:    managed.ErrDependencyMissing,
			wantSubstr: "proxy state bridge",
		},
		{
			name: "missing_agent_frp_server_ref_checker",
			breakFn: func(_ *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				svcs.Agent.SetFRPServerRefChecker(nil)
			},
			wantErr:    agent.ErrDependencyMissing,
			wantSubstr: "FRPServerRefChecker",
		},
		{
			name: "missing_agent_on_frps_config_applied",
			breakFn: func(_ *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				svcs.Agent.SetOnFRPSConfigApplied(nil)
			},
			wantErr:    agent.ErrDependencyMissing,
			wantSubstr: "OnFRPSConfigApplied",
		},
		{
			name: "missing_proxy_device_lookup",
			breakFn: func(t *testing.T, svcs *server.Services, mk *secret.MasterKey) {
				bareProxy, err := proxy.NewService(proxy.ServiceConfig{
					App:             svcs.App,
					MasterKey:       mk,
					Audit:           svcs.Audit,
					MihomoInstances: svcs.Mihomo,
					UserLookup:      noopUserLookup,
				})
				if err != nil {
					t.Fatalf("proxy.NewService: %v", err)
				}
				t.Cleanup(bareProxy.Stop)
				svcs.Proxy = bareProxy
			},
			wantErr:    proxy.ErrDependencyMissing,
			wantSubstr: "DeviceLookup",
		},
		{
			name: "missing_secret_ref_checker",
			breakFn: func(t *testing.T, svcs *server.Services, mk *secret.MasterKey) {
				bareSecret, err := secret.NewService(svcs.App, mk, svcs.Audit)
				if err != nil {
					t.Fatalf("secret.NewService: %v", err)
				}
				svcs.Secret = bareSecret
			},
			wantErr:    secret.ErrDependencyMissing,
			wantSubstr: "RefChecker",
		},
		{
			name: "missing_ddns_provider_ref_checker",
			breakFn: func(t *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				bareDDNS, err := ddns.NewService(ddns.ServiceConfig{
					App:        svcs.App,
					NetMgr:     svcs.Netx,
					Secrets:    svcs.Secret,
					Audit:      svcs.Audit,
					Reconciler: reconcile.NewExecutor(svcs.Audit),
				})
				if err != nil {
					t.Fatalf("ddns.NewService: %v", err)
				}
				t.Cleanup(bareDDNS.Stop)
				bareDDNS.RegisterIPSourceRefChecker(svcs.Exposure.CheckIPSourceReferences)
				svcs.DDNS = bareDDNS
			},
			wantErr:    ddns.ErrDependencyMissing,
			wantSubstr: "ProviderRefChecker",
		},
		{
			name: "missing_ddns_ip_source_ref_checker",
			breakFn: func(t *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				bareDDNS, err := ddns.NewService(ddns.ServiceConfig{
					App:        svcs.App,
					NetMgr:     svcs.Netx,
					Secrets:    svcs.Secret,
					Audit:      svcs.Audit,
					Reconciler: reconcile.NewExecutor(svcs.Audit),
				})
				if err != nil {
					t.Fatalf("ddns.NewService: %v", err)
				}
				t.Cleanup(bareDDNS.Stop)
				if err := bareDDNS.RegisterNamedProviderRefChecker("acme", func(context.Context, string) ([]ddns.RefRecord, error) { return nil, nil }); err != nil {
					t.Fatalf("register acme provider ref checker: %v", err)
				}
				if err := bareDDNS.RegisterNamedProviderRefChecker("exposure", svcs.Exposure.CheckDNSProviderReferences); err != nil {
					t.Fatalf("register exposure provider ref checker: %v", err)
				}
				svcs.DDNS = bareDDNS
			},
			wantErr:    ddns.ErrDependencyMissing,
			wantSubstr: "IPSourceRefChecker",
		},
		{
			name: "missing_one_secret_ref_checker_module",
			breakFn: func(t *testing.T, svcs *server.Services, mk *secret.MasterKey) {
				bareSecret, err := secret.NewService(svcs.App, mk, svcs.Audit)
				if err != nil {
					t.Fatalf("secret.NewService: %v", err)
				}
				// 仅注册 10 个必需模块中的 9 个（刻意漏掉 traffic）
				for _, reg := range []struct {
					mod string
					fn  secret.RefChecker
				}{
					{"mihomo", svcs.Mihomo.FindSecretReferences},
					{"ddns", svcs.DDNS.FindSecretReferences},
					{"acme", svcs.ACME.FindSecretReferences},
					{"ingress", svcs.Ingress.FindSecretReferences},
					{"tunnel", svcs.Tunnel.FindSecretReferences},
					{"agent", svcs.Agent.CheckSecretReferences},
					{"exposure", svcs.Exposure.FindSecretReferences},
					{"proxy", svcs.Proxy.FindSecretReferences},
					{"device", svcs.Device.CheckSecretReferences},
				} {
					if err := bareSecret.RegisterNamedRefChecker(reg.mod, reg.fn); err != nil {
						t.Fatalf("register secret ref checker %s: %v", reg.mod, err)
					}
				}
				svcs.Secret = bareSecret
			},
			wantErr:    secret.ErrDependencyMissing,
			wantSubstr: "traffic",
		},
		{
			name: "duplicate_secret_ref_checker_module",
			breakFn: func(t *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				if err := svcs.Secret.RegisterNamedRefChecker("mihomo", svcs.Mihomo.FindSecretReferences); err != nil {
					t.Fatalf("register duplicate mihomo ref checker: %v", err)
				}
			},
			wantErr:    secret.ErrDependencyMissing,
			wantSubstr: "duplicate RefChecker",
		},
		{
			name: "missing_one_ddns_provider_ref_checker_module",
			breakFn: func(t *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				bareDDNS, err := ddns.NewService(ddns.ServiceConfig{
					App:        svcs.App,
					NetMgr:     svcs.Netx,
					Secrets:    svcs.Secret,
					Audit:      svcs.Audit,
					Reconciler: reconcile.NewExecutor(svcs.Audit),
				})
				if err != nil {
					t.Fatalf("ddns.NewService: %v", err)
				}
				t.Cleanup(bareDDNS.Stop)
				if err := bareDDNS.RegisterNamedProviderRefChecker("exposure", svcs.Exposure.CheckDNSProviderReferences); err != nil {
					t.Fatalf("register exposure provider ref checker: %v", err)
				}
				bareDDNS.RegisterIPSourceRefChecker(svcs.Exposure.CheckIPSourceReferences)
				svcs.DDNS = bareDDNS
			},
			wantErr:    ddns.ErrDependencyMissing,
			wantSubstr: "acme",
		},
		{
			name: "duplicate_ddns_provider_ref_checker_module",
			breakFn: func(t *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				if err := svcs.DDNS.RegisterNamedProviderRefChecker("exposure", svcs.Exposure.CheckDNSProviderReferences); err != nil {
					t.Fatalf("register duplicate exposure provider ref checker: %v", err)
				}
			},
			wantErr:    ddns.ErrDependencyMissing,
			wantSubstr: "duplicate ProviderRefChecker",
		},
		{
			name: "extra_undeclared_secret_ref_checker_module",
			breakFn: func(t *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				if err := svcs.Secret.RegisterNamedRefChecker("undeclared_extra", svcs.Mihomo.FindSecretReferences); err != nil {
					t.Fatalf("register extra secret ref checker: %v", err)
				}
			},
			wantErr:    secret.ErrDependencyMissing,
			wantSubstr: "undeclared_extra",
		},
		{
			name: "unnamed_secret_ref_checker_mixed_with_named",
			breakFn: func(_ *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				svcs.Secret.RegisterRefCheckerForTest(svcs.Mihomo.FindSecretReferences)
			},
			wantErr:    secret.ErrDependencyMissing,
			wantSubstr: "unnamed",
		},
		{
			name: "extra_undeclared_ddns_provider_ref_checker_module",
			breakFn: func(t *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				if err := svcs.DDNS.RegisterNamedProviderRefChecker("undeclared_extra", svcs.Exposure.CheckDNSProviderReferences); err != nil {
					t.Fatalf("register extra ddns provider ref checker: %v", err)
				}
			},
			wantErr:    ddns.ErrDependencyMissing,
			wantSubstr: "undeclared_extra",
		},
		{
			name: "unnamed_ddns_provider_ref_checker_mixed_with_named",
			breakFn: func(_ *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				svcs.DDNS.RegisterProviderRefCheckerForTest(svcs.Exposure.CheckDNSProviderReferences)
			},
			wantErr:    ddns.ErrDependencyMissing,
			wantSubstr: "unnamed",
		},
		{
			name: "missing_traffic_device_ip_index_reader",
			breakFn: func(_ *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				svcs.Traffic.SetDeviceIPIndexReader(nil)
			},
			wantErr:    traffic.ErrDependencyMissing,
			wantSubstr: "DeviceIPIndexReader",
		},
		{
			name: "missing_tunnel_server_ref_checker",
			breakFn: func(t *testing.T, svcs *server.Services, _ *secret.MasterKey) {
				bareTunnel, err := tunnel.NewService(tunnel.ServiceConfig{
					App:         svcs.App,
					DataRootDir: t.TempDir(),
					NetMgr:      svcs.Netx,
					Secrets:     svcs.Secret,
					Snapshots:   svcs.Snapshot,
					Reconciler:  reconcile.NewExecutor(svcs.Audit),
					Audit:       svcs.Audit,
					UserLookup:  noopUserLookup,
				})
				if err != nil {
					t.Fatalf("tunnel.NewService: %v", err)
				}
				t.Cleanup(bareTunnel.Stop)
				svcs.Tunnel = bareTunnel
			},
			wantErr:    tunnel.ErrDependencyMissing,
			wantSubstr: "ServerRefChecker",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := pbtest.NewApp(t)
			mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: t.TempDir()})
			if err != nil {
				t.Fatalf("load master key: %v", err)
			}
			svcs, err := server.NewServicesWithOptions(app, mk, nil, server.ServiceOptions{
				DataRootDir: t.TempDir(),
				SysNet:      staticMCPTestSysNet{},
			})
			if err != nil {
				t.Fatalf("NewServicesWithOptions: %v", err)
			}
			t.Cleanup(svcs.Stop)

			tc.breakFn(t, svcs, mk)

			err = svcs.Start(context.Background())
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected Services.Start error %v, got %v", tc.wantErr, err)
			}
			if tc.wantSubstr != "" && !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("expected Services.Start error to mention %q, got %v", tc.wantSubstr, err)
			}
			if tc.name == "duplicate_ddns_provider_ref_checker_module" {
				if cnt := strings.Count(err.Error(), "duplicate ProviderRefChecker"); cnt != 1 {
					t.Fatalf("expected DDNS duplicate error once without duplication, got count=%d err=%v", cnt, err)
				}
			}
		})
	}
}

func TestStreamServicesRequireUserLookup(t *testing.T) {
	t.Parallel()
	app := pbtest.NewApp(t)
	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: t.TempDir()})
	if err != nil {
		t.Fatalf("load master key: %v", err)
	}
	auditSvc := audit.NewService(app, nil)
	secretSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatalf("secret.NewService: %v", err)
	}
	snapSvc := snapshot.NewServiceWithKey(app, nil)
	rec := reconcile.NewExecutor(auditSvc)
	netMgr := netx.NewManager(netx.Config{Sys: staticMCPTestSysNet{}})
	mihomoSvc, err := mihomo.NewService(mihomo.ServiceConfig{App: app, Audit: auditSvc})
	if err != nil {
		t.Fatalf("mihomo.NewService: %v", err)
	}

	t.Run("traffic_nil_user_lookup", func(t *testing.T) {
		svc, err := traffic.NewService(traffic.ServiceConfig{
			App:         app,
			DataRootDir: t.TempDir(),
			Mihomo:      mihomoSvc,
			NetMgr:      netMgr,
			Audit:       auditSvc,
		})
		if err == nil {
			svc.Stop()
			t.Fatalf("expected traffic.NewService to reject nil UserLookup, got nil error")
		}
		if !strings.Contains(err.Error(), "UserLookup") {
			t.Fatalf("expected UserLookup error, got %v", err)
		}
	})

	t.Run("tunnel_nil_user_lookup", func(t *testing.T) {
		svc, err := tunnel.NewService(tunnel.ServiceConfig{
			App:         app,
			DataRootDir: t.TempDir(),
			NetMgr:      netMgr,
			Secrets:     secretSvc,
			Snapshots:   snapSvc,
			Reconciler:  rec,
			Audit:       auditSvc,
		})
		if err == nil {
			svc.Stop()
			t.Fatalf("expected tunnel.NewService to reject nil UserLookup, got nil error")
		}
		if !strings.Contains(err.Error(), "UserLookup") {
			t.Fatalf("expected UserLookup error, got %v", err)
		}
	})

	t.Run("proxy_nil_user_lookup", func(t *testing.T) {
		svc, err := proxy.NewService(proxy.ServiceConfig{
			App:             app,
			MasterKey:       mk,
			Audit:           auditSvc,
			MihomoInstances: mihomoSvc,
		})
		if err == nil {
			svc.Stop()
			t.Fatalf("expected proxy.NewService to reject nil UserLookup, got nil error")
		}
		if !strings.Contains(err.Error(), "UserLookup") {
			t.Fatalf("expected UserLookup error, got %v", err)
		}
	})
}

// TestProxyApplyPlanSurfacesStructuredWarningWhenStateSaveFails 验证端到端 Apply 链路：
// 当文件写盘与重载均成功，但持久化 proxy_instance_settings 失败时，ApplyPlan 响应返回结构化告警码
// mihomo.proxy_apply_state_save_failed（同时存在于 warning_codes 与 reconcile_result.steps[].warning_codes）。
func TestProxyApplyPlanSurfacesStructuredWarningWhenStateSaveFails(t *testing.T) {
	t.Parallel()
	e := setupFullModeServerEnv(t)

	if _, err := e.svcs.Proxy.CreateRule(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.RuleInput{
		Raw: "DOMAIN-SUFFIX,warn-state-save.example.com,DIRECT",
	}); err != nil {
		t.Fatalf("CreateRule: %v", err)
	}
	prev, err := e.svcs.Proxy.PreviewApply(e.ctx, e.instID)
	if err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}

	var failSettings atomic.Bool
	failSettings.Store(true)
	e.app.OnRecordUpdate(collections.CollectionProxyInstanceSettings).BindFunc(func(ev *core.RecordEvent) error {
		if failSettings.Load() {
			return errors.New("injected proxy_instance_settings write error")
		}
		return ev.Next()
	})
	defer failSettings.Store(false)

	res, err := e.svcs.Proxy.ApplyPlan(e.ctx, "admin1", "192.0.2.1", e.instID, prev.PlanID)
	if err != nil || !res.Success {
		t.Fatalf("ApplyPlan should succeed on config write with structured warning, got err=%v res=%+v", err, res)
	}
	foundTop := false
	for _, w := range res.WarningCodes {
		if w.Code == managed.WarnProxyApplyStateSaveFailed {
			foundTop = true
			break
		}
	}
	if !foundTop {
		t.Fatalf("expected %q in ApplyResponse.WarningCodes, got %+v", managed.WarnProxyApplyStateSaveFailed, res.WarningCodes)
	}
	foundStep := false
	if res.ReconcileResult != nil {
		for _, st := range res.ReconcileResult.Steps {
			for _, w := range st.WarningCodes {
				if w.Code == managed.WarnProxyApplyStateSaveFailed {
					foundStep = true
				}
			}
		}
	}
	if !foundStep {
		t.Fatalf("expected %q in ReconcileResult.Steps[].WarningCodes, got %+v", managed.WarnProxyApplyStateSaveFailed, res.ReconcileResult)
	}
}
