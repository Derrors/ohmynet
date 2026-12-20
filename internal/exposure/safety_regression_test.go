package exposure_test

// 暴露计划漂移、回滚安全、策略解析与状态一致性回归测试。

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/agent"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/exposure"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// hookModule 在 ApplyChange 前执行钩子（用于在 job 执行过程中模拟外部状态变化）。
type hookModule struct {
	inner  reconcile.StepApplier
	mu     sync.Mutex
	before func(c reconcile.Change)
}

func (h *hookModule) Name() string { return h.inner.Name() }
func (h *hookModule) ApplyChange(ctx context.Context, c reconcile.Change) error {
	h.mu.Lock()
	fn := h.before
	h.mu.Unlock()
	if fn != nil {
		fn(c)
	}
	return h.inner.ApplyChange(ctx, c)
}
func (h *hookModule) RevertChange(ctx context.Context, c reconcile.Change) error {
	return h.inner.RevertChange(ctx, c)
}

type failingMihomo struct {
	*stubMihomoManaged
	fail atomic.Bool
}

func (f *failingMihomo) OwnerSync(ctx context.Context, actor, owner string, entries []managedspec.OwnerEntrySpec) (*managedspec.OwnerSyncResult, error) {
	if f.fail.Load() {
		return nil, errors.New("injected mihomo owner sync failure")
	}
	return f.stubMihomoManaged.OwnerSync(ctx, actor, owner, entries)
}

type failingListOwnedDDNS struct {
	exposure.DDNSManager
	failErr error
}

func (f *failingListOwnedDDNS) ListOwned(owner string) ([]ddns.RecordDTO, error) {
	if f.failErr != nil {
		return nil, f.failErr
	}
	return f.DDNSManager.ListOwned(owner)
}

// newHookedExposureService 基于同一 env 组装独立的 exposure.Service，使 ddns 模块带前置钩子并可替换 mihomo/ddns 实现。
func newHookedExposureService(t *testing.T, env *exposureTestEnv, ddnsHook *hookModule, mh exposure.MihomoManagedSyncer) *exposure.Service {
	t.Helper()
	return newHookedExposureServiceWithDDNS(t, env, ddnsHook, mh, env.ddnsSvc)
}

func newHookedExposureServiceWithDDNS(t *testing.T, env *exposureTestEnv, ddnsHook *hookModule, mh exposure.MihomoManagedSyncer, ddnsMgr exposure.DDNSManager) *exposure.Service {
	t.Helper()
	rec := reconcile.NewExecutor(env.auditSvc)
	ddnsHook.inner = env.ddnsSvc
	for _, m := range []reconcile.StepApplier{env.acmeSvc, env.ingressSvc, env.tunnelSvc, ddnsHook} {
		if err := rec.Register(m); err != nil {
			t.Fatalf("register %s: %v", m.Name(), err)
		}
	}
	if mh == nil {
		mh = env.mihomo
	}
	svc, err := exposure.NewService(exposure.ServiceConfig{
		App: env.app, Reconciler: rec, Audit: env.auditSvc, Secrets: env.secretSvc, Devices: env.deviceSvc,
		DDNS: ddnsMgr, ACME: env.acmeSvc, Ingress: env.ingressSvc, Tunnel: env.tunnelWrap,
		Agent: env.agentStub, Netdiag: env.netdiag, MihomoManaged: mh, PlanTTL: 10 * time.Minute, Now: env.nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	return svc
}

func waitExposureJob(t *testing.T, svc *exposure.Service, jobID string) *exposure.JobDTO {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		j, err := svc.GetJob(jobID)
		if err != nil {
			t.Fatal(err)
		}
		if j.Status != exposure.JobStatusRunning {
			return j
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("job timeout")
	return nil
}

func createFRPExposureFixture(t *testing.T, svc *exposure.Service, env *exposureTestEnv, host string) (*exposure.ExposureDTO, string) {
	t.Helper()
	provID := env.seedFakeDNSProvider(t, "fake-dns-"+host, []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "vps-"+host, "tok-fixture", true)
	s := env.seedService(t, "svc-"+host, "http", "192.168.1.40", 8080)
	exp, err := svc.CreateExposure(context.Background(), "admin", "127.0.0.1", exposure.ExposureInput{
		Service: s.ID, Hostname: host, Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return exp, provID
}

// job 执行到 ddns 步骤前远端新出现的未纳管同名记录，不得被 OpCreate 静默覆盖，必须报漂移并保留原值。
func TestOpCreateRejectsUnmanagedRemoteDrift(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)
	hook := &hookModule{}
	svc := newHookedExposureService(t, env, hook, nil)
	exp, provID := createFRPExposureFixture(t, svc, env, "race1.example.com")

	var seeded provider.Record
	hook.before = func(c reconcile.Change) {
		if c.Op == reconcile.OpCreate && seeded.ID == "" {
			seeded = env.fakeStore.Seed(provID, provider.Record{Zone: "example.com", Name: "race1.example.com", Type: "A", Value: "203.0.113.77", TTL: 600})
		}
	}
	prev, err := svc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := svc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, prev.PlanID, exposure.ApplyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	j := waitExposureJob(t, svc, acc.JobID)
	snap := env.fakeStore.Snapshot(provID)
	t.Logf("job=%s err=%q remote=%+v seededID=%s", j.Status, j.Error, snap, seeded.ID)
	if j.Status != exposure.JobStatusFailed {
		t.Fatalf("expected failed job on remote unmanaged drift, got %s", j.Status)
	}
	found := false
	for _, r := range snap {
		if r.ID == seeded.ID {
			found = true
			if r.Value != "203.0.113.77" {
				t.Fatalf("FAIL: unmanaged remote record %s silently overwritten (%s -> %s) without confirm_overwrite", r.ID, "203.0.113.77", r.Value)
			}
		}
	}
	if !found {
		t.Fatalf("FAIL: unmanaged remote record %s disappeared after drift rollback", seeded.ID)
	}
}

// ddns OpCreate 失败时，回滚不得删除远端未纳管同名记录。
func TestFailedOpCreateRollbackPreservesUnmanagedRemote(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)
	hook := &hookModule{}
	svc := newHookedExposureService(t, env, hook, nil)
	exp, provID := createFRPExposureFixture(t, svc, env, "race2.example.com")

	var seeded provider.Record
	hook.before = func(c reconcile.Change) {
		if c.Op == reconcile.OpCreate && seeded.ID == "" {
			seeded = env.fakeStore.Seed(provID, provider.Record{Zone: "example.com", Name: "race2.example.com", Type: "A", Value: "203.0.113.88", TTL: 600})
			_ = env.fakeStore.SetFault(provID, provider.FakeFaultOpUpsert, "injected upsert failure")
		}
	}
	prev, err := svc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := svc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, prev.PlanID, exposure.ApplyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	j := waitExposureJob(t, svc, acc.JobID)
	env.fakeStore.ClearFaults(provID)
	snap := env.fakeStore.Snapshot(provID)
	t.Logf("job=%s remote=%+v", j.Status, snap)
	if j.Status != exposure.JobStatusFailed {
		t.Fatalf("expected failed job, got %s", j.Status)
	}
	found := false
	for _, r := range snap {
		if r.ID == seeded.ID && r.Value == "203.0.113.88" {
			found = true
		}
	}
	if !found {
		t.Fatalf("FAIL: rollback of failed ddns OpCreate deleted or mutated unmanaged remote record %s (203.0.113.88)", seeded.ID)
	}
}

// mihomo OwnerSync 失败时必须将 status_detail.mihomo 与 Exposure 标为 degraded，并可通过 RetryMihomoSync 单独重试恢复。
func TestMihomoOwnerSyncFailureMarksDegradedAndRecoversOnRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)
	fm := &failingMihomo{stubMihomoManaged: newStubMihomoManaged()}
	fm.fail.Store(true)
	svc := newHookedExposureService(t, env, &hookModule{}, fm)
	exp, _ := createFRPExposureFixture(t, svc, env, "mh.example.com")
	prev, err := svc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := svc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, prev.PlanID, exposure.ApplyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	j := waitExposureJob(t, svc, acc.JobID)
	if j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("OwnerSync failure must not fail/rollback Exposure apply job, got %+v", j)
	}
	dto, err := svc.RefreshExposureStatus(ctx, exp.ID)
	if err != nil {
		t.Fatal(err)
	}
	mh := ""
	if dto.StatusDetail != nil && dto.StatusDetail.Mihomo != nil {
		mh = dto.StatusDetail.Mihomo.Status
	}
	t.Logf("job=%s status=%s mihomo=%s syncErr=%q", j.Status, dto.Status, mh, dto.StatusDetail.MihomoSyncError)
	if dto.Status != exposure.StatusDegraded || mh != exposure.StatusDegraded {
		t.Fatalf("FAIL: OwnerSync failed but exposure status=%s, mihomo health=%s", dto.Status, mh)
	}
	if dto.StatusDetail.MihomoSyncError == "" {
		t.Fatalf("expected non-empty mihomo_sync_error")
	}

	// 恢复 mihomo 可用后，调用 RetryMihomoSync 不重建 Plan 即可恢复 active（且条目落入 pending）
	fm.fail.Store(false)
	recovered, err := svc.RetryMihomoSync(ctx, "admin", "127.0.0.1", exp.ID)
	if err != nil {
		t.Fatalf("RetryMihomoSync failed: %v", err)
	}
	if recovered.Status != exposure.StatusActive {
		t.Fatalf("expected exposure to return to active after RetryMihomoSync, got %s (%+v)", recovered.Status, recovered.StatusDetail)
	}
	if recovered.StatusDetail == nil || recovered.StatusDetail.Mihomo == nil || recovered.StatusDetail.Mihomo.Status != exposure.StatusPending {
		t.Fatalf("expected mihomo health pending after RetryMihomoSync (auto_apply_owned=false), got %+v", recovered.StatusDetail)
	}
	if recovered.StatusDetail.MihomoSyncError != "" {
		t.Fatalf("expected mihomo_sync_error cleared, got %q", recovered.StatusDetail.MihomoSyncError)
	}
}

// 已确认 open 的 direct 端口中若存在等于 frps vhostHTTPSPort 的端口，auto 策略优先选用该端口并得到 hybrid。
func TestAutoStrategyMatchesSecondOpenPortEqualToVhost(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)
	if _, err := env.ingressSvc.UpdateSettings(ctx, "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"[::]:8443", "[::]:9443"}, FRPListen: "127.0.0.1:18443",
	}); err != nil {
		t.Fatal(err)
	}
	env.netdiag.setPort(8443, true, env.now)
	env.netdiag.setPort(9443, true, env.now)
	provID := env.seedFakeDNSProvider(t, "fake-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "vps-1", "tok-1", true)
	s := env.seedService(t, "svc-auto", "http", "192.168.1.40", 8080)
	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: s.ID, Hostname: "auto2.example.com", Strategy: exposure.StrategyAuto,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(9443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	prev, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("resolved=%s ipv6_port=%d reason=%s", prev.ResolvedStrategy, prev.IPv6Port, prev.ResolveReason)
	if prev.ResolvedStrategy != exposure.StrategyHybrid {
		t.Fatalf("expected resolved_strategy=hybrid when direct port 9443 is open and equals vhostHTTPSPort, got %s (reason=%s)", prev.ResolvedStrategy, prev.ResolveReason)
	}
	if prev.IPv6Port != 9443 {
		t.Fatalf("expected ipv6_port=9443, got %d", prev.IPv6Port)
	}
}

// UpdateExposure 改 hostname 后（尚未 Apply），EnabledHostnames 必须继续返回已生效旧域名，不暴露未生效新域名；
// Apply 成功后切换为新域名并触发缓存失效。
func TestEnabledHostnamesExcludesUnappliedHostnameChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)
	provID := env.seedFakeDNSProvider(t, "fake-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "vps-1", "tok-1", true)
	s := env.seedService(t, "svc-h", "http", "192.168.1.40", 8080)
	in := exposure.ExposureInput{
		Service: s.ID, Hostname: "old.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	}
	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", in)
	if err != nil {
		t.Fatal(err)
	}
	prev, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if j := env.applyAndWait(t, exp.ID, prev.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("apply: %+v", j)
	}
	before := env.ownDomainsInvalidated.Load()
	in.Hostname = "new.example.com"
	if _, err := env.expSvc.UpdateExposure(ctx, "admin", "127.0.0.1", exp.ID, in); err != nil {
		t.Fatal(err)
	}
	hosts, err := env.expSvc.EnabledHostnames(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, hasNew := hosts["new.example.com"]
	_, hasOld := hosts["old.example.com"]
	if hasNew || !hasOld {
		t.Fatalf("expected AppliedHostname old.example.com only before Apply, got hasOld=%v hasNew=%v", hasOld, hasNew)
	}

	// 执行新域名 Apply 后，EnabledHostnames 应切换为 new.example.com 并触发失效回调
	prev2, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if j := env.applyAndWait(t, exp.ID, prev2.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("apply rename: %+v", j)
	}
	hostsAfter, err := env.expSvc.EnabledHostnames(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, hasNewAfter := hostsAfter["new.example.com"]
	_, hasOldAfter := hostsAfter["old.example.com"]
	if !hasNewAfter || hasOldAfter {
		t.Fatalf("expected new.example.com only after Apply, got hasOld=%v hasNew=%v", hasOldAfter, hasNewAfter)
	}
	if env.ownDomainsInvalidated.Load() <= before {
		t.Fatalf("expected ownDomainsInvalidated incremented after Apply")
	}
}

// DeleteDraftExposure 检查受管资源时 ListOwned 报错不得被吞掉，必须返回错误且保留 Exposure 记录。
func TestDeleteDraftDoesNotSwallowListOwnedError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)
	failDDNS := &failingListOwnedDDNS{
		DDNSManager: env.ddnsSvc,
		failErr:     errors.New("simulated ddns db read failure"),
	}
	svc := newHookedExposureServiceWithDDNS(t, env, &hookModule{}, nil, failDDNS)
	exp, _ := createFRPExposureFixture(t, svc, env, "m7draft.example.com")

	err := svc.DeleteDraftExposure(ctx, "admin", "127.0.0.1", exp.ID)
	if err == nil {
		t.Fatalf("expected DeleteDraftExposure to return error when ListOwned fails, got nil")
	}
	if _, getErr := svc.GetExposure(ctx, exp.ID); getErr != nil {
		t.Fatalf("exposure record should still exist after ListOwned failure, got %v", getErr)
	}
}

// PlanActionDelete 受管资源清理成功后若删除 exposures 行失败，不得把记录卡在 applying，必须标为 error 且 job 标为 failed。
func TestDeletePlanDBDeleteFailureMarksExposureError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)
	provID := env.seedFakeDNSProvider(t, "fake-dns-m7del", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "vps-m7del", "tok-m7del", true)
	s := env.seedService(t, "svc-m7del", "http", "192.168.1.40", 8080)
	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: s.ID, Hostname: "m7del.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	prev, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if j := env.applyAndWait(t, exp.ID, prev.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("apply: %+v", j)
	}

	// 注入一次性删除 exposures 行失败
	var blockOnce atomic.Bool
	blockOnce.Store(true)
	env.app.OnRecordDelete(collections.CollectionExposures).BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Id == exp.ID && blockOnce.Swap(false) {
			return errors.New("injected sqlite delete failure")
		}
		return e.Next()
	})

	delPrev, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionDelete)
	if err != nil {
		t.Fatal(err)
	}
	j := env.applyAndWait(t, exp.ID, delPrev.PlanID, false)
	if j.Status != exposure.JobStatusFailed {
		t.Fatalf("expected job failed when app.Delete fails, got %+v", j)
	}
	after, err := env.expSvc.GetExposure(ctx, exp.ID)
	if err != nil {
		t.Fatalf("expected exposure row still present after failed delete, got %v", err)
	}
	if after.Status != exposure.StatusError {
		t.Fatalf("expected exposure status=error (not stuck in applying), got %q", after.Status)
	}
	if after.LastError == "" {
		t.Fatalf("expected non-empty last_error explaining failed exposure delete")
	}
}

// fingerprint 必须覆盖 agent 派生的公网 IP / vhost 端口以及被复用的外部证书；预览后若变化，Apply 必须返回 409 fingerprint mismatch。
func TestPlanFingerprintCoversAgentConfigAndReusedCert(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)
	provID := env.seedFakeDNSProvider(t, "fake-dns-s1", []string{"example.com"})
	accID := env.seedACMEAccount(t)

	// 创建关联 agent 的 FRP 服务器
	agentCol, err := env.app.FindCollectionByNameOrId(collections.CollectionAgents)
	if err != nil {
		t.Fatal(err)
	}
	agentRec := core.NewRecord(agentCol)
	agentRec.Set("name", "agent-s1")
	agentRec.Set("url", "https://198.51.100.20:7443")
	agentRec.Set("spki_sha256", "sha256:0000000000000000000000000000000000000000000000000000000000000000")
	agentRec.Set("enabled", true)
	agentRec.Set("status", "online")
	if err := env.app.Save(agentRec); err != nil {
		t.Fatal(err)
	}
	frpID, _ := env.seedFRPServer(t, "vps-agent-s1", "tok-s1", true)
	srvRec, err := env.app.FindRecordById(collections.CollectionFRPServers, frpID)
	if err != nil {
		t.Fatal(err)
	}
	srvRec.Set("agent", agentRec.Id)
	if err := env.app.Save(srvRec); err != nil {
		t.Fatal(err)
	}
	tunPlan, err := env.tunnelSvc.PreviewPendingChanges(ctx, "admin", frpID)
	if err != nil {
		t.Fatalf("PreviewPendingChanges agent link: %v", err)
	}
	if _, err := env.tunnelSvc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", tunPlan.PlanID); err != nil {
		t.Fatalf("ApplyPendingPlan agent link: %v", err)
	}
	env.agentStub.mu.Lock()
	env.agentStub.configs[agentRec.Id] = &agent.LinkedFRPSServerConfig{
		AgentID:        agentRec.Id,
		PublicIPv4:     []string{"198.51.100.20"},
		VhostHTTPSPort: 8443,
	}
	env.agentStub.mu.Unlock()

	// 预先种一张手动通配符证书供复用
	reusedCertID := env.seedValidCert(t, accID, provID, []string{"*.example.com"}, "")

	s := env.seedService(t, "svc-s1", "http", "192.168.1.40", 8080)
	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: s.ID, Hostname: "s1.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 场景 1：预览后修改 agent 派生的公网 IP -> Apply 必须命中 ErrPlanFingerprintMismatch
	prev1, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	env.agentStub.mu.Lock()
	env.agentStub.configs[agentRec.Id] = &agent.LinkedFRPSServerConfig{
		AgentID:        agentRec.Id,
		PublicIPv4:     []string{"198.51.100.21"},
		VhostHTTPSPort: 8443,
	}
	env.agentStub.mu.Unlock()
	if _, err := env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, prev1.PlanID, exposure.ApplyRequest{}); !errors.Is(err, exposure.ErrPlanFingerprintMismatch) {
		t.Fatalf("expected ErrPlanFingerprintMismatch after agent public IP changed, got: %v", err)
	}

	// 场景 2：重新预览（仍复用外部通配符证书）后删除该外部证书 -> Apply 必须命中 ErrPlanFingerprintMismatch
	prev2, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	certRec, err := env.app.FindRecordById(collections.CollectionCertificates, reusedCertID)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.app.Delete(certRec); err != nil {
		t.Fatal(err)
	}
	if _, err := env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, prev2.PlanID, exposure.ApplyRequest{}); !errors.Is(err, exposure.ErrPlanFingerprintMismatch) {
		t.Fatalf("expected ErrPlanFingerprintMismatch after reused external cert deleted, got: %v", err)
	}
}
