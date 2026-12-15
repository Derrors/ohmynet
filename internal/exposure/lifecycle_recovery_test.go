package exposure_test

import (
	"context"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/exposure"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type ctxBlockingModule struct {
	reconcile.StepApplier
	entered chan struct{}
}

func (m *ctxBlockingModule) ApplyChange(ctx context.Context, c reconcile.Change) error {
	select {
	case m.entered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return ctx.Err()
}

// TestStopCancelsInFlightApplyAndRevertsCompletedSteps 验证服务 Stop 取消在途 Apply 任务并触发 Executor 逆序回滚：
// 在两步外部写入之间调用 Stop，第一步已写入的受管资源（ingress 路由）必须被逆序回滚清理。
func TestStopCancelsInFlightApplyAndRevertsCompletedSteps(t *testing.T) {
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "stop-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "stop-frp", "tok-stop", true)
	svc, err := env.expSvc.CreateService(ctx, "admin", "127.0.0.1", exposure.ServiceInput{
		Name: "stop-svc", Scheme: "http", Host: "192.168.1.90", Port: 8080,
	})
	if err != nil {
		t.Fatal(err)
	}
	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "stop-test.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}

	preview, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatalf("PreviewPlan: %v", err)
	}
	if len(preview.Plan.Changes) < 3 {
		t.Fatalf("expected multi-step plan (acme -> ingress -> tunnel -> ddns), got %d changes", len(preview.Plan.Changes))
	}

	// Plan 步骤顺序为 acme -> ingress -> tunnel -> ddns：前两步成功后，tunnel 步骤阻塞等待 ctx 取消。
	entered := make(chan struct{}, 1)
	origTunnel := env.tunnelMod.inner
	env.tunnelMod.inner = &ctxBlockingModule{
		StepApplier: origTunnel,
		entered:     entered,
	}
	t.Cleanup(func() { env.tunnelMod.inner = origTunnel })

	accepted, err := env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, preview.PlanID, exposure.ApplyRequest{})
	if err != nil {
		t.Fatalf("ApplyPlan: %v", err)
	}

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for apply job to enter tunnel step")
	}

	// 确认前一步 ingress 路由已真实落库，随后触发 Stop()。
	owner := exposure.OwnerKey(exp.ID)
	routesBefore, err := env.ingressSvc.ListOwned(ctx, owner)
	if err != nil || len(routesBefore) == 0 {
		t.Fatalf("expected ingress route created before Stop, got %d (err=%v)", len(routesBefore), err)
	}

	stopStart := time.Now()
	env.expSvc.Stop()
	stopElapsed := time.Since(stopStart)
	if stopElapsed >= 4*time.Second {
		t.Fatalf("Stop took %v; expected prompt cancellation and rollback rather than waiting for timeout", stopElapsed)
	}

	// 断言已写入的 ingress 路由已被逆序回滚删除。
	routesAfter, err := env.ingressSvc.ListOwned(ctx, owner)
	if err != nil {
		t.Fatalf("ListOwned ingress after Stop: %v", err)
	}
	if len(routesAfter) != 0 {
		t.Fatalf("expected ingress route reverted on Stop, still found %d route(s)", len(routesAfter))
	}

	job, err := env.expSvc.GetJob(accepted.JobID)
	if err != nil {
		t.Fatalf("GetJob: %v", err)
	}
	if job.Status != exposure.JobStatusFailed || job.Result == nil {
		t.Fatalf("expected job failed with rollback result, got %+v", job)
	}
	if job.RecoveryState != exposure.RecoveryStateRolledBackOnShutdown {
		t.Fatalf("expected recovery_state=%q, got %q", exposure.RecoveryStateRolledBackOnShutdown, job.RecoveryState)
	}
	revertedIngress := false
	for _, st := range job.Result.Steps {
		if st.Change.Module == "ingress" && st.Status == reconcile.StatusReverted {
			revertedIngress = true
		}
	}
	if !revertedIngress {
		t.Fatalf("expected ingress step reverted in job result, got %+v", job.Result.Steps)
	}
}

// TestStartupRecoveryCompensatesOrReportsInterruptedJobs 验证启动恢复对中断任务的两类处理：
// 1. 首次 Apply（从未生效）中断遗留部分受管对象时，启动自动补偿清理；
// 2. 已生效 Exposure 的 Apply 中断无法安全自动删除时，在 Job 与 Exposure 上给出明确的恢复状态与人工处理提示。
func TestStartupRecoveryCompensatesOrReportsInterruptedJobs(t *testing.T) {
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "rec-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "rec-frp", "tok-rec", true)
	svc, err := env.expSvc.CreateService(ctx, "admin", "127.0.0.1", exposure.ServiceInput{
		Name: "rec-svc", Scheme: "http", Host: "192.168.1.91", Port: 8080,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 场景 1：从未生效的 Exposure 首次 Apply 崩溃，遗留半成品 ingress 路由 -> 启动时自动补偿清理。
	expNew, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "first-crash.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	prevNew, err := env.expSvc.PreviewPlan(ctx, "admin", expNew.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	var ingressChange *reconcile.Change
	for i := range prevNew.Plan.Changes {
		if prevNew.Plan.Changes[i].Module == "ingress" {
			c := prevNew.Plan.Changes[i]
			ingressChange = &c
			break
		}
	}
	if ingressChange == nil {
		t.Fatalf("expected ingress change in plan: %+v", prevNew.Plan.Changes)
	}
	if err := env.ingressMod.ApplyChange(ctx, *ingressChange); err != nil {
		t.Fatalf("seed partial ingress change: %v", err)
	}
	ownerNew := exposure.OwnerKey(expNew.ID)
	if rts, _ := env.ingressSvc.ListOwned(ctx, ownerNew); len(rts) != 1 {
		t.Fatalf("expected 1 partial ingress route seeded, got %d", len(rts))
	}
	jobCol, _ := env.app.FindCollectionByNameOrId(migrations.CollectionExposureJobs)
	crashJobNew := core.NewRecord(jobCol)
	crashJobNew.Set("exposure", expNew.ID)
	crashJobNew.Set("plan_id", prevNew.PlanID)
	crashJobNew.Set("action", exposure.PlanActionApply)
	crashJobNew.Set("status", exposure.JobStatusRunning)
	crashJobNew.Set("started_at", env.nowFn().UTC().Format(time.RFC3339))
	if err := env.app.Save(crashJobNew); err != nil {
		t.Fatal(err)
	}
	expNewRec, _ := env.app.FindRecordById(migrations.CollectionExposures, expNew.ID)
	expNewRec.Set("status", exposure.StatusApplying)
	if err := env.app.Save(expNewRec); err != nil {
		t.Fatal(err)
	}

	// 场景 2：已生效 Exposure 的更新 Apply 崩溃 -> 不破坏线上对象，明确标出需要人工核对与重新预览。
	expLive, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "live-crash.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	prevLive, err := env.expSvc.PreviewPlan(ctx, "admin", expLive.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if j := env.applyAndWait(t, expLive.ID, prevLive.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("seed live exposure apply failed: %+v", j)
	}
	crashJobLive := core.NewRecord(jobCol)
	crashJobLive.Set("exposure", expLive.ID)
	crashJobLive.Set("plan_id", "expp_live_crash")
	crashJobLive.Set("action", exposure.PlanActionApply)
	crashJobLive.Set("status", exposure.JobStatusRunning)
	crashJobLive.Set("started_at", env.nowFn().UTC().Format(time.RFC3339))
	if err := env.app.Save(crashJobLive); err != nil {
		t.Fatal(err)
	}
	expLiveRec, _ := env.app.FindRecordById(migrations.CollectionExposures, expLive.ID)
	expLiveRec.Set("status", exposure.StatusApplying)
	if err := env.app.Save(expLiveRec); err != nil {
		t.Fatal(err)
	}

	// 启动恢复。
	env.expSvc.Start(ctx)
	env.expSvc.Stop()

	// 校验场景 1：半成品 ingress 已被自动补偿清理，Exposure 与 Job 均标出已补偿状态。
	if rts, err := env.ingressSvc.ListOwned(ctx, ownerNew); err != nil || len(rts) != 0 {
		t.Fatalf("expected partial ingress route compensated on startup, got %d (err=%v)", len(rts), err)
	}
	gotExpNew, err := env.expSvc.GetExposure(ctx, expNew.ID)
	if err != nil || gotExpNew.Status != exposure.StatusPending || gotExpNew.StatusDetail == nil ||
		gotExpNew.StatusDetail.RecoveryState != exposure.RecoveryStateCompensated {
		t.Fatalf("expected exposure 1 pending with recovery_state=%q, got status=%v detail=%+v err=%v",
			exposure.RecoveryStateCompensated, gotExpNew.Status, gotExpNew.StatusDetail, err)
	}
	gotJobNew, err := env.expSvc.GetJob(crashJobNew.Id)
	if err != nil || gotJobNew.Status != exposure.JobStatusFailed || gotJobNew.RecoveryState != exposure.RecoveryStateCompensated {
		t.Fatalf("expected job 1 failed with recovery_state=%q, got %+v err=%v", exposure.RecoveryStateCompensated, gotJobNew, err)
	}

	// 校验场景 2：线上资源保留未被误删，Exposure 与 Job 均标出 manual_reconcile 状态。
	ownerLive := exposure.OwnerKey(expLive.ID)
	if rts, err := env.ingressSvc.ListOwned(ctx, ownerLive); err != nil || len(rts) == 0 {
		t.Fatalf("expected live exposure ingress preserved when non-compensable, got %d (err=%v)", len(rts), err)
	}
	gotExpLive, err := env.expSvc.GetExposure(ctx, expLive.ID)
	if err != nil || gotExpLive.Status != exposure.StatusError || gotExpLive.StatusDetail == nil ||
		gotExpLive.StatusDetail.RecoveryState != exposure.RecoveryStateManualReconcile ||
		gotExpLive.StatusDetail.NeedsReplan != "interrupted_apply" {
		t.Fatalf("expected live exposure recovery_state=%q needs_replan=interrupted_apply, got status=%v detail=%+v err=%v",
			exposure.RecoveryStateManualReconcile, gotExpLive.Status, gotExpLive.StatusDetail, err)
	}
	gotJobLive, err := env.expSvc.GetJob(crashJobLive.Id)
	if err != nil || gotJobLive.Status != exposure.JobStatusFailed || gotJobLive.RecoveryState != exposure.RecoveryStateManualReconcile {
		t.Fatalf("expected live job failed with recovery_state=%q, got %+v err=%v", exposure.RecoveryStateManualReconcile, gotJobLive, err)
	}
}
