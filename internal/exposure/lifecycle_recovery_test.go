package exposure_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/exposure"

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
	t.Parallel()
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
	t.Parallel()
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
	jobCol, _ := env.app.FindCollectionByNameOrId(collections.CollectionExposureJobs)
	crashJobNew := core.NewRecord(jobCol)
	crashJobNew.Set("exposure", expNew.ID)
	crashJobNew.Set("plan_id", prevNew.PlanID)
	crashJobNew.Set("action", exposure.PlanActionApply)
	crashJobNew.Set("status", exposure.JobStatusRunning)
	crashJobNew.Set("started_at", env.nowFn().UTC().Format(time.RFC3339))
	if err := env.app.Save(crashJobNew); err != nil {
		t.Fatal(err)
	}
	expNewRec, _ := env.app.FindRecordById(collections.CollectionExposures, expNew.ID)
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
	expLiveRec, _ := env.app.FindRecordById(collections.CollectionExposures, expLive.ID)
	expLiveRec.Set("status", exposure.StatusApplying)
	if err := env.app.Save(expLiveRec); err != nil {
		t.Fatal(err)
	}

	// 启动恢复（异步执行，等待恢复完成后再停止）。
	env.expSvc.Start(ctx)
	if err := env.expSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatalf("WaitStartupRecovery: %v", err)
	}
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

type percentVBlockingModule struct {
	reconcile.StepApplier
	entered chan struct{}
}

func (m *percentVBlockingModule) ApplyChange(ctx context.Context, _ reconcile.Change) error {
	select {
	case m.entered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return fmt.Errorf("downstream failed: %v", ctx.Err())
}

// TestContractionNormalStopDoesNotRollbackAndNextStartupFinishes 验证收缩方向（delete/disable）在正常停止时：
// 1. 直接中止且绝不触发逆序回滚（已删除的 DNS 记录不得被重建）；
// 2. 下次启动恢复重新按模块当前记录拆除剩余资源并完成收缩。
func TestContractionNormalStopDoesNotRollbackAndNextStartupFinishes(t *testing.T) {
	t.Parallel()
	for _, action := range []string{exposure.PlanActionDelete, exposure.PlanActionDisable} {
		t.Run(action, func(t *testing.T) {
			ctx := context.Background()
			env := newExposureTestEnv(t)

			provID := env.seedFakeDNSProvider(t, "cstop-dns-"+action, []string{"example.com"})
			accID := env.seedACMEAccount(t)
			frpID, _ := env.seedFRPServer(t, "cstop-frp-"+action, "tok-cstop", true)
			svc, err := env.expSvc.CreateService(ctx, "admin", "127.0.0.1", exposure.ServiceInput{
				Name: "cstop-svc", Scheme: "http", Host: "192.168.1.91", Port: 8080,
			})
			if err != nil {
				t.Fatal(err)
			}
			exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
				Service: svc.ID, Hostname: "cstop-" + action + ".example.com", Strategy: exposure.StrategyFRP,
				TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
				FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
			})
			if err != nil {
				t.Fatal(err)
			}
			prevApply, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
			if err != nil {
				t.Fatal(err)
			}
			if j := env.applyAndWait(t, exp.ID, prevApply.PlanID, false); j.Status != exposure.JobStatusSucceeded {
				t.Fatalf("initial apply failed: %+v", j)
			}

			owner := exposure.OwnerKey(exp.ID)
			if dnsBefore, err := env.ddnsSvc.ListOwned(owner); err != nil || len(dnsBefore) == 0 {
				t.Fatalf("expected DNS record before teardown, got %d err=%v", len(dnsBefore), err)
			}

			// 预览收缩计划（拆除顺序：ddns -> tunnel -> ingress [-> acme]），在第二步 tunnel 阻塞等待 Stop。
			prevTear, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, action)
			if err != nil {
				t.Fatalf("PreviewPlan(%s): %v", action, err)
			}
			entered := make(chan struct{}, 1)
			origTunnel := env.tunnelMod.inner
			env.tunnelMod.inner = &ctxBlockingModule{
				StepApplier: origTunnel,
				entered:     entered,
			}

			accepted, err := env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, prevTear.PlanID, exposure.ApplyRequest{})
			if err != nil {
				t.Fatalf("ApplyPlan(%s): %v", action, err)
			}
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for contraction job to reach tunnel step")
			}

			// 第一步 ddns 应已删除。
			if dnsMid, err := env.ddnsSvc.ListOwned(owner); err != nil || len(dnsMid) != 0 {
				t.Fatalf("expected DNS already deleted before Stop, got %d err=%v", len(dnsMid), err)
			}

			// 正常停止服务：收缩方向严禁逆序回滚重建已删除的 DNS 记录！
			env.expSvc.Stop()
			env.tunnelMod.inner = origTunnel

			if dnsAfterStop, err := env.ddnsSvc.ListOwned(owner); err != nil || len(dnsAfterStop) != 0 {
				t.Fatalf("contraction Stop must NOT recreate already-deleted DNS record, found %d (err=%v)", len(dnsAfterStop), err)
			}
			// tunnel / ingress 尚未拆完。
			if rtsAfterStop, err := env.ingressSvc.ListOwned(ctx, owner); err != nil || len(rtsAfterStop) == 0 {
				t.Fatalf("expected ingress still present before next startup completes teardown, got %d (err=%v)", len(rtsAfterStop), err)
			}
			jobAfterStop, err := env.expSvc.GetJob(accepted.JobID)
			if err != nil {
				t.Fatalf("GetJob after Stop: %v", err)
			}
			if jobAfterStop.RecoveryState != exposure.RecoveryStateInterrupted {
				t.Fatalf("expected job recovery_state=%q after contraction stop, got %q", exposure.RecoveryStateInterrupted, jobAfterStop.RecoveryState)
			}

			// 模拟下次启动：启动恢复应按剩余模块记录拆完 tunnel 与 ingress 并完成 delete/disable。
			env.expSvc.Start(ctx)
			if err := env.expSvc.WaitStartupRecovery(ctx); err != nil {
				t.Fatalf("WaitStartupRecovery: %v", err)
			}
			env.expSvc.Stop()

			if rtsFinal, err := env.ingressSvc.ListOwned(ctx, owner); err != nil || len(rtsFinal) != 0 {
				t.Fatalf("expected ingress deleted by next startup recovery, got %d (err=%v)", len(rtsFinal), err)
			}
			if pxFinal, err := env.tunnelSvc.ListOwned(ctx, owner); err != nil || len(pxFinal) != 0 {
				t.Fatalf("expected tunnel deleted by next startup recovery, got %d (err=%v)", len(pxFinal), err)
			}
			if action == exposure.PlanActionDelete {
				if _, err := env.expSvc.GetExposure(ctx, exp.ID); err == nil {
					t.Fatalf("expected exposure record deleted after startup completed interrupted delete")
				}
			} else {
				gotExp, err := env.expSvc.GetExposure(ctx, exp.ID)
				if err != nil || gotExp.Status != exposure.StatusDisabled || gotExp.Enabled {
					t.Fatalf("expected exposure disabled after startup completed interrupted disable, got %+v err=%v", gotExp, err)
				}
			}
		})
	}
}

// TestStopDetectsShutdownWhenModuleWrapsCanceledWithPercentV 验证即使依赖模块用 %v 包装取消错误，
// runApplyJob 仍按生命周期上下文状态准确记录 rolled_back_on_shutdown。
func TestStopDetectsShutdownWhenModuleWrapsCanceledWithPercentV(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "pv-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "pv-frp", "tok-pv", true)
	svc, err := env.expSvc.CreateService(ctx, "admin", "127.0.0.1", exposure.ServiceInput{
		Name: "pv-svc", Scheme: "http", Host: "192.168.1.92", Port: 8080,
	})
	if err != nil {
		t.Fatal(err)
	}
	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "pv-stop.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	preview, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 1)
	origTunnel := env.tunnelMod.inner
	env.tunnelMod.inner = &percentVBlockingModule{
		StepApplier: origTunnel,
		entered:     entered,
	}
	t.Cleanup(func() { env.tunnelMod.inner = origTunnel })

	accepted, err := env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, preview.PlanID, exposure.ApplyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for apply job to enter tunnel step")
	}

	env.expSvc.Stop()

	job, err := env.expSvc.GetJob(accepted.JobID)
	if err != nil {
		t.Fatal(err)
	}
	if job.RecoveryState != exposure.RecoveryStateRolledBackOnShutdown {
		t.Fatalf("expected recovery_state=%q even when module formats error with %%v, got %q", exposure.RecoveryStateRolledBackOnShutdown, job.RecoveryState)
	}
}

type gatedModule struct {
	reconcile.StepApplier
	entered chan struct{}
	release chan struct{}
}

func (m *gatedModule) ApplyChange(ctx context.Context, c reconcile.Change) error {
	select {
	case m.entered <- struct{}{}:
	default:
	}
	select {
	case <-m.release:
		return m.StepApplier.ApplyChange(ctx, c)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TestStartupRecoveryTeardownTimeoutNeverRecreatesResourcesAndRetriesNextStartup 验证：
// 1. 收缩方向（delete）崩溃重启后，若启动恢复在已删除 DNS 之后于 tunnel 步骤超时，严禁反向重建已删 DNS；
// 2. Exposure 与 Job 保持 interrupted 状态，且下次启动恢复会自动继续拆完剩余资源并删除 Exposure。
func TestStartupRecoveryTeardownTimeoutNeverRecreatesResourcesAndRetriesNextStartup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "to-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "to-frp", "tok-to", true)
	svc, err := env.expSvc.CreateService(ctx, "admin", "127.0.0.1", exposure.ServiceInput{
		Name: "to-svc", Scheme: "http", Host: "192.168.1.93", Port: 8080,
	})
	if err != nil {
		t.Fatal(err)
	}
	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "timeout-recover.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	prevApply, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if j := env.applyAndWait(t, exp.ID, prevApply.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("initial apply failed: %+v", j)
	}

	// 模拟 delete 任务运行中进程崩溃：写入 running delete job 并将 Exposure 置为 applying。
	jobCol, _ := env.app.FindCollectionByNameOrId(collections.CollectionExposureJobs)
	crashDelJob := core.NewRecord(jobCol)
	crashDelJob.Set("exposure", exp.ID)
	crashDelJob.Set("plan_id", "expp_del_crash")
	crashDelJob.Set("action", exposure.PlanActionDelete)
	crashDelJob.Set("status", exposure.JobStatusRunning)
	crashDelJob.Set("started_at", env.nowFn().UTC().Format(time.RFC3339))
	if err := env.app.Save(crashDelJob); err != nil {
		t.Fatal(err)
	}
	expRec, _ := env.app.FindRecordById(collections.CollectionExposures, exp.ID)
	expRec.Set("status", exposure.StatusApplying)
	if err := env.app.Save(expRec); err != nil {
		t.Fatal(err)
	}

	// 启动 #1：用阻塞 hook + 可控超时上下文精确控制超时发生在第 2 步 tunnel，
	// 确保第 1 步 DNS 删除在任何 CPU 负载下均已彻底完成后才触发 context.DeadlineExceeded。
	var dnsApplyCalls, dnsRevertCalls atomic.Int32
	origDNS := env.ddnsMod.inner
	env.ddnsMod.inner = &countingStepApplier{
		StepApplier: origDNS,
		applyCalls:  &dnsApplyCalls,
		revertCalls: &dnsRevertCalls,
	}
	defer func() { env.ddnsMod.inner = origDNS }()

	origTunnel := env.tunnelMod.inner
	entered := make(chan struct{}, 1)
	env.tunnelMod.inner = &ctxBlockingModule{
		StepApplier: origTunnel,
		entered:     entered,
	}
	defer func() { env.tunnelMod.inner = origTunnel }()

	manualCtx := newManualDeadlineContext(ctx)
	env.expSvc.SetStartupRecoveryContextFactoryForTest(func(parent context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
		return manualCtx.withParent(parent)
	})
	defer env.expSvc.SetStartupRecoveryContextFactoryForTest(nil)

	env.expSvc.Start(ctx)
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for startup teardown to finish step 1 (DNS delete, applyCalls=%d) and enter step 2 (tunnel)", dnsApplyCalls.Load())
	}

	owner := exposure.OwnerKey(exp.ID)
	// 先明确确认第 1 步 DNS 删除已经完成，避免把「尚未删掉」误判为「被反向重建」。
	if dnsApplyCalls.Load() != 1 {
		t.Fatalf("expected step 1 DNS delete to execute once before tunnel step, got applyCalls=%d", dnsApplyCalls.Load())
	}
	if dnsBeforeTO, err := env.ddnsSvc.ListOwned(owner); err != nil || len(dnsBeforeTO) != 0 {
		t.Fatalf("step 1 DNS delete did not finish before entering tunnel step: found %d records (err=%v)", len(dnsBeforeTO), err)
	}

	// 第 2 步 tunnel 正在执行时确定性触发单 Exposure 恢复超时。
	manualCtx.TriggerDeadlineExceeded()

	if err := env.expSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatalf("WaitStartupRecovery #1: %v", err)
	}
	env.expSvc.Stop()
	env.expSvc.SetStartupRecoveryContextFactoryForTest(nil)
	env.tunnelMod.inner = origTunnel
	env.ddnsMod.inner = origDNS

	// 第 1 步已删除的 DNS 记录绝不能因第 2 步超时而触发回滚或被反向重建！
	if got := dnsRevertCalls.Load(); got != 0 {
		t.Fatalf("startup teardown timeout must NOT invoke DNS RevertChange, got revertCalls=%d", got)
	}
	if dnsAfterTO, err := env.ddnsSvc.ListOwned(owner); err != nil || len(dnsAfterTO) != 0 {
		t.Fatalf("startup teardown timeout recreated previously deleted DNS record: found %d (applyCalls=%d revertCalls=%d err=%v)", len(dnsAfterTO), dnsApplyCalls.Load(), dnsRevertCalls.Load(), err)
	}
	// tunnel / ingress 仍在，Exposure 保持 interrupted 状态等待下次启动继续拆除。
	if rtsAfterTO, err := env.ingressSvc.ListOwned(ctx, owner); err != nil || len(rtsAfterTO) == 0 {
		t.Fatalf("expected ingress still present after partial teardown timeout, got %d (err=%v)", len(rtsAfterTO), err)
	}
	gotExpAfterTO, err := env.expSvc.GetExposure(ctx, exp.ID)
	if err != nil || gotExpAfterTO.Status != exposure.StatusError || gotExpAfterTO.StatusDetail == nil ||
		gotExpAfterTO.StatusDetail.RecoveryState != exposure.RecoveryStateInterrupted {
		t.Fatalf("expected exposure error + recovery_state=interrupted after teardown timeout, got %+v err=%v", gotExpAfterTO, err)
	}
	gotJobAfterTO, err := env.expSvc.GetJob(crashDelJob.Id)
	if err != nil || gotJobAfterTO.RecoveryState != exposure.RecoveryStateInterrupted {
		t.Fatalf("expected job recovery_state=interrupted after teardown timeout, got %+v err=%v", gotJobAfterTO, err)
	}

	// 启动 #2：依赖恢复正常，恢复宽裕超时，启动恢复必须自动重试并拆完剩余资源与 Exposure 记录。
	env.expSvc.SetStartupRecoveryTimeout(10 * time.Second)
	env.expSvc.Start(ctx)
	if err := env.expSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatalf("WaitStartupRecovery #2: %v", err)
	}
	env.expSvc.Stop()

	if rtsFinal, err := env.ingressSvc.ListOwned(ctx, owner); err != nil || len(rtsFinal) != 0 {
		t.Fatalf("expected ingress deleted on second startup retry, got %d (err=%v)", len(rtsFinal), err)
	}
	if pxFinal, err := env.tunnelSvc.ListOwned(ctx, owner); err != nil || len(pxFinal) != 0 {
		t.Fatalf("expected tunnel deleted on second startup retry, got %d (err=%v)", len(pxFinal), err)
	}
	if _, err := env.expSvc.GetExposure(ctx, exp.ID); err == nil {
		t.Fatalf("expected exposure deleted after second startup completed teardown")
	}
}

// TestStartupRecoveryNonBlockingAllowsHTTPRequestsAndSharesExposureLock 验证：
// 1. Start() 异步触发恢复并立即返回，不阻塞管理 HTTP 监听响应请求；
// 2. 启动恢复与用户发起的 ApplyPlan 共享同一把每 Exposure 锁，不会发生并发交叉写入。
func TestStartupRecoveryNonBlockingAllowsHTTPRequestsAndSharesExposureLock(t *testing.T) {
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "async-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "async-frp", "tok-async", true)
	svc, err := env.expSvc.CreateService(ctx, "admin", "127.0.0.1", exposure.ServiceInput{
		Name: "async-svc", Scheme: "http", Host: "192.168.1.94", Port: 8080,
	})
	if err != nil {
		t.Fatal(err)
	}
	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "async-recover.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	prevApply, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if j := env.applyAndWait(t, exp.ID, prevApply.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("initial apply failed: %+v", j)
	}

	// 模拟 disable 崩溃遗留。
	jobCol, _ := env.app.FindCollectionByNameOrId(collections.CollectionExposureJobs)
	crashDisJob := core.NewRecord(jobCol)
	crashDisJob.Set("exposure", exp.ID)
	crashDisJob.Set("plan_id", "expp_dis_async")
	crashDisJob.Set("action", exposure.PlanActionDisable)
	crashDisJob.Set("status", exposure.JobStatusRunning)
	crashDisJob.Set("started_at", env.nowFn().UTC().Format(time.RFC3339))
	if err := env.app.Save(crashDisJob); err != nil {
		t.Fatal(err)
	}
	expRec, _ := env.app.FindRecordById(collections.CollectionExposures, exp.ID)
	expRec.Set("status", exposure.StatusApplying)
	if err := env.app.Save(expRec); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	origTunnel := env.tunnelMod.inner
	env.tunnelMod.inner = &gatedModule{
		StepApplier: origTunnel,
		entered:     entered,
		release:     release,
	}
	t.Cleanup(func() { env.tunnelMod.inner = origTunnel })

	startAt := time.Now()
	env.expSvc.Start(ctx)
	startElapsed := time.Since(startAt)
	if startElapsed > 500*time.Millisecond {
		t.Fatalf("Start() blocked for %v while startup recovery was gated; must be non-blocking", startElapsed)
	}

	// 确认异步启动恢复已进入 tunnel 拆除步骤（并正持有该 Exposure 的锁）。
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for async startup recovery to enter tunnel step")
	}

	// 恢复进行期间，针对 Exposure 服务的只读 HTTP 接口立即响应（不被启动恢复阻塞）。
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		list, listErr := env.expSvc.ListExposures(r.Context())
		if listErr != nil {
			http.Error(w, listErr.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"count":%d}`, len(list))
	}))
	defer apiSrv.Close()
	resp, err := apiSrv.Client().Get(apiSrv.URL + "/api/exposures")
	if err != nil {
		t.Fatalf("exposure HTTP handler unreachable during startup recovery: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 during startup recovery, got %d", resp.StatusCode)
	}

	// 并发用户发起 ApplyPlan 在该 Exposure 上必须被同一把锁阻塞，直到启动恢复释放锁后再执行。
	applyDone := make(chan error, 1)
	go func() {
		_, aErr := env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, "nonexistent-plan-id", exposure.ApplyRequest{})
		applyDone <- aErr
	}()

	// 短暂确认 ApplyPlan 正等待 Exposure 锁，而不是在恢复尚未完成前就越过锁返回。
	select {
	case gotErr := <-applyDone:
		t.Fatalf("ApplyPlan returned (%v) while startup recovery still held Exposure lock", gotErr)
	case <-time.After(80 * time.Millisecond):
	}

	// 放行启动恢复并等待完成，随后并发 ApplyPlan 获锁并按恢复后的状态返回 ErrPlanNotFound（不再卡在 applying）。
	close(release)
	if err := env.expSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatalf("WaitStartupRecovery: %v", err)
	}
	select {
	case gotErr := <-applyDone:
		if gotErr == nil {
			t.Fatal("expected ErrPlanNotFound for bogus plan after recovery unlocked")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ApplyPlan to proceed after recovery released lock")
	}

	env.expSvc.Stop()

	gotExp, err := env.expSvc.GetExposure(ctx, exp.ID)
	if err != nil || gotExp.Status != exposure.StatusDisabled || gotExp.Enabled {
		t.Fatalf("expected exposure disabled after async recovery, got %+v err=%v", gotExp, err)
	}
}

// TestStaleInterruptedStateClearedOnNewApplyAndFinishedJobsNeverOverwritten 验证：
// 1. disable 正常停止中断 → 重启补偿失败保持 interrupted（原任务记录不被改写，新增 startup_recovery 记录）；
// 2. 用户随后发起新 apply 并因 DNS 500 普通失败（非中断）：必须清空旧 interrupted 状态；
// 3. 再次重启时，启动恢复不得触碰或改写该条普通失败的 apply 任务（真实错误与结果必须保留）。
func TestStaleInterruptedStateClearedOnNewApplyAndFinishedJobsNeverOverwritten(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "stale-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "stale-frp", "tok-stale", true)
	svc, err := env.expSvc.CreateService(ctx, "admin", "127.0.0.1", exposure.ServiceInput{
		Name: "stale-svc", Scheme: "http", Host: "192.168.1.96", Port: 8080,
	})
	if err != nil {
		t.Fatal(err)
	}
	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "stale-state.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	prevApply, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if j := env.applyAndWait(t, exp.ID, prevApply.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("initial apply failed: %+v", j)
	}

	// Step 1: disable 在正常 Stop 时被打断，产出已结束的 interrupted 任务。
	env.expSvc.Start(ctx)
	if err := env.expSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 1)
	origTunnel := env.tunnelMod.inner
	env.tunnelMod.inner = &ctxBlockingModule{StepApplier: origTunnel, entered: entered}
	prevDis, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionDisable)
	if err != nil {
		t.Fatal(err)
	}
	acceptedDis, err := env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, prevDis.PlanID, exposure.ApplyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for disable tunnel step")
	}
	env.expSvc.Stop()
	env.tunnelMod.inner = origTunnel

	disJobBeforeRetry, err := env.expSvc.GetJob(acceptedDis.JobID)
	if err != nil || disJobBeforeRetry.RecoveryState != exposure.RecoveryStateInterrupted {
		t.Fatalf("expected disable job interrupted after Stop, got %+v err=%v", disJobBeforeRetry, err)
	}
	origDisErr := disJobBeforeRetry.Error
	origDisPlanID := ""
	if disJobBeforeRetry.Result != nil {
		origDisPlanID = disJobBeforeRetry.Result.PlanID
	}

	// Step 2: 重启后续做仍失败（tunnel 返回错误），保持 interrupted，且绝不能改写原已结束的 disable 任务记录。
	env.tunnelMod.inner = &failingApplyModule{
		StepApplier: origTunnel,
		err:         errors.New("tunnel unreachable during startup retry"),
	}
	env.expSvc.Start(ctx)
	if err := env.expSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	env.tunnelMod.inner = origTunnel

	disJobAfterRetry, err := env.expSvc.GetJob(acceptedDis.JobID)
	if err != nil {
		t.Fatal(err)
	}
	if disJobAfterRetry.Error != origDisErr {
		t.Fatalf("finished interrupted disable job was overwritten by startup retry: got error=%q want %q", disJobAfterRetry.Error, origDisErr)
	}
	if disJobAfterRetry.Result == nil || disJobAfterRetry.Result.PlanID != origDisPlanID {
		t.Fatalf("finished interrupted disable job result_json was replaced: got plan=%+v want %q", disJobAfterRetry.Result, origDisPlanID)
	}
	gotExpAfterStep2, err := env.expSvc.GetExposure(ctx, exp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotExpAfterStep2.StatusDetail == nil || gotExpAfterStep2.StatusDetail.RecoveryState != exposure.RecoveryStateInterrupted {
		t.Fatalf("expected exposure to remain interrupted after failed retry, got %+v", gotExpAfterStep2.StatusDetail)
	}
	// Step 2 应新增独立的 startup_recovery 任务记录，而不是覆盖原已结束的 disable 任务。
	jobsAfterStep2, err := env.expSvc.ListJobs(exp.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	foundStartupRec := false
	for _, j := range jobsAfterStep2 {
		if j.Action == exposure.PlanActionStartupRecovery && j.Status == exposure.JobStatusFailed && j.RecoveryState == exposure.RecoveryStateInterrupted {
			foundStartupRec = true
			break
		}
	}
	if !foundStartupRec {
		t.Fatalf("expected a separate startup_recovery job record after retry, got %+v", jobsAfterStep2)
	}

	// Step 3: 用户重新发起 apply，因 DNS 服务商返回 500 普通失败（非中断）。
	origDNS := env.ddnsMod.inner
	env.ddnsMod.inner = &failingApplyModule{
		StepApplier: origDNS,
		err:         errors.New("dns provider returned HTTP 500"),
	}
	defer func() { env.ddnsMod.inner = origDNS }()

	prevReapply, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	failedApplyJob := env.applyAndWait(t, exp.ID, prevReapply.PlanID, false)
	if failedApplyJob.Status != exposure.JobStatusFailed || !strings.Contains(failedApplyJob.Error, "HTTP 500") {
		t.Fatalf("expected apply job to fail with HTTP 500, got %+v", failedApplyJob)
	}
	if failedApplyJob.RecoveryState != "" {
		t.Fatalf("normal failed apply must have empty recovery_state, got %q", failedApplyJob.RecoveryState)
	}
	gotExpAfterFail, err := env.expSvc.GetExposure(ctx, exp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotExpAfterFail.StatusDetail != nil && gotExpAfterFail.StatusDetail.RecoveryState != "" {
		t.Fatalf("stale recovery_state was NOT cleared by new apply job: got %q", gotExpAfterFail.StatusDetail.RecoveryState)
	}
	env.expSvc.Stop()

	// Step 4: 再次重启后，该普通失败的 apply 任务绝不能被改写为 interrupted_manual_reconcile。
	env.expSvc.Start(ctx)
	if err := env.expSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	env.expSvc.Stop()

	jobAfterRestart, err := env.expSvc.GetJob(failedApplyJob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if jobAfterRestart.RecoveryState != "" {
		t.Fatalf("startup recovery rewrote unrelated failed apply job recovery_state to %q", jobAfterRestart.RecoveryState)
	}
	if !strings.Contains(jobAfterRestart.Error, "HTTP 500") {
		t.Fatalf("startup recovery lost original HTTP 500 error: got %q", jobAfterRestart.Error)
	}

	// 额外防御验证：即使历史遗留库中 status_detail 仍残留旧 recovery_state=interrupted，
	// 只要最新业务任务是非中断态的已结束任务，重启时也只清理旧标记而不改写该任务。
	expRecStale, err := env.app.FindRecordById(collections.CollectionExposures, exp.ID)
	if err != nil {
		t.Fatal(err)
	}
	expRecStale.Set("status_detail", `{"applied_hostname":"stale-state.example.com","recovery_state":"interrupted","needs_replan":"interrupted_apply"}`)
	if err := env.app.Save(expRecStale); err != nil {
		t.Fatal(err)
	}
	env.expSvc.Start(ctx)
	if err := env.expSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	env.expSvc.Stop()

	jobAfterLegacyClean, err := env.expSvc.GetJob(failedApplyJob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if jobAfterLegacyClean.RecoveryState != "" || !strings.Contains(jobAfterLegacyClean.Error, "HTTP 500") {
		t.Fatalf("startup recovery must not overwrite newer non-interrupted job even with legacy stale detail: got %+v", jobAfterLegacyClean)
	}
	expAfterLegacyClean, err := env.expSvc.GetExposure(ctx, exp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if expAfterLegacyClean.StatusDetail != nil && expAfterLegacyClean.StatusDetail.RecoveryState != "" {
		t.Fatalf("expected legacy stale recovery_state cleared, got %+v", expAfterLegacyClean.StatusDetail)
	}
}

// TestContractionApplyTimeoutRollsBackAndIsNotInterrupted 验证：
// 收缩任务（delete/disable）遇到单纯的 applyTimeout 超时（进程未停止，lifeCtx 未取消）时，
// 按普通失败处理：Executor 逆序回滚已删除步骤，且不得标记 recovery_state="interrupted"。
func TestContractionApplyTimeoutRollsBackAndIsNotInterrupted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)

	// 构造极短 ApplyTimeout（200ms）的服务实例，验证纯超时与进程停机取消的差异。
	shortSvc, err := exposure.NewService(exposure.ServiceConfig{
		App:           env.app,
		Reconciler:    env.reconciler,
		Audit:         env.auditSvc,
		Secrets:       env.secretSvc,
		Devices:       env.deviceSvc,
		DDNS:          env.ddnsSvc,
		ACME:          env.acmeSvc,
		Ingress:       env.ingressSvc,
		Tunnel:        env.tunnelWrap,
		Agent:         env.agentStub,
		Netdiag:       env.netdiag,
		MihomoManaged: env.mihomo,
		PlanTTL:       10 * time.Minute,
		ApplyTimeout:  200 * time.Millisecond,
		Now:           env.nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(shortSvc.Stop)

	provID := env.seedFakeDNSProvider(t, "to-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "to-frp", "tok-to", true)
	svc, err := shortSvc.CreateService(ctx, "admin", "127.0.0.1", exposure.ServiceInput{
		Name: "to-svc", Scheme: "http", Host: "192.168.1.97", Port: 8080,
	})
	if err != nil {
		t.Fatal(err)
	}
	exp, err := shortSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "timeout-del.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// 用默认超时的 env.expSvc 完成初始 apply，确保建库快速稳定。
	prevApply, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if j := env.applyAndWait(t, exp.ID, prevApply.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("initial apply failed: %+v", j)
	}

	shortSvc.Start(ctx)
	if err := shortSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatal(err)
	}

	origTunnel := env.tunnelMod.inner
	env.tunnelMod.inner = &ctxBlockingModule{StepApplier: origTunnel, entered: make(chan struct{}, 1)}
	defer func() { env.tunnelMod.inner = origTunnel }()

	prevDel, err := shortSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionDelete)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := shortSvc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, prevDel.PlanID, exposure.ApplyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	var job *exposure.JobDTO
	for time.Now().Before(deadline) {
		j, jErr := shortSvc.GetJob(accepted.JobID)
		if jErr != nil {
			t.Fatal(jErr)
		}
		if j.Status != exposure.JobStatusRunning {
			job = j
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if job == nil {
		t.Fatal("timed out waiting for shortSvc delete job")
	}
	if job.Status != exposure.JobStatusFailed {
		t.Fatalf("expected delete job to fail on applyTimeout, got %+v", job)
	}
	if job.RecoveryState != "" {
		t.Fatalf("pure applyTimeout must NOT mark contraction job interrupted, got recovery_state=%q", job.RecoveryState)
	}
	// 第一步被删除的 DNS 记录应被 Executor 正常逆序回滚恢复。
	if recs, err := env.ddnsSvc.ListOwned(exposure.OwnerKey(exp.ID)); err != nil || len(recs) != 1 {
		t.Fatalf("expected DNS record rolled back after pure applyTimeout, got %d (err=%v)", len(recs), err)
	}
	gotExp, err := shortSvc.GetExposure(ctx, exp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotExp.StatusDetail != nil && gotExp.StatusDetail.RecoveryState != "" {
		t.Fatalf("pure applyTimeout must NOT set exposure recovery_state, got %q", gotExp.StatusDetail.RecoveryState)
	}
}

type failingApplyModule struct {
	reconcile.StepApplier
	err error
}

func (m *failingApplyModule) ApplyChange(context.Context, reconcile.Change) error {
	return m.err
}

type countingStepApplier struct {
	reconcile.StepApplier
	applyCalls  *atomic.Int32
	revertCalls *atomic.Int32
}

func (m *countingStepApplier) ApplyChange(ctx context.Context, c reconcile.Change) error {
	m.applyCalls.Add(1)
	return m.StepApplier.ApplyChange(ctx, c)
}

func (m *countingStepApplier) RevertChange(ctx context.Context, c reconcile.Change) error {
	m.revertCalls.Add(1)
	return m.StepApplier.RevertChange(ctx, c)
}

// manualDeadlineContext 允许测试在阻塞 hook 精确命中的瞬间确定性触发 context.DeadlineExceeded，
// 不依赖墙钟超时的时间窗口。
type manualDeadlineContext struct {
	mu       sync.Mutex
	parent   context.Context
	done     chan struct{}
	err      error
	deadline time.Time
	stopLink func() bool
}

func newManualDeadlineContext(parent context.Context) *manualDeadlineContext {
	if parent == nil {
		parent = context.Background()
	}
	return &manualDeadlineContext{
		parent: parent,
		done:   make(chan struct{}),
	}
}

func (m *manualDeadlineContext) withParent(parent context.Context) (context.Context, context.CancelFunc) {
	m.mu.Lock()
	if parent != nil {
		m.parent = parent
		m.stopLink = context.AfterFunc(parent, func() {
			m.finish(parent.Err())
		})
	}
	m.mu.Unlock()
	return m, func() {
		m.finish(context.Canceled)
	}
}

func (m *manualDeadlineContext) TriggerDeadlineExceeded() {
	m.finish(context.DeadlineExceeded)
}

func (m *manualDeadlineContext) finish(err error) {
	m.mu.Lock()
	if m.err == nil {
		if err == nil {
			err = context.Canceled
		}
		m.err = err
		if errors.Is(err, context.DeadlineExceeded) {
			m.deadline = time.Now()
		}
		close(m.done)
	}
	stopLink := m.stopLink
	m.stopLink = nil
	m.mu.Unlock()
	if stopLink != nil {
		stopLink()
	}
}

func (m *manualDeadlineContext) Deadline() (time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.deadline.IsZero() {
		return m.deadline, true
	}
	return m.parent.Deadline()
}

func (m *manualDeadlineContext) Done() <-chan struct{} {
	return m.done
}

func (m *manualDeadlineContext) Err() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

func (m *manualDeadlineContext) Value(key any) any {
	m.mu.Lock()
	parent := m.parent
	m.mu.Unlock()
	return parent.Value(key)
}

type syncedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestStartupRecoveryJobSaveFailureLogsWarning(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "rec-warn-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "rec-warn-frp", "tok-rec-warn", true)
	svcItem, err := env.expSvc.CreateService(ctx, "admin", "127.0.0.1", exposure.ServiceInput{
		Name: "rec-warn-svc", Scheme: "http", Host: "192.168.1.98", Port: 8080,
	})
	if err != nil {
		t.Fatal(err)
	}
	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svcItem.ID, Hostname: "rec-warn.example.com", Strategy: exposure.StrategyFRP,
		DNSProvider: provID, ACMEAccount: accID, FRPServer: frpID, FRPPublicIPv4: "203.0.113.10",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 将暴露记录置为残留的 applying 状态，使启动恢复触发 recordStartupRecoveryJob。
	rec, err := env.app.FindRecordById(collections.CollectionExposures, exp.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec.Set("status", exposure.StatusApplying)
	if err := env.app.Save(rec); err != nil {
		t.Fatal(err)
	}

	// 拦截 startup_recovery 任务落库并返回错误。
	const injectedErr = "injected startup recovery job save failure"
	env.app.OnRecordValidate(collections.CollectionExposureJobs).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil && e.Record.GetString("action") == exposure.PlanActionStartupRecovery {
			return errors.New(injectedErr)
		}
		return e.Next()
	})

	var logBuf syncedLogBuffer
	warnLogger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	recSvc, err := exposure.NewService(exposure.ServiceConfig{
		App:           env.app,
		Reconciler:    env.reconciler,
		Audit:         env.auditSvc,
		Secrets:       env.secretSvc,
		Devices:       env.deviceSvc,
		DDNS:          env.ddnsSvc,
		ACME:          env.acmeSvc,
		Ingress:       env.ingressSvc,
		Tunnel:        env.tunnelWrap,
		Agent:         env.agentStub,
		Netdiag:       env.netdiag,
		MihomoManaged: env.mihomo,
		Logger:        warnLogger,
		PlanTTL:       10 * time.Minute,
		Now:           env.nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	recSvc.Start(ctx)
	t.Cleanup(recSvc.Stop)
	if err := recSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatal(err)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "level=WARN") || !strings.Contains(logs, injectedErr) {
		t.Fatalf("expected WARN log containing %q when startup recovery job save fails, got:\n%s", injectedErr, logs)
	}
}
