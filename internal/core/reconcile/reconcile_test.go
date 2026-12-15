package reconcile_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
)

type memoryAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (m *memoryAudit) Record(_ context.Context, ev audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, ev)
	return nil
}

type fakeModule struct {
	name      string
	log       *[]string
	applyFn   func(ctx context.Context, c reconcile.Change) error
	revertFn  func(ctx context.Context, c reconcile.Change) error
	mu        sync.Mutex
	revertCtx []error
}

func (f *fakeModule) Name() string { return f.name }
func (f *fakeModule) Plan(context.Context, any) (*reconcile.Plan, error) {
	return &reconcile.Plan{}, nil
}
func (f *fakeModule) Observe(context.Context) (any, error) { return nil, nil }
func (f *fakeModule) ApplyChange(ctx context.Context, c reconcile.Change) error {
	*f.log = append(*f.log, "apply:"+f.name+":"+c.Target)
	if f.applyFn != nil {
		return f.applyFn(ctx, c)
	}
	return nil
}
func (f *fakeModule) RevertChange(ctx context.Context, c reconcile.Change) error {
	f.mu.Lock()
	f.revertCtx = append(f.revertCtx, ctx.Err())
	f.mu.Unlock()
	*f.log = append(*f.log, "revert:"+f.name+":"+c.Target)
	if f.revertFn != nil {
		return f.revertFn(ctx, c)
	}
	return nil
}

func TestExecutorAllSuccess(t *testing.T) {
	var trace []string
	aud := &memoryAudit{}
	exec := reconcile.NewExecutor(aud)

	if err := exec.Register(&fakeModule{name: "dns", log: &trace}); err != nil {
		t.Fatal(err)
	}
	if err := exec.Register(&fakeModule{name: "mihomo", log: &trace}); err != nil {
		t.Fatal(err)
	}

	plan := &reconcile.Plan{
		ID:     "plan-1",
		Source: "exposure:nas-web",
		Changes: []reconcile.Change{
			{Module: "dns", Target: "dns:cf:nas.example.com/AAAA", Op: reconcile.OpCreate, Reversible: true},
			{Module: "mihomo", Target: "mihomo:rule:nas.example.com", Op: reconcile.OpUpdate, Reversible: true},
		},
	}

	res, err := exec.Execute(context.Background(), "admin1", plan)
	if err != nil {
		t.Fatalf("expected success, got: %v", err)
	}
	if !res.Success || len(res.ManualActions) != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	for i, st := range res.Steps {
		if st.Status != reconcile.StatusApplied {
			t.Fatalf("step %d status = %s, want applied", i, st.Status)
		}
	}

	wantTrace := []string{
		"apply:dns:dns:cf:nas.example.com/AAAA",
		"apply:mihomo:mihomo:rule:nas.example.com",
	}
	if !slices.Equal(trace, wantTrace) {
		t.Fatalf("trace = %v, want %v", trace, wantTrace)
	}
	if len(aud.events) != 1 || aud.events[0].Result != audit.ResultOK || aud.events[0].Action != audit.ActionReconcileExecute {
		t.Fatalf("unexpected audit events: %+v", aud.events)
	}
}

func TestExecutorRejectsInvalidOpAndUnregisteredModule(t *testing.T) {
	var trace []string
	aud := &memoryAudit{}
	exec := reconcile.NewExecutor(aud)
	_ = exec.Register(&fakeModule{name: "dns", log: &trace})

	// 非法 Op 整体拒绝，不执行任何步骤。
	_, err := exec.Execute(context.Background(), "admin1", &reconcile.Plan{
		ID:     "plan-bad-op",
		Source: "exposure:bad",
		Changes: []reconcile.Change{
			{Module: "dns", Target: "step-1", Op: "upsert", Reversible: true},
		},
	})
	if !errors.Is(err, reconcile.ErrInvalidOp) {
		t.Fatalf("expected ErrInvalidOp, got: %v", err)
	}
	if len(trace) != 0 {
		t.Fatalf("no steps should execute on invalid op: trace=%v", trace)
	}

	// 未注册模块整体拒绝，不执行任何步骤。
	res, err := exec.Execute(context.Background(), "admin1", &reconcile.Plan{
		ID:     "plan-unreg",
		Source: "exposure:bad",
		Changes: []reconcile.Change{
			{Module: "dns", Target: "step-1", Op: reconcile.OpCreate, Reversible: true},
			{Module: "unknown_mod", Target: "step-2", Op: reconcile.OpCreate, Reversible: true},
		},
	})
	if !errors.Is(err, reconcile.ErrModuleNotRegistered) {
		t.Fatalf("expected ErrModuleNotRegistered, got: %v", err)
	}
	if res.Success || len(trace) != 0 {
		t.Fatalf("no steps should execute when validation fails: trace=%v", trace)
	}
	if len(aud.events) != 2 || aud.events[1].Result != audit.ResultError {
		t.Fatalf("expected error audit events, got: %+v", aud.events)
	}
}

func TestExecutorRollbackFailedStepFirstThenReverseOrder(t *testing.T) {
	var trace []string
	aud := &memoryAudit{}
	exec := reconcile.NewExecutor(aud)

	_ = exec.Register(&fakeModule{name: "dns", log: &trace})
	_ = exec.Register(&fakeModule{name: "frp", log: &trace})
	_ = exec.Register(&fakeModule{
		name: "mihomo",
		log:  &trace,
		applyFn: func(context.Context, reconcile.Change) error {
			return errors.New("mihomo reload failed after write")
		},
	})

	plan := &reconcile.Plan{
		ID:     "plan-2",
		Source: "exposure:nas-web",
		Changes: []reconcile.Change{
			{Module: "dns", Target: "t1", Op: reconcile.OpCreate, Reversible: true},
			{Module: "frp", Target: "t2", Op: reconcile.OpCreate, Reversible: true},
			{Module: "mihomo", Target: "t3", Op: reconcile.OpUpdate, Reversible: true},
			{Module: "dns", Target: "t4", Op: reconcile.OpUpdate, Reversible: true},
		},
	}

	res, err := exec.Execute(context.Background(), "admin1", plan)
	if err == nil || res.Success {
		t.Fatalf("expected execution failure")
	}

	// 失败步骤 t3 若可回滚，必须最先回滚，随后逆序回滚 t2、t1；t4 未执行。
	wantTrace := []string{
		"apply:dns:t1",
		"apply:frp:t2",
		"apply:mihomo:t3",
		"revert:mihomo:t3",
		"revert:frp:t2",
		"revert:dns:t1",
	}
	if !slices.Equal(trace, wantTrace) {
		t.Fatalf("trace = %v, want %v", trace, wantTrace)
	}

	wantStatuses := []reconcile.StepStatus{
		reconcile.StatusReverted,
		reconcile.StatusReverted,
		reconcile.StatusReverted,
		reconcile.StatusSkipped,
	}
	for i, want := range wantStatuses {
		if res.Steps[i].Status != want {
			t.Fatalf("step %d status = %s, want %s", i, res.Steps[i].Status, want)
		}
	}
	// 失败步骤虽已回滚，仍保留原始执行错误便于排障。
	if res.Steps[2].Error == "" {
		t.Fatalf("expected failed step Error to be preserved after revert")
	}
	if len(res.ManualActions) != 0 {
		t.Fatalf("expected no manual actions, got %+v", res.ManualActions)
	}
}

func TestExecutorRollbackFailureOnFailedStepAndEarlierStepContinues(t *testing.T) {
	var trace []string
	exec := reconcile.NewExecutor(&memoryAudit{})

	_ = exec.Register(&fakeModule{name: "dns", log: &trace})
	_ = exec.Register(&fakeModule{
		name: "frp",
		log:  &trace,
		revertFn: func(context.Context, reconcile.Change) error {
			return errors.New("frp connection lost during revert")
		},
	})
	_ = exec.Register(&fakeModule{
		name: "mihomo",
		log:  &trace,
		applyFn: func(context.Context, reconcile.Change) error {
			return errors.New("mihomo syntax error")
		},
		revertFn: func(context.Context, reconcile.Change) error {
			return errors.New("mihomo restore failed")
		},
	})

	plan := &reconcile.Plan{
		ID:     "plan-3",
		Source: "exposure:nas-web",
		Changes: []reconcile.Change{
			{Module: "dns", Target: "t1", Op: reconcile.OpCreate, Reversible: true},
			{Module: "frp", Target: "t2", Op: reconcile.OpCreate, Reversible: true},
			{Module: "mihomo", Target: "t3", Op: reconcile.OpUpdate, Reversible: true},
		},
	}

	res, err := exec.Execute(context.Background(), "admin1", plan)
	if err == nil || res.Success {
		t.Fatalf("expected error")
	}

	// 即使 t3 与 t2 回滚失败，仍须继续回滚更早成功的 t1。
	wantTrace := []string{
		"apply:dns:t1",
		"apply:frp:t2",
		"apply:mihomo:t3",
		"revert:mihomo:t3",
		"revert:frp:t2",
		"revert:dns:t1",
	}
	if !slices.Equal(trace, wantTrace) {
		t.Fatalf("trace = %v, want %v", trace, wantTrace)
	}

	if res.Steps[0].Status != reconcile.StatusReverted {
		t.Fatalf("step 0 should be reverted, got %s", res.Steps[0].Status)
	}
	if res.Steps[1].Status != reconcile.StatusRevertFailed || res.Steps[1].RollbackError == "" {
		t.Fatalf("step 1 should be revert_failed with RollbackError, got %+v", res.Steps[1])
	}
	if res.Steps[2].Status != reconcile.StatusRevertFailed || res.Steps[2].RollbackError == "" {
		t.Fatalf("step 2 should be revert_failed with RollbackError, got %+v", res.Steps[2])
	}
	if len(res.ManualActions) != 2 || res.ManualActions[0].Change.Target != "t3" || res.ManualActions[1].Change.Target != "t2" {
		t.Fatalf("expected manual actions for [t3, t2], got %+v", res.ManualActions)
	}
}

func TestExecutorIrreversibleAppliedAndFailedStepsReportedAsManualActions(t *testing.T) {
	var trace []string
	exec := reconcile.NewExecutor(&memoryAudit{})

	_ = exec.Register(&fakeModule{name: "dns", log: &trace})
	_ = exec.Register(&fakeModule{name: "acme", log: &trace})
	_ = exec.Register(&fakeModule{
		name: "ingress",
		log:  &trace,
		applyFn: func(context.Context, reconcile.Change) error {
			return errors.New("partial bind error")
		},
	})

	plan := &reconcile.Plan{
		ID:     "plan-4",
		Source: "exposure:nas-web",
		Changes: []reconcile.Change{
			{Module: "dns", Target: "dns-record", Op: reconcile.OpCreate, Reversible: true},
			{Module: "acme", Target: "cert-issue", Op: reconcile.OpCreate, Reversible: false},
			{Module: "ingress", Target: "bind-route", Op: reconcile.OpCreate, Reversible: false},
		},
	}

	res, err := exec.Execute(context.Background(), "admin1", plan)
	if err == nil || res.Success {
		t.Fatalf("expected failure")
	}

	// 不可回滚的失败步骤 bind-route 与已执行不可回滚步骤 cert-issue 均不调用 RevertChange，且均进入 ManualActions；
	// 可回滚的 dns-record 仍正常回滚。
	wantTrace := []string{
		"apply:dns:dns-record",
		"apply:acme:cert-issue",
		"apply:ingress:bind-route",
		"revert:dns:dns-record",
	}
	if !slices.Equal(trace, wantTrace) {
		t.Fatalf("trace = %v, want %v", trace, wantTrace)
	}
	if res.Steps[0].Status != reconcile.StatusReverted || res.Steps[1].Status != reconcile.StatusApplied || res.Steps[2].Status != reconcile.StatusFailed {
		t.Fatalf("unexpected step statuses: %+v", res.Steps)
	}
	if len(res.ManualActions) != 2 {
		t.Fatalf("expected 2 manual actions, got %+v", res.ManualActions)
	}
	if res.ManualActions[0].Change.Target != "bind-route" || !strings.Contains(res.ManualActions[0].Reason, "partial") {
		t.Fatalf("expected failed irreversible step in ManualActions with partial-effect reason, got %+v", res.ManualActions[0])
	}
	if res.ManualActions[1].Change.Target != "cert-issue" {
		t.Fatalf("expected cert-issue in ManualActions, got %+v", res.ManualActions[1])
	}
}

func TestExecutorContextCancelMidApplyAndBetweenStepsUsesUncanceledRollbackContext(t *testing.T) {
	t.Run("cancel_between_steps", func(t *testing.T) {
		var trace []string
		aud := &memoryAudit{}
		exec := reconcile.NewExecutor(aud, reconcile.WithRollbackTimeout(5*time.Second))

		ctx, cancel := context.WithCancel(context.Background())

		modA := &fakeModule{name: "dns", log: &trace}
		modB := &fakeModule{
			name: "frp",
			log:  &trace,
			applyFn: func(context.Context, reconcile.Change) error {
				cancel()
				return nil
			},
		}
		modC := &fakeModule{name: "mihomo", log: &trace}

		_ = exec.Register(modA)
		_ = exec.Register(modB)
		_ = exec.Register(modC)

		plan := &reconcile.Plan{
			ID:     "plan-5a",
			Source: "exposure:nas-web",
			Changes: []reconcile.Change{
				{Module: "dns", Target: "step1", Op: reconcile.OpCreate, Reversible: true},
				{Module: "frp", Target: "step2", Op: reconcile.OpCreate, Reversible: true},
				{Module: "mihomo", Target: "step3", Op: reconcile.OpUpdate, Reversible: true},
			},
		}

		res, err := exec.Execute(ctx, "admin1", plan)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got: %v", err)
		}

		wantTrace := []string{
			"apply:dns:step1",
			"apply:frp:step2",
			"revert:frp:step2",
			"revert:dns:step1",
		}
		if !slices.Equal(trace, wantTrace) {
			t.Fatalf("trace = %v, want %v", trace, wantTrace)
		}
		if len(modA.revertCtx) != 1 || modA.revertCtx[0] != nil || len(modB.revertCtx) != 1 || modB.revertCtx[0] != nil {
			t.Fatalf("expected uncanceled rollback context, got modA=%v modB=%v", modA.revertCtx, modB.revertCtx)
		}
		if res.Steps[2].Status != reconcile.StatusSkipped {
			t.Fatalf("step3 should be skipped, got %s", res.Steps[2].Status)
		}
	})

	t.Run("cancel_during_apply_also_reverts_in_flight_step", func(t *testing.T) {
		var trace []string
		exec := reconcile.NewExecutor(&memoryAudit{}, reconcile.WithRollbackTimeout(5*time.Second))

		ctx, cancel := context.WithCancel(context.Background())

		modA := &fakeModule{name: "dns", log: &trace}
		modB := &fakeModule{
			name: "mihomo",
			log:  &trace,
			applyFn: func(ctx context.Context, _ reconcile.Change) error {
				cancel()
				return ctx.Err()
			},
		}
		_ = exec.Register(modA)
		_ = exec.Register(modB)

		plan := &reconcile.Plan{
			ID:     "plan-5b",
			Source: "exposure:nas-web",
			Changes: []reconcile.Change{
				{Module: "dns", Target: "step1", Op: reconcile.OpCreate, Reversible: true},
				{Module: "mihomo", Target: "step2", Op: reconcile.OpUpdate, Reversible: true},
			},
		}

		res, err := exec.Execute(ctx, "admin1", plan)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got: %v", err)
		}

		wantTrace := []string{
			"apply:dns:step1",
			"apply:mihomo:step2",
			"revert:mihomo:step2",
			"revert:dns:step1",
		}
		if !slices.Equal(trace, wantTrace) {
			t.Fatalf("trace = %v, want %v", trace, wantTrace)
		}
		if len(modB.revertCtx) != 1 || modB.revertCtx[0] != nil {
			t.Fatalf("expected uncanceled rollback context for step2, got %v", modB.revertCtx)
		}
		if res.Steps[0].Status != reconcile.StatusReverted || res.Steps[1].Status != reconcile.StatusReverted {
			t.Fatalf("expected both steps reverted, got %+v", res.Steps)
		}
	})
}

type stepOnlyApplier struct {
	name       string
	seenApply  any
	seenRevert any
	failApply  bool
}

func (s *stepOnlyApplier) Name() string { return s.name }
func (s *stepOnlyApplier) ApplyChange(_ context.Context, c reconcile.Change) error {
	s.seenApply = c.Payload["secret_payload"]
	if s.failApply {
		return errors.New("boom")
	}
	return nil
}
func (s *stepOnlyApplier) RevertChange(_ context.Context, c reconcile.Change) error {
	s.seenRevert = c.Payload["secret_payload"]
	return nil
}

func TestStepApplierAndChangePayloadIsolation(t *testing.T) {
	applier := &stepOnlyApplier{name: "step_only", failApply: true}
	exec := reconcile.NewExecutor(nil)
	if err := exec.Register(applier); err != nil {
		t.Fatalf("Register StepApplier: %v", err)
	}
	plan := &reconcile.Plan{
		ID:     "plan-payload",
		Source: "test",
		Changes: []reconcile.Change{
			{
				Module:     "step_only",
				Target:     "item",
				Op:         reconcile.OpUpdate,
				Reversible: true,
				Payload:    map[string]any{"secret_payload": "internal-bytes"},
			},
		},
	}
	res, err := exec.Execute(context.Background(), "admin1", plan)
	if err == nil {
		t.Fatal("expected error from failing applier")
	}
	if applier.seenApply != "internal-bytes" || applier.seenRevert != "internal-bytes" {
		t.Fatalf("expected Payload delivered to Apply & Revert, got apply=%v revert=%v", applier.seenApply, applier.seenRevert)
	}
	if res.Steps[0].Change.Payload != nil {
		t.Fatalf("expected Payload stripped from StepResult.Change, got %+v", res.Steps[0].Change.Payload)
	}
}

func TestExecutorPersistedAuditRedactsSensitiveErrors(t *testing.T) {
	t.Parallel()
	app := pbtest.NewApp(t)
	audSvc := audit.NewService(app, nil)
	exec := reconcile.NewExecutor(audSvc)

	const (
		sentinelURLPass = "SENTINEL_EXEC_PASS_101"
		sentinelToken   = "SENTINEL_EXEC_TOK_102"
		sentinelPEM     = "SENTINEL_EXEC_PEM_103"
	)
	var trace []string
	if err := exec.Register(&fakeModule{
		name: "dns",
		log:  &trace,
		applyFn: func(context.Context, reconcile.Change) error {
			return errors.New("POST https://u:" + sentinelURLPass + "@api.example.com/dns?token=" + sentinelToken +
				" failed: -----BEGIN PRIVATE KEY-----\n" + sentinelPEM + "\n-----END PRIVATE KEY-----")
		},
	}); err != nil {
		t.Fatal(err)
	}

	plan := &reconcile.Plan{
		ID:     "plan-redact-1",
		Source: "test:redact",
		Changes: []reconcile.Change{
			{Module: "dns", Target: "example.com", Op: reconcile.OpUpdate, Reversible: true},
		},
	}
	if res, err := exec.Execute(context.Background(), "admin1", plan); err == nil {
		t.Fatal("expected execute failure")
	} else if res != nil {
		resJSON, _ := json.Marshal(res)
		resStr := string(resJSON)
		for _, s := range []string{sentinelURLPass, sentinelToken, sentinelPEM} {
			if strings.Contains(resStr, s) {
				t.Errorf("sentinel %q leaked in reconcile.Result diagnostics: %s", s, resStr)
			}
		}
	}

	page, err := audSvc.Query(context.Background(), audit.QueryFilter{Action: audit.ActionReconcileExecute})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("query audit: len=%d err=%v", len(page.Items), err)
	}
	raw, _ := json.Marshal(page.Items[0])
	stored := string(raw)
	for _, s := range []string{sentinelURLPass, sentinelToken, sentinelPEM} {
		if strings.Contains(stored, s) {
			t.Errorf("sentinel %q leaked in reconcile audit log: %s", s, stored)
		}
	}
}

func TestExecuteWithOptionsNoRollbackAndSkipRollbackWhen(t *testing.T) {
	t.Run("NoRollback_skips_revert_on_step_error", func(t *testing.T) {
		var trace []string
		exec := reconcile.NewExecutor(&memoryAudit{})
		_ = exec.Register(&fakeModule{name: "dns", log: &trace})
		_ = exec.Register(&fakeModule{
			name: "tunnel",
			log:  &trace,
			applyFn: func(context.Context, reconcile.Change) error {
				return errors.New("teardown timeout")
			},
		})

		plan := &reconcile.Plan{
			ID:     "plan-no-rb",
			Source: "exposure:teardown",
			Changes: []reconcile.Change{
				{Module: "dns", Target: "del-dns", Op: reconcile.OpDelete, Reversible: true},
				{Module: "tunnel", Target: "del-tunnel", Op: reconcile.OpDelete, Reversible: true},
			},
		}
		res, err := exec.ExecuteWithOptions(context.Background(), "admin1", plan, reconcile.ExecuteOptions{NoRollback: true})
		if err == nil {
			t.Fatal("expected error from step 2")
		}
		wantTrace := []string{"apply:dns:del-dns", "apply:tunnel:del-tunnel"}
		if !slices.Equal(trace, wantTrace) {
			t.Fatalf("NoRollback must not call RevertChange: trace=%v want=%v", trace, wantTrace)
		}
		if res.Steps[0].Status != reconcile.StatusApplied || res.Steps[1].Status != reconcile.StatusFailed {
			t.Fatalf("unexpected step statuses: %+v", res.Steps)
		}
	})

	t.Run("SkipRollbackWhen_distinguishes_shutdown_cancel_from_timeout_and_errors", func(t *testing.T) {
		var shutdownTrace []string
		exec1 := reconcile.NewExecutor(&memoryAudit{})
		lifeCtx, lifeCancel := context.WithCancel(context.Background())
		_ = exec1.Register(&fakeModule{name: "dns", log: &shutdownTrace})
		_ = exec1.Register(&fakeModule{
			name: "tunnel",
			log:  &shutdownTrace,
			applyFn: func(c context.Context, _ reconcile.Change) error {
				lifeCancel()
				return c.Err()
			},
		})
		plan := &reconcile.Plan{
			ID:     "plan-skip-when",
			Source: "exposure:delete",
			Changes: []reconcile.Change{
				{Module: "dns", Target: "del-dns", Op: reconcile.OpDelete, Reversible: true},
				{Module: "tunnel", Target: "del-tunnel", Op: reconcile.OpDelete, Reversible: true},
			},
		}
		_, err := exec1.ExecuteWithOptions(lifeCtx, "admin1", plan, reconcile.ExecuteOptions{
			SkipRollbackWhen: func() bool { return lifeCtx.Err() != nil },
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if !slices.Equal(shutdownTrace, []string{"apply:dns:del-dns", "apply:tunnel:del-tunnel"}) {
			t.Fatalf("SkipRollbackWhen=true must skip revert on shutdown cancel, trace=%v", shutdownTrace)
		}

		// 单纯子上下文超时（但外部 lifeCtx 未取消）时，SkipRollbackWhen 返回 false，仍执行逆序回滚。
		var timeoutTrace []string
		exec2 := reconcile.NewExecutor(&memoryAudit{})
		aliveLifeCtx := context.Background()
		stepCtx, stepCancel := context.WithTimeout(aliveLifeCtx, 10*time.Millisecond)
		defer stepCancel()
		_ = exec2.Register(&fakeModule{name: "dns", log: &timeoutTrace})
		_ = exec2.Register(&fakeModule{
			name: "tunnel",
			log:  &timeoutTrace,
			applyFn: func(c context.Context, _ reconcile.Change) error {
				<-c.Done()
				return c.Err()
			},
		})
		_, err = exec2.ExecuteWithOptions(stepCtx, "admin1", plan, reconcile.ExecuteOptions{
			SkipRollbackWhen: func() bool { return aliveLifeCtx.Err() != nil },
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		wantRollbackTrace := []string{"apply:dns:del-dns", "apply:tunnel:del-tunnel", "revert:tunnel:del-tunnel", "revert:dns:del-dns"}
		if !slices.Equal(timeoutTrace, wantRollbackTrace) {
			t.Fatalf("SkipRollbackWhen=false must still revert on pure timeout, trace=%v want=%v", timeoutTrace, wantRollbackTrace)
		}
	})
}
