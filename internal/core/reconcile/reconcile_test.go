package reconcile_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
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

func (f *fakeModule) Name() string                                          { return f.name }
func (f *fakeModule) Plan(context.Context, any) (*reconcile.Plan, error)    { return &reconcile.Plan{}, nil }
func (f *fakeModule) Observe(context.Context) (any, error)                  { return nil, nil }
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

func TestExecutorRejectsUnregisteredModuleBeforeAnyStep(t *testing.T) {
	var trace []string
	aud := &memoryAudit{}
	exec := reconcile.NewExecutor(aud)
	_ = exec.Register(&fakeModule{name: "dns", log: &trace})

	plan := &reconcile.Plan{
		ID:     "plan-unreg",
		Source: "exposure:bad",
		Changes: []reconcile.Change{
			{Module: "dns", Target: "step-1", Op: reconcile.OpCreate, Reversible: true},
			{Module: "unknown_mod", Target: "step-2", Op: reconcile.OpCreate, Reversible: true},
		},
	}

	res, err := exec.Execute(context.Background(), "admin1", plan)
	if !errors.Is(err, reconcile.ErrModuleNotRegistered) {
		t.Fatalf("expected ErrModuleNotRegistered, got: %v", err)
	}
	if res.Success || len(trace) != 0 {
		t.Fatalf("no steps should execute when validation fails: trace=%v", trace)
	}
	if len(aud.events) != 1 || aud.events[0].Result != audit.ResultError {
		t.Fatalf("expected error audit event, got: %+v", aud.events)
	}
}

func TestExecutorRollbackReverseOrderOnMidFailure(t *testing.T) {
	var trace []string
	aud := &memoryAudit{}
	exec := reconcile.NewExecutor(aud)

	_ = exec.Register(&fakeModule{name: "dns", log: &trace})
	_ = exec.Register(&fakeModule{name: "frp", log: &trace})
	_ = exec.Register(&fakeModule{
		name: "mihomo",
		log:  &trace,
		applyFn: func(context.Context, reconcile.Change) error {
			return errors.New("mihomo reload failed")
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

	wantTrace := []string{
		"apply:dns:t1",
		"apply:frp:t2",
		"apply:mihomo:t3",
		"revert:frp:t2",
		"revert:dns:t1",
	}
	if !slices.Equal(trace, wantTrace) {
		t.Fatalf("trace = %v, want %v", trace, wantTrace)
	}

	wantStatuses := []reconcile.StepStatus{
		reconcile.StatusReverted,
		reconcile.StatusReverted,
		reconcile.StatusFailed,
		reconcile.StatusSkipped,
	}
	for i, want := range wantStatuses {
		if res.Steps[i].Status != want {
			t.Fatalf("step %d status = %s, want %s", i, res.Steps[i].Status, want)
		}
	}
	if len(res.ManualActions) != 0 {
		t.Fatalf("expected no manual actions, got %+v", res.ManualActions)
	}
}

func TestExecutorRollbackFailureRecordedAndContinues(t *testing.T) {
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

	// frp 回滚失败后，仍需继续回滚更早成功的 dns 步骤。
	wantTrace := []string{
		"apply:dns:t1",
		"apply:frp:t2",
		"apply:mihomo:t3",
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
	if len(res.ManualActions) != 1 || res.ManualActions[0].Change.Target != "t2" {
		t.Fatalf("expected 1 manual action for t2, got %+v", res.ManualActions)
	}
}

func TestExecutorIrreversibleStepsReportedAsManualActions(t *testing.T) {
	var trace []string
	exec := reconcile.NewExecutor(&memoryAudit{})

	_ = exec.Register(&fakeModule{name: "dns", log: &trace})
	_ = exec.Register(&fakeModule{name: "acme", log: &trace})
	_ = exec.Register(&fakeModule{
		name: "ingress",
		log:  &trace,
		applyFn: func(context.Context, reconcile.Change) error {
			return errors.New("port already in use")
		},
	})

	plan := &reconcile.Plan{
		ID:     "plan-4",
		Source: "exposure:nas-web",
		Changes: []reconcile.Change{
			{Module: "dns", Target: "dns-record", Op: reconcile.OpCreate, Reversible: true},
			{Module: "acme", Target: "cert-issue", Op: reconcile.OpCreate, Reversible: false},
			{Module: "ingress", Target: "bind-route", Op: reconcile.OpCreate, Reversible: true},
		},
	}

	res, err := exec.Execute(context.Background(), "admin1", plan)
	if err == nil || res.Success {
		t.Fatalf("expected failure")
	}

	// acme 不可回滚，不应调用 RevertChange，而应出现在 ManualActions；dns 仍正常回滚。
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
	if len(res.ManualActions) != 1 || res.ManualActions[0].Change.Target != "cert-issue" {
		t.Fatalf("expected cert-issue in ManualActions, got %+v", res.ManualActions)
	}
}

func TestExecutorContextCancelTriggersRollbackWithUncanceledContext(t *testing.T) {
	var trace []string
	aud := &memoryAudit{}
	exec := reconcile.NewExecutor(aud, reconcile.WithRollbackTimeout(5*time.Second))

	ctx, cancel := context.WithCancel(context.Background())

	modA := &fakeModule{name: "dns", log: &trace}
	modB := &fakeModule{
		name: "frp",
		log:  &trace,
		applyFn: func(context.Context, reconcile.Change) error {
			// 第 2 步完成时触发调用方上下文取消。
			cancel()
			return nil
		},
	}
	modC := &fakeModule{name: "mihomo", log: &trace}

	_ = exec.Register(modA)
	_ = exec.Register(modB)
	_ = exec.Register(modC)

	plan := &reconcile.Plan{
		ID:     "plan-5",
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

	// 第 3 步不得执行，已成功的第 2、1 步必须按逆序回滚。
	wantTrace := []string{
		"apply:dns:step1",
		"apply:frp:step2",
		"revert:frp:step2",
		"revert:dns:step1",
	}
	if !slices.Equal(trace, wantTrace) {
		t.Fatalf("trace = %v, want %v", trace, wantTrace)
	}

	// 验证回滚阶段传入的是 WithoutCancel 上下文（ctx.Err() == nil），未因原 ctx 取消而立即失败。
	if len(modA.revertCtx) != 1 || modA.revertCtx[0] != nil {
		t.Fatalf("expected uncanceled rollback context for modA, got %v", modA.revertCtx)
	}
	if len(modB.revertCtx) != 1 || modB.revertCtx[0] != nil {
		t.Fatalf("expected uncanceled rollback context for modB, got %v", modB.revertCtx)
	}
	if res.Steps[0].Status != reconcile.StatusReverted ||
		res.Steps[1].Status != reconcile.StatusReverted ||
		res.Steps[2].Status != reconcile.StatusSkipped {
		t.Fatalf("unexpected step statuses: %+v", res.Steps)
	}
	if len(aud.events) != 1 || aud.events[0].Result != audit.ResultError {
		t.Fatalf("expected error audit recorded after cancel, got: %+v", aud.events)
	}
}
