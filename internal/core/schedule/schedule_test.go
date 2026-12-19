package schedule

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunnerStartLoopWakePanicRecoveryAndStop(t *testing.T) {
	var runs atomic.Int32
	wake := make(chan struct{}, 1)
	var r Runner

	started := r.StartLoop(context.Background(), LoopOptions{
		Name:           "test-loop",
		Interval:       time.Hour,
		RunImmediately: true,
		Wake:           wake,
	}, func(_ context.Context) {
		n := runs.Add(1)
		if n == 1 {
			panic("simulated transient panic")
		}
	})
	if !started {
		t.Fatal("expected StartLoop to return true")
	}
	if r.StartLoop(context.Background(), LoopOptions{Name: "dup"}, func(context.Context) {}) {
		t.Fatal("expected duplicate StartLoop to return false")
	}

	// Wait for initial run (which panics and recovers)
	deadline := time.Now().Add(2 * time.Second)
	for runs.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if runs.Load() < 1 {
		t.Fatal("initial run did not execute")
	}

	// Trigger wake after panic recovery to prove loop stayed alive
	wake <- struct{}{}
	deadline = time.Now().Add(2 * time.Second)
	for runs.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if runs.Load() < 2 {
		t.Fatalf("expected wake run after panic recovery, got runs=%d", runs.Load())
	}

	r.Stop()
	r.Stop() // idempotent
	if r.Running() {
		t.Fatal("runner should not report running after Stop")
	}
}

func TestRunnerNaturalExitAllowsRestartAndCancelsChildCtx(t *testing.T) {
	var r Runner
	var childCtx context.Context
	ran1 := make(chan struct{})
	if !r.Start(context.Background(), "oneshot-1", nil, func(ctx context.Context) {
		childCtx = ctx
		close(ran1)
	}) {
		t.Fatal("expected first Start to return true")
	}
	<-ran1

	deadline := time.Now().Add(2 * time.Second)
	for r.Running() && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if r.Running() {
		t.Fatal("expected Running() to be false after task returns naturally")
	}
	if childCtx.Err() == nil {
		t.Fatal("expected child context cancel to be released after task returns naturally")
	}

	ran2 := make(chan struct{})
	if !r.Start(context.Background(), "oneshot-2", nil, func(_ context.Context) {
		close(ran2)
	}) {
		t.Fatal("expected second Start to return true after first task exited naturally")
	}
	select {
	case <-ran2:
	case <-time.After(2 * time.Second):
		t.Fatal("second task did not run")
	}
	r.Stop()
}

func TestRunnerConcurrentNaturalExitStopAndRestart(t *testing.T) {
	var r Runner
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			r.Start(context.Background(), "race-task", nil, func(ctx context.Context) {
				select {
				case <-ctx.Done():
				default:
				}
			})
			if r.Running() {
				time.Sleep(50 * time.Microsecond)
			}
		}
	}()

	for range 200 {
		r.Stop()
		time.Sleep(30 * time.Microsecond)
	}
	<-done
	r.Stop()
	if r.Running() {
		t.Fatal("runner should not report running after final Stop")
	}
}

func TestRunnerNaturalExitDuringStopStartPreservesNewRun(t *testing.T) {
	var r Runner

	aStarted := make(chan struct{})
	aCanceled := make(chan struct{})
	releaseA := make(chan struct{})

	if !r.Start(context.Background(), "task-a", nil, func(ctx context.Context) {
		close(aStarted)
		<-ctx.Done()
		close(aCanceled)
		<-releaseA
	}) {
		t.Fatal("expected Start(A) to return true")
	}
	<-aStarted

	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		r.Stop()
	}()

	select {
	case <-aCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Stop to cancel A")
	}

	bStarted := make(chan struct{})
	bCanceled := make(chan struct{})
	if !r.Start(context.Background(), "task-b", nil, func(ctx context.Context) {
		close(bStarted)
		<-ctx.Done()
		close(bCanceled)
	}) {
		t.Fatal("expected Start(B) during Stop(A) wait to return true")
	}
	select {
	case <-bStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for B to start")
	}

	// 放行 A，使其 defer 在 B 正在运行时执行；若缺少 r.done == done 守卫，A 会误清 B 的 r.cancel/r.done。
	close(releaseA)
	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Stop(A) to finish")
	}

	if !r.Running() {
		t.Fatal("Running()=false while B is alive")
	}
	if r.Start(context.Background(), "task-c", nil, func(context.Context) {}) {
		t.Fatal("expected Start(C) to return false while B is alive")
	}

	r.Stop()
	select {
	case <-bCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected Stop to cancel B")
	}
	if r.Running() {
		t.Fatal("expected Running() to be false after stopping B")
	}
}

func TestRunnerNaturalExitCancelsChildCtxBeforeRunningClears(t *testing.T) {
	var r Runner
	for i := range 200 {
		var childCtx context.Context
		ran := make(chan struct{})
		if !r.Start(context.Background(), "oneshot-order", nil, func(ctx context.Context) {
			childCtx = ctx
			close(ran)
		}) {
			t.Fatalf("iter %d: expected Start to return true", i)
		}
		<-ran
		deadline := time.Now().Add(2 * time.Second)
		for r.Running() && time.Now().Before(deadline) {
			time.Sleep(50 * time.Microsecond)
		}
		if r.Running() {
			t.Fatalf("iter %d: expected Running()=false after natural exit", i)
		}
		if childCtx.Err() == nil {
			t.Fatalf("iter %d: observed Running()=false before childCtx was canceled", i)
		}
	}
}
