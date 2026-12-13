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
