package netdiag

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/netdiag/linkprobe"
	"github.com/Derrors/ohmynet/internal/netx"
)

type blockingLinkProber struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (p *blockingLinkProber) ICMPCapability() netx.ICMPCapability {
	return netx.ICMPCapability{Available: false, Reason: "disabled in test"}
}

func (p *blockingLinkProber) Probe(ctx context.Context, req linkprobe.ProbeRequest) linkprobe.ProbeResult {
	p.once.Do(func() { close(p.started) })
	select {
	case <-p.release:
	case <-ctx.Done():
	}
	return linkprobe.ProbeResult{
		TargetID:  req.Target.ID,
		Path:      req.Path,
		At:        time.Now().UTC(),
		OK:        true,
		TotalMs:   15,
		ConnectMs: 10,
	}
}

func TestDeleteLinkTargetDuringInflightProbeLeavesNoOrphanSamplesOrResurrectedState(t *testing.T) {
	ctx := context.Background()
	prober := &blockingLinkProber{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	svc, app := newInternalNetdiagTestService(t, prober, nil)

	cfg := DefaultSettings()
	cfg.Link = &LinkSettings{
		Enabled:      true,
		WindowRounds: 5,
	}
	if _, _, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", cfg); err != nil {
		t.Fatalf("enable link probe: %v", err)
	}

	target, err := svc.CreateLinkTarget(ctx, "admin", "127.0.0.1", linkprobe.TargetSpec{
		Name:        "inflight-delete-test",
		Kind:        linkprobe.KindTCP,
		Address:     "probe-delete.example.com:443",
		Region:      linkprobe.RegionIntl,
		Paths:       []string{linkprobe.PathDirect},
		Enabled:     true,
		IntervalSec: 60,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_, _ = svc.RunLinkProbes(ctx, "admin", "127.0.0.1", LinkRunRequest{TargetIDs: []string{target.ID}})
	}()

	select {
	case <-prober.started:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight probe did not start")
	}

	// 在探测进行中删除目标
	if err := svc.DeleteLinkTarget(ctx, "admin", "127.0.0.1", target.ID); err != nil {
		t.Fatalf("DeleteLinkTarget failed: %v", err)
	}

	// 放行在途探测完成
	close(prober.release)
	select {
	case <-runDone:
	case <-time.After(2 * time.Second):
		t.Fatal("RunLinkProbes did not finish")
	}

	// 1. 不得写入孤儿样本
	var sampleCount int
	if err := app.DB().NewQuery("SELECT COUNT(*) FROM link_probe_samples WHERE target = {:id}").
		Bind(map[string]any{"id": target.ID}).Row(&sampleCount); err != nil {
		t.Fatalf("count samples: %v", err)
	}
	if sampleCount != 0 {
		t.Fatalf("expected 0 orphan samples for deleted target, got %d", sampleCount)
	}

	// 2. 不得在持久化去抖状态中复活已删除目标
	svc.linkMu.Lock()
	st := svc.loadLinkPersistedStateLocked()
	svc.linkMu.Unlock()
	if _, exists := st.Paths[linkStateKey(target.ID, linkprobe.PathDirect)]; exists {
		t.Fatalf("deleted target debounce state resurrected in persisted state")
	}

	// 3. 当样本删除失败时，DeleteLinkTarget 不得静默忽略错误，且事务回滚保留原目标记录
	target2, err := svc.CreateLinkTarget(ctx, "admin", "127.0.0.1", linkprobe.TargetSpec{
		Name:        "delete-err-test",
		Kind:        linkprobe.KindTCP,
		Address:     "delete-err.example.com:443",
		Region:      linkprobe.RegionIntl,
		Paths:       []string{linkprobe.PathDirect},
		Enabled:     true,
		IntervalSec: 60,
	})
	if err != nil {
		t.Fatalf("create target2: %v", err)
	}
	if err := svc.InsertLinkSample(linkprobe.ProbeResult{
		TargetID: target2.ID,
		Path:     linkprobe.PathDirect,
		At:       time.Now().UTC(),
		OK:       true,
		TotalMs:  10,
	}); err != nil {
		t.Fatalf("insert sample: %v", err)
	}
	if _, err := app.DB().NewQuery(`CREATE TRIGGER block_link_sample_del BEFORE DELETE ON link_probe_samples BEGIN SELECT RAISE(ABORT, 'injected sample delete failure'); END`).Execute(); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	if err := svc.DeleteLinkTarget(ctx, "admin", "127.0.0.1", target2.ID); err == nil {
		t.Fatal("expected DeleteLinkTarget to return error when sample deletion fails")
	}
	// 事务回滚后目标记录仍应存在
	if _, err := svc.GetLinkTarget(ctx, target2.ID); err != nil {
		t.Fatalf("expected target2 preserved after rolled-back delete, got err=%v", err)
	}
}

func TestDeleteLinkTargetRequiresLinkEvalMuInBothCriticalWindows(t *testing.T) {
	ctx := context.Background()

	t.Run("window1_delete_between_existence_check_and_sample_insert", func(t *testing.T) {
		svc, app := newInternalNetdiagTestService(t, nil, nil)
		target, err := svc.CreateLinkTarget(ctx, "admin", "127.0.0.1", linkprobe.TargetSpec{
			Name:        "window1-target",
			Kind:        linkprobe.KindTCP,
			Address:     "window1.example.com:443",
			Region:      linkprobe.RegionIntl,
			Paths:       []string{linkprobe.PathDirect},
			Enabled:     true,
			IntervalSec: 60,
		})
		if err != nil {
			t.Fatalf("create target: %v", err)
		}

		deleteDone := make(chan error, 1)
		var deleteSlippedIntoWindow atomic.Bool
		var hookOnce sync.Once
		svc.afterSampleExistsCheckHook = func(targetID string) {
			if targetID != target.ID {
				return
			}
			hookOnce.Do(func() {
				go func() {
					deleteDone <- svc.DeleteLinkTarget(ctx, "admin", "127.0.0.1", target.ID)
				}()
				// 若 DeleteLinkTarget 未持 linkEvalMu，将在此窗口内完成删除，随后本协程写入孤儿样本。
				select {
				case err := <-deleteDone:
					deleteSlippedIntoWindow.Store(true)
					deleteDone <- err
				case <-time.After(80 * time.Millisecond):
				}
			})
		}

		if _, err := svc.insertLinkSampleIfTargetExists(linkprobe.ProbeResult{
			TargetID:  target.ID,
			Path:      linkprobe.PathDirect,
			At:        time.Now().UTC(),
			OK:        true,
			TotalMs:   12,
			ConnectMs: 8,
		}); err != nil {
			t.Fatalf("insertLinkSampleIfTargetExists: %v", err)
		}

		select {
		case delErr := <-deleteDone:
			if delErr != nil {
				t.Fatalf("DeleteLinkTarget failed: %v", delErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("DeleteLinkTarget did not complete")
		}

		if deleteSlippedIntoWindow.Load() {
			t.Error("DeleteLinkTarget bypassed linkEvalMu during existence-check -> sample-insert window")
		}
		var sampleCount int
		if err := app.DB().NewQuery("SELECT COUNT(*) FROM link_probe_samples WHERE target = {:id}").
			Bind(map[string]any{"id": target.ID}).Row(&sampleCount); err != nil {
			t.Fatalf("count samples: %v", err)
		}
		if sampleCount != 0 {
			t.Fatalf("expected 0 orphan samples for deleted target, got %d", sampleCount)
		}
	})

	t.Run("window2_delete_between_eval_target_fetch_and_debounce_write", func(t *testing.T) {
		svc, _ := newInternalNetdiagTestService(t, nil, nil)
		cfg := DefaultSettings()
		cfg.Link = &LinkSettings{
			Enabled:      true,
			WindowRounds: 5,
		}
		if _, _, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", cfg); err != nil {
			t.Fatalf("enable link probe: %v", err)
		}

		target, err := svc.CreateLinkTarget(ctx, "admin", "127.0.0.1", linkprobe.TargetSpec{
			Name:        "window2-target",
			Kind:        linkprobe.KindTCP,
			Address:     "window2.example.com:443",
			Region:      linkprobe.RegionIntl,
			Paths:       []string{linkprobe.PathDirect},
			Enabled:     true,
			IntervalSec: 60,
		})
		if err != nil {
			t.Fatalf("create target: %v", err)
		}
		if err := svc.InsertLinkSample(linkprobe.ProbeResult{
			TargetID:  target.ID,
			Path:      linkprobe.PathDirect,
			At:        time.Now().UTC(),
			OK:        true,
			TotalMs:   12,
			ConnectMs: 8,
		}); err != nil {
			t.Fatalf("insert sample: %v", err)
		}

		deleteDone := make(chan error, 1)
		var deleteSlippedIntoWindow atomic.Bool
		var hookOnce sync.Once
		svc.afterEvalListTargetsHook = func() {
			hookOnce.Do(func() {
				go func() {
					deleteDone <- svc.DeleteLinkTarget(ctx, "admin", "127.0.0.1", target.ID)
				}()
				// 若 DeleteLinkTarget 未持 linkEvalMu，将在此窗口内删除目标并清空去抖状态，随后 evaluate 写回并令其复活。
				select {
				case err := <-deleteDone:
					deleteSlippedIntoWindow.Store(true)
					deleteDone <- err
				case <-time.After(80 * time.Millisecond):
				}
			})
		}

		key := linkStateKey(target.ID, linkprobe.PathDirect)
		svc.evaluateAndNotifyAfterProbe(ctx, map[string]bool{key: true})

		select {
		case delErr := <-deleteDone:
			if delErr != nil {
				t.Fatalf("DeleteLinkTarget failed: %v", delErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("DeleteLinkTarget did not complete")
		}

		if deleteSlippedIntoWindow.Load() {
			t.Error("DeleteLinkTarget bypassed linkEvalMu during evaluate target-fetch -> debounce-write window")
		}
		svc.linkMu.Lock()
		st := svc.loadLinkPersistedStateLocked()
		svc.linkMu.Unlock()
		if _, exists := st.Paths[key]; exists {
			t.Fatalf("deleted target debounce state resurrected in persisted state: %+v", st.Paths[key])
		}
	})
}

func TestConcurrentCreateLinkTargetRespectsMaxCapAndDedup(t *testing.T) {
	ctx := context.Background()
	svc, _ := newInternalNetdiagTestService(t, nil, nil)

	const workers = 30
	var (
		wg      sync.WaitGroup
		created atomic.Int32
		limitN  atomic.Int32
	)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := svc.CreateLinkTarget(ctx, "admin", "127.0.0.1", linkprobe.TargetSpec{
				Name:        fmt.Sprintf("concurrent-%02d", idx),
				Kind:        linkprobe.KindTCP,
				Address:     fmt.Sprintf("target-%02d.example.com:443", idx),
				Region:      linkprobe.RegionIntl,
				Paths:       []string{linkprobe.PathDirect},
				Enabled:     true,
				IntervalSec: 60,
			})
			if err == nil {
				created.Add(1)
			} else if errors.Is(err, ErrLinkTargetLimit) {
				limitN.Add(1)
			} else {
				t.Errorf("unexpected create error for worker %d: %v", idx, err)
			}
		}()
	}
	close(start)
	wg.Wait()

	list, err := svc.ListLinkTargets(ctx)
	if err != nil {
		t.Fatalf("ListLinkTargets: %v", err)
	}
	if len(list) > MaxLinkProbeTargets {
		t.Fatalf("concurrent CreateLinkTarget exceeded cap: got %d targets, max %d", len(list), MaxLinkProbeTargets)
	}
	if len(list) != MaxLinkProbeTargets || created.Load() != MaxLinkProbeTargets {
		t.Fatalf("expected exactly %d targets created, got list=%d created=%d limitErr=%d", MaxLinkProbeTargets, len(list), created.Load(), limitN.Load())
	}
}
