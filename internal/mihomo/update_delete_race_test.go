package mihomo

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestUpdateInstanceLockedRereadSkipsNotifyAndGatewayCacheAfterConcurrentDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app := pbtest.NewApp(t)

	svc, err := NewService(ServiceConfig{App: app})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Stop()

	inst, err := svc.CreateInstance(ctx, "admin", "127.0.0.1", InstanceInput{
		Name:          "race-inst",
		ControllerURL: "http://127.0.0.1:19090",
	})
	if err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}

	// 预先在网关缓存中写入条目，验证删除清理后不会因迟到的 UpdateInstance 通知被重新写入。
	cacheKey := svc.gwCache.key(inst.ID, "proxies")
	svc.gwCache.mu.Lock()
	svc.gwCache.entries[cacheKey] = gatewayCacheEntry{
		payload:   []byte(`{"proxies":{}}`),
		expiresAt: time.Now().Add(time.Minute),
	}
	svc.gwCache.mu.Unlock()

	var (
		changedAfterDelete atomic.Int32
		deletedFlag        atomic.Bool
	)
	svc.RegisterHooks(InstanceHooks{
		OnInstanceChanged: func(dto InstanceDTO) {
			if dto.ID != inst.ID {
				return
			}
			if deletedFlag.Load() {
				changedAfterDelete.Add(1)
				// 模拟下游收到迟到 OnInstanceChanged 后重新触发网关缓存写入的副作用。
				svc.gwCache.mu.Lock()
				svc.gwCache.entries[cacheKey] = gatewayCacheEntry{
					payload:   []byte(`{"stale":true}`),
					expiresAt: time.Now().Add(time.Minute),
				}
				svc.gwCache.mu.Unlock()
			}
		},
	})

	updateSavedCh := make(chan struct{})
	deleteDoneCh := make(chan struct{})
	var hookOnce sync.Once
	app.OnRecordAfterUpdateSuccess(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil && e.Record.Id == inst.ID {
			hookOnce.Do(func() {
				close(updateSavedCh)
				<-deleteDoneCh
			})
		}
		return e.Next()
	})

	newName := "race-inst-renamed"
	updateErrCh := make(chan error, 1)
	go func() {
		_, uErr := svc.UpdateInstance(ctx, "admin", "127.0.0.1", inst.ID, InstanceInput{
			Name:          newName,
			ControllerURL: "http://127.0.0.1:19090",
		})
		updateErrCh <- uErr
	}()

	// 确定性等待 UpdateInstance 完成 DB 写入但尚未进入锁内重读与通知阶段。
	select {
	case <-updateSavedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for UpdateInstance OnRecordAfterUpdateSuccess hook")
	}

	// 在 UpdateInstance 暂停期间并发执行 DeleteInstance，删除实例记录并清空网关缓存。
	if err := svc.DeleteInstance(ctx, "admin", "127.0.0.1", inst.ID, true); err != nil {
		close(deleteDoneCh)
		t.Fatalf("DeleteInstance: %v", err)
	}
	deletedFlag.Store(true)

	// 放行 UpdateInstance 继续执行：锁内重读应发现记录已不存在，跳过 OnInstanceChanged 与缓存写入。
	close(deleteDoneCh)

	select {
	case uErr := <-updateErrCh:
		if uErr != nil {
			t.Fatalf("UpdateInstance returned unexpected error: %v", uErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for UpdateInstance to finish")
	}

	if got := changedAfterDelete.Load(); got != 0 {
		t.Fatalf("expected 0 OnInstanceChanged notifications after concurrent DeleteInstance, got %d", got)
	}

	svc.gwCache.mu.Lock()
	_, cachePresent := svc.gwCache.entries[cacheKey]
	svc.gwCache.mu.Unlock()
	if cachePresent {
		t.Fatal("expected gateway cache entry for deleted instance to stay absent after UpdateInstance returned")
	}
}

func TestPerInstanceNotifyLockDoesNotBlockOtherInstances(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app := pbtest.NewApp(t)

	svc, err := NewService(ServiceConfig{App: app})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Stop()

	instA, err := svc.CreateInstance(ctx, "admin", "127.0.0.1", InstanceInput{
		Name:          "inst-a",
		ControllerURL: "http://127.0.0.1:19091",
	})
	if err != nil {
		t.Fatal(err)
	}
	instB, err := svc.CreateInstance(ctx, "admin", "127.0.0.1", InstanceInput{
		Name:          "inst-b",
		ControllerURL: "http://127.0.0.1:19092",
	})
	if err != nil {
		t.Fatal(err)
	}

	inDeleteA := make(chan struct{})
	releaseDeleteA := make(chan struct{})
	var changedB atomic.Int32
	svc.RegisterHooks(InstanceHooks{
		OnAfterDelete: func(_ context.Context, id string, _ bool) error {
			if id == instA.ID {
				close(inDeleteA)
				<-releaseDeleteA
			}
			return nil
		},
		OnInstanceChanged: func(dto InstanceDTO) {
			if dto.ID == instB.ID {
				changedB.Add(1)
			}
		},
	})

	delAErrCh := make(chan error, 1)
	go func() {
		delAErrCh <- svc.DeleteInstance(ctx, "admin", "127.0.0.1", instA.ID, false)
	}()

	select {
	case <-inDeleteA:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for instA OnAfterDelete to enter")
	}

	// instA 正在慢清理中持有自己的实例锁，instB 的更新通知不得被阻塞。
	updateBDone := make(chan error, 1)
	go func() {
		_, uErr := svc.UpdateInstance(ctx, "admin", "127.0.0.1", instB.ID, InstanceInput{
			Name:          "inst-b-updated",
			ControllerURL: "http://127.0.0.1:19092",
		})
		updateBDone <- uErr
	}()

	select {
	case uErr := <-updateBDone:
		if uErr != nil {
			close(releaseDeleteA)
			t.Fatalf("UpdateInstance(instB) failed while instA delete was blocked: %v", uErr)
		}
	case <-time.After(2 * time.Second):
		close(releaseDeleteA)
		t.Fatal("UpdateInstance(instB) was blocked by slow DeleteInstance(instA); notify lock must be per-instance")
	}

	if changedB.Load() != 1 {
		close(releaseDeleteA)
		t.Fatalf("expected instB OnInstanceChanged called once, got %d", changedB.Load())
	}

	close(releaseDeleteA)
	if err := <-delAErrCh; err != nil {
		t.Fatalf("DeleteInstance(instA) failed: %v", err)
	}
}

func TestSameInstanceNotifyLockSerializesUpdateAndDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app := pbtest.NewApp(t)

	svc, err := NewService(ServiceConfig{App: app})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Stop()

	inst, err := svc.CreateInstance(ctx, "admin", "127.0.0.1", InstanceInput{
		Name:          "same-inst-lock",
		ControllerURL: "http://127.0.0.1:19093",
	})
	if err != nil {
		t.Fatal(err)
	}

	updateEntered := make(chan struct{})
	releaseUpdate := make(chan struct{})
	deleteEntered := make(chan struct{})
	dbDeleted := make(chan struct{})
	var (
		updateOnce     sync.Once
		deleteOnce     sync.Once
		dbDelOnce      sync.Once
		updateFinished atomic.Bool
		earlyDelete    atomic.Bool
	)

	svc.RegisterHooks(InstanceHooks{
		OnInstanceChanged: func(dto InstanceDTO) {
			if dto.ID != inst.ID {
				return
			}
			updateOnce.Do(func() {
				close(updateEntered)
				<-releaseUpdate
				updateFinished.Store(true)
			})
		},
		OnAfterDelete: func(_ context.Context, id string, _ bool) error {
			if id != inst.ID {
				return nil
			}
			if !updateFinished.Load() {
				earlyDelete.Store(true)
			}
			deleteOnce.Do(func() { close(deleteEntered) })
			return nil
		},
	})

	app.OnRecordAfterDeleteSuccess(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
		if e.Record != nil && e.Record.Id == inst.ID {
			dbDelOnce.Do(func() { close(dbDeleted) })
		}
		return e.Next()
	})

	updateErrCh := make(chan error, 1)
	go func() {
		_, uErr := svc.UpdateInstance(ctx, "admin", "127.0.0.1", inst.ID, InstanceInput{
			Name:          "same-inst-lock-updated",
			ControllerURL: "http://127.0.0.1:19093",
		})
		updateErrCh <- uErr
	}()

	// 1. 确定性等待 UpdateInstance 持锁进入 OnInstanceChanged 回调。
	select {
	case <-updateEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for UpdateInstance to enter OnInstanceChanged")
	}

	// 2. 启动同一实例的 DeleteInstance，并确定性等待其完成 app.Delete、推进到获取实例通知锁。
	deleteErrCh := make(chan error, 1)
	go func() {
		deleteErrCh <- svc.DeleteInstance(ctx, "admin", "127.0.0.1", inst.ID, false)
	}()

	select {
	case <-dbDeleted:
	case <-time.After(3 * time.Second):
		close(releaseUpdate)
		t.Fatal("timed out waiting for DeleteInstance to delete DB record")
	}

	// 3. 确定性等待 DeleteInstance 进入 lockInstanceNotify 队列（refs >= 2）；
	//    若通知锁失效（空操作），DeleteInstance 会立即冲入 OnAfterDelete 或提前返回。
	queued := false
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) {
		select {
		case <-deleteEntered:
			close(releaseUpdate)
			t.Fatal("OnAfterDelete entered before UpdateInstance released same-instance notify lock")
		case dErr := <-deleteErrCh:
			close(releaseUpdate)
			t.Fatalf("DeleteInstance finished (%v) while UpdateInstance still held notify lock", dErr)
		default:
		}
		svc.notifyLocksMu.Lock()
		entry := svc.notifyLocks[inst.ID]
		queued = entry != nil && entry.refs >= 2
		svc.notifyLocksMu.Unlock()
		if queued {
			break
		}
		runtime.Gosched()
	}
	if !queued {
		close(releaseUpdate)
		t.Fatal("timed out waiting for DeleteInstance to queue on same-instance notify lock (refs < 2)")
	}

	// 4. 在 UpdateInstance 尚未释放锁前多次让出调度，验证 DeleteInstance 绝不进入 OnAfterDelete。
	for i := 0; i < 64; i++ {
		runtime.Gosched()
		select {
		case <-deleteEntered:
			close(releaseUpdate)
			t.Fatal("OnAfterDelete violated same-instance mutual exclusion while UpdateInstance held lock")
		default:
		}
	}

	// 5. 放行 UpdateInstance 后，DeleteInstance 方可进入 OnAfterDelete，且必须观测到 Update 已完成。
	close(releaseUpdate)

	select {
	case uErr := <-updateErrCh:
		if uErr != nil {
			t.Fatalf("UpdateInstance failed: %v", uErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for UpdateInstance to complete")
	}
	select {
	case dErr := <-deleteErrCh:
		if dErr != nil {
			t.Fatalf("DeleteInstance failed: %v", dErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for DeleteInstance to complete")
	}
	select {
	case <-deleteEntered:
	default:
		t.Fatal("expected OnAfterDelete to run after UpdateInstance released notify lock")
	}
	if earlyDelete.Load() {
		t.Fatal("OnAfterDelete observed UpdateInstance still in progress")
	}

	svc.notifyLocksMu.Lock()
	remaining := len(svc.notifyLocks)
	svc.notifyLocksMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected notifyLocks map empty after Update and Delete completed, got %d", remaining)
	}
}

func TestInstanceNotifyLockRefCountStressUnderRace(t *testing.T) {
	t.Parallel()
	svc := &Service{
		notifyLocks: make(map[string]*instanceNotifyLock),
	}

	const (
		workers = 32
		iters   = 400
		instID  = "stress-inst-1"
	)

	// 在互斥锁保护下读写非原子计数器：若出现无条件删除表项或 refs 竞态导致不同协程持不同锁实例，
	// 竞态检测器会立即报警，且最终计数也会偏离预期值。
	var (
		sharedCounter int
		activeInside  atomic.Int32
		overlapFound  atomic.Bool
		wg            sync.WaitGroup
	)
	start := make(chan struct{})
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < iters; i++ {
				unlock := svc.lockInstanceNotify(instID)
				if activeInside.Add(1) != 1 {
					overlapFound.Store(true)
				}
				v := sharedCounter
				if i%7 == 0 {
					runtime.Gosched()
				}
				sharedCounter = v + 1
				activeInside.Add(-1)
				unlock()
			}
		}()
	}
	close(start)
	wg.Wait()

	if overlapFound.Load() {
		t.Fatal("detected overlapping critical sections for the same instance ID")
	}
	if sharedCounter != workers*iters {
		t.Fatalf("sharedCounter = %d, want %d", sharedCounter, workers*iters)
	}
	svc.notifyLocksMu.Lock()
	remaining := len(svc.notifyLocks)
	svc.notifyLocksMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected notifyLocks map empty after stress run, got %d leaked entries", remaining)
	}
}
