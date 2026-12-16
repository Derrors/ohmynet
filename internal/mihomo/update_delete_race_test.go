package mihomo

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestUpdateInstanceLockedRereadSkipsNotifyAndGatewayCacheAfterConcurrentDelete(t *testing.T) {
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
	app.OnRecordAfterUpdateSuccess(migrations.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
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
