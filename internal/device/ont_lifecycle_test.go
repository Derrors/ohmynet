package device_test

// 光猫适配器多轮重启、告警去重、并发刷新与密钥生命周期测试。

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type ontLifecycleEnv struct {
	app      core.App
	secSvc   *secret.Service
	auditSvc *audit.Service
	logger   *slog.Logger
	mu       sync.Mutex
	now      time.Time
	stub     *stubONTAdapter
	notifier *recordingNotifier
}

func (e *ontLifecycleEnv) clock() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.now }
func (e *ontLifecycleEnv) advance(d time.Duration) {
	e.mu.Lock()
	e.now = e.now.Add(d)
	e.mu.Unlock()
}

// newSvc 模拟一次进程启动（同一数据目录、同一通知器，新的 Service 实例）。
func (e *ontLifecycleEnv) newSvc(t *testing.T) *device.Service {
	t.Helper()
	svc, err := device.NewService(device.ServiceConfig{
		App:      e.app,
		Audit:    e.auditSvc,
		Secrets:  e.secSvc,
		Notifier: e.notifier,
		Logger:   e.logger,
		Clock:    e.clock,
		ONTFactory: func(_, _, _, _, _ string) (adapter.ONTSnapshotReader, error) {
			return e.stub, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func newONTLifecycleEnv(t *testing.T) *ontLifecycleEnv {
	t.Helper()
	tmpDir := t.TempDir()
	app := pbtest.NewAppAt(t, tmpDir)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	auditSvc := audit.NewService(app, logger)
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: tmpDir, UseExplicitEnv: true, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	return &ontLifecycleEnv{
		app: app, secSvc: secSvc, auditSvc: auditSvc, logger: logger,
		now:      time.Date(2026, 12, 12, 16, 0, 0, 0, time.UTC),
		stub:     &stubONTAdapter{},
		notifier: &recordingNotifier{},
	}
}

func (e *ontLifecycleEnv) setupONT(t *testing.T, svc *device.Service) string {
	t.Helper()
	ctx := context.Background()
	d, err := svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{Name: "ONT", Kind: device.KindONT})
	if err != nil {
		t.Fatal(err)
	}
	pw := "pw"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin1", "192.0.2.1", d.ID, device.ONTAdapterConfigInput{
		Address: "192.168.1.1", Username: "admin", Password: &pw, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	return d.ID
}

func (e *ontLifecycleEnv) setSnap(rx float64) {
	e.stub.mu.Lock()
	e.stub.err = nil
	e.stub.snap = &adapter.ONTSnapshot{Optical: &adapter.OpticalStatus{PONStatus: "O5", PONRegistered: ptrBool(true), RxPowerDBm: ptrFloat(rx)}}
	e.stub.mu.Unlock()
}

func (e *ontLifecycleEnv) setErr(cat string) {
	e.stub.mu.Lock()
	e.stub.snap = nil
	e.stub.err = &adapter.AdapterError{Category: cat, Message: "x"}
	e.stub.mu.Unlock()
}

func countEvents(n *recordingNotifier, name string) int {
	c := 0
	for _, ev := range n.Events() {
		if ev.Event == name {
			c++
		}
	}
	return c
}

// 低光告警 → 一次读取失败（unreachable）→ 进程重启 → 仍然低光：不应再次告警。
func TestONTAlertNotDuplicatedAfterRestartFollowingReadError(t *testing.T) {
	t.Parallel()
	env := newONTLifecycleEnv(t)
	ctx := context.Background()
	svc1 := env.newSvc(t)
	id := env.setupONT(t, svc1)

	env.setSnap(-30)
	if _, _, err := svc1.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, false); err != nil {
		t.Fatal(err)
	}
	env.advance(6 * time.Minute)
	env.setErr(adapter.ErrCategoryUnreachable)
	_, _, _ = svc1.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, false)

	svc2 := env.newSvc(t) // 重启
	env.advance(6 * time.Minute)
	env.setSnap(-30)
	if _, _, err := svc2.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, false); err != nil {
		t.Fatal(err)
	}
	if n := countEvents(env.notifier, "ont_optical_alert"); n != 1 {
		t.Fatalf("expected exactly 1 optical alert across restart, got %d", n)
	}
}

// 对称情形：低光告警 → 读取失败 → 重启 → 恢复：应发一次恢复通知。
func TestONTRecoveryPreservedAfterRestartFollowingReadError(t *testing.T) {
	t.Parallel()
	env := newONTLifecycleEnv(t)
	ctx := context.Background()
	svc1 := env.newSvc(t)
	id := env.setupONT(t, svc1)

	env.setSnap(-30)
	_, _, _ = svc1.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, false)
	env.advance(6 * time.Minute)
	env.setErr(adapter.ErrCategoryUnreachable)
	_, _, _ = svc1.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, false)

	svc2 := env.newSvc(t)
	env.advance(6 * time.Minute)
	env.setSnap(-18)
	_, _, _ = svc2.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, false)
	if n := countEvents(env.notifier, "ont_optical_recovered"); n != 1 {
		t.Fatalf("expected 1 recovery notification after restart, got %d (alerts=%d)", n, countEvents(env.notifier, "ont_optical_alert"))
	}
}

// 成功读取但本次没有光模块数据时，不得将上一次光功率作为本次成功结果展示。
func TestONTStaleOpticalClearedOnNewSuccessWithoutOpticalData(t *testing.T) {
	t.Parallel()
	env := newONTLifecycleEnv(t)
	ctx := context.Background()
	svc := env.newSvc(t)
	id := env.setupONT(t, svc)

	env.setSnap(-20)
	_, _, _ = svc.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, false)
	env.advance(6 * time.Minute)
	env.stub.mu.Lock()
	env.stub.snap = &adapter.ONTSnapshot{WAN: &adapter.WANStatus{IPv4: "198.51.100.7"}}
	env.stub.mu.Unlock()
	st, cached, err := svc.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, false)
	if err != nil || cached {
		t.Fatalf("unexpected err=%v cached=%v", err, cached)
	}
	if st.RxPowerDBm != nil || st.PONRegistered != nil {
		t.Fatalf("stale optical data reported as fresh: last_success_at=%s rx=%v pon_registered=%v", st.LastSuccessAt, *st.RxPowerDBm, *st.PONRegistered)
	}
}

// 删除 ONT 设备后，其 kind=device 密钥应被清理。
func TestDeleteONTDeviceCleansUpDeviceSecret(t *testing.T) {
	t.Parallel()
	env := newONTLifecycleEnv(t)
	ctx := context.Background()
	svc := env.newSvc(t)
	id := env.setupONT(t, svc)

	if err := svc.Delete(ctx, "admin1", "192.0.2.1", id); err != nil {
		t.Fatal(err)
	}
	col, _ := env.app.FindCollectionByNameOrId(collections.CollectionSecrets)
	var recs []*core.Record
	_ = env.app.RecordQuery(col).All(&recs)
	for _, r := range recs {
		if r.GetString("kind") == secret.KindDevice {
			t.Fatalf("orphaned kind=device secret %q (%s) remains after deleting device %s", r.GetString("name"), r.Id, id)
		}
	}
}

// 并发手动刷新：同一窗口内只允许一次登录（读取）。
func TestONTConcurrentManualRefreshSingleRead(t *testing.T) {
	t.Parallel()
	env := newONTLifecycleEnv(t)
	ctx := context.Background()
	svc := env.newSvc(t)
	id := env.setupONT(t, svc)
	env.setSnap(-20)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = svc.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, true)
		}()
	}
	wg.Wait()
	if n := env.stub.calls.Load(); n != 1 {
		t.Fatalf("expected 1 ONT read for 8 concurrent refreshes, got %d", n)
	}
}

// auth_failed 暂停状态在重启后保持，自动轮询不再登录。
func TestONTAuthFailedPausePersistsAcrossRestart(t *testing.T) {
	t.Parallel()
	env := newONTLifecycleEnv(t)
	ctx := context.Background()
	svc1 := env.newSvc(t)
	id := env.setupONT(t, svc1)
	env.setErr(adapter.ErrCategoryAuthFailed)
	_, _, _ = svc1.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, false)
	svc2 := env.newSvc(t)
	env.advance(time.Hour)
	svc2.PollONTAdaptersOnce(ctx)
	if n := env.stub.calls.Load(); n != 1 {
		t.Fatalf("expected no further login after restart in auth_failed, got %d reads", n)
	}
	// 手动重试在 5 分钟内也应返回缓存
	svc3 := env.newSvc(t)
	_, _, _ = svc3.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, true) // 已过 1h，允许 1 次
	_, cached, _ := svc3.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, true)
	if !cached || env.stub.calls.Load() != 2 {
		t.Fatalf("manual retry within 5 min not cached: cached=%v reads=%d", cached, env.stub.calls.Load())
	}
}
