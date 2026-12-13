package device_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/zteont"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestNotifySecretChangedUnpausesAffectedONTAndPreservesMinInterval 验证 Wave 2 新增的 NotifySecretChanged 钩子：
//  1. 无关密钥变更不影响其他 ONT 设备的 auth_failed 暂停状态；
//  2. 被引用密钥更新后，NotifySecretChanged 解除 AutoPollPaused 并恢复为 idle，同时保留 LastReadAt（遵守 D8 5 分钟保护）；
//  3. 超过 5 分钟冷却后自动轮询使用新凭据恢复为 ok。
func TestNotifySecretChangedUnpausesAffectedONTAndPreservesMinInterval(t *testing.T) {
	tmpDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: tmpDir})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	logger := slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelError}))
	auditSvc := audit.NewService(app, logger)
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: tmpDir, UseExplicitEnv: true, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}

	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var (
		pwMu         sync.Mutex
		lastPassword string
	)
	stub := &stubONTAdapter{
		err: &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "bad credentials"},
	}

	svc, err := device.NewService(device.ServiceConfig{
		App:     app,
		Audit:   auditSvc,
		Secrets: secSvc,
		Logger:  logger,
		Clock:   nowFn,
		ONTFactory: func(_, _, _, password, _ string) (adapter.ONTSnapshotReader, error) {
			pwMu.Lock()
			lastPassword = password
			pwMu.Unlock()
			return stub, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	dev, err := svc.Create(ctx, "admin", "127.0.0.1", device.CreateInput{
		Name: "Test ONT",
		Kind: device.KindONT,
	})
	if err != nil {
		t.Fatal(err)
	}

	initialPass := "TEST_ONT_PASS_OLD"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", dev.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "useradmin",
		Password:        &initialPass,
		PollIntervalSec: device.MinONTPollIntervalSec,
		Enabled:         true,
	}); err != nil {
		t.Fatal(err)
	}

	// 读取持久化后的 password_secret_id
	rec, err := app.FindRecordById(migrations.CollectionDevices, dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	var rawCfg struct {
		PasswordSecretID string `json:"password_secret_id"`
	}
	if err := json.Unmarshal([]byte(rec.GetString("adapter_config")), &rawCfg); err != nil {
		t.Fatal(err)
	}
	if rawCfg.PasswordSecretID == "" {
		t.Fatal("expected non-empty password_secret_id")
	}

	// 1. 触发一次失败刷新 -> auth_failed 且 auto_poll_paused=true
	st, cached, err := svc.RefreshONTAdapter(ctx, "admin", "127.0.0.1", dev.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if cached {
		t.Fatal("expected non-cached initial refresh")
	}
	if !st.AutoPollPaused || st.State != adapter.ErrCategoryAuthFailed {
		t.Fatalf("expected auth_failed + paused, got %+v", st)
	}
	origLastReadAt := st.LastReadAt

	// 2. 无关密钥变更不应解除暂停
	svc.NotifySecretChanged("non-existent-secret-id")
	got, err := svc.Get(ctx, dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AdapterStatus == nil || !got.AdapterStatus.AutoPollPaused {
		t.Fatalf("unrelated secret change must not unpause ONT adapter: %+v", got.AdapterStatus)
	}

	// 3. 在密钥库更新凭据并调用 NotifySecretChanged -> 解除暂停且保留 LastReadAt
	rotatedPass := "TEST_ONT_PASS_ROTATED"
	if _, err := secSvc.Update(ctx, "admin", "127.0.0.1", rawCfg.PasswordSecretID, secret.UpdateInput{
		Value: &rotatedPass,
	}); err != nil {
		t.Fatal(err)
	}
	stub.mu.Lock()
	stub.err = nil
	stub.snap = &adapter.ONTSnapshot{
		Optical: &adapter.OpticalStatus{
			PONStatus:     "O5",
			PONRegistered: ptrBool(true),
			RxPowerDBm:    ptrFloat(-19.5),
		},
	}
	stub.mu.Unlock()

	svc.NotifySecretChanged(rawCfg.PasswordSecretID)

	got, err = svc.Get(ctx, dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AdapterStatus == nil {
		t.Fatal("expected adapter_status present")
	}
	if got.AdapterStatus.AutoPollPaused {
		t.Fatal("expected AutoPollPaused=false after NotifySecretChanged")
	}
	if got.AdapterStatus.State != "idle" {
		t.Fatalf("expected state=idle after NotifySecretChanged, got %q", got.AdapterStatus.State)
	}
	if got.AdapterStatus.LastReadAt != origLastReadAt {
		t.Fatalf("expected LastReadAt preserved (%q), got %q", origLastReadAt, got.AdapterStatus.LastReadAt)
	}

	// 5 分钟冷却内轮询应继续跳过（遵守 D8 保护）
	beforeCalls := stub.calls.Load()
	svc.PollONTAdaptersOnce(ctx)
	if stub.calls.Load() != beforeCalls {
		t.Fatalf("expected 5-min cooldown respected, calls changed from %d to %d", beforeCalls, stub.calls.Load())
	}

	// 推进时钟超过 5 分钟后，自动轮询使用旋转后的新密码恢复为 ok
	advance(6 * time.Minute)
	svc.PollONTAdaptersOnce(ctx)

	pwMu.Lock()
	gotPw := lastPassword
	pwMu.Unlock()
	if gotPw != rotatedPass {
		t.Fatalf("expected rotated password used on poll, got %q", gotPw)
	}
	got, err = svc.Get(ctx, dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AdapterStatus == nil || got.AdapterStatus.State != "ok" {
		t.Fatalf("expected adapter state=ok after recovery poll, got %+v", got.AdapterStatus)
	}

	// 4. 验证 schedule.Runner 驱动的 Start/Stop 幂等且无数据竞争
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.Start(runCtx)
	svc.Start(runCtx)
	svc.Stop()
	svc.Stop()
}
