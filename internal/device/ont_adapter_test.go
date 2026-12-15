package device_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/zteont"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

type stubONTAdapter struct {
	mu    sync.Mutex
	calls atomic.Int32
	snap  *adapter.ONTSnapshot
	err   error
}

func (s *stubONTAdapter) Name() string { return zteont.AdapterID }
func (s *stubONTAdapter) Capabilities() []adapter.Capability {
	return []adapter.Capability{adapter.CapOpticalStatus, adapter.CapWANStatus, adapter.CapUptime}
}
func (s *stubONTAdapter) Probe(ctx context.Context) (*adapter.DeviceInfo, error) {
	sn, err := s.ReadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return sn.Device, nil
}
func (s *stubONTAdapter) ReadWANStatus(ctx context.Context) (*adapter.WANStatus, error) {
	sn, err := s.ReadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return sn.WAN, nil
}
func (s *stubONTAdapter) ReadOpticalStatus(ctx context.Context) (*adapter.OpticalStatus, error) {
	sn, err := s.ReadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return sn.Optical, nil
}
func (s *stubONTAdapter) ReadUptime(ctx context.Context) (*adapter.UptimeStatus, error) {
	sn, err := s.ReadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return sn.Uptime, nil
}
func (s *stubONTAdapter) ReadSnapshot(_ context.Context) (*adapter.ONTSnapshot, error) {
	s.calls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return s.snap, nil
}

type recordingNotifier struct {
	mu     sync.Mutex
	events []notify.Event
}

func (r *recordingNotifier) Notify(_ context.Context, ev notify.Event) error {
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
	return nil
}

func (r *recordingNotifier) Events() []notify.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]notify.Event(nil), r.events...)
}

func ptrFloat(v float64) *float64 { return &v }
func ptrBool(v bool) *bool        { return &v }
func ptrUint64(v uint64) *uint64  { return &v }

// TestONTAdapterAuthFailPauseMinIntervalNotificationsAndZeroLeakSentinel 覆盖 M5 §7 #7 / D8 / C4：
//  1. 密码存密钥库 kind=device，API 响应/slog/审计/错误信息中哨兵 0 泄露；
//  2. 登录失败一次即暂停自动轮询（auth_failed + auto_poll_paused=true），重新保存凭据后恢复；
//  3. 最小 5 分钟轮询间隔（含手动刷新）直接返回缓存结果，不触碰光猫；
//  4. 光功率低于阈值或 PON 未注册触发 1 次通知，持续异常不重复，恢复后再触发 1 次恢复通知；
//  5. 关联中的 device 密钥禁止被 secret.Delete 删除。
func TestONTAdapterAuthFailPauseMinIntervalNotificationsAndZeroLeakSentinel(t *testing.T) {
	const sentinelPass = "SENTINEL_ONT_VAULT_SECRET_774411"

	tmpDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: tmpDir})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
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
		now     = time.Date(2026, 12, 12, 16, 0, 0, 0, time.UTC)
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

	stub := &stubONTAdapter{}
	notifier := &recordingNotifier{}
	var seenPasswords []string

	svc, err := device.NewService(device.ServiceConfig{
		App:      app,
		Audit:    auditSvc,
		Secrets:  secSvc,
		Notifier: notifier,
		Logger:   logger,
		Clock:    nowFn,
		ONTFactory: func(_, _, _, password, _ string) (adapter.ONTSnapshotReader, error) {
			seenPasswords = append(seenPasswords, password)
			return stub, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	secSvc.RegisterRefChecker(svc.CheckSecretReferences)

	router, _ := apis.NewRouter(app)
	svc.RegisterRoutes(&core.ServeEvent{App: app, Router: router})
	mux, _ := router.BuildMux()

	usersCol, _ := app.FindCollectionByNameOrId(migrations.CollectionUsers)
	adminRec := core.NewRecord(usersCol)
	adminRec.SetEmail("admin@example.com")
	adminRec.SetPassword("StrongPass123!")
	adminRec.Set("role", "admin")
	if err := app.Save(adminRec); err != nil {
		t.Fatal(err)
	}
	adminTok, _ := adminRec.NewAuthToken()

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+adminTok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	ctx := context.Background()
	ontDev, err := svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
		Name: "Main ONT",
		Kind: device.KindONT,
		IPs:  []string{"192.168.1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 拒绝域名地址与小于 300s 的轮询间隔
	rBadAddr := doReq(http.MethodPut, "/api/devices/"+ontDev.ID+"/adapter",
		`{"adapter":"zte-ont-web","address":"http://ont.example.com","username":"user","password":"`+sentinelPass+`","enabled":true}`)
	if rBadAddr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for domain address, got %d %s", rBadAddr.Code, rBadAddr.Body.String())
	}
	rBadInt := doReq(http.MethodPut, "/api/devices/"+ontDev.ID+"/adapter",
		`{"adapter":"zte-ont-web","address":"192.168.1.1","username":"user","password":"`+sentinelPass+`","poll_interval_sec":60,"enabled":true}`)
	if rBadInt.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for poll_interval_sec<300, got %d %s", rBadInt.Code, rBadInt.Body.String())
	}

	// 2. 合法配置：密码存入密钥库 kind=device，响应只返回 password_set=true，零明文
	rCfg := doReq(http.MethodPut, "/api/devices/"+ontDev.ID+"/adapter",
		`{"adapter":"zte-ont-web","address":"192.168.1.1","username":"user","password":"`+sentinelPass+`","poll_interval_sec":300,"low_rx_power_threshold_dbm":-27,"enabled":true}`)
	if rCfg.Code != http.StatusOK {
		t.Fatalf("configure ONT adapter status=%d body=%s", rCfg.Code, rCfg.Body.String())
	}
	if strings.Contains(rCfg.Body.String(), sentinelPass) {
		t.Fatalf("C4 violation: plaintext password leaked in configure response")
	}
	var cfgResp device.DeviceDTO
	_ = json.Unmarshal(rCfg.Body.Bytes(), &cfgResp)
	if cfgResp.AdapterConfig == nil || !cfgResp.AdapterConfig.PasswordSet || cfgResp.AdapterConfig.Address != "http://192.168.1.1" {
		t.Fatalf("unexpected adapter_config view: %+v", cfgResp.AdapterConfig)
	}

	// 验证密钥库中该密钥 kind="device" 且受引用保护不能直接删除
	secs, _ := secSvc.List(ctx)
	if len(secs) != 1 || secs[0].Kind != secret.KindDevice {
		t.Fatalf("expected 1 KindDevice secret, got %+v", secs)
	}
	if err := secSvc.Delete(ctx, "admin1", "192.0.2.1", secs[0].ID); !errors.Is(err, secret.ErrInUse) {
		t.Fatalf("expected ErrInUse deleting referenced device secret, got %v", err)
	}

	// 3. 登录失败一次即暂停自动轮询（D8）
	stub.err = &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	rFail := doReq(http.MethodPost, "/api/devices/"+ontDev.ID+"/adapter/refresh", "")
	if rFail.Code != http.StatusOK {
		t.Fatalf("refresh on auth_failed returned %d: %s", rFail.Code, rFail.Body.String())
	}
	if stub.calls.Load() != 1 {
		t.Fatalf("expected 1 call, got %d", stub.calls.Load())
	}
	devAfterFail, _ := svc.Get(ctx, ontDev.ID)
	if devAfterFail.AdapterStatus == nil || devAfterFail.AdapterStatus.State != adapter.ErrCategoryAuthFailed || !devAfterFail.AdapterStatus.AutoPollPaused {
		t.Fatalf("D8: expected auth_failed + auto_poll_paused=true, got %+v", devAfterFail.AdapterStatus)
	}

	// 前进 10 分钟并触发自动轮询：必须跳过（不继续撞密码触发光猫锁定）
	advance(10 * time.Minute)
	svc.PollONTAdaptersOnce(ctx)
	if stub.calls.Load() != 1 {
		t.Fatalf("D8 violation: auto poll ran despite auth_failed pause (calls=%d)", stub.calls.Load())
	}

	// 重新保存凭据后解除暂停
	newPass := sentinelPass + "_FIXED"
	rReSave := doReq(http.MethodPut, "/api/devices/"+ontDev.ID+"/adapter",
		`{"adapter":"zte-ont-web","address":"192.168.1.1","username":"user","password":"`+newPass+`","poll_interval_sec":300,"low_rx_power_threshold_dbm":-27,"enabled":true}`)
	if rReSave.Code != http.StatusOK {
		t.Fatalf("re-save credentials failed: %d %s", rReSave.Code, rReSave.Body.String())
	}

	// 4. 正常读取成功 -> 更新 last_seen，且 5 分钟内再次刷新直接命中缓存（calls 不变）
	stub.err = nil
	stub.snap = &adapter.ONTSnapshot{
		ReadAt: nowFn(),
		Device: &adapter.DeviceInfo{Vendor: "ZTE", Model: "ZXHN F7607P"},
		Optical: &adapter.OpticalStatus{
			PONStatus:     "O5",
			PONRegistered: ptrBool(true),
			RxPowerDBm:    ptrFloat(-19.5),
			TxPowerDBm:    ptrFloat(2.1),
		},
		WAN:    &adapter.WANStatus{IPv4: "198.51.100.42", IPv6: "2001:db8::42"},
		Uptime: &adapter.UptimeStatus{UptimeSeconds: ptrUint64(86400)},
	}
	st1, cached1, err := svc.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", ontDev.ID, true)
	if err != nil || cached1 || st1.State != "ok" {
		t.Fatalf("expected fresh OK status, got st=%+v cached=%v err=%v", st1, cached1, err)
	}
	if stub.calls.Load() != 2 {
		t.Fatalf("expected calls=2, got %d", stub.calls.Load())
	}
	devOK, _ := svc.Get(ctx, ontDev.ID)
	if devOK.LastSeen == "" {
		t.Fatalf("§4.3 #5: successful ONT read must update device last_seen")
	}

	// 2 分钟后再刷：受 5 分钟硬下限约束，返回缓存，calls 仍为 2
	advance(2 * time.Minute)
	_, cached2, err := svc.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", ontDev.ID, true)
	if err != nil || !cached2 || stub.calls.Load() != 2 {
		t.Fatalf("§4.2: refresh within 5m must return cached status without calling ONT, cached=%v calls=%d err=%v", cached2, stub.calls.Load(), err)
	}

	// 5. 光功率低于阈值触发 1 次告警 -> 持续偏低不重复 -> 恢复后触发 1 次恢复通知（§4.3 #6）
	advance(4 * time.Minute) // 累计 6 分钟
	stub.snap = &adapter.ONTSnapshot{
		ReadAt:  nowFn(),
		Optical: &adapter.OpticalStatus{PONStatus: "O5", PONRegistered: ptrBool(true), RxPowerDBm: ptrFloat(-28.4)},
	}
	_, _, _ = svc.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", ontDev.ID, false)
	if evs := notifier.Events(); len(evs) != 1 || evs[0].Event != "ont_optical_alert" {
		t.Fatalf("expected 1 ont_optical_alert, got %+v", evs)
	}

	// 再过 6 分钟仍偏低：不得重复通知
	advance(6 * time.Minute)
	stub.snap = &adapter.ONTSnapshot{
		ReadAt:  nowFn(),
		Optical: &adapter.OpticalStatus{PONStatus: "O5", PONRegistered: ptrBool(true), RxPowerDBm: ptrFloat(-29.1)},
	}
	_, _, _ = svc.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", ontDev.ID, false)
	if evs := notifier.Events(); len(evs) != 1 {
		t.Fatalf("§4.3 #6: ongoing low optical power must not repeat notification, got %d", len(evs))
	}

	// 再过 6 分钟恢复正常：触发 1 次恢复通知
	advance(6 * time.Minute)
	stub.snap = &adapter.ONTSnapshot{
		ReadAt:  nowFn(),
		Optical: &adapter.OpticalStatus{PONStatus: "O5", PONRegistered: ptrBool(true), RxPowerDBm: ptrFloat(-20.0)},
	}
	_, _, _ = svc.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", ontDev.ID, false)
	if evs := notifier.Events(); len(evs) != 2 || evs[1].Event != "ont_optical_recovered" {
		t.Fatalf("expected recovery notification, got %+v", evs)
	}

	// 6. 哨兵全链路检查：API 响应、slog 日志、audit_logs 均 0 泄露明文密码
	rGet := doReq(http.MethodGet, "/api/devices/"+ontDev.ID, "")
	if strings.Contains(rGet.Body.String(), sentinelPass) {
		t.Fatalf("C4 violation: sentinel password leaked in GET /api/devices/{id}")
	}
	if strings.Contains(logBuf.String(), sentinelPass) {
		t.Fatalf("C4 violation: sentinel password leaked in slog output")
	}
	auditCol, _ := app.FindCollectionByNameOrId(migrations.CollectionAuditLogs)
	var auditRecs []*core.Record
	_ = app.RecordQuery(auditCol).All(&auditRecs)
	for _, ar := range auditRecs {
		if strings.Contains(ar.GetString("detail"), sentinelPass) {
			t.Fatalf("C4 violation: sentinel password leaked in audit_logs detail")
		}
	}
	if len(seenPasswords) < 2 || seenPasswords[0] != sentinelPass || seenPasswords[1] != newPass {
		t.Fatalf("expected vault-decrypted passwords passed to adapter factory, got count=%d", len(seenPasswords))
	}
}

type blockingONTAdapter struct {
	stubONTAdapter
	entered chan struct{}
	release chan struct{}
}

func (b *blockingONTAdapter) ReadSnapshot(ctx context.Context) (*adapter.ONTSnapshot, error) {
	b.calls.Add(1)
	if b.entered != nil {
		select {
		case b.entered <- struct{}{}:
		default:
		}
	}
	if b.release != nil {
		<-b.release
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return nil, b.err
	}
	return b.snap, nil
}

// TestRefreshONTAdapterDiscardsStaleResultOnDetachAndReconfigure 验证在途光猫轮询不会覆盖中途解绑或重新配置后的状态。
func TestRefreshONTAdapterDiscardsStaleResultOnDetachAndReconfigure(t *testing.T) {
	ctx := context.Background()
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
		adpMu     sync.Mutex
		activeAdp adapter.ONTSnapshotReader
		nowMu     sync.Mutex
		curNow    = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	)
	svc, err := device.NewService(device.ServiceConfig{
		App:     app,
		Audit:   auditSvc,
		Secrets: secSvc,
		Logger:  logger,
		Clock: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return curNow
		},
		ONTFactory: func(_, _, _, _, _ string) (adapter.ONTSnapshotReader, error) {
			adpMu.Lock()
			defer adpMu.Unlock()
			return activeAdp, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ont, err := svc.Create(ctx, "admin", "127.0.0.1", device.CreateInput{
		Name: "Race ONT",
		Kind: device.KindONT,
		IPs:  []string{"192.168.1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 场景 1：轮询进行中解除适配器绑定，旧轮询完成后不得复活 adapter_status。
	pass1 := "pass-v1"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "user",
		Password:        &pass1,
		PollIntervalSec: 300,
		Enabled:         true,
	}); err != nil {
		t.Fatal(err)
	}

	rx := -18.5
	blk1 := &blockingONTAdapter{
		stubONTAdapter: stubONTAdapter{
			snap: &adapter.ONTSnapshot{
				Optical: &adapter.OpticalStatus{PONStatus: "O5", RxPowerDBm: &rx},
			},
		},
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	adpMu.Lock()
	activeAdp = blk1
	adpMu.Unlock()

	pollDone := make(chan error, 1)
	go func() {
		_, _, pErr := svc.RefreshONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, true)
		pollDone <- pErr
	}()

	<-blk1.entered
	if _, err := svc.DetachONTAdapter(ctx, "admin", "127.0.0.1", ont.ID); err != nil {
		t.Fatalf("DetachONTAdapter during in-flight poll: %v", err)
	}
	close(blk1.release)
	if err := <-pollDone; err != nil {
		t.Fatalf("RefreshONTAdapter returned unexpected err: %v", err)
	}

	afterDetach, err := svc.Get(ctx, ont.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterDetach.Adapter != "" || afterDetach.AdapterConfig != nil || afterDetach.AdapterStatus != nil {
		t.Fatalf("stale poll resurrected adapter_status after detach: adapter=%q cfg=%+v status=%+v",
			afterDetach.Adapter, afterDetach.AdapterConfig, afterDetach.AdapterStatus)
	}

	// 场景 2：轮询进行中返回 auth_failed，期间用户已重配新密码；旧轮询完成后不得把设备重新置为 auto_poll_paused=true。
	nowMu.Lock()
	curNow = curNow.Add(10 * time.Minute)
	nowMu.Unlock()
	pass2 := "pass-v2"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "user",
		Password:        &pass2,
		PollIntervalSec: 300,
		Enabled:         true,
	}); err != nil {
		t.Fatal(err)
	}

	blk2 := &blockingONTAdapter{
		stubONTAdapter: stubONTAdapter{
			err: &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "bad password"},
		},
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	adpMu.Lock()
	activeAdp = blk2
	adpMu.Unlock()

	pollDone2 := make(chan error, 1)
	go func() {
		_, _, pErr := svc.RefreshONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, true)
		pollDone2 <- pErr
	}()

	<-blk2.entered
	pass3 := "pass-v3-fixed"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "user",
		Password:        &pass3,
		PollIntervalSec: 300,
		Enabled:         true,
	}); err != nil {
		t.Fatalf("reconfigure during in-flight poll: %v", err)
	}
	close(blk2.release)
	if err := <-pollDone2; err != nil {
		t.Fatalf("second RefreshONTAdapter returned unexpected err: %v", err)
	}

	afterReconfig, err := svc.Get(ctx, ont.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterReconfig.AdapterStatus == nil {
		t.Fatal("expected adapter_status present after reconfigure")
	}
	if afterReconfig.AdapterStatus.AutoPollPaused || afterReconfig.AdapterStatus.State == adapter.ErrCategoryAuthFailed {
		t.Fatalf("stale auth_failed poll overwrote reconfigured ONT status: %+v", afterReconfig.AdapterStatus)
	}
}

// TestRefreshONTAdapterRateLimitEnforcedWhenSaveFails 验证持久化 Save 失败时，进程内频率限制仍能阻止 5 分钟内重复登录。
func TestRefreshONTAdapterRateLimitEnforcedWhenSaveFails(t *testing.T) {
	ctx := context.Background()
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

	var failSave atomic.Bool
	app.OnRecordUpdate(migrations.CollectionDevices).BindFunc(func(e *core.RecordEvent) error {
		if failSave.Load() {
			return errors.New("simulated transient database save error")
		}
		return e.Next()
	})

	rx := -19.0
	stub := &stubONTAdapter{
		snap: &adapter.ONTSnapshot{
			Optical: &adapter.OpticalStatus{PONStatus: "O5", RxPowerDBm: &rx},
		},
	}
	curNow := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	svc, err := device.NewService(device.ServiceConfig{
		App:     app,
		Audit:   auditSvc,
		Secrets: secSvc,
		Logger:  logger,
		Clock:   func() time.Time { return curNow },
		ONTFactory: func(_, _, _, _, _ string) (adapter.ONTSnapshotReader, error) {
			return stub, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ont, err := svc.Create(ctx, "admin", "127.0.0.1", device.CreateInput{
		Name: "RateLimit ONT",
		Kind: device.KindONT,
		IPs:  []string{"192.168.1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pass := "ont-pass"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "user",
		Password:        &pass,
		PollIntervalSec: 300,
		Enabled:         true,
	}); err != nil {
		t.Fatal(err)
	}

	// 令本次刷新的 Save 失败，使持久化 LastReadAt 未落盘。
	failSave.Store(true)
	if _, _, err := svc.RefreshONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, true); err != nil {
		t.Fatalf("first RefreshONTAdapter failed: %v", err)
	}
	failSave.Store(false)
	if got := stub.calls.Load(); got != 1 {
		t.Fatalf("expected 1 adapter call, got %d", got)
	}

	// 1 分钟后再次刷新，尽管数据库未存 LastReadAt，进程内时间仍应命中 5 分钟限频。
	curNow = curNow.Add(1 * time.Minute)
	_, cached, err := svc.RefreshONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, true)
	if err != nil {
		t.Fatalf("second RefreshONTAdapter failed: %v", err)
	}
	if !cached || stub.calls.Load() != 1 {
		t.Fatalf("expected in-memory rate limit to prevent repeat login within 5m, got cached=%v calls=%d", cached, stub.calls.Load())
	}

	// 满 5 分钟后应允许下一次真实刷新。
	curNow = curNow.Add(5 * time.Minute)
	_, cached, err = svc.RefreshONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, true)
	if err != nil {
		t.Fatalf("third RefreshONTAdapter failed: %v", err)
	}
	if cached || stub.calls.Load() != 2 {
		t.Fatalf("expected refresh allowed after 5m, got cached=%v calls=%d", cached, stub.calls.Load())
	}
}

// TestRefreshONTAdapterSessionExpiredDoesNotPauseAutoPoll 验证登录后会话失效不会触发永久暂停，5 分钟后自动恢复轮询。
func TestRefreshONTAdapterSessionExpiredDoesNotPauseAutoPoll(t *testing.T) {
	ctx := context.Background()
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

	stub := &stubONTAdapter{
		err: &adapter.AdapterError{Category: adapter.ErrCategorySessionExpired, Message: "ONT session displaced"},
	}
	curNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	svc, err := device.NewService(device.ServiceConfig{
		App:     app,
		Audit:   auditSvc,
		Secrets: secSvc,
		Logger:  logger,
		Clock:   func() time.Time { return curNow },
		ONTFactory: func(_, _, _, _, _ string) (adapter.ONTSnapshotReader, error) {
			return stub, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ont, err := svc.Create(ctx, "admin", "127.0.0.1", device.CreateInput{
		Name: "SessionExpired ONT",
		Kind: device.KindONT,
		IPs:  []string{"192.168.1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pass := "ont-pass"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "user",
		Password:        &pass,
		PollIntervalSec: 300,
		Enabled:         true,
	}); err != nil {
		t.Fatal(err)
	}

	st, cached, err := svc.RefreshONTAdapter(ctx, "system", "127.0.0.1", ont.ID, false)
	if err != nil || cached {
		t.Fatalf("expected live poll, got cached=%v err=%v", cached, err)
	}
	if st.State != adapter.ErrCategorySessionExpired || st.AutoPollPaused {
		t.Fatalf("session_expired must not pause auto polling, got %+v", st)
	}

	// 5 分钟后自动轮询应继续尝试并成功恢复。
	rx := -17.5
	stub.mu.Lock()
	stub.err = nil
	stub.snap = &adapter.ONTSnapshot{Optical: &adapter.OpticalStatus{PONStatus: "O5", RxPowerDBm: &rx}}
	stub.mu.Unlock()

	curNow = curNow.Add(5 * time.Minute)
	st2, cached2, err := svc.RefreshONTAdapter(ctx, "system", "127.0.0.1", ont.ID, false)
	if err != nil || cached2 {
		t.Fatalf("expected retry after 5m, got cached=%v err=%v", cached2, err)
	}
	if st2.State != "ok" || st2.AutoPollPaused {
		t.Fatalf("expected ok after retry, got %+v", st2)
	}
}

// TestConfigureONTAdapterCompensationOnDeviceSaveFailure 验证设备落盘失败时对密钥写入的补偿行为：
// 1. 首次配置新建密钥后设备 Save 失败 -> 自动删除新建密钥，不留孤儿密钥；
// 2. 更新已有密钥后设备 Save 失败 -> 保持既有 secretID 引用一致并返回明确错误，允许后续重试。
func TestConfigureONTAdapterCompensationOnDeviceSaveFailure(t *testing.T) {
	ctx := context.Background()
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

	var failSave atomic.Bool
	app.OnRecordUpdate(migrations.CollectionDevices).BindFunc(func(e *core.RecordEvent) error {
		if failSave.Load() {
			return errors.New("simulated device save failure")
		}
		return e.Next()
	})

	svc, err := device.NewService(device.ServiceConfig{
		App:     app,
		Audit:   auditSvc,
		Secrets: secSvc,
		Logger:  logger,
	})
	if err != nil {
		t.Fatal(err)
	}

	ont, err := svc.Create(ctx, "admin", "127.0.0.1", device.CreateInput{
		Name: "Compensate ONT",
		Kind: device.KindONT,
		IPs:  []string{"192.168.1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 场景 1：首次配置时设备 Save 失败，刚创建的密钥必须被补偿删除。
	failSave.Store(true)
	pass1 := "initial-pass"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "user",
		Password:        &pass1,
		PollIntervalSec: 300,
		Enabled:         true,
	}); err == nil {
		t.Fatal("expected ConfigureONTAdapter error when device save fails")
	}
	failSave.Store(false)

	listAfterCreateFail, err := secSvc.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(listAfterCreateFail) != 0 {
		t.Fatalf("expected newly created secret compensated (deleted), still have %d secrets", len(listAfterCreateFail))
	}

	// 正常完成首次配置。
	if _, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "user",
		Password:        &pass1,
		PollIntervalSec: 300,
		Enabled:         true,
	}); err != nil {
		t.Fatalf("initial ConfigureONTAdapter failed: %v", err)
	}
	listOK, err := secSvc.List(ctx)
	if err != nil || len(listOK) != 1 {
		t.Fatalf("expected 1 device secret, got %d (err=%v)", len(listOK), err)
	}
	origSecretID := listOK[0].ID

	// 场景 2：更新密码时设备 Save 失败，返回明确错误且设备仍引用同一 secretID（无孤儿密钥、引用一致）。
	failSave.Store(true)
	pass2 := "updated-pass"
	_, err = svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.2",
		Username:        "user2",
		Password:        &pass2,
		PollIntervalSec: 600,
		Enabled:         true,
	})
	failSave.Store(false)
	if err == nil || !strings.Contains(err.Error(), "credential updated in vault") {
		t.Fatalf("expected explicit error stating credential was updated while device save failed, got: %v", err)
	}
	listAfterUpdateFail, err := secSvc.List(ctx)
	if err != nil || len(listAfterUpdateFail) != 1 || listAfterUpdateFail[0].ID != origSecretID {
		t.Fatalf("expected single consistent secret %q, got %+v (err=%v)", origSecretID, listAfterUpdateFail, err)
	}
	resolved, err := secSvc.Resolve(secret.WithCaller(ctx, device.ModuleName), origSecretID)
	if err != nil || resolved != pass2 {
		t.Fatalf("expected updated secret value resolvable, got %q (err=%v)", resolved, err)
	}
}

type recordNotifier struct {
	mu     sync.Mutex
	events []notify.Event
}

func (n *recordNotifier) Notify(_ context.Context, ev notify.Event) error {
	n.mu.Lock()
	n.events = append(n.events, ev)
	n.mu.Unlock()
	return nil
}

func (n *recordNotifier) snapshot() []notify.Event {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]notify.Event(nil), n.events...)
}

// TestRefreshONTAdapterConsecutiveSessionExpiredEscalatesToAuthFailed 验证连续 3 次 session_expired 自动升级为 auth_failed、
// 暂停自动轮询并发出通知，重新保存凭据后清零连续计数并恢复。
func TestRefreshONTAdapterConsecutiveSessionExpiredEscalatesToAuthFailed(t *testing.T) {
	ctx := context.Background()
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

	notifier := &recordNotifier{}
	stub := &stubONTAdapter{
		err: &adapter.AdapterError{Category: adapter.ErrCategorySessionExpired, Message: "ONT session displaced"},
	}
	curNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	svc, err := device.NewService(device.ServiceConfig{
		App:      app,
		Audit:    auditSvc,
		Secrets:  secSvc,
		Notifier: notifier,
		Logger:   logger,
		Clock:    func() time.Time { return curNow },
		ONTFactory: func(_, _, _, _, _ string) (adapter.ONTSnapshotReader, error) {
			return stub, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ont, err := svc.Create(ctx, "admin", "127.0.0.1", device.CreateInput{
		Name: "Escalation ONT",
		Kind: device.KindONT,
		IPs:  []string{"192.168.1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pass := "ont-pass"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "user",
		Password:        &pass,
		PollIntervalSec: 300,
		Enabled:         true,
	}); err != nil {
		t.Fatal(err)
	}

	// 第 1、2 次 session_expired 不暂停、不告警，连续计数递增
	for i := 1; i <= 2; i++ {
		st, cached, rErr := svc.RefreshONTAdapter(ctx, "system", "127.0.0.1", ont.ID, false)
		if rErr != nil || cached {
			t.Fatalf("attempt %d: expected live poll, got cached=%v err=%v", i, cached, rErr)
		}
		if st.State != adapter.ErrCategorySessionExpired || st.AutoPollPaused || st.ConsecutiveSessionExpired != i {
			t.Fatalf("attempt %d: expected non-paused session_expired with streak=%d, got %+v", i, i, st)
		}
		curNow = curNow.Add(5 * time.Minute)
	}
	if evs := notifier.snapshot(); len(evs) != 0 {
		t.Fatalf("expected 0 notifications before threshold, got %+v", evs)
	}

	// 第 3 次连续 session_expired 必须升级为 auth_failed、暂停自动轮询并发告警通知
	st3, cached3, err := svc.RefreshONTAdapter(ctx, "system", "127.0.0.1", ont.ID, false)
	if err != nil || cached3 {
		t.Fatalf("attempt 3: expected live poll, got cached=%v err=%v", cached3, err)
	}
	if st3.State != adapter.ErrCategoryAuthFailed || st3.ErrorCategory != adapter.ErrCategoryAuthFailed || !st3.AutoPollPaused || st3.ConsecutiveSessionExpired != device.MaxConsecutiveSessionExpired {
		t.Fatalf("attempt 3: expected escalation to paused auth_failed with streak=%d, got %+v", device.MaxConsecutiveSessionExpired, st3)
	}
	evs := notifier.snapshot()
	if len(evs) != 1 || evs[0].Severity != notify.SeverityWarn {
		t.Fatalf("expected 1 warning notification on escalation, got %+v", evs)
	}

	// 之后即使再过 5 分钟，自动轮询也必须被跳过
	curNow = curNow.Add(5 * time.Minute)
	svc.PollONTAdaptersOnce(ctx)
	if got := stub.calls.Load(); got != 3 {
		t.Fatalf("expected paused ONT not to be polled again, calls=%d", got)
	}

	// 重新保存凭据后应解除暂停并清零连续计数
	passNew := "ont-pass-new"
	resumed, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "user",
		Password:        &passNew,
		PollIntervalSec: 300,
		Enabled:         true,
	})
	if err != nil {
		t.Fatalf("re-save credentials failed: %v", err)
	}
	if resumed.AdapterStatus == nil || resumed.AdapterStatus.AutoPollPaused || resumed.AdapterStatus.ConsecutiveSessionExpired != 0 {
		t.Fatalf("expected pause and streak reset after re-saving credentials, got %+v", resumed.AdapterStatus)
	}
}

// TestRefreshONTAdapterStreakPreservedAcrossOtherErrorsAndRateLimitedPauses 验证：
// 1. 中间穿插 unreachable / parse_failed 等错误不会把连续 session_expired 计数清零，累计到阈值仍升级为 auth_failed 并暂停；
// 2. 光猫返回 rate_limited（锁定）时立即暂停自动轮询且保持连续计数不被归零，避免「SE、SE、RL」无限循环。
func TestRefreshONTAdapterStreakPreservedAcrossOtherErrorsAndRateLimitedPauses(t *testing.T) {
	ctx := context.Background()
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
	notifier := &recordNotifier{}
	stub := &stubONTAdapter{}
	curNow := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)
	svc, err := device.NewService(device.ServiceConfig{
		App:      app,
		Audit:    auditSvc,
		Secrets:  secSvc,
		Notifier: notifier,
		Logger:   logger,
		Clock:    func() time.Time { return curNow },
		ONTFactory: func(_, _, _, _, _ string) (adapter.ONTSnapshotReader, error) {
			return stub, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ont, err := svc.Create(ctx, "admin", "127.0.0.1", device.CreateInput{
		Name: "Interleaved ONT",
		Kind: device.KindONT,
		IPs:  []string{"192.168.1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pass := "ont-pass"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "user",
		Password:        &pass,
		PollIntervalSec: 300,
		Enabled:         true,
	}); err != nil {
		t.Fatal(err)
	}

	setErr := func(cat string) {
		stub.mu.Lock()
		stub.err = &adapter.AdapterError{Category: cat, Message: "simulated " + cat}
		stub.snap = nil
		stub.mu.Unlock()
	}

	// 1. 场景：SE -> SE -> RL（光猫锁定）：第 3 轮 rate_limited 必须保留 streak=2 且立即置 AutoPollPaused=true
	setErr(adapter.ErrCategorySessionExpired)
	st1, _, err := svc.RefreshONTAdapter(ctx, "system", "127.0.0.1", ont.ID, false)
	if err != nil || st1.ConsecutiveSessionExpired != 1 || st1.AutoPollPaused {
		t.Fatalf("step 1 (SE): got st=%+v err=%v", st1, err)
	}
	curNow = curNow.Add(5 * time.Minute)
	st2, _, err := svc.RefreshONTAdapter(ctx, "system", "127.0.0.1", ont.ID, false)
	if err != nil || st2.ConsecutiveSessionExpired != 2 || st2.AutoPollPaused {
		t.Fatalf("step 2 (SE): got st=%+v err=%v", st2, err)
	}
	curNow = curNow.Add(5 * time.Minute)
	setErr(adapter.ErrCategoryRateLimited)
	st3, _, err := svc.RefreshONTAdapter(ctx, "system", "127.0.0.1", ont.ID, false)
	if err != nil {
		t.Fatalf("step 3 (RL): err=%v", err)
	}
	if st3.State != adapter.ErrCategoryRateLimited || !st3.AutoPollPaused || st3.ConsecutiveSessionExpired != 2 {
		t.Fatalf("step 3 (RL): expected paused rate_limited preserving streak=2, got %+v", st3)
	}
	callsAfterRL := stub.calls.Load()
	// 后续自动轮询必须跳过被锁定的光猫，不能继续登录形成循环
	for i := 0; i < 3; i++ {
		curNow = curNow.Add(5 * time.Minute)
		svc.PollONTAdaptersOnce(ctx)
	}
	if stub.calls.Load() != callsAfterRL {
		t.Fatalf("expected auto poll paused after rate_limited, calls grew from %d to %d", callsAfterRL, stub.calls.Load())
	}

	// 2. 重新保存配置后应解除 rate_limited 暂停并清零计数；随后测试 SE -> unreachable -> parse_failed -> SE -> SE 仍能升级
	if _, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "user",
		PollIntervalSec: 300,
		Enabled:         true,
	}); err != nil {
		t.Fatalf("reconfigure after rate_limited failed: %v", err)
	}
	afterReconfig, err := svc.Get(ctx, ont.ID)
	if err != nil || afterReconfig.AdapterStatus == nil || afterReconfig.AdapterStatus.AutoPollPaused || afterReconfig.AdapterStatus.ConsecutiveSessionExpired != 0 {
		t.Fatalf("expected rate_limited pause and streak cleared on reconfigure, got %+v err=%v", afterReconfig.AdapterStatus, err)
	}

	curNow = curNow.Add(5 * time.Minute)
	setErr(adapter.ErrCategorySessionExpired)
	stA, _, err := svc.RefreshONTAdapter(ctx, "system", "127.0.0.1", ont.ID, false)
	if err != nil || stA.ConsecutiveSessionExpired != 1 {
		t.Fatalf("SE #1: got %+v err=%v", stA, err)
	}
	curNow = curNow.Add(5 * time.Minute)
	setErr(adapter.ErrCategoryUnreachable)
	stB, _, err := svc.RefreshONTAdapter(ctx, "system", "127.0.0.1", ont.ID, false)
	if err != nil || stB.ConsecutiveSessionExpired != 1 || stB.AutoPollPaused {
		t.Fatalf("unreachable must preserve streak=1 without pausing: got %+v err=%v", stB, err)
	}
	curNow = curNow.Add(5 * time.Minute)
	setErr(adapter.ErrCategoryParseFailed)
	stC, _, err := svc.RefreshONTAdapter(ctx, "system", "127.0.0.1", ont.ID, false)
	if err != nil || stC.ConsecutiveSessionExpired != 1 || stC.AutoPollPaused {
		t.Fatalf("parse_failed must preserve streak=1 without pausing: got %+v err=%v", stC, err)
	}
	curNow = curNow.Add(5 * time.Minute)
	setErr(adapter.ErrCategorySessionExpired)
	stD, _, err := svc.RefreshONTAdapter(ctx, "system", "127.0.0.1", ont.ID, false)
	if err != nil || stD.ConsecutiveSessionExpired != 2 || stD.AutoPollPaused {
		t.Fatalf("SE #2 after interleaved errors: got %+v err=%v", stD, err)
	}
	curNow = curNow.Add(5 * time.Minute)
	stE, _, err := svc.RefreshONTAdapter(ctx, "system", "127.0.0.1", ont.ID, false)
	if err != nil || stE.State != adapter.ErrCategoryAuthFailed || !stE.AutoPollPaused || stE.ConsecutiveSessionExpired != device.MaxConsecutiveSessionExpired {
		t.Fatalf("SE #3 after interleaved errors must escalate to paused auth_failed: got %+v err=%v", stE, err)
	}

	// 3. 读取成功时计数归零
	rx := -19.5
	stub.mu.Lock()
	stub.err = nil
	stub.snap = &adapter.ONTSnapshot{Optical: &adapter.OpticalStatus{PONStatus: "O5", RxPowerDBm: &rx}}
	stub.mu.Unlock()
	curNow = curNow.Add(5 * time.Minute)
	stOK, _, err := svc.RefreshONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, true)
	if err != nil || stOK.State != "ok" || stOK.AutoPollPaused || stOK.ConsecutiveSessionExpired != 0 {
		t.Fatalf("successful read must reset streak and pause: got %+v err=%v", stOK, err)
	}
}

type interceptSecretManager struct {
	inner    device.SecretManager
	onUpdate func(id string)
}

func (m *interceptSecretManager) Create(ctx context.Context, actor, ip string, in secret.CreateInput) (*secret.Metadata, error) {
	return m.inner.Create(ctx, actor, ip, in)
}

func (m *interceptSecretManager) Update(ctx context.Context, actor, ip, id string, in secret.UpdateInput) (*secret.Metadata, error) {
	meta, err := m.inner.Update(ctx, actor, ip, id, in)
	if err == nil && m.onUpdate != nil {
		m.onUpdate(id)
	}
	return meta, err
}

func (m *interceptSecretManager) Delete(ctx context.Context, actor, ip, id string) error {
	return m.inner.Delete(ctx, actor, ip, id)
}

func (m *interceptSecretManager) Resolve(ctx context.Context, id string) (string, error) {
	return m.inner.Resolve(ctx, id)
}

// TestConfigureONTAdapterInProgressSkipsPrematureSchedulerPoll 验证更新光猫地址/用户名/密码时，
// 密钥更新钩子在设备配置尚未落盘前不会提前解除暂停并触发使用「旧地址/旧用户名 + 新密码」的抢跑轮询，也不消耗 5 分钟限频配额。
func TestConfigureONTAdapterInProgressSkipsPrematureSchedulerPoll(t *testing.T) {
	ctx := context.Background()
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

	type pollAttempt struct {
		addr     string
		username string
		password string
	}
	var attemptsMu sync.Mutex
	var attempts []pollAttempt

	curNow := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)
	var svc *device.Service
	wrappedSecrets := &interceptSecretManager{
		inner: secSvc,
		onUpdate: func(secretID string) {
			// 确定性复现密钥写入钩子在 ConfigureONTAdapter 保存设备记录前同步触发并唤醒调度器的竞态窗口。
			svc.NotifySecretChanged(secretID)
			svc.PollONTAdaptersOnce(ctx)
		},
	}

	rx := -18.2
	svc, err = device.NewService(device.ServiceConfig{
		App:     app,
		Audit:   auditSvc,
		Secrets: wrappedSecrets,
		Logger:  logger,
		Clock:   func() time.Time { return curNow },
		ONTFactory: func(_, address, username, password, _ string) (adapter.ONTSnapshotReader, error) {
			attemptsMu.Lock()
			attempts = append(attempts, pollAttempt{addr: address, username: username, password: password})
			attemptsMu.Unlock()
			return &stubONTAdapter{
				snap: &adapter.ONTSnapshot{Optical: &adapter.OpticalStatus{PONStatus: "O5", RxPowerDBm: &rx}},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ont, err := svc.Create(ctx, "admin", "127.0.0.1", device.CreateInput{
		Name: "Race Guard ONT",
		Kind: device.KindONT,
		IPs:  []string{"192.168.1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pass1 := "old-pass"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.1",
		Username:        "olduser",
		Password:        &pass1,
		PollIntervalSec: 300,
		Enabled:         true,
	}); err != nil {
		t.Fatal(err)
	}

	// 人为置为 auth_failed + 暂停态
	rec, err := app.FindRecordById(migrations.CollectionDevices, ont.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec.Set("adapter_status", device.AdapterStatus{
		State:          adapter.ErrCategoryAuthFailed,
		ErrorCategory:  adapter.ErrCategoryAuthFailed,
		AutoPollPaused: true,
	})
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}

	// 同时修改地址、用户名与密码
	pass2 := "new-pass"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin", "127.0.0.1", ont.ID, device.ONTAdapterConfigInput{
		Adapter:         zteont.AdapterID,
		Address:         "http://192.168.1.2",
		Username:        "newuser",
		Password:        &pass2,
		PollIntervalSec: 300,
		Enabled:         true,
	}); err != nil {
		t.Fatalf("update ONT config: %v", err)
	}

	attemptsMu.Lock()
	midAttempts := append([]pollAttempt(nil), attempts...)
	attemptsMu.Unlock()
	if len(midAttempts) != 0 {
		t.Fatalf("scheduler polled prematurely during ConfigureONTAdapter with stale config: %+v", midAttempts)
	}

	// ConfigureONTAdapter 完成后立即轮询应使用最新配置且未被抢跑消耗 5 分钟配额
	svc.PollONTAdaptersOnce(ctx)
	attemptsMu.Lock()
	finalAttempts := append([]pollAttempt(nil), attempts...)
	attemptsMu.Unlock()
	if len(finalAttempts) != 1 || finalAttempts[0].addr != "http://192.168.1.2" || finalAttempts[0].username != "newuser" || finalAttempts[0].password != "new-pass" {
		t.Fatalf("expected single post-save poll with new credentials, got %+v", finalAttempts)
	}
}
