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
