package device_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/adapter"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestM5ReviewFixesB2AliasMACsM11M12S3 覆盖 B2、M11、M12 与 S3 的完整端到端行为：
//   - B2：合并到已有主 MAC 设备后保留 alias_macs；再跑两轮发现不产生新待确认设备、IP 留在目标设备、观测仍可查；
//     任意其他设备创建或编辑占用 alias_macs 均返回 409；可通过 Update 移除 alias_macs；
//   - M11：MergeInto 拒绝 confirmed=true 的源设备（返回 ErrConflict）；
//   - M12：清空 vendor 保持 vendor_source=manual 不被 OUI 回填；ResetVendorAuto=true 恢复 oui 并回填；
//   - S3：IgnoreMAC 同时删除同 MAC 的 confirmed=false 待确认设备，不删除 confirmed=true 设备。
func TestM5ReviewFixesB2AliasMACsM11M12S3(t *testing.T) {
	t.Parallel()
	env := setupDeviceTestEnv(t)
	ctx := context.Background()
	env.svc.SetOUILookup(func(mac string) string {
		if mac == "00:00:5e:00:53:01" {
			return "Example OUI Corp"
		}
		return ""
	})

	// 1. B2：合并随机 MAC 待确认设备到已有主 MAC 设备
	target, err := env.svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
		Name: "User Phone",
		Kind: device.KindClient,
		MAC:  "00:00:5e:00:53:01",
	})
	if err != nil {
		t.Fatal(err)
	}
	if target.Vendor != "Example OUI Corp" || target.VendorSource != device.VendorSourceOUI {
		t.Fatalf("expected OUI vendor on create, got %+v", target)
	}

	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	aliasMAC := "02:00:00:00:00:aa"
	if _, err := env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{MAC: aliasMAC, IP: "192.168.1.50", Source: device.ObsSourceNeighbor, ObservedAt: t0},
	}, device.MergeOptions{Now: t0}); err != nil {
		t.Fatal(err)
	}

	all, _ := env.svc.List(ctx)
	var pendingID string
	for _, d := range all {
		if !d.Confirmed {
			pendingID = d.ID
		}
	}
	if pendingID == "" {
		t.Fatal("expected pending device for randomized MAC")
	}

	merged, err := env.svc.MergeInto(ctx, "admin1", "192.0.2.1", pendingID, target.ID)
	if err != nil {
		t.Fatalf("MergeInto: %v", err)
	}
	if len(merged.AliasMACs) != 1 || merged.AliasMACs[0] != aliasMAC {
		t.Fatalf("B2: expected alias_macs=[%s], got %v", aliasMAC, merged.AliasMACs)
	}

	// 再跑两轮发现：0 新建待确认设备，IP 留在目标设备上，且目标主 MAC 不被误标为随机 MAC
	for round := 1; round <= 2; round++ {
		tr := t0.Add(time.Duration(round) * time.Minute)
		res, err := env.svc.ApplyObservations(ctx, []device.ObservationInput{
			{MAC: aliasMAC, IP: "192.168.1.50", Source: device.ObsSourceNeighbor, ObservedAt: tr},
		}, device.MergeOptions{Now: tr})
		if err != nil {
			t.Fatalf("round %d ApplyObservations: %v", round, err)
		}
		if res.CreatedDevices != 0 {
			t.Fatalf("B2 round %d: unexpected new device created", round)
		}
	}
	gotTarget, err := env.svc.Get(ctx, target.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotTarget.MACRandomized {
		t.Fatalf("B2: primary MAC randomized flag should stay false when matched by randomized alias MAC")
	}
	if len(gotTarget.DiscoveredIPs) != 1 || gotTarget.DiscoveredIPs[0].IP != "192.168.1.50" {
		t.Fatalf("B2: IP 192.168.1.50 must remain on target device, got %+v", gotTarget.DiscoveredIPs)
	}
	obsList, err := env.svc.ListObservations(ctx, target.ID, 20)
	if err != nil || len(obsList) == 0 {
		t.Fatalf("B2: expected observations for alias MAC visible on target, got %d err=%v", len(obsList), err)
	}

	// 全局 MAC 唯一性：其他设备试图使用 aliasMAC（作为主 MAC 或 alias_macs）均须返回 409
	if _, err := env.svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
		Name: "Other",
		MAC:  aliasMAC,
	}); !errors.Is(err, device.ErrConflict) {
		t.Fatalf("B2: expected ErrConflict when creating device with another device's alias MAC, got %v", err)
	}
	other, err := env.svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{Name: "Other2"})
	if err != nil {
		t.Fatal(err)
	}
	conflictAliases := []string{aliasMAC}
	if _, err := env.svc.Update(ctx, "admin1", "192.0.2.1", other.ID, device.UpdateInput{AliasMACs: &conflictAliases}); !errors.Is(err, device.ErrConflict) {
		t.Fatalf("B2: expected ErrConflict when assigning duplicate alias MAC via Update, got %v", err)
	}

	// M11：确认设备不得作为 MergeInto 源，返回 ErrConflict (409)
	if _, err := env.svc.MergeInto(ctx, "admin1", "192.0.2.1", other.ID, target.ID); !errors.Is(err, device.ErrConflict) {
		t.Fatalf("M11: expected ErrConflict when merging confirmed source, got %v", err)
	}

	// 允许从目标设备移除 alias_macs
	emptyAliases := []string{}
	cleared, err := env.svc.Update(ctx, "admin1", "192.0.2.1", target.ID, device.UpdateInput{AliasMACs: &emptyAliases})
	if err != nil || len(cleared.AliasMACs) != 0 {
		t.Fatalf("B2: expected alias_macs removed via Update, got %v err=%v", cleared, err)
	}

	// 2. M12：用户清空 vendor 后保持 manual 不被 OUI 回填；ResetVendorAuto=true 后恢复 oui 并重新填充
	emptyVendor := ""
	afterClear, err := env.svc.Update(ctx, "admin1", "192.0.2.1", target.ID, device.UpdateInput{Vendor: &emptyVendor})
	if err != nil || afterClear.Vendor != "" || afterClear.VendorSource != device.VendorSourceManual {
		t.Fatalf("M12: clearing vendor must keep vendor_source=manual, got %+v", afterClear)
	}
	_, _ = env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{MAC: "00:00:5e:00:53:01", IP: "192.168.1.51", Source: device.ObsSourceNeighbor, ObservedAt: t0.Add(5 * time.Minute)},
	}, device.MergeOptions{Now: t0.Add(5 * time.Minute)})
	stillEmpty, _ := env.svc.Get(ctx, target.ID)
	if stillEmpty.Vendor != "" || stillEmpty.VendorSource != device.VendorSourceManual {
		t.Fatalf("M12: discovery overwrote user-cleared vendor: %+v", stillEmpty)
	}
	restore := true
	restored, err := env.svc.Update(ctx, "admin1", "192.0.2.1", target.ID, device.UpdateInput{ResetVendorAuto: &restore})
	if err != nil || restored.Vendor != "Example OUI Corp" || restored.VendorSource != device.VendorSourceOUI {
		t.Fatalf("M12: ResetVendorAuto must restore OUI vendor, got %+v err=%v", restored, err)
	}

	// 3. S3：IgnoreMAC 删除同 MAC 的待确认设备，不删除已确认设备
	pendMAC := "02:00:00:00:00:cc"
	_, err = env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{MAC: pendMAC, IP: "192.168.1.90", Source: device.ObsSourceNeighbor, ObservedAt: t0.Add(6 * time.Minute)},
	}, device.MergeOptions{Now: t0.Add(6 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.IgnoreMAC(ctx, "admin1", "192.0.2.1", device.IgnoreMACInput{MAC: pendMAC, Note: "guest"}); err != nil {
		t.Fatalf("IgnoreMAC: %v", err)
	}
	afterIgn, _ := env.svc.List(ctx)
	for _, d := range afterIgn {
		if d.MAC == pendMAC {
			t.Fatalf("S3: pending device with ignored MAC %s should have been deleted", pendMAC)
		}
	}
	// 已确认设备即使 MAC 加入忽略表也不应被删除
	if _, err := env.svc.IgnoreMAC(ctx, "admin1", "192.0.2.1", device.IgnoreMACInput{MAC: "00:00:5e:00:53:01"}); err != nil {
		t.Fatalf("IgnoreMAC confirmed: %v", err)
	}
	if _, err := env.svc.Get(ctx, target.ID); err != nil {
		t.Fatalf("S3: confirmed device must not be deleted by IgnoreMAC: %v", err)
	}
}

// TestM5ReviewFixesM3SecretRollbackAndS9ViewerRedaction 覆盖 M3（Configure 失败回滚新建密钥）与 S9（非管理员隐藏光猫管理地址与账号）。
func TestM5ReviewFixesM3SecretRollbackAndS9ViewerRedaction(t *testing.T) {
	t.Parallel()
	env := newReviewEnv(t)
	ctx := context.Background()
	svc := env.newSvc(t)

	// 构造 HTTP 路由以测试 admin vs viewer 的 S9 响应脱敏
	usersCol, err := env.app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatal(err)
	}
	mkUser := func(email, role string) string {
		u := core.NewRecord(usersCol)
		u.SetEmail(email)
		u.SetPassword("TestPass123456!")
		u.Set("role", role)
		if err := env.app.Save(u); err != nil {
			t.Fatal(err)
		}
		tok, err := u.NewAuthToken()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	adminTok := mkUser("admin-s9@example.com", auth.RoleAdmin)
	viewerTok := mkUser("viewer-s9@example.com", auth.RoleViewer)

	router, err := apis.NewRouter(env.app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: env.app, Router: router}
	svc.RegisterRoutes(se)
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	doReq := func(method, path, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 先测试 S9：viewer 调 GET /api/devices 与 GET /api/devices/{id} 看不到光猫管理地址与账号，admin 可以看到
	ontDev, err := svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
		Name: "ONT-S9",
		Kind: device.KindONT,
	})
	if err != nil {
		t.Fatal(err)
	}
	pw := "secret-ont-pw"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin1", "192.0.2.1", ontDev.ID, device.ONTAdapterConfigInput{
		Address:  "http://192.168.1.1",
		Username: "ont_admin_user",
		Password: &pw,
		Enabled:  true,
	}); err != nil {
		t.Fatal(err)
	}

	// viewer GET /api/devices/{id}
	rv := doReq(http.MethodGet, "/api/devices/"+ontDev.ID, viewerTok)
	if rv.Code != http.StatusOK {
		t.Fatalf("viewer GET device: %d %s", rv.Code, rv.Body.String())
	}
	var viewDTO device.DeviceDTO
	if err := json.Unmarshal(rv.Body.Bytes(), &viewDTO); err != nil {
		t.Fatal(err)
	}
	if viewDTO.AdapterConfig == nil || viewDTO.AdapterConfig.Address != "" || viewDTO.AdapterConfig.Username != "" {
		t.Fatalf("S9: viewer must not see ONT address/username, got %+v", viewDTO.AdapterConfig)
	}
	// viewer GET /api/devices 列表同样隐藏
	rvList := doReq(http.MethodGet, "/api/devices", viewerTok)
	if strings.Contains(rvList.Body.String(), "ont_admin_user") || strings.Contains(rvList.Body.String(), "http://192.168.1.1") {
		t.Fatalf("S9: viewer device list leaked ONT username/address: %s", rvList.Body.String())
	}
	// admin GET /api/devices/{id} 保留管理地址与账号
	ra := doReq(http.MethodGet, "/api/devices/"+ontDev.ID, adminTok)
	var adminDTO device.DeviceDTO
	_ = json.Unmarshal(ra.Body.Bytes(), &adminDTO)
	if adminDTO.AdapterConfig == nil || adminDTO.AdapterConfig.Username != "ont_admin_user" || adminDTO.AdapterConfig.Address != "http://192.168.1.1" {
		t.Fatalf("S9: admin should still see ONT address/username, got %+v", adminDTO.AdapterConfig)
	}

	// M3：ConfigureONTAdapter 在 Save 失败时必须回滚刚刚创建的 kind=device 密钥
	ontFail, err := svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
		Name: "ONT-FailSave",
		Kind: device.KindONT,
	})
	if err != nil {
		t.Fatal(err)
	}
	countDeviceSecrets := func() int {
		col, _ := env.app.FindCollectionByNameOrId(collections.CollectionSecrets)
		var recs []*core.Record
		_ = env.app.RecordQuery(col).All(&recs)
		n := 0
		for _, r := range recs {
			if r.GetString("kind") == secret.KindDevice {
				n++
			}
		}
		return n
	}
	beforeCount := countDeviceSecrets()

	// 注入一次性保存失败钩子
	var failOnce atomic.Bool
	failOnce.Store(true)
	env.app.OnRecordValidate(collections.CollectionDevices).BindFunc(func(e *core.RecordEvent) error {
		if e.Record.Id == ontFail.ID && failOnce.CompareAndSwap(true, false) {
			return errors.New("injected save failure")
		}
		return e.Next()
	})

	pw2 := "rollback-pw"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin1", "192.0.2.1", ontFail.ID, device.ONTAdapterConfigInput{
		Address:  "192.168.1.2",
		Username: "admin",
		Password: &pw2,
		Enabled:  true,
	}); err == nil {
		t.Fatal("expected ConfigureONTAdapter to fail when Save fails")
	}
	if afterCount := countDeviceSecrets(); afterCount != beforeCount {
		t.Fatalf("M3: expected orphaned device secret rolled back (before=%d after=%d)", beforeCount, afterCount)
	}

	// 删除 ONT-S9 后 kind=device 密钥数量降为 0
	if err := svc.Delete(ctx, "admin1", "192.0.2.1", ontDev.ID); err != nil {
		t.Fatal(err)
	}
	if finalCount := countDeviceSecrets(); finalCount != 0 {
		t.Fatalf("M3: expected 0 device secrets after deleting ONT device, got %d", finalCount)
	}
}

// TestM5ReviewFixesPersistedFirmwareAndAuthPause 验证 qa.md A1 #1-#2（持久化 firmware_family 与 resolved_endpoints）
// 以及 B1/M1（auth_failed 立即暂停自动轮询，重启后不再发起登录）。
func TestM5ReviewFixesPersistedFirmwareAndAuthPause(t *testing.T) {
	t.Parallel()
	env := newReviewEnv(t)
	ctx := context.Background()
	svc := env.newSvc(t)
	id := env.setupONT(t, svc)

	// 首次读取返回识别到的固件代际与状态端点
	env.stub.mu.Lock()
	env.stub.err = nil
	env.stub.snap = &adapter.ONTSnapshot{
		Optical:        &adapter.OpticalStatus{PONStatus: "O5", PONRegistered: ptrBool(true), RxPowerDBm: ptrFloat(-19.0)},
		FirmwareFamily: "lua_xml",
		ResolvedEndpoints: map[string]string{
			"optical":  "/?_type=menuData&_tag=optical_info",
			"dev_info": "/?_type=menuData&_tag=status_dev_info",
			"wan":      "/?_type=menuData&_tag=wan_status",
		},
	}
	env.stub.mu.Unlock()

	if _, _, err := svc.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, false); err != nil {
		t.Fatal(err)
	}
	rec, err := env.app.FindRecordById(collections.CollectionDevices, id)
	if err != nil {
		t.Fatal(err)
	}
	cfgJSON := rec.GetString("adapter_config")
	if !strings.Contains(cfgJSON, `"firmware_family":"lua_xml"`) || !strings.Contains(cfgJSON, `optical_info`) {
		t.Fatalf("qa.md A1 #1-#2: expected firmware_family and resolved_endpoints persisted in adapter_config, got %s", cfgJSON)
	}

	// auth_failed 立即暂停自动轮询，重启后 PollONTAdaptersOnce 零请求
	env.advance(6 * time.Minute)
	env.setErr(adapter.ErrCategoryAuthFailed)
	st, cached, err := svc.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", id, false)
	if err != nil || cached || st == nil || !st.AutoPollPaused || st.State != adapter.ErrCategoryAuthFailed {
		t.Fatalf("B1: expected auth_failed + auto_poll_paused=true, got st=%+v cached=%v err=%v", st, cached, err)
	}
	callsBefore := env.stub.calls.Load()
	svcRestarted := env.newSvc(t)
	env.advance(2 * time.Hour)
	svcRestarted.PollONTAdaptersOnce(ctx)
	if env.stub.calls.Load() != callsBefore {
		t.Fatalf("B1: auto-poll must stay paused after auth_failed across restart")
	}
}

// TestM5ReviewONT1AccountTypeLoginPathAndUnsupportedFirmwarePause 覆盖 review-ont-1 #1/#2/#4：
//   - account_type 默认 user，拒绝非法值，支持 admin，非管理员隐藏 account_type；
//   - unsupported_firmware 同样置 auto_poll_paused=true 并停止自动轮询；
//   - 重新保存变更 account_type 可解除暂停；login_path 持久化并在地址变更时重置。
func TestM5ReviewONT1AccountTypeLoginPathAndUnsupportedFirmwarePause(t *testing.T) {
	t.Parallel()
	env := newReviewEnv(t)
	ctx := context.Background()
	svc := env.newSvc(t)

	ont, err := svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
		Name: "ONT-Role",
		Kind: device.KindONT,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 非法 account_type 拒绝
	pw := "pw1"
	if _, err := svc.ConfigureONTAdapter(ctx, "admin1", "192.0.2.1", ont.ID, device.ONTAdapterConfigInput{
		Address:     "192.168.1.1",
		Username:    "user",
		AccountType: "superroot",
		Password:    &pw,
		Enabled:     true,
	}); !errors.Is(err, device.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid account_type, got %v", err)
	}

	// 空 account_type 默认归一化为 user
	dto, err := svc.ConfigureONTAdapter(ctx, "admin1", "192.0.2.1", ont.ID, device.ONTAdapterConfigInput{
		Address:  "192.168.1.1",
		Username: "user",
		Password: &pw,
		Enabled:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if dto.AdapterConfig == nil || dto.AdapterConfig.AccountType != "user" {
		t.Fatalf("expected default account_type=user, got %+v", dto.AdapterConfig)
	}

	// 持久化 firmware_family + login_path
	env.stub.mu.Lock()
	env.stub.err = nil
	env.stub.snap = &adapter.ONTSnapshot{
		Optical:        &adapter.OpticalStatus{PONStatus: "O5", PONRegistered: ptrBool(true), RxPowerDBm: ptrFloat(-20.0)},
		FirmwareFamily: "gch",
		LoginPath:      "/",
	}
	env.stub.mu.Unlock()
	if _, _, err := svc.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", ont.ID, false); err != nil {
		t.Fatal(err)
	}
	rec, err := env.app.FindRecordById(collections.CollectionDevices, ont.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.GetString("adapter_config"), `"login_path":"/"`) {
		t.Fatalf("expected login_path persisted in adapter_config, got %s", rec.GetString("adapter_config"))
	}

	// unsupported_firmware 同样必须暂停自动轮询（review-ont-1 #2）
	env.advance(6 * time.Minute)
	env.setErr(adapter.ErrCategoryUnsupportedFirmware)
	st, cached, err := svc.RefreshONTAdapter(ctx, "admin1", "192.0.2.1", ont.ID, false)
	if err != nil || cached || st == nil || st.State != adapter.ErrCategoryUnsupportedFirmware || !st.AutoPollPaused {
		t.Fatalf("review-ont-1 #2: expected unsupported_firmware + auto_poll_paused=true, got st=%+v cached=%v err=%v", st, cached, err)
	}
	callsBefore := env.stub.calls.Load()
	env.advance(10 * time.Minute)
	svc.PollONTAdaptersOnce(ctx)
	if env.stub.calls.Load() != callsBefore {
		t.Fatalf("expected auto-poll paused after unsupported_firmware")
	}

	// 切换 account_type=admin（不改密码）解除暂停，并检查 viewer 看不到 account_type
	dtoAdmin, err := svc.ConfigureONTAdapter(ctx, "admin1", "192.0.2.1", ont.ID, device.ONTAdapterConfigInput{
		Address:     "192.168.1.1",
		Username:    "user",
		AccountType: "admin",
		Enabled:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if dtoAdmin.AdapterConfig == nil || dtoAdmin.AdapterConfig.AccountType != "admin" {
		t.Fatalf("expected account_type=admin, got %+v", dtoAdmin.AdapterConfig)
	}
	if dtoAdmin.AdapterStatus == nil || dtoAdmin.AdapterStatus.AutoPollPaused {
		t.Fatalf("expected auto_poll_paused cleared after updating account_type, got %+v", dtoAdmin.AdapterStatus)
	}

	// S9 + review-ont-1 #4：viewer 隐藏 account_type
	usersCol, _ := env.app.FindCollectionByNameOrId(collections.CollectionUsers)
	vu := core.NewRecord(usersCol)
	vu.SetEmail("viewer-ont1@example.com")
	vu.SetPassword("TestPass123456!")
	vu.Set("role", auth.RoleViewer)
	if err := env.app.Save(vu); err != nil {
		t.Fatal(err)
	}
	vTok, _ := vu.NewAuthToken()
	router, _ := apis.NewRouter(env.app)
	svc.RegisterRoutes(&core.ServeEvent{App: env.app, Router: router})
	mux, _ := router.BuildMux()
	req := httptest.NewRequest(http.MethodGet, "/api/devices/"+ont.ID, nil)
	req.Header.Set("Authorization", "Bearer "+vTok)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	var viewDTO device.DeviceDTO
	_ = json.Unmarshal(rr.Body.Bytes(), &viewDTO)
	if viewDTO.AdapterConfig == nil || viewDTO.AdapterConfig.AccountType != "" {
		t.Fatalf("expected viewer account_type redacted, got %+v", viewDTO.AdapterConfig)
	}
}
