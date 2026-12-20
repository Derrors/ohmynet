package device_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type deviceTestEnv struct {
	app        core.App
	svc        *device.Service
	auditSvc   *audit.Service
	mux        http.Handler
	adminToken string
	viewerTok  string

	clockMu sync.RWMutex
	fixedAt time.Time
}

func (e *deviceTestEnv) setNow(t time.Time) {
	e.clockMu.Lock()
	e.fixedAt = t
	e.clockMu.Unlock()
}

func (e *deviceTestEnv) now() time.Time {
	e.clockMu.RLock()
	ft := e.fixedAt
	e.clockMu.RUnlock()
	if !ft.IsZero() {
		return ft
	}
	return time.Now()
}

func setupDeviceTestEnv(t *testing.T) *deviceTestEnv {
	t.Helper()
	app := pbtest.NewApp(t)

	env := &deviceTestEnv{app: app}
	auditSvc := audit.NewService(app, nil)
	svc, err := device.NewService(device.ServiceConfig{
		App:   app,
		Audit: auditSvc,
		Clock: env.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.svc = svc
	env.auditSvc = auditSvc

	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: app, Router: router}
	svc.RegisterRoutes(se)
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatal(err)
	}
	createUser := func(email, role string) string {
		u := core.NewRecord(usersCol)
		u.SetEmail(email)
		u.SetPassword("StrongPass123!")
		u.Set("role", role)
		if err := app.Save(u); err != nil {
			t.Fatal(err)
		}
		tok, err := u.NewAuthToken()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	env.mux = mux
	env.adminToken = createUser("admin@example.com", "admin")
	env.viewerTok = createUser("viewer@example.com", "viewer")
	return env
}

func (e *deviceTestEnv) doReq(method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func TestDeviceCRUDNormalizationUniquenessAndAudit(t *testing.T) {
	t.Parallel()
	env := setupDeviceTestEnv(t)
	ctx := context.Background()

	// 1. 新建设备：MAC 大小写/横杠规范化，IPv6 压缩与 IPv4-mapped 规范化、去重，默认 kind=client
	rec := env.doReq(http.MethodPost, "/api/devices", env.adminToken, `{
		"name": "Living Room TV",
		"mac": "02-00-00-DD-EE-FF",
		"ips": ["192.168.1.50", "::ffff:192.168.1.50", "2001:0db8:0000:0000::000a", "2001:db8::a"],
		"notes": "Apple TV"
	}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/devices status=%d body=%s", rec.Code, rec.Body.String())
	}
	var tv device.DeviceDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &tv); err != nil {
		t.Fatal(err)
	}
	if tv.Kind != device.KindClient || tv.MAC != "02:00:00:dd:ee:ff" {
		t.Fatalf("unexpected normalized device: %+v", tv)
	}
	if len(tv.IPs) != 2 || tv.IPs[0] != "192.168.1.50" || tv.IPs[1] != "2001:db8::a" {
		t.Fatalf("expected deduplicated canonical IPs [192.168.1.50, 2001:db8::a], got %v", tv.IPs)
	}

	// 2. 多个设备不填 MAC（空串）允许并存，验证部分唯一索引
	rNoMac1 := env.doReq(http.MethodPost, "/api/devices", env.adminToken, `{"name":"Phone A","kind":"client","ips":["192.168.1.60"]}`)
	rNoMac2 := env.doReq(http.MethodPost, "/api/devices", env.adminToken, `{"name":"NAS Host","kind":"host","ips":["192.168.1.70"]}`)
	if rNoMac1.Code != http.StatusCreated || rNoMac2.Code != http.StatusCreated {
		t.Fatalf("expected multiple empty-MAC devices allowed, got %d / %d", rNoMac1.Code, rNoMac2.Code)
	}

	// 3. 重复 MAC（不同格式写法）返回 409 Conflict
	rDupMAC := env.doReq(http.MethodPost, "/api/devices", env.adminToken, `{"name":"Clone","mac":"0200.00dd.eeff","ips":["192.168.1.99"]}`)
	if rDupMAC.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate MAC, got %d %s", rDupMAC.Code, rDupMAC.Body.String())
	}

	// 4. 跨设备 IP 冲突（含 IPv6 非压缩等价写法）返回 409 Conflict
	rDupIPv4 := env.doReq(http.MethodPost, "/api/devices", env.adminToken, `{"name":"Conflict V4","ips":["192.168.1.50"]}`)
	if rDupIPv4.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate IPv4, got %d %s", rDupIPv4.Code, rDupIPv4.Body.String())
	}
	rDupIPv6 := env.doReq(http.MethodPost, "/api/devices", env.adminToken, `{"name":"Conflict V6","ips":["2001:0db8::000a"]}`)
	if rDupIPv6.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate compressed/expanded IPv6, got %d %s", rDupIPv6.Code, rDupIPv6.Body.String())
	}

	// 5. 非法输入（非法 MAC、非法 IP、带 zone 的 IPv6、非法 kind）返回 400
	for _, body := range []string{
		`{"name":"","ips":["192.168.1.80"]}`,
		`{"name":"BadKind","kind":"toaster"}`,
		`{"name":"BadMAC","mac":"not-a-mac"}`,
		`{"name":"BadIP","ips":["999.1.2.3"]}`,
		`{"name":"ZoneIP","ips":["2001:db8::1%eth0"]}`,
	} {
		rBad := env.doReq(http.MethodPost, "/api/devices", env.adminToken, body)
		if rBad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d %s", body, rBad.Code, rBad.Body.String())
		}
	}

	// 6. PATCH 部分更新：给 TV 增加新 IP、改 kind=host、保持原 MAC 不变
	rPatch := env.doReq(http.MethodPatch, "/api/devices/"+tv.ID, env.adminToken, `{
		"kind": "host",
		"ips": ["192.168.1.50", "2001:db8::a", "192.168.1.51"]
	}`)
	if rPatch.Code != http.StatusOK {
		t.Fatalf("PATCH /api/devices/%s failed: %d %s", tv.ID, rPatch.Code, rPatch.Body.String())
	}
	var updated device.DeviceDTO
	_ = json.Unmarshal(rPatch.Body.Bytes(), &updated)
	if updated.Kind != device.KindHost || updated.MAC != "02:00:00:dd:ee:ff" || len(updated.IPs) != 3 {
		t.Fatalf("unexpected patched device: %+v", updated)
	}

	// 7. PATCH 试图抢占另一台设备的 IP -> 409 Conflict
	rSteal := env.doReq(http.MethodPatch, "/api/devices/"+tv.ID, env.adminToken, `{"ips":["192.168.1.60"]}`)
	if rSteal.Code != http.StatusConflict {
		t.Fatalf("expected 409 when updating to another device's IP, got %d %s", rSteal.Code, rSteal.Body.String())
	}

	// 8. DELETE 后该 IP 可重新分配给新设备
	rDel := env.doReq(http.MethodDelete, "/api/devices/"+tv.ID, env.adminToken, "")
	if rDel.Code != http.StatusNoContent {
		t.Fatalf("DELETE /api/devices/%s expected 204, got %d", tv.ID, rDel.Code)
	}
	if _, err := env.svc.Get(ctx, tv.ID); !errors.Is(err, device.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
	rReuse := env.doReq(http.MethodPost, "/api/devices", env.adminToken, `{"name":"New TV","mac":"02:00:00:dd:ee:ff","ips":["192.168.1.50"]}`)
	if rReuse.Code != http.StatusCreated {
		t.Fatalf("expected MAC/IP reusable after delete, got %d %s", rReuse.Code, rReuse.Body.String())
	}

	// 9. 验证审计日志已写入 device.create / device.update / device.delete
	page, err := env.auditSvc.Query(ctx, audit.QueryFilter{PerPage: 50})
	if err != nil {
		t.Fatal(err)
	}
	seenActions := map[string]bool{}
	for _, entry := range page.Items {
		seenActions[entry.Action] = true
	}
	for _, want := range []string{device.ActionDeviceCreate, device.ActionDeviceUpdate, device.ActionDeviceDelete} {
		if !seenActions[want] {
			t.Fatalf("expected audit action %q recorded, got actions=%v", want, seenActions)
		}
	}
}

func TestDeviceRBACViewerAndUnauth(t *testing.T) {
	t.Parallel()
	env := setupDeviceTestEnv(t)

	rAdmin := env.doReq(http.MethodPost, "/api/devices", env.adminToken, `{"name":"Router","kind":"router","ips":["192.168.1.1"]}`)
	if rAdmin.Code != http.StatusCreated {
		t.Fatalf("setup device failed: %d", rAdmin.Code)
	}
	var dev device.DeviceDTO
	_ = json.Unmarshal(rAdmin.Body.Bytes(), &dev)

	// 未登录访问 -> 401
	if r := env.doReq(http.MethodGet, "/api/devices", "", ""); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET /api/devices expected 401, got %d", r.Code)
	}

	// viewer 可读列表和详情 -> 200
	if r := env.doReq(http.MethodGet, "/api/devices", env.viewerTok, ""); r.Code != http.StatusOK {
		t.Fatalf("viewer GET /api/devices expected 200, got %d", r.Code)
	}
	if r := env.doReq(http.MethodGet, "/api/devices/"+dev.ID, env.viewerTok, ""); r.Code != http.StatusOK {
		t.Fatalf("viewer GET /api/devices/{id} expected 200, got %d", r.Code)
	}

	// viewer 写操作（POST/PUT/PATCH/DELETE）一律 403
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/devices", `{"name":"X"}`},
		{http.MethodPut, "/api/devices/" + dev.ID, `{"name":"Y"}`},
		{http.MethodPatch, "/api/devices/" + dev.ID, `{"name":"Y"}`},
		{http.MethodDelete, "/api/devices/" + dev.ID, ""},
	} {
		if r := env.doReq(tc.method, tc.path, env.viewerTok, tc.body); r.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s expected 403, got %d %s", tc.method, tc.path, r.Code, r.Body.String())
		}
	}
}

func TestDeviceRuneLengthAndIPCountPrecheck(t *testing.T) {
	t.Parallel()
	env := setupDeviceTestEnv(t)

	// 128 个中文字符（384 UTF-8 字节）应允许保存，129 个中文字符应拒绝（按字符数而非字节数）
	ok128 := strings.Repeat("备", 128)
	rOK := env.doReq(http.MethodPost, "/api/devices", env.adminToken, `{"name":"`+ok128+`","ips":["192.0.2.2"]}`)
	if rOK.Code != http.StatusCreated {
		t.Fatalf("expected 128-rune Chinese name to succeed, got %d %s", rOK.Code, rOK.Body.String())
	}
	bad129 := strings.Repeat("备", 129)
	rBad := env.doReq(http.MethodPost, "/api/devices", env.adminToken, `{"name":"`+bad129+`"}`)
	if rBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 129-rune Chinese name to fail with 400, got %d", rBad.Code)
	}

	// 超过 128 条 IP 应在解析前直接拒绝（即使含无效 IP 字面量也不逐条解析）
	tooMany := make([]string, 129)
	for i := range tooMany {
		tooMany[i] = "not-parsed-ip"
	}
	if _, err := device.NormalizeIPs(tooMany); err == nil || !strings.Contains(err.Error(), "too many IPs") {
		t.Fatalf("expected pre-parse too many IPs error, got %v", err)
	}
}

func TestDeviceLookupName(t *testing.T) {
	t.Parallel()
	env := setupDeviceTestEnv(t)
	ctx := context.Background()

	created, err := env.svc.Create(ctx, "admin", "127.0.0.1", device.CreateInput{
		Name: "LivingRoom-TV",
		IPs:  []string{"192.0.2.42"},
	})
	if err != nil {
		t.Fatalf("create device: %v", err)
	}

	name, exists, err := env.svc.LookupName(ctx, created.ID)
	if err != nil || !exists || name != "LivingRoom-TV" {
		t.Fatalf("LookupName existing = (%q, %v, %v), want (\"LivingRoom-TV\", true, nil)", name, exists, err)
	}
	name, exists, err = env.svc.LookupName(ctx, "nonexistent-device-id")
	if err != nil || exists || name != "" {
		t.Fatalf("LookupName missing = (%q, %v, %v), want (\"\", false, nil)", name, exists, err)
	}
	name, exists, err = env.svc.LookupName(ctx, "   ")
	if err != nil || exists || name != "" {
		t.Fatalf("LookupName empty = (%q, %v, %v), want (\"\", false, nil)", name, exists, err)
	}
}

// 用户手动清空 OUI 填充的 vendor 后，后续发现轮次不得再用 OUI 结果覆盖。
func TestUserClearedVendorNotRefilledByOUI(t *testing.T) {
	env := setupDeviceTestEnv(t)
	ctx := context.Background()
	env.svc.SetOUILookup(func(string) string { return "Wrong OUI Vendor" })
	d, err := env.svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{Name: "TV", MAC: "00:00:5e:00:53:01"})
	if err != nil {
		t.Fatal(err)
	}
	empty := ""
	if _, err := env.svc.Update(ctx, "admin1", "192.0.2.1", d.ID, device.UpdateInput{Vendor: &empty}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	if _, err := env.svc.ApplyObservations(ctx, []device.ObservationInput{{MAC: "00:00:5e:00:53:01", IP: "192.168.1.9", Source: device.ObsSourceNeighbor, ObservedAt: t0}}, device.MergeOptions{Now: t0}); err != nil {
		t.Fatal(err)
	}
	got, _ := env.svc.Get(ctx, d.ID)
	if got.Vendor != "" {
		t.Fatalf("user-cleared vendor overwritten by OUI: vendor=%q vendor_source=%q", got.Vendor, got.VendorSource)
	}
}

// TestManualHostnameEditClearProtectAndResetAuto 验证：
// 1. 新建与更新支持维护 hostname，显式设置或清空时 hostname_source 记为 manual；
// 2. 手动设置或清空后的 hostname 不会被后续 mDNS/SSDP/PTR 发现覆盖；
// 3. 传入 reset_hostname_auto=true 时按 mDNS > SSDP > PTR 优先级从已有观测恢复主机名。
func TestManualHostnameEditClearProtectAndResetAuto(t *testing.T) {
	t.Parallel()
	env := setupDeviceTestEnv(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	created, err := env.svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
		Name:     "Workstation",
		MAC:      "00:00:5e:00:53:77",
		Hostname: "desk.local",
	})
	if err != nil {
		t.Fatalf("create device with hostname: %v", err)
	}
	if created.Hostname != "desk" || created.HostnameSource != device.HostnameSourceManual {
		t.Fatalf("expected hostname=desk source=manual, got %q/%q", created.Hostname, created.HostnameSource)
	}

	// 投递多条观测（PTR、SSDP、mDNS），均不得覆盖手动主机名。
	_, err = env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{MAC: "00:00:5e:00:53:77", IP: "192.168.1.77", Source: device.ObsSourceNeighbor, ObservedAt: t0},
		{MAC: "00:00:5e:00:53:77", IP: "192.168.1.77", Source: device.ObsSourcePTR, Hostname: "ptr-host", ObservedAt: t0},
		{MAC: "00:00:5e:00:53:77", IP: "192.168.1.77", Source: device.ObsSourceSSDP, Hostname: "ssdp-host", ObservedAt: t0},
		{MAC: "00:00:5e:00:53:77", IP: "192.168.1.77", Source: device.ObsSourceMDNS, Hostname: "mdns-host.local", ObservedAt: t0},
	}, device.MergeOptions{Now: t0})
	if err != nil {
		t.Fatalf("ApplyObservations: %v", err)
	}
	got, _ := env.svc.Get(ctx, created.ID)
	if got.Hostname != "desk" || got.HostnameSource != device.HostnameSourceManual {
		t.Fatalf("manual hostname overwritten by discovery: %q/%q", got.Hostname, got.HostnameSource)
	}

	// 手动清空 hostname 后同样受保护，不被后续 mDNS 覆盖。
	empty := ""
	cleared, err := env.svc.Update(ctx, "admin1", "192.0.2.1", created.ID, device.UpdateInput{Hostname: &empty})
	if err != nil {
		t.Fatalf("clear hostname: %v", err)
	}
	if cleared.Hostname != "" || cleared.HostnameSource != device.HostnameSourceManual {
		t.Fatalf("expected cleared manual hostname, got %q/%q", cleared.Hostname, cleared.HostnameSource)
	}
	_, err = env.svc.ApplyObservations(ctx, []device.ObservationInput{
		{MAC: "00:00:5e:00:53:77", IP: "192.168.1.77", Source: device.ObsSourceMDNS, Hostname: "mdns-host-2.local", ObservedAt: t0.Add(time.Minute)},
	}, device.MergeOptions{Now: t0.Add(time.Minute)})
	if err != nil {
		t.Fatalf("ApplyObservations 2: %v", err)
	}
	got, _ = env.svc.Get(ctx, created.ID)
	if got.Hostname != "" || got.HostnameSource != device.HostnameSourceManual {
		t.Fatalf("cleared manual hostname refilled by discovery: %q/%q", got.Hostname, got.HostnameSource)
	}

	// 恢复自动识别：按 mDNS > SSDP > PTR 优先选回 mDNS 观测值。
	reset := true
	restored, err := env.svc.Update(ctx, "admin1", "192.0.2.1", created.ID, device.UpdateInput{ResetHostnameAuto: &reset})
	if err != nil {
		t.Fatalf("reset hostname auto: %v", err)
	}
	if restored.Hostname != "mdns-host-2" || restored.HostnameSource != device.HostnameSourceMDNS {
		t.Fatalf("expected restored mdns hostname, got %q/%q", restored.Hostname, restored.HostnameSource)
	}
}
