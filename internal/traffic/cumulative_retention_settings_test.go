package traffic_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestCumulativeRetentionSettingsCompatZeroPersistAuditAndRBAC 验证：
// 1. 旧主库 _params 缺失 retention_cumulative_days 时首次加载默认 90；
// 2. 管理接口支持显式保存 0（永久），重启后仍为 0 且不回弹为 90，并写入审计与热更新；
// 3. 旧客户端 PUT 省略 retention_cumulative_days 时保留当前值（90 保持 90，0 保持 0，15 保持 15）；
// 4. 非法值（-1 / 3651 / 小数 / 字符串 / null）返回 400 且不发生部分保存；
// 5. viewer 访问 GET/PUT /api/traffic/settings 返回 403；修改设置不隐式同步删库；
// 6. 与 retention_minute_days / retention_hourly_days 独立（如 minute=7, hourly=30, cumulative=15 合法）。
func TestCumulativeRetentionSettingsCompatZeroPersistAuditAndRBAC(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	tmpDir := t.TempDir()
	pbDir := filepath.Join(tmpDir, "pb_data")
	trafficDBPath := filepath.Join(tmpDir, "traffic.db")

	// 1. 预置旧版 _params JSON（完全不含 retention_cumulative_days 字段）
	app := pbtest.NewAppAt(t, pbDir)
	legacyPayload := map[string]any{
		"retention_minute_days": 7,
		"retention_hourly_days": 30,
		"auto_cleanup":          true,
		"geoip_mode":            "local_first",
		"geoip_online_api_url":  "https://api.example.com/geoip",
		"geoip_download_source": "maxmind",
		"favicon_provider":      "off",
	}
	if err := settings.Set(app, traffic.SettingsKey, legacyPayload); err != nil {
		t.Fatalf("seed legacy settings: %v", err)
	}

	usersCol, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	makeUserToken := func(email, name, role string) string {
		rec := core.NewRecord(usersCol)
		rec.SetEmail(email)
		rec.SetPassword("StrongPassword123!")
		rec.Set("name", name)
		rec.Set("role", role)
		if err := app.Save(rec); err != nil {
			t.Fatalf("create user %s: %v", email, err)
		}
		tok, err := rec.NewAuthToken()
		if err != nil {
			t.Fatalf("auth token %s: %v", email, err)
		}
		return tok
	}
	adminTok := makeUserToken("admin-ret@example.com", "AdminRet", auth.RoleAdmin)
	viewerTok := makeUserToken("viewer-ret@example.com", "ViewerRet", auth.RoleViewer)

	auditSvc := audit.NewService(app, quietLogger())
	authSvc := auth.NewService(app, auditSvc, nil)
	startService := func() (*traffic.Service, http.Handler) {
		svc, err := traffic.NewService(traffic.ServiceConfig{
			App:         app,
			DataRootDir: tmpDir,
			DBPath:      trafficDBPath,
			NetMgr:      netx.NewManager(netx.Config{}),
			Audit:       auditSvc,
			UserLookup:  authSvc.LookupUserTokenKey,
			Logger:      quietLogger(),
			Clock:       func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		router, err := apis.NewRouter(app)
		if err != nil {
			svc.Stop()
			t.Fatalf("NewRouter: %v", err)
		}
		se := &core.ServeEvent{App: app, Router: router}
		svc.RegisterRoutes(se)
		h, err := router.BuildMux()
		if err != nil {
			svc.Stop()
			t.Fatalf("BuildMux: %v", err)
		}
		return svc, h
	}

	doJSON := func(h http.Handler, method, target, tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if tok != "" {
			req.Header.Set("Authorization", tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	svc1, mux1 := startService()
	// 种入一条 200 天前的过期累计行，证明 PUT 修改设置不会隐式同步删库
	expiredTS := normalize.FormatCanonicalUTC(now.AddDate(0, 0, -200))
	if _, err := svc1.DB().WriteDB().Exec(`
		INSERT INTO domain_stats (instance_id, domain, total_upload, total_download, total_connections, last_seen)
		VALUES ('inst-settings', 'old.example.com', 100, 200, 1, ?)
	`, expiredTS); err != nil {
		svc1.Stop()
		t.Fatal(err)
	}

	// 1a. viewer 访问 GET/PUT 均返回 403
	if rec := doJSON(mux1, http.MethodGet, "/api/traffic/settings", viewerTok, ""); rec.Code != http.StatusForbidden {
		svc1.Stop()
		t.Fatalf("viewer GET /api/traffic/settings expected 403, got %d", rec.Code)
	}
	if rec := doJSON(mux1, http.MethodPut, "/api/traffic/settings", viewerTok, `{"retention_minute_days":7,"retention_hourly_days":30,"retention_cumulative_days":90,"auto_cleanup":true,"geoip_mode":"local_first"}`); rec.Code != http.StatusForbidden {
		svc1.Stop()
		t.Fatalf("viewer PUT /api/traffic/settings expected 403, got %d", rec.Code)
	}

	// 1b. admin GET 首次加载旧 _params，retention_cumulative_days 应为默认 90
	rec := doJSON(mux1, http.MethodGet, "/api/traffic/settings", adminTok, "")
	if rec.Code != http.StatusOK {
		svc1.Stop()
		t.Fatalf("admin GET /api/traffic/settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got1 traffic.SettingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got1); err != nil {
		svc1.Stop()
		t.Fatal(err)
	}
	if got1.RetentionCumulativeDays != 90 || got1.RetentionMinuteDays != 7 || got1.RetentionHourlyDays != 30 {
		svc1.Stop()
		t.Fatalf("legacy _params load expected 7/30/90, got %d/%d/%d", got1.RetentionMinuteDays, got1.RetentionHourlyDays, got1.RetentionCumulativeDays)
	}

	// 2. 旧客户端 PUT 省略 retention_cumulative_days：当前为 90 时必须保留 90（绝不因零值改为 0！）
	rec = doJSON(mux1, http.MethodPut, "/api/traffic/settings", adminTok, `{
		"retention_minute_days": 7,
		"retention_hourly_days": 30,
		"auto_cleanup": true,
		"geoip_mode": "local_first",
		"geoip_online_api_url": "https://api.example.com/geoip",
		"geoip_download_source": "maxmind",
		"favicon_provider": "off"
	}`)
	if rec.Code != http.StatusOK {
		svc1.Stop()
		t.Fatalf("legacy PUT omitting retention_cumulative_days status=%d body=%s", rec.Code, rec.Body.String())
	}
	var afterLegacy90 traffic.SettingsResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &afterLegacy90)
	if afterLegacy90.RetentionCumulativeDays != 90 {
		svc1.Stop()
		t.Fatalf("omitted field must preserve 90, got %d", afterLegacy90.RetentionCumulativeDays)
	}

	// 3. 显式保存 15 天（独立于 hourly=30）成功，且不隐式同步删除 200 天前的过期行
	rec = doJSON(mux1, http.MethodPut, "/api/traffic/settings", adminTok, `{
		"retention_minute_days": 7,
		"retention_hourly_days": 30,
		"retention_cumulative_days": 15,
		"auto_cleanup": true,
		"geoip_mode": "local_first",
		"geoip_online_api_url": "https://api.example.com/geoip",
		"geoip_download_source": "maxmind",
		"favicon_provider": "off"
	}`)
	if rec.Code != http.StatusOK {
		svc1.Stop()
		t.Fatalf("PUT independent cumulative=15 status=%d body=%s", rec.Code, rec.Body.String())
	}
	var domCnt int
	_ = svc1.DB().ReadDB().QueryRow(`SELECT COUNT(*) FROM domain_stats WHERE instance_id='inst-settings'`).Scan(&domCnt)
	if domCnt != 1 {
		svc1.Stop()
		t.Fatalf("UpdateSettings must NOT synchronously run cleanup, remaining rows=%d", domCnt)
	}

	// 4. 非法值（-1 / 3651 / 小数 / 字符串 / null）必须返回 400 且不部分保存其他修改（retention_minute_days 保持 7）
	for _, badVal := range []string{"-1", "3651", "30.5", `"90"`, "null"} {
		body := `{"retention_minute_days":14,"retention_hourly_days":60,"retention_cumulative_days":` + badVal + `,"auto_cleanup":false,"geoip_mode":"local_first","geoip_online_api_url":"https://api.example.com/geoip","geoip_download_source":"maxmind","favicon_provider":"off"}`
		badRec := doJSON(mux1, http.MethodPut, "/api/traffic/settings", adminTok, body)
		if badRec.Code != http.StatusBadRequest {
			svc1.Stop()
			t.Fatalf("expected 400 for retention_cumulative_days=%s, got %d (body=%s)", badVal, badRec.Code, badRec.Body.String())
		}
		cur := svc1.GetSettings()
		if cur.RetentionMinuteDays != 7 || cur.RetentionHourlyDays != 30 || cur.RetentionCumulativeDays != 15 || !cur.AutoCleanup {
			svc1.Stop()
			t.Fatalf("invalid PUT (%s) partially mutated settings: %+v", badVal, cur.Settings)
		}
	}

	// 5. 显式保存 0（永久）并校验审计记录、热更新以及旧客户端 PUT 省略字段时保持 0
	rec = doJSON(mux1, http.MethodPut, "/api/traffic/settings", adminTok, `{
		"retention_minute_days": 7,
		"retention_hourly_days": 30,
		"retention_cumulative_days": 0,
		"auto_cleanup": true,
		"geoip_mode": "local_first",
		"geoip_online_api_url": "https://api.example.com/geoip",
		"geoip_download_source": "maxmind",
		"favicon_provider": "off"
	}`)
	if rec.Code != http.StatusOK {
		svc1.Stop()
		t.Fatalf("PUT explicit 0 failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var afterZero traffic.SettingsResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &afterZero)
	if afterZero.RetentionCumulativeDays != 0 {
		svc1.Stop()
		t.Fatalf("expected retention_cumulative_days=0, got %d", afterZero.RetentionCumulativeDays)
	}

	// 旧客户端再次省略 retention_cumulative_days -> 必须保持 0，不得改回默认 90！
	rec = doJSON(mux1, http.MethodPut, "/api/traffic/settings", adminTok, `{
		"retention_minute_days": 10,
		"retention_hourly_days": 30,
		"auto_cleanup": true,
		"geoip_mode": "local_first",
		"geoip_online_api_url": "https://api.example.com/geoip",
		"geoip_download_source": "maxmind",
		"favicon_provider": "off"
	}`)
	if rec.Code != http.StatusOK {
		svc1.Stop()
		t.Fatalf("legacy PUT preserving 0 failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var afterOmitZero traffic.SettingsResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &afterOmitZero)
	if afterOmitZero.RetentionMinuteDays != 10 || afterOmitZero.RetentionCumulativeDays != 0 {
		svc1.Stop()
		t.Fatalf("omitted field must preserve explicit 0 while updating minute=10, got minute=%d cumulative=%d",
			afterOmitZero.RetentionMinuteDays, afterOmitZero.RetentionCumulativeDays)
	}

	// 核对审计日志中包含 retention_cumulative_days
	auditPage, err := auditSvc.Query(context.Background(), audit.QueryFilter{Action: "traffic.settings.update", PerPage: 5})
	if err != nil || auditPage == nil || len(auditPage.Items) == 0 {
		svc1.Stop()
		t.Fatalf("expected traffic.settings.update audit records, got %+v err=%v", auditPage, err)
	}
	detailRaw, _ := json.Marshal(auditPage.Items[0].Detail)
	if !strings.Contains(string(detailRaw), `"retention_cumulative_days":0`) {
		svc1.Stop()
		t.Fatalf("expected retention_cumulative_days:0 in audit detail, got %s", string(detailRaw))
	}

	// 6. 关闭服务并模拟进程重启：显式保存的 0 重启后必须仍为 0（绝不回退默认 90）！
	svc1.Stop()
	svc2, mux2 := startService()
	defer svc2.Stop()

	rec = doJSON(mux2, http.MethodGet, "/api/traffic/settings", adminTok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET after restart status=%d", rec.Code)
	}
	var afterRestart traffic.SettingsResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &afterRestart)
	if afterRestart.RetentionCumulativeDays != 0 || afterRestart.RetentionMinuteDays != 10 {
		t.Fatalf("explicit 0 did not persist across restart: got minute=%d cumulative=%d",
			afterRestart.RetentionMinuteDays, afterRestart.RetentionCumulativeDays)
	}

	// 7. 验证边界值 3650 合法保存
	rec = doJSON(mux2, http.MethodPut, "/api/traffic/settings", adminTok, `{
		"retention_minute_days": 10,
		"retention_hourly_days": 30,
		"retention_cumulative_days": 3650,
		"auto_cleanup": true,
		"geoip_mode": "local_first",
		"geoip_online_api_url": "https://api.example.com/geoip",
		"geoip_download_source": "maxmind",
		"favicon_provider": "off"
	}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT upper bound 3650 failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
}
