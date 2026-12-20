package mihomo_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func setupMihomoHTTPTest(t *testing.T) (*core.BaseApp, *mihomo.Service, http.Handler, string) {
	t.Helper()
	app := pbtest.NewApp(t)
	auditSvc := audit.NewService(app, nil)
	authSvc := auth.NewService(app, auditSvc, nil)
	setupTok, _, setupTokErr := authSvc.EnsureSetupToken(context.Background(), t.TempDir(), "127.0.0.1:8787", slog.New(slog.DiscardHandler))
	if setupTokErr != nil {
		t.Fatalf("EnsureSetupToken: %v", setupTokErr)
	}
	mihomoSvc, err := mihomo.NewService(mihomo.ServiceConfig{
		App:   app,
		Audit: auditSvc,
	})
	if err != nil {
		t.Fatalf("new mihomo service: %v", err)
	}
	t.Cleanup(mihomoSvc.Stop)

	adminRes, _, err := authSvc.Setup(context.Background(), "127.0.0.1", auth.SetupInput{
		Token:    setupTok,
		Email:    "admin@example.com",
		Password: "StrongPassword!123",
		Name:     "Admin",
	})
	if err != nil {
		t.Fatalf("setup admin: %v", err)
	}
	token := adminRes.Token

	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	se := &core.ServeEvent{App: app, Router: router}
	mihomoSvc.RegisterRoutes(se)
	handler, err := router.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}
	return app, mihomoSvc, handler, token
}

// TestMihomoHTTPRejectsLegacyProxyFieldsWith400 验证 POST/PUT /api/mihomo/instances
// 携带已迁出至 proxy_instance_settings 的字段时返回 HTTP 400 并引导改用 proxy 接口，
// 且 GET 响应体不再包含这些字段。
func TestMihomoHTTPRejectsLegacyProxyFieldsWith400(t *testing.T) {
	t.Parallel()
	_, _, handler, token := setupMihomoHTTPTest(t)

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. 先正常创建一台实例，确认响应 JSON 不含任何已迁出代理字段。
	createRec := doReq(http.MethodPost, "/api/mihomo/instances", map[string]any{
		"name":           "main-mihomo",
		"controller_url": "http://127.0.0.1:9090",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create instance failed: %d %s", createRec.Code, createRec.Body.String())
	}
	var createdMap map[string]any
	if err := json.Unmarshal(createRec.Body.Bytes(), &createdMap); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	instID, _ := createdMap["id"].(string)
	if instID == "" {
		t.Fatalf("missing instance id in response: %s", createRec.Body.String())
	}
	for _, removedKey := range []string{"proxy_mode", "auto_apply_subscriptions", "last_proxy_apply_sha256", "speedtest_url"} {
		if _, exists := createdMap[removedKey]; exists {
			t.Errorf("GET/POST instance DTO must not include migrated field %q: %s", removedKey, createRec.Body.String())
		}
	}

	// 2. GET 单条与列表同样不包含上述字段。
	getRec := doReq(http.MethodGet, "/api/mihomo/instances/"+instID, nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get instance failed: %d %s", getRec.Code, getRec.Body.String())
	}
	var gotMap map[string]any
	if err := json.Unmarshal(getRec.Body.Bytes(), &gotMap); err != nil {
		t.Fatal(err)
	}
	for _, removedKey := range []string{"proxy_mode", "auto_apply_subscriptions", "last_proxy_apply_sha256", "speedtest_url"} {
		if _, exists := gotMap[removedKey]; exists {
			t.Errorf("GET instance response must not include migrated field %q: %s", removedKey, getRec.Body.String())
		}
	}

	// 3. POST 与 PUT 携带任一已迁出字段均必须返回 400 并说明改用 proxy 设置接口。
	legacyPayloads := []struct {
		field string
		value any
	}{
		{"proxy_mode", "full"},
		{"Proxy_Mode", "full"},
		{"AUTO_APPLY_SUBSCRIPTIONS", true},
		{"auto_apply_subscriptions", false},
		{"speedtest_url", "http://example.com/204"},
		{"last_proxy_apply_sha256", "abc123"},
		{"last_proxy_apply_state", map[string]any{}},
		{"proxy_import_layout", map[string]any{}},
	}
	for _, tc := range legacyPayloads {
		postBody := map[string]any{
			"name":           "bad-" + tc.field,
			"controller_url": "http://127.0.0.1:9091",
			tc.field:         tc.value,
		}
		postRec := doReq(http.MethodPost, "/api/mihomo/instances", postBody)
		if postRec.Code != http.StatusBadRequest {
			t.Errorf("POST with %q: status = %d, want 400 (body=%s)", tc.field, postRec.Code, postRec.Body.String())
		}
		if !strings.Contains(postRec.Body.String(), "/api/proxy/instances/{id}/settings") {
			t.Errorf("POST with %q: expected error hint pointing to proxy settings API, got %s", tc.field, postRec.Body.String())
		}

		putBody := map[string]any{
			"name":   "main-mihomo",
			tc.field: tc.value,
		}
		putRec := doReq(http.MethodPut, "/api/mihomo/instances/"+instID, putBody)
		if putRec.Code != http.StatusBadRequest {
			t.Errorf("PUT with %q: status = %d, want 400 (body=%s)", tc.field, putRec.Code, putRec.Body.String())
		}
		if !strings.Contains(putRec.Body.String(), "/api/proxy/instances/{id}/settings") {
			t.Errorf("PUT with %q: expected error hint pointing to proxy settings API, got %s", tc.field, putRec.Body.String())
		}
	}
}

// TestMihomoUpdateInstanceRollsBackWhenInTxHookFails 验证 UpdateInstance 在单事务中保存实例并执行
// OnInstanceUpdatedInTx：钩子返回错误时实例更新整体回滚，且不触发提交后的 OnInstanceChanged。
func TestMihomoUpdateInstanceRollsBackWhenInTxHookFails(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app, mihomoSvc, _, _ := setupMihomoHTTPTest(t)

	manageOn := true
	created, err := mihomoSvc.CreateInstance(ctx, "admin", "127.0.0.1", mihomo.InstanceInput{
		Name:          "tx-inst",
		ControllerURL: "http://127.0.0.1:9090",
		ConfigPath:    mihomo.OptionalString{Set: true, Value: "/tmp/old-config.yaml"},
		ManageConfig:  &manageOn,
	})
	if err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}

	hookErr := errors.New("simulated in-tx reset failure")
	var changedCalled atomic.Int32
	var sawBefore, sawAfter mihomo.InstanceDTO
	mihomoSvc.RegisterHooks(mihomo.InstanceHooks{
		OnInstanceUpdatedInTx: func(_ context.Context, _ core.App, before, after mihomo.InstanceDTO) error {
			sawBefore = before
			sawAfter = after
			return hookErr
		},
		OnInstanceChanged: func(_ mihomo.InstanceDTO) {
			changedCalled.Add(1)
		},
	})

	manageOff := false
	_, err = mihomoSvc.UpdateInstance(ctx, "admin", "127.0.0.1", created.ID, mihomo.InstanceInput{
		Name:         "tx-inst-renamed",
		ConfigPath:   mihomo.OptionalString{Set: true, Value: "/tmp/new-config.yaml"},
		ManageConfig: &manageOff,
	})
	if !errors.Is(err, hookErr) {
		t.Fatalf("UpdateInstance err = %v, want %v", err, hookErr)
	}
	if sawBefore.ConfigPath != "/tmp/old-config.yaml" || sawAfter.ConfigPath != "/tmp/new-config.yaml" {
		t.Fatalf("unexpected before/after DTOs passed to hook: before=%+v after=%+v", sawBefore, sawAfter)
	}
	if changedCalled.Load() != 0 {
		t.Fatalf("OnInstanceChanged must not be called when transaction rolls back")
	}

	// 验证 mihomo_instances 记录已完整回滚。
	rec, err := app.FindRecordById(collections.CollectionMihomoInstances, created.ID)
	if err != nil {
		t.Fatalf("reload instance after rollback: %v", err)
	}
	if rec.GetString("name") != "tx-inst" || rec.GetString("config_path") != "/tmp/old-config.yaml" || !rec.GetBool("manage_config") {
		t.Fatalf("instance was not rolled back: name=%q config_path=%q manage_config=%v",
			rec.GetString("name"), rec.GetString("config_path"), rec.GetBool("manage_config"))
	}
}

// TestMihomoGetInstanceInTxRequiresTxApp 验证 GetInstanceInTx 传入 nil txApp 时返回错误，不静默回退到非事务读取。
func TestMihomoGetInstanceInTxRequiresTxApp(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, mihomoSvc, _, _ := setupMihomoHTTPTest(t)

	created, err := mihomoSvc.CreateInstance(ctx, "admin", "127.0.0.1", mihomo.InstanceInput{
		Name:          "tx-required",
		ControllerURL: "http://127.0.0.1:9090",
	})
	if err != nil {
		t.Fatalf("CreateInstance: %v", err)
	}
	if _, err := mihomoSvc.GetInstanceInTx(ctx, nil, created.ID); !errors.Is(err, mihomo.ErrInvalidInput) {
		t.Fatalf("GetInstanceInTx(nil) = %v, want ErrInvalidInput", err)
	}
}
