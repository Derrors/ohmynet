package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func setupAuditTestApp(t *testing.T) (core.App, *audit.Service, http.Handler) {
	t.Helper()
	app := pbtest.NewApp(t)

	svc := audit.NewService(app, nil)
	svc.RegisterHooks()

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	se := &core.ServeEvent{App: app, Router: pbRouter}
	svc.RegisterRoutes(se, auth.RequireUser())

	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}
	return app, svc, mux
}

func createTestUserToken(t *testing.T, app core.App) string {
	t.Helper()
	col, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatalf("find users: %v", err)
	}
	u := core.NewRecord(col)
	u.SetEmail("admin@example.com")
	u.SetPassword("StrongPass123!")
	u.Set("role", "admin")
	if err := app.Save(u); err != nil {
		t.Fatalf("save user: %v", err)
	}
	tok, err := u.NewAuthToken()
	if err != nil {
		t.Fatalf("new auth token: %v", err)
	}
	return tok
}

func createSuperuserToken(t *testing.T, app core.App) string {
	t.Helper()
	col, err := app.FindCollectionByNameOrId(core.CollectionNameSuperusers)
	if err != nil {
		t.Fatalf("find superusers: %v", err)
	}
	su := core.NewRecord(col)
	su.SetEmail("super@example.com")
	su.SetPassword("SuperPass123!")
	if err := app.Save(su); err != nil {
		t.Fatalf("save superuser: %v", err)
	}
	tok, err := su.NewAuthToken()
	if err != nil {
		t.Fatalf("new superuser token: %v", err)
	}
	return tok
}

func TestRecordAndQueryFilters(t *testing.T) {
	_, svc, _ := setupAuditTestApp(t)
	ctx := context.Background()

	t1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	events := []audit.Event{
		{Time: t1, Actor: "user1", Action: audit.ActionAuthLoginSuccess, Target: "user1", Result: audit.ResultOK, IP: "192.0.2.10"},
		{Time: t2, Actor: "user1", Action: audit.ActionSecretCreate, Target: "sec1", Result: audit.ResultOK, Detail: map[string]any{"name": "cf-token"}, IP: "192.0.2.10"},
		{Time: t3, Actor: audit.SystemActor("ddns"), Action: audit.ActionSecretResolve, Target: "sec1", Result: audit.ResultError, Detail: map[string]any{"reason": "decrypt_failed"}},
	}
	for _, ev := range events {
		if err := svc.Record(ctx, ev); err != nil {
			t.Fatalf("record event: %v", err)
		}
	}

	// 全部查询，按时间倒序。
	res, err := svc.Query(ctx, audit.QueryFilter{Page: 1, PerPage: 2})
	if err != nil {
		t.Fatalf("query all: %v", err)
	}
	if res.TotalItems != 3 || res.TotalPages != 2 || len(res.Items) != 2 {
		t.Fatalf("unexpected pagination: %+v", res)
	}
	if res.Items[0].Action != audit.ActionSecretResolve || res.Items[1].Action != audit.ActionSecretCreate {
		t.Fatalf("expected newest first, got: %s, %s", res.Items[0].Action, res.Items[1].Action)
	}

	// 按 action 过滤。
	res, err = svc.Query(ctx, audit.QueryFilter{Action: audit.ActionSecretCreate})
	if err != nil {
		t.Fatalf("query by action: %v", err)
	}
	if res.TotalItems != 1 || res.Items[0].Detail["name"] != "cf-token" {
		t.Fatalf("unexpected action filter result: %+v", res)
	}

	// 按 actor 过滤。
	res, err = svc.Query(ctx, audit.QueryFilter{Actor: "system:ddns"})
	if err != nil {
		t.Fatalf("query by actor: %v", err)
	}
	if res.TotalItems != 1 || res.Items[0].Result != audit.ResultError {
		t.Fatalf("unexpected actor filter result: %+v", res)
	}

	// 按时间范围过滤。
	from := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 12, 2, 23, 59, 59, 0, time.UTC)
	res, err = svc.Query(ctx, audit.QueryFilter{From: &from, To: &to})
	if err != nil {
		t.Fatalf("query by range: %v", err)
	}
	if res.TotalItems != 1 || res.Items[0].Action != audit.ActionSecretCreate {
		t.Fatalf("unexpected time range result: %+v", res)
	}
}

func TestAuditHTTPAuthAndImmutability(t *testing.T) {
	app, svc, mux := setupAuditTestApp(t)
	ctx := context.Background()

	if err := svc.Record(ctx, audit.Event{
		Actor:  "user1",
		Action: audit.ActionAuthSetup,
		Target: "user1",
		Result: audit.ResultOK,
	}); err != nil {
		t.Fatalf("record: %v", err)
	}

	page, err := svc.Query(ctx, audit.QueryFilter{})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("query inserted log: %v", err)
	}
	logID := page.Items[0].ID

	// 未登录访问 /api/audit 应返回 401。
	req := httptest.NewRequest(http.MethodGet, "/api/audit", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/audit, got %d", rec.Code)
	}

	// 登录后可分页查询 /api/audit。
	userToken := createTestUserToken(t, app)
	req = httptest.NewRequest(http.MethodGet, "/api/audit?action=auth.setup", nil)
	req.Header.Set("Authorization", "Bearer "+userToken)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for authenticated /api/audit, got %d: %s", rec.Code, rec.Body.String())
	}
	var got audit.PageResult
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if got.TotalItems != 1 {
		t.Fatalf("expected 1 audit item, got %d", got.TotalItems)
	}

	// 普通用户和 superuser 都无法通过 API 修改或删除审计日志；且 superuser token 不能调用业务 /api/audit。
	suToken := createSuperuserToken(t, app)
	req = httptest.NewRequest(http.MethodGet, "/api/audit", nil)
	req.Header.Set("Authorization", "Bearer "+suToken)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for superuser token on business /api/audit, got %d", rec.Code)
	}
	for _, tc := range []struct {
		name   string
		token  string
		method string
	}{
		{"user_patch", userToken, http.MethodPatch},
		{"user_delete", userToken, http.MethodDelete},
		{"superuser_patch", suToken, http.MethodPatch},
		{"superuser_delete", suToken, http.MethodDelete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body *bytes.Reader
			if tc.method == http.MethodPatch {
				body = bytes.NewReader([]byte(`{"action":"tampered"}`))
			} else {
				body = bytes.NewReader(nil)
			}
			r := httptest.NewRequest(tc.method, "/api/collections/audit_logs/records/"+logID, body)
			r.Header.Set("Authorization", "Bearer "+tc.token)
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("%s: expected 403 Forbidden, got %d: %s", tc.name, w.Code, w.Body.String())
			}
		})
	}
}

func TestAuditRecordRedactsDetailRecursively(t *testing.T) {
	t.Parallel()
	_, svc, _ := setupAuditTestApp(t)
	ctx := context.Background()

	type nestedPayload struct {
		Endpoint string `json:"endpoint"`
		Note     string `json:"note"`
		Token    string `json:"token"`
	}

	sentinels := []string{
		"SENTINEL_URL_PASS_881",
		"SENTINEL_QUERY_KEY_882",
		"SENTINEL_QUERY_TOK_883",
		"SENTINEL_PEM_BODY_884",
		"SENTINEL_BEARER_885",
		"omn_mcp_SENTINEL_MCP_886",
		"omn_sub_SENTINEL_SUB_887",
		"SENTINEL_STRUCT_PASS_888",
		"SENTINEL_STRUCT_RAW_TOK_889",
		"SENTINEL_RAW_PASS_890",
	}

	err := svc.Record(ctx, audit.Event{
		Actor:  "admin1",
		Action: "test.redaction",
		Target: "target-1",
		Result: audit.ResultError,
		Detail: map[string]any{
			"name":         "cf-token",
			"secret_id":    "sec-keep-1",
			"token_prefix": "omn_mcp_abcd",
			"error":        "upstream failed at https://user:SENTINEL_URL_PASS_881@api.example.com/v1?api_key=SENTINEL_QUERY_KEY_882&token=SENTINEL_QUERY_TOK_883",
			"pem_dump":     "key=-----BEGIN PRIVATE KEY-----\nSENTINEL_PEM_BODY_884\n-----END PRIVATE KEY-----",
			"auth_err":     "rejected Authorization: Bearer SENTINEL_BEARER_885 with omn_mcp_SENTINEL_MCP_886 and omn_sub_SENTINEL_SUB_887",
			"password":     "SENTINEL_RAW_PASS_890",
			"nested": map[string]any{
				"items": []any{
					nestedPayload{
						Endpoint: "https://svc:SENTINEL_STRUCT_PASS_888@dns.example.com/update?token=SENTINEL_QUERY_TOK_883",
						Note:     "safe-note",
						Token:    "SENTINEL_STRUCT_RAW_TOK_889",
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("record audit event: %v", err)
	}

	page, err := svc.Query(ctx, audit.QueryFilter{Action: "test.redaction"})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("query audit event: len=%d err=%v", len(page.Items), err)
	}
	rawJSON, err := json.Marshal(page.Items[0].Detail)
	if err != nil {
		t.Fatalf("marshal stored detail: %v", err)
	}
	stored := string(rawJSON)
	for _, s := range sentinels {
		if strings.Contains(stored, s) {
			t.Errorf("sentinel %q leaked into persisted audit detail: %s", s, stored)
		}
	}
	if page.Items[0].Detail["name"] != "cf-token" || page.Items[0].Detail["secret_id"] != "sec-keep-1" || page.Items[0].Detail["token_prefix"] != "omn_mcp_abcd" {
		t.Fatalf("non-sensitive metadata altered: %+v", page.Items[0].Detail)
	}
}

func TestAuditRecordHandlesUnserializableDetailWithoutPlaintextLeak(t *testing.T) {
	t.Parallel()
	_, svc, _ := setupAuditTestApp(t)
	ctx := context.Background()

	if err := svc.Record(ctx, audit.Event{
		Actor:  "admin1",
		Action: "test.redaction.nan",
		Target: "target-nan",
		Result: audit.ResultError,
		Detail: map[string]any{
			"loss_ratio": math.NaN(),
			"provider": map[string]any{
				"password": "hunter2-plain",
				"name":     "isp-a",
			},
		},
	}); err != nil {
		t.Fatalf("record audit event with NaN detail: %v", err)
	}

	page, err := svc.Query(ctx, audit.QueryFilter{Action: "test.redaction.nan"})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("query audit event: len=%d err=%v", len(page.Items), err)
	}
	rawJSON, err := json.Marshal(page.Items[0].Detail)
	if err != nil {
		t.Fatalf("marshal stored detail: %v", err)
	}
	if strings.Contains(string(rawJSON), "hunter2-plain") {
		t.Fatalf("plaintext password leaked into immutable audit table: %s", string(rawJSON))
	}
	if page.Items[0].Detail["loss_ratio"] != "[unserializable]" {
		t.Fatalf("expected unserializable placeholder for loss_ratio, got %v", page.Items[0].Detail["loss_ratio"])
	}
}

func TestAuditRegisterRoutesPanicsOnNilAuthMiddleware(t *testing.T) {
	app := pbtest.NewApp(t)
	svc := audit.NewService(app, nil)
	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	se := &core.ServeEvent{App: app, Router: pbRouter}

	defer func() {
		if recover() == nil {
			t.Fatal("expected RegisterRoutes(se, nil) to panic rather than expose unauthenticated /api/audit")
		}
	}()
	svc.RegisterRoutes(se, nil)
}
