package mcp_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/mcp"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type stubDiagReader struct {
	profile map[string]any
	reports []map[string]any
}

func (r *stubDiagReader) GetLatestNetworkProfile(_ context.Context) (map[string]any, error) {
	return r.profile, nil
}
func (r *stubDiagReader) ListNetworkReports(_ context.Context, limit int) ([]map[string]any, int, error) {
	items := r.reports
	if len(items) > limit {
		items = items[:limit]
	}
	return items, len(r.reports), nil
}

type stubLinkReader struct {
	status  map[string]any
	samples map[string]any
}

func (r *stubLinkReader) GetLinkStatus(_ context.Context) (map[string]any, error) {
	return r.status, nil
}
func (r *stubLinkReader) QueryLinkSamples(_ context.Context, targetID, path string, from, to time.Time) (map[string]any, error) {
	if r.samples != nil {
		return r.samples, nil
	}
	return map[string]any{
		"target_id": targetID,
		"path":      path,
		"from":      from.Format(time.RFC3339),
		"to":        to.Format(time.RFC3339),
		"samples":   []map[string]any{},
	}, nil
}

type stubTrafficReader struct {
	summary map[string]any
	top     map[string]any
	trend   map[string]any
	inbound map[string]any
}

func (r *stubTrafficReader) GetTrafficSummary(_ context.Context, _ string, _, _ *time.Time) (map[string]any, error) {
	return r.summary, nil
}
func (r *stubTrafficReader) GetTrafficTop(_ context.Context, _, dim string, _, _ *time.Time, limit int) (map[string]any, error) {
	if r.top != nil {
		return r.top, nil
	}
	return map[string]any{"dimension": dim, "limit": limit, "items": []map[string]any{}}, nil
}
func (r *stubTrafficReader) GetTrafficTrend(_ context.Context, _ string, _, _ *time.Time) (map[string]any, error) {
	return r.trend, nil
}
func (r *stubTrafficReader) GetInboundTraffic(_ context.Context, scope, id string, _, _ *time.Time, limit int) (map[string]any, error) {
	if r.inbound != nil {
		return r.inbound, nil
	}
	return map[string]any{"scope": scope, "id": id, "limit": limit, "items": []map[string]any{}}, nil
}

type stubDevicesReader struct {
	devices  []map[string]any
	device   map[string]any
	topology map[string]any
}

func (r *stubDevicesReader) ListDevices(_ context.Context) ([]map[string]any, error) {
	return r.devices, nil
}
func (r *stubDevicesReader) GetDevice(_ context.Context, id string, obsLimit int) (map[string]any, error) {
	if r.device != nil {
		return r.device, nil
	}
	return map[string]any{"id": id, "observations_limit": obsLimit, "observations": []map[string]any{}}, nil
}
func (r *stubDevicesReader) GetTopology(_ context.Context) (map[string]any, error) {
	return r.topology, nil
}

type stubExposureReader struct {
	list   []map[string]any
	detail map[string]any
	tunnel map[string]any
}

func (r *stubExposureReader) ListExposures(_ context.Context) ([]map[string]any, error) {
	return r.list, nil
}
func (r *stubExposureReader) GetExposure(_ context.Context, id string) (map[string]any, error) {
	if r.detail != nil {
		return r.detail, nil
	}
	return map[string]any{"id": id}, nil
}
func (r *stubExposureReader) GetTunnelStatus(_ context.Context) (map[string]any, error) {
	return r.tunnel, nil
}

type stubAuditReader struct {
	logs []map[string]any
}

func (r *stubAuditReader) ListAuditLogs(_ context.Context, _, _ string, _, _ *time.Time, limit int) ([]map[string]any, int, error) {
	items := r.logs
	if len(items) > limit {
		items = items[:limit]
	}
	return items, len(r.logs), nil
}

type mcpTestEnv struct {
	app       core.App
	auditSvc  *audit.Service
	mcpSvc    *mcp.Service
	mux       http.Handler
	adminTok  string
	viewerTok string
	nowMu     sync.Mutex
	now       time.Time
}

func (e *mcpTestEnv) Now() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.now
}

func (e *mcpTestEnv) Advance(d time.Duration) {
	e.nowMu.Lock()
	e.now = e.now.Add(d)
	e.nowMu.Unlock()
}

func (e *mcpTestEnv) doJSON(method, path, token string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.168.1.50:12345"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func setupMCPTestEnv(t *testing.T, readers mcp.Readers, maxBytes int) *mcpTestEnv {
	t.Helper()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap app: %v", err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	auditSvc := audit.NewService(app, nil)
	auditSvc.RegisterHooks()

	env := &mcpTestEnv{
		app:      app,
		auditSvc: auditSvc,
		now:      time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
	}

	mcpSvc, err := mcp.NewService(mcp.ServiceConfig{
		App:            app,
		Audit:          auditSvc,
		Readers:        readers,
		MaxResultBytes: maxBytes,
		Now:            env.Now,
	})
	if err != nil {
		t.Fatalf("init mcp service: %v", err)
	}
	env.mcpSvc = mcpSvc

	// 创建管理员与查看者账号
	usersCol, err := app.FindCollectionByNameOrId(migrations.CollectionUsers)
	if err != nil {
		t.Fatalf("find users collection: %v", err)
	}
	mkUser := func(email, role string) string {
		rec := core.NewRecord(usersCol)
		rec.Set("email", email)
		rec.Set("name", role)
		rec.Set("role", role)
		rec.SetPassword("StrongPass!12345")
		if err := app.Save(rec); err != nil {
			t.Fatalf("save %s user: %v", role, err)
		}
		tok, err := rec.NewAuthToken()
		if err != nil {
			t.Fatalf("issue auth token for %s: %v", role, err)
		}
		return tok
	}
	env.adminTok = mkUser("admin@example.com", auth.RoleAdmin)
	env.viewerTok = mkUser("viewer@example.com", auth.RoleViewer)

	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("create router: %v", err)
	}
	se := &core.ServeEvent{App: app, Router: router}
	mcpSvc.RegisterRoutes(se)
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}
	env.mux = mux
	return env
}

// TestMCPTokenLifecycleAuthAndCategoryFiltering 覆盖 §7 #1：
// 熵与格式、哈希存储、明文仅返回一次、确认勾选必填、停用/撤销/过期立即 401、类别过滤（tools/list 与 call 两处）、RBAC。
func TestMCPTokenLifecycleAuthAndCategoryFiltering(t *testing.T) {
	env := setupMCPTestEnv(t, mcp.Readers{
		Diagnostics: &stubDiagReader{profile: map[string]any{"nat_type": "double_nat"}},
		Link:        &stubLinkReader{status: map[string]any{"enabled": true}},
		Traffic:     &stubTrafficReader{summary: map[string]any{"total_bytes": 1024}},
		Devices:     &stubDevicesReader{devices: []map[string]any{}},
		Exposure:    &stubExposureReader{list: []map[string]any{}, tunnel: map[string]any{}},
		Audit:       &stubAuditReader{logs: []map[string]any{}},
	}, 0)

	// 1. 注册表检查：共 15 个工具（含 M7 get_inbound_traffic），全部带 readOnlyHint=true, destructiveHint=false（D3a）
	reg := env.mcpSvc.RegisteredTools()
	if len(reg) != 15 {
		t.Fatalf("expected 15 registered MCP tools, got %d", len(reg))
	}
	for _, tool := range reg {
		if !tool.Annotations.ReadOnlyHint {
			t.Fatalf("tool %q must have readOnlyHint=true", tool.Name)
		}
		if tool.Annotations.DestructiveHint == nil || *tool.Annotations.DestructiveHint {
			t.Fatalf("tool %q must have destructiveHint=false", tool.Name)
		}
		if !json.Valid(tool.InputSchema) {
			t.Fatalf("tool %q has invalid input_schema", tool.Name)
		}
	}

	// 2. 查看者无权管理 MCP token（403）；D10 未勾选 acknowledge_data_sharing 返回 400
	if rec := env.doJSON(http.MethodGet, "/api/mcp/tokens", env.viewerTok, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer list tokens = %d, want 403", rec.Code)
	}
	if rec := env.doJSON(http.MethodPost, "/api/mcp/tokens", env.adminTok, map[string]any{
		"name":       "no-ack",
		"categories": []string{"diagnostics"},
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("create without acknowledge_data_sharing = %d, want 400", rec.Code)
	}

	// 3. 管理员创建仅限 diagnostics 类别且 1 小时后过期的 token
	expAt := env.Now().Add(time.Hour).Format(time.RFC3339)
	createRec := env.doJSON(http.MethodPost, "/api/mcp/tokens", env.adminTok, map[string]any{
		"name":                     "claude-diag",
		"categories":               []string{"diagnostics"},
		"expires_at":               expAt,
		"acknowledge_data_sharing": true,
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create mcp token = %d %s", createRec.Code, createRec.Body.String())
	}
	var created mcp.CreateTokenResult
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create result: %v", err)
	}
	plain := created.PlaintextToken
	if !strings.HasPrefix(plain, mcp.TokenPrefixLiteral) || len(plain) < len(mcp.TokenPrefixLiteral)+40 {
		t.Fatalf("unexpected token format/entropy: len=%d prefix=%q", len(plain), plain[:min(12, len(plain))])
	}
	if created.Token.TokenPrefix != plain[:12] {
		t.Fatalf("token_prefix = %q, want %q", created.Token.TokenPrefix, plain[:12])
	}

	// 4. 数据库仅存 SHA-256 哈希，列表接口永不返回明文与 token_hash
	dbRec, err := env.app.FindRecordById(migrations.CollectionMCPTokens, created.Token.ID)
	if err != nil {
		t.Fatalf("find db mcp_token: %v", err)
	}
	wantHash := sha256.Sum256([]byte(plain))
	if dbRec.GetString("token_hash") != hex.EncodeToString(wantHash[:]) {
		t.Fatalf("db token_hash mismatch")
	}
	listRec := env.doJSON(http.MethodGet, "/api/mcp/tokens", env.adminTok, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list tokens = %d", listRec.Code)
	}
	if strings.Contains(listRec.Body.String(), plain) || strings.Contains(listRec.Body.String(), dbRec.GetString("token_hash")) {
		t.Fatalf("list tokens must never leak plaintext token or token_hash: %s", listRec.Body.String())
	}

	// 5. D2：管理员会话访问 /api/mcp/v1/* 必须 401；MCP token 访问管理接口必须 401
	if rec := env.doJSON(http.MethodGet, "/api/mcp/v1/tools", env.adminTok, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("admin JWT on /api/mcp/v1/tools = %d, want 401", rec.Code)
	}
	if rec := env.doJSON(http.MethodPost, "/api/mcp/v1/tools/get_network_profile/call", env.adminTok, map[string]any{}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("admin JWT on /api/mcp/v1/tools/.../call = %d, want 401", rec.Code)
	}
	if rec := env.doJSON(http.MethodGet, "/api/mcp/tokens", plain, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("MCP token on /api/mcp/tokens = %d, want 401", rec.Code)
	}

	// 6. 类别过滤：仅允许 diagnostics 时，tools/list 只返回 2 个 diagnostics 工具；调用 link 返回 403
	toolsRec := env.doJSON(http.MethodGet, "/api/mcp/v1/tools", plain, nil)
	if toolsRec.Code != http.StatusOK {
		t.Fatalf("tools/list = %d %s", toolsRec.Code, toolsRec.Body.String())
	}
	var toolsResp mcp.ToolsListResponse
	_ = json.Unmarshal(toolsRec.Body.Bytes(), &toolsResp)
	if len(toolsResp.Tools) != 2 {
		t.Fatalf("expected 2 diagnostics tools, got %d: %+v", len(toolsResp.Tools), toolsResp.Tools)
	}
	if rec := env.doJSON(http.MethodPost, "/api/mcp/v1/tools/get_network_profile/call", plain, map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("call allowed diagnostics tool = %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.doJSON(http.MethodPost, "/api/mcp/v1/tools/get_link_status/call", plain, map[string]any{}); rec.Code != http.StatusForbidden {
		t.Fatalf("call disallowed link tool = %d, want 403", rec.Code)
	}

	// 7. 停用立即返回 401，重新启用后恢复，过期后立即返回 401，撤销后立即返回 401
	if rec := env.doJSON(http.MethodPatch, "/api/mcp/tokens/"+created.Token.ID, env.adminTok, map[string]any{"enabled": false}); rec.Code != http.StatusOK {
		t.Fatalf("disable token = %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.doJSON(http.MethodGet, "/api/mcp/v1/tools", plain, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled token = %d, want 401", rec.Code)
	}
	if rec := env.doJSON(http.MethodPatch, "/api/mcp/tokens/"+created.Token.ID, env.adminTok, map[string]any{"enabled": true}); rec.Code != http.StatusOK {
		t.Fatalf("re-enable token = %d", rec.Code)
	}
	env.Advance(61 * time.Minute)
	if rec := env.doJSON(http.MethodGet, "/api/mcp/v1/tools", plain, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token = %d, want 401", rec.Code)
	}
	// 清除过期时间并测试撤销立即 401
	if rec := env.doJSON(http.MethodPatch, "/api/mcp/tokens/"+created.Token.ID, env.adminTok, map[string]any{"clear_expires_at": true}); rec.Code != http.StatusOK {
		t.Fatalf("clear expires_at = %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.doJSON(http.MethodGet, "/api/mcp/v1/tools", plain, nil); rec.Code != http.StatusOK {
		t.Fatalf("active token after clearing expiry = %d", rec.Code)
	}
	if rec := env.doJSON(http.MethodDelete, "/api/mcp/tokens/"+created.Token.ID, env.adminTok, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete token = %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.doJSON(http.MethodGet, "/api/mcp/v1/tools", plain, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token = %d, want 401", rec.Code)
	}
}

// TestMCPRateLimitSizeTruncationParamBoundsRedactionAndAudit 覆盖 §7 #4/#5/#6：
// - 第 61 次调用返回 429；
// - 超过上限的响应被裁剪并标注 truncated=true 与 truncation_hint；
// - 参数越界（limit > 500、时间跨度 > 31 天、非法枚举、未知字段）返回 400；
// - 敏感字段/URL 凭据/token 明文被脱敏（D9）；
// - 每次调用写入 mcp.tool_call 审计且不含返回内容；认证失败按同 IP 1 分钟去重（D8）。
func TestMCPRateLimitSizeTruncationParamBoundsRedactionAndAudit(t *testing.T) {
	// 构造超大列表（触发 256 KiB 裁剪）与敏感泄露诱饵（验证 D9 脱敏）
	bigItems := make([]map[string]any, 0, 300)
	for i := 0; i < 300; i++ {
		bigItems = append(bigItems, map[string]any{
			"id":               "dev-" + strings.Repeat("x", 10),
			"name":             "Device-" + strings.Repeat("A", 1200),
			"password":         "ONT-SUPER-SECRET-PASSWORD",
			"subscription_url": "https://user:pass123@sub.example.com/get?token=SUBSECRET999",
			"note":             "leak test Bearer JWTSECRET8888 and https://admin:toppass@192.168.1.1/login?secret=Q999 and omn_sub_LEAKEDTOKEN123456",
		})
	}

	env := setupMCPTestEnv(t, mcp.Readers{
		Diagnostics: &stubDiagReader{profile: map[string]any{"nat_type": "public", "secret": "NEVER_RETURN_THIS"}},
		Link:        &stubLinkReader{status: map[string]any{"enabled": true}},
		Traffic:     &stubTrafficReader{summary: map[string]any{"total_bytes": 1}},
		Devices:     &stubDevicesReader{devices: bigItems},
		Exposure:    &stubExposureReader{list: []map[string]any{}, tunnel: map[string]any{}},
		Audit:       &stubAuditReader{logs: []map[string]any{}},
	}, 0)

	createRec := env.doJSON(http.MethodPost, "/api/mcp/tokens", env.adminTok, map[string]any{
		"name":                     "test-all",
		"categories":               mcp.AllCategories,
		"acknowledge_data_sharing": true,
	})
	var created mcp.CreateTokenResult
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	tok := created.PlaintextToken

	// 1. D7 256 KiB 截断 + D9 脱敏验证
	bigRec := env.doJSON(http.MethodPost, "/api/mcp/v1/tools/list_devices/call", tok, map[string]any{"limit": 300})
	if bigRec.Code != http.StatusOK {
		t.Fatalf("list_devices big = %d %s", bigRec.Code, bigRec.Body.String())
	}
	if len(bigRec.Body.Bytes()) > mcp.MaxResultBytes {
		t.Fatalf("response size %d exceeded 256 KiB cap %d", len(bigRec.Body.Bytes()), mcp.MaxResultBytes)
	}
	bodyStr := bigRec.Body.String()
	for _, secret := range []string{"ONT-SUPER-SECRET-PASSWORD", "SUBSECRET999", "JWTSECRET8888", "toppass", "Q999", "omn_sub_LEAKEDTOKEN123456"} {
		if strings.Contains(bodyStr, secret) {
			t.Fatalf("D9 redaction failed: leaked %q in response", secret)
		}
	}
	var parsed map[string]any
	_ = json.Unmarshal(bigRec.Body.Bytes(), &parsed)
	if trunc, _ := parsed["truncated"].(bool); !trunc {
		t.Fatalf("expected truncated=true on oversized payload")
	}
	if hint, _ := parsed["truncation_hint"].(string); hint == "" {
		t.Fatalf("expected non-empty truncation_hint")
	}

	// 2. D7 参数越界返回 400
	badCases := []struct {
		tool string
		body map[string]any
	}{
		{"list_devices", map[string]any{"limit": 501}},
		{"list_devices", map[string]any{"limit": 0}},
		{"list_devices", map[string]any{"unknown_field": 1}},
		{"get_traffic_top", map[string]any{"dimension": "invalid"}},
		{"get_traffic_summary", map[string]any{
			"from": "2026-10-01T00:00:00Z",
			"to":   "2026-12-01T00:00:00Z", // > 31 days
		}},
		{"get_link_samples", map[string]any{"target_id": "t1", "path": "invalid"}},
		{"get_device", map[string]any{}},
	}
	for _, tc := range badCases {
		rec := env.doJSON(http.MethodPost, "/api/mcp/v1/tools/"+tc.tool+"/call", tok, tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("tool=%s body=%v got %d, want 400: %s", tc.tool, tc.body, rec.Code, rec.Body.String())
		}
	}

	// 3. D7 限流：60 次/分钟，第 61 次返回 429（前面已经调用了 1 + 7 = 8 次）
	for i := 8; i < 60; i++ {
		rec := env.doJSON(http.MethodPost, "/api/mcp/v1/tools/get_network_profile/call", tok, map[string]any{})
		if rec.Code != http.StatusOK {
			t.Fatalf("call #%d = %d, want 200", i+1, rec.Code)
		}
	}
	rec61 := env.doJSON(http.MethodPost, "/api/mcp/v1/tools/get_network_profile/call", tok, map[string]any{})
	if rec61.Code != http.StatusTooManyRequests {
		t.Fatalf("61st call = %d, want 429: %s", rec61.Code, rec61.Body.String())
	}

	// 4. D8 审计验证：mcp.tool_call 不包含响应体数据；认证失败按同 IP 1 分钟去重
	for i := 0; i < 5; i++ {
		if r := env.doJSON(http.MethodGet, "/api/mcp/v1/tools", "omn_mcp_invalid_token_1234567890", nil); r.Code != http.StatusUnauthorized {
			t.Fatalf("invalid token = %d, want 401", r.Code)
		}
	}
	failLogs, _, err := env.auditSvc.QueryStored(context.Background(), audit.StoredQueryFilter{
		ActionPrefix: mcp.AuditActionAuthFailure,
		Limit:        50,
	})
	if err != nil {
		t.Fatalf("query auth failure audit logs: %v", err)
	}
	if len(failLogs) != 1 {
		t.Fatalf("expected 1 deduplicated auth failure audit log within 1m, got %d", len(failLogs))
	}

	// 推进 61 秒后再次认证失败应记录第 2 条
	env.Advance(61 * time.Second)
	_ = env.doJSON(http.MethodGet, "/api/mcp/v1/tools", "omn_mcp_invalid_token_1234567890", nil)
	failLogs2, _, _ := env.auditSvc.QueryStored(context.Background(), audit.StoredQueryFilter{
		ActionPrefix: mcp.AuditActionAuthFailure,
		Limit:        50,
	})
	if len(failLogs2) != 2 {
		t.Fatalf("expected 2nd auth failure audit log after 61s window, got %d", len(failLogs2))
	}

	callLogs, _, err := env.auditSvc.QueryStored(context.Background(), audit.StoredQueryFilter{
		ActionPrefix: mcp.AuditActionToolCall,
		Limit:        100,
	})
	if err != nil || len(callLogs) == 0 {
		t.Fatalf("expected mcp.tool_call audit logs, got len=%d err=%v", len(callLogs), err)
	}
	for _, entry := range callLogs {
		if entry.Actor != "mcp:test-all" {
			t.Fatalf("unexpected audit actor %q, want mcp:test-all", entry.Actor)
		}
		rawDetail, _ := json.Marshal(entry.Detail)
		if strings.Contains(string(rawDetail), "Device-AAAA") || strings.Contains(string(rawDetail), tok) {
			t.Fatalf("D8 violation: audit detail must not contain response content or plaintext token: %s", string(rawDetail))
		}
	}
}

// TestMCPGetInboundTrafficValidationAndCategoryGating 验证 M7 D7：
// get_inbound_traffic 归入 traffic 类别，严格校验 scope、limit <= 500 与时间窗口 <= 31 天。
func TestMCPGetInboundTrafficValidationAndCategoryGating(t *testing.T) {
	env := setupMCPTestEnv(t, mcp.Readers{
		Traffic: &stubTrafficReader{},
	}, 0)

	// 1. diagnostics-only token 不得调用 get_inbound_traffic（403）
	diagRec := env.doJSON(http.MethodPost, "/api/mcp/tokens", env.adminTok, map[string]any{
		"name":                     "diag-only",
		"categories":               []string{"diagnostics"},
		"acknowledge_data_sharing": true,
	})
	var diagTok mcp.CreateTokenResult
	_ = json.Unmarshal(diagRec.Body.Bytes(), &diagTok)
	if r := env.doJSON(http.MethodPost, "/api/mcp/v1/tools/get_inbound_traffic/call", diagTok.PlaintextToken, map[string]any{
		"scope": "exposure",
	}); r.Code != http.StatusForbidden {
		t.Fatalf("diagnostics-only token calling get_inbound_traffic = %d, want 403", r.Code)
	}

	// 2. traffic token 允许调用并校验 scope / limit / 31天上限
	trafRec := env.doJSON(http.MethodPost, "/api/mcp/tokens", env.adminTok, map[string]any{
		"name":                     "traffic-only",
		"categories":               []string{"traffic"},
		"acknowledge_data_sharing": true,
	})
	var trafTok mcp.CreateTokenResult
	_ = json.Unmarshal(trafRec.Body.Bytes(), &trafTok)

	for _, sc := range []string{"route", "exposure", "tunnel"} {
		r := env.doJSON(http.MethodPost, "/api/mcp/v1/tools/get_inbound_traffic/call", trafTok.PlaintextToken, map[string]any{
			"scope": sc,
			"limit": 500,
		})
		if r.Code != http.StatusOK {
			t.Fatalf("scope=%s expected 200, got %d body=%s", sc, r.Code, r.Body.String())
		}
	}

	// 非法 scope / limit > 500 / 超过 31 天 / 未知字段 -> 400
	badBodies := []map[string]any{
		{"scope": "outbound"},
		{"scope": "route", "limit": 501},
		{"scope": "route", "from": env.Now().Add(-35 * 24 * time.Hour).Format(time.RFC3339), "to": env.Now().Format(time.RFC3339)},
		{"scope": "route", "unknown_field": 1},
	}
	for _, b := range badBodies {
		r := env.doJSON(http.MethodPost, "/api/mcp/v1/tools/get_inbound_traffic/call", trafTok.PlaintextToken, b)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("bad body %+v expected 400, got %d body=%s", b, r.Code, r.Body.String())
		}
	}
}
