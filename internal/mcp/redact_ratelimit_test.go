package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/mcp"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func setupMCPTestEnvWithRateLimit(t *testing.T, readers mcp.Readers, rateLimit, maxBytes int) *mcpTestEnv {
	t.Helper()
	app := pbtest.NewApp(t)

	auditSvc := audit.NewService(app, nil)
	auditSvc.RegisterHooks()

	env := &mcpTestEnv{
		app:      app,
		auditSvc: auditSvc,
		now:      time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
	}

	mcpSvc, err := mcp.NewService(mcp.ServiceConfig{
		App:                app,
		Audit:              auditSvc,
		Readers:            readers,
		RateLimitPerMinute: rateLimit,
		MaxResultBytes:     maxBytes,
		Now:                env.Now,
	})
	if err != nil {
		t.Fatalf("init mcp service: %v", err)
	}
	env.mcpSvc = mcpSvc

	se := &core.ServeEvent{App: app}
	r, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	se.Router = r
	mcpSvc.RegisterRoutes(se)

	mux, err := r.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}
	env.mux = mux

	usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatalf("find users: %v", err)
	}
	mkUser := func(email, role string) string {
		rec := core.NewRecord(usersCol)
		rec.Set("email", email)
		rec.Set("password", "AdminPass12345!")
		rec.Set("name", role)
		rec.Set("role", role)
		rec.Set("verified", true)
		if err := app.Save(rec); err != nil {
			t.Fatalf("save %s: %v", role, err)
		}
		tok, err := rec.NewAuthToken()
		if err != nil {
			t.Fatalf("token %s: %v", role, err)
		}
		return tok
	}
	env.adminTok = mkUser("admin@example.com", auth.RoleAdmin)
	env.viewerTok = mkUser("viewer@example.com", auth.RoleViewer)
	return env
}

func (e *mcpTestEnv) doJSONFromIP(method, path, token, remoteAddr string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = remoteAddr
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

// TestMCPSanitizeTypedNestedValuesAndRuneTruncation 验证带类型的嵌套 Go 结构体与切片无法绕过脱敏，
// 且超限裁剪按 Unicode 字符（rune）截断，不会破坏多字节 UTF-8 序列。
func TestMCPSanitizeTypedNestedValuesAndRuneTruncation(t *testing.T) {
	t.Parallel()

	type nestedSecret struct {
		Password        string            `json:"password"`
		PrivateKey      string            `json:"private_key"`
		SubscriptionURL string            `json:"subscription_url"`
		Note            string            `json:"note"`
		Labels          map[string]string `json:"labels"`
	}
	type typedEntry struct {
		ID      string         `json:"id"`
		Detail  nestedSecret   `json:"detail"`
		Summary string         `json:"summary"`
		Extra   []nestedSecret `json:"extra"`
	}

	syntheticPEM := "-----BEGIN " + "PRIVATE KEY-----\nTYPED_PEM_SECRET_BODY_441\n-----END " + "PRIVATE KEY-----"
	cjkSummary := strings.Repeat("家庭网络诊断多字节摘要", 80)

	typedPayload := map[string]any{
		"typed_entry": typedEntry{
			ID: "entry-1",
			Detail: nestedSecret{
				Password:        "TYPED_PASS_SECRET_441",
				PrivateKey:      "TYPED_PRIVKEY_SECRET_442",
				SubscriptionURL: "https://user:TYPED_SUB_PASS_443@sub.example.com/feed?token=TYPED_SUB_Q_444",
				Note:            "hook https://admin:TYPED_URL_PASS_445@example.com/cb?secret=TYPED_URL_Q_446 tok omn_mcp_TYPED_TOKEN_44778899 Bearer TYPED_BEARER_448899 " + syntheticPEM,
				Labels: map[string]string{
					"secret": "TYPED_MAP_SECRET_449",
					"info":   "https://u:TYPED_LABEL_PASS_450@example.com/a?key=TYPED_LABEL_KEY_451",
				},
			},
			Summary: cjkSummary,
			Extra: []nestedSecret{
				{
					Password: "TYPED_SLICE_PASS_452",
					Note:     "extra omn_sub_TYPED_SLICE_TOK_453344",
				},
			},
		},
		"long_utf8": cjkSummary,
	}

	// MaxResultBytes 设为 1024 以触发字符串裁剪路径。
	env := setupMCPTestEnvWithRateLimit(t, mcp.Readers{
		Diagnostics: &stubDiagReader{profile: typedPayload},
	}, 60, 1024)

	createRec := env.doJSON(http.MethodPost, "/api/mcp/tokens", env.adminTok, map[string]any{
		"name":                     "typed-redact-tok",
		"categories":               []string{mcp.CategoryDiagnostics},
		"acknowledge_data_sharing": true,
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create token = %d %s", createRec.Code, createRec.Body.String())
	}
	var created mcp.CreateTokenResult
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)

	rec := env.doJSON(http.MethodPost, "/api/mcp/v1/tools/get_network_profile/call", created.PlaintextToken, map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("get_network_profile = %d %s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.Bytes()
	if len(raw) > 1024 {
		t.Fatalf("response exceeded maxResultBytes 1024: got %d", len(raw))
	}
	if !utf8.Valid(raw) {
		t.Fatalf("response is not valid UTF-8 after truncation")
	}
	body := string(raw)
	if strings.ContainsRune(body, utf8.RuneError) {
		t.Fatalf("truncated UTF-8 body contains replacement rune U+FFFD: %s", body)
	}

	sentinels := []string{
		"TYPED_PEM_SECRET_BODY_441",
		"TYPED_PASS_SECRET_441",
		"TYPED_PRIVKEY_SECRET_442",
		"TYPED_SUB_PASS_443",
		"TYPED_SUB_Q_444",
		"TYPED_URL_PASS_445",
		"TYPED_URL_Q_446",
		"TYPED_TOKEN_44778899",
		"TYPED_BEARER_448899",
		"TYPED_MAP_SECRET_449",
		"TYPED_LABEL_PASS_450",
		"TYPED_LABEL_KEY_451",
		"TYPED_SLICE_PASS_452",
		"TYPED_SLICE_TOK_453344",
	}
	for _, s := range sentinels {
		if strings.Contains(body, s) {
			t.Fatalf("typed value redaction leaked sentinel %q in body: %s", s, body)
		}
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal sanitized body: %v", err)
	}
	if trunc, _ := parsed["truncated"].(bool); !trunc {
		t.Fatalf("expected truncated=true under 1024-byte cap, got: %s", body)
	}
	longUTF8, _ := parsed["long_utf8"].(string)
	if !strings.HasSuffix(longUTF8, "...(truncated)") || !strings.HasPrefix(longUTF8, "家庭网络诊断多字节摘要") {
		t.Fatalf("expected long_utf8 to be truncated cleanly by rune, got %q", longUTF8)
	}
	if !utf8.ValidString(longUTF8) || strings.ContainsRune(longUTF8, utf8.RuneError) {
		t.Fatalf("truncated long_utf8 has broken UTF-8: %q", longUTF8)
	}

	// 同时验证大体积上限下不截断时，敏感键已被移除而非仅因裁剪消失。
	envFull := setupMCPTestEnvWithRateLimit(t, mcp.Readers{
		Diagnostics: &stubDiagReader{profile: typedPayload},
	}, 60, mcp.MaxResultBytes)
	createFull := envFull.doJSON(http.MethodPost, "/api/mcp/tokens", envFull.adminTok, map[string]any{
		"name":                     "typed-redact-full",
		"categories":               []string{mcp.CategoryDiagnostics},
		"acknowledge_data_sharing": true,
	})
	var createdFull mcp.CreateTokenResult
	_ = json.Unmarshal(createFull.Body.Bytes(), &createdFull)

	recFull := envFull.doJSON(http.MethodPost, "/api/mcp/v1/tools/get_network_profile/call", createdFull.PlaintextToken, map[string]any{})
	if recFull.Code != http.StatusOK {
		t.Fatalf("full get_network_profile = %d %s", recFull.Code, recFull.Body.String())
	}
	fullBody := recFull.Body.String()
	for _, s := range sentinels {
		if strings.Contains(fullBody, s) {
			t.Fatalf("untruncated typed value leaked sentinel %q in body: %s", s, fullBody)
		}
	}
	var fullParsed map[string]any
	_ = json.Unmarshal(recFull.Body.Bytes(), &fullParsed)
	te, _ := fullParsed["typed_entry"].(map[string]any)
	det, _ := te["detail"].(map[string]any)
	for _, removedKey := range []string{"password", "private_key", "subscription_url"} {
		if _, exists := det[removedKey]; exists {
			t.Fatalf("expected sensitive key %q to be stripped from typed struct, got %+v", removedKey, det)
		}
	}
}

// TestMCPRateLimitPrecedesCategoryAuthAndCoversToolsList 验证限流先于类别鉴权执行，并覆盖 GET /api/mcp/v1/tools。
func TestMCPRateLimitPrecedesCategoryAuthAndCoversToolsList(t *testing.T) {
	t.Parallel()

	env := setupMCPTestEnvWithRateLimit(t, mcp.Readers{
		Diagnostics: &stubDiagReader{profile: map[string]any{"nat_type": "public"}},
		Link:        &stubLinkReader{status: map[string]any{"enabled": true}},
	}, 3, 0)

	createRec := env.doJSON(http.MethodPost, "/api/mcp/tokens", env.adminTok, map[string]any{
		"name":                     "diag-limited",
		"categories":               []string{mcp.CategoryDiagnostics},
		"acknowledge_data_sharing": true,
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create token = %d %s", createRec.Code, createRec.Body.String())
	}
	var created mcp.CreateTokenResult
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	tok := created.PlaintextToken

	// 1. 连续调用未授权类别工具：前 3 次消耗配额返回 403，第 4 次起在类别检查之前被限流返回 429。
	for i := 0; i < 3; i++ {
		rec := env.doJSON(http.MethodPost, "/api/mcp/v1/tools/get_link_status/call", tok, map[string]any{})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("forbidden call #%d = %d, want 403", i+1, rec.Code)
		}
	}
	rec4 := env.doJSON(http.MethodPost, "/api/mcp/v1/tools/get_link_status/call", tok, map[string]any{})
	if rec4.Code != http.StatusTooManyRequests {
		t.Fatalf("4th forbidden call = %d, want 429 (rate limit must run before category check): %s", rec4.Code, rec4.Body.String())
	}
	if rec4.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// 2. 推进时间窗口后，GET /api/mcp/v1/tools 同样受每分钟配额限制。
	env.Advance(61 * time.Second)
	for i := 0; i < 3; i++ {
		rec := env.doJSON(http.MethodGet, "/api/mcp/v1/tools", tok, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("tools list #%d = %d, want 200", i+1, rec.Code)
		}
	}
	list4 := env.doJSON(http.MethodGet, "/api/mcp/v1/tools", tok, nil)
	if list4.Code != http.StatusTooManyRequests {
		t.Fatalf("4th GET /api/mcp/v1/tools = %d, want 429: %s", list4.Code, list4.Body.String())
	}
	if list4.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on rate-limited GET /api/mcp/v1/tools")
	}
}

// TestMCPRejectedRequestsDeduplicateAuditLogs 验证持续超限与越权请求按 token+来源去重写入审计日志，行数严格有界。
func TestMCPRejectedRequestsDeduplicateAuditLogs(t *testing.T) {
	t.Parallel()

	env := setupMCPTestEnvWithRateLimit(t, mcp.Readers{
		Diagnostics: &stubDiagReader{profile: map[string]any{"nat_type": "public"}},
		Link:        &stubLinkReader{status: map[string]any{"enabled": true}},
	}, 2, 0)

	createRec := env.doJSON(http.MethodPost, "/api/mcp/tokens", env.adminTok, map[string]any{
		"name":                     "burst-reject-tok",
		"categories":               []string{mcp.CategoryDiagnostics},
		"acknowledge_data_sharing": true,
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create token = %d %s", createRec.Code, createRec.Body.String())
	}
	var created mcp.CreateTokenResult
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	tok := created.PlaintextToken

	// 同一 token + 来源 IP 在 1 分钟窗口内发送 25 次未授权调用（前 2 次 403，后 23 次 429）与 25 次超限 tools list（25 次 429）。
	for i := 0; i < 25; i++ {
		rec := env.doJSONFromIP(http.MethodPost, "/api/mcp/v1/tools/get_link_status/call", tok, "192.168.1.50:12345", map[string]any{})
		if i < 2 && rec.Code != http.StatusForbidden {
			t.Fatalf("call #%d = %d, want 403", i+1, rec.Code)
		}
		if i >= 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("call #%d = %d, want 429", i+1, rec.Code)
		}
	}
	for i := 0; i < 25; i++ {
		rec := env.doJSONFromIP(http.MethodGet, "/api/mcp/v1/tools", tok, "192.168.1.50:12345", nil)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("tools list #%d = %d, want 429", i+1, rec.Code)
		}
	}

	logs, total, err := env.auditSvc.QueryStored(context.Background(), audit.StoredQueryFilter{
		ActionPrefix: mcp.AuditActionToolCall,
		Limit:        500,
	})
	if err != nil {
		t.Fatalf("query audit logs: %v", err)
	}
	forbiddenCount := 0
	rateLimitedCount := 0
	for _, entry := range logs {
		code, _ := entry.Detail["error_code"].(string)
		switch code {
		case "forbidden_category":
			forbiddenCount++
		case "rate_limited":
			rateLimitedCount++
		}
	}
	if forbiddenCount != 1 || rateLimitedCount != 1 || total != 2 {
		t.Fatalf("expected bounded deduplicated audit logs (forbidden=1 rate_limited=1 total=2), got forbidden=%d rate_limited=%d total=%d",
			forbiddenCount, rateLimitedCount, total)
	}

	// 来自另一个来源 IP 的超限请求单独记录 1 条（多次仍去重为 1 条）。
	for i := 0; i < 5; i++ {
		rec := env.doJSONFromIP(http.MethodGet, "/api/mcp/v1/tools", tok, "192.168.1.99:54321", nil)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("second IP tools list #%d = %d, want 429", i+1, rec.Code)
		}
	}
	_, total2, err := env.auditSvc.QueryStored(context.Background(), audit.StoredQueryFilter{
		ActionPrefix: mcp.AuditActionToolCall,
		Limit:        500,
	})
	if err != nil {
		t.Fatalf("query audit logs after second IP: %v", err)
	}
	if total2 != 3 {
		t.Fatalf("expected 3 total audit logs after second source IP burst, got %d", total2)
	}

	// 推进 61 秒后，新窗口内的拒绝再次记录且去重。
	env.Advance(61 * time.Second)
	for i := 0; i < 6; i++ {
		_ = env.doJSONFromIP(http.MethodPost, "/api/mcp/v1/tools/get_link_status/call", tok, "192.168.1.50:12345", map[string]any{})
	}
	_, total3, err := env.auditSvc.QueryStored(context.Background(), audit.StoredQueryFilter{
		ActionPrefix: mcp.AuditActionToolCall,
		Limit:        500,
	})
	if err != nil {
		t.Fatalf("query audit logs after window advance: %v", err)
	}
	if total3 != 5 {
		t.Fatalf("expected 5 total audit logs after next minute window (3 + 1 forbidden + 1 rate_limited), got %d", total3)
	}
}
