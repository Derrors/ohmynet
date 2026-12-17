package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func setupAuthTestEnv(t *testing.T, limiter *auth.LoginLimiter) (core.App, *audit.Service, *auth.Service, http.Handler, string) {
	t.Helper()
	rootDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(rootDir, "pb_data"))

	auditSvc := audit.NewService(app, nil)
	authSvc := auth.NewService(app, auditSvc, limiter)

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	se := &core.ServeEvent{App: app, Router: pbRouter}
	authSvc.RegisterRoutes(se)

	// 注册一个测试写接口用于验证 RequireRole(RoleAdmin)。
	se.Router.POST("/api/test-admin-write", func(e *core.RequestEvent) error {
		return e.JSON(http.StatusOK, map[string]any{"ok": true})
	}).Bind(auth.RequireUser(), auth.RequireRole(auth.RoleAdmin))

	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}
	return app, auditSvc, authSvc, mux, rootDir
}

func TestFirstTimeSetupRequiresOneTimeToken(t *testing.T) {
	_, auditSvc, authSvc, mux, rootDir := setupAuthTestEnv(t, nil)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	setupToken, tokenPath, err := authSvc.EnsureSetupToken(context.Background(), rootDir, "127.0.0.1:8787", logger)
	if err != nil {
		t.Fatalf("ensure setup token: %v", err)
	}
	if setupToken == "" || tokenPath == "" {
		t.Fatalf("expected non-empty setup token and path")
	}

	// 验证 setup.token 文件权限为 0600，且启动日志仅含路径、绝不含令牌明文或带令牌 URL（M8 D6 / C7）。
	info, err := os.Stat(tokenPath)
	if err != nil {
		t.Fatalf("stat setup.token: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected setup.token perm 0600, got %04o", info.Mode().Perm())
	}
	diskTokenBytes, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatalf("read setup.token: %v", err)
	}
	if strings.TrimSpace(string(diskTokenBytes)) != setupToken {
		t.Fatalf("disk token mismatch")
	}
	if strings.Contains(logBuf.String(), setupToken) {
		t.Fatalf("startup log must NOT contain plaintext setup token: %s", logBuf.String())
	}
	if strings.Contains(logBuf.String(), "?token=") {
		t.Fatalf("startup log must NOT contain token query URL: %s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), tokenPath) {
		t.Fatalf("expected startup log to mention token file path %q, got: %s", tokenPath, logBuf.String())
	}

	// 容器部署场景（S5）：日志读取提示应包含 docker exec 与宿主机 ./data 路径，且仍不含明文令牌。
	t.Run("container read_command hint (M8 R1 S5)", func(t *testing.T) {
		t.Setenv("OHMYNET_IN_CONTAINER", "1")
		var cBuf bytes.Buffer
		cLogger := slog.New(slog.NewTextHandler(&cBuf, nil))
		tok2, _, err := authSvc.EnsureSetupToken(context.Background(), rootDir, "127.0.0.1:8787", cLogger)
		if err != nil {
			t.Fatalf("ensure setup token in container mode: %v", err)
		}
		if strings.Contains(cBuf.String(), tok2) {
			t.Fatalf("container startup log leaked plaintext setup token")
		}
		if !strings.Contains(cBuf.String(), "docker exec ohmynet cat") || !strings.Contains(cBuf.String(), "./data/setup.token") {
			t.Fatalf("expected container read_command hint in log, got: %s", cBuf.String())
		}
		// 恢复外层测试所需的 setupToken
		setupToken = tok2
	})

	// 初始化前 status 返回 false，且响应不含令牌明文。
	req := httptest.NewRequest(http.MethodGet, "/api/auth/status", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"initialized":false`) {
		t.Fatalf("expected initialized=false, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), setupToken) {
		t.Fatalf("/api/auth/status must not leak setup token")
	}

	// 场景 1：回环地址（IPv4 127.0.0.1 与 IPv6 ::1）不带 token 一律被拒绝（403，M8 D6）。
	for _, remoteAddr := range []string{"127.0.0.1:41234", "[::1]:41235"} {
		req = httptest.NewRequest(http.MethodPost, "/api/auth/setup", strings.NewReader(`{"email":"admin@example.com","password":"StrongPassword123!"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = remoteAddr
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("missing token from %s: expected 403, got %d: %s", remoteAddr, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), setupToken) {
			t.Fatalf("error response must not leak setup token")
		}
	}

	// 场景 2：错误 token 被拒绝（403）。
	req = httptest.NewRequest(http.MethodPost, "/api/auth/setup", strings.NewReader(`{"token":"wrong-token-value","email":"admin@example.com","password":"StrongPassword123!"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:41236"
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong token: expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), setupToken) {
		t.Fatalf("wrong token response must not leak setup token")
	}

	// 场景 3：正确 token 初始化成功（201），响应不含 setupToken，且删除 setup.token 文件。
	setupPayload := `{"token":"` + setupToken + `","email":"admin@example.com","password":"StrongPassword123!","name":"Admin"}`
	req = httptest.NewRequest(http.MethodPost, "/api/auth/setup", strings.NewReader(setupPayload))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:41237"
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid token: expected 201 Created, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), setupToken) {
		t.Fatalf("setup success response must not echo setup token")
	}

	var first auth.AuthResult
	if err := json.Unmarshal(rec.Body.Bytes(), &first); err != nil {
		t.Fatalf("unmarshal setup result: %v", err)
	}
	if first.Token == "" || first.User.Email != "admin@example.com" || first.User.Role != auth.RoleAdmin {
		t.Fatalf("unexpected setup result: %+v", first)
	}

	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Fatalf("expected setup.token to be deleted after successful setup, stat err=%v", err)
	}

	// 验证已初始化后再启动 EnsureSetupToken 会清理残留的 setup.token 文件且不生成新令牌。
	if err := os.WriteFile(tokenPath, []byte("stale-leftover-token\n"), 0o600); err != nil {
		t.Fatalf("write stale setup.token: %v", err)
	}
	var logBuf2 bytes.Buffer
	tok2, path2, err := authSvc.EnsureSetupToken(context.Background(), rootDir, "127.0.0.1:8787", slog.New(slog.NewTextHandler(&logBuf2, nil)))
	if err != nil || tok2 != "" || path2 != "" {
		t.Fatalf("EnsureSetupToken when initialized = (%q, %q, %v), want empty/nil", tok2, path2, err)
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Fatalf("expected stale setup.token to be removed when already initialized, stat err=%v", err)
	}

	// 场景 4：初始化成功后再次使用同一 token 必须被拒绝（403）。
	req = httptest.NewRequest(http.MethodPost, "/api/auth/setup", strings.NewReader(`{"token":"`+setupToken+`","email":"attacker@example.com","password":"AttackerPassword123!"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("reuse token after setup: expected 403, got %d: %s", rec.Code, rec.Body.String())
	}

	// 校验直接通过 PocketBase 集合接口自注册与原生密码登录均被禁用（403）。
	req = httptest.NewRequest(http.MethodPost, "/api/collections/users/records", strings.NewReader(`{"email":"rogue@example.com","password":"StrongPassword123!","passwordConfirm":"StrongPassword123!"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on direct users create, got %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/collections/users/auth-with-password", strings.NewReader(`{"identity":"admin@example.com","password":"StrongPassword123!"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on disabled native PasswordAuth endpoint, got %d: %s", rec.Code, rec.Body.String())
	}

	// 校验审计日志已记录失败与成功的 auth.setup 且不含 token 明文。
	logs, err := auditSvc.Query(context.Background(), audit.QueryFilter{Action: audit.ActionAuthSetup})
	if err != nil || logs.TotalItems < 3 {
		t.Fatalf("expected >=3 setup audit logs (2 invalid + 1 ok), got %+v err=%v", logs, err)
	}
	logsJSON, _ := json.Marshal(logs.Items)
	if strings.Contains(string(logsJSON), setupToken) || strings.Contains(string(logsJSON), "wrong-token-value") {
		t.Fatalf("audit log must not record setup token values")
	}
}

func ensureTestSetupToken(t *testing.T, authSvc *auth.Service, rootDir string) string {
	t.Helper()
	tok, _, err := authSvc.EnsureSetupToken(context.Background(), rootDir, "127.0.0.1:8787", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("EnsureSetupToken: %v", err)
	}
	return tok
}

func TestConcurrentSetupOnlyCreatesOneAdmin(t *testing.T) {
	_, _, authSvc, _, rootDir := setupAuthTestEnv(t, nil)
	setupTok := ensureTestSetupToken(t, authSvc, rootDir)

	var okCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := authSvc.Setup(context.Background(), "192.0.2.1", auth.SetupInput{
				Token:    setupTok,
				Email:    "admin@example.com",
				Password: "StrongPassword123!",
				Name:     "Admin",
			})
			if err == nil {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()

	if okCount.Load() != 1 {
		t.Fatalf("expected exactly 1 successful concurrent setup, got %d", okCount.Load())
	}
}

func TestSetupRateLimitPerIP(t *testing.T) {
	_, _, authSvc, mux, rootDir := setupAuthTestEnv(t, nil)
	setupTok := ensureTestSetupToken(t, authSvc, rootDir)
	authSvc.SetSetupLimiter(auth.NewLoginLimiter(auth.LimiterConfig{
		MaxIPFailures:   3,
		FailureWindow:   10 * time.Minute,
		LockoutDuration: 5 * time.Minute,
	}))

	// 同一 IP 并发发送 10 次错误 token 请求，最多 3 次进入校验返回 403，其余返回 429 并携带 Retry-After。
	const total = 10
	var count403, count429 atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req := httptest.NewRequest(http.MethodPost, "/api/auth/setup", strings.NewReader(`{"token":"wrong-token","email":"admin@example.com","password":"StrongPassword123!"}`))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = "192.0.2.88:4444"
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusForbidden:
				count403.Add(1)
			case http.StatusTooManyRequests:
				if rec.Header().Get("Retry-After") == "" {
					t.Errorf("expected Retry-After header on 429")
				}
				count429.Add(1)
			default:
				t.Errorf("unexpected status %d: %s", rec.Code, rec.Body.String())
			}
		}()
	}
	close(start)
	wg.Wait()

	if count403.Load() != 3 || count429.Load() != total-3 {
		t.Fatalf("expected 3 x 403 and %d x 429, got 403=%d 429=%d", total-3, count403.Load(), count429.Load())
	}

	// 另一来源 IP 仍可凭正确 token 完成初始化。
	req := httptest.NewRequest(http.MethodPost, "/api/auth/setup", strings.NewReader(`{"token":"`+setupTok+`","email":"admin@example.com","password":"StrongPassword123!"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.0.2.89:5555"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected setup from different IP to succeed with 201, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestConcurrentLoginRateLimitIsAtomic(t *testing.T) {
	const accountThreshold = 5
	limiter := auth.NewLoginLimiter(auth.LimiterConfig{
		MaxAccountFailures: accountThreshold,
		MaxIPFailures:      100,
		FailureWindow:      15 * time.Minute,
		LockoutDuration:    15 * time.Minute,
	})
	_, _, authSvc, mux, rootDir := setupAuthTestEnv(t, limiter)
	setupTok := ensureTestSetupToken(t, authSvc, rootDir)

	if _, _, err := authSvc.Setup(context.Background(), "192.0.2.1", auth.SetupInput{
		Token:    setupTok,
		Email:    "admin@example.com",
		Password: "CorrectPassword123!",
		Name:     "Admin",
	}); err != nil {
		t.Fatal(err)
	}

	// 并发发送 30 个错误密码请求：实际进入密码校验（返回 401）的次数绝不能超过阈值 5，其余均应直接返回 429。
	const total = 30
	var count401, count429 atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"admin@example.com","password":"wrong-password"}`))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = "192.0.2.42:5555"
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusUnauthorized:
				count401.Add(1)
			case http.StatusTooManyRequests:
				count429.Add(1)
			default:
				t.Errorf("unexpected status %d: %s", rec.Code, rec.Body.String())
			}
		}()
	}
	close(start)
	wg.Wait()

	if count401.Load() > accountThreshold {
		t.Fatalf("TOCTOU race detected: %d concurrent requests reached password check, threshold is %d", count401.Load(), accountThreshold)
	}
	if count401.Load() != accountThreshold || count429.Load() != total-accountThreshold {
		t.Fatalf("expected %d x 401 and %d x 429, got 401=%d 429=%d", accountThreshold, total-accountThreshold, count401.Load(), count429.Load())
	}
}

func TestLoginLockoutExpiryAndLogoutRevokesToken(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	limiter := auth.NewLoginLimiter(auth.LimiterConfig{
		MaxAccountFailures: 3,
		MaxIPFailures:      5,
		FailureWindow:      10 * time.Minute,
		LockoutDuration:    5 * time.Minute,
		Now:                func() time.Time { return now },
	})

	_, auditSvc, authSvc, mux, rootDir := setupAuthTestEnv(t, limiter)
	setupTok := ensureTestSetupToken(t, authSvc, rootDir)

	if _, _, err := authSvc.Setup(context.Background(), "192.0.2.10", auth.SetupInput{
		Token:    setupTok,
		Email:    "admin@example.com",
		Password: "CorrectPassword123!",
		Name:     "Admin",
	}); err != nil {
		t.Fatalf("setup: %v", err)
	}

	// 同一账号连续失败 3 次后触发限流。
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"admin@example.com","password":"wrong-password"}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "192.0.2.1" + string(rune('1'+i)) + ":12345"
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, w.Code)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"admin@example.com","password":"CorrectPassword123!"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.0.2.99:12345"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d", rec.Code)
	}

	// 锁定期过后登录成功。
	now = now.Add(6 * time.Minute)
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"admin@example.com","password":"CorrectPassword123!"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.0.2.99:12345"
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after lockout expiry, got %d: %s", rec.Code, rec.Body.String())
	}
	var loginRes auth.AuthResult
	if err := json.Unmarshal(rec.Body.Bytes(), &loginRes); err != nil {
		t.Fatal(err)
	}

	// 登出后轮换 tokenKey，旧 token 必须立即失效（返回 401）。
	req = httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.Header.Set("Authorization", "Bearer "+loginRes.Token)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 logout, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+loginRes.Token)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected old token to be revoked (401) after logout, got %d", rec.Code)
	}

	// 同一 IP 对不存在账号连续失败 5 次触发 IP 限流。
	for i := 0; i < 5; i++ {
		body := `{"email":"user` + string(rune('a'+i)) + `@example.com","password":"bad"}`
		r := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "198.51.100.77:5555"
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("ip attempt %d: expected 401, got %d", i+1, w.Code)
		}
	}
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"admin@example.com","password":"CorrectPassword123!"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "198.51.100.77:5555"
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on IP rate limit, got %d", rec.Code)
	}

	okLogs, _ := auditSvc.Query(context.Background(), audit.QueryFilter{Action: audit.ActionAuthLoginSuccess})
	failLogs, _ := auditSvc.Query(context.Background(), audit.QueryFilter{Action: audit.ActionAuthLoginFailure})
	if okLogs.TotalItems < 1 || failLogs.TotalItems < 4 {
		t.Fatalf("expected login success/failure audits, got ok=%d fail=%d", okLogs.TotalItems, failLogs.TotalItems)
	}
}

func TestRoleRBACFailClosedAndRejectsSuperuserOnBusinessAPI(t *testing.T) {
	app, _, _, mux, _ := setupAuthTestEnv(t, nil)

	usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatal(err)
	}

	makeUser := func(email, role string) string {
		u := core.NewRecord(usersCol)
		u.SetEmail(email)
		u.SetPassword("StrongPass123!")
		if role != "" {
			u.Set("role", role)
		}
		if err := app.Save(u); err != nil {
			t.Fatal(err)
		}
		tok, err := u.NewAuthToken()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	adminToken := makeUser("admin@example.com", auth.RoleAdmin)
	viewerToken := makeUser("viewer@example.com", auth.RoleViewer)
	emptyRoleToken := makeUser("norole@example.com", "")

	// role 为空的用户在 /api/auth/me 中必须按 viewer 返回（fail-closed）。
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+emptyRoleToken)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty-role /api/auth/me status = %d", rec.Code)
	}
	var me auth.UserInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me.Role != auth.RoleViewer {
		t.Fatalf("expected empty role to fail-closed as viewer, got %q", me.Role)
	}

	// viewer 与空角色调用管理员写接口返回 403；admin 返回 200。
	for _, tc := range []struct {
		name  string
		token string
		want  int
	}{
		{"admin_write", adminToken, http.StatusOK},
		{"viewer_write", viewerToken, http.StatusForbidden},
		{"empty_role_write", emptyRoleToken, http.StatusForbidden},
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/test-admin-write", nil)
		r.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("%s: expected %d, got %d: %s", tc.name, tc.want, w.Code, w.Body.String())
		}
	}

	// PocketBase superuser token 调用业务 API 返回 403（身份隔离）。
	suCol, err := app.FindCollectionByNameOrId(core.CollectionNameSuperusers)
	if err != nil {
		t.Fatal(err)
	}
	su := core.NewRecord(suCol)
	su.SetEmail("super@example.com")
	su.SetPassword("SuperPass123!")
	if err := app.Save(su); err != nil {
		t.Fatal(err)
	}
	suToken, err := su.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	for _, ep := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/auth/me"},
		{http.MethodPost, "/api/test-admin-write"},
	} {
		r := httptest.NewRequest(ep.method, ep.path, nil)
		r.Header.Set("Authorization", "Bearer "+suToken)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("superuser on %s %s: expected 403, got %d: %s", ep.method, ep.path, w.Code, w.Body.String())
		}
	}
}

func TestAuthUserHelpersAndTokenKeyLookup(t *testing.T) {
	app := pbtest.NewApp(t)
	authSvc := auth.NewService(app, nil, nil)

	usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatalf("find users: %v", err)
	}
	viewer := core.NewRecord(usersCol)
	viewer.SetEmail("viewer-helper@example.com")
	viewer.SetPassword("StrongPass123!")
	viewer.Set("role", auth.RoleViewer)
	if err := app.Save(viewer); err != nil {
		t.Fatalf("save viewer: %v", err)
	}

	admin := core.NewRecord(usersCol)
	admin.SetEmail("admin-helper@example.com")
	admin.SetPassword("StrongPass123!")
	admin.Set("role", auth.RoleAdmin)
	if err := app.Save(admin); err != nil {
		t.Fatalf("save admin: %v", err)
	}

	suCol, err := app.FindCollectionByNameOrId(core.CollectionNameSuperusers)
	if err != nil {
		t.Fatalf("find superusers: %v", err)
	}
	su := core.NewRecord(suCol)
	su.SetEmail("su-helper@example.com")
	su.SetPassword("StrongPass123!")
	if err := app.Save(su); err != nil {
		t.Fatalf("save superuser: %v", err)
	}

	// IsAuthenticatedUser 接受 users 集合的 viewer 与 admin，拒绝未认证与 superuser。
	if auth.IsAuthenticatedUser(nil) {
		t.Fatal("nil event must not be authenticated user")
	}
	if auth.IsAuthenticatedUser(&core.RequestEvent{}) {
		t.Fatal("nil auth must not be authenticated user")
	}
	if auth.IsAuthenticatedUser(&core.RequestEvent{Auth: su}) {
		t.Fatal("superuser must not pass IsAuthenticatedUser")
	}
	if !auth.IsAuthenticatedUser(&core.RequestEvent{Auth: viewer}) {
		t.Fatal("viewer must pass IsAuthenticatedUser")
	}
	if !auth.IsAuthenticatedUser(&core.RequestEvent{Auth: admin}) {
		t.Fatal("admin must pass IsAuthenticatedUser")
	}
	if auth.IsAdmin(&core.RequestEvent{Auth: viewer}) || auth.IsAdmin(&core.RequestEvent{Auth: su}) {
		t.Fatal("viewer and superuser must not pass IsAdmin")
	}
	if !auth.IsAdmin(&core.RequestEvent{Auth: admin}) {
		t.Fatal("admin must pass IsAdmin")
	}

	// authSvc.LookupUserTokenKey 必须准确区分：已存在用户、不存在用户（sql.ErrNoRows -> exists=false, err=nil）与底层数据库故障（err!=nil）。
	tk, ok, err := authSvc.LookupUserTokenKey(viewer.Id)
	if err != nil || !ok || tk != viewer.TokenKey() {
		t.Fatalf("lookup existing user: got (%q, %v, %v), want (%q, true, nil)", tk, ok, err, viewer.TokenKey())
	}
	if tk, ok, err := authSvc.LookupUserTokenKey("nonexistent-user-id"); err != nil || ok || tk != "" {
		t.Fatalf("lookup missing user: got (%q, %v, %v), want (\"\", false, nil)", tk, ok, err)
	}
	if tk, ok, err := authSvc.LookupUserTokenKey(su.Id); err != nil || ok || tk != "" {
		t.Fatalf("lookup superuser ID must not match users collection: got (%q, %v, %v)", tk, ok, err)
	}

	// nil receiver / 未初始化 app 必须返回明确错误，绝不伪装成「用户不存在/会话已吊销」。
	var nilSvc *auth.Service
	if _, ok, err := nilSvc.LookupUserTokenKey(viewer.Id); err == nil || ok {
		t.Fatalf("nil auth service lookup must return error, got ok=%v err=%v", ok, err)
	}
}
