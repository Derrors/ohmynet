package auth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

func setupAuthTestEnv(t *testing.T, limiter *auth.LoginLimiter) (core.App, *audit.Service, *auth.Service, http.Handler) {
	t.Helper()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	auditSvc := audit.NewService(app, nil)
	authSvc := auth.NewService(app, auditSvc, limiter)
	authSvc.RegisterHooks()

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	se := &core.ServeEvent{App: app, Router: pbRouter}
	authSvc.RegisterRoutes(se)

	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}
	return app, auditSvc, authSvc, mux
}

func TestFirstTimeSetupOnlyAllowedOnce(t *testing.T) {
	_, auditSvc, _, mux := setupAuthTestEnv(t, nil)

	// 初始化前 status 返回 false。
	req := httptest.NewRequest(http.MethodGet, "/api/auth/status", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"initialized":false`) {
		t.Fatalf("expected initialized=false, got %d: %s", rec.Code, rec.Body.String())
	}

	// 首次初始化成功。
	setupPayload := `{"email":"admin@example.com","password":"StrongPassword123!","name":"Admin"}`
	req = httptest.NewRequest(http.MethodPost, "/api/auth/setup", strings.NewReader(setupPayload))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", rec.Code, rec.Body.String())
	}

	var first auth.AuthResult
	if err := json.Unmarshal(rec.Body.Bytes(), &first); err != nil {
		t.Fatalf("unmarshal setup result: %v", err)
	}
	if first.Token == "" || first.User.Email != "admin@example.com" || first.User.Role != auth.RoleAdmin {
		t.Fatalf("unexpected setup result: %+v", first)
	}

	// 初始化后 status 返回 true。
	req = httptest.NewRequest(http.MethodGet, "/api/auth/status", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"initialized":true`) {
		t.Fatalf("expected initialized=true, got %d: %s", rec.Code, rec.Body.String())
	}

	// 第二次调用初始化必须被拒绝（403）。
	req = httptest.NewRequest(http.MethodPost, "/api/auth/setup", strings.NewReader(`{"email":"attacker@example.com","password":"AttackerPassword123!"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on second setup, got %d: %s", rec.Code, rec.Body.String())
	}

	// 校验直接通过 PocketBase 集合接口自注册已被规则禁止（403）。
	req = httptest.NewRequest(http.MethodPost, "/api/collections/users/records", strings.NewReader(`{"email":"rogue@example.com","password":"StrongPassword123!","passwordConfirm":"StrongPassword123!"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on direct users collection create, got %d: %s", rec.Code, rec.Body.String())
	}

	// 校验审计日志已记录 auth.setup。
	logs, err := auditSvc.Query(context.Background(), audit.QueryFilter{Action: audit.ActionAuthSetup})
	if err != nil || logs.TotalItems != 1 {
		t.Fatalf("expected 1 setup audit log, got %+v err=%v", logs, err)
	}
}

func TestConcurrentSetupOnlyCreatesOneAdmin(t *testing.T) {
	_, _, authSvc, _ := setupAuthTestEnv(t, nil)

	var okCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := authSvc.Setup(context.Background(), "192.0.2.1", auth.SetupInput{
				Email:    "admin@example.com",
				Password: "StrongPassword123!",
				Name:     "Admin",
			})
			if err == nil {
				okCount.Add(1)
			}
		}(i)
	}
	wg.Wait()

	if okCount.Load() != 1 {
		t.Fatalf("expected exactly 1 successful concurrent setup, got %d", okCount.Load())
	}
}

func TestLoginAuthAuditAndRateLimit(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	limiter := auth.NewLoginLimiter(auth.LimiterConfig{
		MaxAccountFailures: 3,
		MaxIPFailures:      5,
		FailureWindow:      10 * time.Minute,
		LockoutDuration:    5 * time.Minute,
		Now:                func() time.Time { return now },
	})

	_, auditSvc, authSvc, mux := setupAuthTestEnv(t, limiter)

	if _, err := authSvc.Setup(context.Background(), "192.0.2.10", auth.SetupInput{
		Email:    "admin@example.com",
		Password: "CorrectPassword123!",
		Name:     "Admin",
	}); err != nil {
		t.Fatalf("setup: %v", err)
	}

	// 未登录访问 /api/auth/me 返回 401。
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/auth/me, got %d", rec.Code)
	}

	// 同一账号连续失败 3 次（来自不同 IP）触发账号限流。
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"admin@example.com","password":"wrong-password"}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "192.0.2.1" + string(rune('1'+i)) + ":12345"
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d: %s", i+1, w.Code, w.Body.String())
		}
	}

	// 第 4 次即使用正确密码也应被限流（429）。
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"admin@example.com","password":"CorrectPassword123!"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.0.2.99:12345"
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests after account failures, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// 锁定期过后可正常登录并访问 /api/auth/me 与 /api/auth/logout。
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
		t.Fatalf("unmarshal login: %v", err)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+loginRes.Token)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"email":"admin@example.com"`) {
		t.Fatalf("expected 200 /api/auth/me, got %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.Header.Set("Authorization", "Bearer "+loginRes.Token)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 /api/auth/logout, got %d", rec.Code)
	}

	// 同一 IP 对不同不存在账号连续失败 5 次触发 IP 限流。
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
		t.Fatalf("expected 429 on IP rate limit, got %d: %s", rec.Code, rec.Body.String())
	}

	// 校验审计日志同时记录了登录成功与失败事件。
	okLogs, err := auditSvc.Query(context.Background(), audit.QueryFilter{Action: audit.ActionAuthLoginSuccess})
	if err != nil || okLogs.TotalItems < 1 {
		t.Fatalf("expected login success audit logs, got %+v err=%v", okLogs, err)
	}
	failLogs, err := auditSvc.Query(context.Background(), audit.QueryFilter{Action: audit.ActionAuthLoginFailure})
	if err != nil || failLogs.TotalItems < 4 {
		t.Fatalf("expected login failure audit logs, got %+v err=%v", failLogs, err)
	}
}
