package server_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestM3cAgentAndInboundRoutesRBAC 验证 M3c 新增全部 API 的 RBAC 与系统托管密钥保护：
// - viewer 可读 GET /api/agents、GET /api/netdiag/inbound/local-targets；
// - viewer 调用所有写/触发接口（pair、rotate-token、frps/config、preview、apply、candidate-ports、probe）一律返回 403；
// - 通过 /api/secrets 直接创建 kind=agent 的密钥被拒绝（400）。
func TestM3cAgentAndInboundRoutesRBAC(t *testing.T) {
	t.Parallel()
	app, _, mux := setupServerTestEnv(t)

	usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatal(err)
	}
	makeUserToken := func(email, role string) string {
		rec := core.NewRecord(usersCol)
		rec.SetEmail(email)
		rec.SetPassword("StrongPass123!")
		rec.Set("role", role)
		if err := app.Save(rec); err != nil {
			t.Fatal(err)
		}
		tok, err := rec.NewAuthToken()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	adminTok := makeUserToken("m3c-admin@example.com", "admin")
	viewerTok := makeUserToken("m3c-viewer@example.com", "viewer")

	// 1. viewer 可读列表与本地目标
	for _, path := range []string{"/api/agents", "/api/netdiag/inbound/local-targets"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+viewerTok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("viewer GET %s expected 200, got %d (%s)", path, rec.Code, rec.Body.String())
		}
	}

	// 2. viewer 写接口全部 403
	writeEndpoints := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/agents/pair", `{"name":"x","url":"https://127.0.0.1:9443","spki_sha256":"sha256:aa","pair_code":"x"}`},
		{http.MethodPut, "/api/agents/nonexistent", `{"name":"y"}`},
		{http.MethodDelete, "/api/agents/nonexistent", ``},
		{http.MethodPost, "/api/agents/nonexistent/poll", ``},
		{http.MethodPost, "/api/agents/nonexistent/rotate-token", ``},
		{http.MethodPut, "/api/agents/nonexistent/frps/config", `{}`},
		{http.MethodPost, "/api/agents/nonexistent/frps/preview", ``},
		{http.MethodPost, "/api/agents/nonexistent/frps/apply", `{"plan_id":"p1"}`},
		{http.MethodPost, "/api/agents/nonexistent/frps/snapshots/s1/preview-revert", ``},
		{http.MethodPost, "/api/netdiag/inbound/candidate-ports", `{"ports":[8443]}`},
		{http.MethodPost, "/api/netdiag/inbound/probe", `{"host":"127.0.0.1","port":8443,"mode":"tcp"}`},
	}
	for _, ep := range writeEndpoints {
		req := httptest.NewRequest(ep.method, ep.path, strings.NewReader(ep.body))
		req.Header.Set("Authorization", "Bearer "+viewerTok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s expected 403, got %d (%s)", ep.method, ep.path, rec.Code, rec.Body.String())
		}
	}

	// 3. admin 也不能经 /api/secrets 直接创建系统托管 kind=agent 的密钥
	req := httptest.NewRequest(http.MethodPost, "/api/secrets", bytes.NewBufferString(`{"name":"manual-agent","kind":"agent","value":"secret-123"}`))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/secrets kind=agent expected 403, got %d (%s)", rec.Code, rec.Body.String())
	}
}
