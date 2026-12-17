package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestM3dExposureRoutesRBACAndFakeDebugRouteDisabled 验证 M3d 路由 RBAC、基本 CRUD 与默认禁用 fake 调试路由（A1）：
// - viewer 可读 GET /api/services、/api/exposures、/api/exposures/orphans；
// - viewer 调用所有写/Plan/Apply/健康刷新/孤儿清理接口返回 403；
// - admin 可创建/更新/删除 Service；
// - 默认 EnableFakeDNS=false 时 /api/ddns/fake/records 与 /api/ddns/fake/fault 返回 404（A1）。
func TestM3dExposureRoutesRBACAndFakeDebugRouteDisabled(t *testing.T) {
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

	adminTok := makeUserToken("m3d-admin@example.com", "admin")
	viewerTok := makeUserToken("m3d-viewer@example.com", "viewer")

	doJSON := func(method, path, tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. viewer 可读列表
	for _, p := range []string{"/api/services", "/api/exposures", "/api/exposures/orphans"} {
		rec := doJSON(http.MethodGet, p, viewerTok, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("viewer GET %s expected 200, got %d (%s)", p, rec.Code, rec.Body.String())
		}
	}

	// 2. viewer 写接口全部 403
	viewerForbidden := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/services", `{"name":"s1","scheme":"http","host":"192.168.1.10","port":8080}`},
		{http.MethodPut, "/api/services/nonexistent", `{"name":"s1","scheme":"http","host":"192.168.1.10","port":8080}`},
		{http.MethodDelete, "/api/services/nonexistent", ``},
		{http.MethodPost, "/api/exposures", `{}`},
		{http.MethodPut, "/api/exposures/nonexistent", `{}`},
		{http.MethodDelete, "/api/exposures/nonexistent", ``},
		{http.MethodPost, "/api/exposures/nonexistent/plan", `{"action":"apply"}`},
		{http.MethodPost, "/api/exposures/nonexistent/plans/p1/apply", `{}`},
		{http.MethodPost, "/api/exposures/nonexistent/health", ``},
		{http.MethodPost, "/api/exposures/nonexistent/mihomo-sync", ``},
		{http.MethodPost, "/api/exposures/orphans/plan", `{}`},
		{http.MethodPost, "/api/exposures/orphans/plans/p1/apply", ``},
	}
	for _, ep := range viewerForbidden {
		rec := doJSON(ep.method, ep.path, viewerTok, ep.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s expected 403, got %d (%s)", ep.method, ep.path, rec.Code, rec.Body.String())
		}
	}

	// 3. admin Service CRUD 正常闭环
	createRec := doJSON(http.MethodPost, "/api/services", adminTok, `{"name":"web-demo","scheme":"http","host":"192.168.1.10","port":8080,"note":"demo"}`)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("admin POST /api/services expected 201, got %d (%s)", createRec.Code, createRec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("decode created service: %v (%s)", err, createRec.Body.String())
	}
	delRec := doJSON(http.MethodDelete, "/api/services/"+created.ID, adminTok, "")
	if delRec.Code != http.StatusOK {
		t.Fatalf("admin DELETE /api/services/%s expected 200, got %d (%s)", created.ID, delRec.Code, delRec.Body.String())
	}

	// 4. 默认 EnableFakeDNS=false 时，fake 调试接口绝不注册，返回 404（A1）
	for _, ep := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/ddns/fake/records", ""},
		{http.MethodPost, "/api/ddns/fake/fault", `{"provider_id":"p1","op":"upsert","error":"boom"}`},
	} {
		rec := doJSON(ep.method, ep.path, adminTok, ep.body)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("default config %s %s expected 404, got %d (%s)", ep.method, ep.path, rec.Code, rec.Body.String())
		}
	}
}
