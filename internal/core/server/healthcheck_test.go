package server_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/server"
)

func TestHealthcheckSubcommand(t *testing.T) {
	t.Parallel()

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/health" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":200,"message":"API is healthy.","data":{"version":"v0.1.8"}}`))
	}))
	defer okSrv.Close()

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	badJSONSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`not-json`))
	}))
	defer badJSONSrv.Close()

	// 1. 通过 CLI 执行 healthcheck 必须成功且跳过 bootstrap（不得创建 pb_data）。
	dataDir := filepath.Join(t.TempDir(), "no-bootstrap")
	rt := server.NewRuntime([]string{"healthcheck", "--dir", dataDir, "--url", okSrv.URL + "/api/health"}, nil)
	if err := rt.Execute([]string{"healthcheck", "--dir", dataDir, "--url", okSrv.URL + "/api/health"}); err != nil {
		t.Fatalf("healthcheck expected success, got %v", err)
	}
	if rt.App.IsBootstrapped() {
		t.Fatalf("healthcheck must not bootstrap PocketBase app")
	}

	// 2. 非 200 状态码返回错误。
	if err := server.RunHealthcheck(t.Context(), failSrv.URL+"/api/health", 2*time.Second); err == nil {
		t.Fatalf("expected error on 503 response")
	}

	// 3. 非法 JSON 响应返回错误。
	if err := server.RunHealthcheck(t.Context(), badJSONSrv.URL+"/api/health", 2*time.Second); err == nil {
		t.Fatalf("expected error on invalid JSON response")
	}

	// 4. 非法 URL 返回错误。
	if err := server.RunHealthcheck(t.Context(), "ftp://127.0.0.1:8787/api/health", 2*time.Second); err == nil {
		t.Fatalf("expected error on unsupported scheme")
	}
}
