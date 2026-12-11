package server_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestM4bReview1B1ControllerUpstreamErrorsRedactedEverywhere 覆盖 review-1 B1：
//   - 运行时客户端 4 个端点（PUT /providers/proxies/x、GET /providers/proxies/x/healthcheck、
//     PUT /proxies/x、GET /proxies/x/delay）返回 503 且 body 带明文订阅 URL token；
//   - 配置写客户端 PUT /configs 返回 400 且 body 带明文订阅 URL token；
//   - 只读客户端 GET /version 返回 503 且 body 带明文订阅 URL token；
//   - 断言全部哨兵绝不出现在 HTTP 响应、slog 缓冲、audit_logs 中，且对外错误保留 HTTP 状态与脱敏后的 URL 片段。
func TestM4bReview1B1ControllerUpstreamErrorsRedactedEverywhere(t *testing.T) {
	const (
		sentinelRuntime  = "SENTINEL_B1_RUNTIME_TOK_901"
		sentinelConfigs  = "SENTINEL_B1_CONFIGS_TOK_902"
		sentinelReadOnly = "SENTINEL_B1_READONLY_TOK_903"
	)

	tmpDir := t.TempDir()
	cfgDir := filepath.Join(tmpDir, "mihomo")
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	initialYAML := `mixed-port: 7890
mode: rule
proxies:
  - name: NodeA
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: pw-a
proxy-groups:
  - name: x
    type: select
    proxies:
      - NodeA
      - DIRECT
rules:
  - MATCH,x
`
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o640); err != nil {
		t.Fatal(err)
	}

	failVersion := false
	fakeCtrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			if failVersion {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"message":"Get \"http://sub.example.com/s?token=` + sentinelReadOnly + `\": EOF"}`))
				return
			}
			_, _ = w.Write([]byte(`{"version":"1.19.34","meta":true}`))

		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proxies": map[string]any{
					"x": map[string]any{
						"name":  "x",
						"type":  "Selector",
						"now":   "DIRECT",
						"all":   []string{"NodeA", "DIRECT"},
						"alive": true,
					},
					"NodeA": map[string]any{
						"name":  "NodeA",
						"type":  "Shadowsocks",
						"alive": true,
					},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/providers/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"providers": map[string]any{
					"x": map[string]any{
						"name":        "x",
						"vehicleType": "HTTP",
						"proxies":     []any{},
					},
				},
			})

		// 4 个运行时接口均返回 503 且 body 带明文订阅 URL token
		case (r.Method == http.MethodPut && r.URL.Path == "/providers/proxies/x") ||
			(r.Method == http.MethodGet && r.URL.Path == "/providers/proxies/x/healthcheck") ||
			(r.Method == http.MethodPut && r.URL.Path == "/proxies/x") ||
			(r.Method == http.MethodGet && r.URL.Path == "/proxies/x/delay"):
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"message":"Get \"http://sub.example.com/s?token=` + sentinelRuntime + `\": EOF"}`))

		// 配置写客户端 PUT /configs 返回 400 且 body 带明文订阅 URL token
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message":"Get \"http://sub.example.com/s?token=` + sentinelConfigs + `\": EOF"}`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fakeCtrl.Close()

	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(tmpDir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	logBuf := &syncLogBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    tmpDir,
		UseExplicitEnv: true,
		Logger:         logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	svcs, err := server.NewServicesWithOptions(app, mk, logger, server.ServiceOptions{
		DataRootDir: tmpDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svcs.Stop)
	server.RegisterHooks(svcs)

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: app, Router: pbRouter}
	server.RegisterRoutes(se, svcs, nil)
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	apiSrv := httptest.NewServer(mux)
	defer apiSrv.Close()

	_, adminTok := createTestUserWithToken(t, app, "admin-b1@example.com", "admin")

	ctx := context.Background()
	secMeta, err := svcs.Secret.Create(ctx, "admin", "192.0.2.1", secret.CreateInput{
		Name:  "b1-ctrl-secret",
		Kind:  secret.KindMihomo,
		Value: "ctrl-sec-b1",
	})
	if err != nil {
		t.Fatal(err)
	}
	instCol, err := app.FindCollectionByNameOrId(migrations.CollectionMihomoInstances)
	if err != nil {
		t.Fatal(err)
	}
	instRec := core.NewRecord(instCol)
	instRec.Set("name", "b1-mihomo")
	instRec.Set("controller_url", fakeCtrl.URL)
	instRec.Set("secret", secMeta.ID)
	instRec.Set("config_path", cfgPath)
	instRec.Set("reload_path", cfgPath)
	instRec.Set("manage_config", true)
	instRec.Set("proxy_mode", "off")
	instRec.Set("enabled", true)
	if err := app.Save(instRec); err != nil {
		t.Fatal(err)
	}
	instID := instRec.Id

	// 导入并切换到 full 模式，方便随后触发 PUT /configs -> 400
	imp, err := svcs.Proxy.ImportInstanceConfig(ctx, "admin", "192.0.2.1", instID, proxy.ImportOptions{})
	if err != nil || !imp.RoundTripOK {
		t.Fatalf("import: %v %+v", err, imp)
	}
	if _, err := svcs.Proxy.SwitchProxyMode(ctx, "admin", "192.0.2.1", instID, proxy.ProxyModeFull); err != nil {
		t.Fatalf("switch full: %v", err)
	}

	// 1. 测试 4 个运行时控制台端点（全部应返回 502，包含 HTTP 503 与已脱敏 URL，绝不含哨兵）
	runtimeCalls := []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{
			name:   "refresh_provider",
			method: http.MethodPost,
			path:   "/api/proxy/instances/" + instID + "/console/providers/x/refresh",
			body:   map[string]any{},
		},
		{
			name:   "healthcheck_provider",
			method: http.MethodPost,
			path:   "/api/proxy/instances/" + instID + "/console/providers/x/healthcheck",
			body:   map[string]any{},
		},
		{
			name:   "select_proxy",
			method: http.MethodPut,
			path:   "/api/proxy/instances/" + instID + "/console/proxies/x",
			body:   map[string]any{"name": "NodeA"},
		},
		{
			name:   "delay_proxy",
			method: http.MethodPost,
			path:   "/api/proxy/instances/" + instID + "/console/proxies/x/delay",
			body:   map[string]any{"url": "http://example.com/204", "timeout": 2000},
		},
	}

	var allHTTPBodies []string
	for _, tc := range runtimeCalls {
		resp, raw := doJSONReq(t, apiSrv.URL, tc.method, tc.path, adminTok, tc.body)
		bodyStr := string(raw)
		allHTTPBodies = append(allHTTPBodies, bodyStr)
		if resp.StatusCode != http.StatusBadGateway {
			t.Errorf("%s: expected HTTP 502, got %d body=%s", tc.name, resp.StatusCode, bodyStr)
		}
		if strings.Contains(bodyStr, sentinelRuntime) {
			t.Errorf("%s: sentinel leaked in HTTP response: %s", tc.name, bodyStr)
		}
		if !strings.Contains(bodyStr, "HTTP 503") || !strings.Contains(bodyStr, "http://sub.example.com/«redacted:") {
			t.Errorf("%s: expected HTTP 503 + redacted URL in response, got: %s", tc.name, bodyStr)
		}
		if strings.Contains(bodyStr, "mihomo controller returned error status") {
			t.Errorf("%s: browser response should keep only HTTP status and redacted message, got: %s", tc.name, bodyStr)
		}
	}

	// 2. 测试配置写客户端 PUT /configs 返回 400（新增规则 -> Preview -> Apply）
	if _, err := svcs.Proxy.CreateRule(ctx, "admin", "192.0.2.1", instID, proxy.RuleInput{
		Raw:     "DOMAIN-SUFFIX,b1-test.example.com,DIRECT",
		Enabled: boolPtrForTest(true),
	}); err != nil {
		t.Fatalf("create rule: %v", err)
	}
	prevResp, prevRaw := doJSONReq(t, apiSrv.URL, http.MethodPost, "/api/proxy/instances/"+instID+"/preview", adminTok, map[string]any{})
	if prevResp.StatusCode != http.StatusOK {
		t.Fatalf("preview failed (%d): %s", prevResp.StatusCode, string(prevRaw))
	}
	var prevObj struct {
		PlanID string `json:"plan_id"`
	}
	if err := json.Unmarshal(prevRaw, &prevObj); err != nil || prevObj.PlanID == "" {
		t.Fatalf("decode preview plan_id: %v raw=%s", err, string(prevRaw))
	}
	applyResp, applyRaw := doJSONReq(t, apiSrv.URL, http.MethodPost, "/api/proxy/instances/"+instID+"/apply", adminTok, map[string]any{
		"plan_id": prevObj.PlanID,
	})
	applyBody := string(applyRaw)
	allHTTPBodies = append(allHTTPBodies, applyBody)
	if applyResp.StatusCode < 400 {
		t.Fatalf("expected apply to fail on PUT /configs 400, got %d: %s", applyResp.StatusCode, applyBody)
	}
	if strings.Contains(applyBody, sentinelConfigs) {
		t.Errorf("PUT /configs sentinel leaked in apply HTTP response: %s", applyBody)
	}
	if !strings.Contains(applyBody, "http://sub.example.com/«redacted:") {
		t.Errorf("expected redacted URL in apply failure response, got: %s", applyBody)
	}

	// 3. 测试只读客户端 GET /version 返回 503
	failVersion = true
	testResp, testRaw := doJSONReq(t, apiSrv.URL, http.MethodPost, "/api/mihomo/instances/"+instID+"/test", adminTok, map[string]any{})
	testBody := string(testRaw)
	allHTTPBodies = append(allHTTPBodies, testBody)
	if testResp.StatusCode != http.StatusOK {
		t.Fatalf("test instance HTTP status expected 200, got %d: %s", testResp.StatusCode, testBody)
	}
	if strings.Contains(testBody, sentinelReadOnly) {
		t.Errorf("ReadOnlyClient sentinel leaked in test HTTP response: %s", testBody)
	}
	if !strings.Contains(testBody, "HTTP 503") || !strings.Contains(testBody, "http://sub.example.com/«redacted:") {
		t.Errorf("expected HTTP 503 + redacted URL in test instance response, got: %s", testBody)
	}

	// 4. 全量扫描 slog 缓冲与 audit_logs（正向断言脱敏片段存在，负向断言全部哨兵 0 出现）
	logsText := logBuf.String()
	auditRes, err := svcs.Audit.Query(ctx, audit.QueryFilter{Page: 1, PerPage: 200})
	if err != nil {
		t.Fatalf("query audit logs: %v", err)
	}
	auditJSONBytes, _ := json.Marshal(auditRes.Items)
	auditText := string(auditJSONBytes)

	if !strings.Contains(logsText, "http://sub.example.com/«redacted:") {
		t.Errorf("expected slog buffer to contain redacted URL, got:\n%s", logsText)
	}

	for _, sentinel := range []string{sentinelRuntime, sentinelConfigs, sentinelReadOnly} {
		for _, body := range allHTTPBodies {
			if strings.Contains(body, sentinel) {
				t.Errorf("sentinel %q leaked in HTTP response: %s", sentinel, body)
			}
		}
		if strings.Contains(logsText, sentinel) {
			t.Errorf("sentinel %q leaked in slog buffer:\n%s", sentinel, logsText)
		}
		if strings.Contains(auditText, sentinel) {
			t.Errorf("sentinel %q leaked in audit_logs:\n%s", sentinel, auditText)
		}
	}
}

func boolPtrForTest(b bool) *bool { return &b }
