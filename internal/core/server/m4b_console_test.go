package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/coder/websocket"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"gopkg.in/yaml.v3"
)

func createTestUserWithToken(t *testing.T, app core.App, email, role string) (*core.Record, string) {
	t.Helper()
	col, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatalf("find users collection: %v", err)
	}
	rec := core.NewRecord(col)
	rec.SetEmail(email)
	rec.SetPassword("StrongPass123!")
	rec.Set("role", role)
	if err := app.Save(rec); err != nil {
		t.Fatalf("save user %s: %v", email, err)
	}
	tok, err := rec.NewAuthToken()
	if err != nil {
		t.Fatalf("create auth token for %s: %v", email, err)
	}
	return rec, tok
}

func doJSONReq(t *testing.T, baseURL, method, path, bearer string, body any) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, baseURL+path, reader)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	directClient := &http.Client{Transport: &http.Transport{}}
	defer directClient.CloseIdleConnections()
	resp, err := directClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

// TestM4bConsoleFullStackWhitelistRBACLogsAndSelectApply 覆盖 M4b 控制台全栈验收点：
//   - §6 #2: full 模式下通过控制台切换 Selector 后再执行 Apply，新选中的节点保持不变；
//   - §6 #5: 实时日志 WS 票据、同源、禁 ?token=、级别校验、URL 脱敏哨兵、会话吊销断连；
//   - §6 #6: 响应字段白名单哨兵（server、password、uuid、upstream provider URL、controller secret 绝不出现）；
//   - §6 #11: RBAC（viewer 可读、所有写接口 403；admin 正常操作）。
func TestM4bConsoleFullStackWhitelistRBACLogsAndSelectApply(t *testing.T) {
	t.Parallel()
	const (
		sentinelCtrlSecret  = "SENTINEL_CTRL_SECRET_9911"
		sentinelNodeServer  = "203.0.113.88"
		sentinelNodePass    = "SENTINEL_NODE_PASS_8822"
		sentinelNodeUUID    = "11111111-2222-3333-4444-SENTINEL8833"
		sentinelUpstreamTok = "SENTINEL_UPSTREAM_SUB_TOK_7744"
		sentinelLogURLTok   = "SENTINEL_LOG_URL_TOK_6655"
	)

	tmpDir := t.TempDir()
	cfgDir := filepath.Join(tmpDir, "mihomo")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	initialYAML := fmt.Sprintf(`mixed-port: 7890
external-controller: 127.0.0.1:9090
secret: %s
proxies:
  - name: Node-A
    type: ss
    server: %s
    port: 443
    cipher: aes-128-gcm
    password: %s
  - name: Node-B
    type: vmess
    server: %s
    port: 8443
    uuid: %s
    alterId: 0
    cipher: auto
proxy-providers:
  sub-http:
    type: http
    url: https://sub.example.com/feed?token=%s
    path: ./providers/sub-http.yaml
    interval: 3600
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - Node-A
      - Node-B
      - DIRECT
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - MATCH,DIRECT
`, sentinelCtrlSecret, sentinelNodeServer, sentinelNodePass, sentinelNodeServer, sentinelNodeUUID, sentinelUpstreamTok)
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 启动模拟 mihomo controller（含全套敏感哨兵字段与 /logs WS）
	var (
		mu              sync.Mutex
		selectedNow     = "Node-A"
		ruleCount       = 2
		httpProvCount   = 2
		reloadCount     = 0
		closedConnIDs   []string
		closedAllCalled = false
		logPushCh       = make(chan string, 8)
	)
	fakeCtrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+sentinelCtrlSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			mu.Lock()
			now := selectedNow
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proxies": map[string]any{
					"PROXY": map[string]any{
						"name":  "PROXY",
						"type":  "Selector",
						"now":   now,
						"all":   []string{"Node-A", "Node-B", "DIRECT"},
						"alive": true,
					},
					"Node-A": map[string]any{
						"name":     "Node-A",
						"type":     "Shadowsocks",
						"server":   sentinelNodeServer,
						"port":     443,
						"password": sentinelNodePass,
						"udp":      true,
						"alive":    true,
						"history":  []map[string]any{{"delay": 38}},
					},
					"Node-B": map[string]any{
						"name":    "Node-B",
						"type":    "VMess",
						"server":  sentinelNodeServer,
						"port":    8443,
						"uuid":    sentinelNodeUUID,
						"udp":     false,
						"alive":   true,
						"history": []map[string]any{{"delay": 64}},
					},
				},
			})

		case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			selectedNow = body.Name
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodGet && r.URL.Path == "/proxies/Node-A/delay":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"delay": 33})

		case r.Method == http.MethodGet && r.URL.Path == "/group/PROXY/delay":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"Node-A": 33, "Node-B": 57})

		case r.Method == http.MethodGet && r.URL.Path == "/providers/proxies":
			mu.Lock()
			cnt := httpProvCount
			mu.Unlock()
			nodes := make([]map[string]any, cnt)
			for i := 0; i < cnt; i++ {
				nodes[i] = map[string]any{
					"name":     fmt.Sprintf("http-node-%d", i+1),
					"type":     "Shadowsocks",
					"server":   sentinelNodeServer,
					"password": sentinelNodePass,
					"alive":    true,
					"history":  []map[string]any{{"delay": 20 + i}},
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"providers": map[string]any{
					"sub-http": map[string]any{
						"name":        "sub-http",
						"vehicleType": "HTTP",
						"updatedAt":   "2026-12-11T10:00:00Z",
						"url":         "https://sub.example.com/feed?token=" + sentinelUpstreamTok,
						"secret":      sentinelCtrlSecret,
						"proxies":     nodes,
					},
					"local-file": map[string]any{
						"name":        "local-file",
						"vehicleType": "File",
						"updatedAt":   "2026-12-11T10:00:00Z",
						"proxies":     []map[string]any{{"name": "Node-A", "type": "Shadowsocks", "alive": true}},
					},
				},
			})

		case r.Method == http.MethodPut && r.URL.Path == "/providers/proxies/sub-http":
			mu.Lock()
			httpProvCount = 4
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodGet && r.URL.Path == "/providers/proxies/sub-http/healthcheck":
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"downloadTotal": 2048,
				"uploadTotal":   512,
				"connections": []map[string]any{
					{
						"id":          "conn-live-1",
						"upload":      100,
						"download":    400,
						"start":       "2026-12-11T10:00:00Z",
						"chains":      []string{"Node-B", "PROXY"},
						"rule":        "DOMAIN-SUFFIX",
						"rulePayload": "example.com",
						"metadata": map[string]any{
							"network":         "tcp",
							"type":            "HTTP",
							"sourceIP":        "192.168.1.25",
							"sourcePort":      "54321",
							"destinationIP":   "198.51.100.20",
							"destinationPort": "443",
							"host":            "web.example.com",
							"inboundUser":     sentinelNodePass, // 不在白名单中，绝不得出现在响应中
						},
					},
				},
			})

		case r.Method == http.MethodDelete && r.URL.Path == "/connections/conn-live-1":
			mu.Lock()
			closedConnIDs = append(closedConnIDs, "conn-live-1")
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodDelete && r.URL.Path == "/connections":
			mu.Lock()
			closedAllCalled = true
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			var body struct {
				Path string `json:"path"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			raw, err := os.ReadFile(body.Path)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var doc struct {
				Rules []string `yaml:"rules"`
			}
			_ = yaml.Unmarshal(raw, &doc)
			mu.Lock()
			reloadCount++
			ruleCount = len(doc.Rules)
			// 模拟 mihomo 重载时重置为默认节点，检验 Apply 写后恢复会把控制台刚切换的 Node-B 还原回来
			selectedNow = "Node-A"
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodGet && r.URL.Path == "/rules":
			mu.Lock()
			rc := ruleCount
			mu.Unlock()
			rules := make([]map[string]any, rc)
			for i := 0; i < rc; i++ {
				rules[i] = map[string]any{"type": "Domain", "payload": fmt.Sprintf("r%d.example.com", i), "proxy": "DIRECT"}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"rules": rules})

		case r.Method == http.MethodGet && r.URL.Path == "/logs":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			ctx := r.Context()
			_ = c.Write(ctx, websocket.MessageText, []byte(fmt.Sprintf(`{"type":"info","payload":"pull error: https://sub.example.com/secret-path?token=%s failed"}`, sentinelLogURLTok)))
			for {
				select {
				case <-ctx.Done():
					return
				case msg := <-logPushCh:
					_ = c.Write(ctx, websocket.MessageText, []byte(msg))
				}
			}

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fakeCtrl.Close()

	// 启动完整 ohmynet 测试栈（真实 HTTP server）
	app := pbtest.NewAppAt(t, filepath.Join(tmpDir, "pb_data"))

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    tmpDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	svcs, err := server.NewServicesWithOptions(app, mk, nil, server.ServiceOptions{
		DataRootDir: tmpDir,
		SysNet:      staticMCPTestSysNet{},
	})
	if err != nil {
		t.Fatalf("new services: %v", err)
	}
	t.Cleanup(svcs.Stop)
	server.RegisterHooks(svcs)

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	se := &core.ServeEvent{App: app, Router: pbRouter}
	server.RegisterRoutesWithOptions(se, svcs, nil, server.RouteOptions{})
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatalf("build mux: %v", err)
	}
	apiSrv := httptest.NewServer(mux)
	defer apiSrv.Close()

	_, adminTok := createTestUserWithToken(t, app, "admin@example.com", "admin")
	viewerRec, viewerTok := createTestUserWithToken(t, app, "viewer@example.com", "viewer")

	// 创建 controller secret 与 mihomo 实例
	ctx := context.Background()
	secMeta, err := svcs.Secret.Create(ctx, "admin", "192.0.2.1", secret.CreateInput{
		Name:  "ctrl-secret",
		Kind:  secret.KindMihomo,
		Value: sentinelCtrlSecret,
	})
	if err != nil {
		t.Fatalf("create controller secret: %v", err)
	}
	instCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatalf("find mihomo_instances: %v", err)
	}
	inst := core.NewRecord(instCol)
	inst.Set("name", "lab-mihomo")
	inst.Set("controller_url", fakeCtrl.URL)
	inst.Set("secret", secMeta.ID)
	inst.Set("enabled", true)
	inst.Set("manage_config", true)
	inst.Set("config_path", cfgPath)
	inst.Set("reload_path", cfgPath)
	if err := app.Save(inst); err != nil {
		t.Fatalf("save instance: %v", err)
	}

	base := fmt.Sprintf("/api/proxy/instances/%s/console", inst.Id)

	// 1. 响应字段白名单哨兵测试（§6 #6）+ Viewer 只读放行（§6 #11）
	sentinels := []string{sentinelCtrlSecret, sentinelNodeServer, sentinelNodePass, sentinelNodeUUID, sentinelUpstreamTok}
	for _, readPath := range []string{base + "/proxies", base + "/providers", base + "/connections"} {
		resp, raw := doJSONReq(t, apiSrv.URL, http.MethodGet, readPath, viewerTok, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("viewer GET %s status=%d body=%s", readPath, resp.StatusCode, string(raw))
		}
		for _, s := range sentinels {
			if strings.Contains(string(raw), s) {
				t.Fatalf("LEAK in %s: response contained sentinel %q:\n%s", readPath, s, string(raw))
			}
		}
	}

	// 2. RBAC：Viewer 调用所有控制台写操作及设置接口一律 403（§6 #11）
	viewerWriteCases := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPut, base + "/proxies/PROXY", map[string]any{"name": "Node-B"}},
		{http.MethodPost, base + "/proxies/Node-A/delay", map[string]any{"url": "http://example.com/204", "timeout": 2000}},
		{http.MethodPost, base + "/groups/PROXY/delay", map[string]any{"url": "http://example.com/204", "timeout": 2000}},
		{http.MethodPost, base + "/providers/sub-http/refresh", nil},
		{http.MethodPost, base + "/providers/sub-http/healthcheck", nil},
		{http.MethodDelete, base + "/connections/conn-live-1", nil},
		{http.MethodDelete, base + "/connections", map[string]any{"confirm": true}},
		{http.MethodPut, fmt.Sprintf("/api/proxy/instances/%s/settings", inst.Id), map[string]any{"speedtest_url": "http://example.com/204"}},
	}
	for _, tc := range viewerWriteCases {
		resp, raw := doJSONReq(t, apiSrv.URL, tc.method, tc.path, viewerTok, tc.body)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("viewer %s %s expected 403, got %d body=%s", tc.method, tc.path, resp.StatusCode, string(raw))
		}
	}

	// 3. 导入配置并切到 full 模式 -> 控制台切换 PROXY -> Node-B -> 新增一条规则并 Apply -> 切换结果保持为 Node-B（§6 #2）
	if _, err := svcs.Proxy.ImportInstanceConfig(ctx, "admin", "192.0.2.1", inst.Id, proxy.ImportOptions{}); err != nil {
		t.Fatalf("ImportInstanceConfig: %v", err)
	}
	if _, err := svcs.Proxy.SwitchProxyMode(ctx, "admin", "192.0.2.1", inst.Id, proxy.ProxyModeFull); err != nil {
		t.Fatalf("SwitchProxyMode(full): %v", err)
	}

	resp, raw := doJSONReq(t, apiSrv.URL, http.MethodPut, base+"/proxies/PROXY", adminTok, map[string]any{"name": "Node-B"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin select Node-B failed: status=%d body=%s", resp.StatusCode, string(raw))
	}

	ord := 1
	enabled := true
	if _, err := svcs.Proxy.CreateRule(ctx, "admin", "192.0.2.1", inst.Id, proxy.RuleInput{
		Raw:     "DOMAIN,added-after-select.example.com,PROXY",
		Order:   &ord,
		Enabled: &enabled,
	}); err != nil {
		t.Fatalf("CreateRule: %v", err)
	}
	prev, err := svcs.Proxy.PreviewApply(ctx, inst.Id)
	if err != nil || prev.Noop {
		t.Fatalf("PreviewApply expected non-noop, got err=%v noop=%v", err, prev != nil && prev.Noop)
	}
	if _, err := svcs.Proxy.ApplyPlan(ctx, "admin", "192.0.2.1", inst.Id, prev.PlanID); err != nil {
		t.Fatalf("ApplyPlan after console select failed: %v", err)
	}
	mu.Lock()
	afterApplySel := selectedNow
	afterReloadCnt := reloadCount
	mu.Unlock()
	if afterReloadCnt == 0 {
		t.Fatal("expected controller /configs reload to be called during Apply")
	}
	if afterApplySel != "Node-B" {
		t.Fatalf("expected Selector PROXY to preserve console choice 'Node-B' across Apply, got %q", afterApplySel)
	}

	// 4. 管理员执行测速、刷新 HTTP provider（File 被拒）、健康检查、关闭单条与全部连接
	if resp, raw := doJSONReq(t, apiSrv.URL, http.MethodPost, base+"/proxies/Node-A/delay", adminTok, map[string]any{"url": "http://example.com/204", "timeout": 2500}); resp.StatusCode != http.StatusOK {
		t.Fatalf("admin delay proxy failed: %d %s", resp.StatusCode, string(raw))
	}
	if resp, raw := doJSONReq(t, apiSrv.URL, http.MethodPost, base+"/groups/PROXY/delay", adminTok, map[string]any{"url": "http://example.com/204", "timeout": 2500}); resp.StatusCode != http.StatusOK {
		t.Fatalf("admin delay group failed: %d %s", resp.StatusCode, string(raw))
	}
	if resp, raw := doJSONReq(t, apiSrv.URL, http.MethodPost, base+"/providers/local-file/refresh", adminTok, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 refreshing File provider, got %d %s", resp.StatusCode, string(raw))
	}
	if resp, raw := doJSONReq(t, apiSrv.URL, http.MethodPost, base+"/providers/sub-http/refresh", adminTok, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("admin refresh HTTP provider failed: %d %s", resp.StatusCode, string(raw))
	}
	if resp, raw := doJSONReq(t, apiSrv.URL, http.MethodPost, base+"/providers/sub-http/healthcheck", adminTok, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("admin healthcheck provider failed: %d %s", resp.StatusCode, string(raw))
	}
	if resp, raw := doJSONReq(t, apiSrv.URL, http.MethodDelete, base+"/connections/does-not-exist", adminTok, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 closing missing conn, got %d %s", resp.StatusCode, string(raw))
	}
	if resp, raw := doJSONReq(t, apiSrv.URL, http.MethodDelete, base+"/connections/conn-live-1", adminTok, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("admin close conn failed: %d %s", resp.StatusCode, string(raw))
	}
	if resp, raw := doJSONReq(t, apiSrv.URL, http.MethodDelete, base+"/connections", adminTok, map[string]any{"confirm": false}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 close-all without confirm, got %d %s", resp.StatusCode, string(raw))
	}
	if resp, raw := doJSONReq(t, apiSrv.URL, http.MethodDelete, base+"/connections", adminTok, map[string]any{"confirm": true}); resp.StatusCode != http.StatusOK {
		t.Fatalf("admin close-all failed: %d %s", resp.StatusCode, string(raw))
	}
	mu.Lock()
	if len(closedConnIDs) != 1 || closedConnIDs[0] != "conn-live-1" || !closedAllCalled {
		mu.Unlock()
		t.Fatalf("expected fake controller delete calls, got closed=%v all=%v", closedConnIDs, closedAllCalled)
	}
	mu.Unlock()

	// 5. 实时日志 WebSocket：同源校验、禁 ?token=、级别校验、URL 脱敏哨兵、一次性票据与用户会话吊销（§6 #5）
	wsBase := "ws" + strings.TrimPrefix(apiSrv.URL, "http") + base + "/logs/ws"

	// 5a. 禁止 ?token=
	_, rResp, err := websocket.Dial(ctx, wsBase+"?token="+viewerTok, &websocket.DialOptions{
		HTTPClient: apiSrv.Client(),
	})
	if err == nil || (rResp != nil && rResp.StatusCode != http.StatusUnauthorized) {
		t.Fatalf("expected 401 rejecting ?token=, got err=%v resp=%v", err, rResp)
	}

	// 5b. 签发一次性票据（viewer 允许读日志）
	tResp, tRaw := doJSONReq(t, apiSrv.URL, http.MethodPost, base+"/logs/ticket", viewerTok, nil)
	if tResp.StatusCode != http.StatusOK {
		t.Fatalf("issue log ticket failed: %d %s", tResp.StatusCode, string(tRaw))
	}
	var ticketRes proxy.ConsoleLogTicketResponse
	_ = json.Unmarshal(tRaw, &ticketRes)

	// 5c. 跨站 Origin 拒绝（不消耗票据）
	_, rResp, err = websocket.Dial(ctx, wsBase+"?level=info", &websocket.DialOptions{
		HTTPClient:   apiSrv.Client(),
		Subprotocols: []string{"ohmynet-ticket." + ticketRes.Ticket},
		HTTPHeader:   http.Header{"Origin": []string{"https://evil.example.com"}},
	})
	if err == nil || (rResp != nil && rResp.StatusCode != http.StatusForbidden) {
		t.Fatalf("expected 403 rejecting cross-origin WS, got err=%v resp=%v", err, rResp)
	}

	// 5d. 非法 level 拒绝（不消耗票据）
	_, rResp, err = websocket.Dial(ctx, wsBase+"?level=trace", &websocket.DialOptions{
		HTTPClient:   apiSrv.Client(),
		Subprotocols: []string{"ohmynet-ticket." + ticketRes.Ticket},
	})
	if err == nil || (rResp != nil && rResp.StatusCode != http.StatusBadRequest) {
		t.Fatalf("expected 400 rejecting invalid log level, got err=%v resp=%v", err, rResp)
	}

	// 5e. 合法握手成功，收到脱敏后的日志条目（哨兵 URL token 不出现）
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	wsConn, _, err := websocket.Dial(dialCtx, wsBase+"?level=info", &websocket.DialOptions{
		HTTPClient:   apiSrv.Client(),
		Subprotocols: []string{"ohmynet-ticket." + ticketRes.Ticket},
	})
	if err != nil {
		t.Fatalf("console logs ws dial failed: %v", err)
	}
	defer wsConn.CloseNow()

	// 票据已被消费，重复使用应返回 401
	_, rResp, err = websocket.Dial(ctx, wsBase+"?level=info", &websocket.DialOptions{
		HTTPClient:   apiSrv.Client(),
		Subprotocols: []string{"ohmynet-ticket." + ticketRes.Ticket},
	})
	if err == nil || (rResp != nil && rResp.StatusCode != http.StatusUnauthorized) {
		t.Fatalf("expected 401 reusing consumed ticket, got err=%v resp=%v", err, rResp)
	}

	// 读取 snapshot + 带 URL 脱敏的 log 帧
	readDeadline, readCancel := context.WithTimeout(ctx, 5*time.Second)
	defer readCancel()
	gotRedactedLog := false
	for i := 0; i < 4; i++ {
		_, msg, rErr := wsConn.Read(readDeadline)
		if rErr != nil {
			t.Fatalf("read console log ws frame %d: %v", i, rErr)
		}
		text := string(msg)
		if strings.Contains(text, sentinelLogURLTok) || strings.Contains(text, "secret-path") {
			t.Fatalf("LEAK: raw provider URL token appeared in console log WS frame: %s", text)
		}
		if strings.Contains(text, "https://sub.example.com/") && strings.Contains(text, "redacted:") {
			gotRedactedLog = true
			break
		}
	}
	if !gotRedactedLog {
		t.Fatal("expected to receive URL-redacted log entry over console logs WS")
	}

	// 5f. 模拟 viewer 改密/登出刷新 tokenKey -> 活跃控制台日志 WS 应立即断开（4003）
	viewerRec.RefreshTokenKey()
	if err := app.Save(viewerRec); err != nil {
		t.Fatalf("refresh viewer tokenKey: %v", err)
	}
	closeCtx, closeCancel := context.WithTimeout(ctx, 3*time.Second)
	defer closeCancel()
	if _, _, rErr := wsConn.Read(closeCtx); rErr == nil {
		t.Fatal("expected console log WS to close after user tokenKey rotation")
	}
}
