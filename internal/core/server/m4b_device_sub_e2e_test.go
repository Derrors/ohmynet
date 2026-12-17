package server_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	pblogger "ganigeorgiev.com/pocketbase/pocketbase/tools/logger"
)

type pbLogFlusher interface {
	WriteAll(context.Context) error
}

func flushPBLogs(t *testing.T, app core.App) {
	t.Helper()
	if h, ok := app.Logger().Handler().(pbLogFlusher); ok {
		ctx := context.WithValue(context.Background(), pblogger.BlockKey, true)
		if err := h.WriteAll(ctx); err != nil {
			t.Fatalf("flush PocketBase logs: %v", err)
		}
		return
	}
	time.Sleep(150 * time.Millisecond)
}

// waitForPBLogContaining 轮询刷盘并等待指定标记写入 PocketBase _logs 表，
// 避免全量并行测试高负载下 HTTP 客户端先于 activityLogger 后置写日志 goroutine 返回导致的偶发竞态。
func waitForPBLogContaining(t *testing.T, app core.App, needle string, timeout time.Duration) (int, string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		flushPBLogs(t, app)
		count, dump := queryAllPBLogsText(t, app)
		if count > 0 && strings.Contains(dump, needle) {
			return count, dump
		}
		if time.Now().After(deadline) {
			return count, dump
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func sendRawHTTPRequest(t *testing.T, addr, rawReq string) (int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial raw tcp %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write raw request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read raw response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func queryAllPBLogsText(t *testing.T, app core.App) (int, string) {
	t.Helper()
	type logRow struct {
		ID      string `db:"id"`
		Level   int    `db:"level"`
		Message string `db:"message"`
		Data    string `db:"data"`
	}
	var rows []logRow
	if err := app.AuxDB().NewQuery("SELECT id, level, message, data FROM _logs").All(&rows); err != nil {
		t.Fatalf("query _logs table: %v", err)
	}
	var b strings.Builder
	for _, r := range rows {
		b.WriteString(r.Message)
		b.WriteByte(' ')
		b.WriteString(r.Data)
		b.WriteByte('\n')
	}
	return len(rows), b.String()
}

// TestM4bDeviceSubscriptionE2EAndLogsRedaction 覆盖 M4b 按设备订阅端到端验收：
//   - A3：noop Apply 建已部署记录、未 Apply 编辑不影响下发、Apply 后更新、Rollback 后回退、M4a 补建路径、漂移告警、加密不落明文哨兵；
//   - §3.4 / §3.5 / §6 #9：相同 404、响应头齐全、Host/X-Forwarded-* 忽略、轮换、删设备保留订阅、失败限速 429、fetch 审计；
//   - A4：PocketBase _logs 表实查（200/404/429、/extra、/、/SUB/、/Sub/、/%73ub/、/sub%2F、?x=、panic/500、Referer）及 slog/audit/panic 哨兵；
//   - §6 #11：RBAC（viewer 403 管理接口、200 设备页摘要，/sub/ 免登录）。
func TestM4bDeviceSubscriptionE2EAndLogsRedaction(t *testing.T) {
	t.Parallel()
	const (
		sentinelCtrlSecret = "SENTINEL_E2E_CTRL_SECRET_5511"
		sentinelNodePass   = "SENTINEL_E2E_NODE_PASS_5522"
		sentinelUpSubTok   = "SENTINEL_E2E_UPSTREAM_TOK_5533"
	)

	tmpDir := t.TempDir()
	cfgDir := filepath.Join(tmpDir, "mihomo")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	initialYAML := fmt.Sprintf(`mixed-port: 17890
external-controller: 127.0.0.1:9090
secret: %s
tun:
  enable: true
proxies:
  - name: Node-Base
    type: ss
    server: 198.51.100.40
    port: 8388
    cipher: aes-128-gcm
    password: %s
proxy-providers:
  sub-http:
    type: http
    url: https://upstream.example.com/feed?token=%s
    path: ./providers/sub-http.yaml
    interval: 3600
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - Node-Base
      - DIRECT
    use:
      - sub-http
rules:
  - DOMAIN,nas.example.com,DIRECT # ohmynet:managed owner=exposure:exp1
  - DOMAIN-SUFFIX,initial.example.com,PROXY
  - MATCH,PROXY
`, sentinelCtrlSecret, sentinelNodePass, sentinelUpSubTok)
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	_, fakeCtrl := newFakeMihomoController(t, sentinelCtrlSecret, cfgDir, map[string]string{"PROXY": "Node-Base"})

	app := pbtest.NewAppAt(t, filepath.Join(tmpDir, "pb_data"))

	// 显式开启 PocketBase _logs 记录（MinLevel=-8 记录所有请求），确保 _logs 哨兵断言非空洞（A4）。
	app.Settings().Logs.MaxDays = 7
	app.Settings().Logs.MinLevel = -8

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    tmpDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("master key: %v", err)
	}

	logBuf := &syncLogBuffer{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	svcs, err := server.NewServicesWithOptions(app, mk, logger, server.ServiceOptions{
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
	// 用与生产 OnServe 相同的 WrapSubHTTPHandler 包装 Server.Handler（A4）。
	// httptest.NewServer 经本机回环建连，而 /sub 仅接受局域网设备直连；本端到端测试模拟一台局域网手机（192.168.1.77）直连访问。
	wrappedHandler := proxy.WrapSubHTTPHandler(mux, svcs.Proxy, logger)
	lanSimulatedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r2 := r.Clone(r.Context())
		r2.RemoteAddr = "192.168.1.77:54321"
		wrappedHandler.ServeHTTP(w, r2)
	})
	apiSrv := httptest.NewServer(lanSimulatedHandler)
	defer apiSrv.Close()

	_, adminTok := createTestUserWithToken(t, app, "admin-sub@example.com", "admin")
	_, viewerTok := createTestUserWithToken(t, app, "viewer-sub@example.com", "viewer")

	ctx := context.Background()
	secMeta, err := svcs.Secret.Create(ctx, "admin", "192.0.2.1", secret.CreateInput{
		Name:  "ctrl-secret-sub",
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
	inst.Set("name", "sub-lab")
	inst.Set("controller_url", fakeCtrl.URL)
	inst.Set("secret", secMeta.ID)
	inst.Set("enabled", true)
	inst.Set("manage_config", true)
	inst.Set("config_path", cfgPath)
	inst.Set("reload_path", cfgPath)
	if err := app.Save(inst); err != nil {
		t.Fatalf("save instance: %v", err)
	}

	// 创建一个 devices 记录，验证关联及删除设备后订阅保留（§3.5）
	devCol, err := app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		t.Fatalf("find devices: %v", err)
	}
	devRec := core.NewRecord(devCol)
	devRec.Set("name", "My Phone")
	devRec.Set("ip", "192.168.1.77")
	if err := app.Save(devRec); err != nil {
		t.Fatalf("save device: %v", err)
	}

	// 先在 mihomo_managed_entries 登记与初始配置中 `# ohmynet:managed` 一致的托管直连规则
	if _, err := svcs.MihomoManaged.OwnerSyncInstance(ctx, "admin", inst.Id, "exposure:exp1", []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "nas.example.com"},
	}); err != nil {
		t.Fatalf("OwnerSyncInstance: %v", err)
	}

	// 导入初始配置 -> 立即预览应为 noop（§4 #1）-> 切到 full 模式
	if _, err := svcs.Proxy.ImportInstanceConfig(ctx, "admin", "192.0.2.1", inst.Id, proxy.ImportOptions{}); err != nil {
		t.Fatalf("ImportInstanceConfig: %v", err)
	}
	if _, err := svcs.Proxy.SwitchProxyMode(ctx, "admin", "192.0.2.1", inst.Id, proxy.ProxyModeFull); err != nil {
		t.Fatalf("SwitchProxyMode(full): %v", err)
	}

	// A3：导入后首次 Apply 为 noop -> 也必须成功生成加密已部署记录（deployed_ref）！
	noopPrev, err := svcs.Proxy.PreviewApply(ctx, inst.Id)
	if err != nil || !noopPrev.Noop {
		t.Fatalf("expected noop preview after import, got err=%v noop=%v", err, noopPrev != nil && noopPrev.Noop)
	}
	if _, err := svcs.Proxy.ApplyPlan(ctx, "admin", "192.0.2.1", inst.Id, noopPrev.PlanID); err != nil {
		t.Fatalf("noop ApplyPlan failed: %v", err)
	}

	// 明文哨兵：proxy_instance_settings.last_apply_state 只含 deployed_ref，不含节点密码/上游 URL/配置明文
	settingsRec, err := app.FindFirstRecordByData(collections.CollectionProxyInstanceSettings, "instance", inst.Id)
	if err != nil {
		t.Fatalf("load proxy_instance_settings: %v", err)
	}
	stateRawBytes, _ := json.Marshal(settingsRec.GetRaw("last_apply_state"))
	stateStr := string(stateRawBytes)
	if !strings.Contains(stateStr, "deployed_ref") {
		t.Fatalf("expected deployed_ref in last_apply_state after noop Apply, got %s", stateStr)
	}
	for _, s := range []string{sentinelNodePass, sentinelUpSubTok, sentinelCtrlSecret, "Node-Base"} {
		if strings.Contains(stateStr, s) {
			t.Fatalf("LEAK: deployed artifact plaintext %q appeared in proxy_instance_settings.last_apply_state: %s", s, stateStr)
		}
	}

	// 1. 创建设备订阅（仅本次返回明文 token，关联 devRec）
	interval12 := 12
	createResp, createRaw := doJSONReq(t, apiSrv.URL, http.MethodPost, fmt.Sprintf("/api/proxy/instances/%s/device-subscriptions", inst.Id), adminTok, map[string]any{
		"name":                  "phone-sub",
		"device":                devRec.Id,
		"format":                proxy.DeviceSubFormatProfile,
		"include_upstream_urls": false,
		"update_interval_hours": interval12,
	})
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create device sub failed: %d %s", createResp.StatusCode, string(createRaw))
	}
	var created proxy.DeviceSubscriptionWithTokenDTO
	if err := json.Unmarshal(createRaw, &created); err != nil {
		t.Fatalf("decode created sub: %v", err)
	}
	if len(created.Token) < 40 || created.TokenPrefix != created.Token[:6] {
		t.Fatalf("unexpected token/prefix: len=%d prefix=%q", len(created.Token), created.TokenPrefix)
	}
	origToken := created.Token

	// 列表接口绝不返回明文 token 或 token_hash
	listResp, listRaw := doJSONReq(t, apiSrv.URL, http.MethodGet, fmt.Sprintf("/api/proxy/instances/%s/device-subscriptions", inst.Id), adminTok, nil)
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("list device subs: %d %s", listResp.StatusCode, string(listRaw))
	}
	if strings.Contains(string(listRaw), origToken) {
		t.Fatal("LEAK: list device-subscriptions returned plaintext token")
	}

	// RBAC（§6 #11）：Viewer 调管理接口全部 403；调设备页关联摘要 200 且不含敏感内容
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, fmt.Sprintf("/api/proxy/instances/%s/device-subscriptions", inst.Id), nil},
		{http.MethodPost, fmt.Sprintf("/api/proxy/instances/%s/device-subscriptions", inst.Id), map[string]any{"name": "v", "format": "mihomo_profile"}},
		{http.MethodPut, fmt.Sprintf("/api/proxy/device-subscriptions/%s", created.ID), map[string]any{"name": "v2", "format": "mihomo_profile"}},
		{http.MethodDelete, fmt.Sprintf("/api/proxy/device-subscriptions/%s", created.ID), nil},
		{http.MethodPost, fmt.Sprintf("/api/proxy/device-subscriptions/%s/rotate", created.ID), nil},
		{http.MethodPost, fmt.Sprintf("/api/proxy/device-subscriptions/%s/preview", created.ID), nil},
	} {
		resp, raw := doJSONReq(t, apiSrv.URL, tc.method, tc.path, viewerTok, tc.body)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("viewer %s %s expected 403, got %d %s", tc.method, tc.path, resp.StatusCode, string(raw))
		}
	}
	devSubResp, devSubRaw := doJSONReq(t, apiSrv.URL, http.MethodGet, fmt.Sprintf("/api/proxy/devices/%s/subscriptions", devRec.Id), viewerTok, nil)
	if devSubResp.StatusCode != http.StatusOK || !strings.Contains(string(devSubRaw), "phone-sub") || strings.Contains(string(devSubRaw), origToken) {
		t.Fatalf("viewer device subscriptions view failed: %d %s", devSubResp.StatusCode, string(devSubRaw))
	}

	// 2. 免登录拉取 /sub/{token} + 响应头验证 + 忽略伪造 Host / X-Forwarded-*（§3.4 / §6 #9）
	fetchSub := func(token, ua string, extraHeaders map[string]string) (*http.Response, []byte) {
		req, err := http.NewRequest(http.MethodGet, apiSrv.URL+"/sub/"+token, nil)
		if err != nil {
			t.Fatal(err)
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		for k, v := range extraHeaders {
			if strings.EqualFold(k, "Host") {
				req.Host = v
			} else {
				req.Header.Set(k, v)
			}
		}
		resp, err := apiSrv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	longUA := "ClashMetaForAndroid/" + strings.Repeat("X", 80)
	r1, body1 := fetchSub(origToken, longUA, nil)
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("GET /sub/{token} expected 200, got %d %s", r1.StatusCode, string(body1))
	}
	if ct := r1.Header.Get("Content-Type"); ct != "text/yaml; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cd := r1.Header.Get("Content-Disposition"); cd != `attachment; filename="phone-sub.yaml"` {
		t.Errorf("Content-Disposition = %q", cd)
	}
	if pui := r1.Header.Get("profile-update-interval"); pui != "12" {
		t.Errorf("profile-update-interval = %q, want 12", pui)
	}
	if cc := r1.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	if strings.Contains(string(body1), sentinelCtrlSecret) || strings.Contains(string(body1), sentinelUpSubTok) {
		t.Fatalf("D4/D5 violation in /sub/ output:\n%s", string(body1))
	}

	// 伪造 Host / X-Forwarded-Host / X-Forwarded-Proto 输出必须逐字节一致（§6 #9）
	rSpoof, bodySpoof := fetchSub(origToken, "Clash", map[string]string{
		"Host":              "evil.example.com:9999",
		"X-Forwarded-Host":  "spoof.example.com",
		"X-Forwarded-Proto": "https",
		"X-Forwarded-For":   "203.0.113.200",
	})
	if rSpoof.StatusCode != http.StatusOK || !bytes.Equal(body1, bodySpoof) {
		t.Fatalf("spoofed Host/X-Forwarded-* altered /sub/ output (status=%d)", rSpoof.StatusCode)
	}

	// 3. A3：编辑手动节点、策略组、规则但不 Apply -> /sub/{token} 输出完全不变！
	enTrue := true
	if _, err := svcs.Proxy.CreateManualNode(ctx, "admin", "192.0.2.1", inst.Id, proxy.ManualNodeInput{
		Name:    "Node-Unapplied",
		Enabled: &enTrue,
		Definition: proxy.ProxyNode{
			"name": "Node-Unapplied", "type": "ss", "server": "198.51.100.41", "port": 8388,
			"cipher": "aes-128-gcm", "password": "pw-unapplied",
		},
	}); err != nil {
		t.Fatalf("CreateManualNode: %v", err)
	}
	if _, err := svcs.Proxy.CreateGroup(ctx, "admin", "192.0.2.1", inst.Id, proxy.GroupInput{
		Name:    "Group-Unapplied",
		Type:    proxy.GroupTypeSelect,
		Members: []string{"Node-Unapplied", "DIRECT"},
	}); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	ord1 := 1
	if _, err := svcs.Proxy.CreateRule(ctx, "admin", "192.0.2.1", inst.Id, proxy.RuleInput{
		Raw:     "DOMAIN,unapplied.example.com,Group-Unapplied",
		Order:   &ord1,
		Enabled: &enTrue,
	}); err != nil {
		t.Fatalf("CreateRule: %v", err)
	}
	_, bodyBeforeApply := fetchSub(origToken, "Clash", nil)
	if !bytes.Equal(body1, bodyBeforeApply) {
		t.Fatalf("A3 violation: unapplied edits changed /sub/ output!\nbefore:\n%s\nafter:\n%s", string(body1), string(bodyBeforeApply))
	}

	// 4. A3：执行 Apply 之后 -> /sub/{token} 立刻反映新节点、新组与新规则
	prev2, err := svcs.Proxy.PreviewApply(ctx, inst.Id)
	if err != nil || prev2.Noop {
		t.Fatalf("PreviewApply expected non-noop, got err=%v noop=%v", err, prev2 != nil && prev2.Noop)
	}
	if _, err := svcs.Proxy.ApplyPlan(ctx, "admin", "192.0.2.1", inst.Id, prev2.PlanID); err != nil {
		t.Fatalf("ApplyPlan 2 failed: %v", err)
	}
	_, bodyAfterApply := fetchSub(origToken, "Clash", nil)
	if !strings.Contains(string(bodyAfterApply), "Node-Unapplied") || !strings.Contains(string(bodyAfterApply), "Group-Unapplied") || !strings.Contains(string(bodyAfterApply), "unapplied.example.com") {
		t.Fatalf("A3: expected /sub/ to reflect newly applied config:\n%s", string(bodyAfterApply))
	}

	// 5. A3：执行 proxy_rollback 回到上一个快照 -> /sub/{token} 跟着回退到旧内容！
	snaps, err := svcs.Proxy.ListConfigSnapshots(ctx, inst.Id)
	if err != nil || len(snaps) == 0 {
		t.Fatalf("ListConfigSnapshots: err=%v len=%d", err, len(snaps))
	}
	rbPrev, err := svcs.Proxy.PreviewRollback(ctx, inst.Id, snaps[0].ID, "proxy_keys")
	if err != nil {
		t.Fatalf("PreviewRollback: %v", err)
	}
	if _, err := svcs.Proxy.ApplyPlan(ctx, "admin", "192.0.2.1", inst.Id, rbPrev.PlanID); err != nil {
		t.Fatalf("ApplyPlan rollback: %v", err)
	}
	_, bodyAfterRollback := fetchSub(origToken, "Clash", nil)
	if strings.Contains(string(bodyAfterRollback), "Node-Unapplied") || strings.Contains(string(bodyAfterRollback), "Group-Unapplied") {
		t.Fatalf("A3: expected /sub/ to revert after rollback:\n%s", string(bodyAfterRollback))
	}

	// 6. 模拟遗留实例（清空 deployed_ref，保留匹配的 last_apply_sha256）-> 首次拉取触发自动补建并写审计！
	settingsForBackfill, err := app.FindFirstRecordByData(collections.CollectionProxyInstanceSettings, "instance", inst.Id)
	if err != nil {
		t.Fatal(err)
	}
	settingsForBackfill.Set("last_apply_state", map[string]any{})
	if err := app.Save(settingsForBackfill); err != nil {
		t.Fatal(err)
	}
	rBF, bodyBF := fetchSub(origToken, "Clash", nil)
	if rBF.StatusCode != http.StatusOK || !strings.Contains(string(bodyBF), "Node-Base") {
		t.Fatalf("backfill failed: status=%d body=%s", rBF.StatusCode, string(bodyBF))
	}
	bfAudits, err := svcs.Audit.Query(ctx, audit.QueryFilter{Action: "proxy.deployed_artifact.backfill", PerPage: 10})
	if err != nil || len(bfAudits.Items) != 1 {
		t.Fatalf("expected 1 proxy.deployed_artifact.backfill audit, got err=%v len=%d", err, len(bfAudits.Items))
	}

	// 6b. 清空 deployed_ref 且使 last_apply_sha256 与磁盘不一致 -> /sub/ 返回 404，Preview 返回 409 并提示「需要先 Apply 一次」
	settingsNoArt, err := app.FindFirstRecordByData(collections.CollectionProxyInstanceSettings, "instance", inst.Id)
	if err != nil {
		t.Fatal(err)
	}
	savedApplySHA := settingsNoArt.GetString("last_apply_sha256")
	savedApplyState := settingsNoArt.GetRaw("last_apply_state")
	settingsNoArt.Set("last_apply_state", map[string]any{})
	settingsNoArt.Set("last_apply_sha256", "0000000000000000000000000000000000000000000000000000000000000000")
	if err := app.Save(settingsNoArt); err != nil {
		t.Fatal(err)
	}
	rNoArt, bodyNoArt := fetchSub(origToken, "Clash", nil)
	if rNoArt.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when deployed artifact missing and hash mismatched, got %d %s", rNoArt.StatusCode, string(bodyNoArt))
	}
	pNoArtResp, pNoArtRaw := doJSONReq(t, apiSrv.URL, http.MethodPost, fmt.Sprintf("/api/proxy/device-subscriptions/%s/preview", created.ID), adminTok, nil)
	if pNoArtResp.StatusCode != http.StatusConflict || !strings.Contains(string(pNoArtRaw), "需要先 Apply 一次") {
		t.Fatalf("expected 409 telling UI '需要先 Apply 一次', got %d %s", pNoArtResp.StatusCode, string(pNoArtRaw))
	}
	// 恢复已部署记录引用与哈希
	settingsNoArt.Set("last_apply_sha256", savedApplySHA)
	settingsNoArt.Set("last_apply_state", savedApplyState)
	if err := app.Save(settingsNoArt); err != nil {
		t.Fatal(err)
	}

	// 7. A3：外部修改磁盘 config.yaml 导致漂移 -> /sub/ 继续按已部署记录下发，Preview 告警「NAS 当前配置与已部署记录不一致」
	origDiskCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(origDiskCfg, []byte("\n# external drift\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	rDrift, _ := fetchSub(origToken, "Clash", nil)
	if rDrift.StatusCode != http.StatusOK {
		t.Fatalf("A3 drift: expected /sub/ to continue serving 200, got %d", rDrift.StatusCode)
	}
	pResp, pRaw := doJSONReq(t, apiSrv.URL, http.MethodPost, fmt.Sprintf("/api/proxy/device-subscriptions/%s/preview", created.ID), adminTok, nil)
	if pResp.StatusCode != http.StatusOK || !strings.Contains(string(pRaw), "NAS 当前配置与已部署记录不一致") {
		t.Fatalf("A3 drift preview expected drift warning, got %d %s", pResp.StatusCode, string(pRaw))
	}
	// 恢复磁盘文件
	if err := os.WriteFile(cfgPath, origDiskCfg, 0o600); err != nil {
		t.Fatal(err)
	}

	// 8. 删除关联设备（devices）-> 订阅本身保留且 device 置空（§3.5）
	if err := app.Delete(devRec); err != nil {
		t.Fatalf("delete device: %v", err)
	}
	subAfterDevDel, err := app.FindRecordById(collections.CollectionProxyDeviceSubscriptions, created.ID)
	if err != nil {
		t.Fatalf("subscription should survive device deletion: %v", err)
	}
	if subAfterDevDel.GetString("device") != "" {
		t.Fatalf("expected subscription.device cleared after device deletion, got %q", subAfterDevDel.GetString("device"))
	}

	// 9. 轮换 token -> 旧 token 立即 404，新 token 200（§3.5）
	rotResp, rotRaw := doJSONReq(t, apiSrv.URL, http.MethodPost, fmt.Sprintf("/api/proxy/device-subscriptions/%s/rotate", created.ID), adminTok, nil)
	if rotResp.StatusCode != http.StatusOK {
		t.Fatalf("rotate failed: %d %s", rotResp.StatusCode, string(rotRaw))
	}
	var rotated proxy.DeviceSubscriptionWithTokenDTO
	_ = json.Unmarshal(rotRaw, &rotated)
	newToken := rotated.Token
	if newToken == "" || newToken == origToken {
		t.Fatalf("rotate did not return distinct new token")
	}

	rOld, body404Old := fetchSub(origToken, "Clash", nil)
	if rOld.StatusCode != http.StatusNotFound {
		t.Fatalf("old token after rotate expected 404, got %d", rOld.StatusCode)
	}
	rNew, _ := fetchSub(newToken, "Clash", nil)
	if rNew.StatusCode != http.StatusOK {
		t.Fatalf("new token after rotate expected 200, got %d", rNew.StatusCode)
	}

	// 10. 未知、禁用、非 full 模式返回逐字节完全相同的 404（§6 #9）
	rUnknown, body404Unknown := fetchSub("UNKNOWN_TOKEN_SENTINEL_1111", "Clash", nil)
	if rUnknown.StatusCode != http.StatusNotFound || !bytes.Equal(body404Old, body404Unknown) {
		t.Fatalf("unknown token 404 body differs from rotated token 404")
	}

	// 停用订阅 -> 相同 404
	enFalse := false
	updResp, updRaw := doJSONReq(t, apiSrv.URL, http.MethodPut, fmt.Sprintf("/api/proxy/device-subscriptions/%s", created.ID), adminTok, map[string]any{
		"name":    "phone-sub",
		"enabled": enFalse,
		"format":  proxy.DeviceSubFormatProfile,
	})
	if updResp.StatusCode != http.StatusOK {
		t.Fatalf("disable sub failed: %d %s", updResp.StatusCode, string(updRaw))
	}
	rDis, body404Dis := fetchSub(newToken, "Clash", nil)
	if rDis.StatusCode != http.StatusNotFound || !bytes.Equal(body404Unknown, body404Dis) {
		t.Fatalf("disabled sub 404 body differs: status=%d", rDis.StatusCode)
	}

	// 重新启用，然后切实例为 off 模式 -> 相同 404
	_, _ = doJSONReq(t, apiSrv.URL, http.MethodPut, fmt.Sprintf("/api/proxy/device-subscriptions/%s", created.ID), adminTok, map[string]any{
		"name":    "phone-sub",
		"enabled": true,
		"format":  proxy.DeviceSubFormatProfile,
	})
	if _, err := svcs.Proxy.SwitchProxyMode(ctx, "admin", "192.0.2.1", inst.Id, proxy.ProxyModeOff); err != nil {
		t.Fatalf("switch mode off: %v", err)
	}
	rOff, body404Off := fetchSub(newToken, "Clash", nil)
	if rOff.StatusCode != http.StatusNotFound || !bytes.Equal(body404Unknown, body404Off) {
		t.Fatalf("non-full mode 404 body differs: status=%d", rOff.StatusCode)
	}
	// 切回 full 模式以供后续 A4 测试使用
	if _, err := svcs.Proxy.SwitchProxyMode(ctx, "admin", "192.0.2.1", inst.Id, proxy.ProxyModeFull); err != nil {
		t.Fatalf("switch mode back to full: %v", err)
	}

	// 11. A4：PocketBase _logs 表 + slog + audit + panic 脱敏全变体测试
	// 11a. 先发一条会触发 PocketBase activityLogger 的金丝雀请求，断言 _logs 确实处于活跃落库状态，防止空表误通过！
	_, _ = doJSONReq(t, apiSrv.URL, http.MethodGet, "/api/proxy/instances/canary-logs-probe-12345/status", adminTok, nil)
	logCount, logsDump := waitForPBLogContaining(t, app, "canary-logs-probe-12345", 5*time.Second)
	if logCount == 0 || !strings.Contains(logsDump, "canary-logs-probe-12345") {
		t.Fatalf("canary request did not appear in PocketBase _logs (count=%d); _logs assertion would be vacuous", logCount)
	}

	// 11b. 发送 A4 要求的全部 /sub/ 变体（使用独立的未限速来源：先测有效 200 与各类变体，再触发 429 与 panic 500）
	// 有效 + query 携带 token
	if rQ, _ := fetchSub(newToken+"?x="+newToken, "Clash", nil); rQ.StatusCode != http.StatusOK {
		t.Fatalf("GET /sub/<t>?x=<t> expected 200, got %d", rQ.StatusCode)
	}
	// 触发一条必落 _logs 的 404 API 请求，同时在 Referer 中携带 /sub/<newToken>（验证路由层 Referer 脱敏中间件！）
	refReq, _ := http.NewRequest(http.MethodGet, apiSrv.URL+"/api/proxy/instances/ref-scrub-check-67890/status", nil)
	refReq.Header.Set("Authorization", "Bearer "+adminTok)
	refReq.Header.Set("Referer", "http://127.0.0.1/sub/"+newToken)
	refResp, err := apiSrv.Client().Do(refReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = refResp.Body.Close()

	// 触发 handler panic（panic 内容含明文 token，验证 500 且 recover/日志/响应绝不含 token！）
	svcs.Proxy.SetSubPanicHookForTest(func() {
		panic("simulated panic carrying secret token " + newToken)
	})
	rPanic, bodyPanic := fetchSub(newToken, "Clash", nil)
	svcs.Proxy.SetSubPanicHookForTest(nil)
	if rPanic.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on handler panic, got %d", rPanic.StatusCode)
	}
	if strings.Contains(string(bodyPanic), newToken) {
		t.Fatalf("LEAK: panic response leaked token: %s", string(bodyPanic))
	}

	// 发送全部路径变体（含原始 TCP 发送 /%73ub/<t> 与 /sub%2F<t> 避免 Go HTTP client 自动规范化！）
	srvAddr := apiSrv.Listener.Addr().String()
	rawVariants := []string{
		fmt.Sprintf("GET /sub/%s/extra HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", newToken),
		fmt.Sprintf("GET /sub/%s/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", newToken),
		fmt.Sprintf("GET /SUB/%s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", newToken),
		fmt.Sprintf("GET /Sub/%s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", newToken),
		fmt.Sprintf("GET /%%73ub/%s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", newToken),
		fmt.Sprintf("GET /sub%%2F%s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", newToken),
	}
	for _, rawReq := range rawVariants {
		code, body := sendRawHTTPRequest(t, srvAddr, rawReq)
		if code != http.StatusNotFound && code != http.StatusTooManyRequests {
			t.Fatalf("raw variant %q expected 404/429, got %d body=%q", strings.Split(rawReq, "\r\n")[0], code, body)
		}
		if strings.Contains(body, newToken) {
			t.Fatalf("LEAK: raw variant response leaked token")
		}
	}

	// 再连续发送失败请求直到触发 429
	rateLimitToken := "RATELIMIT_TOKEN_SENTINEL_9999"
	got429 := false
	for i := 0; i < 12; i++ {
		respRL, _ := fetchSub(rateLimitToken, "Clash", nil)
		if respRL.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 Too Many Requests after repeated /sub/ failures")
	}

	// 11c. 刷盘并全表扫描 PocketBase _logs、slog 缓冲、audit_logs 表，断言全部 token 零出现！（A4）
	_, finalLogsDump := waitForPBLogContaining(t, app, "ref-scrub-check-67890", 5*time.Second)
	if !strings.Contains(finalLogsDump, "ref-scrub-check-67890") || !strings.Contains(finalLogsDump, "[redacted-sub-referer]") {
		t.Fatalf("expected _logs to record ref-scrub-check-67890 with scrubbed [redacted-sub-referer]")
	}
	allTokenSentinels := []string{origToken, newToken, "UNKNOWN_TOKEN_SENTINEL_1111", rateLimitToken}
	for _, tok := range allTokenSentinels {
		if strings.Contains(finalLogsDump, tok) {
			t.Fatalf("A4 LEAK: token %q appeared in PocketBase _logs table!", tok)
		}
		if strings.Contains(logBuf.String(), tok) {
			t.Fatalf("A4 LEAK: token %q appeared in ohmynet slog/panic output!", tok)
		}
	}

	// 核对审计日志：存在 proxy.device_sub.fetch，UA 已截断至 64 字符，且所有审计记录中均无任何明文 token
	fetchAudits, err := svcs.Audit.Query(ctx, audit.QueryFilter{Action: "proxy.device_sub.fetch", PerPage: 50})
	if err != nil || len(fetchAudits.Items) == 0 {
		t.Fatalf("expected proxy.device_sub.fetch audit entries, got err=%v len=%d", err, len(fetchAudits.Items))
	}
	foundTruncatedUA := false
	for _, item := range fetchAudits.Items {
		if ua, ok := item.Detail["user_agent"].(string); ok && len([]rune(ua)) == 64 {
			foundTruncatedUA = true
		}
	}
	if !foundTruncatedUA {
		t.Fatalf("expected at least one fetch audit with User-Agent truncated to 64 runes")
	}

	allAudits, err := svcs.Audit.Query(ctx, audit.QueryFilter{PerPage: 200})
	if err != nil {
		t.Fatalf("query all audits: %v", err)
	}
	auditJSON, _ := json.Marshal(allAudits.Items)
	for _, tok := range allTokenSentinels {
		if strings.Contains(string(auditJSON), tok) {
			t.Fatalf("A4 LEAK: token %q appeared in audit_logs!", tok)
		}
	}
}

// TestM4bDeviceSubscriptionUserInfoHeaderE2E 验证多订阅来源的 subscription-userinfo 响应头端到端聚合：
// 经 Apply 写入加密 DeployedArtifact 后，GET /sub/{token} 返回最早到期时间与最小剩余流量（§3.4 / §6 #9 / A3）。
func TestM4bDeviceSubscriptionUserInfoHeaderE2E(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()
	cfgDir := filepath.Join(tmpDir, "mihomo")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	initialYAML := `mixed-port: 7890
proxies: []
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - DIRECT
rules:
  - MATCH,PROXY
`
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	_, fakeCtrl := newFakeMihomoController(t, "", cfgDir, map[string]string{"PROXY": "DIRECT"})

	// 两个本地模拟订阅服务，分别返回不同的 Subscription-Userinfo 头
	subA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Subscription-Userinfo", "upload=100; download=200; total=10000; expire=1900000000")
		_, _ = io.WriteString(w, "proxies:\n  - {name: A-1, type: ss, server: 198.51.100.51, port: 443, cipher: aes-128-gcm, password: pa}\n")
	}))
	defer subA.Close()
	subB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Subscription-Userinfo", "upload=4000; download=5500; total=10000; expire=2050000000")
		_, _ = io.WriteString(w, "proxies:\n  - {name: B-1, type: ss, server: 198.51.100.52, port: 443, cipher: aes-128-gcm, password: pb}\n")
	}))
	defer subB.Close()

	app := pbtest.NewAppAt(t, filepath.Join(tmpDir, "pb_data"))

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: tmpDir, UseExplicitEnv: true})
	if err != nil {
		t.Fatal(err)
	}
	svcs, err := server.NewServicesWithOptions(app, mk, nil, server.ServiceOptions{
		DataRootDir: tmpDir,
		SysNet:      staticMCPTestSysNet{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svcs.Stop)

	instCol, _ := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	inst := core.NewRecord(instCol)
	inst.Set("name", "ui-lab")
	inst.Set("controller_url", fakeCtrl.URL)
	inst.Set("enabled", true)
	inst.Set("manage_config", true)
	inst.Set("config_path", cfgPath)
	inst.Set("reload_path", cfgPath)
	if err := app.Save(inst); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if _, err := svcs.Proxy.ImportInstanceConfig(ctx, "admin", "192.0.2.1", inst.Id, proxy.ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := svcs.Proxy.SwitchProxyMode(ctx, "admin", "192.0.2.1", inst.Id, proxy.ProxyModeFull); err != nil {
		t.Fatal(err)
	}

	// 允许测试抓取本地 httptest 地址并创建两个订阅来源
	allowPriv := true
	enTrue := true
	urlA := subA.URL
	urlB := subB.URL
	srcA, err := svcs.Proxy.CreateSource(ctx, "admin", "192.0.2.1", inst.Id, proxy.SourceInput{
		Name: "src-a", Kind: proxy.SourceKindSubscription, URL: &urlA, Enabled: &enTrue, AllowPrivate: &allowPriv,
	})
	if err != nil {
		t.Fatalf("create srcA: %v", err)
	}
	srcB, err := svcs.Proxy.CreateSource(ctx, "admin", "192.0.2.1", inst.Id, proxy.SourceInput{
		Name: "src-b", Kind: proxy.SourceKindSubscription, URL: &urlB, Enabled: &enTrue, AllowPrivate: &allowPriv,
	})
	if err != nil {
		t.Fatalf("create srcB: %v", err)
	}
	if _, err := svcs.Proxy.RefreshSource(ctx, "admin", "192.0.2.1", srcA.ID); err != nil {
		t.Fatalf("refresh srcA: %v", err)
	}
	if _, err := svcs.Proxy.RefreshSource(ctx, "admin", "192.0.2.1", srcB.ID); err != nil {
		t.Fatalf("refresh srcB: %v", err)
	}

	prev, err := svcs.Proxy.PreviewApply(ctx, inst.Id)
	if err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	if _, err := svcs.Proxy.ApplyPlan(ctx, "admin", "192.0.2.1", inst.Id, prev.PlanID); err != nil {
		t.Fatalf("ApplyPlan: %v", err)
	}

	sub, err := svcs.Proxy.CreateDeviceSubscription(ctx, "admin", "192.0.2.1", inst.Id, proxy.DeviceSubscriptionInput{
		Name:   "ui-device",
		Format: proxy.DeviceSubFormatProfile,
	})
	if err != nil {
		t.Fatalf("CreateDeviceSubscription: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/sub/"+sub.Token, nil)
	req.RemoteAddr = "192.168.1.55:12345"
	svcs.Proxy.ServeDeviceSubscription(rec, req, sub.Token)
	if rec.Code != http.StatusOK {
		t.Fatalf("ServeDeviceSubscription expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	gotUI := rec.Header().Get("subscription-userinfo")
	wantUI := "upload=4000; download=5500; total=10000; expire=1900000000"
	if gotUI != wantUI {
		t.Fatalf("subscription-userinfo header = %q, want %q", gotUI, wantUI)
	}
}
