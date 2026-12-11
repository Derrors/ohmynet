package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"gopkg.in/yaml.v3"
)

type fakeMihomoController struct {
	mu               sync.Mutex
	expectedSecret   string
	configDir        string
	selectors        map[string]string
	defaultSelectors map[string]string
	providerNodes    map[string]int
	ruleCount        int
	failReload       bool
	rejectSubstring  string
	reloadCalls      int
	putProxyCalls    int
}

func newFakeMihomoController(t *testing.T, expectedSecret, configDir string, initialSel map[string]string) (*fakeMihomoController, *httptest.Server) {
	t.Helper()
	fc := &fakeMihomoController{
		expectedSecret:   expectedSecret,
		configDir:        configDir,
		selectors:        make(map[string]string, len(initialSel)),
		defaultSelectors: make(map[string]string, len(initialSel)),
		providerNodes:    map[string]int{},
	}
	for k, v := range initialSel {
		fc.selectors[k] = v
		fc.defaultSelectors[k] = "DIRECT"
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fc.expectedSecret != "" && r.Header.Get("Authorization") != "Bearer "+fc.expectedSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			fc.mu.Lock()
			proxies := map[string]any{}
			for name, now := range fc.selectors {
				proxies[name] = map[string]any{
					"name": name,
					"type": "Selector",
					"now":  now,
					"all":  []string{now, "DIRECT", "Auto-HK"},
				}
			}
			fc.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"proxies": proxies})

		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
			name := strings.TrimPrefix(r.URL.Path, "/proxies/")
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			fc.mu.Lock()
			fc.selectors[name] = body.Name
			fc.putProxyCalls++
			fc.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			var body struct {
				Path string `json:"path"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			fc.mu.Lock()
			fc.reloadCalls++
			if fc.failReload {
				fc.mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"message":"injected reload failure"}`))
				return
			}
			rawCfg, err := os.ReadFile(body.Path)
			if err != nil {
				fc.mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprintf(w, `{"message":"read config failed: %v"}`, err)
				return
			}
			if fc.rejectSubstring != "" && strings.Contains(string(rawCfg), fc.rejectSubstring) {
				fc.mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"message":"mihomo rejected invalid rule or config value"}`))
				return
			}
			var parsed struct {
				ProxyProviders map[string]map[string]any `yaml:"proxy-providers"`
				Rules          []string                  `yaml:"rules"`
			}
			if err := yaml.Unmarshal(rawCfg, &parsed); err != nil {
				fc.mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprintf(w, `{"message":"invalid yaml: %v"}`, err)
				return
			}
			// 模拟 mihomo 读取 file 类型 proxy-providers 并统计节点数
			pNodes := map[string]int{}
			for pName, pDef := range parsed.ProxyProviders {
				if fmt.Sprint(pDef["type"]) == "file" {
					relPath := fmt.Sprint(pDef["path"])
					fullPath := relPath
					if !filepath.IsAbs(fullPath) {
						fullPath = filepath.Join(filepath.Dir(body.Path), relPath)
					}
					pRaw, pErr := os.ReadFile(fullPath)
					if pErr != nil {
						fc.mu.Unlock()
						w.WriteHeader(http.StatusBadRequest)
						_, _ = fmt.Fprintf(w, `{"message":"provider file missing: %v"}`, pErr)
						return
					}
					var pDoc struct {
						Proxies []map[string]any `yaml:"proxies"`
					}
					if err := yaml.Unmarshal(pRaw, &pDoc); err != nil {
						fc.mu.Unlock()
						w.WriteHeader(http.StatusBadRequest)
						_, _ = fmt.Fprintf(w, `{"message":"invalid provider yaml: %v"}`, err)
						return
					}
					pNodes[pName] = len(pDoc.Proxies)
				} else {
					pNodes[pName] = 3
				}
			}
			fc.providerNodes = pNodes
			fc.ruleCount = len(parsed.Rules)
			// 模拟 mihomo 重载后把 Selector 重置为默认项，用于验证 ohmynet 写后恢复 Selector
			for k, def := range fc.defaultSelectors {
				fc.selectors[k] = def
			}
			fc.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodGet && r.URL.Path == "/providers/proxies":
			fc.mu.Lock()
			provs := map[string]any{}
			for pName, cnt := range fc.providerNodes {
				list := make([]map[string]any, cnt)
				for i := 0; i < cnt; i++ {
					list[i] = map[string]any{"name": fmt.Sprintf("%s-node-%d", pName, i+1)}
				}
				provs[pName] = map[string]any{
					"name":    pName,
					"type":    "Proxy",
					"proxies": list,
				}
			}
			fc.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"providers": provs})

		case r.Method == http.MethodGet && r.URL.Path == "/rules":
			fc.mu.Lock()
			rules := make([]map[string]any, fc.ruleCount)
			for i := 0; i < fc.ruleCount; i++ {
				rules[i] = map[string]any{"type": "Domain", "payload": fmt.Sprintf("r%d.example.com", i), "proxy": "DIRECT"}
			}
			fc.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"rules": rules})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return fc, srv
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// buildReferenceConfigForE2E 构造与 §9 #6 结构一致的参考配置（全部使用 RFC 5737 / example.com 编造数据）。
func buildReferenceConfigForE2E(subURL string) string {
	var sb strings.Builder
	sb.WriteString("# top-level custom comment preserved byte-for-byte\n")
	sb.WriteString("mixed-port: 7890\n")
	sb.WriteString("allow-lan: true\n")
	sb.WriteString("mode: rule\n")
	sb.WriteString("log-level: info\n")
	sb.WriteString("ipv6: true\n")
	sb.WriteString("external-controller: 127.0.0.1:9090\n")
	sb.WriteString("find-process-mode: strict\n")
	sb.WriteString("tcp-concurrent: true\n")
	sb.WriteString("unified-delay: true\n")
	sb.WriteString("keep-alive-interval: 15\n")
	sb.WriteString("geodata-mode: true\n")
	sb.WriteString("geo-auto-update: true\n")
	sb.WriteString("geo-update-interval: 24\n")
	sb.WriteString("profile:\n")
	sb.WriteString("  store-selected: true\n")
	sb.WriteString("  store-fake-ip: true\n")
	sb.WriteString("dns:\n")
	sb.WriteString("  # custom dns comment\n")
	sb.WriteString("  enable: true\n")
	sb.WriteString("  enhanced-mode: fake-ip\n")
	sb.WriteString("  fake-ip-range: 198.18.0.1/16\n") // check-fixtures:ignore (mihomo RFC 2544 fake-ip range)
	sb.WriteString("  nameserver:\n")
	sb.WriteString("    - 192.0.2.53\n")
	sb.WriteString("tun:\n")
	sb.WriteString("  enable: false\n")
	sb.WriteString("  stack: system\n")
	sb.WriteString("sniffer:\n")
	sb.WriteString("  enable: true\n")
	sb.WriteString("proxy-providers:\n")
	for _, p := range []string{"provider-a", "provider-b", "provider-c"} {
		fmt.Fprintf(&sb, "  %s:\n", p)
		sb.WriteString("    type: http\n")
		fmt.Fprintf(&sb, "    url: %s/%s?token=SENTINEL_E2E_HTTP_%s\n", subURL, p, p)
		sb.WriteString("    interval: 3600\n")
		sb.WriteString("    header:\n")
		sb.WriteString("      User-Agent:\n")
		sb.WriteString("        - clash.meta\n")
		sb.WriteString("    health-check:\n")
		sb.WriteString("      enable: true\n")
		sb.WriteString("      url: https://example.com/generate_204\n")
		sb.WriteString("      interval: 300\n")
		sb.WriteString("    override:\n")
		sb.WriteString("      udp: true\n")
	}
	sb.WriteString("proxy-groups:\n")
	sb.WriteString("  - name: Proxy\n    type: select\n    proxies:\n      - Auto-HK\n      - Fallback-Main\n      - DIRECT\n")
	sb.WriteString("  - name: Auto-HK\n    type: url-test\n    use:\n      - provider-a\n      - provider-b\n    filter: \"(?i)HK|Hong\"\n    url: https://example.com/generate_204\n    interval: 300\n")
	sb.WriteString("  - name: Fallback-Main\n    type: fallback\n    use:\n      - provider-a\n      - provider-c\n    exclude-filter: \"(?i)expire\"\n    url: https://example.com/generate_204\n    interval: 300\n")
	sb.WriteString("rules:\n")
	sb.WriteString("  - DOMAIN,existing-exp1.example.com,DIRECT # ohmynet:managed owner=exposure:exp1\n")
	sb.WriteString("  - DOMAIN-SUFFIX,local.example.com,DIRECT\n")
	sb.WriteString("  - DOMAIN-SUFFIX,app.example.com,Proxy\n")
	sb.WriteString("  - MATCH,Proxy\n")
	return sb.String()
}

// TestProxyFullInProcessE2E 进程内完整端到端测试（M4a §9 #12、A4 #2、A5 #2/#3、D6、回滚与哨兵验证）。
func TestProxyFullInProcessE2E(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	pbDir := filepath.Join(tmpDir, "pb_data")
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: pbDir})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })
	runner := core.NewMigrationsRunner(app, core.AppMigrations)
	if _, err := runner.Up(); err != nil {
		t.Fatal(err)
	}

	logBuf := &syncLogBuffer{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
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

	const ctrlSecretSentinel = "SENTINEL_CONTROLLER_SECRET_e2e_9911"
	const subPassSentinel = "SENTINEL_SUB_NODE_PASS_e2e_7722"

	// 1. 假订阅服务器（支持动态切换节点数 / 空内容 / 500）
	var subMode atomic.Int32 // 0=4 nodes, 1=5 nodes, 2=empty yaml, 3=500
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch subMode.Load() {
		case 3:
			w.WriteHeader(http.StatusInternalServerError)
			return
		case 2:
			_, _ = w.Write([]byte("proxies: []\n"))
			return
		case 1:
			_, _ = fmt.Fprintf(w, `proxies:
  - {name: HK-1, type: ss, server: 198.51.100.11, port: 443, cipher: aes-128-gcm, password: %s}
  - {name: HK-2, type: ss, server: 198.51.100.12, port: 443, cipher: aes-128-gcm, password: %s}
  - {name: JP-1, type: ss, server: 198.51.100.13, port: 443, cipher: aes-128-gcm, password: %s}
  - {name: SG-1, type: ss, server: 198.51.100.14, port: 443, cipher: aes-128-gcm, password: %s}
  - {name: US-1, type: ss, server: 198.51.100.15, port: 443, cipher: aes-128-gcm, password: %s}
`, subPassSentinel, subPassSentinel, subPassSentinel, subPassSentinel, subPassSentinel)
		default:
			_, _ = fmt.Fprintf(w, `proxies:
  - {name: HK-1, type: ss, server: 198.51.100.11, port: 443, cipher: aes-128-gcm, password: %s}
  - {name: HK-2, type: ss, server: 198.51.100.12, port: 443, cipher: aes-128-gcm, password: %s}
  - {name: JP-1, type: ss, server: 198.51.100.13, port: 443, cipher: aes-128-gcm, password: %s}
  - {name: SG-1, type: ss, server: 198.51.100.14, port: 443, cipher: aes-128-gcm, password: %s}
`, subPassSentinel, subPassSentinel, subPassSentinel, subPassSentinel)
		}
	}))
	defer subSrv.Close()

	cfgDir := filepath.Join(tmpDir, "mihomo-e2e")
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	initialYAML := buildReferenceConfigForE2E(subSrv.URL)
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o640); err != nil {
		t.Fatal(err)
	}

	fc, ctrlSrv := newFakeMihomoController(t, ctrlSecretSentinel, cfgDir, map[string]string{
		"Proxy": "Auto-HK",
	})

	// 创建 mihomo controller secret 与实例
	ctrlSec, err := svcs.Secret.Create(ctx, "admin1", "192.0.2.1", secret.CreateInput{
		Name:  "e2e-ctrl-secret",
		Kind:  secret.KindMihomo,
		Value: ctrlSecretSentinel,
	})
	if err != nil {
		t.Fatal(err)
	}
	instCol, _ := app.FindCollectionByNameOrId(migrations.CollectionMihomoInstances)
	inst := core.NewRecord(instCol)
	inst.Set("name", "e2e-mihomo")
	inst.Set("controller_url", ctrlSrv.URL)
	inst.Set("secret", ctrlSec.ID)
	inst.Set("config_path", cfgPath)
	inst.Set("reload_path", cfgPath)
	inst.Set("manage_config", true)
	inst.Set("auto_apply_owned", false)
	inst.Set("proxy_mode", "off")
	inst.Set("auto_apply_subscriptions", false)
	inst.Set("enabled", true)
	if err := app.Save(inst); err != nil {
		t.Fatal(err)
	}

	// 预先同步既有托管条目的数据库记录（对应初始 config.yaml 中的 exposure:exp1）
	if _, err := svcs.MihomoManaged.OwnerSync(ctx, "system:exposure", "exposure:exp1", []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "existing-exp1.example.com"},
	}); err != nil {
		t.Fatalf("seed exp1 OwnerSync failed: %v", err)
	}

	// Step 1: 导入参考结构配置 -> 往返等价通过 -> 开启 full 模式
	imp, err := svcs.Proxy.ImportInstanceConfig(ctx, "admin1", "192.0.2.1", inst.Id, proxy.ImportOptions{})
	if err != nil {
		t.Fatalf("ImportInstanceConfig failed: %v", err)
	}
	if !imp.RoundTripOK {
		t.Fatalf("expected RoundTripOK=true, got diffs: %+v", imp.Report.RoundTrip.DisallowedDiffs)
	}
	if imp.Report.Counts.Sources != 3 || imp.Report.Counts.Groups != 3 || imp.Report.Counts.Rules != 3 || imp.Report.Counts.ManagedRules != 1 {
		t.Fatalf("unexpected import counts (managed rule should be excluded): %+v", imp.Report.Counts)
	}
	if _, err := svcs.Proxy.SwitchProxyMode(ctx, "admin1", "192.0.2.1", inst.Id, proxy.ProxyModeFull); err != nil {
		t.Fatalf("SwitchProxyMode(full) failed: %v", err)
	}

	// Step 2: A5 #3 验证 full 模式下 OwnerManagedStatus 在未 Apply 前报告 pending，Apply 后报告 synced
	exp2Specs := []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "app2.example.com"},
	}
	if _, err := svcs.MihomoManaged.OwnerSync(ctx, "system:exposure", "exposure:exp2", exp2Specs); err != nil {
		t.Fatalf("OwnerSync exp2 failed: %v", err)
	}
	stBefore, err := svcs.MihomoManaged.OwnerManagedStatus(ctx, "exposure:exp2", exp2Specs)
	if err != nil || stBefore.PendingInstances != 1 || stBefore.SyncedInstances != 0 {
		t.Fatalf("A5 #3: expected exp2 pending=1 synced=0 before proxy apply, got: %+v err=%v", stBefore, err)
	}
	prevExp2, err := svcs.Proxy.PreviewApply(ctx, inst.Id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svcs.Proxy.ApplyPlan(ctx, "admin1", "192.0.2.1", inst.Id, prevExp2.PlanID); err != nil {
		t.Fatalf("ApplyPlan exp2 failed: %v", err)
	}
	stAfter, err := svcs.MihomoManaged.OwnerManagedStatus(ctx, "exposure:exp2", exp2Specs)
	if err != nil || stAfter.SyncedInstances != 1 || stAfter.PendingInstances != 0 {
		t.Fatalf("A5 #3: expected exp2 synced=1 pending=0 after proxy apply, got: %+v err=%v", stAfter, err)
	}

	// Step 3: A5 #2 / B1 验证 full 模式下开启 auto_apply_owned 自动应用 Exposure 真实组合条目（同时下发 rule_direct + fake_ip_filter）
	instRec, _ := app.FindRecordById(migrations.CollectionMihomoInstances, inst.Id)
	instRec.Set("auto_apply_owned", true)
	if err := app.Save(instRec); err != nil {
		t.Fatal(err)
	}
	exp3Specs := []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "app3.example.com"},
		{Kind: managed.KindFakeIPFilter, Value: "app3.example.com"},
	}
	syncRes3, err := svcs.MihomoManaged.OwnerSync(ctx, "system:exposure", "exposure:exp3", exp3Specs)
	if err != nil {
		t.Fatalf("OwnerSync exp3 failed: %v", err)
	}
	if len(syncRes3.Instances) != 1 || !syncRes3.Instances[0].AutoApplied || syncRes3.Instances[0].AutoApplySkipped {
		t.Fatalf("A5 #2 / B1: expected exp3 (rule_direct+fake_ip_filter) cleanly auto-applied in full mode without skip flag, got: %+v", syncRes3.Instances)
	}
	stExp3, _ := svcs.MihomoManaged.OwnerManagedStatus(ctx, "exposure:exp3", exp3Specs)
	if stExp3.SyncedInstances != 1 || stExp3.PendingInstances != 0 {
		t.Fatalf("A5 #2 / B1: expected exp3 synced immediately after auto-apply, got: %+v", stExp3)
	}
	// 验证有未确认用户规则改动时 auto_apply_owned 跳过
	tmpRule, err := svcs.Proxy.CreateRule(ctx, "admin1", "192.0.2.1", inst.Id, proxy.RuleInput{
		Raw: "DOMAIN,unconfirmed.example.com,DIRECT",
	})
	if err != nil {
		t.Fatal(err)
	}
	syncRes4, err := svcs.MihomoManaged.OwnerSync(ctx, "system:exposure", "exposure:exp4", []managed.OwnerEntrySpec{
		{Kind: managed.KindRuleDirect, Value: "app4.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(syncRes4.Instances) != 1 || syncRes4.Instances[0].AutoApplied || !syncRes4.Instances[0].AutoApplySkipped {
		t.Fatalf("A5 #2: expected auto-apply skipped due to unconfirmed proxy change, got: %+v", syncRes4.Instances)
	}
	_ = svcs.Proxy.DeleteRule(ctx, "admin1", "192.0.2.1", tmpRule.ID)
	pClean, _ := svcs.Proxy.PreviewApply(ctx, inst.Id)
	_, _ = svcs.Proxy.ApplyPlan(ctx, "admin1", "192.0.2.1", inst.Id, pClean.PlanID)

	// Step 4: 把 provider-a 从 passthrough_http 切换为 ohmynet 抓取的 subscription -> 刷新 -> 预览 -> Apply
	srcs, _ := svcs.Proxy.ListSources(ctx, inst.Id)
	var srcA proxy.SourceDTO
	for _, s := range srcs {
		if s.Name == "provider-a" {
			srcA = s
			break
		}
	}
	if srcA.ID == "" {
		t.Fatal("provider-a not found after import")
	}
	subURL := subSrv.URL + "/sub-a"
	allowPriv := true
	if _, err := svcs.Proxy.UpdateSource(ctx, "admin1", "192.0.2.1", srcA.ID, proxy.SourceInput{
		Name:         "provider-a",
		Kind:         proxy.SourceKindSubscription,
		URL:          &subURL,
		AllowPrivate: &allowPriv,
	}); err != nil {
		t.Fatalf("convert provider-a to subscription failed: %v", err)
	}
	refA, err := svcs.Proxy.RefreshSource(ctx, "admin1", "192.0.2.1", srcA.ID)
	if err != nil || refA.NodeCount != 4 {
		t.Fatalf("refresh provider-a failed: err=%v res=%+v", err, refA)
	}

	// 记录当前 Selector 选择为 Auto-HK，验证 Apply 重载后恢复！
	fc.mu.Lock()
	fc.selectors["Proxy"] = "Auto-HK"
	fc.mu.Unlock()

	prevSub, err := svcs.Proxy.PreviewApply(ctx, inst.Id)
	if err != nil {
		t.Fatalf("PreviewApply after subscription conversion failed: %v", err)
	}
	if _, err := svcs.Proxy.ApplyPlan(ctx, "admin1", "192.0.2.1", inst.Id, prevSub.PlanID); err != nil {
		t.Fatalf("ApplyPlan after subscription conversion failed: %v", err)
	}

	// 校验 provider 文件落盘、mihomo 节点数校验通过、Selector 恢复、非接管字节原样保留
	provFile := filepath.Join(cfgDir, proxy.ManagedProvidersDirName, srcA.ID+".yaml")
	if _, err := os.Stat(provFile); err != nil {
		t.Fatalf("expected managed provider file %s on disk: %v", provFile, err)
	}
	fc.mu.Lock()
	gotSel := fc.selectors["Proxy"]
	gotNodesA := fc.providerNodes["provider-a"]
	fc.mu.Unlock()
	if gotSel != "Auto-HK" {
		t.Fatalf("expected Selector 'Proxy' restored to 'Auto-HK', got %q", gotSel)
	}
	if gotNodesA != 4 {
		t.Fatalf("expected fake controller provider-a node count=4, got %d", gotNodesA)
	}
	curCfgBytes, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(curCfgBytes), "# top-level custom comment preserved byte-for-byte") ||
		!strings.Contains(string(curCfgBytes), "  # custom dns comment") {
		t.Fatalf("non-managed comments were not preserved byte-for-byte")
	}

	// 记录一个历史快照点供后面回滚验证（先再做一次 Apply 以便有一个含 4 节点 provider-a 的已归档快照）
	if _, err := svcs.Proxy.UpdateInstanceSettings(ctx, "admin1", "192.0.2.1", inst.Id, true); err != nil {
		t.Fatal(err)
	}
	// Step 5: D6 自动应用（4 -> 5 节点自动应用，且触发加密快照归档 4 节点版本！）
	subMode.Store(1)
	refAuto, err := svcs.Proxy.RefreshSource(ctx, "admin1", "192.0.2.1", srcA.ID)
	if err != nil || refAuto.AutoApply == nil || !refAuto.AutoApply.Applied {
		t.Fatalf("expected D6 auto-apply for 4->5 nodes, got err=%v res=%+v", err, refAuto)
	}
	snapsAfterAuto, _ := svcs.Proxy.ListConfigSnapshots(ctx, inst.Id)
	if len(snapsAfterAuto) == 0 {
		t.Fatal("expected config snapshots archived")
	}
	snapWith4Nodes := snapsAfterAuto[0].ID // auto-apply 前归档的正是 4 节点版本

	// Step 5b: 空订阅不自动应用 + 500 保留旧快照
	subMode.Store(2)
	refZero, err := svcs.Proxy.RefreshSource(ctx, "admin1", "192.0.2.1", srcA.ID)
	if err != nil || refZero.AutoApply == nil || refZero.AutoApply.Applied {
		t.Fatalf("expected 0-node subscription NOT auto-applied, got err=%v res=%+v", err, refZero)
	}
	subMode.Store(1)
	_, _ = svcs.Proxy.RefreshSource(ctx, "admin1", "192.0.2.1", srcA.ID) // 恢复 5 节点快照
	subMode.Store(3)
	ref500, err := svcs.Proxy.RefreshSource(ctx, "admin1", "192.0.2.1", srcA.ID)
	if err != nil || ref500.Status != proxy.SnapshotStatusFailed {
		t.Fatalf("expected failed refresh on 500, got err=%v res=%+v", err, ref500)
	}

	// Step 6: 注入重载失败 -> 校验 config.yaml 与 provider 文件精确回滚
	beforeFailCfg, _ := os.ReadFile(cfgPath)
	beforeFailProv, _ := os.ReadFile(provFile)
	addedRule, err := svcs.Proxy.CreateRule(ctx, "admin1", "192.0.2.1", inst.Id, proxy.RuleInput{
		Raw: "DOMAIN,rollback-test.example.com,DIRECT",
	})
	if err != nil {
		t.Fatal(err)
	}
	prevFail, err := svcs.Proxy.PreviewApply(ctx, inst.Id)
	if err != nil {
		t.Fatal(err)
	}
	fc.mu.Lock()
	fc.rejectSubstring = "rollback-test.example.com"
	fc.mu.Unlock()
	applyFailRes, applyErr := svcs.Proxy.ApplyPlan(ctx, "admin1", "192.0.2.1", inst.Id, prevFail.PlanID)
	fc.mu.Lock()
	fc.rejectSubstring = ""
	fc.mu.Unlock()
	if !errors.Is(applyErr, proxy.ErrVerifyFailed) {
		t.Fatalf("expected proxy.ErrVerifyFailed on reload failure, got: %v", applyErr)
	}
	if applyFailRes == nil || applyFailRes.ReconcileResult == nil || len(applyFailRes.ReconcileResult.Steps) != 1 || applyFailRes.ReconcileResult.Steps[0].RollbackError != "" || len(applyFailRes.ReconcileResult.ManualActions) != 0 {
		t.Fatalf("expected clean automatic rollback without manual_actions, got: %+v", applyFailRes)
	}
	if applyFailRes.ReconcileResult.Steps[0].Status != reconcile.StatusFailed && applyFailRes.ReconcileResult.Steps[0].Status != reconcile.StatusReverted {
		t.Fatalf("unexpected step status on reload failure: %q", applyFailRes.ReconcileResult.Steps[0].Status)
	}
	afterFailCfg, _ := os.ReadFile(cfgPath)
	afterFailProv, _ := os.ReadFile(provFile)
	if !bytes.Equal(beforeFailCfg, afterFailCfg) || !bytes.Equal(beforeFailProv, afterFailProv) {
		t.Fatalf("expected config.yaml and provider file rolled back byte-for-byte on reload failure")
	}
	_ = svcs.Proxy.DeleteRule(ctx, "admin1", "192.0.2.1", addedRule.ID)

	// Step 7: 外部修改 -> Apply 返回 ErrExternalModification（HTTP 409）
	prevExt, err := svcs.Proxy.PreviewApply(ctx, inst.Id)
	if err != nil {
		t.Fatal(err)
	}
	extCfg := strings.Replace(string(beforeFailCfg), "  # custom dns comment\n", "  # custom dns comment\n  # user-external-dns-tweak\n", 1)
	if err := os.WriteFile(cfgPath, []byte(extCfg), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := svcs.Proxy.ApplyPlan(ctx, "admin1", "192.0.2.1", inst.Id, prevExt.PlanID); !errors.Is(err, proxy.ErrExternalModification) {
		t.Fatalf("expected proxy.ErrExternalModification on external edit, got: %v", err)
	}

	// Step 8: A4 #2 历史快照回滚：默认 scope="proxy_keys" 保留外部 dns 修改，显式 scope="full_file" 恢复全文
	prevRBKeys, err := svcs.Proxy.PreviewRollback(ctx, inst.Id, snapWith4Nodes, "")
	if err != nil {
		t.Fatalf("PreviewRollback(default proxy_keys) failed: %v", err)
	}
	if prevRBKeys.Scope != "proxy_keys" {
		t.Fatalf("expected default rollback scope=proxy_keys, got %q", prevRBKeys.Scope)
	}
	if _, err := svcs.Proxy.ApplyPlan(ctx, "admin1", "192.0.2.1", inst.Id, prevRBKeys.PlanID); err != nil {
		t.Fatalf("ApplyPlan(rollback proxy_keys) failed: %v", err)
	}
	afterRBKeysCfg, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(afterRBKeysCfg), "# user-external-dns-tweak") {
		t.Fatalf("A4 #2 violation: proxy_keys rollback overwrote unmanaged dns modification")
	}
	fc.mu.Lock()
	rolledNodes := fc.providerNodes["provider-a"]
	fc.mu.Unlock()
	if rolledNodes != 4 {
		t.Fatalf("expected provider-a rolled back to 4 nodes, got %d", rolledNodes)
	}

	prevRBFull, err := svcs.Proxy.PreviewRollback(ctx, inst.Id, snapWith4Nodes, "full_file")
	if err != nil {
		t.Fatalf("PreviewRollback(full_file) failed: %v", err)
	}
	hasWarn := false
	for _, w := range prevRBFull.Warnings {
		if w.Code == "rollback_full_file_overwrites_unmanaged" {
			hasWarn = true
		}
	}
	if !hasWarn {
		t.Fatalf("expected rollback_full_file_overwrites_unmanaged warning for full_file rollback")
	}
	if _, err := svcs.Proxy.ApplyPlan(ctx, "admin1", "192.0.2.1", inst.Id, prevRBFull.PlanID); err != nil {
		t.Fatalf("ApplyPlan(rollback full_file) failed: %v", err)
	}
	afterRBFullCfg, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(afterRBFullCfg), "# user-external-dns-tweak") {
		t.Fatalf("expected full_file rollback to restore entire config.yaml including dns")
	}

	// Step 9: 哨兵扫描：controller secret 与订阅节点密码绝不出现在预览、审计或日志中
	auditPage, _ := svcs.Audit.Query(ctx, audit.QueryFilter{PerPage: 200})
	auditJSON, _ := json.Marshal(auditPage)
	prevJSON, _ := json.Marshal(prevSub)
	for _, sentinel := range []string{ctrlSecretSentinel, subPassSentinel, "SENTINEL_E2E_HTTP_provider-a"} {
		if strings.Contains(string(auditJSON), sentinel) {
			t.Errorf("SENTINEL LEAK in audit logs: %s", sentinel)
		}
		if strings.Contains(string(prevJSON), sentinel) {
			t.Errorf("SENTINEL LEAK in preview response: %s", sentinel)
		}
		if strings.Contains(logBuf.String(), sentinel) {
			t.Errorf("SENTINEL LEAK in slog output: %s", sentinel)
		}
	}
}

// TestProxyHTTPRoutesAndRBAC 验证 /api/proxy/* 全量路由的认证、viewer 只读限制、admin 写能力与 409 状态码。
func TestProxyHTTPRoutesAndRBAC(t *testing.T) {
	app, _, mux := setupServerTestEnv(t)

	usersCol, err := app.FindCollectionByNameOrId(migrations.CollectionUsers)
	if err != nil {
		t.Fatal(err)
	}
	makeTok := func(email, role string) string {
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
	adminTok := makeTok("m4a-admin@example.com", "admin")
	viewerTok := makeTok("m4a-viewer@example.com", "viewer")

	// 准备测试实例与配置文件
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(`mixed-port: 7890
proxies:
  - name: Node-A
    type: ss
    server: 198.51.100.20
    port: 8388
    cipher: aes-128-gcm
    password: SENTINEL_HTTP_RBAC_PASS
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - Node-A
      - DIRECT
rules:
  - MATCH,Proxy
`), 0o640); err != nil {
		t.Fatal(err)
	}
	_, ctrlSrv := newFakeMihomoController(t, "", cfgDir, map[string]string{"Proxy": "Node-A"})

	instCol, _ := app.FindCollectionByNameOrId(migrations.CollectionMihomoInstances)
	inst := core.NewRecord(instCol)
	inst.Set("name", "rbac-mihomo")
	inst.Set("controller_url", ctrlSrv.URL)
	inst.Set("config_path", cfgPath)
	inst.Set("reload_path", cfgPath)
	inst.Set("manage_config", true)
	inst.Set("proxy_mode", "off")
	inst.Set("enabled", true)
	if err := app.Save(inst); err != nil {
		t.Fatal(err)
	}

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

	base := "/api/proxy/instances/" + inst.Id

	// 1. 未认证 -> 401
	if rec := doJSON(http.MethodGet, base+"/status", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rec.Code)
	}

	// 2. admin 导入并切换 full
	if rec := doJSON(http.MethodPost, base+"/import", adminTok, `{}`); rec.Code != http.StatusOK {
		t.Fatalf("admin POST import expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := doJSON(http.MethodPut, base+"/mode", adminTok, `{"proxy_mode":"full"}`); rec.Code != http.StatusOK {
		t.Fatalf("admin PUT mode=full expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. viewer 可读全部 GET 接口及无副作用校验/预览成员接口，且不含密码明文
	viewerAllowed := []struct {
		method, path, body string
	}{
		{http.MethodGet, base + "/status", ""},
		{http.MethodGet, base + "/imports", ""},
		{http.MethodGet, base + "/sources", ""},
		{http.MethodGet, base + "/manual-nodes", ""},
		{http.MethodGet, base + "/groups", ""},
		{http.MethodGet, base + "/rule-providers", ""},
		{http.MethodGet, base + "/rules", ""},
		{http.MethodGet, base + "/managed-rules", ""},
		{http.MethodGet, base + "/config-snapshots", ""},
		{http.MethodGet, "/api/proxy/region-presets", ""},
		{http.MethodPost, "/api/proxy/rules/validate", `{"rule":"DOMAIN,example.com,DIRECT"}`},
		{http.MethodPost, base + "/groups/preview-members", `{"use":[],"filter":"","exclude_filter":""}`},
	}
	for _, ep := range viewerAllowed {
		rec := doJSON(ep.method, ep.path, viewerTok, ep.body)
		if rec.Code != http.StatusOK {
			t.Fatalf("viewer %s %s expected 200, got %d (%s)", ep.method, ep.path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "SENTINEL_HTTP_RBAC_PASS") {
			t.Fatalf("viewer %s %s leaked manual node password!", ep.method, ep.path)
		}
	}

	// 4. viewer 调用全部写/预览/Apply/回滚接口 -> 403
	viewerForbidden := []struct {
		method, path, body string
	}{
		{http.MethodPut, base + "/mode", `{"proxy_mode":"off"}`},
		{http.MethodPut, base + "/settings", `{"auto_apply_subscriptions":true}`},
		{http.MethodPost, base + "/import", `{}`},
		{http.MethodPost, base + "/sources", `{"name":"s1","kind":"subscription","url":"https://example.com/sub"}`},
		{http.MethodPost, base + "/manual-nodes", `{"name":"n1","definition":{"type":"ss","server":"198.51.100.1","port":443}}`},
		{http.MethodPost, base + "/groups", `{"name":"g1","type":"select","members":["DIRECT"]}`},
		{http.MethodPost, base + "/rules", `{"raw":"DOMAIN,a.example.com,DIRECT"}`},
		{http.MethodPost, base + "/preview", `{}`},
		{http.MethodPost, base + "/apply", `{"plan_id":"p1"}`},
		{http.MethodPost, base + "/config-snapshots/snap1/preview-rollback", `{}`},
	}
	for _, ep := range viewerForbidden {
		rec := doJSON(ep.method, ep.path, viewerTok, ep.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s expected 403, got %d (%s)", ep.method, ep.path, rec.Code, rec.Body.String())
		}
	}

	// 5. admin 预览 -> 外部篡改 config.yaml -> Apply 返回 409 Conflict
	prevRec := doJSON(http.MethodPost, base+"/preview", adminTok, `{}`)
	if prevRec.Code != http.StatusOK {
		t.Fatalf("admin preview failed: %d %s", prevRec.Code, prevRec.Body.String())
	}
	var prevBody struct {
		PlanID string `json:"plan_id"`
	}
	if err := json.Unmarshal(prevRec.Body.Bytes(), &prevBody); err != nil || prevBody.PlanID == "" {
		t.Fatalf("invalid preview body: %s", prevRec.Body.String())
	}
	raw, _ := os.ReadFile(cfgPath)
	_ = os.WriteFile(cfgPath, append(raw, []byte("# ext-edit-409\n")...), 0o640)

	applyRec := doJSON(http.MethodPost, base+"/apply", adminTok, fmt.Sprintf(`{"plan_id":%q}`, prevBody.PlanID))
	if applyRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict after external config edit, got %d (%s)", applyRec.Code, applyRec.Body.String())
	}
}
