package proxy_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Derrors/ohmynet/internal/proxy"
	"gopkg.in/yaml.v3"
)

func buildFixtureNodesYAML(n int, pwSalt string) string {
	if n == 0 {
		return "proxies: []\n"
	}
	var sb strings.Builder
	sb.WriteString("proxies:\n")
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&sb, "  - {name: 'N-%d', type: ss, server: 198.51.100.%d, port: 443, cipher: aes-128-gcm, password: p-%d%s}\n", i, 10+i, i, pwSalt)
	}
	return sb.String()
}

const autoApplyBaseCfg = `mixed-port: 7890
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DIRECT
rules:
  - MATCH,Proxy
`

func setupFullAutoApplyHarness(t *testing.T, h *testProxyHarness, srvURLs map[string]string) map[string]string {
	ctx := context.Background()
	if _, err := h.svc.ImportInstanceConfig(ctx, "a", "192.0.2.1", h.instanceID, proxy.ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.SwitchProxyMode(ctx, "a", "192.0.2.1", h.instanceID, proxy.ProxyModeFull); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	var use []string
	for name, u := range srvURLs {
		src, err := h.svc.CreateSource(ctx, "a", "192.0.2.1", h.instanceID, proxy.SourceInput{
			Name: name, Kind: proxy.SourceKindSubscription, URL: strPtr(u), AllowPrivate: boolPtr(true),
		})
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = src.ID
		use = append(use, name)
	}
	groups, _ := h.svc.ListGroups(ctx, h.instanceID)
	if _, err := h.svc.UpdateGroup(ctx, "a", "192.0.2.1", groups[0].ID, proxy.GroupInput{
		Name: "Proxy", Type: proxy.GroupTypeSelect, Members: []string{"DIRECT"}, Use: use,
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if _, err := h.svc.RefreshSource(ctx, "a", "192.0.2.1", id); err != nil {
			t.Fatal(err)
		}
	}
	prev, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.ApplyPlan(ctx, "a", "192.0.2.1", h.instanceID, prev.PlanID); err != nil {
		t.Fatal(err)
	}
	autoOn := true
	if _, err := h.svc.ApplyInstanceSettings(ctx, "a", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{AutoApplySubscriptions: &autoOn}); err != nil {
		t.Fatal(err)
	}
	return ids
}

// 自动应用 50% 节点骤降阈值基准必须取「当前已部署节点数」而非「上一份未部署快照」，防止二次刷新绕过拦截。
func TestAutoApplyThresholdUsesDeployedBaseline(t *testing.T) {
	t.Parallel()
	var body atomic.Value
	body.Store(buildFixtureNodesYAML(10, ""))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body.Load().(string))) }))
	defer srv.Close()
	h := newTestProxyHarness(t, autoApplyBaseCfg)
	ids := setupFullAutoApplyHarness(t, h, map[string]string{"sub": srv.URL + "/s"})
	ctx := context.Background()
	base := h.bridge.applyCount

	body.Store(buildFixtureNodesYAML(2, ""))
	r1, err := h.svc.RefreshSource(ctx, "a", "192.0.2.1", ids["sub"])
	if err != nil {
		t.Fatal(err)
	}
	if r1.AutoApply.Applied {
		t.Fatalf("expected 10->2 node drop blocked from auto-apply, got applied=true")
	}
	body.Store(buildFixtureNodesYAML(2, "-x"))
	r2, err := h.svc.RefreshSource(ctx, "a", "192.0.2.1", ids["sub"])
	if err != nil {
		t.Fatal(err)
	}
	if r2.AutoApply.Applied {
		t.Fatalf("expected second refresh still blocked against deployed 10-node baseline, got applied=true")
	}
	if h.bridge.applyCount != base {
		t.Errorf("deployed 10 -> 2 nodes (80%% drop) auto-applied without confirmation after second refresh")
	}
}

// 另一订阅源此前被阈值拦截的空快照，不得在当前订阅源刷新时被捎带自动应用。
func TestAutoApplyDoesNotBundleOtherBlockedSource(t *testing.T) {
	t.Parallel()
	var bodyA, bodyB atomic.Value
	bodyA.Store(buildFixtureNodesYAML(10, ""))
	bodyB.Store(strings.ReplaceAll(buildFixtureNodesYAML(5, ""), "N-", "B-"))
	sa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(bodyA.Load().(string))) }))
	defer sa.Close()
	sb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(bodyB.Load().(string))) }))
	defer sb.Close()
	h := newTestProxyHarness(t, autoApplyBaseCfg)
	ids := setupFullAutoApplyHarness(t, h, map[string]string{"subA": sa.URL + "/a", "subB": sb.URL + "/b"})
	ctx := context.Background()
	base := h.bridge.applyCount

	bodyB.Store("proxies: []\n")
	rb, err := h.svc.RefreshSource(ctx, "a", "192.0.2.1", ids["subB"])
	if err != nil {
		t.Fatal(err)
	}
	if rb.AutoApply.Applied {
		t.Fatalf("expected subB 5->0 blocked from auto-apply, got applied=true")
	}
	bodyA.Store(buildFixtureNodesYAML(11, ""))
	if _, err := h.svc.RefreshSource(ctx, "a", "192.0.2.1", ids["subA"]); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(h.bridge.providerDir, ids["subB"]+".yaml"))
	if h.bridge.applyCount != base && !strings.Contains(string(raw), "B-1") {
		t.Errorf("B's empty provider auto-applied alongside A; B file now:\n%s", raw)
	}
}

const persistFidelityImportCfg = `mixed-port: 7890
proxies:
  - name: M1
    type: vmess
    server: 198.51.100.10
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    alterId: 0
    cipher: auto
    tls: true
    network: ws
    ws-opts:
      path: /p
      headers:
        Host: cdn.example.com
    smux:
      enabled: true
      max-streams: 8
    ip-version: ipv4-prefer
proxy-providers:
  P1:
    type: http
    url: https://sub.example.com/s?token=SENTINELURL
    interval: 3600
    path: ./providers/p1.yaml
    header:
      User-Agent: [clash.meta]
      Authorization: [Bearer SENTINELHDR]
    health-check: {enable: true, url: https://www.example.com/generate_204, interval: 300, timeout: 5000, lazy: true}
    override: {skip-cert-verify: true, additional-prefix: "[P1] "}
    size-limit: 0
proxy-groups:
  - name: G1
    type: url-test
    use: [P1]
    proxies: [M1]
    interval: "300"
    tolerance: 50
    exclude-filter: "(?i)x"
    lazy: false
    custom-x: {a: 1, b: [1, "2"], c: 9007199254740993}
rule-providers:
  RP1:
    type: http
    behavior: domain
    format: mrs
    url: https://rules.example.com/r.mrs?k=SENTINELRP
    path: ./rules/rp1.mrs
    interval: 86400
rules:
  - RULE-SET,RP1,G1
  - DOMAIN-SUFFIX,example.com,G1
  - MATCH,G1
`

// 导入结果持久化到数据库（JSON 字段与加密 JSON 定义）后再编译写回磁盘，必须仍与原配置文件等价。
func TestImportPersistCompileFidelity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newTestProxyHarness(t, persistFidelityImportCfg)
	imp, err := h.svc.ImportInstanceConfig(ctx, "a", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !imp.RoundTripOK {
		t.Fatalf("expected fixture equivalent in-memory before persisted comparison, disallowed=%+v", imp.Report.RoundTrip.DisallowedDiffs)
	}
	if _, err := h.svc.SwitchProxyMode(ctx, "a", "192.0.2.1", h.instanceID, proxy.ProxyModeFull); err != nil {
		t.Fatal(err)
	}
	pv, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"SENTINELURL", "SENTINELHDR", "SENTINELRP", "11111111-1111"} {
		if strings.Contains(pv.RedactedConfigDiff, s) {
			t.Errorf("preview diff leaks %s", s)
		}
	}
	if _, err := h.svc.ApplyPlan(ctx, "a", "192.0.2.1", h.instanceID, pv.PlanID); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(h.configPath)
	var a, b map[string]any
	_ = yaml.Unmarshal([]byte(persistFidelityImportCfg), &a)
	_ = yaml.Unmarshal(after, &b)
	for _, k := range proxy.ManagedTopLevelKeys {
		if !reflect.DeepEqual(a[k], b[k]) {
			t.Errorf("persisted compile differs at %s:\norig=%#v\nnew =%#v", k, a[k], b[k])
		}
	}
}

// 预览脱敏覆盖面：注释 URL、authentication、secret、流式节点密码、下划线凭据键与 DoH 路径均须脱敏。
func TestPreviewYAMLRedactionCoverage(t *testing.T) {
	t.Parallel()
	in := `# old: https://sub.example.com/s?token=SC1
authentication:
  - "user:SAUTHPASS"
secret: SCTRL # rotated from SOLD
proxies:
  - {name: a, type: ss, server: 192.0.2.1, port: 1, cipher: x, password: SFLOW, plugin-opts: {mode: tls, password: SPLUG}}
  - name: b
    type: hysteria
    auth_str: SUNDERSCORE
    obfs_password: SUNDER2
    Password: SCASE
    reality-opts: {public-key: SPUB, short-id: SSID}
proxy-providers:
  p:
    type: http
    url: https://sub.example.com/api/v1/client/subscribe/SPATHTOKEN
dns:
  nameserver:
    - https://dns.example.com/dns-query/SDOHPATH
`
	redactKey := []byte("0123456789abcdef0123456789abcdef")
	out, err := proxy.RedactYAMLForPreviewWithKey(redactKey, []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"SC1", "SAUTHPASS", "SCTRL", "SOLD", "SFLOW", "SPLUG", "SUNDERSCORE", "SUNDER2", "SCASE", "SPUB", "SSID", "SPATHTOKEN", "SDOHPATH"} {
		if strings.Contains(out, s) {
			t.Errorf("redacted preview still contains %s", s)
		}
	}
}
