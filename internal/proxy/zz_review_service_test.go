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

func zzNodes(n int, pwSalt string) string {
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

const zzBaseCfg = `mixed-port: 7890
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DIRECT
rules:
  - MATCH,Proxy
`

func zzSetupFull(t *testing.T, h *testProxyHarness, srvURLs map[string]string) map[string]string {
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

// 探针：D6 的 50% 基准取「上一份快照」而非「当前已部署」——被拦截一次后，第二次刷新即可自动应用大幅缩水的节点集。
func TestZZReviewD6BaselineBypass(t *testing.T) {
	t.Parallel()
	var body atomic.Value
	body.Store(zzNodes(10, ""))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body.Load().(string))) }))
	defer srv.Close()
	h := newTestProxyHarness(t, zzBaseCfg)
	ids := zzSetupFull(t, h, map[string]string{"sub": srv.URL + "/s"})
	ctx := context.Background()
	base := h.bridge.applyCount

	body.Store(zzNodes(2, ""))
	r1, err := h.svc.RefreshSource(ctx, "a", "192.0.2.1", ids["sub"])
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("10->2: applied=%v reason=%q", r1.AutoApply.Applied, r1.AutoApply.Reason)
	body.Store(zzNodes(2, "-x")) // 内容变化，节点数仍为 2
	r2, err := h.svc.RefreshSource(ctx, "a", "192.0.2.1", ids["sub"])
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("2->2: applied=%v reason=%q", r2.AutoApply.Applied, r2.AutoApply.Reason)
	if h.bridge.applyCount != base {
		t.Errorf("D6 bypass: deployed 10 -> 2 nodes (80%% drop) without confirmation after second refresh")
	}
}

// 探针：D6 只看触发刷新的那个源；另一个源此前被拦截的 0 节点快照会被捎带自动应用。
func TestZZReviewD6CrossSourceBundling(t *testing.T) {
	t.Parallel()
	var bodyA, bodyB atomic.Value
	bodyA.Store(zzNodes(10, ""))
	bodyB.Store(strings.ReplaceAll(zzNodes(5, ""), "N-", "B-"))
	sa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(bodyA.Load().(string))) }))
	defer sa.Close()
	sb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(bodyB.Load().(string))) }))
	defer sb.Close()
	h := newTestProxyHarness(t, zzBaseCfg)
	ids := zzSetupFull(t, h, map[string]string{"subA": sa.URL + "/a", "subB": sb.URL + "/b"})
	ctx := context.Background()
	base := h.bridge.applyCount

	bodyB.Store("proxies: []\n")
	rb, err := h.svc.RefreshSource(ctx, "a", "192.0.2.1", ids["subB"])
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("B 5->0: status=%s applied=%v reason=%q", rb.Status, rb.AutoApply.Applied, rb.AutoApply.Reason)
	bodyA.Store(zzNodes(11, ""))
	ra, err := h.svc.RefreshSource(ctx, "a", "192.0.2.1", ids["subA"])
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("A 10->11: applied=%v reason=%q", ra.AutoApply.Applied, ra.AutoApply.Reason)
	raw, _ := os.ReadFile(filepath.Join(h.bridge.providerDir, ids["subB"]+".yaml"))
	if h.bridge.applyCount != base && !strings.Contains(string(raw), "B-1") {
		t.Errorf("D6 bypass: B's empty provider auto-applied alongside A; B file now:\n%s", raw)
	}
}

const zzImportCfg = `mixed-port: 7890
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
    url: https://sub.example.com/s?token=ZZSENTINELURL
    interval: 3600
    path: ./providers/p1.yaml
    header:
      User-Agent: [clash.meta]
      Authorization: [Bearer ZZSENTINELHDR]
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
    url: https://rules.example.com/r.mrs?k=ZZSENTINELRP
    path: ./rules/rp1.mrs
    interval: 86400
rules:
  - RULE-SET,RP1,G1
  - DOMAIN-SUFFIX,example.com,G1
  - MATCH,G1
`

// 探针：往返比较用的是内存中的导入结果；落库后（JSON 字段、加密 JSON 定义）再编译出的结果是否仍与原文件等价。
func TestZZReviewImportPersistFidelity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newTestProxyHarness(t, zzImportCfg)
	imp, err := h.svc.ImportInstanceConfig(ctx, "a", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("round_trip_ok=%v disallowed=%+v", imp.RoundTripOK, imp.Report.RoundTrip.DisallowedDiffs)
	if !imp.RoundTripOK {
		t.Skip("fixture not equivalent in-memory; skip persisted comparison")
	}
	if _, err := h.svc.SwitchProxyMode(ctx, "a", "192.0.2.1", h.instanceID, proxy.ProxyModeFull); err != nil {
		t.Fatal(err)
	}
	pv, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"ZZSENTINELURL", "ZZSENTINELHDR", "ZZSENTINELRP", "11111111-1111"} {
		if strings.Contains(pv.RedactedConfigDiff, s) {
			t.Errorf("preview diff leaks %s", s)
		}
	}
	if _, err := h.svc.ApplyPlan(ctx, "a", "192.0.2.1", h.instanceID, pv.PlanID); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(h.configPath)
	var a, b map[string]any
	_ = yaml.Unmarshal([]byte(zzImportCfg), &a)
	_ = yaml.Unmarshal(after, &b)
	for _, k := range proxy.ManagedTopLevelKeys {
		if !reflect.DeepEqual(a[k], b[k]) {
			t.Errorf("persisted compile differs at %s:\norig=%#v\nnew =%#v", k, a[k], b[k])
		}
	}
}

// 探针：预览脱敏覆盖面。
func TestZZReviewRedactCoverage(t *testing.T) {
	in := `# old: https://sub.example.com/s?token=ZZC1
authentication:
  - "user:ZZAUTHPASS"
secret: ZZCTRL # rotated from ZZOLD
proxies:
  - {name: a, type: ss, server: 192.0.2.1, port: 1, cipher: x, password: ZZFLOW, plugin-opts: {mode: tls, password: ZZPLUG}}
  - name: b
    type: hysteria
    auth_str: ZZUNDERSCORE
    obfs_password: ZZUNDER2
    Password: ZZCASE
    reality-opts: {public-key: ZZPUB, short-id: ZZSID}
proxy-providers:
  p:
    type: http
    url: https://sub.example.com/api/v1/client/subscribe/ZZPATHTOKEN
dns:
  nameserver:
    - https://dns.example.com/dns-query/ZZDOHPATH
`
	redactKey := []byte("0123456789abcdef0123456789abcdef")
	out, err := proxy.RedactYAMLForPreviewWithKey(redactKey, []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"ZZC1", "ZZAUTHPASS", "ZZCTRL", "ZZOLD", "ZZFLOW", "ZZPLUG", "ZZUNDERSCORE", "ZZUNDER2", "ZZCASE", "ZZPUB", "ZZSID", "ZZPATHTOKEN", "ZZDOHPATH"} {
		if strings.Contains(out, s) {
			t.Errorf("redacted preview still contains %s", s)
		}
	}
}
