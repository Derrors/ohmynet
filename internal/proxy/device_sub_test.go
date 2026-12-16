package proxy_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/proxy"
	"gopkg.in/yaml.v3"
)

func buildRichTestArtifact(t *testing.T) (*proxy.DeployedArtifact, string) {
	t.Helper()
	const ctrlSecretSentinel = "SENTINEL_NAS_CTRL_SECRET_4455"
	nasConfig := fmt.Sprintf(`mixed-port: 17890
allow-lan: true
external-controller: 127.0.0.1:9090
secret: %s
tun:
  enable: true
  stack: mixed
dns:
  enable: true
  nameserver:
    - 192.0.2.53
proxies:
  - name: Manual-SS
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: manual-password-1
    interface-name: eth0
    routing-mark: 1234
proxy-providers:
  sub-file:
    type: file
    path: ./ohmynet-providers/src1.yaml
    override:
      additional-prefix: "[S1] "
      udp: true
  sub-http:
    type: http
    url: https://upstream.example.com/sub?token=UPSTREAM_SECRET_TOK
    path: /etc/mihomo/providers/sub-http.yaml
    interval: 3600
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - HK-Group
      - Manual-SS
      - OnlyHTTP-Group
      - DIRECT
  - name: HK-Group
    type: url-test
    use:
      - sub-file
    filter: "HK"
    url: http://example.com/204
    interval: 300
  - name: OnlyHTTP-Group
    type: select
    use:
      - sub-http
  - name: DropMe
    type: select
    proxies:
      - Manual-SS
rule-providers:
  public-rp:
    type: http
    behavior: domain
    url: https://rules.example.com/public/reject.yaml
    path: /etc/mihomo/ruleset/public-rp.yaml
    interval: 86400
  cred-query-rp:
    type: http
    behavior: domain
    url: https://rules.example.com/private/list.yaml?token=RP_QUERY_SECRET
    path: ./ruleset/cred-query.yaml
    interval: 86400
  cred-header-rp:
    type: http
    behavior: domain
    url: https://rules.example.com/private/hdr.yaml
    path: ./ruleset/cred-header.yaml
    header:
      Authorization:
        - Bearer RP_HEADER_SECRET
  local-file-rp:
    type: file
    behavior: domain
    path: ./ruleset/local.yaml
rules:
  - DOMAIN,nas.example.com,DIRECT # ohmynet:managed owner=exposure:exp1
  - DOMAIN,home.example.com,DIRECT # ohmynet:managed
  - RULE-SET,public-rp,REJECT
  - RULE-SET,cred-query-rp,PROXY
  - RULE-SET,cred-header-rp,PROXY
  - RULE-SET,local-file-rp,DIRECT
  - DOMAIN-SUFFIX,dropme.example.com,DropMe
  - DOMAIN-SUFFIX,direct-user.example.com,DIRECT
  - DOMAIN-SUFFIX,app.example.com,PROXY
  - MATCH,PROXY
`, ctrlSecretSentinel)

	provFiles := map[string][]byte{
		"src1.yaml": []byte(`proxies:
  - name: HK-01
    type: ss
    server: 198.51.100.21
    port: 443
    cipher: aes-256-gcm
    password: hk-password-1
  - name: JP-01
    type: ss
    server: 198.51.100.22
    port: 443
    cipher: aes-256-gcm
    password: jp-password-1
`),
	}
	userInfos := []proxy.UserInfo{
		{Upload: 100, Download: 200, Total: 10000, Expire: 1900000000},   // rem=9700, expire=1900000000
		{Upload: 4000, Download: 5000, Total: 10000, Expire: 2000000000}, // rem=1000, expire=2000000000
	}

	art, err := proxy.ExtractDeployedArtifactFromFiles([]byte(nasConfig), provFiles, userInfos, "2026-12-11T12:00:00Z")
	if err != nil {
		t.Fatalf("ExtractDeployedArtifactFromFiles: %v", err)
	}
	return art, ctrlSecretSentinel
}

func TestDeviceSubTemplateValidationForbiddenKeysAndAnchors(t *testing.T) {
	// 空模板允许（使用默认内置模板）
	if _, err := proxy.ValidateDeviceSubTemplate(""); err != nil {
		t.Fatalf("empty template should be valid, got %v", err)
	}
	// 默认内置模板自身合法
	if _, err := proxy.ValidateDeviceSubTemplate(proxy.DefaultDeviceSubTemplate); err != nil {
		t.Fatalf("DefaultDeviceSubTemplate invalid: %v", err)
	}
	// 允许 tun / dns / sniffer（手机客户端常见键，§3.2）
	validMobile := `mixed-port: 7890
allow-lan: false
mode: rule
tun:
  enable: true
  stack: system
  auto-route: true
sniffer:
  enable: true
dns:
  enable: true
  enhanced-mode: fake-ip
`
	if _, err := proxy.ValidateDeviceSubTemplate(validMobile); err != nil {
		t.Fatalf("valid mobile template rejected: %v", err)
	}

	// §6 #7：每个禁止键（含大小写与下划线变体）全部拒绝
	forbiddenCases := []struct {
		name string
		yaml string
	}{
		{"proxies", "proxies: []\n"},
		{"PROXIES upper", "PROXIES: []\n"},
		{"proxy-providers", "proxy-providers: {}\n"},
		{"proxy_providers underscore", "proxy_providers: {}\n"},
		{"proxy-groups", "proxy-groups: []\n"},
		{"Proxy_Groups mixed", "Proxy_Groups: []\n"},
		{"rule-providers", "rule-providers: {}\n"},
		{"rule_providers underscore", "rule_providers: {}\n"},
		{"rules", "rules: []\n"},
		{"external-controller", "external-controller: 127.0.0.1:9090\n"},
		{"External_Controller", "External_Controller: 127.0.0.1:9090\n"},
		{"external-controller-tls", "external-controller-tls: 127.0.0.1:9443\n"},
		{"external-controller-unix", "external-controller-unix: /tmp/mihomo.sock\n"},
		{"external-controller-pipe", "external-controller-pipe: \\\\.\\pipe\\mihomo\n"},
		{"external-controller-cors", "external-controller-cors:\n  allow-origins: ['*']\n"},
		{"external-ui", "external-ui: ui\n"},
		{"external-ui-url", "external-ui-url: https://example.com/ui.zip\n"},
		{"EXTERNAL_UI_NAME", "EXTERNAL_UI_NAME: metacubexd\n"},
		{"secret", "secret: topsecret\n"},
		{"Secret mixed", "Secret: topsecret\n"},
		{"interface-name", "interface-name: eth0\n"},
		{"Interface_Name", "Interface_Name: eth0\n"},
		{"routing-mark", "routing-mark: 6666\n"},
		{"ROUTING_MARK", "ROUTING_MARK: 6666\n"},
		{"yaml anchor", "dns: &d\n  enable: true\n"},
		{"yaml alias", "a: &x\n  k: 1\nb: *x\n"},
		{"non-mapping sequence", "- item1\n- item2\n"},
		{"duplicate normalized keys", "mixed-port: 7890\nmixed_port: 7891\n"},
	}
	for _, tc := range forbiddenCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := proxy.ValidateDeviceSubTemplate(tc.yaml); err == nil {
				t.Errorf("expected template %q to be rejected, but succeeded", tc.name)
			}
		})
	}
}

func TestCompileDeviceSubscriptionD4D5PruningPoliciesAndDeterminism(t *testing.T) {
	art, ctrlSecret := buildRichTestArtifact(t)

	// 1. 默认编译（include_upstream_urls=false）
	out1, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{
		Artifact:            art,
		Format:              proxy.DeviceSubFormatProfile,
		IncludeUpstreamURLs: false,
	})
	if err != nil {
		t.Fatalf("CompileDeviceSubscription default: %v", err)
	}
	// 确定性验证：两次编译输出逐字节相同（§3.3 #4）
	out2, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{
		Artifact:            art,
		Format:              proxy.DeviceSubFormatProfile,
		IncludeUpstreamURLs: false,
	})
	if err != nil {
		t.Fatalf("CompileDeviceSubscription second run: %v", err)
	}
	if !bytes.Equal(out1.YAML, out2.YAML) {
		t.Fatal("device subscription output is not deterministic")
	}

	text := string(out1.YAML)

	// D4：NAS 非接管键与 controller secret 哨兵绝不出现，节点 NAS 绑定字段已剥离
	for _, forbidden := range []string{ctrlSecret, "external-controller", "192.0.2.53", "interface-name", "routing-mark", "UPSTREAM_SECRET_TOK", "RP_QUERY_SECRET", "RP_HEADER_SECRET"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("LEAK/D4/D5 violation: output contains forbidden token %q:\n%s", forbidden, text)
		}
	}

	// 解析最终 YAML 校验结构
	var parsed map[string]any
	if err := yaml.Unmarshal(out1.YAML, &parsed); err != nil {
		t.Fatalf("compiled YAML failed to parse: %v", err)
	}
	if _, hasPP := parsed["proxy-providers"]; hasPP {
		t.Fatalf("proxy-providers should be omitted when include_upstream_urls=false; got:\n%s", text)
	}

	// 验证内联节点包含 Manual-SS 及 file provider（应用了 additional-prefix）的 [S1] HK-01 与 [S1] JP-01
	for _, wantNode := range []string{"Manual-SS", "[S1] HK-01", "[S1] JP-01"} {
		if !strings.Contains(text, wantNode) {
			t.Fatalf("expected inlined node %q in output:\n%s", wantNode, text)
		}
	}

	// 验证 HK-Group 展开了过滤后的 [S1] HK-01 且不包含 [S1] JP-01；OnlyHTTP-Group 省略 HTTP provider 后变空并补入 DIRECT
	var doc struct {
		ProxyGroups   []map[string]any          `yaml:"proxy-groups"`
		RuleProviders map[string]map[string]any `yaml:"rule-providers"`
		Rules         []string                  `yaml:"rules"`
	}
	if err := yaml.Unmarshal(out1.YAML, &doc); err != nil {
		t.Fatalf("unmarshal structured output: %v", err)
	}
	groupByName := map[string]map[string]any{}
	for _, g := range doc.ProxyGroups {
		if n, _ := g["name"].(string); n != "" {
			groupByName[n] = g
		}
	}
	if hkMembers, _ := groupByName["HK-Group"]["proxies"].([]any); len(hkMembers) != 1 || hkMembers[0] != "[S1] HK-01" {
		t.Fatalf("HK-Group expected filtered inlined member [[S1] HK-01], got %#v", groupByName["HK-Group"])
	}
	if emptyMembers, _ := groupByName["OnlyHTTP-Group"]["proxies"].([]any); len(emptyMembers) != 1 || emptyMembers[0] != "DIRECT" {
		t.Fatalf("OnlyHTTP-Group expected auto-filled [DIRECT], got %#v", groupByName["OnlyHTTP-Group"])
	}

	// rule-providers：仅保留公开 public-rp（已重写绝对路径为相对路径），省略带 query/header/file 的 rule-providers
	if len(doc.RuleProviders) != 1 || doc.RuleProviders["public-rp"] == nil {
		t.Fatalf("expected only public-rp rule-provider when include_upstream_urls=false, got %#v", doc.RuleProviders)
	}
	if p, _ := doc.RuleProviders["public-rp"]["path"].(string); strings.HasPrefix(p, "/") {
		t.Fatalf("expected absolute NAS path rewritten to client-relative path, got %q", p)
	}

	// 托管 rule_direct 位于 rules 最前；省略的 rule-provider 对应 RULE-SET 规则已被删除
	if len(doc.Rules) < 2 || doc.Rules[0] != "DOMAIN,nas.example.com,DIRECT" || doc.Rules[1] != "DOMAIN,home.example.com,DIRECT" {
		t.Fatalf("expected managed direct rules first, got %#v", doc.Rules)
	}
	for _, r := range doc.Rules {
		if strings.Contains(r, "cred-query-rp") || strings.Contains(r, "cred-header-rp") || strings.Contains(r, "local-file-rp") {
			t.Fatalf("expected rule referencing omitted rule-provider to be dropped, found %q", r)
		}
	}

	// 验证告警覆盖 D5 与空组补 DIRECT
	warnCodes := map[string]bool{}
	for _, w := range out1.Warnings {
		warnCodes[w.Code] = true
	}
	for _, wantCode := range []string{"passthrough_provider_omitted", "credentialed_rule_provider_omitted", "file_rule_provider_omitted", "empty_group_filled_direct", "rule_dropped_omitted_rule_provider"} {
		if !warnCodes[wantCode] {
			t.Errorf("expected warning code %q, got warnings: %+v", wantCode, out1.Warnings)
		}
	}

	// 2. 开启 include_upstream_urls=true：包含 sub-http 与带凭据的 rule-providers，但仍省略 local-file-rp 与 NAS secret
	outUp, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{
		Artifact:            art,
		Format:              proxy.DeviceSubFormatProfile,
		IncludeUpstreamURLs: true,
	})
	if err != nil {
		t.Fatalf("CompileDeviceSubscription include_upstream_urls=true: %v", err)
	}
	upText := string(outUp.YAML)
	if !strings.Contains(upText, "UPSTREAM_SECRET_TOK") || !strings.Contains(upText, "RP_QUERY_SECRET") || !strings.Contains(upText, "RP_HEADER_SECRET") {
		t.Fatalf("expected upstream provider and credentialed rule-providers when include_upstream_urls=true:\n%s", upText)
	}
	if strings.Contains(upText, ctrlSecret) {
		t.Fatalf("NAS controller secret must NEVER appear even when include_upstream_urls=true")
	}

	// 3. include_groups 裁剪 + exclude_rules_with_policies（A3 #1：区分大小写、只作用于用户规则、托管 rule_direct 永不删除、无 MATCH 告警）
	outPruned, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{
		Artifact:                 art,
		Format:                   proxy.DeviceSubFormatProfile,
		IncludeGroups:            []string{"PROXY"},
		ExcludeRulesWithPolicies: []string{"DIRECT", "proxy", "PROXY"}, // "proxy" 小写不匹配 PROXY；"DIRECT" 不应删托管 rule_direct；"PROXY" 会删 MATCH,PROXY
	})
	if err != nil {
		t.Fatalf("CompileDeviceSubscription pruned: %v", err)
	}
	var prunedDoc struct {
		ProxyGroups []map[string]any `yaml:"proxy-groups"`
		Rules       []string         `yaml:"rules"`
	}
	if err := yaml.Unmarshal(outPruned.YAML, &prunedDoc); err != nil {
		t.Fatalf("unmarshal pruned yaml: %v", err)
	}
	if len(prunedDoc.ProxyGroups) != 1 || prunedDoc.ProxyGroups[0]["name"] != "PROXY" {
		t.Fatalf("expected only PROXY group after include_groups pruning, got %#v", prunedDoc.ProxyGroups)
	}
	// PROXY 成员中已去掉被裁剪的 HK-Group 和 OnlyHTTP-Group
	for _, m := range prunedDoc.ProxyGroups[0]["proxies"].([]any) {
		if m == "HK-Group" || m == "OnlyHTTP-Group" {
			t.Fatalf("pruned group %v should have been stripped from PROXY members", m)
		}
	}
	// 托管 rule_direct 即使 DIRECT 被排除也必须保留在最前面；用户 DIRECT 规则被排除；DropMe 规则被删；无 MATCH 规则触发告警
	if len(prunedDoc.Rules) < 2 || prunedDoc.Rules[0] != "DOMAIN,nas.example.com,DIRECT" || prunedDoc.Rules[1] != "DOMAIN,home.example.com,DIRECT" {
		t.Fatalf("managed rule_direct must NEVER be removed by exclude_rules_with_policies, got %#v", prunedDoc.Rules)
	}
	for _, r := range prunedDoc.Rules {
		if strings.Contains(r, "direct-user.example.com") || strings.Contains(r, "DropMe") || strings.Contains(r, "MATCH,PROXY") {
			t.Fatalf("expected excluded/pruned rule removed, found %q", r)
		}
	}
	foundNoMatchWarn := false
	for _, w := range outPruned.Warnings {
		if w.Code == "no_match_rule_remaining" {
			foundNoMatchWarn = true
		}
	}
	if !foundNoMatchWarn {
		t.Fatalf("expected no_match_rule_remaining warning when MATCH rule is excluded, got %+v", outPruned.Warnings)
	}

	// 4. mihomo_provider 格式（A3 #3）：仅输出 proxies，忽略 include_groups / exclude_rules_with_policies；无内联节点时输出 proxies: [] 并告警
	outProv, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{
		Artifact:                 art,
		Format:                   proxy.DeviceSubFormatProvider,
		IncludeGroups:            []string{"NonExistent"},
		ExcludeRulesWithPolicies: []string{"PROXY"},
	})
	if err != nil {
		t.Fatalf("CompileDeviceSubscription mihomo_provider: %v", err)
	}
	var provDoc map[string]any
	if err := yaml.Unmarshal(outProv.YAML, &provDoc); err != nil {
		t.Fatalf("parse mihomo_provider yaml: %v", err)
	}
	if len(provDoc) != 1 || provDoc["proxies"] == nil {
		t.Fatalf("mihomo_provider must output ONLY 'proxies' key, got keys=%v", provDoc)
	}

	// 空内联节点（仅有 passthrough_http provider）
	httpOnlyArt, err := proxy.ExtractDeployedArtifactFromFiles([]byte(`proxy-providers:
  only-http:
    type: http
    url: https://upstream.example.com/feed?t=1
    path: ./providers/only-http.yaml
proxy-groups:
  - name: PROXY
    type: select
    use:
      - only-http
rules:
  - MATCH,PROXY
`), nil, nil, "2026-12-11T12:00:00Z")
	if err != nil {
		t.Fatalf("ExtractDeployedArtifactFromFiles http-only: %v", err)
	}
	outEmptyProv, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{
		Artifact: httpOnlyArt,
		Format:   proxy.DeviceSubFormatProvider,
	})
	if err != nil {
		t.Fatalf("CompileDeviceSubscription empty mihomo_provider: %v", err)
	}
	if strings.TrimSpace(string(outEmptyProv.YAML)) != "proxies: []" {
		t.Fatalf("expected 'proxies: []' for empty mihomo_provider, got %q", string(outEmptyProv.YAML))
	}
	hasEmptyWarn := false
	for _, w := range outEmptyProv.Warnings {
		if w.Code == "empty_provider_output" {
			hasEmptyWarn = true
		}
	}
	if !hasEmptyWarn {
		t.Fatalf("expected empty_provider_output warning, got %+v", outEmptyProv.Warnings)
	}
}

func TestAggregateSubscriptionUserInfo(t *testing.T) {
	// 无有效数据时返回 false
	if hdr, ok := proxy.AggregateSubscriptionUserInfo(nil); ok || hdr != "" {
		t.Fatalf("expected empty userinfo -> false, got %q %v", hdr, ok)
	}
	// 多来源：取最早到期时间 + 最小剩余流量（§3.4 / §6 #9）
	hdr, ok := proxy.AggregateSubscriptionUserInfo([]proxy.UserInfo{
		{Upload: 100, Download: 200, Total: 10000, Expire: 1900000000},   // rem=9700, earliest expire
		{Upload: 4000, Download: 5500, Total: 10000, Expire: 2050000000}, // rem=500 (smallest)
		{Upload: 0, Download: 0, Total: 50000, Expire: 0},                // no expire, huge rem
	})
	if !ok {
		t.Fatal("expected valid aggregated userinfo")
	}
	want := "upload=4000; download=5500; total=10000; expire=1900000000"
	if hdr != want {
		t.Fatalf("AggregateSubscriptionUserInfo = %q, want %q", hdr, want)
	}
}

func TestSubRateLimiterBoundedKeysAndInvalidInput(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)

	// 发送 4500 个不同局域网来源 IP 的失败请求，验证限速器键数严格受上限 4096 约束（§6 #9）
	for i := 0; i < 4500; i++ {
		req := httptest.NewRequest(http.MethodGet, "/sub/unknown-token", nil)
		req.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:12345", (i/62500)%250, (i/250)%250, (i%250)+1)
		rec := httptest.NewRecorder()
		h.svc.ServeDeviceSubscription(rec, req, "unknown-token")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("request %d expected 404, got %d", i, rec.Code)
		}
	}
	if cnt := h.svc.SubRateLimiterKeyCount(); cnt > 4096 {
		t.Fatalf("rate limiter key count exceeded 4096 cap: %d", cnt)
	}

	// 同一个局域网 IP 连续 10 次失败均为 404，第 11 次返回 429 并持续生效
	for i := 1; i <= 11; i++ {
		req := httptest.NewRequest(http.MethodGet, "/sub/bad-tok", nil)
		req.RemoteAddr = "192.168.1.99:55555"
		rec := httptest.NewRecorder()
		h.svc.ServeDeviceSubscription(rec, req, "bad-tok")
		if i <= 10 && rec.Code != http.StatusNotFound {
			t.Fatalf("fail #%d expected 404, got %d", i, rec.Code)
		}
		if i == 11 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("fail #11 expected 429, got %d", rec.Code)
		}
	}

	// 未注入 NetMgr 时必须闭环拒绝（403），且不污染限速器。
	noNetSvc, err := proxy.NewService(proxy.ServiceConfig{
		App:             h.app,
		MasterKey:       h.masterKey,
		Audit:           h.auditSvc,
		MihomoInstances: newTestMihomoService(t, h.app),
		UserLookup:      func(string) (string, bool, error) { return "", true, nil },
	})
	if err != nil {
		t.Fatalf("new proxy service without netMgr: %v", err)
	}
	t.Cleanup(noNetSvc.Stop)
	noNetReq := httptest.NewRequest(http.MethodGet, "/sub/unknown-token", nil)
	noNetReq.RemoteAddr = "192.168.1.99:55555"
	noNetRec := httptest.NewRecorder()
	noNetSvc.ServeDeviceSubscription(noNetRec, noNetReq, "unknown-token")
	if noNetRec.Code != http.StatusForbidden {
		t.Fatalf("nil NetMgr expected 403 fail-closed, got %d", noNetRec.Code)
	}
	if noNetSvc.SubRateLimiterKeyCount() != 0 {
		t.Fatalf("nil NetMgr rejection must not record into rate limiter")
	}

	// 确认禁用/非存在路径校验
	if _, err := h.svc.CreateDeviceSubscription(context.Background(), "admin", "192.0.2.1", h.instanceID, proxy.DeviceSubscriptionInput{
		Name:     "bad-tpl",
		Format:   proxy.DeviceSubFormatProfile,
		Template: "secret: leaked\n",
	}); !errors.Is(err, proxy.ErrForbiddenField) {
		t.Fatalf("expected ErrForbiddenField saving template with secret, got %v", err)
	}
}

func TestDeviceSubscriptionLookupErrorDistinguishesInternalFromNotFound(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)

	lookupErr := errors.New("simulated devices db failure")
	svc, err := proxy.NewService(proxy.ServiceConfig{
		App:             h.app,
		MasterKey:       h.masterKey,
		Audit:           h.auditSvc,
		MihomoInstances: newTestMihomoService(t, h.app),
		UserLookup:      func(string) (string, bool, error) { return "", true, nil },
		DeviceLookup: func(_ context.Context, deviceID string) (string, bool, error) {
			if deviceID == "db-fail-id" {
				return "", false, lookupErr
			}
			if deviceID == "existing-dev-id" {
				return "Desk PC", true, nil
			}
			return "", false, nil
		},
	})
	if err != nil {
		t.Fatalf("proxy.NewService: %v", err)
	}
	t.Cleanup(svc.Stop)

	// 1. 不存在的设备仍应返回 ErrInvalidInput（HTTP 400）
	_, err = svc.CreateDeviceSubscription(context.Background(), "admin", "192.0.2.1", h.instanceID, proxy.DeviceSubscriptionInput{
		Name:   "missing-dev",
		Device: "missing-dev-id",
		Format: proxy.DeviceSubFormatProfile,
	})
	if !errors.Is(err, proxy.ErrInvalidInput) {
		t.Fatalf("missing device: expected ErrInvalidInput, got %v", err)
	}

	// 2. DeviceLookup 返回数据库故障时，CreateDeviceSubscription 必须保留底层错误而非伪装成 ErrInvalidInput (400)
	_, err = svc.CreateDeviceSubscription(context.Background(), "admin", "192.0.2.1", h.instanceID, proxy.DeviceSubscriptionInput{
		Name:   "db-err-create",
		Device: "db-fail-id",
		Format: proxy.DeviceSubFormatProfile,
	})
	if errors.Is(err, proxy.ErrInvalidInput) || !errors.Is(err, lookupErr) {
		t.Fatalf("CreateDeviceSubscription DB error: expected wrapped lookupErr (non-ErrInvalidInput), got %v", err)
	}

	// 3. 先成功创建一条（不绑定设备），再在 UpdateDeviceSubscription 触发 DeviceLookup 故障，同样必须保留底层错误而非 ErrInvalidInput
	created, err := svc.CreateDeviceSubscription(context.Background(), "admin", "192.0.2.1", h.instanceID, proxy.DeviceSubscriptionInput{
		Name:   "valid-sub",
		Format: proxy.DeviceSubFormatProfile,
	})
	if err != nil {
		t.Fatalf("CreateDeviceSubscription valid: %v", err)
	}
	_, err = svc.UpdateDeviceSubscription(context.Background(), "admin", "192.0.2.1", created.ID, proxy.DeviceSubscriptionInput{
		Name:   "valid-sub",
		Device: "db-fail-id",
		Format: proxy.DeviceSubFormatProfile,
	})
	if errors.Is(err, proxy.ErrInvalidInput) || !errors.Is(err, lookupErr) {
		t.Fatalf("UpdateDeviceSubscription DB error: expected wrapped lookupErr (non-ErrInvalidInput), got %v", err)
	}

	// 4. DeviceLookup 未注入时，带非空 Device ID 的请求必须闭环返回 ErrDependencyMissing 而非静默跳过校验
	noDevLookupSvc, err := proxy.NewService(proxy.ServiceConfig{
		App:             h.app,
		MasterKey:       h.masterKey,
		Audit:           h.auditSvc,
		MihomoInstances: newTestMihomoService(t, h.app),
		UserLookup:      func(string) (string, bool, error) { return "", true, nil },
	})
	if err != nil {
		t.Fatalf("proxy.NewService without DeviceLookup: %v", err)
	}
	t.Cleanup(noDevLookupSvc.Stop)
	if _, err := noDevLookupSvc.CreateDeviceSubscription(context.Background(), "admin", "192.0.2.1", h.instanceID, proxy.DeviceSubscriptionInput{
		Name:   "no-lookup",
		Device: "some-device-id",
		Format: proxy.DeviceSubFormatProfile,
	}); !errors.Is(err, proxy.ErrDependencyMissing) {
		t.Fatalf("CreateDeviceSubscription without DeviceLookup: expected ErrDependencyMissing, got %v", err)
	}
}
