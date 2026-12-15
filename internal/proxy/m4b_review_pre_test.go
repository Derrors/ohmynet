package proxy_test

import (
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/proxy"
	"gopkg.in/yaml.v3"
)

// TestM1LogURLRedactionSentinelAllFiveBypasses 覆盖 M1 的全部 5 种绕过写法哨兵测试。
func TestM1LogURLRedactionSentinelAllFiveBypasses(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	cases := []struct {
		name     string
		input    string
		sentinel string
	}{
		{"schemeless_query", "dial sub.example.com/path?token=SENTINEL_M1_A1&foo=1 failed", "SENTINEL_M1_A1"},
		{"word_prefixed_scheme", "err url_https://sub.example.com/sub?token=SENTINEL_M1_B2 timeout", "SENTINEL_M1_B2"},
		{"spaced_userinfo", "proxy http://my user:SENTINEL_M1_C3@proxy.example.com:8080/p failed", "SENTINEL_M1_C3"},
		{"socks5_and_ss_scheme", "connect socks5://alice:SENTINEL_M1_D4@203.0.113.5:1080 ss://SENTINEL_M1_D5@203.0.113.6:8388", "SENTINEL_M1_D4"},
		{"json_escaped_slash", `{"msg":"fetch https:\/\/sub.example.com\/sub?token=SENTINEL_M1_E5 err"}`, "SENTINEL_M1_E5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := proxy.RedactStringURLsWithKey(key, tc.input)
			if strings.Contains(out, tc.sentinel) {
				t.Fatalf("sentinel %q leaked in redacted output: %q", tc.sentinel, out)
			}
			if tc.name == "socks5_and_ss_scheme" && strings.Contains(out, "SENTINEL_M1_D5") {
				t.Fatalf("ss:// sentinel leaked: %q", out)
			}
		})
	}
}

// TestM6M7M11S8DeviceSubCompilerHardening 覆盖 M6（SUB-RULE）、M7（dialer-proxy/proxy 悬空引用）、
// M11（无效 filter/exclude-filter 正则不放宽 + 反引号多段顺序）、S8（type: inline provider 内联）。
func TestM6M7M11S8DeviceSubCompilerHardening(t *testing.T) {
	cfgYAML := `mixed-port: 7890
proxies:
  - name: Manual-A
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: pw-a
    dialer-proxy: NonExistentRelay
  - name: Manual-B
    type: ss
    server: 198.51.100.11
    port: 8388
    cipher: aes-128-gcm
    password: pw-b
    dialer-proxy: Manual-A
proxy-providers:
  inline-prov:
    type: inline
    payload:
      - name: Inline-HK
        type: ss
        server: 198.51.100.20
        port: 8388
        cipher: aes-128-gcm
        password: pw-ihk
        interface-name: eth0
      - name: Inline-JP
        type: ss
        server: 198.51.100.21
        port: 8388
        cipher: aes-128-gcm
        password: pw-ijp
  http-prov:
    type: http
    url: https://sub.example.com/nodes?token=secret123
    proxy: RemovedGroup
    override:
      interface-name: eth0
      routing-mark: 1234
      dialer-proxy: NonExistentDialer
proxy-groups:
  - name: Proxy
    type: select
    use:
      - inline-prov
    proxies:
      - Manual-A
      - Manual-B
  - name: OrderedMultiFilter
    type: select
    use:
      - inline-prov
    filter: "JP` + "`" + `HK"
  - name: BadFilterGroup
    type: select
    use:
      - inline-prov
    filter: "(unclosed"
  - name: BadExcludeGroup
    type: select
    use:
      - inline-prov
    exclude-filter: "(unclosed"
rules:
  - SUB-RULE,(NETWORK,tcp),my-sub-rule
  - AND,((DOMAIN-SUFFIX,example.com),(SUB-RULE,(NETWORK,udp),sr2)),Proxy
  - DOMAIN-SUFFIX,example.com,Proxy
  - MATCH,DIRECT
`

	art, err := proxy.ExtractDeployedArtifactFromFiles([]byte(cfgYAML), nil, nil, "2026-12-11T00:00:00Z")
	if err != nil {
		t.Fatalf("ExtractDeployedArtifactFromFiles: %v", err)
	}

	res, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{
		Artifact:            art,
		Format:              proxy.DeviceSubFormatProfile,
		IncludeUpstreamURLs: true,
	})
	if err != nil {
		t.Fatalf("CompileDeviceSubscription: %v", err)
	}

	var parsed struct {
		Proxies        []map[string]any          `yaml:"proxies"`
		ProxyProviders map[string]map[string]any `yaml:"proxy-providers"`
		ProxyGroups    []map[string]any          `yaml:"proxy-groups"`
		Rules          []string                  `yaml:"rules"`
	}
	if err := yaml.Unmarshal(res.YAML, &parsed); err != nil {
		t.Fatalf("unmarshal compiled yaml: %v", err)
	}

	// S8：inline-prov 节点已被内联，且 interface-name 已剥离；inline-prov 不再作为 proxy-provider 残留。
	nodeByName := make(map[string]map[string]any)
	for _, n := range parsed.Proxies {
		name, _ := n["name"].(string)
		nodeByName[name] = n
	}
	if _, ok := nodeByName["Inline-HK"]; !ok {
		t.Fatalf("S8: expected Inline-HK from type:inline provider inlined into proxies")
	}
	if _, ok := nodeByName["Inline-HK"]["interface-name"]; ok {
		t.Fatalf("D4: expected interface-name stripped from inlined node")
	}
	if _, stillProv := parsed.ProxyProviders["inline-prov"]; stillProv {
		t.Fatalf("S8: expected inline-prov removed from proxy-providers after inlining")
	}

	// M7：Manual-A 的悬空 dialer-proxy 被剥离，Manual-B 的有效 dialer-proxy（Manual-A）保留；
	// http-prov 的悬空 proxy、override.interface-name、override.routing-mark、override.dialer-proxy 均被剥离。
	if _, has := nodeByName["Manual-A"]["dialer-proxy"]; has {
		t.Fatalf("M7: expected dangling dialer-proxy stripped from Manual-A")
	}
	if got, _ := nodeByName["Manual-B"]["dialer-proxy"].(string); got != "Manual-A" {
		t.Fatalf("M7: expected valid dialer-proxy Manual-A preserved on Manual-B, got %q", got)
	}
	httpProv := parsed.ProxyProviders["http-prov"]
	if httpProv == nil {
		t.Fatalf("expected http-prov kept when IncludeUpstreamURLs=true")
	}
	if _, has := httpProv["proxy"]; has {
		t.Fatalf("M7: expected dangling proxy ref stripped from kept http-prov")
	}
	if ov, ok := httpProv["override"].(map[string]any); ok {
		for _, bad := range []string{"interface-name", "routing-mark", "dialer-proxy"} {
			if _, has := ov[bad]; has {
				t.Fatalf("M7: expected override.%s stripped from kept http-prov", bad)
			}
		}
	}

	// M11：反引号多段按顺序输出（JP 在 HK 前）；无效 filter / exclude-filter 绝不放宽为全部节点，必须回退 DIRECT 并告警。
	groupByName := make(map[string]map[string]any)
	for _, g := range parsed.ProxyGroups {
		name, _ := g["name"].(string)
		groupByName[name] = g
	}
	ordMembers := toStringList(groupByName["OrderedMultiFilter"]["proxies"])
	if len(ordMembers) != 2 || ordMembers[0] != "Inline-JP" || ordMembers[1] != "Inline-HK" {
		t.Fatalf("M11: expected OrderedMultiFilter=[Inline-JP, Inline-HK], got %v", ordMembers)
	}
	for _, badGroup := range []string{"BadFilterGroup", "BadExcludeGroup"} {
		members := toStringList(groupByName[badGroup]["proxies"])
		if len(members) != 1 || members[0] != "DIRECT" {
			t.Fatalf("M11: invalid regex in %s must fall back to [DIRECT] (never relax to all nodes), got %v", badGroup, members)
		}
	}

	// M6：两条 SUB-RULE（顶层和嵌套在 AND 中）必须全部删除并告警。
	for _, r := range parsed.Rules {
		if strings.Contains(strings.ToUpper(r), "SUB-RULE") {
			t.Fatalf("M6: expected SUB-RULE dropped, still found: %q", r)
		}
	}
	warnCodes := make(map[string]bool)
	for _, w := range res.Warnings {
		warnCodes[w.Code] = true
	}
	for _, wantCode := range []string{"rule_dropped_sub_rule_unsupported", "group_filter_compile_failed", "node_dialer_proxy_stripped"} {
		if !warnCodes[wantCode] {
			t.Errorf("expected warning code %q, got warnings=%+v", wantCode, res.Warnings)
		}
	}
}

func TestM4bGroupCRUDAndCompileSupportRegexp2Lookahead(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	raw := `mixed-port: 7890
proxies:
  - {name: HK-01, type: ss, server: 198.51.100.10, port: 8388, cipher: aes-128-gcm, password: pw}
  - {name: US-01, type: ss, server: 198.51.100.11, port: 8388, cipher: aes-128-gcm, password: pw}
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK-01, US-01, DIRECT]
rules:
  - MATCH,Proxy
`
	h := newTestProxyHarness(t, raw)
	imp, err := h.svc.ImportInstanceConfig(ctx, "admin", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
	if err != nil || !imp.RoundTripOK {
		t.Fatalf("import: %v", err)
	}
	if _, err := h.svc.SwitchProxyMode(ctx, "admin", "192.0.2.1", h.instanceID, proxy.ProxyModeFull); err != nil {
		t.Fatalf("switch full: %v", err)
	}
	// M11：通过 CRUD 创建含负向前瞻 exclude-filter 的策略组，验证 CRUD 校验与 Compile 均支持 mihomo regexp2 语法。
	if _, err := h.svc.CreateGroup(ctx, "admin", "192.0.2.1", h.instanceID, proxy.GroupInput{
		Name:          "LookaheadOnlyHK",
		Type:          "select",
		Members:       []string{"HK-01", "US-01"},
		ExcludeFilter: `^(?!.*HK).*$`,
	}); err != nil {
		t.Fatalf("CreateGroup with regexp2 negative lookahead failed: %v", err)
	}
	prev, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("PreviewApply with regexp2 exclude-filter failed: %v", err)
	}
	if prev.PlanID == "" {
		t.Fatalf("expected non-empty plan_id")
	}
}

func toStringList(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, it := range raw {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
