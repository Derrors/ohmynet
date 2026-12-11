package proxy_test

// 审阅探针（M4b 后端预审）：设备订阅编译器 CompileDeviceSubscription / ValidateDeviceSubTemplate。
// 全部调用真实代码路径；mihomoLoadCheck 只复刻 mihomo 加载时会报错的几条结构约束：
//   - proxies 名称、proxy-groups 名称与内置策略（DIRECT/REJECT/...）不得重复（mihomo config.go: "duplicate name"）；
//   - 组在展开 include-all* 之后必须至少有 proxies 或 use（mihomo outboundgroup/parser.go: errMissProxy）；
//   - 规则（含 AND/OR/NOT 内层）引用的 RULE-SET 必须存在于 rule-providers（mihomo rules/provider: "rule set %s not found"）。

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/proxy"
	"gopkg.in/yaml.v3"
)

func zzM4bLoadCheck(t *testing.T, out []byte) []string {
	t.Helper()
	var cfg struct {
		Proxies        []map[string]any          `yaml:"proxies"`
		ProxyProviders map[string]map[string]any `yaml:"proxy-providers"`
		ProxyGroups    []map[string]any          `yaml:"proxy-groups"`
		RuleProviders  map[string]map[string]any `yaml:"rule-providers"`
		Rules          []string                  `yaml:"rules"`
	}
	if err := yaml.Unmarshal(out, &cfg); err != nil {
		return []string{"yaml: " + err.Error()}
	}
	var problems []string
	names := map[string]bool{"DIRECT": true, "REJECT": true, "REJECT-DROP": true, "PASS": true, "COMPATIBLE": true}
	for _, p := range cfg.Proxies {
		n, _ := p["name"].(string)
		if names[n] {
			problems = append(problems, "proxy "+n+" is the duplicate name")
		}
		names[n] = true
	}
	for _, g := range cfg.ProxyGroups {
		n, _ := g["name"].(string)
		if names[n] {
			problems = append(problems, "proxy group "+n+": the duplicate name")
		}
		names[n] = true
		members, _ := g["proxies"].([]any)
		use, _ := g["use"].([]any)
		hasMembers := len(members) > 0 || len(use) > 0
		if b, _ := g["include-all"].(bool); b && (len(cfg.Proxies) > 0 || len(cfg.ProxyProviders) > 0) {
			hasMembers = true
		}
		if b, _ := g["include-all-proxies"].(bool); b && len(cfg.Proxies) > 0 {
			hasMembers = true
		}
		if b, _ := g["include-all-providers"].(bool); b && len(cfg.ProxyProviders) > 0 {
			hasMembers = true
		}
		if !hasMembers {
			problems = append(problems, n+": `use` or `proxies` missing")
		}
	}
	rsRe := regexp.MustCompile(`(?i)RULE-SET,([^,()]+)`)
	for _, r := range cfg.Rules {
		for _, m := range rsRe.FindAllStringSubmatch(r, -1) {
			if _, ok := cfg.RuleProviders[strings.TrimSpace(m[1])]; !ok {
				problems = append(problems, "rule ["+r+"]: rule set "+m[1]+" not found")
			}
		}
	}
	return problems
}

// 探针 C1：file provider 的节点名与策略组同名（上游订阅节点名由第三方控制）。NAS 上 provider 节点与顶层组不在同一命名空间，
// 可以加载；内联到设备 profile 的 proxies 后与组重名，客户端 mihomo 拒绝加载。
func TestZZReviewM4bInlinedNodeCollidesWithGroupOrBuiltin(t *testing.T) {
	art, err := proxy.ExtractDeployedArtifactFromFiles([]byte(`proxies: []
proxy-providers:
  sub-file:
    type: file
    path: ./ohmynet-providers/src1.yaml
proxy-groups:
  - name: PROXY
    type: select
    use: [sub-file]
  - name: Auto
    type: url-test
    use: [sub-file]
rules:
  - MATCH,PROXY
`), map[string][]byte{"src1.yaml": []byte(`proxies:
  - {name: Auto, type: ss, server: 198.51.100.1, port: 1, cipher: aes-128-gcm, password: p1}
  - {name: DIRECT, type: ss, server: 198.51.100.2, port: 2, cipher: aes-128-gcm, password: p2}
  - {name: HK-01, type: ss, server: 198.51.100.3, port: 3, cipher: aes-128-gcm, password: p3}
`)}, nil, "2026-12-11T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	out, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{Artifact: art, Format: proxy.DeviceSubFormatProfile})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if probs := zzM4bLoadCheck(t, out.YAML); len(probs) > 0 {
		t.Errorf("compiled device profile would fail to load in mihomo: %v\n---\n%s", probs, out.YAML)
	}
}

// 探针 C2：组只靠 include-all-providers 取成员，唯一的 provider 是被默认省略的 http provider。
// 输出组既无 proxies 也无 use，且没有补 DIRECT（§3.3：空组补 DIRECT，下发的配置必须能加载）。
func TestZZReviewM4bIncludeAllProvidersWithOnlyOmittedHTTPProvider(t *testing.T) {
	art, err := proxy.ExtractDeployedArtifactFromFiles([]byte(`proxy-providers:
  up:
    type: http
    url: https://upstream.example.com/sub?token=UPTOK
    path: ./providers/up.yaml
proxy-groups:
  - name: ALL
    type: select
    include-all-providers: true
rules:
  - MATCH,ALL
`), nil, nil, "2026-12-11T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	out, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{Artifact: art, Format: proxy.DeviceSubFormatProfile})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if probs := zzM4bLoadCheck(t, out.YAML); len(probs) > 0 {
		t.Errorf("compiled device profile would fail to load in mihomo: %v\n---\n%s", probs, out.YAML)
	}
}

// 探针 C3：AND/OR/NOT 逻辑规则内部引用了被省略的 rule-provider（file 类型、或带凭据且未开启 include_upstream_urls）。
// 只检查了顶层 RULE-SET，逻辑规则原样下发，客户端报 "rule set ... not found"。
func TestZZReviewM4bLogicRuleReferencingOmittedRuleProvider(t *testing.T) {
	art, err := proxy.ExtractDeployedArtifactFromFiles([]byte(`rule-providers:
  local-rp:
    type: file
    behavior: domain
    path: ./ruleset/local.yaml
  cred-rp:
    type: http
    behavior: domain
    url: https://rules.example.com/list.yaml?token=RPTOK
    path: ./ruleset/cred.yaml
rules:
  - AND,((RULE-SET,local-rp),(NETWORK,tcp)),REJECT
  - OR,((RULE-SET,cred-rp),(DOMAIN,x.example.com)),DIRECT
  - NOT,((RULE-SET,local-rp)),DIRECT
  - MATCH,DIRECT
`), nil, nil, "2026-12-11T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	out, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{Artifact: art, Format: proxy.DeviceSubFormatProfile})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if probs := zzM4bLoadCheck(t, out.YAML); len(probs) > 0 {
		t.Errorf("compiled device profile would fail to load in mihomo: %v\n---\n%s", probs, out.YAML)
	}
}

// 探针 C4：include_upstream_urls=true 时保留的 http proxy-provider 原样复制全部字段，
// 包括 override.interface-name / override.routing-mark（NAS 本机出口绑定），违反 D4。
func TestZZReviewM4bKeptHTTPProviderOverrideLeaksInterfaceName(t *testing.T) {
	art, err := proxy.ExtractDeployedArtifactFromFiles([]byte(`proxy-providers:
  up:
    type: http
    url: https://upstream.example.com/sub?token=UPTOK
    path: ./providers/up.yaml
    override:
      Interface_Name: zz-nas-eth0
      routing_mark: 4242
proxy-groups:
  - name: PROXY
    type: select
    use: [up]
rules:
  - MATCH,PROXY
`), nil, nil, "2026-12-11T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	out, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{
		Artifact: art, Format: proxy.DeviceSubFormatProfile, IncludeUpstreamURLs: true,
	})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	s := string(out.YAML)
	if strings.Contains(s, "zz-nas-eth0") || strings.Contains(s, "4242") {
		t.Errorf("D4: NAS-only interface-name/routing-mark leaked via kept provider override:\n%s", s)
	}
}

// 探针 C5：模板合并键 `<<` 的内联映射绕过禁止键检查。yaml 解码（mihomo 同样用 yaml 解码顶层）时合并展开，
// 客户端拿到 external-controller / secret。
func TestZZReviewM4bTemplateMergeKeyBypass(t *testing.T) {
	tpl := "mixed-port: 7890\n<<: {external-controller: 0.0.0.0:9090, secret: zz-merge-secret, interface-name: eth9}\n"
	if _, err := proxy.ValidateDeviceSubTemplate(tpl); err == nil {
		art, _ := proxy.ExtractDeployedArtifactFromFiles([]byte("rules:\n  - MATCH,DIRECT\n"), nil, nil, "2026-12-11T00:00:00Z")
		out, cErr := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{Artifact: art, Template: tpl})
		if cErr != nil {
			t.Fatalf("compile: %v", cErr)
		}
		var decoded map[string]any
		if err := yaml.Unmarshal(out.YAML, &decoded); err != nil {
			t.Fatal(err)
		}
		t.Errorf("§3.2: template with merge key accepted; decoded top-level external-controller=%v secret=%v interface-name=%v",
			decoded["external-controller"], decoded["secret"], decoded["interface-name"])
	}
}

// 探针 C6：`!!binary` 标签的键。Node.Value 是 base64 文本，规范化后不命中禁止键；解码后键名是 "secret"。
func TestZZReviewM4bTemplateBinaryTaggedKeyBypass(t *testing.T) {
	// c2VjcmV0 = "secret"，ZXh0ZXJuYWwtY29udHJvbGxlcg== = "external-controller"
	tpl := "mixed-port: 7890\n!!binary c2VjcmV0: zz-bin-secret\n!!binary ZXh0ZXJuYWwtY29udHJvbGxlcg==: 0.0.0.0:9090\n"
	if _, err := proxy.ValidateDeviceSubTemplate(tpl); err == nil {
		art, _ := proxy.ExtractDeployedArtifactFromFiles([]byte("rules:\n  - MATCH,DIRECT\n"), nil, nil, "2026-12-11T00:00:00Z")
		out, cErr := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{Artifact: art, Template: tpl})
		if cErr != nil {
			t.Fatalf("compile: %v", cErr)
		}
		var decoded map[string]any
		if err := yaml.Unmarshal(out.YAML, &decoded); err != nil {
			t.Fatal(err)
		}
		t.Errorf("§3.2: template with !!binary key accepted; decoded secret=%v external-controller=%v", decoded["secret"], decoded["external-controller"])
	}
}

// 探针 C7：exclude-filter 使用 mihomo 支持（regexp2）、Go regexp 不支持的写法（负向前瞻）时，
// filterNodeNamesForGroup 编译失败后静默视为「不过滤」，被排除的节点进入设备组。
func TestZZReviewM4bExcludeFilterUnsupportedRegexIncludesExcludedNodes(t *testing.T) {
	art, err := proxy.ExtractDeployedArtifactFromFiles([]byte(`proxy-providers:
  sub-file:
    type: file
    path: ./ohmynet-providers/src1.yaml
proxy-groups:
  - name: HK
    type: select
    use: [sub-file]
    filter: "^(?!.*(Expire|Traffic)).*HK"
rules:
  - MATCH,HK
`), map[string][]byte{"src1.yaml": []byte(`proxies:
  - {name: HK-01, type: ss, server: 198.51.100.3, port: 3, cipher: aes-128-gcm, password: p3}
  - {name: JP-01, type: ss, server: 198.51.100.4, port: 4, cipher: aes-128-gcm, password: p4}
  - {name: HK Traffic 10G, type: ss, server: 198.51.100.5, port: 5, cipher: aes-128-gcm, password: p5}
`)}, nil, "2026-12-11T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	out, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{Artifact: art})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	var cfg struct {
		ProxyGroups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	_ = yaml.Unmarshal(out.YAML, &cfg)
	for _, g := range cfg.ProxyGroups {
		for _, m := range g.Proxies {
			if m == "JP-01" || m == "HK Traffic 10G" {
				t.Errorf("group %q contains %q which the NAS-side filter excludes; warnings=%v", g.Name, m, out.Warnings)
			}
		}
	}
}
