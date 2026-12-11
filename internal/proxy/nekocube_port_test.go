// Adapted from neko-cube (https://github.com/serenader2014/neko-cube, commit 1f1b2ba73446, MIT License).
// Ported all 10 test cases per M4a spec §9 #5 and qa.md A3:
//   - subscription.test.ts:24  ("parses base64 encoded uri subscriptions")
//   - subscription.test.ts:53  ("filters placeholder clash yaml proxies")
//   - compile.test.ts:6        ("deduplicates proxies and builds automatic groups")
//   - compile.test.ts:71       ("keeps manual proxies that share an endpoint but differ by name or dialer-proxy")
//   - compile.test.ts:129      ("renames duplicate manual proxy names..." -> adapted per M4a §4.2/A3 strict duplicate error)
//   - compile.test.ts:245      ("skips stale custom group members with warnings instead of failing the whole build")
//   - compile.test.ts:284      ("rejects cyclic custom groups")
//   - compile.test.ts:331      ("warns and recovers from stale final members/policies..." -> adapted per M4a §4.2/A3 strict rule policy error)
//   - compile.test.ts:398      ("applies device-specific static fragment overrides..." -> adapted per M4a D1/A3; full per-device override deferred to M4b)
//   - compile.test.ts:443      ("can disable a global static fragment for a device..." -> adapted per M4a D1/A3; full per-device override deferred to M4b)
package proxy_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/proxy"
	"gopkg.in/yaml.v3"
)

func TestNekoCubeSubscriptionPortedCases(t *testing.T) {
	t.Run("subscription.test.ts:24 parses base64 encoded uri subscriptions", func(t *testing.T) {
		rawURIs := "hysteria2://password@example.com:443/?insecure=1&sni=cdn.example.com#%F0%9F%87%AF%F0%9F%87%B5%E6%97%A5%E6%9C%AC\n" +
			"vless://uuid@example.com:443?type=ws&encryption=none&security=tls&host=cdn.example.com&path=%2Fws&sni=cdn.example.com#US-01"
		encoded := base64.StdEncoding.EncodeToString([]byte(rawURIs))

		parsed, err := proxy.ParseSubscription([]byte(encoded))
		if err != nil {
			t.Fatalf("ParseSubscription: %v", err)
		}
		if parsed.Format != proxy.FormatBase64URI {
			t.Fatalf("expected format %q, got %q", proxy.FormatBase64URI, parsed.Format)
		}
		if len(parsed.Nodes) != 2 {
			t.Fatalf("expected 2 proxies, got %d", len(parsed.Nodes))
		}
		if parsed.Nodes[0].Type() != "hysteria2" {
			t.Errorf("node[0].type = %q, want hysteria2", parsed.Nodes[0].Type())
		}
		if parsed.Nodes[0].Name() != "🇯🇵日本" {
			t.Errorf("node[0].name = %q, want 🇯🇵日本", parsed.Nodes[0].Name())
		}
		if parsed.Nodes[1].Type() != "vless" {
			t.Errorf("node[1].type = %q, want vless", parsed.Nodes[1].Type())
		}
		wsOpts, ok := parsed.Nodes[1]["ws-opts"].(map[string]any)
		if !ok {
			t.Fatalf("expected ws-opts map on vless node, got %#v", parsed.Nodes[1]["ws-opts"])
		}
		if wsOpts["path"] != "/ws" {
			t.Errorf("ws-opts.path = %v, want /ws", wsOpts["path"])
		}
		headers, ok := wsOpts["headers"].(map[string]any)
		if !ok || headers["Host"] != "cdn.example.com" {
			t.Errorf("ws-opts.headers = %#v, want Host=cdn.example.com", wsOpts["headers"])
		}
	})

	t.Run("subscription.test.ts:53 filters placeholder clash yaml proxies", func(t *testing.T) {
		rawYAML := `
proxies:
  - name: "当前Clash客户端不支持本机场协议"
    type: ss
    server: 127.0.0.1
    port: 1234
    password: test
    cipher: aes-256-gcm
  - name: "HK 01"
    type: ss
    server: 192.0.2.1
    port: 443
    password: test
    cipher: aes-256-gcm
`
		parsed, err := proxy.ParseSubscription([]byte(rawYAML))
		if err != nil {
			t.Fatalf("ParseSubscription: %v", err)
		}
		processed, err := proxy.ProcessNodes(parsed.Nodes, proxy.ProcessOptions{
			IsSubscription: true,
			Deduplicate:    true,
		})
		if err != nil {
			t.Fatalf("ProcessNodes: %v", err)
		}
		if len(processed.Nodes) != 1 {
			t.Fatalf("expected 1 proxy after placeholder filter, got %d (%+v)", len(processed.Nodes), processed.Nodes)
		}
		if processed.Nodes[0].Name() != "HK 01" {
			t.Errorf("surviving proxy = %q, want %q", processed.Nodes[0].Name(), "HK 01")
		}
	})
}

func TestNekoCubeCompilePortedCases(t *testing.T) {
	t.Run("compile.test.ts:6 deduplicates proxies and builds groups", func(t *testing.T) {
		// 两条相同指纹端点在源内去重，再经地域 filter 组与 FINAL 组编译输出。
		out, err := proxy.Compile(proxy.CompileInput{
			Sources: []proxy.CompileSourceInput{
				{
					ID:          "src_alpha",
					Name:        "alpha",
					Kind:        proxy.SourceKindSubscription,
					Enabled:     true,
					Order:       1,
					NamePrefix:  "[alpha] ",
					HasSnapshot: true,
					SnapshotNodes: []proxy.ProxyNode{
						{"name": "香港 01", "type": "ss", "server": "192.0.2.10", "port": 443, "cipher": "aes-256-gcm", "password": "p1"},
						{"name": "香港 01 镜像", "type": "ss", "server": "192.0.2.10", "port": 443, "cipher": "aes-256-gcm", "password": "p1"}, // 同指纹去重
						{"name": "日本 01", "type": "ss", "server": "192.0.2.11", "port": 443, "cipher": "aes-256-gcm", "password": "p2"},
					},
				},
			},
			Groups: []proxy.CompileGroupInput{
				{ID: "g1", Name: "FINAL", Type: proxy.GroupTypeSelect, Members: []string{"[地区] 香港", "DIRECT"}, Use: []string{"alpha"}, Order: 1},
				{ID: "g2", Name: "[地区] 香港", Type: proxy.GroupTypeURLTest, Use: []string{"alpha"}, Filter: `香港|HK`, Order: 2},
			},
			Rules: []proxy.CompileRuleInput{
				{ID: "r1", Order: 1, Raw: "DOMAIN-SUFFIX,example.com,FINAL", Enabled: true},
				{ID: "r2", Order: 2, Raw: "MATCH,FINAL", Enabled: true},
			},
		})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		pf := out.ProviderFiles["src_alpha.yaml"]
		if pf == nil || pf.NodeCount != 2 {
			t.Fatalf("expected 2 deduplicated nodes in src_alpha.yaml, got %+v", pf)
		}
		if !strings.Contains(string(pf.Content), "[alpha] 香港 01") || strings.Contains(string(pf.Content), "镜像") {
			t.Fatalf("unexpected deduped provider file:\n%s", string(pf.Content))
		}
		if !strings.Contains(out.Sections["proxy-groups"], "name: FINAL") || !strings.Contains(out.Sections["proxy-groups"], "name: '[地区] 香港'") && !strings.Contains(out.Sections["proxy-groups"], "name: \"[地区] 香港\"") {
			t.Fatalf("expected FINAL and [地区] 香港 groups:\n%s", out.Sections["proxy-groups"])
		}
		if !strings.Contains(out.Sections["rules"], "MATCH,FINAL") {
			t.Fatalf("expected MATCH,FINAL in rules:\n%s", out.Sections["rules"])
		}
	})

	t.Run("compile.test.ts:71 keeps manual proxies sharing endpoint but differing by name or dialer-proxy", func(t *testing.T) {
		out, err := proxy.Compile(proxy.CompileInput{
			ManualNodes: []proxy.CompileManualNodeInput{
				{
					ID:      "m1",
					Name:    "HK-Home-HGC",
					Order:   1,
					Enabled: true,
					Node: proxy.ProxyNode{
						"name":     "HK-Home-HGC",
						"type":     "trojan",
						"server":   "198.51.100.20",
						"port":     443,
						"password": "same-password",
					},
				},
				{
					ID:      "m2",
					Name:    "HK-Home-Landing",
					Order:   2,
					Enabled: true,
					Node: proxy.ProxyNode{
						"name":         "HK-Home-Landing",
						"type":         "trojan",
						"server":       "198.51.100.20",
						"port":         443,
						"password":     "same-password",
						"dialer-proxy": "MANUAL",
					},
				},
			},
			Groups: []proxy.CompileGroupInput{
				{ID: "g1", Name: "MANUAL", Type: proxy.GroupTypeSelect, Members: []string{"DIRECT"}, Order: 1},
				{ID: "g2", Name: "HomeGroup", Type: proxy.GroupTypeSelect, Members: []string{"HK-Home-HGC", "HK-Home-Landing"}, Order: 2},
			},
		})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if len(out.Warnings) != 0 {
			t.Fatalf("expected zero warnings, got %+v", out.Warnings)
		}
		if !strings.Contains(out.Sections["proxies"], "HK-Home-HGC") || !strings.Contains(out.Sections["proxies"], "HK-Home-Landing") {
			t.Fatalf("expected both manual proxies retained:\n%s", out.Sections["proxies"])
		}
		if !strings.Contains(out.Sections["proxies"], "dialer-proxy: MANUAL") {
			t.Fatalf("expected dialer-proxy preserved on manual node:\n%s", out.Sections["proxies"])
		}
	})

	t.Run("compile.test.ts:129 duplicate manual proxy names rejected strictly per M4a spec 4.2 and A3", func(t *testing.T) {
		// 与 neko-cube 原行为的差异（A3）：neko-cube 对同名手动节点会改名为 "HK #2" 并告警；
		// M4a §4.2 明确要求「组名、节点名或来源名重复（三者共用一个命名空间）」直接报错，避免静默改名导致规则引用漂移。
		// （注：订阅内部同名异容节点按 §3 #5 仍执行 #2 改名并告警，已在 process_test.go 覆盖。）
		_, err := proxy.Compile(proxy.CompileInput{
			ManualNodes: []proxy.CompileManualNodeInput{
				{ID: "m1", Name: "HK", Order: 1, Enabled: true, Node: proxy.ProxyNode{"name": "HK", "type": "ss", "server": "192.0.2.1", "port": 443, "cipher": "aes-256-gcm", "password": "p1"}},
				{ID: "m2", Name: "HK", Order: 2, Enabled: true, Node: proxy.ProxyNode{"name": "HK", "type": "ss", "server": "192.0.2.2", "port": 443, "cipher": "aes-256-gcm", "password": "p2"}},
			},
		})
		if !errors.Is(err, proxy.ErrCompileFailed) || !strings.Contains(err.Error(), "duplicate name") {
			t.Fatalf("expected strict duplicate manual node compile error per M4a §4.2, got: %v", err)
		}
	})

	t.Run("compile.test.ts:245 skips stale custom group members with warnings instead of failing", func(t *testing.T) {
		out, err := proxy.Compile(proxy.CompileInput{
			Groups: []proxy.CompileGroupInput{
				{ID: "g1", Name: "Proxy", Type: proxy.GroupTypeSelect, Members: []string{"missing-node", "DIRECT"}, Order: 1},
			},
		})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if len(out.Warnings) == 0 || out.Warnings[0].Code != "group_member_skipped" {
			t.Fatalf("expected group_member_skipped warning, got %+v", out.Warnings)
		}
		if strings.Contains(out.Sections["proxy-groups"], "missing-node") || !strings.Contains(out.Sections["proxy-groups"], "DIRECT") {
			t.Fatalf("expected missing-node skipped and DIRECT kept:\n%s", out.Sections["proxy-groups"])
		}
	})

	t.Run("compile.test.ts:284 rejects cyclic custom groups", func(t *testing.T) {
		_, err := proxy.Compile(proxy.CompileInput{
			Groups: []proxy.CompileGroupInput{
				{ID: "g1", Name: "A", Type: proxy.GroupTypeSelect, Members: []string{"B"}, Order: 1},
				{ID: "g2", Name: "B", Type: proxy.GroupTypeSelect, Members: []string{"A"}, Order: 2},
			},
		})
		if !errors.Is(err, proxy.ErrCompileFailed) || !strings.Contains(err.Error(), "cycle detected") {
			t.Fatalf("expected cycle detected error, got: %v", err)
		}
	})

	t.Run("compile.test.ts:331 stale rule policy rejected strictly per M4a spec 4.2 and A3", func(t *testing.T) {
		// 与 neko-cube 原行为的差异（A3）：neko-cube 遇到规则引用已删除策略组时会自动回退到 FINAL 并告警；
		// M4a §4.2 / A3 禁止静默回退（静默回退会悄悄改变流量去向），规则引用不存在策略必须直接报错。
		_, err := proxy.Compile(proxy.CompileInput{
			Groups: []proxy.CompileGroupInput{
				{ID: "g1", Name: "FINAL", Type: proxy.GroupTypeSelect, Members: []string{"DeletedGroup", "DIRECT"}, Order: 1},
			},
			Rules: []proxy.CompileRuleInput{
				{ID: "r1", Order: 1, Raw: "MATCH,DeletedGroup", Enabled: true},
			},
		})
		if !errors.Is(err, proxy.ErrCompileFailed) || !strings.Contains(err.Error(), "unknown policy") {
			t.Fatalf("expected strict unknown policy compile error per M4a §4.2/A3, got: %v", err)
		}
	})

	t.Run("compile.test.ts:398 D1 preserves non-managed dns and profile bytes untouched (per-device override deferred to M4b)", func(t *testing.T) {
		// 原用例测的是按设备覆盖全局静态片段（dns / profile），完整按设备订阅移植放到 M4b（A3 / M11 #1）。
		// 在 M4a（D1）下，编译器仅输出 5 个接管顶层键，替换后非接管键（dns / profile 及注释）的字节完全不变。
		const dnsProfileHeader = "# user maintained dns & profile\nmixed-port: 7890\nprofile:\n  store-selected: true # keep-me\ndns:\n  enable: true\n  nameserver:\n    - 192.0.2.53\n"
		origYAML := dnsProfileHeader + "proxy-groups:\n  - name: OLD\n    type: select\n    proxies:\n      - DIRECT\nrules:\n  - MATCH,OLD\n"

		out, err := proxy.Compile(proxy.CompileInput{
			Groups: []proxy.CompileGroupInput{
				{ID: "g1", Name: "PROXY", Type: proxy.GroupTypeSelect, Members: []string{"DIRECT"}, Order: 1},
			},
			Rules: []proxy.CompileRuleInput{
				{ID: "r1", Order: 1, Raw: "MATCH,PROXY", Enabled: true},
			},
		})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if out.SectionPresent["dns"] || out.SectionPresent["profile"] {
			t.Fatalf("non-managed keys dns/profile must never be emitted by M4a compiler")
		}
		replaced, err := managed.ReplaceTopLevelSections([]byte(origYAML), out.Sections, out.SectionPresent)
		if err != nil {
			t.Fatalf("ReplaceTopLevelSections: %v", err)
		}
		got := string(replaced.NewBytes)
		if !strings.HasPrefix(got, dnsProfileHeader) {
			t.Fatalf("non-managed dns/profile bytes were altered:\ngot:\n%s", got)
		}
		if !strings.Contains(got, "MATCH,PROXY") || strings.Contains(got, "MATCH,OLD") {
			t.Fatalf("expected managed rules replaced cleanly, got:\n%s", got)
		}
	})

	t.Run("compile.test.ts:443 D1 appends missing managed keys while preserving non-managed bytes (per-device override deferred to M4b)", func(t *testing.T) {
		// 原用例测的是按设备禁用静态片段，完整按设备覆盖放到 M4b（A3 / M11 #1）。
		// 在 M4a（D1）下，当原配置缺少受管顶层键（proxies / proxy-groups / rules）时，缺失键应被正确追加，且非接管键字节逐字节不变。
		const origNoManaged = "# unmanaged-only baseline\nlog-level: info\nprofile:\n  store-selected: true\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n"
		out, err := proxy.Compile(proxy.CompileInput{
			ManualNodes: []proxy.CompileManualNodeInput{
				{
					ID: "m1", Name: "Relay-1", Order: 1, Enabled: true,
					Node: proxy.ProxyNode{"name": "Relay-1", "type": "ss", "server": "198.51.100.20", "port": 8388, "cipher": "aes-128-gcm", "password": "pw"},
				},
			},
			Groups: []proxy.CompileGroupInput{
				{ID: "g1", Name: "PROXY", Type: proxy.GroupTypeSelect, Members: []string{"Relay-1", "DIRECT"}, Order: 1},
			},
			Rules: []proxy.CompileRuleInput{
				{ID: "r1", Order: 1, Raw: "MATCH,PROXY", Enabled: true},
			},
		})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		replaced, err := managed.ReplaceTopLevelSections([]byte(origNoManaged), out.Sections, out.SectionPresent)
		if err != nil {
			t.Fatalf("ReplaceTopLevelSections: %v", err)
		}
		got := string(replaced.NewBytes)
		if !strings.HasPrefix(got, origNoManaged) {
			t.Fatalf("non-managed prefix bytes were altered:\ngot:\n%s", got)
		}
		for _, want := range []string{"proxies:\n", "proxy-groups:\n", "rules:\n", "MATCH,PROXY"} {
			if !strings.Contains(got, want) {
				t.Fatalf("expected missing managed key/content %q appended, got:\n%s", want, got)
			}
		}
	})
}

// TestNekoCubeDeviceOverridePortedCases 移植 neko-cube compile.test.ts:398 与 :443（M4b §6 #8）：
// 按 M4b 按设备模板（§3.2）语义改写：
//   - compile.test.ts:398: 不同设备共用同一份已部署记录，通过各自设备模板覆盖默认 dns/tun/mixed-port 片段；
//   - compile.test.ts:443: 某台设备可通过自定义精简模板关闭/省略默认模板中的全局片段（如 dns / ipv6），而其他设备不受影响。
func TestNekoCubeDeviceOverridePortedCases(t *testing.T) {
	baseNASConfig := `mixed-port: 17890
external-controller: 127.0.0.1:9090
secret: nas-only-secret
dns:
  enable: true
  nameserver:
    - 192.0.2.53
proxies:
  - name: HK-Edge
    type: ss
    server: 198.51.100.30
    port: 443
    cipher: aes-128-gcm
    password: pw1
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - HK-Edge
      - DIRECT
rules:
  - DOMAIN,nas.example.com,DIRECT # ohmynet:managed owner=exposure:exp1
  - MATCH,PROXY
`
	art, err := proxy.ExtractDeployedArtifactFromFiles([]byte(baseNASConfig), nil, nil, "2026-12-11T12:00:00Z")
	if err != nil {
		t.Fatalf("ExtractDeployedArtifactFromFiles: %v", err)
	}

	t.Run("compile.test.ts:398 applies device-specific template overrides over default profile", func(t *testing.T) {
		defaultOut, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{
			Artifact: art,
			Format:   proxy.DeviceSubFormatProfile,
		})
		if err != nil {
			t.Fatalf("compile default device profile: %v", err)
		}
		phoneTemplate := `mixed-port: 7891
allow-lan: false
mode: rule
tun:
  enable: true
  stack: system
  auto-route: true
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - https://dns.example.com/phone-doh
`
		phoneOut, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{
			Artifact: art,
			Format:   proxy.DeviceSubFormatProfile,
			Template: phoneTemplate,
		})
		if err != nil {
			t.Fatalf("compile phone override profile: %v", err)
		}

		var defDoc, phoneDoc map[string]any
		if err := yaml.Unmarshal(defaultOut.YAML, &defDoc); err != nil {
			t.Fatalf("parse default yaml: %v", err)
		}
		if err := yaml.Unmarshal(phoneOut.YAML, &phoneDoc); err != nil {
			t.Fatalf("parse phone yaml: %v", err)
		}
		if defDoc["mixed-port"] != 7890 {
			t.Fatalf("default device mixed-port = %v, want 7890", defDoc["mixed-port"])
		}
		if _, hasTun := defDoc["tun"]; hasTun {
			t.Fatalf("default template should not enable tun")
		}
		if phoneDoc["mixed-port"] != 7891 {
			t.Fatalf("phone device mixed-port = %v, want 7891", phoneDoc["mixed-port"])
		}
		if phoneDoc["tun"] == nil {
			t.Fatalf("phone device override should include tun section")
		}
		if !strings.Contains(string(phoneOut.YAML), "https://dns.example.com/phone-doh") {
			t.Fatalf("phone override dns missing:\n%s", string(phoneOut.YAML))
		}
		// 两者均不下发 NAS 的 secret 与 192.0.2.53
		for _, outStr := range []string{string(defaultOut.YAML), string(phoneOut.YAML)} {
			if strings.Contains(outStr, "nas-only-secret") || strings.Contains(outStr, "192.0.2.53") {
				t.Fatalf("NAS-only setting leaked into device profile:\n%s", outStr)
			}
		}
	})

	t.Run("compile.test.ts:443 can disable/omit global default dns section for a specific device", func(t *testing.T) {
		// 某设备只需极简配置，不启用全局默认模板中的 dns 片段。
		minimalTemplate := `mixed-port: 7890
allow-lan: false
mode: rule
log-level: warning
`
		out, err := proxy.CompileDeviceSubscription(proxy.DeviceSubCompileInput{
			Artifact: art,
			Format:   proxy.DeviceSubFormatProfile,
			Template: minimalTemplate,
		})
		if err != nil {
			t.Fatalf("compile minimal device profile: %v", err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(out.YAML, &doc); err != nil {
			t.Fatalf("parse minimal yaml: %v", err)
		}
		if _, hasDNS := doc["dns"]; hasDNS {
			t.Fatalf("device template omitted dns, so compiled profile must not include dns:\n%s", string(out.YAML))
		}
		if doc["log-level"] != "warning" {
			t.Fatalf("expected device log-level=warning, got %v", doc["log-level"])
		}
		// 编译出的接管键与托管 rule_direct 仍完整存在
		if doc["proxies"] == nil || doc["proxy-groups"] == nil || doc["rules"] == nil {
			t.Fatalf("expected managed keys present in minimal device profile:\n%s", string(out.YAML))
		}
		if !strings.Contains(string(out.YAML), "DOMAIN,nas.example.com,DIRECT") {
			t.Fatalf("expected managed rule_direct preserved in minimal device profile:\n%s", string(out.YAML))
		}
	})
}
