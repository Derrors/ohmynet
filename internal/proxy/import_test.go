package proxy_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/proxy"
)

// buildReferenceStructureFixture 构造多订阅来源与多策略组结构的合成参考配置：
//   - 24 个顶层键；
//   - 3 个带 header、health-check 和 override 的 http provider；
//   - 16 个策略组（select 11、fallback 3、url-test 2，其中 14 个用 use，11 个用 exclude-filter）；
//   - 60 条规则（覆盖 GEOSITE、DOMAIN-SUFFIX、GEOIP、IP-CIDR、MATCH）。
//
// 所有值均使用保留地址（RFC 5737 / RFC 3849 / 192.168.1.x）和 example.com 编造。
func buildReferenceStructureFixture() string {
	var b strings.Builder
	b.WriteString(`mixed-port: 7890
port: 7891
socks-port: 7892
redir-port: 7893
tproxy-port: 7894
allow-lan: true
bind-address: "*"
mode: rule
log-level: info
ipv6: true
external-controller: 127.0.0.1:9090
secret: "ref-fixture-ctrl-secret"
unified-delay: true
tcp-concurrent: true
find-process-mode: strict
global-client-fingerprint: chrome
geodata-mode: true
profile:
  store-selected: true
  store-fake-ip: true
dns:
  enable: true
  enhanced-mode: fake-ip
`)
	const testMihomoFakeIPRange = "198.18.0.1/16"
	b.WriteString("  fake-ip-range: " + testMihomoFakeIPRange + "\n")
	b.WriteString(`  nameserver:
    - 192.0.2.53
proxies:
  - name: Direct-Relay-01
    type: ss
    server: 192.0.2.50
    port: 8388
    cipher: aes-256-gcm
    password: "fixture-manual-node-pass"
    udp: true
proxy-providers:
  Provider-Alpha:
    type: http
    url: "https://alpha.example.com/sub?token=ALPHA_SECRET_TOKEN"
    path: ./providers/alpha.yaml
    interval: 3600
    header:
      User-Agent:
        - clash.meta
      X-Provider-Key:
        - ALPHA_HDR_SECRET
    health-check:
      enable: true
      url: https://example.com/generate_204
      interval: 300
    override:
      additional-prefix: "[Alpha] "
      udp: true
  Provider-Beta:
    type: http
    url: "https://beta.example.com/sub?token=BETA_SECRET_TOKEN"
    path: ./providers/beta.yaml
    interval: 7200
    header:
      User-Agent:
        - clash.meta
    health-check:
      enable: true
      url: https://example.com/generate_204
      interval: 300
    override:
      additional-prefix: "[Beta] "
      skip-cert-verify: false
  Provider-Gamma:
    type: http
    url: "https://gamma.example.com/sub?token=GAMMA_SECRET_TOKEN"
    path: ./providers/gamma.yaml
    interval: 21600
    header:
      User-Agent:
        - clash.meta
    health-check:
      enable: true
      url: https://example.com/generate_204
      interval: 600
    override:
      additional-prefix: "[Gamma] "
      additional-suffix: " [G]"
rule-providers:
  Direct-Domains:
    type: http
    behavior: domain
    format: yaml
    url: "https://rules.example.com/direct.yaml?key=RP_SECRET"
    path: ./ruleset/direct.yaml
    interval: 86400
proxy-groups:
  # 11 个 select（其中 9 个用 use，6 个带 exclude-filter）
  - name: Proxy
    type: select
    proxies: [Auto-Fast, Fallback-Main, HK-Select, JP-Select, US-Select, SG-Select, Direct-Relay-01, DIRECT]
  - name: Media
    type: select
    proxies: [HK-Select, JP-Select, US-Select, DIRECT]
  - name: AI-Services
    type: select
    proxies: [US-Select, JP-Select, SG-Select]
    use: [Provider-Alpha, Provider-Beta]
    filter: "(?i)US|JP|SG"
    exclude-filter: "(?i)HK|CN"
  - name: DevTools
    type: select
    proxies: [Proxy, DIRECT]
    use: [Provider-Alpha]
    exclude-filter: "(?i)expire|traffic"
  - name: Streaming
    type: select
    proxies: [HK-Select, JP-Select]
    use: [Provider-Alpha, Provider-Beta]
    exclude-filter: "(?i)test"
  - name: Gaming
    type: select
    proxies: [DIRECT, Proxy]
    use: [Provider-Gamma]
    exclude-filter: "(?i)slow"
  - name: HK-Select
    type: select
    use: [Provider-Alpha, Provider-Beta, Provider-Gamma]
    filter: "(?i)HK|香港"
    exclude-filter: "(?i)倍率|test"
  - name: JP-Select
    type: select
    use: [Provider-Alpha, Provider-Beta]
    filter: "(?i)JP|日本"
    exclude-filter: "(?i)倍率"
  - name: US-Select
    type: select
    use: [Provider-Alpha, Provider-Gamma]
    filter: "(?i)(?:^|[^A-Za-z])US(?:[^A-Za-z]|$)|美国"
    exclude-filter: "(?i)Russia|Australia"
  - name: SG-Select
    type: select
    use: [Provider-Beta, Provider-Gamma]
    filter: "(?i)SG|新加坡"
    exclude-filter: "(?i)倍率"
  - name: Final-Group
    type: select
    proxies: [Proxy, DIRECT]
    use: [Provider-Alpha]
  # 3 个 fallback（均用 use，2 个带 exclude-filter）
  - name: Fallback-Main
    type: fallback
    use: [Provider-Alpha, Provider-Beta]
    exclude-filter: "(?i)exp|info"
    url: https://example.com/generate_204
    interval: 300
  - name: Fallback-HK
    type: fallback
    use: [Provider-Alpha, Provider-Gamma]
    filter: "(?i)HK"
    exclude-filter: "(?i)slow"
    url: https://example.com/generate_204
    interval: 300
  - name: Fallback-Backup
    type: fallback
    use: [Provider-Gamma]
    url: https://example.com/generate_204
    interval: 600
  # 2 个 url-test（均用 use，1 个带 exclude-filter -> 合计 14 个 use, 11 个 exclude-filter）
  - name: Auto-Fast
    type: url-test
    use: [Provider-Alpha, Provider-Beta, Provider-Gamma]
    exclude-filter: "(?i)high-rate"
    url: https://example.com/generate_204
    interval: 300
    tolerance: 50
  - name: Auto-US
    type: url-test
    use: [Provider-Alpha]
    filter: "(?i)(?:^|[^A-Za-z])US(?:[^A-Za-z]|$)"
    url: https://example.com/generate_204
    interval: 300
    tolerance: 80
rules:
`)
	rules := make([]string, 0, 60)
	for i := 1; i <= 15; i++ {
		rules = append(rules, fmt.Sprintf("GEOSITE,cat-%02d,Proxy", i))
	}
	for i := 1; i <= 25; i++ {
		rules = append(rules, fmt.Sprintf("DOMAIN-SUFFIX,svc-%02d.example.com,Media", i))
	}
	for i := 1; i <= 9; i++ {
		rules = append(rules, fmt.Sprintf("GEOIP,R%d,DIRECT,no-resolve", i))
	}
	for i := 1; i <= 10; i++ {
		rules = append(rules, fmt.Sprintf("IP-CIDR,192.0.2.%d/32,DIRECT,no-resolve", i))
	}
	rules = append(rules, "MATCH,Final-Group")
	for _, r := range rules {
		b.WriteString("  - ")
		b.WriteString(r)
		b.WriteByte('\n')
	}
	return b.String()
}

func TestImportRoundTripThreeFixturesAllowedAndDisallowedDiffs(t *testing.T) {
	t.Parallel()
	t.Run("fixture1_reference_structure_roundtrip_equivalent", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "providers"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "providers", "unused-extra.yaml"), []byte("proxies: []\n"), 0o640); err != nil {
			t.Fatal(err)
		}

		raw := []byte(buildReferenceStructureFixture())
		bundle, err := proxy.ParseConfigForImport(raw, dir, proxy.ImportOptions{})
		if err != nil {
			t.Fatalf("ParseConfigForImport(ref fixture): %v", err)
		}
		rep := bundle.Report
		if rep.Counts.Sources != 3 || rep.Counts.Groups != 16 || rep.Counts.Rules != 60 || rep.Counts.ManualNodes != 1 || rep.Counts.RuleProviders != 1 {
			t.Fatalf("unexpected import counts: %+v", rep.Counts)
		}
		if !rep.IsGitRepo || rep.GitRepoWarning == "" {
			t.Fatalf("expected git repo warning in import report")
		}
		if len(rep.UnreferencedFiles) != 1 || rep.UnreferencedFiles[0] != "providers/unused-extra.yaml" {
			t.Fatalf("expected unreferenced file providers/unused-extra.yaml, got %v", rep.UnreferencedFiles)
		}
		if rep.RoundTrip == nil || !rep.RoundTrip.Equivalent || len(rep.RoundTrip.DisallowedDiffs) != 0 {
			t.Fatalf("expected reference structure fixture to be round-trip EQUIVALENT, got: %+v", rep.RoundTrip)
		}
		if rep.LostCommentCount == 0 {
			t.Fatalf("expected comments inside proxy-groups counted as lost comments")
		}
	})

	t.Run("fixture2_three_allowed_diffs_all_pass_roundtrip", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "my-nodes"), 0o750); err != nil {
			t.Fatal(err)
		}
		localProvYAML := `proxies:
  - name: Local-HK
    type: ss
    server: 198.51.100.10
    port: 443
    cipher: aes-256-gcm
    password: local-file-pass
`
		if err := os.WriteFile(filepath.Join(dir, "my-nodes", "nodes.yaml"), []byte(localProvYAML), 0o640); err != nil {
			t.Fatal(err)
		}

		cfgYAML := `mixed-port: 7890
proxy-providers:
  LocalSub:
    type: file
    path: ./my-nodes/nodes.yaml
    health-check:
      enable: true
      url: https://example.com/204
      interval: 300
proxy-groups:
  # comment inside groups -> allowed diff #1
  - name: PROXY
    type: select
    use: [LocalSub]
    proxies: [DIRECT]
rules:
  - DOMAIN-SUFFIX,first.example.com,PROXY
  - DOMAIN,nas.example.com,DIRECT # ohmynet:managed owner=exposure:exp1
  - MATCH,PROXY
`
		bundle, err := proxy.ParseConfigForImport([]byte(cfgYAML), dir, proxy.ImportOptions{})
		if err != nil {
			t.Fatalf("ParseConfigForImport(fixture2): %v", err)
		}
		rt := bundle.Report.RoundTrip
		if rt == nil || !rt.Equivalent {
			t.Fatalf("expected fixture2 round-trip equivalent, got disallowed=%+v", rt.DisallowedDiffs)
		}
		kinds := map[string]bool{}
		for _, d := range rt.AllowedDiffs {
			kinds[d.Kind] = true
		}
		for _, want := range []string{"managed_comments_lost", "file_provider_path_migrated", "managed_rule_position"} {
			if !kinds[want] {
				t.Errorf("expected allowed diff kind %q, got: %+v", want, rt.AllowedDiffs)
			}
		}
	})

	t.Run("fixture3_extra_group_field_preserved_and_forbidden_field_rejected", func(t *testing.T) {
		cfgWithExtra := `mixed-port: 7890
proxy-groups:
  - name: PROXY
    type: select
    proxies: [DIRECT]
    custom-future-option: keep-me-intact
rules:
  - MATCH,PROXY
`
		bundle, err := proxy.ParseConfigForImport([]byte(cfgWithExtra), "", proxy.ImportOptions{})
		if err != nil {
			t.Fatalf("ParseConfigForImport(extra): %v", err)
		}
		if !bundle.Report.RoundTrip.Equivalent {
			t.Fatalf("expected extra group field preserved for round-trip equivalence: %+v", bundle.Report.RoundTrip)
		}
		if len(bundle.Report.PreservedExtraFields) != 1 || bundle.Report.PreservedExtraFields[0] != "proxy-groups.PROXY.custom-future-option" {
			t.Fatalf("expected PreservedExtraFields to list custom-future-option, got %v", bundle.Report.PreservedExtraFields)
		}

		cfgWithForbidden := `mixed-port: 7890
proxy-groups:
  - name: PROXY
    type: select
    proxies: [DIRECT]
    interface-name: eth0
rules:
  - MATCH,PROXY
`
		if _, err := proxy.ParseConfigForImport([]byte(cfgWithForbidden), "", proxy.ImportOptions{}); !errors.Is(err, proxy.ErrForbiddenField) {
			t.Fatalf("expected ErrForbiddenField when group has interface-name, got %v", err)
		}

		strippedBundle, err := proxy.ParseConfigForImport([]byte(cfgWithForbidden), "", proxy.ImportOptions{StripForbiddenGroupFields: true})
		if err != nil {
			t.Fatalf("ParseConfigForImport with StripForbiddenGroupFields=true: %v", err)
		}
		if strippedBundle.Report.RoundTrip.Equivalent {
			t.Fatalf("expected Equivalent=false when a group field was stripped")
		}
		foundMissing := false
		for _, d := range strippedBundle.Report.RoundTrip.DisallowedDiffs {
			if d.Kind == "missing_key" && strings.Contains(d.Path, "interface-name") {
				foundMissing = true
			}
		}
		if !foundMissing {
			t.Fatalf("expected disallowed missing_key diff for interface-name, got %+v", strippedBundle.Report.RoundTrip.DisallowedDiffs)
		}
	})

	t.Run("disallowed_diff_dropped_unknown_group_field_detected", func(t *testing.T) {
		orig := []byte(`mixed-port: 7890
proxy-groups:
  - name: PROXY
    type: select
    proxies: [DIRECT]
    dropped-custom-key: foo
rules:
  - MATCH,PROXY
`)
		compiled, err := proxy.Compile(proxy.CompileInput{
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
		rt, err := proxy.CompareImportRoundTrip(orig, nil, compiled, 0)
		if err != nil {
			t.Fatalf("CompareImportRoundTrip: %v", err)
		}
		if rt.Equivalent || len(rt.DisallowedDiffs) == 0 {
			t.Fatalf("expected disallowed diff when unknown group field is dropped, got %+v", rt)
		}
	})
}

// local_file provider 的 path 试图指向配置目录之外（相对 ../、绝对路径、目录符号链接）时必须拒绝导入。
func TestImportRejectsLocalFilePathEscape(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, mode := range []string{"dotdot", "abs", "dirsymlink"} {
		h := newTestProxyHarness(t, "mixed-port: 7890\n")
		cfgDir := filepath.Dir(h.configPath)
		outside := filepath.Join(filepath.Dir(cfgDir), "outside")
		_ = os.MkdirAll(outside, 0o750)
		secretFile := filepath.Join(outside, "secret.yaml")
		_ = os.WriteFile(secretFile, []byte("proxies:\n  - {name: LEAK, type: ss, server: 203.0.113.9, port: 1, cipher: x, password: OUTSIDESENTINEL}\n"), 0o600)
		var p string
		switch mode {
		case "dotdot":
			p = "../outside/secret.yaml"
		case "abs":
			p = secretFile
		case "dirsymlink":
			_ = os.Symlink(outside, filepath.Join(cfgDir, "providers"))
			p = "./providers/secret.yaml"
		}
		cfg := "mixed-port: 7890\nproxy-providers:\n  F:\n    type: file\n    path: " + p + "\nproxy-groups:\n  - {name: G, type: select, use: [F]}\nrules:\n  - MATCH,G\n"
		_ = os.WriteFile(h.configPath, []byte(cfg), 0o640)
		imp, err := h.svc.ImportInstanceConfig(ctx, "a", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
		if err == nil {
			t.Errorf("[%s] import read file outside config dir (path=%q, round_trip_ok=%v)", mode, p, imp.RoundTripOK)
		}
	}
}

// 多种常见 YAML 写法导入后，首次预览必须为 noop；含 YAML 锚点的配置必须拒绝导入。
func TestImportFirstApplyNoopAcrossYAMLStyles(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"flow_and_comments": `mixed-port: 7890
# 节点
proxies:
  - {name: "SS-A", type: ss, server: 198.51.100.10, port: 8388, cipher: aes-128-gcm, password: "pw-a"}  # 行尾注释
  - name: 'SS-B'
    type: ss
    server: 198.51.100.11
    port: "8389"
    cipher: aes-128-gcm
    password: pw-b
proxy-groups:
  - {name: Proxy, type: select, proxies: [SS-A, SS-B, DIRECT]}
rules:
  # 注释
  - DOMAIN-SUFFIX,example.com,Proxy
  - "MATCH,DIRECT"
dns:
  enable: true
`,
		"anchors_merge": `proxies:
  - name: SS-A
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: pw-a
base: &base
  type: url-test
  url: http://example.com/204
  interval: 300
proxy-groups:
  - <<: *base
    name: Auto
    proxies: [SS-A]
  - name: Proxy
    type: select
    proxies:
      - Auto
      - DIRECT
rules:
  - MATCH,Proxy
`,
		"managed_keys_interleaved_and_nulls": `rules:
  - MATCH,Proxy
port: 7890
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - DIRECT
proxies:
rule-providers:
log-level: info
`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			h := newTestProxyHarness(t, raw)
			imp, err := h.svc.ImportInstanceConfig(ctx, "admin", "127.0.0.1", h.instanceID, proxy.ImportOptions{})
			if name == "anchors_merge" {
				if err == nil || !strings.Contains(strings.ToLower(err.Error()), "anchor") {
					t.Fatalf("expected anchors_merge rejected for YAML anchors, got imp=%+v err=%v", imp, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("import: %v", err)
			}
			if !imp.RoundTripOK {
				t.Fatalf("round trip not ok: %+v", *imp.Report.RoundTrip)
			}
			if _, err := h.svc.SwitchProxyMode(ctx, "admin", "127.0.0.1", h.instanceID, proxy.ProxyModeFull); err != nil {
				t.Fatalf("switch: %v", err)
			}
			prev, err := h.svc.PreviewApply(ctx, h.instanceID)
			if err != nil {
				t.Fatalf("preview: %v", err)
			}
			if !prev.Noop || prev.RedactedConfigDiff != "" || len(prev.Summary.GroupsChanged) != 0 {
				t.Fatalf("expected noop first preview, got noop=%v groups_changed=%v diff:\n%s", prev.Noop, prev.Summary.GroupsChanged, prev.RedactedConfigDiff)
			}
		})
	}
}
