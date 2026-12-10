package managed_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"

	"gopkg.in/yaml.v3"
)

func buildRealistic2000RulesFixture() []byte {
	var b strings.Builder
	b.WriteString("# Realistic large mihomo config (~2000 rules, reserved test data only)\n")
	b.WriteString("mixed-port: 7890\n")
	b.WriteString("allow-lan: true\n")
	b.WriteString("mode: rule\n")
	b.WriteString("secret: SENTINEL-CTRL-SECRET-LARGE\n")
	b.WriteString("profile:\n")
	b.WriteString("  store-selected: true\n")
	b.WriteString("dns:\n")
	b.WriteString("  enable: true\n")
	b.WriteString("  enhanced-mode: fake-ip\n")
	b.WriteString("  fake-ip-filter:\n")
	b.WriteString("    - '*.lan'\n")
	b.WriteString("    - '+.local'\n")
	b.WriteString("  nameserver:\n")
	b.WriteString("    - 223.5.5.5\n")
	b.WriteString("tun:\n")
	b.WriteString("  enable: true\n")
	b.WriteString("  stack: mixed\n")
	b.WriteString("  route-exclude-address:\n")
	b.WriteString("    - 192.0.2.0/24\n")
	b.WriteString("proxies:\n")
	b.WriteString("  - { name: 'node-a', type: ss, server: 198.51.100.10, port: 443, cipher: aes-256-gcm, password: 'SENTINEL-NODE-PW-LARGE' }\n")
	b.WriteString("proxy-groups:\n")
	b.WriteString("  - name: Proxy\n")
	b.WriteString("    type: select\n")
	b.WriteString("    proxies: [node-a, DIRECT]\n")
	b.WriteString("rules:\n")
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&b, "  - DOMAIN-SUFFIX,svc-%04d.example.com,Proxy\n", i)
	}
	b.WriteString("  - MATCH,Proxy\n")
	return []byte(b.String())
}

// assertOnlyManagedLinesChanged 使用 unified diff 校验：所有 +/- 变更行全部是托管行（含 # ohmynet:managed）。
func assertOnlyManagedLinesChanged(t *testing.T, name string, before, after []byte) {
	t.Helper()
	// 统一换行做行级对比，同时另外验证原始行尾未被改动。
	beforeStr := strings.ReplaceAll(string(bytes.TrimPrefix(before, []byte{0xEF, 0xBB, 0xBF})), "\r\n", "\n")
	afterStr := strings.ReplaceAll(string(bytes.TrimPrefix(after, []byte{0xEF, 0xBB, 0xBF})), "\r\n", "\n")
	diff := snapshot.UnifiedDiff("a/"+name, beforeStr, "b/"+name, afterStr)
	if diff == "" {
		t.Fatalf("[%s] expected non-empty diff after inserting managed entries", name)
	}
	for _, line := range strings.Split(diff, "\n") {
		if line == "" || strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "+++ ") || strings.HasPrefix(line, "@@ ") || strings.HasPrefix(line, " ") {
			continue
		}
		if strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			if !strings.Contains(line, managed.ManagedMarkerPrefix) && !strings.Contains(line, managed.ManagedSectionMarker) {
				t.Fatalf("[%s] non-managed line modified in diff: %q\nfull diff:\n%s", name, line, diff)
			}
		}
	}
}

func TestSixPlusFixturesRoundTripAndSemantics(t *testing.T) {
	fixtures := []struct {
		name string
		raw  []byte
	}{
		{
			name: "1_indent2_standard",
			raw: []byte(
				"# Standard 2-space mihomo config\n" +
					"mixed-port: 7890\n" +
					"secret: 'SENTINEL-PW-1'\n" +
					"profile:\n" +
					"  store-selected: true\n" +
					"dns:\n" +
					"  enable: true\n" +
					"  enhanced-mode: fake-ip\n" +
					"  fake-ip-filter:\n" +
					"    - '*.lan'\n" +
					"    - \"localhost.ptlogin2.example.com\" # keep user comment\n" +
					"  nameserver:\n" +
					"    - 223.5.5.5\n" +
					"tun:\n" +
					"  enable: true\n" +
					"  route-exclude-address:\n" +
					"    - 192.0.2.0/24\n" +
					"rules:\n" +
					"  # User rules start here\n" +
					"  - DOMAIN-SUFFIX,example.org,DIRECT\n" +
					"  - MATCH,PROXY\n",
			),
		},
		{
			name: "2_indent4_comments_quotes",
			raw: []byte(
				"# 4-space indented config with mixed quotes and flow maps\n" +
					"port: 7890\n" +
					"secret: \"SENTINEL-PW-2\"\n" +
					"proxies:\n" +
					"    - {name: \"node1\", type: ss, server: 198.51.100.2, port: 8388, password: \"SENTINEL-NODE-2\"}\n" +
					"dns:\n" +
					"    enable: true\n" +
					"    enhanced-mode: fake-ip\n" +
					"    fake-ip-filter:\n" +
					"        - '*.lan'\n" +
					"        - '+.example.net'\n" +
					"tun:\n" +
					"    enable: true\n" +
					"    stack: gvisor\n" +
					"    route-exclude-address:\n" +
					"        - 198.51.100.0/24\n" +
					"rules:\n" +
					"    - 'DOMAIN,custom.example.com,PROXY'\n" +
					"    - \"MATCH,PROXY\"\n",
			),
		},
		{
			name: "3_crlf_windows",
			raw: []byte(strings.ReplaceAll(
				"# CRLF file\n"+
					"mixed-port: 7890\n"+
					"secret: SENTINEL-PW-3\n"+
					"dns:\n"+
					"  enable: true\n"+
					"  enhanced-mode: fake-ip\n"+
					"  fake-ip-filter:\n"+
					"    - '*.lan'\n"+
					"tun:\n"+
					"  enable: true\n"+
					"  route-exclude-address:\n"+
					"    - 203.0.113.0/24\n"+
					"rules:\n"+
					"  - MATCH,DIRECT\n",
				"\n", "\r\n")),
		},
		{
			name: "4_anchors_and_aliases",
			raw: []byte(
				"# Config with YAML anchors & aliases in proxies and proxy-groups\n" +
					"p_base: &proxy_defaults\n" +
					"  type: trojan\n" +
					"  port: 443\n" +
					"  password: SENTINEL-ANCHOR-PW\n" +
					"proxies:\n" +
					"  - <<: *proxy_defaults\n" +
					"    name: edge-1\n" +
					"    server: 198.51.100.11\n" +
					"  - <<: *proxy_defaults\n" +
					"    name: edge-2\n" +
					"    server: 198.51.100.12\n" +
					"dns:\n" +
					"  enable: true\n" +
					"  enhanced-mode: fake-ip\n" +
					"  fake-ip-filter:\n" +
					"    - '*.lan'\n" +
					"tun:\n" +
					"  enable: true\n" +
					"  route-exclude-address:\n" +
					"    - 2001:db8:1::/48\n" +
					"rules:\n" +
					"  - DOMAIN,keep.example.com,edge-1\n" +
					"  - MATCH,DIRECT\n",
			),
		},
		{
			name: "5_bom_zero_indent_sequences",
			raw: append([]byte{0xEF, 0xBB, 0xBF}, []byte(
				"# File with UTF-8 BOM and zero-indent sequences\n"+
					"secret: SENTINEL-BOM-PW\n"+
					"dns:\n"+
					"  enable: true\n"+
					"  enhanced-mode: fake-ip\n"+
					"  fake-ip-filter:\n"+
					"  - '*.lan'\n"+
					"tun:\n"+
					"  enable: true\n"+
					"  route-exclude-address:\n"+
					"  - 192.0.2.1/32\n"+
					"rules:\n"+
					"- DOMAIN,first.example.com,DIRECT\n"+
					"- MATCH,DIRECT\n",
			)...),
		},
		{
			name: "6_realistic_2000_rules",
			raw:  buildRealistic2000RulesFixture(),
		},
		{
			name: "7_missing_sections_created_and_restored",
			raw: []byte(
				"# Missing rules, dns.fake-ip-filter, and tun.route-exclude-address\n" +
					"mixed-port: 7890\n" +
					"secret: SENTINEL-MISSING-SEC\n" +
					"dns:\n" +
					"  enable: true\n" +
					"  enhanced-mode: fake-ip\n" +
					"  nameserver:\n" +
					"    - 223.5.5.5\n" +
					"tun:\n" +
					"  enable: true\n" +
					"  stack: system\n",
			),
		},
	}

	desired := []managed.Entry{
		{Kind: managed.KindRuleDirect, Value: "z-app.example.com", Enabled: true},
		{Kind: managed.KindRuleDirect, Value: "a-app.example.com", OwnedBy: "exposure:demo1", Enabled: true},
		{Kind: managed.KindFakeIPFilter, Value: "+.home.example.com", Enabled: true},
		{Kind: managed.KindFakeIPFilter, Value: "*.lab.example.com", OwnedBy: "exposure:demo1", Enabled: true},
		{Kind: managed.KindRouteExclude, Value: "203.0.113.42", Enabled: true},
		{Kind: managed.KindRouteExclude, Value: "2001:db8:abcd::1", Enabled: true},
	}

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			// 1. 写入全部托管条目
			res, err := managed.EditConfig(fx.raw, desired)
			if err != nil {
				t.Fatalf("EditConfig add failed: %v", err)
			}

			// 校验点 1：diff 中只有托管行变化
			assertOnlyManagedLinesChanged(t, fx.name, fx.raw, res.NewBytes)

			// 若原文件为 CRLF，确认新文件不存在裸 LF；若原文件带 BOM，确认新文件仍带 BOM
			if bytes.HasPrefix(fx.raw, []byte{0xEF, 0xBB, 0xBF}) {
				if !bytes.HasPrefix(res.NewBytes, []byte{0xEF, 0xBB, 0xBF}) {
					t.Fatalf("lost UTF-8 BOM prefix")
				}
			}
			if bytes.Contains(fx.raw, []byte("\r\n")) {
				stripped := bytes.ReplaceAll(res.NewBytes, []byte("\r\n"), nil)
				if bytes.Contains(stripped, []byte("\n")) {
					t.Fatalf("CRLF file contains bare LF after edit")
				}
			}

			// 校验点 3：yaml.v3 能正常解析，且列表语义与顺序完全符合预期
			var parsed struct {
				DNS struct {
					FakeIPFilter []string `yaml:"fake-ip-filter"`
				} `yaml:"dns"`
				TUN struct {
					RouteExcludeAddress []string `yaml:"route-exclude-address"`
				} `yaml:"tun"`
				Rules []string `yaml:"rules"`
			}
			cleanYAML := bytes.TrimPrefix(res.NewBytes, []byte{0xEF, 0xBB, 0xBF})
			if err := yaml.Unmarshal(cleanYAML, &parsed); err != nil {
				t.Fatalf("yaml.v3 unmarshal edited config failed: %v\n%s", err, string(res.NewBytes))
			}

			// rule_direct 必须在 rules 最前面且按 value 排序（a-app 在 z-app 前）
			if len(parsed.Rules) < 2 || parsed.Rules[0] != "DOMAIN,a-app.example.com,DIRECT" || parsed.Rules[1] != "DOMAIN,z-app.example.com,DIRECT" {
				t.Fatalf("expected sorted rule_direct at top of rules, got first entries: %v", parsed.Rules[:min(4, len(parsed.Rules))])
			}
			// fake_ip_filter 必须追加在末尾
			fLen := len(parsed.DNS.FakeIPFilter)
			if fLen < 2 || parsed.DNS.FakeIPFilter[fLen-2] != "*.lab.example.com" || parsed.DNS.FakeIPFilter[fLen-1] != "+.home.example.com" {
				t.Fatalf("expected fake_ip_filter appended at end, got: %v", parsed.DNS.FakeIPFilter)
			}
			// route_exclude 必须追加在末尾且单 IP 已规范为 /32 和 /128
			rLen := len(parsed.TUN.RouteExcludeAddress)
			if rLen < 2 || parsed.TUN.RouteExcludeAddress[rLen-2] != "2001:db8:abcd::1/128" || parsed.TUN.RouteExcludeAddress[rLen-1] != "203.0.113.42/32" {
				t.Fatalf("expected normalized route_exclude appended at end, got: %v", parsed.TUN.RouteExcludeAddress)
			}

			// 幂等性校验：使用相同 desired 再执行一次应产生 0 字节变化
			idemp, err := managed.EditConfig(res.NewBytes, desired)
			if err != nil {
				t.Fatalf("idempotent EditConfig failed: %v", err)
			}
			if !bytes.Equal(idemp.NewBytes, res.NewBytes) || len(idemp.Changes) != 0 {
				t.Fatalf("expected idempotent edit with 0 changes, got %d changes", len(idemp.Changes))
			}

			// 校验点 2：删除全部托管条目后，文件与原文件逐字节完全一致！
			restored, err := managed.EditConfig(res.NewBytes, nil)
			if err != nil {
				t.Fatalf("EditConfig delete-all failed: %v", err)
			}
			if !bytes.Equal(restored.NewBytes, fx.raw) {
				t.Fatalf("[%s] after deleting all managed entries, output is NOT byte-for-byte identical!\ndiff:\n%s",
					fx.name, snapshot.UnifiedDiff("orig", string(fx.raw), "restored", string(restored.NewBytes)))
			}
		})
	}
}

func TestEditorSpecialCases(t *testing.T) {
	t.Run("flow style list rejected", func(t *testing.T) {
		raw := []byte("rules: [MATCH, DIRECT]\n")
		_, err := managed.EditConfig(raw, []managed.Entry{
			{Kind: managed.KindRuleDirect, Value: "app.example.com", Enabled: true},
		})
		if !errors.Is(err, managed.ErrUnsupportedYAML) || !strings.Contains(err.Error(), "流式") {
			t.Fatalf("expected ErrUnsupportedYAML mentioning flow style, got: %v", err)
		}
	})

	t.Run("fake-ip-filter-mode whitelist skips fake_ip_filter with warning", func(t *testing.T) {
		raw := []byte("dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: whitelist\n  fake-ip-filter:\n    - '*.lan'\nrules:\n  - MATCH,DIRECT\n")
		res, err := managed.EditConfig(raw, []managed.Entry{
			{Kind: managed.KindFakeIPFilter, Value: "+.app.example.com", Enabled: true},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Equal(res.NewBytes, raw) {
			t.Fatalf("expected file untouched in whitelist mode, got:\n%s", string(res.NewBytes))
		}
		if !containsSubstring(res.Warnings, "whitelist") {
			t.Fatalf("expected whitelist warning, got: %v", res.Warnings)
		}
	})

	t.Run("dns enhanced-mode not fake-ip writes normally with warning", func(t *testing.T) {
		raw := []byte("dns:\n  enable: true\n  enhanced-mode: redir-host\n  fake-ip-filter:\n    - '*.lan'\n")
		res, err := managed.EditConfig(raw, []managed.Entry{
			{Kind: managed.KindFakeIPFilter, Value: "app.example.com", Enabled: true},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(string(res.NewBytes), "'app.example.com' # ohmynet:managed") {
			t.Fatalf("expected fake_ip_filter still written, got:\n%s", string(res.NewBytes))
		}
		if !containsSubstring(res.Warnings, "enhanced-mode") {
			t.Fatalf("expected enhanced-mode warning, got: %v", res.Warnings)
		}
	})

	t.Run("tun missing or disabled skips route_exclude and does not create tun", func(t *testing.T) {
		for _, raw := range [][]byte{
			[]byte("mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n"),
			[]byte("mixed-port: 7890\ntun:\n  enable: false\nrules:\n  - MATCH,DIRECT\n"),
		} {
			res, err := managed.EditConfig(raw, []managed.Entry{
				{Kind: managed.KindRouteExclude, Value: "203.0.113.10", Enabled: true},
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !bytes.Equal(res.NewBytes, raw) {
				t.Fatalf("expected file unchanged when tun disabled/missing, got:\n%s", string(res.NewBytes))
			}
			if !containsSubstring(res.Warnings, "tun") {
				t.Fatalf("expected tun warning, got: %v", res.Warnings)
			}
		}
	})

	t.Run("unmanaged equivalent entry skipped with warning and not hijacked", func(t *testing.T) {
		raw := []byte("dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '+.app.example.com'\ntun:\n  enable: true\n  route-exclude-address:\n    - 203.0.113.9\nrules:\n  - DOMAIN,app.example.com,DIRECT\n  - MATCH,PROXY\n")
		res, err := managed.EditConfig(raw, []managed.Entry{
			{Kind: managed.KindRuleDirect, Value: "app.example.com", Enabled: true},
			{Kind: managed.KindFakeIPFilter, Value: "+.app.example.com", Enabled: true},
			{Kind: managed.KindRouteExclude, Value: "203.0.113.9/32", Enabled: true},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Equal(res.NewBytes, raw) {
			t.Fatalf("expected unmanaged equivalents untouched, got:\n%s", string(res.NewBytes))
		}
		if strings.Contains(string(res.NewBytes), managed.ManagedMarkerPrefix) {
			t.Fatalf("must not hijack unmanaged entries")
		}
		if len(res.Warnings) < 4 { // fixed warnings + 3 user-managed warnings
			t.Fatalf("expected warnings for all 3 unmanaged duplicates, got: %v", res.Warnings)
		}
	})

	t.Run("orphaned managed entry in file is planned for removal", func(t *testing.T) {
		raw := []byte("rules:\n  - DOMAIN,stale.example.com,DIRECT # ohmynet:managed\n  - MATCH,DIRECT\n")
		res, err := managed.EditConfig(raw, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(res.Changes) != 1 || res.Changes[0].Action != "remove" || res.Changes[0].Value != "stale.example.com" {
			t.Fatalf("expected orphan removal change, got: %+v", res.Changes)
		}
		if strings.Contains(string(res.NewBytes), "stale.example.com") {
			t.Fatalf("stale entry was not removed:\n%s", string(res.NewBytes))
		}
	})

	t.Run("target list with anchor or alias rejected", func(t *testing.T) {
		rawAnchor := []byte("rules: &my_rules\n  - MATCH,DIRECT\n")
		if _, err := managed.EditConfig(rawAnchor, []managed.Entry{{Kind: managed.KindRuleDirect, Value: "a.example.com", Enabled: true}}); !errors.Is(err, managed.ErrUnsupportedYAML) {
			t.Fatalf("expected ErrUnsupportedYAML for anchored target list, got %v", err)
		}
		rawAlias := []byte("base_rules: &r\n  - MATCH,DIRECT\nrules: *r\n")
		if _, err := managed.EditConfig(rawAlias, []managed.Entry{{Kind: managed.KindRuleDirect, Value: "a.example.com", Enabled: true}}); !errors.Is(err, managed.ErrUnsupportedYAML) {
			t.Fatalf("expected ErrUnsupportedYAML for aliased target list, got %v", err)
		}
	})

	t.Run("multi-document YAML rejected", func(t *testing.T) {
		raw := []byte("rules:\n  - MATCH,DIRECT\n---\nother: 1\n")
		if _, err := managed.EditConfig(raw, nil); !errors.Is(err, managed.ErrUnsupportedYAML) {
			t.Fatalf("expected ErrUnsupportedYAML for multi-document YAML, got %v", err)
		}
	})

	t.Run("entry validation rules", func(t *testing.T) {
		bad := []struct{ kind, val string }{
			{managed.KindRuleDirect, "a.example.com,PROXY"},
			{managed.KindRuleDirect, "bad domain.com"},
			{managed.KindRuleDirect, "bad\nline.com"},
			{managed.KindFakeIPFilter, "foo bar"},
			{managed.KindFakeIPFilter, "foo#bar"},
			{managed.KindRouteExclude, "not-an-ip"},
		}
		for _, tc := range bad {
			if _, _, err := managed.ValidateAndNormalizeEntry(tc.kind, tc.val); !errors.Is(err, managed.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for (%s, %q), got %v", tc.kind, tc.val, err)
			}
		}
		_, v4, err := managed.ValidateAndNormalizeEntry(managed.KindRouteExclude, "203.0.113.5")
		if err != nil || v4 != "203.0.113.5/32" {
			t.Fatalf("expected /32 normalization, got %q err=%v", v4, err)
		}
		_, v6, err := managed.ValidateAndNormalizeEntry(managed.KindRouteExclude, "2001:db8::5")
		if err != nil || v6 != "2001:db8::5/128" {
			t.Fatalf("expected /128 normalization, got %q err=%v", v6, err)
		}
	})
}

func containsSubstring(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
