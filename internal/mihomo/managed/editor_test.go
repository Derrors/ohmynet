package managed_test

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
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
		if !errors.Is(err, managed.ErrUnsupportedYAML) || !strings.Contains(strings.ToLower(err.Error()), "flow") {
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
		if !hasWarningCode(res.Warnings, managed.WarnFakeIPWhitelistSkipped) {
			t.Fatalf("expected %s warning, got: %+v", managed.WarnFakeIPWhitelistSkipped, res.Warnings)
		}
	})

	t.Run("M1 whitelist mode removes previously written managed fake_ip_filter entries", func(t *testing.T) {
		orig := "dns:\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: whitelist\n  fake-ip-filter:\n    - '*.lan'\n    - '+.svc.example.com' # ohmynet:managed\n"
		res, err := managed.EditConfig([]byte(orig), []managed.Entry{
			{Kind: managed.KindFakeIPFilter, Value: "+.svc.example.com", Enabled: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(res.NewBytes), "ohmynet:managed") {
			t.Fatalf("managed line left in whitelist mode:\n%s", res.NewBytes)
		}
		if len(res.Changes) != 1 || res.Changes[0].Action != "remove" || res.Changes[0].Value != "+.svc.example.com" {
			t.Fatalf("expected remove change for whitelist managed line, got: %+v", res.Changes)
		}
		if !hasWarningCode(res.Warnings, managed.WarnFakeIPWhitelistSkipped) {
			t.Fatalf("expected %s warning, got: %+v", managed.WarnFakeIPWhitelistSkipped, res.Warnings)
		}

		// 即使 desired 为空也必须删除
		resEmpty, err := managed.EditConfig([]byte(orig), nil)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(resEmpty.NewBytes), "ohmynet:managed") {
			t.Fatalf("managed line left in whitelist mode with empty desired:\n%s", resEmpty.NewBytes)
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
		if !hasWarningCode(res.Warnings, managed.WarnEnhancedModeNotFakeIP) {
			t.Fatalf("expected %s warning, got: %+v", managed.WarnEnhancedModeNotFakeIP, res.Warnings)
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
			if !hasWarningCode(res.Warnings, managed.WarnTunDisabledSkipped) {
				t.Fatalf("expected %s warning, got: %+v", managed.WarnTunDisabledSkipped, res.Warnings)
			}
		}
	})

	t.Run("B1 non-standard line breaks rejected (standalone CR, NEL, LS, PS)", func(t *testing.T) {
		chars := []struct {
			name string
			ch   string
		}{
			{"standalone_CR", "\r"},
			{"NEL_U0085", "\u0085"},
			{"LS_U2028", string(rune(0x2028))},
			{"PS_U2029", string(rune(0x2029))},
		}
		for _, tc := range chars {
			t.Run(tc.name, func(t *testing.T) {
				orig := "proxies:\n  - {name: \"a" + tc.ch + "b\", type: direct}\nrules:\n  - DOMAIN,keep-a.example.com,DIRECT\n  - DOMAIN,keep-b.example.com,DIRECT\n  - MATCH,DIRECT\n"
				_, err := managed.EditConfig([]byte(orig), []managed.Entry{
					{Kind: managed.KindRuleDirect, Value: "managed.example.com", Enabled: true},
				})
				if !errors.Is(err, managed.ErrUnsupportedYAML) {
					t.Fatalf("expected ErrUnsupportedYAML for %s, got: %v", tc.name, err)
				}
			})
		}
	})

	t.Run("B1 multiline quoted and plain last items append after closing line and restore byte-for-byte", func(t *testing.T) {
		cases := []struct {
			name string
			orig string
		}{
			{
				name: "double_quoted_multiline",
				orig: "dns:\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\n    - \"a.example.com\n      b\"\n  nameserver:\n    - 192.0.2.53\n",
			},
			{
				name: "single_quoted_multiline",
				orig: "dns:\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\n    - 'a.example.com\n      b''c'\n  nameserver:\n    - 192.0.2.53\n",
			},
			{
				name: "plain_multiline",
				orig: "dns:\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\n    - a.example.com\n      b.example.com\n  nameserver:\n    - 192.0.2.53\n",
			},
			{
				name: "plain_multiline_after_dash_newline",
				orig: "dns:\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\n    -\n      a.example.com\n      b.example.com\n  nameserver:\n    - 192.0.2.53\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				add, err := managed.EditConfig([]byte(tc.orig), []managed.Entry{
					{Kind: managed.KindFakeIPFilter, Value: "+.svc.example.com", Enabled: true},
				})
				if err != nil {
					t.Fatalf("EditConfig add failed: %v", err)
				}
				if strings.Contains(string(add.NewBytes), "a.example.com\n    - '+.svc") {
					t.Fatalf("managed line inserted inside multiline scalar:\n%s", add.NewBytes)
				}
				assertOnlyManagedLinesChanged(t, tc.name, []byte(tc.orig), add.NewBytes)

				var parsed struct {
					DNS struct {
						FakeIPFilter []string `yaml:"fake-ip-filter"`
					} `yaml:"dns"`
				}
				if err := yaml.Unmarshal(bytes.TrimPrefix(add.NewBytes, []byte{0xEF, 0xBB, 0xBF}), &parsed); err != nil {
					t.Fatalf("unmarshal failed: %v\n%s", err, add.NewBytes)
				}
				if len(parsed.DNS.FakeIPFilter) != 3 || parsed.DNS.FakeIPFilter[2] != "+.svc.example.com" {
					t.Fatalf("unexpected fake-ip-filter after add: %#v", parsed.DNS.FakeIPFilter)
				}

				del, err := managed.EditConfig(add.NewBytes, nil)
				if err != nil {
					t.Fatalf("EditConfig delete failed: %v", err)
				}
				if string(del.NewBytes) != tc.orig {
					t.Fatalf("not restored byte-for-byte:\ngot:\n%s\nwant:\n%s", del.NewBytes, tc.orig)
				}
			})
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

func hasWarningCode(list []managed.WarningItem, code string) bool {
	for _, w := range list {
		if w.Code == code {
			return true
		}
	}
	return false
}

// TestEditorRandomizedSpecialCharsAndMultilineInvariant 实现 B1 要求 5 的随机模糊测试：
// 在 7 份基准 fixture 上随机注入 CR / NEL / LS / PS 与跨行双引号/单引号/plain 标量，
// 断言 EditConfig 要么报错拒绝，要么严格满足双重不变量（去掉托管行后非托管字节逐字节相等，且删除后逐字节还原）。
func TestEditorRandomizedSpecialCharsAndMultilineInvariant(t *testing.T) {
	baseFixtures := [][]byte{
		[]byte("mixed-port: 7890\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\ntun:\n  enable: true\n  route-exclude-address:\n    - 192.0.2.0/24\nrules:\n  - DOMAIN,keep-a.example.com,DIRECT\n  - MATCH,DIRECT\n"),
		[]byte("port: 7890\nproxies:\n    - {name: \"n1\", type: direct}\ndns:\n    enable: true\n    enhanced-mode: fake-ip\n    fake-ip-filter:\n        - '*.lan'\ntun:\n    enable: true\n    route-exclude-address:\n        - 198.51.100.0/24\nrules:\n    - MATCH,DIRECT\n"),
		[]byte(strings.ReplaceAll("mixed-port: 7890\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\ntun:\n  enable: true\n  route-exclude-address:\n    - 203.0.113.0/24\nrules:\n  - MATCH,DIRECT\n", "\n", "\r\n")),
		append([]byte{0xEF, 0xBB, 0xBF}, []byte("dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n  - '*.lan'\ntun:\n  enable: true\n  route-exclude-address:\n  - 192.0.2.1/32\nrules:\n- MATCH,DIRECT\n")...),
		[]byte("mixed-port: 7890\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver:\n    - 223.5.5.5\ntun:\n  enable: true\n  stack: system\n"),
		[]byte("p_base: &p\n  type: direct\nproxies:\n  - <<: *p\n    name: edge\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\ntun:\n  enable: true\n  route-exclude-address:\n    - 2001:db8:1::/48\nrules:\n  - MATCH,DIRECT\n"),
		buildRealistic2000RulesFixture()[:2500],
	}
	// 确保截取后的第 7 份以完整行结束
	if idx := bytes.LastIndexByte(baseFixtures[6], '\n'); idx > 0 {
		baseFixtures[6] = append(append([]byte(nil), baseFixtures[6][:idx+1]...), []byte("  - MATCH,DIRECT\n")...)
	}

	desired := []managed.Entry{
		{Kind: managed.KindRuleDirect, Value: "fuzz.example.com", Enabled: true},
		{Kind: managed.KindFakeIPFilter, Value: "+.fuzz.example.com", Enabled: true},
		{Kind: managed.KindRouteExclude, Value: "203.0.113.77/32", Enabled: true},
	}

	rng := rand.New(rand.NewSource(20261210))
	specialBreaks := []string{"\r", string(rune(0x0085)), string(rune(0x2028)), string(rune(0x2029))}
	multilineItems := []string{
		"    - \"multi-dq.example.com\n      cont\"\n",
		"    - 'multi-sq.example.com\n      cont''end'\n",
		"    - multi-plain.example.com\n      cont-plain\n",
	}

	for iter := 0; iter < 80; iter++ {
		fx := string(baseFixtures[iter%len(baseFixtures)])
		var mutated string

		switch iter % 4 {
		case 0:
			// 注入非标准换行符（必须被拒绝，绝不能破坏用户数据）
			brk := specialBreaks[rng.Intn(len(specialBreaks))]
			lines := strings.Split(fx, "\n")
			pos := rng.Intn(max(1, len(lines)-1))
			lines[pos] = lines[pos] + " # note" + brk + "tail"
			mutated = strings.Join(lines, "\n")
		case 1:
			// 在 fake-ip-filter 中注入跨行标量项
			if strings.Contains(fx, "    - '*.lan'\n") {
				item := multilineItems[rng.Intn(len(multilineItems))]
				mutated = strings.Replace(fx, "    - '*.lan'\n", "    - '*.lan'\n"+item, 1)
			} else {
				mutated = fx
			}
		case 2:
			// 在文件顶部注入含跨行双引号标量的自定义注释/字段
			mutated = "custom-note: \"line1\n  line2\"\n" + strings.TrimPrefix(fx, string([]byte{0xEF, 0xBB, 0xBF}))
		case 3:
			// R5：去掉文件末尾换行符，且让末尾段可能是 route-exclude-address 或 rules
			mutated = strings.TrimRight(fx, "\r\n")
		}

		addRes, err := managed.EditConfig([]byte(mutated), desired)
		if err != nil {
			continue // 拒绝是完全合法且安全的结果
		}

		// 不变量 1：去掉托管行后字节必须逐字节相等
		inStripped := managed.StripManagedLinesBytes([]byte(mutated))
		outStripped := managed.StripManagedLinesBytes(addRes.NewBytes)
		if !bytes.Equal(inStripped, outStripped) {
			t.Fatalf("iter %d: non-managed bytes differ after add!", iter)
		}

		// 不变量 2：删除全部托管条目后必须逐字节还原原文件
		delRes, err := managed.EditConfig(addRes.NewBytes, nil)
		if err != nil {
			t.Fatalf("iter %d: delete after successful add failed: %v", iter, err)
		}
		if !bytes.Equal(delRes.NewBytes, []byte(mutated)) {
			t.Fatalf("iter %d: round-trip delete did not restore original bytes!", iter)
		}
	}
}

// 附录：审阅方提供的 3 个复现测试（B1 + M1）。
func TestReviewerLineBreakMisalignment(t *testing.T) {
	orig := "proxies:\n  - {name: \"a\u0085b\", type: direct}\nrules:\n  - DOMAIN,keep-a.example.com,DIRECT\n  - DOMAIN,keep-b.example.com,DIRECT\n  - MATCH,DIRECT\n"
	add, err := managed.EditConfig([]byte(orig), []managed.Entry{{Kind: managed.KindRuleDirect, Value: "managed.example.com", Enabled: true}})
	if err != nil {
		return // 拒绝是可接受的结果
	}
	del, err := managed.EditConfig(add.NewBytes, nil)
	if err != nil {
		return
	}
	if string(del.NewBytes) != orig {
		t.Fatalf("not restored byte-for-byte:\n%s", del.NewBytes)
	}
}

func TestReviewerMultilineQuotedLastItem(t *testing.T) {
	orig := "dns:\n  enhanced-mode: fake-ip\n  fake-ip-filter:\n    - '*.lan'\n    - \"a.example.com\n      b\"\n  nameserver:\n    - 192.0.2.53\n"
	add, err := managed.EditConfig([]byte(orig), []managed.Entry{{Kind: managed.KindFakeIPFilter, Value: "+.svc.example.com", Enabled: true}})
	if err != nil {
		return
	}
	if strings.Contains(string(add.NewBytes), "a.example.com\n    - '+.svc") {
		t.Fatalf("managed line inserted inside quoted scalar:\n%s", add.NewBytes)
	}
}

func TestReviewerWhitelistRemovesManaged(t *testing.T) {
	orig := "dns:\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: whitelist\n  fake-ip-filter:\n    - '*.lan'\n    - '+.svc.example.com' # ohmynet:managed\n"
	res, err := managed.EditConfig([]byte(orig), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res.NewBytes), "ohmynet:managed") {
		t.Fatalf("managed line left in whitelist mode")
	}
}

// TestReviewerNoTrailingNewlineRoundTrip 验证 R5：
// 原文件末尾无换行（如 tun.route-exclude-address 为最后一段、或末尾新建托管段）时，
// 添加托管条目后再删除必须逐字节还原（不多出末尾 \n），且添加态本身也不带额外尾换行。
func TestReviewerNoTrailingNewlineRoundTrip(t *testing.T) {
	cases := []struct {
		name    string
		orig    string
		entries []managed.Entry
	}{
		{
			name: "tun route-exclude-address at EOF without trailing LF",
			orig: "mixed-port: 7890\ntun:\n  enable: true\n  route-exclude-address:\n    - 192.0.2.0/24",
			entries: []managed.Entry{
				{Kind: managed.KindRouteExclude, Value: "198.51.100.1/32", Enabled: true},
				{Kind: managed.KindRouteExclude, Value: "203.0.113.2/32", Enabled: true},
			},
		},
		{
			name: "tun without route-exclude-address at EOF without trailing LF (creates managed-section)",
			orig: "mixed-port: 7890\ntun:\n  enable: true",
			entries: []managed.Entry{
				{Kind: managed.KindRouteExclude, Value: "198.51.100.9/32", Enabled: true},
			},
		},
		{
			name: "CRLF file without trailing CRLF and rules created at EOF",
			orig: "mixed-port: 7890\r\ndns:\r\n  enable: true\r\n  enhanced-mode: fake-ip\r\n  fake-ip-filter:\r\n    - '*.lan'",
			entries: []managed.Entry{
				{Kind: managed.KindRuleDirect, Value: "eof.example.com", Enabled: true},
				{Kind: managed.KindFakeIPFilter, Value: "+.eof.example.com", Enabled: true},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addRes, err := managed.EditConfig([]byte(tc.orig), tc.entries)
			if err != nil {
				t.Fatalf("add failed: %v", err)
			}
			if bytes.HasSuffix(addRes.NewBytes, []byte("\n")) {
				t.Fatalf("added output must preserve lack of trailing newline, got:\n%q", string(addRes.NewBytes))
			}
			// 二次应用应完全幂等
			idemRes, err := managed.EditConfig(addRes.NewBytes, tc.entries)
			if err != nil {
				t.Fatalf("idempotent edit failed: %v", err)
			}
			if !bytes.Equal(idemRes.NewBytes, addRes.NewBytes) {
				t.Fatalf("second apply not byte-identical:\n%q\nvs\n%q", string(idemRes.NewBytes), string(addRes.NewBytes))
			}
			// 删除全部托管条目后必须与原文件逐字节完全相等
			delRes, err := managed.EditConfig(addRes.NewBytes, nil)
			if err != nil {
				t.Fatalf("delete failed: %v", err)
			}
			if string(delRes.NewBytes) != tc.orig {
				t.Fatalf("not restored byte-for-byte:\ngot:  %q\nwant: %q", string(delRes.NewBytes), tc.orig)
			}
		})
	}
}

// TestEditConfigPreservesEOFBlockScalarValueWithoutTrailingNewline 回归 M3a review-3 建议 1：
// 当原文件以不带尾换行的 literal (|) 或 folded (>) 块标量结尾时，新增顶级托管段或父段子键
// 不得在块标量后补换行而改变其 YAML 解码值（如 "a\nb" 变为 "a\nb\n"），且应幂等并可逐字节删除还原。
func TestEditConfigPreservesEOFBlockScalarValueWithoutTrailingNewline(t *testing.T) {
	cases := []struct {
		name      string
		orig      string
		entries   []managed.Entry
		checkPath []string
		wantVal   string
	}{
		{
			name: "top-level literal block scalar at EOF when creating rules and dns",
			orig: "# leading comment\nmode: rule\nscript: |\n  a\n  b",
			entries: []managed.Entry{
				{Kind: managed.KindRuleDirect, Value: "eof.example.com", Enabled: true},
				{Kind: managed.KindFakeIPFilter, Value: "+.eof.example.com", Enabled: true},
			},
			checkPath: []string{"script"},
			wantVal:   "a\nb",
		},
		{
			name: "top-level folded block scalar at EOF with BOM and document header",
			orig: "\xef\xbb\xbf---\nmode: rule\nnote: >\n  hello\n  world",
			entries: []managed.Entry{
				{Kind: managed.KindRuleDirect, Value: "folded.example.com", Enabled: true},
			},
			checkPath: []string{"note"},
			wantVal:   "hello world",
		},
		{
			name: "dns mapping ends with unterminated literal block scalar",
			orig: "mode: rule\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  note: |\n    line1\n    line2",
			entries: []managed.Entry{
				{Kind: managed.KindFakeIPFilter, Value: "blk.example.com", Enabled: true},
			},
			checkPath: []string{"dns", "note"},
			wantVal:   "line1\nline2",
		},
		{
			name: "tun mapping ends with unterminated literal block scalar",
			orig: "mode: rule\ntun:\n  enable: true\n  note: |\n    t1\n    t2",
			entries: []managed.Entry{
				{Kind: managed.KindRouteExclude, Value: "198.51.100.7/32", Enabled: true},
			},
			checkPath: []string{"tun", "note"},
			wantVal:   "t1\nt2",
		},
	}

	readPath := func(t *testing.T, data []byte, path []string) string {
		t.Helper()
		var doc map[string]any
		if err := yaml.Unmarshal(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}), &doc); err != nil {
			t.Fatalf("yaml.Unmarshal failed: %v\n%s", err, string(data))
		}
		var cur any = doc
		for _, k := range path {
			m, ok := cur.(map[string]any)
			if !ok {
				t.Fatalf("expected mapping at %q, got %T", k, cur)
			}
			cur = m[k]
		}
		s, ok := cur.(string)
		if !ok {
			t.Fatalf("expected string at %v, got %T (%v)", path, cur, cur)
		}
		return s
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if gotOrig := readPath(t, []byte(tc.orig), tc.checkPath); gotOrig != tc.wantVal {
				t.Fatalf("fixture sanity check failed: got %q want %q", gotOrig, tc.wantVal)
			}

			addRes, err := managed.EditConfig([]byte(tc.orig), tc.entries)
			if err != nil {
				t.Fatalf("add failed: %v", err)
			}
			if gotAfter := readPath(t, addRes.NewBytes, tc.checkPath); gotAfter != tc.wantVal {
				t.Fatalf("EOF block scalar value mutated after add: got %q want %q\noutput:\n%q", gotAfter, tc.wantVal, string(addRes.NewBytes))
			}

			idemRes, err := managed.EditConfig(addRes.NewBytes, tc.entries)
			if err != nil {
				t.Fatalf("idempotent edit failed: %v", err)
			}
			if !bytes.Equal(idemRes.NewBytes, addRes.NewBytes) {
				t.Fatalf("second apply not idempotent:\n%q\nvs\n%q", string(idemRes.NewBytes), string(addRes.NewBytes))
			}

			delRes, err := managed.EditConfig(addRes.NewBytes, nil)
			if err != nil {
				t.Fatalf("delete failed: %v", err)
			}
			if string(delRes.NewBytes) != tc.orig {
				t.Fatalf("delete did not restore byte-for-byte:\ngot:  %q\nwant: %q", string(delRes.NewBytes), tc.orig)
			}
		})
	}
}

func TestEditConfigEOFBlockScalarAdditionalVariants(t *testing.T) {
	all := []managed.Entry{
		{Kind: managed.KindRuleDirect, Value: "a.example.com", Enabled: true},
		{Kind: managed.KindFakeIPFilter, Value: "+.a.example.com", Enabled: true},
		{Kind: managed.KindRouteExclude, Value: "198.51.100.7/32", Enabled: true},
	}
	cases := map[string]string{
		"seq-item-block-at-eof":      "mode: rule\nrules:\n  - MATCH,DIRECT\nproxies:\n  - name: a\n    script: |\n      x\n      y",
		"keep-chomp-at-eof":          "mode: rule\nnote: |+\n  x\n  y",
		"strip-chomp-at-eof":         "mode: rule\nnote: |-\n  x",
		"dns-nested-map-block-eof":   "mode: rule\ndns:\n  enable: true\n  nameserver-policy:\n    x: |\n      y",
		"tun-4space-block-eof":       "mode: rule\ntun:\n    enable: true\n    note: |\n        t1",
		"tun-existing-list-then-blk": "mode: rule\ntun:\n  enable: true\n  route-exclude-address:\n    - 192.0.2.0/24\n  note: |\n    t1",
		"comment-before-first-key":   "# head\n# more\nmode: rule\nnote: >\n  a\n  b",
		"crlf-block-eof":             "mode: rule\r\nnote: |\r\n  a\r\n  b",
		"indicator-block-eof":        "mode: rule\nnote: |2\n    a\n   b",
	}
	for name, orig := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := managed.EditConfig([]byte(orig), all)
			if err != nil {
				t.Fatalf("EditConfig failed: %v", err)
			}
			var before, after map[string]any
			if err := yaml.Unmarshal([]byte(orig), &before); err != nil {
				t.Fatalf("orig parse: %v", err)
			}
			if err := yaml.Unmarshal(res.NewBytes, &after); err != nil {
				t.Fatalf("after parse: %v\n%s", err, res.NewBytes)
			}
			for k, v := range before {
				if k == "rules" || k == "dns" || k == "tun" {
					continue
				}
				if !reflect.DeepEqual(v, after[k]) {
					t.Errorf("top-level %q changed: %#v -> %#v", k, v, after[k])
				}
			}
			for _, sec := range []string{"dns", "tun"} {
				bm, _ := before[sec].(map[string]any)
				am, _ := after[sec].(map[string]any)
				for k, v := range bm {
					if k == "fake-ip-filter" || k == "route-exclude-address" {
						continue
					}
					if !reflect.DeepEqual(v, am[k]) {
						t.Errorf("%s.%s changed: %#v -> %#v", sec, k, v, am[k])
					}
				}
			}
			back, err := managed.EditConfig(res.NewBytes, nil)
			if err != nil {
				t.Fatalf("remove: %v", err)
			}
			if !bytes.Equal(back.NewBytes, []byte(orig)) {
				t.Errorf("not byte-restored:\n%q\n%q", orig, back.NewBytes)
			}
		})
	}
}
