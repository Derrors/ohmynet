package proxy_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/proxy"
)

func TestCompileDeterminismManagedRulesProvidersAndWarnings(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	input := proxy.CompileInput{
		Now: now,
		Sources: []proxy.CompileSourceInput{
			{
				ID:          "src_sub1",
				Name:        "sub-alpha",
				Kind:        proxy.SourceKindSubscription,
				Enabled:     true,
				Order:       1,
				NamePrefix:  "[A] ",
				HasSnapshot: true,
				HealthCheck: map[string]any{"enable": true, "url": "http://example.com/generate_204", "interval": 300},
				Override:    map[string]any{"udp": true, "additional-prefix": "[OV] "},
				UserInfo:    &proxy.UserInfo{Upload: 90, Download: 7, Total: 100, Expire: now.Add(48 * time.Hour).Unix()}, // <5% remaining + expiring in 2d
				SnapshotNodes: []proxy.ProxyNode{
					{"name": "HK-01", "type": "ss", "server": "192.0.2.10", "port": 443, "cipher": "aes-256-gcm", "password": "sub-pass-secret"},
					{"name": "JP-01", "type": "trojan", "server": "192.0.2.11", "port": 443, "password": "tj-pass-secret"},
				},
			},
			{
				ID:      "src_http1",
				Name:    "http-legacy",
				Kind:    proxy.SourceKindPassthroughHTTP,
				Enabled: true,
				Order:   2,
				RawOptions: map[string]any{
					"path":     "./providers/legacy.yaml",
					"interval": 3600,
					"health-check": map[string]any{
						"enable":   true,
						"url":      "https://example.com/204",
						"interval": 300,
					},
					"override": map[string]any{
						"additional-prefix": "[L] ",
					},
				},
				ResolvedURL:  "https://sub.example.com/pull?token=SECRET_HTTP_URL",
				ResolvedHdrs: map[string]any{"User-Agent": []string{"clash.meta"}, "Authorization": []string{"Bearer SECRET_HDR"}},
			},
			{
				ID:          "src_nosnap",
				Name:        "sub-empty",
				Kind:        proxy.SourceKindSubscription,
				Enabled:     true,
				Order:       3,
				HasSnapshot: false,
			},
		},
		ManualNodes: []proxy.CompileManualNodeInput{
			{
				ID:      "mn1",
				Name:    "Home-VMess",
				Order:   1,
				Enabled: true,
				Node: proxy.ProxyNode{
					"name":   "Home-VMess",
					"type":   "vmess",
					"server": "198.51.100.5",
					"port":   443,
					"uuid":   "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
				},
			},
		},
		Groups: []proxy.CompileGroupInput{
			{
				ID:      "g1",
				Name:    "PROXY",
				Type:    proxy.GroupTypeSelect,
				Members: []string{"HK-Auto", "Home-VMess", "Deleted-Node", "DIRECT"},
				Use:     []string{"http-legacy"},
				Order:   1,
			},
			{
				ID:      "g2",
				Name:    "HK-Auto",
				Type:    proxy.GroupTypeURLTest,
				Use:     []string{"sub-alpha"},
				Filter:  `(?i)HK`,
				Options: map[string]any{"interval": 300, "tolerance": 50, "custom-extra": "kept"},
				Order:   2,
			},
			{
				ID:     "g3",
				Name:   "Empty-Filter-Group",
				Type:   proxy.GroupTypeFallback,
				Use:    []string{"sub-alpha"},
				Filter: `(?i)Antarctica`,
				Order:  3,
			},
		},
		RuleProviders: []proxy.CompileRuleProviderInput{
			{
				ID:          "rp1",
				Name:        "direct-list",
				Order:       1,
				Definition:  map[string]any{"type": "http", "behavior": "domain", "path": "./ruleset/direct.yaml", "interval": 86400},
				ResolvedURL: "https://rules.example.com/direct.yaml?key=SECRET_RP",
			},
		},
		Rules: []proxy.CompileRuleInput{
			{ID: "r1", Order: 1, Raw: "RULE-SET,direct-list,DIRECT", Enabled: true},
			{ID: "r2", Order: 2, Raw: "DOMAIN-SUFFIX,example.com,PROXY", Enabled: true},
			{ID: "r3", Order: 3, Raw: "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve", Enabled: true},
			{ID: "r4", Order: 4, Raw: "MATCH,PROXY", Enabled: true},
			{ID: "r5", Order: 5, Raw: "DOMAIN,disabled.example.com,PROXY", Enabled: false},
		},
		ManagedDirectRules: []proxy.ManagedDirectRule{
			{Value: "nas.example.com", OwnedBy: "exposure:exp2"},
			{Value: "app.example.com", OwnedBy: "exposure:exp1"},
			{Value: "manual.example.com", OwnedBy: ""},
		},
	}

	out1, err := proxy.Compile(input)
	if err != nil {
		t.Fatalf("Compile #1: %v", err)
	}
	out2, err := proxy.Compile(input)
	if err != nil {
		t.Fatalf("Compile #2: %v", err)
	}

	// 1. 确定性输出：两次编译逐字节完全相同。
	for _, k := range proxy.ManagedTopLevelKeys {
		if out1.Sections[k] != out2.Sections[k] {
			t.Fatalf("non-deterministic section %q:\n--- #1 ---\n%s\n--- #2 ---\n%s", k, out1.Sections[k], out2.Sections[k])
		}
	}
	for fname, pf1 := range out1.ProviderFiles {
		pf2 := out2.ProviderFiles[fname]
		if pf2 == nil || !bytes.Equal(pf1.Content, pf2.Content) {
			t.Fatalf("non-deterministic provider file %q", fname)
		}
	}

	// 2. 托管 rule_direct 排在 rules 最前，按 (owner, value) 排序，与局部托管编辑器逐字节一致。
	rulesLines := strings.Split(out1.Sections["rules"], "\n")
	if len(rulesLines) < 5 {
		t.Fatalf("unexpected rules section:\n%s", out1.Sections["rules"])
	}
	wantTop := []string{
		"rules:",
		"  - DOMAIN,app.example.com,DIRECT # ohmynet:managed owner=exposure:exp1",
		"  - DOMAIN,manual.example.com,DIRECT # ohmynet:managed",
		"  - DOMAIN,nas.example.com,DIRECT # ohmynet:managed owner=exposure:exp2",
	}
	for i, w := range wantTop {
		if rulesLines[i] != w {
			t.Errorf("rules line[%d] = %q, want %q", i, rulesLines[i], w)
		}
	}
	if out1.ExpectedRuleCount != 7 { // 3 managed + 4 enabled user rules
		t.Errorf("ExpectedRuleCount = %d, want 7", out1.ExpectedRuleCount)
	}

	// 3. provider 输出验证：subscription -> type: file + ./ohmynet-providers/<id>.yaml；passthrough_http -> type: http + url/header。
	ppYAML := out1.Sections["proxy-providers"]
	if !strings.Contains(ppYAML, "./ohmynet-providers/src_sub1.yaml") {
		t.Errorf("expected file provider path for src_sub1:\n%s", ppYAML)
	}
	if !strings.Contains(ppYAML, "SECRET_HTTP_URL") || !strings.Contains(ppYAML, "SECRET_HDR") {
		t.Errorf("expected passthrough_http compiled output to restore url and header:\n%s", ppYAML)
	}
	if out1.ProviderNodeCounts["sub-alpha"] != 2 {
		t.Errorf("expected sub-alpha node count 2, got %d", out1.ProviderNodeCounts["sub-alpha"])
	}
	if _, hasLegacyCount := out1.ProviderNodeCounts["http-legacy"]; hasLegacyCount {
		t.Errorf("passthrough_http should not appear in ohmynet file ProviderNodeCounts")
	}

	// 4. 校验 4 类告警均产生：no_snapshot、group_member_skipped、group_filter_empty、low_traffic/expiring_soon。
	warnCodes := map[string]bool{}
	for _, w := range out1.Warnings {
		warnCodes[w.Code] = true
	}
	for _, code := range []string{"source_no_snapshot", "group_member_skipped", "group_filter_empty", "subscription_low_traffic", "subscription_expiring_soon"} {
		if !warnCodes[code] {
			t.Errorf("expected warning code %q, got warnings: %+v", code, out1.Warnings)
		}
	}
}

func TestCompileValidationErrors(t *testing.T) {
	t.Parallel()
	baseValid := func() proxy.CompileInput {
		return proxy.CompileInput{
			Groups: []proxy.CompileGroupInput{
				{ID: "g1", Name: "PROXY", Type: proxy.GroupTypeSelect, Members: []string{"DIRECT"}, Order: 1},
			},
			Rules: []proxy.CompileRuleInput{
				{ID: "r1", Order: 1, Raw: "MATCH,PROXY", Enabled: true},
			},
		}
	}

	t.Run("cycle_in_groups", func(t *testing.T) {
		in := baseValid()
		in.Groups = []proxy.CompileGroupInput{
			{ID: "g1", Name: "A", Type: proxy.GroupTypeSelect, Members: []string{"B"}, Order: 1},
			{ID: "g2", Name: "B", Type: proxy.GroupTypeSelect, Members: []string{"A"}, Order: 2},
		}
		if _, err := proxy.Compile(in); !errors.Is(err, proxy.ErrCompileFailed) || !strings.Contains(err.Error(), "cycle") {
			t.Fatalf("expected cycle compile error, got: %v", err)
		}
	})

	t.Run("namespace_collision_group_node_source", func(t *testing.T) {
		in := baseValid()
		in.Sources = []proxy.CompileSourceInput{
			{ID: "s1", Name: "PROXY", Kind: proxy.SourceKindSubscription, Enabled: true},
		}
		if _, err := proxy.Compile(in); !errors.Is(err, proxy.ErrCompileFailed) || !strings.Contains(err.Error(), "duplicate name") {
			t.Fatalf("expected duplicate name error, got: %v", err)
		}
	})

	t.Run("rule_unknown_policy", func(t *testing.T) {
		in := baseValid()
		in.Rules = []proxy.CompileRuleInput{
			{ID: "r1", Order: 1, Raw: "DOMAIN,example.com,NoSuchGroup", Enabled: true},
		}
		if _, err := proxy.Compile(in); !errors.Is(err, proxy.ErrCompileFailed) || !strings.Contains(err.Error(), "unknown policy") {
			t.Fatalf("expected unknown policy error, got: %v", err)
		}
	})

	t.Run("rule_syntax_error", func(t *testing.T) {
		in := baseValid()
		in.Rules = []proxy.CompileRuleInput{
			{ID: "r1", Order: 1, Raw: "IP-CIDR,not-a-cidr,PROXY", Enabled: true},
		}
		if _, err := proxy.Compile(in); !errors.Is(err, proxy.ErrCompileFailed) {
			t.Fatalf("expected rule syntax error, got: %v", err)
		}
	})

	t.Run("empty_group_no_members_no_use", func(t *testing.T) {
		in := baseValid()
		in.Groups = append(in.Groups, proxy.CompileGroupInput{
			ID: "g2", Name: "EmptyGroup", Type: proxy.GroupTypeSelect, Order: 2,
		})
		if _, err := proxy.Compile(in); !errors.Is(err, proxy.ErrCompileFailed) || !strings.Contains(err.Error(), "no members and no use") {
			t.Fatalf("expected empty group error, got: %v", err)
		}
	})

	t.Run("override_forbidden_fields", func(t *testing.T) {
		for _, badKey := range []string{"dialer-proxy", "interface-name", "routing-mark", "unknown-key"} {
			in := baseValid()
			in.Sources = []proxy.CompileSourceInput{
				{
					ID:       "s1",
					Name:     "sub1",
					Kind:     proxy.SourceKindSubscription,
					Enabled:  true,
					Override: map[string]any{badKey: "bad"},
				},
			}
			if _, err := proxy.Compile(in); !errors.Is(err, proxy.ErrCompileFailed) {
				t.Errorf("expected compile failure for override key %q, got %v", badKey, err)
			}
		}
	})

	t.Run("raw_options_forbidden_sensitive_keys", func(t *testing.T) {
		for _, bad := range []map[string]any{
			{"url": "https://sub.example.com/x"},
			{"header": map[string]any{"Authorization": []string{"Bearer abc"}}},
			{"nested": map[string]any{"password": "p"}},
			{"health-check": map[string]any{"url": "https://user:pass@example.com/204"}},
			{"health-check": map[string]any{"url": "https://example.com/204?token=abc"}},
		} {
			if err := proxy.ValidateRawOptionsNoSecrets(bad); !errors.Is(err, proxy.ErrForbiddenField) {
				t.Errorf("expected ErrForbiddenField for raw_options %#v, got %v", bad, err)
			}
		}
		// 干净的 health-check.url 允许保留在 passthrough_http.raw_options 中。
		good := map[string]any{
			"interval":     3600,
			"path":         "./providers/p1.yaml",
			"health-check": map[string]any{"enable": true, "url": "https://example.com/generate_204", "interval": 300},
		}
		if err := proxy.ValidateRawOptionsNoSecrets(good); err != nil {
			t.Fatalf("expected clean passthrough raw_options allowed, got %v", err)
		}
	})

	t.Run("group_forbidden_interface_name_or_routing_mark", func(t *testing.T) {
		for _, fk := range []string{"interface-name", "routing-mark"} {
			in := baseValid()
			in.Groups[0].Options = map[string]any{fk: "eth0"}
			if _, err := proxy.Compile(in); !errors.Is(err, proxy.ErrCompileFailed) {
				t.Errorf("expected compile failure for group option %q, got %v", fk, err)
			}
		}
	})
}

func TestRedactedYAMLAndUnifiedDiffSentinels(t *testing.T) {
	t.Parallel()
	const (
		ctrlSecret   = "CTRL_SECRET_SENTINEL_111"
		nodePass1    = "NODE_PASS_OLD_222"
		nodePass2    = "NODE_PASS_NEW_333"
		nodeUUID     = "99999999-8888-7777-6666-555555555555"
		subURL       = "https://user:pass@sub.example.com/download?token=SUB_URL_SECRET_444"
		hdrVal       = "Bearer SUB_HEADER_SECRET_555"
		inlineQuery  = "INLINE_QUERY_SECRET_666"
		wgPrivateKey = "WG_PRIVATE_KEY_SENTINEL_777"
	)

	beforeYAML := `
mixed-port: 7890
secret: "` + ctrlSecret + `"
proxies:
  - name: "N1"
    type: ss
    server: 192.0.2.1
    port: 443
    cipher: aes-256-gcm
    password: "` + nodePass1 + `"
    uuid: "` + nodeUUID + `"
    private-key: "` + wgPrivateKey + `"
    note: "see https://alice:pw@docs.example.com/help?k=` + inlineQuery + `"
proxy-providers:
  sub1:
    type: http
    url: "` + subURL + `"
    header:
      Authorization:
        - "` + hdrVal + `"
`
	afterYAML := strings.ReplaceAll(beforeYAML, nodePass1, nodePass2)

	redactKey := []byte("0123456789abcdef0123456789abcdef")
	beforeRedacted, err := proxy.RedactYAMLForPreviewWithKey(redactKey, []byte(beforeYAML))
	if err != nil {
		t.Fatalf("RedactYAMLForPreviewWithKey(before): %v", err)
	}
	afterRedacted, err := proxy.RedactYAMLForPreviewWithKey(redactKey, []byte(afterYAML))
	if err != nil {
		t.Fatalf("RedactYAMLForPreviewWithKey(after): %v", err)
	}
	diff := snapshot.UnifiedDiff("before.yaml", beforeRedacted, "after.yaml", afterRedacted)

	// 1. 所有哨兵明文绝不能出现在脱敏 diff 中。
	for _, sentinel := range []string{
		ctrlSecret, nodePass1, nodePass2, nodeUUID, subURL, hdrVal, inlineQuery, wgPrivateKey,
		"SUB_URL_SECRET_444", "alice:pw",
	} {
		if strings.Contains(diff, sentinel) {
			t.Errorf("sentinel %q leaked in redacted diff:\n%s", sentinel, diff)
		}
	}

	// 2. 密码变动应体现为两个不同的 «redacted:<hash8>» 行。
	oldTok := proxy.RedactTokenWithKey(redactKey, nodePass1)
	newTok := proxy.RedactTokenWithKey(redactKey, nodePass2)
	if oldTok == newTok {
		t.Fatalf("expected different redaction hashes for different secrets")
	}
	if !strings.Contains(diff, oldTok) || !strings.Contains(diff, newTok) {
		t.Fatalf("expected diff to show both old (%s) and new (%s) redacted hashes:\n%s", oldTok, newTok, diff)
	}
}
