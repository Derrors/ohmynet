package proxy_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/proxy"
)

// TestM4cR4RuleDefaultInsertionOrder 覆盖 M4c R4 #1–#2、#6：
//   - 有 MATCH 时默认插到第一条 MATCH 之前，后面的规则顺序依次后移；
//   - 没有 MATCH 时追加到末尾；
//   - 显式指定 order 时按用户指定值保存，不改变既有规则顺序。
func TestM4cR4RuleDefaultInsertionOrder(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("insert_before_first_match_and_shift_following", func(t *testing.T) {
		raw := `mixed-port: 7890
proxies:
  - {name: SS-A, type: ss, server: 198.51.100.10, port: 8388, cipher: aes-128-gcm, password: pw}
proxy-groups:
  - name: Proxy
    type: select
    proxies: [SS-A, DIRECT]
rules:
  - DOMAIN-SUFFIX,first.example.com,DIRECT
  - MATCH,Proxy
  - DOMAIN-SUFFIX,trailing.example.com,DIRECT
`
		h := newTestProxyHarness(t, raw)
		imp, err := h.svc.ImportInstanceConfig(ctx, "admin", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
		if err != nil || !imp.RoundTripOK {
			t.Fatalf("import: %v", err)
		}

		// 不指定 order 新建规则 1：应插在第一条 MATCH 之前，MATCH 与 trailing 依次后移
		r1, err := h.svc.CreateRule(ctx, "admin", "192.0.2.1", h.instanceID, proxy.RuleInput{
			Raw: "DOMAIN-SUFFIX,inserted-1.example.com,Proxy",
		})
		if err != nil {
			t.Fatalf("CreateRule 1: %v", err)
		}
		if r1.Order != 2 {
			t.Fatalf("expected inserted rule 1 order=2, got %d", r1.Order)
		}

		// 再次不指定 order 新建规则 2：仍插在第一条 MATCH 之前（inserted-1 之后、MATCH 之前）
		r2, err := h.svc.CreateRule(ctx, "admin", "192.0.2.1", h.instanceID, proxy.RuleInput{
			Raw: "DOMAIN-SUFFIX,inserted-2.example.com,DIRECT",
		})
		if err != nil {
			t.Fatalf("CreateRule 2: %v", err)
		}
		if r2.Order != 3 {
			t.Fatalf("expected inserted rule 2 order=3, got %d", r2.Order)
		}

		rules, err := h.svc.ListRules(ctx, h.instanceID)
		if err != nil {
			t.Fatalf("ListRules: %v", err)
		}
		gotRaws := make([]string, 0, len(rules))
		gotOrders := make([]int, 0, len(rules))
		for _, r := range rules {
			gotRaws = append(gotRaws, r.Raw)
			gotOrders = append(gotOrders, r.Order)
		}
		wantRaws := []string{
			"DOMAIN-SUFFIX,first.example.com,DIRECT",
			"DOMAIN-SUFFIX,inserted-1.example.com,Proxy",
			"DOMAIN-SUFFIX,inserted-2.example.com,DIRECT",
			"MATCH,Proxy",
			"DOMAIN-SUFFIX,trailing.example.com,DIRECT",
		}
		if !slices.Equal(gotRaws, wantRaws) {
			t.Fatalf("unexpected rule order:\ngot:  %v (orders=%v)\nwant: %v", gotRaws, gotOrders, wantRaws)
		}
		wantOrders := []int{1, 2, 3, 4, 5}
		if !slices.Equal(gotOrders, wantOrders) {
			t.Fatalf("expected shifted orders %v, got %v", wantOrders, gotOrders)
		}
	})

	t.Run("append_to_end_when_no_match_and_respect_explicit_order", func(t *testing.T) {
		raw := `mixed-port: 7890
proxies:
  - {name: SS-A, type: ss, server: 198.51.100.10, port: 8388, cipher: aes-128-gcm, password: pw}
proxy-groups:
  - name: Proxy
    type: select
    proxies: [SS-A, DIRECT]
rules:
  - DOMAIN-SUFFIX,one.example.com,DIRECT
  - DOMAIN-SUFFIX,two.example.com,Proxy
`
		h := newTestProxyHarness(t, raw)
		imp, err := h.svc.ImportInstanceConfig(ctx, "admin", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
		if err != nil || !imp.RoundTripOK {
			t.Fatalf("import: %v", err)
		}

		// 没有 MATCH 时默认追加到末尾
		rAppended, err := h.svc.CreateRule(ctx, "admin", "192.0.2.1", h.instanceID, proxy.RuleInput{
			Raw: "DOMAIN-SUFFIX,three.example.com,DIRECT",
		})
		if err != nil {
			t.Fatalf("CreateRule append: %v", err)
		}
		if rAppended.Order != 3 {
			t.Fatalf("expected appended order=3, got %d", rAppended.Order)
		}

		// 显式指定 order（即便随后插入了 MATCH），按用户显式指定的 order 保存且不移动既有规则
		if _, err := h.svc.CreateRule(ctx, "admin", "192.0.2.1", h.instanceID, proxy.RuleInput{
			Raw: "MATCH,Proxy",
		}); err != nil {
			t.Fatalf("CreateRule MATCH: %v", err)
		}

		explicitOrd := 99
		rExplicit, err := h.svc.CreateRule(ctx, "admin", "192.0.2.1", h.instanceID, proxy.RuleInput{
			Raw:   "DOMAIN-SUFFIX,explicit-after-match.example.com,DIRECT",
			Order: &explicitOrd,
		})
		if err != nil {
			t.Fatalf("CreateRule explicit order: %v", err)
		}
		if rExplicit.Order != 99 {
			t.Fatalf("expected explicit order=99, got %d", rExplicit.Order)
		}

		rules, err := h.svc.ListRules(ctx, h.instanceID)
		if err != nil {
			t.Fatalf("ListRules: %v", err)
		}
		if len(rules) != 5 {
			t.Fatalf("expected 5 rules, got %d", len(rules))
		}
		if rules[3].Raw != "MATCH,Proxy" || rules[3].Order != 4 {
			t.Fatalf("explicit order unexpectedly shifted MATCH rule: %+v", rules[3])
		}
		if rules[4].Raw != "DOMAIN-SUFFIX,explicit-after-match.example.com,DIRECT" || rules[4].Order != 99 {
			t.Fatalf("unexpected explicit rule placement: %+v", rules[4])
		}
	})
}

// TestM4cR4UnreachableAfterMatchWarningsAndImportNoop 覆盖 M4c R4 #3–#4、#6：
//   - 导入含 MATCH 之后规则的现有配置时保留原样；
//   - 首次 NAS 预览仍为 noop=true 且 redacted_config_diff == ""，同时输出 rule_unreachable_after_match 告警；
//   - Apply 后设备订阅预览同样输出 rule_unreachable_after_match 告警，不自动删除这些规则；
//   - 托管 rule_direct 仍在最前面不受影响。
func TestM4cR4UnreachableAfterMatchWarningsAndImportNoop(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	raw := `mixed-port: 7890
proxies:
  - name: SS-A
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-128-gcm
    password: pw-a
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - SS-A
      - DIRECT
rules:
  - DOMAIN-SUFFIX,before.example.com,DIRECT
  - MATCH,Proxy
  - DOMAIN-SUFFIX,after-1.example.com,DIRECT
  - DOMAIN-SUFFIX,after-2.example.com,Proxy
`
	h := newTestProxyHarness(t, raw)
	imp, err := h.svc.ImportInstanceConfig(ctx, "admin", "192.0.2.1", h.instanceID, proxy.ImportOptions{})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if !imp.RoundTripOK {
		t.Fatalf("expected round_trip_ok=true, got %+v", imp.Report.RoundTrip)
	}
	if _, err := h.svc.SwitchProxyMode(ctx, "admin", "192.0.2.1", h.instanceID, proxy.ProxyModeFull); err != nil {
		t.Fatalf("switch full: %v", err)
	}

	// 1. 导入后首次 NAS 预览必须保持 noop=true 且 diff 为空，同时带 rule_unreachable_after_match 告警。
	prev, err := h.svc.PreviewApply(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("PreviewApply: %v", err)
	}
	if !prev.Noop || prev.RedactedConfigDiff != "" {
		t.Fatalf("R4: import with rules after MATCH must stay noop=true with empty diff, got noop=%v diff:\n%s", prev.Noop, prev.RedactedConfigDiff)
	}
	assertUnreachableWarning(t, "NAS PreviewApply", prev.Warnings, []string{
		"DOMAIN-SUFFIX,after-1.example.com,DIRECT",
		"DOMAIN-SUFFIX,after-2.example.com,Proxy",
	})

	// 2. 执行 noop Apply 落库 deployed artifact，然后校验设备订阅预览同样携带该告警且保留规则不删除。
	if _, err := h.svc.ApplyPlan(ctx, "admin", "192.0.2.1", h.instanceID, prev.PlanID); err != nil {
		t.Fatalf("ApplyPlan noop: %v", err)
	}
	sub, err := h.svc.CreateDeviceSubscription(ctx, "admin", "192.0.2.1", h.instanceID, proxy.DeviceSubscriptionInput{
		Name:   "r4-device",
		Format: proxy.DeviceSubFormatProfile,
	})
	if err != nil {
		t.Fatalf("CreateDeviceSubscription: %v", err)
	}
	subPrev, err := h.svc.PreviewDeviceSubscription(ctx, sub.ID, nil)
	if err != nil {
		t.Fatalf("PreviewDeviceSubscription: %v", err)
	}
	assertUnreachableWarning(t, "DeviceSubscription preview", subPrev.Warnings, []string{
		"DOMAIN-SUFFIX,after-1.example.com,DIRECT",
		"DOMAIN-SUFFIX,after-2.example.com,Proxy",
	})
	if !strings.Contains(subPrev.RedactedYAML, "DOMAIN-SUFFIX,after-1.example.com,DIRECT") ||
		!strings.Contains(subPrev.RedactedYAML, "DOMAIN-SUFFIX,after-2.example.com,Proxy") {
		t.Fatalf("R4: device subscription preview must preserve rules after MATCH (not auto-delete), got:\n%s", subPrev.RedactedYAML)
	}
}

func assertUnreachableWarning(t *testing.T, label string, warnings []proxy.CompileWarning, wantRules []string) {
	t.Helper()
	var found *proxy.CompileWarning
	for i := range warnings {
		if warnings[i].Code == "rule_unreachable_after_match" {
			found = &warnings[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("%s: expected rule_unreachable_after_match warning, got warnings=%+v", label, warnings)
	}
	for _, r := range wantRules {
		if !strings.Contains(found.Message, r) {
			t.Errorf("%s: warning message %q missing unreachable rule %q", label, found.Message, r)
		}
	}
	rawRules, ok := found.Detail["rules"]
	if !ok {
		t.Fatalf("%s: warning detail missing 'rules' field: %+v", label, found.Detail)
	}
	switch list := rawRules.(type) {
	case []string:
		if !slices.Equal(list, wantRules) {
			t.Errorf("%s: warning detail rules=%v, want %v", label, list, wantRules)
		}
	default:
		t.Errorf("%s: unexpected warning detail rules type %T (%v)", label, rawRules, rawRules)
	}
}
