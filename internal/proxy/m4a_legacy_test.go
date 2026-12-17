package proxy_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/proxy"
)

// TestM4aLegacyImportFirstPreviewNoopAndEmptySections 验证 M4b §4 #1（review-1 建议 1）：
//  1. M4a 参考结构 fixture 导入并切入 full 模式后，立即执行 PreviewApply：Plan 为 noop，redacted_config_diff 为空，groups_changed 为空；
//  2. 包含空接管键（proxies: []、rule-providers: {}）与自定义键序的配置导入后，首次预览同样为 noop；
//  3. 后续修改某对象新增字段时，原有字段保持导入时的键序，新增字段按固定顺序排在后面；
//  4. 预览摘要的 groups_changed 仅按语义比较，键序/引号差异不会误报。
func TestM4aLegacyImportFirstPreviewNoopAndEmptySections(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("reference_structure_fixture_preview_is_noop", func(t *testing.T) {
		h := newTestProxyHarness(t, buildReferenceStructureFixture())
		imp, err := h.svc.ImportInstanceConfig(ctx, "admin", "127.0.0.1", h.instanceID, proxy.ImportOptions{})
		if err != nil {
			t.Fatalf("ImportInstanceConfig: %v", err)
		}
		if !imp.RoundTripOK {
			t.Fatalf("expected round_trip_ok=true, got report=%+v", imp.Report)
		}
		if _, err := h.svc.SwitchProxyMode(ctx, "admin", "127.0.0.1", h.instanceID, proxy.ProxyModeFull); err != nil {
			t.Fatalf("SwitchProxyMode(full): %v", err)
		}
		prev, err := h.svc.PreviewApply(ctx, h.instanceID)
		if err != nil {
			t.Fatalf("PreviewApply: %v", err)
		}
		if !prev.Noop {
			t.Fatalf("expected first PreviewApply after reference fixture import to be noop=true, got noop=false; diff:\n%s\nsummary=%+v", prev.RedactedConfigDiff, prev.Summary)
		}
		if prev.RedactedConfigDiff != "" {
			t.Fatalf("expected empty redacted_config_diff, got:\n%s", prev.RedactedConfigDiff)
		}
		if len(prev.Summary.GroupsChanged) != 0 {
			t.Fatalf("expected zero groups_changed on noop import, got %v", prev.Summary.GroupsChanged)
		}
	})

	t.Run("empty_managed_keys_and_custom_key_order_preserved", func(t *testing.T) {
		rawCfg := `mixed-port: 7890
proxies: []
proxy-providers:
  Provider-A:
    override:
      udp: true
      skip-cert-verify: false
    health-check:
      url: https://example.com/generate_204
      enable: true
      interval: 600
    path: ./providers/a.yaml
    url: https://sub.example.com/a?token=SECRET_A
    type: http
proxy-groups:
  - interval: 300
    url: https://example.com/generate_204
    type: url-test
    name: Auto-A
    use:
      - Provider-A
  - proxies:
      - Auto-A
      - DIRECT
    type: select
    name: Proxy
rule-providers: {}
rules:
  - MATCH,Proxy
`
		h := newTestProxyHarness(t, rawCfg)
		imp, err := h.svc.ImportInstanceConfig(ctx, "admin", "127.0.0.1", h.instanceID, proxy.ImportOptions{})
		if err != nil {
			t.Fatalf("ImportInstanceConfig: %v", err)
		}
		if !imp.RoundTripOK {
			t.Fatalf("expected round_trip_ok=true, got %+v", imp.Report)
		}
		if _, err := h.svc.SwitchProxyMode(ctx, "admin", "127.0.0.1", h.instanceID, proxy.ProxyModeFull); err != nil {
			t.Fatalf("SwitchProxyMode(full): %v", err)
		}

		// 1. 立即预览必须为 noop，且空键 proxies: [] / rule-providers: {} 与自定义键序完全保留
		prev, err := h.svc.PreviewApply(ctx, h.instanceID)
		if err != nil {
			t.Fatalf("PreviewApply: %v", err)
		}
		if !prev.Noop || prev.RedactedConfigDiff != "" {
			t.Fatalf("expected noop=true and empty diff, got noop=%v diff:\n%s", prev.Noop, prev.RedactedConfigDiff)
		}

		// 2. 给 Auto-A 新增一个 tolerance=50 字段 -> 原有键序 (interval, url, type, name, use) 保持不变，新增字段 tolerance 排在后面，
		// 且未改动的 Proxy 组不会出现在 groups_changed 中
		groups, err := h.svc.ListGroups(ctx, h.instanceID)
		if err != nil {
			t.Fatalf("ListGroups: %v", err)
		}
		var autoGroup proxy.GroupDTO
		for _, g := range groups {
			if g.Name == "Auto-A" {
				autoGroup = g
			}
		}
		opts := map[string]any{}
		for k, v := range autoGroup.Options {
			opts[k] = v
		}
		opts["tolerance"] = 50
		ord := autoGroup.Order
		if _, err := h.svc.UpdateGroup(ctx, "admin", "127.0.0.1", autoGroup.ID, proxy.GroupInput{
			Name:          autoGroup.Name,
			Type:          autoGroup.Type,
			Members:       autoGroup.Members,
			Use:           autoGroup.Use,
			Filter:        autoGroup.Filter,
			ExcludeFilter: autoGroup.ExcludeFilter,
			Options:       opts,
			Order:         &ord,
		}); err != nil {
			t.Fatalf("UpdateGroup: %v", err)
		}

		prev2, err := h.svc.PreviewApply(ctx, h.instanceID)
		if err != nil {
			t.Fatalf("PreviewApply after edit: %v", err)
		}
		if prev2.Noop {
			t.Fatalf("expected noop=false after adding tolerance to Auto-A")
		}
		if len(prev2.Summary.GroupsChanged) != 1 || prev2.Summary.GroupsChanged[0] != "Auto-A" {
			t.Fatalf("expected only Auto-A in groups_changed, got %v", prev2.Summary.GroupsChanged)
		}
		// 确认空键 proxies: [] 与 rule-providers: {} 未被删除
		if strings.Contains(prev2.RedactedConfigDiff, "-proxies: []") || strings.Contains(prev2.RedactedConfigDiff, "-rule-providers: {}") {
			t.Fatalf("empty managed keys should be preserved, diff:\n%s", prev2.RedactedConfigDiff)
		}
		// 确认新增 tolerance 出现在 use 之后（保留原始 interval -> url -> type -> name -> use 键序）
		if !strings.Contains(prev2.RedactedConfigDiff, "+    tolerance: 50") {
			t.Fatalf("expected +tolerance: 50 appended at end of Auto-A, diff:\n%s", prev2.RedactedConfigDiff)
		}
	})
}

// TestM4aLegacyHealthCheckURLRedactionRules 验证 M4b §4 #2（review-1 建议 2）：
//   - 无 userinfo 且无 query 的 proxy-providers.*.health-check.url 与 proxy-groups[].url 照常明文显示；
//   - 带 userinfo 或 query 的 health-check.url / 组 url 仍必须脱敏；
//   - proxy-providers.*.url、rule-providers.*.url 与 dns.nameserver DoH 路径 URL 仍必须脱敏。
func TestM4aLegacyHealthCheckURLRedactionRules(t *testing.T) {
	raw := `dns:
  enable: true
  nameserver:
    - https://doh.example.com/secret-doh-path-999
proxy-providers:
  Sub-A:
    type: http
    url: https://sub.example.com/profile?token=SUB_SECRET_TOKEN_111
    health-check:
      enable: true
      url: https://example.com/generate_204
      interval: 300
  Sub-B:
    type: http
    url: https://sub.example.com/b?token=SUB_SECRET_TOKEN_222
    health-check:
      enable: true
      url: https://user:HC_PASS_333@example.com/check
      interval: 300
  Sub-C:
    type: http
    url: https://sub.example.com/c
    health_check:
      enable: true
      url: https://example.com/check?key=HC_QUERY_444
proxy-groups:
  - name: Auto-Public
    type: url-test
    url: https://example.com/group_204
    interval: 300
    use: [Sub-A]
  - name: Auto-Query
    type: url-test
    url: https://example.com/group_204?secret=GRP_QUERY_555
    interval: 300
    use: [Sub-A]
rule-providers:
  RP-A:
    type: http
    url: https://rules.example.com/private/ruleset.yaml
`
	redactKey := []byte("0123456789abcdef0123456789abcdef")
	redacted, err := proxy.RedactYAMLForPreviewWithKey(redactKey, []byte(raw))
	if err != nil {
		t.Fatalf("RedactYAMLForPreviewWithKey: %v", err)
	}

	// 1. 公开无凭据探测 URL 应明文保留
	for _, wantVisible := range []string{
		"https://example.com/generate_204",
		"https://example.com/group_204",
	} {
		if !strings.Contains(redacted, wantVisible) {
			t.Errorf("expected public health-check/group URL %q preserved in redacted YAML:\n%s", wantVisible, redacted)
		}
	}

	// 2. 所有含凭据/query 的探测 URL、上游订阅 URL、rule-provider URL 与 DoH 路径必须继续脱敏
	for _, forbidden := range []string{
		"secret-doh-path-999",
		"SUB_SECRET_TOKEN_111",
		"SUB_SECRET_TOKEN_222",
		"HC_PASS_333",
		"HC_QUERY_444",
		"GRP_QUERY_555",
		"private/ruleset.yaml",
	} {
		if strings.Contains(redacted, forbidden) {
			t.Errorf("secret/credential %q leaked in redacted YAML:\n%s", forbidden, redacted)
		}
	}
}
