package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// DeviceSubFormatProfile 生成完整客户端配置（模板 + 接管键 + 托管 rule_direct，§3.1）。
	DeviceSubFormatProfile = "mihomo_profile"
	// DeviceSubFormatProvider 仅输出 proxies 列表供客户端作为 proxy-provider 使用（§3.1 / A3 #3）。
	DeviceSubFormatProvider = "mihomo_provider"

	// DefaultDeviceSubUpdateIntervalHours 为设备订阅默认更新周期（24 小时，§3.1）。
	DefaultDeviceSubUpdateIntervalHours = 24
	// MinDeviceSubUpdateIntervalHours / MaxDeviceSubUpdateIntervalHours 更新周期上下界。
	MinDeviceSubUpdateIntervalHours = 1
	MaxDeviceSubUpdateIntervalHours = 720
)

// DefaultDeviceSubTemplate 为按设备订阅的内置默认客户端模板（§3.2）。
// 仅包含客户端侧顶层键（绝不含 NAS 的 external-controller/secret/tun 等本机配置）。
const DefaultDeviceSubTemplate = `mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: true
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - https://1.1.1.1/dns-query
    - https://dns.quad9.net/dns-query
`

// ForbiddenDeviceTemplateKeys 列出设备订阅自定义模板中一律禁止出现的顶层键及其前缀（§3.2，供文档与 UI 展示）。
var ForbiddenDeviceTemplateKeys = []string{
	"proxies",
	"proxy-providers",
	"proxy-groups",
	"rule-providers",
	"rules",
	"external-controller",
	"external-controller-tls",
	"external-controller-unix",
	"external-controller-pipe",
	"external-controller-*",
	"external-ui",
	"external-ui-*",
	"secret",
	"interface-name",
	"routing-mark",
}

// IsForbiddenDeviceTemplateKey 判断经 NormalizeMihomoKey 规范化后的模板顶层键是否被 §3.2 禁止。
func IsForbiddenDeviceTemplateKey(key string) bool {
	norm := NormalizeMihomoKey(key)
	switch norm {
	case "proxies", "proxy-providers", "proxy-groups", "rule-providers", "rules",
		"external-controller", "external-controller-tls", "external-controller-unix", "external-controller-pipe",
		"external-ui", "secret", "interface-name", "routing-mark":
		return true
	}
	if strings.HasPrefix(norm, "external-controller-") || strings.HasPrefix(norm, "external-ui-") {
		return true
	}
	return false
}

// ValidateDeviceSubTemplate 校验按设备订阅自定义模板（§3.2）：
//   - 允许为空（回退 DefaultDeviceSubTemplate）；
//   - 非空时必须为合法 YAML 顶层映射；
//   - 禁止任何 YAML 锚点（&anchor）或别名（*alias）；
//   - 键名经 NormalizeMihomoKey 规范化后禁止 5 个接管键、external-controller*、external-ui*、secret、interface-name、routing-mark；
//   - 禁止重复的规范化顶层键。
func ValidateDeviceSubTemplate(raw string) (*yaml.Node, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(trimmed), &doc); err != nil {
		return nil, fmt.Errorf("%w: invalid YAML template: %v", ErrInvalidInput, err)
	}
	root := unwrapYAMLDocument(&doc)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%w: template must be a YAML mapping at top level", ErrInvalidInput)
	}
	if err := rejectAnchorsAndAliases(root); err != nil {
		return nil, err
	}

	seen := make(map[string]string, len(root.Content)/2)
	for i := 0; i+1 < len(root.Content); i += 2 {
		kNode := root.Content[i]
		if kNode.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("%w: template top-level keys must be strings", ErrInvalidInput)
		}
		norm := NormalizeMihomoKey(kNode.Value)
		if norm == "" {
			return nil, fmt.Errorf("%w: template contains empty top-level key", ErrInvalidInput)
		}
		if IsForbiddenDeviceTemplateKey(norm) {
			return nil, fmt.Errorf("%w: template key %q is forbidden", ErrForbiddenField, kNode.Value)
		}
		if prev, dup := seen[norm]; dup {
			return nil, fmt.Errorf("%w: duplicate template key %q (conflicts with %q)", ErrInvalidInput, kNode.Value, prev)
		}
		seen[norm] = kNode.Value
	}
	return cloneYAMLNodeNoComments(root), nil
}

func rejectAnchorsAndAliases(n *yaml.Node) error {
	if n == nil {
		return nil
	}
	if n.Anchor != "" {
		return fmt.Errorf("%w: YAML anchor &%s is forbidden in device template", ErrForbiddenField, n.Anchor)
	}
	if n.Kind == yaml.AliasNode {
		return fmt.Errorf("%w: YAML alias *%s is forbidden in device template", ErrForbiddenField, n.Value)
	}
	for _, ch := range n.Content {
		if err := rejectAnchorsAndAliases(ch); err != nil {
			return err
		}
	}
	return nil
}

// DeviceSubCompileInput 为按设备订阅纯编译器的输入（只依赖加密解密后的 DeployedArtifact，绝不查业务表，A3）。
type DeviceSubCompileInput struct {
	Artifact                 *DeployedArtifact
	Format                   string   // mihomo_profile | mihomo_provider
	Template                 string   // 可空（空时使用 DefaultDeviceSubTemplate）
	IncludeUpstreamURLs      bool     // D5：默认 false
	IncludeGroups            []string // 可空（空=全部）
	ExcludeRulesWithPolicies []string // A3 #1：区分大小写，仅作用于用户规则，不影响托管 rule_direct
}

// DeviceSubCompileOutput 为按设备订阅编译结果。
type DeviceSubCompileOutput struct {
	YAML              []byte
	Warnings          []CompileWarning
	InlineProxyCount  int
	KeptProviderCount int
	GroupCount        int
	RuleCount         int
	UserInfoHeader    string
	HasUserInfoHeader bool
}

// CompileDeviceSubscription 根据已部署记录生成按设备下发的 mihomo 配置或 provider 节点列表（D4/D5/§3.2/§3.3/A3）。
// 纯函数：相同输入保证逐字节相同输出，并在返回前重新解析最终 YAML 确认合法性。
func CompileDeviceSubscription(in DeviceSubCompileInput) (*DeviceSubCompileOutput, error) {
	if in.Artifact == nil {
		return nil, ErrDeployedArtifactMissing
	}
	format := strings.ToLower(strings.TrimSpace(in.Format))
	if format == "" {
		format = DeviceSubFormatProfile
	}
	if format != DeviceSubFormatProfile && format != DeviceSubFormatProvider {
		return nil, fmt.Errorf("%w: invalid format %q (expected %s or %s)", ErrInvalidInput, format, DeviceSubFormatProfile, DeviceSubFormatProvider)
	}

	var templateRoot *yaml.Node
	if format == DeviceSubFormatProfile {
		rawTpl := in.Template
		if strings.TrimSpace(rawTpl) == "" {
			rawTpl = DefaultDeviceSubTemplate
		}
		var err error
		templateRoot, err = ValidateDeviceSubTemplate(rawTpl)
		if err != nil {
			return nil, err
		}
	}

	var warnings []CompileWarning

	// 1. 解析已部署记录中的 5 个接管键（不含任何 NAS 非接管键，D4）。
	manualProxies, err := parseSectionProxies(in.Artifact.Sections["proxies"])
	if err != nil {
		return nil, fmt.Errorf("parse deployed proxies: %w", err)
	}
	deployedProxyProviders, err := parseSectionNamedMaps(in.Artifact.Sections["proxy-providers"], "proxy-providers")
	if err != nil {
		return nil, fmt.Errorf("parse deployed proxy-providers: %w", err)
	}
	deployedGroups, err := parseSectionGroupMaps(in.Artifact.Sections["proxy-groups"])
	if err != nil {
		return nil, fmt.Errorf("parse deployed proxy-groups: %w", err)
	}
	deployedRuleProviders, err := parseSectionNamedMaps(in.Artifact.Sections["rule-providers"], "rule-providers")
	if err != nil {
		return nil, fmt.Errorf("parse deployed rule-providers: %w", err)
	}
	deployedUserRules, err := parseSectionStringSeq(in.Artifact.Sections["rules"], "rules")
	if err != nil {
		return nil, fmt.Errorf("parse deployed rules: %w", err)
	}

	// 2. 内联手动节点 + ohmynet 托管 file provider 节点，并按 D5 分类处理 proxy-providers。
	inlinedProxies := make([]ProxyNode, 0, len(manualProxies))
	inlinedNameSet := make(map[string]bool)
	inlinedNodeTypeByName := make(map[string]string)

	appendInlinedNode := func(node ProxyNode, disambiguateTag string) string {
		clean := stripNASOnlyNodeFields(node)
		name := clean.Name()
		if name == "" {
			return ""
		}
		if inlinedNameSet[name] {
			candidate := name
			if disambiguateTag != "" {
				candidate = fmt.Sprintf("%s (%s)", name, disambiguateTag)
			}
			for seq := 2; inlinedNameSet[candidate]; seq++ {
				candidate = fmt.Sprintf("%s (%s #%d)", name, disambiguateTag, seq)
			}
			name = candidate
			clean["name"] = name
		}
		inlinedNameSet[name] = true
		inlinedNodeTypeByName[name] = clean.Type()
		inlinedProxies = append(inlinedProxies, clean)
		return name
	}

	for _, mn := range manualProxies {
		appendInlinedNode(mn, "manual")
	}

	inlinedByProvider := make(map[string][]string)
	keptProxyProviders := make([]namedMapEntry, 0)
	keptProxyProviderSet := make(map[string]bool)
	omittedProxyProviders := make(map[string]bool)

	for _, ent := range deployedProxyProviders {
		pName := ent.Name
		pMap := ent.Value
		pType := strings.ToLower(strings.TrimSpace(mapStringVal(pMap, "type")))
		switch pType {
		case "file":
			rawPath := strings.TrimSpace(mapStringVal(pMap, "path"))
			fileContent, found := lookupDeployedProviderFile(in.Artifact.ProviderFiles, rawPath)
			if !found {
				omittedProxyProviders[pName] = true
				warnings = append(warnings, CompileWarning{
					Code:    "file_provider_unavailable_on_device",
					Message: fmt.Sprintf("本地文件 provider %q 未包含在已部署记录中，无法下发到设备", pName),
					Detail:  map[string]any{"provider": pName},
				})
				continue
			}
			fileNodes, pErr := parseSectionProxies(fileContent)
			if pErr != nil {
				omittedProxyProviders[pName] = true
				warnings = append(warnings, CompileWarning{
					Code:    "file_provider_parse_failed",
					Message: fmt.Sprintf("provider 文件 %q 解析失败，已跳过：%v", pName, pErr),
					Detail:  map[string]any{"provider": pName},
				})
				continue
			}
			overrideMap := mapSubMapVal(pMap, "override")
			provNodeNames := make([]string, 0, len(fileNodes))
			for _, fn := range fileNodes {
				nodeCopy := applySafeProviderOverride(fn, overrideMap)
				if finalName := appendInlinedNode(nodeCopy, pName); finalName != "" {
					provNodeNames = append(provNodeNames, finalName)
				}
			}
			inlinedByProvider[pName] = provNodeNames

		case "http":
			if !in.IncludeUpstreamURLs {
				omittedProxyProviders[pName] = true
				warnings = append(warnings, CompileWarning{
					Code:    "passthrough_provider_omitted",
					Message: fmt.Sprintf("已省略上游 HTTP provider %q（默认不下发上游订阅链接；如需下发请开启「包含上游订阅链接」）", pName),
					Detail:  map[string]any{"provider": pName},
				})
				continue
			}
			cp := cloneMapNormalizeClientPath(pMap, "./providers", pName)
			keptProxyProviders = append(keptProxyProviders, namedMapEntry{Name: pName, Value: cp})
			keptProxyProviderSet[pName] = true

		default:
			// inline 或其他未知类型 provider：默认不透传未知路径，若含 payload/proxies 可按安全方式忽略并告警
			omittedProxyProviders[pName] = true
			warnings = append(warnings, CompileWarning{
				Code:    "unsupported_provider_omitted",
				Message: fmt.Sprintf("provider %q（type=%s）不支持设备下发，已省略", pName, pType),
				Detail:  map[string]any{"provider": pName, "type": pType},
			})
		}
	}

	uiHeader, hasUIHeader := AggregateSubscriptionUserInfo(in.Artifact.SourceUserInfos)

	// 3. mihomo_provider 格式（A3 #3）：仅输出 proxies 列表，忽略 include_groups 与 exclude_rules_with_policies。
	if format == DeviceSubFormatProvider {
		if len(inlinedProxies) == 0 {
			warnings = append(warnings, CompileWarning{
				Code:    "empty_provider_output",
				Message: "当前无内联节点可下发，输出空的 proxies: []（HTTP provider 在 mihomo_provider 格式下不会内联）",
			})
		}
		yamlBytes, err := renderProviderFileYAML(inlinedProxies)
		if err != nil {
			return nil, fmt.Errorf("render mihomo_provider yaml: %w", err)
		}
		if err := verifyValidYAMLMapping(yamlBytes); err != nil {
			return nil, fmt.Errorf("verify compiled mihomo_provider yaml: %w", err)
		}
		return &DeviceSubCompileOutput{
			YAML:              yamlBytes,
			Warnings:          warnings,
			InlineProxyCount:  len(inlinedProxies),
			UserInfoHeader:    uiHeader,
			HasUserInfoHeader: hasUIHeader,
		}, nil
	}

	// 4. mihomo_profile 格式：按 D5 分类 rule-providers。
	keptRuleProviders := make([]namedMapEntry, 0, len(deployedRuleProviders))
	omittedRuleProviders := make(map[string]bool)
	for _, ent := range deployedRuleProviders {
		rpName := ent.Name
		rpMap := ent.Value
		rpType := strings.ToLower(strings.TrimSpace(mapStringVal(rpMap, "type")))
		switch rpType {
		case "file":
			omittedRuleProviders[rpName] = true
			warnings = append(warnings, CompileWarning{
				Code:    "file_rule_provider_omitted",
				Message: fmt.Sprintf("已省略本地文件 rule-provider %q（设备无法访问 NAS 本地文件）", rpName),
				Detail:  map[string]any{"rule_provider": rpName},
			})
		case "http":
			if ruleProviderHasCredentials(rpMap) && !in.IncludeUpstreamURLs {
				omittedRuleProviders[rpName] = true
				warnings = append(warnings, CompileWarning{
					Code:    "credentialed_rule_provider_omitted",
					Message: fmt.Sprintf("已省略含凭据的 rule-provider %q（URL 含 userinfo/query 或自定义 header；如需下发请开启「包含上游订阅链接」）", rpName),
					Detail:  map[string]any{"rule_provider": rpName},
				})
				continue
			}
			cp := cloneMapNormalizeClientPath(rpMap, "./ruleset", rpName)
			keptRuleProviders = append(keptRuleProviders, namedMapEntry{Name: rpName, Value: cp})
		default:
			// inline rule-provider（直接包含 payload）无凭据风险，可原样下发
			if rpType == "inline" {
				cp, _ := deepCopyValue(rpMap).(map[string]any)
				keptRuleProviders = append(keptRuleProviders, namedMapEntry{Name: rpName, Value: cp})
			} else {
				omittedRuleProviders[rpName] = true
				warnings = append(warnings, CompileWarning{
					Code:    "unsupported_rule_provider_omitted",
					Message: fmt.Sprintf("已省略 rule-provider %q（type=%s）", rpName, rpType),
					Detail:  map[string]any{"rule_provider": rpName, "type": rpType},
				})
			}
		}
	}

	// 5. 按 include_groups 裁剪策略组、展开已内联的 file provider、剔除被去掉的组引用并为空组补 DIRECT（§3.3 #2）。
	includeGroupSet := make(map[string]bool)
	for _, g := range in.IncludeGroups {
		if trimmed := strings.TrimSpace(g); trimmed != "" {
			includeGroupSet[trimmed] = true
		}
	}
	deployedGroupNames := make(map[string]bool, len(deployedGroups))
	for _, g := range deployedGroups {
		if gn := strings.TrimSpace(mapStringVal(g, "name")); gn != "" {
			deployedGroupNames[gn] = true
		}
	}
	if len(includeGroupSet) > 0 {
		for _, want := range in.IncludeGroups {
			w := strings.TrimSpace(want)
			if w != "" && !deployedGroupNames[w] {
				warnings = append(warnings, CompileWarning{
					Code:    "include_group_not_found",
					Message: fmt.Sprintf("include_groups 中指定的策略组 %q 不存在于当前已部署配置中", w),
					Detail:  map[string]any{"group": w},
				})
			}
		}
	}

	removedGroups := make(map[string]bool)
	keptGroupNames := make(map[string]bool)
	for _, g := range deployedGroups {
		gn := strings.TrimSpace(mapStringVal(g, "name"))
		if gn == "" {
			continue
		}
		if len(includeGroupSet) > 0 && !includeGroupSet[gn] {
			removedGroups[gn] = true
			continue
		}
		keptGroupNames[gn] = true
	}

	finalGroups := make([]map[string]any, 0, len(keptGroupNames))
	for _, g := range deployedGroups {
		gn := strings.TrimSpace(mapStringVal(g, "name"))
		if gn == "" || !keptGroupNames[gn] {
			continue
		}
		gc, _ := deepCopyValue(g).(map[string]any)
		// 删除 NAS 本地出口绑定字段（防御性兜底）
		for k := range gc {
			nk := NormalizeMihomoKey(k)
			if nk == "interface-name" || nk == "routing-mark" {
				delete(gc, k)
			}
		}

		origMembers := mapStringSliceVal(gc, "proxies")
		origUse := mapStringSliceVal(gc, "use")
		filterExpr := strings.TrimSpace(mapStringVal(gc, "filter"))
		excludeExpr := strings.TrimSpace(mapStringVal(gc, "exclude-filter"))
		excludeTypeExpr := strings.TrimSpace(mapStringVal(gc, "exclude-type"))
		includeAll := mapBoolVal(gc, "include-all")
		includeAllProxies := mapBoolVal(gc, "include-all-proxies")
		includeAllProviders := mapBoolVal(gc, "include-all-providers")

		newMembers := make([]string, 0, len(origMembers))
		memberSeen := make(map[string]bool)
		addMember := func(m string) {
			if m == "" || memberSeen[m] {
				return
			}
			memberSeen[m] = true
			newMembers = append(newMembers, m)
		}

		// 保留未被裁剪的显式成员（过滤掉已删除的策略组引用）
		for _, m := range origMembers {
			if removedGroups[m] {
				continue
			}
			addMember(m)
		}

		// 处理 use：file provider 按组过滤规则展开为内联成员；保留的 HTTP provider 继续留在 use；省略的 provider 去除
		newUse := make([]string, 0, len(origUse))
		useSeen := make(map[string]bool)
		for _, u := range origUse {
			if nodes, isInlined := inlinedByProvider[u]; isInlined {
				for _, nodeName := range filterNodeNamesForGroup(nodes, inlinedNodeTypeByName, filterExpr, excludeExpr, excludeTypeExpr) {
					addMember(nodeName)
				}
				continue
			}
			if omittedProxyProviders[u] {
				continue
			}
			if keptProxyProviderSet[u] && !useSeen[u] {
				useSeen[u] = true
				newUse = append(newUse, u)
			}
		}

		// 若组使用了 include-all-providers 且存在被内联的 file provider，同步将匹配节点展开到 proxies 中
		if includeAllProviders && len(inlinedByProvider) > 0 {
			for _, ent := range deployedProxyProviders {
				if nodes, ok := inlinedByProvider[ent.Name]; ok {
					for _, nodeName := range filterNodeNamesForGroup(nodes, inlinedNodeTypeByName, filterExpr, excludeExpr, excludeTypeExpr) {
						addMember(nodeName)
					}
				}
			}
			if len(keptProxyProviders) == 0 {
				deleteNormalizedKey(gc, "include-all-providers")
				includeAllProviders = false
			}
		}

		hasDynamicSource := len(newUse) > 0 || includeAll || includeAllProxies || includeAllProviders
		if len(newMembers) == 0 && !hasDynamicSource {
			addMember("DIRECT")
			warnings = append(warnings, CompileWarning{
				Code:    "empty_group_filled_direct",
				Message: fmt.Sprintf("策略组 %q 裁剪或省略上游 provider 后无可用成员，已自动补入 DIRECT", gn),
				Detail:  map[string]any{"group": gn},
			})
		}

		deleteNormalizedKey(gc, "proxies")
		deleteNormalizedKey(gc, "use")
		if len(newMembers) > 0 {
			gc["proxies"] = newMembers
		}
		if len(newUse) > 0 {
			gc["use"] = newUse
		}
		// 若组已无动态 provider/include-all 来源，去掉仅用于动态过滤的 filter/exclude-filter/exclude-type，保持输出整洁
		if !hasDynamicSource {
			deleteNormalizedKey(gc, "filter")
			deleteNormalizedKey(gc, "exclude-filter")
			deleteNormalizedKey(gc, "exclude-type")
		}
		finalGroups = append(finalGroups, gc)
	}

	// 6. 组装 rules（§3.3 #2/#3 + A3 #1）：
	//    - 托管块 rule_direct 始终保留在最前面，任何情况下都不受 exclude_rules_with_policies 影响；
	//    - 用户规则依次检查：是否命中省略的 rule-provider、是否命中 exclude_rules_with_policies（区分大小写）、策略目标是否存在；
	//    - 最终若不存在 MATCH 规则，在预览中告警（mihomo 仍可加载）。
	validRuleTargets := make(map[string]bool, len(BuiltinPolicies)+len(keptGroupNames)+len(inlinedNameSet))
	for bp := range BuiltinPolicies {
		validRuleTargets[bp] = true
	}
	for gn := range keptGroupNames {
		validRuleTargets[gn] = true
	}
	for nn := range inlinedNameSet {
		validRuleTargets[nn] = true
	}

	excludedPolicies := make(map[string]bool, len(in.ExcludeRulesWithPolicies))
	for _, p := range in.ExcludeRulesWithPolicies {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			excludedPolicies[trimmed] = true
		}
	}

	finalRules := make([]string, 0, len(in.Artifact.ManagedDirectRules)+len(deployedUserRules))
	hasMatchRule := false

	// 托管 rule_direct 放最前（绝不删除）
	for _, mr := range in.Artifact.ManagedDirectRules {
		clean := strings.TrimSpace(mr)
		if clean == "" {
			continue
		}
		finalRules = append(finalRules, clean)
	}

	for _, rawRule := range deployedUserRules {
		clean := strings.TrimSpace(rawRule)
		if clean == "" {
			continue
		}
		parsed, pErr := ParseAndValidateRule(clean)
		if pErr != nil {
			// 保守处理：解析异常的规则直接跳过并告警，避免下发不可加载配置
			warnings = append(warnings, CompileWarning{
				Code:    "rule_dropped_invalid",
				Message: fmt.Sprintf("规则 %q 解析失败，已跳过：%v", clean, pErr),
			})
			continue
		}
		if parsed.Type == "RULE-SET" && omittedRuleProviders[parsed.RuleSetName] {
			warnings = append(warnings, CompileWarning{
				Code:    "rule_dropped_omitted_rule_provider",
				Message: fmt.Sprintf("规则 %q 引用的 rule-provider %q 未下发，已删除该规则", clean, parsed.RuleSetName),
				Detail:  map[string]any{"rule": clean, "rule_provider": parsed.RuleSetName},
			})
			continue
		}
		if excludedPolicies[parsed.Policy] {
			warnings = append(warnings, CompileWarning{
				Code:    "rule_excluded_by_policy",
				Message: fmt.Sprintf("规则 %q 命中排除策略 %q，已删除", clean, parsed.Policy),
				Detail:  map[string]any{"rule": clean, "policy": parsed.Policy},
			})
			continue
		}
		if !validRuleTargets[parsed.Policy] {
			warnings = append(warnings, CompileWarning{
				Code:    "rule_dropped_missing_policy",
				Message: fmt.Sprintf("规则 %q 引用的策略 %q 不存在于裁剪后的配置中，已删除该规则", clean, parsed.Policy),
				Detail:  map[string]any{"rule": clean, "policy": parsed.Policy},
			})
			continue
		}
		if parsed.Type == "MATCH" {
			hasMatchRule = true
		}
		finalRules = append(finalRules, clean)
	}

	if !hasMatchRule {
		warnings = append(warnings, CompileWarning{
			Code:    "no_match_rule_remaining",
			Message: "最终规则中不再包含 MATCH 兜底规则（mihomo 可正常加载，未命中流量将默认直连）",
		})
	}

	// 7. 合并模板顶层映射 + 5 个编译出的接管键（固定顺序，确保输出确定性，§3.2 / §3.3 #4）。
	outRoot := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if templateRoot != nil {
		outRoot.Content = append(outRoot.Content, templateRoot.Content...)
	}

	if len(inlinedProxies) > 0 {
		seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, n := range inlinedProxies {
			seq.Content = append(seq.Content, buildOrderedMapNode(map[string]any(n), proxyNodeFieldOrder))
		}
		outRoot.Content = append(outRoot.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxies"},
			seq,
		)
	}

	if len(keptProxyProviders) > 0 {
		provMap := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, ent := range keptProxyProviders {
			provMap.Content = append(provMap.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: ent.Name},
				buildOrderedMapNode(ent.Value, providerFieldOrder),
			)
		}
		outRoot.Content = append(outRoot.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxy-providers"},
			provMap,
		)
	}

	if len(finalGroups) > 0 {
		grpSeq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, g := range finalGroups {
			grpSeq.Content = append(grpSeq.Content, buildOrderedMapNode(g, groupFieldOrder))
		}
		outRoot.Content = append(outRoot.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxy-groups"},
			grpSeq,
		)
	}

	if len(keptRuleProviders) > 0 {
		rpMap := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, ent := range keptRuleProviders {
			rpMap.Content = append(rpMap.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: ent.Name},
				buildOrderedMapNode(ent.Value, ruleProviderFieldOrder),
			)
		}
		outRoot.Content = append(outRoot.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "rule-providers"},
			rpMap,
		)
	}

	if len(finalRules) > 0 {
		ruleSeq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, r := range finalRules {
			ruleSeq.Content = append(ruleSeq.Content, &yaml.Node{
				Kind:  yaml.ScalarNode,
				Tag:   "!!str",
				Value: r,
			})
		}
		outRoot.Content = append(outRoot.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "rules"},
			ruleSeq,
		)
	}

	yamlBytes, err := encodeYAMLNode(outRoot)
	if err != nil {
		return nil, fmt.Errorf("encode compiled device profile yaml: %w", err)
	}
	// §3.2：下发前完整重新解析一遍，确认合并后的输出为合法 YAML 映射。
	if err := verifyValidYAMLMapping(yamlBytes); err != nil {
		return nil, fmt.Errorf("verify compiled device profile yaml: %w", err)
	}

	return &DeviceSubCompileOutput{
		YAML:              yamlBytes,
		Warnings:          warnings,
		InlineProxyCount:  len(inlinedProxies),
		KeptProviderCount: len(keptProxyProviders),
		GroupCount:        len(finalGroups),
		RuleCount:         len(finalRules),
		UserInfoHeader:    uiHeader,
		HasUserInfoHeader: hasUIHeader,
	}, nil
}

// AggregateSubscriptionUserInfo 按 §3.4 聚合多来源 subscription-userinfo：
// 取各来源中最早的到期时间（>0 的最小值）与最小的剩余流量（max(0, total-upload-download) 最小者）；
// 没有任何有效数据时返回 ("", false)。
func AggregateSubscriptionUserInfo(infos []UserInfo) (string, bool) {
	hasAny := false
	var minExpire int64
	hasQuota := false
	var bestQuota UserInfo
	var minRemaining int64

	for _, ui := range infos {
		if ui.Total <= 0 && ui.Expire <= 0 && ui.Upload <= 0 && ui.Download <= 0 {
			continue
		}
		hasAny = true
		if ui.Expire > 0 && (minExpire == 0 || ui.Expire < minExpire) {
			minExpire = ui.Expire
		}
		if ui.Total > 0 {
			rem := ui.Total - ui.Upload - ui.Download
			if rem < 0 {
				rem = 0
			}
			if !hasQuota ||
				rem < minRemaining ||
				(rem == minRemaining && ui.Total < bestQuota.Total) ||
				(rem == minRemaining && ui.Total == bestQuota.Total && (ui.Upload+ui.Download) > (bestQuota.Upload+bestQuota.Download)) {
				hasQuota = true
				minRemaining = rem
				bestQuota = ui
			}
		}
	}
	if !hasAny {
		return "", false
	}
	return fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d",
		bestQuota.Upload, bestQuota.Download, bestQuota.Total, minExpire), true
}

// ExtractDeployedGroupNames 从 DeployedArtifact 提取已部署策略组名称列表（供 UI 勾选 include_groups）。
func ExtractDeployedGroupNames(art *DeployedArtifact) []string {
	if art == nil {
		return nil
	}
	groups, err := parseSectionGroupMaps(art.Sections["proxy-groups"])
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		if name := strings.TrimSpace(mapStringVal(g, "name")); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// -----------------------------------------------------------------------------
// 内部解析与过滤辅助函数
// -----------------------------------------------------------------------------

func verifyValidYAMLMapping(raw []byte) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return err
	}
	root := unwrapYAMLDocument(&doc)
	if root == nil || root.Kind != yaml.MappingNode {
		return errors.New("compiled YAML root is not a mapping")
	}
	return nil
}

func parseSectionProxies(raw string) ([]ProxyNode, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, err
	}
	root := unwrapYAMLDocument(&doc)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, nil
	}
	val := findMappingValue(root, "proxies")
	if val == nil || val.Kind != yaml.SequenceNode {
		return nil, nil
	}
	out := make([]ProxyNode, 0, len(val.Content))
	for _, item := range val.Content {
		var m map[string]any
		if err := item.Decode(&m); err != nil {
			return nil, err
		}
		if len(m) > 0 {
			out = append(out, ProxyNode(m))
		}
	}
	return out, nil
}

func parseSectionNamedMaps(raw, topKey string) ([]namedMapEntry, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, err
	}
	root := unwrapYAMLDocument(&doc)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, nil
	}
	val := findMappingValue(root, topKey)
	if val == nil || val.Kind != yaml.MappingNode {
		return nil, nil
	}
	out := make([]namedMapEntry, 0, len(val.Content)/2)
	for i := 0; i+1 < len(val.Content); i += 2 {
		name := strings.TrimSpace(val.Content[i].Value)
		var m map[string]any
		if err := val.Content[i+1].Decode(&m); err != nil {
			return nil, err
		}
		if name != "" && m != nil {
			out = append(out, namedMapEntry{Name: name, Value: m})
		}
	}
	return out, nil
}

func parseSectionGroupMaps(raw string) ([]map[string]any, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, err
	}
	root := unwrapYAMLDocument(&doc)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, nil
	}
	val := findMappingValue(root, "proxy-groups")
	if val == nil || val.Kind != yaml.SequenceNode {
		return nil, nil
	}
	out := make([]map[string]any, 0, len(val.Content))
	for _, item := range val.Content {
		var m map[string]any
		if err := item.Decode(&m); err != nil {
			return nil, err
		}
		if len(m) > 0 {
			out = append(out, m)
		}
	}
	return out, nil
}

func parseSectionStringSeq(raw, topKey string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, err
	}
	root := unwrapYAMLDocument(&doc)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, nil
	}
	val := findMappingValue(root, topKey)
	if val == nil || val.Kind != yaml.SequenceNode {
		return nil, nil
	}
	out := make([]string, 0, len(val.Content))
	for _, item := range val.Content {
		if s := strings.TrimSpace(item.Value); s != "" {
			out = append(out, s)
		}
	}
	return out, nil
}

func findMappingValue(m *yaml.Node, canonicalKey string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	want := NormalizeMihomoKey(canonicalKey)
	for i := 0; i+1 < len(m.Content); i += 2 {
		if NormalizeMihomoKey(m.Content[i].Value) == want {
			return m.Content[i+1]
		}
	}
	return nil
}

func lookupDeployedProviderFile(files map[string]string, rawPath string) (string, bool) {
	if len(files) == 0 || rawPath == "" {
		return "", false
	}
	cleaned := strings.ReplaceAll(strings.TrimSpace(rawPath), "\\", "/")
	if v, ok := files[cleaned]; ok {
		return v, true
	}
	base := path.Base(cleaned)
	if v, ok := files[base]; ok {
		return v, true
	}
	trimmed := strings.TrimPrefix(strings.TrimPrefix(cleaned, "./"), ManagedProvidersDirName+"/")
	if v, ok := files[trimmed]; ok {
		return v, true
	}
	return "", false
}

func stripNASOnlyNodeFields(node ProxyNode) ProxyNode {
	cp := node.Clone()
	for k := range cp {
		nk := NormalizeMihomoKey(k)
		if nk == "interface-name" || nk == "routing-mark" {
			delete(cp, k)
		}
	}
	return cp
}

func applySafeProviderOverride(node ProxyNode, override map[string]any) ProxyNode {
	cp := node.Clone()
	if len(override) == 0 {
		return cp
	}
	prefix := mapStringVal(override, "additional-prefix")
	suffix := mapStringVal(override, "additional-suffix")
	if prefix != "" || suffix != "" {
		cp["name"] = prefix + cp.Name() + suffix
	}
	for k, v := range override {
		nk := NormalizeMihomoKey(k)
		switch nk {
		case "udp":
			if b, ok := v.(bool); ok {
				cp["udp"] = b
			}
		case "skip-cert-verify":
			if b, ok := v.(bool); ok {
				cp["skip-cert-verify"] = b
			}
		}
	}
	return cp
}

func ruleProviderHasCredentials(m map[string]any) bool {
	for k, v := range m {
		nk := NormalizeMihomoKey(k)
		if nk == "header" || nk == "headers" {
			if hm, ok := v.(map[string]any); ok && len(hm) > 0 {
				return true
			}
		}
	}
	rawURL := strings.TrimSpace(mapStringVal(m, "url"))
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	return u.User != nil || u.RawQuery != ""
}

func cloneMapNormalizeClientPath(m map[string]any, relDir, fallbackName string) map[string]any {
	cp, _ := deepCopyValue(m).(map[string]any)
	if cp == nil {
		cp = map[string]any{}
	}
	for k, v := range cp {
		if NormalizeMihomoKey(k) == "path" {
			if p, ok := v.(string); ok {
				trimmed := strings.TrimSpace(p)
				if strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "..") {
					base := path.Base(trimmed)
					if base == "" || base == "." || base == "/" {
						base = fallbackName + ".yaml"
					}
					cp[k] = relDir + "/" + base
				}
			}
		}
	}
	return cp
}

func filterNodeNamesForGroup(nodes []string, nodeTypes map[string]string, filterExpr, excludeExpr, excludeTypeExpr string) []string {
	var filterRe, excludeRe *regexp.Regexp
	if filterExpr != "" {
		filterRe, _ = regexp.Compile(filterExpr)
	}
	if excludeExpr != "" {
		excludeRe, _ = regexp.Compile(excludeExpr)
	}
	excludeTypes := map[string]bool{}
	if excludeTypeExpr != "" {
		for _, part := range strings.Split(excludeTypeExpr, "|") {
			if t := strings.ToLower(strings.TrimSpace(part)); t != "" {
				excludeTypes[t] = true
			}
		}
	}

	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if filterRe != nil && !filterRe.MatchString(n) {
			continue
		}
		if excludeRe != nil && excludeRe.MatchString(n) {
			continue
		}
		if len(excludeTypes) > 0 {
			nt := strings.ToLower(strings.TrimSpace(nodeTypes[n]))
			if excludeTypes[nt] {
				continue
			}
		}
		out = append(out, n)
	}
	return out
}

func mapStringVal(m map[string]any, key string) string {
	want := NormalizeMihomoKey(key)
	for k, v := range m {
		if NormalizeMihomoKey(k) == want {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

func mapBoolVal(m map[string]any, key string) bool {
	want := NormalizeMihomoKey(key)
	for k, v := range m {
		if NormalizeMihomoKey(k) == want {
			if b, ok := v.(bool); ok {
				return b
			}
		}
	}
	return false
}

func mapSubMapVal(m map[string]any, key string) map[string]any {
	want := NormalizeMihomoKey(key)
	for k, v := range m {
		if NormalizeMihomoKey(k) == want {
			if sm, ok := v.(map[string]any); ok {
				return sm
			}
		}
	}
	return nil
}

func mapStringSliceVal(m map[string]any, key string) []string {
	want := NormalizeMihomoKey(key)
	for k, v := range m {
		if NormalizeMihomoKey(k) == want {
			switch x := v.(type) {
			case []string:
				return append([]string(nil), x...)
			case []any:
				out := make([]string, 0, len(x))
				for _, it := range x {
					if s, ok := it.(string); ok {
						out = append(out, s)
					}
				}
				return out
			}
		}
	}
	return nil
}

func deleteNormalizedKey(m map[string]any, key string) {
	want := NormalizeMihomoKey(key)
	for k := range m {
		if NormalizeMihomoKey(k) == want {
			delete(m, k)
		}
	}
}

var _ = bytes.NewBuffer
