package proxy

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/dlclark/regexp2"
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

	// deviceFilterMatchTimeout 为 regexp2 单次匹配超时上限，防止病态正则导致 CPU 饥饿（M11）。
	deviceFilterMatchTimeout = 100 * time.Millisecond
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

// DeviceSubStrippedNASFields 列出设备订阅编译阶段从节点、策略组、provider 与 provider.override 中剥离的 NAS 本机专用字段（D4 / M7）。
var DeviceSubStrippedNASFields = []string{
	"interface-name",
	"routing-mark",
	"dialer-proxy (when target does not exist in compiled device profile)",
	"proxy (on kept provider/rule-provider when target does not exist in compiled device profile)",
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

// ValidateDeviceSubTemplate 校验按设备订阅自定义模板（§3.2 / M8）：
//   - 允许为空（回退 DefaultDeviceSubTemplate）；
//   - 非空时必须为合法 YAML 顶层映射；
//   - 禁止任何层级的 YAML 锚点（&anchor）、别名（*alias）、合并键（<<）与 !!merge 标签；
//   - 顶层键仅接受无显式标签或 !!str 标签的普通标量（拒绝 !!binary 等绕过）；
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
	if err := rejectForbiddenTemplateFeatures(root); err != nil {
		return nil, err
	}

	seen := make(map[string]string, len(root.Content)/2)
	for i := 0; i+1 < len(root.Content); i += 2 {
		kNode := root.Content[i]
		if kNode.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("%w: template top-level keys must be strings", ErrInvalidInput)
		}
		// M8：顶层键仅接受普通字符串标量（拒绝 !!binary、!!merge、!!int 等标签绕过）。
		if tag := kNode.ShortTag(); tag != "" && tag != "!!str" {
			return nil, fmt.Errorf("%w: template top-level key tag %q is forbidden (only plain strings are allowed)", ErrForbiddenField, tag)
		}
		if kNode.Tag != "" && kNode.Tag != "!!str" {
			return nil, fmt.Errorf("%w: template top-level key tag %q is forbidden (only plain strings are allowed)", ErrForbiddenField, kNode.Tag)
		}
		if kNode.Value == "<<" {
			return nil, fmt.Errorf("%w: YAML merge key '<<' is forbidden in device template", ErrForbiddenField)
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

// rejectForbiddenTemplateFeatures 递归拒绝模板任意层级的锚点、别名、合并键 `<<` 及 `!!merge` 标签（§3.2 / M8）。
func rejectForbiddenTemplateFeatures(n *yaml.Node) error {
	if n == nil {
		return nil
	}
	if n.Anchor != "" {
		return fmt.Errorf("%w: YAML anchor &%s is forbidden in device template", ErrForbiddenField, n.Anchor)
	}
	if n.Kind == yaml.AliasNode {
		return fmt.Errorf("%w: YAML alias *%s is forbidden in device template", ErrForbiddenField, n.Value)
	}
	if n.Tag == "!!merge" || n.ShortTag() == "!!merge" {
		return fmt.Errorf("%w: YAML merge tag '!!merge' is forbidden in device template", ErrForbiddenField)
	}
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			kNode := n.Content[i]
			if kNode.Kind == yaml.ScalarNode && (kNode.Value == "<<" || kNode.Tag == "!!merge" || kNode.ShortTag() == "!!merge") {
				return fmt.Errorf("%w: YAML merge key '<<' is forbidden in device template", ErrForbiddenField)
			}
			if err := rejectForbiddenTemplateFeatures(kNode); err != nil {
				return err
			}
			if err := rejectForbiddenTemplateFeatures(n.Content[i+1]); err != nil {
				return err
			}
		}
		return nil
	}
	for _, ch := range n.Content {
		if err := rejectForbiddenTemplateFeatures(ch); err != nil {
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

// CompileDeviceSubscription 根据已部署记录生成按设备下发的 mihomo 配置或 provider 节点列表（D4/D5/§3.2/§3.3/A3/M4-M8/M11/S8）。
// 纯函数：相同输入保证逐字节相同输出，并在返回前重新解码最终 YAML 确认合法性与无禁止顶层键。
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

	// M4：预占全部策略组名以及内置策略名（DIRECT/REJECT/REJECT-DROP/PASS/COMPATIBLE/GLOBAL），
	// 防止来自上游订阅的内联节点与组名或内置策略重名导致客户端 mihomo 拒绝加载。
	deployedGroupNames := make(map[string]bool, len(deployedGroups))
	reservedNames := map[string]bool{
		"DIRECT":      true,
		"REJECT":      true,
		"REJECT-DROP": true,
		"PASS":        true,
		"COMPATIBLE":  true,
		"GLOBAL":      true,
	}
	for _, g := range deployedGroups {
		if gn := strings.TrimSpace(mapStringVal(g, "name")); gn != "" {
			deployedGroupNames[gn] = true
			reservedNames[gn] = true
		}
	}

	// 2. 内联手动节点 + ohmynet 托管 file provider 节点 + inline provider 节点（S8），按 D5 分类处理 proxy-providers。
	inlinedProxies := make([]ProxyNode, 0, len(manualProxies))
	inlinedNameSet := make(map[string]bool)
	inlinedNodeTypeByName := make(map[string]string)
	renamedManualNodes := make(map[string]string)

	appendInlinedNode := func(node ProxyNode, isManual bool) string {
		clean := stripNASOnlyNodeFields(node)
		origName := clean.Name()
		if origName == "" {
			return ""
		}
		name := origName
		if reservedNames[name] || inlinedNameSet[name] {
			for seq := 2; ; seq++ {
				candidate := fmt.Sprintf("%s (%d)", origName, seq)
				if !reservedNames[candidate] && !inlinedNameSet[candidate] {
					name = candidate
					break
				}
			}
			clean["name"] = name
			if isManual && !reservedNames[origName] {
				renamedManualNodes[origName] = name
			}
			warnings = append(warnings, CompileWarning{
				Code:    "inlined_node_renamed_collision",
				Message: fmt.Sprintf("内联节点 %q 与策略组、内置策略或已有节点重名，已改名为 %q", origName, name),
				Detail:  map[string]any{"original": origName, "renamed": name},
			})
		}
		inlinedNameSet[name] = true
		inlinedNodeTypeByName[name] = clean.Type()
		inlinedProxies = append(inlinedProxies, clean)
		return name
	}

	for _, mn := range manualProxies {
		appendInlinedNode(mn, true)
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
				if finalName := appendInlinedNode(nodeCopy, false); finalName != "" {
					provNodeNames = append(provNodeNames, finalName)
				}
			}
			inlinedByProvider[pName] = provNodeNames

		case "inline":
			// S8：type: inline 的 proxy-provider 节点直接在配置 payload 中，按内联节点展开下发。
			inlineNodes := extractInlineProviderNodes(pMap)
			if len(inlineNodes) == 0 {
				omittedProxyProviders[pName] = true
				warnings = append(warnings, CompileWarning{
					Code:    "inline_provider_empty_omitted",
					Message: fmt.Sprintf("inline 类型 provider %q 不含有效节点，已省略", pName),
					Detail:  map[string]any{"provider": pName},
				})
				continue
			}
			overrideMap := mapSubMapVal(pMap, "override")
			provNodeNames := make([]string, 0, len(inlineNodes))
			for _, inNode := range inlineNodes {
				nodeCopy := applySafeProviderOverride(inNode, overrideMap)
				if finalName := appendInlinedNode(nodeCopy, false); finalName != "" {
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
			// M7：保留的 HTTP provider 必须剥离顶层与 override 内的 NAS 出口字段（interface-name / routing-mark 等）。
			cp := sanitizeKeptProviderMap(cloneMapNormalizeClientPath(pMap, "./providers", pName))
			keptProxyProviders = append(keptProxyProviders, namedMapEntry{Name: pName, Value: cp})
			keptProxyProviderSet[pName] = true

		default:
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
		// M7：在 provider 模式下检查内联节点的 dialer-proxy，若指向未内联的外部名称则剥离并告警。
		stripInvalidDialerProxies(inlinedProxies, inlinedNameSet, nil, &warnings)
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
		if err := verifyCompiledDeviceYAML(yamlBytes, true); err != nil {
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
			cp := sanitizeKeptProviderMap(cloneMapNormalizeClientPath(rpMap, "./ruleset", rpName))
			keptRuleProviders = append(keptRuleProviders, namedMapEntry{Name: rpName, Value: cp})
		default:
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

	// 5. 按 include_groups 裁剪策略组、展开已内联的 provider（使用 regexp2，M11）、处理 include-all*（M5）、
	//    剔除被去掉的组引用并为空组补 DIRECT（§3.3 #2）。
	includeGroupSet := make(map[string]bool)
	for _, g := range in.IncludeGroups {
		if trimmed := strings.TrimSpace(g); trimmed != "" {
			includeGroupSet[trimmed] = true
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

	// M7：确定最终保留的策略目标集合，检查并剥离节点 dialer-proxy 与保留 provider 的无效 proxy/dialer-proxy 引用。
	validDeviceTargets := make(map[string]bool, len(BuiltinPolicies)+len(keptGroupNames)+len(inlinedNameSet))
	for bp := range BuiltinPolicies {
		validDeviceTargets[bp] = true
	}
	for gn := range keptGroupNames {
		validDeviceTargets[gn] = true
	}
	for nn := range inlinedNameSet {
		validDeviceTargets[nn] = true
	}
	stripInvalidDialerProxies(inlinedProxies, inlinedNameSet, keptGroupNames, &warnings)
	for i := range keptProxyProviders {
		stripInvalidProviderTargetRefs(keptProxyProviders[i].Name, keptProxyProviders[i].Value, validDeviceTargets, &warnings)
	}
	for i := range keptRuleProviders {
		stripInvalidProviderTargetRefs(keptRuleProviders[i].Name, keptRuleProviders[i].Value, validDeviceTargets, &warnings)
	}

	// 构建所有已内联节点的有序列表（用于 include-all / include-all-proxies 校验）
	allInlinedNames := make([]string, 0, len(inlinedProxies))
	for _, n := range inlinedProxies {
		if nn := n.Name(); nn != "" {
			allInlinedNames = append(allInlinedNames, nn)
		}
	}

	finalGroups := make([]map[string]any, 0, len(keptGroupNames))
	for _, g := range deployedGroups {
		gn := strings.TrimSpace(mapStringVal(g, "name"))
		if gn == "" || !keptGroupNames[gn] {
			continue
		}
		gc, _ := deepCopyValue(g).(map[string]any)
		// D4 / M7：剥离组上的 NAS 出口绑定字段
		stripNASFieldsFromMap(gc)

		origMembers := mapStringSliceVal(gc, "proxies")
		origUse := mapStringSliceVal(gc, "use")
		filterExpr := strings.TrimSpace(mapStringVal(gc, "filter"))
		excludeExpr := strings.TrimSpace(mapStringVal(gc, "exclude-filter"))
		excludeTypeExpr := strings.TrimSpace(mapStringVal(gc, "exclude-type"))
		includeAll := mapBoolVal(gc, "include-all")
		includeAllProxies := mapBoolVal(gc, "include-all-proxies")
		includeAllProviders := mapBoolVal(gc, "include-all-providers")

		// M11：按 mihomo 语义使用 regexp2 预编译 filter / exclude-filter（反引号拆分、regexp2.None）。
		// 若任一正则编译失败，按「不确定」处理：绝不放宽为全量展开，不展开 provider 节点，必要时回退 DIRECT 并告警。
		compiledFilter, filterErr := compileMihomoGroupFilter(filterExpr, excludeExpr, excludeTypeExpr)
		filterUncertain := filterErr != nil
		if filterUncertain {
			warnings = append(warnings, CompileWarning{
				Code:    "group_filter_compile_failed",
				Message: fmt.Sprintf("策略组 %q 的过滤正则编译失败（%v）；为避免泄露应排除节点，已停止展开动态节点并按需回退 DIRECT", gn, filterErr),
				Detail:  map[string]any{"group": gn},
			})
		}

		newMembers := make([]string, 0, len(origMembers))
		memberSeen := make(map[string]bool)
		addMember := func(m string) {
			if m == "" || memberSeen[m] {
				return
			}
			memberSeen[m] = true
			newMembers = append(newMembers, m)
		}

		// 保留未被裁剪的显式成员（过滤掉已删除的策略组引用；同步改写因重名改名的手动节点）
		for _, m := range origMembers {
			if removedGroups[m] {
				continue
			}
			if renamed, ok := renamedManualNodes[m]; ok {
				m = renamed
			}
			addMember(m)
		}

		// 处理 use：仅在正则有效时展开已内联的 file/inline provider；省略的 provider 去除；保留的 HTTP provider 留在 use
		newUse := make([]string, 0, len(origUse))
		useSeen := make(map[string]bool)
		if !filterUncertain {
			for _, u := range origUse {
				if nodes, isInlined := inlinedByProvider[u]; isInlined {
					matched, matchErr := compiledFilter.apply(nodes, inlinedNodeTypeByName)
					if matchErr != nil {
						filterUncertain = true
						warnings = append(warnings, CompileWarning{
							Code:    "group_filter_match_failed",
							Message: fmt.Sprintf("策略组 %q 的过滤正则匹配异常（%v）；已停止展开动态节点并按需回退 DIRECT", gn, matchErr),
							Detail:  map[string]any{"group": gn},
						})
						break
					}
					for _, nodeName := range matched {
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
		}

		// M5：按实际剩余的 keptProxyProviders 与 inlinedProxies 重新评估 include-all / include-all-proxies / include-all-providers。
		if filterUncertain {
			// 正则不确定时清除所有动态展开指令，防止客户端运行时放宽过滤
			deleteNormalizedKey(gc, "include-all")
			deleteNormalizedKey(gc, "include-all-proxies")
			deleteNormalizedKey(gc, "include-all-providers")
			includeAll = false
			includeAllProxies = false
			includeAllProviders = false
			newUse = nil
		} else {
			if includeAllProviders {
				// 将原本通过 provider 引入但已被内联的节点展开到 proxies 中
				if len(inlinedByProvider) > 0 {
					for _, ent := range deployedProxyProviders {
						if nodes, ok := inlinedByProvider[ent.Name]; ok {
							matched, matchErr := compiledFilter.apply(nodes, inlinedNodeTypeByName)
							if matchErr == nil {
								for _, nodeName := range matched {
									addMember(nodeName)
								}
							}
						}
					}
				}
				// M5 关键修复：若不再有任何保留的 proxy-providers，必须去掉 include-all-providers，否则 mihomo 报缺 proxies/use！
				if len(keptProxyProviders) == 0 {
					deleteNormalizedKey(gc, "include-all-providers")
					includeAllProviders = false
				}
			}

			if includeAllProxies {
				if len(allInlinedNames) == 0 {
					deleteNormalizedKey(gc, "include-all-proxies")
					includeAllProxies = false
				} else if compiledFilter.hasAny() {
					matched, matchErr := compiledFilter.apply(allInlinedNames, inlinedNodeTypeByName)
					if matchErr != nil || len(matched) == 0 {
						deleteNormalizedKey(gc, "include-all-proxies")
						includeAllProxies = false
					}
				}
			}

			if includeAll {
				if len(keptProxyProviders) == 0 && len(allInlinedNames) == 0 {
					deleteNormalizedKey(gc, "include-all")
					includeAll = false
				} else if len(keptProxyProviders) == 0 && compiledFilter.hasAny() {
					matched, matchErr := compiledFilter.apply(allInlinedNames, inlinedNodeTypeByName)
					if matchErr != nil || len(matched) == 0 {
						deleteNormalizedKey(gc, "include-all")
						includeAll = false
					}
				}
			}
		}

		hasDynamicSource := len(newUse) > 0 ||
			(includeAllProviders && len(keptProxyProviders) > 0) ||
			(includeAllProxies && len(allInlinedNames) > 0) ||
			(includeAll && (len(keptProxyProviders) > 0 || len(allInlinedNames) > 0))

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
		if !hasDynamicSource {
			deleteNormalizedKey(gc, "filter")
			deleteNormalizedKey(gc, "exclude-filter")
			deleteNormalizedKey(gc, "exclude-type")
		}
		finalGroups = append(finalGroups, gc)
	}

	// 6. 组装 rules（§3.3 #2/#3 + A3 #1 + M6）：
	//    - 托管块 rule_direct 始终保留在最前面，任何情况下都不受 exclude_rules_with_policies 影响；
	//    - 顶层及 AND/OR/NOT 逻辑规则内任意层级引用的 RULE-SET 若指向被省略的 rule-provider，整条删除并告警（M6）；
	//    - 本阶段不支持 SUB-RULE，出现时删除并告警（M6）；
	//    - 排除策略按精确大小写匹配，仅作用于用户规则；最终若无 MATCH 规则则告警（A3 #1）。
	excludedPolicies := make(map[string]bool, len(in.ExcludeRulesWithPolicies))
	for _, p := range in.ExcludeRulesWithPolicies {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			excludedPolicies[trimmed] = true
		}
	}

	finalRules := make([]string, 0, len(in.Artifact.ManagedDirectRules)+len(deployedUserRules))
	hasMatchRule := false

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
			warnings = append(warnings, CompileWarning{
				Code:    "rule_dropped_invalid",
				Message: fmt.Sprintf("规则 %q 解析失败，已跳过：%v", clean, pErr),
			})
			continue
		}
		// M6：SUB-RULE 暂不支持设备订阅，删除并告警，不得静默下发。
		ruleSets, hasSubRule := extractRuleSetsAndSubRules(parsed)
		if hasSubRule {
			warnings = append(warnings, CompileWarning{
				Code:    "rule_dropped_sub_rule_unsupported",
				Message: fmt.Sprintf("设备订阅暂不支持 SUB-RULE，已删除规则 %q", clean),
				Detail:  map[string]any{"rule": clean},
			})
			continue
		}
		// M6：顶层 RULE-SET 与 AND/OR/NOT 内任意嵌套 RULE-SET 只要引用了被省略的 rule-provider，删除整条规则并告警。
		omittedRP := ""
		for _, rsName := range ruleSets {
			if omittedRuleProviders[rsName] {
				omittedRP = rsName
				break
			}
		}
		if omittedRP != "" {
			warnings = append(warnings, CompileWarning{
				Code:    "rule_dropped_omitted_rule_provider",
				Message: fmt.Sprintf("规则 %q 引用的 rule-provider %q 未下发，已删除该规则", clean, omittedRP),
				Detail:  map[string]any{"rule": clean, "rule_provider": omittedRP},
			})
			continue
		}
		policy := parsed.Policy
		if renamed, ok := renamedManualNodes[policy]; ok {
			clean = rewriteRuleTargetPolicy(clean, policy, renamed)
			policy = renamed
		}
		if excludedPolicies[policy] {
			warnings = append(warnings, CompileWarning{
				Code:    "rule_excluded_by_policy",
				Message: fmt.Sprintf("规则 %q 命中排除策略 %q，已删除", clean, policy),
				Detail:  map[string]any{"rule": clean, "policy": policy},
			})
			continue
		}
		if !validDeviceTargets[policy] {
			warnings = append(warnings, CompileWarning{
				Code:    "rule_dropped_missing_policy",
				Message: fmt.Sprintf("规则 %q 引用的策略 %q 不存在于裁剪后的配置中，已删除该规则", clean, policy),
				Detail:  map[string]any{"rule": clean, "policy": policy},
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
	} else if unreachable := collectUnreachableRulesAfterMatch(finalRules); len(unreachable) > 0 {
		// M4c R4：位于第一条 MATCH 之后的规则在客户端同样永远不会命中，保留原样并告警。
		warnings = append(warnings, CompileWarning{
			Code: "rule_unreachable_after_match",
			Message: fmt.Sprintf(
				"%d rule(s) appear after MATCH and will never be matched: %s",
				len(unreachable),
				strings.Join(unreachable, "; "),
			),
			Detail: map[string]any{
				"rules": unreachable,
				"count": len(unreachable),
			},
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
	// §3.2 & M8 最后一道关：将最终输出完整解码为 map[string]any，再次核验合法性并拒绝任何被禁止的顶层键。
	if err := verifyCompiledDeviceYAML(yamlBytes, false); err != nil {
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
// M11：与 mihomo 一致的 regexp2 组过滤器（反引号拆分、regexp2.None、超时保护）
// -----------------------------------------------------------------------------

type mihomoGroupFilter struct {
	filterRegs        []*regexp2.Regexp
	excludeFilterRegs []*regexp2.Regexp
	excludeTypes      map[string]bool
}

func (f *mihomoGroupFilter) hasAny() bool {
	return len(f.filterRegs) > 0 || len(f.excludeFilterRegs) > 0 || len(f.excludeTypes) > 0
}

// compileMihomoGroupFilter 对照 MetaCubeX/mihomo adapter/outboundgroup/groupbase.go：
//   - filter / exclude-filter 按反引号 ` 拆分为多段，每段用 regexp2.Compile(seg, regexp2.None) 编译；
//   - exclude-type 按 | 拆分，大小写无关匹配（兼容 YAML 协议简称与 mihomo Type().String() 全称）。
func compileMihomoGroupFilter(filterExpr, excludeExpr, excludeTypeExpr string) (*mihomoGroupFilter, error) {
	out := &mihomoGroupFilter{}
	if filterExpr != "" {
		parts := strings.Split(filterExpr, "`")
		out.filterRegs = make([]*regexp2.Regexp, 0, len(parts))
		for _, part := range parts {
			re, err := regexp2.Compile(part, regexp2.None)
			if err != nil {
				return nil, fmt.Errorf("compile filter %q: %w", part, err)
			}
			re.MatchTimeout = deviceFilterMatchTimeout
			out.filterRegs = append(out.filterRegs, re)
		}
	}
	if excludeExpr != "" {
		parts := strings.Split(excludeExpr, "`")
		out.excludeFilterRegs = make([]*regexp2.Regexp, 0, len(parts))
		for _, part := range parts {
			re, err := regexp2.Compile(part, regexp2.None)
			if err != nil {
				return nil, fmt.Errorf("compile exclude-filter %q: %w", part, err)
			}
			re.MatchTimeout = deviceFilterMatchTimeout
			out.excludeFilterRegs = append(out.excludeFilterRegs, re)
		}
	}
	if excludeTypeExpr != "" {
		out.excludeTypes = make(map[string]bool)
		for _, part := range strings.Split(excludeTypeExpr, "|") {
			if t := strings.ToLower(strings.TrimSpace(part)); t != "" {
				out.excludeTypes[t] = true
			}
		}
	}
	return out, nil
}

func (f *mihomoGroupFilter) isExcludedType(nodeType string) bool {
	if len(f.excludeTypes) == 0 {
		return false
	}
	nt := strings.ToLower(strings.TrimSpace(nodeType))
	if f.excludeTypes[nt] {
		return true
	}
	// 兼容 mihomo Type().String() 名称（如 Shadowsocks 对应 ss）
	switch nt {
	case "ss":
		return f.excludeTypes["shadowsocks"]
	case "ssr":
		return f.excludeTypes["shadowsocksr"]
	case "hy2":
		return f.excludeTypes["hysteria2"]
	case "wg":
		return f.excludeTypes["wireguard"]
	}
	return false
}

func (f *mihomoGroupFilter) isExcludedName(name string) (bool, error) {
	for _, re := range f.excludeFilterRegs {
		mat, err := re.MatchString(name)
		if err != nil {
			return false, err
		}
		if mat {
			return true, nil
		}
	}
	return false, nil
}

func (f *mihomoGroupFilter) apply(nodes []string, nodeTypes map[string]string) ([]string, error) {
	// 先按 exclude-type 与 exclude-filter 剔除被排除节点
	candidates := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if f.isExcludedType(nodeTypes[n]) {
			continue
		}
		excl, err := f.isExcludedName(n)
		if err != nil {
			return nil, err
		}
		if excl {
			continue
		}
		candidates = append(candidates, n)
	}
	if len(f.filterRegs) == 0 {
		return candidates, nil
	}
	// 与 mihomo groupbase.go 一致：按反引号拆分后的 filter 顺序依次匹配并按名称去重
	out := make([]string, 0, len(candidates))
	seen := make(map[string]bool, len(candidates))
	for _, re := range f.filterRegs {
		for _, n := range candidates {
			if seen[n] {
				continue
			}
			mat, err := re.MatchString(n)
			if err != nil {
				return nil, err
			}
			if mat {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// -----------------------------------------------------------------------------
// M6：递归解析逻辑规则（AND/OR/NOT）中的 RULE-SET 与 SUB-RULE
// -----------------------------------------------------------------------------

func extractRuleSetsAndSubRules(parsed *ParsedRule) (ruleSets []string, hasSubRule bool) {
	if parsed == nil {
		return nil, false
	}
	switch parsed.Type {
	case "SUB-RULE":
		return nil, true
	case "RULE-SET":
		if parsed.RuleSetName != "" {
			return []string{parsed.RuleSetName}, false
		}
		return nil, false
	case "AND", "OR", "NOT":
		walkLogicRuleExpr(parsed.Payload, &ruleSets, &hasSubRule)
		return ruleSets, hasSubRule
	default:
		return nil, false
	}
}

func walkLogicRuleExpr(expr string, ruleSets *[]string, hasSubRule *bool) {
	s := strings.TrimSpace(expr)
	// 去掉最外层成对括号
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") && wrapsEntireExpr(s) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if s == "" {
		return
	}

	// 若是由逗号分隔的多个括号子表达式，如 (RULE-SET,local-rp),(NETWORK,tcp)
	children := splitTopLevelCSV(s)
	if len(children) > 1 && strings.HasPrefix(strings.TrimSpace(children[0]), "(") {
		for _, ch := range children {
			walkLogicRuleExpr(ch, ruleSets, hasSubRule)
		}
		return
	}

	// 单个子规则原子或嵌套逻辑：TYPE,PAYLOAD...
	parts := splitTopLevelCSV(s)
	if len(parts) < 2 {
		return
	}
	subType := strings.ToUpper(strings.TrimSpace(parts[0]))
	switch subType {
	case "RULE-SET":
		if name := strings.TrimSpace(parts[1]); name != "" {
			*ruleSets = append(*ruleSets, name)
		}
	case "SUB-RULE":
		*hasSubRule = true
	case "AND", "OR", "NOT":
		walkLogicRuleExpr(parts[1], ruleSets, hasSubRule)
	}
}

func wrapsEntireExpr(s string) bool {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return false
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 && i < len(s)-1 {
				return false
			}
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

func splitTopLevelCSV(s string) []string {
	var out []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, s[start:])
	return out
}

func rewriteRuleTargetPolicy(rawRule, oldPolicy, newPolicy string) string {
	parts := splitRuleCSV(rawRule)
	if len(parts) < 2 {
		return rawRule
	}
	if strings.EqualFold(strings.TrimSpace(parts[0]), "MATCH") {
		if strings.TrimSpace(parts[1]) == oldPolicy {
			parts[1] = newPolicy
		}
	} else if len(parts) >= 3 && strings.TrimSpace(parts[2]) == oldPolicy {
		parts[2] = newPolicy
	}
	return strings.Join(parts, ",")
}

// -----------------------------------------------------------------------------
// M7 / M8 / S8：最终输出校验、NAS 字段剥离与解析辅助函数
// -----------------------------------------------------------------------------

// verifyCompiledDeviceYAML 在下发前将最终 YAML 完整解码为 map[string]any（M8 最后一道关）：
// 校验语法合法性，并断言顶层绝不含任何被禁止的非接管键（secret / external-controller* / external-ui* / interface-name / routing-mark）。
func verifyCompiledDeviceYAML(raw []byte, providerOnly bool) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return err
	}
	root := unwrapYAMLDocument(&doc)
	if root == nil || root.Kind != yaml.MappingNode {
		return errors.New("compiled YAML root is not a mapping")
	}
	var decoded map[string]any
	if err := yaml.Unmarshal(raw, &decoded); err != nil {
		return err
	}
	if decoded == nil {
		return errors.New("compiled YAML decoded to nil mapping")
	}
	for k := range decoded {
		nk := NormalizeMihomoKey(k)
		if providerOnly {
			if nk != "proxies" {
				return fmt.Errorf("%w: mihomo_provider output contains unexpected top-level key %q", ErrForbiddenField, k)
			}
			continue
		}
		if IsForbiddenDeviceTemplateKey(nk) && !isManagedTopLevelKey(nk) {
			return fmt.Errorf("%w: compiled device profile contains forbidden top-level key %q", ErrForbiddenField, k)
		}
	}
	return nil
}

func extractInlineProviderNodes(pMap map[string]any) []ProxyNode {
	var rawPayload any
	for k, v := range pMap {
		if NormalizeMihomoKey(k) == "payload" {
			rawPayload = v
			break
		}
	}
	items, ok := rawPayload.([]any)
	if !ok || len(items) == 0 {
		return nil
	}
	out := make([]ProxyNode, 0, len(items))
	for _, it := range items {
		if m, ok := it.(map[string]any); ok && len(m) > 0 {
			out = append(out, ProxyNode(m))
		}
	}
	return out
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

func stripNASFieldsFromMap(m map[string]any) {
	if m == nil {
		return
	}
	for k, v := range m {
		nk := NormalizeMihomoKey(k)
		if nk == "interface-name" || nk == "routing-mark" {
			delete(m, k)
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			stripNASFieldsFromMap(sub)
		}
	}
}

func stripNASOnlyNodeFields(node ProxyNode) ProxyNode {
	cp := node.Clone()
	stripNASFieldsFromMap(map[string]any(cp))
	return cp
}

// sanitizeKeptProviderMap 剥离保留的 http proxy-provider / rule-provider 顶层与 override 中的 NAS 本机出口绑定字段（M7）。
func sanitizeKeptProviderMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	stripNASFieldsFromMap(m)
	// 若 override 剥离后变空，直接删除空的 override 键保持输出干净
	for k, v := range m {
		if NormalizeMihomoKey(k) == "override" {
			if om, ok := v.(map[string]any); ok && len(om) == 0 {
				delete(m, k)
			}
		}
	}
	return m
}

func stripInvalidDialerProxies(nodes []ProxyNode, inlinedNames, keptGroups map[string]bool, warnings *[]CompileWarning) {
	for _, n := range nodes {
		for k, v := range n {
			if NormalizeMihomoKey(k) != "dialer-proxy" {
				continue
			}
			dp, ok := v.(string)
			dp = strings.TrimSpace(dp)
			if !ok || dp == "" {
				continue
			}
			if !inlinedNames[dp] && !keptGroups[dp] && !BuiltinPolicies[dp] {
				delete(n, k)
				*warnings = append(*warnings, CompileWarning{
					Code:    "node_dialer_proxy_stripped",
					Message: fmt.Sprintf("节点 %q 的 dialer-proxy=%q 在设备配置中不存在，已剥离", n.Name(), dp),
					Detail:  map[string]any{"node": n.Name(), "dialer_proxy": dp},
				})
			}
		}
	}
}

func stripInvalidProviderTargetRefs(provName string, m map[string]any, validTargets map[string]bool, warnings *[]CompileWarning) {
	if m == nil {
		return
	}
	for k, v := range m {
		nk := NormalizeMihomoKey(k)
		if nk == "proxy" {
			if target, ok := v.(string); ok && strings.TrimSpace(target) != "" {
				t := strings.TrimSpace(target)
				if !validTargets[t] {
					delete(m, k)
					*warnings = append(*warnings, CompileWarning{
						Code:    "provider_proxy_ref_stripped",
						Message: fmt.Sprintf("provider %q 的 proxy=%q 在设备配置中不存在，已剥离", provName, t),
						Detail:  map[string]any{"provider": provName, "proxy": t},
					})
				}
			}
		}
		if nk == "override" {
			if om, ok := v.(map[string]any); ok {
				for okKey, okVal := range om {
					if NormalizeMihomoKey(okKey) == "dialer-proxy" {
						if dp, ok := okVal.(string); ok && strings.TrimSpace(dp) != "" {
							d := strings.TrimSpace(dp)
							if !validTargets[d] {
								delete(om, okKey)
								*warnings = append(*warnings, CompileWarning{
									Code:    "provider_override_dialer_proxy_stripped",
									Message: fmt.Sprintf("provider %q 的 override.dialer-proxy=%q 在设备配置中不存在，已剥离", provName, d),
									Detail:  map[string]any{"provider": provName, "dialer_proxy": d},
								})
							}
						}
					}
				}
				if len(om) == 0 {
					delete(m, k)
				}
			}
		}
	}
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
