package proxy

import (
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// DeviceSubFormatProfile 生成完整客户端配置（模板 + 接管键 + 托管 rule_direct）。
	DeviceSubFormatProfile = "mihomo_profile"
	// DeviceSubFormatProvider 仅输出 proxies 列表供客户端作为 proxy-provider 使用。
	DeviceSubFormatProvider = "mihomo_provider"

	// DefaultDeviceSubUpdateIntervalHours 为设备订阅默认更新周期（24 小时）。
	DefaultDeviceSubUpdateIntervalHours = 24
	// MinDeviceSubUpdateIntervalHours / MaxDeviceSubUpdateIntervalHours 更新周期上下界。
	MinDeviceSubUpdateIntervalHours = 1
	MaxDeviceSubUpdateIntervalHours = 720

	// deviceFilterMatchTimeout 为 regexp2 单次匹配超时上限，防止病态正则导致 CPU 饥饿。
	deviceFilterMatchTimeout = 100 * time.Millisecond
)

// DefaultDeviceSubTemplate 为按设备订阅的内置默认客户端模板。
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

// ForbiddenDeviceTemplateKeys 列出设备订阅自定义模板中一律禁止出现的顶层键及其前缀（供文档与 UI 展示）。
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

// DeviceSubStrippedNASFields 列出设备订阅编译阶段从节点、策略组、provider 与 provider.override 中剥离的 NAS 本机专用字段。
var DeviceSubStrippedNASFields = []string{
	"interface-name",
	"routing-mark",
	"dialer-proxy (when target does not exist in compiled device profile)",
	"proxy (on kept provider/rule-provider when target does not exist in compiled device profile)",
}

// IsForbiddenDeviceTemplateKey 判断经 NormalizeMihomoKey 规范化后的模板顶层键是否属于禁止覆盖项。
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

// ValidateDeviceSubTemplate 校验按设备订阅自定义模板：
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
		// 顶层键仅接受普通字符串标量（拒绝 !!binary、!!merge、!!int 等标签绕过）。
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

// rejectForbiddenTemplateFeatures 递归拒绝模板任意层级的锚点、别名、合并键 `<<` 及 `!!merge` 标签。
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

// DeviceSubCompileInput 为按设备订阅纯编译器的输入（只依赖加密解密后的 DeployedArtifact，绝不查业务表）。
type DeviceSubCompileInput struct {
	Artifact                 *DeployedArtifact
	Format                   string   // mihomo_profile | mihomo_provider
	Template                 string   // 可空（空时使用 DefaultDeviceSubTemplate）
	IncludeUpstreamURLs      bool     // 默认 false
	IncludeGroups            []string // 可空（空=全部）
	ExcludeRulesWithPolicies []string // 区分大小写，仅作用于用户规则，不影响托管 rule_direct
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

// CompileDeviceSubscription 根据已部署记录生成按设备下发的 mihomo 配置或 provider 节点列表。
// 纯函数：相同输入保证逐字节相同输出，并在返回前重新解码最终 YAML 确认合法性与无禁止顶层键。
func CompileDeviceSubscription(in DeviceSubCompileInput) (*DeviceSubCompileOutput, error) {
	format, templateRoot, err := validateDeviceSubCompileInput(in)
	if err != nil {
		return nil, err
	}

	var warnings []CompileWarning

	// 1. 解析已部署记录中的 5 个接管键（不含任何 NAS 非接管键）。
	parsed, err := parseDeployedArtifactSections(in.Artifact)
	if err != nil {
		return nil, err
	}

	// 2. 内联手动节点 + ohmynet 托管 file provider 节点 + inline provider 节点，按安全裁剪策略分类处理 proxy-providers。
	inlined := inlineAndClassifyDeviceProxies(parsed, in.Artifact.ProviderFiles, in.IncludeUpstreamURLs, &warnings)
	uiHeader, hasUIHeader := AggregateSubscriptionUserInfo(in.Artifact.SourceUserInfos)

	// 3. mihomo_provider 格式：仅输出 proxies 列表，忽略 include_groups 与 exclude_rules_with_policies。
	if format == DeviceSubFormatProvider {
		return compileDeviceProviderOutput(inlined, uiHeader, hasUIHeader, warnings)
	}

	// 4. mihomo_profile 格式：按安全裁剪策略分类 rule-providers。
	ruleProviders := classifyDeviceRuleProviders(parsed.ruleProviders, in.IncludeUpstreamURLs, &warnings)

	// 5. 按 include_groups 裁剪策略组、剥离失效引用、展开已内联 provider 并处理 include-all*。
	selected := selectKeptDeviceGroups(parsed, in.IncludeGroups, inlined, ruleProviders, &warnings)
	finalGroups := compileDeviceGroups(parsed, inlined, selected, &warnings)

	// 6. 组装 rules（保留托管 rule_direct、过滤失效 RULE-SET / SUB-RULE / 排除策略）。
	finalRules := compileDeviceRules(
		in.Artifact.ManagedDirectRules,
		parsed.userRules,
		in.ExcludeRulesWithPolicies,
		ruleProviders.omitted,
		inlined.renamedManualNodes,
		selected.validDeviceTargets,
		&warnings,
	)

	// 7. 合并模板顶层映射与 5 个接管键，编码并校验输出。
	yamlBytes, err := renderDeviceProfileYAML(
		templateRoot,
		inlined.proxies,
		inlined.keptProxyProviders,
		finalGroups,
		ruleProviders.kept,
		finalRules,
	)
	if err != nil {
		return nil, err
	}

	return &DeviceSubCompileOutput{
		YAML:              yamlBytes,
		Warnings:          warnings,
		InlineProxyCount:  len(inlined.proxies),
		KeptProviderCount: len(inlined.keptProxyProviders),
		GroupCount:        len(finalGroups),
		RuleCount:         len(finalRules),
		UserInfoHeader:    uiHeader,
		HasUserInfoHeader: hasUIHeader,
	}, nil
}

// AggregateSubscriptionUserInfo 聚合多来源 subscription-userinfo 响应头：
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
