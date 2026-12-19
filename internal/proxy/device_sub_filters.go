package proxy

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"

	"github.com/dlclark/regexp2"
	"gopkg.in/yaml.v3"
)

// -----------------------------------------------------------------------------
// 与 mihomo 一致的 regexp2 组过滤器（反引号拆分、regexp2.None、超时保护）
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
// 递归解析逻辑规则（AND/OR/NOT）中的 RULE-SET 与 SUB-RULE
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
// 最终输出校验、NAS 字段剥离与解析辅助函数
// -----------------------------------------------------------------------------

// verifyCompiledDeviceYAML 在下发前将最终 YAML 完整解码为 map[string]any（最终结构守卫）：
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

// sanitizeKeptProviderMap 剥离保留的 http proxy-provider / rule-provider 顶层与 override 中的 NAS 本机出口绑定字段。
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
