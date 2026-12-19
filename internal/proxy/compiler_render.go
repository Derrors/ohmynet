// Portions of deterministic YAML rendering design are adapted from
// neko-cube (https://github.com/serenader2014/neko-cube, commit 1f1b2ba73446, MIT License).
package proxy

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// -----------------------------------------------------------------------------
// 确定性 YAML 渲染辅助（固定键序，确保相同输入产生逐字节相同的输出）
// -----------------------------------------------------------------------------

var (
	proxyNodeFieldOrder = []string{
		"name", "type", "server", "port",
		"cipher", "password", "uuid", "alterId", "username",
		"udp", "tls", "sni", "servername", "skip-cert-verify",
		"client-fingerprint", "fingerprint", "alpn", "flow",
		"network", "ws-opts", "grpc-opts", "h2-opts", "http-opts", "reality-opts",
		"plugin", "plugin-opts",
		"obfs", "obfs-password", "ports",
		"congestion-controller", "udp-relay-mode", "disable-sni",
		"dialer-proxy",
	}
	providerFieldOrder = []string{
		"type", "url", "path", "interval", "header",
		"proxy", "size-limit", "filter", "exclude-filter", "exclude-type",
		"health-check", "override", "payload",
	}
	groupFieldOrder = []string{
		"name", "type", "proxies", "use",
		"filter", "exclude-filter", "exclude-type",
		"include-all", "include-all-proxies", "include-all-providers",
		"url", "interval", "tolerance", "lazy", "timeout", "max-failed-times",
		"strategy", "disable-udp", "hidden", "icon", "expected-status",
	}
	ruleProviderFieldOrder = []string{
		"type", "behavior", "format", "url", "path", "interval", "header", "proxy", "size-limit", "payload",
	}
)

// renderCompiledSections 渲染 5 个顶层受管键的确定性 YAML 块（保留导入时的原始键序、空键占位与风格）。
func renderCompiledSections(
	layout *ImportLayout,
	activeManualNodes []ProxyNode,
	compiledProviders []namedMapEntry,
	compiledGroups []map[string]any,
	compiledRuleProviders []namedMapEntry,
	managedLines []string,
	validUserRules []string,
	out *CompileOutput,
) error {
	renderEmptyIfImported := func(secKey string) {
		if layout == nil || layout.EmptySections == nil {
			return
		}
		if lit, ok := layout.EmptySections[secKey]; ok {
			if lit == "" {
				out.Sections[secKey] = secKey + ":"
			} else {
				out.Sections[secKey] = secKey + ": " + lit
			}
			out.SectionPresent[secKey] = true
		}
	}

	if len(activeManualNodes) > 0 {
		var fmts map[string]*YAMLFormatNode
		if layout != nil {
			fmts = layout.ManualNodes
		}
		s, err := renderTopLevelProxiesYAMLWithLayout(activeManualNodes, fmts)
		if err != nil {
			return err
		}
		out.Sections["proxies"] = s
		out.SectionPresent["proxies"] = true
	} else {
		renderEmptyIfImported("proxies")
	}

	if len(compiledProviders) > 0 {
		var fmts map[string]*YAMLFormatNode
		if layout != nil {
			fmts = layout.Providers
		}
		s, err := renderTopLevelNamedMappingYAMLWithLayout("proxy-providers", compiledProviders, providerFieldOrder, fmts)
		if err != nil {
			return err
		}
		out.Sections["proxy-providers"] = s
		out.SectionPresent["proxy-providers"] = true
	} else {
		renderEmptyIfImported("proxy-providers")
	}

	if len(compiledGroups) > 0 {
		var fmts map[string]*YAMLFormatNode
		if layout != nil {
			fmts = layout.Groups
		}
		s, err := renderTopLevelGroupsYAMLWithLayout(compiledGroups, fmts)
		if err != nil {
			return err
		}
		out.Sections["proxy-groups"] = s
		out.SectionPresent["proxy-groups"] = true
	} else {
		renderEmptyIfImported("proxy-groups")
	}

	if len(compiledRuleProviders) > 0 {
		var fmts map[string]*YAMLFormatNode
		if layout != nil {
			fmts = layout.RuleProviders
		}
		s, err := renderTopLevelNamedMappingYAMLWithLayout("rule-providers", compiledRuleProviders, ruleProviderFieldOrder, fmts)
		if err != nil {
			return err
		}
		out.Sections["rule-providers"] = s
		out.SectionPresent["rule-providers"] = true
	} else {
		renderEmptyIfImported("rule-providers")
	}

	if len(managedLines) > 0 || len(validUserRules) > 0 {
		var ruleStyles map[string]uint32
		if layout != nil {
			ruleStyles = layout.RuleStyles
		}
		out.Sections["rules"] = renderTopLevelRulesYAMLWithLayout(managedLines, validUserRules, ruleStyles)
		out.SectionPresent["rules"] = true
	} else {
		renderEmptyIfImported("rules")
	}
	return nil
}

func renderProviderFileYAML(nodes []ProxyNode) ([]byte, error) {
	root := &yaml.Node{Kind: yaml.MappingNode}
	seq := &yaml.Node{Kind: yaml.SequenceNode}
	for _, n := range nodes {
		seq.Content = append(seq.Content, buildOrderedMapNode(map[string]any(n), proxyNodeFieldOrder))
	}
	root.Content = append(root.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxies"},
		seq,
	)
	return encodeYAMLNode(root)
}

func renderTopLevelProxiesYAMLWithLayout(nodes []ProxyNode, fmts map[string]*YAMLFormatNode) (string, error) {
	root := &yaml.Node{Kind: yaml.MappingNode}
	seq := &yaml.Node{Kind: yaml.SequenceNode}
	for _, n := range nodes {
		var fn *YAMLFormatNode
		if fmts != nil {
			fn = fmts[n.Name()]
		}
		seq.Content = append(seq.Content, buildOrderedMapNodeWithFormat(map[string]any(n), proxyNodeFieldOrder, fn))
	}
	root.Content = append(root.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxies"},
		seq,
	)
	b, err := encodeYAMLNode(root)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\n"), nil
}

func renderTopLevelNamedMappingYAMLWithLayout(topKey string, entries []namedMapEntry, fieldOrder []string, fmts map[string]*YAMLFormatNode) (string, error) {
	root := &yaml.Node{Kind: yaml.MappingNode}
	outer := &yaml.Node{Kind: yaml.MappingNode}
	for _, ent := range entries {
		var fn *YAMLFormatNode
		if fmts != nil {
			fn = fmts[ent.Name]
		}
		outer.Content = append(outer.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: ent.Name},
			buildOrderedMapNodeWithFormat(ent.Value, fieldOrder, fn),
		)
	}
	root.Content = append(root.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: topKey},
		outer,
	)
	b, err := encodeYAMLNode(root)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\n"), nil
}

func renderTopLevelGroupsYAMLWithLayout(groups []map[string]any, fmts map[string]*YAMLFormatNode) (string, error) {
	root := &yaml.Node{Kind: yaml.MappingNode}
	seq := &yaml.Node{Kind: yaml.SequenceNode}
	for _, g := range groups {
		var fn *YAMLFormatNode
		if fmts != nil {
			if gName, _ := g["name"].(string); gName != "" {
				fn = fmts[gName]
			}
		}
		seq.Content = append(seq.Content, buildOrderedMapNodeWithFormat(g, groupFieldOrder, fn))
	}
	root.Content = append(root.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxy-groups"},
		seq,
	)
	b, err := encodeYAMLNode(root)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\n"), nil
}

func renderTopLevelRulesYAMLWithLayout(managedLines, userRules []string, ruleStyles map[string]uint32) string {
	var buf strings.Builder
	buf.WriteString("rules:\n")
	for _, ml := range managedLines {
		buf.WriteString("  ")
		buf.WriteString(ml)
		buf.WriteByte('\n')
	}
	for _, ur := range userRules {
		buf.WriteString("  - ")
		if ruleStyles != nil {
			if st, ok := ruleStyles[ur]; ok && st != 0 {
				buf.WriteString(renderYAMLScalarInlineWithStyle(ur, st))
				buf.WriteByte('\n')
				continue
			}
		}
		buf.WriteString(renderYAMLScalarInline(ur))
		buf.WriteByte('\n')
	}
	return strings.TrimRight(buf.String(), "\n")
}

func renderYAMLScalarInline(s string) string {
	n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	_ = enc.Encode(n)
	_ = enc.Close()
	return strings.TrimSpace(buf.String())
}

func buildOrderedMapNode(m map[string]any, priorityKeys []string) *yaml.Node {
	node := &yaml.Node{Kind: yaml.MappingNode}
	seen := make(map[string]bool, len(m))
	for _, k := range priorityKeys {
		if v, ok := m[k]; ok {
			node.Content = append(node.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k},
				buildValueNode(v),
			)
			seen[k] = true
		}
	}
	rest := make([]string, 0, len(m))
	for k := range m {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		node.Content = append(node.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k},
			buildValueNode(m[k]),
		)
	}
	return node
}

func buildValueNode(v any) *yaml.Node {
	switch x := v.(type) {
	case map[string]any:
		return buildOrderedMapNode(x, nil)
	case []string:
		seq := &yaml.Node{Kind: yaml.SequenceNode}
		for _, item := range x {
			seq.Content = append(seq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: item})
		}
		return seq
	case []any:
		seq := &yaml.Node{Kind: yaml.SequenceNode}
		for _, item := range x {
			seq.Content = append(seq.Content, buildValueNode(item))
		}
		return seq
	default:
		var n yaml.Node
		if err := n.Encode(x); err != nil {
			return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: fmt.Sprint(x)}
		}
		return &n
	}
}

func encodeYAMLNode(root *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		_ = enc.Close()
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
