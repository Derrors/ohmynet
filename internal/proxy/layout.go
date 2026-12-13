package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// YAMLFormatNode 记录导入时接管键内部映射的原始键序、标量引号风格与流式风格，
// 仅保存结构元数据（键名与 yaml.Style 枚举值），绝不含任何凭据或业务值（M4b §4 #1）。
type YAMLFormatNode struct {
	Keys      []string                   `json:"keys,omitempty"`
	Style     uint32                     `json:"style,omitempty"`
	KeyStyles map[string]uint32          `json:"key_styles,omitempty"`
	Children  map[string]*YAMLFormatNode `json:"children,omitempty"`
	Items     []*YAMLFormatNode          `json:"items,omitempty"`
}

// ImportLayout 记录导入现有 config.yaml 时 5 个接管键内部的映射键序、空键占位与标量风格，
// 使导入后首次预览 Plan 为 noop、且后续局部修改时未改动对象保持原始键序（M4b §4 #1）。
type ImportLayout struct {
	// EmptySections 记录原文件中显式存在但为空的接管键及其原始空字面量（如 "proxies": "[]", "rule-providers": "{}"）。
	EmptySections map[string]string          `json:"empty_sections,omitempty"`
	ManualNodes   map[string]*YAMLFormatNode `json:"manual_nodes,omitempty"`
	Providers     map[string]*YAMLFormatNode `json:"providers,omitempty"`
	Groups        map[string]*YAMLFormatNode `json:"groups,omitempty"`
	RuleProviders map[string]*YAMLFormatNode `json:"rule_providers,omitempty"`
	RuleStyles    map[string]uint32          `json:"rule_styles,omitempty"`
}

// ExtractImportLayout 从原始 config.yaml 字节中提取 5 个接管键的键序、空键占位与格式风格（纯结构，不含敏感值）。
func ExtractImportLayout(configYAML []byte) *ImportLayout {
	body := bytes.TrimPrefix(configYAML, []byte{0xEF, 0xBB, 0xBF})
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	root := doc.Content[0]
	layout := &ImportLayout{
		EmptySections: make(map[string]string),
		ManualNodes:   make(map[string]*YAMLFormatNode),
		Providers:     make(map[string]*YAMLFormatNode),
		Groups:        make(map[string]*YAMLFormatNode),
		RuleProviders: make(map[string]*YAMLFormatNode),
		RuleStyles:    make(map[string]uint32),
	}

	for i := 0; i+1 < len(root.Content); i += 2 {
		key := strings.TrimSpace(root.Content[i].Value)
		val := root.Content[i+1]

		switch key {
		case "proxies":
			if isYAMLNodeEmptySection(val) {
				layout.EmptySections[key] = emptySectionLiteral(val, "[]")
				continue
			}
			if val.Kind == yaml.SequenceNode {
				for _, item := range val.Content {
					if item.Kind != yaml.MappingNode {
						continue
					}
					if name := mappingStringValue(item, "name"); name != "" {
						layout.ManualNodes[name] = extractYAMLFormatNode(item)
					}
				}
			}
		case "proxy-providers":
			if isYAMLNodeEmptySection(val) {
				layout.EmptySections[key] = emptySectionLiteral(val, "{}")
				continue
			}
			if val.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(val.Content); j += 2 {
					pName := strings.TrimSpace(val.Content[j].Value)
					if pName != "" {
						layout.Providers[pName] = extractYAMLFormatNode(val.Content[j+1])
					}
				}
			}
		case "proxy-groups":
			if isYAMLNodeEmptySection(val) {
				layout.EmptySections[key] = emptySectionLiteral(val, "[]")
				continue
			}
			if val.Kind == yaml.SequenceNode {
				for _, item := range val.Content {
					if item.Kind != yaml.MappingNode {
						continue
					}
					if name := mappingStringValue(item, "name"); name != "" {
						layout.Groups[name] = extractYAMLFormatNode(item)
					}
				}
			}
		case "rule-providers":
			if isYAMLNodeEmptySection(val) {
				layout.EmptySections[key] = emptySectionLiteral(val, "{}")
				continue
			}
			if val.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(val.Content); j += 2 {
					rpName := strings.TrimSpace(val.Content[j].Value)
					if rpName != "" {
						layout.RuleProviders[rpName] = extractYAMLFormatNode(val.Content[j+1])
					}
				}
			}
		case "rules":
			if isYAMLNodeEmptySection(val) {
				layout.EmptySections[key] = emptySectionLiteral(val, "[]")
				continue
			}
			if val.Kind == yaml.SequenceNode {
				for _, item := range val.Content {
					if item.Kind == yaml.ScalarNode && item.Style != 0 {
						raw := strings.TrimSpace(item.Value)
						if raw != "" {
							layout.RuleStyles[raw] = uint32(item.Style)
						}
					}
				}
			}
		}
	}

	if len(layout.EmptySections) == 0 {
		layout.EmptySections = nil
	}
	if len(layout.ManualNodes) == 0 {
		layout.ManualNodes = nil
	}
	if len(layout.Providers) == 0 {
		layout.Providers = nil
	}
	if len(layout.Groups) == 0 {
		layout.Groups = nil
	}
	if len(layout.RuleProviders) == 0 {
		layout.RuleProviders = nil
	}
	if len(layout.RuleStyles) == 0 {
		layout.RuleStyles = nil
	}
	return layout
}

func emptySectionLiteral(n *yaml.Node, fallback string) string {
	if n == nil {
		return fallback
	}
	switch n.Kind {
	case yaml.SequenceNode:
		return "[]"
	case yaml.MappingNode:
		return "{}"
	case yaml.ScalarNode:
		if n.Tag == "!!null" || strings.TrimSpace(n.Value) == "" {
			return ""
		}
	}
	return fallback
}

func mappingStringValue(m *yaml.Node, key string) string {
	if m == nil || m.Kind != yaml.MappingNode {
		return ""
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if strings.TrimSpace(m.Content[i].Value) == key {
			return strings.TrimSpace(m.Content[i+1].Value)
		}
	}
	return ""
}

func extractYAMLFormatNode(n *yaml.Node) *YAMLFormatNode {
	if n == nil {
		return nil
	}
	fn := &YAMLFormatNode{
		Style: uint32(n.Style),
	}
	switch n.Kind {
	case yaml.MappingNode:
		fn.Keys = make([]string, 0, len(n.Content)/2)
		fn.Children = make(map[string]*YAMLFormatNode, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			kNode := n.Content[i]
			vNode := n.Content[i+1]
			k := kNode.Value
			fn.Keys = append(fn.Keys, k)
			if kNode.Style != 0 {
				if fn.KeyStyles == nil {
					fn.KeyStyles = make(map[string]uint32)
				}
				fn.KeyStyles[k] = uint32(kNode.Style)
			}
			if child := extractYAMLFormatNode(vNode); child != nil && !isTrivialFormatNode(child) {
				fn.Children[k] = child
			}
		}
		if len(fn.Children) == 0 {
			fn.Children = nil
		}
	case yaml.SequenceNode:
		hasChild := false
		items := make([]*YAMLFormatNode, len(n.Content))
		for i, item := range n.Content {
			child := extractYAMLFormatNode(item)
			if child != nil && !isTrivialFormatNode(child) {
				items[i] = child
				hasChild = true
			}
		}
		if hasChild {
			fn.Items = items
		}
	}
	return fn
}

func isTrivialFormatNode(fn *YAMLFormatNode) bool {
	if fn == nil {
		return true
	}
	return fn.Style == 0 && len(fn.Keys) == 0 && len(fn.KeyStyles) == 0 && len(fn.Children) == 0 && len(fn.Items) == 0
}

// buildOrderedMapNodeWithFormat 优先按导入时记录的键序与风格输出映射，新增字段按 priorityKeys 与字典序排在后面（M4b §4 #1）。
func buildOrderedMapNodeWithFormat(m map[string]any, priorityKeys []string, fmtNode *YAMLFormatNode) *yaml.Node {
	node := &yaml.Node{Kind: yaml.MappingNode}
	if fmtNode != nil && fmtNode.Style != 0 {
		node.Style = yaml.Style(fmtNode.Style)
	}
	seen := make(map[string]bool, len(m))

	appendKV := func(k string) {
		v, ok := m[k]
		if !ok || seen[k] {
			return
		}
		seen[k] = true
		kNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}
		if fmtNode != nil && fmtNode.KeyStyles != nil {
			if st, ok := fmtNode.KeyStyles[k]; ok {
				kNode.Style = yaml.Style(st)
			}
		}
		var childFmt *YAMLFormatNode
		if fmtNode != nil && fmtNode.Children != nil {
			childFmt = fmtNode.Children[k]
		}
		node.Content = append(node.Content, kNode, buildValueNodeWithFormat(v, childFmt))
	}

	// 1. 先按导入时记录的原始键序输出
	if fmtNode != nil {
		for _, k := range fmtNode.Keys {
			appendKV(k)
		}
	}
	// 2. 再按固定 priorityKeys 顺序输出新增的已知字段
	for _, k := range priorityKeys {
		appendKV(k)
	}
	// 3. 剩余新增字段按字典序输出，确保编译确定性
	rest := make([]string, 0, len(m))
	for k := range m {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		appendKV(k)
	}
	return node
}

func buildValueNodeWithFormat(v any, fmtNode *YAMLFormatNode) *yaml.Node {
	switch x := v.(type) {
	case map[string]any:
		return buildOrderedMapNodeWithFormat(x, nil, fmtNode)
	case []string:
		seq := &yaml.Node{Kind: yaml.SequenceNode}
		if fmtNode != nil && fmtNode.Style != 0 {
			seq.Style = yaml.Style(fmtNode.Style)
		}
		for i, item := range x {
			sn := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: item}
			if fmtNode != nil && i < len(fmtNode.Items) && fmtNode.Items[i] != nil && fmtNode.Items[i].Style != 0 {
				sn.Style = yaml.Style(fmtNode.Items[i].Style)
			}
			seq.Content = append(seq.Content, sn)
		}
		return seq
	case []any:
		seq := &yaml.Node{Kind: yaml.SequenceNode}
		if fmtNode != nil && fmtNode.Style != 0 {
			seq.Style = yaml.Style(fmtNode.Style)
		}
		for i, item := range x {
			var itemFmt *YAMLFormatNode
			if fmtNode != nil && i < len(fmtNode.Items) {
				itemFmt = fmtNode.Items[i]
			}
			seq.Content = append(seq.Content, buildValueNodeWithFormat(item, itemFmt))
		}
		return seq
	default:
		var n yaml.Node
		if err := n.Encode(x); err != nil {
			n = yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: fmt.Sprint(x)}
		}
		if fmtNode != nil && fmtNode.Style != 0 && n.Kind == yaml.ScalarNode {
			// 仅对字符串标量应用引号风格，防止把数字/布尔误变为字符串。
			if n.Tag == "!!str" {
				n.Style = yaml.Style(fmtNode.Style)
			}
		}
		return &n
	}
}

func renderYAMLScalarInlineWithStyle(s string, style uint32) string {
	n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s, Style: yaml.Style(style)}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	_ = enc.Encode(n)
	_ = enc.Close()
	return strings.TrimSpace(buf.String())
}

// semanticEqualYAMLNode 对两个 yaml.Node 做语义等价比较（忽略键序、注释与引号/流式风格，严格比较值与数组顺序）。
func semanticEqualYAMLNode(a, b *yaml.Node) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	var va, vb any
	if err := a.Decode(&va); err != nil {
		return false
	}
	if err := b.Decode(&vb); err != nil {
		return false
	}
	return reflect.DeepEqual(normalizeDecodedYAMLValue(va), normalizeDecodedYAMLValue(vb))
}

func normalizeDecodedYAMLValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if isWeakNumericField(k) {
				if s, ok := val.(string); ok {
					if iv, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
						out[k] = iv
						continue
					}
				}
			}
			out[k] = normalizeDecodedYAMLValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = normalizeDecodedYAMLValue(item)
		}
		return out
	case int:
		return int64(x)
	case int64:
		return x
	case uint64:
		return int64(x)
	case float64:
		if float64(int64(x)) == x {
			return int64(x)
		}
		return x
	case json.Number:
		if iv, err := x.Int64(); err == nil {
			return iv
		}
		if fv, err := x.Float64(); err == nil {
			return fv
		}
		return x.String()
	default:
		return x
	}
}

// extractGroupNodesByNameFromRoot 从已解析的根映射节点提取 proxy-groups 的 组名 -> *yaml.Node 映射（零重复解析）。
func extractGroupNodesByNameFromRoot(root *yaml.Node) map[string]*yaml.Node {
	out := make(map[string]*yaml.Node)
	if root == nil || root.Kind != yaml.MappingNode {
		return out
	}
	seq := findYAMLMapValue(root, "proxy-groups")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return out
	}
	for _, item := range seq.Content {
		if item.Kind != yaml.MappingNode {
			continue
		}
		if name := mappingStringValue(item, "name"); name != "" {
			out[name] = item
		}
	}
	return out
}

// extractGroupNodesByName 解析 config.yaml 的 proxy-groups，返回 组名 -> 原始 *yaml.Node（供语义比较，M4b §4 #1）。
func extractGroupNodesByName(cfg []byte) map[string]*yaml.Node {
	if len(bytes.TrimSpace(cfg)) == 0 {
		return make(map[string]*yaml.Node)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(bytes.TrimPrefix(cfg, []byte{0xEF, 0xBB, 0xBF}), &doc); err != nil {
		return make(map[string]*yaml.Node)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return make(map[string]*yaml.Node)
	}
	return extractGroupNodesByNameFromRoot(doc.Content[0])
}

// semanticEqualManagedConfigs 判断两份 config.yaml 在除去受管 5 键内普通注释后的内容是否完全等价：
//  1. 全部非接管顶层键语义一致；
//  2. 5 个接管键语义一致、键序一致、空键存在性一致；
//  3. rules 中的 `# ohmynet:managed ...` 托管行（顺序与注释）逐条一致。
//
// 用于导入后立即预览时，若仅有 proxy-groups 等受管区内的普通注释差异，避免无意义的写盘与非空 Plan（M4b §4 #1）。
func semanticEqualManagedConfigs(curCfg, newCfg []byte) bool {
	if bytes.Equal(curCfg, newCfg) {
		return true
	}
	curRoot, curLines, err1 := parseRootMappingWithLines(curCfg)
	newRoot, newLines, err2 := parseRootMappingWithLines(newCfg)
	if err1 != nil || err2 != nil {
		return false
	}
	return semanticEqualManagedConfigsParsed(curRoot, curLines, newRoot, newLines)
}

func semanticEqualManagedConfigsParsed(curRoot *yaml.Node, curLines []string, newRoot *yaml.Node, newLines []string) bool {
	if curRoot == nil || newRoot == nil {
		return false
	}
	if curRoot == newRoot {
		return true
	}

	// 1. 比较全部顶层键（包括 5 个接管键空键存在性）
	curKeys := make(map[string]*yaml.Node, len(curRoot.Content)/2)
	for i := 0; i+1 < len(curRoot.Content); i += 2 {
		curKeys[curRoot.Content[i].Value] = curRoot.Content[i+1]
	}
	newKeys := make(map[string]*yaml.Node, len(newRoot.Content)/2)
	for i := 0; i+1 < len(newRoot.Content); i += 2 {
		newKeys[newRoot.Content[i].Value] = newRoot.Content[i+1]
	}
	if len(curKeys) != len(newKeys) {
		return false
	}
	for k, cv := range curKeys {
		nv, ok := newKeys[k]
		if !ok {
			return false
		}
		if !semanticEqualYAMLNode(cv, nv) {
			return false
		}
		// 对 5 个接管键同时校验映射键序一致（若用户真改了键序也保持一致；导入已保留原键序）
		if isManagedTopLevelKey(k) && !equalMappingKeyOrders(cv, nv) {
			return false
		}
	}

	// 2. 严格比较 rules 中的 `# ohmynet:managed` 托管标记行
	curManaged := extractManagedRuleLinesWithComments(curRoot, curLines)
	newManaged := extractManagedRuleLinesWithComments(newRoot, newLines)
	return equalStringSlices(curManaged, newManaged)
}

func isManagedTopLevelKey(k string) bool {
	for _, mk := range ManagedTopLevelKeys {
		if k == mk {
			return true
		}
	}
	return false
}

func equalMappingKeyOrders(a, b *yaml.Node) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Kind != b.Kind || len(a.Content) != len(b.Content) {
		return false
	}
	switch a.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(a.Content); i += 2 {
			if a.Content[i].Value != b.Content[i].Value {
				return false
			}
			if !equalMappingKeyOrders(a.Content[i+1], b.Content[i+1]) {
				return false
			}
		}
		return true
	case yaml.SequenceNode:
		for i := range a.Content {
			if !equalMappingKeyOrders(a.Content[i], b.Content[i]) {
				return false
			}
		}
		return true
	default:
		return true
	}
}

func extractManagedRuleLinesWithComments(root *yaml.Node, lines []string) []string {
	seq := findYAMLMapValue(root, "rules")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return nil
	}
	var out []string
	for _, item := range seq.Content {
		comment := ""
		if item.Line >= 1 && item.Line <= len(lines) {
			comment = extractInlineComment(lines[item.Line-1])
		}
		if ok, ob := parseManagedRuleComment(comment); ok {
			out = append(out, strings.TrimSpace(item.Value)+"|"+ob)
		}
	}
	return out
}
