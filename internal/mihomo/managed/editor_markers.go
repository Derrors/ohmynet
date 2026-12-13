package managed

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

func validateSingleLineKey(section string, keyNode *yaml.Node, lines []rawLine, idx *astLineIndex) error {
	if keyNode == nil {
		return nil
	}
	endLine, err := maxNodeLine(keyNode, keyNode, lines, idx)
	if err != nil {
		return fmt.Errorf("%w: %s key has unsupported multiline layout: %v", ErrUnsupportedYAML, section, err)
	}
	if endLine != keyNode.Line {
		return fmt.Errorf("%w: %s key spans multiple lines; please convert it to a single-line key before managing", ErrUnsupportedYAML, section)
	}
	return nil
}

func validateParentMapping(section string, keyNode, valNode *yaml.Node, lines []rawLine, idx *astLineIndex) error {
	if keyNode != nil && (keyNode.Kind == yaml.AliasNode || keyNode.Anchor != "") {
		return fmt.Errorf("%w: %s uses YAML anchor or alias; please expand it before managing", ErrUnsupportedYAML, section)
	}
	if err := validateSingleLineKey(section, keyNode, lines, idx); err != nil {
		return err
	}
	if valNode == nil {
		return nil
	}
	if valNode.Kind == yaml.AliasNode || valNode.Anchor != "" {
		return fmt.Errorf("%w: %s uses YAML anchor or alias; please expand it before managing", ErrUnsupportedYAML, section)
	}
	if valNode.Style == yaml.FlowStyle {
		return fmt.Errorf("%w: %s is in flow style; please convert it to block style before managing", ErrUnsupportedYAML, section)
	}
	if valNode.Kind == yaml.ScalarNode && valNode.Tag == "!!null" {
		return nil
	}
	if valNode.Kind != yaml.MappingNode {
		return fmt.Errorf("%w: %s must be a YAML mapping", ErrUnsupportedYAML, section)
	}
	for i := 0; i+1 < len(valNode.Content); i += 2 {
		if valNode.Content[i].Tag == "!!merge" || valNode.Content[i].Value == "<<" {
			return fmt.Errorf("%w: %s uses YAML merge key (<<); please expand it before managing", ErrUnsupportedYAML, section)
		}
	}
	return nil
}

func validateTargetNode(section string, keyNode, valNode *yaml.Node, lines []rawLine, idx *astLineIndex) error {
	if keyNode != nil && (keyNode.Kind == yaml.AliasNode || keyNode.Anchor != "") {
		return fmt.Errorf("%w: %s uses YAML anchor or alias; please expand it before managing", ErrUnsupportedYAML, section)
	}
	if err := validateSingleLineKey(section, keyNode, lines, idx); err != nil {
		return err
	}
	if valNode == nil {
		return nil
	}
	if valNode.Kind == yaml.AliasNode || valNode.Anchor != "" {
		return fmt.Errorf("%w: %s uses YAML anchor or alias; please expand it before managing", ErrUnsupportedYAML, section)
	}
	if valNode.Style == yaml.FlowStyle {
		return fmt.Errorf("%w: %s uses flow style list ([a, b]); please convert it to block style before managing", ErrUnsupportedYAML, section)
	}
	if valNode.Kind == yaml.ScalarNode && valNode.Tag == "!!null" {
		return nil
	}
	if valNode.Kind != yaml.SequenceNode {
		return fmt.Errorf("%w: %s must be a YAML block sequence", ErrUnsupportedYAML, section)
	}
	for _, item := range valNode.Content {
		if item.Kind == yaml.AliasNode || item.Anchor != "" {
			return fmt.Errorf("%w: %s contains an item with YAML anchor or alias; please expand it before managing", ErrUnsupportedYAML, section)
		}
	}
	return nil
}

func hasManagedInSeqNode(val *yaml.Node, kind string, lines []rawLine, idx *astLineIndex) bool {
	if val == nil || val.Kind != yaml.SequenceNode || val.Style == yaml.FlowStyle {
		return false
	}
	items, _ := inspectManagedSequence(kind, val, lines, idx)
	return len(items) > 0
}

func hasManagedInNestedSeq(parentMap *yaml.Node, childKey, kind string, lines []rawLine, idx *astLineIndex) bool {
	if parentMap == nil || parentMap.Kind != yaml.MappingNode {
		return false
	}
	_, val := findMapKey(parentMap, childKey)
	return hasManagedInSeqNode(val, kind, lines, idx)
}

func inspectSectionSequence(kind string, valNode *yaml.Node, lines []rawLine, idx *astLineIndex) ([]ManagedItem, map[string]string) {
	if valNode == nil || valNode.Kind != yaml.SequenceNode {
		return nil, map[string]string{}
	}
	return inspectManagedSequence(kind, valNode, lines, idx)
}

func inspectManagedSequence(kind string, seqNode *yaml.Node, lines []rawLine, idx *astLineIndex) ([]ManagedItem, map[string]string) {
	var managed []ManagedItem
	unmanagedEquiv := make(map[string]string)

	for _, item := range seqNode.Content {
		if item.Kind != yaml.ScalarNode {
			continue
		}
		// B1 要求 3：必须直接核对原始行文本尾部是否带有合法托管标记，绝不盲信 AST 的 LineComment。
		rawComment := ""
		if item.Line >= 1 && item.Line <= len(lines) {
			rawComment = extractTrailingComment(lines[item.Line-1].text)
		}
		if ok, owner := parseManagedMarker(rawComment); ok && isSingleLineSeqItem(item, lines, idx) {
			val := extractManagedEntryValue(kind, item.Value)
			managed = append(managed, ManagedItem{
				Section:  SectionForKind(kind),
				Kind:     kind,
				Value:    val,
				Rendered: item.Value,
				OwnedBy:  owner,
				Line:     item.Line,
			})
		} else {
			canon := canonicalEquivKey(kind, item.Value)
			if canon != "" {
				unmanagedEquiv[canon] = item.Value
			}
		}
	}
	return managed, unmanagedEquiv
}

func isSingleLineSeqItem(item *yaml.Node, lines []rawLine, idx *astLineIndex) bool {
	if item.Line < 1 || item.Line > len(lines) {
		return false
	}
	trimmed := strings.TrimLeft(lines[item.Line-1].text, " \t")
	if !strings.HasPrefix(trimmed, "-") {
		return false
	}
	endIdx, err := nodeEndLineIndex(nil, item, lines, idx)
	if err != nil {
		return false
	}
	return endIdx == item.Line-1
}

func parseManagedMarker(comment string) (bool, string) {
	c := strings.TrimSpace(comment)
	if c == ManagedMarkerPrefix {
		return true, ""
	}
	if strings.HasPrefix(c, ManagedMarkerPrefix+" ") || strings.HasPrefix(c, ManagedMarkerPrefix+"\t") {
		rest := strings.TrimSpace(strings.TrimPrefix(c, ManagedMarkerPrefix))
		if rest == "" {
			return true, ""
		}
		if strings.HasPrefix(rest, "owner=") {
			owner := strings.TrimSpace(strings.TrimPrefix(rest, "owner="))
			if owner != "" && !strings.ContainsAny(owner, " \t") {
				return true, owner
			}
		}
	}
	return false, ""
}

func isManagedSectionLine(lineText string) bool {
	return extractTrailingComment(lineText) == ManagedSectionMarker
}

func isRawLineManaged(lineText string) bool {
	if isManagedSectionLine(lineText) {
		return true
	}
	ok, _ := parseManagedMarker(extractTrailingComment(lineText))
	return ok
}

func extractTrailingComment(lineText string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(lineText); i++ {
		c := lineText[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble && c == '\\' {
			escaped = true
			continue
		}
		if !inDouble && c == '\'' {
			inSingle = !inSingle
			continue
		}
		if !inSingle && c == '"' {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && c == '#' && (i == 0 || lineText[i-1] == ' ' || lineText[i-1] == '\t') {
			return strings.TrimSpace(lineText[i:])
		}
	}
	return ""
}

func extractManagedEntryValue(kind, rendered string) string {
	v := strings.TrimSpace(rendered)
	switch kind {
	case KindRuleDirect:
		parts := strings.Split(v, ",")
		if len(parts) >= 3 && strings.EqualFold(strings.TrimSpace(parts[0]), "DOMAIN") && strings.EqualFold(strings.TrimSpace(parts[2]), "DIRECT") {
			return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parts[1]), "."))
		}
		return v
	case KindFakeIPFilter:
		return strings.ToLower(strings.TrimSuffix(v, "."))
	case KindRouteExclude:
		if _, norm, err := ValidateAndNormalizeEntry(KindRouteExclude, v); err == nil {
			return norm
		}
		return v
	default:
		return v
	}
}

func canonicalEquivKey(kind, raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	switch kind {
	case KindRuleDirect:
		parts := strings.Split(v, ",")
		if len(parts) < 3 {
			return ""
		}
		ruleType := strings.ToUpper(strings.TrimSpace(parts[0]))
		payload := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parts[1]), "."))
		target := strings.ToUpper(strings.TrimSpace(parts[2]))
		if ruleType == "DOMAIN" && target == "DIRECT" {
			return "DOMAIN," + payload + ",DIRECT"
		}
		return ""
	case KindFakeIPFilter:
		return strings.ToLower(strings.TrimSuffix(v, "."))
	case KindRouteExclude:
		if ip, err := netip.ParseAddr(v); err == nil {
			ip = ip.Unmap()
			bits := 32
			if ip.Is6() {
				bits = 128
			}
			return netip.PrefixFrom(ip, bits).String()
		}
		if pfx, err := netip.ParsePrefix(v); err == nil {
			return pfx.Masked().String()
		}
		return strings.ToLower(v)
	default:
		return v
	}
}

func formatManagedLine(kind, indent, normValue, ownedBy string) string {
	marker := ManagedMarkerPrefix
	if strings.TrimSpace(ownedBy) != "" {
		marker = fmt.Sprintf("%s owner=%s", ManagedMarkerPrefix, strings.TrimSpace(ownedBy))
	}
	switch kind {
	case KindRuleDirect:
		return fmt.Sprintf("%s- DOMAIN,%s,DIRECT %s", indent, normValue, marker)
	case KindFakeIPFilter:
		return fmt.Sprintf("%s- '%s' %s", indent, normValue, marker)
	case KindRouteExclude:
		return fmt.Sprintf("%s- %s %s", indent, normValue, marker)
	default:
		return fmt.Sprintf("%s- %s %s", indent, normValue, marker)
	}
}

func sortManagedItems(items []ManagedItem) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Kind != items[j].Kind {
			return items[i].Kind < items[j].Kind
		}
		if items[i].Value != items[j].Value {
			return items[i].Value < items[j].Value
		}
		return items[i].Line < items[j].Line
	})
}
