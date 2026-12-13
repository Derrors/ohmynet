package managed

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

type rawLine struct {
	text string
	eol  string // "\r\n", "\n", or ""
}

// astLineIndex 预计算整棵 YAML AST 的升序去重节点行号索引，
// 将标量结束行计算中的下一个 AST 行号查询从 O(N) 整树 DFS 降为 O(log N) 二分查找。
type astLineIndex struct {
	lines []int
}

func buildASTLineIndex(root *yaml.Node) *astLineIndex {
	if root == nil {
		return &astLineIndex{}
	}
	var all []int
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n == nil {
			return
		}
		if n.Line > 0 {
			all = append(all, n.Line)
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	walk(root)
	if len(all) == 0 {
		return &astLineIndex{}
	}
	sort.Ints(all)
	uniq := all[:1]
	for _, l := range all[1:] {
		if l != uniq[len(uniq)-1] {
			uniq = append(uniq, l)
		}
	}
	return &astLineIndex{lines: uniq}
}

// nextLineAfter 返回严格大于 afterLine 且小于 limit 的最小 AST 节点行号；若不存在则返回 limit。
func (idx *astLineIndex) nextLineAfter(afterLine, limit int) int {
	if idx == nil || len(idx.lines) == 0 {
		return limit
	}
	pos := sort.SearchInts(idx.lines, afterLine+1)
	if pos < len(idx.lines) && idx.lines[pos] < limit {
		return idx.lines[pos]
	}
	return limit
}

// validateLineBreaks 拒绝会与 yaml.v3（libyaml）产生行号错位的非标准换行符（B1 要求 1）：
// 单独的 CR（\r 未紧跟 \n）、NEL（U+0085）、LS（U+2028）、PS（U+2029）。
func validateLineBreaks(body []byte) error {
	for i := 0; i < len(body); {
		b := body[i]
		if b == '\r' {
			if i+1 >= len(body) || body[i+1] != '\n' {
				return fmt.Errorf("%w: config contains standalone CR (\\r) line break; normalize line endings to LF or CRLF before managing", ErrUnsupportedYAML)
			}
			i += 2
			continue
		}
		if b < utf8.RuneSelf {
			i++
			continue
		}
		r, size := utf8.DecodeRune(body[i:])
		if r == 0x0085 || r == 0x2028 || r == 0x2029 {
			return fmt.Errorf("%w: config contains non-standard Unicode line-break character U+%04X; remove or escape it before managing", ErrUnsupportedYAML, r)
		}
		i += size
	}
	return nil
}

func parseSingleYAMLDoc(raw []byte) (*yaml.Node, []rawLine, string, error) {
	body := raw
	if bytes.HasPrefix(body, utf8BOM) {
		body = body[len(utf8BOM):]
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, nil, "\n", fmt.Errorf("%w: YAML config file is empty", ErrUnsupportedYAML)
	}
	if err := validateLineBreaks(body); err != nil {
		return nil, nil, "\n", err
	}

	dec := yaml.NewDecoder(bytes.NewReader(body))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, "\n", fmt.Errorf("%w: failed to parse YAML: %v", ErrUnsupportedYAML, err)
	}
	var second yaml.Node
	if err := dec.Decode(&second); !errors.Is(err, io.EOF) {
		return nil, nil, "\n", fmt.Errorf("%w: multi-document YAML is not supported", ErrUnsupportedYAML)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, "\n", fmt.Errorf("%w: YAML root must be a mapping", ErrUnsupportedYAML)
	}

	lines, defaultEOL := splitRawLines(string(body))
	return &doc, lines, defaultEOL, nil
}

func splitRawLines(s string) ([]rawLine, string) {
	var out []rawLine
	defaultEOL := "\n"
	sawCRLF := false
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			if i > start && s[i-1] == '\r' {
				sawCRLF = true
				out = append(out, rawLine{text: s[start : i-1], eol: "\r\n"})
			} else {
				out = append(out, rawLine{text: s[start:i], eol: "\n"})
			}
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, rawLine{text: s[start:], eol: ""})
	}
	if sawCRLF {
		defaultEOL = "\r\n"
	}
	return out, defaultEOL
}

func findMapKey(mapping *yaml.Node, key string) (*yaml.Node, *yaml.Node) {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		k := mapping.Content[i]
		v := mapping.Content[i+1]
		if k.Kind == yaml.ScalarNode && k.Value == key {
			return k, v
		}
	}
	return nil, nil
}

func isStoreSelectedEnabled(root *yaml.Node) bool {
	_, profileVal := findMapKey(root, "profile")
	return isMappingBoolTrue(profileVal, "store-selected")
}

func isMappingBoolTrue(m *yaml.Node, key string) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	_, v := findMapKey(m, key)
	if v == nil || v.Kind != yaml.ScalarNode {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(v.Value), "true")
}

func leadingWhitespace(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[:i]
}

func detectIndentStep(root *yaml.Node, lines []rawLine) string {
	if root != nil && root.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(root.Content); i += 2 {
			k := root.Content[i]
			v := root.Content[i+1]
			if k.Line < 1 || k.Line > len(lines) {
				continue
			}
			parentWS := leadingWhitespace(lines[k.Line-1].text)
			if v.Kind == yaml.MappingNode && len(v.Content) >= 2 && v.Style != yaml.FlowStyle {
				childLine := v.Content[0].Line
				if childLine >= 1 && childLine <= len(lines) {
					childWS := leadingWhitespace(lines[childLine-1].text)
					if len(childWS) > len(parentWS) && strings.HasPrefix(childWS, parentWS) {
						return childWS[len(parentWS):]
					}
				}
			}
			if v.Kind == yaml.SequenceNode && len(v.Content) >= 1 && v.Style != yaml.FlowStyle {
				childLine := v.Content[0].Line
				if childLine >= 1 && childLine <= len(lines) {
					childWS := leadingWhitespace(lines[childLine-1].text)
					if len(childWS) > len(parentWS) && strings.HasPrefix(childWS, parentWS) {
						return childWS[len(parentWS):]
					}
				}
			}
		}
	}
	return "  "
}

func detectSeqItemIndent(keyNode, seqVal *yaml.Node, lines []rawLine, indentStep string) string {
	if seqVal != nil && seqVal.Kind == yaml.SequenceNode && len(seqVal.Content) > 0 {
		first := seqVal.Content[0]
		if first.Line >= 1 && first.Line <= len(lines) {
			return leadingWhitespace(lines[first.Line-1].text)
		}
	}
	if keyNode != nil && keyNode.Line >= 1 && keyNode.Line <= len(lines) {
		return leadingWhitespace(lines[keyNode.Line-1].text) + indentStep
	}
	return indentStep
}

func detectMappingChildIndent(keyNode, mapVal *yaml.Node, lines []rawLine, indentStep string) string {
	if mapVal != nil && mapVal.Kind == yaml.MappingNode && len(mapVal.Content) >= 2 {
		firstKey := mapVal.Content[0]
		if firstKey.Line >= 1 && firstKey.Line <= len(lines) {
			return leadingWhitespace(lines[firstKey.Line-1].text)
		}
	}
	if keyNode != nil && keyNode.Line >= 1 && keyNode.Line <= len(lines) {
		return leadingWhitespace(lines[keyNode.Line-1].text) + indentStep
	}
	return indentStep
}

func endsWithUnterminatedBlockScalar(root *yaml.Node, lines []rawLine) bool {
	if root == nil || len(lines) == 0 || lines[len(lines)-1].eol != "" {
		return false
	}
	cur := root
	for cur != nil {
		switch cur.Kind {
		case yaml.MappingNode:
			if len(cur.Content) < 2 {
				return false
			}
			cur = cur.Content[len(cur.Content)-1]
		case yaml.SequenceNode:
			if len(cur.Content) == 0 {
				return false
			}
			cur = cur.Content[len(cur.Content)-1]
		case yaml.ScalarNode:
			return cur.Style == yaml.LiteralStyle || cur.Style == yaml.FoldedStyle
		default:
			return false
		}
	}
	return false
}

func seqEndLineIndex(keyNode, seqVal *yaml.Node, lines []rawLine, idx *astLineIndex) (int, error) {
	if seqVal != nil && seqVal.Kind == yaml.SequenceNode && len(seqVal.Content) > 0 {
		last := seqVal.Content[len(seqVal.Content)-1]
		return nodeEndLineIndex(keyNode, last, lines, idx)
	}
	if keyNode != nil && keyNode.Line >= 1 {
		return keyNode.Line - 1, nil
	}
	return len(lines) - 1, nil
}

// nodeEndLineIndex 精确计算 YAML 节点在原始行数组中的最后一行索引（0-based），
// 完整支持多行双引号标量、多行单引号标量、多行 plain 标量、块标量（|/>）与多行流式集合（B1 要求 2）。
func nodeEndLineIndex(keyNode, n *yaml.Node, lines []rawLine, idx *astLineIndex) (int, error) {
	endLine := 1
	if keyNode != nil && keyNode.Line > endLine {
		endLine = keyNode.Line
	}
	if n != nil {
		l, err := maxNodeLine(keyNode, n, lines, idx)
		if err != nil {
			return 0, err
		}
		if l > endLine {
			endLine = l
		}
	}
	if endLine < 1 {
		return 0, nil
	}
	if endLine > len(lines) {
		return len(lines) - 1, nil
	}
	return endLine - 1, nil
}

func maxNodeLine(parentKey, n *yaml.Node, lines []rawLine, idx *astLineIndex) (int, error) {
	if n == nil {
		return 0, nil
	}
	maxL := n.Line
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			v := n.Content[i+1]
			kl, err := maxNodeLine(k, k, lines, idx)
			if err != nil {
				return 0, err
			}
			if kl > maxL {
				maxL = kl
			}
			vl, err := maxNodeLine(k, v, lines, idx)
			if err != nil {
				return 0, err
			}
			if vl > maxL {
				maxL = vl
			}
		}
	} else {
		for _, c := range n.Content {
			cl, err := maxNodeLine(parentKey, c, lines, idx)
			if err != nil {
				return 0, err
			}
			if cl > maxL {
				maxL = cl
			}
		}
	}

	if n.Kind == yaml.ScalarNode && n.Line >= 1 && n.Line <= len(lines) {
		sl, err := scalarEndLine(parentKey, n, lines, idx)
		if err != nil {
			return 0, err
		}
		if sl > maxL {
			maxL = sl
		}
	}

	if (n.Kind == yaml.SequenceNode || n.Kind == yaml.MappingNode) && n.Style == yaml.FlowStyle && n.Line >= 1 && n.Line <= len(lines) {
		fl, err := flowCollectionEndLine(n, lines)
		if err != nil {
			return 0, err
		}
		if fl > maxL {
			maxL = fl
		}
	}
	return maxL, nil
}

// scalarEndLine 精确计算各类 YAML 标量（双引号、单引号、块标量、多行 plain 标量）在原始行中的结束行号（1-based）。
func scalarEndLine(parentKey, n *yaml.Node, lines []rawLine, idx *astLineIndex) (int, error) {
	startIdx := n.Line - 1
	if startIdx < 0 || startIdx >= len(lines) {
		return n.Line, nil
	}

	switch n.Style {
	case yaml.DoubleQuotedStyle:
		return scanDoubleQuotedEndLine(n.Line, n.Column, lines)
	case yaml.SingleQuotedStyle:
		return scanSingleQuotedEndLine(n.Line, n.Column, lines)
	case yaml.LiteralStyle, yaml.FoldedStyle:
		parentIndent := len(leadingWhitespace(lines[startIdx].text))
		if parentKey != nil && parentKey.Line >= 1 && parentKey.Line <= len(lines) && parentKey.Line <= n.Line {
			pkIndent := len(leadingWhitespace(lines[parentKey.Line-1].text))
			if pkIndent < parentIndent {
				parentIndent = pkIndent
			}
		}
		lastNonEmpty := n.Line
		for l := n.Line + 1; l <= len(lines); l++ {
			t := lines[l-1].text
			if strings.TrimSpace(t) == "" {
				continue
			}
			if len(leadingWhitespace(t)) <= parentIndent {
				break
			}
			lastNonEmpty = l
		}
		return lastNonEmpty, nil
	default:
		// Plain 标量：使用预计算的 AST 行号索引在 O(log N) 内定位下一个 AST 节点起始行，捕获所有合法续行（B1 要求 2）。
		nextNodeLine := idx.nextLineAfter(n.Line, len(lines)+1)
		startText := lines[startIdx].text
		startIndent := len(leadingWhitespace(startText))
		startsOnOwnLine := !strings.HasPrefix(strings.TrimLeft(startText, " \t"), "-") &&
			(parentKey == nil || parentKey.Line != n.Line)
		// 如果当前行有行尾注释，则 plain 标量不可能跨行继续
		if extractTrailingComment(startText) != "" {
			return n.Line, nil
		}
		endLine := n.Line
		for l := n.Line + 1; l < nextNodeLine && l <= len(lines); l++ {
			t := lines[l-1].text
			trimmed := strings.TrimSpace(t)
			if trimmed == "" {
				continue
			}
			if strings.HasPrefix(trimmed, "#") {
				break
			}
			indent := len(leadingWhitespace(t))
			if startsOnOwnLine {
				if indent < startIndent {
					break
				}
			} else if indent <= startIndent {
				break
			}
			endLine = l
			if extractTrailingComment(t) != "" {
				break
			}
		}
		return endLine, nil
	}
}

func scanDoubleQuotedEndLine(startLine, startCol int, lines []rawLine) (int, error) {
	bytePos, ok := runeColToByteOffset(lines[startLine-1].text, startCol-1)
	if !ok || bytePos >= len(lines[startLine-1].text) || lines[startLine-1].text[bytePos] != '"' {
		return 0, fmt.Errorf("%w: cannot locate opening double quote at line %d col %d", ErrUnsupportedYAML, startLine, startCol)
	}
	for l := startLine - 1; l < len(lines); l++ {
		text := lines[l].text
		i := 0
		if l == startLine-1 {
			i = bytePos + 1
		}
		escaped := false
		for ; i < len(text); i++ {
			c := text[i]
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				return l + 1, nil
			}
		}
		// 若行末是反斜杠（YAML 折行转义），转义作用于换行符本身，下一行首字符不再处于转义态。
	}
	return 0, fmt.Errorf("%w: unterminated double-quoted scalar starting at line %d", ErrUnsupportedYAML, startLine)
}

func scanSingleQuotedEndLine(startLine, startCol int, lines []rawLine) (int, error) {
	bytePos, ok := runeColToByteOffset(lines[startLine-1].text, startCol-1)
	if !ok || bytePos >= len(lines[startLine-1].text) || lines[startLine-1].text[bytePos] != '\'' {
		return 0, fmt.Errorf("%w: cannot locate opening single quote at line %d col %d", ErrUnsupportedYAML, startLine, startCol)
	}
	for l := startLine - 1; l < len(lines); l++ {
		text := lines[l].text
		i := 0
		if l == startLine-1 {
			i = bytePos + 1
		}
		for ; i < len(text); i++ {
			if text[i] == '\'' {
				if i+1 < len(text) && text[i+1] == '\'' {
					i++ // YAML 单引号内 '' 表示转义后的单个单引号
					continue
				}
				return l + 1, nil
			}
		}
	}
	return 0, fmt.Errorf("%w: unterminated single-quoted scalar starting at line %d", ErrUnsupportedYAML, startLine)
}

func flowCollectionEndLine(n *yaml.Node, lines []rawLine) (int, error) {
	openCh := byte('[')
	closeCh := byte(']')
	if n.Kind == yaml.MappingNode {
		openCh = '{'
		closeCh = '}'
	}
	startIdx := n.Line - 1
	bytePos, ok := runeColToByteOffset(lines[startIdx].text, n.Column-1)
	if !ok || bytePos >= len(lines[startIdx].text) || lines[startIdx].text[bytePos] != openCh {
		return 0, fmt.Errorf("%w: cannot locate flow collection delimiter %c at line %d col %d", ErrUnsupportedYAML, openCh, n.Line, n.Column)
	}

	depth := 0
	inSingle := false
	inDouble := false
	for l := startIdx; l < len(lines); l++ {
		text := lines[l].text
		i := 0
		if l == startIdx {
			i = bytePos
		}
		escaped := false
		for ; i < len(text); i++ {
			c := text[i]
			if inDouble {
				if escaped {
					escaped = false
					continue
				}
				if c == '\\' {
					escaped = true
					continue
				}
				if c == '"' {
					inDouble = false
				}
				continue
			}
			if inSingle {
				if c == '\'' {
					if i+1 < len(text) && text[i+1] == '\'' {
						i++
						continue
					}
					inSingle = false
				}
				continue
			}
			if c == '"' {
				inDouble = true
				continue
			}
			if c == '\'' {
				inSingle = true
				continue
			}
			if c == '#' && (i == 0 || text[i-1] == ' ' || text[i-1] == '\t') {
				break
			}
			if c == openCh {
				depth++
			} else if c == closeCh {
				depth--
				if depth == 0 {
					return l + 1, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("%w: unterminated flow collection starting at line %d", ErrUnsupportedYAML, n.Line)
}

func runeColToByteOffset(s string, runeCol int) (int, bool) {
	if runeCol < 0 {
		return 0, false
	}
	rIdx := 0
	for byteIdx := range s {
		if rIdx == runeCol {
			return byteIdx, true
		}
		rIdx++
	}
	if rIdx == runeCol {
		return len(s), true
	}
	return 0, false
}
