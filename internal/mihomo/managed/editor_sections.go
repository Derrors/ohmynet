package managed

import (
	"bytes"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// ProxyManagedKeys 定义代理配置全量接管的 5 个顶层键及其固定插入顺序。
var ProxyManagedKeys = []string{
	"proxies",
	"proxy-providers",
	"proxy-groups",
	"rule-providers",
	"rules",
}

var proxyManagedKeySet = map[string]bool{
	"proxies":         true,
	"proxy-providers": true,
	"proxy-groups":    true,
	"rule-providers":  true,
	"rules":           true,
}

// ReplaceSectionsResult 描述 5 个顶层键整体替换后的结果。
type ReplaceSectionsResult struct {
	BeforeSHA256 string
	AfterSHA256  string
	NewBytes     []byte
}

type keySpan struct {
	key      string
	startIdx int // 0-based inclusive
	endIdx   int // 0-based inclusive
}

// ReplaceTopLevelSections 在原始 YAML 字节上整体替换 5 个受管顶层键的值节点，
// 保证所有非接管顶层键（含注释、空行、CRLF、UTF-8 BOM、块标量等）字节原样保留。
//
// 行为约束：
//   - 拒绝多文档 YAML、流式根映射以及文档中任何 YAML 锚点/别名；
//   - 文件中存在的受管键在原位替换为新 YAML 块（若 sectionPresent[k]==false 则移除该键）；
//   - 文件中缺失但 sectionPresent[k]==true 的受管键：若文件末尾是无尾换行的块标量，
//     则插到首个顶层键之前，避免破坏末尾块标量的语义值；否则追加到文件末尾；
//   - 写回前强制执行双重不变量校验：所有非接管行文本与相对顺序完全一致 + 重解析后所有非接管顶层键语义完全一致。
func ReplaceTopLevelSections(raw []byte, desiredSections map[string]string, sectionPresent map[string]bool) (*ReplaceSectionsResult, error) {
	hasBOM := bytes.HasPrefix(raw, utf8BOM)
	doc, lines, defaultEOL, err := parseSingleYAMLDoc(raw)
	if err != nil {
		return nil, err
	}
	root := doc.Content[0]
	if root.Style == yaml.FlowStyle {
		return nil, fmt.Errorf("%w: flow-style root mapping is not supported", ErrUnsupportedYAML)
	}
	if hasAnyYAMLAnchorOrAlias(doc) {
		return nil, fmt.Errorf("%w: YAML anchors and aliases are not supported in managed proxy mode", ErrUnsupportedYAML)
	}
	lineIdx := buildASTLineIndex(root)

	existingSpans, firstTopKeyLineIdx, err := locateManagedTopLevelSpans(root, lines, lineIdx)
	if err != nil {
		return nil, err
	}
	sectionLines := buildDesiredSectionLines(desiredSections, sectionPresent, defaultEOL)

	spanByStart := make(map[int]keySpan, len(existingSpans))
	inReplacedSpan := make([]bool, len(lines))
	for _, sp := range existingSpans {
		spanByStart[sp.startIdx] = sp
		for idx := sp.startIdx; idx <= sp.endIdx; idx++ {
			inReplacedSpan[idx] = true
		}
	}

	var missingLines []rawLine
	for _, k := range ProxyManagedKeys {
		if _, exists := existingSpans[k]; exists {
			continue
		}
		if sl := sectionLines[k]; len(sl) > 0 {
			missingLines = append(missingLines, sl...)
		}
	}

	eofBlockScalar := endsWithUnterminatedBlockScalarAny(root, lines, lineIdx)
	prependMissing := len(missingLines) > 0 && eofBlockScalar && firstTopKeyLineIdx >= 0
	docEndLineIdx := -1
	if !prependMissing && len(missingLines) > 0 {
		docEndLineIdx = findDocumentEndInsertIndex(lines, inReplacedSpan)
	}

	newBytes := assembleReplacedSectionBytes(lines, spanByStart, inReplacedSpan, sectionLines, missingLines, firstTopKeyLineIdx, docEndLineIdx, prependMissing, hasBOM, defaultEOL)
	if err := verifyNonManagedSectionsInvariant(raw, newBytes, root, lines, lineIdx); err != nil {
		return nil, err
	}

	return &ReplaceSectionsResult{
		BeforeSHA256: SHA256Hex(raw),
		AfterSHA256:  SHA256Hex(newBytes),
		NewBytes:     newBytes,
	}, nil
}

// locateManagedTopLevelSpans 计算原有 5 个受管键的精确行范围，并校验每个受管键为单行键名且无重复顶层键。
func locateManagedTopLevelSpans(root *yaml.Node, lines []rawLine, lineIdx *astLineIndex) (map[string]keySpan, int, error) {
	existingSpans := make(map[string]keySpan)
	seenTopKeys := make(map[string]bool, len(root.Content)/2)
	firstTopKeyLineIdx := -1
	for i := 0; i+1 < len(root.Content); i += 2 {
		kNode := root.Content[i]
		vNode := root.Content[i+1]
		if firstTopKeyLineIdx < 0 && kNode.Line >= 1 {
			firstTopKeyLineIdx = kNode.Line - 1
		}
		keyName := kNode.Value
		if seenTopKeys[keyName] {
			return nil, -1, fmt.Errorf("%w: duplicate top-level key %q is not supported", ErrUnsupportedYAML, keyName)
		}
		seenTopKeys[keyName] = true
		if !proxyManagedKeySet[keyName] {
			continue
		}
		if err := validateSingleLineKey(keyName, kNode, lines, lineIdx); err != nil {
			return nil, -1, err
		}
		endIdx, err := nodeEndLineIndex(kNode, vNode, lines, lineIdx)
		if err != nil {
			return nil, -1, fmt.Errorf("%w: locate span for %s: %v", ErrUnsupportedYAML, keyName, err)
		}
		if kNode.Line < 1 || kNode.Line-1 > endIdx || endIdx >= len(lines) {
			return nil, -1, fmt.Errorf("%w: invalid line span for %s", ErrUnsupportedYAML, keyName)
		}
		existingSpans[keyName] = keySpan{
			key:      keyName,
			startIdx: kNode.Line - 1,
			endIdx:   endIdx,
		}
	}
	return existingSpans, firstTopKeyLineIdx, nil
}

func buildDesiredSectionLines(desiredSections map[string]string, sectionPresent map[string]bool, defaultEOL string) map[string][]rawLine {
	sectionLines := make(map[string][]rawLine, len(ProxyManagedKeys))
	for _, k := range ProxyManagedKeys {
		if !sectionPresent[k] {
			continue
		}
		text := strings.TrimRight(desiredSections[k], "\r\n")
		if strings.TrimSpace(text) == "" {
			continue
		}
		sectionLines[k] = splitSectionToRawLines(text, defaultEOL)
	}
	return sectionLines
}

// findDocumentEndInsertIndex 若文件末尾存在 YAML 文档结束标记 `...`，返回其行索引以便将缺失键插在其前。
func findDocumentEndInsertIndex(lines []rawLine, inReplacedSpan []bool) int {
	for i := len(lines) - 1; i >= 0; i-- {
		if inReplacedSpan[i] {
			continue
		}
		if isYAMLDocumentEndLine(lines[i].text) {
			return i
		}
		trimmed := strings.TrimSpace(lines[i].text)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			break
		}
	}
	return -1
}

func assembleReplacedSectionBytes(
	lines []rawLine,
	spanByStart map[int]keySpan,
	inReplacedSpan []bool,
	sectionLines map[string][]rawLine,
	missingLines []rawLine,
	firstTopKeyLineIdx, docEndLineIdx int,
	prependMissing, hasBOM bool,
	defaultEOL string,
) []byte {
	origHasTrailingEOL := len(lines) > 0 && lines[len(lines)-1].eol != ""
	type taggedLine struct {
		ln       rawLine
		inserted bool
	}
	var outLines []taggedLine
	appendTagged := func(items []rawLine, inserted bool) {
		for _, it := range items {
			outLines = append(outLines, taggedLine{ln: it, inserted: inserted})
		}
	}

	insertedMissing := false
	for i := 0; i < len(lines); i++ {
		if prependMissing && i == firstTopKeyLineIdx {
			appendTagged(missingLines, true)
			insertedMissing = true
		}
		if !prependMissing && !insertedMissing && docEndLineIdx >= 0 && i == docEndLineIdx {
			appendTagged(missingLines, true)
			insertedMissing = true
		}
		if sp, isStart := spanByStart[i]; isStart {
			if sl := sectionLines[sp.key]; len(sl) > 0 {
				appendTagged(sl, true)
			}
			i = sp.endIdx
			continue
		}
		if !inReplacedSpan[i] {
			outLines = append(outLines, taggedLine{ln: lines[i], inserted: false})
		}
	}

	if len(missingLines) > 0 && !insertedMissing {
		appendTagged(missingLines, true)
	}

	// 仅在必要处调整换行：
	// - 非末行若缺少换行符（例如原文件末行无换行且在其后追加了新段），补齐 defaultEOL；
	// - 绝不剥离幸存原始非接管行的原有换行符（避免末尾空行被吞掉导致行数变化）；
	// - 仅当末行是本次新插入的受管段行且原文件无尾换行时，去掉该末行换行。
	for i := 0; i < len(outLines); i++ {
		if i < len(outLines)-1 {
			if outLines[i].ln.eol == "" {
				outLines[i].ln.eol = defaultEOL
			}
		} else {
			if outLines[i].inserted && !origHasTrailingEOL {
				outLines[i].ln.eol = ""
			} else if outLines[i].inserted && outLines[i].ln.eol == "" {
				outLines[i].ln.eol = defaultEOL
			}
		}
	}

	var buf bytes.Buffer
	if hasBOM {
		buf.Write(utf8BOM)
	}
	for _, item := range outLines {
		buf.WriteString(item.ln.text)
		buf.WriteString(item.ln.eol)
	}
	return buf.Bytes()
}

// ExtractTopLevelSections 从一份 YAML 配置文件中精确提取指定的顶层键原始文本块（供历史快照按 5 键回滚使用）。
func ExtractTopLevelSections(raw []byte, keys []string) (map[string]string, map[string]bool, error) {
	doc, lines, _, err := parseSingleYAMLDoc(raw)
	if err != nil {
		return nil, nil, err
	}
	root := doc.Content[0]
	if hasAnyYAMLAnchorOrAlias(doc) {
		return nil, nil, fmt.Errorf("%w: YAML anchors and aliases are not supported", ErrUnsupportedYAML)
	}
	lineIdx := buildASTLineIndex(root)
	want := make(map[string]bool, len(keys))
	for _, k := range keys {
		want[k] = true
	}

	sections := make(map[string]string, len(keys))
	present := make(map[string]bool, len(keys))
	seenTop := make(map[string]bool, len(root.Content)/2)
	for i := 0; i+1 < len(root.Content); i += 2 {
		kNode := root.Content[i]
		vNode := root.Content[i+1]
		if seenTop[kNode.Value] {
			return nil, nil, fmt.Errorf("%w: duplicate top-level key %q is not supported", ErrUnsupportedYAML, kNode.Value)
		}
		seenTop[kNode.Value] = true
		if !want[kNode.Value] {
			continue
		}
		endIdx, err := nodeEndLineIndex(kNode, vNode, lines, lineIdx)
		if err != nil {
			return nil, nil, err
		}
		var b strings.Builder
		for idx := kNode.Line - 1; idx <= endIdx && idx < len(lines); idx++ {
			b.WriteString(lines[idx].text)
			if idx < endIdx {
				b.WriteByte('\n')
			}
		}
		sections[kNode.Value] = b.String()
		present[kNode.Value] = true
	}
	return sections, present, nil
}

func splitSectionToRawLines(text, defaultEOL string) []rawLine {
	parts := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := make([]rawLine, 0, len(parts))
	for _, p := range parts {
		out = append(out, rawLine{text: p, eol: defaultEOL})
	}
	return out
}

func isYAMLDocumentEndLine(line string) bool {
	if !strings.HasPrefix(line, "...") {
		return false
	}
	rest := line[3:]
	if rest == "" {
		return true
	}
	switch rest[0] {
	case ' ', '\t':
		trimmed := strings.TrimSpace(rest)
		return trimmed == "" || strings.HasPrefix(trimmed, "#")
	default:
		return false
	}
}

func hasAnyYAMLAnchorOrAlias(n *yaml.Node) bool {
	if n == nil {
		return false
	}
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return true
	}
	for _, c := range n.Content {
		if hasAnyYAMLAnchorOrAlias(c) {
			return true
		}
	}
	return false
}

// endsWithUnterminatedBlockScalarAny 检查文件最后一行是否无换行且属于任意 literal/folded 块标量（含嵌套在顶层键下）。
func endsWithUnterminatedBlockScalarAny(root *yaml.Node, lines []rawLine, idx *astLineIndex) bool {
	if len(lines) == 0 || lines[len(lines)-1].eol != "" {
		return false
	}
	if endsWithUnterminatedBlockScalar(root, lines) {
		return true
	}
	lastLineNum := len(lines)
	found := false
	var walk func(parentKey, n *yaml.Node)
	walk = func(parentKey, n *yaml.Node) {
		if n == nil || found {
			return
		}
		if n.Kind == yaml.ScalarNode && (n.Style == yaml.LiteralStyle || n.Style == yaml.FoldedStyle) {
			if endLine, err := scalarEndLine(parentKey, n, lines, idx); err == nil && endLine == lastLineNum {
				found = true
				return
			}
		}
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				walk(n.Content[i], n.Content[i+1])
			}
			return
		}
		for _, c := range n.Content {
			walk(parentKey, c)
		}
	}
	walk(nil, root)
	return found
}

// verifyNonManagedSectionsInvariant 验证替换 5 个受管顶层键前后：
//  1. 所有非接管行的文本逐行、逐字节、逐顺序完全相同（BOM 也相同）；
//  2. 重解析 YAML 后，所有非接管顶层键的语义值与键序完全相同。
func verifyNonManagedSectionsInvariant(beforeRaw, afterRaw []byte, beforeRoot *yaml.Node, beforeLines []rawLine, beforeIdx *astLineIndex) error {
	if bytes.HasPrefix(beforeRaw, utf8BOM) != bytes.HasPrefix(afterRaw, utf8BOM) {
		return fmt.Errorf("%w: UTF-8 BOM changed during section replacement", ErrEditInvariantViolation)
	}
	afterDoc, afterLines, _, err := parseSingleYAMLDoc(afterRaw)
	if err != nil {
		return fmt.Errorf("%w: output YAML failed to re-parse: %v", ErrEditInvariantViolation, err)
	}
	afterRoot := afterDoc.Content[0]
	afterIdx := buildASTLineIndex(afterRoot)

	beforeKept, err := extractNonManagedLineTexts(beforeRoot, beforeLines, beforeIdx)
	if err != nil {
		return fmt.Errorf("%w: extract before non-managed lines: %v", ErrEditInvariantViolation, err)
	}
	afterKept, err := extractNonManagedLineTexts(afterRoot, afterLines, afterIdx)
	if err != nil {
		return fmt.Errorf("%w: extract after non-managed lines: %v", ErrEditInvariantViolation, err)
	}
	if len(beforeKept) != len(afterKept) {
		return fmt.Errorf("%w: non-managed line count changed (%d -> %d)", ErrEditInvariantViolation, len(beforeKept), len(afterKept))
	}
	for i := range beforeKept {
		if beforeKept[i] != afterKept[i] {
			return fmt.Errorf("%w: non-managed line %d changed (%q -> %q)", ErrEditInvariantViolation, i, beforeKept[i], afterKept[i])
		}
	}

	beforeNonManaged := collectNonManagedNodes(beforeRoot)
	afterNonManaged := collectNonManagedNodes(afterRoot)
	if len(beforeNonManaged) != len(afterNonManaged) {
		return fmt.Errorf("%w: non-managed top-level key count changed (%d -> %d)", ErrEditInvariantViolation, len(beforeNonManaged), len(afterNonManaged))
	}
	for i := range beforeNonManaged {
		if beforeNonManaged[i].key != afterNonManaged[i].key {
			return fmt.Errorf("%w: non-managed top-level key order changed at %d (%q -> %q)", ErrEditInvariantViolation, i, beforeNonManaged[i].key, afterNonManaged[i].key)
		}
		if !yamlNodesSemanticEqual(beforeNonManaged[i].val, afterNonManaged[i].val) {
			return fmt.Errorf("%w: non-managed top-level key %q semantic value changed", ErrEditInvariantViolation, beforeNonManaged[i].key)
		}
	}
	return nil
}

func extractNonManagedLineTexts(root *yaml.Node, lines []rawLine, idx *astLineIndex) ([]string, error) {
	skip := make([]bool, len(lines))
	for i := 0; i+1 < len(root.Content); i += 2 {
		kNode := root.Content[i]
		vNode := root.Content[i+1]
		if !proxyManagedKeySet[kNode.Value] {
			continue
		}
		endIdx, err := nodeEndLineIndex(kNode, vNode, lines, idx)
		if err != nil {
			return nil, err
		}
		for idx := kNode.Line - 1; idx <= endIdx && idx < len(lines); idx++ {
			skip[idx] = true
		}
	}
	out := make([]string, 0, len(lines))
	for i, ln := range lines {
		if !skip[i] {
			out = append(out, ln.text)
		}
	}
	return out, nil
}

type kvNode struct {
	key string
	val *yaml.Node
}

func collectNonManagedNodes(root *yaml.Node) []kvNode {
	var out []kvNode
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := root.Content[i].Value
		if proxyManagedKeySet[k] {
			continue
		}
		out = append(out, kvNode{key: k, val: root.Content[i+1]})
	}
	return out
}

func yamlNodesSemanticEqual(a, b *yaml.Node) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case yaml.ScalarNode:
		return a.ShortTag() == b.ShortTag() && a.Value == b.Value
	case yaml.SequenceNode:
		if len(a.Content) != len(b.Content) {
			return false
		}
		for i := range a.Content {
			if !yamlNodesSemanticEqual(a.Content[i], b.Content[i]) {
				return false
			}
		}
		return true
	case yaml.MappingNode:
		if len(a.Content) != len(b.Content) {
			return false
		}
		bm := make(map[string]*yaml.Node, len(b.Content)/2)
		for i := 0; i+1 < len(b.Content); i += 2 {
			bm[b.Content[i].Value] = b.Content[i+1]
		}
		for i := 0; i+1 < len(a.Content); i += 2 {
			k := a.Content[i].Value
			bv, ok := bm[k]
			if !ok || !yamlNodesSemanticEqual(a.Content[i+1], bv) {
				return false
			}
		}
		return true
	default:
		return a.Value == b.Value
	}
}
