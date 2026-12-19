package managed

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"

	"gopkg.in/yaml.v3"
)

// EditResult 表示原始字节级托管编辑器对配置文件执行一次计算后的完整产物。
// 注意：NewBytes 仅在内存中用于原子写盘，绝不写入 Plan、审计或 HTTP 响应。
type EditResult struct {
	BeforeSHA256        string
	AfterSHA256         string
	NewBytes            []byte
	BeforeManaged       []ManagedItem
	AfterManaged        []ManagedItem
	Changes             []EntryChange
	Warnings            []WarningItem
	StoreSelected       bool
	EffectiveDirectVals []string // 写后校验所需确认存在于 GET /rules 的 rule_direct 域名列表
}

// InspectResult 表示只读解析配置文件得到的托管条目、哈希与配置元信息。
type InspectResult struct {
	SHA256        string
	ManagedItems  []ManagedItem
	StoreSelected bool
	Warnings      []WarningItem
}

// SHA256Hex 计算字节切片的 SHA-256 十六进制摘要。
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// StripManagedLinesBytes 返回去掉所有带 # ohmynet:managed / # ohmynet:managed-section 行尾标记后的原始字节，
// 供写回前不变量校验与回滚预览检测非托管手工修改行数使用。
func StripManagedLinesBytes(raw []byte) []byte {
	hasBOM := bytes.HasPrefix(raw, utf8BOM)
	body := raw
	if hasBOM {
		body = body[len(utf8BOM):]
	}
	lines, _ := splitRawLines(string(body))
	stripped := stripManagedLinesFromBody(lines)
	if !hasBOM {
		return stripped
	}
	out := make([]byte, 0, len(utf8BOM)+len(stripped))
	out = append(out, utf8BOM...)
	out = append(out, stripped...)
	return out
}

// InspectConfig 只读解析 mihomo 配置文件，提取带 # ohmynet:managed 标记的条目与哈希。
func InspectConfig(raw []byte) (*InspectResult, error) {
	doc, lines, _, err := parseSingleYAMLDoc(raw)
	if err != nil {
		return nil, err
	}
	root := doc.Content[0]
	return inspectConfigParsed(raw, root, lines, buildASTLineIndex(root)), nil
}

func inspectConfigParsed(raw []byte, root *yaml.Node, lines []rawLine, idx *astLineIndex) *InspectResult {
	var items []ManagedItem
	var warnings []WarningItem

	// rules
	if _, val := findMapKey(root, "rules"); val != nil && val.Kind == yaml.SequenceNode && val.Style != yaml.FlowStyle {
		parsed, _ := inspectManagedSequence(KindRuleDirect, val, lines, idx)
		items = append(items, parsed...)
	}
	// dns.fake-ip-filter
	if _, dnsVal := findMapKey(root, "dns"); dnsVal != nil && dnsVal.Kind == yaml.MappingNode {
		if _, val := findMapKey(dnsVal, "fake-ip-filter"); val != nil && val.Kind == yaml.SequenceNode && val.Style != yaml.FlowStyle {
			parsed, _ := inspectManagedSequence(KindFakeIPFilter, val, lines, idx)
			items = append(items, parsed...)
		}
	}
	// tun.route-exclude-address
	if _, tunVal := findMapKey(root, "tun"); tunVal != nil && tunVal.Kind == yaml.MappingNode {
		if _, val := findMapKey(tunVal, "route-exclude-address"); val != nil && val.Kind == yaml.SequenceNode && val.Style != yaml.FlowStyle {
			parsed, _ := inspectManagedSequence(KindRouteExclude, val, lines, idx)
			items = append(items, parsed...)
		}
	}

	sortManagedItems(items)
	return &InspectResult{
		SHA256:        SHA256Hex(raw),
		ManagedItems:  items,
		StoreSelected: isStoreSelectedEnabled(root),
		Warnings:      warnings,
	}
}

// EditOptions 控制托管块编辑器的可选行为（proxy_mode=full 时跳过 rules，由 proxy 编译器负责）。
type EditOptions struct {
	SkipRules bool
}

// EditConfigWithOptions 按可选配置执行托管块行级编辑。
func EditConfigWithOptions(raw []byte, desiredEntries []Entry, opts EditOptions) (*EditResult, error) {
	hasBOM := bytes.HasPrefix(raw, utf8BOM)
	doc, lines, defaultEOL, err := parseSingleYAMLDoc(raw)
	if err != nil {
		return nil, err
	}
	root := doc.Content[0]
	lineIdx := buildASTLineIndex(root)
	indentStep := detectIndentStep(root, lines)

	// 1. 规范化并按类型分组排序期望条目。
	desiredByKind, err := normalizeAndGroupDesiredEntries(desiredEntries)
	if err != nil {
		return nil, err
	}

	storeSelected := isStoreSelectedEnabled(root)
	warnings := []WarningItem{
		{Code: WarnReloadTunInterrupt},
	}
	if !storeSelected {
		warnings = append(warnings, WarningItem{Code: WarnStoreSelectedDisabled})
	}

	plan := &managedEditPlan{
		root:           root,
		lines:          lines,
		lineIdx:        lineIdx,
		defaultEOL:     defaultEOL,
		indentStep:     indentStep,
		eofBlockScalar: endsWithUnterminatedBlockScalar(root, lines),
		deleteSet:      make(map[int]bool),
		insertAfter:    make(map[int][]rawLine),
		warnings:       warnings,
	}

	// 2. 依次定位并合并三个受管区：rules、dns.fake-ip-filter、tun.route-exclude-address。
	if err := plan.planRuleDirectSection(desiredByKind[KindRuleDirect], opts.SkipRules); err != nil {
		return nil, err
	}
	if err := plan.planFakeIPFilterSection(desiredByKind[KindFakeIPFilter]); err != nil {
		return nil, err
	}
	if err := plan.planRouteExcludeSection(desiredByKind[KindRouteExclude]); err != nil {
		return nil, err
	}

	// 3. 渲染替换字节并执行写回前双重不变量校验。
	outBytes, err := plan.buildEditedBytes(hasBOM)
	if err != nil {
		return nil, err
	}

	// 写回前双重不变量校验（无任何特例）：
	// 1. 输入与输出的尾换行状态及各自去掉托管行（含 managed-section 段头）后剩余字节必须完全相等；
	// 2. 三个目标列表中非托管条目的值与顺序完全一致；
	// 3. 输出可被 yaml.v3 正常解析（复用已解析的 AST 与行切片生成 afterInspect，避免重复解析）。
	afterRoot, afterLines, err := verifyEditInvariants(raw, outBytes, root, lines)
	if err != nil {
		return nil, err
	}
	afterInspect := inspectConfigParsed(outBytes, afterRoot, afterLines, buildASTLineIndex(afterRoot))

	sortManagedItems(plan.beforeManaged)
	return &EditResult{
		BeforeSHA256:        SHA256Hex(raw),
		AfterSHA256:         afterInspect.SHA256,
		NewBytes:            outBytes,
		BeforeManaged:       plan.beforeManaged,
		AfterManaged:        afterInspect.ManagedItems,
		Changes:             plan.changes,
		Warnings:            plan.warnings,
		StoreSelected:       storeSelected,
		EffectiveDirectVals: plan.effectiveDirectVals,
	}, nil
}

// verifyEditInvariants 强制验证两项写回不变量（无任何特例）：
// 1. UTF-8 BOM 与尾换行状态不变，且输入与输出各自去掉托管行（含 managed-section 段头）后剩余字节完全相等；
// 2. 三个目标列表中非托管条目的值与顺序完全一致。
func verifyEditInvariants(origRaw, outRaw []byte, origRoot *yaml.Node, origLines []rawLine) (*yaml.Node, []rawLine, error) {
	if bytes.HasPrefix(origRaw, utf8BOM) != bytes.HasPrefix(outRaw, utf8BOM) {
		return nil, nil, fmt.Errorf("%w: UTF-8 BOM presence changed", ErrEditInvariantViolation)
	}

	afterDoc, afterLines, _, err := parseSingleYAMLDoc(outRaw)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: edited output is not valid YAML: %v", ErrEditInvariantViolation, err)
	}
	afterRoot := afterDoc.Content[0]

	origHasTrailingEOL := len(origLines) > 0 && origLines[len(origLines)-1].eol != ""
	outHasTrailingEOL := len(afterLines) > 0 && afterLines[len(afterLines)-1].eol != ""
	if origHasTrailingEOL != outHasTrailingEOL {
		return nil, nil, fmt.Errorf("%w: trailing newline presence changed (before=%v after=%v)",
			ErrEditInvariantViolation, origHasTrailingEOL, outHasTrailingEOL)
	}

	// 不变量 1：各自去掉带标记的托管行（含 managed-section 段头）后，剩余字节必须完全相等（移除 eofSepOK 特例）。
	origStripped := stripManagedLinesFromBody(origLines)
	outStripped := stripManagedLinesFromBody(afterLines)
	if !bytes.Equal(origStripped, outStripped) {
		return nil, nil, fmt.Errorf("%w: non-managed bytes changed between input and output", ErrEditInvariantViolation)
	}

	// 不变量 2：三个目标列表中非托管条目的值与顺序必须完全一致。
	for _, section := range []string{"rules", "dns.fake-ip-filter", "tun.route-exclude-address"} {
		beforeVals := extractUnmanagedSequenceSnapshot(origRoot, origLines, section)
		afterVals := extractUnmanagedSequenceSnapshot(afterRoot, afterLines, section)
		if !slices.Equal(beforeVals, afterVals) {
			return nil, nil, fmt.Errorf("%w: unmanaged entries in %s changed (before=%d after=%d)",
				ErrEditInvariantViolation, section, len(beforeVals), len(afterVals))
		}
	}

	return afterRoot, afterLines, nil
}

func extractUnmanagedSequenceSnapshot(root *yaml.Node, lines []rawLine, section string) []string {
	var seq *yaml.Node
	switch section {
	case "rules":
		_, seq = findMapKey(root, "rules")
	case "dns.fake-ip-filter":
		if _, dnsVal := findMapKey(root, "dns"); dnsVal != nil && dnsVal.Kind == yaml.MappingNode {
			_, seq = findMapKey(dnsVal, "fake-ip-filter")
		}
	case "tun.route-exclude-address":
		if _, tunVal := findMapKey(root, "tun"); tunVal != nil && tunVal.Kind == yaml.MappingNode {
			_, seq = findMapKey(tunVal, "route-exclude-address")
		}
	}
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return nil
	}
	out := make([]string, 0, len(seq.Content))
	for _, item := range seq.Content {
		if item.Line >= 1 && item.Line <= len(lines) && isRawLineManaged(lines[item.Line-1].text) {
			continue
		}
		out = append(out, fmt.Sprintf("%d:%s:%s", item.Kind, item.Tag, item.Value))
	}
	return out
}

func stripManagedLinesFromBody(lines []rawLine) []byte {
	hasTrailingEOL := len(lines) > 0 && lines[len(lines)-1].eol != ""
	kept := make([]rawLine, 0, len(lines))
	for _, ln := range lines {
		if isRawLineManaged(ln.text) {
			continue
		}
		kept = append(kept, ln)
	}
	if !hasTrailingEOL && len(kept) > 0 {
		// 若原文件本身不带末尾换行，且末尾的托管行已剥离，恢复剩余末行的无换行状态。
		kept[len(kept)-1].eol = ""
	}
	var buf bytes.Buffer
	for _, ln := range kept {
		buf.WriteString(ln.text)
		buf.WriteString(ln.eol)
	}
	return buf.Bytes()
}

func renderEditedLines(lines []rawLine, deleteSet map[int]bool, insertAfter map[int][]rawLine, appendAtEOF []rawLine, prependAt int, defaultEOL string) []byte {
	origHasTrailingEOL := len(lines) > 0 && lines[len(lines)-1].eol != ""

	outLines := make([]rawLine, 0, len(lines)+len(appendAtEOF))
	for i, ln := range lines {
		if prependAt == i && len(appendAtEOF) > 0 {
			outLines = append(outLines, appendAtEOF...)
		}
		if !deleteSet[i] {
			outLines = append(outLines, ln)
		}
		if ins := insertAfter[i]; len(ins) > 0 {
			outLines = append(outLines, ins...)
		}
	}
	if prependAt < 0 && len(appendAtEOF) > 0 {
		outLines = append(outLines, appendAtEOF...)
	}

	// 中间行缺失换行时补齐 defaultEOL；最后一行严格保持与原文件一致的尾换行状态
	// （原文件末尾无换行时，追加到末尾的最后一条托管行不带换行；删掉末尾托管行后剩余末行也同步去掉换行）。
	for i := 0; i < len(outLines); i++ {
		if i < len(outLines)-1 {
			if outLines[i].eol == "" {
				outLines[i].eol = defaultEOL
			}
		} else {
			if !origHasTrailingEOL {
				outLines[i].eol = ""
			} else if outLines[i].eol == "" {
				outLines[i].eol = defaultEOL
			}
		}
	}

	var buf bytes.Buffer
	for _, ln := range outLines {
		buf.WriteString(ln.text)
		buf.WriteString(ln.eol)
	}
	return buf.Bytes()
}

func filterUnmanagedDuplicates(kind string, desired []Entry, unmanagedEquiv map[string]string, warnings *[]WarningItem) []Entry {
	out := make([]Entry, 0, len(desired))
	sec := SectionForKind(kind)
	for _, d := range desired {
		canon := canonicalEquivKey(kind, RenderEntryValue(kind, d.Value))
		if orig, exists := unmanagedEquiv[canon]; exists {
			*warnings = append(*warnings, WarningItem{
				Code: WarnUnmanagedDuplicateSkip,
				Params: map[string]any{
					"section": sec,
					"entry":   orig,
				},
			})
			continue
		}
		out = append(out, d)
	}
	return out
}

func isRuleDirectExactTopMatch(seqVal *yaml.Node, managedInFile []ManagedItem, desired []Entry) bool {
	if len(managedInFile) != len(desired) {
		return false
	}
	if len(desired) == 0 {
		return true
	}
	if seqVal == nil || seqVal.Kind != yaml.SequenceNode || len(seqVal.Content) < len(desired) {
		return false
	}
	// 所有托管条目必须精确位于 rules: 列表最前面 [0..len(desired)-1] 且值与 owner 完全一致
	for i, d := range desired {
		node := seqVal.Content[i]
		m := managedInFile[i]
		if node.Line != m.Line {
			return false
		}
		if m.Value != d.Value || m.OwnedBy != d.OwnedBy {
			return false
		}
	}
	return true
}

func diffManagedEntries(kind string, current []ManagedItem, desired []Entry) []EntryChange {
	type key struct {
		value   string
		ownedBy string
	}
	curMap := make(map[key]int, len(current))
	for _, m := range current {
		curMap[key{m.Value, m.OwnedBy}]++
	}
	desMap := make(map[key]Entry, len(desired))
	for _, d := range desired {
		desMap[key{d.Value, d.OwnedBy}] = d
	}

	var out []EntryChange
	sec := SectionForKind(kind)

	for _, m := range current {
		k := key{m.Value, m.OwnedBy}
		if _, keep := desMap[k]; !keep {
			out = append(out, EntryChange{
				Section:  sec,
				Kind:     kind,
				Action:   "remove",
				Value:    m.Value,
				Rendered: m.Rendered,
				OwnedBy:  m.OwnedBy,
			})
		} else if curMap[k] > 1 {
			// 去重冗余的相同托管行
			curMap[k]--
			out = append(out, EntryChange{
				Section:  sec,
				Kind:     kind,
				Action:   "remove",
				Value:    m.Value,
				Rendered: m.Rendered,
				OwnedBy:  m.OwnedBy,
			})
		}
	}
	for _, d := range desired {
		k := key{d.Value, d.OwnedBy}
		if curMap[k] == 0 {
			out = append(out, EntryChange{
				Section:  sec,
				Kind:     kind,
				Action:   "add",
				Value:    d.Value,
				Rendered: RenderEntryValue(kind, d.Value),
				OwnedBy:  d.OwnedBy,
			})
		}
	}
	return out
}

func applyAppendSectionEdits(
	kind string,
	current []ManagedItem,
	desired []Entry,
	itemIndent, defaultEOL string,
	anchorLineIdx int,
	deleteSet map[int]bool,
	insertAfter map[int][]rawLine,
) ([]EntryChange, bool) {
	type key struct {
		value   string
		ownedBy string
	}
	desMap := make(map[key]Entry, len(desired))
	for _, d := range desired {
		desMap[key{d.Value, d.OwnedBy}] = d
	}

	kept := make(map[key]bool, len(desired))
	var changes []EntryChange
	sec := SectionForKind(kind)

	for _, m := range current {
		k := key{m.Value, m.OwnedBy}
		if _, want := desMap[k]; want && !kept[k] {
			kept[k] = true
			continue
		}
		deleteSet[m.Line-1] = true
		changes = append(changes, EntryChange{
			Section:  sec,
			Kind:     kind,
			Action:   "remove",
			Value:    m.Value,
			Rendered: m.Rendered,
			OwnedBy:  m.OwnedBy,
		})
	}

	var toAppend []rawLine
	for _, d := range desired {
		k := key{d.Value, d.OwnedBy}
		if kept[k] {
			continue
		}
		toAppend = append(toAppend, rawLine{
			text: formatManagedLine(kind, itemIndent, d.Value, d.OwnedBy),
			eol:  defaultEOL,
		})
		changes = append(changes, EntryChange{
			Section:  sec,
			Kind:     kind,
			Action:   "add",
			Value:    d.Value,
			Rendered: RenderEntryValue(kind, d.Value),
			OwnedBy:  d.OwnedBy,
		})
	}
	if len(toAppend) > 0 {
		insertAfter[anchorLineIdx] = append(insertAfter[anchorLineIdx], toAppend...)
	}

	removedAll := len(desired) == 0 && len(toAppend) == 0
	return changes, removedAll
}
