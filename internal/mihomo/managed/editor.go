package managed

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"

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
// 供写回前不变量校验（B1）与回滚预览检测非托管手工修改行数（M2）使用。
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

// EditOptions 控制托管块编辑器的可选行为（M4a A5：proxy_mode=full 时跳过 rules，由 proxy 编译器负责）。
type EditOptions struct {
	SkipRules bool
}

// EditConfig 使用 yaml.v3 AST 定位目标列表并在原始字节行上精确增删带标记的托管行（M3a §2.2 / B1）。
// 非托管行字节（含注释、缩进、引号、流式写法、锚点、CRLF 与 UTF-8 BOM）全部原样保留，
// 写回前强制执行双重不变量校验（去掉托管行后字节完全一致 + 三大目标列表非托管项值与顺序完全一致）。
func EditConfig(raw []byte, desiredEntries []Entry) (*EditResult, error) {
	return EditConfigWithOptions(raw, desiredEntries, EditOptions{})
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

	// 按类型拆分且只保留 enabled=true 的期望条目，先做规范化与排序。
	desiredByKind := map[string][]Entry{
		KindRuleDirect:   {},
		KindFakeIPFilter: {},
		KindRouteExclude: {},
	}
	for _, e := range desiredEntries {
		if !e.Enabled {
			continue
		}
		normKind, normVal, err := ValidateAndNormalizeEntry(e.Kind, e.Value)
		if err != nil {
			return nil, err
		}
		cp := e
		cp.Kind = normKind
		cp.Value = normVal
		desiredByKind[normKind] = append(desiredByKind[normKind], cp)
	}
	for k := range desiredByKind {
		sort.Slice(desiredByKind[k], func(i, j int) bool {
			if desiredByKind[k][i].Value != desiredByKind[k][j].Value {
				return desiredByKind[k][i].Value < desiredByKind[k][j].Value
			}
			return strings.TrimSpace(desiredByKind[k][i].OwnedBy) < strings.TrimSpace(desiredByKind[k][j].OwnedBy)
		})
	}

	storeSelected := isStoreSelectedEnabled(root)
	warnings := []WarningItem{
		{Code: WarnReloadTunInterrupt},
	}
	if !storeSelected {
		warnings = append(warnings, WarningItem{Code: WarnStoreSelectedDisabled})
	}

	deleteSet := make(map[int]bool)
	insertAfter := make(map[int][]rawLine)
	var changes []EntryChange
	var beforeManaged []ManagedItem
	var effectiveDirectVals []string
	var appendAtEOF []rawLine
	eofBlockScalar := endsWithUnterminatedBlockScalar(root, lines)

	// -------------------------------------------------------------------------
	// 1. rule_direct -> rules:（插到最前面，按 owner, value 排序；proxy_mode=full 时跳过，交由 proxy 编译器）
	// -------------------------------------------------------------------------
	rulesDesired := desiredByKind[KindRuleDirect]
	if !opts.SkipRules {
		for _, e := range rulesDesired {
			effectiveDirectVals = append(effectiveDirectVals, e.Value)
		}
	}
	rulesKey, rulesVal := findMapKey(root, "rules")
	if !opts.SkipRules && rulesKey != nil && (len(rulesDesired) > 0 || hasManagedInSeqNode(rulesVal, KindRuleDirect, lines, lineIdx)) {
		if err := validateTargetNode("rules", rulesKey, rulesVal, lines, lineIdx); err != nil {
			return nil, err
		}
	}
	if !opts.SkipRules && rulesKey != nil && (len(rulesDesired) > 0 || hasManagedInSeqNode(rulesVal, KindRuleDirect, lines, lineIdx)) {
		managedInFile, unmanagedEquiv := inspectSectionSequence(KindRuleDirect, rulesVal, lines, lineIdx)
		beforeManaged = append(beforeManaged, managedInFile...)

		filteredDesired := filterUnmanagedDuplicates(KindRuleDirect, rulesDesired, unmanagedEquiv, &warnings)

		// 检查是否已在最前面且与期望完全一致（幂等）
		if !isRuleDirectExactTopMatch(rulesVal, managedInFile, filteredDesired) {
			changes = append(changes, diffManagedEntries(KindRuleDirect, managedInFile, filteredDesired)...)

			for _, m := range managedInFile {
				deleteSet[m.Line-1] = true
			}

			if len(filteredDesired) > 0 {
				itemIndent := detectSeqItemIndent(rulesKey, rulesVal, lines, indentStep)
				newLines := make([]rawLine, 0, len(filteredDesired))
				for _, d := range filteredDesired {
					newLines = append(newLines, rawLine{
						text: formatManagedLine(KindRuleDirect, itemIndent, d.Value, d.OwnedBy),
						eol:  defaultEOL,
					})
				}
				insertAfter[rulesKey.Line-1] = append(insertAfter[rulesKey.Line-1], newLines...)
			} else if len(unmanagedEquiv) == 0 && len(managedInFile) > 0 && isManagedSectionLine(lines[rulesKey.Line-1].text) {
				// 全部托管条目已删除，且该 rules: 键是由 ohmynet 自动新建的空段 -> 一并移除以逐字节恢复
				deleteSet[rulesKey.Line-1] = true
			}
		}
	} else if !opts.SkipRules && len(rulesDesired) > 0 {
		// rules: 不存在 -> 在文件末尾新建
		newLines := make([]rawLine, 0, len(rulesDesired)+1)
		newLines = append(newLines, rawLine{
			text: "rules: " + ManagedSectionMarker,
			eol:  defaultEOL,
		})
		for _, d := range rulesDesired {
			newLines = append(newLines, rawLine{
				text: formatManagedLine(KindRuleDirect, indentStep, d.Value, d.OwnedBy),
				eol:  defaultEOL,
			})
			changes = append(changes, EntryChange{
				Section:  SectionForKind(KindRuleDirect),
				Kind:     KindRuleDirect,
				Action:   "add",
				Value:    d.Value,
				Rendered: RenderEntryValue(KindRuleDirect, d.Value),
				OwnedBy:  d.OwnedBy,
			})
		}
		appendAtEOF = append(appendAtEOF, newLines...)
	}

	// -------------------------------------------------------------------------
	// 2. fake_ip_filter -> dns.fake-ip-filter（追加到末尾）
	// -------------------------------------------------------------------------
	fakeDesired := desiredByKind[KindFakeIPFilter]
	dnsKey, dnsVal := findMapKey(root, "dns")
	if dnsKey != nil && (len(fakeDesired) > 0 || hasManagedInNestedSeq(dnsVal, "fake-ip-filter", KindFakeIPFilter, lines, lineIdx)) {
		if err := validateParentMapping("dns", dnsKey, dnsVal, lines, lineIdx); err != nil {
			return nil, err
		}
	}

	whitelistMode := false
	enhancedMode := ""
	if dnsVal != nil && dnsVal.Kind == yaml.MappingNode {
		if _, modeVal := findMapKey(dnsVal, "fake-ip-filter-mode"); modeVal != nil && modeVal.Kind == yaml.ScalarNode {
			if strings.EqualFold(strings.TrimSpace(modeVal.Value), "whitelist") {
				whitelistMode = true
			}
		}
		if _, emVal := findMapKey(dnsVal, "enhanced-mode"); emVal != nil && emVal.Kind == yaml.ScalarNode {
			enhancedMode = strings.TrimSpace(emVal.Value)
		}
	}

	if whitelistMode {
		// M1：whitelist 模式下，fake_ip_filter 期望集合视为空——不仅跳过新增，还必须删除文件中已有的托管行并给出告警。
		removedCount := 0
		if dnsVal != nil && dnsVal.Kind == yaml.MappingNode {
			fKey, fVal := findMapKey(dnsVal, "fake-ip-filter")
			if fKey != nil && hasManagedInSeqNode(fVal, KindFakeIPFilter, lines, lineIdx) {
				if err := validateTargetNode("dns.fake-ip-filter", fKey, fVal, lines, lineIdx); err != nil {
					return nil, err
				}
				managedInFile, unmanagedEquiv := inspectSectionSequence(KindFakeIPFilter, fVal, lines, lineIdx)
				beforeManaged = append(beforeManaged, managedInFile...)

				for _, m := range managedInFile {
					deleteSet[m.Line-1] = true
					removedCount++
					changes = append(changes, EntryChange{
						Section:  SectionForKind(KindFakeIPFilter),
						Kind:     KindFakeIPFilter,
						Action:   "remove",
						Value:    m.Value,
						Rendered: m.Rendered,
						OwnedBy:  m.OwnedBy,
					})
				}
				if len(unmanagedEquiv) == 0 && len(managedInFile) > 0 && isManagedSectionLine(lines[fKey.Line-1].text) {
					deleteSet[fKey.Line-1] = true
					if len(dnsVal.Content) == 2 && isManagedSectionLine(lines[dnsKey.Line-1].text) {
						deleteSet[dnsKey.Line-1] = true
					}
				}
			}
		}
		if len(fakeDesired) > 0 || removedCount > 0 {
			warnings = append(warnings, WarningItem{
				Code: WarnFakeIPWhitelistSkipped,
				Params: map[string]any{
					"skipped_count": len(fakeDesired),
					"removed_count": removedCount,
				},
			})
		}
	} else {
		if len(fakeDesired) > 0 && !strings.EqualFold(enhancedMode, "fake-ip") {
			warnings = append(warnings, WarningItem{
				Code: WarnEnhancedModeNotFakeIP,
				Params: map[string]any{
					"mode": enhancedMode,
				},
			})
		}

		if dnsKey != nil && dnsVal != nil && dnsVal.Kind == yaml.MappingNode {
			fKey, fVal := findMapKey(dnsVal, "fake-ip-filter")
			if fKey != nil && (len(fakeDesired) > 0 || hasManagedInSeqNode(fVal, KindFakeIPFilter, lines, lineIdx)) {
				if err := validateTargetNode("dns.fake-ip-filter", fKey, fVal, lines, lineIdx); err != nil {
					return nil, err
				}
				managedInFile, unmanagedEquiv := inspectSectionSequence(KindFakeIPFilter, fVal, lines, lineIdx)
				beforeManaged = append(beforeManaged, managedInFile...)

				filteredDesired := filterUnmanagedDuplicates(KindFakeIPFilter, fakeDesired, unmanagedEquiv, &warnings)
				itemIndent := detectSeqItemIndent(fKey, fVal, lines, indentStep)
				anchorLineIdx, anchorErr := seqEndLineIndex(fKey, fVal, lines, lineIdx)
				if anchorErr != nil {
					return nil, anchorErr
				}
				if eofBlockScalar && anchorLineIdx == len(lines)-1 {
					anchorLineIdx = fKey.Line - 1
				}
				secChanges, removedAll := applyAppendSectionEdits(KindFakeIPFilter, managedInFile, filteredDesired, itemIndent, defaultEOL, anchorLineIdx, deleteSet, insertAfter)
				changes = append(changes, secChanges...)

				if removedAll && len(unmanagedEquiv) == 0 && len(managedInFile) > 0 && isManagedSectionLine(lines[fKey.Line-1].text) {
					deleteSet[fKey.Line-1] = true
					// 如果父级 dns: 也是 ohmynet 自动新建且只剩 fake-ip-filter 一个键，一并清理
					if len(dnsVal.Content) == 2 && isManagedSectionLine(lines[dnsKey.Line-1].text) {
						deleteSet[dnsKey.Line-1] = true
					}
				}
			} else if fKey == nil && len(fakeDesired) > 0 {
				// dns: 存在但缺少 fake-ip-filter -> 在 dns 映射末尾新建
				childIndent := detectMappingChildIndent(dnsKey, dnsVal, lines, indentStep)
				itemIndent := childIndent + indentStep
				anchorLineIdx, anchorErr := nodeEndLineIndex(dnsKey, dnsVal, lines, lineIdx)
				if anchorErr != nil {
					return nil, anchorErr
				}
				if eofBlockScalar && anchorLineIdx == len(lines)-1 {
					anchorLineIdx = dnsKey.Line - 1
				}

				newLines := make([]rawLine, 0, len(fakeDesired)+1)
				newLines = append(newLines, rawLine{
					text: childIndent + "fake-ip-filter: " + ManagedSectionMarker,
					eol:  defaultEOL,
				})
				for _, d := range fakeDesired {
					newLines = append(newLines, rawLine{
						text: formatManagedLine(KindFakeIPFilter, itemIndent, d.Value, d.OwnedBy),
						eol:  defaultEOL,
					})
					changes = append(changes, EntryChange{
						Section:  SectionForKind(KindFakeIPFilter),
						Kind:     KindFakeIPFilter,
						Action:   "add",
						Value:    d.Value,
						Rendered: RenderEntryValue(KindFakeIPFilter, d.Value),
						OwnedBy:  d.OwnedBy,
					})
				}
				insertAfter[anchorLineIdx] = append(insertAfter[anchorLineIdx], newLines...)
			}
		} else if dnsKey != nil && dnsVal != nil && dnsVal.Kind == yaml.ScalarNode && dnsVal.Tag == "!!null" {
			// 空的 dns: 块
			if len(fakeDesired) > 0 {
				childIndent := leadingWhitespace(lines[dnsKey.Line-1].text) + indentStep
				itemIndent := childIndent + indentStep
				newLines := make([]rawLine, 0, len(fakeDesired)+1)
				newLines = append(newLines, rawLine{
					text: childIndent + "fake-ip-filter: " + ManagedSectionMarker,
					eol:  defaultEOL,
				})
				for _, d := range fakeDesired {
					newLines = append(newLines, rawLine{
						text: formatManagedLine(KindFakeIPFilter, itemIndent, d.Value, d.OwnedBy),
						eol:  defaultEOL,
					})
					changes = append(changes, EntryChange{
						Section:  SectionForKind(KindFakeIPFilter),
						Kind:     KindFakeIPFilter,
						Action:   "add",
						Value:    d.Value,
						Rendered: RenderEntryValue(KindFakeIPFilter, d.Value),
						OwnedBy:  d.OwnedBy,
					})
				}
				insertAfter[dnsKey.Line-1] = append(insertAfter[dnsKey.Line-1], newLines...)
			}
		} else if len(fakeDesired) > 0 {
			// dns: 整段不存在 -> 在末尾新建 dns: 和 fake-ip-filter:
			childIndent := indentStep
			itemIndent := indentStep + indentStep
			newLines := make([]rawLine, 0, len(fakeDesired)+2)
			newLines = append(newLines,
				rawLine{text: "dns: " + ManagedSectionMarker, eol: defaultEOL},
				rawLine{text: childIndent + "fake-ip-filter: " + ManagedSectionMarker, eol: defaultEOL},
			)
			for _, d := range fakeDesired {
				newLines = append(newLines, rawLine{
					text: formatManagedLine(KindFakeIPFilter, itemIndent, d.Value, d.OwnedBy),
					eol:  defaultEOL,
				})
				changes = append(changes, EntryChange{
					Section:  SectionForKind(KindFakeIPFilter),
					Kind:     KindFakeIPFilter,
					Action:   "add",
					Value:    d.Value,
					Rendered: RenderEntryValue(KindFakeIPFilter, d.Value),
					OwnedBy:  d.OwnedBy,
				})
			}
			appendAtEOF = append(appendAtEOF, newLines...)
		}
	}

	// -------------------------------------------------------------------------
	// 3. route_exclude -> tun.route-exclude-address（追加到末尾；tun 未启用时跳过并告警）
	// -------------------------------------------------------------------------
	routeDesired := desiredByKind[KindRouteExclude]
	tunKey, tunVal := findMapKey(root, "tun")
	tunEnabled := isMappingBoolTrue(tunVal, "enable")

	if !tunEnabled {
		if len(routeDesired) > 0 {
			warnings = append(warnings, WarningItem{Code: WarnTunDisabledSkipped})
		}
		if tunVal != nil && tunVal.Kind == yaml.MappingNode {
			if _, rVal := findMapKey(tunVal, "route-exclude-address"); rVal != nil && rVal.Kind == yaml.SequenceNode && rVal.Style != yaml.FlowStyle {
				managedInFile, _ := inspectManagedSequence(KindRouteExclude, rVal, lines, lineIdx)
				beforeManaged = append(beforeManaged, managedInFile...)
			}
		}
	} else {
		if err := validateParentMapping("tun", tunKey, tunVal, lines, lineIdx); err != nil {
			if len(routeDesired) > 0 || hasManagedInNestedSeq(tunVal, "route-exclude-address", KindRouteExclude, lines, lineIdx) {
				return nil, err
			}
		}
		rKey, rVal := findMapKey(tunVal, "route-exclude-address")
		if rKey != nil && (len(routeDesired) > 0 || hasManagedInSeqNode(rVal, KindRouteExclude, lines, lineIdx)) {
			if err := validateTargetNode("tun.route-exclude-address", rKey, rVal, lines, lineIdx); err != nil {
				return nil, err
			}
			managedInFile, unmanagedEquiv := inspectSectionSequence(KindRouteExclude, rVal, lines, lineIdx)
			beforeManaged = append(beforeManaged, managedInFile...)

			filteredDesired := filterUnmanagedDuplicates(KindRouteExclude, routeDesired, unmanagedEquiv, &warnings)
			itemIndent := detectSeqItemIndent(rKey, rVal, lines, indentStep)
			anchorLineIdx, anchorErr := seqEndLineIndex(rKey, rVal, lines, lineIdx)
			if anchorErr != nil {
				return nil, anchorErr
			}
			if eofBlockScalar && anchorLineIdx == len(lines)-1 {
				anchorLineIdx = rKey.Line - 1
			}
			secChanges, removedAll := applyAppendSectionEdits(KindRouteExclude, managedInFile, filteredDesired, itemIndent, defaultEOL, anchorLineIdx, deleteSet, insertAfter)
			changes = append(changes, secChanges...)

			if removedAll && len(unmanagedEquiv) == 0 && len(managedInFile) > 0 && isManagedSectionLine(lines[rKey.Line-1].text) {
				deleteSet[rKey.Line-1] = true
			}
		} else if rKey == nil && len(routeDesired) > 0 {
			childIndent := detectMappingChildIndent(tunKey, tunVal, lines, indentStep)
			itemIndent := childIndent + indentStep
			anchorLineIdx, anchorErr := nodeEndLineIndex(tunKey, tunVal, lines, lineIdx)
			if anchorErr != nil {
				return nil, anchorErr
			}
			if eofBlockScalar && anchorLineIdx == len(lines)-1 {
				anchorLineIdx = tunKey.Line - 1
			}

			newLines := make([]rawLine, 0, len(routeDesired)+1)
			newLines = append(newLines, rawLine{
				text: childIndent + "route-exclude-address: " + ManagedSectionMarker,
				eol:  defaultEOL,
			})
			for _, d := range routeDesired {
				newLines = append(newLines, rawLine{
					text: formatManagedLine(KindRouteExclude, itemIndent, d.Value, d.OwnedBy),
					eol:  defaultEOL,
				})
				changes = append(changes, EntryChange{
					Section:  SectionForKind(KindRouteExclude),
					Kind:     KindRouteExclude,
					Action:   "add",
					Value:    d.Value,
					Rendered: RenderEntryValue(KindRouteExclude, d.Value),
					OwnedBy:  d.OwnedBy,
				})
			}
			insertAfter[anchorLineIdx] = append(insertAfter[anchorLineIdx], newLines...)
		}
	}

	// B1 要求 3（删除前硬核对）：每一行在删除前都必须确认原始文本里带有合法托管行尾标记，否则立即中止。
	for idx := range deleteSet {
		if idx < 0 || idx >= len(lines) || !isRawLineManaged(lines[idx].text) {
			return nil, fmt.Errorf("%w: refusing to delete non-managed line %d", ErrEditInvariantViolation, idx+1)
		}
	}

	// 应用全部行删除与行插入（保留非托管行每一个原始字节）。
	// 当文件末尾是没有尾换行的 literal/folded 块标量时，不能在 EOF 补换行追加新顶级段
	// （否则会改变该块标量的解码值，多出一个尾换行）；改为插入到首个顶级键之前。
	prependAt := -1
	if eofBlockScalar && len(appendAtEOF) > 0 && len(root.Content) > 0 && root.Content[0].Line >= 1 {
		prependAt = root.Content[0].Line - 1
	}
	outBody := renderEditedLines(lines, deleteSet, insertAfter, appendAtEOF, prependAt, defaultEOL)
	var outBytes []byte
	if hasBOM {
		outBytes = make([]byte, 0, len(utf8BOM)+len(outBody))
		outBytes = append(outBytes, utf8BOM...)
		outBytes = append(outBytes, outBody...)
	} else {
		outBytes = outBody
	}

	// B1 要求 4（写回前双重不变量校验，R5 移除 eofSepOK 特例）：
	// 1. 输入与输出的尾换行状态及各自去掉托管行（含 managed-section 段头）后剩余字节必须完全相等；
	// 2. 三个目标列表中非托管条目的值与顺序完全一致；
	// 3. 输出可被 yaml.v3 正常解析（复用已解析的 AST 与行切片生成 afterInspect，避免重复解析）。
	afterRoot, afterLines, err := verifyEditInvariants(raw, outBytes, root, lines)
	if err != nil {
		return nil, err
	}
	afterInspect := inspectConfigParsed(outBytes, afterRoot, afterLines, buildASTLineIndex(afterRoot))

	sortManagedItems(beforeManaged)
	return &EditResult{
		BeforeSHA256:        SHA256Hex(raw),
		AfterSHA256:         afterInspect.SHA256,
		NewBytes:            outBytes,
		BeforeManaged:       beforeManaged,
		AfterManaged:        afterInspect.ManagedItems,
		Changes:             changes,
		Warnings:            warnings,
		StoreSelected:       storeSelected,
		EffectiveDirectVals: effectiveDirectVals,
	}, nil
}

// verifyEditInvariants 强制验证 B1/R5 要求的两项写回不变量（无任何特例）：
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

	// 不变量 1：各自去掉带标记的托管行（含 managed-section 段头）后，剩余字节必须完全相等（R5：移除 eofSepOK 特例）。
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
		// R5：若原文件本身不带末尾换行，且末尾的托管行已剥离，恢复剩余末行的无换行状态。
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

	// R5：中间行缺失换行时补齐 defaultEOL；最后一行严格保持与原文件一致的尾换行状态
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
