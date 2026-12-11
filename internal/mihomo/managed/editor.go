package managed

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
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
	var items []ManagedItem
	var warnings []WarningItem

	// rules
	if _, val := findMapKey(root, "rules"); val != nil && val.Kind == yaml.SequenceNode && val.Style != yaml.FlowStyle {
		parsed, _ := inspectManagedSequence(KindRuleDirect, val, lines, root)
		items = append(items, parsed...)
	}
	// dns.fake-ip-filter
	if _, dnsVal := findMapKey(root, "dns"); dnsVal != nil && dnsVal.Kind == yaml.MappingNode {
		if _, val := findMapKey(dnsVal, "fake-ip-filter"); val != nil && val.Kind == yaml.SequenceNode && val.Style != yaml.FlowStyle {
			parsed, _ := inspectManagedSequence(KindFakeIPFilter, val, lines, root)
			items = append(items, parsed...)
		}
	}
	// tun.route-exclude-address
	if _, tunVal := findMapKey(root, "tun"); tunVal != nil && tunVal.Kind == yaml.MappingNode {
		if _, val := findMapKey(tunVal, "route-exclude-address"); val != nil && val.Kind == yaml.SequenceNode && val.Style != yaml.FlowStyle {
			parsed, _ := inspectManagedSequence(KindRouteExclude, val, lines, root)
			items = append(items, parsed...)
		}
	}

	sortManagedItems(items)
	return &InspectResult{
		SHA256:        SHA256Hex(raw),
		ManagedItems:  items,
		StoreSelected: isStoreSelectedEnabled(root),
		Warnings:      warnings,
	}, nil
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
	if !opts.SkipRules && rulesKey != nil && (len(rulesDesired) > 0 || hasManagedInSeqNode(rulesVal, KindRuleDirect, lines, root)) {
		if err := validateTargetNode("rules", rulesKey, rulesVal, lines, root); err != nil {
			return nil, err
		}
	}
	if !opts.SkipRules && rulesKey != nil && (len(rulesDesired) > 0 || hasManagedInSeqNode(rulesVal, KindRuleDirect, lines, root)) {
		managedInFile, unmanagedEquiv := inspectSectionSequence(KindRuleDirect, rulesVal, lines, root)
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
	if dnsKey != nil && (len(fakeDesired) > 0 || hasManagedInNestedSeq(dnsVal, "fake-ip-filter", KindFakeIPFilter, lines, root)) {
		if err := validateParentMapping("dns", dnsKey, dnsVal, lines, root); err != nil {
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
			if fKey != nil && hasManagedInSeqNode(fVal, KindFakeIPFilter, lines, root) {
				if err := validateTargetNode("dns.fake-ip-filter", fKey, fVal, lines, root); err != nil {
					return nil, err
				}
				managedInFile, unmanagedEquiv := inspectSectionSequence(KindFakeIPFilter, fVal, lines, root)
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
			if fKey != nil && (len(fakeDesired) > 0 || hasManagedInSeqNode(fVal, KindFakeIPFilter, lines, root)) {
				if err := validateTargetNode("dns.fake-ip-filter", fKey, fVal, lines, root); err != nil {
					return nil, err
				}
				managedInFile, unmanagedEquiv := inspectSectionSequence(KindFakeIPFilter, fVal, lines, root)
				beforeManaged = append(beforeManaged, managedInFile...)

				filteredDesired := filterUnmanagedDuplicates(KindFakeIPFilter, fakeDesired, unmanagedEquiv, &warnings)
				itemIndent := detectSeqItemIndent(fKey, fVal, lines, indentStep)
				anchorLineIdx, anchorErr := seqEndLineIndex(fKey, fVal, lines, root)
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
				anchorLineIdx, anchorErr := nodeEndLineIndex(dnsKey, dnsVal, lines, root)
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
				managedInFile, _ := inspectManagedSequence(KindRouteExclude, rVal, lines, root)
				beforeManaged = append(beforeManaged, managedInFile...)
			}
		}
	} else {
		if err := validateParentMapping("tun", tunKey, tunVal, lines, root); err != nil {
			if len(routeDesired) > 0 || hasManagedInNestedSeq(tunVal, "route-exclude-address", KindRouteExclude, lines, root) {
				return nil, err
			}
		}
		rKey, rVal := findMapKey(tunVal, "route-exclude-address")
		if rKey != nil && (len(routeDesired) > 0 || hasManagedInSeqNode(rVal, KindRouteExclude, lines, root)) {
			if err := validateTargetNode("tun.route-exclude-address", rKey, rVal, lines, root); err != nil {
				return nil, err
			}
			managedInFile, unmanagedEquiv := inspectSectionSequence(KindRouteExclude, rVal, lines, root)
			beforeManaged = append(beforeManaged, managedInFile...)

			filteredDesired := filterUnmanagedDuplicates(KindRouteExclude, routeDesired, unmanagedEquiv, &warnings)
			itemIndent := detectSeqItemIndent(rKey, rVal, lines, indentStep)
			anchorLineIdx, anchorErr := seqEndLineIndex(rKey, rVal, lines, root)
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
			anchorLineIdx, anchorErr := nodeEndLineIndex(tunKey, tunVal, lines, root)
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
	// 3. 输出可被 yaml.v3 正常解析。
	if err := verifyEditInvariants(raw, outBytes, root, lines); err != nil {
		return nil, err
	}

	afterInspect, err := InspectConfig(outBytes)
	if err != nil {
		return nil, fmt.Errorf("edited yaml validation failed: %w", err)
	}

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
func verifyEditInvariants(origRaw, outRaw []byte, origRoot *yaml.Node, origLines []rawLine) error {
	if bytes.HasPrefix(origRaw, utf8BOM) != bytes.HasPrefix(outRaw, utf8BOM) {
		return fmt.Errorf("%w: UTF-8 BOM presence changed", ErrEditInvariantViolation)
	}

	afterDoc, afterLines, _, err := parseSingleYAMLDoc(outRaw)
	if err != nil {
		return fmt.Errorf("%w: edited output is not valid YAML: %v", ErrEditInvariantViolation, err)
	}
	afterRoot := afterDoc.Content[0]

	origHasTrailingEOL := len(origLines) > 0 && origLines[len(origLines)-1].eol != ""
	outHasTrailingEOL := len(afterLines) > 0 && afterLines[len(afterLines)-1].eol != ""
	if origHasTrailingEOL != outHasTrailingEOL {
		return fmt.Errorf("%w: trailing newline presence changed (before=%v after=%v)",
			ErrEditInvariantViolation, origHasTrailingEOL, outHasTrailingEOL)
	}

	// 不变量 1：各自去掉带标记的托管行（含 managed-section 段头）后，剩余字节必须完全相等（R5：移除 eofSepOK 特例）。
	origStripped := stripManagedLinesFromBody(origLines)
	outStripped := stripManagedLinesFromBody(afterLines)
	if !bytes.Equal(origStripped, outStripped) {
		return fmt.Errorf("%w: non-managed bytes changed between input and output", ErrEditInvariantViolation)
	}

	// 不变量 2：三个目标列表中非托管条目的值与顺序必须完全一致。
	for _, section := range []string{"rules", "dns.fake-ip-filter", "tun.route-exclude-address"} {
		beforeVals := extractUnmanagedSequenceSnapshot(origRoot, origLines, section)
		afterVals := extractUnmanagedSequenceSnapshot(afterRoot, afterLines, section)
		if !slices.Equal(beforeVals, afterVals) {
			return fmt.Errorf("%w: unmanaged entries in %s changed (before=%d after=%d)",
				ErrEditInvariantViolation, section, len(beforeVals), len(afterVals))
		}
	}

	return nil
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

func validateSingleLineKey(section string, keyNode *yaml.Node, lines []rawLine, root *yaml.Node) error {
	if keyNode == nil {
		return nil
	}
	endLine, err := maxNodeLine(keyNode, keyNode, lines, root)
	if err != nil {
		return fmt.Errorf("%w: %s key has unsupported multiline layout: %v", ErrUnsupportedYAML, section, err)
	}
	if endLine != keyNode.Line {
		return fmt.Errorf("%w: %s key spans multiple lines; please convert it to a single-line key before managing", ErrUnsupportedYAML, section)
	}
	return nil
}

func validateParentMapping(section string, keyNode, valNode *yaml.Node, lines []rawLine, root *yaml.Node) error {
	if keyNode != nil && (keyNode.Kind == yaml.AliasNode || keyNode.Anchor != "") {
		return fmt.Errorf("%w: %s uses YAML anchor or alias; please expand it before managing", ErrUnsupportedYAML, section)
	}
	if err := validateSingleLineKey(section, keyNode, lines, root); err != nil {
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

func validateTargetNode(section string, keyNode, valNode *yaml.Node, lines []rawLine, root *yaml.Node) error {
	if keyNode != nil && (keyNode.Kind == yaml.AliasNode || keyNode.Anchor != "") {
		return fmt.Errorf("%w: %s uses YAML anchor or alias; please expand it before managing", ErrUnsupportedYAML, section)
	}
	if err := validateSingleLineKey(section, keyNode, lines, root); err != nil {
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

func hasManagedInSeqNode(val *yaml.Node, kind string, lines []rawLine, root *yaml.Node) bool {
	if val == nil || val.Kind != yaml.SequenceNode || val.Style == yaml.FlowStyle {
		return false
	}
	items, _ := inspectManagedSequence(kind, val, lines, root)
	return len(items) > 0
}

func hasManagedInNestedSeq(parentMap *yaml.Node, childKey, kind string, lines []rawLine, root *yaml.Node) bool {
	if parentMap == nil || parentMap.Kind != yaml.MappingNode {
		return false
	}
	_, val := findMapKey(parentMap, childKey)
	return hasManagedInSeqNode(val, kind, lines, root)
}

func inspectSectionSequence(kind string, valNode *yaml.Node, lines []rawLine, root *yaml.Node) ([]ManagedItem, map[string]string) {
	if valNode == nil || valNode.Kind != yaml.SequenceNode {
		return nil, map[string]string{}
	}
	return inspectManagedSequence(kind, valNode, lines, root)
}

func inspectManagedSequence(kind string, seqNode *yaml.Node, lines []rawLine, root *yaml.Node) ([]ManagedItem, map[string]string) {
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
		if ok, owner := parseManagedMarker(rawComment); ok && isSingleLineSeqItem(item, lines, root) {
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

func isSingleLineSeqItem(item *yaml.Node, lines []rawLine, root *yaml.Node) bool {
	if item.Line < 1 || item.Line > len(lines) {
		return false
	}
	trimmed := strings.TrimLeft(lines[item.Line-1].text, " \t")
	if !strings.HasPrefix(trimmed, "-") {
		return false
	}
	endIdx, err := nodeEndLineIndex(nil, item, lines, root)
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

func seqEndLineIndex(keyNode, seqVal *yaml.Node, lines []rawLine, root *yaml.Node) (int, error) {
	if seqVal != nil && seqVal.Kind == yaml.SequenceNode && len(seqVal.Content) > 0 {
		last := seqVal.Content[len(seqVal.Content)-1]
		return nodeEndLineIndex(keyNode, last, lines, root)
	}
	if keyNode != nil && keyNode.Line >= 1 {
		return keyNode.Line - 1, nil
	}
	return len(lines) - 1, nil
}

// nodeEndLineIndex 精确计算 YAML 节点在原始行数组中的最后一行索引（0-based），
// 完整支持多行双引号标量、多行单引号标量、多行 plain 标量、块标量（|/>）与多行流式集合（B1 要求 2）。
func nodeEndLineIndex(keyNode, n *yaml.Node, lines []rawLine, root *yaml.Node) (int, error) {
	endLine := 1
	if keyNode != nil && keyNode.Line > endLine {
		endLine = keyNode.Line
	}
	if n != nil {
		l, err := maxNodeLine(keyNode, n, lines, root)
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

func maxNodeLine(parentKey, n *yaml.Node, lines []rawLine, root *yaml.Node) (int, error) {
	if n == nil {
		return 0, nil
	}
	maxL := n.Line
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			v := n.Content[i+1]
			kl, err := maxNodeLine(k, k, lines, root)
			if err != nil {
				return 0, err
			}
			if kl > maxL {
				maxL = kl
			}
			vl, err := maxNodeLine(k, v, lines, root)
			if err != nil {
				return 0, err
			}
			if vl > maxL {
				maxL = vl
			}
		}
	} else {
		for _, c := range n.Content {
			cl, err := maxNodeLine(parentKey, c, lines, root)
			if err != nil {
				return 0, err
			}
			if cl > maxL {
				maxL = cl
			}
		}
	}

	if n.Kind == yaml.ScalarNode && n.Line >= 1 && n.Line <= len(lines) {
		sl, err := scalarEndLine(parentKey, n, lines, root)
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
func scalarEndLine(parentKey, n *yaml.Node, lines []rawLine, root *yaml.Node) (int, error) {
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
		// Plain 标量：扫描直至下一个 AST 节点起始行之前，捕获所有合法续行（B1 要求 2）。
		nextNodeLine := nextASTNodeLineAfter(root, n.Line, len(lines)+1)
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

func nextASTNodeLineAfter(root *yaml.Node, afterLine, limit int) int {
	best := limit
	var walk func(node *yaml.Node)
	walk = func(node *yaml.Node) {
		if node == nil {
			return
		}
		if node.Line > afterLine && node.Line < best {
			best = node.Line
		}
		for _, c := range node.Content {
			walk(c)
		}
	}
	walk(root)
	return best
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
