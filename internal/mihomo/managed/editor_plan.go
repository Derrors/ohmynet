package managed

import (
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// managedEditPlan 保存单次托管块编辑过程中只读文档解析信息与待应用的增量行编辑集合。
type managedEditPlan struct {
	root           *yaml.Node
	lines          []rawLine
	lineIdx        *astLineIndex
	defaultEOL     string
	indentStep     string
	eofBlockScalar bool

	deleteSet           map[int]bool
	insertAfter         map[int][]rawLine
	appendAtEOF         []rawLine
	changes             []EntryChange
	warnings            []WarningItem
	beforeManaged       []ManagedItem
	effectiveDirectVals []string
}

// normalizeAndGroupDesiredEntries 过滤启用条目，校验并规范化值，再按类型分组排序。
func normalizeAndGroupDesiredEntries(desiredEntries []Entry) (map[string][]Entry, error) {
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
	return desiredByKind, nil
}

// buildNewManagedEntryLines 构造新建托管段时的条目行及对应新增变更记录。
func buildNewManagedEntryLines(kind string, desired []Entry, itemIndent, defaultEOL string) ([]rawLine, []EntryChange) {
	lines := make([]rawLine, 0, len(desired))
	changes := make([]EntryChange, 0, len(desired))
	sec := SectionForKind(kind)
	for _, d := range desired {
		lines = append(lines, rawLine{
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
	return lines, changes
}

// planRuleDirectSection 定位并规划 rules 顶层段中的 rule_direct 托管编辑（插到列表最前；proxy_mode=full 时跳过）。
func (p *managedEditPlan) planRuleDirectSection(rulesDesired []Entry, skipRules bool) error {
	if skipRules {
		return nil
	}
	for _, e := range rulesDesired {
		p.effectiveDirectVals = append(p.effectiveDirectVals, e.Value)
	}

	rulesKey, rulesVal := findMapKey(p.root, "rules")
	if rulesKey != nil && (len(rulesDesired) > 0 || hasManagedInSeqNode(rulesVal, KindRuleDirect, p.lines, p.lineIdx)) {
		if err := validateTargetNode("rules", rulesKey, rulesVal, p.lines, p.lineIdx); err != nil {
			return err
		}
		managedInFile, unmanagedEquiv := inspectSectionSequence(KindRuleDirect, rulesVal, p.lines, p.lineIdx)
		p.beforeManaged = append(p.beforeManaged, managedInFile...)

		filteredDesired := filterUnmanagedDuplicates(KindRuleDirect, rulesDesired, unmanagedEquiv, &p.warnings)

		// 检查是否已在最前面且与期望完全一致（幂等）
		if !isRuleDirectExactTopMatch(rulesVal, managedInFile, filteredDesired) {
			p.changes = append(p.changes, diffManagedEntries(KindRuleDirect, managedInFile, filteredDesired)...)

			for _, m := range managedInFile {
				p.deleteSet[m.Line-1] = true
			}

			if len(filteredDesired) > 0 {
				itemIndent := detectSeqItemIndent(rulesKey, rulesVal, p.lines, p.indentStep)
				newLines := make([]rawLine, 0, len(filteredDesired))
				for _, d := range filteredDesired {
					newLines = append(newLines, rawLine{
						text: formatManagedLine(KindRuleDirect, itemIndent, d.Value, d.OwnedBy),
						eol:  p.defaultEOL,
					})
				}
				p.insertAfter[rulesKey.Line-1] = append(p.insertAfter[rulesKey.Line-1], newLines...)
			} else if len(unmanagedEquiv) == 0 && len(managedInFile) > 0 && isManagedSectionLine(p.lines[rulesKey.Line-1].text) {
				// 全部托管条目已删除，且该 rules: 键是由 ohmynet 自动新建的空段 -> 一并移除以逐字节恢复
				p.deleteSet[rulesKey.Line-1] = true
			}
		}
		return nil
	}

	if len(rulesDesired) > 0 {
		// rules: 不存在 -> 在文件末尾新建
		entryLines, entryChanges := buildNewManagedEntryLines(KindRuleDirect, rulesDesired, p.indentStep, p.defaultEOL)
		newLines := make([]rawLine, 0, len(entryLines)+1)
		newLines = append(newLines, rawLine{
			text: "rules: " + ManagedSectionMarker,
			eol:  p.defaultEOL,
		})
		newLines = append(newLines, entryLines...)
		p.changes = append(p.changes, entryChanges...)
		p.appendAtEOF = append(p.appendAtEOF, newLines...)
	}
	return nil
}

// planFakeIPFilterSection 定位 dns.fake-ip-filter，按 whitelist/常规模式规划托管行变更。
func (p *managedEditPlan) planFakeIPFilterSection(fakeDesired []Entry) error {
	dnsKey, dnsVal := findMapKey(p.root, "dns")
	if dnsKey != nil && (len(fakeDesired) > 0 || hasManagedInNestedSeq(dnsVal, "fake-ip-filter", KindFakeIPFilter, p.lines, p.lineIdx)) {
		if err := validateParentMapping("dns", dnsKey, dnsVal, p.lines, p.lineIdx); err != nil {
			return err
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
		return p.planFakeIPWhitelistRemoval(dnsKey, dnsVal, fakeDesired)
	}
	return p.planFakeIPNormalSection(dnsKey, dnsVal, fakeDesired, enhancedMode)
}

// planFakeIPWhitelistRemoval 在 whitelist 模式下跳过新增、清理既有托管行并记录告警。
func (p *managedEditPlan) planFakeIPWhitelistRemoval(dnsKey, dnsVal *yaml.Node, fakeDesired []Entry) error {
	removedCount := 0
	if dnsVal != nil && dnsVal.Kind == yaml.MappingNode {
		fKey, fVal := findMapKey(dnsVal, "fake-ip-filter")
		if fKey != nil && hasManagedInSeqNode(fVal, KindFakeIPFilter, p.lines, p.lineIdx) {
			if err := validateTargetNode("dns.fake-ip-filter", fKey, fVal, p.lines, p.lineIdx); err != nil {
				return err
			}
			managedInFile, unmanagedEquiv := inspectSectionSequence(KindFakeIPFilter, fVal, p.lines, p.lineIdx)
			p.beforeManaged = append(p.beforeManaged, managedInFile...)

			for _, m := range managedInFile {
				p.deleteSet[m.Line-1] = true
				removedCount++
				p.changes = append(p.changes, EntryChange{
					Section:  SectionForKind(KindFakeIPFilter),
					Kind:     KindFakeIPFilter,
					Action:   "remove",
					Value:    m.Value,
					Rendered: m.Rendered,
					OwnedBy:  m.OwnedBy,
				})
			}
			if len(unmanagedEquiv) == 0 && len(managedInFile) > 0 && isManagedSectionLine(p.lines[fKey.Line-1].text) {
				p.deleteSet[fKey.Line-1] = true
				if len(dnsVal.Content) == 2 && isManagedSectionLine(p.lines[dnsKey.Line-1].text) {
					p.deleteSet[dnsKey.Line-1] = true
				}
			}
		}
	}
	if len(fakeDesired) > 0 || removedCount > 0 {
		p.warnings = append(p.warnings, WarningItem{
			Code: WarnFakeIPWhitelistSkipped,
			Params: map[string]any{
				"skipped_count": len(fakeDesired),
				"removed_count": removedCount,
			},
		})
	}
	return nil
}

// planFakeIPNormalSection 在非 whitelist 模式下更新已有 dns.fake-ip-filter 或按需新建子键/整段。
func (p *managedEditPlan) planFakeIPNormalSection(dnsKey, dnsVal *yaml.Node, fakeDesired []Entry, enhancedMode string) error {
	if len(fakeDesired) > 0 && !strings.EqualFold(enhancedMode, "fake-ip") {
		p.warnings = append(p.warnings, WarningItem{
			Code: WarnEnhancedModeNotFakeIP,
			Params: map[string]any{
				"mode": enhancedMode,
			},
		})
	}

	if dnsKey != nil && dnsVal != nil && dnsVal.Kind == yaml.MappingNode {
		fKey, fVal := findMapKey(dnsVal, "fake-ip-filter")
		if fKey != nil && (len(fakeDesired) > 0 || hasManagedInSeqNode(fVal, KindFakeIPFilter, p.lines, p.lineIdx)) {
			if err := validateTargetNode("dns.fake-ip-filter", fKey, fVal, p.lines, p.lineIdx); err != nil {
				return err
			}
			managedInFile, unmanagedEquiv := inspectSectionSequence(KindFakeIPFilter, fVal, p.lines, p.lineIdx)
			p.beforeManaged = append(p.beforeManaged, managedInFile...)

			filteredDesired := filterUnmanagedDuplicates(KindFakeIPFilter, fakeDesired, unmanagedEquiv, &p.warnings)
			itemIndent := detectSeqItemIndent(fKey, fVal, p.lines, p.indentStep)
			anchorLineIdx, anchorErr := seqEndLineIndex(fKey, fVal, p.lines, p.lineIdx)
			if anchorErr != nil {
				return anchorErr
			}
			if p.eofBlockScalar && anchorLineIdx == len(p.lines)-1 {
				anchorLineIdx = fKey.Line - 1
			}
			secChanges, removedAll := applyAppendSectionEdits(KindFakeIPFilter, managedInFile, filteredDesired, itemIndent, p.defaultEOL, anchorLineIdx, p.deleteSet, p.insertAfter)
			p.changes = append(p.changes, secChanges...)

			if removedAll && len(unmanagedEquiv) == 0 && len(managedInFile) > 0 && isManagedSectionLine(p.lines[fKey.Line-1].text) {
				p.deleteSet[fKey.Line-1] = true
				// 如果父级 dns: 也是 ohmynet 自动新建且只剩 fake-ip-filter 一个键，一并清理
				if len(dnsVal.Content) == 2 && isManagedSectionLine(p.lines[dnsKey.Line-1].text) {
					p.deleteSet[dnsKey.Line-1] = true
				}
			}
			return nil
		}
		if fKey == nil && len(fakeDesired) > 0 {
			// dns: 存在但缺少 fake-ip-filter -> 在 dns 映射末尾新建
			childIndent := detectMappingChildIndent(dnsKey, dnsVal, p.lines, p.indentStep)
			anchorLineIdx, anchorErr := nodeEndLineIndex(dnsKey, dnsVal, p.lines, p.lineIdx)
			if anchorErr != nil {
				return anchorErr
			}
			if p.eofBlockScalar && anchorLineIdx == len(p.lines)-1 {
				anchorLineIdx = dnsKey.Line - 1
			}
			entryLines, entryChanges := buildNewManagedEntryLines(KindFakeIPFilter, fakeDesired, childIndent+p.indentStep, p.defaultEOL)
			newLines := make([]rawLine, 0, len(entryLines)+1)
			newLines = append(newLines, rawLine{
				text: childIndent + "fake-ip-filter: " + ManagedSectionMarker,
				eol:  p.defaultEOL,
			})
			newLines = append(newLines, entryLines...)
			p.changes = append(p.changes, entryChanges...)
			p.insertAfter[anchorLineIdx] = append(p.insertAfter[anchorLineIdx], newLines...)
		}
		return nil
	}

	if dnsKey != nil && dnsVal != nil && dnsVal.Kind == yaml.ScalarNode && dnsVal.Tag == "!!null" {
		// 空的 dns: 块
		if len(fakeDesired) > 0 {
			childIndent := leadingWhitespace(p.lines[dnsKey.Line-1].text) + p.indentStep
			entryLines, entryChanges := buildNewManagedEntryLines(KindFakeIPFilter, fakeDesired, childIndent+p.indentStep, p.defaultEOL)
			newLines := make([]rawLine, 0, len(entryLines)+1)
			newLines = append(newLines, rawLine{
				text: childIndent + "fake-ip-filter: " + ManagedSectionMarker,
				eol:  p.defaultEOL,
			})
			newLines = append(newLines, entryLines...)
			p.changes = append(p.changes, entryChanges...)
			p.insertAfter[dnsKey.Line-1] = append(p.insertAfter[dnsKey.Line-1], newLines...)
		}
		return nil
	}

	if len(fakeDesired) > 0 {
		// dns: 整段不存在 -> 在末尾新建 dns: 和 fake-ip-filter:
		childIndent := p.indentStep
		entryLines, entryChanges := buildNewManagedEntryLines(KindFakeIPFilter, fakeDesired, p.indentStep+p.indentStep, p.defaultEOL)
		newLines := make([]rawLine, 0, len(entryLines)+2)
		newLines = append(newLines,
			rawLine{text: "dns: " + ManagedSectionMarker, eol: p.defaultEOL},
			rawLine{text: childIndent + "fake-ip-filter: " + ManagedSectionMarker, eol: p.defaultEOL},
		)
		newLines = append(newLines, entryLines...)
		p.changes = append(p.changes, entryChanges...)
		p.appendAtEOF = append(p.appendAtEOF, newLines...)
	}
	return nil
}

// planRouteExcludeSection 定位 tun.route-exclude-address，在 tun 启用时规划追加/清理，未启用时跳过并告警。
func (p *managedEditPlan) planRouteExcludeSection(routeDesired []Entry) error {
	tunKey, tunVal := findMapKey(p.root, "tun")
	tunEnabled := isMappingBoolTrue(tunVal, "enable")

	if !tunEnabled {
		if len(routeDesired) > 0 {
			p.warnings = append(p.warnings, WarningItem{Code: WarnTunDisabledSkipped})
		}
		if tunVal != nil && tunVal.Kind == yaml.MappingNode {
			if _, rVal := findMapKey(tunVal, "route-exclude-address"); rVal != nil && rVal.Kind == yaml.SequenceNode && rVal.Style != yaml.FlowStyle {
				managedInFile, _ := inspectManagedSequence(KindRouteExclude, rVal, p.lines, p.lineIdx)
				p.beforeManaged = append(p.beforeManaged, managedInFile...)
			}
		}
		return nil
	}

	if err := validateParentMapping("tun", tunKey, tunVal, p.lines, p.lineIdx); err != nil {
		if len(routeDesired) > 0 || hasManagedInNestedSeq(tunVal, "route-exclude-address", KindRouteExclude, p.lines, p.lineIdx) {
			return err
		}
	}
	rKey, rVal := findMapKey(tunVal, "route-exclude-address")
	if rKey != nil && (len(routeDesired) > 0 || hasManagedInSeqNode(rVal, KindRouteExclude, p.lines, p.lineIdx)) {
		if err := validateTargetNode("tun.route-exclude-address", rKey, rVal, p.lines, p.lineIdx); err != nil {
			return err
		}
		managedInFile, unmanagedEquiv := inspectSectionSequence(KindRouteExclude, rVal, p.lines, p.lineIdx)
		p.beforeManaged = append(p.beforeManaged, managedInFile...)

		filteredDesired := filterUnmanagedDuplicates(KindRouteExclude, routeDesired, unmanagedEquiv, &p.warnings)
		itemIndent := detectSeqItemIndent(rKey, rVal, p.lines, p.indentStep)
		anchorLineIdx, anchorErr := seqEndLineIndex(rKey, rVal, p.lines, p.lineIdx)
		if anchorErr != nil {
			return anchorErr
		}
		if p.eofBlockScalar && anchorLineIdx == len(p.lines)-1 {
			anchorLineIdx = rKey.Line - 1
		}
		secChanges, removedAll := applyAppendSectionEdits(KindRouteExclude, managedInFile, filteredDesired, itemIndent, p.defaultEOL, anchorLineIdx, p.deleteSet, p.insertAfter)
		p.changes = append(p.changes, secChanges...)

		if removedAll && len(unmanagedEquiv) == 0 && len(managedInFile) > 0 && isManagedSectionLine(p.lines[rKey.Line-1].text) {
			p.deleteSet[rKey.Line-1] = true
		}
		return nil
	}

	if rKey == nil && len(routeDesired) > 0 {
		childIndent := detectMappingChildIndent(tunKey, tunVal, p.lines, p.indentStep)
		anchorLineIdx, anchorErr := nodeEndLineIndex(tunKey, tunVal, p.lines, p.lineIdx)
		if anchorErr != nil {
			return anchorErr
		}
		if p.eofBlockScalar && anchorLineIdx == len(p.lines)-1 {
			anchorLineIdx = tunKey.Line - 1
		}
		entryLines, entryChanges := buildNewManagedEntryLines(KindRouteExclude, routeDesired, childIndent+p.indentStep, p.defaultEOL)
		newLines := make([]rawLine, 0, len(entryLines)+1)
		newLines = append(newLines, rawLine{
			text: childIndent + "route-exclude-address: " + ManagedSectionMarker,
			eol:  p.defaultEOL,
		})
		newLines = append(newLines, entryLines...)
		p.changes = append(p.changes, entryChanges...)
		p.insertAfter[anchorLineIdx] = append(p.insertAfter[anchorLineIdx], newLines...)
	}
	return nil
}

// buildEditedBytes 校验待删除行均含托管标记，并按原样换行与 UTF-8 BOM 渲染替换后的完整字节。
func (p *managedEditPlan) buildEditedBytes(hasBOM bool) ([]byte, error) {
	// 删除前硬核对：每一行在删除前都必须确认原始文本里带有合法托管行尾标记，否则立即中止。
	for idx := range p.deleteSet {
		if idx < 0 || idx >= len(p.lines) || !isRawLineManaged(p.lines[idx].text) {
			return nil, fmt.Errorf("%w: refusing to delete non-managed line %d", ErrEditInvariantViolation, idx+1)
		}
	}

	// 应用全部行删除与行插入（保留非托管行每一个原始字节）。
	// 当文件末尾是没有尾换行的 literal/folded 块标量时，不能在 EOF 补换行追加新顶级段
	// （否则会改变该块标量的解码值，多出一个尾换行）；改为插入到首个顶级键之前。
	prependAt := -1
	if p.eofBlockScalar && len(p.appendAtEOF) > 0 && len(p.root.Content) > 0 && p.root.Content[0].Line >= 1 {
		prependAt = p.root.Content[0].Line - 1
	}
	outBody := renderEditedLines(p.lines, p.deleteSet, p.insertAfter, p.appendAtEOF, prependAt, p.defaultEOL)
	if !hasBOM {
		return outBody, nil
	}
	outBytes := make([]byte, 0, len(utf8BOM)+len(outBody))
	outBytes = append(outBytes, utf8BOM...)
	outBytes = append(outBytes, outBody...)
	return outBytes, nil
}
