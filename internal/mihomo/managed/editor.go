package managed

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"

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
	Warnings            []string
	StoreSelected       bool
	EffectiveDirectVals []string // 写后校验所需确认存在于 GET /rules 的 rule_direct 域名列表
}

// InspectResult 表示只读解析配置文件得到的托管条目、哈希与配置元信息。
type InspectResult struct {
	SHA256        string
	ManagedItems  []ManagedItem
	StoreSelected bool
	Warnings      []string
}

// SHA256Hex 计算字节切片的 SHA-256 十六进制摘要。
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// InspectConfig 只读解析 mihomo 配置文件，提取带 # ohmynet:managed 标记的条目与哈希。
func InspectConfig(raw []byte) (*InspectResult, error) {
	doc, lines, _, err := parseSingleYAMLDoc(raw)
	if err != nil {
		return nil, err
	}
	root := doc.Content[0]
	var items []ManagedItem
	var warnings []string

	// rules
	if _, val := findMapKey(root, "rules"); val != nil && val.Kind == yaml.SequenceNode && val.Style != yaml.FlowStyle {
		parsed, _ := inspectManagedSequence(KindRuleDirect, val, lines)
		items = append(items, parsed...)
	}
	// dns.fake-ip-filter
	if _, dnsVal := findMapKey(root, "dns"); dnsVal != nil && dnsVal.Kind == yaml.MappingNode {
		if _, val := findMapKey(dnsVal, "fake-ip-filter"); val != nil && val.Kind == yaml.SequenceNode && val.Style != yaml.FlowStyle {
			parsed, _ := inspectManagedSequence(KindFakeIPFilter, val, lines)
			items = append(items, parsed...)
		}
	}
	// tun.route-exclude-address
	if _, tunVal := findMapKey(root, "tun"); tunVal != nil && tunVal.Kind == yaml.MappingNode {
		if _, val := findMapKey(tunVal, "route-exclude-address"); val != nil && val.Kind == yaml.SequenceNode && val.Style != yaml.FlowStyle {
			parsed, _ := inspectManagedSequence(KindRouteExclude, val, lines)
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

// EditConfig 使用 yaml.v3 AST 定位目标列表并在原始字节行上精确增删带标记的托管行（M3a §2.2）。
// 非托管行字节（含注释、缩进、引号、流式写法、锚点、CRLF 与 UTF-8 BOM）全部原样保留。
func EditConfig(raw []byte, desiredEntries []Entry) (*EditResult, error) {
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
			return desiredByKind[k][i].Value < desiredByKind[k][j].Value
		})
	}

	storeSelected := isStoreSelectedEnabled(root)
	warnings := []string{
		"重载配置会使 mihomo 重建监听器，开启 TUN 模式时将造成短暂断网",
	}
	if !storeSelected {
		warnings = append(warnings, "配置中 profile.store-selected 未开启，重载后策略组选择可能丢失；ohmynet 将在重载后尝试恢复")
	}

	deleteSet := make(map[int]bool)
	insertAfter := make(map[int][]rawLine)
	var changes []EntryChange
	var beforeManaged []ManagedItem
	var effectiveDirectVals []string

	var appendAtEOF []rawLine

	// -------------------------------------------------------------------------
	// 1. rule_direct -> rules:（插到最前面，按 value 排序）
	// -------------------------------------------------------------------------
	rulesDesired := desiredByKind[KindRuleDirect]
	for _, e := range rulesDesired {
		effectiveDirectVals = append(effectiveDirectVals, e.Value)
	}
	rulesKey, rulesVal := findMapKey(root, "rules")
	if rulesKey != nil && (len(rulesDesired) > 0 || hasManagedInSeqNode(rulesVal, KindRuleDirect, lines)) {
		if err := validateTargetNode("rules", rulesKey, rulesVal); err != nil {
			return nil, err
		}
	}
	if rulesKey != nil && (len(rulesDesired) > 0 || hasManagedInSeqNode(rulesVal, KindRuleDirect, lines)) {
		managedInFile, unmanagedEquiv := inspectSectionSequence(KindRuleDirect, rulesVal, lines)
		beforeManaged = append(beforeManaged, managedInFile...)

		filteredDesired := make([]Entry, 0, len(rulesDesired))
		for _, d := range rulesDesired {
			canon := canonicalEquivKey(KindRuleDirect, RenderEntryValue(KindRuleDirect, d.Value))
			if orig, exists := unmanagedEquiv[canon]; exists {
				warnings = append(warnings, fmt.Sprintf("rules 中已存在未标记的等价条目 %q（由用户管理），已跳过添加", orig))
				continue
			}
			filteredDesired = append(filteredDesired, d)
		}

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
	} else if len(rulesDesired) > 0 {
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
	if dnsKey != nil && (len(fakeDesired) > 0 || hasManagedInNestedSeq(dnsVal, "fake-ip-filter", KindFakeIPFilter, lines)) {
		if err := validateParentMapping("dns", dnsKey, dnsVal); err != nil {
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
		if len(fakeDesired) > 0 {
			warnings = append(warnings, "dns.fake-ip-filter-mode 为 whitelist，此模式下写入列表的域名反而会使用 fake-ip；已跳过所有 fake_ip_filter 托管条目")
		}
		// 即使跳过写入，仍需把现有文件里已有的 managed fake_ip_filter 计入 beforeManaged 供漂移/摘要参考
		if dnsVal != nil && dnsVal.Kind == yaml.MappingNode {
			if _, fVal := findMapKey(dnsVal, "fake-ip-filter"); fVal != nil && fVal.Kind == yaml.SequenceNode && fVal.Style != yaml.FlowStyle {
				managedInFile, _ := inspectManagedSequence(KindFakeIPFilter, fVal, lines)
				beforeManaged = append(beforeManaged, managedInFile...)
			}
		}
	} else {
		if len(fakeDesired) > 0 && !strings.EqualFold(enhancedMode, "fake-ip") {
			modeDesc := enhancedMode
			if modeDesc == "" {
				modeDesc = "未设置"
			}
			warnings = append(warnings, fmt.Sprintf("dns.enhanced-mode 当前为 %s（非 fake-ip），fake_ip_filter 托管条目将照常写入但当前不会生效", modeDesc))
		}

		if dnsKey != nil && dnsVal != nil && dnsVal.Kind == yaml.MappingNode {
			fKey, fVal := findMapKey(dnsVal, "fake-ip-filter")
			if fKey != nil && (len(fakeDesired) > 0 || hasManagedInSeqNode(fVal, KindFakeIPFilter, lines)) {
				if err := validateTargetNode("dns.fake-ip-filter", fKey, fVal); err != nil {
					return nil, err
				}
				managedInFile, unmanagedEquiv := inspectSectionSequence(KindFakeIPFilter, fVal, lines)
				beforeManaged = append(beforeManaged, managedInFile...)

				filteredDesired := filterUnmanagedDuplicates(KindFakeIPFilter, fakeDesired, unmanagedEquiv, &warnings)
				itemIndent := detectSeqItemIndent(fKey, fVal, lines, indentStep)
				anchorLineIdx := seqEndLineIndex(fKey, fVal, lines)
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
				anchorLineIdx := nodeEndLineIndex(dnsKey, dnsVal, lines)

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
			warnings = append(warnings, "tun 段不存在或 tun.enable 不是 true，已跳过 route_exclude 托管条目（不会自动创建 tun 段）")
		}
		if tunVal != nil && tunVal.Kind == yaml.MappingNode {
			if _, rVal := findMapKey(tunVal, "route-exclude-address"); rVal != nil && rVal.Kind == yaml.SequenceNode && rVal.Style != yaml.FlowStyle {
				managedInFile, _ := inspectManagedSequence(KindRouteExclude, rVal, lines)
				beforeManaged = append(beforeManaged, managedInFile...)
			}
		}
	} else {
		if err := validateParentMapping("tun", tunKey, tunVal); err != nil {
			if len(routeDesired) > 0 || hasManagedInNestedSeq(tunVal, "route-exclude-address", KindRouteExclude, lines) {
				return nil, err
			}
		}
		rKey, rVal := findMapKey(tunVal, "route-exclude-address")
		if rKey != nil && (len(routeDesired) > 0 || hasManagedInSeqNode(rVal, KindRouteExclude, lines)) {
			if err := validateTargetNode("tun.route-exclude-address", rKey, rVal); err != nil {
				return nil, err
			}
			managedInFile, unmanagedEquiv := inspectSectionSequence(KindRouteExclude, rVal, lines)
			beforeManaged = append(beforeManaged, managedInFile...)

			filteredDesired := filterUnmanagedDuplicates(KindRouteExclude, routeDesired, unmanagedEquiv, &warnings)
			itemIndent := detectSeqItemIndent(rKey, rVal, lines, indentStep)
			anchorLineIdx := seqEndLineIndex(rKey, rVal, lines)
			secChanges, removedAll := applyAppendSectionEdits(KindRouteExclude, managedInFile, filteredDesired, itemIndent, defaultEOL, anchorLineIdx, deleteSet, insertAfter)
			changes = append(changes, secChanges...)

			if removedAll && len(unmanagedEquiv) == 0 && len(managedInFile) > 0 && isManagedSectionLine(lines[rKey.Line-1].text) {
				deleteSet[rKey.Line-1] = true
			}
		} else if rKey == nil && len(routeDesired) > 0 {
			childIndent := detectMappingChildIndent(tunKey, tunVal, lines, indentStep)
			itemIndent := childIndent + indentStep
			anchorLineIdx := nodeEndLineIndex(tunKey, tunVal, lines)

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

	// 应用全部行删除与行插入（保留非托管行每一个原始字节）
	outBody := renderEditedLines(lines, deleteSet, insertAfter, appendAtEOF, defaultEOL)
	var outBytes []byte
	if hasBOM {
		outBytes = make([]byte, 0, len(utf8BOM)+len(outBody))
		outBytes = append(outBytes, utf8BOM...)
		outBytes = append(outBytes, outBody...)
	} else {
		outBytes = outBody
	}

	// 写回前用 yaml.v3 自检结果可正常解析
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

func parseSingleYAMLDoc(raw []byte) (*yaml.Node, []rawLine, string, error) {
	body := raw
	if bytes.HasPrefix(body, utf8BOM) {
		body = body[len(utf8BOM):]
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, nil, "\n", fmt.Errorf("%w: YAML config file is empty", ErrUnsupportedYAML)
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

func renderEditedLines(lines []rawLine, deleteSet map[int]bool, insertAfter map[int][]rawLine, appendAtEOF []rawLine, defaultEOL string) []byte {
	var buf bytes.Buffer
	for i, ln := range lines {
		ins := insertAfter[i]
		isLast := i == len(lines)-1
		if !deleteSet[i] {
			buf.WriteString(ln.text)
			if ln.eol != "" {
				buf.WriteString(ln.eol)
			} else if len(ins) > 0 || (isLast && len(appendAtEOF) > 0) {
				// 原始最后一行无末尾换行但需要在其后追加新行时，补齐换行分隔
				buf.WriteString(defaultEOL)
			}
		}
		for _, added := range ins {
			buf.WriteString(added.text)
			buf.WriteString(added.eol)
		}
	}
	for _, added := range appendAtEOF {
		buf.WriteString(added.text)
		buf.WriteString(added.eol)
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

func validateParentMapping(section string, keyNode, valNode *yaml.Node) error {
	if keyNode != nil && (keyNode.Kind == yaml.AliasNode || keyNode.Anchor != "") {
		return fmt.Errorf("%w: %s uses YAML anchor or alias; please expand it before managing", ErrUnsupportedYAML, section)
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

func validateTargetNode(section string, keyNode, valNode *yaml.Node) error {
	if keyNode != nil && (keyNode.Kind == yaml.AliasNode || keyNode.Anchor != "") {
		return fmt.Errorf("%w: %s uses YAML anchor or alias; please expand it before managing", ErrUnsupportedYAML, section)
	}
	if valNode == nil {
		return nil
	}
	if valNode.Kind == yaml.AliasNode || valNode.Anchor != "" {
		return fmt.Errorf("%w: %s uses YAML anchor or alias; please expand it before managing", ErrUnsupportedYAML, section)
	}
	if valNode.Style == yaml.FlowStyle {
		return fmt.Errorf("%w: %s 使用了流式列表写法（如 [a, b]），请手动改为块格式后再托管", ErrUnsupportedYAML, section)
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

func hasManagedInSeqNode(val *yaml.Node, kind string, lines []rawLine) bool {
	if val == nil || val.Kind != yaml.SequenceNode || val.Style == yaml.FlowStyle {
		return false
	}
	items, _ := inspectManagedSequence(kind, val, lines)
	return len(items) > 0
}

func hasManagedInNestedSeq(parentMap *yaml.Node, childKey, kind string, lines []rawLine) bool {
	if parentMap == nil || parentMap.Kind != yaml.MappingNode {
		return false
	}
	_, val := findMapKey(parentMap, childKey)
	return hasManagedInSeqNode(val, kind, lines)
}

func inspectSectionSequence(kind string, valNode *yaml.Node, lines []rawLine) ([]ManagedItem, map[string]string) {
	if valNode == nil || valNode.Kind != yaml.SequenceNode {
		return nil, map[string]string{}
	}
	return inspectManagedSequence(kind, valNode, lines)
}

func inspectManagedSequence(kind string, seqNode *yaml.Node, lines []rawLine) ([]ManagedItem, map[string]string) {
	var managed []ManagedItem
	unmanagedEquiv := make(map[string]string)

	for _, item := range seqNode.Content {
		if item.Kind != yaml.ScalarNode {
			continue
		}
		comment := item.LineComment
		if comment == "" && item.Line >= 1 && item.Line <= len(lines) {
			comment = extractTrailingComment(lines[item.Line-1].text)
		}
		if ok, owner := parseManagedMarker(comment); ok && isSingleLineSeqItem(item, lines) {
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

func isSingleLineSeqItem(item *yaml.Node, lines []rawLine) bool {
	if item.Line < 1 || item.Line > len(lines) {
		return false
	}
	trimmed := strings.TrimLeft(lines[item.Line-1].text, " \t")
	if !strings.HasPrefix(trimmed, "-") {
		return false
	}
	return nodeEndLineIndex(nil, item, lines) == item.Line-1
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
	trimmed := strings.TrimRight(lineText, " \t")
	return strings.HasSuffix(trimmed, ManagedSectionMarker)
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

func filterUnmanagedDuplicates(kind string, desired []Entry, unmanagedEquiv map[string]string, warnings *[]string) []Entry {
	out := make([]Entry, 0, len(desired))
	sec := SectionForKind(kind)
	for _, d := range desired {
		canon := canonicalEquivKey(kind, RenderEntryValue(kind, d.Value))
		if orig, exists := unmanagedEquiv[canon]; exists {
			*warnings = append(*warnings, fmt.Sprintf("%s 中已存在未标记的等价条目 %q（由用户管理），已跳过添加", sec, orig))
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

func seqEndLineIndex(keyNode, seqVal *yaml.Node, lines []rawLine) int {
	if seqVal != nil && seqVal.Kind == yaml.SequenceNode && len(seqVal.Content) > 0 {
		last := seqVal.Content[len(seqVal.Content)-1]
		return nodeEndLineIndex(keyNode, last, lines)
	}
	if keyNode != nil && keyNode.Line >= 1 {
		return keyNode.Line - 1
	}
	return len(lines) - 1
}

// nodeEndLineIndex 计算 YAML 节点在原始行数组中的最后一行索引（0-based），
// 正确处理嵌套映射/序列、多行标量与多行流式结构。
func nodeEndLineIndex(keyNode, n *yaml.Node, lines []rawLine) int {
	endLine := 1
	if keyNode != nil && keyNode.Line > endLine {
		endLine = keyNode.Line
	}
	if n != nil {
		if l := maxNodeLine(n, lines); l > endLine {
			endLine = l
		}
	}
	if endLine < 1 {
		return 0
	}
	if endLine > len(lines) {
		return len(lines) - 1
	}
	return endLine - 1
}

func maxNodeLine(n *yaml.Node, lines []rawLine) int {
	if n == nil {
		return 0
	}
	maxL := n.Line
	for _, c := range n.Content {
		if cl := maxNodeLine(c, lines); cl > maxL {
			maxL = cl
		}
	}
	// 处理多行标量（如 |、> 或包含换行的引号标量）
	if n.Kind == yaml.ScalarNode && n.Line >= 1 && n.Line <= len(lines) {
		if n.Style == yaml.LiteralStyle || n.Style == yaml.FoldedStyle {
			parentIndent := len(leadingWhitespace(lines[n.Line-1].text))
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
			if lastNonEmpty > maxL {
				maxL = lastNonEmpty
			}
		} else if nl := strings.Count(n.Value, "\n"); nl > 0 {
			if n.Line+nl > maxL && n.Line+nl <= len(lines) {
				maxL = n.Line + nl
			}
		}
	}
	// 处理跨多行的流式集合（寻找闭合 ] 或 }）
	if (n.Kind == yaml.SequenceNode || n.Kind == yaml.MappingNode) && n.Style == yaml.FlowStyle && maxL >= 1 && maxL <= len(lines) {
		closer := byte(']')
		if n.Kind == yaml.MappingNode {
			closer = '}'
		}
		if !strings.ContainsRune(lines[maxL-1].text, rune(closer)) {
			for l := maxL + 1; l <= len(lines); l++ {
				if strings.ContainsRune(lines[l-1].text, rune(closer)) {
					maxL = l
					break
				}
			}
		}
	}
	return maxL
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
