package proxy

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// RoundTripDiffItem 描述导入后往返编译比较中发现的单条差异（值均脱敏，§6 #3）。
type RoundTripDiffItem struct {
	Kind     string `json:"kind"` // managed_comments_lost | file_provider_path_migrated | managed_rule_position | value_mismatch | missing_key | extra_key | sequence_mismatch | provider_content_mismatch
	Path     string `json:"path"`
	Message  string `json:"message"`
	Original string `json:"original,omitempty"`
	Compiled string `json:"compiled,omitempty"`
}

// RoundTripResult 表示导入后编译结果与原配置文件 5 个接管键的语义往返比较结论（§6 #3）。
type RoundTripResult struct {
	Equivalent      bool                `json:"equivalent"`
	AllowedDiffs    []RoundTripDiffItem `json:"allowed_diffs,omitempty"`
	DisallowedDiffs []RoundTripDiffItem `json:"disallowed_diffs,omitempty"`
}

// CompareImportRoundTrip 对原配置文件 5 个受管键与编译结果做 YAML 树级语义比较（§6 #3）：
//   - 允许的差异严格限定为三类：
//     1. 接管键内部的注释丢失（由 lostCommentCount 记入 AllowedDiffs）；
//     2. file 类型 proxy-provider 的 path 改为 ./ohmynet-providers/<id>.yaml，且节点内容逐节点语义一致；
//     3. rules 中带 # ohmynet:managed 标记条目的位置变化（移到 rules 最前）。
//   - 存在任意其他差异时，写入 DisallowedDiffs 且 Equivalent=false，禁止切换到 full 模式。
func CompareImportRoundTrip(
	origConfigYAML []byte,
	origFileProviders map[string][]byte, // providerName -> original file YAML bytes
	compiled *CompileOutput,
	lostCommentCount int,
) (*RoundTripResult, error) {
	if compiled == nil {
		return nil, fmt.Errorf("%w: compiled output is nil", ErrInvalidInput)
	}
	res := &RoundTripResult{Equivalent: true}
	if lostCommentCount > 0 {
		res.AllowedDiffs = append(res.AllowedDiffs, RoundTripDiffItem{
			Kind:    "managed_comments_lost",
			Path:    "(managed_keys)",
			Message: fmt.Sprintf("%d comment line(s) inside the 5 managed keys will not be preserved", lostCommentCount),
		})
	}

	origRoot, origLines, err := parseRootMappingWithLines(origConfigYAML)
	if err != nil {
		return nil, fmt.Errorf("parse original config YAML for round-trip comparison: %w", err)
	}

	// 将编译出的 5 个段拼成一个仅含 5 个受管键的 YAML 文档并解析为 AST。
	var compBuf strings.Builder
	for _, k := range ManagedTopLevelKeys {
		if compiled.SectionPresent[k] && strings.TrimSpace(compiled.Sections[k]) != "" {
			compBuf.WriteString(compiled.Sections[k])
			compBuf.WriteByte('\n')
		}
	}
	compYAML := []byte(compBuf.String())
	var compRoot *yaml.Node
	var compLines []string
	if len(bytes.TrimSpace(compYAML)) > 0 {
		compRoot, compLines, err = parseRootMappingWithLines(compYAML)
		if err != nil {
			return nil, fmt.Errorf("parse compiled YAML for round-trip comparison: %w", err)
		}
	} else {
		compRoot = &yaml.Node{Kind: yaml.MappingNode}
	}

	// 逐一比较 5 个受管顶层键。
	for _, key := range ManagedTopLevelKeys {
		origVal := findYAMLMapValue(origRoot, key)
		compVal := findYAMLMapValue(compRoot, key)
		origEmpty := isYAMLNodeEmptySection(origVal)
		compEmpty := isYAMLNodeEmptySection(compVal)

		if origEmpty && compEmpty {
			continue
		}
		if origEmpty != compEmpty {
			res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
				Kind:    "missing_key",
				Path:    key,
				Message: fmt.Sprintf("section %q presence mismatch (original empty=%v, compiled empty=%v)", key, origEmpty, compEmpty),
			})
			continue
		}

		switch key {
		case "proxy-providers":
			compareProxyProvidersTree(origVal, compVal, origFileProviders, compiled, res)
		case "rules":
			compareRulesTree(origVal, origLines, compVal, compLines, res)
		default:
			compareYAMLNodesSemantic(key, origVal, compVal, res)
		}
	}

	res.Equivalent = len(res.DisallowedDiffs) == 0
	return res, nil
}

func compareProxyProvidersTree(
	origMap, compMap *yaml.Node,
	origFileProviders map[string][]byte,
	compiled *CompileOutput,
	res *RoundTripResult,
) {
	if origMap.Kind != yaml.MappingNode || compMap.Kind != yaml.MappingNode {
		compareYAMLNodesSemantic("proxy-providers", origMap, compMap, res)
		return
	}
	origEntries := yamlMapEntries(origMap)
	compEntries := yamlMapEntries(compMap)

	allKeys := unionSortedKeys(origEntries, compEntries)
	for _, name := range allKeys {
		path := "proxy-providers." + name
		ov, hasO := origEntries[name]
		cv, hasC := compEntries[name]
		if !hasO {
			res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
				Kind:    "extra_key",
				Path:    path,
				Message: fmt.Sprintf("compiled output contains unexpected proxy-provider %q", name),
			})
			continue
		}
		if !hasC {
			res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
				Kind:    "missing_key",
				Path:    path,
				Message: fmt.Sprintf("compiled output is missing proxy-provider %q", name),
			})
			continue
		}

		if ov.Kind != yaml.MappingNode || cv.Kind != yaml.MappingNode {
			compareYAMLNodesSemantic(path, ov, cv, res)
			continue
		}

		oFields := yamlMapEntries(ov)
		cFields := yamlMapEntries(cv)
		oType := strings.ToLower(strings.TrimSpace(yamlScalarString(oFields["type"])))
		cType := strings.ToLower(strings.TrimSpace(yamlScalarString(cFields["type"])))

		// 允许差异 #2：file 类型 provider 的 path 迁移到 ./ohmynet-providers/<source_id>.yaml，且节点内容逐节点等价。
		isMigratedFile := false
		if oType == "file" && cType == "file" {
			oPath := strings.TrimSpace(yamlScalarString(oFields["path"]))
			cPath := strings.TrimSpace(yamlScalarString(cFields["path"]))
			if strings.HasPrefix(cPath, "./"+ManagedProvidersDirName+"/") {
				isMigratedFile = true
				if oPath != cPath {
					res.AllowedDiffs = append(res.AllowedDiffs, RoundTripDiffItem{
						Kind:     "file_provider_path_migrated",
						Path:     path + ".path",
						Message:  fmt.Sprintf("file provider %q path migrated into %s/ with identical nodes", name, ManagedProvidersDirName),
						Original: oPath,
						Compiled: cPath,
					})
				}
				// 核对编译生成的 provider 文件节点内容与原始 file provider 文件逐节点语义等价。
				fname := strings.TrimPrefix(cPath, "./"+ManagedProvidersDirName+"/")
				compPF := compiled.ProviderFiles[fname]
				origFileRaw, hasOrigFile := origFileProviders[name]
				if compPF == nil || !hasOrigFile {
					res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
						Kind:    "provider_content_mismatch",
						Path:    path,
						Message: fmt.Sprintf("cannot verify file provider %q node equivalence (original or compiled file missing)", name),
					})
				} else {
					compareProviderFileNodes(path, origFileRaw, compPF.Content, res)
				}
			}
		}

		for _, fk := range unionSortedKeys(oFields, cFields) {
			if isMigratedFile && fk == "path" {
				continue
			}
			fPath := path + "." + fk
			ofv, okO := oFields[fk]
			cfv, okC := cFields[fk]
			if !okO {
				res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
					Kind:    "extra_key",
					Path:    fPath,
					Message: fmt.Sprintf("extra field %q in compiled proxy-provider %q", fk, name),
				})
				continue
			}
			if !okC {
				res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
					Kind:    "missing_key",
					Path:    fPath,
					Message: fmt.Sprintf("missing field %q in compiled proxy-provider %q", fk, name),
				})
				continue
			}
			compareYAMLNodesSemantic(fPath, ofv, cfv, res)
		}
	}
}

func compareProviderFileNodes(path string, origRaw, compRaw []byte, res *RoundTripResult) {
	origDoc, _, err1 := parseRootMappingWithLines(origRaw)
	compDoc, _, err2 := parseRootMappingWithLines(compRaw)
	if err1 != nil || err2 != nil {
		res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
			Kind:    "provider_content_mismatch",
			Path:    path,
			Message: fmt.Sprintf("failed to parse file provider YAML for node comparison (orig=%v, compiled=%v)", err1, err2),
		})
		return
	}
	origProxies := findYAMLMapValue(origDoc, "proxies")
	compProxies := findYAMLMapValue(compDoc, "proxies")
	if isYAMLNodeEmptySection(origProxies) && isYAMLNodeEmptySection(compProxies) {
		return
	}
	if origProxies == nil || compProxies == nil {
		res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
			Kind:    "provider_content_mismatch",
			Path:    path + ".proxies",
			Message: "file provider proxies section presence mismatch",
		})
		return
	}
	compareYAMLNodesSemantic(path+".proxies", origProxies, compProxies, res)
}

func compareRulesTree(origSeq *yaml.Node, origLines []string, compSeq *yaml.Node, compLines []string, res *RoundTripResult) {
	if origSeq.Kind != yaml.SequenceNode || compSeq.Kind != yaml.SequenceNode {
		compareYAMLNodesSemantic("rules", origSeq, compSeq, res)
		return
	}

	origManaged, origUser, origManagedPositions := splitManagedAndUserRules(origSeq, origLines)
	compManaged, compUser, compManagedPositions := splitManagedAndUserRules(compSeq, compLines)

	// 1. 比较非托管用户规则：必须值与顺序完全一致。
	if len(origUser) != len(compUser) {
		res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
			Kind:     "sequence_mismatch",
			Path:     "rules",
			Message:  fmt.Sprintf("non-managed rule count mismatch (original=%d, compiled=%d)", len(origUser), len(compUser)),
			Original: fmt.Sprintf("%d rules", len(origUser)),
			Compiled: fmt.Sprintf("%d rules", len(compUser)),
		})
	} else {
		for i := range origUser {
			if origUser[i] != compUser[i] {
				res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
					Kind:     "value_mismatch",
					Path:     fmt.Sprintf("rules[%d]", i),
					Message:  fmt.Sprintf("rule at index %d differs", i),
					Original: RedactStringURLs(origUser[i]),
					Compiled: RedactStringURLs(compUser[i]),
				})
			}
		}
	}

	// 2. 比较托管块规则（# ohmynet:managed）：允许位置变化（移至最前），但集合内容必须一致。
	origManagedSorted := append([]string(nil), origManaged...)
	compManagedSorted := append([]string(nil), compManaged...)
	sort.Strings(origManagedSorted)
	sort.Strings(compManagedSorted)
	if !equalStringSlices(origManagedSorted, compManagedSorted) {
		res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
			Kind:     "sequence_mismatch",
			Path:     "rules(managed)",
			Message:  fmt.Sprintf("managed rule_direct entries mismatch (original=%d, compiled=%d)", len(origManagedSorted), len(compManagedSorted)),
			Original: strings.Join(origManagedSorted, "; "),
			Compiled: strings.Join(compManagedSorted, "; "),
		})
	} else if len(origManaged) > 0 && !equalIntSlices(origManagedPositions, compManagedPositions) {
		res.AllowedDiffs = append(res.AllowedDiffs, RoundTripDiffItem{
			Kind:    "managed_rule_position",
			Path:    "rules",
			Message: fmt.Sprintf("%d managed # ohmynet:managed rule(s) normalized to top of rules", len(origManaged)),
		})
	}
}

func splitManagedAndUserRules(seq *yaml.Node, lines []string) (managedRules, userRules []string, managedPositions []int) {
	for idx, item := range seq.Content {
		val := strings.TrimSpace(item.Value)
		isManaged := false
		if item.Line >= 1 && item.Line <= len(lines) {
			if strings.Contains(extractInlineComment(lines[item.Line-1]), ManagedRuleCommentPrefix) {
				isManaged = true
			}
		}
		if isManaged {
			managedRules = append(managedRules, val)
			managedPositions = append(managedPositions, idx)
		} else {
			userRules = append(userRules, val)
		}
	}
	return managedRules, userRules, managedPositions
}

func extractInlineComment(line string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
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
				if i+1 < len(line) && line[i+1] == '\'' {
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
		if c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[i:])
		}
	}
	return ""
}

func compareYAMLNodesSemantic(path string, a, b *yaml.Node, res *RoundTripResult) {
	if a == nil && b == nil {
		return
	}
	if a == nil || b == nil {
		res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
			Kind:    "value_mismatch",
			Path:    path,
			Message: fmt.Sprintf("node missing on one side at %s", path),
		})
		return
	}
	if a.Kind != b.Kind {
		res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
			Kind:    "value_mismatch",
			Path:    path,
			Message: fmt.Sprintf("YAML node kind mismatch at %s (%d vs %d)", path, a.Kind, b.Kind),
		})
		return
	}

	switch a.Kind {
	case yaml.ScalarNode:
		if (a.ShortTag() != b.ShortTag() || a.Value != b.Value) && !weakNumericFieldEqual(path, a, b) {
			res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
				Kind:     "value_mismatch",
				Path:     path,
				Message:  fmt.Sprintf("value differs at %s", path),
				Original: safeDiffDisplayValue(path, a.Value),
				Compiled: safeDiffDisplayValue(path, b.Value),
			})
		}
	case yaml.SequenceNode:
		if len(a.Content) != len(b.Content) {
			res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
				Kind:     "sequence_mismatch",
				Path:     path,
				Message:  fmt.Sprintf("sequence length differs at %s (original=%d, compiled=%d)", path, len(a.Content), len(b.Content)),
				Original: fmt.Sprintf("len=%d", len(a.Content)),
				Compiled: fmt.Sprintf("len=%d", len(b.Content)),
			})
			return
		}
		for i := range a.Content {
			compareYAMLNodesSemantic(fmt.Sprintf("%s[%d]", path, i), a.Content[i], b.Content[i], res)
		}
	case yaml.MappingNode:
		am := yamlMapEntries(a)
		bm := yamlMapEntries(b)
		for _, k := range unionSortedKeys(am, bm) {
			childPath := path + "." + k
			av, okA := am[k]
			bv, okB := bm[k]
			if !okA {
				res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
					Kind:    "extra_key",
					Path:    childPath,
					Message: fmt.Sprintf("extra key %q in compiled output at %s", k, path),
				})
				continue
			}
			if !okB {
				res.DisallowedDiffs = append(res.DisallowedDiffs, RoundTripDiffItem{
					Kind:    "missing_key",
					Path:    childPath,
					Message: fmt.Sprintf("missing key %q in compiled output at %s", k, path),
				})
				continue
			}
			compareYAMLNodesSemantic(childPath, av, bv, res)
		}
	}
}

func isWeakNumericField(fieldName string) bool {
	switch NormalizeMihomoKey(fieldName) {
	case "port", "alter-id", "alterid", "interval", "tolerance", "timeout", "max-failed-times", "size-limit", "mtu", "version":
		return true
	}
	return false
}

// weakNumericFieldEqual 兼容 mihomo 对 port: "8389" 等带引号数字字段的弱类型解析（M4b S9）。
func weakNumericFieldEqual(path string, a, b *yaml.Node) bool {
	if a == nil || b == nil || a.Kind != yaml.ScalarNode || b.Kind != yaml.ScalarNode {
		return false
	}
	at, bt := a.ShortTag(), b.ShortTag()
	if !((at == "!!str" && bt == "!!int") || (at == "!!int" && bt == "!!str")) {
		return false
	}
	lastKey := path
	if idx := strings.LastIndexByte(path, '.'); idx >= 0 {
		lastKey = path[idx+1:]
	}
	if !isWeakNumericField(lastKey) {
		return false
	}
	ai, err1 := strconv.ParseInt(strings.TrimSpace(a.Value), 10, 64)
	bi, err2 := strconv.ParseInt(strings.TrimSpace(b.Value), 10, 64)
	return err1 == nil && err2 == nil && ai == bi
}

func safeDiffDisplayValue(path, val string) string {
	lower := strings.ToLower(path)
	if strings.Contains(lower, ".header") || strings.Contains(lower, ".headers") {
		return RedactToken(val)
	}
	parts := strings.Split(lower, ".")
	last := parts[len(parts)-1]
	if idx := strings.IndexByte(last, '['); idx >= 0 {
		last = last[:idx]
	}
	if IsSensitiveKey(last) {
		return RedactToken(val)
	}
	return RedactStringURLs(val)
}

func parseYAMLDocWithLines(raw []byte) (*yaml.Node, *yaml.Node, []string, error) {
	body := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, nil, fmt.Errorf("YAML root must be a single mapping")
	}
	lines := strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n")
	return &doc, doc.Content[0], lines, nil
}

func parseRootMappingWithLines(raw []byte) (*yaml.Node, []string, error) {
	_, root, lines, err := parseYAMLDocWithLines(raw)
	return root, lines, err
}

func findYAMLMapValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func yamlMapEntries(m *yaml.Node) map[string]*yaml.Node {
	out := make(map[string]*yaml.Node, len(m.Content)/2)
	for i := 0; i+1 < len(m.Content); i += 2 {
		out[m.Content[i].Value] = m.Content[i+1]
	}
	return out
}

func isYAMLNodeEmptySection(n *yaml.Node) bool {
	if n == nil {
		return true
	}
	if n.Kind == yaml.ScalarNode && (n.Tag == "!!null" || strings.TrimSpace(n.Value) == "") {
		return true
	}
	if (n.Kind == yaml.SequenceNode || n.Kind == yaml.MappingNode) && len(n.Content) == 0 {
		return true
	}
	return false
}

func yamlScalarString(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

func unionSortedKeys(a, b map[string]*yaml.Node) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		seen[k] = struct{}{}
	}
	for k := range b {
		seen[k] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalIntSlices(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
