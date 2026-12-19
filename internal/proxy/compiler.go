// Portions of proxy compilation validation and deterministic output design are adapted from
// neko-cube (https://github.com/serenader2014/neko-cube, commit 1f1b2ba73446, MIT License).
package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ManagedTopLevelKeys 定义代理配置接管的 5 个顶层键及固定渲染顺序。
var ManagedTopLevelKeys = []string{
	"proxies",
	"proxy-providers",
	"proxy-groups",
	"rule-providers",
	"rules",
}

// ManagedDirectRule 表示从托管块（mihomo_managed_entries）注入编译器的一等 rule_direct 输入。
type ManagedDirectRule struct {
	Value   string `json:"value"`
	OwnedBy string `json:"owned_by,omitempty"`
}

// CompileSourceInput 描述编译阶段单个节点来源的完整输入（凭据由调用方解密后仅驻留内存，绝不写日志）。
type CompileSourceInput struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Kind          string            `json:"kind"` // subscription | passthrough_http | local_file
	Enabled       bool              `json:"enabled"`
	Order         int               `json:"order"`
	Filter        string            `json:"filter,omitempty"`
	ExcludeFilter string            `json:"exclude_filter,omitempty"`
	RenameRules   []RenameRule      `json:"rename_rules,omitempty"`
	NamePrefix    string            `json:"name_prefix,omitempty"`
	HealthCheck   map[string]any    `json:"health_check,omitempty"`
	Override      map[string]any    `json:"override,omitempty"`
	RawOptions    map[string]any    `json:"raw_options,omitempty"` // 仅用于 passthrough_http
	LocalPath     string            `json:"local_path,omitempty"`
	UserInfo      *UserInfo         `json:"userinfo,omitempty"`
	HasSnapshot   bool              `json:"has_snapshot"`
	SnapshotNodes []ProxyNode       `json:"snapshot_nodes,omitempty"` // 来自最近一次成功快照解析后的节点
	ResolvedURL   string            `json:"-"`                        // 仅内存，用于 passthrough_http 编译还原
	ResolvedHdrs  map[string]any    `json:"-"`                        // 仅内存，用于 passthrough_http 编译还原
	ExtraHeaders  map[string]string `json:"-"`                        // 兼容简单键值 header 映射
}

// CompileManualNodeInput 描述编译阶段的手动节点输入（顶层 proxies）。
type CompileManualNodeInput struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Order   int       `json:"order"`
	Enabled bool      `json:"enabled"`
	Node    ProxyNode `json:"-"` // 含凭据，仅内存
}

// CompileGroupInput 描述编译阶段的策略组输入（顶层 proxy-groups）。
type CompileGroupInput struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	Type          string         `json:"type"`
	Members       []string       `json:"members,omitempty"`
	Use           []string       `json:"use,omitempty"`
	Filter        string         `json:"filter,omitempty"`
	ExcludeFilter string         `json:"exclude_filter,omitempty"`
	Options       map[string]any `json:"options,omitempty"`
	Order         int            `json:"order"`
}

// CompileRuleProviderInput 描述编译阶段的透传 rule-provider 输入。
type CompileRuleProviderInput struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Order        int            `json:"order"`
	Definition   map[string]any `json:"definition,omitempty"`
	ResolvedURL  string         `json:"-"`
	ResolvedHdrs map[string]any `json:"-"`
}

// CompileRuleInput 描述编译阶段的有序规则输入。
type CompileRuleInput struct {
	ID      string `json:"id"`
	Order   int    `json:"order"`
	Raw     string `json:"raw"`
	Enabled bool   `json:"enabled"`
	Note    string `json:"note,omitempty"`
}

// CompileInput 定义纯函数编译器的全部输入。
type CompileInput struct {
	Sources             []CompileSourceInput
	ManualNodes         []CompileManualNodeInput
	Groups              []CompileGroupInput
	RuleProviders       []CompileRuleProviderInput
	Rules               []CompileRuleInput
	ManagedDirectRules  []ManagedDirectRule
	Layout              *ImportLayout // 导入时提取的键序/空键/风格元数据（可空）
	PlaceholderKeywords []string
	Now                 time.Time
}

// CompileWarning 表示编译过程中的非致命告警。
type CompileWarning struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Detail  map[string]any `json:"detail,omitempty"`
}

// CompiledProviderFile 表示生成的单个托管 provider 文件（./ohmynet-providers/<source_id>.yaml）。
type CompiledProviderFile struct {
	SourceID   string
	SourceName string
	Filename   string // <source_id>.yaml
	RelPath    string // ./ohmynet-providers/<source_id>.yaml
	Content    []byte
	SHA256     string
	NodeCount  int
	NodeNames  []string
}

// CompileOutput 表示纯函数编译器的确定性输出。
type CompileOutput struct {
	// Sections 映射 5 个顶层键名 -> 对应已渲染的完整 YAML 块文本（含顶层 "key:" 行；为空表示该顶层键省略）。
	Sections map[string]string
	// SectionPresent 标记某顶层键是否应输出到 config.yaml（区分「省略键」与「显式存在」）。
	SectionPresent map[string]bool
	// ProviderFiles 映射文件名（<source_id>.yaml）-> 编译产物。
	ProviderFiles map[string]*CompiledProviderFile
	// ProviderNodeCounts 映射 provider 名（source.name）-> 期望节点数（仅包含 ohmynet file provider，供写后校验）。
	ProviderNodeCounts map[string]int
	// SourceNodes 映射 source.name -> 处理后的节点列表（用于组预览与导入比较）。
	SourceNodes map[string][]ProxyNode
	// ExpectedRuleCount 编译后有效 rules 总条数（含托管 rule_direct 与普通规则，供 GET /rules 校验）。
	ExpectedRuleCount int
	// ManagedRuleLines 编译后位于 rules 最前面的托管行列表（用于验证与受管条目协同）。
	ManagedRuleLines []string
	// Warnings 编译告警列表。
	Warnings []CompileWarning
}

// FormatManagedDirectRuleLine 按 managed/editor.go 逐字节一致的格式渲染单条托管 rule_direct 行。
// 输出不含前导缩进，格式为：
//   - `- DOMAIN,<value>,DIRECT # ohmynet:managed`（ownedBy 为空）
//   - `- DOMAIN,<value>,DIRECT # ohmynet:managed owner=<ownedBy>`（ownedBy 非空）
func FormatManagedDirectRuleLine(value, ownedBy string) string {
	val := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	marker := ManagedRuleCommentPrefix
	if ob := strings.TrimSpace(ownedBy); ob != "" {
		marker = fmt.Sprintf("%s owner=%s", ManagedRuleCommentPrefix, ob)
	}
	return fmt.Sprintf("- DOMAIN,%s,DIRECT %s", val, marker)
}

type sortedCompileInputs struct {
	sources       []CompileSourceInput
	manualNodes   []CompileManualNodeInput
	groups        []CompileGroupInput
	ruleProviders []CompileRuleProviderInput
	rules         []CompileRuleInput
}

type compileNamespaceIndex struct {
	namespace            map[string]string
	groupNames           map[string]bool
	manualNodeNames      map[string]bool
	activeSourceNames    map[string]bool
	sourceKinds          map[string]string
	allProviderNodeNames map[string]bool
}

func (idx *compileNamespaceIndex) claimName(name, kind string) error {
	n := strings.TrimSpace(name)
	if n == "" {
		return fmt.Errorf("%w: %s name cannot be empty", ErrCompileFailed, kind)
	}
	if BuiltinPolicies[n] {
		return fmt.Errorf("%w: %s name %q conflicts with built-in policy", ErrCompileFailed, kind, n)
	}
	if prev, exists := idx.namespace[n]; exists {
		return fmt.Errorf("%w: duplicate name %q across %s and %s", ErrCompileFailed, n, prev, kind)
	}
	idx.namespace[n] = kind
	return nil
}

// sortCompileInputs 按固定顺序（order ASC, name/raw ASC, id ASC）拷贝编译输入，保证纯函数确定性。
func sortCompileInputs(in CompileInput) sortedCompileInputs {
	sources := append([]CompileSourceInput(nil), in.Sources...)
	sort.Slice(sources, func(i, j int) bool {
		if sources[i].Order != sources[j].Order {
			return sources[i].Order < sources[j].Order
		}
		if sources[i].Name != sources[j].Name {
			return sources[i].Name < sources[j].Name
		}
		return sources[i].ID < sources[j].ID
	})

	manualNodes := append([]CompileManualNodeInput(nil), in.ManualNodes...)
	sort.Slice(manualNodes, func(i, j int) bool {
		if manualNodes[i].Order != manualNodes[j].Order {
			return manualNodes[i].Order < manualNodes[j].Order
		}
		if manualNodes[i].Name != manualNodes[j].Name {
			return manualNodes[i].Name < manualNodes[j].Name
		}
		return manualNodes[i].ID < manualNodes[j].ID
	})

	groups := append([]CompileGroupInput(nil), in.Groups...)
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].Order != groups[j].Order {
			return groups[i].Order < groups[j].Order
		}
		if groups[i].Name != groups[j].Name {
			return groups[i].Name < groups[j].Name
		}
		return groups[i].ID < groups[j].ID
	})

	ruleProviders := append([]CompileRuleProviderInput(nil), in.RuleProviders...)
	sort.Slice(ruleProviders, func(i, j int) bool {
		if ruleProviders[i].Order != ruleProviders[j].Order {
			return ruleProviders[i].Order < ruleProviders[j].Order
		}
		if ruleProviders[i].Name != ruleProviders[j].Name {
			return ruleProviders[i].Name < ruleProviders[j].Name
		}
		return ruleProviders[i].ID < ruleProviders[j].ID
	})

	rules := append([]CompileRuleInput(nil), in.Rules...)
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Order != rules[j].Order {
			return rules[i].Order < rules[j].Order
		}
		if rules[i].Raw != rules[j].Raw {
			return rules[i].Raw < rules[j].Raw
		}
		return rules[i].ID < rules[j].ID
	})

	return sortedCompileInputs{
		sources:       sources,
		manualNodes:   manualNodes,
		groups:        groups,
		ruleProviders: ruleProviders,
		rules:         rules,
	}
}

// indexGroupsAndManualNodes 校验策略组与启用手动节点的命名空间唯一性、类型及合法选项。
func indexGroupsAndManualNodes(groups []CompileGroupInput, manualNodes []CompileManualNodeInput) (*compileNamespaceIndex, []ProxyNode, error) {
	idx := &compileNamespaceIndex{
		namespace:            make(map[string]string),
		groupNames:           make(map[string]bool, len(groups)),
		manualNodeNames:      make(map[string]bool, len(manualNodes)),
		activeSourceNames:    make(map[string]bool),
		sourceKinds:          make(map[string]string),
		allProviderNodeNames: make(map[string]bool),
	}

	for _, g := range groups {
		if err := idx.claimName(g.Name, "proxy_group"); err != nil {
			return nil, nil, err
		}
		if !AllowedGroupTypes[strings.ToLower(strings.TrimSpace(g.Type))] {
			return nil, nil, fmt.Errorf("%w: unsupported group type %q for group %q", ErrCompileFailed, g.Type, g.Name)
		}
		if err := ValidateGroupOptions(g.Options); err != nil {
			return nil, nil, fmt.Errorf("%w: group %q: %v", ErrCompileFailed, g.Name, err)
		}
		idx.groupNames[strings.TrimSpace(g.Name)] = true
	}

	activeManualNodes := make([]ProxyNode, 0, len(manualNodes))
	for _, mn := range manualNodes {
		if !mn.Enabled {
			continue
		}
		nName := strings.TrimSpace(mn.Name)
		if nName == "" && mn.Node != nil {
			nName = mn.Node.Name()
		}
		if err := idx.claimName(nName, "manual_node"); err != nil {
			return nil, nil, err
		}
		if mn.Node == nil {
			return nil, nil, fmt.Errorf("%w: manual node %q has empty definition", ErrCompileFailed, nName)
		}
		node := mn.Node.Clone()
		node["name"] = nName
		typ := node.Type()
		if !AllowedProxyTypes[typ] {
			return nil, nil, fmt.Errorf("%w: manual node %q has unsupported type %q", ErrCompileFailed, nName, typ)
		}
		node["type"] = typ
		idx.manualNodeNames[nName] = true
		activeManualNodes = append(activeManualNodes, node)
	}
	return idx, activeManualNodes, nil
}

// compileProxySources 校验并编译所有启用来源，生成托管 provider 文件与 proxy-providers 映射。
func compileProxySources(
	sources []CompileSourceInput,
	placeholderKeywords []string,
	now time.Time,
	idx *compileNamespaceIndex,
	out *CompileOutput,
) ([]namedMapEntry, error) {
	compiledProviders := make([]namedMapEntry, 0, len(sources))
	for _, src := range sources {
		if !src.Enabled {
			continue
		}
		sName := strings.TrimSpace(src.Name)
		if err := idx.claimName(sName, "proxy_source"); err != nil {
			return nil, err
		}
		idx.activeSourceNames[sName] = true
		idx.sourceKinds[sName] = src.Kind

		switch src.Kind {
		case SourceKindSubscription, SourceKindLocalFile:
			entry, err := compileManagedFileSource(src, sName, placeholderKeywords, now, idx, out)
			if err != nil {
				return nil, err
			}
			compiledProviders = append(compiledProviders, entry)
		case SourceKindPassthroughHTTP:
			entry, err := compilePassthroughHTTPSource(src, sName)
			if err != nil {
				return nil, err
			}
			compiledProviders = append(compiledProviders, entry)
		default:
			return nil, fmt.Errorf("%w: unsupported source kind %q for source %q", ErrCompileFailed, src.Kind, sName)
		}
	}
	return compiledProviders, nil
}

func compileManagedFileSource(
	src CompileSourceInput,
	sName string,
	placeholderKeywords []string,
	now time.Time,
	idx *compileNamespaceIndex,
	out *CompileOutput,
) (namedMapEntry, error) {
	if err := ValidateProviderOverride(src.Override); err != nil {
		return namedMapEntry{}, fmt.Errorf("%w: source %q: %v", ErrCompileFailed, sName, err)
	}
	if !src.HasSnapshot {
		out.Warnings = append(out.Warnings, CompileWarning{
			Code:    "source_no_snapshot",
			Message: fmt.Sprintf("source %q has no successful snapshot yet; referencing groups will have fewer nodes", sName),
			Detail:  map[string]any{"source": sName, "source_id": src.ID},
		})
	}
	// 订阅到期与低流量告警（<5% 或 7 天内到期）。
	if src.UserInfo != nil {
		checkUserInfoWarnings(src.Name, src.UserInfo, now, &out.Warnings)
	}

	procOpts := ProcessOptions{
		IsSubscription:      src.Kind == SourceKindSubscription,
		PlaceholderKeywords: placeholderKeywords,
		Filter:              src.Filter,
		ExcludeFilter:       src.ExcludeFilter,
		RenameRules:         src.RenameRules,
		NamePrefix:          src.NamePrefix,
		Deduplicate:         src.Kind == SourceKindSubscription,
	}
	procRes, err := ProcessNodes(src.SnapshotNodes, procOpts)
	if err != nil {
		return namedMapEntry{}, fmt.Errorf("%w: process source %q: %v", ErrCompileFailed, sName, err)
	}
	for _, w := range procRes.Warnings {
		out.Warnings = append(out.Warnings, CompileWarning{
			Code:    "source_node_warning",
			Message: fmt.Sprintf("source %q: %s", sName, w),
			Detail:  map[string]any{"source": sName},
		})
	}

	out.SourceNodes[sName] = procRes.Nodes
	nodeNames := make([]string, 0, len(procRes.Nodes))
	for _, n := range procRes.Nodes {
		nodeNames = append(nodeNames, n.Name())
		idx.allProviderNodeNames[n.Name()] = true
	}

	// 渲染确定性 provider 文件内容（proxies: [...]）
	provFileBytes, err := renderProviderFileYAML(procRes.Nodes)
	if err != nil {
		return namedMapEntry{}, fmt.Errorf("%w: render provider file for %q: %v", ErrCompileFailed, sName, err)
	}
	sum := sha256.Sum256(provFileBytes)
	fname := src.ID + ".yaml"
	relPath := "./" + ManagedProvidersDirName + "/" + fname
	out.ProviderFiles[fname] = &CompiledProviderFile{
		SourceID:   src.ID,
		SourceName: sName,
		Filename:   fname,
		RelPath:    relPath,
		Content:    provFileBytes,
		SHA256:     hex.EncodeToString(sum[:]),
		NodeCount:  len(procRes.Nodes),
		NodeNames:  nodeNames,
	}
	out.ProviderNodeCounts[sName] = len(procRes.Nodes)

	provMap := map[string]any{
		"type": "file",
		"path": relPath,
	}
	if len(src.HealthCheck) > 0 {
		provMap["health-check"] = deepCopyValue(src.HealthCheck)
	}
	if len(src.Override) > 0 {
		provMap["override"] = deepCopyValue(src.Override)
	}
	return namedMapEntry{Name: sName, Value: provMap}, nil
}

func compilePassthroughHTTPSource(src CompileSourceInput, sName string) (namedMapEntry, error) {
	// passthrough_http 仅使用 raw_options（校验不含敏感键）+ 密钥库还原的 url/header。
	if err := ValidateRawOptionsNoSecrets(src.RawOptions); err != nil {
		return namedMapEntry{}, fmt.Errorf("%w: source %q: %v", ErrCompileFailed, sName, err)
	}
	provMap := map[string]any{}
	if m, ok := deepCopyValue(src.RawOptions).(map[string]any); ok {
		for k, v := range m {
			provMap[k] = v
		}
	}
	provMap["type"] = "http"
	if strings.TrimSpace(src.ResolvedURL) != "" {
		provMap["url"] = src.ResolvedURL
	}
	if len(src.ResolvedHdrs) > 0 {
		provMap["header"] = deepCopyValue(src.ResolvedHdrs)
	} else if len(src.ExtraHeaders) > 0 {
		hdrMap := make(map[string]any, len(src.ExtraHeaders))
		for k, v := range src.ExtraHeaders {
			hdrMap[k] = []string{v}
		}
		provMap["header"] = hdrMap
	}
	return namedMapEntry{Name: sName, Value: provMap}, nil
}

// compileProxyGroups 校验策略组成员与 use 引用、跳过缺失成员并生成确定性 proxy-groups 列表。
func compileProxyGroups(groups []CompileGroupInput, idx *compileNamespaceIndex, out *CompileOutput) ([]map[string]any, error) {
	compiledGroups := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		gName := strings.TrimSpace(g.Name)
		gType := strings.ToLower(strings.TrimSpace(g.Type))

		// 校验 use 中引用的来源均已启用且存在。
		validUse := make([]string, 0, len(g.Use))
		for _, u := range g.Use {
			uName := strings.TrimSpace(u)
			if uName == "" {
				continue
			}
			if !idx.activeSourceNames[uName] {
				return nil, fmt.Errorf("%w: group %q references unknown or disabled provider %q in use", ErrCompileFailed, gName, uName)
			}
			validUse = append(validUse, uName)
		}

		// 校验 members：内置策略、组名、启用手动节点或 provider 节点；缺失的成员跳过并告警（参考 neko-cube:245）。
		validMembers := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			mName := strings.TrimSpace(m)
			if mName == "" {
				continue
			}
			if BuiltinPolicies[mName] || idx.groupNames[mName] || idx.manualNodeNames[mName] || idx.allProviderNodeNames[mName] {
				validMembers = append(validMembers, mName)
				continue
			}
			out.Warnings = append(out.Warnings, CompileWarning{
				Code:    "group_member_skipped",
				Message: fmt.Sprintf("proxy group %q skipped missing or filtered member %q", gName, mName),
				Detail:  map[string]any{"group": gName, "member": mName},
			})
		}

		includeAll := anyToBool(g.Options["include-all"]) ||
			anyToBool(g.Options["include-all-proxies"]) ||
			anyToBool(g.Options["include-all-providers"])

		if len(validMembers) == 0 && len(validUse) == 0 && !includeAll {
			return nil, fmt.Errorf("%w: proxy group %q has no members and no use providers", ErrCompileFailed, gName)
		}

		// 若该组设置了 filter / exclude-filter 且仅依赖已知快照的托管来源，检查过滤后是否为空并告警。
		if err := checkGroupFilterEmptiness(g, validMembers, validUse, idx.sourceKinds, out.SourceNodes, &out.Warnings); err != nil {
			return nil, err
		}

		gm := map[string]any{
			"name": gName,
			"type": gType,
		}
		if len(validMembers) > 0 {
			gm["proxies"] = validMembers
		}
		if len(validUse) > 0 {
			gm["use"] = validUse
		}
		if strings.TrimSpace(g.Filter) != "" {
			gm["filter"] = g.Filter
		}
		if strings.TrimSpace(g.ExcludeFilter) != "" {
			gm["exclude-filter"] = g.ExcludeFilter
		}
		for k, v := range g.Options {
			// 核心结构字段以一等字段为准，避免被 options 覆盖。
			switch k {
			case "name", "type", "proxies", "use", "filter", "exclude-filter":
				continue
			default:
				gm[k] = deepCopyValue(v)
			}
		}
		compiledGroups = append(compiledGroups, gm)
	}
	return compiledGroups, nil
}

// compileRuleProviders 校验唯一性并透传编译 rule-providers 映射。
func compileRuleProviders(ruleProviders []CompileRuleProviderInput) ([]namedMapEntry, map[string]bool, error) {
	ruleProviderNames := make(map[string]bool, len(ruleProviders))
	compiledRuleProviders := make([]namedMapEntry, 0, len(ruleProviders))
	for _, rp := range ruleProviders {
		rpName := strings.TrimSpace(rp.Name)
		if rpName == "" {
			return nil, nil, fmt.Errorf("%w: rule-provider name cannot be empty", ErrCompileFailed)
		}
		if ruleProviderNames[rpName] {
			return nil, nil, fmt.Errorf("%w: duplicate rule-provider name %q", ErrCompileFailed, rpName)
		}
		ruleProviderNames[rpName] = true

		rpm := map[string]any{}
		if m, ok := deepCopyValue(rp.Definition).(map[string]any); ok {
			for k, v := range m {
				rpm[k] = v
			}
		}
		if strings.TrimSpace(rp.ResolvedURL) != "" {
			rpm["url"] = rp.ResolvedURL
		}
		if len(rp.ResolvedHdrs) > 0 {
			rpm["header"] = deepCopyValue(rp.ResolvedHdrs)
		}
		compiledRuleProviders = append(compiledRuleProviders, namedMapEntry{Name: rpName, Value: rpm})
	}
	return compiledRuleProviders, ruleProviderNames, nil
}

// compileRulesAndManagedDirect 校验业务规则、检测 MATCH 之后不可达规则，并去重排序托管 rule_direct。
func compileRulesAndManagedDirect(
	rules []CompileRuleInput,
	managedDirectInputs []ManagedDirectRule,
	idx *compileNamespaceIndex,
	ruleProviderNames map[string]bool,
	out *CompileOutput,
) ([]string, []string, error) {
	validUserRules := make([]string, 0, len(rules))
	unmanagedDirectEquiv := make(map[string]string)
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		parsed, err := ParseAndValidateRule(r.Raw)
		if err != nil {
			return nil, nil, err
		}
		if !BuiltinPolicies[parsed.Policy] && !idx.groupNames[parsed.Policy] && !idx.manualNodeNames[parsed.Policy] {
			return nil, nil, fmt.Errorf("%w: rule %q references unknown policy %q", ErrCompileFailed, parsed.Raw, parsed.Policy)
		}
		if parsed.RuleSetName != "" && !ruleProviderNames[parsed.RuleSetName] {
			return nil, nil, fmt.Errorf("%w: RULE-SET rule %q references unknown rule-provider %q", ErrCompileFailed, parsed.Raw, parsed.RuleSetName)
		}
		validUserRules = append(validUserRules, parsed.Raw)
		if eq := canonicalDirectRuleEquivKey(parsed.Raw); eq != "" {
			if _, exists := unmanagedDirectEquiv[eq]; !exists {
				unmanagedDirectEquiv[eq] = parsed.Raw
			}
		}
	}

	// 检测位于第一条 MATCH 之后的不可达规则（不删除，不破坏导入 noop，仅在预览中告警）。
	// 托管的 rule_direct 始终排在用户规则最前面，不受影响。
	if unreachable := collectUnreachableRulesAfterMatch(validUserRules); len(unreachable) > 0 {
		out.Warnings = append(out.Warnings, CompileWarning{
			Code: "rule_unreachable_after_match",
			Message: fmt.Sprintf(
				"%d rule(s) appear after MATCH and will never be matched: %s",
				len(unreachable),
				strings.Join(unreachable, "; "),
			),
			Detail: map[string]any{
				"rules": unreachable,
				"count": len(unreachable),
			},
		})
	}

	managedDirect := make([]ManagedDirectRule, 0, len(managedDirectInputs))
	seenManagedVal := make(map[string]bool, len(managedDirectInputs))
	for _, m := range managedDirectInputs {
		val := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(m.Value), "."))
		if val == "" {
			continue
		}
		eqKey := "DOMAIN," + val + ",DIRECT"
		if orig, dupUnmanaged := unmanagedDirectEquiv[eqKey]; dupUnmanaged {
			out.Warnings = append(out.Warnings, CompileWarning{
				Code:    "unmanaged_duplicate_skipped",
				Message: fmt.Sprintf("managed direct rule %q skipped because user rules already contain %q", val, orig),
				Detail:  map[string]any{"section": "rules", "entry": orig, "owned_by": strings.TrimSpace(m.OwnedBy)},
			})
			continue
		}
		key := strings.TrimSpace(m.OwnedBy) + "\x00" + val
		if seenManagedVal[key] {
			continue
		}
		seenManagedVal[key] = true
		managedDirect = append(managedDirect, ManagedDirectRule{
			Value:   val,
			OwnedBy: strings.TrimSpace(m.OwnedBy),
		})
	}
	// 按 (Value, OwnedBy) 排序，与 managed/editor.go 逐字节一致，确保 full <-> off 切换零 diff。
	sort.Slice(managedDirect, func(i, j int) bool {
		if managedDirect[i].Value != managedDirect[j].Value {
			return managedDirect[i].Value < managedDirect[j].Value
		}
		return managedDirect[i].OwnedBy < managedDirect[j].OwnedBy
	})

	managedLines := make([]string, 0, len(managedDirect))
	for _, m := range managedDirect {
		managedLines = append(managedLines, FormatManagedDirectRuleLine(m.Value, m.OwnedBy))
	}
	out.ManagedRuleLines = managedLines
	out.ExpectedRuleCount = len(managedLines) + len(validUserRules)
	return managedLines, validUserRules, nil
}

// Compile 是纯函数代理配置编译器：相同输入保证逐字节完全相同的输出。
func Compile(in CompileInput) (*CompileOutput, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	out := &CompileOutput{
		Sections:           make(map[string]string, len(ManagedTopLevelKeys)),
		SectionPresent:     make(map[string]bool, len(ManagedTopLevelKeys)),
		ProviderFiles:      make(map[string]*CompiledProviderFile),
		ProviderNodeCounts: make(map[string]int),
		SourceNodes:        make(map[string][]ProxyNode),
	}

	// 0. 按固定顺序拷贝输入切片，确保纯函数确定性。
	sorted := sortCompileInputs(in)

	// 1. 共享命名空间唯一性校验：组名与启用手动节点名不得重名。
	idx, activeManualNodes, err := indexGroupsAndManualNodes(sorted.groups, sorted.manualNodes)
	if err != nil {
		return nil, err
	}

	// 2. 处理来源并生成 provider 文件与 proxy-providers 映射。
	compiledProviders, err := compileProxySources(sorted.sources, in.PlaceholderKeywords, now, idx, out)
	if err != nil {
		return nil, err
	}

	// 3. 策略组引用环检测。
	if err := detectGroupCycles(sorted.groups, idx.groupNames); err != nil {
		return nil, err
	}

	// 4. 校验策略组成员与 use，生成确定性 proxy-groups 列表。
	compiledGroups, err := compileProxyGroups(sorted.groups, idx, out)
	if err != nil {
		return nil, err
	}

	// 5. rule-providers 透传编译。
	compiledRuleProviders, ruleProviderNames, err := compileRuleProviders(sorted.ruleProviders)
	if err != nil {
		return nil, err
	}

	// 6. 校验业务规则并对托管 rule_direct 排序去重。
	managedLines, validUserRules, err := compileRulesAndManagedDirect(sorted.rules, in.ManagedDirectRules, idx, ruleProviderNames, out)
	if err != nil {
		return nil, err
	}

	// 7. 渲染 5 个顶层键的确定性 YAML 块。
	if err := renderCompiledSections(in.Layout, activeManualNodes, compiledProviders, compiledGroups, compiledRuleProviders, managedLines, validUserRules, out); err != nil {
		return nil, err
	}
	return out, nil
}

type namedMapEntry struct {
	Name  string
	Value map[string]any
}

func anyToBool(v any) bool {
	b, _ := v.(bool)
	return b
}
