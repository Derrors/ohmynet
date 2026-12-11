// Portions of proxy compilation validation and deterministic output design are adapted from
// neko-cube (https://github.com/serenader2014/neko-cube, commit 1f1b2ba73446, MIT License).
package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ManagedTopLevelKeys 定义 M4a 接管的 5 个顶层键及固定渲染顺序（D1）。
var ManagedTopLevelKeys = []string{
	"proxies",
	"proxy-providers",
	"proxy-groups",
	"rule-providers",
	"rules",
}

// ManagedDirectRule 表示从托管块（mihomo_managed_entries）注入编译器的一等 rule_direct 输入（§4.5、A5 #1）。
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
	RawOptions    map[string]any    `json:"raw_options,omitempty"` // 仅用于 passthrough_http（A4 #1）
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

// CompileInput 定义纯函数编译器的全部输入（§4.1）。
type CompileInput struct {
	Sources             []CompileSourceInput
	ManualNodes         []CompileManualNodeInput
	Groups              []CompileGroupInput
	RuleProviders       []CompileRuleProviderInput
	Rules               []CompileRuleInput
	ManagedDirectRules  []ManagedDirectRule
	Layout              *ImportLayout // 导入时提取的键序/空键/风格元数据（M4b §4 #1，可空）
	PlaceholderKeywords []string
	Now                 time.Time
}

// CompileWarning 表示编译过程中的非致命告警（§4.2）。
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

// CompileOutput 表示纯函数编译器的确定性输出（§4.1）。
type CompileOutput struct {
	// Sections 映射 5 个顶层键名 -> 对应已渲染的完整 YAML 块文本（含顶层 "key:" 行；为空表示该顶层键省略）。
	Sections map[string]string
	// SectionPresent 标记某顶层键是否应输出到 config.yaml（区分「省略键」与「显式存在」）。
	SectionPresent map[string]bool
	// ProviderFiles 映射文件名（<source_id>.yaml）-> 编译产物。
	ProviderFiles map[string]*CompiledProviderFile
	// ProviderNodeCounts 映射 provider 名（source.name）-> 期望节点数（仅包含 ohmynet file provider，供写后校验 §5 #3）。
	ProviderNodeCounts map[string]int
	// SourceNodes 映射 source.name -> 处理后的节点列表（用于组预览与导入比较）。
	SourceNodes map[string][]ProxyNode
	// ExpectedRuleCount 编译后有效 rules 总条数（含托管 rule_direct 与普通规则，供 GET /rules 校验）。
	ExpectedRuleCount int
	// ManagedRuleLines 编译后位于 rules 最前面的托管行列表（用于验证与 A5 协同）。
	ManagedRuleLines []string
	// Warnings 编译告警列表。
	Warnings []CompileWarning
}

// ValidateRawOptionsNoSecrets 校验 passthrough_http 的 raw_options 不得包含顶层 url、任何 header 或任何敏感键（A4 #1）。
// 允许 health-check.url 作为测速探测地址，前提是不得包含 userinfo 或 query 凭据参数。
func ValidateRawOptionsNoSecrets(raw map[string]any) error {
	return scanMapForSensitiveKeys(raw, "raw_options", 0)
}

func scanMapForSensitiveKeys(v any, path string, depth int) error {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			kl := NormalizeMihomoKey(k)
			if kl == "header" || kl == "headers" || SensitiveRedactKeys[kl] {
				return fmt.Errorf("%w: %s contains forbidden sensitive key %q (store in secret store instead)", ErrForbiddenField, path, k)
			}
			if kl == "url" {
				// 顶层 url 必须存进 url_secret；仅放行 health-check.url 且不含 userinfo/query 的纯探测地址。
				if depth == 1 && strings.HasSuffix(NormalizeMihomoKey(path), ".health-check") {
					s, ok := val.(string)
					if ok && isSafeHealthCheckURL(s) {
						continue
					}
				}
				return fmt.Errorf("%w: %s contains forbidden key %q (store URL in secret store instead)", ErrForbiddenField, path, k)
			}
			if err := scanMapForSensitiveKeys(val, path+"."+k, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for i, item := range x {
			if err := scanMapForSensitiveKeys(item, fmt.Sprintf("%s[%d]", path, i), depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func isSafeHealthCheckURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return true
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	return u.User == nil && u.RawQuery == ""
}

// ValidateProviderOverride 校验 subscription / local_file 的 override 字段是否在白名单内（§4.3、B3）。
func ValidateProviderOverride(override map[string]any) error {
	for k := range override {
		kl := NormalizeMihomoKey(k)
		if ForbiddenProviderOverrideKeys[kl] {
			return fmt.Errorf("%w: override key %q is forbidden on managed proxy sources", ErrForbiddenField, k)
		}
		if !AllowedProviderOverrideKeys[kl] {
			return fmt.Errorf("%w: override key %q is not in whitelist", ErrForbiddenField, k)
		}
	}
	return nil
}

// ValidateGroupOptions 校验策略组 options 中不含被禁字段 interface-name / routing-mark（§4.4、B3）。
func ValidateGroupOptions(opts map[string]any) error {
	return scanGroupOptionsForForbidden(opts, "")
}

func scanGroupOptionsForForbidden(v any, prefix string) error {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			kl := NormalizeMihomoKey(k)
			if ForbiddenGroupOptionKeys[kl] {
				return fmt.Errorf("%w: group option %q is forbidden and must be removed", ErrForbiddenField, k)
			}
			if err := scanGroupOptionsForForbidden(val, prefix+"."+k); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range x {
			if err := scanGroupOptionsForForbidden(item, prefix); err != nil {
				return err
			}
		}
	}
	return nil
}

// FormatManagedDirectRuleLine 按 M3a editor.go 逐字节一致的格式渲染单条托管 rule_direct 行（§4.5、A5 #1）。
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

// Compile 是纯函数代理配置编译器（§4）：相同输入保证逐字节完全相同的输出。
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

	// 按固定顺序拷贝输入切片（order ASC, name/id ASC），确保纯函数确定性。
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

	// 1. 共享命名空间唯一性校验：组名、启用手动节点名、启用来源名不得重名（§4.2）。
	namespace := make(map[string]string) // name -> kind
	claimName := func(name, kind string) error {
		n := strings.TrimSpace(name)
		if n == "" {
			return fmt.Errorf("%w: %s name cannot be empty", ErrCompileFailed, kind)
		}
		if BuiltinPolicies[n] {
			return fmt.Errorf("%w: %s name %q conflicts with built-in policy", ErrCompileFailed, kind, n)
		}
		if prev, exists := namespace[n]; exists {
			return fmt.Errorf("%w: duplicate name %q across %s and %s", ErrCompileFailed, n, prev, kind)
		}
		namespace[n] = kind
		return nil
	}

	groupNames := make(map[string]bool, len(groups))
	for _, g := range groups {
		if err := claimName(g.Name, "proxy_group"); err != nil {
			return nil, err
		}
		if !AllowedGroupTypes[strings.ToLower(strings.TrimSpace(g.Type))] {
			return nil, fmt.Errorf("%w: unsupported group type %q for group %q", ErrCompileFailed, g.Type, g.Name)
		}
		if err := ValidateGroupOptions(g.Options); err != nil {
			return nil, fmt.Errorf("%w: group %q: %v", ErrCompileFailed, g.Name, err)
		}
		groupNames[strings.TrimSpace(g.Name)] = true
	}

	manualNodeNames := make(map[string]bool, len(manualNodes))
	activeManualNodes := make([]ProxyNode, 0, len(manualNodes))
	for _, mn := range manualNodes {
		if !mn.Enabled {
			continue
		}
		nName := strings.TrimSpace(mn.Name)
		if nName == "" && mn.Node != nil {
			nName = mn.Node.Name()
		}
		if err := claimName(nName, "manual_node"); err != nil {
			return nil, err
		}
		if mn.Node == nil {
			return nil, fmt.Errorf("%w: manual node %q has empty definition", ErrCompileFailed, nName)
		}
		node := mn.Node.Clone()
		node["name"] = nName
		typ := node.Type()
		if !AllowedProxyTypes[typ] {
			return nil, fmt.Errorf("%w: manual node %q has unsupported type %q", ErrCompileFailed, nName, typ)
		}
		node["type"] = typ
		manualNodeNames[nName] = true
		activeManualNodes = append(activeManualNodes, node)
	}

	// 2. 处理来源并生成 provider 文件与 proxy-providers 映射（§4.3、A4 #1）。
	activeSourceNames := make(map[string]bool, len(sources))
	sourceKinds := make(map[string]string, len(sources))
	compiledProviders := make([]namedMapEntry, 0, len(sources))
	// 用于检测组内直接引用的节点是否被去重或过滤删掉。
	allProviderNodeNames := make(map[string]bool)

	for _, src := range sources {
		if !src.Enabled {
			continue
		}
		sName := strings.TrimSpace(src.Name)
		if err := claimName(sName, "proxy_source"); err != nil {
			return nil, err
		}
		activeSourceNames[sName] = true
		sourceKinds[sName] = src.Kind

		switch src.Kind {
		case SourceKindSubscription, SourceKindLocalFile:
			if err := ValidateProviderOverride(src.Override); err != nil {
				return nil, fmt.Errorf("%w: source %q: %v", ErrCompileFailed, sName, err)
			}
			if !src.HasSnapshot {
				out.Warnings = append(out.Warnings, CompileWarning{
					Code:    "source_no_snapshot",
					Message: fmt.Sprintf("source %q has no successful snapshot yet; referencing groups will have fewer nodes", sName),
					Detail:  map[string]any{"source": sName, "source_id": src.ID},
				})
			}
			// 订阅到期与低流量告警（§4.2：<5% 或 7 天内到期）。
			if src.UserInfo != nil {
				checkUserInfoWarnings(src.Name, src.UserInfo, now, &out.Warnings)
			}

			procOpts := ProcessOptions{
				IsSubscription:      src.Kind == SourceKindSubscription,
				PlaceholderKeywords: in.PlaceholderKeywords,
				Filter:              src.Filter,
				ExcludeFilter:       src.ExcludeFilter,
				RenameRules:         src.RenameRules,
				NamePrefix:          src.NamePrefix,
				Deduplicate:         src.Kind == SourceKindSubscription,
			}
			procRes, err := ProcessNodes(src.SnapshotNodes, procOpts)
			if err != nil {
				return nil, fmt.Errorf("%w: process source %q: %v", ErrCompileFailed, sName, err)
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
				allProviderNodeNames[n.Name()] = true
			}

			// 渲染确定性 provider 文件内容（proxies: [...]）
			provFileBytes, err := renderProviderFileYAML(procRes.Nodes)
			if err != nil {
				return nil, fmt.Errorf("%w: render provider file for %q: %v", ErrCompileFailed, sName, err)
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
			compiledProviders = append(compiledProviders, namedMapEntry{Name: sName, Value: provMap})

		case SourceKindPassthroughHTTP:
			// A4 #1：passthrough_http 仅使用 raw_options（校验不含敏感键）+ 密钥库还原的 url/header。
			if err := ValidateRawOptionsNoSecrets(src.RawOptions); err != nil {
				return nil, fmt.Errorf("%w: source %q: %v", ErrCompileFailed, sName, err)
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
			compiledProviders = append(compiledProviders, namedMapEntry{Name: sName, Value: provMap})

		default:
			return nil, fmt.Errorf("%w: unsupported source kind %q for source %q", ErrCompileFailed, src.Kind, sName)
		}
	}

	// 3. 策略组引用环检测（§4.2）。
	if err := detectGroupCycles(groups, groupNames); err != nil {
		return nil, err
	}

	// 4. 校验策略组成员与 use，生成确定性 proxy-groups 列表。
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
			if !activeSourceNames[uName] {
				return nil, fmt.Errorf("%w: group %q references unknown or disabled provider %q in use", ErrCompileFailed, gName, uName)
			}
			validUse = append(validUse, uName)
		}

		// 校验 members：内置策略、组名、启用手动节点或 provider 节点；缺失的成员跳过并告警（§4.2 / neko-cube:245）。
		validMembers := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			mName := strings.TrimSpace(m)
			if mName == "" {
				continue
			}
			if BuiltinPolicies[mName] || groupNames[mName] || manualNodeNames[mName] || allProviderNodeNames[mName] {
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

		// 若该组设置了 filter / exclude-filter 且仅依赖已知快照的托管来源，检查过滤后是否为空（§4.2 告警）。
		if err := checkGroupFilterEmptiness(g, validMembers, validUse, sourceKinds, out.SourceNodes, &out.Warnings); err != nil {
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

	// 5. rule-providers 透传编译。
	ruleProviderNames := make(map[string]bool, len(ruleProviders))
	compiledRuleProviders := make([]namedMapEntry, 0, len(ruleProviders))
	for _, rp := range ruleProviders {
		rpName := strings.TrimSpace(rp.Name)
		if rpName == "" {
			return nil, fmt.Errorf("%w: rule-provider name cannot be empty", ErrCompileFailed)
		}
		if ruleProviderNames[rpName] {
			return nil, fmt.Errorf("%w: duplicate rule-provider name %q", ErrCompileFailed, rpName)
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

	// 6. 先校验业务规则并收集非托管 DOMAIN,...,DIRECT 等价键（与 M3a filterUnmanagedDuplicates 保持 100% 一致，M2 / A5 #1），
	// 再对托管块 rule_direct 按 (Value, OwnedBy) 排序并去重过滤，确保 full <-> off 切换零 diff。
	validUserRules := make([]string, 0, len(rules))
	unmanagedDirectEquiv := make(map[string]string)
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		parsed, err := ParseAndValidateRule(r.Raw)
		if err != nil {
			return nil, err
		}
		if !BuiltinPolicies[parsed.Policy] && !groupNames[parsed.Policy] && !manualNodeNames[parsed.Policy] {
			return nil, fmt.Errorf("%w: rule %q references unknown policy %q", ErrCompileFailed, parsed.Raw, parsed.Policy)
		}
		if parsed.RuleSetName != "" && !ruleProviderNames[parsed.RuleSetName] {
			return nil, fmt.Errorf("%w: RULE-SET rule %q references unknown rule-provider %q", ErrCompileFailed, parsed.Raw, parsed.RuleSetName)
		}
		validUserRules = append(validUserRules, parsed.Raw)
		if eq := canonicalDirectRuleEquivKey(parsed.Raw); eq != "" {
			if _, exists := unmanagedDirectEquiv[eq]; !exists {
				unmanagedDirectEquiv[eq] = parsed.Raw
			}
		}
	}

	// M4c R4：检测位于第一条 MATCH 之后的不可达规则（不删除，不破坏导入 noop，仅在预览中告警）。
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

	managedDirect := make([]ManagedDirectRule, 0, len(in.ManagedDirectRules))
	seenManagedVal := make(map[string]bool, len(in.ManagedDirectRules))
	for _, m := range in.ManagedDirectRules {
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
	// 按 (Value, OwnedBy) 排序，与 M3a editor.go 逐字节一致，确保 full <-> off 切换零 diff（A5 #1）。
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

	// 7. 渲染 5 个顶层键的确定性 YAML 块（保留导入时的原始键序、空键占位与风格，M4b §4 #1）。
	renderEmptyIfImported := func(secKey string) {
		if in.Layout == nil || in.Layout.EmptySections == nil {
			return
		}
		if lit, ok := in.Layout.EmptySections[secKey]; ok {
			if lit == "" {
				out.Sections[secKey] = secKey + ":"
			} else {
				out.Sections[secKey] = secKey + ": " + lit
			}
			out.SectionPresent[secKey] = true
		}
	}

	if len(activeManualNodes) > 0 {
		var fmts map[string]*YAMLFormatNode
		if in.Layout != nil {
			fmts = in.Layout.ManualNodes
		}
		s, err := renderTopLevelProxiesYAMLWithLayout(activeManualNodes, fmts)
		if err != nil {
			return nil, err
		}
		out.Sections["proxies"] = s
		out.SectionPresent["proxies"] = true
	} else {
		renderEmptyIfImported("proxies")
	}
	if len(compiledProviders) > 0 {
		var fmts map[string]*YAMLFormatNode
		if in.Layout != nil {
			fmts = in.Layout.Providers
		}
		s, err := renderTopLevelNamedMappingYAMLWithLayout("proxy-providers", compiledProviders, providerFieldOrder, fmts)
		if err != nil {
			return nil, err
		}
		out.Sections["proxy-providers"] = s
		out.SectionPresent["proxy-providers"] = true
	} else {
		renderEmptyIfImported("proxy-providers")
	}
	if len(compiledGroups) > 0 {
		var fmts map[string]*YAMLFormatNode
		if in.Layout != nil {
			fmts = in.Layout.Groups
		}
		s, err := renderTopLevelGroupsYAMLWithLayout(compiledGroups, fmts)
		if err != nil {
			return nil, err
		}
		out.Sections["proxy-groups"] = s
		out.SectionPresent["proxy-groups"] = true
	} else {
		renderEmptyIfImported("proxy-groups")
	}
	if len(compiledRuleProviders) > 0 {
		var fmts map[string]*YAMLFormatNode
		if in.Layout != nil {
			fmts = in.Layout.RuleProviders
		}
		s, err := renderTopLevelNamedMappingYAMLWithLayout("rule-providers", compiledRuleProviders, ruleProviderFieldOrder, fmts)
		if err != nil {
			return nil, err
		}
		out.Sections["rule-providers"] = s
		out.SectionPresent["rule-providers"] = true
	} else {
		renderEmptyIfImported("rule-providers")
	}
	if len(managedLines) > 0 || len(validUserRules) > 0 {
		var ruleStyles map[string]uint32
		if in.Layout != nil {
			ruleStyles = in.Layout.RuleStyles
		}
		out.Sections["rules"] = renderTopLevelRulesYAMLWithLayout(managedLines, validUserRules, ruleStyles)
		out.SectionPresent["rules"] = true
	} else {
		renderEmptyIfImported("rules")
	}

	return out, nil
}

type namedMapEntry struct {
	Name  string
	Value map[string]any
}

func detectGroupCycles(groups []CompileGroupInput, groupNames map[string]bool) error {
	adj := make(map[string][]string, len(groups))
	for _, g := range groups {
		gName := strings.TrimSpace(g.Name)
		for _, m := range g.Members {
			mName := strings.TrimSpace(m)
			if groupNames[mName] {
				adj[gName] = append(adj[gName], mName)
			}
		}
	}
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(groups))
	var path []string

	var dfs func(u string) error
	dfs = func(u string) error {
		state[u] = visiting
		path = append(path, u)
		for _, v := range adj[u] {
			if state[v] == visiting {
				return fmt.Errorf("%w: proxy group cycle detected involving %q -> %q", ErrCompileFailed, u, v)
			}
			if state[v] == unvisited {
				if err := dfs(v); err != nil {
					return err
				}
			}
		}
		path = path[:len(path)-1]
		state[u] = visited
		return nil
	}

	for _, g := range groups {
		name := strings.TrimSpace(g.Name)
		if state[name] == unvisited {
			if err := dfs(name); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkGroupFilterEmptiness(
	g CompileGroupInput,
	validMembers []string,
	validUse []string,
	sourceKinds map[string]string,
	sourceNodes map[string][]ProxyNode,
	warnings *[]CompileWarning,
) error {
	if strings.TrimSpace(g.Filter) == "" && strings.TrimSpace(g.ExcludeFilter) == "" {
		return nil
	}
	gf, err := compileMihomoGroupFilter(g.Filter, g.ExcludeFilter, "")
	if err != nil {
		return fmt.Errorf("%w: group %q invalid filter/exclude-filter regex: %v", ErrCompileFailed, g.Name, err)
	}
	if len(validUse) == 0 || len(validMembers) > 0 {
		return nil
	}
	// 仅当该组引用的所有 provider 均为 ohmynet 已知节点集合（非 passthrough_http）时才统计过滤结果。
	var candidateNames []string
	nodeTypes := make(map[string]string)
	for _, u := range validUse {
		if sourceKinds[u] == SourceKindPassthroughHTTP {
			return nil
		}
		for _, n := range sourceNodes[u] {
			name := n.Name()
			candidateNames = append(candidateNames, name)
			nodeTypes[name] = n.Type()
		}
	}
	if len(candidateNames) == 0 {
		return nil
	}
	matched, err := gf.apply(candidateNames, nodeTypes)
	if err != nil {
		return fmt.Errorf("%w: group %q filter/exclude-filter evaluation failed: %v", ErrCompileFailed, g.Name, err)
	}
	if len(matched) == 0 {
		*warnings = append(*warnings, CompileWarning{
			Code:    "group_filter_empty",
			Message: fmt.Sprintf("proxy group %q matched 0 nodes after filter/exclude-filter", g.Name),
			Detail:  map[string]any{"group": g.Name},
		})
	}
	return nil
}

// collectUnreachableRulesAfterMatch 找出最终规则序列中位于第一条 MATCH 之后的全部规则（M4c R4）。
// 仅用于生成告警，不修改或删除原规则。
func collectUnreachableRulesAfterMatch(rules []string) []string {
	seenMatch := false
	var unreachable []string
	for _, raw := range rules {
		parsed, err := ParseAndValidateRule(raw)
		if err != nil {
			continue
		}
		if seenMatch {
			unreachable = append(unreachable, parsed.Raw)
			continue
		}
		if strings.EqualFold(parsed.Type, "MATCH") {
			seenMatch = true
		}
	}
	return unreachable
}

func checkUserInfoWarnings(sourceName string, info *UserInfo, now time.Time, warnings *[]CompileWarning) {
	if info == nil {
		return
	}
	if info.Total > 0 {
		used := info.Upload + info.Download
		remaining := info.Total - used
		if remaining < 0 {
			remaining = 0
		}
		if float64(remaining)/float64(info.Total) < 0.05 {
			*warnings = append(*warnings, CompileWarning{
				Code:    "subscription_low_traffic",
				Message: fmt.Sprintf("subscription %q remaining traffic is below 5%%", sourceName),
				Detail:  map[string]any{"source": sourceName, "remaining": remaining, "total": info.Total},
			})
		}
	}
	if info.Expire > 0 {
		expTime := time.Unix(info.Expire, 0).UTC()
		if expTime.Before(now) {
			*warnings = append(*warnings, CompileWarning{
				Code:    "subscription_expired",
				Message: fmt.Sprintf("subscription %q has expired at %s", sourceName, expTime.Format(time.RFC3339)),
				Detail:  map[string]any{"source": sourceName, "expire": info.Expire},
			})
		} else if expTime.Sub(now) <= 7*24*time.Hour {
			*warnings = append(*warnings, CompileWarning{
				Code:    "subscription_expiring_soon",
				Message: fmt.Sprintf("subscription %q will expire within 7 days (%s)", sourceName, expTime.Format(time.RFC3339)),
				Detail:  map[string]any{"source": sourceName, "expire": info.Expire},
			})
		}
	}
}

func anyToBool(v any) bool {
	b, _ := v.(bool)
	return b
}

// -----------------------------------------------------------------------------
// 确定性 YAML 渲染辅助（固定键序，确保相同输入产生逐字节相同的输出，§4.1）
// -----------------------------------------------------------------------------

var (
	proxyNodeFieldOrder = []string{
		"name", "type", "server", "port",
		"cipher", "password", "uuid", "alterId", "username",
		"udp", "tls", "sni", "servername", "skip-cert-verify",
		"client-fingerprint", "fingerprint", "alpn", "flow",
		"network", "ws-opts", "grpc-opts", "h2-opts", "http-opts", "reality-opts",
		"plugin", "plugin-opts",
		"obfs", "obfs-password", "ports",
		"congestion-controller", "udp-relay-mode", "disable-sni",
		"dialer-proxy",
	}
	providerFieldOrder = []string{
		"type", "url", "path", "interval", "header",
		"proxy", "size-limit", "filter", "exclude-filter", "exclude-type",
		"health-check", "override", "payload",
	}
	groupFieldOrder = []string{
		"name", "type", "proxies", "use",
		"filter", "exclude-filter", "exclude-type",
		"include-all", "include-all-proxies", "include-all-providers",
		"url", "interval", "tolerance", "lazy", "timeout", "max-failed-times",
		"strategy", "disable-udp", "hidden", "icon", "expected-status",
	}
	ruleProviderFieldOrder = []string{
		"type", "behavior", "format", "url", "path", "interval", "header", "proxy", "size-limit", "payload",
	}
)

func renderProviderFileYAML(nodes []ProxyNode) ([]byte, error) {
	root := &yaml.Node{Kind: yaml.MappingNode}
	seq := &yaml.Node{Kind: yaml.SequenceNode}
	for _, n := range nodes {
		seq.Content = append(seq.Content, buildOrderedMapNode(map[string]any(n), proxyNodeFieldOrder))
	}
	root.Content = append(root.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxies"},
		seq,
	)
	return encodeYAMLNode(root)
}

func renderTopLevelProxiesYAMLWithLayout(nodes []ProxyNode, fmts map[string]*YAMLFormatNode) (string, error) {
	root := &yaml.Node{Kind: yaml.MappingNode}
	seq := &yaml.Node{Kind: yaml.SequenceNode}
	for _, n := range nodes {
		var fn *YAMLFormatNode
		if fmts != nil {
			fn = fmts[n.Name()]
		}
		seq.Content = append(seq.Content, buildOrderedMapNodeWithFormat(map[string]any(n), proxyNodeFieldOrder, fn))
	}
	root.Content = append(root.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxies"},
		seq,
	)
	b, err := encodeYAMLNode(root)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\n"), nil
}

func renderTopLevelNamedMappingYAMLWithLayout(topKey string, entries []namedMapEntry, fieldOrder []string, fmts map[string]*YAMLFormatNode) (string, error) {
	root := &yaml.Node{Kind: yaml.MappingNode}
	outer := &yaml.Node{Kind: yaml.MappingNode}
	for _, ent := range entries {
		var fn *YAMLFormatNode
		if fmts != nil {
			fn = fmts[ent.Name]
		}
		outer.Content = append(outer.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: ent.Name},
			buildOrderedMapNodeWithFormat(ent.Value, fieldOrder, fn),
		)
	}
	root.Content = append(root.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: topKey},
		outer,
	)
	b, err := encodeYAMLNode(root)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\n"), nil
}

func renderTopLevelGroupsYAMLWithLayout(groups []map[string]any, fmts map[string]*YAMLFormatNode) (string, error) {
	root := &yaml.Node{Kind: yaml.MappingNode}
	seq := &yaml.Node{Kind: yaml.SequenceNode}
	for _, g := range groups {
		var fn *YAMLFormatNode
		if fmts != nil {
			if gName, _ := g["name"].(string); gName != "" {
				fn = fmts[gName]
			}
		}
		seq.Content = append(seq.Content, buildOrderedMapNodeWithFormat(g, groupFieldOrder, fn))
	}
	root.Content = append(root.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxy-groups"},
		seq,
	)
	b, err := encodeYAMLNode(root)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\n"), nil
}

func renderTopLevelRulesYAMLWithLayout(managedLines, userRules []string, ruleStyles map[string]uint32) string {
	var buf strings.Builder
	buf.WriteString("rules:\n")
	for _, ml := range managedLines {
		buf.WriteString("  ")
		buf.WriteString(ml)
		buf.WriteByte('\n')
	}
	for _, ur := range userRules {
		buf.WriteString("  - ")
		if ruleStyles != nil {
			if st, ok := ruleStyles[ur]; ok && st != 0 {
				buf.WriteString(renderYAMLScalarInlineWithStyle(ur, st))
				buf.WriteByte('\n')
				continue
			}
		}
		buf.WriteString(renderYAMLScalarInline(ur))
		buf.WriteByte('\n')
	}
	return strings.TrimRight(buf.String(), "\n")
}

func renderYAMLScalarInline(s string) string {
	n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	_ = enc.Encode(n)
	_ = enc.Close()
	return strings.TrimSpace(buf.String())
}

func buildOrderedMapNode(m map[string]any, priorityKeys []string) *yaml.Node {
	node := &yaml.Node{Kind: yaml.MappingNode}
	seen := make(map[string]bool, len(m))
	for _, k := range priorityKeys {
		if v, ok := m[k]; ok {
			node.Content = append(node.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k},
				buildValueNode(v),
			)
			seen[k] = true
		}
	}
	rest := make([]string, 0, len(m))
	for k := range m {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		node.Content = append(node.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k},
			buildValueNode(m[k]),
		)
	}
	return node
}

func buildValueNode(v any) *yaml.Node {
	switch x := v.(type) {
	case map[string]any:
		return buildOrderedMapNode(x, nil)
	case []string:
		seq := &yaml.Node{Kind: yaml.SequenceNode}
		for _, item := range x {
			seq.Content = append(seq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: item})
		}
		return seq
	case []any:
		seq := &yaml.Node{Kind: yaml.SequenceNode}
		for _, item := range x {
			seq.Content = append(seq.Content, buildValueNode(item))
		}
		return seq
	default:
		var n yaml.Node
		if err := n.Encode(x); err != nil {
			return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: fmt.Sprint(x)}
		}
		return &n
	}
}

func encodeYAMLNode(root *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		_ = enc.Close()
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// canonicalDirectRuleEquivKey 返回与 M3a editor.go canonicalEquivKey(KindRuleDirect, raw) 完全一致的等价键，
// 用于在编译阶段跳过已被用户非托管规则覆盖的 DOMAIN,<domain>,DIRECT 条目（M2 / A5 #1）。
func canonicalDirectRuleEquivKey(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	parts := strings.Split(v, ",")
	if len(parts) < 3 {
		return ""
	}
	ruleType := strings.ToUpper(strings.TrimSpace(parts[0]))
	payload := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parts[1]), "."))
	target := strings.ToUpper(strings.TrimSpace(parts[2]))
	if ruleType == "DOMAIN" && target == "DIRECT" && payload != "" {
		return "DOMAIN," + payload + ",DIRECT"
	}
	return ""
}
