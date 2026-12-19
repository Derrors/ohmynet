package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// ImportOptions 控制导入现有 mihomo 配置的行为。
type ImportOptions struct {
	// StripForbiddenGroupFields 为 true 时允许剥离策略组中的 interface-name / routing-mark 字段；
	// 默认 false 时遇到这两个字段立即报错要求用户确认后再删除。
	StripForbiddenGroupFields bool `json:"strip_forbidden_group_fields"`
}

// ImportCounts 记录导入拆解出的各部分条目数。
type ImportCounts struct {
	ManualNodes   int `json:"manual_nodes"`
	Sources       int `json:"sources"`
	Groups        int `json:"groups"`
	RuleProviders int `json:"rule_providers"`
	Rules         int `json:"rules"`
	ManagedRules  int `json:"managed_rules"`
}

// ImportReport 是持久化到 proxy_imports.report 并返回给前端的脱敏导入报告。
type ImportReport struct {
	SourceSHA256            string           `json:"source_sha256"`
	Counts                  ImportCounts     `json:"counts"`
	UnreferencedFiles       []string         `json:"unreferenced_files,omitempty"`
	PreservedExtraFields    []string         `json:"preserved_extra_fields,omitempty"`
	StrippedForbiddenFields []string         `json:"stripped_forbidden_fields,omitempty"`
	IgnoredFields           []string         `json:"ignored_fields,omitempty"`
	LostCommentCount        int              `json:"lost_comment_count"`
	IsGitRepo               bool             `json:"is_git_repo"`
	GitRepoWarning          string           `json:"git_repo_warning,omitempty"`
	RoundTrip               *RoundTripResult `json:"round_trip"`
	CompileWarnings         []CompileWarning `json:"compile_warnings,omitempty"`
}

// ImportedManualNode 表示从顶层 proxies 拆解出的手动节点。
type ImportedManualNode struct {
	Name  string
	Order int
	Node  ProxyNode
}

// ImportedSource 表示从 proxy-providers 拆解出的来源（http -> passthrough_http, file -> local_file）。
type ImportedSource struct {
	TempID       string // 用于预编译往返校验的稳定临时 ID
	Name         string
	Kind         string // passthrough_http | local_file
	Order        int
	RawURL       string         // 仅内存，持久化时存入 kind=proxy 密钥库
	RawHeaders   map[string]any // 仅内存，持久化时存入 kind=proxy 密钥库
	RawOptions   map[string]any // passthrough_http 非敏感透传字段
	HealthCheck  map[string]any // local_file
	Override     map[string]any // local_file
	LocalPath    string         // local_file 原始路径
	FileRawBytes []byte         // local_file 只读读取的原始文件内容（用于创建首份加密快照）
	FileNodes    []ProxyNode    // local_file 解析出的节点列表
}

// ImportedGroup 表示从 proxy-groups 拆解出的策略组。
type ImportedGroup struct {
	Name          string
	Type          string
	Members       []string
	Use           []string
	Filter        string
	ExcludeFilter string
	Options       map[string]any
	Order         int
}

// ImportedRuleProvider 表示从 rule-providers 拆解出的规则源。
type ImportedRuleProvider struct {
	Name       string
	Order      int
	RawURL     string         // 仅内存，存入 kind=proxy 密钥库
	RawHeaders map[string]any // 仅内存，存入 kind=proxy 密钥库
	Definition map[string]any
}

// ImportedRule 表示从 rules 拆解出的用户规则（不含 # ohmynet:managed 行）。
type ImportedRule struct {
	Order int
	Raw   string
}

// ParsedImportBundle 是只读解析 config.yaml 后的完整内存中间态（含导入报告与往返校验结果）。
type ParsedImportBundle struct {
	ManualNodes       []ImportedManualNode
	Sources           []ImportedSource
	Groups            []ImportedGroup
	RuleProviders     []ImportedRuleProvider
	Rules             []ImportedRule
	ManagedDirect     []ManagedDirectRule
	Layout            *ImportLayout
	OrigFileProviders map[string][]byte
	Compiled          *CompileOutput
	Report            *ImportReport
}

// ParseConfigForImport 只读拆解一份现有 mihomo config.yaml，并立即编译执行语义往返比较。
// configDir 用于解析 file 类型 proxy-provider 相对路径、发现未引用 YAML 文件以及检测 git 仓库；
// 如果 configDir 为空（如纯内存测试），仅跳过磁盘目录扫描。
func ParseConfigForImport(configYAML []byte, configDir string, opts ImportOptions) (*ParsedImportBundle, error) {
	sum := sha256.Sum256(configYAML)
	sourceSHA := hex.EncodeToString(sum[:])

	root, body, err := parseImportYAMLRoot(configYAML)
	if err != nil {
		return nil, err
	}

	rawLines := strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n")
	report := &ImportReport{
		SourceSHA256: sourceSHA,
	}
	bundle := &ParsedImportBundle{
		OrigFileProviders: make(map[string][]byte),
		Report:            report,
	}

	referencedPaths := make(map[string]bool)
	lostComments := 0

	// 1. proxies -> 手动节点
	manualNodes, c1, err := parseImportedProxiesSection(root)
	if err != nil {
		return nil, err
	}
	bundle.ManualNodes = manualNodes
	lostComments += c1

	// 2. proxy-providers -> http 转为 passthrough_http，file 转为 local_file（只读不改写原文件）
	c2, err := parseImportedProxyProvidersSection(root, configDir, referencedPaths, bundle, report)
	if err != nil {
		return nil, err
	}
	lostComments += c2

	// 3. proxy-groups -> 策略组（白名单外字段保留到 options 并记录；interface-name/routing-mark 需确认）
	groups, c3, err := parseImportedProxyGroupsSection(root, opts, report)
	if err != nil {
		return nil, err
	}
	bundle.Groups = groups
	lostComments += c3

	// 4. rule-providers -> 透传（url/header 走密钥库，其余存 definition）
	ruleProviders, c4, err := parseImportedRuleProvidersSection(root, configDir, referencedPaths)
	if err != nil {
		return nil, err
	}
	bundle.RuleProviders = ruleProviders
	lostComments += c4

	// 5. rules -> 规则（跳过带 # ohmynet:managed 标记的条目）
	rules, managedDirect, c5, err := parseImportedRulesSection(root, rawLines)
	if err != nil {
		return nil, err
	}
	bundle.Rules = rules
	bundle.ManagedDirect = managedDirect
	lostComments += c5

	report.Counts = ImportCounts{
		ManualNodes:   len(bundle.ManualNodes),
		Sources:       len(bundle.Sources),
		Groups:        len(bundle.Groups),
		RuleProviders: len(bundle.RuleProviders),
		Rules:         len(bundle.Rules),
		ManagedRules:  len(bundle.ManagedDirect),
	}
	report.LostCommentCount = lostComments
	sort.Strings(report.PreservedExtraFields)
	sort.Strings(report.StrippedForbiddenFields)
	sort.Strings(report.IgnoredFields)

	if configDir != "" {
		if isInsideGitRepo(configDir) {
			report.IsGitRepo = true
			report.GitRepoWarning = "ohmynet 写入后会产生未提交的改动，ohmynet 不会执行 git 操作"
		}
		report.UnreferencedFiles = findUnreferencedYAMLFiles(configDir, referencedPaths)
	}

	// 提取导入时的键序/空键/标量风格元数据（纯结构，不含敏感值）。
	bundle.Layout = ExtractImportLayout(body)

	// 立即编译并执行语义往返比较。
	compileIn := bundle.ToCompileInput()
	compiled, err := Compile(compileIn)
	if err != nil {
		report.RoundTrip = &RoundTripResult{
			Equivalent: false,
			DisallowedDiffs: []RoundTripDiffItem{{
				Kind:    "compile_error",
				Path:    "(compile)",
				Message: err.Error(),
			}},
		}
		return bundle, nil
	}
	bundle.Compiled = compiled
	report.CompileWarnings = compiled.Warnings

	rt, err := CompareImportRoundTrip(configYAML, bundle.OrigFileProviders, compiled, lostComments)
	if err != nil {
		return nil, err
	}
	report.RoundTrip = rt
	return bundle, nil
}

func parseImportYAMLRoot(configYAML []byte) (*yaml.Node, []byte, error) {
	body := bytes.TrimPrefix(configYAML, []byte{0xEF, 0xBB, 0xBF})
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, fmt.Errorf("%w: failed to parse config.yaml: %v", ErrInvalidInput, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, nil, fmt.Errorf("%w: multi-document YAML is not supported", ErrInvalidInput)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, fmt.Errorf("%w: config.yaml root must be a YAML mapping", ErrInvalidInput)
	}
	if hasYAMLAnchorOrAlias(&doc) {
		return nil, nil, fmt.Errorf("%w: YAML anchors and aliases are not supported; please expand them before importing", ErrInvalidInput)
	}
	return doc.Content[0], body, nil
}

func parseImportedProxiesSection(root *yaml.Node) ([]ImportedManualNode, int, error) {
	val := findYAMLMapValue(root, "proxies")
	if val == nil || isYAMLNodeEmptySection(val) {
		return nil, 0, nil
	}
	lost := countCommentsInSubtree(val, false)
	if val.Kind != yaml.SequenceNode {
		return nil, 0, fmt.Errorf("%w: top-level proxies must be a sequence", ErrInvalidInput)
	}
	out := make([]ImportedManualNode, 0, len(val.Content))
	for idx, item := range val.Content {
		var m map[string]any
		if err := item.Decode(&m); err != nil {
			return nil, 0, fmt.Errorf("%w: decode proxies[%d]: %v", ErrInvalidInput, idx, err)
		}
		node := normalizeDecodedNode(m)
		out = append(out, ImportedManualNode{
			Name:  node.Name(),
			Order: idx + 1,
			Node:  node,
		})
	}
	return out, lost, nil
}

func parseImportedProxyProvidersSection(
	root *yaml.Node,
	configDir string,
	referencedPaths map[string]bool,
	bundle *ParsedImportBundle,
	report *ImportReport,
) (int, error) {
	val := findYAMLMapValue(root, "proxy-providers")
	if val == nil || isYAMLNodeEmptySection(val) {
		return 0, nil
	}
	lost := countCommentsInSubtree(val, false)
	if val.Kind != yaml.MappingNode {
		return 0, fmt.Errorf("%w: top-level proxy-providers must be a mapping", ErrInvalidInput)
	}
	order := 0
	for i := 0; i+1 < len(val.Content); i += 2 {
		order++
		pName := strings.TrimSpace(val.Content[i].Value)
		pNode := val.Content[i+1]
		var m map[string]any
		if err := pNode.Decode(&m); err != nil {
			return 0, fmt.Errorf("%w: decode proxy-providers.%s: %v", ErrInvalidInput, pName, err)
		}
		norm := normalizeMapRecursive(m)
		pType := strings.ToLower(strings.TrimSpace(anyToString(norm["type"])))
		if pPath := strings.TrimSpace(anyToString(norm["path"])); pPath != "" && configDir != "" {
			referencedPaths[cleanRelPath(configDir, pPath)] = true
		}

		src := ImportedSource{
			TempID: fmt.Sprintf("imp_%d", order),
			Name:   pName,
			Order:  order,
		}
		switch pType {
		case "http":
			src.Kind = SourceKindPassthroughHTTP
			if u, ok := norm["url"].(string); ok {
				src.RawURL = u
				delete(norm, "url")
			}
			if hdr, ok := norm["header"].(map[string]any); ok {
				src.RawHeaders = hdr
				delete(norm, "header")
			} else if hdr, ok := norm["headers"].(map[string]any); ok {
				src.RawHeaders = hdr
				delete(norm, "headers")
			}
			delete(norm, "type")
			if err := ValidateRawOptionsNoSecrets(norm); err != nil {
				return 0, fmt.Errorf("%w: proxy-providers.%s: %v", ErrForbiddenField, pName, err)
			}
			src.RawOptions = norm

		case "file":
			src.Kind = SourceKindLocalFile
			localPath := strings.TrimSpace(anyToString(norm["path"]))
			if localPath == "" {
				return 0, fmt.Errorf("%w: file proxy-provider %q missing path", ErrInvalidInput, pName)
			}
			src.LocalPath = localPath
			if hc, ok := norm["health-check"].(map[string]any); ok {
				src.HealthCheck = hc
			}
			if ov, ok := norm["override"].(map[string]any); ok {
				if err := ValidateProviderOverride(ov); err != nil {
					return 0, fmt.Errorf("%w: proxy-providers.%s: %v", ErrForbiddenField, pName, err)
				}
				src.Override = ov
			}
			for k := range norm {
				if k != "type" && k != "path" && k != "health-check" && k != "override" {
					report.IgnoredFields = append(report.IgnoredFields, fmt.Sprintf("proxy-providers.%s.%s", pName, k))
				}
			}
			if configDir != "" {
				fileRaw, err := readLocalProviderFileReadOnly(configDir, localPath)
				if err != nil {
					return 0, fmt.Errorf("%w: read file provider %q (%s): %v", ErrInvalidInput, pName, localPath, err)
				}
				bundle.OrigFileProviders[pName] = fileRaw
				src.FileRawBytes = fileRaw
				parsedFile, pErr := ParseSubscription(fileRaw)
				if pErr != nil {
					return 0, fmt.Errorf("%w: parse file provider %q (%s): %v", ErrInvalidInput, pName, localPath, pErr)
				}
				src.FileNodes = parsedFile.Nodes
			}

		default:
			return 0, fmt.Errorf("%w: unsupported proxy-provider %q type %q", ErrInvalidInput, pName, pType)
		}
		bundle.Sources = append(bundle.Sources, src)
	}
	return lost, nil
}

func parseImportedProxyGroupsSection(root *yaml.Node, opts ImportOptions, report *ImportReport) ([]ImportedGroup, int, error) {
	val := findYAMLMapValue(root, "proxy-groups")
	if val == nil || isYAMLNodeEmptySection(val) {
		return nil, 0, nil
	}
	lost := countCommentsInSubtree(val, false)
	if val.Kind != yaml.SequenceNode {
		return nil, 0, fmt.Errorf("%w: top-level proxy-groups must be a sequence", ErrInvalidInput)
	}
	out := make([]ImportedGroup, 0, len(val.Content))
	var forbiddenHits []string
	for idx, item := range val.Content {
		var m map[string]any
		if err := item.Decode(&m); err != nil {
			return nil, 0, fmt.Errorf("%w: decode proxy-groups[%d]: %v", ErrInvalidInput, idx, err)
		}
		norm := normalizeMapRecursive(m)
		gName := strings.TrimSpace(anyToString(norm["name"]))
		gType := strings.ToLower(strings.TrimSpace(anyToString(norm["type"])))
		g := ImportedGroup{
			Name:          gName,
			Type:          gType,
			Members:       anyToStringSlice(norm["proxies"]),
			Use:           anyToStringSlice(norm["use"]),
			Filter:        anyToString(norm["filter"]),
			ExcludeFilter: anyToString(norm["exclude-filter"]),
			Options:       map[string]any{},
			Order:         idx + 1,
		}
		for k, v := range norm {
			switch k {
			case "name", "type", "proxies", "use", "filter", "exclude-filter":
				continue
			}
			kl := NormalizeMihomoKey(k)
			if ForbiddenGroupOptionKeys[kl] {
				if !opts.StripForbiddenGroupFields {
					forbiddenHits = append(forbiddenHits, fmt.Sprintf("proxy-groups.%s.%s", gName, k))
					continue
				}
				report.StrippedForbiddenFields = append(report.StrippedForbiddenFields, fmt.Sprintf("proxy-groups.%s.%s", gName, k))
				continue
			}
			if !AllowedGroupOptionKeys[kl] {
				report.PreservedExtraFields = append(report.PreservedExtraFields, fmt.Sprintf("proxy-groups.%s.%s", gName, k))
			}
			g.Options[k] = v
		}
		out = append(out, g)
	}
	if len(forbiddenHits) > 0 {
		sort.Strings(forbiddenHits)
		return nil, 0, fmt.Errorf("%w: group contains forbidden egress field(s) [%s]; confirm stripping them before importing",
			ErrForbiddenField, strings.Join(forbiddenHits, ", "))
	}
	return out, lost, nil
}

func parseImportedRuleProvidersSection(root *yaml.Node, configDir string, referencedPaths map[string]bool) ([]ImportedRuleProvider, int, error) {
	val := findYAMLMapValue(root, "rule-providers")
	if val == nil || isYAMLNodeEmptySection(val) {
		return nil, 0, nil
	}
	lost := countCommentsInSubtree(val, false)
	if val.Kind != yaml.MappingNode {
		return nil, 0, fmt.Errorf("%w: top-level rule-providers must be a mapping", ErrInvalidInput)
	}
	out := make([]ImportedRuleProvider, 0, len(val.Content)/2)
	order := 0
	for i := 0; i+1 < len(val.Content); i += 2 {
		order++
		rpName := strings.TrimSpace(val.Content[i].Value)
		var m map[string]any
		if err := val.Content[i+1].Decode(&m); err != nil {
			return nil, 0, fmt.Errorf("%w: decode rule-providers.%s: %v", ErrInvalidInput, rpName, err)
		}
		norm := normalizeMapRecursive(m)
		if rpPath := strings.TrimSpace(anyToString(norm["path"])); rpPath != "" && configDir != "" {
			referencedPaths[cleanRelPath(configDir, rpPath)] = true
		}
		rp := ImportedRuleProvider{
			Name:  rpName,
			Order: order,
		}
		if u, ok := norm["url"].(string); ok {
			rp.RawURL = u
			delete(norm, "url")
		}
		if hdr, ok := norm["header"].(map[string]any); ok {
			rp.RawHeaders = hdr
			delete(norm, "header")
		} else if hdr, ok := norm["headers"].(map[string]any); ok {
			rp.RawHeaders = hdr
			delete(norm, "headers")
		}
		rp.Definition = norm
		out = append(out, rp)
	}
	return out, lost, nil
}

func parseImportedRulesSection(root *yaml.Node, rawLines []string) ([]ImportedRule, []ManagedDirectRule, int, error) {
	val := findYAMLMapValue(root, "rules")
	if val == nil || isYAMLNodeEmptySection(val) {
		return nil, nil, 0, nil
	}
	lost := countCommentsInSubtree(val, true)
	if val.Kind != yaml.SequenceNode {
		return nil, nil, 0, fmt.Errorf("%w: top-level rules must be a sequence", ErrInvalidInput)
	}
	var rules []ImportedRule
	var managedDirect []ManagedDirectRule
	order := 0
	for _, item := range val.Content {
		rawRule := strings.TrimSpace(item.Value)
		if rawRule == "" {
			continue
		}
		comment := ""
		if item.Line >= 1 && item.Line <= len(rawLines) {
			comment = extractInlineComment(rawLines[item.Line-1])
		}
		if ok, owner := parseManagedRuleComment(comment); ok {
			if domain, isDirect := extractDirectRuleDomain(rawRule); isDirect {
				managedDirect = append(managedDirect, ManagedDirectRule{
					Value:   domain,
					OwnedBy: owner,
				})
				continue
			}
		}
		order++
		rules = append(rules, ImportedRule{
			Order: order,
			Raw:   rawRule,
		})
	}
	return rules, managedDirect, lost, nil
}

// ToCompileInput 将拆解后的导入中间态转换为纯函数编译器的输入。
func (b *ParsedImportBundle) ToCompileInput() CompileInput {
	in := CompileInput{
		ManagedDirectRules: b.ManagedDirect,
		Layout:             b.Layout,
	}
	for _, mn := range b.ManualNodes {
		in.ManualNodes = append(in.ManualNodes, CompileManualNodeInput{
			ID:      fmt.Sprintf("mn_%d", mn.Order),
			Name:    mn.Name,
			Order:   mn.Order,
			Enabled: true,
			Node:    mn.Node,
		})
	}
	for _, s := range b.Sources {
		in.Sources = append(in.Sources, CompileSourceInput{
			ID:            s.TempID,
			Name:          s.Name,
			Kind:          s.Kind,
			Enabled:       true,
			Order:         s.Order,
			HealthCheck:   s.HealthCheck,
			Override:      s.Override,
			RawOptions:    s.RawOptions,
			LocalPath:     s.LocalPath,
			HasSnapshot:   len(s.FileRawBytes) > 0,
			SnapshotNodes: s.FileNodes,
			ResolvedURL:   s.RawURL,
			ResolvedHdrs:  s.RawHeaders,
		})
	}
	for _, g := range b.Groups {
		in.Groups = append(in.Groups, CompileGroupInput{
			ID:            fmt.Sprintf("grp_%d", g.Order),
			Name:          g.Name,
			Type:          g.Type,
			Members:       g.Members,
			Use:           g.Use,
			Filter:        g.Filter,
			ExcludeFilter: g.ExcludeFilter,
			Options:       g.Options,
			Order:         g.Order,
		})
	}
	for _, rp := range b.RuleProviders {
		in.RuleProviders = append(in.RuleProviders, CompileRuleProviderInput{
			ID:           fmt.Sprintf("rp_%d", rp.Order),
			Name:         rp.Name,
			Order:        rp.Order,
			Definition:   rp.Definition,
			ResolvedURL:  rp.RawURL,
			ResolvedHdrs: rp.RawHeaders,
		})
	}
	for _, r := range b.Rules {
		in.Rules = append(in.Rules, CompileRuleInput{
			ID:      fmt.Sprintf("r_%d", r.Order),
			Order:   r.Order,
			Raw:     r.Raw,
			Enabled: true,
		})
	}
	return in
}

// validateLocalProviderPath 严格校验 local_file 来源路径：
//   - 禁止空路径、绝对路径与含 .. 越界路径；
//   - 拒绝文件本身及任意中间目录符号链接逃逸出 configDir（经 EvalSymlinks 验证真实路径位于 realConfigDir 内）；
//   - 仅允许普通文件，大小不超过 10 MiB。
func validateLocalProviderPath(configDir, rawPath string) (string, os.FileInfo, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", nil, fmt.Errorf("%w: local_file provider path is required", ErrInvalidInput)
	}
	if filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) {
		return "", nil, fmt.Errorf("%w: local_file provider path %q must be relative to config directory", ErrForbiddenField, rawPath)
	}
	cleanRel := filepath.Clean(trimmed)
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) || filepath.IsAbs(cleanRel) {
		return "", nil, fmt.Errorf("%w: local_file provider path %q escapes config directory", ErrForbiddenField, rawPath)
	}
	if strings.TrimSpace(configDir) == "" {
		return "", nil, fmt.Errorf("%w: config directory is required to resolve local_file provider path", ErrInvalidInput)
	}
	realConfigDir, err := filepath.EvalSymlinks(configDir)
	if err != nil {
		return "", nil, fmt.Errorf("resolve config directory: %w", err)
	}
	realConfigDir = filepath.Clean(realConfigDir)

	joined := filepath.Join(realConfigDir, cleanRel)
	info, err := os.Lstat(joined)
	if err != nil {
		return "", nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("%w: local_file provider path %q must not be a symlink", ErrForbiddenField, rawPath)
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("%w: local_file provider path %q is not a regular file", ErrInvalidInput, rawPath)
	}
	realTarget, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return "", nil, fmt.Errorf("resolve local_file provider real path: %w", err)
	}
	realTarget = filepath.Clean(realTarget)
	relToRoot, err := filepath.Rel(realConfigDir, realTarget)
	if err != nil || relToRoot == "." || relToRoot == ".." || strings.HasPrefix(relToRoot, ".."+string(filepath.Separator)) || filepath.IsAbs(relToRoot) {
		return "", nil, fmt.Errorf("%w: local_file provider path %q resolves outside config directory", ErrForbiddenField, rawPath)
	}
	if info.Size() > MaxSubscriptionBytes {
		return "", nil, fmt.Errorf("%w: local provider file %q exceeds 10 MiB", ErrResponseTooLarge, rawPath)
	}
	return realTarget, info, nil
}

func readLocalProviderFileReadOnly(configDir, rawPath string) ([]byte, error) {
	realTarget, _, err := validateLocalProviderPath(configDir, rawPath)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(realTarget)
}

func isInsideGitRepo(dir string) bool {
	cur := filepath.Clean(dir)
	for {
		if _, err := os.Stat(filepath.Join(cur, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

func findUnreferencedYAMLFiles(configDir string, referenced map[string]bool) []string {
	var unref []string
	cleanRoot := filepath.Clean(configDir)
	_ = filepath.WalkDir(cleanRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rErr := filepath.Rel(cleanRoot, path)
		if rErr != nil || rel == "." {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == ManagedProvidersDirName || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			if strings.Count(rel, string(filepath.Separator)) >= 2 {
				return filepath.SkipDir
			}
			return nil
		}
		lower := strings.ToLower(d.Name())
		if !strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml") {
			return nil
		}
		if rel == "config.yaml" || rel == "config.yml" {
			return nil
		}
		normRel := filepath.ToSlash(filepath.Clean(rel))
		if !referenced[normRel] {
			unref = append(unref, normRel)
		}
		return nil
	})
	sort.Strings(unref)
	return unref
}

func cleanRelPath(configDir, rawPath string) string {
	cleanRoot := filepath.Clean(configDir)
	resolved := rawPath
	if !filepath.IsAbs(resolved) {
		resolved = filepath.Join(cleanRoot, resolved)
	}
	resolved = filepath.Clean(resolved)
	if rel, err := filepath.Rel(cleanRoot, resolved); err == nil {
		return filepath.ToSlash(filepath.Clean(rel))
	}
	return filepath.ToSlash(resolved)
}

func countCommentsInSubtree(n *yaml.Node, excludeManagedMarker bool) int {
	if n == nil {
		return 0
	}
	count := 0
	countLines := func(c string) {
		for _, ln := range strings.Split(c, "\n") {
			t := strings.TrimSpace(ln)
			if t == "" {
				continue
			}
			if excludeManagedMarker && strings.Contains(t, ManagedRuleCommentPrefix) {
				continue
			}
			count++
		}
	}
	countLines(n.HeadComment)
	countLines(n.LineComment)
	countLines(n.FootComment)
	for _, ch := range n.Content {
		count += countCommentsInSubtree(ch, excludeManagedMarker)
	}
	return count
}

func parseManagedRuleComment(comment string) (bool, string) {
	c := strings.TrimSpace(comment)
	if c == ManagedRuleCommentPrefix {
		return true, ""
	}
	prefix := ManagedRuleCommentPrefix + " owner="
	if strings.HasPrefix(c, prefix) {
		owner := strings.TrimSpace(strings.TrimPrefix(c, prefix))
		if owner != "" && !strings.ContainsAny(owner, " \t\r\n") {
			return true, owner
		}
	}
	return false, ""
}

func extractDirectRuleDomain(rawRule string) (string, bool) {
	parts := strings.Split(rawRule, ",")
	if len(parts) != 3 {
		return "", false
	}
	if !strings.EqualFold(strings.TrimSpace(parts[0]), "DOMAIN") || !strings.EqualFold(strings.TrimSpace(parts[2]), "DIRECT") {
		return "", false
	}
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parts[1]), "."))
	if dom == "" {
		return "", false
	}
	return dom, true
}

func normalizeMapRecursive(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = normalizeYAMLValue(v)
	}
	return out
}

func anyToStringSlice(v any) []string {
	switch x := v.(type) {
	case []string:
		out := make([]string, len(x))
		copy(out, x)
		return out
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s := strings.TrimSpace(anyToString(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
