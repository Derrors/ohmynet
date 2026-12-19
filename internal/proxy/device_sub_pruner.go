package proxy

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

type parsedDeployedSections struct {
	manualProxies      []ProxyNode
	proxyProviders     []namedMapEntry
	groups             []map[string]any
	ruleProviders      []namedMapEntry
	userRules          []string
	deployedGroupNames map[string]bool
	reservedNames      map[string]bool
}

type inlinedDeviceProxies struct {
	proxies               []ProxyNode
	nameSet               map[string]bool
	nodeTypeByName        map[string]string
	renamedManualNodes    map[string]string
	inlinedByProvider     map[string][]string
	keptProxyProviders    []namedMapEntry
	keptProxyProviderSet  map[string]bool
	omittedProxyProviders map[string]bool
}

type classifiedDeviceRuleProviders struct {
	kept    []namedMapEntry
	omitted map[string]bool
}

type selectedDeviceGroups struct {
	keptNames          map[string]bool
	removedNames       map[string]bool
	validDeviceTargets map[string]bool
}

// validateDeviceSubCompileInput 校验设备订阅编译格式并解析自定义或默认模板。
func validateDeviceSubCompileInput(in DeviceSubCompileInput) (string, *yaml.Node, error) {
	if in.Artifact == nil {
		return "", nil, ErrDeployedArtifactMissing
	}
	format := strings.ToLower(strings.TrimSpace(in.Format))
	if format == "" {
		format = DeviceSubFormatProfile
	}
	if format != DeviceSubFormatProfile && format != DeviceSubFormatProvider {
		return "", nil, fmt.Errorf("%w: invalid format %q (expected %s or %s)", ErrInvalidInput, format, DeviceSubFormatProfile, DeviceSubFormatProvider)
	}

	var templateRoot *yaml.Node
	if format == DeviceSubFormatProfile {
		rawTpl := in.Template
		if strings.TrimSpace(rawTpl) == "" {
			rawTpl = DefaultDeviceSubTemplate
		}
		var err error
		templateRoot, err = ValidateDeviceSubTemplate(rawTpl)
		if err != nil {
			return "", nil, err
		}
	}
	return format, templateRoot, nil
}

// parseDeployedArtifactSections 解析已部署记录中的 5 个接管键，并构建保留名集合防止内联节点撞名。
func parseDeployedArtifactSections(art *DeployedArtifact) (*parsedDeployedSections, error) {
	manualProxies, err := parseSectionProxies(art.Sections["proxies"])
	if err != nil {
		return nil, fmt.Errorf("parse deployed proxies: %w", err)
	}
	deployedProxyProviders, err := parseSectionNamedMaps(art.Sections["proxy-providers"], "proxy-providers")
	if err != nil {
		return nil, fmt.Errorf("parse deployed proxy-providers: %w", err)
	}
	deployedGroups, err := parseSectionGroupMaps(art.Sections["proxy-groups"])
	if err != nil {
		return nil, fmt.Errorf("parse deployed proxy-groups: %w", err)
	}
	deployedRuleProviders, err := parseSectionNamedMaps(art.Sections["rule-providers"], "rule-providers")
	if err != nil {
		return nil, fmt.Errorf("parse deployed rule-providers: %w", err)
	}
	deployedUserRules, err := parseSectionStringSeq(art.Sections["rules"], "rules")
	if err != nil {
		return nil, fmt.Errorf("parse deployed rules: %w", err)
	}

	// 预占全部策略组名以及内置策略名（DIRECT/REJECT/REJECT-DROP/PASS/COMPATIBLE/GLOBAL），
	// 防止来自上游订阅的内联节点与组名或内置策略重名导致客户端 mihomo 拒绝加载。
	deployedGroupNames := make(map[string]bool, len(deployedGroups))
	reservedNames := map[string]bool{
		"DIRECT":      true,
		"REJECT":      true,
		"REJECT-DROP": true,
		"PASS":        true,
		"COMPATIBLE":  true,
		"GLOBAL":      true,
	}
	for _, g := range deployedGroups {
		if gn := strings.TrimSpace(mapStringVal(g, "name")); gn != "" {
			deployedGroupNames[gn] = true
			reservedNames[gn] = true
		}
	}

	return &parsedDeployedSections{
		manualProxies:      manualProxies,
		proxyProviders:     deployedProxyProviders,
		groups:             deployedGroups,
		ruleProviders:      deployedRuleProviders,
		userRules:          deployedUserRules,
		deployedGroupNames: deployedGroupNames,
		reservedNames:      reservedNames,
	}, nil
}

func (p *inlinedDeviceProxies) appendNode(node ProxyNode, isManual bool, reservedNames map[string]bool, warnings *[]CompileWarning) string {
	clean := stripNASOnlyNodeFields(node)
	origName := clean.Name()
	if origName == "" {
		return ""
	}
	name := origName
	if reservedNames[name] || p.nameSet[name] {
		for seq := 2; ; seq++ {
			candidate := fmt.Sprintf("%s (%d)", origName, seq)
			if !reservedNames[candidate] && !p.nameSet[candidate] {
				name = candidate
				break
			}
		}
		clean["name"] = name
		if isManual && !reservedNames[origName] {
			p.renamedManualNodes[origName] = name
		}
		*warnings = append(*warnings, CompileWarning{
			Code:    "inlined_node_renamed_collision",
			Message: fmt.Sprintf("内联节点 %q 与策略组、内置策略或已有节点重名，已改名为 %q", origName, name),
			Detail:  map[string]any{"original": origName, "renamed": name},
		})
	}
	p.nameSet[name] = true
	p.nodeTypeByName[name] = clean.Type()
	p.proxies = append(p.proxies, clean)
	return name
}

// inlineAndClassifyDeviceProxies 内联手动节点及 file/inline provider 节点，并按安全策略分类 proxy-providers。
func inlineAndClassifyDeviceProxies(
	parsed *parsedDeployedSections,
	providerFiles map[string]string,
	includeUpstreamURLs bool,
	warnings *[]CompileWarning,
) *inlinedDeviceProxies {
	res := &inlinedDeviceProxies{
		proxies:               make([]ProxyNode, 0, len(parsed.manualProxies)),
		nameSet:               make(map[string]bool),
		nodeTypeByName:        make(map[string]string),
		renamedManualNodes:    make(map[string]string),
		inlinedByProvider:     make(map[string][]string),
		keptProxyProviders:    make([]namedMapEntry, 0),
		keptProxyProviderSet:  make(map[string]bool),
		omittedProxyProviders: make(map[string]bool),
	}

	for _, mn := range parsed.manualProxies {
		res.appendNode(mn, true, parsed.reservedNames, warnings)
	}

	for _, ent := range parsed.proxyProviders {
		pName := ent.Name
		pMap := ent.Value
		pType := strings.ToLower(strings.TrimSpace(mapStringVal(pMap, "type")))
		switch pType {
		case "file":
			rawPath := strings.TrimSpace(mapStringVal(pMap, "path"))
			fileContent, found := lookupDeployedProviderFile(providerFiles, rawPath)
			if !found {
				res.omittedProxyProviders[pName] = true
				*warnings = append(*warnings, CompileWarning{
					Code:    "file_provider_unavailable_on_device",
					Message: fmt.Sprintf("本地文件 provider %q 未包含在已部署记录中，无法下发到设备", pName),
					Detail:  map[string]any{"provider": pName},
				})
				continue
			}
			fileNodes, pErr := parseSectionProxies(fileContent)
			if pErr != nil {
				res.omittedProxyProviders[pName] = true
				*warnings = append(*warnings, CompileWarning{
					Code:    "file_provider_parse_failed",
					Message: fmt.Sprintf("provider 文件 %q 解析失败，已跳过：%v", pName, pErr),
					Detail:  map[string]any{"provider": pName},
				})
				continue
			}
			overrideMap := mapSubMapVal(pMap, "override")
			provNodeNames := make([]string, 0, len(fileNodes))
			for _, fn := range fileNodes {
				nodeCopy := applySafeProviderOverride(fn, overrideMap)
				if finalName := res.appendNode(nodeCopy, false, parsed.reservedNames, warnings); finalName != "" {
					provNodeNames = append(provNodeNames, finalName)
				}
			}
			res.inlinedByProvider[pName] = provNodeNames

		case "inline":
			// type: inline 的 proxy-provider 节点直接在配置 payload 中，按内联节点展开下发。
			inlineNodes := extractInlineProviderNodes(pMap)
			if len(inlineNodes) == 0 {
				res.omittedProxyProviders[pName] = true
				*warnings = append(*warnings, CompileWarning{
					Code:    "inline_provider_empty_omitted",
					Message: fmt.Sprintf("inline 类型 provider %q 不含有效节点，已省略", pName),
					Detail:  map[string]any{"provider": pName},
				})
				continue
			}
			overrideMap := mapSubMapVal(pMap, "override")
			provNodeNames := make([]string, 0, len(inlineNodes))
			for _, inNode := range inlineNodes {
				nodeCopy := applySafeProviderOverride(inNode, overrideMap)
				if finalName := res.appendNode(nodeCopy, false, parsed.reservedNames, warnings); finalName != "" {
					provNodeNames = append(provNodeNames, finalName)
				}
			}
			res.inlinedByProvider[pName] = provNodeNames

		case "http":
			if !includeUpstreamURLs {
				res.omittedProxyProviders[pName] = true
				*warnings = append(*warnings, CompileWarning{
					Code:    "passthrough_provider_omitted",
					Message: fmt.Sprintf("已省略上游 HTTP provider %q（默认不下发上游订阅链接；如需下发请开启「包含上游订阅链接」）", pName),
					Detail:  map[string]any{"provider": pName},
				})
				continue
			}
			// 保留的 HTTP provider 必须剥离顶层与 override 内的 NAS 出口字段（interface-name / routing-mark 等）。
			cp := sanitizeKeptProviderMap(cloneMapNormalizeClientPath(pMap, "./providers", pName))
			res.keptProxyProviders = append(res.keptProxyProviders, namedMapEntry{Name: pName, Value: cp})
			res.keptProxyProviderSet[pName] = true

		default:
			res.omittedProxyProviders[pName] = true
			*warnings = append(*warnings, CompileWarning{
				Code:    "unsupported_provider_omitted",
				Message: fmt.Sprintf("provider %q（type=%s）不支持设备下发，已省略", pName, pType),
				Detail:  map[string]any{"provider": pName, "type": pType},
			})
		}
	}

	return res
}

// compileDeviceProviderOutput 生成 mihomo_provider 格式输出（仅 proxies 列表并校验顶层键守卫）。
func compileDeviceProviderOutput(
	inlined *inlinedDeviceProxies,
	uiHeader string,
	hasUIHeader bool,
	warnings []CompileWarning,
) (*DeviceSubCompileOutput, error) {
	// 在 provider 模式下检查内联节点的 dialer-proxy，若指向未内联的外部名称则剥离并告警。
	stripInvalidDialerProxies(inlined.proxies, inlined.nameSet, nil, &warnings)
	if len(inlined.proxies) == 0 {
		warnings = append(warnings, CompileWarning{
			Code:    "empty_provider_output",
			Message: "当前无内联节点可下发，输出空的 proxies: []（HTTP provider 在 mihomo_provider 格式下不会内联）",
		})
	}
	yamlBytes, err := renderProviderFileYAML(inlined.proxies)
	if err != nil {
		return nil, fmt.Errorf("render mihomo_provider yaml: %w", err)
	}
	if err := verifyCompiledDeviceYAML(yamlBytes, true); err != nil {
		return nil, fmt.Errorf("verify compiled mihomo_provider yaml: %w", err)
	}
	return &DeviceSubCompileOutput{
		YAML:              yamlBytes,
		Warnings:          warnings,
		InlineProxyCount:  len(inlined.proxies),
		UserInfoHeader:    uiHeader,
		HasUserInfoHeader: hasUIHeader,
	}, nil
}

// classifyDeviceRuleProviders 按设备安全裁剪策略分类 rule-providers（file 省略、含凭据 http 受控、inline 保留）。
func classifyDeviceRuleProviders(
	deployedRuleProviders []namedMapEntry,
	includeUpstreamURLs bool,
	warnings *[]CompileWarning,
) *classifiedDeviceRuleProviders {
	res := &classifiedDeviceRuleProviders{
		kept:    make([]namedMapEntry, 0, len(deployedRuleProviders)),
		omitted: make(map[string]bool),
	}
	for _, ent := range deployedRuleProviders {
		rpName := ent.Name
		rpMap := ent.Value
		rpType := strings.ToLower(strings.TrimSpace(mapStringVal(rpMap, "type")))
		switch rpType {
		case "file":
			res.omitted[rpName] = true
			*warnings = append(*warnings, CompileWarning{
				Code:    "file_rule_provider_omitted",
				Message: fmt.Sprintf("已省略本地文件 rule-provider %q（设备无法访问 NAS 本地文件）", rpName),
				Detail:  map[string]any{"rule_provider": rpName},
			})
		case "http":
			if ruleProviderHasCredentials(rpMap) && !includeUpstreamURLs {
				res.omitted[rpName] = true
				*warnings = append(*warnings, CompileWarning{
					Code:    "credentialed_rule_provider_omitted",
					Message: fmt.Sprintf("已省略含凭据的 rule-provider %q（URL 含 userinfo/query 或自定义 header；如需下发请开启「包含上游订阅链接」）", rpName),
					Detail:  map[string]any{"rule_provider": rpName},
				})
				continue
			}
			cp := sanitizeKeptProviderMap(cloneMapNormalizeClientPath(rpMap, "./ruleset", rpName))
			res.kept = append(res.kept, namedMapEntry{Name: rpName, Value: cp})
		default:
			if rpType == "inline" {
				cp, _ := deepCopyValue(rpMap).(map[string]any)
				res.kept = append(res.kept, namedMapEntry{Name: rpName, Value: cp})
			} else {
				res.omitted[rpName] = true
				*warnings = append(*warnings, CompileWarning{
					Code:    "unsupported_rule_provider_omitted",
					Message: fmt.Sprintf("已省略 rule-provider %q（type=%s）", rpName, rpType),
					Detail:  map[string]any{"rule_provider": rpName, "type": rpType},
				})
			}
		}
	}
	return res
}

// selectKeptDeviceGroups 根据 include_groups 划分保留与移除策略组，构建有效目标集合并剥离失效引用。
func selectKeptDeviceGroups(
	parsed *parsedDeployedSections,
	includeGroups []string,
	inlined *inlinedDeviceProxies,
	ruleProviders *classifiedDeviceRuleProviders,
	warnings *[]CompileWarning,
) *selectedDeviceGroups {
	includeGroupSet := make(map[string]bool)
	for _, g := range includeGroups {
		if trimmed := strings.TrimSpace(g); trimmed != "" {
			includeGroupSet[trimmed] = true
		}
	}
	if len(includeGroupSet) > 0 {
		for _, want := range includeGroups {
			w := strings.TrimSpace(want)
			if w != "" && !parsed.deployedGroupNames[w] {
				*warnings = append(*warnings, CompileWarning{
					Code:    "include_group_not_found",
					Message: fmt.Sprintf("include_groups 中指定的策略组 %q 不存在于当前已部署配置中", w),
					Detail:  map[string]any{"group": w},
				})
			}
		}
	}

	removedGroups := make(map[string]bool)
	keptGroupNames := make(map[string]bool)
	for _, g := range parsed.groups {
		gn := strings.TrimSpace(mapStringVal(g, "name"))
		if gn == "" {
			continue
		}
		if len(includeGroupSet) > 0 && !includeGroupSet[gn] {
			removedGroups[gn] = true
			continue
		}
		keptGroupNames[gn] = true
	}

	// 确定最终保留的策略目标集合，检查并剥离节点 dialer-proxy 与保留 provider 的无效 proxy/dialer-proxy 引用。
	validDeviceTargets := make(map[string]bool, len(BuiltinPolicies)+len(keptGroupNames)+len(inlined.nameSet))
	for bp := range BuiltinPolicies {
		validDeviceTargets[bp] = true
	}
	for gn := range keptGroupNames {
		validDeviceTargets[gn] = true
	}
	for nn := range inlined.nameSet {
		validDeviceTargets[nn] = true
	}
	stripInvalidDialerProxies(inlined.proxies, inlined.nameSet, keptGroupNames, warnings)
	for i := range inlined.keptProxyProviders {
		stripInvalidProviderTargetRefs(inlined.keptProxyProviders[i].Name, inlined.keptProxyProviders[i].Value, validDeviceTargets, warnings)
	}
	for i := range ruleProviders.kept {
		stripInvalidProviderTargetRefs(ruleProviders.kept[i].Name, ruleProviders.kept[i].Value, validDeviceTargets, warnings)
	}

	return &selectedDeviceGroups{
		keptNames:          keptGroupNames,
		removedNames:       removedGroups,
		validDeviceTargets: validDeviceTargets,
	}
}

// compileDeviceGroups 按裁剪集合展开并重写全部保留策略组。
func compileDeviceGroups(
	parsed *parsedDeployedSections,
	inlined *inlinedDeviceProxies,
	selected *selectedDeviceGroups,
	warnings *[]CompileWarning,
) []map[string]any {
	// 构建所有已内联节点的有序列表（用于 include-all / include-all-proxies 校验）
	allInlinedNames := make([]string, 0, len(inlined.proxies))
	for _, n := range inlined.proxies {
		if nn := n.Name(); nn != "" {
			allInlinedNames = append(allInlinedNames, nn)
		}
	}

	finalGroups := make([]map[string]any, 0, len(selected.keptNames))
	for _, g := range parsed.groups {
		gn := strings.TrimSpace(mapStringVal(g, "name"))
		if gn == "" || !selected.keptNames[gn] {
			continue
		}
		finalGroups = append(finalGroups, compileSingleDeviceGroup(gn, g, parsed.proxyProviders, inlined, selected.removedNames, allInlinedNames, warnings))
	}
	return finalGroups
}

func compileSingleDeviceGroup(
	gn string,
	g map[string]any,
	deployedProxyProviders []namedMapEntry,
	inlined *inlinedDeviceProxies,
	removedGroups map[string]bool,
	allInlinedNames []string,
	warnings *[]CompileWarning,
) map[string]any {
	gc, _ := deepCopyValue(g).(map[string]any)
	// 剥离组上的 NAS 出口绑定字段
	stripNASFieldsFromMap(gc)

	origMembers := mapStringSliceVal(gc, "proxies")
	origUse := mapStringSliceVal(gc, "use")
	filterExpr := strings.TrimSpace(mapStringVal(gc, "filter"))
	excludeExpr := strings.TrimSpace(mapStringVal(gc, "exclude-filter"))
	excludeTypeExpr := strings.TrimSpace(mapStringVal(gc, "exclude-type"))
	includeAll := mapBoolVal(gc, "include-all")
	includeAllProxies := mapBoolVal(gc, "include-all-proxies")
	includeAllProviders := mapBoolVal(gc, "include-all-providers")

	// 按 mihomo 语义使用 regexp2 预编译 filter / exclude-filter（反引号拆分、regexp2.None）。
	// 若任一正则编译失败，按「不确定」处理：绝不放宽为全量展开，不展开 provider 节点，必要时回退 DIRECT 并告警。
	compiledFilter, filterErr := compileMihomoGroupFilter(filterExpr, excludeExpr, excludeTypeExpr)
	filterUncertain := filterErr != nil
	if filterUncertain {
		*warnings = append(*warnings, CompileWarning{
			Code:    "group_filter_compile_failed",
			Message: fmt.Sprintf("策略组 %q 的过滤正则编译失败（%v）；为避免泄露应排除节点，已停止展开动态节点并按需回退 DIRECT", gn, filterErr),
			Detail:  map[string]any{"group": gn},
		})
	}

	newMembers := make([]string, 0, len(origMembers))
	memberSeen := make(map[string]bool)
	addMember := func(m string) {
		if m == "" || memberSeen[m] {
			return
		}
		memberSeen[m] = true
		newMembers = append(newMembers, m)
	}

	// 保留未被裁剪的显式成员（过滤掉已删除的策略组引用；同步改写因重名改名的手动节点）
	for _, m := range origMembers {
		if removedGroups[m] {
			continue
		}
		if renamed, ok := inlined.renamedManualNodes[m]; ok {
			m = renamed
		}
		addMember(m)
	}

	// 处理 use：仅在正则有效时展开已内联的 file/inline provider；省略的 provider 去除；保留的 HTTP provider 留在 use
	newUse := make([]string, 0, len(origUse))
	useSeen := make(map[string]bool)
	if !filterUncertain {
		for _, u := range origUse {
			if nodes, isInlined := inlined.inlinedByProvider[u]; isInlined {
				matched, matchErr := compiledFilter.apply(nodes, inlined.nodeTypeByName)
				if matchErr != nil {
					filterUncertain = true
					*warnings = append(*warnings, CompileWarning{
						Code:    "group_filter_match_failed",
						Message: fmt.Sprintf("策略组 %q 的过滤正则匹配异常（%v）；已停止展开动态节点并按需回退 DIRECT", gn, matchErr),
						Detail:  map[string]any{"group": gn},
					})
					break
				}
				for _, nodeName := range matched {
					addMember(nodeName)
				}
				continue
			}
			if inlined.omittedProxyProviders[u] {
				continue
			}
			if inlined.keptProxyProviderSet[u] && !useSeen[u] {
				useSeen[u] = true
				newUse = append(newUse, u)
			}
		}
	}

	includeAll, includeAllProxies, includeAllProviders, newUse = evaluateDeviceGroupIncludeAll(
		gc, filterUncertain, includeAll, includeAllProxies, includeAllProviders,
		newUse, deployedProxyProviders, inlined, compiledFilter, allInlinedNames, addMember,
	)

	hasDynamicSource := len(newUse) > 0 ||
		(includeAllProviders && len(inlined.keptProxyProviders) > 0) ||
		(includeAllProxies && len(allInlinedNames) > 0) ||
		(includeAll && (len(inlined.keptProxyProviders) > 0 || len(allInlinedNames) > 0))

	if len(newMembers) == 0 && !hasDynamicSource {
		addMember("DIRECT")
		*warnings = append(*warnings, CompileWarning{
			Code:    "empty_group_filled_direct",
			Message: fmt.Sprintf("策略组 %q 裁剪或省略上游 provider 后无可用成员，已自动补入 DIRECT", gn),
			Detail:  map[string]any{"group": gn},
		})
	}

	deleteNormalizedKey(gc, "proxies")
	deleteNormalizedKey(gc, "use")
	if len(newMembers) > 0 {
		gc["proxies"] = newMembers
	}
	if len(newUse) > 0 {
		gc["use"] = newUse
	}
	if !hasDynamicSource {
		deleteNormalizedKey(gc, "filter")
		deleteNormalizedKey(gc, "exclude-filter")
		deleteNormalizedKey(gc, "exclude-type")
	}
	return gc
}

// evaluateDeviceGroupIncludeAll 按实际剩余的 keptProxyProviders 与 inlinedProxies 重算 include-all* 标志。
func evaluateDeviceGroupIncludeAll(
	gc map[string]any,
	filterUncertain, includeAll, includeAllProxies, includeAllProviders bool,
	newUse []string,
	deployedProxyProviders []namedMapEntry,
	inlined *inlinedDeviceProxies,
	compiledFilter *mihomoGroupFilter,
	allInlinedNames []string,
	addMember func(string),
) (bool, bool, bool, []string) {
	if filterUncertain {
		// 正则不确定时清除所有动态展开指令，防止客户端运行时放宽过滤
		deleteNormalizedKey(gc, "include-all")
		deleteNormalizedKey(gc, "include-all-proxies")
		deleteNormalizedKey(gc, "include-all-providers")
		return false, false, false, nil
	}

	if includeAllProviders {
		// 将原本通过 provider 引入但已被内联的节点展开到 proxies 中
		if len(inlined.inlinedByProvider) > 0 {
			for _, ent := range deployedProxyProviders {
				if nodes, ok := inlined.inlinedByProvider[ent.Name]; ok {
					matched, matchErr := compiledFilter.apply(nodes, inlined.nodeTypeByName)
					if matchErr == nil {
						for _, nodeName := range matched {
							addMember(nodeName)
						}
					}
				}
			}
		}
		// 若不再有任何保留的 proxy-providers，必须去掉 include-all-providers，否则 mihomo 报缺 proxies/use！
		if len(inlined.keptProxyProviders) == 0 {
			deleteNormalizedKey(gc, "include-all-providers")
			includeAllProviders = false
		}
	}

	if includeAllProxies {
		if len(allInlinedNames) == 0 {
			deleteNormalizedKey(gc, "include-all-proxies")
			includeAllProxies = false
		} else if compiledFilter.hasAny() {
			matched, matchErr := compiledFilter.apply(allInlinedNames, inlined.nodeTypeByName)
			if matchErr != nil || len(matched) == 0 {
				deleteNormalizedKey(gc, "include-all-proxies")
				includeAllProxies = false
			}
		}
	}

	if includeAll {
		if len(inlined.keptProxyProviders) == 0 && len(allInlinedNames) == 0 {
			deleteNormalizedKey(gc, "include-all")
			includeAll = false
		} else if len(inlined.keptProxyProviders) == 0 && compiledFilter.hasAny() {
			matched, matchErr := compiledFilter.apply(allInlinedNames, inlined.nodeTypeByName)
			if matchErr != nil || len(matched) == 0 {
				deleteNormalizedKey(gc, "include-all")
				includeAll = false
			}
		}
	}

	return includeAll, includeAllProxies, includeAllProviders, newUse
}

// compileDeviceRules 组装托管 rule_direct 与裁剪/改写后的用户规则，并检测 MATCH 兜底与不可达规则。
func compileDeviceRules(
	managedDirectRules []string,
	deployedUserRules []string,
	excludeRulesWithPolicies []string,
	omittedRuleProviders map[string]bool,
	renamedManualNodes map[string]string,
	validDeviceTargets map[string]bool,
	warnings *[]CompileWarning,
) []string {
	excludedPolicies := make(map[string]bool, len(excludeRulesWithPolicies))
	for _, p := range excludeRulesWithPolicies {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			excludedPolicies[trimmed] = true
		}
	}

	finalRules := make([]string, 0, len(managedDirectRules)+len(deployedUserRules))
	hasMatchRule := false

	for _, mr := range managedDirectRules {
		clean := strings.TrimSpace(mr)
		if clean == "" {
			continue
		}
		finalRules = append(finalRules, clean)
	}

	for _, rawRule := range deployedUserRules {
		clean := strings.TrimSpace(rawRule)
		if clean == "" {
			continue
		}
		parsed, pErr := ParseAndValidateRule(clean)
		if pErr != nil {
			*warnings = append(*warnings, CompileWarning{
				Code:    "rule_dropped_invalid",
				Message: fmt.Sprintf("规则 %q 解析失败，已跳过：%v", clean, pErr),
			})
			continue
		}
		// SUB-RULE 暂不支持设备订阅，删除并告警，不得静默下发。
		ruleSets, hasSubRule := extractRuleSetsAndSubRules(parsed)
		if hasSubRule {
			*warnings = append(*warnings, CompileWarning{
				Code:    "rule_dropped_sub_rule_unsupported",
				Message: fmt.Sprintf("设备订阅暂不支持 SUB-RULE，已删除规则 %q", clean),
				Detail:  map[string]any{"rule": clean},
			})
			continue
		}
		// 顶层 RULE-SET 与 AND/OR/NOT 内任意嵌套 RULE-SET 只要引用了被省略的 rule-provider，删除整条规则并告警。
		omittedRP := ""
		for _, rsName := range ruleSets {
			if omittedRuleProviders[rsName] {
				omittedRP = rsName
				break
			}
		}
		if omittedRP != "" {
			*warnings = append(*warnings, CompileWarning{
				Code:    "rule_dropped_omitted_rule_provider",
				Message: fmt.Sprintf("规则 %q 引用的 rule-provider %q 未下发，已删除该规则", clean, omittedRP),
				Detail:  map[string]any{"rule": clean, "rule_provider": omittedRP},
			})
			continue
		}
		policy := parsed.Policy
		if renamed, ok := renamedManualNodes[policy]; ok {
			clean = rewriteRuleTargetPolicy(clean, policy, renamed)
			policy = renamed
		}
		if excludedPolicies[policy] {
			*warnings = append(*warnings, CompileWarning{
				Code:    "rule_excluded_by_policy",
				Message: fmt.Sprintf("规则 %q 命中排除策略 %q，已删除", clean, policy),
				Detail:  map[string]any{"rule": clean, "policy": policy},
			})
			continue
		}
		if !validDeviceTargets[policy] {
			*warnings = append(*warnings, CompileWarning{
				Code:    "rule_dropped_missing_policy",
				Message: fmt.Sprintf("规则 %q 引用的策略 %q 不存在于裁剪后的配置中，已删除该规则", clean, policy),
				Detail:  map[string]any{"rule": clean, "policy": policy},
			})
			continue
		}
		if parsed.Type == "MATCH" {
			hasMatchRule = true
		}
		finalRules = append(finalRules, clean)
	}

	if !hasMatchRule {
		*warnings = append(*warnings, CompileWarning{
			Code:    "no_match_rule_remaining",
			Message: "最终规则中不再包含 MATCH 兜底规则（mihomo 可正常加载，未命中流量将默认直连）",
		})
	} else if unreachable := collectUnreachableRulesAfterMatch(finalRules); len(unreachable) > 0 {
		// 位于第一条 MATCH 之后的规则在客户端同样永远不会命中，保留原样并告警。
		*warnings = append(*warnings, CompileWarning{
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
	return finalRules
}

// renderDeviceProfileYAML 合并模板顶层映射与 5 个接管键，编码并校验输出 YAML。
func renderDeviceProfileYAML(
	templateRoot *yaml.Node,
	inlinedProxies []ProxyNode,
	keptProxyProviders []namedMapEntry,
	finalGroups []map[string]any,
	keptRuleProviders []namedMapEntry,
	finalRules []string,
) ([]byte, error) {
	outRoot := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if templateRoot != nil {
		outRoot.Content = append(outRoot.Content, templateRoot.Content...)
	}

	if len(inlinedProxies) > 0 {
		seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, n := range inlinedProxies {
			seq.Content = append(seq.Content, buildOrderedMapNode(map[string]any(n), proxyNodeFieldOrder))
		}
		outRoot.Content = append(outRoot.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxies"},
			seq,
		)
	}

	if len(keptProxyProviders) > 0 {
		provMap := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, ent := range keptProxyProviders {
			provMap.Content = append(provMap.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: ent.Name},
				buildOrderedMapNode(ent.Value, providerFieldOrder),
			)
		}
		outRoot.Content = append(outRoot.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxy-providers"},
			provMap,
		)
	}

	if len(finalGroups) > 0 {
		grpSeq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, g := range finalGroups {
			grpSeq.Content = append(grpSeq.Content, buildOrderedMapNode(g, groupFieldOrder))
		}
		outRoot.Content = append(outRoot.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxy-groups"},
			grpSeq,
		)
	}

	if len(keptRuleProviders) > 0 {
		rpMap := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, ent := range keptRuleProviders {
			rpMap.Content = append(rpMap.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: ent.Name},
				buildOrderedMapNode(ent.Value, ruleProviderFieldOrder),
			)
		}
		outRoot.Content = append(outRoot.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "rule-providers"},
			rpMap,
		)
	}

	if len(finalRules) > 0 {
		ruleSeq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, r := range finalRules {
			ruleSeq.Content = append(ruleSeq.Content, &yaml.Node{
				Kind:  yaml.ScalarNode,
				Tag:   "!!str",
				Value: r,
			})
		}
		outRoot.Content = append(outRoot.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "rules"},
			ruleSeq,
		)
	}

	yamlBytes, err := encodeYAMLNode(outRoot)
	if err != nil {
		return nil, fmt.Errorf("encode compiled device profile yaml: %w", err)
	}
	// 输出前最终校验：将最终输出完整解码为 map[string]any，再次核验合法性并拒绝任何被禁止的顶层键。
	if err := verifyCompiledDeviceYAML(yamlBytes, false); err != nil {
		return nil, fmt.Errorf("verify compiled device profile yaml: %w", err)
	}
	return yamlBytes, nil
}
