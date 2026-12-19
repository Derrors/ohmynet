package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/snapshot"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"gopkg.in/yaml.v3"
)

type managedProviderSnapshot struct {
	desiredProvs    map[string][]byte
	desiredProvSHAs map[string]string
	desiredFileSet  map[string]bool
	sourceIDByFile  map[string]struct{ id, name string }
	curManagedProvs map[string][]byte
	curManagedSHAs  map[string]string
}

type parsedConfigPair struct {
	curDoc      *yaml.Node
	curRoot     *yaml.Node
	newDoc      *yaml.Node
	newRoot     *yaml.Node
	newCfgBytes []byte
	afterCfgSHA string
}

// buildPendingApplyPlanLocked 在持实例锁条件下编译当前模型、计算受管段摘要与脱敏 diff 并构造待确认 Plan。
func (s *Service) buildPendingApplyPlanLocked(ctx context.Context, instanceID string) (*pendingProxyPlan, error) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	instSettings, err := s.getInstanceSettings(s.app, inst.ID)
	if err != nil {
		return nil, fmt.Errorf("read proxy instance settings: %w", err)
	}
	compileIn, err := s.assembleCompileInput(ctx, inst.ID)
	if err != nil {
		return nil, err
	}
	compiled, err := Compile(compileIn)
	if err != nil {
		return nil, err
	}

	curCfg, curCfgSHA, curProvs, curProvSHAs, err := s.mihomoConfig.ReadConfigAndProviders(ctx, inst.ID)
	if err != nil {
		return nil, err
	}
	newCfgBytes, afterCfgSHA, err := s.mihomoConfig.ReplaceTopLevelSections(curCfg, compiled.Sections, compiled.SectionPresent)
	if err != nil {
		return nil, err
	}

	lastApplyState := instSettings.LastApplyState
	provs := collectManagedProviderMaps(compiled, lastApplyState, curProvs, curProvSHAs)

	warnings := append([]CompileWarning(nil), compiled.Warnings...)
	if unknownFiles, uErr := s.mihomoConfig.ListUnknownProviderFiles(ctx, inst.ID, provs.desiredFileSet); uErr == nil && len(unknownFiles) > 0 {
		warnings = append(warnings, CompileWarning{
			Code:    "unknown_provider_dir_files",
			Message: fmt.Sprintf("ohmynet-providers/ 目录中存在未知文件，ohmynet 不会删除它们：%s", strings.Join(unknownFiles, ", ")),
			Detail:  map[string]any{"files": unknownFiles},
		})
	}

	pair, err := parseAndCheckSemanticNoop(curCfg, newCfgBytes, curCfgSHA, afterCfgSHA, provs.curManagedSHAs, provs.desiredProvSHAs)
	if err != nil {
		return nil, err
	}

	// 先在只读 AST 上计算段级变更摘要（后续脱敏会原地改写 curDoc/newDoc 标量值与注释）。
	summary := computeSectionChangeSummaryParsed(pair.curRoot, pair.newRoot, provs.curManagedProvs, provs.desiredProvs, provs.sourceIDByFile)

	lastApplied := instSettings.LastApplySHA256
	extMod := lastApplied != "" && lastApplied != curCfgSHA
	redactedDiff, extDiff, err := s.buildPreviewRedactedDiffs(ctx, inst.ID, extMod, pair.curDoc, pair.newDoc)
	if err != nil {
		return nil, err
	}

	noop := curCfgSHA == pair.afterCfgSHA && equalStringMaps(provs.curManagedSHAs, provs.desiredProvSHAs)
	autoApplyCheck := evaluatePreviewD6Status(
		instSettings.AutoApplySubscriptions,
		lastApplied,
		curCfgSHA,
		pair.afterCfgSHA,
		noop,
		summary.Sources,
		lastApplyState.ProviderNodeCounts,
	)
	planID := "prx_" + core.GenerateDefaultRandomId()
	expiresAt := s.now().UTC().Add(s.planTTL)
	preview := &PreviewResponse{
		PlanID:             planID,
		InstanceID:         inst.ID,
		InstanceName:       inst.Name,
		Mode:               "apply",
		Scope:              "proxy_keys",
		Noop:               noop,
		BeforeConfigSHA256: curCfgSHA,
		AfterConfigSHA256:  pair.afterCfgSHA,
		ExternallyModified: extMod,
		ExternalEditDiff:   extDiff,
		Summary:            summary,
		RedactedConfigDiff: redactedDiff,
		Warnings:           warnings,
		AutoApply:          autoApplyCheck,
		ExpiresAt:          expiresAt.Format(time.RFC3339),
	}

	return &pendingProxyPlan{
		id:                     planID,
		instanceID:             inst.ID,
		mode:                   "proxy_full",
		scope:                  "proxy_keys",
		beforeConfigSHA:        curCfgSHA,
		afterConfigSHA:         pair.afterCfgSHA,
		beforeProviderSHAs:     curProvSHAs,
		newConfigBytes:         pair.newCfgBytes,
		desiredProviderFiles:   provs.desiredProvs,
		expectedProviderCounts: compiled.ProviderNodeCounts,
		expectedRuleCount:      compiled.ExpectedRuleCount,
		preview:                preview,
		expiresAt:              expiresAt,
	}, nil
}

// collectManagedProviderMaps 过滤出仅受 ohmynet 管理的 provider 文件与哈希映射（排除目录中用户未知文件）。
func collectManagedProviderMaps(
	compiled *CompileOutput,
	lastApplyState ProxyApplyState,
	curProvs map[string][]byte,
	curProvSHAs map[string]string,
) managedProviderSnapshot {
	desiredProvs := make(map[string][]byte, len(compiled.ProviderFiles))
	desiredProvSHAs := make(map[string]string, len(compiled.ProviderFiles))
	desiredFileSet := make(map[string]bool, len(compiled.ProviderFiles))
	sourceIDByFile := make(map[string]struct{ id, name string }, len(compiled.ProviderFiles))
	for fname, pf := range compiled.ProviderFiles {
		desiredProvs[fname] = pf.Content
		desiredProvSHAs[fname] = pf.SHA256
		desiredFileSet[fname] = true
		sourceIDByFile[fname] = struct{ id, name string }{id: pf.SourceID, name: pf.SourceName}
	}

	managedFileSet := make(map[string]bool, len(lastApplyState.ManagedProviderFiles)+len(desiredFileSet))
	for _, fn := range lastApplyState.ManagedProviderFiles {
		managedFileSet[fn] = true
	}
	for fn := range desiredFileSet {
		managedFileSet[fn] = true
	}
	curManagedProvs := make(map[string][]byte, len(curProvs))
	curManagedSHAs := make(map[string]string, len(curProvSHAs))
	for fn, data := range curProvs {
		if managedFileSet[fn] {
			curManagedProvs[fn] = data
			curManagedSHAs[fn] = curProvSHAs[fn]
		}
	}

	return managedProviderSnapshot{
		desiredProvs:    desiredProvs,
		desiredProvSHAs: desiredProvSHAs,
		desiredFileSet:  desiredFileSet,
		sourceIDByFile:  sourceIDByFile,
		curManagedProvs: curManagedProvs,
		curManagedSHAs:  curManagedSHAs,
	}
}

// parseAndCheckSemanticNoop 单次解析新旧 YAML 文档并执行语义等价 noop 收敛。
func parseAndCheckSemanticNoop(
	curCfg, newCfgBytes []byte,
	curCfgSHA, afterCfgSHA string,
	curManagedProvSHAs, desiredProvSHAs map[string]string,
) (parsedConfigPair, error) {
	// 单次解析 curCfg 与 newCfgBytes 为 *yaml.Node，全程复用于语义等价判定、段摘要统计与脱敏 diff，
	// 将原先 7-9 次重复 YAML 解析降为至多各 1 次。
	curDoc, curRoot, curLines, curParseErr := parseYAMLDocWithLines(curCfg)
	if curParseErr != nil {
		return parsedConfigPair{}, fmt.Errorf("redact before config: %w", curParseErr)
	}
	var (
		newDoc   *yaml.Node
		newRoot  *yaml.Node
		newLines []string
	)
	if bytes.Equal(curCfg, newCfgBytes) {
		newDoc, newRoot, newLines = curDoc, curRoot, curLines
	} else {
		var newParseErr error
		newDoc, newRoot, newLines, newParseErr = parseYAMLDocWithLines(newCfgBytes)
		if newParseErr != nil {
			return parsedConfigPair{}, fmt.Errorf("redact after config: %w", newParseErr)
		}
	}

	// 若受管 provider 文件无变更，且新旧 config.yaml 在 5 个接管键语义、键序、空键与托管 rule_direct 标记上完全一致
	// （仅存在受管区内的普通注释差异），保持原 config.yaml 字节不变，使导入后首次预览 Plan 为 noop 且 redacted_config_diff 为空。
	if equalStringMaps(curManagedProvSHAs, desiredProvSHAs) && semanticEqualManagedConfigsParsed(curRoot, curLines, newRoot, newLines) {
		newCfgBytes = curCfg
		afterCfgSHA = curCfgSHA
		newDoc, newRoot = curDoc, curRoot
	}

	return parsedConfigPair{
		curDoc:      curDoc,
		curRoot:     curRoot,
		newDoc:      newDoc,
		newRoot:     newRoot,
		newCfgBytes: newCfgBytes,
		afterCfgSHA: afterCfgSHA,
	}, nil
}

// buildPreviewRedactedDiffs 对已解析的新旧配置执行原地脱敏并生成配置 diff 及可选的外部修改 diff。
func (s *Service) buildPreviewRedactedDiffs(
	ctx context.Context,
	instanceID string,
	extMod bool,
	curDoc, newDoc *yaml.Node,
) (redactedDiff, extDiff string, err error) {
	var (
		beforeRedacted string
		hasBeforeRed   bool
	)
	if curDoc != newDoc {
		var rErr error
		beforeRedacted, rErr = redactParsedYAMLDocInPlace(s.redactKey, curDoc)
		if rErr != nil {
			return "", "", fmt.Errorf("redact before config: %w", rErr)
		}
		hasBeforeRed = true
		afterRedacted, rErr := redactParsedYAMLDocInPlace(s.redactKey, newDoc)
		if rErr != nil {
			return "", "", fmt.Errorf("redact after config: %w", rErr)
		}
		redactedDiff = snapshot.UnifiedDiff("current/config.yaml", beforeRedacted, "compiled/config.yaml", afterRedacted)
	}

	if extMod {
		// 若存在外部修改，尝试对照最近一次 Apply 快照给出脱敏的外部修改 diff，复用已脱敏的 beforeRedacted。
		if snaps, sErr := s.mihomoConfig.ListSnapshots(ctx, instanceID); sErr == nil && len(snaps) > 0 {
			if b, _, bErr := s.mihomoConfig.ReadSnapshotBundle(ctx, instanceID, snaps[0].ID); bErr == nil && b != nil {
				if !hasBeforeRed {
					if br, rErr := redactParsedYAMLDocInPlace(s.redactKey, curDoc); rErr == nil {
						beforeRedacted = br
						hasBeforeRed = true
					}
				}
				if hasBeforeRed {
					if snapRedacted, rErr := RedactYAMLForPreviewWithKey(s.redactKey, []byte(b.ConfigYAML)); rErr == nil {
						extDiff = snapshot.UnifiedDiff("last-snapshot/config.yaml", snapRedacted, "current-external/config.yaml", beforeRedacted)
					}
				}
			}
		}
	}
	return redactedDiff, extDiff, nil
}

func (s *Service) assembleCompileInput(ctx context.Context, instanceID string) (CompileInput, error) {
	in := CompileInput{
		PlaceholderKeywords: s.placeholderKeywords,
		Now:                 s.now().UTC(),
	}
	if instSettings, err := s.getInstanceSettings(s.app, instanceID); err == nil {
		in.Layout = instSettings.ImportLayout
	}

	sources, err := s.assembleCompileSourceInputs(ctx, instanceID)
	if err != nil {
		return in, err
	}
	in.Sources = sources

	mnRecs, err := s.listManualNodeRecords(instanceID)
	if err != nil {
		return in, err
	}
	for _, r := range mnRecs {
		node, err := s.decryptManualNode(r)
		if err != nil {
			return in, err
		}
		in.ManualNodes = append(in.ManualNodes, CompileManualNodeInput{
			ID:      r.Id,
			Name:    r.GetString("name"),
			Order:   r.GetInt("order"),
			Enabled: r.GetBool("enabled"),
			Node:    node,
		})
	}

	grpRecs, err := s.listGroupRecords(instanceID)
	if err != nil {
		return in, err
	}
	for _, r := range grpRecs {
		in.Groups = append(in.Groups, CompileGroupInput{
			ID:            r.Id,
			Name:          r.GetString("name"),
			Type:          r.GetString("type"),
			Members:       decodeJSONField[[]string](r, "members"),
			Use:           decodeJSONField[[]string](r, "use"),
			Filter:        r.GetString("filter"),
			ExcludeFilter: r.GetString("exclude_filter"),
			Options:       decodeJSONField[map[string]any](r, "options"),
			Order:         r.GetInt("order"),
		})
	}

	rpRecs, err := s.listRuleProviderRecords(instanceID)
	if err != nil {
		return in, err
	}
	for _, r := range rpRecs {
		crp := CompileRuleProviderInput{
			ID:         r.Id,
			Name:       r.GetString("name"),
			Order:      r.GetInt("order"),
			Definition: decodeJSONField[map[string]any](r, "definition"),
		}
		if urlSec := strings.TrimSpace(r.GetString("url_secret")); urlSec != "" {
			u, err := s.resolveProxySecret(ctx, urlSec)
			if err != nil {
				return in, fmt.Errorf("resolve rule-provider %q url secret: %w", crp.Name, err)
			}
			crp.ResolvedURL = u
		}
		if hdrSec := strings.TrimSpace(r.GetString("headers_secret")); hdrSec != "" {
			hJSON, err := s.resolveProxySecret(ctx, hdrSec)
			if err != nil {
				return in, fmt.Errorf("resolve rule-provider %q headers secret: %w", crp.Name, err)
			}
			var hm map[string]any
			if err := json.Unmarshal([]byte(hJSON), &hm); err == nil {
				crp.ResolvedHdrs = hm
			}
		}
		in.RuleProviders = append(in.RuleProviders, crp)
	}

	ruleRecs, err := s.listRuleRecords(instanceID)
	if err != nil {
		return in, err
	}
	for _, r := range ruleRecs {
		in.Rules = append(in.Rules, CompileRuleInput{
			ID:      r.Id,
			Order:   r.GetInt("order"),
			Raw:     r.GetString("raw"),
			Enabled: r.GetBool("enabled"),
			Note:    r.GetString("note"),
		})
	}

	if s.mihomoConfig != nil {
		mds, err := s.mihomoConfig.ListEnabledDirectRules(ctx, instanceID)
		if err != nil {
			return in, fmt.Errorf("load managed direct rules: %w", err)
		}
		in.ManagedDirectRules = mds
	}
	return in, nil
}

func (s *Service) assembleCompileSourceInputs(ctx context.Context, instanceID string) ([]CompileSourceInput, error) {
	srcRecs, err := s.listSourceRecords(instanceID)
	if err != nil {
		return nil, err
	}
	out := make([]CompileSourceInput, 0, len(srcRecs))
	for _, r := range srcRecs {
		cs := CompileSourceInput{
			ID:            r.Id,
			Name:          r.GetString("name"),
			Kind:          r.GetString("kind"),
			Enabled:       r.GetBool("enabled"),
			Order:         r.GetInt("order"),
			Filter:        r.GetString("filter"),
			ExcludeFilter: r.GetString("exclude_filter"),
			RenameRules:   decodeJSONField[[]RenameRule](r, "rename_rules"),
			NamePrefix:    r.GetString("name_prefix"),
			HealthCheck:   decodeJSONField[map[string]any](r, "health_check"),
			Override:      decodeJSONField[map[string]any](r, "override"),
			RawOptions:    decodeJSONField[map[string]any](r, "raw_options"),
			LocalPath:     r.GetString("local_path"),
			UserInfo:      decodeJSONField[*UserInfo](r, "userinfo"),
		}
		if cs.Kind == SourceKindPassthroughHTTP {
			if urlSec := strings.TrimSpace(r.GetString("url_secret")); urlSec != "" {
				u, err := s.resolveProxySecret(ctx, urlSec)
				if err != nil {
					return nil, fmt.Errorf("resolve passthrough_http source %q url secret: %w", cs.Name, err)
				}
				cs.ResolvedURL = u
			}
			if hdrSec := strings.TrimSpace(r.GetString("headers_secret")); hdrSec != "" {
				hJSON, err := s.resolveProxySecret(ctx, hdrSec)
				if err != nil {
					return nil, fmt.Errorf("resolve passthrough_http source %q headers secret: %w", cs.Name, err)
				}
				var hm map[string]any
				if err := json.Unmarshal([]byte(hJSON), &hm); err == nil {
					cs.ResolvedHdrs = hm
				}
			}
		} else {
			nodes, hasSnap, err := s.loadLatestSnapshotNodes(ctx, r)
			if err != nil {
				return nil, err
			}
			cs.HasSnapshot = hasSnap
			cs.SnapshotNodes = nodes
		}
		out = append(out, cs)
	}
	return out, nil
}

func computeSectionChangeSummaryParsed(
	beforeRoot, afterRoot *yaml.Node,
	beforeProvs, afterProvs map[string][]byte,
	metaByFile map[string]struct{ id, name string },
) SectionChangeSummary {
	var out SectionChangeSummary

	// 1. provider 文件节点增删统计
	fileNames := make(map[string]struct{}, len(beforeProvs)+len(afterProvs))
	for k := range beforeProvs {
		fileNames[k] = struct{}{}
	}
	for k := range afterProvs {
		fileNames[k] = struct{}{}
	}
	sortedFiles := make([]string, 0, len(fileNames))
	for k := range fileNames {
		sortedFiles = append(sortedFiles, k)
	}
	sort.Strings(sortedFiles)

	for _, fn := range sortedFiles {
		bRaw, hadB := beforeProvs[fn]
		aRaw, hadA := afterProvs[fn]
		bNodes := extractNodeNamesFromProviderYAML(bRaw)
		aNodes := extractNodeNamesFromProviderYAML(aRaw)
		action := "unchanged"
		if !hadB && hadA {
			action = "create"
		} else if hadB && !hadA {
			action = "delete"
		} else if !bytes.Equal(bRaw, aRaw) {
			action = "update"
		}
		added, removed := diffStringSets(bNodes, aNodes)
		meta := metaByFile[fn]
		name := meta.name
		if name == "" {
			name = strings.TrimSuffix(fn, ".yaml")
		}
		out.Sources = append(out.Sources, SourceDiffSummary{
			SourceID:     meta.id,
			SourceName:   name,
			Filename:     fn,
			Action:       action,
			BeforeCount:  len(bNodes),
			AfterCount:   len(aNodes),
			AddedNodes:   added,
			RemovedNodes: removed,
		})
	}
	if out.Sources == nil {
		out.Sources = []SourceDiffSummary{}
	}

	// 2. 策略组增删改统计（按已解析 AST 语义比较，键序/格式变化不误报为 groups_changed）
	beforeGroups := extractGroupNodesByNameFromRoot(beforeRoot)
	afterGroups := extractGroupNodesByNameFromRoot(afterRoot)
	if beforeRoot != afterRoot {
		for name, aNode := range afterGroups {
			if bNode, ok := beforeGroups[name]; !ok {
				out.GroupsAdded = append(out.GroupsAdded, name)
			} else if !semanticEqualYAMLNode(bNode, aNode) {
				out.GroupsChanged = append(out.GroupsChanged, name)
			}
		}
		for name := range beforeGroups {
			if _, ok := afterGroups[name]; !ok {
				out.GroupsRemoved = append(out.GroupsRemoved, name)
			}
		}
		sort.Strings(out.GroupsAdded)
		sort.Strings(out.GroupsRemoved)
		sort.Strings(out.GroupsChanged)
	}

	// 3. 规则逐行 diff（直接读取已解析 AST）
	bRules := extractRulesListFromRoot(beforeRoot)
	aRules := bRules
	if beforeRoot != afterRoot {
		aRules = extractRulesListFromRoot(afterRoot)
	}
	out.RuleCountFrom = len(bRules)
	out.RuleCountTo = len(aRules)
	if beforeRoot != afterRoot && !equalStringSlices(bRules, aRules) {
		out.RulesDiff = snapshot.UnifiedDiff("before/rules", strings.Join(bRules, "\n")+"\n", "after/rules", strings.Join(aRules, "\n")+"\n")
	}
	return out
}

func onlyOwnerDirectRulesChanged(beforeCfg, afterCfg []byte, owner string) bool {
	bRoot, bLines, err1 := parseRootMappingWithLines(beforeCfg)
	aRoot, aLines, err2 := parseRootMappingWithLines(afterCfg)
	if err1 != nil || err2 != nil {
		return false
	}
	// 检查除 rules 以外的其余 4 个顶层键语义是否完全一致。
	for _, k := range []string{"proxies", "proxy-providers", "proxy-groups", "rule-providers"} {
		bv := findYAMLMapValue(bRoot, k)
		av := findYAMLMapValue(aRoot, k)
		if isYAMLNodeEmptySection(bv) && isYAMLNodeEmptySection(av) {
			continue
		}
		tmp := &RoundTripResult{}
		compareYAMLNodesSemantic(k, bv, av, tmp)
		if len(tmp.DisallowedDiffs) > 0 {
			return false
		}
	}
	// 检查 rules 中，除去 `# ohmynet:managed owner=<owner>` 的行之外，其余所有行（含其他 owner 与用户规则）逐行完全一致！
	stripOwner := func(root *yaml.Node, lines []string) []string {
		seq := findYAMLMapValue(root, "rules")
		if seq == nil {
			return nil
		}
		var kept []string
		for _, item := range seq.Content {
			comment := ""
			if item.Line >= 1 && item.Line <= len(lines) {
				comment = extractInlineComment(lines[item.Line-1])
			}
			if ok, ob := parseManagedRuleComment(comment); ok && ob == strings.TrimSpace(owner) {
				continue
			}
			kept = append(kept, strings.TrimSpace(item.Value)+"|"+comment)
		}
		return kept
	}
	return equalStringSlices(stripOwner(bRoot, bLines), stripOwner(aRoot, aLines))
}

func extractNodeNamesFromProviderYAML(raw []byte) []string {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	parsed, err := ParseSubscription(raw)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(parsed.Nodes))
	for _, n := range parsed.Nodes {
		out = append(out, n.Name())
	}
	return out
}

func extractRulesListFromRoot(root *yaml.Node) []string {
	if root == nil {
		return nil
	}
	seq := findYAMLMapValue(root, "rules")
	if seq == nil {
		return nil
	}
	out := make([]string, 0, len(seq.Content))
	for _, item := range seq.Content {
		out = append(out, strings.TrimSpace(item.Value))
	}
	return out
}

func diffStringSets(before, after []string) (added, removed []string) {
	bSet := make(map[string]int, len(before))
	for _, s := range before {
		bSet[s]++
	}
	aSet := make(map[string]int, len(after))
	for _, s := range after {
		aSet[s]++
	}
	for _, s := range after {
		if bSet[s] > 0 {
			bSet[s]--
		} else {
			added = append(added, s)
		}
	}
	for _, s := range before {
		if aSet[s] > 0 {
			aSet[s]--
		} else {
			removed = append(removed, s)
		}
	}
	return added, removed
}

func equalStringMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || vb != va {
			return false
		}
	}
	return true
}

// evaluatePreviewD6Status 为预览页面计算当前 Plan 的订阅自动应用判定结果。
func evaluatePreviewD6Status(
	enabled bool,
	lastAppliedSHA, currentConfigSHA, afterConfigSHA string,
	noop bool,
	sources []SourceDiffSummary,
	lastAppliedCounts map[string]int,
) *AutoApplyCheckResult {
	out := &AutoApplyCheckResult{Enabled: enabled}
	if noop {
		out.Reason = "no effective changes to apply"
		return out
	}
	eligible, reason := checkD6PlanAllProviders(lastAppliedSHA, currentConfigSHA, afterConfigSHA, sources, lastAppliedCounts)
	out.Eligible = eligible
	if !eligible {
		out.Reason = reason
		return out
	}
	if !enabled {
		out.Reason = "auto_apply_subscriptions is disabled; awaiting manual confirmation"
	} else {
		out.Reason = "all D6 conditions satisfied"
	}
	return out
}
