// Portions of proxy compilation validation are adapted from
// neko-cube (https://github.com/serenader2014/neko-cube, commit 1f1b2ba73446, MIT License).
package proxy

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ValidateRawOptionsNoSecrets 校验 passthrough_http 的 raw_options 不得包含顶层 url、任何 header 或任何敏感键。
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

// ValidateProviderOverride 校验 subscription / local_file 的 override 字段是否在白名单内。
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

// ValidateGroupOptions 校验策略组 options 中不含被禁字段 interface-name / routing-mark。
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

// collectUnreachableRulesAfterMatch 找出最终规则序列中位于第一条 MATCH 之后的全部规则。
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

// canonicalDirectRuleEquivKey 返回与 managed/editor.go canonicalEquivKey(KindRuleDirect, raw) 完全一致的等价键，
// 用于在编译阶段跳过已被用户非托管规则覆盖的 DOMAIN,<domain>,DIRECT 条目。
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
