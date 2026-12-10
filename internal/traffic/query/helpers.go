// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/database/repositories/base.repository.ts
//   - packages/shared/src/geo-ip-utils.ts
package query

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"sort"
	"strings"
	"unicode"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"golang.org/x/text/unicode/norm"
)

// ParseGeoIPArrayJSON 解析 SQLite 查询返回的 4 元组 JSON 数组 [country, countryName, city, asOrg]，
// 保留空字符串占位（例如空 city 保持长度 4，满足 geoip-array.test.ts 语义）。
func ParseGeoIPArrayJSON(raw sql.NullString) []string {
	if !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return nil
	}
	var arr []string
	if err := json.Unmarshal([]byte(raw.String), &arr); err == nil {
		return arr
	}
	var anyArr []any
	if err := json.Unmarshal([]byte(raw.String), &anyArr); err != nil {
		return nil
	}
	out := make([]string, len(anyArr))
	for i, v := range anyArr {
		if s, ok := v.(string); ok {
			out[i] = s
		}
	}
	return out
}

// NormalizeGeoIPArray 将 4 元组 GeoIP 数组转换为对外 API 使用的结构化 GeoIPInfo（对照 neko-master normalizeGeoIP）。
func NormalizeGeoIPArray(arr []string) *geoip.GeoIPInfo {
	if len(arr) == 0 {
		return nil
	}
	var code, name, city, org string
	if len(arr) > 0 {
		code = arr[0]
	}
	if len(arr) > 1 {
		name = arr[1]
	}
	if name == "" {
		name = code
	}
	if len(arr) > 2 {
		city = arr[2]
	}
	if len(arr) > 3 {
		org = arr[3]
	}
	if code == "" && name == "" && city == "" && org == "" {
		return nil
	}
	return &geoip.GeoIPInfo{
		CountryCode:    code,
		CountryName:    name,
		City:           city,
		ASOrganization: org,
	}
}

func splitCSV(raw sql.NullString) []string {
	if !raw.Valid || raw.String == "" {
		return []string{}
	}
	parts := strings.Split(raw.String, ",")
	return uniqueNonEmpty(parts)
}

func uniqueNonEmpty(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func splitChainParts(chain string) []string {
	raw := strings.Split(chain, ">")
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func getChainFirstHop(chain string) string {
	parts := splitChainParts(chain)
	if len(parts) > 0 {
		return parts[0]
	}
	return chain
}

func normalizeFlowLabel(label string) string {
	// 对齐 neko-master base.repository.ts:219：先做 NFKC 规范化再剥离前导符号与折叠空白。
	normalized := norm.NFKC.String(label)
	trimmed := strings.TrimLeftFunc(normalized, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r)
	})
	fields := strings.Fields(trimmed)
	return strings.ToLower(strings.Join(fields, " "))
}

func findRuleIndexInChain(chainParts []string, rule string) int {
	for i, part := range chainParts {
		if part == rule {
			return i
		}
	}
	normRule := normalizeFlowLabel(rule)
	if normRule == "" {
		return -1
	}
	for i, part := range chainParts {
		if normalizeFlowLabel(part) == normRule {
			return i
		}
	}
	return -1
}

// buildRuleFlowPath 将内部按 proxy > ... > rule 顺序存储的链反转规范为 rule -> ... -> proxy 流向路径。
func buildRuleFlowPath(rule, chain string) []string {
	parts := splitChainParts(chain)
	if len(parts) == 0 {
		return nil
	}
	if idx := findRuleIndexInChain(parts, rule); idx != -1 {
		out := make([]string, idx+1)
		for i := 0; i <= idx; i++ {
			out[i] = parts[idx-i]
		}
		return out
	}
	reversed := make([]string, len(parts))
	for i := range parts {
		reversed[i] = parts[len(parts)-1-i]
	}
	normRule := normalizeFlowLabel(rule)
	normHead := normalizeFlowLabel(reversed[0])
	if normRule != "" && normRule == normHead {
		return reversed
	}
	return append([]string{rule}, reversed...)
}

func aggregateProxyStatsByFirstHop(rows []realtime.ProxyStats) []realtime.ProxyStats {
	merged := make(map[string]realtime.ProxyStats, len(rows))
	for _, row := range rows {
		hop := getChainFirstHop(row.Chain)
		if hop == "" {
			hop = "DIRECT"
		}
		cur, exists := merged[hop]
		if exists {
			cur.TotalUpload += row.TotalUpload
			cur.TotalDownload += row.TotalDownload
			cur.TotalConnections += row.TotalConnections
			if row.LastSeen > cur.LastSeen {
				cur.LastSeen = row.LastSeen
			}
			merged[hop] = cur
		} else {
			merged[hop] = realtime.ProxyStats{
				Chain:            hop,
				TotalUpload:      row.TotalUpload,
				TotalDownload:    row.TotalDownload,
				TotalConnections: row.TotalConnections,
				LastSeen:         row.LastSeen,
			}
		}
	}
	out := make([]realtime.ProxyStats, 0, len(merged))
	for _, p := range merged {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		ti := out[i].TotalUpload + out[i].TotalDownload
		tj := out[j].TotalUpload + out[j].TotalDownload
		if ti != tj {
			return ti > tj
		}
		return out[i].Chain < out[j].Chain
	})
	return out
}

func allocateByWeights(total int64, weights []int64) []int64 {
	if len(weights) == 0 {
		return nil
	}
	var sum int64
	for _, w := range weights {
		sum += w
	}
	res := make([]int64, len(weights))
	if sum <= 0 {
		base := total / int64(len(weights))
		rem := total - base*int64(len(weights))
		for i := range res {
			res[i] = base
			if rem > 0 {
				res[i]++
				rem--
			}
		}
		return res
	}
	type fracItem struct {
		idx  int
		frac float64
	}
	fracs := make([]fracItem, len(weights))
	var flooredSum int64
	for i, w := range weights {
		raw := float64(total) * float64(w) / float64(sum)
		fl := int64(math.Floor(raw))
		res[i] = fl
		flooredSum += fl
		fracs[i] = fracItem{idx: i, frac: raw - float64(fl)}
	}
	rem := total - flooredSum
	sort.Slice(fracs, func(i, j int) bool {
		if fracs[i].frac != fracs[j].frac {
			return fracs[i].frac > fracs[j].frac
		}
		return fracs[i].idx < fracs[j].idx
	})
	for i := 0; i < len(fracs) && rem > 0; i++ {
		res[fracs[i].idx]++
		rem--
	}
	return res
}

func remapRangeRowsToFullChains(rangeRows, baselineRows []realtime.RuleChainRow) []realtime.RuleChainRow {
	if len(rangeRows) == 0 {
		return nil
	}
	if len(baselineRows) == 0 {
		return rangeRows
	}

	byRuleHop := make(map[string][]realtime.RuleChainRow)
	byNormRuleHop := make(map[string][]realtime.RuleChainRow)
	for _, row := range baselineRows {
		hop := getChainFirstHop(row.Chain)
		key := row.Rule + "\x00" + hop
		byRuleHop[key] = append(byRuleHop[key], row)
		if norm := normalizeFlowLabel(row.Rule); norm != "" {
			nKey := norm + "\x00" + hop
			byNormRuleHop[nKey] = append(byNormRuleHop[nKey], row)
		}
	}

	mapped := make([]realtime.RuleChainRow, 0, len(rangeRows))
	for _, row := range rangeRows {
		parts := splitChainParts(row.Chain)
		if len(parts) > 1 && findRuleIndexInChain(parts, row.Rule) != -1 {
			mapped = append(mapped, row)
			continue
		}
		hop := getChainFirstHop(row.Chain)
		candidates := byRuleHop[row.Rule+"\x00"+hop]
		if len(candidates) == 0 {
			if norm := normalizeFlowLabel(row.Rule); norm != "" {
				candidates = byNormRuleHop[norm+"\x00"+hop]
			}
		}
		if len(candidates) == 0 {
			mapped = append(mapped, row)
			continue
		}
		if len(candidates) == 1 {
			mapped = append(mapped, realtime.RuleChainRow{
				Rule:             row.Rule,
				Chain:            candidates[0].Chain,
				TotalUpload:      row.TotalUpload,
				TotalDownload:    row.TotalDownload,
				TotalConnections: row.TotalConnections,
			})
			continue
		}
		weights := make([]int64, len(candidates))
		for i, c := range candidates {
			w := c.TotalUpload + c.TotalDownload
			if w <= 0 {
				w = c.TotalConnections
				if w < 1 {
					w = 1
				}
			}
			weights[i] = w
		}
		ups := allocateByWeights(row.TotalUpload, weights)
		downs := allocateByWeights(row.TotalDownload, weights)
		conns := allocateByWeights(row.TotalConnections, weights)
		for i, c := range candidates {
			mapped = append(mapped, realtime.RuleChainRow{
				Rule:             row.Rule,
				Chain:            c.Chain,
				TotalUpload:      ups[i],
				TotalDownload:    downs[i],
				TotalConnections: conns[i],
			})
		}
	}
	return mapped
}

func expandShortChainsForRules(ctx context.Context, db *sql.DB, instanceID string, chains, rules []string) []string {
	normChains := uniqueNonEmpty(chains)
	if len(normChains) == 0 {
		return []string{}
	}
	var shortChains []string
	var fullChains []string
	for _, c := range normChains {
		if strings.Contains(c, ">") {
			fullChains = append(fullChains, c)
		} else {
			shortChains = append(shortChains, c)
		}
	}
	if len(shortChains) == 0 {
		return normChains
	}

	normRules := uniqueNonEmpty(rules)
	whereParts := []string{}
	args := []any{instanceID}
	if len(normRules) > 0 {
		ph := make([]string, len(normRules))
		for i, r := range normRules {
			ph[i] = "?"
			args = append(args, r)
		}
		whereParts = append(whereParts, "rule IN ("+strings.Join(ph, ", ")+")")
	}

	matchers := make([]string, 0, len(shortChains))
	for _, c := range shortChains {
		matchers = append(matchers, "(chain = ? OR chain LIKE ?)")
		args = append(args, c, c+normalize.ChainSeparator+"%")
	}
	whereParts = append(whereParts, "("+strings.Join(matchers, " OR ")+")")

	q := "SELECT DISTINCT chain FROM rule_chain_traffic WHERE instance_id = ? AND " + strings.Join(whereParts, " AND ") + " LIMIT 500"
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return normChains
	}
	defer rows.Close()

	var expanded []string
	for rows.Next() {
		var ch string
		if err := rows.Scan(&ch); err == nil && strings.TrimSpace(ch) != "" {
			expanded = append(expanded, ch)
		}
	}
	if len(expanded) == 0 {
		return normChains
	}
	return uniqueNonEmpty(append(expanded, fullChains...))
}

func parseLimit(limit, fallback, maxVal int) int {
	if limit <= 0 {
		limit = fallback
	}
	if limit > maxVal {
		return maxVal
	}
	return limit
}

const geoIPSelectExpr = `CASE
	WHEN g.country IS NOT NULL THEN
		json_array(g.country, COALESCE(g.country_name, g.country), COALESCE(g.city, ''), COALESCE(g.as_name, ''))
	WHEN i.geoip IS NOT NULL THEN
		json(i.geoip)
	ELSE
		NULL
END`
