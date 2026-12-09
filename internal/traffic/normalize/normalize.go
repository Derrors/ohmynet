// Package normalize 提供流量维度归一化、时间桶键格式化及规则名清洗逻辑。
//
// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/shared/utils/rule-name.ts
//   - apps/collector/src/database/rule-name-cleanup.ts
package normalize

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

const (
	// ChainSeparator 为代理链拼接分隔符（与 neko-master 保持一致）。
	ChainSeparator = " > "
	// RuleCleanupFlagKey 为规则名一次性清洗标记键。
	RuleCleanupFlagKey = "rule_name_cleanup_v1"
)

// RuleNameInput 为计算聚合规则名的输入参数。
type RuleNameInput struct {
	Rule        string
	RulePayload string
	Chains      []string
}

// BuildRuleName 按 neko-master 契约计算规则维度键：
//   - 多跳代理链（len(Chains) > 1）取顶层策略组（最后一个 chain 元素），而不是原始规则类型（RuleSet/IPCIDR/Match）；
//   - 单跳代理链（直连 DIRECT / REJECT 等）保留匹配的规则详情 rule(rulePayload) 或 rule；
//   - 兜底为最后一条链或 "DIRECT"。
func BuildRuleName(in RuleNameInput) string {
	rule := strings.TrimSpace(in.Rule)
	payload := strings.TrimSpace(in.RulePayload)
	lastChain := ""
	if len(in.Chains) > 0 {
		lastChain = strings.TrimSpace(in.Chains[len(in.Chains)-1])
	}

	if len(in.Chains) > 1 && lastChain != "" {
		return lastChain
	}
	if rule != "" {
		if payload != "" {
			return rule + "(" + payload + ")"
		}
		return rule
	}
	if lastChain != "" {
		return lastChain
	}
	return "DIRECT"
}

// NormalizeChains 规范化代理链；为空时返回 ["DIRECT"]。
func NormalizeChains(chains []string) []string {
	if len(chains) == 0 {
		return []string{"DIRECT"}
	}
	out := make([]string, len(chains))
	copy(out, chains)
	return out
}

// FinalProxy 返回代理链的第一跳（最终出口节点），为空时返回 "DIRECT"。
func FinalProxy(chains []string) string {
	if len(chains) > 0 && chains[0] != "" {
		return chains[0]
	}
	return "DIRECT"
}

// FullChain 返回 " > " 拼接的完整代理链，为空时回退 fallback 或 "DIRECT"。
func FullChain(chains []string, fallback string) string {
	if len(chains) > 0 {
		joined := strings.Join(chains, ChainSeparator)
		if joined != "" {
			return joined
		}
	}
	if fallback != "" {
		return fallback
	}
	return "DIRECT"
}

// ExtractDomain 按 neko-master 规则取域名：优先 metadata.host，为空回退 metadata.sniffHost。
func ExtractDomain(host, sniffHost string) string {
	if host != "" {
		return host
	}
	return sniffHost
}

// ExtractRule 取规则字段，为空默认 "Match"。
func ExtractRule(rule string) string {
	if rule == "" {
		return "Match"
	}
	return rule
}

// LastHop 返回 " > " 分隔链中的最后一跳。
func LastHop(chain string) string {
	parts := strings.Split(chain, ChainSeparator)
	return strings.TrimSpace(parts[len(parts)-1])
}

// IsMisattributedRule 判断多跳链行的 rule 是否被错误记录为原始规则类型而非顶层策略组。
func IsMisattributedRule(rule, chain string) bool {
	if !strings.Contains(chain, ChainSeparator) {
		return false
	}
	hop := LastHop(chain)
	return hop != "" && hop != rule
}

// ToMinuteKey 将时间转为 UTC 分钟桶键 YYYY-MM-DDTHH:MM:00（与 neko-master 一致，不含 Z 后缀）。
func ToMinuteKey(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04") + ":00"
}

// ToHourKey 将时间转为 UTC 小时桶键 YYYY-MM-DDTHH:00:00（与 neko-master 一致，不含 Z 后缀）。
func ToHourKey(t time.Time) string {
	return t.UTC().Format("2006-01-02T15") + ":00:00"
}

// ParseBucketTime 将分钟/小时桶键（无时区后缀视为 UTC）或 ISO8601 字符串解析为 UTC time.Time。
func ParseBucketTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, fmt.Errorf("empty timestamp")
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q", raw)
}

type cleanupChainRow struct {
	instanceID  string
	rule        string
	chain       string
	upload      int64
	download    int64
	connections int64
	lastSeen    sql.NullString
}

type cleanupDimRow struct {
	instanceID  string
	timeKey     string
	domain      string
	ip          string
	sourceIP    string
	chain       string
	rule        string
	upload      int64
	download    int64
	connections int64
}

// CleanupMisattributedRuleNames 移植自 neko-master rule-name-cleanup.ts：
// 将历史上多跳链被错误归类为原始规则名（如 RuleSet(OpenAI)）的统计行一次性合并回顶层策略组名，
// 通过 traffic_meta 表中的 rule_name_cleanup_v1 标记保证幂等（第二次执行为 no-op）。
func CleanupMisattributedRuleNames(ctx context.Context, db *sql.DB) (int, error) {
	var doneVal string
	err := db.QueryRowContext(ctx, `SELECT value FROM traffic_meta WHERE key = ?`, RuleCleanupFlagKey).Scan(&doneVal)
	if err == nil {
		return 0, nil
	}
	if err != sql.ErrNoRows {
		return 0, fmt.Errorf("check rule cleanup flag: %w", err)
	}

	rows, err := db.QueryContext(ctx, `
		SELECT instance_id, rule, chain, total_upload, total_download, total_connections, last_seen
		FROM rule_chain_traffic WHERE chain LIKE '% > %'
	`)
	if err != nil {
		return 0, fmt.Errorf("query rule_chain_traffic: %w", err)
	}
	var polluted []cleanupChainRow
	for rows.Next() {
		var r cleanupChainRow
		if err := rows.Scan(&r.instanceID, &r.rule, &r.chain, &r.upload, &r.download, &r.connections, &r.lastSeen); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if IsMisattributedRule(r.rule, r.chain) {
			polluted = append(polluted, r)
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	// 计算每个 (instance_id, old_rule) 按总流量占主导的新规则名（用于不存储 chain 的聚合表）。
	type ruleKey struct {
		instanceID string
		oldRule    string
	}
	dominant := make(map[ruleKey]map[string]int64)
	for _, r := range polluted {
		rk := ruleKey{instanceID: r.instanceID, oldRule: r.rule}
		target := LastHop(r.chain)
		if dominant[rk] == nil {
			dominant[rk] = make(map[string]int64)
		}
		dominant[rk][target] += r.upload + r.download
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	remapped := 0
	for _, r := range polluted {
		newRule := LastHop(r.chain)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO rule_chain_traffic (instance_id, rule, chain, total_upload, total_download, total_connections, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, rule, chain) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN excluded.last_seen IS NOT NULL AND (last_seen IS NULL OR excluded.last_seen > last_seen)
								 THEN excluded.last_seen ELSE last_seen END
		`, r.instanceID, newRule, r.chain, r.upload, r.download, r.connections, r.lastSeen); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM rule_chain_traffic WHERE instance_id = ? AND rule = ? AND chain = ?`,
			r.instanceID, r.rule, r.chain,
		); err != nil {
			return 0, err
		}
		remapped++
	}

	for rk, targets := range dominant {
		bestRule := ""
		var bestTraffic int64 = -1
		for cand, traffic := range targets {
			if traffic > bestTraffic || (traffic == bestTraffic && cand < bestRule) {
				bestTraffic = traffic
				bestRule = cand
			}
		}
		if bestRule == "" {
			continue
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO rule_stats (instance_id, rule, final_proxy, total_upload, total_download, total_connections, last_seen)
			SELECT instance_id, ?, final_proxy, total_upload, total_download, total_connections, last_seen
			FROM rule_stats WHERE instance_id = ? AND rule = ?
			ON CONFLICT(instance_id, rule) DO UPDATE SET
				final_proxy = COALESCE(excluded.final_proxy, final_proxy),
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN excluded.last_seen IS NOT NULL AND (last_seen IS NULL OR excluded.last_seen > last_seen)
								 THEN excluded.last_seen ELSE last_seen END
		`, bestRule, rk.instanceID, rk.oldRule); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rule_stats WHERE instance_id = ? AND rule = ?`, rk.instanceID, rk.oldRule); err != nil {
			return 0, err
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO rule_domain_traffic (instance_id, rule, domain, total_upload, total_download, total_connections, last_seen)
			SELECT instance_id, ?, domain, total_upload, total_download, total_connections, last_seen
			FROM rule_domain_traffic WHERE instance_id = ? AND rule = ?
			ON CONFLICT(instance_id, rule, domain) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN excluded.last_seen IS NOT NULL AND (last_seen IS NULL OR excluded.last_seen > last_seen)
								 THEN excluded.last_seen ELSE last_seen END
		`, bestRule, rk.instanceID, rk.oldRule); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rule_domain_traffic WHERE instance_id = ? AND rule = ?`, rk.instanceID, rk.oldRule); err != nil {
			return 0, err
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO rule_ip_traffic (instance_id, rule, ip, total_upload, total_download, total_connections, last_seen)
			SELECT instance_id, ?, ip, total_upload, total_download, total_connections, last_seen
			FROM rule_ip_traffic WHERE instance_id = ? AND rule = ?
			ON CONFLICT(instance_id, rule, ip) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN excluded.last_seen IS NOT NULL AND (last_seen IS NULL OR excluded.last_seen > last_seen)
								 THEN excluded.last_seen ELSE last_seen END
		`, bestRule, rk.instanceID, rk.oldRule); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rule_ip_traffic WHERE instance_id = ? AND rule = ?`, rk.instanceID, rk.oldRule); err != nil {
			return 0, err
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO rule_proxy_map (instance_id, rule, proxy)
			SELECT instance_id, ?, proxy FROM rule_proxy_map WHERE instance_id = ? AND rule = ?
		`, bestRule, rk.instanceID, rk.oldRule); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rule_proxy_map WHERE instance_id = ? AND rule = ?`, rk.instanceID, rk.oldRule); err != nil {
			return 0, err
		}
	}

	dimSpecs := []struct {
		table   string
		timeCol string
	}{
		{"minute_dim_stats", "minute"},
		{"hourly_dim_stats", "hour"},
	}
	for _, spec := range dimSpecs {
		q := fmt.Sprintf(`
			SELECT instance_id, %s, domain, ip, source_ip, chain, rule, upload, download, connections
			FROM %s WHERE chain LIKE '%% > %%'
		`, spec.timeCol, spec.table)
		dRows, err := tx.QueryContext(ctx, q)
		if err != nil {
			return 0, err
		}
		var badDims []cleanupDimRow
		for dRows.Next() {
			var dr cleanupDimRow
			if err := dRows.Scan(&dr.instanceID, &dr.timeKey, &dr.domain, &dr.ip, &dr.sourceIP, &dr.chain, &dr.rule, &dr.upload, &dr.download, &dr.connections); err != nil {
				_ = dRows.Close()
				return 0, err
			}
			if IsMisattributedRule(dr.rule, dr.chain) {
				badDims = append(badDims, dr)
			}
		}
		_ = dRows.Close()
		if err := dRows.Err(); err != nil {
			return 0, err
		}

		upsertSQL := fmt.Sprintf(`
			INSERT INTO %s (instance_id, %s, domain, ip, source_ip, chain, rule, upload, download, connections)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, %s, domain, ip, source_ip, chain, rule) DO UPDATE SET
				upload = upload + excluded.upload,
				download = download + excluded.download,
				connections = connections + excluded.connections
		`, spec.table, spec.timeCol, spec.timeCol)
		delSQL := fmt.Sprintf(`
			DELETE FROM %s
			WHERE instance_id = ? AND %s = ? AND domain = ? AND ip = ? AND source_ip = ? AND chain = ? AND rule = ?
		`, spec.table, spec.timeCol)

		for _, dr := range badDims {
			if _, err := tx.ExecContext(ctx, upsertSQL, dr.instanceID, dr.timeKey, dr.domain, dr.ip, dr.sourceIP, dr.chain, LastHop(dr.chain), dr.upload, dr.download, dr.connections); err != nil {
				return 0, err
			}
			if _, err := tx.ExecContext(ctx, delSQL, dr.instanceID, dr.timeKey, dr.domain, dr.ip, dr.sourceIP, dr.chain, dr.rule); err != nil {
				return 0, err
			}
			remapped++
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO traffic_meta (key, value) VALUES (?, '1')
		ON CONFLICT(key) DO UPDATE SET value = '1'
	`, RuleCleanupFlagKey); err != nil {
		return 0, err
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return remapped, nil
}
