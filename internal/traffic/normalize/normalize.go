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

	// CanonicalUTCFormat 为 traffic.db 累计统计 last_seen 与 geoip_cache.queried_at 的统一规范 UTC 格式：
	// 固定 30 字节（YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ），保证字典序与纳秒级时间顺序严格一致，
	// 同时原生兼容 Go time.RFC3339Nano 与前端 JS Date 解析。
	CanonicalUTCFormat = "2006-01-02T15:04:05.000000000Z"

	// CanonicalUTCMin 为规范 UTC 字符串下界，用于在索引范围谓词中过滤空串或异常前缀。
	CanonicalUTCMin = "0000-01-01T00:00:00.000000000Z"

	// CanonicalUTCMax 为规范 UTC 字符串上界，用于在索引范围谓词中限定合法规范时间戳。
	CanonicalUTCMax = "9999-12-31T23:59:59.999999999Z"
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

// FormatCanonicalUTC 将时间格式化为固定 30 字节的规范 UTC 字符串（YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ）。
func FormatCanonicalUTC(t time.Time) string {
	u := t.UTC()
	if y := u.Year(); y < 0 {
		u = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	} else if y > 9999 {
		u = time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	}
	return u.Format(CanonicalUTCFormat)
}

// IsCanonicalUTC 判断字符串是否已经严格满足 30 字节规范 UTC 格式且为有效时刻。
func IsCanonicalUTC(raw string) bool {
	if len(raw) != len(CanonicalUTCFormat) {
		return false
	}
	if raw[4] != '-' || raw[7] != '-' || raw[10] != 'T' || raw[13] != ':' || raw[16] != ':' || raw[19] != '.' || raw[29] != 'Z' {
		return false
	}
	_, err := time.Parse(CanonicalUTCFormat, raw)
	return err == nil
}

// ParseTimestampUTC 解析各类合法历史时间文本（规范 UTC、RFC3339/RFC3339Nano 含时区、
// SQLite CURRENT_TIMESTAMP 空格格式、Go time.Time.String() 文本及无时区 ISO 格式）为 UTC time.Time。
// 无法识别、为空或年份超出 [0, 9999] 时返回 (zero, false)。
func ParseTimestampUTC(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if len(s) == len(CanonicalUTCFormat) && s[10] == 'T' && s[19] == '.' && s[29] == 'Z' {
		if t, err := time.Parse(CanonicalUTCFormat, s); err == nil {
			if y := t.Year(); y >= 0 && y <= 9999 {
				return t.UTC(), true
			}
		}
	}
	// 兼容旧版通过 any 扫描 DATETIME 回绑产生的 Go time.Time.String() 文本，
	// 如 "2024-01-01 00:00:00 +0000 UTC"、"2024-01-01 08:00:00.5 +0800 CST"、"2024-01-01 08:00:00 +0800 +0800 m=+0.12"。
	if t, ok := parseGoTimeStringUTC(s); ok {
		return t, true
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05Z07:00",
		"2006-01-02 15:04:05.999999999-0700",
		"2006-01-02 15:04:05-0700",
		"2006-01-02 15:04:05.999999999 -0700",
		"2006-01-02 15:04:05 -0700",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			u := t.UTC()
			if y := u.Year(); y >= 0 && y <= 9999 {
				return u, true
			}
			return time.Time{}, false
		}
	}
	return time.Time{}, false
}

func parseGoTimeStringUTC(s string) (time.Time, bool) {
	// 先剥离可选 Go 单调时钟后缀 " m=+..." / " m=-..."。
	if idx := strings.Index(s, " m="); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	fields := strings.Fields(s)
	if len(fields) != 4 {
		return time.Time{}, false
	}
	off := fields[2]
	if len(off) != 5 || (off[0] != '+' && off[0] != '-') {
		return time.Time{}, false
	}
	for i := 1; i < 5; i++ {
		if off[i] < '0' || off[i] > '9' {
			return time.Time{}, false
		}
	}
	zone := fields[3]
	if zone == "" {
		return time.Time{}, false
	}
	for i := 0; i < len(zone); i++ {
		c := zone[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '+' || c == '-' || c == '_' || c == '/'
		if !ok {
			return time.Time{}, false
		}
	}
	// 直接使用精确数字偏移量解析，避免依赖缩写的歧义映射，同时兼容 "+08" / "+0800" / "UTC" / "CST" 等任意时区名。
	candidate := fields[0] + " " + fields[1] + " " + off
	t, err := time.Parse("2006-01-02 15:04:05.999999999 -0700", candidate)
	if err != nil {
		return time.Time{}, false
	}
	u := t.UTC()
	if y := u.Year(); y < 0 || y > 9999 {
		return time.Time{}, false
	}
	return u, true
}

// CanonicalizeTimestamp 若字符串为合法时间戳则返回统一 30 字节规范 UTC 格式；
// 已是规范格式时零分配直返，无法解析或为空时原样返回。
func CanonicalizeTimestamp(raw string) string {
	if raw == "" || IsCanonicalUTC(raw) {
		return raw
	}
	if t, ok := ParseTimestampUTC(raw); ok {
		return FormatCanonicalUTC(t)
	}
	return raw
}

// CompareTimestamp 按真实时间先后比较两个时间字符串，避免同秒内去尾零格式（如 "...03Z"）与
// 定长格式（如 "...03.500000000Z"）在 ASCII 字典序上出现 '.' < 'Z' 的反转误判。
func CompareTimestamp(a, b string) int {
	if a == b {
		return 0
	}
	if IsCanonicalUTC(a) && IsCanonicalUTC(b) {
		return strings.Compare(a, b)
	}
	ta, oka := ParseTimestampUTC(a)
	tb, okb := ParseTimestampUTC(b)
	switch {
	case oka && okb:
		return ta.Compare(tb)
	case oka:
		return 1
	case okb:
		return -1
	default:
		return strings.Compare(a, b)
	}
}

// MaxTimestamp 返回两个时间字符串中真实时刻更晚的一项，并将合法结果统一为规范 UTC 格式。
func MaxTimestamp(a, b string) string {
	if a == "" {
		return CanonicalizeTimestamp(b)
	}
	if b == "" {
		return CanonicalizeTimestamp(a)
	}
	if CompareTimestamp(b, a) > 0 {
		return CanonicalizeTimestamp(b)
	}
	return CanonicalizeTimestamp(a)
}

// ParseAnyTimestampUTC 从 SQL 扫描得到的任意值（string、[]byte、time.Time）中解析合法 UTC 时间。
func ParseAnyTimestampUTC(v any) (time.Time, bool) {
	switch x := v.(type) {
	case nil:
		return time.Time{}, false
	case time.Time:
		if x.IsZero() {
			return time.Time{}, false
		}
		u := x.UTC()
		if y := u.Year(); y < 0 || y > 9999 {
			return time.Time{}, false
		}
		return u, true
	case string:
		return ParseTimestampUTC(x)
	case []byte:
		return ParseTimestampUTC(string(x))
	default:
		return time.Time{}, false
	}
}

// NormalizeTimestampOrGrace 将原始时间文本规整为规范 UTC 格式；
// 若为空或损坏无法解析，则赋予显式宽限时间并返回 usedGrace=true。
func NormalizeTimestampOrGrace(raw string, grace time.Time) (canonical string, usedGrace bool) {
	if t, ok := ParseTimestampUTC(raw); ok {
		return FormatCanonicalUTC(t), false
	}
	return FormatCanonicalUTC(grace), true
}

// NewerValidTimestamp 在两个可选时间字符串中选择较新的合法时间并输出规范 UTC 格式；
// 若均不合法则返回 (nil, false)。
func NewerValidTimestamp(a, b sql.NullString) (any, bool) {
	ta, oka := time.Time{}, false
	if a.Valid {
		ta, oka = ParseTimestampUTC(a.String)
	}
	tb, okb := time.Time{}, false
	if b.Valid {
		tb, okb = ParseTimestampUTC(b.String)
	}
	switch {
	case oka && okb:
		if tb.After(ta) {
			return FormatCanonicalUTC(tb), true
		}
		return FormatCanonicalUTC(ta), true
	case oka:
		return FormatCanonicalUTC(ta), true
	case okb:
		return FormatCanonicalUTC(tb), true
	default:
		return nil, false
	}
}

// ParseBucketTime 将分钟/小时桶键（无时区后缀视为 UTC）或 ISO8601 字符串解析为 UTC time.Time。
func ParseBucketTime(raw string) (time.Time, error) {
	t, ok := ParseTimestampUTC(raw)
	if !ok {
		if strings.TrimSpace(raw) == "" {
			return time.Time{}, fmt.Errorf("empty timestamp")
		}
		return time.Time{}, fmt.Errorf("invalid timestamp %q", raw)
	}
	return t, nil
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
		SELECT instance_id, rule, chain, total_upload, total_download, total_connections, CAST(last_seen AS TEXT)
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

	ruleProxyMapHasLastSeen, err := txTableHasColumn(ctx, tx, "rule_proxy_map", "last_seen")
	if err != nil {
		return 0, err
	}

	remapped := 0
	for _, r := range polluted {
		newRule := LastHop(r.chain)
		var existingTS sql.NullString
		_ = tx.QueryRowContext(ctx,
			`SELECT CAST(last_seen AS TEXT) FROM rule_chain_traffic WHERE instance_id = ? AND rule = ? AND chain = ?`,
			r.instanceID, newRule, r.chain,
		).Scan(&existingTS)
		mergedTS, _ := NewerValidTimestamp(existingTS, r.lastSeen)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO rule_chain_traffic (instance_id, rule, chain, total_upload, total_download, total_connections, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, rule, chain) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = excluded.last_seen
		`, r.instanceID, newRule, r.chain, r.upload, r.download, r.connections, mergedTS); err != nil {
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

		// rule_stats
		var oldFinalProxy, oldRuleTS sql.NullString
		var oldUp, oldDown, oldConns int64
		err := tx.QueryRowContext(ctx, `
			SELECT final_proxy, total_upload, total_download, total_connections, CAST(last_seen AS TEXT)
			FROM rule_stats WHERE instance_id = ? AND rule = ?
		`, rk.instanceID, rk.oldRule).Scan(&oldFinalProxy, &oldUp, &oldDown, &oldConns, &oldRuleTS)
		if err != nil && err != sql.ErrNoRows {
			return 0, err
		}
		if err == nil {
			var existingTS sql.NullString
			_ = tx.QueryRowContext(ctx, `SELECT CAST(last_seen AS TEXT) FROM rule_stats WHERE instance_id = ? AND rule = ?`, rk.instanceID, bestRule).Scan(&existingTS)
			mergedTS, _ := NewerValidTimestamp(existingTS, oldRuleTS)
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO rule_stats (instance_id, rule, final_proxy, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, rule) DO UPDATE SET
					final_proxy = COALESCE(excluded.final_proxy, final_proxy),
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = excluded.last_seen
			`, rk.instanceID, bestRule, oldFinalProxy, oldUp, oldDown, oldConns, mergedTS); err != nil {
				return 0, err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM rule_stats WHERE instance_id = ? AND rule = ?`, rk.instanceID, rk.oldRule); err != nil {
				return 0, err
			}
		}

		// rule_domain_traffic
		type keyAggRow struct {
			key      string
			up       int64
			down     int64
			conns    int64
			lastSeen sql.NullString
		}
		domRows, err := tx.QueryContext(ctx, `
			SELECT domain, total_upload, total_download, total_connections, CAST(last_seen AS TEXT)
			FROM rule_domain_traffic WHERE instance_id = ? AND rule = ?
		`, rk.instanceID, rk.oldRule)
		if err != nil {
			return 0, err
		}
		var oldDomains []keyAggRow
		for domRows.Next() {
			var item keyAggRow
			if err := domRows.Scan(&item.key, &item.up, &item.down, &item.conns, &item.lastSeen); err != nil {
				_ = domRows.Close()
				return 0, err
			}
			oldDomains = append(oldDomains, item)
		}
		_ = domRows.Close()
		if err := domRows.Err(); err != nil {
			return 0, err
		}
		for _, item := range oldDomains {
			var existingTS sql.NullString
			_ = tx.QueryRowContext(ctx, `SELECT CAST(last_seen AS TEXT) FROM rule_domain_traffic WHERE instance_id = ? AND rule = ? AND domain = ?`,
				rk.instanceID, bestRule, item.key).Scan(&existingTS)
			mergedTS, _ := NewerValidTimestamp(existingTS, item.lastSeen)
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO rule_domain_traffic (instance_id, rule, domain, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, rule, domain) DO UPDATE SET
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = excluded.last_seen
			`, rk.instanceID, bestRule, item.key, item.up, item.down, item.conns, mergedTS); err != nil {
				return 0, err
			}
		}
		if len(oldDomains) > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM rule_domain_traffic WHERE instance_id = ? AND rule = ?`, rk.instanceID, rk.oldRule); err != nil {
				return 0, err
			}
		}

		// rule_ip_traffic
		ipRows, err := tx.QueryContext(ctx, `
			SELECT ip, total_upload, total_download, total_connections, CAST(last_seen AS TEXT)
			FROM rule_ip_traffic WHERE instance_id = ? AND rule = ?
		`, rk.instanceID, rk.oldRule)
		if err != nil {
			return 0, err
		}
		var oldIPs []keyAggRow
		for ipRows.Next() {
			var item keyAggRow
			if err := ipRows.Scan(&item.key, &item.up, &item.down, &item.conns, &item.lastSeen); err != nil {
				_ = ipRows.Close()
				return 0, err
			}
			oldIPs = append(oldIPs, item)
		}
		_ = ipRows.Close()
		if err := ipRows.Err(); err != nil {
			return 0, err
		}
		for _, item := range oldIPs {
			var existingTS sql.NullString
			_ = tx.QueryRowContext(ctx, `SELECT CAST(last_seen AS TEXT) FROM rule_ip_traffic WHERE instance_id = ? AND rule = ? AND ip = ?`,
				rk.instanceID, bestRule, item.key).Scan(&existingTS)
			mergedTS, _ := NewerValidTimestamp(existingTS, item.lastSeen)
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO rule_ip_traffic (instance_id, rule, ip, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, rule, ip) DO UPDATE SET
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = excluded.last_seen
			`, rk.instanceID, bestRule, item.key, item.up, item.down, item.conns, mergedTS); err != nil {
				return 0, err
			}
		}
		if len(oldIPs) > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM rule_ip_traffic WHERE instance_id = ? AND rule = ?`, rk.instanceID, rk.oldRule); err != nil {
				return 0, err
			}
		}

		// rule_proxy_map（冲突时合并保留较新的合法 last_seen）
		if ruleProxyMapHasLastSeen {
			type proxyMapRow struct {
				proxy    string
				lastSeen sql.NullString
			}
			pmRows, err := tx.QueryContext(ctx, `
				SELECT proxy, CAST(last_seen AS TEXT)
				FROM rule_proxy_map WHERE instance_id = ? AND rule = ?
			`, rk.instanceID, rk.oldRule)
			if err != nil {
				return 0, err
			}
			var oldProxies []proxyMapRow
			for pmRows.Next() {
				var pm proxyMapRow
				if err := pmRows.Scan(&pm.proxy, &pm.lastSeen); err != nil {
					_ = pmRows.Close()
					return 0, err
				}
				oldProxies = append(oldProxies, pm)
			}
			_ = pmRows.Close()
			if err := pmRows.Err(); err != nil {
				return 0, err
			}
			for _, pm := range oldProxies {
				var existingTS sql.NullString
				_ = tx.QueryRowContext(ctx, `SELECT CAST(last_seen AS TEXT) FROM rule_proxy_map WHERE instance_id = ? AND rule = ? AND proxy = ?`,
					rk.instanceID, bestRule, pm.proxy).Scan(&existingTS)
				mergedTS, _ := NewerValidTimestamp(existingTS, pm.lastSeen)
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO rule_proxy_map (instance_id, rule, proxy, last_seen)
					VALUES (?, ?, ?, ?)
					ON CONFLICT(instance_id, rule, proxy) DO UPDATE SET
						last_seen = excluded.last_seen
				`, rk.instanceID, bestRule, pm.proxy, mergedTS); err != nil {
					return 0, err
				}
			}
			if len(oldProxies) > 0 {
				if _, err := tx.ExecContext(ctx, `DELETE FROM rule_proxy_map WHERE instance_id = ? AND rule = ?`, rk.instanceID, rk.oldRule); err != nil {
					return 0, err
				}
			}
		} else {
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

func txTableHasColumn(ctx context.Context, tx *sql.Tx, table, column string) (bool, error) {
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}
