// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/db/db.ts
//   - apps/collector/src/database/repositories/domain.repository.ts
//   - apps/collector/src/database/repositories/ip.repository.ts
//   - apps/collector/src/database/repositories/proxy.repository.ts
//   - apps/collector/src/database/repositories/country.repository.ts
//   - apps/collector/src/database/repositories/device.repository.ts
package query

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
)

// SummaryTotals 描述单实例汇总查询的纯数据库聚合部分。
type SummaryTotals struct {
	TotalConnections int64
	TotalUpload      int64
	TotalDownload    int64
	UniqueDomains    int
	UniqueIPs        int
}

// IPStatsWithRawGeo 保留 SQLite 查询得到的原始 4 元组 GeoIP 数组与归一化后的 IPStats，
// 用于校验空 city 保留语义（对应 neko-master geoip-array.test.ts）。
type IPStatsWithRawGeo struct {
	realtime.IPStats
	GeoIPArray []string
}

type readQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Repository 提供 traffic.db 的全部只读查询方法。
type Repository struct {
	db     *storage.DB
	tx     *sql.Tx
	router *Router
	clock  func() time.Time
}

// NewRepository 创建只读查询仓储。
func NewRepository(db *storage.DB, clock func() time.Time) *Repository {
	if clock == nil {
		clock = time.Now
	}
	return &Repository{
		db:     db,
		router: NewRouter(clock),
		clock:  clock,
	}
}

// WithReadTx 返回绑定到指定只读事务的浅拷贝仓储，使同一查询中的多条 SELECT 共享同一 WAL 快照。
func (r *Repository) WithReadTx(tx *sql.Tx) *Repository {
	if tx == nil {
		return r
	}
	cp := *r
	cp.tx = tx
	return &cp
}

// Router 返回事实表路由器（用于同步保留天数配置和判断实时合并窗口）。
func (r *Repository) Router() *Router {
	return r.router
}

func (r *Repository) readDB() readQuerier {
	if r.tx != nil {
		return r.tx
	}
	return r.db.ReadDB()
}

// -----------------------------------------------------------------------------
// Summary & Global Summary
// -----------------------------------------------------------------------------

// GetSummary 查询单个实例在全部时间或指定窗口内的总连接数、上传/下载字节与去重域名/IP 数。
func (r *Repository) GetSummary(ctx context.Context, instanceID, start, end string) (SummaryTotals, error) {
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT
				COALESCE(SUM(connections), 0),
				COALESCE(SUM(upload), 0),
				COALESCE(SUM(download), 0),
				COUNT(DISTINCT CASE WHEN domain != '' THEN domain END),
				COUNT(DISTINCT CASE WHEN ip != '' THEN ip END)
			FROM %s
			WHERE instance_id = ? AND %s >= ? AND %s <= ?
		`, spec.Table, spec.TimeCol, spec.TimeCol)
		var out SummaryTotals
		err := r.readDB().QueryRowContext(ctx, q, instanceID, spec.StartKey, spec.EndKey).Scan(
			&out.TotalConnections, &out.TotalUpload, &out.TotalDownload, &out.UniqueDomains, &out.UniqueIPs,
		)
		return out, err
	}

	var out SummaryTotals
	// (instance_id, ip) 与 (instance_id, domain) 均为主键唯一，合并 ip_stats 聚合与计数减少 1 次全表扫描并避免多余 DISTINCT 排序。
	if err := r.readDB().QueryRowContext(ctx, `
		SELECT COALESCE(SUM(total_connections), 0), COALESCE(SUM(total_upload), 0), COALESCE(SUM(total_download), 0), COUNT(*)
		FROM ip_stats WHERE instance_id = ?
	`, instanceID).Scan(&out.TotalConnections, &out.TotalUpload, &out.TotalDownload, &out.UniqueIPs); err != nil {
		return out, err
	}
	if err := r.readDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM domain_stats WHERE instance_id = ?`, instanceID).Scan(&out.UniqueDomains); err != nil {
		return out, err
	}
	return out, nil
}

// GetGlobalSummary 查询跨所有实例的全局流量汇总。
func (r *Repository) GetGlobalSummary(ctx context.Context, instanceCount int) (realtime.GlobalSummary, error) {
	var out realtime.GlobalSummary
	out.InstanceCount = instanceCount
	if err := r.readDB().QueryRowContext(ctx, `
		SELECT COALESCE(SUM(total_connections), 0), COALESCE(SUM(total_upload), 0), COALESCE(SUM(total_download), 0)
		FROM ip_stats
	`).Scan(&out.TotalConnections, &out.TotalUpload, &out.TotalDownload); err != nil {
		return out, err
	}
	if err := r.readDB().QueryRowContext(ctx, `SELECT COUNT(DISTINCT domain) FROM domain_stats`).Scan(&out.UniqueDomains); err != nil {
		return out, err
	}
	if err := r.readDB().QueryRowContext(ctx, `SELECT COUNT(DISTINCT ip) FROM ip_stats`).Scan(&out.UniqueIPs); err != nil {
		return out, err
	}
	return out, nil
}

// GetRecentConnections 已废弃接口（neko-master 已停写 connection_logs），恒返回空切片保持兼容。
func (r *Repository) GetRecentConnections(_ context.Context, _ string, _ int) []any {
	return []any{}
}

// -----------------------------------------------------------------------------
// Domain Queries
// -----------------------------------------------------------------------------

// GetTopDomainsLight 返回轻量 Top 域名列表（不含 GROUP_CONCAT/链展开，用于 summary 概览）。
func (r *Repository) GetTopDomainsLight(ctx context.Context, instanceID string, limit int, start, end string) ([]realtime.DomainStats, error) {
	limit = parseLimit(limit, 10, 200)
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT domain, SUM(upload), SUM(download), SUM(connections), MAX(%s)
			FROM %s
			WHERE instance_id = ? AND %s >= ? AND %s <= ? AND domain != ''
			GROUP BY domain
			ORDER BY (SUM(upload) + SUM(download)) DESC
			LIMIT ?
		`, spec.TimeCol, spec.Table, spec.TimeCol, spec.TimeCol)
		rows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey, limit)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanLightDomains(rows)
	}

	rows, err := r.readDB().QueryContext(ctx, `
		SELECT domain, total_upload, total_download, total_connections, last_seen
		FROM domain_stats
		WHERE instance_id = ? AND domain != ''
		ORDER BY (total_upload + total_download) DESC
		LIMIT ?
	`, instanceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanLightDomains(rows)
}

func scanLightDomains(rows *sql.Rows) ([]realtime.DomainStats, error) {
	out := make([]realtime.DomainStats, 0)
	for rows.Next() {
		var d realtime.DomainStats
		if err := rows.Scan(&d.Domain, &d.TotalUpload, &d.TotalDownload, &d.TotalConnections, &d.LastSeen); err != nil {
			return nil, err
		}
		d.IPs = []string{}
		d.Rules = []string{}
		d.Chains = []string{}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetDomainStatsPaginated 分页、排序、搜索查询域名流量统计。
func (r *Repository) GetDomainStatsPaginated(ctx context.Context, instanceID string, opts realtime.PageOptions, start, end string) (realtime.PaginatedDomainStats, error) {
	offset := opts.Offset
	if offset < 0 {
		offset = 0
	}
	limit := parseLimit(opts.Limit, 50, 200)
	sortOrder := "DESC"
	if strings.EqualFold(opts.SortOrder, "asc") {
		sortOrder = "ASC"
	}
	search := strings.TrimSpace(opts.Search)
	if opts.OwnServiceOnly && len(opts.OwnDomains) == 0 {
		return realtime.PaginatedDomainStats{Data: []realtime.DomainStats{}, Total: 0}, nil
	}
	var ownClause string
	var ownArgs []any
	if opts.OwnServiceOnly {
		placeholders := make([]string, 0, len(opts.OwnDomains))
		ownList := make([]string, 0, len(opts.OwnDomains))
		for d := range opts.OwnDomains {
			norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			if norm != "" {
				ownList = append(ownList, norm)
			}
		}
		if len(ownList) == 0 {
			return realtime.PaginatedDomainStats{Data: []realtime.DomainStats{}, Total: 0}, nil
		}
		sort.Strings(ownList)
		for _, d := range ownList {
			placeholders = append(placeholders, "?")
			ownArgs = append(ownArgs, d)
		}
		ownClause = "AND LOWER(RTRIM(domain, '.')) IN (" + strings.Join(placeholders, ",") + ")"
	}

	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		sortCol := "totalDownload"
		switch opts.SortBy {
		case "domain":
			sortCol = "domain"
		case "totalUpload":
			sortCol = "totalUpload"
		case "totalTraffic":
			sortCol = "(totalUpload + totalDownload)"
		case "totalConnections":
			sortCol = "totalConnections"
		case "lastSeen":
			sortCol = "lastSeen"
		}

		whereSearch := ""
		args := []any{instanceID, spec.StartKey, spec.EndKey}
		if search != "" {
			whereSearch = "AND domain LIKE ?"
			args = append(args, "%"+search+"%")
		}
		if ownClause != "" {
			whereSearch += " " + ownClause
			args = append(args, ownArgs...)
		}

		countQ := fmt.Sprintf(`
			SELECT COUNT(*) FROM (
				SELECT domain FROM %s
				WHERE instance_id = ? AND %s >= ? AND %s <= ? AND domain != '' %s
				GROUP BY domain
			)
		`, spec.Table, spec.TimeCol, spec.TimeCol, whereSearch)
		var total int
		if err := r.readDB().QueryRowContext(ctx, countQ, args...).Scan(&total); err != nil {
			return realtime.PaginatedDomainStats{Data: []realtime.DomainStats{}}, err
		}

		dataQ := fmt.Sprintf(`
			SELECT domain, SUM(upload) AS totalUpload, SUM(download) AS totalDownload,
			       SUM(connections) AS totalConnections, MAX(%s) AS lastSeen,
			       GROUP_CONCAT(DISTINCT ip) AS ips,
			       GROUP_CONCAT(DISTINCT rule) AS rules,
			       GROUP_CONCAT(DISTINCT chain) AS chains
			FROM %s
			WHERE instance_id = ? AND %s >= ? AND %s <= ? AND domain != '' %s
			GROUP BY domain
			ORDER BY %s %s
			LIMIT ? OFFSET ?
		`, spec.TimeCol, spec.Table, spec.TimeCol, spec.TimeCol, whereSearch, sortCol, sortOrder)
		dataArgs := append(append([]any{}, args...), limit, offset)
		rows, err := r.readDB().QueryContext(ctx, dataQ, dataArgs...)
		if err != nil {
			return realtime.PaginatedDomainStats{Data: []realtime.DomainStats{}}, err
		}
		defer rows.Close()
		data, err := r.scanFullDomains(ctx, instanceID, rows)
		return realtime.PaginatedDomainStats{Data: data, Total: total}, err
	}

	sortCol := "total_download"
	switch opts.SortBy {
	case "domain":
		sortCol = "domain"
	case "totalUpload":
		sortCol = "total_upload"
	case "totalTraffic":
		sortCol = "(total_upload + total_download)"
	case "totalConnections":
		sortCol = "total_connections"
	case "lastSeen":
		sortCol = "last_seen"
	}

	whereClause := "WHERE instance_id = ? AND domain != ''"
	args := []any{instanceID}
	if search != "" {
		whereClause += " AND domain LIKE ?"
		args = append(args, "%"+search+"%")
	}
	if ownClause != "" {
		whereClause += " " + ownClause
		args = append(args, ownArgs...)
	}

	var total int
	if err := r.readDB().QueryRowContext(ctx, "SELECT COUNT(*) FROM domain_stats "+whereClause, args...).Scan(&total); err != nil {
		return realtime.PaginatedDomainStats{Data: []realtime.DomainStats{}}, err
	}

	dataQ := fmt.Sprintf(`
		SELECT domain, total_upload, total_download, total_connections, last_seen, ips, rules, chains
		FROM domain_stats %s
		ORDER BY %s %s
		LIMIT ? OFFSET ?
	`, whereClause, sortCol, sortOrder)
	dataArgs := append(append([]any{}, args...), limit, offset)
	rows, err := r.readDB().QueryContext(ctx, dataQ, dataArgs...)
	if err != nil {
		return realtime.PaginatedDomainStats{Data: []realtime.DomainStats{}}, err
	}
	defer rows.Close()
	data, err := r.scanFullDomains(ctx, instanceID, rows)
	return realtime.PaginatedDomainStats{Data: data, Total: total}, err
}

func (r *Repository) scanFullDomains(ctx context.Context, instanceID string, rows *sql.Rows) ([]realtime.DomainStats, error) {
	out := make([]realtime.DomainStats, 0)
	for rows.Next() {
		var d realtime.DomainStats
		var ips, rules, chains sql.NullString
		if err := rows.Scan(&d.Domain, &d.TotalUpload, &d.TotalDownload, &d.TotalConnections, &d.LastSeen, &ips, &rules, &chains); err != nil {
			return nil, err
		}
		d.IPs = splitCSV(ips)
		d.Rules = splitCSV(rules)
		d.Chains = splitCSV(chains)
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// 先关闭外层游标释放连接池；仅当存在短链时一次性批量加载 rule_chain_traffic，消除 N+1 查询。
	_ = rows.Close()
	needExpand := false
	for i := range out {
		if hasAnyShortChain(out[i].Chains) {
			needExpand = true
			break
		}
	}
	if needExpand {
		if exp := loadRuleChainExpander(ctx, r.readDB(), instanceID); exp != nil {
			for i := range out {
				out[i].Chains = exp.expand(out[i].Chains, out[i].Rules)
			}
		}
	}
	return out, nil
}

// GetDomainProxyStats 查询指定域名按代理链拆解的流量统计。
func (r *Repository) GetDomainProxyStats(ctx context.Context, instanceID, domain, start, end, sourceIP, sourceChain string) ([]realtime.ProxyTrafficStats, error) {
	_, _, st, et, hasRange := ParseMinuteRange(start, end)
	if hasRange || sourceIP != "" || sourceChain != "" {
		factTable, timeCol := "minute_dim_stats", "minute"
		conds := []string{"instance_id = ?", "domain = ?"}
		args := []any{instanceID, domain}
		if hasRange {
			spec := r.router.ResolveFactTable(st, et)
			factTable, timeCol = spec.Table, spec.TimeCol
			conds = append(conds, timeCol+" >= ?", timeCol+" <= ?")
			args = append(args, spec.StartKey, spec.EndKey)
		}
		if sourceIP != "" {
			conds = append(conds, "source_ip = ?")
			args = append(args, sourceIP)
		}
		if sourceChain != "" {
			conds = append(conds, "(chain = ? OR chain LIKE ?)")
			args = append(args, sourceChain, sourceChain+normalize.ChainSeparator+"%")
		}
		q := fmt.Sprintf(`
			SELECT chain, SUM(upload), SUM(download), SUM(connections)
			FROM %s WHERE %s
			GROUP BY chain ORDER BY (SUM(upload) + SUM(download)) DESC
		`, factTable, strings.Join(conds, " AND "))
		rows, err := r.readDB().QueryContext(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanProxyTrafficStats(rows)
	}

	rows, err := r.readDB().QueryContext(ctx, `
		SELECT chain, total_upload, total_download, total_connections
		FROM domain_proxy_stats
		WHERE instance_id = ? AND domain = ?
		ORDER BY (total_upload + total_download) DESC
	`, instanceID, domain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProxyTrafficStats(rows)
}

func scanProxyTrafficStats(rows *sql.Rows) ([]realtime.ProxyTrafficStats, error) {
	out := make([]realtime.ProxyTrafficStats, 0)
	for rows.Next() {
		var p realtime.ProxyTrafficStats
		if err := rows.Scan(&p.Chain, &p.TotalUpload, &p.TotalDownload, &p.TotalConnections); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetDomainIPDetails 查询指定域名关联的目标 IP 明细。
func (r *Repository) GetDomainIPDetails(ctx context.Context, instanceID, domain, start, end string, limit int, sourceIP, sourceChain string) ([]realtime.IPStats, error) {
	limit = parseLimit(limit, 100, 2000)
	_, _, st, et, hasRange := ParseMinuteRange(start, end)
	if hasRange || sourceIP != "" || sourceChain != "" {
		factTable, timeCol := "minute_dim_stats", "minute"
		conds := []string{"m.instance_id = ?", "m.domain = ?", "m.ip != ''"}
		args := []any{instanceID, domain}
		if hasRange {
			spec := r.router.ResolveFactTable(st, et)
			factTable, timeCol = spec.Table, spec.TimeCol
			conds = append(conds, "m."+timeCol+" >= ?", "m."+timeCol+" <= ?")
			args = append(args, spec.StartKey, spec.EndKey)
		}
		if sourceIP != "" {
			conds = append(conds, "m.source_ip = ?")
			args = append(args, sourceIP)
		}
		if sourceChain != "" {
			conds = append(conds, "(m.chain = ? OR m.chain LIKE ?)")
			args = append(args, sourceChain, sourceChain+normalize.ChainSeparator+"%")
		}
		q := fmt.Sprintf(`
			SELECT m.ip,
			       GROUP_CONCAT(DISTINCT CASE WHEN m.domain != '' THEN m.domain END),
			       SUM(m.upload), SUM(m.download), SUM(m.connections), MAX(m.%s),
			       COALESCE(i.asn, g.asn),
			       %s,
			       GROUP_CONCAT(DISTINCT m.chain),
			       GROUP_CONCAT(DISTINCT m.rule)
			FROM %s m
			LEFT JOIN ip_stats i ON m.instance_id = i.instance_id AND m.ip = i.ip
			LEFT JOIN geoip_cache g ON m.ip = g.ip
			WHERE %s
			GROUP BY m.ip
			ORDER BY (SUM(m.upload) + SUM(m.download)) DESC
			LIMIT ?
		`, timeCol, geoIPSelectExpr, factTable, strings.Join(conds, " AND "))
		rows, err := r.readDB().QueryContext(ctx, q, append(args, limit)...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		withRaw, err := r.scanFullIPsWithRules(ctx, instanceID, rows)
		return stripRawGeo(withRaw), err
	}

	var ipsRaw sql.NullString
	err := r.readDB().QueryRowContext(ctx, `SELECT ips FROM domain_stats WHERE instance_id = ? AND domain = ?`, instanceID, domain).Scan(&ipsRaw)
	if err == sql.ErrNoRows {
		return []realtime.IPStats{}, nil
	}
	if err != nil {
		return nil, err
	}
	ips := splitCSV(ipsRaw)
	if len(ips) == 0 {
		return []realtime.IPStats{}, nil
	}
	if len(ips) > limit {
		ips = ips[:limit]
	}
	return r.getIPStatsByIPs(ctx, instanceID, ips)
}

func (r *Repository) getIPStatsByIPs(ctx context.Context, instanceID string, ips []string) ([]realtime.IPStats, error) {
	if len(ips) == 0 {
		return []realtime.IPStats{}, nil
	}
	ph := make([]string, len(ips))
	args := make([]any, 0, len(ips)+1)
	args = append(args, instanceID)
	for i, ip := range ips {
		ph[i] = "?"
		args = append(args, ip)
	}
	q := fmt.Sprintf(`
		SELECT i.ip, i.domains, i.total_upload, i.total_download, i.total_connections, i.last_seen,
		       COALESCE(i.asn, g.asn),
		       %s,
		       i.chains
		FROM ip_stats i
		LEFT JOIN geoip_cache g ON i.ip = g.ip
		WHERE i.instance_id = ? AND i.ip IN (%s)
		ORDER BY (i.total_upload + i.total_download) DESC
	`, geoIPSelectExpr, strings.Join(ph, ","))
	rows, err := r.readDB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	withRaw, err := scanAllTimeIPs(rows)
	return stripRawGeo(withRaw), err
}

// -----------------------------------------------------------------------------
// IP Queries
// -----------------------------------------------------------------------------

// GetTopIPsLight 返回轻量 Top IP 列表（用于 summary 概览）。
func (r *Repository) GetTopIPsLight(ctx context.Context, instanceID string, limit int, start, end string) ([]realtime.IPStats, error) {
	limit = parseLimit(limit, 10, 200)
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT ip, SUM(upload), SUM(download), SUM(connections), MAX(%s)
			FROM %s
			WHERE instance_id = ? AND %s >= ? AND %s <= ? AND ip != ''
			GROUP BY ip
			ORDER BY (SUM(upload) + SUM(download)) DESC
			LIMIT ?
		`, spec.TimeCol, spec.Table, spec.TimeCol, spec.TimeCol)
		rows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey, limit)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out, err := scanLightIPs(rows)
		if err != nil {
			return nil, err
		}
		return r.PopulateGeoIPs(ctx, out), nil
	}

	rows, err := r.readDB().QueryContext(ctx, `
		SELECT ip, total_upload, total_download, total_connections, last_seen
		FROM ip_stats
		WHERE instance_id = ? AND ip != ''
		ORDER BY (total_upload + total_download) DESC
		LIMIT ?
	`, instanceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out, err := scanLightIPs(rows)
	if err != nil {
		return nil, err
	}
	return r.PopulateGeoIPs(ctx, out), nil
}

func scanLightIPs(rows *sql.Rows) ([]realtime.IPStats, error) {
	out := make([]realtime.IPStats, 0)
	for rows.Next() {
		var item realtime.IPStats
		if err := rows.Scan(&item.IP, &item.TotalUpload, &item.TotalDownload, &item.TotalConnections, &item.LastSeen); err != nil {
			return nil, err
		}
		item.Domains = []string{}
		item.Chains = []string{}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetIPStatsPaginated 分页、排序、搜索查询目标 IP 流量统计。
func (r *Repository) GetIPStatsPaginated(ctx context.Context, instanceID string, opts realtime.PageOptions, start, end string) (realtime.PaginatedIPStats, error) {
	offset := opts.Offset
	if offset < 0 {
		offset = 0
	}
	limit := parseLimit(opts.Limit, 50, 200)
	sortOrder := "DESC"
	if strings.EqualFold(opts.SortOrder, "asc") {
		sortOrder = "ASC"
	}
	search := strings.TrimSpace(opts.Search)

	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		sortCol := "totalDownload"
		switch opts.SortBy {
		case "ip":
			sortCol = "m.ip"
		case "totalUpload":
			sortCol = "totalUpload"
		case "totalTraffic":
			sortCol = "(totalUpload + totalDownload)"
		case "totalConnections":
			sortCol = "totalConnections"
		case "lastSeen":
			sortCol = "lastSeen"
		}

		whereSearch := ""
		args := []any{instanceID, spec.StartKey, spec.EndKey}
		if search != "" {
			whereSearch = "AND (m.ip LIKE ? OR m.domain LIKE ?)"
			args = append(args, "%"+search+"%", "%"+search+"%")
		}

		countQ := fmt.Sprintf(`
			SELECT COUNT(*) FROM (
				SELECT m.ip FROM %s m
				WHERE m.instance_id = ? AND m.%s >= ? AND m.%s <= ? AND m.ip != '' %s
				GROUP BY m.ip
			)
		`, spec.Table, spec.TimeCol, spec.TimeCol, whereSearch)
		var total int
		if err := r.readDB().QueryRowContext(ctx, countQ, args...).Scan(&total); err != nil {
			return realtime.PaginatedIPStats{Data: []realtime.IPStats{}}, err
		}

		dataQ := fmt.Sprintf(`
			SELECT m.ip,
			       GROUP_CONCAT(DISTINCT CASE WHEN m.domain != '' THEN m.domain END),
			       SUM(m.upload) AS totalUpload, SUM(m.download) AS totalDownload,
			       SUM(m.connections) AS totalConnections, MAX(m.%s) AS lastSeen,
			       COALESCE(i.asn, g.asn),
			       %s,
			       GROUP_CONCAT(DISTINCT m.chain),
			       GROUP_CONCAT(DISTINCT m.rule)
			FROM %s m
			LEFT JOIN ip_stats i ON m.instance_id = i.instance_id AND m.ip = i.ip
			LEFT JOIN geoip_cache g ON m.ip = g.ip
			WHERE m.instance_id = ? AND m.%s >= ? AND m.%s <= ? AND m.ip != '' %s
			GROUP BY m.ip
			ORDER BY %s %s
			LIMIT ? OFFSET ?
		`, spec.TimeCol, geoIPSelectExpr, spec.Table, spec.TimeCol, spec.TimeCol, whereSearch, sortCol, sortOrder)
		dataArgs := append(append([]any{}, args...), limit, offset)
		rows, err := r.readDB().QueryContext(ctx, dataQ, dataArgs...)
		if err != nil {
			return realtime.PaginatedIPStats{Data: []realtime.IPStats{}}, err
		}
		defer rows.Close()
		withRaw, err := r.scanFullIPsWithRules(ctx, instanceID, rows)
		return realtime.PaginatedIPStats{Data: stripRawGeo(withRaw), Total: total}, err
	}

	sortCol := "i.total_download"
	switch opts.SortBy {
	case "ip":
		sortCol = "i.ip"
	case "totalUpload":
		sortCol = "i.total_upload"
	case "totalTraffic":
		sortCol = "(i.total_upload + i.total_download)"
	case "totalConnections":
		sortCol = "i.total_connections"
	case "lastSeen":
		sortCol = "i.last_seen"
	}

	whereClause := "WHERE i.instance_id = ? AND i.ip != ''"
	args := []any{instanceID}
	if search != "" {
		whereClause += " AND (i.ip LIKE ? OR i.domains LIKE ?)"
		args = append(args, "%"+search+"%", "%"+search+"%")
	}

	var total int
	if err := r.readDB().QueryRowContext(ctx, "SELECT COUNT(*) FROM ip_stats i "+whereClause, args...).Scan(&total); err != nil {
		return realtime.PaginatedIPStats{Data: []realtime.IPStats{}}, err
	}

	dataQ := fmt.Sprintf(`
		SELECT i.ip, i.domains, i.total_upload, i.total_download, i.total_connections, i.last_seen,
		       COALESCE(i.asn, g.asn),
		       %s,
		       i.chains,
		       i.rules
		FROM ip_stats i
		LEFT JOIN geoip_cache g ON i.ip = g.ip
		%s
		ORDER BY %s %s
		LIMIT ? OFFSET ?
	`, geoIPSelectExpr, whereClause, sortCol, sortOrder)
	dataArgs := append(append([]any{}, args...), limit, offset)
	rows, err := r.readDB().QueryContext(ctx, dataQ, dataArgs...)
	if err != nil {
		return realtime.PaginatedIPStats{Data: []realtime.IPStats{}}, err
	}
	defer rows.Close()
	withRaw, err := r.scanFullIPsWithRules(ctx, instanceID, rows)
	return realtime.PaginatedIPStats{Data: stripRawGeo(withRaw), Total: total}, err
}

// GetIPProxyStats 查询指定 IP 按代理链拆解的流量统计。
func (r *Repository) GetIPProxyStats(ctx context.Context, instanceID, ip, start, end, sourceIP, sourceChain string) ([]realtime.ProxyTrafficStats, error) {
	_, _, st, et, hasRange := ParseMinuteRange(start, end)
	if hasRange || sourceIP != "" || sourceChain != "" {
		factTable, timeCol := "minute_dim_stats", "minute"
		conds := []string{"instance_id = ?", "ip = ?"}
		args := []any{instanceID, ip}
		if hasRange {
			spec := r.router.ResolveFactTable(st, et)
			factTable, timeCol = spec.Table, spec.TimeCol
			conds = append(conds, timeCol+" >= ?", timeCol+" <= ?")
			args = append(args, spec.StartKey, spec.EndKey)
		}
		if sourceIP != "" {
			conds = append(conds, "source_ip = ?")
			args = append(args, sourceIP)
		}
		if sourceChain != "" {
			conds = append(conds, "(chain = ? OR chain LIKE ?)")
			args = append(args, sourceChain, sourceChain+normalize.ChainSeparator+"%")
		}
		q := fmt.Sprintf(`
			SELECT chain, SUM(upload), SUM(download), SUM(connections)
			FROM %s WHERE %s
			GROUP BY chain ORDER BY (SUM(upload) + SUM(download)) DESC
		`, factTable, strings.Join(conds, " AND "))
		rows, err := r.readDB().QueryContext(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanProxyTrafficStats(rows)
	}

	rows, err := r.readDB().QueryContext(ctx, `
		SELECT chain, total_upload, total_download, total_connections
		FROM ip_proxy_stats
		WHERE instance_id = ? AND ip = ?
		ORDER BY (total_upload + total_download) DESC
	`, instanceID, ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProxyTrafficStats(rows)
}

// GetIPDomainDetails 查询指定目标 IP 关联的域名明细。
func (r *Repository) GetIPDomainDetails(ctx context.Context, instanceID, ip, start, end string, limit int, sourceIP, sourceChain string) ([]realtime.DomainStats, error) {
	limit = parseLimit(limit, 100, 2000)
	_, _, st, et, hasRange := ParseMinuteRange(start, end)
	if hasRange || sourceIP != "" || sourceChain != "" {
		factTable, timeCol := "minute_dim_stats", "minute"
		conds := []string{"instance_id = ?", "ip = ?", "domain != ''"}
		args := []any{instanceID, ip}
		if hasRange {
			spec := r.router.ResolveFactTable(st, et)
			factTable, timeCol = spec.Table, spec.TimeCol
			conds = append(conds, timeCol+" >= ?", timeCol+" <= ?")
			args = append(args, spec.StartKey, spec.EndKey)
		}
		if sourceIP != "" {
			conds = append(conds, "source_ip = ?")
			args = append(args, sourceIP)
		}
		if sourceChain != "" {
			conds = append(conds, "(chain = ? OR chain LIKE ?)")
			args = append(args, sourceChain, sourceChain+normalize.ChainSeparator+"%")
		}
		q := fmt.Sprintf(`
			SELECT domain, SUM(upload), SUM(download), SUM(connections), MAX(%s),
			       GROUP_CONCAT(DISTINCT ip),
			       GROUP_CONCAT(DISTINCT rule),
			       GROUP_CONCAT(DISTINCT chain)
			FROM %s WHERE %s
			GROUP BY domain ORDER BY (SUM(upload) + SUM(download)) DESC LIMIT ?
		`, timeCol, factTable, strings.Join(conds, " AND "))
		rows, err := r.readDB().QueryContext(ctx, q, append(args, limit)...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return r.scanFullDomains(ctx, instanceID, rows)
	}

	var domainsRaw sql.NullString
	err := r.readDB().QueryRowContext(ctx, `SELECT domains FROM ip_stats WHERE instance_id = ? AND ip = ?`, instanceID, ip).Scan(&domainsRaw)
	if err == sql.ErrNoRows {
		return []realtime.DomainStats{}, nil
	}
	if err != nil {
		return nil, err
	}
	domains := splitCSV(domainsRaw)
	if len(domains) == 0 {
		return []realtime.DomainStats{}, nil
	}
	if len(domains) > limit {
		domains = domains[:limit]
	}
	ph := make([]string, len(domains))
	args := make([]any, 0, len(domains)+1)
	args = append(args, instanceID)
	for i, d := range domains {
		ph[i] = "?"
		args = append(args, d)
	}
	q := fmt.Sprintf(`
		SELECT domain, total_upload, total_download, total_connections, last_seen, ips, rules, chains
		FROM domain_stats
		WHERE instance_id = ? AND domain IN (%s)
		ORDER BY (total_upload + total_download) DESC
	`, strings.Join(ph, ","))
	rows, err := r.readDB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return r.scanFullDomains(ctx, instanceID, rows)
}

// PopulateGeoIPs 从 geoip_cache 批量回填 IPStats 的 GeoIP 与 ASN 字段（用于实时合并后的 IP 列表）。
func (r *Repository) PopulateGeoIPs(ctx context.Context, items []realtime.IPStats) []realtime.IPStats {
	if len(items) == 0 {
		return items
	}
	ipSet := make(map[string]struct{}, len(items))
	ips := make([]string, 0, len(items))
	for _, it := range items {
		if it.IP == "" {
			continue
		}
		if _, ok := ipSet[it.IP]; !ok {
			ipSet[it.IP] = struct{}{}
			ips = append(ips, it.IP)
		}
	}
	if len(ips) == 0 {
		return items
	}

	geoMap := make(map[string]*geoip.GeoIPInfo, len(ips))
	asnMap := make(map[string]string, len(ips))

	const chunkSize = 500
	for start := 0; start < len(ips); start += chunkSize {
		end := start + chunkSize
		if end > len(ips) {
			end = len(ips)
		}
		chunk := ips[start:end]
		ph := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for i, ip := range chunk {
			ph[i] = "?"
			args[i] = ip
		}
		q := fmt.Sprintf(`SELECT ip, country, country_name, city, asn, as_name FROM geoip_cache WHERE ip IN (%s)`, strings.Join(ph, ","))
		rows, err := r.readDB().QueryContext(ctx, q, args...)
		if err != nil {
			continue
		}
		for rows.Next() {
			var ip string
			var country, countryName, city, asn, asName sql.NullString
			if err := rows.Scan(&ip, &country, &countryName, &city, &asn, &asName); err != nil {
				continue
			}
			c := country.String
			cn := countryName.String
			if cn == "" {
				cn = c
			}
			if c != "" || cn != "" || city.String != "" || asName.String != "" {
				geoMap[ip] = &geoip.GeoIPInfo{
					CountryCode:    c,
					CountryName:    cn,
					City:           city.String,
					ASOrganization: asName.String,
				}
			}
			if asn.String != "" {
				asnMap[ip] = asn.String
			}
		}
		rows.Close()
	}

	out := make([]realtime.IPStats, len(items))
	for i, it := range items {
		if g := geoMap[it.IP]; g != nil {
			it.GeoIP = g
		}
		if a := asnMap[it.IP]; a != "" && it.ASN == "" {
			it.ASN = a
		}
		out[i] = it
	}
	return out
}

// -----------------------------------------------------------------------------
// Proxy Queries
// -----------------------------------------------------------------------------

// GetProxyStats 查询按首跳聚合的代理节点/策略组流量统计。
func (r *Repository) GetProxyStats(ctx context.Context, instanceID, start, end string) ([]realtime.ProxyStats, error) {
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT chain, SUM(upload), SUM(download), SUM(connections), MAX(%s)
			FROM %s
			WHERE instance_id = ? AND %s >= ? AND %s <= ?
			GROUP BY chain
			ORDER BY (SUM(upload) + SUM(download)) DESC
		`, spec.TimeCol, spec.Table, spec.TimeCol, spec.TimeCol)
		rows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		raw, err := scanProxyStats(rows)
		if err != nil {
			return nil, err
		}
		return aggregateProxyStatsByFirstHop(raw), nil
	}

	rows, err := r.readDB().QueryContext(ctx, `
		SELECT chain, total_upload, total_download, total_connections, last_seen
		FROM proxy_stats
		WHERE instance_id = ?
		ORDER BY (total_upload + total_download) DESC
	`, instanceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	raw, err := scanProxyStats(rows)
	if err != nil {
		return nil, err
	}
	return aggregateProxyStatsByFirstHop(raw), nil
}

func scanProxyStats(rows *sql.Rows) ([]realtime.ProxyStats, error) {
	out := make([]realtime.ProxyStats, 0)
	for rows.Next() {
		var p realtime.ProxyStats
		if err := rows.Scan(&p.Chain, &p.TotalUpload, &p.TotalDownload, &p.TotalConnections, &p.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetProxyDomains 查询走指定代理链的域名流量列表。
func (r *Repository) GetProxyDomains(ctx context.Context, instanceID, chain string, limit int, start, end string) ([]realtime.DomainStats, error) {
	limit = parseLimit(limit, 50, 20000)
	prefix := chain + normalize.ChainSeparator + "%"
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT domain, SUM(upload), SUM(download), SUM(connections), MAX(%s), GROUP_CONCAT(DISTINCT ip)
			FROM %s
			WHERE instance_id = ? AND %s >= ? AND %s <= ? AND (chain = ? OR chain LIKE ?) AND domain != ''
			GROUP BY domain ORDER BY (SUM(upload) + SUM(download)) DESC LIMIT ?
		`, spec.TimeCol, spec.Table, spec.TimeCol, spec.TimeCol)
		rows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey, chain, prefix, limit)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanSimpleDomains(rows, nil, []string{chain})
	}

	rows, err := r.readDB().QueryContext(ctx, `
		SELECT dps.domain, dps.total_upload, dps.total_download, dps.total_connections, dps.last_seen, ds.ips
		FROM domain_proxy_stats dps
		LEFT JOIN domain_stats ds ON dps.instance_id = ds.instance_id AND dps.domain = ds.domain
		WHERE dps.instance_id = ? AND (dps.chain = ? OR dps.chain LIKE ?)
		ORDER BY (dps.total_upload + dps.total_download) DESC LIMIT ?
	`, instanceID, chain, prefix, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSimpleDomains(rows, nil, []string{chain})
}

// GetProxyIPsWithRawGeo 查询走指定代理链的目标 IP 列表，同时保留原始 4 元组 GeoIP 数组。
func (r *Repository) GetProxyIPsWithRawGeo(ctx context.Context, instanceID, chain string, limit int, start, end string) ([]IPStatsWithRawGeo, error) {
	limit = parseLimit(limit, 50, 20000)
	prefix := chain + normalize.ChainSeparator + "%"
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT m.ip,
			       GROUP_CONCAT(DISTINCT CASE WHEN m.domain != '' THEN m.domain END),
			       SUM(m.upload), SUM(m.download), SUM(m.connections), MAX(m.%s),
			       COALESCE(i.asn, g.asn),
			       %s
			FROM %s m
			LEFT JOIN ip_stats i ON m.instance_id = i.instance_id AND m.ip = i.ip
			LEFT JOIN geoip_cache g ON m.ip = g.ip
			WHERE m.instance_id = ? AND m.%s >= ? AND m.%s <= ? AND (m.chain = ? OR m.chain LIKE ?) AND m.ip != ''
			GROUP BY m.ip ORDER BY (SUM(m.upload) + SUM(m.download)) DESC LIMIT ?
		`, spec.TimeCol, geoIPSelectExpr, spec.Table, spec.TimeCol, spec.TimeCol)
		rows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey, chain, prefix, limit)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanIPsWithStaticChain(rows, []string{chain})
	}

	q := fmt.Sprintf(`
		SELECT ips.ip, ips.domains, ips.total_upload, ips.total_download, ips.total_connections, ips.last_seen,
		       COALESCE(i.asn, g.asn),
		       %s
		FROM ip_proxy_stats ips
		LEFT JOIN ip_stats i ON ips.instance_id = i.instance_id AND ips.ip = i.ip
		LEFT JOIN geoip_cache g ON ips.ip = g.ip
		WHERE ips.instance_id = ? AND (ips.chain = ? OR ips.chain LIKE ?) AND ips.ip != ''
		ORDER BY (ips.total_upload + ips.total_download) DESC LIMIT ?
	`, geoIPSelectExpr)
	rows, err := r.readDB().QueryContext(ctx, q, instanceID, chain, prefix, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIPsWithStaticChain(rows, []string{chain})
}

// GetProxyIPs 查询走指定代理链的目标 IP 列表。
func (r *Repository) GetProxyIPs(ctx context.Context, instanceID, chain string, limit int, start, end string) ([]realtime.IPStats, error) {
	rows, err := r.GetProxyIPsWithRawGeo(ctx, instanceID, chain, limit, start, end)
	return stripRawGeo(rows), err
}

// -----------------------------------------------------------------------------
// Country Queries
// -----------------------------------------------------------------------------

// GetCountryStats 查询国家/地区流量统计（含与 neko-master 一致的两级回退逻辑）。
func (r *Repository) GetCountryStats(ctx context.Context, instanceID string, limit int, start, end string) ([]realtime.CountryStats, error) {
	limit = parseLimit(limit, 50, 2000)
	startMin, endMin, st, et, ok := ParseMinuteRange(start, end)
	if ok {
		spec := r.router.ResolveCountryFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT country, MAX(country_name), MAX(continent), SUM(upload), SUM(download), SUM(connections)
			FROM %s
			WHERE instance_id = ? AND %s >= ? AND %s <= ?
			GROUP BY country
			ORDER BY (SUM(upload) + SUM(download)) DESC
			LIMIT ?
		`, spec.Table, spec.TimeCol, spec.TimeCol)
		rows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey, limit)
		if err != nil {
			return nil, err
		}
		out, err := scanCountryStats(rows)
		rows.Close()
		if err != nil || len(out) > 0 {
			return out, err
		}

		// Fallback 1: 从维度事实表关联 geoip_cache 推导
		dimSpec := r.router.ResolveFactTable(st, et)
		fb1Q := fmt.Sprintf(`
			SELECT COALESCE(g.country, 'UNKNOWN'),
			       COALESCE(MAX(g.country_name), 'Unknown'),
			       COALESCE(MAX(g.continent), 'Unknown'),
			       SUM(m.upload), SUM(m.download), SUM(m.connections)
			FROM %s m
			LEFT JOIN geoip_cache g ON m.ip = g.ip
			WHERE m.instance_id = ? AND m.%s >= ? AND m.%s <= ? AND m.ip != ''
			GROUP BY COALESCE(g.country, 'UNKNOWN')
			ORDER BY (SUM(m.upload) + SUM(m.download)) DESC
			LIMIT ?
		`, dimSpec.Table, dimSpec.TimeCol, dimSpec.TimeCol)
		fb1Rows, err := r.readDB().QueryContext(ctx, fb1Q, instanceID, dimSpec.StartKey, dimSpec.EndKey, limit)
		if err != nil {
			return nil, err
		}
		out, err = scanCountryStats(fb1Rows)
		fb1Rows.Close()
		if err != nil || len(out) > 0 {
			return out, err
		}

		// Fallback 2: 从 minute_stats 汇总为 UNKNOWN
		var up, down, conns int64
		if err := r.readDB().QueryRowContext(ctx, `
			SELECT COALESCE(SUM(upload), 0), COALESCE(SUM(download), 0), COALESCE(SUM(connections), 0)
			FROM minute_stats WHERE instance_id = ? AND minute >= ? AND minute <= ?
		`, instanceID, startMin, endMin).Scan(&up, &down, &conns); err != nil {
			return nil, err
		}
		if up > 0 || down > 0 || conns > 0 {
			return []realtime.CountryStats{{
				Country:          "UNKNOWN",
				CountryName:      "Unknown",
				Continent:        "Unknown",
				TotalUpload:      up,
				TotalDownload:    down,
				TotalConnections: conns,
			}}, nil
		}
		return []realtime.CountryStats{}, nil
	}

	rows, err := r.readDB().QueryContext(ctx, `
		SELECT country, country_name, continent, total_upload, total_download, total_connections
		FROM country_stats
		WHERE instance_id = ?
		ORDER BY (total_upload + total_download) DESC
		LIMIT ?
	`, instanceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCountryStats(rows)
}

func scanCountryStats(rows *sql.Rows) ([]realtime.CountryStats, error) {
	out := make([]realtime.CountryStats, 0)
	for rows.Next() {
		var c realtime.CountryStats
		if err := rows.Scan(&c.Country, &c.CountryName, &c.Continent, &c.TotalUpload, &c.TotalDownload, &c.TotalConnections); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// -----------------------------------------------------------------------------
// Device Queries
// -----------------------------------------------------------------------------

// GetDevices 查询设备（source_ip）流量排行。
func (r *Repository) GetDevices(ctx context.Context, instanceID string, limit int, start, end string) ([]realtime.DeviceStats, error) {
	limit = parseLimit(limit, 50, 2000)
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT source_ip, SUM(upload), SUM(download), SUM(connections), MAX(%s)
			FROM %s
			WHERE instance_id = ? AND %s >= ? AND %s <= ? AND source_ip != ''
			GROUP BY source_ip
			ORDER BY (SUM(upload) + SUM(download)) DESC
			LIMIT ?
		`, spec.TimeCol, spec.Table, spec.TimeCol, spec.TimeCol)
		rows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey, limit)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanDeviceStats(rows)
	}

	rows, err := r.readDB().QueryContext(ctx, `
		SELECT source_ip, total_upload, total_download, total_connections, last_seen
		FROM device_stats
		WHERE instance_id = ?
		ORDER BY (total_upload + total_download) DESC
		LIMIT ?
	`, instanceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDeviceStats(rows)
}

func scanDeviceStats(rows *sql.Rows) ([]realtime.DeviceStats, error) {
	out := make([]realtime.DeviceStats, 0)
	for rows.Next() {
		var d realtime.DeviceStats
		if err := rows.Scan(&d.SourceIP, &d.TotalUpload, &d.TotalDownload, &d.TotalConnections, &d.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// GetDeviceDomains 查询指定设备访问的域名排行。
func (r *Repository) GetDeviceDomains(ctx context.Context, instanceID, sourceIP string, limit int, start, end string) ([]realtime.DomainStats, error) {
	if sourceIP == "" {
		return []realtime.DomainStats{}, nil
	}
	limit = parseLimit(limit, 5000, 20000)
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT domain, SUM(upload), SUM(download), SUM(connections), MAX(%s),
			       GROUP_CONCAT(DISTINCT ip), GROUP_CONCAT(DISTINCT rule), GROUP_CONCAT(DISTINCT chain)
			FROM %s
			WHERE instance_id = ? AND %s >= ? AND %s <= ? AND source_ip = ? AND domain != ''
			GROUP BY domain ORDER BY (SUM(upload) + SUM(download)) DESC LIMIT ?
		`, spec.TimeCol, spec.Table, spec.TimeCol, spec.TimeCol)
		rows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey, sourceIP, limit)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return r.scanFullDomains(ctx, instanceID, rows)
	}

	rows, err := r.readDB().QueryContext(ctx, `
		SELECT d.domain, d.total_upload, d.total_download, d.total_connections, d.last_seen, g.ips
		FROM device_domain_stats d
		LEFT JOIN domain_stats g ON d.domain = g.domain AND d.instance_id = g.instance_id
		WHERE d.instance_id = ? AND d.source_ip = ?
		ORDER BY (d.total_upload + d.total_download) DESC LIMIT ?
	`, instanceID, sourceIP, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSimpleDomains(rows, nil, nil)
}

// GetDeviceIPsWithRawGeo 查询指定设备访问的目标 IP 排行，同时保留原始 4 元组 GeoIP 数组。
func (r *Repository) GetDeviceIPsWithRawGeo(ctx context.Context, instanceID, sourceIP string, limit int, start, end string) ([]IPStatsWithRawGeo, error) {
	if sourceIP == "" {
		return []IPStatsWithRawGeo{}, nil
	}
	limit = parseLimit(limit, 5000, 20000)
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		spec := r.router.ResolveFactTable(st, et)
		q := fmt.Sprintf(`
			SELECT m.ip,
			       GROUP_CONCAT(DISTINCT CASE WHEN m.domain != '' THEN m.domain END),
			       SUM(m.upload), SUM(m.download), SUM(m.connections), MAX(m.%s),
			       COALESCE(i.asn, g.asn),
			       %s,
			       GROUP_CONCAT(DISTINCT m.chain),
			       GROUP_CONCAT(DISTINCT m.rule)
			FROM %s m
			LEFT JOIN ip_stats i ON m.instance_id = i.instance_id AND m.ip = i.ip
			LEFT JOIN geoip_cache g ON m.ip = g.ip
			WHERE m.instance_id = ? AND m.%s >= ? AND m.%s <= ? AND m.source_ip = ? AND m.ip != ''
			GROUP BY m.ip ORDER BY (SUM(m.upload) + SUM(m.download)) DESC LIMIT ?
		`, spec.TimeCol, geoIPSelectExpr, spec.Table, spec.TimeCol, spec.TimeCol)
		rows, err := r.readDB().QueryContext(ctx, q, instanceID, spec.StartKey, spec.EndKey, sourceIP, limit)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return r.scanFullIPsWithRules(ctx, instanceID, rows)
	}

	q := fmt.Sprintf(`
		SELECT d.ip, i.domains, d.total_upload, d.total_download, d.total_connections, d.last_seen,
		       COALESCE(i.asn, g.asn),
		       %s
		FROM device_ip_stats d
		LEFT JOIN ip_stats i ON d.ip = i.ip AND d.instance_id = i.instance_id
		LEFT JOIN geoip_cache g ON d.ip = g.ip
		WHERE d.instance_id = ? AND d.source_ip = ?
		ORDER BY (d.total_upload + d.total_download) DESC LIMIT ?
	`, geoIPSelectExpr)
	rows, err := r.readDB().QueryContext(ctx, q, instanceID, sourceIP, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIPsWithStaticChain(rows, nil)
}

// GetDeviceIPs 查询指定设备访问的目标 IP 排行。
func (r *Repository) GetDeviceIPs(ctx context.Context, instanceID, sourceIP string, limit int, start, end string) ([]realtime.IPStats, error) {
	rows, err := r.GetDeviceIPsWithRawGeo(ctx, instanceID, sourceIP, limit, start, end)
	return stripRawGeo(rows), err
}

// -----------------------------------------------------------------------------
// Shared Row Scanners
// -----------------------------------------------------------------------------

func scanSimpleDomains(rows *sql.Rows, staticRules, staticChains []string) ([]realtime.DomainStats, error) {
	out := make([]realtime.DomainStats, 0)
	for rows.Next() {
		var d realtime.DomainStats
		var ips sql.NullString
		if err := rows.Scan(&d.Domain, &d.TotalUpload, &d.TotalDownload, &d.TotalConnections, &d.LastSeen, &ips); err != nil {
			return nil, err
		}
		d.IPs = splitCSV(ips)
		if len(staticRules) > 0 {
			d.Rules = append([]string(nil), staticRules...)
		} else {
			d.Rules = []string{}
		}
		if len(staticChains) > 0 {
			d.Chains = append([]string(nil), staticChains...)
		} else {
			d.Chains = []string{}
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (r *Repository) scanFullIPsWithRules(ctx context.Context, instanceID string, rows *sql.Rows) ([]IPStatsWithRawGeo, error) {
	out := make([]IPStatsWithRawGeo, 0)
	ruleLists := make([][]string, 0)
	for rows.Next() {
		var item IPStatsWithRawGeo
		var domains, asn, geoRaw, chains, rules sql.NullString
		if err := rows.Scan(&item.IP, &domains, &item.TotalUpload, &item.TotalDownload, &item.TotalConnections, &item.LastSeen, &asn, &geoRaw, &chains, &rules); err != nil {
			return nil, err
		}
		item.Domains = splitCSV(domains)
		item.ASN = asn.String
		item.GeoIPArray = ParseGeoIPArrayJSON(geoRaw)
		item.GeoIP = NormalizeGeoIPArray(item.GeoIPArray)
		item.Chains = splitCSV(chains)
		out = append(out, item)
		ruleLists = append(ruleLists, splitCSV(rules))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	needExpand := false
	for i := range out {
		if hasAnyShortChain(out[i].Chains) {
			needExpand = true
			break
		}
	}
	if needExpand {
		if exp := loadRuleChainExpander(ctx, r.readDB(), instanceID); exp != nil {
			for i := range out {
				out[i].Chains = exp.expand(out[i].Chains, ruleLists[i])
			}
		}
	}
	return out, nil
}

func scanAllTimeIPs(rows *sql.Rows) ([]IPStatsWithRawGeo, error) {
	out := make([]IPStatsWithRawGeo, 0)
	for rows.Next() {
		var item IPStatsWithRawGeo
		var domains, asn, geoRaw, chains sql.NullString
		if err := rows.Scan(&item.IP, &domains, &item.TotalUpload, &item.TotalDownload, &item.TotalConnections, &item.LastSeen, &asn, &geoRaw, &chains); err != nil {
			return nil, err
		}
		item.Domains = splitCSV(domains)
		item.ASN = asn.String
		item.GeoIPArray = ParseGeoIPArrayJSON(geoRaw)
		item.GeoIP = NormalizeGeoIPArray(item.GeoIPArray)
		item.Chains = splitCSV(chains)
		out = append(out, item)
	}
	return out, rows.Err()
}

func scanIPsWithStaticChain(rows *sql.Rows, staticChains []string) ([]IPStatsWithRawGeo, error) {
	out := make([]IPStatsWithRawGeo, 0)
	for rows.Next() {
		var item IPStatsWithRawGeo
		var domains, asn, geoRaw sql.NullString
		if err := rows.Scan(&item.IP, &domains, &item.TotalUpload, &item.TotalDownload, &item.TotalConnections, &item.LastSeen, &asn, &geoRaw); err != nil {
			return nil, err
		}
		item.Domains = splitCSV(domains)
		item.ASN = asn.String
		item.GeoIPArray = ParseGeoIPArrayJSON(geoRaw)
		item.GeoIP = NormalizeGeoIPArray(item.GeoIPArray)
		if len(staticChains) > 0 {
			item.Chains = append([]string(nil), staticChains...)
		} else {
			item.Chains = []string{}
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func stripRawGeo(rows []IPStatsWithRawGeo) []realtime.IPStats {
	out := make([]realtime.IPStats, len(rows))
	for i := range rows {
		out[i] = rows[i].IPStats
	}
	return out
}
