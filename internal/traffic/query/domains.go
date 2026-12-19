// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/database/repositories/domain.repository.ts
package query

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
)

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
		SELECT domain, total_upload, total_download, total_connections, CAST(last_seen AS TEXT)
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
		SELECT domain, total_upload, total_download, total_connections, CAST(last_seen AS TEXT), ips, rules, chains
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
		SELECT i.ip, i.domains, i.total_upload, i.total_download, i.total_connections, CAST(i.last_seen AS TEXT),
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
