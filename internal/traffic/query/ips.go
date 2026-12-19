// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/database/repositories/ip.repository.ts
package query

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
)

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
		SELECT ip, total_upload, total_download, total_connections, CAST(last_seen AS TEXT)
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
		SELECT i.ip, i.domains, i.total_upload, i.total_download, i.total_connections, CAST(i.last_seen AS TEXT),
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
		SELECT domain, total_upload, total_download, total_connections, CAST(last_seen AS TEXT), ips, rules, chains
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
