// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/database/repositories/proxy.repository.ts
package query

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
)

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
		SELECT chain, total_upload, total_download, total_connections, CAST(last_seen AS TEXT)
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
		SELECT dps.domain, dps.total_upload, dps.total_download, dps.total_connections, CAST(dps.last_seen AS TEXT), ds.ips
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
		SELECT ips.ip, ips.domains, ips.total_upload, ips.total_download, ips.total_connections, CAST(ips.last_seen AS TEXT),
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
