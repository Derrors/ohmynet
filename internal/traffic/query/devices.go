// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/database/repositories/device.repository.ts
package query

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Derrors/ohmynet/internal/traffic/realtime"
)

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
		SELECT source_ip, total_upload, total_download, total_connections, CAST(last_seen AS TEXT)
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
		SELECT d.domain, d.total_upload, d.total_download, d.total_connections, CAST(d.last_seen AS TEXT), g.ips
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
		SELECT d.ip, i.domains, d.total_upload, d.total_download, d.total_connections, CAST(d.last_seen AS TEXT),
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
