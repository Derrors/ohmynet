// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/database/repositories/country.repository.ts
package query

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Derrors/ohmynet/internal/traffic/realtime"
)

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
