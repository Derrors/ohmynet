// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/db/db.ts
package query

import (
	"context"
	"database/sql"
	"fmt"
	"time"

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

// -----------------------------------------------------------------------------
// Shared Row Scanners
// -----------------------------------------------------------------------------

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
