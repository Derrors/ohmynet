package query

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
)

const (
	// InboundGranularityMinute 表示分钟粒度入站表。
	InboundGranularityMinute = "minute"
	// InboundGranularityHourly 表示小时粒度入站表。
	InboundGranularityHourly = "hourly"

	// InboundDefaultLimit 为入站列表查询默认返回上限。
	InboundDefaultLimit = 100
	// InboundMaxLimit 为入站列表查询强制上限（M7 D5）。
	InboundMaxLimit = 500
)

// InboundWindow 表示经过保留期校验后的入站查询窗口。
type InboundWindow struct {
	Granularity string
	Start       time.Time
	End         time.Time
	StartKey    string
	EndKey      string
}

// InboundRouteMetrics 描述路由/监听维度的入站流量汇总指标（纯聚合，不含任何 IP/hostname）。
type InboundRouteMetrics struct {
	Requests   int64 `json:"requests"`
	BytesIn    int64 `json:"bytes_in"`
	BytesOut   int64 `json:"bytes_out"`
	Status2xx  int64 `json:"status_2xx"`
	Status3xx  int64 `json:"status_3xx"`
	Status4xx  int64 `json:"status_4xx"`
	Status5xx  int64 `json:"status_5xx"`
	WSUpgrades int64 `json:"ws_upgrades"`
	WSBytesIn  int64 `json:"ws_bytes_in"`
	WSBytesOut int64 `json:"ws_bytes_out"`
}

// Add 将另一组路由指标累加到当前结构中。
func (m *InboundRouteMetrics) Add(o InboundRouteMetrics) {
	m.Requests += o.Requests
	m.BytesIn += o.BytesIn
	m.BytesOut += o.BytesOut
	m.Status2xx += o.Status2xx
	m.Status3xx += o.Status3xx
	m.Status4xx += o.Status4xx
	m.Status5xx += o.Status5xx
	m.WSUpgrades += o.WSUpgrades
	m.WSBytesIn += o.WSBytesIn
	m.WSBytesOut += o.WSBytesOut
}

// InboundTunnelMetrics 描述 frpc 隧道维度的入站线缆流量汇总指标。
type InboundTunnelMetrics struct {
	Conns    int64 `json:"conns"`
	BytesIn  int64 `json:"bytes_in"`
	BytesOut int64 `json:"bytes_out"`
}

// InboundRouteSummary 描述入站路由层总览（按监听类型与未匹配桶拆分）。
type InboundRouteSummary struct {
	InboundRouteMetrics
	ByListener map[string]InboundRouteMetrics `json:"by_listener"`
	Unmatched  InboundRouteMetrics            `json:"unmatched"`
}

// InboundSummaryResult 描述入站总览查询结果（路由层与隧道层严格分离，绝不相加）。
type InboundSummaryResult struct {
	Granularity string               `json:"granularity"`
	Start       string               `json:"start"`
	End         string               `json:"end"`
	Routes      InboundRouteSummary  `json:"routes"`
	Tunnels     InboundTunnelMetrics `json:"tunnels"`
}

// InboundRouteRow 描述从 traffic.db 聚合出的单条 (route_id, exposure_id, listener_type) 统计行。
type InboundRouteRow struct {
	RouteID      string
	ExposureID   string
	ListenerType string
	InboundRouteMetrics
}

// InboundTunnelRow 描述从 traffic.db 聚合出的单条 (server_id, proxy_name, proxy_type) 统计行。
type InboundTunnelRow struct {
	ServerID  string
	ProxyName string
	ProxyType string
	InboundTunnelMetrics
}

// InboundRouteTrendPoint 描述单个时间桶的入站路由趋势点。
type InboundRouteTrendPoint struct {
	Time string `json:"time"`
	InboundRouteMetrics
}

// InboundTunnelTrendPoint 描述单个时间桶的入站隧道趋势点。
type InboundTunnelTrendPoint struct {
	Time string `json:"time"`
	InboundTunnelMetrics
}

// GetInboundRetentionDays 返回当前配置的分钟级与小时级保留天数（供前端按保留期置灰超限窗口，M7 R1 M2）。
func (r *Repository) GetInboundRetentionDays() (minuteDays, hourlyDays int) {
	minuteDays = r.router.GetMinuteRetentionDays()
	hourlyDays = r.router.GetHourlyRetentionDays()
	if minuteDays <= 0 {
		minuteDays = DefaultMinuteRetentionDays
	}
	if hourlyDays <= 0 {
		hourlyDays = DefaultHourlyRetentionDays
	}
	return minuteDays, hourlyDays
}

// ResolveInboundWindow 校验入站查询的时间范围与粒度（强制不超过对应粒度的保留期，M7 D5）。
//   - 当 start/end 均为空时，按 window（默认 24h，支持 1h/6h/24h/7d/30d）从当前时间回推；
//   - 粒度为空时自动选择：跨度 ≤ 24h 且在分钟保留期内选 minute，否则选 hourly；
//   - 明确传入 minute / hourly 时，要求起止时间与跨度严格落在对应保留期内。
func (r *Repository) ResolveInboundWindow(startRaw, endRaw, windowRaw, granularityRaw string) (InboundWindow, error) {
	now := r.clock().UTC()
	minDays := r.router.GetMinuteRetentionDays()
	hourDays := r.router.GetHourlyRetentionDays()
	if minDays <= 0 {
		minDays = DefaultMinuteRetentionDays
	}
	if hourDays <= 0 {
		hourDays = DefaultHourlyRetentionDays
	}

	gran := strings.ToLower(strings.TrimSpace(granularityRaw))
	switch gran {
	case "", InboundGranularityMinute, InboundGranularityHourly:
	case "hour":
		gran = InboundGranularityHourly
	default:
		return InboundWindow{}, fmt.Errorf("%w: unsupported granularity %q (allowed: minute, hourly)", ErrInboundInvalidQuery, granularityRaw)
	}

	var startT, endT time.Time
	startRaw = strings.TrimSpace(startRaw)
	endRaw = strings.TrimSpace(endRaw)
	if startRaw == "" && endRaw == "" {
		win := strings.ToLower(strings.TrimSpace(windowRaw))
		if win == "" {
			win = "24h"
		}
		var dur time.Duration
		switch win {
		case "1h":
			dur = time.Hour
		case "6h":
			dur = 6 * time.Hour
		case "24h", "1d":
			dur = 24 * time.Hour
		case "7d":
			dur = 7 * 24 * time.Hour
		case "30d":
			dur = 30 * 24 * time.Hour
		default:
			return InboundWindow{}, fmt.Errorf("%w: unsupported window %q", ErrInboundInvalidQuery, windowRaw)
		}
		endT = now
		startT = now.Add(-dur)
	} else {
		if startRaw == "" || endRaw == "" {
			return InboundWindow{}, fmt.Errorf("%w: start and end must both be provided", ErrInboundInvalidQuery)
		}
		var err error
		startT, err = ParseISO8601(startRaw)
		if err != nil {
			return InboundWindow{}, fmt.Errorf("%w: invalid start time", ErrInboundInvalidQuery)
		}
		endT, err = ParseISO8601(endRaw)
		if err != nil {
			return InboundWindow{}, fmt.Errorf("%w: invalid end time", ErrInboundInvalidQuery)
		}
		if endT.Before(startT) {
			return InboundWindow{}, fmt.Errorf("%w: end time must not be before start time", ErrInboundInvalidQuery)
		}
	}

	minRetentionDur := time.Duration(minDays) * 24 * time.Hour
	hourRetentionDur := time.Duration(hourDays) * 24 * time.Hour
	// 允许 1 分钟 / 1 小时桶对齐误差，避免边界整点误报
	minEarliest := now.Add(-minRetentionDur).Add(-time.Minute)
	hourEarliest := now.Add(-hourRetentionDur).Add(-time.Hour)

	span := endT.Sub(startT)
	if gran == "" {
		if span <= 24*time.Hour && !startT.Before(minEarliest) {
			gran = InboundGranularityMinute
		} else {
			gran = InboundGranularityHourly
		}
	}

	if gran == InboundGranularityMinute {
		if span > minRetentionDur+time.Minute || startT.Before(minEarliest) {
			return InboundWindow{}, fmt.Errorf("%w: minute query range exceeds minute retention (%d days)", ErrInboundInvalidQuery, minDays)
		}
		return InboundWindow{
			Granularity: InboundGranularityMinute,
			Start:       startT,
			End:         endT,
			StartKey:    normalize.ToMinuteKey(startT),
			EndKey:      normalize.ToMinuteKey(endT),
		}, nil
	}

	if span > hourRetentionDur+time.Hour || startT.Before(hourEarliest) {
		return InboundWindow{}, fmt.Errorf("%w: hourly query range exceeds hourly retention (%d days)", ErrInboundInvalidQuery, hourDays)
	}
	return InboundWindow{
		Granularity: InboundGranularityHourly,
		Start:       startT,
		End:         endT,
		StartKey:    normalize.ToHourKey(startT),
		EndKey:      normalize.ToHourKey(endT),
	}, nil
}

// ValidateInboundLimit 校验列表查询的 limit 参数（空值按默认 100，最大 500）。
func ValidateInboundLimit(limit int) (int, error) {
	if limit == 0 {
		return InboundDefaultLimit, nil
	}
	if limit < 1 || limit > InboundMaxLimit {
		return 0, fmt.Errorf("%w: limit must be between 1 and %d", ErrInboundInvalidQuery, InboundMaxLimit)
	}
	return limit, nil
}

func inboundRouteTable(granularity string) (table, timeCol string) {
	if granularity == InboundGranularityMinute {
		return "inbound_route_minute_stats", "minute"
	}
	return "inbound_route_hourly_stats", "hour"
}

func inboundTunnelTable(granularity string) (table, timeCol string) {
	if granularity == InboundGranularityMinute {
		return "inbound_tunnel_minute_stats", "minute"
	}
	return "inbound_tunnel_hourly_stats", "hour"
}

// GetInboundSummary 聚合窗口内入站路由层（按监听与未匹配拆分）与隧道层汇总指标。
func (r *Repository) GetInboundSummary(ctx context.Context, win InboundWindow) (InboundSummaryResult, error) {
	res := InboundSummaryResult{
		Granularity: win.Granularity,
		Start:       win.Start.UTC().Format(time.RFC3339),
		End:         win.End.UTC().Format(time.RFC3339),
		Routes: InboundRouteSummary{
			ByListener: map[string]InboundRouteMetrics{
				"direct": {},
				"frp":    {},
			},
		},
	}

	rTable, rCol := inboundRouteTable(win.Granularity)
	routeSQL := fmt.Sprintf(`SELECT
			listener_type,
			CASE WHEN route_id = '' THEN 1 ELSE 0 END AS is_unmatched,
			COALESCE(SUM(requests), 0),
			COALESCE(SUM(bytes_in), 0),
			COALESCE(SUM(bytes_out), 0),
			COALESCE(SUM(status_2xx), 0),
			COALESCE(SUM(status_3xx), 0),
			COALESCE(SUM(status_4xx), 0),
			COALESCE(SUM(status_5xx), 0),
			COALESCE(SUM(ws_upgrades), 0),
			COALESCE(SUM(ws_bytes_in), 0),
			COALESCE(SUM(ws_bytes_out), 0)
		FROM %s
		WHERE %s >= ? AND %s <= ?
		GROUP BY listener_type, is_unmatched`, rTable, rCol, rCol)

	rows, err := r.db.ReadDB().QueryContext(ctx, routeSQL, win.StartKey, win.EndKey)
	if err != nil {
		return res, fmt.Errorf("query inbound route summary: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			listener    string
			isUnmatched int
			m           InboundRouteMetrics
		)
		if err := rows.Scan(
			&listener, &isUnmatched,
			&m.Requests, &m.BytesIn, &m.BytesOut,
			&m.Status2xx, &m.Status3xx, &m.Status4xx, &m.Status5xx,
			&m.WSUpgrades, &m.WSBytesIn, &m.WSBytesOut,
		); err != nil {
			return res, fmt.Errorf("scan inbound route summary: %w", err)
		}
		res.Routes.InboundRouteMetrics.Add(m)
		cur := res.Routes.ByListener[listener]
		cur.Add(m)
		res.Routes.ByListener[listener] = cur
		if isUnmatched == 1 {
			res.Routes.Unmatched.Add(m)
		}
	}
	if err := rows.Err(); err != nil {
		return res, err
	}

	tTable, tCol := inboundTunnelTable(win.Granularity)
	tunnelSQL := fmt.Sprintf(`SELECT
			COALESCE(SUM(conns), 0),
			COALESCE(SUM(bytes_in), 0),
			COALESCE(SUM(bytes_out), 0)
		FROM %s
		WHERE %s >= ? AND %s <= ?`, tTable, tCol, tCol)
	if err := r.db.ReadDB().QueryRowContext(ctx, tunnelSQL, win.StartKey, win.EndKey).Scan(
		&res.Tunnels.Conns, &res.Tunnels.BytesIn, &res.Tunnels.BytesOut,
	); err != nil {
		return res, fmt.Errorf("query inbound tunnel summary: %w", err)
	}

	return res, nil
}

// QueryInboundRouteStats 按 (route_id, exposure_id, listener_type) 聚合窗口内的入站路由指标。
func (r *Repository) QueryInboundRouteStats(ctx context.Context, win InboundWindow, routeID, exposureID, listenerType string, includeUnmatched bool, limit int) ([]InboundRouteRow, error) {
	rTable, rCol := inboundRouteTable(win.Granularity)
	var (
		where []string
		args  []any
	)
	where = append(where, fmt.Sprintf("%s >= ?", rCol), fmt.Sprintf("%s <= ?", rCol))
	args = append(args, win.StartKey, win.EndKey)
	if routeID != "" {
		where = append(where, "route_id = ?")
		args = append(args, routeID)
	}
	if exposureID != "" {
		where = append(where, "exposure_id = ?")
		args = append(args, exposureID)
	}
	if listenerType != "" {
		where = append(where, "listener_type = ?")
		args = append(args, listenerType)
	}
	if !includeUnmatched {
		where = append(where, "route_id != ''")
	}

	sqlStr := fmt.Sprintf(`SELECT
			route_id, exposure_id, listener_type,
			COALESCE(SUM(requests), 0),
			COALESCE(SUM(bytes_in), 0),
			COALESCE(SUM(bytes_out), 0),
			COALESCE(SUM(status_2xx), 0),
			COALESCE(SUM(status_3xx), 0),
			COALESCE(SUM(status_4xx), 0),
			COALESCE(SUM(status_5xx), 0),
			COALESCE(SUM(ws_upgrades), 0),
			COALESCE(SUM(ws_bytes_in), 0),
			COALESCE(SUM(ws_bytes_out), 0)
		FROM %s
		WHERE %s
		GROUP BY route_id, exposure_id, listener_type
		ORDER BY (SUM(bytes_in) + SUM(bytes_out) + SUM(ws_bytes_in) + SUM(ws_bytes_out)) DESC, SUM(requests) DESC, route_id ASC, listener_type ASC`,
		rTable, strings.Join(where, " AND "))
	if limit > 0 {
		sqlStr += fmt.Sprintf(" LIMIT %d", limit)
	}

	rows, err := r.db.ReadDB().QueryContext(ctx, sqlStr, args...)
	if err != nil {
		return nil, fmt.Errorf("query inbound route stats: %w", err)
	}
	defer rows.Close()

	out := make([]InboundRouteRow, 0)
	for rows.Next() {
		var row InboundRouteRow
		if err := rows.Scan(
			&row.RouteID, &row.ExposureID, &row.ListenerType,
			&row.Requests, &row.BytesIn, &row.BytesOut,
			&row.Status2xx, &row.Status3xx, &row.Status4xx, &row.Status5xx,
			&row.WSUpgrades, &row.WSBytesIn, &row.WSBytesOut,
		); err != nil {
			return nil, fmt.Errorf("scan inbound route stats: %w", err)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// QueryInboundTunnelStats 按 (server_id, proxy_name, proxy_type) 聚合窗口内的入站隧道指标。
func (r *Repository) QueryInboundTunnelStats(ctx context.Context, win InboundWindow, serverID, proxyName string, limit int) ([]InboundTunnelRow, error) {
	tTable, tCol := inboundTunnelTable(win.Granularity)
	var (
		where []string
		args  []any
	)
	where = append(where, fmt.Sprintf("%s >= ?", tCol), fmt.Sprintf("%s <= ?", tCol))
	args = append(args, win.StartKey, win.EndKey)
	if serverID != "" {
		where = append(where, "server_id = ?")
		args = append(args, serverID)
	}
	if proxyName != "" {
		where = append(where, "proxy_name = ?")
		args = append(args, proxyName)
	}

	sqlStr := fmt.Sprintf(`SELECT
			server_id, proxy_name, proxy_type,
			COALESCE(SUM(conns), 0),
			COALESCE(SUM(bytes_in), 0),
			COALESCE(SUM(bytes_out), 0)
		FROM %s
		WHERE %s
		GROUP BY server_id, proxy_name, proxy_type
		ORDER BY (SUM(bytes_in) + SUM(bytes_out)) DESC, SUM(conns) DESC, server_id ASC, proxy_name ASC`,
		tTable, strings.Join(where, " AND "))
	if limit > 0 {
		sqlStr += fmt.Sprintf(" LIMIT %d", limit)
	}

	rows, err := r.db.ReadDB().QueryContext(ctx, sqlStr, args...)
	if err != nil {
		return nil, fmt.Errorf("query inbound tunnel stats: %w", err)
	}
	defer rows.Close()

	out := make([]InboundTunnelRow, 0)
	for rows.Next() {
		var row InboundTunnelRow
		if err := rows.Scan(
			&row.ServerID, &row.ProxyName, &row.ProxyType,
			&row.Conns, &row.BytesIn, &row.BytesOut,
		); err != nil {
			return nil, fmt.Errorf("scan inbound tunnel stats: %w", err)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// QueryInboundRouteTrend 按时间桶（分钟/小时）返回入站路由趋势序列。
func (r *Repository) QueryInboundRouteTrend(ctx context.Context, win InboundWindow, routeID, exposureID, listenerType string) ([]InboundRouteTrendPoint, error) {
	rTable, rCol := inboundRouteTable(win.Granularity)
	var (
		where []string
		args  []any
	)
	where = append(where, fmt.Sprintf("%s >= ?", rCol), fmt.Sprintf("%s <= ?", rCol))
	args = append(args, win.StartKey, win.EndKey)
	if routeID != "" {
		where = append(where, "route_id = ?")
		args = append(args, routeID)
	}
	if exposureID != "" {
		where = append(where, "exposure_id = ?")
		args = append(args, exposureID)
	}
	if listenerType != "" {
		where = append(where, "listener_type = ?")
		args = append(args, listenerType)
	}

	sqlStr := fmt.Sprintf(`SELECT
			%s,
			COALESCE(SUM(requests), 0),
			COALESCE(SUM(bytes_in), 0),
			COALESCE(SUM(bytes_out), 0),
			COALESCE(SUM(status_2xx), 0),
			COALESCE(SUM(status_3xx), 0),
			COALESCE(SUM(status_4xx), 0),
			COALESCE(SUM(status_5xx), 0),
			COALESCE(SUM(ws_upgrades), 0),
			COALESCE(SUM(ws_bytes_in), 0),
			COALESCE(SUM(ws_bytes_out), 0)
		FROM %s
		WHERE %s
		GROUP BY %s
		ORDER BY %s ASC`, rCol, rTable, strings.Join(where, " AND "), rCol, rCol)

	rows, err := r.db.ReadDB().QueryContext(ctx, sqlStr, args...)
	if err != nil {
		return nil, fmt.Errorf("query inbound route trend: %w", err)
	}
	defer rows.Close()

	out := make([]InboundRouteTrendPoint, 0)
	for rows.Next() {
		var pt InboundRouteTrendPoint
		if err := rows.Scan(
			&pt.Time,
			&pt.Requests, &pt.BytesIn, &pt.BytesOut,
			&pt.Status2xx, &pt.Status3xx, &pt.Status4xx, &pt.Status5xx,
			&pt.WSUpgrades, &pt.WSBytesIn, &pt.WSBytesOut,
		); err != nil {
			return nil, fmt.Errorf("scan inbound route trend: %w", err)
		}
		out = append(out, pt)
	}
	return out, rows.Err()
}

// QueryInboundTunnelTrend 按时间桶（分钟/小时）返回入站隧道趋势序列。
func (r *Repository) QueryInboundTunnelTrend(ctx context.Context, win InboundWindow, serverID, proxyName string) ([]InboundTunnelTrendPoint, error) {
	tTable, tCol := inboundTunnelTable(win.Granularity)
	var (
		where []string
		args  []any
	)
	where = append(where, fmt.Sprintf("%s >= ?", tCol), fmt.Sprintf("%s <= ?", tCol))
	args = append(args, win.StartKey, win.EndKey)
	if serverID != "" {
		where = append(where, "server_id = ?")
		args = append(args, serverID)
	}
	if proxyName != "" {
		where = append(where, "proxy_name = ?")
		args = append(args, proxyName)
	}

	sqlStr := fmt.Sprintf(`SELECT
			%s,
			COALESCE(SUM(conns), 0),
			COALESCE(SUM(bytes_in), 0),
			COALESCE(SUM(bytes_out), 0)
		FROM %s
		WHERE %s
		GROUP BY %s
		ORDER BY %s ASC`, tCol, tTable, strings.Join(where, " AND "), tCol, tCol)

	rows, err := r.db.ReadDB().QueryContext(ctx, sqlStr, args...)
	if err != nil {
		return nil, fmt.Errorf("query inbound tunnel trend: %w", err)
	}
	defer rows.Close()

	out := make([]InboundTunnelTrendPoint, 0)
	for rows.Next() {
		var pt InboundTunnelTrendPoint
		if err := rows.Scan(&pt.Time, &pt.Conns, &pt.BytesIn, &pt.BytesOut); err != nil {
			return nil, fmt.Errorf("scan inbound tunnel trend: %w", err)
		}
		out = append(out, pt)
	}
	return out, rows.Err()
}
