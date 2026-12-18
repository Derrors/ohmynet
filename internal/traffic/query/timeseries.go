// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/database/repositories/timeseries.repository.ts
package query

import (
	"context"
	"fmt"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
)

// GetHourlyStats 查询小时级流量统计（按小时降序返回，支持可选时间窗口）。
func (r *Repository) GetHourlyStats(ctx context.Context, instanceID string, hours int, start, end string) ([]realtime.HourlyStats, error) {
	hours = parseLimit(hours, 24, 24*30)
	if _, _, st, et, ok := ParseMinuteRange(start, end); ok {
		rows, err := r.readDB().QueryContext(ctx, `
			SELECT hour, upload, download, connections
			FROM hourly_stats
			WHERE instance_id = ? AND hour >= ? AND hour <= ?
			ORDER BY hour DESC
			LIMIT ?
		`, instanceID, normalize.ToHourKey(st), normalize.ToHourKey(et), hours)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanHourlyStats(rows)
	}

	rows, err := r.readDB().QueryContext(ctx, `
		SELECT hour, upload, download, connections
		FROM hourly_stats
		WHERE instance_id = ?
		ORDER BY hour DESC
		LIMIT ?
	`, instanceID, hours)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanHourlyStats(rows)
}

func scanHourlyStats(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]realtime.HourlyStats, error) {
	out := make([]realtime.HourlyStats, 0)
	for rows.Next() {
		var h realtime.HourlyStats
		if err := rows.Scan(&h.Hour, &h.Upload, &h.Download, &h.Connections); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// TrafficWindow 描述单次汇总或趋势查询在统一参考时刻 refNow 下解析出的闭区间边界与桶口径，
// 供 SQLite 查询与 RealtimeStore 增量合并共享，防止显式区间或跨分钟边界出现刷盘前后跳变。
type TrafficWindow struct {
	StartKey string // 闭区间下界：Hourly=true 时为 YYYY-MM-DDTHH:00:00，否则为 YYYY-MM-DDTHH:MM:00
	EndKey   string // 闭区间上界：同上
	Hourly   bool   // true 表示按小时桶（hourly_stats）匹配，false 表示按分钟桶（minute_stats）匹配
}

// GetTodayTraffic 查询当前时钟对应 UTC 今日（[00:00, 当前分钟]）累计上传/下载字节数。
func (r *Repository) GetTodayTraffic(ctx context.Context, instanceID string) (int64, int64, error) {
	return r.GetTodayTrafficAt(ctx, instanceID, r.clock())
}

// GetTodayTrafficAt 查询指定参考时刻 refNow 对应的 UTC 今日（[00:00, refNow 所在分钟]）累计上传/下载字节数。
// 已完成小时读取 hourly_stats（[dayStart, currentHour)），当前小时读取 minute_stats（[currentHour, currentMin]），
// 两段均走主键前缀范围扫描且边界不重叠，排除同小时未来分钟与未来日期偏斜行，同时不改动已落库历史事实。
// 注：正常设置强制 retention_minute_days >= 1，因此当前小时 minute_stats 始终留存；若极端场景下仅存 hourly_stats
// 而分钟明细物理不存在，则无法从小时汇总逆向重构小时内分钟子区间，仅能以现有表事实如实返回。
func (r *Repository) GetTodayTrafficAt(ctx context.Context, instanceID string, refNow time.Time) (int64, int64, error) {
	if refNow.IsZero() {
		refNow = r.clock()
	}
	nowUTC := refNow.UTC()
	dayStartHour := normalize.ToHourKey(time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC))
	currentHour := normalize.ToHourKey(nowUTC)
	currentMin := normalize.ToMinuteKey(nowUTC)

	var up, down int64
	err := r.readDB().QueryRowContext(ctx, `
		SELECT COALESCE(SUM(upload), 0), COALESCE(SUM(download), 0)
		FROM (
			SELECT upload, download
			FROM hourly_stats
			WHERE instance_id = ? AND hour >= ? AND hour < ?
			UNION ALL
			SELECT upload, download
			FROM minute_stats
			WHERE instance_id = ? AND minute >= ? AND minute <= ?
		)
	`, instanceID, dayStartHour, currentHour, instanceID, currentHour, currentMin).Scan(&up, &down)
	return up, down, err
}

// GetTrafficInRange 查询给定时间窗口内的上传/下载总量；未指定范围时回退至今日统计。
func (r *Repository) GetTrafficInRange(ctx context.Context, instanceID, start, end string) (int64, int64, error) {
	up, down, _, err := r.GetTrafficInRangeAt(ctx, instanceID, start, end, r.clock())
	return up, down, err
}

// GetTrafficInRangeAt 以统一参考时刻 refNow 查询给定时间窗口内的上传/下载总量，并返回供实时合并复用的精确 TrafficWindow：
//   - 未指定有效范围时回退至 GetTodayTrafficAt(ctx, instanceID, refNow)，窗口为 UTC 今日闭区间 [00:00, refNow_minute]（Hourly=false）；
//   - 指定显式范围且路由至 hourly_stats 时，窗口为小时闭区间 [startHour, endHour]（Hourly=true）；
//   - 指定显式范围且路由至 minute_stats 时，窗口为分钟闭区间 [startMin, endMin]（Hourly=false）。
func (r *Repository) GetTrafficInRangeAt(ctx context.Context, instanceID, start, end string, refNow time.Time) (int64, int64, TrafficWindow, error) {
	if refNow.IsZero() {
		refNow = r.clock()
	}
	nowUTC := refNow.UTC()
	startMin, endMin, st, et, ok := ParseMinuteRange(start, end)
	if !ok {
		dayStart := normalize.ToMinuteKey(time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC))
		win := TrafficWindow{
			StartKey: dayStart,
			EndKey:   normalize.ToMinuteKey(nowUTC),
			Hourly:   false,
		}
		up, down, err := r.GetTodayTrafficAt(ctx, instanceID, nowUTC)
		return up, down, win, err
	}
	if r.router.ShouldUseHourlyTables(st.UnixMilli(), et.UnixMilli(), nowUTC.UnixMilli()) {
		win := TrafficWindow{
			StartKey: normalize.ToHourKey(st),
			EndKey:   normalize.ToHourKey(et),
			Hourly:   true,
		}
		var up, down int64
		err := r.readDB().QueryRowContext(ctx, `
			SELECT COALESCE(SUM(upload), 0), COALESCE(SUM(download), 0)
			FROM hourly_stats
			WHERE instance_id = ? AND hour >= ? AND hour <= ?
		`, instanceID, win.StartKey, win.EndKey).Scan(&up, &down)
		return up, down, win, err
	}
	win := TrafficWindow{
		StartKey: startMin,
		EndKey:   endMin,
		Hourly:   false,
	}
	var up, down int64
	err := r.readDB().QueryRowContext(ctx, `
		SELECT COALESCE(SUM(upload), 0), COALESCE(SUM(download), 0)
		FROM minute_stats
		WHERE instance_id = ? AND minute >= ? AND minute <= ?
	`, instanceID, win.StartKey, win.EndKey).Scan(&up, &down)
	return up, down, win, err
}

// GetTrafficTrend 查询原始粒度的流量趋势（按时间升序；跨度 >6h 或超过分钟保留期自动切至 hourly_stats）。
func (r *Repository) GetTrafficTrend(ctx context.Context, instanceID string, minutes int, start, end string) ([]realtime.TrafficTrendPoint, error) {
	pts, _, _, err := r.GetTrafficTrendAt(ctx, instanceID, minutes, start, end, r.clock())
	return pts, err
}

// GetTrafficTrendAt 以统一参考时刻 refNow 查询原始粒度流量趋势，并返回实际分桶粒度（1 或 60）与精确 TrafficWindow，
// 使 SQLite 查询与 RealtimeStore 合并共享同一时钟采样、闭区间边界与分钟/小时桶口径。
func (r *Repository) GetTrafficTrendAt(ctx context.Context, instanceID string, minutes int, start, end string, refNow time.Time) ([]realtime.TrafficTrendPoint, int, TrafficWindow, error) {
	minutes = parseLimit(minutes, 30, 60*24*30)
	if refNow.IsZero() {
		refNow = r.clock()
	}
	nowUTC := refNow.UTC()

	startMin, endMin, st, et, ok := ParseMinuteRange(start, end)
	if !ok {
		st = nowUTC.Add(-time.Duration(minutes) * time.Minute)
		et = nowUTC
		startMin = normalize.ToMinuteKey(st)
		endMin = normalize.ToMinuteKey(et)
	}

	if r.router.ShouldUseHourlyTables(st.UnixMilli(), et.UnixMilli(), nowUTC.UnixMilli()) {
		win := TrafficWindow{
			StartKey: normalize.ToHourKey(st),
			EndKey:   normalize.ToHourKey(et),
			Hourly:   true,
		}
		rows, err := r.readDB().QueryContext(ctx, `
			SELECT hour, upload, download
			FROM hourly_stats
			WHERE instance_id = ? AND hour >= ? AND hour <= ?
			ORDER BY hour ASC
		`, instanceID, win.StartKey, win.EndKey)
		if err != nil {
			return nil, 60, win, err
		}
		defer rows.Close()
		pts, err := scanTrendPoints(rows)
		return pts, 60, win, err
	}

	win := TrafficWindow{
		StartKey: startMin,
		EndKey:   endMin,
		Hourly:   false,
	}
	rows, err := r.readDB().QueryContext(ctx, `
		SELECT minute, upload, download
		FROM minute_stats
		WHERE instance_id = ? AND minute >= ? AND minute <= ?
		ORDER BY minute ASC
	`, instanceID, win.StartKey, win.EndKey)
	if err != nil {
		return nil, 1, win, err
	}
	defer rows.Close()
	pts, err := scanTrendPoints(rows)
	return pts, 1, win, err
}

func (r *Repository) resolveTrendBucketMinutesAt(bucketMinutes int, startTime, nowUTC time.Time) int {
	if bucketMinutes <= 0 {
		bucketMinutes = 1
	}
	if bucketMinutes < 60 && r.router.IsBeforeMinuteRetention(startTime.UnixMilli(), nowUTC.UnixMilli()) {
		return 60
	}
	return bucketMinutes
}

// GetTrafficTrendAggregated 按指定时间桶聚合流量趋势（支持 1m / 5m / 60m / 1440m 及本地时区日桶对齐）。
func (r *Repository) GetTrafficTrendAggregated(
	ctx context.Context,
	instanceID string,
	minutes int,
	bucketMinutes int,
	start, end string,
	tzOffsetMinutes int,
) ([]realtime.TrafficTrendPoint, int, error) {
	pts, effBucket, _, err := r.GetTrafficTrendAggregatedAt(ctx, instanceID, minutes, bucketMinutes, start, end, tzOffsetMinutes, r.clock())
	return pts, effBucket, err
}

// GetTrafficTrendAggregatedAt 以统一参考时刻 refNow 按指定时间桶聚合流量趋势，并返回供实时合并复用的精确 TrafficWindow。
func (r *Repository) GetTrafficTrendAggregatedAt(
	ctx context.Context,
	instanceID string,
	minutes int,
	bucketMinutes int,
	start, end string,
	tzOffsetMinutes int,
	refNow time.Time,
) ([]realtime.TrafficTrendPoint, int, TrafficWindow, error) {
	minutes = parseLimit(minutes, 30, 60*24*30)
	if bucketMinutes <= 0 {
		bucketMinutes = 1
	}
	if tzOffsetMinutes < -840 {
		tzOffsetMinutes = -840
	}
	if tzOffsetMinutes > 840 {
		tzOffsetMinutes = 840
	}

	if refNow.IsZero() {
		refNow = r.clock()
	}
	nowUTC := refNow.UTC()
	startMin, endMin, st, et, ok := ParseMinuteRange(start, end)
	if !ok {
		st = nowUTC.Add(-time.Duration(minutes) * time.Minute)
		et = nowUTC
		startMin = normalize.ToMinuteKey(st)
		endMin = normalize.ToMinuteKey(et)
	}

	effectiveBucket := r.resolveTrendBucketMinutesAt(bucketMinutes, st, nowUTC)

	// >= 60 分钟直接读 hourly_stats（7 天以上范围减少 60 倍扫描行数）
	if effectiveBucket >= 60 {
		win := TrafficWindow{
			StartKey: normalize.ToHourKey(st),
			EndKey:   normalize.ToHourKey(et),
			Hourly:   true,
		}

		if effectiveBucket >= 1440 {
			if tzOffsetMinutes != 0 {
				offsetStr := fmt.Sprintf("%d minutes", tzOffsetMinutes)
				revOffsetStr := fmt.Sprintf("%d minutes", -tzOffsetMinutes)
				const q = `
					SELECT
						strftime('%Y-%m-%dT%H:%M:00', hour, ?, 'start of day', ?) AS time,
						SUM(upload) AS upload,
						SUM(download) AS download
					FROM hourly_stats
					WHERE instance_id = ? AND hour >= ? AND hour <= ?
					GROUP BY strftime('%Y-%m-%dT%H:%M:00', hour, ?, 'start of day', ?)
					ORDER BY time ASC
				`
				rows, err := r.readDB().QueryContext(ctx, q, offsetStr, revOffsetStr, instanceID, win.StartKey, win.EndKey, offsetStr, revOffsetStr)
				if err != nil {
					return nil, effectiveBucket, win, err
				}
				defer rows.Close()
				pts, err := scanTrendPoints(rows)
				return pts, effectiveBucket, win, err
			}

			rows, err := r.readDB().QueryContext(ctx, `
				SELECT
					substr(hour, 1, 10) || 'T00:00:00' AS time,
					SUM(upload) AS upload,
					SUM(download) AS download
				FROM hourly_stats
				WHERE instance_id = ? AND hour >= ? AND hour <= ?
				GROUP BY substr(hour, 1, 10)
				ORDER BY time ASC
			`, instanceID, win.StartKey, win.EndKey)
			if err != nil {
				return nil, effectiveBucket, win, err
			}
			defer rows.Close()
			pts, err := scanTrendPoints(rows)
			return pts, effectiveBucket, win, err
		}

		if effectiveBucket == 60 {
			rows, err := r.readDB().QueryContext(ctx, `
				SELECT hour AS time, upload, download
				FROM hourly_stats
				WHERE instance_id = ? AND hour >= ? AND hour <= ?
				ORDER BY time ASC
			`, instanceID, win.StartKey, win.EndKey)
			if err != nil {
				return nil, effectiveBucket, win, err
			}
			defer rows.Close()
			pts, err := scanTrendPoints(rows)
			return pts, effectiveBucket, win, err
		}

		bucketSec := effectiveBucket * 60
		bucketExpr := fmt.Sprintf("strftime('%%Y-%%m-%%dT%%H:%%M:00', datetime((strftime('%%s', datetime(hour)) / %d) * %d, 'unixepoch'))", bucketSec, bucketSec)
		q := fmt.Sprintf(`
			SELECT %s AS time, SUM(upload) AS upload, SUM(download) AS download
			FROM hourly_stats
			WHERE instance_id = ? AND hour >= ? AND hour <= ?
			GROUP BY %s
			ORDER BY time ASC
		`, bucketExpr, bucketExpr)
		rows, err := r.readDB().QueryContext(ctx, q, instanceID, win.StartKey, win.EndKey)
		if err != nil {
			return nil, effectiveBucket, win, err
		}
		defer rows.Close()
		pts, err := scanTrendPoints(rows)
		return pts, effectiveBucket, win, err
	}

	// effectiveBucket < 60：读 minute_stats
	win := TrafficWindow{
		StartKey: startMin,
		EndKey:   endMin,
		Hourly:   false,
	}
	if effectiveBucket <= 1 {
		rows, err := r.readDB().QueryContext(ctx, `
			SELECT minute AS time, upload, download
			FROM minute_stats
			WHERE instance_id = ? AND minute >= ? AND minute <= ?
			ORDER BY minute ASC
		`, instanceID, win.StartKey, win.EndKey)
		if err != nil {
			return nil, effectiveBucket, win, err
		}
		defer rows.Close()
		pts, err := scanTrendPoints(rows)
		return pts, effectiveBucket, win, err
	}

	bucketSec := effectiveBucket * 60
	bucketExpr := fmt.Sprintf("strftime('%%Y-%%m-%%dT%%H:%%M:00', datetime((strftime('%%s', datetime(minute)) / %d) * %d, 'unixepoch'))", bucketSec, bucketSec)
	q := fmt.Sprintf(`
		SELECT %s AS time, SUM(upload) AS upload, SUM(download) AS download
		FROM minute_stats
		WHERE instance_id = ? AND minute >= ? AND minute <= ?
		GROUP BY %s
		ORDER BY time ASC
	`, bucketExpr, bucketExpr)
	rows, err := r.readDB().QueryContext(ctx, q, instanceID, win.StartKey, win.EndKey)
	if err != nil {
		return nil, effectiveBucket, win, err
	}
	defer rows.Close()
	pts, err := scanTrendPoints(rows)
	return pts, effectiveBucket, win, err
}

func scanTrendPoints(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]realtime.TrafficTrendPoint, error) {
	out := make([]realtime.TrafficTrendPoint, 0)
	for rows.Next() {
		var pt realtime.TrafficTrendPoint
		if err := rows.Scan(&pt.Time, &pt.Upload, &pt.Download); err != nil {
			return nil, err
		}
		out = append(out, pt)
	}
	return out, rows.Err()
}
