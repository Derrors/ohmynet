// Package query 实现 traffic.db 只读查询仓储层，包含事实表自动路由、全维度统计、
// 规则链流向 DAG 构建、时序趋势分桶（含本地时区日桶对齐）及 GeoIP 数组/结构归一化。
//
// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/shared/utils/fact-table-routing.ts
//   - apps/collector/src/database/repositories/base.repository.ts
package query

import (
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
)

const (
	// SixHoursMS 为事实表分钟/小时自动切换阈值（6 小时），与 neko-master 一致。
	SixHoursMS int64 = 6 * 60 * 60 * 1000
	// TwoHoursMS 为分片查询短窗口阈值（2 小时）。
	TwoHoursMS int64 = 2 * 60 * 60 * 1000
	// DayMS 为 1 天毫秒数。
	DayMS int64 = 24 * 60 * 60 * 1000
	// DefaultMinuteRetentionDays 默认分钟明细保留天数。
	DefaultMinuteRetentionDays = 7
)

var (
	// ErrInvalidTimeRange 表示时间范围参数不完整或格式非法。
	ErrInvalidTimeRange = errors.New("invalid time range")
)

// TimeRange 表示经过校验的查询时间窗口。
type TimeRange struct {
	Start  string
	End    string
	Active bool
}

// FactTableSpec 描述单次事实表查询的目标表、时间列名与起止键。
type FactTableSpec struct {
	Table    string
	TimeCol  string
	StartKey string
	EndKey   string
}

// Router 封装可并发安全更新的分钟保留天数配置与事实表路由算法。
type Router struct {
	minuteRetentionDays atomic.Int64
	clock               func() time.Time
}

// NewRouter 创建事实表路由器（默认分钟保留 7 天）。
func NewRouter(clock func() time.Time) *Router {
	if clock == nil {
		clock = time.Now
	}
	r := &Router{clock: clock}
	r.minuteRetentionDays.Store(DefaultMinuteRetentionDays)
	return r
}

// SetMinuteRetentionDays 更新当前生效的分钟表保留天数（非法值 <=0 忽略，与 neko-master 一致）。
func (r *Router) SetMinuteRetentionDays(days int) {
	if days > 0 {
		r.minuteRetentionDays.Store(int64(days))
	}
}

// GetMinuteRetentionDays 返回当前分钟表保留天数。
func (r *Router) GetMinuteRetentionDays() int {
	return int(r.minuteRetentionDays.Load())
}

// IsBeforeMinuteRetention 判断 startMS 是否早于分钟明细保留窗口（意味着分钟表行已被保留清理任务删除）。
func (r *Router) IsBeforeMinuteRetention(startMS, nowMS int64) bool {
	if nowMS <= 0 {
		nowMS = r.clock().UTC().UnixMilli()
	}
	return startMS < nowMS-r.minuteRetentionDays.Load()*DayMS
}

// ShouldUseHourlyTables 判断给定范围是否应查询小时级表：
// 范围跨度 > 6 小时，或起始时间早于分钟表保留窗口时返回 true。
func (r *Router) ShouldUseHourlyTables(startMS, endMS, nowMS int64) bool {
	if endMS-startMS > SixHoursMS {
		return true
	}
	return r.IsBeforeMinuteRetention(startMS, nowMS)
}

// ParseISO8601 解析常见 ISO 8601 / RFC3339 时间字符串（含无时区 UTC 桶键）。
func ParseISO8601(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, ErrInvalidTimeRange
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999Z0700",
		"2006-01-02T15:04:05Z0700",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, ErrInvalidTimeRange
}

// ParseTimeRange 校验 HTTP 查询参数中的 start/end 组合（与 neko-master stats.controller.ts 保持一致）。
func ParseTimeRange(start, end string) (TimeRange, error) {
	start = strings.TrimSpace(start)
	end = strings.TrimSpace(end)
	if start == "" && end == "" {
		return TimeRange{Active: false}, nil
	}
	if start == "" || end == "" {
		return TimeRange{}, errors.New("both start and end must be provided together")
	}
	st, err := ParseISO8601(start)
	if err != nil {
		return TimeRange{}, errors.New("invalid time range format, expected ISO datetime")
	}
	et, err := ParseISO8601(end)
	if err != nil {
		return TimeRange{}, errors.New("invalid time range format, expected ISO datetime")
	}
	if st.After(et) {
		return TimeRange{}, errors.New("start must be less than or equal to end")
	}
	return TimeRange{
		Start:  st.UTC().Format(time.RFC3339Nano),
		End:    et.UTC().Format(time.RFC3339Nano),
		Active: true,
	}, nil
}

// ParseMinuteRange 解析起止时间字符串为分钟键对；若任一为空或非法或 start > end 则返回 ok=false。
func ParseMinuteRange(start, end string) (startMinute, endMinute string, startTime, endTime time.Time, ok bool) {
	if strings.TrimSpace(start) == "" || strings.TrimSpace(end) == "" {
		return "", "", time.Time{}, time.Time{}, false
	}
	st, err := ParseISO8601(start)
	if err != nil {
		return "", "", time.Time{}, time.Time{}, false
	}
	et, err := ParseISO8601(end)
	if err != nil {
		return "", "", time.Time{}, time.Time{}, false
	}
	if st.After(et) {
		return "", "", time.Time{}, time.Time{}, false
	}
	return normalize.ToMinuteKey(st), normalize.ToMinuteKey(et), st, et, true
}

// ResolveFactTable 为维度事实表选择 hourly_dim_stats 或 minute_dim_stats。
func (r *Router) ResolveFactTable(startTime, endTime time.Time) FactTableSpec {
	nowMS := r.clock().UTC().UnixMilli()
	if r.ShouldUseHourlyTables(startTime.UnixMilli(), endTime.UnixMilli(), nowMS) {
		return FactTableSpec{
			Table:    "hourly_dim_stats",
			TimeCol:  "hour",
			StartKey: normalize.ToHourKey(startTime),
			EndKey:   normalize.ToHourKey(endTime),
		}
	}
	return FactTableSpec{
		Table:    "minute_dim_stats",
		TimeCol:  "minute",
		StartKey: normalize.ToMinuteKey(startTime),
		EndKey:   normalize.ToMinuteKey(endTime),
	}
}

// ResolveCountryFactTable 为国家事实表选择 hourly_country_stats 或 minute_country_stats。
func (r *Router) ResolveCountryFactTable(startTime, endTime time.Time) FactTableSpec {
	spec := r.ResolveFactTable(startTime, endTime)
	if spec.Table == "hourly_dim_stats" {
		spec.Table = "hourly_country_stats"
	} else {
		spec.Table = "minute_country_stats"
	}
	return spec
}

// ResolveFactTableSplit 将超过 2 小时且跨越当前小时的查询拆分为「已完成小时段 + 当前小时分钟尾段」。
func (r *Router) ResolveFactTableSplit(startTime, endTime time.Time) []FactTableSpec {
	rangeMS := endTime.UnixMilli() - startTime.UnixMilli()
	if rangeMS <= TwoHoursMS && !r.IsBeforeMinuteRetention(startTime.UnixMilli(), r.clock().UTC().UnixMilli()) {
		return []FactTableSpec{{
			Table:    "minute_dim_stats",
			TimeCol:  "minute",
			StartKey: normalize.ToMinuteKey(startTime),
			EndKey:   normalize.ToMinuteKey(endTime),
		}}
	}

	now := r.clock().UTC()
	currentHourStart := time.Date(now.Year(), now.Month(), now.Day(), now.Hour(), 0, 0, 0, time.UTC)

	if endTime.Before(currentHourStart) {
		return []FactTableSpec{{
			Table:    "hourly_dim_stats",
			TimeCol:  "hour",
			StartKey: normalize.ToHourKey(startTime),
			EndKey:   normalize.ToHourKey(endTime),
		}}
	}

	var segs []FactTableSpec
	if startTime.Before(currentHourStart) {
		lastCompletedHour := currentHourStart.Add(-time.Millisecond)
		segs = append(segs, FactTableSpec{
			Table:    "hourly_dim_stats",
			TimeCol:  "hour",
			StartKey: normalize.ToHourKey(startTime),
			EndKey:   normalize.ToHourKey(lastCompletedHour),
		})
	}
	minSegStart := currentHourStart
	if !startTime.Before(currentHourStart) {
		minSegStart = startTime
	}
	segs = append(segs, FactTableSpec{
		Table:    "minute_dim_stats",
		TimeCol:  "minute",
		StartKey: normalize.ToMinuteKey(minSegStart),
		EndKey:   normalize.ToMinuteKey(endTime),
	})
	return segs
}

// ShouldIncludeRealtime 判断给定时间范围是否接近当前时间（默认 120s 宽限），决定是否合并内存实时增量。
func (r *Router) ShouldIncludeRealtime(tr TimeRange) bool {
	if !tr.Active {
		return true
	}
	if tr.End == "" {
		return false
	}
	et, err := ParseISO8601(tr.End)
	if err != nil {
		return false
	}
	return et.UnixMilli() >= r.clock().UTC().UnixMilli()-120_000
}
