package traffic

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
)

// StoredSummary 表示 M6c MCP get_traffic_summary 返回的纯只读流量汇总。
type StoredSummary struct {
	InstanceID        string `json:"instance_id,omitempty"`
	InstanceName      string `json:"instance_name,omitempty"`
	Start             string `json:"start,omitempty"`
	End               string `json:"end,omitempty"`
	TotalUpload       int64  `json:"total_upload"`
	TotalDownload     int64  `json:"total_download"`
	TotalBytes        int64  `json:"total_bytes"`
	TotalConnections  int64  `json:"total_connections"`
	UniqueDomains     int64  `json:"unique_domains"`
	UniqueIPs         int64  `json:"unique_ips"`
	ActiveConnections int    `json:"active_connections"`
}

// StoredTopItem 表示 M6c MCP get_traffic_top 的单条排行项。
type StoredTopItem struct {
	Key              string         `json:"key"`
	Label            string         `json:"label,omitempty"`
	TotalUpload      int64          `json:"total_upload"`
	TotalDownload    int64          `json:"total_download"`
	TotalBytes       int64          `json:"total_bytes"`
	TotalConnections int64          `json:"total_connections"`
	LastSeen         string         `json:"last_seen,omitempty"`
	Extra            map[string]any `json:"extra,omitempty"`
}

// StoredTopResult 表示 M6c MCP get_traffic_top 返回结果。
type StoredTopResult struct {
	InstanceID   string          `json:"instance_id,omitempty"`
	InstanceName string          `json:"instance_name,omitempty"`
	Dimension    string          `json:"dimension"`
	Start        string          `json:"start,omitempty"`
	End          string          `json:"end,omitempty"`
	Total        int             `json:"total"`
	Items        []StoredTopItem `json:"items"`
}

// StoredTrendResult 表示 M6c MCP get_traffic_trend 返回结果。
type StoredTrendResult struct {
	InstanceID    string                       `json:"instance_id,omitempty"`
	InstanceName  string                       `json:"instance_name,omitempty"`
	Start         string                       `json:"start,omitempty"`
	End           string                       `json:"end,omitempty"`
	BucketMinutes int                          `json:"bucket_minutes"`
	Points        []realtime.TrafficTrendPoint `json:"points"`
}

// GetSummaryStored 供 M6c MCP 只读工具查询时间范围内的流量总量与连接数（D4：纯读 SQLite 与内存增量，零网络 I/O）。
func (s *Service) GetSummaryStored(ctx context.Context, instanceRef string, from, to *time.Time) (*StoredSummary, error) {
	tr, startStr, endStr := buildStoredTimeRange(from, to)
	inst, err := s.ResolveInstance(ctx, instanceRef)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) && strings.TrimSpace(instanceRef) == "" {
			return &StoredSummary{Start: startStr, End: endStr}, nil
		}
		return nil, err
	}
	sum, err := s.GetSummary(ctx, inst, tr)
	if err != nil {
		return nil, err
	}
	return &StoredSummary{
		InstanceID:        inst.ID,
		InstanceName:      inst.Name,
		Start:             startStr,
		End:               endStr,
		TotalUpload:       sum.TotalUpload,
		TotalDownload:     sum.TotalDownload,
		TotalBytes:        sum.TotalUpload + sum.TotalDownload,
		TotalConnections:  sum.TotalConnections,
		UniqueDomains:     int64(sum.TotalDomains),
		UniqueIPs:         int64(sum.TotalIPs),
		ActiveConnections: sum.ActiveConnections,
	}, nil
}

// GetTopStored 供 M6c MCP 只读工具按维度查询 Top N 排行（D4：纯读 SQLite 与内存增量，零网络 I/O）。
func (s *Service) GetTopStored(ctx context.Context, instanceRef, dimension string, from, to *time.Time, limit int) (*StoredTopResult, error) {
	dim := strings.ToLower(strings.TrimSpace(dimension))
	if limit < 1 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	tr, startStr, endStr := buildStoredTimeRange(from, to)
	inst, err := s.ResolveInstance(ctx, instanceRef)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) && strings.TrimSpace(instanceRef) == "" {
			return &StoredTopResult{
				Dimension: dim,
				Start:     startStr,
				End:       endStr,
				Items:     []StoredTopItem{},
			}, nil
		}
		return nil, err
	}

	res := &StoredTopResult{
		InstanceID:   inst.ID,
		InstanceName: inst.Name,
		Dimension:    dim,
		Start:        startStr,
		End:          endStr,
		Items:        []StoredTopItem{},
	}

	switch dim {
	case "domain":
		page, qErr := s.GetDomainsPaginated(ctx, inst.ID, tr, realtime.PageOptions{
			Offset:    0,
			Limit:     limit,
			SortBy:    "totalDownload",
			SortOrder: "desc",
		})
		if qErr != nil {
			return nil, qErr
		}
		res.Total = page.Total
		for _, d := range page.Data {
			res.Items = append(res.Items, StoredTopItem{
				Key:              d.Domain,
				TotalUpload:      d.TotalUpload,
				TotalDownload:    d.TotalDownload,
				TotalBytes:       d.TotalUpload + d.TotalDownload,
				TotalConnections: d.TotalConnections,
				LastSeen:         d.LastSeen,
				Extra: map[string]any{
					"own_service": d.OwnService,
					"rules":       d.Rules,
					"chains":      d.Chains,
				},
			})
		}

	case "ip":
		page, qErr := s.GetIPsPaginated(ctx, inst.ID, tr, realtime.PageOptions{
			Offset:    0,
			Limit:     limit,
			SortBy:    "totalDownload",
			SortOrder: "desc",
		})
		if qErr != nil {
			return nil, qErr
		}
		res.Total = page.Total
		for _, item := range page.Data {
			extra := map[string]any{}
			if item.ASN != "" {
				extra["asn"] = item.ASN
			}
			if item.GeoIP != nil {
				extra["country_code"] = item.GeoIP.CountryCode
				extra["country_name"] = item.GeoIP.CountryName
				if item.GeoIP.City != "" {
					extra["city"] = item.GeoIP.City
				}
			}
			res.Items = append(res.Items, StoredTopItem{
				Key:              item.IP,
				TotalUpload:      item.TotalUpload,
				TotalDownload:    item.TotalDownload,
				TotalBytes:       item.TotalUpload + item.TotalDownload,
				TotalConnections: item.TotalConnections,
				LastSeen:         item.LastSeen,
				Extra:            extra,
			})
		}

	case "device":
		rows, qErr := s.GetDeviceStats(ctx, inst.ID, tr, limit)
		if qErr != nil {
			return nil, qErr
		}
		res.Total = len(rows)
		for _, item := range rows {
			res.Items = append(res.Items, StoredTopItem{
				Key:              item.SourceIP,
				TotalUpload:      item.TotalUpload,
				TotalDownload:    item.TotalDownload,
				TotalBytes:       item.TotalUpload + item.TotalDownload,
				TotalConnections: item.TotalConnections,
				LastSeen:         item.LastSeen,
			})
		}

	case "proxy":
		rows, qErr := s.GetProxyStats(ctx, inst.ID, tr)
		if qErr != nil {
			return nil, qErr
		}
		res.Total = len(rows)
		if len(rows) > limit {
			rows = rows[:limit]
		}
		for _, item := range rows {
			res.Items = append(res.Items, StoredTopItem{
				Key:              item.Chain,
				TotalUpload:      item.TotalUpload,
				TotalDownload:    item.TotalDownload,
				TotalBytes:       item.TotalUpload + item.TotalDownload,
				TotalConnections: item.TotalConnections,
				LastSeen:         item.LastSeen,
			})
		}

	case "rule":
		rows, qErr := s.GetRuleStats(ctx, inst.ID, tr)
		if qErr != nil {
			return nil, qErr
		}
		res.Total = len(rows)
		if len(rows) > limit {
			rows = rows[:limit]
		}
		for _, item := range rows {
			extra := map[string]any{}
			if item.FinalProxy != "" {
				extra["final_proxy"] = item.FinalProxy
			}
			res.Items = append(res.Items, StoredTopItem{
				Key:              item.Rule,
				TotalUpload:      item.TotalUpload,
				TotalDownload:    item.TotalDownload,
				TotalBytes:       item.TotalUpload + item.TotalDownload,
				TotalConnections: item.TotalConnections,
				LastSeen:         item.LastSeen,
				Extra:            extra,
			})
		}

	case "country":
		rows, qErr := s.GetCountryStats(ctx, inst.ID, tr, limit)
		if qErr != nil {
			return nil, qErr
		}
		res.Total = len(rows)
		for _, item := range rows {
			res.Items = append(res.Items, StoredTopItem{
				Key:              item.Country,
				Label:            item.CountryName,
				TotalUpload:      item.TotalUpload,
				TotalDownload:    item.TotalDownload,
				TotalBytes:       item.TotalUpload + item.TotalDownload,
				TotalConnections: item.TotalConnections,
				LastSeen:         item.LastSeen,
				Extra: map[string]any{
					"continent": item.Continent,
				},
			})
		}

	default:
		return nil, fmt.Errorf("unsupported traffic top dimension %q", dimension)
	}

	return res, nil
}

// GetTrendStored 供 M6c MCP 只读工具查询时间范围内的流量趋势（自动选择分桶粒度，零网络 I/O）。
func (s *Service) GetTrendStored(ctx context.Context, instanceRef string, from, to *time.Time) (*StoredTrendResult, error) {
	now := s.clock().UTC()
	endTime := now
	if to != nil && !to.IsZero() {
		endTime = to.UTC()
	}
	startTime := endTime.Add(-24 * time.Hour)
	if from != nil && !from.IsZero() {
		startTime = from.UTC()
	}
	dur := endTime.Sub(startTime)
	if dur < time.Minute {
		dur = time.Minute
	}
	minutes := int(math.Ceil(dur.Minutes()))
	bucketMinutes := chooseAutoTrendBucketMinutes(dur)

	tr, startStr, endStr := buildStoredTimeRange(&startTime, &endTime)
	inst, err := s.ResolveInstance(ctx, instanceRef)
	if err != nil {
		if errors.Is(err, ErrInstanceNotFound) && strings.TrimSpace(instanceRef) == "" {
			return &StoredTrendResult{
				Start:         startStr,
				End:           endStr,
				BucketMinutes: bucketMinutes,
				Points:        []realtime.TrafficTrendPoint{},
			}, nil
		}
		return nil, err
	}

	points, err := s.GetTrafficTrendAggregated(ctx, inst.ID, tr, minutes, bucketMinutes, 0)
	if err != nil {
		return nil, err
	}
	effectiveBucket := bucketMinutes
	if len(points) > 0 && points[0].BucketMinutes > 0 {
		effectiveBucket = points[0].BucketMinutes
	}
	return &StoredTrendResult{
		InstanceID:    inst.ID,
		InstanceName:  inst.Name,
		Start:         startStr,
		End:           endStr,
		BucketMinutes: effectiveBucket,
		Points:        points,
	}, nil
}

func buildStoredTimeRange(from, to *time.Time) (query.TimeRange, string, string) {
	if (from == nil || from.IsZero()) && (to == nil || to.IsZero()) {
		return query.TimeRange{Active: false}, "", ""
	}
	var startStr, endStr string
	if from != nil && !from.IsZero() {
		startStr = from.UTC().Format(time.RFC3339)
	}
	if to != nil && !to.IsZero() {
		endStr = to.UTC().Format(time.RFC3339)
	}
	return query.TimeRange{
		Start:  startStr,
		End:    endStr,
		Active: startStr != "" && endStr != "",
	}, startStr, endStr
}

func chooseAutoTrendBucketMinutes(dur time.Duration) int {
	switch {
	case dur <= 2*time.Hour:
		return 1
	case dur <= 6*time.Hour:
		return 2
	case dur <= 12*time.Hour:
		return 5
	case dur <= 48*time.Hour:
		return 15
	default:
		return 60
	}
}
