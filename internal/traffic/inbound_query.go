package traffic

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/query"
)

// InboundSummaryResponse 为 GET /api/traffic/inbound/summary 的响应结构。
type InboundSummaryResponse struct {
	query.InboundSummaryResult
	OverlapNote         string `json:"overlap_note"`
	RetentionMinuteDays int    `json:"retention_minute_days"`
	RetentionHourlyDays int    `json:"retention_hourly_days"`
}

// InboundTrendResponse 为 GET /api/traffic/inbound/trend 的响应结构。
type InboundTrendResponse struct {
	Granularity         string                          `json:"granularity"`
	Start               string                          `json:"start"`
	End                 string                          `json:"end"`
	Scope               string                          `json:"scope"`
	RetentionMinuteDays int                             `json:"retention_minute_days"`
	RetentionHourlyDays int                             `json:"retention_hourly_days"`
	RoutePoints         []query.InboundRouteTrendPoint  `json:"route_points"`
	TunnelPoints        []query.InboundTunnelTrendPoint `json:"tunnel_points"`
}

// InboundRouteItem 为 GET /api/traffic/inbound/routes 的单条路由统计视图（展示名实时从 PocketBase 解析）。
type InboundRouteItem struct {
	RouteID      string `json:"route_id"`
	ExposureID   string `json:"exposure_id,omitempty"`
	ListenerType string `json:"listener_type"`
	Unmatched    bool   `json:"unmatched,omitempty"`
	RouteLabel   string `json:"route_label,omitempty"`
	ExposureName string `json:"exposure_name,omitempty"`
	Strategy     string `json:"strategy,omitempty"`
	Deleted      bool   `json:"deleted,omitempty"`
	query.InboundRouteMetrics
}

// InboundRoutesResponse 为 GET /api/traffic/inbound/routes 的响应结构。
type InboundRoutesResponse struct {
	Granularity         string             `json:"granularity"`
	Start               string             `json:"start"`
	End                 string             `json:"end"`
	RetentionMinuteDays int                `json:"retention_minute_days"`
	RetentionHourlyDays int                `json:"retention_hourly_days"`
	Total               int                `json:"total"`
	Items               []InboundRouteItem `json:"items"`
}

// InboundExposureItem 为按 Exposure 聚合且拆分 direct/frp 监听类型的统计视图（供服务暴露页与入站页使用）。
type InboundExposureItem struct {
	ExposureID   string                    `json:"exposure_id"`
	ExposureName string                    `json:"exposure_name,omitempty"`
	Hostname     string                    `json:"hostname,omitempty"`
	Strategy     string                    `json:"strategy,omitempty"`
	Deleted      bool                      `json:"deleted,omitempty"`
	Total        query.InboundRouteMetrics `json:"total"`
	Direct       query.InboundRouteMetrics `json:"direct"`
	FRP          query.InboundRouteMetrics `json:"frp"`
}

// InboundExposuresResponse 为 GET /api/traffic/inbound/exposures 的响应结构。
type InboundExposuresResponse struct {
	Granularity         string                `json:"granularity"`
	Start               string                `json:"start"`
	End                 string                `json:"end"`
	RetentionMinuteDays int                   `json:"retention_minute_days"`
	RetentionHourlyDays int                   `json:"retention_hourly_days"`
	Total               int                   `json:"total"`
	Items               []InboundExposureItem `json:"items"`
}

// InboundTunnelItem 为 GET /api/traffic/inbound/tunnels 的单条隧道代理统计视图（含 XTCP p2p_not_counted 标记）。
type InboundTunnelItem struct {
	ServerID      string `json:"server_id"`
	ServerName    string `json:"server_name,omitempty"`
	ServerDeleted bool   `json:"server_deleted,omitempty"`
	ProxyID       string `json:"proxy_id,omitempty"`
	ProxyName     string `json:"proxy_name"`
	ProxyType     string `json:"proxy_type"`
	Deleted       bool   `json:"deleted,omitempty"`
	P2PNotCounted bool   `json:"p2p_not_counted,omitempty"`
	WireBytesNote bool   `json:"wire_bytes_note,omitempty"`
	query.InboundTunnelMetrics
}

// InboundTunnelsResponse 为 GET /api/traffic/inbound/tunnels 的响应结构。
type InboundTunnelsResponse struct {
	Granularity         string              `json:"granularity"`
	Start               string              `json:"start"`
	End                 string              `json:"end"`
	RetentionMinuteDays int                 `json:"retention_minute_days"`
	RetentionHourlyDays int                 `json:"retention_hourly_days"`
	Total               int                 `json:"total"`
	Items               []InboundTunnelItem `json:"items"`
}

// GetInboundSummary 查询窗口内的入站总览（路由层与隧道层严格分开）。
func (s *Service) GetInboundSummary(ctx context.Context, start, end, window, granularity string) (InboundSummaryResponse, error) {
	win, err := s.repo.ResolveInboundWindow(start, end, window, granularity)
	if err != nil {
		return InboundSummaryResponse{}, err
	}
	var res query.InboundSummaryResult
	if err := s.withReadTx(ctx, func(qCtx context.Context, txRepo *query.Repository) error {
		var qErr error
		res, qErr = txRepo.GetInboundSummary(qCtx, win)
		return qErr
	}); err != nil {
		return InboundSummaryResponse{}, err
	}
	minDays, hourDays := s.repo.GetInboundRetentionDays()
	return InboundSummaryResponse{
		InboundSummaryResult: res,
		OverlapNote:          "strategy=frp exposures appear in both route (listener=frp) and tunnel views; do not sum them.",
		RetentionMinuteDays:  minDays,
		RetentionHourlyDays:  hourDays,
	}, nil
}

// GetInboundTrend 查询窗口内的入站分钟或小时趋势。
func (s *Service) GetInboundTrend(ctx context.Context, scope, id, listener, start, end, window, granularity string) (InboundTrendResponse, error) {
	win, err := s.repo.ResolveInboundWindow(start, end, window, granularity)
	if err != nil {
		return InboundTrendResponse{}, err
	}
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" {
		scope = "all"
	}
	listener = strings.ToLower(strings.TrimSpace(listener))
	id = strings.TrimSpace(id)
	minDays, hourDays := s.repo.GetInboundRetentionDays()

	resp := InboundTrendResponse{
		Granularity:         win.Granularity,
		Start:               win.Start.UTC().Format(time.RFC3339),
		End:                 win.End.UTC().Format(time.RFC3339),
		Scope:               scope,
		RetentionMinuteDays: minDays,
		RetentionHourlyDays: hourDays,
		RoutePoints:         []query.InboundRouteTrendPoint{},
		TunnelPoints:        []query.InboundTunnelTrendPoint{},
	}

	if err := s.withReadTx(ctx, func(qCtx context.Context, txRepo *query.Repository) error {
		switch scope {
		case "all":
			rp, err := txRepo.QueryInboundRouteTrend(qCtx, win, "", "", listener)
			if err != nil {
				return err
			}
			tp, err := txRepo.QueryInboundTunnelTrend(qCtx, win, "", "")
			if err != nil {
				return err
			}
			resp.RoutePoints = rp
			resp.TunnelPoints = tp
		case "route":
			rp, err := txRepo.QueryInboundRouteTrend(qCtx, win, id, "", listener)
			if err != nil {
				return err
			}
			resp.RoutePoints = rp
		case "exposure":
			rp, err := txRepo.QueryInboundRouteTrend(qCtx, win, "", id, listener)
			if err != nil {
				return err
			}
			resp.RoutePoints = rp
		case "tunnel":
			tp, err := txRepo.QueryInboundTunnelTrend(qCtx, win, id, "")
			if err != nil {
				return err
			}
			resp.TunnelPoints = tp
		default:
			return query.ErrInboundInvalidQuery
		}
		return nil
	}); err != nil {
		return resp, err
	}
	return resp, nil
}

// GetInboundRoutes 查询按 (route_id, exposure_id, listener_type) 聚合的入站路由列表。
func (s *Service) GetInboundRoutes(ctx context.Context, routeID, exposureID, listener, start, end, window, granularity string, includeUnmatched bool, limit int) (InboundRoutesResponse, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	win, err := s.repo.ResolveInboundWindow(start, end, window, granularity)
	if err != nil {
		return InboundRoutesResponse{}, err
	}
	lim, err := query.ValidateInboundLimit(limit)
	if err != nil {
		return InboundRoutesResponse{}, err
	}

	var rows []query.InboundRouteRow
	if err := s.withReadTx(qCtx, func(txCtx context.Context, txRepo *query.Repository) error {
		var qErr error
		rows, qErr = txRepo.QueryInboundRouteStats(txCtx, win, strings.TrimSpace(routeID), strings.TrimSpace(exposureID), strings.ToLower(strings.TrimSpace(listener)), includeUnmatched, lim)
		return qErr
	}); err != nil {
		return InboundRoutesResponse{}, err
	}
	labels := s.resolveInboundLabels(qCtx)

	items := make([]InboundRouteItem, 0, len(rows))
	for _, r := range rows {
		item := InboundRouteItem{
			RouteID:             r.RouteID,
			ExposureID:          r.ExposureID,
			ListenerType:        r.ListenerType,
			Unmatched:           r.RouteID == "",
			InboundRouteMetrics: r.InboundRouteMetrics,
		}
		if r.RouteID != "" {
			if lbl, ok := labels.Routes[r.RouteID]; ok {
				item.RouteLabel = lbl.Hostname
				item.ExposureName = lbl.ExposureName
				item.Strategy = lbl.Strategy
			} else {
				item.Deleted = true
			}
		}
		if item.ExposureName == "" && r.ExposureID != "" {
			if expLbl, ok := labels.Exposures[r.ExposureID]; ok {
				item.ExposureName = expLbl.ExposureName
				if item.RouteLabel == "" {
					item.RouteLabel = expLbl.Hostname
				}
				if item.Strategy == "" {
					item.Strategy = expLbl.Strategy
				}
			}
		}
		items = append(items, item)
	}

	minDays, hourDays := s.repo.GetInboundRetentionDays()
	return InboundRoutesResponse{
		Granularity:         win.Granularity,
		Start:               win.Start.UTC().Format(time.RFC3339),
		End:                 win.End.UTC().Format(time.RFC3339),
		RetentionMinuteDays: minDays,
		RetentionHourlyDays: hourDays,
		Total:               len(items),
		Items:               items,
	}, nil
}

// GetInboundExposures 查询按 Exposure 聚合且拆分 direct/frp 的入站统计列表。
func (s *Service) GetInboundExposures(ctx context.Context, exposureID, start, end, window, granularity string, limit int) (InboundExposuresResponse, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	win, err := s.repo.ResolveInboundWindow(start, end, window, granularity)
	if err != nil {
		return InboundExposuresResponse{}, err
	}
	lim, err := query.ValidateInboundLimit(limit)
	if err != nil {
		return InboundExposuresResponse{}, err
	}

	// 查询所有非空 exposure_id 行（聚合到 exposure 维度后再截断 limit）
	var rows []query.InboundRouteRow
	if err := s.withReadTx(qCtx, func(txCtx context.Context, txRepo *query.Repository) error {
		var qErr error
		rows, qErr = txRepo.QueryInboundRouteStats(txCtx, win, "", strings.TrimSpace(exposureID), "", false, 0)
		return qErr
	}); err != nil {
		return InboundExposuresResponse{}, err
	}
	labels := s.resolveInboundLabels(qCtx)

	byExp := make(map[string]*InboundExposureItem)
	for _, r := range rows {
		eid := strings.TrimSpace(r.ExposureID)
		if eid == "" {
			continue
		}
		item, ok := byExp[eid]
		if !ok {
			item = &InboundExposureItem{ExposureID: eid}
			if lbl, found := labels.Exposures[eid]; found {
				item.ExposureName = lbl.ExposureName
				item.Hostname = lbl.Hostname
				item.Strategy = lbl.Strategy
			} else {
				item.Deleted = true
			}
			byExp[eid] = item
		}
		item.Total.Add(r.InboundRouteMetrics)
		if r.ListenerType == "frp" {
			item.FRP.Add(r.InboundRouteMetrics)
		} else {
			item.Direct.Add(r.InboundRouteMetrics)
		}
	}

	items := make([]InboundExposureItem, 0, len(byExp))
	for _, it := range byExp {
		items = append(items, *it)
	}
	sort.Slice(items, func(i, j int) bool {
		ti := items[i].Total.BytesIn + items[i].Total.BytesOut + items[i].Total.WSBytesIn + items[i].Total.WSBytesOut
		tj := items[j].Total.BytesIn + items[j].Total.BytesOut + items[j].Total.WSBytesIn + items[j].Total.WSBytesOut
		if ti != tj {
			return ti > tj
		}
		if items[i].Total.Requests != items[j].Total.Requests {
			return items[i].Total.Requests > items[j].Total.Requests
		}
		return items[i].ExposureID < items[j].ExposureID
	})
	if len(items) > lim {
		items = items[:lim]
	}

	minDays, hourDays := s.repo.GetInboundRetentionDays()
	return InboundExposuresResponse{
		Granularity:         win.Granularity,
		Start:               win.Start.UTC().Format(time.RFC3339),
		End:                 win.End.UTC().Format(time.RFC3339),
		RetentionMinuteDays: minDays,
		RetentionHourlyDays: hourDays,
		Total:               len(items),
		Items:               items,
	}, nil
}

// GetInboundTunnels 查询按 (server_id, proxy_name, proxy_type) 聚合的 frpc 隧道入站统计列表。
// 对 XTCP 代理（含无计数行的已配置 XTCP 代理）统一标注 p2p_not_counted=true。
func (s *Service) GetInboundTunnels(ctx context.Context, serverID, proxyName, start, end, window, granularity string, limit int) (InboundTunnelsResponse, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	win, err := s.repo.ResolveInboundWindow(start, end, window, granularity)
	if err != nil {
		return InboundTunnelsResponse{}, err
	}
	lim, err := query.ValidateInboundLimit(limit)
	if err != nil {
		return InboundTunnelsResponse{}, err
	}

	sidFilter := strings.TrimSpace(serverID)
	pnameFilter := strings.TrimSpace(proxyName)
	var rows []query.InboundTunnelRow
	if err := s.withReadTx(qCtx, func(txCtx context.Context, txRepo *query.Repository) error {
		var qErr error
		rows, qErr = txRepo.QueryInboundTunnelStats(txCtx, win, sidFilter, pnameFilter, lim)
		return qErr
	}); err != nil {
		return InboundTunnelsResponse{}, err
	}
	labels := s.resolveInboundLabels(qCtx)

	seen := make(map[string]bool, len(rows))
	items := make([]InboundTunnelItem, 0, len(rows))
	for _, r := range rows {
		key := r.ServerID + "\x00" + r.ProxyName
		seen[key] = true
		item := InboundTunnelItem{
			ServerID:             r.ServerID,
			ProxyName:            r.ProxyName,
			ProxyType:            r.ProxyType,
			P2PNotCounted:        strings.EqualFold(r.ProxyType, "xtcp"),
			InboundTunnelMetrics: r.InboundTunnelMetrics,
		}
		if sName, ok := labels.Servers[r.ServerID]; ok {
			item.ServerName = sName
		} else if r.ServerID != "unknown" {
			item.ServerDeleted = true
		}
		if pLbl, ok := labels.Proxies[key]; ok {
			item.ProxyID = pLbl.ProxyID
			item.WireBytesNote = pLbl.Encrypted || pLbl.Compressed
		} else {
			item.Deleted = true
		}
		items = append(items, item)
	}

	// 补齐已配置但无 workConn 计数行的 XTCP 代理，确保 API 与页面始终带 p2p_not_counted=true 标注。
	for _, p := range labels.AllProxies {
		if !strings.EqualFold(p.ProxyType, "xtcp") {
			continue
		}
		if sidFilter != "" && p.ServerID != sidFilter {
			continue
		}
		if pnameFilter != "" && p.ProxyName != pnameFilter {
			continue
		}
		key := p.ServerID + "\x00" + p.ProxyName
		if seen[key] {
			continue
		}
		seen[key] = true
		items = append(items, InboundTunnelItem{
			ServerID:      p.ServerID,
			ServerName:    p.ServerName,
			ProxyID:       p.ProxyID,
			ProxyName:     p.ProxyName,
			ProxyType:     "xtcp",
			P2PNotCounted: true,
			WireBytesNote: p.Encrypted || p.Compressed,
		})
	}
	if len(items) > lim {
		items = items[:lim]
	}

	minDays, hourDays := s.repo.GetInboundRetentionDays()
	return InboundTunnelsResponse{
		Granularity:         win.Granularity,
		Start:               win.Start.UTC().Format(time.RFC3339),
		End:                 win.End.UTC().Format(time.RFC3339),
		RetentionMinuteDays: minDays,
		RetentionHourlyDays: hourDays,
		Total:               len(items),
		Items:               items,
	}, nil
}
