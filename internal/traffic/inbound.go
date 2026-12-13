package traffic

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

const (
	// DefaultInboundFlushInterval 为入站原子计数器定时刷盘周期（M7 D4：每 30 秒）。
	DefaultInboundFlushInterval = 30 * time.Second
)

// InboundRouteDrainSource 抽象 ingress 模块的原子计数交换来源（遵守 design §9 模块边界）。
type InboundRouteDrainSource interface {
	DrainInboundStats() []writer.InboundRouteDelta
}

// InboundTunnelDrainSource 抽象 tunnel 模块的原子计数交换来源（遵守 design §9 模块边界）。
type InboundTunnelDrainSource interface {
	DrainInboundStats() []writer.InboundTunnelDelta
}

// InboundRouteLabel 描述在查询时从 PocketBase 动态解析的路由/暴露展示标签（绝不持久化在 traffic.db 中）。
type InboundRouteLabel struct {
	RouteID      string
	Hostname     string
	ExposureID   string
	ExposureName string
	Strategy     string
}

// InboundTunnelLabel 描述在查询时从 PocketBase 动态解析的 frp 服务器/代理展示标签。
type InboundTunnelLabel struct {
	ServerID   string
	ServerName string
	ProxyID    string
	ProxyName  string
	ProxyType  string
	Encrypted  bool
	Compressed bool
}

// InboundLabelSnapshot 为单次入站查询时动态解析的展示名称快照（已删除记录不出现在 map 中，由查询层标为 deleted=true）。
type InboundLabelSnapshot struct {
	Routes     map[string]InboundRouteLabel
	Exposures  map[string]InboundRouteLabel
	Servers    map[string]string
	Proxies    map[string]InboundTunnelLabel // key: serverID + "\x00" + proxyName
	AllProxies []InboundTunnelLabel          // 含 XTCP，确保无 workConn 计数时仍可展示 p2p_not_counted=true
}

// InboundLabelResolver 抽象查询期只读解析展示标签的窄接口（遵守 design §9 模块边界）。
type InboundLabelResolver interface {
	ResolveInboundLabels(ctx context.Context) InboundLabelSnapshot
}

// SetInboundSources 注入 ingress 与 tunnel 的入站计数交换源（由组合根在服务初始化完成后装配）。
func (s *Service) SetInboundSources(routeSrc InboundRouteDrainSource, tunnelSrc InboundTunnelDrainSource) {
	s.inboundMu.Lock()
	s.inboundRouteSrc = routeSrc
	s.inboundTunnelSrc = tunnelSrc
	s.inboundMu.Unlock()
}

// SetInboundLabelResolver 注入查询期展示标签解析器（零出站，仅读本地 PocketBase）。
func (s *Service) SetInboundLabelResolver(resolver InboundLabelResolver) {
	s.inboundMu.Lock()
	s.inboundLabels = resolver
	s.inboundMu.Unlock()
}

func (s *Service) startInboundFlusher(ctx context.Context) {
	s.inboundLoopMu.Lock()
	defer s.inboundLoopMu.Unlock()
	if s.inboundCancel != nil {
		return
	}
	interval := s.inboundFlushInterval
	if interval <= 0 {
		interval = DefaultInboundFlushInterval
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.inboundCancel = cancel
	s.inboundDone = done

	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				flushCtx, fCancel := context.WithTimeout(context.Background(), 10*time.Second)
				if err := s.FlushInboundNow(flushCtx); err != nil {
					s.logger.Warn("periodic inbound traffic flush failed", "error", err)
				}
				fCancel()
			}
		}
	}()
}

func (s *Service) stopInboundFlusher() {
	s.inboundLoopMu.Lock()
	cancel := s.inboundCancel
	done := s.inboundDone
	s.inboundCancel = nil
	s.inboundDone = nil
	s.inboundLoopMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	// M7 D4：退出前强制刷盘一次，确保已停止的 ingress/tunnel 残留计数落盘。
	flushCtx, fCancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := s.FlushInboundNow(flushCtx); err != nil {
		s.logger.Warn("final inbound traffic flush on shutdown failed", "error", err)
	}
	fCancel()
}

// FlushInboundNow 立即以原子交换方式取出 ingress 与 tunnel 增量，并在单事务内同步写入分钟表与小时表（M7 D4）。
func (s *Service) FlushInboundNow(ctx context.Context) error {
	s.inboundMu.RLock()
	routeSrc := s.inboundRouteSrc
	tunnelSrc := s.inboundTunnelSrc
	s.inboundMu.RUnlock()

	var routes []writer.InboundRouteDelta
	if routeSrc != nil {
		routes = routeSrc.DrainInboundStats()
	}
	var tunnels []writer.InboundTunnelDelta
	if tunnelSrc != nil {
		tunnels = tunnelSrc.DrainInboundStats()
	}
	if len(routes) == 0 && len(tunnels) == 0 {
		return nil
	}
	return s.writer.FlushInbound(ctx, s.nowTime(), routes, tunnels)
}

func (s *Service) resolveInboundLabels(ctx context.Context) InboundLabelSnapshot {
	s.inboundMu.RLock()
	resolver := s.inboundLabels
	s.inboundMu.RUnlock()
	if resolver == nil {
		return InboundLabelSnapshot{}
	}
	return resolver.ResolveInboundLabels(ctx)
}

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
	res, err := s.repo.GetInboundSummary(ctx, win)
	if err != nil {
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

	switch scope {
	case "all":
		rp, err := s.repo.QueryInboundRouteTrend(ctx, win, "", "", listener)
		if err != nil {
			return resp, err
		}
		tp, err := s.repo.QueryInboundTunnelTrend(ctx, win, "", "")
		if err != nil {
			return resp, err
		}
		resp.RoutePoints = rp
		resp.TunnelPoints = tp
	case "route":
		rp, err := s.repo.QueryInboundRouteTrend(ctx, win, id, "", listener)
		if err != nil {
			return resp, err
		}
		resp.RoutePoints = rp
	case "exposure":
		rp, err := s.repo.QueryInboundRouteTrend(ctx, win, "", id, listener)
		if err != nil {
			return resp, err
		}
		resp.RoutePoints = rp
	case "tunnel":
		tp, err := s.repo.QueryInboundTunnelTrend(ctx, win, id, "")
		if err != nil {
			return resp, err
		}
		resp.TunnelPoints = tp
	default:
		return resp, query.ErrInboundInvalidQuery
	}
	return resp, nil
}

// GetInboundRoutes 查询按 (route_id, exposure_id, listener_type) 聚合的入站路由列表。
func (s *Service) GetInboundRoutes(ctx context.Context, routeID, exposureID, listener, start, end, window, granularity string, includeUnmatched bool, limit int) (InboundRoutesResponse, error) {
	win, err := s.repo.ResolveInboundWindow(start, end, window, granularity)
	if err != nil {
		return InboundRoutesResponse{}, err
	}
	lim, err := query.ValidateInboundLimit(limit)
	if err != nil {
		return InboundRoutesResponse{}, err
	}

	rows, err := s.repo.QueryInboundRouteStats(ctx, win, strings.TrimSpace(routeID), strings.TrimSpace(exposureID), strings.ToLower(strings.TrimSpace(listener)), includeUnmatched, lim)
	if err != nil {
		return InboundRoutesResponse{}, err
	}
	labels := s.resolveInboundLabels(ctx)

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
	win, err := s.repo.ResolveInboundWindow(start, end, window, granularity)
	if err != nil {
		return InboundExposuresResponse{}, err
	}
	lim, err := query.ValidateInboundLimit(limit)
	if err != nil {
		return InboundExposuresResponse{}, err
	}

	// 查询所有非空 exposure_id 行（聚合到 exposure 维度后再截断 limit）
	rows, err := s.repo.QueryInboundRouteStats(ctx, win, "", strings.TrimSpace(exposureID), "", false, 0)
	if err != nil {
		return InboundExposuresResponse{}, err
	}
	labels := s.resolveInboundLabels(ctx)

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
// 对 XTCP 代理（含无计数行的已配置 XTCP 代理）统一标注 p2p_not_counted=true（M7 D3/D5）。
func (s *Service) GetInboundTunnels(ctx context.Context, serverID, proxyName, start, end, window, granularity string, limit int) (InboundTunnelsResponse, error) {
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
	rows, err := s.repo.QueryInboundTunnelStats(ctx, win, sidFilter, pnameFilter, lim)
	if err != nil {
		return InboundTunnelsResponse{}, err
	}
	labels := s.resolveInboundLabels(ctx)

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

	// 补齐已配置但无 workConn 计数行的 XTCP 代理，确保 API 与页面始终带 p2p_not_counted=true 标注（M7 D5）。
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
