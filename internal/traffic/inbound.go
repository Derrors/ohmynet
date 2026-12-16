package traffic

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/traffic/buffer"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

const (
	// DefaultInboundFlushInterval 为入站原子计数器定时刷盘周期（每 30 秒）。
	DefaultInboundFlushInterval = 30 * time.Second

	inboundDropWarnIntervalMS = int64(30 * time.Second / time.Millisecond)
)

type inboundRouteKey struct {
	routeID      string
	exposureID   string
	listenerType string
}

type inboundTunnelKey struct {
	serverID  string
	proxyName string
	proxyType string
}

type inboundMinuteBucket struct {
	ts      time.Time
	routes  map[inboundRouteKey]writer.InboundRouteDelta
	tunnels map[inboundTunnelKey]writer.InboundTunnelDelta
}

func (b *inboundMinuteBucket) count() int {
	return len(b.routes) + len(b.tunnels)
}

type inboundPendingBuffer struct {
	mu            sync.Mutex
	maxEntries    int
	clock         func() time.Time
	logger        *slog.Logger
	byMinute      map[string]*inboundMinuteBucket
	totalEntries  int
	dropped       atomic.Int64
	lastDropLogMS int64
}

func newInboundPendingBuffer(maxEntries int, clock func() time.Time, logger *slog.Logger) *inboundPendingBuffer {
	if maxEntries <= 0 {
		maxEntries = buffer.DefaultMaxTrafficEntries
	}
	if clock == nil {
		clock = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &inboundPendingBuffer{
		maxEntries: maxEntries,
		clock:      clock,
		logger:     logger,
		byMinute:   make(map[string]*inboundMinuteBucket),
	}
}

func (b *inboundPendingBuffer) SetMaxEntries(maxEntries int) {
	if maxEntries <= 0 {
		maxEntries = buffer.DefaultMaxTrafficEntries
	}
	b.mu.Lock()
	b.maxEntries = maxEntries
	b.enforceCapLocked()
	b.mu.Unlock()
}

func (b *inboundPendingBuffer) Dropped() int64 {
	return b.dropped.Load()
}

func (b *inboundPendingBuffer) PendingEntries() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.totalEntries
}

func (b *inboundPendingBuffer) Add(ts time.Time, routes []writer.InboundRouteDelta, tunnels []writer.InboundTunnelDelta) {
	if len(routes) == 0 && len(tunnels) == 0 {
		return
	}
	if ts.IsZero() {
		ts = b.clock()
	}
	utc := ts.UTC()
	minuteKey := normalize.ToMinuteKey(utc)

	b.mu.Lock()
	defer b.mu.Unlock()
	b.addLocked(minuteKey, utc, routes, tunnels)
	b.enforceCapLocked()
}

func (b *inboundPendingBuffer) Restore(batches []writer.InboundBatch) {
	if len(batches) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, batch := range batches {
		ts := batch.Timestamp
		if ts.IsZero() {
			ts = b.clock()
		}
		utc := ts.UTC()
		minuteKey := normalize.ToMinuteKey(utc)
		b.addLocked(minuteKey, utc, batch.Routes, batch.Tunnels)
	}
	b.enforceCapLocked()
}

func (b *inboundPendingBuffer) addLocked(minuteKey string, utc time.Time, routes []writer.InboundRouteDelta, tunnels []writer.InboundTunnelDelta) {
	var bucket *inboundMinuteBucket
	ensureBucket := func() *inboundMinuteBucket {
		if bucket != nil {
			return bucket
		}
		bucket = b.byMinute[minuteKey]
		if bucket == nil {
			bucket = &inboundMinuteBucket{
				ts:      utc,
				routes:  make(map[inboundRouteKey]writer.InboundRouteDelta),
				tunnels: make(map[inboundTunnelKey]writer.InboundTunnelDelta),
			}
			b.byMinute[minuteKey] = bucket
		}
		return bucket
	}

	for _, r := range routes {
		if r.IsZero() {
			continue
		}
		listener := strings.TrimSpace(r.ListenerType)
		if listener == "" {
			listener = "direct"
		}
		key := inboundRouteKey{
			routeID:      strings.TrimSpace(r.RouteID),
			exposureID:   strings.TrimSpace(r.ExposureID),
			listenerType: listener,
		}
		bk := ensureBucket()
		if cur, ok := bk.routes[key]; ok {
			cur.Requests += r.Requests
			cur.BytesIn += r.BytesIn
			cur.BytesOut += r.BytesOut
			cur.Status2xx += r.Status2xx
			cur.Status3xx += r.Status3xx
			cur.Status4xx += r.Status4xx
			cur.Status5xx += r.Status5xx
			cur.WSUpgrades += r.WSUpgrades
			cur.WSBytesIn += r.WSBytesIn
			cur.WSBytesOut += r.WSBytesOut
			bk.routes[key] = cur
		} else {
			r.RouteID = key.routeID
			r.ExposureID = key.exposureID
			r.ListenerType = key.listenerType
			bk.routes[key] = r
			b.totalEntries++
		}
	}

	for _, tn := range tunnels {
		if tn.IsZero() {
			continue
		}
		serverID := strings.TrimSpace(tn.ServerID)
		if serverID == "" {
			serverID = "unknown"
		}
		proxyName := strings.TrimSpace(tn.ProxyName)
		if proxyName == "" {
			proxyName = "unknown"
		}
		proxyType := strings.ToLower(strings.TrimSpace(tn.ProxyType))
		if proxyType == "" {
			proxyType = "unknown"
		}
		key := inboundTunnelKey{
			serverID:  serverID,
			proxyName: proxyName,
			proxyType: proxyType,
		}
		bk := ensureBucket()
		if cur, ok := bk.tunnels[key]; ok {
			cur.Conns += tn.Conns
			cur.BytesIn += tn.BytesIn
			cur.BytesOut += tn.BytesOut
			bk.tunnels[key] = cur
		} else {
			tn.ServerID = key.serverID
			tn.ProxyName = key.proxyName
			tn.ProxyType = key.proxyType
			bk.tunnels[key] = tn
			b.totalEntries++
		}
	}
}

func (b *inboundPendingBuffer) TakeAll() []writer.InboundBatch {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.byMinute) == 0 {
		return nil
	}
	keys := make([]string, 0, len(b.byMinute))
	for k := range b.byMinute {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]writer.InboundBatch, 0, len(keys))
	for _, k := range keys {
		bk := b.byMinute[k]
		if bk == nil || bk.count() == 0 {
			continue
		}
		batch := writer.InboundBatch{
			Timestamp: bk.ts,
			Routes:    make([]writer.InboundRouteDelta, 0, len(bk.routes)),
			Tunnels:   make([]writer.InboundTunnelDelta, 0, len(bk.tunnels)),
		}
		for _, r := range bk.routes {
			batch.Routes = append(batch.Routes, r)
		}
		for _, tn := range bk.tunnels {
			batch.Tunnels = append(batch.Tunnels, tn)
		}
		out = append(out, batch)
	}
	b.byMinute = make(map[string]*inboundMinuteBucket)
	b.totalEntries = 0
	return out
}

func (b *inboundPendingBuffer) enforceCapLocked() {
	if b.maxEntries <= 0 || b.totalEntries <= b.maxEntries {
		return
	}
	minutes := make([]string, 0, len(b.byMinute))
	for m := range b.byMinute {
		minutes = append(minutes, m)
	}
	sort.Strings(minutes)

	var evicted int64
	var evictedMinutes int
	for len(minutes) > 1 && b.totalEntries > b.maxEntries {
		oldest := minutes[0]
		minutes = minutes[1:]
		bk := b.byMinute[oldest]
		if bk != nil {
			n := bk.count()
			b.totalEntries -= n
			evicted += int64(n)
			evictedMinutes++
		}
		delete(b.byMinute, oldest)
	}

	if b.totalEntries > b.maxEntries && len(minutes) == 1 {
		bk := b.byMinute[minutes[0]]
		if bk != nil {
			excess := b.totalEntries - b.maxEntries
			if len(bk.routes) > 0 && excess > 0 {
				rKeys := make([]inboundRouteKey, 0, len(bk.routes))
				for k := range bk.routes {
					rKeys = append(rKeys, k)
				}
				sort.Slice(rKeys, func(i, j int) bool {
					if rKeys[i].routeID != rKeys[j].routeID {
						return rKeys[i].routeID < rKeys[j].routeID
					}
					if rKeys[i].exposureID != rKeys[j].exposureID {
						return rKeys[i].exposureID < rKeys[j].exposureID
					}
					return rKeys[i].listenerType < rKeys[j].listenerType
				})
				for _, k := range rKeys {
					if excess <= 0 {
						break
					}
					delete(bk.routes, k)
					b.totalEntries--
					excess--
					evicted++
				}
			}
			if len(bk.tunnels) > 0 && excess > 0 {
				tKeys := make([]inboundTunnelKey, 0, len(bk.tunnels))
				for k := range bk.tunnels {
					tKeys = append(tKeys, k)
				}
				sort.Slice(tKeys, func(i, j int) bool {
					if tKeys[i].serverID != tKeys[j].serverID {
						return tKeys[i].serverID < tKeys[j].serverID
					}
					if tKeys[i].proxyName != tKeys[j].proxyName {
						return tKeys[i].proxyName < tKeys[j].proxyName
					}
					return tKeys[i].proxyType < tKeys[j].proxyType
				})
				for _, k := range tKeys {
					if excess <= 0 {
						break
					}
					delete(bk.tunnels, k)
					b.totalEntries--
					excess--
					evicted++
				}
			}
			if bk.count() == 0 {
				delete(b.byMinute, minutes[0])
			}
		}
	}

	if evicted > 0 {
		totalDropped := b.dropped.Add(evicted)
		nowMS := b.clock().UTC().UnixMilli()
		if b.lastDropLogMS == 0 || nowMS-b.lastDropLogMS >= inboundDropWarnIntervalMS {
			b.lastDropLogMS = nowMS
			b.logger.Warn("inbound pending buffer reached hard cap; evicted oldest minute entries",
				"max_entries", b.maxEntries,
				"evicted_entries", evicted,
				"evicted_minutes", evictedMinutes,
				"total_dropped", totalDropped,
				"remaining_entries", b.totalEntries)
		}
	}
}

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

// InboundExposureMeta 表示入站标签解析所需的最小 Exposure 元信息。
type InboundExposureMeta struct {
	ID               string
	ServiceName      string
	Hostname         string
	Strategy         string
	ResolvedStrategy string
}

// InboundRouteMeta 表示入站标签解析所需的最小 ingress 路由元信息。
type InboundRouteMeta struct {
	ID       string
	Hostname string
	OwnedBy  string
}

// InboundTunnelServerMeta 表示入站标签解析所需的最小已发布 frp 服务器元信息。
type InboundTunnelServerMeta struct {
	ID   string
	Name string
}

// InboundTunnelProxyMeta 表示入站标签解析所需的最小已发布 frp 代理元信息。
type InboundTunnelProxyMeta struct {
	ID         string
	Name       string
	ProxyType  string
	Encrypted  bool
	Compressed bool
}

// InboundLabelSources 聚合查询期解析入站展示标签所需的窄只读数据源。
type InboundLabelSources struct {
	ListExposures        func(ctx context.Context) ([]InboundExposureMeta, error)
	ListRoutes           func(ctx context.Context) ([]InboundRouteMeta, error)
	ListPublishedServers func(ctx context.Context) ([]InboundTunnelServerMeta, error)
	ListPublishedProxies func(ctx context.Context, serverID string) ([]InboundTunnelProxyMeta, error)
}

type sourcedInboundLabelResolver struct {
	sources InboundLabelSources
	logger  *slog.Logger
}

// NewInboundLabelResolver 根据窄只读数据源构造入站展示标签解析器。
// 任意子数据源读取失败均会记录 Warn 日志（不静默吞错），同时继续解析其余可用子域的展示标签。
func NewInboundLabelResolver(sources InboundLabelSources, logger *slog.Logger) InboundLabelResolver {
	if logger == nil {
		logger = slog.Default()
	}
	return &sourcedInboundLabelResolver{
		sources: sources,
		logger:  logger,
	}
}

func (r *sourcedInboundLabelResolver) ResolveInboundLabels(ctx context.Context) InboundLabelSnapshot {
	snap := InboundLabelSnapshot{
		Routes:    make(map[string]InboundRouteLabel),
		Exposures: make(map[string]InboundRouteLabel),
		Servers:   make(map[string]string),
		Proxies:   make(map[string]InboundTunnelLabel),
	}
	if r == nil {
		return snap
	}

	if r.sources.ListExposures != nil {
		exps, err := r.sources.ListExposures(ctx)
		if err != nil {
			r.logger.Warn("resolve inbound exposure labels failed", "error", err)
		} else {
			for _, e := range exps {
				name := strings.TrimSpace(e.ServiceName)
				if name == "" {
					name = strings.TrimSpace(e.Hostname)
				}
				strat := strings.TrimSpace(e.ResolvedStrategy)
				if strat == "" {
					strat = strings.TrimSpace(e.Strategy)
				}
				snap.Exposures[e.ID] = InboundRouteLabel{
					ExposureID:   e.ID,
					ExposureName: name,
					Hostname:     strings.TrimSpace(e.Hostname),
					Strategy:     strat,
				}
			}
		}
	}

	if r.sources.ListRoutes != nil {
		routes, err := r.sources.ListRoutes(ctx)
		if err != nil {
			r.logger.Warn("resolve inbound route labels failed", "error", err)
		} else {
			for _, rt := range routes {
				lbl := InboundRouteLabel{
					RouteID:  rt.ID,
					Hostname: strings.TrimSpace(rt.Hostname),
				}
				if strings.HasPrefix(rt.OwnedBy, "exposure:") {
					eid := strings.TrimSpace(strings.TrimPrefix(rt.OwnedBy, "exposure:"))
					lbl.ExposureID = eid
					if expLbl, ok := snap.Exposures[eid]; ok {
						lbl.ExposureName = expLbl.ExposureName
						lbl.Strategy = expLbl.Strategy
					}
				}
				snap.Routes[rt.ID] = lbl
			}
		}
	}

	if r.sources.ListPublishedServers != nil {
		srvs, err := r.sources.ListPublishedServers(ctx)
		if err != nil {
			r.logger.Warn("resolve inbound tunnel server labels failed", "error", err)
		} else {
			for _, srv := range srvs {
				srvName := strings.TrimSpace(srv.Name)
				snap.Servers[srv.ID] = srvName
				if r.sources.ListPublishedProxies == nil {
					continue
				}
				proxies, pErr := r.sources.ListPublishedProxies(ctx, srv.ID)
				if pErr != nil {
					r.logger.Warn("resolve inbound tunnel proxy labels failed", "server_id", srv.ID, "error", pErr)
					continue
				}
				for _, p := range proxies {
					lbl := InboundTunnelLabel{
						ServerID:   srv.ID,
						ServerName: srvName,
						ProxyID:    p.ID,
						ProxyName:  strings.TrimSpace(p.Name),
						ProxyType:  strings.ToLower(strings.TrimSpace(p.ProxyType)),
						Encrypted:  p.Encrypted,
						Compressed: p.Compressed,
					}
					snap.Proxies[srv.ID+"\x00"+lbl.ProxyName] = lbl
					snap.AllProxies = append(snap.AllProxies, lbl)
				}
			}
		}
	}

	return snap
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
	interval := s.inboundFlushInterval
	if interval <= 0 {
		interval = DefaultInboundFlushInterval
	}
	s.inboundRunner.StartLoop(ctx, schedule.LoopOptions{
		Name:     "traffic.inbound_flush",
		Interval: interval,
		Logger:   s.logger,
	}, func(runCtx context.Context) {
		flushCtx, fCancel := context.WithTimeout(runCtx, 10*time.Second)
		defer fCancel()
		if err := s.FlushInboundNow(flushCtx); err != nil && runCtx.Err() == nil {
			s.logger.Warn("periodic inbound traffic flush failed", "error", err)
		}
	})
}

func (s *Service) stopInboundFlusher() {
	s.inboundRunner.Stop()
	// M7 D4：退出前强制刷盘一次，确保已停止的 ingress/tunnel 残留计数落盘。
	flushCtx, fCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer fCancel()
	if err := s.FlushInboundNow(flushCtx); err != nil {
		s.logger.Warn("final inbound traffic flush on shutdown failed", "error", err)
	}
}

// SetInboundMaxPendingEntries 配置入站失败重试缓冲的最大条目上限（零值使用默认上限）。
func (s *Service) SetInboundMaxPendingEntries(maxEntries int) {
	if s.inboundPending != nil {
		s.inboundPending.SetMaxEntries(maxEntries)
	}
}

// InboundPendingDropped 返回入站待刷缓冲因超上限累计丢弃的条目数。
func (s *Service) InboundPendingDropped() int64 {
	if s.inboundPending == nil {
		return 0
	}
	return s.inboundPending.Dropped()
}

// FlushInboundNow 立即以原子交换方式取出 ingress 与 tunnel 增量并按时间桶单事务落盘；
// 若写事务失败或被取消，保留待刷增量并在后续刷盘时按原时间桶合并重试，避免丢数。
func (s *Service) FlushInboundNow(ctx context.Context) error {
	s.inboundFlushMu.Lock()
	defer s.inboundFlushMu.Unlock()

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
	if len(routes) > 0 || len(tunnels) > 0 {
		s.inboundPending.Add(s.nowTime(), routes, tunnels)
	}

	batches := s.inboundPending.TakeAll()
	if len(batches) == 0 {
		return nil
	}
	if err := s.writer.FlushInboundBatches(ctx, batches); err != nil {
		s.inboundPending.Restore(batches)
		return err
	}
	return nil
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
