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

// InboundRouteDrainSource 抽象 ingress 模块的原子计数交换来源（遵守 docs/design.md §9 模块边界）。
type InboundRouteDrainSource interface {
	DrainInboundStats() []writer.InboundRouteDelta
}

// InboundTunnelDrainSource 抽象 tunnel 模块的原子计数交换来源（遵守 docs/design.md §9 模块边界）。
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

// InboundLabelResolver 抽象查询期只读解析展示标签的窄接口（遵守 docs/design.md §9 模块边界）。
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
	// 退出前强制刷盘一次，确保已停止的 ingress/tunnel 残留计数落盘。
	flushCtx, fCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer fCancel()
	if err := s.FlushInboundNow(flushCtx); err != nil {
		s.logger.Warn("final inbound traffic flush on shutdown failed", "error", err)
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
