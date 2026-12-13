package ingress

import (
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
)

// RouteCounterKey 唯一标识一条入站路由在指定监听类型上的计数桶（M7 D2）。
// 未匹配任何路由的请求以 RouteID == "" 归入对应监听类型的「未匹配」桶，不记录 Host。
type RouteCounterKey struct {
	RouteID      string
	ListenerType string
}

// InboundRouteDelta 描述单个 (route_id, exposure_id, listener_type) 桶自上次交换以来的原子增量。
type InboundRouteDelta struct {
	RouteID      string
	ExposureID   string
	ListenerType string
	Requests     int64
	BytesIn      int64
	BytesOut     int64
	Status2xx    int64
	Status3xx    int64
	Status4xx    int64
	Status5xx    int64
	WSUpgrades   int64
	WSBytesIn    int64
	WSBytesOut   int64
}

// RouteCounter 保存单个 (route_id, listener_type) 桶的热路径无锁原子计数器。
// 指针由 InboundStatsRegistry 长期持有并在路由表重建后复用，在途请求与长连接 WS 持续向同一实例累加。
type RouteCounter struct {
	routeID      string
	listenerType string
	exposureID   atomic.Value // string

	requests   atomic.Int64
	bytesIn    atomic.Int64
	bytesOut   atomic.Int64
	status2xx  atomic.Int64
	status3xx  atomic.Int64
	status4xx  atomic.Int64
	status5xx  atomic.Int64
	wsUpgrades atomic.Int64
	wsBytesIn  atomic.Int64
	wsBytesOut atomic.Int64
	inflight   atomic.Int64
	activeWS   atomic.Int64
}

func newRouteCounter(routeID, listenerType, exposureID string) *RouteCounter {
	c := &RouteCounter{
		routeID:      routeID,
		listenerType: listenerType,
	}
	c.exposureID.Store(exposureID)
	return c
}

func (c *RouteCounter) setExposureID(exposureID string) {
	c.exposureID.Store(exposureID)
}

func (c *RouteCounter) getExposureID() string {
	v, _ := c.exposureID.Load().(string)
	return v
}

// recordResponse 在 HTTP 请求结束或 WebSocket 升级结束后按口径更新请求与状态码计数（纯原子无锁）。
func (c *RouteCounter) recordResponse(status int, hijacked bool) {
	c.requests.Add(1)
	if hijacked {
		// M7 D2：101 升级记入 ws_upgrades，不计入 status_*。
		c.wsUpgrades.Add(1)
		return
	}
	switch {
	case status >= 200 && status < 300:
		c.status2xx.Add(1)
	case status >= 300 && status < 400:
		c.status3xx.Add(1)
	case status >= 400 && status < 500:
		c.status4xx.Add(1)
	case status >= 500 && status < 600:
		c.status5xx.Add(1)
	}
}

func (c *RouteCounter) swapDelta() (InboundRouteDelta, bool) {
	d := InboundRouteDelta{
		RouteID:      c.routeID,
		ExposureID:   c.getExposureID(),
		ListenerType: c.listenerType,
		Requests:     c.requests.Swap(0),
		BytesIn:      c.bytesIn.Swap(0),
		BytesOut:     c.bytesOut.Swap(0),
		Status2xx:    c.status2xx.Swap(0),
		Status3xx:    c.status3xx.Swap(0),
		Status4xx:    c.status4xx.Swap(0),
		Status5xx:    c.status5xx.Swap(0),
		WSUpgrades:   c.wsUpgrades.Swap(0),
		WSBytesIn:    c.wsBytesIn.Swap(0),
		WSBytesOut:   c.wsBytesOut.Swap(0),
	}
	nonZero := d.Requests != 0 || d.BytesIn != 0 || d.BytesOut != 0 ||
		d.Status2xx != 0 || d.Status3xx != 0 || d.Status4xx != 0 || d.Status5xx != 0 ||
		d.WSUpgrades != 0 || d.WSBytesIn != 0 || d.WSBytesOut != 0
	return d, nonZero
}

// InboundStatsRegistry 管理按 (route_id, listener_type) 索引的持久入站计数器注册表。
// 热路径绝不访问注册表互斥锁或 map：路由编译时即取出 *RouteCounter 指针缓存在 compiledRoute 与监听器闭包中。
type InboundStatsRegistry struct {
	mu              sync.Mutex
	counters        map[RouteCounterKey]*RouteCounter
	active          map[RouteCounterKey]bool
	unmatchedDirect *RouteCounter
	unmatchedFRP    *RouteCounter
}

// NewInboundStatsRegistry 创建入站路由计数注册表，并预分配 direct/frp 两个未匹配桶。
func NewInboundStatsRegistry() *InboundStatsRegistry {
	uDirect := newRouteCounter("", ListenerDirect, "")
	uFRP := newRouteCounter("", ListenerFRP, "")
	kDirect := RouteCounterKey{RouteID: "", ListenerType: ListenerDirect}
	kFRP := RouteCounterKey{RouteID: "", ListenerType: ListenerFRP}
	return &InboundStatsRegistry{
		counters: map[RouteCounterKey]*RouteCounter{
			kDirect: uDirect,
			kFRP:    uFRP,
		},
		active: map[RouteCounterKey]bool{
			kDirect: true,
			kFRP:    true,
		},
		unmatchedDirect: uDirect,
		unmatchedFRP:    uFRP,
	}
}

// UnmatchedCounter 返回指定监听类型的未匹配请求计数器指针（无锁、O(1)）。
func (r *InboundStatsRegistry) UnmatchedCounter(listenerType string) *RouteCounter {
	if listenerType == ListenerFRP {
		return r.unmatchedFRP
	}
	return r.unmatchedDirect
}

// GetOrCreate 在路由重建阶段按 (route_id, listener_type) 复用或创建持久计数器并更新其 exposure_id。
func (r *InboundStatsRegistry) GetOrCreate(routeID, listenerType, exposureID string) *RouteCounter {
	key := RouteCounterKey{RouteID: routeID, ListenerType: listenerType}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctr, ok := r.counters[key]; ok {
		ctr.setExposureID(exposureID)
		return ctr
	}
	ctr := newRouteCounter(routeID, listenerType, exposureID)
	r.counters[key] = ctr
	return ctr
}

// SetActiveKeys 标记当前路由表中活跃的计数键；已删除路由的计数桶会在下一次 SwapDeltas 排空且无在途 WS 后回收。
func (r *InboundStatsRegistry) SetActiveKeys(active map[RouteCounterKey]bool) {
	r.mu.Lock()
	next := make(map[RouteCounterKey]bool, len(active)+2)
	next[RouteCounterKey{RouteID: "", ListenerType: ListenerDirect}] = true
	next[RouteCounterKey{RouteID: "", ListenerType: ListenerFRP}] = true
	for k := range active {
		next[k] = true
	}
	r.active = next
	r.mu.Unlock()
}

// SwapDeltas 原子交换并取出全部非零增量供每 30 秒落盘使用，同时清理已失活且计数归零的路由桶。
func (r *InboundStatsRegistry) SwapDeltas() []InboundRouteDelta {
	r.mu.Lock()
	defer r.mu.Unlock()

	var out []InboundRouteDelta
	for key, ctr := range r.counters {
		d, nonZero := ctr.swapDelta()
		if nonZero {
			out = append(out, d)
			continue
		}
		if !r.active[key] && ctr.inflight.Load() <= 0 && ctr.activeWS.Load() <= 0 {
			delete(r.counters, key)
		}
	}
	return out
}

// extractExposureID 从 ingress_routes.owned_by（格式 "exposure:<id>"）中提取 exposure_id，手工路由返回空串。
func extractExposureID(ownedBy string) string {
	trimmed := strings.TrimSpace(ownedBy)
	const prefix = "exposure:"
	if strings.HasPrefix(trimmed, prefix) {
		return strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
	}
	return ""
}

// countingReadCloser 包装 HTTP 请求体，在每次 Read 时原子累加 bytes_in（边传边计）。
type countingReadCloser struct {
	io.ReadCloser
	bytesIn *atomic.Int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.bytesIn.Add(int64(n))
	}
	return n, err
}

// wsCountingConn 包装 Hijack() 返回的原始连接，在每次 Read/Write 时原子累加 ws_bytes_in / ws_bytes_out（边传边计）。
// 完整透传 CloseWrite 以保持 Go httputil.ReverseProxy 的半关闭语义。
type wsCountingConn struct {
	net.Conn
	ctr       *RouteCounter
	closeOnce sync.Once
}

func (c *wsCountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.ctr.wsBytesIn.Add(int64(n))
	}
	return n, err
}

func (c *wsCountingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.ctr.wsBytesOut.Add(int64(n))
	}
	return n, err
}

func (c *wsCountingConn) Close() error {
	c.closeOnce.Do(func() {
		c.ctr.activeWS.Add(-1)
	})
	return c.Conn.Close()
}

func (c *wsCountingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
