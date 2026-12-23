// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/collector/gateway.collector.ts
//
// 相对 neko-master 的有意偏差说明：
//   - 计数器回退改为上行与下行各自独立判定：仅某单方向回退时，该方向按新累计值计入、另一方向仍按差值计入，
//     且不将连接重置为新连接（避免未回退方向把全部历史累计字节重复计入形成流量尖峰，并避免多计连接数）；
//     仅当上行与下行同时回退时，才置 counted=false 按新连接重新计数。
package collector

import (
	"container/list"
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/traffic/buffer"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

const (
	// DefaultFlushInterval 与 neko-master 保持一致：每 30 秒定时刷盘。
	DefaultFlushInterval = 30 * time.Second
	// DefaultFlushMaxBufferSize 与 neko-master 保持一致：聚合条目达到 5000 立即触发刷盘。
	DefaultFlushMaxBufferSize = 5000
	// DefaultPruneInterval 与 neko-master 保持一致：每 60 秒检查一次实时存储容量上限。
	DefaultPruneInterval = 60 * time.Second
	// DefaultBroadcastThrottle 与 neko-master 保持一致：新流量推送节流 500ms。
	DefaultBroadcastThrottle = 500 * time.Millisecond
	// DefaultMaxActiveConnections 为单实例活动连接跟踪表上限保护，防止异常网关撑爆内存。
	DefaultMaxActiveConnections = 50_000
	// DefaultFlushBackoffInitial 为连续刷盘失败时的初始指数退避时长。
	DefaultFlushBackoffInitial = 5 * time.Second
	// DefaultFlushBackoffMax 为连续刷盘失败时的最大指数退避时长。
	DefaultFlushBackoffMax = 5 * time.Minute

	defaultGeoWorkers    = 4
	defaultMaxGeoPending = 2048
	// defaultGeoTimeout 必须大于 geoip 单次在线 HTTP 超时（8s）并保留排队余量，避免正常在线查询被外层提前取消。
	defaultGeoTimeout   = 15 * time.Second
	defaultGeoDrainWait = 2 * time.Second
)

// Subscription 抽象来自 mihomo Hub 的单实例 /connections 快照订阅接口。
type Subscription interface {
	C() <-chan mihomo.Snapshot
	Dropped() int64
	Unsubscribe()
}

// GeoLookup 抽象 GeoIP 查询接口。
type GeoLookup interface {
	Lookup(ctx context.Context, ip string) (*geoip.Location, error)
}

// Options 配置单个 mihomo 实例的流量采集器。
type Options struct {
	InstanceID           string
	Writer               buffer.TrafficWriter
	Realtime             *realtime.Store
	GeoLookup            GeoLookup
	CommitLock           func() (unlock func()) // 刷盘提交与实时清空期间持有的实例写锁
	OnTrafficUpdate      func(instanceID string)
	Logger               *slog.Logger
	Clock                func() time.Time
	FlushInterval        time.Duration
	FlushMaxBufferSize   int
	MaxBufferEntries     int
	FlushBackoffInitial  time.Duration
	FlushBackoffMax      time.Duration
	PruneInterval        time.Duration
	BroadcastThrottle    time.Duration
	MaxActiveConnections int
	GeoWorkers           int
	MaxGeoPending        int
	GeoTimeout           time.Duration
}

// Status 描述单个实例采集器的运行时状态与关键指标。
type Status struct {
	InstanceID           string    `json:"instance_id"`
	Running              bool      `json:"running"`
	TrackedConnections   int       `json:"tracked_connections"`
	BufferSize           int       `json:"buffer_size"`
	BufferDropped        int64     `json:"buffer_dropped"`
	GeoBufferSize        int       `json:"geo_buffer_size"`
	GeoDropped           int64     `json:"geo_dropped,omitempty"`
	GeoFailed            int64     `json:"geo_failed,omitempty"`
	DroppedSnapshots     int64     `json:"dropped_snapshots"`
	CounterResets        int64     `json:"counter_resets"`
	BaselinedConnections int64     `json:"baselined_connections"`
	CapacityEvictions    int64     `json:"capacity_evictions"`
	OverflowDegraded     bool      `json:"overflow_degraded,omitempty"`
	OverflowBaselined    int64     `json:"overflow_baselined,omitempty"`
	LastSnapshotAt       time.Time `json:"last_snapshot_at,omitempty"`
	LastFlushAt          time.Time `json:"last_flush_at,omitempty"`
	LastFlushError       string    `json:"last_flush_error,omitempty"`
}

type trackedConnection struct {
	id             string
	domain         string
	ip             string
	chains         []string
	rule           string
	rulePayload    string
	lastUpload     int64
	lastDownload   int64
	totalUpload    int64
	totalDownload  int64
	counted        bool
	sourceIP       string
	startMS        int64
	hasStartMS     bool
	lastSeenMS     int64
	lastActivityMS int64
}

type evictedBaseline struct {
	id           string
	lastUpload   int64
	lastDownload int64
	counted      bool
	startMS      int64
	hasStartMS   bool
	evictedAtSeq uint64
	evictedEpoch uint64
	elem         *list.Element
}

type geoTrafficAgg struct {
	upload      int64
	download    int64
	connections int64
}

type geoPendingJob struct {
	ip          string
	upload      int64
	download    int64
	connections int64
	tsMS        int64
}

// Collector 消费单个 mihomo 实例的 /connections 快照流，计算每条连接增量、写入实时视图与批量缓冲并定时落库。
// 总体沿用 neko-master@a45e01de 的采集语义（基线宽限、连接关闭最后 <1s 增量自然丢失与断网不驱逐）；
// 唯一偏差在于计数器回退按上行/下行分别独立判定，仅双方向同时回退时才按新连接重新计数（见文件头说明）。
type Collector struct {
	instanceID           string
	writer               buffer.TrafficWriter
	realtime             *realtime.Store
	geoLookup            GeoLookup
	commitLock           func() (unlock func())
	onTrafficUpdate      func(instanceID string)
	logger               *slog.Logger
	clock                func() time.Time
	flushInterval        time.Duration
	flushMaxBufferSize   int
	pruneInterval        time.Duration
	broadcastThrottle    time.Duration
	maxActiveConnections int

	batchBuffer *buffer.BatchBuffer

	connMu            sync.Mutex
	activeConnections map[string]*trackedConnection
	// evictedIDs 记录因触及 maxActiveConnections 上限而被驱逐的连接及其最后观测基线（严格有界 LRU/FIFO，
	// len(evictedIDs) == evictedOrder.Len() <= maxActiveConnections）：
	// 同连接仍在记忆内重入时可精确计算确认增量（避免增长连接被单次平手驱逐后永久饿死），
	// 空闲或身份不可确认重入则继续保守建基线不重复累计。
	evictedIDs   map[string]*evictedBaseline
	evictedOrder *list.List
	// 当单帧容量驱逐量超出有界驱逐记忆容量导致部分仍存活被逐连接 ID 被遗忘时进入超限降级：
	// 无法确认为新连接的未跟踪观察仅建基线而不再次全量累计；当后续单帧不再遗忘时自动退出。
	overflowDegraded       bool
	overflowMaxStartMS     int64
	overflowAllHaveStartMS bool
	snapshotSeq            uint64
	continuityEpoch        uint64
	hasProducerMeta        bool
	lastProducerSession    uint64
	lastProducerSeq        uint64
	startedAtMS            int64
	lastSnapshotAtMS       int64
	lastBroadcastMS        int64

	// 测试钩子：仅供同包单测在订阅消费循环中设置确定性屏障，生产始终为 nil。
	beforeSnapshotHook func()
	afterSnapshotHook  func()

	flushMu                sync.Mutex
	flushBackoffInitial    time.Duration
	flushBackoffMax        time.Duration
	consecutiveFlushFail   int
	backoffUntilMS         atomic.Int64 // UnixMilli; 退避期内禁止按条目数或周期重复刷盘
	lastPruneMS            int64
	lastFlushAt            atomic.Int64 // UnixMilli
	lastFlushErr           atomic.Value // string
	counterResets          atomic.Int64
	baselined              atomic.Int64
	capacityEvictions      atomic.Int64
	overflowDegradedActive atomic.Bool
	overflowBaselined      atomic.Int64

	runMu        sync.Mutex
	running      bool
	sub          Subscription
	stopCh       chan struct{}
	flushTrigger chan struct{}
	loopWG       sync.WaitGroup

	// 有界固定 GeoIP 工作池与去重合并队列，替代每 IP 无界启动 goroutine。
	geoWorkers        int
	maxGeoPending     int
	geoTimeout        time.Duration
	geoCtx            context.Context
	geoCancel         context.CancelFunc
	geoQueueMu        sync.Mutex
	geoPending        map[string]*geoPendingJob
	geoOrder          []string
	geoWake           chan struct{}
	geoDrainCh        chan struct{}
	geoInFlight       int
	geoWorkersStarted bool
	geoClosed         bool
	geoDropped        atomic.Int64
	geoFailed         atomic.Int64
	geoWorkerWG       sync.WaitGroup
}

// New 创建实例级流量采集器。
func New(opts Options) *Collector {
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	flushInterval := opts.FlushInterval
	if flushInterval <= 0 {
		flushInterval = DefaultFlushInterval
	}
	flushMax := opts.FlushMaxBufferSize
	if flushMax <= 0 {
		flushMax = DefaultFlushMaxBufferSize
	}
	pruneInterval := opts.PruneInterval
	if pruneInterval <= 0 {
		pruneInterval = DefaultPruneInterval
	}
	broadcastThrottle := opts.BroadcastThrottle
	if broadcastThrottle <= 0 {
		broadcastThrottle = DefaultBroadcastThrottle
	}
	maxConns := opts.MaxActiveConnections
	if maxConns <= 0 {
		maxConns = DefaultMaxActiveConnections
	}
	geoWorkers := opts.GeoWorkers
	if geoWorkers <= 0 {
		geoWorkers = defaultGeoWorkers
	}
	maxGeoPending := opts.MaxGeoPending
	if maxGeoPending <= 0 {
		maxGeoPending = defaultMaxGeoPending
	}
	geoTimeout := opts.GeoTimeout
	if geoTimeout <= 0 {
		geoTimeout = defaultGeoTimeout
	}

	backoffInit := opts.FlushBackoffInitial
	if backoffInit <= 0 {
		backoffInit = DefaultFlushBackoffInitial
	}
	backoffMax := opts.FlushBackoffMax
	if backoffMax <= 0 {
		backoffMax = DefaultFlushBackoffMax
	}
	if backoffMax < backoffInit {
		backoffMax = backoffInit
	}

	bb := buffer.New()
	bb.SetClock(clock)
	bb.SetLogger(logger)
	if opts.MaxBufferEntries > 0 {
		bb.SetMaxEntries(opts.MaxBufferEntries)
	}
	if opts.Realtime != nil {
		rt := opts.Realtime
		instID := opts.InstanceID
		bb.SetOnTrafficEvicted(func(evicted []buffer.TrackedTraffic) {
			deltas := make([]realtime.TrafficDelta, 0, len(evicted))
			for _, ev := range evicted {
				upd := ev.Update
				deltas = append(deltas, realtime.TrafficDelta{
					Meta: realtime.TrafficMeta{
						Domain:      upd.Domain,
						IP:          upd.IP,
						SourceIP:    upd.SourceIP,
						Chains:      upd.Chains,
						Rule:        upd.Rule,
						RulePayload: upd.RulePayload,
						Upload:      upd.Upload,
						Download:    upd.Download,
					},
					Connections:     writer.NormalizeConnections(upd.Connections),
					TimestampMS:     upd.TimestampMS,
					MinuteBucketGen: ev.MinuteGen,
					MinuteUpload:    ev.MinuteUpload,
					MinuteDownload:  ev.MinuteDownload,
				})
			}
			rt.SubtractTrafficBatch(instID, deltas)
		})
	}

	nowMS := clock().UTC().UnixMilli()
	geoCtx, geoCancel := context.WithCancel(context.Background())

	c := &Collector{
		instanceID:           opts.InstanceID,
		writer:               opts.Writer,
		realtime:             opts.Realtime,
		geoLookup:            opts.GeoLookup,
		commitLock:           opts.CommitLock,
		onTrafficUpdate:      opts.OnTrafficUpdate,
		logger:               logger,
		clock:                clock,
		flushInterval:        flushInterval,
		flushMaxBufferSize:   flushMax,
		flushBackoffInitial:  backoffInit,
		flushBackoffMax:      backoffMax,
		pruneInterval:        pruneInterval,
		broadcastThrottle:    broadcastThrottle,
		maxActiveConnections: maxConns,
		batchBuffer:          bb,
		activeConnections:    make(map[string]*trackedConnection),
		evictedIDs:           make(map[string]*evictedBaseline),
		evictedOrder:         list.New(),
		startedAtMS:          nowMS,
		lastSnapshotAtMS:     nowMS,
		flushTrigger:         make(chan struct{}, 1),
		geoWorkers:           geoWorkers,
		maxGeoPending:        maxGeoPending,
		geoTimeout:           geoTimeout,
		geoCtx:               geoCtx,
		geoCancel:            geoCancel,
		geoPending:           make(map[string]*geoPendingJob),
		geoWake:              make(chan struct{}, geoWorkers),
	}
	c.lastFlushErr.Store("")
	return c
}

// Start 启动快照消费循环和定时刷盘协程。
func (c *Collector) Start(sub Subscription) {
	c.runMu.Lock()
	if c.running {
		c.runMu.Unlock()
		return
	}
	c.running = true
	c.sub = sub
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.runMu.Unlock()

	c.connMu.Lock()
	if c.snapshotSeq > 0 {
		// 重新挂载快照流时前序帧与新订阅流之间无法证明无缺帧，主动推进连续性代次。
		c.continuityEpoch++
	}
	c.hasProducerMeta = false
	c.lastProducerSession = 0
	c.lastProducerSeq = 0
	c.connMu.Unlock()

	// 快照消费协程
	c.loopWG.Add(1)
	go func() {
		defer c.loopWG.Done()

		var snapCh <-chan mihomo.Snapshot
		if sub != nil {
			snapCh = sub.C()
		}

		for {
			select {
			case <-stopCh:
				return
			case snap, ok := <-snapCh:
				if !ok {
					snapCh = nil
					continue
				}
				if hook := c.beforeSnapshotHook; hook != nil {
					hook()
				}
				c.processHubSnapshot(snap)
				if hook := c.afterSnapshotHook; hook != nil {
					hook()
				}
			}
		}
	}()

	// 独立刷盘协程：SQLite 刷盘 I/O 不阻塞快照读取循环，避免 Hub 发生快照覆盖丢弃。
	c.loopWG.Add(1)
	go func() {
		defer c.loopWG.Done()
		flushTicker := time.NewTicker(c.flushInterval)
		defer flushTicker.Stop()

		for {
			select {
			case <-stopCh:
				return
			case <-flushTicker.C:
				if !c.inFlushBackoff(c.clock().UTC().UnixMilli()) {
					c.flushWithTimeout(15 * time.Second)
				}
			case <-c.flushTrigger:
				if !c.inFlushBackoff(c.clock().UTC().UnixMilli()) {
					c.flushWithTimeout(15 * time.Second)
				}
			}
		}
	}()
}

// Stop 立即退订快照流、等待在途 GeoIP 查询收敛并执行最后一次同步刷盘。
func (c *Collector) Stop(ctx context.Context) buffer.FlushOutcome {
	c.runMu.Lock()
	wasRunning := c.running
	c.running = false
	sub := c.sub
	stopCh := c.stopCh
	c.sub = nil
	c.stopCh = nil
	c.runMu.Unlock()

	if sub != nil {
		sub.Unsubscribe()
	}
	if wasRunning && stopCh != nil {
		close(stopCh)
		c.loopWG.Wait()
	}

	// 短暂等待在途与排队的 GeoIP 查询完成后，关闭工作池并取消剩余慢请求。
	drainBase := ctx
	if drainBase == nil {
		drainBase = context.Background()
	}
	drainCtx, cancelDrain := context.WithTimeout(drainBase, defaultGeoDrainWait)
	_ = c.WaitGeo(drainCtx)
	cancelDrain()

	c.geoQueueMu.Lock()
	c.geoClosed = true
	c.geoPending = nil
	c.geoOrder = nil
	if c.geoDrainCh != nil && c.geoInFlight == 0 {
		close(c.geoDrainCh)
		c.geoDrainCh = nil
	}
	c.geoQueueMu.Unlock()

	c.geoCancel()
	c.geoWorkerWG.Wait()

	// 确保最终刷盘有独立超时，即使外层 ctx 即将到期。
	flushCtx := ctx
	if flushCtx == nil || flushCtx.Err() != nil {
		var cancel context.CancelFunc
		flushCtx, cancel = context.WithTimeout(context.WithoutCancel(context.Background()), 15*time.Second)
		defer cancel()
	}
	return c.FlushNow(flushCtx)
}

// GeoDropped 返回因 GeoIP 待查队列达到硬上限而被丢弃的新增 IP 查询次数。
func (c *Collector) GeoDropped() int64 {
	return c.geoDropped.Load()
}

// GeoFailed 返回异步 GeoIP 查询返回错误或空结果的累计次数。
func (c *Collector) GeoFailed() int64 {
	return c.geoFailed.Load()
}

// WaitGeo 等待所有已派发的异步 GeoIP 查询（队列 + 在途）完成或 ctx 超时。
func (c *Collector) WaitGeo(ctx context.Context) error {
	c.geoQueueMu.Lock()
	if len(c.geoPending) == 0 && c.geoInFlight == 0 {
		c.geoQueueMu.Unlock()
		return nil
	}
	ch := c.geoDrainCh
	if ch == nil {
		ch = make(chan struct{})
		c.geoDrainCh = ch
	}
	c.geoQueueMu.Unlock()

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Collector) triggerAsyncFlush() {
	c.runMu.Lock()
	running := c.running
	c.runMu.Unlock()

	if running {
		select {
		case c.flushTrigger <- struct{}{}:
		default:
		}
		return
	}
	// 非后台运行态（如单元测试直接调用 ProcessSnapshot）时同步刷盘，与 neko-master 行为一致。
	c.flushWithTimeout(15 * time.Second)
}

func (c *Collector) inFlushBackoff(nowMS int64) bool {
	until := c.backoffUntilMS.Load()
	return until > 0 && nowMS < until
}

func (c *Collector) flushWithTimeout(timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c.FlushNow(ctx)
}

// FlushNow 同步执行一次批量刷盘，并在提交成功后原子清理且重放刷盘期间新到的实时增量。
func (c *Collector) FlushNow(ctx context.Context) buffer.FlushOutcome {
	c.flushMu.Lock()
	defer c.flushMu.Unlock()

	var out buffer.FlushOutcome
	if c.writer != nil && c.batchBuffer.HasPending() {
		hooks := buffer.FlushHooks{
			CommitLock: c.commitLock,
		}
		if c.realtime != nil {
			hooks.OnTrafficCommitted = func(remaining []buffer.TrackedTraffic) []uint64 {
				if len(remaining) == 0 {
					c.realtime.ClearTraffic(c.instanceID)
					return nil
				}
				deltas := make([]realtime.TrafficDelta, len(remaining))
				for i, item := range remaining {
					upd := item.Update
					deltas[i] = realtime.TrafficDelta{
						Meta: realtime.TrafficMeta{
							Domain:      upd.Domain,
							IP:          upd.IP,
							SourceIP:    upd.SourceIP,
							Chains:      upd.Chains,
							Rule:        upd.Rule,
							RulePayload: upd.RulePayload,
							Upload:      upd.Upload,
							Download:    upd.Download,
						},
						Connections:     writer.NormalizeConnections(upd.Connections),
						TimestampMS:     upd.TimestampMS,
						MinuteBucketGen: item.MinuteGen,
						MinuteUpload:    item.MinuteUpload,
						MinuteDownload:  item.MinuteDownload,
					}
				}
				return c.realtime.ReplaceTraffic(c.instanceID, deltas, c.clock())
			}
			hooks.OnCountryCommitted = func(remaining []buffer.GeoResult) {
				c.realtime.ClearCountries(c.instanceID)
				for _, g := range remaining {
					c.realtime.RecordCountryTraffic(c.instanceID, g.Geo, g.Upload, g.Download, g.Connections, g.TimestampMS)
				}
			}
		}

		out = c.batchBuffer.FlushWithHooks(ctx, c.writer, c.instanceID, hooks)
		if out.HasTrafficUpdates || out.HasCountryUpdates {
			now := c.clock().UTC()
			c.lastFlushAt.Store(now.UnixMilli())
			if err := errors.Join(out.TrafficErr, out.CountryErr); err != nil {
				c.consecutiveFlushFail++
				shift := c.consecutiveFlushFail - 1
				if shift > 10 {
					shift = 10
				}
				delay := c.flushBackoffInitial << shift
				if delay <= 0 || delay > c.flushBackoffMax {
					delay = c.flushBackoffMax
				}
				c.backoffUntilMS.Store(now.Add(delay).UnixMilli())
				c.lastFlushErr.Store(err.Error())
				c.logger.Warn("traffic flush failed; retained buffer for retry with backoff",
					"instance_id", c.instanceID,
					"consecutive_failures", c.consecutiveFlushFail,
					"backoff", delay.String(),
					"error", err)
			} else {
				c.consecutiveFlushFail = 0
				c.backoffUntilMS.Store(0)
				c.lastFlushErr.Store("")
			}
		}
	} else {
		out = buffer.FlushOutcome{TrafficOK: true, CountryOK: true}
	}

	if c.realtime != nil {
		nowMS := c.clock().UTC().UnixMilli()
		if nowMS-c.lastPruneMS > c.pruneInterval.Milliseconds() {
			c.lastPruneMS = nowMS
			c.realtime.PruneIfNeeded(c.instanceID)
		}
	}

	return out
}

// Status 返回当前采集器的状态快照。
func (c *Collector) Status() Status {
	c.runMu.Lock()
	running := c.running
	sub := c.sub
	c.runMu.Unlock()

	var dropped int64
	if sub != nil {
		dropped = sub.Dropped()
	}

	c.connMu.Lock()
	tracked := len(c.activeConnections)
	lastSnapMS := c.lastSnapshotAtMS
	c.connMu.Unlock()

	st := Status{
		InstanceID:           c.instanceID,
		Running:              running,
		TrackedConnections:   tracked,
		BufferSize:           c.batchBuffer.Size(),
		BufferDropped:        c.batchBuffer.TrafficDropped(),
		GeoBufferSize:        c.batchBuffer.GeoSize(),
		GeoDropped:           c.geoDropped.Load(),
		GeoFailed:            c.geoFailed.Load(),
		DroppedSnapshots:     dropped,
		CounterResets:        c.counterResets.Load(),
		BaselinedConnections: c.baselined.Load(),
		CapacityEvictions:    c.capacityEvictions.Load(),
		OverflowDegraded:     c.overflowDegradedActive.Load(),
		OverflowBaselined:    c.overflowBaselined.Load(),
	}
	if lastSnapMS > 0 {
		st.LastSnapshotAt = time.UnixMilli(lastSnapMS).UTC()
	}
	if lf := c.lastFlushAt.Load(); lf > 0 {
		st.LastFlushAt = time.UnixMilli(lf).UTC()
	}
	if v, ok := c.lastFlushErr.Load().(string); ok && v != "" {
		st.LastFlushError = v
	}
	return st
}
