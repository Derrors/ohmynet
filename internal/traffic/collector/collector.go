// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/collector/gateway.collector.ts
//
// 相对 neko-master 的有意偏差说明：
//   - 计数器回退改为上行与下行各自独立判定：仅某单方向回退时，该方向按新累计值计入、另一方向仍按差值计入，
//     且不将连接重置为新连接（避免未回退方向把全部历史累计字节重复计入形成流量尖峰，并避免多计连接数）；
//     仅当上行与下行同时回退时，才置 counted=false 按新连接重新计数。
package collector

import (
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
	// DefaultStaleConnectionTimeout 与 neko-master 保持一致：相对最后快照时间 5 分钟未见即视为过期连接。
	DefaultStaleConnectionTimeout = 5 * time.Minute
	// DefaultCleanupInterval 与 neko-master 保持一致：每 2 分钟执行一次过期连接清理。
	DefaultCleanupInterval = 2 * time.Minute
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
	defaultGeoTimeout    = 5 * time.Second
	defaultGeoDrainWait  = 2 * time.Second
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
	InstanceID             string
	Writer                 buffer.TrafficWriter
	Realtime               *realtime.Store
	GeoLookup              GeoLookup
	CommitLock             func() (unlock func()) // M1：刷盘提交与实时清空期间持有的实例写锁
	OnTrafficUpdate        func(instanceID string)
	Logger                 *slog.Logger
	Clock                  func() time.Time
	FlushInterval          time.Duration
	FlushMaxBufferSize     int
	MaxBufferEntries       int
	FlushBackoffInitial    time.Duration
	FlushBackoffMax        time.Duration
	CleanupInterval        time.Duration
	StaleConnectionTimeout time.Duration
	PruneInterval          time.Duration
	BroadcastThrottle      time.Duration
	MaxActiveConnections   int
	GeoWorkers             int
	MaxGeoPending          int
}

// Status 描述单个实例采集器的运行时状态与关键指标。
type Status struct {
	InstanceID           string    `json:"instance_id"`
	Running              bool      `json:"running"`
	TrackedConnections   int       `json:"tracked_connections"`
	BufferSize           int       `json:"buffer_size"`
	BufferDropped        int64     `json:"buffer_dropped"`
	GeoBufferSize        int       `json:"geo_buffer_size"`
	DroppedSnapshots     int64     `json:"dropped_snapshots"`
	CounterResets        int64     `json:"counter_resets"`
	BaselinedConnections int64     `json:"baselined_connections"`
	StaleCleaned         int64     `json:"stale_cleaned"`
	CapacityEvictions    int64     `json:"capacity_evictions"`
	LastSnapshotAt       time.Time `json:"last_snapshot_at,omitempty"`
	LastFlushAt          time.Time `json:"last_flush_at,omitempty"`
	LastFlushError       string    `json:"last_flush_error,omitempty"`
}

type trackedConnection struct {
	id            string
	domain        string
	ip            string
	chains        []string
	rule          string
	rulePayload   string
	lastUpload    int64
	lastDownload  int64
	totalUpload   int64
	totalDownload int64
	counted       bool
	sourceIP      string
	lastSeenMS    int64
}

type evictedEntry struct {
	id  string
	seq uint64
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
	instanceID             string
	writer                 buffer.TrafficWriter
	realtime               *realtime.Store
	geoLookup              GeoLookup
	commitLock             func() (unlock func())
	onTrafficUpdate        func(instanceID string)
	logger                 *slog.Logger
	clock                  func() time.Time
	flushInterval          time.Duration
	flushMaxBufferSize     int
	cleanupInterval        time.Duration
	staleConnectionTimeout time.Duration
	pruneInterval          time.Duration
	broadcastThrottle      time.Duration
	maxActiveConnections   int

	batchBuffer *buffer.BatchBuffer

	connMu            sync.Mutex
	activeConnections map[string]*trackedConnection
	// evictedIDs 记录因触及 maxActiveConnections 上限而被驱逐的连接 ID 及其最新驱逐代数（有界 FIFO），
	// 若这些仍存活的连接再次出现在快照中则按基线处理，避免将其历史累计值重复计入流量（M8、R2 S4）。
	evictedSeq       uint64
	evictedIDs       map[string]uint64
	evictedOrder     []evictedEntry
	startedAtMS      int64
	lastSnapshotAtMS int64
	lastBroadcastMS  int64

	flushMu              sync.Mutex
	flushBackoffInitial  time.Duration
	flushBackoffMax      time.Duration
	consecutiveFlushFail int
	backoffUntilMS       atomic.Int64 // UnixMilli; 退避期内禁止按条目数或周期重复刷盘
	lastPruneMS          int64
	lastFlushAt          atomic.Int64 // UnixMilli
	lastFlushErr         atomic.Value // string
	counterResets        atomic.Int64
	baselined            atomic.Int64
	staleCleaned         atomic.Int64
	capacityEvictions    atomic.Int64

	runMu        sync.Mutex
	running      bool
	sub          Subscription
	stopCh       chan struct{}
	flushTrigger chan struct{}
	loopWG       sync.WaitGroup

	// 有界固定 GeoIP 工作池与去重合并队列，替代每 IP 无界启动 goroutine。
	geoWorkers        int
	maxGeoPending     int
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
	cleanupInterval := opts.CleanupInterval
	if cleanupInterval <= 0 {
		cleanupInterval = DefaultCleanupInterval
	}
	staleTimeout := opts.StaleConnectionTimeout
	if staleTimeout <= 0 {
		staleTimeout = DefaultStaleConnectionTimeout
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
		bb.SetOnTrafficEvicted(func(evicted []writer.TrafficUpdate) {
			deltas := make([]realtime.TrafficDelta, 0, len(evicted))
			for _, upd := range evicted {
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
					Connections: writer.NormalizeConnections(upd.Connections),
					TimestampMS: upd.TimestampMS,
				})
			}
			rt.SubtractTrafficBatch(instID, deltas)
		})
	}

	nowMS := clock().UTC().UnixMilli()
	geoCtx, geoCancel := context.WithCancel(context.Background())

	c := &Collector{
		instanceID:             opts.InstanceID,
		writer:                 opts.Writer,
		realtime:               opts.Realtime,
		geoLookup:              opts.GeoLookup,
		commitLock:             opts.CommitLock,
		onTrafficUpdate:        opts.OnTrafficUpdate,
		logger:                 logger,
		clock:                  clock,
		flushInterval:          flushInterval,
		flushMaxBufferSize:     flushMax,
		flushBackoffInitial:    backoffInit,
		flushBackoffMax:        backoffMax,
		cleanupInterval:        cleanupInterval,
		staleConnectionTimeout: staleTimeout,
		pruneInterval:          pruneInterval,
		broadcastThrottle:      broadcastThrottle,
		maxActiveConnections:   maxConns,
		batchBuffer:            bb,
		activeConnections:      make(map[string]*trackedConnection),
		evictedIDs:             make(map[string]uint64),
		startedAtMS:            nowMS,
		lastSnapshotAtMS:       nowMS,
		flushTrigger:           make(chan struct{}, 1),
		geoWorkers:             geoWorkers,
		maxGeoPending:          maxGeoPending,
		geoCtx:                 geoCtx,
		geoCancel:              geoCancel,
		geoPending:             make(map[string]*geoPendingJob),
		geoWake:                make(chan struct{}, geoWorkers),
	}
	c.lastFlushErr.Store("")
	return c
}

// Start 启动快照消费循环、定时刷盘和过期连接清理协程。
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

	// 快照消费与过期清理协程
	c.loopWG.Add(1)
	go func() {
		defer c.loopWG.Done()
		cleanupTicker := time.NewTicker(c.cleanupInterval)
		defer cleanupTicker.Stop()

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
				c.ProcessSnapshot(snap.Data)
			case <-cleanupTicker.C:
				c.CleanupStaleConnections()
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

// ClearRuntimeState 清空待刷盘内存缓冲但保留活动连接基线，防止清库后把历史累计字节重新记账。
func (c *Collector) ClearRuntimeState() {
	c.batchBuffer.Clear()
}

// GeoDropped 返回因 GeoIP 待查队列达到硬上限而被丢弃的新增 IP 查询次数。
func (c *Collector) GeoDropped() int64 {
	return c.geoDropped.Load()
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

// CleanupStaleConnections 按相对最后快照时间清理超过 StaleConnectionTimeout 未更新的过期连接。
// 严格对照 neko-master outage-eviction 语义：断网期间 lastSnapshotAt 停止推进，因此不会驱逐仍打开的连接。
func (c *Collector) CleanupStaleConnections() int {
	c.connMu.Lock()
	staleMS := c.staleConnectionTimeout.Milliseconds()
	cleaned := 0
	for connID, conn := range c.activeConnections {
		if c.lastSnapshotAtMS-conn.lastSeenMS > staleMS {
			delete(c.activeConnections, connID)
			cleaned++
		}
	}
	c.connMu.Unlock()

	if cleaned > 0 {
		c.staleCleaned.Add(int64(cleaned))
		c.logger.Debug("cleaned stale tracked connections", "instance_id", c.instanceID, "cleaned", cleaned)
	}
	return cleaned
}

// ProcessSnapshot 处理单次 /connections 快照，计算增量并写入 BatchBuffer 与 RealtimeStore。
func (c *Collector) ProcessSnapshot(data *mihomo.ConnectionsData) {
	// 心跳/保活包（例如 {"memory": 1024}，Connections 为 nil）直接忽略，不更新 lastSnapshotAt 且不清理连接。
	if data == nil || data.Connections == nil {
		return
	}

	nowMS := c.clock().UTC().UnixMilli()
	currentIDs := make(map[string]struct{}, len(data.Connections))
	geoBatchByIP := make(map[string]*geoTrafficAgg)
	hasNewTraffic := false
	counterResets := 0
	baselinedCount := 0

	c.connMu.Lock()
	c.lastSnapshotAtMS = nowMS

	for i := range data.Connections {
		conn := &data.Connections[i]
		if conn.ID == "" {
			continue
		}
		currentIDs[conn.ID] = struct{}{}

		domain := conn.Metadata.Host
		if domain == "" {
			domain = conn.Metadata.SniffHost
		}
		ip := conn.Metadata.DestinationIP
		sourceIP := conn.Metadata.SourceIP
		var chains []string
		if conn.Chains == nil {
			chains = []string{"DIRECT"}
		} else {
			chains = append([]string(nil), conn.Chains...)
		}
		rule := conn.Rule
		if rule == "" {
			rule = "Match"
		}
		rulePayload := conn.RulePayload

		existing, ok := c.activeConnections[conn.ID]
		if !ok {
			preexisting := IsPreexistingConnection(conn.Start, c.startedAtMS)
			wasEvicted := c.consumeCapacityEvictedLocked(conn.ID)
			rebaselined := preexisting || wasEvicted
			hasInitialTraffic := !rebaselined && (conn.Upload > 0 || conn.Download > 0)
			if rebaselined {
				baselinedCount++
			}

			c.enforceMaxActiveConnectionsLocked()
			c.activeConnections[conn.ID] = &trackedConnection{
				id:            conn.ID,
				domain:        domain,
				ip:            ip,
				chains:        chains,
				rule:          rule,
				rulePayload:   rulePayload,
				lastUpload:    conn.Upload,
				lastDownload:  conn.Download,
				totalUpload:   conn.Upload,
				totalDownload: conn.Download,
				// 启动前已产生流量的连接由旧进程计过连接数；容量驱逐后再次出现的连接同样只建立基线避免重复记账；
				// 启动前完全空闲(0/0)的连接在首次产生流量时再计 1 次连接。
				counted:    hasInitialTraffic || (rebaselined && (conn.Upload > 0 || conn.Download > 0)),
				sourceIP:   sourceIP,
				lastSeenMS: nowMS,
			}

			if hasInitialTraffic {
				c.recordDelta(domain, ip, sourceIP, chains, rule, rulePayload, conn.Upload, conn.Download, 1, nowMS)
				if c.geoLookup != nil && ip != "" {
					addGeoAgg(geoBatchByIP, ip, conn.Upload, conn.Download, 1)
				}
				hasNewTraffic = true
			}
			continue
		}

		// 已跟踪连接：按上行与下行各自计算增量或处理计数器回退；
		// 仅当两方向同时回退时，才视为连接重置并重新计入连接数。
		upReset := conn.Upload < existing.lastUpload
		downReset := conn.Download < existing.lastDownload
		var uploadDelta, downloadDelta int64
		if upReset {
			uploadDelta = conn.Upload
		} else {
			uploadDelta = conn.Upload - existing.lastUpload
		}
		if downReset {
			downloadDelta = conn.Download
		} else {
			downloadDelta = conn.Download - existing.lastDownload
		}
		if upReset || downReset {
			counterResets++
		}
		if upReset && downReset {
			existing.counted = false
		}

		// 即使空闲也刷新 lastUpload/lastDownload/lastSeenMS，防止长连接被误驱逐。
		existing.lastUpload = conn.Upload
		existing.lastDownload = conn.Download
		existing.lastSeenMS = nowMS

		if uploadDelta > 0 || downloadDelta > 0 {
			var connections int64
			if !existing.counted {
				connections = 1
				existing.counted = true
			}
			existing.totalUpload += uploadDelta
			existing.totalDownload += downloadDelta

			existingRule := existing.rule
			if existingRule == "" {
				existingRule = "Match"
			}
			c.recordDelta(
				existing.domain,
				existing.ip,
				existing.sourceIP,
				existing.chains,
				existingRule,
				existing.rulePayload,
				uploadDelta,
				downloadDelta,
				connections,
				nowMS,
			)
			if c.geoLookup != nil && existing.ip != "" {
				addGeoAgg(geoBatchByIP, existing.ip, uploadDelta, downloadDelta, connections)
			}
			hasNewTraffic = true
		}
	}

	// 清理已关闭连接（与 neko-master 一致：连接关闭前最后不足 1 秒的增量无法从快照获取，按原语义自然丢失）。
	for connID := range c.activeConnections {
		if _, alive := currentIDs[connID]; !alive {
			delete(c.activeConnections, connID)
		}
	}

	shouldNotify := false
	if hasNewTraffic && c.onTrafficUpdate != nil && nowMS-c.lastBroadcastMS > c.broadcastThrottle.Milliseconds() {
		c.lastBroadcastMS = nowMS
		shouldNotify = true
	}
	c.connMu.Unlock()

	if baselinedCount > 0 {
		c.baselined.Add(int64(baselinedCount))
		c.logger.Info("baselined preexisting connections without counting prior cumulative traffic",
			"instance_id", c.instanceID, "count", baselinedCount)
	}
	if counterResets > 0 {
		c.counterResets.Add(int64(counterResets))
		c.logger.Info("detected traffic counter regressions; counted each regressed direction from its new cumulative value",
			"instance_id", c.instanceID, "count", counterResets)
	}

	if c.geoLookup != nil && len(geoBatchByIP) > 0 {
		c.dispatchGeoLookups(geoBatchByIP, nowMS)
	}

	if c.batchBuffer.Size() >= c.flushMaxBufferSize && !c.inFlushBackoff(nowMS) {
		c.triggerAsyncFlush()
	}

	if shouldNotify {
		c.onTrafficUpdate(c.instanceID)
	}
}

func (c *Collector) enforceMaxActiveConnectionsLocked() {
	if len(c.activeConnections) < c.maxActiveConnections {
		return
	}
	var oldestID string
	var oldestTS int64
	first := true
	for id, conn := range c.activeConnections {
		if first || conn.lastSeenMS < oldestTS {
			oldestID = id
			oldestTS = conn.lastSeenMS
			first = false
		}
	}
	if oldestID != "" {
		delete(c.activeConnections, oldestID)
		c.recordCapacityEvictedLocked(oldestID)
		c.capacityEvictions.Add(1)
	}
}

func (c *Collector) recordCapacityEvictedLocked(connID string) {
	c.evictedSeq++
	seq := c.evictedSeq
	c.evictedIDs[connID] = seq
	c.evictedOrder = append(c.evictedOrder, evictedEntry{id: connID, seq: seq})
	popped := false
	for len(c.evictedOrder) > c.maxActiveConnections {
		drop := c.evictedOrder[0]
		c.evictedOrder[0] = evictedEntry{}
		c.evictedOrder = c.evictedOrder[1:]
		popped = true
		// 仅当 FIFO 头部条目仍是该 ID 的最新驱逐代数时才移除，防止重复驱逐时旧条目误删新记录（R2 S4）。
		if cur, ok := c.evictedIDs[drop.id]; ok && cur == drop.seq {
			delete(c.evictedIDs, drop.id)
		}
	}
	if popped && cap(c.evictedOrder) > 64 && len(c.evictedOrder)*2 < cap(c.evictedOrder) {
		compacted := make([]evictedEntry, len(c.evictedOrder), len(c.evictedOrder)+1)
		copy(compacted, c.evictedOrder)
		c.evictedOrder = compacted
	}
}

func (c *Collector) consumeCapacityEvictedLocked(connID string) bool {
	if _, ok := c.evictedIDs[connID]; ok {
		delete(c.evictedIDs, connID)
		return true
	}
	return false
}

func (c *Collector) recordDelta(
	domain, ip, sourceIP string,
	chains []string,
	rule, rulePayload string,
	upload, download, connections, nowMS int64,
) {
	primaryChain := "DIRECT"
	if len(chains) > 0 && chains[0] != "" {
		primaryChain = chains[0]
	}

	upd := writer.TrafficUpdate{
		Domain:      domain,
		IP:          ip,
		Chain:       primaryChain,
		Chains:      chains,
		Rule:        rule,
		RulePayload: rulePayload,
		Upload:      upload,
		Download:    download,
		Connections: writer.Int64Ptr(connections),
		SourceIP:    sourceIP,
		TimestampMS: nowMS,
	}

	var onAdded func(writer.TrafficUpdate)
	if c.realtime != nil {
		onAdded = func(_ writer.TrafficUpdate) {
			c.realtime.RecordTraffic(c.instanceID, realtime.TrafficMeta{
				Domain:      domain,
				IP:          ip,
				SourceIP:    sourceIP,
				Chains:      chains,
				Rule:        rule,
				RulePayload: rulePayload,
				Upload:      upload,
				Download:    download,
			}, connections, nowMS)
		}
	}
	c.batchBuffer.AddWithHook(c.instanceID, upd, onAdded)
}

func addGeoAgg(m map[string]*geoTrafficAgg, ip string, up, down, conns int64) {
	agg := m[ip]
	if agg == nil {
		agg = &geoTrafficAgg{}
		m[ip] = agg
	}
	agg.upload += up
	agg.download += down
	agg.connections += conns
}

func (c *Collector) dispatchGeoLookups(batch map[string]*geoTrafficAgg, nowMS int64) {
	if len(batch) == 0 || c.geoLookup == nil {
		return
	}

	c.geoQueueMu.Lock()
	if c.geoClosed || c.geoCtx.Err() != nil {
		c.geoQueueMu.Unlock()
		return
	}
	if !c.geoWorkersStarted {
		c.geoWorkersStarted = true
		for i := 0; i < c.geoWorkers; i++ {
			c.geoWorkerWG.Add(1)
			go c.runGeoWorker()
		}
	}
	if c.geoPending == nil {
		c.geoPending = make(map[string]*geoPendingJob)
	}

	enqueued := 0
	for ip, agg := range batch {
		if existing, ok := c.geoPending[ip]; ok {
			// 同 IP 仍在等待队列中：直接原地合并流量增量，不额外占槽位。
			existing.upload += agg.upload
			existing.download += agg.download
			existing.connections += agg.connections
			if nowMS > existing.tsMS {
				existing.tsMS = nowMS
			}
			continue
		}
		if len(c.geoPending) >= c.maxGeoPending {
			c.geoDropped.Add(1)
			continue
		}
		c.geoPending[ip] = &geoPendingJob{
			ip:          ip,
			upload:      agg.upload,
			download:    agg.download,
			connections: agg.connections,
			tsMS:        nowMS,
		}
		c.geoOrder = append(c.geoOrder, ip)
		enqueued++
	}
	if len(c.geoPending) > 0 && c.geoDrainCh == nil {
		c.geoDrainCh = make(chan struct{})
	}
	c.geoQueueMu.Unlock()

	wakeN := enqueued
	if wakeN > c.geoWorkers {
		wakeN = c.geoWorkers
	}
	for i := 0; i < wakeN; i++ {
		select {
		case c.geoWake <- struct{}{}:
		default:
			return
		}
	}
}

func (c *Collector) runGeoWorker() {
	defer c.geoWorkerWG.Done()
	for {
		job, ok := c.popGeoJob()
		if !ok {
			select {
			case <-c.geoCtx.Done():
				return
			case <-c.geoWake:
				continue
			}
		}
		c.executeGeoJob(job)
		c.finishGeoJob()
	}
}

func (c *Collector) popGeoJob() (geoPendingJob, bool) {
	c.geoQueueMu.Lock()
	defer c.geoQueueMu.Unlock()

	for len(c.geoOrder) > 0 {
		if c.geoClosed {
			return geoPendingJob{}, false
		}
		ip := c.geoOrder[0]
		c.geoOrder[0] = ""
		c.geoOrder = c.geoOrder[1:]
		if len(c.geoOrder) == 0 {
			c.geoOrder = nil
		} else if cap(c.geoOrder) > 64 && len(c.geoOrder)*2 < cap(c.geoOrder) {
			compacted := make([]string, len(c.geoOrder))
			copy(compacted, c.geoOrder)
			c.geoOrder = compacted
		}
		job := c.geoPending[ip]
		if job == nil {
			continue
		}
		delete(c.geoPending, ip)
		c.geoInFlight++
		return *job, true
	}
	return geoPendingJob{}, false
}

func (c *Collector) executeGeoJob(job geoPendingJob) {
	if c.geoCtx.Err() != nil {
		return
	}
	lookupCtx, cancel := context.WithTimeout(c.geoCtx, defaultGeoTimeout)
	loc, err := c.geoLookup.Lookup(lookupCtx, job.ip)
	cancel()
	if err != nil || loc == nil {
		return
	}

	res := buffer.GeoResult{
		IP:          job.ip,
		Geo:         loc,
		Upload:      job.upload,
		Download:    job.download,
		Connections: job.connections,
		TimestampMS: job.tsMS,
	}
	var onAdded func(buffer.GeoResult)
	if c.realtime != nil {
		onAdded = func(g buffer.GeoResult) {
			c.realtime.RecordCountryTraffic(c.instanceID, g.Geo, g.Upload, g.Download, g.Connections, g.TimestampMS)
		}
	}
	c.batchBuffer.AddGeoResultWithHook(res, onAdded)
}

func (c *Collector) finishGeoJob() {
	c.geoQueueMu.Lock()
	c.geoInFlight--
	if len(c.geoPending) == 0 && c.geoInFlight == 0 && c.geoDrainCh != nil {
		close(c.geoDrainCh)
		c.geoDrainCh = nil
	}
	c.geoQueueMu.Unlock()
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
			hooks.OnTrafficCommitted = func(remaining []writer.TrafficUpdate) {
				c.realtime.ClearTraffic(c.instanceID)
				for _, upd := range remaining {
					c.realtime.RecordTraffic(c.instanceID, realtime.TrafficMeta{
						Domain:      upd.Domain,
						IP:          upd.IP,
						SourceIP:    upd.SourceIP,
						Chains:      upd.Chains,
						Rule:        upd.Rule,
						RulePayload: upd.RulePayload,
						Upload:      upd.Upload,
						Download:    upd.Download,
					}, writer.NormalizeConnections(upd.Connections), upd.TimestampMS)
				}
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
		DroppedSnapshots:     dropped,
		CounterResets:        c.counterResets.Load(),
		BaselinedConnections: c.baselined.Load(),
		StaleCleaned:         c.staleCleaned.Load(),
		CapacityEvictions:    c.capacityEvictions.Load(),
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
