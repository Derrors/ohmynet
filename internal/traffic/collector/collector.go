// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/collector/gateway.collector.ts
//
// 相对 neko-master 的有意偏差说明：
//   - 计数器回退改为上行与下行各自独立判定：仅某单方向回退时，该方向按新累计值计入、另一方向仍按差值计入，
//     且不将连接重置为新连接（避免未回退方向把全部历史累计字节重复计入形成流量尖峰，并避免多计连接数）；
//     仅当上行与下行同时回退时，才置 counted=false 按新连接重新计数。
package collector

import (
	"cmp"
	"container/list"
	"context"
	"errors"
	"log/slog"
	"slices"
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

func (c *Collector) processHubSnapshot(snap mihomo.Snapshot) {
	// 心跳/保活包（Connections 为 nil）既不构成连接缺席，也不推进生产序号或断档判定。
	if snap.Data == nil || snap.Data.Connections == nil {
		return
	}

	streamGap := false
	hasSeqMeta := snap.SessionID > 0 && snap.CompleteSeq > 0
	c.connMu.Lock()
	if hasSeqMeta {
		if c.hasProducerMeta {
			if snap.SessionID != c.lastProducerSession || snap.CompleteSeq != c.lastProducerSeq+1 {
				streamGap = true
			}
		} else if c.snapshotSeq > 0 {
			// 从无生产者序号元数据帧（或重订阅前的旧帧）恢复到有序号帧时，
			// 不能仅凭本地已消费序号视作与上一帧连续，必须推进断档。
			streamGap = true
		}
		c.hasProducerMeta = true
		c.lastProducerSession = snap.SessionID
		c.lastProducerSeq = snap.CompleteSeq
	} else {
		// 订阅流帧未携带与消息原子同行的生产者序号元数据时，无法证实未发生覆盖丢帧，
		// 统一走明确保守断档分支，不依赖另一次原子读 sub.Dropped() 猜测连续性。
		c.hasProducerMeta = false
		c.lastProducerSession = 0
		c.lastProducerSeq = 0
		streamGap = true
	}
	c.connMu.Unlock()

	c.processSnapshot(snap.Data, streamGap)
}

// ProcessSnapshot 处理单次 /connections 快照，计算增量并写入 BatchBuffer 与 RealtimeStore。
func (c *Collector) ProcessSnapshot(data *mihomo.ConnectionsData) {
	c.processSnapshot(data, false)
}

func (c *Collector) processSnapshot(data *mihomo.ConnectionsData, streamGap bool) {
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
	overflowBaselinedCount := 0

	c.connMu.Lock()
	if streamGap {
		c.continuityEpoch++
	}
	c.snapshotSeq++
	c.lastSnapshotAtMS = nowMS
	inOverflowAtFrameStart := c.overflowDegraded
	overflowMaxStart := c.overflowMaxStartMS
	overflowAllHaveStart := c.overflowAllHaveStartMS

	// 1. 线性归类本帧连接：区分已跟踪与新增（同帧重复 ID 仅处理首次），避免遍历期间被后续新连接连锁驱逐。
	// 若已跟踪活动对象与当前样本均具备可信 Start 且不等，说明同一 ID 已被新连接复用，
	// 结算前直接移除旧活动对象并转交既有新连接路径，确保帧末逐出记忆留存本帧新身份与基线。
	existingIndices := make([]int, 0, len(data.Connections))
	newIndices := make([]int, 0)
	var activeDiffStart map[string]struct{}
	for i := range data.Connections {
		id := data.Connections[i].ID
		if id == "" {
			continue
		}
		if _, dup := currentIDs[id]; dup {
			continue
		}
		currentIDs[id] = struct{}{}
		if existing, ok := c.activeConnections[id]; ok {
			if existing.hasStartMS {
				if startMS, hasStartMS := ParseConnectionStartMS(data.Connections[i].Start); hasStartMS && existing.startMS != startMS {
					delete(c.activeConnections, id)
					if activeDiffStart == nil {
						activeDiffStart = make(map[string]struct{})
					}
					activeDiffStart[id] = struct{}{}
					newIndices = append(newIndices, i)
					continue
				}
			}
			existingIndices = append(existingIndices, i)
		} else {
			newIndices = append(newIndices, i)
		}
	}

	// 2. 先清理本帧已正常关闭的连接（与 neko-master 一致：关闭前最后不足 1 秒的增量自然丢失），
	//    将「正常关闭」与「超过上限触发的容量驱逐」严格分离。
	for connID := range c.activeConnections {
		if _, alive := currentIDs[connID]; !alive {
			delete(c.activeConnections, connID)
		}
	}

	// 3. 优先结算本帧仍存在的已跟踪连接增量并刷新其时间戳，保证老连接绝不在计算增量前被提前驱逐。
	for _, idx := range existingIndices {
		conn := &data.Connections[idx]
		existing := c.activeConnections[conn.ID]

		// 按上行与下行各自计算增量或处理计数器回退；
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

		// 即使空闲也刷新 lastUpload/lastDownload/lastSeenMS；有实际字节增量时同步推进 lastActivityMS。
		existing.lastUpload = conn.Upload
		existing.lastDownload = conn.Download
		existing.lastSeenMS = nowMS

		if uploadDelta > 0 || downloadDelta > 0 {
			existing.lastActivityMS = nowMS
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

	// 4. 批量接入本帧新增连接（不在循环内逐条扫描全表）。
	for _, idx := range newIndices {
		conn := &data.Connections[idx]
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

		startMS, hasStartMS := ParseConnectionStartMS(conn.Start)
		preexisting := IsPreexistingConnection(conn.Start, c.startedAtMS)
		_, replacedActiveDiffStart := activeDiffStart[conn.ID]
		evictedPrev, wasEvicted := c.consumeCapacityEvictedLocked(conn.ID)
		if replacedActiveDiffStart {
			evictedPrev, wasEvicted = nil, false
		}

		var (
			uploadDelta      int64
			downloadDelta    int64
			connDelta        int64
			counted          bool
			activityMS       int64
			overflowBaseline bool
		)

		// 判定有界驱逐记忆重入时的连接身份：
		//   - 双方均有启动时间且相等：凭可信启动时间确认同一连接（即使期间发生 Hub 丢帧或重连）；
		//   - 双方均有启动时间但不同：ID 被新连接复用，按常规新连接路径处理；
		//   - 双方均缺启动时间：
		//       * 紧邻上一完整快照且期间无生产端丢帧/重连断档（nil 心跳不中断连续性）：确认同一连接并精确算差；
		//       * 紧邻上一已消费帧但期间发生已知丢帧/重连/重订阅断档：无法证实是否发生过关闭复用，按保守基线建档；
		//       * 期间明确消费过不含该 ID 的完整快照（明示缺席）：确认为全新连接，按初始流量与新连接计费；
		//   - 仅一侧具备启动时间：紧邻下一消费帧时身份不可确认按保守基线建档，明示缺席后按新连接处理。
		nextConsumed := wasEvicted && c.snapshotSeq == evictedPrev.evictedAtSeq+1
		noGap := wasEvicted && c.continuityEpoch == evictedPrev.evictedEpoch
		evictedContinuous := nextConsumed && noGap
		bothHaveStart := wasEvicted && evictedPrev.hasStartMS && hasStartMS
		bothLackStart := wasEvicted && !evictedPrev.hasStartMS && !hasStartMS
		evictedDiffStart := bothHaveStart && evictedPrev.startMS != startMS
		evictedSameConn := wasEvicted && ((bothHaveStart && evictedPrev.startMS == startMS) ||
			(bothLackStart && evictedContinuous))
		evictedAmbiguous := wasEvicted && !evictedSameConn && nextConsumed && !evictedDiffStart

		if evictedSameConn {
			upReset := conn.Upload < evictedPrev.lastUpload
			downReset := conn.Download < evictedPrev.lastDownload
			if upReset {
				uploadDelta = conn.Upload
			} else {
				uploadDelta = conn.Upload - evictedPrev.lastUpload
			}
			if downReset {
				downloadDelta = conn.Download
			} else {
				downloadDelta = conn.Download - evictedPrev.lastDownload
			}
			if upReset || downReset {
				counterResets++
			}
			counted = evictedPrev.counted
			if upReset && downReset {
				counted = false
			}
			if uploadDelta > 0 || downloadDelta > 0 {
				activityMS = nowMS
				if !counted {
					connDelta = 1
					counted = true
				}
			} else {
				baselinedCount++
			}
		} else {
			if !preexisting && !evictedAmbiguous && !evictedDiffStart && !replacedActiveDiffStart && inOverflowAtFrameStart {
				// 超限降级期间，仅对确实未知的连接按高水位猜测降级：若已命中驱逐记忆或原活动对象且双方均具备不同可信 Start
				// （evictedDiffStart / replacedActiveDiffStart），则身份已确证为新连接，不再被超限高水位压成未知基线（启动前仍受 preexisting 约束）；
				// 否则仅当所有被遗忘连接均具备合法启动时间且本连接启动时间严格更晚时才确认新连接。
				if !(overflowAllHaveStart && hasStartMS && startMS > overflowMaxStart) {
					overflowBaseline = true
				}
			}
			rebaselined := preexisting || evictedAmbiguous || overflowBaseline
			hasInitialTraffic := !rebaselined && (conn.Upload > 0 || conn.Download > 0)
			if rebaselined {
				baselinedCount++
			}
			if overflowBaseline {
				overflowBaselinedCount++
			}
			// 仅当本帧实际观测并计入了确认的新增流量时才标记为本帧活跃；
			// 重基线连接（启动前存量、身份不可确认重入或超限降级建基线）无确认增量，不得冒充活跃去挤占真正增长的连接。
			if hasInitialTraffic {
				uploadDelta = conn.Upload
				downloadDelta = conn.Download
				connDelta = 1
				activityMS = nowMS
				counted = true
			} else {
				switch {
				case evictedAmbiguous:
					// 逐出记忆优先于仅凭新样本补出旧 Start 触发的启动前推断，避免无正当理由覆盖已有逐出计数证据；
					// 同时统一覆盖前次未计数、单向归零保持已计数以及双向同时回退开启新计数周期三种边界。
					counted = resolveEvictedAmbiguousCounted(evictedPrev, conn.Upload, conn.Download)
				case preexisting || overflowBaseline:
					// 启动前已产生流量的连接由旧进程计过连接数；超限降级遗忘后无法知晓前次计数状态，有流量时保守置真避免重计。
					counted = conn.Upload > 0 || conn.Download > 0
				default:
					counted = false
				}
			}
		}

		c.activeConnections[conn.ID] = &trackedConnection{
			id:             conn.ID,
			domain:         domain,
			ip:             ip,
			chains:         chains,
			rule:           rule,
			rulePayload:    rulePayload,
			lastUpload:     conn.Upload,
			lastDownload:   conn.Download,
			totalUpload:    conn.Upload,
			totalDownload:  conn.Download,
			counted:        counted,
			sourceIP:       sourceIP,
			startMS:        startMS,
			hasStartMS:     hasStartMS,
			lastSeenMS:     nowMS,
			lastActivityMS: activityMS,
		}

		if uploadDelta > 0 || downloadDelta > 0 {
			c.recordDelta(domain, ip, sourceIP, chains, rule, rulePayload, uploadDelta, downloadDelta, connDelta, nowMS)
			if c.geoLookup != nil && ip != "" {
				addGeoAgg(geoBatchByIP, ip, uploadDelta, downloadDelta, connDelta)
			}
			hasNewTraffic = true
		}
	}

	// 5. 若全帧合并后仍超过硬上限，按确定性次序 (lastSeenMS, lastActivityMS, id) 单次批量裁剪至上限，
	//    并依据本帧是否发生驱逐记忆溢出同步维护有界超限降级状态。
	enteredOverflow, exitedOverflow, forgottenInFrame := c.pruneActiveConnectionsToCapLocked()

	shouldNotify := false
	if hasNewTraffic && c.onTrafficUpdate != nil && nowMS-c.lastBroadcastMS > c.broadcastThrottle.Milliseconds() {
		c.lastBroadcastMS = nowMS
		shouldNotify = true
	}
	c.connMu.Unlock()

	if overflowBaselinedCount > 0 {
		c.overflowBaselined.Add(int64(overflowBaselinedCount))
	}
	if enteredOverflow {
		c.logger.Warn("collector entered bounded overflow degradation because evicted connections exceeded eviction memory",
			"instance_id", c.instanceID, "cap", c.maxActiveConnections, "forgotten_in_frame", forgottenInFrame)
	}
	if exitedOverflow {
		c.logger.Info("collector exited bounded overflow degradation after live connections fit within tracking and eviction memory",
			"instance_id", c.instanceID, "cap", c.maxActiveConnections)
	}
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

func (c *Collector) pruneActiveConnectionsToCapLocked() (enteredOverflow bool, exitedOverflow bool, forgottenInFrame int) {
	excess := len(c.activeConnections) - c.maxActiveConnections
	if excess <= 0 {
		if c.overflowDegraded {
			c.overflowDegraded = false
			c.overflowMaxStartMS = 0
			c.overflowAllHaveStartMS = false
			c.overflowDegradedActive.Store(false)
			exitedOverflow = true
		}
		return false, exitedOverflow, 0
	}
	type evictCandidate struct {
		id             string
		lastSeenMS     int64
		lastActivityMS int64
		startMS        int64
		hasStartMS     bool
	}
	compareCandidate := func(a, b evictCandidate) int {
		if d := cmp.Compare(a.lastSeenMS, b.lastSeenMS); d != 0 {
			return d
		}
		if d := cmp.Compare(a.lastActivityMS, b.lastActivityMS); d != 0 {
			return d
		}
		return cmp.Compare(a.id, b.id)
	}
	// 单条超限时走零分配 O(N) 线性选择；多条超限时单次 O(N log N) 确定性排序后批量裁剪。
	// 序关系 (lastSeenMS, lastActivityMS, id) 确保保留与驱逐完全不依赖 Go map 遍历顺序或帧内顺序。
	if excess == 1 {
		var victim evictCandidate
		hasVictim := false
		for id, conn := range c.activeConnections {
			cand := evictCandidate{
				id:             id,
				lastSeenMS:     conn.lastSeenMS,
				lastActivityMS: conn.lastActivityMS,
				startMS:        conn.startMS,
				hasStartMS:     conn.hasStartMS,
			}
			if !hasVictim || compareCandidate(cand, victim) < 0 {
				victim = cand
				hasVictim = true
			}
		}
		if hasVictim {
			victimConn := c.activeConnections[victim.id]
			delete(c.activeConnections, victim.id)
			c.recordCapacityEvictedLocked(victimConn)
			c.capacityEvictions.Add(1)
		}
		// 单条驱逐必能完整写入有界驱逐记忆（cap >= 1），本帧所有存活连接均受跟踪或记忆保护。
		if c.overflowDegraded {
			c.overflowDegraded = false
			c.overflowMaxStartMS = 0
			c.overflowAllHaveStartMS = false
			c.overflowDegradedActive.Store(false)
			exitedOverflow = true
		}
		return false, exitedOverflow, 0
	}
	candidates := make([]evictCandidate, 0, len(c.activeConnections))
	for id, conn := range c.activeConnections {
		candidates = append(candidates, evictCandidate{
			id:             id,
			lastSeenMS:     conn.lastSeenMS,
			lastActivityMS: conn.lastActivityMS,
			startMS:        conn.startMS,
			hasStartMS:     conn.hasStartMS,
		})
	}
	slices.SortFunc(candidates, compareCandidate)

	if excess <= c.maxActiveConnections {
		for i := 0; i < excess; i++ {
			evictID := candidates[i].id
			evictConn := c.activeConnections[evictID]
			delete(c.activeConnections, evictID)
			c.recordCapacityEvictedLocked(evictConn)
		}
		c.capacityEvictions.Add(int64(excess))
		if c.overflowDegraded {
			c.overflowDegraded = false
			c.overflowMaxStartMS = 0
			c.overflowAllHaveStartMS = false
			c.overflowDegradedActive.Store(false)
			exitedOverflow = true
		}
		return false, exitedOverflow, 0
	}

	// 本帧驱逐数量超出有界驱逐记忆容量：前 forgotten 条被逐连接无法留存状态，进入超限降级；
	// 仅把能够留存的后 maxActiveConnections 条写入有界记忆，保持记忆结构始终严格有界。
	forgotten := excess - c.maxActiveConnections
	nextAllHaveStart := true
	var nextMaxStartMS int64
	for i := 0; i < forgotten; i++ {
		cand := candidates[i]
		delete(c.activeConnections, cand.id)
		if !cand.hasStartMS {
			nextAllHaveStart = false
		} else if nextAllHaveStart && cand.startMS > nextMaxStartMS {
			nextMaxStartMS = cand.startMS
		}
	}
	for i := forgotten; i < excess; i++ {
		evictID := candidates[i].id
		evictConn := c.activeConnections[evictID]
		delete(c.activeConnections, evictID)
		c.recordCapacityEvictedLocked(evictConn)
	}
	c.capacityEvictions.Add(int64(excess))

	enteredOverflow = !c.overflowDegraded
	c.overflowDegraded = true
	c.overflowMaxStartMS = nextMaxStartMS
	c.overflowAllHaveStartMS = nextAllHaveStart
	c.overflowDegradedActive.Store(true)
	return enteredOverflow, false, forgotten
}

// resolveEvictedAmbiguousCounted 在有界驱逐记忆以「身份不可确认」路径重入并重基线时，
// 按纯状态判定计算重基线后的 counted 标记：
//   - 前次本就未计过连接数（!prev.counted）：保持 false，待后续首个确认增量补计 1 次；
//   - 前次双方向均已计数且本帧双方向均严格回退（upload < prev.lastUpload && download < prev.lastDownload）：
//     视为新的连接计数周期，置 false，待后续首个确认增量计 1 次（不计入当前有歧义帧自身字节）；
//   - 其余情形（含单向归零、仅单向曾有流量而归零、以及未回退/继续增长）：保留前次已计数状态（true），避免重复计连接数。
func resolveEvictedAmbiguousCounted(prev *evictedBaseline, upload, download int64) bool {
	if prev == nil || !prev.counted {
		return false
	}
	if upload < prev.lastUpload && download < prev.lastDownload {
		return false
	}
	return true
}

func (c *Collector) recordCapacityEvictedLocked(conn *trackedConnection) {
	if conn == nil || c.maxActiveConnections <= 0 {
		return
	}
	if existing, ok := c.evictedIDs[conn.id]; ok {
		existing.lastUpload = conn.lastUpload
		existing.lastDownload = conn.lastDownload
		existing.counted = conn.counted
		existing.startMS = conn.startMS
		existing.hasStartMS = conn.hasStartMS
		existing.evictedAtSeq = c.snapshotSeq
		existing.evictedEpoch = c.continuityEpoch
		c.evictedOrder.MoveToBack(existing.elem)
		return
	}
	for c.evictedOrder.Len() >= c.maxActiveConnections {
		front := c.evictedOrder.Front()
		if front == nil {
			break
		}
		drop := c.evictedOrder.Remove(front).(*evictedBaseline)
		delete(c.evictedIDs, drop.id)
	}
	entry := &evictedBaseline{
		id:           conn.id,
		lastUpload:   conn.lastUpload,
		lastDownload: conn.lastDownload,
		counted:      conn.counted,
		startMS:      conn.startMS,
		hasStartMS:   conn.hasStartMS,
		evictedAtSeq: c.snapshotSeq,
		evictedEpoch: c.continuityEpoch,
	}
	entry.elem = c.evictedOrder.PushBack(entry)
	c.evictedIDs[conn.id] = entry
}

func (c *Collector) consumeCapacityEvictedLocked(connID string) (*evictedBaseline, bool) {
	entry, ok := c.evictedIDs[connID]
	if !ok {
		return nil, false
	}
	delete(c.evictedIDs, connID)
	if entry.elem != nil {
		c.evictedOrder.Remove(entry.elem)
		entry.elem = nil
	}
	return entry, true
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

	var onAdded func(writer.TrafficUpdate) uint64
	if c.realtime != nil {
		refNow := time.UnixMilli(nowMS).UTC()
		onAdded = func(_ writer.TrafficUpdate) uint64 {
			return c.realtime.RecordTrafficTracked(c.instanceID, realtime.TrafficMeta{
				Domain:      domain,
				IP:          ip,
				SourceIP:    sourceIP,
				Chains:      chains,
				Rule:        rule,
				RulePayload: rulePayload,
				Upload:      upload,
				Download:    download,
			}, connections, nowMS, refNow)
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
