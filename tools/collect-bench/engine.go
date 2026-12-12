package main

import (
	"context"
	"io"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/traffic/buffer"
	"github.com/Derrors/ohmynet/internal/traffic/collector"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

// LifetimeBucketStats 记录单个连接寿命分组的匿名汇总计数（绝不含域名、IP、进程名或设备信息）。
type LifetimeBucketStats struct {
	ClosedCount      int64   `json:"closed_count"`
	CapturedUpload   int64   `json:"captured_upload"`
	CapturedDownload int64   `json:"captured_download"`
	EstTailUpLoss    float64 `json:"est_tail_up_loss"`
	EstTailDownLoss  float64 `json:"est_tail_down_loss"`
}

// MinuteRecord 记录单分钟的纯数值汇总指标，落盘于 .local/stages/M6d/data/tier-<ms>ms.jsonl。
// 不包含任何域名、IP、主机名、进程名、设备名或 secret。
type MinuteRecord struct {
	MinuteUTC string `json:"minute_utc"` // "2006-01-02T15:04:00"（与 traffic.db minute_stats 口径一致）
	Interval  int    `json:"interval_ms"`

	// 真值：/connections 全局累计计数差值
	TruthUploadDelta   int64 `json:"truth_upload_delta"`
	TruthDownloadDelta int64 `json:"truth_download_delta"`
	TruthReset         bool  `json:"truth_reset"`

	// 被捕获量：直接复用 internal/traffic/collector.Collector 增量算法
	CapturedUpload      int64 `json:"captured_upload"`
	CapturedDownload    int64 `json:"captured_download"`
	CapturedConnections int64 `json:"captured_connections"`
	CounterResets       int64 `json:"counter_resets"`
	BaselinedConns      int64 `json:"baselined_conns"`

	// 辅助参照：/traffic WebSocket 每秒速率积分
	TrafficWSUp     int64 `json:"traffic_ws_up"`
	TrafficWSDown   int64 `json:"traffic_ws_down"`
	TrafficWSFrames int64 `json:"traffic_ws_frames"`

	// 按连接寿命分组（<1s / 1-10s / >10s）的观测与估计漏计来源
	BucketLT1s    LifetimeBucketStats `json:"bucket_lt_1s"`
	Bucket1sTo10s LifetimeBucketStats `json:"bucket_1s_10s"`
	BucketGT10s   LifetimeBucketStats `json:"bucket_gt_10s"`
	// UnseenEphemeral*：扣除已观测关闭连接尾部估计后，仍剩余的未归属字节（归因于两次采样之间开始并结束的 <interval 超短连接）
	EstUnseenUpLoss   float64 `json:"est_unseen_up_loss"`
	EstUnseenDownLoss float64 `json:"est_unseen_down_loss"`

	// WS 负载与活动连接规模
	WSFrames         int64   `json:"ws_frames"`
	WSBytes          int64   `json:"ws_bytes"`
	WSMaxFrameBytes  int64   `json:"ws_max_frame_bytes"`
	WSAvgFrameBytes  float64 `json:"ws_avg_frame_bytes"`
	WSBytesPerSec    float64 `json:"ws_bytes_per_sec"`
	ActiveConnsAvg   float64 `json:"active_conns_avg"`
	ActiveConnsMax   int     `json:"active_conns_max"`
	ActiveConnsSum   int64   `json:"-"`

	// 进程资源占用（单核百分比与 RSS KiB）
	MihomoCPUPctAvg float64 `json:"mihomo_cpu_pct_avg"`
	MihomoCPUPctMax float64 `json:"mihomo_cpu_pct_max"`
	MihomoCPUSamps  int     `json:"mihomo_cpu_samples"`
	BenchCPUPctAvg  float64 `json:"bench_cpu_pct_avg"`
	BenchCPUSamps   int     `json:"bench_cpu_samples"`
	BenchRSSKiBMax  int64   `json:"bench_rss_kib_max"`

	mihomoCPUSum float64
	benchCPUSum  float64
	firstSnapMS  int64
	lastSnapMS   int64
}

// memTrafficWriter 实现 buffer.TrafficWriter，仅按分钟累加被捕获的上下行字节和连接数，丢弃全部维度明文字段。
type memTrafficWriter struct {
	mu      sync.Mutex
	minutes map[string]*minuteCaptured
}

type minuteCaptured struct {
	upload      int64
	download    int64
	connections int64
}

func newMemTrafficWriter() *memTrafficWriter {
	return &memTrafficWriter{minutes: make(map[string]*minuteCaptured)}
}

var _ buffer.TrafficWriter = (*memTrafficWriter)(nil)

func (w *memTrafficWriter) WriteTrafficBatch(_ context.Context, _ string, updates []writer.TrafficUpdate) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, u := range updates {
		mk := normalize.ToMinuteKey(time.UnixMilli(u.TimestampMS).UTC())
		mc := w.minutes[mk]
		if mc == nil {
			mc = &minuteCaptured{}
			w.minutes[mk] = mc
		}
		mc.upload += u.Upload
		mc.download += u.Download
		mc.connections += writer.NormalizeConnections(u.Connections)
	}
	return nil
}

func (w *memTrafficWriter) WriteCountryBatch(_ context.Context, _ string, _ []writer.CountryUpdate) error {
	return nil
}

func (w *memTrafficWriter) drainMinute(mk string) minuteCaptured {
	w.mu.Lock()
	defer w.mu.Unlock()
	if mc, ok := w.minutes[mk]; ok {
		out := *mc
		delete(w.minutes, mk)
		return out
	}
	return minuteCaptured{}
}

func (w *memTrafficWriter) snapshotAll() map[string]minuteCaptured {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[string]minuteCaptured, len(w.minutes))
	for k, v := range w.minutes {
		out[k] = *v
	}
	return out
}

type shadowConn struct {
	startMS       int64
	firstSeenMS   int64
	lastSeenMS    int64
	lastUpload    int64
	lastDownload  int64
	capturedUp    int64
	capturedDown  int64
	lastStepUp    int64
	lastStepDown  int64
	preexisting   bool
}

// BenchEngine 复用 internal/traffic/collector.Collector 计算被捕获流量，并同步统计真值差值、寿命分组与 WS 负载。
type BenchEngine struct {
	mu         sync.Mutex
	intervalMS int
	now        time.Time
	startedMS  int64
	col        *collector.Collector
	writer     *memTrafficWriter

	hasPrevTruth  bool
	prevTruthUp   int64
	prevTruthDown int64

	prevCounterResets int64
	prevBaselined     int64

	shadow map[string]*shadowConn
	mins   map[string]*MinuteRecord
}

// NewBenchEngine 创建单档采样实验引擎。
func NewBenchEngine(intervalMS int, startTime time.Time) *BenchEngine {
	if startTime.IsZero() {
		startTime = time.Now().UTC()
	}
	w := newMemTrafficWriter()
	e := &BenchEngine{
		intervalMS: intervalMS,
		now:        startTime.UTC(),
		startedMS:  startTime.UTC().UnixMilli(),
		writer:     w,
		shadow:     make(map[string]*shadowConn),
		mins:       make(map[string]*MinuteRecord),
	}
	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	e.col = collector.New(collector.Options{
		InstanceID:             "m6d-bench",
		Writer:                 w,
		Logger:                 discardLog,
		Clock:                  func() time.Time { return e.now },
		FlushInterval:          24 * time.Hour,
		FlushMaxBufferSize:     1 << 30,
		CleanupInterval:        collector.DefaultCleanupInterval,
		StaleConnectionTimeout: collector.DefaultStaleConnectionTimeout,
		MaxActiveConnections:   collector.DefaultMaxActiveConnections,
	})
	return e
}

func (e *BenchEngine) getOrCreateMinuteLocked(mk string) *MinuteRecord {
	m := e.mins[mk]
	if m == nil {
		m = &MinuteRecord{
			MinuteUTC: mk,
			Interval:  e.intervalMS,
		}
		e.mins[mk] = m
	}
	return m
}

// IngestConnectionsSnapshot 处理单帧 /connections 快照：
//   - 先构造去除全部域名/IP/设备元数据的匿名副本喂给生产 collector.Collector.ProcessSnapshot；
//   - 同步计算全局真值差值、回退检测、连接寿命分组与 WS 负载统计。
func (e *BenchEngine) IngestConnectionsSnapshot(at time.Time, rawFrameBytes int, data *mihomo.ConnectionsData) {
	if data == nil || data.Connections == nil {
		return
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	ts := at.UTC()
	e.now = ts
	nowMS := ts.UnixMilli()
	mk := normalize.ToMinuteKey(ts)
	m := e.getOrCreateMinuteLocked(mk)

	// 1. WS 帧体积与活动连接数统计
	m.WSFrames++
	m.WSBytes += int64(rawFrameBytes)
	if int64(rawFrameBytes) > m.WSMaxFrameBytes {
		m.WSMaxFrameBytes = int64(rawFrameBytes)
	}
	if m.firstSnapMS == 0 || nowMS < m.firstSnapMS {
		m.firstSnapMS = nowMS
	}
	if nowMS > m.lastSnapMS {
		m.lastSnapMS = nowMS
	}
	nConns := len(data.Connections)
	m.ActiveConnsSum += int64(nConns)
	if nConns > m.ActiveConnsMax {
		m.ActiveConnsMax = nConns
	}

	// 2. 真值（downloadTotal / uploadTotal）差值与回退检测
	if !e.hasPrevTruth {
		e.hasPrevTruth = true
		e.prevTruthUp = data.UploadTotal
		e.prevTruthDown = data.DownloadTotal
	} else {
		var upDelta, downDelta int64
		if data.UploadTotal < e.prevTruthUp || data.DownloadTotal < e.prevTruthDown {
			m.TruthReset = true
			upDelta = data.UploadTotal
			downDelta = data.DownloadTotal
		} else {
			upDelta = data.UploadTotal - e.prevTruthUp
			downDelta = data.DownloadTotal - e.prevTruthDown
		}
		m.TruthUploadDelta += upDelta
		m.TruthDownloadDelta += downDelta
		e.prevTruthUp = data.UploadTotal
		e.prevTruthDown = data.DownloadTotal
	}

	// 3. 构造匿名副本并喂给生产 collector.Collector（完全一致的增量/基线/回退/驱逐语义，且不保留域名/IP）
	anon := &mihomo.ConnectionsData{
		DownloadTotal: data.DownloadTotal,
		UploadTotal:   data.UploadTotal,
		Memory:        data.Memory,
		Connections:   make([]mihomo.Connection, len(data.Connections)),
	}
	currentIDs := make(map[string]struct{}, len(data.Connections))
	for i := range data.Connections {
		src := &data.Connections[i]
		anon.Connections[i] = mihomo.Connection{
			ID:       src.ID,
			Upload:   src.Upload,
			Download: src.Download,
			Start:    src.Start,
			Metadata: mihomo.ConnectionMetadata{
				Host:          "anon.example.com",
				DestinationIP: "192.0.2.1",
				SourceIP:      "192.0.2.2",
			},
			Chains: []string{"ANON"},
			Rule:   "ANON",
		}
		if src.ID == "" {
			continue
		}
		currentIDs[src.ID] = struct{}{}

		sc, ok := e.shadow[src.ID]
		if !ok {
			pre := collector.IsPreexistingConnection(src.Start, e.startedMS)
			startMS := parseStartMS(src.Start, nowMS)
			var capUp, capDown int64
			if !pre {
				capUp = src.Upload
				capDown = src.Download
			}
			e.shadow[src.ID] = &shadowConn{
				startMS:      startMS,
				firstSeenMS:  nowMS,
				lastSeenMS:   nowMS,
				lastUpload:   src.Upload,
				lastDownload: src.Download,
				capturedUp:   capUp,
				capturedDown: capDown,
				lastStepUp:   capUp,
				lastStepDown: capDown,
				preexisting:  pre,
			}
			continue
		}
		var dUp, dDown int64
		if src.Upload < sc.lastUpload || src.Download < sc.lastDownload {
			dUp = src.Upload
			dDown = src.Download
		} else {
			dUp = src.Upload - sc.lastUpload
			dDown = src.Download - sc.lastDownload
		}
		sc.lastUpload = src.Upload
		sc.lastDownload = src.Download
		sc.lastSeenMS = nowMS
		sc.capturedUp += dUp
		sc.capturedDown += dDown
		sc.lastStepUp = dUp
		sc.lastStepDown = dDown
	}

	e.col.ProcessSnapshot(anon)
	_ = e.col.FlushNow(context.Background())

	st := e.col.Status()
	m.CounterResets += st.CounterResets - e.prevCounterResets
	m.BaselinedConns += st.BaselinedConnections - e.prevBaselined
	e.prevCounterResets = st.CounterResets
	e.prevBaselined = st.BaselinedConnections

	// 4. 统计本帧消失（已关闭）连接的寿命分组及末采样间隔尾部漏计估计
	for id, sc := range e.shadow {
		if _, alive := currentIDs[id]; alive {
			continue
		}
		delete(e.shadow, id)

		// 估计寿命：以最后观测到时刻 + 0.5*interval 减去连接开始时间
		durMS := (sc.lastSeenMS - sc.startMS) + int64(e.intervalMS)/2
		if durMS < 0 {
			durMS = int64(e.intervalMS) / 2
		}

		// 估计末间隔尾部漏计：连接在 [lastSeen, nextTick] 期间平均存活 0.5 个采样间隔，
		// 用最后一步增量的一半作为保守尾部漏计估计（空闲连接末步为 0 则尾部估计为 0）。
		tailUp := 0.5 * float64(sc.lastStepUp)
		tailDown := 0.5 * float64(sc.lastStepDown)

		var bucket *LifetimeBucketStats
		switch {
		case durMS < 1000:
			bucket = &m.BucketLT1s
		case durMS <= 10_000:
			bucket = &m.Bucket1sTo10s
		default:
			bucket = &m.BucketGT10s
		}
		bucket.ClosedCount++
		bucket.CapturedUpload += sc.capturedUp
		bucket.CapturedDownload += sc.capturedDown
		bucket.EstTailUpLoss += tailUp
		bucket.EstTailDownLoss += tailDown
	}
}

// IngestTrafficTick 记录 /traffic WS 推送的每秒速率作为辅助参照。
func (e *BenchEngine) IngestTrafficTick(at time.Time, tick TrafficTick) {
	e.mu.Lock()
	defer e.mu.Unlock()
	mk := normalize.ToMinuteKey(at.UTC())
	m := e.getOrCreateMinuteLocked(mk)
	if tick.Up > 0 {
		m.TrafficWSUp += tick.Up
	}
	if tick.Down > 0 {
		m.TrafficWSDown += tick.Down
	}
	m.TrafficWSFrames++
}

// IngestResourceSample 记录某分钟内的 mihomo CPU、bench CPU 与 RSS 观测值。
func (e *BenchEngine) IngestResourceSample(at time.Time, mihomoCPUPct float64, hasMihomoCPU bool, benchCPUPct float64, hasBenchCPU bool, benchRSSKiB int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	mk := normalize.ToMinuteKey(at.UTC())
	m := e.getOrCreateMinuteLocked(mk)
	if hasMihomoCPU {
		m.mihomoCPUSum += mihomoCPUPct
		m.MihomoCPUSamps++
		if mihomoCPUPct > m.MihomoCPUPctMax {
			m.MihomoCPUPctMax = mihomoCPUPct
		}
	}
	if hasBenchCPU {
		m.benchCPUSum += benchCPUPct
		m.BenchCPUSamps++
	}
	if benchRSSKiB > m.BenchRSSKiBMax {
		m.BenchRSSKiBMax = benchRSSKiB
	}
}

// DrainCompletedMinutes 导出并移除所有早于 currentMinuteUTC 的完整分钟记录。
func (e *BenchEngine) DrainCompletedMinutes(now time.Time) []MinuteRecord {
	e.mu.Lock()
	defer e.mu.Unlock()
	curMK := normalize.ToMinuteKey(now.UTC())
	var keys []string
	for k := range e.mins {
		if k < curMK {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]MinuteRecord, 0, len(keys))
	for _, k := range keys {
		rec := e.finalizeMinuteLocked(k, true)
		out = append(out, rec)
		delete(e.mins, k)
	}
	return out
}

// DrainAllMinutes 导出全部尚未落盘的分钟记录（在单档结束或停止时调用）。
func (e *BenchEngine) DrainAllMinutes() []MinuteRecord {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.col.FlushNow(context.Background())
	var keys []string
	for k := range e.mins {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]MinuteRecord, 0, len(keys))
	for _, k := range keys {
		rec := e.finalizeMinuteLocked(k, true)
		out = append(out, rec)
		delete(e.mins, k)
	}
	return out
}

// SnapshotMinutes 非破坏性读取当前所有分钟记录（供测试检查）。
func (e *BenchEngine) SnapshotMinutes() []MinuteRecord {
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.col.FlushNow(context.Background())
	var keys []string
	for k := range e.mins {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]MinuteRecord, 0, len(keys))
	for _, k := range keys {
		out = append(out, e.finalizeMinuteLocked(k, false))
	}
	return out
}

func (e *BenchEngine) finalizeMinuteLocked(mk string, drainWriter bool) MinuteRecord {
	m := *e.mins[mk]
	var capStats minuteCaptured
	if drainWriter {
		capStats = e.writer.drainMinute(mk)
	} else {
		capStats = e.writer.snapshotAll()[mk]
	}
	m.CapturedUpload = capStats.upload
	m.CapturedDownload = capStats.download
	m.CapturedConnections = capStats.connections

	if m.WSFrames > 0 {
		m.WSAvgFrameBytes = float64(m.WSBytes) / float64(m.WSFrames)
		m.ActiveConnsAvg = float64(m.ActiveConnsSum) / float64(m.WSFrames)
		spanSec := float64(m.lastSnapMS-m.firstSnapMS) / 1000.0
		if spanSec < 1.0 {
			spanSec = float64(m.WSFrames) * float64(m.Interval) / 1000.0
		}
		if spanSec > 0 {
			m.WSBytesPerSec = float64(m.WSBytes) / spanSec
		}
	}
	if m.MihomoCPUSamps > 0 {
		m.MihomoCPUPctAvg = m.mihomoCPUSum / float64(m.MihomoCPUSamps)
	}
	if m.BenchCPUSamps > 0 {
		m.BenchCPUPctAvg = m.benchCPUSum / float64(m.BenchCPUSamps)
	}

	// 计算未见超短连接（< interval）漏计归因：真值差额减去已观测关闭连接尾部估计
	rawGapUp := float64(m.TruthUploadDelta - m.CapturedUpload)
	rawGapDown := float64(m.TruthDownloadDelta - m.CapturedDownload)
	estTailUp := m.BucketLT1s.EstTailUpLoss + m.Bucket1sTo10s.EstTailUpLoss + m.BucketGT10s.EstTailUpLoss
	estTailDown := m.BucketLT1s.EstTailDownLoss + m.Bucket1sTo10s.EstTailDownLoss + m.BucketGT10s.EstTailDownLoss
	if rawGapUp > estTailUp {
		m.EstUnseenUpLoss = rawGapUp - estTailUp
	}
	if rawGapDown > estTailDown {
		m.EstUnseenDownLoss = rawGapDown - estTailDown
	}
	return m
}

func parseStartMS(start string, fallbackMS int64) int64 {
	if start == "" {
		return fallbackMS
	}
	if t, err := time.Parse(time.RFC3339Nano, start); err == nil {
		return t.UTC().UnixMilli()
	}
	if t, err := time.Parse(time.RFC3339, start); err == nil {
		return t.UTC().UnixMilli()
	}
	return fallbackMS
}
