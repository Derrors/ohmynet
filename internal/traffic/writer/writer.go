// Package writer 实现单写协程批量事务落库器，将聚合后的流量与国家增量
// 在单个 SQLite 事务内原子 upsert 到 traffic.db 的全部聚合与事实表。
//
// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/database/repositories/traffic-writer.repository.ts
//   - apps/collector/src/database/repositories/country.repository.ts
package writer

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/storage"
)

// TrafficUpdate 表示一条待落库的流量增量记录。
// Connections 为 nil 时按 1 计（与 neko-master normalizeConnections 保持一致），显式传 0 时按 0 计。
type TrafficUpdate struct {
	Domain      string
	IP          string
	Chain       string
	Chains      []string
	Rule        string
	RulePayload string
	Upload      int64
	Download    int64
	Connections *int64
	SourceIP    string
	TimestampMS int64
}

// Int64Ptr 辅助函数：构造显式连接数指针。
func Int64Ptr(v int64) *int64 { return &v }

// NormalizeConnections 将可选连接数规整为非负整数（nil 默认 1）。
func NormalizeConnections(v *int64) int64 {
	if v == nil {
		return 1
	}
	if *v < 0 {
		return 0
	}
	return *v
}

// CountryUpdate 表示一条待落库的国家/地区维度流量增量。
type CountryUpdate struct {
	Country     string
	CountryName string
	Continent   string
	Upload      int64
	Download    int64
	Connections *int64
	TimestampMS int64
}

// FlushMetrics 记录刷盘次数、最近刷盘时间、刷盘耗时与提交锁等待耗时分位数（供状态接口、压测与慢查询排查使用）。
type FlushMetrics struct {
	FlushCount     int64     `json:"flush_count"`
	FailedFlushes  int64     `json:"failed_flushes"`
	SlowFlushCount int64     `json:"slow_flush_count"`
	LastFlushAt    time.Time `json:"last_flush_at,omitempty"`
	LastDuration   int64     `json:"last_duration_ms"`
	P95DurationMS  int64     `json:"p95_duration_ms"`
	MaxDurationMS  int64     `json:"max_duration_ms"`
	LastLockWaitMS int64     `json:"last_lock_wait_ms"`
	P95LockWaitMS  int64     `json:"p95_lock_wait_ms"`
	MaxLockWaitMS  int64     `json:"max_lock_wait_ms"`
}

const (
	jobPending  int32 = 0
	jobRunning  int32 = 1
	jobCanceled int32 = 2

	defaultJobExecTimeout = 30 * time.Second
	slowFlushThreshold    = 5 * time.Second
)

type writeJob struct {
	ctx   context.Context
	fn    func(ctx context.Context) error
	done  chan error
	state atomic.Int32
}

// Writer 封装单写协程，保证所有针对 traffic.db 的批量写事务严格串行且原子。
type Writer struct {
	db          *storage.DB
	now         func() time.Time
	execTimeout time.Duration
	jobs        chan *writeJob
	closed      bool
	closeMu     sync.Mutex
	wg          sync.WaitGroup

	// beforeCommitHook 仅供测试在事务提交前注入故障以验证回滚与缓冲重试安全。
	hookMu           sync.RWMutex
	beforeCommitHook func(tx *sql.Tx) error

	metricsMu      sync.Mutex
	flushCount     int64
	failedFlushes  int64
	slowFlushCount int64
	lastFlushAt    time.Time
	lastDuration   time.Duration
	maxDuration    time.Duration
	durations      []time.Duration // 保留最近 200 次刷盘耗时计算 P95
	lastLockWait   time.Duration
	maxLockWait    time.Duration
	lockWaits      []time.Duration // 保留最近 200 次提交锁等待耗时计算 P95
}

// New 创建并启动单写协程 Writer。
func New(db *storage.DB, nowFn func() time.Time) *Writer {
	if nowFn == nil {
		nowFn = time.Now
	}
	w := &Writer{
		db:          db,
		now:         nowFn,
		execTimeout: defaultJobExecTimeout,
		jobs:        make(chan *writeJob, 128),
	}
	w.wg.Add(1)
	go w.loop()
	return w
}

// SetBeforeCommitHookForTest 仅供单元测试在批量写事务 Commit 前注入错误。
func (w *Writer) SetBeforeCommitHookForTest(fn func(tx *sql.Tx) error) {
	w.hookMu.Lock()
	w.beforeCommitHook = fn
	w.hookMu.Unlock()
}

func (w *Writer) runBeforeCommitHook(tx *sql.Tx) error {
	w.hookMu.RLock()
	fn := w.beforeCommitHook
	w.hookMu.RUnlock()
	if fn != nil {
		return fn(tx)
	}
	return nil
}

// Close 排空队列中的写任务并停止单写协程。
func (w *Writer) Close() {
	w.closeMu.Lock()
	if w.closed {
		w.closeMu.Unlock()
		return
	}
	w.closed = true
	close(w.jobs)
	w.closeMu.Unlock()
	w.wg.Wait()
}

func (w *Writer) loop() {
	defer w.wg.Done()
	for job := range w.jobs {
		// 仅当任务仍处于 pending 状态才认领执行；若调用方在开始前已超时取消，直接跳过。
		if !job.state.CompareAndSwap(jobPending, jobRunning) {
			continue
		}
		// 一旦写协程接手任务，脱离调用方 ctx 取消信号并赋予独立执行超时，
		// 保证事务提交/回滚结果唯一确定，调用方始终等待真实结果而不发生二次写库。
		execCtx, cancel := context.WithTimeout(context.WithoutCancel(job.ctx), w.execTimeout)
		err := job.fn(execCtx)
		cancel()
		job.done <- err
	}
}

func (w *Writer) enqueue(ctx context.Context, fn func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	job := &writeJob{
		ctx:  ctx,
		fn:   fn,
		done: make(chan error, 1),
	}
	w.closeMu.Lock()
	if w.closed {
		w.closeMu.Unlock()
		return errors.New("traffic writer is closed")
	}
	select {
	case w.jobs <- job:
		w.closeMu.Unlock()
	case <-ctx.Done():
		w.closeMu.Unlock()
		return ctx.Err()
	}

	select {
	case err := <-job.done:
		return err
	case <-ctx.Done():
		// 仅在写协程尚未开始执行前允许取消；若写协程已接手，必须等待真实提交结果，
		// 杜绝「事务提交成功同时 ctx 到期导致上层误判失败并二次落库」的竞态。
		if job.state.CompareAndSwap(jobPending, jobCanceled) {
			return ctx.Err()
		}
		return <-job.done
	}
}

// RecordLockWait 记录一次刷盘提交阶段等待实例写锁的耗时（用于排查慢查询拖住刷盘）。
func (w *Writer) RecordLockWait(wait time.Duration) {
	if wait < 0 {
		wait = 0
	}
	w.metricsMu.Lock()
	defer w.metricsMu.Unlock()
	w.lastLockWait = wait
	if wait > w.maxLockWait {
		w.maxLockWait = wait
	}
	const maxSamples = 200
	if len(w.lockWaits) >= maxSamples {
		copy(w.lockWaits, w.lockWaits[1:])
		w.lockWaits[maxSamples-1] = wait
	} else {
		w.lockWaits = append(w.lockWaits, wait)
	}
}

// Metrics 返回累计刷盘指标、最近 200 次刷盘耗时与提交锁等待耗时分位数。
func (w *Writer) Metrics() FlushMetrics {
	w.metricsMu.Lock()
	defer w.metricsMu.Unlock()

	m := FlushMetrics{
		FlushCount:     w.flushCount,
		FailedFlushes:  w.failedFlushes,
		SlowFlushCount: w.slowFlushCount,
		LastFlushAt:    w.lastFlushAt,
		LastDuration:   w.lastDuration.Milliseconds(),
		MaxDurationMS:  w.maxDuration.Milliseconds(),
		LastLockWaitMS: w.lastLockWait.Milliseconds(),
		MaxLockWaitMS:  w.maxLockWait.Milliseconds(),
	}
	if len(w.durations) > 0 {
		cp := append([]time.Duration(nil), w.durations...)
		sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
		idx := int(float64(len(cp)-1) * 0.95)
		m.P95DurationMS = cp[idx].Milliseconds()
	}
	if len(w.lockWaits) > 0 {
		cp := append([]time.Duration(nil), w.lockWaits...)
		sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
		idx := int(float64(len(cp)-1) * 0.95)
		m.P95LockWaitMS = cp[idx].Milliseconds()
	}
	return m
}

func (w *Writer) recordFlushMetric(dur time.Duration, ok bool) {
	w.metricsMu.Lock()
	defer w.metricsMu.Unlock()
	if !ok {
		w.failedFlushes++
		return
	}
	w.flushCount++
	w.lastFlushAt = w.now().UTC()
	w.lastDuration = dur
	if dur > w.maxDuration {
		w.maxDuration = dur
	}
	if dur >= slowFlushThreshold {
		w.slowFlushCount++
	}
	const maxSamples = 200
	if len(w.durations) >= maxSamples {
		copy(w.durations, w.durations[1:])
		w.durations[maxSamples-1] = dur
	} else {
		w.durations = append(w.durations, dur)
	}
}

// WriteTrafficBatch 将一批流量更新经由单写协程在单个事务中 upsert 到所有聚合表与事实表。
func (w *Writer) WriteTrafficBatch(ctx context.Context, instanceID string, updates []TrafficUpdate) error {
	return w.WriteTrafficBatchWithCommit(ctx, instanceID, updates, nil)
}

// WriteTrafficBatchWithCommit 与 WriteTrafficBatch 相同，但允许在提交临界区内注入 commitFn
// 以将 tx.Commit() 与内存实时增量清空包裹在同一实例写锁内原子完成。
func (w *Writer) WriteTrafficBatchWithCommit(ctx context.Context, instanceID string, updates []TrafficUpdate, commitFn func(commit func() error) error) error {
	if len(updates) == 0 {
		return nil
	}
	return w.enqueue(ctx, func(runCtx context.Context) error {
		start := time.Now()
		err := w.writeTrafficBatchTx(runCtx, instanceID, updates, commitFn)
		w.recordFlushMetric(time.Since(start), err == nil)
		return err
	})
}

// WriteCountryBatch 将一批国家维度更新经由单写协程在单个事务中 upsert 到 country_stats / minute_country_stats / hourly_country_stats。
func (w *Writer) WriteCountryBatch(ctx context.Context, instanceID string, updates []CountryUpdate) error {
	return w.WriteCountryBatchWithCommit(ctx, instanceID, updates, nil)
}

// WriteCountryBatchWithCommit 与 WriteCountryBatch 相同，支持传入 commitFn 将事务提交与实时国家增量清空原子化。
func (w *Writer) WriteCountryBatchWithCommit(ctx context.Context, instanceID string, updates []CountryUpdate, commitFn func(commit func() error) error) error {
	if len(updates) == 0 {
		return nil
	}
	return w.enqueue(ctx, func(runCtx context.Context) error {
		return w.writeCountryBatchTx(runCtx, instanceID, updates, commitFn)
	})
}

// DeleteInstanceData 经由单写协程在一个事务内删除指定实例的全部流量记录。
func (w *Writer) DeleteInstanceData(ctx context.Context, instanceID string) error {
	return w.enqueue(ctx, func(runCtx context.Context) error {
		return w.db.DeleteInstanceData(runCtx, instanceID)
	})
}
