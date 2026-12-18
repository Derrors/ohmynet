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
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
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

func (w *Writer) writeTrafficBatchTx(ctx context.Context, instanceID string, updates []TrafficUpdate, commitFn func(commit func() error) error) error {
	now := w.now().UTC()
	timestamp := normalize.FormatCanonicalUTC(now)

	type domainAgg struct {
		domain      string
		ip          string
		rule        string
		chain       string
		upload      int64
		download    int64
		connections int64
	}
	type ipAgg struct {
		ip          string
		domain      string
		chain       string
		rule        string
		upload      int64
		download    int64
		connections int64
	}
	type counterAgg struct {
		upload      int64
		download    int64
		connections int64
	}
	type ruleProxyAgg struct {
		rule        string
		proxy       string
		upload      int64
		download    int64
		connections int64
	}
	type ruleChainAgg struct {
		rule        string
		chain       string
		upload      int64
		download    int64
		connections int64
	}
	type ruleDomainAgg struct {
		rule        string
		domain      string
		upload      int64
		download    int64
		connections int64
	}
	type ruleIPAgg struct {
		rule        string
		ip          string
		upload      int64
		download    int64
		connections int64
	}
	type dimAgg struct {
		timeKey     string
		domain      string
		ip          string
		sourceIP    string
		chain       string
		rule        string
		upload      int64
		download    int64
		connections int64
	}
	type domainProxyAgg struct {
		domain      string
		chain       string
		upload      int64
		download    int64
		connections int64
	}
	type ipProxyAgg struct {
		ip          string
		chain       string
		upload      int64
		download    int64
		connections int64
		domains     map[string]struct{}
	}
	type deviceDomainAgg struct {
		sourceIP    string
		domain      string
		upload      int64
		download    int64
		connections int64
	}
	type deviceIPAgg struct {
		sourceIP    string
		ip          string
		upload      int64
		download    int64
		connections int64
	}

	domainMap := make(map[string]*domainAgg)
	ipMap := make(map[string]*ipAgg)
	chainMap := make(map[string]*counterAgg)
	ruleProxyMap := make(map[string]*ruleProxyAgg)
	hourlyMap := make(map[string]*counterAgg)
	ruleChainMap := make(map[string]*ruleChainAgg)
	ruleDomainMap := make(map[string]*ruleDomainAgg)
	ruleIPMap := make(map[string]*ruleIPAgg)
	minuteMap := make(map[string]*counterAgg)
	minuteDimMap := make(map[string]*dimAgg)
	hourlyDimMap := make(map[string]*dimAgg)
	domainProxyMap := make(map[string]*domainProxyAgg)
	ipProxyMap := make(map[string]*ipProxyAgg)
	deviceMap := make(map[string]*counterAgg)
	deviceDomainMap := make(map[string]*deviceDomainAgg)
	deviceIPMap := make(map[string]*deviceIPAgg)

	type timeKeys struct {
		hourKey   string
		minuteKey string
	}
	timeKeyCache := make(map[int64]timeKeys)
	getTimeKeys := func(tsMS int64) timeKeys {
		if tsMS <= 0 {
			tsMS = now.UnixMilli()
		}
		if k, ok := timeKeyCache[tsMS]; ok {
			return k
		}
		t := time.UnixMilli(tsMS).UTC()
		k := timeKeys{
			hourKey:   normalize.ToHourKey(t),
			minuteKey: normalize.ToMinuteKey(t),
		}
		timeKeyCache[tsMS] = k
		return k
	}

	hasNonZero := false
	for _, upd := range updates {
		if upd.Upload == 0 && upd.Download == 0 {
			continue
		}
		hasNonZero = true
		conns := NormalizeConnections(upd.Connections)
		chains := upd.Chains
		ruleName := normalize.BuildRuleName(normalize.RuleNameInput{
			Rule:        upd.Rule,
			RulePayload: upd.RulePayload,
			Chains:      chains,
		})
		finalProxy := normalize.FinalProxy(chains)
		fullChain := normalize.FullChain(chains, upd.Chain)
		fullChainForRule := ""
		if len(chains) > 0 {
			fullChainForRule = normalize.FullChain(chains, "")
		}
		tk := getTimeKeys(upd.TimestampMS)

		// domain_stats
		if upd.Domain != "" {
			dKey := upd.Domain + "\x00" + upd.IP + "\x00" + fullChain
			if cur, ok := domainMap[dKey]; ok {
				cur.upload += upd.Upload
				cur.download += upd.Download
				cur.connections += conns
			} else {
				domainMap[dKey] = &domainAgg{
					domain:      upd.Domain,
					ip:          upd.IP,
					rule:        ruleName,
					chain:       fullChainForRule,
					upload:      upd.Upload,
					download:    upd.Download,
					connections: conns,
				}
			}
		}

		// ip_stats
		{
			ipKey := upd.IP + "\x00" + upd.Domain + "\x00" + fullChain
			if cur, ok := ipMap[ipKey]; ok {
				cur.upload += upd.Upload
				cur.download += upd.Download
				cur.connections += conns
			} else {
				dom := upd.Domain
				if dom == "" {
					dom = "unknown"
				}
				ipMap[ipKey] = &ipAgg{
					ip:          upd.IP,
					domain:      dom,
					chain:       fullChainForRule,
					rule:        ruleName,
					upload:      upd.Upload,
					download:    upd.Download,
					connections: conns,
				}
			}
		}

		// proxy_stats
		if cur, ok := chainMap[fullChain]; ok {
			cur.upload += upd.Upload
			cur.download += upd.Download
			cur.connections += conns
		} else {
			chainMap[fullChain] = &counterAgg{upload: upd.Upload, download: upd.Download, connections: conns}
		}

		// rule_stats & rule_proxy_map
		rpKey := ruleName + "\x00" + finalProxy
		if cur, ok := ruleProxyMap[rpKey]; ok {
			cur.upload += upd.Upload
			cur.download += upd.Download
			cur.connections += conns
		} else {
			ruleProxyMap[rpKey] = &ruleProxyAgg{
				rule:        ruleName,
				proxy:       finalProxy,
				upload:      upd.Upload,
				download:    upd.Download,
				connections: conns,
			}
		}

		// hourly_stats
		if cur, ok := hourlyMap[tk.hourKey]; ok {
			cur.upload += upd.Upload
			cur.download += upd.Download
			cur.connections += conns
		} else {
			hourlyMap[tk.hourKey] = &counterAgg{upload: upd.Upload, download: upd.Download, connections: conns}
		}

		// rule_chain_traffic
		rcKey := ruleName + "\x00" + fullChainForRule
		if cur, ok := ruleChainMap[rcKey]; ok {
			cur.upload += upd.Upload
			cur.download += upd.Download
			cur.connections += conns
		} else {
			ruleChainMap[rcKey] = &ruleChainAgg{
				rule:        ruleName,
				chain:       fullChainForRule,
				upload:      upd.Upload,
				download:    upd.Download,
				connections: conns,
			}
		}

		// rule_domain_traffic
		if upd.Domain != "" {
			rdKey := ruleName + "\x00" + upd.Domain
			if cur, ok := ruleDomainMap[rdKey]; ok {
				cur.upload += upd.Upload
				cur.download += upd.Download
				cur.connections += conns
			} else {
				ruleDomainMap[rdKey] = &ruleDomainAgg{
					rule:        ruleName,
					domain:      upd.Domain,
					upload:      upd.Upload,
					download:    upd.Download,
					connections: conns,
				}
			}
		}

		// rule_ip_traffic
		riKey := ruleName + "\x00" + upd.IP
		if cur, ok := ruleIPMap[riKey]; ok {
			cur.upload += upd.Upload
			cur.download += upd.Download
			cur.connections += conns
		} else {
			ruleIPMap[riKey] = &ruleIPAgg{
				rule:        ruleName,
				ip:          upd.IP,
				upload:      upd.Upload,
				download:    upd.Download,
				connections: conns,
			}
		}

		// minute_stats
		if cur, ok := minuteMap[tk.minuteKey]; ok {
			cur.upload += upd.Upload
			cur.download += upd.Download
			cur.connections += conns
		} else {
			minuteMap[tk.minuteKey] = &counterAgg{upload: upd.Upload, download: upd.Download, connections: conns}
		}

		// minute_dim_stats
		mdKey := tk.minuteKey + "\x00" + upd.Domain + "\x00" + upd.IP + "\x00" + upd.SourceIP + "\x00" + fullChain + "\x00" + ruleName
		if cur, ok := minuteDimMap[mdKey]; ok {
			cur.upload += upd.Upload
			cur.download += upd.Download
			cur.connections += conns
		} else {
			minuteDimMap[mdKey] = &dimAgg{
				timeKey:     tk.minuteKey,
				domain:      upd.Domain,
				ip:          upd.IP,
				sourceIP:    upd.SourceIP,
				chain:       fullChain,
				rule:        ruleName,
				upload:      upd.Upload,
				download:    upd.Download,
				connections: conns,
			}
		}

		// hourly_dim_stats
		hdKey := tk.hourKey + "\x00" + upd.Domain + "\x00" + upd.IP + "\x00" + upd.SourceIP + "\x00" + fullChain + "\x00" + ruleName
		if cur, ok := hourlyDimMap[hdKey]; ok {
			cur.upload += upd.Upload
			cur.download += upd.Download
			cur.connections += conns
		} else {
			hourlyDimMap[hdKey] = &dimAgg{
				timeKey:     tk.hourKey,
				domain:      upd.Domain,
				ip:          upd.IP,
				sourceIP:    upd.SourceIP,
				chain:       fullChain,
				rule:        ruleName,
				upload:      upd.Upload,
				download:    upd.Download,
				connections: conns,
			}
		}

		// domain_proxy_stats
		if upd.Domain != "" {
			dpKey := upd.Domain + "\x00" + fullChain
			if cur, ok := domainProxyMap[dpKey]; ok {
				cur.upload += upd.Upload
				cur.download += upd.Download
				cur.connections += conns
			} else {
				domainProxyMap[dpKey] = &domainProxyAgg{
					domain:      upd.Domain,
					chain:       fullChain,
					upload:      upd.Upload,
					download:    upd.Download,
					connections: conns,
				}
			}
		}

		// ip_proxy_stats
		ippKey := upd.IP + "\x00" + fullChain
		if cur, ok := ipProxyMap[ippKey]; ok {
			cur.upload += upd.Upload
			cur.download += upd.Download
			cur.connections += conns
			if upd.Domain != "" && upd.Domain != "unknown" {
				cur.domains[upd.Domain] = struct{}{}
			}
		} else {
			ds := make(map[string]struct{})
			if upd.Domain != "" && upd.Domain != "unknown" {
				ds[upd.Domain] = struct{}{}
			}
			ipProxyMap[ippKey] = &ipProxyAgg{
				ip:          upd.IP,
				chain:       fullChain,
				upload:      upd.Upload,
				download:    upd.Download,
				connections: conns,
				domains:     ds,
			}
		}

		// device_* tables
		if upd.SourceIP != "" {
			if cur, ok := deviceMap[upd.SourceIP]; ok {
				cur.upload += upd.Upload
				cur.download += upd.Download
				cur.connections += conns
			} else {
				deviceMap[upd.SourceIP] = &counterAgg{upload: upd.Upload, download: upd.Download, connections: conns}
			}
			if upd.Domain != "" {
				ddKey := upd.SourceIP + "\x00" + upd.Domain
				if cur, ok := deviceDomainMap[ddKey]; ok {
					cur.upload += upd.Upload
					cur.download += upd.Download
					cur.connections += conns
				} else {
					deviceDomainMap[ddKey] = &deviceDomainAgg{
						sourceIP:    upd.SourceIP,
						domain:      upd.Domain,
						upload:      upd.Upload,
						download:    upd.Download,
						connections: conns,
					}
				}
			}
			if upd.IP != "" {
				diKey := upd.SourceIP + "\x00" + upd.IP
				if cur, ok := deviceIPMap[diKey]; ok {
					cur.upload += upd.Upload
					cur.download += upd.Download
					cur.connections += conns
				} else {
					deviceIPMap[diKey] = &deviceIPAgg{
						sourceIP:    upd.SourceIP,
						ip:          upd.IP,
						upload:      upd.Upload,
						download:    upd.Download,
						connections: conns,
					}
				}
			}
		}
	}

	if !hasNonZero {
		return nil
	}

	return w.db.WithWriteTxCommit(ctx, func(tx *sql.Tx) error {
		// 1. domain_stats
		if len(domainMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO domain_stats (instance_id, domain, ips, total_upload, total_download, total_connections, last_seen, rules, chains)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, domain) DO UPDATE SET
					ips = CASE WHEN domain_stats.ips IS NULL THEN excluded.ips WHEN LENGTH(domain_stats.ips) > 4000 THEN domain_stats.ips WHEN INSTR(',' || domain_stats.ips || ',', ',' || excluded.ips || ',') > 0 THEN domain_stats.ips ELSE domain_stats.ips || ',' || excluded.ips END,
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = CASE WHEN domain_stats.last_seen IS NULL OR domain_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > domain_stats.last_seen THEN excluded.last_seen ELSE domain_stats.last_seen END,
					rules = CASE WHEN domain_stats.rules IS NULL THEN excluded.rules WHEN LENGTH(domain_stats.rules) > 4000 THEN domain_stats.rules WHEN INSTR(',' || domain_stats.rules || ',', ',' || excluded.rules || ',') > 0 THEN domain_stats.rules ELSE domain_stats.rules || ',' || excluded.rules END,
					chains = CASE WHEN domain_stats.chains IS NULL THEN excluded.chains WHEN LENGTH(domain_stats.chains) > 4000 THEN domain_stats.chains WHEN INSTR(',' || domain_stats.chains || ',', ',' || excluded.chains || ',') > 0 THEN domain_stats.chains ELSE domain_stats.chains || ',' || excluded.chains END
			`)
			if err != nil {
				return err
			}
			for _, d := range domainMap {
				if _, err := stmt.ExecContext(ctx, instanceID, d.domain, d.ip, d.upload, d.download, d.connections, timestamp, d.rule, d.chain); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		// 2. ip_stats
		if len(ipMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO ip_stats (instance_id, ip, domains, total_upload, total_download, total_connections, last_seen, chains, rules)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, ip) DO UPDATE SET
					domains = CASE WHEN ip_stats.domains IS NULL THEN excluded.domains WHEN LENGTH(ip_stats.domains) > 4000 THEN ip_stats.domains WHEN INSTR(',' || ip_stats.domains || ',', ',' || excluded.domains || ',') > 0 THEN ip_stats.domains ELSE ip_stats.domains || ',' || excluded.domains END,
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = CASE WHEN ip_stats.last_seen IS NULL OR ip_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > ip_stats.last_seen THEN excluded.last_seen ELSE ip_stats.last_seen END,
					chains = CASE WHEN ip_stats.chains IS NULL THEN excluded.chains WHEN LENGTH(ip_stats.chains) > 4000 THEN ip_stats.chains WHEN INSTR(',' || ip_stats.chains || ',', ',' || excluded.chains || ',') > 0 THEN ip_stats.chains ELSE ip_stats.chains || ',' || excluded.chains END,
					rules = CASE WHEN ip_stats.rules IS NULL THEN excluded.rules WHEN LENGTH(ip_stats.rules) > 4000 THEN ip_stats.rules WHEN INSTR(',' || ip_stats.rules || ',', ',' || excluded.rules || ',') > 0 THEN ip_stats.rules ELSE ip_stats.rules || ',' || excluded.rules END
			`)
			if err != nil {
				return err
			}
			for _, d := range ipMap {
				if _, err := stmt.ExecContext(ctx, instanceID, d.ip, d.domain, d.upload, d.download, d.connections, timestamp, d.chain, d.rule); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		// 3. proxy_stats
		if len(chainMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO proxy_stats (instance_id, chain, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, chain) DO UPDATE SET
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = CASE WHEN proxy_stats.last_seen IS NULL OR proxy_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > proxy_stats.last_seen THEN excluded.last_seen ELSE proxy_stats.last_seen END
			`)
			if err != nil {
				return err
			}
			for chain, d := range chainMap {
				if _, err := stmt.ExecContext(ctx, instanceID, chain, d.upload, d.download, d.connections, timestamp); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		// 4. rule_stats & rule_proxy_map
		if len(ruleProxyMap) > 0 {
			ruleStmt, err := tx.PrepareContext(ctx, `
				INSERT INTO rule_stats (instance_id, rule, final_proxy, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, rule) DO UPDATE SET
					final_proxy = excluded.final_proxy,
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = CASE WHEN rule_stats.last_seen IS NULL OR rule_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > rule_stats.last_seen THEN excluded.last_seen ELSE rule_stats.last_seen END
			`)
			if err != nil {
				return err
			}
			mapStmt, err := tx.PrepareContext(ctx, `
				INSERT INTO rule_proxy_map (instance_id, rule, proxy, last_seen)
				VALUES (?, ?, ?, ?)
				ON CONFLICT(instance_id, rule, proxy) DO UPDATE SET
					last_seen = CASE WHEN rule_proxy_map.last_seen IS NULL OR rule_proxy_map.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > rule_proxy_map.last_seen THEN excluded.last_seen ELSE rule_proxy_map.last_seen END
			`)
			if err != nil {
				_ = ruleStmt.Close()
				return err
			}
			for _, d := range ruleProxyMap {
				if _, err := ruleStmt.ExecContext(ctx, instanceID, d.rule, d.proxy, d.upload, d.download, d.connections, timestamp); err != nil {
					_ = ruleStmt.Close()
					_ = mapStmt.Close()
					return err
				}
				if _, err := mapStmt.ExecContext(ctx, instanceID, d.rule, d.proxy, timestamp); err != nil {
					_ = ruleStmt.Close()
					_ = mapStmt.Close()
					return err
				}
			}
			_ = ruleStmt.Close()
			_ = mapStmt.Close()
		}

		// 5. hourly_stats
		if len(hourlyMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO hourly_stats (instance_id, hour, upload, download, connections)
				VALUES (?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, hour) DO UPDATE SET
					upload = upload + excluded.upload,
					download = download + excluded.download,
					connections = connections + excluded.connections
			`)
			if err != nil {
				return err
			}
			for hour, d := range hourlyMap {
				if _, err := stmt.ExecContext(ctx, instanceID, hour, d.upload, d.download, d.connections); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		// 6. rule_chain_traffic
		if len(ruleChainMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO rule_chain_traffic (instance_id, rule, chain, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, rule, chain) DO UPDATE SET
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = CASE WHEN rule_chain_traffic.last_seen IS NULL OR rule_chain_traffic.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > rule_chain_traffic.last_seen THEN excluded.last_seen ELSE rule_chain_traffic.last_seen END
			`)
			if err != nil {
				return err
			}
			for _, d := range ruleChainMap {
				if _, err := stmt.ExecContext(ctx, instanceID, d.rule, d.chain, d.upload, d.download, d.connections, timestamp); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		// 7. minute_stats
		if len(minuteMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO minute_stats (instance_id, minute, upload, download, connections)
				VALUES (?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, minute) DO UPDATE SET
					upload = upload + excluded.upload,
					download = download + excluded.download,
					connections = connections + excluded.connections
			`)
			if err != nil {
				return err
			}
			for minute, d := range minuteMap {
				if _, err := stmt.ExecContext(ctx, instanceID, minute, d.upload, d.download, d.connections); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		// 8. rule_domain_traffic
		if len(ruleDomainMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO rule_domain_traffic (instance_id, rule, domain, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, rule, domain) DO UPDATE SET
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = CASE WHEN rule_domain_traffic.last_seen IS NULL OR rule_domain_traffic.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > rule_domain_traffic.last_seen THEN excluded.last_seen ELSE rule_domain_traffic.last_seen END
			`)
			if err != nil {
				return err
			}
			for _, d := range ruleDomainMap {
				if _, err := stmt.ExecContext(ctx, instanceID, d.rule, d.domain, d.upload, d.download, d.connections, timestamp); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		// 9. rule_ip_traffic
		if len(ruleIPMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO rule_ip_traffic (instance_id, rule, ip, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, rule, ip) DO UPDATE SET
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = CASE WHEN rule_ip_traffic.last_seen IS NULL OR rule_ip_traffic.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > rule_ip_traffic.last_seen THEN excluded.last_seen ELSE rule_ip_traffic.last_seen END
			`)
			if err != nil {
				return err
			}
			for _, d := range ruleIPMap {
				if _, err := stmt.ExecContext(ctx, instanceID, d.rule, d.ip, d.upload, d.download, d.connections, timestamp); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		// 10. minute_dim_stats
		if len(minuteDimMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO minute_dim_stats (instance_id, minute, domain, ip, source_ip, chain, rule, upload, download, connections)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, minute, domain, ip, source_ip, chain, rule) DO UPDATE SET
					upload = upload + excluded.upload,
					download = download + excluded.download,
					connections = connections + excluded.connections
			`)
			if err != nil {
				return err
			}
			for _, d := range minuteDimMap {
				if _, err := stmt.ExecContext(ctx, instanceID, d.timeKey, d.domain, d.ip, d.sourceIP, d.chain, d.rule, d.upload, d.download, d.connections); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		// 11. hourly_dim_stats
		if len(hourlyDimMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO hourly_dim_stats (instance_id, hour, domain, ip, source_ip, chain, rule, upload, download, connections)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, hour, domain, ip, source_ip, chain, rule) DO UPDATE SET
					upload = upload + excluded.upload,
					download = download + excluded.download,
					connections = connections + excluded.connections
			`)
			if err != nil {
				return err
			}
			for _, d := range hourlyDimMap {
				if _, err := stmt.ExecContext(ctx, instanceID, d.timeKey, d.domain, d.ip, d.sourceIP, d.chain, d.rule, d.upload, d.download, d.connections); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		// 12. domain_proxy_stats
		if len(domainProxyMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO domain_proxy_stats (instance_id, domain, chain, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, domain, chain) DO UPDATE SET
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = CASE WHEN domain_proxy_stats.last_seen IS NULL OR domain_proxy_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > domain_proxy_stats.last_seen THEN excluded.last_seen ELSE domain_proxy_stats.last_seen END
			`)
			if err != nil {
				return err
			}
			for _, d := range domainProxyMap {
				if _, err := stmt.ExecContext(ctx, instanceID, d.domain, d.chain, d.upload, d.download, d.connections, timestamp); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		// 13. ip_proxy_stats
		if len(ipProxyMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO ip_proxy_stats (instance_id, ip, chain, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, ip, chain) DO UPDATE SET
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = CASE WHEN ip_proxy_stats.last_seen IS NULL OR ip_proxy_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > ip_proxy_stats.last_seen THEN excluded.last_seen ELSE ip_proxy_stats.last_seen END
			`)
			if err != nil {
				return err
			}
			domStmt, err := tx.PrepareContext(ctx, `
				UPDATE ip_proxy_stats SET domains = CASE
					WHEN domains IS NULL OR domains = '' THEN ?
					WHEN LENGTH(domains) > 4000 THEN domains
					WHEN INSTR(',' || domains || ',', ',' || ? || ',') > 0 THEN domains
					ELSE domains || ',' || ? END
				WHERE instance_id = ? AND ip = ? AND chain = ?
			`)
			if err != nil {
				_ = stmt.Close()
				return err
			}
			for _, d := range ipProxyMap {
				if _, err := stmt.ExecContext(ctx, instanceID, d.ip, d.chain, d.upload, d.download, d.connections, timestamp); err != nil {
					_ = stmt.Close()
					_ = domStmt.Close()
					return err
				}
				for dom := range d.domains {
					if _, err := domStmt.ExecContext(ctx, dom, dom, dom, instanceID, d.ip, d.chain); err != nil {
						_ = stmt.Close()
						_ = domStmt.Close()
						return err
					}
				}
			}
			_ = stmt.Close()
			_ = domStmt.Close()
		}

		// 14. device_stats / device_domain_stats / device_ip_stats
		if len(deviceMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO device_stats (instance_id, source_ip, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, source_ip) DO UPDATE SET
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = CASE WHEN device_stats.last_seen IS NULL OR device_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > device_stats.last_seen THEN excluded.last_seen ELSE device_stats.last_seen END
			`)
			if err != nil {
				return err
			}
			for srcIP, d := range deviceMap {
				if _, err := stmt.ExecContext(ctx, instanceID, srcIP, d.upload, d.download, d.connections, timestamp); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		if len(deviceDomainMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO device_domain_stats (instance_id, source_ip, domain, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, source_ip, domain) DO UPDATE SET
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = CASE WHEN device_domain_stats.last_seen IS NULL OR device_domain_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > device_domain_stats.last_seen THEN excluded.last_seen ELSE device_domain_stats.last_seen END
			`)
			if err != nil {
				return err
			}
			for _, d := range deviceDomainMap {
				if _, err := stmt.ExecContext(ctx, instanceID, d.sourceIP, d.domain, d.upload, d.download, d.connections, timestamp); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		if len(deviceIPMap) > 0 {
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO device_ip_stats (instance_id, source_ip, ip, total_upload, total_download, total_connections, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(instance_id, source_ip, ip) DO UPDATE SET
					total_upload = total_upload + excluded.total_upload,
					total_download = total_download + excluded.total_download,
					total_connections = total_connections + excluded.total_connections,
					last_seen = CASE WHEN device_ip_stats.last_seen IS NULL OR device_ip_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > device_ip_stats.last_seen THEN excluded.last_seen ELSE device_ip_stats.last_seen END
			`)
			if err != nil {
				return err
			}
			for _, d := range deviceIPMap {
				if _, err := stmt.ExecContext(ctx, instanceID, d.sourceIP, d.ip, d.upload, d.download, d.connections, timestamp); err != nil {
					_ = stmt.Close()
					return err
				}
			}
			_ = stmt.Close()
		}

		return w.runBeforeCommitHook(tx)
	}, commitFn)
}

func (w *Writer) writeCountryBatchTx(ctx context.Context, instanceID string, results []CountryUpdate, commitFn func(commit func() error) error) error {
	now := w.now().UTC()
	timestamp := normalize.FormatCanonicalUTC(now)
	type countryBucket struct {
		timeKey     string
		country     string
		countryName string
		continent   string
		upload      int64
		download    int64
		connections int64
	}
	cumMap := make(map[string]*countryBucket)
	minuteMap := make(map[string]*countryBucket)
	hourlyMap := make(map[string]*countryBucket)

	for _, r := range results {
		country := r.Country
		if country == "" {
			country = "Unknown"
		}
		countryName := r.CountryName
		if countryName == "" {
			countryName = country
		}
		continent := r.Continent
		if continent == "" {
			continent = "Unknown"
		}
		conns := NormalizeConnections(r.Connections)
		t := now
		if r.TimestampMS > 0 {
			t = time.UnixMilli(r.TimestampMS).UTC()
		}
		mKey := normalize.ToMinuteKey(t)
		hKey := normalize.ToHourKey(t)

		if cur, ok := cumMap[country]; ok {
			cur.upload += r.Upload
			cur.download += r.Download
			cur.connections += conns
		} else {
			cumMap[country] = &countryBucket{
				country:     country,
				countryName: countryName,
				continent:   continent,
				upload:      r.Upload,
				download:    r.Download,
				connections: conns,
			}
		}

		mk := mKey + "\x00" + country
		if cur, ok := minuteMap[mk]; ok {
			cur.upload += r.Upload
			cur.download += r.Download
			cur.connections += conns
		} else {
			minuteMap[mk] = &countryBucket{
				timeKey:     mKey,
				country:     country,
				countryName: countryName,
				continent:   continent,
				upload:      r.Upload,
				download:    r.Download,
				connections: conns,
			}
		}

		hk := hKey + "\x00" + country
		if cur, ok := hourlyMap[hk]; ok {
			cur.upload += r.Upload
			cur.download += r.Download
			cur.connections += conns
		} else {
			hourlyMap[hk] = &countryBucket{
				timeKey:     hKey,
				country:     country,
				countryName: countryName,
				continent:   continent,
				upload:      r.Upload,
				download:    r.Download,
				connections: conns,
			}
		}
	}

	if len(cumMap) == 0 {
		return nil
	}

	return w.db.WithWriteTxCommit(ctx, func(tx *sql.Tx) error {
		cumStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO country_stats (instance_id, country, country_name, continent, total_upload, total_download, total_connections, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, country) DO UPDATE SET
				total_upload = total_upload + excluded.total_upload,
				total_download = total_download + excluded.total_download,
				total_connections = total_connections + excluded.total_connections,
				last_seen = CASE WHEN country_stats.last_seen IS NULL OR country_stats.last_seen < '0000-01-01T00:00:00.000000000Z' OR excluded.last_seen > country_stats.last_seen THEN excluded.last_seen ELSE country_stats.last_seen END
		`)
		if err != nil {
			return err
		}
		for _, item := range cumMap {
			if _, err := cumStmt.ExecContext(ctx, instanceID, item.country, item.countryName, item.continent, item.upload, item.download, item.connections, timestamp); err != nil {
				_ = cumStmt.Close()
				return fmt.Errorf("upsert country_stats: %w", err)
			}
		}
		_ = cumStmt.Close()

		minStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO minute_country_stats (instance_id, minute, country, country_name, continent, upload, download, connections)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, minute, country) DO UPDATE SET
				upload = upload + excluded.upload,
				download = download + excluded.download,
				connections = connections + excluded.connections
		`)
		if err != nil {
			return err
		}
		for _, item := range minuteMap {
			if _, err := minStmt.ExecContext(ctx, instanceID, item.timeKey, item.country, item.countryName, item.continent, item.upload, item.download, item.connections); err != nil {
				_ = minStmt.Close()
				return fmt.Errorf("upsert minute_country_stats: %w", err)
			}
		}
		_ = minStmt.Close()

		hrStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO hourly_country_stats (instance_id, hour, country, country_name, continent, upload, download, connections)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(instance_id, hour, country) DO UPDATE SET
				upload = upload + excluded.upload,
				download = download + excluded.download,
				connections = connections + excluded.connections
		`)
		if err != nil {
			return err
		}
		for _, item := range hourlyMap {
			if _, err := hrStmt.ExecContext(ctx, instanceID, item.timeKey, item.country, item.countryName, item.continent, item.upload, item.download, item.connections); err != nil {
				_ = hrStmt.Close()
				return fmt.Errorf("upsert hourly_country_stats: %w", err)
			}
		}
		_ = hrStmt.Close()

		return w.runBeforeCommitHook(tx)
	}, commitFn)
}
