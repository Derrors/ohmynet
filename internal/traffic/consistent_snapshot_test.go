package traffic

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/traffic/buffer"
	"github.com/Derrors/ohmynet/internal/traffic/collector"
	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

func TestWithConsistentReadDeterministicCommitHookConservesTotalsAndRetries(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 14, 30, 0, 0, time.UTC)
	svc, err := NewService(ServiceConfig{
		DBPath:     filepath.Join(t.TempDir(), "traffic.db"),
		Clock:      func() time.Time { return now },
		UserLookup: func(string) (string, bool, error) { return "", true, nil },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Stop()

	ctx := context.Background()
	instID := "inst-seqlock-det"
	instDTO := &mihomo.InstanceDTO{ID: instID, Name: "inst-det", Enabled: true, CollectTraffic: true}

	rtStore := svc.Realtime()
	buf := buffer.New()
	upd := writer.TrafficUpdate{
		Domain:      "exact.example.com",
		IP:          "192.0.2.50",
		Chain:       "Proxy",
		Chains:      []string{"NodeA", "Proxy"},
		Rule:        "DOMAIN-SUFFIX",
		RulePayload: "example.com",
		SourceIP:    "192.168.1.50",
		Upload:      1000,
		Download:    2000,
		Connections: writer.Int64Ptr(3),
		TimestampMS: now.UnixMilli(),
	}
	buf.AddWithHook(instID, upd, func(u writer.TrafficUpdate) uint64 {
		return rtStore.RecordTraffic(instID, realtime.TrafficMeta{
			Domain: u.Domain, IP: u.IP, SourceIP: u.SourceIP,
			Chains: u.Chains, Rule: u.Rule, RulePayload: u.RulePayload,
			Upload: u.Upload, Download: u.Download,
		}, 3, u.TimestampMS)
	})

	// 在首次 WAL 读事务钉住旧快照（DB=0）后、读取实时增量前确定性执行一次刷盘提交（将实时清零并落库）：
	// 若无代数校验，查询会看到 DB=0 + realtime=0（撕裂少算）；
	// 有代数校验时必须检测到提交发生并重试，最终返回精确守恒的总值 (1000, 2000, 3) 且重试计数为 1。
	injected := false
	svc.afterReadTxPinHook = func(gotInst string, attempt int) {
		if gotInst != instID || attempt != 0 || injected {
			return
		}
		injected = true
		out := buf.FlushWithHooks(ctx, svc.Writer(), instID, buffer.FlushHooks{
			CommitLock: func() func() { return svc.BeginInstanceCommit(instID) },
			OnTrafficCommitted: func(remaining []buffer.TrackedTraffic) []uint64 {
				if len(remaining) == 0 {
					rtStore.ClearTraffic(instID)
					return nil
				}
				deltas := make([]realtime.TrafficDelta, len(remaining))
				for i, item := range remaining {
					u := item.Update
					deltas[i] = realtime.TrafficDelta{
						Meta: realtime.TrafficMeta{
							Domain: u.Domain, IP: u.IP, SourceIP: u.SourceIP,
							Chains: u.Chains, Rule: u.Rule, RulePayload: u.RulePayload,
							Upload: u.Upload, Download: u.Download,
						},
						Connections:     writer.NormalizeConnections(u.Connections),
						TimestampMS:     u.TimestampMS,
						MinuteBucketGen: item.MinuteGen,
						MinuteUpload:    item.MinuteUpload,
						MinuteDownload:  item.MinuteDownload,
					}
				}
				return rtStore.ReplaceTraffic(instID, deltas, time.Time{})
			},
		})
		if !out.TrafficOK {
			t.Errorf("injected flush failed: %v", out.TrafficErr)
		}
	}
	defer func() { svc.afterReadTxPinHook = nil }()

	sum, err := svc.GetSummary(ctx, instDTO, query.TimeRange{})
	if err != nil {
		t.Fatalf("GetSummary failed: %v", err)
	}
	if !injected {
		t.Fatal("expected afterReadTxPinHook to fire")
	}
	if retries := svc.consistentReadRetries.Load(); retries != 1 {
		t.Fatalf("expected exactly 1 seqlock retry, got %d", retries)
	}
	if sum.TotalUpload != 1000 || sum.TotalDownload != 2000 || sum.TotalConnections != 3 {
		t.Fatalf("torn read detected: got (%d, %d, %d), want exact (1000, 2000, 3)",
			sum.TotalUpload, sum.TotalDownload, sum.TotalConnections)
	}
	if len(sum.TopDomains) != 1 || sum.TopDomains[0].TotalDownload != 2000 {
		t.Fatalf("top domains torn: %+v", sum.TopDomains)
	}
}

func TestWithConsistentReadReturnsErrorWhenRetryLimitExhausted(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 14, 35, 0, 0, time.UTC)
	svc, err := NewService(ServiceConfig{
		DBPath:     ":memory:",
		Clock:      func() time.Time { return now },
		UserLookup: func(string) (string, bool, error) { return "", true, nil },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Stop()

	instID := "inst-seqlock-limit"
	instDTO := &mihomo.InstanceDTO{ID: instID, Name: "inst-limit", Enabled: true, CollectTraffic: true}

	// 每次尝试都在读事务钉住之后推进一次提交代，验证耗尽 maxConsistentReadRetries 后明确报错而非死循环。
	svc.afterReadTxPinHook = func(gotInst string, _ int) {
		if gotInst == instID {
			unlock := svc.BeginInstanceCommit(instID)
			unlock()
		}
	}
	defer func() { svc.afterReadTxPinHook = nil }()

	_, err = svc.GetSummary(context.Background(), instDTO, query.TimeRange{})
	if !errors.Is(err, ErrConsistentReadExhausted) {
		t.Fatalf("expected ErrConsistentReadExhausted, got: %v", err)
	}
	if retries := svc.consistentReadRetries.Load(); retries != maxConsistentReadRetries {
		t.Fatalf("expected %d retries, got %d", maxConsistentReadRetries, retries)
	}
}

func TestWithConsistentReadCommitDuringSQLDoesNotRetryAndConservesTotals(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 16, 1, 30, 0, 0, time.UTC)
	svc, err := NewService(ServiceConfig{
		DBPath:     filepath.Join(t.TempDir(), "traffic.db"),
		Clock:      func() time.Time { return now },
		UserLookup: func(string) (string, bool, error) { return "", true, nil },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Stop()

	ctx := context.Background()
	instID := "inst-seqlock-after-pin"
	instDTO := &mihomo.InstanceDTO{ID: instID, Name: "inst-after-pin", Enabled: true, CollectTraffic: true}

	rtStore := svc.Realtime()
	buf := buffer.New()
	upd := writer.TrafficUpdate{
		Domain:      "sql-phase.example.com",
		IP:          "192.0.2.55",
		Chain:       "Proxy",
		Chains:      []string{"NodeA", "Proxy"},
		Rule:        "DOMAIN-SUFFIX",
		RulePayload: "example.com",
		SourceIP:    "192.168.1.55",
		Upload:      1000,
		Download:    2000,
		Connections: writer.Int64Ptr(3),
		TimestampMS: now.UnixMilli(),
	}
	buf.AddWithHook(instID, upd, func(u writer.TrafficUpdate) uint64 {
		return rtStore.RecordTraffic(instID, realtime.TrafficMeta{
			Domain: u.Domain, IP: u.IP, SourceIP: u.SourceIP,
			Chains: u.Chains, Rule: u.Rule, RulePayload: u.RulePayload,
			Upload: u.Upload, Download: u.Download,
		}, 3, u.TimestampMS)
	})

	// 在 WAL 钉住且 PinInstance 完成代数核对并绑定实时 epoch 之后、SQL 查询执行之前注入一次完整刷盘提交
	// （含 ClearTraffic 与后续新到达的未刷盘流量）：查询必须 0 重试且精确返回钉住时刻的守恒总值 (1000, 2000, 3)。
	flushed := false
	svc.afterRealtimePinHook = func(gotInst string, _ int) {
		if gotInst != instID || flushed {
			return
		}
		flushed = true
		out := buf.FlushWithHooks(ctx, svc.Writer(), instID, buffer.FlushHooks{
			CommitLock: func() func() { return svc.BeginInstanceCommit(instID) },
			OnTrafficCommitted: func(remaining []buffer.TrackedTraffic) []uint64 {
				if len(remaining) == 0 {
					rtStore.ClearTraffic(instID)
					return nil
				}
				deltas := make([]realtime.TrafficDelta, len(remaining))
				for i, item := range remaining {
					u := item.Update
					deltas[i] = realtime.TrafficDelta{
						Meta: realtime.TrafficMeta{
							Domain: u.Domain, IP: u.IP, SourceIP: u.SourceIP,
							Chains: u.Chains, Rule: u.Rule, RulePayload: u.RulePayload,
							Upload: u.Upload, Download: u.Download,
						},
						Connections:     writer.NormalizeConnections(u.Connections),
						TimestampMS:     u.TimestampMS,
						MinuteBucketGen: item.MinuteGen,
						MinuteUpload:    item.MinuteUpload,
						MinuteDownload:  item.MinuteDownload,
					}
				}
				return rtStore.ReplaceTraffic(instID, deltas, time.Time{})
			},
		})
		if !out.TrafficOK {
			t.Errorf("injected flush failed: %v", out.TrafficErr)
		}
		// 刷盘后新到达的流量写入新 epoch，不应污染正在执行 SQL 的旧一致性视图。
		rtStore.RecordTraffic(instID, realtime.TrafficMeta{
			Domain: "after-flush.example.com", IP: "198.51.100.55", SourceIP: "192.168.1.55",
			Chains: []string{"Proxy"}, Rule: "MATCH", Upload: 500, Download: 600,
		}, 1, now.UnixMilli())
	}
	defer func() { svc.afterRealtimePinHook = nil }()

	sum, err := svc.GetSummary(ctx, instDTO, query.TimeRange{})
	if err != nil {
		t.Fatalf("GetSummary failed: %v", err)
	}
	if !flushed {
		t.Fatal("expected afterRealtimePinHook to fire")
	}
	if retries := svc.consistentReadRetries.Load(); retries != 0 {
		t.Fatalf("commit after realtime pin must NOT trigger retry, got retries=%d", retries)
	}
	if sum.TotalUpload != 1000 || sum.TotalDownload != 2000 || sum.TotalConnections != 3 {
		t.Fatalf("pinned epoch read not conserved: got (%d, %d, %d), want exact (1000, 2000, 3)",
			sum.TotalUpload, sum.TotalDownload, sum.TotalConnections)
	}
}

func TestBatchBufferEvictionSyncsRealtimeSummaryWithDB(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 15, 0, 0, 0, time.UTC)
	svc, err := NewService(ServiceConfig{
		DBPath:     ":memory:",
		Clock:      func() time.Time { return now },
		UserLookup: func(string) (string, bool, error) { return "", true, nil },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Stop()

	ctx := context.Background()
	instID := "inst-evict-sync"
	instDTO := &mihomo.InstanceDTO{ID: instID, Name: "inst-evict", Enabled: true, CollectTraffic: true}

	col := collector.New(collector.Options{
		InstanceID:       instID,
		Writer:           svc.Writer(),
		Realtime:         svc.Realtime(),
		CommitLock:       func() func() { return svc.BeginInstanceCommit(instID) },
		Clock:            func() time.Time { return now },
		MaxBufferEntries: 4,
	})
	defer col.Stop(ctx)

	// 阻塞写库，模拟持续写失败触发硬容量按最旧分钟驱逐。
	svc.Writer().SetBeforeCommitHookForTest(func(_ *sql.Tx) error {
		return errors.New("simulated disk full")
	})

	// 分钟 m0 写入 3 条（每条 up=10, down=100 -> 合计 up=30, down=300）。
	m0Conns := make([]mihomo.Connection, 0, 3)
	for i := 0; i < 3; i++ {
		m0Conns = append(m0Conns, mihomo.Connection{
			ID:       fmt.Sprintf("m0-%d", i),
			Upload:   10,
			Download: 100,
			Chains:   []string{"DIRECT"},
			Rule:     "MATCH",
			Metadata: mihomo.ConnectionMetadata{
				Host:          fmt.Sprintf("m0-%d.example.com", i),
				DestinationIP: fmt.Sprintf("192.0.2.%d", i+1),
				SourceIP:      "192.168.1.10",
			},
		})
	}
	col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: m0Conns})

	// 分钟 m1 写入 2 条新连接（每条 up=20, down=200 -> 合计 up=40, down=400），
	// 总计 5 条超过上限 4，应整批驱逐 m0（3 条）并同步扣减 realtime 增量。
	now = now.Add(1 * time.Minute)
	m1Conns := append([]mihomo.Connection(nil), m0Conns...)
	for i := 0; i < 2; i++ {
		m1Conns = append(m1Conns, mihomo.Connection{
			ID:       fmt.Sprintf("m1-%d", i),
			Upload:   20,
			Download: 200,
			Chains:   []string{"DIRECT"},
			Rule:     "MATCH",
			Metadata: mihomo.ConnectionMetadata{
				Host:          fmt.Sprintf("m1-%d.example.com", i),
				DestinationIP: fmt.Sprintf("198.51.100.%d", i+1),
				SourceIP:      "192.168.1.11",
			},
		})
	}
	col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: m1Conns})

	if dropped := col.Status().BufferDropped; dropped != 3 {
		t.Fatalf("expected 3 dropped entries from oldest minute m0, got %d", dropped)
	}

	// 尚未成功刷盘时，GetSummary 必须与留存缓冲一致（up=40, down=400），不得多计已驱逐的 m0（up=70, down=700）。
	sumBeforeFlush, err := svc.GetSummary(ctx, instDTO, query.TimeRange{})
	if err != nil {
		t.Fatalf("GetSummary before flush: %v", err)
	}
	if sumBeforeFlush.TotalUpload != 40 || sumBeforeFlush.TotalDownload != 400 {
		t.Fatalf("summary before flush overcounted evicted entries: got up=%d down=%d, want up=40 down=400",
			sumBeforeFlush.TotalUpload, sumBeforeFlush.TotalDownload)
	}

	// 恢复写库并刷盘后，GetSummary 仍与落库结果严格一致。
	svc.Writer().SetBeforeCommitHookForTest(nil)
	out := col.FlushNow(ctx)
	if !out.TrafficOK {
		t.Fatalf("FlushNow after recovery failed: %v", out.TrafficErr)
	}
	sumAfterFlush, err := svc.GetSummary(ctx, instDTO, query.TimeRange{})
	if err != nil {
		t.Fatalf("GetSummary after flush: %v", err)
	}
	if sumAfterFlush.TotalUpload != 40 || sumAfterFlush.TotalDownload != 400 {
		t.Fatalf("summary after flush mismatch: got up=%d down=%d, want up=40 down=400",
			sumAfterFlush.TotalUpload, sumAfterFlush.TotalDownload)
	}
}

func TestWSPushLatencyWithLargeRealtimeStore(t *testing.T) {
	now := time.Date(2026, 12, 15, 16, 0, 0, 0, time.UTC)
	svc, err := NewService(ServiceConfig{
		DBPath:     ":memory:",
		Clock:      func() time.Time { return now },
		UserLookup: func(string) (string, bool, error) { return "", true, nil },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Stop()

	instID := "inst-large-rt"
	instDTO := &mihomo.InstanceDTO{ID: instID, Name: "inst-large", Enabled: true, CollectTraffic: true}
	rt := svc.Realtime()
	tsMS := now.UnixMilli()

	st := wsClientState{
		instance:             instID,
		includeSummary:       true,
		summaryFields:        defaultSummaryFieldMask(),
		includeTrend:         true,
		trendMinutes:         30,
		trendBucketMinutes:   1,
		includeRuleChainFlow: true,
		domainsPage: &realtime.PageOptions{
			Offset:    0,
			Limit:     50,
			SortBy:    "totalDownload",
			SortOrder: "desc",
		},
		ipsPage: &realtime.PageOptions{
			Offset:    0,
			Limit:     50,
			SortBy:    "totalDownload",
			SortOrder: "desc",
		},
	}

	seedRange := func(from, to int) {
		for i := from; i < to; i++ {
			rt.RecordTraffic(instID, realtime.TrafficMeta{
				Domain:   fmt.Sprintf("host-%05d.example.com", i),
				IP:       fmt.Sprintf("2001:db8::%x:%x", (i>>16)+1, i&0xffff),
				SourceIP: fmt.Sprintf("192.168.1.%d", (i%20)+10),
				Chains:   []string{"ProxyA", "Group1"},
				Rule:     "MATCH",
				Upload:   int64(i + 1),
				Download: int64((i + 1) * 10),
			}, 1, tsMS)
		}
	}

	// 1. 先写入 2000 组独立域名与 IP，预热后测量单次 buildStatsPayload 的堆分配次数。
	const smallN = 2000
	seedRange(0, smallN)
	if payload, ok := svc.ws.buildStatsPayload(context.Background(), instDTO, st, now); !ok || len(payload) == 0 {
		t.Fatal("expected non-empty WS stats payload at smallN")
	}
	allocsSmall := testing.AllocsPerRun(3, func() {
		payload, ok := svc.ws.buildStatsPayload(context.Background(), instDTO, st, now)
		if !ok || len(payload) == 0 {
			t.Fatal("expected non-empty WS stats payload during smallN measurement")
		}
	})

	// 2. 扩充至 20000 组（10 倍基数，新增 36000 条实时域名/IP 记录），使用零拷贝读视图与 Top-K 最小堆时，
	// 堆分配次数与输出规模 K 绑定而非随实时表总量 N 线性膨胀（全量克隆或物化会额外分配数万次）。
	const largeN = 20000
	seedRange(smallN, largeN)
	var lastPayload []byte
	allocsLarge := testing.AllocsPerRun(3, func() {
		payload, ok := svc.ws.buildStatsPayload(context.Background(), instDTO, st, now)
		if !ok || len(payload) == 0 {
			t.Fatal("expected non-empty WS stats payload during largeN measurement")
		}
		lastPayload = payload
	})

	t.Logf("buildStatsPayload allocs/run: N=%d -> %.0f, N=%d -> %.0f (delta=%.0f)",
		smallN, allocsSmall, largeN, allocsLarge, allocsLarge-allocsSmall)

	// 若退化为全量克隆或 O(N) 落选对象分配，新增 18000 个域名 + 18000 个 IP 会使每次推送增加至少 36000 次堆分配。
	const maxAllowedDelta = 2000.0
	if allocsLarge-allocsSmall > maxAllowedDelta {
		t.Fatalf("buildStatsPayload allocations scaled linearly with realtime cardinality: N=%d allocs=%.0f, N=%d allocs=%.0f (delta=%.0f > %.0f)",
			smallN, allocsSmall, largeN, allocsLarge, allocsLarge-allocsSmall, maxAllowedDelta)
	}

	// 同时校验返回载荷中的 Top-10 与分页结果准确无误。
	var frame struct {
		Type string                `json:"type"`
		Data realtime.StatsSummary `json:"data"`
	}
	if err := json.Unmarshal(lastPayload, &frame); err != nil {
		t.Fatalf("unmarshal WS stats payload: %v", err)
	}
	if len(frame.Data.TopDomains) != 10 || frame.Data.TopDomains[0].Domain != "host-19999.example.com" {
		t.Fatalf("unexpected top domains at N=%d: len=%d first=%+v", largeN, len(frame.Data.TopDomains), frame.Data.TopDomains[:min(1, len(frame.Data.TopDomains))])
	}
	if frame.Data.DomainsPage == nil || frame.Data.DomainsPage.Total != largeN || len(frame.Data.DomainsPage.Data) != 50 {
		t.Fatalf("unexpected domains page at N=%d: %+v", largeN, frame.Data.DomainsPage)
	}
	if frame.Data.IPsPage == nil || frame.Data.IPsPage.Total != largeN || len(frame.Data.IPsPage.Data) != 50 {
		t.Fatalf("unexpected ips page at N=%d: %+v", largeN, frame.Data.IPsPage)
	}
}

type stubBroadcastInstanceProvider struct {
	inst mihomo.InstanceDTO
}

func (p stubBroadcastInstanceProvider) ListInstances(context.Context) ([]mihomo.InstanceDTO, error) {
	return []mihomo.InstanceDTO{p.inst}, nil
}

func (p stubBroadcastInstanceProvider) ResolveInstance(_ context.Context, _ string) (*mihomo.InstanceDTO, error) {
	cp := p.inst
	return &cp, nil
}

func (p stubBroadcastInstanceProvider) Subscribe(string) (*mihomo.Subscription, error) {
	return nil, nil
}
func (p stubBroadcastInstanceProvider) HubStatus(string) mihomo.HubInstanceStatus {
	return mihomo.HubInstanceStatus{}
}
func (p stubBroadcastInstanceProvider) RegisterHooks(mihomo.InstanceHooks) {}

func TestTodayTotalsConsistentAcrossFlushAfterShortRollbackAndCrossDaySkew(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	curNow := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	svc, err := NewService(ServiceConfig{
		DBPath:     filepath.Join(t.TempDir(), "traffic.db"),
		Clock:      func() time.Time { return curNow },
		UserLookup: func(string) (string, bool, error) { return "", true, nil },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Stop()

	instID := "inst-today-flush"
	instDTO := &mihomo.InstanceDTO{ID: instID, Name: "inst-today", Enabled: true, CollectTraffic: true}

	col := collector.New(collector.Options{
		InstanceID: instID,
		Writer:     svc.Writer(),
		Realtime:   svc.Realtime(),
		Clock:      func() time.Time { return curNow },
		CommitLock: func() func() { return svc.BeginInstanceCommit(instID) },
	})
	defer col.Stop(ctx)

	readWSToday := func() (int64, int64) {
		t.Helper()
		st := wsClientState{
			instance:       instID,
			includeSummary: true,
			summaryFields:  summaryFieldMask{totals: true},
		}
		payload, ok := svc.ws.buildStatsPayload(ctx, instDTO, st, curNow)
		if !ok || len(payload) == 0 {
			t.Fatal("expected non-empty WS stats payload")
		}
		var msg struct {
			Data struct {
				TodayUpload   int64 `json:"todayUpload"`
				TodayDownload int64 `json:"todayDownload"`
			} `json:"data"`
		}
		if err := json.Unmarshal(payload, &msg); err != nil {
			t.Fatalf("unmarshal WS payload: %v", err)
		}
		return msg.Data.TodayUpload, msg.Data.TodayDownload
	}

	// 1. 同小时短回拨：先以偏斜时钟 12:20 写入 13/27，再校回 12:10 写入 11/23。
	curNow = time.Date(2026, 12, 19, 12, 20, 0, 0, time.UTC)
	col.ProcessSnapshot(&mihomo.ConnectionsData{
		Connections: []mihomo.Connection{{
			ID:       "conn-skew-1220",
			Upload:   13,
			Download: 27,
			Start:    curNow.Format(time.RFC3339Nano),
			Metadata: mihomo.ConnectionMetadata{Host: "skew.example.com", DestinationIP: "192.0.2.10", SourceIP: "192.168.1.10"},
			Chains:   []string{"DIRECT"},
			Rule:     "MATCH",
		}},
	})

	curNow = time.Date(2026, 12, 19, 12, 10, 0, 0, time.UTC)
	col.ProcessSnapshot(&mihomo.ConnectionsData{
		Connections: []mihomo.Connection{{
			ID:       "conn-real-1210",
			Upload:   11,
			Download: 23,
			Start:    curNow.Format(time.RFC3339Nano),
			Metadata: mihomo.ConnectionMetadata{Host: "real.example.com", DestinationIP: "192.0.2.11", SourceIP: "192.168.1.10"},
			Chains:   []string{"DIRECT"},
			Rule:     "MATCH",
		}},
	})

	beforeFlush, err := svc.GetSummary(ctx, instDTO, query.TimeRange{})
	if err != nil {
		t.Fatalf("GetSummary before flush: %v", err)
	}
	if beforeFlush.TodayUpload != 11 || beforeFlush.TodayDownload != 23 {
		t.Fatalf("before flush GetSummary Today = (%d, %d), want (11, 23)", beforeFlush.TodayUpload, beforeFlush.TodayDownload)
	}
	if wsUp, wsDown := readWSToday(); wsUp != 11 || wsDown != 23 {
		t.Fatalf("before flush WS Today = (%d, %d), want (11, 23)", wsUp, wsDown)
	}

	// 无新增流量穿过刷盘：落库后同一 UTC 时刻 12:10 的今日统计不得跳变回 24/50，
	// 同时总计仍保留全部已落库事实 24/50。
	if out := col.FlushNow(ctx); !out.TrafficOK {
		t.Fatalf("FlushNow(1) failed: %v", out.TrafficErr)
	}

	afterFlush, err := svc.GetSummary(ctx, instDTO, query.TimeRange{})
	if err != nil {
		t.Fatalf("GetSummary after flush: %v", err)
	}
	if afterFlush.TodayUpload != 11 || afterFlush.TodayDownload != 23 {
		t.Fatalf("after flush GetSummary Today jumped to (%d, %d), want (11, 23)", afterFlush.TodayUpload, afterFlush.TodayDownload)
	}
	if afterFlush.TotalUpload != 24 || afterFlush.TotalDownload != 50 {
		t.Fatalf("after flush GetSummary Total = (%d, %d), want (24, 50)", afterFlush.TotalUpload, afterFlush.TotalDownload)
	}
	if wsUp, wsDown := readWSToday(); wsUp != 11 || wsDown != 23 {
		t.Fatalf("after flush WS Today jumped to (%d, %d), want (11, 23)", wsUp, wsDown)
	}

	// 2. 补写今日已完成小时（10:00 40/80）、跨日未来偏斜（次日 01:00 99/199）与当前实时（12:10 5/6）：
	//    小时+分钟拼接不得重叠、不得计入跨日未来行，刷盘前后严格守恒 (40+11+5=56, 80+23+6=109)。
	if err := svc.Writer().WriteTrafficBatch(ctx, instID, []writer.TrafficUpdate{
		{
			Domain: "earlier.example.com", IP: "198.51.100.1", Chain: "DIRECT", Chains: []string{"DIRECT"},
			Rule: "MATCH", Upload: 40, Download: 80, Connections: writer.Int64Ptr(1),
			TimestampMS: time.Date(2026, 12, 19, 10, 15, 0, 0, time.UTC).UnixMilli(),
		},
		{
			Domain: "tomorrow.example.com", IP: "198.51.100.2", Chain: "DIRECT", Chains: []string{"DIRECT"},
			Rule: "MATCH", Upload: 99, Download: 199, Connections: writer.Int64Ptr(1),
			TimestampMS: time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC).UnixMilli(),
		},
	}); err != nil {
		t.Fatalf("seed earlier + tomorrow rows: %v", err)
	}

	col.ProcessSnapshot(&mihomo.ConnectionsData{
		Connections: []mihomo.Connection{{
			ID:       "conn-live-1210",
			Upload:   5,
			Download: 6,
			Start:    curNow.Format(time.RFC3339Nano),
			Metadata: mihomo.ConnectionMetadata{Host: "live.example.com", DestinationIP: "192.0.2.12", SourceIP: "192.168.1.10"},
			Chains:   []string{"DIRECT"},
			Rule:     "MATCH",
		}},
	})

	midSum, err := svc.GetSummary(ctx, instDTO, query.TimeRange{})
	if err != nil {
		t.Fatalf("GetSummary with earlier+tomorrow+live: %v", err)
	}
	if midSum.TodayUpload != 56 || midSum.TodayDownload != 109 {
		t.Fatalf("mid GetSummary Today = (%d, %d), want (56, 109)", midSum.TodayUpload, midSum.TodayDownload)
	}
	if wsUp, wsDown := readWSToday(); wsUp != 56 || wsDown != 109 {
		t.Fatalf("mid WS Today = (%d, %d), want (56, 109)", wsUp, wsDown)
	}

	if out := col.FlushNow(ctx); !out.TrafficOK {
		t.Fatalf("FlushNow(2) failed: %v", out.TrafficErr)
	}
	finalSum, err := svc.GetSummary(ctx, instDTO, query.TimeRange{})
	if err != nil {
		t.Fatalf("GetSummary final: %v", err)
	}
	if finalSum.TodayUpload != 56 || finalSum.TodayDownload != 109 {
		t.Fatalf("final GetSummary Today = (%d, %d), want (56, 109)", finalSum.TodayUpload, finalSum.TodayDownload)
	}
	if wsUp, wsDown := readWSToday(); wsUp != 56 || wsDown != 109 {
		t.Fatalf("final WS Today = (%d, %d), want (56, 109)", wsUp, wsDown)
	}
}

func TestWSBroadcastCanceledDuringLastGroupSkipsAllEnqueueAndMetrics(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
	instID := "inst-ws-cancel"
	instDTO := mihomo.InstanceDTO{ID: instID, Name: "inst-ws-cancel", Enabled: true, CollectTraffic: true}

	svc, err := NewService(ServiceConfig{
		DBPath:     ":memory:",
		Mihomo:     stubBroadcastInstanceProvider{inst: instDTO},
		Clock:      func() time.Time { return now },
		UserLookup: func(string) (string, bool, error) { return "", true, nil },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Stop()

	c1 := &wsClient{
		id:     1,
		sendCh: make(chan []byte, 1),
		state: wsClientState{
			instance:       instID,
			includeSummary: true,
			summaryFields:  defaultSummaryFieldMask(),
		},
	}
	c2 := &wsClient{
		id:     2,
		sendCh: make(chan []byte, 1),
		state: wsClientState{
			instance:           instID,
			includeSummary:     true,
			summaryFields:      defaultSummaryFieldMask(),
			includeTrend:       true,
			trendMinutes:       60,
			trendBucketMinutes: 5,
		},
	}

	bCtx, cancelBroadcast := context.WithCancel(context.Background())
	defer cancelBroadcast()

	groupCalls := 0
	svc.afterRealtimePinHook = func(_ string, _ int) {
		groupCalls++
		if groupCalls == 2 {
			// 在最后一个订阅组构建期间取消上下文。
			cancelBroadcast()
		}
	}
	defer func() { svc.afterRealtimePinHook = nil }()

	svc.ws.broadcastStats(bCtx, instID, []*wsClient{c1, c2})

	if groupCalls != 2 {
		t.Fatalf("expected both subscription groups to start building, got groupCalls=%d", groupCalls)
	}
	if len(c1.sendCh) != 0 || len(c2.sendCh) != 0 {
		t.Fatalf("expected 0 frames enqueued when ctx canceled during last group build, got c1=%d c2=%d", len(c1.sendCh), len(c2.sendCh))
	}
	runs, groups, pushed := svc.ws.BroadcastMetrics()
	if runs != 0 || groups != 0 || pushed != 0 {
		t.Fatalf("expected BroadcastMetrics=(0,0,0) when ctx canceled during last group build, got (%d,%d,%d)", runs, groups, pushed)
	}
}

func TestExplicitRangeAndTrendConsistentAcrossFlushMinuteBoundaryAndHourlyRouting(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("explicit_near_now_range_stable_across_flush_rest_and_ws", func(t *testing.T) {
		const instID = "inst-explicit-near-now"
		instDTO := &mihomo.InstanceDTO{ID: instID, Name: "inst-explicit-near-now", Enabled: true, CollectTraffic: true}

		var clkMu sync.Mutex
		curNow := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
		clockFn := func() time.Time {
			clkMu.Lock()
			defer clkMu.Unlock()
			return curNow
		}
		setNow := func(ts time.Time) {
			clkMu.Lock()
			curNow = ts
			clkMu.Unlock()
		}

		svc, err := NewService(ServiceConfig{
			DBPath:        filepath.Join(t.TempDir(), "traffic.db"),
			DataRootDir:   t.TempDir(),
			Mihomo:        stubBroadcastInstanceProvider{inst: *instDTO},
			Clock:         clockFn,
			UserLookup:    func(string) (string, bool, error) { return "", true, nil },
			FlushInterval: time.Hour,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		defer svc.Stop()

		col := collector.New(collector.Options{
			InstanceID:    instID,
			Writer:        svc.Writer(),
			Realtime:      svc.Realtime(),
			CommitLock:    func() func() { return svc.BeginInstanceCommit(instID) },
			Clock:         clockFn,
			FlushInterval: time.Hour,
		})

		// 11:50 记入 4/6（落于显式区间 [12:00, 12:30] 之外），12:20 记入 13/27（落于显式区间内），随后时钟校回 12:10。
		setNow(time.Date(2026, 12, 19, 11, 50, 0, 0, time.UTC))
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{{
				ID:       "conn-before-range",
				Upload:   4,
				Download: 6,
				Start:    time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC).Format(time.RFC3339Nano),
				Metadata: mihomo.ConnectionMetadata{Host: "before.example.com", DestinationIP: "192.0.2.1", SourceIP: "192.168.1.10"},
				Chains:   []string{"DIRECT"},
				Rule:     "MATCH",
			}},
		})
		setNow(time.Date(2026, 12, 19, 12, 20, 0, 0, time.UTC))
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{{
				ID:       "conn-in-range-1220",
				Upload:   13,
				Download: 27,
				Start:    time.Date(2026, 12, 19, 12, 20, 0, 0, time.UTC).Format(time.RFC3339Nano),
				Metadata: mihomo.ConnectionMetadata{Host: "inrange.example.com", DestinationIP: "192.0.2.2", SourceIP: "192.168.1.10"},
				Chains:   []string{"DIRECT"},
				Rule:     "MATCH",
			}},
		})
		setNow(time.Date(2026, 12, 19, 12, 10, 0, 0, time.UTC))

		tr, err := query.ParseTimeRange("2026-12-19T12:00:00Z", "2026-12-19T12:30:00Z")
		if err != nil {
			t.Fatalf("ParseTimeRange: %v", err)
		}

		readWS := func() (int64, int64, []realtime.TrafficTrendPoint) {
			t.Helper()
			payload, ok := svc.ws.buildStatsPayload(ctx, instDTO, wsClientState{
				instance:           instID,
				timeRange:          tr,
				includeSummary:     true,
				summaryFields:      defaultSummaryFieldMask(),
				includeTrend:       true,
				trendMinutes:       30,
				trendBucketMinutes: 1,
			}, clockFn())
			if !ok {
				t.Fatal("buildStatsPayload returned ok=false")
			}
			var msg struct {
				Data struct {
					TodayUpload   int64                        `json:"todayUpload"`
					TodayDownload int64                        `json:"todayDownload"`
					Trend         []realtime.TrafficTrendPoint `json:"trendStats"`
				} `json:"data"`
			}
			if err := json.Unmarshal(payload, &msg); err != nil {
				t.Fatalf("unmarshal ws payload: %v", err)
			}
			return msg.Data.TodayUpload, msg.Data.TodayDownload, msg.Data.Trend
		}

		wantTrend := []realtime.TrafficTrendPoint{{Time: "2026-12-19T12:20:00", Upload: 13, Download: 27}}

		preSum, err := svc.GetSummary(ctx, instDTO, tr)
		if err != nil {
			t.Fatalf("pre-flush GetSummary: %v", err)
		}
		if preSum.TodayUpload != 13 || preSum.TodayDownload != 27 {
			t.Fatalf("pre-flush explicit [12:00,12:30] GetSummary = (%d,%d), want (13,27)", preSum.TodayUpload, preSum.TodayDownload)
		}
		preWSUp, preWSDown, preWSTrend := readWS()
		if preWSUp != 13 || preWSDown != 27 {
			t.Fatalf("pre-flush explicit [12:00,12:30] WS Today = (%d,%d), want (13,27)", preWSUp, preWSDown)
		}
		if !reflect.DeepEqual(preWSTrend, wantTrend) {
			t.Fatalf("pre-flush explicit WS Trend = %+v, want %+v", preWSTrend, wantTrend)
		}
		preTrend, err := svc.GetTrafficTrend(ctx, instID, tr, 30)
		if err != nil {
			t.Fatalf("pre-flush GetTrafficTrend: %v", err)
		}
		if !reflect.DeepEqual(preTrend, wantTrend) {
			t.Fatalf("pre-flush explicit REST GetTrafficTrend = %+v, want %+v", preTrend, wantTrend)
		}
		preAgg, err := svc.GetTrafficTrendAggregated(ctx, instID, tr, 30, 1, 0)
		if err != nil {
			t.Fatalf("pre-flush GetTrafficTrendAggregated: %v", err)
		}
		if !reflect.DeepEqual(preAgg, wantTrend) {
			t.Fatalf("pre-flush explicit REST GetTrafficTrendAggregated = %+v, want %+v", preAgg, wantTrend)
		}

		if out := col.FlushNow(ctx); !out.TrafficOK {
			t.Fatalf("FlushNow: %v", out.TrafficErr)
		}

		postSum, err := svc.GetSummary(ctx, instDTO, tr)
		if err != nil {
			t.Fatalf("post-flush GetSummary: %v", err)
		}
		if postSum.TodayUpload != 13 || postSum.TodayDownload != 27 {
			t.Fatalf("post-flush explicit [12:00,12:30] GetSummary = (%d,%d), want (13,27)", postSum.TodayUpload, postSum.TodayDownload)
		}
		postWSUp, postWSDown, postWSTrend := readWS()
		if postWSUp != 13 || postWSDown != 27 {
			t.Fatalf("post-flush explicit [12:00,12:30] WS Today = (%d,%d), want (13,27)", postWSUp, postWSDown)
		}
		if !reflect.DeepEqual(postWSTrend, wantTrend) {
			t.Fatalf("post-flush explicit WS Trend = %+v, want %+v", postWSTrend, wantTrend)
		}
		postTrend, err := svc.GetTrafficTrend(ctx, instID, tr, 30)
		if err != nil {
			t.Fatalf("post-flush GetTrafficTrend: %v", err)
		}
		if !reflect.DeepEqual(postTrend, wantTrend) {
			t.Fatalf("post-flush explicit REST GetTrafficTrend = %+v, want %+v", postTrend, wantTrend)
		}
	})

	t.Run("explicit_hourly_routed_range_matches_hour_bucket_boundaries_across_flush", func(t *testing.T) {
		const instID = "inst-explicit-hourly"
		instDTO := &mihomo.InstanceDTO{ID: instID, Name: "inst-explicit-hourly", Enabled: true, CollectTraffic: true}

		var clkMu sync.Mutex
		curNow := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
		clockFn := func() time.Time {
			clkMu.Lock()
			defer clkMu.Unlock()
			return curNow
		}
		setNow := func(ts time.Time) {
			clkMu.Lock()
			curNow = ts
			clkMu.Unlock()
		}

		svc, err := NewService(ServiceConfig{
			DBPath:        filepath.Join(t.TempDir(), "traffic.db"),
			DataRootDir:   t.TempDir(),
			Mihomo:        stubBroadcastInstanceProvider{inst: *instDTO},
			Clock:         clockFn,
			UserLookup:    func(string) (string, bool, error) { return "", true, nil },
			FlushInterval: time.Hour,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		defer svc.Stop()

		col := collector.New(collector.Options{
			InstanceID:    instID,
			Writer:        svc.Writer(),
			Realtime:      svc.Realtime(),
			CommitLock:    func() func() { return svc.BeginInstanceCommit(instID) },
			Clock:         clockFn,
			FlushInterval: time.Hour,
		})

		// 12:20 (13/27，落于小时桶 12:00 内) 与 13:05 (5/7，落于小时桶 13:00 外)，时钟回拨至 12:10。
		setNow(time.Date(2026, 12, 19, 12, 20, 0, 0, time.UTC))
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{{
				ID:       "conn-hr-1220",
				Upload:   13,
				Download: 27,
				Start:    time.Date(2026, 12, 19, 12, 20, 0, 0, time.UTC).Format(time.RFC3339Nano),
				Metadata: mihomo.ConnectionMetadata{Host: "hr12.example.com", DestinationIP: "192.0.2.3", SourceIP: "192.168.1.10"},
				Chains:   []string{"DIRECT"},
				Rule:     "MATCH",
			}},
		})
		setNow(time.Date(2026, 12, 19, 13, 5, 0, 0, time.UTC))
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{{
				ID:       "conn-hr-1305",
				Upload:   5,
				Download: 7,
				Start:    time.Date(2026, 12, 19, 13, 5, 0, 0, time.UTC).Format(time.RFC3339Nano),
				Metadata: mihomo.ConnectionMetadata{Host: "hr13.example.com", DestinationIP: "192.0.2.4", SourceIP: "192.168.1.10"},
				Chains:   []string{"DIRECT"},
				Rule:     "MATCH",
			}},
		})
		setNow(time.Date(2026, 12, 19, 12, 10, 0, 0, time.UTC))

		// 跨度 6h45m > 6h：SQL 路由 hourly_stats [05:00, 12:00]，实时合并必须采用同一小时桶边界（纳入 12:20、排除 13:05）。
		tr, err := query.ParseTimeRange("2026-12-19T05:30:00Z", "2026-12-19T12:15:00Z")
		if err != nil {
			t.Fatalf("ParseTimeRange: %v", err)
		}
		wantHourTrend := []realtime.TrafficTrendPoint{{Time: "2026-12-19T12:00:00", Upload: 13, Download: 27}}

		preSum, err := svc.GetSummary(ctx, instDTO, tr)
		if err != nil {
			t.Fatalf("pre-flush hourly GetSummary: %v", err)
		}
		if preSum.TodayUpload != 13 || preSum.TodayDownload != 27 {
			t.Fatalf("pre-flush hourly explicit GetSummary = (%d,%d), want (13,27)", preSum.TodayUpload, preSum.TodayDownload)
		}
		preTrend, err := svc.GetTrafficTrend(ctx, instID, tr, 480)
		if err != nil {
			t.Fatalf("pre-flush hourly GetTrafficTrend: %v", err)
		}
		if !reflect.DeepEqual(preTrend, wantHourTrend) {
			t.Fatalf("pre-flush hourly GetTrafficTrend = %+v, want %+v", preTrend, wantHourTrend)
		}
		preAgg, err := svc.GetTrafficTrendAggregated(ctx, instID, tr, 480, 60, 0)
		if err != nil {
			t.Fatalf("pre-flush hourly GetTrafficTrendAggregated: %v", err)
		}
		if !reflect.DeepEqual(preAgg, wantHourTrend) {
			t.Fatalf("pre-flush hourly GetTrafficTrendAggregated = %+v, want %+v", preAgg, wantHourTrend)
		}

		if out := col.FlushNow(ctx); !out.TrafficOK {
			t.Fatalf("FlushNow: %v", out.TrafficErr)
		}

		postSum, err := svc.GetSummary(ctx, instDTO, tr)
		if err != nil {
			t.Fatalf("post-flush hourly GetSummary: %v", err)
		}
		if postSum.TodayUpload != 13 || postSum.TodayDownload != 27 {
			t.Fatalf("post-flush hourly explicit GetSummary = (%d,%d), want (13,27)", postSum.TodayUpload, postSum.TodayDownload)
		}
		postTrend, err := svc.GetTrafficTrend(ctx, instID, tr, 480)
		if err != nil {
			t.Fatalf("post-flush hourly GetTrafficTrend: %v", err)
		}
		if !reflect.DeepEqual(postTrend, wantHourTrend) {
			t.Fatalf("post-flush hourly GetTrafficTrend = %+v, want %+v", postTrend, wantHourTrend)
		}
		postAgg, err := svc.GetTrafficTrendAggregated(ctx, instID, tr, 480, 60, 0)
		if err != nil {
			t.Fatalf("post-flush hourly GetTrafficTrendAggregated: %v", err)
		}
		if !reflect.DeepEqual(postAgg, wantHourTrend) {
			t.Fatalf("post-flush hourly GetTrafficTrendAggregated = %+v, want %+v", postAgg, wantHourTrend)
		}
	})

	t.Run("ws_and_rest_trend_sample_single_clock_across_minute_boundary", func(t *testing.T) {
		const instID = "inst-trend-min-boundary"
		instDTO := &mihomo.InstanceDTO{ID: instID, Name: "inst-trend-min-boundary", Enabled: true, CollectTraffic: true}

		t1200 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
		t123059 := time.Date(2026, 12, 19, 12, 30, 59, 0, time.UTC)
		t123101 := time.Date(2026, 12, 19, 12, 31, 1, 0, time.UTC)

		var clkMu sync.Mutex
		tickOnRead := false
		readCount := 0
		baseTime := t123059
		clockFn := func() time.Time {
			clkMu.Lock()
			defer clkMu.Unlock()
			if !tickOnRead {
				return baseTime
			}
			readCount++
			if readCount == 1 {
				return t123059
			}
			// 若 SQLite 与实时侧各自二次读时钟，后续调用会跨入 12:31，导致默认 30m 窗口起点从 12:00 滑至 12:01。
			return t123101
		}

		svc, err := NewService(ServiceConfig{
			DBPath:        filepath.Join(t.TempDir(), "traffic.db"),
			DataRootDir:   t.TempDir(),
			Mihomo:        stubBroadcastInstanceProvider{inst: *instDTO},
			Clock:         clockFn,
			UserLookup:    func(string) (string, bool, error) { return "", true, nil },
			FlushInterval: time.Hour,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		defer svc.Stop()

		// 12:00 落库 10/20 + 实时未刷盘 17/29，以及未来偏斜 12:45 未刷盘 9/9（默认趋势闭区间应排除未来行）。
		if err := svc.Writer().WriteTrafficBatch(ctx, instID, []writer.TrafficUpdate{{
			Domain: "db-1200.example.com", IP: "192.0.2.10", Chain: "DIRECT", Chains: []string{"DIRECT"},
			Rule: "MATCH", Upload: 10, Download: 20, Connections: writer.Int64Ptr(1),
			TimestampMS: t1200.UnixMilli(),
		}}); err != nil {
			t.Fatalf("seed 12:00 db row: %v", err)
		}
		svc.Realtime().RecordTraffic(instID, realtime.TrafficMeta{
			Domain: "rt-1200.example.com", IP: "192.0.2.11", SourceIP: "192.168.1.10",
			Chains: []string{"DIRECT"}, Rule: "MATCH", Upload: 17, Download: 29,
		}, 1, t1200.UnixMilli())
		svc.Realtime().RecordTraffic(instID, realtime.TrafficMeta{
			Domain: "rt-future.example.com", IP: "192.0.2.12", SourceIP: "192.168.1.10",
			Chains: []string{"DIRECT"}, Rule: "MATCH", Upload: 9, Download: 9,
		}, 1, time.Date(2026, 12, 19, 12, 45, 0, 0, time.UTC).UnixMilli())

		want := []realtime.TrafficTrendPoint{{Time: "2026-12-19T12:00:00", Upload: 27, Download: 49}}

		// WS 默认 30m 趋势：跨分钟跳变时钟下必须仅采样一次（12:30:59），12:00 完整可见（27/49）且排除 12:45 未来点。
		clkMu.Lock()
		tickOnRead = true
		readCount = 0
		clkMu.Unlock()
		payload, ok := svc.ws.buildStatsPayload(ctx, instDTO, wsClientState{
			instance:           instID,
			includeSummary:     false,
			includeTrend:       true,
			trendMinutes:       30,
			trendBucketMinutes: 1,
		}, t123059)
		if !ok {
			t.Fatal("WS buildStatsPayload returned ok=false")
		}
		var wsMsg struct {
			Data struct {
				Trend []realtime.TrafficTrendPoint `json:"trendStats"`
			} `json:"data"`
		}
		if err := json.Unmarshal(payload, &wsMsg); err != nil {
			t.Fatalf("unmarshal ws trend: %v", err)
		}
		if !reflect.DeepEqual(wsMsg.Data.Trend, want) {
			t.Fatalf("WS trend across minute boundary = %+v, want %+v", wsMsg.Data.Trend, want)
		}

		// REST GetTrafficTrendAggregated 同理：单次采样（12:30:59），12:00 完整可见（27/49）且排除 12:45。
		clkMu.Lock()
		readCount = 0
		clkMu.Unlock()
		restAgg, err := svc.GetTrafficTrendAggregated(ctx, instID, query.TimeRange{}, 30, 1, 0)
		if err != nil {
			t.Fatalf("REST GetTrafficTrendAggregated: %v", err)
		}
		if !reflect.DeepEqual(restAgg, want) {
			t.Fatalf("REST aggregated trend across minute boundary = %+v, want %+v", restAgg, want)
		}

		// REST GetTrafficTrend 同理。
		clkMu.Lock()
		readCount = 0
		clkMu.Unlock()
		restRaw, err := svc.GetTrafficTrend(ctx, instID, query.TimeRange{}, 30)
		if err != nil {
			t.Fatalf("REST GetTrafficTrend: %v", err)
		}
		if !reflect.DeepEqual(restRaw, want) {
			t.Fatalf("REST raw trend across minute boundary = %+v, want %+v", restRaw, want)
		}
	})
}
