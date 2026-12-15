package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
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
	now := time.Date(2026, 12, 15, 14, 30, 0, 0, time.UTC)
	svc, err := NewService(ServiceConfig{
		DBPath: filepath.Join(t.TempDir(), "traffic.db"),
		Clock:  func() time.Time { return now },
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
	buf.AddWithHook(instID, upd, func(u writer.TrafficUpdate) {
		rtStore.RecordTraffic(instID, realtime.TrafficMeta{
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
			OnTrafficCommitted: func(remaining []writer.TrafficUpdate) {
				rtStore.ClearTraffic(instID)
				for _, u := range remaining {
					rtStore.RecordTraffic(instID, realtime.TrafficMeta{
						Domain: u.Domain, IP: u.IP, SourceIP: u.SourceIP,
						Chains: u.Chains, Rule: u.Rule, RulePayload: u.RulePayload,
						Upload: u.Upload, Download: u.Download,
					}, writer.NormalizeConnections(u.Connections), u.TimestampMS)
				}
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
	now := time.Date(2026, 12, 15, 14, 35, 0, 0, time.UTC)
	svc, err := NewService(ServiceConfig{
		DBPath: ":memory:",
		Clock:  func() time.Time { return now },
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
	now := time.Date(2026, 12, 16, 1, 30, 0, 0, time.UTC)
	svc, err := NewService(ServiceConfig{
		DBPath: filepath.Join(t.TempDir(), "traffic.db"),
		Clock:  func() time.Time { return now },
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
	buf.AddWithHook(instID, upd, func(u writer.TrafficUpdate) {
		rtStore.RecordTraffic(instID, realtime.TrafficMeta{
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
			OnTrafficCommitted: func(remaining []writer.TrafficUpdate) {
				rtStore.ClearTraffic(instID)
				for _, u := range remaining {
					rtStore.RecordTraffic(instID, realtime.TrafficMeta{
						Domain: u.Domain, IP: u.IP, SourceIP: u.SourceIP,
						Chains: u.Chains, Rule: u.Rule, RulePayload: u.RulePayload,
						Upload: u.Upload, Download: u.Download,
					}, writer.NormalizeConnections(u.Connections), u.TimestampMS)
				}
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
	now := time.Date(2026, 12, 15, 15, 0, 0, 0, time.UTC)
	svc, err := NewService(ServiceConfig{
		DBPath: ":memory:",
		Clock:  func() time.Time { return now },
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
	svc.Writer().SetBeforeCommitHook(func(_ *sql.Tx) error {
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
	svc.Writer().SetBeforeCommitHook(nil)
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
		DBPath: ":memory:",
		Clock:  func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Stop()

	instID := "inst-large-rt"
	instDTO := &mihomo.InstanceDTO{ID: instID, Name: "inst-large", Enabled: true, CollectTraffic: true}
	rt := svc.Realtime()
	tsMS := now.UnixMilli()

	// 写入 50000 个独立域名与 50000 个独立 IP，模拟大规模未刷盘实时增量。
	const n = 50000
	for i := 0; i < n; i++ {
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

	start := time.Now()
	payload, ok := svc.ws.buildStatsPayload(context.Background(), instDTO, st, now)
	elapsed := time.Since(start)
	if !ok || len(payload) == 0 {
		t.Fatal("expected non-empty WS stats payload")
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("single WS stats push with %d realtime domains/IPs took %v (want <= 500ms)", n, elapsed)
	}
}
