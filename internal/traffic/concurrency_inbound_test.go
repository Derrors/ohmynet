package traffic_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/traffic/buffer"
	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

type blockingOwnDomainSource struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingOwnDomainSource) EnabledHostnames(ctx context.Context) (map[string]struct{}, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	select {
	case <-b.release:
		return map[string]struct{}{"app.example.com": {}}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// TestSlowSummaryQueryDoesNotBlockFlushesAndRemainsConsistent 验证慢查询期间：
// 1. 同实例刷盘与另一实例刷盘都不会被阻塞（无 writeMu <-> 实例锁 锁反转）；
// 2. 慢查询读到的摘要在数据库与实时增量之间内部一致（不重复计数、不丢数、不撕裂）。
func TestSlowSummaryQueryDoesNotBlockFlushesAndRemainsConsistent(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)
	ctx := context.Background()

	// 先在 DB 写入 inst-a 基线数据，同时在实时内存中保留一笔尚未刷盘的增量。
	if err := env.trafficSvc.Writer().WriteTrafficBatch(ctx, env.instID, []writer.TrafficUpdate{{
		Domain:      "app.example.com",
		IP:          "192.0.2.10",
		Chain:       "Proxy",
		Chains:      []string{"NodeA", "Proxy"},
		Rule:        "DOMAIN-SUFFIX",
		RulePayload: "example.com",
		SourceIP:    "192.168.1.10",
		Upload:      100,
		Download:    1000,
		Connections: writer.Int64Ptr(1),
		TimestampMS: now.UnixMilli(),
	}}); err != nil {
		t.Fatalf("seed inst-a DB: %v", err)
	}

	rtStore := env.trafficSvc.Realtime()
	bufA := buffer.New()
	updA := writer.TrafficUpdate{
		Domain:      "app.example.com",
		IP:          "192.0.2.10",
		Chain:       "Proxy",
		Chains:      []string{"NodeA", "Proxy"},
		Rule:        "DOMAIN-SUFFIX",
		RulePayload: "example.com",
		SourceIP:    "192.168.1.10",
		Upload:      50,
		Download:    500,
		Connections: writer.Int64Ptr(1),
		TimestampMS: now.Add(5 * time.Second).UnixMilli(),
	}
	bufA.AddWithHook(env.instID, updA, func(u writer.TrafficUpdate) uint64 {
		return rtStore.RecordTraffic(env.instID, realtime.TrafficMeta{
			Domain: u.Domain, IP: u.IP, SourceIP: u.SourceIP,
			Chains: u.Chains, Rule: u.Rule, RulePayload: u.RulePayload,
			Upload: u.Upload, Download: u.Download,
		}, 1, u.TimestampMS)
	})

	// 阻塞在 GetSummary 的 annotateOwnServiceDomains 阶段，模拟慢查询。
	slowSrc := &blockingOwnDomainSource{
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	env.trafficSvc.SetOwnDomainSource(slowSrc)

	type summaryResult struct {
		sum realtime.StatsSummary
		err error
	}
	summaryCh := make(chan summaryResult, 1)
	instDTO := &mihomo.InstanceDTO{ID: env.instID, Name: "inst-a", Enabled: true, CollectTraffic: true}
	go func() {
		sum, err := env.trafficSvc.GetSummary(ctx, instDTO, query.TimeRange{})
		summaryCh <- summaryResult{sum: sum, err: err}
	}()

	select {
	case <-slowSrc.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for GetSummary to enter slow own-domain lookup")
	}

	// 在慢查询进行期间，同时执行同实例刷盘（走完整 CommitLock 路径）与另一实例刷盘，两者都必须在 1s 内完成。
	flushACh := make(chan buffer.FlushOutcome, 1)
	go func() {
		flushCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		out := bufA.FlushWithHooks(flushCtx, env.trafficSvc.Writer(), env.instID, buffer.FlushHooks{
			CommitLock: func() func() { return env.trafficSvc.BeginInstanceCommit(env.instID) },
			OnTrafficCommitted: func(remaining []buffer.TrackedTraffic) []uint64 {
				if len(remaining) == 0 {
					rtStore.ClearTraffic(env.instID)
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
				return rtStore.ReplaceTraffic(env.instID, deltas, time.Time{})
			},
		})
		flushACh <- out
	}()

	select {
	case outA := <-flushACh:
		if !outA.TrafficOK {
			close(slowSrc.release)
			t.Fatalf("same-instance flush failed during slow query: %v", outA.TrafficErr)
		}
	case <-time.After(1 * time.Second):
		close(slowSrc.release)
		t.Fatal("same-instance flush was BLOCKED by slow GetSummary query (lock inversion)")
	}

	// 再向另一实例刷盘，必须同样不被慢查询阻塞。
	otherFlushDone := make(chan error, 1)
	go func() {
		fCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
		defer cancel()
		otherFlushDone <- env.trafficSvc.Writer().WriteTrafficBatch(fCtx, "inst-other", []writer.TrafficUpdate{{
			Domain: "other.example.com", IP: "198.51.100.2", Chain: "DIRECT", Chains: []string{"DIRECT"},
			Rule: "MATCH", Upload: 10, Download: 20, Connections: writer.Int64Ptr(1), TimestampMS: now.UnixMilli(),
		}})
	}()
	select {
	case err := <-otherFlushDone:
		if err != nil {
			close(slowSrc.release)
			t.Fatalf("other-instance flush failed during slow query: %v", err)
		}
	case <-time.After(1 * time.Second):
		close(slowSrc.release)
		t.Fatal("other-instance flush was BLOCKED by slow GetSummary query")
	}

	// 放行慢查询，并断言读到的摘要内部完全一致（总计 = 100+50 上行、1000+500 下行、2 连接，且 TopDomains / ProxyStats / RuleStats / Today 与之相等）。
	close(slowSrc.release)
	sr := <-summaryCh
	if sr.err != nil {
		t.Fatalf("GetSummary failed: %v", sr.err)
	}
	if sr.sum.TotalUpload != 150 || sr.sum.TotalDownload != 1500 || sr.sum.TotalConnections != 2 {
		t.Fatalf("summary totals inconsistent: up=%d down=%d conns=%d (want 150/1500/2)",
			sr.sum.TotalUpload, sr.sum.TotalDownload, sr.sum.TotalConnections)
	}
	if len(sr.sum.TopDomains) != 1 || sr.sum.TopDomains[0].TotalDownload != 1500 {
		t.Fatalf("summary TopDomains inconsistent with TotalDownload: %+v", sr.sum.TopDomains)
	}
	if sr.sum.TodayDownload != 1500 || sr.sum.TodayUpload != 150 {
		t.Fatalf("summary Today inconsistent: up=%d down=%d", sr.sum.TodayUpload, sr.sum.TodayDownload)
	}
}

// TestInboundFlushFailureRetainsAndMergesDeltasWithoutLoss 验证入站增量刷盘失败或超时后
// 不会丢失已交换取出的增量，在下一次成功刷盘后累计总量严格守恒。
func TestInboundFlushFailureRetainsAndMergesDeltasWithoutLoss(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)
	ctx := context.Background()

	routeSrc := &stubInboundRouteSource{
		deltas: []writer.InboundRouteDelta{
			{
				RouteID: "rt-retry", ExposureID: "exp-retry", ListenerType: "direct",
				Requests: 7, BytesIn: 700, BytesOut: 3500, Status2xx: 6, Status5xx: 1,
				WSUpgrades: 1, WSBytesIn: 111, WSBytesOut: 222,
			},
		},
	}
	tunnelSrc := &stubInboundTunnelSource{
		deltas: []writer.InboundTunnelDelta{
			{ServerID: "srv-retry", ProxyName: "web", ProxyType: "https", Conns: 4, BytesIn: 400, BytesOut: 1600},
		},
	}
	env.trafficSvc.SetInboundSources(routeSrc, tunnelSrc)

	// 1. 注入一次写失败：DrainInboundStats 已经把增量取出，但提交失败。
	env.trafficSvc.Writer().SetBeforeCommitHookForTest(func(_ *sql.Tx) error {
		return errors.New("simulated inbound disk error")
	})
	if err := env.trafficSvc.FlushInboundNow(ctx); err == nil {
		t.Fatal("expected first FlushInboundNow to fail")
	}

	// 2. 解除故障，时间前进 1 分钟并追加第二批新增量，再刷盘。
	env.trafficSvc.Writer().SetBeforeCommitHookForTest(nil)
	env.setNow(now.Add(1 * time.Minute))
	routeSrc.deltas = []writer.InboundRouteDelta{
		{
			RouteID: "rt-retry", ExposureID: "exp-retry", ListenerType: "direct",
			Requests: 3, BytesIn: 300, BytesOut: 1500, Status2xx: 3,
			WSUpgrades: 2, WSBytesIn: 89, WSBytesOut: 78,
		},
	}
	tunnelSrc.deltas = []writer.InboundTunnelDelta{
		{ServerID: "srv-retry", ProxyName: "web", ProxyType: "https", Conns: 2, BytesIn: 600, BytesOut: 400},
	}
	if err := env.trafficSvc.FlushInboundNow(ctx); err != nil {
		t.Fatalf("second FlushInboundNow failed: %v", err)
	}

	// 3. 查询汇总：两批总量必须严格守恒（route: req=10, in=1000, out=5000, ws_in=200, ws_out=300; tunnel: conns=6, in=1000, out=2000）。
	sum, err := env.trafficSvc.GetInboundSummary(
		ctx,
		now.Add(-1*time.Hour).Format(time.RFC3339),
		now.Add(1*time.Hour).Format(time.RFC3339),
		"",
		"minute",
	)
	if err != nil {
		t.Fatalf("GetInboundSummary: %v", err)
	}
	if sum.Routes.Requests != 10 || sum.Routes.BytesIn != 1000 || sum.Routes.BytesOut != 5000 ||
		sum.Routes.WSUpgrades != 3 || sum.Routes.WSBytesIn != 200 || sum.Routes.WSBytesOut != 300 {
		t.Fatalf("route inbound totals did not conserve after retry: %+v", sum.Routes)
	}
	if sum.Tunnels.Conns != 6 || sum.Tunnels.BytesIn != 1000 || sum.Tunnels.BytesOut != 2000 {
		t.Fatalf("tunnel inbound totals did not conserve after retry: %+v", sum.Tunnels)
	}
}

// TestConcurrentFlushesAndSnapshotQueriesRemainConsistent 验证高频刷盘与多并发只读查询同时运行时，
// 每次查询均看到数据库与实时增量的严格一致快照（不双计、不漏计、不撕裂）。
func TestConcurrentFlushesAndSnapshotQueriesRemainConsistent(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)
	ctx := context.Background()

	rtStore := env.trafficSvc.Realtime()
	buf := buffer.New()
	instDTO := &mihomo.InstanceDTO{ID: env.instID, Name: "inst-a", Enabled: true, CollectTraffic: true}

	const rounds = 25
	const stepUp = int64(10)
	const stepDown = int64(100)
	maxExpectedUp := int64(rounds) * stepUp
	maxExpectedDown := int64(rounds) * stepDown

	stopReaders := make(chan struct{})
	errCh := make(chan error, 8)
	var readerWG sync.WaitGroup
	for r := 0; r < 4; r++ {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
				}
				sum, err := env.trafficSvc.GetSummary(ctx, instDTO, query.TimeRange{})
				if err != nil {
					select {
					case errCh <- fmt.Errorf("GetSummary failed: %w", err):
					default:
					}
					return
				}
				// 单条固定流量：TotalDownload 必须是 stepDown 的整数倍且与 TopDomains/Today 严格一致。
				if sum.TotalUpload > maxExpectedUp || sum.TotalDownload > maxExpectedDown {
					select {
					case errCh <- fmt.Errorf("double-counted traffic detected: up=%d (max %d) down=%d (max %d)",
						sum.TotalUpload, maxExpectedUp, sum.TotalDownload, maxExpectedDown):
					default:
					}
					return
				}
				if sum.TotalDownload != sum.TotalUpload*10 {
					select {
					case errCh <- fmt.Errorf("inconsistent up/down ratio: up=%d down=%d", sum.TotalUpload, sum.TotalDownload):
					default:
					}
					return
				}
				if len(sum.TopDomains) > 0 && sum.TopDomains[0].TotalDownload != sum.TotalDownload {
					select {
					case errCh <- fmt.Errorf("torn snapshot between TotalDownload=%d and TopDomains[0].TotalDownload=%d",
						sum.TotalDownload, sum.TopDomains[0].TotalDownload):
					default:
					}
					return
				}
			}
		}()
	}

	for i := 0; i < rounds; i++ {
		upd := writer.TrafficUpdate{
			Domain:      "app.example.com",
			IP:          "192.0.2.10",
			Chain:       "Proxy",
			Chains:      []string{"NodeA", "Proxy"},
			Rule:        "DOMAIN-SUFFIX",
			RulePayload: "example.com",
			SourceIP:    "192.168.1.10",
			Upload:      stepUp,
			Download:    stepDown,
			Connections: writer.Int64Ptr(1),
			TimestampMS: now.Add(time.Duration(i) * time.Second).UnixMilli(),
		}
		buf.AddWithHook(env.instID, upd, func(u writer.TrafficUpdate) uint64 {
			return rtStore.RecordTraffic(env.instID, realtime.TrafficMeta{
				Domain: u.Domain, IP: u.IP, SourceIP: u.SourceIP,
				Chains: u.Chains, Rule: u.Rule, RulePayload: u.RulePayload,
				Upload: u.Upload, Download: u.Download,
			}, 1, u.TimestampMS)
		})
		out := buf.FlushWithHooks(ctx, env.trafficSvc.Writer(), env.instID, buffer.FlushHooks{
			CommitLock: func() func() { return env.trafficSvc.BeginInstanceCommit(env.instID) },
			OnTrafficCommitted: func(remaining []buffer.TrackedTraffic) []uint64 {
				if len(remaining) == 0 {
					rtStore.ClearTraffic(env.instID)
					return nil
				}
				deltas := make([]realtime.TrafficDelta, len(remaining))
				for idx, item := range remaining {
					u := item.Update
					deltas[idx] = realtime.TrafficDelta{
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
				return rtStore.ReplaceTraffic(env.instID, deltas, time.Time{})
			},
		})
		if !out.TrafficOK {
			close(stopReaders)
			readerWG.Wait()
			t.Fatalf("round %d flush failed: %v", i, out.TrafficErr)
		}
	}

	close(stopReaders)
	readerWG.Wait()
	select {
	case err := <-errCh:
		t.Fatal(err)
	default:
	}

	finalSum, err := env.trafficSvc.GetSummary(ctx, instDTO, query.TimeRange{})
	if err != nil {
		t.Fatalf("final GetSummary: %v", err)
	}
	if finalSum.TotalUpload != maxExpectedUp || finalSum.TotalDownload != maxExpectedDown || finalSum.TotalConnections != rounds {
		t.Fatalf("final totals mismatch: up=%d down=%d conns=%d (want %d/%d/%d)",
			finalSum.TotalUpload, finalSum.TotalDownload, finalSum.TotalConnections, maxExpectedUp, maxExpectedDown, rounds)
	}
}

// TestQueryRespectsTimeout 验证统一查询超时生效，慢查询或等待提交边界不会无限期挂起。
func TestQueryRespectsTimeout(t *testing.T) {
	now := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)
	svc, err := traffic.NewService(traffic.ServiceConfig{
		DBPath:       ":memory:",
		UserLookup:   func(string) (string, bool, error) { return "", true, nil },
		Clock:        func() time.Time { return now },
		QueryTimeout: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Stop()

	// 1. 调用方已取消的 ctx 立即返回 context.Canceled。
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = svc.GetProxyStats(ctx, "inst-a", query.TimeRange{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// 2. 不带 deadline 的 ctx 在提交边界持续超出 QueryTimeout 时，必须在超时时间附近返回 DeadlineExceeded。
	endCommit := svc.BeginInstanceCommit("inst-a")
	defer endCommit()

	start := time.Now()
	_, err = svc.GetProxyStats(context.Background(), "inst-a", query.TimeRange{})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on query timeout, got %v", err)
	}
	if elapsed < 80*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("unexpected query timeout elapsed duration: %v", elapsed)
	}
}

// TestInboundPendingBufferCapEvictsOldestMinuteOnRepeatedFailures 验证入站失败重试缓冲达到硬上限时，
// 优先淘汰最老分钟桶、记录丢弃计数，且不丢失最新分钟的数据。
func TestInboundPendingBufferCapEvictsOldestMinuteOnRepeatedFailures(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)
	ctx := context.Background()

	env.trafficSvc.SetInboundMaxPendingEntries(2)
	routeSrc := &stubInboundRouteSource{}
	env.trafficSvc.SetInboundSources(routeSrc, nil)

	env.trafficSvc.Writer().SetBeforeCommitHookForTest(func(_ *sql.Tx) error {
		return errors.New("simulated persistent write failure")
	})

	// 连续 3 个不同分钟各注入 1 条不同路由（上限为 2，第 3 分钟应淘汰第 1 分钟）。
	for i := 0; i < 3; i++ {
		env.setNow(now.Add(time.Duration(i) * time.Minute))
		routeSrc.deltas = []writer.InboundRouteDelta{
			{
				RouteID:      fmt.Sprintf("rt-min-%d", i),
				ExposureID:   fmt.Sprintf("exp-min-%d", i),
				ListenerType: "direct",
				Requests:     int64(i + 1),
				BytesIn:      100 * int64(i+1),
				BytesOut:     200 * int64(i+1),
			},
		}
		if err := env.trafficSvc.FlushInboundNow(ctx); err == nil {
			t.Fatalf("minute %d expected flush error", i)
		}
	}

	if dropped := env.trafficSvc.InboundPendingDropped(); dropped != 1 {
		t.Fatalf("expected 1 dropped oldest-minute entry, got %d", dropped)
	}

	// 恢复写入后，应只落盘较新的 2 个分钟（rt-min-1 和 rt-min-2），总请求 = 2 + 3 = 5。
	env.trafficSvc.Writer().SetBeforeCommitHookForTest(nil)
	if err := env.trafficSvc.FlushInboundNow(ctx); err != nil {
		t.Fatalf("recovery FlushInboundNow failed: %v", err)
	}
	routesResp, err := env.trafficSvc.GetInboundRoutes(
		ctx, "", "", "",
		now.Add(-10*time.Minute).Format(time.RFC3339),
		now.Add(10*time.Minute).Format(time.RFC3339),
		"", "minute", true, 50,
	)
	if err != nil {
		t.Fatalf("GetInboundRoutes: %v", err)
	}
	if len(routesResp.Items) != 2 {
		t.Fatalf("expected 2 surviving routes after oldest-minute eviction, got %d (%+v)", len(routesResp.Items), routesResp.Items)
	}
	seen := map[string]bool{}
	for _, it := range routesResp.Items {
		seen[it.RouteID] = true
	}
	if seen["rt-min-0"] || !seen["rt-min-1"] || !seen["rt-min-2"] {
		t.Fatalf("expected oldest minute rt-min-0 evicted and newer minutes kept, got %+v", seen)
	}
}
