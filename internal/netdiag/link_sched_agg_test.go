package netdiag

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/netdiag/linkprobe"
	"github.com/Derrors/ohmynet/internal/netx"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type countingLinkProber struct {
	calls atomic.Int32
}

func (p *countingLinkProber) ICMPCapability() netx.ICMPCapability {
	return netx.ICMPCapability{Available: false, Reason: "disabled in test"}
}

func (p *countingLinkProber) Probe(_ context.Context, req linkprobe.ProbeRequest) linkprobe.ProbeResult {
	p.calls.Add(1)
	return linkprobe.ProbeResult{
		TargetID: req.Target.ID,
		Path:     req.Path,
		OK:       true,
		TotalMs:  15,
	}
}

func newInternalNetdiagTestService(t *testing.T, prober linkprobe.Prober, clock func() time.Time) (*Service, core.App) {
	t.Helper()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap app: %v", err)
	}
	t.Cleanup(func() { _ = app.ResetBootstrapState() })
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	svc := NewService(ServiceConfig{
		App:        app,
		LinkProber: prober,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:        clock,
		LinkJitterFn: func() float64 {
			return 0
		},
	})
	return svc, app
}

func TestLinkSchedulerDynamicNextDueWakeDelay(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	clock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	prober := &countingLinkProber{}
	svc, _ := newInternalNetdiagTestService(t, prober, clock)
	ctx := context.Background()

	// 初始维护尚未执行，应立即唤醒（钳位到 minLinkWakeDelay）。
	if got := svc.nextLinkWakeDelay(ctx); got != minLinkWakeDelay {
		t.Fatalf("cold start expected minLinkWakeDelay=%v, got %v", minLinkWakeDelay, got)
	}

	// 执行一轮空维护且链路开关关闭时，应休眠到 maxLinkIdleWake（60s），避免 1s 空轮询。
	svc.RunLinkSchedulerTick(ctx)
	if got := svc.nextLinkWakeDelay(ctx); got != maxLinkIdleWake {
		t.Fatalf("idle disabled expected maxLinkIdleWake=%v, got %v", maxLinkIdleWake, got)
	}

	// 启用链路探测并创建一个目标（interval=60s）：未探测过应立即可执行。
	cfg := DefaultSettings()
	cfg.Link = &LinkSettings{Enabled: true, WindowRounds: DefaultLinkWindowRounds}
	if _, _, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", cfg); err != nil {
		t.Fatal(err)
	}
	target, err := svc.CreateLinkTarget(ctx, "admin", "127.0.0.1", linkprobe.TargetSpec{
		Name:        "example-https",
		Kind:        linkprobe.KindHTTPS,
		Address:     "https://example.com/",
		Paths:       []string{linkprobe.PathDirect},
		Region:      linkprobe.RegionCN,
		Enabled:     true,
		IntervalSec: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := svc.nextLinkWakeDelay(ctx); got != minLinkWakeDelay {
		t.Fatalf("new enabled target expected immediate wake (%v), got %v", minLinkWakeDelay, got)
	}

	// 跑完首轮后，下一次到期在 60s 后；时钟前进 45s 后，应精确返回 15s。
	if ran := svc.RunLinkSchedulerTick(ctx); ran != 1 {
		t.Fatalf("expected 1 target probed, got %d", ran)
	}
	clkMu.Lock()
	now = now.Add(45 * time.Second)
	clkMu.Unlock()
	if got := svc.nextLinkWakeDelay(ctx); got != 15*time.Second {
		t.Fatalf("expected exact 15s remaining wake delay for target %s, got %v", target.ID, got)
	}

	// 启动后台协程并通过创建新目标触发 linkWake，验证无需等待 60s 定时器即可即时执行。
	runCtx, cancel := context.WithCancel(ctx)
	svc.Start(runCtx)
	defer func() {
		cancel()
		svc.Stop()
	}()

	beforeCalls := prober.calls.Load()
	if _, err := svc.CreateLinkTarget(ctx, "admin", "127.0.0.1", linkprobe.TargetSpec{
		Name:        "example-wake",
		Kind:        linkprobe.KindHTTPS,
		Address:     "https://wake.example.com/",
		Paths:       []string{linkprobe.PathDirect},
		Region:      linkprobe.RegionCN,
		Enabled:     true,
		IntervalSec: 60,
	}); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if prober.calls.Load() > beforeCalls {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected linkWake to trigger new target probe immediately, calls remained %d", prober.calls.Load())
}

func TestLinkAggregationIncrementalAndBatched(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 30, 0, 0, time.UTC)
	var clkMu sync.Mutex
	clock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	svc, _ := newInternalNetdiagTestService(t, &countingLinkProber{}, clock)
	ctx := context.Background()

	target, err := svc.CreateLinkTarget(ctx, "admin", "127.0.0.1", linkprobe.TargetSpec{
		Name:        "agg-target",
		Kind:        linkprobe.KindHTTPS,
		Address:     "https://example.com/",
		Paths:       []string{linkprobe.PathDirect},
		Region:      linkprobe.RegionCN,
		Enabled:     true,
		IntervalSec: 60,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 冷启动回填：跨 3 个历史小时写入样本，验证首轮批量聚合并推进水位。
	hMinus4 := now.Truncate(time.Hour).Add(-4 * time.Hour)
	hMinus2 := now.Truncate(time.Hour).Add(-2 * time.Hour)
	h0 := now.Truncate(time.Hour)
	for _, ts := range []time.Time{hMinus4.Add(5 * time.Minute), hMinus2.Add(10 * time.Minute), h0.Add(15 * time.Minute)} {
		if err := svc.InsertLinkSample(linkprobe.ProbeResult{
			TargetID: target.ID,
			Path:     linkprobe.PathDirect,
			At:       ts,
			OK:       true,
			TotalMs:  20,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.RunLinkRetentionAndAggregation(ctx); err != nil {
		t.Fatalf("cold start aggregation: %v", err)
	}

	svc.linkMu.Lock()
	wm1 := svc.linkLastAggHour
	svc.linkMu.Unlock()
	if !wm1.Equal(h0) {
		t.Fatalf("expected aggregation watermark=%v, got %v", h0, wm1)
	}

	// 推进 3 小时并新增 H+3 样本，稳态仅增量扫描最近窗口，同时保留先前历史小时。
	clkMu.Lock()
	now = now.Add(3 * time.Hour)
	clkMu.Unlock()
	hPlus3 := now.Truncate(time.Hour)
	if err := svc.InsertLinkSample(linkprobe.ProbeResult{
		TargetID: target.ID,
		Path:     linkprobe.PathDirect,
		At:       hPlus3.Add(5 * time.Minute),
		OK:       true,
		TotalMs:  40,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.RunLinkRetentionAndAggregation(ctx); err != nil {
		t.Fatalf("steady state aggregation: %v", err)
	}

	// 乱序插入一条更早小时（hMinus2）的样本，验证 InsertLinkSample 自动回拨水位并重算该小时计数。
	if err := svc.InsertLinkSample(linkprobe.ProbeResult{
		TargetID: target.ID,
		Path:     linkprobe.PathDirect,
		At:       hMinus2.Add(20 * time.Minute),
		OK:       true,
		TotalMs:  30,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.RunLinkRetentionAndAggregation(ctx); err != nil {
		t.Fatalf("out-of-order re-aggregation: %v", err)
	}

	resp, err := svc.QueryLinkSamples(ctx, target.ID, linkprobe.PathDirect, now.Add(-72*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Resolution != "hourly" || len(resp.Hourly) != 4 {
		t.Fatalf("expected 4 hourly buckets, got res=%q len=%d", resp.Resolution, len(resp.Hourly))
	}
	byHour := make(map[string]LinkHourlyPoint, len(resp.Hourly))
	for _, pt := range resp.Hourly {
		byHour[pt.Hour] = pt
	}
	if pt := byHour[hMinus2.Format(time.RFC3339)]; pt.Count != 2 || pt.OKCount != 2 {
		t.Fatalf("expected out-of-order hour %s updated to count=2, got %+v", hMinus2.Format(time.RFC3339), pt)
	}
	if pt := byHour[hPlus3.Format(time.RFC3339)]; pt.Count != 1 || pt.P50Ms != 40 {
		t.Fatalf("expected latest hour %s count=1 p50=40, got %+v", hPlus3.Format(time.RFC3339), pt)
	}
}
