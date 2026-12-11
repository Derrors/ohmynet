package device_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/device"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

// TestDiscoveryRateLimitMasterSwitchFaultIsolationAndLogPrivacy 覆盖 M5 §7 #5 / C3 / §3.2：
//  1. 总开关默认关闭，关闭时不发送任何报文；
//  2. 设置 active_interval_sec < 60s 被拒绝（D5 硬下限）；
//  3. 可注入时钟下，主动查询（mDNS+SSDP）每分钟最多 1 次；
//  4. 单个来源报错不阻断其余来源；
//  5. 每轮 debug 汇总日志绝不含任何 MAC 或 IP 明细。
func TestDiscoveryRateLimitMasterSwitchFaultIsolationAndLogPrivacy(t *testing.T) {
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC)
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var (
		logBuf        bytes.Buffer
		neighborCalls atomic.Int32
		mdnsCalls     atomic.Int32
		ssdpCalls     atomic.Int32
	)
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	const (
		sentinelMAC = "00:00:5e:00:53:fe"
		sentinelIP  = "192.168.1.244"
	)

	svc, err := device.NewService(device.ServiceConfig{
		App:    app,
		Logger: logger,
		Clock:  nowFn,
		DiscoveryDeps: device.DiscoveryRunnerDeps{
			Neighbors: func(_ context.Context, _ string, ts time.Time) ([]device.ObservationInput, device.SourceRunStats, error) {
				neighborCalls.Add(1)
				return []device.ObservationInput{
					{MAC: sentinelMAC, IP: sentinelIP, Source: device.ObsSourceNeighbor, ObservedAt: ts},
				}, device.SourceRunStats{TotalRows: 1, AcceptedRows: 1}, nil
			},
			MDNS: func(_ context.Context, _ string, _ time.Time) ([]device.ObservationInput, device.SourceRunStats, error) {
				mdnsCalls.Add(1)
				// 模拟 mDNS 报错，验证不会影响 neighbor 与 SSDP
				return nil, device.SourceRunStats{}, errors.New("simulated mdns failure")
			},
			SSDP: func(_ context.Context, _ string, ts time.Time) ([]device.ObservationInput, device.SourceRunStats, error) {
				ssdpCalls.Add(1)
				return []device.ObservationInput{
					{IP: sentinelIP, Source: device.ObsSourceSSDP, Hostname: "MediaBox", ObservedAt: ts},
				}, device.SourceRunStats{AcceptedRows: 1, RejectedLocations: 1}, nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// 1. 默认总开关为关闭
	st := svc.GetDiscoverySettings()
	if st.Enabled {
		t.Fatalf("C3 violation: discovery master switch must default to false")
	}
	if _, err := svc.RunDiscoveryTick(ctx, true); !errors.Is(err, device.ErrDiscoveryDisabled) {
		t.Fatalf("expected ErrDiscoveryDisabled when disabled, got %v", err)
	}
	if neighborCalls.Load() != 0 || mdnsCalls.Load() != 0 || ssdpCalls.Load() != 0 {
		t.Fatalf("expected 0 packets/calls when master switch is off")
	}

	// 2. D5 硬下限：active_interval_sec < 60 被拒绝
	badSt := st
	badSt.Enabled = true
	badSt.ActiveIntervalSec = 30
	if _, err := svc.UpdateDiscoverySettings(ctx, "admin1", "192.0.2.1", badSt); !errors.Is(err, device.ErrInvalidInput) {
		t.Fatalf("D5 violation: expected error for active_interval_sec=30, got %v", err)
	}

	// 开启发现（active_interval_sec=300）
	goodSt := st
	goodSt.Enabled = true
	if _, err := svc.UpdateDiscoverySettings(ctx, "admin1", "192.0.2.1", goodSt); err != nil {
		t.Fatalf("enable discovery: %v", err)
	}

	// 3. 第 1 次运行：neighbor + mDNS(失败但隔离) + SSDP 均执行，主动查询计数 = 1
	sum1, err := svc.RunDiscoveryTick(ctx, true)
	if err != nil {
		t.Fatalf("RunDiscoveryTick 1: %v", err)
	}
	if !sum1.ActiveQueried || sum1.ActiveRateLimited {
		t.Fatalf("expected first run active_queried=true, got %+v", sum1)
	}
	if sum1.CreatedDevices != 1 || len(sum1.SourceErrors) != 1 {
		t.Fatalf("expected 1 device created despite mdns error, got %+v", sum1)
	}
	if mdnsCalls.Load() != 1 || ssdpCalls.Load() != 1 {
		t.Fatalf("expected mdns=1 ssdp=1, got %d/%d", mdnsCalls.Load(), ssdpCalls.Load())
	}

	// 4. 30 秒后再次手动触发：D5 拦截主动查询（mDNS/SSDP 计数仍为 1），neighbor 仍正常运行
	advance(30 * time.Second)
	sum2, err := svc.RunDiscoveryTick(ctx, true)
	if err != nil {
		t.Fatalf("RunDiscoveryTick 2: %v", err)
	}
	if sum2.ActiveQueried || !sum2.ActiveRateLimited {
		t.Fatalf("D5: expected second run within 60s to rate-limit active queries, got %+v", sum2)
	}
	if mdnsCalls.Load() != 1 || ssdpCalls.Load() != 1 || neighborCalls.Load() != 2 {
		t.Fatalf("D5: active calls must stay 1, neighbor=2, got mdns=%d ssdp=%d neigh=%d",
			mdnsCalls.Load(), ssdpCalls.Load(), neighborCalls.Load())
	}

	// 5. 再推进 35 秒（距第 1 次已过 65 秒）：允许再次主动查询
	advance(35 * time.Second)
	sum3, err := svc.RunDiscoveryTick(ctx, true)
	if err != nil {
		t.Fatalf("RunDiscoveryTick 3: %v", err)
	}
	if !sum3.ActiveQueried || mdnsCalls.Load() != 2 || ssdpCalls.Load() != 2 {
		t.Fatalf("expected active query allowed after 65s, sum=%+v mdns=%d ssdp=%d", sum3, mdnsCalls.Load(), ssdpCalls.Load())
	}

	// 6. 验证每轮汇总 debug 日志不含任何 MAC 或 IP 明细（§3.2）
	logs := logBuf.String()
	if strings.Contains(logs, sentinelMAC) || strings.Contains(logs, sentinelIP) {
		t.Fatalf("§3.2 violation: discovery summary debug log leaked MAC or IP:\n%s", logs)
	}
}

func TestDiscoverySettingsHTTPRBAC(t *testing.T) {
	env := setupDeviceTestEnv(t)

	// S4：viewer 不可读写发现设置、状态（含网卡名与错误明细）或触发发现
	if r := env.doReq(http.MethodGet, "/api/devices/discovery/settings", env.viewerTok, ""); r.Code != http.StatusForbidden {
		t.Fatalf("viewer GET discovery settings expected 403, got %d", r.Code)
	}
	if r := env.doReq(http.MethodPut, "/api/devices/discovery/settings", env.viewerTok, `{"enabled":true}`); r.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT discovery settings expected 403, got %d", r.Code)
	}
	if r := env.doReq(http.MethodPost, "/api/devices/discovery/run", env.viewerTok, ""); r.Code != http.StatusForbidden {
		t.Fatalf("viewer POST discovery run expected 403, got %d", r.Code)
	}
	if r := env.doReq(http.MethodGet, "/api/devices/discovery/status", env.viewerTok, ""); r.Code != http.StatusForbidden {
		t.Fatalf("viewer GET discovery status expected 403 (S4), got %d %s", r.Code, r.Body.String())
	}

	// admin 可读写设置与状态
	if r := env.doReq(http.MethodGet, "/api/devices/discovery/settings", env.adminToken, ""); r.Code != http.StatusOK {
		t.Fatalf("admin GET discovery settings expected 200, got %d", r.Code)
	}
	if r := env.doReq(http.MethodGet, "/api/devices/discovery/status", env.adminToken, ""); r.Code != http.StatusOK {
		t.Fatalf("admin GET discovery status expected 200, got %d", r.Code)
	}
}
