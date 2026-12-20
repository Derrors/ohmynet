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
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
)

// TestDiscoveryRateLimitMasterSwitchFaultIsolationAndLogPrivacy 覆盖：
//  1. 总开关默认关闭，关闭时不发送任何报文；
//  2. 设置 active_interval_sec < 60s 被拒绝（主动查询间隔硬下限）；
//  3. 可注入时钟下，主动查询（mDNS+SSDP）每分钟最多 1 次；
//  4. 单个来源报错不阻断其余来源；
//  5. 每轮 debug 汇总日志绝不含任何 MAC 或 IP 明细。
func TestDiscoveryRateLimitMasterSwitchFaultIsolationAndLogPrivacy(t *testing.T) {
	t.Parallel()
	app := pbtest.NewApp(t)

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
		t.Fatalf("discovery master switch must default to false")
	}
	if _, err := svc.RunDiscoveryTick(ctx, true); !errors.Is(err, device.ErrDiscoveryDisabled) {
		t.Fatalf("expected ErrDiscoveryDisabled when disabled, got %v", err)
	}
	if neighborCalls.Load() != 0 || mdnsCalls.Load() != 0 || ssdpCalls.Load() != 0 {
		t.Fatalf("expected 0 packets/calls when master switch is off")
	}

	// 2. 主动查询间隔硬下限：active_interval_sec < 60 被拒绝
	badSt := st
	badSt.Enabled = true
	badSt.ActiveIntervalSec = 30
	if _, err := svc.UpdateDiscoverySettings(ctx, "admin1", "192.0.2.1", badSt); !errors.Is(err, device.ErrInvalidInput) {
		t.Fatalf("expected error for active_interval_sec=30, got %v", err)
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

	// 4. 30 秒后再次手动触发：频率保护拦截主动查询（mDNS/SSDP 计数仍为 1），neighbor 仍正常运行
	advance(30 * time.Second)
	sum2, err := svc.RunDiscoveryTick(ctx, true)
	if err != nil {
		t.Fatalf("RunDiscoveryTick 2: %v", err)
	}
	if sum2.ActiveQueried || !sum2.ActiveRateLimited {
		t.Fatalf("expected second run within 60s to rate-limit active queries, got %+v", sum2)
	}
	if mdnsCalls.Load() != 1 || ssdpCalls.Load() != 1 || neighborCalls.Load() != 2 {
		t.Fatalf("active calls must stay 1, neighbor=2, got mdns=%d ssdp=%d neigh=%d",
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

	// 6. 验证每轮汇总 debug 日志不含任何 MAC 或 IP 明细
	logs := logBuf.String()
	if strings.Contains(logs, sentinelMAC) || strings.Contains(logs, sentinelIP) {
		t.Fatalf("discovery summary debug log leaked MAC or IP:\n%s", logs)
	}
}

func TestDiscoverySettingsHTTPRBAC(t *testing.T) {
	t.Parallel()
	env := setupDeviceTestEnv(t)

	// viewer 不可读写发现设置、状态（含网卡名与错误明细）或触发发现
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
		t.Fatalf("viewer GET discovery status expected 403, got %d %s", r.Code, r.Body.String())
	}

	// admin 可读写设置与状态
	if r := env.doReq(http.MethodGet, "/api/devices/discovery/settings", env.adminToken, ""); r.Code != http.StatusOK {
		t.Fatalf("admin GET discovery settings expected 200, got %d", r.Code)
	}
	if r := env.doReq(http.MethodGet, "/api/devices/discovery/status", env.adminToken, ""); r.Code != http.StatusOK {
		t.Fatalf("admin GET discovery status expected 200, got %d", r.Code)
	}
}

// TestSubnetScanOrderCooldownAndLocalHostDiscovery 验证：
//  1. 子网主动探测默认关闭，subnet_scan_interval_sec < 600 被拒绝；
//  2. 开启后同轮内严格先执行 SubnetScan 再执行 Neighbors，使刚触发 ARP 解析的设备在同轮收敛；
//  3. 手动触发强制 5 分钟冷却、后台轮询按配置间隔限流；
//  4. 本机物理网卡自发现（LocalHost）自动推断为 KindHost（服务器/NAS）。
func TestSubnetScanOrderCooldownAndLocalHostDiscovery(t *testing.T) {
	t.Parallel()
	app := pbtest.NewApp(t)

	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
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
		orderMu    sync.Mutex
		callOrder  []string
		scanCalls  atomic.Int32
		scannedNow atomic.Bool
	)

	svc, err := device.NewService(device.ServiceConfig{
		App:   app,
		Clock: nowFn,
		DiscoveryDeps: device.DiscoveryRunnerDeps{
			SubnetScan: func(_ context.Context, _ string, _ time.Time) (device.SourceRunStats, error) {
				scanCalls.Add(1)
				scannedNow.Store(true)
				orderMu.Lock()
				callOrder = append(callOrder, "subnet_scan")
				orderMu.Unlock()
				return device.SourceRunStats{TotalRows: 253, QueriesSent: 253}, nil
			},
			Neighbors: func(_ context.Context, _ string, ts time.Time) ([]device.ObservationInput, device.SourceRunStats, error) {
				orderMu.Lock()
				callOrder = append(callOrder, "neighbors")
				orderMu.Unlock()
				if scannedNow.Load() {
					return []device.ObservationInput{
						{MAC: "00:00:5e:00:53:20", IP: "192.168.1.20", Source: device.ObsSourceNeighbor, ObservedAt: ts},
					}, device.SourceRunStats{TotalRows: 1, AcceptedRows: 1}, nil
				}
				return nil, device.SourceRunStats{}, nil
			},
			LocalHost: func(_ context.Context, _ string, ts time.Time) ([]device.ObservationInput, error) {
				return []device.ObservationInput{
					{
						MAC:        "00:00:5e:00:53:01",
						IP:         "192.168.1.100",
						Source:     device.ObsSourceNeighbor,
						Hostname:   "lab-box",
						Detail:     map[string]any{"local_host": true},
						ObservedAt: ts,
					},
				}, nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	st := svc.GetDiscoverySettings()
	if st.SubnetScanEnabled {
		t.Fatalf("subnet_scan_enabled must default to false")
	}

	// 周期小于 600 秒必须被拒绝
	badSt := st
	badSt.Enabled = true
	badSt.SubnetScanEnabled = true
	badSt.SubnetScanIntervalSec = 300
	if _, err := svc.UpdateDiscoverySettings(ctx, "admin1", "192.0.2.1", badSt); !errors.Is(err, device.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for subnet_scan_interval_sec=300, got %v", err)
	}

	goodSt := st
	goodSt.Enabled = true
	goodSt.SubnetScanEnabled = true
	goodSt.SubnetScanIntervalSec = 1800
	if _, err := svc.UpdateDiscoverySettings(ctx, "admin1", "192.0.2.1", goodSt); err != nil {
		t.Fatalf("enable subnet scan: %v", err)
	}

	// 第 1 轮手动触发：SubnetScan 必须早于 Neighbors，且同轮创建出静默设备 + 本机 NAS（kind=host）。
	sum1, err := svc.RunDiscoveryTick(ctx, true)
	if err != nil {
		t.Fatalf("RunDiscoveryTick 1: %v", err)
	}
	if !sum1.SubnetScanned || sum1.SubnetScanRateLimited || sum1.SubnetScanStats.QueriesSent != 253 {
		t.Fatalf("unexpected first subnet scan summary: %+v", sum1)
	}
	if len(callOrder) < 2 || callOrder[0] != "subnet_scan" || callOrder[1] != "neighbors" {
		t.Fatalf("expected subnet_scan before neighbors, got order %v", callOrder)
	}
	devs, err := svc.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var foundSilent, foundLocalHost bool
	for _, d := range devs {
		if d.MAC == "00:00:5e:00:53:20" {
			foundSilent = true
		}
		if d.MAC == "00:00:5e:00:53:01" && d.Kind == device.KindHost {
			foundLocalHost = true
		}
	}
	if !foundSilent || !foundLocalHost {
		t.Fatalf("expected both silent neighbor and local host (kind=host), got %+v", devs)
	}

	// 2 分钟后再次手动触发：应受 5 分钟冷却限流。
	advance(2 * time.Minute)
	sum2, err := svc.RunDiscoveryTick(ctx, true)
	if err != nil {
		t.Fatalf("RunDiscoveryTick 2: %v", err)
	}
	if sum2.SubnetScanned || !sum2.SubnetScanRateLimited || scanCalls.Load() != 1 {
		t.Fatalf("expected manual subnet scan rate-limited at 2m, sum=%+v calls=%d", sum2, scanCalls.Load())
	}

	// 再过 4 分钟（累计 6 分钟）：手动触发放行；但后台轮询（1800s）尚未到期不会重复扫。
	advance(4 * time.Minute)
	sum3, err := svc.RunDiscoveryTick(ctx, true)
	if err != nil {
		t.Fatalf("RunDiscoveryTick 3: %v", err)
	}
	if !sum3.SubnetScanned || scanCalls.Load() != 2 {
		t.Fatalf("expected manual subnet scan allowed at 6m, sum=%+v calls=%d", sum3, scanCalls.Load())
	}

	advance(10 * time.Minute)
	sum4, err := svc.RunDiscoveryTick(ctx, false)
	if err != nil {
		t.Fatalf("RunDiscoveryTick 4 (bg): %v", err)
	}
	if sum4.SubnetScanned || scanCalls.Load() != 2 {
		t.Fatalf("expected bg subnet scan skipped before 30m interval, sum=%+v calls=%d", sum4, scanCalls.Load())
	}
}
