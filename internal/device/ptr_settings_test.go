package device_test

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd/igdmock"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestPTRDiscoveryToggleAndCandidateExclusion(t *testing.T) {
	ctx := context.Background()
	app := pbtest.NewApp(t)
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	// 1. 缺省设置与缺字段旧 JSON 反序列化后 PTREnabled 均为 false。
	def := device.DefaultDiscoverySettings()
	if def.PTREnabled {
		t.Fatal("expected DefaultDiscoverySettings().PTREnabled == false")
	}
	if err := settings.Set(app, device.DiscoverySettingsKey, map[string]any{
		"enabled":               true,
		"neighbor_enabled":      true,
		"mdns_enabled":          true,
		"ssdp_enabled":          true,
		"traffic_enabled":       false,
		"neighbor_interval_sec": 60,
		"active_interval_sec":   60,
		"ipv4_ttl_hours":        24,
		"ipv6_ttl_hours":        2,
	}); err != nil {
		t.Fatal(err)
	}

	var ptrCalls atomic.Int32
	var lastQueriedIPs []string
	var neighborRows []device.ObservationInput
	svc, err := device.NewService(device.ServiceConfig{
		App:   app,
		Clock: func() time.Time { return now },
		DiscoveryDeps: device.DiscoveryRunnerDeps{
			Neighbors: func(_ context.Context, _ string, ts time.Time) ([]device.ObservationInput, device.SourceRunStats, error) {
				if len(neighborRows) > 0 {
					rows := make([]device.ObservationInput, len(neighborRows))
					for i, r := range neighborRows {
						r.ObservedAt = ts
						rows[i] = r
					}
					return rows, device.SourceRunStats{TotalRows: len(rows), AcceptedRows: len(rows)}, nil
				}
				return []device.ObservationInput{
					{MAC: "00:00:5e:00:53:01", IP: "192.168.1.101", Source: device.ObsSourceNeighbor, ObservedAt: ts},
					{MAC: "00:00:5e:00:53:02", IP: "192.168.1.102", Source: device.ObsSourceNeighbor, ObservedAt: ts},
					{MAC: "00:00:5e:00:53:03", IP: "192.168.1.103", Source: device.ObsSourceNeighbor, ObservedAt: ts},
					{MAC: "00:00:5e:00:53:04", IP: "192.168.1.104", Source: device.ObsSourceNeighbor, ObservedAt: ts},
					{MAC: "00:00:5e:00:53:05", IP: "192.168.1.105", Source: device.ObsSourceNeighbor, ObservedAt: ts},
				}, device.SourceRunStats{TotalRows: 5, AcceptedRows: 5}, nil
			},
			MDNS: func(_ context.Context, _ string, ts time.Time) ([]device.ObservationInput, device.SourceRunStats, error) {
				return []device.ObservationInput{
					{MAC: "00:00:5e:00:53:01", IP: "192.168.1.101", Source: device.ObsSourceMDNS, Hostname: "live-mdns", ObservedAt: ts},
				}, device.SourceRunStats{TotalRows: 1, AcceptedRows: 1}, nil
			},
			PTR: func(_ context.Context, _ string, ips []string, _ time.Time) ([]device.ObservationInput, device.SourceRunStats, error) {
				ptrCalls.Add(1)
				lastQueriedIPs = append([]string(nil), ips...)
				return nil, device.SourceRunStats{QueriesSent: len(ips)}, nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if got := svc.GetDiscoverySettings(); got.PTREnabled {
		t.Fatal("legacy JSON without ptr_enabled must default to false")
	}

	// 2. PTREnabled=false（即使 mDNS 与 SSDP 都开启）：一次 PTR 查询都不得发出。
	if _, err := svc.RunDiscoveryTick(ctx, true); err != nil {
		t.Fatalf("RunDiscoveryTick with ptr disabled: %v", err)
	}
	if got := ptrCalls.Load(); got != 0 {
		t.Fatalf("expected 0 PTR calls when ptr_enabled=false, got %d", got)
	}

	// 3. 在数据库预置 3 类已有设备：
	//    - 192.168.1.102：未确认但数据库已有 mdns 主机名 -> 必须排除
	//    - 192.168.1.103：未确认但数据库已有 ssdp 主机名 -> 必须排除
	//    - 192.168.1.104：用户已命名（name_source=manual）-> 必须排除
	//    - 192.168.1.105：未确认、无 mDNS/SSDP 主机名、自动占位名 -> 应保留为 PTR 候选！
	devCol, err := app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		t.Fatal(err)
	}
	setDevice := func(mac, hostname, hostnameSrc, name, nameSrc string, confirmed bool) {
		var rec *core.Record
		if found, fErr := app.FindFirstRecordByData(collections.CollectionDevices, "mac", mac); fErr == nil && found != nil {
			rec = found
		} else {
			rec = core.NewRecord(devCol)
			rec.Set("mac", mac)
			rec.Set("kind", device.KindClient)
			rec.Set("source", device.SourceDiscovered)
		}
		rec.Set("name", name)
		rec.Set("name_source", nameSrc)
		rec.Set("hostname", hostname)
		rec.Set("hostname_source", hostnameSrc)
		rec.Set("confirmed", confirmed)
		if err := app.Save(rec); err != nil {
			t.Fatal(err)
		}
	}
	setDevice("00:00:5e:00:53:02", "db-mdns-box", device.HostnameSourceMDNS, "db-mdns-box", device.NameSourceAuto, false)
	setDevice("00:00:5e:00:53:03", "db-ssdp-tv", device.HostnameSourceSSDP, "db-ssdp-tv", device.NameSourceAuto, false)
	setDevice("00:00:5e:00:53:04", "", "", "Living Room Speaker", device.NameSourceManual, false)
	setDevice("00:00:5e:00:53:05", "", "", "Device-005305", device.NameSourceAuto, false)

	// 4. 开启 PTREnabled=true，同时关闭 mDNS 与 SSDP：验证 PTR 独立生效且仅查未被排除的候选。
	st := svc.GetDiscoverySettings()
	st.MDNSEnabled = false
	st.SSDPEnabled = false
	st.PTREnabled = true
	if _, err := svc.UpdateDiscoverySettings(ctx, "admin", "127.0.0.1", st); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := svc.RunDiscoveryTick(ctx, true); err != nil {
		t.Fatalf("RunDiscoveryTick with ptr enabled: %v", err)
	}
	if got := ptrCalls.Load(); got != 1 {
		t.Fatalf("expected 1 PTR call when ptr_enabled=true (even with mdns/ssdp off), got %d", got)
	}
	// 192.168.1.101 在第 1 轮已从 mDNS 落库 hostname_source=mdns，也被排除；仅剩 192.168.1.105！
	wantIPs := []string{"192.168.1.105"}
	if !slices.Equal(lastQueriedIPs, wantIPs) {
		t.Fatalf("PTR candidates = %v, want %v", lastQueriedIPs, wantIPs)
	}

	// 5. 已排除设备（已有 mDNS/SSDP 主机名或手动命名）经 DHCP 换到全新 IP 后，按 MAC 仍必须被排除在 PTR 候选之外。
	neighborRows = []device.ObservationInput{
		{MAC: "00:00:5e:00:53:01", IP: "192.168.1.201", Source: device.ObsSourceNeighbor},
		{MAC: "00:00:5e:00:53:02", IP: "192.168.1.202", Source: device.ObsSourceNeighbor},
		{MAC: "00:00:5e:00:53:03", IP: "192.168.1.203", Source: device.ObsSourceNeighbor},
		{MAC: "00:00:5e:00:53:04", IP: "192.168.1.204", Source: device.ObsSourceNeighbor},
		{MAC: "00:00:5e:00:53:05", IP: "192.168.1.205", Source: device.ObsSourceNeighbor},
	}
	now = now.Add(2 * time.Minute)
	if _, err := svc.RunDiscoveryTick(ctx, true); err != nil {
		t.Fatalf("RunDiscoveryTick after IP change: %v", err)
	}
	if got := ptrCalls.Load(); got != 2 {
		t.Fatalf("expected 2 PTR calls after IP change tick, got %d", got)
	}
	wantNewIPs := []string{"192.168.1.205"}
	if !slices.Equal(lastQueriedIPs, wantNewIPs) {
		t.Fatalf("PTR candidates after excluded devices changed IP = %v, want %v", lastQueriedIPs, wantNewIPs)
	}
}

func TestOrphanScanEmitsCountOnlyInfoSummaryAndNoPerSOAPInfoLogs(t *testing.T) {
	ctx := context.Background()
	app := pbtest.NewApp(t)
	mock := igdmock.New(igdmock.Config{WANIPv4: "198.51.100.44"})
	t.Cleanup(mock.Close)
	mock.SeedMapping(adapter.PortMappingEntry{
		ExternalPort:   18443,
		Protocol:       "TCP",
		InternalClient: "192.168.1.50",
		InternalPort:   8443,
		Enabled:        true,
		Description:    "ohmynet:exposure:orphan1",
		LeaseDuration:  3600,
	})

	var infoBuf bytes.Buffer
	infoLogger := slog.New(slog.NewTextHandler(&infoBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	netMgr := netx.NewManager(netx.Config{})

	pmClient := upnpigd.NewClient(upnpigd.ClientConfig{
		NetMgr:             netMgr,
		Locator:            mock.Locator("127.0.0.1", "192.168.1.1"),
		EnabledCheck:       func() bool { return true },
		MinRequestInterval: -1,
		Logger:             infoLogger,
	})

	svc, err := device.NewService(device.ServiceConfig{
		App:        app,
		NetMgr:     netMgr,
		PortMapper: pmClient,
		Logger:     infoLogger,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdatePortMappingSettings(ctx, "admin", "127.0.0.1", device.PortMappingSettingsUpdateInput{
		Enabled: ptrBool(true),
		Confirm: true,
	}); err != nil {
		t.Fatal(err)
	}
	infoBuf.Reset()

	res, err := svc.ScanOrphanPortMappings(ctx, "admin", "127.0.0.1", true)
	if err != nil {
		t.Fatalf("ScanOrphanPortMappings: %v", err)
	}
	if res.ScannedCount != 1 || len(res.Orphans) != 1 {
		t.Fatalf("unexpected scan result: %+v", res)
	}

	out := infoBuf.String()
	if strings.Contains(out, "upnp port mapping soap call") {
		t.Fatalf("per-SOAP call must be logged at Debug, not Info: %s", out)
	}
	if !strings.Contains(out, "upnp port mapping orphan scan completed") ||
		!strings.Contains(out, "scanned_count=1") ||
		!strings.Contains(out, "orphan_count=1") {
		t.Fatalf("expected single count-only Info summary for orphan scan, got: %s", out)
	}
	for _, addr := range []string{"192.168.1.1", "192.168.1.50", "198.51.100.44"} {
		if strings.Contains(out, addr) {
			t.Fatalf("orphan scan Info summary must not leak address %q: %s", addr, out)
		}
	}
}
