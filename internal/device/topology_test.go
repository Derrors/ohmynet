package device_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

type stubNetdiagProvider struct {
	snap *device.NetdiagTopologySnapshot
}

func (p stubNetdiagProvider) LatestTopologySnapshot(_ context.Context) (*device.NetdiagTopologySnapshot, error) {
	return p.snap, nil
}

// TestBuildTopologyMissingDataCombinations 覆盖 M5 §7 #9：
// 验证无光猫/无 UPnP/单层 NAT/双重 NAT/待确认与离线设备等各类缺失数据组合下输出合理。
func TestBuildTopologyMissingDataCombinations(t *testing.T) {
	now := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)

	newSvc := func(t *testing.T, diag *device.NetdiagTopologySnapshot) *device.Service {
		t.Helper()
		app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
		if err := app.Bootstrap(); err != nil {
			t.Fatal(err)
		}
		if err := app.RunAllMigrations(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = app.ClearBootstrap() })
		svc, err := device.NewService(device.ServiceConfig{
			App:   app,
			Clock: func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		if diag != nil {
			svc.SetNetdiagProvider(stubNetdiagProvider{snap: diag})
		}
		return svc
	}

	ctx := context.Background()

	// 场景 1：无光猫、无 UPnP、无 netdiag 画像（全缺失）-> 应出现 unknown_upstream 占位与 NAS 节点
	t.Run("all missing produces unknown_upstream placeholder", func(t *testing.T) {
		svc := newSvc(t, nil)
		topo, err := svc.BuildTopology(ctx)
		if err != nil {
			t.Fatalf("BuildTopology: %v", err)
		}
		if topo.Summary.HasONT || topo.Summary.HasRouter || topo.NATType != "unknown" {
			t.Fatalf("unexpected summary: %+v", topo.Summary)
		}
		hasUnknown := false
		hasNAS := false
		for _, n := range topo.Nodes {
			if n.Role == "unknown_upstream" {
				hasUnknown = true
			}
			if n.Role == "nas" {
				hasNAS = true
			}
		}
		if !hasUnknown || !hasNAS {
			t.Fatalf("expected unknown_upstream and nas nodes, got %+v", topo.Nodes)
		}
	})

	// 场景 2：单层 NAT（公网 IPv4），无光猫适配器、有网关但无 UPnP
	t.Run("single NAT gateway without UPnP or ONT", func(t *testing.T) {
		svc := newSvc(t, &device.NetdiagTopologySnapshot{
			Available:     true,
			Interface:     "eth0",
			NASIPv4:       "192.168.1.2",
			NASIPv4Prefix: 24,
			GatewayV4:     "192.168.1.1",
			NATType:       "public",
			HasPublicIPv4: true,
			PublicIPv4:    "198.51.100.1",
		})
		topo, err := svc.BuildTopology(ctx)
		if err != nil {
			t.Fatalf("BuildTopology: %v", err)
		}
		if topo.NATType != "public" || topo.Summary.HasONT || !topo.Summary.HasRouter {
			t.Fatalf("unexpected summary for single NAT: %+v", topo.Summary)
		}
		if len(topo.Subnets) == 0 || topo.Subnets[0].CIDR != "192.168.1.0/24" {
			t.Fatalf("expected subnet 192.168.1.0/24, got %+v", topo.Subnets)
		}
	})

	// 场景 3：完整光猫 + 双重 NAT 路由器（带 UPnP）+ 在线确认设备 + 待确认虚线设备 + 超 TTL 离线设备
	t.Run("full ONT double NAT with confirmed pending and offline devices", func(t *testing.T) {
		svc := newSvc(t, &device.NetdiagTopologySnapshot{
			Available:      true,
			Interface:      "eth0",
			NASIPv4:        "192.168.1.2",
			NASIPv4Prefix:  24,
			GatewayV4:      "192.168.1.1",
			NATType:        "double_nat",
			RouterFound:    true,
			RouterModel:    "AX5400-Pro",
			RouterFriendly: "Home Router",
			RouterWANIPv4:  "192.168.1.250",
		})

		_, err := svc.Create(ctx, "admin1", "192.0.2.1", device.CreateInput{
			Name: "ZTE ONT",
			Kind: device.KindONT,
			IPs:  []string{"192.168.1.254"},
		})
		if err != nil {
			t.Fatal(err)
		}

		// 创建一个已确认的在线设备和一个待确认的发现设备，以及一个 48 小时前的离线设备
		_, err = svc.ApplyObservations(ctx, []device.ObservationInput{
			{MAC: "00:00:5e:00:53:01", IP: "192.168.1.10", Source: device.ObsSourceNeighbor, ObservedAt: now.Add(-5 * time.Minute)},
			{MAC: "02:00:00:00:00:02", IP: "192.168.1.20", Source: device.ObsSourceNeighbor, ObservedAt: now.Add(-5 * time.Minute)},
			{MAC: "00:00:5e:00:53:03", IP: "192.168.1.30", Source: device.ObsSourceNeighbor, ObservedAt: now.Add(-48 * time.Hour)},
		}, device.MergeOptions{Now: now.Add(-48 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		// 仅刷新前两台的近期观测
		_, _ = svc.ApplyObservations(ctx, []device.ObservationInput{
			{MAC: "00:00:5e:00:53:01", IP: "192.168.1.10", Source: device.ObsSourceNeighbor, ObservedAt: now.Add(-2 * time.Minute)},
			{MAC: "02:00:00:00:00:02", IP: "192.168.1.20", Source: device.ObsSourceNeighbor, ObservedAt: now.Add(-2 * time.Minute)},
		}, device.MergeOptions{Now: now})

		all, _ := svc.List(ctx)
		for _, d := range all {
			if d.MAC == "00:00:5e:00:53:01" {
				_, _ = svc.Confirm(ctx, "admin1", "192.0.2.1", d.ID, device.ConfirmInput{})
			}
		}

		topo, err := svc.BuildTopology(ctx)
		if err != nil {
			t.Fatalf("BuildTopology: %v", err)
		}
		if !topo.Summary.HasONT || !topo.Summary.HasRouter || topo.NATType != "double_nat" {
			t.Fatalf("unexpected full summary: %+v", topo.Summary)
		}

		var (
			foundONT     bool
			foundPending bool
			foundOffline bool
			foundDashed  bool
		)
		for _, n := range topo.Nodes {
			if n.Role == "ont" {
				foundONT = true
			}
			if n.Role == "device" && !n.Confirmed {
				foundPending = true
			}
			if n.Role == "device" && !n.Online && n.Status == "offline" {
				foundOffline = true
			}
		}
		for _, e := range topo.Edges {
			if e.Dashed && e.Label == "pending" {
				foundDashed = true
			}
		}
		if !foundONT || !foundPending || !foundOffline || !foundDashed {
			t.Fatalf("missing expected topology elements: ont=%v pending=%v offline=%v dashed=%v",
				foundONT, foundPending, foundOffline, foundDashed)
		}
		_ = adapter.CapOpticalStatus
	})

	// 场景 4：HTTP 路由 GET /api/devices/topology 可被登录 viewer 读取，未登录返回 401
	t.Run("HTTP topology route RBAC", func(t *testing.T) {
		env := setupDeviceTestEnv(t)
		if r := env.doReq(http.MethodGet, "/api/devices/topology", "", ""); r.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET /api/devices/topology expected 401, got %d", r.Code)
		}
		rOK := env.doReq(http.MethodGet, "/api/devices/topology", env.viewerTok, "")
		if rOK.Code != http.StatusOK {
			t.Fatalf("viewer GET /api/devices/topology expected 200, got %d %s", rOK.Code, rOK.Body.String())
		}
		var dto device.TopologyDTO
		if err := json.Unmarshal(rOK.Body.Bytes(), &dto); err != nil {
			t.Fatalf("decode topology JSON: %v", err)
		}
		if len(dto.Nodes) == 0 {
			t.Fatalf("expected non-empty topology nodes")
		}
	})
}
