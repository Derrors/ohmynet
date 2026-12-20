package traffic_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

type stubInboundRouteSource struct {
	deltas []writer.InboundRouteDelta
}

func (s *stubInboundRouteSource) DrainInboundStats() []writer.InboundRouteDelta {
	out := s.deltas
	s.deltas = nil
	return out
}

type stubInboundTunnelSource struct {
	deltas []writer.InboundTunnelDelta
}

func (s *stubInboundTunnelSource) DrainInboundStats() []writer.InboundTunnelDelta {
	out := s.deltas
	s.deltas = nil
	return out
}

type stubInboundLabelResolver struct {
	snap traffic.InboundLabelSnapshot
}

func (s *stubInboundLabelResolver) ResolveInboundLabels(_ context.Context) traffic.InboundLabelSnapshot {
	return s.snap
}

// TestInboundTrafficAPIAuthValidationAndLabels 验证：
//  1. 鉴权：5 个 /api/traffic/inbound/* 路由未登录返回 401，viewer 与 admin 均返回 200，且不存在任何写方法（POST/PUT/PATCH/DELETE 均被拒绝）；
//  2. 参数校验：超出分钟/小时保留期返回 400，limit > 500 或 <= 0 返回 400；
//  3. 业务语义：已删除路由/服务器标为 deleted=true；XTCP 代理即使无流量行也带 p2p_not_counted=true；Exposure 正确拆分 direct 与 frp。
func TestInboundTrafficAPIAuthValidationAndLabels(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	routeSrc := &stubInboundRouteSource{
		deltas: []writer.InboundRouteDelta{
			{RouteID: "rt-1", ExposureID: "exp-1", ListenerType: "direct", Requests: 10, BytesIn: 1000, BytesOut: 5000, Status2xx: 9, Status4xx: 1, WSUpgrades: 1, WSBytesIn: 200, WSBytesOut: 400},
			{RouteID: "rt-1", ExposureID: "exp-1", ListenerType: "frp", Requests: 4, BytesIn: 400, BytesOut: 1200, Status2xx: 4},
			{RouteID: "rt-gone", ExposureID: "exp-gone", ListenerType: "direct", Requests: 2, BytesIn: 50, BytesOut: 100, Status2xx: 2},
			{RouteID: "", ExposureID: "", ListenerType: "direct", Requests: 3, BytesIn: 0, BytesOut: 60, Status4xx: 3},
		},
	}
	tunnelSrc := &stubInboundTunnelSource{
		deltas: []writer.InboundTunnelDelta{
			{ServerID: "srv-1", ProxyName: "web", ProxyType: "https", Conns: 5, BytesIn: 2000, BytesOut: 8000},
			{ServerID: "srv-gone", ProxyName: "old", ProxyType: "tcp", Conns: 1, BytesIn: 100, BytesOut: 200},
		},
	}
	env.trafficSvc.SetInboundSources(routeSrc, tunnelSrc)
	env.trafficSvc.SetInboundLabelResolver(&stubInboundLabelResolver{
		snap: traffic.InboundLabelSnapshot{
			Routes: map[string]traffic.InboundRouteLabel{
				"rt-1": {RouteID: "rt-1", Hostname: "app.example.com", ExposureID: "exp-1", ExposureName: "My App", Strategy: "hybrid"},
			},
			Exposures: map[string]traffic.InboundRouteLabel{
				"exp-1": {ExposureID: "exp-1", ExposureName: "My App", Hostname: "app.example.com", Strategy: "hybrid"},
			},
			Servers: map[string]string{
				"srv-1": "VPS-Main",
			},
			Proxies: map[string]traffic.InboundTunnelLabel{
				"srv-1\x00web":     {ServerID: "srv-1", ServerName: "VPS-Main", ProxyID: "p-1", ProxyName: "web", ProxyType: "https", Encrypted: true},
				"srv-1\x00p2p-nas": {ServerID: "srv-1", ServerName: "VPS-Main", ProxyID: "p-2", ProxyName: "p2p-nas", ProxyType: "xtcp"},
			},
			AllProxies: []traffic.InboundTunnelLabel{
				{ServerID: "srv-1", ServerName: "VPS-Main", ProxyID: "p-1", ProxyName: "web", ProxyType: "https", Encrypted: true},
				{ServerID: "srv-1", ServerName: "VPS-Main", ProxyID: "p-2", ProxyName: "p2p-nas", ProxyType: "xtcp"},
			},
		},
	})

	if err := env.trafficSvc.FlushInboundNow(context.Background()); err != nil {
		t.Fatalf("FlushInboundNow: %v", err)
	}

	endpoints := []string{
		"/api/traffic/inbound/summary",
		"/api/traffic/inbound/trend",
		"/api/traffic/inbound/routes",
		"/api/traffic/inbound/exposures",
		"/api/traffic/inbound/tunnels",
	}

	// 1. 鉴权测试（未登录 401，viewer 200，admin 200，不存在写方法）
	for _, ep := range endpoints {
		if rec := env.doReq(http.MethodGet, ep, "", ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s = %d, want 401", ep, rec.Code)
		}
		if rec := env.doReq(http.MethodGet, ep, env.viewerTok, ""); rec.Code != http.StatusOK {
			t.Fatalf("viewer GET %s = %d, want 200 (body=%s)", ep, rec.Code, rec.Body.String())
		}
		if rec := env.doReq(http.MethodGet, ep, env.adminTok, ""); rec.Code != http.StatusOK {
			t.Fatalf("admin GET %s = %d, want 200", ep, rec.Code)
		}
		for _, writeMethod := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			rec := env.doReq(writeMethod, ep, env.adminTok, `{}`)
			if rec.Code == http.StatusOK || rec.Code == http.StatusCreated || rec.Code == http.StatusNoContent {
				t.Fatalf("write method %s %s must not exist, got %d", writeMethod, ep, rec.Code)
			}
		}
	}

	// 2. 参数与保留期边界校验（默认 minute=7d, hourly=30d）
	badQueries := []string{
		"/api/traffic/inbound/routes?limit=501",
		"/api/traffic/inbound/routes?limit=-1",
		"/api/traffic/inbound/routes?limit=abc",
		"/api/traffic/inbound/exposures?limit=501",
		"/api/traffic/inbound/tunnels?limit=501",
		"/api/traffic/inbound/summary?granularity=minute&start=2026-12-01T00:00:00Z&end=2026-12-13T12:00:00Z", // 12d > 7d
		"/api/traffic/inbound/summary?granularity=hourly&start=2026-10-01T00:00:00Z&end=2026-12-13T12:00:00Z", // 73d > 30d
		"/api/traffic/inbound/trend?scope=invalid",
		"/api/traffic/inbound/summary?granularity=second",
	}
	for _, u := range badQueries {
		rec := env.doReq(http.MethodGet, u, env.viewerTok, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET %s expected 400, got %d (body=%s)", u, rec.Code, rec.Body.String())
		}
	}

	// 3. 验证 summary（direct/frp/unmatched 拆分 + tunnel 独立）
	sumRec := env.doReq(http.MethodGet, "/api/traffic/inbound/summary?window=24h", env.viewerTok, "")
	var sum traffic.InboundSummaryResponse
	if err := json.Unmarshal(sumRec.Body.Bytes(), &sum); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if sum.Routes.Requests != 19 || sum.Routes.Unmatched.Requests != 3 || sum.Routes.ByListener["direct"].Requests != 15 || sum.Routes.ByListener["frp"].Requests != 4 {
		t.Fatalf("unexpected route summary: %+v", sum.Routes)
	}
	if sum.Tunnels.Conns != 6 || sum.Tunnels.BytesIn != 2100 || sum.Tunnels.BytesOut != 8200 {
		t.Fatalf("unexpected tunnel summary: %+v", sum.Tunnels)
	}

	// 4. 验证 exposures（direct vs frp 拆分 + 已删除标记）
	expRec := env.doReq(http.MethodGet, "/api/traffic/inbound/exposures?window=24h", env.viewerTok, "")
	var exps traffic.InboundExposuresResponse
	if err := json.Unmarshal(expRec.Body.Bytes(), &exps); err != nil {
		t.Fatalf("unmarshal exposures: %v", err)
	}
	if len(exps.Items) != 2 {
		t.Fatalf("expected 2 exposure items, got %d", len(exps.Items))
	}
	var gotExp1, gotExpGone *traffic.InboundExposureItem
	for i := range exps.Items {
		switch exps.Items[i].ExposureID {
		case "exp-1":
			gotExp1 = &exps.Items[i]
		case "exp-gone":
			gotExpGone = &exps.Items[i]
		}
	}
	if gotExp1 == nil || gotExp1.ExposureName != "My App" || gotExp1.Direct.Requests != 10 || gotExp1.FRP.Requests != 4 || gotExp1.Deleted {
		t.Fatalf("unexpected exp-1 item: %+v", gotExp1)
	}
	if gotExpGone == nil || !gotExpGone.Deleted {
		t.Fatalf("expected exp-gone marked deleted=true: %+v", gotExpGone)
	}

	// 5. 验证 tunnels（包含 XTCP p2p_not_counted=true + 已删除服务器标记）
	tunRec := env.doReq(http.MethodGet, "/api/traffic/inbound/tunnels?window=24h", env.viewerTok, "")
	var tuns traffic.InboundTunnelsResponse
	if err := json.Unmarshal(tunRec.Body.Bytes(), &tuns); err != nil {
		t.Fatalf("unmarshal tunnels: %v", err)
	}
	var foundXTCP, foundGone, foundWeb bool
	for _, it := range tuns.Items {
		switch it.ProxyName {
		case "p2p-nas":
			foundXTCP = true
			if !it.P2PNotCounted || it.ProxyType != "xtcp" {
				t.Fatalf("XTCP proxy must carry p2p_not_counted=true: %+v", it)
			}
		case "old":
			foundGone = true
			if !it.Deleted || !it.ServerDeleted {
				t.Fatalf("deleted tunnel should be marked deleted & server_deleted: %+v", it)
			}
		case "web":
			foundWeb = true
			if !it.WireBytesNote || it.ServerName != "VPS-Main" || it.Conns != 5 {
				t.Fatalf("unexpected web tunnel item: %+v", it)
			}
		}
	}
	if !foundXTCP || !foundGone || !foundWeb {
		t.Fatalf("missing tunnel items: xtcp=%v gone=%v web=%v (items=%+v)", foundXTCP, foundGone, foundWeb, tuns.Items)
	}
	if tuns.RetentionMinuteDays <= 0 || tuns.RetentionHourlyDays <= 0 {
		t.Fatalf("expected positive retention days in inbound response, got minute=%d hourly=%d", tuns.RetentionMinuteDays, tuns.RetentionHourlyDays)
	}
}

func TestInboundLabelResolverLogsErrorsAndResolvesLabels(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. 正常解析：Exposure 名称与策略回退、route 与 exposure 关联、tunnel 服务器与代理标签映射。
	var okLogs bytes.Buffer
	okLogger := slog.New(slog.NewTextHandler(&okLogs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	resolver := traffic.NewInboundLabelResolver(traffic.InboundLabelSources{
		ListExposures: func(context.Context) ([]traffic.InboundExposureMeta, error) {
			return []traffic.InboundExposureMeta{
				{ID: "exp-a", ServiceName: "", Hostname: "fallback.example.com", Strategy: "frp", ResolvedStrategy: ""},
			}, nil
		},
		ListRoutes: func(context.Context) ([]traffic.InboundRouteMeta, error) {
			return []traffic.InboundRouteMeta{
				{ID: "rt-a", Hostname: "fallback.example.com", OwnedBy: "exposure:exp-a"},
			}, nil
		},
		ListPublishedServers: func(context.Context) ([]traffic.InboundTunnelServerMeta, error) {
			return []traffic.InboundTunnelServerMeta{{ID: "srv-a", Name: "Edge-1"}}, nil
		},
		ListPublishedProxies: func(_ context.Context, serverID string) ([]traffic.InboundTunnelProxyMeta, error) {
			if serverID != "srv-a" {
				return nil, nil
			}
			return []traffic.InboundTunnelProxyMeta{
				{ID: "p-1", Name: "web", ProxyType: "HTTPS", Encrypted: true, Compressed: true},
			}, nil
		},
	}, okLogger)

	snap := resolver.ResolveInboundLabels(ctx)
	if snap.Exposures["exp-a"].ExposureName != "fallback.example.com" || snap.Exposures["exp-a"].Strategy != "frp" {
		t.Fatalf("unexpected exposure label: %+v", snap.Exposures["exp-a"])
	}
	if snap.Routes["rt-a"].ExposureID != "exp-a" || snap.Routes["rt-a"].ExposureName != "fallback.example.com" {
		t.Fatalf("unexpected route label: %+v", snap.Routes["rt-a"])
	}
	pLbl := snap.Proxies["srv-a\x00web"]
	if pLbl.ProxyType != "https" || !pLbl.Encrypted || !pLbl.Compressed || len(snap.AllProxies) != 1 {
		t.Fatalf("unexpected proxy label: %+v all=%+v", pLbl, snap.AllProxies)
	}
	if okLogs.Len() != 0 {
		t.Fatalf("expected no warnings on happy path, got %q", okLogs.String())
	}

	// 2. 四类数据源报错均必须记录 Warn 日志，不得静默吞错。
	var errLogs bytes.Buffer
	errLogger := slog.New(slog.NewTextHandler(&errLogs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	failing := traffic.NewInboundLabelResolver(traffic.InboundLabelSources{
		ListExposures: func(context.Context) ([]traffic.InboundExposureMeta, error) {
			return nil, errors.New("exposure list failed")
		},
		ListRoutes: func(context.Context) ([]traffic.InboundRouteMeta, error) {
			return nil, errors.New("route list failed")
		},
		ListPublishedServers: func(context.Context) ([]traffic.InboundTunnelServerMeta, error) {
			return nil, errors.New("server list failed")
		},
	}, errLogger)
	_ = failing.ResolveInboundLabels(ctx)
	for _, want := range []string{"exposure list failed", "route list failed", "server list failed"} {
		if !strings.Contains(errLogs.String(), want) {
			t.Fatalf("expected Warn log containing %q, got %q", want, errLogs.String())
		}
	}

	errLogs.Reset()
	proxyFailing := traffic.NewInboundLabelResolver(traffic.InboundLabelSources{
		ListPublishedServers: func(context.Context) ([]traffic.InboundTunnelServerMeta, error) {
			return []traffic.InboundTunnelServerMeta{{ID: "srv-err", Name: "Edge-Err"}}, nil
		},
		ListPublishedProxies: func(context.Context, string) ([]traffic.InboundTunnelProxyMeta, error) {
			return nil, errors.New("proxy list failed")
		},
	}, errLogger)
	_ = proxyFailing.ResolveInboundLabels(ctx)
	if !strings.Contains(errLogs.String(), "proxy list failed") {
		t.Fatalf("expected Warn log containing proxy list failed, got %q", errLogs.String())
	}
}
