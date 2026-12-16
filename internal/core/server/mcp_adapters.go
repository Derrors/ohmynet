package server

import (
	"context"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/exposure"
	"github.com/Derrors/ohmynet/internal/mcp"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/tunnel"
)

func buildMCPReaders(
	netdiagSvc *netdiag.Service,
	trafficSvc *traffic.Service,
	deviceSvc *device.Service,
	exposureSvc *exposure.Service,
	tunnelSvc *tunnel.Service,
	auditSvc *audit.Service,
) mcp.Readers {
	return mcp.Readers{
		Diagnostics: &mcpDiagnosticsAdapter{svc: netdiagSvc},
		Link:        &mcpLinkAdapter{svc: netdiagSvc},
		Traffic:     &mcpTrafficAdapter{svc: trafficSvc},
		Devices:     &mcpDevicesAdapter{svc: deviceSvc},
		Exposure:    &mcpExposureAdapter{exposureSvc: exposureSvc, tunnelSvc: tunnelSvc},
		Audit:       &mcpAuditAdapter{svc: auditSvc},
	}
}

type mcpDiagnosticsAdapter struct {
	svc *netdiag.Service
}

func (a *mcpDiagnosticsAdapter) GetLatestNetworkProfile(_ context.Context) (map[string]any, error) {
	if a == nil || a.svc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	view, err := a.svc.LatestNetworkProfileStored()
	if err != nil {
		return nil, err
	}
	if !view.Available {
		return mcp.StructToMap(view)
	}
	m, err := mcp.StructToMap(view.Report)
	if err != nil {
		return nil, err
	}
	m["available"] = true
	return m, nil
}

func (a *mcpDiagnosticsAdapter) ListNetworkReports(_ context.Context, limit int) ([]map[string]any, int, error) {
	if a == nil || a.svc == nil {
		return nil, 0, mcp.ErrReaderUnavailable
	}
	items, total, err := a.svc.ListReportSummariesStored(limit)
	if err != nil {
		return nil, 0, err
	}
	mapped, err := mcp.StructsToMaps(items)
	if err != nil {
		return nil, 0, err
	}
	return mapped, total, nil
}

type mcpLinkAdapter struct {
	svc *netdiag.Service
}

func (a *mcpLinkAdapter) GetLinkStatus(ctx context.Context) (map[string]any, error) {
	if a == nil || a.svc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	st, err := a.svc.GetLinkStatus(ctx)
	if err != nil {
		return nil, err
	}
	return mcp.StructToMap(st)
}

func (a *mcpLinkAdapter) QueryLinkSamples(ctx context.Context, targetID, path string, from, to time.Time) (map[string]any, error) {
	if a == nil || a.svc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	res, err := a.svc.QueryLinkSamples(ctx, targetID, path, from, to)
	if err != nil {
		return nil, err
	}
	return mcp.StructToMap(res)
}

type mcpTrafficAdapter struct {
	svc *traffic.Service
}

func (a *mcpTrafficAdapter) GetTrafficSummary(ctx context.Context, instance string, from, to *time.Time) (map[string]any, error) {
	if a == nil || a.svc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	res, err := a.svc.GetSummaryStored(ctx, instance, from, to)
	if err != nil {
		return nil, err
	}
	return mcp.StructToMap(res)
}

func (a *mcpTrafficAdapter) GetTrafficTop(ctx context.Context, instance, dimension string, from, to *time.Time, limit int) (map[string]any, error) {
	if a == nil || a.svc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	res, err := a.svc.GetTopStored(ctx, instance, dimension, from, to, limit)
	if err != nil {
		return nil, err
	}
	return mcp.StructToMap(res)
}

func (a *mcpTrafficAdapter) GetTrafficTrend(ctx context.Context, instance string, from, to *time.Time) (map[string]any, error) {
	if a == nil || a.svc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	res, err := a.svc.GetTrendStored(ctx, instance, from, to)
	if err != nil {
		return nil, err
	}
	return mcp.StructToMap(res)
}

func (a *mcpTrafficAdapter) GetInboundTraffic(ctx context.Context, scope, id string, from, to *time.Time, limit int) (map[string]any, error) {
	if a == nil || a.svc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	out, err := a.svc.GetInboundStored(ctx, scope, id, from, to, limit)
	if err != nil {
		return nil, err
	}
	return mcp.StructToMap(out)
}

type mcpDevicesAdapter struct {
	svc *device.Service
}

func (a *mcpDevicesAdapter) ListDevices(ctx context.Context) ([]map[string]any, error) {
	if a == nil || a.svc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	devs, err := a.svc.ListStored(ctx)
	if err != nil {
		return nil, err
	}
	return mcp.StructsToMaps(devs)
}

func (a *mcpDevicesAdapter) GetDevice(ctx context.Context, id string, obsLimit int) (map[string]any, error) {
	if a == nil || a.svc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	dev, obs, err := a.svc.GetStored(ctx, id, obsLimit)
	if err != nil {
		return nil, err
	}
	devMap, err := mcp.StructToMap(dev)
	if err != nil {
		return nil, err
	}
	obsMaps, err := mcp.StructsToMaps(obs)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"device":       devMap,
		"observations": obsMaps,
	}, nil
}

func (a *mcpDevicesAdapter) GetTopology(ctx context.Context) (map[string]any, error) {
	if a == nil || a.svc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	topo, err := a.svc.TopologyStored(ctx)
	if err != nil {
		return nil, err
	}
	return mcp.StructToMap(topo)
}

type mcpExposureAdapter struct {
	exposureSvc *exposure.Service
	tunnelSvc   *tunnel.Service
}

func (a *mcpExposureAdapter) ListExposures(ctx context.Context) ([]map[string]any, error) {
	if a == nil || a.exposureSvc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	items, err := a.exposureSvc.ListExposuresStored(ctx)
	if err != nil {
		return nil, err
	}
	return mcp.StructsToMaps(items)
}

func (a *mcpExposureAdapter) GetExposure(ctx context.Context, id string) (map[string]any, error) {
	if a == nil || a.exposureSvc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	item, err := a.exposureSvc.GetExposureStored(ctx, id)
	if err != nil {
		return nil, err
	}
	return mcp.StructToMap(item)
}

func (a *mcpExposureAdapter) GetTunnelStatus(ctx context.Context) (map[string]any, error) {
	if a == nil || a.tunnelSvc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	st, err := a.tunnelSvc.ListTunnelStatusStored(ctx)
	if err != nil {
		return nil, err
	}
	return mcp.StructToMap(st)
}

type mcpAuditAdapter struct {
	svc *audit.Service
}

func (a *mcpAuditAdapter) ListAuditLogs(ctx context.Context, module, actionPrefix string, from, to *time.Time, limit int) ([]map[string]any, int, error) {
	if a == nil || a.svc == nil {
		return nil, 0, mcp.ErrReaderUnavailable
	}
	entries, total, err := a.svc.QueryStored(ctx, audit.StoredQueryFilter{
		Module:       module,
		ActionPrefix: actionPrefix,
		From:         from,
		To:           to,
		Limit:        limit,
	})
	if err != nil {
		return nil, 0, err
	}
	items, err := mcp.StructsToMaps(entries)
	if err != nil {
		return nil, 0, err
	}
	return items, total, nil
}
