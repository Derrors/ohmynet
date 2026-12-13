package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/exposure"
	"github.com/Derrors/ohmynet/internal/mcp"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/traffic/query"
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
		Traffic:     &mcpTrafficAdapter{trafficSvc: trafficSvc, deviceSvc: deviceSvc},
		Devices:     &mcpDevicesAdapter{svc: deviceSvc},
		Exposure:    &mcpExposureAdapter{exposureSvc: exposureSvc, tunnelSvc: tunnelSvc},
		Audit:       &mcpAuditAdapter{svc: auditSvc},
	}
}

func structToMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

func structsToMaps[T any](items []T) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		m, err := structToMap(it)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// -----------------------------------------------------------------------------
// 1. Diagnostics Reader Adapter (D4: pure stored DB reads)
// -----------------------------------------------------------------------------

type mcpDiagnosticsAdapter struct {
	svc *netdiag.Service
}

func (a *mcpDiagnosticsAdapter) GetLatestNetworkProfile(_ context.Context) (map[string]any, error) {
	if a == nil || a.svc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	rep, err := a.svc.LatestReport()
	if err != nil {
		if errors.Is(err, netdiag.ErrNoReport) {
			return map[string]any{
				"available": false,
				"message":   "no stored network diagnostic report available yet",
			}, nil
		}
		return nil, err
	}
	m, err := structToMap(rep)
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
	reports, total, err := a.svc.ListReportsStored(limit)
	if err != nil {
		return nil, 0, err
	}
	items := make([]map[string]any, 0, len(reports))
	for _, r := range reports {
		entry := map[string]any{
			"id":              r.ID,
			"created":         r.Created,
			"trigger":         r.Trigger,
			"duration_ms":     r.DurationMS,
			"nat_type":        r.NATType,
			"has_public_ipv4": r.HasPublicIPv4,
			"has_ipv6":        r.HasIPv6,
			"error":           r.Error,
		}
		if r.Profile != nil {
			entry["generated_at"] = r.Profile.GeneratedAt
			entry["exposure_paths"] = r.Profile.ExposurePaths
			entry["recommendations"] = r.Profile.Recommendations
		}
		items = append(items, entry)
	}
	return items, total, nil
}

// -----------------------------------------------------------------------------
// 2. Link Reader Adapter (D4: pure stored DB + memory reads)
// -----------------------------------------------------------------------------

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
	return structToMap(st)
}

func (a *mcpLinkAdapter) QueryLinkSamples(ctx context.Context, targetID, path string, from, to time.Time) (map[string]any, error) {
	if a == nil || a.svc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	res, err := a.svc.QueryLinkSamples(ctx, targetID, path, from, to)
	if err != nil {
		if errors.Is(err, netdiag.ErrLinkTargetNotFound) {
			return nil, fmt.Errorf("%w: link probe target %q not found", mcp.ErrNotFound, targetID)
		}
		if errors.Is(err, netdiag.ErrLinkInvalidQuery) {
			return nil, fmt.Errorf("%w: %v", mcp.ErrInvalidInput, err)
		}
		return nil, err
	}
	return structToMap(res)
}

// -----------------------------------------------------------------------------
// 3. Traffic Reader Adapter (D4: pure SQLite + realtime delta, device name enrichment)
// -----------------------------------------------------------------------------

type mcpTrafficAdapter struct {
	trafficSvc *traffic.Service
	deviceSvc  *device.Service
}

func (a *mcpTrafficAdapter) GetTrafficSummary(ctx context.Context, instance string, from, to *time.Time) (map[string]any, error) {
	if a == nil || a.trafficSvc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	res, err := a.trafficSvc.GetSummaryStored(ctx, instance, from, to)
	if err != nil {
		if errors.Is(err, traffic.ErrInstanceNotFound) {
			return nil, fmt.Errorf("%w: mihomo instance %q not found", mcp.ErrNotFound, instance)
		}
		return nil, err
	}
	return structToMap(res)
}

func (a *mcpTrafficAdapter) GetTrafficTop(ctx context.Context, instance, dimension string, from, to *time.Time, limit int) (map[string]any, error) {
	if a == nil || a.trafficSvc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	res, err := a.trafficSvc.GetTopStored(ctx, instance, dimension, from, to, limit)
	if err != nil {
		if errors.Is(err, traffic.ErrInstanceNotFound) {
			return nil, fmt.Errorf("%w: mihomo instance %q not found", mcp.ErrNotFound, instance)
		}
		return nil, err
	}

	// §3 get_traffic_top：dimension=device 时经只读设备清单映射设备名与设备 ID。
	if strings.EqualFold(dimension, "device") && a.deviceSvc != nil && len(res.Items) > 0 {
		if devs, dErr := a.deviceSvc.ListStored(ctx); dErr == nil && len(devs) > 0 {
			byIP := buildDeviceLookupByIP(devs)
			for i := range res.Items {
				normIP := canonicalIPString(res.Items[i].Key)
				if d, ok := byIP[normIP]; ok {
					res.Items[i].Label = d.Name
					if res.Items[i].Extra == nil {
						res.Items[i].Extra = map[string]any{}
					}
					res.Items[i].Extra["device_id"] = d.ID
					res.Items[i].Extra["device_name"] = d.Name
					res.Items[i].Extra["device_kind"] = d.Kind
				}
			}
		}
	}

	return structToMap(res)
}

func (a *mcpTrafficAdapter) GetTrafficTrend(ctx context.Context, instance string, from, to *time.Time) (map[string]any, error) {
	if a == nil || a.trafficSvc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	res, err := a.trafficSvc.GetTrendStored(ctx, instance, from, to)
	if err != nil {
		if errors.Is(err, traffic.ErrInstanceNotFound) {
			return nil, fmt.Errorf("%w: mihomo instance %q not found", mcp.ErrNotFound, instance)
		}
		return nil, err
	}
	return structToMap(res)
}

func (a *mcpTrafficAdapter) GetInboundTraffic(ctx context.Context, scope, id string, from, to *time.Time, limit int) (map[string]any, error) {
	if a == nil || a.trafficSvc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	var startStr, endStr, win string
	if from == nil && to == nil {
		win = "24h"
	} else {
		now := time.Now().UTC()
		endT := now
		if to != nil {
			endT = to.UTC()
		}
		startT := endT.Add(-24 * time.Hour)
		if from != nil {
			startT = from.UTC()
		}
		startStr = startT.Format(time.RFC3339)
		endStr = endT.Format(time.RFC3339)
	}

	var (
		out any
		err error
	)
	switch scope {
	case "route":
		out, err = a.trafficSvc.GetInboundRoutes(ctx, id, "", "", startStr, endStr, win, "", true, limit)
	case "exposure":
		out, err = a.trafficSvc.GetInboundExposures(ctx, id, startStr, endStr, win, "", limit)
	case "tunnel":
		out, err = a.trafficSvc.GetInboundTunnels(ctx, id, "", startStr, endStr, win, "", limit)
	default:
		return nil, fmt.Errorf("%w: unsupported inbound scope %q", mcp.ErrInvalidInput, scope)
	}
	if err != nil {
		if errors.Is(err, query.ErrInboundInvalidQuery) || errors.Is(err, query.ErrInvalidTimeRange) {
			return nil, fmt.Errorf("%w: %v", mcp.ErrInvalidInput, err)
		}
		return nil, err
	}
	m, err := structToMap(out)
	if err != nil {
		return nil, err
	}
	m["scope"] = scope
	return m, nil
}

func buildDeviceLookupByIP(devs []device.DeviceDTO) map[string]device.DeviceDTO {
	byIP := make(map[string]device.DeviceDTO, len(devs)*2)
	for _, d := range devs {
		for _, ip := range d.IPs {
			if norm := canonicalIPString(ip); norm != "" {
				if _, exists := byIP[norm]; !exists {
					byIP[norm] = d
				}
			}
		}
		for _, dip := range d.DiscoveredIPs {
			if norm := canonicalIPString(dip.IP); norm != "" {
				if _, exists := byIP[norm]; !exists {
					byIP[norm] = d
				}
			}
		}
	}
	return byIP
}

func canonicalIPString(raw string) string {
	s := strings.TrimSpace(raw)
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap().String()
	}
	return s
}

// -----------------------------------------------------------------------------
// 4. Devices Reader Adapter (D4: stored devices/observations/topology, zero ONT login)
// -----------------------------------------------------------------------------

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
	return structsToMaps(devs)
}

func (a *mcpDevicesAdapter) GetDevice(ctx context.Context, id string, obsLimit int) (map[string]any, error) {
	if a == nil || a.svc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	dev, obs, err := a.svc.GetStored(ctx, id, obsLimit)
	if err != nil {
		if errors.Is(err, device.ErrNotFound) {
			return nil, fmt.Errorf("%w: device %q not found", mcp.ErrNotFound, id)
		}
		return nil, err
	}
	devMap, err := structToMap(dev)
	if err != nil {
		return nil, err
	}
	obsMaps, err := structsToMaps(obs)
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
	return structToMap(topo)
}

// -----------------------------------------------------------------------------
// 5. Exposure & Tunnel Reader Adapter (D4: stored exposure/status_detail + tunnel status, zero SOAP/export)
// -----------------------------------------------------------------------------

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
	return structsToMaps(items)
}

func (a *mcpExposureAdapter) GetExposure(ctx context.Context, id string) (map[string]any, error) {
	if a == nil || a.exposureSvc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	item, err := a.exposureSvc.GetExposureStored(ctx, id)
	if err != nil {
		if errors.Is(err, exposure.ErrNotFound) {
			return nil, fmt.Errorf("%w: exposure %q not found", mcp.ErrNotFound, id)
		}
		return nil, err
	}
	return structToMap(item)
}

func (a *mcpExposureAdapter) GetTunnelStatus(ctx context.Context) (map[string]any, error) {
	if a == nil || a.tunnelSvc == nil {
		return nil, mcp.ErrReaderUnavailable
	}
	st, err := a.tunnelSvc.ListTunnelStatusStored(ctx)
	if err != nil {
		return nil, err
	}
	return structToMap(st)
}

// -----------------------------------------------------------------------------
// 6. Audit Reader Adapter (D4: stored audit_logs query)
// -----------------------------------------------------------------------------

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
	items, err := structsToMaps(entries)
	if err != nil {
		return nil, 0, err
	}
	return items, total, nil
}
