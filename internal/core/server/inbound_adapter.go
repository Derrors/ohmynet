package server

import (
	"context"
	"log/slog"

	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/exposure"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
	"github.com/Derrors/ohmynet/internal/tunnel"
)

type trafficIngressInboundAdapter struct {
	svc *ingress.Service
}

func (a *trafficIngressInboundAdapter) DrainInboundStats() []writer.InboundRouteDelta {
	if a == nil || a.svc == nil {
		return nil
	}
	raw := a.svc.DrainInboundStats()
	if len(raw) == 0 {
		return nil
	}
	out := make([]writer.InboundRouteDelta, len(raw))
	for i, d := range raw {
		out[i] = writer.InboundRouteDelta{
			RouteID:      d.RouteID,
			ExposureID:   d.ExposureID,
			ListenerType: d.ListenerType,
			Requests:     d.Requests,
			BytesIn:      d.BytesIn,
			BytesOut:     d.BytesOut,
			Status2xx:    d.Status2xx,
			Status3xx:    d.Status3xx,
			Status4xx:    d.Status4xx,
			Status5xx:    d.Status5xx,
			WSUpgrades:   d.WSUpgrades,
			WSBytesIn:    d.WSBytesIn,
			WSBytesOut:   d.WSBytesOut,
		}
	}
	return out
}

type trafficTunnelInboundAdapter struct {
	svc *tunnel.Service
}

func (a *trafficTunnelInboundAdapter) DrainInboundStats() []writer.InboundTunnelDelta {
	if a == nil || a.svc == nil {
		return nil
	}
	raw := a.svc.DrainInboundStats()
	if len(raw) == 0 {
		return nil
	}
	out := make([]writer.InboundTunnelDelta, len(raw))
	for i, d := range raw {
		out[i] = writer.InboundTunnelDelta{
			ServerID:  d.ServerID,
			ProxyName: d.ProxyName,
			ProxyType: d.ProxyType,
			Conns:     d.Conns,
			BytesIn:   d.BytesIn,
			BytesOut:  d.BytesOut,
		}
	}
	return out
}

// newTrafficInboundLabelResolver 仅将各属主模块的只读查询装配进 traffic.NewInboundLabelResolver。
func newTrafficInboundLabelResolver(
	ingressSvc *ingress.Service,
	exposureSvc *exposure.Service,
	tunnelSvc *tunnel.Service,
	logger *slog.Logger,
) traffic.InboundLabelResolver {
	return traffic.NewInboundLabelResolver(traffic.InboundLabelSources{
		ListExposures: func(ctx context.Context) ([]traffic.InboundExposureMeta, error) {
			if exposureSvc == nil {
				return nil, nil
			}
			exps, err := exposureSvc.ListExposuresStored(ctx)
			if err != nil {
				return nil, err
			}
			out := make([]traffic.InboundExposureMeta, len(exps))
			for i, e := range exps {
				out[i] = traffic.InboundExposureMeta{
					ID:               e.ID,
					ServiceName:      e.ServiceName,
					Hostname:         e.Hostname,
					Strategy:         e.Strategy,
					ResolvedStrategy: e.ResolvedStrategy,
				}
			}
			return out, nil
		},
		ListRoutes: func(ctx context.Context) ([]traffic.InboundRouteMeta, error) {
			if ingressSvc == nil {
				return nil, nil
			}
			routes, err := ingressSvc.ListRoutes(ctx)
			if err != nil {
				return nil, err
			}
			out := make([]traffic.InboundRouteMeta, len(routes))
			for i, rt := range routes {
				out[i] = traffic.InboundRouteMeta{
					ID:       rt.ID,
					Hostname: rt.Hostname,
					OwnedBy:  rt.OwnedBy,
				}
			}
			return out, nil
		},
		ListPublishedServers: func(ctx context.Context) ([]traffic.InboundTunnelServerMeta, error) {
			if tunnelSvc == nil {
				return nil, nil
			}
			srvs, err := tunnelSvc.ListPublishedServers(ctx)
			if err != nil {
				return nil, err
			}
			out := make([]traffic.InboundTunnelServerMeta, len(srvs))
			for i, srv := range srvs {
				out[i] = traffic.InboundTunnelServerMeta{
					ID:   srv.ID,
					Name: srv.Name,
				}
			}
			return out, nil
		},
		ListPublishedProxies: func(ctx context.Context, serverID string) ([]traffic.InboundTunnelProxyMeta, error) {
			if tunnelSvc == nil {
				return nil, nil
			}
			proxies, err := tunnelSvc.ListPublishedProxies(ctx, serverID)
			if err != nil {
				return nil, err
			}
			out := make([]traffic.InboundTunnelProxyMeta, len(proxies))
			for i, p := range proxies {
				out[i] = traffic.InboundTunnelProxyMeta{
					ID:         p.ID,
					Name:       p.Name,
					ProxyType:  p.ProxyType,
					Encrypted:  p.Encrypted,
					Compressed: p.Compressed,
				}
			}
			return out, nil
		},
	}, logger)
}

func newTrafficDeviceIPIndexReader(deviceSvc *device.Service) traffic.DeviceIPIndexReader {
	return func(ctx context.Context) (map[string]traffic.DeviceIPSummary, error) {
		if deviceSvc == nil {
			return nil, nil
		}
		raw, err := deviceSvc.ListStoredIPIndex(ctx)
		if err != nil {
			return nil, err
		}
		out := make(map[string]traffic.DeviceIPSummary, len(raw))
		for k, v := range raw {
			out[k] = traffic.DeviceIPSummary{
				ID:   v.ID,
				Name: v.Name,
				Kind: v.Kind,
			}
		}
		return out, nil
	}
}
