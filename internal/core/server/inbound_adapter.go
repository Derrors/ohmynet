package server

import (
	"context"
	"strings"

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

// trafficInboundLabelResolver 在查询期只读解析展示标签（纯本地 PocketBase 查询，零对外网络调用）。
type trafficInboundLabelResolver struct {
	ingressSvc  *ingress.Service
	exposureSvc *exposure.Service
	tunnelSvc   *tunnel.Service
}

func (r *trafficInboundLabelResolver) ResolveInboundLabels(ctx context.Context) traffic.InboundLabelSnapshot {
	snap := traffic.InboundLabelSnapshot{
		Routes:    make(map[string]traffic.InboundRouteLabel),
		Exposures: make(map[string]traffic.InboundRouteLabel),
		Servers:   make(map[string]string),
		Proxies:   make(map[string]traffic.InboundTunnelLabel),
	}
	if r == nil {
		return snap
	}

	if r.exposureSvc != nil {
		if exps, err := r.exposureSvc.ListExposuresStored(ctx); err == nil {
			for _, e := range exps {
				name := strings.TrimSpace(e.ServiceName)
				if name == "" {
					name = strings.TrimSpace(e.Hostname)
				}
				strat := strings.TrimSpace(e.ResolvedStrategy)
				if strat == "" {
					strat = strings.TrimSpace(e.Strategy)
				}
				snap.Exposures[e.ID] = traffic.InboundRouteLabel{
					ExposureID:   e.ID,
					ExposureName: name,
					Hostname:     strings.TrimSpace(e.Hostname),
					Strategy:     strat,
				}
			}
		}
	}

	if r.ingressSvc != nil {
		if routes, err := r.ingressSvc.ListRoutes(ctx); err == nil {
			for _, rt := range routes {
				lbl := traffic.InboundRouteLabel{
					RouteID:  rt.ID,
					Hostname: strings.TrimSpace(rt.Hostname),
				}
				if strings.HasPrefix(rt.OwnedBy, "exposure:") {
					eid := strings.TrimSpace(strings.TrimPrefix(rt.OwnedBy, "exposure:"))
					lbl.ExposureID = eid
					if expLbl, ok := snap.Exposures[eid]; ok {
						lbl.ExposureName = expLbl.ExposureName
						lbl.Strategy = expLbl.Strategy
					}
				}
				snap.Routes[rt.ID] = lbl
			}
		}
	}

	if r.tunnelSvc != nil {
		if srvs, err := r.tunnelSvc.ListPublishedServers(ctx); err == nil {
			for _, srv := range srvs {
				snap.Servers[srv.ID] = strings.TrimSpace(srv.Name)
				proxies, pErr := r.tunnelSvc.ListPublishedProxies(ctx, srv.ID)
				if pErr != nil {
					continue
				}
				for _, p := range proxies {
					enc, _ := p.Transport["useEncryption"].(bool)
					comp, _ := p.Transport["useCompression"].(bool)
					lbl := traffic.InboundTunnelLabel{
						ServerID:   srv.ID,
						ServerName: strings.TrimSpace(srv.Name),
						ProxyID:    p.ID,
						ProxyName:  strings.TrimSpace(p.Name),
						ProxyType:  strings.ToLower(strings.TrimSpace(p.ProxyType)),
						Encrypted:  enc,
						Compressed: comp,
					}
					snap.Proxies[srv.ID+"\x00"+lbl.ProxyName] = lbl
					snap.AllProxies = append(snap.AllProxies, lbl)
				}
			}
		}
	}

	return snap
}
