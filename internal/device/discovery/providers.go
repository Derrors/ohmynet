package discovery

import (
	"context"
	"time"

	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/netx"
)

// NewRunnerDeps 构造供 device.Service 使用的标准发现来源集合（全部通过 netx 绑定物理网卡）。
func NewRunnerDeps(netMgr *netx.Manager, traffic TrafficSourceIPProvider) device.DiscoveryRunnerDeps {
	subnetScanner := NewSubnetScanner(netMgr, SubnetScanOptions{})
	mdnsCli := NewMDNSClient(netMgr, MDNSOptions{})
	ssdpCli := NewSSDPClient(netMgr, SSDPOptions{})
	ptrCli := NewPTRClient(netMgr, PTROptions{})

	return device.DiscoveryRunnerDeps{
		SubnetScan: func(ctx context.Context, ifaceName string, _ time.Time) (device.SourceRunStats, error) {
			st, err := subnetScanner.Sweep(ctx, ifaceName)
			return device.SourceRunStats{
				TotalRows:   st.Targets,
				QueriesSent: st.ProbesSent,
			}, err
		},
		Neighbors: func(_ context.Context, ifaceName string, now time.Time) ([]device.ObservationInput, device.SourceRunStats, error) {
			if netMgr == nil {
				return nil, device.SourceRunStats{}, nil
			}
			obs, st, err := DiscoverNeighbors(netMgr.Sys(), ifaceName, now)
			return obs, device.SourceRunStats{
				TotalRows:     st.TotalRows,
				AcceptedRows:  st.AcceptedRows,
				LinkLocalRows: st.LinkLocalRows,
			}, err
		},
		LocalHost: func(_ context.Context, ifaceName string, now time.Time) ([]device.ObservationInput, error) {
			return DiscoverLocalHost(netMgr, ifaceName, now)
		},
		MDNS: func(ctx context.Context, ifaceName string, now time.Time) ([]device.ObservationInput, device.SourceRunStats, error) {
			obs, st, err := mdnsCli.Discover(ctx, ifaceName, now)
			return obs, device.SourceRunStats{
				QueriesSent:     st.QueriesSent,
				PacketsReceived: st.PacketsReceived,
				AcceptedRows:    st.Observations,
			}, err
		},
		SSDP: func(ctx context.Context, ifaceName string, now time.Time) ([]device.ObservationInput, device.SourceRunStats, error) {
			obs, st, err := ssdpCli.Discover(ctx, ifaceName, now)
			return obs, device.SourceRunStats{
				PacketsReceived:   st.PacketsReceived,
				AcceptedRows:      st.Observations,
				RejectedLocations: st.RejectedLocations,
				CacheHits:         st.CacheHits,
			}, err
		},
		PTR: func(ctx context.Context, ifaceName string, ips []string, now time.Time) ([]device.ObservationInput, device.SourceRunStats, error) {
			obs, st, err := ptrCli.Discover(ctx, ifaceName, ips, now)
			return obs, device.SourceRunStats{
				QueriesSent:  st.QueriesSent,
				AcceptedRows: st.Observations,
			}, err
		},
		Traffic: func(ctx context.Context, window time.Duration, now time.Time) ([]device.ObservationInput, error) {
			return CollectTrafficSourceObservations(ctx, traffic, window, now)
		},
	}
}
