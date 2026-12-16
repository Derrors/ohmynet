package netdiag

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/upnp"
)

type failingEgressSysNet struct {
	err error
}

func (f failingEgressSysNet) Links() ([]netx.LinkInfo, error)           { return nil, f.err }
func (f failingEgressSysNet) Addrs(string) ([]netx.IPAddrInfo, error)   { return nil, f.err }
func (f failingEgressSysNet) Routes(int, int) ([]netx.RouteInfo, error) { return nil, f.err }
func (f failingEgressSysNet) Rules(int) ([]netx.RuleInfo, error)        { return nil, nil }
func (f failingEgressSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{}, f.err
}
func (f failingEgressSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return nil, nil }

type noopUPnPClient struct{}

func (noopUPnPClient) DiscoverAndQuery(context.Context) (*upnp.RouterReport, error) {
	return &upnp.RouterReport{}, nil
}

func (noopUPnPClient) ExternalIPv4(context.Context) (netip.Addr, error) {
	return netip.Addr{}, nil
}

type noopEchoClient struct{}

func (noopEchoClient) QueryPublicIP(context.Context, int, []string, netip.Addr, netip.Addr, []string) EchoSummary {
	return EchoSummary{Status: EchoStatusUnavailable}
}

func TestRunProbeRedactsSystemDNSAndEgressErrors(t *testing.T) {
	const (
		probePass  = "NETDIAG_ERR_PW_88888"
		probeToken = "NETDIAG_ERR_TOK_99999"
	)
	netMgr := netx.NewManager(netx.Config{
		Sys: failingEgressSysNet{
			err: errors.New("netlink failed https://u:" + probePass + "@diag.example.com/egress?token=" + probeToken),
		},
	})
	eng := NewEngine(EngineConfig{
		NetMgr: netMgr,
		UPnP:   noopUPnPClient{},
		Echo:   noopEchoClient{},
		SystemDNSProber: func(context.Context, string) ([]netip.Addr, bool, error) {
			return nil, false, errors.New("resolver error https://dns:" + probePass + "@doh.example.com/dns-query?token=" + probeToken)
		},
	})

	prof := eng.RunProbe(context.Background(), Settings{
		DNSUpstreams: nil, // 不发任何出网 DNS 查询
	}, nil, nil, "test")

	if !strings.Contains(prof.Error, "«redacted:") || !strings.Contains(prof.DNS.SystemError, "«redacted:") {
		t.Fatalf("expected redacted markers in profile.Error=%q and SystemError=%q", prof.Error, prof.DNS.SystemError)
	}
	for _, s := range []string{probePass, probeToken} {
		if strings.Contains(prof.Error, s) {
			t.Fatalf("profile.Error leaked %q: %s", s, prof.Error)
		}
		if strings.Contains(prof.DNS.SystemError, s) {
			t.Fatalf("DNS.SystemError leaked %q: %s", s, prof.DNS.SystemError)
		}
	}

	foundRec := false
	for _, rec := range prof.Recommendations {
		if rec.Code == RecSystemDNSFailed {
			foundRec = true
			got := rec.Params["error"]
			if !strings.Contains(got, "«redacted:") {
				t.Fatalf("expected RecSystemDNSFailed params.error to contain redacted marker, got: %s", got)
			}
			for _, s := range []string{probePass, probeToken} {
				if strings.Contains(got, s) {
					t.Fatalf("RecSystemDNSFailed params.error leaked %q: %s", s, got)
				}
			}
		}
	}
	if !foundRec {
		t.Fatalf("expected RecSystemDNSFailed recommendation, got %+v", prof.Recommendations)
	}
}
