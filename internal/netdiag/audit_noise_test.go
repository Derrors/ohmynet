package netdiag

import (
	"testing"

	"github.com/Derrors/ohmynet/internal/upnp"
)

func baseHealthyProfile() *Profile {
	return &Profile{
		NAT:        NATReport{Type: NATDoubleNAT, HasPublicIPv4: false},
		IPv6:       IPv6Report{Available: true, Prefix: "2001:db8:1::/64"},
		PublicIPv4: EchoSummary{Status: "ok", IP: "198.51.100.10"},
		Router:     upnp.RouterReport{Discovered: true, ConnectionStatus: "Connected"},
		TUN:        TUNReport{Present: true},
		DNS:        DNSReport{SystemStatus: DNSStatusHijacked, CustomHealthy: true},
	}
}

func TestShouldRecordRunAudit(t *testing.T) {
	t.Parallel()

	prev := baseHealthyProfile()

	// 1. 手动触发始终写审计。
	if rec, changed := shouldRecordRunAudit(TriggerManual, baseHealthyProfile(), prev); !rec || changed {
		t.Fatalf("manual trigger expected (true, false), got (%v, %v)", rec, changed)
	}

	// 2. 首次巡检（无历史）必须写审计。
	if rec, changed := shouldRecordRunAudit(TriggerScheduled, baseHealthyProfile(), nil); !rec || changed {
		t.Fatalf("first scheduled run expected (true, false), got (%v, %v)", rec, changed)
	}

	// 3. 例行定时巡检成功且状态无变化：跳过，避免淹没审计日志。
	if rec, changed := shouldRecordRunAudit(TriggerScheduled, baseHealthyProfile(), prev); rec || changed {
		t.Fatalf("unchanged scheduled run expected (false, false), got (%v, %v)", rec, changed)
	}

	// 4. 定时巡检出错：必须写审计。
	errProf := baseHealthyProfile()
	errProf.Error = "probe failed"
	if rec, _ := shouldRecordRunAudit(TriggerScheduled, errProf, prev); !rec {
		t.Fatalf("errored scheduled run must be audited")
	}

	// 5. 定时巡检检测到关键网络画像变化：必须写审计并标记 stateChanged=true。
	mutations := []struct {
		name   string
		mutate func(*Profile)
	}{
		{"nat_type", func(p *Profile) { p.NAT.Type = NATPublic }},
		{"has_public_ipv4", func(p *Profile) { p.NAT.HasPublicIPv4 = true }},
		{"ipv6_available", func(p *Profile) { p.IPv6.Available = false }},
		{"ipv6_prefix_changed", func(p *Profile) { p.IPv6.PrefixChanged = true }},
		{"public_ipv4_status", func(p *Profile) { p.PublicIPv4.Status = "unavailable" }},
		{"public_ipv4_ip", func(p *Profile) { p.PublicIPv4.IP = "203.0.113.20" }},
		{"router_discovered", func(p *Profile) { p.Router.Discovered = false }},
		{"router_conn_status", func(p *Profile) { p.Router.ConnectionStatus = "Disconnected" }},
		{"tun_present", func(p *Profile) { p.TUN.Present = false }},
		{"dns_system_status", func(p *Profile) { p.DNS.SystemStatus = DNSStatusFailed }},
		{"dns_custom_healthy", func(p *Profile) { p.DNS.CustomHealthy = false }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			cur := baseHealthyProfile()
			tc.mutate(cur)
			rec, changed := shouldRecordRunAudit(TriggerScheduled, cur, prev)
			if !rec || !changed {
				t.Fatalf("mutation %s expected (true, true), got (%v, %v)", tc.name, rec, changed)
			}
		})
	}
}
