package netdiag

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	defaultDNSProbeHost = "example.com"
)

var tunProbeTargets = []struct {
	target string
	kind   string
}{
	{target: "223.5.5.5", kind: "unicast"},
	{target: "239.255.255.250", kind: "multicast"},
	{target: "224.0.0.251", kind: "multicast"},
}

// SystemDNSProber 封装系统解析器检测函数，默认使用 netx.ProbeSystemDNS，测试可注入假实现。
type SystemDNSProber func(ctx context.Context, host string) ([]netip.Addr, bool, error)

// Engine 执行一次完整的只读网络环境诊断并产出 Profile。
type Engine struct {
	netMgr          *netx.Manager
	upnp            UPnPClient
	echo            EchoClient
	systemDNSProber SystemDNSProber
	dnsProbeHost    string
	now             func() time.Time
}

// EngineConfig 配置诊断引擎依赖。
type EngineConfig struct {
	NetMgr          *netx.Manager
	UPnP            UPnPClient
	Echo            EchoClient
	SystemDNSProber SystemDNSProber
	DNSProbeHost    string
	Now             func() time.Time
}

// NewEngine 创建诊断引擎。
func NewEngine(cfg EngineConfig) *Engine {
	upnp := cfg.UPnP
	if upnp == nil {
		upnp = NewReadOnlyUPnPClient(cfg.NetMgr, nil)
	}
	echo := cfg.Echo
	if echo == nil {
		echo = NewMultiSourceEchoClient(cfg.NetMgr)
	}
	sysDNS := cfg.SystemDNSProber
	if sysDNS == nil {
		sysDNS = netx.ProbeSystemDNS
	}
	host := cfg.DNSProbeHost
	if host == "" {
		host = defaultDNSProbeHost
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Engine{
		netMgr:          cfg.NetMgr,
		upnp:            upnp,
		echo:            echo,
		systemDNSProber: sysDNS,
		dnsProbeHost:    host,
		now:             nowFn,
	}
}

// RunProbe 执行全部只读检查项，并与上一次报告的 IPv6 前缀对比。
func (e *Engine) RunProbe(ctx context.Context, cfg Settings, settingsWarns []string, prev *Profile, trigger string) *Profile {
	started := e.now().UTC()
	profile := &Profile{
		GeneratedAt: started,
		Trigger:     trigger,
		Warnings:    append([]string(nil), settingsWarns...),
	}

	// 1. 物理出口网卡（main 表排除 TUN）
	egress, egressErr := e.netMgr.PhysicalEgress()
	if egressErr != nil {
		cleanErr := redact.TextWithKey(nil, egressErr.Error())
		profile.Egress.Error = cleanErr
		profile.Error = cleanErr
	} else {
		profile.Egress = EgressReport{
			Interface:  egress.Interface,
			IPv4Prefix: egress.IPv4Prefix,
			IPv6Prefix: egress.IPv6Prefix,
		}
		if egress.IPv4.IsValid() {
			profile.Egress.IPv4 = egress.IPv4.String()
		}
		if egress.GatewayV4.IsValid() {
			profile.Egress.GatewayV4 = egress.GatewayV4.String()
		}
		if egress.IPv6.IsValid() {
			profile.Egress.IPv6 = egress.IPv6.String()
		}
		if egress.GatewayV6.IsValid() {
			profile.Egress.GatewayV6 = egress.GatewayV6.String()
		}
	}

	var srcV4, srcV6 netip.Addr
	physicalIf := ""
	if egress != nil {
		srcV4 = egress.IPv4
		srcV6 = egress.IPv6
		physicalIf = egress.Interface
	}

	// 2. TUN 干扰判定（基于内核 RTM_GETROUTE，而非比较回显 IP）
	profile.TUN = e.probeTUN(physicalIf, srcV4)

	// 3. 路由器 SSDP + 只读 UPnP IGD
	if e.upnp != nil {
		routerRep, err := e.upnp.DiscoverAndQuery(ctx)
		if err != nil {
			profile.Router = RouterReport{
				Discovered: false,
				Error:      err.Error(),
			}
		} else if routerRep != nil {
			profile.Router = *routerRep
		}
	}

	// 4. 多源公网 IPv4 回显（绑定物理 IPv4 源地址 + 自建 DNS）
	if srcV4.IsValid() || len(cfg.EchoSourcesV4) > 0 {
		profile.PublicIPv4 = e.echo.QueryPublicIP(ctx, netx.FamilyV4, cfg.EchoSourcesV4, srcV4, srcV6, cfg.DNSUpstreams)
	} else {
		profile.PublicIPv4 = EchoSummary{Status: EchoStatusUnavailable}
	}

	// 5. NAT 类型判定
	profile.NAT = classifyNAT(profile.Router, profile.PublicIPv4)

	// 6. IPv6 检查 + 绑定稳定 IPv6 源地址的回显 + 前缀变化对比
	profile.IPv6 = e.probeIPv6(ctx, egress, cfg, prev)

	// 7. 系统 DNS fake-ip 劫持与自建解析器检测
	profile.DNS = e.probeDNS(ctx, cfg.DNSUpstreams, srcV4, srcV6)

	// 8. 暴露路径与规则引擎建议
	profile.ExposurePaths = evaluateExposurePaths(profile)
	profile.Recommendations = evaluateRecommendations(profile, settingsWarns)
	profile.DurationMS = e.now().UTC().Sub(started).Milliseconds()
	if profile.DurationMS < 0 {
		profile.DurationMS = 0
	}
	return profile
}

func (e *Engine) probeTUN(physicalIf string, srcV4 netip.Addr) TUNReport {
	sys := e.netMgr.Sys()
	rep := TUNReport{}
	if sys == nil {
		return rep
	}

	tunSet := make(map[string]bool)
	if links, err := sys.Links(); err == nil {
		for _, lk := range links {
			if lk.IsTUN {
				tunSet[lk.Name] = true
				rep.Interfaces = append(rep.Interfaces, lk.Name)
			}
		}
		sort.Strings(rep.Interfaces)
		rep.Present = len(rep.Interfaces) > 0
	}

	if rules, err := sys.Rules(netx.FamilyV4); err == nil {
		rep.PolicyRuleCount = len(rules)
		rep.PolicyRules = rules
	}

	if !srcV4.IsValid() {
		return rep
	}

	allHijackedRestored := true
	sawAnyHijack := false
	for _, pt := range tunProbeTargets {
		dst := netip.MustParseAddr(pt.target)
		check := TUNRouteCheck{
			Target: pt.target,
			Kind:   pt.kind,
		}
		unbound, uErr := sys.RouteGet(dst, netip.Addr{})
		bound, bErr := sys.RouteGet(dst, srcV4)
		if uErr != nil {
			check.Error = uErr.Error()
		} else {
			check.UnboundDev = unbound.LinkName
		}
		if bErr != nil {
			if check.Error != "" {
				check.Error += "; "
			}
			check.Error += bErr.Error()
		} else {
			check.BoundDev = bound.LinkName
		}

		if check.UnboundDev != "" && tunSet[check.UnboundDev] {
			check.HijackedWhenUnbound = true
			sawAnyHijack = true
			if pt.kind == "unicast" {
				rep.HijacksUnicast = true
			} else {
				rep.HijacksMulticast = true
			}
		}
		if check.BoundDev != "" && !tunSet[check.BoundDev] && (physicalIf == "" || check.BoundDev == physicalIf) {
			check.RestoredWhenBound = true
		} else if check.HijackedWhenUnbound {
			allHijackedRestored = false
		}
		rep.RouteChecks = append(rep.RouteChecks, check)
	}

	if sawAnyHijack {
		rep.BoundRestoresPhysical = allHijackedRestored
	} else {
		rep.BoundRestoresPhysical = true
	}
	return rep
}

func classifyNAT(router RouterReport, echoV4 EchoSummary) NATReport {
	if !router.Discovered {
		reason := "UPnP IGD not discovered on LAN"
		if router.Error != "" {
			reason = router.Error
		}
		return NATReport{
			Type:          NATUnknown,
			HasPublicIPv4: false,
			Basis:         "upnp_unavailable",
			Detail:        reason,
		}
	}
	if !router.IsDefaultGateway {
		return NATReport{
			Type:          NATUnknown,
			HasPublicIPv4: false,
			Basis:         "upnp_not_default_gateway",
			Detail:        fmt.Sprintf("Discovered UPnP IGD (%s) is not the default gateway; excluded from NAT classification", router.SenderIP),
		}
	}

	wanIP, err := netip.ParseAddr(router.WANIPv4)
	if err != nil {
		return NATReport{
			Type:          NATUnknown,
			HasPublicIPv4: false,
			Basis:         "wan_ip_unavailable",
			Detail:        "UPnP router did not return a valid WAN IPv4 address",
		}
	}
	wanIP = wanIP.Unmap()

	if netx.IsPrivateIPv4(wanIP) {
		return NATReport{
			Type:          NATDoubleNAT,
			HasPublicIPv4: false,
			Basis:         "wan_private_rfc1918",
			Detail:        fmt.Sprintf("Router WAN address %s is in RFC 1918 private space (behind upstream ONT/router NAT)", wanIP),
		}
	}
	if netx.IsCGNAT(wanIP) {
		return NATReport{
			Type:          NATCGNAT,
			HasPublicIPv4: false,
			Basis:         "wan_cgnat_100_64",
			Detail:        fmt.Sprintf("Router WAN address %s is in RFC 6598 CGNAT space (100.64.0.0/10)", wanIP),
		}
	}

	if echoV4.Status == EchoStatusInconsistent {
		return NATReport{
			Type:          NATUnknown,
			HasPublicIPv4: false,
			Basis:         "echo_inconsistent",
			Detail:        "Public IPv4 echo sources returned inconsistent addresses; cannot confirm public IPv4 match",
		}
	}
	if echoV4.Status != EchoStatusOK || echoV4.IP == "" {
		return NATReport{
			Type:          NATUnknown,
			HasPublicIPv4: false,
			Basis:         "echo_unavailable",
			Detail:        "Public IPv4 echo consensus unavailable; cannot compare router WAN IP with public egress",
		}
	}

	pubIP, err := netip.ParseAddr(echoV4.IP)
	if err != nil {
		return NATReport{
			Type:          NATUnknown,
			HasPublicIPv4: false,
			Basis:         "echo_unavailable",
			Detail:        "Invalid consensus public IPv4 address",
		}
	}
	pubIP = pubIP.Unmap()

	if wanIP == pubIP && netx.IsPublicGlobalIP(wanIP) {
		return NATReport{
			Type:          NATPublic,
			HasPublicIPv4: true,
			Basis:         "wan_matches_public_ipv4",
			Detail:        fmt.Sprintf("Router WAN IPv4 %s matches public egress IPv4", wanIP),
		}
	}

	return NATReport{
		Type:          NATDoubleNAT,
		HasPublicIPv4: false,
		Basis:         "wan_differs_from_public_ipv4",
		Detail:        fmt.Sprintf("Router WAN IPv4 %s differs from public egress IPv4 %s", wanIP, pubIP),
	}
}

func (e *Engine) probeIPv6(ctx context.Context, egress *netx.EgressInfo, cfg Settings, prev *Profile) IPv6Report {
	rep := IPv6Report{
		Echo: EchoSummary{Status: EchoStatusUnavailable},
	}
	if egress == nil {
		return rep
	}

	selected, hasStable := netx.SelectStableGlobalIPv6(egress.IPv6Addrs, nil)
	for _, a := range egress.IPv6Addrs {
		if !a.IP.IsValid() || !a.IP.Is6() {
			continue
		}
		if a.Scope != netx.ScopeGlobal {
			continue
		}
		rep.Addresses = append(rep.Addresses, IPv6AddrReport{
			Address:     a.IP.String(),
			PrefixLen:   a.PrefixLen,
			Scope:       a.Scope,
			Temporary:   a.Temporary,
			Deprecated:  a.Deprecated,
			Permanent:   a.Permanent,
			ULA:         netx.IsULA(a.IP),
			PreferedLft: a.PreferedLft,
			ValidLft:    a.ValidLft,
			Selected:    hasStable && a.IP == selected.IP,
		})
	}

	if !hasStable {
		return rep
	}

	rep.Available = true
	rep.PreferredStable = selected.IP.String()
	plen := selected.PrefixLen
	if plen <= 0 || plen > 128 {
		plen = 64
	}
	rep.PrefixLength = plen
	rep.Prefix = netip.PrefixFrom(selected.IP, plen).Masked().String()

	// 绑定稳定全局 IPv6 源地址（绝不使用临时地址）验证公网 IPv6 出口。
	// 查询 IPv4 DNS 上游的 AAAA 记录时自动绑定物理 IPv4 源地址。
	if len(cfg.EchoSourcesV6) > 0 {
		rep.Echo = e.echo.QueryPublicIP(ctx, netx.FamilyV6, cfg.EchoSourcesV6, egress.IPv4, selected.IP, cfg.DNSUpstreams)
		if rep.Echo.Status == EchoStatusOK && rep.Echo.IP == rep.PreferredStable {
			rep.EgressMatchesLocal = true
		}
	}

	if prev != nil && prev.IPv6.Prefix != "" && rep.Prefix != "" && prev.IPv6.Prefix != rep.Prefix {
		rep.PrefixChanged = true
		rep.PreviousPrefix = prev.IPv6.Prefix
	}

	return rep
}

func (e *Engine) probeDNS(ctx context.Context, upstreams []string, srcV4, srcV6 netip.Addr) DNSReport {
	rep := DNSReport{
		ProbeHost:       e.dnsProbeHost,
		SystemStatus:    DNSStatusFailed,
		CustomUpstreams: append([]string(nil), upstreams...),
	}

	// 1. 探测系统默认解析器（三态：hijacked / ok / failed）
	if e.systemDNSProber != nil {
		sysIPs, hijacked, err := e.systemDNSProber(ctx, e.dnsProbeHost)
		if err != nil {
			rep.SystemStatus = DNSStatusFailed
			rep.SystemError = redact.TextWithKey(nil, err.Error())
			rep.SystemFakeIPHijacked = false
		} else {
			for _, ip := range sysIPs {
				rep.SystemIPs = append(rep.SystemIPs, ip.String())
			}
			switch {
			case hijacked:
				rep.SystemStatus = DNSStatusHijacked
				rep.SystemFakeIPHijacked = true
			case len(sysIPs) > 0:
				rep.SystemStatus = DNSStatusOK
				rep.SystemFakeIPHijacked = false
			default:
				rep.SystemStatus = DNSStatusFailed
				rep.SystemError = "system resolver returned no IP addresses"
				rep.SystemFakeIPHijacked = false
			}
		}
	} else {
		rep.SystemStatus = DNSStatusFailed
		rep.SystemError = "system DNS prober not configured"
	}

	// 2. 验证自建公共 DNS 解析器（绑定物理出口源地址）返回真实公网地址
	res := netx.NewResolver(upstreams, srcV4, srcV6, 4*time.Second, e.netMgr.Tracer())
	customIPs, err := res.LookupIP(ctx, e.dnsProbeHost, netx.FamilyV4)
	if err != nil {
		rep.CustomError = err.Error()
		rep.CustomHealthy = false
	} else {
		for _, ip := range customIPs {
			rep.CustomIPs = append(rep.CustomIPs, ip.String())
		}
		rep.CustomHealthy = len(customIPs) > 0
	}
	return rep
}

func evaluateExposurePaths(p *Profile) []ExposurePath {
	paths := make([]ExposurePath, 0, 3)

	// 1. ipv6_direct
	switch {
	case p.IPv6.Available && p.IPv6.EgressMatchesLocal:
		paths = append(paths, ExposurePath{
			Path:       PathIPv6Direct,
			Available:  true,
			ReasonCode: "ipv6_direct_available",
			Reason:     "Host has a stable global IPv6 address matching public IPv6 egress",
		})
	case p.IPv6.Available && !p.IPv6.EgressMatchesLocal:
		paths = append(paths, ExposurePath{
			Path:       PathIPv6Direct,
			Available:  false,
			ReasonCode: "ipv6_egress_unverified",
			Reason:     "Global IPv6 address exists locally, but IPv6 echo did not confirm matching public egress",
		})
	default:
		paths = append(paths, ExposurePath{
			Path:       PathIPv6Direct,
			Available:  false,
			ReasonCode: "ipv6_unavailable",
			Reason:     "No usable global non-temporary IPv6 address found on physical interface",
		})
	}

	// 2. frp（总是可用）
	paths = append(paths, ExposurePath{
		Path:       PathFRP,
		Available:  true,
		ReasonCode: "frp_always_available",
		Reason:     "Outbound tunnel via public VPS frps works regardless of NAT or carrier IPv4 restrictions",
	})

	// 3. port_forward（只在有公网 IPv4 且非双重 NAT 时可用）
	switch {
	case p.NAT.HasPublicIPv4 && p.NAT.Type == NATPublic:
		paths = append(paths, ExposurePath{
			Path:       PathPortForward,
			Available:  true,
			ReasonCode: "port_forward_available",
			Reason:     "Router WAN holds a direct public IPv4 address without double NAT",
		})
	case p.NAT.Type == NATDoubleNAT:
		paths = append(paths, ExposurePath{
			Path:       PathPortForward,
			Available:  false,
			ReasonCode: "port_forward_double_nat",
			Reason:     "Double NAT detected: router WAN has a private address behind the upstream ONT",
		})
	case p.NAT.Type == NATCGNAT:
		paths = append(paths, ExposurePath{
			Path:       PathPortForward,
			Available:  false,
			ReasonCode: "port_forward_cgnat",
			Reason:     "Carrier-grade NAT (100.64.0.0/10) blocks inbound IPv4 port forwarding",
		})
	default:
		paths = append(paths, ExposurePath{
			Path:       PathPortForward,
			Available:  false,
			ReasonCode: "port_forward_nat_unknown",
			Reason:     "Cannot confirm direct public IPv4 on router WAN",
		})
	}

	return paths
}

func evaluateRecommendations(p *Profile, settingsWarns []string) []Recommendation {
	recs := make([]Recommendation, 0, 8)

	if p.NAT.Type == NATDoubleNAT {
		recs = append(recs, Recommendation{
			Code:     RecDoubleNATBridgeONT,
			Severity: SeverityAction,
		})
		recs = append(recs, Recommendation{
			Code:     RecNoPublicIPv4Contact,
			Severity: SeverityInfo,
		})
	} else if p.NAT.Type == NATCGNAT {
		recs = append(recs, Recommendation{
			Code:     RecCGNATContactISP,
			Severity: SeverityAction,
		})
		recs = append(recs, Recommendation{
			Code:     RecNoPublicIPv4Contact,
			Severity: SeverityInfo,
		})
	}

	if p.TUN.HijacksMulticast {
		recs = append(recs, Recommendation{
			Code:     RecTUNHijacksMulticast,
			Severity: SeverityWarn,
			Params:   map[string]string{"interfaces": joinStrings(p.TUN.Interfaces)},
		})
	}
	if p.TUN.HijacksUnicast {
		recs = append(recs, Recommendation{
			Code:     RecTUNHijacksUnicast,
			Severity: SeverityWarn,
			Params:   map[string]string{"interfaces": joinStrings(p.TUN.Interfaces)},
		})
	}

	if p.DNS.SystemStatus == DNSStatusHijacked || p.DNS.SystemFakeIPHijacked {
		recs = append(recs, Recommendation{
			Code:     RecDNSFakeIPDetected,
			Severity: SeverityWarn,
		})
	} else if p.DNS.SystemStatus == DNSStatusFailed {
		recs = append(recs, Recommendation{
			Code:     RecSystemDNSFailed,
			Severity: SeverityInfo,
			Params:   map[string]string{"error": p.DNS.SystemError},
		})
	}
	if !p.DNS.CustomHealthy {
		recs = append(recs, Recommendation{
			Code:     RecCustomDNSUnhealthy,
			Severity: SeverityAction,
		})
	}

	if p.PublicIPv4.Status == EchoStatusInconsistent {
		recs = append(recs, Recommendation{
			Code:     RecEchoInconsistent,
			Severity: SeverityWarn,
		})
	}

	if !p.Router.Discovered {
		recs = append(recs, Recommendation{
			Code:     RecUPnPUnavailable,
			Severity: SeverityInfo,
		})
	} else if !p.Router.IsDefaultGateway {
		recs = append(recs, Recommendation{
			Code:     RecUPnPNotDefaultGateway,
			Severity: SeverityWarn,
			Params:   map[string]string{"sender": p.Router.SenderIP},
		})
	}

	if !p.IPv6.Available {
		recs = append(recs, Recommendation{
			Code:     RecNoIPv6CheckRouter,
			Severity: SeverityInfo,
		})
	} else if !p.IPv6.EgressMatchesLocal {
		recs = append(recs, Recommendation{
			Code:     RecIPv6EgressMismatch,
			Severity: SeverityWarn,
		})
	}

	if p.IPv6.PrefixChanged {
		recs = append(recs, Recommendation{
			Code:     RecIPv6PrefixChanged,
			Severity: SeverityInfo,
			Params: map[string]string{
				"previous": p.IPv6.PreviousPrefix,
				"current":  p.IPv6.Prefix,
			},
		})
	}

	if len(settingsWarns) > 0 {
		recs = append(recs, Recommendation{
			Code:     RecPlaintextEchoSettings,
			Severity: SeverityWarn,
		})
	}

	return recs
}

func joinStrings(xs []string) string {
	if len(xs) == 0 {
		return ""
	}
	out := xs[0]
	for i := 1; i < len(xs); i++ {
		out += "," + xs[i]
	}
	return out
}
