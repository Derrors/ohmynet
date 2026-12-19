package netx

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
)

// EgressInfo 描述选定的物理出口网卡及其 IPv4/IPv6 源地址与网关信息。
type EgressInfo struct {
	Interface          string       `json:"interface"`
	LinkIndex          int          `json:"link_index"`
	FallbackUplink     bool         `json:"fallback_uplink,omitempty"`
	FallbackUplinkKind string       `json:"fallback_uplink_kind,omitempty"`
	FallbackGateways   []netip.Addr `json:"fallback_gateways,omitempty"`
	IPv4               netip.Addr   `json:"ipv4,omitempty"`
	IPv4Prefix         int          `json:"ipv4_prefix,omitempty"`
	GatewayV4          netip.Addr   `json:"gateway_v4,omitempty"`
	IPv6               netip.Addr   `json:"ipv6,omitempty"`
	IPv6Prefix         int          `json:"ipv6_prefix,omitempty"`
	IPv6LinkLocal      netip.Addr   `json:"ipv6_link_local,omitempty"`
	GatewayV6          netip.Addr   `json:"gateway_v6,omitempty"`
	IPv6Addrs          []IPAddrInfo `json:"ipv6_addrs,omitempty"`
	AllIPv4            []IPAddrInfo `json:"all_ipv4,omitempty"`
	HardwareMAC        string       `json:"hardware_mac,omitempty"`
}

// tunnelOrAlwaysVirtualLinkTypes 集中维护在任何场景下均不得视为物理网卡的隧道/纯虚拟 netlink 类型，
// 由 IsVirtualLink、isTunnelOrLoopbackLink 与 isAlwaysVirtualLinkType 共用，避免多处类型表漂移。
// 覆盖内核自动创建的回退隧道（erspan/ip6erspan/ip6gretap/vti/vti6 等）及常见虚拟/容器数据面类型。
var tunnelOrAlwaysVirtualLinkTypes = map[string]bool{
	"tun":       true,
	"tuntap":    true,
	"loopback":  true,
	"dummy":     true,
	"wireguard": true,
	"vxlan":     true,
	"gre":       true,
	"gretap":    true,
	"ip6gre":    true,
	"ip6gretap": true,
	"erspan":    true,
	"ip6erspan": true,
	"sit":       true,
	"ip6tnl":    true,
	"ipip":      true,
	"vti":       true,
	"vti6":      true,
	"xfrm":      true,
	"ifb":       true,
	"nlmon":     true,
	"vrf":       true,
	"geneve":    true,
	"bareudp":   true,
	"gtp":       true,
	"macvtap":   true,
	"ipvtap":    true,
	"netkit":    true,
}

// containerUplinkLinkTypes 为容器/LXC 独立网络命名空间中允许在无非虚拟网卡时回退的上联口类型。
var containerUplinkLinkTypes = map[string]bool{
	"veth":    true,
	"macvlan": true,
	"ipvlan":  true,
}

// IsVirtualLink 判断网络接口是否为 TUN、回环、Docker、veth、bridge、macvlan、ipvlan、ovs-system 或隧道等虚拟网卡。
// 注意：Open vSwitch 内部端口（如承载宿主机局域网 IP 的 enp*-ovs）不视为虚拟隔离接口，仅排除内核数据面控制口 ovs-system。
func IsVirtualLink(lk LinkInfo) bool {
	if lk.IsTUN || lk.IsLoopback {
		return true
	}
	typ := strings.ToLower(strings.TrimSpace(lk.Type))
	if tunnelOrAlwaysVirtualLinkTypes[typ] || containerUplinkLinkTypes[typ] || typ == "bridge" {
		return true
	}
	name := strings.ToLower(strings.TrimSpace(lk.Name))
	if name == "" || name == "lo" || name == "ovs-system" {
		return true
	}
	for _, pfx := range []string{
		"docker", "br-", "veth", "virbr", "cni", "flannel", "calico",
		"utun", "tun", "wg", "tailscale", "podman", "kube-", "dummy",
	} {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}

// isTunnelOrLoopbackLink 判断接口是否为 TUN/TAP、WireGuard、内核回退隧道等隧道或回环/纯虚拟接口（在任何场景下均不得视为物理出口）。
func isTunnelOrLoopbackLink(lk LinkInfo) bool {
	if lk.IsTUN || lk.IsLoopback {
		return true
	}
	typ := strings.ToLower(strings.TrimSpace(lk.Type))
	if tunnelOrAlwaysVirtualLinkTypes[typ] {
		return true
	}
	name := strings.ToLower(strings.TrimSpace(lk.Name))
	if name == "" || name == "lo" || name == "ovs-system" {
		return true
	}
	for _, pfx := range []string{"utun", "tun", "wg", "tailscale"} {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}

// isContainerUplinkLink 判断接口是否为容器或 LXC 独立网络命名空间中的上联口（veth/macvlan/ipvlan）。
// 隧道接口（TUN/WireGuard 等）与网桥（docker0/br-* 等）在任何情况下都不属于此类。
func isContainerUplinkLink(lk LinkInfo) bool {
	if isTunnelOrLoopbackLink(lk) {
		return false
	}
	typ := strings.ToLower(strings.TrimSpace(lk.Type))
	if !containerUplinkLinkTypes[typ] {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(lk.Name))
	for _, pfx := range []string{
		"docker", "br-", "virbr", "cni", "flannel", "calico", "podman", "kube-", "dummy",
	} {
		if strings.HasPrefix(name, pfx) {
			return false
		}
	}
	return true
}

// ListPhysicalLinks 返回所有非虚拟的可用物理网卡列表（按名称排序，供设备发现使用）。
func ListPhysicalLinks(sys SysNet) ([]LinkInfo, error) {
	if sys == nil {
		return nil, fmt.Errorf("%w: sysnet is nil", ErrNoPhysicalEgress)
	}
	links, err := sys.Links()
	if err != nil {
		return nil, fmt.Errorf("list physical links: %w", err)
	}
	out := make([]LinkInfo, 0, len(links))
	for _, lk := range links {
		if IsVirtualLink(lk) || !lk.IsUp {
			continue
		}
		out = append(out, lk)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// SelectPhysicalEgress 从 main 路由表（254）中查找默认路由并排除 TUN 设备，
// 返回物理出口网卡、默认网关与优先源地址（IPv4 及稳定全局 IPv6）。
func SelectPhysicalEgress(sys SysNet) (*EgressInfo, error) {
	if sys == nil {
		return nil, fmt.Errorf("%w: sysnet is nil", ErrNoPhysicalEgress)
	}
	links, err := sys.Links()
	if err != nil {
		return nil, fmt.Errorf("select physical egress: %w", err)
	}

	linkByIdx, linkByName, hasNonVirtualLink := indexLinksByKey(links)

	v4Routes, err := sys.Routes(RouteTableMain, FamilyV4)
	if err != nil {
		return nil, fmt.Errorf("read main ipv4 routes: %w", err)
	}
	v6Routes, _ := sys.Routes(RouteTableMain, FamilyV6)

	v4Route, v4Link, hasV4 := pickDefaultRoute(v4Routes, linkByIdx, linkByName, false)
	v6Route, v6Link, hasV6 := pickDefaultRoute(v6Routes, linkByIdx, linkByName, false)
	fallbackUplink := false
	// 仅当当前网络命名空间内完全不存在任何非虚拟网卡（不看 UP/DOWN）时，
	// 才回退到持有默认路由的 veth/macvlan/ipvlan 上联口；宿主机只要存在物理口（哪怕断线）一律不回退。
	if !hasV4 && !hasV6 && !hasNonVirtualLink {
		v4Route, v4Link, hasV4 = pickDefaultRoute(v4Routes, linkByIdx, linkByName, true)
		v6Route, v6Link, hasV6 = pickDefaultRoute(v6Routes, linkByIdx, linkByName, true)
		fallbackUplink = hasV4 || hasV6
	}

	if !hasV4 && !hasV6 {
		return nil, ErrNoPhysicalEgress
	}

	egressLink := v4Link
	if !hasV4 {
		egressLink = v6Link
	}

	info := &EgressInfo{
		Interface:      egressLink.Name,
		LinkIndex:      egressLink.Index,
		FallbackUplink: fallbackUplink,
		HardwareMAC:    egressLink.HardwareAddr,
	}
	if fallbackUplink {
		info.FallbackUplinkKind = strings.ToLower(strings.TrimSpace(egressLink.Type))
	}
	if hasV4 && v4Route.Gw.IsValid() {
		info.GatewayV4 = v4Route.Gw
	}
	if hasV6 && v6Link.Name == egressLink.Name && v6Route.Gw.IsValid() {
		info.GatewayV6 = v6Route.Gw
	} else if hasV6 && !hasV4 && v6Route.Gw.IsValid() {
		info.GatewayV6 = v6Route.Gw
	}
	if fallbackUplink {
		info.FallbackGateways = collectFallbackGateways(egressLink, v4Routes, v6Routes, linkByIdx, linkByName)
	}

	addrs, err := sys.Addrs(egressLink.Name)
	if err != nil {
		return nil, fmt.Errorf("read addresses on %q: %w", egressLink.Name, err)
	}
	populateEgressAddresses(info, addrs, hasV4, v4Route)
	return info, nil
}

func indexLinksByKey(links []LinkInfo) (map[int]LinkInfo, map[string]LinkInfo, bool) {
	linkByIdx := make(map[int]LinkInfo, len(links))
	linkByName := make(map[string]LinkInfo, len(links))
	hasNonVirtualLink := false
	for _, lk := range links {
		linkByIdx[lk.Index] = lk
		linkByName[lk.Name] = lk
		if !IsVirtualLink(lk) {
			hasNonVirtualLink = true
		}
	}
	return linkByIdx, linkByName, hasNonVirtualLink
}

func resolveRouteLink(r RouteInfo, linkByIdx map[int]LinkInfo, linkByName map[string]LinkInfo) (LinkInfo, bool) {
	if r.LinkName != "" {
		if lk, ok := linkByName[r.LinkName]; ok {
			return lk, true
		}
	}
	if r.LinkIndex != 0 {
		if lk, ok := linkByIdx[r.LinkIndex]; ok {
			return lk, true
		}
	}
	return LinkInfo{}, false
}

func pickDefaultRoute(routes []RouteInfo, linkByIdx map[int]LinkInfo, linkByName map[string]LinkInfo, allowContainerUplink bool) (RouteInfo, LinkInfo, bool) {
	type candidate struct {
		route RouteInfo
		link  LinkInfo
	}
	cands := make([]candidate, 0, len(routes))
	for _, r := range routes {
		if !r.IsDefault {
			continue
		}
		if r.Table != 0 && r.Table != RouteTableMain {
			continue
		}
		lk, ok := resolveRouteLink(r, linkByIdx, linkByName)
		if !ok {
			continue
		}
		// 优先跳过虚拟网卡（宿主机上有物理/OVS 出口时始终选物理口）；
		// 若整个命名空间内无任何非虚拟默认路由（LXC/容器独立网络命名空间），
		// 二轮回退允许 veth/macvlan/ipvlan 上联口，但仍严格禁止 TUN/WireGuard/网桥。
		if IsVirtualLink(lk) {
			if !allowContainerUplink || !isContainerUplinkLink(lk) {
				continue
			}
		}
		cands = append(cands, candidate{route: r, link: lk})
	}
	if len(cands) == 0 {
		return RouteInfo{}, LinkInfo{}, false
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].route.Metric != cands[j].route.Metric {
			return cands[i].route.Metric < cands[j].route.Metric
		}
		if cands[i].link.Index != cands[j].link.Index {
			return cands[i].link.Index < cands[j].link.Index
		}
		return cands[i].link.Name < cands[j].link.Name
	})
	return cands[0].route, cands[0].link, true
}

func collectFallbackGateways(
	egressLink LinkInfo,
	v4Routes []RouteInfo,
	v6Routes []RouteInfo,
	linkByIdx map[int]LinkInfo,
	linkByName map[string]LinkInfo,
) []netip.Addr {
	gwSeen := make(map[netip.Addr]struct{}, 2)
	var gateways []netip.Addr
	collect := func(routes []RouteInfo) {
		for _, r := range routes {
			if !r.IsDefault || (r.Table != 0 && r.Table != RouteTableMain) || !r.Gw.IsValid() {
				continue
			}
			lk, ok := resolveRouteLink(r, linkByIdx, linkByName)
			if !ok {
				continue
			}
			if (egressLink.Name != "" && lk.Name != egressLink.Name) || (egressLink.Name == "" && lk.Index != egressLink.Index) {
				continue
			}
			gw := r.Gw.Unmap().WithZone("")
			if _, dup := gwSeen[gw]; !dup {
				gwSeen[gw] = struct{}{}
				gateways = append(gateways, gw)
			}
		}
	}
	collect(v4Routes)
	collect(v6Routes)
	sort.Slice(gateways, func(i, j int) bool {
		return gateways[i].Compare(gateways[j]) < 0
	})
	return gateways
}

func populateEgressAddresses(info *EgressInfo, addrs []IPAddrInfo, hasV4 bool, v4Route RouteInfo) {
	v4Candidates := make([]IPAddrInfo, 0, 2)
	v6All := make([]IPAddrInfo, 0, 4)
	for _, a := range addrs {
		if a.LinkName != "" && a.LinkName != info.Interface {
			continue
		}
		if !a.IP.IsValid() {
			continue
		}
		ip := a.IP.Unmap()
		a.IP = ip
		if ip.Is4() {
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || IsFakeIP(ip) {
				continue
			}
			v4Candidates = append(v4Candidates, a)
		} else if ip.Is6() {
			v6All = append(v6All, a)
		}
	}

	info.AllIPv4 = v4Candidates
	info.IPv6Addrs = v6All

	if len(v4Candidates) > 0 {
		chosen := v4Candidates[0]
		foundPref := false
		if hasV4 && v4Route.Src.IsValid() {
			for _, c := range v4Candidates {
				if c.IP == v4Route.Src.Unmap() {
					chosen = c
					foundPref = true
					break
				}
			}
		}
		if !foundPref {
			sort.Slice(v4Candidates, func(i, j int) bool {
				return v4Candidates[i].IP.Compare(v4Candidates[j].IP) < 0
			})
			chosen = v4Candidates[0]
		}
		info.IPv4 = chosen.IP
		info.IPv4Prefix = chosen.PrefixLen
	}

	if stableV6, ok := SelectStableGlobalIPv6(v6All, nil); ok {
		info.IPv6 = stableV6.IP
		info.IPv6Prefix = stableV6.PrefixLen
	}
	info.IPv6LinkLocal = pickIPv6LinkLocal(v6All)
}

// SelectPhysicalEgressForInterface 返回指定物理网卡（ifaceName 为空时回退默认物理出口）的源地址与网关信息。
func SelectPhysicalEgressForInterface(sys SysNet, ifaceName string) (*EgressInfo, error) {
	ifaceName = strings.TrimSpace(ifaceName)
	if ifaceName == "" {
		return SelectPhysicalEgress(sys)
	}
	if sys == nil {
		return nil, fmt.Errorf("%w: sysnet is nil", ErrNoPhysicalEgress)
	}
	links, err := sys.Links()
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	var target *LinkInfo
	for i := range links {
		if links[i].Name == ifaceName {
			target = &links[i]
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("%w: interface %q not found", ErrNoPhysicalEgress, ifaceName)
	}
	if IsVirtualLink(*target) {
		return nil, fmt.Errorf("%w: interface %q is a virtual/TUN interface", ErrNoPhysicalEgress, ifaceName)
	}

	info := &EgressInfo{
		Interface:   target.Name,
		LinkIndex:   target.Index,
		HardwareMAC: target.HardwareAddr,
	}

	if v4Routes, rErr := sys.Routes(RouteTableMain, FamilyV4); rErr == nil {
		for _, r := range v4Routes {
			if r.IsDefault && (r.LinkName == target.Name || r.LinkIndex == target.Index) && r.Gw.IsValid() {
				info.GatewayV4 = r.Gw.Unmap()
				break
			}
		}
	}
	if v6Routes, rErr := sys.Routes(RouteTableMain, FamilyV6); rErr == nil {
		for _, r := range v6Routes {
			if r.IsDefault && (r.LinkName == target.Name || r.LinkIndex == target.Index) && r.Gw.IsValid() {
				info.GatewayV6 = r.Gw.Unmap()
				break
			}
		}
	}

	addrs, err := sys.Addrs(target.Name)
	if err != nil {
		return nil, fmt.Errorf("read addresses on %q: %w", target.Name, err)
	}
	v4Candidates := make([]IPAddrInfo, 0, 2)
	v6All := make([]IPAddrInfo, 0, 4)
	for _, a := range addrs {
		if a.LinkName != "" && a.LinkName != target.Name {
			continue
		}
		if !a.IP.IsValid() {
			continue
		}
		ip := a.IP.Unmap()
		a.IP = ip
		if ip.Is4() {
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || IsFakeIP(ip) {
				continue
			}
			v4Candidates = append(v4Candidates, a)
		} else if ip.Is6() {
			v6All = append(v6All, a)
		}
	}
	info.AllIPv4 = v4Candidates
	info.IPv6Addrs = v6All
	if len(v4Candidates) > 0 {
		sort.Slice(v4Candidates, func(i, j int) bool {
			return v4Candidates[i].IP.Compare(v4Candidates[j].IP) < 0
		})
		info.IPv4 = v4Candidates[0].IP
		info.IPv4Prefix = v4Candidates[0].PrefixLen
	}
	if stableV6, ok := SelectStableGlobalIPv6(v6All, nil); ok {
		info.IPv6 = stableV6.IP
		info.IPv6Prefix = stableV6.PrefixLen
	}
	info.IPv6LinkLocal = pickIPv6LinkLocal(v6All)
	return info, nil
}

func pickIPv6LinkLocal(addrs []IPAddrInfo) netip.Addr {
	cands := make([]netip.Addr, 0, 2)
	for _, a := range addrs {
		ip := a.IP.Unmap()
		if !ip.IsValid() || !ip.Is6() || !ip.IsLinkLocalUnicast() {
			continue
		}
		if a.Flags&FlagIPv6Tentative != 0 {
			continue
		}
		cands = append(cands, ip)
	}
	if len(cands) == 0 {
		return netip.Addr{}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].Compare(cands[j]) < 0 })
	return cands[0]
}

// SelectStableGlobalIPv6 从地址列表中按确定性规则挑选首选稳定全局 IPv6 地址：
//  1. 排除非 IPv6、非全局单播、临时地址（IFA_F_TEMPORARY）、已弃用地址（IFA_F_DEPRECATED）和 ULA（fc00::/7）；
//  2. 若提供了 matchPrefix，则只保留落入该前缀内的地址；
//  3. 优先选择剩余有效时间（ValidLft / PreferedLft）最长的地址；
//  4. 有效期相同时按地址字节序升序排列，保证结果完全确定。
func SelectStableGlobalIPv6(addrs []IPAddrInfo, matchPrefix *netip.Prefix) (IPAddrInfo, bool) {
	candidates := make([]IPAddrInfo, 0, len(addrs))
	for _, a := range addrs {
		if !a.IP.IsValid() {
			continue
		}
		ip := a.IP.Unmap()
		if !ip.Is6() {
			continue
		}
		if a.Scope != ScopeGlobal {
			continue
		}
		if a.Temporary || a.Deprecated {
			continue
		}
		if a.Flags&FlagIPv6Tentative != 0 {
			continue
		}
		if !IsPublicGlobalIP(ip) {
			continue
		}
		if matchPrefix != nil && matchPrefix.IsValid() && !matchPrefix.Contains(ip) {
			continue
		}
		a.IP = ip
		candidates = append(candidates, a)
	}
	if len(candidates) == 0 {
		return IPAddrInfo{}, false
	}

	effectiveLifetime := func(a IPAddrInfo) uint64 {
		if a.Permanent && a.ValidLft <= 0 {
			return math.MaxUint32
		}
		if a.ValidLft < 0 {
			return math.MaxUint32
		}
		return uint64(a.ValidLft)
	}
	effectivePreferred := func(a IPAddrInfo) uint64 {
		if a.Permanent && a.PreferedLft <= 0 {
			return math.MaxUint32
		}
		if a.PreferedLft < 0 {
			return math.MaxUint32
		}
		return uint64(a.PreferedLft)
	}

	sort.Slice(candidates, func(i, j int) bool {
		li, lj := effectiveLifetime(candidates[i]), effectiveLifetime(candidates[j])
		if li != lj {
			return li > lj
		}
		pi, pj := effectivePreferred(candidates[i]), effectivePreferred(candidates[j])
		if pi != pj {
			return pi > pj
		}
		return candidates[i].IP.Compare(candidates[j].IP) < 0
	})

	return candidates[0], true
}
