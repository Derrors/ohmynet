//go:build linux

package netx

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// LinuxSysNet 基于 netlink、/sys/class/net 与 /proc/net/if_inet6 读取真实宿主机网络信息。
type LinuxSysNet struct {
	sysNetRoot string
}

// NewLinuxSysNet 创建 Linux 系统网络读取实现。
func NewLinuxSysNet() *LinuxSysNet {
	return &LinuxSysNet{}
}

// NewLinuxSysNetWithRoot 创建指定 sysfs 根目录的 LinuxSysNet（主要用于测试覆盖 sysfs 拓扑与不可读路径）。
func NewLinuxSysNetWithRoot(sysNetRoot string) *LinuxSysNet {
	return &LinuxSysNet{sysNetRoot: strings.TrimSpace(sysNetRoot)}
}

func (l *LinuxSysNet) sysRoot() string {
	if l != nil && strings.TrimSpace(l.sysNetRoot) != "" {
		return l.sysNetRoot
	}
	return "/sys/class/net"
}

func isTUNInterface(sysNetRoot string, link netlink.Link) bool {
	if link == nil {
		return false
	}
	name := link.Attrs().Name
	if name != "" {
		if _, err := os.Stat(filepath.Join(sysNetRoot, name, "tun_flags")); err == nil {
			return true
		}
	}
	t := strings.ToLower(link.Type())
	return t == "tun" || t == "tuntap"
}

// Links 读取全部网络接口及其 TUN、硬件设备与网桥/下层拓扑标识。
// 当 sysfs 根目录不可读/为空或接口拓扑目录读取返回非 ENOENT 错误时，不阻断 netlink 列表返回
// （确保物理出口选择、设备发现与链路诊断不受影响），而是为受影响接口置位 TopologyUnreliable，
// 由 /sub 局域网直连判定单独消费并整体闭环拒绝。
func (l *LinuxSysNet) Links() ([]LinkInfo, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	sysRoot := l.sysRoot()
	rootEntries, rootErr := os.ReadDir(sysRoot)
	sysfsUnavailable := rootErr != nil || len(rootEntries) == 0

	out := make([]LinkInfo, 0, len(links))
	for _, lk := range links {
		attrs := lk.Attrs()
		item := LinkInfo{
			Index:        attrs.Index,
			Name:         attrs.Name,
			Type:         lk.Type(),
			HardwareAddr: attrs.HardwareAddr.String(),
			IsTUN:        isTUNInterface(sysRoot, lk),
			IsUp:         attrs.Flags&net.FlagUp != 0,
			IsLoopback:   attrs.Flags&net.FlagLoopback != 0,
			MasterIndex:  attrs.MasterIndex,
		}
		if sysfsUnavailable {
			item.TopologyUnreliable = true
		} else {
			hasDev, brPorts, lowerLinks, topoErr := InspectSysfsLinkTopology(sysRoot, attrs.Name)
			if topoErr != nil {
				if errors.Is(topoErr, os.ErrNotExist) {
					// 接口在 netlink 枚举与 sysfs 读取之间瞬时消失时跳过该条目，避免单接口抖动误报。
					continue
				}
				item.TopologyUnreliable = true
			} else {
				phys := hasDev
				item.BridgePorts = brPorts
				item.LowerLinks = lowerLinks
				item.PhysicalDevice = &phys
			}
		}
		out = append(out, item)
	}
	return out, nil
}

// Addrs 读取指定网卡（或全部网卡）的 IPv4 与 IPv6 地址。
// IPv6 地址结合 /proc/net/if_inet6 的标志/前缀长度与 netlink 的有效期信息。
func (l *LinuxSysNet) Addrs(linkName string) ([]IPAddrInfo, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("list links for addrs: %w", err)
	}

	linkByIndex := make(map[int]string, len(links))
	var targetLink netlink.Link
	for _, lk := range links {
		attrs := lk.Attrs()
		linkByIndex[attrs.Index] = attrs.Name
		if linkName != "" && attrs.Name == linkName {
			targetLink = lk
		}
	}

	var procV6 []IPAddrInfo
	if f, err := os.Open("/proc/net/if_inet6"); err == nil {
		parsed, parseErr := ParseProcIfInet6(f)
		_ = f.Close()
		if parseErr == nil {
			procV6 = parsed
		}
	}

	type v6Key struct {
		link string
		ip   netip.Addr
	}
	procMap := make(map[v6Key]IPAddrInfo, len(procV6))
	for _, item := range procV6 {
		procMap[v6Key{link: item.LinkName, ip: item.IP}] = item
	}

	var nlAddrs []netlink.Addr
	if linkName == "" {
		nlAddrs, err = netlink.AddrList(nil, netlink.FAMILY_ALL)
		if err != nil {
			return nil, fmt.Errorf("list all addrs: %w", err)
		}
	} else if targetLink != nil {
		nlAddrs, err = netlink.AddrList(targetLink, netlink.FAMILY_ALL)
		if err != nil {
			return nil, fmt.Errorf("list addrs for link %q: %w", linkName, err)
		}
	}

	out := make([]IPAddrInfo, 0, len(nlAddrs)+len(procV6))
	seenV6 := make(map[v6Key]bool, len(procV6))

	for _, a := range nlAddrs {
		if a.IPNet == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(a.IPNet.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		linkIdx := a.LinkIndex
		if targetLink != nil && linkIdx == 0 {
			linkIdx = targetLink.Attrs().Index
		}
		name := linkByIndex[linkIdx]
		if linkName != "" && name == "" {
			name = linkName
		}
		ones, _ := a.IPNet.Mask.Size()
		flags := uint32(a.Flags)
		info := IPAddrInfo{
			LinkIndex:   linkIdx,
			LinkName:    name,
			IP:          ip,
			PrefixLen:   ones,
			Scope:       a.Scope,
			Flags:       flags,
			Temporary:   flags&FlagIPv6Temporary != 0,
			Deprecated:  flags&FlagIPv6Deprecated != 0,
			Permanent:   flags&FlagIPv6Permanent != 0,
			PreferedLft: a.PreferedLft,
			ValidLft:    a.ValidLft,
		}
		if ip.Is6() {
			k := v6Key{link: name, ip: ip}
			if pInfo, ok := procMap[k]; ok {
				info.Flags |= pInfo.Flags
				info.Temporary = info.Temporary || pInfo.Temporary
				info.Deprecated = info.Deprecated || pInfo.Deprecated
				info.Permanent = info.Permanent || pInfo.Permanent
				if info.PrefixLen == 0 {
					info.PrefixLen = pInfo.PrefixLen
				}
				info.Scope = pInfo.Scope
			}
			seenV6[k] = true
		}
		out = append(out, info)
	}

	for _, item := range procV6 {
		if linkName != "" && item.LinkName != linkName {
			continue
		}
		k := v6Key{link: item.LinkName, ip: item.IP}
		if !seenV6[k] {
			out = append(out, item)
		}
	}

	return out, nil
}

// convertNetlinkRoute 将 netlink.Route 展开为一条或多条 RouteInfo。
// 对于 ECMP/多路径路由（MultiPath 非空），将每个有效下一跳各自展开为独立 RouteInfo，
// 以便出口选择与容器回退网关集合完整覆盖全部下一跳。
func convertNetlinkRoute(r netlink.Route, linkNames map[int]string) []RouteInfo {
	base := RouteInfo{
		Table:    r.Table,
		Family:   fromNetlinkFamily(r.Family),
		Metric:   r.Priority,
		Protocol: int(r.Protocol),
	}
	if r.Dst == nil {
		base.IsDefault = true
	} else if p, ok := ipNetToPrefix(r.Dst); ok {
		base.Dst = p
		if p.Bits() == 0 {
			base.IsDefault = true
		}
	}
	if src, ok := ipToAddr(r.Src); ok {
		base.Src = src
	}

	if len(r.MultiPath) > 0 {
		out := make([]RouteInfo, 0, len(r.MultiPath))
		for _, nh := range r.MultiPath {
			if nh == nil {
				continue
			}
			ri := base
			ri.LinkIndex = nh.LinkIndex
			ri.LinkName = linkNames[nh.LinkIndex]
			if gw, ok := ipToAddr(nh.Gw); ok {
				ri.Gw = gw
			}
			out = append(out, ri)
		}
		if len(out) > 0 {
			return out
		}
	}

	base.LinkIndex = r.LinkIndex
	base.LinkName = linkNames[r.LinkIndex]
	if gw, ok := ipToAddr(r.Gw); ok {
		base.Gw = gw
	}
	return []RouteInfo{base}
}

// Routes 读取指定路由表和地址族的路由项（含 MultiPath 多下一跳展开）。
func (l *LinuxSysNet) Routes(table int, family int) ([]RouteInfo, error) {
	nlFamily := toNetlinkFamily(family)
	filter := &netlink.Route{Table: table}
	mask := uint64(0)
	if table > 0 {
		mask |= netlink.RT_FILTER_TABLE
	}

	routes, err := netlink.RouteListFiltered(nlFamily, filter, mask)
	if err != nil {
		return nil, fmt.Errorf("list routes table=%d family=%d: %w", table, family, err)
	}

	linkNames := l.linkIndexMap()
	out := make([]RouteInfo, 0, len(routes))
	for _, r := range routes {
		out = append(out, convertNetlinkRoute(r, linkNames)...)
	}
	return out, nil
}

// Rules 读取 Linux 策略路由规则。
func (l *LinuxSysNet) Rules(family int) ([]RuleInfo, error) {
	nlFamily := toNetlinkFamily(family)
	rules, err := netlink.RuleListFiltered(nlFamily, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("list policy rules family=%d: %w", family, err)
	}
	out := make([]RuleInfo, 0, len(rules))
	for _, r := range rules {
		info := RuleInfo{
			Family:   fromNetlinkFamily(r.Family),
			Priority: r.Priority,
			Table:    r.Table,
			IifName:  r.IifName,
			OifName:  r.OifName,
		}
		if r.Src != nil {
			if p, ok := ipNetToPrefix(r.Src); ok {
				info.Src = p
			}
		}
		if r.Dst != nil {
			if p, ok := ipNetToPrefix(r.Dst); ok {
				info.Dst = p
			}
		}
		out = append(out, info)
	}
	return out, nil
}

// RouteGet 调用内核 RTM_GETROUTE 查询到达目标地址的出口网卡（可选指定源地址）。
func (l *LinuxSysNet) RouteGet(dst netip.Addr, src netip.Addr) (RouteLookupResult, error) {
	if !dst.IsValid() {
		return RouteLookupResult{}, fmt.Errorf("invalid destination address")
	}
	dstIP := net.IP(dst.AsSlice())
	var (
		routes []netlink.Route
		err    error
	)
	if src.IsValid() {
		routes, err = netlink.RouteGetWithOptions(dstIP, &netlink.RouteGetOptions{
			SrcAddr: net.IP(src.AsSlice()),
		})
	} else {
		routes, err = netlink.RouteGet(dstIP)
	}
	if err != nil {
		return RouteLookupResult{}, fmt.Errorf("route get dst=%s src=%s: %w", dst, src, err)
	}
	if len(routes) == 0 {
		return RouteLookupResult{}, fmt.Errorf("route get dst=%s src=%s: no route returned", dst, src)
	}

	r := routes[0]
	linkNames := l.linkIndexMap()
	res := RouteLookupResult{
		LinkIndex: r.LinkIndex,
		LinkName:  linkNames[r.LinkIndex],
		Table:     r.Table,
	}
	if gw, ok := ipToAddr(r.Gw); ok {
		res.Gw = gw
	}
	if s, ok := ipToAddr(r.Src); ok {
		res.Src = s
	}
	return res, nil
}

// Neighbors 读取 ARP/NDP 邻居表。
func (l *LinuxSysNet) Neighbors(linkName string, family int) ([]NeighInfo, error) {
	linkIndex := 0
	linkNames := l.linkIndexMap()
	if linkName != "" {
		lk, err := netlink.LinkByName(linkName)
		if err != nil {
			return nil, fmt.Errorf("find link %q: %w", linkName, err)
		}
		linkIndex = lk.Attrs().Index
	}

	neighs, err := netlink.NeighList(linkIndex, toNetlinkFamily(family))
	if err != nil {
		return nil, fmt.Errorf("list neighbors link=%q family=%d: %w", linkName, family, err)
	}

	out := make([]NeighInfo, 0, len(neighs))
	for _, n := range neighs {
		ip, ok := ipToAddr(n.IP)
		if !ok {
			continue
		}
		out = append(out, NeighInfo{
			LinkIndex: n.LinkIndex,
			LinkName:  linkNames[n.LinkIndex],
			IP:        ip,
			MAC:       strings.ToLower(n.HardwareAddr.String()),
			State:     n.State,
		})
	}
	return out, nil
}

func (l *LinuxSysNet) linkIndexMap() map[int]string {
	links, err := netlink.LinkList()
	if err != nil {
		return map[int]string{}
	}
	m := make(map[int]string, len(links))
	for _, lk := range links {
		m[lk.Attrs().Index] = lk.Attrs().Name
	}
	return m
}

func toNetlinkFamily(family int) int {
	switch family {
	case FamilyV4:
		return unix.AF_INET
	case FamilyV6:
		return unix.AF_INET6
	default:
		return unix.AF_UNSPEC
	}
}

func fromNetlinkFamily(nlFamily int) int {
	switch nlFamily {
	case unix.AF_INET:
		return FamilyV4
	case unix.AF_INET6:
		return FamilyV6
	default:
		return FamilyAny
	}
}

func ipToAddr(ip net.IP) (netip.Addr, bool) {
	if len(ip) == 0 {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func ipNetToPrefix(n *net.IPNet) (netip.Prefix, bool) {
	if n == nil {
		return netip.Prefix{}, false
	}
	addr, ok := ipToAddr(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(addr, ones), true
}
