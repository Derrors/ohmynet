package netx

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

type directLANTopologySnapshot struct {
	physByIdx          map[int]bool
	physByName         map[string]bool
	physCount          int
	fallbackUplink     bool
	fallbackEgressName string
	fallbackEgressIdx  int
	fallbackGateways   []netip.Addr
}

// HasIPv6Source 返回当前物理出口是否具备可用的全局 IPv6 源地址（供 ACME 传播检查跳过无 IPv6 连通时的 AAAA NS）。
func (m *Manager) HasIPv6Source() bool {
	if m == nil {
		return false
	}
	_, srcV6 := m.currentSourceIPs()
	return srcV6.IsValid()
}

// LocalAllIPs 返回本机所有网卡上的 IP 地址集合（包含回环地址，供 ingress 管理界面保护比对使用）。
func (m *Manager) LocalAllIPs() ([]netip.Addr, error) {
	seen := map[netip.Addr]struct{}{
		netip.MustParseAddr("127.0.0.1"): {},
		netip.MustParseAddr("::1"):       {},
	}
	if m != nil && m.sys != nil {
		addrs, err := m.sys.Addrs("")
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			ip := a.IP.Unmap()
			if ip.IsValid() {
				seen[ip] = struct{}{}
			}
		}
	}
	out := make([]netip.Addr, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out, nil
}

// matchesLocalAddr 判断对端地址 norm（保留 IPv6 zone）是否命中本机网卡地址 a。
// 对于链路本地 IPv6（fe80::/10），仅当 zone 与网卡名或接口索引一致（或对端未携带 zone）时才视为命中，
// 避免跨网卡（例如 eth0 对端与 docker0 本机）发生链路本地地址误判。
func matchesLocalAddr(norm netip.Addr, a IPAddrInfo) bool {
	localIP := a.IP.Unmap()
	if !localIP.IsValid() {
		return false
	}
	if norm.WithZone("") != localIP.WithZone("") {
		return false
	}
	if norm.Is6() && norm.IsLinkLocalUnicast() {
		peerZone := norm.Zone()
		if peerZone != "" && (a.LinkName != "" || a.LinkIndex > 0) {
			if peerZone == a.LinkName {
				return true
			}
			if a.LinkIndex > 0 && peerZone == strconv.Itoa(a.LinkIndex) {
				return true
			}
			return false
		}
	}
	return true
}

// isAlwaysVirtualLinkType 判断接口类型是否恒为纯虚拟/隧道/容器接口（即使无名字前缀也不视为物理接口）。
// 复用 tunnelOrAlwaysVirtualLinkTypes，并包含非回退场景下的 veth（macvlan/ipvlan 允许按 LowerLinks 追溯宿主机物理口）。
func isAlwaysVirtualLinkType(typ string) bool {
	t := strings.ToLower(strings.TrimSpace(typ))
	return t == "veth" || tunnelOrAlwaysVirtualLinkTypes[t]
}

// classifyDirectLANLinks 基于真实网卡、网桥/下层设备拓扑以及 PhysicalEgress 判定结果，
// 将全部接口分类为「物理接口」或「虚拟接口」，并返回识别到的物理接口数量：
//   - TUN/TAP、WireGuard 等隧道及回环接口在任何情况下一律为虚拟接口；
//   - netx 判定的物理出口网卡（egress）视为物理接口，即使其类型为 veth、macvlan 或 ipvlan（兼容 LXC/容器独立网络命名空间）；
//   - 网桥（type == "bridge" 或存在 brif 端口）严格按真实挂接端口判定（不按名称前缀猜测）：
//     至少挂接一个物理网卡（或其下层最终挂接物理网卡，如 br0 -> bond0 -> eth0）时视为物理接口，否则视为虚拟接口；
//   - 其余接口优先依据 /sys/class/net/<if>/device（PhysicalDevice），若为 false 则递归检查 LowerLinks（VLAN/bond）。
func classifyDirectLANLinks(links []LinkInfo, egress *EgressInfo) (physByIdx map[int]bool, physByName map[string]bool, physCount int) {
	byIdx := make(map[int]LinkInfo, len(links))
	byName := make(map[string]LinkInfo, len(links))
	slavesByMaster := make(map[int][]string)
	for _, lk := range links {
		if lk.Index > 0 {
			byIdx[lk.Index] = lk
		}
		if lk.Name != "" {
			byName[lk.Name] = lk
		}
		if lk.MasterIndex > 0 && lk.Name != "" {
			slavesByMaster[lk.MasterIndex] = append(slavesByMaster[lk.MasterIndex], lk.Name)
		}
	}

	egressPhysName := ""
	if egress != nil {
		var egressLink LinkInfo
		var found bool
		if egress.Interface != "" {
			egressLink, found = byName[egress.Interface]
		}
		if !found && egress.LinkIndex > 0 {
			egressLink, found = byIdx[egress.LinkIndex]
		}
		if found && !isTunnelOrLoopbackLink(egressLink) && egressLink.Name != "" {
			egressPhysName = egressLink.Name
		}
	}

	memo := make(map[string]bool, len(links))
	visiting := make(map[string]bool, len(links))

	var isPhys func(name string) bool
	isPhys = func(name string) bool {
		if v, ok := memo[name]; ok {
			return v
		}
		if visiting[name] {
			return false
		}
		lk, exists := byName[name]
		if !exists {
			return false
		}
		visiting[name] = true
		defer delete(visiting, name)

		var res bool
		switch {
		case isTunnelOrLoopbackLink(lk):
			res = false
		case egressPhysName != "" && lk.Name == egressPhysName:
			// PhysicalEgress 选定的非隧道出口网卡视为物理网卡（覆盖 LXC/容器的 veth、macvlan、ipvlan 上联口）。
			res = true
		case isAlwaysVirtualLinkType(lk.Type):
			res = false
		case strings.EqualFold(strings.TrimSpace(lk.Type), "bridge") || len(lk.BridgePorts) > 0:
			// 网桥严格按真实挂接端口拓扑判定（brif/* 与 netlink MasterIndex），绝不按名称前缀猜测。
			portSeen := make(map[string]struct{}, len(lk.BridgePorts)+len(slavesByMaster[lk.Index]))
			for _, p := range lk.BridgePorts {
				portSeen[p] = struct{}{}
			}
			for _, p := range slavesByMaster[lk.Index] {
				portSeen[p] = struct{}{}
			}
			for p := range portSeen {
				if isPhys(p) {
					res = true
					break
				}
			}
		case lk.PhysicalDevice != nil:
			if *lk.PhysicalDevice {
				res = true
			} else {
				for _, low := range lk.LowerLinks {
					if isPhys(low) {
						res = true
						break
					}
				}
			}
		case len(lk.LowerLinks) > 0:
			for _, low := range lk.LowerLinks {
				if isPhys(low) {
					res = true
					break
				}
			}
		default:
			res = !IsVirtualLink(lk)
		}

		memo[name] = res
		return res
	}

	physByIdx = make(map[int]bool, len(links))
	physByName = make(map[string]bool, len(links))
	for _, lk := range links {
		p := false
		if lk.Name != "" {
			p = isPhys(lk.Name)
			physByName[lk.Name] = p
		}
		if lk.Index > 0 {
			physByIdx[lk.Index] = p
		}
		if p {
			physCount++
		}
	}
	return physByIdx, physByName, physCount
}

func isAddrOnPhysicalLink(a IPAddrInfo, physByIdx map[int]bool, physByName map[string]bool) bool {
	if a.LinkName != "" {
		if p, ok := physByName[a.LinkName]; ok {
			return p
		}
	}
	if a.LinkIndex > 0 {
		if p, ok := physByIdx[a.LinkIndex]; ok {
			return p
		}
	}
	return false
}

func isZonePhysicalLink(zone string, physByIdx map[int]bool, physByName map[string]bool) bool {
	if zone == "" {
		return false
	}
	if p, ok := physByName[zone]; ok {
		return p
	}
	if idx, err := strconv.Atoi(zone); err == nil && idx > 0 {
		if p, ok := physByIdx[idx]; ok {
			return p
		}
	}
	return false
}

func isZoneMatchingAddr(zone string, a IPAddrInfo) bool {
	if zone == "" {
		return false
	}
	if a.LinkName != "" && zone == a.LinkName {
		return true
	}
	if a.LinkIndex > 0 && zone == strconv.Itoa(a.LinkIndex) {
		return true
	}
	return false
}

func matchesFallbackGateway(norm netip.Addr, snap *directLANTopologySnapshot) bool {
	if snap == nil || !snap.fallbackUplink || len(snap.fallbackGateways) == 0 {
		return false
	}
	bare := norm.WithZone("")
	for _, gw := range snap.fallbackGateways {
		if !gw.IsValid() {
			continue
		}
		gwBare := gw.Unmap().WithZone("")
		if bare != gwBare {
			continue
		}
		if gwBare.Is6() && gwBare.IsLinkLocalUnicast() && norm.Zone() != "" {
			if snap.fallbackEgressName != "" && norm.Zone() == snap.fallbackEgressName {
				return true
			}
			if snap.fallbackEgressIdx > 0 && norm.Zone() == strconv.Itoa(snap.fallbackEgressIdx) {
				return true
			}
			continue
		}
		return true
	}
	return false
}

// checkDirectLANByTopology 按两步局域网直连判据评估非本机对端地址 norm：
//  1. 拒绝经容器/LXC 回退选出的上联网卡默认网关地址（IPv4/IPv6），以及落在任意虚拟网卡
//     （TUN/TAP、WireGuard 等隧道、veth、未挂接物理网卡的网桥）在链前缀或 zone 内的对端；
//  2. 否则仅接受：
//     - RFC 1918 私网 IPv4 或 IPv6 ULA；
//     - 链路本地单播（IPv6 要求 zone 为物理网卡；IPv4 169.254/16 要求落在物理网卡在链前缀内）；
//     - IPv6 全局地址且落在物理网卡的在链前缀内。
//
// 公网 IPv4 与 CGNAT（100.64.0.0/10）一律拒绝，即使与物理网卡同网段。
func checkDirectLANByTopology(
	norm netip.Addr,
	snap *directLANTopologySnapshot,
	localAddrs []IPAddrInfo,
) (allowed bool, reason string) {
	bare := norm.WithZone("")
	bitLen := bare.BitLen()
	physByIdx := snap.physByIdx
	physByName := snap.physByName

	// Step 1a: 经容器/LXC 回退选出的上联网卡，其默认网关（如 Docker 桥接宿主机网关）一律拒绝。
	if matchesFallbackGateway(norm, snap) {
		return false, "fallback_uplink_gateway_peer"
	}

	// Step 1b: 排除落在任何虚拟网卡在链前缀或虚拟 zone 内的对端。
	if bare.Is6() && bare.IsLinkLocalUnicast() && norm.Zone() != "" {
		if !isZonePhysicalLink(norm.Zone(), physByIdx, physByName) {
			return false, "virtual_interface_peer"
		}
	}
	for _, a := range localAddrs {
		localIP := a.IP.Unmap().WithZone("")
		if !localIP.IsValid() || localIP.IsLoopback() || localIP.IsUnspecified() {
			continue
		}
		if isAddrOnPhysicalLink(a, physByIdx, physByName) {
			continue
		}
		if localIP.Is6() && localIP.IsLinkLocalUnicast() {
			// 链路本地 IPv6 按接口 zone 隔离：仅当对端无 zone 或 zone 命中该虚拟接口时才视为虚拟接口对端，
			// 避免 docker0 的 fe80::/64 误拦来自物理网卡 eth0 的 fe80::/10 链路本地地址（带 %eth0 zone）。
			if bare.Is6() && bare.IsLinkLocalUnicast() && (norm.Zone() == "" || isZoneMatchingAddr(norm.Zone(), a)) {
				return false, "virtual_interface_peer"
			}
			continue
		}
		if localIP.Is4() != bare.Is4() {
			continue
		}
		if a.PrefixLen <= 0 || a.PrefixLen > bitLen {
			continue
		}
		pfx := netip.PrefixFrom(localIP, a.PrefixLen).Masked()
		if pfx.Contains(bare) {
			return false, "virtual_interface_peer"
		}
	}

	// Step 2a: RFC 1918 私网 IPv4 或 IPv6 ULA（均已通过 Step 1 虚拟网段排除）。
	if bare.IsPrivate() {
		return true, ""
	}

	// Step 2b: 链路本地地址（IPv6 必须携带指向物理网卡的 zone；IPv4 必须落在物理网卡在链前缀内）。
	if bare.IsLinkLocalUnicast() {
		if bare.Is6() {
			if norm.Zone() != "" && isZonePhysicalLink(norm.Zone(), physByIdx, physByName) {
				return true, ""
			}
			return false, "non_lan_peer"
		}
		for _, a := range localAddrs {
			if !isAddrOnPhysicalLink(a, physByIdx, physByName) {
				continue
			}
			localIP := a.IP.Unmap().WithZone("")
			if !localIP.IsValid() || !localIP.Is4() || localIP.IsLoopback() || localIP.IsUnspecified() {
				continue
			}
			if a.PrefixLen <= 0 || a.PrefixLen >= 32 {
				continue
			}
			if netip.PrefixFrom(localIP, a.PrefixLen).Masked().Contains(bare) {
				return true, ""
			}
		}
		return false, "non_lan_peer"
	}

	// Step 2c: IPv6 全局地址且落在某个物理网卡的在链前缀内（公网 IPv4 与 CGNAT 一律拒绝）。
	if bare.Is6() && bare.IsGlobalUnicast() {
		for _, a := range localAddrs {
			if !isAddrOnPhysicalLink(a, physByIdx, physByName) {
				continue
			}
			localIP := a.IP.Unmap().WithZone("")
			if !localIP.IsValid() || !localIP.Is6() || localIP.IsLoopback() || localIP.IsUnspecified() {
				continue
			}
			if a.PrefixLen <= 0 || a.PrefixLen >= 128 {
				continue
			}
			if netip.PrefixFrom(localIP, a.PrefixLen).Masked().Contains(bare) {
				return true, ""
			}
		}
	}

	return false, "non_lan_peer"
}

// IsLocalHostIP 判断 addr 是否为本机地址（回环地址、未指定地址或实时枚举的本机任一网卡地址）。
// 直接读取底层 SysNet 实时接口信息，不走出口缓存；sys 不可用或枚举失败时返回错误（闭环拒绝）。
// 对于链路本地 IPv6 地址，按网卡 zone 比较，避免跨网卡碰撞。
func (m *Manager) IsLocalHostIP(addr netip.Addr) (bool, error) {
	if !addr.IsValid() {
		return false, nil
	}
	norm := addr.Unmap()
	bare := norm.WithZone("")
	if bare.IsLoopback() || bare.IsUnspecified() {
		return true, nil
	}
	if m == nil || m.sys == nil {
		return false, errors.New("netx sysnet unavailable")
	}
	addrs, err := m.sys.Addrs("")
	if err != nil {
		return false, err
	}
	for _, a := range addrs {
		if matchesLocalAddr(norm, a) {
			return true, nil
		}
	}
	return false, nil
}

func (m *Manager) loadDirectLANTopologySnapshot() (*directLANTopologySnapshot, error) {
	if m == nil || m.sys == nil {
		return nil, errors.New("netx sysnet unavailable")
	}
	var startGen uint64
	if m.directLANCacheTTL > 0 {
		now := m.now()
		m.directLANMu.RLock()
		if m.directLANCache != nil && now.Sub(m.directLANCacheAt) < m.directLANCacheTTL {
			cached := m.directLANCache
			m.directLANMu.RUnlock()
			return cached, nil
		}
		startGen = m.directLANGen
		m.directLANMu.RUnlock()
	}

	links, err := m.sys.Links()
	if err != nil {
		return nil, err
	}
	for _, lk := range links {
		if lk.TopologyUnreliable {
			return nil, fmt.Errorf("network interface topology unavailable for %q", lk.Name)
		}
	}
	egress, _ := m.selectPhysicalEgressCached()
	physByIdx, physByName, physCount := classifyDirectLANLinks(links, egress)
	if physCount == 0 {
		return nil, errors.New("no physical network interface identified")
	}

	snap := &directLANTopologySnapshot{
		physByIdx:  physByIdx,
		physByName: physByName,
		physCount:  physCount,
	}
	if egress != nil && egress.FallbackUplink {
		snap.fallbackUplink = true
		snap.fallbackEgressName = egress.Interface
		snap.fallbackEgressIdx = egress.LinkIndex
		snap.fallbackGateways = append([]netip.Addr(nil), egress.FallbackGateways...)
	}
	if m.directLANCacheTTL > 0 {
		m.directLANMu.Lock()
		if m.directLANGen == startGen {
			m.directLANCache = snap
			m.directLANCacheAt = m.now()
		}
		m.directLANMu.Unlock()
	}
	return snap, nil
}

// CheckDirectLANPeer 基于实时本机地址与短 TTL 缓存的网卡拓扑快照判定 TCP 对端 addr 是否为可信的局域网直连对端
// （供按设备订阅 /sub 与 ingress direct 监听的 lan_only 策略共用）：
//  1. 拒绝无效、回环、未指定、组播地址以及 mihomo fake-ip 网段（IPv4 198.18.0.0/15 与 IPv6 fc00::/18）；
//  2. 每次实时读取本机网卡地址，拒绝命中本机任一网卡地址的请求（链路本地 IPv6 按网卡 zone 精确比较，避免拓扑缓存 TTL 内遗漏新增本机地址）；
//  3. sys 不可用、网卡读取失败、sysfs 拓扑不可靠或无法识别任何物理网卡（含回退物理出口）时整体闭环拒绝；
//  4. 拒绝经容器/LXC 回退选出上联网卡的默认网关地址（IPv4/IPv6）及落在任何虚拟网卡在链前缀内的对端，
//     随后仅放行 RFC 1918 / ULA、物理网卡 zone 链路本地或物理网卡在链前缀内的全局 IPv6。
func (m *Manager) CheckDirectLANPeer(addr netip.Addr) (allowed bool, reason string, err error) {
	if !addr.IsValid() {
		return false, "non_tcp_or_missing_peer", nil
	}
	norm := addr.Unmap()
	bare := norm.WithZone("")
	if bare.IsLoopback() || bare.IsUnspecified() {
		return false, "loopback_or_unspecified", nil
	}
	if bare.IsMulticast() {
		return false, "non_lan_peer", nil
	}
	if IsFakeIP(bare) {
		return false, "fake_ip_peer", nil
	}
	if m == nil || m.sys == nil {
		return false, "local_interface_lookup_failed", errors.New("netx sysnet unavailable")
	}
	liveAddrs, err := m.sys.Addrs("")
	if err != nil {
		return false, "local_interface_lookup_failed", err
	}
	for _, a := range liveAddrs {
		if matchesLocalAddr(norm, a) {
			return false, "local_interface_ip", nil
		}
	}
	snap, err := m.loadDirectLANTopologySnapshot()
	if err != nil {
		return false, "local_interface_lookup_failed", err
	}
	allowed, reason = checkDirectLANByTopology(norm, snap, liveAddrs)
	return allowed, reason, nil
}
