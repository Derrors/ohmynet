package device

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// NetdiagTopologySnapshot 为拓扑推理与端口映射门槛校验所需的最小只读网络诊断快照（避免 device 直接依赖 netdiag 表）。
type NetdiagTopologySnapshot struct {
	Available             bool
	GeneratedAt           time.Time
	Interface             string
	NASIPv4               string
	NASIPv4Prefix         int
	GatewayV4             string
	NASIPv6               string
	GatewayV6             string
	NATType               string // double_nat | cgnat | public | unknown
	HasPublicIPv4         bool
	PublicIPv4            string
	PublicIPv4Consistent  bool
	PortForwardAvailable  bool
	PortForwardReasonCode string
	PortForwardReason     string
	RouterFound           bool
	RouterModel           string
	RouterVendor          string
	RouterFriendly        string
	RouterWANIPv4         string
	RouterIsGW            bool
}

// NetdiagTopologyProvider 定义 device 模块获取最近网络诊断快照的最小只读接口。
type NetdiagTopologyProvider interface {
	LatestTopologySnapshot(ctx context.Context) (*NetdiagTopologySnapshot, error)
}

// TopologyNode 表示逻辑拓扑中的一个节点（光猫、路由器、未知上游、网段、NAS 或设备）。
type TopologyNode struct {
	ID            string         `json:"id"`
	Role          string         `json:"role"` // unknown_upstream | ont | router | subnet | nas | device
	Label         string         `json:"label"`
	Subtitle      string         `json:"subtitle,omitempty"`
	DeviceID      string         `json:"device_id,omitempty"`
	Kind          string         `json:"kind,omitempty"`
	Subnet        string         `json:"subnet,omitempty"`
	Confirmed     bool           `json:"confirmed"`
	Online        bool           `json:"online"`
	IPs           []string       `json:"ips,omitempty"`
	MAC           string         `json:"mac,omitempty"`
	MACRandomized bool           `json:"mac_randomized,omitempty"`
	Status        string         `json:"status"` // ok | warn | error | offline | unknown
	Meta          map[string]any `json:"meta,omitempty"`
}

// TopologyEdge 表示逻辑拓扑中的一条连线（待确认设备或推测上游使用 dashed=true）。
type TopologyEdge struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	Target string `json:"target"`
	Label  string `json:"label,omitempty"`
	Dashed bool   `json:"dashed,omitempty"`
}

// TopologySubnetGroup 汇总每个网段分组的设备数量。
type TopologySubnetGroup struct {
	CIDR         string `json:"cidr"`
	Label        string `json:"label"`
	DeviceCount  int    `json:"device_count"`
	OnlineCount  int    `json:"online_count"`
	PendingCount int    `json:"pending_count"`
}

// TopologySummary 汇总拓扑全局状态。
type TopologySummary struct {
	TotalDevices     int    `json:"total_devices"`
	ConfirmedDevices int    `json:"confirmed_devices"`
	PendingDevices   int    `json:"pending_devices"`
	OnlineDevices    int    `json:"online_devices"`
	OfflineDevices   int    `json:"offline_devices"`
	HasONT           bool   `json:"has_ont"`
	HasRouter        bool   `json:"has_router"`
	NATType          string `json:"nat_type"`
}

// TopologyDTO 为 GET /api/devices/topology 的完整返回结构。
type TopologyDTO struct {
	GeneratedAt string                `json:"generated_at"`
	NATType     string                `json:"nat_type"`
	Nodes       []TopologyNode        `json:"nodes"`
	Edges       []TopologyEdge        `json:"edges"`
	Subnets     []TopologySubnetGroup `json:"subnets"`
	Summary     TopologySummary       `json:"summary"`
}

type topologyNetworkContext struct {
	diag       *NetdiagTopologySnapshot
	nasIface   string
	nasIPv4    string
	nasV4Pref  int
	nasIPv6    string
	nasMAC     string
	gatewayV4  string
	gatewayV6  string
	natType    string
	lanPrefix  netip.Prefix
	lanCIDRStr string
}

func (s *Service) getNetdiagProvider() NetdiagTopologyProvider {
	s.netdiagMu.RLock()
	defer s.netdiagMu.RUnlock()
	return s.netdiag
}

// BuildTopology 基于光猫适配器状态、最近 netdiag 画像、物理出口信息与设备清单生成逻辑拓扑。
// 不做交换机端口级拓扑或 traceroute；各类数据缺失组合（无光猫、无 UPnP、单层 NAT、双重 NAT）均返回合理拓扑。
func (s *Service) BuildTopology(ctx context.Context) (*TopologyDTO, error) {
	now := s.now().UTC()
	st := s.GetDiscoverySettings()
	ipv4TTL := st.ipv4TTL()
	ipv6TTL := st.ipv6TTL()

	devices, err := s.List(ctx)
	if err != nil {
		return nil, err
	}

	netCtx := s.resolveTopologyNetworkContext(ctx, st.Interface)
	ontDevs, routerDevs, lanDevs := partitionDevicesByTopologyRole(devices)

	nodes := make([]TopologyNode, 0, len(devices)+5)
	edges := make([]TopologyEdge, 0, len(devices)+5)

	// 1. 构建上游 / 光猫节点
	upstreamNode, upstreamID, hasONT := buildTopologyUpstreamNode(ontDevs, netCtx, now, ipv4TTL, ipv6TTL)
	nodes = append(nodes, upstreamNode)

	// 2. 构建路由器节点（来自 kind=router 设备或 netdiag 网关 / UPnP IGD）
	routerNode, routerEdge, routerID, hasRouter := buildTopologyRouterNodeAndEdge(routerDevs, upstreamID, hasONT, netCtx, now, ipv4TTL, ipv6TTL)
	if routerNode != nil {
		nodes = append(nodes, *routerNode)
	}
	if routerEdge != nil {
		edges = append(edges, *routerEdge)
	}

	parentForSubnets := routerID
	if parentForSubnets == "" {
		parentForSubnets = upstreamID
	}

	// 3. 按网段分组设备（包含 NAS 本机所在主网段）并汇总全局统计
	subnetBuckets, subnetOrder := groupDevicesBySubnet(lanDevs, netCtx.lanPrefix, netCtx.lanCIDRStr)
	summary := summarizeTopologyDevices(devices, hasONT, hasRouter, netCtx.natType, now, ipv4TTL, ipv6TTL)
	subnets, subnetNodes, subnetEdges := buildTopologySubnetGraph(
		subnetBuckets, subnetOrder, parentForSubnets, hasRouter, netCtx, now, ipv4TTL, ipv6TTL,
	)
	nodes = append(nodes, subnetNodes...)
	edges = append(edges, subnetEdges...)

	return &TopologyDTO{
		GeneratedAt: now.Format(time.RFC3339),
		NATType:     netCtx.natType,
		Nodes:       nodes,
		Edges:       edges,
		Subnets:     subnets,
		Summary:     summary,
	}, nil
}

func (s *Service) resolveTopologyNetworkContext(ctx context.Context, discIface string) topologyNetworkContext {
	netCtx := topologyNetworkContext{
		natType:    "unknown",
		lanCIDRStr: "lan",
	}
	if np := s.getNetdiagProvider(); np != nil {
		if snap, nErr := np.LatestTopologySnapshot(ctx); nErr == nil && snap != nil && snap.Available {
			netCtx.diag = snap
		}
	}
	if netCtx.diag != nil {
		netCtx.nasIface = netCtx.diag.Interface
		netCtx.nasIPv4 = netCtx.diag.NASIPv4
		netCtx.nasV4Pref = netCtx.diag.NASIPv4Prefix
		netCtx.nasIPv6 = netCtx.diag.NASIPv6
		netCtx.gatewayV4 = netCtx.diag.GatewayV4
		netCtx.gatewayV6 = netCtx.diag.GatewayV6
		if netCtx.diag.NATType != "" {
			netCtx.natType = netCtx.diag.NATType
		}
	}
	// 回退从 netx 物理出口获取 NAS 网段与网关（即使尚未运行过 netdiag）
	if s.netMgr != nil {
		if eg, egErr := s.netMgr.PhysicalEgressFor(discIface); egErr == nil && eg != nil {
			if netCtx.nasIface == "" {
				netCtx.nasIface = eg.Interface
			}
			// 仅当实时物理出口与已存储画像指向同一网卡时才补充缺省字段与 MAC，避免混入不同接口的本机信息。
			if eg.Interface == netCtx.nasIface {
				if netCtx.nasIPv4 == "" && eg.IPv4.IsValid() {
					netCtx.nasIPv4 = eg.IPv4.String()
					netCtx.nasV4Pref = eg.IPv4Prefix
				}
				if netCtx.nasIPv6 == "" && eg.IPv6.IsValid() {
					netCtx.nasIPv6 = eg.IPv6.String()
				}
				if netCtx.gatewayV4 == "" && eg.GatewayV4.IsValid() {
					netCtx.gatewayV4 = eg.GatewayV4.String()
				}
				if netCtx.gatewayV6 == "" && eg.GatewayV6.IsValid() {
					netCtx.gatewayV6 = eg.GatewayV6.String()
				}
				netCtx.nasMAC = eg.HardwareMAC
			}
		}
	}
	if ip, pErr := netip.ParseAddr(netCtx.nasIPv4); pErr == nil && ip.Is4() {
		bits := netCtx.nasV4Pref
		if bits <= 0 || bits > 32 {
			bits = 24
		}
		netCtx.lanPrefix = netip.PrefixFrom(ip.Unmap(), bits).Masked()
		netCtx.lanCIDRStr = netCtx.lanPrefix.String()
	}
	return netCtx
}

func partitionDevicesByTopologyRole(devices []DeviceDTO) (ontDevs, routerDevs, lanDevs []DeviceDTO) {
	for _, d := range devices {
		switch d.Kind {
		case KindONT:
			ontDevs = append(ontDevs, d)
		case KindRouter:
			routerDevs = append(routerDevs, d)
		default:
			lanDevs = append(lanDevs, d)
		}
	}
	return ontDevs, routerDevs, lanDevs
}

func buildTopologyUpstreamNode(
	ontDevs []DeviceDTO,
	netCtx topologyNetworkContext,
	now time.Time,
	ipv4TTL, ipv6TTL time.Duration,
) (TopologyNode, string, bool) {
	if len(ontDevs) > 0 {
		ont := ontDevs[0]
		upstreamID := "ont:" + ont.ID
		ontStatus := "unknown"
		subtitle := ont.Vendor
		meta := map[string]any{}
		if ont.Adapter != "" {
			meta["adapter"] = ont.Adapter
		}
		if ont.AdapterStatus != nil {
			as := ont.AdapterStatus
			switch as.State {
			case ontAdapterStateOK:
				ontStatus = "ok"
				if as.PONRegistered != nil && !*as.PONRegistered {
					ontStatus = "warn"
				}
				if as.RxPowerDBm != nil && ont.AdapterConfig != nil && *as.RxPowerDBm < ont.AdapterConfig.LowRxPowerThresholdDBm {
					ontStatus = "warn"
				}
			case "idle", "":
				ontStatus = "unknown"
			default:
				ontStatus = "error"
			}
			if as.Model != "" {
				subtitle = as.Model
			}
			if as.PONStatus != "" {
				meta["pon_status"] = as.PONStatus
			}
			if as.PONRegistered != nil {
				meta["pon_registered"] = *as.PONRegistered
			}
			if as.RxPowerDBm != nil {
				meta["rx_power_dbm"] = *as.RxPowerDBm
			}
			if as.TxPowerDBm != nil {
				meta["tx_power_dbm"] = *as.TxPowerDBm
			}
			if as.WANIPv4 != "" {
				meta["wan_ipv4"] = as.WANIPv4
			}
			if as.WANIPv6 != "" {
				meta["wan_ipv6"] = as.WANIPv6
			}
			if as.UptimeSeconds != nil {
				meta["uptime_seconds"] = *as.UptimeSeconds
			}
			if as.ErrorCategory != "" {
				meta["error_category"] = as.ErrorCategory
			}
		}
		return TopologyNode{
			ID:        upstreamID,
			Role:      "ont",
			Label:     ont.Name,
			Subtitle:  subtitle,
			DeviceID:  ont.ID,
			Kind:      ont.Kind,
			Confirmed: ont.Confirmed,
			Online:    isDeviceOnline(ont, now, ipv4TTL, ipv6TTL),
			IPs:       collectAllDeviceIPs(ont),
			MAC:       ont.MAC,
			Status:    ontStatus,
			Meta:      meta,
		}, upstreamID, true
	}

	// 缺失光猫设备时放置「未知上游」占位节点（若 netdiag 判为双重 NAT，则附带推测提示）。
	upstreamID := "upstream:unknown"
	meta := map[string]any{"nat_type": netCtx.natType}
	subtitle := "ISP / Upstream"
	if netCtx.natType == "double_nat" {
		subtitle = "Double NAT Upstream (ONT)"
	} else if netCtx.diag != nil && netCtx.diag.PublicIPv4 != "" {
		subtitle = netCtx.diag.PublicIPv4
		meta["public_ipv4"] = netCtx.diag.PublicIPv4
	}
	return TopologyNode{
		ID:        upstreamID,
		Role:      "unknown_upstream",
		Label:     "Unknown Upstream",
		Subtitle:  subtitle,
		Confirmed: true,
		Online:    true,
		Status:    "unknown",
		Meta:      meta,
	}, upstreamID, false
}

func buildTopologyRouterNodeAndEdge(
	routerDevs []DeviceDTO,
	upstreamID string,
	hasONT bool,
	netCtx topologyNetworkContext,
	now time.Time,
	ipv4TTL, ipv6TTL time.Duration,
) (*TopologyNode, *TopologyEdge, string, bool) {
	diag := netCtx.diag
	hasRouter := len(routerDevs) > 0 || netCtx.gatewayV4 != "" || netCtx.gatewayV6 != "" || (diag != nil && diag.RouterFound)
	if !hasRouter {
		return nil, nil, "", false
	}

	meta := map[string]any{"nat_type": netCtx.natType}
	if netCtx.gatewayV4 != "" {
		meta["gateway_v4"] = netCtx.gatewayV4
	}
	if netCtx.gatewayV6 != "" {
		meta["gateway_v6"] = netCtx.gatewayV6
	}
	if diag != nil && diag.RouterFound {
		if diag.RouterModel != "" {
			meta["upnp_model"] = diag.RouterModel
		}
		if diag.RouterVendor != "" {
			meta["upnp_vendor"] = diag.RouterVendor
		}
		if diag.RouterWANIPv4 != "" {
			meta["wan_ipv4"] = diag.RouterWANIPv4
		}
	}

	var node TopologyNode
	if len(routerDevs) > 0 {
		rd := routerDevs[0]
		sub := rd.Vendor
		if diag != nil && diag.RouterModel != "" {
			sub = diag.RouterModel
		} else if sub == "" && netCtx.gatewayV4 != "" {
			sub = netCtx.gatewayV4
		}
		node = TopologyNode{
			ID:        "router:" + rd.ID,
			Role:      "router",
			Label:     rd.Name,
			Subtitle:  sub,
			DeviceID:  rd.ID,
			Kind:      rd.Kind,
			Confirmed: rd.Confirmed,
			Online:    isDeviceOnline(rd, now, ipv4TTL, ipv6TTL),
			IPs:       collectAllDeviceIPs(rd),
			MAC:       rd.MAC,
			Status:    "ok",
			Meta:      meta,
		}
	} else {
		label := "Router"
		sub := netCtx.gatewayV4
		if diag != nil && diag.RouterFound {
			if diag.RouterFriendly != "" {
				label = diag.RouterFriendly
			} else if diag.RouterModel != "" {
				label = diag.RouterModel
			}
			if diag.RouterModel != "" && sub != "" {
				sub = diag.RouterModel + " · " + sub
			} else if diag.RouterModel != "" {
				sub = diag.RouterModel
			}
		}
		ips := []string{}
		if netCtx.gatewayV4 != "" {
			ips = append(ips, netCtx.gatewayV4)
		}
		if netCtx.gatewayV6 != "" {
			ips = append(ips, netCtx.gatewayV6)
		}
		node = TopologyNode{
			ID:        "router:gateway",
			Role:      "router",
			Label:     label,
			Subtitle:  sub,
			Kind:      KindRouter,
			Confirmed: true,
			Online:    true,
			IPs:       ips,
			Status:    "ok",
			Meta:      meta,
		}
	}

	edgeLabel := "WAN"
	if netCtx.natType == "double_nat" {
		edgeLabel = "Double NAT"
	}
	edge := TopologyEdge{
		ID:     upstreamID + "->" + node.ID,
		Source: upstreamID,
		Target: node.ID,
		Label:  edgeLabel,
		Dashed: !hasONT,
	}
	return &node, &edge, node.ID, true
}

func groupDevicesBySubnet(lanDevs []DeviceDTO, lanPrefix netip.Prefix, lanCIDRStr string) (map[string][]DeviceDTO, []string) {
	subnetBuckets := make(map[string][]DeviceDTO)
	subnetOrder := []string{lanCIDRStr}
	subnetSeen := map[string]bool{lanCIDRStr: true}

	for _, d := range lanDevs {
		cidr := classifyDeviceSubnet(d, lanPrefix, lanCIDRStr)
		if !subnetSeen[cidr] {
			subnetSeen[cidr] = true
			subnetOrder = append(subnetOrder, cidr)
		}
		subnetBuckets[cidr] = append(subnetBuckets[cidr], d)
	}
	if len(subnetOrder) > 1 {
		rest := subnetOrder[1:]
		sort.Strings(rest)
		subnetOrder = append(subnetOrder[:1], rest...)
	}
	return subnetBuckets, subnetOrder
}

func summarizeTopologyDevices(
	devices []DeviceDTO,
	hasONT, hasRouter bool,
	natType string,
	now time.Time,
	ipv4TTL, ipv6TTL time.Duration,
) TopologySummary {
	summary := TopologySummary{
		TotalDevices: len(devices),
		HasONT:       hasONT,
		HasRouter:    hasRouter,
		NATType:      natType,
	}
	for _, d := range devices {
		if d.Confirmed {
			summary.ConfirmedDevices++
		} else {
			summary.PendingDevices++
		}
		if isDeviceOnline(d, now, ipv4TTL, ipv6TTL) {
			summary.OnlineDevices++
		} else {
			summary.OfflineDevices++
		}
	}
	return summary
}

func buildTopologySubnetGraph(
	subnetBuckets map[string][]DeviceDTO,
	subnetOrder []string,
	parentForSubnets string,
	hasRouter bool,
	netCtx topologyNetworkContext,
	now time.Time,
	ipv4TTL, ipv6TTL time.Duration,
) ([]TopologySubnetGroup, []TopologyNode, []TopologyEdge) {
	subnets := make([]TopologySubnetGroup, 0, len(subnetOrder))
	var nodes []TopologyNode
	var edges []TopologyEdge
	nasPlaced := false

	for _, cidr := range subnetOrder {
		devsInSubnet := subnetBuckets[cidr]
		subNodeID := "subnet:" + cidr
		subLabel := subnetDisplayLabel(cidr)

		onlineCnt := 0
		pendingCnt := 0
		for _, d := range devsInSubnet {
			if isDeviceOnline(d, now, ipv4TTL, ipv6TTL) {
				onlineCnt++
			}
			if !d.Confirmed {
				pendingCnt++
			}
		}

		subnets = append(subnets, TopologySubnetGroup{
			CIDR:         cidr,
			Label:        subLabel,
			DeviceCount:  len(devsInSubnet),
			OnlineCount:  onlineCnt,
			PendingCount: pendingCnt,
		})
		nodes = append(nodes, TopologyNode{
			ID:        subNodeID,
			Role:      "subnet",
			Label:     subLabel,
			Subtitle:  fmt.Sprintf("%d devices", len(devsInSubnet)),
			Subnet:    cidr,
			Confirmed: true,
			Online:    true,
			Status:    "ok",
			Meta: map[string]any{
				"cidr":          cidr,
				"device_count":  len(devsInSubnet),
				"online_count":  onlineCnt,
				"pending_count": pendingCnt,
			},
		})
		edges = append(edges, TopologyEdge{
			ID:     parentForSubnets + "->" + subNodeID,
			Source: parentForSubnets,
			Target: subNodeID,
			Label:  "LAN",
			Dashed: !hasRouter,
		})

		// 将本机 NAS 放入主网段
		if !nasPlaced && cidr == netCtx.lanCIDRStr {
			nasPlaced = true
			nasNode, nasEdge := buildLocalNASNodeAndEdge(subNodeID, cidr, netCtx)
			nodes = append(nodes, nasNode)
			edges = append(edges, nasEdge)
		}

		// 将网段下所有设备按确认状态与名称确定性排序
		sort.SliceStable(devsInSubnet, func(i, j int) bool {
			if devsInSubnet[i].Confirmed != devsInSubnet[j].Confirmed {
				return devsInSubnet[i].Confirmed
			}
			return devsInSubnet[i].Name < devsInSubnet[j].Name
		})
		for _, d := range devsInSubnet {
			devNode, devEdge := buildTopologyDeviceNodeAndEdge(d, subNodeID, cidr, now, ipv4TTL, ipv6TTL)
			nodes = append(nodes, devNode)
			edges = append(edges, devEdge)
		}
	}
	return subnets, nodes, edges
}

func subnetDisplayLabel(cidr string) string {
	switch cidr {
	case "lan":
		return "LAN"
	case "ipv6-only":
		return "IPv6"
	case "unassigned":
		return "Unassigned"
	default:
		return cidr
	}
}

func buildLocalNASNodeAndEdge(subNodeID, cidr string, netCtx topologyNetworkContext) (TopologyNode, TopologyEdge) {
	nasIPs := []string{}
	if netCtx.nasIPv4 != "" {
		nasIPs = append(nasIPs, netCtx.nasIPv4)
	}
	if netCtx.nasIPv6 != "" {
		nasIPs = append(nasIPs, netCtx.nasIPv6)
	}
	nasSub := netCtx.nasIface
	if netCtx.nasIPv4 != "" {
		if nasSub != "" {
			nasSub += " · " + netCtx.nasIPv4
		} else {
			nasSub = netCtx.nasIPv4
		}
	}
	node := TopologyNode{
		ID:        "nas:local",
		Role:      "nas",
		Label:     "ohmynet NAS",
		Subtitle:  nasSub,
		Kind:      KindHost,
		Subnet:    cidr,
		Confirmed: true,
		Online:    true,
		IPs:       nasIPs,
		MAC:       netCtx.nasMAC,
		Status:    "ok",
		Meta: map[string]any{
			"interface": netCtx.nasIface,
			"ipv4":      netCtx.nasIPv4,
			"ipv6":      netCtx.nasIPv6,
		},
	}
	edge := TopologyEdge{
		ID:     subNodeID + "->nas:local",
		Source: subNodeID,
		Target: "nas:local",
	}
	return node, edge
}

func buildTopologyDeviceNodeAndEdge(
	d DeviceDTO,
	subNodeID, cidr string,
	now time.Time,
	ipv4TTL, ipv6TTL time.Duration,
) (TopologyNode, TopologyEdge) {
	online := isDeviceOnline(d, now, ipv4TTL, ipv6TTL)
	devStatus := "ok"
	if !online {
		devStatus = "offline"
	} else if !d.Confirmed {
		devStatus = "warn"
	}
	allIPs := collectAllDeviceIPs(d)
	sub := d.Vendor
	if sub == "" && len(allIPs) > 0 {
		sub = allIPs[0]
	}
	devNodeID := "device:" + d.ID
	node := TopologyNode{
		ID:            devNodeID,
		Role:          "device",
		Label:         d.Name,
		Subtitle:      sub,
		DeviceID:      d.ID,
		Kind:          d.Kind,
		Subnet:        cidr,
		Confirmed:     d.Confirmed,
		Online:        online,
		IPs:           allIPs,
		MAC:           d.MAC,
		MACRandomized: d.MACRandomized,
		Status:        devStatus,
		Meta: map[string]any{
			"source":    d.Source,
			"hostname":  d.Hostname,
			"last_seen": d.LastSeen,
		},
	}
	edgeLbl := ""
	if !d.Confirmed {
		edgeLbl = "pending"
	}
	edge := TopologyEdge{
		ID:     subNodeID + "->" + devNodeID,
		Source: subNodeID,
		Target: devNodeID,
		Label:  edgeLbl,
		Dashed: !d.Confirmed,
	}
	return node, edge
}

func collectAllDeviceIPs(d DeviceDTO) []string {
	seen := make(map[string]struct{}, len(d.IPs)+len(d.DiscoveredIPs))
	out := make([]string, 0, len(d.IPs)+len(d.DiscoveredIPs))
	for _, ip := range d.IPs {
		if _, dup := seen[ip]; !dup && ip != "" {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	for _, dip := range d.DiscoveredIPs {
		if _, dup := seen[dip.IP]; !dup && dip.IP != "" {
			seen[dip.IP] = struct{}{}
			out = append(out, dip.IP)
		}
	}
	return out
}

func classifyDeviceSubnet(d DeviceDTO, lanPrefix netip.Prefix, lanCIDR string) string {
	allIPs := collectAllDeviceIPs(d)
	var firstV4 netip.Addr
	hasV6 := false
	for _, raw := range allIPs {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if ip.Is4() {
			if lanPrefix.IsValid() && lanPrefix.Contains(ip) {
				return lanCIDR
			}
			if !firstV4.IsValid() {
				firstV4 = ip
			}
		} else if ip.Is6() {
			hasV6 = true
		}
	}
	if firstV4.IsValid() {
		return netip.PrefixFrom(firstV4, 24).Masked().String()
	}
	if hasV6 {
		return "ipv6-only"
	}
	return "unassigned"
}

func isDeviceOnline(d DeviceDTO, now time.Time, ipv4TTL, ipv6TTL time.Duration) bool {
	// 若存在未超 TTL 的发现 IP，则在线
	for _, dip := range d.DiscoveredIPs {
		ts, err := time.Parse(time.RFC3339, dip.LastSeen)
		if err != nil || ts.IsZero() {
			continue
		}
		ttl := ipv4TTL
		if dip.Family == 6 {
			ttl = ipv6TTL
		}
		if now.Sub(ts) <= ttl {
			return true
		}
	}
	// 否则按设备 last_seen 判断（以较长的 IPv4 TTL 作为整体离线阈值）
	if d.LastSeen != "" {
		if ts, ok := parseDeviceTimestamp(d.LastSeen); ok {
			return now.Sub(ts) <= ipv4TTL
		}
	}
	return false
}

func parseDeviceTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.000Z",
		"2006-01-02 15:04:05Z",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
