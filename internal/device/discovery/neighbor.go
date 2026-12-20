// Package discovery 实现设备发现的被动与低频来源：邻居表（ARP/NDP）、mDNS 一次性查询、SSDP 及流量源 IP。
package discovery

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/netx"
)

// Linux netlink 邻居表 NUD 状态位（与 include/uapi/linux/neighbour.h 一致）。
const (
	NUDIncomplete = 0x01
	NUDReachable  = 0x02
	NUDStale      = 0x04
	NUDDelay      = 0x08
	NUDProbe      = 0x10
	NUDFailed     = 0x20
	NUDNoARP      = 0x40
	NUDPermanent  = 0x80

	allowedNeighborStates = NUDReachable | NUDStale | NUDDelay | NUDProbe
)

// TrafficSourceIPProvider 定义 device 模块读取 traffic 最近源 IP 的最小接口（不依赖 traffic 存储包）。
type TrafficSourceIPProvider interface {
	RecentSourceIPs(ctx context.Context, window time.Duration) ([]string, error)
}

// NeighborStats 记录单次邻居表扫描的脱敏计数统计。
type NeighborStats struct {
	TotalRows        int `json:"total_rows"`
	AcceptedRows     int `json:"accepted_rows"`
	SkippedVirtual   int `json:"skipped_virtual"`
	SkippedState     int `json:"skipped_state"`
	SkippedInvalidIP int `json:"skipped_invalid_ip"`
	LinkLocalRows    int `json:"link_local_rows"`
}

// IsValidNeighborState 判断邻居表条目状态是否在允许集合（REACHABLE/STALE/DELAY/PROBE）内。
func IsValidNeighborState(state int) bool {
	if state&(NUDFailed|NUDIncomplete|NUDNoARP) != 0 {
		return false
	}
	return state&allowedNeighborStates != 0
}

// DiscoverNeighbors 从 netx.SysNet 读取 ARP/NDP 邻居表（仅物理网卡、仅有效状态，排除虚拟网卡、组播与假 IP）。
// IPv6 链路本地地址（fe80::/10）作为该 MAC 的附属信息记录在 LinkLocalIP，绝不放入 discovered_ips。
func DiscoverNeighbors(sys netx.SysNet, ifaceName string, now time.Time) ([]device.ObservationInput, NeighborStats, error) {
	if sys == nil {
		return nil, NeighborStats{}, fmt.Errorf("sysnet is nil")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	links, err := sys.Links()
	if err != nil {
		return nil, NeighborStats{}, fmt.Errorf("list links for neighbor discovery: %w", err)
	}

	targetIface := strings.TrimSpace(ifaceName)
	allowedByIndex := make(map[int]string, len(links))
	allowedByName := make(map[string]bool, len(links))
	for _, lk := range links {
		if netx.IsVirtualLink(lk) || !lk.IsUp {
			continue
		}
		if targetIface != "" && lk.Name != targetIface {
			continue
		}
		allowedByIndex[lk.Index] = lk.Name
		allowedByName[lk.Name] = true
	}

	neighs, err := sys.Neighbors(targetIface, netx.FamilyAny)
	if err != nil {
		return nil, NeighborStats{}, fmt.Errorf("read neighbors: %w", err)
	}

	var stats NeighborStats
	out := make([]device.ObservationInput, 0, len(neighs))

	for _, n := range neighs {
		stats.TotalRows++

		resolvedLink := strings.TrimSpace(n.LinkName)
		if resolvedLink == "" && n.LinkIndex > 0 {
			resolvedLink = allowedByIndex[n.LinkIndex]
		}
		if resolvedLink == "" || !allowedByName[resolvedLink] {
			stats.SkippedVirtual++
			continue
		}
		if !IsValidNeighborState(n.State) {
			stats.SkippedState++
			continue
		}
		if device.IsInvalidDiscoveryMAC(n.MAC) {
			stats.SkippedInvalidIP++
			continue
		}
		mac, err := device.NormalizeMAC(n.MAC)
		if err != nil || mac == "" {
			stats.SkippedInvalidIP++
			continue
		}
		if !n.IP.IsValid() {
			stats.SkippedInvalidIP++
			continue
		}
		ipNorm, fam, isLL, ok := device.NormalizeDiscoveryIP(n.IP.String())
		if !ok {
			stats.SkippedInvalidIP++
			continue
		}

		if isLL {
			if fam == 6 {
				stats.LinkLocalRows++
				stats.AcceptedRows++
				out = append(out, device.ObservationInput{
					MAC:         mac,
					LinkLocalIP: ipNorm,
					Source:      device.ObsSourceNeighbor,
					Interface:   resolvedLink,
					ObservedAt:  now,
				})
			} else {
				stats.SkippedInvalidIP++
			}
			continue
		}

		stats.AcceptedRows++
		out = append(out, device.ObservationInput{
			MAC:        mac,
			IP:         ipNorm,
			Source:     device.ObsSourceNeighbor,
			Interface:  resolvedLink,
			ObservedAt: now,
		})
	}

	return out, stats, nil
}

// DiscoverLocalHost 采集当前运行 ohmynet 的宿主机物理出口网卡 MAC 与本机 IPv4/IPv6 地址，
// 弥补 Linux 内核 ARP/NDP 邻居表不包含本机网卡地址的盲区（避免本机流量长期滞留在未匹配 IP 提示中）。
// 仅当物理出口具备有效非虚拟硬件 MAC 时产出观测，detail 标记 local_host=true 便于自动推断为服务器/NAS。
func DiscoverLocalHost(netMgr *netx.Manager, ifaceName string, now time.Time) ([]device.ObservationInput, error) {
	if netMgr == nil {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	egress, err := netMgr.PhysicalEgressFor(ifaceName)
	if err != nil || egress == nil {
		return nil, nil
	}
	if device.IsInvalidDiscoveryMAC(egress.HardwareMAC) {
		return nil, nil
	}
	mac, err := device.NormalizeMAC(egress.HardwareMAC)
	if err != nil || mac == "" {
		return nil, nil
	}

	hostName, _ := os.Hostname()
	hostName = strings.TrimSpace(hostName)

	candidates := make([]string, 0, 2)
	if egress.IPv4.IsValid() {
		candidates = append(candidates, egress.IPv4.Unmap().String())
	}
	if egress.IPv6.IsValid() {
		candidates = append(candidates, egress.IPv6.Unmap().String())
	}

	out := make([]device.ObservationInput, 0, len(candidates))
	for _, rawIP := range candidates {
		ipNorm, _, isLL, ok := device.NormalizeDiscoveryIP(rawIP)
		if !ok || isLL {
			continue
		}
		out = append(out, device.ObservationInput{
			MAC:        mac,
			IP:         ipNorm,
			Source:     device.ObsSourceNeighbor,
			Hostname:   hostName,
			Detail:     map[string]any{"local_host": true},
			Interface:  egress.Interface,
			ObservedAt: now,
		})
	}
	return out, nil
}

// CollectTrafficSourceObservations 通过最小只读接口拉取最近 window 内的 mihomo 连接源 IP（默认 10 分钟）。
func CollectTrafficSourceObservations(ctx context.Context, provider TrafficSourceIPProvider, window time.Duration, now time.Time) ([]device.ObservationInput, error) {
	if provider == nil {
		return nil, nil
	}
	if window <= 0 {
		window = 10 * time.Minute
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ips, err := provider.RecentSourceIPs(ctx, window)
	if err != nil {
		return nil, err
	}
	out := make([]device.ObservationInput, 0, len(ips))
	for _, raw := range ips {
		ipNorm, _, isLL, ok := device.NormalizeDiscoveryIP(raw)
		if !ok || isLL {
			continue
		}
		out = append(out, device.ObservationInput{
			IP:         ipNorm,
			Source:     device.ObsSourceTraffic,
			ObservedAt: now,
		})
	}
	return out, nil
}
