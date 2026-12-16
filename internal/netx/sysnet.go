// Package netx 提供物理出口网卡选择、绑定物理源地址的 Dialer/HTTP 客户端、
// 自建公共 DNS 解析器（绕过系统 fake-ip 劫持）以及出站连接追踪能力。
package netx

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Derrors/ohmynet/internal/netx/ipclass"
)

const (
	// FamilyAny 表示同时匹配 IPv4 与 IPv6。
	FamilyAny = 0
	// FamilyV4 表示 IPv4 地址族。
	FamilyV4 = 4
	// FamilyV6 表示 IPv6 地址族。
	FamilyV6 = 6

	// RouteTableMain 为 Linux main 路由表编号。
	RouteTableMain = 254

	// IPv6 地址标志位（与 Linux kernel include/uapi/linux/if_addr.h 一致）。
	FlagIPv6Temporary  = 0x01 // IFA_F_TEMPORARY / IFA_F_SECONDARY
	FlagIPv6Deprecated = 0x20 // IFA_F_DEPRECATED
	FlagIPv6Tentative  = 0x40 // IFA_F_TENTATIVE
	FlagIPv6Permanent  = 0x80 // IFA_F_PERMANENT

	// ScopeGlobal 表示全局作用域（RT_SCOPE_UNIVERSE = 0）。
	ScopeGlobal = 0
)

var (
	// DefaultDNSUpstreams 为默认公共 DNS 上游（IP 字面量，避免解析自身陷入循环）。
	// IPv6 上游仅在宿主机拥有公网 IPv6 稳定地址时启用。
	DefaultDNSUpstreams = []string{
		"223.5.5.5:53",
		"119.29.29.29:53",
		"[2400:3200::1]:53",
	}

	// ErrNoPhysicalEgress 表示无法在 main 表中找到非 TUN 的物理默认出口网卡。
	ErrNoPhysicalEgress = errors.New("no physical default egress interface found in main routing table")
	// ErrDNSFakeIPHijack 表示解析结果落入 fake-ip 网段（198.18.0.0/15 或 fc00::/18）。
	ErrDNSFakeIPHijack = errors.New("dns response contains fake-ip address in 198.18.0.0/15 or fc00::/18")
)

// LinkInfo 描述系统网络接口基础信息及底层拓扑关系。
type LinkInfo struct {
	Index              int      `json:"index"`
	Name               string   `json:"name"`
	Type               string   `json:"type"`
	HardwareAddr       string   `json:"hardware_addr,omitempty"`
	IsTUN              bool     `json:"is_tun"`
	IsUp               bool     `json:"is_up"`
	IsLoopback         bool     `json:"is_loopback"`
	MasterIndex        int      `json:"master_index,omitempty"`
	BridgePorts        []string `json:"bridge_ports,omitempty"`
	LowerLinks         []string `json:"lower_links,omitempty"`
	PhysicalDevice     *bool    `json:"physical_device,omitempty"`
	TopologyUnreliable bool     `json:"topology_unreliable,omitempty"`
}

// InspectSysfsLinkTopology 通过读取 sysfs（默认 /sys/class/net）判断接口真实硬件与拓扑关系：
//   - physicalDevice：<root>/<if>/device 存在即为物理硬件接口；
//   - bridgePorts：<root>/<if>/brif/* 下的网桥端口名；
//   - lowerLinks：<root>/<if>/lower_* 符号链接与 bonding/slaves 下的下层接口名（覆盖 VLAN/bond/聚合）。
//
// 当 sysfs 目录不可读或返回权限/IO 错误时返回非 nil 错误，绝不静默退化为全虚拟网卡。
func InspectSysfsLinkTopology(sysNetRoot, linkName string) (physicalDevice bool, bridgePorts []string, lowerLinks []string, err error) {
	if strings.TrimSpace(sysNetRoot) == "" || strings.TrimSpace(linkName) == "" {
		return false, nil, nil, errors.New("empty sysfs root or link name")
	}
	if strings.ContainsAny(linkName, "/\\") || linkName == "." || linkName == ".." {
		return false, nil, nil, fmt.Errorf("invalid link name %q", linkName)
	}
	ifDir := filepath.Join(sysNetRoot, linkName)
	entries, err := os.ReadDir(ifDir)
	if err != nil {
		return false, nil, nil, fmt.Errorf("read sysfs link dir %q: %w", ifDir, err)
	}
	if _, statErr := os.Lstat(filepath.Join(ifDir, "device")); statErr == nil {
		physicalDevice = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return false, nil, nil, fmt.Errorf("stat sysfs device %q: %w", linkName, statErr)
	}
	if brEntries, brErr := os.ReadDir(filepath.Join(ifDir, "brif")); brErr == nil {
		if len(brEntries) > 0 {
			bridgePorts = make([]string, 0, len(brEntries))
			for _, ent := range brEntries {
				if n := strings.TrimSpace(ent.Name()); n != "" {
					bridgePorts = append(bridgePorts, n)
				}
			}
			sort.Strings(bridgePorts)
		}
	} else if !errors.Is(brErr, os.ErrNotExist) {
		return false, nil, nil, fmt.Errorf("read sysfs brif %q: %w", linkName, brErr)
	}
	lowerSeen := make(map[string]struct{})
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasPrefix(name, "lower_") {
			continue
		}
		lower := strings.TrimPrefix(name, "lower_")
		if lower != "" {
			lowerSeen[lower] = struct{}{}
		}
	}
	if raw, slaveErr := os.ReadFile(filepath.Join(ifDir, "bonding", "slaves")); slaveErr == nil {
		for _, f := range strings.Fields(string(raw)) {
			if f != "" {
				lowerSeen[f] = struct{}{}
			}
		}
	} else if !errors.Is(slaveErr, os.ErrNotExist) {
		return false, nil, nil, fmt.Errorf("read sysfs bonding slaves %q: %w", linkName, slaveErr)
	}
	if len(lowerSeen) > 0 {
		lowerLinks = make([]string, 0, len(lowerSeen))
		for n := range lowerSeen {
			lowerLinks = append(lowerLinks, n)
		}
		sort.Strings(lowerLinks)
	}
	return physicalDevice, bridgePorts, lowerLinks, nil
}

// EnrichLinksWithSysfsTopology 对网卡基础列表叠加 sysfs 拓扑信息（TUN 标识、硬件设备、网桥端口与下层接口）：
//   - 当 sysfs 根目录不可读或为空时，保留原始网卡列表（确保物理出口选择、设备发现与链路诊断不受影响），
//     并为全部接口置位 TopologyUnreliable，供局域网直连判定闭环拒绝；
//   - 当单个接口在枚举与 sysfs 读取之间瞬时消失（ENOENT）时跳过该条目；读取返回非 ENOENT 错误时置位 TopologyUnreliable。
func EnrichLinksWithSysfsTopology(sysNetRoot string, links []LinkInfo) []LinkInfo {
	sysRoot := strings.TrimSpace(sysNetRoot)
	if sysRoot == "" {
		sysRoot = "/sys/class/net"
	}
	rootEntries, rootErr := os.ReadDir(sysRoot)
	sysfsUnavailable := rootErr != nil || len(rootEntries) == 0

	out := make([]LinkInfo, 0, len(links))
	for _, item := range links {
		if !item.IsTUN {
			if item.Name != "" {
				if _, err := os.Stat(filepath.Join(sysRoot, item.Name, "tun_flags")); err == nil {
					item.IsTUN = true
				}
			}
			t := strings.ToLower(item.Type)
			if t == "tun" || t == "tuntap" {
				item.IsTUN = true
			}
		}
		if sysfsUnavailable {
			item.TopologyUnreliable = true
		} else {
			hasDev, brPorts, lowerLinks, topoErr := InspectSysfsLinkTopology(sysRoot, item.Name)
			if topoErr != nil {
				if errors.Is(topoErr, os.ErrNotExist) {
					// 接口在枚举与 sysfs 读取之间瞬时消失时跳过该条目，避免单接口抖动误报。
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
	return out
}

// RouteInfo 描述路由表中的单条路由。
type RouteInfo struct {
	Table     int          `json:"table"`
	Family    int          `json:"family"`
	Dst       netip.Prefix `json:"dst"`
	IsDefault bool         `json:"is_default"`
	Gw        netip.Addr   `json:"gw"`
	Src       netip.Addr   `json:"src"`
	LinkIndex int          `json:"link_index"`
	LinkName  string       `json:"link_name"`
	Metric    int          `json:"metric"`
	Protocol  int          `json:"protocol"`
}

// RuleInfo 描述 Linux 策略路由规则（ip rule）。
type RuleInfo struct {
	Family   int          `json:"family"`
	Priority int          `json:"priority"`
	Table    int          `json:"table"`
	Src      netip.Prefix `json:"src"`
	Dst      netip.Prefix `json:"dst"`
	IifName  string       `json:"iif_name,omitempty"`
	OifName  string       `json:"oif_name,omitempty"`
}

// IPAddrInfo 描述网卡上的 IPv4/IPv6 地址及其内核标志和有效期。
type IPAddrInfo struct {
	LinkIndex   int        `json:"link_index"`
	LinkName    string     `json:"link_name"`
	IP          netip.Addr `json:"ip"`
	PrefixLen   int        `json:"prefix_len"`
	Scope       int        `json:"scope"`
	Flags       uint32     `json:"flags"`
	Temporary   bool       `json:"temporary"`
	Deprecated  bool       `json:"deprecated"`
	Permanent   bool       `json:"permanent"`
	PreferedLft int        `json:"prefered_lft"`
	ValidLft    int        `json:"valid_lft"`
}

// NeighInfo 描述邻居表（ARP / NDP）中的单条记录。
type NeighInfo struct {
	LinkIndex int        `json:"link_index"`
	LinkName  string     `json:"link_name"`
	IP        netip.Addr `json:"ip"`
	MAC       string     `json:"mac"`
	State     int        `json:"state"`
}

// RouteLookupResult 表示内核 RTM_GETROUTE（等价于 ip route get）查询结果。
type RouteLookupResult struct {
	LinkIndex int        `json:"link_index"`
	LinkName  string     `json:"link_name"`
	Gw        netip.Addr `json:"gw"`
	Src       netip.Addr `json:"src"`
	Table     int        `json:"table"`
}

// SysNet 封装所有读取宿主机网卡、路由、策略规则、IPv6 标志和邻居表的系统调用，
// 以便单元测试注入录制样例数据。
type SysNet interface {
	Links() ([]LinkInfo, error)
	Addrs(linkName string) ([]IPAddrInfo, error)
	Routes(table int, family int) ([]RouteInfo, error)
	Rules(family int) ([]RuleInfo, error)
	RouteGet(dst netip.Addr, src netip.Addr) (RouteLookupResult, error)
	Neighbors(linkName string, family int) ([]NeighInfo, error)
}

// IsFakeIP 判断地址是否位于 mihomo/Clash 默认 fake-ip 网段（IPv4 198.18.0.0/15 或 IPv6 fc00::/18）。
func IsFakeIP(addr netip.Addr) bool {
	return ipclass.IsFakeIP(addr)
}

// IsCGNAT 判断地址是否位于 RFC 6598 运营商级 NAT 地址段（100.64.0.0/10）。
func IsCGNAT(addr netip.Addr) bool {
	return ipclass.IsCGNAT(addr)
}

// IsPrivateIPv4 判断地址是否为 RFC 1918 私网 IPv4 地址。
func IsPrivateIPv4(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	return addr.Is4() && addr.IsPrivate()
}

// IsULA 判断地址是否为 IPv6 唯一本地地址（fc00::/7）。
func IsULA(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	return addr.Is6() && addr.IsPrivate()
}

// IsPublicGlobalIP 判断地址是否适合写入公网 DNS 记录（统一委托 internal/netx/ipclass）。
func IsPublicGlobalIP(addr netip.Addr) bool {
	return ipclass.Check(addr, ipclass.Options{
		AllowDocumentation: true,
		AllowIPv4Mapped:    true,
	}) == nil
}

// ParseProcIfInet6 解析 Linux /proc/net/if_inet6 格式内容。
// 每行 6 列：<32位十六进制IPv6> <网卡索引hex> <前缀长度hex> <scope hex> <flags hex> <网卡名>
func ParseProcIfInet6(r io.Reader) ([]IPAddrInfo, error) {
	scanner := bufio.NewScanner(r)
	out := make([]IPAddrInfo, 0, 8)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			return nil, fmt.Errorf("parse if_inet6 line %d: expected 6 fields, got %d", lineNo, len(fields))
		}
		rawIP, err := hex.DecodeString(fields[0])
		if err != nil || len(rawIP) != 16 {
			return nil, fmt.Errorf("parse if_inet6 line %d: invalid ipv6 hex", lineNo)
		}
		addr, ok := netip.AddrFromSlice(rawIP)
		if !ok {
			return nil, fmt.Errorf("parse if_inet6 line %d: invalid ipv6 address", lineNo)
		}
		idx, err := strconv.ParseInt(fields[1], 16, 32)
		if err != nil {
			return nil, fmt.Errorf("parse if_inet6 line %d: invalid link index: %w", lineNo, err)
		}
		plen, err := strconv.ParseInt(fields[2], 16, 32)
		if err != nil {
			return nil, fmt.Errorf("parse if_inet6 line %d: invalid prefix length: %w", lineNo, err)
		}
		scope, err := strconv.ParseInt(fields[3], 16, 32)
		if err != nil {
			return nil, fmt.Errorf("parse if_inet6 line %d: invalid scope: %w", lineNo, err)
		}
		flags, err := strconv.ParseUint(fields[4], 16, 32)
		if err != nil {
			return nil, fmt.Errorf("parse if_inet6 line %d: invalid flags: %w", lineNo, err)
		}
		out = append(out, IPAddrInfo{
			LinkIndex:  int(idx),
			LinkName:   fields[5],
			IP:         addr,
			PrefixLen:  int(plen),
			Scope:      int(scope),
			Flags:      uint32(flags),
			Temporary:  flags&FlagIPv6Temporary != 0,
			Deprecated: flags&FlagIPv6Deprecated != 0,
			Permanent:  flags&FlagIPv6Permanent != 0,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// NormalizeDNSUpstream 校验并规范化单个 DNS 上游地址。
// 严格仅接受 IP 或 IP:port 字面量，拒绝任何主机名（防止解析自身上游陷入循环）及 fake-ip 地址。
func NormalizeDNSUpstream(raw string) (string, netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", netip.Addr{}, errors.New("dns upstream is empty")
	}

	// 尝试直接作为裸 IP 解析（无端口）
	if ip, err := netip.ParseAddr(s); err == nil {
		ip = ip.Unmap()
		if IsFakeIP(ip) {
			return "", netip.Addr{}, fmt.Errorf("dns upstream %q must not be in fake-ip range", s)
		}
		return net.JoinHostPort(ip.String(), "53"), ip, nil
	}

	// 尝试按 host:port 解析
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("dns upstream %q must be an IP or IP:port literal", s)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("dns upstream %q must use an IP literal, not a hostname", s)
	}
	ip = ip.Unmap()
	if IsFakeIP(ip) {
		return "", netip.Addr{}, fmt.Errorf("dns upstream %q must not be in fake-ip range", s)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", netip.Addr{}, fmt.Errorf("dns upstream %q has invalid port %q", s, portStr)
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), ip, nil
}
