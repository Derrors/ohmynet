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
	"strconv"
	"strings"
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
	// fakeIPPrefix 为 Clash/mihomo fake-ip 默认占用的 IPv4 RFC 2544 网段（198.18.0.0/15）。
	fakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")
	// fakeIPv6Prefix 为 mihomo 默认占用的 IPv6 fake-ip 网段（fc00::/18）；
	// 按 RFC 4193，局域网本地分配的 ULA 位于 fd00::/8，fc00::/8 未分配。
	fakeIPv6Prefix = netip.MustParsePrefix("fc00::/18")
	// cgnatPrefix 为 RFC 6598 运营商级 NAT 共享地址段（100.64.0.0/10）。
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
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

// LinkInfo 描述系统网络接口基础信息。
type LinkInfo struct {
	Index        int    `json:"index"`
	Name         string `json:"name"`
	Type         string `json:"type"`
	HardwareAddr string `json:"hardware_addr,omitempty"`
	IsTUN        bool   `json:"is_tun"`
	IsUp         bool   `json:"is_up"`
	IsLoopback   bool   `json:"is_loopback"`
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
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return fakeIPPrefix.Contains(addr)
	}
	return fakeIPv6Prefix.Contains(addr)
}

// IsCGNAT 判断地址是否位于 RFC 6598 运营商级 NAT 地址段（100.64.0.0/10）。
func IsCGNAT(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	return addr.Is4() && cgnatPrefix.Contains(addr)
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

// IsPublicGlobalIP 判断地址是否适合写入公网 DNS 记录（拒绝私网、链路本地、回环、多播、ULA、CGNAT、fake-ip）。
func IsPublicGlobalIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if IsFakeIP(addr) || IsCGNAT(addr) {
		return false
	}
	return true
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
