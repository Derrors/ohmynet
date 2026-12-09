// Package ipsource 实现 DDNS 的 5 种 IP 来源解析与公网合法性校验。
package ipsource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	KindInterface = "interface"
	KindUPnPWAN   = "upnp_wan"
	KindHTTPEcho  = "http_echo"
	KindNeighbor  = "neighbor"
	KindStatic    = "static"

	DefaultIPv6PrefixLen = 64
	MinIPv6PrefixLen     = 48
	MaxIPv6PrefixLen     = 64
)

var (
	// ErrInvalidConfig 表示 IP 来源配置参数不合法。
	ErrInvalidConfig = errors.New("invalid ip source configuration")
	// ErrInvalidPublicIP 表示解析得到的 IP 属于私网/链路本地/ULA/CGNAT/fake-ip 等不可写入公网 DNS 的地址。
	ErrInvalidPublicIP = errors.New("resolved IP is not a valid public global unicast address")
	// ErrIPNotFound 表示未从指定来源找到符合条件的 IP 地址。
	ErrIPNotFound = errors.New("no matching IP address found from source")
)

// Config 描述一条持久化在 ip_sources 集合中的 IP 来源配置。
type Config struct {
	ID     string          `json:"id"`
	Name   string          `json:"name"`
	Kind   string          `json:"kind"`
	Family int             `json:"family"` // 4 | 6
	Params json.RawMessage `json:"params"`
}

// InterfaceParams 定义 interface 来源的 JSON 参数。
type InterfaceParams struct {
	Interface   string `json:"interface,omitempty"`    // 为空时自动选择物理出口网卡
	IPv6Suffix  string `json:"ipv6_suffix,omitempty"`  // 可选静态接口 ID（如 "::1234:5678:9abc:def0"）
	PrefixLen   int    `json:"prefix_len,omitempty"`   // 默认 64，允许 48~64
	MatchPrefix string `json:"match_prefix,omitempty"` // 可选 CIDR 筛选多前缀
}

// NeighborParams 定义 neighbor（NDP）来源的 JSON 参数。
type NeighborParams struct {
	MAC       string `json:"mac"`                 // 目标内网设备的 MAC 地址
	Interface string `json:"interface,omitempty"` // 为空时默认物理出口网卡
}

// StaticParams 定义 static 来源的 JSON 参数。
type StaticParams struct {
	IP string `json:"ip"`
}

// EchoQuerier 定义复用 netdiag 多源回显的最小接口。
type EchoQuerier interface {
	QueryPublicIP(ctx context.Context, family int) (netip.Addr, error)
}

// Resolver 负责解析所有支持的 IP 来源并执行公网地址校验。
type Resolver struct {
	netMgr *netx.Manager
	upnp   netdiag.UPnPClient
	echo   EchoQuerier
}

// NewResolver 创建 IP 来源解析器。
func NewResolver(netMgr *netx.Manager, upnp netdiag.UPnPClient, echo EchoQuerier) *Resolver {
	return &Resolver{
		netMgr: netMgr,
		upnp:   upnp,
		echo:   echo,
	}
}

// ValidateConfig 校验 IP 来源配置合法性并返回规范化后的 Params JSON。
func ValidateConfig(kind string, family int, rawParams json.RawMessage) (json.RawMessage, error) {
	if family != netx.FamilyV4 && family != netx.FamilyV6 {
		return nil, fmt.Errorf("%w: family must be 4 or 6", ErrInvalidConfig)
	}
	if len(rawParams) == 0 {
		rawParams = json.RawMessage(`{}`)
	}

	switch kind {
	case KindInterface:
		var p InterfaceParams
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, fmt.Errorf("%w: invalid interface params JSON: %v", ErrInvalidConfig, err)
		}
		p.Interface = strings.TrimSpace(p.Interface)
		p.IPv6Suffix = strings.TrimSpace(p.IPv6Suffix)
		p.MatchPrefix = strings.TrimSpace(p.MatchPrefix)
		if p.IPv6Suffix != "" {
			if family != netx.FamilyV6 {
				return nil, fmt.Errorf("%w: ipv6_suffix is only valid for family 6", ErrInvalidConfig)
			}
			if p.PrefixLen == 0 {
				p.PrefixLen = DefaultIPv6PrefixLen
			}
			if p.PrefixLen < MinIPv6PrefixLen || p.PrefixLen > MaxIPv6PrefixLen {
				return nil, fmt.Errorf("%w: prefix_len must be between %d and %d", ErrInvalidConfig, MinIPv6PrefixLen, MaxIPv6PrefixLen)
			}
			suffixAddr, err := netip.ParseAddr(p.IPv6Suffix)
			if err != nil || !suffixAddr.Is6() {
				return nil, fmt.Errorf("%w: ipv6_suffix %q is not a valid IPv6 address", ErrInvalidConfig, p.IPv6Suffix)
			}
			if err := validateSuffixUpperBitsZero(suffixAddr, p.PrefixLen); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
			}
			p.IPv6Suffix = suffixAddr.String()
		} else if p.PrefixLen != 0 && (p.PrefixLen < MinIPv6PrefixLen || p.PrefixLen > MaxIPv6PrefixLen) {
			return nil, fmt.Errorf("%w: prefix_len must be between %d and %d", ErrInvalidConfig, MinIPv6PrefixLen, MaxIPv6PrefixLen)
		}
		if p.MatchPrefix != "" {
			if family != netx.FamilyV6 {
				return nil, fmt.Errorf("%w: match_prefix is only valid for family 6", ErrInvalidConfig)
			}
			pfx, err := netip.ParsePrefix(p.MatchPrefix)
			if err != nil || !pfx.Addr().Is6() {
				return nil, fmt.Errorf("%w: invalid IPv6 match_prefix %q", ErrInvalidConfig, p.MatchPrefix)
			}
			p.MatchPrefix = pfx.Masked().String()
		}
		return marshalCompact(p)

	case KindUPnPWAN:
		if family != netx.FamilyV4 {
			return nil, fmt.Errorf("%w: upnp_wan only supports IPv4 (family 4)", ErrInvalidConfig)
		}
		return json.RawMessage(`{}`), nil

	case KindHTTPEcho:
		return json.RawMessage(`{}`), nil

	case KindNeighbor:
		if family != netx.FamilyV6 {
			return nil, fmt.Errorf("%w: neighbor NDP source only supports IPv6 (family 6)", ErrInvalidConfig)
		}
		var p NeighborParams
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, fmt.Errorf("%w: invalid neighbor params JSON: %v", ErrInvalidConfig, err)
		}
		mac, err := net.ParseMAC(strings.TrimSpace(p.MAC))
		if err != nil {
			return nil, fmt.Errorf("%w: invalid MAC address %q", ErrInvalidConfig, p.MAC)
		}
		p.MAC = strings.ToLower(mac.String())
		p.Interface = strings.TrimSpace(p.Interface)
		return marshalCompact(p)

	case KindStatic:
		var p StaticParams
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, fmt.Errorf("%w: invalid static params JSON: %v", ErrInvalidConfig, err)
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(p.IP))
		if err != nil {
			return nil, fmt.Errorf("%w: invalid static IP %q", ErrInvalidConfig, p.IP)
		}
		ip = ip.Unmap()
		if err := ValidatePublicRecordIP(ip, family); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
		p.IP = ip.String()
		return marshalCompact(p)

	default:
		return nil, fmt.Errorf("%w: unsupported ip source kind %q", ErrInvalidConfig, kind)
	}
}

// ValidatePublicRecordIP 严格校验地址是否允许写入公网 DNS（A/AAAA）记录：
// 拒绝私网、CGNAT、链路本地、回环、多播、未指定、ULA、fake-ip（198.18.0.0/15）以及地址族不匹配。
func ValidatePublicRecordIP(addr netip.Addr, family int) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: empty address", ErrInvalidPublicIP)
	}
	addr = addr.Unmap()
	if family == netx.FamilyV4 && !addr.Is4() {
		return fmt.Errorf("%w: expected IPv4 address, got %s", ErrInvalidPublicIP, addr)
	}
	if family == netx.FamilyV6 && !addr.Is6() {
		return fmt.Errorf("%w: expected IPv6 address, got %s", ErrInvalidPublicIP, addr)
	}
	switch {
	case netx.IsFakeIP(addr):
		return fmt.Errorf("%w: fake-ip address %s is forbidden in public DNS", ErrInvalidPublicIP, addr)
	case netx.IsPrivateIPv4(addr):
		return fmt.Errorf("%w: private IPv4 address %s is forbidden in public DNS", ErrInvalidPublicIP, addr)
	case netx.IsCGNAT(addr):
		return fmt.Errorf("%w: CGNAT address %s is forbidden in public DNS", ErrInvalidPublicIP, addr)
	case netx.IsULA(addr):
		return fmt.Errorf("%w: IPv6 ULA address %s is forbidden in public DNS", ErrInvalidPublicIP, addr)
	case addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast():
		return fmt.Errorf("%w: link-local address %s is forbidden in public DNS", ErrInvalidPublicIP, addr)
	case addr.IsLoopback():
		return fmt.Errorf("%w: loopback address %s is forbidden in public DNS", ErrInvalidPublicIP, addr)
	case addr.IsMulticast() || addr.IsUnspecified():
		return fmt.Errorf("%w: non-unicast address %s is forbidden in public DNS", ErrInvalidPublicIP, addr)
	case !netx.IsPublicGlobalIP(addr):
		return fmt.Errorf("%w: address %s is not globally routable", ErrInvalidPublicIP, addr)
	}
	return nil
}

// Resolve 根据配置解析当前目标 IP，并强制通过公网地址合法性校验。
func (r *Resolver) Resolve(ctx context.Context, cfg Config) (netip.Addr, error) {
	var (
		ip  netip.Addr
		err error
	)
	switch cfg.Kind {
	case KindInterface:
		ip, err = r.resolveInterface(cfg)
	case KindUPnPWAN:
		ip, err = r.resolveUPnPWAN(ctx)
	case KindHTTPEcho:
		ip, err = r.resolveHTTPEcho(ctx, cfg.Family)
	case KindNeighbor:
		ip, err = r.resolveNeighbor(cfg)
	case KindStatic:
		ip, err = r.resolveStatic(cfg)
	default:
		return netip.Addr{}, fmt.Errorf("%w: unsupported kind %q", ErrInvalidConfig, cfg.Kind)
	}
	if err != nil {
		return netip.Addr{}, err
	}
	if err := ValidatePublicRecordIP(ip, cfg.Family); err != nil {
		return netip.Addr{}, err
	}
	return ip.Unmap(), nil
}

func (r *Resolver) resolveInterface(cfg Config) (netip.Addr, error) {
	if r.netMgr == nil || r.netMgr.Sys() == nil {
		return netip.Addr{}, errors.New("netx manager unavailable")
	}
	var p InterfaceParams
	if len(cfg.Params) > 0 {
		if err := json.Unmarshal(cfg.Params, &p); err != nil {
			return netip.Addr{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
	}

	iface := strings.TrimSpace(p.Interface)
	if iface == "" {
		egress, err := r.netMgr.PhysicalEgress()
		if err != nil {
			return netip.Addr{}, fmt.Errorf("select physical egress: %w", err)
		}
		iface = egress.Interface
	}

	addrs, err := r.netMgr.Sys().Addrs(iface)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("read addresses on interface %q: %w", iface, err)
	}

	if cfg.Family == netx.FamilyV4 {
		cands := make([]netip.Addr, 0, len(addrs))
		for _, a := range addrs {
			if a.IP.IsValid() && a.IP.Unmap().Is4() && !a.IP.IsLoopback() && !a.IP.IsLinkLocalUnicast() {
				cands = append(cands, a.IP.Unmap())
			}
		}
		if len(cands) == 0 {
			return netip.Addr{}, fmt.Errorf("%w: interface %q has no IPv4 address", ErrIPNotFound, iface)
		}
		sort.Slice(cands, func(i, j int) bool { return cands[i].Compare(cands[j]) < 0 })
		return cands[0], nil
	}

	var matchPrefix *netip.Prefix
	if strings.TrimSpace(p.MatchPrefix) != "" {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(p.MatchPrefix))
		if err != nil {
			return netip.Addr{}, fmt.Errorf("%w: invalid match_prefix %q", ErrInvalidConfig, p.MatchPrefix)
		}
		matchPrefix = &pfx
	}

	stable, ok := netx.SelectStableGlobalIPv6(addrs, matchPrefix)
	if !ok {
		return netip.Addr{}, fmt.Errorf("%w: interface %q has no stable global IPv6 address", ErrIPNotFound, iface)
	}

	if strings.TrimSpace(p.IPv6Suffix) == "" {
		return stable.IP, nil
	}

	prefixLen := p.PrefixLen
	if prefixLen == 0 {
		prefixLen = DefaultIPv6PrefixLen
	}
	suffixAddr, err := netip.ParseAddr(strings.TrimSpace(p.IPv6Suffix))
	if err != nil || !suffixAddr.Is6() {
		return netip.Addr{}, fmt.Errorf("%w: invalid ipv6_suffix %q", ErrInvalidConfig, p.IPv6Suffix)
	}
	return SpliceIPv6PrefixSuffix(stable.IP, prefixLen, suffixAddr)
}

// SpliceIPv6PrefixSuffix 取 base 的前 prefixLen 位作为网络前缀，其余位取自 suffix（接口 ID）。
// 允许 prefixLen 在 48~64 之间（含非 8 字节对齐的任意位宽），并要求 suffix 的前 prefixLen 位全为 0。
func SpliceIPv6PrefixSuffix(base netip.Addr, prefixLen int, suffix netip.Addr) (netip.Addr, error) {
	base = base.Unmap()
	suffix = suffix.Unmap()
	if !base.IsValid() || !base.Is6() {
		return netip.Addr{}, fmt.Errorf("%w: base address must be IPv6", ErrInvalidConfig)
	}
	if !suffix.IsValid() || !suffix.Is6() {
		return netip.Addr{}, fmt.Errorf("%w: suffix must be IPv6", ErrInvalidConfig)
	}
	if prefixLen < MinIPv6PrefixLen || prefixLen > MaxIPv6PrefixLen {
		return netip.Addr{}, fmt.Errorf("%w: prefix_len %d out of range [%d,%d]", ErrInvalidConfig, prefixLen, MinIPv6PrefixLen, MaxIPv6PrefixLen)
	}
	if err := validateSuffixUpperBitsZero(suffix, prefixLen); err != nil {
		return netip.Addr{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}

	bBytes := base.As16()
	sBytes := suffix.As16()
	var out [16]byte

	fullBytes := prefixLen / 8
	remBits := prefixLen % 8

	for i := 0; i < 16; i++ {
		switch {
		case i < fullBytes:
			out[i] = bBytes[i]
		case i == fullBytes && remBits > 0:
			mask := byte(0xff << (8 - remBits))
			out[i] = (bBytes[i] & mask) | (sBytes[i] & ^mask)
		default:
			out[i] = sBytes[i]
		}
	}
	return netip.AddrFrom16(out), nil
}

func validateSuffixUpperBitsZero(suffix netip.Addr, prefixLen int) error {
	sBytes := suffix.As16()
	fullBytes := prefixLen / 8
	remBits := prefixLen % 8

	for i := 0; i < fullBytes; i++ {
		if sBytes[i] != 0 {
			return fmt.Errorf("ipv6_suffix %s has non-zero bits within prefix_len /%d", suffix, prefixLen)
		}
	}
	if remBits > 0 {
		mask := byte(0xff << (8 - remBits))
		if sBytes[fullBytes]&mask != 0 {
			return fmt.Errorf("ipv6_suffix %s has non-zero bits within prefix_len /%d", suffix, prefixLen)
		}
	}
	return nil
}

func (r *Resolver) resolveUPnPWAN(ctx context.Context) (netip.Addr, error) {
	if r.upnp == nil {
		return netip.Addr{}, errors.New("upnp client unavailable")
	}
	return r.upnp.ExternalIPv4(ctx)
}

func (r *Resolver) resolveHTTPEcho(ctx context.Context, family int) (netip.Addr, error) {
	if r.echo == nil {
		return netip.Addr{}, errors.New("http echo client unavailable")
	}
	return r.echo.QueryPublicIP(ctx, family)
}

func (r *Resolver) resolveNeighbor(cfg Config) (netip.Addr, error) {
	if r.netMgr == nil || r.netMgr.Sys() == nil {
		return netip.Addr{}, errors.New("netx manager unavailable")
	}
	var p NeighborParams
	if err := json.Unmarshal(cfg.Params, &p); err != nil {
		return netip.Addr{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	targetMAC, err := net.ParseMAC(strings.TrimSpace(p.MAC))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: invalid MAC %q", ErrInvalidConfig, p.MAC)
	}
	wantMAC := strings.ToLower(targetMAC.String())

	iface := strings.TrimSpace(p.Interface)
	if iface == "" {
		if egress, err := r.netMgr.PhysicalEgress(); err == nil {
			iface = egress.Interface
		}
	}

	neighs, err := r.netMgr.Sys().Neighbors(iface, netx.FamilyV6)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("query IPv6 neighbors: %w", err)
	}

	// 优先选择可达/活跃状态的全局单播 IPv6 地址（NUD_REACHABLE=0x02, NUD_STALE=0x04, NUD_DELAY=0x08, NUD_PROBE=0x10）。
	type cand struct {
		ip       netip.Addr
		priority int
	}
	cands := make([]cand, 0, 2)
	for _, n := range neighs {
		if !strings.EqualFold(n.MAC, wantMAC) {
			continue
		}
		if !n.IP.IsValid() || !n.IP.Is6() {
			continue
		}
		if !netx.IsPublicGlobalIP(n.IP) {
			continue
		}
		prio := 1
		switch n.State {
		case 0x02: // NUD_REACHABLE
			prio = 4
		case 0x08, 0x10: // NUD_DELAY, NUD_PROBE
			prio = 3
		case 0x04, 0x80: // NUD_STALE, NUD_PERMANENT
			prio = 2
		case 0x20, 0x01: // NUD_FAILED, NUD_INCOMPLETE
			continue
		}
		cands = append(cands, cand{ip: n.IP.Unmap(), priority: prio})
	}
	if len(cands) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: no global IPv6 neighbor found for MAC %s", ErrIPNotFound, wantMAC)
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].priority != cands[j].priority {
			return cands[i].priority > cands[j].priority
		}
		return cands[i].ip.Compare(cands[j].ip) < 0
	})
	return cands[0].ip, nil
}

func (r *Resolver) resolveStatic(cfg Config) (netip.Addr, error) {
	var p StaticParams
	if err := json.Unmarshal(cfg.Params, &p); err != nil {
		return netip.Addr{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(p.IP))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: invalid static IP %q", ErrInvalidConfig, p.IP)
	}
	return ip.Unmap(), nil
}

func marshalCompact(v any) (json.RawMessage, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}
