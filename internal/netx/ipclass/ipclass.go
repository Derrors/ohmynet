// Package ipclass 提供全仓唯一且零外部依赖的公网/特殊地址分类实现，供控制面与 VPS agent 共用。
package ipclass

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrNonPublicIP 表示地址不属于允许的公网单播范围。
var ErrNonPublicIP = errors.New("non-public IP address")

var (
	prefixThisNetV4    = netip.MustParsePrefix("0.0.0.0/8")         // RFC 1122 "This" network
	prefixCGNAT        = netip.MustParsePrefix("100.64.0.0/10")     // RFC 6598 Shared Address Space / CGNAT
	prefixIETFProtoV4  = netip.MustParsePrefix("192.0.0.0/24")      // RFC 6890 IETF Protocol Assignments
	prefixTestNet1V4   = netip.MustParsePrefix("192.0.2.0/24")      // RFC 5737 TEST-NET-1
	prefix6to4RelayV4  = netip.MustParsePrefix("192.88.99.0/24")    // RFC 7526 Deprecated 6to4 Relay Anycast
	prefixFakeIPV4     = netip.MustParsePrefix("198.18.0.0/15")     // RFC 2544 Benchmarking / mihomo fake-ip
	prefixTestNet2V4   = netip.MustParsePrefix("198.51.100.0/24")   // RFC 5737 TEST-NET-2
	prefixTestNet3V4   = netip.MustParsePrefix("203.0.113.0/24")    // RFC 5737 TEST-NET-3
	prefixMulticastV4  = netip.MustParsePrefix("224.0.0.0/4")       // RFC 5771 Multicast
	prefixReservedV4   = netip.MustParsePrefix("240.0.0.0/4")       // RFC 1112 Reserved & Limited Broadcast
	addrBroadcastV4    = netip.MustParseAddr("255.255.255.255")     // Limited Broadcast
	addrCloudMetaV4    = netip.MustParseAddr("169.254.169.254")     // AWS/GCP/Azure metadata
	addrAlibabaMetaV4  = netip.MustParseAddr("100.100.100.200")     // Alibaba Cloud metadata
	prefixV4CompatV6   = netip.MustParsePrefix("::/96")             // Deprecated IPv4-compatible IPv6
	prefixSIITV6       = netip.MustParsePrefix("::ffff:0:0:0/96")   // RFC 2765 / RFC 6052 SIIT IPv4-translated
	prefixNAT64WKP     = netip.MustParsePrefix("64:ff9b::/96")      // RFC 6052 Well-Known NAT64
	prefixNAT64Local   = netip.MustParsePrefix("64:ff9b:1::/48")    // RFC 8215 Local-Use NAT64
	prefixDiscardV6    = netip.MustParsePrefix("100::/64")          // RFC 6666 Discard-Only
	prefixTeredoV6     = netip.MustParsePrefix("2001::/32")         // RFC 4380 Teredo
	prefixBenchmarkV6  = netip.MustParsePrefix("2001:2::/48")       // RFC 5180 Benchmarking
	prefixORCHIDV6     = netip.MustParsePrefix("2001:10::/28")      // RFC 4843 ORCHID
	prefixORCHIDv2V6   = netip.MustParsePrefix("2001:20::/28")      // RFC 7343 ORCHIDv2
	prefixDocV6        = netip.MustParsePrefix("2001:db8::/32")     // RFC 3849 Documentation
	prefix6to4V6       = netip.MustParsePrefix("2002::/16")         // RFC 3056 Deprecated 6to4
	prefixFakeIPV6     = netip.MustParsePrefix("fc00::/18")         // mihomo default IPv6 fake-ip
	prefixULAV6        = netip.MustParsePrefix("fc00::/7")          // RFC 4193 Unique Local Address
	prefixAWSMetaV6    = netip.MustParsePrefix("fd00:ec2::254/128") // AWS IPv6 IMDS
	prefixLinkLocalV6  = netip.MustParsePrefix("fe80::/10")         // RFC 4291 Link-Local
	prefixSiteLocalV6  = netip.MustParsePrefix("fec0::/10")         // RFC 3879 Deprecated Site-Local
	prefixMulticastV6  = netip.MustParsePrefix("ff00::/8")          // RFC 4291 Multicast
	alwaysBlockedIPv4s = []netip.Prefix{
		prefixThisNetV4,
		prefixCGNAT,
		prefixIETFProtoV4,
		prefix6to4RelayV4,
		prefixFakeIPV4,
		prefixMulticastV4,
		prefixReservedV4,
	}
	alwaysBlockedIPv6s = []netip.Prefix{
		prefixSIITV6,
		prefixNAT64Local,
		prefixDiscardV6,
		prefixTeredoV6,
		prefixBenchmarkV6,
		prefixORCHIDV6,
		prefixORCHIDv2V6,
		prefix6to4V6,
		prefixFakeIPV6,
		prefixAWSMetaV6,
		prefixLinkLocalV6,
		prefixSiteLocalV6,
		prefixMulticastV6,
	}
	docPrefixes = []netip.Prefix{
		prefixTestNet1V4,
		prefixTestNet2V4,
		prefixTestNet3V4,
		prefixDocV6,
	}
)

// Options 控制公网地址分类的显式差异策略。
type Options struct {
	// AllowPrivate 放行 RFC 1918 私网、回环（127.0.0.0/8、::1）以及非 fake-ip/非云元数据的 IPv6 ULA。
	// 链路本地、CGNAT、云元数据、fake-ip、未指定、组播、保留段与过渡段在任何模式下均禁止。
	AllowPrivate bool
	// AllowDocumentation 放行 RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) 与 RFC 3849 (2001:db8::/32)。
	AllowDocumentation bool
	// AllowIPv4Mapped 放行 IPv4-mapped IPv6（::ffff:0:0/96）并在 Unmap 后按 IPv4 规则校验；默认拒绝。
	AllowIPv4Mapped bool
	// RejectWellKnownNAT64 整段拒绝 RFC 6052 Well-Known NAT64（64:ff9b::/96）；
	// 默认 false 时提取低 32 位内嵌 IPv4 并递归执行公网校验（禁止内嵌任何私网/保留 IPv4）。
	RejectWellKnownNAT64 bool
}

// IsFakeIP 判断地址是否落入 mihomo 默认 fake-ip 网段（198.18.0.0/15 或 fc00::/18）。
func IsFakeIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.WithZone("").Unmap()
	if ip.Is4() {
		return prefixFakeIPV4.Contains(ip)
	}
	return prefixFakeIPV6.Contains(ip)
}

// IsCGNAT 判断地址是否落入 RFC 6598 CGNAT 网段（100.64.0.0/10）。
func IsCGNAT(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.WithZone("").Unmap()
	return ip.Is4() && prefixCGNAT.Contains(ip)
}

// IsThisNetV4 判断地址是否落入 RFC 1122 本网络段（0.0.0.0/8）。
func IsThisNetV4(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.WithZone("").Unmap()
	return ip.Is4() && prefixThisNetV4.Contains(ip)
}

// IsBroadcastV4 判断地址是否为有限广播地址（255.255.255.255）。
func IsBroadcastV4(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.WithZone("").Unmap()
	return ip == addrBroadcastV4
}

// IsDocumentation 判断地址是否属于 RFC 5737 / RFC 3849 文档测试段。
func IsDocumentation(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.WithZone("").Unmap()
	for _, p := range docPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Check 按 opts 判定目标地址是否允许访问。返回 nil 表示放行，否则返回包装了 ErrNonPublicIP 的原因。
func Check(rawIP netip.Addr, opts Options) error {
	if !rawIP.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrNonPublicIP)
	}
	if rawIP.Zone() != "" {
		return fmt.Errorf("%w: IPv6 zone identifier is not allowed", ErrNonPublicIP)
	}

	ip := rawIP
	if ip.Is4In6() {
		if !opts.AllowIPv4Mapped {
			return fmt.Errorf("%w: IPv4-mapped IPv6 %s is not allowed", ErrNonPublicIP, rawIP)
		}
		ip = ip.Unmap()
	}

	if IsFakeIP(ip) {
		return fmt.Errorf("%w: fake-ip %s is forbidden", ErrNonPublicIP, ip)
	}
	if ip.IsUnspecified() {
		return fmt.Errorf("%w: unspecified IP %s is forbidden", ErrNonPublicIP, ip)
	}
	if ip.IsMulticast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%w: multicast IP %s is forbidden", ErrNonPublicIP, ip)
	}
	if ip.IsLinkLocalUnicast() {
		return fmt.Errorf("%w: link-local IP %s is forbidden", ErrNonPublicIP, ip)
	}
	if ip == addrCloudMetaV4 || ip == addrAlibabaMetaV4 || prefixAWSMetaV6.Contains(ip) {
		return fmt.Errorf("%w: metadata IP %s is forbidden", ErrNonPublicIP, ip)
	}

	if ip.Is4() {
		if ip == addrBroadcastV4 {
			return fmt.Errorf("%w: broadcast IP %s is forbidden", ErrNonPublicIP, ip)
		}
		for _, pfx := range alwaysBlockedIPv4s {
			if pfx.Contains(ip) {
				return fmt.Errorf("%w: IPv4 %s falls in disallowed prefix %s", ErrNonPublicIP, ip, pfx)
			}
		}
		if !opts.AllowDocumentation && IsDocumentation(ip) {
			return fmt.Errorf("%w: documentation IPv4 %s is forbidden", ErrNonPublicIP, ip)
		}
	} else {
		if prefixV4CompatV6.Contains(ip) && !ip.IsLoopback() {
			return fmt.Errorf("%w: deprecated IPv4-compatible IPv6 %s is forbidden", ErrNonPublicIP, ip)
		}
		for _, pfx := range alwaysBlockedIPv6s {
			if pfx.Contains(ip) {
				return fmt.Errorf("%w: IPv6 %s falls in disallowed prefix %s", ErrNonPublicIP, ip, pfx)
			}
		}
		if prefixNAT64WKP.Contains(ip) {
			if opts.RejectWellKnownNAT64 {
				return fmt.Errorf("%w: NAT64 %s is forbidden", ErrNonPublicIP, ip)
			}
			b := ip.As16()
			embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			strictOpts := opts
			strictOpts.AllowPrivate = false
			if err := Check(embedded, strictOpts); err != nil {
				return fmt.Errorf("%w: NAT64 %s embeds disallowed IPv4 %s", ErrNonPublicIP, ip, embedded)
			}
			return nil
		}
		if !opts.AllowDocumentation && IsDocumentation(ip) {
			return fmt.Errorf("%w: documentation IPv6 %s is forbidden", ErrNonPublicIP, ip)
		}
	}

	if opts.AllowPrivate {
		if ip.IsLoopback() || ip.IsPrivate() || (ip.Is6() && prefixULAV6.Contains(ip)) || ip.IsGlobalUnicast() {
			return nil
		}
		return fmt.Errorf("%w: IP %s is not a permitted unicast address", ErrNonPublicIP, ip)
	}

	if ip.IsLoopback() {
		return fmt.Errorf("%w: loopback IP %s is forbidden", ErrNonPublicIP, ip)
	}
	if ip.IsPrivate() || (ip.Is6() && prefixULAV6.Contains(ip)) {
		return fmt.Errorf("%w: private/ULA IP %s is forbidden", ErrNonPublicIP, ip)
	}
	if !ip.IsGlobalUnicast() {
		return fmt.Errorf("%w: IP %s is not a global unicast address", ErrNonPublicIP, ip)
	}
	return nil
}

// CheckPublic 执行最严格的公网单播地址校验（拒绝私网、回环、文档测试段、IPv4-mapped IPv6、Teredo、SIIT、本地 NAT64；对 64:ff9b::/96 递归校验内嵌 IPv4）。
func CheckPublic(ip netip.Addr) error {
	return Check(ip, Options{})
}
