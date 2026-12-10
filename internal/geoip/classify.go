package geoip

import (
	"net/netip"
	"strings"
)

// IPClass 标识目标 IP 是否允许发往在线 GeoIP 服务。
type IPClass int

const (
	IPClassInvalid IPClass = iota
	IPClassLocal
	IPClassReserved
	IPClassPublic
)

var (
	// CGNAT（RFC 6598）按 qa.md Q1 与 neko-master 保持一致归为 LOCAL。
	prefixCGNAT = netip.MustParsePrefix("100.64.0.0/10")
	// 0.0.0.0/8（本网络）与 255.255.255.255/32（有限广播）归为 LOCAL。
	prefixThisNetV4   = netip.MustParsePrefix("0.0.0.0/8")
	prefixBroadcastV4 = netip.MustParsePrefix("255.255.255.255/32")

	// fake-ip、RFC 5737 / RFC 3849 文档地址、内嵌私网 IPv4 的过渡段与其他保留地址归为 RESERVED，永远不得发往在线服务。
	reservedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("198.18.0.0/15"),   // mihomo fake-ip / RFC 2544 benchmark
		netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
		netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
		netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 IPv6 Documentation
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments
		netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 Relay Anycast (deprecated)
		netip.MustParsePrefix("224.0.0.0/4"),     // IPv4 Multicast
		netip.MustParsePrefix("240.0.0.0/4"),     // IPv4 Future Reserved
		netip.MustParsePrefix("ff00::/8"),        // IPv6 Multicast
		netip.MustParsePrefix("100::/64"),        // RFC 6666 Discard-Only
		netip.MustParsePrefix("::/96"),           // Deprecated IPv4-compatible IPv6 (::a.b.c.d; :: 与 ::1 已先归为 LOCAL)
		netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 Well-Known NAT64 (可能内嵌私网 IPv4)
		netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 Local-Use NAT64
		netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4 (可能内嵌私网 IPv4)
		netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo
		netip.MustParsePrefix("fec0::/10"),       // RFC 3879 Deprecated Site-Local
	}
)

// ClassifyIP 判断 IP 归属类别：
//   - 私有、回环、链路本地、ULA、CGNAT（100.64.0.0/10）、0.0.0.0/8、广播 -> IPClassLocal
//   - fake-ip（198.18.0.0/15）、文档地址（192.0.2.0/24 等与 2001:db8::/32）、保留/组播地址 -> IPClassReserved
//   - 合法公网单播地址 -> IPClassPublic
//
// 只有 IPClassPublic 才允许发往在线 GeoIP 服务。
func ClassifyIP(raw string) (IPClass, netip.Addr) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return IPClassInvalid, netip.Addr{}
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return IPClassInvalid, netip.Addr{}
	}
	// 去除 IPv6 zone 与 ::ffff:a.b.c.d 映射前缀，统一按标准地址判定。
	addr = addr.WithZone("").Unmap()

	if addr.IsPrivate() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsUnspecified() ||
		prefixCGNAT.Contains(addr) ||
		prefixThisNetV4.Contains(addr) ||
		prefixBroadcastV4.Contains(addr) {
		return IPClassLocal, addr
	}

	if addr.IsMulticast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return IPClassReserved, addr
	}
	for _, p := range reservedPrefixes {
		if p.Contains(addr) {
			return IPClassReserved, addr
		}
	}

	return IPClassPublic, addr
}

// LocalLocation 返回内网/本地地址对应的固定 GeoIP 结构（与 neko-master 一致）。
func LocalLocation() *Location {
	return &Location{
		Country:       "LOCAL",
		CountryName:   "Local Network",
		City:          "",
		ASN:           "",
		ASName:        "Local Network",
		ASDomain:      "",
		Continent:     "LOCAL",
		ContinentName: "Local Network",
	}
}

// ReservedLocation 返回保留/fake-ip/文档地址对应的固定 GeoIP 结构。
func ReservedLocation() *Location {
	return &Location{
		Country:       "RESERVED",
		CountryName:   "Reserved IP",
		City:          "",
		ASN:           "",
		ASName:        "Reserved IP",
		ASDomain:      "",
		Continent:     "RESERVED",
		ContinentName: "Reserved",
	}
}
