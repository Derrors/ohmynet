package geoip

import (
	"net/netip"
	"strings"

	"github.com/Derrors/ohmynet/internal/netx/ipclass"
)

// IPClass 标识目标 IP 是否允许发往在线 GeoIP 服务。
type IPClass int

const (
	IPClassInvalid IPClass = iota
	IPClassLocal
	IPClassReserved
	IPClassPublic
)

// ClassifyIP 判断 IP 归属类别（统一复用 internal/netx/ipclass）：
//   - 私有、回环、链路本地、ULA、CGNAT（100.64.0.0/10）、0.0.0.0/8、广播 -> IPClassLocal
//   - fake-ip（198.18.0.0/15）、文档地址（192.0.2.0/24 等与 2001:db8::/32）、保留/过渡/组播地址 -> IPClassReserved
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
		ipclass.IsCGNAT(addr) ||
		ipclass.IsThisNetV4(addr) ||
		ipclass.IsBroadcastV4(addr) {
		return IPClassLocal, addr
	}

	if ipclass.Check(addr, ipclass.Options{RejectWellKnownNAT64: true}) != nil {
		return IPClassReserved, addr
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
