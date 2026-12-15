// Package linkprobe 实现 M6a 链路诊断的主动探测与目标地址安全校验：
//   - 仅支持 dns / tcp / https 及可选的非特权 icmp；
//   - 所有网络出站统一经由 internal/netx（direct 绑定物理网卡源地址，proxy 经回环代理）；
//   - 强制拒绝局域网、回环、CGNAT、链路本地、ULA、组播与 IANA 保留/测试段目标（D4 / A3）。
package linkprobe

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Derrors/ohmynet/internal/netx/ipclass"
)

const (
	// KindDNS 表示向指定 DNS 服务器发送单次 UDP 查询（D1）。
	KindDNS = "dns"
	// KindTCP 表示 TCP 建连探测（D1）。
	KindTCP = "tcp"
	// KindHTTPS 表示 HTTPS HEAD 探测（D1）。
	KindHTTPS = "https"
	// KindICMP 表示非特权 ICMP datagram ping 探测（D6）。
	KindICMP = "icmp"

	// PathDirect 表示经 netx 绑定物理网卡源地址直连（D2）。
	PathDirect = "direct"
	// PathProxy 表示经本机回环代理（http:// 或 socks5://）出站（D2）。
	PathProxy = "proxy"

	// RegionCN 表示中国大陆目标（供 D8 规则判定）。
	RegionCN = "cn"
	// RegionIntl 表示海外/国际目标（供 D8 规则判定）。
	RegionIntl = "intl"
	// RegionVPS 表示用户自有 VPS 目标（供 D8 规则 ④ 判定）。
	RegionVPS = "vps"
	// RegionOther 表示其他区域目标。
	RegionOther = "other"

	// DefaultDNSQueryName 为 DNS 探测默认查询域名（D1）。
	DefaultDNSQueryName = "example.com"

	// DefaultIntervalSec 为目标默认探测周期（5 分钟，D3）。
	DefaultIntervalSec = 300
	// MinIntervalSec 为单目标允许的最短探测周期（60 秒，D3）。
	MinIntervalSec = 60
	// MaxIntervalSec 为单目标允许的最长探测周期（24 小时）。
	MaxIntervalSec = 86400

	// TimeoutDNS 为 DNS 探测单次超时（§3 #4）。
	TimeoutDNS = 3 * time.Second
	// TimeoutTCP 为 TCP 探测单次超时（§3 #4）。
	TimeoutTCP = 5 * time.Second
	// TimeoutHTTPS 为 HTTPS 探测单次超时（§3 #4）。
	TimeoutHTTPS = 10 * time.Second
	// TimeoutICMP 为 ICMP 探测单次超时（§3 #4）。
	TimeoutICMP = 3 * time.Second

	// MaxHTTPSResponseHeaderBytes 限制 HTTPS 响应头读取上限为 64 KiB（§3 #4）。
	MaxHTTPSResponseHeaderBytes = 64 << 10

	// UserAgent 为链路诊断 HTTPS 请求固定 User-Agent（§3 #4）。
	UserAgent = "ohmynet-linkprobe/1"

	maxTargetNameRunes = 128
	maxAddressLen      = 512
	maxQueryNameLen    = 253
)

var (
	// ErrBlockedTarget 表示目标 IP 或主机名违反公网白名单策略（D4 / A3）。
	ErrBlockedTarget = errors.New("blocked link probe target")
	// ErrSSHPortDisallowed 表示未显式确认 allow_ssh_port 时拒绝探测 22 端口（D4）。
	ErrSSHPortDisallowed = errors.New("port 22 requires explicit allow_ssh_port confirmation")
	// ErrInvalidTarget 表示探测目标参数校验失败。
	ErrInvalidTarget = errors.New("invalid link probe target")
)

// TargetSpec 描述一条链路诊断目标的规范化配置。
type TargetSpec struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	Address      string   `json:"address"`
	QueryName    string   `json:"query_name,omitempty"`
	Paths        []string `json:"paths"`
	Region       string   `json:"region"`
	FRPServer    string   `json:"frp_server,omitempty"`
	AllowSSHPort bool     `json:"allow_ssh_port"`
	Enabled      bool     `json:"enabled"`
	IntervalSec  int      `json:"interval_sec"`
	Sort         int      `json:"sort"`
}

// CheckTargetIP 采用公网白名单思路校验探测目标 IP（统一委托 internal/netx/ipclass）：
//   - 拒绝无效地址、IPv6 zone、私网、回环、链路本地、CGNAT、ULA、组播、未指定、保留/测试/文档/基准段、
//     6to4、Teredo（2001::/32）、SIIT（::ffff:0:0:0/96）及 RFC 8215 本地 NAT64（64:ff9b:1::/48 整段）；
//   - IPv4-mapped IPv6（::ffff:0:0/96）解映射后按 IPv4 公网规则校验；
//   - RFC 6052 Well-Known NAT64（64:ff9b::/96）提取内嵌 IPv4 后递归执行公网校验。
func CheckTargetIP(ip netip.Addr) error {
	if err := ipclass.Check(ip, ipclass.Options{AllowIPv4Mapped: true}); err != nil {
		return fmt.Errorf("%w: %v", ErrBlockedTarget, err)
	}
	return nil
}

// ValidateTargetSpec 执行 API 层严格目标校验与规范化（D1/D2/D3/D4/D6/A3）：
//   - dns 与 icmp 的 address 仅接受纯公网 IP 字面量（拒绝 ip:port 与域名，A3 #3）；
//   - tcp 的 address 须为 host:port（1–65535），port 22 在 allow_ssh_port=false 时拒绝；
//   - https 的 address 须为不含 userinfo 的 https:// URL；
//   - 所有路径校验非空且 dns/icmp 仅允许 direct。
func ValidateTargetSpec(in TargetSpec) (TargetSpec, error) {
	out := in
	out.Name = strings.TrimSpace(in.Name)
	if out.Name == "" || utf8.RuneCountInString(out.Name) > maxTargetNameRunes {
		return TargetSpec{}, fmt.Errorf("%w: name must be 1-%d characters", ErrInvalidTarget, maxTargetNameRunes)
	}

	out.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	switch out.Kind {
	case KindDNS, KindTCP, KindHTTPS, KindICMP:
	default:
		return TargetSpec{}, fmt.Errorf("%w: unsupported kind %q", ErrInvalidTarget, in.Kind)
	}

	out.Region = strings.ToLower(strings.TrimSpace(in.Region))
	switch out.Region {
	case RegionCN, RegionIntl, RegionVPS, RegionOther:
	default:
		return TargetSpec{}, fmt.Errorf("%w: unsupported region %q", ErrInvalidTarget, in.Region)
	}

	if out.IntervalSec == 0 {
		out.IntervalSec = DefaultIntervalSec
	}
	if out.IntervalSec < MinIntervalSec || out.IntervalSec > MaxIntervalSec {
		return TargetSpec{}, fmt.Errorf("%w: interval_sec must be between %d and %d", ErrInvalidTarget, MinIntervalSec, MaxIntervalSec)
	}

	paths, err := normalizePaths(out.Kind, in.Paths)
	if err != nil {
		return TargetSpec{}, err
	}
	out.Paths = paths
	out.FRPServer = strings.TrimSpace(in.FRPServer)
	if len(out.FRPServer) > 64 {
		return TargetSpec{}, fmt.Errorf("%w: frp_server ID too long", ErrInvalidTarget)
	}

	rawAddr := strings.TrimSpace(in.Address)
	if rawAddr == "" || len(rawAddr) > maxAddressLen {
		return TargetSpec{}, fmt.Errorf("%w: address must be 1-%d bytes", ErrInvalidTarget, maxAddressLen)
	}

	switch out.Kind {
	case KindDNS:
		ip, parseErr := parseBareIP(rawAddr)
		if parseErr != nil {
			return TargetSpec{}, fmt.Errorf("%w: dns address must be a bare IP literal without port: %v", ErrInvalidTarget, parseErr)
		}
		if err := CheckTargetIP(ip); err != nil {
			return TargetSpec{}, err
		}
		out.Address = ip.Unmap().String()
		qname, qErr := normalizeDNSQueryName(in.QueryName)
		if qErr != nil {
			return TargetSpec{}, qErr
		}
		out.QueryName = qname
		out.AllowSSHPort = false

	case KindICMP:
		ip, parseErr := parseBareIP(rawAddr)
		if parseErr != nil {
			return TargetSpec{}, fmt.Errorf("%w: icmp address must be a bare IP literal: %v", ErrInvalidTarget, parseErr)
		}
		if err := CheckTargetIP(ip); err != nil {
			return TargetSpec{}, err
		}
		out.Address = ip.Unmap().String()
		out.QueryName = ""
		out.AllowSSHPort = false

	case KindTCP:
		normAddr, err := validateTCPTargetAddress(rawAddr, out.AllowSSHPort, CheckTargetIP)
		if err != nil {
			return TargetSpec{}, err
		}
		out.Address = normAddr
		out.QueryName = ""

	case KindHTTPS:
		normURL, err := validateHTTPSTargetAddress(rawAddr, out.AllowSSHPort, CheckTargetIP)
		if err != nil {
			return TargetSpec{}, err
		}
		out.Address = normURL
		out.QueryName = ""
	}

	return out, nil
}

// SanitizeAddressForLog 按 §3 #5 脱敏日志和审计中的目标地址：
// https 目标去掉 userinfo、query 与 fragment，仅保留 scheme://host/path。
func SanitizeAddressForLog(kind, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(strings.TrimSpace(kind), KindHTTPS) {
		u, err := url.Parse(trimmed)
		if err != nil || u.Host == "" {
			return "[redacted-url]"
		}
		clean := &url.URL{
			Scheme: strings.ToLower(u.Scheme),
			Host:   u.Host,
			Path:   u.Path,
		}
		return clean.String()
	}
	return trimmed
}

func normalizePaths(kind string, raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: paths must not be empty", ErrInvalidTarget)
	}
	hasDirect := false
	hasProxy := false
	for _, p := range raw {
		switch strings.ToLower(strings.TrimSpace(p)) {
		case PathDirect:
			hasDirect = true
		case PathProxy:
			hasProxy = true
		default:
			return nil, fmt.Errorf("%w: unsupported path %q", ErrInvalidTarget, p)
		}
	}
	if kind != KindHTTPS && hasProxy {
		return nil, fmt.Errorf("%w: proxy path only supports https targets (%s only supports direct)", ErrInvalidTarget, kind)
	}
	out := make([]string, 0, 2)
	if hasDirect {
		out = append(out, PathDirect)
	}
	if hasProxy {
		out = append(out, PathProxy)
	}
	return out, nil
}

func parseBareIP(raw string) (netip.Addr, error) {
	if strings.ContainsAny(raw, "[] \t\r\n") {
		return netip.Addr{}, errors.New("must be a bare IP without brackets or whitespace")
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, err
	}
	if ip.Zone() != "" {
		return netip.Addr{}, errors.New("IPv6 zone is not allowed")
	}
	return ip, nil
}

func normalizeDNSQueryName(raw string) (string, error) {
	q := strings.TrimSpace(strings.TrimSuffix(raw, "."))
	if q == "" {
		return DefaultDNSQueryName, nil
	}
	if len(q) > maxQueryNameLen || strings.ContainsAny(q, " \t\r\n/@:?#") {
		return "", fmt.Errorf("%w: invalid dns query_name %q", ErrInvalidTarget, raw)
	}
	for _, lbl := range strings.Split(q, ".") {
		if lbl == "" || len(lbl) > 63 {
			return "", fmt.Errorf("%w: invalid dns query_name %q", ErrInvalidTarget, raw)
		}
	}
	return strings.ToLower(q), nil
}

func validatePublicHost(host string, checkIP func(netip.Addr) error) (string, error) {
	h := strings.TrimSpace(host)
	if h == "" || strings.ContainsAny(h, " \t\r\n/@?#") {
		return "", fmt.Errorf("%w: invalid host %q", ErrInvalidTarget, host)
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if ip.Zone() != "" {
			return "", fmt.Errorf("%w: IPv6 zone is not allowed", ErrBlockedTarget)
		}
		if checkIP != nil {
			if err := checkIP(ip); err != nil {
				return "", err
			}
		}
		return ip.Unmap().String(), nil
	}

	lower := strings.ToLower(strings.TrimSuffix(h, "."))
	if lower == "" || lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return "", fmt.Errorf("%w: localhost target is forbidden", ErrBlockedTarget)
	}
	if !strings.Contains(lower, ".") {
		return "", fmt.Errorf("%w: single-label local hostname %q is forbidden", ErrBlockedTarget, host)
	}
	for _, lbl := range strings.Split(lower, ".") {
		if lbl == "" || len(lbl) > 63 {
			return "", fmt.Errorf("%w: invalid hostname %q", ErrInvalidTarget, host)
		}
	}
	return lower, nil
}

func validateTCPTargetAddress(raw string, allowSSHPort bool, checkIP func(netip.Addr) error) (string, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("%w: tcp address must be host:port: %v", ErrInvalidTarget, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("%w: port must be between 1 and 65535", ErrInvalidTarget)
	}
	if port == 22 && !allowSSHPort {
		return "", ErrSSHPortDisallowed
	}
	normHost, err := validatePublicHost(host, checkIP)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(normHost, strconv.Itoa(port)), nil
}

func validateHTTPSTargetAddress(raw string, allowSSHPort bool, checkIP func(netip.Addr) error) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("%w: invalid https URL: %v", ErrInvalidTarget, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("%w: https target must use https:// scheme", ErrInvalidTarget)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: https target must not contain userinfo", ErrInvalidTarget)
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("%w: https target host is required", ErrInvalidTarget)
	}
	if portStr := u.Port(); portStr != "" {
		port, pErr := strconv.Atoi(portStr)
		if pErr != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("%w: port must be between 1 and 65535", ErrInvalidTarget)
		}
		if port == 22 && !allowSSHPort {
			return "", ErrSSHPortDisallowed
		}
	}
	if _, err := validatePublicHost(u.Hostname(), checkIP); err != nil {
		return "", err
	}
	u.Scheme = "https"
	return u.String(), nil
}
