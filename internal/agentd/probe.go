package agentd

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
)

var (
	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	prefixZeroNetV4  = netip.MustParsePrefix("0.0.0.0/8")
	prefixBenchV4    = netip.MustParsePrefix("198.18.0.0/15")
	prefixReservedV4 = netip.MustParsePrefix("240.0.0.0/4")
	prefixULA        = netip.MustParsePrefix("fc00::/7")
	addrBroadcastV4  = netip.MustParseAddr("255.255.255.255")
)

// Prober 实现 agent 侧入站可达性探测（§4.1），含严格目标地址过滤、防 SSRF/扫描器防护与地址族检测。
type Prober struct {
	allowPrivateTargets bool
	frps                *FRPSManager
	logger              *slog.Logger

	ownIPsFn    func() []netip.Addr
	hasFamilyFn func(ipv6 bool) bool
}

// ProberConfig 配置入站探测器。
type ProberConfig struct {
	AllowPrivateTargets bool
	FRPS                *FRPSManager
	Logger              *slog.Logger
	OwnIPsFn            func() []netip.Addr
	HasFamilyFn         func(ipv6 bool) bool
}

// NewProber 创建入站可达性探测器。
func NewProber(cfg ProberConfig) *Prober {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	ownFn := cfg.OwnIPsFn
	if ownFn == nil {
		ownFn = collectHostIPs
	}
	famFn := cfg.HasFamilyFn
	if famFn == nil {
		famFn = defaultHasOutboundFamily
	}
	return &Prober{
		allowPrivateTargets: cfg.AllowPrivateTargets,
		frps:                cfg.FRPS,
		logger:              logger,
		ownIPsFn:            ownFn,
		hasFamilyFn:         famFn,
	}
}

// PublicIPs 返回 agent 本机网卡上的全局公网 IPv4 / IPv6 地址及地址族可用性（供 GET /v1/info 使用）。
func (p *Prober) PublicIPs() agentproto.PublicIPInfo {
	ips := p.ownIPsFn()
	info := agentproto.PublicIPInfo{}
	seen4 := make(map[string]struct{})
	seen6 := make(map[string]struct{})
	for _, raw := range ips {
		if !raw.IsValid() || raw.Is4In6() {
			continue
		}
		if !isPublicGlobalUnicast(raw) {
			continue
		}
		if raw.Is4() {
			s := raw.String()
			if _, ok := seen4[s]; !ok {
				seen4[s] = struct{}{}
				info.IPv4 = append(info.IPv4, s)
			}
		} else if raw.Is6() {
			s := raw.String()
			if _, ok := seen6[s]; !ok {
				seen6[s] = struct{}{}
				info.IPv6 = append(info.IPv6, s)
			}
		}
	}
	sort.Strings(info.IPv4)
	sort.Strings(info.IPv6)
	info.IPv4Available = len(info.IPv4) > 0 || p.hasFamilyFn(false)
	info.IPv6Available = len(info.IPv6) > 0 || p.hasFamilyFn(true)
	return info
}

// Probe 执行批量目标探测（最多 16 个目标、单目标超时上限 5s、每次探测写入日志）。
func (p *Prober) Probe(ctx context.Context, req agentproto.ProbeRequest) (*agentproto.ProbeResponse, error) {
	if len(req.Targets) == 0 {
		return nil, errors.New("at least one probe target is required")
	}
	if len(req.Targets) > agentproto.MaxProbeTargets {
		return nil, fmt.Errorf("too many probe targets: max %d", agentproto.MaxProbeTargets)
	}

	ownIPs := p.ownIPsFn()
	results := make([]agentproto.ProbeResult, len(req.Targets))
	for i, target := range req.Targets {
		res := p.probeOne(ctx, target, ownIPs)
		results[i] = res
		p.logger.Info("agent probe completed",
			"mode", res.Mode,
			"ip", res.IP,
			"port", res.Port,
			"status", res.Status,
			"duration_ms", res.DurationMS,
			"error", res.Error,
		)
	}
	return &agentproto.ProbeResponse{Results: results}, nil
}

// ValidateTargetIP 校验非 frps_port 探测目标 IP 是否允许（供表格单元测试直接调用）。
func (p *Prober) ValidateTargetIP(rawIP string, ownIPs []netip.Addr) (netip.Addr, error) {
	trimmed := strings.TrimSpace(rawIP)
	if trimmed == "" {
		return netip.Addr{}, errors.New("target ip is required")
	}
	ip, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, errors.New("target ip must be a valid IP literal")
	}
	// 必须在 Unmap 之前拒绝 IPv4-mapped IPv6（::ffff:0:0/96），即使开启测试开关也不允许绕过。
	if ip.Is4In6() {
		return netip.Addr{}, errors.New("IPv4-mapped IPv6 target is forbidden")
	}
	if ip.IsUnspecified() {
		return netip.Addr{}, errors.New("unspecified address is forbidden")
	}
	if ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsLinkLocalMulticast() {
		return netip.Addr{}, errors.New("multicast address is forbidden")
	}
	if ip.Is4() && (prefixZeroNetV4.Contains(ip) || prefixReservedV4.Contains(ip) || ip == addrBroadcastV4) {
		return netip.Addr{}, errors.New("reserved address is forbidden")
	}

	if !p.allowPrivateTargets {
		if ip.IsLoopback() {
			return netip.Addr{}, errors.New("loopback target is forbidden")
		}
		if ip.IsLinkLocalUnicast() {
			return netip.Addr{}, errors.New("link-local target is forbidden")
		}
		if ip.IsPrivate() || prefixULA.Contains(ip) {
			return netip.Addr{}, errors.New("private/ULA target is forbidden")
		}
		if ip.Is4() && prefixCGNAT.Contains(ip) {
			return netip.Addr{}, errors.New("CGNAT 100.64.0.0/10 target is forbidden")
		}
		if ip.Is4() && prefixBenchV4.Contains(ip) {
			return netip.Addr{}, errors.New("benchmarking 198.18.0.0/15 target is forbidden")
		}
		if !ip.IsGlobalUnicast() {
			return netip.Addr{}, errors.New("target must be a global unicast public IP")
		}
		for _, self := range ownIPs {
			if self.IsValid() && self.Unmap() == ip {
				return netip.Addr{}, errors.New("probing agent own address is forbidden")
			}
		}
		return ip, nil
	}

	// 测试开关 --allow-private-probe-targets 开启时放行私网与回环目标，但仍拒绝非回环的 agent 自身网卡地址。
	if !ip.IsLoopback() {
		for _, self := range ownIPs {
			if self.IsValid() && !self.IsLoopback() && self.Unmap() == ip {
				return netip.Addr{}, errors.New("probing agent own address is forbidden")
			}
		}
	}
	return ip, nil
}

func (p *Prober) probeOne(ctx context.Context, target agentproto.ProbeTarget, ownIPs []netip.Addr) agentproto.ProbeResult {
	mode := strings.ToLower(strings.TrimSpace(target.Mode))
	res := agentproto.ProbeResult{
		IP:   strings.TrimSpace(target.IP),
		Port: target.Port,
		Mode: mode,
	}

	if target.Port < 1 || target.Port > 65535 {
		res.Status = agentproto.ProbeStatusRejected
		res.Error = "port must be between 1 and 65535"
		return res
	}

	timeoutSec := target.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = agentproto.DefaultProbeTimeout
	}
	if timeoutSec > agentproto.MaxProbeTimeoutSec {
		timeoutSec = agentproto.MaxProbeTimeoutSec
	}
	timeout := time.Duration(timeoutSec) * time.Second

	start := time.Now()
	defer func() {
		res.DurationMS = time.Since(start).Milliseconds()
	}()

	switch mode {
	case agentproto.ProbeModeFRPSPort:
		if res.IP != "" {
			res.Status = agentproto.ProbeStatusRejected
			res.Error = "frps_port mode must not specify target ip"
			return res
		}
		if p.frps == nil {
			res.Status = agentproto.ProbeStatusRejected
			res.Error = "embedded frps is unavailable"
			return res
		}
		allowed := p.frps.AllowedFRPSPorts()
		found := false
		for _, ap := range allowed {
			if ap == target.Port {
				found = true
				break
			}
		}
		if !found {
			res.Status = agentproto.ProbeStatusRejected
			res.Error = "port is not currently listened on by embedded frps"
			return res
		}
		dialHost := "127.0.0.1"
		dialNet := "tcp4"
		if bindIP, err := netip.ParseAddr(strings.Trim(p.frps.BindAddr(), "[]")); err == nil && bindIP.Is6() && !bindIP.Is4In6() {
			dialHost = "::1"
			dialNet = "tcp6"
		}
		dialAddr := net.JoinHostPort(dialHost, strconv.Itoa(target.Port))
		d := &net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, dialNet, dialAddr)
		if err != nil {
			res.Status = classifyDialError(err, dialNet == "tcp6", true)
			res.Error = err.Error()
			return res
		}
		_ = conn.Close()
		res.Status = agentproto.ProbeStatusOpen
		return res

	case agentproto.ProbeModeTCP, agentproto.ProbeModeTLS, agentproto.ProbeModeNonce:
		ip, err := p.ValidateTargetIP(target.IP, ownIPs)
		if err != nil {
			res.Status = agentproto.ProbeStatusRejected
			res.Error = err.Error()
			return res
		}
		res.IP = ip.String()
		isV6 := ip.Is6()
		if !ip.IsLoopback() && !p.hasFamilyFn(isV6) {
			res.Status = agentproto.ProbeStatusNoRouteFamily
			res.Error = "agent has no outbound route for target address family"
			return res
		}

		dialNet := "tcp4"
		if isV6 {
			dialNet = "tcp6"
		}
		dialAddr := net.JoinHostPort(ip.String(), strconv.Itoa(target.Port))
		d := &net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, dialNet, dialAddr)
		if err != nil {
			hasFam := ip.IsLoopback() || p.hasFamilyFn(isV6)
			res.Status = classifyDialError(err, isV6, hasFam)
			res.Error = err.Error()
			return res
		}
		defer func() { _ = conn.Close() }()

		switch mode {
		case agentproto.ProbeModeTCP:
			res.Status = agentproto.ProbeStatusOpen
			return res

		case agentproto.ProbeModeTLS:
			tctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			tlsConn := tls.Client(conn, &tls.Config{
				ServerName:         strings.TrimSpace(target.SNI),
				InsecureSkipVerify: true, //nolint:gosec // probe inspects peer cert fingerprint explicitly
				MinVersion:         tls.VersionTLS12,
			})
			if err := tlsConn.HandshakeContext(tctx); err != nil {
				res.Status = classifyDialError(err, isV6, true)
				res.Error = fmt.Sprintf("tls handshake failed: %v", err)
				return res
			}
			cs := tlsConn.ConnectionState()
			if len(cs.PeerCertificates) > 0 {
				res.CertSHA256 = agentproto.CertSHA256(cs.PeerCertificates[0])
			}
			res.TLSVersion = tls.VersionName(cs.Version)
			neg := tls.CipherSuiteName(cs.CipherSuite)
			if cs.NegotiatedProtocol != "" {
				neg = cs.NegotiatedProtocol + "/" + neg
			}
			res.TLSNegotiated = neg
			res.Status = agentproto.ProbeStatusOpen
			return res

		case agentproto.ProbeModeNonce:
			// 只读不写（不发送任何应用层字节，§4.1 / §4.2）。
			_ = conn.SetReadDeadline(time.Now().Add(timeout))
			limited := io.LimitReader(conn, 128)
			reader := bufio.NewReader(limited)
			line, readErr := reader.ReadString('\n')
			if readErr != nil && !errors.Is(readErr, io.EOF) && len(line) == 0 {
				res.Status = classifyDialError(readErr, isV6, true)
				res.Error = fmt.Sprintf("read nonce failed: %v", readErr)
				return res
			}
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, agentproto.NonceLinePrefix) {
				res.Nonce = strings.TrimSpace(strings.TrimPrefix(line, agentproto.NonceLinePrefix))
			} else {
				res.Nonce = line
			}
			res.Status = agentproto.ProbeStatusOpen
			return res
		}

	default:
		res.Status = agentproto.ProbeStatusRejected
		res.Error = fmt.Sprintf("unsupported probe mode %q", target.Mode)
		return res
	}
	return res
}

func classifyDialError(err error, _ bool, hasFamily bool) string {
	if err == nil {
		return agentproto.ProbeStatusOpen
	}
	if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
		return agentproto.ProbeStatusTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return agentproto.ProbeStatusTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return agentproto.ProbeStatusRefused
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EADDRNOTAVAIL) {
		if !hasFamily {
			return agentproto.ProbeStatusNoRouteFamily
		}
		return agentproto.ProbeStatusUnreachable
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection refused"):
		return agentproto.ProbeStatusRefused
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline"):
		return agentproto.ProbeStatusTimeout
	case strings.Contains(msg, "network is unreachable") || strings.Contains(msg, "no route to host"):
		if !hasFamily {
			return agentproto.ProbeStatusNoRouteFamily
		}
		return agentproto.ProbeStatusUnreachable
	default:
		return agentproto.ProbeStatusUnreachable
	}
}

func isPublicGlobalUnicast(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Is4In6() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip.Is4() && (prefixCGNAT.Contains(ip) || prefixZeroNetV4.Contains(ip) || prefixBenchV4.Contains(ip) || prefixReservedV4.Contains(ip) || ip == addrBroadcastV4) {
		return false
	}
	if ip.Is6() && prefixULA.Contains(ip) {
		return false
	}
	return ip.IsGlobalUnicast()
}

func collectHostIPs() []netip.Addr {
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(ifAddrs))
	for _, a := range ifAddrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, addr.Unmap())
		}
	}
	return out
}

func defaultHasOutboundFamily(ipv6 bool) bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return true
	}
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !addr.IsValid() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
				continue
			}
			if ipv6 && addr.Is6() {
				return true
			}
			if !ipv6 && addr.Is4() {
				return true
			}
		}
	}
	return false
}
