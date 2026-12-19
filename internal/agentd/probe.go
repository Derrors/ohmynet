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
	"sync"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/netx/ipclass"
)

const defaultMaxProbeConcurrency = 8

// Prober 实现 agent 侧入站可达性探测，含严格目标地址过滤、防 SSRF/扫描器防护与地址族检测。
type Prober struct {
	allowPrivateTargets bool
	frps                *FRPSManager
	logger              *slog.Logger
	selfAddrs           []netip.Addr
	maxConcurrency      int

	ownIPsFn    func() []netip.Addr
	hasFamilyFn func(ipv6 bool) bool
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ProberConfig 配置入站探测器。
type ProberConfig struct {
	AllowPrivateTargets bool
	FRPS                *FRPSManager
	Logger              *slog.Logger
	SelfAddrs           []netip.Addr // 通过 --self-addr 显式声明的宿主机公网/自身地址
	MaxConcurrency      int          // 并发探测上限（默认 8，保证 16 目标不超过 handler 超时）
	OwnIPsFn            func() []netip.Addr
	HasFamilyFn         func(ipv6 bool) bool
}

// ParseSelfAddr 校验 --self-addr 启动参数（拒绝非法 IP、IPv6 zone、IPv4-mapped IPv6、未指定与组播地址）。
func ParseSelfAddr(raw string) (netip.Addr, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, errors.New("self-addr cannot be empty")
	}
	ip, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid --self-addr %q: must be an IP literal", trimmed)
	}
	if ip.Zone() != "" {
		return netip.Addr{}, errors.New("--self-addr must not contain an IPv6 zone identifier")
	}
	if ip.Is4In6() {
		return netip.Addr{}, errors.New("--self-addr must not be an IPv4-mapped IPv6 address")
	}
	if ip.IsUnspecified() || ip.IsMulticast() {
		return netip.Addr{}, errors.New("--self-addr must be a unicast IP address")
	}
	return ip, nil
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
	maxConc := cfg.MaxConcurrency
	if maxConc <= 0 {
		maxConc = defaultMaxProbeConcurrency
	}
	var selfAddrs []netip.Addr
	for _, a := range cfg.SelfAddrs {
		if a.IsValid() && !a.Is4In6() {
			selfAddrs = append(selfAddrs, a.WithZone(""))
		}
	}
	return &Prober{
		allowPrivateTargets: cfg.AllowPrivateTargets,
		frps:                cfg.FRPS,
		logger:              logger,
		selfAddrs:           selfAddrs,
		maxConcurrency:      maxConc,
		ownIPsFn:            ownFn,
		hasFamilyFn:         famFn,
	}
}

// effectiveOwnIPs 合并网卡检测到的本机地址与通过 --self-addr 显式声明的自身地址。
func (p *Prober) effectiveOwnIPs() []netip.Addr {
	hostIPs := p.ownIPsFn()
	out := make([]netip.Addr, 0, len(hostIPs)+len(p.selfAddrs))
	seen := make(map[netip.Addr]struct{}, len(hostIPs)+len(p.selfAddrs))
	add := func(raw netip.Addr) {
		if !raw.IsValid() {
			return
		}
		clean := raw.Unmap().WithZone("")
		if _, ok := seen[clean]; ok {
			return
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	for _, ip := range hostIPs {
		add(ip)
	}
	for _, ip := range p.selfAddrs {
		add(ip)
	}
	return out
}

// PublicIPs 返回 agent 本机网卡与 --self-addr 声明的全局公网 IPv4 / IPv6 地址及地址族可用性（供 GET /v1/info 使用）。
func (p *Prober) PublicIPs() agentproto.PublicIPInfo {
	ips := p.effectiveOwnIPs()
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

// Probe 执行批量目标探测（最多 16 个目标、有界并发、单目标超时上限 5s、总超时后剩余目标标为 skipped）。
func (p *Prober) Probe(ctx context.Context, req agentproto.ProbeRequest) (*agentproto.ProbeResponse, error) {
	if len(req.Targets) == 0 {
		return nil, errors.New("at least one probe target is required")
	}
	if len(req.Targets) > agentproto.MaxProbeTargets {
		return nil, fmt.Errorf("too many probe targets: max %d", agentproto.MaxProbeTargets)
	}

	ownIPs := p.effectiveOwnIPs()
	results := make([]agentproto.ProbeResult, len(req.Targets))

	parentDL, hasParentDL := ctx.Deadline()
	isParentExpired := func() bool {
		return ctx.Err() != nil || (hasParentDL && !time.Now().Before(parentDL))
	}

	sem := make(chan struct{}, p.maxConcurrency)
	var wg sync.WaitGroup
	for i, target := range req.Targets {
		if isParentExpired() {
			results[i] = skippedProbeResult(target)
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			results[i] = skippedProbeResult(target)
			continue
		}
		wg.Add(1)
		go func(idx int, tg agentproto.ProbeTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			if isParentExpired() {
				results[idx] = skippedProbeResult(tg)
				return
			}
			results[idx] = p.probeOne(ctx, tg, ownIPs)
		}(i, target)
	}
	wg.Wait()

	for _, res := range results {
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

func (p *Prober) dial(ctx context.Context, timeout time.Duration, network, addr string) (net.Conn, error) {
	if p.dialContext != nil {
		return p.dialContext(ctx, network, addr)
	}
	d := &net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, network, addr)
}

func skippedProbeResult(target agentproto.ProbeTarget) agentproto.ProbeResult {
	return agentproto.ProbeResult{
		IP:     strings.TrimSpace(target.IP),
		Port:   target.Port,
		Mode:   strings.ToLower(strings.TrimSpace(target.Mode)),
		Status: agentproto.ProbeStatusSkipped,
		Error:  "probe skipped: request deadline exceeded",
	}
}

// ValidateTargetIP 校验非 frps_port 探测目标 IP 是否允许（统一委托 internal/netx/ipclass）。
func (p *Prober) ValidateTargetIP(rawIP string, ownIPs []netip.Addr) (netip.Addr, error) {
	trimmed := strings.TrimSpace(rawIP)
	if trimmed == "" {
		return netip.Addr{}, errors.New("target ip is required")
	}
	ip, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, errors.New("target ip must be a valid IP literal")
	}
	if err := ipclass.Check(ip, ipclass.Options{
		AllowPrivate:         p.allowPrivateTargets,
		AllowDocumentation:   true,
		AllowIPv4Mapped:      false,
		RejectWellKnownNAT64: true,
	}); err != nil {
		return netip.Addr{}, err
	}

	if !p.allowPrivateTargets {
		for _, self := range ownIPs {
			if self.IsValid() && self.Unmap().WithZone("") == ip {
				return netip.Addr{}, errors.New("probing agent own address is forbidden")
			}
		}
		return ip, nil
	}

	// 测试开关 --allow-private-probe-targets 开启时放行私网与回环目标，但仍拒绝非回环的 agent 自身地址（含 --self-addr）。
	if !ip.IsLoopback() {
		for _, self := range ownIPs {
			if self.IsValid() && !self.IsLoopback() && self.Unmap().WithZone("") == ip {
				return netip.Addr{}, errors.New("probing agent own address is forbidden")
			}
		}
	}
	return ip, nil
}

func (p *Prober) probeOne(ctx context.Context, target agentproto.ProbeTarget, ownIPs []netip.Addr) (res agentproto.ProbeResult) {
	mode := strings.ToLower(strings.TrimSpace(target.Mode))
	res = agentproto.ProbeResult{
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

	parentDL, hasParentDL := ctx.Deadline()
	if ctx.Err() != nil || (hasParentDL && !start.Before(parentDL)) {
		res.Status = agentproto.ProbeStatusSkipped
		res.Error = "probe skipped: request deadline exceeded"
		return res
	}

	targetDeadline := start.Add(timeout)
	parentCutShort := hasParentDL && parentDL.Before(targetDeadline)
	isParentAborted := func() bool {
		if ctx.Err() != nil && (parentCutShort || errors.Is(ctx.Err(), context.Canceled)) {
			return true
		}
		// 当有效截止时间来自父 ctx（如 nonce 读取将 socket 截止时间设为 parentDL）时，
		// netpoll 到期唤醒读操作时 ctx.Err() 可能尚未写入，只要单调时钟已到达 parentDL 即判为 skipped。
		return parentCutShort && !time.Now().Before(parentDL)
	}

	targetCtx, targetCancel := context.WithTimeout(ctx, timeout)
	defer targetCancel()

	switch mode {
	case agentproto.ProbeModeFRPSPort:
		return p.probeFRPSPort(targetCtx, target, timeout, isParentAborted, res)
	case agentproto.ProbeModeTCP, agentproto.ProbeModeTLS, agentproto.ProbeModeNonce:
		return p.probeRemoteTarget(targetCtx, target, ownIPs, mode, timeout, targetDeadline, parentDL, parentCutShort, isParentAborted, res)
	default:
		res.Status = agentproto.ProbeStatusRejected
		res.Error = "unsupported probe mode"
		return res
	}
}

func (p *Prober) probeFRPSPort(
	targetCtx context.Context,
	target agentproto.ProbeTarget,
	timeout time.Duration,
	isParentAborted func() bool,
	res agentproto.ProbeResult,
) agentproto.ProbeResult {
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
	// --frps-bind-addr 为具体地址时直接拨实际监听地址；仅未指定地址（0.0.0.0 / ::）回退到回环。
	dialHost := "127.0.0.1"
	dialNet := "tcp4"
	if bindIP, err := netip.ParseAddr(strings.Trim(p.frps.BindAddr(), "[]")); err == nil {
		cleanBind := bindIP.Unmap().WithZone("")
		if cleanBind.Is6() {
			dialNet = "tcp6"
			if cleanBind.IsUnspecified() {
				dialHost = "::1"
			} else {
				dialHost = cleanBind.String()
			}
		} else if !cleanBind.IsUnspecified() {
			dialHost = cleanBind.String()
		}
	}
	dialAddr := net.JoinHostPort(dialHost, strconv.Itoa(target.Port))
	conn, err := p.dial(targetCtx, timeout, dialNet, dialAddr)
	if err != nil {
		if isParentAborted() {
			res.Status = agentproto.ProbeStatusSkipped
			res.Error = "probe skipped: request deadline exceeded"
			return res
		}
		res.Status = classifyDialError(err, dialNet == "tcp6", true)
		res.Error = err.Error()
		return res
	}
	_ = conn.Close()
	res.Status = agentproto.ProbeStatusOpen
	return res
}

func (p *Prober) probeRemoteTarget(
	targetCtx context.Context,
	target agentproto.ProbeTarget,
	ownIPs []netip.Addr,
	mode string,
	timeout time.Duration,
	targetDeadline, parentDL time.Time,
	parentCutShort bool,
	isParentAborted func() bool,
	res agentproto.ProbeResult,
) agentproto.ProbeResult {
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
	conn, err := p.dial(targetCtx, timeout, dialNet, dialAddr)
	if err != nil {
		if isParentAborted() {
			res.Status = agentproto.ProbeStatusSkipped
			res.Error = "probe skipped: request deadline exceeded"
			return res
		}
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
		return probeTLSConn(targetCtx, conn, target.SNI, isV6, isParentAborted, res)
	case agentproto.ProbeModeNonce:
		return probeNonceConn(targetCtx, conn, isV6, targetDeadline, parentDL, parentCutShort, isParentAborted, res)
	default:
		return res
	}
}

func probeTLSConn(
	targetCtx context.Context,
	conn net.Conn,
	sni string,
	isV6 bool,
	isParentAborted func() bool,
	res agentproto.ProbeResult,
) agentproto.ProbeResult {
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         strings.TrimSpace(sni),
		InsecureSkipVerify: true, //nolint:gosec // probe inspects peer cert fingerprint explicitly
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(targetCtx); err != nil {
		if isParentAborted() {
			res.Status = agentproto.ProbeStatusSkipped
			res.Error = "probe skipped: request deadline exceeded"
			return res
		}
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
}

func probeNonceConn(
	targetCtx context.Context,
	conn net.Conn,
	isV6 bool,
	targetDeadline, parentDL time.Time,
	parentCutShort bool,
	isParentAborted func() bool,
	res agentproto.ProbeResult,
) agentproto.ProbeResult {
	// 只读不写（不发送任何应用层字节）；同时感知父 context 截止时间。
	readDL := targetDeadline
	if parentCutShort {
		readDL = parentDL
	}
	_ = conn.SetReadDeadline(readDL)
	stopWatch := context.AfterFunc(targetCtx, func() {
		_ = conn.SetReadDeadline(time.Now())
	})
	limited := io.LimitReader(conn, 128)
	reader := bufio.NewReader(limited)
	line, readErr := reader.ReadString('\n')
	stopWatch()
	if readErr != nil && !errors.Is(readErr, io.EOF) && len(line) == 0 {
		if isParentAborted() {
			res.Status = agentproto.ProbeStatusSkipped
			res.Error = "probe skipped: request deadline exceeded"
			return res
		}
		res.Status = classifyDialError(readErr, isV6, true)
		res.Error = fmt.Sprintf("read nonce failed: %v", readErr)
		return res
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, agentproto.NonceLinePrefix) {
		val := strings.TrimSpace(strings.TrimPrefix(line, agentproto.NonceLinePrefix))
		if val != "" {
			matched := true
			res.Nonce = val
			res.NonceMatched = &matched
		} else {
			matched := false
			res.NonceMatched = &matched
		}
	} else {
		// 非协议前缀的任意 banner 绝不回传，仅标记 open + nonce_matched=false。
		matched := false
		res.Nonce = ""
		res.NonceMatched = &matched
	}
	res.Status = agentproto.ProbeStatusOpen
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
	return ipclass.Check(ip, ipclass.Options{
		AllowDocumentation:   true,
		AllowIPv4Mapped:      false,
		RejectWellKnownNAT64: true,
	}) == nil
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
