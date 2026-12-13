package netx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	defaultDNSTimeout    = 4 * time.Second
	defaultDNSHedgeDelay = 150 * time.Millisecond
)

// ErrDNSNXDOMAIN 表示权威或上游 DNS 明确返回 NXDOMAIN（域名或记录不存在）。
var ErrDNSNXDOMAIN = errors.New("dns query returned NXDOMAIN")

// Resolver 是绑定物理网卡源地址的自建 DNS 解析器。
// 绝不依赖系统解析器（避免被宿主机 mihomo fake-ip DNS 劫持），并显式拒绝 198.18.0.0/15 响应。
type Resolver struct {
	upstreams []string
	sourceV4  netip.Addr
	sourceV6  netip.Addr
	timeout   time.Duration
	tracer    *Tracer
}

// NewResolver 创建自建 DNS 解析器。
func NewResolver(upstreams []string, sourceV4, sourceV6 netip.Addr, timeout time.Duration, tracer *Tracer) *Resolver {
	if len(upstreams) == 0 {
		upstreams = DefaultDNSUpstreams
	}
	if timeout <= 0 {
		timeout = defaultDNSTimeout
	}
	norm := make([]string, 0, len(upstreams))
	for _, u := range upstreams {
		if addr, _, err := NormalizeDNSUpstream(u); err == nil {
			norm = append(norm, addr)
		}
	}
	if len(norm) == 0 {
		norm = append([]string(nil), DefaultDNSUpstreams...)
	}
	return &Resolver{
		upstreams: norm,
		sourceV4:  sourceV4.Unmap(),
		sourceV6:  sourceV6.Unmap(),
		timeout:   timeout,
		tracer:    tracer,
	}
}

// Upstreams 返回当前生效的规范化上游列表。
func (r *Resolver) Upstreams() []string {
	out := make([]string, len(r.upstreams))
	copy(out, r.upstreams)
	return out
}

// LookupIP 使用自建解析器查询主机名对应的真实 IP 列表。
// family 支持 FamilyV4（仅 A）、FamilyV6（仅 AAAA）或 FamilyAny（A 与 AAAA）。
// 任何结果落入 198.18.0.0/15 时返回 ErrDNSFakeIPHijack。
func (r *Resolver) LookupIP(ctx context.Context, host string, family int) ([]netip.Addr, error) {
	host = strings.TrimSpace(strings.TrimSuffix(host, "."))
	if host == "" {
		return nil, errors.New("empty hostname")
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if IsFakeIP(ip) {
			return nil, fmt.Errorf("%w: literal %s", ErrDNSFakeIPHijack, ip)
		}
		if family == FamilyV4 && !ip.Is4() {
			return nil, fmt.Errorf("address %s is not IPv4", ip)
		}
		if family == FamilyV6 && !ip.Is6() {
			return nil, fmt.Errorf("address %s is not IPv6", ip)
		}
		return []netip.Addr{ip}, nil
	}

	var qtypes []uint16
	switch family {
	case FamilyV4:
		qtypes = []uint16{dns.TypeA}
	case FamilyV6:
		qtypes = []uint16{dns.TypeAAAA}
	default:
		qtypes = []uint16{dns.TypeA, dns.TypeAAAA}
	}

	seen := make(map[netip.Addr]struct{}, 4)
	addrs := make([]netip.Addr, 0, 4)
	var lastErr error

	for _, qt := range qtypes {
		ips, err := r.queryIPRecords(ctx, host, qt)
		if err != nil {
			if errors.Is(err, ErrDNSFakeIPHijack) {
				return nil, err
			}
			lastErr = err
			continue
		}
		for _, ip := range ips {
			if _, ok := seen[ip]; !ok {
				seen[ip] = struct{}{}
				addrs = append(addrs, ip)
			}
		}
	}

	if len(addrs) == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("no DNS records found for %q (family=%d)", host, family)
	}
	return addrs, nil
}

// LookupNS 查询指定域名的权威名称服务器主机名列表。
func (r *Resolver) LookupNS(ctx context.Context, zone string) ([]string, error) {
	zone = strings.TrimSpace(strings.TrimSuffix(zone, "."))
	if zone == "" {
		return nil, errors.New("empty zone")
	}
	resp, err := r.exchangeAnyUpstream(ctx, zone, dns.TypeNS)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	out := make([]string, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		if ns, ok := rr.(*dns.NS); ok {
			host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ns.Ns)), ".")
			if host != "" {
				if _, exists := seen[host]; !exists {
					seen[host] = struct{}{}
					out = append(out, host)
				}
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no NS records found for zone %q", zone)
	}
	return out, nil
}

// QueryUDPOnly 按 M6a D1 向指定 DNS 服务器（IP 或 IP:port）发送单次 UDP 查询：
//   - 显式绑定物理出口源地址（非回环目标无对应协议族物理源地址时直接拒绝，避免落入 TUN）；
//   - 拨号前可选调用 checkTargetIP 校验服务器 IP；
//   - 超时或截断（TC=1）时绝不回退 TCP；
//   - 校验响应中不包含 198.18.0.0/15 fake-ip。
func (r *Resolver) QueryUDPOnly(ctx context.Context, serverAddr, name string, qtype uint16, checkTargetIP func(netip.Addr) error) (*dns.Msg, int, time.Duration, error) {
	normServer, srvIP, err := NormalizeDNSUpstream(serverAddr)
	if err != nil {
		return nil, 0, 0, err
	}
	srvIP = srvIP.Unmap()
	if checkTargetIP != nil {
		if checkErr := checkTargetIP(srvIP); checkErr != nil {
			return nil, 0, 0, checkErr
		}
	}
	if !srvIP.IsLoopback() && !chooseSourceForTarget(srvIP, r.sourceV4, r.sourceV6).IsValid() {
		return nil, 0, 0, fmt.Errorf("no physical source IP available for dns target family")
	}

	qname := strings.TrimSpace(strings.TrimSuffix(name, "."))
	if qname == "" {
		qname = "example.com"
	}
	if qtype == 0 {
		qtype = dns.TypeA
	}

	family := FamilyV4
	if srvIP.Is6() {
		family = FamilyV6
	}

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(qname), qtype)
	msg.RecursionDesired = true

	start := time.Now()
	resp, err := r.exchangeProto(ctx, "udp", normServer, msg, qname)
	elapsed := time.Since(start)
	if err != nil {
		return resp, family, elapsed, err
	}
	if qtype == dns.TypeA || qtype == dns.TypeAAAA {
		if _, hijackErr := extractIPAnswers(resp, qtype); hijackErr != nil {
			return resp, family, elapsed, hijackErr
		}
	}
	return resp, family, elapsed, nil
}

// LookupAtServer 直接向指定 DNS 服务器（IP:port）查询 A 或 AAAA 记录（供 DDNS 权威校验使用）。
func (r *Resolver) LookupAtServer(ctx context.Context, serverAddr, name string, family int) ([]netip.Addr, error) {
	normServer, _, err := NormalizeDNSUpstream(serverAddr)
	if err != nil {
		return nil, err
	}
	qtype := dns.TypeA
	if family == FamilyV6 {
		qtype = dns.TypeAAAA
	}
	resp, err := r.exchangeServer(ctx, normServer, name, qtype)
	if err != nil {
		return nil, err
	}
	return extractIPAnswers(resp, qtype)
}

// LookupTXTAtServer 直接向指定 DNS 服务器（IP:port）查询 TXT 记录（供 ACME DNS-01 权威传播检查使用，M3a §3.2）。
// 绑定物理出口源地址，绝不依赖系统解析器。
func (r *Resolver) LookupTXTAtServer(ctx context.Context, serverAddr, name string) ([]string, error) {
	normServer, _, err := NormalizeDNSUpstream(serverAddr)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(strings.TrimSuffix(name, "."))
	if name == "" {
		return nil, errors.New("empty dns name")
	}
	resp, err := r.exchangeServer(ctx, normServer, name, dns.TypeTXT)
	if err != nil {
		if errors.Is(err, ErrDNSNXDOMAIN) {
			// NXDOMAIN 表示 TXT 记录尚未生效，并非服务端错误
			return nil, nil
		}
		return nil, err
	}
	if resp.Rcode == dns.RcodeNameError {
		return nil, nil
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("DNS TXT query at %s returned rcode %s", normServer, dns.RcodeToString[resp.Rcode])
	}
	out := make([]string, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(txt.Txt, ""))
		}
	}
	return out, nil
}

func (r *Resolver) queryIPRecords(ctx context.Context, host string, qtype uint16) ([]netip.Addr, error) {
	resp, err := r.exchangeAnyUpstream(ctx, host, qtype)
	if err != nil {
		return nil, err
	}
	return extractIPAnswers(resp, qtype)
}

func extractIPAnswers(resp *dns.Msg, qtype uint16) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *dns.A:
			if qtype != dns.TypeA {
				continue
			}
			ip, ok := netip.AddrFromSlice(v.A)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if IsFakeIP(ip) {
				return nil, fmt.Errorf("%w: got %s", ErrDNSFakeIPHijack, ip)
			}
			out = append(out, ip)
		case *dns.AAAA:
			if qtype != dns.TypeAAAA {
				continue
			}
			ip, ok := netip.AddrFromSlice(v.AAAA)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			out = append(out, ip)
		}
	}
	return out, nil
}

func (r *Resolver) usableUpstreams() []string {
	candidates := make([]string, 0, len(r.upstreams))
	for _, srv := range r.upstreams {
		host, _, err := net.SplitHostPort(srv)
		if err != nil {
			continue
		}
		srvIP, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		srvIP = srvIP.Unmap()
		if srvIP.Is6() && !srvIP.IsLoopback() && !r.sourceV6.IsValid() {
			continue
		}
		candidates = append(candidates, srv)
	}
	return candidates
}

// exchangeAnyUpstream 使用短延迟对冲（hedged request）并发查询多个 DNS 上游：
//   - 首个上游健康时直接返回且不触发冗余上游查询（保持测试与追踪顺序确定性）；
//   - 若首个上游黑洞无响应或立即失败，在极短延迟（defaultDNSHedgeDelay）内并行发起下一个上游查询，
//     取首个有效且不含 fake-ip 的响应并立即取消其余在途查询，避免串行等待多个超时周期。
func (r *Resolver) exchangeAnyUpstream(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	candidates := r.usableUpstreams()
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no usable DNS upstream available for %q", name)
	}
	if len(candidates) == 1 {
		resp, err := r.exchangeServer(ctx, candidates[0], name, qtype)
		if err != nil {
			return nil, err
		}
		if _, checkErr := extractIPAnswers(resp, qtype); errors.Is(checkErr, ErrDNSFakeIPHijack) {
			return nil, checkErr
		}
		return resp, nil
	}

	queryCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type queryResult struct {
		resp *dns.Msg
		err  error
	}
	resCh := make(chan queryResult, len(candidates))

	launch := func(srv string) {
		go func() {
			resp, err := r.exchangeServer(queryCtx, srv, name, qtype)
			if err == nil {
				if _, checkErr := extractIPAnswers(resp, qtype); errors.Is(checkErr, ErrDNSFakeIPHijack) {
					resp = nil
					err = checkErr
				}
			}
			resCh <- queryResult{resp: resp, err: err}
		}()
	}

	hedgeDelay := defaultDNSHedgeDelay
	if r.timeout > 0 && r.timeout/4 < hedgeDelay {
		hedgeDelay = r.timeout / 4
		if hedgeDelay < 10*time.Millisecond {
			hedgeDelay = 10 * time.Millisecond
		}
	}

	nextIdx := 0
	inFlight := 0
	launch(candidates[nextIdx])
	nextIdx++
	inFlight++

	timer := time.NewTimer(hedgeDelay)
	defer timer.Stop()

	var lastErr error
	for inFlight > 0 {
		var timerCh <-chan time.Time
		if nextIdx < len(candidates) {
			timerCh = timer.C
		}

		select {
		case res := <-resCh:
			inFlight--
			if res.err == nil {
				cancel()
				return res.resp, nil
			}
			if errors.Is(res.err, ErrDNSFakeIPHijack) {
				cancel()
				return nil, res.err
			}
			lastErr = res.err
			// 上游立即报错时直接启动下一个候选上游，无需等待对冲计时器。
			if nextIdx < len(candidates) && queryCtx.Err() == nil {
				launch(candidates[nextIdx])
				nextIdx++
				inFlight++
				if nextIdx < len(candidates) {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(hedgeDelay)
				}
			}
		case <-timerCh:
			if nextIdx < len(candidates) && queryCtx.Err() == nil {
				launch(candidates[nextIdx])
				nextIdx++
				inFlight++
				if nextIdx < len(candidates) {
					timer.Reset(hedgeDelay)
				}
			}
		case <-ctx.Done():
			cancel()
			return nil, ctx.Err()
		}
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("no usable DNS upstream available for %q", name)
}

func (r *Resolver) exchangeServer(ctx context.Context, serverAddr, name string, qtype uint16) (*dns.Msg, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	msg.RecursionDesired = true

	resp, err := r.exchangeProto(ctx, "udp", serverAddr, msg, name)
	if err != nil {
		// 上下文已取消（例如其他对冲上游已率先返回）时不再回退 TCP。
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// 若 UDP 已收到权威/上游明确的 DNS Rcode 响应（如 NXDOMAIN / SERVFAIL / REFUSED），无需重复回退 TCP。
		if resp != nil && !resp.Truncated {
			return resp, err
		}
		tcpResp, tcpErr := r.exchangeProto(ctx, "tcp", serverAddr, msg, name)
		if tcpErr == nil {
			return tcpResp, nil
		}
		return nil, err
	}
	if resp.Truncated {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		tcpResp, tcpErr := r.exchangeProto(ctx, "tcp", serverAddr, msg, name)
		if tcpErr == nil {
			return tcpResp, nil
		}
	}
	return resp, nil
}

func (r *Resolver) exchangeProto(ctx context.Context, proto, serverAddr string, msg *dns.Msg, qname string) (*dns.Msg, error) {
	host, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		return nil, err
	}
	srvIP, err := netip.ParseAddr(host)
	if err != nil {
		return nil, err
	}
	srvIP = srvIP.Unmap()

	network := proto + "4"
	if srvIP.Is6() {
		network = proto + "6"
	}

	var localAddr net.Addr
	if src := chooseSourceForTarget(srvIP, r.sourceV4, r.sourceV6); src.IsValid() {
		if proto == "udp" {
			localAddr = &net.UDPAddr{IP: net.IP(src.AsSlice())}
		} else {
			localAddr = &net.TCPAddr{IP: net.IP(src.AsSlice())}
		}
	}

	dialCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	dialer := &net.Dialer{
		Timeout:   r.timeout,
		LocalAddr: localAddr,
	}
	rawConn, err := dialer.DialContext(dialCtx, network, serverAddr)
	if err != nil {
		return nil, fmt.Errorf("dial dns %s (%s): %w", serverAddr, network, err)
	}
	defer func() { _ = rawConn.Close() }()

	if r.tracer.Enabled() {
		r.tracer.Log(TraceEvent{
			Kind:       "dns",
			Proto:      network,
			Host:       strings.TrimSuffix(qname, "."),
			LocalAddr:  addrString(rawConn.LocalAddr()),
			RemoteAddr: addrString(rawConn.RemoteAddr()),
		})
	}

	deadline, ok := dialCtx.Deadline()
	if !ok {
		deadline = time.Now().Add(r.timeout)
	}
	_ = rawConn.SetDeadline(deadline)
	// 当上下文被提前取消（例如对冲查询中其他上游已返回结果）时，立即打断阻塞中的 ReadMsg/WriteMsg。
	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = rawConn.SetDeadline(time.Now())
	})
	defer stopCancel()

	dnsConn := &dns.Conn{Conn: rawConn}
	if err := dnsConn.WriteMsg(msg); err != nil {
		return nil, fmt.Errorf("write dns query to %s: %w", serverAddr, err)
	}
	resp, err := dnsConn.ReadMsg()
	if err != nil {
		return nil, fmt.Errorf("read dns response from %s: %w", serverAddr, err)
	}
	if resp.Rcode == dns.RcodeNameError {
		return resp, fmt.Errorf("%w: %s at %s", ErrDNSNXDOMAIN, qname, serverAddr)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return resp, fmt.Errorf("dns query %s to %s failed with rcode %s", qname, serverAddr, dns.RcodeToString[resp.Rcode])
	}
	return resp, nil
}

// ProbeSystemDNS 仅用于网络诊断检测「系统解析器是否被 fake-ip 劫持」。
// 隔离在 internal/netx 包内，确保 netdiag 与 ddns 业务代码绝不直接调用系统默认解析器。
func ProbeSystemDNS(ctx context.Context, host string) ([]netip.Addr, bool, error) {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(probeCtx, "ip4", host)
	if err != nil {
		return nil, false, err
	}
	hijacked := false
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		out = append(out, ip)
		if IsFakeIP(ip) {
			hijacked = true
		}
	}
	return out, hijacked, nil
}

func chooseSourceForTarget(target, srcV4, srcV6 netip.Addr) netip.Addr {
	target = target.Unmap()
	if target.IsLoopback() {
		if target.Is6() {
			return netip.MustParseAddr("::1")
		}
		return netip.MustParseAddr("127.0.0.1")
	}
	if target.Is6() {
		return srcV6
	}
	return srcV4
}

func addrString(a net.Addr) string {
	if a == nil {
		return ""
	}
	return a.String()
}
