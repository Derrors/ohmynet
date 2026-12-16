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
	maxCNAMEChainLen     = 8
)

// ErrDNSNXDOMAIN 表示权威或上游 DNS 明确返回 NXDOMAIN（域名或记录不存在）。
var ErrDNSNXDOMAIN = errors.New("dns query returned NXDOMAIN")

// Resolver 是绑定物理网卡源地址的自建 DNS 解析器。
// 绝不依赖系统解析器（避免被宿主机 mihomo fake-ip DNS 劫持），并显式拒绝 198.18.0.0/15 响应。
type Resolver struct {
	upstreams   []string
	sourceV4    netip.Addr
	sourceV6    netip.Addr
	timeout     time.Duration
	tracer      *Tracer
	dialContext func(ctx context.Context, network, addr string, localAddr net.Addr) (net.Conn, error)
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
	out := extractNSAnswers(resp, zone)
	if len(out) == 0 {
		return nil, fmt.Errorf("no NS records found for zone %q", zone)
	}
	return out, nil
}

// QueryUDPOnly 向指定 DNS 服务器（IP 或 IP:port）发送单次 UDP 查询：
//   - 显式绑定物理出口源地址（非回环目标无对应协议族物理源地址时直接拒绝，避免落入 TUN）；
//   - 拨号前可选调用 checkTargetIP 校验服务器 IP；
//   - 超时或截断（TC=1）时绝不回退 TCP；
//   - 严格校验应答 ID/QR/Question，并校验 A/AAAA 响应中不包含 fake-ip（198.18.0.0/15 或 fc00::/18）。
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
		if _, hijackErr := extractIPAnswers(resp, qname, qtype); hijackErr != nil {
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
	return extractIPAnswers(resp, name, qtype)
}

// LookupTXTAtServer 直接向指定 DNS 服务器（IP:port）查询 TXT 记录（供 ACME DNS-01 权威传播检查使用）。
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
	return extractTXTAnswers(resp, name), nil
}

func (r *Resolver) queryIPRecords(ctx context.Context, host string, qtype uint16) ([]netip.Addr, error) {
	resp, err := r.exchangeAnyUpstream(ctx, host, qtype)
	if err != nil {
		return nil, err
	}
	return extractIPAnswers(resp, host, qtype)
}

func canonicalFQDN(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return ""
	}
	return strings.ToLower(dns.Fqdn(trimmed))
}

// validAnswerOwners 返回本次查询允许接收的记录 owner 集合：查询名本身以及从查询名出发的有限长度 CNAME 链目标（防环、上限 maxCNAMEChainLen 跳）。
func validAnswerOwners(qname string, answers []dns.RR) map[string]struct{} {
	root := canonicalFQDN(qname)
	owners := make(map[string]struct{}, 4)
	if root == "" {
		return owners
	}
	owners[root] = struct{}{}

	cnameNext := make(map[string]string)
	for _, rr := range answers {
		cn, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		owner := canonicalFQDN(cn.Hdr.Name)
		target := canonicalFQDN(cn.Target)
		if owner == "" || target == "" {
			continue
		}
		if _, exists := cnameNext[owner]; !exists {
			cnameNext[owner] = target
		}
	}

	cur := root
	for hops := 0; hops < maxCNAMEChainLen; hops++ {
		next, ok := cnameNext[cur]
		if !ok || next == "" {
			break
		}
		if _, seen := owners[next]; seen {
			break
		}
		owners[next] = struct{}{}
		cur = next
	}
	return owners
}

func extractIPAnswers(resp *dns.Msg, qname string, qtype uint16) ([]netip.Addr, error) {
	if resp == nil {
		return nil, nil
	}
	owners := validAnswerOwners(qname, resp.Answer)
	out := make([]netip.Addr, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		if _, ok := owners[canonicalFQDN(rr.Header().Name)]; !ok {
			continue
		}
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
			if IsFakeIP(ip) {
				return nil, fmt.Errorf("%w: got %s", ErrDNSFakeIPHijack, ip)
			}
			out = append(out, ip)
		}
	}
	return out, nil
}

func extractNSAnswers(resp *dns.Msg, zone string) []string {
	if resp == nil {
		return nil
	}
	owners := validAnswerOwners(zone, resp.Answer)
	seen := make(map[string]struct{})
	out := make([]string, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		if _, valid := owners[canonicalFQDN(ns.Hdr.Name)]; !valid {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ns.Ns)), ".")
		if host != "" {
			if _, exists := seen[host]; !exists {
				seen[host] = struct{}{}
				out = append(out, host)
			}
		}
	}
	return out
}

func extractTXTAnswers(resp *dns.Msg, name string) []string {
	if resp == nil {
		return nil
	}
	owners := validAnswerOwners(name, resp.Answer)
	out := make([]string, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		txt, ok := rr.(*dns.TXT)
		if !ok {
			continue
		}
		if _, valid := owners[canonicalFQDN(txt.Hdr.Name)]; !valid {
			continue
		}
		out = append(out, strings.Join(txt.Txt, ""))
	}
	return out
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
		if !srvIP.IsLoopback() {
			if srvIP.Is6() && !r.sourceV6.IsValid() {
				continue
			}
			if srvIP.Is4() && !r.sourceV4.IsValid() {
				continue
			}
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
		if _, checkErr := extractIPAnswers(resp, name, qtype); errors.Is(checkErr, ErrDNSFakeIPHijack) {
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
				if _, checkErr := extractIPAnswers(resp, name, qtype); errors.Is(checkErr, ErrDNSFakeIPHijack) {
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

func dnsResponseMatchesQuery(query, resp *dns.Msg) bool {
	if query == nil || resp == nil || len(query.Question) == 0 {
		return false
	}
	if !resp.Response || resp.Id != query.Id || len(resp.Question) != 1 {
		return false
	}
	q := query.Question[0]
	rq := resp.Question[0]
	if rq.Qtype != q.Qtype || rq.Qclass != q.Qclass {
		return false
	}
	return strings.EqualFold(dns.Fqdn(rq.Name), dns.Fqdn(q.Name))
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

	// 硬防线：非回环目标必须绑定对应协议族的物理出口源地址，绝不允许 LocalAddr == nil 裸拨号落入 TUN。
	src := chooseSourceForTarget(srvIP, r.sourceV4, r.sourceV6)
	if !src.IsValid() {
		return nil, fmt.Errorf("no physical source IP available for dns target %s (%s)", serverAddr, network)
	}
	var localAddr net.Addr
	if proto == "udp" {
		localAddr = &net.UDPAddr{IP: net.IP(src.AsSlice())}
	} else {
		localAddr = &net.TCPAddr{IP: net.IP(src.AsSlice())}
	}

	dialCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	dialer := &net.Dialer{
		Timeout:   r.timeout,
		LocalAddr: localAddr,
	}
	var rawConn net.Conn
	if r.dialContext != nil {
		rawConn, err = r.dialContext(dialCtx, network, serverAddr, localAddr)
	} else if guardErr := checkOutboundDialGuard(network, serverAddr); guardErr != nil {
		err = guardErr
	} else {
		rawConn, err = dialer.DialContext(dialCtx, network, serverAddr)
	}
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
	var resp *dns.Msg
	for {
		cand, rErr := dnsConn.ReadMsg()
		if rErr != nil {
			return nil, fmt.Errorf("read dns response from %s: %w", serverAddr, rErr)
		}
		if !dnsResponseMatchesQuery(msg, cand) {
			continue
		}
		resp = cand
		break
	}
	if resp.Rcode == dns.RcodeNameError {
		return resp, fmt.Errorf("%w: %s at %s", ErrDNSNXDOMAIN, qname, serverAddr)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return resp, fmt.Errorf("dns query %s to %s failed with rcode %s", qname, serverAddr, dns.RcodeToString[resp.Rcode])
	}
	return resp, nil
}

// ProbeSystemDNS 仅用于网络诊断检测「系统解析器是否被 fake-ip 劫持」（同时探测 IPv4 与 IPv6）。
// 隔离在 internal/netx 包内，确保 netdiag 与 ddns 业务代码绝不直接调用系统默认解析器。
func ProbeSystemDNS(ctx context.Context, host string) ([]netip.Addr, bool, error) {
	if err := checkOutboundDialGuard("system-dns", strings.TrimSpace(host)); err != nil {
		return nil, false, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var (
		out      []netip.Addr
		seen     = make(map[netip.Addr]struct{}, 4)
		hijacked bool
		lastErr  error
		anyOK    bool
	)
	for _, netFamily := range []string{"ip4", "ip6"} {
		ips, err := net.DefaultResolver.LookupNetIP(probeCtx, netFamily, host)
		if err != nil {
			lastErr = err
			continue
		}
		anyOK = true
		for _, ip := range ips {
			ip = ip.Unmap()
			if _, dup := seen[ip]; !dup {
				seen[ip] = struct{}{}
				out = append(out, ip)
			}
			if IsFakeIP(ip) {
				hijacked = true
			}
		}
	}
	if !anyOK && lastErr != nil {
		return nil, false, lastErr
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
