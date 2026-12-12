package linkprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/miekg/dns"
)

const (
	// ErrCatTimeout 表示探测超时。
	ErrCatTimeout = "timeout"
	// ErrCatRefused 表示对端明确拒绝连接（ECONNREFUSED / SOCKS5 connection refused）。
	ErrCatRefused = "refused"
	// ErrCatReset 表示连接或握手过程中被对端/中间设备重置（ECONNRESET / EOF）。
	ErrCatReset = "reset"
	// ErrCatDNS 表示 DNS 解析失败、Rcode 非 NOERROR 或命中 fake-ip 劫持。
	ErrCatDNS = "dns"
	// ErrCatTLS 表示 TLS 握手或证书校验失败。
	ErrCatTLS = "tls"
	// ErrCatHTTPStatus 表示 HTTPS 返回非 2xx/3xx 状态码。
	ErrCatHTTPStatus = "http_status"
	// ErrCatUnreachable 表示网络/主机不可达、无可用物理源地址或 ICMP 不可用。
	ErrCatUnreachable = "unreachable"
	// ErrCatProxy 表示本机回环代理不可达、未配置、地址非法或代理协议握手失败。
	ErrCatProxy = "proxy"
	// ErrCatBlockedTarget 表示目标违反公网白名单或默认禁止 22 端口约束。
	ErrCatBlockedTarget = "blocked_target"
	// ErrCatOther 表示其他未归类错误。
	ErrCatOther = "other"
)

// ProbeRequest 描述单次「目标 × 路径」探测请求。
type ProbeRequest struct {
	Target   TargetSpec
	Path     string // PathDirect | PathProxy
	ProxyURL string // 仅 PathProxy 使用，必须为回环代理地址
}

// ProbeResult 记录单次探测的分段耗时、状态码、错误分类与目标地址族（绝不记录真实目标 IP）。
type ProbeResult struct {
	TargetID       string    `json:"target"`
	Path           string    `json:"path"`
	At             time.Time `json:"at"`
	OK             bool      `json:"ok"`
	ErrorCategory  string    `json:"error_category,omitempty"`
	ErrorMessage   string    `json:"error_message,omitempty"`
	DNSMs          float64   `json:"dns_ms"`
	ConnectMs      float64   `json:"connect_ms"`
	TLSMs          float64   `json:"tls_ms"`
	TTFBMs         float64   `json:"ttfb_ms"`
	TotalMs        float64   `json:"total_ms"`
	HTTPStatus     int       `json:"http_status"`
	RemoteIPFamily int       `json:"remote_ip_family"` // 0 / 4 / 6
}

// Prober 对外暴露链路诊断探测接口，便于在单测中替换为假实现（§3 #1）。
type Prober interface {
	Probe(ctx context.Context, req ProbeRequest) ProbeResult
	ICMPCapability() netx.ICMPCapability
}

// NetxProberConfig 配置基于 netx 的真实探测器。
// 生产配置不提供任何跳过 CheckTargetIP 的选项（§7 #1）。
type NetxProberConfig struct {
	NetMgr      *netx.Manager
	Now         func() time.Time
	ICMPCheckFn func() netx.ICMPCapability
}

type probeTimeouts struct {
	dns   time.Duration
	tcp   time.Duration
	https time.Duration
	icmp  time.Duration
}

// NetxProber 是基于 internal/netx 的生产探测器实现。
type NetxProber struct {
	netMgr      *netx.Manager
	now         func() time.Time
	icmpOnce    sync.Once
	icmpCap     netx.ICMPCapability
	icmpCheckFn func() netx.ICMPCapability

	// 以下三个未导出字段仅供包内 *_test.go 指向 127.0.0.1 假服务器使用，
	// 生产代码路径严禁赋值（由 guard_test.go AST 守卫强制检查）。
	testTargetIPCheck func(netip.Addr) error
	testHTTPSRootCAs  *x509.CertPool
	testTimeouts      probeTimeouts
}

// NewNetxProber 创建基于 netx 的链路探测器并在首次使用时检测本机非特权 ICMP 能力。
func NewNetxProber(cfg NetxProberConfig) *NetxProber {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	checkFn := cfg.ICMPCheckFn
	if checkFn == nil {
		checkFn = netx.CheckUnprivilegedICMP
	}
	p := &NetxProber{
		netMgr:      cfg.NetMgr,
		now:         nowFn,
		icmpCheckFn: checkFn,
	}
	// 启动时即检测内核非特权 ICMP 支持状态（D6），不修改 sysctl。
	_ = p.ICMPCapability()
	return p
}

// ICMPCapability 返回启动时检测得到的本机非特权 ICMP 可用状态及原因。
func (p *NetxProber) ICMPCapability() netx.ICMPCapability {
	p.icmpOnce.Do(func() {
		if p.icmpCheckFn != nil {
			p.icmpCap = p.icmpCheckFn()
		} else {
			p.icmpCap = netx.CheckUnprivilegedICMP()
		}
	})
	return p.icmpCap
}

func (p *NetxProber) ipChecker() func(netip.Addr) error {
	if p.testTargetIPCheck != nil {
		return p.testTargetIPCheck
	}
	return CheckTargetIP
}

func (p *NetxProber) dnsTimeout() time.Duration {
	if p.testTimeouts.dns > 0 {
		return p.testTimeouts.dns
	}
	return TimeoutDNS
}

func (p *NetxProber) tcpTimeout() time.Duration {
	if p.testTimeouts.tcp > 0 {
		return p.testTimeouts.tcp
	}
	return TimeoutTCP
}

func (p *NetxProber) httpsTimeout() time.Duration {
	if p.testTimeouts.https > 0 {
		return p.testTimeouts.https
	}
	return TimeoutHTTPS
}

func (p *NetxProber) icmpTimeout() time.Duration {
	if p.testTimeouts.icmp > 0 {
		return p.testTimeouts.icmp
	}
	return TimeoutICMP
}

// Probe 按目标类型与路径执行单次探测，并始终返回脱敏后的结构化结果。
func (p *NetxProber) Probe(ctx context.Context, req ProbeRequest) ProbeResult {
	at := p.now().UTC()
	res := ProbeResult{
		TargetID: req.Target.ID,
		Path:     strings.ToLower(strings.TrimSpace(req.Path)),
		At:       at,
	}

	if p.netMgr == nil {
		res.ErrorCategory = ErrCatOther
		res.ErrorMessage = "netx manager is not configured"
		return res
	}

	if res.Path != PathDirect && res.Path != PathProxy {
		res.ErrorCategory = ErrCatOther
		res.ErrorMessage = fmt.Sprintf("unsupported probe path %q", req.Path)
		return res
	}

	kind := strings.ToLower(strings.TrimSpace(req.Target.Kind))
	if res.Path == PathProxy {
		// M1（预审修订）：proxy 路径仅支持 https；mihomo 的 HTTP/SOCKS5 入站会在连上游前先回复成功，
		// 经代理的 tcp 探测无意义。
		if kind != KindHTTPS {
			res.ErrorCategory = ErrCatOther
			res.ErrorMessage = fmt.Sprintf("%s probe does not support proxy path (proxy only supports https)", kind)
			return res
		}
		if strings.TrimSpace(req.ProxyURL) == "" {
			res.ErrorCategory = ErrCatProxy
			res.ErrorMessage = "proxy URL is not configured"
			return res
		}
		normProxy, err := netx.ValidateLoopbackProxyURL(req.ProxyURL)
		if err != nil {
			res.ErrorCategory = ErrCatProxy
			res.ErrorMessage = sanitizeErrorMessage(err)
			return res
		}
		req.ProxyURL = normProxy
	}

	switch kind {
	case KindDNS:
		return p.probeDNS(ctx, req, res)
	case KindTCP:
		return p.probeTCP(ctx, req, res)
	case KindHTTPS:
		return p.probeHTTPS(ctx, req, res)
	case KindICMP:
		return p.probeICMP(ctx, req, res)
	default:
		res.ErrorCategory = ErrCatOther
		res.ErrorMessage = fmt.Sprintf("unsupported probe kind %q", req.Target.Kind)
		return res
	}
}

func (p *NetxProber) probeDNS(ctx context.Context, req ProbeRequest, res ProbeResult) ProbeResult {
	timeout := p.dnsTimeout()
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Prober 内部兼容纯 IP（默认 53）与 IP:port（供本地假 DNS 单测使用，A3 #3）。
	normServer, srvIP, err := netx.NormalizeDNSUpstream(req.Target.Address)
	if err != nil {
		res.ErrorCategory = ErrCatOther
		res.ErrorMessage = sanitizeErrorMessage(err)
		return res
	}

	checkIP := p.ipChecker()
	if err := checkIP(srvIP); err != nil {
		res.ErrorCategory = ErrCatBlockedTarget
		res.ErrorMessage = sanitizeErrorMessage(err)
		return res
	}

	qname := strings.TrimSpace(req.Target.QueryName)
	if qname == "" {
		qname = DefaultDNSQueryName
	}

	resp, family, elapsed, err := p.netMgr.Resolver(timeout).QueryUDPOnly(pctx, normServer, qname, dns.TypeA, checkIP)
	res.RemoteIPFamily = family
	res.TotalMs = durationMS(elapsed)
	res.DNSMs = res.TotalMs

	if err != nil {
		res.ErrorCategory = classifyProbeError(err, false, true)
		res.ErrorMessage = sanitizeErrorMessage(err)
		return res
	}
	if resp == nil {
		res.ErrorCategory = ErrCatDNS
		res.ErrorMessage = "empty DNS response"
		return res
	}
	if resp.Rcode != dns.RcodeSuccess {
		rcode := dns.RcodeToString[resp.Rcode]
		if rcode == "" {
			rcode = fmt.Sprintf("RCODE_%d", resp.Rcode)
		}
		res.ErrorCategory = ErrCatDNS
		res.ErrorMessage = fmt.Sprintf("dns query returned %s", rcode)
		return res
	}
	if resp.Truncated {
		res.ErrorCategory = ErrCatDNS
		res.ErrorMessage = "dns UDP response truncated (TCP fallback disabled)"
		return res
	}

	res.OK = true
	return res
}

func (p *NetxProber) probeTCP(ctx context.Context, req ProbeRequest, res ProbeResult) ProbeResult {
	timeout := p.tcpTimeout()
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	checkIP := p.ipChecker()
	normAddr, err := validateTCPTargetAddress(req.Target.Address, req.Target.AllowSSHPort, checkIP)
	if err != nil {
		res.ErrorCategory = classifyProbeError(err, res.Path == PathProxy, false)
		res.ErrorMessage = sanitizeErrorMessage(err)
		return res
	}

	dt := &netx.DialTrace{}
	tctx := netx.WithDialTrace(pctx, dt)

	start := time.Now()
	conn, err := p.netMgr.DialTCP(tctx, normAddr, netx.HTTPClientOptions{
		Timeout:       timeout,
		Family:        netx.FamilyAny,
		CheckTargetIP: checkIP,
	})
	elapsed := time.Since(start)

	if conn != nil {
		_ = conn.Close()
	}

	res.DNSMs = durationMS(dt.DNSDuration)
	res.ConnectMs = durationMS(dt.ConnectDuration)
	res.TotalMs = durationMS(elapsed)
	res.RemoteIPFamily = dt.RemoteIPFamily

	if err != nil {
		res.ErrorCategory = classifyProbeError(err, false, false)
		res.ErrorMessage = sanitizeErrorMessage(err)
		return res
	}

	res.OK = true
	return res
}

func (p *NetxProber) probeHTTPS(ctx context.Context, req ProbeRequest, res ProbeResult) ProbeResult {
	timeout := p.httpsTimeout()
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	checkIP := p.ipChecker()
	normURL, err := validateHTTPSTargetAddress(req.Target.Address, req.Target.AllowSSHPort, checkIP)
	if err != nil {
		res.ErrorCategory = classifyProbeError(err, res.Path == PathProxy, false)
		res.ErrorMessage = sanitizeErrorMessage(err)
		return res
	}

	opts := netx.HTTPClientOptions{
		Timeout:                timeout,
		Family:                 netx.FamilyAny,
		DisableRedirect:        true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: MaxHTTPSResponseHeaderBytes,
		CheckTargetIP:          checkIP,
		RootCAs:                p.testHTTPSRootCAs,
	}

	var client *http.Client
	if res.Path == PathDirect {
		client = p.netMgr.NewHTTPClient(opts)
	} else {
		client, err = p.netMgr.NewProxiedHTTPClient(req.ProxyURL, opts)
		if err != nil {
			res.ErrorCategory = ErrCatProxy
			res.ErrorMessage = sanitizeErrorMessage(err)
			return res
		}
	}

	dt := &netx.DialTrace{}
	var (
		mu        sync.Mutex
		tlsStart  time.Time
		tlsEnd    time.Time
		wroteReq  time.Time
		firstByte time.Time
	)
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() {
			mu.Lock()
			tlsStart = time.Now()
			mu.Unlock()
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
			mu.Lock()
			tlsEnd = time.Now()
			mu.Unlock()
		},
		WroteRequest: func(_ httptrace.WroteRequestInfo) {
			mu.Lock()
			wroteReq = time.Now()
			mu.Unlock()
		},
		GotFirstResponseByte: func() {
			mu.Lock()
			firstByte = time.Now()
			mu.Unlock()
		},
	}

	reqCtx := httptrace.WithClientTrace(netx.WithDialTrace(pctx, dt), trace)
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodHead, normURL, nil)
	if err != nil {
		res.ErrorCategory = ErrCatOther
		res.ErrorMessage = sanitizeErrorMessage(err)
		return res
	}
	httpReq.Header.Set("User-Agent", UserAgent)

	start := time.Now()
	resp, err := client.Do(httpReq)
	elapsed := time.Since(start)
	if resp != nil && resp.Body != nil {
		// §3 #4：响应体一个字节都不读，读完响应头立即关闭。
		_ = resp.Body.Close()
	}

	mu.Lock()
	tsStart, tsEnd, wReq, fByte := tlsStart, tlsEnd, wroteReq, firstByte
	mu.Unlock()

	res.DNSMs = durationMS(dt.DNSDuration)
	res.ConnectMs = durationMS(dt.ConnectDuration)
	if !tsStart.IsZero() && !tsEnd.IsZero() && tsEnd.After(tsStart) {
		res.TLSMs = durationMS(tsEnd.Sub(tsStart))
	}
	ttfbStart := wReq
	if ttfbStart.IsZero() {
		ttfbStart = tsEnd
	}
	if !ttfbStart.IsZero() && !fByte.IsZero() && fByte.After(ttfbStart) {
		res.TTFBMs = durationMS(fByte.Sub(ttfbStart))
	}
	res.TotalMs = durationMS(elapsed)
	if res.Path == PathDirect {
		res.RemoteIPFamily = dt.RemoteIPFamily
	}

	if err != nil {
		res.ErrorCategory = classifyProbeError(err, res.Path == PathProxy, false)
		res.ErrorMessage = sanitizeErrorMessage(err)
		return res
	}

	res.HTTPStatus = resp.StatusCode
	if resp.StatusCode >= 200 && resp.StatusCode <= 399 {
		res.OK = true
		return res
	}

	res.OK = false
	res.ErrorCategory = ErrCatHTTPStatus
	res.ErrorMessage = fmt.Sprintf("HTTP %d", resp.StatusCode)
	return res
}

func (p *NetxProber) probeICMP(ctx context.Context, req ProbeRequest, res ProbeResult) ProbeResult {
	timeout := p.icmpTimeout()
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ip, err := parseBareIP(strings.TrimSpace(req.Target.Address))
	if err != nil {
		res.ErrorCategory = ErrCatOther
		res.ErrorMessage = sanitizeErrorMessage(err)
		return res
	}

	checkIP := p.ipChecker()
	if err := checkIP(ip); err != nil {
		res.ErrorCategory = ErrCatBlockedTarget
		res.ErrorMessage = sanitizeErrorMessage(err)
		return res
	}

	rtt, family, err := p.netMgr.PingICMP(pctx, ip, timeout, checkIP)
	res.RemoteIPFamily = family
	res.TotalMs = durationMS(rtt)

	if err != nil {
		res.ErrorCategory = classifyProbeError(err, false, false)
		res.ErrorMessage = sanitizeErrorMessage(err)
		return res
	}

	res.OK = true
	return res
}

func classifyProbeError(err error, isProxy bool, isDNSProbe bool) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrBlockedTarget) || errors.Is(err, ErrSSHPortDisallowed) {
		return ErrCatBlockedTarget
	}
	if errors.Is(err, netx.ErrProxyUnreachable) || errors.Is(err, netx.ErrInvalidProxyURL) {
		return ErrCatProxy
	}
	var pte *netx.ProxyTargetError
	if errors.As(err, &pte) {
		switch pte.Category {
		case ErrCatTimeout:
			return ErrCatTimeout
		case ErrCatRefused:
			return ErrCatRefused
		case ErrCatUnreachable:
			return ErrCatUnreachable
		case ErrCatProxy:
			return ErrCatProxy
		default:
			return ErrCatOther
		}
	}
	if errors.Is(err, netx.ErrDNSFakeIPHijack) || errors.Is(err, netx.ErrDNSResolve) {
		return ErrCatDNS
	}

	// TLS 握手与证书错误优先于通用错误分类。
	var (
		certVerErr  *tls.CertificateVerificationError
		recHdrErr   tls.RecordHeaderError
		unkAuthErr  x509.UnknownAuthorityError
		hostErr     x509.HostnameError
		certInvErr  x509.CertificateInvalidError
		tlsAlertErr tls.AlertError
	)
	if errors.As(err, &certVerErr) || errors.As(err, &recHdrErr) ||
		errors.As(err, &unkAuthErr) || errors.As(err, &hostErr) ||
		errors.As(err, &certInvErr) || errors.As(err, &tlsAlertErr) {
		return ErrCatTLS
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "tls:") || strings.Contains(lower, "x509:") || strings.Contains(lower, "remote error: tls") {
		return ErrCatTLS
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return ErrCatTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ErrCatTimeout
	}
	if strings.Contains(lower, "i/o timeout") || strings.Contains(lower, "deadline exceeded") {
		return ErrCatTimeout
	}

	if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(lower, "connection refused") {
		return ErrCatRefused
	}

	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		strings.Contains(lower, "connection reset by peer") ||
		strings.Contains(lower, "broken pipe") {
		return ErrCatReset
	}

	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETDOWN) || errors.Is(err, syscall.EHOSTDOWN) ||
		errors.Is(err, netx.ErrICMPUnavailable) ||
		strings.Contains(lower, "no physical source") ||
		strings.Contains(lower, "no route to host") ||
		strings.Contains(lower, "network is unreachable") {
		return ErrCatUnreachable
	}

	if isDNSProbe {
		return ErrCatDNS
	}
	if isProxy && strings.Contains(lower, "proxy") {
		return ErrCatProxy
	}
	return ErrCatOther
}

func sanitizeErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	redacted := redact.StringURLs(err.Error())
	return redact.SanitizeDisplayString(redacted, 256)
}

func durationMS(d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	ms := float64(d) / float64(time.Millisecond)
	return math.Round(ms*100) / 100
}
