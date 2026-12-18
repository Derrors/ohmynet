package netx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// defaultEgressCacheTTL 为物理出口探测结果的默认短 TTL，避免每次拨号/探测重复触发 netlink 路由枚举。
	defaultEgressCacheTTL = 4 * time.Second
	// defaultDirectLANCacheTTL 为 /sub 局域网直连网卡拓扑快照的默认短 TTL（5 秒，网卡拓扑变化时随出口缓存一并失效）。
	defaultDirectLANCacheTTL = 5 * time.Second
	// maxPooledTransports 限制 Manager 内复用 HTTP Transport 连接池的槽位上限，防止异常参数导致内存无界增长。
	maxPooledTransports = 64
)

// Config 配置 netx 管理器。
type Config struct {
	Sys              SysNet
	DNSUpstreams     []string
	Tracer           *Tracer
	OverrideSourceV4 netip.Addr
	OverrideSourceV6 netip.Addr
	// EgressCacheTTL 可选配置物理出口缓存 TTL：
	//   - > 0：启用指定时长的短 TTL 缓存；
	//   - < 0：显式禁用缓存；
	//   - == 0：使用真实 LinuxSysNet 时默认启用 4 秒缓存，注入自定义测试 SysNet 时默认禁用以保持测试确定性。
	EgressCacheTTL time.Duration
	// DirectLANCacheTTL 可选配置 /sub 局域网直连拓扑快照缓存 TTL：
	//   - > 0：启用指定时长的短 TTL 缓存；
	//   - < 0：显式禁用缓存；
	//   - == 0：使用真实 LinuxSysNet 时默认启用 5 秒缓存，注入自定义测试 SysNet 时默认禁用以保持测试确定性。
	DirectLANCacheTTL time.Duration
	// Now 可选时钟函数（供单元测试注入确定时间）。
	Now func() time.Time
	// LocalHostLookup 可选覆盖单标签本地主机名（无点号，如 localhost 或 Docker 容器名）的解析器（主要用于单元测试）。
	LocalHostLookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// DialFunc 可选覆盖底层拨号入口（用于隔离测试替换真实网络拨号，并可观测目标协议族与绑定物理源地址）。
	DialFunc func(ctx context.Context, network, addr string, localAddr net.Addr) (net.Conn, error)
}

type transportPoolKey struct {
	timeout                time.Duration
	family                 int
	dnsUpstreamsKey        string
	sourceV4               netip.Addr
	sourceV6               netip.Addr
	maxResponseHeaderBytes int64
	insecureSkipVerify     bool
	tlsMinVersion          uint16
	tlsServerName          string
}

// Manager 统一管理物理出口选择、自建解析器、绑定源地址的 Dialer/HTTP 客户端与组播 socket。
type Manager struct {
	mu              sync.RWMutex
	sys             SysNet
	dnsUpstreams    []string
	tracer          *Tracer
	overrideV4      netip.Addr
	overrideV6      netip.Addr
	localHostLookup func(ctx context.Context, host string) ([]netip.Addr, error)
	dialHook        func(ctx context.Context, network, addr string, localAddr net.Addr) (net.Conn, error)
	now             func() time.Time

	egressMu       sync.RWMutex
	egressCacheTTL time.Duration
	egressCache    *EgressInfo
	egressCacheAt  time.Time
	egressGen      uint64

	directLANMu       sync.RWMutex
	directLANCacheTTL time.Duration
	directLANCache    *directLANTopologySnapshot
	directLANCacheAt  time.Time
	directLANGen      uint64

	transportMu   sync.RWMutex
	transportPool map[transportPoolKey]*http.Transport
}

type directLANTopologySnapshot struct {
	physByIdx          map[int]bool
	physByName         map[string]bool
	physCount          int
	fallbackUplink     bool
	fallbackEgressName string
	fallbackEgressIdx  int
	fallbackGateways   []netip.Addr
}

// NewManager 创建 netx 管理器实例。
func NewManager(cfg Config) *Manager {
	sys := cfg.Sys
	if sys == nil {
		sys = NewLinuxSysNet()
	}
	tracer := cfg.Tracer
	if tracer == nil {
		tracer = NewTracer(TraceEnabledFromEnv(), nil, nil)
	}
	upstreams := DefaultDNSUpstreams
	if len(cfg.DNSUpstreams) > 0 {
		upstreams = append([]string(nil), cfg.DNSUpstreams...)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	cacheTTL := cfg.EgressCacheTTL
	if cacheTTL == 0 {
		if _, isReal := sys.(*LinuxSysNet); isReal {
			cacheTTL = defaultEgressCacheTTL
		}
	} else if cacheTTL < 0 {
		cacheTTL = 0
	}
	directLANTTL := cfg.DirectLANCacheTTL
	if directLANTTL == 0 {
		if _, isReal := sys.(*LinuxSysNet); isReal {
			directLANTTL = defaultDirectLANCacheTTL
		}
	} else if directLANTTL < 0 {
		directLANTTL = 0
	}
	return &Manager{
		sys:               sys,
		dnsUpstreams:      upstreams,
		tracer:            tracer,
		overrideV4:        cfg.OverrideSourceV4.Unmap(),
		overrideV6:        cfg.OverrideSourceV6.Unmap(),
		localHostLookup:   cfg.LocalHostLookup,
		dialHook:          cfg.DialFunc,
		now:               nowFn,
		egressCacheTTL:    cacheTTL,
		directLANCacheTTL: directLANTTL,
		transportPool:     make(map[transportPoolKey]*http.Transport),
	}
}

// Sys 返回底层 SysNet 实现。
func (m *Manager) Sys() SysNet {
	return m.sys
}

// Tracer 返回出站追踪器。
func (m *Manager) Tracer() *Tracer {
	return m.tracer
}

// SetDNSUpstreams 动态更新自建解析器使用的公共 DNS 上游列表（来自 netdiag 设置）。
func (m *Manager) SetDNSUpstreams(upstreams []string) {
	cleaned := make([]string, 0, len(upstreams))
	for _, u := range upstreams {
		if norm, _, err := NormalizeDNSUpstream(u); err == nil {
			cleaned = append(cleaned, norm)
		}
	}
	if len(cleaned) == 0 {
		cleaned = append([]string(nil), DefaultDNSUpstreams...)
	}
	m.mu.Lock()
	m.dnsUpstreams = cleaned
	m.mu.Unlock()
}

// DNSUpstreams 返回当前配置的公共 DNS 上游副本。
func (m *Manager) DNSUpstreams() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, len(m.dnsUpstreams))
	copy(out, m.dnsUpstreams)
	return out
}

// InvalidateEgressCache 主动失效物理出口与局域网拓扑短 TTL 缓存，确保网络拓扑变更或拨号异常时下一次探测立即刷新。
func (m *Manager) InvalidateEgressCache() {
	if m == nil {
		return
	}
	m.egressMu.Lock()
	m.egressGen++
	m.egressCache = nil
	m.egressCacheAt = time.Time{}
	m.egressMu.Unlock()
	m.InvalidateDirectLANCache()
}

// InvalidateDirectLANCache 主动失效 /sub 局域网直连拓扑快照缓存。
func (m *Manager) InvalidateDirectLANCache() {
	if m == nil {
		return
	}
	m.directLANMu.Lock()
	m.directLANGen++
	m.directLANCache = nil
	m.directLANCacheAt = time.Time{}
	m.directLANMu.Unlock()
}

// BindingScope 描述 Manager 当前生效的物理绑定源与自建解析器作用域快照，
// 供上层专用连接池隔离不同物理绑定或 DNS 上游配置，避免配置变更后命中旧闲置连接；
// 仅编码实际生效的身份而不绑定共享探测缓存的瞬时失效代次，避免其他模块或双栈回退引发无效池失效。
type BindingScope struct {
	SourceV4        netip.Addr
	SourceV6        netip.Addr
	DNSUpstreamsKey string
}

// BindingScope 返回当前生效的物理绑定源与 DNS 上游快照（只读）。
func (m *Manager) BindingScope() BindingScope {
	if m == nil {
		return BindingScope{}
	}
	srcV4, srcV6 := m.currentSourceIPs()
	m.mu.RLock()
	dnsKey := strings.Join(m.dnsUpstreams, "\x00")
	m.mu.RUnlock()
	return BindingScope{
		SourceV4:        srcV4.Unmap(),
		SourceV6:        srcV6.Unmap(),
		DNSUpstreamsKey: dnsKey,
	}
}

// CloseIdleConnections 关闭管理器连接池内所有复用的 HTTP Transport 空闲连接（供服务优雅停机调用）。
func (m *Manager) CloseIdleConnections() {
	if m == nil {
		return
	}
	m.transportMu.RLock()
	transports := make([]*http.Transport, 0, len(m.transportPool))
	for _, tr := range m.transportPool {
		transports = append(transports, tr)
	}
	m.transportMu.RUnlock()
	for _, tr := range transports {
		tr.CloseIdleConnections()
	}
}

func cloneEgressInfo(src *EgressInfo) *EgressInfo {
	if src == nil {
		return nil
	}
	cp := *src
	if len(src.IPv6Addrs) > 0 {
		cp.IPv6Addrs = append([]IPAddrInfo(nil), src.IPv6Addrs...)
	}
	if len(src.AllIPv4) > 0 {
		cp.AllIPv4 = append([]IPAddrInfo(nil), src.AllIPv4...)
	}
	return &cp
}

func (m *Manager) selectPhysicalEgressCached() (*EgressInfo, error) {
	if m.egressCacheTTL <= 0 {
		return SelectPhysicalEgress(m.sys)
	}

	now := m.now()
	m.egressMu.RLock()
	gen := m.egressGen
	if m.egressCache != nil && now.Sub(m.egressCacheAt) < m.egressCacheTTL {
		cloned := cloneEgressInfo(m.egressCache)
		m.egressMu.RUnlock()
		return cloned, nil
	}
	m.egressMu.RUnlock()

	egress, err := SelectPhysicalEgress(m.sys)
	if err != nil {
		return nil, err
	}

	m.egressMu.Lock()
	if m.egressGen == gen {
		m.egressCache = cloneEgressInfo(egress)
		m.egressCacheAt = m.now()
	}
	m.egressMu.Unlock()
	return egress, nil
}

// PhysicalEgress 从 main 路由表探测物理出口网卡及其源地址（启用短 TTL 缓存以减少重复 netlink 枚举）。
func (m *Manager) PhysicalEgress() (*EgressInfo, error) {
	egress, err := m.selectPhysicalEgressCached()
	if err != nil {
		if m.overrideV4.IsValid() || m.overrideV6.IsValid() {
			return &EgressInfo{
				Interface: "override",
				IPv4:      m.overrideV4,
				IPv6:      m.overrideV6,
			}, nil
		}
		return nil, err
	}
	if m.overrideV4.IsValid() {
		egress.IPv4 = m.overrideV4
	}
	if m.overrideV6.IsValid() {
		egress.IPv6 = m.overrideV6
	}
	return egress, nil
}

func (m *Manager) newResolver(upstreams []string, srcV4, srcV6 netip.Addr, timeout time.Duration) *Resolver {
	r := NewResolver(upstreams, srcV4, srcV6, timeout, m.tracer)
	if m != nil && m.dialHook != nil {
		r.dialContext = m.dialHook
	}
	return r
}

// Resolver 返回绑定当前物理出口源地址的自建 DNS 解析器。
func (m *Manager) Resolver(timeout time.Duration) *Resolver {
	srcV4, srcV6 := m.currentSourceIPs()
	return m.newResolver(m.DNSUpstreams(), srcV4, srcV6, timeout)
}

// ResolverWithUpstreams 使用指定上游列表创建绑定当前物理出口源地址的自建 DNS 解析器。
func (m *Manager) ResolverWithUpstreams(upstreams []string, timeout time.Duration) *Resolver {
	srcV4, srcV6 := m.currentSourceIPs()
	return m.newResolver(upstreams, srcV4, srcV6, timeout)
}

// ResolveHost 按 netx 统一规则解析主机名或校验 IP 字面量：
//   - IP 字面量：校验非 fake-ip 后直接返回；
//   - 单标签本地主机名（无点号，如 localhost 或容器名）：使用容器/系统本地解析并强制拦截 fake-ip；
//   - 带点号的域名：仅通过绑定物理出口源地址的自建 DNS 解析器查询，并强制拦截 fake-ip。
func (m *Manager) ResolveHost(ctx context.Context, host string, family int, timeout time.Duration) ([]netip.Addr, error) {
	trimmed := strings.TrimSpace(strings.TrimSuffix(host, "."))
	if trimmed == "" {
		return nil, errors.New("empty host")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	var ips []netip.Addr
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		ips = []netip.Addr{ip.Unmap()}
	} else if !strings.Contains(trimmed, ".") {
		lookupFn := m.localHostLookup
		if lookupFn == nil {
			lookupFn = func(lctx context.Context, h string) ([]netip.Addr, error) {
				if err := checkOutboundDialGuard("system-dns", h); err != nil {
					return nil, err
				}
				return net.DefaultResolver.LookupNetIP(lctx, "ip", h)
			}
		}
		lctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		var lerr error
		ips, lerr = lookupFn(lctx, trimmed)
		if lerr != nil {
			if m.tracer.Enabled() {
				m.tracer.Log(TraceEvent{
					Kind:       "dns",
					Proto:      "system-local",
					Host:       trimmed,
					LocalAddr:  "system",
					RemoteAddr: "system",
					Err:        lerr.Error(),
				})
			}
			return nil, fmt.Errorf("resolve local host %q: %w", host, lerr)
		}
		if m.tracer.Enabled() {
			ipStrs := make([]string, 0, len(ips))
			for _, ip := range ips {
				ipStrs = append(ipStrs, ip.Unmap().String())
			}
			m.tracer.Log(TraceEvent{
				Kind:       "dns",
				Proto:      "system-local",
				Host:       trimmed,
				LocalAddr:  "system",
				RemoteAddr: strings.Join(ipStrs, ","),
			})
		}
	} else {
		var rerr error
		ips, rerr = m.Resolver(timeout).LookupIP(ctx, trimmed, family)
		if rerr != nil {
			return nil, fmt.Errorf("resolve %q: %w", host, rerr)
		}
	}

	seen := make(map[netip.Addr]struct{}, len(ips))
	out := make([]netip.Addr, 0, len(ips))
	for _, raw := range ips {
		ip := raw.Unmap()
		if !ip.IsValid() {
			continue
		}
		if IsFakeIP(ip) {
			return nil, fmt.Errorf("%w: target %s resolved to %s", ErrDNSFakeIPHijack, host, ip)
		}
		if family == FamilyV4 && !ip.Is4() {
			continue
		}
		if family == FamilyV6 && !ip.Is6() {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %q (family=%d)", host, family)
	}
	return out, nil
}

// ErrDNSResolve 标记直连拨号前的 DNS 解析阶段失败，便于调用方与 TCP 连接错误区分。
var ErrDNSResolve = errors.New("dns resolution failed")

type dialTraceContextKey struct{}

// DialTrace 记录单次 netx 拨号（直连或经代理）过程中的分段耗时与目标地址族。
type DialTrace struct {
	DNSDuration     time.Duration
	ConnectDuration time.Duration
	RemoteIPFamily  int // 4 或 6；代理路径或未知时为 0
}

// WithDialTrace 将 DialTrace 注入上下文，供 dialResolved 与 DialViaProxy 回填耗时与地址族。
func WithDialTrace(ctx context.Context, trace *DialTrace) context.Context {
	if trace == nil {
		return ctx
	}
	return context.WithValue(ctx, dialTraceContextKey{}, trace)
}

func dialTraceFromContext(ctx context.Context) *DialTrace {
	if ctx == nil {
		return nil
	}
	dt, _ := ctx.Value(dialTraceContextKey{}).(*DialTrace)
	return dt
}

// HTTPClientOptions 配置绑定源地址的 HTTP 客户端行为。
type HTTPClientOptions struct {
	Timeout                time.Duration
	Family                 int // FamilyAny | FamilyV4 | FamilyV6
	DNSUpstreams           []string
	SourceV4               netip.Addr
	SourceV6               netip.Addr
	DisableRedirect        bool
	DisableProxy           bool                                               // 仅用于 NewSystemHTTPClient：显式关闭环境变量代理（Proxy: nil），例如升级后本机健康检查
	CheckRedirect          func(req *http.Request, via []*http.Request) error // 可选自定义重定向策略（DisableRedirect 为 true 时忽略）
	DisableClientTimeout   bool                                               // 为 WebSocket 长连接与大文件流式下载保留握手超时但关闭整体请求超时
	DisableKeepAlives      bool                                               // 探测类请求禁用连接复用，确保每次测量完整建连/TLS 耗时
	MaxResponseHeaderBytes int64                                              // 可选响应头字节上限（如链路诊断 HTTPS 探测 64 KiB）
	RootCAs                *x509.CertPool                                     // 可选自定义信任根（如 ACME custom CA / Pebble）
	InsecureSkipVerify     bool                                               // 仅在显式配置 upstream_tls_skip_verify 或搭配 VerifyPeerCertificate 做 SPKI 公钥固定时使用
	TLSMinVersion          uint16                                             // 可选最低 TLS 版本（默认 TLS 1.2；agent 通道强制 TLS 1.3）
	TLSServerName          string                                             // 可选 TLS SNI 覆盖
	VerifyPeerCertificate  func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error
	// ResolveHost 可选主机解析覆盖（主要用于单元测试注入解析结果，不访问真实网络）。
	ResolveHost func(ctx context.Context, host string, family int) ([]netip.Addr, error)
	// CheckTargetIP 可选目标 IP 校验回调：在拨号前对解析得到的每个目标 IP 执行校验（防 SSRF 与 DNS 重绑定）。
	// 任一 IP 被拒绝即立即中止拨号。
	CheckTargetIP func(ip netip.Addr) error
}

// NewHTTPClient 构建使用自建解析器 + 绑定物理出口源地址 Dialer 的 HTTP 客户端。
// 禁用环境变量代理（Proxy: nil），绝不使用 SO_BINDTODEVICE，并在开启追踪时打印实际内核地址。
// 当未禁用 KeepAlive 且未传入单次自定义 TLS/回调时，按可比较配置复用底层 *http.Transport，避免高频调用泄漏空闲连接。
func (m *Manager) NewHTTPClient(opts HTTPClientOptions) *http.Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	minTLS := opts.TLSMinVersion
	if minTLS == 0 {
		minTLS = tls.VersionTLS12
	}

	transport := m.getOrCreateHTTPTransport(opts, timeout, minTLS)

	clientTimeout := timeout
	if opts.DisableClientTimeout {
		clientTimeout = 0
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   clientTimeout,
	}
	if opts.DisableRedirect {
		client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else if opts.CheckRedirect != nil {
		client.CheckRedirect = opts.CheckRedirect
	}
	return client
}

// NewUpgradeHTTPClient 构建专用于单次 WebSocket/Upgrade 握手的 HTTP 客户端：
//   - 强制禁用 KeepAlive 与整体客户端超时，避免已取消的握手把残留 TCP 放回空闲池；
//   - 返回的 abortFailedDial 用于握手失败或取消时同步关闭任何已建立/在途的底层 socket，
//     并等待 net/http.Transport 后台拨号协程退出，消除同实例快速重连时新旧 socket 短暂重叠。
func (m *Manager) NewUpgradeHTTPClient(opts HTTPClientOptions) (*http.Client, func()) {
	opts.DisableKeepAlives = true
	opts.DisableClientTimeout = true
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	minTLS := opts.TLSMinVersion
	if minTLS == 0 {
		minTLS = tls.VersionTLS12
	}

	dialOpts := opts
	dialOpts.Timeout = timeout
	if len(opts.DNSUpstreams) > 0 {
		dialOpts.DNSUpstreams = append([]string(nil), opts.DNSUpstreams...)
	}

	var (
		mu          sync.Mutex
		aborted     bool
		dialedConns []net.Conn
		inFlight    sync.WaitGroup
	)
	transport := m.buildHTTPTransportWithDial(opts, timeout, minTLS, false, func(ctx context.Context, addr string) (net.Conn, error) {
		mu.Lock()
		if aborted {
			mu.Unlock()
			return nil, context.Canceled
		}
		inFlight.Add(1)
		mu.Unlock()
		defer inFlight.Done()

		conn, err := m.dialResolved(ctx, addr, dialOpts)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		if aborted {
			mu.Unlock()
			_ = conn.Close()
			return nil, context.Canceled
		}
		dialedConns = append(dialedConns, conn)
		mu.Unlock()
		return conn, nil
	})

	client := &http.Client{
		Transport: transport,
		Timeout:   0,
	}
	if opts.DisableRedirect {
		client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else if opts.CheckRedirect != nil {
		client.CheckRedirect = opts.CheckRedirect
	}

	abortFailedDial := func() {
		mu.Lock()
		aborted = true
		conns := dialedConns
		dialedConns = nil
		mu.Unlock()

		for _, c := range conns {
			_ = c.Close()
		}
		transport.CloseIdleConnections()
		inFlight.Wait()
	}
	return client, abortFailedDial
}

func (m *Manager) buildHTTPTransport(opts HTTPClientOptions, timeout time.Duration, minTLS uint16, pooled bool) *http.Transport {
	dialOpts := opts
	dialOpts.Timeout = timeout
	if len(opts.DNSUpstreams) > 0 {
		dialOpts.DNSUpstreams = append([]string(nil), opts.DNSUpstreams...)
	}
	return m.buildHTTPTransportWithDial(opts, timeout, minTLS, pooled, func(ctx context.Context, addr string) (net.Conn, error) {
		return m.dialResolved(ctx, addr, dialOpts)
	})
}

func (m *Manager) buildHTTPTransportWithDial(opts HTTPClientOptions, timeout time.Duration, minTLS uint16, pooled bool, dialFn func(ctx context.Context, addr string) (net.Conn, error)) *http.Transport {
	maxIdle := 16
	maxIdlePerHost := 0
	if pooled {
		maxIdle = 32
		maxIdlePerHost = 8
	}
	return &http.Transport{
		Proxy:                  nil,
		ForceAttemptHTTP2:      false,
		DisableKeepAlives:      opts.DisableKeepAlives,
		MaxResponseHeaderBytes: opts.MaxResponseHeaderBytes,
		MaxIdleConns:           maxIdle,
		MaxIdleConnsPerHost:    maxIdlePerHost,
		IdleConnTimeout:        30 * time.Second,
		TLSHandshakeTimeout:    minDuration(timeout, 5*time.Second),
		ResponseHeaderTimeout:  timeout,
		TLSClientConfig: &tls.Config{
			MinVersion:            minTLS,
			RootCAs:               opts.RootCAs,
			ServerName:            opts.TLSServerName,
			InsecureSkipVerify:    opts.InsecureSkipVerify, //nolint:gosec // controlled by explicit user setting or SPKI pinning callback
			VerifyPeerCertificate: opts.VerifyPeerCertificate,
		},
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialFn(ctx, addr)
		},
	}
}

func isPoolableTransportOptions(opts HTTPClientOptions) bool {
	if opts.DisableKeepAlives {
		return false
	}
	if opts.RootCAs != nil || opts.VerifyPeerCertificate != nil {
		return false
	}
	if opts.ResolveHost != nil || opts.CheckTargetIP != nil {
		return false
	}
	return true
}

func (m *Manager) getOrCreateHTTPTransport(opts HTTPClientOptions, timeout time.Duration, minTLS uint16) *http.Transport {
	if !isPoolableTransportOptions(opts) {
		return m.buildHTTPTransport(opts, timeout, minTLS, false)
	}

	key := transportPoolKey{
		timeout:                timeout,
		family:                 opts.Family,
		dnsUpstreamsKey:        strings.Join(opts.DNSUpstreams, "\x00"),
		sourceV4:               opts.SourceV4.Unmap(),
		sourceV6:               opts.SourceV6.Unmap(),
		maxResponseHeaderBytes: opts.MaxResponseHeaderBytes,
		insecureSkipVerify:     opts.InsecureSkipVerify,
		tlsMinVersion:          minTLS,
		tlsServerName:          opts.TLSServerName,
	}

	m.transportMu.RLock()
	if tr, ok := m.transportPool[key]; ok {
		m.transportMu.RUnlock()
		return tr
	}
	m.transportMu.RUnlock()

	m.transportMu.Lock()
	defer m.transportMu.Unlock()
	if tr, ok := m.transportPool[key]; ok {
		return tr
	}
	if len(m.transportPool) >= maxPooledTransports {
		// 连接池已满时退化为独立 Transport，确保内存严格有界且不影响已有连接。
		return m.buildHTTPTransport(opts, timeout, minTLS, false)
	}
	tr := m.buildHTTPTransport(opts, timeout, minTLS, true)
	m.transportPool[key] = tr
	return tr
}

// NewSystemHTTPClient 构建遵循系统路由与系统 DNS 的常规出站 HTTP 客户端（不绑定物理网卡）。
//
// 安全边界：
//   - 本构造函数受 internal/netx/guard_test.go AST 守卫严格限制，全仓库生产代码中仅允许
//     internal/core/update 调用（用于签名自更新下载与本机健康检查），禁止任何业务探测或
//     常规网络模块调用以绕开物理网卡绑定约束；
//   - 默认启用 http.ProxyFromEnvironment：一方面签名自更新下载的所有清单与归档均
//     受内置 Ed25519 公钥签名与 SHA-256 严格校验，代理无法篡改交付内容；另一方面在中国大陆
//     家庭网络环境下访问 GitHub Releases 往往依赖环境代理；
//   - 当 opts.DisableProxy 为 true 时显式将 Proxy 置为 nil，用于升级后的本机健康检查，
//     避免局域网监听地址在配置环境代理时绕经代理而误触发回滚。
func (m *Manager) NewSystemHTTPClient(opts HTTPClientOptions) *http.Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	minTLS := opts.TLSMinVersion
	if minTLS == 0 {
		minTLS = tls.VersionTLS12
	}

	dialer := &net.Dialer{
		Timeout:   minDuration(timeout, 15*time.Second),
		KeepAlive: 30 * time.Second,
	}
	proxyFn := http.ProxyFromEnvironment
	if opts.DisableProxy {
		proxyFn = nil
	}
	transport := &http.Transport{
		Proxy:                  proxyFn,
		DisableKeepAlives:      opts.DisableKeepAlives,
		MaxResponseHeaderBytes: opts.MaxResponseHeaderBytes,
		MaxIdleConns:           8,
		IdleConnTimeout:        30 * time.Second,
		TLSHandshakeTimeout:    minDuration(timeout, 15*time.Second),
		ResponseHeaderTimeout:  timeout,
		TLSClientConfig: &tls.Config{
			MinVersion:            minTLS,
			RootCAs:               opts.RootCAs,
			ServerName:            opts.TLSServerName,
			InsecureSkipVerify:    opts.InsecureSkipVerify, //nolint:gosec // controlled by explicit test/client option
			VerifyPeerCertificate: opts.VerifyPeerCertificate,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if err := checkOutboundDialGuard(network, addr); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}

	clientTimeout := timeout
	if opts.DisableClientTimeout {
		clientTimeout = 0
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   clientTimeout,
	}
	if opts.DisableRedirect {
		client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else if opts.CheckRedirect != nil {
		client.CheckRedirect = opts.CheckRedirect
	}
	return client
}

// DialTCP 使用自建解析器 + 物理出口源地址绑定建立一次 TCP 连接（供链路诊断直连 TCP 探测复用）。
func (m *Manager) DialTCP(ctx context.Context, addr string, opts HTTPClientOptions) (net.Conn, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	return m.dialResolved(ctx, addr, opts)
}

// NewReverseProxyTransport 构建供 ingress httputil.ReverseProxy 使用的 Transport：
// 所有上游连接走 netx 拨号（禁用代理与系统 DNS fake-ip），不设 ResponseHeaderTimeout 以支持流式响应，
// 保持 ForceAttemptHTTP2=false 以原生支持 WebSocket Upgrade。
func (m *Manager) NewReverseProxyTransport(opts HTTPClientOptions) *http.Transport {
	dialTimeout := opts.Timeout
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	dialOpts := opts
	dialOpts.Timeout = dialTimeout
	return &http.Transport{
		Proxy:               nil,
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: minDuration(dialTimeout, 10*time.Second),
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			RootCAs:            opts.RootCAs,
			InsecureSkipVerify: opts.InsecureSkipVerify, //nolint:gosec // controlled by explicit upstream_tls_skip_verify
		},
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return m.dialResolved(ctx, addr, dialOpts)
		},
	}
}

// HasIPv6Source 返回当前物理出口是否具备可用的全局 IPv6 源地址（供 ACME 传播检查跳过无 IPv6 连通时的 AAAA NS）。
func (m *Manager) HasIPv6Source() bool {
	if m == nil {
		return false
	}
	_, srcV6 := m.currentSourceIPs()
	return srcV6.IsValid()
}

// LocalAllIPs 返回本机所有网卡上的 IP 地址集合（包含回环地址，供 ingress 管理界面保护比对使用）。
func (m *Manager) LocalAllIPs() ([]netip.Addr, error) {
	seen := map[netip.Addr]struct{}{
		netip.MustParseAddr("127.0.0.1"): {},
		netip.MustParseAddr("::1"):       {},
	}
	if m != nil && m.sys != nil {
		addrs, err := m.sys.Addrs("")
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			ip := a.IP.Unmap()
			if ip.IsValid() {
				seen[ip] = struct{}{}
			}
		}
	}
	out := make([]netip.Addr, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out, nil
}

// matchesLocalAddr 判断对端地址 norm（保留 IPv6 zone）是否命中本机网卡地址 a。
// 对于链路本地 IPv6（fe80::/10），仅当 zone 与网卡名或接口索引一致（或对端未携带 zone）时才视为命中，
// 避免跨网卡（例如 eth0 对端与 docker0 本机）发生链路本地地址误判。
func matchesLocalAddr(norm netip.Addr, a IPAddrInfo) bool {
	localIP := a.IP.Unmap()
	if !localIP.IsValid() {
		return false
	}
	if norm.WithZone("") != localIP.WithZone("") {
		return false
	}
	if norm.Is6() && norm.IsLinkLocalUnicast() {
		peerZone := norm.Zone()
		if peerZone != "" && (a.LinkName != "" || a.LinkIndex > 0) {
			if peerZone == a.LinkName {
				return true
			}
			if a.LinkIndex > 0 && peerZone == strconv.Itoa(a.LinkIndex) {
				return true
			}
			return false
		}
	}
	return true
}

// isAlwaysVirtualLinkType 判断接口类型是否恒为纯虚拟/隧道/容器接口（即使无名字前缀也不视为物理接口）。
// 复用 tunnelOrAlwaysVirtualLinkTypes，并包含非回退场景下的 veth（macvlan/ipvlan 允许按 LowerLinks 追溯宿主机物理口）。
func isAlwaysVirtualLinkType(typ string) bool {
	t := strings.ToLower(strings.TrimSpace(typ))
	return t == "veth" || tunnelOrAlwaysVirtualLinkTypes[t]
}

// classifyDirectLANLinks 基于真实网卡、网桥/下层设备拓扑以及 PhysicalEgress 判定结果，
// 将全部接口分类为「物理接口」或「虚拟接口」，并返回识别到的物理接口数量：
//   - TUN/TAP、WireGuard 等隧道及回环接口在任何情况下一律为虚拟接口；
//   - netx 判定的物理出口网卡（egress）视为物理接口，即使其类型为 veth、macvlan 或 ipvlan（兼容 LXC/容器独立网络命名空间）；
//   - 网桥（type == "bridge" 或存在 brif 端口）严格按真实挂接端口判定（不按名称前缀猜测）：
//     至少挂接一个物理网卡（或其下层最终挂接物理网卡，如 br0 -> bond0 -> eth0）时视为物理接口，否则视为虚拟接口；
//   - 其余接口优先依据 /sys/class/net/<if>/device（PhysicalDevice），若为 false 则递归检查 LowerLinks（VLAN/bond）。
func classifyDirectLANLinks(links []LinkInfo, egress *EgressInfo) (physByIdx map[int]bool, physByName map[string]bool, physCount int) {
	byIdx := make(map[int]LinkInfo, len(links))
	byName := make(map[string]LinkInfo, len(links))
	slavesByMaster := make(map[int][]string)
	for _, lk := range links {
		if lk.Index > 0 {
			byIdx[lk.Index] = lk
		}
		if lk.Name != "" {
			byName[lk.Name] = lk
		}
		if lk.MasterIndex > 0 && lk.Name != "" {
			slavesByMaster[lk.MasterIndex] = append(slavesByMaster[lk.MasterIndex], lk.Name)
		}
	}

	egressPhysName := ""
	if egress != nil {
		var egressLink LinkInfo
		var found bool
		if egress.Interface != "" {
			egressLink, found = byName[egress.Interface]
		}
		if !found && egress.LinkIndex > 0 {
			egressLink, found = byIdx[egress.LinkIndex]
		}
		if found && !isTunnelOrLoopbackLink(egressLink) && egressLink.Name != "" {
			egressPhysName = egressLink.Name
		}
	}

	memo := make(map[string]bool, len(links))
	visiting := make(map[string]bool, len(links))

	var isPhys func(name string) bool
	isPhys = func(name string) bool {
		if v, ok := memo[name]; ok {
			return v
		}
		if visiting[name] {
			return false
		}
		lk, exists := byName[name]
		if !exists {
			return false
		}
		visiting[name] = true
		defer delete(visiting, name)

		var res bool
		switch {
		case isTunnelOrLoopbackLink(lk):
			res = false
		case egressPhysName != "" && lk.Name == egressPhysName:
			// PhysicalEgress 选定的非隧道出口网卡视为物理网卡（覆盖 LXC/容器的 veth、macvlan、ipvlan 上联口）。
			res = true
		case isAlwaysVirtualLinkType(lk.Type):
			res = false
		case strings.EqualFold(strings.TrimSpace(lk.Type), "bridge") || len(lk.BridgePorts) > 0:
			// 网桥严格按真实挂接端口拓扑判定（brif/* 与 netlink MasterIndex），绝不按名称前缀猜测。
			portSeen := make(map[string]struct{}, len(lk.BridgePorts)+len(slavesByMaster[lk.Index]))
			for _, p := range lk.BridgePorts {
				portSeen[p] = struct{}{}
			}
			for _, p := range slavesByMaster[lk.Index] {
				portSeen[p] = struct{}{}
			}
			for p := range portSeen {
				if isPhys(p) {
					res = true
					break
				}
			}
		case lk.PhysicalDevice != nil:
			if *lk.PhysicalDevice {
				res = true
			} else {
				for _, low := range lk.LowerLinks {
					if isPhys(low) {
						res = true
						break
					}
				}
			}
		case len(lk.LowerLinks) > 0:
			for _, low := range lk.LowerLinks {
				if isPhys(low) {
					res = true
					break
				}
			}
		default:
			res = !IsVirtualLink(lk)
		}

		memo[name] = res
		return res
	}

	physByIdx = make(map[int]bool, len(links))
	physByName = make(map[string]bool, len(links))
	for _, lk := range links {
		p := false
		if lk.Name != "" {
			p = isPhys(lk.Name)
			physByName[lk.Name] = p
		}
		if lk.Index > 0 {
			physByIdx[lk.Index] = p
		}
		if p {
			physCount++
		}
	}
	return physByIdx, physByName, physCount
}

func isAddrOnPhysicalLink(a IPAddrInfo, physByIdx map[int]bool, physByName map[string]bool) bool {
	if a.LinkName != "" {
		if p, ok := physByName[a.LinkName]; ok {
			return p
		}
	}
	if a.LinkIndex > 0 {
		if p, ok := physByIdx[a.LinkIndex]; ok {
			return p
		}
	}
	return false
}

func isZonePhysicalLink(zone string, physByIdx map[int]bool, physByName map[string]bool) bool {
	if zone == "" {
		return false
	}
	if p, ok := physByName[zone]; ok {
		return p
	}
	if idx, err := strconv.Atoi(zone); err == nil && idx > 0 {
		if p, ok := physByIdx[idx]; ok {
			return p
		}
	}
	return false
}

func isZoneMatchingAddr(zone string, a IPAddrInfo) bool {
	if zone == "" {
		return false
	}
	if a.LinkName != "" && zone == a.LinkName {
		return true
	}
	if a.LinkIndex > 0 && zone == strconv.Itoa(a.LinkIndex) {
		return true
	}
	return false
}

func matchesFallbackGateway(norm netip.Addr, snap *directLANTopologySnapshot) bool {
	if snap == nil || !snap.fallbackUplink || len(snap.fallbackGateways) == 0 {
		return false
	}
	bare := norm.WithZone("")
	for _, gw := range snap.fallbackGateways {
		if !gw.IsValid() {
			continue
		}
		gwBare := gw.Unmap().WithZone("")
		if bare != gwBare {
			continue
		}
		if gwBare.Is6() && gwBare.IsLinkLocalUnicast() && norm.Zone() != "" {
			if snap.fallbackEgressName != "" && norm.Zone() == snap.fallbackEgressName {
				return true
			}
			if snap.fallbackEgressIdx > 0 && norm.Zone() == strconv.Itoa(snap.fallbackEgressIdx) {
				return true
			}
			continue
		}
		return true
	}
	return false
}

// checkDirectLANByTopology 按两步局域网直连判据评估非本机对端地址 norm：
//  1. 拒绝经容器/LXC 回退选出的上联网卡默认网关地址（IPv4/IPv6），以及落在任意虚拟网卡
//     （TUN/TAP、WireGuard 等隧道、veth、未挂接物理网卡的网桥）在链前缀或 zone 内的对端；
//  2. 否则仅接受：
//     - RFC 1918 私网 IPv4 或 IPv6 ULA；
//     - 链路本地单播（IPv6 要求 zone 为物理网卡；IPv4 169.254/16 要求落在物理网卡在链前缀内）；
//     - IPv6 全局地址且落在物理网卡的在链前缀内。
//
// 公网 IPv4 与 CGNAT（100.64.0.0/10）一律拒绝，即使与物理网卡同网段。
func checkDirectLANByTopology(
	norm netip.Addr,
	snap *directLANTopologySnapshot,
	localAddrs []IPAddrInfo,
) (allowed bool, reason string) {
	bare := norm.WithZone("")
	bitLen := bare.BitLen()
	physByIdx := snap.physByIdx
	physByName := snap.physByName

	// Step 1a: 经容器/LXC 回退选出的上联网卡，其默认网关（如 Docker 桥接宿主机网关）一律拒绝。
	if matchesFallbackGateway(norm, snap) {
		return false, "fallback_uplink_gateway_peer"
	}

	// Step 1b: 排除落在任何虚拟网卡在链前缀或虚拟 zone 内的对端。
	if bare.Is6() && bare.IsLinkLocalUnicast() && norm.Zone() != "" {
		if !isZonePhysicalLink(norm.Zone(), physByIdx, physByName) {
			return false, "virtual_interface_peer"
		}
	}
	for _, a := range localAddrs {
		localIP := a.IP.Unmap().WithZone("")
		if !localIP.IsValid() || localIP.IsLoopback() || localIP.IsUnspecified() {
			continue
		}
		if isAddrOnPhysicalLink(a, physByIdx, physByName) {
			continue
		}
		if localIP.Is6() && localIP.IsLinkLocalUnicast() {
			// 链路本地 IPv6 按接口 zone 隔离：仅当对端无 zone 或 zone 命中该虚拟接口时才视为虚拟接口对端，
			// 避免 docker0 的 fe80::/64 误拦来自物理网卡 eth0 的 fe80::/10 链路本地地址（带 %eth0 zone）。
			if bare.Is6() && bare.IsLinkLocalUnicast() && (norm.Zone() == "" || isZoneMatchingAddr(norm.Zone(), a)) {
				return false, "virtual_interface_peer"
			}
			continue
		}
		if localIP.Is4() != bare.Is4() {
			continue
		}
		if a.PrefixLen <= 0 || a.PrefixLen > bitLen {
			continue
		}
		pfx := netip.PrefixFrom(localIP, a.PrefixLen).Masked()
		if pfx.Contains(bare) {
			return false, "virtual_interface_peer"
		}
	}

	// Step 2a: RFC 1918 私网 IPv4 或 IPv6 ULA（均已通过 Step 1 虚拟网段排除）。
	if bare.IsPrivate() {
		return true, ""
	}

	// Step 2b: 链路本地地址（IPv6 必须携带指向物理网卡的 zone；IPv4 必须落在物理网卡在链前缀内）。
	if bare.IsLinkLocalUnicast() {
		if bare.Is6() {
			if norm.Zone() != "" && isZonePhysicalLink(norm.Zone(), physByIdx, physByName) {
				return true, ""
			}
			return false, "non_lan_peer"
		}
		for _, a := range localAddrs {
			if !isAddrOnPhysicalLink(a, physByIdx, physByName) {
				continue
			}
			localIP := a.IP.Unmap().WithZone("")
			if !localIP.IsValid() || !localIP.Is4() || localIP.IsLoopback() || localIP.IsUnspecified() {
				continue
			}
			if a.PrefixLen <= 0 || a.PrefixLen >= 32 {
				continue
			}
			if netip.PrefixFrom(localIP, a.PrefixLen).Masked().Contains(bare) {
				return true, ""
			}
		}
		return false, "non_lan_peer"
	}

	// Step 2c: IPv6 全局地址且落在某个物理网卡的在链前缀内（公网 IPv4 与 CGNAT 一律拒绝）。
	if bare.Is6() && bare.IsGlobalUnicast() {
		for _, a := range localAddrs {
			if !isAddrOnPhysicalLink(a, physByIdx, physByName) {
				continue
			}
			localIP := a.IP.Unmap().WithZone("")
			if !localIP.IsValid() || !localIP.Is6() || localIP.IsLoopback() || localIP.IsUnspecified() {
				continue
			}
			if a.PrefixLen <= 0 || a.PrefixLen >= 128 {
				continue
			}
			if netip.PrefixFrom(localIP, a.PrefixLen).Masked().Contains(bare) {
				return true, ""
			}
		}
	}

	return false, "non_lan_peer"
}

// IsLocalHostIP 判断 addr 是否为本机地址（回环地址、未指定地址或实时枚举的本机任一网卡地址）。
// 直接读取底层 SysNet 实时接口信息，不走出口缓存；sys 不可用或枚举失败时返回错误（闭环拒绝）。
// 对于链路本地 IPv6 地址，按网卡 zone 比较，避免跨网卡碰撞。
func (m *Manager) IsLocalHostIP(addr netip.Addr) (bool, error) {
	if !addr.IsValid() {
		return false, nil
	}
	norm := addr.Unmap()
	bare := norm.WithZone("")
	if bare.IsLoopback() || bare.IsUnspecified() {
		return true, nil
	}
	if m == nil || m.sys == nil {
		return false, errors.New("netx sysnet unavailable")
	}
	addrs, err := m.sys.Addrs("")
	if err != nil {
		return false, err
	}
	for _, a := range addrs {
		if matchesLocalAddr(norm, a) {
			return true, nil
		}
	}
	return false, nil
}

func (m *Manager) loadDirectLANTopologySnapshot() (*directLANTopologySnapshot, error) {
	if m == nil || m.sys == nil {
		return nil, errors.New("netx sysnet unavailable")
	}
	var startGen uint64
	if m.directLANCacheTTL > 0 {
		now := m.now()
		m.directLANMu.RLock()
		if m.directLANCache != nil && now.Sub(m.directLANCacheAt) < m.directLANCacheTTL {
			cached := m.directLANCache
			m.directLANMu.RUnlock()
			return cached, nil
		}
		startGen = m.directLANGen
		m.directLANMu.RUnlock()
	}

	links, err := m.sys.Links()
	if err != nil {
		return nil, err
	}
	for _, lk := range links {
		if lk.TopologyUnreliable {
			return nil, fmt.Errorf("network interface topology unavailable for %q", lk.Name)
		}
	}
	egress, _ := m.selectPhysicalEgressCached()
	physByIdx, physByName, physCount := classifyDirectLANLinks(links, egress)
	if physCount == 0 {
		return nil, errors.New("no physical network interface identified")
	}

	snap := &directLANTopologySnapshot{
		physByIdx:  physByIdx,
		physByName: physByName,
		physCount:  physCount,
	}
	if egress != nil && egress.FallbackUplink {
		snap.fallbackUplink = true
		snap.fallbackEgressName = egress.Interface
		snap.fallbackEgressIdx = egress.LinkIndex
		snap.fallbackGateways = append([]netip.Addr(nil), egress.FallbackGateways...)
	}
	if m.directLANCacheTTL > 0 {
		m.directLANMu.Lock()
		if m.directLANGen == startGen {
			m.directLANCache = snap
			m.directLANCacheAt = m.now()
		}
		m.directLANMu.Unlock()
	}
	return snap, nil
}

// CheckDirectLANPeer 基于实时本机地址与短 TTL 缓存的网卡拓扑快照判定 TCP 对端 addr 是否为可信的局域网直连对端
// （供按设备订阅 /sub 与 ingress direct 监听的 lan_only 策略共用）：
//  1. 拒绝无效、回环、未指定、组播地址以及 mihomo fake-ip 网段（IPv4 198.18.0.0/15 与 IPv6 fc00::/18）；
//  2. 每次实时读取本机网卡地址，拒绝命中本机任一网卡地址的请求（链路本地 IPv6 按网卡 zone 精确比较，避免拓扑缓存 TTL 内遗漏新增本机地址）；
//  3. sys 不可用、网卡读取失败、sysfs 拓扑不可靠或无法识别任何物理网卡（含回退物理出口）时整体闭环拒绝；
//  4. 拒绝经容器/LXC 回退选出上联网卡的默认网关地址（IPv4/IPv6）及落在任何虚拟网卡在链前缀内的对端，
//     随后仅放行 RFC 1918 / ULA、物理网卡 zone 链路本地或物理网卡在链前缀内的全局 IPv6。
func (m *Manager) CheckDirectLANPeer(addr netip.Addr) (allowed bool, reason string, err error) {
	if !addr.IsValid() {
		return false, "non_tcp_or_missing_peer", nil
	}
	norm := addr.Unmap()
	bare := norm.WithZone("")
	if bare.IsLoopback() || bare.IsUnspecified() {
		return false, "loopback_or_unspecified", nil
	}
	if bare.IsMulticast() {
		return false, "non_lan_peer", nil
	}
	if IsFakeIP(bare) {
		return false, "fake_ip_peer", nil
	}
	if m == nil || m.sys == nil {
		return false, "local_interface_lookup_failed", errors.New("netx sysnet unavailable")
	}
	liveAddrs, err := m.sys.Addrs("")
	if err != nil {
		return false, "local_interface_lookup_failed", err
	}
	for _, a := range liveAddrs {
		if matchesLocalAddr(norm, a) {
			return false, "local_interface_ip", nil
		}
	}
	snap, err := m.loadDirectLANTopologySnapshot()
	if err != nil {
		return false, "local_interface_lookup_failed", err
	}
	allowed, reason = checkDirectLANByTopology(norm, snap, liveAddrs)
	return allowed, reason, nil
}

func (m *Manager) dialResolved(ctx context.Context, addr string, opts HTTPClientOptions) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
	}

	var srcV4, srcV6 netip.Addr
	sourcesLoaded := false
	ensureSources := func() {
		if sourcesLoaded {
			return
		}
		sourcesLoaded = true
		if opts.SourceV4.IsValid() && opts.SourceV6.IsValid() {
			srcV4 = opts.SourceV4.Unmap()
			srcV6 = opts.SourceV6.Unmap()
			return
		}
		srcV4, srcV6 = m.currentSourceIPs()
		if opts.SourceV4.IsValid() {
			srcV4 = opts.SourceV4.Unmap()
		}
		if opts.SourceV6.IsValid() {
			srcV6 = opts.SourceV6.Unmap()
		}
	}

	dt := dialTraceFromContext(ctx)
	var ips []netip.Addr
	trimmedHost := strings.TrimSpace(strings.TrimSuffix(host, "."))
	_, parseErr := netip.ParseAddr(trimmedHost)
	isIPLiteral := parseErr == nil
	dnsStart := time.Now()
	if opts.ResolveHost != nil {
		ips, err = opts.ResolveHost(ctx, trimmedHost, opts.Family)
		if err != nil {
			if errors.Is(err, ErrDNSFakeIPHijack) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: resolve %q: %w", ErrDNSResolve, host, err)
		}
	} else if !isIPLiteral && !strings.Contains(trimmedHost, ".") {
		// 单标签本地主机名（如 localhost 或 Docker Compose 桥接网络内的容器名，无公网 TLD）：
		// 仅此类无点号主机名允许走系统/容器内嵌 DNS，记录 OHMYNET_NET_TRACE 追踪事件，且下方仍强制拦截 fake-ip 段。
		lookupFn := m.localHostLookup
		if lookupFn == nil {
			lookupFn = func(lctx context.Context, h string) ([]netip.Addr, error) {
				if err := checkOutboundDialGuard("system-dns", h); err != nil {
					return nil, err
				}
				return net.DefaultResolver.LookupNetIP(lctx, "ip", h)
			}
		}
		ips, err = lookupFn(ctx, trimmedHost)
		if err != nil {
			if m.tracer.Enabled() {
				m.tracer.Log(TraceEvent{
					Kind:       "dns",
					Proto:      "system-local",
					Host:       trimmedHost,
					LocalAddr:  "system",
					RemoteAddr: "system",
					Err:        err.Error(),
				})
			}
			return nil, fmt.Errorf("%w: resolve local host %q: %w", ErrDNSResolve, host, err)
		}
		if m.tracer.Enabled() {
			ipStrs := make([]string, 0, len(ips))
			for _, ip := range ips {
				ipStrs = append(ipStrs, ip.Unmap().String())
			}
			m.tracer.Log(TraceEvent{
				Kind:       "dns",
				Proto:      "system-local",
				Host:       trimmedHost,
				LocalAddr:  "system",
				RemoteAddr: strings.Join(ipStrs, ","),
			})
		}
	} else {
		if !isIPLiteral {
			ensureSources()
		}
		upstreams := opts.DNSUpstreams
		if len(upstreams) == 0 {
			upstreams = m.DNSUpstreams()
		}
		resolver := m.newResolver(upstreams, srcV4, srcV6, minDuration(opts.Timeout, 4*time.Second))
		ips, err = resolver.LookupIP(ctx, host, opts.Family)
		if err != nil {
			if errors.Is(err, ErrDNSFakeIPHijack) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: resolve %q: %w", ErrDNSResolve, host, err)
		}
	}
	if dt != nil && !isIPLiteral {
		dt.DNSDuration = time.Since(dnsStart)
	}

	// 拨号前先对解析得到的全部 IP 执行 fake-ip 与调用方自定义校验（如 SSRF 拦截），
	// 防止目标域名同时返回合法 IP 与内网 IP 或在重绑定窗口绕过检查。
	for _, rawIP := range ips {
		ip := rawIP.Unmap()
		if IsFakeIP(ip) {
			return nil, fmt.Errorf("%w: target %s resolved to %s", ErrDNSFakeIPHijack, host, ip)
		}
		if opts.CheckTargetIP != nil {
			if checkErr := opts.CheckTargetIP(rawIP); checkErr != nil {
				return nil, checkErr
			}
			if ip != rawIP {
				if checkErr := opts.CheckTargetIP(ip); checkErr != nil {
					return nil, checkErr
				}
			}
		}
	}

	var lastErr error
	for _, ip := range ips {
		ip = ip.Unmap()
		if IsFakeIP(ip) {
			return nil, fmt.Errorf("%w: target %s resolved to %s", ErrDNSFakeIPHijack, host, ip)
		}
		if opts.Family == FamilyV4 && !ip.Is4() {
			continue
		}
		if opts.Family == FamilyV6 && !ip.Is6() {
			continue
		}

		targetNet := "tcp4"
		ipFamily := FamilyV4
		if ip.Is6() {
			targetNet = "tcp6"
			ipFamily = FamilyV6
		}
		var chosenSrc netip.Addr
		if !ip.IsLoopback() {
			ensureSources()
			chosenSrc = chooseSourceForTarget(ip, srcV4, srcV6)
		}
		if !ip.IsLoopback() && !chosenSrc.IsValid() {
			m.InvalidateEgressCache()
			lastErr = fmt.Errorf("no physical source IP available for family %s", targetNet)
			continue
		}

		var localAddr net.Addr
		if chosenSrc.IsValid() {
			localAddr = &net.TCPAddr{IP: net.IP(chosenSrc.AsSlice())}
		}
		dialer := &net.Dialer{
			Timeout:   minDuration(opts.Timeout, 5*time.Second),
			KeepAlive: 15 * time.Second,
			LocalAddr: localAddr,
		}
		connStart := time.Now()
		var conn net.Conn
		var dialErr error
		targetAddr := net.JoinHostPort(ip.String(), port)
		if m.dialHook != nil {
			conn, dialErr = m.dialHook(ctx, targetNet, targetAddr, localAddr)
		} else if guardErr := checkOutboundDialGuard(targetNet, targetAddr); guardErr != nil {
			dialErr = guardErr
		} else {
			conn, dialErr = dialer.DialContext(ctx, targetNet, targetAddr)
		}
		if dialErr != nil {
			// 拨号失败时立即失效物理出口缓存，避免源地址变更（如 DHCP 续租 / IPv6 PD 轮换）被旧缓存拖延恢复。
			m.InvalidateEgressCache()
			lastErr = dialErr
			continue
		}
		if dt != nil {
			dt.ConnectDuration = time.Since(connStart)
			dt.RemoteIPFamily = ipFamily
		}

		if m.tracer.Enabled() {
			m.tracer.Log(TraceEvent{
				Kind:       "dial",
				Proto:      targetNet,
				Host:       host,
				LocalAddr:  addrString(conn.LocalAddr()),
				RemoteAddr: addrString(conn.RemoteAddr()),
			})
		}
		return conn, nil
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("no reachable address after custom DNS resolution")
}

// PhysicalEgressFor 返回指定物理网卡（为空时为默认物理出口）的源地址与网关信息。
// 仅当 ifaceName 为空（走默认出口）时才应用配置覆盖地址，显式指定网卡时始终使用该网卡真实地址。
func (m *Manager) PhysicalEgressFor(ifaceName string) (*EgressInfo, error) {
	ifaceName = strings.TrimSpace(ifaceName)
	if ifaceName == "" {
		return m.PhysicalEgress()
	}
	return SelectPhysicalEgressForInterface(m.sys, ifaceName)
}

// ListenMulticastUDP4 创建绑定物理 IPv4 源地址并设置 IP_MULTICAST_IF 的 UDP4 socket（供 SSDP 发现使用）。
// 绝不使用 SO_BINDTODEVICE，且仅绑定临时端口（:0）。
func (m *Manager) ListenMulticastUDP4(srcIP netip.Addr) (*net.UDPConn, error) {
	return m.ListenMulticastUDP4WithTTL(srcIP, 2)
}

// ListenMulticastUDP4WithTTL 创建绑定物理 IPv4 源地址并设置 IP_MULTICAST_IF 与指定 TTL 的临时端口 UDP4 socket（供 SSDP/mDNS 使用）。
// 绝不使用 SO_BINDTODEVICE，且严格使用临时端口（:0，绝不占用 5353）。
func (m *Manager) ListenMulticastUDP4WithTTL(srcIP netip.Addr, ttl int) (*net.UDPConn, error) {
	if !srcIP.IsValid() {
		v4, _ := m.currentSourceIPs()
		srcIP = v4
	}
	srcIP = srcIP.Unmap()
	if !srcIP.IsValid() || !srcIP.Is4() {
		return nil, errors.New("valid physical IPv4 source address is required for multicast UDP")
	}
	if ttl <= 0 || ttl > 255 {
		ttl = 2
	}

	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				var ip4 [4]byte
				copy(ip4[:], srcIP.AsSlice())
				if err := syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, ip4); err != nil {
					sockErr = fmt.Errorf("setsockopt IP_MULTICAST_IF: %w", err)
					return
				}
				if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, ttl); err != nil {
					sockErr = fmt.Errorf("setsockopt IP_MULTICAST_TTL: %w", err)
					return
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}

	if err := checkOutboundDialGuard("udp4-multicast", net.JoinHostPort(srcIP.String(), "0")); err != nil {
		return nil, err
	}

	pc, err := lc.ListenPacket(context.Background(), "udp4", net.JoinHostPort(srcIP.String(), "0"))
	if err != nil {
		return nil, fmt.Errorf("listen multicast udp4 on %s: %w", srcIP, err)
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("unexpected packet conn type")
	}
	return udpConn, nil
}

// ListenMulticastUDP6 创建绑定物理 IPv6 源地址并设置 IPV6_MULTICAST_IF 的临时端口 UDP6 socket（供 IPv6 mDNS 一次性查询使用）。
// 绝不使用 SO_BINDTODEVICE，且严格使用临时端口（:0，绝不占用 5353）。
func (m *Manager) ListenMulticastUDP6(srcIP netip.Addr, ifaceName string, linkIndex int, hops int) (*net.UDPConn, error) {
	srcIP = srcIP.Unmap()
	if !srcIP.IsValid() || !srcIP.Is6() {
		return nil, errors.New("valid physical IPv6 source address is required for multicast UDP6")
	}
	if linkIndex <= 0 && strings.TrimSpace(ifaceName) != "" {
		if iface, err := net.InterfaceByName(strings.TrimSpace(ifaceName)); err == nil {
			linkIndex = iface.Index
		}
	}
	if hops <= 0 || hops > 255 {
		hops = 255
	}

	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if linkIndex > 0 {
					if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, linkIndex); err != nil {
						sockErr = fmt.Errorf("setsockopt IPV6_MULTICAST_IF: %w", err)
						return
					}
				}
				if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS, hops); err != nil {
					sockErr = fmt.Errorf("setsockopt IPV6_MULTICAST_HOPS: %w", err)
					return
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}

	bindHost := srcIP.String()
	if srcIP.IsLinkLocalUnicast() && strings.TrimSpace(ifaceName) != "" {
		bindHost = srcIP.String() + "%" + strings.TrimSpace(ifaceName)
	}
	if err := checkOutboundDialGuard("udp6-multicast", net.JoinHostPort(bindHost, "0")); err != nil {
		return nil, err
	}
	pc, err := lc.ListenPacket(context.Background(), "udp6", net.JoinHostPort(bindHost, "0"))
	if err != nil {
		return nil, fmt.Errorf("listen multicast udp6 on %s: %w", bindHost, err)
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("unexpected packet conn type")
	}
	return udpConn, nil
}

// TraceUDP 记录一次 UDP/SSDP/mDNS 发包的内核实际本地地址与目标地址。
func (m *Manager) TraceUDP(kind string, conn net.PacketConn, remote net.Addr) {
	if m == nil || !m.tracer.Enabled() || conn == nil {
		return
	}
	proto := "udp4"
	if u, ok := remote.(*net.UDPAddr); ok && u != nil && u.IP != nil && u.IP.To4() == nil {
		proto = "udp6"
	}
	m.tracer.Log(TraceEvent{
		Kind:       kind,
		Proto:      proto,
		LocalAddr:  addrString(conn.LocalAddr()),
		RemoteAddr: addrString(remote),
	})
}

func (m *Manager) currentSourceIPs() (netip.Addr, netip.Addr) {
	if m.overrideV4.IsValid() || m.overrideV6.IsValid() {
		v4, v6 := m.overrideV4, m.overrideV6
		if !v4.IsValid() || !v6.IsValid() {
			if egress, err := m.selectPhysicalEgressCached(); err == nil {
				if !v4.IsValid() {
					v4 = egress.IPv4
				}
				if !v6.IsValid() {
					v6 = egress.IPv6
				}
			}
		}
		return v4, v6
	}
	egress, err := m.selectPhysicalEgressCached()
	if err != nil {
		return netip.Addr{}, netip.Addr{}
	}
	return egress.IPv4, egress.IPv6
}

func minDuration(a, b time.Duration) time.Duration {
	if a <= 0 {
		return b
	}
	if b <= 0 || a < b {
		return a
	}
	return b
}
