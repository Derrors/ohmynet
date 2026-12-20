package netx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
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

func (m *Manager) resolveDialSourceIPs(opts HTTPClientOptions) (netip.Addr, netip.Addr) {
	if opts.SourceV4.IsValid() && opts.SourceV6.IsValid() {
		return opts.SourceV4.Unmap(), opts.SourceV6.Unmap()
	}
	srcV4, srcV6 := m.currentSourceIPs()
	if opts.SourceV4.IsValid() {
		srcV4 = opts.SourceV4.Unmap()
	}
	if opts.SourceV6.IsValid() {
		srcV6 = opts.SourceV6.Unmap()
	}
	return srcV4, srcV6
}

func (m *Manager) logLocalDNSResult(trimmedHost string, ips []netip.Addr, err error) {
	if !m.tracer.Enabled() {
		return
	}
	if err != nil {
		m.tracer.Log(TraceEvent{
			Kind:       "dns",
			Proto:      "system-local",
			Host:       trimmedHost,
			LocalAddr:  "system",
			RemoteAddr: "system",
			Err:        err.Error(),
		})
		return
	}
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

func (m *Manager) resolveDialTargets(
	ctx context.Context,
	host string,
	trimmedHost string,
	isIPLiteral bool,
	opts HTTPClientOptions,
	ensureSources func() (netip.Addr, netip.Addr),
	lookupLocal func(context.Context, string) ([]netip.Addr, error),
) ([]netip.Addr, error) {
	if opts.ResolveHost != nil {
		ips, err := opts.ResolveHost(ctx, trimmedHost, opts.Family)
		if err != nil {
			if errors.Is(err, ErrDNSFakeIPHijack) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: resolve %q: %w", ErrDNSResolve, host, err)
		}
		return ips, nil
	}
	if !isIPLiteral && !strings.Contains(trimmedHost, ".") {
		// 单标签本地主机名（如 localhost 或 Docker Compose 桥接网络内的容器名，无公网 TLD）：
		// 仅此类无点号主机名允许走系统/容器内嵌 DNS，记录 OHMYNET_NET_TRACE 追踪事件，且下方仍强制拦截 fake-ip 段。
		ips, err := lookupLocal(ctx, trimmedHost)
		m.logLocalDNSResult(trimmedHost, ips, err)
		if err != nil {
			return nil, fmt.Errorf("%w: resolve local host %q: %w", ErrDNSResolve, host, err)
		}
		return ips, nil
	}
	var srcV4, srcV6 netip.Addr
	if !isIPLiteral {
		srcV4, srcV6 = ensureSources()
	}
	upstreams := opts.DNSUpstreams
	if len(upstreams) == 0 {
		upstreams = m.DNSUpstreams()
	}
	resolver := m.newResolver(upstreams, srcV4, srcV6, minDuration(opts.Timeout, 4*time.Second))
	ips, err := resolver.LookupIP(ctx, host, opts.Family)
	if err != nil {
		if errors.Is(err, ErrDNSFakeIPHijack) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: resolve %q: %w", ErrDNSResolve, host, err)
	}
	return ips, nil
}

func validateDialTargetIPs(host string, ips []netip.Addr, checkTargetIP func(netip.Addr) error) error {
	for _, rawIP := range ips {
		ip := rawIP.Unmap()
		if IsFakeIP(ip) {
			return fmt.Errorf("%w: target %s resolved to %s", ErrDNSFakeIPHijack, host, ip)
		}
		if checkTargetIP != nil {
			if checkErr := checkTargetIP(rawIP); checkErr != nil {
				return checkErr
			}
			if ip != rawIP {
				if checkErr := checkTargetIP(ip); checkErr != nil {
					return checkErr
				}
			}
		}
	}
	return nil
}

func (m *Manager) logDialTrace(targetNet, host string, conn net.Conn) {
	if !m.tracer.Enabled() {
		return
	}
	m.tracer.Log(TraceEvent{
		Kind:       "dial",
		Proto:      targetNet,
		Host:       host,
		LocalAddr:  addrString(conn.LocalAddr()),
		RemoteAddr: addrString(conn.RemoteAddr()),
	})
}

func (m *Manager) dialResolved(ctx context.Context, addr string, opts HTTPClientOptions) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
	}

	var srcV4, srcV6 netip.Addr
	sourcesLoaded := false
	ensureSources := func() (netip.Addr, netip.Addr) {
		if !sourcesLoaded {
			sourcesLoaded = true
			srcV4, srcV6 = m.resolveDialSourceIPs(opts)
		}
		return srcV4, srcV6
	}

	lookupLocal := m.localHostLookup
	if lookupLocal == nil {
		lookupLocal = func(lctx context.Context, h string) ([]netip.Addr, error) {
			if err := checkOutboundDialGuard("system-dns", h); err != nil {
				return nil, err
			}
			return net.DefaultResolver.LookupNetIP(lctx, "ip", h)
		}
	}

	dt := dialTraceFromContext(ctx)
	trimmedHost := strings.TrimSpace(strings.TrimSuffix(host, "."))
	_, parseErr := netip.ParseAddr(trimmedHost)
	isIPLiteral := parseErr == nil
	dnsStart := time.Now()
	ips, err := m.resolveDialTargets(ctx, host, trimmedHost, isIPLiteral, opts, ensureSources, lookupLocal)
	if err != nil {
		return nil, err
	}
	if dt != nil && !isIPLiteral {
		dt.DNSDuration = time.Since(dnsStart)
	}

	// 拨号前先对解析得到的全部 IP 执行 fake-ip 与调用方自定义校验（如 SSRF 拦截），
	// 防止目标域名同时返回合法 IP 与内网 IP 或在重绑定窗口绕过检查。
	if err := validateDialTargetIPs(host, ips, opts.CheckTargetIP); err != nil {
		return nil, err
	}

	var lastErr error
	for _, ip := range ips {
		ip = ip.Unmap()
		if IsFakeIP(ip) {
			return nil, fmt.Errorf("%w: target %s resolved to %s", ErrDNSFakeIPHijack, host, ip)
		}
		if (opts.Family == FamilyV4 && !ip.Is4()) || (opts.Family == FamilyV6 && !ip.Is6()) {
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
			v4, v6 := ensureSources()
			chosenSrc = chooseSourceForTarget(ip, v4, v6)
			if !chosenSrc.IsValid() {
				m.InvalidateEgressCache()
				lastErr = fmt.Errorf("no physical source IP available for family %s", targetNet)
				continue
			}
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
		m.logDialTrace(targetNet, host, conn)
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

// ListenUnicastUDP4 创建绑定物理 IPv4 源地址与临时端口（:0）的单播 UDP4 socket（供受控子网 ARP 触发探测使用）。
// 绝不使用 SO_BINDTODEVICE，不依赖 CAP_NET_RAW 或特权套接字。
func (m *Manager) ListenUnicastUDP4(srcIP netip.Addr) (*net.UDPConn, error) {
	if !srcIP.IsValid() {
		v4, _ := m.currentSourceIPs()
		srcIP = v4
	}
	srcIP = srcIP.Unmap()
	if !srcIP.IsValid() || !srcIP.Is4() {
		return nil, errors.New("valid physical IPv4 source address is required for unicast UDP")
	}

	bindAddr := net.JoinHostPort(srcIP.String(), "0")
	if err := checkOutboundDialGuard("udp4-unicast", bindAddr); err != nil {
		return nil, err
	}

	lc := net.ListenConfig{}
	pc, err := lc.ListenPacket(context.Background(), "udp4", bindAddr)
	if err != nil {
		return nil, fmt.Errorf("listen unicast udp4 on %s: %w", srcIP, err)
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("unexpected packet conn type")
	}
	return udpConn, nil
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
