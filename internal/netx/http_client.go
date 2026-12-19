package netx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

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
