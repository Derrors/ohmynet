package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

// SSRF 拦截地址段（D5、§3 #1）：
// 严格独立于 IsPlaceholderServerHost（A2），涵盖所有内网、回环、链路本地、云元数据、CGNAT、
// 组播、fake-ip 及内嵌 IPv4 过渡网段；仅在源显式设置 allow_private=true 时放行回环与私网地址。
var (
	ssrfCGNAT        = netip.MustParsePrefix("100.64.0.0/10")
	ssrfFakeIP       = netip.MustParsePrefix("198.18.0.0/15")
	ssrfIETFProtoV4  = netip.MustParsePrefix("192.0.0.0/24")
	ssrfReservedV4   = netip.MustParsePrefix("240.0.0.0/4")
	ssrfNAT64WellKn  = netip.MustParsePrefix("64:ff9b::/96")
	ssrfNAT64Local   = netip.MustParsePrefix("64:ff9b:1::/48")
	ssrf6to4         = netip.MustParsePrefix("2002::/16")
	ssrfTeredo       = netip.MustParsePrefix("2001:0000::/32")
	ssrfV4CompatV6   = netip.MustParsePrefix("::/96")
	ssrfV4TransV6    = netip.MustParsePrefix("::ffff:0:0:0/96")
	ssrfSiteLocalV6  = netip.MustParsePrefix("fec0::/10")
	ssrfDiscardV6    = netip.MustParsePrefix("100::/64")
	ssrfAWSMetaV6    = netip.MustParsePrefix("fd00:ec2::254/128")
	ssrfCloudMetaV4  = netip.MustParseAddr("169.254.169.254")
	ssrfAlibabaMeta4 = netip.MustParseAddr("100.100.100.200")
)

// ValidateSubscriptionTargetIP 校验订阅抓取解析出的目标 IP 是否允许访问（§3 #1）。
// 当 allowPrivate 为 false 时拒绝回环、私网、链路本地、CGNAT、组播、未指定、云元数据、fake-ip 与过渡网段；
// 当 allowPrivate 为 true 时仅放行回环/私网/CGNAT（供隔离测试环境使用），仍拒绝未指定、组播、云元数据与 fake-ip。
func ValidateSubscriptionTargetIP(rawIP netip.Addr, allowPrivate bool) error {
	if !rawIP.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrForbiddenSSRF)
	}
	// IPv4-mapped IPv6（::ffff:x.x.x.x）在严格模式下直接拦截，避免绕过 IPv4 校验。
	if rawIP.Is4In6() && !allowPrivate {
		return fmt.Errorf("%w: IPv4-mapped IPv6 %s is not allowed", ErrForbiddenSSRF, rawIP)
	}
	ip := rawIP.Unmap()

	// 无论是否 allowPrivate，以下地址永远禁止：
	if netx.IsFakeIP(ip) {
		return fmt.Errorf("%w: fake-ip %s is forbidden", ErrForbiddenSSRF, ip)
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%w: unspecified or multicast IP %s is forbidden", ErrForbiddenSSRF, ip)
	}
	if ip == ssrfCloudMetaV4 || ip == ssrfAlibabaMeta4 || ssrfAWSMetaV6.Contains(ip) {
		return fmt.Errorf("%w: metadata IP %s is forbidden", ErrForbiddenSSRF, ip)
	}
	if ip.Is4() && (ip == netip.MustParseAddr("255.255.255.255") || ssrfReservedV4.Contains(ip)) {
		return fmt.Errorf("%w: reserved/broadcast IP %s is forbidden", ErrForbiddenSSRF, ip)
	}

	if allowPrivate {
		// 隔离测试环境放行回环与私网（仍阻止 169.254.169.254 等云元数据与组播/未指定）。
		return nil
	}

	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return fmt.Errorf("%w: non-public IP %s is forbidden", ErrForbiddenSSRF, ip)
	}
	if ip.Is4() {
		if ssrfCGNAT.Contains(ip) || ssrfFakeIP.Contains(ip) || ssrfIETFProtoV4.Contains(ip) {
			return fmt.Errorf("%w: restricted IPv4 %s is forbidden", ErrForbiddenSSRF, ip)
		}
	}
	if ip.Is6() {
		if ssrfNAT64WellKn.Contains(ip) ||
			ssrfNAT64Local.Contains(ip) ||
			ssrf6to4.Contains(ip) ||
			ssrfTeredo.Contains(ip) ||
			ssrfV4CompatV6.Contains(ip) ||
			ssrfV4TransV6.Contains(ip) ||
			ssrfSiteLocalV6.Contains(ip) ||
			ssrfDiscardV6.Contains(ip) {
			return fmt.Errorf("%w: restricted IPv6 range %s is forbidden", ErrForbiddenSSRF, ip)
		}
	}
	return nil
}

// FetchRequest 描述一次订阅抓取请求（凭据仅留内存，绝不打日志）。
type FetchRequest struct {
	URL          string
	Headers      map[string]string
	UserAgent    string
	AllowPrivate bool
	Timeout      time.Duration
	MaxBytes     int64
}

// FetchResult 表示一次成功的订阅抓取结果。
type FetchResult struct {
	Body       []byte
	SHA256     string
	StatusCode int
	UserInfo   *UserInfo
}

// HostResolverFn 允许单元测试注入自定义 DNS 解析器（绝不访问真实网络，§9 #3）。
type HostResolverFn func(ctx context.Context, host string, family int) ([]netip.Addr, error)

// SubscriptionFetcher 封装基于 netx.Manager 的订阅抓取器（D5、§3 #1）。
type SubscriptionFetcher struct {
	netMgr   *netx.Manager
	resolver HostResolverFn
	rootCAs  *x509.CertPool
	maxBytes int64
	timeout  time.Duration
}

// NewSubscriptionFetcher 创建订阅抓取器。
func NewSubscriptionFetcher(netMgr *netx.Manager, resolver HostResolverFn) *SubscriptionFetcher {
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{})
	}
	return &SubscriptionFetcher{
		netMgr:   netMgr,
		resolver: resolver,
		maxBytes: MaxSubscriptionBytes,
		timeout:  DefaultFetchTimeout,
	}
}

// SetRootCAs 设置可选自定义信任根（用于本地 TLS 测试服务器或自签 CA）。
func (f *SubscriptionFetcher) SetRootCAs(pool *x509.CertPool) {
	f.rootCAs = pool
}

// Fetch 通过绑定物理网卡的 netx.HTTPClient 抓取订阅内容：
//   - 校验 scheme（仅 http/https）；
//   - 每次连接与重定向均通过 netx + CheckTargetIP 执行 SSRF 校验（防 DNS 重绑定与重定向绕过）；
//   - 最多跟随 5 次重定向，禁止从 https 降级到 http；
//   - 超时默认 30s，响应体硬上限 10 MiB（超出中止，不截断）；
//   - 解析响应头 subscription-userinfo。
func (f *SubscriptionFetcher) Fetch(ctx context.Context, req FetchRequest) (*FetchResult, error) {
	parsedURL, err := validateSubscriptionURL(req.URL)
	if err != nil {
		return nil, err
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = f.timeout
	}
	if timeout <= 0 {
		timeout = DefaultFetchTimeout
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = f.maxBytes
	}
	if maxBytes <= 0 {
		maxBytes = MaxSubscriptionBytes
	}

	ua := strings.TrimSpace(req.UserAgent)
	if ua == "" {
		ua = DefaultUserAgent
	}

	// 预先校验 URL 字面量目标（若为 IP 或 localhost，立即给出明确 SSRF 错误）。
	if err := f.precheckURLHost(ctx, parsedURL, req.AllowPrivate); err != nil {
		return nil, err
	}

	origHost := strings.ToLower(parsedURL.Host)
	client := f.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:     timeout,
		RootCAs:     f.rootCAs,
		ResolveHost: f.resolver,
		CheckTargetIP: func(ip netip.Addr) error {
			return ValidateSubscriptionTargetIP(ip, req.AllowPrivate)
		},
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			return f.validateRedirect(nextReq, via, origHost, ua, req.AllowPrivate)
		},
	})

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: build subscription request: %v", ErrInvalidInput, err)
	}
	httpReq.Header.Set("User-Agent", ua)
	for k, v := range req.Headers {
		key := strings.TrimSpace(k)
		if key == "" || strings.EqualFold(key, "Host") {
			continue
		}
		httpReq.Header.Set(key, v)
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		// 脱敏错误信息，避免把订阅 URL 明文带入错误链或日志（§7 哨兵要求）。
		return nil, sanitizeFetchError(err, req.URL)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("subscription server returned HTTP %d", resp.StatusCode)
	}

	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("%w: content-length %d exceeds %d bytes", ErrResponseTooLarge, resp.ContentLength, maxBytes)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, sanitizeFetchError(err, req.URL)
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("%w: response body exceeds %d bytes", ErrResponseTooLarge, maxBytes)
	}

	sum := sha256.Sum256(body)
	return &FetchResult{
		Body:       body,
		SHA256:     hex.EncodeToString(sum[:]),
		StatusCode: resp.StatusCode,
		UserInfo:   ParseUserInfoHeader(resp.Header.Get("Subscription-Userinfo")),
	}, nil
}

func (f *SubscriptionFetcher) validateRedirect(nextReq *http.Request, via []*http.Request, origHost, ua string, allowPrivate bool) error {
	if len(via) > MaxRedirects {
		return fmt.Errorf("%w: max %d redirects", ErrTooManyRedirects, MaxRedirects)
	}
	prev := via[len(via)-1]
	if strings.EqualFold(prev.URL.Scheme, "https") && strings.EqualFold(nextReq.URL.Scheme, "http") {
		return fmt.Errorf("%w: redirect from https to http", ErrHTTPSDowngrade)
	}
	if _, uErr := validateSubscriptionURL(nextReq.URL.String()); uErr != nil {
		return uErr
	}
	if preErr := f.precheckURLHost(nextReq.Context(), nextReq.URL, allowPrivate); preErr != nil {
		return preErr
	}
	// 跨源重定向时剥离敏感认证头，避免将订阅凭据泄露给第三方域。
	if !strings.EqualFold(nextReq.URL.Host, origHost) {
		nextReq.Header.Del("Authorization")
		nextReq.Header.Del("Cookie")
	}
	nextReq.Header.Set("User-Agent", ua)
	return nil
}

func validateSubscriptionURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: subscription URL is required", ErrInvalidInput)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid subscription URL", ErrInvalidInput)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: subscription URL scheme must be http or https", ErrInvalidInput)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return nil, fmt.Errorf("%w: subscription URL missing host", ErrInvalidInput)
	}
	return u, nil
}

func (f *SubscriptionFetcher) precheckURLHost(ctx context.Context, u *url.URL, allowPrivate bool) error {
	host := strings.TrimSpace(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return fmt.Errorf("%w: empty host", ErrInvalidInput)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ValidateSubscriptionTargetIP(ip, allowPrivate)
	}
	if !allowPrivate {
		lower := strings.ToLower(host)
		if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".local") {
			return fmt.Errorf("%w: local hostname is forbidden", ErrForbiddenSSRF)
		}
	}
	if f.resolver != nil {
		ips, err := f.resolver(ctx, host, netx.FamilyAny)
		if err != nil {
			return fmt.Errorf("resolve subscription host: %w", err)
		}
		for _, ip := range ips {
			if err := ValidateSubscriptionTargetIP(ip, allowPrivate); err != nil {
				return err
			}
		}
	}
	return nil
}

// sanitizeFetchError 从 net/http 错误中抹除订阅 URL（含 query/userinfo），并保留哨兵错误类型供 errors.Is 匹配。
func sanitizeFetchError(err error, rawURL string) error {
	if err == nil {
		return nil
	}
	if uerr, ok := err.(*url.Error); ok {
		inner := uerr.Err
		if uerr.Timeout() {
			return fmt.Errorf("subscription fetch timed out: %w", context.DeadlineExceeded)
		}
		return fmt.Errorf("subscription fetch failed: %w", inner)
	}
	msg := err.Error()
	if rawURL != "" && strings.Contains(msg, rawURL) {
		msg = strings.ReplaceAll(msg, rawURL, "<redacted-url>")
	}
	return fmt.Errorf("subscription fetch failed: %s", msg)
}
