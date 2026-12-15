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
	"github.com/Derrors/ohmynet/internal/netx/ipclass"
)

// ValidateSubscriptionTargetIP 校验订阅抓取解析出的目标 IP 是否允许访问（统一委托 internal/netx/ipclass）。
// 仅在源显式设置 allow_private=true 时放行 RFC 1918 私网、回环与非 fake-ip/非元数据 IPv6 ULA。
func ValidateSubscriptionTargetIP(rawIP netip.Addr, allowPrivate bool) error {
	err := ipclass.Check(rawIP, ipclass.Options{
		AllowPrivate:         allowPrivate,
		AllowDocumentation:   true,
		AllowIPv4Mapped:      allowPrivate,
		RejectWellKnownNAT64: true,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrForbiddenSSRF, err)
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

	origScheme := strings.ToLower(parsedURL.Scheme)
	origHost := strings.ToLower(parsedURL.Host)
	customHeaderKeys := make([]string, 0, len(req.Headers))
	for k := range req.Headers {
		if trimmedKey := strings.TrimSpace(k); trimmedKey != "" {
			customHeaderKeys = append(customHeaderKeys, trimmedKey)
		}
	}
	client := f.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:     timeout,
		RootCAs:     f.rootCAs,
		ResolveHost: f.resolver,
		CheckTargetIP: func(ip netip.Addr) error {
			return ValidateSubscriptionTargetIP(ip, req.AllowPrivate)
		},
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			return f.validateRedirect(nextReq, via, origScheme, origHost, ua, customHeaderKeys, req.AllowPrivate)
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

func (f *SubscriptionFetcher) validateRedirect(nextReq *http.Request, via []*http.Request, origScheme, origHost, ua string, customHeaderKeys []string, allowPrivate bool) error {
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
	// M6：跨源重定向时，剥离全部用户配置的自定义请求头（headers_secret）以及全部认证头，防止凭据泄露给第三方主机。
	if !strings.EqualFold(nextReq.URL.Scheme, origScheme) || !strings.EqualFold(nextReq.URL.Host, origHost) {
		nextReq.Header.Del("Authorization")
		nextReq.Header.Del("Cookie")
		nextReq.Header.Del("Proxy-Authorization")
		for _, ck := range customHeaderKeys {
			nextReq.Header.Del(ck)
		}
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
	// M7：拒绝单标签主机名（如 localhost、metadata、2130706433），避免 netx 走系统 DNS 绕过自定义解析器。
	if !strings.Contains(host, ".") {
		return fmt.Errorf("%w: single-label hostname %q is forbidden", ErrForbiddenSSRF, host)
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
