// Package zteont 实现中兴光猫（zte-ont-web）的严格只读白名单 HTTP 客户端与状态解析适配器（M5 D7/D8/§4）。
package zteont

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	// AdapterID 为中兴光猫只读适配器的稳定标识符（docs/design.md §5.11）。
	AdapterID = "zte-ont-web"

	defaultHTTPTimeout = 8 * time.Second
	maxResponseBytes   = 256 * 1024 // 单页响应体上限 256 KiB
)

var (
	// ErrEndpointNotAllowed 表示尝试访问白名单之外的方法、路径或查询参数（M5 D7）。
	ErrEndpointNotAllowed = errors.New("zte-ont endpoint is not in the read-only whitelist")
	// ErrInvalidAddress 表示光猫管理地址不是合法的私网 IP 或 http(s)://<私网 IP>[:端口]（M5 §4.2）。
	ErrInvalidAddress = errors.New("invalid ONT management address")
	// ErrCrossHostRedirect 表示光猫返回了指向其他主机/端口或非白名单端点的重定向（M5 D7）。
	ErrCrossHostRedirect = errors.New("ONT cross-host or non-whitelisted redirect is forbidden")
)

// allowedLuaStatusTags 仅允许读取只读状态 XML 标签（绝不含 WLAN、配置备份/恢复、升级、重启或任何写标签）。
var allowedLuaStatusTags = map[string]bool{
	"optical_info":        true,
	"optical_info_lua":    true,
	"pon_optical_info":    true,
	"status_dev_info":     true,
	"dev_info":            true,
	"wan_status":          true,
	"eth_wan_status":      true,
	"pon_wan_status":      true,
	"internet_wan_status": true,
}

// allowedGCHNextPages 仅允许读取经典 ZTE .gch 状态页（绝不含 WLAN、备份、升级、重启或命令执行页）。
var allowedGCHNextPages = map[string]bool{
	"status_dev_info_t.gch":      true,
	"pon_status_link_info_t.gch": true,
	"pon_optical_info_t.gch":     true,
	"eth_wan_if_t.gch":           true,
	"pon_wan_if_t.gch":           true,
	"status_wan_if_t.gch":        true,
}

// ValidateManagementAddress 严格校验光猫管理地址（M5 §4.2）：
//   - 仅接受私网 IP 字面量（RFC 1918 IPv4 或 ULA IPv6）或 http(s)://<私网 IP>[:端口]；
//   - 拒绝域名、回环、链路本地、多播、公网、CGNAT、fake-ip、userinfo、非根路径、query 或 fragment。
func ValidateManagementAddress(raw string) (*url.URL, netip.Addr, error) {
	return validateManagementAddress(raw, false)
}

func validateManagementAddress(raw string, allowLoopbackForTest bool) (*url.URL, netip.Addr, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, netip.Addr{}, fmt.Errorf("%w: address is required", ErrInvalidAddress)
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return nil, netip.Addr{}, fmt.Errorf("%w: whitespace is not allowed", ErrInvalidAddress)
	}

	// 支持裸 IP 字面量（自动补 http://）
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		ip = ip.Unmap()
		if !isAllowedONTIP(ip, allowLoopbackForTest) {
			return nil, netip.Addr{}, fmt.Errorf("%w: IP must be a private LAN address", ErrInvalidAddress)
		}
		host := ip.String()
		if ip.Is6() {
			host = "[" + host + "]"
		}
		u := &url.URL{Scheme: "http", Host: host}
		return u, ip, nil
	}

	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return nil, netip.Addr{}, fmt.Errorf("%w: expected private IP or http(s)://<private-ip>[:port]", ErrInvalidAddress)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, netip.Addr{}, fmt.Errorf("%w: only http and https schemes are allowed", ErrInvalidAddress)
	}
	if u.User != nil {
		return nil, netip.Addr{}, fmt.Errorf("%w: embedded credentials are forbidden", ErrInvalidAddress)
	}
	if u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(trimmed, "?#") {
		return nil, netip.Addr{}, fmt.Errorf("%w: query and fragment are forbidden", ErrInvalidAddress)
	}
	if u.Path != "" && u.Path != "/" {
		return nil, netip.Addr{}, fmt.Errorf("%w: base address must not contain a path", ErrInvalidAddress)
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return nil, netip.Addr{}, fmt.Errorf("%w: host must be an IP literal, not a domain name", ErrInvalidAddress)
	}
	ip = ip.Unmap()
	if !isAllowedONTIP(ip, allowLoopbackForTest) {
		return nil, netip.Addr{}, fmt.Errorf("%w: IP must be a private LAN address", ErrInvalidAddress)
	}
	if port := u.Port(); port != "" {
		pNum, pErr := strconv.Atoi(port)
		if pErr != nil || pNum < 1 || pNum > 65535 {
			return nil, netip.Addr{}, fmt.Errorf("%w: invalid port", ErrInvalidAddress)
		}
	}

	clean := &url.URL{
		Scheme: scheme,
		Host:   u.Host,
	}
	return clean, ip, nil
}

func isAllowedONTIP(ip netip.Addr, allowLoopbackForTest bool) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if allowLoopbackForTest && ip.IsLoopback() {
		return true
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || netx.IsFakeIP(ip) || netx.IsCGNAT(ip) {
		return false
	}
	return netx.IsPrivateIPv4(ip) || netx.IsULA(ip)
}

// ValidateRequestTarget 严格校验单次光猫 HTTP 请求的方法、路径与查询参数是否在白名单内（M5 D7）。
// 绝不允许任何写配置、WLAN、备份/恢复、固件升级、重启、路径穿越或未知参数。
func ValidateRequestTarget(method, pathWithQuery string) error {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m != http.MethodGet && m != http.MethodPost {
		return fmt.Errorf("%w: method %q is forbidden", ErrEndpointNotAllowed, m)
	}
	raw := strings.TrimSpace(pathWithQuery)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return fmt.Errorf("%w: relative path required", ErrEndpointNotAllowed)
	}
	lowerRaw := strings.ToLower(raw)
	if strings.Contains(lowerRaw, "..") || strings.Contains(lowerRaw, "%2e") || strings.Contains(lowerRaw, "%2f") || strings.Contains(lowerRaw, `\`) || strings.Contains(raw, "#") {
		return fmt.Errorf("%w: path traversal or forbidden escape sequence", ErrEndpointNotAllowed)
	}

	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%w: invalid request target", ErrEndpointNotAllowed)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return fmt.Errorf("%w: malformed query string", ErrEndpointNotAllowed)
	}

	switch u.Path {
	case "/":
		if u.RawQuery == "" {
			// GET /（入口页识别固件代际与令牌）或 POST /（经典 .gch 登录/登出表单）
			return nil
		}
		typ := q.Get("_type")
		tag := q.Get("_tag")
		// 仅允许 _type 与 _tag 两个查询参数，禁止夹带额外参数
		if len(q) != 2 || len(q["_type"]) != 1 || len(q["_tag"]) != 1 {
			return fmt.Errorf("%w: unexpected query parameters on /", ErrEndpointNotAllowed)
		}
		if typ == "loginData" {
			switch tag {
			case "login_entry":
				return nil // GET 或 POST 登录入口
			case "login_token":
				if m == http.MethodGet {
					return nil
				}
			case "logout_entry":
				if m == http.MethodPost {
					return nil
				}
			}
			return fmt.Errorf("%w: loginData tag %q with method %s is forbidden", ErrEndpointNotAllowed, tag, m)
		}
		if typ == "menuData" && m == http.MethodGet && allowedLuaStatusTags[tag] {
			return nil
		}
		return fmt.Errorf("%w: root query _type=%q _tag=%q with method %s is forbidden", ErrEndpointNotAllowed, typ, tag, m)

	case "/login.gch":
		if u.RawQuery != "" {
			return fmt.Errorf("%w: /login.gch forbids query parameters", ErrEndpointNotAllowed)
		}
		return nil // GET 或 POST

	case "/logout.gch":
		if u.RawQuery != "" {
			return fmt.Errorf("%w: /logout.gch forbids query parameters", ErrEndpointNotAllowed)
		}
		return nil // GET 或 POST

	case "/getpage.gch":
		if m != http.MethodGet {
			return fmt.Errorf("%w: /getpage.gch only allows GET", ErrEndpointNotAllowed)
		}
		pid := q.Get("pid")
		nextPage := q.Get("nextpage")
		if len(q) != 2 || pid != "1002" || !allowedGCHNextPages[nextPage] {
			return fmt.Errorf("%w: /getpage.gch target is not in read-only status whitelist", ErrEndpointNotAllowed)
		}
		return nil

	default:
		return fmt.Errorf("%w: path %q is not in whitelist", ErrEndpointNotAllowed, u.Path)
	}
}

// whitelistedClient 是包内私有的光猫白名单 HTTP 客户端（AST 守卫确保外部包无法构造或绕过）。
type whitelistedClient struct {
	baseURL       *url.URL
	targetIP      netip.Addr
	httpClient    *http.Client
	allowLoopback bool
}

func newWhitelistedClient(
	netMgr *netx.Manager,
	rawAddress string,
	timeout time.Duration,
	ifaceName string,
	allowLoopbackForTest bool,
	insecureSkipVerify bool,
) (*whitelistedClient, error) {
	if netMgr == nil {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnreachable, Message: "netx manager is nil"}
	}
	baseURL, targetIP, err := validateManagementAddress(rawAddress, allowLoopbackForTest)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}

	var srcV4, srcV6 netip.Addr
	if !allowLoopbackForTest {
		egress, egErr := netMgr.PhysicalEgressFor(ifaceName)
		if egErr != nil {
			return nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnreachable, Message: "failed to resolve physical egress interface"}
		}
		srcV4 = egress.IPv4
		srcV6 = egress.IPv6
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}

	httpCli := netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:            timeout,
		SourceV4:           srcV4,
		SourceV6:           srcV6,
		InsecureSkipVerify: insecureSkipVerify, // 光猫局域网 HTTPS 常为自签证书
		CheckTargetIP: func(ip netip.Addr) error {
			ip = ip.Unmap()
			if ip != targetIP || !isAllowedONTIP(ip, allowLoopbackForTest) {
				return ErrCrossHostRedirect
			}
			return nil
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return ErrCrossHostRedirect
			}
			if !sameOrigin(baseURL, req.URL) {
				return ErrCrossHostRedirect
			}
			target := req.URL.EscapedPath()
			if target == "" {
				target = "/"
			}
			if req.URL.RawQuery != "" {
				target += "?" + req.URL.RawQuery
			}
			if err := ValidateRequestTarget(req.Method, target); err != nil {
				return ErrCrossHostRedirect
			}
			return nil
		},
	})
	httpCli.Jar = jar

	return &whitelistedClient{
		baseURL:       baseURL,
		targetIP:      targetIP,
		httpClient:    httpCli,
		allowLoopback: allowLoopbackForTest,
	}, nil
}

func (c *whitelistedClient) do(ctx context.Context, method, pathWithQuery string, form url.Values, extraHeaders map[string]string) (int, []byte, error) {
	if err := ValidateRequestTarget(method, pathWithQuery); err != nil {
		return 0, nil, err
	}

	ref, err := url.Parse(pathWithQuery)
	if err != nil {
		return 0, nil, ErrEndpointNotAllowed
	}
	fullURL := c.baseURL.ResolveReference(ref)

	// D7：最终 req.URL 发出前再次校验同源与白名单端点，防止任何拼接绕过。
	if !sameOrigin(c.baseURL, fullURL) {
		return 0, nil, ErrCrossHostRedirect
	}
	finalTarget := fullURL.EscapedPath()
	if finalTarget == "" {
		finalTarget = "/"
	}
	if fullURL.RawQuery != "" {
		finalTarget += "?" + fullURL.RawQuery
	}
	if err := ValidateRequestTarget(method, finalTarget); err != nil {
		return 0, nil, err
	}

	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL.String(), body)
	if err != nil {
		return 0, nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnreachable, Message: "failed to construct ONT request"}
	}
	req.Header.Set("User-Agent", "ohmynet/1.0")
	req.Header.Set("Accept", "text/xml, application/xml, text/html, */*")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, ErrCrossHostRedirect) || errors.Is(err, ErrEndpointNotAllowed) {
			return 0, nil, err
		}
		// 绝不把底层可能带 URL/凭据/Cookie 的原始错误透传出去
		return 0, nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnreachable, Message: "ONT HTTP request failed"}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusTooManyRequests {
		return resp.StatusCode, nil, &adapter.AdapterError{Category: adapter.ErrCategoryRateLimited, Message: "ONT rate limited request"}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return resp.StatusCode, nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT rejected credentials or session"}
	}

	data, rErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if rErr != nil {
		return resp.StatusCode, nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnreachable, Message: "failed to read ONT response"}
	}
	if len(data) > maxResponseBytes {
		return resp.StatusCode, nil, &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "ONT response exceeded 256 KiB limit"}
	}
	return resp.StatusCode, data, nil
}

func sameOrigin(base, target *url.URL) bool {
	if base == nil || target == nil {
		return false
	}
	if !strings.EqualFold(base.Scheme, target.Scheme) {
		return false
	}
	if !strings.EqualFold(base.Hostname(), target.Hostname()) {
		return false
	}
	return effectivePort(base) == effectivePort(target)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}
