// Package zteont 实现中兴光猫（zte-ont-web）的严格只读白名单 HTTP 客户端与状态解析适配器（M5 D7/D8/§4）。
package zteont

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	// AdapterID 为中兴光猫只读适配器的稳定标识符（docs/design.md §5.11）。
	AdapterID = "zte-ont-web"

	// FirmwareFamilyLuaXML 表示现代 ZTE Lua/XML Web 接口（/?_type=...&_tag=...）。
	FirmwareFamilyLuaXML = "lua_xml"
	// FirmwareFamilyGCH 表示经典 ZTE .gch Web 接口（/login.gch + /getpage.gch）。
	FirmwareFamilyGCH = "gch"

	defaultHTTPTimeout        = 8 * time.Second
	maxResponseBytes          = 256 * 1024 // 单页响应体上限 256 KiB
	defaultMaxSessionRequests = 10         // qa.md A1 #5：常规轮询单会话请求硬上限（含登出）
	probeMaxSessionRequests   = 20         // qa.md A1 #5：首次试探单会话请求硬上限（含登出）
)

var (
	// ErrEndpointNotAllowed 表示尝试访问白名单之外的方法、路径或查询参数（M5 D7）。
	ErrEndpointNotAllowed = errors.New("zte-ont endpoint is not in the read-only whitelist")
	// ErrInvalidAddress 表示光猫管理地址不是合法的私网 IP 或 http(s)://<私网 IP>[:端口]（M5 §4.2）。
	ErrInvalidAddress = errors.New("invalid ONT management address")
	// ErrCrossHostRedirect 表示光猫返回了指向其他主机/端口或非白名单端点的重定向（M5 D7）。
	ErrCrossHostRedirect = errors.New("ONT cross-host or non-whitelisted redirect is forbidden")
	// ErrRequestBudgetExceeded 表示单次光猫会话请求数达到安全上限（qa.md A1 #5）。
	ErrRequestBudgetExceeded = errors.New("ONT per-session request budget exceeded")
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

// ValidateManagementAddress 严格校验光猫管理地址（M5 §4.2 / M5 review M5）：
//   - 仅接受私网 IP 字面量（RFC 1918 IPv4 或 ULA IPv6）或 http(s)://<私网 IP>[:端口]；
//   - 拒绝域名、带 zone 的 IPv6、回环、链路本地、多播、公网、CGNAT、fake-ip、userinfo、非根路径、query 或 fragment。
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

	// 支持裸 IP 字面量（自动补 http://），严格拒绝带 zone 的 IPv6（M5）。
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		if ip.Zone() != "" {
			return nil, netip.Addr{}, fmt.Errorf("%w: IPv6 zone identifier is forbidden", ErrInvalidAddress)
		}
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
	if strings.Contains(u.Host, "%") {
		return nil, netip.Addr{}, fmt.Errorf("%w: IPv6 zone identifier is forbidden", ErrInvalidAddress)
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return nil, netip.Addr{}, fmt.Errorf("%w: host must be an IP literal, not a domain name", ErrInvalidAddress)
	}
	if ip.Zone() != "" {
		return nil, netip.Addr{}, fmt.Errorf("%w: IPv6 zone identifier is forbidden", ErrInvalidAddress)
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
	if !ip.IsValid() || ip.Zone() != "" {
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

// ValidateRequestTarget 严格校验单次光猫 HTTP 请求的方法、路径与查询参数是否在白名单内（M5 D7 / S7）。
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
			// GET /（入口页识别固件代际与令牌）或 POST /（经典 .gch 登录表单）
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
		// S7：与 qa.md 清单一致，收紧为仅允许 POST。
		if m != http.MethodPost {
			return fmt.Errorf("%w: /logout.gch only allows POST", ErrEndpointNotAllowed)
		}
		if u.RawQuery != "" {
			return fmt.Errorf("%w: /logout.gch forbids query parameters", ErrEndpointNotAllowed)
		}
		return nil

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

type clientResponse struct {
	StatusCode  int
	Body        []byte
	FinalURL    *url.URL
	Redirected  bool
	SetCookies  []*http.Cookie
	ContentType string
}

// formEncoder 抽象 application/x-www-form-urlencoded 表单编码（同时兼容 url.Values 与按 DOM 顺序排列的 orderedForm）。
type formEncoder interface {
	Encode() string
}

type formField struct {
	Key   string
	Value string
}

// orderedForm 严格按字段声明顺序编码表单，避免 url.Values.Encode() 字母序重排影响老式光猫解析（review-ont-3 #1）。
type orderedForm []formField

func (f orderedForm) Encode() string {
	var b strings.Builder
	for i, field := range f {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape(field.Key))
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(field.Value))
	}
	return b.String()
}

// whitelistedClient 是包内私有的光猫白名单 HTTP 客户端（M8 AST 守卫确保所有 HTTP 调用仅通过本客户端发出）。
type whitelistedClient struct {
	baseURL       *url.URL
	targetIP      netip.Addr
	httpClient    *http.Client
	allowLoopback bool
	captureDir    string

	mu         sync.Mutex
	reqBudget  int
	reqCount   int
	captureSeq int
	stats      map[string]*adapter.EndpointCallStat
}

func newWhitelistedClient(
	netMgr *netx.Manager,
	rawAddress string,
	timeout time.Duration,
	ifaceName string,
	allowLoopbackForTest bool,
	insecureSkipVerify bool,
	maxRequests int,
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
	if maxRequests <= 0 {
		maxRequests = defaultMaxSessionRequests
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
		reqBudget:     maxRequests,
		stats:         make(map[string]*adapter.EndpointCallStat),
	}, nil
}

func isLogoutTarget(method, pathWithQuery string) bool {
	if !strings.EqualFold(method, http.MethodPost) {
		return false
	}
	return pathWithQuery == "/?_type=loginData&_tag=logout_entry" || pathWithQuery == "/logout.gch"
}

func (c *whitelistedClient) reserveBudget(isLogout bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	limit := c.reqBudget
	if !isLogout && limit > 1 {
		// 始终为登出预留 1 个请求额度，保证总请求数不超上限且登出可执行。
		limit--
	}
	if c.reqCount >= limit {
		return fmt.Errorf("%w: limit %d reached", ErrRequestBudgetExceeded, c.reqBudget)
	}
	c.reqCount++
	return nil
}

func (c *whitelistedClient) recordStat(method, target string, statusCode int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := method + " " + target
	st, ok := c.stats[key]
	if !ok {
		st = &adapter.EndpointCallStat{
			Method: method,
			Target: target,
		}
		c.stats[key] = st
	}
	st.Count++
	st.StatusCode = statusCode
}

func (c *whitelistedClient) endpointStats() []adapter.EndpointCallStat {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.stats) == 0 {
		return nil
	}
	out := make([]adapter.EndpointCallStat, 0, len(c.stats))
	for _, st := range c.stats {
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		return out[i].Method < out[j].Method
	})
	return out
}

func (c *whitelistedClient) hasSessionCookie(respCookies []*http.Cookie) bool {
	check := func(list []*http.Cookie) bool {
		for _, ck := range list {
			if ck == nil {
				continue
			}
			name := strings.TrimSpace(ck.Name)
			val := strings.TrimSpace(ck.Value)
			if name == "" || val == "" || strings.EqualFold(val, "deleted") || val == "0" {
				continue
			}
			if strings.EqualFold(name, "_TESTCOOKIESUPPORT") {
				continue
			}
			if ck.MaxAge < 0 {
				continue
			}
			return true
		}
		return false
	}
	if check(respCookies) {
		return true
	}
	if c.httpClient != nil && c.httpClient.Jar != nil {
		return check(c.httpClient.Jar.Cookies(c.baseURL))
	}
	return false
}

func (c *whitelistedClient) originHeader() string {
	if c == nil || c.baseURL == nil {
		return ""
	}
	return c.baseURL.Scheme + "://" + c.baseURL.Host
}

func (c *whitelistedClient) refererHeader(pathWithQuery string) string {
	if c == nil || c.baseURL == nil {
		return ""
	}
	p := strings.TrimSpace(pathWithQuery)
	if p == "" {
		p = "/"
	}
	ref, err := url.Parse(p)
	if err != nil {
		return c.originHeader() + "/"
	}
	return c.baseURL.ResolveReference(ref).String()
}

func (c *whitelistedClient) do(ctx context.Context, method, pathWithQuery string, form formEncoder, extraHeaders map[string]string) (*clientResponse, error) {
	if err := ValidateRequestTarget(method, pathWithQuery); err != nil {
		return nil, err
	}
	if err := c.reserveBudget(isLogoutTarget(method, pathWithQuery)); err != nil {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "ONT per-session request budget exceeded"}
	}

	ref, err := url.Parse(pathWithQuery)
	if err != nil {
		return nil, ErrEndpointNotAllowed
	}
	fullURL := c.baseURL.ResolveReference(ref)

	// D7：最终 req.URL 发出前再次校验同源与白名单端点，防止任何拼接绕过。
	if !sameOrigin(c.baseURL, fullURL) {
		return nil, ErrCrossHostRedirect
	}
	finalTarget := fullURL.EscapedPath()
	if finalTarget == "" {
		finalTarget = "/"
	}
	if fullURL.RawQuery != "" {
		finalTarget += "?" + fullURL.RawQuery
	}
	if err := ValidateRequestTarget(method, finalTarget); err != nil {
		return nil, err
	}

	var (
		hasForm bool
		encoded string
	)
	if form != nil {
		switch v := form.(type) {
		case url.Values:
			if v != nil {
				hasForm = true
				encoded = v.Encode()
			}
		case orderedForm:
			if v != nil {
				hasForm = true
				encoded = v.Encode()
			}
		default:
			hasForm = true
			encoded = form.Encode()
		}
	}

	var body io.Reader
	if hasForm {
		body = strings.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL.String(), body)
	if err != nil {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnreachable, Message: "failed to construct ONT request"}
	}
	req.Header.Set("User-Agent", "ohmynet/1.0")
	req.Header.Set("Accept", "text/xml, application/xml, text/html, */*")
	if hasForm {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	// review-ont-3 #1：POST 请求默认附带同源 Origin 与 Referer（ZTE cspd/mini_httpd 对 POST 执行同源 Referer CSRF 校验）。
	if strings.EqualFold(method, http.MethodPost) {
		if origin := c.originHeader(); origin != "" {
			req.Header.Set("Origin", origin)
		}
		if referer := c.refererHeader("/"); referer != "" {
			req.Header.Set("Referer", referer)
		}
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.recordStat(method, finalTarget, 0)
		if errors.Is(err, ErrCrossHostRedirect) || errors.Is(err, ErrEndpointNotAllowed) {
			return nil, err
		}
		// 绝不把底层可能带 URL/凭据/Cookie 的原始错误透传出去
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnreachable, Message: "ONT HTTP request failed"}
	}
	defer func() { _ = resp.Body.Close() }()

	c.recordStat(method, finalTarget, resp.StatusCode)

	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryRateLimited, Message: "ONT rate limited request"}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT rejected credentials or session"}
	}

	data, rErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if rErr != nil {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnreachable, Message: "failed to read ONT response"}
	}
	if len(data) > maxResponseBytes {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "ONT response exceeded 256 KiB limit"}
	}

	finalURL := fullURL
	redirected := false
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL
		redirected = finalURL.String() != fullURL.String()
	}

	respCookies := resp.Cookies()
	if c.captureDir != "" {
		hasSessionCookie := c.hasSessionCookie(respCookies)
		hasLocationHeader := strings.TrimSpace(resp.Header.Get("Location")) != "" || redirected
		c.writeScrubbedCapture(method, finalTarget, resp.StatusCode, resp.Header.Get("Content-Type"), redirected, hasSessionCookie, len(respCookies), hasLocationHeader, data)
	}

	return &clientResponse{
		StatusCode:  resp.StatusCode,
		Body:        data,
		FinalURL:    finalURL,
		Redirected:  redirected,
		SetCookies:  respCookies,
		ContentType: resp.Header.Get("Content-Type"),
	}, nil
}

// writeScrubbedCapture 按 qa.md A1 #3 与 A2/A3 将光猫响应体先在内存中脱敏再以 0600 写入本地临时目录（0700）。
// 仅记录布尔与计数诊断元信息，绝不记录请求体、凭据、Cookie 名/值、Location URL 或 Set-Cookie 头。
func (c *whitelistedClient) writeScrubbedCapture(method, target string, statusCode int, contentType string, redirected, hasSessionCookie bool, setCookieCount int, hasLocationHeader bool, rawBody []byte) {
	dir := strings.TrimSpace(c.captureDir)
	if dir == "" {
		return
	}
	c.mu.Lock()
	c.captureSeq++
	seq := c.captureSeq
	c.mu.Unlock()

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	_ = os.Chmod(dir, 0o700)

	var safeName strings.Builder
	for _, r := range target {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			safeName.WriteRune(r)
		} else {
			safeName.WriteByte('_')
		}
	}
	namePart := strings.Trim(safeName.String(), "_")
	if namePart == "" {
		namePart = "root"
	}
	if len(namePart) > 64 {
		namePart = namePart[:64]
	}

	ts := time.Now().UTC().Format("20060102T150405Z")
	filePath := filepath.Join(dir, fmt.Sprintf("%s_%02d_%s_%s.txt", ts, seq, strings.ToUpper(method), namePart))

	signals := inspectCaptureBody(rawBody)
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "status: %d\nmethod: %s\ntarget: %s\ncontent-type: %s\nredirected: %v\nhas_session_cookie: %v\nresponse_set_cookie_count: %d\nhas_location_header: %v\nhas_frameset_or_iframe: %v\nhas_frm_password: %v\nhas_frm_logintoken: %v\nhas_err_info_text: %v\n---\n",
		statusCode,
		strings.ToUpper(method),
		target,
		strings.TrimSpace(contentType),
		redirected,
		hasSessionCookie,
		setCookieCount,
		hasLocationHeader,
		signals.HasFramesetOrIframe,
		signals.HasFrmPassword,
		signals.HasFrmLogintoken,
		signals.HasErrInfoText,
	)
	buf.Write(ScrubCaptureBytes(rawBody))

	if err := os.WriteFile(filePath, buf.Bytes(), 0o600); err == nil {
		_ = os.Chmod(filePath, 0o600)
	}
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
