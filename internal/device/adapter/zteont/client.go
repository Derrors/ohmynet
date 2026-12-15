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
	// ErrCrossHostRedirect 表示光猫返回了指向其他主机/端口或非法源的重定向（M5 D7）。
	ErrCrossHostRedirect = errors.New("ONT cross-host redirect is forbidden")
	// ErrDisallowedSameOriginRedirect 表示光猫返回了指向同源但不在只读白名单内路径的重定向（qa.md A4 #2，归类为 unsupported_firmware）。
	ErrDisallowedSameOriginRedirect = errors.New("ONT same-origin redirect to non-whitelisted path is forbidden")
	// ErrRequestBudgetExceeded 表示单次光猫会话请求数达到安全上限（qa.md A1 #5）。
	ErrRequestBudgetExceeded = errors.New("ONT per-session request budget exceeded")
)

// categorizedError 同时携带包内 sentinel 错误与标准 AdapterError，便于 errors.Is 与 adapter.ErrorCategory 同时生效。
type categorizedError struct {
	sentinel error
	adapter  *adapter.AdapterError
}

func (e *categorizedError) Error() string {
	if e == nil || e.adapter == nil {
		return ""
	}
	return e.adapter.Error()
}

func (e *categorizedError) Unwrap() []error {
	if e == nil {
		return nil
	}
	return []error{e.sentinel, e.adapter}
}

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

// allowedGCHNextPages 仅允许读取经典 ZTE .gch（/login.gch）状态页（绝不含 WLAN、备份、升级、重启或命令执行页）。
var allowedGCHNextPages = map[string]bool{
	"status_dev_info_t.gch":      true,
	"pon_status_link_info_t.gch": true,
	"pon_optical_info_t.gch":     true,
	"eth_wan_if_t.gch":           true,
	"pon_wan_if_t.gch":           true,
	"status_wan_if_t.gch":        true,
}

// allowedTemplateGCHNextPages 限定进入 /template.gch 后允许访问的 3 个只读状态子页（qa.md A6 #1）：
// 仅允许 PON 光功率、IPv4 WAN 与 IPv6 WAN；禁止 status_dev_info_t.gch 及一切配置类页面。
var allowedTemplateGCHNextPages = map[string]bool{
	"pon_status_link_info_t.gch":       true,
	"status_ethwan_if_t.gch":           true,
	"status_wanstatu_ipv6wansta_t.gch": true,
}

// allowedGCHLoginFormKeys 限定经典 .gch（含运营商定制 POST / 与 /login.gch）登录表单允许提交的字段集合（review-ont-5 #1）。
var allowedGCHLoginFormKeys = map[string]bool{
	"Frm_Logintoken":      true,
	"Frm_Loginchecktoken": true,
	"_cu_url":             true,
	"Right":               true,
	"Username":            true,
	"UserRandomNum":       true,
	"Password":            true,
	"action":              true,
	"accountType":         true,
}

// allowedLuaLoginFormKeys 限定 Lua/XML 登录表单允许提交的字段集合。
var allowedLuaLoginFormKeys = map[string]bool{
	"action":         true,
	"Username":       true,
	"Password":       true,
	"Frm_Logintoken": true,
	"_sessionTOKEN":  true,
}

// allowedLuaLogoutFormKeys 限定 Lua/XML 登出表单允许提交的字段集合。
var allowedLuaLogoutFormKeys = map[string]bool{
	"action":        true,
	"_sessionTOKEN": true,
}

const (
	// gchRootLogoutFormEncoded 为运营商定制 .gch 根路径登出固定表单载荷（review-ont-5 #1）。
	gchRootLogoutFormEncoded = "logout=1&menuSucc="
	// gchStatusMenuFormEncoded 为只读「状态」一级菜单导航固定表单载荷（review-ont-5 #2，仅允许 status）。
	gchStatusMenuFormEncoded = "logout=&menuSucc=status"
)

func gchRootLogoutForm() orderedForm {
	return orderedForm{
		{Key: "logout", Value: "1"},
		{Key: "menuSucc", Value: ""},
	}
}

func gchStatusMenuForm() orderedForm {
	return orderedForm{
		{Key: "logout", Value: ""},
		{Key: "menuSucc", Value: "status"},
	}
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

	case "/menu.gch":
		// review-ont-5 #2：仅允许 POST，且 ValidatePostForm 进一步严格锁定为 logout=&menuSucc=status。
		if m != http.MethodPost {
			return fmt.Errorf("%w: /menu.gch only allows POST", ErrEndpointNotAllowed)
		}
		if u.RawQuery != "" {
			return fmt.Errorf("%w: /menu.gch forbids query parameters", ErrEndpointNotAllowed)
		}
		return nil

	case "/getpage.gch":
		if m != http.MethodGet {
			return fmt.Errorf("%w: /getpage.gch only allows GET", ErrEndpointNotAllowed)
		}
		pid := q.Get("pid")
		nextPage := q.Get("nextpage")
		if len(q) != 2 || len(q["pid"]) != 1 || len(q["nextpage"]) != 1 || pid != "1002" || !allowedGCHNextPages[nextPage] {
			return fmt.Errorf("%w: /getpage.gch target is not in read-only status whitelist", ErrEndpointNotAllowed)
		}
		return nil

	default:
		return fmt.Errorf("%w: path %q is not in whitelist", ErrEndpointNotAllowed, u.Path)
	}
}

// ValidatePostForm 按表单内容严格校验所有 POST 端点（review-ont-5 #1/#2）：
//   - POST /（无 query）：仅允许登出固定表单 `logout=1&menuSucc=`，或 `action=login` 的白名单登录表单（禁止 restartplug 等写操作）；
//   - POST /menu.gch：仅允许固定表单 `logout=&menuSucc=status`（拒绝 network/security/manager/Register 等其他任何值）；
//   - POST /login.gch：仅允许 `action=login` 的白名单登录表单；
//   - POST /logout.gch：仅允许 `logout=1`；
//   - POST /?_type=loginData&_tag=login_entry|logout_entry：仅允许对应登录/登出白名单字段。
func ValidatePostForm(pathWithQuery, encodedForm string) error {
	if err := ValidateRequestTarget(http.MethodPost, pathWithQuery); err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(pathWithQuery))
	if err != nil {
		return ErrEndpointNotAllowed
	}
	switch u.Path {
	case "/":
		if u.RawQuery == "" {
			if encodedForm == gchRootLogoutFormEncoded {
				return nil
			}
			return validateGCHLoginForm(encodedForm)
		}
		q := u.Query()
		if q.Get("_type") == "loginData" {
			switch q.Get("_tag") {
			case "login_entry":
				return validateStrictFormKeys(encodedForm, allowedLuaLoginFormKeys, "action", "login", true)
			case "logout_entry":
				return validateStrictFormKeys(encodedForm, allowedLuaLogoutFormKeys, "action", "logout", false)
			}
		}
		return fmt.Errorf("%w: POST form not allowed for %q", ErrEndpointNotAllowed, u.Path)

	case "/menu.gch":
		if encodedForm != gchStatusMenuFormEncoded {
			return fmt.Errorf("%w: POST /menu.gch only allows fixed status menu payload", ErrEndpointNotAllowed)
		}
		return nil

	case "/login.gch":
		return validateGCHLoginForm(encodedForm)

	case "/logout.gch":
		if encodedForm != "logout=1" {
			return fmt.Errorf("%w: POST /logout.gch only allows logout=1", ErrEndpointNotAllowed)
		}
		return nil

	default:
		return fmt.Errorf("%w: POST form not allowed for %q", ErrEndpointNotAllowed, u.Path)
	}
}

func validateGCHLoginForm(encodedForm string) error {
	vals, err := parseStrictFormPairs(encodedForm)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrEndpointNotAllowed, err)
	}
	for k := range vals {
		if !allowedGCHLoginFormKeys[k] {
			return fmt.Errorf("%w: forbidden login form field %q", ErrEndpointNotAllowed, k)
		}
	}
	if vals["action"] != "login" {
		return fmt.Errorf("%w: login form requires action=login", ErrEndpointNotAllowed)
	}
	if _, hasPwd := vals["Password"]; !hasPwd {
		return fmt.Errorf("%w: login form missing Password field", ErrEndpointNotAllowed)
	}
	if v, ok := vals["_cu_url"]; ok && v != "" && v != "0" && v != "1" {
		return fmt.Errorf("%w: invalid _cu_url value", ErrEndpointNotAllowed)
	}
	if v, ok := vals["Right"]; ok && v != "" && v != "1" && v != "2" {
		return fmt.Errorf("%w: invalid Right value", ErrEndpointNotAllowed)
	}
	if v, ok := vals["accountType"]; ok && v != "" && v != "adm" && v != "oth" {
		return fmt.Errorf("%w: invalid accountType value", ErrEndpointNotAllowed)
	}
	return nil
}

func validateStrictFormKeys(encodedForm string, allowed map[string]bool, reqKey, reqVal string, requirePassword bool) error {
	vals, err := parseStrictFormPairs(encodedForm)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrEndpointNotAllowed, err)
	}
	for k := range vals {
		if !allowed[k] {
			return fmt.Errorf("%w: forbidden form field %q", ErrEndpointNotAllowed, k)
		}
	}
	if reqKey != "" && vals[reqKey] != reqVal {
		return fmt.Errorf("%w: form field %q must equal %q", ErrEndpointNotAllowed, reqKey, reqVal)
	}
	if requirePassword {
		if _, ok := vals["Password"]; !ok {
			return fmt.Errorf("%w: login form missing Password field", ErrEndpointNotAllowed)
		}
	}
	return nil
}

func parseStrictFormPairs(encodedForm string) (map[string]string, error) {
	if encodedForm == "" {
		return nil, errors.New("empty POST form body")
	}
	parts := strings.Split(encodedForm, "&")
	out := make(map[string]string, len(parts))
	for _, part := range parts {
		if part == "" {
			return nil, errors.New("empty form pair")
		}
		kRaw, vRaw, hasEq := strings.Cut(part, "=")
		if !hasEq || kRaw == "" {
			return nil, errors.New("malformed form pair")
		}
		k, err := url.QueryUnescape(kRaw)
		if err != nil || k == "" {
			return nil, errors.New("invalid form key encoding")
		}
		v, err := url.QueryUnescape(vRaw)
		if err != nil {
			return nil, errors.New("invalid form value encoding")
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("duplicate form key %q", k)
		}
		out[k] = v
	}
	return out, nil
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

type logoutReqContextKey struct{}

func isLogoutRequest(req *http.Request) bool {
	if req == nil {
		return false
	}
	v, _ := req.Context().Value(logoutReqContextKey{}).(bool)
	return v
}

// isExactTemplateFrameTarget 按 qa.md A5 #1 严格校验是否为无 query、无 fragment、无路径穿越的 GET /template.gch。
func isExactTemplateFrameTarget(method, rawTarget string) bool {
	if !strings.EqualFold(strings.TrimSpace(method), http.MethodGet) {
		return false
	}
	return strings.TrimSpace(rawTarget) == "/template.gch"
}

// parseExactGCHGetpageTarget 按 qa.md A6 #1 严格校验是否为 GET /getpage.gch?pid=1002&nextpage=<file>（仅允许这两个单值参数，禁止路径穿越/fragment）。
func parseExactGCHGetpageTarget(method, rawTarget string) (string, bool) {
	if !strings.EqualFold(strings.TrimSpace(method), http.MethodGet) {
		return "", false
	}
	raw := strings.TrimSpace(rawTarget)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return "", false
	}
	lowerRaw := strings.ToLower(raw)
	if strings.Contains(lowerRaw, "..") || strings.Contains(lowerRaw, "%2e") || strings.Contains(lowerRaw, "%2f") || strings.Contains(lowerRaw, `\`) || strings.Contains(raw, "#") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Fragment != "" || u.Path != "/getpage.gch" {
		return "", false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) != 2 || len(q["pid"]) != 1 || len(q["nextpage"]) != 1 || q.Get("pid") != "1002" {
		return "", false
	}
	np := q.Get("nextpage")
	if np == "" {
		return "", false
	}
	return np, true
}

// whitelistedClient 是包内私有的光猫白名单 HTTP 客户端（M8 AST 守卫确保所有 HTTP 调用仅通过本客户端发出）。
type whitelistedClient struct {
	baseURL       *url.URL
	targetIP      netip.Addr
	httpClient    *http.Client
	allowLoopback bool
	captureDir    string

	mu                   sync.Mutex
	reqBudget            int
	reqCount             int
	captureSeq           int
	authenticated        bool
	portalMenuSession    bool // 登录后返回一级门户菜单页时由 do() 内部置位
	enteredMenuDirect200 bool // POST /menu.gch 直接返回 200（未跳 /unicom.html）时由 do() 内部置位
	enteredUnicomFrame   bool // qa.md A5 #1：仅由 do() 在本次会话成功完成 POST /menu.gch -> 302 -> GET /unicom.html (200) 后内部置位，绝不暴露给调用方传参
	enteredTemplateFrame bool // qa.md A6 #1：仅由 do() 在本次会话成功完成 GET /template.gch (200) 后内部置位，登出时清除
	lastRefererPath      string
	stats                map[string]*adapter.EndpointCallStat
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

	wc := &whitelistedClient{
		baseURL:       baseURL,
		targetIP:      targetIP,
		allowLoopback: allowLoopbackForTest,
		reqBudget:     maxRequests,
		stats:         make(map[string]*adapter.EndpointCallStat),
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
			// qa.md A5 #3：登出 POST 收到 3xx 时不再跟进，视为登出已提交并交由调用侧记录无值诊断头。
			if len(via) > 0 && isLogoutRequest(via[0]) {
				return http.ErrUseLastResponse
			}
			if !sameOrigin(baseURL, req.URL) {
				return ErrCrossHostRedirect
			}
			if len(via) >= 2 {
				return ErrDisallowedSameOriginRedirect
			}
			target := req.URL.EscapedPath()
			if target == "" {
				target = "/"
			}
			if req.URL.RawQuery != "" {
				target += "?" + req.URL.RawQuery
			}
			menuUnicomHop := isAllowedMenuUnicomRedirect(req, via)
			if !menuUnicomHop {
				if err := ValidateRequestTarget(req.Method, target); err != nil {
					return ErrDisallowedSameOriginRedirect
				}
			}
			if err := wc.reserveBudget(false); err != nil {
				return err
			}
			if len(via) > 0 && via[len(via)-1] != nil && via[len(via)-1].URL != nil {
				prev := via[len(via)-1]
				prevTarget := prev.URL.EscapedPath()
				if prevTarget == "" {
					prevTarget = "/"
				}
				if prev.URL.RawQuery != "" {
					prevTarget += "?" + prev.URL.RawQuery
				}
				statusCode := 0
				if req.Response != nil {
					statusCode = req.Response.StatusCode
				}
				wc.recordStat(prev.Method, prevTarget, statusCode)
			}
			if menuUnicomHop {
				if ref := wc.refererHeader("/menu.gch"); ref != "" {
					req.Header.Set("Referer", ref)
				}
			}
			return nil
		},
	})
	httpCli.Jar = jar
	wc.httpClient = httpCli

	return wc, nil
}

// isAllowedMenuUnicomRedirect 按 qa.md A4 #1 严格校验：仅当 POST /menu.gch 返回同源 HTTP 302 且
// Location 恰好为 /unicom.html（不带任何 query 或 fragment）时才允许跟进 GET /unicom.html；
// 不允许单独直接 GET /unicom.html，也不允许从其他来源或非 302 跳转到 /unicom.html。
func isAllowedMenuUnicomRedirect(req *http.Request, via []*http.Request) bool {
	if len(via) != 1 || req == nil || req.Response == nil {
		return false
	}
	if req.Response.StatusCode != http.StatusFound {
		return false
	}
	prev := via[0]
	if prev == nil || !strings.EqualFold(prev.Method, http.MethodPost) || prev.URL == nil {
		return false
	}
	if prev.URL.EscapedPath() != "/menu.gch" || prev.URL.RawQuery != "" {
		return false
	}
	if !strings.EqualFold(req.Method, http.MethodGet) || req.URL == nil {
		return false
	}
	if req.URL.EscapedPath() != "/unicom.html" || req.URL.RawQuery != "" || req.URL.Fragment != "" {
		return false
	}
	rawLoc := strings.TrimSpace(req.Response.Header.Get("Location"))
	if rawLoc == "" || strings.ContainsAny(rawLoc, "?#") {
		return false
	}
	return true
}

func isLogoutTarget(method, pathWithQuery, encodedForm string) bool {
	if !strings.EqualFold(method, http.MethodPost) {
		return false
	}
	if pathWithQuery == "/?_type=loginData&_tag=logout_entry" || pathWithQuery == "/logout.gch" {
		return true
	}
	return pathWithQuery == "/" && encodedForm == gchRootLogoutFormEncoded
}

func (c *whitelistedClient) setAuthenticated(refererPath string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.authenticated = true
	if strings.TrimSpace(refererPath) != "" {
		c.lastRefererPath = strings.TrimSpace(refererPath)
	} else if c.lastRefererPath == "" {
		c.lastRefererPath = "/"
	}
}

func (c *whitelistedClient) authReferer() (bool, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.authenticated {
		return false, ""
	}
	if c.lastRefererPath != "" {
		return true, c.lastRefererPath
	}
	return true, "/"
}

func (c *whitelistedClient) isAuthenticated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.authenticated
}

func (c *whitelistedClient) isPortalMenuSession() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.portalMenuSession
}

func (c *whitelistedClient) hasEnteredMenuDirect200() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.enteredMenuDirect200
}

func (c *whitelistedClient) hasEnteredUnicomFrame() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.enteredUnicomFrame
}

func (c *whitelistedClient) hasEnteredTemplateFrame() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.enteredTemplateFrame
}

func (c *whitelistedClient) clearSessionState() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.authenticated = false
	c.portalMenuSession = false
	c.enteredMenuDirect200 = false
	c.enteredUnicomFrame = false
	c.enteredTemplateFrame = false
	c.lastRefererPath = ""
}

func stopReasonForRedirectErr(err error) string {
	switch {
	case errors.Is(err, ErrCrossHostRedirect):
		return "cross_host"
	case errors.Is(err, ErrDisallowedSameOriginRedirect):
		return "disallowed_same_origin"
	case errors.Is(err, ErrRequestBudgetExceeded):
		return "budget_exceeded"
	default:
		return "redirect_error"
	}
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

// knownSessionCookieNames 限定光猫只读适配器认可的会话 Cookie 名（小写比对），
// 排除 LoginErrCnt、_TESTCOOKIESUPPORT 等非会话辅助 Cookie，防止失败登录误判为已建会话。
var knownSessionCookieNames = map[string]bool{
	"sid":        true,
	"gchsid":     true,
	"sessionid":  true,
	"sessid":     true,
	"jsessionid": true,
	"phpsessid":  true,
}

func isValidSessionCookie(ck *http.Cookie) (string, string, bool) {
	if ck == nil {
		return "", "", false
	}
	name := strings.TrimSpace(ck.Name)
	val := strings.TrimSpace(ck.Value)
	if name == "" || val == "" || strings.EqualFold(val, "deleted") || val == "0" {
		return "", "", false
	}
	lowerName := strings.ToLower(name)
	if !knownSessionCookieNames[lowerName] {
		return "", "", false
	}
	if ck.MaxAge < 0 {
		return "", "", false
	}
	return lowerName, val, true
}

func (c *whitelistedClient) snapshotSessionCookies() map[string]string {
	out := make(map[string]string)
	if c == nil || c.httpClient == nil || c.httpClient.Jar == nil || c.baseURL == nil {
		return out
	}
	for _, ck := range c.httpClient.Jar.Cookies(c.baseURL) {
		if key, val, ok := isValidSessionCookie(ck); ok {
			out[key] = val
		}
	}
	return out
}

// hasNewOrChangedSessionCookie 仅在登录 POST 响应（含跟随的同源重定向跳写入 jar）新下发了有效会话 Cookie，
// 或使已有会话 Cookie 的值相对登录前快照发生变化时返回 true，防止登录前匿名 Cookie 被误判为登录已确认。
func (c *whitelistedClient) hasNewOrChangedSessionCookie(before map[string]string, respCookies []*http.Cookie) bool {
	hasChanged := func(list []*http.Cookie) bool {
		for _, ck := range list {
			key, val, ok := isValidSessionCookie(ck)
			if !ok {
				continue
			}
			if prev, existed := before[key]; !existed || prev != val {
				return true
			}
		}
		return false
	}
	if hasChanged(respCookies) {
		return true
	}
	if c != nil && c.httpClient != nil && c.httpClient.Jar != nil && c.baseURL != nil {
		return hasChanged(c.httpClient.Jar.Cookies(c.baseURL))
	}
	return false
}

func (c *whitelistedClient) hasSessionCookie(respCookies []*http.Cookie) bool {
	check := func(list []*http.Cookie) bool {
		for _, ck := range list {
			if _, _, ok := isValidSessionCookie(ck); ok {
				return true
			}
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
	isTemplateFrameReq := isExactTemplateFrameTarget(method, pathWithQuery)
	getpageNextPage, isGetpageReq := parseExactGCHGetpageTarget(method, pathWithQuery)
	requireTemplateReferer := false

	switch {
	case isTemplateFrameReq:
		// qa.md A5 #1-#2：/template.gch 仅在本次会话已由客户端内部完成 POST /menu.gch -> 302 -> GET /unicom.html 后允许请求。
		if !c.hasEnteredUnicomFrame() {
			return nil, fmt.Errorf("%w: /template.gch requires prior menu.gch -> 302 -> /unicom.html in this session", ErrEndpointNotAllowed)
		}
	case isGetpageReq:
		// qa.md A6 #1：精确门控 /getpage.gch?pid=1002&nextpage=<file> 的会话顺序与允许清单。
		if c.hasEnteredTemplateFrame() {
			if !allowedTemplateGCHNextPages[getpageNextPage] {
				return nil, fmt.Errorf("%w: /getpage.gch nextpage %q is not in A6 template status whitelist", ErrEndpointNotAllowed, getpageNextPage)
			}
			requireTemplateReferer = true
		} else {
			if !c.isAuthenticated() {
				return nil, fmt.Errorf("%w: /getpage.gch requires authenticated session", ErrEndpointNotAllowed)
			}
			if c.hasEnteredUnicomFrame() || (c.isPortalMenuSession() && !c.hasEnteredMenuDirect200()) {
				return nil, fmt.Errorf("%w: /getpage.gch requires entering /template.gch first in this session", ErrEndpointNotAllowed)
			}
			if !allowedGCHNextPages[getpageNextPage] {
				return nil, fmt.Errorf("%w: /getpage.gch nextpage %q requires entering /template.gch first", ErrEndpointNotAllowed, getpageNextPage)
			}
		}
	default:
		if err := ValidateRequestTarget(method, pathWithQuery); err != nil {
			return nil, err
		}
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

	// review-ont-5 #1/#2：对所有 POST 端点按表单内容严格校验（区分 POST / 登录与登出，锁定 POST /menu.gch 仅允许 status）。
	if strings.EqualFold(method, http.MethodPost) {
		if err := ValidatePostForm(pathWithQuery, encoded); err != nil {
			return nil, err
		}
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
	switch {
	case isTemplateFrameReq:
		if finalTarget != "/template.gch" || fullURL.RawQuery != "" || fullURL.Fragment != "" || !c.hasEnteredUnicomFrame() {
			return nil, fmt.Errorf("%w: /template.gch target validation failed", ErrEndpointNotAllowed)
		}
	case isGetpageReq:
		finalNext, ok := parseExactGCHGetpageTarget(method, finalTarget)
		if !ok || fullURL.Fragment != "" || finalNext != getpageNextPage {
			return nil, fmt.Errorf("%w: /getpage.gch target validation failed", ErrEndpointNotAllowed)
		}
		if requireTemplateReferer {
			if !c.hasEnteredTemplateFrame() || !allowedTemplateGCHNextPages[finalNext] {
				return nil, fmt.Errorf("%w: /getpage.gch template-gated target validation failed", ErrEndpointNotAllowed)
			}
		} else if !allowedGCHNextPages[finalNext] {
			return nil, fmt.Errorf("%w: /getpage.gch classic target validation failed", ErrEndpointNotAllowed)
		}
	default:
		if err := ValidateRequestTarget(method, finalTarget); err != nil {
			return nil, err
		}
	}
	if strings.EqualFold(method, http.MethodPost) {
		if err := ValidatePostForm(finalTarget, encoded); err != nil {
			return nil, err
		}
	}

	isLogout := isLogoutTarget(method, finalTarget, encoded)
	statTarget := finalTarget
	if strings.EqualFold(method, http.MethodPost) && finalTarget == "/" && encoded == gchRootLogoutFormEncoded {
		statTarget = "/ [logout]"
	}

	var body io.Reader
	if hasForm {
		body = strings.NewReader(encoded)
	}
	reqCtx := ctx
	if isLogout {
		reqCtx = context.WithValue(ctx, logoutReqContextKey{}, true)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, fullURL.String(), body)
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
	} else if strings.EqualFold(method, http.MethodGet) {
		if isTemplateFrameReq {
			// qa.md A5 #1：GET /template.gch 必须带同源 Referer: .../unicom.html。
			if referer := c.refererHeader("/unicom.html"); referer != "" {
				req.Header.Set("Referer", referer)
			}
		} else if requireTemplateReferer {
			// qa.md A6 #1：template.gch 子页默认附带同源 Referer: <origin>/template.gch。
			if referer := c.refererHeader("/template.gch"); referer != "" {
				req.Header.Set("Referer", referer)
			}
		} else if authed, refPath := c.authReferer(); authed {
			// review-ont-5 #3：已登录状态下的 GET 默认附带同源 Referer。
			if referer := c.refererHeader(refPath); referer != "" {
				req.Header.Set("Referer", referer)
			}
		}
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	// qa.md A5 #1 & A6 #1：最终发送前强制校验 Referer（防止调用方覆盖或清空）。
	if isTemplateFrameReq {
		wantRef := c.refererHeader("/unicom.html")
		if wantRef == "" || req.Header.Get("Referer") != wantRef {
			return nil, fmt.Errorf("%w: /template.gch requires same-origin Referer /unicom.html", ErrEndpointNotAllowed)
		}
	}
	if requireTemplateReferer {
		wantRef := c.refererHeader("/template.gch")
		if wantRef == "" || req.Header.Get("Referer") != wantRef {
			return nil, fmt.Errorf("%w: /getpage.gch requires same-origin Referer /template.gch", ErrEndpointNotAllowed)
		}
	}

	if err := c.reserveBudget(isLogout); err != nil {
		return nil, &categorizedError{
			sentinel: ErrRequestBudgetExceeded,
			adapter:  &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "ONT per-session request budget exceeded"},
		}
	}
	if isLogout {
		// 登出发出即清除本地会话状态（防止登出后再调用 /template.gch）。
		c.clearSessionState()
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if resp != nil && resp.Body != nil {
			defer func() { _ = resp.Body.Close() }()
		}
		statusCode := 0
		stoppedMethod := method
		stoppedTarget := finalTarget
		stoppedStatTarget := statTarget
		if resp != nil {
			statusCode = resp.StatusCode
			if resp.Request != nil && resp.Request.URL != nil {
				rm := resp.Request.Method
				rt := resp.Request.URL.EscapedPath()
				if rt == "" {
					rt = "/"
				}
				if resp.Request.URL.RawQuery != "" {
					rt += "?" + resp.Request.URL.RawQuery
				}
				if rm != "" && (rm != method || rt != finalTarget) {
					stoppedMethod = rm
					stoppedTarget = rt
					stoppedStatTarget = rt
				}
			}
		}
		c.recordStat(stoppedMethod, stoppedStatTarget, statusCode)
		// qa.md A5 #3：所有被中止的重定向（包括跨主机、非白名单同源及预算用尽）统一落盘无值 0600 诊断头。
		if resp != nil && resp.StatusCode >= 300 && resp.StatusCode < 400 && c.captureDir != "" {
			c.writeBlockedRedirectCapture(stoppedMethod, stoppedTarget, resp, stopReasonForRedirectErr(err))
		}
		if errors.Is(err, ErrDisallowedSameOriginRedirect) {
			return nil, &categorizedError{
				sentinel: ErrDisallowedSameOriginRedirect,
				adapter: &adapter.AdapterError{
					Category: adapter.ErrCategoryUnsupportedFirmware,
					Message:  "ONT redirected to an unsupported same-origin path",
				},
			}
		}
		if errors.Is(err, ErrRequestBudgetExceeded) {
			return nil, &categorizedError{
				sentinel: ErrRequestBudgetExceeded,
				adapter:  &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "ONT per-session request budget exceeded"},
			}
		}
		if errors.Is(err, ErrCrossHostRedirect) || errors.Is(err, ErrEndpointNotAllowed) {
			return nil, err
		}
		// 绝不把底层可能带 URL/凭据/Cookie 的原始错误透传出去
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnreachable, Message: "ONT HTTP request failed"}
	}
	defer func() { _ = resp.Body.Close() }()

	// qa.md A5 #3：登出 POST 收到 3xx 时 CheckRedirect 返回 http.ErrUseLastResponse 不再跟进，
	// 视为登出已提交并写入无值 0600 诊断头（状态码、Set-Cookie 计数、是否同源、重定向路径、query 键名）。
	if isLogout && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		c.recordStat(method, statTarget, resp.StatusCode)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		if c.captureDir != "" {
			c.writeBlockedRedirectCapture(method, finalTarget, resp, "logout_no_follow")
		}
		return &clientResponse{
			StatusCode:  resp.StatusCode,
			FinalURL:    fullURL,
			Redirected:  false,
			SetCookies:  resp.Cookies(),
			ContentType: resp.Header.Get("Content-Type"),
		}, nil
	}

	finalURL := fullURL
	redirected := false
	actualMethod := method
	actualTarget := finalTarget
	actualStatTarget := statTarget
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL
		redirected = finalURL.String() != fullURL.String()
		if redirected {
			if resp.Request.Method != "" {
				actualMethod = resp.Request.Method
			}
			actualTarget = finalURL.EscapedPath()
			if actualTarget == "" {
				actualTarget = "/"
			}
			if finalURL.RawQuery != "" {
				actualTarget += "?" + finalURL.RawQuery
			}
			actualStatTarget = actualTarget
		}
	}

	c.recordStat(actualMethod, actualStatTarget, resp.StatusCode)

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

	// 内部会话状态推进（严格只在 do() 内部依据实际响应置位，绝不接受调用方传参）：
	//  - POST / 返回一级门户菜单页时标记 portalMenuSession；
	//  - POST /menu.gch (logout=&menuSucc=status) -> 302 -> GET /unicom.html (200) 时置位 enteredUnicomFrame（qa.md A5 #1）；
	//  - POST /menu.gch 直接返回 200（非 unicom 框架）时置位 enteredMenuDirect200；
	//  - GET /template.gch 返回 200（无重定向）时置位 enteredTemplateFrame（qa.md A6 #1）。
	if strings.EqualFold(method, http.MethodPost) && !isLogout && finalTarget == "/" && !redirected && resp.StatusCode == http.StatusOK && isGCHStatusMenuPortal(data) {
		c.mu.Lock()
		c.portalMenuSession = true
		c.mu.Unlock()
	}
	if strings.EqualFold(method, http.MethodPost) &&
		finalTarget == "/menu.gch" &&
		encoded == gchStatusMenuFormEncoded &&
		resp.StatusCode == http.StatusOK {
		if redirected &&
			strings.EqualFold(actualMethod, http.MethodGet) &&
			actualTarget == "/unicom.html" &&
			finalURL.Fragment == "" {
			c.mu.Lock()
			c.portalMenuSession = true
			c.enteredUnicomFrame = true
			c.enteredMenuDirect200 = false
			c.lastRefererPath = "/unicom.html"
			c.mu.Unlock()
		} else if !redirected {
			c.mu.Lock()
			c.enteredMenuDirect200 = true
			c.mu.Unlock()
		}
	}
	if isTemplateFrameReq &&
		!redirected &&
		strings.EqualFold(actualMethod, http.MethodGet) &&
		actualTarget == "/template.gch" &&
		finalURL.Fragment == "" &&
		resp.StatusCode == http.StatusOK {
		c.mu.Lock()
		c.enteredTemplateFrame = true
		c.lastRefererPath = "/template.gch"
		c.mu.Unlock()
	}

	respCookies := resp.Cookies()
	if c.captureDir != "" {
		hasSessionCookie := c.hasSessionCookie(respCookies)
		hasLocationHeader := strings.TrimSpace(resp.Header.Get("Location")) != "" || redirected
		c.writeScrubbedCapture(actualMethod, actualTarget, resp.StatusCode, resp.Header.Get("Content-Type"), redirected, hasSessionCookie, len(respCookies), hasLocationHeader, data)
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

// writeBlockedRedirectCapture 在重定向被中止时（跨主机、非白名单同源、预算用尽或登出 3xx 不跟进，qa.md A1 #6 / A5 #3），
// 仅在本地 captureDir 开启时记录 0600 无值诊断头（状态码、Set-Cookie 计数、是否同源、重定向路径与参数名，绝不记录外域主机、Cookie 或 query 值）。
func (c *whitelistedClient) writeBlockedRedirectCapture(method, target string, resp *http.Response, stopReason string) {
	dir := strings.TrimSpace(c.captureDir)
	if dir == "" || resp == nil {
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
	filePath := filepath.Join(dir, fmt.Sprintf("%s_%02d_%s_%s_redirect_blocked.txt", ts, seq, strings.ToUpper(method), namePart))

	rawLoc := strings.TrimSpace(resp.Header.Get("Location"))
	sameOrig := false
	redirPath := ""
	var queryKeys []string
	if rawLoc != "" && c.baseURL != nil {
		if locURL, err := url.Parse(rawLoc); err == nil {
			resolved := c.baseURL.ResolveReference(locURL)
			if sameOrigin(c.baseURL, resolved) {
				sameOrig = true
				redirPath = resolved.EscapedPath()
				if redirPath == "" {
					redirPath = "/"
				}
				if q, qErr := url.ParseQuery(resolved.RawQuery); qErr == nil && len(q) > 0 {
					for k := range q {
						queryKeys = append(queryKeys, k)
					}
					sort.Strings(queryKeys)
				}
			}
		}
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "status: %d\nmethod: %s\ntarget: %s\nredirect_blocked: true\nstop_reason: %s\nresponse_set_cookie_count: %d\nhas_location_header: %v\nblocked_redirect_same_origin: %v\nblocked_redirect_path: %s\nblocked_redirect_query_keys: %s\n---\n",
		resp.StatusCode,
		strings.ToUpper(method),
		target,
		stopReason,
		len(resp.Cookies()),
		rawLoc != "",
		sameOrig,
		redirPath,
		strings.Join(queryKeys, ","),
	)
	if err := os.WriteFile(filePath, buf.Bytes(), 0o600); err == nil {
		_ = os.Chmod(filePath, 0o600)
	}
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
