package zteont

import (
	"errors"
	"fmt"
	"net/http"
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

	// FirmwareFamilyLuaXML 表示现代 ZTE Lua/XML Web 接口（/?_type=...&_tag=...）。
	FirmwareFamilyLuaXML = "lua_xml"
	// FirmwareFamilyGCH 表示经典 ZTE .gch Web 接口（/login.gch + /getpage.gch）。
	FirmwareFamilyGCH = "gch"

	defaultHTTPTimeout        = 8 * time.Second
	maxResponseBytes          = 256 * 1024 // 单页响应体上限 256 KiB
	defaultMaxSessionRequests = 10         // 常规轮询单会话请求硬上限（含登出）
	probeMaxSessionRequests   = 20         // 首次试探单会话请求硬上限（含登出）

	// gchRootLogoutFormEncoded 为运营商定制 .gch 根路径登出固定表单载荷。
	gchRootLogoutFormEncoded = "logout=1&menuSucc="
	// gchStatusMenuFormEncoded 为只读「状态」一级菜单导航固定表单载荷（仅允许 status）。
	gchStatusMenuFormEncoded = "logout=&menuSucc=status"
)

var (
	// ErrEndpointNotAllowed 表示尝试访问白名单之外的方法、路径或查询参数。
	ErrEndpointNotAllowed = errors.New("zte-ont endpoint is not in the read-only whitelist")
	// ErrInvalidAddress 表示光猫管理地址不是合法的私网 IP 或 http(s)://<私网 IP>[:端口]。
	ErrInvalidAddress = errors.New("invalid ONT management address")
	// ErrCrossHostRedirect 表示光猫返回了指向其他主机/端口或非法源的重定向。
	ErrCrossHostRedirect = errors.New("ONT cross-host redirect is forbidden")
	// ErrDisallowedSameOriginRedirect 表示光猫返回了指向同源但不在只读白名单内路径的重定向（归类为 unsupported_firmware）。
	ErrDisallowedSameOriginRedirect = errors.New("ONT same-origin redirect to non-whitelisted path is forbidden")
	// ErrRequestBudgetExceeded 表示单次光猫会话请求数达到安全上限。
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

// allowedTemplateGCHNextPages 限定进入 /template.gch 后允许访问的 3 个只读状态子页：
// 仅允许 PON 光功率、IPv4 WAN 与 IPv6 WAN；禁止 status_dev_info_t.gch 及一切配置类页面。
var allowedTemplateGCHNextPages = map[string]bool{
	"pon_status_link_info_t.gch":       true,
	"status_ethwan_if_t.gch":           true,
	"status_wanstatu_ipv6wansta_t.gch": true,
}

// allowedGCHLoginFormKeys 限定经典 .gch（含运营商定制 POST / 与 /login.gch）登录表单允许提交的字段集合。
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

// ValidateManagementAddress 严格校验光猫管理地址（仅允许纯 HTTP + 私网 IP 字面量）：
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

	// 支持裸 IP 字面量（自动补 http://），严格拒绝带 zone 的 IPv6。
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

// ValidateRequestTarget 严格校验单次光猫 HTTP 请求的方法、路径与查询参数是否在白名单内。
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
		// 登出路径收紧为仅允许 POST。
		if m != http.MethodPost {
			return fmt.Errorf("%w: /logout.gch only allows POST", ErrEndpointNotAllowed)
		}
		if u.RawQuery != "" {
			return fmt.Errorf("%w: /logout.gch forbids query parameters", ErrEndpointNotAllowed)
		}
		return nil

	case "/menu.gch":
		// 仅允许 POST，且 ValidatePostForm 进一步严格锁定为 logout=&menuSucc=status。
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

// ValidatePostForm 按表单内容严格校验所有 POST 端点：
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

// formEncoder 抽象 application/x-www-form-urlencoded 表单编码（同时兼容 url.Values 与按 DOM 顺序排列的 orderedForm）。
type formEncoder interface {
	Encode() string
}

type formField struct {
	Key   string
	Value string
}

// orderedForm 严格按字段声明顺序编码表单，避免 url.Values.Encode() 字母序重排影响老式光猫解析。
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

// isExactTemplateFrameTarget 严格校验是否为无 query、无 fragment、无路径穿越的 GET /template.gch。
func isExactTemplateFrameTarget(method, rawTarget string) bool {
	if !strings.EqualFold(strings.TrimSpace(method), http.MethodGet) {
		return false
	}
	return strings.TrimSpace(rawTarget) == "/template.gch"
}

// parseExactGCHGetpageTarget 严格校验是否为 GET /getpage.gch?pid=1002&nextpage=<file>（仅允许这两个单值参数，禁止路径穿越/fragment）。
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

// isAllowedMenuUnicomRedirect 严格校验：仅当 POST /menu.gch 返回同源 HTTP 302 且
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
