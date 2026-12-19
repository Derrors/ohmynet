// Package zteont 实现中兴光猫（zte-ont-web）的严格只读白名单 HTTP 客户端与状态解析适配器。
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
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/netx"
)

type clientResponse struct {
	StatusCode  int
	Body        []byte
	FinalURL    *url.URL
	Redirected  bool
	SetCookies  []*http.Cookie
	ContentType string
}

// whitelistedClient 是包内私有的光猫白名单 HTTP 客户端（AST 守卫确保所有 HTTP 调用仅通过本客户端发出）。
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
	enteredUnicomFrame   bool // 仅由 do() 在本次会话成功完成 POST /menu.gch -> 302 -> GET /unicom.html (200) 后内部置位，绝不暴露给调用方传参
	enteredTemplateFrame bool // 仅由 do() 在本次会话成功完成 GET /template.gch (200) 后内部置位，登出时清除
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
		CheckRedirect: wc.checkRedirect,
	})
	httpCli.Jar = jar
	wc.httpClient = httpCli

	return wc, nil
}

func (c *whitelistedClient) checkRedirect(req *http.Request, via []*http.Request) error {
	// 登出 POST 收到 3xx 时不再跟进，视为登出已提交并交由调用侧记录无值诊断头。
	if len(via) > 0 && isLogoutRequest(via[0]) {
		return http.ErrUseLastResponse
	}
	if !sameOrigin(c.baseURL, req.URL) {
		return ErrCrossHostRedirect
	}
	if len(via) >= 2 {
		return ErrDisallowedSameOriginRedirect
	}
	target := formatRequestTarget(req.URL)
	menuUnicomHop := isAllowedMenuUnicomRedirect(req, via)
	if !menuUnicomHop {
		if err := ValidateRequestTarget(req.Method, target); err != nil {
			return ErrDisallowedSameOriginRedirect
		}
	}
	if err := c.reserveBudget(false); err != nil {
		return err
	}
	if len(via) > 0 && via[len(via)-1] != nil && via[len(via)-1].URL != nil {
		prev := via[len(via)-1]
		statusCode := 0
		if req.Response != nil {
			statusCode = req.Response.StatusCode
		}
		c.recordStat(prev.Method, formatRequestTarget(prev.URL), statusCode)
	}
	if menuUnicomHop {
		if ref := c.refererHeader("/menu.gch"); ref != "" {
			req.Header.Set("Referer", ref)
		}
	}
	return nil
}

func formatRequestTarget(u *url.URL) string {
	target := u.EscapedPath()
	if target == "" {
		target = "/"
	}
	if u.RawQuery != "" {
		target += "?" + u.RawQuery
	}
	return target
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

type preparedONTRequest struct {
	req                    *http.Request
	method                 string
	fullURL                *url.URL
	finalTarget            string
	statTarget             string
	encodedForm            string
	isLogout               bool
	isTemplateFrameReq     bool
	requireTemplateReferer bool
}

func (c *whitelistedClient) do(ctx context.Context, method, pathWithQuery string, form formEncoder, extraHeaders map[string]string) (*clientResponse, error) {
	prep, err := c.prepareWhitelistedRequest(ctx, method, pathWithQuery, form, extraHeaders)
	if err != nil {
		return nil, err
	}

	if err := c.reserveBudget(prep.isLogout); err != nil {
		return nil, &categorizedError{
			sentinel: ErrRequestBudgetExceeded,
			adapter:  &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "ONT per-session request budget exceeded"},
		}
	}
	if prep.isLogout {
		// 登出发出即清除本地会话状态（防止登出后再调用 /template.gch）。
		c.clearSessionState()
	}

	resp, err := c.httpClient.Do(prep.req)
	if err != nil {
		return nil, c.handleDoError(prep, resp, err)
	}
	defer func() { _ = resp.Body.Close() }()

	// 登出 POST 收到 3xx 时 CheckRedirect 返回 http.ErrUseLastResponse 不再跟进，
	// 视为登出已提交并写入无值 0600 诊断头（状态码、Set-Cookie 计数、是否同源、重定向路径、query 键名）。
	if prep.isLogout && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return c.handleLogoutRedirectResponse(prep, resp), nil
	}
	return c.finalizeDoResponse(prep, resp)
}

func (c *whitelistedClient) prepareWhitelistedRequest(
	ctx context.Context,
	method, pathWithQuery string,
	form formEncoder,
	extraHeaders map[string]string,
) (*preparedONTRequest, error) {
	isTemplateFrameReq, isGetpageReq, requireTemplateReferer, getpageNextPage, err := c.validateInitialRequestTarget(method, pathWithQuery)
	if err != nil {
		return nil, err
	}

	hasForm, encoded := encodeFormBody(form)
	// 对所有 POST 端点按表单内容严格校验（区分 POST / 登录与登出，锁定 POST /menu.gch 仅允许 status）。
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
	finalTarget, err := c.validateResolvedRequestTarget(
		method, fullURL, isTemplateFrameReq, isGetpageReq, requireTemplateReferer, getpageNextPage, encoded,
	)
	if err != nil {
		return nil, err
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
	if err := c.applyAndVerifyRequestHeaders(req, method, hasForm, isTemplateFrameReq, requireTemplateReferer, extraHeaders); err != nil {
		return nil, err
	}

	return &preparedONTRequest{
		req:                    req,
		method:                 method,
		fullURL:                fullURL,
		finalTarget:            finalTarget,
		statTarget:             statTarget,
		encodedForm:            encoded,
		isLogout:               isLogout,
		isTemplateFrameReq:     isTemplateFrameReq,
		requireTemplateReferer: requireTemplateReferer,
	}, nil
}

func (c *whitelistedClient) validateInitialRequestTarget(method, pathWithQuery string) (bool, bool, bool, string, error) {
	isTemplateFrameReq := isExactTemplateFrameTarget(method, pathWithQuery)
	getpageNextPage, isGetpageReq := parseExactGCHGetpageTarget(method, pathWithQuery)
	requireTemplateReferer := false

	switch {
	case isTemplateFrameReq:
		// /template.gch 仅在本次会话已由客户端内部完成 POST /menu.gch -> 302 -> GET /unicom.html 后允许请求。
		if !c.hasEnteredUnicomFrame() {
			return false, false, false, "", fmt.Errorf("%w: /template.gch requires prior menu.gch -> 302 -> /unicom.html in this session", ErrEndpointNotAllowed)
		}
	case isGetpageReq:
		// 精确门控 /getpage.gch?pid=1002&nextpage=<file> 的会话顺序与允许清单。
		if c.hasEnteredTemplateFrame() {
			if !allowedTemplateGCHNextPages[getpageNextPage] {
				return false, false, false, "", fmt.Errorf("%w: /getpage.gch nextpage %q is not in allowed status template whitelist", ErrEndpointNotAllowed, getpageNextPage)
			}
			requireTemplateReferer = true
		} else {
			if !c.isAuthenticated() {
				return false, false, false, "", fmt.Errorf("%w: /getpage.gch requires authenticated session", ErrEndpointNotAllowed)
			}
			if c.hasEnteredUnicomFrame() || (c.isPortalMenuSession() && !c.hasEnteredMenuDirect200()) {
				return false, false, false, "", fmt.Errorf("%w: /getpage.gch requires entering /template.gch first in this session", ErrEndpointNotAllowed)
			}
			if !allowedGCHNextPages[getpageNextPage] {
				return false, false, false, "", fmt.Errorf("%w: /getpage.gch nextpage %q requires entering /template.gch first", ErrEndpointNotAllowed, getpageNextPage)
			}
		}
	default:
		if err := ValidateRequestTarget(method, pathWithQuery); err != nil {
			return false, false, false, "", err
		}
	}
	return isTemplateFrameReq, isGetpageReq, requireTemplateReferer, getpageNextPage, nil
}

func encodeFormBody(form formEncoder) (bool, string) {
	if form == nil {
		return false, ""
	}
	switch v := form.(type) {
	case url.Values:
		if v == nil {
			return false, ""
		}
		return true, v.Encode()
	case orderedForm:
		if v == nil {
			return false, ""
		}
		return true, v.Encode()
	default:
		return true, form.Encode()
	}
}

func (c *whitelistedClient) validateResolvedRequestTarget(
	method string,
	fullURL *url.URL,
	isTemplateFrameReq, isGetpageReq, requireTemplateReferer bool,
	getpageNextPage, encoded string,
) (string, error) {
	// 最终 req.URL 发出前再次校验同源与白名单端点，防止任何拼接绕过。
	if !sameOrigin(c.baseURL, fullURL) {
		return "", ErrCrossHostRedirect
	}
	finalTarget := formatRequestTarget(fullURL)
	switch {
	case isTemplateFrameReq:
		if finalTarget != "/template.gch" || fullURL.RawQuery != "" || fullURL.Fragment != "" || !c.hasEnteredUnicomFrame() {
			return "", fmt.Errorf("%w: /template.gch target validation failed", ErrEndpointNotAllowed)
		}
	case isGetpageReq:
		finalNext, ok := parseExactGCHGetpageTarget(method, finalTarget)
		if !ok || fullURL.Fragment != "" || finalNext != getpageNextPage {
			return "", fmt.Errorf("%w: /getpage.gch target validation failed", ErrEndpointNotAllowed)
		}
		if requireTemplateReferer {
			if !c.hasEnteredTemplateFrame() || !allowedTemplateGCHNextPages[finalNext] {
				return "", fmt.Errorf("%w: /getpage.gch template-gated target validation failed", ErrEndpointNotAllowed)
			}
		} else if !allowedGCHNextPages[finalNext] {
			return "", fmt.Errorf("%w: /getpage.gch classic target validation failed", ErrEndpointNotAllowed)
		}
	default:
		if err := ValidateRequestTarget(method, finalTarget); err != nil {
			return "", err
		}
	}
	if strings.EqualFold(method, http.MethodPost) {
		if err := ValidatePostForm(finalTarget, encoded); err != nil {
			return "", err
		}
	}
	return finalTarget, nil
}

func (c *whitelistedClient) applyAndVerifyRequestHeaders(
	req *http.Request,
	method string,
	hasForm, isTemplateFrameReq, requireTemplateReferer bool,
	extraHeaders map[string]string,
) error {
	req.Header.Set("User-Agent", "ohmynet/1.0")
	req.Header.Set("Accept", "text/xml, application/xml, text/html, */*")
	if hasForm {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	// POST 请求默认附带同源 Origin 与 Referer（ZTE cspd/mini_httpd 对 POST 执行同源 Referer CSRF 校验）。
	if strings.EqualFold(method, http.MethodPost) {
		if origin := c.originHeader(); origin != "" {
			req.Header.Set("Origin", origin)
		}
		if referer := c.refererHeader("/"); referer != "" {
			req.Header.Set("Referer", referer)
		}
	} else if strings.EqualFold(method, http.MethodGet) {
		if isTemplateFrameReq {
			// GET /template.gch 必须带同源 Referer: .../unicom.html。
			if referer := c.refererHeader("/unicom.html"); referer != "" {
				req.Header.Set("Referer", referer)
			}
		} else if requireTemplateReferer {
			// template.gch 子页默认附带同源 Referer: <origin>/template.gch。
			if referer := c.refererHeader("/template.gch"); referer != "" {
				req.Header.Set("Referer", referer)
			}
		} else if authed, refPath := c.authReferer(); authed {
			// 已登录状态下的 GET 默认附带同源 Referer。
			if referer := c.refererHeader(refPath); referer != "" {
				req.Header.Set("Referer", referer)
			}
		}
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	// 最终发送前强制校验 Referer（防止调用方覆盖或清空）。
	if isTemplateFrameReq {
		wantRef := c.refererHeader("/unicom.html")
		if wantRef == "" || req.Header.Get("Referer") != wantRef {
			return fmt.Errorf("%w: /template.gch requires same-origin Referer /unicom.html", ErrEndpointNotAllowed)
		}
	}
	if requireTemplateReferer {
		wantRef := c.refererHeader("/template.gch")
		if wantRef == "" || req.Header.Get("Referer") != wantRef {
			return fmt.Errorf("%w: /getpage.gch requires same-origin Referer /template.gch", ErrEndpointNotAllowed)
		}
	}
	return nil
}

func (c *whitelistedClient) handleDoError(prep *preparedONTRequest, resp *http.Response, err error) error {
	if resp != nil && resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	statusCode := 0
	stoppedMethod := prep.method
	stoppedTarget := prep.finalTarget
	stoppedStatTarget := prep.statTarget
	if resp != nil {
		statusCode = resp.StatusCode
		if resp.Request != nil && resp.Request.URL != nil {
			rm := resp.Request.Method
			rt := formatRequestTarget(resp.Request.URL)
			if rm != "" && (rm != prep.method || rt != prep.finalTarget) {
				stoppedMethod = rm
				stoppedTarget = rt
				stoppedStatTarget = rt
			}
		}
	}
	c.recordStat(stoppedMethod, stoppedStatTarget, statusCode)
	// 所有被中止的重定向（包括跨主机、非白名单同源及预算用尽）统一落盘无值 0600 诊断头。
	if resp != nil && resp.StatusCode >= 300 && resp.StatusCode < 400 && c.captureDir != "" {
		c.writeBlockedRedirectCapture(stoppedMethod, stoppedTarget, resp, stopReasonForRedirectErr(err))
	}
	if errors.Is(err, ErrDisallowedSameOriginRedirect) {
		return &categorizedError{
			sentinel: ErrDisallowedSameOriginRedirect,
			adapter: &adapter.AdapterError{
				Category: adapter.ErrCategoryUnsupportedFirmware,
				Message:  "ONT redirected to an unsupported same-origin path",
			},
		}
	}
	if errors.Is(err, ErrRequestBudgetExceeded) {
		return &categorizedError{
			sentinel: ErrRequestBudgetExceeded,
			adapter:  &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "ONT per-session request budget exceeded"},
		}
	}
	if errors.Is(err, ErrCrossHostRedirect) || errors.Is(err, ErrEndpointNotAllowed) {
		return err
	}
	// 绝不把底层可能带 URL/凭据/Cookie 的原始错误透传出去
	return &adapter.AdapterError{Category: adapter.ErrCategoryUnreachable, Message: "ONT HTTP request failed"}
}

func (c *whitelistedClient) handleLogoutRedirectResponse(prep *preparedONTRequest, resp *http.Response) *clientResponse {
	c.recordStat(prep.method, prep.statTarget, resp.StatusCode)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
	if c.captureDir != "" {
		c.writeBlockedRedirectCapture(prep.method, prep.finalTarget, resp, "logout_no_follow")
	}
	return &clientResponse{
		StatusCode:  resp.StatusCode,
		FinalURL:    prep.fullURL,
		Redirected:  false,
		SetCookies:  resp.Cookies(),
		ContentType: resp.Header.Get("Content-Type"),
	}
}

func (c *whitelistedClient) finalizeDoResponse(prep *preparedONTRequest, resp *http.Response) (*clientResponse, error) {
	finalURL := prep.fullURL
	redirected := false
	actualMethod := prep.method
	actualTarget := prep.finalTarget
	actualStatTarget := prep.statTarget
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL
		redirected = finalURL.String() != prep.fullURL.String()
		if redirected {
			if resp.Request.Method != "" {
				actualMethod = resp.Request.Method
			}
			actualTarget = formatRequestTarget(finalURL)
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

	c.advanceSessionState(prep, actualMethod, actualTarget, finalURL, redirected, resp.StatusCode, data)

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

// advanceSessionState 根据实际响应推进内部会话状态（绝不接受调用方传参）：
//   - POST / 返回一级门户菜单页时标记 portalMenuSession；
//   - POST /menu.gch (logout=&menuSucc=status) -> 302 -> GET /unicom.html (200) 时置位 enteredUnicomFrame；
//   - POST /menu.gch 直接返回 200（非 unicom 框架）时置位 enteredMenuDirect200；
//   - GET /template.gch 返回 200（无重定向）时置位 enteredTemplateFrame。
func (c *whitelistedClient) advanceSessionState(
	prep *preparedONTRequest,
	actualMethod, actualTarget string,
	finalURL *url.URL,
	redirected bool,
	statusCode int,
	data []byte,
) {
	if strings.EqualFold(prep.method, http.MethodPost) && !prep.isLogout && prep.finalTarget == "/" && !redirected && statusCode == http.StatusOK && isGCHStatusMenuPortal(data) {
		c.mu.Lock()
		c.portalMenuSession = true
		c.mu.Unlock()
	}
	if strings.EqualFold(prep.method, http.MethodPost) &&
		prep.finalTarget == "/menu.gch" &&
		prep.encodedForm == gchStatusMenuFormEncoded &&
		statusCode == http.StatusOK {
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
	if prep.isTemplateFrameReq &&
		!redirected &&
		strings.EqualFold(actualMethod, http.MethodGet) &&
		actualTarget == "/template.gch" &&
		finalURL.Fragment == "" &&
		statusCode == http.StatusOK {
		c.mu.Lock()
		c.enteredTemplateFrame = true
		c.lastRefererPath = "/template.gch"
		c.mu.Unlock()
	}
}
