package zteont

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/device/adapter"
)

func (a *Adapter) readLuaXMLSession(ctx context.Context, cli *whitelistedClient, entryBody []byte) (*adapter.ONTSnapshot, error) {
	form, sessionToken, err := a.prepareLuaXMLLoginForm(ctx, cli, entryBody)
	if err != nil {
		return nil, err
	}

	// 在发出登录 POST 前即注册登出，即便 POST 出现传输错误也会尝试登出释放可能已建立的会话。
	shouldLogout := true
	defer func() {
		if !shouldLogout {
			return
		}
		a.logoutLuaXMLSession(cli, sessionToken)
	}()

	preLoginCookies := cli.snapshotSessionCookies()
	loginResp, err := cli.do(ctx, http.MethodPost, "/?_type=loginData&_tag=login_entry", form, nil)
	if err != nil {
		return nil, err
	}

	loginConfirmed, loginErr := evaluateLuaLoginResponse(cli, preLoginCookies, loginResp)
	if loginErr != nil {
		// 服务端已明确拒绝登录（未建会话），无需再发登出 POST
		shouldLogout = false
		return nil, loginErr
	}
	// 登录成功后标记已认证状态，后续只读 GET 自动附带同源 Referer。
	cli.setAuthenticated("/")

	snap := &adapter.ONTSnapshot{
		ReadAt:            a.cfg.Clock().UTC(),
		FirmwareFamily:    FirmwareFamilyLuaXML,
		LoginPath:         "/?_type=loginData&_tag=login_entry",
		ResolvedEndpoints: make(map[string]string, 3),
	}
	if err := a.readLuaXMLStatusPages(ctx, cli, snap, loginConfirmed); err != nil {
		return nil, err
	}
	snap.EndpointStats = cli.endpointStats()
	return snap, nil
}

func (a *Adapter) prepareLuaXMLLoginForm(ctx context.Context, cli *whitelistedClient, entryBody []byte) (url.Values, string, error) {
	entryParams, err := ParseLuaXMLParams(entryBody)
	if err != nil {
		return nil, "", err
	}

	// 登录前检查锁定状态（lockingTime > 0 或已锁定提示），直接返回 rate_limited，绝不提交登录。
	if isONTResponseLocked(entryParams, entryBody) {
		return nil, "", &adapter.AdapterError{Category: adapter.ErrCategoryRateLimited, Message: "ONT web login is temporarily locked"}
	}

	// 获取一次性登录令牌（GET /?_type=loginData&_tag=login_token）
	tokResp, err := cli.do(ctx, http.MethodGet, "/?_type=loginData&_tag=login_token", nil, nil)
	if err != nil {
		return nil, "", err
	}
	if tokResp.StatusCode != http.StatusOK {
		return nil, "", &adapter.AdapterError{Category: adapter.ErrCategoryUnsupportedFirmware, Message: "failed to retrieve ONT login token"}
	}
	tokParams, err := ParseLuaXMLParams(tokResp.Body)
	if err != nil {
		return nil, "", &adapter.AdapterError{Category: adapter.ErrCategoryUnsupportedFirmware, Message: "failed to parse ONT login token response"}
	}

	// 拿不到 Frm_Logintoken 时立刻返回 unsupported_firmware，绝不回退为明文密码猜测登录。
	loginToken := firstParam(tokParams, "Frm_Logintoken", "login_token", "ajax_response_xml_root")
	if loginToken == "" {
		return nil, "", &adapter.AdapterError{
			Category: adapter.ErrCategoryUnsupportedFirmware,
			Message:  "ONT Lua/XML login token missing; refusing plaintext password login",
		}
	}

	sessionToken := firstParam(entryParams, "_sessionTmpToken", "sessionToken")
	if sessionToken == "" {
		sessionToken = firstParam(tokParams, "_sessionTmpToken", "sessionToken")
	}

	// ZTE Lua/XML 固件标准登录密码哈希：SHA-256(password + loginToken)（仅提交一次，绝不暴力试探）。
	sum := sha256.Sum256([]byte(a.cfg.Password + loginToken))
	pwdPayload := hex.EncodeToString(sum[:])

	form := url.Values{}
	form.Set("action", "login")
	form.Set("Username", a.cfg.Username)
	form.Set("Password", pwdPayload)
	form.Set("Frm_Logintoken", loginToken)
	if sessionToken != "" {
		form.Set("_sessionTOKEN", sessionToken)
	}
	return form, sessionToken, nil
}

func (a *Adapter) logoutLuaXMLSession(cli *whitelistedClient, sessionToken string) {
	logoutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	outForm := url.Values{}
	outForm.Set("action", "logout")
	if sessionToken != "" {
		outForm.Set("_sessionTOKEN", sessionToken)
	}
	if _, lErr := cli.do(logoutCtx, http.MethodPost, "/?_type=loginData&_tag=logout_entry", outForm, nil); lErr != nil && a.cfg.Logger != nil {
		a.cfg.Logger.Debug("ONT Lua logout returned error", "category", adapter.ErrorCategory(lErr))
	}
}

func (a *Adapter) readLuaXMLStatusPages(ctx context.Context, cli *whitelistedClient, snap *adapter.ONTSnapshot, loginConfirmed bool) error {
	// 按页面职责分别读取与解析，绝不把所有页面混进同一个扁平 map。
	opticalEndpoints := resolveRoleEndpoints(a.cfg.ResolvedEndpoints, "optical", []string{
		"/?_type=menuData&_tag=optical_info",
		"/?_type=menuData&_tag=optical_info_lua",
		"/?_type=menuData&_tag=pon_optical_info",
	})
	devInfoEndpoints := resolveRoleEndpoints(a.cfg.ResolvedEndpoints, "dev_info", []string{
		"/?_type=menuData&_tag=status_dev_info",
		"/?_type=menuData&_tag=dev_info",
	})
	wanEndpoints := resolveRoleEndpoints(a.cfg.ResolvedEndpoints, "wan", []string{
		"/?_type=menuData&_tag=wan_status",
		"/?_type=menuData&_tag=eth_wan_status",
		"/?_type=menuData&_tag=pon_wan_status",
		"/?_type=menuData&_tag=internet_wan_status",
	})

	readOK := 0

	// 1. 光模块与 PON 状态页
	for _, ep := range opticalEndpoints {
		_, kv, ok, authOrFatalErr := fetchLuaStatusPage(ctx, cli, ep, loginConfirmed && hasParsedStatusPage(snap))
		if authOrFatalErr != nil {
			return authOrFatalErr
		}
		if !ok {
			continue
		}
		readOK++
		opt, optWarnings := ParseOpticalFromParams(kv)
		snap.Warnings = append(snap.Warnings, optWarnings...)
		if opt != nil {
			snap.Optical = opt
			snap.ResolvedEndpoints["optical"] = ep
			break
		}
	}

	// 2. 设备信息与在线时长页
	for _, ep := range devInfoEndpoints {
		_, kv, ok, authOrFatalErr := fetchLuaStatusPage(ctx, cli, ep, loginConfirmed && hasParsedStatusPage(snap))
		if authOrFatalErr != nil {
			return authOrFatalErr
		}
		if !ok {
			continue
		}
		readOK++
		devInfo, uptime := ParseDeviceInfoAndUptimeFromParams(kv)
		if devInfo != nil || uptime != nil {
			snap.Device = devInfo
			snap.Uptime = uptime
			snap.ResolvedEndpoints["dev_info"] = ep
			break
		}
	}

	// 3. WAN 状态页（支持多实例 INTERNET 筛选，绝不被 status_dev_info 覆盖）
	for _, ep := range wanEndpoints {
		resp, _, ok, authOrFatalErr := fetchLuaStatusPage(ctx, cli, ep, loginConfirmed && hasParsedStatusPage(snap))
		if authOrFatalErr != nil {
			return authOrFatalErr
		}
		if !ok {
			continue
		}
		readOK++
		wan, wanWarnings, wErr := ParseWANStatusFromLuaXML(resp.Body)
		if wErr != nil {
			continue
		}
		snap.Warnings = append(snap.Warnings, wanWarnings...)
		if wan != nil || len(wanWarnings) > 0 {
			snap.WAN = wan
			snap.ResolvedEndpoints["wan"] = ep
			break
		}
	}

	// 登录后的所有状态页都读不到数据（readOK==0）一律按 fail-closed 归为 auth_failed 并暂停自动轮询。
	if readOK == 0 {
		return &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT status pages returned no authenticated data"}
	}

	if snap.Optical == nil && snap.WAN == nil && snap.Uptime == nil && snap.Device == nil {
		// 仅当登录已收到明确成功信号（如会话 Cookie 或 SUCC）时才归为 parse_failed；否则 fail-closed 归为 auth_failed。
		if loginConfirmed {
			return safeParseErr("no recognizable ONT status fields found")
		}
		return &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication unconfirmed and no status fields parsed"}
	}
	return nil
}

func fetchLuaStatusPage(ctx context.Context, cli *whitelistedClient, ep string, loginConfirmed bool) (*clientResponse, map[string]string, bool, error) {
	resp, err := cli.do(ctx, http.MethodGet, ep, nil, nil)
	if err != nil {
		if errors.Is(err, ErrCrossHostRedirect) || errors.Is(err, ErrDisallowedSameOriginRedirect) || errors.Is(err, ErrEndpointNotAllowed) {
			return nil, nil, false, err
		}
		cat := adapter.ErrorCategory(err)
		if cat == adapter.ErrCategoryAuthFailed || cat == adapter.ErrCategorySessionExpired || cat == adapter.ErrCategoryRateLimited {
			return nil, nil, false, err
		}
		return nil, nil, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, false, nil
	}
	// 重定向回登录页或命中登录页特征：登录已确认则归为会话失效，未确认则 fail-closed 归为认证失败。
	if isRedirectedToLogin(resp) || looksLikeLoginPage(resp.Body) {
		return nil, nil, false, classifySessionLoss(loginConfirmed, "ONT redirected status request to login page")
	}
	if looksLikeSessionTimeout(resp.Body, nil) {
		return nil, nil, false, classifySessionLoss(loginConfirmed, "ONT session expired during read")
	}
	kv, kErr := ParseLuaXMLParams(resp.Body)
	if kErr != nil {
		return nil, nil, false, nil
	}
	if looksLikeSessionTimeout(resp.Body, kv) {
		return nil, nil, false, classifySessionLoss(loginConfirmed, "ONT session expired during read")
	}
	if len(kv) == 0 {
		return nil, nil, false, nil
	}
	return resp, kv, true, nil
}

// evaluateLuaLoginResponse 按 fail-closed 原则判定 Lua/XML 登录响应：
//   - 空响应、非 200、JSON、HTML、非法 XML、含任何错误字段或登录页标记 -> 立刻返回 auth_failed（锁定则返回 rate_limited）；
//   - 仅当出现明确成功信号（会话 Cookie、sess_token、IF_ERRORSTR=SUCC 等）时返回 confirmed=true；
//   - 干净空 XML 根在无显式错误时返回 confirmed=false，后续状态页若无有效结构仍一律归为 auth_failed。
func evaluateLuaLoginResponse(cli *whitelistedClient, preLoginCookies map[string]string, resp *clientResponse) (bool, error) {
	if resp == nil {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT login rejected"}
	}
	// 登录端点返回 404/405 归类为 unsupported_firmware，不误导用户以为密码错误。
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryUnsupportedFirmware, Message: fmt.Sprintf("ONT login endpoint returned HTTP %d", resp.StatusCode)}
	}
	if resp.StatusCode != http.StatusOK {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT login rejected"}
	}
	trimmed := bytes.TrimSpace(resp.Body)
	if len(trimmed) == 0 {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT login returned empty response"}
	}
	if isRedirectedToLogin(resp) {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT login redirected back to login page"}
	}

	lowerCT := strings.ToLower(resp.ContentType)
	// JSON 响应不是 Lua/XML 正常登录成功响应，fail-closed 拒绝（若提示锁定则归 rate_limited）。
	if strings.Contains(lowerCT, "json") || trimmed[0] == '{' || trimmed[0] == '[' {
		if isBodyLockedJSONOrText(trimmed) {
			return false, &adapter.AdapterError{Category: adapter.ErrCategoryRateLimited, Message: "ONT web login is temporarily locked"}
		}
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	}
	// HTML 响应（含登录表单或错误页）fail-closed 拒绝。
	if strings.Contains(lowerCT, "html") || looksLikeHTMLDocument(trimmed) || looksLikeLoginPage(trimmed) {
		if isBodyLockedJSONOrText(trimmed) {
			return false, &adapter.AdapterError{Category: adapter.ErrCategoryRateLimited, Message: "ONT web login is temporarily locked"}
		}
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	}

	kv, err := ParseLuaXMLParams(trimmed)
	if err != nil {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT login returned non-XML response"}
	}
	if isONTResponseLocked(kv, trimmed) {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryRateLimited, Message: "ONT web login is temporarily locked"}
	}

	if errMsg := firstParam(kv, "loginErrMsg", "errMsg", "errorMsg", "promptMsg"); errMsg != "" && !strings.EqualFold(errMsg, "SUCC") {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	}
	if errStr := firstParam(kv, "IF_ERRORSTR"); errStr != "" && !strings.EqualFold(errStr, "SUCC") {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	}
	if errType := firstParam(kv, "IF_ERRORTYPE"); errType != "" && errType != "0" && !strings.EqualFold(errType, "SUCC") {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	}
	if st := strings.ToLower(firstParam(kv, "login_status", "loginResult", "result")); st == "fail" || st == "failed" || st == "error" || st == "false" || st == "0" {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	}
	if firstParam(kv, "Frm_Logintoken") != "" {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	}

	// 注意：ZTE Lua/XML 固件登录成功时常返回 Set-Cookie + <login_need_refresh>1</login_need_refresh> 通知前端跳转主界面；
	// 仅在无错误字段且本次 POST 新下发/轮换了会话 Cookie（相对登录前 jar 快照），或明确返回 SUCC / sess_token 时才认定 confirmed=true。
	confirmed := cli.hasNewOrChangedSessionCookie(preLoginCookies, resp.SetCookies) ||
		strings.EqualFold(firstParam(kv, "IF_ERRORSTR"), "SUCC") ||
		firstParam(kv, "sess_token", "SessToken", "sid") != "" ||
		strings.EqualFold(firstParam(kv, "login_status", "loginResult"), "success") ||
		strings.EqualFold(firstParam(kv, "login_status", "loginResult"), "ok")
	return confirmed, nil
}
