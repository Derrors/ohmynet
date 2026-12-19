package zteont

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/device/adapter"
)

// generateUserRandomNum 使用 crypto/rand 生成 8 位随机十进制数 [10000000, 99999999]（与页面 JS 范围一致）。
func (a *Adapter) generateUserRandomNum() (string, error) {
	if a.cfg.randomNumFn != nil {
		return a.cfg.randomNumFn()
	}
	n, err := rand.Int(rand.Reader, big.NewInt(90000000))
	if err != nil {
		return "", fmt.Errorf("generate crypto/rand UserRandomNum: %w", err)
	}
	return strconv.FormatInt(n.Int64()+10000000, 10), nil
}

func (a *Adapter) readGCHSession(ctx context.Context, cli *whitelistedClient, loginPath string, loginPage []byte) (*adapter.ONTSnapshot, error) {
	// 登录提交目标严格等于本次识别返回登录表单的路径（仅允许 /login.gch 或 /）。
	if loginPath != "/login.gch" && loginPath != "/" {
		return nil, ErrEndpointNotAllowed
	}

	form, err := a.buildGCHLoginForm(loginPage)
	if err != nil {
		return nil, err
	}

	// 登录 POST 发出前即注册登出，确保即便出现传输错误也尝试释放会话。
	// 当登录入口为根路径 "/" 时，真实登出端点为 POST /（固定表单 logout=1&menuSucc=）；经典 /login.gch 沿用 POST /logout.gch。
	shouldLogout := true
	defer func() {
		if !shouldLogout {
			return
		}
		a.logoutGCHSession(cli, loginPath)
	}()

	loginHeaders := map[string]string{
		"Origin":  cli.originHeader(),
		"Referer": cli.refererHeader(loginPath),
	}
	preLoginCookies := cli.snapshotSessionCookies()
	loginResp, err := cli.do(ctx, http.MethodPost, loginPath, form, loginHeaders)
	if err != nil {
		return nil, err
	}
	loginConfirmed, loginErr := evaluateGCHLoginResponse(cli, preLoginCookies, loginResp)
	if loginErr != nil {
		shouldLogout = false
		return nil, loginErr
	}
	// 登录成功后标记已认证状态，所有后续只读 GET 自动附带同源 Referer。
	cli.setAuthenticated(loginPath)

	templateBody, err := a.enterGCHStatusMenuIfPortal(ctx, cli, loginPath, loginResp)
	if err != nil {
		return nil, err
	}

	snap := &adapter.ONTSnapshot{
		ReadAt:            a.cfg.Clock().UTC(),
		FirmwareFamily:    FirmwareFamilyGCH,
		LoginPath:         loginPath,
		ResolvedEndpoints: make(map[string]string, 4),
	}

	// 进入 /unicom.html 后严禁绕过 /template.gch 直接请求 /getpage.gch；
	// 已进入 /template.gch 时直接复用 TABLE_DEV 解析设备信息（不访问 status_dev_info_t.gch），
	// 并严格按顺序读取 3 个状态页（出错即停，defer 照常登出）。
	if cli.hasEnteredUnicomFrame() && !cli.hasEnteredTemplateFrame() {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT .gch status pages returned no authenticated data"}
	}
	if cli.hasEnteredTemplateFrame() {
		if devInfo := ParseDeviceInfoFromTemplateGCH(templateBody); devInfo != nil {
			snap.Device = devInfo
			snap.ResolvedEndpoints["dev_info"] = "/template.gch"
		}
		if err := readGCHTemplateStatusPages(ctx, cli, snap, loginConfirmed); err != nil {
			return nil, err
		}
		snap.EndpointStats = cli.endpointStats()
		return snap, nil
	}

	if err := a.readGCHClassicStatusPages(ctx, cli, snap, loginConfirmed); err != nil {
		return nil, err
	}
	snap.EndpointStats = cli.endpointStats()
	return snap, nil
}

func (a *Adapter) buildGCHLoginForm(loginPage []byte) (orderedForm, error) {
	initParams := ParseGCHParams(loginPage)
	if isGCHLoginPageLocked(initParams, loginPage) {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryRateLimited, Message: "ONT web login is temporarily locked"}
	}

	formSpec := parseGCHLoginForm(loginPage)
	if formSpec.UsesSHA256Random {
		return a.buildGCHSHA256LoginForm(formSpec)
	}

	// 传统经典 .gch 静态表单（如 /login.gch）：仅提交页面中出现的字段。
	loginToken := formSpec.LoginToken
	if loginToken == "" {
		loginToken = firstParam(initParams, "Frm_Logintoken")
	}
	form := orderedForm{
		{Key: "action", Value: "login"},
	}
	if formSpec.hasField("Username") || formSpec.HasUsernameInput || len(formSpec.Fields) == 0 {
		form = append(form, formField{Key: "Username", Value: a.cfg.Username})
	}
	form = append(form, formField{Key: "Password", Value: a.cfg.Password})
	if loginToken != "" {
		form = append(form, formField{Key: "Frm_Logintoken", Value: loginToken})
	}
	return form, nil
}

func (a *Adapter) buildGCHSHA256LoginForm(formSpec gchLoginFormSpec) (orderedForm, error) {
	// 动态 SHA-256 随机盐表单（如运营商定制 GET /）
	// 严格按页面 allInputsAttrs 的 DOM 顺序编码，仅提交页面实际出现的字段：
	// Frm_Logintoken, Frm_Loginchecktoken, _cu_url, Right, Username, UserRandomNum, Password, action, accountType
	if formSpec.hasField("Frm_Logintoken") && formSpec.LoginToken == "" {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnsupportedFirmware, Message: "ONT .gch login token missing from page"}
	}
	if formSpec.hasField("Frm_Loginchecktoken") && formSpec.LoginCheckToken == "" {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnsupportedFirmware, Message: "ONT .gch login check token missing from page"}
	}
	randNum, rErr := a.generateUserRandomNum()
	if rErr != nil {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "failed to generate random login nonce"}
	}
	// 与页面引入的 /js/sha256.min.js 一致：标准小写 64 位十六进制 SHA-256(password + UserRandomNum)。
	sum := sha256.Sum256([]byte(a.cfg.Password + randNum))
	pwdHash := hex.EncodeToString(sum[:])

	acctType, _ := NormalizeAccountType(a.cfg.AccountType)
	cuURLVal, rightVal, accountTypeVal := "0", "2", ""
	if acctType == AccountTypeAdmin {
		cuURLVal, rightVal, accountTypeVal = "1", "1", "adm"
	}
	usernameVal := ""
	if formSpec.HasUsernameInput {
		usernameVal = a.cfg.Username
	}

	// 固定 DOM 顺序，逐项按页面是否声明该字段决定是否提交
	domFields := []formField{
		{Key: "Frm_Logintoken", Value: formSpec.LoginToken},
		{Key: "Frm_Loginchecktoken", Value: formSpec.LoginCheckToken},
		{Key: "_cu_url", Value: cuURLVal},
		{Key: "Right", Value: rightVal},
		{Key: "Username", Value: usernameVal},
		{Key: "UserRandomNum", Value: randNum},
		{Key: "Password", Value: pwdHash},
		{Key: "action", Value: "login"},
		{Key: "accountType", Value: accountTypeVal},
	}
	form := make(orderedForm, 0, len(domFields))
	for _, f := range domFields {
		if formSpec.hasField(f.Key) {
			form = append(form, f)
		}
	}
	return form, nil
}

func (a *Adapter) logoutGCHSession(cli *whitelistedClient, loginPath string) {
	logoutPath := "/logout.gch"
	var logoutForm formEncoder = orderedForm{{Key: "logout", Value: "1"}}
	if loginPath == "/" {
		logoutPath = "/"
		logoutForm = gchRootLogoutForm()
	}
	logoutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	logoutHeaders := map[string]string{
		"Origin":  cli.originHeader(),
		"Referer": cli.refererHeader(loginPath),
	}
	if _, lErr := cli.do(logoutCtx, http.MethodPost, logoutPath, logoutForm, logoutHeaders); lErr != nil && a.cfg.Logger != nil {
		a.cfg.Logger.Debug("ONT GCH logout returned error", "category", adapter.ErrorCategory(lErr))
	}
}

// enterGCHStatusMenuIfPortal 在登录返回一级门户菜单页（含 flogout/menu.gch/menuSucc）时，
// 仅提交固定只读状态菜单表单 logout=&menuSucc=status，并在进入 /unicom.html 后按需读取 /template.gch。
func (a *Adapter) enterGCHStatusMenuIfPortal(ctx context.Context, cli *whitelistedClient, loginPath string, loginResp *clientResponse) ([]byte, error) {
	if loginPath != "/" || !isGCHStatusMenuPortal(loginResp.Body) {
		return nil, nil
	}
	menuHeaders := map[string]string{
		"Origin":  cli.originHeader(),
		"Referer": cli.refererHeader("/"),
	}
	menuResp, mErr := cli.do(ctx, http.MethodPost, "/menu.gch", gchStatusMenuForm(), menuHeaders)
	if mErr != nil {
		return nil, mErr
	}
	if menuResp.StatusCode == http.StatusNotFound || menuResp.StatusCode == http.StatusMethodNotAllowed {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnsupportedFirmware, Message: fmt.Sprintf("ONT status menu endpoint returned HTTP %d", menuResp.StatusCode)}
	}
	if menuResp.StatusCode != http.StatusOK {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT status menu request rejected"}
	}
	if isRedirectedToLogin(menuResp) || isGCHLoginPage(menuResp.Body) || looksLikeLoginPage(menuResp.Body) || looksLikeSessionTimeout(menuResp.Body, nil) {
		// 尚未解析到任何状态页，fail-closed 归为 auth_failed，并保留 defer 登出以防会话残留。
		return nil, classifySessionLoss(false, "ONT status menu redirected to login page")
	}
	if menuResp.FinalURL == nil || menuResp.FinalURL.EscapedPath() != "/unicom.html" {
		cli.setAuthenticated("/menu.gch")
		return nil, nil
	}
	cli.setAuthenticated("/unicom.html")
	// 仅当 /unicom.html 含有 template.gch 主内容 iframe 时，顺着本次已建立的 menu.gch -> unicom.html 会话读取 GET /template.gch（无 query，同源 Referer /unicom.html）。
	if !hasGCHTemplateFrame(menuResp.Body) {
		return nil, nil
	}
	tplHeaders := map[string]string{
		"Referer": cli.refererHeader("/unicom.html"),
	}
	tplResp, tErr := cli.do(ctx, http.MethodGet, "/template.gch", nil, tplHeaders)
	if tErr != nil {
		if errors.Is(tErr, ErrRequestBudgetExceeded) {
			return nil, nil
		}
		return nil, tErr
	}
	if tplResp.StatusCode == http.StatusNotFound || tplResp.StatusCode == http.StatusMethodNotAllowed {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnsupportedFirmware, Message: fmt.Sprintf("ONT status template frame returned HTTP %d", tplResp.StatusCode)}
	}
	if tplResp.StatusCode != http.StatusOK {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT status template frame request rejected"}
	}
	if isRedirectedToLogin(tplResp) || isGCHLoginPage(tplResp.Body) || looksLikeLoginPage(tplResp.Body) || looksLikeSessionTimeout(tplResp.Body, nil) {
		return nil, classifySessionLoss(false, "ONT status template frame redirected to login page")
	}
	cli.setAuthenticated("/template.gch")
	return tplResp.Body, nil
}

func (a *Adapter) readGCHClassicStatusPages(ctx context.Context, cli *whitelistedClient, snap *adapter.ONTSnapshot, loginConfirmed bool) error {
	opticalEndpoints := resolveRoleEndpoints(a.cfg.ResolvedEndpoints, "optical", []string{
		"/getpage.gch?pid=1002&nextpage=pon_status_link_info_t.gch",
		"/getpage.gch?pid=1002&nextpage=pon_optical_info_t.gch",
	})
	devInfoEndpoints := resolveRoleEndpoints(a.cfg.ResolvedEndpoints, "dev_info", []string{
		"/getpage.gch?pid=1002&nextpage=status_dev_info_t.gch",
	})
	wanEndpoints := resolveRoleEndpoints(a.cfg.ResolvedEndpoints, "wan", []string{
		"/getpage.gch?pid=1002&nextpage=eth_wan_if_t.gch",
		"/getpage.gch?pid=1002&nextpage=pon_wan_if_t.gch",
		"/getpage.gch?pid=1002&nextpage=status_wan_if_t.gch",
	})

	readOK := 0

	for _, ep := range opticalEndpoints {
		_, kv, ok, authOrFatalErr := fetchGCHStatusPage(ctx, cli, ep, loginConfirmed && hasParsedStatusPage(snap))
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

	for _, ep := range devInfoEndpoints {
		_, kv, ok, authOrFatalErr := fetchGCHStatusPage(ctx, cli, ep, loginConfirmed && hasParsedStatusPage(snap))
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

	for _, ep := range wanEndpoints {
		resp, _, ok, authOrFatalErr := fetchGCHStatusPage(ctx, cli, ep, loginConfirmed && hasParsedStatusPage(snap))
		if authOrFatalErr != nil {
			return authOrFatalErr
		}
		if !ok {
			continue
		}
		readOK++
		wan, wanWarnings := ParseWANStatusFromGCH(resp.Body)
		snap.Warnings = append(snap.Warnings, wanWarnings...)
		if wan != nil || len(wanWarnings) > 0 {
			snap.WAN = wan
			snap.ResolvedEndpoints["wan"] = ep
			break
		}
	}

	if readOK == 0 {
		return &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT .gch status pages returned no authenticated data"}
	}

	if snap.Optical == nil && snap.WAN == nil && snap.Uptime == nil && snap.Device == nil {
		if loginConfirmed {
			return safeParseErr("no recognizable ONT status fields found")
		}
		return &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication unconfirmed and no status fields parsed"}
	}
	return nil
}

// readGCHTemplateStatusPages 严格顺序读取 3 个已确认只读状态子页（均带 Referer: <origin>/template.gch）：
//  1. /getpage.gch?pid=1002&nextpage=pon_status_link_info_t.gch（PON 光功率）
//  2. /getpage.gch?pid=1002&nextpage=status_ethwan_if_t.gch（IPv4 WAN）
//  3. /getpage.gch?pid=1002&nextpage=status_wanstatu_ipv6wansta_t.gch（IPv6 WAN）
//
// 任何一步出现 HTTP/网络/认证错误均立即停止返回错误（由调用方 defer 照常登出）。
func readGCHTemplateStatusPages(ctx context.Context, cli *whitelistedClient, snap *adapter.ONTSnapshot, loginConfirmed bool) error {
	const (
		epOptical = "/getpage.gch?pid=1002&nextpage=pon_status_link_info_t.gch"
		epWANv4   = "/getpage.gch?pid=1002&nextpage=status_ethwan_if_t.gch"
		epWANv6   = "/getpage.gch?pid=1002&nextpage=status_wanstatu_ipv6wansta_t.gch"
	)

	tplRef := map[string]string{"Referer": cli.refererHeader("/template.gch")}
	subpageReadOK := 0

	fetchStrict := func(ep string) (*clientResponse, bool, error) {
		resp, err := cli.do(ctx, http.MethodGet, ep, nil, tplRef)
		if err != nil {
			if errors.Is(err, ErrRequestBudgetExceeded) {
				return nil, true, nil
			}
			return nil, false, err
		}
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
			return nil, false, &adapter.AdapterError{Category: adapter.ErrCategoryUnsupportedFirmware, Message: fmt.Sprintf("ONT status subpage returned HTTP %d", resp.StatusCode)}
		}
		if resp.StatusCode != http.StatusOK {
			return nil, false, &adapter.AdapterError{Category: adapter.ErrCategoryUnreachable, Message: fmt.Sprintf("ONT status subpage returned HTTP %d", resp.StatusCode)}
		}
		sessionProven := loginConfirmed && hasParsedStatusPage(snap)
		if isRedirectedToLogin(resp) || isGCHLoginPage(resp.Body) || looksLikeLoginPage(resp.Body) {
			return nil, false, classifySessionLoss(sessionProven, "ONT redirected to login page")
		}
		if looksLikeSessionTimeout(resp.Body, nil) {
			return nil, false, classifySessionLoss(sessionProven, "ONT session expired during read")
		}
		return resp, false, nil
	}

	// 1. PON 与光功率状态页（显式按页面 /10000 与 微伏/微安 单位解析，支持 PON 连接时长）
	optResp, budgetStopped, err := fetchStrict(epOptical)
	if err != nil {
		return err
	}
	if !budgetStopped {
		subpageReadOK++
		opt, ponUptime, optWarnings := ParseOpticalAndUptimeFromGCH(optResp.Body)
		snap.Warnings = append(snap.Warnings, optWarnings...)
		if opt != nil {
			snap.Optical = opt
			snap.ResolvedEndpoints["optical"] = epOptical
		}
		if ponUptime != nil && snap.Uptime == nil {
			snap.Uptime = ponUptime
		}

		// 2. IPv4 WAN 连接信息页（严格白名单字段）
		wanV4Resp, budgetStoppedV4, err := fetchStrict(epWANv4)
		if err != nil {
			return err
		}
		if !budgetStoppedV4 {
			subpageReadOK++
			wanV4, wanV4Warnings := ParseWANStatusFromGCH(wanV4Resp.Body)
			snap.Warnings = append(snap.Warnings, wanV4Warnings...)
			if wanV4 != nil {
				snap.WAN = MergeWANStatus(snap.WAN, wanV4)
				snap.ResolvedEndpoints["wan"] = epWANv4
			}

			// 3. IPv6 WAN 连接信息页（严格白名单字段）
			wanV6Resp, budgetStoppedV6, err := fetchStrict(epWANv6)
			if err != nil {
				return err
			}
			if !budgetStoppedV6 {
				subpageReadOK++
				wanV6, wanV6Warnings := ParseWANStatusFromGCH(wanV6Resp.Body)
				snap.Warnings = append(snap.Warnings, wanV6Warnings...)
				if wanV6 != nil {
					snap.WAN = MergeWANStatus(snap.WAN, wanV6)
					snap.ResolvedEndpoints["wan_v6"] = epWANv6
				}
			}
		}
	}

	if subpageReadOK == 0 {
		return &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT .gch status pages returned no authenticated data"}
	}
	if snap.Optical == nil && snap.WAN == nil && snap.Uptime == nil && snap.Device == nil {
		if loginConfirmed {
			return safeParseErr("no recognizable ONT status fields found")
		}
		return &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication unconfirmed and no status fields parsed"}
	}
	return nil
}

func fetchGCHStatusPage(ctx context.Context, cli *whitelistedClient, ep string, loginConfirmed bool) (*clientResponse, map[string]string, bool, error) {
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
	if isRedirectedToLogin(resp) || isGCHLoginPage(resp.Body) || looksLikeLoginPage(resp.Body) {
		return nil, nil, false, classifySessionLoss(loginConfirmed, "ONT redirected to login page")
	}
	if looksLikeSessionTimeout(resp.Body, nil) {
		return nil, nil, false, classifySessionLoss(loginConfirmed, "ONT session expired during read")
	}
	kv := ParseGCHParams(resp.Body)
	if len(kv) == 0 {
		return nil, nil, false, nil
	}
	return resp, kv, true, nil
}

func evaluateGCHLoginResponse(cli *whitelistedClient, preLoginCookies map[string]string, resp *clientResponse) (bool, error) {
	if resp == nil {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	}
	// 登录端点返回 404/405 归类为 unsupported_firmware，不误导用户以为密码错误。
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryUnsupportedFirmware, Message: fmt.Sprintf("ONT login endpoint returned HTTP %d", resp.StatusCode)}
	}
	if resp.StatusCode != http.StatusOK {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	}
	trimmed := bytes.TrimSpace(resp.Body)
	if len(trimmed) == 0 {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT login returned empty response"}
	}
	if trimmed[0] == '{' || trimmed[0] == '[' || strings.Contains(strings.ToLower(resp.ContentType), "json") {
		if isBodyLockedJSONOrText(trimmed) {
			return false, &adapter.AdapterError{Category: adapter.ErrCategoryRateLimited, Message: "ONT web login is temporarily locked"}
		}
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	}
	kv := ParseGCHParams(trimmed)
	if isGCHLoginPageLocked(kv, trimmed) {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryRateLimited, Message: "ONT web login is temporarily locked"}
	}
	if isRedirectedToLogin(resp) || looksLikeGCHLoginFailure(trimmed) || isGCHLoginPage(trimmed) || looksLikeLoginPage(trimmed) {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	}
	confirmed := cli.hasNewOrChangedSessionCookie(preLoginCookies, resp.SetCookies)
	return confirmed, nil
}
