package zteont

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	// AccountTypeUser 表示光猫普通用户账号角色（默认，对应 Right=2、_cu_url=0）。
	AccountTypeUser = "user"
	// AccountTypeAdmin 表示光猫管理员账号角色（对应 Right=1、_cu_url=1、accountType=adm）。
	AccountTypeAdmin = "admin"
)

// NormalizeAccountType 校验并规范化光猫账号角色（review-ont-1 #4：仅允许 user | admin，空串默认 user）。
func NormalizeAccountType(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", AccountTypeUser:
		return AccountTypeUser, nil
	case AccountTypeAdmin:
		return AccountTypeAdmin, nil
	default:
		return "", fmt.Errorf("invalid ONT account_type %q (allowed: user, admin)", raw)
	}
}

// Config 配置单个中兴光猫只读适配器实例（凭据仅在内存中短暂使用，绝不落日志或返回给调用方）。
type Config struct {
	NetMgr               *netx.Manager
	Address              string
	Username             string
	Password             string
	AccountType          string // 账号角色（"user" | "admin"，默认 "user"，review-ont-1 #4）
	Interface            string
	Timeout              time.Duration
	InsecureSkipVerify   bool
	FirmwareFamily       string                         // 已持久化的固件代际（"lua_xml" | "gch"），非空时跳过代际识别 GET（qa.md A1 #1）
	LoginPath            string                         // 已持久化的登录入口路径（"/?_type=loginData&_tag=login_entry" | "/login.gch" | "/"）
	ResolvedEndpoints    map[string]string              // 已确认的状态页端点（optical/dev_info/wan），非空时仅请求已确认端点（qa.md A1 #2）
	OnDetected           func(family, loginPath string) // 纯 GET 识别出固件代际与登录路径后立即回调，便于持久化（review-ont-1 #1）
	CaptureDir           string                         // 可选本地脱敏抓取目录（仅本地开发通过环境变量开启，默认关闭，qa.md A1 #3）
	MaxSessionRequests   int                            // 可选单次会话请求上限（仅允许收紧，不可超过安全默认上限）
	Logger               *slog.Logger                   // 用于 S8 登出失败 debug 日志与脱敏端点统计日志
	PreviousState        string                         // 上一次轮询的持久化状态（如 "ok"）；未变更的常规成功轮询记 Debug，状态变化或失败记 Info
	Clock                func() time.Time
	randomNumFn          func() (string, error) // 仅用于包内确定性单测；生产默认使用 crypto/rand
	allowLoopbackForTest bool
}

// Adapter 实现 zte-ont-web 光猫只读适配器（满足 Adapter / WANStatusReader / OpticalStatusReader / UptimeReader / ONTSnapshotReader）。
type Adapter struct {
	cfg        Config
	stateMu    sync.Mutex
	lastResult string
}

// NewAdapter 创建中兴光猫只读适配器。
func NewAdapter(cfg Config) (*Adapter, error) {
	if _, _, err := validateManagementAddress(cfg.Address, cfg.allowLoopbackForTest); err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.Username) == "" {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT username is required"}
	}
	acctType, err := NormalizeAccountType(cfg.AccountType)
	if err != nil {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: err.Error()}
	}
	cfg.AccountType = acctType
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &Adapter{
		cfg:        cfg,
		lastResult: strings.ToLower(strings.TrimSpace(cfg.PreviousState)),
	}, nil
}

// Name 返回适配器稳定标识符。
func (a *Adapter) Name() string {
	return AdapterID
}

// Capabilities 声明该适配器支持的只读能力集合（M5 §4.1）。
func (a *Adapter) Capabilities() []adapter.Capability {
	return []adapter.Capability{
		adapter.CapOpticalStatus,
		adapter.CapWANStatus,
		adapter.CapUptime,
	}
}

// Probe 执行一次只读登录 → 读取设备信息 → 登出。
func (a *Adapter) Probe(ctx context.Context) (*adapter.DeviceInfo, error) {
	snap, err := a.ReadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if snap.Device == nil {
		return &adapter.DeviceInfo{Vendor: "ZTE"}, nil
	}
	return snap.Device, nil
}

// ReadOpticalStatus 读取只读 PON 与光模块状态（单次无状态会话，读后即登出）。
func (a *Adapter) ReadOpticalStatus(ctx context.Context) (*adapter.OpticalStatus, error) {
	snap, err := a.ReadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return snap.Optical, nil
}

// ReadWANStatus 读取只读 WAN 口状态（单次无状态会话，读后即登出）。
func (a *Adapter) ReadWANStatus(ctx context.Context) (*adapter.WANStatus, error) {
	snap, err := a.ReadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return snap.WAN, nil
}

// ReadUptime 读取只读在线时长（单次无状态会话，读后即登出）。
func (a *Adapter) ReadUptime(ctx context.Context) (*adapter.UptimeStatus, error) {
	snap, err := a.ReadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return snap.Uptime, nil
}

// ReadSnapshot 执行完整的一次「无状态会话：识别固件代际 → 单次登录 → 读取只读状态页 → 强制登出」（M5 D8 / B1 / qa.md A1）。
// 严格规则：
//   - 每次调用新建独立内存 CookieJar，返回前必须尝试登出并丢弃会话（S8：发送登录 POST 后即注册登出）；
//   - 固件代际仅使用 GET 识别，且登录只尝试识别出的那一代一次，绝不猜测或跨代重试；
//   - 登录判定 fail-closed（B1）：非预期响应、重定向回登录页、登录页特征、会话超时标记或 readOK==0 均归为 auth_failed；
//   - 返回错误与告警中绝不出现密码、Cookie、会话令牌或原始页面正文。
func (a *Adapter) ReadSnapshot(ctx context.Context) (snap *adapter.ONTSnapshot, retErr error) {
	maxReqs := probeMaxSessionRequests
	if strings.TrimSpace(a.cfg.FirmwareFamily) != "" && len(a.cfg.ResolvedEndpoints) > 0 {
		maxReqs = defaultMaxSessionRequests
	}
	if a.cfg.MaxSessionRequests > 0 && a.cfg.MaxSessionRequests < maxReqs {
		maxReqs = a.cfg.MaxSessionRequests
	}

	cli, err := newWhitelistedClient(
		a.cfg.NetMgr,
		a.cfg.Address,
		a.cfg.Timeout,
		a.cfg.Interface,
		a.cfg.allowLoopbackForTest,
		a.cfg.InsecureSkipVerify,
		maxReqs,
	)
	if err != nil {
		return nil, err
	}
	cli.captureDir = strings.TrimSpace(a.cfg.CaptureDir)

	detectedFamily := strings.ToLower(strings.TrimSpace(a.cfg.FirmwareFamily))
	detectedLoginPath := strings.TrimSpace(a.cfg.LoginPath)
	notifyDetected := func(fam, loginPath string) {
		detectedFamily = fam
		detectedLoginPath = loginPath
		if a.cfg.OnDetected != nil {
			a.cfg.OnDetected(fam, loginPath)
		}
	}

	defer func() {
		if a.cfg.Logger == nil {
			return
		}
		stats := cli.endpointStats()
		total := 0
		parts := make([]string, 0, len(stats))
		for _, st := range stats {
			total += st.Count
			parts = append(parts, fmt.Sprintf("%s %s -> %d (x%d)", st.Method, st.Target, st.StatusCode, st.Count))
		}
		resTag := "ok"
		if retErr != nil {
			resTag = adapter.ErrorCategory(retErr)
		}
		fam := detectedFamily
		if snap != nil && snap.FirmwareFamily != "" {
			fam = snap.FirmwareFamily
		}
		lp := detectedLoginPath
		if snap != nil && snap.LoginPath != "" {
			lp = snap.LoginPath
		}
		a.stateMu.Lock()
		prevResult := a.lastResult
		a.lastResult = resTag
		a.stateMu.Unlock()

		// 常规连续成功且固件/登录入口未变化时记 Debug，避免每 5 分钟产生噪音日志；
		// 首次成功、状态切换或失败时记 Info，便于运维定位。
		unchangedSuccess := resTag == "ok" && prevResult == "ok" &&
			(strings.TrimSpace(a.cfg.FirmwareFamily) == "" || fam == strings.ToLower(strings.TrimSpace(a.cfg.FirmwareFamily))) &&
			(strings.TrimSpace(a.cfg.LoginPath) == "" || lp == strings.TrimSpace(a.cfg.LoginPath))
		logFn := a.cfg.Logger.Info
		if unchangedSuccess {
			logFn = a.cfg.Logger.Debug
		}
		logFn("zte-ont session finished",
			"result", resTag,
			"firmware_family", fam,
			"login_path", lp,
			"total_requests", total,
			"endpoints", strings.Join(parts, "; "),
		)
	}()

	family := detectedFamily

	// qa.md A1 #1 & review-ont-1 #1：若已持久化固件代际与登录路径，直接走已确认路径，绝不跨代或回退猜测。
	if family == FirmwareFamilyLuaXML {
		const luaLoginPath = "/?_type=loginData&_tag=login_entry"
		entryResp, err := cli.do(ctx, http.MethodGet, luaLoginPath, nil, nil)
		if err != nil {
			return nil, err
		}
		if entryResp.StatusCode == http.StatusOK && isLuaXMLLoginEntry(entryResp.Body) {
			notifyDetected(FirmwareFamilyLuaXML, luaLoginPath)
			return a.readLuaXMLSession(ctx, cli, entryResp.Body)
		}
		return nil, &adapter.AdapterError{
			Category: adapter.ErrCategoryUnsupportedFirmware,
			Message:  "configured Lua/XML ONT login entry unavailable",
		}
	}
	if family == FirmwareFamilyGCH {
		savedPath := strings.TrimSpace(a.cfg.LoginPath)
		if savedPath == "/login.gch" || savedPath == "/" {
			resp, gErr := cli.do(ctx, http.MethodGet, savedPath, nil, nil)
			if gErr != nil {
				return nil, gErr
			}
			if resp.StatusCode == http.StatusOK && isGCHLoginPage(resp.Body) {
				notifyDetected(FirmwareFamilyGCH, savedPath)
				return a.readGCHSession(ctx, cli, savedPath, resp.Body)
			}
			return nil, &adapter.AdapterError{
				Category: adapter.ErrCategoryUnsupportedFirmware,
				Message:  "configured .gch ONT login page unavailable",
			}
		}
		// 兼容仅有 firmware_family="gch" 尚无 login_path 的历史配置：仅 GET 探测一次并锁定命中路径。
		gchResp, gchErr := cli.do(ctx, http.MethodGet, "/login.gch", nil, nil)
		if gchErr == nil && gchResp.StatusCode == http.StatusOK && isGCHLoginPage(gchResp.Body) {
			notifyDetected(FirmwareFamilyGCH, "/login.gch")
			return a.readGCHSession(ctx, cli, "/login.gch", gchResp.Body)
		}
		if gchErr != nil && (errors.Is(gchErr, ErrCrossHostRedirect) || adapter.ErrorCategory(gchErr) == adapter.ErrCategoryAuthFailed || adapter.ErrorCategory(gchErr) == adapter.ErrCategoryRateLimited) {
			return nil, gchErr
		}
		rootResp, rootErr := cli.do(ctx, http.MethodGet, "/", nil, nil)
		if rootErr == nil && rootResp.StatusCode == http.StatusOK && isGCHLoginPage(rootResp.Body) {
			notifyDetected(FirmwareFamilyGCH, "/")
			return a.readGCHSession(ctx, cli, "/", rootResp.Body)
		}
		return nil, &adapter.AdapterError{
			Category: adapter.ErrCategoryUnsupportedFirmware,
			Message:  "configured .gch ONT login page unavailable",
		}
	}

	// 首次识别（纯 GET，不发任何 POST）：Lua/XML 入口 → /login.gch → /
	const luaLoginPath = "/?_type=loginData&_tag=login_entry"
	entryResp, err := cli.do(ctx, http.MethodGet, luaLoginPath, nil, nil)
	if err != nil {
		return nil, err
	}
	if entryResp.StatusCode == http.StatusOK && isLuaXMLLoginEntry(entryResp.Body) {
		notifyDetected(FirmwareFamilyLuaXML, luaLoginPath)
		return a.readLuaXMLSession(ctx, cli, entryResp.Body)
	}

	gchResp, gchErr := cli.do(ctx, http.MethodGet, "/login.gch", nil, nil)
	if gchErr == nil && gchResp.StatusCode == http.StatusOK && isGCHLoginPage(gchResp.Body) {
		notifyDetected(FirmwareFamilyGCH, "/login.gch")
		return a.readGCHSession(ctx, cli, "/login.gch", gchResp.Body)
	}
	if gchErr != nil && (errors.Is(gchErr, ErrCrossHostRedirect) || adapter.ErrorCategory(gchErr) == adapter.ErrCategoryAuthFailed || adapter.ErrorCategory(gchErr) == adapter.ErrCategoryRateLimited) {
		return nil, gchErr
	}

	rootResp, rootErr := cli.do(ctx, http.MethodGet, "/", nil, nil)
	if rootErr == nil && rootResp.StatusCode == http.StatusOK && isGCHLoginPage(rootResp.Body) {
		notifyDetected(FirmwareFamilyGCH, "/")
		return a.readGCHSession(ctx, cli, "/", rootResp.Body)
	}

	// review-ont-1 #1：识别不出任何已知登录表单时直接返回 unsupported_firmware，绝不发送任何 POST。
	return nil, &adapter.AdapterError{
		Category: adapter.ErrCategoryUnsupportedFirmware,
		Message:  "unrecognized ZTE ONT web interface family",
	}
}

func (a *Adapter) readLuaXMLSession(ctx context.Context, cli *whitelistedClient, entryBody []byte) (*adapter.ONTSnapshot, error) {
	entryParams, err := ParseLuaXMLParams(entryBody)
	if err != nil {
		return nil, err
	}

	// qa.md A1 #4：登录前检查锁定状态（lockingTime > 0 或已锁定提示），直接返回 rate_limited，绝不提交登录。
	if isONTResponseLocked(entryParams, entryBody) {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryRateLimited, Message: "ONT web login is temporarily locked"}
	}

	// 获取一次性登录令牌（GET /?_type=loginData&_tag=login_token）
	tokResp, err := cli.do(ctx, http.MethodGet, "/?_type=loginData&_tag=login_token", nil, nil)
	if err != nil {
		return nil, err
	}
	if tokResp.StatusCode != http.StatusOK {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnsupportedFirmware, Message: "failed to retrieve ONT login token"}
	}
	tokParams, err := ParseLuaXMLParams(tokResp.Body)
	if err != nil {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnsupportedFirmware, Message: "failed to parse ONT login token response"}
	}

	// M6：拿不到 Frm_Logintoken 时立刻返回 unsupported_firmware，绝不回退为明文密码猜测登录。
	loginToken := firstParam(tokParams, "Frm_Logintoken", "login_token", "ajax_response_xml_root")
	if loginToken == "" {
		return nil, &adapter.AdapterError{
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

	// S8：在发出登录 POST 前即注册登出，即便 POST 出现传输错误也会尝试登出释放可能已建立的会话。
	shouldLogout := true
	defer func() {
		if !shouldLogout {
			return
		}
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
	// review-ont-5 #3：登录成功后标记已认证状态，后续只读 GET 自动附带同源 Referer。
	cli.setAuthenticated("/")

	snap := &adapter.ONTSnapshot{
		ReadAt:            a.cfg.Clock().UTC(),
		FirmwareFamily:    FirmwareFamilyLuaXML,
		LoginPath:         "/?_type=loginData&_tag=login_entry",
		ResolvedEndpoints: make(map[string]string, 3),
	}

	// M10 + qa.md A1 #2：按页面职责分别读取与解析，绝不把所有页面混进同一个扁平 map。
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
		resp, kv, ok, authOrFatalErr := fetchLuaStatusPage(ctx, cli, ep, loginConfirmed && hasParsedStatusPage(snap))
		if authOrFatalErr != nil {
			return nil, authOrFatalErr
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
		_ = resp
	}

	// 2. 设备信息与在线时长页
	for _, ep := range devInfoEndpoints {
		_, kv, ok, authOrFatalErr := fetchLuaStatusPage(ctx, cli, ep, loginConfirmed && hasParsedStatusPage(snap))
		if authOrFatalErr != nil {
			return nil, authOrFatalErr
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
			return nil, authOrFatalErr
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
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT status pages returned no authenticated data"}
	}

	if snap.Optical == nil && snap.WAN == nil && snap.Uptime == nil && snap.Device == nil {
		// 仅当登录已收到明确成功信号（如会话 Cookie 或 SUCC）时才归为 parse_failed；否则 fail-closed 归为 auth_failed。
		if loginConfirmed {
			return nil, safeParseErr("no recognizable ONT status fields found")
		}
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication unconfirmed and no status fields parsed"}
	}

	snap.EndpointStats = cli.endpointStats()
	return snap, nil
}

// hasParsedStatusPage 判断本次会话是否已成功解析出至少一个受保护状态页的有效数据。
func hasParsedStatusPage(snap *adapter.ONTSnapshot) bool {
	return snap != nil && (snap.Optical != nil || snap.WAN != nil || snap.Uptime != nil || snap.Device != nil)
}

// classifySessionLoss 区分「本次会话已确认登录且成功解析过至少一个状态页后被挤掉/过期」与「登录失败或首状态页即被拒」：
// 仅当 sessionProven=true 时归为 session_expired（不暂停轮询），否则一律 fail-closed 归为 auth_failed。
func classifySessionLoss(sessionProven bool, msg string) *adapter.AdapterError {
	if sessionProven {
		return &adapter.AdapterError{Category: adapter.ErrCategorySessionExpired, Message: msg}
	}
	return &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: msg}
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

// generateUserRandomNum 使用 crypto/rand 生成 8 位随机十进制数 [10000000, 99999999]（与页面 JS 范围一致，review-ont-1 #3）。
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
	// review-ont-1 #1：登录提交目标严格等于本次识别返回登录表单的路径（仅允许 /login.gch 或 /）。
	if loginPath != "/login.gch" && loginPath != "/" {
		return nil, ErrEndpointNotAllowed
	}

	initParams := ParseGCHParams(loginPage)
	if isGCHLoginPageLocked(initParams, loginPage) {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryRateLimited, Message: "ONT web login is temporarily locked"}
	}

	formSpec := parseGCHLoginForm(loginPage)
	var form orderedForm

	if formSpec.UsesSHA256Random {
		// review-ont-1 #3 & review-ont-3 #1/#2：动态 SHA-256 随机盐表单（如运营商定制 GET /）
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
		form = make(orderedForm, 0, len(domFields))
		for _, f := range domFields {
			if formSpec.hasField(f.Key) {
				form = append(form, f)
			}
		}
	} else {
		// 传统经典 .gch 静态表单（如 /login.gch）：仅提交页面中出现的字段。
		loginToken := formSpec.LoginToken
		if loginToken == "" {
			loginToken = firstParam(initParams, "Frm_Logintoken")
		}
		form = orderedForm{
			{Key: "action", Value: "login"},
		}
		if formSpec.hasField("Username") || formSpec.HasUsernameInput || len(formSpec.Fields) == 0 {
			form = append(form, formField{Key: "Username", Value: a.cfg.Username})
		}
		form = append(form, formField{Key: "Password", Value: a.cfg.Password})
		if loginToken != "" {
			form = append(form, formField{Key: "Frm_Logintoken", Value: loginToken})
		}
	}

	// S8 & review-ont-5 #1：登录 POST 发出前即注册登出，确保即便出现传输错误也尝试释放会话。
	// 当登录入口为根路径 "/" 时，真实登出端点为 POST /（固定表单 logout=1&menuSucc=）；经典 /login.gch 沿用 POST /logout.gch。
	shouldLogout := true
	logoutPath := "/logout.gch"
	var logoutForm formEncoder = orderedForm{{Key: "logout", Value: "1"}}
	if loginPath == "/" {
		logoutPath = "/"
		logoutForm = gchRootLogoutForm()
	}
	defer func() {
		if !shouldLogout {
			return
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
	// review-ont-5 #3：登录成功后标记已认证状态，所有后续只读 GET 自动附带同源 Referer。
	cli.setAuthenticated(loginPath)

	// review-ont-5 #2：若登录返回一级门户菜单页（含 flogout/menu.gch/menuSucc），仅提交固定只读状态菜单表单 logout=&menuSucc=status。
	var templateBody []byte
	if loginPath == "/" && isGCHStatusMenuPortal(loginResp.Body) {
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
		if menuResp.FinalURL != nil && menuResp.FinalURL.EscapedPath() == "/unicom.html" {
			cli.setAuthenticated("/unicom.html")
			// 仅当 /unicom.html 含有 template.gch 主内容 iframe 时，顺着本次已建立的 menu.gch -> unicom.html 会话读取 GET /template.gch（无 query，同源 Referer /unicom.html）。
			if hasGCHTemplateFrame(menuResp.Body) {
				tplHeaders := map[string]string{
					"Referer": cli.refererHeader("/unicom.html"),
				}
				tplResp, tErr := cli.do(ctx, http.MethodGet, "/template.gch", nil, tplHeaders)
				if tErr != nil {
					if !errors.Is(tErr, ErrRequestBudgetExceeded) {
						return nil, tErr
					}
				} else {
					if tplResp.StatusCode == http.StatusNotFound || tplResp.StatusCode == http.StatusMethodNotAllowed {
						return nil, &adapter.AdapterError{Category: adapter.ErrCategoryUnsupportedFirmware, Message: fmt.Sprintf("ONT status template frame returned HTTP %d", tplResp.StatusCode)}
					}
					if tplResp.StatusCode != http.StatusOK {
						return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT status template frame request rejected"}
					}
					if isRedirectedToLogin(tplResp) || isGCHLoginPage(tplResp.Body) || looksLikeLoginPage(tplResp.Body) || looksLikeSessionTimeout(tplResp.Body, nil) {
						return nil, classifySessionLoss(false, "ONT status template frame redirected to login page")
					}
					templateBody = tplResp.Body
					cli.setAuthenticated("/template.gch")
				}
			}
		} else {
			cli.setAuthenticated("/menu.gch")
		}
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
			return nil, authOrFatalErr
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
			return nil, authOrFatalErr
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
			return nil, authOrFatalErr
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
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT .gch status pages returned no authenticated data"}
	}

	if snap.Optical == nil && snap.WAN == nil && snap.Uptime == nil && snap.Device == nil {
		if loginConfirmed {
			return nil, safeParseErr("no recognizable ONT status fields found")
		}
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication unconfirmed and no status fields parsed"}
	}

	snap.EndpointStats = cli.endpointStats()
	return snap, nil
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

func resolveRoleEndpoints(resolved map[string]string, role string, candidates []string) []string {
	if ep := strings.TrimSpace(resolved[role]); ep != "" {
		return []string{ep}
	}
	return candidates
}

// evaluateLuaLoginResponse 按 B1 fail-closed 原则判定 Lua/XML 登录响应：
//   - 空响应、非 200、JSON、HTML、非法 XML、含任何错误字段或登录页标记 -> 立刻返回 auth_failed（锁定则返回 rate_limited）；
//   - 仅当出现明确成功信号（会话 Cookie、sess_token、IF_ERRORSTR=SUCC 等）时返回 confirmed=true；
//   - 干净空 XML 根在无显式错误时返回 confirmed=false，后续状态页若无有效结构仍一律归为 auth_failed。
func evaluateLuaLoginResponse(cli *whitelistedClient, preLoginCookies map[string]string, resp *clientResponse) (bool, error) {
	if resp == nil {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT login rejected"}
	}
	// review-ont-1 #2：登录端点返回 404/405 归类为 unsupported_firmware，不误导用户以为密码错误。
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

func evaluateGCHLoginResponse(cli *whitelistedClient, preLoginCookies map[string]string, resp *clientResponse) (bool, error) {
	if resp == nil {
		return false, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	}
	// review-ont-1 #2：登录端点返回 404/405 归类为 unsupported_firmware，不误导用户以为密码错误。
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

func isRedirectedToLogin(resp *clientResponse) bool {
	if resp == nil || !resp.Redirected || resp.FinalURL == nil {
		return false
	}
	p := strings.ToLower(strings.TrimSpace(resp.FinalURL.Path))
	q := resp.FinalURL.Query()
	if p == "/login.gch" || p == "/index.gch" {
		return true
	}
	if (p == "" || p == "/") && (resp.FinalURL.RawQuery == "" || strings.EqualFold(q.Get("_type"), "loginData")) {
		return true
	}
	return false
}

func looksLikeHTMLDocument(trimmed []byte) bool {
	lower := strings.ToLower(string(trimmed))
	return strings.HasPrefix(lower, "<!doctype") ||
		strings.HasPrefix(lower, "<html") ||
		strings.Contains(lower, "<html") ||
		strings.Contains(lower, "<form")
}

func looksLikeLoginPage(body []byte) bool {
	lower := strings.ToLower(string(body))
	for _, sig := range []string{
		"frm_logintoken",
		"frm_username",
		"frm_password",
		"loginform",
		"id=\"loginform\"",
		"id='loginform'",
		"login_entry",
		"login.gch",
		"<title>login",
		"action=\"login\"",
		"action='login'",
		"name=\"username\"",
		"name=\"password\"",
	} {
		if strings.Contains(lower, sig) {
			return true
		}
	}
	return false
}

func looksLikeSessionTimeout(body []byte, kv map[string]string) bool {
	if kv != nil {
		if strings.TrimSpace(kv["login_need_refresh"]) == "1" {
			return true
		}
		if errStr := strings.TrimSpace(firstParam(kv, "IF_ERRORSTR", "loginErrMsg")); errStr != "" && !strings.EqualFold(errStr, "SUCC") {
			return true
		}
		if errType := strings.TrimSpace(firstParam(kv, "IF_ERRORTYPE")); errType != "" && errType != "0" && !strings.EqualFold(errType, "SUCC") {
			return true
		}
	}
	lower := strings.ToLower(string(body))
	for _, sig := range []string{
		"sessiontimeout",
		"session timeout",
		"session_timeout",
		"session expired",
		"needlogin",
		"need_login",
		"not login",
		"please login",
		"re-login",
		"login_need_refresh>1<",
	} {
		if strings.Contains(lower, sig) {
			return true
		}
	}
	return false
}

func isONTResponseLocked(params map[string]string, body []byte) bool {
	if params != nil {
		if lockRaw := firstParam(params, "lockingTime", "lockTime", "lock_time"); lockRaw != "" {
			if n, err := strconv.ParseFloat(lockRaw, 64); err == nil && n > 0 {
				return true
			}
			if lockRaw != "0" {
				return true
			}
		}
		for _, k := range []string{"loginErrMsg", "promptMsg", "IF_ERRORSTR"} {
			if v := strings.ToLower(firstParam(params, k)); v != "" {
				if strings.Contains(v, "lock") || strings.Contains(v, "锁定") {
					return true
				}
			}
		}
	}
	return isBodyLockedJSONOrText(body)
}

func isBodyLockedJSONOrText(body []byte) bool {
	lower := strings.ToLower(string(body))
	// 检查 JSON 中显式非零 lockingTime
	if idx := strings.Index(lower, "\"lockingtime\""); idx >= 0 {
		rest := lower[idx+len("\"lockingtime\""):]
		if colon := strings.IndexByte(rest, ':'); colon >= 0 {
			num := floatExtract.FindString(rest[colon+1:])
			if n, err := strconv.ParseFloat(num, 64); err == nil && n > 0 {
				return true
			}
		}
	}
	for _, sig := range []string{"account is locked", "login is locked", "temporarily locked", "too many failed", "账号已锁定", "用户已锁定"} {
		if strings.Contains(lower, sig) {
			return true
		}
	}
	return false
}

func isLuaXMLLoginEntry(body []byte) bool {
	s := string(body)
	return strings.Contains(s, "<ajax_response_xml_root") || strings.Contains(s, "login_need_refresh")
}

func isGCHLoginPage(body []byte) bool {
	s := string(body)
	return strings.Contains(s, "Frm_Logintoken") ||
		strings.Contains(s, "login.gch") ||
		strings.Contains(s, "Frm_Username") ||
		strings.Contains(s, "Frm_Password")
}

// isGCHStatusMenuPortal 判断 POST / 登录成功后的响应是否为带 menu.gch / flogout 的一级门户菜单页（review-ont-5 #2）。
func isGCHStatusMenuPortal(body []byte) bool {
	s := string(body)
	return strings.Contains(s, "menu.gch") &&
		strings.Contains(s, "menuSucc") &&
		strings.Contains(s, "flogout")
}

func looksLikeGCHLoginFailure(body []byte) bool {
	s := strings.ToLower(string(body))
	return strings.Contains(s, "login_err") ||
		strings.Contains(s, "invalid username") ||
		strings.Contains(s, "password error") ||
		strings.Contains(s, "err_login") ||
		strings.Contains(s, "密码错误")
}
