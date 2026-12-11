package zteont

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/netx"
)

// Config 配置单个中兴光猫只读适配器实例（凭据仅在内存中短暂使用，绝不落日志或返回给调用方）。
type Config struct {
	NetMgr               *netx.Manager
	Address              string
	Username             string
	Password             string
	Interface            string
	Timeout              time.Duration
	InsecureSkipVerify   bool
	Clock                func() time.Time
	allowLoopbackForTest bool
}

// Adapter 实现 zte-ont-web 光猫只读适配器（满足 Adapter / WANStatusReader / OpticalStatusReader / UptimeReader / ONTSnapshotReader）。
type Adapter struct {
	cfg Config
}

// NewAdapter 创建中兴光猫只读适配器。
func NewAdapter(cfg Config) (*Adapter, error) {
	if _, _, err := validateManagementAddress(cfg.Address, cfg.allowLoopbackForTest); err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.Username) == "" {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT username is required"}
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &Adapter{cfg: cfg}, nil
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

// ReadSnapshot 执行完整的一次「无状态会话：检测固件代际 → 单次登录 → 读取只读状态页 → 强制登出」（M5 D8）。
// 严格规则：
//   - 每次调用新建独立内存 CookieJar，返回前必须尝试登出并丢弃会话；
//   - 绝不尝试多种密码哈希或重试登录：登录失败一次即立即返回 auth_failed；
//   - 返回错误与告警中绝不出现密码、Cookie、会话令牌或原始页面正文。
func (a *Adapter) ReadSnapshot(ctx context.Context) (*adapter.ONTSnapshot, error) {
	cli, err := newWhitelistedClient(
		a.cfg.NetMgr,
		a.cfg.Address,
		a.cfg.Timeout,
		a.cfg.Interface,
		a.cfg.allowLoopbackForTest,
		a.cfg.InsecureSkipVerify,
	)
	if err != nil {
		return nil, err
	}

	// 1. 先只读探测 Lua/XML 登录入口（现代 ZTE 固件）或经典 /login.gch 入口，不提交任何凭据。
	code, entryBody, err := cli.do(ctx, http.MethodGet, "/?_type=loginData&_tag=login_entry", nil, nil)
	if err != nil {
		return nil, err
	}
	if code == http.StatusOK && isLuaXMLLoginEntry(entryBody) {
		return a.readLuaXMLSession(ctx, cli, entryBody)
	}

	// 尝试经典 .gch 入口（只读 GET）
	gchCode, gchBody, gchErr := cli.do(ctx, http.MethodGet, "/login.gch", nil, nil)
	if gchErr == nil && gchCode == http.StatusOK && isGCHLoginPage(gchBody) {
		return a.readGCHSession(ctx, cli, gchBody)
	}

	rootCode, rootBody, rootErr := cli.do(ctx, http.MethodGet, "/", nil, nil)
	if rootErr == nil && rootCode == http.StatusOK && isGCHLoginPage(rootBody) {
		return a.readGCHSession(ctx, cli, rootBody)
	}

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

	// 若设备当前处于锁定状态（lockingTime > 0），立刻返回 rate_limited，绝不继续登录尝试。
	if lockTime := strings.TrimSpace(entryParams["lockingTime"]); lockTime != "" && lockTime != "0" {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryRateLimited, Message: "ONT web login is temporarily locked"}
	}

	// 获取一次性登录令牌（GET /?_type=loginData&_tag=login_token）
	tokCode, tokBody, err := cli.do(ctx, http.MethodGet, "/?_type=loginData&_tag=login_token", nil, nil)
	if err != nil {
		return nil, err
	}
	if tokCode != http.StatusOK {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryParseFailed, Message: "failed to retrieve ONT login token"}
	}
	tokParams, err := ParseLuaXMLParams(tokBody)
	if err != nil {
		return nil, err
	}

	loginToken := firstParam(tokParams, "Frm_Logintoken", "login_token", "ajax_response_xml_root")
	sessionToken := firstParam(entryParams, "_sessionTmpToken", "sessionToken")
	if sessionToken == "" {
		sessionToken = firstParam(tokParams, "_sessionTmpToken", "sessionToken")
	}

	// ZTE Lua/XML 固件标准登录密码哈希：SHA-256(password + loginToken)（仅提交一次，绝不暴力试探）。
	pwdPayload := a.cfg.Password
	if loginToken != "" {
		sum := sha256.Sum256([]byte(a.cfg.Password + loginToken))
		pwdPayload = hex.EncodeToString(sum[:])
	}

	form := url.Values{}
	form.Set("action", "login")
	form.Set("Username", a.cfg.Username)
	form.Set("Password", pwdPayload)
	if loginToken != "" {
		form.Set("Frm_Logintoken", loginToken)
	}
	if sessionToken != "" {
		form.Set("_sessionTOKEN", sessionToken)
	}

	loginCode, loginBody, err := cli.do(ctx, http.MethodPost, "/?_type=loginData&_tag=login_entry", form, nil)
	if err != nil {
		return nil, err
	}
	if loginCode != http.StatusOK {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT login rejected"}
	}
	loginResp, pErr := ParseLuaXMLParams(loginBody)
	if pErr == nil {
		if errMsg := firstParam(loginResp, "loginErrMsg", "IF_ERRORSTR"); errMsg != "" && !strings.EqualFold(errMsg, "SUCC") {
			return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
		}
		if needRefresh := strings.TrimSpace(loginResp["login_need_refresh"]); needRefresh == "0" && strings.TrimSpace(loginResp["login_status"]) == "fail" {
			return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
		}
	}

	// 无论后续读取成败，均尝试登出以释放网页会话（D8）。
	defer func() {
		logoutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		outForm := url.Values{}
		outForm.Set("action", "logout")
		if sessionToken != "" {
			outForm.Set("_sessionTOKEN", sessionToken)
		}
		_, _, _ = cli.do(logoutCtx, http.MethodPost, "/?_type=loginData&_tag=logout_entry", outForm, nil)
	}()

	snap := &adapter.ONTSnapshot{
		ReadAt: a.cfg.Clock().UTC(),
	}

	// 只读查询光功率 / PON、设备信息 / 在线时长、WAN 状态
	mergedParams := make(map[string]string)
	readEndpoints := []string{
		"/?_type=menuData&_tag=optical_info",
		"/?_type=menuData&_tag=status_dev_info",
		"/?_type=menuData&_tag=wan_status",
	}
	readOK := 0
	for _, ep := range readEndpoints {
		sc, body, rErr := cli.do(ctx, http.MethodGet, ep, nil, nil)
		if rErr != nil {
			if adapter.ErrorCategory(rErr) == adapter.ErrCategoryAuthFailed {
				return nil, rErr
			}
			continue
		}
		if sc != http.StatusOK {
			continue
		}
		kv, kErr := ParseLuaXMLParams(body)
		if kErr != nil {
			continue
		}
		if strings.EqualFold(kv["login_need_refresh"], "1") && kv["IF_ERRORSTR"] == "Session Timeout" {
			return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT session expired during read"}
		}
		readOK++
		for k, v := range kv {
			if _, exists := mergedParams[k]; !exists {
				mergedParams[k] = v
			}
		}
	}

	if readOK == 0 {
		return nil, safeParseErr("no Lua/XML status endpoint returned readable data")
	}

	opt, warnings := ParseOpticalFromParams(mergedParams)
	devInfo, uptime := ParseDeviceInfoAndUptimeFromParams(mergedParams)
	wan := ParseWANStatusFromParams(mergedParams)
	snap.Optical = opt
	snap.Device = devInfo
	snap.Uptime = uptime
	snap.WAN = wan
	snap.Warnings = warnings

	if snap.Optical == nil && snap.WAN == nil && snap.Uptime == nil && snap.Device == nil {
		return nil, safeParseErr("no recognizable ONT status fields found")
	}
	return snap, nil
}

func (a *Adapter) readGCHSession(ctx context.Context, cli *whitelistedClient, loginPage []byte) (*adapter.ONTSnapshot, error) {
	initParams := ParseGCHParams(loginPage)
	loginToken := firstParam(initParams, "Frm_Logintoken")

	form := url.Values{}
	form.Set("action", "login")
	form.Set("Username", a.cfg.Username)
	form.Set("Password", a.cfg.Password)
	if loginToken != "" {
		form.Set("Frm_Logintoken", loginToken)
	}

	loginCode, loginResp, err := cli.do(ctx, http.MethodPost, "/login.gch", form, nil)
	if err != nil {
		return nil, err
	}
	if loginCode != http.StatusOK || looksLikeGCHLoginFailure(loginResp) {
		return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT authentication failed"}
	}

	// D8：读完立即登出释放会话。
	defer func() {
		logoutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		outForm := url.Values{}
		outForm.Set("logout", "1")
		_, _, _ = cli.do(logoutCtx, http.MethodPost, "/logout.gch", outForm, nil)
	}()

	snap := &adapter.ONTSnapshot{
		ReadAt: a.cfg.Clock().UTC(),
	}
	mergedParams := make(map[string]string)
	pages := []string{
		"/getpage.gch?pid=1002&nextpage=pon_status_link_info_t.gch",
		"/getpage.gch?pid=1002&nextpage=status_dev_info_t.gch",
		"/getpage.gch?pid=1002&nextpage=eth_wan_if_t.gch",
	}
	readOK := 0
	for _, ep := range pages {
		sc, body, rErr := cli.do(ctx, http.MethodGet, ep, nil, nil)
		if rErr != nil {
			if adapter.ErrorCategory(rErr) == adapter.ErrCategoryAuthFailed {
				return nil, rErr
			}
			continue
		}
		if sc != http.StatusOK {
			continue
		}
		if isGCHLoginPage(body) {
			return nil, &adapter.AdapterError{Category: adapter.ErrCategoryAuthFailed, Message: "ONT redirected to login page"}
		}
		kv := ParseGCHParams(body)
		if len(kv) > 0 {
			readOK++
			for k, v := range kv {
				if _, exists := mergedParams[k]; !exists {
					mergedParams[k] = v
				}
			}
		}
	}

	if readOK == 0 {
		return nil, safeParseErr("no .gch status page returned readable data")
	}

	opt, warnings := ParseOpticalFromParams(mergedParams)
	devInfo, uptime := ParseDeviceInfoAndUptimeFromParams(mergedParams)
	wan := ParseWANStatusFromParams(mergedParams)
	snap.Optical = opt
	snap.Device = devInfo
	snap.Uptime = uptime
	snap.WAN = wan
	snap.Warnings = warnings

	if snap.Optical == nil && snap.WAN == nil && snap.Uptime == nil && snap.Device == nil {
		return nil, safeParseErr("no recognizable ONT status fields found")
	}
	return snap, nil
}

func isLuaXMLLoginEntry(body []byte) bool {
	s := string(body)
	return strings.Contains(s, "<ajax_response_xml_root") || strings.Contains(s, "login_need_refresh")
}

func isGCHLoginPage(body []byte) bool {
	s := string(body)
	return strings.Contains(s, "Frm_Logintoken") || strings.Contains(s, "login.gch") || strings.Contains(s, "Frm_Username")
}

func looksLikeGCHLoginFailure(body []byte) bool {
	s := strings.ToLower(string(body))
	return strings.Contains(s, "login_err") ||
		strings.Contains(s, "invalid username") ||
		strings.Contains(s, "password error") ||
		strings.Contains(s, "err_login") ||
		strings.Contains(s, "密码错误")
}
