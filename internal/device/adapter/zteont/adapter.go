package zteont

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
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

// NormalizeAccountType 校验并规范化光猫账号角色（仅允许 user | admin，空串默认 user）。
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
	AccountType          string // 账号角色（"user" | "admin"，默认 "user"）
	Interface            string
	Timeout              time.Duration
	InsecureSkipVerify   bool
	FirmwareFamily       string                         // 已持久化的固件代际（"lua_xml" | "gch"），非空时跳过代际识别 GET
	LoginPath            string                         // 已持久化的登录入口路径（"/?_type=loginData&_tag=login_entry" | "/login.gch" | "/"）
	ResolvedEndpoints    map[string]string              // 已确认的状态页端点（optical/dev_info/wan），非空时仅请求已确认端点
	OnDetected           func(family, loginPath string) // 纯 GET 识别出固件代际与登录路径后立即回调，便于持久化
	CaptureDir           string                         // 可选本地脱敏抓取目录（仅本地开发通过环境变量开启，默认关闭）
	MaxSessionRequests   int                            // 可选单次会话请求上限（仅允许收紧，不可超过安全默认上限）
	Logger               *slog.Logger                   // 用于登出失败 debug 日志与脱敏端点统计日志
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

// Capabilities 声明该适配器支持的只读能力集合。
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

// ReadSnapshot 执行完整的一次「无状态会话：识别固件代际 → 单次登录 → 读取只读状态页 → 强制登出」。
// 严格规则：
//   - 每次调用新建独立内存 CookieJar，返回前必须尝试登出并丢弃会话（发送登录 POST 后即注册登出）；
//   - 固件代际仅使用 GET 识别，且登录只尝试识别出的那一代一次，绝不猜测或跨代重试；
//   - 登录判定 fail-closed：非预期响应、重定向回登录页、登录页特征、会话超时标记或 readOK==0 均归为 auth_failed；
//   - 返回错误与告警中绝不出现密码、Cookie、会话令牌或原始页面正文。
func (a *Adapter) ReadSnapshot(ctx context.Context) (snap *adapter.ONTSnapshot, retErr error) {
	cli, err := newWhitelistedClient(
		a.cfg.NetMgr,
		a.cfg.Address,
		a.cfg.Timeout,
		a.cfg.Interface,
		a.cfg.allowLoopbackForTest,
		a.cfg.InsecureSkipVerify,
		a.sessionRequestBudget(),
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
		a.logSessionSummary(cli, detectedFamily, detectedLoginPath, snap, retErr)
	}()

	// 若已持久化固件代际与登录路径，直接走已确认路径，绝不跨代或回退猜测。
	if detectedFamily == FirmwareFamilyLuaXML {
		return a.runConfiguredLuaXMLSession(ctx, cli, notifyDetected)
	}
	if detectedFamily == FirmwareFamilyGCH {
		return a.runConfiguredGCHSession(ctx, cli, notifyDetected)
	}
	return a.probeAndReadSession(ctx, cli, notifyDetected)
}

func (a *Adapter) sessionRequestBudget() int {
	maxReqs := probeMaxSessionRequests
	if strings.TrimSpace(a.cfg.FirmwareFamily) != "" && len(a.cfg.ResolvedEndpoints) > 0 {
		maxReqs = defaultMaxSessionRequests
	}
	if a.cfg.MaxSessionRequests > 0 && a.cfg.MaxSessionRequests < maxReqs {
		maxReqs = a.cfg.MaxSessionRequests
	}
	return maxReqs
}

func (a *Adapter) logSessionSummary(cli *whitelistedClient, detectedFamily, detectedLoginPath string, snap *adapter.ONTSnapshot, retErr error) {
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
}

func (a *Adapter) runConfiguredLuaXMLSession(ctx context.Context, cli *whitelistedClient, notifyDetected func(string, string)) (*adapter.ONTSnapshot, error) {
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

func (a *Adapter) runConfiguredGCHSession(ctx context.Context, cli *whitelistedClient, notifyDetected func(string, string)) (*adapter.ONTSnapshot, error) {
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

func (a *Adapter) probeAndReadSession(ctx context.Context, cli *whitelistedClient, notifyDetected func(string, string)) (*adapter.ONTSnapshot, error) {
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

	// 识别不出任何已知登录表单时直接返回 unsupported_firmware，绝不发送任何 POST。
	return nil, &adapter.AdapterError{
		Category: adapter.ErrCategoryUnsupportedFirmware,
		Message:  "unrecognized ZTE ONT web interface family",
	}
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

func resolveRoleEndpoints(resolved map[string]string, role string, candidates []string) []string {
	if ep := strings.TrimSpace(resolved[role]); ep != "" {
		return []string{ep}
	}
	return candidates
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

// isGCHStatusMenuPortal 判断 POST / 登录成功后的响应是否为带 menu.gch / flogout 的一级门户菜单页。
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
