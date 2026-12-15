package zteont

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/netx"
	"golang.org/x/text/encoding/simplifiedchinese"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

// newZTEStubServer 过滤宿主环境中偶发探测本机随机端口的无关 HTTP 请求（仅放行 zteont 客户端）。
func newZTEStubServer(h http.Handler) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "ohmynet/1.0" {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	}))
}

// TestZTEONTEndpointWhitelistAndAddressValidation 覆盖 M5 D7 / §4.2 / §7 #7 表格测试。
func TestZTEONTEndpointWhitelistAndAddressValidation(t *testing.T) {
	// 1. 管理地址校验：仅接受私网 IP 字面量或 http(s)://<私网 IP>[:端口]
	validAddrs := []string{
		"192.168.1.1",
		"10.0.0.1",
		"172.16.0.1",
		"http://192.168.1.1",
		"https://192.168.1.1:8443",
		"http://[fd00::1]:8080",
	}
	for _, a := range validAddrs {
		if _, _, err := ValidateManagementAddress(a); err != nil {
			t.Errorf("expected valid management address %q, got %v", a, err)
		}
	}

	invalidAddrs := []string{
		"",
		"ont.example.com",
		"http://ont.example.com",
		"http://127.0.0.1",
		"http://[::1]",
		"http://198.51.100.1",
		"http://100.64.0.1",
		"http://198.18.0.1",
		"http://169.254.1.1",
		"http://user:pass@192.168.1.1",
		"http://192.168.1.1/wlan",
		"http://192.168.1.1/?x=1",
		"http://192.168.1.1/#frag",
		"ftp://192.168.1.1",
	}
	for _, a := range invalidAddrs {
		if _, _, err := ValidateManagementAddress(a); err == nil {
			t.Errorf("expected invalid management address %q rejected, got nil", a)
		}
	}

	// 2. 端点白名单表格测试
	allowed := []struct{ method, target string }{
		{http.MethodGet, "/"},
		{http.MethodPost, "/"},
		{http.MethodGet, "/?_type=loginData&_tag=login_entry"},
		{http.MethodPost, "/?_type=loginData&_tag=login_entry"},
		{http.MethodGet, "/?_type=loginData&_tag=login_token"},
		{http.MethodPost, "/?_type=loginData&_tag=logout_entry"},
		{http.MethodGet, "/?_type=menuData&_tag=optical_info"},
		{http.MethodGet, "/?_type=menuData&_tag=status_dev_info"},
		{http.MethodGet, "/?_type=menuData&_tag=wan_status"},
		{http.MethodGet, "/login.gch"},
		{http.MethodPost, "/login.gch"},
		{http.MethodPost, "/logout.gch"},
		{http.MethodPost, "/menu.gch"},
		{http.MethodGet, "/getpage.gch?pid=1002&nextpage=pon_status_link_info_t.gch"},
		{http.MethodGet, "/getpage.gch?pid=1002&nextpage=status_dev_info_t.gch"},
		{http.MethodGet, "/getpage.gch?pid=1002&nextpage=eth_wan_if_t.gch"},
	}
	for _, tc := range allowed {
		if err := ValidateRequestTarget(tc.method, tc.target); err != nil {
			t.Errorf("expected ALLOWED %s %s, got %v", tc.method, tc.target, err)
		}
	}

	forbidden := []struct{ method, target string }{
		{http.MethodPut, "/"},
		{http.MethodDelete, "/?_type=menuData&_tag=optical_info"},
		{http.MethodPost, "/?_type=menuData&_tag=optical_info"},
		{http.MethodPost, "/?_type=loginData&_tag=login_token"},
		{http.MethodGet, "/?_type=loginData&_tag=logout_entry"},
		{http.MethodGet, "/?_type=menuData&_tag=wlan_basic"},
		{http.MethodGet, "/?_type=menuData&_tag=reboot"},
		{http.MethodGet, "/?_type=menuData&_tag=backup"},
		{http.MethodGet, "/?_type=menuData&_tag=upgrade"},
		{http.MethodGet, "/?_type=menuData&_tag=optical_info&extra=1"},
		{http.MethodGet, "/getpage.gch?pid=1002&nextpage=wlan_basic_t.gch"},
		{http.MethodGet, "/getpage.gch?pid=1002&nextpage=manager_dev_conf_t.gch"},
		{http.MethodGet, "/getpage.gch?pid=1002&nextpage=web_shell_cmd.gch"},
		{http.MethodPost, "/getpage.gch?pid=1002&nextpage=pon_status_link_info_t.gch"},
		{http.MethodGet, "/logout.gch"},
		{http.MethodGet, "/menu.gch"},
		{http.MethodPost, "/menu.gch?menuSucc=status"},
		{http.MethodGet, "/web_shell_cmd.gch"},
		{http.MethodGet, "/backup.cfg"},
		{http.MethodGet, "/getpage.gch?pid=1002&nextpage=../etc/passwd"},
		{http.MethodGet, "/%2e%2e/etc/passwd"},
		{http.MethodGet, "//198.51.100.1/"},
	}
	for _, tc := range forbidden {
		if err := ValidateRequestTarget(tc.method, tc.target); err == nil {
			t.Errorf("expected FORBIDDEN %s %s, got nil", tc.method, tc.target)
		}
	}
}

// TestZTEONTLuaXMLFullFlowLoginReadLogoutAndZeroLeakSentinel 覆盖 M5 §7 #7：
// 基于脱敏 fixture 的假光猫完成登录 → 读取光功率/设备/WAN → 登出全流程，并验证哨兵凭据/Cookie/令牌零泄露。
func TestZTEONTLuaXMLFullFlowLoginReadLogoutAndZeroLeakSentinel(t *testing.T) {
	const (
		sentinelPass   = "SENTINEL_ONT_PASS_998877"
		sentinelCookie = "SID=SENTINEL_SESSION_COOKIE_445566"
		sentinelToken  = "SANDBOX_SESSION_TMP_TOKEN_0001"
	)

	var (
		mu         sync.Mutex
		loggedIn   bool
		loggedOut  bool
		loginCalls int
	)

	expectedHashBytes := sha256.Sum256([]byte(sentinelPass + "SANDBOX_LOGIN_SALT_123456"))
	expectedHash := hex.EncodeToString(expectedHashBytes[:])

	srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		typ := r.URL.Query().Get("_type")
		tag := r.URL.Query().Get("_tag")
		w.Header().Set("Content-Type", "application/xml")

		switch {
		case r.Method == http.MethodGet && typ == "loginData" && tag == "login_entry":
			_, _ = w.Write(loadFixture(t, "lua_login_entry.xml"))
		case r.Method == http.MethodGet && typ == "loginData" && tag == "login_token":
			_, _ = w.Write(loadFixture(t, "lua_login_token.xml"))
		case r.Method == http.MethodPost && typ == "loginData" && tag == "login_entry":
			_ = r.ParseForm()
			mu.Lock()
			loginCalls++
			mu.Unlock()
			if r.FormValue("Username") == "user" && r.FormValue("Password") == expectedHash {
				mu.Lock()
				loggedIn = true
				mu.Unlock()
				w.Header().Add("Set-Cookie", sentinelCookie+"; Path=/; HttpOnly")
				_, _ = w.Write([]byte(`<ajax_response_xml_root><login_need_refresh>1</login_need_refresh></ajax_response_xml_root>`))
			} else {
				_, _ = w.Write([]byte(`<ajax_response_xml_root><loginErrMsg>wrong password ` + sentinelPass + `</loginErrMsg></ajax_response_xml_root>`))
			}
		case r.Method == http.MethodPost && typ == "loginData" && tag == "logout_entry":
			mu.Lock()
			loggedOut = true
			mu.Unlock()
			_, _ = w.Write([]byte(`<ajax_response_xml_root><logout>ok</logout></ajax_response_xml_root>`))
		case r.Method == http.MethodGet && typ == "menuData":
			if !strings.Contains(r.Header.Get("Cookie"), "SENTINEL_SESSION_COOKIE_445566") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			// review-ont-5 #3：已登录状态下的 GET 必须携带同源 Referer。
			if gotRef := r.Header.Get("Referer"); gotRef == "" || !strings.HasPrefix(gotRef, "http://"+r.Host+"/") {
				t.Errorf("authenticated Lua GET %s missing same-origin Referer: got %q (host=%q)", r.URL.RequestURI(), gotRef, r.Host)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch tag {
			case "optical_info":
				_, _ = w.Write(loadFixture(t, "lua_optical_info.xml"))
			case "status_dev_info":
				_, _ = w.Write(loadFixture(t, "lua_status_dev_info.xml"))
			case "wan_status":
				_, _ = w.Write(loadFixture(t, "lua_wan_status.xml"))
			default:
				http.NotFound(w, r)
			}
		default:
			t.Errorf("unexpected non-whitelisted request reached fake ONT: %s %s", r.Method, r.URL.RequestURI())
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	netMgr := netx.NewManager(netx.Config{})
	adp, err := NewAdapter(Config{
		NetMgr:               netMgr,
		Address:              srv.URL,
		Username:             "user",
		Password:             sentinelPass,
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}

	snap, err := adp.ReadSnapshot(context.Background())
	if err != nil {
		t.Fatalf("ReadSnapshot: %v", err)
	}

	mu.Lock()
	gotIn, gotOut, gotCalls := loggedIn, loggedOut, loginCalls
	mu.Unlock()
	if !gotIn || !gotOut || gotCalls != 1 {
		t.Fatalf("expected exactly 1 login + 1 logout, got in=%v out=%v calls=%d", gotIn, gotOut, gotCalls)
	}
	if snap.Optical == nil || snap.Optical.PONRegistered == nil || !*snap.Optical.PONRegistered {
		t.Fatalf("expected PON registered, got %+v", snap.Optical)
	}
	if snap.Optical.RxPowerDBm == nil || *snap.Optical.RxPowerDBm != -19.45 {
		t.Fatalf("expected RxPower -19.45 dBm, got %+v", snap.Optical)
	}
	if snap.Optical.VoltageV == nil || *snap.Optical.VoltageV != 3.31 {
		t.Fatalf("expected Voltage 3.31 V, got %+v", snap.Optical)
	}
	if snap.WAN == nil || snap.WAN.IPv4 != "198.51.100.42" || snap.WAN.IPv6 != "2001:db8::42" {
		t.Fatalf("unexpected WAN status: %+v", snap.WAN)
	}
	if snap.Uptime == nil || snap.Uptime.UptimeSeconds == nil || *snap.Uptime.UptimeSeconds != 345678 {
		t.Fatalf("unexpected uptime: %+v", snap.Uptime)
	}
	if snap.Device == nil || snap.Device.Model != "ZXHN F7607P-EXAMPLE" {
		t.Fatalf("unexpected device info: %+v", snap.Device)
	}

	// 验证错误密码：一次失败即返回 auth_failed（绝不重试，且错误文本中绝不含密码/Cookie/令牌）
	var logBuf bytes.Buffer
	_ = slog.New(slog.NewTextHandler(&logBuf, nil))
	badAdp, _ := NewAdapter(Config{
		NetMgr:               netMgr,
		Address:              srv.URL,
		Username:             "user",
		Password:             sentinelPass + "_WRONG",
		allowLoopbackForTest: true,
	})
	_, err = badAdp.ReadSnapshot(context.Background())
	if err == nil || adapter.ErrorCategory(err) != adapter.ErrCategoryAuthFailed {
		t.Fatalf("expected auth_failed on wrong password, got %v", err)
	}
	mu.Lock()
	callsAfterFail := loginCalls
	mu.Unlock()
	if callsAfterFail != 2 {
		t.Fatalf("D8: must attempt login strictly once per poll (no brute-force retries), got total=%d", callsAfterFail)
	}
	for _, secretVal := range []string{sentinelPass, sentinelCookie, sentinelToken, "SANDBOX_LOGIN_SALT_123456"} {
		if strings.Contains(err.Error(), secretVal) {
			t.Fatalf("C4 sentinel violation: secret %q leaked in error %q", secretVal, err.Error())
		}
	}
}

// TestZTEONTGCHFlowCrossHostRedirectAndOpticalRangeValidation 验证经典 .gch 流程、跨主机重定向拦截与光功率范围校验。
func TestZTEONTGCHFlowCrossHostRedirectAndOpticalRangeValidation(t *testing.T) {
	var loggedOut atomic.Bool
	srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.RawQuery == "_type=loginData&_tag=login_entry":
			http.NotFound(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/login.gch":
			_, _ = w.Write(loadFixture(t, "gch_login.html"))
		case r.Method == http.MethodPost && r.URL.Path == "/login.gch":
			w.Header().Add("Set-Cookie", "GCHSID=ok; Path=/")
			_, _ = w.Write([]byte("<html><body>login ok</body></html>"))
		case r.Method == http.MethodPost && r.URL.Path == "/logout.gch":
			loggedOut.Store(true)
			_, _ = w.Write([]byte("<html><body>bye</body></html>"))
		case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
			switch r.URL.Query().Get("nextpage") {
			case "pon_status_link_info_t.gch":
				_, _ = w.Write(loadFixture(t, "gch_pon_status.html"))
			case "status_dev_info_t.gch":
				_, _ = w.Write(loadFixture(t, "gch_dev_info.html"))
			case "eth_wan_if_t.gch":
				_, _ = w.Write(loadFixture(t, "gch_wan_status.html"))
			default:
				http.NotFound(w, r)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	netMgr := netx.NewManager(netx.Config{})
	adp, err := NewAdapter(Config{
		NetMgr:               netMgr,
		Address:              srv.URL,
		Username:             "admin",
		Password:             "testpass",
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := adp.ReadSnapshot(context.Background())
	if err != nil {
		t.Fatalf("GCH ReadSnapshot: %v", err)
	}
	if !loggedOut.Load() {
		t.Fatalf("expected GCH session to call /logout.gch before returning")
	}
	if snap.Optical == nil || *snap.Optical.RxPowerDBm != -20.12 || snap.WAN == nil || snap.WAN.IPv4 != "203.0.113.15" {
		t.Fatalf("unexpected GCH snapshot: %+v", snap)
	}
	wantSecs := uint64(2*86400 + 3*3600 + 4*60 + 5)
	if snap.Uptime == nil || *snap.Uptime.UptimeSeconds != wantSecs {
		t.Fatalf("expected GCH uptime %d, got %+v", wantSecs, snap.Uptime)
	}

	// 2. 跨主机重定向拦截（D7）
	evilHit := atomic.Bool{}
	evilSrv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		evilHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	redirSrv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirSrv.Close()

	redirAdp, _ := NewAdapter(Config{
		NetMgr:               netMgr,
		Address:              redirSrv.URL,
		Username:             "admin",
		Password:             "pass",
		allowLoopbackForTest: true,
	})
	if _, err := redirAdp.ReadSnapshot(context.Background()); !errors.Is(err, ErrCrossHostRedirect) {
		t.Fatalf("D7: expected ErrCrossHostRedirect, got %v", err)
	}
	if evilHit.Load() {
		t.Fatalf("D7: cross-host redirect target must NEVER be contacted")
	}

	// 3. 光功率/温度范围校验（§4.3 #3）：超出范围的字段置空并告警，不报错
	opt, warnings := ParseOpticalFromParams(map[string]string{
		"RegStatus": "O5",
		"RxPower":   "-99.9 dBm", // 超出 [-40, +10]
		"TxPower":   "2.1 dBm",   // 合法
		"Temp":      "180.0",     // 超出 [-40, +120]
	})
	if opt == nil || opt.RxPowerDBm != nil || opt.TemperatureC != nil {
		t.Fatalf("out-of-range optical fields must be cleared to nil, got %+v", opt)
	}
	if opt.TxPowerDBm == nil || *opt.TxPowerDBm != 2.1 {
		t.Fatalf("valid TxPower must be preserved, got %+v", opt)
	}
	if len(warnings) != 2 {
		t.Fatalf("expected 2 out-of-range warnings, got %v", warnings)
	}
}

// TestZTEONTFailClosedLoginMatrix 覆盖 B1 #4：
// 登录响应为 JSON、HTML、空体、错误 XML，以及登录后状态页重定向、登录页特征、会话超时、readOK==0 全部归为 auth_failed。
func TestZTEONTFailClosedLoginMatrix(t *testing.T) {
	cases := []struct {
		name      string
		loginCT   string
		loginBody string
		menuFn    func(w http.ResponseWriter, r *http.Request)
	}{
		{
			name:      "login_json",
			loginCT:   "application/json",
			loginBody: `{"loginErrMsg":"bad"}`,
		},
		{
			name:      "login_html",
			loginCT:   "text/html",
			loginBody: `<html><body><form id="loginForm"></form></body></html>`,
		},
		{
			name:      "login_empty_body",
			loginCT:   "application/xml",
			loginBody: ``,
		},
		{
			name:      "login_xml_error_field",
			loginCT:   "application/xml",
			loginBody: `<ajax_response_xml_root><IF_ERRORSTR>AuthError</IF_ERRORSTR></ajax_response_xml_root>`,
		},
		{
			name:      "status_redirect_to_login",
			loginCT:   "application/xml",
			loginBody: `<ajax_response_xml_root/>`,
			menuFn: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/login.gch", http.StatusFound)
			},
		},
		{
			name:      "status_returns_login_html",
			loginCT:   "application/xml",
			loginBody: `<ajax_response_xml_root/>`,
			menuFn: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`<html><title>Login</title><input id="Frm_Logintoken" value="1"></html>`))
			},
		},
		{
			name:      "status_session_timeout_need_refresh_only",
			loginCT:   "application/xml",
			loginBody: `<ajax_response_xml_root/>`,
			menuFn: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`<ajax_response_xml_root><login_need_refresh>1</login_need_refresh></ajax_response_xml_root>`))
			},
		},
		{
			name:      "status_all_empty_readOK_zero",
			loginCT:   "application/xml",
			loginBody: `<ajax_response_xml_root/>`,
			menuFn: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`<ajax_response_xml_root></ajax_response_xml_root>`))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logins atomic.Int32
			srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				switch {
				case r.Method == http.MethodGet && q.Get("_tag") == "login_entry":
					_, _ = w.Write(loadFixture(t, "lua_login_entry.xml"))
				case r.Method == http.MethodGet && q.Get("_tag") == "login_token":
					_, _ = w.Write(loadFixture(t, "lua_login_token.xml"))
				case r.Method == http.MethodPost && q.Get("_tag") == "login_entry":
					logins.Add(1)
					if tc.loginCT != "" {
						w.Header().Set("Content-Type", tc.loginCT)
					}
					_, _ = w.Write([]byte(tc.loginBody))
				case r.Method == http.MethodPost && q.Get("_tag") == "logout_entry":
					_, _ = w.Write([]byte(`<ajax_response_xml_root/>`))
				case r.Method == http.MethodGet && q.Get("_type") == "menuData":
					if tc.menuFn != nil {
						tc.menuFn(w, r)
					} else {
						http.NotFound(w, r)
					}
				case r.Method == http.MethodGet && (r.URL.Path == "/login.gch" || r.URL.Path == "/"):
					_, _ = w.Write([]byte(`<html><title>Login</title><form id="loginForm"></form></html>`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			adp, err := NewAdapter(Config{
				NetMgr:               netx.NewManager(netx.Config{}),
				Address:              srv.URL,
				Username:             "user",
				Password:             "pass",
				allowLoopbackForTest: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = adp.ReadSnapshot(context.Background())
			if logins.Load() != 1 {
				t.Fatalf("expected 1 login attempt, got %d", logins.Load())
			}
			if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryAuthFailed {
				t.Fatalf("expected auth_failed, got %q (err=%v)", got, err)
			}
		})
	}

	// 错误密码但光猫仍轮换 SID、下发无关 Cookie 或返回 login_need_refresh 且首个状态页未成功解析时，一律 fail-closed 归为 auth_failed。
	gchFailClosedCases := []struct {
		name string
		post func(w http.ResponseWriter, r *http.Request)
	}{
		{
			name: "gch_wrong_password_rotated_sid_js_redirect",
			post: func(w http.ResponseWriter, _ *http.Request) {
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "anon-2-rotated", Path: "/"})
				_, _ = w.Write([]byte("<html><body><script>top.location='/';</script></body></html>"))
			},
		},
		{
			name: "gch_wrong_password_rotated_sid_302_login",
			post: func(w http.ResponseWriter, r *http.Request) {
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "anon-2-rotated", Path: "/"})
				http.Redirect(w, r, "/login.gch", http.StatusFound)
			},
		},
		{
			name: "gch_wrong_password_unrelated_cookie_login_err_cnt",
			post: func(w http.ResponseWriter, _ *http.Request) {
				http.SetCookie(w, &http.Cookie{Name: "LoginErrCnt", Value: "1", Path: "/"})
				_, _ = w.Write([]byte("<html><body><script>top.location='/';</script></body></html>"))
			},
		},
	}
	for _, tc := range gchFailClosedCases {
		t.Run(tc.name, func(t *testing.T) {
			var logins atomic.Int32
			srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/login.gch":
					http.SetCookie(w, &http.Cookie{Name: "SID", Value: "anon-1", Path: "/"})
					_, _ = w.Write([]byte(`<html><form action="/login.gch"><input name="Username"><input name="Password"><input name="Frm_Logintoken" value="42"></form></html>`))
				case r.Method == http.MethodPost && r.URL.Path == "/login.gch":
					logins.Add(1)
					tc.post(w, r)
				case r.Method == http.MethodPost && r.URL.Path == "/logout.gch":
					_, _ = w.Write([]byte("ok"))
				case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
					http.Redirect(w, r, "/login.gch", http.StatusFound)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			adp, err := NewAdapter(Config{
				NetMgr:               netx.NewManager(netx.Config{}),
				Address:              srv.URL,
				Username:             "user",
				Password:             "WRONG",
				FirmwareFamily:       FirmwareFamilyGCH,
				LoginPath:            "/login.gch",
				allowLoopbackForTest: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = adp.ReadSnapshot(context.Background())
			if logins.Load() != 1 {
				t.Fatalf("expected 1 login attempt, got %d", logins.Load())
			}
			if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryAuthFailed {
				t.Fatalf("expected auth_failed, got %q (err=%v)", got, err)
			}
		})
	}

	t.Run("lua_wrong_password_rotated_sid_need_refresh", func(t *testing.T) {
		var logins atomic.Int32
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			switch {
			case r.Method == http.MethodGet && q.Get("_tag") == "login_entry":
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "anon-1", Path: "/"})
				_, _ = w.Write(loadFixture(t, "lua_login_entry.xml"))
			case r.Method == http.MethodGet && q.Get("_tag") == "login_token":
				_, _ = w.Write(loadFixture(t, "lua_login_token.xml"))
			case r.Method == http.MethodPost && q.Get("_tag") == "login_entry":
				logins.Add(1)
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "anon-2-rotated", Path: "/"})
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<ajax_response_xml_root><login_need_refresh>1</login_need_refresh></ajax_response_xml_root>`))
			case r.Method == http.MethodPost && q.Get("_tag") == "logout_entry":
				_, _ = w.Write([]byte(`<ajax_response_xml_root/>`))
			case r.Method == http.MethodGet && q.Get("_type") == "menuData":
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<ajax_response_xml_root><login_need_refresh>1</login_need_refresh></ajax_response_xml_root>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "WRONG",
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if logins.Load() != 1 {
			t.Fatalf("expected 1 login attempt, got %d", logins.Load())
		}
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryAuthFailed {
			t.Fatalf("expected auth_failed, got %q (err=%v)", got, err)
		}
	})
}

// TestZTEONTParsingUnitsMultiWANScrubAndLogoutOnTransportError 覆盖 M4/M7/M10/S8 与 qa.md A1 #1-#5。
func TestZTEONTParsingUnitsMultiWANScrubAndLogoutOnTransportError(t *testing.T) {
	// 1. M4：uW / mW / dBm 换算与未知单位置空告警
	opt, warns := ParseOpticalFromParams(map[string]string{
		"RegStatus": "O5\x1b[31m\n" + strings.Repeat("X", 100),
		"RxPower":   "0.0158 mW",
		"TxPower":   "1580 uW",
	})
	if opt == nil || opt.RxPowerDBm == nil || *opt.RxPowerDBm > -17.5 || *opt.RxPowerDBm < -18.5 {
		t.Fatalf("expected RxPower ~-18.01 dBm, got %+v", opt)
	}
	if opt.TxPowerDBm == nil || *opt.TxPowerDBm < 1.5 || *opt.TxPowerDBm > 2.5 {
		t.Fatalf("expected TxPower ~1.99 dBm, got %+v", opt)
	}
	if len([]rune(opt.PONStatus)) > 64 || strings.ContainsAny(opt.PONStatus, "\x1b\n") {
		t.Fatalf("M7/S1: PONStatus not capped or sanitized: %q", opt.PONStatus)
	}
	if len(warns) != 0 {
		t.Fatalf("unexpected warnings for valid units: %v", warns)
	}

	optUnk, warnsUnk := ParseOpticalFromParams(map[string]string{
		"RegStatus": "O5",
		"RxPower":   "0.5 W",
	})
	if optUnk == nil || optUnk.RxPowerDBm != nil || len(warnsUnk) == 0 {
		t.Fatalf("M4: unrecognized unit must be nil with warning, got opt=%+v warns=%v", optUnk, warnsUnk)
	}

	// 2. M7：ConnectionState 不得退化到通用键 Status
	wanNoStatus := ParseWANStatusFromParams(map[string]string{"Status": "Up"})
	if wanNoStatus != nil {
		t.Fatalf("M7: generic Status key must not populate ConnectionState: %+v", wanNoStatus)
	}

	// 3. M10：多 WAN 实例（TR069 + INTERNET）必须挑选 INTERNET 实例；仅非 INTERNET 或无 INTERNET 必须置空并告警
	multiWAN := []byte(`<ajax_response_xml_root><ID_WAN_STATUS>
		<Instance>
			<ParaName>WANCName</ParaName><ParaValue>1_TR069_R_VID_46</ParaValue>
			<ParaName>ServList</ParaName><ParaValue>TR069</ParaValue>
			<ParaName>ConnStatus</ParaName><ParaValue>Connected</ParaValue>
			<ParaName>IPAddress</ParaName><ParaValue>192.0.2.99</ParaValue>
		</Instance>
		<Instance>
			<ParaName>WANCName</ParaName><ParaValue>2_INTERNET_R_VID_41</ParaValue>
			<ParaName>ServList</ParaName><ParaValue>INTERNET</ParaValue>
			<ParaName>ConnStatus</ParaName><ParaValue>Connected</ParaValue>
			<ParaName>IPAddress</ParaName><ParaValue>198.51.100.88</ParaValue>
		</Instance>
	</ID_WAN_STATUS></ajax_response_xml_root>`)
	wan, wWarns, err := ParseWANStatusFromLuaXML(multiWAN)
	if err != nil || len(wWarns) != 0 || wan == nil || wan.IPv4 != "198.51.100.88" {
		t.Fatalf("M10: expected INTERNET WAN 198.51.100.88, got wan=%+v warns=%v err=%v", wan, wWarns, err)
	}

	tr069Only := []byte(`<ajax_response_xml_root><ID_WAN_STATUS>
		<Instance>
			<ParaName>ServList</ParaName><ParaValue>TR069</ParaValue>
			<ParaName>IPAddress</ParaName><ParaValue>192.0.2.99</ParaValue>
		</Instance>
		<Instance>
			<ParaName>ServList</ParaName><ParaValue>IPTV</ParaValue>
			<ParaName>IPAddress</ParaName><ParaValue>192.0.2.100</ParaValue>
		</Instance>
	</ID_WAN_STATUS></ajax_response_xml_root>`)
	wanNone, noneWarns, err := ParseWANStatusFromLuaXML(tr069Only)
	if err != nil || wanNone != nil || len(noneWarns) == 0 {
		t.Fatalf("M10: expected nil WAN + warning when no INTERNET instance exists, got wan=%+v warns=%v err=%v", wanNone, noneWarns, err)
	}

	// 4. qa.md A1 #3：落盘前脱敏 ScrubCaptureBytes 覆盖所有敏感字段名
	rawCapture := []byte(`<ajax_response_xml_root>
		<ParaName>Username</ParaName><ParaValue>real_pppoe_user</ParaValue>
		<ParaName>Password</ParaName><ParaValue>real_pppoe_pwd</ParaValue>
		<ParaName>LOID</ParaName><ParaValue>REAL_LOID_1234</ParaValue>
		<ParaName>SerialNumber</ParaName><ParaValue>ZTEG12345678</ParaValue>
		<ParaName>DeviceSN</ParaName><ParaValue>SN998877</ParaValue>
		<ParaName>WlanPSK</ParaName><ParaValue>wifi_secret</ParaValue>
		<_sessionTmpToken>TOK_SECRET</_sessionTmpToken>
		<ParaName>ModelName</ParaName><ParaValue>ZXHN F7607P</ParaValue>
	</ajax_response_xml_root>`)
	scrubbed := string(ScrubCaptureBytes(rawCapture))
	for _, secret := range []string{"real_pppoe_user", "real_pppoe_pwd", "REAL_LOID_1234", "ZTEG12345678", "SN998877", "wifi_secret", "TOK_SECRET"} {
		if strings.Contains(scrubbed, secret) {
			t.Fatalf("A1 #3: ScrubCaptureBytes leaked %q in %s", secret, scrubbed)
		}
	}
	if !strings.Contains(scrubbed, "ZXHN F7607P") {
		t.Fatalf("A1 #3: ScrubCaptureBytes over-scrubbed non-sensitive ModelName: %s", scrubbed)
	}

	// 5. S8：登录 POST 传输断开时依然触发登出 POST
	var logoutHit atomic.Bool
	srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodGet && q.Get("_tag") == "login_entry":
			_, _ = w.Write(loadFixture(t, "lua_login_entry.xml"))
		case r.Method == http.MethodGet && q.Get("_tag") == "login_token":
			_, _ = w.Write(loadFixture(t, "lua_login_token.xml"))
		case r.Method == http.MethodPost && q.Get("_tag") == "login_entry":
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
					return
				}
			}
		case r.Method == http.MethodPost && q.Get("_tag") == "logout_entry":
			logoutHit.Store(true)
			_, _ = w.Write([]byte(`<ajax_response_xml_root/>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	adp, err := NewAdapter(Config{
		NetMgr:               netx.NewManager(netx.Config{}),
		Address:              srv.URL,
		Username:             "user",
		Password:             "pass",
		Logger:               slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adp.ReadSnapshot(context.Background()); err == nil {
		t.Fatal("expected transport error when login connection drops")
	}
	if !logoutHit.Load() {
		t.Fatal("S8: expected logout POST even when login POST encountered transport error")
	}
}

func TestZTEONTCaptureDirScrubbingAndEndpointStatsLog(t *testing.T) {
	const (
		sentPass   = "CAP_SENTINEL_PASS_9981"
		sentCookie = "CAP_SENTINEL_SID_7762"
		sentPPPoE  = "CAP_SENTINEL_PPPOE_5543"
		sentSerial = "CAP_SENTINEL_SERIAL_3324"
	)
	srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodGet && q.Get("_tag") == "login_entry":
			_, _ = w.Write(loadFixture(t, "lua_login_entry.xml"))
		case r.Method == http.MethodGet && q.Get("_tag") == "login_token":
			_, _ = w.Write(loadFixture(t, "lua_login_token.xml"))
		case r.Method == http.MethodPost && q.Get("_tag") == "login_entry":
			http.SetCookie(w, &http.Cookie{Name: "SID", Value: sentCookie, Path: "/"})
			_, _ = w.Write([]byte(`<ajax_response_xml_root><login_need_refresh>1</login_need_refresh></ajax_response_xml_root>`))
		case r.Method == http.MethodGet && q.Get("_tag") == "optical_info":
			_, _ = w.Write(loadFixture(t, "lua_optical_info.xml"))
		case r.Method == http.MethodGet && q.Get("_tag") == "status_dev_info":
			_, _ = w.Write([]byte(`<ajax_response_xml_root><ID_DEV_INFO><Instance><ParaName>ModelName</ParaName><ParaValue>ZXHN F7607P</ParaValue><ParaName>SerialNumber</ParaName><ParaValue>` + sentSerial + `</ParaValue><ParaName>PowerOnTime</ParaName><ParaValue>3600</ParaValue></Instance></ID_DEV_INFO></ajax_response_xml_root>`))
		case r.Method == http.MethodGet && q.Get("_tag") == "wan_status":
			_, _ = w.Write([]byte(`<ajax_response_xml_root><ID_WAN_STATUS><Instance><ParaName>ServList</ParaName><ParaValue>INTERNET</ParaValue><ParaName>ConnStatus</ParaName><ParaValue>Connected</ParaValue><ParaName>Username</ParaName><ParaValue>` + sentPPPoE + `</ParaValue><ParaName>Password</ParaName><ParaValue>` + sentPass + `</ParaValue><ParaName>IPAddress</ParaName><ParaValue>198.51.100.12</ParaValue></Instance></ID_WAN_STATUS></ajax_response_xml_root>`))
		case r.Method == http.MethodPost && q.Get("_tag") == "logout_entry":
			_, _ = w.Write([]byte(`<ajax_response_xml_root/>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	capDir := filepath.Join(t.TempDir(), "captures")
	var logBuf bytes.Buffer
	adp, err := NewAdapter(Config{
		NetMgr:               netx.NewManager(netx.Config{}),
		Address:              srv.URL,
		Username:             "user",
		Password:             sentPass,
		CaptureDir:           capDir,
		Logger:               slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})),
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adp.ReadSnapshot(context.Background()); err != nil {
		t.Fatalf("ReadSnapshot failed: %v", err)
	}

	// 验证目录权限 0700、文件权限 0600，且敏感哨兵均已在落盘前脱敏（qa.md A1 #3 / A2-A3）
	dirInfo, err := os.Stat(capDir)
	if err != nil {
		t.Fatalf("stat capture dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected capture dir perm 0700, got %04o", perm)
	}
	entries, err := os.ReadDir(capDir)
	if err != nil || len(entries) < 5 {
		t.Fatalf("expected scrubbed capture files, got len=%d err=%v", len(entries), err)
	}
	sawLoginPostCookieTrue := false
	for _, ent := range entries {
		info, err := ent.Info()
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected capture file %s perm 0600, got %04o", ent.Name(), perm)
		}
		raw, err := os.ReadFile(filepath.Join(capDir, ent.Name()))
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		headerPart := strings.SplitN(text, "\n---\n", 2)[0]
		for _, key := range []string{
			"has_session_cookie:",
			"has_location_header:",
			"has_frameset_or_iframe:",
			"has_frm_password:",
			"has_frm_logintoken:",
			"has_err_info_text:",
		} {
			if !strings.Contains(headerPart, key) {
				t.Fatalf("capture file %s missing boolean diagnostic header %q:\n%s", ent.Name(), key, headerPart)
			}
		}
		if strings.Contains(ent.Name(), "_POST_") && strings.Contains(ent.Name(), "login_entry") {
			if !strings.Contains(headerPart, "has_session_cookie: true") {
				t.Fatalf("expected has_session_cookie: true on login POST capture, got:\n%s", headerPart)
			}
			sawLoginPostCookieTrue = true
		}
		for _, sec := range []string{sentPass, sentCookie, sentPPPoE, sentSerial, "SID="} {
			if strings.Contains(text, sec) {
				t.Fatalf("capture file %s leaked sensitive sentinel %q", ent.Name(), sec)
			}
		}
	}
	if !sawLoginPostCookieTrue {
		t.Fatalf("expected to find login POST capture with has_session_cookie: true")
	}

	// 验证 inspectCaptureBody 的纯布尔诊断逻辑
	sigLogin := inspectCaptureBody(loadFixture(t, "gch_root_sha256_login.html"))
	if sigLogin.HasFramesetOrIframe || !sigLogin.HasFrmPassword || !sigLogin.HasFrmLogintoken || sigLogin.HasErrInfoText {
		t.Fatalf("unexpected inspectCaptureBody on clean login page: %+v", sigLogin)
	}
	sigErr := inspectCaptureBody([]byte(`<html><body><font id="account-errinfomsg">Password Error</font><frameset><frame/></frameset></body></html>`))
	if !sigErr.HasErrInfoText || !sigErr.HasFramesetOrIframe || sigErr.HasFrmPassword || sigErr.HasFrmLogintoken {
		t.Fatalf("unexpected inspectCaptureBody on error+frameset page: %+v", sigErr)
	}

	// 验证 MaxSessionRequests 仅允许收紧单会话请求预算，并在收紧到 4 时仍预留 1 额度执行 POST / 登出
	var totalWireReqs atomic.Int32
	var logoutCalled atomic.Int32
	srvCap := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalWireReqs.Add(1)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
			_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
		case r.Method == http.MethodPost && r.URL.Path == "/" && r.URL.RawQuery == "":
			rawBody, _ := io.ReadAll(r.Body)
			if string(rawBody) == gchRootLogoutFormEncoded {
				logoutCalled.Add(1)
				_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_CAP_SID", Path: "/"})
			_, _ = w.Write([]byte(`<html><body><frameset><frame src="/main.gch"/></frameset></body></html>`))
		case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
			_, _ = w.Write(loadFixture(t, "gch_pon_status.html"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srvCap.Close()

	adpCap, err := NewAdapter(Config{
		NetMgr:               netx.NewManager(netx.Config{}),
		Address:              srvCap.URL,
		Username:             "user",
		Password:             "sandbox-pass",
		FirmwareFamily:       FirmwareFamilyGCH,
		LoginPath:            "/",
		MaxSessionRequests:   4,
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = adpCap.ReadSnapshot(context.Background())
	if got := totalWireReqs.Load(); got > 4 {
		t.Fatalf("MaxSessionRequests=4 exceeded on wire: got %d", got)
	}
	if logoutCalled.Load() != 1 {
		t.Fatalf("expected logout to still execute within MaxSessionRequests=4 budget, got %d", logoutCalled.Load())
	}

	// 验证端点统计日志存在且不包含敏感哨兵
	logs := logBuf.String()
	if !strings.Contains(logs, "zte-ont session finished") || !strings.Contains(logs, "optical_info") {
		t.Fatalf("expected sanitized endpoint summary log, got: %s", logs)
	}
	for _, sec := range []string{sentPass, sentCookie, sentPPPoE, sentSerial} {
		if strings.Contains(logs, sec) {
			t.Fatalf("session summary log leaked sensitive sentinel %q", sec)
		}
	}
}

// TestZTEONTReviewONT1GCHRootSHA256AndPersistence 完整覆盖 review-ont-1 #1–#5 全部要求：
//  1. /login.gch 返回 404、/ 返回登录表单时，POST 目标必须是 /（绝不发给 /login.gch），并持久化 firmware_family+login_path；
//     所有入口都识别不出登录表单时返回 unsupported_firmware 且 POST 请求数严格为 0；
//  2. 登录端点返回 404/405 时归类为 unsupported_firmware 而非 auth_failed；
//  3. UserRandomNum 使用 crypto/rand 在 [10000000,99999999] 内生成，SHA-256 使用已知向量检验，仅提交页面表单中存在的字段，
//     account_type 显式区分 user(Right=2,_cu_url=0) / admin(Right=1,_cu_url=1,accountType=adm)，
//     页面处于 3 次失败锁定期时返回 rate_limited 且 0 POST，登录后仍返回登录表单 fail-closed 归 auth_failed；
//  4. ScrubCaptureBytes 覆盖 JS getElementById/getObj .value = "..." 与 var/let/const 敏感赋值（含 checktoken、randomnum）。
func TestZTEONTReviewONT1GCHRootSHA256AndPersistence(t *testing.T) {
	// 独立预计算的已知 SHA-256 向量：sha256("sandbox-ont-pass" + "12345678")
	const (
		knownPass      = "sandbox-ont-pass"
		knownRand      = "12345678"
		knownSHA256Hex = "ce1851c5cd95b799573fd3e04d32675c29b5a0af2205386e5a2f660e4e275f16"
	)

	// 1. 测试 GET /login.gch -> 404、GET / -> 200（动态 SHA-256 表单）-> 必须 POST /，分别验证 user 与 admin 角色与持久化复用
	for _, tc := range []struct {
		name            string
		accountType     string
		wantRight       string
		wantCUURL       string
		wantAccountType string
	}{
		{"default_user_role", "", "2", "0", ""},
		{"explicit_user_role", AccountTypeUser, "2", "0", ""},
		{"explicit_admin_role", AccountTypeAdmin, "1", "1", "adm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu              sync.Mutex
				postPaths       []string
				getPaths        []string
				capturedRawBody string
				capturedOrigin  string
				capturedReferer string
				capturedCookie  string
				capturedLen     int64
				logoutOrigin    string
				logoutReferer   string
				detectedFamily  string
				detectedPath    string
				expectedOrigin  string
				expectedReferer string
			)
			srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				if r.Method == http.MethodGet {
					getPaths = append(getPaths, r.URL.RequestURI())
				} else if r.Method == http.MethodPost {
					postPaths = append(postPaths, r.URL.RequestURI())
				}
				wantOrigin := expectedOrigin
				wantReferer := expectedReferer
				mu.Unlock()

				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
					// review-ont-3 #2：模拟光猫 GET / 下发登录前 Cookie，必须被 POST / 携带。
					http.SetCookie(w, &http.Cookie{Name: "_TESTCOOKIESUPPORT", Value: "1", Path: "/"})
					http.SetCookie(w, &http.Cookie{Name: "PRELOGIN_SID", Value: "SANDBOX_PRE_COOKIE", Path: "/"})
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
				case r.Method == http.MethodPost && r.URL.Path == "/" && r.URL.RawQuery == "":
					rawBytes, _ := io.ReadAll(r.Body)
					origin := r.Header.Get("Origin")
					referer := r.Header.Get("Referer")
					cookieHdr := r.Header.Get("Cookie")
					if string(rawBytes) == gchRootLogoutFormEncoded {
						mu.Lock()
						if logoutOrigin == "" {
							logoutOrigin = origin
							logoutReferer = referer
						}
						mu.Unlock()
						_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
						return
					}
					mu.Lock()
					if capturedRawBody == "" {
						capturedRawBody = string(rawBytes)
						capturedOrigin = origin
						capturedReferer = referer
						capturedCookie = cookieHdr
						capturedLen = r.ContentLength
					}
					mu.Unlock()
					// 模拟 ZTE cspd/mini_httpd 校验：缺失同源 Origin/Referer 或未携带 GET / Cookie 时直接返回 400 Bad Reuqest。
					if origin != wantOrigin || referer != wantReferer || !strings.Contains(cookieHdr, "PRELOGIN_SID=SANDBOX_PRE_COOKIE") {
						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write([]byte(`<HTML><HEAD><TITLE>400 Bad Reuqest</TITLE></HEAD><BODY><H2>400 Bad Reuqest</H2></BODY></HTML>`))
						return
					}
					http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_GCH_ROOT_SID", Path: "/"})
					_, _ = w.Write([]byte(`<html><body><frameset><frame src="/main.gch"/></frameset></body></html>`))
				case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
					if !strings.Contains(r.Header.Get("Cookie"), "SANDBOX_GCH_ROOT_SID") {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					// review-ont-5 #3：已登录状态下的 GET 必须附带同源 Referer。
					if r.Header.Get("Referer") != wantReferer {
						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write([]byte(`<HTML><HEAD><TITLE>400 Bad Reuqest</TITLE></HEAD></HTML>`))
						return
					}
					switch r.URL.Query().Get("nextpage") {
					case "pon_status_link_info_t.gch":
						_, _ = w.Write(loadFixture(t, "gch_pon_status.html"))
					case "status_dev_info_t.gch":
						_, _ = w.Write(loadFixture(t, "gch_dev_info.html"))
					case "eth_wan_if_t.gch":
						_, _ = w.Write(loadFixture(t, "gch_wan_status.html"))
					default:
						http.NotFound(w, r)
					}
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			mu.Lock()
			expectedOrigin = srv.URL
			expectedReferer = srv.URL + "/"
			mu.Unlock()

			adp, err := NewAdapter(Config{
				NetMgr:               netx.NewManager(netx.Config{}),
				Address:              srv.URL,
				Username:             "user", // 即便用户名为 "user"，无用户名输入框页面仍提交空串，admin 角色也不受用户名影响
				Password:             knownPass,
				AccountType:          tc.accountType,
				OnDetected:           func(fam, lp string) { detectedFamily, detectedPath = fam, lp },
				randomNumFn:          func() (string, error) { return knownRand, nil },
				allowLoopbackForTest: true,
			})
			if err != nil {
				t.Fatalf("NewAdapter: %v", err)
			}
			snap, err := adp.ReadSnapshot(context.Background())
			if err != nil {
				t.Fatalf("ReadSnapshot: %v", err)
			}
			if detectedFamily != FirmwareFamilyGCH || detectedPath != "/" || snap.FirmwareFamily != FirmwareFamilyGCH || snap.LoginPath != "/" {
				t.Fatalf("expected detected gch + '/', got detected=(%q,%q) snap=(%q,%q)", detectedFamily, detectedPath, snap.FirmwareFamily, snap.LoginPath)
			}
			// 断言 POST 目标严格为 /（加登出 /logout.gch），绝不发往 /login.gch
			mu.Lock()
			gotPosts := append([]string(nil), postPaths...)
			rawBody := capturedRawBody
			gotOrigin := capturedOrigin
			gotReferer := capturedReferer
			gotCookie := capturedCookie
			gotLen := capturedLen
			gotLogoutOrigin := logoutOrigin
			gotLogoutReferer := logoutReferer
			mu.Unlock()
			if len(gotPosts) < 1 || gotPosts[0] != "/" {
				t.Fatalf("expected login POST target '/', got %v", gotPosts)
			}
			for _, p := range gotPosts {
				if p == "/login.gch" {
					t.Fatalf("must never POST /login.gch when login form was served on '/': %v", gotPosts)
				}
			}
			// review-ont-3 #1/#3：断言同源 Origin、Referer、非 chunked Content-Length 以及登出请求头
			if gotOrigin != srv.URL {
				t.Fatalf("POST / Origin mismatch: got %q want %q", gotOrigin, srv.URL)
			}
			if gotReferer != srv.URL+"/" {
				t.Fatalf("POST / Referer mismatch: got %q want %q", gotReferer, srv.URL+"/")
			}
			if gotLen <= 0 || gotLen != int64(len(rawBody)) {
				t.Fatalf("POST / expected explicit Content-Length=%d, got %d", len(rawBody), gotLen)
			}
			if gotLogoutOrigin != srv.URL || gotLogoutReferer != srv.URL+"/" {
				t.Fatalf("POST / [logout] Origin/Referer mismatch: got (%q, %q) want (%q, %q)", gotLogoutOrigin, gotLogoutReferer, srv.URL, srv.URL+"/")
			}
			// review-ont-3 #2：断言 GET / 下发的 Cookie 完整带到 POST /
			if !strings.Contains(gotCookie, "_TESTCOOKIESUPPORT=1") || !strings.Contains(gotCookie, "PRELOGIN_SID=SANDBOX_PRE_COOKIE") {
				t.Fatalf("POST / missing cookies from GET /: got Cookie=%q", gotCookie)
			}
			// review-ont-3 #1：逐字节断言 POST 表单字段顺序与每个字段的值（与页面 allInputsAttrs DOM 顺序一致），且不含明文密码
			wantPairs := []string{
				"Frm_Logintoken=1",
				"Frm_Loginchecktoken=SANDBOX_GCH_CHECKTOKEN_01",
				"_cu_url=" + tc.wantCUURL,
				"Right=" + tc.wantRight,
				"Username=",
				"UserRandomNum=" + knownRand,
				"Password=" + knownSHA256Hex,
				"action=login",
				"accountType=" + tc.wantAccountType,
			}
			wantRawBody := strings.Join(wantPairs, "&")
			if rawBody != wantRawBody {
				t.Fatalf("POST / DOM-ordered body mismatch:\ngot:  %s\nwant: %s", rawBody, wantRawBody)
			}
			if strings.Contains(rawBody, knownPass) {
				t.Fatalf("plaintext password must NEVER appear in POST / body")
			}

			// 持久化 firmware_family="gch" + login_path="/" 后二次读取：不再发 /?_type=loginData 或 /login.gch
			mu.Lock()
			getPaths = nil
			mu.Unlock()
			adpPersisted, err := NewAdapter(Config{
				NetMgr:               netx.NewManager(netx.Config{}),
				Address:              srv.URL,
				Username:             "user",
				Password:             knownPass,
				AccountType:          tc.accountType,
				FirmwareFamily:       snap.FirmwareFamily,
				LoginPath:            snap.LoginPath,
				ResolvedEndpoints:    snap.ResolvedEndpoints,
				randomNumFn:          func() (string, error) { return knownRand, nil },
				allowLoopbackForTest: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := adpPersisted.ReadSnapshot(context.Background()); err != nil {
				t.Fatalf("persisted ReadSnapshot: %v", err)
			}
			mu.Lock()
			persistedGets := append([]string(nil), getPaths...)
			mu.Unlock()
			for _, p := range persistedGets {
				if strings.Contains(p, "loginData") || p == "/login.gch" {
					t.Fatalf("persisted firmware_family+login_path must skip probing %q, got GETs=%v", p, persistedGets)
				}
			}
		})
	}

	// 2. 验证默认 crypto/rand UserRandomNum 范围 [10000000, 99999999]
	adpRand, err := NewAdapter(Config{
		NetMgr:               netx.NewManager(netx.Config{}),
		Address:              "192.168.1.1",
		Username:             "user",
		Password:             "p",
		allowLoopbackForTest: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	seenRand := map[string]bool{}
	for i := 0; i < 20; i++ {
		rn, rErr := adpRand.generateUserRandomNum()
		if rErr != nil {
			t.Fatalf("generateUserRandomNum: %v", rErr)
		}
		if len(rn) != 8 || rn[0] < '1' || rn[0] > '9' {
			t.Fatalf("UserRandomNum out of [10000000,99999999]: %q", rn)
		}
		seenRand[rn] = true
	}
	if len(seenRand) < 10 {
		t.Fatalf("crypto/rand UserRandomNum unexpectedly low entropy: %d unique out of 20", len(seenRand))
	}

	// 3. 所有入口均非登录表单时返回 unsupported_firmware 且 POST 次数严格为 0
	t.Run("unrecognized_entries_zero_post", func(t *testing.T) {
		var posts atomic.Int32
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				posts.Add(1)
			}
			if r.URL.Path == "/" && r.URL.RawQuery == "" {
				_, _ = w.Write([]byte(`<html><body><h1>Generic Status Portal</h1></body></html>`))
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "pass",
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryUnsupportedFirmware {
			t.Fatalf("expected unsupported_firmware, got %q (err=%v)", got, err)
		}
		if posts.Load() != 0 {
			t.Fatalf("expected 0 POST requests when no login form recognized, got %d", posts.Load())
		}
	})

	// 4. 登录 POST 返回 404 或 405 时归类为 unsupported_firmware（覆盖 Lua/XML 与 .gch）
	for _, code := range []int{http.StatusNotFound, http.StatusMethodNotAllowed} {
		t.Run(fmt.Sprintf("gch_login_post_%d_is_unsupported_firmware", code), func(t *testing.T) {
			srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
					_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
				case r.Method == http.MethodPost && r.URL.Path == "/":
					w.WriteHeader(code)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			adp, err := NewAdapter(Config{
				NetMgr:               netx.NewManager(netx.Config{}),
				Address:              srv.URL,
				Username:             "user",
				Password:             "pass",
				allowLoopbackForTest: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = adp.ReadSnapshot(context.Background())
			if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryUnsupportedFirmware {
				t.Fatalf("expected unsupported_firmware for POST %d, got %q (err=%v)", code, got, err)
			}
		})
	}

	// 5. 锁定态（3 次失败锁定 60 秒）直接返回 rate_limited 且 0 POST；登录后仍返回登录表单归 auth_failed
	t.Run("gch_root_locked_zero_post_and_fail_closed_login_form", func(t *testing.T) {
		lockedBody := strings.Replace(string(loadFixture(t, "gch_root_sha256_login.html")), "if(0 == 3||0==3)", "if(3 == 3||0==3)", 1)
		var posts atomic.Int32
		srvLocked := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				posts.Add(1)
			}
			if r.URL.Path == "/" && r.URL.RawQuery == "" {
				_, _ = w.Write([]byte(lockedBody))
				return
			}
			http.NotFound(w, r)
		}))
		defer srvLocked.Close()

		adpLocked, _ := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srvLocked.URL,
			Username:             "user",
			Password:             "pass",
			allowLoopbackForTest: true,
		})
		_, err := adpLocked.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryRateLimited {
			t.Fatalf("expected rate_limited on locked GCH root page, got %q (err=%v)", got, err)
		}
		if posts.Load() != 0 {
			t.Fatalf("expected 0 POST requests on locked GCH page, got %d", posts.Load())
		}

		// 登录 POST 后仍返回原登录表单 -> fail-closed 判 auth_failed
		srvReject := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" && r.URL.RawQuery == "" {
				_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
				return
			}
			http.NotFound(w, r)
		}))
		defer srvReject.Close()
		adpReject, _ := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srvReject.URL,
			Username:             "user",
			Password:             "wrong",
			allowLoopbackForTest: true,
		})
		_, err = adpReject.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryAuthFailed {
			t.Fatalf("expected auth_failed when POST / returns login form again, got %q (err=%v)", got, err)
		}
	})

	// 6. ScrubCaptureBytes 覆盖 JS getElementById/getObj .value 与 var/let/const 脱敏规则
	t.Run("scrub_js_token_and_randomnum_assignments", func(t *testing.T) {
		raw := []byte(`<script>
document.getElementById("Frm_Loginchecktoken").value = "JS_CHECKTOKEN_SENTINEL_1";
document.getElementById("Frm_Logintoken").value = "JS_LOGINTOKEN_SENTINEL_2";
getObj('UserRandomNum').value = '87654321';
var sessionSecret = "JS_VAR_SECRET_3";
let UserRandomNum = 12345678;
var Code = "305";
</script>`)
		got := string(ScrubCaptureBytes(raw))
		for _, sec := range []string{"JS_CHECKTOKEN_SENTINEL_1", "JS_LOGINTOKEN_SENTINEL_2", "87654321", "JS_VAR_SECRET_3", "12345678"} {
			if strings.Contains(got, sec) {
				t.Fatalf("ScrubCaptureBytes leaked %q in:\n%s", sec, got)
			}
		}
		if !strings.Contains(got, `var Code = "305";`) {
			t.Fatalf("ScrubCaptureBytes over-scrubbed non-sensitive var Code: %s", got)
		}
	})

	// 7. 经典 /login.gch 登录 POST 同样携带同源 Origin、精确 Referer (/login.gch) 与 GET 下发的 Cookie
	t.Run("gch_login_gch_origin_referer_and_cookie", func(t *testing.T) {
		var (
			mu              sync.Mutex
			gotOrigin       string
			gotReferer      string
			gotCookie       string
			expectedOrigin  string
			expectedReferer string
		)
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/login.gch":
				http.SetCookie(w, &http.Cookie{Name: "GCH_PRE", Value: "SANDBOX_GCH_PRE", Path: "/"})
				_, _ = w.Write([]byte(`<html><body><form action="/login.gch"><input id="Frm_Username" name="Username"/><input id="Frm_Password" name="Password"/><input id="Frm_Logintoken" value="42"/></form></body></html>`))
			case r.Method == http.MethodPost && r.URL.Path == "/login.gch":
				mu.Lock()
				gotOrigin = r.Header.Get("Origin")
				gotReferer = r.Header.Get("Referer")
				gotCookie = r.Header.Get("Cookie")
				wantOrigin := expectedOrigin
				wantReferer := expectedReferer
				mu.Unlock()
				if gotOrigin != wantOrigin || gotReferer != wantReferer || !strings.Contains(gotCookie, "GCH_PRE=SANDBOX_GCH_PRE") {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_GCH_SID", Path: "/"})
				_, _ = w.Write([]byte(`<html><body><frameset><frame src="/main.gch"/></frameset></body></html>`))
			case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
				switch r.URL.Query().Get("nextpage") {
				case "pon_status_link_info_t.gch":
					_, _ = w.Write(loadFixture(t, "gch_pon_status.html"))
				case "status_dev_info_t.gch":
					_, _ = w.Write(loadFixture(t, "gch_dev_info.html"))
				case "eth_wan_if_t.gch":
					_, _ = w.Write(loadFixture(t, "gch_wan_status.html"))
				default:
					http.NotFound(w, r)
				}
			case r.Method == http.MethodPost && r.URL.Path == "/logout.gch":
				_, _ = w.Write([]byte("ok"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		mu.Lock()
		expectedOrigin = srv.URL
		expectedReferer = srv.URL + "/login.gch"
		mu.Unlock()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "sandbox-pass",
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := adp.ReadSnapshot(context.Background()); err != nil {
			t.Fatalf("ReadSnapshot(/login.gch): %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if gotOrigin != srv.URL || gotReferer != srv.URL+"/login.gch" {
			t.Fatalf("POST /login.gch Origin/Referer mismatch: got (%q, %q) want (%q, %q)", gotOrigin, gotReferer, srv.URL, srv.URL+"/login.gch")
		}
		if !strings.Contains(gotCookie, "GCH_PRE=SANDBOX_GCH_PRE") {
			t.Fatalf("POST /login.gch missing pre-login cookie: got %q", gotCookie)
		}
	})
}

// TestZTEONTReviewONT5RootLogoutStatusMenuAndAuthGetReferer 完整覆盖 review-ont-5 #1–#4：
//  1. 白名单 ValidatePostForm 按表单内容区分 POST / 登录与登出（logout=1&menuSucc=），拒绝一切其他 POST / 表单；
//     S8 登出注册同步改用 POST /，登录传输中断时依然触发 POST / 登出；
//  2. POST /menu.gch 表单严格锁定为 logout=&menuSucc=status，任何其他菜单/字段/方法一律拒绝且零网络发出；
//  3. 已登录状态下的 GET 请求必须携带同源 Referer（/menu.gch 导航后携带 http://<host>/menu.gch）；
//  4. MaxSessionRequests=4 时完整执行「GET / → POST / → POST /menu.gch(status) → POST /(logout=1)」精确 4 个请求并验证登出。
func TestZTEONTReviewONT5RootLogoutStatusMenuAndAuthGetReferer(t *testing.T) {
	// 1. ValidatePostForm 正反表格测试（含 POST / 与 POST /menu.gch）
	t.Run("validate_post_form_whitelist_matrix", func(t *testing.T) {
		allowed := []struct {
			target string
			body   string
		}{
			{"/", "logout=1&menuSucc="},
			{"/", "Frm_Logintoken=1&Frm_Loginchecktoken=SANDBOX&" +
				"_cu_url=0&Right=2&Username=&UserRandomNum=12345678&Password=abc&action=login&accountType="},
			{"/", "action=login&Username=user&Password=abc&Frm_Logintoken=1"},
			{"/menu.gch", "logout=&menuSucc=status"},
			{"/login.gch", "action=login&Username=user&Password=abc&Frm_Logintoken=1"},
			{"/logout.gch", "logout=1"},
			{"/?_type=loginData&_tag=login_entry", "action=login&Username=user&Password=abc&Frm_Logintoken=1"},
			{"/?_type=loginData&_tag=logout_entry", "action=logout&_sessionTOKEN=tok"},
		}
		for _, tc := range allowed {
			if err := ValidatePostForm(tc.target, tc.body); err != nil {
				t.Errorf("expected ALLOWED POST %s body=%q, got %v", tc.target, tc.body, err)
			}
		}

		forbidden := []struct {
			name   string
			target string
			body   string
		}{
			{"root_empty", "/", ""},
			{"root_restartplug", "/", "action=restartplug&Frm_Logintoken=1&Password=abc"},
			{"root_logout_missing_menusuc", "/", "logout=1"},
			{"root_logout_wrong_val", "/", "logout=0&menuSucc="},
			{"root_logout_with_status", "/", "logout=1&menuSucc=status"},
			{"root_logout_extra_param", "/", "logout=1&menuSucc=&extra=1"},
			{"root_logout_wrong_order", "/", "menuSucc=&logout=1"},
			{"root_login_missing_password", "/", "action=login&Username=user"},
			{"root_login_with_logout_field", "/", "action=login&Password=abc&logout=1"},
			{"root_login_unknown_field", "/", "action=login&Password=abc&cmd=reboot"},
			{"root_login_invalid_right", "/", "action=login&Password=abc&Right=9"},
			{"root_login_duplicate_key", "/", "action=login&Password=abc&action=login"},
			{"menu_network", "/menu.gch", "logout=&menuSucc=network"},
			{"menu_security", "/menu.gch", "logout=&menuSucc=security"},
			{"menu_manager", "/menu.gch", "logout=&menuSucc=manager"},
			{"menu_register", "/menu.gch", "logout=&menuSucc=Register"},
			{"menu_help", "/menu.gch", "logout=&menuSucc=help"},
			{"menu_empty", "/menu.gch", ""},
			{"menu_missing_logout", "/menu.gch", "menuSucc=status"},
			{"menu_logout_one", "/menu.gch", "logout=1&menuSucc=status"},
			{"menu_wrong_order", "/menu.gch", "menuSucc=status&logout="},
			{"menu_extra_field", "/menu.gch", "logout=&menuSucc=status&extra=1"},
			{"menu_with_query", "/menu.gch?menuSucc=status", "logout=&menuSucc=status"},
			{"logout_gch_extra", "/logout.gch", "logout=1&reboot=1"},
			{"lua_login_wrong_action", "/?_type=loginData&_tag=login_entry", "action=reboot&Password=abc"},
			{"lua_logout_extra_field", "/?_type=loginData&_tag=logout_entry", "action=logout&cmd=1"},
		}
		for _, tc := range forbidden {
			if err := ValidatePostForm(tc.target, tc.body); err == nil {
				t.Errorf("%s: expected FORBIDDEN POST %s body=%q, got nil", tc.name, tc.target, tc.body)
			}
		}

		// 反向测试：经 whitelistedClient.do 发送被禁止表单时必须在发包前拒绝（服务端收到 0 请求）
		var wireHits atomic.Int32
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			wireHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cli, err := newWhitelistedClient(netx.NewManager(netx.Config{}), srv.URL, 0, "", true, true, 10)
		if err != nil {
			t.Fatal(err)
		}
		badCalls := []struct {
			target string
			form   orderedForm
		}{
			{"/menu.gch", orderedForm{{Key: "logout", Value: ""}, {Key: "menuSucc", Value: "network"}}},
			{"/menu.gch", orderedForm{{Key: "logout", Value: ""}, {Key: "menuSucc", Value: "manager"}}},
			{"/menu.gch", orderedForm{{Key: "logout", Value: "1"}, {Key: "menuSucc", Value: "status"}}},
			{"/", orderedForm{{Key: "action", Value: "restartplug"}}},
			{"/", orderedForm{{Key: "logout", Value: "1"}}},
		}
		for _, bc := range badCalls {
			if _, err := cli.do(context.Background(), http.MethodPost, bc.target, bc.form, nil); !errors.Is(err, ErrEndpointNotAllowed) {
				t.Fatalf("expected ErrEndpointNotAllowed for POST %s %s, got %v", bc.target, bc.form.Encode(), err)
			}
		}
		if wireHits.Load() != 0 {
			t.Fatalf("expected 0 wire requests for forbidden POST forms, got %d", wireHits.Load())
		}
	})

	// 2. review-ont-5 #4：MaxSessionRequests=4 时严格执行 4 步序列：
	//    GET / -> POST / (login) -> POST /menu.gch (logout=&menuSucc=status) -> POST / (logout=1&menuSucc=)
	t.Run("exact_four_request_portal_menu_and_root_logout", func(t *testing.T) {
		var (
			mu          sync.Mutex
			wireSeq     []string
			menuBody    string
			menuOrigin  string
			menuReferer string
			logoutBody  string
			logoutRef   string
		)
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			wireSeq = append(wireSeq, r.Method+" "+r.URL.RequestURI())
			mu.Unlock()
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
				http.SetCookie(w, &http.Cookie{Name: "PRE", Value: "SANDBOX_PRE", Path: "/"})
				_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/" && r.URL.RawQuery == "":
				if string(raw) == gchRootLogoutFormEncoded {
					mu.Lock()
					logoutBody = string(raw)
					logoutRef = r.Header.Get("Referer")
					mu.Unlock()
					_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_PORTAL_SID", Path: "/"})
				_, _ = w.Write(loadFixture(t, "gch_root_portal_menu.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/menu.gch":
				mu.Lock()
				menuBody = string(raw)
				menuOrigin = r.Header.Get("Origin")
				menuReferer = r.Header.Get("Referer")
				mu.Unlock()
				_, _ = w.Write([]byte(`<html><body><a href="/getpage.gch?pid=1002&nextpage=pon_status_link_info_t.gch">Optical</a></body></html>`))
			default:
				t.Errorf("unexpected extra request on wire: %s %s", r.Method, r.URL.RequestURI())
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		capDir := filepath.Join(t.TempDir(), "captures")
		var logBuf bytes.Buffer
		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "sandbox-ont-pass",
			AccountType:          AccountTypeUser,
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/",
			MaxSessionRequests:   4,
			CaptureDir:           capDir,
			Logger:               slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})),
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryAuthFailed {
			t.Fatalf("expected fail-closed auth_failed when budget=4 stops before status pages, got %q (err=%v)", got, err)
		}

		mu.Lock()
		gotSeq := append([]string(nil), wireSeq...)
		gotMenuBody, gotMenuOrig, gotMenuRef := menuBody, menuOrigin, menuReferer
		gotOutBody, gotOutRef := logoutBody, logoutRef
		mu.Unlock()

		wantSeq := []string{"GET /", "POST /", "POST /menu.gch", "POST /"}
		if strings.Join(gotSeq, "|") != strings.Join(wantSeq, "|") {
			t.Fatalf("wire sequence mismatch:\ngot:  %v\nwant: %v", gotSeq, wantSeq)
		}
		if gotMenuBody != "logout=&menuSucc=status" {
			t.Fatalf("POST /menu.gch body mismatch: got %q want %q", gotMenuBody, "logout=&menuSucc=status")
		}
		if gotMenuOrig != srv.URL || gotMenuRef != srv.URL+"/" {
			t.Fatalf("POST /menu.gch Origin/Referer mismatch: got (%q,%q)", gotMenuOrig, gotMenuRef)
		}
		if gotOutBody != "logout=1&menuSucc=" || gotOutRef != srv.URL+"/" {
			t.Fatalf("POST / logout body/referer mismatch: body=%q ref=%q", gotOutBody, gotOutRef)
		}
		// 日志应分别记录登录 POST / 与登出 POST / [logout]
		logs := logBuf.String()
		if !strings.Contains(logs, "POST / -> 200") || !strings.Contains(logs, "POST /menu.gch -> 200") || !strings.Contains(logs, "POST / [logout] -> 200") {
			t.Fatalf("expected separate login/menu/logout stats in log, got: %s", logs)
		}
		entries, err := os.ReadDir(capDir)
		if err != nil || len(entries) != 4 {
			t.Fatalf("expected 4 scrubbed capture files, got len=%d err=%v", len(entries), err)
		}
	})

	// 3. review-ont-5 #3：完整门户导航后，已登录 GET /getpage.gch 必须带同源 Referer (http://<host>/menu.gch)
	t.Run("portal_menu_then_authenticated_get_carries_same_origin_referer", func(t *testing.T) {
		var (
			mu          sync.Mutex
			getReferers []string
			loggedOut   bool
		)
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
				_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/" && r.URL.RawQuery == "":
				if string(raw) == gchRootLogoutFormEncoded {
					mu.Lock()
					loggedOut = true
					mu.Unlock()
					_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_AUTH_SID", Path: "/"})
				_, _ = w.Write(loadFixture(t, "gch_root_portal_menu.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/menu.gch":
				if string(raw) != gchStatusMenuFormEncoded {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = w.Write([]byte(`<html><body>status menu ok</body></html>`))
			case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
				ref := r.Header.Get("Referer")
				mu.Lock()
				getReferers = append(getReferers, ref)
				mu.Unlock()
				if ref == "" || !strings.HasSuffix(ref, "/menu.gch") {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				switch r.URL.Query().Get("nextpage") {
				case "pon_status_link_info_t.gch":
					_, _ = w.Write(loadFixture(t, "gch_pon_status.html"))
				case "status_dev_info_t.gch":
					_, _ = w.Write(loadFixture(t, "gch_dev_info.html"))
				case "eth_wan_if_t.gch":
					_, _ = w.Write(loadFixture(t, "gch_wan_status.html"))
				default:
					http.NotFound(w, r)
				}
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "sandbox-ont-pass",
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/",
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		snap, err := adp.ReadSnapshot(context.Background())
		if err != nil {
			t.Fatalf("ReadSnapshot: %v", err)
		}
		if snap.Optical == nil || snap.Device == nil || snap.WAN == nil {
			t.Fatalf("expected full snapshot after portal menu + Referer GETs, got %+v", snap)
		}
		mu.Lock()
		refs := append([]string(nil), getReferers...)
		gotOut := loggedOut
		mu.Unlock()
		if !gotOut {
			t.Fatalf("expected root POST / logout to run")
		}
		if len(refs) < 3 {
			t.Fatalf("expected >= 3 authenticated GETs, got %d", len(refs))
		}
		for _, ref := range refs {
			if ref != srv.URL+"/menu.gch" {
				t.Fatalf("authenticated GET Referer mismatch: got %q want %q", ref, srv.URL+"/menu.gch")
			}
		}
	})

	// 4. S8：根路径 POST / 登录传输中断时，依然触发 POST / (logout=1&menuSucc=) 登出
	t.Run("s8_root_login_transport_error_still_calls_root_logout", func(t *testing.T) {
		var (
			loginAttempted atomic.Bool
			logoutBody     atomic.Value
		)
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
				_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/" && r.URL.RawQuery == "":
				raw, _ := io.ReadAll(r.Body)
				if string(raw) == gchRootLogoutFormEncoded {
					logoutBody.Store(string(raw))
					_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
					return
				}
				loginAttempted.Store(true)
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, hErr := hj.Hijack(); hErr == nil {
						_ = conn.Close()
						return
					}
				}
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "sandbox-ont-pass",
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/",
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := adp.ReadSnapshot(context.Background()); err == nil {
			t.Fatal("expected transport error when login connection drops")
		}
		if !loginAttempted.Load() {
			t.Fatal("expected login POST / to be attempted")
		}
		if got, _ := logoutBody.Load().(string); got != gchRootLogoutFormEncoded {
			t.Fatalf("S8: expected POST / logout body %q after transport error, got %q", gchRootLogoutFormEncoded, got)
		}
	})

	// 5. qa.md A1 #6：若 POST /menu.gch 返回 302 重定向到白名单外同源路径，拒绝跟随、记录无值路径/参数名，且仍执行登出
	t.Run("blocked_menu_redirect_records_path_only_and_still_logs_out", func(t *testing.T) {
		var (
			targetHit atomic.Bool
			loggedOut atomic.Bool
		)
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
				_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/" && r.URL.RawQuery == "":
				if string(raw) == gchRootLogoutFormEncoded {
					loggedOut.Store(true)
					_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_REDIR_SID", Path: "/"})
				_, _ = w.Write(loadFixture(t, "gch_root_portal_menu.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/menu.gch":
				http.Redirect(w, r, "/template.gch?secret_tok=DO_NOT_RECORD&nextpage=cu_status_t.gch", http.StatusFound)
			case r.URL.Path == "/template.gch":
				targetHit.Store(true)
				w.WriteHeader(http.StatusOK)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		capDir := filepath.Join(t.TempDir(), "captures")
		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "sandbox-ont-pass",
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/",
			CaptureDir:           capDir,
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if !errors.Is(err, ErrDisallowedSameOriginRedirect) {
			t.Fatalf("qa.md A4 #2: expected ErrDisallowedSameOriginRedirect for non-whitelisted same-origin redirect, got %v", err)
		}
		if errors.Is(err, ErrCrossHostRedirect) {
			t.Fatalf("qa.md A4 #2: same-origin redirect must not be ErrCrossHostRedirect, got %v", err)
		}
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryUnsupportedFirmware {
			t.Fatalf("qa.md A4 #2: expected unsupported_firmware for disallowed same-origin redirect, got %q (err=%v)", got, err)
		}
		if targetHit.Load() {
			t.Fatal("must never follow non-whitelisted redirect")
		}
		if !loggedOut.Load() {
			t.Fatal("expected deferred POST / logout to run even after blocked redirect")
		}
		entries, err := os.ReadDir(capDir)
		if err != nil {
			t.Fatal(err)
		}
		foundBlocked := false
		for _, ent := range entries {
			if strings.Contains(ent.Name(), "redirect_blocked") {
				foundBlocked = true
				content, _ := os.ReadFile(filepath.Join(capDir, ent.Name()))
				s := string(content)
				if !strings.Contains(s, "blocked_redirect_path: /template.gch") || !strings.Contains(s, "blocked_redirect_query_keys: nextpage,secret_tok") {
					t.Fatalf("unexpected blocked redirect capture:\n%s", s)
				}
				if strings.Contains(s, "DO_NOT_RECORD") || strings.Contains(s, "cu_status_t.gch") {
					t.Fatalf("blocked redirect capture must never record query values:\n%s", s)
				}
			}
		}
		if !foundBlocked {
			t.Fatalf("expected blocked redirect capture file in %s", capDir)
		}
	})
}

// TestZTEONTReviewA4UnicomRedirectAndCaptureScrubbing 完整覆盖 qa.md A4 #1–#5：
//  1. GET /unicom.html 禁止直接调用，仅允许 POST /menu.gch 返回同源 302 且 Location 恰好为 /unicom.html（无 query）时跟进；
//  2. 拒绝同源重定向返回独立错误 ErrDisallowedSameOriginRedirect 并归类为 unsupported_firmware（非 ErrCrossHostRedirect / unreachable）；
//  3. MaxSessionRequests=5 精确执行 5 步：GET / -> POST / -> POST /menu.gch -> 302 GET /unicom.html -> POST / [logout]；
//  4. ScrubCaptureBytes 额外覆盖正文中的序列号、LOID、MAC、WAN IPv4/IPv6 与 HTML 表格单元格脱敏。
func TestZTEONTReviewA4UnicomRedirectAndCaptureScrubbing(t *testing.T) {
	// 1. 禁止直接 GET /unicom.html（无论是否带 query）
	t.Run("direct_get_unicom_html_forbidden", func(t *testing.T) {
		for _, target := range []string{"/unicom.html", "/unicom.html?a=1"} {
			if err := ValidateRequestTarget(http.MethodGet, target); !errors.Is(err, ErrEndpointNotAllowed) {
				t.Fatalf("expected direct GET %s rejected with ErrEndpointNotAllowed, got %v", target, err)
			}
		}
		var hits atomic.Int32
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cli, err := newWhitelistedClient(netx.NewManager(netx.Config{}), srv.URL, 0, "", true, true, 10)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cli.do(context.Background(), http.MethodGet, "/unicom.html", nil, nil); !errors.Is(err, ErrEndpointNotAllowed) {
			t.Fatalf("expected cli.do direct GET /unicom.html rejected, got %v", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 wire hits for direct GET /unicom.html, got %d", hits.Load())
		}
	})

	// 2. 各种非法跳转至 /unicom.html 的反向测试（带 query、非 302、非 POST /menu.gch 来源、跨主机）
	t.Run("unicom_redirect_negative_cases", func(t *testing.T) {
		evilSrv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer evilSrv.Close()

		cases := []struct {
			name           string
			fromRootGet    bool
			statusCode     int
			location       string
			wantSameOrigin bool
			wantCrossHost  bool
			wantCategory   string
		}{
			{"menu_302_with_query", false, http.StatusFound, "/unicom.html?tab=status", true, false, adapter.ErrCategoryUnsupportedFirmware},
			{"menu_301_not_302", false, http.StatusMovedPermanently, "/unicom.html", true, false, adapter.ErrCategoryUnsupportedFirmware},
			{"menu_303_not_302", false, http.StatusSeeOther, "/unicom.html", true, false, adapter.ErrCategoryUnsupportedFirmware},
			{"root_get_302_to_unicom", true, http.StatusFound, "/unicom.html", true, false, adapter.ErrCategoryUnsupportedFirmware},
			{"menu_302_cross_host", false, http.StatusFound, evilSrv.URL + "/unicom.html", false, true, adapter.ErrCategoryUnreachable},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var unicomHits atomic.Int32
				srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					raw, _ := io.ReadAll(r.Body)
					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
						if tc.fromRootGet {
							http.Redirect(w, r, tc.location, tc.statusCode)
							return
						}
						_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
					case r.Method == http.MethodPost && r.URL.Path == "/" && r.URL.RawQuery == "":
						if string(raw) == gchRootLogoutFormEncoded {
							_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
							return
						}
						http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_NEG_SID", Path: "/"})
						_, _ = w.Write(loadFixture(t, "gch_root_portal_menu.html"))
					case r.Method == http.MethodPost && r.URL.Path == "/menu.gch":
						http.Redirect(w, r, tc.location, tc.statusCode)
					case r.URL.Path == "/unicom.html":
						unicomHits.Add(1)
						_, _ = w.Write([]byte("<html>should not be reached</html>"))
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				adp, err := NewAdapter(Config{
					NetMgr:               netx.NewManager(netx.Config{}),
					Address:              srv.URL,
					Username:             "user",
					Password:             "sandbox-ont-pass",
					FirmwareFamily:       FirmwareFamilyGCH,
					LoginPath:            "/",
					allowLoopbackForTest: true,
				})
				if err != nil {
					t.Fatal(err)
				}
				_, err = adp.ReadSnapshot(context.Background())
				if tc.wantSameOrigin {
					if !errors.Is(err, ErrDisallowedSameOriginRedirect) || errors.Is(err, ErrCrossHostRedirect) {
						t.Fatalf("expected ErrDisallowedSameOriginRedirect (not CrossHost), got %v", err)
					}
				}
				if tc.wantCrossHost {
					if !errors.Is(err, ErrCrossHostRedirect) || errors.Is(err, ErrDisallowedSameOriginRedirect) {
						t.Fatalf("expected ErrCrossHostRedirect (not SameOrigin), got %v", err)
					}
				}
				if gotCat := adapter.ErrorCategory(err); gotCat != tc.wantCategory {
					t.Fatalf("error category mismatch: got %q want %q (err=%v)", gotCat, tc.wantCategory, err)
				}
				if unicomHits.Load() != 0 {
					t.Fatalf("forbidden redirect reached /unicom.html (%d hits)", unicomHits.Load())
				}
			})
		}
	})

	// 3. 精确 5 步序列（MaxSessionRequests=5）：
	//    GET / -> POST / -> POST /menu.gch (302) -> GET /unicom.html (200) -> POST / [logout] (200)
	t.Run("exact_five_step_menu_redirect_to_unicom_and_scrubbed_capture", func(t *testing.T) {
		var (
			mu            sync.Mutex
			wireSeq       []string
			unicomReferer string
			logoutBody    string
		)
		// 使用保留网段、02:00:00:... 本地管理 MAC 与占位序列号构造含敏感形态的合成 unicom.html
		unicomHTML := `<html><body>
<table>
<tr><td>设备序列号</td><td>ZTEG0000ABCD</td></tr>
<tr><td>LOID</td><td>SANDBOX_LOID_990011</td></tr>
<tr><td>MAC地址</td><td>02:00:00:12:34:56</td></tr>
<tr><td>WAN IP</td><td>198.51.100.77</td></tr>
<tr><td>WAN IPv6</td><td>2001:db8:abcd::42/64</td></tr>
</table>
<a href="getpage.gch?pid=1002&nextpage=status_dev_info_t.gch">设备信息</a>
</body></html>`

		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			wireSeq = append(wireSeq, r.Method+" "+r.URL.RequestURI())
			mu.Unlock()
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
				_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/" && r.URL.RawQuery == "":
				if string(raw) == gchRootLogoutFormEncoded {
					mu.Lock()
					logoutBody = string(raw)
					mu.Unlock()
					_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_5STEP_SID", Path: "/"})
				_, _ = w.Write(loadFixture(t, "gch_root_portal_menu.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/menu.gch":
				if string(raw) != gchStatusMenuFormEncoded {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				http.Redirect(w, r, "/unicom.html", http.StatusFound)
			case r.Method == http.MethodGet && r.URL.Path == "/unicom.html" && r.URL.RawQuery == "":
				mu.Lock()
				unicomReferer = r.Header.Get("Referer")
				mu.Unlock()
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte(unicomHTML))
			default:
				t.Errorf("unexpected extra wire request: %s %s", r.Method, r.URL.RequestURI())
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		capDir := filepath.Join(t.TempDir(), "captures")
		var logBuf bytes.Buffer
		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "sandbox-ont-pass",
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/",
			MaxSessionRequests:   5,
			CaptureDir:           capDir,
			Logger:               slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})),
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryAuthFailed {
			t.Fatalf("expected fail-closed auth_failed when budget=5 stops before status subpages, got %q (err=%v)", got, err)
		}

		mu.Lock()
		gotSeq := append([]string(nil), wireSeq...)
		gotRef := unicomReferer
		gotOut := logoutBody
		mu.Unlock()

		wantSeq := []string{"GET /", "POST /", "POST /menu.gch", "GET /unicom.html", "POST /"}
		if strings.Join(gotSeq, "|") != strings.Join(wantSeq, "|") {
			t.Fatalf("5-step wire sequence mismatch:\ngot:  %v\nwant: %v", gotSeq, wantSeq)
		}
		if gotRef != srv.URL+"/menu.gch" {
			t.Fatalf("GET /unicom.html Referer mismatch: got %q want %q", gotRef, srv.URL+"/menu.gch")
		}
		if gotOut != gchRootLogoutFormEncoded {
			t.Fatalf("POST / logout body mismatch: got %q", gotOut)
		}

		logs := logBuf.String()
		for _, wantPart := range []string{"total_requests=5", "POST /menu.gch -> 302", "GET /unicom.html -> 200", "POST / [logout] -> 200"} {
			if !strings.Contains(logs, wantPart) {
				t.Fatalf("expected %q in session summary log, got:\n%s", wantPart, logs)
			}
		}

		// 验证 unicom.html 抓包存在（0600），敏感字段全部脱敏，且菜单链接保留
		entries, err := os.ReadDir(capDir)
		if err != nil {
			t.Fatal(err)
		}
		foundUnicom := false
		for _, ent := range entries {
			if strings.Contains(ent.Name(), "GET_unicom_html") {
				foundUnicom = true
				info, _ := ent.Info()
				if info.Mode().Perm() != 0o600 {
					t.Fatalf("expected 0600 perm on %s, got %04o", ent.Name(), info.Mode().Perm())
				}
				content, _ := os.ReadFile(filepath.Join(capDir, ent.Name()))
				s := string(content)
				for _, leaked := range []string{"ZTEG0000ABCD", "SANDBOX_LOID_990011", "02:00:00:12:34:56", "198.51.100.77", "2001:db8:abcd::42"} {
					if strings.Contains(s, leaked) {
						t.Fatalf("unicom.html capture leaked %q:\n%s", leaked, s)
					}
				}
				if !strings.Contains(s, "getpage.gch?pid=1002&nextpage=status_dev_info_t.gch") {
					t.Fatalf("unicom.html capture over-scrubbed menu link:\n%s", s)
				}
			}
		}
		if !foundUnicom {
			t.Fatalf("expected GET_unicom_html capture file in %s", capDir)
		}
	})

	// 4. ScrubCaptureBytes 针对序列号、LOID、MAC、IPv4/IPv6 与保留非敏感文本的回归单测
	t.Run("scrub_serial_loid_mac_wan_ips_without_overscrub", func(t *testing.T) {
		raw := []byte(`<script>
var devMac = "02-00-00-AA-BB-CC";
var gponSn = "ZTEG99887766";
document.getElementById("WanIPv4").innerHTML = "203.0.113.88";
document.getElementById("WanIPv6").innerHTML = "2001:db8:1234::5/64";
var mask = "255.255.255.0";
var loopback = "127.0.0.1";
var unspec = "0.0.0.0";
var v6loop = "::1";
var link = "getpage.gch?pid=1002&nextpage=pon_status_link_info_t.gch";
</script>`)
		got := string(ScrubCaptureBytes(raw))
		for _, sec := range []string{"02-00-00-AA-BB-CC", "ZTEG99887766", "203.0.113.88", "2001:db8:1234::5"} {
			if strings.Contains(got, sec) {
				t.Fatalf("ScrubCaptureBytes leaked %q in:\n%s", sec, got)
			}
		}
		for _, keep := range []string{"255.255.255.0", "127.0.0.1", "0.0.0.0", "::1", "pon_status_link_info_t.gch"} {
			if !strings.Contains(got, keep) {
				t.Fatalf("ScrubCaptureBytes over-scrubbed %q in:\n%s", keep, got)
			}
		}
	})
}

// TestZTEONTReviewA5TemplateFrameAndRedirectDiagnostics 完整覆盖 qa.md A5 #1–#5：
//  1. 拒绝直接请求 GET /template.gch（无论静态白名单或新会话，即使带 Referer /unicom.html）；
//  2. 拒绝在完成 POST /menu.gch -> 302 -> GET /unicom.html (200) 之前、menu 未 302、unicom 非 200 或登出后请求 GET /template.gch；
//  3. 即使会话已满足前提，仍拒绝带 query/fragment/非 GET/缺失或错误 Referer，以及重定向到 /template.gch；
//  4. MaxSessionRequests=6 精确执行 6 步：GET / -> POST / -> POST /menu.gch (302) -> GET /unicom.html (200) -> GET /template.gch (200) -> POST / [logout] (302 不跟进)；
//  5. 登出 3xx 不跟进且落盘无值 0600 诊断头；预算用尽中止的重定向同样统一落盘无值 0600 诊断头；跨主机登出 302 不泄露外域；GB2312 中文敏感表项可可靠脱敏。
func TestZTEONTReviewA5TemplateFrameAndRedirectDiagnostics(t *testing.T) {
	// 1. 直接请求 /template.gch 必须被拒绝（0 网络请求）
	t.Run("reject_direct_get_template_gch", func(t *testing.T) {
		for _, tc := range []struct {
			method string
			target string
		}{
			{http.MethodGet, "/template.gch"},
			{http.MethodGet, "/template.gch?menu=status"},
			{http.MethodGet, "/template.gch#frag"},
			{http.MethodPost, "/template.gch"},
		} {
			if err := ValidateRequestTarget(tc.method, tc.target); !errors.Is(err, ErrEndpointNotAllowed) {
				t.Fatalf("ValidateRequestTarget(%s, %q): expected ErrEndpointNotAllowed, got %v", tc.method, tc.target, err)
			}
		}

		var hits atomic.Int32
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		cli, err := newWhitelistedClient(netx.NewManager(netx.Config{}), srv.URL, 0, "", true, true, 10)
		if err != nil {
			t.Fatal(err)
		}
		// 即使显式伪造 Referer: .../unicom.html，未完成内部会话流转仍必须拒绝
		for _, hdrs := range []map[string]string{nil, {"Referer": srv.URL + "/unicom.html"}} {
			if _, err := cli.do(context.Background(), http.MethodGet, "/template.gch", nil, hdrs); !errors.Is(err, ErrEndpointNotAllowed) {
				t.Fatalf("direct GET /template.gch (hdrs=%v): expected ErrEndpointNotAllowed, got %v", hdrs, err)
			}
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 wire hits for direct GET /template.gch, got %d", hits.Load())
		}
	})

	// 2. 顺序不对（登录后未走 menu.gch->302->unicom.html / menu 直接 200 / unicom 返回 500 / 登出后）均必须拒绝
	t.Run("reject_template_gch_before_unicom_transition_or_after_logout", func(t *testing.T) {
		var (
			templateHits atomic.Int32
			menuMode     atomic.Int32 // 0: direct 200; 1: 302->unicom(500); 2: 302->unicom(200)
		)
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
				_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/" && r.URL.RawQuery == "":
				if string(raw) == gchRootLogoutFormEncoded {
					http.Redirect(w, r, "/", http.StatusFound)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_SEQ_SID", Path: "/"})
				_, _ = w.Write(loadFixture(t, "gch_root_portal_menu.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/menu.gch":
				if menuMode.Load() == 0 {
					_, _ = w.Write([]byte("<html>direct 200 without unicom redirect</html>"))
					return
				}
				http.Redirect(w, r, "/unicom.html", http.StatusFound)
			case r.Method == http.MethodGet && r.URL.Path == "/unicom.html":
				if menuMode.Load() == 1 {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				_, _ = w.Write(loadFixture(t, "gch_unicom_frame.html"))
			case r.URL.Path == "/template.gch":
				templateHits.Add(1)
				w.WriteHeader(http.StatusOK)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		ctx := context.Background()

		// 场景 A：仅完成登录（且已调用 setAuthenticated("/unicom.html")），尚未走 menu.gch -> 302 -> unicom.html
		cliA, err := newWhitelistedClient(netx.NewManager(netx.Config{}), srv.URL, 0, "", true, true, 10)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cliA.do(ctx, http.MethodGet, "/", nil, nil); err != nil {
			t.Fatal(err)
		}
		cliA.setAuthenticated("/unicom.html")
		if _, err := cliA.do(ctx, http.MethodGet, "/template.gch", nil, map[string]string{"Referer": srv.URL + "/unicom.html"}); !errors.Is(err, ErrEndpointNotAllowed) {
			t.Fatalf("scenario A (before menu.gch): expected ErrEndpointNotAllowed, got %v", err)
		}

		// 场景 B：POST /menu.gch 直接返回 200（未 302 跳转 /unicom.html）
		menuMode.Store(0)
		if _, err := cliA.do(ctx, http.MethodPost, "/menu.gch", gchStatusMenuForm(), nil); err != nil {
			t.Fatal(err)
		}
		if _, err := cliA.do(ctx, http.MethodGet, "/template.gch", nil, map[string]string{"Referer": srv.URL + "/unicom.html"}); !errors.Is(err, ErrEndpointNotAllowed) {
			t.Fatalf("scenario B (menu 200 no redirect): expected ErrEndpointNotAllowed, got %v", err)
		}

		// 场景 C：POST /menu.gch -> 302 -> GET /unicom.html 返回 500（非 200）
		menuMode.Store(1)
		cliC, err := newWhitelistedClient(netx.NewManager(netx.Config{}), srv.URL, 0, "", true, true, 10)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cliC.do(ctx, http.MethodPost, "/menu.gch", gchStatusMenuForm(), nil); err != nil {
			t.Fatal(err)
		}
		if _, err := cliC.do(ctx, http.MethodGet, "/template.gch", nil, map[string]string{"Referer": srv.URL + "/unicom.html"}); !errors.Is(err, ErrEndpointNotAllowed) {
			t.Fatalf("scenario C (unicom 500): expected ErrEndpointNotAllowed, got %v", err)
		}

		// 场景 D：完成 menu.gch -> 302 -> unicom.html (200) 后校验非法 query/方法/Referer，以及登出后不可再访问
		menuMode.Store(2)
		cliD, err := newWhitelistedClient(netx.NewManager(netx.Config{}), srv.URL, 0, "", true, true, 10)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cliD.do(ctx, http.MethodPost, "/menu.gch", gchStatusMenuForm(), nil); err != nil {
			t.Fatal(err)
		}
		for _, badTarget := range []string{"/template.gch?tab=status", "/template.gch#top", "/../template.gch"} {
			if _, err := cliD.do(ctx, http.MethodGet, badTarget, nil, map[string]string{"Referer": srv.URL + "/unicom.html"}); !errors.Is(err, ErrEndpointNotAllowed) {
				t.Fatalf("scenario D bad target %q: expected ErrEndpointNotAllowed, got %v", badTarget, err)
			}
		}
		if _, err := cliD.do(ctx, http.MethodPost, "/template.gch", nil, map[string]string{"Referer": srv.URL + "/unicom.html"}); !errors.Is(err, ErrEndpointNotAllowed) {
			t.Fatalf("scenario D POST /template.gch: expected ErrEndpointNotAllowed, got %v", err)
		}
		for _, badRef := range []string{"", srv.URL + "/", srv.URL + "/menu.gch", "http://198.51.100.9/unicom.html"} {
			if _, err := cliD.do(ctx, http.MethodGet, "/template.gch", nil, map[string]string{"Referer": badRef}); !errors.Is(err, ErrEndpointNotAllowed) {
				t.Fatalf("scenario D bad Referer %q: expected ErrEndpointNotAllowed, got %v", badRef, err)
			}
		}
		// 执行登出后，会话状态清除，再次请求 /template.gch 必须被拒绝
		if _, err := cliD.do(ctx, http.MethodPost, "/", gchRootLogoutForm(), nil); err != nil {
			t.Fatalf("scenario D logout failed: %v", err)
		}
		if _, err := cliD.do(ctx, http.MethodGet, "/template.gch", nil, map[string]string{"Referer": srv.URL + "/unicom.html"}); !errors.Is(err, ErrEndpointNotAllowed) {
			t.Fatalf("scenario D after logout: expected ErrEndpointNotAllowed, got %v", err)
		}

		if templateHits.Load() != 0 {
			t.Fatalf("expected 0 wire hits to /template.gch across all negative cases, got %d", templateHits.Load())
		}
	})

	// 3. 精确 6 步序列（MaxSessionRequests=6）+ 登出 302 不跟进并落盘无值 0600 诊断头 + GB2312 中文脱敏
	t.Run("exact_six_step_template_gch_and_logout_302_no_follow", func(t *testing.T) {
		var (
			mu          sync.Mutex
			wireSeq     []string
			templateRef string
			logoutCount int
		)
		// 构造 GB2312 编码的合成 template.gch（包含中文敏感表头、带 <br> 换行的 Frm_SerialNumber、MAC、序列号、WAN IP 与非敏感只读子页链接）
		templateUTF8 := `<html><head><meta http-equiv="Content-Type" content="text/html; charset=gb2312" /></head><body>
<table>
<tr><th>设备标识号</th><td id="Frm_SerialNumber" name="Frm_SerialNumber">020000-00112233445566778899AABBCC<br>1234567</td></tr>
<tr><td>设备序列号</td><td>ZTEG0011AABB</td></tr>
<tr><td>逻辑标识</td><td>SANDBOX_LOID_776655</td></tr>
<tr><td>MAC地址</td><td>02:00:00:AB:CD:EF</td></tr>
<tr><td>WAN IP地址</td><td>198.51.100.88</td></tr>
</table>
<a href="getpage.gch?pid=1002&nextpage=pon_status_link_info_t.gch">光模块信息</a>
</body></html>`
		templateGB, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(templateUTF8))
		if err != nil {
			t.Fatalf("encode GB18030 fixture: %v", err)
		}

		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.UserAgent() != "ohmynet/1.0" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			wireSeq = append(wireSeq, r.Method+" "+r.URL.RequestURI())
			mu.Unlock()
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
				_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/" && r.URL.RawQuery == "":
				if string(raw) == gchRootLogoutFormEncoded {
					mu.Lock()
					logoutCount++
					mu.Unlock()
					http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_LOGOUT_CLEARED", Path: "/"})
					http.Redirect(w, r, "/", http.StatusFound)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_6STEP_SID", Path: "/"})
				_, _ = w.Write(loadFixture(t, "gch_root_portal_menu.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/menu.gch":
				if string(raw) != gchStatusMenuFormEncoded {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				http.Redirect(w, r, "/unicom.html", http.StatusFound)
			case r.Method == http.MethodGet && r.URL.Path == "/unicom.html" && r.URL.RawQuery == "":
				w.Header().Set("Content-Type", "text/html; charset=gb2312")
				_, _ = w.Write(loadFixture(t, "gch_unicom_frame.html"))
			case r.Method == http.MethodGet && r.URL.Path == "/template.gch" && r.URL.RawQuery == "":
				mu.Lock()
				templateRef = r.Header.Get("Referer")
				mu.Unlock()
				w.Header().Set("Content-Type", "text/html; charset=gb2312")
				_, _ = w.Write(templateGB)
			default:
				t.Errorf("unexpected extra wire request: %s %s", r.Method, r.URL.RequestURI())
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		capDir := filepath.Join(t.TempDir(), "captures")
		var logBuf bytes.Buffer
		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "sandbox-ont-pass",
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/",
			MaxSessionRequests:   6,
			CaptureDir:           capDir,
			Logger:               slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})),
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryAuthFailed {
			t.Fatalf("expected fail-closed auth_failed when budget=6 stops after template.gch, got %q (err=%v)", got, err)
		}

		mu.Lock()
		gotSeq := append([]string(nil), wireSeq...)
		gotRef := templateRef
		gotLogout := logoutCount
		mu.Unlock()

		wantSeq := []string{"GET /", "POST /", "POST /menu.gch", "GET /unicom.html", "GET /template.gch", "POST /"}
		if strings.Join(gotSeq, "|") != strings.Join(wantSeq, "|") {
			t.Fatalf("6-step wire sequence mismatch:\ngot:  %v\nwant: %v", gotSeq, wantSeq)
		}
		if gotRef != srv.URL+"/unicom.html" {
			t.Fatalf("GET /template.gch Referer mismatch: got %q want %q", gotRef, srv.URL+"/unicom.html")
		}
		if gotLogout != 1 {
			t.Fatalf("expected exactly 1 logout POST, got %d", gotLogout)
		}

		logs := logBuf.String()
		for _, wantPart := range []string{"total_requests=6", "GET /unicom.html -> 200", "GET /template.gch -> 200", "POST / [logout] -> 302"} {
			if !strings.Contains(logs, wantPart) {
				t.Fatalf("expected %q in session summary log, got:\n%s", wantPart, logs)
			}
		}

		entries, err := os.ReadDir(capDir)
		if err != nil {
			t.Fatal(err)
		}
		var foundTemplate, foundLogout302 bool
		for _, ent := range entries {
			info, _ := ent.Info()
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("expected 0600 perm on %s, got %04o", ent.Name(), info.Mode().Perm())
			}
			content, _ := os.ReadFile(filepath.Join(capDir, ent.Name()))
			s := string(content)
			switch {
			case strings.Contains(ent.Name(), "GET_template_gch"):
				foundTemplate = true
				for _, leaked := range []string{"020000-00112233445566778899AABBCC", "1234567", "ZTEG0011AABB", "SANDBOX_LOID_776655", "02:00:00:AB:CD:EF", "198.51.100.88"} {
					if strings.Contains(s, leaked) {
						t.Fatalf("template.gch capture leaked %q:\n%s", leaked, s)
					}
				}
				if !strings.Contains(s, "pon_status_link_info_t.gch") {
					t.Fatalf("template.gch capture over-scrubbed status link:\n%s", s)
				}
			case strings.Contains(ent.Name(), "POST_root_redirect_blocked"):
				foundLogout302 = true
				for _, wantLine := range []string{
					"status: 302",
					"stop_reason: logout_no_follow",
					"response_set_cookie_count: 1",
					"blocked_redirect_same_origin: true",
					"blocked_redirect_path: /",
					"blocked_redirect_query_keys: ",
				} {
					if !strings.Contains(s, wantLine) {
						t.Fatalf("logout 302 diagnostic header missing %q:\n%s", wantLine, s)
					}
				}
				if strings.Contains(s, "SANDBOX_LOGOUT_CLEARED") {
					t.Fatalf("logout 302 diagnostic header leaked Set-Cookie value:\n%s", s)
				}
			}
		}
		if !foundTemplate || !foundLogout302 {
			t.Fatalf("expected both GET_template_gch (%v) and POST_root_redirect_blocked (%v) captures", foundTemplate, foundLogout302)
		}
	})

	// 4. 预算用尽中止的重定向同样统一落盘无值 0600 诊断头
	t.Run("budget_exceeded_redirect_writes_diagnostic_capture", func(t *testing.T) {
		var rootHits atomic.Int32
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				rootHits.Add(1)
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_BUDGET_COOKIE", Path: "/"})
				http.Redirect(w, r, "/login.gch", http.StatusFound)
				return
			}
			t.Errorf("budget-exceeded redirect must not reach %s", r.URL.RequestURI())
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		capDir := filepath.Join(t.TempDir(), "captures")
		// maxRequests=2：非登出请求上限为 2-1=1，首跳 GET / 消耗第 1 次后，302 -> /login.gch 被预算停住
		cli, err := newWhitelistedClient(netx.NewManager(netx.Config{}), srv.URL, 0, "", true, true, 2)
		if err != nil {
			t.Fatal(err)
		}
		cli.captureDir = capDir

		_, err = cli.do(context.Background(), http.MethodGet, "/", nil, nil)
		if !errors.Is(err, ErrRequestBudgetExceeded) {
			t.Fatalf("expected ErrRequestBudgetExceeded, got %v", err)
		}
		if rootHits.Load() != 1 {
			t.Fatalf("expected exactly 1 hit to /, got %d", rootHits.Load())
		}
		entries, err := os.ReadDir(capDir)
		if err != nil || len(entries) != 1 {
			t.Fatalf("expected 1 stopped-redirect capture file, got len=%d err=%v", len(entries), err)
		}
		info, _ := entries[0].Info()
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 perm, got %04o", info.Mode().Perm())
		}
		raw, _ := os.ReadFile(filepath.Join(capDir, entries[0].Name()))
		s := string(raw)
		for _, wantLine := range []string{
			"status: 302",
			"stop_reason: budget_exceeded",
			"response_set_cookie_count: 1",
			"blocked_redirect_same_origin: true",
			"blocked_redirect_path: /login.gch",
		} {
			if !strings.Contains(s, wantLine) {
				t.Fatalf("budget-exceeded redirect capture missing %q:\n%s", wantLine, s)
			}
		}
		if strings.Contains(s, "SANDBOX_BUDGET_COOKIE") {
			t.Fatalf("budget-exceeded redirect capture leaked cookie:\n%s", s)
		}
	})

	// 5. 登出返回跨主机 302 时同样不跟进且诊断头绝不记录外域主机或 query 值
	t.Run("logout_cross_host_302_no_follow_and_redacts_location", func(t *testing.T) {
		var evilHits atomic.Int32
		evilSrv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			evilHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer evilSrv.Close()

		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, evilSrv.URL+"/steal?secret=DO_NOT_LEAK", http.StatusFound)
		}))
		defer srv.Close()

		capDir := filepath.Join(t.TempDir(), "captures")
		cli, err := newWhitelistedClient(netx.NewManager(netx.Config{}), srv.URL, 0, "", true, true, 4)
		if err != nil {
			t.Fatal(err)
		}
		cli.captureDir = capDir

		resp, err := cli.do(context.Background(), http.MethodPost, "/", gchRootLogoutForm(), nil)
		if err != nil {
			t.Fatalf("logout 302 should succeed without following: %v", err)
		}
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("expected 302 response, got %d", resp.StatusCode)
		}
		if evilHits.Load() != 0 {
			t.Fatalf("logout 302 must never follow cross-host target, got %d hits", evilHits.Load())
		}
		entries, err := os.ReadDir(capDir)
		if err != nil || len(entries) != 1 {
			t.Fatalf("expected 1 logout redirect capture, got len=%d err=%v", len(entries), err)
		}
		raw, _ := os.ReadFile(filepath.Join(capDir, entries[0].Name()))
		s := string(raw)
		if !strings.Contains(s, "blocked_redirect_same_origin: false") || !strings.Contains(s, "stop_reason: logout_no_follow") {
			t.Fatalf("unexpected cross-host logout capture:\n%s", s)
		}
		for _, forbidden := range []string{"steal", "DO_NOT_LEAK", evilSrv.URL} {
			if strings.Contains(s, forbidden) {
				t.Fatalf("cross-host logout capture leaked %q:\n%s", forbidden, s)
			}
		}
	})
}

// TestZTEONTReviewA6TemplateStatusPagesAndWANWhitelist 完整覆盖 qa.md A6 #1–#4：
//  1. 静态白名单与未登录直接请求拒绝 3 个 A6 状态页及非白名单 nextpage/额外参数/重复 pid/非 GET；
//  2. 顺序不对（门户登录后未走 menu.gch、已到 unicom.html 但未进入 template.gch、登出后）一律拒绝任何 /getpage.gch；
//  3. 已进入 template.gch 后仅放行 A6 确认的 3 个 nextpage（拒绝 status_dev_info_t.gch 及配置页），且强制 Referer == <origin>/template.gch；
//  4. 精确 9 步端到端读取（MaxSessionRequests=9）：复用了 template.gch 的 TABLE_DEV（仅型号/软硬件版本/PON 模式，不解析 Frm_SerialNumber，uptime 为空），
//     合并 IPv4/IPv6 WAN 白名单字段（过滤 TR069，不读取/存储 PPPoE 用户名、MAC、DNS，且抓包落盘全部脱敏），登出 302 不跟进；
//  5. 任意子页出错立即停止（不再发后续子页），且 S8 defer 登出照常执行。
func TestZTEONTReviewA6TemplateStatusPagesAndWANWhitelist(t *testing.T) {
	const (
		epOpt   = "/getpage.gch?pid=1002&nextpage=pon_status_link_info_t.gch"
		epWAN4  = "/getpage.gch?pid=1002&nextpage=status_ethwan_if_t.gch"
		epWAN6  = "/getpage.gch?pid=1002&nextpage=status_wanstatu_ipv6wansta_t.gch"
		epDev   = "/getpage.gch?pid=1002&nextpage=status_dev_info_t.gch"
		epWLAN  = "/getpage.gch?pid=1002&nextpage=net_wlan_basic_merge_t.gch"
		epExtra = "/getpage.gch?pid=1002&nextpage=status_ethwan_if_t.gch&extra=1"
		epBadID = "/getpage.gch?pid=1001&nextpage=status_ethwan_if_t.gch"
		epDupID = "/getpage.gch?pid=1002&pid=1002&nextpage=status_ethwan_if_t.gch"
	)

	// 1. 静态白名单 + 直接请求 + 顺序不对 + 错误 Referer + 禁用 nextpage 反向测试
	t.Run("negative_direct_wrong_order_bad_nextpage_and_bad_referer", func(t *testing.T) {
		// A6 专属 WAN 页禁止出现在静态 ValidateRequestTarget 中
		for _, target := range []string{epWAN4, epWAN6, epWLAN, epExtra, epBadID, epDupID} {
			if err := ValidateRequestTarget(http.MethodGet, target); !errors.Is(err, ErrEndpointNotAllowed) {
				t.Fatalf("ValidateRequestTarget(GET, %q): expected ErrEndpointNotAllowed, got %v", target, err)
			}
		}
		if err := ValidateRequestTarget(http.MethodPost, epOpt); !errors.Is(err, ErrEndpointNotAllowed) {
			t.Fatalf("ValidateRequestTarget(POST, %q): expected ErrEndpointNotAllowed, got %v", epOpt, err)
		}

		var getpageHits atomic.Int32
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
				_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/" && r.URL.RawQuery == "":
				if string(raw) == gchRootLogoutFormEncoded {
					http.Redirect(w, r, "/", http.StatusFound)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_A6_NEG", Path: "/"})
				_, _ = w.Write(loadFixture(t, "gch_root_portal_menu.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/menu.gch":
				http.Redirect(w, r, "/unicom.html", http.StatusFound)
			case r.Method == http.MethodGet && r.URL.Path == "/unicom.html":
				_, _ = w.Write(loadFixture(t, "gch_unicom_frame.html"))
			case r.Method == http.MethodGet && r.URL.Path == "/template.gch":
				_, _ = w.Write([]byte("<html><body>template ok</body></html>"))
			case r.URL.Path == "/getpage.gch":
				getpageHits.Add(1)
				w.WriteHeader(http.StatusOK)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		ctx := context.Background()
		cli, err := newWhitelistedClient(netx.NewManager(netx.Config{}), srv.URL, 0, "", true, true, 20)
		if err != nil {
			t.Fatal(err)
		}
		tplRef := map[string]string{"Referer": srv.URL + "/template.gch"}

		// 阶段 0：未登录直接请求 3 个 A6 页面全部拒绝
		for _, ep := range []string{epOpt, epWAN4, epWAN6} {
			if _, err := cli.do(ctx, http.MethodGet, ep, nil, tplRef); !errors.Is(err, ErrEndpointNotAllowed) {
				t.Fatalf("unauthenticated direct %q: expected ErrEndpointNotAllowed, got %v", ep, err)
			}
		}

		// 阶段 1：仅登录拿到门户菜单（尚未 POST /menu.gch）-> 全部拒绝
		if _, err := cli.do(ctx, http.MethodGet, "/", nil, nil); err != nil {
			t.Fatal(err)
		}
		loginForm := orderedForm{{Key: "action", Value: "login"}, {Key: "Password", Value: "sandbox"}}
		if _, err := cli.do(ctx, http.MethodPost, "/", loginForm, nil); err != nil {
			t.Fatal(err)
		}
		cli.setAuthenticated("/")
		for _, ep := range []string{epOpt, epWAN4, epWAN6} {
			if _, err := cli.do(ctx, http.MethodGet, ep, nil, tplRef); !errors.Is(err, ErrEndpointNotAllowed) {
				t.Fatalf("after portal login before menu.gch %q: expected ErrEndpointNotAllowed, got %v", ep, err)
			}
		}

		// 阶段 2：已走 POST /menu.gch -> 302 -> GET /unicom.html，但尚未 GET /template.gch -> 全部拒绝
		if _, err := cli.do(ctx, http.MethodPost, "/menu.gch", gchStatusMenuForm(), nil); err != nil {
			t.Fatal(err)
		}
		for _, ep := range []string{epOpt, epWAN4, epWAN6} {
			if _, err := cli.do(ctx, http.MethodGet, ep, nil, tplRef); !errors.Is(err, ErrEndpointNotAllowed) {
				t.Fatalf("after unicom.html before template.gch %q: expected ErrEndpointNotAllowed, got %v", ep, err)
			}
		}

		// 阶段 3：已成功进入 GET /template.gch -> 拒绝 status_dev_info_t.gch、配置页、额外参数、错误 pid、非 GET、错误/空 Referer
		if _, err := cli.do(ctx, http.MethodGet, "/template.gch", nil, map[string]string{"Referer": srv.URL + "/unicom.html"}); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{epDev, epWLAN, epExtra, epBadID, epDupID, "/getpage.gch?pid=1002&nextpage=eth_wan_if_t.gch"} {
			if _, err := cli.do(ctx, http.MethodGet, bad, nil, tplRef); !errors.Is(err, ErrEndpointNotAllowed) {
				t.Fatalf("after template.gch bad target %q: expected ErrEndpointNotAllowed, got %v", bad, err)
			}
		}
		if _, err := cli.do(ctx, http.MethodPost, epWAN4, nil, tplRef); !errors.Is(err, ErrEndpointNotAllowed) {
			t.Fatalf("after template.gch POST %q: expected ErrEndpointNotAllowed, got %v", epWAN4, err)
		}
		for _, badRef := range []string{"", srv.URL + "/", srv.URL + "/unicom.html", "http://198.51.100.7/template.gch"} {
			for _, ep := range []string{epOpt, epWAN4, epWAN6} {
				if _, err := cli.do(ctx, http.MethodGet, ep, nil, map[string]string{"Referer": badRef}); !errors.Is(err, ErrEndpointNotAllowed) {
					t.Fatalf("after template.gch bad Referer %q for %q: expected ErrEndpointNotAllowed, got %v", badRef, ep, err)
				}
			}
		}

		// 阶段 4：登出后会话状态全部清空 -> 3 个 A6 页面再次被拒绝
		if _, err := cli.do(ctx, http.MethodPost, "/", gchRootLogoutForm(), nil); err != nil {
			t.Fatalf("logout failed: %v", err)
		}
		for _, ep := range []string{epOpt, epWAN4, epWAN6} {
			if _, err := cli.do(ctx, http.MethodGet, ep, nil, tplRef); !errors.Is(err, ErrEndpointNotAllowed) {
				t.Fatalf("after logout %q: expected ErrEndpointNotAllowed, got %v", ep, err)
			}
		}

		if getpageHits.Load() != 0 {
			t.Fatalf("expected 0 wire hits to /getpage.gch across all negative cases, got %d", getpageHits.Load())
		}
	})

	// 2. 精确 9 步完整端到端读取（MaxSessionRequests=9）：GB2312 + HTML 实体 + TABLE_DEV 复用 + WAN 白名单/多实例过滤 + PPPoE 抓包脱敏 + 登出 302 不跟进
	t.Run("exact_nine_step_full_read_whitelist_and_scrubbing", func(t *testing.T) {
		encodeGB := func(utf8HTML string) []byte {
			b, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(utf8HTML))
			if err != nil {
				t.Fatalf("encode GB18030: %v", err)
			}
			return b
		}

		const (
			secretSerial = "020000-00112233445566778899AABBCC"
			secretSer2   = "9876543"
			secretPPPoE  = "01099887766@sandbox.isp"
			secretPPPoE2 = "SANDBOX_BROADBAND_USER_42"
			secretMAC    = "02:00:00:DE:AD:BE"
			secretDNS    = "198.51.100.53"
		)

		templateGB := encodeGB(`<html><head><meta http-equiv="Content-Type" content="text/html; charset=gb2312" /></head><body>
<table id="TABLE_DEV">
<tr><td>运营商</td><td id="Frm_CarrierName">中国联通</td></tr>
<tr><td>设备型号</td><td id="Frm_ModelName"></td></tr>
<tr><td>设备标识号</td><td id="Frm_SerialNumber">` + secretSerial + `<br>` + secretSer2 + `</td></tr>
<tr><td>硬件版本号</td><td id="Frm_HardwareVer">&#86;&#51;&#46;&#48;</td></tr>
<tr><td>软件版本号</td><td id="Frm_SoftwareVer">&#86;&#51;&#46;&#48;&#46;&#48;&#80;&#49;&#84;&#50;</td></tr>
<tr><td>上行方式</td><td id="Frm_PonMode">10GEPON</td></tr>
</table>
<script>var modelName = "ZXHN F0000-SANDBOX";</script>
</body></html>`)

		ponGB := encodeGB(`<html><body><table>
<tr><td>PON注册状态</td><td id="Frm_RegStatus">运行状态(o5)</td></tr>
<tr><td>接收光功率</td><td id="Frm_RxPower">-18.42 dBm</td></tr>
<tr><td>发送光功率</td><td id="Frm_TxPower">2.35 dBm</td></tr>
<tr><td>工作温度</td><td id="Frm_Temp">44.5 ℃</td></tr>
<tr><td>工作电压</td><td id="Frm_Volt">3.31 V</td></tr>
<tr><td>偏置电流</td><td id="Frm_Current">13.4 mA</td></tr>
</table></body></html>`)

		// 多 WAN 实例（TR069 + INTERNET），含敏感 PPPoE 用户名、MAC、DNS（必须不读取、不存储且在抓包中全部脱敏）
		wanV4GB := encodeGB(`<html><body>
<table>
<tr><td>连接名称</td><td>1_TR069_R_VID_46</td></tr>
<tr><td>连接状态</td><td>已连接</td></tr>
<tr><td>连接类型</td><td>DHCP</td></tr>
<tr><td>IPv4地址</td><td>192.0.2.10</td></tr>
<tr><td>默认网关</td><td>192.0.2.1</td></tr>
</table>
<table>
<tr><td>连接名称</td><td>2_INTERNET_R_VID_3961</td></tr>
<tr><td>连接状态</td><td>已连接</td></tr>
<tr><td>连接类型</td><td>PPPoE</td></tr>
<tr><td>PPPoE用户名</td><td>` + secretPPPoE2 + `</td></tr>
<tr><td>宽带账号</td><td>` + secretPPPoE + `</td></tr>
<tr><td>MAC地址</td><td>` + secretMAC + `</td></tr>
<tr><td>IPv4地址</td><td>203.0.113.45</td></tr>
<tr><td>默认网关</td><td>203.0.113.1</td></tr>
<tr><td>主DNS</td><td>` + secretDNS + `</td></tr>
</table>
<script>var pppoeList = ["` + secretPPPoE + `"];</script>
</body></html>`)

		wanV6GB := encodeGB(`<html><body>
<table>
<tr><td>连接名称</td><td>1_TR069_R_VID_46</td></tr>
<tr><td>IPv6连接状态</td><td>未连接</td></tr>
</table>
<table>
<tr><td>连接名称</td><td>2_INTERNET_R_VID_3961</td></tr>
<tr><td>IPv6连接状态</td><td>已连接</td></tr>
<tr><td>连接类型</td><td>PPPoE</td></tr>
<tr><td>IPv6地址</td><td>2001:db8:2026::10/64</td></tr>
<tr><td>IPv6前缀</td><td>2001:db8:2026:100::/56</td></tr>
<tr><td>IPv6默认网关</td><td>2001:db8:2026::1</td></tr>
<tr><td>主DNS</td><td>2001:db8:53::53</td></tr>
</table></body></html>`)

		var (
			mu          sync.Mutex
			wireSeq     []string
			getpageRefs map[string]string = make(map[string]string)
		)
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.UserAgent() != "ohmynet/1.0" {
				// 忽略宿主环境本机端口探测器（非 ohmynet 客户端请求），保持单测确定性。
				w.WriteHeader(http.StatusNoContent)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			wireSeq = append(wireSeq, r.Method+" "+r.URL.RequestURI())
			mu.Unlock()
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
				_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/" && r.URL.RawQuery == "":
				if string(raw) == gchRootLogoutFormEncoded {
					http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_OUT", Path: "/"})
					http.SetCookie(w, &http.Cookie{Name: "SID2", Value: "SANDBOX_OUT2", Path: "/"})
					http.Redirect(w, r, "/", http.StatusFound)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_9STEP_SID", Path: "/"})
				_, _ = w.Write(loadFixture(t, "gch_root_portal_menu.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/menu.gch":
				http.Redirect(w, r, "/unicom.html", http.StatusFound)
			case r.Method == http.MethodGet && r.URL.Path == "/unicom.html":
				_, _ = w.Write(loadFixture(t, "gch_unicom_frame.html"))
			case r.Method == http.MethodGet && r.URL.Path == "/template.gch":
				w.Header().Set("Content-Type", "text/html; charset=gb2312")
				_, _ = w.Write(templateGB)
			case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
				np := r.URL.Query().Get("nextpage")
				mu.Lock()
				getpageRefs[np] = r.Header.Get("Referer")
				mu.Unlock()
				w.Header().Set("Content-Type", "text/html; charset=gb2312")
				switch np {
				case "pon_status_link_info_t.gch":
					_, _ = w.Write(ponGB)
				case "status_ethwan_if_t.gch":
					_, _ = w.Write(wanV4GB)
				case "status_wanstatu_ipv6wansta_t.gch":
					_, _ = w.Write(wanV6GB)
				default:
					t.Errorf("unexpected getpage nextpage %q", np)
					http.NotFound(w, r)
				}
			default:
				t.Errorf("unexpected wire request: %s %s", r.Method, r.URL.RequestURI())
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		capDir := filepath.Join(t.TempDir(), "captures")
		var logBuf bytes.Buffer
		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "sandbox-ont-pass",
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/",
			MaxSessionRequests:   9,
			CaptureDir:           capDir,
			Logger:               slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})),
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		snap, err := adp.ReadSnapshot(context.Background())
		if err != nil {
			t.Fatalf("9-step ReadSnapshot failed: %v", err)
		}

		// 验证精确 9 步序列（且从未请求 status_dev_info_t.gch）
		mu.Lock()
		gotSeq := append([]string(nil), wireSeq...)
		refsCopy := make(map[string]string, len(getpageRefs))
		for k, v := range getpageRefs {
			refsCopy[k] = v
		}
		mu.Unlock()

		wantSeq := []string{
			"GET /",
			"POST /",
			"POST /menu.gch",
			"GET /unicom.html",
			"GET /template.gch",
			"GET " + epOpt,
			"GET " + epWAN4,
			"GET " + epWAN6,
			"POST /",
		}
		if strings.Join(gotSeq, "|") != strings.Join(wantSeq, "|") {
			t.Fatalf("9-step wire sequence mismatch:\ngot:  %v\nwant: %v", gotSeq, wantSeq)
		}
		for _, np := range []string{"pon_status_link_info_t.gch", "status_ethwan_if_t.gch", "status_wanstatu_ipv6wansta_t.gch"} {
			if refsCopy[np] != srv.URL+"/template.gch" {
				t.Fatalf("getpage %s Referer mismatch: got %q want %q", np, refsCopy[np], srv.URL+"/template.gch")
			}
		}

		// 验证设备信息（直接复用 template.gch，HTML 实体已解码，uptime 为空，不含序列号）
		if snap.Device == nil || snap.Device.Model != "ZXHN F0000-SANDBOX" || snap.Device.HardwareVersion != "V3.0" || snap.Device.FirmwareVersion != "V3.0.0P1T2" || snap.Device.PONMode != "10GEPON" {
			t.Fatalf("unexpected DeviceInfo from template.gch: %+v", snap.Device)
		}
		if snap.Uptime != nil {
			t.Fatalf("expected Uptime nil for template.gch firmware, got %+v", snap.Uptime)
		}

		// 验证光功率读数
		if snap.Optical == nil || snap.Optical.PONRegistered == nil || !*snap.Optical.PONRegistered ||
			snap.Optical.RxPowerDBm == nil || *snap.Optical.RxPowerDBm != -18.42 ||
			snap.Optical.TxPowerDBm == nil || *snap.Optical.TxPowerDBm != 2.35 ||
			snap.Optical.TemperatureC == nil || *snap.Optical.TemperatureC != 44.5 ||
			snap.Optical.VoltageV == nil || *snap.Optical.VoltageV != 3.31 ||
			snap.Optical.BiasCurrentMA == nil || *snap.Optical.BiasCurrentMA != 13.4 {
			t.Fatalf("unexpected OpticalStatus: %+v", snap.Optical)
		}

		// 验证合并后的白名单 WAN 状态（挑选了 INTERNET 实例，未选 TR069）
		if snap.WAN == nil ||
			snap.WAN.ConnectionState != "已连接" ||
			snap.WAN.ConnectionType != "PPPoE" ||
			snap.WAN.IPv4 != "203.0.113.45" ||
			snap.WAN.Gateway != "203.0.113.1" ||
			snap.WAN.IPv6 != "2001:db8:2026::10" ||
			snap.WAN.IPv6Prefix != "2001:db8:2026:100::/56" ||
			snap.WAN.IPv6Gateway != "2001:db8:2026::1" {
			t.Fatalf("unexpected merged WANStatus: %+v", snap.WAN)
		}

		// 序列化整个快照核验零敏感残留（序列号、PPPoE 用户名、MAC、DNS、TR069 IP 均不得出现在快照中）
		snapJSON, _ := json.Marshal(snap)
		for _, forbidden := range []string{secretSerial, secretSer2, secretPPPoE, secretPPPoE2, secretMAC, secretDNS, "2001:db8:53::53", "192.0.2.10"} {
			if strings.Contains(string(snapJSON), forbidden) {
				t.Fatalf("snapshot leaked forbidden field %q: %s", forbidden, string(snapJSON))
			}
		}

		// 核验全部 0600 抓包均已脱敏（无序列号、PPPoE 用户名、MAC、DNS、真实 WAN IP/前缀/网关）
		entries, err := os.ReadDir(capDir)
		if err != nil || len(entries) < 8 {
			t.Fatalf("expected >=8 capture files, got len=%d err=%v", len(entries), err)
		}
		for _, ent := range entries {
			info, _ := ent.Info()
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("expected 0600 perm on %s, got %04o", ent.Name(), info.Mode().Perm())
			}
			raw, _ := os.ReadFile(filepath.Join(capDir, ent.Name()))
			s := string(raw)
			for _, secret := range []string{secretSerial, secretSer2, secretPPPoE, secretPPPoE2, secretMAC, secretDNS, "203.0.113.45", "203.0.113.1", "2001:db8:2026::10", "2001:db8:2026:100::/56", "2001:db8:53::53"} {
				if strings.Contains(s, secret) {
					t.Fatalf("capture %s leaked sensitive value %q", ent.Name(), secret)
				}
			}
		}
	})

	// 3. 任一状态子页出错立即停止，不再访问后续子页，但登出照常执行（qa.md A6 #4）
	t.Run("stop_immediately_on_subpage_error_and_still_logout", func(t *testing.T) {
		var (
			wanHits   atomic.Int32
			loggedOut atomic.Bool
		)
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
				_, _ = w.Write(loadFixture(t, "gch_root_sha256_login.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/" && r.URL.RawQuery == "":
				if string(raw) == gchRootLogoutFormEncoded {
					loggedOut.Store(true)
					http.Redirect(w, r, "/", http.StatusFound)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "SANDBOX_ERR_SID", Path: "/"})
				_, _ = w.Write(loadFixture(t, "gch_root_portal_menu.html"))
			case r.Method == http.MethodPost && r.URL.Path == "/menu.gch":
				http.Redirect(w, r, "/unicom.html", http.StatusFound)
			case r.Method == http.MethodGet && r.URL.Path == "/unicom.html":
				_, _ = w.Write(loadFixture(t, "gch_unicom_frame.html"))
			case r.Method == http.MethodGet && r.URL.Path == "/template.gch":
				_, _ = w.Write([]byte(`<html><body><table id="TABLE_DEV"><tr><td>上行方式</td><td id="Frm_PonMode">10GEPON</td></tr></table></body></html>`))
			case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
				switch r.URL.Query().Get("nextpage") {
				case "pon_status_link_info_t.gch":
					w.WriteHeader(http.StatusNotFound)
				default:
					wanHits.Add(1)
					w.WriteHeader(http.StatusOK)
				}
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "sandbox-ont-pass",
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/",
			MaxSessionRequests:   9,
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryUnsupportedFirmware {
			t.Fatalf("expected unsupported_firmware on 404 status subpage, got %q (err=%v)", got, err)
		}
		if wanHits.Load() != 0 {
			t.Fatalf("must stop immediately after first subpage error, got %d subsequent WAN hits", wanHits.Load())
		}
		if !loggedOut.Load() {
			t.Fatal("expected S8 deferred logout to still execute after subpage error")
		}
	})
}

// TestZTEONTUnicomRealSchemaParsingAndEntityScrubbing 基于脱敏样本回归真实联通 .gch 状态页解析与 HTML 实体脱敏：
//  1. PON 页：显式 /10000 缩放 RxPower/TxPower、微伏 -> V、微安 -> mA、LoidState 枚举（不读 PonLoid/LoidPasswd）、Fnt_PonUpTime 与 LosInfo=1；
//  2. IPv4 WAN 页：DNS1/2/3 不触发假多实例分组，正确挑选 INTERNET 表格并解码实体 IP/模式/网关/连接状态，忽略 TR069/DNS/MAC；
//  3. IPv6 WAN 页：从 <Input id="Sta_PPP_GUA1_1">、<Input id="Sta_PPP_GateW_1"> 与 获取前缀 提取并合并白名单字段；
//  4. ScrubCaptureBytes：脱敏 <td>IP</td><td>&#...;</td> 与未知标签下的 HTML 数值实体 IPv4/IPv6/MAC。
func TestZTEONTUnicomRealSchemaParsingAndEntityScrubbing(t *testing.T) {
	// 1. PON 状态与光功率解析（含微伏/微安、/10000 与 PON 连接时长）
	ponRaw := loadFixture(t, "gch_unicom_pon_status.html")
	opt, uptime, warns := ParseOpticalAndUptimeFromGCH(ponRaw)
	if len(warns) != 0 {
		t.Fatalf("unexpected optical warnings: %v", warns)
	}
	if opt == nil || opt.PONStatus != "已注册已认证" || opt.PONRegistered == nil || !*opt.PONRegistered ||
		opt.RxPowerDBm == nil || *opt.RxPowerDBm != -21.5 ||
		opt.TxPowerDBm == nil || *opt.TxPowerDBm != 3.25 ||
		opt.VoltageV == nil || *opt.VoltageV != 3.304 ||
		opt.BiasCurrentMA == nil || *opt.BiasCurrentMA != 12.26 ||
		opt.TemperatureC == nil || *opt.TemperatureC != 46 {
		t.Fatalf("unexpected Unicom PON optical parse result: %+v", opt)
	}
	if uptime == nil || uptime.UptimeSeconds == nil || *uptime.UptimeSeconds != 86400 {
		t.Fatalf("expected PON uptime 86400s, got %+v", uptime)
	}
	// 确认绝不泄露 PonLoid / LoidPasswd
	optJSON, _ := json.Marshal(opt)
	for _, sec := range []string{"SANDBOX_LOID_1234", "SANDBOX_LOID_PASS"} {
		if strings.Contains(string(optJSON), sec) {
			t.Fatalf("optical snapshot leaked %q", sec)
		}
	}

	// 1b. LOS=1 时必须标记未注册/光路中断并清空光功率
	losHTML := strings.Replace(string(ponRaw), `var LosInfo = "0";`, `var LosInfo = "1";`, 1)
	losOpt, _, _ := ParseOpticalAndUptimeFromGCH([]byte(losHTML))
	if losOpt == nil || losOpt.PONRegistered == nil || *losOpt.PONRegistered || losOpt.RxPowerDBm != nil || losOpt.TxPowerDBm != nil {
		t.Fatalf("expected LOS optical status unregistered with nil powers, got %+v", losOpt)
	}

	// 2. IPv4 WAN + IPv6 WAN 解析与合并（含 DNS1/2/3 与 TR069 干扰）
	wanV4Raw := loadFixture(t, "gch_unicom_wan_v4.html")
	wanV6Raw := loadFixture(t, "gch_unicom_wan_v6.html")
	wanV4, w4 := ParseWANStatusFromGCH(wanV4Raw)
	if len(w4) != 0 {
		t.Fatalf("unexpected WAN4 warnings: %v", w4)
	}
	wanV6, w6 := ParseWANStatusFromGCH(wanV6Raw)
	if len(w6) != 0 {
		t.Fatalf("unexpected WAN6 warnings: %v", w6)
	}
	merged := MergeWANStatus(wanV4, wanV6)
	if merged == nil ||
		merged.ConnectionState != "连接" ||
		merged.ConnectionType != "PPPoE" ||
		merged.IPv4 != "203.0.113.45" ||
		merged.Gateway != "203.0.113.1" ||
		merged.IPv6 != "2001:db8:2026::10" ||
		merged.IPv6Prefix != "2001:db8:2026:100::/56" ||
		merged.IPv6Gateway != "2001:db8:2026::1" {
		t.Fatalf("unexpected merged Unicom WAN status: %+v (v4=%+v, v6=%+v)", merged, wanV4, wanV6)
	}
	wanJSON, _ := json.Marshal(merged)
	for _, forbidden := range []string{"192.0.2.20", "192.0.2.1", "198.51.100.53", "2001:db8:53::1", "02:00:00:AA:BB:11"} {
		if strings.Contains(string(wanJSON), forbidden) {
			t.Fatalf("WAN status leaked forbidden value %q: %s", forbidden, string(wanJSON))
		}
	}

	// 3. ScrubCaptureBytes 必须脱敏 HTML 数值实体编码的 <td>IP</td><td>&#...;</td> 以及未知表头下的实体编码 IP
	scrubV4 := string(ScrubCaptureBytes(wanV4Raw))
	for _, leaked := range []string{
		"&#50;&#48;&#51;&#46;&#48;&#46;&#49;&#49;&#51;&#46;&#52;&#53;",
		"203.0.113.45",
		"203.0.113.1",
		"198.51.100.53",
		"192.0.2.20",
		"02:00:00:AA:BB:11",
		"02:00:00:AA:BB:22",
	} {
		if strings.Contains(scrubV4, leaked) {
			t.Fatalf("ScrubCaptureBytes(wanV4) leaked %q", leaked)
		}
	}
	// 非敏感连接名称（HTML 实体）仍保留结构信息，不被误删
	if !strings.Contains(scrubV4, "&#50;&#95;&#73;&#78;&#84;&#69;&#82;&#78;&#69;&#84;") {
		t.Fatalf("ScrubCaptureBytes(wanV4) over-scrubbed non-sensitive connection name")
	}

	// 未知标签下含 HTML 实体编码 IPv4 亦被兜底脱敏
	unknownCell := []byte(`<table><tr><td>CustomAddr</td><td>&#50;&#48;&#51;&#46;&#48;&#46;&#49;&#49;&#51;&#46;&#57;&#57;</td></tr></table>`)
	scrubUnknown := string(ScrubCaptureBytes(unknownCell))
	if strings.Contains(scrubUnknown, "&#50;&#48;&#51;") || !strings.Contains(scrubUnknown, "[scrubbed]") {
		t.Fatalf("expected unknown-label entity-encoded IPv4 to be scrubbed, got: %s", scrubUnknown)
	}
}

// TestZTEONTSessionDisplacedAfterConfirmedLoginReturnsSessionExpired 验证：
// 1. Lua/XML 路径在登录明确确认成功且首个状态页已成功解析后，后续状态页返回会话超时才归类为 session_expired；
// 2. GCH 路径在登录明确确认成功且首个状态页已成功解析后，后续状态页被挤下线重定向到登录页才归类为 session_expired；
// 3. 登录未确认，或即便下发/轮换了会话 Cookie 但首个状态页即被拒绝重定向回登录页，一律 fail-closed 归类为 auth_failed。
func TestZTEONTSessionDisplacedAfterConfirmedLoginReturnsSessionExpired(t *testing.T) {
	t.Run("lua_confirmed_parsed_optical_then_displaced", func(t *testing.T) {
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			switch {
			case r.Method == http.MethodGet && q.Get("_tag") == "login_entry":
				_, _ = w.Write(loadFixture(t, "lua_login_entry.xml"))
			case r.Method == http.MethodGet && q.Get("_tag") == "login_token":
				_, _ = w.Write(loadFixture(t, "lua_login_token.xml"))
			case r.Method == http.MethodPost && q.Get("_tag") == "login_entry":
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "confirmed-session-cookie", Path: "/"})
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>`))
			case r.Method == http.MethodPost && q.Get("_tag") == "logout_entry":
				_, _ = w.Write([]byte(`<ajax_response_xml_root/>`))
			case r.Method == http.MethodGet && q.Get("_type") == "menuData" && q.Get("_tag") == "optical_info":
				// 首个状态页成功返回可解析光功率数据，证明本次会话确实已认证。
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write(loadFixture(t, "lua_optical_info.xml"))
			case r.Method == http.MethodGet && q.Get("_type") == "menuData":
				// 后续状态页被其他登录挤下线返回会话超时。
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<ajax_response_xml_root><login_need_refresh>1</login_need_refresh></ajax_response_xml_root>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "pass",
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategorySessionExpired {
			t.Fatalf("expected session_expired after Lua session parsed first status page then displaced, got %q (err=%v)", got, err)
		}
	})

	t.Run("gch_confirmed_parsed_optical_then_redirect_to_login", func(t *testing.T) {
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/login.gch":
				_, _ = w.Write([]byte(`<html><form action="/login.gch"><input name="Username"><input name="Password"><input name="Frm_Logintoken" value="42"></form></html>`))
			case r.Method == http.MethodPost && r.URL.Path == "/login.gch":
				w.Header().Add("Set-Cookie", "GCHSID=gch-confirmed-sid; Path=/")
				_, _ = w.Write([]byte("<html><body>login ok</body></html>"))
			case r.Method == http.MethodPost && r.URL.Path == "/logout.gch":
				_, _ = w.Write([]byte("ok"))
			case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch" && r.URL.Query().Get("nextpage") == "pon_status_link_info_t.gch":
				// 首个状态页成功解析 PON 光功率，证明会话有效。
				_, _ = w.Write(loadFixture(t, "gch_pon_status.html"))
			case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
				// 后续状态页被浏览器挤下线，跳回登录页。
				http.Redirect(w, r, "/login.gch", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "pass",
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/login.gch",
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategorySessionExpired {
			t.Fatalf("expected session_expired after GCH session parsed first status page then displaced, got %q (err=%v)", got, err)
		}
	})

	t.Run("gch_no_cookie_unconfirmed_fail_closed", func(t *testing.T) {
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/login.gch":
				_, _ = w.Write([]byte(`<html><form action="/login.gch"><input name="Username"><input name="Password"><input name="Frm_Logintoken" value="42"></form></html>`))
			case r.Method == http.MethodPost && r.URL.Path == "/login.gch":
				_, _ = w.Write([]byte("<html><body><script>top.location='/';</script></body></html>"))
			case r.Method == http.MethodPost && r.URL.Path == "/logout.gch":
				_, _ = w.Write([]byte("ok"))
			case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
				http.Redirect(w, r, "/login.gch", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "WRONG",
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/login.gch",
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryAuthFailed {
			t.Fatalf("expected auth_failed when login was never confirmed, got %q (err=%v)", got, err)
		}
	})

	t.Run("gch_prelogin_cookie_wrong_password_fail_closed", func(t *testing.T) {
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/login.gch":
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "prelogin-anon-sid", Path: "/"})
				_, _ = w.Write([]byte(`<html><form action="/login.gch"><input name="Username"><input name="Password"><input name="Frm_Logintoken" value="42"></form></html>`))
			case r.Method == http.MethodPost && r.URL.Path == "/login.gch":
				// 错误密码：固件返回一个不含已知失败特征的页面，且不下发新 Cookie
				_, _ = w.Write([]byte("<html><body><script>top.location='/';</script></body></html>"))
			case r.Method == http.MethodPost && r.URL.Path == "/logout.gch":
				_, _ = w.Write([]byte("ok"))
			case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
				http.Redirect(w, r, "/login.gch", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "WRONG",
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/login.gch",
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryAuthFailed {
			t.Fatalf("expected auth_failed when only pre-login anonymous cookie exists, got %q (err=%v)", got, err)
		}
	})

	t.Run("lua_prelogin_cookie_wrong_password_fail_closed", func(t *testing.T) {
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			switch {
			case r.Method == http.MethodGet && q.Get("_tag") == "login_entry":
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "prelogin-anon-sid", Path: "/"})
				_, _ = w.Write(loadFixture(t, "lua_login_entry.xml"))
			case r.Method == http.MethodGet && q.Get("_tag") == "login_token":
				_, _ = w.Write(loadFixture(t, "lua_login_token.xml"))
			case r.Method == http.MethodPost && q.Get("_tag") == "login_entry":
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<ajax_response_xml_root><login_need_refresh>1</login_need_refresh></ajax_response_xml_root>`))
			case r.Method == http.MethodPost && q.Get("_tag") == "logout_entry":
				_, _ = w.Write([]byte(`<ajax_response_xml_root/>`))
			case r.Method == http.MethodGet && q.Get("_type") == "menuData":
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<ajax_response_xml_root><login_need_refresh>1</login_need_refresh></ajax_response_xml_root>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "WRONG",
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryAuthFailed {
			t.Fatalf("expected auth_failed when Lua login only has pre-login anonymous cookie, got %q (err=%v)", got, err)
		}
	})

	t.Run("gch_prelogin_cookie_reemitted_unchanged_fail_closed", func(t *testing.T) {
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/login.gch":
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "prelogin-anon-sid", Path: "/"})
				_, _ = w.Write([]byte(`<html><form action="/login.gch"><input name="Username"><input name="Password"><input name="Frm_Logintoken" value="42"></form></html>`))
			case r.Method == http.MethodPost && r.URL.Path == "/login.gch":
				// 重复下发相同的匿名 Cookie 值，不构成新会话确认
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "prelogin-anon-sid", Path: "/"})
				_, _ = w.Write([]byte("<html><body><script>top.location='/';</script></body></html>"))
			case r.Method == http.MethodPost && r.URL.Path == "/logout.gch":
				_, _ = w.Write([]byte("ok"))
			case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
				http.Redirect(w, r, "/login.gch", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "WRONG",
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/login.gch",
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryAuthFailed {
			t.Fatalf("expected auth_failed when POST re-emits unchanged pre-login cookie, got %q (err=%v)", got, err)
		}
	})

	t.Run("gch_prelogin_cookie_rotated_on_login_parsed_first_page_then_displaced", func(t *testing.T) {
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/login.gch":
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "prelogin-anon-sid", Path: "/"})
				_, _ = w.Write([]byte(`<html><form action="/login.gch"><input name="Username"><input name="Password"><input name="Frm_Logintoken" value="42"></form></html>`))
			case r.Method == http.MethodPost && r.URL.Path == "/login.gch":
				// 密码正确：登录 POST 轮换了已知会话 Cookie SID
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "authed-sid-v2", Path: "/"})
				_, _ = w.Write([]byte("<html><body>login ok</body></html>"))
			case r.Method == http.MethodPost && r.URL.Path == "/logout.gch":
				_, _ = w.Write([]byte("ok"))
			case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch" && r.URL.Query().Get("nextpage") == "pon_status_link_info_t.gch":
				// 首个状态页成功解析
				_, _ = w.Write(loadFixture(t, "gch_pon_status.html"))
			case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
				// 后续状态页会话被挤掉跳回登录页
				http.Redirect(w, r, "/login.gch", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "pass",
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/login.gch",
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategorySessionExpired {
			t.Fatalf("expected session_expired after login rotated SID and parsed first page, got %q (err=%v)", got, err)
		}
	})

	t.Run("gch_unrelated_cookie_never_confirms_session_even_after_first_page", func(t *testing.T) {
		srv := newZTEStubServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/login.gch":
				_, _ = w.Write([]byte(`<html><form action="/login.gch"><input name="Username"><input name="Password"><input name="Frm_Logintoken" value="42"></form></html>`))
			case r.Method == http.MethodPost && r.URL.Path == "/login.gch":
				// 仅下发非会话辅助 Cookie，不构成已知会话 Cookie 确认
				http.SetCookie(w, &http.Cookie{Name: "LoginErrCnt", Value: "1", Path: "/"})
				_, _ = w.Write([]byte("<html><body>login ok</body></html>"))
			case r.Method == http.MethodPost && r.URL.Path == "/logout.gch":
				_, _ = w.Write([]byte("ok"))
			case r.Method == http.MethodGet && r.URL.Path == "/getpage.gch":
				_, _ = w.Write([]byte("<html><body><!-- no status fields --></body></html>"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		adp, err := NewAdapter(Config{
			NetMgr:               netx.NewManager(netx.Config{}),
			Address:              srv.URL,
			Username:             "user",
			Password:             "WRONG",
			FirmwareFamily:       FirmwareFamilyGCH,
			LoginPath:            "/login.gch",
			allowLoopbackForTest: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = adp.ReadSnapshot(context.Background())
		if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryAuthFailed {
			t.Fatalf("expected auth_failed when only unrelated cookie LoginErrCnt was set, got %q (err=%v)", got, err)
		}
	})
}
