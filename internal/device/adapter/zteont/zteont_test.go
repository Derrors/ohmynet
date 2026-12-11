package zteont

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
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

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		evilHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
