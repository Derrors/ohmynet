package zteont

// 审阅探针（M5 review）：均调用真实代码路径，假光猫只用 httptest。

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/netx"
)

func reviewNewAdapter(t *testing.T, url, pass string) *Adapter {
	t.Helper()
	adp, err := NewAdapter(Config{
		NetMgr:               netx.NewManager(netx.Config{}),
		Address:              url,
		Username:             "user",
		Password:             pass,
		allowLoopbackForTest: true,
	})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	return adp
}

// D8：光猫拒绝登录（响应不是带 loginErrMsg 的 XML）时，必须归类为 auth_failed 以暂停自动轮询；
// 否则下一轮会再次登录，连续失败导致光猫锁定。
func TestReviewLoginRejectedMustBeAuthFailed(t *testing.T) {
	cases := []struct {
		name      string
		loginBody string
		menu      func(w http.ResponseWriter, r *http.Request)
	}{
		{
			// 登录被拒但响应为 JSON（非 XML）；状态页返回会话超时 XML（无 login_need_refresh 字段）
			name:      "json_login_error_and_session_timeout_xml",
			loginBody: `{"lockingTime":0,"loginErrMsg":"user or password error","promptMsg":""}`,
			menu: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`<ajax_response_xml_root><IF_ERRORSTR>SessionTimeout</IF_ERRORSTR><IF_ERRORTYPE>-1</IF_ERRORTYPE></ajax_response_xml_root>`))
			},
		},
		{
			// 登录被拒、响应为空 XML 根；状态页 302 回到登录首页 "/"
			name:      "empty_xml_login_and_redirect_to_root",
			loginBody: `<ajax_response_xml_root></ajax_response_xml_root>`,
			menu: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/", http.StatusFound)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logins atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				switch {
				case r.Method == http.MethodGet && q.Get("_tag") == "login_entry":
					_, _ = w.Write(loadFixture(t, "lua_login_entry.xml"))
				case r.Method == http.MethodGet && q.Get("_tag") == "login_token":
					_, _ = w.Write(loadFixture(t, "lua_login_token.xml"))
				case r.Method == http.MethodPost && q.Get("_tag") == "login_entry":
					logins.Add(1)
					_, _ = w.Write([]byte(tc.loginBody)) // 光猫拒绝：不下发会话 Cookie
				case r.Method == http.MethodPost && q.Get("_tag") == "logout_entry":
					_, _ = w.Write([]byte(`<ajax_response_xml_root/>`))
				case r.Method == http.MethodGet && q.Get("_type") == "menuData":
					tc.menu(w, r)
				case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
					_, _ = w.Write([]byte(`<html><head><title>Login</title></head><body><form id="loginForm"></form></body></html>`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			_, err := reviewNewAdapter(t, srv.URL, "wrong").ReadSnapshot(context.Background())
			if logins.Load() != 1 {
				t.Fatalf("expected exactly one login POST, got %d", logins.Load())
			}
			if got := adapter.ErrorCategory(err); got != adapter.ErrCategoryAuthFailed {
				t.Fatalf("D8 fail-open: rejected login classified as %q (err=%v); service will NOT pause auto-poll and will log in again next cycle", got, err)
			}
		})
	}
}

// 管理地址不得带 IPv6 zone。
func TestReviewManagementAddressRejectsIPv6Zone(t *testing.T) {
	for _, a := range []string{"fd00::1%eth0", "http://[fd00::1%25eth0]/", "http://[fd00::1%25eth0]:8080"} {
		if u, ip, err := ValidateManagementAddress(a); err == nil {
			t.Errorf("address with IPv6 zone accepted: %q -> url=%s ip=%s zone=%q", a, u, ip, ip.Zone())
		}
	}
}

// 单位换算：以 mW 标注的光功率被当作 dBm，得到落在合法范围内的错误值（且不会触发低光告警）。
func TestReviewOpticalPowerMilliwattUnit(t *testing.T) {
	opt, _ := ParseOpticalFromParams(map[string]string{"RxPower": "0.0158 mW"}) // 真值约 -18.01 dBm
	if opt == nil || opt.RxPowerDBm == nil {
		t.Fatalf("expected value or explicit clear, got %+v", opt)
	}
	if *opt.RxPowerDBm > -10 {
		t.Fatalf("mW value misparsed as dBm: \"0.0158 mW\" -> %.2f dBm (expected about -18.01)", *opt.RxPowerDBm)
	}
}

// 合并键时先到先得：status_dev_info 中的 LAN IPAddress 覆盖了 wan_status 的 WAN 地址。
func TestReviewWANAddressShadowedByDevInfo(t *testing.T) {
	devInfo := []byte(`<ajax_response_xml_root><ID_DEV_INFO><Instance>
<ParaName>ModelName</ParaName><ParaValue>ZXHN EXAMPLE</ParaValue>
<ParaName>IPAddress</ParaName><ParaValue>192.168.1.1</ParaValue>
</Instance></ID_DEV_INFO></ajax_response_xml_root>`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodGet && q.Get("_tag") == "login_entry":
			_, _ = w.Write(loadFixture(t, "lua_login_entry.xml"))
		case r.Method == http.MethodGet && q.Get("_tag") == "login_token":
			_, _ = w.Write(loadFixture(t, "lua_login_token.xml"))
		case r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`<ajax_response_xml_root/>`))
		case q.Get("_tag") == "optical_info":
			_, _ = w.Write(loadFixture(t, "lua_optical_info.xml"))
		case q.Get("_tag") == "status_dev_info":
			_, _ = w.Write(devInfo)
		case q.Get("_tag") == "wan_status":
			_, _ = w.Write(loadFixture(t, "lua_wan_status.xml"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	snap, err := reviewNewAdapter(t, srv.URL, "p").ReadSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.WAN == nil || snap.WAN.IPv4 != "198.51.100.42" {
		t.Fatalf("WAN IPv4 shadowed by another page's field: got %+v (want 198.51.100.42)", snap.WAN)
	}
}

// 登录令牌缺失时，密码以明文 POST（实际上是第二种登录方式的猜测）。
func TestReviewLuaLoginWithoutTokenSendsPlaintextPassword(t *testing.T) {
	const pass = "PLAINTEXT_SENTINEL_123"
	var gotPwd atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodGet && q.Get("_tag") == "login_entry":
			_, _ = w.Write(loadFixture(t, "lua_login_entry.xml"))
		case r.Method == http.MethodGet && q.Get("_tag") == "login_token":
			_, _ = w.Write([]byte(`<ajax_response_xml_root></ajax_response_xml_root>`))
		case r.Method == http.MethodPost && q.Get("_tag") == "login_entry":
			_ = r.ParseForm()
			gotPwd.Store(r.PostFormValue("Password"))
			_, _ = w.Write([]byte(`<ajax_response_xml_root><loginErrMsg>bad</loginErrMsg></ajax_response_xml_root>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	_, _ = reviewNewAdapter(t, srv.URL, pass).ReadSnapshot(context.Background())
	if v, _ := gotPwd.Load().(string); v == pass {
		t.Fatalf("Lua login sent plaintext password when login token was missing (should stop with parse_failed/unsupported_firmware)")
	}
}

// 页面字段长度没有上限：超长 PON 状态原样进入快照（随后进入 DB、通知消息与 slog）。
func TestReviewUnboundedPageStringIntoSnapshot(t *testing.T) {
	huge := strings.Repeat("A", 100*1024)
	opt, _ := ParseOpticalFromParams(map[string]string{"RegStatus": huge, "RxPower": "-20 dBm"})
	b, _ := json.Marshal(opt)
	if bytes.Count(b, []byte("A")) > 1024 {
		t.Fatalf("page-derived PONStatus not length-capped: %d bytes stored", len(opt.PONStatus))
	}
}
