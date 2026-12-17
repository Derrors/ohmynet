package server_test

// 审阅探针（M4b 后端预审）：A4 _logs 脱敏的路径变体，以及 Content-Disposition 文件名。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/proxy"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// 探针 L1：逐个变体发原始请求，记录哪些让哨兵进入 _logs。结果只记日志，不判失败（这些都不是合法客户端会发的地址）。
func TestZZReviewM4bLogsPathVariants(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	e.app.Settings().Logs.MaxDays = 7
	e.app.Settings().Logs.MinLevel = -8
	pbRouter, err := apis.NewRouter(e.app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: e.app, Router: pbRouter}
	server.RegisterRoutesWithOptions(se, e.svcs, nil, server.RouteOptions{})
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(proxy.WrapSubHTTPHandler(mux, e.svcs.Proxy, nil))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	variants := map[string]string{
		"semicolon":     "/sub;x/SENTINEL_SEMI_TOKEN_01",
		"double-enc":    "/%2573ub/SENTINEL_DOUBLE_TOKEN_02",
		"triple-enc":    "/%252573ub/SENTINEL_TRIPLE_TOKEN_03",
		"dotdot":        "/api/../sub/SENTINEL_DOTDOT_TOKEN_04",
		"dslash":        "//sub/SENTINEL_DSLASH_TOKEN_05",
		"dot":           "/./sub/SENTINEL_DOT_TOKEN_06",
		"enc-slash-pre": "/%2fsub/SENTINEL_ENCSLASH_TOKEN_07",
		"absolute":      "http://h.example.com/sub/SENTINEL_ABS_TOKEN_08",
		"fragment":      "/sub/SENTINEL_FRAG_TOKEN_09#x",
	}
	codes := map[string]int{}
	for name, target := range variants {
		code, _ := sendRawHTTPRequest(t, addr, "GET "+target+" HTTP/1.1\r\nHost: h.example.com\r\nConnection: close\r\n\r\n")
		codes[name] = code
	}
	flushPBLogs(t, e.app)
	n, text := queryAllPBLogsText(t, e.app)
	for name, target := range variants {
		tok := target[strings.Index(target, "SENTINEL_"):]
		tok = strings.TrimSuffix(tok, "#x")
		t.Logf("%-14s status=%d inLogs=%v", name, codes[name], strings.Contains(text, tok))
	}
	t.Logf("_logs rows=%d", n)
}

// 探针 L2：Content-Disposition 的 filename* 用 url.PathEscape，不转义 ' ( ) * , = 等 RFC 5987 attr-char 之外的字符。
func TestZZReviewM4bContentDispositionFilenameStar(t *testing.T) {
	t.Parallel()
	e := zzSetupFull(t)
	sub, err := e.svcs.Proxy.CreateDeviceSubscription(e.ctx, "admin1", "192.0.2.1", e.instID, proxy.DeviceSubscriptionInput{Name: "手机'a,b=c(1)\"\r\nX-Inj: y"})
	if err != nil {
		t.Fatal(err)
	}
	h := proxy.WrapSubHTTPHandler(nil, e.svcs.Proxy, nil)
	req := httptest.NewRequest(http.MethodGet, "/sub/"+sub.Token, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	cd := rec.Header().Get("Content-Disposition")
	t.Logf("status=%d Content-Disposition=%q X-Inj=%q", rec.Code, cd, rec.Header().Get("X-Inj"))
	if i := strings.Index(cd, "filename*=UTF-8''"); i >= 0 {
		v := cd[i+len("filename*=UTF-8''"):]
		for _, c := range v {
			if strings.ContainsRune("'(),=*", c) {
				t.Errorf("filename* value contains non attr-char %q: %q", c, v)
				break
			}
		}
	}
}
