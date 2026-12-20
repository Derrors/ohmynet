package traffic_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/traffic"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

// minimalValidPNG 是一个合法的 1x1 透明 PNG 文件（67 字节）。
var minimalValidPNG = []byte{
	0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
	0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
	0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
	0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41,
	0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
	0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00,
	0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
	0x42, 0x60, 0x82,
}

func TestFaviconProxySecurityCacheRateLimitAndDefaultOff(t *testing.T) {
	t.Parallel()
	var (
		fimHits      atomic.Int32
		googleHits   atomic.Int32
		redirectHits atomic.Int32
	)

	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/icon.png" {
			http.NotFound(w, r)
			return
		}
		redirectHits.Add(1)
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(minimalValidPNG)
	}))
	defer redirectTarget.Close()

	fimSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/faviconim/") {
			http.NotFound(w, r)
			return
		}
		fimHits.Add(1)
		domain := strings.TrimPrefix(r.URL.Path, "/faviconim/")
		switch domain {
		case "redirect.example.com":
			http.Redirect(w, r, redirectTarget.URL+"/icon.png", http.StatusFound)
		case "huge.example.com":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(bytes.Repeat([]byte("A"), 70*1024))
		case "html.example.com":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html>not an icon</html>"))
		case "fake-img.example.com":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write([]byte("<!doctype html><html><body>xss</body></html>"))
		case "svg.example.com":
			w.Header().Set("Content-Type", "image/svg+xml")
			_, _ = w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))
		case "svg-disguised.example.com":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`))
		case "fail.example.com":
			http.Error(w, "upstream error", http.StatusInternalServerError)
		default:
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(minimalValidPNG)
		}
	}))
	defer fimSrv.Close()

	googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/s2/favicons" {
			http.NotFound(w, r)
			return
		}
		googleHits.Add(1)
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(minimalValidPNG)
	}))
	defer googleSrv.Close()

	var nowMu sync.Mutex
	curTime := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		curTime = curTime.Add(d)
		nowMu.Unlock()
	}

	rootDir := t.TempDir()
	cacheDir := filepath.Join(rootDir, "favicons")
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(rootDir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	svc, err := traffic.NewService(traffic.ServiceConfig{
		App:         app,
		DataRootDir: rootDir,
		DBPath:      ":memory:",
		NetMgr:      netMgr,
		UserLookup:  func(string) (string, bool, error) { return "", true, nil },
		Clock:       nowFn,
		FaviconOptions: &traffic.FaviconProxyOptions{
			CacheDir:        cacheDir,
			CacheTTL:        7 * 24 * time.Hour,
			MaxCacheBytes:   350, // 小上限方便在单测中验证 LRU/最旧淘汰
			FailCooldown:    10 * time.Minute,
			MaxReqPerMinute: 8,
			FaviconIMBase:   fimSrv.URL + "/faviconim",
			GoogleBase:      googleSrv.URL + "/s2/favicons",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: app, Router: router}
	svc.RegisterRoutes(se)
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	usersCol, _ := app.FindCollectionByNameOrId(collections.CollectionUsers)
	mkUser := func(email, role string) string {
		u := core.NewRecord(usersCol)
		u.SetEmail(email)
		u.SetPassword("StrongPass123!")
		u.Set("role", role)
		if err := app.Save(u); err != nil {
			t.Fatal(err)
		}
		tok, err := u.NewAuthToken()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	adminTok := mkUser("fav-admin@example.com", "admin")
	viewerTok := mkUser("fav-viewer@example.com", "viewer")

	doReq := func(method, path, tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. 默认关闭：viewer 读 /config 返回 enabled=false（零出网），请求 /favicon 返回 403（零出网）
	rCfg := doReq(http.MethodGet, "/api/traffic/favicon/config", viewerTok, "")
	if rCfg.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/favicon/config status=%d body=%s", rCfg.Code, rCfg.Body.String())
	}
	var cfgView traffic.FaviconConfigView
	_ = json.Unmarshal(rCfg.Body.Bytes(), &cfgView)
	if cfgView.Enabled || cfgView.Provider != traffic.FaviconProviderOff {
		t.Fatalf("expected favicon disabled by default, got %+v", cfgView)
	}
	if rOff := doReq(http.MethodGet, "/api/traffic/favicon?domain=example.com", viewerTok, ""); rOff.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when favicon disabled, got %d", rOff.Code)
	}
	if fimHits.Load() != 0 || googleHits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits while favicon disabled")
	}

	// 2. 管理员开启 faviconim，并校验未登录返回 401
	rEnable := doReq(http.MethodPut, "/api/traffic/settings", adminTok, `{"favicon_provider":"faviconim"}`)
	if rEnable.Code != http.StatusOK {
		t.Fatalf("enable faviconim failed: %d %s", rEnable.Code, rEnable.Body.String())
	}
	if rUnauth := doReq(http.MethodGet, "/api/traffic/favicon?domain=example.com", "", ""); rUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rUnauth.Code)
	}

	// 3. 非法域名 / IP / 全数字尾标签 / .arpa 及本地后缀必须返回 400 且绝不出网
	for _, bad := range []string{
		"", "192.168.1.1", "203.0.113.5", "2001:db8::1",
		"192.168.1", "127.1", "10.0.1",
		"192.0.2.4.in-addr.arpa", "foo.ip6.arpa", "nas.home.arpa",
		"https://example.com", "a/b.com", "nas.local", "router.lan", "localhost",
	} {
		rBad := doReq(http.MethodGet, "/api/traffic/favicon?domain="+bad, viewerTok, "")
		if rBad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid domain %q, got %d %s", bad, rBad.Code, rBad.Body.String())
		}
	}
	if fimHits.Load() != 0 {
		t.Fatalf("invalid domains must never trigger upstream requests, got %d", fimHits.Load())
	}

	// 4. 正常拉取命中上游并写入磁盘缓存，二次请求命中缓存不打上游，并带安全响应头
	r1 := doReq(http.MethodGet, "/api/traffic/favicon?domain=Example.COM", viewerTok, "")
	if r1.Code != http.StatusOK || r1.Header().Get("Content-Type") != "image/png" || !bytes.Equal(r1.Body.Bytes(), minimalValidPNG) {
		t.Fatalf("first favicon fetch failed: status=%d ct=%q len=%d", r1.Code, r1.Header().Get("Content-Type"), r1.Body.Len())
	}
	if r1.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected nosniff header on favicon response")
	}
	if r1.Header().Get("Content-Disposition") != "inline" {
		t.Fatalf("expected Content-Disposition: inline header, got %q", r1.Header().Get("Content-Disposition"))
	}
	r2 := doReq(http.MethodGet, "/api/traffic/favicon?domain=example.com", viewerTok, "")
	if r2.Code != http.StatusOK || fimHits.Load() != 1 {
		t.Fatalf("expected second fetch to hit disk cache (hits=1), got status=%d hits=%d", r2.Code, fimHits.Load())
	}

	// 5. 禁用重定向、拒绝 >64KB、拒绝非位图(SVG)、拒绝 HTML/SVG 伪装、失败冷却
	if rRedir := doReq(http.MethodGet, "/api/traffic/favicon?domain=redirect.example.com", viewerTok, ""); rRedir.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on upstream redirect, got %d", rRedir.Code)
	}
	if redirectHits.Load() != 0 {
		t.Fatalf("redirect target must never be followed! hits=%d", redirectHits.Load())
	}
	if rHuge := doReq(http.MethodGet, "/api/traffic/favicon?domain=huge.example.com", viewerTok, ""); rHuge.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on >64KB favicon, got %d", rHuge.Code)
	}
	if rHTML := doReq(http.MethodGet, "/api/traffic/favicon?domain=html.example.com", viewerTok, ""); rHTML.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on text/html response, got %d", rHTML.Code)
	}
	if rFake := doReq(http.MethodGet, "/api/traffic/favicon?domain=fake-img.example.com", viewerTok, ""); rFake.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on HTML sniffed under image/png, got %d", rFake.Code)
	}
	if rSVG := doReq(http.MethodGet, "/api/traffic/favicon?domain=svg.example.com", viewerTok, ""); rSVG.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on image/svg+xml response, got %d", rSVG.Code)
	}
	if rSVGDisguised := doReq(http.MethodGet, "/api/traffic/favicon?domain=svg-disguised.example.com", viewerTok, ""); rSVGDisguised.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on disguised SVG under image/png, got %d", rSVGDisguised.Code)
	}

	// 失败冷却：fail.example.com 首次打上游失败，冷却期内二次请求不再打上游
	hitsBeforeFail := fimHits.Load()
	if rFail1 := doReq(http.MethodGet, "/api/traffic/favicon?domain=fail.example.com", viewerTok, ""); rFail1.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on upstream 500, got %d", rFail1.Code)
	}
	if rFail2 := doReq(http.MethodGet, "/api/traffic/favicon?domain=fail.example.com", viewerTok, ""); rFail2.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 during failure cooldown, got %d", rFail2.Code)
	}
	if fimHits.Load() != hitsBeforeFail+1 {
		t.Fatalf("expected failure cooldown to prevent second upstream hit, got delta=%d", fimHits.Load()-hitsBeforeFail)
	}

	// 6. 超过 7 天缓存过期后重新拉取，且磁盘总量上限淘汰旧条目
	advance(8 * 24 * time.Hour)
	hitsBeforeExpire := fimHits.Load()
	rExpired := doReq(http.MethodGet, "/api/traffic/favicon?domain=example.com", viewerTok, "")
	if rExpired.Code != http.StatusOK || fimHits.Load() != hitsBeforeExpire+1 {
		t.Fatalf("expected expired cache entry to re-fetch upstream, status=%d hits_delta=%d", rExpired.Code, fimHits.Load()-hitsBeforeExpire)
	}

	// 写入多条新域名，触发 350B 测试上限淘汰（确保缓存目录总大小 <= 350B）
	for i := 0; i < 4; i++ {
		advance(time.Second)
		r := doReq(http.MethodGet, fmt.Sprintf("/api/traffic/favicon?domain=evict-%d.example.com", i), viewerTok, "")
		if r.Code != http.StatusOK {
			t.Fatalf("fetch evict-%d failed: %d", i, r.Code)
		}
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	var diskTotal int64
	for _, ent := range entries {
		if info, err := ent.Info(); err == nil {
			diskTotal += info.Size()
		}
	}
	if diskTotal > 350 {
		t.Fatalf("expected disk cache pruned to <= 350 bytes, got %d bytes", diskTotal)
	}

	// 7. 触发每分钟上游速率限制（429 Too Many Requests 且携带标准 Retry-After 响应头）
	advance(2 * time.Minute)
	hit429 := false
	for i := 0; i < 12; i++ {
		r := doReq(http.MethodGet, fmt.Sprintf("/api/traffic/favicon?domain=rate-%d.example.com", i), viewerTok, "")
		if r.Code == http.StatusTooManyRequests {
			if ra := r.Header().Get("Retry-After"); ra == "" {
				t.Fatalf("expected Retry-After header on favicon 429 response")
			}
			hit429 = true
			break
		}
	}
	if !hit429 {
		t.Fatalf("expected 429 Too Many Requests when exceeding per-minute upstream limit")
	}

	// 8. 切换到 google 服务商后命中 googleSrv（不打 fimSrv）
	advance(2 * time.Minute)
	rSwitch := doReq(http.MethodPut, "/api/traffic/settings", adminTok, `{"favicon_provider":"google"}`)
	if rSwitch.Code != http.StatusOK {
		t.Fatalf("switch to google provider failed: %d %s", rSwitch.Code, rSwitch.Body.String())
	}
	rG := doReq(http.MethodGet, "/api/traffic/favicon?domain=google-test.example.com", viewerTok, "")
	if rG.Code != http.StatusOK || googleHits.Load() != 1 {
		t.Fatalf("expected google provider hit=1, got status=%d hits=%d", rG.Code, googleHits.Load())
	}
	if cc := rG.Header().Get("Cache-Control"); cc != "private, max-age=86400" {
		t.Fatalf("expected default private cache header without provider param, got %q", cc)
	}
	if xp := rG.Header().Get("X-Favicon-Provider"); xp != "google" {
		t.Fatalf("expected X-Favicon-Provider=google, got %q", xp)
	}
	rGMatch := doReq(http.MethodGet, "/api/traffic/favicon?domain=google-test.example.com&provider=google", viewerTok, "")
	if rGMatch.Code != http.StatusOK || rGMatch.Header().Get("Cache-Control") != "private, max-age=86400" || rGMatch.Header().Get("X-Favicon-Provider") != "google" {
		t.Fatalf("expected private 24h cache and X-Favicon-Provider=google for matching provider param, status=%d cc=%q xp=%q",
			rGMatch.Code, rGMatch.Header().Get("Cache-Control"), rGMatch.Header().Get("X-Favicon-Provider"))
	}
	fimBeforeMismatch := fimHits.Load()
	googleBeforeMismatch := googleHits.Load()
	rGMismatch := doReq(http.MethodGet, "/api/traffic/favicon?domain=mismatch-probe.example.com&provider=faviconim", viewerTok, "")
	if rGMismatch.Code != http.StatusConflict || rGMismatch.Header().Get("Cache-Control") != "no-store" ||
		fimHits.Load() != fimBeforeMismatch || googleHits.Load() != googleBeforeMismatch {
		t.Fatalf("expected 409 no-store with zero upstream hits on mismatched provider param, status=%d cc=%q fimDelta=%d googleDelta=%d body=%s",
			rGMismatch.Code, rGMismatch.Header().Get("Cache-Control"), fimHits.Load()-fimBeforeMismatch, googleHits.Load()-googleBeforeMismatch, rGMismatch.Body.String())
	}
	var mismatchBody map[string]string
	if err := json.Unmarshal(rGMismatch.Body.Bytes(), &mismatchBody); err != nil {
		t.Fatalf("decode 409 mismatch body: %v", err)
	}
	if mismatchBody["code"] != "favicon_provider_mismatch" || mismatchBody["provider"] != "google" {
		t.Fatalf("unexpected 409 mismatch body: %+v", mismatchBody)
	}
	// 切回 faviconim 后同一域名带 ?provider=faviconim 必须恢复 200 并命中 fimSrv。
	if rBack := doReq(http.MethodPut, "/api/traffic/settings", adminTok, `{"favicon_provider":"faviconim"}`); rBack.Code != http.StatusOK {
		t.Fatalf("switch back to faviconim failed: %d %s", rBack.Code, rBack.Body.String())
	}
	rRecovered := doReq(http.MethodGet, "/api/traffic/favicon?domain=mismatch-probe.example.com&provider=faviconim", viewerTok, "")
	if rRecovered.Code != http.StatusOK || rRecovered.Header().Get("X-Favicon-Provider") != "faviconim" ||
		rRecovered.Header().Get("Cache-Control") != "private, max-age=86400" || fimHits.Load() != fimBeforeMismatch+1 {
		t.Fatalf("expected 200 from faviconim after switching back, status=%d xp=%q cc=%q fimDelta=%d",
			rRecovered.Code, rRecovered.Header().Get("X-Favicon-Provider"), rRecovered.Header().Get("Cache-Control"), fimHits.Load()-fimBeforeMismatch)
	}

	// 9. 关闭 favicon（切回 off）时清空磁盘缓存目录，防止残留历史访问域名痕迹
	rDisable := doReq(http.MethodPut, "/api/traffic/settings", adminTok, `{"favicon_provider":"off"}`)
	if rDisable.Code != http.StatusOK {
		t.Fatalf("disable favicon failed: %d %s", rDisable.Code, rDisable.Body.String())
	}
	remaining, err := os.ReadDir(cacheDir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(remaining) != 0 {
		t.Fatalf("expected favicon cache dir to be empty after turning off, found %d files", len(remaining))
	}

	// 10. POST /api/traffic/ws-ticket 触发 429 时返回标准 Retry-After 整数秒头
	hitWS429 := false
	for i := 0; i < 35; i++ {
		rT := doReq(http.MethodPost, "/api/traffic/ws-ticket", viewerTok, "")
		if rT.Code == http.StatusTooManyRequests {
			ra := rT.Header().Get("Retry-After")
			if ra == "" {
				t.Fatalf("expected Retry-After header on ws-ticket 429")
			}
			hitWS429 = true
			break
		}
	}
	if !hitWS429 {
		t.Fatalf("expected 429 Too Many Requests on ws-ticket rate limit")
	}
}
