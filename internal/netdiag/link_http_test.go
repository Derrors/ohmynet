package netdiag_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netdiag/linkprobe"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/router"
)

// TestLinkHTTPRBACValidationAndSamplesCap 覆盖 M6a §7 #9 与 qa.md A3 #2/#3：
//   - 未登录 401；viewer 只读且隐藏 targets/status 中的 address，所有写/运行接口 403；
//   - admin CRUD、推荐目标一键幂等填入、拒绝内网/22 端口/带端口 DNS/不可用 ICMP/超 20 个上限；
//   - samples 跨度 > 48h 自动切小时聚合，单次最多返回 2000 点并标记 truncated。
func TestLinkHTTPRBACValidationAndSamplesCap(t *testing.T) {
	app := newTestApp(t)
	clk := newFakeClock(time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC))
	auditSvc := audit.NewService(app, nil)
	authSvc := auth.NewService(app, auditSvc, nil)
	setupTok, _, setupTokErr := authSvc.EnsureSetupToken(context.Background(), t.TempDir(), "127.0.0.1:8787", slog.New(slog.DiscardHandler))
	if setupTokErr != nil {
		t.Fatalf("EnsureSetupToken: %v", setupTokErr)
	}

	adminRes, _, err := authSvc.Setup(context.Background(), "192.0.2.1", auth.SetupInput{
		Token:    setupTok,
		Email:    "admin@example.com",
		Password: "StrongPassword123!",
		Name:     "Admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	usersCol, _ := app.FindCollectionByNameOrId(collections.CollectionUsers)
	viewer := core.NewRecord(usersCol)
	viewer.SetEmail("viewer@example.com")
	viewer.SetPassword("StrongPassword123!")
	viewer.SetVerified(true)
	viewer.Set("role", auth.RoleViewer)
	if err := app.Save(viewer); err != nil {
		t.Fatal(err)
	}
	viewerToken, err := viewer.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	prober := &fakeLinkProber{
		icmpCap: netx.ICMPCapability{Available: false, Reason: "net.ipv4.ping_group_range"},
	}
	svc := netdiag.NewService(netdiag.ServiceConfig{
		App:        app,
		NetMgr:     netx.NewManager(netx.Config{}),
		Audit:      auditSvc,
		LinkProber: prober,
		Now:        clk.Now,
	})

	r := router.NewRouter(func(w http.ResponseWriter, req *http.Request) (*core.RequestEvent, router.EventCleanupFunc) {
		ev := &core.RequestEvent{App: app}
		ev.Response = w
		ev.Request = req
		return ev, nil
	})
	r.BindFunc(func(e *core.RequestEvent) error {
		if tok := strings.TrimSpace(e.Request.Header.Get("Authorization")); tok != "" {
			tok = strings.TrimPrefix(tok, "Bearer ")
			if rec, err := app.FindAuthRecordByToken(tok, core.TokenTypeAuth); err == nil {
				e.Auth = rec
			}
		}
		return e.Next()
	})
	svc.RegisterRoutes(&core.ServeEvent{App: app, Router: r})
	mux, err := r.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(method, targetURL, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, targetURL, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}

	// 1. 未登录全部 401
	for _, path := range []string{"/api/netdiag/link/status", "/api/netdiag/link/targets", "/api/netdiag/link/samples"} {
		if w := doReq(http.MethodGet, path, "", ""); w.Code != http.StatusUnauthorized {
			t.Fatalf("unauth GET %s = %d, want 401", path, w.Code)
		}
	}

	// 2. API 层拒绝非法目标（内网、22 端口未确认、DNS 带端口 A3 #3、ICMP 不可用 D6、TCP+proxy M1）
	badPayloads := []struct {
		name string
		body string
	}{
		{"lan_ip", `{"name":"LAN","kind":"dns","address":"192.168.1.1","paths":["direct"],"region":"cn","enabled":true}`},
		{"ssh_port_22", `{"name":"SSH","kind":"tcp","address":"1.1.1.1:22","paths":["direct"],"region":"vps","enabled":true}`},
		{"dns_with_port_A3", `{"name":"DNSPort","kind":"dns","address":"223.5.5.5:53","paths":["direct"],"region":"cn","enabled":true}`},
		{"icmp_unavailable", `{"name":"Ping","kind":"icmp","address":"1.1.1.1","paths":["direct"],"region":"intl","enabled":true}`},
		{"tcp_over_proxy_M1", `{"name":"TCPProxy","kind":"tcp","address":"1.1.1.1:443","paths":["direct","proxy"],"region":"vps","enabled":true}`},
	}
	for _, tc := range badPayloads {
		if w := doReq(http.MethodPost, "/api/netdiag/link/targets", adminRes.Token, tc.body); w.Code != http.StatusBadRequest {
			t.Fatalf("POST target %s = %d body=%s, want 400", tc.name, w.Code, w.Body.String())
		}
	}

	// 3. admin 一键填入推荐目标（幂等：第 1 次 7 个，第 2 次 0 个）
	wRec := doReq(http.MethodPost, "/api/netdiag/link/targets/recommended", adminRes.Token, "")
	if wRec.Code != http.StatusOK {
		t.Fatalf("POST recommended = %d body=%s", wRec.Code, wRec.Body.String())
	}
	var recResp struct {
		Items []netdiag.LinkTarget `json:"items"`
		Added int                  `json:"added"`
	}
	if err := json.Unmarshal(wRec.Body.Bytes(), &recResp); err != nil {
		t.Fatal(err)
	}
	if recResp.Added != 7 || len(recResp.Items) != 7 {
		t.Fatalf("first recommended apply want added=7 len=7, got added=%d len=%d", recResp.Added, len(recResp.Items))
	}
	wRec2 := doReq(http.MethodPost, "/api/netdiag/link/targets/recommended", adminRes.Token, "")
	if wRec2.Code != http.StatusOK {
		t.Fatalf("second recommended = %d", wRec2.Code)
	}
	var recResp2 struct {
		Added int `json:"added"`
	}
	_ = json.Unmarshal(wRec2.Body.Bytes(), &recResp2)
	if recResp2.Added != 0 {
		t.Fatalf("second recommended apply must be idempotent (added=0), got %d", recResp2.Added)
	}

	// 4. viewer 写/触发全部 403；读 targets/status 为 200 且隐藏所有 address（A3 #2 / §4 / §7 #9）
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/netdiag/link/targets", `{"name":"X","kind":"dns","address":"1.1.1.1","paths":["direct"],"region":"intl"}`},
		{http.MethodPost, "/api/netdiag/link/targets/recommended", ""},
		{http.MethodPut, "/api/netdiag/link/targets/" + recResp.Items[0].ID, `{"name":"X","kind":"dns","address":"1.1.1.1","paths":["direct"],"region":"intl"}`},
		{http.MethodDelete, "/api/netdiag/link/targets/" + recResp.Items[0].ID, ""},
		{http.MethodPost, "/api/netdiag/link/run", `{}`},
	} {
		if w := doReq(tc.method, tc.path, viewerToken, tc.body); w.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s = %d, want 403", tc.method, tc.path, w.Code)
		}
	}

	wViewerTargets := doReq(http.MethodGet, "/api/netdiag/link/targets", viewerToken, "")
	if wViewerTargets.Code != http.StatusOK {
		t.Fatalf("viewer GET targets = %d", wViewerTargets.Code)
	}
	var vtResp struct {
		Items []netdiag.LinkTarget `json:"items"`
	}
	_ = json.Unmarshal(wViewerTargets.Body.Bytes(), &vtResp)
	for _, it := range vtResp.Items {
		if it.Address != "" {
			t.Fatalf("viewer GET targets leaked address %q on %s", it.Address, it.Name)
		}
	}

	wViewerStatus := doReq(http.MethodGet, "/api/netdiag/link/status", viewerToken, "")
	if wViewerStatus.Code != http.StatusOK {
		t.Fatalf("viewer GET status = %d", wViewerStatus.Code)
	}
	var vsResp netdiag.LinkStatusResponse
	_ = json.Unmarshal(wViewerStatus.Body.Bytes(), &vsResp)
	for _, ts := range vsResp.Targets {
		if ts.Target.Address != "" {
			t.Fatalf("viewer GET status leaked address %q on %s", ts.Target.Address, ts.Target.Name)
		}
	}

	// admin 可见 address
	wAdminStatus := doReq(http.MethodGet, "/api/netdiag/link/status", adminRes.Token, "")
	var asResp netdiag.LinkStatusResponse
	_ = json.Unmarshal(wAdminStatus.Body.Bytes(), &asResp)
	if len(asResp.Targets) == 0 || asResp.Targets[0].Target.Address == "" {
		t.Fatalf("admin GET status should include address, got %+v", asResp.Targets)
	}

	// 5. M2：总开关默认关闭时，POST /api/netdiag/link/run 必须返回 409 且 0 报文；
	//    开启总开关后，显式指定禁用目标同样返回 409 且 0 报文；正常启用目标第 1 次执行、第 2 次走 60s 冷却缓存。
	targetID := recResp.Items[0].ID
	if wOff := doReq(http.MethodPost, "/api/netdiag/link/run", adminRes.Token, fmt.Sprintf(`{"target_ids":[%q]}`, targetID)); wOff.Code != http.StatusConflict {
		t.Fatalf("M2: POST run when disabled = %d body=%s, want 409", wOff.Code, wOff.Body.String())
	}
	if calls := atomic.LoadInt64(&prober.calls); calls != 0 {
		t.Fatalf("M2: POST run when disabled must send 0 probes, got %d", calls)
	}

	enableLinkSettings(t, svc, true, "", 6, false)

	// 创建 1 个禁用目标并显式 run -> 必须返回 409 且 0 报文（M2），且测试后删除避免影响下方上限计数
	wDis := doReq(http.MethodPost, "/api/netdiag/link/targets", adminRes.Token,
		`{"name":"DisabledTarget","kind":"https","address":"https://disabled-http.example.com/","paths":["direct"],"region":"intl","enabled":false}`)
	if wDis.Code != http.StatusCreated {
		t.Fatalf("create disabled target = %d body=%s", wDis.Code, wDis.Body.String())
	}
	var disTarget netdiag.LinkTarget
	_ = json.Unmarshal(wDis.Body.Bytes(), &disTarget)
	if wRunDis := doReq(http.MethodPost, "/api/netdiag/link/run", adminRes.Token, fmt.Sprintf(`{"target_ids":[%q]}`, disTarget.ID)); wRunDis.Code != http.StatusConflict {
		t.Fatalf("M2: POST run disabled target = %d body=%s, want 409", wRunDis.Code, wRunDis.Body.String())
	}
	if calls := atomic.LoadInt64(&prober.calls); calls != 0 {
		t.Fatalf("M2: POST run disabled target must send 0 probes, got %d", calls)
	}
	if wDelDis := doReq(http.MethodDelete, "/api/netdiag/link/targets/"+disTarget.ID, adminRes.Token, ""); wDelDis.Code != http.StatusOK {
		t.Fatalf("cleanup disabled target = %d", wDelDis.Code)
	}

	// S1：重复的（kind + address）在创建与更新时均返回 409
	if wDup := doReq(http.MethodPost, "/api/netdiag/link/targets", adminRes.Token,
		`{"name":"AliDNS-Dup","kind":"dns","address":"223.5.5.5","paths":["direct"],"region":"cn","enabled":true}`); wDup.Code != http.StatusConflict {
		t.Fatalf("S1: duplicate kind+address create = %d body=%s, want 409", wDup.Code, wDup.Body.String())
	}
	if wDupUpd := doReq(http.MethodPut, "/api/netdiag/link/targets/"+recResp.Items[1].ID, adminRes.Token,
		`{"name":"DNSPod-Conflict","kind":"dns","address":"223.5.5.5","paths":["direct"],"region":"cn","enabled":true}`); wDupUpd.Code != http.StatusConflict {
		t.Fatalf("S1: duplicate kind+address update = %d body=%s, want 409", wDupUpd.Code, wDupUpd.Body.String())
	}

	// S3：直接写入原始样本但未经 AdvanceDebounceState 确认的目标，GetLinkStatus 仍显示为 unknown
	unconfirmedID := recResp.Items[1].ID
	if err := svc.InsertLinkSample(linkprobe.ProbeResult{
		TargetID:      unconfirmedID,
		Path:          linkprobe.PathDirect,
		At:            clk.Now().Add(-2 * time.Minute),
		OK:            false,
		ErrorCategory: linkprobe.ErrCatTimeout,
		TotalMs:       3000,
	}); err != nil {
		t.Fatal(err)
	}
	wS3 := doReq(http.MethodGet, "/api/netdiag/link/status", adminRes.Token, "")
	var s3Status netdiag.LinkStatusResponse
	_ = json.Unmarshal(wS3.Body.Bytes(), &s3Status)
	for _, ts := range s3Status.Targets {
		if ts.Target.ID == unconfirmedID && ts.Direct != nil && ts.Direct.State != netdiag.LinkPathStateUnknown {
			t.Fatalf("S3: unconfirmed path without persisted debounce state must show unknown, got %q", ts.Direct.State)
		}
	}

	wRun1 := doReq(http.MethodPost, "/api/netdiag/link/run", adminRes.Token, fmt.Sprintf(`{"target_ids":[%q]}`, targetID))
	if wRun1.Code != http.StatusOK {
		t.Fatalf("POST run 1 = %d body=%s", wRun1.Code, wRun1.Body.String())
	}
	var run1 netdiag.LinkRunResult
	_ = json.Unmarshal(wRun1.Body.Bytes(), &run1)
	if len(run1.Executed) != 1 || len(run1.Cached) != 0 {
		t.Fatalf("run 1 want executed=1 cached=0, got %+v", run1)
	}
	wRun2 := doReq(http.MethodPost, "/api/netdiag/link/run", adminRes.Token, fmt.Sprintf(`{"target_ids":[%q]}`, targetID))
	var run2 netdiag.LinkRunResult
	_ = json.Unmarshal(wRun2.Body.Bytes(), &run2)
	if len(run2.Executed) != 0 || len(run2.Cached) != 1 {
		t.Fatalf("run 2 during cooldown want executed=0 cached=1, got %+v", run2)
	}

	// 6. samples 跨度切换（<=48h raw / >48h hourly）与 2000 点上限（§7 #9）
	//    使用直接 SQL 批量插入 2050 条原始样本（覆盖最近 24 小时内），确保测试高速完成。
	baseT := clk.Now().Add(-20 * time.Hour)
	for i := 0; i < 2050; i++ {
		at := baseT.Add(time.Duration(i) * 30 * time.Second).UTC().Format("2006-01-02 15:04:05.000Z")
		id := fmt.Sprintf("smp%012d", i)
		if _, err := app.DB().NewQuery(`
			INSERT INTO link_probe_samples (id, target, path, at, ok, error_category, dns_ms, connect_ms, tls_ms, ttfb_ms, total_ms, http_status, remote_ip_family)
			VALUES ({:id}, {:t}, 'direct', {:at}, 1, '', 10, 0, 0, 0, 10, 0, 4)
		`).Bind(map[string]any{"id": id, "t": targetID, "at": at}).Execute(); err != nil {
			t.Fatalf("seed raw sample %d: %v", i, err)
		}
	}

	// <= 48h -> raw 且截断到 2000 点
	qRaw := url.Values{
		"target": {targetID},
		"path":   {"direct"},
		"from":   {clk.Now().Add(-24 * time.Hour).Format(time.RFC3339)},
		"to":     {clk.Now().Format(time.RFC3339)},
	}
	wRaw := doReq(http.MethodGet, "/api/netdiag/link/samples?"+qRaw.Encode(), viewerToken, "")
	if wRaw.Code != http.StatusOK {
		t.Fatalf("GET samples raw = %d body=%s", wRaw.Code, wRaw.Body.String())
	}
	var rawResp netdiag.LinkSamplesResponse
	_ = json.Unmarshal(wRaw.Body.Bytes(), &rawResp)
	if rawResp.Resolution != "raw" || len(rawResp.Raw) != netdiag.LinkSamplesMaxPoints || !rawResp.Truncated {
		t.Fatalf("raw samples want resolution=raw len=2000 truncated=true, got res=%q len=%d trunc=%v",
			rawResp.Resolution, len(rawResp.Raw), rawResp.Truncated)
	}
	if rawResp.Raw[0].At > rawResp.Raw[len(rawResp.Raw)-1].At {
		t.Fatalf("raw samples should be ascending: first=%s last=%s", rawResp.Raw[0].At, rawResp.Raw[len(rawResp.Raw)-1].At)
	}

	// 聚合后查询 > 48h -> 自动切换 hourly
	if err := svc.RunLinkRetentionAndAggregation(context.Background()); err != nil {
		t.Fatal(err)
	}
	qHourly := url.Values{
		"target": {targetID},
		"path":   {"direct"},
		"from":   {clk.Now().Add(-72 * time.Hour).Format(time.RFC3339)},
		"to":     {clk.Now().Format(time.RFC3339)},
	}
	wHourly := doReq(http.MethodGet, "/api/netdiag/link/samples?"+qHourly.Encode(), viewerToken, "")
	if wHourly.Code != http.StatusOK {
		t.Fatalf("GET samples hourly = %d body=%s", wHourly.Code, wHourly.Body.String())
	}
	var hourlyResp netdiag.LinkSamplesResponse
	_ = json.Unmarshal(wHourly.Body.Bytes(), &hourlyResp)
	if hourlyResp.Resolution != "hourly" || len(hourlyResp.Hourly) == 0 {
		t.Fatalf("span > 48h want resolution=hourly with points, got res=%q len=%d", hourlyResp.Resolution, len(hourlyResp.Hourly))
	}

	// 7. 上限 20 个目标校验（已有 7 个，再加 13 个不同地址目标达 20，第 21 个必须 400）
	for i := 0; i < 13; i++ {
		body := fmt.Sprintf(`{"name":"Extra-%d","kind":"https","address":"https://extra-%d.example.com/","paths":["direct"],"region":"intl","enabled":false}`, i, i)
		if w := doReq(http.MethodPost, "/api/netdiag/link/targets", adminRes.Token, body); w.Code != http.StatusCreated {
			t.Fatalf("create extra target %d = %d body=%s", i, w.Code, w.Body.String())
		}
	}
	if w := doReq(http.MethodPost, "/api/netdiag/link/targets", adminRes.Token,
		`{"name":"OverLimit","kind":"https","address":"https://over-limit.example.com/","paths":["direct"],"region":"intl","enabled":false}`); w.Code != http.StatusBadRequest {
		t.Fatalf("21st target want 400, got %d body=%s", w.Code, w.Body.String())
	}

	// 8. PUT 更新与 DELETE 删除目标
	if w := doReq(http.MethodPut, "/api/netdiag/link/targets/"+targetID, adminRes.Token,
		`{"name":"AliDNS-Renamed","kind":"dns","address":"223.5.5.5","paths":["direct"],"region":"cn","enabled":true,"interval_sec":120}`); w.Code != http.StatusOK {
		t.Fatalf("PUT target = %d body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodDelete, "/api/netdiag/link/targets/"+targetID, adminRes.Token, ""); w.Code != http.StatusOK {
		t.Fatalf("DELETE target = %d body=%s", w.Code, w.Body.String())
	}
	if w := doReq(http.MethodDelete, "/api/netdiag/link/targets/"+targetID, adminRes.Token, ""); w.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing target want 404, got %d", w.Code)
	}
}
