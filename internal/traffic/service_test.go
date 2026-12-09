// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/stats/stats.service.test.ts
//   - apps/collector/src/modules/stats/stats.controller.test.ts
//   - apps/collector/src/modules/websocket/websocket.server.auth.test.ts
package traffic_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"github.com/coder/websocket"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type trafficTestEnv struct {
	app        core.App
	mux        http.Handler
	server     *httptest.Server
	mihomoSvc  *mihomo.Service
	trafficSvc *traffic.Service
	adminTok   string
	adminID    string
	viewerTok  string
	viewerID   string
	instID     string
	clockMu    sync.Mutex
	now        time.Time
}

func (e *trafficTestEnv) setNow(t time.Time) {
	e.clockMu.Lock()
	e.now = t.UTC()
	e.clockMu.Unlock()
}

func (e *trafficTestEnv) getNow() time.Time {
	e.clockMu.Lock()
	defer e.clockMu.Unlock()
	return e.now
}

func (e *trafficTestEnv) doReq(method, target, tok, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if tok != "" {
		req.Header.Set("Authorization", tok)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func newTrafficTestEnv(t *testing.T, initialNow time.Time) *trafficTestEnv {
	t.Helper()
	tmpDir := t.TempDir()
	pbDir := filepath.Join(tmpDir, "pb_data")
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: pbDir})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ResetBootstrapState() })
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}

	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{
		DataRootDir: tmpDir,
		Logger:      quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	auditSvc := audit.NewService(app, quietLogger())
	authSvc := auth.NewService(app, auditSvc, nil)
	secretSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	setupTok, _, err := authSvc.EnsureSetupToken(ctx, tmpDir, "127.0.0.1:8787", quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	adminRes, _, err := authSvc.Setup(ctx, "127.0.0.1", auth.SetupInput{
		Token:    setupTok,
		Email:    "admin@example.com",
		Password: "StrongPassword123!",
		Name:     "Admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	usersCol, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	viewerRec := core.NewRecord(usersCol)
	viewerRec.SetEmail("viewer@example.com")
	viewerRec.SetPassword("ViewerPassword123!")
	viewerRec.Set("name", "Viewer")
	viewerRec.Set("role", auth.RoleViewer)
	if err := app.Save(viewerRec); err != nil {
		t.Fatal(err)
	}
	viewerTok, err := viewerRec.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	netMgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("192.168.1.10"),
	})
	mihomoSvc, err := mihomo.NewService(mihomo.ServiceConfig{
		App:     app,
		NetMgr:  netMgr,
		Secrets: secretSvc,
		Audit:   auditSvc,
		Logger:  quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mihomoSvc.Stop)

	env := &trafficTestEnv{
		app:       app,
		mihomoSvc: mihomoSvc,
		adminTok:  adminRes.Token,
		adminID:   adminRes.User.ID,
		viewerTok: viewerTok,
		viewerID:  viewerRec.Id,
		now:       initialNow.UTC(),
	}

	trafficSvc, err := traffic.NewService(traffic.ServiceConfig{
		App:         app,
		DataRootDir: tmpDir,
		Mihomo:      mihomoSvc,
		NetMgr:      netMgr,
		Secrets:     secretSvc,
		Audit:       auditSvc,
		Logger:      quietLogger(),
		Clock:       env.getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(trafficSvc.Stop)
	env.trafficSvc = trafficSvc

	// 创建一个测试用 mihomo 实例（collect_traffic=false 避免测试无 mock 时后台建连）
	f := false
	tr := true
	inst, err := mihomoSvc.CreateInstance(ctx, adminRes.User.ID, "127.0.0.1", mihomo.InstanceInput{
		Name:           "home-mihomo",
		ControllerURL:  "http://127.0.0.1:9090",
		Enabled:        &tr,
		CollectTraffic: &f,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.instID = inst.ID

	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: app, Router: router}
	mihomoSvc.RegisterRoutes(se)
	trafficSvc.RegisterRoutes(se)
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	env.mux = mux
	env.server = httptest.NewServer(mux)
	t.Cleanup(env.server.Close)

	return env
}

// -----------------------------------------------------------------------------
// Ported: stats.controller.test.ts (tzOffsetMinutes parsing & local daily trend)
// -----------------------------------------------------------------------------

func TestParseTZOffsetMinutesMatrix(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"", 0},
		{"0", 0},
		{"480", 480},
		{"-330", -330},
		{"480.9", 480},
		{"-330.9", -330},
		{"840", 840},
		{"-840", -840},
		{"9999", 840},
		{"-9999", -840},
		{"invalid", 0},
		{"480invalid", 0},
		{"NaN", 0},
		{"Infinity", 0},
		{"-Infinity", 0},
	}
	for _, tc := range cases {
		if got := traffic.ParseTZOffsetMinutes(tc.raw); got != tc.want {
			t.Fatalf("ParseTZOffsetMinutes(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestStatsControllerLocalDailyBucketsAndSummaryAPIs(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	ts, _ := time.Parse(time.RFC3339, "2026-10-08T20:00:00Z")
	if err := env.trafficSvc.Writer().WriteTrafficBatch(ctx, env.instID, []writer.TrafficUpdate{
		{
			Domain:      "app.example.com",
			IP:          "203.0.113.1",
			Chain:       "NodeUS",
			Chains:      []string{"NodeUS", "Proxy"},
			Rule:        "RuleSet",
			RulePayload: "Apps",
			Upload:      3,
			Download:    4,
			SourceIP:    "192.168.1.10",
			TimestampMS: ts.UnixMilli(),
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Verify local daily buckets across offsets without cross-offset pollution
	offsetCases := []struct {
		offset   string
		wantTime string
	}{
		{"", "2026-10-08T00:00:00"},
		{"480", "2026-10-08T16:00:00"},
		{"-480", "2026-10-08T08:00:00"},
		{"0", "2026-10-08T00:00:00"},
	}
	for _, tc := range offsetCases {
		u := "/api/traffic/trend/aggregated?instance=" + env.instID +
			"&start=2026-10-08T00:00:00Z&end=2026-10-09T12:00:00Z&minutes=1440&bucketMinutes=1440"
		if tc.offset != "" {
			u += "&tzOffsetMinutes=" + tc.offset
		}
		rec := env.doReq(http.MethodGet, u, env.viewerTok, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("trend/aggregated (%q) failed: %d %s", tc.offset, rec.Code, rec.Body.String())
		}
		var pts []realtime.TrafficTrendPoint
		if err := json.Unmarshal(rec.Body.Bytes(), &pts); err != nil {
			t.Fatal(err)
		}
		if len(pts) != 1 || pts[0].Time != tc.wantTime || pts[0].Upload != 3 || pts[0].Download != 4 {
			t.Fatalf("offset=%q mismatch: got %+v, want time=%s 3/4", tc.offset, pts, tc.wantTime)
		}
	}

	// Verify summary, global, domains, ips, proxies, rules, devices, countries, chain-flow-all, connections
	for _, ep := range []string{
		"/api/traffic/summary",
		"/api/traffic/global",
		"/api/traffic/domains?limit=10&sortBy=totalDownload&sortOrder=desc",
		"/api/traffic/domains/proxy-stats?domain=app.example.com",
		"/api/traffic/domains/ip-details?domain=app.example.com",
		"/api/traffic/ips?limit=10",
		"/api/traffic/ips/proxy-stats?ip=203.0.113.1",
		"/api/traffic/ips/domain-details?ip=203.0.113.1",
		"/api/traffic/proxies",
		"/api/traffic/proxies/domains?chain=NodeUS",
		"/api/traffic/proxies/ips?chain=NodeUS",
		"/api/traffic/rules",
		"/api/traffic/rules/domains?rule=Proxy",
		"/api/traffic/rules/ips?rule=Proxy",
		"/api/traffic/rules/domains/proxy-stats?rule=Proxy&domain=app.example.com",
		"/api/traffic/rules/domains/ip-details?rule=Proxy&domain=app.example.com",
		"/api/traffic/rules/ips/proxy-stats?rule=Proxy&ip=203.0.113.1",
		"/api/traffic/rules/ips/domain-details?rule=Proxy&ip=203.0.113.1",
		"/api/traffic/rules/chain-flow?rule=Proxy",
		"/api/traffic/rules/chain-flow-all",
		"/api/traffic/rule-proxy-map",
		"/api/traffic/countries",
		"/api/traffic/devices",
		"/api/traffic/devices/domains?sourceIP=192.168.1.10",
		"/api/traffic/devices/ips?sourceIP=192.168.1.10",
		"/api/traffic/hourly?hours=24",
		"/api/traffic/trend?minutes=60",
		"/api/traffic/connections",
	} {
		rec := env.doReq(http.MethodGet, ep, env.viewerTok, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s failed: %d %s", ep, rec.Code, rec.Body.String())
		}
	}

	// /api/traffic/connections must return []
	if rec := env.doReq(http.MethodGet, "/api/traffic/connections", env.viewerTok, ""); strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("expected /api/traffic/connections to return [], got %s", rec.Body.String())
	}

	// Invalid time range (start without end) -> 400
	if rec := env.doReq(http.MethodGet, "/api/traffic/summary?start=2026-10-08T00:00:00Z", env.viewerTok, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for partial time range, got %d", rec.Code)
	}
	// Unknown instance -> 404
	if rec := env.doReq(http.MethodGet, "/api/traffic/summary?instance=does-not-exist", env.viewerTok, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown instance, got %d", rec.Code)
	}
	// Unauthenticated -> 401
	if rec := env.doReq(http.MethodGet, "/api/traffic/summary", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}
}

// -----------------------------------------------------------------------------
// Ported: stats.service.test.ts (bucketMinutes stamp past minute retention)
// -----------------------------------------------------------------------------

func TestTrendAggregatedStampsBucketMinutesPastRetention(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	oldHour := now.Add(-10 * 24 * time.Hour).Truncate(time.Hour)
	if err := env.trafficSvc.Writer().WriteTrafficBatch(ctx, env.instID, []writer.TrafficUpdate{
		{
			Domain:      "old.example.com",
			IP:          "203.0.113.5",
			Chain:       "DIRECT",
			Chains:      []string{"DIRECT"},
			Rule:        "Match",
			Upload:      600,
			Download:    1200,
			TimestampMS: oldHour.Add(5 * time.Minute).UnixMilli(),
		},
		{
			Domain:      "new.example.com",
			IP:          "203.0.113.5",
			Chain:       "DIRECT",
			Chains:      []string{"DIRECT"},
			Rule:        "Match",
			Upload:      10,
			Download:    20,
			TimestampMS: now.Add(-5 * time.Minute).UnixMilli(),
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Old short window past 7-day minute retention -> effective bucket 60 stamped on points
	oldURL := "/api/traffic/trend/aggregated?minutes=60&bucketMinutes=1&start=" +
		url.QueryEscape(oldHour.Format(time.RFC3339)) + "&end=" +
		url.QueryEscape(oldHour.Add(59*time.Minute).Format(time.RFC3339))
	recOld := env.doReq(http.MethodGet, oldURL, env.viewerTok, "")
	if recOld.Code != http.StatusOK {
		t.Fatalf("old trend failed: %d %s", recOld.Code, recOld.Body.String())
	}
	var oldPts []realtime.TrafficTrendPoint
	_ = json.Unmarshal(recOld.Body.Bytes(), &oldPts)
	if len(oldPts) != 1 || oldPts[0].BucketMinutes != 60 || oldPts[0].Upload != 600 {
		t.Fatalf("expected stamped bucketMinutes=60 upload=600, got %+v", oldPts)
	}

	// Recent window -> bucketMinutes omitted (0)
	recNew := env.doReq(http.MethodGet, "/api/traffic/trend/aggregated?minutes=30&bucketMinutes=1&start="+
		url.QueryEscape(now.Add(-30*time.Minute).Format(time.RFC3339))+"&end="+
		url.QueryEscape(now.Format(time.RFC3339)), env.viewerTok, "")
	if recNew.Code != http.StatusOK {
		t.Fatalf("recent trend failed: %d %s", recNew.Code, recNew.Body.String())
	}
	if strings.Contains(recNew.Body.String(), "bucketMinutes") {
		t.Fatalf("recent window must not stamp bucketMinutes, got %s", recNew.Body.String())
	}
}

// -----------------------------------------------------------------------------
// Ported: websocket.server.auth.test.ts (adapted to one-time ticket + Origin check)
// -----------------------------------------------------------------------------

func TestWebSocketOneTimeTicketOriginCheckProtocolAndRevocation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	// 1. Unauthenticated cannot issue ticket
	if rec := env.doReq(http.MethodPost, "/api/traffic/ws-ticket", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated ws-ticket, got %d", rec.Code)
	}

	// 2. Viewer CAN issue ticket
	issueTicket := func(tok string) string {
		t.Helper()
		rec := env.doReq(http.MethodPost, "/api/traffic/ws-ticket", tok, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("issue ticket failed: %d %s", rec.Code, rec.Body.String())
		}
		var out traffic.WSTicketResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Ticket) < 32 || out.ExpiresIn != 30 {
			t.Fatalf("unexpected ticket response: %+v", out)
		}
		return out.Ticket
	}

	ticket1 := issueTicket(env.viewerTok)
	wsBaseURL := "ws" + strings.TrimPrefix(env.server.URL, "http")

	// 3. Long-term JWT in ?token= MUST be rejected (401)
	_, respTok, err := websocket.Dial(ctx, wsBaseURL+"/api/traffic/ws?token="+url.QueryEscape(env.viewerTok), &websocket.DialOptions{
		HTTPClient: env.server.Client(),
	})
	if err == nil || respTok == nil || respTok.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when using ?token= instead of ticket, err=%v resp=%v", err, respTok)
	}

	// 4. Cross-origin Origin header MUST be rejected with 403 BEFORE consuming ticket!
	_, respOrigin, err := websocket.Dial(ctx, wsBaseURL+"/api/traffic/ws?ticket="+ticket1, &websocket.DialOptions{
		HTTPClient: env.server.Client(),
		HTTPHeader: http.Header{"Origin": []string{"http://evil.example.com"}},
	})
	if err == nil || respOrigin == nil || respOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin WS upgrade, err=%v resp=%v", err, respOrigin)
	}

	// 5. Same-origin Origin + still-unconsumed ticket1 succeeds!
	conn1, _, err := websocket.Dial(ctx, wsBaseURL+"/api/traffic/ws?ticket="+ticket1, &websocket.DialOptions{
		HTTPClient: env.server.Client(),
		HTTPHeader: http.Header{"Origin": []string{env.server.URL}},
	})
	if err != nil {
		t.Fatalf("same-origin WS dial with valid ticket failed: %v", err)
	}
	defer conn1.CloseNow()

	// Initial push must arrive immediately with type=stats and instance=<instID>
	readCtx, cancelRead := context.WithTimeout(ctx, 3*time.Second)
	_, payload, err := conn1.Read(readCtx)
	cancelRead()
	if err != nil {
		t.Fatalf("read initial WS stats failed: %v", err)
	}
	var msg traffic.WSMessage
	if err := json.Unmarshal(payload, &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Type != "stats" || msg.Instance != env.instID || msg.Data == nil {
		t.Fatalf("unexpected initial WS message: %+v", msg)
	}

	// Ping -> Pong
	if err := conn1.Write(ctx, websocket.MessageText, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatal(err)
	}
	readCtx2, cancelRead2 := context.WithTimeout(ctx, 3*time.Second)
	_, pongRaw, err := conn1.Read(readCtx2)
	cancelRead2()
	if err != nil {
		t.Fatalf("read pong failed: %v", err)
	}
	var pongMsg traffic.WSMessage
	_ = json.Unmarshal(pongRaw, &pongMsg)
	if pongMsg.Type != "pong" {
		t.Fatalf("expected pong, got %+v", pongMsg)
	}

	// 6. Reusing ticket1 MUST fail (401 single-use!)
	_, respReuse, err := websocket.Dial(ctx, wsBaseURL+"/api/traffic/ws?ticket="+ticket1, &websocket.DialOptions{
		HTTPClient: env.server.Client(),
	})
	if err == nil || respReuse == nil || respReuse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on ticket reuse, err=%v resp=%v", err, respReuse)
	}

	// 7. Expired ticket (>30s) MUST fail (401)
	ticketExp := issueTicket(env.viewerTok)
	env.setNow(now.Add(31 * time.Second))
	_, respExp, err := websocket.Dial(ctx, wsBaseURL+"/api/traffic/ws?ticket="+ticketExp, &websocket.DialOptions{
		HTTPClient: env.server.Client(),
	})
	if err == nil || respExp == nil || respExp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on expired ticket, err=%v resp=%v", err, respExp)
	}

	// 8. RevokeUser closes viewer's connection (4003) while keeping admin's connection alive
	ticketAdmin := issueTicket(env.adminTok)
	connAdmin, _, err := websocket.Dial(ctx, wsBaseURL+"/api/traffic/ws?ticket="+ticketAdmin, &websocket.DialOptions{
		HTTPClient: env.server.Client(),
	})
	if err != nil {
		t.Fatalf("admin WS dial failed: %v", err)
	}
	defer connAdmin.CloseNow()
	// Drain admin initial push
	rCtxA, cA := context.WithTimeout(ctx, 2*time.Second)
	_, _, _ = connAdmin.Read(rCtxA)
	cA()

	closed := env.trafficSvc.WS().RevokeUser(env.viewerID)
	if closed != 1 {
		t.Fatalf("expected 1 viewer connection revoked, got %d", closed)
	}
	// Viewer read should fail with 4003 close status
	rCtxV, cV := context.WithTimeout(ctx, 2*time.Second)
	_, _, readErr := conn1.Read(rCtxV)
	cV()
	if websocket.CloseStatus(readErr) != websocket.StatusCode(4003) {
		t.Fatalf("expected revoked viewer close status 4003, got %v (err=%v)", websocket.CloseStatus(readErr), readErr)
	}

	// Admin connection still responds to ping!
	if err := connAdmin.Write(ctx, websocket.MessageText, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatalf("admin conn should still be open: %v", err)
	}
	rCtxA2, cA2 := context.WithTimeout(ctx, 2*time.Second)
	_, adminPong, err := connAdmin.Read(rCtxA2)
	cA2()
	if err != nil || !strings.Contains(string(adminPong), `"pong"`) {
		t.Fatalf("expected admin pong, got %q err=%v", string(adminPong), err)
	}
}

// -----------------------------------------------------------------------------
// Settings, RBAC, Status & Instance Delete ?delete_traffic=true Lifecycle
// -----------------------------------------------------------------------------

func TestTrafficSettingsRBACStatusAndDeleteTrafficLifecycle(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	// Viewer cannot read/write management endpoints (403)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/traffic/settings"},
		{http.MethodPut, "/api/traffic/settings"},
		{http.MethodPost, "/api/traffic/geoip/download"},
		{http.MethodGet, "/api/traffic/status"},
	} {
		rec := env.doReq(tc.method, tc.path, env.viewerTok, `{}`)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s: expected 403, got %d", tc.method, tc.path, rec.Code)
		}
	}

	// Admin switching to local mode without MMDB files -> 400 with missing_mmdb_files
	recMissing := env.doReq(http.MethodPut, "/api/traffic/settings", env.adminTok, `{
		"retention_minute_days": 7,
		"retention_hourly_days": 30,
		"auto_cleanup": true,
		"geoip_mode": "local",
		"geoip_mmdb_dir": "`+filepath.Join(t.TempDir(), "empty-mmdb")+`"
	}`)
	if recMissing.Code != http.StatusBadRequest || !strings.Contains(recMissing.Body.String(), "missing_mmdb_files") {
		t.Fatalf("expected 400 with missing_mmdb_files, got %d %s", recMissing.Code, recMissing.Body.String())
	}

	// Admin updates retention to 14/60 -> applied immediately to router
	recOK := env.doReq(http.MethodPut, "/api/traffic/settings", env.adminTok, `{
		"retention_minute_days": 14,
		"retention_hourly_days": 60,
		"auto_cleanup": true,
		"geoip_mode": "local_first"
	}`)
	if recOK.Code != http.StatusOK {
		t.Fatalf("update settings failed: %d %s", recOK.Code, recOK.Body.String())
	}
	if got := env.trafficSvc.Repo().Router().GetMinuteRetentionDays(); got != 14 {
		t.Fatalf("expected router minute retention updated to 14, got %d", got)
	}

	// Admin GET /api/traffic/status
	recStatus := env.doReq(http.MethodGet, "/api/traffic/status", env.adminTok, "")
	if recStatus.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/status failed: %d %s", recStatus.Code, recStatus.Body.String())
	}
	var st traffic.StatusResponse
	if err := json.Unmarshal(recStatus.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Instances) != 1 || st.Instances[0].InstanceID != env.instID {
		t.Fatalf("unexpected status instances: %+v", st.Instances)
	}

	// Write traffic for instID and another instance, then DELETE instID?delete_traffic=true
	if err := env.trafficSvc.Writer().WriteTrafficBatch(ctx, env.instID, []writer.TrafficUpdate{{
		Domain: "wipe.example.com", IP: "203.0.113.7", Chain: "DIRECT", Chains: []string{"DIRECT"},
		Rule: "Match", Upload: 50, Download: 100, TimestampMS: now.UnixMilli(),
	}}); err != nil {
		t.Fatal(err)
	}
	if err := env.trafficSvc.Writer().WriteTrafficBatch(ctx, "inst-keep", []writer.TrafficUpdate{{
		Domain: "keep.example.com", IP: "203.0.113.8", Chain: "DIRECT", Chains: []string{"DIRECT"},
		Rule: "Match", Upload: 70, Download: 140, TimestampMS: now.UnixMilli(),
	}}); err != nil {
		t.Fatal(err)
	}

	recDel := env.doReq(http.MethodDelete, "/api/mihomo/instances/"+env.instID+"?delete_traffic=true", env.adminTok, "")
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("delete instance failed: %d %s", recDel.Code, recDel.Body.String())
	}

	var wipedCnt, keptCnt int
	_ = env.trafficSvc.DB().ReadDB().QueryRow(`SELECT COUNT(*) FROM domain_stats WHERE instance_id = ?`, env.instID).Scan(&wipedCnt)
	_ = env.trafficSvc.DB().ReadDB().QueryRow(`SELECT COUNT(*) FROM domain_stats WHERE instance_id = 'inst-keep'`).Scan(&keptCnt)
	if wipedCnt != 0 || keptCnt != 1 {
		t.Fatalf("delete_traffic=true check failed: wipedCnt=%d keptCnt=%d", wipedCnt, keptCnt)
	}
}
