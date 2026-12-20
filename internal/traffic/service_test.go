// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/stats/stats.service.test.ts
//   - apps/collector/src/modules/stats/stats.controller.test.ts
//   - apps/collector/src/modules/websocket/websocket.server.auth.test.ts
package traffic_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/writer"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/coder/websocket"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type trafficTestEnv struct {
	app        core.App
	mux        http.Handler
	server     *httptest.Server
	secretSvc  *secret.Service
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
	app := pbtest.NewAppAt(t, pbDir)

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
		secretSvc: secretSvc,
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
		UserLookup:  authSvc.LookupUserTokenKey,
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
	t.Parallel()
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
	t.Parallel()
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
	} {
		rec := env.doReq(http.MethodGet, ep, env.viewerTok, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s failed: %d %s", ep, rec.Code, rec.Body.String())
		}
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
	t.Parallel()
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
	t.Parallel()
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
	_, respOrigin, err := websocket.Dial(ctx, wsBaseURL+"/api/traffic/ws", &websocket.DialOptions{
		HTTPClient:   env.server.Client(),
		Subprotocols: []string{"ohmynet-ticket." + ticket1},
		HTTPHeader:   http.Header{"Origin": []string{"http://evil.example.com"}},
	})
	if err == nil || respOrigin == nil || respOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin WS upgrade, err=%v resp=%v", err, respOrigin)
	}

	// 5. Same-origin Origin + still-unconsumed ticket1 via Sec-WebSocket-Protocol succeeds!
	conn1, _, err := websocket.Dial(ctx, wsBaseURL+"/api/traffic/ws", &websocket.DialOptions{
		HTTPClient:   env.server.Client(),
		Subprotocols: []string{"ohmynet-ticket." + ticket1},
		HTTPHeader:   http.Header{"Origin": []string{env.server.URL}},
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
	_, respReuse, err := websocket.Dial(ctx, wsBaseURL+"/api/traffic/ws", &websocket.DialOptions{
		HTTPClient:   env.server.Client(),
		Subprotocols: []string{"ohmynet-ticket." + ticket1},
	})
	if err == nil || respReuse == nil || respReuse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on ticket reuse, err=%v resp=%v", err, respReuse)
	}

	// 7. Expired ticket (>30s) MUST fail (401)
	ticketExp := issueTicket(env.viewerTok)
	env.setNow(now.Add(31 * time.Second))
	_, respExp, err := websocket.Dial(ctx, wsBaseURL+"/api/traffic/ws", &websocket.DialOptions{
		HTTPClient:   env.server.Client(),
		Subprotocols: []string{"ohmynet-ticket." + ticketExp},
	})
	if err == nil || respExp == nil || respExp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on expired ticket, err=%v resp=%v", err, respExp)
	}

	// 8. RevokeUser closes viewer's connection (4003) while keeping admin's connection alive
	ticketAdmin := issueTicket(env.adminTok)
	connAdmin, _, err := websocket.Dial(ctx, wsBaseURL+"/api/traffic/ws", &websocket.DialOptions{
		HTTPClient:   env.server.Client(),
		Subprotocols: []string{"ohmynet-ticket." + ticketAdmin},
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
	t.Parallel()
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

// TestDomainsAndIPsPaginationPast200WithRealtimeMerge 验证：
// 合并实时增量时，域名与 IP 分页必须按实际 offset/limit 查库，total 正确且 offset>=200 的页面正常返回，
// 实时新增键仅在第 0 页注入（与 neko-master realtime.store.ts:823-950 一致）。
func TestDomainsAndIPsPaginationPast200WithRealtimeMerge(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	const dbCount = 250
	updates := make([]writer.TrafficUpdate, 0, dbCount)
	for i := 0; i < dbCount; i++ {
		// 使用 RFC 5737 三个文档段构造 250 个唯一目标 IP
		var ip string
		switch {
		case i < 100:
			ip = fmt.Sprintf("192.0.2.%d", i+1)
		case i < 200:
			ip = fmt.Sprintf("198.51.100.%d", i-99)
		default:
			ip = fmt.Sprintf("203.0.113.%d", i-199)
		}
		updates = append(updates, writer.TrafficUpdate{
			Domain:      fmt.Sprintf("d-%03d.example.com", i),
			IP:          ip,
			Chain:       "NodeUS",
			Chains:      []string{"NodeUS", "Proxy"},
			Rule:        "RuleSet",
			RulePayload: "Global",
			Upload:      int64(1000 - i),
			Download:    int64((dbCount - i) * 100), // d-000 最大，d-249 最小
			SourceIP:    "192.168.1.10",
			TimestampMS: now.UnixMilli(),
		})
	}
	if err := env.trafficSvc.Writer().WriteTrafficBatch(ctx, env.instID, updates); err != nil {
		t.Fatal(err)
	}

	// 实时层写入：1 条已存在于第 0 页的更新（d-000），1 条已存在于第 5 页（offset=200）的更新（d-200），
	// 以及 1 条全新的未刷盘域名与 IP（new-rt.example.com / 203.0.113.250）。
	env.trafficSvc.Realtime().RecordTraffic(env.instID, realtime.TrafficMeta{
		Domain: "d-000.example.com", IP: "192.0.2.1", SourceIP: "192.168.1.10",
		Chains: []string{"NodeUS", "Proxy"}, Rule: "RuleSet", RulePayload: "Global",
		Upload: 50, Download: 500,
	}, 1, now.UnixMilli())
	env.trafficSvc.Realtime().RecordTraffic(env.instID, realtime.TrafficMeta{
		Domain: "d-200.example.com", IP: "203.0.113.1", SourceIP: "192.168.1.10",
		Chains: []string{"NodeUS", "Proxy"}, Rule: "RuleSet", RulePayload: "Global",
		Upload: 10, Download: 50,
	}, 1, now.UnixMilli())
	env.trafficSvc.Realtime().RecordTraffic(env.instID, realtime.TrafficMeta{
		Domain: "new-rt.example.com", IP: "203.0.113.250", SourceIP: "192.168.1.10",
		Chains: []string{"NodeUS", "Proxy"}, Rule: "RuleSet", RulePayload: "Global",
		Upload: 999999, Download: 9999999,
	}, 1, now.UnixMilli())

	// 1. 域名第 0 页（offset=0, limit=50）：对齐 neko-master，realtime 中不在第 0 页的 d-200 与 new-rt 计入 addedCount=2，
	//    故 total=250+2=252；实时新增大流量键排在首位，d-000 含增量。
	recDom0 := env.doReq(http.MethodGet, "/api/traffic/domains?offset=0&limit=50&sortBy=totalDownload&sortOrder=desc", env.viewerTok, "")
	if recDom0.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/domains page 0 failed: %d %s", recDom0.Code, recDom0.Body.String())
	}
	var domPage0 realtime.PaginatedDomainStats
	if err := json.Unmarshal(recDom0.Body.Bytes(), &domPage0); err != nil {
		t.Fatal(err)
	}
	if domPage0.Total != 252 || len(domPage0.Data) != 50 {
		t.Fatalf("page 0 expected total=252 len=50, got total=%d len=%d", domPage0.Total, len(domPage0.Data))
	}
	if domPage0.Data[0].Domain != "new-rt.example.com" {
		t.Fatalf("expected new realtime domain at top of page 0, got %q", domPage0.Data[0].Domain)
	}
	if domPage0.Data[1].Domain != "d-000.example.com" || domPage0.Data[1].TotalDownload != 25000+500 {
		t.Fatalf("expected merged d-000 download=25500, got %+v", domPage0.Data[1])
	}

	// 2. 域名第 5 页（offset=200, limit=50）：此前被截断为空，修复后应返回 50 条且 total=250，d-200 含实时增量。
	recDom5 := env.doReq(http.MethodGet, "/api/traffic/domains?offset=200&limit=50&sortBy=totalDownload&sortOrder=desc", env.viewerTok, "")
	if recDom5.Code != http.StatusOK {
		t.Fatalf("GET /api/traffic/domains page 5 failed: %d %s", recDom5.Code, recDom5.Body.String())
	}
	var domPage5 realtime.PaginatedDomainStats
	if err := json.Unmarshal(recDom5.Body.Bytes(), &domPage5); err != nil {
		t.Fatal(err)
	}
	if domPage5.Total != 250 || len(domPage5.Data) != 50 {
		t.Fatalf("page 5 (offset=200) expected total=250 len=50, got total=%d len=%d", domPage5.Total, len(domPage5.Data))
	}
	if domPage5.Data[0].Domain != "d-200.example.com" || domPage5.Data[0].TotalDownload != 5000+50 {
		t.Fatalf("expected merged d-200 download=5050 at page 5 head, got %+v", domPage5.Data[0])
	}

	// 3. 域名末页（offset=240, limit=50）：返回最后 10 条。
	recDomLast := env.doReq(http.MethodGet, "/api/traffic/domains?offset=240&limit=50&sortBy=totalDownload&sortOrder=desc", env.viewerTok, "")
	var domLast realtime.PaginatedDomainStats
	if err := json.Unmarshal(recDomLast.Body.Bytes(), &domLast); err != nil {
		t.Fatal(err)
	}
	if domLast.Total != 250 || len(domLast.Data) != 10 {
		t.Fatalf("last page (offset=240) expected total=250 len=10, got total=%d len=%d", domLast.Total, len(domLast.Data))
	}

	// 4. IP 第 0 页（offset=0, limit=50）与第 5 页（offset=200, limit=50）同样验证。
	recIP0 := env.doReq(http.MethodGet, "/api/traffic/ips?offset=0&limit=50&sortBy=totalDownload&sortOrder=desc", env.viewerTok, "")
	var ipPage0 realtime.PaginatedIPStats
	if err := json.Unmarshal(recIP0.Body.Bytes(), &ipPage0); err != nil {
		t.Fatal(err)
	}
	if ipPage0.Total != 252 || len(ipPage0.Data) != 50 || ipPage0.Data[0].IP != "203.0.113.250" {
		t.Fatalf("IP page 0 unexpected: total=%d len=%d first=%+v", ipPage0.Total, len(ipPage0.Data), ipPage0.Data[0])
	}

	recIP5 := env.doReq(http.MethodGet, "/api/traffic/ips?offset=200&limit=50&sortBy=totalDownload&sortOrder=desc", env.viewerTok, "")
	var ipPage5 realtime.PaginatedIPStats
	if err := json.Unmarshal(recIP5.Body.Bytes(), &ipPage5); err != nil {
		t.Fatal(err)
	}
	if ipPage5.Total != 250 || len(ipPage5.Data) != 50 || ipPage5.Data[0].IP != "203.0.113.1" || ipPage5.Data[0].TotalDownload != 5050 {
		t.Fatalf("IP page 5 (offset=200) unexpected: total=%d len=%d first=%+v", ipPage5.Total, len(ipPage5.Data), ipPage5.Data[0])
	}
}

// TestWSTicketHardeningAndSettingsSecurityGuards 验证 WebSocket 票据安全加固与流量设置校验约束。
func TestWSTicketHardeningAndSettingsSecurityGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	// 1. 设置接口拒绝含 userinfo 或凭据 query 的 GeoIP URL，以及非 HTTPS 自定义下载源。
	for _, body := range []string{
		`{"geoip_mode":"online","geoip_online_api_url":"https://user:pass@api.example.com/ipinfo"}`,
		`{"geoip_mode":"online","geoip_online_api_url":"https://api.example.com/ipinfo?token=secret"}`,
		`{"geoip_mode":"local_first","geoip_download_source":"custom","geoip_custom_city_url":"http://dl.example.com/city.mmdb"}`,
		`{"geoip_mode":"local_first","geoip_download_source":"custom","geoip_custom_city_url":"https://dl.example.com/city.mmdb?license_key=abc"}`,
	} {
		rec := env.doReq(http.MethodPut, "/api/traffic/settings", env.adminTok, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for unsafe GeoIP URL payload %s, got %d %s", body, rec.Code, rec.Body.String())
		}
	}

	// 2. 禁止将 cloudflare 类型的 DDNS 密钥绑定为 geoip_maxmind_license_secret。
	ddnsSec, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name: "cf-ddns-tok", Kind: "cloudflare", Value: "cf-token-value",
	})
	if err != nil {
		t.Fatal(err)
	}
	recWrongKind := env.doReq(http.MethodPut, "/api/traffic/settings", env.adminTok, fmt.Sprintf(`{
		"geoip_mode": "local_first",
		"geoip_maxmind_license_secret": %q
	}`, ddnsSec.ID))
	if recWrongKind.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when binding cloudflare secret to maxmind license, got %d %s", recWrongKind.Code, recWrongKind.Body.String())
	}

	// 3. 支持通过 Sec-WebSocket-Protocol: ohmynet-ticket.<ticket> 传递票据且不落入 URL query。
	srv := httptest.NewServer(env.mux)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/traffic/ws"

	recT := env.doReq(http.MethodPost, "/api/traffic/ws-ticket", env.viewerTok, "")
	if recT.Code != http.StatusOK {
		t.Fatalf("issue ticket failed: %d", recT.Code)
	}
	var tk traffic.WSTicketResponse
	_ = json.Unmarshal(recT.Body.Bytes(), &tk)

	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient:   srv.Client(),
		HTTPHeader:   http.Header{"Origin": []string{srv.URL}},
		Subprotocols: []string{"ohmynet-ticket." + tk.Ticket},
	})
	if err != nil {
		t.Fatalf("WS connect via Sec-WebSocket-Protocol ticket failed: %v", err)
	}
	_ = conn.Close(websocket.StatusNormalClosure, "done")

	// 4. 单用户并发 WS 连接数上限为 8，第 9 条应返回 429。
	conns := make([]*websocket.Conn, 0, 8)
	defer func() {
		for _, c := range conns {
			_ = c.CloseNow()
		}
	}()
	for i := 0; i < 8; i++ {
		r := env.doReq(http.MethodPost, "/api/traffic/ws-ticket", env.adminTok, "")
		if r.Code != http.StatusOK {
			t.Fatalf("ticket %d failed: %d", i, r.Code)
		}
		var tResp traffic.WSTicketResponse
		_ = json.Unmarshal(r.Body.Bytes(), &tResp)
		c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPClient:   srv.Client(),
			Subprotocols: []string{"ohmynet-ticket." + tResp.Ticket},
			HTTPHeader:   http.Header{"Origin": []string{srv.URL}},
		})
		if err != nil {
			t.Fatalf("conn %d failed: %v", i, err)
		}
		conns = append(conns, c)
	}
	r9 := env.doReq(http.MethodPost, "/api/traffic/ws-ticket", env.adminTok, "")
	var t9 traffic.WSTicketResponse
	_ = json.Unmarshal(r9.Body.Bytes(), &t9)
	_, resp9, err9 := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient:   srv.Client(),
		Subprotocols: []string{"ohmynet-ticket." + t9.Ticket},
		HTTPHeader:   http.Header{"Origin": []string{srv.URL}},
	})
	if err9 == nil || resp9 == nil || resp9.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for 9th concurrent WS conn, got resp=%v err=%v", resp9, err9)
	}

	// 5. 单用户 1 分钟内超过 30 次票据申请应触发 429 限流。
	hit429 := false
	for i := 0; i < 35; i++ {
		r := env.doReq(http.MethodPost, "/api/traffic/ws-ticket", env.viewerTok, "")
		if r.Code == http.StatusTooManyRequests {
			hit429 = true
			break
		}
	}
	if !hit429 {
		t.Fatalf("expected 429 rate limit after >30 ticket requests per minute")
	}
}

// TestStoredUnsafeGeoIPURLWarnsAndMasksOnGET 验证：
// 若数据库中已存有历史不安全 GeoIP URL（含 userinfo 或敏感 query 参数），启动加载时输出告警（不含明文凭据），
// 且 GET /api/traffic/settings 与 GET /api/traffic/status 返回打码后的 URL，绝不泄露明文凭据。
func TestStoredUnsafeGeoIPURLWarnsAndMasksOnGET(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	// 模拟升级前直接写入 _params 的不安全 URL 配置
	legacy := traffic.DefaultSettings(t.TempDir())
	legacy.GeoIPOnlineAPIURL = "https://legacyuser:legacypass@geo.example.com/ip?token=leak999&author=ok"
	legacy.GeoIPCustomCityURL = "https://dl.example.com/city.mmdb?license_key=citysecret888&design=v2"
	if err := settings.Set(env.app, traffic.SettingsKey, legacy); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	warnLogger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	svc2, err := traffic.NewService(traffic.ServiceConfig{
		App:         env.app,
		DataRootDir: t.TempDir(),
		DBPath:      ":memory:",
		UserLookup:  func(string) (string, bool, error) { return "", true, nil },
		Logger:      warnLogger,
		Clock:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc2.Stop()

	// 1. 启动加载日志包含告警且绝不含明文凭据
	logText := logBuf.String()
	if !strings.Contains(logText, "failed safety validation") {
		t.Fatalf("expected safety validation warning in logs, got: %s", logText)
	}
	for _, secretStr := range []string{"legacypass", "leak999", "citysecret888"} {
		if strings.Contains(logText, secretStr) {
			t.Fatalf("plaintext credential %q leaked into warning log: %s", secretStr, logText)
		}
	}

	// 2. GetSettings() 与 Status() 均已打码明文凭据并保留无害参数
	got := svc2.GetSettings()
	rawResp, _ := json.Marshal(got)
	respStr := string(rawResp)
	for _, secretStr := range []string{"legacypass", "leak999", "citysecret888"} {
		if strings.Contains(respStr, secretStr) {
			t.Fatalf("plaintext credential %q leaked into GetSettings response: %s", secretStr, respStr)
		}
	}
	if !strings.Contains(got.GeoIPOnlineAPIURL, "REDACTED") || !strings.Contains(got.GeoIPOnlineAPIURL, "author=ok") {
		t.Fatalf("expected masked online URL keeping benign params, got %q", got.GeoIPOnlineAPIURL)
	}
	if !strings.Contains(got.GeoIPCustomCityURL, "REDACTED") || !strings.Contains(got.GeoIPCustomCityURL, "design=v2") {
		t.Fatalf("expected masked custom city URL keeping benign params, got %q", got.GeoIPCustomCityURL)
	}
	if strings.Contains(got.GeoIPStatus.OnlineAPIURL, "legacypass") || strings.Contains(got.GeoIPStatus.OnlineAPIURL, "leak999") {
		t.Fatalf("plaintext credential leaked in geoip_status.online_api_url: %q", got.GeoIPStatus.OnlineAPIURL)
	}
}

func TestFindSecretReferencesBlocksMaxMindLicenseDeletion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	env.secretSvc.RegisterRefCheckerForTest(env.trafficSvc.FindSecretReferences)

	sec, err := env.secretSvc.Create(ctx, env.adminID, "127.0.0.1", secret.CreateInput{
		Name:  "maxmind-license-test",
		Kind:  secret.KindMaxMind,
		Value: "test-maxmind-license-key-value",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 未引用前应返回空列表
	refs, err := env.trafficSvc.FindSecretReferences(ctx, sec.ID)
	if err != nil {
		t.Fatalf("FindSecretReferences before bind failed: %v", err)
	}
	if len(refs) != 0 {
		t.Fatalf("expected 0 refs before bind, got %v", refs)
	}

	// 绑定到 geoip_maxmind_license_secret
	cur := env.trafficSvc.GetSettings().Settings
	cur.GeoIPMaxMindLicenseSecret = sec.ID
	if _, err := env.trafficSvc.UpdateSettings(ctx, env.adminID, "127.0.0.1", cur); err != nil {
		t.Fatalf("UpdateSettings bind maxmind secret failed: %v", err)
	}

	refs, err = env.trafficSvc.FindSecretReferences(ctx, sec.ID)
	if err != nil {
		t.Fatalf("FindSecretReferences after bind failed: %v", err)
	}
	if len(refs) != 1 || refs[0] != "traffic_settings:geoip_maxmind_license_secret" {
		t.Fatalf("unexpected refs after bind: %v", refs)
	}

	// 密钥删除必须被 ErrInUse 拦截
	delErr := env.secretSvc.Delete(ctx, env.adminID, "127.0.0.1", sec.ID)
	if !errors.Is(delErr, secret.ErrInUse) {
		t.Fatalf("expected secret.ErrInUse when deleting referenced maxmind secret, got: %v", delErr)
	}
	if !strings.Contains(delErr.Error(), "traffic_settings:geoip_maxmind_license_secret") {
		t.Fatalf("expected reference name in ErrInUse error, got: %v", delErr)
	}

	// 解除引用后删除成功
	cur.GeoIPMaxMindLicenseSecret = ""
	if _, err := env.trafficSvc.UpdateSettings(ctx, env.adminID, "127.0.0.1", cur); err != nil {
		t.Fatalf("UpdateSettings clear maxmind secret failed: %v", err)
	}
	refs, err = env.trafficSvc.FindSecretReferences(ctx, sec.ID)
	if err != nil || len(refs) != 0 {
		t.Fatalf("expected 0 refs after clear, got refs=%v err=%v", refs, err)
	}
	if err := env.secretSvc.Delete(ctx, env.adminID, "127.0.0.1", sec.ID); err != nil {
		t.Fatalf("expected Delete to succeed after clearing reference, got: %v", err)
	}
}

func TestWSBroadcastDeduplicationAndCleanDrainOnStop(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	srv := httptest.NewServer(env.mux)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/traffic/ws"

	readStatsFrame := func(c *websocket.Conn) traffic.WSMessage {
		t.Helper()
		rCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_, data, err := c.Read(rCtx)
		if err != nil {
			t.Fatalf("read ws frame failed: %v", err)
		}
		var msg traffic.WSMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			t.Fatalf("unmarshal ws frame failed: %v", err)
		}
		if msg.Type != "stats" || msg.Data == nil {
			t.Fatalf("expected stats frame with data, got %+v", msg)
		}
		return msg
	}

	// 建立 5 条 WS 连接：前 4 条共享默认订阅视图，第 5 条订阅带 trend 的不同视图。
	const totalClients = 5
	conns := make([]*websocket.Conn, 0, totalClients)
	defer func() {
		for _, c := range conns {
			_ = c.CloseNow()
		}
	}()

	for i := 0; i < totalClients; i++ {
		r := env.doReq(http.MethodPost, "/api/traffic/ws-ticket", env.adminTok, "")
		if r.Code != http.StatusOK {
			t.Fatalf("issue ticket %d failed: %d", i, r.Code)
		}
		var tk traffic.WSTicketResponse
		_ = json.Unmarshal(r.Body.Bytes(), &tk)
		c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPClient:   srv.Client(),
			HTTPHeader:   http.Header{"Origin": []string{srv.URL}},
			Subprotocols: []string{"ohmynet-ticket." + tk.Ticket},
		})
		if err != nil {
			t.Fatalf("dial ws client %d failed: %v", i, err)
		}
		conns = append(conns, c)
		// 读取连接建立后的首帧快照，确保客户端已完成登记
		_ = readStatsFrame(c)
	}

	// 第 5 条客户端切换到带趋势图的独立订阅视图
	subPayload := `{"type":"subscribe","includeTrend":true,"trendMinutes":60,"trendBucketMinutes":5}`
	if err := conns[4].Write(ctx, websocket.MessageText, []byte(subPayload)); err != nil {
		t.Fatalf("write subscribe message failed: %v", err)
	}
	_ = readStatsFrame(conns[4])

	// 写入一条实时流量增量并推进时钟超过广播节流间隔（1s）
	env.trafficSvc.Realtime().RecordTraffic(env.instID, realtime.TrafficMeta{
		Domain: "dedup.example.com", IP: "198.51.100.10", SourceIP: "192.0.2.20",
		Chains: []string{"NodeUS", "Proxy"}, Rule: "MATCH",
		Upload: 1234, Download: 5678,
	}, 1, now.Add(2*time.Second).UnixMilli())
	env.setNow(now.Add(2 * time.Second))

	// 触发单次广播：5 条客户端应去重为 2 组查询/序列化，并全部收到最新流量快照
	env.trafficSvc.WS().NotifyTrafficUpdate(env.instID)

	for i, c := range conns {
		msg := readStatsFrame(c)
		if msg.Data.TotalUpload != 1234 || msg.Data.TotalDownload != 5678 {
			t.Fatalf("client %d expected upload=1234 download=5678, got %d/%d", i, msg.Data.TotalUpload, msg.Data.TotalDownload)
		}
		if i < 4 && len(msg.Data.TrendStats) != 0 {
			t.Fatalf("client %d (default view) unexpectedly got trend stats: %d", i, len(msg.Data.TrendStats))
		}
		if i == 4 && len(msg.Data.TrendStats) == 0 {
			t.Fatalf("client 4 (trend view) expected non-empty trend stats")
		}
	}

	runs, groups, pushed := env.trafficSvc.WS().BroadcastMetrics()
	if runs != 1 || groups != 2 || pushed != totalClients {
		t.Fatalf("expected deduplicated broadcast metrics runs=1 groups=2 pushed=%d, got runs=%d groups=%d pushed=%d",
			totalClients, runs, groups, pushed)
	}

	// 验证高频并发 NotifyTrafficUpdate 与 Service.Stop() 并发执行时，broadcastWG 干净排空、不发生 closed-DB 竞态。
	stopTrigger := make(chan struct{})
	var stormWG sync.WaitGroup
	stormWG.Add(1)
	go func() {
		defer stormWG.Done()
		step := 3 * time.Second
		for i := 0; i < 40; i++ {
			select {
			case <-stopTrigger:
				return
			default:
				step += 2 * time.Second
				env.setNow(now.Add(step))
				env.trafficSvc.WS().NotifyTrafficUpdate(env.instID)
				time.Sleep(1 * time.Millisecond)
			}
		}
	}()

	time.Sleep(15 * time.Millisecond)
	env.trafficSvc.Stop()
	close(stopTrigger)
	stormWG.Wait()

	if got := env.trafficSvc.WS().ClientCount(); got != 0 {
		t.Fatalf("expected 0 WS clients after Stop(), got %d", got)
	}
}

// TestWSConcurrentSlotReservationPreventsAcceptRace 确定性回归验证 WS 并发连接上限竞态：
// 第 8 条连接在 websocket.Accept 已返回 101 但尚未登记进 clients 时（通过 afterAcceptHook 暂停），
// 第 9 条并发握手必须立即被预占槽位拦截并返回 HTTP 429，且第 8 条关闭后槽位能正常释放。
func TestWSConcurrentSlotReservationPreventsAcceptRace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	srv := httptest.NewServer(env.mux)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/traffic/ws"

	dialOne := func() (*websocket.Conn, *http.Response, error) {
		r := env.doReq(http.MethodPost, "/api/traffic/ws-ticket", env.adminTok, "")
		if r.Code != http.StatusOK {
			t.Fatalf("issue ticket failed: %d %s", r.Code, r.Body.String())
		}
		var tResp traffic.WSTicketResponse
		if err := json.Unmarshal(r.Body.Bytes(), &tResp); err != nil {
			t.Fatalf("decode ticket: %v", err)
		}
		return websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPClient:   srv.Client(),
			Subprotocols: []string{"ohmynet-ticket." + tResp.Ticket},
			HTTPHeader:   http.Header{"Origin": []string{srv.URL}},
		})
	}

	conns := make([]*websocket.Conn, 0, 8)
	defer func() {
		for _, c := range conns {
			_ = c.CloseNow()
		}
	}()

	// 先建立前 7 条正常连接。
	for i := 0; i < 7; i++ {
		c, _, err := dialOne()
		if err != nil {
			t.Fatalf("conn %d dial failed: %v", i+1, err)
		}
		conns = append(conns, c)
	}

	// 阻塞第 8 条连接在 websocket.Accept 之后、登记 clients 之前。
	hookEntered := make(chan struct{})
	releaseHook := make(chan struct{})
	var hookOnce sync.Once
	env.trafficSvc.WS().GuardForTest().SetAfterAcceptHookForTest(func(_ string) {
		hookOnce.Do(func() {
			close(hookEntered)
			<-releaseHook
		})
	})
	defer env.trafficSvc.WS().GuardForTest().SetAfterAcceptHookForTest(nil)

	c8, _, err := dialOne()
	if err != nil {
		close(releaseHook)
		t.Fatalf("conn 8 dial failed: %v", err)
	}
	conns = append(conns, c8)

	select {
	case <-hookEntered:
	case <-time.After(3 * time.Second):
		close(releaseHook)
		t.Fatal("timed out waiting for conn 8 to enter afterAcceptHook")
	}

	// 第 8 条尚未进入 clients，此时发起第 9 条连接必须立即收到 HTTP 429，而非短暂 101。
	c9, resp9, err9 := dialOne()
	if c9 != nil {
		_ = c9.CloseNow()
	}
	if err9 == nil || resp9 == nil || resp9.StatusCode != http.StatusTooManyRequests {
		close(releaseHook)
		t.Fatalf("expected HTTP 429 for 9th WS while 8th is in Accept->register window, got resp=%v err=%v", resp9, err9)
	}

	// 放行第 8 条并确认其顺利登记；随后关闭第 8 条，验证释放后可再建立新连接（无槽位泄漏）。
	close(releaseHook)
	env.trafficSvc.WS().GuardForTest().SetAfterAcceptHookForTest(nil)
	deadline := time.Now().Add(3 * time.Second)
	for env.trafficSvc.WS().ClientCount() < 8 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := env.trafficSvc.WS().ClientCount(); got != 8 {
		t.Fatalf("expected 8 registered WS clients, got %d", got)
	}

	_ = c8.Close(websocket.StatusNormalClosure, "bye")
	conns = conns[:7]
	deadline = time.Now().Add(3 * time.Second)
	for env.trafficSvc.WS().ClientCount() >= 8 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	cReplacement, _, err := dialOne()
	if err != nil {
		t.Fatalf("expected replacement WS conn after releasing slot, got err=%v", err)
	}
	conns = append(conns, cReplacement)
}

func TestTrafficRequiresDeviceIPIndexReaderForStartAndDeviceTop(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	// 1. DeviceIPIndexReader 未配置时，Start 与 GetTopStored(dimension="device") 均必须返回 ErrDependencyMissing。
	env.trafficSvc.SetDeviceIPIndexReader(nil)
	if err := env.trafficSvc.Start(ctx); !errors.Is(err, traffic.ErrDependencyMissing) {
		t.Fatalf("expected Start without DeviceIPIndexReader to return ErrDependencyMissing, got %v", err)
	}
	if _, err := env.trafficSvc.GetTopStored(ctx, env.instID, "device", nil, nil, 10); !errors.Is(err, traffic.ErrDependencyMissing) {
		t.Fatalf("expected GetTopStored(device) without DeviceIPIndexReader to return ErrDependencyMissing, got %v", err)
	}

	// 2. 注入最小设备 IP 索引桩后，Start 与 GetTopStored(dimension="device") 均正常返回 nil 错误。
	env.trafficSvc.SetDeviceIPIndexReader(func(context.Context) (map[string]traffic.DeviceIPSummary, error) {
		return map[string]traffic.DeviceIPSummary{}, nil
	})
	if err := env.trafficSvc.Start(ctx); err != nil {
		t.Fatalf("expected Start with DeviceIPIndexReader to succeed, got %v", err)
	}
	if _, err := env.trafficSvc.GetTopStored(ctx, env.instID, "device", nil, nil, 10); err != nil {
		t.Fatalf("expected GetTopStored(device) with DeviceIPIndexReader to succeed, got %v", err)
	}

	// 3. 空库（零 mihomo 实例，instanceRef="" 早退路径）也必须在 ResolveInstance 前先校验维度合法性与 DeviceIPIndexReader 必需依赖。
	emptyRoot := t.TempDir()
	emptyApp := pbtest.NewAppAt(t, filepath.Join(emptyRoot, "pb_data"))
	emptyNetMgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("192.168.1.10"),
	})
	emptyAudit := audit.NewService(emptyApp, nil)
	emptyMihomo, err := mihomo.NewService(mihomo.ServiceConfig{
		App:    emptyApp,
		NetMgr: emptyNetMgr,
		Audit:  emptyAudit,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(emptyMihomo.Stop)
	emptyTraffic, err := traffic.NewService(traffic.ServiceConfig{
		App:         emptyApp,
		DataRootDir: emptyRoot,
		Mihomo:      emptyMihomo,
		NetMgr:      emptyNetMgr,
		Audit:       emptyAudit,
		UserLookup:  func(string) (string, bool, error) { return "", true, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(emptyTraffic.Stop)

	if _, err := emptyTraffic.GetTopStored(ctx, "", "invalid_dim", nil, nil, 10); err == nil || !strings.Contains(err.Error(), "unsupported traffic top dimension") {
		t.Errorf("expected GetTopStored on empty store with invalid dimension to return error, got %v", err)
	}
	if _, err := emptyTraffic.GetTopStored(ctx, "", "device", nil, nil, 10); !errors.Is(err, traffic.ErrDependencyMissing) {
		t.Fatalf("expected GetTopStored(device) on empty store without DeviceIPIndexReader to return ErrDependencyMissing, got %v", err)
	}
	emptyTraffic.SetDeviceIPIndexReader(func(context.Context) (map[string]traffic.DeviceIPSummary, error) {
		return map[string]traffic.DeviceIPSummary{}, nil
	})
	emptyRes, err := emptyTraffic.GetTopStored(ctx, "", "device", nil, nil, 10)
	if err != nil {
		t.Fatalf("expected GetTopStored(device) on empty store with DeviceIPIndexReader to return empty result, got err=%v", err)
	}
	if emptyRes == nil || emptyRes.Dimension != "device" || len(emptyRes.Items) != 0 {
		t.Fatalf("unexpected empty store result: %+v", emptyRes)
	}
}

func TestWebSocketStatsEnvelopeEchoAndRetentionBucket(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)

	win1Start := time.Date(2026, 12, 19, 7, 0, 0, 0, time.UTC)
	win1End := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	win2Start := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	win2End := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	pastRetentionStart := now.Add(-10 * 24 * time.Hour).Truncate(time.Hour)
	pastRetentionEnd := pastRetentionStart.Add(6 * time.Hour)

	if err := env.trafficSvc.Writer().WriteTrafficBatch(ctx, env.instID, []writer.TrafficUpdate{
		{
			Domain:      "win1.example.com",
			IP:          "198.51.100.11",
			Chain:       "DIRECT",
			Chains:      []string{"DIRECT"},
			Rule:        "MATCH",
			Upload:      1,
			Download:    11,
			TimestampMS: win1Start.Add(15 * time.Minute).UnixMilli(),
		},
		{
			Domain:      "win2.example.com",
			IP:          "198.51.100.22",
			Chain:       "DIRECT",
			Chains:      []string{"DIRECT"},
			Rule:        "MATCH",
			Upload:      2,
			Download:    22,
			TimestampMS: win2Start.Add(15 * time.Minute).UnixMilli(),
		},
		{
			Domain:      "archive.example.com",
			IP:          "203.0.113.60",
			Chain:       "DIRECT",
			Chains:      []string{"DIRECT"},
			Rule:        "MATCH",
			Upload:      5,
			Download:    55,
			TimestampMS: pastRetentionStart.Add(10 * time.Minute).UnixMilli(),
		},
	}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(env.mux)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/traffic/ws"

	dialClient := func() *websocket.Conn {
		t.Helper()
		r := env.doReq(http.MethodPost, "/api/traffic/ws-ticket", env.adminTok, "")
		if r.Code != http.StatusOK {
			t.Fatalf("issue ticket failed: %d %s", r.Code, r.Body.String())
		}
		var tk traffic.WSTicketResponse
		if err := json.Unmarshal(r.Body.Bytes(), &tk); err != nil {
			t.Fatal(err)
		}
		c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPClient:   srv.Client(),
			HTTPHeader:   http.Header{"Origin": []string{srv.URL}},
			Subprotocols: []string{"ohmynet-ticket." + tk.Ticket},
		})
		if err != nil {
			t.Fatalf("dial ws failed: %v", err)
		}
		return c
	}

	readRawAndTyped := func(c *websocket.Conn) (map[string]any, traffic.WSMessage) {
		t.Helper()
		rCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_, raw, err := c.Read(rCtx)
		if err != nil {
			t.Fatalf("read ws frame failed: %v", err)
		}
		var rawMap map[string]any
		if err := json.Unmarshal(raw, &rawMap); err != nil {
			t.Fatalf("unmarshal raw frame: %v", err)
		}
		var msg traffic.WSMessage
		if err := json.Unmarshal(raw, &msg); err != nil {
			t.Fatalf("unmarshal typed frame: %v", err)
		}
		return rawMap, msg
	}

	c1 := dialClient()
	defer c1.CloseNow()

	// 1. 首条未绑定快照必须省略 start/end 与 trend* 回显字段。
	rawInit, initMsg := readRawAndTyped(c1)
	if initMsg.Type != "stats" || initMsg.Instance != env.instID {
		t.Fatalf("unexpected initial stats frame: %+v", initMsg)
	}
	for _, k := range []string{"start", "end", "trendMinutes", "trendBucketMinutes", "tzOffsetMinutes"} {
		if _, exists := rawInit[k]; exists {
			t.Fatalf("unbound initial frame must omit %q, got raw=%v", k, rawInit)
		}
	}

	// 2. 有界窗口 1（07:00-08:00）：准确回显 UTC start/end，totalDownload=11，无趋势回显。
	subWin1, _ := json.Marshal(map[string]any{
		"type":           "subscribe",
		"instance":       env.instID,
		"start":          win1Start.Format(time.RFC3339),
		"end":            win1End.Format(time.RFC3339),
		"includeSummary": true,
		"includeTrend":   false,
	})
	if err := c1.Write(ctx, websocket.MessageText, subWin1); err != nil {
		t.Fatal(err)
	}
	rawW1, msgW1 := readRawAndTyped(c1)
	if msgW1.Data == nil || msgW1.Data.TotalDownload != 11 {
		t.Fatalf("window 1 expected totalDownload=11, got %+v", msgW1.Data)
	}
	if rawW1["start"] != win1Start.Format(time.RFC3339Nano) || rawW1["end"] != win1End.Format(time.RFC3339Nano) {
		t.Fatalf("window 1 expected echoed start/end %s..%s, got %v..%v",
			win1Start.Format(time.RFC3339Nano), win1End.Format(time.RFC3339Nano), rawW1["start"], rawW1["end"])
	}
	for _, k := range []string{"trendMinutes", "trendBucketMinutes", "tzOffsetMinutes"} {
		if _, exists := rawW1[k]; exists {
			t.Fatalf("non-trend frame must omit %q, got %v", k, rawW1)
		}
	}

	// 3. 切到窗口 2（08:00-09:00）：准确回显新窗口 start/end 且 totalDownload=22。
	now = now.Add(time.Second)
	env.setNow(now)
	subWin2, _ := json.Marshal(map[string]any{
		"type":           "subscribe",
		"instance":       env.instID,
		"start":          win2Start.Format(time.RFC3339),
		"end":            win2End.Format(time.RFC3339),
		"includeSummary": true,
		"includeTrend":   false,
	})
	if err := c1.Write(ctx, websocket.MessageText, subWin2); err != nil {
		t.Fatal(err)
	}
	rawW2, msgW2 := readRawAndTyped(c1)
	if msgW2.Data == nil || msgW2.Data.TotalDownload != 22 {
		t.Fatalf("window 2 expected totalDownload=22, got %+v", msgW2.Data)
	}
	if rawW2["start"] != win2Start.Format(time.RFC3339Nano) || rawW2["end"] != win2End.Format(time.RFC3339Nano) {
		t.Fatalf("window 2 expected echoed start/end, got %v..%v", rawW2["start"], rawW2["end"])
	}

	// 4. 越过分钟保留期的 10 分钟趋势（含 UTC tzOffsetMinutes=0）：
	// 信封必须回显请求桶 10 与显式 0，数据点必须带有效升桶 bucketMinutes=60。
	now = now.Add(time.Second)
	env.setNow(now)
	subRetention, _ := json.Marshal(map[string]any{
		"type":               "subscribe",
		"instance":           env.instID,
		"start":              pastRetentionStart.Format(time.RFC3339),
		"end":                pastRetentionEnd.Format(time.RFC3339),
		"includeSummary":     true,
		"includeTrend":       true,
		"trendMinutes":       360,
		"trendBucketMinutes": 10,
		"tzOffsetMinutes":    0,
	})
	if err := c1.Write(ctx, websocket.MessageText, subRetention); err != nil {
		t.Fatal(err)
	}
	rawRet, msgRet := readRawAndTyped(c1)
	if rawRet["trendMinutes"] != float64(360) || rawRet["trendBucketMinutes"] != float64(10) {
		t.Fatalf("expected requested trendMinutes=360 trendBucketMinutes=10, got %v", rawRet)
	}
	tzVal, tzExists := rawRet["tzOffsetMinutes"]
	if !tzExists || tzVal != float64(0) {
		t.Fatalf("expected explicit tzOffsetMinutes=0 in JSON, got exists=%v val=%v", tzExists, tzVal)
	}
	if msgRet.Data == nil || len(msgRet.Data.TrendStats) == 0 {
		t.Fatalf("expected upgraded trend points, got %+v", msgRet.Data)
	}
	for _, pt := range msgRet.Data.TrendStats {
		if pt.BucketMinutes != 60 {
			t.Fatalf("expected effective bucketMinutes=60 on upgraded point, got %+v", pt)
		}
	}

	// 5. 空趋势窗口（无数据点但趋势查询成功）：仍须回显三项趋势元数据。
	now = now.Add(time.Second)
	env.setNow(now)
	emptyStart := time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC)
	emptyEnd := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	subEmpty, _ := json.Marshal(map[string]any{
		"type":               "subscribe",
		"instance":           env.instID,
		"start":              emptyStart.Format(time.RFC3339),
		"end":                emptyEnd.Format(time.RFC3339),
		"includeSummary":     true,
		"includeTrend":       true,
		"trendMinutes":       60,
		"trendBucketMinutes": 5,
		"tzOffsetMinutes":    0,
	})
	if err := c1.Write(ctx, websocket.MessageText, subEmpty); err != nil {
		t.Fatal(err)
	}
	rawEmpty, msgEmpty := readRawAndTyped(c1)
	if rawEmpty["trendMinutes"] != float64(60) || rawEmpty["trendBucketMinutes"] != float64(5) {
		t.Fatalf("empty trend window must still echo trend metadata, got %v", rawEmpty)
	}
	if v, ok := rawEmpty["tzOffsetMinutes"]; !ok || v != float64(0) {
		t.Fatalf("empty trend window must still echo tzOffsetMinutes=0, got ok=%v v=%v", ok, v)
	}
	if msgEmpty.Data != nil && len(msgEmpty.Data.TrendStats) != 0 {
		t.Fatalf("expected 0 points for empty window, got %d", len(msgEmpty.Data.TrendStats))
	}

	// 6. 同订阅广播去重不退化：2 条相同 1440 日桶 + 1 条 10 分钟桶 -> groups == 2。
	c2 := dialClient()
	defer c2.CloseNow()
	c3 := dialClient()
	defer c3.CloseNow()
	_, _ = readRawAndTyped(c2)
	_, _ = readRawAndTyped(c3)

	now = now.Add(2 * time.Second)
	env.setNow(now)
	dayStart := now.Add(-7 * 24 * time.Hour).Truncate(time.Minute)
	dayEnd := now.Truncate(time.Minute)
	subDay, _ := json.Marshal(map[string]any{
		"type":               "subscribe",
		"instance":           env.instID,
		"start":              dayStart.Format(time.RFC3339),
		"end":                dayEnd.Format(time.RFC3339),
		"includeSummary":     true,
		"includeTrend":       true,
		"trendMinutes":       10080,
		"trendBucketMinutes": 1440,
		"tzOffsetMinutes":    0,
	})
	subMin, _ := json.Marshal(map[string]any{
		"type":               "subscribe",
		"instance":           env.instID,
		"start":              dayStart.Format(time.RFC3339),
		"end":                dayEnd.Format(time.RFC3339),
		"includeSummary":     true,
		"includeTrend":       true,
		"trendMinutes":       10080,
		"trendBucketMinutes": 10,
		"tzOffsetMinutes":    0,
	})
	for _, pair := range []struct {
		c   *websocket.Conn
		sub []byte
	}{
		{c1, subDay},
		{c2, subDay},
		{c3, subMin},
	} {
		if err := pair.c.Write(ctx, websocket.MessageText, pair.sub); err != nil {
			t.Fatal(err)
		}
		_, _ = readRawAndTyped(pair.c)
	}

	now = now.Add(2 * time.Second)
	env.setNow(now)
	env.trafficSvc.WS().NotifyTrafficUpdate(env.instID)

	rawD1, _ := readRawAndTyped(c1)
	rawD2, _ := readRawAndTyped(c2)
	rawM3, _ := readRawAndTyped(c3)
	if rawD1["trendBucketMinutes"] != float64(1440) || rawD2["trendBucketMinutes"] != float64(1440) || rawM3["trendBucketMinutes"] != float64(10) {
		t.Fatalf("unexpected broadcast echoed buckets: d1=%v d2=%v m3=%v",
			rawD1["trendBucketMinutes"], rawD2["trendBucketMinutes"], rawM3["trendBucketMinutes"])
	}
	runs, groups, pushed := env.trafficSvc.WS().BroadcastMetrics()
	if runs != 1 || groups != 2 || pushed != 3 {
		t.Fatalf("expected broadcast dedup runs=1 groups=2 pushed=3, got runs=%d groups=%d pushed=%d", runs, groups, pushed)
	}
}
