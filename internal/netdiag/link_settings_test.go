package netdiag_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/router"
)

func TestLinkSettingsDefaultsValidationAndBackwardCompat(t *testing.T) {
	def := netdiag.DefaultSettings()
	if def.Link == nil {
		t.Fatal("DefaultSettings().Link must be non-nil")
	}
	if def.Link.Enabled {
		t.Fatal("link probe must be disabled by default (D12)")
	}
	if def.Link.ProxyURL != "" {
		t.Fatalf("default proxy_url must be empty, got %q", def.Link.ProxyURL)
	}
	if def.Link.WindowRounds != netdiag.DefaultLinkWindowRounds {
		t.Fatalf("default window_rounds = %d, want %d", def.Link.WindowRounds, netdiag.DefaultLinkWindowRounds)
	}
	if !def.Link.Notify {
		t.Fatal("default link.notify must be true")
	}

	// 合法与非法 LinkSettings 校验（A3 #2：禁止 localhost / 非回环 / userinfo / path / query / fragment）
	validCases := []netdiag.LinkSettings{
		{Enabled: false, ProxyURL: "", WindowRounds: 6, Notify: true},
		{Enabled: true, ProxyURL: "http://127.0.0.1:7890", WindowRounds: 3, Notify: false},
		{Enabled: true, ProxyURL: "socks5://127.0.0.1:7891", WindowRounds: 20, Notify: true},
		{Enabled: true, ProxyURL: "http://[::1]:7890", WindowRounds: 10, Notify: true},
	}
	for _, tc := range validCases {
		in := netdiag.DefaultSettings()
		cp := tc
		in.Link = &cp
		got, _, err := netdiag.ValidateAndNormalizeSettings(in)
		if err != nil {
			t.Fatalf("expected valid settings %+v, got err: %v", tc, err)
		}
		if got.Link.ProxyURL != tc.ProxyURL || got.Link.WindowRounds != tc.WindowRounds || got.Link.Enabled != tc.Enabled || got.Link.Notify != tc.Notify {
			t.Fatalf("normalized link mismatch: got %+v, want %+v", got.Link, tc)
		}
	}

	invalidCases := []struct {
		name string
		cfg  netdiag.LinkSettings
	}{
		{"window_too_small", netdiag.LinkSettings{WindowRounds: 2}},
		{"window_zero", netdiag.LinkSettings{WindowRounds: 0}},
		{"window_too_large", netdiag.LinkSettings{WindowRounds: 21}},
		{"localhost_rejected", netdiag.LinkSettings{ProxyURL: "http://localhost:7890", WindowRounds: 6}},
		{"private_lan_rejected", netdiag.LinkSettings{ProxyURL: "http://192.168.1.2:7890", WindowRounds: 6}},
		{"public_ip_rejected", netdiag.LinkSettings{ProxyURL: "http://198.51.100.10:7890", WindowRounds: 6}},
		{"https_scheme_rejected", netdiag.LinkSettings{ProxyURL: "https://127.0.0.1:7890", WindowRounds: 6}},
		{"userinfo_rejected", netdiag.LinkSettings{ProxyURL: "http://user:pass@127.0.0.1:7890", WindowRounds: 6}},
		{"path_rejected", netdiag.LinkSettings{ProxyURL: "http://127.0.0.1:7890/path", WindowRounds: 6}},
		{"query_rejected", netdiag.LinkSettings{ProxyURL: "http://127.0.0.1:7890?a=1", WindowRounds: 6}},
		{"fragment_rejected", netdiag.LinkSettings{ProxyURL: "http://127.0.0.1:7890#frag", WindowRounds: 6}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			in := netdiag.DefaultSettings()
			cp := tc.cfg
			in.Link = &cp
			if _, _, err := netdiag.ValidateAndNormalizeSettings(in); err == nil {
				t.Fatalf("expected invalid settings for %s (%+v), got nil", tc.name, tc.cfg)
			}
		})
	}

	// 旧版存储不含 link 字段时 LoadSettings 应自动补齐默认值，且省略 link 的 UpdateSettings 不覆盖已有 link 配置。
	app := newTestApp(t)

	legacy := map[string]any{
		"echo_sources_v4":  []string{"https://a.example.com", "https://b.example.com", "https://c.example.com"},
		"echo_sources_v6":  []string{"https://a.example.com", "https://b.example.com"},
		"dns_upstreams":    []string{"203.0.113.53"},
		"interval_minutes": 25,
	}
	if err := settings.Set(app, netdiag.SettingsKey, legacy); err != nil {
		t.Fatal(err)
	}
	loaded, _, err := netdiag.LoadSettings(app)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Link == nil || loaded.Link.Enabled || loaded.Link.WindowRounds != 6 || !loaded.Link.Notify || loaded.Link.ProxyURL != "" {
		t.Fatalf("legacy LoadSettings did not apply default LinkSettings: %+v", loaded.Link)
	}

	auditSvc := audit.NewService(app, nil)
	svc := netdiag.NewService(netdiag.ServiceConfig{
		App:    app,
		NetMgr: netx.NewManager(netx.Config{}),
		Audit:  auditSvc,
	})
	withLink := loaded
	withLink.Link = &netdiag.LinkSettings{
		Enabled:      true,
		ProxyURL:     "http://127.0.0.1:17890",
		WindowRounds: 10,
		Notify:       false,
	}
	if _, _, err := svc.UpdateSettings(context.Background(), "admin1", "127.0.0.1", withLink); err != nil {
		t.Fatalf("UpdateSettings with link: %v", err)
	}
	withoutLink := loaded
	withoutLink.IntervalMinutes = 40
	withoutLink.Link = nil
	saved, _, err := svc.UpdateSettings(context.Background(), "admin1", "127.0.0.1", withoutLink)
	if err != nil {
		t.Fatalf("UpdateSettings without link: %v", err)
	}
	if saved.Link == nil || !saved.Link.Enabled || saved.Link.ProxyURL != "http://127.0.0.1:17890" || saved.Link.WindowRounds != 10 || saved.Link.Notify {
		t.Fatalf("UpdateSettings without link should preserve existing Link settings, got %+v", saved.Link)
	}

	// 验证 HTTP GET /api/netdiag/settings 对非管理员隐藏 link.proxy_url（A3 #2），且管理员可见。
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

	getSettings := func(token string) netdiag.Settings {
		req := httptest.NewRequest(http.MethodGet, "/api/netdiag/settings", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /api/netdiag/settings status=%d body=%s", w.Code, w.Body.String())
		}
		var out struct {
			Settings netdiag.Settings `json:"settings"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Settings
	}

	adminCfg := getSettings(adminRes.Token)
	if adminCfg.Link == nil || adminCfg.Link.ProxyURL != "http://127.0.0.1:17890" {
		t.Fatalf("admin should see link.proxy_url, got %+v", adminCfg.Link)
	}
	viewerCfg := getSettings(viewerToken)
	if viewerCfg.Link == nil || viewerCfg.Link.ProxyURL != "" {
		t.Fatalf("viewer must NOT see link.proxy_url (A3 #2), got %+v", viewerCfg.Link)
	}

	// 验证审计日志不记录 proxy_url 明文（包括端口号）。
	auditCol, err := app.FindCollectionByNameOrId(collections.CollectionAuditLogs)
	if err != nil {
		t.Fatal(err)
	}
	var auditRecs []*core.Record
	if err := app.RecordQuery(auditCol).All(&auditRecs); err != nil {
		t.Fatal(err)
	}
	for _, rec := range auditRecs {
		if strings.Contains(rec.GetString("detail"), "17890") {
			t.Fatalf("audit_logs must not log link proxy_url port, got detail=%s", rec.GetString("detail"))
		}
	}
}
