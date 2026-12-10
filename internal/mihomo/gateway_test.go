package mihomo_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

func TestGatewayReadOnlyEndpointsCacheSanitizationAndRBAC(t *testing.T) {
	const wantSecret = "gw-secret-token-xyz"
	var (
		mu            sync.Mutex
		methods       []string
		proxiesHits   atomic.Int32
		rulesHits     atomic.Int32
		providersHits atomic.Int32
	)

	fakeCtrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()

		if r.Header.Get("Authorization") != "Bearer "+wantSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/proxies":
			proxiesHits.Add(1)
			_, _ = w.Write([]byte(`{
				"proxies": {
					"PROXY": {
						"alive": true,
						"name": "PROXY",
						"type": "Selector",
						"now": "NodeUS",
						"all": ["NodeUS", "DIRECT"],
						"history": [{"time": "2026-12-10T01:00:00Z", "delay": 42}],
						"secret": "MUST_NOT_LEAK",
						"config_path": "/etc/mihomo/config.yaml"
					}
				}
			}`))
		case "/rules":
			rulesHits.Add(1)
			_, _ = w.Write([]byte(`{
				"rules": [
					{
						"type": "DomainSuffix",
						"payload": "example.com",
						"proxy": "PROXY",
						"size": 12,
						"secret": "MUST_NOT_LEAK_RULE"
					}
				]
			}`))
		case "/providers/proxies":
			providersHits.Add(1)
			_, _ = w.Write([]byte(`{
				"providers": {
					"sub1": {
						"name": "sub1",
						"type": "Proxy",
						"vehicleType": "HTTP",
						"path": "/vol1/1000/secret-provider-path.yaml",
						"url": "https://sub.example.com/download?token=LEAKED_SUB_TOKEN",
						"subscriptionInfo": {"Upload": 1, "Download": 2},
						"proxies": [
							{
								"alive": true,
								"name": "NodeUS",
								"type": "Shadowsocks",
								"history": [{"time": "2026-12-10T01:00:00Z", "delay": 35}],
								"password": "LEAKED_NODE_PASSWORD"
							}
						]
					}
				}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fakeCtrl.Close()

	rootDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: rootDir + "/pb_data"})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{DataRootDir: rootDir, UseExplicitEnv: true})
	if err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, mk, nil)
	if err != nil {
		t.Fatal(err)
	}
	secMeta, err := secSvc.Create(context.Background(), "admin", "127.0.0.1", secret.CreateInput{
		Name:  "gw-mihomo-sec",
		Kind:  secret.KindMihomo,
		Value: wantSecret,
	})
	if err != nil {
		t.Fatal(err)
	}

	var nowMu sync.Mutex
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	svc, err := mihomo.NewService(mihomo.ServiceConfig{
		App:             app,
		NetMgr:          netMgr,
		Secrets:         secSvc,
		GatewayCacheTTL: 10 * time.Second,
		GatewayNow:      nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	inst, err := svc.CreateInstance(context.Background(), "admin", "127.0.0.1", mihomo.InstanceInput{
		Name:          "home",
		ControllerURL: fakeCtrl.URL,
		Secret:        mihomo.StringOpt(secMeta.ID),
		ConfigPath:    mihomo.StringOpt("/etc/mihomo/private.yaml"),
	})
	if err != nil {
		t.Fatal(err)
	}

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

	usersCol, _ := app.FindCollectionByNameOrId(migrations.CollectionUsers)
	viewer := core.NewRecord(usersCol)
	viewer.SetEmail("viewer@example.com")
	viewer.SetPassword("StrongPass123!")
	viewer.Set("role", "viewer")
	if err := app.Save(viewer); err != nil {
		t.Fatal(err)
	}
	viewerTok, err := viewer.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	doGet := func(path, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. 未登录返回 401
	if rec := doGet("/api/mihomo/instances/"+inst.ID+"/gateway/proxies", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}

	// 2. viewer 可读取三个 gateway 接口，且脱敏剥离 secret / path / url / password 等敏感字段
	for _, tc := range []struct {
		path   string
		expect string
	}{
		{"/api/mihomo/instances/" + inst.ID + "/gateway/proxies", "NodeUS"},
		{"/api/mihomo/instances/" + inst.ID + "/gateway/rules", "example.com"},
		{"/api/mihomo/instances/" + inst.ID + "/gateway/providers/proxies", "Shadowsocks"},
	} {
		rec := doGet(tc.path, viewerTok)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d body=%s", tc.path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if !strings.Contains(body, tc.expect) {
			t.Fatalf("GET %s missing %q in %s", tc.path, tc.expect, body)
		}
		for _, leaked := range []string{"MUST_NOT_LEAK", "secret-provider-path", "LEAKED_SUB_TOKEN", "LEAKED_NODE_PASSWORD", "private.yaml", wantSecret} {
			if strings.Contains(body, leaked) {
				t.Fatalf("GET %s leaked sensitive token %q in body: %s", tc.path, leaked, body)
			}
		}
		var js map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &js); err != nil {
			t.Fatalf("GET %s invalid JSON: %v", tc.path, err)
		}
	}

	// 3. 10s 内二次请求命中服务端缓存（上游 controller 命中数保持 1）
	_ = doGet("/api/mihomo/instances/"+inst.ID+"/gateway/proxies", viewerTok)
	_ = doGet("/api/mihomo/instances/"+inst.ID+"/gateway/rules", viewerTok)
	_ = doGet("/api/mihomo/instances/"+inst.ID+"/gateway/providers/proxies", viewerTok)
	if proxiesHits.Load() != 1 || rulesHits.Load() != 1 || providersHits.Load() != 1 {
		t.Fatalf("expected 10s cache hit (1/1/1), got proxies=%d rules=%d providers=%d",
			proxiesHits.Load(), rulesHits.Load(), providersHits.Load())
	}

	// 4. 超过 10s 后缓存过期重新拉取
	advance(11 * time.Second)
	rec2 := doGet("/api/mihomo/instances/"+inst.ID+"/gateway/proxies", viewerTok)
	if rec2.Code != http.StatusOK || proxiesHits.Load() != 2 {
		t.Fatalf("expected cache miss after 11s (hits=2), got status=%d hits=%d", rec2.Code, proxiesHits.Load())
	}

	// 5. 断言发往 fake controller 的全部请求均为 GET
	mu.Lock()
	defer mu.Unlock()
	if len(methods) == 0 {
		t.Fatalf("expected requests to fake controller")
	}
	for _, m := range methods {
		if m != http.MethodGet {
			t.Fatalf("expected only GET requests to controller, observed %q", m)
		}
	}
}
