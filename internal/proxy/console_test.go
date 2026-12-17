package proxy_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/coder/websocket"
)

type stubRuntimeConsole struct {
	mu                 sync.Mutex
	proxies            map[string]proxy.ConsoleProxyItem
	providers          map[string]proxy.ConsoleProviderItem
	conns              *proxy.ConsoleConnectionsSnapshot
	selectCalls        []string
	delayProxyFn       func(ctx context.Context, instanceID, name, testURL string, timeoutMS int) (int, error)
	delayGroupFn       func(ctx context.Context, instanceID, group, testURL string, timeoutMS int) (map[string]int, error)
	refreshCalls       []string
	healthCheckCalls   []string
	deleteConnCalls    []string
	deleteAllCalls     int
	invalidateCacheCnt int
	lastDelayURL       string
	lastDelayTimeout   int
	subscribeLogsFn    func(instanceID, level string) ([]proxy.ConsoleLogEntry, proxy.ConsoleLogSubscription, error)
}

func (s *stubRuntimeConsole) GetProxies(_ context.Context, _ string) (map[string]proxy.ConsoleProxyItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]proxy.ConsoleProxyItem, len(s.proxies))
	for k, v := range s.proxies {
		out[k] = v
	}
	return out, nil
}

func (s *stubRuntimeConsole) GetProxy(_ context.Context, _, name string) (*proxy.ConsoleProxyItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.proxies[name]
	if !ok {
		return nil, proxy.ErrNotFound
	}
	return &v, nil
}

func (s *stubRuntimeConsole) SelectProxy(_ context.Context, _, group, member string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.selectCalls = append(s.selectCalls, group+"->"+member)
	if g, ok := s.proxies[group]; ok {
		g.Now = member
		s.proxies[group] = g
	}
	return nil
}

func (s *stubRuntimeConsole) DelayProxy(ctx context.Context, instanceID, name, testURL string, timeoutMS int) (int, error) {
	s.mu.Lock()
	s.lastDelayURL = testURL
	s.lastDelayTimeout = timeoutMS
	fn := s.delayProxyFn
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, instanceID, name, testURL, timeoutMS)
	}
	return 42, nil
}

func (s *stubRuntimeConsole) DelayGroup(ctx context.Context, instanceID, group, testURL string, timeoutMS int) (map[string]int, error) {
	s.mu.Lock()
	s.lastDelayURL = testURL
	s.lastDelayTimeout = timeoutMS
	fn := s.delayGroupFn
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, instanceID, group, testURL, timeoutMS)
	}
	return map[string]int{"Node-A": 35, "Node-B": 88}, nil
}

func (s *stubRuntimeConsole) GetProxyProviders(_ context.Context, _ string) (map[string]proxy.ConsoleProviderItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]proxy.ConsoleProviderItem, len(s.providers))
	for k, v := range s.providers {
		out[k] = v
	}
	return out, nil
}

func (s *stubRuntimeConsole) UpdateProxyProvider(_ context.Context, _, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshCalls = append(s.refreshCalls, name)
	if pr, ok := s.providers[name]; ok {
		pr.Count += 2
		pr.UpdatedAt = "2026-12-11T12:00:00Z"
		s.providers[name] = pr
	}
	return nil
}

func (s *stubRuntimeConsole) HealthCheckProxyProvider(_ context.Context, _, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.healthCheckCalls = append(s.healthCheckCalls, name)
	return nil
}

func (s *stubRuntimeConsole) GetConnectionsSnapshot(_ context.Context, _ string) (*proxy.ConsoleConnectionsSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns, nil
}

func (s *stubRuntimeConsole) GetConnectionsForDeleteCheck(_ context.Context, _ string) (*proxy.ConsoleConnectionsSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns, nil
}

func (s *stubRuntimeConsole) DeleteConnection(_ context.Context, _, connID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleteConnCalls = append(s.deleteConnCalls, connID)
	return nil
}

func (s *stubRuntimeConsole) DeleteAllConnections(_ context.Context, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleteAllCalls++
	return nil
}

func (s *stubRuntimeConsole) InvalidateConnectionsCache(_ string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.invalidateCacheCnt++
}

func (s *stubRuntimeConsole) SubscribeLogs(instanceID, level string) ([]proxy.ConsoleLogEntry, proxy.ConsoleLogSubscription, error) {
	if s.subscribeLogsFn != nil {
		return s.subscribeLogsFn(instanceID, level)
	}
	return nil, nil, errors.New("not implemented in stub")
}

type fakeProxyTestSysNet struct {
	addrs []netx.IPAddrInfo
}

func (f *fakeProxyTestSysNet) Links() ([]netx.LinkInfo, error) {
	return []netx.LinkInfo{
		{Index: 1, Name: "lo", Type: "loopback", IsUp: true, IsLoopback: true},
		{Index: 2, Name: "eth0", Type: "device", HardwareAddr: "02:00:00:00:00:10", IsUp: true},
	}, nil
}

func (f *fakeProxyTestSysNet) Addrs(linkName string) ([]netx.IPAddrInfo, error) {
	out := make([]netx.IPAddrInfo, 0, len(f.addrs))
	for _, a := range f.addrs {
		if linkName == "" || a.LinkName == linkName {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakeProxyTestSysNet) Routes(int, int) ([]netx.RouteInfo, error)       { return nil, nil }
func (f *fakeProxyTestSysNet) Rules(int) ([]netx.RuleInfo, error)              { return nil, nil }
func (f *fakeProxyTestSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return nil, nil }
func (f *fakeProxyTestSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{}, nil
}

func newFakeProxyTestNetMgr() *netx.Manager {
	return netx.NewManager(netx.Config{
		Sys: &fakeProxyTestSysNet{
			addrs: []netx.IPAddrInfo{
				{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			},
		},
	})
}

type consoleTestHarness struct {
	app        core.App
	masterKey  *secret.MasterKey
	auditSvc   *audit.Service
	svc        *proxy.Service
	console    *stubRuntimeConsole
	logBuf     *syncLogBuf
	instanceID string
}

func newConsoleTestHarness(t *testing.T) *consoleTestHarness {
	t.Helper()
	tmpDir := t.TempDir()
	app := pbtest.NewAppAt(t, tmpDir+"/pb_data")

	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    tmpDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	auditSvc := audit.NewService(app, nil)
	secretSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatalf("new secret service: %v", err)
	}

	instCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatalf("find mihomo_instances: %v", err)
	}
	inst := core.NewRecord(instCol)
	inst.Set("name", "console-test-inst")
	inst.Set("controller_url", "http://127.0.0.1:9090")
	inst.Set("enabled", true)
	if err := app.Save(inst); err != nil {
		t.Fatalf("save instance: %v", err)
	}

	stub := &stubRuntimeConsole{
		proxies: map[string]proxy.ConsoleProxyItem{
			"PROXY": {
				Name:  "PROXY",
				Type:  "Selector",
				Now:   "Node-A",
				All:   []string{"Node-A", "Node-B", "Auto", "DIRECT"},
				Alive: true,
			},
			"Auto": {
				Name:  "Auto",
				Type:  "URLTest",
				Now:   "Node-A",
				All:   []string{"Node-A", "Node-B"},
				Alive: true,
			},
			"Node-A": {
				Name:  "Node-A",
				Type:  "Shadowsocks",
				Delay: 40,
				Alive: true,
				UDP:   true,
			},
			"Node-B": {
				Name:  "Node-B",
				Type:  "VMess",
				Delay: 90,
				Alive: true,
			},
		},
		providers: map[string]proxy.ConsoleProviderItem{
			"airport-http": {
				Name:        "airport-http",
				VehicleType: "HTTP",
				UpdatedAt:   "2026-12-11T10:00:00Z",
				Count:       3,
				Proxies: []proxy.ConsoleProxyItem{
					{Name: "Node-A", Type: "Shadowsocks", Delay: 40, Alive: true, UDP: true},
				},
			},
			"ohmynet-file": {
				Name:        "ohmynet-file",
				VehicleType: "File",
				UpdatedAt:   "2026-12-11T10:00:00Z",
				Count:       1,
				Proxies: []proxy.ConsoleProxyItem{
					{Name: "Node-B", Type: "VMess", Delay: 90, Alive: true},
				},
			},
		},
		conns: &proxy.ConsoleConnectionsSnapshot{
			InstanceID:    inst.Id,
			CapturedAt:    "2026-12-11T11:00:00Z",
			DownloadTotal: 4096,
			UploadTotal:   1024,
			Connections: []proxy.ConsoleConnectionItem{
				{
					ID: "conn-1",
					Metadata: proxy.ConsoleConnectionMetadata{
						Network:         "tcp",
						Type:            "HTTP",
						SourceIP:        "192.168.1.50",
						DestinationIP:   "198.51.100.10",
						DestinationPort: "443",
						Host:            "app.example.com",
					},
					Upload:      120,
					Download:    840,
					Chains:      []string{"Node-A", "PROXY"},
					Rule:        "DOMAIN-SUFFIX",
					RulePayload: "example.com",
				},
			},
		},
	}

	logBuf := &syncLogBuf{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	svc, err := proxy.NewService(proxy.ServiceConfig{
		App:             app,
		MasterKey:       mk,
		NetMgr:          newFakeProxyTestNetMgr(),
		Secrets:         secretSvc,
		Audit:           auditSvc,
		MihomoInstances: newTestMihomoService(t, app),
		RuntimeConsole:  stub,
		UserLookup: func(userID string) (string, bool, error) {
			return "tok" + strings.TrimPrefix(userID, "u"), true, nil
		},
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("new proxy service: %v", err)
	}
	t.Cleanup(svc.Stop)

	return &consoleTestHarness{
		app:        app,
		masterKey:  mk,
		auditSvc:   auditSvc,
		svc:        svc,
		console:    stub,
		logBuf:     logBuf,
		instanceID: inst.Id,
	}
}

func TestConsoleSelectValidationAndAudit(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)
	ctx := context.Background()

	// 非 Selector 组（URLTest）与叶子节点被拒绝
	if _, err := h.svc.ConsoleSelectProxy(ctx, "admin1", "192.0.2.1", h.instanceID, "Auto", "Node-B"); !errors.Is(err, proxy.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for URLTest group, got %v", err)
	}
	if _, err := h.svc.ConsoleSelectProxy(ctx, "admin1", "192.0.2.1", h.instanceID, "Node-A", "Node-B"); !errors.Is(err, proxy.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for leaf proxy, got %v", err)
	}
	// 不存在的组返回 ErrNotFound
	if _, err := h.svc.ConsoleSelectProxy(ctx, "admin1", "192.0.2.1", h.instanceID, "NoSuchGroup", "Node-A"); !errors.Is(err, proxy.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing group, got %v", err)
	}
	// 不存在的成员被拒绝
	if _, err := h.svc.ConsoleSelectProxy(ctx, "admin1", "192.0.2.1", h.instanceID, "PROXY", "Ghost-Node"); !errors.Is(err, proxy.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for non-member, got %v", err)
	}

	// 合法切换成功并写审计（含 old -> new）
	res, err := h.svc.ConsoleSelectProxy(ctx, "admin1", "192.0.2.1", h.instanceID, "PROXY", "Node-B")
	if err != nil {
		t.Fatalf("valid select failed: %v", err)
	}
	if res.Old != "Node-A" || res.Now != "Node-B" {
		t.Fatalf("unexpected select result: %+v", res)
	}

	page, err := h.auditSvc.Query(ctx, audit.QueryFilter{Action: "proxy.console.select", PerPage: 10})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("expected 1 select audit record, got err=%v len=%d", err, len(page.Items))
	}
	if page.Items[0].Detail["group"] != "PROXY" || page.Items[0].Detail["old"] != "Node-A" || page.Items[0].Detail["new"] != "Node-B" {
		t.Fatalf("unexpected select audit detail: %+v", page.Items[0].Detail)
	}
}

func TestConsoleSpeedtestValidationFallbackLimitsAndDedup(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)
	ctx := context.Background()

	// 1. URL 与 timeout 参数校验（§6 #3）
	badURLs := []string{
		"file:///etc/passwd",
		"ftp://example.com/204",
		"http://user:pass@example.com/204",
		"https://example.com/" + strings.Repeat("a", 510),
	}
	for _, u := range badURLs {
		if _, err := h.svc.ConsoleDelayProxy(ctx, "admin1", h.instanceID, "Node-A", u, 3000); !errors.Is(err, proxy.ErrInvalidInput) {
			t.Errorf("expected ErrInvalidInput for bad delay url %q, got %v", u, err)
		}
	}
	for _, badTO := range []int{-1, 500, 999, 10001, 60000} {
		if _, err := h.svc.ConsoleDelayProxy(ctx, "admin1", h.instanceID, "Node-A", "", badTO); !errors.Is(err, proxy.ErrInvalidInput) {
			t.Errorf("expected ErrInvalidInput for bad timeout %d, got %v", badTO, err)
		}
	}

	// 2. A2 URL 取值顺序：
	//    单节点：req.url -> instance.speedtest_url -> mihomo.DefaultSpeedtestURL
	//    整组：  req.url -> group.url -> instance.speedtest_url -> mihomo.DefaultSpeedtestURL
	// 2a. 全部为空 -> 回退具名常量 mihomo.DefaultSpeedtestURL
	resP, err := h.svc.ConsoleDelayProxy(ctx, "admin1", h.instanceID, "Node-A", "", 0)
	if err != nil {
		t.Fatalf("default proxy delay failed: %v", err)
	}
	if resP.URL != mihomo.DefaultSpeedtestURL || resP.TimeoutMS != proxy.ConsoleDelayTimeoutDefaultMS {
		t.Fatalf("expected default speedtest url & 5000ms, got url=%q timeout=%d", resP.URL, resP.TimeoutMS)
	}
	resG, err := h.svc.ConsoleDelayGroup(ctx, "admin1", h.instanceID, "PROXY", "", 2000)
	if err != nil {
		t.Fatalf("default group delay failed: %v", err)
	}
	if resG.URL != mihomo.DefaultSpeedtestURL || resG.TimeoutMS != 2000 {
		t.Fatalf("expected default speedtest url for group, got %+v", resG)
	}

	// 2b. 设置实例 speedtest_url（A2 共用校验）
	instURL := "http://example.com/inst-204"
	st, err := h.svc.ApplyInstanceSettings(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.InstanceSettingsInput{
		SpeedtestURL: &instURL,
	})
	if err != nil || st.SpeedtestURL != instURL || st.EffectiveSpeedtestURL != instURL {
		t.Fatalf("ApplyInstanceSettings speedtest_url failed: err=%v st=%+v", err, st)
	}
	resP, err = h.svc.ConsoleDelayProxy(ctx, "admin1", h.instanceID, "Node-A", "", 3000)
	if err != nil || resP.URL != instURL {
		t.Fatalf("expected instance speedtest_url %q, got err=%v url=%q", instURL, err, resP.URL)
	}
	resG, err = h.svc.ConsoleDelayGroup(ctx, "admin1", h.instanceID, "PROXY", "", 3000)
	if err != nil || resG.URL != instURL {
		t.Fatalf("expected instance speedtest_url %q for group without db url, got err=%v url=%q", instURL, err, resG.URL)
	}

	// 2c. 在 proxy_groups 中为 Auto 组配置 url -> 整组测速优先使用 group.url
	grpURL := "http://example.com/group-204"
	if _, err := h.svc.CreateGroup(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.GroupInput{
		Name:    "Auto",
		Type:    proxy.GroupTypeURLTest,
		Members: []string{"DIRECT"},
		Options: map[string]any{"url": grpURL},
	}); err != nil {
		t.Fatalf("create group Auto: %v", err)
	}
	resG, err = h.svc.ConsoleDelayGroup(ctx, "admin1", h.instanceID, "Auto", "", 3000)
	if err != nil || resG.URL != grpURL {
		t.Fatalf("expected group.url %q, got err=%v url=%q", grpURL, err, resG.URL)
	}

	// 2d. 请求参数显式传 url -> 最高优先级
	reqURL := "http://example.com/req-204"
	resG, err = h.svc.ConsoleDelayGroup(ctx, "admin1", h.instanceID, "Auto", reqURL, 3000)
	if err != nil || resG.URL != reqURL {
		t.Fatalf("expected req url %q, got err=%v url=%q", reqURL, err, resG.URL)
	}

	// 3. 测速不写审计，只写 debug 日志（§2.3）
	auditPage, err := h.auditSvc.Query(ctx, audit.QueryFilter{PerPage: 50})
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	for _, ev := range auditPage.Items {
		if strings.Contains(ev.Action, "delay") {
			t.Fatalf("speedtest must NOT write audit log, found %s", ev.Action)
		}
	}
	if !strings.Contains(h.logBuf.String(), "console proxy delay completed") || !strings.Contains(h.logBuf.String(), "console group delay completed") {
		t.Fatalf("expected debug logs for speedtest, got: %s", h.logBuf.String())
	}

	// 4. 同组并发去重 + 单实例并发上限 2（§6 #3）
	blockCh := make(chan struct{})
	started := make(chan string, 4)
	h.console.mu.Lock()
	h.console.delayGroupFn = func(_ context.Context, _, group, _ string, _ int) (map[string]int, error) {
		started <- group
		<-blockCh
		return map[string]int{"Node-A": 25}, nil
	}
	h.console.delayProxyFn = func(_ context.Context, _, name, _ string, _ int) (int, error) {
		started <- name
		<-blockCh
		return 25, nil
	}
	h.console.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = h.svc.ConsoleDelayGroup(ctx, "admin-conc", h.instanceID, "PROXY", "", 3000)
	}()
	// 等待第 1 个整组测速进入执行
	<-started

	// 同组重复发起立即返回 ErrConflict（409），且不占并发槽
	if _, err := h.svc.ConsoleDelayGroup(ctx, "admin-conc", h.instanceID, "PROXY", "", 3000); !errors.Is(err, proxy.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate in-flight group delay, got %v", err)
	}

	// 第 2 个不同目标占用第 2 个并发槽
	go func() {
		defer wg.Done()
		_, _ = h.svc.ConsoleDelayProxy(ctx, "admin-conc", h.instanceID, "Node-A", "", 3000)
	}()
	<-started

	// 第 3 个并发测速触发单实例并发上限（max 2 -> ErrRateLimited 429）
	if _, err := h.svc.ConsoleDelayProxy(ctx, "admin-conc", h.instanceID, "Node-B", "", 3000); !errors.Is(err, proxy.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited when 2 speedtests already in flight, got %v", err)
	}

	close(blockCh)
	wg.Wait()

	// 恢复即时返回，验证单管理员 30 次/分钟频率上限（§6 #3）
	h.console.mu.Lock()
	h.console.delayProxyFn = nil
	h.console.delayGroupFn = nil
	h.console.mu.Unlock()

	for i := 0; i < proxy.ConsoleMaxDelaysPerAdminPerMin; i++ {
		if _, err := h.svc.ConsoleDelayProxy(ctx, "admin-rl", h.instanceID, "Node-A", "", 3000); err != nil {
			t.Fatalf("delay call %d/%d should succeed, got %v", i+1, proxy.ConsoleMaxDelaysPerAdminPerMin, err)
		}
	}
	if _, err := h.svc.ConsoleDelayProxy(ctx, "admin-rl", h.instanceID, "Node-A", "", 3000); !errors.Is(err, proxy.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on 31st speedtest in 1 min, got %v", err)
	}
	// 另一管理员独立计数，仍可发起测速
	if _, err := h.svc.ConsoleDelayProxy(ctx, "admin-other", h.instanceID, "Node-A", "", 3000); err != nil {
		t.Fatalf("different admin should not be blocked by admin-rl quota, got %v", err)
	}
}

func TestConsoleProvidersAndConnectionsAudit(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)
	ctx := context.Background()

	// 1. 列出 proxies 应自动标注所属 provider
	proxResp, err := h.svc.ConsoleGetProxies(ctx, h.instanceID)
	if err != nil {
		t.Fatalf("ConsoleGetProxies: %v", err)
	}
	if proxResp.Proxies["Node-A"].Provider != "airport-http" {
		t.Fatalf("expected Node-A provider=airport-http, got %q", proxResp.Proxies["Node-A"].Provider)
	}
	if proxResp.Proxies["Node-B"].Provider != "ohmynet-file" {
		t.Fatalf("expected Node-B provider=ohmynet-file, got %q", proxResp.Proxies["Node-B"].Provider)
	}

	// 2. File 类型 provider 禁止控制台刷新；HTTP 类型允许刷新并写审计
	if _, err := h.svc.ConsoleRefreshProvider(ctx, "admin1", "192.0.2.1", h.instanceID, "ohmynet-file"); !errors.Is(err, proxy.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput refreshing File provider, got %v", err)
	}
	refRes, err := h.svc.ConsoleRefreshProvider(ctx, "admin1", "192.0.2.1", h.instanceID, "airport-http")
	if err != nil {
		t.Fatalf("refresh HTTP provider failed: %v", err)
	}
	if refRes.OldCount != 3 || refRes.NewCount != 5 {
		t.Fatalf("unexpected refresh counts: %+v", refRes)
	}
	if err := h.svc.ConsoleHealthCheckProvider(ctx, "admin1", "192.0.2.1", h.instanceID, "airport-http"); err != nil {
		t.Fatalf("healthcheck provider failed: %v", err)
	}

	// 3. 关闭不存在的连接 ID 被拒绝（§6 #4）
	if err := h.svc.ConsoleCloseConnection(ctx, "admin1", "192.0.2.1", h.instanceID, "missing-id"); !errors.Is(err, proxy.ErrNotFound) {
		t.Fatalf("expected ErrNotFound closing non-existent connection, got %v", err)
	}
	// 关闭存在的连接成功、清缓存、写审计且 old 记录 host/rule/chains（A1）
	if err := h.svc.ConsoleCloseConnection(ctx, "admin1", "192.0.2.1", h.instanceID, "conn-1"); err != nil {
		t.Fatalf("close existing connection failed: %v", err)
	}
	page, err := h.auditSvc.Query(ctx, audit.QueryFilter{Action: "proxy.console.connection_close", PerPage: 5})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("expected 1 connection_close audit, got err=%v len=%d", err, len(page.Items))
	}
	oldJSON, _ := json.Marshal(page.Items[0].Detail["old"])
	if !strings.Contains(string(oldJSON), "app.example.com") || !strings.Contains(string(oldJSON), "DOMAIN-SUFFIX") || !strings.Contains(string(oldJSON), "PROXY") {
		t.Fatalf("expected old audit detail to include host, rule, chains; got %s", string(oldJSON))
	}

	// 4. 关闭全部连接必须 confirm=true（§6 #4）
	if _, err := h.svc.ConsoleCloseAllConnections(ctx, "admin1", "192.0.2.1", h.instanceID, false); !errors.Is(err, proxy.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when confirm=false, got %v", err)
	}
	prevCnt, err := h.svc.ConsoleCloseAllConnections(ctx, "admin1", "192.0.2.1", h.instanceID, true)
	if err != nil || prevCnt != 1 {
		t.Fatalf("close all connections failed: err=%v prevCnt=%d", err, prevCnt)
	}
	allPage, err := h.auditSvc.Query(ctx, audit.QueryFilter{Action: "proxy.console.connections_close_all", PerPage: 5})
	if err != nil || len(allPage.Items) != 1 {
		t.Fatalf("expected 1 connections_close_all audit, got err=%v len=%d", err, len(allPage.Items))
	}
	if h.console.invalidateCacheCnt < 2 {
		t.Fatalf("expected connections cache invalidation after close ops, got %d", h.console.invalidateCacheCnt)
	}
}

func TestConsoleWriteRateLimitAndBoundedKeys(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)
	ctx := context.Background()

	// 验证单管理员写操作限速（60/min）
	var okCnt atomic.Int32
	for i := 0; i < proxy.ConsoleMaxWritesPerAdminPerMin; i++ {
		member := "Node-A"
		if i%2 == 1 {
			member = "Node-B"
		}
		if _, err := h.svc.ConsoleSelectProxy(ctx, "admin-wrl", "192.0.2.1", h.instanceID, "PROXY", member); err != nil {
			t.Fatalf("write %d failed unexpectedly: %v", i+1, err)
		}
		okCnt.Add(1)
	}
	if _, err := h.svc.ConsoleSelectProxy(ctx, "admin-wrl", "192.0.2.1", h.instanceID, "PROXY", "Node-A"); !errors.Is(err, proxy.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited after %d writes, got %v", okCnt.Load(), err)
	}

	// 验证不同 actor key 超过上限时不会 panic 且仍正常工作
	for i := 0; i < 1100; i++ {
		actor := fmt.Sprintf("actor-%d", i)
		if _, err := h.svc.ConsoleSelectProxy(ctx, actor, "192.0.2.1", h.instanceID, "PROXY", "Node-A"); err != nil {
			t.Fatalf("distinct actor %s failed: %v", actor, err)
		}
	}
}

func TestConsoleLogTicketLifecycle(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)

	tk, err := h.svc.IssueConsoleLogTicket("u1", "tok1", h.instanceID)
	if err != nil {
		t.Fatalf("IssueConsoleLogTicket: %v", err)
	}
	if tk.Ticket == "" || tk.ExpiresIn != 30 {
		t.Fatalf("unexpected ticket response: %+v", tk)
	}
	// 无效实例返回 ErrNotFound
	if _, err := h.svc.IssueConsoleLogTicket("u1", "tok1", "non-existent"); !errors.Is(err, proxy.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing instance, got %v", err)
	}
	// 超过 30 次/分钟触发限速
	for i := 1; i < 30; i++ {
		if _, err := h.svc.IssueConsoleLogTicket("u1", "tok1", h.instanceID); err != nil {
			t.Fatalf("ticket %d failed: %v", i+1, err)
		}
	}
	if _, err := h.svc.IssueConsoleLogTicket("u1", "tok1", h.instanceID); !errors.Is(err, proxy.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on 31st ticket in 1 min, got %v", err)
	}
	// 吊销用户不 panic
	_ = h.svc.RevokeConsoleUserIfTokenKeyChanged("u1", "tok2")
	_ = h.svc.RevokeConsoleUser("u1")
	_ = time.Millisecond
}

type noopConsoleLogSub struct {
	ch   chan proxy.ConsoleLogEntry
	once sync.Once
}

func (s *noopConsoleLogSub) C() <-chan proxy.ConsoleLogEntry { return s.ch }
func (s *noopConsoleLogSub) Unsubscribe()                    { s.once.Do(func() { close(s.ch) }) }

// TestConsoleLogsWSConcurrentSlotReservationPreventsAcceptRace 确定性验证控制台日志 WS 并发上限槽位预占：
// 第 8 条连接暂停在 websocket.Accept 之后、登记 wsClients 之前时，第 9 条握手必须直接返回 HTTP 429，且关闭后槽位完整释放。
func TestConsoleLogsWSConcurrentSlotReservationPreventsAcceptRace(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)
	h.console.subscribeLogsFn = func(_, _ string) ([]proxy.ConsoleLogEntry, proxy.ConsoleLogSubscription, error) {
		return []proxy.ConsoleLogEntry{}, &noopConsoleLogSub{ch: make(chan proxy.ConsoleLogEntry)}, nil
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.svc.ServeConsoleLogsWS(w, r, h.instanceID)
	}))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/proxy/instances/" + h.instanceID + "/console/logs/ws"

	ctx := context.Background()
	dialOne := func() (*websocket.Conn, *http.Response, error) {
		tk, err := h.svc.IssueConsoleLogTicket("u-slot", "tok-slot", h.instanceID)
		if err != nil {
			t.Fatalf("IssueConsoleLogTicket: %v", err)
		}
		return websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPClient:   srv.Client(),
			Subprotocols: []string{"ohmynet-ticket." + tk.Ticket},
			HTTPHeader:   http.Header{"Origin": []string{srv.URL}},
		})
	}

	conns := make([]*websocket.Conn, 0, 8)
	defer func() {
		for _, c := range conns {
			_ = c.CloseNow()
		}
	}()

	for i := 0; i < 7; i++ {
		c, _, err := dialOne()
		if err != nil {
			t.Fatalf("console log ws %d dial failed: %v", i+1, err)
		}
		conns = append(conns, c)
	}

	hookEntered := make(chan struct{})
	releaseHook := make(chan struct{})
	var hookOnce sync.Once
	h.svc.SetConsoleWSAfterAcceptHook(func(_ string) {
		hookOnce.Do(func() {
			close(hookEntered)
			<-releaseHook
		})
	})
	defer h.svc.SetConsoleWSAfterAcceptHook(nil)

	c8, _, err := dialOne()
	if err != nil {
		close(releaseHook)
		t.Fatalf("console log ws 8 dial failed: %v", err)
	}
	conns = append(conns, c8)

	select {
	case <-hookEntered:
	case <-time.After(3 * time.Second):
		close(releaseHook)
		t.Fatal("timed out waiting for conn 8 to enter wsAfterAcceptHook")
	}

	c9, resp9, err9 := dialOne()
	if c9 != nil {
		_ = c9.CloseNow()
	}
	if err9 == nil || resp9 == nil || resp9.StatusCode != http.StatusTooManyRequests {
		close(releaseHook)
		t.Fatalf("expected HTTP 429 for 9th console log WS while 8th is in Accept->register window, got resp=%v err=%v", resp9, err9)
	}

	close(releaseHook)
	h.svc.SetConsoleWSAfterAcceptHook(nil)

	// 读取第 8 条的首帧快照以确认其已完整登记，再关闭以验证槽位释放无泄漏。
	rCtx, rCancel := context.WithTimeout(ctx, 3*time.Second)
	defer rCancel()
	if _, _, err := c8.Read(rCtx); err != nil {
		t.Fatalf("read snapshot frame from conn 8: %v", err)
	}
	_ = c8.Close(websocket.StatusNormalClosure, "bye")
	conns = conns[:7]

	// 等待服务端读协程清理完第 8 条后，新连接应能成功建立。
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		cRep, _, err := dialOne()
		if err == nil {
			conns = append(conns, cRep)
			lastErr = nil
			break
		}
		lastErr = err
		time.Sleep(15 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("expected replacement console log WS after closing conn 8, got err=%v", lastErr)
	}
}

// 测速失败或上下文取消路径必须释放并发槽与同组去重标记。
func TestConsoleDelaySlotReleasedOnErrorAndCancel(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)
	ctx := context.Background()
	h.console.mu.Lock()
	h.console.delayGroupFn = func(context.Context, string, string, string, int) (map[string]int, error) {
		return nil, errors.New("upstream boom")
	}
	h.console.delayProxyFn = func(context.Context, string, string, string, int) (int, error) {
		return 0, errors.New("upstream boom")
	}
	h.console.mu.Unlock()
	for i := 0; i < 5; i++ {
		if _, err := h.svc.ConsoleDelayGroup(ctx, "admin-x", h.instanceID, "PROXY", "", 1000); err == nil || errors.Is(err, proxy.ErrRateLimited) || errors.Is(err, proxy.ErrConflict) {
			t.Fatalf("iteration %d: expected upstream error, got %v (slot leaked?)", i, err)
		}
		if _, err := h.svc.ConsoleDelayProxy(ctx, "admin-x", h.instanceID, "Node-A", "", 1000); err == nil || errors.Is(err, proxy.ErrRateLimited) {
			t.Fatalf("iteration %d: expected upstream error, got %v (slot leaked?)", i, err)
		}
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	h.console.mu.Lock()
	h.console.delayProxyFn = func(c context.Context, _, _, _ string, _ int) (int, error) { return 0, c.Err() }
	h.console.mu.Unlock()
	for i := 0; i < 3; i++ {
		_, _ = h.svc.ConsoleDelayProxy(cctx, "admin-y", h.instanceID, "Node-A", "", 1000)
	}
	h.console.mu.Lock()
	h.console.delayProxyFn = nil
	h.console.mu.Unlock()
	if _, err := h.svc.ConsoleDelayProxy(ctx, "admin-y", h.instanceID, "Node-A", "", 1000); err != nil {
		t.Fatalf("slot leaked after cancelled requests: %v", err)
	}
}

// ValidateSpeedtestURL 必须拒绝空主机名、非法 scheme、userinfo 和控制字符，并规范化大写 scheme。
func TestSpeedtestURLValidationEdgeCases(t *testing.T) {
	for _, u := range []string{"http://:80/generate_204", "https://:443"} {
		if _, err := mihomo.ValidateSpeedtestURL(u, false); err == nil {
			t.Errorf("ValidateSpeedtestURL(%q) accepted URL with empty hostname", u)
		}
	}
	for _, u := range []string{"file:///etc/passwd", "HTTP//example.com", "http:example.com", "http://", "javascript://x", "http://u@example.com/", "http://example.com/\x00"} {
		if _, err := mihomo.ValidateSpeedtestURL(u, false); err == nil {
			t.Errorf("ValidateSpeedtestURL(%q) should be rejected", u)
		}
	}
	if got, err := mihomo.ValidateSpeedtestURL("HTTP://example.com/204", false); err != nil || !strings.HasPrefix(got, "http://") {
		t.Errorf("uppercase scheme: got %q err %v", got, err)
	}
}

// 整组测速回退到 proxy_groups 中带 query 凭据的 url 时，响应与调试日志必须脱敏。
func TestGroupSpeedtestURLQueryRedactedInResponseAndLogs(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)
	ctx := context.Background()
	const tok = "SENTINELGROUPURLTOKEN"
	if _, err := h.svc.CreateGroup(ctx, "admin1", "192.0.2.1", h.instanceID, proxy.GroupInput{
		Name:    "Auto",
		Type:    proxy.GroupTypeURLTest,
		Members: []string{"DIRECT"},
		Options: map[string]any{"url": "http://example.com/204?token=" + tok},
	}); err != nil {
		t.Fatalf("create group: %v", err)
	}
	res, err := h.svc.ConsoleDelayGroup(ctx, "admin1", h.instanceID, "Auto", "", 2000)
	if err != nil {
		t.Fatalf("delay group: %v", err)
	}
	if strings.Contains(res.URL, tok) {
		t.Errorf("console delay response echoes group url query token: %q", res.URL)
	}
	if strings.Contains(h.logBuf.String(), tok) {
		t.Errorf("debug log contains group url query token")
	}
}
