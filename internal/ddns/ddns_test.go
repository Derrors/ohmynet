package ddns_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/miekg/dns"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/router"
)

type mutableSysNet struct {
	mu    sync.RWMutex
	addrs []netx.IPAddrInfo
}

func (s *mutableSysNet) Links() ([]netx.LinkInfo, error) {
	return []netx.LinkInfo{{Index: 2, Name: "eth0", IsUp: true}}, nil
}
func (s *mutableSysNet) Addrs(linkName string) ([]netx.IPAddrInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]netx.IPAddrInfo, 0, len(s.addrs))
	for _, a := range s.addrs {
		if linkName == "" || a.LinkName == linkName {
			out = append(out, a)
		}
	}
	return out, nil
}
func (s *mutableSysNet) Routes(table, family int) ([]netx.RouteInfo, error) {
	return []netx.RouteInfo{
		{Table: netx.RouteTableMain, Family: netx.FamilyV4, IsDefault: true, LinkIndex: 2, LinkName: "eth0"},
		{Table: netx.RouteTableMain, Family: netx.FamilyV6, IsDefault: true, LinkIndex: 2, LinkName: "eth0"},
	}, nil
}
func (s *mutableSysNet) Rules(int) ([]netx.RuleInfo, error) { return nil, nil }
func (s *mutableSysNet) RouteGet(netip.Addr, netip.Addr) (netx.RouteLookupResult, error) {
	return netx.RouteLookupResult{LinkIndex: 2, LinkName: "eth0"}, nil
}
func (s *mutableSysNet) Neighbors(string, int) ([]netx.NeighInfo, error) { return nil, nil }

func (s *mutableSysNet) SetAddrs(addrs []netx.IPAddrInfo) {
	s.mu.Lock()
	s.addrs = addrs
	s.mu.Unlock()
}

type ddnsTestEnv struct {
	app       core.App
	auditSvc  *audit.Service
	secretSvc *secret.Service
	authSvc   *auth.Service
	ddnsSvc   *ddns.Service
	sys       *mutableSysNet
	mux       http.Handler
	adminTok  string
	adminID   string
	admin2Tok string
	admin2ID  string
	viewerTok string
	nowMu     sync.Mutex
	now       time.Time
}

func setupDDNSTestEnv(t *testing.T, enableFake bool, authDNSAddr string) *ddnsTestEnv {
	t.Helper()
	dir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(dir, "pb_data"))

	auditSvc := audit.NewService(app, nil)
	authSvc := auth.NewService(app, auditSvc, nil)
	setupTok, _, setupTokErr := authSvc.EnsureSetupToken(context.Background(), t.TempDir(), "127.0.0.1:8787", slog.New(slog.DiscardHandler))
	if setupTokErr != nil {
		t.Fatalf("EnsureSetupToken: %v", setupTokErr)
	}

	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: dir})
	if err != nil {
		t.Fatalf("load master key: %v", err)
	}
	secretSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatalf("secret svc: %v", err)
	}
	reconciler := reconcile.NewExecutor(auditSvc)

	sys := &mutableSysNet{
		addrs: []netx.IPAddrInfo{
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
			{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:1::10"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 7200},
		},
	}
	netMgr := netx.NewManager(netx.Config{
		Sys:              sys,
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		DNSUpstreams:     []string{"127.0.0.1:1"},
	})
	reg := provider.NewRegistry(provider.RegistryConfig{
		NetMgr:     netMgr,
		EnableFake: enableFake,
	})
	ipRes := ipsource.NewResolver(netMgr, nil, nil)

	env := &ddnsTestEnv{
		app:       app,
		auditSvc:  auditSvc,
		secretSvc: secretSvc,
		authSvc:   authSvc,
		sys:       sys,
		now:       time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC),
	}

	ddnsSvc, err := ddns.NewService(ddns.ServiceConfig{
		App:                      app,
		NetMgr:                   netMgr,
		Secrets:                  secretSvc,
		Audit:                    auditSvc,
		Reconciler:               reconciler,
		Registry:                 reg,
		IPResolver:               ipRes,
		PlanTTL:                  10 * time.Minute,
		AuthoritativeDNSOverride: authDNSAddr,
		Now: func() time.Time {
			env.nowMu.Lock()
			defer env.nowMu.Unlock()
			return env.now
		},
	})
	if err != nil {
		t.Fatalf("new ddns svc: %v", err)
	}
	env.ddnsSvc = ddnsSvc

	// 创建两个 admin 用户和一个 viewer 用户以测试 Plan 归属校验与 RBAC
	res, _, err := authSvc.Setup(context.Background(), "192.0.2.1", auth.SetupInput{
		Token:    setupTok,
		Email:    "admin1@example.com",
		Password: "StrongPassword123!",
		Name:     "Admin1",
	})
	if err != nil {
		t.Fatal(err)
	}
	env.adminTok = res.Token
	env.adminID = res.User.ID

	usersCol, _ := app.FindCollectionByNameOrId(collections.CollectionUsers)
	mkUser := func(email, role string) (string, string) {
		u := core.NewRecord(usersCol)
		u.SetEmail(email)
		u.SetPassword("StrongPassword123!")
		u.SetVerified(true)
		u.Set("role", role)
		if err := app.Save(u); err != nil {
			t.Fatal(err)
		}
		tok, err := u.NewAuthToken()
		if err != nil {
			t.Fatal(err)
		}
		return u.Id, tok
	}
	env.admin2ID, env.admin2Tok = mkUser("admin2@example.com", auth.RoleAdmin)
	_, env.viewerTok = mkUser("viewer@example.com", auth.RoleViewer)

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
	se := &core.ServeEvent{App: app, Router: r}
	ddnsSvc.RegisterRoutes(se)
	mux, err := r.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	env.mux = mux
	return env
}

func (e *ddnsTestEnv) do(method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	e.mux.ServeHTTP(w, req)
	return w
}

func (e *ddnsTestEnv) advance(d time.Duration) {
	e.nowMu.Lock()
	e.now = e.now.Add(d)
	e.nowMu.Unlock()
}

func TestDDNSFullFakeLifecycleScheduledSyncAndPlanGuardrails(t *testing.T) {
	t.Parallel()
	env := setupDDNSTestEnv(t, true, "")
	ctx := context.Background()

	// 1. 创建密钥库凭据，并验证通过 secret.Resolve 获取且带审计、API 不泄露明文
	const secretPlain = "fake-dns-token-never-expose-in-api"
	secMeta, err := env.secretSvc.Create(ctx, env.adminID, "192.0.2.1", secret.CreateInput{
		Name:  "fake-ddns-cred",
		Kind:  secret.KindGeneric,
		Value: secretPlain,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. 创建 fake provider
	w := env.do(http.MethodPost, "/api/ddns/providers", env.adminTok, `{"name":"local-fake","type":"fake","credential":"`+secMeta.ID+`"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create provider: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), secretPlain) {
		t.Fatalf("secret plaintext leaked in provider response")
	}
	var prov ddns.ProviderDTO
	_ = json.Unmarshal(w.Body.Bytes(), &prov)

	// 3. 创建 IPv6 interface 来源（含后缀拼接）
	const testIPv6Suffix = "::10"
	w = env.do(http.MethodPost, "/api/ddns/ip-sources", env.adminTok, `{"name":"nas-v6","kind":"interface","family":6,"params":{"interface":"eth0","ipv6_suffix":"`+testIPv6Suffix+`","prefix_len":64}}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create ip source: %d %s", w.Code, w.Body.String())
	}
	var src ddns.IPSourceDTO
	_ = json.Unmarshal(w.Body.Bytes(), &src)

	// 4. 预先在远端放入同名记录，验证创建预览会给出「将覆盖现有记录」提示！
	env.ddnsSvc.Registry().FakeStore().Seed(prov.ID, provider.Record{
		Zone:  "example.com",
		Name:  "nas.example.com",
		Type:  "AAAA",
		Value: "2001:db8:999::1",
		TTL:   300,
	})

	// 验证禁止直接 POST /api/ddns/records
	if wDirect := env.do(http.MethodPost, "/api/ddns/records", env.adminTok, `{}`); wDirect.Code != http.StatusNotFound && wDirect.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected direct POST /api/ddns/records to be disallowed, got %d", wDirect.Code)
	}

	// 5. 生成创建 Plan 预览
	draftBody := `{"provider":"` + prov.ID + `","zone":"example.com","name":"nas","type":"AAAA","source":"` + src.ID + `","ttl":300}`
	w = env.do(http.MethodPost, "/api/ddns/records/plan", env.adminTok, draftBody)
	if w.Code != http.StatusOK {
		t.Fatalf("preview create plan: %d %s", w.Code, w.Body.String())
	}
	var preview ddns.PlanPreview
	_ = json.Unmarshal(w.Body.Bytes(), &preview)
	if !preview.OverwriteExisting || len(preview.Plan.Warns) == 0 || !strings.Contains(preview.Plan.Warns[0], "2001:db8:999::1") {
		t.Fatalf("expected overwrite warning in plan preview, got %+v", preview)
	}

	// 6. 另一个 admin 尝试执行该 Plan -> 403 Forbidden
	if w403 := env.do(http.MethodPost, "/api/ddns/plans/"+preview.PlanID+"/apply", env.admin2Tok, ""); w403.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when different user applies plan, got %d %s", w403.Code, w403.Body.String())
	}

	// 7. 模拟远端漂移 -> 原 Plan Apply 返回 409 Conflict
	env.ddnsSvc.Registry().FakeStore().Seed(prov.ID, provider.Record{
		ID:    preview.ExistingRemote.ID,
		Zone:  "example.com",
		Name:  "nas.example.com",
		Type:  "AAAA",
		Value: "2001:db8:999::2",
		TTL:   300,
	})
	if w409 := env.do(http.MethodPost, "/api/ddns/plans/"+preview.PlanID+"/apply", env.adminTok, ""); w409.Code != http.StatusConflict {
		t.Fatalf("expected 409 on remote drift, got %d %s", w409.Code, w409.Body.String())
	}

	// 8. 重新预览并执行 Apply -> 200 创建成功
	w = env.do(http.MethodPost, "/api/ddns/records/plan", env.adminTok, draftBody)
	if w.Code != http.StatusOK {
		t.Fatalf("re-preview create plan: %d %s", w.Code, w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &preview)

	w = env.do(http.MethodPost, "/api/ddns/plans/"+preview.PlanID+"/apply", env.adminTok, "")
	if w.Code != http.StatusOK {
		t.Fatalf("apply create plan: %d %s", w.Code, w.Body.String())
	}
	var applyResp ddns.ApplyResponse
	_ = json.Unmarshal(w.Body.Bytes(), &applyResp)
	if !applyResp.Success || applyResp.Record == nil || applyResp.Record.LastIP != "2001:db8:1::10" {
		t.Fatalf("unexpected apply response: %+v", applyResp)
	}
	recID := applyResp.Record.ID

	// 9. 同一 Plan 再次执行 -> 409 已消费
	if wReuse := env.do(http.MethodPost, "/api/ddns/plans/"+preview.PlanID+"/apply", env.adminTok, ""); wReuse.Code != http.StatusConflict {
		t.Fatalf("expected 409 when re-applying single-use plan, got %d", wReuse.Code)
	}

	// 10. 验证被记录引用的 provider 和 ip_source 拒绝删除（409 并列出引用记录）
	wDelProv := env.do(http.MethodDelete, "/api/ddns/providers/"+prov.ID, env.adminTok, "")
	if wDelProv.Code != http.StatusConflict || !strings.Contains(wDelProv.Body.String(), "nas.example.com") {
		t.Fatalf("expected 409 referencing_records on provider delete, got %d %s", wDelProv.Code, wDelProv.Body.String())
	}
	wDelSrc := env.do(http.MethodDelete, "/api/ddns/ip-sources/"+src.ID, env.adminTok, "")
	if wDelSrc.Code != http.StatusConflict || !strings.Contains(wDelSrc.Body.String(), "nas.example.com") {
		t.Fatalf("expected 409 referencing_records on ip_source delete, got %d %s", wDelSrc.Code, wDelSrc.Body.String())
	}

	// 11. PATCH 仅允许修改 enabled；包含其他字段返回 400
	if wBadPatch := env.do(http.MethodPatch, "/api/ddns/records/"+recID, env.adminTok, `{"enabled":false,"ttl":60}`); wBadPatch.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for PATCH with extra fields, got %d %s", wBadPatch.Code, wBadPatch.Body.String())
	}
	if wPatch := env.do(http.MethodPatch, "/api/ddns/records/"+recID, env.adminTok, `{"enabled":false}`); wPatch.Code != http.StatusOK {
		t.Fatalf("expected 200 for PATCH enabled=false, got %d %s", wPatch.Code, wPatch.Body.String())
	}
	if wPatch := env.do(http.MethodPatch, "/api/ddns/records/"+recID, env.adminTok, `{"enabled":true}`); wPatch.Code != http.StatusOK {
		t.Fatalf("expected 200 for PATCH enabled=true, got %d", wPatch.Code)
	}

	// 12. 定时同步：IP 未变化时不写审计；模拟前缀变更后再同步，应自动更新远端并写入 system:ddns 审计！
	beforeSyncAudits, _ := env.auditSvc.Query(ctx, audit.QueryFilter{Actor: "system:ddns"})
	if err := env.ddnsSvc.RunScheduledSync(ctx); err != nil {
		t.Fatal(err)
	}
	afterNoopAudits, _ := env.auditSvc.Query(ctx, audit.QueryFilter{Actor: "system:ddns"})
	if afterNoopAudits.TotalItems != beforeSyncAudits.TotalItems {
		t.Fatalf("expected no scheduled update when IP unchanged")
	}

	env.sys.SetAddrs([]netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24, Scope: netx.ScopeGlobal},
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:2::99"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 7200},
	})
	if err := env.ddnsSvc.RunScheduledSync(ctx); err != nil {
		t.Fatal(err)
	}
	snap := env.ddnsSvc.Registry().FakeStore().Snapshot(prov.ID)
	if len(snap) != 1 || snap[0].Value != "2001:db8:2::10" {
		t.Fatalf("expected remote updated to 2001:db8:2::10 after prefix change, got %+v", snap)
	}
	afterChangeAudits, _ := env.auditSvc.Query(ctx, audit.QueryFilter{Actor: "system:ddns", Action: "ddns.sync"})
	if afterChangeAudits.TotalItems != 1 {
		t.Fatalf("expected 1 system:ddns sync audit entry, got %d", afterChangeAudits.TotalItems)
	}

	// 13. 验证 secret.Resolve 审计存在且调用方为 ddns，且审计日志无凭据明文
	secAudits, _ := env.auditSvc.Query(ctx, audit.QueryFilter{Action: audit.ActionSecretResolve})
	if secAudits.TotalItems == 0 {
		t.Fatalf("expected secret.resolve audit entries")
	}
	rawAudits, _ := json.Marshal(secAudits.Items)
	if strings.Contains(string(rawAudits), secretPlain) {
		t.Fatalf("secret plaintext leaked in audit logs")
	}

	// 14. 预览删除（默认 delete_remote=false）：只删本地，保留远端记录
	wDelPlan := env.do(http.MethodPost, "/api/ddns/records/"+recID+"/plan", env.adminTok, `{"action":"delete"}`)
	if wDelPlan.Code != http.StatusOK {
		t.Fatalf("preview delete: %d %s", wDelPlan.Code, wDelPlan.Body.String())
	}
	var delPreview ddns.PlanPreview
	_ = json.Unmarshal(wDelPlan.Body.Bytes(), &delPreview)
	if delPreview.DeleteRemote || delPreview.Plan.Changes[0].Op != reconcile.OpNoop {
		t.Fatalf("expected default delete_remote=false (noop on remote), got %+v", delPreview)
	}
	wDelApply := env.do(http.MethodPost, "/api/ddns/plans/"+delPreview.PlanID+"/apply", env.adminTok, "")
	if wDelApply.Code != http.StatusOK {
		t.Fatalf("apply delete: %d %s", wDelApply.Code, wDelApply.Body.String())
	}
	if len(env.ddnsSvc.Registry().FakeStore().Snapshot(prov.ID)) != 1 {
		t.Fatalf("expected remote record preserved when delete_remote=false")
	}
}

func TestDDNSLocalPersistFailureManualActionsAndBackoff(t *testing.T) {
	t.Parallel()
	env := setupDDNSTestEnv(t, true, "")
	ctx := context.Background()

	prov, err := env.ddnsSvc.CreateProvider(ctx, env.adminID, "", ddns.ProviderInput{Name: "p1", Type: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	src, err := env.ddnsSvc.CreateIPSource(ctx, env.adminID, "", ddns.IPSourceInput{
		Name:   "v6",
		Kind:   ipsource.KindInterface,
		Family: 6,
		Params: json.RawMessage(`{"interface":"eth0"}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 远端已创建但本地落库失败 -> 返回 LocalPersistFailed + ManualActions + 写入审计
	prev, err := env.ddnsSvc.PreviewCreatePlan(ctx, env.adminID, ddns.RecordDraft{
		Provider: prov.ID,
		Zone:     "example.com",
		Name:     "nas",
		Type:     "AAAA",
		Source:   src.ID,
		TTL:      300,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.ddnsSvc.SetLocalPersistHook(func(string) error {
		return errors.New("simulated sqlite disk full")
	})
	resp, applyErr := env.ddnsSvc.ApplyPlan(ctx, env.adminID, "192.0.2.1", prev.PlanID)
	if applyErr == nil || resp == nil || !resp.LocalPersistFailed || len(resp.ManualActions) == 0 {
		t.Fatalf("expected LocalPersistFailed with ManualActions, got resp=%+v err=%v", resp, applyErr)
	}
	failAudits, _ := env.auditSvc.Query(ctx, audit.QueryFilter{Action: "ddns.apply.local_persist_failed"})
	if failAudits.TotalItems != 1 {
		t.Fatalf("expected local_persist_failed audit log, got %d", failAudits.TotalItems)
	}

	// 2. 恢复落库，正常创建记录后模拟地址消失/非法地址触发指数退避（1m -> 2m）
	env.ddnsSvc.SetLocalPersistHook(nil)
	prev2, err := env.ddnsSvc.PreviewCreatePlan(ctx, env.adminID, ddns.RecordDraft{
		Provider: prov.ID,
		Zone:     "example.com",
		Name:     "home",
		Type:     "AAAA",
		Source:   src.ID,
		TTL:      300,
	})
	if err != nil {
		t.Fatal(err)
	}
	applied, err := env.ddnsSvc.ApplyPlan(ctx, env.adminID, "192.0.2.1", prev2.PlanID)
	if err != nil || !applied.Success {
		t.Fatalf("apply normal create: %+v %v", applied, err)
	}

	// 仅保留 ULA 地址（合法性校验应拒绝写入公网 DNS）
	env.sys.SetAddrs([]netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("fd00::1"), PrefixLen: 64, Scope: netx.ScopeGlobal},
	})
	_ = env.ddnsSvc.RunScheduledSync(ctx)
	r1, _ := env.ddnsSvc.GetRecord(applied.Record.ID)
	if r1.FailCount != 1 || r1.LastError == "" || r1.NextRetryAt == "" {
		t.Fatalf("expected fail_count=1 and backoff set, got %+v", r1)
	}
	// 30 秒内仍在退避中，RunScheduledSync 应跳过（fail_count 保持 1）
	env.advance(30 * time.Second)
	_ = env.ddnsSvc.RunScheduledSync(ctx)
	r1b, _ := env.ddnsSvc.GetRecord(applied.Record.ID)
	if r1b.FailCount != 1 {
		t.Fatalf("expected backoff to skip retry within 1m, got fail_count=%d", r1b.FailCount)
	}
	// 满 1 分钟后重试失败，fail_count=2，下一次退避为 2 分钟
	env.advance(31 * time.Second)
	_ = env.ddnsSvc.RunScheduledSync(ctx)
	r2, _ := env.ddnsSvc.GetRecord(applied.Record.ID)
	if r2.FailCount != 2 {
		t.Fatalf("expected fail_count=2 after 1m retry, got %+v", r2)
	}
}

func TestDDNSAuthoritativeNSVerificationWarnOnlyNoRollback(t *testing.T) {
	t.Parallel()
	// 启动本地 miekg/dns 权威服务器模拟解析结果（先返回不一致，再返回一致）
	var (
		mu       sync.RWMutex
		servedIP = "2001:db8:99::99"
	)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := pc.LocalAddr().String()
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			mu.RLock()
			ip := servedIP
			mu.RUnlock()
			for _, q := range r.Question {
				if q.Name == "nsverify.example.com." && q.Qtype == dns.TypeAAAA {
					m.Answer = append(m.Answer, &dns.AAAA{
						Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
						AAAA: net.ParseIP(ip),
					})
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })

	env := setupDDNSTestEnv(t, true, dnsAddr)
	ctx := context.Background()

	prov, _ := env.ddnsSvc.CreateProvider(ctx, env.adminID, "", ddns.ProviderInput{Name: "p1", Type: "fake"})
	src, _ := env.ddnsSvc.CreateIPSource(ctx, env.adminID, "", ddns.IPSourceInput{
		Name:   "v6",
		Kind:   ipsource.KindInterface,
		Family: 6,
		Params: json.RawMessage(`{"interface":"eth0"}`),
	})

	// 1. 权威 NS 返回旧值（不一致）-> 产生 warning，但绝不回滚远端记录！
	prev, err := env.ddnsSvc.PreviewCreatePlan(ctx, env.adminID, ddns.RecordDraft{
		Provider: prov.ID,
		Zone:     "example.com",
		Name:     "nsverify",
		Type:     "AAAA",
		Source:   src.ID,
		TTL:      300,
		VerifyNS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := env.ddnsSvc.ApplyPlan(ctx, env.adminID, "", prev.PlanID)
	if err != nil || !resp.Success {
		t.Fatalf("apply should succeed even when NS mismatches: %+v %v", resp, err)
	}
	if resp.NSVerified == nil || *resp.NSVerified || len(resp.Warnings) == 0 {
		t.Fatalf("expected NSVerified=false with warning, got %+v", resp)
	}
	snap := env.ddnsSvc.Registry().FakeStore().Snapshot(prov.ID)
	if len(snap) != 1 || snap[0].Value != "2001:db8:1::10" {
		t.Fatalf("remote record must NOT be rolled back on NS mismatch: %+v", snap)
	}

	// 2. 权威 NS 同步为最新值 -> 验证通过且无 warning
	mu.Lock()
	servedIP = "2001:db8:1::10"
	mu.Unlock()
	ok, warn := env.ddnsSvc.VerifyAuthoritativeNS(ctx, "example.com", "nsverify.example.com", "AAAA", "2001:db8:1::10")
	if !ok || warn != "" {
		t.Fatalf("expected authoritative NS match, got ok=%v warn=%q", ok, warn)
	}
}

func TestDDNSConcurrentSyncMutexAndFakeHiddenByDefault(t *testing.T) {
	t.Parallel()
	// 默认配置下 fake 不可见、不可创建
	defaultEnv := setupDDNSTestEnv(t, false, "")
	wMeta := defaultEnv.do(http.MethodGet, "/api/ddns/meta", defaultEnv.adminTok, "")
	if strings.Contains(wMeta.Body.String(), `"fake"`) || !strings.Contains(wMeta.Body.String(), `"fake_provider_enabled":false`) {
		t.Fatalf("fake provider leaked in default meta: %s", wMeta.Body.String())
	}
	if wCreate := defaultEnv.do(http.MethodPost, "/api/ddns/providers", defaultEnv.adminTok, `{"name":"x","type":"fake"}`); wCreate.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 creating fake provider by default, got %d", wCreate.Code)
	}

	// 并发同步同一条记录，race detector 下无竞争且状态一致
	env := setupDDNSTestEnv(t, true, "")
	ctx := context.Background()
	prov, _ := env.ddnsSvc.CreateProvider(ctx, env.adminID, "", ddns.ProviderInput{Name: "p1", Type: "fake"})
	src, _ := env.ddnsSvc.CreateIPSource(ctx, env.adminID, "", ddns.IPSourceInput{
		Name:   "v6",
		Kind:   ipsource.KindInterface,
		Family: 6,
		Params: json.RawMessage(`{"interface":"eth0"}`),
	})
	prev, _ := env.ddnsSvc.PreviewCreatePlan(ctx, env.adminID, ddns.RecordDraft{
		Provider: prov.ID,
		Zone:     "example.com",
		Name:     "race",
		Type:     "AAAA",
		Source:   src.ID,
		TTL:      300,
	})
	applied, err := env.ddnsSvc.ApplyPlan(ctx, env.adminID, "", prev.PlanID)
	if err != nil {
		t.Fatal(err)
	}

	env.sys.SetAddrs([]netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:7::77"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 7200},
	})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				_, _ = env.ddnsSvc.SyncRecord(ctx, env.adminID, "", applied.Record.ID)
			} else {
				_ = env.ddnsSvc.RunScheduledSync(ctx)
			}
		}(i)
	}
	wg.Wait()

	snap := env.ddnsSvc.Registry().FakeStore().Snapshot(prov.ID)
	if len(snap) != 1 || snap[0].Value != "2001:db8:7::77" {
		t.Fatalf("expected single consistent remote record after concurrent syncs, got %+v", snap)
	}
}

// TestSyncSingleRecordRelocksOnRenameAndRechecksEnabled 验证：
// 1. 定时同步列出记录后、加锁之前若记录被改名，必须释放旧键锁并用新键重试，写入远端时严格持有新键的锁；
// 2. 加锁后重新检查 enabled 与 next_retry_at，刚停用或刚进入退避冷却的记录不得再被同步。
func TestSyncSingleRecordRelocksOnRenameAndRechecksEnabled(t *testing.T) {
	t.Parallel()
	env := setupDDNSTestEnv(t, true, "")
	ctx := context.Background()

	prov, err := env.ddnsSvc.CreateProvider(ctx, env.adminID, "", ddns.ProviderInput{Name: "p1", Type: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	src, err := env.ddnsSvc.CreateIPSource(ctx, env.adminID, "", ddns.IPSourceInput{
		Name:   "v6",
		Kind:   ipsource.KindInterface,
		Family: 6,
		Params: json.RawMessage(`{"interface":"eth0"}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	prev, err := env.ddnsSvc.PreviewCreatePlan(ctx, env.adminID, ddns.RecordDraft{
		Provider: prov.ID,
		Zone:     "example.com",
		Name:     "old",
		Type:     "AAAA",
		Source:   src.ID,
		TTL:      300,
	})
	if err != nil {
		t.Fatal(err)
	}
	created, err := env.ddnsSvc.ApplyPlan(ctx, env.adminID, "", prev.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	recID := created.Record.ID

	// 场景 1：在定时同步首次加锁前把记录改名为 renamed.example.com，同时接口 IP 发生变化。
	env.sys.SetAddrs([]netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:8::88"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 7200},
	})

	var (
		renamedOnce   bool
		attemptedKeys []string
		lockedName    string
		newKeyHeld    bool
		oldKeyHeld    bool
	)
	env.ddnsSvc.SetSyncLockHooks(
		func(id, key string) {
			attemptedKeys = append(attemptedKeys, key)
			if !renamedOnce {
				renamedOnce = true
				rec, findErr := env.app.FindRecordById("dns_records", id)
				if findErr != nil {
					t.Errorf("find record for rename: %v", findErr)
					return
				}
				rec.Set("name", "renamed.example.com")
				rec.Set("remote_id", "")
				if saveErr := env.app.Save(rec); saveErr != nil {
					t.Errorf("save renamed record: %v", saveErr)
				}
			}
		},
		func(heldKey, recName string) {
			lockedName = recName
			newKeyHeld = env.ddnsSvc.IsLockKeyHeldForTest(prov.ID, "example.com", "renamed.example.com", "AAAA")
			oldKeyHeld = env.ddnsSvc.IsLockKeyHeldForTest(prov.ID, "example.com", "old.example.com", "AAAA")
			if !strings.Contains(heldKey, "renamed.example.com") {
				t.Errorf("expected held lock key for renamed.example.com, got %q", heldKey)
			}
		},
	)

	if err := env.ddnsSvc.RunScheduledSync(ctx); err != nil {
		t.Fatalf("RunScheduledSync failed: %v", err)
	}
	env.ddnsSvc.SetSyncLockHooks(nil, nil)

	if len(attemptedKeys) != 2 {
		t.Fatalf("expected 2 lock attempts (old key -> relock new key), got %v", attemptedKeys)
	}
	if lockedName != "renamed.example.com" || !newKeyHeld || oldKeyHeld {
		t.Fatalf("expected sync to hold only new key lock for renamed.example.com; got name=%q newHeld=%v oldHeld=%v",
			lockedName, newKeyHeld, oldKeyHeld)
	}

	var foundRenamed bool
	for _, r := range env.ddnsSvc.Registry().FakeStore().Snapshot(prov.ID) {
		if r.Name == "renamed.example.com" && r.Value == "2001:db8:8::88" {
			foundRenamed = true
		}
	}
	if !foundRenamed {
		t.Fatalf("expected renamed.example.com to be synced to 2001:db8:8::88, got %+v",
			env.ddnsSvc.Registry().FakeStore().Snapshot(prov.ID))
	}

	// 场景 2：在定时同步加锁前用户停用该记录，即使 IP 再次变化也不得再同步远端。
	env.sys.SetAddrs([]netx.IPAddrInfo{
		{LinkIndex: 2, LinkName: "eth0", IP: netip.MustParseAddr("2001:db8:9::99"), PrefixLen: 64, Scope: netx.ScopeGlobal, ValidLft: 7200},
	})
	env.ddnsSvc.SetSyncLockHooks(func(id, _ string) {
		if _, err := env.ddnsSvc.SetRecordEnabled(ctx, env.adminID, "", id, false); err != nil {
			t.Errorf("disable record before lock: %v", err)
		}
	}, nil)
	if err := env.ddnsSvc.RunScheduledSync(ctx); err != nil {
		t.Fatalf("RunScheduledSync after disable failed: %v", err)
	}
	env.ddnsSvc.SetSyncLockHooks(nil, nil)

	for _, r := range env.ddnsSvc.Registry().FakeStore().Snapshot(prov.ID) {
		if r.Name == "renamed.example.com" && r.Value == "2001:db8:9::99" {
			t.Fatalf("disabled record must NOT be synced to remote")
		}
	}

	// 场景 3：重新启用后，在加锁前被写入未来退避时间 next_retry_at，定时同步同样应跳过。
	if _, err := env.ddnsSvc.SetRecordEnabled(ctx, env.adminID, "", recID, true); err != nil {
		t.Fatal(err)
	}
	env.ddnsSvc.SetSyncLockHooks(func(id, _ string) {
		rec, findErr := env.app.FindRecordById("dns_records", id)
		if findErr == nil {
			rec.Set("next_retry_at", env.now.UTC().Add(5*time.Minute).Format(time.RFC3339))
			_ = env.app.Save(rec)
		}
	}, nil)
	if err := env.ddnsSvc.RunScheduledSync(ctx); err != nil {
		t.Fatalf("RunScheduledSync with concurrent backoff failed: %v", err)
	}
	env.ddnsSvc.SetSyncLockHooks(nil, nil)

	for _, r := range env.ddnsSvc.Registry().FakeStore().Snapshot(prov.ID) {
		if r.Name == "renamed.example.com" && r.Value == "2001:db8:9::99" {
			t.Fatalf("record in backoff window must NOT be synced to remote")
		}
	}
}

// TestApplyPlanDetectsLocalConfigDrift 验证：同一记录存在两份并发更新预览时，
// 先执行第一份（哪怕仅变更本地字段而不改远端），第二份执行时必须返回 409 Conflict 且不覆盖前一次修改。
func TestApplyPlanDetectsLocalConfigDrift(t *testing.T) {
	t.Parallel()
	env := setupDDNSTestEnv(t, true, "")
	ctx := context.Background()

	prov, _ := env.ddnsSvc.CreateProvider(ctx, env.adminID, "", ddns.ProviderInput{Name: "p1", Type: "fake"})
	src, _ := env.ddnsSvc.CreateIPSource(ctx, env.adminID, "", ddns.IPSourceInput{
		Name:   "v6",
		Kind:   ipsource.KindInterface,
		Family: 6,
		Params: json.RawMessage(`{"interface":"eth0"}`),
	})

	createPrev, err := env.ddnsSvc.PreviewCreatePlan(ctx, env.adminID, ddns.RecordDraft{
		Provider: prov.ID,
		Zone:     "example.com",
		Name:     "drift",
		Type:     "AAAA",
		Source:   src.ID,
		TTL:      300,
		VerifyNS: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	created, err := env.ddnsSvc.ApplyPlan(ctx, env.adminID, "", createPrev.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	recID := created.Record.ID

	// 并发生成两份 update 预览：planA 仅打开 verify_ns（远端无变化），planB 修改 TTL 为 600 且 verify_ns=false。
	planA, err := env.ddnsSvc.PreviewRecordPlan(ctx, env.adminID, recID, ddns.RecordPlanRequest{
		Action: ddns.PlanActionUpdate,
		Draft: &ddns.RecordDraft{
			Provider: prov.ID,
			Zone:     "example.com",
			Name:     "drift",
			Type:     "AAAA",
			Source:   src.ID,
			TTL:      300,
			VerifyNS: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	planB, err := env.ddnsSvc.PreviewRecordPlan(ctx, env.adminID, recID, ddns.RecordPlanRequest{
		Action: ddns.PlanActionUpdate,
		Draft: &ddns.RecordDraft{
			Provider: prov.ID,
			Zone:     "example.com",
			Name:     "drift",
			Type:     "AAAA",
			Source:   src.ID,
			TTL:      600,
			VerifyNS: false,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 先执行 planA -> 成功
	if _, err := env.ddnsSvc.ApplyPlan(ctx, env.adminID, "", planA.PlanID); err != nil {
		t.Fatalf("apply planA failed: %v", err)
	}

	// 再通过 HTTP 执行 planB -> 必须返回 409 Conflict (local_drifted)，不能覆盖 planA 的 verify_ns=true！
	w := env.do(http.MethodPost, "/api/ddns/plans/"+planB.PlanID+"/apply", env.adminTok, "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "local_drifted") {
		t.Fatalf("expected 409 local_drifted when applying stale planB, got %d %s", w.Code, w.Body.String())
	}

	recAfter, err := env.ddnsSvc.GetRecord(recID)
	if err != nil {
		t.Fatal(err)
	}
	if !recAfter.VerifyNS || recAfter.TTL != 300 {
		t.Fatalf("expected planA changes preserved (verify_ns=true, ttl=300), got %+v", recAfter)
	}
}

func TestValidateProviderFailureAuditRedacted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	const (
		sentinelPass   = "SENTINEL_DDNS_PASS_301"
		sentinelBearer = "SENTINEL_DDNS_BEARER_302"
		sentinelQuery  = "SENTINEL_DDNS_QUERY_303"
	)
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"auth failed for https://u:` + sentinelPass + `@api.example.com/v4?api_key=` + sentinelQuery + ` Authorization: Bearer ` + sentinelBearer + `"}]}`))
	}))
	defer cfSrv.Close()

	dir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(dir, "pb_data"))
	auditSvc := audit.NewService(app, nil)
	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	netMgr := netx.NewManager(netx.Config{DNSUpstreams: []string{"127.0.0.1:1"}})
	reg := provider.NewRegistry(provider.RegistryConfig{
		NetMgr:         netMgr,
		CloudflareBase: cfSrv.URL,
	})
	svc, err := ddns.NewService(ddns.ServiceConfig{
		App:        app,
		NetMgr:     netMgr,
		Secrets:    secSvc,
		Audit:      auditSvc,
		Reconciler: reconcile.NewExecutor(auditSvc),
		Registry:   reg,
		IPResolver: ipsource.NewResolver(netMgr, nil, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)

	cred, err := secSvc.Create(ctx, "admin1", "192.0.2.1", secret.CreateInput{
		Name:  "cf-redact-test",
		Kind:  secret.KindCloudflare,
		Value: `{"api_token":"cf-dummy-token-value"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	prov, err := svc.CreateProvider(ctx, "admin1", "192.0.2.1", ddns.ProviderInput{
		Name:       "cf-test",
		Type:       provider.TypeCloudflare,
		Credential: cred.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := svc.ValidateProvider(ctx, "admin1", "192.0.2.1", prov.ID); err == nil {
		t.Fatal("expected ValidateProvider error")
	}

	page, qErr := auditSvc.Query(ctx, audit.QueryFilter{Action: "ddns.provider.validate"})
	if qErr != nil || len(page.Items) != 1 {
		t.Fatalf("query ddns audit: len=%d err=%v", len(page.Items), qErr)
	}
	raw, _ := json.Marshal(page.Items[0])
	stored := string(raw)
	for _, s := range []string{sentinelPass, sentinelBearer, sentinelQuery} {
		if strings.Contains(stored, s) {
			t.Errorf("sentinel %q leaked in ddns audit log: %s", s, stored)
		}
	}
}

func TestValidateNamedProviderRefCheckersEnforcesBidirectionalSetAndNoUnnamed(t *testing.T) {
	t.Parallel()
	app := pbtest.NewApp(t)
	auditSvc := audit.NewService(app, nil)
	noop := func(context.Context, string) ([]ddns.RefRecord, error) { return nil, nil }

	newDDNS := func(t *testing.T) *ddns.Service {
		t.Helper()
		svc, err := ddns.NewService(ddns.ServiceConfig{
			App:        app,
			Audit:      auditSvc,
			Reconciler: reconcile.NewExecutor(auditSvc),
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(svc.Stop)
		return svc
	}

	t.Run("empty_module_name_and_nil_checker_rejected", func(t *testing.T) {
		svc := newDDNS(t)
		if err := svc.RegisterNamedProviderRefChecker("", noop); !errors.Is(err, ddns.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for empty module name, got %v", err)
		}
		if err := svc.RegisterNamedProviderRefChecker("   ", noop); !errors.Is(err, ddns.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for whitespace module name, got %v", err)
		}
		if err := svc.RegisterNamedProviderRefChecker("acme", nil); !errors.Is(err, ddns.ErrDependencyMissing) {
			t.Fatalf("expected ErrDependencyMissing for nil callback, got %v", err)
		}
		if err := svc.ValidateRequiredDeps(); !errors.Is(err, ddns.ErrDependencyMissing) {
			t.Fatalf("expected rejected registrations not to satisfy ValidateRequiredDeps, got %v", err)
		}
	})

	t.Run("empty_required_modules_rejected", func(t *testing.T) {
		svc := newDDNS(t)
		if err := svc.RegisterNamedProviderRefChecker("acme", noop); err != nil {
			t.Fatal(err)
		}
		if err := svc.ValidateNamedProviderRefCheckers(); !errors.Is(err, ddns.ErrDependencyMissing) {
			t.Fatalf("expected ErrDependencyMissing for empty requiredModules, got %v", err)
		}
	})

	t.Run("unnamed_checker_mixed_with_named_rejected", func(t *testing.T) {
		svc := newDDNS(t)
		if err := svc.RegisterNamedProviderRefChecker("acme", noop); err != nil {
			t.Fatal(err)
		}
		svc.RegisterProviderRefCheckerForTest(noop)
		if err := svc.ValidateNamedProviderRefCheckers("acme"); !errors.Is(err, ddns.ErrDependencyMissing) {
			t.Fatalf("expected ErrDependencyMissing when unnamed provider checker is present, got %v", err)
		}
	})

	t.Run("unexpected_extra_module_rejected", func(t *testing.T) {
		svc := newDDNS(t)
		if err := svc.RegisterNamedProviderRefChecker("acme", noop); err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterNamedProviderRefChecker("undeclared_extra", noop); err != nil {
			t.Fatal(err)
		}
		err := svc.ValidateNamedProviderRefCheckers("acme")
		if !errors.Is(err, ddns.ErrDependencyMissing) || !strings.Contains(err.Error(), "undeclared_extra") {
			t.Fatalf("expected ErrDependencyMissing mentioning undeclared_extra, got %v", err)
		}
	})

	t.Run("exact_named_set_succeeds", func(t *testing.T) {
		svc := newDDNS(t)
		if err := svc.RegisterNamedProviderRefChecker("acme", noop); err != nil {
			t.Fatal(err)
		}
		if err := svc.RegisterNamedProviderRefChecker("exposure", noop); err != nil {
			t.Fatal(err)
		}
		if err := svc.ValidateNamedProviderRefCheckers("acme", "exposure"); err != nil {
			t.Fatalf("expected exact named set to succeed, got %v", err)
		}
	})
}
