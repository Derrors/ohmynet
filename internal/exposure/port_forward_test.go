package exposure_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd/igdmock"
	"github.com/Derrors/ohmynet/internal/exposure"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type pfStubNetdiagSnapshot struct {
	mu   sync.RWMutex
	snap *device.NetdiagTopologySnapshot
}

func (p *pfStubNetdiagSnapshot) Set(s *device.NetdiagTopologySnapshot) {
	p.mu.Lock()
	p.snap = s
	p.mu.Unlock()
}

func (p *pfStubNetdiagSnapshot) LatestTopologySnapshot(_ context.Context) (*device.NetdiagTopologySnapshot, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.snap == nil {
		return nil, nil
	}
	cp := *p.snap
	return &cp, nil
}

type pfStubExposureNetdiag struct {
	mu    sync.RWMutex
	paths []netdiag.ExposurePath
	genAt time.Time
}

func (n *pfStubExposureNetdiag) ExposurePaths() ([]netdiag.ExposurePath, time.Time, bool) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if len(n.paths) == 0 {
		return nil, time.Time{}, false
	}
	return append([]netdiag.ExposurePath(nil), n.paths...), n.genAt, true
}

func (n *pfStubExposureNetdiag) InboundIPv6Port(_ int) (bool, time.Time, bool) {
	return false, time.Time{}, false
}

type pfE2EEnv struct {
	app         core.App
	auditSvc    *audit.Service
	secretSvc   *secret.Service
	reconciler  *reconcile.Executor
	ddnsSvc     *ddns.Service
	acmeSvc     *acme.Service
	ingressSvc  *ingress.Service
	deviceSvc   *device.Service
	exposureSvc *exposure.Service
	mock        *igdmock.Server
	locator     *igdmock.MockLocator
	devNetdiag  *pfStubNetdiagSnapshot
	expNetdiag  *pfStubExposureNetdiag
	mux         http.Handler
	adminTok    string
	viewerTok   string
	dnsProvID   string
	basicSecID  string
	nowMu       sync.Mutex
	now         time.Time
}

func (e *pfE2EEnv) Now() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.now
}

func (e *pfE2EEnv) Advance(d time.Duration) {
	e.nowMu.Lock()
	e.now = e.now.Add(d)
	e.nowMu.Unlock()
}

func (e *pfE2EEnv) doJSON(method, path, token string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func (e *pfE2EEnv) waitJob(t *testing.T, jobID string) exposure.JobDTO {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		rec := e.doJSON(http.MethodGet, "/api/exposure-jobs/"+jobID, e.adminTok, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("get job %s: HTTP %d %s", jobID, rec.Code, rec.Body.String())
		}
		var job exposure.JobDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &job); err != nil {
			t.Fatalf("decode job: %v", err)
		}
		if job.Status != exposure.JobStatusRunning {
			return job
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for job %s", jobID)
	return exposure.JobDTO{}
}

func setupPortForwardE2EEnv(t *testing.T) *pfE2EEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(dir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	now := time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC)
	env := &pfE2EEnv{
		app:        app,
		auditSvc:   audit.NewService(app, nil),
		devNetdiag: &pfStubNetdiagSnapshot{},
		expNetdiag: &pfStubExposureNetdiag{
			genAt: now.Add(-5 * time.Minute),
			paths: []netdiag.ExposurePath{
				{Path: netdiag.PathIPv6Direct, Available: false, ReasonCode: "no_ipv6"},
				{Path: netdiag.PathPortForward, Available: true, ReasonCode: "port_forward_available"},
			},
		},
		now: now,
	}
	env.reconciler = reconcile.NewExecutor(env.auditSvc)

	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	env.secretSvc, err = secret.NewService(app, mk, env.auditSvc)
	if err != nil {
		t.Fatal(err)
	}

	netMgr := netx.NewManager(netx.Config{
		Sys:          &stubSysNet{ipv4: "192.168.1.10", ipv6: "2001:db8:3d::10"},
		DNSUpstreams: []string{"127.0.0.1:1"},
	})
	env.mock = igdmock.New(igdmock.Config{
		WANIPv4: "203.0.113.10",
		Now:     env.Now,
	})
	t.Cleanup(env.mock.Close)
	env.locator = env.mock.Locator("192.168.1.10", "192.168.1.1")
	env.devNetdiag.Set(&device.NetdiagTopologySnapshot{
		Available:             true,
		GeneratedAt:           now.Add(-5 * time.Minute),
		Interface:             "eth0",
		NASIPv4:               "192.168.1.10",
		NASIPv4Prefix:         24,
		GatewayV4:             "192.168.1.1",
		NATType:               "public",
		HasPublicIPv4:         true,
		PublicIPv4:            "203.0.113.10",
		PublicIPv4Consistent:  true,
		PortForwardAvailable:  true,
		PortForwardReasonCode: "port_forward_available",
		RouterFound:           true,
		RouterIsGW:            true,
		RouterWANIPv4:         "203.0.113.10",
	})

	// DDNS（使用 fake provider + igdmock 作为 upnp_wan 来源）
	ddnsReg := provider.NewRegistry(provider.RegistryConfig{
		NetMgr:     netMgr,
		EnableFake: true,
	})
	env.ddnsSvc, err = ddns.NewService(ddns.ServiceConfig{
		App:        app,
		NetMgr:     netMgr,
		Secrets:    env.secretSvc,
		Audit:      env.auditSvc,
		Reconciler: env.reconciler,
		Registry:   ddnsReg,
		IPResolver: ipsource.NewResolver(netMgr, env.mock, nil),
		Now:        env.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Ingress（配置双栈 direct_listen [::]:8443）
	env.ingressSvc, err = ingress.NewService(ingress.ServiceConfig{
		App:           app,
		NetMgr:        netMgr,
		Secrets:       env.secretSvc,
		Audit:         env.auditSvc,
		Reconciler:    env.reconciler,
		AdminHTTPAddr: "127.0.0.1:8787",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.ingressSvc.UpdateSettings(ctx, "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"[::]:8443"},
	}); err != nil {
		t.Fatal(err)
	}

	// 创建 DNS provider（供证书记录和 Exposure 使用）
	zones := []string{"example.com"}
	prov, err := env.ddnsSvc.CreateProvider(ctx, "admin", "127.0.0.1", ddns.ProviderInput{
		Name:  "fake-dns",
		Type:  provider.TypeFake,
		Zones: &zones,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.dnsProvID = prov.ID

	// ACME（预置 *.example.com 有效覆盖证书，确保 ACME 步骤确定性复用，不依赖外网）
	env.acmeSvc, err = acme.NewService(acme.ServiceConfig{
		App:              app,
		NetMgr:           netMgr,
		Secrets:          env.secretSvc,
		Audit:            env.auditSvc,
		Reconciler:       env.reconciler,
		Registry:         ddnsReg,
		DNSProviders:     testACMEDNSProviderAdapter{svc: env.ddnsSvc},
		IngressHostnames: testACMEIngressHostnameAdapter{svc: env.ingressSvc},
		OnCertUpdated:    env.ingressSvc.ReloadCertificates,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.ingressSvc.SetCertificateProvider(testIngressCertProviderAdapter{svc: env.acmeSvc})
	accKeySec, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "pf-acme-account-key",
		Kind:  secret.KindACMEAccount,
		Value: "dummy-account-key-for-seeded-cert",
	})
	if err != nil {
		t.Fatal(err)
	}
	accCol, _ := app.FindCollectionByNameOrId(collections.CollectionACMEAccounts)
	accRec := core.NewRecord(accCol)
	accRec.Set("ca", acme.CACustom)
	accRec.Set("directory_url", "https://127.0.0.1:14000/dir")
	accRec.Set("email", "pf@example.com")
	accRec.Set("key", accKeySec.ID)
	if err := app.Save(accRec); err != nil {
		t.Fatal(err)
	}
	caCert, caKey, _ := generateTestRootCA(t)
	certPEM, keyPEM := signLeafWithRootCA(t, caCert, caKey, []string{"*.example.com"})
	keySec, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "wildcard-example-key",
		Kind:  secret.KindTLSKey,
		Value: string(keyPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	certCol, _ := app.FindCollectionByNameOrId(collections.CollectionCertificates)
	certRec := core.NewRecord(certCol)
	certRec.Set("domains", `["*.example.com"]`)
	certRec.Set("account", accRec.Id)
	certRec.Set("dns_provider", env.dnsProvID)
	certRec.Set("key_type", acme.KeyTypeEC256)
	certRec.Set("status", acme.StatusValid)
	certRec.Set("cert_pem", string(certPEM))
	certRec.Set("key", keySec.ID)
	certRec.Set("not_before", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	certRec.Set("not_after", time.Now().Add(30*24*time.Hour).UTC().Format(time.RFC3339))
	certRec.Set("deploy_ingress", true)
	if err := app.Save(certRec); err != nil {
		t.Fatal(err)
	}

	// Device + upnpigd.Client（绑定 igdmock）
	var devSvcRef atomic.Pointer[device.Service]
	pmClient := upnpigd.NewClient(upnpigd.ClientConfig{
		NetMgr:  netMgr,
		Locator: env.locator,
		EnabledCheck: func() bool {
			s := devSvcRef.Load()
			return s != nil && s.IsPortMappingEnabled()
		},
		AdminPort:          env.ingressSvc.AdminHTTPPort,
		MinRequestInterval: -1,
		Timeout:            2 * time.Second,
	})
	env.deviceSvc, err = device.NewService(device.ServiceConfig{
		App:        app,
		Audit:      env.auditSvc,
		NetMgr:     netMgr,
		Reconciler: env.reconciler,
		PortMapper: pmClient,
		AdminPort:  env.ingressSvc.AdminHTTPPort,
		Netdiag:    env.devNetdiag,
		Clock:      env.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	devSvcRef.Store(env.deviceSvc)

	// Exposure 服务
	env.exposureSvc, err = exposure.NewService(exposure.ServiceConfig{
		App:          app,
		Reconciler:   env.reconciler,
		Audit:        env.auditSvc,
		Secrets:      env.secretSvc,
		Devices:      env.deviceSvc,
		PortMappings: env.deviceSvc,
		DDNS:         env.ddnsSvc,
		ACME:         env.acmeSvc,
		Ingress:      env.ingressSvc,
		Netdiag:      env.expNetdiag,
		Now:          env.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 创建 basic_auth 密钥
	basicSec, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "basic-auth-test",
		Kind:  secret.KindBasicAuth,
		Value: "alice:StrongPass123!",
	})
	if err != nil {
		t.Fatal(err)
	}
	env.basicSecID = basicSec.ID

	// HTTP 路由与管理员/访客令牌
	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: app, Router: router}
	env.deviceSvc.RegisterRoutes(se)
	env.exposureSvc.RegisterRoutes(se)
	env.mux, err = router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	usersCol, _ := app.FindCollectionByNameOrId(collections.CollectionUsers)
	mkTok := func(email, role string) string {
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
	env.adminTok = mkTok("admin@example.com", "admin")
	env.viewerTok = mkTok("viewer@example.com", "viewer")

	return env
}

// TestPortForwardHTTPAPIEndToEndWithIGDMock 覆盖 M6b C4 / §7 #5：
// 通过真实 HTTP API + igdmock 全链路验证：
// 1. availability 只读接口（含权限校验与零 SOAP 请求）；
// 2. 创建 Service & port_forward Exposure → 预览顺序为 acme → ingress → port_mapping → ddns；
// 3. Apply 后 mock 上存在对应映射且 DNS A 记录等于 mock WAN 地址；
// 4. 注入 DNS 步骤失败 → port_mapping 自动回滚，mock 上映射消失；
// 5. 拆除 Exposure → mock 上映射删除；
// 6. 孤儿扫描 → 生成清理 Plan → 清理后 mock 上孤儿映射消失；
// 7. D11：WAN 退化为 CGNAT 时 DDNS 拒绝更新并使 Exposure 进入 degraded。
func TestPortForwardHTTPAPIEndToEndWithIGDMock(t *testing.T) {
	env := setupPortForwardE2EEnv(t)

	// 1. Viewer 调用 availability 返回 403；Admin 在默认开关关闭时调用返回 port_mapping_disabled 且发 0 SOAP 请求。
	if rec := env.doJSON(http.MethodGet, "/api/exposure/strategies/port_forward/availability", env.viewerTok, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer availability = %d, want 403", rec.Code)
	}
	env.mock.ResetRequests()
	availRec := env.doJSON(http.MethodGet, "/api/exposure/strategies/port_forward/availability", env.adminTok, nil)
	if availRec.Code != http.StatusOK {
		t.Fatalf("availability = %d %s", availRec.Code, availRec.Body.String())
	}
	var avail device.PortForwardAvailability
	_ = json.Unmarshal(availRec.Body.Bytes(), &avail)
	if avail.Available || avail.ReasonCode != device.ReasonPortMappingDisabled {
		t.Fatalf("expected port_mapping_disabled when switch off, got %+v", avail)
	}
	if len(env.mock.Requests()) != 0 {
		t.Fatalf("availability API must send 0 SOAP requests, got %d", len(env.mock.Requests()))
	}

	// 开启全局开关（带 confirm=true）
	if rec := env.doJSON(http.MethodPut, "/api/device/port-mapping/settings", env.adminTok, map[string]any{
		"enabled":       true,
		"lease_seconds": 3600,
		"confirm":       true,
	}); rec.Code != http.StatusOK {
		t.Fatalf("enable port mapping = %d %s", rec.Code, rec.Body.String())
	}

	availRec2 := env.doJSON(http.MethodGet, "/api/exposure/strategies/port_forward/availability", env.adminTok, nil)
	var avail2 device.PortForwardAvailability
	_ = json.Unmarshal(availRec2.Body.Bytes(), &avail2)
	if !avail2.Available || avail2.ReasonCode != "port_forward_available" {
		t.Fatalf("expected available=true after enabling switch, got %+v", avail2)
	}
	if len(env.mock.Requests()) != 0 {
		t.Fatalf("availability API must still send 0 SOAP requests, got %d", len(env.mock.Requests()))
	}

	// 2. 创建 Service 与 port_forward Exposure
	svcRec := env.doJSON(http.MethodPost, "/api/services", env.adminTok, map[string]any{
		"name":   "NAS Photos",
		"scheme": "http",
		"host":   "192.168.1.20",
		"port":   2283,
	})
	if svcRec.Code != http.StatusCreated {
		t.Fatalf("create service = %d %s", svcRec.Code, svcRec.Body.String())
	}
	var svcDTO exposure.ServiceDTO
	_ = json.Unmarshal(svcRec.Body.Bytes(), &svcDTO)

	expRec := env.doJSON(http.MethodPost, "/api/exposures", env.adminTok, map[string]any{
		"service":          svcDTO.ID,
		"hostname":         "photos.example.com",
		"strategy":         "port_forward",
		"tls_mode":         "acme",
		"access":           "public",
		"pf_external_port": 18443,
		"dns_provider":     env.dnsProvID,
	})
	if expRec.Code != http.StatusCreated {
		t.Fatalf("create exposure = %d %s", expRec.Code, expRec.Body.String())
	}
	var expDTO exposure.ExposureDTO
	_ = json.Unmarshal(expRec.Body.Bytes(), &expDTO)

	// 3. 预览 Plan：校验顺序严格为 acme → ingress → port_mapping → ddns（D12）
	planRec := env.doJSON(http.MethodPost, "/api/exposures/"+expDTO.ID+"/plan", env.adminTok, map[string]any{"action": "apply"})
	if planRec.Code != http.StatusOK {
		t.Fatalf("preview plan = %d %s", planRec.Code, planRec.Body.String())
	}
	var preview exposure.PlanPreviewDTO
	if err := json.Unmarshal(planRec.Body.Bytes(), &preview); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	if preview.Plan == nil || len(preview.Plan.Changes) != 4 {
		t.Fatalf("expected 4 changes (acme, ingress, port_mapping, ddns), got %+v", preview.Plan)
	}
	gotOrder := []string{
		preview.Plan.Changes[0].Module,
		preview.Plan.Changes[1].Module,
		preview.Plan.Changes[2].Module,
		preview.Plan.Changes[3].Module,
	}
	wantOrder := []string{acme.ModuleName, ingress.ModuleName, device.ModuleNamePortMapping, ddns.ModuleName}
	for i := range wantOrder {
		if gotOrder[i] != wantOrder[i] {
			t.Fatalf("change order = %v, want %v", gotOrder, wantOrder)
		}
	}
	if len(preview.DNSRecords) != 1 || preview.DNSRecords[0].Type != "A" || preview.DNSRecords[0].Value != "203.0.113.10" {
		t.Fatalf("expected single A record with WAN 203.0.113.10, got %+v", preview.DNSRecords)
	}
	if preview.PortMapping == nil || preview.PortMapping.ExternalPort != 18443 || preview.PortMapping.InternalPort != 8443 {
		t.Fatalf("unexpected port mapping preview: %+v", preview.PortMapping)
	}

	// 4. 执行 Apply：mock 上出现映射、DNS A 记录 == mock WAN、Exposure 变为 active 且回写 pf_internal_port
	applyRec := env.doJSON(http.MethodPost, "/api/exposures/"+expDTO.ID+"/plans/"+preview.PlanID+"/apply", env.adminTok, map[string]any{})
	if applyRec.Code != http.StatusAccepted {
		t.Fatalf("apply = %d %s", applyRec.Code, applyRec.Body.String())
	}
	var accepted exposure.ApplyAcceptedResponse
	_ = json.Unmarshal(applyRec.Body.Bytes(), &accepted)
	job := env.waitJob(t, accepted.JobID)
	if job.Status != exposure.JobStatusSucceeded {
		t.Fatalf("apply job failed: %+v", job)
	}

	mappings := env.mock.Mappings()
	if len(mappings) != 1 || mappings[0].ExternalPort != 18443 || mappings[0].InternalPort != 8443 ||
		mappings[0].InternalClient != "192.168.1.10" || mappings[0].Description != "ohmynet:"+expDTO.ID {
		t.Fatalf("unexpected mock mappings after apply: %+v", mappings)
	}
	dnsOwned, err := env.ddnsSvc.ListOwned(exposure.OwnerKey(expDTO.ID))
	if err != nil || len(dnsOwned) != 1 || dnsOwned[0].Type != "A" || dnsOwned[0].LastIP != "203.0.113.10" {
		t.Fatalf("unexpected owned DNS records after apply: %+v err=%v", dnsOwned, err)
	}
	getExpRec := env.doJSON(http.MethodGet, "/api/exposures/"+expDTO.ID, env.adminTok, nil)
	var activeDTO exposure.ExposureDTO
	_ = json.Unmarshal(getExpRec.Body.Bytes(), &activeDTO)
	if activeDTO.Status != exposure.StatusActive || activeDTO.PFInternalPort != 8443 || activeDTO.StatusDetail == nil || activeDTO.StatusDetail.PortMapping == nil {
		t.Fatalf("unexpected active exposure DTO: %+v", activeDTO)
	}

	// 5. D11：WAN 退化为 CGNAT 时 DDNS 拒绝更新并写入 last_error，触发健康检查后 Exposure 进入 degraded
	env.mock.SetWANIPv4("100.64.8.8")
	_ = env.ddnsSvc.RunScheduledSync(context.Background())
	healthRec := env.doJSON(http.MethodPost, "/api/exposures/"+expDTO.ID+"/health", env.adminTok, nil)
	if healthRec.Code != http.StatusOK {
		t.Fatalf("health refresh = %d %s", healthRec.Code, healthRec.Body.String())
	}
	var degradedDTO exposure.ExposureDTO
	_ = json.Unmarshal(healthRec.Body.Bytes(), &degradedDTO)
	if degradedDTO.Status != exposure.StatusDegraded || degradedDTO.StatusDetail == nil || degradedDTO.StatusDetail.DNS == nil || degradedDTO.StatusDetail.DNS.Status != exposure.StatusDegraded {
		t.Fatalf("expected exposure degraded when upnp_wan becomes CGNAT, got %+v", degradedDTO)
	}
	// 恢复公网 WAN 地址以继续后续回滚与拆除测试
	env.mock.SetWANIPv4("203.0.113.10")

	// 6. 注入 DNS 步骤失败 → port_mapping 被回滚，mock 上 18444 映射消失（§7 #5）
	expRBRec := env.doJSON(http.MethodPost, "/api/exposures", env.adminTok, map[string]any{
		"service":          svcDTO.ID,
		"hostname":         "rollback.example.com",
		"strategy":         "port_forward",
		"tls_mode":         "acme",
		"access":           "public",
		"pf_external_port": 18444,
		"dns_provider":     env.dnsProvID,
	})
	if expRBRec.Code != http.StatusCreated {
		t.Fatalf("create rollback exposure = %d %s", expRBRec.Code, expRBRec.Body.String())
	}
	var expRBDTO exposure.ExposureDTO
	_ = json.Unmarshal(expRBRec.Body.Bytes(), &expRBDTO)
	rbPlanRec := env.doJSON(http.MethodPost, "/api/exposures/"+expRBDTO.ID+"/plan", env.adminTok, map[string]any{"action": "apply"})
	if rbPlanRec.Code != http.StatusOK {
		t.Fatalf("preview rollback plan = %d %s", rbPlanRec.Code, rbPlanRec.Body.String())
	}
	var rbPreview exposure.PlanPreviewDTO
	_ = json.Unmarshal(rbPlanRec.Body.Bytes(), &rbPreview)

	// 注入 DDNS Upsert 写故障（port_mapping 先执行写入 18444，随后 DNS 步骤失败触发 Reconciler 逆序回滚）
	if err := env.ddnsSvc.Registry().FakeStore().SetFault(env.dnsProvID, provider.FakeFaultOpUpsert, "injected dns upsert failure"); err != nil {
		t.Fatalf("SetFault: %v", err)
	}
	rbApplyRec := env.doJSON(http.MethodPost, "/api/exposures/"+expRBDTO.ID+"/plans/"+rbPreview.PlanID+"/apply", env.adminTok, map[string]any{})
	if rbApplyRec.Code != http.StatusAccepted {
		t.Fatalf("apply rollback plan = %d %s", rbApplyRec.Code, rbApplyRec.Body.String())
	}
	var rbAcc exposure.ApplyAcceptedResponse
	_ = json.Unmarshal(rbApplyRec.Body.Bytes(), &rbAcc)
	rbJob := env.waitJob(t, rbAcc.JobID)
	env.ddnsSvc.Registry().FakeStore().ClearFaults(env.dnsProvID)
	if rbJob.Status != exposure.JobStatusFailed {
		t.Fatalf("expected rollback job to fail, got %+v", rbJob)
	}
	if rbJob.Result == nil || len(rbJob.Result.Steps) < 4 || rbJob.Result.Steps[2].Status != reconcile.StatusReverted {
		t.Fatalf("expected port_mapping step to be reverted on DNS failure, got %+v", rbJob.Result)
	}
	for _, m := range env.mock.Mappings() {
		if m.ExternalPort == 18444 {
			t.Fatalf("port 18444 must be rolled back on DNS step failure, still present: %+v", m)
		}
	}

	// 7. 拆除主 Exposure → 映射 18443 从 mock 删除
	delPlanRec := env.doJSON(http.MethodPost, "/api/exposures/"+expDTO.ID+"/plan", env.adminTok, map[string]any{"action": "delete"})
	if delPlanRec.Code != http.StatusOK {
		t.Fatalf("preview delete plan = %d %s", delPlanRec.Code, delPlanRec.Body.String())
	}
	var delPreview exposure.PlanPreviewDTO
	_ = json.Unmarshal(delPlanRec.Body.Bytes(), &delPreview)
	if delPreview.Plan == nil || len(delPreview.Plan.Changes) < 3 ||
		delPreview.Plan.Changes[0].Module != ddns.ModuleName ||
		delPreview.Plan.Changes[1].Module != device.ModuleNamePortMapping ||
		delPreview.Plan.Changes[2].Module != ingress.ModuleName {
		t.Fatalf("expected teardown order ddns -> port_mapping -> ingress, got %+v", delPreview.Plan)
	}
	// review-1 B1 探针：预览与 Apply 跨秒后不得因 remaining_seconds 变化返回 409
	env.Advance(2 * time.Second)
	delApplyRec := env.doJSON(http.MethodPost, "/api/exposures/"+expDTO.ID+"/plans/"+delPreview.PlanID+"/apply", env.adminTok, map[string]any{})
	if delApplyRec.Code != http.StatusAccepted {
		t.Fatalf("delete apply after +2s clock advance = %d %s", delApplyRec.Code, delApplyRec.Body.String())
	}
	var delAcc exposure.ApplyAcceptedResponse
	_ = json.Unmarshal(delApplyRec.Body.Bytes(), &delAcc)
	if delJob := env.waitJob(t, delAcc.JobID); delJob.Status != exposure.JobStatusSucceeded {
		t.Fatalf("delete job failed: %+v", delJob)
	}
	if len(env.mock.Mappings()) != 0 {
		t.Fatalf("expected 0 mappings on mock after teardown, got %+v", env.mock.Mappings())
	}

	// 8. 孤儿扫描 → 清理 Plan → Apply 清除路由器上的 ohmynet:* 孤儿映射（D14）
	env.mock.SeedMapping(adapter.PortMappingEntry{
		ExternalPort:   19443,
		Protocol:       "TCP",
		InternalPort:   8443,
		InternalClient: "192.168.1.10",
		Enabled:        true,
		Description:    "ohmynet:ghost_exposure_99",
		LeaseDuration:  3600,
	})
	if rec := env.doJSON(http.MethodPost, "/api/device/port-mappings/scan-orphans", env.adminTok, nil); rec.Code != http.StatusOK {
		t.Fatalf("scan-orphans = %d %s", rec.Code, rec.Body.String())
	}
	orphRec := env.doJSON(http.MethodGet, "/api/exposures/orphans", env.adminTok, nil)
	if orphRec.Code != http.StatusOK {
		t.Fatalf("get orphans = %d %s", orphRec.Code, orphRec.Body.String())
	}
	var orphSum exposure.OrphanSummaryDTO
	_ = json.Unmarshal(orphRec.Body.Bytes(), &orphSum)
	foundPMOrphan := false
	for _, it := range orphSum.Items {
		if it.Module == device.ModuleNamePortMapping && it.Owner == "exposure:ghost_exposure_99" {
			foundPMOrphan = true
		}
	}
	if !foundPMOrphan {
		t.Fatalf("expected port_mapping orphan in GET /api/exposures/orphans, got %+v", orphSum)
	}

	orphPlanRec := env.doJSON(http.MethodPost, "/api/exposures/orphans/plan", env.adminTok, map[string]any{
		"owner": "exposure:ghost_exposure_99",
	})
	if orphPlanRec.Code != http.StatusOK {
		t.Fatalf("orphan plan = %d %s", orphPlanRec.Code, orphPlanRec.Body.String())
	}
	var orphPlan exposure.OrphanPlanPreviewDTO
	_ = json.Unmarshal(orphPlanRec.Body.Bytes(), &orphPlan)
	orphApplyRec := env.doJSON(http.MethodPost, "/api/exposures/orphans/plans/"+orphPlan.PlanID+"/apply", env.adminTok, nil)
	if orphApplyRec.Code != http.StatusOK {
		t.Fatalf("apply orphan cleanup = %d %s", orphApplyRec.Code, orphApplyRec.Body.String())
	}
	if len(env.mock.Mappings()) != 0 {
		t.Fatalf("expected orphan mapping 19443 removed from mock, still have %+v", env.mock.Mappings())
	}
}

// TestPortForwardConstraintsD10AutoExclusionD9AndIPv6OnlyDirectPortD5 覆盖 M6b C5 / §7 #6：
// - D10 组合约束（仅允许 acme + public|basic_auth，拒绝 passthrough/none/lan_only）；
// - D3 端口范围与禁止管理界面端口（8787）；
// - D9 auto 绝不选择 port_forward（即使 port_forward 完全可用）；
// - D5 direct_listen 仅绑定 IPv6 时 Plan 返回 internal_port_ipv6_only 且写请求数为 0。
func TestPortForwardConstraintsD10AutoExclusionD9AndIPv6OnlyDirectPortD5(t *testing.T) {
	env := setupPortForwardE2EEnv(t)

	// 开启全局开关
	if rec := env.doJSON(http.MethodPut, "/api/device/port-mapping/settings", env.adminTok, map[string]any{
		"enabled": true, "confirm": true,
	}); rec.Code != http.StatusOK {
		t.Fatalf("enable port mapping = %d", rec.Code)
	}

	svcRec := env.doJSON(http.MethodPost, "/api/services", env.adminTok, map[string]any{
		"name":   "HTTPS Backend",
		"scheme": "https",
		"host":   "192.168.1.20",
		"port":   8444,
	})
	var svcDTO exposure.ServiceDTO
	_ = json.Unmarshal(svcRec.Body.Bytes(), &svcDTO)

	// 1. D10 非法组合全部 400
	badCombos := []struct {
		name string
		body map[string]any
	}{
		{
			name: "passthrough",
			body: map[string]any{"service": svcDTO.ID, "hostname": "bad1.example.com", "strategy": "port_forward", "tls_mode": "passthrough", "access": "public", "dns_provider": env.dnsProvID},
		},
		{
			name: "none",
			body: map[string]any{"service": svcDTO.ID, "hostname": "bad2.example.com", "strategy": "port_forward", "tls_mode": "none", "access": "public", "dns_provider": env.dnsProvID},
		},
		{
			name: "lan_only",
			body: map[string]any{"service": svcDTO.ID, "hostname": "bad3.example.com", "strategy": "port_forward", "tls_mode": "acme", "access": "lan_only", "dns_provider": env.dnsProvID},
		},
		{
			name: "external_port_below_1024",
			body: map[string]any{"service": svcDTO.ID, "hostname": "bad4.example.com", "strategy": "port_forward", "tls_mode": "acme", "access": "public", "pf_external_port": 443, "dns_provider": env.dnsProvID},
		},
		{
			name: "external_port_equals_admin_ui",
			body: map[string]any{"service": svcDTO.ID, "hostname": "bad5.example.com", "strategy": "port_forward", "tls_mode": "acme", "access": "public", "pf_external_port": 8787, "dns_provider": env.dnsProvID},
		},
	}
	for _, tc := range badCombos {
		rec := env.doJSON(http.MethodPost, "/api/exposures", env.adminTok, tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("combo %s: HTTP %d, want 400 (body=%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 合法组合：port_forward + acme + basic_auth
	okRec := env.doJSON(http.MethodPost, "/api/exposures", env.adminTok, map[string]any{
		"service":      svcDTO.ID,
		"hostname":     "authpf.example.com",
		"strategy":     "port_forward",
		"tls_mode":     "acme",
		"access":       "basic_auth",
		"basic_auth":   env.basicSecID,
		"dns_provider": env.dnsProvID,
	})
	if okRec.Code != http.StatusCreated {
		t.Fatalf("port_forward + basic_auth = %d %s", okRec.Code, okRec.Body.String())
	}

	// 2. D9：即使 port_forward 完全可用，strategy=auto 也绝不选择 port_forward（无 ipv6/frp 时必须拒绝）
	autoRec := env.doJSON(http.MethodPost, "/api/exposures", env.adminTok, map[string]any{
		"service":      svcDTO.ID,
		"hostname":     "auto.example.com",
		"strategy":     "auto",
		"tls_mode":     "acme",
		"access":       "public",
		"dns_provider": env.dnsProvID,
	})
	if autoRec.Code != http.StatusCreated {
		t.Fatalf("create auto exposure = %d %s", autoRec.Code, autoRec.Body.String())
	}
	var autoDTO exposure.ExposureDTO
	_ = json.Unmarshal(autoRec.Body.Bytes(), &autoDTO)
	env.mock.ResetRequests()
	autoPlanRec := env.doJSON(http.MethodPost, "/api/exposures/"+autoDTO.ID+"/plan", env.adminTok, map[string]any{"action": "apply"})
	if autoPlanRec.Code == http.StatusOK {
		t.Fatalf("D9 violation: auto strategy must never select port_forward when ipv6 and frp are unavailable, got 200: %s", autoPlanRec.Body.String())
	}
	if env.mock.WriteRequestCount() != 0 {
		t.Fatalf("expected 0 mock writes during auto plan, got %d", env.mock.WriteRequestCount())
	}

	// 3. D5：ingress direct_listen 仅绑定具体 IPv6 地址时，port_forward Plan 必须拒绝并返回 internal_port_ipv6_only
	if _, err := env.ingressSvc.UpdateSettings(context.Background(), "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"[2001:db8::10]:8443"},
	}); err != nil {
		t.Fatalf("update ingress to ipv6-only: %v", err)
	}
	var authDTO exposure.ExposureDTO
	_ = json.Unmarshal(okRec.Body.Bytes(), &authDTO)
	env.mock.ResetRequests()
	v6OnlyPlan := env.doJSON(http.MethodPost, "/api/exposures/"+authDTO.ID+"/plan", env.adminTok, map[string]any{"action": "apply"})
	if v6OnlyPlan.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 internal_port_ipv6_only, got %d %s", v6OnlyPlan.Code, v6OnlyPlan.Body.String())
	}
	var errResp map[string]any
	_ = json.Unmarshal(v6OnlyPlan.Body.Bytes(), &errResp)
	if errResp["reason_code"] != device.ReasonInternalPortIPv6Only {
		t.Fatalf("expected reason_code=%q, got %+v", device.ReasonInternalPortIPv6Only, errResp)
	}
	if env.mock.WriteRequestCount() != 0 {
		t.Fatalf("expected 0 write requests when direct port is ipv6-only, got %d", env.mock.WriteRequestCount())
	}
}

// TestPortForwardPlanFingerprintStableAcrossTimeRenewalAndObserve 覆盖 M6b review-1 B1 与 S2：
// - 预览与重新 apply 之间推进时钟（+5s）-> 不返回 409，Apply 成功；
// - 预览 disable 后推进时钟跨过半租期并执行续租（更新 last_renewed_at / expires_at / remaining_seconds）-> Apply 仍成功；
// - 预览 delete 后运行 ObservePortMapping 将状态改为 degraded 并写入 last_error -> Apply 仍成功；
// - S2：全局开关关闭时拆除预览返回包含「打开开关」与「有限租期失效分钟数」的告警；
// - 真实配置变更（修改 pf_external_port）仍正确命中 409 ErrPlanFingerprintMismatch。
func TestPortForwardPlanFingerprintStableAcrossTimeRenewalAndObserve(t *testing.T) {
	env := setupPortForwardE2EEnv(t)

	if rec := env.doJSON(http.MethodPut, "/api/device/port-mapping/settings", env.adminTok, map[string]any{
		"enabled": true, "confirm": true, "lease_seconds": 3600,
	}); rec.Code != http.StatusOK {
		t.Fatalf("enable port mapping = %d %s", rec.Code, rec.Body.String())
	}

	svcRec := env.doJSON(http.MethodPost, "/api/services", env.adminTok, map[string]any{
		"name":   "NAS Media",
		"scheme": "http",
		"host":   "192.168.1.25",
		"port":   8096,
	})
	if svcRec.Code != http.StatusCreated {
		t.Fatalf("create service = %d %s", svcRec.Code, svcRec.Body.String())
	}
	var svcDTO exposure.ServiceDTO
	_ = json.Unmarshal(svcRec.Body.Bytes(), &svcDTO)

	expRec := env.doJSON(http.MethodPost, "/api/exposures", env.adminTok, map[string]any{
		"service":          svcDTO.ID,
		"hostname":         "media.example.com",
		"strategy":         "port_forward",
		"tls_mode":         "acme",
		"access":           "public",
		"pf_external_port": 18445,
		"dns_provider":     env.dnsProvID,
	})
	if expRec.Code != http.StatusCreated {
		t.Fatalf("create exposure = %d %s", expRec.Code, expRec.Body.String())
	}
	var expDTO exposure.ExposureDTO
	_ = json.Unmarshal(expRec.Body.Bytes(), &expDTO)
	owner := exposure.OwnerKey(expDTO.ID)

	runPreviewAndApply := func(action string, between func(preview exposure.PlanPreviewDTO)) exposure.PlanPreviewDTO {
		t.Helper()
		planRec := env.doJSON(http.MethodPost, "/api/exposures/"+expDTO.ID+"/plan", env.adminTok, map[string]any{"action": action})
		if planRec.Code != http.StatusOK {
			t.Fatalf("preview %s = %d %s", action, planRec.Code, planRec.Body.String())
		}
		var prev exposure.PlanPreviewDTO
		_ = json.Unmarshal(planRec.Body.Bytes(), &prev)
		if between != nil {
			between(prev)
		}
		applyRec := env.doJSON(http.MethodPost, "/api/exposures/"+expDTO.ID+"/plans/"+prev.PlanID+"/apply", env.adminTok, map[string]any{})
		if applyRec.Code != http.StatusAccepted {
			t.Fatalf("apply %s = %d %s", action, applyRec.Code, applyRec.Body.String())
		}
		var acc exposure.ApplyAcceptedResponse
		_ = json.Unmarshal(applyRec.Body.Bytes(), &acc)
		job := env.waitJob(t, acc.JobID)
		if job.Status != exposure.JobStatusSucceeded {
			t.Fatalf("apply %s job failed: %+v", action, job)
		}
		return prev
	}

	// 1. 首次 Apply 建立 18445 映射
	runPreviewAndApply("apply", nil)
	if len(env.mock.Mappings()) != 1 {
		t.Fatalf("expected 1 mapping after initial apply, got %+v", env.mock.Mappings())
	}

	// 2. B1 场景 A：预览与重新 apply 之间推进时钟 +5s -> 必须成功，不得返回 409
	runPreviewAndApply("apply", func(_ exposure.PlanPreviewDTO) {
		env.Advance(5 * time.Second)
	})

	// 3. B1 场景 B：推进到半租期前 5 秒，预览 disable，再推进 +10 秒跨过半租期并触发续租，然后 Apply 该 disable 预览 -> 必须成功
	env.Advance(29*time.Minute + 50*time.Second)
	beforeRenew, err := env.deviceSvc.GetOwnedPortMapping(context.Background(), owner)
	if err != nil || beforeRenew == nil {
		t.Fatalf("GetOwnedPortMapping before renew: pm=%+v err=%v", beforeRenew, err)
	}
	runPreviewAndApply("disable", func(_ exposure.PlanPreviewDTO) {
		env.Advance(10 * time.Second)
		writesBefore := env.mock.WriteRequestCount()
		processed := env.deviceSvc.RunPortMappingRenewalTick(context.Background())
		if processed != 1 || env.mock.WriteRequestCount() != writesBefore+1 {
			t.Fatalf("expected 1 renewal write across half-lease, processed=%d delta=%d", processed, env.mock.WriteRequestCount()-writesBefore)
		}
		afterRenew, rErr := env.deviceSvc.GetOwnedPortMapping(context.Background(), owner)
		if rErr != nil || afterRenew == nil {
			t.Fatalf("GetOwnedPortMapping after renew: pm=%+v err=%v", afterRenew, rErr)
		}
		if afterRenew.LastRenewedAt == beforeRenew.LastRenewedAt || afterRenew.ExpiresAt == beforeRenew.ExpiresAt {
			t.Fatalf("expected renewal to update timestamps: before=%+v after=%+v", beforeRenew, afterRenew)
		}
	})
	if len(env.mock.Mappings()) != 0 {
		t.Fatalf("expected 0 mappings after disable apply, got %+v", env.mock.Mappings())
	}

	// 4. 重新启用 Exposure，验证 B1 场景 C：预览 delete 后运行 ObservePortMapping 将状态改为 degraded -> Apply 仍成功
	runPreviewAndApply("apply", nil)
	if len(env.mock.Mappings()) != 1 {
		t.Fatalf("expected 1 mapping after re-enable, got %+v", env.mock.Mappings())
	}

	// 4a. S2：全局开关关闭时，拆除预览应返回清晰提示（需先打开开关 + 有限租期剩余分钟数）
	if rec := env.doJSON(http.MethodPut, "/api/device/port-mapping/settings", env.adminTok, map[string]any{
		"enabled": false,
	}); rec.Code != http.StatusOK {
		t.Fatalf("disable port mapping switch = %d %s", rec.Code, rec.Body.String())
	}
	offDelPlanRec := env.doJSON(http.MethodPost, "/api/exposures/"+expDTO.ID+"/plan", env.adminTok, map[string]any{"action": "delete"})
	if offDelPlanRec.Code != http.StatusOK {
		t.Fatalf("preview delete while switch off = %d %s", offDelPlanRec.Code, offDelPlanRec.Body.String())
	}
	var offDelPreview exposure.PlanPreviewDTO
	_ = json.Unmarshal(offDelPlanRec.Body.Bytes(), &offDelPreview)
	foundS2Warn := false
	for _, w := range offDelPreview.Warnings {
		if strings.Contains(w, "需要先打开 UPnP 端口映射开关") && strings.Contains(w, "分钟内自动失效") {
			foundS2Warn = true
			break
		}
	}
	if !foundS2Warn {
		t.Fatalf("S2: expected teardown preview warning when UPnP switch is disabled, got warnings=%v", offDelPreview.Warnings)
	}
	// 重新开启开关以继续 B1 Observe 回归与最终拆除
	if rec := env.doJSON(http.MethodPut, "/api/device/port-mapping/settings", env.adminTok, map[string]any{
		"enabled": true, "confirm": true,
	}); rec.Code != http.StatusOK {
		t.Fatalf("re-enable port mapping switch = %d %s", rec.Code, rec.Body.String())
	}

	// 4b. B1 场景 D：真实配置修改（修改外部端口或受管 port_mappings 租期）仍必须命中 409 ErrPlanFingerprintMismatch
	stalePlanRec := env.doJSON(http.MethodPost, "/api/exposures/"+expDTO.ID+"/plan", env.adminTok, map[string]any{"action": "delete"})
	if stalePlanRec.Code != http.StatusOK {
		t.Fatalf("preview stale delete = %d %s", stalePlanRec.Code, stalePlanRec.Body.String())
	}
	var stalePreview exposure.PlanPreviewDTO
	_ = json.Unmarshal(stalePlanRec.Body.Bytes(), &stalePreview)

	pmRecs, pmFindErr := env.app.FindRecordsByFilter(collections.CollectionPortMappings, "owner = {:owner}", "", 1, 0, map[string]any{"owner": owner})
	if pmFindErr != nil || len(pmRecs) != 1 {
		t.Fatalf("find port_mappings record: recs=%d err=%v", len(pmRecs), pmFindErr)
	}
	pmRecs[0].Set("lease_seconds", 7200)
	if err := env.app.Save(pmRecs[0]); err != nil {
		t.Fatalf("mutate lease_seconds on port_mappings: %v", err)
	}
	staleApplyRec := env.doJSON(http.MethodPost, "/api/exposures/"+expDTO.ID+"/plans/"+stalePreview.PlanID+"/apply", env.adminTok, map[string]any{})
	if staleApplyRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 after real port_mappings lease_seconds change, got %d %s", staleApplyRec.Code, staleApplyRec.Body.String())
	}
	pmRecs[0].Set("lease_seconds", 3600)
	if err := env.app.Save(pmRecs[0]); err != nil {
		t.Fatalf("restore lease_seconds on port_mappings: %v", err)
	}

	// 4c. 执行 B1 场景 C：预览 delete -> 推进时钟 + ObservePortMapping 改为 degraded -> Apply 仍成功
	runPreviewAndApply("delete", func(_ exposure.PlanPreviewDTO) {
		env.Advance(6 * time.Minute)
		env.mock.SetActionFault(upnpigd.ActionGetSpecificPortMappingEntry, 501)
		obs, oErr := env.deviceSvc.ObservePortMapping(context.Background(), owner)
		env.mock.SetActionFault(upnpigd.ActionGetSpecificPortMappingEntry, 0)
		if oErr != nil || obs == nil {
			t.Fatalf("ObservePortMapping: obs=%+v err=%v", obs, oErr)
		}
		if obs.Status != device.PortMappingStatusDegraded || obs.LastError == "" {
			t.Fatalf("expected ObservePortMapping to set status=degraded with last_error, got %+v", obs)
		}
	})
	if len(env.mock.Mappings()) != 0 {
		t.Fatalf("expected 0 mappings after delete following ObservePortMapping degraded, got %+v", env.mock.Mappings())
	}
}

// TestStartupRecoveryPortMappingDisabledMarksManualReconcileAndStopsRetryLoop 验证：
// 当 port_forward 暴露的拆除任务中断且用户随后关闭了 UPnP 端口映射全局开关时，
// 启动恢复不发任何 UPnP 写请求，并明确转为 interrupted_manual_reconcile + port_mapping_disabled 提示码，
// 避免后续每次重启都因开关关闭无限重试失败。
func TestStartupRecoveryPortMappingDisabledMarksManualReconcileAndStopsRetryLoop(t *testing.T) {
	ctx := context.Background()
	env := setupPortForwardE2EEnv(t)

	if rec := env.doJSON(http.MethodPut, "/api/device/port-mapping/settings", env.adminTok, map[string]any{
		"enabled": true, "confirm": true, "lease_seconds": 3600,
	}); rec.Code != http.StatusOK {
		t.Fatalf("enable port mapping = %d %s", rec.Code, rec.Body.String())
	}

	svcRec := env.doJSON(http.MethodPost, "/api/services", env.adminTok, map[string]any{
		"name": "PF Recover Svc", "scheme": "http", "host": "192.168.1.26", "port": 8080,
	})
	if svcRec.Code != http.StatusCreated {
		t.Fatalf("create service = %d %s", svcRec.Code, svcRec.Body.String())
	}
	var svcDTO exposure.ServiceDTO
	_ = json.Unmarshal(svcRec.Body.Bytes(), &svcDTO)

	expRec := env.doJSON(http.MethodPost, "/api/exposures", env.adminTok, map[string]any{
		"service":          svcDTO.ID,
		"hostname":         "pf-recover.example.com",
		"strategy":         "port_forward",
		"tls_mode":         "acme",
		"access":           "public",
		"pf_external_port": 18446,
		"dns_provider":     env.dnsProvID,
	})
	if expRec.Code != http.StatusCreated {
		t.Fatalf("create exposure = %d %s", expRec.Code, expRec.Body.String())
	}
	var expDTO exposure.ExposureDTO
	_ = json.Unmarshal(expRec.Body.Bytes(), &expDTO)

	planRec := env.doJSON(http.MethodPost, "/api/exposures/"+expDTO.ID+"/plan", env.adminTok, map[string]any{"action": "apply"})
	if planRec.Code != http.StatusOK {
		t.Fatalf("preview apply = %d %s", planRec.Code, planRec.Body.String())
	}
	var prev exposure.PlanPreviewDTO
	_ = json.Unmarshal(planRec.Body.Bytes(), &prev)
	applyRec := env.doJSON(http.MethodPost, "/api/exposures/"+expDTO.ID+"/plans/"+prev.PlanID+"/apply", env.adminTok, map[string]any{})
	if applyRec.Code != http.StatusAccepted {
		t.Fatalf("apply = %d %s", applyRec.Code, applyRec.Body.String())
	}
	var acc exposure.ApplyAcceptedResponse
	_ = json.Unmarshal(applyRec.Body.Bytes(), &acc)
	if job := env.waitJob(t, acc.JobID); job.Status != exposure.JobStatusSucceeded {
		t.Fatalf("initial port_forward apply failed: %+v", job)
	}
	if len(env.mock.Mappings()) != 1 {
		t.Fatalf("expected 1 router mapping after apply, got %+v", env.mock.Mappings())
	}

	// 模拟 delete 任务中断遗留（已落库 interrupted），随后用户关闭 UPnP 端口映射全局开关。
	jobCol, err := env.app.FindCollectionByNameOrId(collections.CollectionExposureJobs)
	if err != nil {
		t.Fatal(err)
	}
	intJob := core.NewRecord(jobCol)
	intJob.Set("exposure", expDTO.ID)
	intJob.Set("plan_id", "expp_pf_del_int")
	intJob.Set("action", exposure.PlanActionDelete)
	intJob.Set("status", exposure.JobStatusFailed)
	intJob.Set("result_json", `{"recovery_state":"interrupted"}`)
	intJob.Set("error", "delete interrupted during service stop")
	intJob.Set("started_at", env.Now().UTC().Format(time.RFC3339))
	intJob.Set("finished_at", env.Now().UTC().Format(time.RFC3339))
	if err := env.app.Save(intJob); err != nil {
		t.Fatal(err)
	}
	dbExp, err := env.app.FindRecordById(collections.CollectionExposures, expDTO.ID)
	if err != nil {
		t.Fatal(err)
	}
	dbExp.Set("status", exposure.StatusError)
	dbExp.Set("status_detail", `{"applied_hostname":"pf-recover.example.com","recovery_state":"interrupted","interrupted_action":"delete","needs_replan":"interrupted_apply"}`)
	if err := env.app.Save(dbExp); err != nil {
		t.Fatal(err)
	}

	if rec := env.doJSON(http.MethodPut, "/api/device/port-mapping/settings", env.adminTok, map[string]any{
		"enabled": false,
	}); rec.Code != http.StatusOK {
		t.Fatalf("disable port mapping switch = %d %s", rec.Code, rec.Body.String())
	}
	env.mock.ResetRequests()

	// 启动 #1：拆除遇到开关关闭，转为 interrupted_manual_reconcile + port_mapping_disabled，且不改写原 delete 任务。
	env.exposureSvc.Start(ctx)
	if err := env.exposureSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatalf("WaitStartupRecovery #1: %v", err)
	}
	env.exposureSvc.Stop()

	if env.mock.WriteRequestCount() != 0 {
		t.Fatalf("expected 0 UPnP writes when port mapping switch is disabled, got %d", env.mock.WriteRequestCount())
	}
	gotExp, err := env.exposureSvc.GetExposure(ctx, expDTO.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotExp.Status != exposure.StatusError || gotExp.StatusDetail == nil ||
		gotExp.StatusDetail.RecoveryState != exposure.RecoveryStateManualReconcile ||
		gotExp.StatusDetail.RecoveryHintCode != exposure.RecoveryHintPortMappingDisabled {
		t.Fatalf("expected manual_reconcile + port_mapping_disabled hint, got status=%s detail=%+v", gotExp.Status, gotExp.StatusDetail)
	}
	origJob, err := env.exposureSvc.GetJob(intJob.Id)
	if err != nil || origJob.Error != "delete interrupted during service stop" {
		t.Fatalf("original interrupted delete job must remain untouched, got %+v err=%v", origJob, err)
	}
	jobsAfterFirst, err := env.exposureSvc.ListJobs(expDTO.ID, 20)
	if err != nil {
		t.Fatal(err)
	}

	// 启动 #2：不再重复尝试失败，任务数与 UPnP 请求数均保持不变。
	env.exposureSvc.Start(ctx)
	if err := env.exposureSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatalf("WaitStartupRecovery #2: %v", err)
	}
	env.exposureSvc.Stop()

	jobsAfterSecond, err := env.exposureSvc.ListJobs(expDTO.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobsAfterSecond) != len(jobsAfterFirst) {
		t.Fatalf("expected startup recovery not to loop infinitely when port mapping is disabled: jobs #1=%d #2=%d", len(jobsAfterFirst), len(jobsAfterSecond))
	}
	if env.mock.WriteRequestCount() != 0 {
		t.Fatalf("expected 0 UPnP writes on second restart, got %d", env.mock.WriteRequestCount())
	}
}
