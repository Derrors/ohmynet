package exposure_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/exposure"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"
	"github.com/Derrors/ohmynet/internal/tunnel"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestServiceCRUDValidationAndExposureReplanFlag 验证 §2.1 / A4：
// - Service 唯一名、删除被引用 Service 返回 409 ReferenceError；
// - 修改 Service 将 active 暴露置为 pending (needs_replan=service_changed)，draft/disabled 不变，且记录审计；
// - passthrough 引用的 Service 禁止从 https 改为 http；
// - 指向 ohmynet 管理界面的 Service 必须显式 allow_admin_ui=true。
func TestServiceCRUDValidationAndExposureReplanFlag(t *testing.T) {
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "fake-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "vps-1", "tok-1", true)

	svc := env.seedService(t, "immich", "http", "192.168.1.20", 2283)

	// 管理界面保护（127.0.0.1:8787）
	adminSvc := env.seedService(t, "ohmynet-ui", "http", "127.0.0.1", 8787)
	_, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service:           adminSvc.ID,
		Hostname:          "admin.example.com",
		Strategy:          exposure.StrategyFRP,
		TLSMode:           exposure.TLSModeACME,
		Access:            exposure.AccessPublic,
		FRPServer:         frpID,
		FRPPublicIPv4:     "198.51.100.10",
		FRPVhostHTTPSPort: intPtr(8443),
		DNSProvider:       provID,
		ACMEAccount:       accID,
	})
	if !errors.Is(err, exposure.ErrAdminUIProtected) {
		t.Fatalf("expected ErrAdminUIProtected without allow_admin_ui, got: %v", err)
	}
	adminExp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service:           adminSvc.ID,
		Hostname:          "admin.example.com",
		Strategy:          exposure.StrategyFRP,
		TLSMode:           exposure.TLSModeACME,
		Access:            exposure.AccessPublic,
		AllowAdminUI:      boolPtr(true),
		FRPServer:         frpID,
		FRPPublicIPv4:     "198.51.100.10",
		FRPVhostHTTPSPort: intPtr(8443),
		DNSProvider:       provID,
		ACMEAccount:       accID,
	})
	if err != nil {
		t.Fatalf("expected allow_admin_ui=true accepted, got: %v", err)
	}
	_ = env.expSvc.DeleteDraftExposure(ctx, "admin", "127.0.0.1", adminExp.ID)

	// 创建一条 active 暴露 + 一条 draft 暴露指向同一 Service
	expActive, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service:           svc.ID,
		Hostname:          "photos.example.com",
		Strategy:          exposure.StrategyFRP,
		TLSMode:           exposure.TLSModeACME,
		Access:            exposure.AccessPublic,
		FRPServer:         frpID,
		FRPPublicIPv4:     "198.51.100.10",
		FRPVhostHTTPSPort: intPtr(8443),
		DNSProvider:       provID,
		ACMEAccount:       accID,
	})
	if err != nil {
		t.Fatalf("CreateExposure active: %v", err)
	}
	prev, err := env.expSvc.PreviewPlan(ctx, "admin", expActive.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatalf("PreviewPlan: %v", err)
	}
	job := env.applyAndWait(t, expActive.ID, prev.PlanID, false)
	if job.Status != exposure.JobStatusSucceeded {
		t.Fatalf("expected job succeeded, got %+v", job)
	}

	expDraft, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service:           svc.ID,
		Hostname:          "photos-draft.example.com",
		Strategy:          exposure.StrategyFRP,
		TLSMode:           exposure.TLSModeACME,
		Access:            exposure.AccessPublic,
		FRPServer:         frpID,
		FRPPublicIPv4:     "198.51.100.10",
		FRPVhostHTTPSPort: intPtr(8443),
		DNSProvider:       provID,
		ACMEAccount:       accID,
	})
	if err != nil {
		t.Fatalf("CreateExposure draft: %v", err)
	}

	// 删除仍被引用的 Service 必须返回 409 ReferenceError 并列出两个引用方
	delErr := env.expSvc.DeleteService(ctx, "admin", "127.0.0.1", svc.ID)
	var refErr *exposure.ReferenceError
	if !errors.As(delErr, &refErr) || len(refErr.References) != 2 {
		t.Fatalf("expected ReferenceError with 2 references, got: %v", delErr)
	}

	// 修改 Service（A4）：active 变为 pending + needs_replan=service_changed，draft 保持 draft
	if _, err := env.expSvc.UpdateService(ctx, "admin", "127.0.0.1", svc.ID, exposure.ServiceInput{
		Name:   "immich",
		Scheme: "http",
		Host:   "192.168.1.21",
		Port:   2283,
	}); err != nil {
		t.Fatalf("UpdateService: %v", err)
	}
	gotActive, _ := env.expSvc.GetExposure(ctx, expActive.ID)
	if gotActive.Status != exposure.StatusPending || gotActive.StatusDetail == nil || gotActive.StatusDetail.NeedsReplan != "service_changed" {
		t.Fatalf("expected active exposure marked pending with needs_replan=service_changed, got status=%s detail=%+v", gotActive.Status, gotActive.StatusDetail)
	}
	gotDraft, _ := env.expSvc.GetExposure(ctx, expDraft.ID)
	if gotDraft.Status != exposure.StatusDraft {
		t.Fatalf("expected draft exposure to remain draft, got %s", gotDraft.Status)
	}

	// passthrough 引用的 https Service 不可改为 http
	httpsSvc := env.seedService(t, "pve", "https", "192.168.1.30", 8006)
	_, err = env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service:           httpsSvc.ID,
		Hostname:          "pve.example.com",
		Strategy:          exposure.StrategyFRP,
		TLSMode:           exposure.TLSModePassthrough,
		Access:            exposure.AccessPublic,
		FRPServer:         frpID,
		FRPPublicIPv4:     "198.51.100.10",
		FRPVhostHTTPSPort: intPtr(8443),
		DNSProvider:       provID,
	})
	if err != nil {
		t.Fatalf("create passthrough exposure: %v", err)
	}
	if _, err := env.expSvc.UpdateService(ctx, "admin", "127.0.0.1", httpsSvc.ID, exposure.ServiceInput{
		Name:   "pve",
		Scheme: "http",
		Host:   "192.168.1.30",
		Port:   8006,
	}); !errors.Is(err, exposure.ErrConflict) {
		t.Fatalf("expected conflict changing https service to http while passthrough references it, got: %v", err)
	}
}

// TestIllegalCombinationsAndZoneValidation 验证 §2.2 / §2.3 / §9 #3 / A1 非法组合一律拒绝。
func TestIllegalCombinationsAndZoneValidation(t *testing.T) {
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "fake-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "vps-1", "tok-1", true)
	authSec := env.seedBasicAuthSecret(t, "ba-1", "alice:pw123")
	httpSvc := env.seedService(t, "svc-http", "http", "192.168.1.10", 8080)
	httpsSvc := env.seedService(t, "svc-https", "https", "192.168.1.11", 8443)

	cases := []struct {
		name string
		in   exposure.ExposureInput
	}{
		{
			name: "passthrough_with_ipv6",
			in: exposure.ExposureInput{
				Service: httpsSvc.ID, Hostname: "a.example.com", Strategy: exposure.StrategyIPv6,
				TLSMode: exposure.TLSModePassthrough, Access: exposure.AccessPublic, DNSProvider: provID,
			},
		},
		{
			name: "passthrough_with_hybrid",
			in: exposure.ExposureInput{
				Service: httpsSvc.ID, Hostname: "b.example.com", Strategy: exposure.StrategyHybrid,
				TLSMode: exposure.TLSModePassthrough, Access: exposure.AccessPublic, FRPServer: frpID,
				FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID,
			},
		},
		{
			name: "passthrough_with_auto",
			in: exposure.ExposureInput{
				Service: httpsSvc.ID, Hostname: "c.example.com", Strategy: exposure.StrategyAuto,
				TLSMode: exposure.TLSModePassthrough, Access: exposure.AccessPublic, DNSProvider: provID,
			},
		},
		{
			name: "passthrough_with_http_service",
			in: exposure.ExposureInput{
				Service: httpSvc.ID, Hostname: "d.example.com", Strategy: exposure.StrategyFRP,
				TLSMode: exposure.TLSModePassthrough, Access: exposure.AccessPublic, FRPServer: frpID,
				FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID,
			},
		},
		{
			name: "passthrough_with_basic_auth",
			in: exposure.ExposureInput{
				Service: httpsSvc.ID, Hostname: "e.example.com", Strategy: exposure.StrategyFRP,
				TLSMode: exposure.TLSModePassthrough, Access: exposure.AccessBasicAuth, BasicAuth: authSec,
				FRPServer: frpID, FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID,
			},
		},
		{
			name: "none_with_ipv6",
			in: exposure.ExposureInput{
				Service: httpSvc.ID, Hostname: "f.example.com", Strategy: exposure.StrategyIPv6,
				TLSMode: exposure.TLSModeNone, Access: exposure.AccessPublic, DNSProvider: provID,
			},
		},
		{
			name: "none_with_lan_only",
			in: exposure.ExposureInput{
				Service: httpSvc.ID, Hostname: "g.example.com", Strategy: exposure.StrategyFRP,
				TLSMode: exposure.TLSModeNone, Access: exposure.AccessLANOnly, FRPServer: frpID,
				FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPPort: intPtr(8080), DNSProvider: provID,
			},
		},
		{
			name: "lan_only_with_frp",
			in: exposure.ExposureInput{
				Service: httpSvc.ID, Hostname: "h.example.com", Strategy: exposure.StrategyFRP,
				TLSMode: exposure.TLSModeACME, Access: exposure.AccessLANOnly, FRPServer: frpID,
				FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
			},
		},
		{
			name: "lan_only_with_hybrid",
			in: exposure.ExposureInput{
				Service: httpSvc.ID, Hostname: "i.example.com", Strategy: exposure.StrategyHybrid,
				TLSMode: exposure.TLSModeACME, Access: exposure.AccessLANOnly, FRPServer: frpID,
				FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
			},
		},
		{
			name: "wildcard_hostname_forbidden",
			in: exposure.ExposureInput{
				Service: httpSvc.ID, Hostname: "*.example.com", Strategy: exposure.StrategyFRP,
				TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
				FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
			},
		},
		{
			name: "hostname_outside_provider_zone_A1",
			in: exposure.ExposureInput{
				Service: httpSvc.ID, Hostname: "app.other-domain.test", Strategy: exposure.StrategyFRP,
				TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
				FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", tc.in); err == nil {
				t.Fatalf("case %s expected validation error, got nil", tc.name)
			}
		})
	}
}

// TestThreeManualConflictsReturn409WithoutWriting 验证 §4.2 / §9 #2：
// 手动 ingress 路由、手动 DNS 记录、同 frp_server 手动代理 custom_domain 冲突均返回 409 ConflictError 且什么都不写。
func TestThreeManualConflictsReturn409WithoutWriting(t *testing.T) {
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "fake-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "vps-1", "tok-1", true)
	svc := env.seedService(t, "svc-conflict", "http", "192.168.1.25", 8080)

	// 1. 手动创建同名 ingress 路由
	if _, err := env.ingressSvc.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
		Hostname: "busy.example.com",
		Upstream: "http://192.168.1.99:9000",
		Access:   ingress.AccessPublic,
	}); err != nil {
		t.Fatalf("CreateRoute manual: %v", err)
	}
	// 2. 手动创建同 frp_server 同 custom_domain 代理
	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", frpID, tunnel.ProxyInput{
		Name:          "manual-https",
		ProxyType:     "https",
		LocalIP:       "127.0.0.1",
		LocalPort:     18443,
		CustomDomains: []string{"busy.example.com"},
	}); err != nil {
		t.Fatalf("CreateProxy manual: %v", err)
	}
	// 3. 手动创建同 (provider, zone, name, type) DNS 记录
	src, err := env.ddnsSvc.CreateIPSource(ctx, "admin", "127.0.0.1", ddns.IPSourceInput{
		Name:   "manual-v4",
		Kind:   ipsource.KindStatic,
		Family: 4,
		Params: []byte(`{"ip":"198.51.100.88"}`),
	})
	if err != nil {
		t.Fatalf("CreateIPSource: %v", err)
	}
	pPlan, err := env.ddnsSvc.PreviewCreatePlan(ctx, "admin", ddns.RecordDraft{
		Provider: provID, Zone: "example.com", Name: "busy.example.com", Type: "A", Source: src.ID, TTL: 300,
	})
	if err != nil {
		t.Fatalf("ddns PreviewDraftPlan: %v", err)
	}
	if _, err := env.ddnsSvc.ApplyPlan(ctx, "admin", "127.0.0.1", pPlan.PlanID); err != nil {
		t.Fatalf("ddns ApplyPlan: %v", err)
	}

	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service:           svc.ID,
		Hostname:          "busy.example.com",
		Strategy:          exposure.StrategyFRP,
		TLSMode:           exposure.TLSModeACME,
		Access:            exposure.AccessPublic,
		FRPServer:         frpID,
		FRPPublicIPv4:     "198.51.100.10",
		FRPVhostHTTPSPort: intPtr(8443),
		DNSProvider:       provID,
		ACMEAccount:       accID,
	})
	if err != nil {
		t.Fatalf("CreateExposure: %v", err)
	}

	_, err = env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	var confErr *exposure.ConflictError
	if !errors.As(err, &confErr) {
		t.Fatalf("expected ConflictError, got: %v", err)
	}
	seen := map[string]bool{}
	for _, c := range confErr.Conflicts {
		seen[c.Resource] = true
	}
	for _, want := range []string{"ingress_route", "frp_proxy", "dns_record"} {
		if !seen[want] {
			t.Fatalf("expected conflict on %q, got conflicts=%+v", want, confErr.Conflicts)
		}
	}

	// 断言未写入任何 owned 对象
	owner := exposure.OwnerKey(exp.ID)
	if list, _ := env.acmeSvc.ListOwned(ctx, owner); len(list) != 0 {
		t.Fatalf("expected 0 owned certs after conflict, got %d", len(list))
	}
	if list, _ := env.ingressSvc.ListOwned(ctx, owner); len(list) != 0 {
		t.Fatalf("expected 0 owned routes after conflict, got %d", len(list))
	}
	if list, _ := env.tunnelSvc.ListOwned(ctx, owner); len(list) != 0 {
		t.Fatalf("expected 0 owned proxies after conflict, got %d", len(list))
	}
	if list, _ := env.ddnsSvc.ListOwned(owner); len(list) != 0 {
		t.Fatalf("expected 0 owned dns records after conflict, got %d", len(list))
	}
}

// TestGoldenPlansAllValidCombosAndAutoBranches 验证 §9 #3 / §5.2：
//   - 四种策略 × 合法 tls_mode 组合各自生成符合预期的黄金 Plan（含模块顺序与内容）；
//   - hybrid 端口不一致被预检拒绝；
//   - auto 全部分支：端口一致->hybrid、端口不一致->frp 并提示修改 vhostHTTPSPort、仅 frp->frp、
//     仅 ipv6->ipv6 并告警 IPv4 不可达、双不可用->报错、画像过期(>24h)、缺候选端口结果、多 direct 端口按配置顺序取首个 open；
//   - D5：auto 选定后画像变化不自动切换，仅写 suggest_replan。
func TestGoldenPlansAllValidCombosAndAutoBranches(t *testing.T) {
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "fake-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "vps-1", "tok-1", true)
	httpSvc := env.seedService(t, "svc-http", "http", "192.168.1.10", 8080)
	httpsSvc := env.seedService(t, "svc-https", "https", "192.168.1.11", 8443)

	assertStepModules := func(t *testing.T, p *reconcile.Plan, want []string) {
		t.Helper()
		got := make([]string, 0, len(p.Changes))
		for _, c := range p.Changes {
			got = append(got, c.Module+":"+c.Op)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("plan steps mismatch:\n got: %v\nwant: %v", got, want)
		}
	}

	// 1. frp × acme
	e1, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: httpSvc.ID, Hostname: "frp-acme.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	p1, err := env.expSvc.PreviewPlan(ctx, "admin", e1.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatalf("frp×acme plan: %v", err)
	}
	assertStepModules(t, p1.Plan, []string{"acme:create", "ingress:create", "tunnel:create", "ddns:create"})
	if p1.FRPProxy == nil || p1.FRPProxy.ProxyType != "https" || p1.FRPProxy.ProxyProtocolVersion != "v2" || p1.FRPProxy.Target != "127.0.0.1:18443" {
		t.Fatalf("unexpected frp×acme proxy preview: %+v", p1.FRPProxy)
	}

	// 2. frp × passthrough（无 acme、无 ingress、frp 直连 https 上游且无 PROXY protocol）
	e2, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: httpsSvc.ID, Hostname: "frp-pass.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModePassthrough, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID,
	})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := env.expSvc.PreviewPlan(ctx, "admin", e2.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatalf("frp×passthrough plan: %v", err)
	}
	assertStepModules(t, p2.Plan, []string{"tunnel:create", "ddns:create"})
	if p2.FRPProxy == nil || p2.FRPProxy.ProxyType != "https" || p2.FRPProxy.ProxyProtocolVersion != "" || p2.FRPProxy.Target != "192.168.1.11:8443" {
		t.Fatalf("unexpected frp×passthrough proxy preview: %+v", p2.FRPProxy)
	}

	// 3. frp × none（无 acme、无 ingress、frp http 代理直连 http 上游）
	e3, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: httpSvc.ID, Hostname: "frp-none.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeNone, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPPort: intPtr(8080), DNSProvider: provID,
	})
	if err != nil {
		t.Fatal(err)
	}
	p3, err := env.expSvc.PreviewPlan(ctx, "admin", e3.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatalf("frp×none plan: %v", err)
	}
	assertStepModules(t, p3.Plan, []string{"tunnel:create", "ddns:create"})
	if p3.FRPProxy == nil || p3.FRPProxy.ProxyType != "http" || p3.FRPProxy.Target != "192.168.1.10:8080" {
		t.Fatalf("unexpected frp×none proxy preview: %+v", p3.FRPProxy)
	}

	// 4. ipv6 × acme（无 tunnel，仅 AAAA -> 2001:db8:3d::10）
	e4, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: httpSvc.ID, Hostname: "v6-only.example.com", Strategy: exposure.StrategyIPv6,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessLANOnly, DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	p4, err := env.expSvc.PreviewPlan(ctx, "admin", e4.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatalf("ipv6×acme plan: %v", err)
	}
	assertStepModules(t, p4.Plan, []string{"acme:create", "ingress:create", "ddns:create"})
	if len(p4.DNSRecords) != 1 || p4.DNSRecords[0].Type != "AAAA" || p4.DNSRecords[0].Value != "2001:db8:3d::10" || p4.IPv6Port != 8443 {
		t.Fatalf("unexpected ipv6×acme DNS/port: dns=%+v port=%d", p4.DNSRecords, p4.IPv6Port)
	}

	// 5. hybrid × acme（端口一致 -> 成功，A + AAAA；端口不一致 -> 预检拒绝）
	e5, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: httpSvc.ID, Hostname: "hybrid-ok.example.com", Strategy: exposure.StrategyHybrid,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	p5, err := env.expSvc.PreviewPlan(ctx, "admin", e5.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatalf("hybrid×acme matching port plan: %v", err)
	}
	assertStepModules(t, p5.Plan, []string{"acme:create", "ingress:create", "tunnel:create", "ddns:create", "ddns:create"})

	e5Bad, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: httpSvc.ID, Hostname: "hybrid-mismatch.example.com", Strategy: exposure.StrategyHybrid,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(9443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.expSvc.PreviewPlan(ctx, "admin", e5Bad.ID, exposure.PlanActionApply); !errors.Is(err, exposure.ErrPrecheckFailed) {
		t.Fatalf("expected ErrPrecheckFailed on hybrid port mismatch, got: %v", err)
	}

	// 6. auto 全部分支（§5.2）
	// 6a. 多 direct 端口按配置顺序取首个 open（443 blocked, 2053 open, 8443 open -> 取 2053）
	if _, err := env.ingressSvc.UpdateSettings(ctx, "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"[::]:443", "[::]:2053", "[::]:8443"},
		FRPListen:    "127.0.0.1:18443",
	}); err != nil {
		t.Fatal(err)
	}
	env.netdiag.clearPorts()
	env.netdiag.setPort(443, false, env.nowFn())
	env.netdiag.setPort(2053, true, env.nowFn())
	env.netdiag.setPort(8443, true, env.nowFn())

	eAuto, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: httpSvc.ID, Hostname: "auto.example.com", Strategy: exposure.StrategyAuto,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(2053), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// 分支 A：双可用且端口一致 (2053 == 2053) -> hybrid
	pa, err := env.expSvc.PreviewPlan(ctx, "admin", eAuto.ID, exposure.PlanActionApply)
	if err != nil || pa.ResolvedStrategy != exposure.StrategyHybrid || pa.IPv6Port != 2053 {
		t.Fatalf("auto branch A expected hybrid:2053, got strat=%q port=%d err=%v", pa.ResolvedStrategy, pa.IPv6Port, err)
	}

	// 分支 B：双可用但端口不一致 (vhost 9443 != ipv6 2053) -> frp，且理由提示修改 vhostHTTPSPort
	if _, err := env.expSvc.UpdateExposure(ctx, "admin", "127.0.0.1", eAuto.ID, exposure.ExposureInput{
		Service: httpSvc.ID, Hostname: "auto.example.com", Strategy: exposure.StrategyAuto,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(9443), DNSProvider: provID, ACMEAccount: accID,
	}); err != nil {
		t.Fatal(err)
	}
	pb, err := env.expSvc.PreviewPlan(ctx, "admin", eAuto.ID, exposure.PlanActionApply)
	if err != nil || pb.ResolvedStrategy != exposure.StrategyFRP || !strings.Contains(pb.ResolveReason, "将 frps vhostHTTPSPort 改为 2053 可启用 hybrid") {
		t.Fatalf("auto branch B expected frp with port hint, got strat=%q reason=%q err=%v", pb.ResolvedStrategy, pb.ResolveReason, err)
	}

	// 分支 C：画像过期（>24h）-> IPv6 不可用，降级选 frp 并告警
	env.netdiag.setProfile(env.nowFn().Add(-25*time.Hour), true, "stale")
	pc, err := env.expSvc.PreviewPlan(ctx, "admin", eAuto.ID, exposure.PlanActionApply)
	if err != nil || pc.ResolvedStrategy != exposure.StrategyFRP || len(pc.Warnings) == 0 {
		t.Fatalf("auto branch C (stale profile) expected frp + warning, got strat=%q warns=%v err=%v", pc.ResolvedStrategy, pc.Warnings, err)
	}

	// 分支 D：缺少候选端口检查结果 -> IPv6 不可用，选 frp 并提示去运行诊断
	env.netdiag.setProfile(env.nowFn(), true, "fresh")
	env.netdiag.clearPorts()
	pd, err := env.expSvc.PreviewPlan(ctx, "admin", eAuto.ID, exposure.PlanActionApply)
	if err != nil || pd.ResolvedStrategy != exposure.StrategyFRP || !strings.Contains(pd.ResolveReason, "候选端口") {
		t.Fatalf("auto branch D (missing ports) expected frp + diagnostic hint, got strat=%q reason=%q err=%v", pd.ResolvedStrategy, pd.ResolveReason, err)
	}

	// 应用分支 D 的 frp 计划，随后恢复端口与一致 vhostHTTPSPort 模拟环境画像变化 -> D5 断言绝不自动切换，只写 suggest_replan
	env.applyAndWait(t, eAuto.ID, pd.PlanID, false)
	env.netdiag.setPort(9443, true, env.nowFn())
	if _, err := env.ingressSvc.UpdateSettings(ctx, "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"[::]:9443"},
		FRPListen:    "127.0.0.1:18443",
	}); err != nil {
		t.Fatal(err)
	}
	afterHealth, err := env.expSvc.RefreshExposureStatus(ctx, eAuto.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterHealth.ResolvedStrategy != exposure.StrategyFRP {
		t.Fatalf("D5 violated: auto must NEVER auto-switch strategy after apply, got %q", afterHealth.ResolvedStrategy)
	}
	if afterHealth.StatusDetail == nil || !strings.Contains(afterHealth.StatusDetail.SuggestReplan, "hybrid") {
		t.Fatalf("D5 expected suggest_replan mentioning hybrid, got detail=%+v", afterHealth.StatusDetail)
	}

	// 分支 E：仅 IPv6 可用（frp 停止）-> ipv6 + 告警「IPv4 访客不可达」
	env.tunnelWrap.setRunning(frpID, false)
	pe, err := env.expSvc.PreviewPlan(ctx, "admin", eAuto.ID, exposure.PlanActionApply)
	if err != nil || pe.ResolvedStrategy != exposure.StrategyIPv6 || pe.IPv6Port != 9443 {
		t.Fatalf("auto branch E expected ipv6:9443, got strat=%q port=%d err=%v", pe.ResolvedStrategy, pe.IPv6Port, err)
	}
	foundV4Warn := false
	for _, w := range pe.Warnings {
		if strings.Contains(w, "IPv4") {
			foundV4Warn = true
		}
	}
	if !foundV4Warn {
		t.Fatalf("auto branch E expected IPv4 unreachable warning, got %v", pe.Warnings)
	}

	// 分支 F：双不可用 -> 返回错误
	env.netdiag.setProfile(env.nowFn(), false, "no ipv6")
	if _, err := env.expSvc.PreviewPlan(ctx, "admin", eAuto.ID, exposure.PlanActionApply); !errors.Is(err, exposure.ErrPrecheckFailed) {
		t.Fatalf("auto branch F expected ErrPrecheckFailed when both paths unavailable, got: %v", err)
	}
}

// TestExecutionOrderFailureInjectionRollbackAndDeleteRollback 验证 §9 #4：
//   - 第 1(acme)、2(ingress)、3(tunnel)、4(ddns) 步分别注入失败：
//     断言执行顺序严格为 acme→ingress→tunnel→ddns，已成功步骤按逆序回滚，且 DNS 绝未残留写入；
//   - 删除路径第 2 步(tunnel)失败时，验证 Executor 语义将已删除的第 1 步(ddns)回滚恢复。
func TestExecutionOrderFailureInjectionRollbackAndDeleteRollback(t *testing.T) {
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "fake-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "vps-1", "tok-1", true)
	svc := env.seedService(t, "svc-rb", "http", "192.168.1.40", 8080)

	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "rb.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	owner := exposure.OwnerKey(exp.ID)

	assertCleanOwner := func(t *testing.T, label string) {
		t.Helper()
		if certs, _ := env.acmeSvc.ListOwned(ctx, owner); len(certs) != 0 {
			t.Fatalf("%s: expected 0 owned certs after rollback, got %d", label, len(certs))
		}
		if routes, _ := env.ingressSvc.ListOwned(ctx, owner); len(routes) != 0 {
			t.Fatalf("%s: expected 0 owned routes after rollback, got %d", label, len(routes))
		}
		if proxies, _ := env.tunnelSvc.ListOwned(ctx, owner); len(proxies) != 0 {
			t.Fatalf("%s: expected 0 owned proxies after rollback, got %d", label, len(proxies))
		}
		if recs, _ := env.ddnsSvc.ListOwned(owner); len(recs) != 0 {
			t.Fatalf("%s: expected 0 owned dns records after rollback, got %d", label, len(recs))
		}
		if snap := env.fakeStore.SnapshotAll(); len(snap) != 0 {
			t.Fatalf("%s: expected 0 remote fake DNS records after rollback, got %+v", label, snap)
		}
	}

	// Step 1 fail: acme
	env.clearTrace()
	env.issueMu.Lock()
	env.issueFailErr = errors.New("injected acme failure")
	env.issueMu.Unlock()
	prev1, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	j1 := env.applyAndWait(t, exp.ID, prev1.PlanID, false)
	env.issueMu.Lock()
	env.issueFailErr = nil
	env.issueMu.Unlock()
	if j1.Status != exposure.JobStatusFailed {
		t.Fatalf("step1 fail expected job failed, got %+v", j1)
	}
	assertCleanOwner(t, "step1-acme")

	// Step 2 fail: ingress
	env.clearTrace()
	env.ingressMod.setFailApply(reconcile.OpCreate, errors.New("injected ingress failure"))
	prev2, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	j2 := env.applyAndWait(t, exp.ID, prev2.PlanID, false)
	env.ingressMod.setFailApply(reconcile.OpCreate, nil)
	if j2.Status != exposure.JobStatusFailed {
		t.Fatalf("step2 fail expected job failed, got %+v", j2)
	}
	tr2 := env.getTrace()
	if len(tr2) < 4 || !strings.HasPrefix(tr2[0], "apply:acme:") || !strings.HasPrefix(tr2[1], "apply:ingress:") || !strings.HasPrefix(tr2[3], "revert:acme:") {
		t.Fatalf("step2 unexpected trace order: %v", tr2)
	}
	assertCleanOwner(t, "step2-ingress")

	// Step 3 fail: tunnel
	env.clearTrace()
	env.tunnelMod.setFailApply(reconcile.OpCreate, errors.New("injected tunnel failure"))
	prev3, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	j3 := env.applyAndWait(t, exp.ID, prev3.PlanID, false)
	env.tunnelMod.setFailApply(reconcile.OpCreate, nil)
	if j3.Status != exposure.JobStatusFailed {
		t.Fatalf("step3 fail expected job failed, got %+v", j3)
	}
	tr3 := env.getTrace()
	// 应按 apply:acme -> apply:ingress -> apply:tunnel -> revert:tunnel -> revert:ingress -> revert:acme，绝无 ddns 调用
	for _, s := range tr3 {
		if strings.Contains(s, ":ddns:") {
			t.Fatalf("step3 failed but ddns was invoked! trace=%v", tr3)
		}
	}
	assertCleanOwner(t, "step3-tunnel")

	// Step 4 fail: ddns（经由 FakeStore.SetFault 注入远端写失败）
	env.clearTrace()
	if err := env.fakeStore.SetFault(provID, "upsert", "injected fake DNS upsert error"); err != nil {
		t.Fatal(err)
	}
	prev4, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	j4 := env.applyAndWait(t, exp.ID, prev4.PlanID, false)
	env.fakeStore.ClearFaults(provID)
	if j4.Status != exposure.JobStatusFailed {
		t.Fatalf("step4 fail expected job failed, got %+v", j4)
	}
	tr4 := env.getTrace()
	wantPrefixes := []string{
		"apply:acme:", "apply:ingress:", "apply:tunnel:", "apply:ddns:",
		"revert:ddns:", "revert:tunnel:", "revert:ingress:", "revert:acme:",
	}
	if len(tr4) != len(wantPrefixes) {
		t.Fatalf("step4 trace len mismatch: got %v want prefixes %v", tr4, wantPrefixes)
	}
	for i, wp := range wantPrefixes {
		if !strings.HasPrefix(tr4[i], wp) {
			t.Fatalf("step4 trace[%d]=%q want prefix %q (full=%v)", i, tr4[i], wp, tr4)
		}
	}
	assertCleanOwner(t, "step4-ddns")

	// 正常 Apply 成功后，测试「删除第 2 步 (tunnel) 失败」回滚语义：
	// 第 1 步 (ddns delete, Reversible=true) 已被回滚恢复，远端与本地 DNS 记录仍完好。
	prevOK, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if jOK := env.applyAndWait(t, exp.ID, prevOK.PlanID, false); jOK.Status != exposure.JobStatusSucceeded {
		t.Fatalf("apply before delete test failed: %+v", jOK)
	}
	env.clearTrace()
	env.tunnelMod.setFailApply(reconcile.OpDelete, errors.New("injected tunnel delete failure"))
	prevDel, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionDelete)
	if err != nil {
		t.Fatal(err)
	}
	jDel := env.applyAndWait(t, exp.ID, prevDel.PlanID, false)
	env.tunnelMod.setFailApply(reconcile.OpDelete, nil)
	if jDel.Status != exposure.JobStatusFailed {
		t.Fatalf("expected delete job failed, got %+v", jDel)
	}
	if recs, _ := env.ddnsSvc.ListOwned(owner); len(recs) != 1 {
		t.Fatalf("expected deleted DNS record rolled back (1 local owned), got %d", len(recs))
	}
	if snap := env.fakeStore.SnapshotAll(); len(snap) != 1 {
		t.Fatalf("expected deleted remote DNS record rolled back (1 remote), got %+v", snap)
	}
	if _, err := env.expSvc.GetExposure(ctx, exp.ID); err != nil {
		t.Fatalf("expected exposure record preserved on failed delete, got %v", err)
	}
}

// TestIdempotencyCertReuseLifecycleHostnameAndStrategySwitch 验证 §9 #5, #6, #7, §5.3：
// - 连续两次 Apply，第二次全 noop；
// - 证书复用（精确匹配 & 单层通配），被复用证书删除后健康检查标为 degraded；
// - 改 hostname、改策略（frp->hybrid->ipv6）、IPv6 前缀变化由 DDNS 调度器刷新且状态不变；
// - disable 保留证书、re-enable 不重签、delete 连同证书一并删除。
func TestIdempotencyCertReuseLifecycleHostnameAndStrategySwitch(t *testing.T) {
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "fake-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "vps-1", "tok-1", true)
	svc := env.seedService(t, "svc-life", "http", "192.168.1.50", 8080)

	// 1. 证书复用：单层通配符 *.example.com 覆盖 reuse-wild.example.com（不触发新签发）
	wildCertID := env.seedValidCert(t, accID, provID, []string{"*.example.com"}, "")
	expReuse, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "reuse-wild.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID,
	})
	if err != nil {
		t.Fatal(err)
	}
	pReuse, err := env.expSvc.PreviewPlan(ctx, "admin", expReuse.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatalf("PreviewPlan reuse wildcard: %v", err)
	}
	if pReuse.Certificate == nil || pReuse.Certificate.Mode != "reuse" || pReuse.Certificate.CertificateID != wildCertID {
		t.Fatalf("expected wildcard cert reuse %s, got %+v", wildCertID, pReuse.Certificate)
	}
	beforeIssues := env.issueCount.Load()
	env.applyAndWait(t, expReuse.ID, pReuse.PlanID, false)
	if env.issueCount.Load() != beforeIssues {
		t.Fatalf("expected 0 ACME issuances when reusing wildcard cert")
	}

	// 删除被复用的通配证书 -> 健康检查将 Exposure 标为 degraded（D6 / §9 #6）
	if _, err := env.acmeSvc.DeleteCertificate(ctx, "admin", "127.0.0.1", wildCertID); err != nil {
		t.Fatalf("delete reused cert: %v", err)
	}
	refreshed, err := env.expSvc.RefreshExposureStatus(ctx, expReuse.ID)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.Status != exposure.StatusDegraded || refreshed.StatusDetail == nil || refreshed.StatusDetail.Certificate == nil || refreshed.StatusDetail.Certificate.Status != exposure.StatusDegraded {
		t.Fatalf("expected exposure degraded after reused cert deletion, got status=%s detail=%+v", refreshed.Status, refreshed.StatusDetail)
	}

	// 2. 精确匹配证书复用（exact.example.com）
	exactCertID := env.seedValidCert(t, accID, provID, []string{"exact.example.com"}, "")
	expExact, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "exact.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID,
	})
	if err != nil {
		t.Fatal(err)
	}
	pExact, err := env.expSvc.PreviewPlan(ctx, "admin", expExact.ID, exposure.PlanActionApply)
	if err != nil || pExact.Certificate == nil || pExact.Certificate.Mode != "reuse" || pExact.Certificate.CertificateID != exactCertID {
		t.Fatalf("expected exact cert reuse %s, got %+v err=%v", exactCertID, pExact, err)
	}

	// 3. 新签发 -> 连续两次 Apply（第二次全 noop）-> 改 hostname -> 改策略（frp->hybrid->ipv6）-> IPv6 前缀刷新 -> disable 留证 -> re-enable 复证 -> delete 全清
	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "v1.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	owner := exposure.OwnerKey(exp.ID)

	pFirst, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if j := env.applyAndWait(t, exp.ID, pFirst.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("first apply failed: %+v", j)
	}

	// 幂等：第二次 Preview 全为 noop
	pSecond, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range pSecond.Plan.Changes {
		if c.Op != reconcile.OpNoop {
			t.Fatalf("expected second apply plan all noop, found %s:%s (%s)", c.Module, c.Op, c.Target)
		}
	}
	if j := env.applyAndWait(t, exp.ID, pSecond.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("second noop apply failed: %+v", j)
	}

	// 改 hostname: v1.example.com -> v2.example.com（先建新对象+新 DNS，再删旧 DNS+旧代理+旧路由+旧证书）
	if _, err := env.expSvc.UpdateExposure(ctx, "admin", "127.0.0.1", exp.ID, exposure.ExposureInput{
		Service: svc.ID, Hostname: "v2.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	}); err != nil {
		t.Fatal(err)
	}
	pRename, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	// 验证新 DNS 创建在旧 DNS 删除之前
	newDNSIdx, oldDNSDelIdx := -1, -1
	for i, c := range pRename.Plan.Changes {
		if c.Module == ddns.ModuleName && c.Op == reconcile.OpCreate && strings.Contains(c.Target, "v2.example.com") {
			newDNSIdx = i
		}
		if c.Module == ddns.ModuleName && c.Op == reconcile.OpDelete && strings.Contains(c.Target, "v1.example.com") {
			oldDNSDelIdx = i
		}
	}
	if newDNSIdx < 0 || oldDNSDelIdx < 0 || newDNSIdx > oldDNSDelIdx {
		t.Fatalf("expected new DNS create before old DNS delete, newIdx=%d oldDelIdx=%d changes=%+v", newDNSIdx, oldDNSDelIdx, pRename.Plan.Changes)
	}
	if j := env.applyAndWait(t, exp.ID, pRename.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("rename apply failed: %+v", j)
	}
	routes, _ := env.ingressSvc.ListOwned(ctx, owner)
	proxies, _ := env.tunnelSvc.ListOwned(ctx, owner)
	dnsRecs, _ := env.ddnsSvc.ListOwned(owner)
	certs, _ := env.acmeSvc.ListOwned(ctx, owner)
	if len(routes) != 1 || routes[0].Hostname != "v2.example.com" ||
		len(proxies) != 1 || proxies[0].CustomDomains[0] != "v2.example.com" ||
		len(dnsRecs) != 1 || dnsRecs[0].Name != "v2.example.com" ||
		len(certs) != 1 || certs[0].Domains[0] != "v2.example.com" {
		t.Fatalf("rename final state mismatch: routes=%+v proxies=%+v dns=%+v certs=%+v", routes, proxies, dnsRecs, certs)
	}

	// 改策略 frp -> ipv6（移除 frp 代理与 A 记录，新增 AAAA 记录）
	if _, err := env.expSvc.UpdateExposure(ctx, "admin", "127.0.0.1", exp.ID, exposure.ExposureInput{
		Service: svc.ID, Hostname: "v2.example.com", Strategy: exposure.StrategyIPv6,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, DNSProvider: provID, ACMEAccount: accID,
	}); err != nil {
		t.Fatal(err)
	}
	pV6, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if j := env.applyAndWait(t, exp.ID, pV6.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("switch to ipv6 failed: %+v", j)
	}
	if px, _ := env.tunnelSvc.ListOwned(ctx, owner); len(px) != 0 {
		t.Fatalf("expected 0 frp proxies after switching to ipv6, got %d", len(px))
	}
	if dn, _ := env.ddnsSvc.ListOwned(owner); len(dn) != 1 || dn[0].Type != "AAAA" || dn[0].LastIP != "2001:db8:3d::10" {
		t.Fatalf("expected single AAAA record after switching to ipv6, got %+v", dn)
	}

	// §5.3 IPv6 前缀变化：DDNS 调度器自动刷新 owned AAAA 记录，Exposure 保持 active
	env.sysNet.setIPv6("2001:db8:3d::99")
	env.ddnsSvc.RunScheduledSync(ctx)
	if dn, _ := env.ddnsSvc.ListOwned(owner); len(dn) != 1 || dn[0].LastIP != "2001:db8:3d::99" {
		t.Fatalf("expected DDNS scheduler to update owned AAAA to 2001:db8:3d::99, got %+v", dn)
	}
	if dto, _ := env.expSvc.RefreshExposureStatus(ctx, exp.ID); dto.Status != exposure.StatusActive {
		t.Fatalf("expected exposure to stay active after IPv6 prefix refresh, got %s (%+v)", dto.Status, dto.StatusDetail)
	}

	// Disable：移除 DNS/代理/路由，保留 owned 证书（§4.3 / §9 #7）
	pDis, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionDisable)
	if err != nil {
		t.Fatal(err)
	}
	if pDis.Certificate == nil || pDis.Certificate.Mode != "keep" {
		t.Fatalf("expected disable plan to keep cert, got %+v", pDis.Certificate)
	}
	if j := env.applyAndWait(t, exp.ID, pDis.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("disable failed: %+v", j)
	}
	if dn, _ := env.ddnsSvc.ListOwned(owner); len(dn) != 0 {
		t.Fatalf("expected 0 dns after disable, got %d", len(dn))
	}
	if rt, _ := env.ingressSvc.ListOwned(ctx, owner); len(rt) != 0 {
		t.Fatalf("expected 0 routes after disable, got %d", len(rt))
	}
	if ct, _ := env.acmeSvc.ListOwned(ctx, owner); len(ct) != 1 {
		t.Fatalf("expected 1 owned cert KEPT after disable, got %d", len(ct))
	}

	// Re-enable：直接复用保留的 owned 证书，不重新签发
	issuesBeforeReenable := env.issueCount.Load()
	pEn, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionEnable)
	if err != nil {
		t.Fatal(err)
	}
	if pEn.Certificate == nil || pEn.Certificate.Mode != "reuse" {
		t.Fatalf("expected re-enable to reuse kept cert, got %+v", pEn.Certificate)
	}
	if j := env.applyAndWait(t, exp.ID, pEn.PlanID, false); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("re-enable failed: %+v", j)
	}
	if env.issueCount.Load() != issuesBeforeReenable {
		t.Fatalf("expected 0 new issuances on re-enable")
	}

	// Delete：连同 owned 证书一起删除，且 Exposure 记录删除后 Job 仍可查询
	pDel, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionDelete)
	if err != nil {
		t.Fatal(err)
	}
	if pDel.Certificate == nil || pDel.Certificate.Mode != "delete" {
		t.Fatalf("expected delete plan cert mode=delete, got %+v", pDel.Certificate)
	}
	jDel := env.applyAndWait(t, exp.ID, pDel.PlanID, false)
	if jDel.Status != exposure.JobStatusSucceeded {
		t.Fatalf("delete failed: %+v", jDel)
	}
	if ct, _ := env.acmeSvc.ListOwned(ctx, owner); len(ct) != 0 {
		t.Fatalf("expected 0 owned certs after delete, got %d", len(ct))
	}
	if _, err := env.expSvc.GetExposure(ctx, exp.ID); !errors.Is(err, exposure.ErrNotFound) {
		t.Fatalf("expected exposure deleted, got err=%v", err)
	}
	if gotJob, err := env.expSvc.GetJob(jDel.ID); err != nil || gotJob.Status != exposure.JobStatusSucceeded {
		t.Fatalf("expected job queryable after exposure delete, got %+v err=%v", gotJob, err)
	}
}

// TestPlanValidityConfirmOverwriteConcurrencyAndRestartRecovery 验证 §9 #8, #9 / A3：
// - 修改 Exposure / Service / owned 对象导致 plan_fingerprint 不一致 -> 409；
// - Plan 超过 10 分钟过期 -> 409；
// - 并发 Apply 同一 Exposure 只有一个成功，另一个返回 ErrApplyInProgress；
// - A3 confirm_overwrite：远端已存在未纳管记录（含 Preview 后才新增的情况）未传 confirm_overwrite 返回 409 ConfirmOverwriteError；
// - 进程重启时 running job 标为 failed、applying Exposure 标为 error。
func TestPlanValidityConfirmOverwriteConcurrencyAndRestartRecovery(t *testing.T) {
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "fake-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "vps-1", "tok-1", true)
	svc := env.seedService(t, "svc-val", "http", "192.168.1.60", 8080)

	exp, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "val.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 修改 Exposure -> fingerprint 失配 409
	p1, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.expSvc.UpdateExposure(ctx, "admin", "127.0.0.1", exp.ID, exposure.ExposureInput{
		Service: svc.ID, Hostname: "val.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
		DNSTTL: intPtr(600),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, p1.PlanID, exposure.ApplyRequest{}); !errors.Is(err, exposure.ErrPlanFingerprintMismatch) {
		t.Fatalf("expected ErrPlanFingerprintMismatch after exposure edit, got: %v", err)
	}

	// 2. 修改 Service -> fingerprint 失配 409
	p2, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.expSvc.UpdateService(ctx, "admin", "127.0.0.1", svc.ID, exposure.ServiceInput{
		Name: "svc-val", Scheme: "http", Host: "192.168.1.61", Port: 8080,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, p2.PlanID, exposure.ApplyRequest{}); !errors.Is(err, exposure.ErrPlanFingerprintMismatch) {
		t.Fatalf("expected ErrPlanFingerprintMismatch after service edit, got: %v", err)
	}

	// 3. Plan 过期（>10m）-> 409
	p3, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	env.advance(11 * time.Minute)
	if _, err := env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, p3.PlanID, exposure.ApplyRequest{}); !errors.Is(err, exposure.ErrPlanExpired) {
		t.Fatalf("expected ErrPlanExpired after 11m, got: %v", err)
	}

	// 4. A3 confirm_overwrite：远端在 Preview 之后被外部写入一条未纳管记录 -> Apply 重检拦截并返回 ConfirmOverwriteError
	p4, err := env.expSvc.PreviewPlan(ctx, "admin", exp.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if p4.OverwriteExisting {
		t.Fatalf("expected OverwriteExisting=false initially")
	}
	fakeProv := provider.NewFakeProviderWithOptions(provider.FakeProviderOptions{
		ProviderID: provID,
		Store:      env.fakeStore,
	})
	if _, err := fakeProv.Upsert(ctx, provider.Record{Zone: "example.com", Name: "val.example.com", Type: "A", Value: "203.0.113.77", TTL: 120}); err != nil {
		t.Fatal(err)
	}
	_, err = env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", exp.ID, p4.PlanID, exposure.ApplyRequest{ConfirmOverwrite: false})
	var owErr *exposure.ConfirmOverwriteError
	if !errors.As(err, &owErr) || len(owErr.Records) != 1 || owErr.Records[0].OldValue != "203.0.113.77" {
		t.Fatalf("expected ConfirmOverwriteError with OldValue=203.0.113.77, got: %v", err)
	}
	// 传 confirm_overwrite=true 应放行并覆盖
	if j := env.applyAndWait(t, exp.ID, p4.PlanID, true); j.Status != exposure.JobStatusSucceeded {
		t.Fatalf("expected confirmed overwrite apply succeeded, got %+v", j)
	}

	// 5. 并发 Apply 互斥 + Applying 期间修改 Service (A4)
	expConc, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "conc.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic, FRPServer: frpID,
		FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443), DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatal(err)
	}
	pa, err := env.expSvc.PreviewPlan(ctx, "admin", expConc.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := env.expSvc.PreviewPlan(ctx, "admin", expConc.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}

	// 阻塞在 ACME 签发步骤，验证并发第二次 Apply 返回 ErrApplyInProgress，以及 Applying 期间改 Service 在 job 结束后将 Exposure 置 pending
	gate := make(chan struct{})
	origMod := env.acmeMod.inner
	blockOnce := true
	env.acmeMod.inner = &blockingModule{
		StepApplier: origMod,
		onApply: func() {
			if blockOnce {
				blockOnce = false
				<-gate
			}
		},
	}
	acc1, err := env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", expConc.ID, pa.PlanID, exposure.ApplyRequest{})
	if err != nil {
		t.Fatalf("first concurrent apply failed: %v", err)
	}
	if _, err := env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", expConc.ID, pb.PlanID, exposure.ApplyRequest{}); !errors.Is(err, exposure.ErrApplyInProgress) {
		t.Fatalf("expected second concurrent apply to return ErrApplyInProgress, got: %v", err)
	}
	// A4：Applying 期间修改 Service
	if _, err := env.expSvc.UpdateService(ctx, "admin", "127.0.0.1", svc.ID, exposure.ServiceInput{
		Name: "svc-val", Scheme: "http", Host: "192.168.1.62", Port: 8080,
	}); err != nil {
		t.Fatalf("UpdateService while applying: %v", err)
	}
	close(gate)
	jConc := env.waitJob(t, acc1.JobID)
	env.acmeMod.inner = origMod
	if jConc.Status != exposure.JobStatusSucceeded {
		t.Fatalf("expected concurrent apply job succeeded, got %+v", jConc)
	}
	gotConc, _ := env.expSvc.GetExposure(ctx, expConc.ID)
	if gotConc.Status != exposure.StatusPending || gotConc.StatusDetail == nil || gotConc.StatusDetail.NeedsReplan != "service_changed" {
		t.Fatalf("A4 expected applying exposure modified via Service to end in pending/service_changed, got status=%s detail=%+v", gotConc.Status, gotConc.StatusDetail)
	}

	// 6. 进程重启恢复（D7 / §9 #9）：遗留的 running job 标为 failed，applying exposure 标为 error
	jobCol, _ := env.app.FindCollectionByNameOrId(collections.CollectionExposureJobs)
	staleJob := core.NewRecord(jobCol)
	staleJob.Set("exposure", exp.ID)
	staleJob.Set("plan_id", "expp_stale")
	staleJob.Set("action", exposure.PlanActionApply)
	staleJob.Set("status", exposure.JobStatusRunning)
	staleJob.Set("started_at", env.nowFn().UTC().Format(time.RFC3339))
	if err := env.app.Save(staleJob); err != nil {
		t.Fatal(err)
	}
	expRec, _ := env.app.FindRecordById(collections.CollectionExposures, exp.ID)
	expRec.Set("status", exposure.StatusApplying)
	if err := env.app.Save(expRec); err != nil {
		t.Fatal(err)
	}

	env.expSvc.Start(ctx)
	if err := env.expSvc.WaitStartupRecovery(ctx); err != nil {
		t.Fatalf("WaitStartupRecovery: %v", err)
	}
	env.expSvc.Stop()

	recJob, err := env.expSvc.GetJob(staleJob.Id)
	if err != nil || recJob.Status != exposure.JobStatusFailed || !strings.Contains(recJob.Error, "restart") {
		t.Fatalf("expected interrupted job recovered as failed, got %+v err=%v", recJob, err)
	}
	recExp, err := env.expSvc.GetExposure(ctx, exp.ID)
	if err != nil || recExp.Status != exposure.StatusError {
		t.Fatalf("expected applying exposure recovered as error, got %+v err=%v", recExp, err)
	}
}

type blockingModule struct {
	reconcile.StepApplier
	onApply func()
}

func (b *blockingModule) ApplyChange(ctx context.Context, c reconcile.Change) error {
	if b.onApply != nil {
		b.onApply()
	}
	return b.StepApplier.ApplyChange(ctx, c)
}

// TestMihomoLinkageOrphanCleanupAndCredentialSentinels 验证 §9 #10, #12, #13 (C6)：
// - mihomo OwnerSync 条目正确，mihomo_link=false 不写，delete 清空，无受管实例时跳过并提示；
// - 孤儿对象只生成 Plan、绝不自动删除 DNS，确认后清理；
// - C6 哨兵测试：basic_auth 密码、frp token、ACME 私钥绝不出现在 Plan、Job、Exposure DTO、审计日志、slog 日志中。
func TestMihomoLinkageOrphanCleanupAndCredentialSentinels(t *testing.T) {
	ctx := context.Background()
	env := newExposureTestEnv(t)

	const (
		sentinelBasicAuth = "SENTINEL_BA_PASS_9f8e7d6c"
		sentinelFRPToken  = "SENTINEL_FRP_TOK_1a2b3c4d"
	)

	provID := env.seedFakeDNSProvider(t, "fake-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "vps-sentinel", sentinelFRPToken, true)
	baSecID := env.seedBasicAuthSecret(t, "ba-sentinel", "admin:"+sentinelBasicAuth)
	svc := env.seedService(t, "svc-sent", "http", "192.168.1.70", 8080)

	// 1. mihomo_link=true -> OwnerSync 写入 DIRECT + fake-ip-filter
	expOn, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "mihomo-on.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessBasicAuth, BasicAuth: baSecID,
		FRPServer: frpID, FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443),
		DNSProvider: provID, ACMEAccount: accID, MihomoLink: boolPtr(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	pOn, err := env.expSvc.PreviewPlan(ctx, "admin", expOn.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if pOn.Mihomo == nil || pOn.Mihomo.Mode != "pending_confirm" || len(pOn.Mihomo.Entries) != 2 {
		t.Fatalf("expected mihomo preview pending_confirm with 2 entries, got %+v", pOn.Mihomo)
	}
	jOn := env.applyAndWait(t, expOn.ID, pOn.PlanID, false)
	if jOn.Status != exposure.JobStatusSucceeded {
		t.Fatalf("apply mihomo-on failed: %+v", jOn)
	}
	ownerOn := exposure.OwnerKey(expOn.ID)
	env.mihomo.mu.Lock()
	entriesOn := env.mihomo.entriesByOwn[ownerOn]
	env.mihomo.mu.Unlock()
	if len(entriesOn) != 2 || entriesOn[0].Kind != managedspec.KindRuleDirect || entriesOn[1].Kind != managedspec.KindFakeIPFilter {
		t.Fatalf("expected DIRECT + fake-ip-filter synced to mihomo, got %+v", entriesOn)
	}

	// 2. mihomo_link=false -> 不写 mihomo
	expOff, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "mihomo-off.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic,
		FRPServer: frpID, FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443),
		DNSProvider: provID, ACMEAccount: accID, MihomoLink: boolPtr(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	pOff, err := env.expSvc.PreviewPlan(ctx, "admin", expOff.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatal(err)
	}
	if pOff.Mihomo == nil || pOff.Mihomo.Mode != "disabled" {
		t.Fatalf("expected mihomo mode=disabled, got %+v", pOff.Mihomo)
	}
	env.applyAndWait(t, expOff.ID, pOff.PlanID, false)
	env.mihomo.mu.Lock()
	if len(env.mihomo.entriesByOwn[exposure.OwnerKey(expOff.ID)]) != 0 {
		env.mihomo.mu.Unlock()
		t.Fatalf("expected 0 mihomo entries when mihomo_link=false")
	}
	env.mihomo.mu.Unlock()

	// 3. C6 凭据哨兵全覆盖检查（Plan、Exposure DTO、Job、Audit、slog）
	env.issueMu.Lock()
	issuedKeyPEM := env.lastIssuedKey
	env.issueMu.Unlock()
	if !strings.Contains(issuedKeyPEM, "BEGIN EC PRIVATE KEY") {
		t.Fatalf("expected captured issued ACME private key PEM")
	}
	// 提取私钥核心 Base64 片段作为哨兵
	keyLines := strings.Split(strings.TrimSpace(issuedKeyPEM), "\n")
	keyBodySentinel := keyLines[len(keyLines)/2]

	expDTO, _ := env.expSvc.GetExposure(ctx, expOn.ID)
	expList, _ := env.expSvc.ListExposures(ctx)
	auditPage, _ := env.auditSvc.Query(ctx, audit.QueryFilter{PerPage: 200})

	blobs := map[string]string{
		"plan_preview": mustJSON(t, pOn),
		"job":          mustJSON(t, jOn),
		"exposure_dto": mustJSON(t, expDTO),
		"exposure_lst": mustJSON(t, expList),
		"audit_logs":   mustJSON(t, auditPage),
		"slog_output":  env.logBuf.String(),
	}
	sentinels := map[string]string{
		"basic_auth_password": sentinelBasicAuth,
		"frp_token":           sentinelFRPToken,
		"acme_private_key":    keyBodySentinel,
		"pem_private_header":  "BEGIN EC PRIVATE KEY",
	}
	for where, content := range blobs {
		for sName, sVal := range sentinels {
			if sVal != "" && strings.Contains(content, sVal) {
				t.Fatalf("C6 SENTINEL LEAK: %s found in %s", sName, where)
			}
		}
	}

	// 4. 删除 expOn -> 清空 mihomo 条目；无 manage_config 实例时跳过并提示
	pDelOn, err := env.expSvc.PreviewPlan(ctx, "admin", expOn.ID, exposure.PlanActionDelete)
	if err != nil {
		t.Fatal(err)
	}
	env.applyAndWait(t, expOn.ID, pDelOn.PlanID, false)
	env.mihomo.mu.Lock()
	if len(env.mihomo.entriesByOwn[ownerOn]) != 0 {
		env.mihomo.mu.Unlock()
		t.Fatalf("expected mihomo entries cleared after exposure delete")
	}
	env.mihomo.summary = &managedspec.ManagedStatusSummary{TotalInstances: 1, ManagedInstances: 0, UnmanagedInstances: 1}
	env.mihomo.mu.Unlock()

	if _, err := env.expSvc.PreviewPlan(ctx, "admin", expOff.ID, exposure.PlanActionApply); err != nil {
		t.Fatal(err)
	}
	if _, err := env.expSvc.UpdateExposure(ctx, "admin", "127.0.0.1", expOff.ID, exposure.ExposureInput{
		Service: svc.ID, Hostname: "mihomo-off.example.com", Strategy: exposure.StrategyFRP,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic,
		FRPServer: frpID, FRPPublicIPv4: "198.51.100.10", FRPVhostHTTPSPort: intPtr(8443),
		DNSProvider: provID, ACMEAccount: accID, MihomoLink: boolPtr(true),
	}); err != nil {
		t.Fatal(err)
	}
	pNoManaged, err := env.expSvc.PreviewPlan(ctx, "admin", expOff.ID, exposure.PlanActionApply)
	if err != nil || pNoManaged.Mihomo == nil || pNoManaged.Mihomo.Mode != "no_managed_instances" {
		t.Fatalf("expected mihomo mode=no_managed_instances, got %+v err=%v", pNoManaged, err)
	}

	// 5. 孤儿对象扫描与清理（§9 #12）：绝不自动删除 DNS，必须确认 Plan 后才删除
	orphanOwner := "exposure:ghost999"
	if _, err := env.ddnsSvc.UpsertOwnedRecord(ctx, orphanOwner, ddns.OwnedRecordSpec{
		ProviderID: provID, Zone: "example.com", Name: "ghost.example.com", Type: "A",
		SourceKind: ipsource.KindStatic, StaticIP: "198.51.100.99", TTL: 300,
	}); err != nil {
		t.Fatalf("seed orphan dns: %v", err)
	}
	if _, err := env.ingressSvc.UpsertOwnedRoute(ctx, orphanOwner, ingress.OwnedRouteSpec{
		Hostname: "ghost.example.com", Upstream: "http://192.168.1.99:8080", Access: ingress.AccessPublic, Enabled: true,
	}); err != nil {
		t.Fatalf("seed orphan route: %v", err)
	}
	if _, err := env.tunnelSvc.UpsertOwnedProxy(ctx, orphanOwner, frpID, tunnel.OwnedProxySpec{
		Name: "exp-ghost999-https", ProxyType: "https", LocalIP: "127.0.0.1", LocalPort: 18443,
		CustomDomains: []string{"ghost.example.com"}, Enabled: true,
	}); err != nil {
		t.Fatalf("seed orphan proxy: %v", err)
	}
	_, _ = env.mihomo.OwnerSync(ctx, "test", orphanOwner, []managedspec.OwnerEntrySpec{
		{Kind: managedspec.KindRuleDirect, Value: "ghost.example.com"},
	})

	scan, err := env.expSvc.ScanOrphans(ctx)
	if err != nil || scan.Count != 4 {
		t.Fatalf("expected 4 orphan items (ddns/tunnel/ingress/mihomo), got %+v err=%v", scan, err)
	}
	// 断言 ScanOrphans 未自动删除 DNS
	if dn, _ := env.ddnsSvc.ListOwned(orphanOwner); len(dn) != 1 {
		t.Fatalf("ScanOrphans must NOT auto-delete orphan DNS!")
	}
	orphPlan, err := env.expSvc.PreviewOrphanCleanupPlan(ctx, "admin", orphanOwner)
	if err != nil || len(orphPlan.Plan.Changes) != 3 {
		t.Fatalf("expected 3 reconcile changes in orphan cleanup plan, got %+v err=%v", orphPlan, err)
	}
	// Preview 后仍未删除 DNS
	if dn, _ := env.ddnsSvc.ListOwned(orphanOwner); len(dn) != 1 {
		t.Fatalf("PreviewOrphanCleanupPlan must NOT auto-delete orphan DNS!")
	}
	// 确认顺序为 ddns -> tunnel -> ingress
	if orphPlan.Plan.Changes[0].Module != ddns.ModuleName || orphPlan.Plan.Changes[1].Module != tunnel.ModuleName || orphPlan.Plan.Changes[2].Module != ingress.ModuleName {
		t.Fatalf("unexpected orphan cleanup order: %+v", orphPlan.Plan.Changes)
	}
	if _, err := env.expSvc.ApplyOrphanCleanupPlan(ctx, "admin", "127.0.0.1", orphPlan.PlanID); err != nil {
		t.Fatalf("ApplyOrphanCleanupPlan failed: %v", err)
	}
	scanAfter, err := env.expSvc.ScanOrphans(ctx)
	if err != nil || scanAfter.Count != 0 {
		t.Fatalf("expected 0 orphans after confirmed cleanup, got %+v err=%v", scanAfter, err)
	}
}

// TestRepeatedApplyRevertIdempotencyOwnedFingerprintAndStaticIPv6Source 补充覆盖：
// - §9 #5：四个模块（acme/ingress/tunnel/ddns）的 ApplyChange 与 RevertChange 重复执行结果不变；
// - §9 #8：Plan 生成后修改外部模块的 owned 对象，Apply 返回 409 ErrPlanFingerprintMismatch；
// - A2：选用静态 unmanaged IPv6 ip_source 时预览告警，且引用期间删除该 ip_source 返回 409。
func TestRepeatedApplyRevertIdempotencyOwnedFingerprintAndStaticIPv6Source(t *testing.T) {
	ctx := context.Background()
	env := newExposureTestEnv(t)

	provID := env.seedFakeDNSProvider(t, "fake-dns", []string{"example.com"})
	accID := env.seedACMEAccount(t)
	frpID, _ := env.seedFRPServer(t, "vps-idem", "tok-idem", true)
	svc := env.seedService(t, "svc-idem", "http", "192.168.1.80", 8080)

	// 1. 重复执行 ApplyChange / RevertChange 幂等性（§9 #5）
	owner := "exposure:idem-unit"
	ingChange := reconcile.Change{
		Module: ingress.ModuleName,
		Target: "ingress:idem.example.com",
		Op:     reconcile.OpCreate,
		After: &ingress.OwnedRouteChangeState{
			Owner:    owner,
			Hostname: "idem.example.com",
			Upstream: "http://192.168.1.80:8080",
			Access:   ingress.AccessPublic,
			Enabled:  true,
		},
		Reversible: true,
	}
	if err := env.ingressSvc.ApplyChange(ctx, ingChange); err != nil {
		t.Fatalf("ingress ApplyChange #1: %v", err)
	}
	if err := env.ingressSvc.ApplyChange(ctx, ingChange); err != nil {
		t.Fatalf("ingress ApplyChange #2 (idempotent): %v", err)
	}
	if list, _ := env.ingressSvc.ListOwned(ctx, owner); len(list) != 1 {
		t.Fatalf("expected 1 owned route after repeated ApplyChange, got %d", len(list))
	}
	if err := env.ingressSvc.RevertChange(ctx, ingChange); err != nil {
		t.Fatalf("ingress RevertChange #1: %v", err)
	}
	if err := env.ingressSvc.RevertChange(ctx, ingChange); err != nil {
		t.Fatalf("ingress RevertChange #2 (idempotent): %v", err)
	}
	if list, _ := env.ingressSvc.ListOwned(ctx, owner); len(list) != 0 {
		t.Fatalf("expected 0 owned routes after repeated RevertChange, got %d", len(list))
	}

	tunChange := reconcile.Change{
		Module: tunnel.ModuleName,
		Target: "tunnel:vps:idem",
		Op:     reconcile.OpCreate,
		After: &tunnel.OwnedProxyChangeState{
			Owner:         owner,
			ServerID:      frpID,
			Name:          "exp-idem-https",
			ProxyType:     "https",
			LocalIP:       "127.0.0.1",
			LocalPort:     18443,
			CustomDomains: []string{"idem.example.com"},
			Enabled:       true,
		},
		Reversible: true,
	}
	if err := env.tunnelSvc.ApplyChange(ctx, tunChange); err != nil {
		t.Fatalf("tunnel ApplyChange #1: %v", err)
	}
	if err := env.tunnelSvc.ApplyChange(ctx, tunChange); err != nil {
		t.Fatalf("tunnel ApplyChange #2 (idempotent): %v", err)
	}
	if err := env.tunnelSvc.RevertChange(ctx, tunChange); err != nil {
		t.Fatalf("tunnel RevertChange #1: %v", err)
	}
	if err := env.tunnelSvc.RevertChange(ctx, tunChange); err != nil {
		t.Fatalf("tunnel RevertChange #2 (idempotent): %v", err)
	}

	dnsChange := reconcile.Change{
		Module: ddns.ModuleName,
		Target: "dns:fake:idem.example.com/A",
		Op:     reconcile.OpCreate,
		After: &ddns.ChangeState{
			ProviderID:   provID,
			ProviderType: provider.TypeFake,
			Zone:         "example.com",
			Name:         "idem.example.com",
			Type:         "A",
			Value:        "198.51.100.10",
			TTL:          300,
			Owner:        owner,
			SourceKind:   ipsource.KindStatic,
			StaticIP:     "198.51.100.10",
		},
		Reversible: true,
	}
	if err := env.ddnsSvc.ApplyChange(ctx, dnsChange); err != nil {
		t.Fatalf("ddns ApplyChange #1: %v", err)
	}
	if err := env.ddnsSvc.ApplyChange(ctx, dnsChange); err != nil {
		t.Fatalf("ddns ApplyChange #2 (idempotent): %v", err)
	}
	if err := env.ddnsSvc.RevertChange(ctx, dnsChange); err != nil {
		t.Fatalf("ddns RevertChange #1: %v", err)
	}
	if err := env.ddnsSvc.RevertChange(ctx, dnsChange); err != nil {
		t.Fatalf("ddns RevertChange #2 (idempotent): %v", err)
	}

	acmeChange := reconcile.Change{
		Module: acme.ModuleName,
		Target: "acme:idem.example.com",
		Op:     reconcile.OpCreate,
		After: &acme.OwnedCertChangeState{
			Owner:         owner,
			Domains:       []string{"idem.example.com"},
			AccountID:     accID,
			DNSProviderID: provID,
		},
		Reversible: true,
	}
	if err := env.acmeSvc.ApplyChange(ctx, acmeChange); err != nil {
		t.Fatalf("acme ApplyChange #1: %v", err)
	}
	if err := env.acmeSvc.ApplyChange(ctx, acmeChange); err != nil {
		t.Fatalf("acme ApplyChange #2 (idempotent): %v", err)
	}
	if err := env.acmeSvc.RevertChange(ctx, acmeChange); err != nil {
		t.Fatalf("acme RevertChange #1: %v", err)
	}
	if err := env.acmeSvc.RevertChange(ctx, acmeChange); err != nil {
		t.Fatalf("acme RevertChange #2 (idempotent): %v", err)
	}

	// 2. A2：可选 ipv6_ip_source（static family=6）预览告警 + 删除该 ip_source 返回引用冲突
	staticV6, err := env.ddnsSvc.CreateIPSource(ctx, "admin", "127.0.0.1", ddns.IPSourceInput{
		Name:   "static-v6-test",
		Kind:   ipsource.KindStatic,
		Family: 6,
		Params: []byte(`{"ip":"2001:db8:3d::55"}`),
	})
	if err != nil {
		t.Fatalf("CreateIPSource static v6: %v", err)
	}
	expV6, err := env.expSvc.CreateExposure(ctx, "admin", "127.0.0.1", exposure.ExposureInput{
		Service: svc.ID, Hostname: "staticv6.example.com", Strategy: exposure.StrategyIPv6,
		TLSMode: exposure.TLSModeACME, Access: exposure.AccessPublic,
		IPv6IPSource: staticV6.ID, DNSProvider: provID, ACMEAccount: accID,
	})
	if err != nil {
		t.Fatalf("CreateExposure with static ipv6_ip_source: %v", err)
	}
	pV6, err := env.expSvc.PreviewPlan(ctx, "admin", expV6.ID, exposure.PlanActionApply)
	if err != nil {
		t.Fatalf("PreviewPlan static v6: %v", err)
	}
	foundStaticWarn := false
	for _, w := range pV6.Warnings {
		if strings.Contains(w, "静态 IPv6") {
			foundStaticWarn = true
		}
	}
	if !foundStaticWarn {
		t.Fatalf("A2 expected static IPv6 source warning in preview, got %v", pV6.Warnings)
	}
	// 删除被引用的 ipv6_ip_source 必须返回冲突
	if err := env.ddnsSvc.DeleteIPSource(ctx, "admin", "127.0.0.1", staticV6.ID); err == nil {
		t.Fatalf("expected DeleteIPSource blocked while referenced by exposure.ipv6_ip_source")
	}

	// 3. §9 #8：Plan 生成后外部模块的 owned 对象发生变化，Apply 必须返回 409 ErrPlanFingerprintMismatch
	if _, err := env.ingressSvc.UpsertOwnedRoute(ctx, exposure.OwnerKey(expV6.ID), ingress.OwnedRouteSpec{
		Hostname: "staticv6.example.com",
		Upstream: "http://192.168.1.99:9999",
		Access:   ingress.AccessPublic,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("mutate owned route after preview: %v", err)
	}
	if _, err := env.expSvc.ApplyPlan(ctx, "admin", "127.0.0.1", expV6.ID, pV6.PlanID, exposure.ApplyRequest{}); !errors.Is(err, exposure.ErrPlanFingerprintMismatch) {
		t.Fatalf("expected ErrPlanFingerprintMismatch after owned route mutation, got: %v", err)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return string(b)
}

var _ = fmt.Sprintf
var _ = acme.StatusValid
