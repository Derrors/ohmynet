package device_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd/igdmock"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type mutableNetdiagProvider struct {
	mu   sync.RWMutex
	snap *device.NetdiagTopologySnapshot
}

func (p *mutableNetdiagProvider) Set(s *device.NetdiagTopologySnapshot) {
	p.mu.Lock()
	p.snap = s
	p.mu.Unlock()
}

func (p *mutableNetdiagProvider) LatestTopologySnapshot(_ context.Context) (*device.NetdiagTopologySnapshot, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.snap == nil {
		return nil, nil
	}
	cp := *p.snap
	return &cp, nil
}

type pmRecordingNotifier struct {
	mu     sync.Mutex
	events []notify.Event
}

func (n *pmRecordingNotifier) Notify(_ context.Context, ev notify.Event) error {
	n.mu.Lock()
	n.events = append(n.events, ev)
	n.mu.Unlock()
	return nil
}

func (n *pmRecordingNotifier) Count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.events)
}

type pmTestEnv struct {
	app        core.App
	auditSvc   *audit.Service
	notifier   *pmRecordingNotifier
	reconciler *reconcile.Executor
	netdiagP   *mutableNetdiagProvider
	mock       *igdmock.Server
	locator    *igdmock.MockLocator
	svc        *device.Service
	nowMu      sync.Mutex
	now        time.Time
}

func (e *pmTestEnv) Now() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.now
}

func (e *pmTestEnv) Advance(d time.Duration) {
	e.nowMu.Lock()
	e.now = e.now.Add(d)
	e.nowMu.Unlock()
}

func healthyPublicSnapshot(now time.Time) *device.NetdiagTopologySnapshot {
	return &device.NetdiagTopologySnapshot{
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
	}
}

func setupPortMappingEnv(t *testing.T, enableSwitch bool) *pmTestEnv {
	t.Helper()
	dir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(dir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	env := &pmTestEnv{
		app:      app,
		auditSvc: audit.NewService(app, nil),
		notifier: &pmRecordingNotifier{},
		netdiagP: &mutableNetdiagProvider{},
		now:      time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
	}
	env.reconciler = reconcile.NewExecutor(env.auditSvc)
	env.mock = igdmock.New(igdmock.Config{
		WANIPv4: "203.0.113.10",
		Now:     env.Now,
	})
	t.Cleanup(env.mock.Close)
	env.locator = env.mock.Locator("192.168.1.10", "192.168.1.1")
	env.netdiagP.Set(healthyPublicSnapshot(env.Now()))

	netMgr := netx.NewManager(netx.Config{})
	var svcRef atomic.Pointer[device.Service]
	pmClient := upnpigd.NewClient(upnpigd.ClientConfig{
		NetMgr:  netMgr,
		Locator: env.locator,
		EnabledCheck: func() bool {
			s := svcRef.Load()
			return s != nil && s.IsPortMappingEnabled()
		},
		AdminPort:          func() int { return 8090 },
		MinRequestInterval: -1,
		Timeout:            2 * time.Second,
	})

	svc, err := device.NewService(device.ServiceConfig{
		App:        app,
		Audit:      env.auditSvc,
		Notifier:   env.notifier,
		NetMgr:     netMgr,
		Reconciler: env.reconciler,
		PortMapper: pmClient,
		AdminPort:  func() int { return 8090 },
		Netdiag:    env.netdiagP,
		Clock:      env.Now,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	svcRef.Store(svc)
	env.svc = svc

	if enableSwitch {
		enabled := true
		if _, err := svc.UpdatePortMappingSettings(context.Background(), "admin1", "127.0.0.1", device.PortMappingSettingsUpdateInput{
			Enabled: &enabled,
			Confirm: true,
		}); err != nil {
			t.Fatalf("enable port mapping: %v", err)
		}
	}
	return env
}

// TestGateGEnforcedAcrossAllFourEntryPoints 覆盖 M6b C2 / §7 #2：
// 表驱动验证门槛 G 的每一项 (a)–(d)、全局开关关闭、私网/CGNAT/0.0.0.0/保留/不一致 WAN 及组合场景，
// 在 Plan、Apply、续租（Renewal）、自动重建（AutoRebuild）全部 4 个入口中均严格拦截，且 mock 收到的写请求数为 0。
func TestGateGEnforcedAcrossAllFourEntryPoints(t *testing.T) {
	type gateCase struct {
		name           string
		wantReasonCode string
		mutate         func(env *pmTestEnv)
	}

	cases := []gateCase{
		{
			name:           "global_switch_disabled",
			wantReasonCode: device.ReasonPortMappingDisabled,
			mutate: func(env *pmTestEnv) {
				disabled := false
				_, _ = env.svc.UpdatePortMappingSettings(context.Background(), "admin1", "127.0.0.1", device.PortMappingSettingsUpdateInput{
					Enabled: &disabled,
				})
			},
		},
		{
			name:           "gate_a_profile_missing",
			wantReasonCode: device.ReasonProfileMissing,
			mutate: func(env *pmTestEnv) {
				env.netdiagP.Set(nil)
			},
		},
		{
			name:           "gate_a_profile_stale_over_24h",
			wantReasonCode: device.ReasonProfileStale,
			mutate: func(env *pmTestEnv) {
				s := healthyPublicSnapshot(env.Now())
				s.GeneratedAt = env.Now().Add(-25 * time.Hour)
				env.netdiagP.Set(s)
			},
		},
		{
			name:           "gate_a_double_nat",
			wantReasonCode: device.ReasonDoubleNAT,
			mutate: func(env *pmTestEnv) {
				s := healthyPublicSnapshot(env.Now())
				s.NATType = "double_nat"
				s.HasPublicIPv4 = false
				s.PortForwardAvailable = false
				s.PortForwardReasonCode = device.ReasonDoubleNAT
				env.netdiagP.Set(s)
			},
		},
		{
			name:           "gate_a_cgnat",
			wantReasonCode: device.ReasonCGNAT,
			mutate: func(env *pmTestEnv) {
				s := healthyPublicSnapshot(env.Now())
				s.NATType = "cgnat"
				s.HasPublicIPv4 = false
				s.PortForwardAvailable = false
				s.PortForwardReasonCode = device.ReasonCGNAT
				env.netdiagP.Set(s)
			},
		},
		{
			name:           "gate_a_nat_unknown",
			wantReasonCode: device.ReasonNATUnknown,
			mutate: func(env *pmTestEnv) {
				s := healthyPublicSnapshot(env.Now())
				s.NATType = "unknown"
				s.HasPublicIPv4 = false
				s.PortForwardAvailable = false
				s.PortForwardReasonCode = device.ReasonNATUnknown
				env.netdiagP.Set(s)
			},
		},
		{
			name:           "gate_b_wan_private_rfc1918",
			wantReasonCode: device.ReasonWANNotPublic,
			mutate: func(env *pmTestEnv) {
				env.mock.SetWANIPv4("192.168.1.50")
			},
		},
		{
			name:           "gate_b_wan_cgnat",
			wantReasonCode: device.ReasonWANNotPublic,
			mutate: func(env *pmTestEnv) {
				env.mock.SetWANIPv4("100.64.20.30")
			},
		},
		{
			name:           "gate_b_wan_zero",
			wantReasonCode: device.ReasonWANNotPublic,
			mutate: func(env *pmTestEnv) {
				env.mock.SetWANIPv4("0.0.0.0")
			},
		},
		{
			name:           "gate_b_wan_reserved_class_e",
			wantReasonCode: device.ReasonWANNotPublic,
			mutate: func(env *pmTestEnv) {
				env.mock.SetWANIPv4("240.0.0.1")
			},
		},
		{
			name:           "gate_c_wan_mismatch_with_echo",
			wantReasonCode: device.ReasonWANMismatch,
			mutate: func(env *pmTestEnv) {
				env.mock.SetWANIPv4("203.0.113.99")
			},
		},
		{
			name:           "gate_d_igd_not_found",
			wantReasonCode: device.ReasonIGDNotFound,
			mutate: func(env *pmTestEnv) {
				env.locator.SetError(upnpigd.ErrIGDNotFound)
			},
		},
		{
			name:           "gate_d_igd_not_gateway",
			wantReasonCode: device.ReasonIGDNotGateway,
			mutate: func(env *pmTestEnv) {
				env.locator.SetError(upnpigd.ErrIGDNotGateway)
			},
		},
		{
			name:           "combo_double_nat_and_cgnat_wan",
			wantReasonCode: device.ReasonDoubleNAT,
			mutate: func(env *pmTestEnv) {
				s := healthyPublicSnapshot(env.Now())
				s.NATType = "double_nat"
				s.HasPublicIPv4 = false
				s.PortForwardAvailable = false
				s.PortForwardReasonCode = device.ReasonDoubleNAT
				env.netdiagP.Set(s)
				env.mock.SetWANIPv4("100.64.10.2")
			},
		},
	}

	resetHealthy := func(env *pmTestEnv) {
		enabled := true
		_, _ = env.svc.UpdatePortMappingSettings(context.Background(), "admin1", "127.0.0.1", device.PortMappingSettingsUpdateInput{
			Enabled: &enabled,
			Confirm: true,
		})
		env.locator.SetError(nil)
		env.mock.SetWANIPv4("203.0.113.10")
		env.netdiagP.Set(healthyPublicSnapshot(env.Now()))
		env.mock.ResetRequests()
	}

	// 入口 1：Plan
	t.Run("Entry1_Plan", func(t *testing.T) {
		env := setupPortMappingEnv(t, true)
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				resetHealthy(env)
				tc.mutate(env)
				env.mock.ResetRequests()

				_, err := env.svc.PlanPortMapping(context.Background(), "exposure:exp1", 18443, 8443)
				if err == nil {
					t.Fatalf("expected PlanPortMapping to fail for %s", tc.name)
				}
				var pme *device.PortMappingError
				if !errors.As(err, &pme) || pme.ReasonCode != tc.wantReasonCode {
					t.Fatalf("Plan err = %v, want ReasonCode=%q", err, tc.wantReasonCode)
				}
				if got := env.mock.WriteRequestCount(); got != 0 {
					t.Fatalf("expected 0 write requests in Plan failure (%s), got %d", tc.name, got)
				}
			})
		}
	})

	// 入口 2：Apply（先在正常条件下完成 Plan，随后在 Apply 执行前环境退化）
	t.Run("Entry2_Apply", func(t *testing.T) {
		env := setupPortMappingEnv(t, true)
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				resetHealthy(env)
				planned, err := env.svc.PlanPortMapping(context.Background(), "exposure:exp1", 18443, 8443)
				if err != nil {
					t.Fatalf("initial healthy PlanPortMapping: %v", err)
				}
				// Apply 前退化条件
				tc.mutate(env)
				env.mock.ResetRequests()

				plan := &reconcile.Plan{
					ID:      "plan-" + tc.name,
					Source:  device.ModuleNamePortMapping,
					Changes: planned.Changes,
				}
				_, execErr := env.reconciler.Execute(context.Background(), "admin1", plan)
				if execErr == nil {
					t.Fatalf("expected Apply to fail for %s", tc.name)
				}
				if got := env.mock.WriteRequestCount(); got != 0 {
					t.Fatalf("expected 0 write requests in Apply failure (%s), got %d", tc.name, got)
				}
			})
		}
	})

	// 入口 3：续租（Renewal）
	t.Run("Entry3_Renewal", func(t *testing.T) {
		env := setupPortMappingEnv(t, true)
		planned, err := env.svc.PlanPortMapping(context.Background(), "exposure:exp1", 18443, 8443)
		if err != nil {
			t.Fatalf("PlanPortMapping: %v", err)
		}
		if _, err := env.reconciler.Execute(context.Background(), "admin1", &reconcile.Plan{
			ID: "apply-ok", Source: device.ModuleNamePortMapping, Changes: planned.Changes,
		}); err != nil {
			t.Fatalf("initial apply failed: %v", err)
		}
		env.Advance(31 * time.Minute)

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				resetHealthy(env)
				// 恢复记录为 active 以确认每次续租失败都会将其标为 degraded
				col, _ := env.app.FindCollectionByNameOrId(migrations.CollectionPortMappings)
				var recs []*core.Record
				_ = env.app.RecordQuery(col).All(&recs)
				for _, r := range recs {
					r.Set("status", device.PortMappingStatusActive)
					r.Set("last_error", "")
					_ = env.app.Save(r)
				}
				tc.mutate(env)
				env.mock.ResetRequests()

				if processed := env.svc.RunPortMappingRenewalTick(context.Background()); processed != 1 {
					t.Fatalf("expected 1 renewal candidate processed, got %d", processed)
				}
				if got := env.mock.WriteRequestCount(); got != 0 {
					t.Fatalf("expected 0 write requests during Renewal failure (%s), got %d", tc.name, got)
				}
				dto, err := env.svc.GetOwnedPortMapping(context.Background(), "exposure:exp1")
				if err != nil || dto == nil || dto.Status != device.PortMappingStatusDegraded {
					t.Fatalf("expected mapping status degraded after Renewal Gate G failure (%s), got %+v err=%v", tc.name, dto, err)
				}
			})
		}
	})

	// 入口 4：自动重建（AutoRebuild，当路由器上映射丢失后执行 ObservePortMapping）
	t.Run("Entry4_AutoRebuild", func(t *testing.T) {
		env := setupPortMappingEnv(t, true)
		planned, err := env.svc.PlanPortMapping(context.Background(), "exposure:exp1", 18443, 8443)
		if err != nil {
			t.Fatalf("PlanPortMapping: %v", err)
		}
		if _, err := env.reconciler.Execute(context.Background(), "admin1", &reconcile.Plan{
			ID: "apply-ok", Source: device.ModuleNamePortMapping, Changes: planned.Changes,
		}); err != nil {
			t.Fatalf("initial apply failed: %v", err)
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				// 推进时钟越过 D13 5 分钟健康观察冷却
				env.Advance(6 * time.Minute)
				resetHealthy(env)
				col, _ := env.app.FindCollectionByNameOrId(migrations.CollectionPortMappings)
				var recs []*core.Record
				_ = env.app.RecordQuery(col).All(&recs)
				for _, r := range recs {
					r.Set("status", device.PortMappingStatusActive)
					r.Set("last_error", "")
					_ = env.app.Save(r)
				}
				// 模拟路由器重启丢失映射，同时门槛 G 不满足
				env.mock.RemoveMapping(18443, "TCP")
				tc.mutate(env)
				env.mock.ResetRequests()

				dto, err := env.svc.ObservePortMapping(context.Background(), "exposure:exp1")
				if err != nil {
					t.Fatalf("ObservePortMapping: %v", err)
				}
				if got := env.mock.WriteRequestCount(); got != 0 {
					t.Fatalf("expected 0 write requests during AutoRebuild failure (%s), got %d", tc.name, got)
				}
				if dto == nil || dto.Status != device.PortMappingStatusDegraded {
					t.Fatalf("expected mapping status degraded after blocked AutoRebuild (%s), got %+v", tc.name, dto)
				}
			})
		}
	})
}

// TestPortMappingOwnershipConflictAndSafeDelete 覆盖 M6b C3 / §7 #3 / D8：
// 1. 他人映射预置在路由器上 -> Plan 拒绝 port_mapping_conflict 且零写请求；
// 2. 删除前路由器映射被替换为他人的 -> 跳过删除、保留他人映射并产出告警；
// 3. 删除前映射已消失（SOAP 714）-> 视为删除成功。
func TestPortMappingOwnershipConflictAndSafeDelete(t *testing.T) {
	env := setupPortMappingEnv(t, true)

	// 1. 预置他人映射
	env.mock.SeedMapping(adapter.PortMappingEntry{
		ExternalPort:   18443,
		Protocol:       "TCP",
		InternalPort:   9000,
		InternalClient: "192.168.1.99",
		Enabled:        true,
		Description:    "someone-else-app",
		LeaseDuration:  3600,
	})
	env.mock.ResetRequests()
	_, err := env.svc.PlanPortMapping(context.Background(), "exposure:exp1", 18443, 8443)
	var pme *device.PortMappingError
	if !errors.As(err, &pme) || pme.ReasonCode != device.ReasonPortMappingConflict {
		t.Fatalf("expected port_mapping_conflict, got %v", err)
	}
	if env.mock.WriteRequestCount() != 0 {
		t.Fatalf("expected 0 writes on conflict, got %d", env.mock.WriteRequestCount())
	}

	// 2. 创建自己的映射（端口 28443）
	planned, err := env.svc.PlanPortMapping(context.Background(), "exposure:exp2", 28443, 8443)
	if err != nil {
		t.Fatalf("PlanPortMapping exp2: %v", err)
	}
	if _, err := env.reconciler.Execute(context.Background(), "admin1", &reconcile.Plan{
		ID: "p-exp2", Source: device.ModuleNamePortMapping, Changes: planned.Changes,
	}); err != nil {
		t.Fatalf("apply exp2 failed: %v", err)
	}

	// 模拟路由器上 28443 已被他人覆盖
	env.mock.SeedMapping(adapter.PortMappingEntry{
		ExternalPort:   28443,
		Protocol:       "TCP",
		InternalPort:   2222,
		InternalClient: "192.168.1.88",
		Enabled:        true,
		Description:    "foreign-entry",
		LeaseDuration:  3600,
	})
	env.mock.ResetRequests()

	delChanges, err := env.svc.PlanDeleteOwnedPortMappings(context.Background(), "exposure:exp2")
	if err != nil || len(delChanges) != 1 {
		t.Fatalf("PlanDeleteOwnedPortMappings: len=%d err=%v", len(delChanges), err)
	}
	delRes, delErr := env.reconciler.Execute(context.Background(), "admin1", &reconcile.Plan{
		ID: "del-exp2", Source: device.ModuleNamePortMapping, Changes: delChanges,
	})
	if delErr != nil {
		t.Fatalf("delete foreign-replaced mapping should succeed with warning, got err=%v res=%+v", delErr, delRes)
	}
	// 绝不能向路由器发删除写请求，且他人映射必须保留
	if env.mock.WriteRequestCount() != 0 {
		t.Fatalf("expected 0 write requests when skipping foreign mapping delete, got %d", env.mock.WriteRequestCount())
	}
	foundForeign := false
	for _, m := range env.mock.Mappings() {
		if m.ExternalPort == 28443 && m.Description == "foreign-entry" {
			foundForeign = true
		}
	}
	if !foundForeign {
		t.Fatal("foreign entry on port 28443 must not be deleted by ohmynet")
	}
	if len(delRes.Steps) == 0 || len(delRes.Steps[0].WarningCodes) == 0 {
		t.Fatalf("expected warning code when foreign mapping delete is skipped, got %+v", delRes.Steps)
	}

	// 3. 创建 exp3（端口 38443），模拟路由器侧先被手工删除（714），拆除仍视为成功
	planned3, err := env.svc.PlanPortMapping(context.Background(), "exposure:exp3", 38443, 8443)
	if err != nil {
		t.Fatalf("PlanPortMapping exp3: %v", err)
	}
	if _, err := env.reconciler.Execute(context.Background(), "admin1", &reconcile.Plan{
		ID: "p-exp3", Source: device.ModuleNamePortMapping, Changes: planned3.Changes,
	}); err != nil {
		t.Fatalf("apply exp3 failed: %v", err)
	}
	env.mock.RemoveMapping(38443, "TCP")
	del3, _ := env.svc.PlanDeleteOwnedPortMappings(context.Background(), "exposure:exp3")
	if _, err := env.reconciler.Execute(context.Background(), "admin1", &reconcile.Plan{
		ID: "del-exp3", Source: device.ModuleNamePortMapping, Changes: del3,
	}); err != nil {
		t.Fatalf("expected 714 delete to succeed, got %v", err)
	}
	if dto, _ := env.svc.GetOwnedPortMapping(context.Background(), "exposure:exp3"); dto != nil {
		t.Fatalf("expected DB record removed after 714 delete, got %+v", dto)
	}
}

// TestPortMappingLeaseRenewal725PermanentFallbackAutoRebuildAndNotifyDedup 覆盖 M6b C3 / §7 #4 / D4 / §3 #4/#5：
// - 可注入时钟验证半租期续租（且续租成功不写审计）；
// - SOAP 725 回退为 lease=0 永久映射并发出告警；
// - 门槛 G 正常时映射丢失可自动重建并写审计；
// - 30 分钟内同类通知去重。
func TestPortMappingLeaseRenewal725PermanentFallbackAutoRebuildAndNotifyDedup(t *testing.T) {
	env := setupPortMappingEnv(t, true)

	planned, err := env.svc.PlanPortMapping(context.Background(), "exposure:exp_lease", 18443, 8443)
	if err != nil {
		t.Fatalf("PlanPortMapping: %v", err)
	}
	if _, err := env.reconciler.Execute(context.Background(), "admin1", &reconcile.Plan{
		ID: "p-lease", Source: device.ModuleNamePortMapping, Changes: planned.Changes,
	}); err != nil {
		t.Fatalf("apply failed: %v", err)
	}

	// 1. 半租期前（1700s < 1800s）不续租
	env.Advance(1700 * time.Second)
	env.netdiagP.Set(healthyPublicSnapshot(env.Now()))
	env.mock.ResetRequests()
	if n := env.svc.RunPortMappingRenewalTick(context.Background()); n != 0 || env.mock.WriteRequestCount() != 0 {
		t.Fatalf("expected no renewal before half-lease, processed=%d writes=%d", n, env.mock.WriteRequestCount())
	}

	// 2. 越过半租期（再推进 200s -> 1900s >= 1800s）触发续租，且常规续租成功不写审计（§3 #4）
	auditBefore, err := env.app.CountRecords(migrations.CollectionAuditLogs)
	if err != nil {
		t.Fatalf("count audit before renewal: %v", err)
	}
	env.Advance(200 * time.Second)
	env.netdiagP.Set(healthyPublicSnapshot(env.Now()))
	env.mock.ResetRequests()
	if n := env.svc.RunPortMappingRenewalTick(context.Background()); n != 1 || env.mock.WriteRequestCount() != 1 {
		t.Fatalf("expected 1 renewal write at half-lease, processed=%d writes=%d", n, env.mock.WriteRequestCount())
	}
	auditAfter, err := env.app.CountRecords(migrations.CollectionAuditLogs)
	if err != nil {
		t.Fatalf("count audit after renewal: %v", err)
	}
	if auditAfter != auditBefore {
		t.Fatalf("routine renewal success must not write audit logs (before=%d after=%d)", auditBefore, auditAfter)
	}

	// 3. 路由器映射丢失 + 门槛 G 正常 -> ObservePortMapping 自动重建并通知
	env.mock.RemoveMapping(18443, "TCP")
	env.mock.ResetRequests()
	obs, err := env.svc.ObservePortMapping(context.Background(), "exposure:exp_lease")
	if err != nil || obs == nil || obs.Status != device.PortMappingStatusActive {
		t.Fatalf("expected auto-rebuild to restore active status, got %+v err=%v", obs, err)
	}
	if env.mock.WriteRequestCount() != 1 || len(env.mock.Mappings()) != 1 {
		t.Fatalf("expected 1 auto-rebuild write and mapping restored on mock, writes=%d mappings=%d", env.mock.WriteRequestCount(), len(env.mock.Mappings()))
	}

	// 4. 续租时门槛 G 失败 -> 停止续租并标记 degraded；30 分钟内同类通知去重
	env.Advance(31 * time.Minute)
	env.netdiagP.Set(healthyPublicSnapshot(env.Now()))
	env.mock.SetWANIPv4("100.64.5.5") // CGNAT
	env.mock.ResetRequests()
	notifyBefore := env.notifier.Count()
	env.svc.RunPortMappingRenewalTick(context.Background())
	if env.mock.WriteRequestCount() != 0 {
		t.Fatalf("expected 0 writes when Gate G fails during renewal, got %d", env.mock.WriteRequestCount())
	}
	if env.notifier.Count() != notifyBefore+1 {
		t.Fatalf("expected 1 notification on renewal gate failure, got %d -> %d", notifyBefore, env.notifier.Count())
	}
	// 5 分钟后再触发一次：30 分钟去重窗口内不再重复通知
	env.Advance(5 * time.Minute)
	env.svc.RunPortMappingRenewalTick(context.Background())
	if env.notifier.Count() != notifyBefore+1 {
		t.Fatalf("expected notification deduplicated within 30m window, got %d", env.notifier.Count())
	}

	// 5. SOAP 725 OnlyPermanentLeasesSupported -> 回退为 lease=0 永久映射并产出告警
	env2 := setupPortMappingEnv(t, true)
	env2.mock.SetOnlyPermanentLeases(true)
	p725, err := env2.svc.PlanPortMapping(context.Background(), "exposure:exp_perm", 28443, 8443)
	if err != nil {
		t.Fatalf("PlanPortMapping 725: %v", err)
	}
	r725, err725 := env2.reconciler.Execute(context.Background(), "admin1", &reconcile.Plan{
		ID: "p-725", Source: device.ModuleNamePortMapping, Changes: p725.Changes,
	})
	if err725 != nil {
		t.Fatalf("expected 725 fallback to succeed, got err=%v res=%+v", err725, r725)
	}
	dto725, err := env2.svc.GetOwnedPortMapping(context.Background(), "exposure:exp_perm")
	if err != nil || dto725 == nil || dto725.LeaseSeconds != 0 || !dto725.PermanentLease {
		t.Fatalf("expected PermanentLease=true and LeaseSeconds=0 after 725 fallback, got %+v err=%v", dto725, err)
	}
	if len(r725.Steps) == 0 || len(r725.Steps[0].WarningCodes) == 0 || r725.Steps[0].WarningCodes[0].Code != "port_mapping_permanent_lease" {
		t.Fatalf("expected port_mapping_permanent_lease warning code, got %+v", r725.Steps)
	}
}

// TestPortMappingHTTPAPIRBACConfirmOrphanScanAndAvailability 覆盖 M6b §4 / D6 / D13 / D14：
// - 所有端口映射管理接口仅管理员可用（viewer 403）；
// - 开启开关无 confirm=true 返回 400，带 confirm=true 返回 200；
// - 孤儿扫描在开关关闭时返回 409，开启后扫描出路由器端 ohmynet:* 孤儿（忽略非 ohmynet 条目），10 分钟内重复触发返回 429；
// - EvaluatePortForwardAvailability 在双重 NAT + 开关关闭时返回 port_forward_double_nat 且发出 0 个 SOAP 请求。
func TestPortMappingHTTPAPIRBACConfirmOrphanScanAndAvailability(t *testing.T) {
	env := setupPortMappingEnv(t, false) // 初始开关关闭（D6 默认）

	usersCol, err := env.app.FindCollectionByNameOrId(migrations.CollectionUsers)
	if err != nil {
		t.Fatalf("find users: %v", err)
	}
	createToken := func(email, role string) string {
		u := core.NewRecord(usersCol)
		u.SetEmail(email)
		u.SetPassword("StrongPass123!")
		u.Set("role", role)
		if err := env.app.Save(u); err != nil {
			t.Fatalf("save user %s: %v", email, err)
		}
		tok, err := u.NewAuthToken()
		if err != nil {
			t.Fatalf("token %s: %v", email, err)
		}
		return tok
	}
	adminTok := createToken("admin@example.com", "admin")
	viewerTok := createToken("viewer@example.com", "viewer")

	router, err := apis.NewRouter(env.app)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	se := &core.ServeEvent{App: env.app, Router: router}
	env.svc.RegisterRoutes(se)
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatalf("BuildMux: %v", err)
	}

	doReq := func(method, path, token string, body any) *httptest.ResponseRecorder {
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
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. Viewer 全部返回 403
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/device/port-mapping/settings"},
		{http.MethodPut, "/api/device/port-mapping/settings"},
		{http.MethodGet, "/api/device/port-mappings"},
		{http.MethodPost, "/api/device/port-mappings/scan-orphans"},
	} {
		rec := doReq(ep.method, ep.path, viewerTok, map[string]any{})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s = %d, want 403", ep.method, ep.path, rec.Code)
		}
	}

	// 2. 双重 NAT + 开关关闭时只读可用性评估必须返回 port_forward_double_nat 且零 SOAP 请求（§5 / §8）
	sDN := healthyPublicSnapshot(env.Now())
	sDN.NATType = "double_nat"
	sDN.HasPublicIPv4 = false
	sDN.PortForwardAvailable = false
	sDN.PortForwardReasonCode = device.ReasonDoubleNAT
	sDN.RouterWANIPv4 = "192.168.1.250"
	env.netdiagP.Set(sDN)
	env.mock.ResetRequests()

	avail := env.svc.EvaluatePortForwardAvailability(context.Background())
	if avail.Available || avail.ReasonCode != device.ReasonDoubleNAT || avail.SwitchEnabled {
		t.Fatalf("unexpected availability under double NAT + switch off: %+v", avail)
	}
	if len(env.mock.Requests()) != 0 {
		t.Fatalf("EvaluatePortForwardAvailability must send 0 SOAP requests, got %d", len(env.mock.Requests()))
	}

	// 3. 开关关闭时手动孤儿扫描返回 409 且零请求
	if rec := doReq(http.MethodPost, "/api/device/port-mappings/scan-orphans", adminTok, nil); rec.Code != http.StatusConflict {
		t.Fatalf("scan-orphans when disabled = %d, want 409 (body=%s)", rec.Code, rec.Body.String())
	}
	if len(env.mock.Requests()) != 0 {
		t.Fatalf("expected 0 SOAP requests when scan-orphans rejected with 409, got %d", len(env.mock.Requests()))
	}

	// 4. 开启开关缺少 confirm=true 返回 400
	if rec := doReq(http.MethodPut, "/api/device/port-mapping/settings", adminTok, map[string]any{
		"enabled": true,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("enable without confirm = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}

	// 带 confirm=true 与合法 lease_seconds=7200 成功开启
	if rec := doReq(http.MethodPut, "/api/device/port-mapping/settings", adminTok, map[string]any{
		"enabled":       true,
		"lease_seconds": 7200,
		"confirm":       true,
	}); rec.Code != http.StatusOK {
		t.Fatalf("enable with confirm = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}

	// 5. 预置路由器孤儿映射与非 ohmynet 映射 -> 孤儿扫描仅识别 ohmynet:*，且 10 分钟内重复触发返回 429
	env.mock.SeedMapping(adapter.PortMappingEntry{
		ExternalPort:   19001,
		Protocol:       "TCP",
		InternalPort:   8443,
		InternalClient: "192.168.1.10",
		Enabled:        true,
		Description:    "ohmynet:orphan_exp_1",
		LeaseDuration:  3600,
	})
	env.mock.SeedMapping(adapter.PortMappingEntry{
		ExternalPort:   19002,
		Protocol:       "TCP",
		InternalPort:   9090,
		InternalClient: "192.168.1.25",
		Enabled:        true,
		Description:    "thirdparty-game-port",
		LeaseDuration:  3600,
	})

	scanRec := doReq(http.MethodPost, "/api/device/port-mappings/scan-orphans", adminTok, nil)
	if scanRec.Code != http.StatusOK {
		t.Fatalf("scan-orphans = %d, want 200 (body=%s)", scanRec.Code, scanRec.Body.String())
	}
	var scanBody device.OrphanPortMappingScanResult
	if err := json.Unmarshal(scanRec.Body.Bytes(), &scanBody); err != nil {
		t.Fatalf("decode scan result: %v", err)
	}
	if scanBody.ScannedCount != 2 || len(scanBody.Orphans) != 1 || scanBody.Orphans[0].Description != "ohmynet:orphan_exp_1" {
		t.Fatalf("unexpected orphan scan result: %+v", scanBody)
	}

	// 10 分钟冷却期内返回 429
	scanRec2 := doReq(http.MethodPost, "/api/device/port-mappings/scan-orphans", adminTok, nil)
	if scanRec2.Code != http.StatusTooManyRequests {
		t.Fatalf("second scan-orphans within 10m = %d, want 429", scanRec2.Code)
	}

	// 超过 10 分钟后可再次扫描
	env.Advance(11 * time.Minute)
	scanRec3 := doReq(http.MethodPost, "/api/device/port-mappings/scan-orphans", adminTok, nil)
	if scanRec3.Code != http.StatusOK {
		t.Fatalf("scan-orphans after 11m = %d, want 200", scanRec3.Code)
	}
}
