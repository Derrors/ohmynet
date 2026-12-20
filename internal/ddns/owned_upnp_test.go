package ddns_test

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/upnp"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type mutableUPnPClient struct {
	ip string
}

func (m *mutableUPnPClient) DiscoverAndQuery(_ context.Context) (*upnp.RouterReport, error) {
	return &upnp.RouterReport{Discovered: true, IsDefaultGateway: true, WANIPv4: m.ip}, nil
}

func (m *mutableUPnPClient) ExternalIPv4(_ context.Context) (netip.Addr, error) {
	return netip.ParseAddr(m.ip)
}

// TestOwnedUPnPWANSourceFollowsPublicIPAndRefusesNonPublic 验证：
// owned A 记录支持 ipsource.KindUPnPWAN，公网地址可正常同步，退化为私网/CGNAT 地址时拒绝更新记录并写入 last_error。
func TestOwnedUPnPWANSourceFollowsPublicIPAndRefusesNonPublic(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(dir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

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
	upnpCli := &mutableUPnPClient{ip: "203.0.113.20"}
	curTime := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	svc, err := ddns.NewService(ddns.ServiceConfig{
		App:        app,
		NetMgr:     netMgr,
		Secrets:    secSvc,
		Audit:      auditSvc,
		Reconciler: reconcile.NewExecutor(auditSvc),
		Registry: provider.NewRegistry(provider.RegistryConfig{
			NetMgr:     netMgr,
			EnableFake: true,
		}),
		IPResolver: ipsource.NewResolver(netMgr, upnpCli, nil),
		Now:        func() time.Time { return curTime },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	zones := []string{"example.com"}
	prov, err := svc.CreateProvider(ctx, "admin1", "127.0.0.1", ddns.ProviderInput{
		Name:  "fake-upnp",
		Type:  provider.TypeFake,
		Zones: &zones,
	})
	if err != nil {
		t.Fatalf("CreateProvider: %v", err)
	}

	// AAAA 使用 upnp_wan 必须被拒绝。
	if _, err := svc.ResolveOwnedSpecIP(ctx, ddns.OwnedRecordSpec{
		ProviderID: prov.ID,
		Zone:       "example.com",
		Name:       "pf.example.com",
		Type:       "AAAA",
		SourceKind: ipsource.KindUPnPWAN,
	}); !errors.Is(err, ddns.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for AAAA with upnp_wan, got %v", err)
	}

	// 创建 owned A 记录（upnp_wan）。
	rec, err := svc.UpsertOwnedRecord(ctx, "exposure:pf1", ddns.OwnedRecordSpec{
		ProviderID: prov.ID,
		Zone:       "example.com",
		Name:       "pf.example.com",
		Type:       "A",
		SourceKind: ipsource.KindUPnPWAN,
		TTL:        300,
	})
	if err != nil {
		t.Fatalf("UpsertOwnedRecord upnp_wan: %v", err)
	}
	if rec.LastIP != "203.0.113.20" || rec.OwnedBy != "exposure:pf1" {
		t.Fatalf("unexpected record: %+v", rec)
	}

	// 路由器 WAN 退化为 CGNAT（100.64.1.2）：RunScheduledSync 不更新远端 A 记录，保留旧公网 IP 并记录 last_error。
	upnpCli.ip = "100.64.1.2"
	if err := svc.RunScheduledSync(ctx); err != nil {
		t.Fatalf("RunScheduledSync CGNAT: %v", err)
	}
	list, err := svc.ListOwned("exposure:pf1")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListOwned: %v len=%d", err, len(list))
	}
	if list[0].LastIP != "203.0.113.20" {
		t.Fatalf("expected LastIP to remain 203.0.113.20 when WAN becomes CGNAT, got %q", list[0].LastIP)
	}
	if list[0].LastError == "" {
		t.Fatal("expected non-empty LastError when upnp_wan resolves to CGNAT")
	}

	// 恢复为新的公网 IPv4（203.0.113.99）并越过重试退避窗：RunScheduledSync 正常跟随更新。
	curTime = curTime.Add(15 * time.Minute)
	upnpCli.ip = "203.0.113.99"
	if err := svc.RunScheduledSync(ctx); err != nil {
		t.Fatalf("RunScheduledSync recovery: %v", err)
	}
	list2, err := svc.ListOwned("exposure:pf1")
	if err != nil || len(list2) != 1 {
		t.Fatalf("ListOwned after recovery: %v", err)
	}
	if list2[0].LastIP != "203.0.113.99" || list2[0].LastError != "" {
		t.Fatalf("expected updated public IP 203.0.113.99 with cleared error, got %+v", list2[0])
	}
}
