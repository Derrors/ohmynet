package ingress_test

import (
	"context"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestDirectPortAcceptsIPv4AndAdminPort 验证 M6b D5 / D3：
// 仅监听具体 IPv6 地址或回环地址的 direct 端口不可被 NAS 局域网 IPv4 访问；
// 通配地址（:port / 0.0.0.0:port / [::]:port）与匹配的 LAN IPv4 地址返回 true。
func TestDirectPortAcceptsIPv4AndAdminPort(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: dir})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ResetBootstrapState() })
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}

	auditSvc := audit.NewService(app, nil)
	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := ingress.NewService(ingress.ServiceConfig{
		App:           app,
		NetMgr:        netx.NewManager(netx.Config{}),
		Secrets:       secSvc,
		Audit:         auditSvc,
		AdminHTTPAddr: "127.0.0.1:8787",
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if got := svc.AdminHTTPPort(); got != 8787 {
		t.Fatalf("AdminHTTPPort() = %d, want 8787", got)
	}

	// 1. 仅监听具体 IPv6 地址 -> DirectPortAcceptsIPv4 为 false。
	if _, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"[2001:db8::10]:8443", "127.0.0.1:9443"},
	}); err != nil {
		t.Fatalf("UpdateSettings ipv6-only: %v", err)
	}
	ok, err := svc.DirectPortAcceptsIPv4(ctx, 8443, "192.168.1.10")
	if err != nil || ok {
		t.Fatalf("expected IPv6-only direct port 8443 to reject IPv4, got ok=%v err=%v", ok, err)
	}
	okLoop, err := svc.DirectPortAcceptsIPv4(ctx, 9443, "192.168.1.10")
	if err != nil || okLoop {
		t.Fatalf("expected loopback direct port 9443 to reject LAN IPv4, got ok=%v err=%v", okLoop, err)
	}
	v4Ports, allPorts, err := svc.DirectIPv4ListenPorts(ctx, "192.168.1.10")
	if err != nil || len(v4Ports) != 0 || len(allPorts) != 2 {
		t.Fatalf("DirectIPv4ListenPorts ipv6-only = v4:%v all:%v err:%v", v4Ports, allPorts, err)
	}

	// 2. 通配监听（[::]:8443）+ 特定 LAN IPv4（192.168.1.10:18443）+ 其他 IPv4（192.168.1.99:28443）。
	if _, err := svc.UpdateSettings(ctx, "admin", "127.0.0.1", ingress.Settings{
		DirectListen: []string{"[::]:8443", "192.168.1.10:18443", "192.168.1.99:28443"},
	}); err != nil {
		t.Fatalf("UpdateSettings mixed: %v", err)
	}
	if ok, err := svc.DirectPortAcceptsIPv4(ctx, 8443, "192.168.1.10"); err != nil || !ok {
		t.Fatalf("expected [::]:8443 to accept IPv4, got ok=%v err=%v", ok, err)
	}
	if ok, err := svc.DirectPortAcceptsIPv4(ctx, 18443, "192.168.1.10"); err != nil || !ok {
		t.Fatalf("expected 192.168.1.10:18443 to accept matching local IPv4, got ok=%v err=%v", ok, err)
	}
	if ok, err := svc.DirectPortAcceptsIPv4(ctx, 28443, "192.168.1.10"); err != nil || ok {
		t.Fatalf("expected 192.168.1.99:28443 NOT to accept 192.168.1.10, got ok=%v err=%v", ok, err)
	}
	v4Ports, allPorts, err = svc.DirectIPv4ListenPorts(ctx, "192.168.1.10")
	if err != nil || len(v4Ports) != 2 || v4Ports[0] != 8443 || v4Ports[1] != 18443 || len(allPorts) != 3 {
		t.Fatalf("DirectIPv4ListenPorts mixed = v4:%v all:%v err:%v", v4Ports, allPorts, err)
	}
}
