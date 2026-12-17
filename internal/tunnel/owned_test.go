package tunnel_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/tunnel"
)

func TestOwnedProxyReconcilerProtectionAndIdempotency(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)

	exec := reconcile.NewExecutor(env.auditSvc)
	if err := exec.Register(env.tunnelSvc); err != nil {
		t.Fatalf("register tunnel reconciler module: %v", err)
	}

	srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       "vps-owned-test",
		ServerAddr: "203.0.113.10",
		ServerPort: 7000,
		AuthMethod: "none",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	manualProxy, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name:          "manual-https",
		ProxyType:     "https",
		LocalIP:       "127.0.0.1",
		LocalPort:     18443,
		CustomDomains: []string{"manual.example.com"},
	})
	if err != nil {
		t.Fatalf("CreateProxy manual: %v", err)
	}
	if _, err := env.tunnelSvc.UpsertOwnedProxy(ctx, "exposure:e1", srv.ID, tunnel.OwnedProxySpec{
		Name:          "exp-e1-https",
		ProxyType:     "https",
		LocalIP:       "127.0.0.1",
		LocalPort:     18443,
		CustomDomains: []string{"app.example.com"},
		Enabled:       true,
	}); !errors.Is(err, tunnel.ErrServerUnavailable) {
		t.Fatalf("expected ErrServerUnavailable on UpsertOwnedProxy before server is published, got %v", err)
	}

	preview, err := env.tunnelSvc.PreviewPendingChanges(ctx, "admin", srv.ID)
	if err != nil {
		t.Fatalf("PreviewPendingChanges: %v", err)
	}
	if _, err := env.tunnelSvc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", preview.PlanID); err != nil {
		t.Fatalf("ApplyPendingPlan: %v", err)
	}

	conflict, err := env.tunnelSvc.CheckManualProxyConflict(srv.ID, "", "manual.example.com", "exposure:e1")
	if err != nil || conflict == nil || conflict.ConflictID != manualProxy.ID {
		t.Fatalf("expected conflict with manual proxy %s, got %+v err=%v", manualProxy.ID, conflict, err)
	}
	nameConflict, err := env.tunnelSvc.CheckManualProxyConflict(srv.ID, "manual-https", "unrelated.example.com", "exposure:e1")
	if err != nil || nameConflict == nil || nameConflict.ConflictID != manualProxy.ID {
		t.Fatalf("expected name conflict with manual proxy %s, got %+v err=%v", manualProxy.ID, nameConflict, err)
	}
	// 验证存储带尾点的自定义域名时同样能按规范化域名检出冲突。
	dotProxy, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name:          "manual-trailing-dot",
		ProxyType:     "https",
		LocalIP:       "127.0.0.1",
		LocalPort:     18444,
		CustomDomains: []string{"dot.example.com."},
	})
	if err != nil {
		t.Fatalf("CreateProxy trailing dot: %v", err)
	}
	dotConflict, err := env.tunnelSvc.CheckManualProxyConflict(srv.ID, "", "dot.example.com", "exposure:e1")
	if err != nil || dotConflict == nil || dotConflict.ConflictID != dotProxy.ID {
		t.Fatalf("expected conflict with trailing-dot manual proxy %s, got %+v err=%v", dotProxy.ID, dotConflict, err)
	}
	if _, err := env.tunnelSvc.UpsertOwnedProxy(ctx, "exposure:e1", srv.ID, tunnel.OwnedProxySpec{
		Name:          "exp-e1-https",
		ProxyType:     "https",
		LocalIP:       "127.0.0.1",
		LocalPort:     18443,
		CustomDomains: []string{"manual.example.com"},
		Enabled:       true,
	}); !errors.Is(err, tunnel.ErrOwnerConflict) {
		t.Fatalf("expected ErrOwnerConflict on UpsertOwnedProxy over manual domain, got %v", err)
	}

	chCreate := reconcile.Change{
		Module:     tunnel.ModuleName,
		Target:     "tunnel:exp-e1-https",
		Op:         reconcile.OpCreate,
		Reversible: true,
		After: &tunnel.OwnedProxyChangeState{
			Owner:                "exposure:e1",
			ServerID:             srv.ID,
			Name:                 "exp-e1-https",
			ProxyType:            "https",
			LocalIP:              "127.0.0.1",
			LocalPort:            18443,
			CustomDomains:        []string{"app.example.com"},
			ProxyProtocolVersion: "v2",
			Enabled:              true,
		},
	}
	if res, err := exec.Execute(ctx, "admin", &reconcile.Plan{ID: "p1", Source: "exposure:e1", Changes: []reconcile.Change{chCreate}}); err != nil || !res.Success {
		t.Fatalf("execute owned proxy create: res=%+v err=%v", res, err)
	}
	if err := env.tunnelSvc.ApplyChange(ctx, chCreate); err != nil {
		t.Fatalf("idempotent ApplyChange: %v", err)
	}

	ownedList, err := env.tunnelSvc.ListOwned(ctx, "exposure:e1")
	if err != nil || len(ownedList) != 1 || ownedList[0].Transport["proxyProtocolVersion"] != "v2" {
		t.Fatalf("expected 1 owned proxy with ppv2, got %+v err=%v", ownedList, err)
	}

	if _, err := env.tunnelSvc.UpdateProxy(ctx, "admin", "127.0.0.1", ownedList[0].ID, tunnel.ProxyInput{
		Name:          "exp-e1-https",
		ProxyType:     "https",
		LocalIP:       "127.0.0.1",
		LocalPort:     19443,
		CustomDomains: []string{"app.example.com"},
	}); !errors.Is(err, tunnel.ErrOwnedByReadOnly) {
		t.Fatalf("D4 violated: expected ErrOwnedByReadOnly on UpdateProxy(owned), got %v", err)
	}
	if _, err := env.tunnelSvc.BatchSetProxiesEnabled(ctx, "admin", "127.0.0.1", tunnel.BatchEnableInput{
		IDs:     []string{ownedList[0].ID},
		Enabled: false,
	}); !errors.Is(err, tunnel.ErrOwnedByReadOnly) {
		t.Fatalf("D4 violated: expected ErrOwnedByReadOnly on BatchSetProxiesEnabled(owned), got %v", err)
	}
	if err := env.tunnelSvc.DeleteProxy(ctx, "admin", "127.0.0.1", ownedList[0].ID); !errors.Is(err, tunnel.ErrOwnedByReadOnly) {
		t.Fatalf("D4 violated: expected ErrOwnedByReadOnly on DeleteProxy(owned), got %v", err)
	}

	if err := env.tunnelSvc.RevertChange(ctx, chCreate); err != nil {
		t.Fatalf("RevertChange: %v", err)
	}
	if err := env.tunnelSvc.RevertChange(ctx, chCreate); err != nil {
		t.Fatalf("idempotent RevertChange: %v", err)
	}
	if after, _ := env.tunnelSvc.ListOwned(ctx, "exposure:e1"); len(after) != 0 {
		t.Fatalf("expected 0 owned proxies after revert, got %+v", after)
	}
}
