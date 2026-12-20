package tunnel_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/tunnel"
)

func TestOwnedProxyReconcilerProtectionAndIdempotency(t *testing.T) {
	t.Parallel()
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
		t.Fatalf("expected ErrOwnedByReadOnly on UpdateProxy(owned), got %v", err)
	}
	if _, err := env.tunnelSvc.BatchSetProxiesEnabled(ctx, "admin", "127.0.0.1", tunnel.BatchEnableInput{
		IDs:     []string{ownedList[0].ID},
		Enabled: false,
	}); !errors.Is(err, tunnel.ErrOwnedByReadOnly) {
		t.Fatalf("expected ErrOwnedByReadOnly on BatchSetProxiesEnabled(owned), got %v", err)
	}
	if err := env.tunnelSvc.DeleteProxy(ctx, "admin", "127.0.0.1", ownedList[0].ID); !errors.Is(err, tunnel.ErrOwnedByReadOnly) {
		t.Fatalf("expected ErrOwnedByReadOnly on DeleteProxy(owned), got %v", err)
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

// TestCheckManualProxyConflictDetectsPendingDeleteCurrentNameAndDerivedUpsertName 验证：
//  1. 已发布手动代理草稿改名后再标记 pending_delete 时，未发布前仍占用当前列名称唯一索引，CheckManualProxyConflict 必须检出冲突；
//  2. UpsertOwnedProxy 传入空 spec.Name 时，必须使用推导后的 norm.Name 参与预检并返回 OwnerConflictError；
//  3. DeleteOwnedProxy 在 serverID 为空但指定 proxyName 时，仅删除匹配名称的 owned 代理而不误删同 owner 的其他代理。
func TestCheckManualProxyConflictDetectsPendingDeleteCurrentNameAndDerivedUpsertName(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)

	en := false
	srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       "owned-pending-del-srv",
		ServerAddr: "127.0.0.1",
		ServerPort: 7000,
		AuthMethod: "none",
		Enabled:    &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	pEn := true
	manualPxy, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name:          "manual-orig",
		ProxyType:     "https",
		LocalIP:       "127.0.0.1",
		LocalPort:     18443,
		CustomDomains: []string{"old.example.com"},
		Enabled:       &pEn,
	})
	if err != nil {
		t.Fatal(err)
	}
	prev, err := env.tunnelSvc.PreviewPendingChanges(ctx, "admin", srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID); err != nil {
		t.Fatal(err)
	}

	// 草稿将手动代理改名为与 exposure:e2 默认推导名相同的 "exp-e2-https"，随后标记 pending_delete=true（未发布）。
	if _, err := env.tunnelSvc.UpdateProxy(ctx, "admin", "127.0.0.1", manualPxy.ID, tunnel.ProxyInput{
		Name:          "exp-e2-https",
		ProxyType:     "https",
		LocalIP:       "127.0.0.1",
		LocalPort:     18443,
		CustomDomains: []string{"old.example.com"},
		Enabled:       &pEn,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.tunnelSvc.DeleteProxy(ctx, "admin", "127.0.0.1", manualPxy.ID); err != nil {
		t.Fatal(err)
	}

	// 1. CheckManualProxyConflict 必须检出 pending_delete 行的当前列名称冲突。
	conflict, err := env.tunnelSvc.CheckManualProxyConflict(srv.ID, "exp-e2-https", "fresh.example.com", "exposure:e2")
	if err != nil || conflict == nil || conflict.ConflictID != manualPxy.ID {
		t.Fatalf("expected CheckManualProxyConflict to detect pending_delete row current name %q, got conflict=%+v err=%v", "exp-e2-https", conflict, err)
	}

	// 2. UpsertOwnedProxy 传入空 spec.Name（自动推导为 exp-e2-https）必须返回 *OwnerConflictError。
	_, err = env.tunnelSvc.UpsertOwnedProxy(ctx, "exposure:e2", srv.ID, tunnel.OwnedProxySpec{
		Name:          "",
		ProxyType:     "https",
		LocalIP:       "127.0.0.1",
		LocalPort:     18443,
		CustomDomains: []string{"fresh.example.com"},
		Enabled:       true,
	})
	var ocErr *tunnel.OwnerConflictError
	if !errors.As(err, &ocErr) || ocErr.ConflictID != manualPxy.ID {
		t.Fatalf("expected UpsertOwnedProxy with derived name to return *OwnerConflictError, got: %v", err)
	}
}

// TestDeleteOwnedProxyByNameAcrossServersPreservesSiblings 验证 DeleteOwnedProxy 在 serverID 为空但指定 proxyName 时，
// 仅删除匹配名称的 owned 代理，不得误删同 owner 的其他代理。
func TestDeleteOwnedProxyByNameAcrossServersPreservesSiblings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)

	en := false
	srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       "owned-del-by-name-srv",
		ServerAddr: "127.0.0.1",
		ServerPort: 7000,
		AuthMethod: "none",
		Enabled:    &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	prev, err := env.tunnelSvc.PreviewPendingChanges(ctx, "admin", srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID); err != nil {
		t.Fatal(err)
	}

	if _, err := env.tunnelSvc.UpsertOwnedProxy(ctx, "exposure:multi", srv.ID, tunnel.OwnedProxySpec{
		Name:          "drop-a",
		ProxyType:     "https",
		LocalIP:       "127.0.0.1",
		LocalPort:     18443,
		CustomDomains: []string{"a.example.com"},
		Enabled:       true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.UpsertOwnedProxy(ctx, "exposure:multi", srv.ID, tunnel.OwnedProxySpec{
		Name:          "keep-b",
		ProxyType:     "https",
		LocalIP:       "127.0.0.1",
		LocalPort:     18443,
		CustomDomains: []string{"b.example.com"},
		Enabled:       true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.tunnelSvc.DeleteOwnedProxy(ctx, "exposure:multi", "", "drop-a"); err != nil {
		t.Fatalf("DeleteOwnedProxy by name across servers: %v", err)
	}
	remaining, err := env.tunnelSvc.ListOwned(ctx, "exposure:multi")
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 1 || remaining[0].Name != "keep-b" {
		t.Fatalf("expected DeleteOwnedProxy(owner, '', 'drop-a') to delete only drop-a and keep keep-b, got %+v", remaining)
	}
}
