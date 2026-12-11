package ingress_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestOwnedRouteReconcilerProtectionAndIdempotency(t *testing.T) {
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
	exec := reconcile.NewExecutor(auditSvc)
	svc, err := ingress.NewService(ingress.ServiceConfig{
		App:           app,
		NetMgr:        netx.NewManager(netx.Config{}),
		Secrets:       secSvc,
		Audit:         auditSvc,
		Reconciler:    exec,
		AdminHTTPAddr: "127.0.0.1:8787",
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	manual, err := svc.CreateRoute(ctx, "admin", "127.0.0.1", ingress.RouteInput{
		Hostname: "manual.example.com",
		Upstream: "http://192.0.2.10:8080",
		Access:   ingress.AccessPublic,
	})
	if err != nil {
		t.Fatalf("CreateRoute: %v", err)
	}
	conflict, err := svc.CheckManualRouteConflict("manual.example.com", "exposure:e1")
	if err != nil || conflict == nil || conflict.ConflictID != manual.ID {
		t.Fatalf("expected conflict with manual route %s, got %+v err=%v", manual.ID, conflict, err)
	}
	if _, err := svc.UpsertOwnedRoute(ctx, "exposure:e1", ingress.OwnedRouteSpec{
		Hostname: "manual.example.com",
		Upstream: "http://192.0.2.20:8080",
		Access:   ingress.AccessPublic,
		Enabled:  true,
	}); !errors.Is(err, ingress.ErrOwnerConflict) {
		t.Fatalf("expected ErrOwnerConflict on UpsertOwnedRoute over manual route, got %v", err)
	}

	if err := svc.ApplyChange(ctx, reconcile.Change{
		Module: ingress.ModuleName,
		Target: "ingress:unowned",
		Op:     reconcile.OpCreate,
		After:  &ingress.OwnedRouteChangeState{Hostname: "x.example.com", Upstream: "http://192.0.2.20:8080", Access: ingress.AccessPublic},
	}); !errors.Is(err, ingress.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unowned ingress ApplyChange, got %v", err)
	}

	chCreate := reconcile.Change{
		Module:     ingress.ModuleName,
		Target:     "ingress:app.example.com",
		Op:         reconcile.OpCreate,
		Reversible: true,
		After: &ingress.OwnedRouteChangeState{
			Owner:    "exposure:e1",
			Hostname: "app.example.com",
			Upstream: "http://192.0.2.20:8080",
			Access:   ingress.AccessPublic,
			Enabled:  true,
		},
	}
	if res, err := exec.Execute(ctx, "admin", &reconcile.Plan{ID: "p1", Source: "exposure:e1", Changes: []reconcile.Change{chCreate}}); err != nil || !res.Success {
		t.Fatalf("execute owned create: res=%+v err=%v", res, err)
	}
	if err := svc.ApplyChange(ctx, chCreate); err != nil {
		t.Fatalf("idempotent ApplyChange: %v", err)
	}

	owned, err := svc.ListOwned(ctx, "exposure:e1")
	if err != nil || len(owned) != 1 || owned[0].Hostname != "app.example.com" {
		t.Fatalf("expected 1 owned route, got %+v err=%v", owned, err)
	}

	if _, err := svc.UpdateRoute(ctx, "admin", "127.0.0.1", owned[0].ID, ingress.RouteInput{Upstream: "http://192.0.2.99:8080"}); !errors.Is(err, ingress.ErrConflict) {
		t.Fatalf("expected ErrConflict on manual UpdateRoute(owned), got %v", err)
	}
	if err := svc.DeleteRoute(ctx, "admin", "127.0.0.1", owned[0].ID); !errors.Is(err, ingress.ErrConflict) {
		t.Fatalf("expected ErrConflict on manual DeleteRoute(owned), got %v", err)
	}

	if err := svc.RevertChange(ctx, chCreate); err != nil {
		t.Fatalf("RevertChange: %v", err)
	}
	if err := svc.RevertChange(ctx, chCreate); err != nil {
		t.Fatalf("idempotent RevertChange: %v", err)
	}
	if after, _ := svc.ListOwned(ctx, "exposure:e1"); len(after) != 0 {
		t.Fatalf("expected 0 owned routes after revert, got %+v", after)
	}
}
