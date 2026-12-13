package agent

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestNotifySecretChangedInvalidatesAffectedAgentPlansOnly(t *testing.T) {
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ResetBootstrapState() })
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}

	keyBytes := make([]byte, secret.MasterKeySize)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, &secret.MasterKey{Bytes: keyBytes, Version: 1, Source: "test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ServiceConfig{
		App:      app,
		NetMgr:   netx.NewManager(netx.Config{}),
		Secrets:  secSvc,
		Executor: reconcile.NewExecutor(nil),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	secA, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "frps-token-a",
		Kind:  secret.KindFRP,
		Value: "token-alpha-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	secB, err := secSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "frps-token-b",
		Kind:  secret.KindFRP,
		Value: "token-beta-secret",
	})
	if err != nil {
		t.Fatal(err)
	}

	agentsCol, err := app.FindCollectionByNameOrId(migrations.CollectionAgents)
	if err != nil {
		t.Fatal(err)
	}
	makeAgent := func(name string) string {
		r := core.NewRecord(agentsCol)
		r.Set("name", name)
		r.Set("url", "https://192.0.2.10:8443")
		r.Set("spki_sha256", "sha256:0000000000000000000000000000000000000000000000000000000000000000")
		r.Set("enabled", true)
		if err := app.Save(r); err != nil {
			t.Fatal(err)
		}
		return r.Id
	}
	agentA := makeAgent("vps-a")
	agentB := makeAgent("vps-b")

	cfgCol, err := app.FindCollectionByNameOrId(migrations.CollectionAgentFRPSConfigs)
	if err != nil {
		t.Fatal(err)
	}
	bindCfg := func(agentID, secID string) {
		r := core.NewRecord(cfgCol)
		r.Set("agent", agentID)
		r.Set("auth_token", secID)
		if err := app.Save(r); err != nil {
			t.Fatal(err)
		}
	}
	bindCfg(agentA, secA.ID)
	bindCfg(agentB, secB.ID)

	svc.plans.Put("plan-a", agentA, "", &cachedFRPSPlan{AgentID: agentA, Mode: "apply"})
	svc.plans.Put("plan-b", agentB, "", &cachedFRPSPlan{AgentID: agentB, Mode: "apply"})

	svc.NotifySecretChanged(secA.ID)

	if _, ok := svc.plans.Peek("plan-a"); ok {
		t.Fatalf("expected plan-a to be invalidated after secret %s changed", secA.ID)
	}
	if _, ok := svc.plans.Peek("plan-b"); !ok {
		t.Fatalf("expected unrelated plan-b to remain valid")
	}
}
