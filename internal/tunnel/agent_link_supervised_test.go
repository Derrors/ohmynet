package tunnel_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"
)

func TestOnAgentFRPSConfigAppliedStartsSupervisedForUnsupervisedErrorServer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	clk := newTunnelFakeClock()
	port, _ := startLocalFRPS(t, "127.0.0.1", "test-token")
	caPEM, _ := generateTestSelfSignedCertAndKey(t)

	tokMeta, err := env.secretSvc.Create(ctx, "admin", "127.0.0.1", secret.CreateInput{
		Name:  "agent-sync-tok",
		Kind:  secret.KindFRP,
		Value: "test-token",
	})
	if err != nil {
		t.Fatal(err)
	}

	agentID := createTestAgentRecord(t, env.app, "Supervised Start Agent")
	prov := &stubAgentProvider{
		spec: &tunnel.AgentLinkedServerSpec{
			AgentID:        agentID,
			AgentName:      "Supervised Start Agent",
			ServerAddr:     "sync-start.example.com",
			ServerPort:     port,
			AuthSecretID:   tokMeta.ID,
			FRPSCACertPEM:  caPEM,
			FRPSServerName: "sync-start.example.com",
		},
	}

	tunSvc, err := tunnel.NewService(tunnel.ServiceConfig{
		App:                 env.app,
		DataRootDir:         env.dataRoot,
		NetMgr:              env.netMgr,
		Secrets:             env.secretSvc,
		Snapshots:           env.snapshotSvc,
		MihomoManaged:       env.managedSvc,
		AgentProvider:       prov,
		Reconciler:          reconcile.NewExecutor(env.auditSvc),
		Audit:               env.auditSvc,
		UserLookup:          func(string) (string, bool, error) { return "", true, nil },
		EngineClock:         clk,
		ResolveTimeout:      time.Second,
		ResolveInterval:     time.Hour,
		StartupStableWindow: 20 * time.Millisecond,
		ProxyCheckInterval:  time.Hour,
		RetryInitialDelay:   5 * time.Minute,
		RetryMaxDelay:       5 * time.Minute,
		RetryJitter:         -1,
		ResolveHostFunc: func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tunSvc.Stop)

	enabled := true
	autoStart := true
	srv, err := tunSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:      "agent-error-server",
		AgentID:   agentID,
		Enabled:   &enabled,
		AutoStart: &autoStart,
	})
	if err != nil {
		t.Fatalf("CreateServer failed: %v", err)
	}
	publishTunnelChanges(t, tunSvc, srv.ID)

	// 将服务器置为 status=error 且不处于运行/监管中，模拟历史失败后等待 agent 同步经 StartSupervised 拉起。
	rec, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec.Set("status", string(frpengine.ServerStateError))
	rec.Set("last_error", "previous startup error")
	if err := env.app.Save(rec); err != nil {
		t.Fatal(err)
	}
	if tunSvc.Engine().IsRunning(srv.ID) || tunSvc.Engine().IsSupervised(srv.ID) {
		t.Fatal("expected server initially neither running nor supervised")
	}

	tunSvc.OnAgentFRPSConfigApplied(ctx, agentID)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !tunSvc.Engine().IsSupervised(srv.ID) && !tunSvc.Engine().IsRunning(srv.ID) {
		time.Sleep(20 * time.Millisecond)
	}
	if !tunSvc.Engine().IsSupervised(srv.ID) && !tunSvc.Engine().IsRunning(srv.ID) {
		t.Fatal("expected OnAgentFRPSConfigApplied to start supervised frpc for enabled+auto_start error server")
	}
}
