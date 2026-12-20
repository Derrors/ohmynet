package tunnel_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func waitProxyOnlineState(t *testing.T, svc *tunnel.Service, serverID, proxyName string, wantOnline bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st := svc.ProxyRuntimeStatuses(serverID)
		got := st[proxyName].Online
		if got == wantOnline {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for proxy %q online=%v on server %s (got statuses=%+v)", proxyName, wantOnline, serverID, svc.ProxyRuntimeStatuses(serverID))
}

func waitCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func setupLoopbackTunnelService(t *testing.T, env *tunnelTestEnv, agentProv tunnel.AgentProvider) *tunnel.Service {
	t.Helper()
	svc, err := tunnel.NewService(tunnel.ServiceConfig{
		App:           env.app,
		DataRootDir:   env.dataRoot,
		NetMgr:        env.netMgr,
		Secrets:       env.secretSvc,
		Snapshots:     env.snapshotSvc,
		MihomoManaged: env.managedSvc,
		AgentProvider: agentProv,
		Reconciler:    reconcile.NewExecutor(env.auditSvc),
		Audit:         env.auditSvc,
		UserLookup:    func(string) (string, bool, error) { return "", true, nil },
		ActorDisplayLookup: func(userID string) (string, string, bool, error) {
			if env.authSvc == nil {
				return "", "", false, nil
			}
			info, found, err := env.authSvc.LookupUserInfo(userID)
			if err != nil || !found {
				return "", "", found, err
			}
			label := strings.TrimSpace(info.Name)
			if label == "" {
				label = strings.TrimSpace(info.Email)
			}
			return label, info.Role, true, nil
		},
		ResolveTimeout:      2 * time.Second,
		ResolveInterval:     time.Hour,
		StartupStableWindow: 50 * time.Millisecond,
		ProxyCheckInterval:  50 * time.Millisecond,
		ReloadDelay:         30 * time.Millisecond,
		ResolveHostFunc: func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		SelectLocalIPFunc: func(_ netip.Addr) (netip.Addr, error) {
			return netip.MustParseAddr("127.0.0.1"), nil
		},
	})
	if err != nil {
		t.Fatalf("new loopback tunnel service: %v", err)
	}
	t.Cleanup(svc.Stop)
	return svc
}

func TestNewServiceRequiresReconcilerAndSnapshots(t *testing.T) {
	t.Parallel()
	env := setupTunnelTestEnv(t)

	if _, err := tunnel.NewService(tunnel.ServiceConfig{
		App:       env.app,
		NetMgr:    env.netMgr,
		Secrets:   env.secretSvc,
		Snapshots: env.snapshotSvc,
	}); err == nil || !strings.Contains(err.Error(), "reconciler") {
		t.Fatalf("expected missing reconciler error, got %v", err)
	}

	if _, err := tunnel.NewService(tunnel.ServiceConfig{
		App:        env.app,
		NetMgr:     env.netMgr,
		Secrets:    env.secretSvc,
		Reconciler: reconcile.NewExecutor(env.auditSvc),
	}); err == nil || !strings.Contains(err.Error(), "snapshot") {
		t.Fatalf("expected missing snapshot store error, got %v", err)
	}
}

func TestManualEditsHoldUntilApplyUpdatesRunningEngineAndMCP(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	port, _ := startLocalFRPS(t, "127.0.0.1", "hold-token-secret")
	svc := setupLoopbackTunnelService(t, env, nil)

	tokID := env.createFRPSecret(t, "hold-tok", "hold-token-secret")
	en := true
	tlsOff := false
	srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:        "main-edge",
		ServerAddr:  "127.0.0.1",
		ServerPort:  port,
		AuthMethod:  "token",
		AuthSecret:  tokID,
		Description: "v1-desc",
		Transport:   frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
		Enabled:     &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	if srv.Published || srv.PendingAction != tunnel.PendingActionCreate || srv.PendingChangesCount != 1 {
		t.Fatalf("expected unpublished server pending create, got published=%v action=%q count=%d", srv.Published, srv.PendingAction, srv.PendingChangesCount)
	}

	// 未发布前 MCP 只读状态不暴露未发布服务器，但标注 has_pending_changes=true。
	mcpBefore, err := svc.ListTunnelStatusStored(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(mcpBefore.Servers) != 0 || !mcpBefore.HasPendingChanges || mcpBefore.PendingChangesCount != 1 {
		t.Fatalf("unexpected MCP stored status before initial apply: %+v", mcpBefore)
	}

	p1, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name:       "ssh-1",
		ProxyType:  "tcp",
		LocalIP:    "127.0.0.1",
		LocalPort:  10001,
		RemotePort: 20101,
		Enabled:    &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	if p1.Published || p1.PendingAction != tunnel.PendingActionCreate {
		t.Fatalf("expected unpublished proxy pending create, got %+v", p1)
	}

	// 首次预览并应用后启动 frpc。
	publishTunnelChanges(t, svc, srv.ID)
	if _, err := svc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	waitProxyOnlineState(t, svc, srv.ID, "ssh-1", true, 5*time.Second)

	reconcileBeforeEdits := svc.EngineReconcileCount(srv.ID)
	// 编辑服务器、编辑已有代理、新增第二个代理：应用前运行中引擎与 MCP 已发布视图均不得变化。
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name:        "main-edge",
		ServerAddr:  "127.0.0.1",
		ServerPort:  port,
		AuthMethod:  "token",
		AuthSecret:  tokID,
		Description: "v2-desc",
		Transport:   frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
		Enabled:     &en,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateProxy(ctx, "admin", "127.0.0.1", p1.ID, tunnel.ProxyInput{
		Name:       "ssh-1",
		ProxyType:  "tcp",
		LocalIP:    "127.0.0.1",
		LocalPort:  10002,
		RemotePort: 20101,
		Enabled:    &en,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name:       "ssh-2",
		ProxyType:  "tcp",
		LocalIP:    "127.0.0.1",
		LocalPort:  10003,
		RemotePort: 20102,
		Enabled:    &en,
	}); err != nil {
		t.Fatal(err)
	}

	if gotCount := svc.EngineReconcileCount(srv.ID); gotCount != reconcileBeforeEdits {
		t.Fatalf("expected no engine reconcile before apply, before=%d after=%d", reconcileBeforeEdits, gotCount)
	}
	if st := svc.ProxyRuntimeStatuses(srv.ID); st["ssh-2"].Online || !st["ssh-1"].Online {
		t.Fatalf("engine config mutated before apply: %+v", st)
	}

	mcpPending, err := svc.ListTunnelStatusStored(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !mcpPending.HasPendingChanges || mcpPending.PendingChangesCount != 3 {
		t.Fatalf("expected 3 pending changes in MCP status, got %+v", mcpPending)
	}
	if len(mcpPending.Proxies) != 1 || mcpPending.Proxies[0].Name != "ssh-1" || mcpPending.Proxies[0].LocalPort != 10001 || mcpPending.Proxies[0].PendingAction != tunnel.PendingActionUpdate {
		t.Fatalf("expected MCP to return published proxy state (local_port=10001) + pending_action=update, got %+v", mcpPending.Proxies)
	}

	// 预览应清晰列出差异，且绝不含密钥明文。
	preview, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Noop || !preview.HasChanges || len(preview.Servers) != 1 || len(preview.Servers[0].Items) != 3 {
		t.Fatalf("unexpected plan preview: %+v", preview)
	}
	rawPreview, _ := json.Marshal(preview)
	if strings.Contains(string(rawPreview), "hold-token-secret") {
		t.Fatalf("preview JSON leaked plaintext secret: %s", string(rawPreview))
	}

	// 应用后运行中引擎同步更新，ssh-2 上线，快照落库且无明文，待发布计数归零。
	resp, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", preview.PlanID)
	if err != nil {
		t.Fatalf("ApplyPendingPlan: %v", err)
	}
	if !resp.Success || resp.ServersApplied != 1 || resp.SnapshotIDs[srv.ID] == "" {
		t.Fatalf("unexpected apply response: %+v", resp)
	}
	waitProxyOnlineState(t, svc, srv.ID, "ssh-2", true, 5*time.Second)

	snaps, err := svc.ListServerSnapshots(ctx, srv.ID)
	if err != nil || len(snaps) < 2 {
		t.Fatalf("expected at least 2 snapshots, got %d err=%v", len(snaps), err)
	}
	rawSnap, err := env.snapshotSvc.Get(ctx, resp.SnapshotIDs[srv.ID])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawSnap.Content, "hold-token-secret") || !strings.Contains(rawSnap.Content, tokID) {
		t.Fatalf("snapshot content must contain secret ID only and never plaintext: %s", rawSnap.Content)
	}

	mcpAfter, err := svc.ListTunnelStatusStored(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if mcpAfter.HasPendingChanges || mcpAfter.PendingChangesCount != 0 || len(mcpAfter.Proxies) != 2 {
		t.Fatalf("expected 0 pending changes and 2 published proxies in MCP status after apply, got %+v", mcpAfter)
	}
}

func TestApplyFailureRevertsAppliedAndRunningEngine(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	port, _ := startLocalFRPS(t, "127.0.0.1", "revert-token")
	svc := setupLoopbackTunnelService(t, env, nil)

	tokID := env.createFRPSecret(t, "revert-tok", "revert-token")
	en := true
	tlsOff := false
	srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       "revert-edge",
		ServerAddr: "127.0.0.1",
		ServerPort: port,
		AuthMethod: "token",
		AuthSecret: tokID,
		Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
		Enabled:    &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	p1, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "p1", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 11001, RemotePort: 21101, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "p2", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 11002, RemotePort: 21102, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv.ID)
	if _, err := svc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatal(err)
	}
	waitProxyOnlineState(t, svc, srv.ID, "p1", true, 5*time.Second)
	waitProxyOnlineState(t, svc, srv.ID, "p2", true, 5*time.Second)

	// 制造三种待发布变更：修改 p1、删除 p2、新建 p3。
	if _, err := svc.UpdateProxy(ctx, "admin", "127.0.0.1", p1.ID, tunnel.ProxyInput{
		Name: "p1", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 11099, RemotePort: 21101, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteProxy(ctx, "admin", "127.0.0.1", p2.ID); err != nil {
		t.Fatal(err)
	}
	p3, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "p3", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 11003, RemotePort: 21103, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 在数据库提交之后、重载 frpc 之前注入失败，触发 Reconciler 自动回滚。
	svc.SetBeforeManualApplyReloadHookForTest(func(string) error {
		return errors.New("simulated frpc reload failure")
	})

	preview, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", preview.PlanID); err == nil {
		t.Fatal("expected ApplyPendingPlan to fail when reload fails")
	}
	svc.SetBeforeManualApplyReloadHookForTest(nil)

	// 验证数据库 applied 与 pending_delete 全部恢复原样。
	proxies, err := svc.ListProxies(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]tunnel.ProxyDTO{}
	for _, p := range proxies {
		byID[p.ID] = p
	}
	if byID[p1.ID].PendingAction != tunnel.PendingActionUpdate || !byID[p1.ID].Published {
		t.Fatalf("expected p1 reverted to pending update with published applied, got %+v", byID[p1.ID])
	}
	if byID[p2.ID].PendingAction != tunnel.PendingActionDelete || !byID[p2.ID].Published {
		t.Fatalf("expected deleted p2 recreated with pending_delete=true & published applied, got %+v", byID[p2.ID])
	}
	if byID[p3.ID].PendingAction != tunnel.PendingActionCreate || byID[p3.ID].Published {
		t.Fatalf("expected p3 reverted to unpublished pending create, got %+v", byID[p3.ID])
	}

	// 验证运行中的 frpc 引擎配置恢复为 p1 + p2 在线、无 p3。
	waitProxyOnlineState(t, svc, srv.ID, "p1", true, 5*time.Second)
	waitProxyOnlineState(t, svc, srv.ID, "p2", true, 5*time.Second)
	if st := svc.ProxyRuntimeStatuses(srv.ID); st["p3"].Online {
		t.Fatalf("expected p3 not active in engine after rollback, got %+v", st)
	}

	// 清除故障后重新预览应用应成功。
	publishTunnelChanges(t, svc, srv.ID)
	waitProxyOnlineState(t, svc, srv.ID, "p3", true, 5*time.Second)
	waitProxyOnlineState(t, svc, srv.ID, "p2", false, 5*time.Second)
}

func TestPlanDriftReturns409AndHTTPRoutesWork(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)

	// 创建两个管理员账号以验证操作者校验与 HTTP 路由。
	setupTok, _, setupTokErr := env.authSvc.EnsureSetupToken(context.Background(), t.TempDir(), "127.0.0.1:8787", slog.New(slog.DiscardHandler))
	if setupTokErr != nil {
		t.Fatalf("EnsureSetupToken: %v", setupTokErr)
	}
	admin1, _, err := env.authSvc.Setup(ctx, "127.0.0.1", auth.SetupInput{
		Token:    setupTok,
		Email:    "admin1@example.com",
		Password: "AdminPass12345!",
		Name:     "Admin One",
	})
	if err != nil {
		t.Fatal(err)
	}
	usersCol, err := env.app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatal(err)
	}
	u2 := core.NewRecord(usersCol)
	u2.SetEmail("admin2@example.com")
	u2.SetPassword("AdminPass12345!")
	u2.Set("role", auth.RoleAdmin)
	u2.Set("name", "Admin Two")
	if err := env.app.Save(u2); err != nil {
		t.Fatal(err)
	}
	admin2, _, err := env.authSvc.Login(ctx, "127.0.0.1", auth.LoginInput{
		Email:    "admin2@example.com",
		Password: "AdminPass12345!",
	})
	if err != nil {
		t.Fatal(err)
	}

	router, err := apis.NewRouter(env.app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: env.app, Router: router}
	env.tunnelSvc.RegisterRoutes(se)
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(mux)
	defer ts.Close()

	doJSON := func(method, path, token string, body any) (int, map[string]any) {
		t.Helper()
		var rBody *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rBody = bytes.NewReader(b)
		} else {
			rBody = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rBody)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	en := true
	tlsOff := false
	srv, err := env.tunnelSvc.CreateServer(ctx, admin1.User.ID, "127.0.0.1", tunnel.ServerInput{
		Name:       "drift-srv",
		ServerAddr: "frps.example.test",
		ServerPort: 7000,
		AuthMethod: "none",
		Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
		Enabled:    &en,
	})
	if err != nil {
		t.Fatal(err)
	}

	// GET /api/tunnel/servers 应返回全局 pending_changes_count。
	code, listResp := doJSON(http.MethodGet, "/api/tunnel/servers", admin1.Token, nil)
	if code != http.StatusOK || int(listResp["pending_changes_count"].(float64)) != 1 {
		t.Fatalf("expected HTTP 200 with pending_changes_count=1, got code=%d body=%+v", code, listResp)
	}

	// 预览生成 plan_id。
	code, prevResp := doJSON(http.MethodPost, "/api/tunnel/plans/preview", admin1.Token, map[string]any{"server_id": srv.ID})
	if code != http.StatusOK {
		t.Fatalf("preview failed: code=%d body=%+v", code, prevResp)
	}
	planID := prevResp["plan_id"].(string)

	// 另一管理员尝试应用他人 Plan 返回 403，且不消费该 Plan。
	code, _ = doJSON(http.MethodPost, "/api/tunnel/plans/"+planID+"/apply", admin2.Token, nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for different actor applying plan, got %d", code)
	}

	// 预览后再次修改期望配置，应用时必须返回 409 plan_drifted。
	if _, err := env.tunnelSvc.UpdateServer(ctx, admin1.User.ID, "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name:        "drift-srv",
		ServerAddr:  "frps.example.test",
		ServerPort:  7001,
		AuthMethod:  "none",
		Description: "drifted",
		Transport:   frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
		Enabled:     &en,
	}); err != nil {
		t.Fatal(err)
	}
	code, driftResp := doJSON(http.MethodPost, "/api/tunnel/plans/"+planID+"/apply", admin1.Token, nil)
	if code != http.StatusConflict || driftResp["reason"] != tunnel.CodePlanDrifted {
		t.Fatalf("expected 409 plan_drifted, got code=%d body=%+v", code, driftResp)
	}

	// 重复使用已消费或不存在的 plan_id 返回 409 plan_expired。
	code, expResp := doJSON(http.MethodPost, "/api/tunnel/plans/"+planID+"/apply", admin1.Token, nil)
	if code != http.StatusConflict || expResp["reason"] != tunnel.CodePlanExpired {
		t.Fatalf("expected 409 plan_expired on reused plan, got code=%d body=%+v", code, expResp)
	}

	// 重新预览并应用成功，快照接口可见。
	code, prevResp2 := doJSON(http.MethodPost, "/api/tunnel/plans/preview", admin1.Token, map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("re-preview failed: code=%d body=%+v", code, prevResp2)
	}
	code, applyResp := doJSON(http.MethodPost, "/api/tunnel/plans/"+prevResp2["plan_id"].(string)+"/apply", admin1.Token, nil)
	if code != http.StatusOK || !applyResp["success"].(bool) {
		t.Fatalf("re-apply failed: code=%d body=%+v", code, applyResp)
	}
	code, snapsResp := doJSON(http.MethodGet, "/api/tunnel/servers/"+srv.ID+"/snapshots", admin1.Token, nil)
	if code != http.StatusOK || len(snapsResp["items"].([]any)) == 0 {
		t.Fatalf("expected snapshots list, got code=%d body=%+v", code, snapsResp)
	}

	// 验证 actor mismatch 在服务层也直接返回 planstore.ErrActorMismatch。
	if _, err := env.tunnelSvc.UpdateServer(ctx, admin1.User.ID, "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name: "drift-srv", ServerAddr: "frps.example.test", ServerPort: 7002, AuthMethod: "none",
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	p3, err := env.tunnelSvc.PreviewPendingChanges(ctx, admin1.User.ID, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.ApplyPendingPlan(ctx, admin2.User.ID, "127.0.0.1", p3.PlanID); !errors.Is(err, planstore.ErrActorMismatch) {
		t.Fatalf("expected planstore.ErrActorMismatch, got %v", err)
	}
}

func TestDiscardPendingChangesRestoresPublishedAndDeletesUnpublished(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	en := true
	tlsOff := false

	// 已发布服务器 + 3 条手动代理 + 1 条 owned 代理。
	srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "pub-srv", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	pA, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "alpha", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 8001, RemotePort: 28001, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	pB, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "beta", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 8002, RemotePort: 28002, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	pC, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "gamma", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 8003, RemotePort: 28003, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, env.tunnelSvc, srv.ID)

	ownedP, err := env.tunnelSvc.UpsertOwnedProxy(ctx, "exposure:keep1", srv.ID, tunnel.OwnedProxySpec{
		Name: "exp-keep1", ProxyType: "https", LocalIP: "127.0.0.1", LocalPort: 18443, CustomDomains: []string{"keep.example.com"}, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 互换 alpha/beta 名称（验证放弃时两阶段重命名无唯一索引冲突）、标记 gamma 待删除、新建未发布代理与未发布服务器（含独立密钥）。
	if _, err := env.tunnelSvc.UpdateProxy(ctx, "admin", "127.0.0.1", pA.ID, tunnel.ProxyInput{
		Name: "tmp-swap", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 9001, RemotePort: 28001, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.UpdateProxy(ctx, "admin", "127.0.0.1", pB.ID, tunnel.ProxyInput{
		Name: "alpha", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 9002, RemotePort: 28002, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.UpdateProxy(ctx, "admin", "127.0.0.1", pA.ID, tunnel.ProxyInput{
		Name: "beta", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 9001, RemotePort: 28001, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.tunnelSvc.DeleteProxy(ctx, "admin", "127.0.0.1", pC.ID); err != nil {
		t.Fatal(err)
	}
	draftProxySec := env.createFRPSecret(t, "draft-pxy-sec", "draft-secret-val")
	if _, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "draft-stcp", ProxyType: "stcp", LocalIP: "127.0.0.1", LocalPort: 9009, SecretKey: draftProxySec, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	draftSrvSec := env.createFRPSecret(t, "draft-srv-sec", "draft-srv-tok")
	draftSrv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "draft-srv", ServerAddr: "frps2.example.test", ServerPort: 7000, AuthMethod: "token", AuthSecret: draftSrvSec,
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 全局放弃所有待发布变更。
	discarded, err := env.tunnelSvc.DiscardPendingChanges(ctx, "admin", "127.0.0.1", "")
	if err != nil {
		t.Fatalf("DiscardPendingChanges: %v", err)
	}
	if discarded.DiscardedServers != 2 || discarded.DeletedItems < 2 || discarded.RestoredItems < 3 {
		t.Fatalf("unexpected discard result: %+v", discarded)
	}

	// 未发布服务器与未发布代理已删除，其孤儿密钥已清理。
	if _, err := env.tunnelSvc.GetServer(ctx, draftSrv.ID); !errors.Is(err, tunnel.ErrNotFound) {
		t.Fatalf("expected draft server deleted on discard, got err=%v", err)
	}
	if _, err := env.secretSvc.Get(ctx, draftProxySec); err == nil {
		t.Fatal("expected draft proxy orphan secret cleaned after discard")
	}
	if _, err := env.secretSvc.Get(ctx, draftSrvSec); err == nil {
		t.Fatal("expected draft server orphan secret cleaned after discard")
	}

	// 已发布服务器与代理完全恢复为 applied，owned 代理毫发无损。
	gotSrv, err := env.tunnelSvc.GetServer(ctx, srv.ID)
	if err != nil || gotSrv.PendingChangesCount != 0 {
		t.Fatalf("expected 0 pending changes after discard, got %+v err=%v", gotSrv, err)
	}
	proxies, err := env.tunnelSvc.ListProxies(ctx, srv.ID)
	if err != nil || len(proxies) != 4 {
		t.Fatalf("expected 4 proxies (3 manual + 1 owned) after discard, got %d err=%v", len(proxies), err)
	}
	byID := map[string]tunnel.ProxyDTO{}
	for _, p := range proxies {
		byID[p.ID] = p
	}
	if byID[pA.ID].Name != "alpha" || byID[pA.ID].LocalPort != 8001 || byID[pA.ID].PendingAction != "" {
		t.Fatalf("pA not restored: %+v", byID[pA.ID])
	}
	if byID[pB.ID].Name != "beta" || byID[pB.ID].LocalPort != 8002 || byID[pB.ID].PendingAction != "" {
		t.Fatalf("pB not restored: %+v", byID[pB.ID])
	}
	if byID[pC.ID].PendingAction != "" {
		t.Fatalf("pC pending_delete not cleared: %+v", byID[pC.ID])
	}
	if byID[ownedP.ID].OwnedBy != "exposure:keep1" || byID[ownedP.ID].PendingAction != "" {
		t.Fatalf("owned proxy disturbed by discard: %+v", byID[ownedP.ID])
	}
}

func TestServerSnapshotRollbackAndOwnedConflictRejection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	en := true
	tlsOff := false

	srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "snap-srv", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	pWeb, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "app-web", ProxyType: "https", LocalIP: "127.0.0.1", LocalPort: 8443, CustomDomains: []string{"app.example.com"}, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	res1 := publishTunnelChanges(t, env.tunnelSvc, srv.ID)
	snap1ID := res1.SnapshotIDs[srv.ID]
	if snap1ID == "" {
		t.Fatal("expected snapshot 1 ID")
	}

	// 删除 app-web 并应用，生成快照 2。
	if err := env.tunnelSvc.DeleteProxy(ctx, "admin", "127.0.0.1", pWeb.ID); err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, env.tunnelSvc, srv.ID)

	// Exposure 创建一个同名/同域名的 owned 代理，此时回滚到快照 1 必须被拒绝。
	if _, err := env.tunnelSvc.UpsertOwnedProxy(ctx, "exposure:exp1", srv.ID, tunnel.OwnedProxySpec{
		Name: "app-web", ProxyType: "https", LocalIP: "127.0.0.1", LocalPort: 18443, CustomDomains: []string{"app.example.com"}, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	_, err = env.tunnelSvc.RollbackServerFromSnapshot(ctx, "admin", "127.0.0.1", srv.ID, snap1ID)
	var conflictErr *tunnel.OwnerConflictError
	if !errors.As(err, &conflictErr) || conflictErr.ConflictOwner != "exposure:exp1" {
		t.Fatalf("expected OwnerConflictError for exposure:exp1, got %v", err)
	}

	// 移除冲突 owned 代理并添加一个无关的 owned 代理，再次回滚到快照 1 应成功载入期望配置且不触碰无关 owned 代理。
	if err := env.tunnelSvc.DeleteOwnedProxy(ctx, "exposure:exp1", srv.ID, "app-web"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.UpsertOwnedProxy(ctx, "exposure:exp2", srv.ID, tunnel.OwnedProxySpec{
		Name: "other-owned", ProxyType: "https", LocalIP: "127.0.0.1", LocalPort: 18443, CustomDomains: []string{"other.example.com"}, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	rbRes, err := env.tunnelSvc.RollbackServerFromSnapshot(ctx, "admin", "127.0.0.1", srv.ID, snap1ID)
	if err != nil {
		t.Fatalf("RollbackServerFromSnapshot: %v", err)
	}
	if rbRes.PendingChangesCount == 0 {
		t.Fatalf("expected pending changes after loading rollback snapshot, got %+v", rbRes)
	}

	// 验证回滚只载入期望状态（applied 未变），且 other-owned 保持完整。
	proxies, err := env.tunnelSvc.ListProxies(ctx, srv.ID)
	if err != nil || len(proxies) != 2 {
		t.Fatalf("expected 2 proxies (restored app-web + untouched other-owned), got %+v err=%v", proxies, err)
	}
	byName := map[string]tunnel.ProxyDTO{}
	for _, p := range proxies {
		byName[p.Name] = p
	}
	if byName["app-web"].Published || byName["app-web"].PendingAction != tunnel.PendingActionCreate {
		t.Fatalf("expected app-web loaded into desired state as pending create, got %+v", byName["app-web"])
	}
	if byName["other-owned"].OwnedBy != "exposure:exp2" || !byName["other-owned"].Published || byName["other-owned"].PendingAction != "" {
		t.Fatalf("expected other-owned untouched, got %+v", byName["other-owned"])
	}

	// 预览并应用回滚后的期望状态。
	publishTunnelChanges(t, env.tunnelSvc, srv.ID)
	proxiesAfter, _ := env.tunnelSvc.ListProxies(ctx, srv.ID)
	if len(proxiesAfter) != 2 {
		t.Fatalf("expected 2 published proxies after applying rollback, got %d", len(proxiesAfter))
	}
	for _, p := range proxiesAfter {
		if !p.Published || p.PendingAction != "" {
			t.Fatalf("expected all proxies published without pending after apply, got %+v", p)
		}
	}
}

func TestDeleteUnpublishedImmediateVsPublishedPendingDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	en := true
	tlsOff := false

	// 1. 删除从未发布的行直接物理删除。
	unpubSrv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "unpub-srv", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	unpubProxy, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", unpubSrv.ID, tunnel.ProxyInput{
		Name: "unpub-p", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 22, RemotePort: 22001, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.tunnelSvc.DeleteProxy(ctx, "admin", "127.0.0.1", unpubProxy.ID); err != nil {
		t.Fatal(err)
	}
	if list, _ := env.tunnelSvc.ListProxies(ctx, unpubSrv.ID); len(list) != 0 {
		t.Fatalf("expected unpublished proxy physically deleted immediately, got %+v", list)
	}
	if err := env.tunnelSvc.DeleteServer(ctx, "admin", "127.0.0.1", unpubSrv.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := env.tunnelSvc.GetServer(ctx, unpubSrv.ID); !errors.Is(err, tunnel.ErrNotFound) {
		t.Fatalf("expected unpublished server physically deleted immediately, got err=%v", err)
	}

	// 2. 删除已发布的行只置 pending_delete，发布后才物理删除。
	pubSrv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "pub-del-srv", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "none",
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	pubProxy, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", pubSrv.ID, tunnel.ProxyInput{
		Name: "pub-p", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 22, RemotePort: 22002, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	pubVis, err := env.tunnelSvc.CreateVisitor(ctx, "admin", "127.0.0.1", pubSrv.ID, tunnel.VisitorInput{
		Name: "pub-v", VisitorType: "stcp", ServerName: "remote-ssh", BindAddr: "127.0.0.1", BindPort: 26001, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, env.tunnelSvc, pubSrv.ID)

	if err := env.tunnelSvc.DeleteProxy(ctx, "admin", "127.0.0.1", pubProxy.ID); err != nil {
		t.Fatal(err)
	}
	if err := env.tunnelSvc.DeleteVisitor(ctx, "admin", "127.0.0.1", pubVis.ID); err != nil {
		t.Fatal(err)
	}
	// 待删除行拒绝继续修改。
	if _, err := env.tunnelSvc.UpdateProxy(ctx, "admin", "127.0.0.1", pubProxy.ID, tunnel.ProxyInput{
		Name: "pub-p", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 23, RemotePort: 22002, Enabled: &en,
	}); !errors.Is(err, tunnel.ErrConflict) {
		t.Fatalf("expected ErrConflict updating pending_delete proxy, got %v", err)
	}
	proxies, _ := env.tunnelSvc.ListProxies(ctx, pubSrv.ID)
	visitors, _ := env.tunnelSvc.ListVisitors(ctx, pubSrv.ID)
	if len(proxies) != 1 || proxies[0].PendingAction != tunnel.PendingActionDelete || len(visitors) != 1 || visitors[0].PendingAction != tunnel.PendingActionDelete {
		t.Fatalf("expected published rows marked pending_delete before apply: proxies=%+v visitors=%+v", proxies, visitors)
	}
	publishTunnelChanges(t, env.tunnelSvc, pubSrv.ID)
	if list, _ := env.tunnelSvc.ListProxies(ctx, pubSrv.ID); len(list) != 0 {
		t.Fatalf("expected pending_delete proxy physically deleted after apply, got %+v", list)
	}
	if list, _ := env.tunnelSvc.ListVisitors(ctx, pubSrv.ID); len(list) != 0 {
		t.Fatalf("expected pending_delete visitor physically deleted after apply, got %+v", list)
	}

	// 删除已发布服务器同样先标记 pending_delete，应用后物理删除。
	if err := env.tunnelSvc.DeleteServer(ctx, "admin", "127.0.0.1", pubSrv.ID); err != nil {
		t.Fatal(err)
	}
	gotSrv, err := env.tunnelSvc.GetServer(ctx, pubSrv.ID)
	if err != nil || gotSrv.PendingAction != tunnel.PendingActionDelete {
		t.Fatalf("expected server marked pending_delete, got %+v err=%v", gotSrv, err)
	}
	publishTunnelChanges(t, env.tunnelSvc, pubSrv.ID)
	if _, err := env.tunnelSvc.GetServer(ctx, pubSrv.ID); !errors.Is(err, tunnel.ErrNotFound) {
		t.Fatalf("expected published server physically deleted after apply, got err=%v", err)
	}
}

func TestBatchEnableProxiesAndVisitorsStaysPendingUntilApply(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	port, _ := startLocalFRPS(t, "127.0.0.1", "batch-token")
	svc := setupLoopbackTunnelService(t, env, nil)

	tokID := env.createFRPSecret(t, "batch-tok", "batch-token")
	en := true
	tlsOff := false
	srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "batch-srv", ServerAddr: "127.0.0.1", ServerPort: port, AuthMethod: "token", AuthSecret: tokID,
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	p1, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "bp1", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 12001, RemotePort: 22101, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "bp2", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 12002, RemotePort: 22102, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	v1, err := svc.CreateVisitor(ctx, "admin", "127.0.0.1", srv.ID, tunnel.VisitorInput{
		Name: "bv1", VisitorType: "stcp", ServerName: "srv-a", BindAddr: "127.0.0.1", BindPort: 26101, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv.ID)
	if _, err := svc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatal(err)
	}
	waitProxyOnlineState(t, svc, srv.ID, "bp1", true, 5*time.Second)
	waitProxyOnlineState(t, svc, srv.ID, "bp2", true, 5*time.Second)

	reconcileBeforeBatch := svc.EngineReconcileCount(srv.ID)
	// 批量停用代理与访问者：应用前运行中代理仍在线且引擎不触发热加载。
	if _, err := svc.BatchSetProxiesEnabled(ctx, "admin", "127.0.0.1", tunnel.BatchEnableInput{
		IDs: []string{p1.ID, p2.ID}, Enabled: false,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BatchSetVisitorsEnabled(ctx, "admin", "127.0.0.1", tunnel.BatchEnableInput{
		IDs: []string{v1.ID}, Enabled: false,
	}); err != nil {
		t.Fatal(err)
	}

	if gotCount := svc.EngineReconcileCount(srv.ID); gotCount != reconcileBeforeBatch {
		t.Fatalf("expected no engine reconcile on batch edit before apply, before=%d after=%d", reconcileBeforeBatch, gotCount)
	}
	if st := svc.ProxyRuntimeStatuses(srv.ID); !st["bp1"].Online || !st["bp2"].Online {
		t.Fatalf("expected running proxies unchanged before apply, got %+v", st)
	}

	preview, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.Servers) != 1 || len(preview.Servers[0].Items) != 3 {
		t.Fatalf("expected 3 disable diff items, got %+v", preview.Servers)
	}
	for _, it := range preview.Servers[0].Items {
		if it.Action != "disable" {
			t.Fatalf("expected action=disable for %s, got %q", it.Name, it.Action)
		}
	}

	if _, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", preview.PlanID); err != nil {
		t.Fatal(err)
	}
	waitProxyOnlineState(t, svc, srv.ID, "bp1", false, 5*time.Second)
	waitProxyOnlineState(t, svc, srv.ID, "bp2", false, 5*time.Second)
}

func TestPoduxImportCreatesPendingChangesWithoutEngineReload(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	inst, _ := env.createMihomoInstance(t, "imp-mihomo", true, false)

	tomlPayload := `
serverAddr = "frps.example.test"
serverPort = 7000
transport.tls.enable = false

[[proxies]]
name = "imported-ssh"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 22999
`
	res, err := env.tunnelSvc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", []byte(tomlPayload), "frpc.toml", tunnel.ImportConfirmOptions{
		ConflictMode:       tunnel.ConflictRename,
		ServerNameOverride: "imported-edge",
	})
	if err != nil {
		t.Fatalf("ConfirmPoduxImport: %v", err)
	}

	srv, err := env.tunnelSvc.GetServer(ctx, res.ServerID)
	if err != nil {
		t.Fatal(err)
	}
	if srv.Published || srv.PendingAction != tunnel.PendingActionCreate || srv.PendingChangesCount != 2 {
		t.Fatalf("expected imported server unpublished with 2 pending changes, got published=%v action=%q count=%d", srv.Published, srv.PendingAction, srv.PendingChangesCount)
	}
	// 导入后未应用不得写入 TUN 排除条目。
	if ents, _ := env.managedSvc.ListEntries(ctx, inst.ID); len(ents) != 0 {
		t.Fatalf("expected 0 TUN exclude entries before applying imported server, got %+v", ents)
	}
	// 未应用前不得启动。
	if _, err := env.tunnelSvc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); !errors.Is(err, tunnel.ErrConflict) {
		t.Fatalf("expected ErrConflict starting unpublished imported server, got %v", err)
	}

	// 应用后发布成功并写入 TUN 排除。
	publishTunnelChanges(t, env.tunnelSvc, srv.ID)
	afterSrv, err := env.tunnelSvc.GetServer(ctx, srv.ID)
	if err != nil || !afterSrv.Published || afterSrv.PendingChangesCount != 0 {
		t.Fatalf("expected imported server published after apply, got %+v err=%v", afterSrv, err)
	}
	if ents, _ := env.managedSvc.ListEntries(ctx, inst.ID); len(ents) != 1 {
		t.Fatalf("expected 1 TUN exclude entry after applying imported server, got %+v", ents)
	}
}

func TestSecretReferencedByAppliedCannotBeDeleted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	en := true
	tlsOff := false

	secOld := env.createFRPSecret(t, "sec-old", "old-secret-value")
	secNew := env.createFRPSecret(t, "sec-new", "new-secret-value")
	pxySec := env.createFRPSecret(t, "pxy-sec", "proxy-secret-value")

	srv, err := env.tunnelSvc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "sec-ref-srv", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "token", AuthSecret: secOld,
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	pxy, err := env.tunnelSvc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "stcp-sec", ProxyType: "stcp", LocalIP: "127.0.0.1", LocalPort: 8080, SecretKey: pxySec, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, env.tunnelSvc, srv.ID)

	// 替换期望配置中的密钥并标记代理待删除（尚未发布）：旧密钥仍被 applied 引用，绝不可删除。
	if _, err := env.tunnelSvc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name: "sec-ref-srv", ServerAddr: "frps.example.test", ServerPort: 7000, AuthMethod: "token", AuthSecret: secNew,
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.tunnelSvc.DeleteProxy(ctx, "admin", "127.0.0.1", pxy.ID); err != nil {
		t.Fatal(err)
	}

	var inUse *secret.InUseError
	if err := env.secretSvc.Delete(ctx, "admin", "127.0.0.1", secOld); !errors.As(err, &inUse) {
		t.Fatalf("expected InUseError deleting secret referenced by applied server, got %v", err)
	}
	if err := env.secretSvc.Delete(ctx, "admin", "127.0.0.1", pxySec); !errors.As(err, &inUse) {
		t.Fatalf("expected InUseError deleting secret referenced by pending_delete proxy applied state, got %v", err)
	}

	// 应用之后，applied 不再引用 secOld / pxySec，两者可被清理。
	publishTunnelChanges(t, env.tunnelSvc, srv.ID)
	if _, err := env.secretSvc.Get(ctx, secOld); err == nil {
		t.Fatal("expected secOld auto-cleaned after apply detached it from applied state")
	}
	if _, err := env.secretSvc.Get(ctx, pxySec); err == nil {
		t.Fatal("expected pxySec auto-cleaned after apply deleted proxy")
	}
}

func TestSystemPathsNeverPublishUnrelatedManualPendingChanges(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	port, _ := startLocalFRPS(t, "127.0.0.1", "sys-path-token")
	caPEM, _ := generateTestSelfSignedCertAndKey(t)

	tokID := env.createFRPSecret(t, "sys-tok", "sys-path-token")
	agentID := createTestAgentRecord(t, env.app, "SysPath Agent")
	prov := &stubAgentProvider{
		spec: &tunnel.AgentLinkedServerSpec{
			AgentID:        agentID,
			AgentName:      "SysPath Agent",
			ServerAddr:     "127.0.0.1",
			ServerPort:     port,
			AuthSecretID:   tokID,
			FRPSCACertPEM:  caPEM,
			FRPSServerName: "127.0.0.1",
		},
	}
	svc := setupLoopbackTunnelService(t, env, prov)

	en := true
	tlsOff := false
	srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:        "sys-edge",
		ServerAddr:  "127.0.0.1",
		ServerPort:  port,
		AuthMethod:  "token",
		AuthSecret:  tokID,
		Description: "published-desc",
		Transport:   frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
		Enabled:     &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "manual-pub", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 13001, RemotePort: 23001, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv.ID)
	if _, err := svc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatal(err)
	}
	waitProxyOnlineState(t, svc, srv.ID, "manual-pub", true, 5*time.Second)

	// 制造未发布的手动变更：修改服务器描述 + 新增手动代理 manual-draft。
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name:        "sys-edge",
		ServerAddr:  "127.0.0.1",
		ServerPort:  port,
		AuthMethod:  "token",
		AuthSecret:  tokID,
		Description: "unpublished-desc",
		Transport:   frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
		Enabled:     &en,
	}); err != nil {
		t.Fatal(err)
	}
	draft, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "manual-draft", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 13002, RemotePort: 23002, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}

	reconcileBeforeOwned := svc.EngineReconcileCount(srv.ID)
	// 执行 Exposure owned 路径 UpsertOwnedProxy：owned 代理应立即生效并触发热加载，
	// 但 manual-draft 与服务器描述修改仍处于待发布且不进入运行引擎。
	ownedDTO, err := svc.UpsertOwnedProxy(ctx, "exposure:exp-iso", srv.ID, tunnel.OwnedProxySpec{
		Name: "exp-iso-https", ProxyType: "https", LocalIP: "127.0.0.1", LocalPort: 18443, CustomDomains: []string{"iso.example.com"}, Enabled: true,
	})
	if err != nil {
		t.Fatalf("UpsertOwnedProxy: %v", err)
	}
	if !ownedDTO.Published || ownedDTO.PendingAction != "" {
		t.Fatalf("expected owned proxy published immediately, got %+v", ownedDTO)
	}

	// 确定性等待 UpsertOwnedProxy 触发的热加载真正完成，再断言 manual-draft 未被加载。
	waitCondition(t, 5*time.Second, "owned proxy engine reconcile completed", func() bool {
		return svc.EngineReconcileCount(srv.ID) > reconcileBeforeOwned
	})
	if st := svc.ProxyRuntimeStatuses(srv.ID); st["manual-draft"].Online {
		t.Fatalf("Exposure Apply accidentally published manual-draft into running engine: %+v", st)
	}
	gotSrv, _ := svc.GetServer(ctx, srv.ID)
	if gotSrv.PendingAction != tunnel.PendingActionUpdate || gotSrv.PendingChangesCount != 2 {
		t.Fatalf("expected manual server edit + manual-draft still pending after Exposure Apply, got action=%q count=%d", gotSrv.PendingAction, gotSrv.PendingChangesCount)
	}
	proxies, _ := svc.ListProxies(ctx, srv.ID)
	for _, p := range proxies {
		if p.ID == draft.ID && (p.Published || p.PendingAction != tunnel.PendingActionCreate) {
			t.Fatalf("expected manual-draft still unpublished pending create, got %+v", p)
		}
	}

	// 验证 OnAgentFRPSConfigApplied 同步关联服务器派生字段时也不顺带发布无关手动修改。
	linkedSrv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "agent-iso-srv", AgentID: agentID, Description: "agent-v1", Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, linkedSrv.ID)
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", linkedSrv.ID, tunnel.ServerInput{
		Name: "agent-iso-srv", AgentID: agentID, Description: "agent-v2-pending", Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	prov.mu.Lock()
	prov.spec.ServerPort = port + 1
	prov.mu.Unlock()
	svc.OnAgentFRPSConfigApplied(ctx, agentID)

	afterAgentSync, err := svc.GetServer(ctx, linkedSrv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterAgentSync.ServerPort != port+1 {
		t.Fatalf("expected agent derived port synced to %d, got %d", port+1, afterAgentSync.ServerPort)
	}
	if afterAgentSync.PendingAction != tunnel.PendingActionUpdate {
		t.Fatalf("expected unrelated description edit to remain pending after OnAgentFRPSConfigApplied, got action=%q", afterAgentSync.PendingAction)
	}
}

func TestConcurrentManualApplyAndExposureOwnedProxyIsolated(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	port, _ := startLocalFRPS(t, "127.0.0.1", "race-token")
	svc := setupLoopbackTunnelService(t, env, nil)

	tokID := env.createFRPSecret(t, "race-tok", "race-token")
	en := true
	tlsOff := false
	srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "race-edge", ServerAddr: "127.0.0.1", ServerPort: port, AuthMethod: "token", AuthSecret: tokID,
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv.ID)
	if _, err := svc.StartServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
		t.Fatal(err)
	}

	// 场景 A（确定性钩子交错）：手动 Plan 预览完成后、Apply 进入在途发布窗口前，
	// Exposure UpsertOwnedProxy 正常生效且不破坏手动 Plan 的双指纹；
	// 当手动 Apply 进入在途发布窗口（含 beforeManualApplyLockHook 与 afterManualApplyDBHook 间隙），
	// 同服务器并发 UpsertOwnedProxy 被安全隔离返回 ErrConflict，待手动 Apply 完成后重试立即成功。
	if _, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "manual-c1", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 14001, RemotePort: 24001, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	preview, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
	if err != nil {
		t.Fatal(err)
	}

	// 1. 预览完成之后、手动 Apply 之前：Exposure 写入 owned 代理互不干扰且不使手动 Plan 漂移。
	if _, err := svc.UpsertOwnedProxy(ctx, "exposure:conc1", srv.ID, tunnel.OwnedProxySpec{
		Name: "exp-conc1", ProxyType: "https", LocalIP: "127.0.0.1", LocalPort: 18443, CustomDomains: []string{"conc1.example.com"}, Enabled: true,
	}); err != nil {
		t.Fatalf("Exposure UpsertOwnedProxy before manual Apply failed unexpectedly: %v", err)
	}

	manualPaused := make(chan struct{})
	resumeManual := make(chan struct{})
	svc.SetBeforeManualApplyLockHookForTest(func(string) {
		close(manualPaused)
		<-resumeManual
	})

	var wg sync.WaitGroup
	var manualErr, ownedDuringLockErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, manualErr = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", preview.PlanID)
	}()
	go func() {
		defer wg.Done()
		<-manualPaused
		_, ownedDuringLockErr = svc.UpsertOwnedProxy(ctx, "exposure:conc2", srv.ID, tunnel.OwnedProxySpec{
			Name: "exp-conc2", ProxyType: "https", LocalIP: "127.0.0.1", LocalPort: 18443, CustomDomains: []string{"conc2.example.com"}, Enabled: true,
		})
		close(resumeManual)
	}()
	wg.Wait()
	svc.SetBeforeManualApplyLockHookForTest(nil)

	if manualErr != nil {
		t.Fatalf("concurrent manual Apply failed unexpectedly: %v", manualErr)
	}
	if !errors.Is(ownedDuringLockErr, tunnel.ErrConflict) {
		t.Fatalf("expected Exposure UpsertOwnedProxy during in-flight manual Apply rejected with ErrConflict, got: %v", ownedDuringLockErr)
	}

	// 场景 B（确定性钩子交错）：手动 Apply 提交 DB 后停在重载前，同服务器 Exposure 写入同样被隔离（ErrConflict）；
	// 手动 Apply 释放发布态后，Exposure 写入立即可正常生效且双方均保留。
	if _, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "manual-c2", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 14002, RemotePort: 24002, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	preview2, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
	if err != nil {
		t.Fatal(err)
	}

	afterDBPaused := make(chan struct{})
	resumeReload := make(chan struct{})
	svc.SetAfterManualApplyDBHookForTest(func(string) {
		close(afterDBPaused)
		<-resumeReload
	})

	var ownedDuringGapErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, manualErr = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", preview2.PlanID)
	}()
	go func() {
		defer wg.Done()
		<-afterDBPaused
		_, ownedDuringGapErr = svc.UpsertOwnedProxy(ctx, "exposure:conc2", srv.ID, tunnel.OwnedProxySpec{
			Name: "exp-conc2", ProxyType: "https", LocalIP: "127.0.0.1", LocalPort: 18443, CustomDomains: []string{"conc2.example.com"}, Enabled: true,
		})
		close(resumeReload)
	}()
	wg.Wait()
	svc.SetAfterManualApplyDBHookForTest(nil)

	if manualErr != nil {
		t.Fatalf("phase B manual Apply failed: %v", manualErr)
	}
	if !errors.Is(ownedDuringGapErr, tunnel.ErrConflict) {
		t.Fatalf("phase B expected Exposure UpsertOwnedProxy during DB-to-reload gap rejected with ErrConflict, got: %v", ownedDuringGapErr)
	}
	if _, err := svc.UpsertOwnedProxy(ctx, "exposure:conc2", srv.ID, tunnel.OwnedProxySpec{
		Name: "exp-conc2", ProxyType: "https", LocalIP: "127.0.0.1", LocalPort: 18443, CustomDomains: []string{"conc2.example.com"}, Enabled: true,
	}); err != nil {
		t.Fatalf("Exposure UpsertOwnedProxy retry after manual Apply finished failed: %v", err)
	}

	waitProxyOnlineState(t, svc, srv.ID, "manual-c1", true, 5*time.Second)
	waitProxyOnlineState(t, svc, srv.ID, "manual-c2", true, 5*time.Second)

	proxies, err := svc.ListProxies(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	names := make(map[string]tunnel.ProxyDTO, len(proxies))
	for _, p := range proxies {
		names[p.Name] = p
	}
	for _, want := range []string{"manual-c1", "manual-c2", "exp-conc1", "exp-conc2"} {
		got, ok := names[want]
		if !ok || !got.Published || got.PendingAction != "" {
			t.Fatalf("expected proxy %q published and clean after concurrent apply, got exists=%v dto=%+v", want, ok, got)
		}
	}
	if gotSrv, err := svc.GetServer(ctx, srv.ID); err != nil || gotSrv.PendingChangesCount != 0 {
		t.Fatalf("expected 0 pending changes after concurrent apply, got %+v err=%v", gotSrv, err)
	}
}
