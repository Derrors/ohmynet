package tunnel_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestHandleApplyPlanReturnsStructuredResultOnFailure 验证应用计划失败时 HTTP 响应保留脱敏后的结构化执行结果（result/steps/manual_actions）。
func TestHandleApplyPlanReturnsStructuredResultOnFailure(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	env.authSvc.SetSetupToken("setup-tok-apply-fail", "test")
	adminRes, _, err := env.authSvc.Setup(ctx, "127.0.0.1", auth.SetupInput{
		Token:    "setup-tok-apply-fail",
		Email:    "admin@example.com",
		Password: "StrongPassword123!",
		Name:     "Admin",
	})
	if err != nil {
		t.Fatalf("auth setup: %v", err)
	}

	srv := newTestTunnelServer(t, svc, "http-fail-srv", false)
	preview, err := svc.PreviewPendingChanges(ctx, adminRes.User.ID, srv.ID)
	if err != nil {
		t.Fatalf("PreviewPendingChanges: %v", err)
	}

	svc.SetBeforeManualApplyReloadHookForTest(func(serverID string) error {
		if serverID == srv.ID {
			return errors.New("simulated reload failure for structured response")
		}
		return nil
	})
	defer svc.SetBeforeManualApplyReloadHookForTest(nil)
	router, err := apis.NewRouter(env.app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: env.app, Router: router}
	svc.RegisterRoutes(se)
	handler, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/tunnel/plans/"+preview.PlanID+"/apply", nil)
	req.Header.Set("Authorization", "Bearer "+adminRes.Token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500 on apply failure, got %d: %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response JSON: %v (raw=%s)", err, rec.Body.String())
	}
	resMap, ok := body["result"].(map[string]any)
	if !ok || resMap == nil {
		t.Fatalf("expected structured result object in HTTP 500 response, got body=%s", rec.Body.String())
	}
	steps, ok := resMap["steps"].([]any)
	if !ok || len(steps) != 1 {
		t.Fatalf("expected 1 structured step in HTTP 500 result, got %#v", resMap["steps"])
	}
}

// TestCorruptAppliedJSONIsRejectedEverywhere 验证 applied 字段 JSON 损坏时绝不当作「从未发布」放行：
// 密钥引用检查、Agent 引用检查、放弃待发布变更、已发布视图查询均必须显式报错拒绝。
func TestCorruptAppliedJSONIsRejectedEverywhere(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	secID := env.createFRPSecret(t, "corrupt-sec", "tok-corrupt")
	en := false
	srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       "corrupt-srv",
		ServerAddr: "198.51.100.55",
		ServerPort: 7000,
		AuthMethod: "token",
		AuthSecret: secID,
		Enabled:    &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv.ID)

	// 改写期望列使 secID 不再在期望列出现，仅存于 applied，随后损坏数据库中的 applied JSON。
	secNew := env.createFRPSecret(t, "corrupt-sec-new", "tok-new")
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name:       "corrupt-srv",
		ServerAddr: "198.51.100.55",
		ServerPort: 7000,
		AuthMethod: "token",
		AuthSecret: secNew,
		Enabled:    &en,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.app.DB().NewQuery("UPDATE " + collections.CollectionFRPServers + " SET applied = {:bad} WHERE id = {:id}").
		Bind(dbx.Params{"bad": "{corrupt-json", "id": srv.ID}).Execute(); err != nil {
		t.Fatalf("corrupt applied JSON: %v", err)
	}

	// 1. 密钥引用检查必须报错（不可放行删除）。
	if _, err := svc.FindSecretReferences(ctx, secID); err == nil {
		t.Fatal("expected FindSecretReferences to return error on corrupt applied JSON, got nil")
	}
	// 2. 放弃待发布变更必须报错且绝不能物理删除该服务器。
	if _, err := svc.DiscardPendingChanges(ctx, "admin", "127.0.0.1", srv.ID); err == nil {
		t.Fatal("expected DiscardPendingChanges to return error on corrupt applied JSON, got nil")
	}
	if _, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID); err != nil {
		t.Fatalf("corrupt applied server was physically deleted by discard: %v", err)
	}
	// 3. 已发布视图读取必须报错。
	if _, err := svc.GetPublishedServer(ctx, srv.ID); err == nil {
		t.Fatal("expected GetPublishedServer to return error on corrupt applied JSON, got nil")
	}
}

// TestDiscardPendingChangesIsAtomicAcrossServers 验证全量放弃在多服务器间保持原子性：
// 当第二台服务器不可放弃时，第一台服务器的待发布变更也不得被提前提交删除或还原。
func TestDiscardPendingChangesIsAtomicAcrossServers(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srv1 := newTestTunnelServer(t, svc, "discard-atomic-1", false)
	srv2 := newTestTunnelServer(t, svc, "discard-atomic-2", false)

	// 注册外部引用检查，阻止删除未发布的 srv2（确保第二台服务器在放弃时失败）。
	svc.RegisterServerRefChecker(func(_ context.Context, serverID string) ([]string, error) {
		if serverID == srv2.ID {
			return []string{"exposure:blocker"}, nil
		}
		return nil, nil
	})

	if _, err := svc.DiscardPendingChanges(ctx, "admin", "127.0.0.1", ""); err == nil {
		t.Fatal("expected global DiscardPendingChanges to fail when srv2 has external reference")
	}
	// 原子性断言：srv1 不得被提前删除。
	if _, err := env.app.FindRecordById(collections.CollectionFRPServers, srv1.ID); err != nil {
		t.Fatalf("expected srv1 to remain intact when global discard failed on srv2, got err=%v", err)
	}
}

// TestLargeValidFRPConfigFitsAppliedJSONAndReverts 验证合法的大配置（接近字段上限、applied 超过 256 KiB）
// 能够正常应用并可经 PocketBase Save（如迁移或回滚重建行）保存，不会被 applied 字段上限误拒。
func TestLargeValidFRPConfigFitsAppliedJSONAndReverts(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	caPEM, _ := generateTestSelfSignedCertAndKey(t)
	// 重复合法 PEM 证书链拼接至约 60 KiB（不超过 65536 字段上限），叠加 auth_config 与 metadatas 使序列化后 applied 超过 262144 字节。
	repeatCert := func(target int) string {
		var b strings.Builder
		for b.Len()+len(caPEM)+1 < target {
			b.WriteString(caPEM)
			b.WriteByte('\n')
		}
		return b.String()
	}
	bigCert := repeatCert(64000)
	bigCA := repeatCert(64000)
	bigMeta := map[string]string{"blob": strings.Repeat("m", 15000)}
	bigAuthCfg := map[string]any{"pad": strings.Repeat("a", 60000)}
	en := false
	srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:          "large-applied-srv",
		ServerAddr:    "198.51.100.88",
		ServerPort:    7000,
		AuthMethod:    "none",
		AuthConfig:    bigAuthCfg,
		Metadatas:     bigMeta,
		TLSClientCert: bigCert,
		TLSTrustedCA:  bigCA,
		Transport: frpengine.TransportSpec{
			Protocol: "tcp",
			TLS: frpengine.TLSTransport{
				ServerName: strings.Repeat("s", 60000),
			},
		},
		Enabled: &en,
	})
	if err != nil {
		t.Fatalf("CreateServer large: %v", err)
	}
	// 再填充大尺寸 JSON 到 applied 序列化所需字段：换行符转义（\n -> \\n）加上述字段总大小超过 256 KiB。
	publishTunnelChanges(t, svc, srv.ID)

	rec, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	// 为确保超过 262144（若 JSON 序列化后略低于阈值，补充合法 transport.ProxyURL 外的 metadatas 长度检查）。
	appliedLen := len(rec.GetString("applied"))
	if appliedLen <= 262144 {
		// 若证书换行转义后仍略小，再通过合法大描述与大 auth_config 补齐到 > 262144。
		t.Fatalf("test setup expected applied JSON > 262144 bytes, got %d", appliedLen)
	}
	// 通过 PocketBase Save 重新保存该记录（模拟迁移回填或回滚重建行），验证 applied MaxSize 足够容纳合法大配置。
	if err := env.app.Save(rec); err != nil {
		t.Fatalf("PocketBase Save rejected valid large applied JSON (%d bytes): %v", appliedLen, err)
	}
}

// TestRollbackServerFromSnapshotValidatesAgentSecretsAndCleansOrphans 验证快照回滚：
// 1. 关联 Agent 被删时拒绝回滚；
// 2. 关联 Agent 配置变更后，回滚会按当前 Agent 重新派生只读字段；
// 3. 快照引用的密钥已被删除时给出清晰说明；
// 4. 被回滚替换掉、仅被期望列引用的密钥会被自动清理。
func TestRollbackServerFromSnapshotValidatesAgentSecretsAndCleansOrphans(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)

	tokA := env.createFRPSecret(t, "rb-agent-tok-a", "tok-a")
	caPEM, _ := generateTestSelfSignedCertAndKey(t)
	agentID := createTestAgentRecord(t, env.app, "RB-Agent")
	prov := &stubAgentProvider{
		spec: &tunnel.AgentLinkedServerSpec{
			AgentID:        agentID,
			AgentName:      "RB-Agent",
			ServerAddr:     "198.51.100.10",
			ServerPort:     7000,
			AuthSecretID:   tokA,
			FRPSCACertPEM:  caPEM,
			FRPSServerName: "frps-v1.example.com",
		},
	}
	svc := setupLoopbackTunnelService(t, env, prov)

	en := false
	srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name:        "rb-agent-srv",
		AgentID:     agentID,
		Description: "snap-v1",
		Enabled:     &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	apply1 := publishTunnelChanges(t, svc, srv.ID)
	snapV1 := apply1.SnapshotIDs[srv.ID]
	if snapV1 == "" {
		t.Fatal("expected snapshot ID after first publish")
	}

	// 场景 A：修改期望配置解绑 Agent 并使用临时期望密钥 draftSec，随后回滚到 snapV1，
	// 此时 Agent 派生端口已变为 7443：回滚必须重新派生为 7443，且清理被替换的 draftSec。
	draftSec := env.createFRPSecret(t, "rb-draft-only-sec", "draft-secret")
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name:        "rb-agent-srv",
		ServerAddr:  "203.0.113.99",
		ServerPort:  7999,
		AuthMethod:  "token",
		AuthSecret:  draftSec,
		Description: "draft-v2",
		Enabled:     &en,
	}); err != nil {
		t.Fatal(err)
	}
	prov.spec.ServerPort = 7443
	prov.spec.ServerAddr = "198.51.100.20"
	locksBefore := prov.lockCalls.Load()

	if _, err := svc.RollbackServerFromSnapshot(ctx, "admin", "127.0.0.1", srv.ID, snapV1); err != nil {
		t.Fatalf("RollbackServerFromSnapshot with updated agent: %v", err)
	}
	if prov.lockCalls.Load() <= locksBefore {
		t.Fatalf("expected rollback to acquire LockAgentLink, before=%d after=%d", locksBefore, prov.lockCalls.Load())
	}
	gotSrv, err := svc.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotSrv.ServerPort != 7443 || gotSrv.ServerAddr != "198.51.100.20" {
		t.Fatalf("expected rollback to re-derive current agent fields (198.51.100.20:7443), got %s:%d", gotSrv.ServerAddr, gotSrv.ServerPort)
	}
	if _, err := env.secretSvc.Get(ctx, draftSec); err == nil {
		t.Fatalf("expected replaced desired-only secret %s cleaned up after rollback", draftSec)
	}

	// 场景 B：当关联 Agent 已被删除时，回滚必须拒绝。
	prov.err = errors.New("agent not found")
	if _, err := svc.RollbackServerFromSnapshot(ctx, "admin", "127.0.0.1", srv.ID, snapV1); err == nil {
		t.Fatal("expected RollbackServerFromSnapshot rejected when linked agent no longer exists")
	}

	// 场景 C：密钥轮换并发布后旧密钥已自动清理，回滚到轮换前快照时应返回明确说明（指出缺失密钥标识与处理方式）。
	secOld := env.createFRPSecret(t, "rb-rot-old", "old-token-val")
	secNew := env.createFRPSecret(t, "rb-rot-new", "new-token-val")
	rotSrv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "rb-rot-srv", ServerAddr: "198.51.100.30", ServerPort: 7000, AuthMethod: "token", AuthSecret: secOld, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	rotApply1 := publishTunnelChanges(t, svc, rotSrv.ID)
	rotSnapV1 := rotApply1.SnapshotIDs[rotSrv.ID]
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", rotSrv.ID, tunnel.ServerInput{
		Name: "rb-rot-srv", ServerAddr: "198.51.100.30", ServerPort: 7000, AuthMethod: "token", AuthSecret: secNew, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, rotSrv.ID)
	if _, err := env.secretSvc.Get(ctx, secOld); err == nil {
		t.Fatalf("expected old secret %s cleaned up after rotation publish", secOld)
	}
	if _, err := svc.RollbackServerFromSnapshot(ctx, "admin", "127.0.0.1", rotSrv.ID, rotSnapV1); err == nil {
		t.Fatal("expected rollback to fail when snapshot references deleted secret")
	} else if !strings.Contains(err.Error(), secOld) {
		t.Fatalf("expected rollback error to identify missing secret %s, got: %v", secOld, err)
	}
}

// TestPostApplySnapshotFailureWarnsAndRevertDeletesRolledBackSnapshot 验证：
// 1. Apply 后快照保存失败记录告警到步骤结果；
// 2. 多服务器计划后续步骤失败触发逆序回滚时，已回滚步骤写入的 applied 快照会被删除。
func TestPostApplySnapshotFailureWarnsAndRevertDeletesRolledBackSnapshot(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srvA := newTestTunnelServer(t, svc, "snap-rev-1", false)
	srvB := newTestTunnelServer(t, svc, "snap-rev-2", false)
	publishTunnelChanges(t, svc, srvA.ID)
	publishTunnelChanges(t, svc, srvB.ID)

	// PreviewPendingChanges 按 server ID 升序编排步骤；固定 srv1 < srv2 确保 srv1 必为步骤 0、srv2 必为步骤 1。
	srv1, srv2 := srvA, srvB
	if srv1.ID > srv2.ID {
		srv1, srv2 = srv2, srv1
	}

	snapsBefore, err := svc.ListServerSnapshots(ctx, srv1.ID)
	if err != nil {
		t.Fatal(err)
	}

	en := false
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv1.ID, tunnel.ServerInput{
		Name: srv1.Name, ServerAddr: "127.0.0.1", ServerPort: 7000, AuthMethod: "none", Description: "v2", Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv2.ID, tunnel.ServerInput{
		Name: srv2.Name, ServerAddr: "127.0.0.1", ServerPort: 7000, AuthMethod: "none", Description: "v2", Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}

	prev, err := svc.PreviewPendingChanges(ctx, "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	svc.SetBeforeManualApplyReloadHookForTest(func(serverID string) error {
		if serverID == srv2.ID {
			return errors.New("injected srv2 failure to revert srv1")
		}
		return nil
	})
	defer svc.SetBeforeManualApplyReloadHookForTest(nil)

	if _, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID); err == nil {
		t.Fatal("expected multi-server apply to fail on srv2")
	}

	snapsAfter, err := svc.ListServerSnapshots(ctx, srv1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapsAfter) != len(snapsBefore) {
		t.Fatalf("expected rolled-back applied snapshot for srv1 to be deleted, before=%d after=%d", len(snapsBefore), len(snapsAfter))
	}

	// 去重场景：当本步快照内容与最新历史快照哈希一致触发去重（created=false）时，
	// 后续步骤失败触发回滚绝不得删除原本已存在的历史快照。
	svc.SetBeforeManualApplyReloadHookForTest(nil)
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv1.ID, tunnel.ServerInput{
		Name: srv1.Name, ServerAddr: "127.0.0.1", ServerPort: 7000, AuthMethod: "none", Description: "v2-dedup", Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv1.ID)
	histSnaps, err := svc.ListServerSnapshots(ctx, srv1.ID)
	if err != nil || len(histSnaps) == 0 {
		t.Fatalf("ListServerSnapshots: got %+v err=%v", histSnaps, err)
	}
	latestHistID := histSnaps[0].ID

	// 模拟 srv1 的 applied 停留在旧版本 v1，而期望仍为 v2-dedup（且最新历史快照已是 v2-dedup），
	// 使本步重新发布 srv1 时 snapshot.Save 命中去重（created=false）返回 latestHistID。
	srv1Rec, err := env.app.FindRecordById(collections.CollectionFRPServers, srv1.ID)
	if err != nil {
		t.Fatal(err)
	}
	var appliedObj map[string]any
	if err := json.Unmarshal([]byte(srv1Rec.GetString("applied")), &appliedObj); err != nil {
		t.Fatal(err)
	}
	appliedObj["description"] = "v1-before-dedup"
	rawPrevApplied, err := json.Marshal(appliedObj)
	if err != nil {
		t.Fatal(err)
	}
	srv1Rec.Set("applied", string(rawPrevApplied))
	if err := env.app.Save(srv1Rec); err != nil {
		t.Fatal(err)
	}

	prevDedup, err := svc.PreviewPendingChanges(ctx, "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	svc.SetBeforeManualApplyReloadHookForTest(func(serverID string) error {
		if serverID == srv2.ID {
			return errors.New("injected srv2 failure to test dedup snapshot preservation")
		}
		return nil
	})
	if _, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prevDedup.PlanID); err == nil {
		t.Fatal("expected multi-server apply to fail on srv2")
	}
	afterDedupSnaps, err := svc.ListServerSnapshots(ctx, srv1.ID)
	if err != nil {
		t.Fatal(err)
	}
	foundHist := false
	for _, s := range afterDedupSnaps {
		if s.ID == latestHistID {
			foundHist = true
			break
		}
	}
	if !foundHist {
		t.Fatalf("revert deleted pre-existing deduplicated historical snapshot %s (before=%d after=%d)", latestHistID, len(histSnaps), len(afterDedupSnaps))
	}

	// 场景 B：单服务器应用成功但快照保存失败时，步骤结果必须携带结构化告警码 WarnSnapshotSaveFailed。
	svc.SetBeforeManualApplyReloadHookForTest(nil)
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv1.ID, tunnel.ServerInput{
		Name: srv1.Name, ServerAddr: "127.0.0.1", ServerPort: 7000, AuthMethod: "none", Description: "v3-snap-fail", Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	prevSingle, err := svc.PreviewPendingChanges(ctx, "admin", srv1.ID)
	if err != nil {
		t.Fatal(err)
	}
	failSnapSave := true
	env.app.OnRecordCreate(collections.CollectionSnapshots).BindFunc(func(e *core.RecordEvent) error {
		if failSnapSave {
			return errors.New("simulated snapshot storage failure")
		}
		return e.Next()
	})
	resp, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prevSingle.PlanID)
	failSnapSave = false
	if err != nil {
		t.Fatalf("ApplyPendingPlan should still succeed when snapshot archival fails: %v", err)
	}
	if resp == nil || resp.Result == nil || len(resp.Result.Steps) != 1 {
		t.Fatalf("unexpected apply response: %+v", resp)
	}
	foundWarn := false
	for _, wc := range resp.Result.Steps[0].WarningCodes {
		if wc.Code == tunnel.WarnSnapshotSaveFailed {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected step warning code %q on snapshot save failure, got %+v", tunnel.WarnSnapshotSaveFailed, resp.Result.Steps[0].WarningCodes)
	}
}

// TestPreviewPlanRedactsPluginPrivateKeyInChangeBeforeAfter 验证预览返回的 Plan.Changes[].Before/After
// 中的 proxy.plugin 字段经过 PEM 私钥脱敏，与 diff 字段保持一致。
func TestPreviewPlanRedactsPluginPrivateKeyInChangeBeforeAfter(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srv := newTestTunnelServer(t, svc, "plugin-redact-srv", false)
	publishTunnelChanges(t, svc, srv.ID)

	en := true
	pxy, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name:       "https-plug",
		ProxyType:  "tcp",
		LocalIP:    "127.0.0.1",
		LocalPort:  8443,
		RemotePort: 28443,
		Plugin: map[string]any{
			"type":      "https2http",
			"localAddr": "127.0.0.1:8443",
		},
		Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv.ID)

	// 模拟历史已发布（applied）记录的 plugin map 中遗留 PEM 私钥文本，随后修改描述触发预览，
	// 验证 PreviewPendingChanges 返回的 Plan.Changes[].Before 中的 plugin 也必须经过脱敏。
	_, fakePEM := generateTestSelfSignedCertAndKey(t)
	pemLines := strings.Split(strings.TrimSpace(fakePEM), "\n")
	if len(pemLines) < 3 {
		t.Fatalf("unexpected generated PEM lines: %d", len(pemLines))
	}
	secretLine := pemLines[1]
	rec, err := env.app.FindRecordById(collections.CollectionFRPProxies, pxy.ID)
	if err != nil {
		t.Fatal(err)
	}
	var appliedMap map[string]any
	if err := json.Unmarshal([]byte(rec.GetString("applied")), &appliedMap); err != nil {
		t.Fatal(err)
	}
	appliedMap["plugin"] = map[string]any{"type": "https2http", "localAddr": "127.0.0.1:8443", "legacyPem": fakePEM}
	rawApplied, _ := json.Marshal(appliedMap)
	if _, err := env.app.DB().NewQuery("UPDATE " + collections.CollectionFRPProxies + " SET applied = {:a} WHERE id = {:id}").
		Bind(dbx.Params{"a": string(rawApplied), "id": pxy.ID}).Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateProxy(ctx, "admin", "127.0.0.1", pxy.ID, tunnel.ProxyInput{
		Name:        "https-plug",
		ProxyType:   "tcp",
		LocalIP:     "127.0.0.1",
		LocalPort:   8443,
		RemotePort:  28443,
		Plugin:      map[string]any{"type": "https2http", "localAddr": "127.0.0.1:8443"},
		Description: "cleaned",
		Enabled:     &en,
	}); err != nil {
		t.Fatal(err)
	}

	prev, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
	if err != nil {
		t.Fatalf("PreviewPendingChanges: %v", err)
	}
	rawResp, err := json.Marshal(prev)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawResp), secretLine) {
		t.Fatalf("PreviewPendingChanges leaked unredacted plugin private key in Plan.Changes: %s", string(rawResp))
	}
}

// TestApplyChangeManualServerIsIdempotent 验证同一个手动服务器 Change 第二次执行 ApplyChange 时保持幂等返回 nil。
func TestApplyChangeManualServerIsIdempotent(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srv := newTestTunnelServer(t, svc, "idem-srv", false)
	prev, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(prev.Plan.Changes) != 1 {
		t.Fatalf("expected 1 change, got %d", len(prev.Plan.Changes))
	}
	ch := prev.Plan.Changes[0]
	if _, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID); err != nil {
		t.Fatalf("first ApplyPendingPlan: %v", err)
	}
	// 再次对同一 Change 调用 ApplyChange，由于当前 applied 已等于 After，必须幂等返回 nil。
	if err := svc.ApplyChange(ctx, ch); err != nil {
		t.Fatalf("expected second ApplyChange to be idempotent, got err=%v", err)
	}
	_ = reconcile.OpUpdate
	_ = frpengine.ServerStateStopped
}

func findMigrationDownCount(t *testing.T, prefix string) int {
	t.Helper()
	items := core.AppMigrations.Items()
	for i, item := range items {
		if strings.HasPrefix(item.File, prefix) {
			return len(items) - i
		}
	}
	t.Fatalf("migration %q not found", prefix)
	return 0
}

// TestMigrationFRPPendingChangesRuntimeZeroPending 验证从旧版本升级执行 frp 待发布变更迁移后，
// 含各类可选字段、非规范化空格、密钥、证书、fallback_to 与 owned 代理的存量配置在运行期均产生 0 条待发布变更，
// 且全量预览为 noop，down 再 up 后仍然幂等保持 0 条待发布变更。
func TestMigrationFRPPendingChangesRuntimeZeroPending(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	app := env.app
	runner := core.NewMigrationsRunner(app, core.AppMigrations)
	downCount := findMigrationDownCount(t, "1700000021_")
	if _, err := runner.Down(downCount); err != nil {
		t.Fatalf("migration down: %v", err)
	}

	srvCol, err := app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		t.Fatal(err)
	}
	pxyCol, err := app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		t.Fatal(err)
	}
	visCol, err := app.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
	if err != nil {
		t.Fatal(err)
	}

	s1 := core.NewRecord(srvCol)
	s1.Set("name", " legacy-a ")
	s1.Set("server_addr", " frps.example.com ")
	s1.Set("server_port", 7001)
	s1.Set("user", " u1 ")
	s1.Set("auth_method", "token")
	s1.Set("auth_secret", "sec_aaaaaaaaaaaaaaa")
	s1.Set("auth_config", `{"additional_scopes":["HeartBeats"],"x":1.5}`)
	s1.Set("transport", `{"protocol":" WSS ","tcp_mux":false,"pool_count":3,"tls":{"enable":true,"server_name":" frps.example.com "}}`)
	s1.Set("log_config", `{"level":"","max_days":0}`)
	s1.Set("metadatas", `{"k":"v"}`)
	s1.Set("tls_client_key", "sec_bbbbbbbbbbbbbbb")
	s1.Set("tls_client_cert", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
	s1.Set("tls_trusted_ca", "  -----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n\n")
	s1.Set("tls_insecure_skip_verify", false)
	s1.Set("description", "  desc  ")
	s1.Set("enabled", true)
	s1.Set("auto_start", true)
	if err := app.Save(s1); err != nil {
		t.Fatalf("save legacy s1: %v", err)
	}

	s2 := core.NewRecord(srvCol)
	s2.Set("name", "legacy-b")
	s2.Set("server_addr", "198.51.100.20")
	s2.Set("server_port", 7000)
	s2.Set("auth_method", "none")
	s2.Set("enabled", false)
	if err := app.Save(s2); err != nil {
		t.Fatalf("save legacy s2: %v", err)
	}

	p1 := core.NewRecord(pxyCol)
	p1.Set("server", s1.Id)
	p1.Set("name", "web")
	p1.Set("proxy_type", "http")
	p1.Set("local_ip", " 192.168.1.10 ")
	p1.Set("local_port", 80)
	p1.Set("custom_domains", `["a.example.com","B.example.com"]`)
	p1.Set("plugin", `{"type":"https2http","crtPath":"-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----","n":2}`)
	p1.Set("health_check", `{"type":"tcp","interval_seconds":10}`)
	p1.Set("options", `{"bandwidth_limit":"1MB"}`)
	p1.Set("transport", `{"use_encryption":true}`)
	p1.Set("http_password", "sec_ccccccccccccccc")
	p1.Set("allow_users", `["*"]`)
	p1.Set("enabled", true)
	if err := app.Save(p1); err != nil {
		t.Fatalf("save legacy p1: %v", err)
	}

	p2 := core.NewRecord(pxyCol)
	p2.Set("server", s1.Id)
	p2.Set("name", "owned-x")
	p2.Set("proxy_type", "tcp")
	p2.Set("local_ip", "127.0.0.1")
	p2.Set("local_port", 443)
	p2.Set("remote_port", 0)
	p2.Set("owned_by", "exposure:abc")
	p2.Set("enabled", false)
	if err := app.Save(p2); err != nil {
		t.Fatalf("save legacy p2: %v", err)
	}

	p3 := core.NewRecord(pxyCol)
	p3.Set("server", s2.Id)
	p3.Set("name", "ssh")
	p3.Set("proxy_type", "stcp")
	p3.Set("local_ip", "192.168.1.11")
	p3.Set("local_port", 22)
	p3.Set("secret_key", " sec_ddddddddddddddd ")
	p3.Set("enabled", true)
	if err := app.Save(p3); err != nil {
		t.Fatalf("save legacy p3: %v", err)
	}

	v1 := core.NewRecord(visCol)
	v1.Set("server", s1.Id)
	v1.Set("name", "vis-a")
	v1.Set("visitor_type", "xtcp")
	v1.Set("server_name", " remote ")
	v1.Set("bind_addr", "127.0.0.1")
	v1.Set("bind_port", 6000)
	v1.Set("keep_tunnel_open", true)
	v1.Set("transport", `{"use_compression":true}`)
	v1.Set("enabled", true)
	if err := app.Save(v1); err != nil {
		t.Fatalf("save legacy v1: %v", err)
	}

	v2 := core.NewRecord(visCol)
	v2.Set("server", s1.Id)
	v2.Set("name", "vis-b")
	v2.Set("visitor_type", "stcp")
	v2.Set("server_name", "remote2")
	v2.Set("bind_addr", "127.0.0.1")
	v2.Set("bind_port", 6001)
	v2.Set("fallback_to", v1.Id)
	v2.Set("fallback_timeout_ms", 500)
	v2.Set("enabled", true)
	if err := app.Save(v2); err != nil {
		t.Fatalf("save legacy v2: %v", err)
	}

	if _, err := runner.Up(); err != nil {
		t.Fatalf("migration up: %v", err)
	}

	svc := setupLoopbackTunnelService(t, env, nil)
	assertZeroPending := func(phase string) {
		t.Helper()
		servers, err := svc.ListServers(ctx)
		if err != nil {
			t.Fatalf("%s ListServers: %v", phase, err)
		}
		for _, s := range servers {
			if s.PendingChangesCount != 0 || s.PendingAction != "" {
				t.Fatalf("%s expected 0 pending for server %q, got count=%d action=%q", phase, s.Name, s.PendingChangesCount, s.PendingAction)
			}
		}
		prev, err := svc.PreviewPendingChanges(ctx, "admin", "")
		if err != nil {
			t.Fatalf("%s PreviewPendingChanges: %v", phase, err)
		}
		if !prev.Noop || prev.HasChanges {
			t.Fatalf("%s expected noop preview, got noop=%v has_changes=%v servers=%+v", phase, prev.Noop, prev.HasChanges, prev.Servers)
		}
	}

	assertZeroPending("after-up")

	// down 再 up 一次，验证回退与重跑迁移均幂等且无待发布漂移。
	if _, err := runner.Down(downCount); err != nil {
		t.Fatalf("migration second down: %v", err)
	}
	if _, err := runner.Up(); err != nil {
		t.Fatalf("migration second up: %v", err)
	}
	assertZeroPending("after-down-up")
}

// TestManualApplyDetectsDriftBetweenPrecheckAndServerLock 验证预检通过后、进入持锁 Apply 前数据库被修改时，
// 持锁后的二次指纹校验能检测到漂移并返回 ErrPlanDrifted。
func TestManualApplyDetectsDriftBetweenPrecheckAndServerLock(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srv := newTestTunnelServer(t, svc, "drift-in-lock", false)
	publishTunnelChanges(t, svc, srv.ID)

	en := false
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name: "drift-in-lock", ServerAddr: "127.0.0.1", ServerPort: 7000, AuthMethod: "none", Description: "v2", Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	prev, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
	if err != nil {
		t.Fatal(err)
	}

	// 在 ApplyPendingPlan 预检之后、applyManualServerUpsert 获取 serverLock 之前直接篡改期望列。
	svc.SetBeforeManualApplyLockHookForTest(func(serverID string) {
		if serverID != srv.ID {
			return
		}
		_, _ = env.app.DB().NewQuery("UPDATE " + collections.CollectionFRPServers + " SET description = 'v3-after-precheck' WHERE id = {:id}").
			Bind(dbx.Params{"id": srv.ID}).Execute()
	})
	defer svc.SetBeforeManualApplyLockHookForTest(nil)

	_, err = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID)
	if !errors.Is(err, tunnel.ErrPlanDrifted) {
		t.Fatalf("expected ErrPlanDrifted from in-lock fingerprint recheck, got: %v", err)
	}
}

// TestMultiServerRevertRestoresRunningEngineAfterConfigChanged 验证多服务器计划中第一台服务器的运行中引擎
// 已完成热加载上线新代理后，第二台服务器失败触发逆序回滚时，第一台服务器的运行中引擎会被真正恢复到变更前状态。
func TestMultiServerRevertRestoresRunningEngineAfterConfigChanged(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	port, _ := startLocalFRPS(t, "127.0.0.1", "revert-engine-tok")

	svc := setupLoopbackTunnelService(t, env, nil)
	tokID := env.createFRPSecret(t, "rev-eng-tok", "revert-engine-tok")
	en := true
	dis := false
	tlsOff := false

	// 创建两台服务器，并选择 ID 字典序更小的一台作为先执行的运行中服务器（Plan 步骤按服务器 ID 升序执行）。
	rawA, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "rev-eng-a", ServerAddr: "127.0.0.1", ServerPort: port, AuthMethod: "token", AuthSecret: tokID,
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &dis,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawB, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "rev-eng-b", ServerAddr: "127.0.0.1", ServerPort: port, AuthMethod: "token", AuthSecret: tokID,
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &dis,
	})
	if err != nil {
		t.Fatal(err)
	}
	firstSrv, secondSrv := rawA, rawB
	if rawA.ID > rawB.ID {
		firstSrv, secondSrv = rawB, rawA
	}
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", firstSrv.ID, tunnel.ServerInput{
		Name: firstSrv.Name, ServerAddr: "127.0.0.1", ServerPort: port, AuthMethod: "token", AuthSecret: tokID,
		Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", firstSrv.ID, tunnel.ProxyInput{
		Name: "keep-p1", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 14101, RemotePort: 24101, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, "")

	if _, err := svc.StartServer(ctx, "admin", "127.0.0.1", firstSrv.ID); err != nil {
		t.Fatalf("StartServer firstSrv: %v", err)
	}
	waitProxyOnlineState(t, svc, firstSrv.ID, "keep-p1", true, 5*time.Second)

	// 向 firstSrv 新增代理 temp-p2，并编辑 secondSrv 描述。
	if _, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", firstSrv.ID, tunnel.ProxyInput{
		Name: "temp-p2", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 14102, RemotePort: 24102, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", secondSrv.ID, tunnel.ServerInput{
		Name: secondSrv.Name, ServerAddr: "127.0.0.1", ServerPort: port, AuthMethod: "token", AuthSecret: tokID,
		Description: "trigger-second-step",
		Transport:   frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &dis,
	}); err != nil {
		t.Fatal(err)
	}
	prev, err := svc.PreviewPendingChanges(ctx, "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(prev.Plan.Changes) != 2 {
		t.Fatalf("expected 2 changes in multi-server plan, got %d", len(prev.Plan.Changes))
	}

	// 当执行到第二台服务器时，先确认第一台服务器的引擎已真实上线 temp-p2，再注入失败触发逆序回滚。
	svc.SetBeforeManualApplyReloadHookForTest(func(serverID string) error {
		if serverID == secondSrv.ID {
			waitProxyOnlineState(t, svc, firstSrv.ID, "temp-p2", true, 5*time.Second)
			return errors.New("injected second server failure after first server engine changed")
		}
		return nil
	})
	defer svc.SetBeforeManualApplyReloadHookForTest(nil)

	if _, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID); err == nil {
		t.Fatal("expected multi-server apply to fail on second server")
	}

	// 回滚完成后，运行中的第一台服务器必须下线 temp-p2 且保持 keep-p1 在线。
	waitProxyOnlineState(t, svc, firstSrv.ID, "temp-p2", false, 5*time.Second)
	waitProxyOnlineState(t, svc, firstSrv.ID, "keep-p1", true, 5*time.Second)
}

// TestManualApplyDetectsPendingDeleteDriftInFingerprint 验证仅发生 pending_delete 标记切换时
// （未修改其他任何字段），指纹校验也能准确识别漂移并拒绝应用过期计划。
func TestManualApplyDetectsPendingDeleteDriftInFingerprint(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srv := newTestTunnelServer(t, svc, "pd-fp-srv", false)
	en := true
	p1, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "p1", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 14201, RemotePort: 24201, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "p2", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 14202, RemotePort: 24202, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv.ID)

	if _, err := svc.UpdateProxy(ctx, "admin", "127.0.0.1", p1.ID, tunnel.ProxyInput{
		Name: "p1", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 14211, RemotePort: 24201, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	prev, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
	if err != nil {
		t.Fatal(err)
	}

	// 预览后仅将 p2 标记为待删除，未改动 p2 的其他任何字段。
	if err := svc.DeleteProxy(ctx, "admin", "127.0.0.1", p2.ID); err != nil {
		t.Fatal(err)
	}
	_, err = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID)
	if !errors.Is(err, tunnel.ErrPlanDrifted) {
		t.Fatalf("expected ErrPlanDrifted when pending_delete flipped after preview, got: %v", err)
	}
}

// TestRollbackRejectsOwnedProxyNameConflictWithDisjointDomains 验证快照回滚时即使域名完全不冲突，
// 只要手动代理与现有 owned 代理同名也必须返回 ErrOwnerConflict。
func TestRollbackRejectsOwnedProxyNameConflictWithDisjointDomains(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srv := newTestTunnelServer(t, svc, "rb-owned-name", false)
	en := true
	p, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "shared-web", ProxyType: "http", LocalIP: "127.0.0.1", LocalPort: 8080, CustomDomains: []string{"manual-only.example.com"}, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	apply1 := publishTunnelChanges(t, svc, srv.ID)
	snapWithManual := apply1.SnapshotIDs[srv.ID]

	if err := svc.DeleteProxy(ctx, "admin", "127.0.0.1", p.ID); err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv.ID)

	// 创建同名但域名完全不相交的 owned 代理。
	if _, err := svc.UpsertOwnedProxy(ctx, "exposure:name-only", srv.ID, tunnel.OwnedProxySpec{
		Name: "shared-web", ProxyType: "http", LocalIP: "127.0.0.1", LocalPort: 8081, CustomDomains: []string{"owned-disjoint.example.com"}, Enabled: true,
	}); err != nil {
		t.Fatalf("UpsertOwnedProxy: %v", err)
	}

	_, err = svc.RollbackServerFromSnapshot(ctx, "admin", "127.0.0.1", srv.ID, snapWithManual)
	if !errors.Is(err, tunnel.ErrOwnerConflict) {
		t.Fatalf("expected ErrOwnerConflict on rollback with same-name owned proxy and disjoint domains, got: %v", err)
	}
}

// TestSecretReferencedOnlyByAppliedBlocksDeletion 验证当服务器、代理、访问者均在期望列更换了新密钥但尚未发布时，
// 仍被 applied 引用的旧密钥均会被引用检查拦截、禁止从密钥库删除。
func TestSecretReferencedOnlyByAppliedBlocksDeletion(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)
	env.secretSvc.RegisterRefChecker(svc.FindSecretReferences)

	_, keyPEM1 := generateTestSelfSignedCertAndKey(t)
	_, keyPEM2 := generateTestSelfSignedCertAndKey(t)
	secAuthOld := env.createFRPSecret(t, "ap-auth-old", "tok-auth-old")
	secAuthNew := env.createFRPSecret(t, "ap-auth-new", "tok-auth-new")
	secTLSOld := env.createFRPSecret(t, "ap-tls-old", keyPEM1)
	secTLSNew := env.createFRPSecret(t, "ap-tls-new", keyPEM2)
	secPxyOld := env.createFRPSecret(t, "ap-pxy-old", "pxy-sk-old")
	secPxyNew := env.createFRPSecret(t, "ap-pxy-new", "pxy-sk-new")
	secVisOld := env.createFRPSecret(t, "ap-vis-old", "vis-sk-old")
	secVisNew := env.createFRPSecret(t, "ap-vis-new", "vis-sk-new")

	en := false
	enTrue := true
	srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "ap-secret-srv", ServerAddr: "198.51.100.40", ServerPort: 7000,
		AuthMethod: "token", AuthSecret: secAuthOld, TLSClientKey: secTLSOld, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	pxy, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "stcp-p", ProxyType: "stcp", LocalIP: "127.0.0.1", LocalPort: 22, SecretKey: secPxyOld, Enabled: &enTrue,
	})
	if err != nil {
		t.Fatal(err)
	}
	vis, err := svc.CreateVisitor(ctx, "admin", "127.0.0.1", srv.ID, tunnel.VisitorInput{
		Name: "stcp-v", VisitorType: "stcp", ServerName: "remote-stcp", BindAddr: "127.0.0.1", BindPort: 27100, SecretKey: secVisOld, Enabled: &enTrue,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv.ID)

	// 期望列全部切换为新密钥，但不发布：旧密钥仅存在于 applied JSON。
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name: "ap-secret-srv", ServerAddr: "198.51.100.40", ServerPort: 7000,
		AuthMethod: "token", AuthSecret: secAuthNew, TLSClientKey: secTLSNew, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateProxy(ctx, "admin", "127.0.0.1", pxy.ID, tunnel.ProxyInput{
		Name: "stcp-p", ProxyType: "stcp", LocalIP: "127.0.0.1", LocalPort: 22, SecretKey: secPxyNew, Enabled: &enTrue,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateVisitor(ctx, "admin", "127.0.0.1", vis.ID, tunnel.VisitorInput{
		Name: "stcp-v", VisitorType: "stcp", ServerName: "remote-stcp", BindAddr: "127.0.0.1", BindPort: 27100, SecretKey: secVisNew, Enabled: &enTrue,
	}); err != nil {
		t.Fatal(err)
	}

	for name, secID := range map[string]string{
		"server.auth_secret":    secAuthOld,
		"server.tls_client_key": secTLSOld,
		"proxy.secret_key":      secPxyOld,
		"visitor.secret_key":    secVisOld,
	} {
		if err := env.secretSvc.Delete(ctx, "admin", "127.0.0.1", secID); !errors.Is(err, secret.ErrInUse) {
			t.Fatalf("expected secret %s (%s) referenced only by applied to return ErrInUse on Delete, got: %v", name, secID, err)
		}
	}
}

// TestFullPreviewReportsPerServerValidationErrorWithoutBlockingOthers 验证全量预览中若一台服务器校验失败，
// 仅该服务器携带 ValidationError 且不加入执行计划，其余合法服务器仍可正常预览并应用。
func TestFullPreviewReportsPerServerValidationErrorWithoutBlockingOthers(t *testing.T) {
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srvBad := newTestTunnelServer(t, svc, "preview-bad", false)
	srvGood := newTestTunnelServer(t, svc, "preview-good", false)
	publishTunnelChanges(t, svc, srvBad.ID)

	// 标记 srvBad 待删除，同时注册外部引用阻断删除，使 srvBad 校验失败；srvGood 仍为合法待发布新建。
	if err := svc.DeleteServer(ctx, "admin", "127.0.0.1", srvBad.ID); err != nil {
		t.Fatal(err)
	}
	svc.RegisterServerRefChecker(func(_ context.Context, serverID string) ([]string, error) {
		if serverID == srvBad.ID {
			return []string{"exposure:still-bound"}, nil
		}
		return nil, nil
	})

	prev, err := svc.PreviewPendingChanges(ctx, "admin", "")
	if err != nil {
		t.Fatalf("full preview should not fail completely when one server has validation error: %v", err)
	}
	if prev.Noop || !prev.HasChanges {
		t.Fatalf("expected valid server previewable in full preview, got noop=%v has_changes=%v", prev.Noop, prev.HasChanges)
	}
	if len(prev.Plan.Changes) != 1 || prev.Plan.Changes[0].Target != "frp_server:"+srvGood.ID {
		t.Fatalf("expected plan to contain only srvGood, got %+v", prev.Plan.Changes)
	}
	var badPrev, goodPrev *tunnel.ServerPlanPreview
	for i := range prev.Servers {
		switch prev.Servers[i].ServerID {
		case srvBad.ID:
			badPrev = &prev.Servers[i]
		case srvGood.ID:
			goodPrev = &prev.Servers[i]
		}
	}
	if badPrev == nil || !strings.Contains(badPrev.ValidationError, "exposure:still-bound") {
		t.Fatalf("expected bad server preview with ValidationError, got %+v", badPrev)
	}
	if goodPrev == nil || goodPrev.ValidationError != "" || len(goodPrev.Items) == 0 {
		t.Fatalf("expected good server preview clean with items, got %+v", goodPrev)
	}

	// 应用该计划应只发布 srvGood，不触碰 srvBad。
	resp, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID)
	if err != nil || !resp.Success || resp.ServersApplied != 1 {
		t.Fatalf("ApplyPendingPlan for valid subset failed: resp=%+v err=%v", resp, err)
	}
	gotGood, err := svc.GetServer(ctx, srvGood.ID)
	if err != nil || !gotGood.Published {
		t.Fatalf("expected srvGood published, got %+v err=%v", gotGood, err)
	}
}
