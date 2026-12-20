package tunnel_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestHandleApplyPlanReturnsStructuredResultOnFailure 验证应用计划失败时 HTTP 响应保留脱敏后的结构化执行结果（result/steps/manual_actions）。
func TestHandleApplyPlanReturnsStructuredResultOnFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	setupTok, _, setupTokErr := env.authSvc.EnsureSetupToken(context.Background(), t.TempDir(), "127.0.0.1:8787", slog.New(slog.DiscardHandler))
	if setupTokErr != nil {
		t.Fatalf("EnsureSetupToken: %v", setupTokErr)
	}
	adminRes, _, err := env.authSvc.Setup(ctx, "127.0.0.1", auth.SetupInput{
		Token:    setupTok,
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

	const (
		applySecretPass  = "ApplySuperSecretPass987"
		revertSecretPass = "RevertSuperSecretPass654"
		pemSecretBody    = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCsecretKeyBody"
	)
	svc.SetBeforeManualApplyReloadHookForTest(func(serverID string) error {
		if serverID == srv.ID {
			return errors.New("reload failed against https://ops:" + applySecretPass + "@198.51.100.99:8443/api with key -----BEGIN PRIVATE KEY-----\n" + pemSecretBody + "\n-----END PRIVATE KEY-----")
		}
		return nil
	})
	defer svc.SetBeforeManualApplyReloadHookForTest(nil)
	svc.SetBeforeManualRevertHookForTest(func(serverID string) error {
		if serverID == srv.ID {
			return errors.New("revert failed against https://ops:" + revertSecretPass + "@198.51.100.99:8443/revert with key -----BEGIN PRIVATE KEY-----\n" + pemSecretBody + "\n-----END PRIVATE KEY-----")
		}
		return nil
	})
	defer svc.SetBeforeManualRevertHookForTest(nil)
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
	rawBody := rec.Body.String()
	for _, sentinel := range []string{applySecretPass, revertSecretPass, pemSecretBody} {
		if strings.Contains(rawBody, sentinel) {
			t.Fatalf("HTTP 500 structured apply failure leaked secret sentinel %q: body=%s", sentinel, rawBody)
		}
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response JSON: %v (raw=%s)", err, rawBody)
	}
	resMap, ok := body["result"].(map[string]any)
	if !ok || resMap == nil {
		t.Fatalf("expected structured result object in HTTP 500 response, got body=%s", rawBody)
	}
	steps, ok := resMap["steps"].([]any)
	if !ok || len(steps) != 1 {
		t.Fatalf("expected 1 structured step in HTTP 500 result, got %#v", resMap["steps"])
	}
	step0, _ := steps[0].(map[string]any)
	stepErr, _ := step0["error"].(string)
	rollbackErr, _ := step0["rollback_error"].(string)
	if stepErr == "" || !strings.Contains(stepErr, "«redacted:") {
		t.Fatalf("expected redacted non-empty steps[0].error, got %q", stepErr)
	}
	if rollbackErr == "" || !strings.Contains(rollbackErr, "«redacted:") {
		t.Fatalf("expected redacted non-empty steps[0].rollback_error, got %q", rollbackErr)
	}
	manualActions, ok := body["manual_actions"].([]any)
	if !ok || len(manualActions) == 0 {
		t.Fatalf("expected non-empty manual_actions in HTTP 500 response, got %#v", body["manual_actions"])
	}
	ma0, _ := manualActions[0].(map[string]any)
	maReason, _ := ma0["reason"].(string)
	if maReason == "" || !strings.Contains(maReason, "«redacted:") {
		t.Fatalf("expected redacted non-empty manual_actions[0].reason, got %q", maReason)
	}
}

// TestCorruptAppliedJSONIsRejectedEverywhere 验证 applied 字段 JSON 损坏时绝不当作「从未发布」放行：
// 密钥引用检查、Agent 引用检查、放弃待发布变更、已发布视图查询均必须显式报错拒绝。
func TestCorruptAppliedJSONIsRejectedEverywhere(t *testing.T) {
	t.Parallel()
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
	// 3. 已发布视图读取、状态列表与 MCP 只读状态均必须报错。
	if _, err := svc.GetPublishedServer(ctx, srv.ID); err == nil {
		t.Fatal("expected GetPublishedServer to return error on corrupt applied JSON, got nil")
	}
	if _, err := svc.ListServerStatuses(ctx); err == nil {
		t.Fatal("expected ListServerStatuses to return error on corrupt applied JSON, got nil")
	}
	if _, err := svc.ListTunnelStatusStored(ctx); err == nil {
		t.Fatal("expected ListTunnelStatusStored to return error on corrupt applied JSON, got nil")
	}
}

// TestDiscardPendingChangesIsAtomicAcrossServers 验证全量放弃在多服务器间保持原子性：
// 当第二台服务器不可放弃时，第一台服务器的待发布变更也不得被提前提交删除或还原。
func TestDiscardPendingChangesIsAtomicAcrossServers(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	dedupResp, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prevDedup.PlanID)
	if err == nil {
		t.Fatal("expected multi-server apply to fail on srv2")
	}
	if dedupResp != nil {
		if leftover, exists := dedupResp.SnapshotIDs[srv1.ID]; exists {
			t.Fatalf("expected rolled-back server %s removed from failed apply SnapshotIDs even when snapshot was deduplicated, got %q", srv1.ID, leftover)
		}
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

// TestDiscardPendingChangesHandlesServerNameSwapReuseAndSingleScopeConflict 验证放弃待发布变更的服务器级名称恢复：
//  1. 全局放弃支持两台已发布服务器草稿互换名称（两阶段改名，不报 500 唯一约束冲突）；
//  2. 全局放弃支持已发布服务器改名后新建的未发布服务器占用原名（先删未发布服务器再恢复）；
//  3. 单服务器放弃遇范围外另一台草稿服务器占用原名时返回 ErrConflict（HTTP 409）。
func TestDiscardPendingChangesHandlesServerNameSwapReuseAndSingleScopeConflict(t *testing.T) {
	t.Parallel()
	t.Run("global_discard_handles_server_name_swap", func(t *testing.T) {
		ctx := context.Background()
		env := setupTunnelTestEnv(t)
		svc := setupLoopbackTunnelService(t, env, nil)

		srv1 := newTestTunnelServer(t, svc, "alpha-srv", false)
		srv2 := newTestTunnelServer(t, svc, "beta-srv", false)
		publishTunnelChanges(t, svc, "")

		// 在草稿中互换两台已发布服务器的名称。
		if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv1.ID, tunnel.ServerInput{
			Name: "tmp-swap-srv", ServerAddr: "127.0.0.1", ServerPort: 7000, AuthMethod: "none",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv2.ID, tunnel.ServerInput{
			Name: "alpha-srv", ServerAddr: "127.0.0.1", ServerPort: 7000, AuthMethod: "none",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv1.ID, tunnel.ServerInput{
			Name: "beta-srv", ServerAddr: "127.0.0.1", ServerPort: 7000, AuthMethod: "none",
		}); err != nil {
			t.Fatal(err)
		}

		if _, err := svc.DiscardPendingChanges(ctx, "admin", "127.0.0.1", ""); err != nil {
			t.Fatalf("DiscardPendingChanges (server name swap): %v", err)
		}
		got1, err := svc.GetServer(ctx, srv1.ID)
		if err != nil {
			t.Fatal(err)
		}
		got2, err := svc.GetServer(ctx, srv2.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got1.Name != "alpha-srv" || got2.Name != "beta-srv" {
			t.Fatalf("expected original names restored (alpha-srv, beta-srv), got (%q, %q)", got1.Name, got2.Name)
		}
	})

	t.Run("global_discard_deletes_unpublished_reusing_original_name_first", func(t *testing.T) {
		ctx := context.Background()
		env := setupTunnelTestEnv(t)
		svc := setupLoopbackTunnelService(t, env, nil)

		// 准备两台候选服务器，保留 ID 较小者作为已发布服务器、较大者作为未发布草稿，
		// 确定性地满足 draftSrv.ID > pubSrv.ID，稳定覆盖未先删除未发布服务器时触发唯一索引冲突的顺序。
		candA := newTestTunnelServer(t, svc, "reuse-a", false)
		candB := newTestTunnelServer(t, svc, "reuse-b", false)
		pubSrv := candA
		draftSrv := candB
		if candB.ID < candA.ID {
			pubSrv = candB
			draftSrv = candA
		}
		if !(draftSrv.ID > pubSrv.ID) {
			t.Fatalf("expected distinct ordered server IDs, got pubSrv=%q draftSrv=%q", pubSrv.ID, draftSrv.ID)
		}
		// 仅按单服务器 scope 发布较小 ID，保持较大 ID 处于未发布草稿态。
		publishTunnelChanges(t, svc, pubSrv.ID)

		origName := pubSrv.Name
		if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", pubSrv.ID, tunnel.ServerInput{
			Name: origName + "-renamed", ServerAddr: "127.0.0.1", ServerPort: 7000, AuthMethod: "none",
		}); err != nil {
			t.Fatal(err)
		}

		// 让已保留的较大 ID 未发布草稿占用 origName，不再依赖有限次数随机重抽。
		if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", draftSrv.ID, tunnel.ServerInput{
			Name: origName, ServerAddr: "127.0.0.1", ServerPort: 7000, AuthMethod: "none",
		}); err != nil {
			t.Fatal(err)
		}

		if _, err := svc.DiscardPendingChanges(ctx, "admin", "127.0.0.1", ""); err != nil {
			t.Fatalf("DiscardPendingChanges (unpublished reusing original name): %v", err)
		}
		gotPub, err := svc.GetServer(ctx, pubSrv.ID)
		if err != nil {
			t.Fatal(err)
		}
		if gotPub.Name != origName {
			t.Fatalf("expected published server name restored to %q, got %q", origName, gotPub.Name)
		}
		if _, err := svc.GetServer(ctx, draftSrv.ID); !errors.Is(err, tunnel.ErrNotFound) {
			t.Fatalf("expected unpublished draft server deleted, got err=%v", err)
		}
	})

	t.Run("single_server_discard_out_of_scope_name_conflict_returns_conflict", func(t *testing.T) {
		ctx := context.Background()
		env := setupTunnelTestEnv(t)
		svc := setupLoopbackTunnelService(t, env, nil)

		pubSrv := newTestTunnelServer(t, svc, "single-orig", false)
		publishTunnelChanges(t, svc, pubSrv.ID)

		if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", pubSrv.ID, tunnel.ServerInput{
			Name: "single-renamed", ServerAddr: "127.0.0.1", ServerPort: 7000, AuthMethod: "none",
		}); err != nil {
			t.Fatal(err)
		}
		_ = newTestTunnelServer(t, svc, "single-orig", false)

		_, err := svc.DiscardPendingChanges(ctx, "admin", "127.0.0.1", pubSrv.ID)
		if !errors.Is(err, tunnel.ErrConflict) {
			t.Fatalf("expected ErrConflict (HTTP 409) when single-server discard name is occupied outside scope, got: %v", err)
		}
	})
}

// TestRevertClearsNewlyResolvedIPsAndTUNExcludeWhenPrevEmpty 验证回滚前服务器 resolved_ips 为空、
// 本步解析写入新 IP 与 mihomo TUN 排除条目后因后续步骤失败触发回滚时，新写入的 resolved_ips 与 TUN 排除条目均被清空。
func TestRevertClearsNewlyResolvedIPsAndTUNExcludeWhenPrevEmpty(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	inst, _ := env.createMihomoInstance(t, "tun-revert-mihomo", true, false)

	// 让 env.tunnelSvc 使用可动态切换的 DNS 映射（初始返回空，Apply 阶段返回新公网 IP）。
	svc := env.tunnelSvc
	env.dnsMu.Lock()
	env.dnsMap["revert-tun.example.test"] = []netip.Addr{}
	env.dnsMu.Unlock()

	en := true
	tlsOff := false
	sA, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "tun-rev-a", ServerAddr: "revert-tun.example.test", ServerPort: 7000, AuthMethod: "none",
		Enabled: &en, Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sB, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "tun-rev-b", ServerAddr: "198.51.100.88", ServerPort: 7001, AuthMethod: "none",
		Enabled: &en, Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// 确保 step 0 为要验证回滚的服务器，step 1 为触发失败的服务器（Preview 按 server ID 升序编排步骤）。
	firstSrv, secondSrv := sA, sB
	if sB.ID < sA.ID {
		firstSrv, secondSrv = sB, sA
		if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", firstSrv.ID, tunnel.ServerInput{
			Name: firstSrv.Name, ServerAddr: "revert-tun.example.test", ServerPort: 7000, AuthMethod: "none",
			Enabled: &en, Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", secondSrv.ID, tunnel.ServerInput{
			Name: secondSrv.Name, ServerAddr: "198.51.100.88", ServerPort: 7001, AuthMethod: "none",
			Enabled: &en, Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 先将 firstSrv 发布为已启用但 resolved_ips 为空的状态（模拟首次发布时 DNS 暂未解析出 IP）。
	env.dnsMu.Lock()
	env.dnsErrs["revert-tun.example.test"] = errors.New("temporary dns miss")
	env.dnsMu.Unlock()
	publishTunnelChanges(t, svc, firstSrv.ID)

	recBefore, err := env.app.FindRecordById(collections.CollectionFRPServers, firstSrv.ID)
	if err != nil {
		t.Fatal(err)
	}
	var beforeIPs []string
	_ = recBefore.UnmarshalJSONField("resolved_ips", &beforeIPs)
	if len(beforeIPs) != 0 {
		t.Fatalf("expected empty resolved_ips before second apply, got %v", beforeIPs)
	}

	// 现在让 DNS 解析返回 198.51.100.77，并对 firstSrv 做一项普通修改 + secondSrv 待新建，生成双步 Plan。
	env.dnsMu.Lock()
	delete(env.dnsErrs, "revert-tun.example.test")
	env.dnsMap["revert-tun.example.test"] = []netip.Addr{netip.MustParseAddr("198.51.100.77")}
	env.dnsMu.Unlock()

	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", firstSrv.ID, tunnel.ServerInput{
		Name: firstSrv.Name, ServerAddr: "revert-tun.example.test", ServerPort: 7002, AuthMethod: "none",
		Enabled: &en, Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
	}); err != nil {
		t.Fatal(err)
	}

	prev, err := svc.PreviewPendingChanges(ctx, "admin", "")
	if err != nil {
		t.Fatalf("PreviewPendingChanges: %v", err)
	}
	if len(prev.Servers) != 2 {
		t.Fatalf("expected 2 servers in plan, got %d", len(prev.Servers))
	}

	// step 0（firstSrv）成功解析并写入 198.51.100.77 + TUN 排除；step 1（secondSrv）热加载失败触发逆序回滚。
	svc.SetBeforeManualApplyReloadHookForTest(func(sid string) error {
		if sid == secondSrv.ID {
			return errors.New("simulated step 2 failure forcing revert of step 1")
		}
		return nil
	})
	defer svc.SetBeforeManualApplyReloadHookForTest(nil)

	if _, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID); err == nil {
		t.Fatal("expected multi-server ApplyPendingPlan to fail on step 2 and revert step 1")
	}

	recAfter, err := env.app.FindRecordById(collections.CollectionFRPServers, firstSrv.ID)
	if err != nil {
		t.Fatal(err)
	}
	var afterIPs []string
	_ = recAfter.UnmarshalJSONField("resolved_ips", &afterIPs)
	if len(afterIPs) != 0 {
		t.Fatalf("revert left newly resolved IPs behind when prevResolvedIPs was empty: got %v", afterIPs)
	}

	entries, err := env.managedSvc.ListEntries(ctx, inst.ID)
	if err != nil {
		t.Fatalf("ListEntries: %v", err)
	}
	ownerKey := "frp_server:" + firstSrv.ID
	for _, ent := range entries {
		if ent.OwnedBy == ownerKey {
			t.Fatalf("revert left stale TUN exclude entry %+v behind when prevResolvedIPs was empty", ent)
		}
	}
}

// TestRollbackServerFromSnapshotRejectsCrossServerDesiredVisitorPortConflict 验证快照回滚与手动编辑一致，
// 会拦截与另一台服务器上未发布草稿访问者的本地监听端口冲突。
func TestRollbackServerFromSnapshotRejectsCrossServerDesiredVisitorPortConflict(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srv1 := newTestTunnelServer(t, svc, "rb-vis-s1", false)
	sk1 := env.createFRPSecret(t, "rb-vis-sk1", "secret-key-1")
	sk2 := env.createFRPSecret(t, "rb-vis-sk2", "secret-key-2")
	en := true
	v1, err := svc.CreateVisitor(ctx, "admin", "127.0.0.1", srv1.ID, tunnel.VisitorInput{
		Name: "vis-1", VisitorType: "stcp", ServerName: "remote-1",
		BindAddr: "127.0.0.1", BindPort: 17100, SecretKey: sk1, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv1.ID)

	snaps, err := svc.ListServerSnapshots(ctx, srv1.ID)
	if err != nil || len(snaps) == 0 {
		t.Fatalf("ListServerSnapshots: snaps=%d err=%v", len(snaps), err)
	}
	snapWithPort17100 := snaps[0].ID

	// 修改 srv1 上 v1 的端口到 17101 并发布，释放 17100。
	if _, err := svc.UpdateVisitor(ctx, "admin", "127.0.0.1", v1.ID, tunnel.VisitorInput{
		Name: "vis-1", VisitorType: "stcp", ServerName: "remote-1",
		BindAddr: "127.0.0.1", BindPort: 17101, SecretKey: sk1, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv1.ID)

	// 在另一台服务器 srv2 上创建未发布草稿访问者占用 17100。
	srv2 := newTestTunnelServer(t, svc, "rb-vis-s2", false)
	if _, err := svc.CreateVisitor(ctx, "admin", "127.0.0.1", srv2.ID, tunnel.VisitorInput{
		Name: "vis-2-draft", VisitorType: "stcp", ServerName: "remote-2",
		BindAddr: "127.0.0.1", BindPort: 17100, SecretKey: sk2, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}

	_, err = svc.RollbackServerFromSnapshot(ctx, "admin", "127.0.0.1", srv1.ID, snapWithPort17100)
	var vErr *tunnel.ValidationError
	if !errors.As(err, &vErr) || vErr.Code != tunnel.CodeBindConflict {
		t.Fatalf("expected ValidationError(%s) rejecting cross-server draft visitor port conflict on snapshot rollback, got: %v", tunnel.CodeBindConflict, err)
	}
}

// TestOnAgentFRPSConfigAppliedEnforcesAppliedJSONSizeLimit 验证 Agent 热同步写回 applied 列时同样遵守 2 MiB 体积上限。
func TestOnAgentFRPSConfigAppliedEnforcesAppliedJSONSizeLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)

	agentCol, err := env.app.FindCollectionByNameOrId(collections.CollectionAgents)
	if err != nil {
		t.Fatal(err)
	}
	agentRec := core.NewRecord(agentCol)
	agentRec.Set("name", "oversize-agent")
	agentRec.Set("url", "https://198.51.100.90:9443")
	agentRec.Set("spki_sha256", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	agentRec.Set("enabled", true)
	agentRec.Set("status", "online")
	if err := env.app.Save(agentRec); err != nil {
		t.Fatal(err)
	}
	agentID := agentRec.Id
	secID := env.createFRPSecret(t, "oversize-agent-sec", "tok-oversize")
	caPEM, _ := generateTestSelfSignedCertAndKey(t)

	spec := &tunnel.AgentLinkedServerSpec{
		AgentID:        agentID,
		AgentName:      "oversize-agent",
		ServerAddr:     "198.51.100.90",
		ServerPort:     7000,
		AuthSecretID:   secID,
		FRPSCACertPEM:  caPEM,
		FRPSServerName: "frps.example.com",
	}
	prov := &stubAgentProvider{spec: spec}
	svc := setupLoopbackTunnelService(t, env, prov)

	en := false
	srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "oversize-agent-srv", AgentID: agentID, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv.ID)

	recBefore, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	appliedBefore := recBefore.GetString("applied")

	// 将 Agent CA 载荷扩大到超过 2 MiB 后触发热同步，applied 列不得被写入超限 JSON。
	spec.FRPSCACertPEM = strings.Repeat("A", (2<<20)+1024)
	svc.OnAgentFRPSConfigApplied(ctx, agentID)

	recAfter, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	appliedAfter := recAfter.GetString("applied")
	if len(appliedAfter) > (2<<20) || appliedAfter != appliedBefore {
		t.Fatalf("OnAgentFRPSConfigApplied bypassed 2 MiB applied JSON limit: len(applied)=%d (changed=%v)", len(appliedAfter), appliedAfter != appliedBefore)
	}
}

// TestRollbackRejectsOwnedProxyNameConflictWithDisjointDomains 验证快照回滚时即使域名完全不冲突，
// 只要手动代理与现有 owned 代理同名也必须返回 ErrOwnerConflict。
func TestRollbackRejectsOwnedProxyNameConflictWithDisjointDomains(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)
	env.secretSvc.RegisterRefCheckerForTest(svc.FindSecretReferences)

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
	t.Parallel()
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

func setupAdminUserForTunnelHTTP(t *testing.T, env *tunnelTestEnv) *auth.AuthResult {
	t.Helper()
	setupTok, _, setupTokErr := env.authSvc.EnsureSetupToken(context.Background(), t.TempDir(), "127.0.0.1:8787", slog.New(slog.DiscardHandler))
	if setupTokErr != nil {
		t.Fatalf("EnsureSetupToken: %v", setupTokErr)
	}
	res, _, err := env.authSvc.Setup(context.Background(), "127.0.0.1", auth.SetupInput{
		Token:    setupTok,
		Email:    "admin@example.com",
		Password: "StrongPassword123!",
		Name:     "Alice Admin",
	})
	if err != nil {
		t.Fatalf("auth setup: %v", err)
	}
	return res
}

// TestOwnerConflictHTTPResponseIncludesConcreteConflictName 验证快照回滚遇到 owned 代理名称或域名冲突时，
// HTTP 409 结构化响应包含具体冲突标识 conflict_name 与冲突字段 conflict_field（同时保留 resource="frp_proxy"）。
func TestOwnerConflictHTTPResponseIncludesConcreteConflictName(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)
	adminRes := setupAdminUserForTunnelHTTP(t, env)

	srv := newTestTunnelServer(t, svc, "rb-http-conflict", false)
	en := true
	p, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name:          "shared-web",
		ProxyType:     "http",
		LocalIP:       "127.0.0.1",
		LocalPort:     8080,
		CustomDomains: []string{"shared.example.com"},
		Enabled:       &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	apply1 := publishTunnelChanges(t, svc, srv.ID)
	snapID := apply1.SnapshotIDs[srv.ID]

	if err := svc.DeleteProxy(ctx, "admin", "127.0.0.1", p.ID); err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv.ID)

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

	callRollback := func() (int, map[string]any, string) {
		req := httptest.NewRequest(http.MethodPost, "/api/tunnel/servers/"+srv.ID+"/snapshots/"+snapID+"/rollback", nil)
		req.Header.Set("Authorization", "Bearer "+adminRes.Token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body, rec.Body.String()
	}

	t.Run("name_conflict", func(t *testing.T) {
		if _, err := svc.UpsertOwnedProxy(ctx, "exposure:exp-name", srv.ID, tunnel.OwnedProxySpec{
			Name:          "shared-web",
			ProxyType:     "http",
			LocalIP:       "127.0.0.1",
			LocalPort:     8081,
			CustomDomains: []string{"other.example.com"},
			Enabled:       true,
		}); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = svc.DeleteOwnedProxy(ctx, "exposure:exp-name", srv.ID, "shared-web")
		}()

		code, body, raw := callRollback()
		if code != http.StatusConflict {
			t.Fatalf("expected 409, got %d: %s", code, raw)
		}
		if body["resource"] != "frp_proxy" {
			t.Fatalf("expected resource=frp_proxy, got %v (raw=%s)", body["resource"], raw)
		}
		if body["conflict_name"] != "shared-web" || body["conflict_field"] != "name" {
			t.Fatalf("expected conflict_name=shared-web conflict_field=name, got name=%v field=%v (raw=%s)", body["conflict_name"], body["conflict_field"], raw)
		}
	})

	t.Run("domain_conflict", func(t *testing.T) {
		if _, err := svc.UpsertOwnedProxy(ctx, "exposure:exp-dom", srv.ID, tunnel.OwnedProxySpec{
			Name:          "exp-other-name",
			ProxyType:     "http",
			LocalIP:       "127.0.0.1",
			LocalPort:     8082,
			CustomDomains: []string{"shared.example.com"},
			Enabled:       true,
		}); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = svc.DeleteOwnedProxy(ctx, "exposure:exp-dom", srv.ID, "exp-other-name")
		}()

		code, body, raw := callRollback()
		if code != http.StatusConflict {
			t.Fatalf("expected 409, got %d: %s", code, raw)
		}
		if body["conflict_name"] != "shared.example.com" || body["conflict_field"] != "custom_domains" {
			t.Fatalf("expected conflict_name=shared.example.com conflict_field=custom_domains, got name=%v field=%v (raw=%s)", body["conflict_name"], body["conflict_field"], raw)
		}
	})
}

// TestGlobalPreviewSkippedServerOmitsDuplicateEnglishWarning 验证全局预览跳过校验失败的服务器时，
// 服务器条目已有 ValidationError，顶层 Warnings 不应重复塞入未国际化的英文字符串。
func TestGlobalPreviewSkippedServerOmitsDuplicateEnglishWarning(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srvBad := newTestTunnelServer(t, svc, "srv-warn-bad", false)
	srvGood := newTestTunnelServer(t, svc, "srv-warn-good", false)
	publishTunnelChanges(t, svc, srvBad.ID)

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
		t.Fatalf("PreviewPendingChanges: %v", err)
	}
	if len(prev.Servers) != 2 {
		t.Fatalf("expected 2 servers in preview (bad + good), got %d", len(prev.Servers))
	}
	for _, w := range prev.Warnings {
		if strings.Contains(w, "skipped from plan due to validation error") {
			t.Fatalf("preview.Warnings should not duplicate skipped server validation error as raw English: %q", w)
		}
	}
	_ = srvGood
}

// TestListServerSnapshotsHTTPResolvesStructuredActorWithoutRawID 验证快照列表 HTTP 响应返回结构化
// actor_kind 与可读 actor_label，且对已删除用户或系统动作绝不向前端暴露裸用户记录 ID。
func TestListServerSnapshotsHTTPResolvesStructuredActorWithoutRawID(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)
	adminRes := setupAdminUserForTunnelHTTP(t, env)

	srv := newTestTunnelServer(t, svc, "snap-actor-srv", false)
	publishTunnelChanges(t, svc, srv.ID)

	// 追加一条系统基线快照、一条真实 15 位管理员用户 ID 快照和一条模拟已删除用户的 15 位 ID 快照。
	if _, _, err := env.snapshotSvc.Save(ctx, snapshot.SaveInput{
		Module:    tunnel.ModuleName,
		Target:    "frp_server:" + srv.ID,
		Content:   `{"proxies":[],"visitors":[]}`,
		CreatedBy: "system:tunnel",
		Note:      "baseline",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.snapshotSvc.Save(ctx, snapshot.SaveInput{
		Module:    tunnel.ModuleName,
		Target:    "frp_server:" + srv.ID,
		Content:   `{"server":{"name":"snap-actor-srv","server_port":7001},"proxies":[],"visitors":[]}`,
		CreatedBy: adminRes.User.ID,
		Note:      "real admin id test",
	}); err != nil {
		t.Fatal(err)
	}
	deletedUserID := "u99988877766655"
	if _, _, err := env.snapshotSvc.Save(ctx, snapshot.SaveInput{
		Module:    tunnel.ModuleName,
		Target:    "frp_server:" + srv.ID,
		Content:   `{"server":{"name":"snap-actor-srv","server_port":7002},"proxies":[],"visitors":[]}`,
		CreatedBy: deletedUserID,
		Note:      "deleted actor test",
	}); err != nil {
		t.Fatal(err)
	}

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

	req := httptest.NewRequest(http.MethodGet, "/api/tunnel/servers/"+srv.ID+"/snapshots", nil)
	req.Header.Set("Authorization", "Bearer "+adminRes.Token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode snapshots: %v", err)
	}
	if len(payload.Items) < 4 {
		t.Fatalf("expected at least 4 snapshots, got %d", len(payload.Items))
	}
	byCreatedBy := make(map[string]map[string]any)
	for _, it := range payload.Items {
		cb, _ := it["created_by"].(string)
		byCreatedBy[cb] = it
	}
	sysSnap := byCreatedBy["system:tunnel"]
	if sysSnap == nil || sysSnap["actor_kind"] != "system" || sysSnap["actor_label"] != "tunnel" {
		t.Fatalf("expected system snapshot actor_kind=system actor_label=tunnel, got %#v", sysSnap)
	}
	adminSnap := byCreatedBy["admin"]
	if adminSnap == nil || adminSnap["actor_kind"] != "admin" {
		t.Fatalf("expected admin snapshot actor_kind=admin, got %#v", adminSnap)
	}
	realUserSnap := byCreatedBy[adminRes.User.ID]
	if realUserSnap == nil || realUserSnap["actor_kind"] != "admin" || realUserSnap["actor_label"] != "Alice Admin" {
		t.Fatalf("expected real admin user ID snapshot resolved to actor_kind=admin actor_label='Alice Admin', got %#v", realUserSnap)
	}
	delSnap := byCreatedBy[deletedUserID]
	if delSnap == nil || delSnap["actor_kind"] != "deleted_user" {
		t.Fatalf("expected deleted user snapshot actor_kind=deleted_user, got %#v", delSnap)
	}
	if lbl, _ := delSnap["actor_label"].(string); lbl != "" {
		t.Fatalf("expected empty actor_label for deleted user (must not leak raw ID), got %q", lbl)
	}
}

// TestServerDTOJSONDistinguishesPublishedAndDesiredUnsupportedReason 验证 ServerDTO 区分已发布配置与期望草稿的
// unsupported_reason，确保草稿切到禁用协议不会误置 published_unsupported_reason，反之亦然。
func TestServerDTOJSONDistinguishesPublishedAndDesiredUnsupportedReason(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)
	adminRes := setupAdminUserForTunnelHTTP(t, env)

	// 先发布合法的 tcp 服务器（已启用）。
	srv := newTestTunnelServer(t, svc, "proto-split-srv", true)
	publishTunnelChanges(t, svc, srv.ID)

	// 将期望草稿改为禁用且协议为 kcp（未发布）：desired unsupported_reason 非空，但 published_unsupported_reason 必须为空。
	enFalse := false
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name:       "proto-split-srv",
		ServerAddr: "198.51.100.10",
		ServerPort: 7000,
		AuthMethod: "none",
		Transport:  frpengine.TransportSpec{Protocol: "kcp"},
		Enabled:    &enFalse,
	}); err != nil {
		t.Fatalf("UpdateServer draft kcp: %v", err)
	}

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

	getServerJSON := func() map[string]any {
		req := httptest.NewRequest(http.MethodGet, "/api/tunnel/servers/"+srv.ID, nil)
		req.Header.Set("Authorization", "Bearer "+adminRes.Token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET server: %d %s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal server: %v", err)
		}
		return out
	}

	body1 := getServerJSON()
	if reason, _ := body1["unsupported_reason"].(string); reason == "" {
		t.Fatalf("expected non-empty desired unsupported_reason for kcp draft, got %#v", body1["unsupported_reason"])
	}
	if pubReason, _ := body1["published_unsupported_reason"].(string); pubReason != "" {
		t.Fatalf("expected empty published_unsupported_reason for published tcp server, got %q", pubReason)
	}

	// 反向场景：已发布 applied 为 quic，但期望草稿切回 tcp（启用）：desired unsupported_reason 为空，published_unsupported_reason 必须非空。
	enTrue := true
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name:       "proto-split-srv",
		ServerAddr: "198.51.100.10",
		ServerPort: 7000,
		AuthMethod: "none",
		Transport:  frpengine.TransportSpec{Protocol: "tcp"},
		Enabled:    &enTrue,
	}); err != nil {
		t.Fatalf("UpdateServer draft tcp: %v", err)
	}
	recSrv, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	appliedQuic, err := json.Marshal(tunnel.AppliedServerConfig{
		Name:       "proto-split-srv",
		ServerAddr: "198.51.100.10",
		ServerPort: 7000,
		AuthMethod: "none",
		Transport:  frpengine.TransportSpec{Protocol: "quic"},
		Enabled:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	recSrv.Set("applied", string(appliedQuic))
	if err := env.app.Save(recSrv); err != nil {
		t.Fatal(err)
	}

	body2 := getServerJSON()
	if reason, _ := body2["unsupported_reason"].(string); reason != "" {
		t.Fatalf("expected empty desired unsupported_reason for tcp draft, got %q", reason)
	}
	if pubReason, _ := body2["published_unsupported_reason"].(string); pubReason == "" {
		t.Fatalf("expected non-empty published_unsupported_reason for published quic server, got %#v", body2["published_unsupported_reason"])
	}
}

// TestDiscardPendingChangesCaseSensitiveServerNamesAndOwnedProxyConflict 验证：
//  1. 区分大小写的不同服务器名（如 "Prod-VPS" 与 "prod-vps"）修改描述后放弃不得误报 409；
//  2. 放弃操作恢复手动代理原名时若该名称已被同服务器 owned 代理占用，必须返回 OwnerConflictError（409）而非 500。
func TestDiscardPendingChangesCaseSensitiveServerNamesAndOwnedProxyConflict(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("case_distinct_server_names_do_not_false_conflict", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		svc := setupLoopbackTunnelService(t, env, nil)

		srvUpper := newTestTunnelServer(t, svc, "Prod-VPS", false)
		_ = newTestTunnelServer(t, svc, "prod-vps", false)
		publishTunnelChanges(t, svc, "")

		dis := false
		if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srvUpper.ID, tunnel.ServerInput{
			Name:        "Prod-VPS",
			ServerAddr:  "127.0.0.1",
			ServerPort:  7000,
			AuthMethod:  "none",
			Description: "edited description only",
			Enabled:     &dis,
		}); err != nil {
			t.Fatalf("UpdateServer(Prod-VPS): %v", err)
		}

		res, err := svc.DiscardPendingChanges(ctx, "admin", "127.0.0.1", srvUpper.ID)
		if err != nil {
			t.Fatalf("expected case-distinct single-server discard to succeed, got: %v", err)
		}
		if res.DiscardedServers != 1 {
			t.Fatalf("expected 1 discarded server, got %+v", res)
		}
	})

	t.Run("discard_restoring_manual_proxy_colliding_with_owned_proxy_returns_owner_conflict", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		svc := setupLoopbackTunnelService(t, env, nil)

		srv := newTestTunnelServer(t, svc, "discard-owned-srv", false)
		en := true
		p, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
			Name:          "shared-name",
			ProxyType:     "http",
			LocalIP:       "127.0.0.1",
			LocalPort:     18080,
			CustomDomains: []string{"manual.example.com"},
			Enabled:       &en,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, srv.ID)

		// 草稿把手动代理改名为 manual-renamed，释放期望名 "shared-name"；随后写入一个同名的 owned 代理。
		if _, err := svc.UpdateProxy(ctx, "admin", "127.0.0.1", p.ID, tunnel.ProxyInput{
			Name:          "manual-renamed",
			ProxyType:     "http",
			LocalIP:       "127.0.0.1",
			LocalPort:     18080,
			CustomDomains: []string{"manual.example.com"},
			Enabled:       &en,
		}); err != nil {
			t.Fatal(err)
		}
		// 模拟外部已创建同名 owned 代理（例如先删除手动代理名称并由 exposure 占用）。
		pxyCol, err := env.app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
		if err != nil {
			t.Fatal(err)
		}
		ownedRec := core.NewRecord(pxyCol)
		ownedRec.Set("server", srv.ID)
		ownedRec.Set("name", "shared-name")
		ownedRec.Set("proxy_type", "https")
		ownedRec.Set("local_ip", "127.0.0.1")
		ownedRec.Set("local_port", 18443)
		ownedRec.Set("custom_domains", `["owned.example.com"]`)
		ownedRec.Set("owned_by", "exposure:exp-9")
		ownedRec.Set("enabled", true)
		if err := env.app.Save(ownedRec); err != nil {
			t.Fatal(err)
		}

		_, err = svc.DiscardPendingChanges(ctx, "admin", "127.0.0.1", srv.ID)
		var ocErr *tunnel.OwnerConflictError
		if !errors.As(err, &ocErr) || ocErr.ConflictName != "shared-name" {
			t.Fatalf("expected *OwnerConflictError(shared-name) when discard collides with owned proxy, got: %v", err)
		}
	})
}

// TestOnAgentFRPSConfigAppliedEnforcesTLSTrustedCAAndDraftLimits 验证 Agent 热同步对未发布草稿服务器
// 同样执行 tls_trusted_ca 64 KiB 上限与期望配置 2 MiB applied JSON 上限校验，拒绝超限写入。
func TestOnAgentFRPSConfigAppliedEnforcesTLSTrustedCAAndDraftLimits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)

	agentCol, err := env.app.FindCollectionByNameOrId(collections.CollectionAgents)
	if err != nil {
		t.Fatal(err)
	}
	agentRec := core.NewRecord(agentCol)
	agentRec.Set("name", "draft-limit-agent")
	agentRec.Set("url", "https://198.51.100.91:9443")
	agentRec.Set("spki_sha256", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	agentRec.Set("enabled", true)
	agentRec.Set("status", "online")
	if err := env.app.Save(agentRec); err != nil {
		t.Fatal(err)
	}
	agentID := agentRec.Id
	secID := env.createFRPSecret(t, "draft-limit-sec", "tok-draft-limit")
	caPEM, _ := generateTestSelfSignedCertAndKey(t)

	spec := &tunnel.AgentLinkedServerSpec{
		AgentID:        agentID,
		AgentName:      "draft-limit-agent",
		ServerAddr:     "198.51.100.91",
		ServerPort:     7000,
		AuthSecretID:   secID,
		FRPSCACertPEM:  caPEM,
		FRPSServerName: "frps.example.com",
	}
	prov := &stubAgentProvider{spec: spec}
	svc := setupLoopbackTunnelService(t, env, prov)

	// 创建未发布草稿服务器（applied == ""）。
	dis := false
	srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
		Name: "draft-limit-srv", AgentID: agentID, Enabled: &dis,
	})
	if err != nil {
		t.Fatal(err)
	}

	recBefore, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	caBefore := recBefore.GetString("tls_trusted_ca")

	// 将 CA 载荷设为 70 KiB（超过 tls_trusted_ca 的 64 KiB 上限但小于 2 MiB），触发热同步必须拒绝写入。
	spec.FRPSCACertPEM = strings.Repeat("B", 70*1024)
	svc.OnAgentFRPSConfigApplied(ctx, agentID)

	recAfter, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(recAfter.GetString("tls_trusted_ca")); got > 65536 {
		t.Fatalf("OnAgentFRPSConfigApplied wrote oversized tls_trusted_ca (%d bytes > 65536) onto unpublished draft server", got)
	}
	if recAfter.GetString("tls_trusted_ca") != caBefore {
		t.Fatalf("expected original tls_trusted_ca preserved when agent CA exceeds 64 KiB")
	}
}

// TestImportDetectsPublishedAppliedServerNameConflictAndRenames 验证导入在冲突检测与自动改名时，
// 同时纳入其他服务器已发布（applied）中的原名称，避免草稿改名后导入创建重名冲突服务器。
func TestImportDetectsPublishedAppliedServerNameConflictAndRenames(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srv := newTestTunnelServer(t, svc, "edge-alpha", false)
	publishTunnelChanges(t, svc, srv.ID)

	// 将已发布服务器 edge-alpha 在草稿中改名为 edge-beta（此时 applied.Name 仍为 "edge-alpha"）。
	dis := false
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
		Name:       "edge-beta",
		ServerAddr: "127.0.0.1",
		ServerPort: 7000,
		AuthMethod: "none",
		Enabled:    &dis,
	}); err != nil {
		t.Fatal(err)
	}

	tomlCfg := []byte("serverAddr = \"198.51.100.88\"\nserverPort = 7000\n")

	// skip 模式：应因与已发布 applied.Name "edge-alpha" 冲突而返回 ErrConflict。
	if _, err := svc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", tomlCfg, "edge-alpha.toml", tunnel.ImportConfirmOptions{
		ConflictMode:       tunnel.ConflictSkip,
		ServerNameOverride: "edge-alpha",
	}); !errors.Is(err, tunnel.ErrConflict) {
		t.Fatalf("expected ErrConflict importing server colliding with published applied.Name edge-alpha, got: %v", err)
	}

	// rename 模式：应自动避开已发布名 "edge-alpha"（如生成 "edge-alpha-2"）。
	res, err := svc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", tomlCfg, "edge-alpha.toml", tunnel.ImportConfirmOptions{
		ConflictMode:       tunnel.ConflictRename,
		ServerNameOverride: "edge-alpha",
	})
	if err != nil {
		t.Fatalf("ConfirmPoduxImport(rename): %v", err)
	}
	if res.ServerName == "edge-alpha" || res.ServerAction != "renamed" {
		t.Fatalf("expected imported server renamed away from published applied.Name edge-alpha, got name=%q action=%q", res.ServerName, res.ServerAction)
	}
}
