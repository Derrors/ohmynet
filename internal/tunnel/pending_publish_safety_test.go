package tunnel_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/tunnel"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func newTestTunnelServer(t *testing.T, svc *tunnel.Service, name string, enabled bool) *tunnel.ServerDTO {
	t.Helper()
	tlsOff := false
	en := enabled
	srv, err := svc.CreateServer(context.Background(), "admin", "127.0.0.1", tunnel.ServerInput{
		Name:       name,
		ServerAddr: "127.0.0.1",
		ServerPort: 7000,
		AuthMethod: "none",
		Transport:  frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}},
		Enabled:    &en,
	})
	if err != nil {
		t.Fatalf("CreateServer(%q): %v", name, err)
	}
	return srv
}

// TestMultiServerPlanDefersSecretCleanupUntilWholePlanSucceeds 验证多服务器 Plan 场景下，
// 前一步解除引用的旧密钥在整份 Plan 成功前不得删除；后续步骤失败回滚后，回滚恢复的 applied 所引用的密钥必须依然存在。
func TestMultiServerPlanDefersSecretCleanupUntilWholePlanSucceeds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)
	en := true

	type serverCase struct {
		srv    *tunnel.ServerDTO
		pid    string
		oldSec string
		newSec string
	}
	var cases []serverCase
	for _, n := range []string{"multi-a", "multi-b"} {
		srv := newTestTunnelServer(t, svc, n, false)
		oldSec := env.createFRPSecret(t, n+"-old", "old-val-"+n)
		p, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
			Name: "stcp-x", ProxyType: "stcp", LocalIP: "127.0.0.1", LocalPort: 22, SecretKey: oldSec, Enabled: &en,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, srv.ID)

		newSec := env.createFRPSecret(t, n+"-new", "new-val-"+n)
		if _, err := svc.UpdateProxy(ctx, "admin", "127.0.0.1", p.ID, tunnel.ProxyInput{
			Name: "stcp-x", ProxyType: "stcp", LocalIP: "127.0.0.1", LocalPort: 22, SecretKey: newSec, Enabled: &en,
		}); err != nil {
			t.Fatal(err)
		}
		cases = append(cases, serverCase{srv: srv, pid: p.ID, oldSec: oldSec, newSec: newSec})
	}

	preview, err := svc.PreviewPendingChanges(ctx, "admin", "")
	if err != nil {
		t.Fatalf("PreviewPendingChanges: %v", err)
	}
	if len(preview.Servers) != 2 {
		t.Fatalf("expected 2 servers in preview, got %d", len(preview.Servers))
	}
	firstID, secondID := preview.Servers[0].ServerID, preview.Servers[1].ServerID

	svc.SetBeforeManualApplyReloadHookForTest(func(sid string) error {
		if sid == secondID {
			return errors.New("simulated reload failure on second server")
		}
		return nil
	})
	resp, applyErr := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", preview.PlanID)
	svc.SetBeforeManualApplyReloadHookForTest(nil)
	if applyErr == nil && resp != nil && resp.Success {
		t.Fatal("expected multi-server apply to fail when second server reload fails")
	}

	// 回滚后，两台服务器（尤其是已执行后回滚的第一台）的 applied 所引用旧密钥与期望所引用新密钥必须全部存在。
	for _, tc := range cases {
		rec, fErr := env.app.FindRecordById(collections.CollectionFRPProxies, tc.pid)
		if fErr != nil {
			t.Fatalf("find proxy %s: %v", tc.pid, fErr)
		}
		var applied tunnel.AppliedProxyConfig
		if uErr := rec.UnmarshalJSONField("applied", &applied); uErr != nil {
			t.Fatalf("unmarshal applied for %s: %v", tc.srv.Name, uErr)
		}
		if applied.SecretKey != tc.oldSec {
			t.Fatalf("server %s (first=%v): expected applied secret_key rolled back to %q, got %q", tc.srv.Name, tc.srv.ID == firstID, tc.oldSec, applied.SecretKey)
		}
		if _, gErr := env.secretSvc.Get(ctx, tc.oldSec); gErr != nil {
			t.Fatalf("server %s: applied references old secret %s which was prematurely deleted: %v", tc.srv.Name, tc.oldSec, gErr)
		}
		if _, gErr := env.secretSvc.Get(ctx, tc.newSec); gErr != nil {
			t.Fatalf("server %s: desired references new secret %s which was deleted: %v", tc.srv.Name, tc.newSec, gErr)
		}
	}

	// 再次整份成功应用后，不再被引用的旧密钥才应被清理。
	preview2, err := svc.PreviewPendingChanges(ctx, "admin", "")
	if err != nil {
		t.Fatalf("second preview: %v", err)
	}
	resp2, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", preview2.PlanID)
	if err != nil || !resp2.Success {
		t.Fatalf("second apply failed: resp=%+v err=%v", resp2, err)
	}
	for _, tc := range cases {
		if _, gErr := env.secretSvc.Get(ctx, tc.oldSec); gErr == nil {
			t.Fatalf("server %s: expected detached old secret %s cleaned up after whole-plan success", tc.srv.Name, tc.oldSec)
		}
	}
}

// TestInFlightPublishBlocksConcurrentManualEditsAndPreservesRevert 验证同一服务器从应用开始到热加载/回滚结束前，
// 阻止并发手动编辑与并发二次发布，避免间隙内产生第二个已成功发布被覆盖或删除行重建时唯一约束冲突导致回滚失败。
func TestInFlightPublishBlocksConcurrentManualEditsAndPreservesRevert(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("gap_concurrent_edit_and_plan_rejected_before_revert", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		svc := setupLoopbackTunnelService(t, env, nil)
		en := true
		srv := newTestTunnelServer(t, svc, "pub-guard-a", false)
		p, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
			Name: "svc-p", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 1001, RemotePort: 31001, Enabled: &en,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, srv.ID)

		if _, err := svc.UpdateProxy(ctx, "admin", "127.0.0.1", p.ID, tunnel.ProxyInput{
			Name: "svc-p", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 1002, RemotePort: 31001, Enabled: &en,
		}); err != nil {
			t.Fatal(err)
		}
		prevA, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
		if err != nil {
			t.Fatal(err)
		}

		var gapEditErr error
		var stage atomic.Int32
		svc.SetAfterManualApplyDBHookForTest(func(string) {
			if !stage.CompareAndSwap(0, 1) {
				return
			}
			_, gapEditErr = svc.UpdateProxy(ctx, "admin", "127.0.0.1", p.ID, tunnel.ProxyInput{
				Name: "svc-p", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 1003, RemotePort: 31001, Enabled: &en,
			})
			stage.Store(2)
		})
		svc.SetBeforeManualApplyReloadHookForTest(func(string) error {
			if stage.Load() == 2 {
				return errors.New("simulated reload failure for A")
			}
			return nil
		})
		_, _ = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prevA.PlanID)
		svc.SetAfterManualApplyDBHookForTest(nil)
		svc.SetBeforeManualApplyReloadHookForTest(nil)

		if !errors.Is(gapEditErr, tunnel.ErrConflict) {
			t.Fatalf("expected concurrent edit during in-flight publish rejected with ErrConflict, got: %v", gapEditErr)
		}
		rec, err := env.app.FindRecordById(collections.CollectionFRPProxies, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		var cfg tunnel.AppliedProxyConfig
		if err := rec.UnmarshalJSONField("applied", &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.LocalPort != 1001 {
			t.Fatalf("expected applied local_port cleanly reverted to 1001, got %d", cfg.LocalPort)
		}
	})

	t.Run("gap_same_name_create_blocked_so_deleted_proxy_reverts_cleanly", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		svc := setupLoopbackTunnelService(t, env, nil)
		en := true
		srv := newTestTunnelServer(t, svc, "pub-guard-b", false)
		p, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
			Name: "old", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 1001, RemotePort: 31001, Enabled: &en,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, srv.ID)

		if err := svc.DeleteProxy(ctx, "admin", "127.0.0.1", p.ID); err != nil {
			t.Fatal(err)
		}
		prev, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
		if err != nil {
			t.Fatal(err)
		}

		var gapCreateErr error
		var stage atomic.Int32
		svc.SetAfterManualApplyDBHookForTest(func(string) {
			if stage.CompareAndSwap(0, 1) {
				_, gapCreateErr = svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
					Name: "old", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 1002, RemotePort: 31002, Enabled: &en,
				})
			}
		})
		svc.SetBeforeManualApplyReloadHookForTest(func(string) error {
			return errors.New("simulated reload failure")
		})
		_, _ = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID)
		svc.SetAfterManualApplyDBHookForTest(nil)
		svc.SetBeforeManualApplyReloadHookForTest(nil)

		if !errors.Is(gapCreateErr, tunnel.ErrConflict) {
			t.Fatalf("expected same-name CreateProxy during in-flight publish rejected with ErrConflict, got: %v", gapCreateErr)
		}
		restored, fErr := env.app.FindRecordById(collections.CollectionFRPProxies, p.ID)
		if fErr != nil || restored == nil {
			t.Fatalf("expected deleted proxy %s restored with original ID during revert, err=%v", p.ID, fErr)
		}
		if !restored.GetBool("pending_delete") {
			t.Fatalf("expected restored proxy to retain pending_delete=true")
		}
	})
}

// TestOwnedProxyChecksManualAppliedNameAndDomain 验证 UpsertOwnedProxy 不仅校验手动行的期望名称，
// 也同时校验手动行已发布（applied）中的名称，防止同一服务器已发布配置中出现同名代理。
func TestOwnedProxyChecksManualAppliedNameAndDomain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)
	en := true
	srv := newTestTunnelServer(t, svc, "owned-name-srv", true)

	p, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
		Name: "web", ProxyType: "http", LocalIP: "127.0.0.1", LocalPort: 8080, CustomDomains: []string{"a.example.com"}, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, srv.ID)

	// 将手动代理期望名改为 web2（尚未发布，applied 中仍为 web）。
	if _, err := svc.UpdateProxy(ctx, "admin", "127.0.0.1", p.ID, tunnel.ProxyInput{
		Name: "web2", ProxyType: "http", LocalIP: "127.0.0.1", LocalPort: 8080, CustomDomains: []string{"a.example.com"}, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}

	// Exposure 以已发布名称 "web" 创建 owned 代理必须返回 OwnerConflictError。
	_, err = svc.UpsertOwnedProxy(ctx, "exposure:owned-name", srv.ID, tunnel.OwnedProxySpec{
		Name: "web", ProxyType: "http", LocalIP: "127.0.0.1", LocalPort: 9090, CustomDomains: []string{"b.example.com"}, Enabled: true,
	})
	if !errors.Is(err, tunnel.ErrOwnerConflict) {
		t.Fatalf("expected ErrOwnerConflict when owned proxy collides with manual applied name \"web\", got: %v", err)
	}

	// 以期望名称 "web2" 创建同样必须返回 OwnerConflictError。
	_, err = svc.UpsertOwnedProxy(ctx, "exposure:owned-name", srv.ID, tunnel.OwnedProxySpec{
		Name: "web2", ProxyType: "http", LocalIP: "127.0.0.1", LocalPort: 9090, CustomDomains: []string{"c.example.com"}, Enabled: true,
	})
	if !errors.Is(err, tunnel.ErrOwnerConflict) {
		t.Fatalf("expected ErrOwnerConflict when owned proxy collides with manual desired name \"web2\", got: %v", err)
	}
}

// TestApplyConflictChecksConsiderOtherServersPublishedState 验证应用时的跨服务器冲突校验基于「本次发布后的生效状态」：
// 本 Plan 未涉及的其他服务器必须按已发布（applied）状态参与校验（含该其他服务器尚未发布的 pending_delete 行）。
func TestApplyConflictChecksConsiderOtherServersPublishedState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("other_server_published_port_blocks_single_server_apply", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		svc := setupLoopbackTunnelService(t, env, nil)
		en := true
		sec := env.createFRPSecret(t, "vis-sec-1", "vis-secret-1")

		s1 := newTestTunnelServer(t, svc, "vis-s1", false)
		s2 := newTestTunnelServer(t, svc, "vis-s2", false)
		v1, err := svc.CreateVisitor(ctx, "admin", "127.0.0.1", s1.ID, tunnel.VisitorInput{
			Name: "v1", VisitorType: "stcp", ServerName: "remote", SecretKey: sec, BindAddr: "127.0.0.1", BindPort: 16000, Enabled: &en,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, s1.ID)

		// S1 仅在期望状态把端口改为 16001（未发布，已发布仍占 16000）。
		if _, err := svc.UpdateVisitor(ctx, "admin", "127.0.0.1", v1.ID, tunnel.VisitorInput{
			Name: "v1", VisitorType: "stcp", ServerName: "remote", SecretKey: sec, BindAddr: "127.0.0.1", BindPort: 16001, Enabled: &en,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.CreateVisitor(ctx, "admin", "127.0.0.1", s2.ID, tunnel.VisitorInput{
			Name: "v2", VisitorType: "stcp", ServerName: "remote", SecretKey: sec, BindAddr: "127.0.0.1", BindPort: 16000, Enabled: &en,
		}); err != nil {
			t.Fatalf("CreateVisitor v2: %v", err)
		}

		// 单独预览或应用 S2 时，S1 不在本 Plan 内，其已发布的 16000 必须阻止 S2 发布。
		prev, pErr := svc.PreviewPendingChanges(ctx, "admin", s2.ID)
		if pErr == nil {
			resp, aErr := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID)
			if aErr == nil && resp != nil && resp.Success {
				t.Fatal("expected single-server S2 publish rejected because S1 published visitor still binds 127.0.0.1:16000")
			}
		}
	})

	t.Run("other_server_pending_delete_visitor_still_blocks_single_server_apply", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		svc := setupLoopbackTunnelService(t, env, nil)
		en := true
		sec := env.createFRPSecret(t, "vis-sec-2", "vis-secret-2")

		s1 := newTestTunnelServer(t, svc, "vis-pd-s1", false)
		s2 := newTestTunnelServer(t, svc, "vis-pd-s2", false)
		v1, err := svc.CreateVisitor(ctx, "admin", "127.0.0.1", s1.ID, tunnel.VisitorInput{
			Name: "v1", VisitorType: "stcp", ServerName: "remote", SecretKey: sec, BindAddr: "127.0.0.1", BindPort: 16010, Enabled: &en,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, s1.ID)

		// S1 的 v1 标记 pending_delete（未发布，仍在运行占用 16010）。
		if err := svc.DeleteVisitor(ctx, "admin", "127.0.0.1", v1.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.CreateVisitor(ctx, "admin", "127.0.0.1", s2.ID, tunnel.VisitorInput{
			Name: "v2", VisitorType: "stcp", ServerName: "remote", SecretKey: sec, BindAddr: "127.0.0.1", BindPort: 16010, Enabled: &en,
		}); err != nil {
			t.Fatalf("CreateVisitor v2: %v", err)
		}

		prev, pErr := svc.PreviewPendingChanges(ctx, "admin", s2.ID)
		if pErr == nil {
			resp, aErr := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID)
			if aErr == nil && resp != nil && resp.Success {
				t.Fatal("expected single-server S2 publish rejected because S1 pending_delete visitor is still published on 127.0.0.1:16010")
			}
		}
	})
}

// TestPreviewAndDiscardRejectMalformedOrConflictingScopeInput 验证 preview 与 discard 接口严格校验请求体与查询参数：
// 非法 JSON、字段类型错误以及 query 与 body server_id 不一致均必须返回 400，且绝不误操作全部服务器的待发布变更。
func TestPreviewAndDiscardRejectMalformedOrConflictingScopeInput(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srvA := newTestTunnelServer(t, svc, "scope-a", false)
	srvB := newTestTunnelServer(t, svc, "scope-b", false)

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

	router, err := apis.NewRouter(env.app)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	se := &core.ServeEvent{App: env.app, Router: router}
	svc.RegisterRoutes(se)
	handler, err := router.BuildMux()
	if err != nil {
		t.Fatalf("BuildMux: %v", err)
	}

	doReq := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+adminRes.Token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	badRequests := []struct {
		name   string
		target string
		body   string
	}{
		{"discard_wrong_type", "/api/tunnel/pending/discard", `{"server_id":123}`},
		{"discard_not_json", "/api/tunnel/pending/discard", `not-json`},
		{"discard_null_body", "/api/tunnel/pending/discard", `null`},
		{"discard_null_server_id", "/api/tunnel/pending/discard", `{"server_id":null}`},
		{"discard_empty_server_id", "/api/tunnel/pending/discard", `{"server_id":""}`},
		{"discard_empty_query_server_id", "/api/tunnel/pending/discard?server_id=", ""},
		{"discard_unknown_query_param", "/api/tunnel/pending/discard?serverId=" + srvA.ID, ""},
		{"discard_duplicate_query_server_id", "/api/tunnel/pending/discard?server_id=" + srvA.ID + "&server_id=" + srvB.ID, ""},
		{"discard_conflict_query_body", "/api/tunnel/pending/discard?server_id=" + srvA.ID, `{"server_id":"` + srvB.ID + `"}`},
		{"preview_wrong_type", "/api/tunnel/plans/preview", `{"server_id":123}`},
		{"preview_not_json", "/api/tunnel/plans/preview", `not-json`},
		{"preview_null_body", "/api/tunnel/plans/preview", `null`},
		{"preview_null_server_id", "/api/tunnel/plans/preview", `{"server_id":null}`},
		{"preview_empty_server_id", "/api/tunnel/plans/preview", `{"server_id":""}`},
		{"preview_empty_query_server_id", "/api/tunnel/plans/preview?server_id=", ""},
		{"preview_unknown_query_param", "/api/tunnel/plans/preview?serverId=" + srvA.ID, ""},
		{"preview_duplicate_query_server_id", "/api/tunnel/plans/preview?server_id=" + srvA.ID + "&server_id=" + srvB.ID, ""},
		{"preview_conflict_query_body", "/api/tunnel/plans/preview?server_id=" + srvA.ID, `{"server_id":"` + srvB.ID + `"}`},
	}

	for _, tc := range badRequests {
		t.Run(tc.name, func(t *testing.T) {
			rec := doReq(http.MethodPost, tc.target, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 Bad Request, got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}

	// 确认所有异常请求均未删除任何未发布服务器。
	servers, err := svc.ListServers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 {
		t.Fatalf("malformed discard requests wiped unpublished servers: got %d servers (want 2)", len(servers))
	}

	// 合法空请求体与 query+body 一致时应正常返回 200。
	okPrev := doReq(http.MethodPost, "/api/tunnel/plans/preview?server_id="+srvA.ID, `{"server_id":"`+srvA.ID+`"}`)
	if okPrev.Code != http.StatusOK {
		t.Fatalf("expected 200 for matching query & body server_id, got %d: %s", okPrev.Code, okPrev.Body.String())
	}
	var bodyBytes bytes.Buffer
	bodyBytes.Write(okPrev.Body.Bytes())
	var parsed map[string]any
	if err := json.Unmarshal(bodyBytes.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid preview JSON: %v", err)
	}
}

// TestInFlightPublishIsolatesSystemWritePaths 验证手动发布在途期间，同服务器的系统写路径
// （UpsertOwnedProxy 与 OnAgentFRPSConfigApplied）不会在 DB 提交到热加载间隙造成回滚后双启用同名/同域名代理或覆盖新 Agent 配置。
func TestInFlightPublishIsolatesSystemWritePaths(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("rename_manual_proxy_gap_blocks_owned_upsert", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		svc := setupLoopbackTunnelService(t, env, nil)
		srv := newTestTunnelServer(t, svc, "sys-iso-rename", false)
		en := true
		pxy, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
			Name:          "old-name",
			ProxyType:     "https",
			LocalIP:       "127.0.0.1",
			LocalPort:     18443,
			CustomDomains: []string{"old.example.com"},
			Enabled:       &en,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, srv.ID)

		// 改名并改域名，使 DB 提交后旧名/旧域名空出
		if _, err := svc.UpdateProxy(ctx, "admin", "127.0.0.1", pxy.ID, tunnel.ProxyInput{
			Name:          "new-name",
			ProxyType:     "https",
			LocalIP:       "127.0.0.1",
			LocalPort:     18443,
			CustomDomains: []string{"new.example.com"},
			Enabled:       &en,
		}); err != nil {
			t.Fatal(err)
		}
		prev, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
		if err != nil {
			t.Fatal(err)
		}

		var ownedErr error
		svc.SetAfterManualApplyDBHookForTest(func(string) {
			_, ownedErr = svc.UpsertOwnedProxy(ctx, "exposure:exp-gap-rename", srv.ID, tunnel.OwnedProxySpec{
				Name:          "old-name",
				ProxyType:     "https",
				LocalIP:       "127.0.0.1",
				LocalPort:     18443,
				CustomDomains: []string{"old.example.com"},
				Enabled:       true,
			})
		})
		svc.SetBeforeManualApplyReloadHookForTest(func(string) error {
			return errors.New("simulated reload failure forcing revert")
		})
		t.Cleanup(func() {
			svc.SetAfterManualApplyDBHookForTest(nil)
			svc.SetBeforeManualApplyReloadHookForTest(nil)
		})

		_, _ = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID)

		if !errors.Is(ownedErr, tunnel.ErrConflict) {
			t.Fatalf("expected UpsertOwnedProxy during in-flight publish rejected with ErrConflict, got: %v", ownedErr)
		}
		pubProxies, err := svc.ListPublishedProxies(ctx, srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(pubProxies) != 1 || pubProxies[0].Name != "old-name" {
			t.Fatalf("expected only reverted manual proxy old-name in applied, got %+v", pubProxies)
		}
	})

	t.Run("delete_manual_proxy_gap_blocks_owned_same_domain", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		svc := setupLoopbackTunnelService(t, env, nil)
		srv := newTestTunnelServer(t, svc, "sys-iso-domain", false)
		en := true
		pxy, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
			Name:          "manual-blog",
			ProxyType:     "https",
			LocalIP:       "127.0.0.1",
			LocalPort:     18443,
			CustomDomains: []string{"blog.example.com"},
			Enabled:       &en,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, srv.ID)

		if err := svc.DeleteProxy(ctx, "admin", "127.0.0.1", pxy.ID); err != nil {
			t.Fatal(err)
		}
		prev, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
		if err != nil {
			t.Fatal(err)
		}

		var ownedErr error
		svc.SetAfterManualApplyDBHookForTest(func(string) {
			_, ownedErr = svc.UpsertOwnedProxy(ctx, "exposure:exp-gap-domain", srv.ID, tunnel.OwnedProxySpec{
				Name:          "different-owned-name",
				ProxyType:     "https",
				LocalIP:       "127.0.0.1",
				LocalPort:     18443,
				CustomDomains: []string{"blog.example.com"},
				Enabled:       true,
			})
		})
		svc.SetBeforeManualApplyReloadHookForTest(func(string) error {
			return errors.New("simulated reload failure forcing revert")
		})
		t.Cleanup(func() {
			svc.SetAfterManualApplyDBHookForTest(nil)
			svc.SetBeforeManualApplyReloadHookForTest(nil)
		})

		_, _ = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID)

		if !errors.Is(ownedErr, tunnel.ErrConflict) {
			t.Fatalf("expected UpsertOwnedProxy claiming pending-deleted domain rejected with ErrConflict, got: %v", ownedErr)
		}
		pubProxies, err := svc.ListPublishedProxies(ctx, srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(pubProxies) != 1 || pubProxies[0].Name != "manual-blog" {
			t.Fatalf("expected only reverted manual-blog in applied, got %+v", pubProxies)
		}
	})

	t.Run("agent_hot_sync_during_inflight_publish_survives_manual_revert", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		oldTok := env.createFRPSecret(t, "agent-tok-old", "old-agent-tok")
		newTok := env.createFRPSecret(t, "agent-tok-new", "new-agent-tok")
		caPEM, _ := generateTestSelfSignedCertAndKey(t)

		agentCol, err := env.app.FindCollectionByNameOrId(collections.CollectionAgents)
		if err != nil {
			t.Fatal(err)
		}
		agentRec := core.NewRecord(agentCol)
		agentRec.Set("name", "VPS-Gap")
		agentRec.Set("url", "https://127.0.0.1:9443")
		agentRec.Set("spki_sha256", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
		agentRec.Set("enabled", true)
		agentRec.Set("status", "online")
		if err := env.app.Save(agentRec); err != nil {
			t.Fatal(err)
		}
		agentID := agentRec.Id

		prov := &stubAgentProvider{
			spec: &tunnel.AgentLinkedServerSpec{
				AgentID:        agentID,
				AgentName:      "VPS-Gap",
				ServerAddr:     "127.0.0.1",
				ServerPort:     7000,
				AuthSecretID:   oldTok,
				FRPSCACertPEM:  caPEM,
				FRPSServerName: "frps.example.com",
			},
		}
		svc := setupLoopbackTunnelService(t, env, prov)

		en := false
		srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:    "agent-linked-srv",
			AgentID: agentID,
			Enabled: &en,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, srv.ID)

		// 发起一次手动修改（修改描述），并在 DB 提交后、热加载失败回滚前触发 OnAgentFRPSConfigApplied（端口 7443 + 新 token）。
		if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
			Name:        "agent-linked-srv",
			AgentID:     agentID,
			Description: "trigger manual plan",
			Enabled:     &en,
		}); err != nil {
			t.Fatal(err)
		}
		prev, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
		if err != nil {
			t.Fatal(err)
		}

		svc.SetAfterManualApplyDBHookForTest(func(string) {
			prov.mu.Lock()
			prov.spec.ServerPort = 7443
			prov.spec.AuthSecretID = newTok
			prov.mu.Unlock()
			svc.OnAgentFRPSConfigApplied(ctx, agentID)
		})
		svc.SetBeforeManualApplyReloadHookForTest(func(string) error {
			return errors.New("simulated reload failure forcing revert")
		})
		t.Cleanup(func() {
			svc.SetAfterManualApplyDBHookForTest(nil)
			svc.SetBeforeManualApplyReloadHookForTest(nil)
		})

		_, _ = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID)

		// 回滚完成后，服务器期望列与已发布 applied 必须都保持最新 Agent 配置（7443 / newTok），不得被回滚覆盖回 7000 / oldTok。
		pubSrv, err := svc.GetPublishedServer(ctx, srv.ID)
		if err != nil {
			t.Fatalf("GetPublishedServer: %v", err)
		}
		if pubSrv.ServerPort != 7443 {
			t.Fatalf("manual revert clobbered synced agent applied port: got %d, want 7443", pubSrv.ServerPort)
		}
		rec, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		if rec.GetInt("server_port") != 7443 || rec.GetString("auth_secret") != newTok {
			t.Fatalf("expected desired server_port=7443 auth_secret=%s, got port=%d secret=%s", newTok, rec.GetInt("server_port"), rec.GetString("auth_secret"))
		}

		// 再覆盖 OpDelete 路径：物理删除服务器后、回滚重建前触发 OnAgentFRPSConfigApplied（端口 8443），回滚重建后同样同步至 8443。
		svc.SetAfterManualApplyDBHookForTest(nil)
		svc.SetBeforeManualApplyReloadHookForTest(nil)
		if err := svc.DeleteServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
			t.Fatal(err)
		}
		delPrev, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		svc.SetAfterManualApplyDBHookForTest(func(string) {
			prov.mu.Lock()
			prov.spec.ServerPort = 8443
			prov.mu.Unlock()
			svc.OnAgentFRPSConfigApplied(ctx, agentID)
		})
		svc.SetBeforeManualApplyReloadHookForTest(func(string) error {
			return errors.New("simulated delete reload failure forcing recreate revert")
		})
		_, _ = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", delPrev.PlanID)

		recAfterDel, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID)
		if err != nil {
			t.Fatalf("FindRecordById after delete revert: %v", err)
		}
		if recAfterDel.GetInt("server_port") != 8443 {
			t.Fatalf("expected desired server_port=8443 after delete revert, got %d", recAfterDel.GetInt("server_port"))
		}
		var appliedMap map[string]any
		if err := json.Unmarshal([]byte(recAfterDel.GetString("applied")), &appliedMap); err != nil {
			t.Fatalf("unmarshal applied after delete revert: %v", err)
		}
		if gotPort, _ := appliedMap["server_port"].(float64); int(gotPort) != 8443 {
			t.Fatalf("manual delete revert clobbered synced agent applied port: got %v, want 8443", appliedMap["server_port"])
		}
	})
}

// TestInFlightServerDeleteProtectsServerNameFromCreateUpdateAndImport 验证待删服务器在物理删除到回滚窗口内保留其名称，
// 禁止并发 CreateServer、UpdateServer 改名或 ConfirmPoduxImport 抢占，从而确保失败时可无冲突重建原服务器。
func TestInFlightServerDeleteProtectsServerNameFromCreateUpdateAndImport(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srvDel := newTestTunnelServer(t, svc, "protected-edge", false)
	srvOther := newTestTunnelServer(t, svc, "other-edge", false)
	en := true
	if _, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srvDel.ID, tunnel.ProxyInput{
		Name: "keep-me", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 19001, RemotePort: 29001, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, "")

	if err := svc.DeleteServer(ctx, "admin", "127.0.0.1", srvDel.ID); err != nil {
		t.Fatal(err)
	}
	prev, err := svc.PreviewPendingChanges(ctx, "admin", srvDel.ID)
	if err != nil {
		t.Fatal(err)
	}

	var createErr, renameErr, importErr error
	svc.SetAfterManualApplyDBHookForTest(func(string) {
		tlsOff := false
		dis := false
		_, createErr = svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name: "protected-edge", ServerAddr: "127.0.0.1", ServerPort: 7001, AuthMethod: "none",
			Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &dis,
		})
		_, renameErr = svc.UpdateServer(ctx, "admin", "127.0.0.1", srvOther.ID, tunnel.ServerInput{
			Name: "protected-edge", ServerAddr: "127.0.0.1", ServerPort: 7000, AuthMethod: "none",
			Transport: frpengine.TransportSpec{Protocol: "tcp", TLS: frpengine.TLSTransport{Enable: &tlsOff}}, Enabled: &dis,
		})
		tomlBody := []byte("serverAddr = \"127.0.0.1\"\nserverPort = 7002\n")
		_, importErr = svc.ConfirmPoduxImport(ctx, "admin", "127.0.0.1", tomlBody, "protected-edge.toml", tunnel.ImportConfirmOptions{
			ServerNameOverride: "protected-edge",
			ConflictMode:       tunnel.ConflictSkip,
		})
	})
	svc.SetBeforeManualApplyReloadHookForTest(func(string) error {
		return errors.New("simulated failure forcing delete revert")
	})
	t.Cleanup(func() {
		svc.SetAfterManualApplyDBHookForTest(nil)
		svc.SetBeforeManualApplyReloadHookForTest(nil)
	})

	resp, _ := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prev.PlanID)

	if !errors.Is(createErr, tunnel.ErrConflict) {
		t.Fatalf("expected CreateServer during in-flight OpDelete rejected with ErrConflict, got: %v", createErr)
	}
	if !errors.Is(renameErr, tunnel.ErrConflict) {
		t.Fatalf("expected UpdateServer rename during in-flight OpDelete rejected with ErrConflict, got: %v", renameErr)
	}
	if !errors.Is(importErr, tunnel.ErrConflict) {
		t.Fatalf("expected ConfirmPoduxImport(skip) during in-flight OpDelete rejected with ErrConflict, got: %v", importErr)
	}
	if resp == nil || resp.Result == nil || len(resp.Result.Steps) == 0 || resp.Result.Steps[0].Status != "reverted" {
		t.Fatalf("expected clean revert of deleted server, got resp=%+v", resp)
	}
	restored, err := svc.GetServer(ctx, srvDel.ID)
	if err != nil || restored.Name != "protected-edge" {
		t.Fatalf("deleted server was not restored cleanly after revert: dto=%+v err=%v", restored, err)
	}
}

// TestCrossServerConcurrentPublishSerializedToPreventVisitorPortOverlap 验证跨服务器手动发布采用模块级互斥，
// 防止 S1 释放端口后尚未热加载即回滚的窗口内，S2 并发发布占用了 S1 回滚要恢复的同一访问者端口。
func TestCrossServerConcurrentPublishSerializedToPreventVisitorPortOverlap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	s1 := newTestTunnelServer(t, svc, "cross-s1", false)
	s2 := newTestTunnelServer(t, svc, "cross-s2", false)
	sk := env.createFRPSecret(t, "cross-vis-sk", "cross-secret-key")
	en := true

	v1, err := svc.CreateVisitor(ctx, "admin", "127.0.0.1", s1.ID, tunnel.VisitorInput{
		Name: "v1", VisitorType: "stcp", ServerName: "svc-a", SecretKey: sk,
		BindAddr: "127.0.0.1", BindPort: 16200, Enabled: &en,
	})
	if err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, "")

	// S1 将 v1 端口改为 16201，S2 新建占用 16200 的 v2（在编辑期 S1 期望已为 16201，所以 S2 创建成功）。
	if _, err := svc.UpdateVisitor(ctx, "admin", "127.0.0.1", v1.ID, tunnel.VisitorInput{
		Name: "v1", VisitorType: "stcp", ServerName: "svc-a", SecretKey: sk,
		BindAddr: "127.0.0.1", BindPort: 16201, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateVisitor(ctx, "admin", "127.0.0.1", s2.ID, tunnel.VisitorInput{
		Name: "v2", VisitorType: "stcp", ServerName: "svc-b", SecretKey: sk,
		BindAddr: "127.0.0.1", BindPort: 16200, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}

	planA, err := svc.PreviewPendingChanges(ctx, "admin", s1.ID)
	if err != nil {
		t.Fatal(err)
	}

	var planBPreviewErr, planBApplyErr error
	var planBApplied bool
	svc.SetAfterManualApplyDBHookForTest(func(sid string) {
		if sid != s1.ID {
			return
		}
		prevB, pErr := svc.PreviewPendingChanges(ctx, "admin", s2.ID)
		planBPreviewErr = pErr
		if pErr == nil && prevB != nil && prevB.PlanID != "" {
			respB, aErr := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", prevB.PlanID)
			planBApplyErr = aErr
			if aErr == nil && respB != nil && respB.Success {
				planBApplied = true
			}
		}
	})
	svc.SetBeforeManualApplyReloadHookForTest(func(sid string) error {
		if sid == s1.ID {
			return errors.New("simulated S1 reload failure forcing revert to 16200")
		}
		return nil
	})
	t.Cleanup(func() {
		svc.SetAfterManualApplyDBHookForTest(nil)
		svc.SetBeforeManualApplyReloadHookForTest(nil)
	})

	_, _ = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", planA.PlanID)

	if planBApplied {
		t.Fatalf("concurrent cross-server Plan B applied while Plan A was in-flight and later reverted to 16200 (dual applied listeners on 127.0.0.1:16200)")
	}
	if !errors.Is(planBPreviewErr, tunnel.ErrConflict) && !errors.Is(planBApplyErr, tunnel.ErrConflict) {
		t.Fatalf("expected ErrConflict blocking concurrent cross-server publish/preview, got previewErr=%v applyErr=%v", planBPreviewErr, planBApplyErr)
	}
}

// TestListServerStatusesSkipsUnpublishedDraftsAndSortsByPublishedName 验证 ListServerStatuses：
//  1. 跳过从未发布（applied 为空）的草稿服务器，不向 netdiag/MCP 泄露草稿状态；
//  2. 保留已发布但 ap.Enabled == false 的服务器；
//  3. 按已发布名称 ap.Name 排序，不受未发布改名草稿干扰。
func TestListServerStatusesSkipsUnpublishedDraftsAndSortsByPublishedName(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	// 1. 未发布草稿服务器（永远不应出现在外部状态视图）。
	_ = newTestTunnelServer(t, svc, "aaa-unpublished-draft", false)

	// 2. 已发布禁用服务器 zzz-published，随后草稿改名为 000-draft-rename（排序仍须按已发布名 zzz-published）。
	srvZ := newTestTunnelServer(t, svc, "zzz-published", false)
	publishTunnelChanges(t, svc, srvZ.ID)
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srvZ.ID, tunnel.ServerInput{
		Name: "000-draft-rename", ServerAddr: "127.0.0.1", ServerPort: 7000, AuthMethod: "none",
	}); err != nil {
		t.Fatal(err)
	}

	// 3. 已发布启用服务器 mmm-published。
	srvM := newTestTunnelServer(t, svc, "mmm-published", true)
	publishTunnelChanges(t, svc, srvM.ID)

	statuses, err := svc.ListServerStatuses(ctx)
	if err != nil {
		t.Fatalf("ListServerStatuses: %v", err)
	}
	if len(statuses) != 2 {
		t.Fatalf("expected only 2 published servers (skipping unpublished draft), got %d: %+v", len(statuses), statuses)
	}
	if statuses[0].Name != "mmm-published" || !statuses[0].Enabled {
		t.Fatalf("expected statuses[0] to be published enabled mmm-published, got %+v", statuses[0])
	}
	if statuses[1].Name != "zzz-published" || statuses[1].Enabled {
		t.Fatalf("expected statuses[1] to be published disabled zzz-published sorted by published name, got %+v", statuses[1])
	}
}

// TestPreviewPendingChangesRejectedDuringInFlightPublish 验证在手动发布 DB 提交到热加载间隙内，
// 单服务器与全量 PreviewPendingChanges 均返回 ErrConflict，绝不读取中间态并谎报 Noop: true。
func TestPreviewPendingChangesRejectedDuringInFlightPublish(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srv := newTestTunnelServer(t, svc, "preview-gap-srv", false)
	plan, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
	if err != nil {
		t.Fatalf("PreviewPendingChanges: %v", err)
	}

	var singleErr, globalErr error
	var singleNoop, globalNoop bool
	svc.SetBeforeManualApplyReloadHookForTest(func(sid string) error {
		if sid != srv.ID {
			return nil
		}
		if p1, e1 := svc.PreviewPendingChanges(ctx, "admin", srv.ID); e1 != nil {
			singleErr = e1
		} else if p1 != nil {
			singleNoop = p1.Noop
		}
		if p2, e2 := svc.PreviewPendingChanges(ctx, "admin", ""); e2 != nil {
			globalErr = e2
		} else if p2 != nil {
			globalNoop = p2.Noop
		}
		return nil
	})
	defer svc.SetBeforeManualApplyReloadHookForTest(nil)

	if _, err := svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", plan.PlanID); err != nil {
		t.Fatalf("ApplyPendingPlan: %v", err)
	}
	if !errors.Is(singleErr, tunnel.ErrConflict) {
		t.Fatalf("expected single-server PreviewPendingChanges during in-flight publish to return ErrConflict, got err=%v noop=%v", singleErr, singleNoop)
	}
	if !errors.Is(globalErr, tunnel.ErrConflict) {
		t.Fatalf("expected global PreviewPendingChanges during in-flight publish to return ErrConflict, got err=%v noop=%v", globalErr, globalNoop)
	}
}

// TestDiscardPendingChangesBlockedDuringInFlightOpDelete 验证在途 OpDelete 物理删库到回滚窗口内，
// 无论单机放弃其他服务器、全局放弃还是单机放弃待删服务器自身，均返回 ErrConflict（409），
// 防止放弃操作抢占保留服务器名导致回滚唯一约束失败、原服务器及子行永久丢失。
func TestDiscardPendingChangesBlockedDuringInFlightOpDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	s1 := newTestTunnelServer(t, svc, "s1-orig", false)
	s2 := newTestTunnelServer(t, svc, "alpha", false)
	en := true
	if _, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", s1.ID, tunnel.ProxyInput{
		Name: "biz-proxy", ProxyType: "tcp", LocalIP: "127.0.0.1", LocalPort: 19011, RemotePort: 29011, Enabled: &en,
	}); err != nil {
		t.Fatal(err)
	}
	publishTunnelChanges(t, svc, "")

	// S2 草稿改名为 s2-draft（原 applied.Name 仍为 "alpha"），S1 草稿改名为 "alpha" 并标记待删除。
	dis := false
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", s2.ID, tunnel.ServerInput{
		Name:       "s2-draft",
		ServerAddr: "127.0.0.1",
		ServerPort: 7000,
		AuthMethod: "none",
		Enabled:    &dis,
	}); err != nil {
		t.Fatalf("UpdateServer s2: %v", err)
	}
	if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", s1.ID, tunnel.ServerInput{
		Name:       "alpha",
		ServerAddr: "127.0.0.1",
		ServerPort: 7000,
		AuthMethod: "none",
		Enabled:    &dis,
	}); err != nil {
		t.Fatalf("UpdateServer s1: %v", err)
	}
	if err := svc.DeleteServer(ctx, "admin", "127.0.0.1", s1.ID); err != nil {
		t.Fatalf("DeleteServer s1: %v", err)
	}

	delPlan, err := svc.PreviewPendingChanges(ctx, "admin", s1.ID)
	if err != nil {
		t.Fatalf("PreviewPendingChanges(s1): %v", err)
	}

	var (
		discardS2Err     error
		discardGlobalErr error
		discardS1Err     error
	)
	svc.SetAfterManualApplyDBHookForTest(func(sid string) {
		if sid != s1.ID {
			return
		}
		_, discardS2Err = svc.DiscardPendingChanges(ctx, "admin", "127.0.0.1", s2.ID)
		_, discardGlobalErr = svc.DiscardPendingChanges(ctx, "admin", "127.0.0.1", "")
		_, discardS1Err = svc.DiscardPendingChanges(ctx, "admin", "127.0.0.1", s1.ID)
	})
	svc.SetBeforeManualApplyReloadHookForTest(func(sid string) error {
		if sid == s1.ID {
			return errors.New("simulated post-delete failure forcing revert")
		}
		return nil
	})
	t.Cleanup(func() {
		svc.SetAfterManualApplyDBHookForTest(nil)
		svc.SetBeforeManualApplyReloadHookForTest(nil)
	})

	_, _ = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", delPlan.PlanID)

	if !errors.Is(discardS2Err, tunnel.ErrConflict) {
		t.Fatalf("expected DiscardPendingChanges(s2) during in-flight OpDelete to return ErrConflict, got: %v", discardS2Err)
	}
	if !errors.Is(discardGlobalErr, tunnel.ErrConflict) {
		t.Fatalf("expected global DiscardPendingChanges during in-flight OpDelete to return ErrConflict, got: %v", discardGlobalErr)
	}
	if !errors.Is(discardS1Err, tunnel.ErrConflict) {
		t.Fatalf("expected DiscardPendingChanges(s1) during in-flight OpDelete to return ErrConflict (not ErrNotFound), got: %v", discardS1Err)
	}

	// 验证 S1 及其业务代理完整回滚重建，未被永久丢失。
	recreatedS1, err := env.app.FindRecordById(collections.CollectionFRPServers, s1.ID)
	if err != nil {
		t.Fatalf("S1 was permanently lost after revert: %v", err)
	}
	if recreatedS1.GetString("name") != "alpha" {
		t.Fatalf("expected recreated S1 name=alpha, got %q", recreatedS1.GetString("name"))
	}
	pxies, err := svc.ListProxies(ctx, s1.ID)
	if err != nil || len(pxies) != 1 || pxies[0].Name != "biz-proxy" {
		t.Fatalf("expected S1 proxy biz-proxy restored on revert, got %+v err=%v", pxies, err)
	}
}

// TestInFlightManualPublishProtectsReferencedAgentAndSecrets 验证在途手动发布与回滚窗口内，
// CheckAgentReferences 与 FindSecretReferences 均纳入本 Plan Before/After 引用的 Agent 与密钥，
// 阻止间隙内删除导致回滚外键失败丢服务器或重启失败留悬空密钥。
func TestInFlightManualPublishProtectsReferencedAgentAndSecrets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("op_delete_protects_linked_agent_until_revert", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		tokID := env.createFRPSecret(t, "agent-tok-guard", "tok-secret-value")
		caPEM, _ := generateTestSelfSignedCertAndKey(t)

		agentsCol, err := env.app.FindCollectionByNameOrId(collections.CollectionAgents)
		if err != nil {
			t.Fatal(err)
		}
		agentRec := core.NewRecord(agentsCol)
		agentRec.Set("name", "VPS-InFlight-Guard")
		agentRec.Set("url", "https://127.0.0.1:9443")
		agentRec.Set("spki_sha256", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
		agentRec.Set("enabled", true)
		agentRec.Set("status", "online")
		if err := env.app.Save(agentRec); err != nil {
			t.Fatal(err)
		}
		agentID := agentRec.Id

		prov := &stubAgentProvider{
			spec: &tunnel.AgentLinkedServerSpec{
				AgentID:        agentID,
				AgentName:      "VPS-InFlight-Guard",
				ServerAddr:     "127.0.0.1",
				ServerPort:     7000,
				AuthSecretID:   tokID,
				FRPSCACertPEM:  caPEM,
				FRPSServerName: "frps.example.com",
			},
		}
		svc := setupLoopbackTunnelService(t, env, prov)

		dis := false
		srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:    "agent-srv-guard",
			AgentID: agentID,
			Enabled: &dis,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, srv.ID)

		if err := svc.DeleteServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
			t.Fatal(err)
		}
		delPlan, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
		if err != nil {
			t.Fatal(err)
		}

		var (
			refsDuringGap []string
			refCheckErr   error
			agentDeleted  bool
		)
		svc.SetAfterManualApplyDBHookForTest(func(sid string) {
			if sid != srv.ID {
				return
			}
			refsDuringGap, refCheckErr = svc.CheckAgentReferences(ctx, agentID)
			if refCheckErr == nil && len(refsDuringGap) == 0 {
				if rec, fErr := env.app.FindRecordById(collections.CollectionAgents, agentID); fErr == nil {
					if dErr := env.app.Delete(rec); dErr == nil {
						agentDeleted = true
					}
				}
			}
		})
		svc.SetBeforeManualApplyReloadHookForTest(func(sid string) error {
			if sid == srv.ID {
				return errors.New("simulated failure forcing OpDelete revert")
			}
			return nil
		})
		t.Cleanup(func() {
			svc.SetAfterManualApplyDBHookForTest(nil)
			svc.SetBeforeManualApplyReloadHookForTest(nil)
		})

		_, _ = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", delPlan.PlanID)

		if refCheckErr != nil {
			t.Fatalf("CheckAgentReferences returned error: %v", refCheckErr)
		}
		if len(refsDuringGap) == 0 {
			t.Fatalf("expected CheckAgentReferences to protect linked agent %s during in-flight OpDelete, got 0 refs (agentDeleted=%v)", agentID, agentDeleted)
		}
		if _, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID); err != nil {
			t.Fatalf("expected server %s recreated on revert, got err=%v", srv.ID, err)
		}
	})

	t.Run("op_update_and_op_delete_protect_before_secrets_until_revert", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		svc := setupLoopbackTunnelService(t, env, nil)
		env.secretSvc.RegisterNamedRefChecker("tunnel", svc.FindSecretReferences)

		secOld := env.createFRPSecret(t, "srv-tok-old", "old-token")
		secNew := env.createFRPSecret(t, "srv-tok-new", "new-token")
		pxySec := env.createFRPSecret(t, "pxy-sk-old", "pxy-secret")

		dis := false
		srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:       "secret-guard-srv",
			ServerAddr: "127.0.0.1",
			ServerPort: 7000,
			AuthMethod: "token",
			AuthSecret: secOld,
			Enabled:    &dis,
		})
		if err != nil {
			t.Fatal(err)
		}
		en := true
		if _, err := svc.CreateProxy(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ProxyInput{
			Name:      "stcp-sec",
			ProxyType: "stcp",
			LocalIP:   "127.0.0.1",
			LocalPort: 19022,
			SecretKey: pxySec,
			Enabled:   &en,
		}); err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, srv.ID)

		// 场景 1：OpUpdate 替换服务器密钥 secOld -> secNew，在途窗口内不得允许删除 secOld。
		if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
			Name:       "secret-guard-srv",
			ServerAddr: "127.0.0.1",
			ServerPort: 7000,
			AuthMethod: "token",
			AuthSecret: secNew,
			Enabled:    &dis,
		}); err != nil {
			t.Fatal(err)
		}
		updPlan, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
		if err != nil {
			t.Fatal(err)
		}

		var updDelErr error
		svc.SetAfterManualApplyDBHookForTest(func(sid string) {
			if sid == srv.ID {
				updDelErr = env.secretSvc.Delete(ctx, "admin", "127.0.0.1", secOld)
			}
		})
		svc.SetBeforeManualApplyReloadHookForTest(func(sid string) error {
			if sid == srv.ID {
				return errors.New("simulated OpUpdate reload failure forcing revert")
			}
			return nil
		})
		_, _ = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", updPlan.PlanID)
		svc.SetAfterManualApplyDBHookForTest(nil)
		svc.SetBeforeManualApplyReloadHookForTest(nil)

		if !errors.Is(updDelErr, secret.ErrInUse) {
			t.Fatalf("expected secretSvc.Delete(secOld) during in-flight OpUpdate to fail with ErrInUse, got: %v", updDelErr)
		}
		if _, err := env.secretSvc.Get(ctx, secOld); err != nil {
			t.Fatalf("secOld must still exist after OpUpdate revert: %v", err)
		}

		// 场景 2：OpDelete 物理删库后、回滚前，secOld 与 pxySec 均受保护不得被删。
		if err := svc.DeleteServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
			t.Fatal(err)
		}
		delPlan, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		var delSrvSecErr, delPxySecErr error
		svc.SetAfterManualApplyDBHookForTest(func(sid string) {
			if sid == srv.ID {
				delSrvSecErr = env.secretSvc.Delete(ctx, "admin", "127.0.0.1", secOld)
				delPxySecErr = env.secretSvc.Delete(ctx, "admin", "127.0.0.1", pxySec)
			}
		})
		svc.SetBeforeManualApplyReloadHookForTest(func(sid string) error {
			if sid == srv.ID {
				return errors.New("simulated OpDelete reload failure forcing revert")
			}
			return nil
		})
		_, _ = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", delPlan.PlanID)
		svc.SetAfterManualApplyDBHookForTest(nil)
		svc.SetBeforeManualApplyReloadHookForTest(nil)

		if !errors.Is(delSrvSecErr, secret.ErrInUse) {
			t.Fatalf("expected secretSvc.Delete(secOld) during in-flight OpDelete to fail with ErrInUse, got: %v", delSrvSecErr)
		}
		if !errors.Is(delPxySecErr, secret.ErrInUse) {
			t.Fatalf("expected secretSvc.Delete(pxySec) during in-flight OpDelete to fail with ErrInUse, got: %v", delPxySecErr)
		}
		if _, err := env.secretSvc.Get(ctx, secOld); err != nil {
			t.Fatalf("secOld must still exist after OpDelete revert: %v", err)
		}
		if _, err := env.secretSvc.Get(ctx, pxySec); err != nil {
			t.Fatalf("pxySec must still exist after OpDelete revert: %v", err)
		}
	})
}

type hookedAgentProvider struct {
	mu        sync.Mutex
	spec      *tunnel.AgentLinkedServerSpec
	onResolve func(spec *tunnel.AgentLinkedServerSpec)
}

func (p *hookedAgentProvider) LockAgentLink(string) func() {
	return func() {}
}

func (p *hookedAgentProvider) ResolveLinkedServerConfig(_ context.Context, _ string) (*tunnel.AgentLinkedServerSpec, error) {
	p.mu.Lock()
	cp := *p.spec
	cb := p.onResolve
	p.mu.Unlock()
	if cb != nil {
		cb(&cp)
	}
	return &cp, nil
}

// TestAgentFRPSHotSyncSerializesConcurrentABAAndOpDeleteTOCTOU 验证：
//  1. 同一 Agent 的延后重放与实时热同步必须按 agentID 串行化且在锁内读取最新配置，绝不发生 ABA 旧端口倒退覆盖；
//  2. 热同步通过初始检查后、扫描 frp_servers 前发生并发 OpDelete 与回滚，仍能准确感知在途发布/代次推进并同步最新配置。
func TestAgentFRPSHotSyncSerializesConcurrentABAAndOpDeleteTOCTOU(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("concurrent_replay_and_realtime_sync_prevent_aba_port_regression", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		tok7443 := env.createFRPSecret(t, "agent-tok-7443", "tok-7443")
		tok8443 := env.createFRPSecret(t, "agent-tok-8443", "tok-8443")
		caPEM, _ := generateTestSelfSignedCertAndKey(t)

		agentsCol, err := env.app.FindCollectionByNameOrId(collections.CollectionAgents)
		if err != nil {
			t.Fatal(err)
		}
		agentRec := core.NewRecord(agentsCol)
		agentRec.Set("name", "VPS-Sync-ABA")
		agentRec.Set("url", "https://127.0.0.1:9443")
		agentRec.Set("spki_sha256", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
		agentRec.Set("enabled", true)
		agentRec.Set("status", "online")
		if err := env.app.Save(agentRec); err != nil {
			t.Fatal(err)
		}
		agentID := agentRec.Id

		call1Entered := make(chan struct{})
		releaseCall1 := make(chan struct{})
		contendedCh := make(chan struct{})
		var call1Fired, contendedOnce atomic.Bool

		prov := &hookedAgentProvider{
			spec: &tunnel.AgentLinkedServerSpec{
				AgentID:        agentID,
				AgentName:      "VPS-Sync-ABA",
				ServerAddr:     "127.0.0.1",
				ServerPort:     7000,
				AuthSecretID:   tok7443,
				FRPSCACertPEM:  caPEM,
				FRPSServerName: "frps.example.com",
			},
		}
		svc := setupLoopbackTunnelService(t, env, prov)

		dis := false
		srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:    "agent-aba-srv",
			AgentID: agentID,
			Enabled: &dis,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, srv.ID)

		// 切换到 7443 并在首次 ResolveLinkedServerConfig 返回前暂停协程 1（模拟重放协程）。
		prov.mu.Lock()
		prov.spec.ServerPort = 7443
		prov.onResolve = func(_ *tunnel.AgentLinkedServerSpec) {
			if call1Fired.CompareAndSwap(false, true) {
				close(call1Entered)
				<-releaseCall1
			}
		}
		prov.mu.Unlock()

		svc.SetOnAgentSyncLockContendedHookForTest(func(aid string) {
			if aid == agentID && contendedOnce.CompareAndSwap(false, true) {
				close(contendedCh)
			}
		})
		defer svc.SetOnAgentSyncLockContendedHookForTest(nil)

		g1Done := make(chan struct{})
		go func() {
			svc.OnAgentFRPSConfigApplied(ctx, agentID)
			close(g1Done)
		}()

		select {
		case <-call1Entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for first OnAgentFRPSConfigApplied to resolve spec")
		}

		// Agent 配置此时进一步更新为 8443 + tok8443，发起实时热同步（协程 2）。
		prov.mu.Lock()
		prov.spec.ServerPort = 8443
		prov.spec.AuthSecretID = tok8443
		prov.mu.Unlock()

		g2Done := make(chan struct{})
		go func() {
			svc.OnAgentFRPSConfigApplied(ctx, agentID)
			close(g2Done)
		}()

		// 修复后协程 2 在按 agentID 串行锁上等待（触发 contendedCh）；修复前协程 2 直接落库 8443 并结束。
		var sawContention bool
		select {
		case <-contendedCh:
			sawContention = true
			close(releaseCall1)
		case <-g2Done:
			close(releaseCall1)
		case <-time.After(3 * time.Second):
			close(releaseCall1)
			t.Fatal("timed out waiting for concurrent OnAgentFRPSConfigApplied to contend or finish")
		}

		<-g1Done
		<-g2Done

		rec, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID)
		if err != nil {
			t.Fatal(err)
		}
		if rec.GetInt("server_port") != 8443 || rec.GetString("auth_secret") != tok8443 {
			t.Fatalf("stale replay clobbered newer agent config (ABA regression): desired port=%d secret=%s, want 8443/%s",
				rec.GetInt("server_port"), rec.GetString("auth_secret"), tok8443)
		}
		var appliedMap map[string]any
		if err := json.Unmarshal([]byte(rec.GetString("applied")), &appliedMap); err != nil {
			t.Fatal(err)
		}
		if gotPort, _ := appliedMap["server_port"].(float64); int(gotPort) != 8443 {
			t.Fatalf("stale replay clobbered applied agent port (ABA regression): got %v, want 8443", appliedMap["server_port"])
		}
		if !sawContention {
			t.Fatal("expected concurrent OnAgentFRPSConfigApplied calls on same agentID to serialize on per-agent sync lock")
		}
	})

	t.Run("op_delete_started_between_initial_check_and_scan_does_not_drop_agent_sync", func(t *testing.T) {
		env := setupTunnelTestEnv(t)
		oldTok := env.createFRPSecret(t, "agent-tok-toctou-old", "tok-old")
		newTok := env.createFRPSecret(t, "agent-tok-toctou-new", "tok-new")
		caPEM, _ := generateTestSelfSignedCertAndKey(t)

		agentsCol, err := env.app.FindCollectionByNameOrId(collections.CollectionAgents)
		if err != nil {
			t.Fatal(err)
		}
		agentRec := core.NewRecord(agentsCol)
		agentRec.Set("name", "VPS-Sync-TOCTOU")
		agentRec.Set("url", "https://127.0.0.1:9443")
		agentRec.Set("spki_sha256", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
		agentRec.Set("enabled", true)
		agentRec.Set("status", "online")
		if err := env.app.Save(agentRec); err != nil {
			t.Fatal(err)
		}
		agentID := agentRec.Id

		prov := &hookedAgentProvider{
			spec: &tunnel.AgentLinkedServerSpec{
				AgentID:        agentID,
				AgentName:      "VPS-Sync-TOCTOU",
				ServerAddr:     "127.0.0.1",
				ServerPort:     7000,
				AuthSecretID:   oldTok,
				FRPSCACertPEM:  caPEM,
				FRPSServerName: "frps.example.com",
			},
		}
		svc := setupLoopbackTunnelService(t, env, prov)

		dis := false
		srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:    "agent-toctou-srv",
			AgentID: agentID,
			Enabled: &dis,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, srv.ID)

		// 标记待删并预览 OpDelete Plan。
		if err := svc.DeleteServer(ctx, "admin", "127.0.0.1", srv.ID); err != nil {
			t.Fatal(err)
		}
		delPlan, err := svc.PreviewPendingChanges(ctx, "admin", srv.ID)
		if err != nil {
			t.Fatal(err)
		}

		// Agent 配置更新为 8443 + newTok。
		prov.mu.Lock()
		prov.spec.ServerPort = 8443
		prov.spec.AuthSecretID = newTok
		prov.mu.Unlock()

		syncBeforeScan := make(chan struct{})
		releaseSyncScan := make(chan struct{})
		opDeleteAppliedDB := make(chan struct{})
		releaseOpDeleteRevert := make(chan struct{})
		var scanPaused atomic.Bool

		svc.SetBeforeAgentSyncScanHookForTest(func(aid string) {
			if aid == agentID && scanPaused.CompareAndSwap(false, true) {
				close(syncBeforeScan)
				<-releaseSyncScan
			}
		})
		svc.SetAfterManualApplyDBHookForTest(func(sid string) {
			if sid == srv.ID {
				close(opDeleteAppliedDB)
				<-releaseOpDeleteRevert
			}
		})
		svc.SetBeforeManualApplyReloadHookForTest(func(sid string) error {
			if sid == srv.ID {
				return errors.New("simulated failure forcing OpDelete revert")
			}
			return nil
		})
		t.Cleanup(func() {
			svc.SetBeforeAgentSyncScanHookForTest(nil)
			svc.SetAfterManualApplyDBHookForTest(nil)
			svc.SetBeforeManualApplyReloadHookForTest(nil)
		})

		// 1. 启动热同步：此时尚无在途手动发布，通过入口检查后停在 FindAllRecords 之前。
		syncDone := make(chan struct{})
		go func() {
			svc.OnAgentFRPSConfigApplied(ctx, agentID)
			close(syncDone)
		}()
		select {
		case <-syncBeforeScan:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for OnAgentFRPSConfigApplied before scan")
		}

		// 2. 在此精确窗口内启动 OpDelete 并完成物理删库，停在回滚之前。
		planDone := make(chan struct{})
		go func() {
			_, _ = svc.ApplyPendingPlan(ctx, "admin", "127.0.0.1", delPlan.PlanID)
			close(planDone)
		}()
		select {
		case <-opDeleteAppliedDB:
		case <-time.After(3 * time.Second):
			close(releaseSyncScan)
			t.Fatal("timed out waiting for OpDelete DB commit")
		}

		// 3. 放行热同步执行 FindAllRecords（此时 srv 已临时不在表中），随后放行 OpDelete 回滚重建 srv。
		close(releaseSyncScan)
		<-syncDone
		close(releaseOpDeleteRevert)
		<-planDone

		rec, err := env.app.FindRecordById(collections.CollectionFRPServers, srv.ID)
		if err != nil {
			t.Fatalf("expected srv recreated on revert: %v", err)
		}
		if rec.GetInt("server_port") != 8443 || rec.GetString("auth_secret") != newTok {
			t.Fatalf("TOCTOU dropped agent sync across OpDelete+revert: desired port=%d secret=%s, want 8443/%s",
				rec.GetInt("server_port"), rec.GetString("auth_secret"), newTok)
		}
		var appliedMap map[string]any
		if err := json.Unmarshal([]byte(rec.GetString("applied")), &appliedMap); err != nil {
			t.Fatal(err)
		}
		if gotPort, _ := appliedMap["server_port"].(float64); int(gotPort) != 8443 {
			t.Fatalf("TOCTOU dropped agent sync on applied port: got %v, want 8443", appliedMap["server_port"])
		}
	})
}

func TestServerAgentLinkMutationsSerializeWithAgentFRPSHotSync(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	setupAgentEnv := func(t *testing.T, nameSuffix string) (*tunnelTestEnv, *tunnel.Service, *hookedAgentProvider, string, string, string) {
		t.Helper()
		env := setupTunnelTestEnv(t)
		tok7000 := env.createFRPSecret(t, "agent-link-tok-7000-"+nameSuffix, "tok-7000")
		tok8443 := env.createFRPSecret(t, "agent-link-tok-8443-"+nameSuffix, "tok-8443")
		caPEM, _ := generateTestSelfSignedCertAndKey(t)

		agentsCol, err := env.app.FindCollectionByNameOrId(collections.CollectionAgents)
		if err != nil {
			t.Fatal(err)
		}
		agentRec := core.NewRecord(agentsCol)
		agentRec.Set("name", "VPS-Link-"+nameSuffix)
		agentRec.Set("url", "https://127.0.0.1:9443")
		agentRec.Set("spki_sha256", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
		agentRec.Set("enabled", true)
		agentRec.Set("status", "online")
		if err := env.app.Save(agentRec); err != nil {
			t.Fatal(err)
		}
		agentID := agentRec.Id

		prov := &hookedAgentProvider{
			spec: &tunnel.AgentLinkedServerSpec{
				AgentID:        agentID,
				AgentName:      "VPS-Link-" + nameSuffix,
				ServerAddr:     "127.0.0.1",
				ServerPort:     7000,
				AuthSecretID:   tok7000,
				FRPSCACertPEM:  caPEM,
				FRPSServerName: "frps.example.com",
			},
		}
		svc := setupLoopbackTunnelService(t, env, prov)
		return env, svc, prov, agentID, tok7000, tok8443
	}

	runConcurrentHotSync := func(
		t *testing.T,
		env *tunnelTestEnv,
		svc *tunnel.Service,
		prov *hookedAgentProvider,
		agentID, tok8443 string,
		mutate func() (string, error),
	) {
		t.Helper()
		resolveEntered := make(chan struct{})
		releaseResolve := make(chan struct{})
		contendedCh := make(chan struct{})
		var resolveFired, contendedOnce atomic.Bool

		prov.mu.Lock()
		prov.onResolve = func(_ *tunnel.AgentLinkedServerSpec) {
			if resolveFired.CompareAndSwap(false, true) {
				close(resolveEntered)
				<-releaseResolve
			}
		}
		prov.mu.Unlock()

		svc.SetOnAgentSyncLockContendedHookForTest(func(aid string) {
			if aid == agentID && contendedOnce.CompareAndSwap(false, true) {
				close(contendedCh)
			}
		})
		defer svc.SetOnAgentSyncLockContendedHookForTest(nil)

		var mutatedSrvID string
		var mutateErr error
		mutateDone := make(chan struct{})
		go func() {
			mutatedSrvID, mutateErr = mutate()
			close(mutateDone)
		}()

		select {
		case <-resolveEntered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for mutation to resolve old agent spec")
		}

		// 在变更持有旧 Agent 派生值但尚未写库提交时，Agent 切到 8443 + tok8443 并触发热同步。
		prov.mu.Lock()
		prov.spec.ServerPort = 8443
		prov.spec.AuthSecretID = tok8443
		prov.mu.Unlock()

		syncDone := make(chan struct{})
		go func() {
			svc.OnAgentFRPSConfigApplied(ctx, agentID)
			close(syncDone)
		}()

		var sawContention bool
		select {
		case <-contendedCh:
			sawContention = true
			close(releaseResolve)
		case <-syncDone:
			close(releaseResolve)
		case <-time.After(3 * time.Second):
			close(releaseResolve)
			t.Fatal("timed out waiting for OnAgentFRPSConfigApplied to contend or finish")
		}

		<-mutateDone
		<-syncDone
		if mutateErr != nil {
			t.Fatalf("server mutation failed: %v", mutateErr)
		}

		rec, err := env.app.FindRecordById(collections.CollectionFRPServers, mutatedSrvID)
		if err != nil {
			t.Fatalf("reload server %s: %v", mutatedSrvID, err)
		}
		if rec.GetInt("server_port") != 8443 || rec.GetString("auth_secret") != tok8443 {
			t.Fatalf("concurrent OnAgentFRPSConfigApplied skipped unlinked mutation and left stale agent config: port=%d secret=%s, want 8443/%s",
				rec.GetInt("server_port"), rec.GetString("auth_secret"), tok8443)
		}
		if !sawContention {
			t.Fatal("expected mutation and OnAgentFRPSConfigApplied to serialize on per-agent sync lock")
		}
	}

	t.Run("create_server_serialized_with_hot_sync", func(t *testing.T) {
		env, svc, prov, agentID, _, tok8443 := setupAgentEnv(t, "create")
		dis := false
		runConcurrentHotSync(t, env, svc, prov, agentID, tok8443, func() (string, error) {
			srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
				Name:    "create-linked-srv",
				AgentID: agentID,
				Enabled: &dis,
			})
			if err != nil {
				return "", err
			}
			return srv.ID, nil
		})
	})

	t.Run("update_server_first_link_serialized_with_hot_sync", func(t *testing.T) {
		env, svc, prov, agentID, _, tok8443 := setupAgentEnv(t, "update")
		dis := false
		srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:       "update-first-link-srv",
			ServerAddr: "127.0.0.1",
			ServerPort: 6000,
			AuthMethod: "none",
			Enabled:    &dis,
		})
		if err != nil {
			t.Fatal(err)
		}
		runConcurrentHotSync(t, env, svc, prov, agentID, tok8443, func() (string, error) {
			updated, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
				Name:    "update-first-link-srv",
				AgentID: agentID,
				Enabled: &dis,
			})
			if err != nil {
				return "", err
			}
			return updated.ID, nil
		})
	})

	t.Run("rollback_server_from_snapshot_restoring_agent_serialized_with_hot_sync", func(t *testing.T) {
		env, svc, prov, agentID, tok7000, tok8443 := setupAgentEnv(t, "rollback")
		// 模拟生产环境中 agent.CheckSecretReferences 对 frps token 密钥的保护，避免解绑发布时被孤儿清理误删。
		env.secretSvc.RegisterRefCheckerForTest(func(_ context.Context, secretID string) ([]string, error) {
			if secretID == tok7000 || secretID == tok8443 {
				return []string{"agent_frps_config:" + agentID}, nil
			}
			return nil, nil
		})
		dis := false
		srv, err := svc.CreateServer(ctx, "admin", "127.0.0.1", tunnel.ServerInput{
			Name:    "rollback-agent-srv",
			AgentID: agentID,
			Enabled: &dis,
		})
		if err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, srv.ID)

		snaps, err := svc.ListServerSnapshots(ctx, srv.ID)
		if err != nil || len(snaps) == 0 {
			t.Fatalf("list snapshots: len=%d err=%v", len(snaps), err)
		}
		linkedSnapID := snaps[0].ID

		// 解绑 Agent 并发布，使期望列与 applied 均不再关联该 Agent。
		if _, err := svc.UpdateServer(ctx, "admin", "127.0.0.1", srv.ID, tunnel.ServerInput{
			Name:       "rollback-agent-srv",
			ServerAddr: "127.0.0.1",
			ServerPort: 6000,
			AuthMethod: "none",
			Enabled:    &dis,
		}); err != nil {
			t.Fatal(err)
		}
		publishTunnelChanges(t, svc, srv.ID)

		runConcurrentHotSync(t, env, svc, prov, agentID, tok8443, func() (string, error) {
			if _, err := svc.RollbackServerFromSnapshot(ctx, "admin", "127.0.0.1", srv.ID, linkedSnapID); err != nil {
				return "", err
			}
			return srv.ID, nil
		})
	})
}
