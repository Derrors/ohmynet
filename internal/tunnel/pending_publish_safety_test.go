package tunnel_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/collections"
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
	ctx := context.Background()
	env := setupTunnelTestEnv(t)
	svc := setupLoopbackTunnelService(t, env, nil)

	srvA := newTestTunnelServer(t, svc, "scope-a", false)
	srvB := newTestTunnelServer(t, svc, "scope-b", false)

	env.authSvc.SetSetupToken("setup-tok-scope", "test")
	adminRes, _, err := env.authSvc.Setup(ctx, "127.0.0.1", auth.SetupInput{
		Token:    "setup-tok-scope",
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
		{"discard_conflict_query_body", "/api/tunnel/pending/discard?server_id=" + srvA.ID, `{"server_id":"` + srvB.ID + `"}`},
		{"preview_wrong_type", "/api/tunnel/plans/preview", `{"server_id":123}`},
		{"preview_not_json", "/api/tunnel/plans/preview", `not-json`},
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
