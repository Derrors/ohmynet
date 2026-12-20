package traffic_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/coder/websocket"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type testDeleteEnv struct {
	app        core.App
	rootDir    string
	netMgr     *netx.Manager
	auditSvc   *audit.Service
	mihomoSvc  *mihomo.Service
	trafficSvc *traffic.Service
	wsSrv      *httptest.Server
	pushCh     chan string
	connCount  *atomic.Int32
}

func setupDeleteLifecycleEnv(t *testing.T) *testDeleteEnv {
	t.Helper()
	var connCount atomic.Int32
	pushCh := make(chan string, 16)
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"1.19.1"}`))
			return
		}
		wsConn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer wsConn.CloseNow()
		connCount.Add(1)
		sessCtx, sessCancel := context.WithCancel(r.Context())
		defer sessCancel()
		go func() {
			defer sessCancel()
			for {
				if _, _, err := wsConn.Read(sessCtx); err != nil {
					return
				}
			}
		}()
		for {
			select {
			case msg := <-pushCh:
				if err := wsConn.Write(sessCtx, websocket.MessageText, []byte(msg)); err != nil {
					return
				}
			case <-sessCtx.Done():
				return
			}
		}
	}))
	t.Cleanup(wsSrv.Close)

	app := pbtest.NewApp(t)
	rootDir := t.TempDir()
	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	auditSvc := audit.NewService(app, nil)
	mihomoSvc, err := mihomo.NewService(mihomo.ServiceConfig{
		App:    app,
		NetMgr: netMgr,
		Audit:  auditSvc,
		HubOptions: &mihomo.HubOptions{
			ReconnectBase: 20 * time.Millisecond,
			ReconnectMax:  50 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mihomoSvc.Stop)

	trafficSvc, err := traffic.NewService(traffic.ServiceConfig{
		App:           app,
		DataRootDir:   rootDir,
		NetMgr:        netMgr,
		Mihomo:        mihomoSvc,
		UserLookup:    func(string) (string, bool, error) { return "", true, nil },
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	trafficSvc.SetDeviceIPIndexReader(func(context.Context) (map[string]traffic.DeviceIPSummary, error) {
		return nil, nil
	})
	t.Cleanup(trafficSvc.Stop)

	return &testDeleteEnv{
		app:        app,
		rootDir:    rootDir,
		netMgr:     netMgr,
		auditSvc:   auditSvc,
		mihomoSvc:  mihomoSvc,
		trafficSvc: trafficSvc,
		wsSrv:      wsSrv,
		pushCh:     pushCh,
		connCount:  &connCount,
	}
}

func (e *testDeleteEnv) waitForConnCount(t *testing.T, want int32) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if e.connCount.Load() >= want {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for WS connection count >= %d (got %d)", want, e.connCount.Load())
}

func makeTestTrafficFrame(id string, up, down int64) string {
	b, _ := json.Marshal(map[string]any{
		"connections": []any{
			map[string]any{
				"id":       id,
				"start":    time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano),
				"upload":   up,
				"download": down,
				"chains":   []string{"Proxy"},
				"rule":     "Match",
				"metadata": map[string]any{
					"host":          id + ".example.com",
					"destinationIP": "203.0.113.10",
					"sourceIP":      "192.168.1.20",
				},
			},
		},
	})
	return string(b)
}

func (e *testDeleteEnv) pushAndWaitRealtime(t *testing.T, instID, frameID string, up, down int64) {
	t.Helper()
	e.pushCh <- makeTestTrafficFrame(frameID, up, down)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		gotUp, gotDown, _ := e.trafficSvc.Realtime().SummaryDelta(instID)
		if gotUp == up && gotDown == down {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	gotUp, gotDown, _ := e.trafficSvc.Realtime().SummaryDelta(instID)
	t.Fatalf("timed out waiting for realtime delta (%d,%d), got (%d,%d)", up, down, gotUp, gotDown)
}

func queryStoredDomainTraffic(t *testing.T, svc *traffic.Service, instID string) (int64, int64) {
	t.Helper()
	var up, down int64
	if err := svc.DB().ReadDB().QueryRow(
		`SELECT COALESCE(SUM(total_upload),0), COALESCE(SUM(total_download),0) FROM domain_stats WHERE instance_id = ?`,
		instID,
	).Scan(&up, &down); err != nil {
		t.Fatalf("query stored domain_stats failed: %v", err)
	}
	return up, down
}

func TestDeleteMihomoInstanceFailurePreservesHistoryAndRestoresCollection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupDeleteLifecycleEnv(t)

	enabled := true
	collectTraffic := true
	inst, err := env.mihomoSvc.CreateInstance(ctx, "admin", "127.0.0.1", mihomo.InstanceInput{
		Name:           "home-mihomo",
		ControllerURL:  env.wsSrv.URL,
		Enabled:        &enabled,
		CollectTraffic: &collectTraffic,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.trafficSvc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	env.waitForConnCount(t, 1)

	// 1. 写入第一批流量（删除前置刷盘会将其落库）
	env.pushAndWaitRealtime(t, inst.ID, "before-del", 500, 1200)

	// 2. 注入 app.Delete 失败，模拟删除 mihomo 实例记录失败
	var failDelete atomic.Bool
	failDelete.Store(true)
	env.app.OnRecordDelete(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
		if failDelete.Load() {
			return errors.New("injected delete failure")
		}
		return e.Next()
	})

	if err := env.mihomoSvc.DeleteInstance(ctx, "admin", "127.0.0.1", inst.ID, true); err == nil {
		t.Fatal("expected DeleteInstance to fail under injected error")
	}

	// 3. 断言历史流量数据完好保留且待清理标记已撤销
	if up, down := queryStoredDomainTraffic(t, env.trafficSvc, inst.ID); up != 500 || down != 1200 {
		t.Fatalf("traffic history lost after failed DeleteInstance: got (%d, %d), want (500, 1200)", up, down)
	}
	pendings, err := env.trafficSvc.DB().ListPendingInstanceCleanups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pendings) != 0 {
		t.Fatalf("expected pending cleanup marker cleared on delete abort, got %+v", pendings)
	}

	// 4. 断言采集与 Hub 连接已恢复，能继续接收并计入新快照
	env.waitForConnCount(t, 2)
	env.pushAndWaitRealtime(t, inst.ID, "after-fail", 300, 700)

	// 5. 解除故障后再次 DeleteInstance(deleteTraffic=true)，确认历史与标记均被彻底清理
	failDelete.Store(false)
	if err := env.mihomoSvc.DeleteInstance(ctx, "admin", "127.0.0.1", inst.ID, true); err != nil {
		t.Fatalf("DeleteInstance after clearing fault failed: %v", err)
	}
	if up, down := queryStoredDomainTraffic(t, env.trafficSvc, inst.ID); up != 0 || down != 0 {
		t.Fatalf("expected traffic history cleared after successful DeleteInstance, got (%d, %d)", up, down)
	}
	pendings, err = env.trafficSvc.DB().ListPendingInstanceCleanups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pendings) != 0 {
		t.Fatalf("expected 0 pending cleanups after successful delete, got %+v", pendings)
	}
}

func TestDeleteMihomoInstanceCleanupCompletesWhenRequestCtxCanceled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupDeleteLifecycleEnv(t)

	enabled := true
	collectTraffic := true
	inst, err := env.mihomoSvc.CreateInstance(ctx, "admin", "127.0.0.1", mihomo.InstanceInput{
		Name:           "cancel-after-delete",
		ControllerURL:  env.wsSrv.URL,
		Enabled:        &enabled,
		CollectTraffic: &collectTraffic,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.trafficSvc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	env.waitForConnCount(t, 1)
	env.pushAndWaitRealtime(t, inst.ID, "ctx-cancel", 500, 1200)

	// 在 app.Delete 刚提交成功、进入 OnAfterDelete 之前立即取消请求 ctx（模拟客户端断开）。
	reqCtx, reqCancel := context.WithCancel(ctx)
	defer reqCancel()
	env.app.OnRecordAfterDeleteSuccess(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
		reqCancel()
		return e.Next()
	})

	if err := env.mihomoSvc.DeleteInstance(reqCtx, "admin", "127.0.0.1", inst.ID, true); err != nil {
		t.Fatalf("post-delete cleanup must survive request ctx cancellation, got err=%v", err)
	}

	if up, down := queryStoredDomainTraffic(t, env.trafficSvc, inst.ID); up != 0 || down != 0 {
		t.Fatalf("expected traffic history cleared despite canceled request ctx, got (%d, %d)", up, down)
	}
	pendings, err := env.trafficSvc.DB().ListPendingInstanceCleanups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pendings) != 0 {
		t.Fatalf("expected pending cleanup marker cleared despite canceled request ctx, got %+v", pendings)
	}
}

func TestDeleteMihomoInstanceCleanupFailureSurfacesErrorAndRecoversOnRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := setupDeleteLifecycleEnv(t)

	enabled := true
	collectTraffic := true
	instDel, err := env.mihomoSvc.CreateInstance(ctx, "admin", "127.0.0.1", mihomo.InstanceInput{
		Name:           "to-delete-fail-cleanup",
		ControllerURL:  env.wsSrv.URL,
		Enabled:        &enabled,
		CollectTraffic: &collectTraffic,
	})
	if err != nil {
		t.Fatal(err)
	}
	collectFalse := false
	instKeep, err := env.mihomoSvc.CreateInstance(ctx, "admin", "127.0.0.1", mihomo.InstanceInput{
		Name:           "still-alive",
		ControllerURL:  env.wsSrv.URL,
		Enabled:        &enabled,
		CollectTraffic: &collectFalse,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.trafficSvc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	env.waitForConnCount(t, 1)
	env.pushAndWaitRealtime(t, instDel.ID, "fail-cleanup", 500, 1200)

	// 给仍然存活的 instKeep 预埋一条流量记录及一条陈旧 pending marker，验证重启后会丢弃陈旧标记而不删其历史。
	if _, err := env.trafficSvc.DB().WriteDB().ExecContext(ctx,
		`INSERT INTO domain_stats (instance_id, domain, total_upload, total_download, total_connections) VALUES (?, 'keep.example.com', 99, 199, 1)`,
		instKeep.ID,
	); err != nil {
		t.Fatal(err)
	}
	if err := env.trafficSvc.DB().SetPendingInstanceCleanup(ctx, instKeep.ID, true); err != nil {
		t.Fatal(err)
	}

	// 注入 traffic.db 删除失败（触发器在 DELETE FROM domain_stats 时中止事务）。
	if _, err := env.trafficSvc.DB().WriteDB().ExecContext(ctx,
		`CREATE TRIGGER fail_domain_delete BEFORE DELETE ON domain_stats BEGIN SELECT RAISE(ABORT, 'injected traffic.db cleanup failure'); END`,
	); err != nil {
		t.Fatal(err)
	}

	delErr := env.mihomoSvc.DeleteInstance(ctx, "admin", "127.0.0.1", instDel.ID, true)
	if delErr == nil {
		t.Fatal("expected DeleteInstance to return an error when post-delete cleanup fails")
	}

	// 验证审计记录明确体现 ResultError（而非静默 ok）。
	logs, err := env.auditSvc.Query(ctx, audit.QueryFilter{
		Action:  "mihomo.instance.delete",
		PerPage: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs.Items) == 0 || logs.Items[0].Target != instDel.ID || logs.Items[0].Result != audit.ResultError {
		t.Fatalf("expected delete audit result=error for target %s when cleanup fails, got %+v", instDel.ID, logs.Items)
	}
	if !strings.Contains(logs.Items[0].Detail["cleanup_error"].(string), "injected traffic.db cleanup failure") {
		t.Fatalf("expected cleanup_error in audit detail, got %+v", logs.Items[0].Detail)
	}

	// 实例记录已从 PocketBase 删除，但历史与待清理标记均留在 traffic.db 中。
	if _, err := env.app.FindRecordById(collections.CollectionMihomoInstances, instDel.ID); err == nil {
		t.Fatal("expected mihomo instance record to be deleted from PocketBase")
	}
	if up, down := queryStoredDomainTraffic(t, env.trafficSvc, instDel.ID); up != 500 || down != 1200 {
		t.Fatalf("expected failed cleanup tx rollback to preserve data until recovery, got (%d,%d)", up, down)
	}
	pendings, err := env.trafficSvc.DB().ListPendingInstanceCleanups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pendings) != 2 {
		t.Fatalf("expected 2 pending cleanup markers (instDel + stale instKeep), got %+v", pendings)
	}

	// 解除数据库故障并模拟服务重启：关闭旧 trafficSvc，新建 trafficSvc 并 Start。
	if _, err := env.trafficSvc.DB().WriteDB().ExecContext(ctx, `DROP TRIGGER fail_domain_delete`); err != nil {
		t.Fatal(err)
	}
	env.trafficSvc.Stop()

	trafficSvc2, err := traffic.NewService(traffic.ServiceConfig{
		App:           env.app,
		DataRootDir:   env.rootDir,
		NetMgr:        env.netMgr,
		Mihomo:        env.mihomoSvc,
		UserLookup:    func(string) (string, bool, error) { return "", true, nil },
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	trafficSvc2.SetDeviceIPIndexReader(func(context.Context) (map[string]traffic.DeviceIPSummary, error) {
		return nil, nil
	})
	defer trafficSvc2.Stop()

	if err := trafficSvc2.Start(ctx); err != nil {
		t.Fatal(err)
	}

	// 重启恢复后：已删实例的历史与标记均已彻底清掉；存活实例的陈旧标记已丢弃且历史完好。
	if up, down := queryStoredDomainTraffic(t, trafficSvc2, instDel.ID); up != 0 || down != 0 {
		t.Fatalf("expected startup recovery to delete residual traffic for deleted instance, got (%d,%d)", up, down)
	}
	if up, down := queryStoredDomainTraffic(t, trafficSvc2, instKeep.ID); up != 99 || down != 199 {
		t.Fatalf("startup recovery must preserve history of existing instance, got (%d,%d)", up, down)
	}
	pendingsAfter, err := trafficSvc2.DB().ListPendingInstanceCleanups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pendingsAfter) != 0 {
		t.Fatalf("expected all pending cleanup markers cleared after startup recovery, got %+v", pendingsAfter)
	}
}

func TestDeleteMihomoInstanceConcurrentUpdateLeavesNoCollectorAndAbortReloadsFreshRecord(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("concurrent_update_during_delete_leaves_zero_collectors", func(t *testing.T) {
		env := setupDeleteLifecycleEnv(t)
		enabled := true
		collectTraffic := true
		inst, err := env.mihomoSvc.CreateInstance(ctx, "admin", "127.0.0.1", mihomo.InstanceInput{
			Name:           "race-del-upd",
			ControllerURL:  env.wsSrv.URL,
			Enabled:        &enabled,
			CollectTraffic: &collectTraffic,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := env.trafficSvc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		env.waitForConnCount(t, 1)

		// 在 OnBeforeDelete 停止采集器后、app.Delete 提交前，模拟并发 UpdateInstance 重新开启/触发采集器，
		// 同时并发拉起后台协程持续 UpdateInstance，验证删除完成后绝不残留采集器。
		var updateOnce sync.Once
		var wg sync.WaitGroup
		env.app.OnRecordDelete(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
			updateOnce.Do(func() {
				_, _ = env.mihomoSvc.UpdateInstance(ctx, "admin", "127.0.0.1", inst.ID, mihomo.InstanceInput{
					Name:           "race-del-upd-renamed",
					ControllerURL:  env.wsSrv.URL,
					Enabled:        &enabled,
					CollectTraffic: &collectTraffic,
				})
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, _ = env.mihomoSvc.UpdateInstance(ctx, "admin", "127.0.0.1", inst.ID, mihomo.InstanceInput{
						Name:           "race-del-upd-late",
						ControllerURL:  env.wsSrv.URL,
						Enabled:        &enabled,
						CollectTraffic: &collectTraffic,
					})
				}()
			})
			return e.Next()
		})

		if err := env.mihomoSvc.DeleteInstance(ctx, "admin", "127.0.0.1", inst.ID, true); err != nil {
			t.Fatalf("DeleteInstance failed: %v", err)
		}
		wg.Wait()

		if env.trafficSvc.HasCollector(inst.ID) {
			t.Fatalf("collector leaked for deleted instance %s after concurrent UpdateInstance", inst.ID)
		}
	})

	t.Run("delete_abort_reloads_fresh_record_instead_of_stale_pre_delete_dto", func(t *testing.T) {
		env := setupDeleteLifecycleEnv(t)
		enabled := true
		collectTrue := true
		collectFalse := false
		inst, err := env.mihomoSvc.CreateInstance(ctx, "admin", "127.0.0.1", mihomo.InstanceInput{
			Name:           "abort-fresh-reload",
			ControllerURL:  env.wsSrv.URL,
			Enabled:        &enabled,
			CollectTraffic: &collectTrue,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := env.trafficSvc.Start(ctx); err != nil {
			t.Fatal(err)
		}
		env.waitForConnCount(t, 1)

		// 在删除窗口内并发把该实例更新为 collect_traffic=false，随后让 app.Delete 失败；
		// OnDeleteAborted 必须重读数据库最新记录（collect_traffic=false），而不是按删除前快照重新拉起采集器。
		env.app.OnRecordDelete(collections.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
			if _, updErr := env.mihomoSvc.UpdateInstance(ctx, "admin", "127.0.0.1", inst.ID, mihomo.InstanceInput{
				Name:           "abort-fresh-reload",
				ControllerURL:  env.wsSrv.URL,
				Enabled:        &enabled,
				CollectTraffic: &collectFalse,
			}); updErr != nil {
				return updErr
			}
			return errors.New("injected delete abort after concurrent update")
		})

		if err := env.mihomoSvc.DeleteInstance(ctx, "admin", "127.0.0.1", inst.ID, true); err == nil {
			t.Fatal("expected DeleteInstance to fail")
		}
		if env.trafficSvc.HasCollector(inst.ID) {
			t.Fatalf("OnDeleteAborted used stale pre-delete DTO and restarted collector despite collect_traffic=false in DB")
		}
	})
}
