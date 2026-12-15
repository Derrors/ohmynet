package traffic_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/migrations"
	"github.com/coder/websocket"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
)

func TestDeleteMihomoInstanceFailurePreservesHistoryAndRestoresCollection(t *testing.T) {
	ctx := context.Background()

	var connCount atomic.Int32
	pushCh := make(chan string, 8)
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
	defer wsSrv.Close()

	rootDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: filepath.Join(rootDir, "pb_data")})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := app.RunAllMigrations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })

	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	mihomoSvc, err := mihomo.NewService(mihomo.ServiceConfig{
		App:    app,
		NetMgr: netMgr,
		HubOptions: &mihomo.HubOptions{
			ReconnectBase: 20 * time.Millisecond,
			ReconnectMax:  50 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mihomoSvc.Stop()

	trafficSvc, err := traffic.NewService(traffic.ServiceConfig{
		App:           app,
		DataRootDir:   rootDir,
		NetMgr:        netMgr,
		Mihomo:        mihomoSvc,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer trafficSvc.Stop()

	enabled := true
	collectTraffic := true
	inst, err := mihomoSvc.CreateInstance(ctx, "admin", "127.0.0.1", mihomo.InstanceInput{
		Name:           "home-mihomo",
		ControllerURL:  wsSrv.URL,
		Enabled:        &enabled,
		CollectTraffic: &collectTraffic,
	})
	if err != nil {
		t.Fatal(err)
	}

	trafficSvc.Start(ctx)

	waitForConnCount := func(want int32) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if connCount.Load() >= want {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for WS connection count >= %d (got %d)", want, connCount.Load())
	}

	waitForConnCount(1)

	makeFrame := func(id string, up, down int64) string {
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

	// 1. 写入第一批流量并落盘到 traffic.db
	pushCh <- makeFrame("before-del", 500, 1200)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		up, down, _ := trafficSvc.Realtime().SummaryDelta(inst.ID)
		if up == 500 && down == 1200 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 2. 注入 app.Delete 失败，模拟删除 mihomo 实例记录失败
	var failDelete atomic.Bool
	failDelete.Store(true)
	app.OnRecordDelete(migrations.CollectionMihomoInstances).BindFunc(func(e *core.RecordEvent) error {
		if failDelete.Load() {
			return errors.New("injected delete failure")
		}
		return e.Next()
	})

	err = mihomoSvc.DeleteInstance(ctx, "admin", "127.0.0.1", inst.ID, true)
	if err == nil {
		t.Fatal("expected DeleteInstance to fail under injected error")
	}

	// 3. 断言历史流量数据仍然完好保留在 traffic.db 中
	var storedUp, storedDown int64
	if err := trafficSvc.DB().ReadDB().QueryRow(
		`SELECT COALESCE(SUM(total_upload),0), COALESCE(SUM(total_download),0) FROM domain_stats WHERE instance_id = ?`,
		inst.ID,
	).Scan(&storedUp, &storedDown); err != nil {
		t.Fatalf("query stored history failed: %v", err)
	}
	if storedUp != 500 || storedDown != 1200 {
		t.Fatalf("traffic history lost after failed DeleteInstance: got (%d, %d), want (500, 1200)", storedUp, storedDown)
	}

	// 4. 断言采集与 Hub 连接已恢复，能继续接收并计入新快照
	waitForConnCount(2)
	pushCh <- makeFrame("after-fail", 300, 700)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		up, down, _ := trafficSvc.Realtime().SummaryDelta(inst.ID)
		if up == 300 && down == 700 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if up, down, _ := trafficSvc.Realtime().SummaryDelta(inst.ID); up != 300 || down != 700 {
		t.Fatalf("collector did not resume after failed DeleteInstance: realtime got (%d, %d), want (300, 700)", up, down)
	}

	// 5. 解除故障后再次 DeleteInstance(deleteTraffic=true)，确认历史被彻底清理
	failDelete.Store(false)
	if err := mihomoSvc.DeleteInstance(ctx, "admin", "127.0.0.1", inst.ID, true); err != nil {
		t.Fatalf("DeleteInstance after clearing fault failed: %v", err)
	}
	if err := trafficSvc.DB().ReadDB().QueryRow(
		`SELECT COALESCE(SUM(total_upload),0), COALESCE(SUM(total_download),0) FROM domain_stats WHERE instance_id = ?`,
		inst.ID,
	).Scan(&storedUp, &storedDown); err != nil {
		t.Fatalf("query stored history after real delete failed: %v", err)
	}
	if storedUp != 0 || storedDown != 0 {
		t.Fatalf("expected traffic history cleared after successful DeleteInstance, got (%d, %d)", storedUp, storedDown)
	}
}
