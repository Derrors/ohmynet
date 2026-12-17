package traffic_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/traffic"
	"github.com/Derrors/ohmynet/internal/traffic/query"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/coder/websocket"
)

// TestD1SampleIntervalSwitchNoDoubleCountNoLoss 验证 M7 D1 §2.3 / C1：
// 模拟假 mihomo 在「1000ms → 500ms → 1000ms」动态切换期间持续推送连接字节增量，
// 断言：
//  1. 采集前已存在的连接建立基线，其历史字节不重复计入；
//  2. 1000 → 500 → 1000 重连期间同一活动连接持续累加的字节既不重复计数、也不丢失，
//     最终落库总量严格等于假服务端推送的真实增量；
//  3. 每次 WS 握手 URL 严格匹配 "/connections" -> "/connections?interval=500" -> "/connections"。
func TestSampleIntervalSwitchNoDoubleCountNoLoss(t *testing.T) {
	tmpDir := t.TempDir()
	app := core.NewBaseApp(core.BaseAppConfig{
		DataDir: filepath.Join(tmpDir, "pb_data"),
	})
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	t.Cleanup(func() { _ = app.ClearBootstrap() })
	if _, err := core.NewMigrationsRunner(app, core.AppMigrations).Up(); err != nil {
		t.Fatalf("migrations: %v", err)
	}

	// 启动时刻固定在未来 2s 前：pre-existing 连接 start 早于 collector 启动，新连接 start 晚于启动。
	baseStart := time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339Nano)
	freshStart := time.Now().UTC().Add(2 * time.Second).Format(time.RFC3339Nano)

	type phaseSpec struct {
		wantURI  string
		wantUp   int64
		wantDown int64
		frames   []mihomo.ConnectionsData
	}
	mkConn := func(id, start string, up, down int64) mihomo.Connection {
		return mihomo.Connection{
			ID:       id,
			Upload:   up,
			Download: down,
			Start:    start,
			Chains:   []string{"DIRECT"},
			Rule:     "MATCH",
			Metadata: mihomo.ConnectionMetadata{
				Network:       "tcp",
				SourceIP:      "192.0.2.10",
				DestinationIP: "198.51.100.10",
				Host:          "example.com",
			},
		}
	}

	// 预期真实落库增量：
	// - pre-existing conn-pre：基线 (1000, 5000)，随后在三段中共增长 (+300, +900)
	// - fresh conn-fresh：初始 (200, 800)，在三段中共增长至 (700, 2300)，总计 (+700, +2300)
	// 合计精确应落库：upload = 300 + 700 = 1000, download = 900 + 2300 = 3200
	phases := []phaseSpec{
		{
			wantURI:  "/connections",
			wantUp:   450,
			wantDown: 1500,
			frames: []mihomo.ConnectionsData{
				{Connections: []mihomo.Connection{
					mkConn("conn-pre", baseStart, 1000, 5000),
					mkConn("conn-fresh", freshStart, 200, 800),
				}},
				{Connections: []mihomo.Connection{
					mkConn("conn-pre", baseStart, 1100, 5300),
					mkConn("conn-fresh", freshStart, 350, 1200),
				}},
			},
		},
		{
			wantURI:  "/connections?interval=500",
			wantUp:   700,
			wantDown: 2300,
			frames: []mihomo.ConnectionsData{
				{Connections: []mihomo.Connection{
					mkConn("conn-pre", baseStart, 1200, 5600),
					mkConn("conn-fresh", freshStart, 500, 1700),
				}},
			},
		},
		{
			wantURI:  "/connections",
			wantUp:   1000,
			wantDown: 3200,
			frames: []mihomo.ConnectionsData{
				{Connections: []mihomo.Connection{
					mkConn("conn-pre", baseStart, 1300, 5900),
					mkConn("conn-fresh", freshStart, 700, 2300),
				}},
			},
		},
	}

	var (
		phaseIdx  atomic.Int32
		mu        sync.Mutex
		seenURIs  []string
		phaseDone = []chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})}
	)

	fakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"version":"v1.19.34"}`))
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()

		idx := int(phaseIdx.Add(1) - 1)
		mu.Lock()
		seenURIs = append(seenURIs, r.RequestURI)
		mu.Unlock()
		if idx < len(phases) {
			for _, f := range phases[idx].frames {
				b, _ := json.Marshal(f)
				if err := c.Write(r.Context(), websocket.MessageText, b); err != nil {
					return
				}
				time.Sleep(40 * time.Millisecond)
			}
			close(phaseDone[idx])
		}
		<-r.Context().Done()
	}))
	defer fakeSrv.Close()

	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: tmpDir})
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	secSvc, err := secret.NewService(app, mk, nil)
	if err != nil {
		t.Fatalf("secret svc: %v", err)
	}
	netMgr := netx.NewManager(netx.Config{})
	mihomoSvc, err := mihomo.NewService(mihomo.ServiceConfig{
		App:     app,
		NetMgr:  netMgr,
		Secrets: secSvc,
		HubOptions: &mihomo.HubOptions{
			ReconnectBase: 20 * time.Millisecond,
			ReconnectMax:  50 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("mihomo svc: %v", err)
	}
	t.Cleanup(mihomoSvc.Stop)

	trafficSvc, err := traffic.NewService(traffic.ServiceConfig{
		App:           app,
		DataRootDir:   tmpDir,
		Mihomo:        mihomoSvc,
		NetMgr:        netMgr,
		Secrets:       secSvc,
		UserLookup:    func(string) (string, bool, error) { return "", true, nil },
		FlushInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("traffic svc: %v", err)
	}
	trafficSvc.SetDeviceIPIndexReader(func(context.Context) (map[string]traffic.DeviceIPSummary, error) {
		return nil, nil
	})
	if err := trafficSvc.Start(context.Background()); err != nil {
		t.Fatalf("traffic start: %v", err)
	}
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			trafficSvc.Stop()
		}
	})

	ctx := context.Background()
	inst, err := mihomoSvc.CreateInstance(ctx, "admin", "127.0.0.1", mihomo.InstanceInput{
		Name:          "e2e-interval",
		ControllerURL: fakeSrv.URL,
	})
	if err != nil {
		t.Fatalf("create instance: %v", err)
	}

	waitPhase := func(i int) {
		t.Helper()
		select {
		case <-phaseDone[i]:
		case <-time.After(5 * time.Second):
			t.Fatalf("timeout waiting for phase %d", i)
		}
		// 确定性轮询等待 collector 消费完该段最后一帧并刷盘，再触发下一次切换
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			sum, err := trafficSvc.GetSummary(ctx, inst, query.TimeRange{})
			if err == nil && sum.TotalUpload >= phases[i].wantUp && sum.TotalDownload >= phases[i].wantDown {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		sum, _ := trafficSvc.GetSummary(ctx, inst, query.TimeRange{})
		t.Fatalf("timeout waiting for collector to consume phase %d totals (want up>=%d down>=%d, got %+v)",
			i, phases[i].wantUp, phases[i].wantDown, sum)
	}

	// Phase 0: 1000ms
	waitPhase(0)

	// Switch to 500ms
	iv500 := 500
	if _, err := mihomoSvc.UpdateInstance(ctx, "admin", "127.0.0.1", inst.ID, mihomo.InstanceInput{
		SampleIntervalMS: &iv500,
	}); err != nil {
		t.Fatalf("update 500ms: %v", err)
	}
	waitPhase(1)

	// Switch back to 1000ms
	iv1000 := 1000
	if _, err := mihomoSvc.UpdateInstance(ctx, "admin", "127.0.0.1", inst.ID, mihomo.InstanceInput{
		SampleIntervalMS: &iv1000,
	}); err != nil {
		t.Fatalf("update 1000ms: %v", err)
	}
	waitPhase(2)

	// 停止并刷盘确认最终持久化数据
	trafficSvc.Stop()
	stopped = true

	mu.Lock()
	gotURIs := append([]string(nil), seenURIs...)
	mu.Unlock()
	if len(gotURIs) < 3 || gotURIs[0] != "/connections" || gotURIs[1] != "/connections?interval=500" || gotURIs[2] != "/connections" {
		t.Fatalf("WS URI sequence = %v, want [/connections /connections?interval=500 /connections]", gotURIs)
	}

	// 重新打开 trafficSvc 读取 traffic.db 校验落库总量精确无重复无丢失
	trafficSvc2, err := traffic.NewService(traffic.ServiceConfig{
		App:         app,
		DataRootDir: tmpDir,
		Mihomo:      mihomoSvc,
		NetMgr:      netMgr,
		Secrets:     secSvc,
		UserLookup:  func(string) (string, bool, error) { return "", true, nil },
	})
	if err != nil {
		t.Fatalf("reopen traffic svc: %v", err)
	}
	t.Cleanup(trafficSvc2.Stop)

	summary, err := trafficSvc2.GetSummary(ctx, inst, query.TimeRange{})
	if err != nil {
		t.Fatalf("GetSummary: %v", err)
	}
	const wantUp int64 = 1000
	const wantDown int64 = 3200
	if summary.TotalUpload != wantUp || summary.TotalDownload != wantDown {
		t.Fatalf("persisted totals = (up=%d, down=%d), want exact (up=%d, down=%d) across 1000->500->1000 switch",
			summary.TotalUpload, summary.TotalDownload, wantUp, wantDown)
	}
}
