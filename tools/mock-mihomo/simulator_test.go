package main

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/traffic/collector"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

type testResolver struct {
	url    string
	secret string
}

func (r testResolver) ResolveConnectionConfig(_ context.Context, instanceID string) (*mihomo.ConnectionConfig, error) {
	return &mihomo.ConnectionConfig{
		InstanceID:    instanceID,
		ControllerURL: r.url,
		Secret:        r.secret,
		Enabled:       true,
	}, nil
}

func TestMockMihomoExactByteReconciliationWithCollector(t *testing.T) {
	ctx := context.Background()
	sim := NewSimulator(SimConfig{
		Secret:          "mock-secret-123",
		ActiveConns:     40,
		ChurnPerTick:    10,
		TickInterval:    40 * time.Millisecond,
		UploadPerTick:   100,
		DownloadPerTick: 500,
		CloseLossUp:     17,
		CloseLossDown:   83,
	})
	defer sim.Close()

	srv := httptest.NewServer(sim.Handler())
	defer srv.Close()

	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	w := writer.New(db, nil)
	defer w.Close()
	rtStore := realtime.NewStore(180, nil)

	netMgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("192.168.1.10"),
	})
	client := mihomo.NewReadOnlyClient(netMgr)
	ver, err := client.TestVersion(ctx, srv.URL, "mock-secret-123")
	if err != nil || ver.Version != "mock-mihomo-1.0.0" {
		t.Fatalf("TestVersion failed: ver=%+v err=%v", ver, err)
	}

	hub := mihomo.NewHub(mihomo.HubOptions{
		Client:   client,
		Resolver: testResolver{url: srv.URL, secret: "mock-secret-123"},
	})
	defer hub.Close()

	sub, err := hub.Subscribe("inst-mock")
	if err != nil {
		t.Fatal(err)
	}

	col := collector.New(collector.Options{
		InstanceID:    "inst-mock",
		Writer:        w,
		Realtime:      rtStore,
		FlushInterval: 100 * time.Millisecond,
	})
	col.Start(sub)

	// Wait until simulator emits >= 8 ticks
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if sim.Stats().TicksEmitted >= 8 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	frozenStats := sim.Freeze()
	if frozenStats.TicksEmitted < 8 {
		t.Fatalf("expected >= 8 ticks emitted, got %d", frozenStats.TicksEmitted)
	}

	// 确定性轮询等待 collector 消费完冻结前最后一帧并刷盘，再调用 Stop 验证最终刷盘无重复无丢失
	var dbUp, dbDown, dbConns int64
	drainDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(drainDeadline) {
		if err := db.ReadDB().QueryRow(`SELECT COALESCE(SUM(upload),0), COALESCE(SUM(download),0), COALESCE(SUM(connections),0) FROM minute_stats WHERE instance_id='inst-mock'`).Scan(&dbUp, &dbDown, &dbConns); err != nil {
			t.Fatal(err)
		}
		if dbUp == frozenStats.ObservableUploadEmitted && dbDown == frozenStats.ObservableDownloadEmitted && dbConns == frozenStats.ObservableConnections {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	col.Stop(ctx)

	if err := db.ReadDB().QueryRow(`SELECT COALESCE(SUM(upload),0), COALESCE(SUM(download),0), COALESCE(SUM(connections),0) FROM minute_stats WHERE instance_id='inst-mock'`).Scan(&dbUp, &dbDown, &dbConns); err != nil {
		t.Fatal(err)
	}

	// Verify exact identity:
	// 1. traffic.db == ObservableEmitted (EXACT 0-byte deviation!)
	// 2. TotalGenerated - traffic.db == TheoreticalCloseLoss (EXACT 0-byte deviation!)
	if dbUp != frozenStats.ObservableUploadEmitted || dbDown != frozenStats.ObservableDownloadEmitted || dbConns != frozenStats.ObservableConnections {
		t.Fatalf("exact reconciliation failed:\n  db   = (up=%d, down=%d, conns=%d)\n  mock = (up=%d, down=%d, conns=%d)\n  dropped=%d",
			dbUp, dbDown, dbConns,
			frozenStats.ObservableUploadEmitted, frozenStats.ObservableDownloadEmitted, frozenStats.ObservableConnections,
			hub.Status("inst-mock").DroppedSnapshots)
	}
	if frozenStats.TotalUploadGenerated-dbUp != frozenStats.TheoreticalCloseLossUp ||
		frozenStats.TotalDownloadGenerated-dbDown != frozenStats.TheoreticalCloseLossDown {
		t.Fatalf("close-loss accounting mismatch: gen=(%d,%d) db=(%d,%d) loss=(%d,%d)",
			frozenStats.TotalUploadGenerated, frozenStats.TotalDownloadGenerated,
			dbUp, dbDown,
			frozenStats.TheoreticalCloseLossUp, frozenStats.TheoreticalCloseLossDown)
	}
}
