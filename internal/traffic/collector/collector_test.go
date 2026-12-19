// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/collector/connection-baseline.test.ts
//   - apps/collector/src/modules/collector/gateway.collector.test.ts
//   - apps/collector/src/modules/collector/outage-eviction.test.ts
package collector_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/traffic/collector"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
	"github.com/coder/websocket"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type staticResolver struct {
	mu  sync.RWMutex
	cfg map[string]*mihomo.ConnectionConfig
}

func (r *staticResolver) ResolveConnectionConfig(_ context.Context, instanceID string) (*mihomo.ConnectionConfig, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cfg := r.cfg[instanceID]
	if cfg == nil {
		return nil, mihomo.ErrNotFound
	}
	cp := *cfg
	return &cp, nil
}

type fakeGeoLookup struct {
	mu     sync.RWMutex
	byIP   map[string]*geoip.Location
	delay  time.Duration
	called atomic.Int64
}

func (f *fakeGeoLookup) Lookup(ctx context.Context, ip string) (*geoip.Location, error) {
	f.called.Add(1)
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if loc := f.byIP[ip]; loc != nil {
		cp := *loc
		return &cp, nil
	}
	return &geoip.Location{Country: "Unknown", CountryName: "Unknown", Continent: "Unknown"}, nil
}

// -----------------------------------------------------------------------------
// Ported: connection-baseline.test.ts
// -----------------------------------------------------------------------------

func TestConnectionStartParsingAndPreexistingCheck(t *testing.T) {
	isoTS, _ := time.Parse(time.RFC3339, "2026-10-09T08:00:00.000Z")

	if got, ok := collector.ParseConnectionStartMS("2026-10-09T08:00:00.000Z"); !ok || got != isoTS.UnixMilli() {
		t.Fatalf("ISO parse failed: got=(%d, %v), want=%d", got, ok, isoTS.UnixMilli())
	}
	if got, ok := collector.ParseConnectionStartMS(1_760_000_000.5); !ok || got != 1_760_000_000_500 {
		t.Fatalf("epoch sec parse failed: got=(%d, %v)", got, ok)
	}
	if got, ok := collector.ParseConnectionStartMS(int64(1_760_000_000_500)); !ok || got != 1_760_000_000_500 {
		t.Fatalf("epoch ms parse failed: got=(%d, %v)", got, ok)
	}

	for _, invalid := range []any{nil, "", "not a date", 0, int64(-10), math.NaN()} {
		if got, ok := collector.ParseConnectionStartMS(invalid); ok {
			t.Fatalf("expected invalid %#v to return false, got %d", invalid, got)
		}
	}

	startedAt := isoTS.UnixMilli()
	if !collector.IsPreexistingConnection("2026-10-09T07:00:00.000Z", startedAt) {
		t.Fatalf("1h older connection must be preexisting")
	}
	withinGrace := time.UnixMilli(startedAt - collector.PreexistingGraceMS + 1).UTC().Format(time.RFC3339Nano)
	if collector.IsPreexistingConnection(withinGrace, startedAt) {
		t.Fatalf("connection within grace window must NOT be preexisting")
	}
	if collector.IsPreexistingConnection("2026-10-09T08:00:01.000Z", startedAt) {
		t.Fatalf("connection after start must NOT be preexisting")
	}
	if collector.IsPreexistingConnection("", startedAt) {
		t.Fatalf("missing start must return false (never drop traffic)")
	}
}

func TestGatewayCollectorRestartBaselineIssue50(t *testing.T) {
	ctx := context.Background()
	pushCh := make(chan string, 10)
	connectedCh := make(chan struct{}, 2)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wsConn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer wsConn.CloseNow()
		go func() {
			for {
				if _, _, err := wsConn.Read(r.Context()); err != nil {
					return
				}
			}
		}()
		connectedCh <- struct{}{}
		for {
			select {
			case msg, ok := <-pushCh:
				if !ok {
					return
				}
				if err := wsConn.Write(r.Context(), websocket.MessageText, []byte(msg)); err != nil {
					return
				}
			case <-r.Context().Done():
				return
			}
		}
	}))
	defer srv.Close()

	rtStore := realtime.NewStore(180, quietLogger())
	roClient := mihomo.NewReadOnlyClient(netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")}))
	hub := mihomo.NewHub(mihomo.HubOptions{
		Client: roClient,
		Resolver: &staticResolver{cfg: map[string]*mihomo.ConnectionConfig{
			"inst-50": {InstanceID: "inst-50", ControllerURL: srv.URL, Enabled: true},
		}},
		Logger: quietLogger(),
	})
	defer hub.Close()

	sub, err := hub.Subscribe("inst-50")
	if err != nil {
		t.Fatal(err)
	}

	col := collector.New(collector.Options{
		InstanceID:    "inst-50",
		Realtime:      rtStore,
		Logger:        quietLogger(),
		FlushInterval: time.Hour,
	})
	col.Start(sub)
	defer col.Stop(ctx)

	select {
	case <-connectedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for mock WS connection")
	}

	oldStart := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	newStart := time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)

	makeConn := func(id, start string, up, down int64) map[string]any {
		return map[string]any{
			"id":          id,
			"start":       start,
			"upload":      up,
			"download":    down,
			"chains":      []string{"Proxy"},
			"rule":        "Match",
			"rulePayload": "",
			"metadata": map[string]any{
				"host":          id + ".example.com",
				"destinationIP": "203.0.113.1",
				"sourceIP":      "192.168.1.2",
			},
		}
	}

	// Snapshot 1: old (17GB history), idle preexisting (0/0), new (300/400)
	frame1, _ := json.Marshal(map[string]any{
		"connections": []any{
			makeConn("old", oldStart, 17_000_000_000, 17_000_000_000),
			makeConn("idle", oldStart, 0, 0),
			makeConn("new", newStart, 300, 400),
		},
	})
	pushCh <- string(frame1)

	waitSummary := func(wantUp, wantDown, wantConns int64) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			up, down, conns := rtStore.SummaryDelta("inst-50")
			if up == wantUp && down == wantDown && conns == wantConns {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		up, down, conns := rtStore.SummaryDelta("inst-50")
		t.Fatalf("summary mismatch: got (%d, %d, %d), want (%d, %d, %d)", up, down, conns, wantUp, wantDown, wantConns)
	}

	// Only new connection counted!
	waitSummary(300, 400, 1)

	// Snapshot 2: old moves +1000 (conns=0), idle moves +50 (conns=1), new unchanged
	frame2, _ := json.Marshal(map[string]any{
		"connections": []any{
			makeConn("old", oldStart, 17_000_001_000, 17_000_000_000),
			makeConn("idle", oldStart, 50, 0),
			makeConn("new", newStart, 300, 400),
		},
	})
	pushCh <- string(frame2)

	// Total: up=300+1000+50=1350, down=400, conns=1+0+1=2
	waitSummary(1350, 400, 2)
}

// -----------------------------------------------------------------------------
// Ported: outage-eviction.test.ts
// -----------------------------------------------------------------------------

func TestStaleConnectionEvictionDuringGatewayOutage(t *testing.T) {
	now := time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	rtStore := realtime.NewStore(180, quietLogger())
	col := collector.New(collector.Options{
		InstanceID: "inst-outage",
		Realtime:   rtStore,
		Logger:     quietLogger(),
		Clock:      clock,
	})
	defer col.Stop(context.Background())

	makeSnap := func(up, down int64) *mihomo.ConnectionsData {
		return &mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{
					ID:          "c1",
					Upload:      up,
					Download:    down,
					Start:       "2026-11-11T00:00:10Z",
					Chains:      []string{"HK01", "Auto", "Proxy"},
					Rule:        "RuleSet",
					RulePayload: "x",
					Metadata: mihomo.ConnectionMetadata{
						Host:          "big.example.com",
						DestinationIP: "203.0.113.9",
						SourceIP:      "192.168.1.2",
					},
				},
			},
		}
	}

	now = time.Date(2026, 11, 11, 0, 0, 20, 0, time.UTC)
	col.ProcessSnapshot(makeSnap(1_000, 5_000_000_000))

	// 网关断线 6.5 分钟期间保留活动连接基线，不因静默时间推进而驱逐。
	now = now.Add(6*time.Minute + 30*time.Second)

	// Reconnect: keepalive packet arrives first (nil Connections) -> must NOT clear active connections.
	col.ProcessSnapshot(&mihomo.ConnectionsData{Memory: 2048})

	// Next real snapshot after reconnect: only +100 / +500 moved!
	col.ProcessSnapshot(makeSnap(1_100, 5_000_000_500))

	up, down, conns := rtStore.SummaryDelta("inst-outage")
	if up != 1_100 || down != 5_000_000_500 || conns != 1 {
		t.Fatalf("outage reconnect re-counted cumulative bytes! got (%d, %d, %d), want (1100, 5000000500, 1)", up, down, conns)
	}
}

// -----------------------------------------------------------------------------
// E2E Replay Test: Mock mihomo WS -> Hub -> Collector -> Writer -> traffic.db
// Covers: create, grow, idle, close, counter reset, reconnect, preexisting, GeoIP, Stash counters
// -----------------------------------------------------------------------------

func TestCollectorMockWSReplayEndToEndTrafficDB(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	w := writer.New(db, nil)
	defer w.Close()

	rtStore := realtime.NewStore(180, quietLogger())
	geo := &fakeGeoLookup{
		byIP: map[string]*geoip.Location{
			"203.0.113.10": {Country: "US", CountryName: "United States", Continent: "NA"},
			"198.51.100.2": {Country: "JP", CountryName: "Japan", Continent: "AS"},
		},
	}

	var connSeq atomic.Int32
	baseTime := time.Now().UTC()
	oldStart := baseTime.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	newStart := baseTime.Add(2 * time.Second).Format(time.RFC3339Nano)

	sendFrame2 := make(chan struct{})
	phase2Done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seq := connSeq.Add(1)
		wsConn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer wsConn.CloseNow()
		go func() {
			for {
				if _, _, err := wsConn.Read(r.Context()); err != nil {
					return
				}
			}
		}()

		sendRaw := func(raw string) {
			_ = wsConn.Write(r.Context(), websocket.MessageText, []byte(raw))
		}

		if seq == 1 {
			// Frame 1:
			// - pre-1: preexisting with 999999 history (baselined, NOT counted)
			// - c-grow: new Stash-style numeric ID + counter object (up=100, down=200) -> +100/+200, conns=1
			// - c-idle: new idle connection (up=0, down=0) -> tracked, not counted yet
			// - c-close: new connection that will close after frame 1 (up=50, down=60) -> +50/+60, conns=1
			sendRaw(fmt.Sprintf(`{"connections":[
				{"id":"pre-1","start":%q,"upload":999999,"download":888888,"chains":["NodeJP","Proxy"],"rule":"RuleSet","rulePayload":"JP","metadata":{"host":"old.example.com","destinationIP":"198.51.100.2","sourceIP":"192.168.1.10"}},
				{"id":1001,"start":%q,"upload":{"current":0,"total":100},"download":{"current":0,"total":200},"chains":["NodeUS","Proxy"],"rule":"RuleSet","rulePayload":"US","metadata":{"host":"app.example.com","destinationIP":"203.0.113.10","sourceIP":"192.168.1.20"}},
				{"id":"c-idle","start":%q,"upload":0,"download":0,"chains":["DIRECT"],"rule":"Match","rulePayload":"","metadata":{"sniffHost":"idle.example.com","destinationIP":"203.0.113.10","sourceIP":"192.168.1.20"}},
				{"id":"c-close","start":%q,"upload":50,"download":60,"chains":["DIRECT"],"rule":"Domain","rulePayload":"close.example.com","metadata":{"host":"close.example.com","destinationIP":"198.51.100.2","sourceIP":"192.168.1.30"}}
			]}`, oldStart, newStart, newStart, newStart))

			select {
			case <-sendFrame2:
			case <-r.Context().Done():
				return
			}

			// Keepalive packet (must be ignored)
			sendRaw(`{"memory":4096}`)
			time.Sleep(25 * time.Millisecond)

			// Frame 2:
			// - pre-1 grows by +10/+20 -> counted with conns=0
			// - 1001 grows to 250/500 (+150/+300, conns=0)
			// - c-idle wakes up with 40/80 (+40/+80, conns=1)
			// - c-close disappears (closed -> natural last-delta loss)
			sendRaw(fmt.Sprintf(`{"connections":[
				{"id":"pre-1","start":%q,"upload":1000009,"download":888908,"chains":["NodeJP","Proxy"],"rule":"RuleSet","rulePayload":"JP","metadata":{"host":"old.example.com","destinationIP":"198.51.100.2","sourceIP":"192.168.1.10"}},
				{"id":1001,"start":%q,"upload":250,"download":500,"chains":["NodeUS","Proxy"],"rule":"RuleSet","rulePayload":"US","metadata":{"host":"app.example.com","destinationIP":"203.0.113.10","sourceIP":"192.168.1.20"}},
				{"id":"c-idle","start":%q,"upload":40,"download":80,"chains":["DIRECT"],"rule":"Match","rulePayload":"","metadata":{"sniffHost":"idle.example.com","destinationIP":"203.0.113.10","sourceIP":"192.168.1.20"}}
			]}`, oldStart, newStart, newStart))

			// 等待 Frame 2 被采集端消费后再模拟重启断开
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if u, d, c := rtStore.SummaryDelta("inst-e2e"); u == 350 && d == 660 && c == 3 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}

			// Force disconnect to test Hub reconnect + collector continuity!
			_ = wsConn.Close(websocket.StatusGoingAway, "simulated restart")
			return
		}

		// Reconnected session (seq == 2):
		// Frame 3:
		// - 1001 counter reset (drops from 250/500 to 30/70) -> counted as +30/+70, conns=1!
		// - pre-1 stays at 1000009/888908 (0 delta)
		sendRaw(fmt.Sprintf(`{"connections":[
			{"id":"pre-1","start":%q,"upload":1000009,"download":888908,"chains":["NodeJP","Proxy"],"rule":"RuleSet","rulePayload":"JP","metadata":{"host":"old.example.com","destinationIP":"198.51.100.2","sourceIP":"192.168.1.10"}},
			{"id":1001,"start":%q,"upload":30,"download":70,"chains":["NodeUS","Proxy"],"rule":"RuleSet","rulePayload":"US","metadata":{"host":"app.example.com","destinationIP":"203.0.113.10","sourceIP":"192.168.1.20"}}
		]}`, oldStart, newStart))
		close(phase2Done)
		<-r.Context().Done()
	}))
	defer srv.Close()

	roClient := mihomo.NewReadOnlyClient(netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")}))
	hub := mihomo.NewHub(mihomo.HubOptions{
		Client: roClient,
		Resolver: &staticResolver{cfg: map[string]*mihomo.ConnectionConfig{
			"inst-e2e": {InstanceID: "inst-e2e", ControllerURL: srv.URL, Enabled: true},
		}},
		Logger:        quietLogger(),
		ReconnectBase: 30 * time.Millisecond,
		ReconnectMax:  80 * time.Millisecond,
	})
	defer hub.Close()

	sub, err := hub.Subscribe("inst-e2e")
	if err != nil {
		t.Fatal(err)
	}

	col := collector.New(collector.Options{
		InstanceID:    "inst-e2e",
		Writer:        w,
		Realtime:      rtStore,
		GeoLookup:     geo,
		Logger:        quietLogger(),
		FlushInterval: time.Hour,
	})
	col.Start(sub)

	// 等待 Frame 1 被采集端完整处理后再触发 Frame 2
	frame1Deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(frame1Deadline) {
		if u, d, c := rtStore.SummaryDelta("inst-e2e"); u == 150 && d == 260 && c == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(sendFrame2)

	select {
	case <-phase2Done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for reconnect replay")
	}

	// Wait briefly for Frame 3 to be processed by collector consumer loop
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if col.Status().CounterResets >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Stop triggers GeoIP drain + final flush to traffic.db!
	out := col.Stop(ctx)
	if !out.TrafficOK || !out.CountryOK {
		t.Fatalf("final flush failed: %+v", out)
	}

	// Expected totals:
	// - c-grow (1001): 100/200 (conns=1) + 150/300 (conns=0) + counter reset 30/70 (conns=1) = 280/570, conns=2
	// - c-idle:        40/80 (conns=1)
	// - c-close:       50/60 (conns=1)
	// - pre-1:         10/20 (conns=0)
	// Grand total:     up = 280+40+50+10 = 380, down = 570+80+60+20 = 730, conns = 2+1+1+0 = 4
	assertQueryRow := func(label, q string, wantUp, wantDown, wantConns int64) {
		t.Helper()
		var up, down, conns int64
		if err := db.ReadDB().QueryRow(q).Scan(&up, &down, &conns); err != nil {
			t.Fatalf("%s query failed: %v", label, err)
		}
		if up != wantUp || down != wantDown || conns != wantConns {
			t.Fatalf("%s mismatch: got (%d, %d, %d), want (%d, %d, %d)", label, up, down, conns, wantUp, wantDown, wantConns)
		}
	}

	assertQueryRow("minute_stats", `SELECT COALESCE(SUM(upload),0), COALESCE(SUM(download),0), COALESCE(SUM(connections),0) FROM minute_stats WHERE instance_id='inst-e2e'`, 380, 730, 4)
	assertQueryRow("hourly_stats", `SELECT COALESCE(SUM(upload),0), COALESCE(SUM(download),0), COALESCE(SUM(connections),0) FROM hourly_stats WHERE instance_id='inst-e2e'`, 380, 730, 4)
	assertQueryRow("domain_stats total", `SELECT COALESCE(SUM(total_upload),0), COALESCE(SUM(total_download),0), COALESCE(SUM(total_connections),0) FROM domain_stats WHERE instance_id='inst-e2e'`, 380, 730, 4)
	assertQueryRow("domain app.example.com", `SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-e2e' AND domain='app.example.com'`, 280, 570, 2)
	assertQueryRow("domain idle.example.com (sniffHost)", `SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-e2e' AND domain='idle.example.com'`, 40, 80, 1)
	assertQueryRow("domain old.example.com (preexisting)", `SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-e2e' AND domain='old.example.com'`, 10, 20, 0)
	assertQueryRow("ip_stats total", `SELECT COALESCE(SUM(total_upload),0), COALESCE(SUM(total_download),0), COALESCE(SUM(total_connections),0) FROM ip_stats WHERE instance_id='inst-e2e'`, 380, 730, 4)
	assertQueryRow("proxy_stats total", `SELECT COALESCE(SUM(total_upload),0), COALESCE(SUM(total_download),0), COALESCE(SUM(total_connections),0) FROM proxy_stats WHERE instance_id='inst-e2e'`, 380, 730, 4)
	assertQueryRow("rule_stats Proxy (multi-hop top rule)", `SELECT total_upload, total_download, total_connections FROM rule_stats WHERE instance_id='inst-e2e' AND rule='Proxy'`, 290, 590, 2)
	assertQueryRow("rule_stats Domain(close.example.com)", `SELECT total_upload, total_download, total_connections FROM rule_stats WHERE instance_id='inst-e2e' AND rule='Domain(close.example.com)'`, 50, 60, 1)
	assertQueryRow("device_stats total", `SELECT COALESCE(SUM(total_upload),0), COALESCE(SUM(total_download),0), COALESCE(SUM(total_connections),0) FROM device_stats WHERE instance_id='inst-e2e'`, 380, 730, 4)
	assertQueryRow("device_domain_stats total", `SELECT COALESCE(SUM(total_upload),0), COALESCE(SUM(total_download),0), COALESCE(SUM(total_connections),0) FROM device_domain_stats WHERE instance_id='inst-e2e'`, 380, 730, 4)
	assertQueryRow("device_ip_stats total", `SELECT COALESCE(SUM(total_upload),0), COALESCE(SUM(total_download),0), COALESCE(SUM(total_connections),0) FROM device_ip_stats WHERE instance_id='inst-e2e'`, 380, 730, 4)
	assertQueryRow("minute_dim_stats total", `SELECT COALESCE(SUM(upload),0), COALESCE(SUM(download),0), COALESCE(SUM(connections),0) FROM minute_dim_stats WHERE instance_id='inst-e2e'`, 380, 730, 4)
	assertQueryRow("hourly_dim_stats total", `SELECT COALESCE(SUM(upload),0), COALESCE(SUM(download),0), COALESCE(SUM(connections),0) FROM hourly_dim_stats WHERE instance_id='inst-e2e'`, 380, 730, 4)

	// Country stats: US = app(280/570,2) + idle(40/80,1) = 320/650,3; JP = old(10/20,0) + close(50/60,1) = 60/80,1
	assertQueryRow("country US", `SELECT total_upload, total_download, total_connections FROM country_stats WHERE instance_id='inst-e2e' AND country='US'`, 320, 650, 3)
	assertQueryRow("country JP", `SELECT total_upload, total_download, total_connections FROM country_stats WHERE instance_id='inst-e2e' AND country='JP'`, 60, 80, 1)
	assertQueryRow("minute_country_stats total", `SELECT COALESCE(SUM(upload),0), COALESCE(SUM(download),0), COALESCE(SUM(connections),0) FROM minute_country_stats WHERE instance_id='inst-e2e'`, 380, 730, 4)
	assertQueryRow("hourly_country_stats total", `SELECT COALESCE(SUM(upload),0), COALESCE(SUM(download),0), COALESCE(SUM(connections),0) FROM hourly_country_stats WHERE instance_id='inst-e2e'`, 380, 730, 4)

	// Realtime store should be cleared after final flush
	if u, d, c := rtStore.SummaryDelta("inst-e2e"); u != 0 || d != 0 || c != 0 {
		t.Fatalf("expected realtime store cleared after final flush, got (%d, %d, %d)", u, d, c)
	}
}

// -----------------------------------------------------------------------------
// Concurrent Read/Write/Flush Consistency & -race Test
// -----------------------------------------------------------------------------

func TestCollectorConcurrentIngestFlushAndReadConsistency(t *testing.T) {
	ctx := context.Background()
	// 使用真实文件 WAL 数据库，使读写连接池并发运行以严格验证刷盘提交与实时清空的原子性。
	db, err := storage.Open(t.TempDir() + "/traffic.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	w := writer.New(db, nil)
	defer w.Close()

	rtStore := realtime.NewStore(180, quietLogger())
	geo := &fakeGeoLookup{
		byIP: map[string]*geoip.Location{
			"203.0.113.55": {Country: "SG", CountryName: "Singapore", Continent: "AS"},
		},
	}

	var instMu sync.RWMutex
	col := collector.New(collector.Options{
		InstanceID:           "inst-race",
		Writer:               w,
		Realtime:             rtStore,
		GeoLookup:            geo,
		CommitLock:           func() func() { instMu.Lock(); return instMu.Unlock },
		Logger:               quietLogger(),
		FlushInterval:        10 * time.Millisecond,
		MaxActiveConnections: 200,
	})

	const iterations = 150
	const connsPerStep = 10
	const upStep int64 = 100
	const downStep int64 = 250

	stopReaders := make(chan struct{})
	var readerWG sync.WaitGroup
	errCh := make(chan string, 16)
	for r := 0; r < 4; r++ {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			var prevUp, prevDown, prevConns int64
			for {
				select {
				case <-stopReaders:
					return
				default:
					instMu.RLock()
					var dbUp, dbDown, dbConns int64
					_ = db.ReadDB().QueryRow(`SELECT COALESCE(SUM(upload),0), COALESCE(SUM(download),0), COALESCE(SUM(connections),0) FROM minute_stats WHERE instance_id='inst-race'`).Scan(&dbUp, &dbDown, &dbConns)
					rtUp, rtDown, rtConns := rtStore.SummaryDelta("inst-race")
					_ = rtStore.MergeDomains("inst-race", nil, 10)
					_ = rtStore.MergeCountries("inst-race", nil, 10)
					instMu.RUnlock()

					curUp := dbUp + rtUp
					curDown := dbDown + rtDown
					curConns := dbConns + rtConns
					if curUp < prevUp || curDown < prevDown || curConns < prevConns {
						select {
						case errCh <- fmt.Sprintf("non-monotonic totals during concurrent flush: prev=(%d,%d,%d) cur=(%d,%d,%d) db=(%d,%d,%d) rt=(%d,%d,%d)",
							prevUp, prevDown, prevConns, curUp, curDown, curConns, dbUp, dbDown, dbConns, rtUp, rtDown, rtConns):
						default:
						}
						return
					}
					prevUp, prevDown, prevConns = curUp, curDown, curConns
					_ = col.Status()
				}
			}
		}()
	}

	var flushWG sync.WaitGroup
	stopFlusher := make(chan struct{})
	flushWG.Add(1)
	go func() {
		defer flushWG.Done()
		tk := time.NewTicker(4 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopFlusher:
				return
			case <-tk.C:
				col.FlushNow(ctx)
			}
		}
	}()

	startStr := time.Now().UTC().Format(time.RFC3339Nano)
	for step := 1; step <= iterations; step++ {
		conns := make([]mihomo.Connection, 0, connsPerStep)
		for i := 0; i < connsPerStep; i++ {
			conns = append(conns, mihomo.Connection{
				ID:          fmt.Sprintf("conn-%d", i),
				Start:       startStr,
				Upload:      int64(step) * upStep,
				Download:    int64(step) * downStep,
				Chains:      []string{"NodeSG", "Proxy"},
				Rule:        "RuleSet",
				RulePayload: "SG",
				Metadata: mihomo.ConnectionMetadata{
					Host:          fmt.Sprintf("svc-%d.example.com", i),
					DestinationIP: "203.0.113.55",
					SourceIP:      "192.168.1.99",
				},
			})
		}
		col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: conns})
		time.Sleep(1 * time.Millisecond)
	}

	close(stopFlusher)
	flushWG.Wait()
	col.Stop(ctx)
	close(stopReaders)
	readerWG.Wait()

	select {
	case msg := <-errCh:
		t.Fatal(msg)
	default:
	}

	wantUp := int64(iterations*connsPerStep) * upStep
	wantDown := int64(iterations*connsPerStep) * downStep
	wantConns := int64(connsPerStep)

	var gotUp, gotDown, gotConns int64
	if err := db.ReadDB().QueryRow(`SELECT COALESCE(SUM(upload),0), COALESCE(SUM(download),0), COALESCE(SUM(connections),0) FROM minute_stats WHERE instance_id='inst-race'`).Scan(&gotUp, &gotDown, &gotConns); err != nil {
		t.Fatal(err)
	}
	if gotUp != wantUp || gotDown != wantDown || gotConns != wantConns {
		t.Fatalf("final DB totals mismatch: got (%d, %d, %d), want (%d, %d, %d)", gotUp, gotDown, gotConns, wantUp, wantDown, wantConns)
	}

	var cUp, cDown, cConns int64
	if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM country_stats WHERE instance_id='inst-race' AND country='SG'`).Scan(&cUp, &cDown, &cConns); err != nil {
		t.Fatal(err)
	}
	if cUp != wantUp || cDown != wantDown || cConns != wantConns {
		t.Fatalf("final country totals mismatch: got (%d, %d, %d), want (%d, %d, %d)", cUp, cDown, cConns, wantUp, wantDown, wantConns)
	}
}

func TestCollectorActiveConnectionsCapAndEvictionRebaseline(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	w := writer.New(db, nil)
	defer w.Close()

	base := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	now := base
	col := collector.New(collector.Options{
		InstanceID:           "inst-cap",
		Writer:               w,
		Logger:               quietLogger(),
		Clock:                func() time.Time { return now },
		MaxActiveConnections: 2,
	})
	defer col.Stop(ctx)

	startStr := now.Add(time.Second).Format(time.RFC3339Nano)
	// t=0: c1(100/200), c2(50/60) — 占满上限 2
	col.ProcessSnapshot(&mihomo.ConnectionsData{
		Connections: []mihomo.Connection{
			{ID: "c1", Start: startStr, Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "203.0.113.1"}},
			{ID: "c2", Start: startStr, Upload: 50, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "203.0.113.2"}},
		},
	})

	// t=1s: 3 条连接同时存活超过上限 2（c1/c2 均停留在 t=0 活动，c3 为新活跃连接），按确定性规则驱逐 c1。
	now = now.Add(time.Second)
	col.ProcessSnapshot(&mihomo.ConnectionsData{
		Connections: []mihomo.Connection{
			{ID: "c1", Start: startStr, Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "203.0.113.1"}},
			{ID: "c2", Start: startStr, Upload: 50, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "203.0.113.2"}},
			{ID: "c3", Start: startStr, Upload: 10, Download: 20, Metadata: mihomo.ConnectionMetadata{Host: "c.example.com", DestinationIP: "203.0.113.3"}},
		},
	})
	if st := col.Status(); st.TrackedConnections != 2 || st.CapacityEvictions != 1 {
		t.Fatalf("expected tracked=2, capacity_evictions=1, got %+v", st)
	}

	// t=2s: c3 正常关闭，仍存活的 c1 带着累计值 (100/200) 再次出现 -> 按基线处理，绝不重复计入 100/200！
	now = now.Add(time.Second)
	col.ProcessSnapshot(&mihomo.ConnectionsData{
		Connections: []mihomo.Connection{
			{ID: "c1", Start: startStr, Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "203.0.113.1"}},
			{ID: "c2", Start: startStr, Upload: 50, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "203.0.113.2"}},
		},
	})

	// t=3s: c1 产生新增量 +25/+40 -> 仅计入新增量 25/40（总计 125/240，连接数仍为 1）。
	now = now.Add(time.Second)
	col.ProcessSnapshot(&mihomo.ConnectionsData{
		Connections: []mihomo.Connection{
			{ID: "c1", Start: startStr, Upload: 125, Download: 240, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "203.0.113.1"}},
			{ID: "c2", Start: startStr, Upload: 50, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "203.0.113.2"}},
		},
	})

	col.FlushNow(ctx)

	var up, down, conns int64
	if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-cap' AND domain='a.example.com'`).Scan(&up, &down, &conns); err != nil {
		t.Fatal(err)
	}
	if up != 125 || down != 240 || conns != 1 {
		t.Fatalf("expected evicted-reappeared conn not double-counted (125/240/1), got (%d/%d/%d)", up, down, conns)
	}

	// 验证同一连接被驱逐两次后，较旧 FIFO 条目淘汰时不得把较新的驱逐记录从 evictedIDs 中误删。
	// 当前 active={c1(t=3s), c2(t=0s)}，evictedOrder=[{c1,1}]，evictedIDs={}。
	// t=4s: 3 条连接同时存活（c2 产生新增量刷新至 t=4s，c4 为新活跃连接），驱逐活动最旧的 c1（seq=2，FIFO=[{c1,1},{c1,2}]）。
	now = now.Add(time.Second)
	col.ProcessSnapshot(&mihomo.ConnectionsData{
		Connections: []mihomo.Connection{
			{ID: "c1", Start: startStr, Upload: 125, Download: 240, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "203.0.113.1"}},
			{ID: "c2", Start: startStr, Upload: 55, Download: 65, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "203.0.113.2"}},
			{ID: "c4", Start: startStr, Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "d.example.com", DestinationIP: "203.0.113.4"}},
		},
	})
	if st := col.Status(); st.TrackedConnections != 2 || st.CapacityEvictions != 2 {
		t.Fatalf("expected tracked=2, capacity_evictions=2 after second eviction, got %+v", st)
	}
	// t=5s: 3 条连接同时存活（c4 产生新增量刷新至 t=5s，c5 为新活跃连接），驱逐活动最旧的 c2（seq=3，FIFO 溢出淘汰 {c1,1} 但保留 {c1,2}）。
	now = now.Add(time.Second)
	col.ProcessSnapshot(&mihomo.ConnectionsData{
		Connections: []mihomo.Connection{
			{ID: "c2", Start: startStr, Upload: 55, Download: 65, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "203.0.113.2"}},
			{ID: "c4", Start: startStr, Upload: 15, Download: 15, Metadata: mihomo.ConnectionMetadata{Host: "d.example.com", DestinationIP: "203.0.113.4"}},
			{ID: "c5", Start: startStr, Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "e.example.com", DestinationIP: "203.0.113.5"}},
		},
	})
	if st := col.Status(); st.TrackedConnections != 2 || st.CapacityEvictions != 3 {
		t.Fatalf("expected tracked=2, capacity_evictions=3 after third eviction, got %+v", st)
	}
	// t=6s: c4 正常关闭，c1 带着累计值 (125/240) 再次重入 -> 因为 {c1,2} 仍受保护，必须按基线处理不重复计数！
	now = now.Add(time.Second)
	col.ProcessSnapshot(&mihomo.ConnectionsData{
		Connections: []mihomo.Connection{
			{ID: "c1", Start: startStr, Upload: 125, Download: 240, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "203.0.113.1"}},
			{ID: "c5", Start: startStr, Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "e.example.com", DestinationIP: "203.0.113.5"}},
		},
	})
	col.FlushNow(ctx)

	if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-cap' AND domain='a.example.com'`).Scan(&up, &down, &conns); err != nil {
		t.Fatal(err)
	}
	if up != 125 || down != 240 || conns != 1 {
		t.Fatalf("expected double-evicted conn still re-baselined without double count (125/240/1), got (%d/%d/%d)", up, down, conns)
	}
}

func TestCollectorNormalCloseNotCountedAsCapacityEviction(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	w := writer.New(db, nil)
	defer w.Close()

	base := time.Date(2026, 12, 10, 1, 0, 0, 0, time.UTC)
	now := base
	col := collector.New(collector.Options{
		InstanceID:           "inst-close",
		Writer:               w,
		Logger:               quietLogger(),
		Clock:                func() time.Time { return now },
		MaxActiveConnections: 2,
	})
	defer col.Stop(ctx)

	startStr := now.Add(time.Second).Format(time.RFC3339Nano)
	// t=0: c1、c2 占满 2 条上限。
	col.ProcessSnapshot(&mihomo.ConnectionsData{
		Connections: []mihomo.Connection{
			{ID: "c1", Start: startStr, Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "203.0.113.1"}},
			{ID: "c2", Start: startStr, Upload: 50, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "203.0.113.2"}},
		},
	})
	// t=1s: c1 正常关闭并由新连接 c3 接替，同帧存活数仍为 2，绝不应计入容量驱逐。
	now = now.Add(time.Second)
	col.ProcessSnapshot(&mihomo.ConnectionsData{
		Connections: []mihomo.Connection{
			{ID: "c2", Start: startStr, Upload: 70, Download: 90, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "203.0.113.2"}},
			{ID: "c3", Start: startStr, Upload: 10, Download: 20, Metadata: mihomo.ConnectionMetadata{Host: "c.example.com", DestinationIP: "203.0.113.3"}},
		},
	})
	if st := col.Status(); st.TrackedConnections != 2 || st.CapacityEvictions != 0 {
		t.Fatalf("normal close replacement must not trigger capacity eviction: got %+v", st)
	}

	// 心跳包（Connections == nil）应忽略，不清理活跃连接。
	now = now.Add(time.Second)
	col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: nil})
	if st := col.Status(); st.TrackedConnections != 2 || st.CapacityEvictions != 0 {
		t.Fatalf("nil-connections keepalive should preserve active connections: got %+v", st)
	}

	// 空连接列表帧（Connections == []）应清空跟踪表且不计容量驱逐。
	now = now.Add(time.Second)
	col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: []mihomo.Connection{}})
	if st := col.Status(); st.TrackedConnections != 0 || st.CapacityEvictions != 0 {
		t.Fatalf("empty frame should clear active connections without eviction: got %+v", st)
	}

	col.FlushNow(ctx)
	var up, down, conns int64
	if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-close' AND domain='b.example.com'`).Scan(&up, &down, &conns); err != nil {
		t.Fatal(err)
	}
	if up != 70 || down != 90 || conns != 1 {
		t.Fatalf("expected b.example.com totals 70/90/1, got %d/%d/%d", up, down, conns)
	}
}

func TestCollectorBatchEvictionOrderInvarianceAndExistingDeltaPriority(t *testing.T) {
	ctx := context.Background()

	type runOutcome struct {
		tracked    int
		evictions  int64
		resets     int64
		baselined  int64
		totalsByID map[string][3]int64
	}

	runWithOrder := func(name string, reorder func([]mihomo.Connection) []mihomo.Connection) runOutcome {
		t.Helper()
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		w := writer.New(db, nil)
		defer w.Close()

		base := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
		now := base
		col := collector.New(collector.Options{
			InstanceID:           "inst-order",
			Writer:               w,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return now },
			MaxActiveConnections: 4,
		})
		defer col.Stop(ctx)

		startStr := now.Add(time.Second).Format(time.RFC3339Nano)
		// 帧 1 (t=0): 4 条已跟踪连接占满上限。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "old-a", Start: startStr, Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "old-a.example.com", DestinationIP: "203.0.113.1"}},
				{ID: "old-b", Start: startStr, Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "old-b.example.com", DestinationIP: "203.0.113.2"}},
				{ID: "old-c", Start: startStr, Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "old-c.example.com", DestinationIP: "203.0.113.3"}},
				{ID: "old-d", Start: startStr, Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "old-d.example.com", DestinationIP: "203.0.113.4"}},
			},
		})

		// 帧 2 (t=1s): 4 条老连接均存活（old-a 空闲，old-b 正常增量 +30/+40，old-c 单向回退，old-d 双向回退），
		// 同时涌入 4 条新连接（含一条 0/0 空闲新连接 new-idle 和一条同帧重复 ID），总计 8 条超限需批量驱逐 4 条。
		// 即使新连接排在切片最前面，老连接的增量也必须在任何裁剪前先结算。
		now = now.Add(time.Second)
		frame2 := []mihomo.Connection{
			{ID: "old-a", Start: startStr, Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "old-a.example.com", DestinationIP: "203.0.113.1"}},
			{ID: "old-b", Start: startStr, Upload: 130, Download: 240, Metadata: mihomo.ConnectionMetadata{Host: "old-b.example.com", DestinationIP: "203.0.113.2"}},
			{ID: "old-c", Start: startStr, Upload: 20, Download: 250, Metadata: mihomo.ConnectionMetadata{Host: "old-c.example.com", DestinationIP: "203.0.113.3"}},
			{ID: "old-d", Start: startStr, Upload: 15, Download: 25, Metadata: mihomo.ConnectionMetadata{Host: "old-d.example.com", DestinationIP: "203.0.113.4"}},
			{ID: "new-idle", Start: startStr, Upload: 0, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "new-idle.example.com", DestinationIP: "203.0.113.10"}},
			{ID: "new-1", Start: startStr, Upload: 10, Download: 20, Metadata: mihomo.ConnectionMetadata{Host: "new-1.example.com", DestinationIP: "203.0.113.11"}},
			{ID: "new-2", Start: startStr, Upload: 10, Download: 20, Metadata: mihomo.ConnectionMetadata{Host: "new-2.example.com", DestinationIP: "203.0.113.12"}},
			{ID: "new-3", Start: startStr, Upload: 10, Download: 20, Metadata: mihomo.ConnectionMetadata{Host: "new-3.example.com", DestinationIP: "203.0.113.13"}},
		}
		ordered := reorder(frame2)
		// 追加一条重复 ID，验证同帧重复连接不会重复计费。
		ordered = append(ordered, mihomo.Connection{
			ID: "new-1", Start: startStr, Upload: 999, Download: 999,
			Metadata: mihomo.ConnectionMetadata{Host: "new-1.example.com", DestinationIP: "203.0.113.11"},
		})
		col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: ordered})

		// 帧 3 (t=2s): 被驱逐的连接（new-idle, old-a, new-1, new-2 按 (lastSeenMS, lastActivityMS, id) 序被驱逐）
		// 中的 old-a 与 new-1 带着既有累计值重入，仅在确实被驱逐过时按基线计入（baselinedCount 一致）。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "old-a", Start: startStr, Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "old-a.example.com", DestinationIP: "203.0.113.1"}},
				{ID: "new-1", Start: startStr, Upload: 10, Download: 20, Metadata: mihomo.ConnectionMetadata{Host: "new-1.example.com", DestinationIP: "203.0.113.11"}},
				{ID: "old-b", Start: startStr, Upload: 135, Download: 245, Metadata: mihomo.ConnectionMetadata{Host: "old-b.example.com", DestinationIP: "203.0.113.2"}},
				{ID: "old-d", Start: startStr, Upload: 20, Download: 30, Metadata: mihomo.ConnectionMetadata{Host: "old-d.example.com", DestinationIP: "203.0.113.4"}},
			},
		})
		col.FlushNow(ctx)

		st := col.Status()
		out := runOutcome{
			tracked:    st.TrackedConnections,
			evictions:  st.CapacityEvictions,
			resets:     st.CounterResets,
			baselined:  st.BaselinedConnections,
			totalsByID: make(map[string][3]int64),
		}
		rows, err := db.ReadDB().Query(`SELECT domain, total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-order'`)
		if err != nil {
			t.Fatalf("%s: query domain_stats: %v", name, err)
		}
		defer rows.Close()
		for rows.Next() {
			var dom string
			var u, d, c int64
			if err := rows.Scan(&dom, &u, &d, &c); err != nil {
				t.Fatalf("%s: scan: %v", name, err)
			}
			out.totalsByID[dom] = [3]int64{u, d, c}
		}
		return out
	}

	baseline := runWithOrder("natural", func(in []mihomo.Connection) []mihomo.Connection {
		cp := make([]mihomo.Connection, len(in))
		copy(cp, in)
		return cp
	})
	if baseline.tracked != 4 || baseline.evictions != 4 || baseline.resets != 2 || baseline.baselined != 2 {
		t.Fatalf("unexpected baseline status: %+v", baseline)
	}
	// 验证老连接在超限帧中全部先结算准确增量：
	// old-a: 100/200/1（重入按基线不重复计）；old-b: 100+30+5 / 200+40+5 / 1；
	// old-c: 单向回退 100+20 / 200+50 / 1；old-d: 双向回退 100+15+5 / 200+25+5 / 2。
	wantTotals := map[string][3]int64{
		"old-a.example.com": {100, 200, 1},
		"old-b.example.com": {135, 245, 1},
		"old-c.example.com": {120, 250, 1},
		"old-d.example.com": {120, 230, 2},
		"new-1.example.com": {10, 20, 1},
		"new-2.example.com": {10, 20, 1},
		"new-3.example.com": {10, 20, 1},
	}
	for dom, want := range wantTotals {
		if got := baseline.totalsByID[dom]; got != want {
			t.Fatalf("domain %s mismatch: got %v, want %v", dom, got, want)
		}
	}

	// 新连接置前、逆序、交替排列，重复多轮对抗 Go map 随机遍历，结果必须逐项完全一致。
	orders := []struct {
		name string
		fn   func([]mihomo.Connection) []mihomo.Connection
	}{
		{
			name: "new_first",
			fn: func(in []mihomo.Connection) []mihomo.Connection {
				out := make([]mihomo.Connection, 0, len(in))
				out = append(out, in[4:]...)
				out = append(out, in[:4]...)
				return out
			},
		},
		{
			name: "reversed",
			fn: func(in []mihomo.Connection) []mihomo.Connection {
				out := make([]mihomo.Connection, len(in))
				for i := range in {
					out[i] = in[len(in)-1-i]
				}
				return out
			},
		},
		{
			name: "interleaved",
			fn: func(in []mihomo.Connection) []mihomo.Connection {
				out := make([]mihomo.Connection, 0, len(in))
				for i := 0; i < 4; i++ {
					out = append(out, in[4+i], in[i])
				}
				return out
			},
		},
	}
	for round := 0; round < 5; round++ {
		for _, ord := range orders {
			got := runWithOrder(fmt.Sprintf("%s#%d", ord.name, round), ord.fn)
			if got.tracked != baseline.tracked || got.evictions != baseline.evictions ||
				got.resets != baseline.resets || got.baselined != baseline.baselined {
				t.Fatalf("%s round %d status diverged: got %+v, want %+v", ord.name, round, got, baseline)
			}
			if len(got.totalsByID) != len(baseline.totalsByID) {
				t.Fatalf("%s round %d domain count diverged: got %d, want %d", ord.name, round, len(got.totalsByID), len(baseline.totalsByID))
			}
			for dom, want := range baseline.totalsByID {
				if got.totalsByID[dom] != want {
					t.Fatalf("%s round %d domain %s diverged: got %v, want %v", ord.name, round, dom, got.totalsByID[dom], want)
				}
			}
		}
	}
}

func BenchmarkCollectorProcessSnapshotCapacityOverflow(b *testing.B) {
	for _, capSize := range []int{100, 1000, 5000} {
		b.Run(fmt.Sprintf("cap_%d_burst_%d", capSize, capSize/2), func(b *testing.B) {
			ctx := context.Background()
			db, err := storage.Open(":memory:")
			if err != nil {
				b.Fatal(err)
			}
			defer db.Close()
			w := writer.New(db, nil)
			defer w.Close()

			now := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
			startStr := now.Add(time.Second).Format(time.RFC3339Nano)
			col := collector.New(collector.Options{
				InstanceID:           "inst-bench",
				Writer:               w,
				Logger:               quietLogger(),
				Clock:                func() time.Time { return now },
				MaxActiveConnections: capSize,
				FlushMaxBufferSize:   1 << 30,
			})
			defer col.Stop(ctx)

			burst := capSize / 2
			seed := make([]mihomo.Connection, capSize)
			for i := 0; i < capSize; i++ {
				seed[i] = mihomo.Connection{
					ID:       fmt.Sprintf("seed-%05d", i),
					Start:    startStr,
					Upload:   100,
					Download: 200,
					Metadata: mihomo.ConnectionMetadata{
						Host:          "bench.example.com",
						DestinationIP: "203.0.113.10",
						SourceIP:      "192.168.1.10",
					},
				}
			}
			col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: seed})

			frame := make([]mihomo.Connection, capSize+burst)
			copy(frame, seed)
			b.ReportAllocs()
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				now = now.Add(time.Second)
				for i := 0; i < capSize; i++ {
					frame[i].Upload = int64(100 + n + 1)
					frame[i].Download = int64(200 + n + 1)
				}
				for j := 0; j < burst; j++ {
					frame[capSize+j] = mihomo.Connection{
						ID:       fmt.Sprintf("burst-%06d-%05d", n, j),
						Start:    startStr,
						Upload:   10,
						Download: 20,
						Metadata: mihomo.ConnectionMetadata{
							Host:          "burst.example.com",
							DestinationIP: "198.51.100.10",
							SourceIP:      "192.168.1.20",
						},
					}
				}
				col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: frame})
			}
		})
	}
}

type concurrencyTrackingGeoLookup struct {
	active    atomic.Int64
	maxActive atomic.Int64
	calls     atomic.Int64
	delay     time.Duration
	gate      chan struct{}
}

func (g *concurrencyTrackingGeoLookup) Lookup(ctx context.Context, ip string) (*geoip.Location, error) {
	cur := g.active.Add(1)
	defer g.active.Add(-1)
	for {
		prev := g.maxActive.Load()
		if cur <= prev || g.maxActive.CompareAndSwap(prev, cur) {
			break
		}
	}
	g.calls.Add(1)
	if g.gate != nil {
		select {
		case <-g.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if g.delay > 0 {
		select {
		case <-time.After(g.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return &geoip.Location{Country: "US", CountryName: "United States", Continent: "NA"}, nil
}

func TestCollectorBoundedGeoWorkerPoolCoalescingAndCleanStop(t *testing.T) {
	ctx := context.Background()
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	w := writer.New(db, nil)
	defer w.Close()

	rtStore := realtime.NewStore(180, quietLogger())
	geo := &concurrencyTrackingGeoLookup{delay: 5 * time.Millisecond}

	col := collector.New(collector.Options{
		InstanceID:    "inst-geo-pool",
		Writer:        w,
		Realtime:      rtStore,
		GeoLookup:     geo,
		Logger:        quietLogger(),
		GeoWorkers:    4,
		MaxGeoPending: 128,
	})

	startStr := time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)
	conns := make([]mihomo.Connection, 0, 40)
	for i := 0; i < 40; i++ {
		conns = append(conns, mihomo.Connection{
			ID:       fmt.Sprintf("g-%d", i),
			Start:    startStr,
			Upload:   10,
			Download: 20,
			Metadata: mihomo.ConnectionMetadata{
				Host:          fmt.Sprintf("h-%d.example.com", i),
				DestinationIP: fmt.Sprintf("203.0.113.%d", (i%40)+1),
			},
		})
	}
	col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: conns})

	if err := col.WaitGeo(ctx); err != nil {
		t.Fatalf("WaitGeo failed: %v", err)
	}
	if maxConc := geo.maxActive.Load(); maxConc > 4 {
		t.Fatalf("GeoIP worker concurrency exceeded pool size 4: maxActive=%d", maxConc)
	}
	col.Stop(ctx)

	var cUp, cDown, cConns int64
	if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM country_stats WHERE instance_id='inst-geo-pool' AND country='US'`).Scan(&cUp, &cDown, &cConns); err != nil {
		t.Fatal(err)
	}
	if cUp != 400 || cDown != 800 || cConns != 40 {
		t.Fatalf("expected country totals 400/800/40, got %d/%d/%d", cUp, cDown, cConns)
	}

	// 验证队列硬上限与慢查询阻塞时 Stop() 能迅速取消退出不泄漏 goroutine。
	slowGeo := &concurrencyTrackingGeoLookup{gate: make(chan struct{})}
	colSlow := collector.New(collector.Options{
		InstanceID:    "inst-geo-slow",
		Writer:        w,
		GeoLookup:     slowGeo,
		Logger:        quietLogger(),
		GeoWorkers:    2,
		MaxGeoPending: 5,
	})
	burst := make([]mihomo.Connection, 0, 20)
	for i := 0; i < 20; i++ {
		burst = append(burst, mihomo.Connection{
			ID:       fmt.Sprintf("s-%d", i),
			Start:    startStr,
			Upload:   1,
			Download: 2,
			Metadata: mihomo.ConnectionMetadata{
				Host:          fmt.Sprintf("s-%d.example.com", i),
				DestinationIP: fmt.Sprintf("198.51.100.%d", i+1),
			},
		})
	}
	colSlow.ProcessSnapshot(&mihomo.ConnectionsData{Connections: burst})
	if colSlow.GeoDropped() == 0 {
		t.Fatalf("expected MaxGeoPending=5 to drop excess burst IPs, got GeoDropped=0")
	}
	stopCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	stopStart := time.Now()
	colSlow.Stop(stopCtx)
	if elapsed := time.Since(stopStart); elapsed > 2*time.Second {
		t.Fatalf("Collector.Stop blocked too long on slow GeoIP workers: %v", elapsed)
	}
}

func TestCollectorOverflowDegradationNoRepeatedCountingAndPermutationInvariant(t *testing.T) {
	ctx := context.Background()

	type runOutcome struct {
		upload            int64
		download          int64
		conns             int64
		tracked           int
		evictions         int64
		overflowDegraded  bool
		overflowBaselined int64
	}

	run := func(order []int, withStart bool) runOutcome {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		w := writer.New(db, nil)
		defer w.Close()

		now := time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC)
		col := collector.New(collector.Options{
			InstanceID:           "inst-overflow",
			Writer:               w,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return now },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		startStr := ""
		if withStart {
			startStr = now.Add(time.Second).Format(time.RFC3339Nano)
		}
		baseConns := []mihomo.Connection{
			{ID: "c1", Start: startStr, Upload: 100, Download: 250, Metadata: mihomo.ConnectionMetadata{Host: "ov.example.com", DestinationIP: "203.0.113.1"}},
			{ID: "c2", Start: startStr, Upload: 100, Download: 250, Metadata: mihomo.ConnectionMetadata{Host: "ov.example.com", DestinationIP: "203.0.113.1"}},
			{ID: "c3", Start: startStr, Upload: 100, Download: 250, Metadata: mihomo.ConnectionMetadata{Host: "ov.example.com", DestinationIP: "203.0.113.1"}},
		}

		// 连续 4 帧完全相同的超限快照（cap=1，3 条恒定 100/250 连接）：绝不得重复累计。
		for frame := 0; frame < 4; frame++ {
			now = now.Add(time.Second)
			ordered := make([]mihomo.Connection, len(order))
			for i, idx := range order {
				ordered[i] = baseConns[idx]
			}
			col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: ordered})
		}

		// 第 5 帧中已跟踪的 c3（按确定性序留存）产生真实增量 +40/+60，必须正常记账，而 c1/c2 仍不重复累计。
		now = now.Add(time.Second)
		baseConns[2].Upload = 140
		baseConns[2].Download = 310
		ordered := make([]mihomo.Connection, len(order))
		for i, idx := range order {
			ordered[i] = baseConns[idx]
		}
		col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: ordered})

		st := col.Status()
		col.FlushNow(ctx)

		var up, down, conns int64
		if err := db.ReadDB().QueryRow(
			`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-overflow' AND domain='ov.example.com'`,
		).Scan(&up, &down, &conns); err != nil {
			t.Fatal(err)
		}
		return runOutcome{
			upload:            up,
			download:          down,
			conns:             conns,
			tracked:           st.TrackedConnections,
			evictions:         st.CapacityEvictions,
			overflowDegraded:  st.OverflowDegraded,
			overflowBaselined: st.OverflowBaselined,
		}
	}

	for _, withStart := range []bool{true, false} {
		want := run([]int{0, 1, 2}, withStart)
		if want.upload != 340 || want.download != 810 || want.conns != 3 {
			t.Fatalf("withStart=%v: expected exact 340/810/3 across 4 constant overflow frames + 1 tracked delta, got %+v", withStart, want)
		}
		if want.tracked != 1 || !want.overflowDegraded || want.overflowBaselined == 0 {
			t.Fatalf("withStart=%v: expected bounded observable overflow degradation, got %+v", withStart, want)
		}
		for _, perm := range [][]int{{2, 1, 0}, {1, 2, 0}, {2, 0, 1}} {
			got := run(perm, withStart)
			if got != want {
				t.Fatalf("withStart=%v perm=%v diverged from canonical order: got=%+v want=%+v", withStart, perm, got, want)
			}
		}
	}
}

func TestCollectorOverflowExitResumesNewConnectionAccounting(t *testing.T) {
	ctx := context.Background()

	t.Run("exit_via_tracked_survivor_then_new_conn_without_start", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		w := writer.New(db, nil)
		defer w.Close()

		now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
		col := collector.New(collector.Options{
			InstanceID:           "inst-exit-a",
			Writer:               w,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return now },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		// 第 1 帧进入超限降级：c1/c2/c3 各 100/200，合计 300/600/3。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "c1", Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "203.0.113.1"}},
				{ID: "c2", Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "203.0.113.1"}},
				{ID: "c3", Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "203.0.113.1"}},
			},
		})
		if !col.Status().OverflowDegraded {
			t.Fatal("expected overflow_degraded=true after 3>2*1 frame")
		}

		// 第 2 帧仅剩被遗忘的 c1 存活（c2/c3 关闭）：c1 不得被重复累计，且本帧结束后退出降级。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "c1", Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "203.0.113.1"}},
			},
		})
		if col.Status().OverflowDegraded {
			t.Fatal("expected overflow_degraded=false after live set fit within cap")
		}

		// 第 3 帧：c1 增长 +50/+60，同时真正新开 c4（即使无 Start 时间戳）带来 80/90 -> 必须完整记账。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "c1", Upload: 150, Download: 260, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "203.0.113.1"}},
				{ID: "c4", Upload: 80, Download: 90, Metadata: mihomo.ConnectionMetadata{Host: "new.example.com", DestinationIP: "203.0.113.4"}},
			},
		})
		col.FlushNow(ctx)

		var aUp, aDown, aConns int64
		if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-exit-a' AND domain='a.example.com'`).Scan(&aUp, &aDown, &aConns); err != nil {
			t.Fatal(err)
		}
		if aUp != 350 || aDown != 660 || aConns != 3 {
			t.Fatalf("a.example.com mismatch: got %d/%d/%d, want 350/660/3", aUp, aDown, aConns)
		}
		var nUp, nDown, nConns int64
		if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-exit-a' AND domain='new.example.com'`).Scan(&nUp, &nDown, &nConns); err != nil {
			t.Fatal(err)
		}
		if nUp != 80 || nDown != 90 || nConns != 1 {
			t.Fatalf("new.example.com mismatch after overflow exit: got %d/%d/%d, want 80/90/1", nUp, nDown, nConns)
		}
	})

	t.Run("strictly_newer_start_counted_even_on_exit_frame", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		w := writer.New(db, nil)
		defer w.Close()

		now := time.Date(2026, 12, 18, 2, 10, 0, 0, time.UTC)
		col := collector.New(collector.Options{
			InstanceID:           "inst-exit-b",
			Writer:               w,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return now },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		t1 := now.Add(time.Second).Format(time.RFC3339Nano)
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "c1", Start: t1, Upload: 100, Download: 100, Metadata: mihomo.ConnectionMetadata{Host: "old.example.com", DestinationIP: "203.0.113.1"}},
				{ID: "c2", Start: t1, Upload: 100, Download: 100, Metadata: mihomo.ConnectionMetadata{Host: "old.example.com", DestinationIP: "203.0.113.1"}},
				{ID: "c3", Start: t1, Upload: 100, Download: 100, Metadata: mihomo.ConnectionMetadata{Host: "old.example.com", DestinationIP: "203.0.113.1"}},
			},
		})
		// 第 2 帧 c1/c2/c3 全部关闭，真正新开的 c4 启动时间严格晚于 t1 -> 当帧即可确认并计入，且退出降级。
		now = now.Add(2 * time.Second)
		t2 := now.Format(time.RFC3339Nano)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "c4", Start: t2, Upload: 70, Download: 130, Metadata: mihomo.ConnectionMetadata{Host: "fresh.example.com", DestinationIP: "203.0.113.4"}},
			},
		})
		if col.Status().OverflowDegraded {
			t.Fatal("expected overflow_degraded=false on frame with len<=cap")
		}
		col.FlushNow(ctx)

		var up, down, conns int64
		if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-exit-b' AND domain='fresh.example.com'`).Scan(&up, &down, &conns); err != nil {
			t.Fatal(err)
		}
		if up != 70 || down != 130 || conns != 1 {
			t.Fatalf("fresh.example.com mismatch: got %d/%d/%d, want 70/130/1", up, down, conns)
		}
	})
}

func TestCollectorRebaselineDoesNotEvictGrowingConnection(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name   string
		idleID string
		growID string
	}{
		{name: "idle_higher_lex_id_than_grow", idleID: "z-idle", growID: "a-grow"},
		{name: "idle_lower_lex_id_than_grow", idleID: "a-idle", growID: "z-grow"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, err := storage.Open(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			w := writer.New(db, nil)
			defer w.Close()

			now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
			col := collector.New(collector.Options{
				InstanceID:           "inst-compete",
				Writer:               w,
				Logger:               quietLogger(),
				Clock:                func() time.Time { return now },
				MaxActiveConnections: 1,
			})
			defer col.Stop(ctx)

			startStr := now.Add(time.Second).Format(time.RFC3339Nano)
			// Frame 0: 空闲旧连接先建立并留下固定累计值 100/200。
			now = now.Add(time.Second)
			col.ProcessSnapshot(&mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: tc.idleID, Start: startStr, Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "idle.example.com", DestinationIP: "203.0.113.10"}},
				},
			})

			// Frame 1..5: 空闲旧连接始终 100/200 无新增；活跃连接每帧稳步增长 +100/+50（总计 500/250）。
			for step := int64(1); step <= 5; step++ {
				now = now.Add(time.Second)
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: tc.idleID, Start: startStr, Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "idle.example.com", DestinationIP: "203.0.113.10"}},
						{ID: tc.growID, Start: startStr, Upload: step * 100, Download: step * 50, Metadata: mihomo.ConnectionMetadata{Host: "grow.example.com", DestinationIP: "203.0.113.20"}},
					},
				})
			}

			col.FlushNow(ctx)

			var gUp, gDown, gConns int64
			if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-compete' AND domain='grow.example.com'`).Scan(&gUp, &gDown, &gConns); err != nil {
				t.Fatal(err)
			}
			if gUp != 500 || gDown != 250 || gConns != 1 {
				t.Fatalf("growing connection lost deltas to rebaselined idle connection: got %d/%d/%d, want 500/250/1", gUp, gDown, gConns)
			}

			var iUp, iDown, iConns int64
			if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-compete' AND domain='idle.example.com'`).Scan(&iUp, &iDown, &iConns); err != nil {
				t.Fatal(err)
			}
			if iUp != 100 || iDown != 200 || iConns != 1 {
				t.Fatalf("idle connection double-counted: got %d/%d/%d, want 100/200/1", iUp, iDown, iConns)
			}
		})
	}
}

// TestCollectorReadmittedGrowingConnectionAfterFirstFrameTieAndCounterRegressions 验证：
//  1. cap=1 首帧两条连接同时非零并平手驱逐低序 ID 后，被逐连接在后续帧持续增长时能基于有界驱逐记忆的
//     上次计数确认真实增量并抢回活跃槽位（两种 ID 顺序与两种切片顺序均精确得到 500/250/1，对照组 100/50/1）；
//  2. 初次 0/0 被逐（未计连接数）的连接带流量重入时正确补计 1 次连接；
//  3. 已知被逐连接重入时的单向/双向计数器回退与老连接语义完全一致；
//  4. 身份不可确认（启动时间缺失不匹配）时保持保守基线不重复累计。
func TestCollectorReadmittedGrowingConnectionAfterFirstFrameTieAndCounterRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("first_frame_tie_eviction_growing_readmission_both_orders", func(t *testing.T) {
		cases := []struct {
			name        string
			growID      string
			idleID      string
			reverseList bool
		}{
			{name: "grow_lower_lex_natural", growID: "a-grow", idleID: "z-idle", reverseList: false},
			{name: "grow_lower_lex_reversed", growID: "a-grow", idleID: "z-idle", reverseList: true},
			{name: "grow_higher_lex_natural", growID: "z-grow", idleID: "a-idle", reverseList: false},
			{name: "grow_higher_lex_reversed", growID: "z-grow", idleID: "a-idle", reverseList: true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				db, err := storage.Open(":memory:")
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				w := writer.New(db, nil)
				defer w.Close()

				now := time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)
				col := collector.New(collector.Options{
					InstanceID:           "inst-tie",
					Writer:               w,
					Logger:               quietLogger(),
					Clock:                func() time.Time { return now },
					MaxActiveConnections: 1,
				})
				defer col.Stop(ctx)

				startStr := now.Add(time.Second).Format(time.RFC3339Nano)
				for step := int64(1); step <= 5; step++ {
					now = now.Add(time.Second)
					conns := []mihomo.Connection{
						{ID: tc.growID, Start: startStr, Upload: step * 100, Download: step * 50, Metadata: mihomo.ConnectionMetadata{Host: "grow.example.com", DestinationIP: "203.0.113.21"}},
						{ID: tc.idleID, Start: startStr, Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "idle.example.com", DestinationIP: "203.0.113.22"}},
					}
					if tc.reverseList {
						conns[0], conns[1] = conns[1], conns[0]
					}
					col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: conns})
				}
				col.FlushNow(ctx)

				var gUp, gDown, gConns int64
				if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-tie' AND domain='grow.example.com'`).Scan(&gUp, &gDown, &gConns); err != nil {
					t.Fatal(err)
				}
				if gUp != 500 || gDown != 250 || gConns != 1 {
					t.Fatalf("expected growing connection 500/250/1 after tie eviction, got %d/%d/%d", gUp, gDown, gConns)
				}

				var iUp, iDown, iConns int64
				if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-tie' AND domain='idle.example.com'`).Scan(&iUp, &iDown, &iConns); err != nil {
					t.Fatal(err)
				}
				if iUp != 100 || iDown != 50 || iConns != 1 {
					t.Fatalf("expected idle control connection 100/50/1, got %d/%d/%d", iUp, iDown, iConns)
				}
			})
		}
	})

	t.Run("zero_byte_evicted_readmission_counts_connection_once", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		w := writer.New(db, nil)
		defer w.Close()

		now := time.Date(2026, 12, 19, 1, 10, 0, 0, time.UTC)
		col := collector.New(collector.Options{
			InstanceID:           "inst-zero",
			Writer:               w,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return now },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		startStr := now.Add(time.Second).Format(time.RFC3339Nano)
		// Frame 1: a-zero 为 0/0（counted=false），z-active 为 10/10 -> a-zero 被逐入记忆。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "a-zero", Start: startStr, Upload: 0, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "zero.example.com", DestinationIP: "203.0.113.31"}},
				{ID: "z-active", Start: startStr, Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "act.example.com", DestinationIP: "203.0.113.32"}},
			},
		})
		// Frame 2: a-zero 带 80/40 重入，z-active 空闲 -> a-zero 补计 80/40/1 并取得活跃槽位。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "a-zero", Start: startStr, Upload: 80, Download: 40, Metadata: mihomo.ConnectionMetadata{Host: "zero.example.com", DestinationIP: "203.0.113.31"}},
				{ID: "z-active", Start: startStr, Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "act.example.com", DestinationIP: "203.0.113.32"}},
			},
		})
		col.FlushNow(ctx)

		var up, down, conns int64
		if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-zero' AND domain='zero.example.com'`).Scan(&up, &down, &conns); err != nil {
			t.Fatal(err)
		}
		if up != 80 || down != 40 || conns != 1 {
			t.Fatalf("expected zero-byte evicted readmission 80/40/1, got %d/%d/%d", up, down, conns)
		}
	})

	t.Run("evicted_readmission_single_and_dual_counter_regressions_and_ambiguous_start", func(t *testing.T) {
		cases := []struct {
			name        string
			secondStart string
			secondUp    int64
			secondDown  int64
			wantUp      int64
			wantDown    int64
			wantConns   int64
			wantResets  int64
		}{
			{
				name:        "single_direction_rollback",
				secondStart: "SAME",
				secondUp:    30,
				secondDown:  250,
				wantUp:      130,
				wantDown:    250,
				wantConns:   1,
				wantResets:  1,
			},
			{
				name:        "dual_direction_rollback",
				secondStart: "SAME",
				secondUp:    30,
				secondDown:  40,
				wantUp:      130,
				wantDown:    240,
				wantConns:   2,
				wantResets:  1,
			},
			{
				name:        "ambiguous_missing_start_rebaselines_conservatively",
				secondStart: "",
				secondUp:    500,
				secondDown:  600,
				wantUp:      100,
				wantDown:    200,
				wantConns:   1,
				wantResets:  0,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				db, err := storage.Open(":memory:")
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				w := writer.New(db, nil)
				defer w.Close()

				now := time.Date(2026, 12, 19, 1, 20, 0, 0, time.UTC)
				col := collector.New(collector.Options{
					InstanceID:           "inst-reg",
					Writer:               w,
					Logger:               quietLogger(),
					Clock:                func() time.Time { return now },
					MaxActiveConnections: 1,
				})
				defer col.Stop(ctx)

				startStr := now.Add(time.Second).Format(time.RFC3339Nano)
				// Frame 1: a-target (100/200) 与 z-keep (10/10) 平手，a-target 被逐入有界记忆。
				now = now.Add(time.Second)
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "a-target", Start: startStr, Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "target.example.com", DestinationIP: "203.0.113.41"}},
						{ID: "z-keep", Start: startStr, Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "keep.example.com", DestinationIP: "203.0.113.42"}},
					},
				})
				// Frame 2: a-target 重入触发对应场景。
				now = now.Add(time.Second)
				s2 := tc.secondStart
				if s2 == "SAME" {
					s2 = startStr
				}
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "a-target", Start: s2, Upload: tc.secondUp, Download: tc.secondDown, Metadata: mihomo.ConnectionMetadata{Host: "target.example.com", DestinationIP: "203.0.113.41"}},
						{ID: "z-keep", Start: startStr, Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "keep.example.com", DestinationIP: "203.0.113.42"}},
					},
				})
				col.FlushNow(ctx)

				var up, down, conns int64
				if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-reg' AND domain='target.example.com'`).Scan(&up, &down, &conns); err != nil {
					t.Fatal(err)
				}
				if up != tc.wantUp || down != tc.wantDown || conns != tc.wantConns {
					t.Fatalf("%s: got %d/%d/%d, want %d/%d/%d", tc.name, up, down, conns, tc.wantUp, tc.wantDown, tc.wantConns)
				}
				if st := col.Status(); st.CounterResets != tc.wantResets {
					t.Fatalf("%s: got counter_resets=%d, want %d", tc.name, st.CounterResets, tc.wantResets)
				}
			})
		}
	})
}

// TestCollectorEvictedBaselineRequiresContinuousPresenceWithoutStart 验证无 Start 的容量驱逐连接：
//   - 连续在场（含中间穿插 nil 心跳包）可继承上次基线精确计算增量及单向回退；
//   - 在任意完整快照（包含仅含其他连接的帧或空连接切片帧）中明确缺席后，后续同 ID 无 Start 重入
//     必须按新连接记账（不继承旧 counted，也不扣除旧计数）；
//   - 具备相同合法 Start 的已知连接跨缺席帧仍保留基线身份判定。
func TestCollectorEvictedBaselineRequiresContinuousPresenceWithoutStart(t *testing.T) {
	ctx := context.Background()

	t.Run("complete_frame_absence_with_other_conn_treats_reentry_as_new_connection", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		w := writer.New(db, nil)
		defer w.Close()

		now := time.Date(2026, 12, 19, 2, 0, 0, 0, time.UTC)
		col := collector.New(collector.Options{
			InstanceID:           "inst-absent-other",
			Writer:               w,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return now },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		// 帧 1：无 Start 的 "1" (100/50) 与 "2" (100/50) 竞争 cap=1，"1" 被逐出进入有界记忆。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "1", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "reuse.example.com", DestinationIP: "203.0.113.51"}},
				{ID: "2", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "other.example.com", DestinationIP: "203.0.113.52"}},
			},
		})

		// 帧 2：完整快照仅包含 "2"（"1" 已明确缺席/关闭）。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "2", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "other.example.com", DestinationIP: "203.0.113.52"}},
			},
		})

		// 帧 3：新连接复用无 Start 的 ID "1"（125/60），必须计为第二条连接（累计 225/110/2）。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "1", Upload: 125, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "reuse.example.com", DestinationIP: "203.0.113.51"}},
			},
		})
		col.FlushNow(ctx)

		var up, down, conns int64
		if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-absent-other' AND domain='reuse.example.com'`).Scan(&up, &down, &conns); err != nil {
			t.Fatal(err)
		}
		if up != 225 || down != 110 || conns != 2 {
			t.Fatalf("expected new startless connection after complete-frame absence = 225/110/2, got %d/%d/%d", up, down, conns)
		}
	})

	t.Run("empty_complete_frame_marks_absence_for_startless_evicted_id", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		w := writer.New(db, nil)
		defer w.Close()

		now := time.Date(2026, 12, 19, 2, 10, 0, 0, time.UTC)
		col := collector.New(collector.Options{
			InstanceID:           "inst-absent-empty",
			Writer:               w,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return now },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "1", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "empty.example.com", DestinationIP: "203.0.113.53"}},
				{ID: "2", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "other.example.com", DestinationIP: "203.0.113.54"}},
			},
		})

		// 完整空切片帧表示 0 条存活连接，构成明确缺席证据。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: []mihomo.Connection{}})

		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "1", Upload: 125, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "empty.example.com", DestinationIP: "203.0.113.53"}},
			},
		})
		col.FlushNow(ctx)

		var up, down, conns int64
		if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-absent-empty' AND domain='empty.example.com'`).Scan(&up, &down, &conns); err != nil {
			t.Fatal(err)
		}
		if up != 225 || down != 110 || conns != 2 {
			t.Fatalf("expected new startless connection after empty complete frame = 225/110/2, got %d/%d/%d", up, down, conns)
		}
	})

	t.Run("continuous_presence_across_nil_heartbeat_and_single_direction_rollback", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		w := writer.New(db, nil)
		defer w.Close()

		now := time.Date(2026, 12, 19, 2, 20, 0, 0, time.UTC)
		col := collector.New(collector.Options{
			InstanceID:           "inst-cont-nil",
			Writer:               w,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return now },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		// 帧 1："1" (100/200) 被逐出，"2" (10/10) 保留。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "1", Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "cont.example.com", DestinationIP: "203.0.113.55"}},
				{ID: "2", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "keep.example.com", DestinationIP: "203.0.113.56"}},
			},
		})

		// nil 与 Connections==nil 心跳包不构成缺席证据。
		now = now.Add(time.Second)
		col.ProcessSnapshot(nil)
		col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: nil})

		// 帧 2（紧接帧 1）："1" 连续在场并增长至 140/260 -> 仅计增量 +40/+60，连接数保持 1。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "1", Upload: 140, Download: 260, Metadata: mihomo.ConnectionMetadata{Host: "cont.example.com", DestinationIP: "203.0.113.55"}},
				{ID: "2", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "keep.example.com", DestinationIP: "203.0.113.56"}},
			},
		})
		// 帧 3："2" 增长至 20/20（获得活跃槽位），"1" 保持 140/260 空闲再次被逐出记忆。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "1", Upload: 140, Download: 260, Metadata: mihomo.ConnectionMetadata{Host: "cont.example.com", DestinationIP: "203.0.113.55"}},
				{ID: "2", Upload: 20, Download: 20, Metadata: mihomo.ConnectionMetadata{Host: "keep.example.com", DestinationIP: "203.0.113.56"}},
			},
		})
		// 再次穿插 nil 心跳包，随后帧 4 "1" 发生上行单向回退（30/300）：应计 +30/+40，连接数仍为 1，counterResets=1。
		col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: nil})
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "1", Upload: 30, Download: 300, Metadata: mihomo.ConnectionMetadata{Host: "cont.example.com", DestinationIP: "203.0.113.55"}},
				{ID: "2", Upload: 20, Download: 20, Metadata: mihomo.ConnectionMetadata{Host: "keep.example.com", DestinationIP: "203.0.113.56"}},
			},
		})
		col.FlushNow(ctx)

		var up, down, conns int64
		if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-cont-nil' AND domain='cont.example.com'`).Scan(&up, &down, &conns); err != nil {
			t.Fatal(err)
		}
		// 100/200 -> +40/+60 (140/260) -> +30/+40 (170/300)，全程同一连接 conns=1。
		if up != 170 || down != 300 || conns != 1 {
			t.Fatalf("expected continuous startless readmission + single-direction rollback = 170/300/1, got %d/%d/%d", up, down, conns)
		}
		if st := col.Status(); st.CounterResets != 1 {
			t.Fatalf("expected counter_resets=1, got %d", st.CounterResets)
		}
	})

	t.Run("known_same_start_retains_baseline_across_absent_frame", func(t *testing.T) {
		db, err := storage.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		w := writer.New(db, nil)
		defer w.Close()

		now := time.Date(2026, 12, 19, 2, 30, 0, 0, time.UTC)
		col := collector.New(collector.Options{
			InstanceID:           "inst-same-start",
			Writer:               w,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return now },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		startStr := now.Add(time.Second).Format(time.RFC3339Nano)
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "1", Start: startStr, Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "known.example.com", DestinationIP: "203.0.113.57"}},
				{ID: "2", Start: startStr, Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "other.example.com", DestinationIP: "203.0.113.58"}},
			},
		})

		// 帧 2 仅含 "2"；帧 3 "1" 携带完全相同的 Start 重现 -> 凭借已知 Start 复用旧基线仅计增量 +25/+10。
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "2", Start: startStr, Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "other.example.com", DestinationIP: "203.0.113.58"}},
			},
		})
		now = now.Add(time.Second)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "1", Start: startStr, Upload: 125, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "known.example.com", DestinationIP: "203.0.113.57"}},
			},
		})
		col.FlushNow(ctx)

		var up, down, conns int64
		if err := db.ReadDB().QueryRow(`SELECT total_upload, total_download, total_connections FROM domain_stats WHERE instance_id='inst-same-start' AND domain='known.example.com'`).Scan(&up, &down, &conns); err != nil {
			t.Fatal(err)
		}
		if up != 125 || down != 60 || conns != 1 {
			t.Fatalf("expected known same-Start connection to reuse baseline = 125/60/1, got %d/%d/%d", up, down, conns)
		}
	})
}

type failingTrafficWriter struct {
	err error
}

func (f failingTrafficWriter) WriteTrafficBatch(context.Context, string, []writer.TrafficUpdate) error {
	return f.err
}

func (f failingTrafficWriter) WriteCountryBatch(context.Context, string, []writer.CountryUpdate) error {
	return f.err
}

type hookCommitWriter struct {
	onCommit func(commit func() error) error
}

func (h *hookCommitWriter) WriteTrafficBatch(context.Context, string, []writer.TrafficUpdate) error {
	return nil
}

func (h *hookCommitWriter) WriteCountryBatch(context.Context, string, []writer.CountryUpdate) error {
	return nil
}

func (h *hookCommitWriter) WriteTrafficBatchWithCommit(_ context.Context, _ string, _ []writer.TrafficUpdate, commitFn func(commit func() error) error) error {
	if h.onCommit != nil {
		if err := h.onCommit(func() error { return nil }); err != nil {
			return err
		}
	}
	return commitFn(func() error { return nil })
}

func (h *hookCommitWriter) WriteCountryBatchWithCommit(_ context.Context, _ string, _ []writer.CountryUpdate, commitFn func(commit func() error) error) error {
	return commitFn(func() error { return nil })
}

// TestCollectorClockRollbackMinuteAttributionAndFlushReplay 验证：
//  1. 未来分钟桶被校时淘汰后，时钟再次到达该分钟重建新桶；缓冲单分钟部分裁剪旧项（含旧代独享键与跨代合并同键）
//     绝不得扣减新分钟桶中的真实流量，同时保持 Summary 与其他维度与缓冲一致；
//  2. 刷盘提交成功后的剩余项重放在任意随机顺序下均不重新引入未来分钟点，也不挤占或扣掉当前有效分钟值。
func TestCollectorClockRollbackMinuteAttributionAndFlushReplay(t *testing.T) {
	ctx := context.Background()

	t.Run("pruned_skew_contribution_does_not_debit_replacement_minute", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			rollback time.Duration
		}{
			{name: "short_10m_rollback", rollback: 10 * time.Minute},
			{name: "large_4h_rollback", rollback: 4 * time.Hour},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var clockMu sync.Mutex
				tTarget := time.Date(2026, 12, 19, 12, 0, 5, 0, time.UTC)
				curNow := tTarget
				nowFn := func() time.Time {
					clockMu.Lock()
					defer clockMu.Unlock()
					return curNow
				}
				setNow := func(ts time.Time) {
					clockMu.Lock()
					curNow = ts
					clockMu.Unlock()
				}

				rtStore := realtime.NewStore(180, quietLogger())
				rtStore.SetClock(nowFn)
				col := collector.New(collector.Options{
					InstanceID:         "inst-skew-debit",
					Writer:             failingTrafficWriter{err: errors.New("simulated db down")},
					Realtime:           rtStore,
					Logger:             quietLogger(),
					Clock:              nowFn,
					MaxBufferEntries:   2,
					FlushMaxBufferSize: 10000,
				})
				defer col.Stop(ctx)

				// 1. 时钟 12:00:05，写入旧偏斜项 13/27（驻留缓冲与分钟桶 12:00）。
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "skew-1", Upload: 13, Download: 27, Metadata: mihomo.ConnectionMetadata{Host: "skew.example.com", DestinationIP: "203.0.113.1"}},
					},
				})

				// 2. 时钟回拨（短回拨 10m 或长回拨 4h），写入当前项 5/5 -> 立即淘汰 12:00 未来桶（此时 13/27 仍在缓冲中）。
				tBack := tTarget.Add(-tc.rollback).Truncate(time.Minute)
				setNow(tBack)
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "mid-1", Upload: 5, Download: 5, Metadata: mihomo.ConnectionMetadata{Host: "mid.example.com", DestinationIP: "203.0.113.2"}},
					},
				})
				if up, down := rtStore.TodayDelta("inst-skew-debit", nowFn()); up != 5 || down != 5 {
					t.Fatalf("after %v rollback expected TodayDelta=(5,5), got (%d,%d)", tc.rollback, up, down)
				}

				// 3. 时钟自然到达 12:00:10，重建 12:00 桶写入 111/222（同时缓冲超限 3>2 整批淘汰最旧分钟 tBack）。
				setNow(time.Date(2026, 12, 19, 12, 0, 10, 0, time.UTC))
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "real-1", Upload: 111, Download: 222, Metadata: mihomo.ConnectionMetadata{Host: "real.example.com", DestinationIP: "203.0.113.3"}},
					},
				})
				// 此时缓冲中仅剩 12:00 分钟的 2 条记录：skew-1(ts=12:00:05, 13/27) 与 real-1(ts=12:00:10, 111/222)。
				// 再于 12:00:15 写入第 3 条 real-2(10/20)，触发单分钟部分裁剪，仅淘汰最早的 skew-1(13/27)！
				setNow(time.Date(2026, 12, 19, 12, 0, 15, 0, time.UTC))
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "real-2", Upload: 10, Download: 20, Metadata: mihomo.ConnectionMetadata{Host: "real2.example.com", DestinationIP: "203.0.113.4"}},
					},
				})

				// 12:00 替换桶必须保留完整的 111+10 / 222+20 = 121/242，绝不能被旧 13/27 扣成 108/215。
				trend := rtStore.MergeTrend("inst-skew-debit", nil, 60, 1, nowFn().UnixMilli(), 0)
				if len(trend) != 1 || trend[0].Time != "2026-12-19T12:00:00" || trend[0].Upload != 121 || trend[0].Download != 242 {
					t.Fatalf("replacement minute bucket debited by pruned pre-rollback contribution: got %+v, want 121/242", trend)
				}
				// Summary 同样精确反映缓冲中剩余的 2 条（121/242/2），旧 skew-1 的 13/27 已从 summary/domain 正确扣除。
				su, sd, sc := rtStore.SummaryDelta("inst-skew-debit")
				if su != 121 || sd != 242 || sc != 2 {
					t.Fatalf("SummaryDelta mismatch after partial trim: got (%d,%d,%d), want (121,242,2)", su, sd, sc)
				}
			})
		}
	})

	t.Run("same_key_merged_across_rollback_partial_trim_only_subtracts_current_bucket_share", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			rollback time.Duration
		}{
			{name: "short_10m_rollback", rollback: 10 * time.Minute},
			{name: "large_4h_rollback", rollback: 4 * time.Hour},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var clockMu sync.Mutex
				tTarget := time.Date(2026, 12, 19, 12, 0, 5, 0, time.UTC)
				curNow := tTarget
				nowFn := func() time.Time {
					clockMu.Lock()
					defer clockMu.Unlock()
					return curNow
				}
				setNow := func(ts time.Time) {
					clockMu.Lock()
					curNow = ts
					clockMu.Unlock()
				}

				rtStore := realtime.NewStore(180, quietLogger())
				rtStore.SetClock(nowFn)
				col := collector.New(collector.Options{
					InstanceID:         "inst-same-key",
					Writer:             failingTrafficWriter{err: errors.New("simulated db down")},
					Realtime:           rtStore,
					Logger:             quietLogger(),
					Clock:              nowFn,
					MaxBufferEntries:   2,
					FlushMaxBufferSize: 10000,
				})
				defer col.Stop(ctx)

				sharedMeta := mihomo.ConnectionMetadata{Host: "same.example.com", DestinationIP: "203.0.113.10"}

				// 1. 偏斜 12:00:05 写入 same.example.com (13/27)。
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "s1", Upload: 13, Download: 27, Metadata: sharedMeta},
					},
				})
				// 2. 回拨淘汰 12:00 桶。
				setNow(tTarget.Add(-tc.rollback).Truncate(time.Minute))
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "m1", Upload: 5, Download: 5, Metadata: mihomo.ConnectionMetadata{Host: "mid.example.com", DestinationIP: "203.0.113.11"}},
					},
				})
				// 3. 时钟到达 12:00:10，完全相同的维度键再次写入 111/222（缓冲内合并为 124/249，新 12:00 桶仅含 111/222）。
				setNow(time.Date(2026, 12, 19, 12, 0, 10, 0, time.UTC))
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "s2", Upload: 111, Download: 222, Metadata: sharedMeta},
					},
				})
				// 4. 同分钟 12:00:12 写入另一条 keep1(100/200) -> 回拨分钟被整分钟淘汰，此时 12:00 桶为 211/422（same 111/222 + keep1 100/200）。
				setNow(time.Date(2026, 12, 19, 12, 0, 12, 0, time.UTC))
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "k1", Upload: 100, Download: 200, Metadata: mihomo.ConnectionMetadata{Host: "keep1.example.com", DestinationIP: "203.0.113.12"}},
					},
				})
				// 5. 同分钟 12:00:15 写入 keep2(50/60) -> 触发单分钟部分裁剪，淘汰最早的 same.example.com（缓冲总计 124/249，
				//    其中仅 111/222 贡献于当前 12:00 桶），12:00 桶必须精确剩 150/260（100+50 / 200+60），而非 137/233！
				setNow(time.Date(2026, 12, 19, 12, 0, 15, 0, time.UTC))
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "k2", Upload: 50, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "keep2.example.com", DestinationIP: "203.0.113.13"}},
					},
				})

				trend := rtStore.MergeTrend("inst-same-key", nil, 60, 1, nowFn().UnixMilli(), 0)
				if len(trend) != 1 || trend[0].Upload != 150 || trend[0].Download != 260 {
					t.Fatalf("same-key cross-generation trim over-debited replacement minute: got %+v, want 150/260", trend)
				}
				su, sd, sc := rtStore.SummaryDelta("inst-same-key")
				if su != 150 || sd != 260 || sc != 2 {
					t.Fatalf("SummaryDelta mismatch: got (%d,%d,%d), want (150,260,2)", su, sd, sc)
				}
			})
		}
	})

	t.Run("unordered_flush_replay_after_rollback_never_reintroduces_future_or_evicts_current", func(t *testing.T) {
		// 重复 20 轮覆盖 Go map 迭代的任意重放顺序（先偏斜后当前 / 先当前后偏斜），并同时覆盖短回拨(+10m)与长回拨(+4h)。
		for iter := 0; iter < 20; iter++ {
			skewOffset := 10 * time.Minute
			if iter%2 == 1 {
				skewOffset = 4 * time.Hour
			}

			var clockMu sync.Mutex
			tReal := time.Date(2026, 12, 19, 11, 50, 0, 0, time.UTC)
			tSkew := tReal.Add(skewOffset)
			curNow := tReal.Add(-time.Minute)
			nowFn := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return curNow
			}
			setNow := func(ts time.Time) {
				clockMu.Lock()
				curNow = ts
				clockMu.Unlock()
			}

			rtStore := realtime.NewStore(180, quietLogger())
			rtStore.SetClock(nowFn)
			var col *collector.Collector
			hw := &hookCommitWriter{}
			hw.onCommit = func(commit func() error) error {
				// 刷盘提交前窗口内先后到达：偏斜未来流量（tSkew）随后回拨至真实时刻（tReal）到达真实流量。
				setNow(tSkew)
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "rem-skew", Upload: 13, Download: 27, Metadata: mihomo.ConnectionMetadata{Host: "rem-skew.example.com", DestinationIP: "203.0.113.21"}},
					},
				})
				setNow(tReal)
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "rem-real", Upload: 111, Download: 222, Metadata: mihomo.ConnectionMetadata{Host: "rem-real.example.com", DestinationIP: "203.0.113.22"}},
					},
				})
				return commit()
			}

			col = collector.New(collector.Options{
				InstanceID:         "inst-replay",
				Writer:             hw,
				Realtime:           rtStore,
				Logger:             quietLogger(),
				Clock:              nowFn,
				MaxBufferEntries:   100,
				FlushMaxBufferSize: 10000,
			})

			// 种子一条待刷盘流量触发 FlushNow。
			col.ProcessSnapshot(&mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "seed-flush", Upload: 1, Download: 2, Metadata: mihomo.ConnectionMetadata{Host: "seed.example.com", DestinationIP: "203.0.113.20"}},
				},
			})
			out := col.FlushNow(ctx)
			if !out.TrafficOK {
				col.Stop(ctx)
				t.Fatalf("iter %d: FlushNow failed: %v", iter, out.TrafficErr)
			}

			// 无论 remaining 内部 map 迭代顺序如何，重放后趋势与 TodayDelta 都只能包含当前真实分钟 tReal(111/222)，
			// 绝不得重新引入未来点 tSkew，也不得因 tSkew 淘汰 tReal。
			trend := rtStore.MergeTrend("inst-replay", nil, 60, 1, tReal.UnixMilli(), 0)
			if len(trend) != 1 || trend[0].Time != "2026-12-19T11:50:00" || trend[0].Upload != 111 || trend[0].Download != 222 {
				col.Stop(ctx)
				t.Fatalf("iter %d (skew=%v): unordered flush replay corrupted trend: got %+v, want [11:50 111/222]", iter, skewOffset, trend)
			}
			up, down := rtStore.TodayDelta("inst-replay", tReal)
			if up != 111 || down != 222 {
				col.Stop(ctx)
				t.Fatalf("iter %d (skew=%v): TodayDelta=%d/%d, want 111/222", iter, skewOffset, up, down)
			}
			su, sd, sc := rtStore.SummaryDelta("inst-replay")
			if su != 124 || sd != 249 || sc != 2 {
				col.Stop(ctx)
				t.Fatalf("iter %d: SummaryDelta=%d/%d/%d, want 124/249/2", iter, su, sd, sc)
			}
			col.Stop(ctx)
		}
	})
}

func TestCollectorFlushReplayPreservesLiveMinuteShareAcrossSameAndDistinctKeys(t *testing.T) {
	ctx := context.Background()

	rollbacks := []struct {
		name     string
		rollback time.Duration
	}{
		{name: "short_10m_rollback", rollback: 10 * time.Minute},
		{name: "large_4h_rollback", rollback: 4 * time.Hour},
	}

	for _, rb := range rollbacks {
		t.Run("same_key_"+rb.name, func(t *testing.T) {
			var clockMu sync.Mutex
			tTarget := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
			tSeed := tTarget.Add(-rb.rollback - time.Minute)
			curNow := tSeed
			nowFn := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return curNow
			}
			setNow := func(ts time.Time) {
				clockMu.Lock()
				curNow = ts
				clockMu.Unlock()
			}

			rtStore := realtime.NewStore(180, quietLogger())
			rtStore.SetClock(nowFn)
			var col *collector.Collector
			hw := &hookCommitWriter{}
			hw.onCommit = func(commit func() error) error {
				// 1. 偏斜时钟 12:00 写入目标键 13/27。
				setNow(tTarget)
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{{
						ID:       "same-skew",
						Upload:   13,
						Download: 27,
						Metadata: mihomo.ConnectionMetadata{Host: "shared.example.com", DestinationIP: "203.0.113.30", SourceIP: "192.168.1.30"},
						Chains:   []string{"DIRECT"},
						Rule:     "MATCH",
					}},
				})
				// 2. 时钟回拨驱逐旧 12:00 桶（写入另一键 1/1 触发回拨清理）。
				setNow(tTarget.Add(-rb.rollback))
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{{
						ID:       "rollback-trigger",
						Upload:   1,
						Download: 1,
						Metadata: mihomo.ConnectionMetadata{Host: "trigger.example.com", DestinationIP: "203.0.113.31", SourceIP: "192.168.1.31"},
						Chains:   []string{"DIRECT"},
						Rule:     "MATCH",
					}},
				})
				// 3. 时钟自然走到 12:00，同一缓冲键到达真实流量 111/222（与旧 13/27 合并为 upd=124/249，但 12:00 现役份额仅为 111/222）。
				setNow(tTarget)
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{{
						ID:       "same-live",
						Upload:   111,
						Download: 222,
						Metadata: mihomo.ConnectionMetadata{Host: "shared.example.com", DestinationIP: "203.0.113.30", SourceIP: "192.168.1.30"},
						Chains:   []string{"DIRECT"},
						Rule:     "MATCH",
					}},
				})
				// 提交前校验：12:00 桶精确为 111/222。
				preTrend := rtStore.MergeTrend("inst-same", nil, 10, 1, tTarget.UnixMilli(), 0)
				var preUp, preDown int64
				for _, pt := range preTrend {
					if pt.Time == "2026-12-19T12:00:00" {
						preUp, preDown = pt.Upload, pt.Download
					}
				}
				if preUp != 111 || preDown != 222 {
					t.Errorf("before commit 12:00 bucket = %d/%d, want 111/222", preUp, preDown)
				}
				return commit()
			}

			col = collector.New(collector.Options{
				InstanceID:         "inst-same",
				Writer:             hw,
				Realtime:           rtStore,
				Logger:             quietLogger(),
				Clock:              nowFn,
				MaxBufferEntries:   100,
				FlushMaxBufferSize: 10000,
			})
			defer col.Stop(ctx)

			// 写入种子记录触发本次刷盘提交。
			col.ProcessSnapshot(&mihomo.ConnectionsData{
				Connections: []mihomo.Connection{{
					ID:       "seed-same",
					Upload:   2,
					Download: 3,
					Metadata: mihomo.ConnectionMetadata{Host: "seed.example.com", DestinationIP: "203.0.113.29", SourceIP: "192.168.1.29"},
					Chains:   []string{"DIRECT"},
					Rule:     "MATCH",
				}},
			})
			if out := col.FlushNow(ctx); !out.TrafficOK {
				t.Fatalf("FlushNow failed: %v", out.TrafficErr)
			}

			// 重放后 12:00 桶必须保持 111/222，绝不得把旧代 13/27 重新灌回变成 124/249。
			postTrend := rtStore.MergeTrend("inst-same", nil, 10, 1, tTarget.UnixMilli(), 0)
			var postUp, postDown int64
			for _, pt := range postTrend {
				if pt.Time == "2026-12-19T12:00:00" {
					postUp, postDown = pt.Upload, pt.Download
				}
			}
			if postUp != 111 || postDown != 222 {
				t.Fatalf("after flush replay 12:00 bucket = %d/%d, want 111/222 (trend=%+v)", postUp, postDown, postTrend)
			}
			// 非分钟维度的 summary 与域名累计仍保留完整未刷盘字节 13+1+111=125 / 27+1+222=250。
			if su, sd, sc := rtStore.SummaryDelta("inst-same"); su != 125 || sd != 250 || sc != 3 {
				t.Fatalf("SummaryDelta after replay = %d/%d/%d, want 125/250/3", su, sd, sc)
			}
		})

		t.Run("distinct_keys_old_evicted_not_resurrected_"+rb.name, func(t *testing.T) {
			var clockMu sync.Mutex
			tTarget := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
			tSeed := tTarget.Add(-rb.rollback - time.Minute)
			curNow := tSeed
			nowFn := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return curNow
			}
			setNow := func(ts time.Time) {
				clockMu.Lock()
				curNow = ts
				clockMu.Unlock()
			}

			rtStore := realtime.NewStore(180, quietLogger())
			rtStore.SetClock(nowFn)
			var col *collector.Collector
			hw := &hookCommitWriter{}
			hw.onCommit = func(commit func() error) error {
				setNow(tTarget)
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{{
						ID:       "distinct-old",
						Upload:   13,
						Download: 27,
						Metadata: mihomo.ConnectionMetadata{Host: "old-key.example.com", DestinationIP: "203.0.113.40", SourceIP: "192.168.1.40"},
						Chains:   []string{"DIRECT"},
						Rule:     "MATCH",
					}},
				})
				setNow(tTarget.Add(-rb.rollback))
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{{
						ID:       "distinct-rollback",
						Upload:   1,
						Download: 1,
						Metadata: mihomo.ConnectionMetadata{Host: "rb-key.example.com", DestinationIP: "203.0.113.41", SourceIP: "192.168.1.41"},
						Chains:   []string{"DIRECT"},
						Rule:     "MATCH",
					}},
				})
				setNow(tTarget)
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{{
						ID:       "distinct-live",
						Upload:   111,
						Download: 222,
						Metadata: mihomo.ConnectionMetadata{Host: "live-key.example.com", DestinationIP: "203.0.113.42", SourceIP: "192.168.1.42"},
						Chains:   []string{"DIRECT"},
						Rule:     "MATCH",
					}},
				})
				return commit()
			}

			col = collector.New(collector.Options{
				InstanceID:         "inst-distinct",
				Writer:             hw,
				Realtime:           rtStore,
				Logger:             quietLogger(),
				Clock:              nowFn,
				MaxBufferEntries:   100,
				FlushMaxBufferSize: 10000,
			})
			defer col.Stop(ctx)

			col.ProcessSnapshot(&mihomo.ConnectionsData{
				Connections: []mihomo.Connection{{
					ID:       "seed-distinct",
					Upload:   2,
					Download: 3,
					Metadata: mihomo.ConnectionMetadata{Host: "seed.example.com", DestinationIP: "203.0.113.39", SourceIP: "192.168.1.39"},
					Chains:   []string{"DIRECT"},
					Rule:     "MATCH",
				}},
			})
			if out := col.FlushNow(ctx); !out.TrafficOK {
				t.Fatalf("FlushNow failed: %v", out.TrafficErr)
			}

			postTrend := rtStore.MergeTrend("inst-distinct", nil, 10, 1, tTarget.UnixMilli(), 0)
			var postUp, postDown int64
			for _, pt := range postTrend {
				if pt.Time == "2026-12-19T12:00:00" {
					postUp, postDown = pt.Upload, pt.Download
				}
			}
			if postUp != 111 || postDown != 222 {
				t.Fatalf("after flush replay distinct old key resurrected into 12:00 bucket: got %d/%d, want 111/222", postUp, postDown)
			}
			if su, sd, sc := rtStore.SummaryDelta("inst-distinct"); su != 125 || sd != 250 || sc != 3 {
				t.Fatalf("SummaryDelta after distinct replay = %d/%d/%d, want 125/250/3", su, sd, sc)
			}
		})
	}

	t.Run("failed_flush_restore_and_subsequent_trim_preserve_live_share", func(t *testing.T) {
		var clockMu sync.Mutex
		tTarget := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
		curNow := tTarget.Add(-5 * time.Hour)
		nowFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}
		setNow := func(ts time.Time) {
			clockMu.Lock()
			curNow = ts
			clockMu.Unlock()
		}

		rtStore := realtime.NewStore(180, quietLogger())
		rtStore.SetClock(nowFn)
		hw := &hookCommitWriter{}
		failErr := errors.New("synthetic flush failure")
		hw.onCommit = func(commit func() error) error {
			return failErr
		}

		col := collector.New(collector.Options{
			InstanceID:         "inst-fail-restore",
			Writer:             hw,
			Realtime:           rtStore,
			Logger:             quietLogger(),
			Clock:              nowFn,
			MaxBufferEntries:   3,
			FlushMaxBufferSize: 10000,
		})
		defer col.Stop(ctx)

		// 同键先写偏斜 12:00(13/27)，再回拨驱逐，再正常走到 12:00 写 111/222。
		setNow(tTarget)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{{
				ID:       "f-skew",
				Upload:   13,
				Download: 27,
				Metadata: mihomo.ConnectionMetadata{Host: "restore.example.com", DestinationIP: "203.0.113.50", SourceIP: "192.168.1.50"},
				Chains:   []string{"DIRECT"},
				Rule:     "MATCH",
			}},
		})
		setNow(tTarget.Add(-4 * time.Hour))
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{{
				ID:       "f-rb",
				Upload:   1,
				Download: 1,
				Metadata: mihomo.ConnectionMetadata{Host: "rb.example.com", DestinationIP: "203.0.113.51", SourceIP: "192.168.1.51"},
				Chains:   []string{"DIRECT"},
				Rule:     "MATCH",
			}},
		})
		setNow(tTarget)
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{{
				ID:       "f-live",
				Upload:   111,
				Download: 222,
				Metadata: mihomo.ConnectionMetadata{Host: "restore.example.com", DestinationIP: "203.0.113.50", SourceIP: "192.168.1.50"},
				Chains:   []string{"DIRECT"},
				Rule:     "MATCH",
			}},
		})
		// 另一条稍晚 1 秒的 12:00 活跃键 50/60，确保单分钟裁剪按时间戳淘汰最早的 restore.example.com。
		setNow(tTarget.Add(time.Second))
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{{
				ID:       "f-other",
				Upload:   50,
				Download: 60,
				Metadata: mihomo.ConnectionMetadata{Host: "keep.example.com", DestinationIP: "203.0.113.52", SourceIP: "192.168.1.52"},
				Chains:   []string{"DIRECT"},
				Rule:     "MATCH",
			}},
		})

		// 刷盘失败并回滚恢复条目。
		if out := col.FlushNow(ctx); out.TrafficOK {
			t.Fatal("expected synthetic flush failure")
		}

		// 此时 08:00 已超出 180m 实时窗口被淘汰，12:00 桶应精确为 111+50=161 / 222+60=282。
		up, down := rtStore.TodayDelta("inst-fail-restore", tTarget)
		if up != 161 || down != 282 {
			t.Fatalf("after failed flush TodayDelta = %d/%d, want 161/282", up, down)
		}

		// 下一次刷盘成功提交时，若期间仅提交旧记录、或者继续在 12:00 重放，份额仍精确不变；
		// 这里再往 12:00 推入足够多的新键触发单分钟裁剪，淘汰最早的 restore.example.com（应只扣其 111/222 份额而非 124/249）。
		setNow(tTarget.Add(10 * time.Second))
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "f-cap-1", Upload: 7, Download: 8, Metadata: mihomo.ConnectionMetadata{Host: "cap1.example.com", DestinationIP: "203.0.113.53", SourceIP: "192.168.1.53"}, Chains: []string{"DIRECT"}, Rule: "MATCH"},
				{ID: "f-cap-2", Upload: 9, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "cap2.example.com", DestinationIP: "203.0.113.54", SourceIP: "192.168.1.54"}, Chains: []string{"DIRECT"}, Rule: "MATCH"},
			},
		})
		// 08:00 桶先被整分钟淘汰，随后 12:00 内剩余 4 键超过 cap=3 裁剪最旧键 restore.example.com；
		// 12:00 剩余应精确等于 keep(50/60) + cap1(7/8) + cap2(9/10) = 66/78（若误扣 124/249 会只剩 53/51）。
		trend := rtStore.MergeTrend("inst-fail-restore", nil, 10, 1, tTarget.UnixMilli(), 0)
		var gotUp, gotDown int64
		for _, pt := range trend {
			if pt.Time == "2026-12-19T12:00:00" {
				gotUp, gotDown = pt.Upload, pt.Download
			}
		}
		if gotUp != 66 || gotDown != 78 {
			t.Fatalf("after failed-flush restore + single-minute trim 12:00 bucket = %d/%d, want 66/78", gotUp, gotDown)
		}
	})

	t.Run("memory_hard_cap_evicted_bucket_not_resurrected_by_flush_replay", func(t *testing.T) {
		var clockMu sync.Mutex
		tRealStart := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
		curNow := tRealStart.Add(-time.Minute)
		nowFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}
		setNow := func(ts time.Time) {
			clockMu.Lock()
			curNow = ts
			clockMu.Unlock()
		}

		// 生产默认 180m / 240 桶硬上限：先在未校时前写入 181 个超前分钟桶，随后回拨并写入 70 个真实分钟，
		// 触碰 240 桶硬上限并由校时/容量保护清理掉全部未来桶；刷盘重放后仍只保留 70 个真实分钟，不复活被清桶。
		rtStore := realtime.NewStore(180, quietLogger())
		rtStore.SetClock(nowFn)
		var col *collector.Collector
		hw := &hookCommitWriter{}
		hw.onCommit = func(commit func() error) error {
			tSkewStart := tRealStart.Add(3 * time.Hour)
			for m := 0; m < 181; m++ {
				setNow(tSkewStart.Add(time.Duration(m) * time.Minute))
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{{
						ID:       fmt.Sprintf("cap-skew-%d", m),
						Upload:   1,
						Download: 2,
						Metadata: mihomo.ConnectionMetadata{
							Host:          fmt.Sprintf("skew-%d.example.com", m),
							DestinationIP: "203.0.113.60",
							SourceIP:      "192.168.1.60",
						},
						Chains: []string{"DIRECT"},
						Rule:   "MATCH",
					}},
				})
			}
			for m := 0; m < 70; m++ {
				setNow(tRealStart.Add(time.Duration(m) * time.Minute))
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{{
						ID:       fmt.Sprintf("cap-real-%d", m),
						Upload:   10,
						Download: 20,
						Metadata: mihomo.ConnectionMetadata{
							Host:          fmt.Sprintf("real-%d.example.com", m),
							DestinationIP: "203.0.113.61",
							SourceIP:      "192.168.1.61",
						},
						Chains: []string{"DIRECT"},
						Rule:   "MATCH",
					}},
				})
			}
			return commit()
		}

		col = collector.New(collector.Options{
			InstanceID:         "inst-mem-cap",
			Writer:             hw,
			Realtime:           rtStore,
			Logger:             quietLogger(),
			Clock:              nowFn,
			MaxBufferEntries:   500,
			FlushMaxBufferSize: 10000,
		})
		defer col.Stop(ctx)

		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{{
				ID:       "seed-cap",
				Upload:   1,
				Download: 1,
				Metadata: mihomo.ConnectionMetadata{Host: "seed.example.com", DestinationIP: "203.0.113.59", SourceIP: "192.168.1.59"},
				Chains:   []string{"DIRECT"},
				Rule:     "MATCH",
			}},
		})
		if out := col.FlushNow(ctx); !out.TrafficOK {
			t.Fatalf("FlushNow failed: %v", out.TrafficErr)
		}

		tEnd := tRealStart.Add(69 * time.Minute)
		up, down := rtStore.TodayDelta("inst-mem-cap", tEnd)
		if up != 70*10 || down != 70*20 {
			t.Fatalf("after hard-cap flush replay TodayDelta = %d/%d, want %d/%d", up, down, 70*10, 70*20)
		}
		if su, sd, sc := rtStore.SummaryDelta("inst-mem-cap"); su != 181*1+70*10 || sd != 181*2+70*20 || sc != 251 {
			t.Fatalf("after hard-cap flush replay SummaryDelta = %d/%d/%d, want %d/%d/251", su, sd, sc, 181*1+70*10, 181*2+70*20)
		}
	})
}

type fakeHubSub struct {
	mu      sync.Mutex
	closed  bool
	ch      chan mihomo.Snapshot
	dropped atomic.Int64
}

func newFakeHubSub() *fakeHubSub {
	return &fakeHubSub{ch: make(chan mihomo.Snapshot, 1)}
}

func (s *fakeHubSub) C() <-chan mihomo.Snapshot { return s.ch }
func (s *fakeHubSub) Dropped() int64            { return s.dropped.Load() }
func (s *fakeHubSub) Unsubscribe() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
	s.mu.Unlock()
}

// deliver 复制 mihomo.Subscription.deliver 的 1-slot 覆盖缓冲语义。
func (s *fakeHubSub) deliver(snap mihomo.Snapshot) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	select {
	case s.ch <- snap:
		return false
	default:
	}
	var overwritten bool
	select {
	case <-s.ch:
		overwritten = true
	default:
	}
	select {
	case s.ch <- snap:
	default:
	}
	if overwritten {
		s.dropped.Add(1)
	}
	return overwritten
}

func TestCollectorHubDroppedAbsenceFrameDoesNotReuseStartlessEvictedCounters(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC)

	waitDone := func(t *testing.T, ch <-chan struct{}, label string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s", label)
		}
	}

	t.Run("hub_overwrite_buffer_drops_absence_frame", func(t *testing.T) {
		rtStore := realtime.NewStore(60, quietLogger())
		sub := newFakeHubSub()
		col := collector.New(collector.Options{
			InstanceID:           "inst-hub-overwrite",
			Writer:               &hookCommitWriter{},
			Realtime:             rtStore,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return baseNow },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		frameDone := make(chan struct{}, 8)
		pauseGate := make(chan struct{})
		var releasePauseOnce sync.Once
		releasePause := func() { releasePauseOnce.Do(func() { close(pauseGate) }) }
		defer releasePause()
		pauseEntered := make(chan struct{}, 1)
		var callCount atomic.Int32
		col.SetSnapshotHooksForTest(
			func() {
				// 第 2 次进入消费（消费完第 1 帧后的下一次）时先停在屏障上，
				// 让假 Hub 在 1-slot 缓冲中用第 3 帧覆盖掉第 2 帧完整缺席快照。
				if callCount.Add(1) == 2 {
					select {
					case pauseEntered <- struct{}{}:
					default:
					}
					<-pauseGate
				}
			},
			func() {
				frameDone <- struct{}{}
			},
		)

		col.Start(sub)

		// Frame 1 (Session=1, Seq=1): cap=1 按同帧平手字典序逐出无 Start 的 conn-a (100/50/1)，保留 conn-z (10/10/1)。
		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-hub-overwrite",
			ReceivedAt:  baseNow,
			SessionID:   1,
			CompleteSeq: 1,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
					{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
				},
			},
		})
		waitDone(t, frameDone, "frame 1")
		if col.Status().CapacityEvictions != 1 {
			t.Fatalf("expected 1 eviction on frame 1, got %d", col.Status().CapacityEvictions)
		}

		// 投递一个触发屏障的空心跳并等待消费协程停在屏障上，确保下面连续两次投递发生真正的 1-slot 覆盖。
		sub.deliver(mihomo.Snapshot{
			InstanceID: "inst-hub-overwrite",
			ReceivedAt: baseNow.Add(500 * time.Millisecond),
			SessionID:  1,
			Data:       &mihomo.ConnectionsData{Memory: 512},
		})
		waitDone(t, pauseEntered, "pause barrier entered")

		// Frame 2 (Seq=2, conn-a 缺席) 落入 1-slot 缓冲，随后被 Frame 3 (Seq=3, conn-a 125/60 无 Start) 覆盖丢弃！
		if sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-hub-overwrite",
			ReceivedAt:  baseNow.Add(time.Second),
			SessionID:   1,
			CompleteSeq: 2,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
				},
			},
		}) {
			t.Fatal("frame 2 should occupy empty 1-slot channel")
		}
		if !sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-hub-overwrite",
			ReceivedAt:  baseNow.Add(2 * time.Second),
			SessionID:   1,
			CompleteSeq: 3,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 125, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
				},
			},
		}) {
			t.Fatal("frame 3 must overwrite unread frame 2 in 1-slot channel")
		}
		if sub.Dropped() != 1 {
			t.Fatalf("expected Dropped()==1, got %d", sub.Dropped())
		}

		// 放行屏障：消费协程依次结束心跳并消费 Frame 3 (Seq=3 != 1+1)。
		releasePause()
		waitDone(t, frameDone, "heartbeat")
		waitDone(t, frameDone, "frame 3")

		// 断档后身份不确定，conn-a 必须按保守基线建档（不减去旧 100/50 计入 25/10），合计保持 110/60/2 且 BaselinedConnections==1。
		if got := col.Status().BaselinedConnections; got != 1 {
			t.Fatalf("expected BaselinedConnections=1 after overwrite gap, got %d", got)
		}
		if su, sd, sc := rtStore.SummaryDelta("inst-hub-overwrite"); su != 110 || sd != 60 || sc != 2 {
			t.Fatalf("SummaryDelta after overwrite gap = %d/%d/%d, want conservative baseline 110/60/2", su, sd, sc)
		}

		// 随后连续 Frame 4 (Seq=4, conn-a 145/90) 必须从新基线精确累计差值 20/30 -> 130/90/2。
		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-hub-overwrite",
			ReceivedAt:  baseNow.Add(3 * time.Second),
			SessionID:   1,
			CompleteSeq: 4,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 145, Download: 90, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
				},
			},
		})
		waitDone(t, frameDone, "frame 4")
		if su, sd, sc := rtStore.SummaryDelta("inst-hub-overwrite"); su != 130 || sd != 90 || sc != 2 {
			t.Fatalf("SummaryDelta after continuous growth = %d/%d/%d, want 130/90/2", su, sd, sc)
		}
	})

	t.Run("hub_reconnect_session_change_and_resubscribe", func(t *testing.T) {
		rtStore := realtime.NewStore(60, quietLogger())
		sub := newFakeHubSub()
		col := collector.New(collector.Options{
			InstanceID:           "inst-hub-reconnect",
			Writer:               &hookCommitWriter{},
			Realtime:             rtStore,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return baseNow },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		frameDone := make(chan struct{}, 8)
		col.SetSnapshotHooksForTest(nil, func() { frameDone <- struct{}{} })
		col.Start(sub)

		// Session 1 Seq 1 逐出无 Start 的 conn-a (100/50)。
		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-hub-reconnect",
			ReceivedAt:  baseNow,
			SessionID:   1,
			CompleteSeq: 1,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
					{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
				},
			},
		})
		waitDone(t, frameDone, "session 1 frame 1")

		// Hub 重连进入 Session 2 Seq 1：即便 Dropped==0，会话切换代表可能漏帧，必须按保守基线建档。
		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-hub-reconnect",
			ReceivedAt:  baseNow.Add(5 * time.Second),
			SessionID:   2,
			CompleteSeq: 1,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 125, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
				},
			},
		})
		waitDone(t, frameDone, "session 2 frame 1")
		if got := col.Status().BaselinedConnections; got != 1 {
			t.Fatalf("expected BaselinedConnections=1 after session reconnect, got %d", got)
		}
		if su, sd, sc := rtStore.SummaryDelta("inst-hub-reconnect"); su != 110 || sd != 60 || sc != 2 {
			t.Fatalf("SummaryDelta after session reconnect = %d/%d/%d, want 110/60/2", su, sd, sc)
		}

		// 重连后在同一新会话内连续增长 (Session 2 Seq 2) 恢复精确算差。
		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-hub-reconnect",
			ReceivedAt:  baseNow.Add(6 * time.Second),
			SessionID:   2,
			CompleteSeq: 2,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 145, Download: 90, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
				},
			},
		})
		waitDone(t, frameDone, "session 2 frame 2")
		if su, sd, sc := rtStore.SummaryDelta("inst-hub-reconnect"); su != 130 || sd != 90 || sc != 2 {
			t.Fatalf("SummaryDelta after post-reconnect growth = %d/%d/%d, want 130/90/2", su, sd, sc)
		}
	})

	t.Run("resubscribe_after_prior_frames_uses_conservative_baseline", func(t *testing.T) {
		rtStore := realtime.NewStore(60, quietLogger())
		sub := newFakeHubSub()
		col := collector.New(collector.Options{
			InstanceID:           "inst-resub",
			Writer:               &hookCommitWriter{},
			Realtime:             rtStore,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return baseNow },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		frameDone := make(chan struct{}, 4)
		col.SetSnapshotHooksForTest(nil, func() { frameDone <- struct{}{} })

		// 先消费第 1 帧逐出无 Start 的 conn-a，随后挂载新订阅流。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-a", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
				{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
			},
		})
		col.Start(sub)
		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-resub",
			ReceivedAt:  baseNow.Add(time.Second),
			SessionID:   1,
			CompleteSeq: 1,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 125, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
				},
			},
		})
		waitDone(t, frameDone, "resubscribe frame 1")
		if got := col.Status().BaselinedConnections; got != 1 {
			t.Fatalf("expected BaselinedConnections=1 after resubscribe, got %d", got)
		}
		if su, sd, sc := rtStore.SummaryDelta("inst-resub"); su != 110 || sd != 60 || sc != 2 {
			t.Fatalf("SummaryDelta after resubscribe = %d/%d/%d, want 110/60/2", su, sd, sc)
		}
	})

	t.Run("overwritten_nil_heartbeat_preserves_continuity", func(t *testing.T) {
		rtStore := realtime.NewStore(60, quietLogger())
		sub := newFakeHubSub()
		col := collector.New(collector.Options{
			InstanceID:           "inst-hb-overwrite",
			Writer:               &hookCommitWriter{},
			Realtime:             rtStore,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return baseNow },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		frameDone := make(chan struct{}, 8)
		pauseGate := make(chan struct{})
		var releasePauseOnce sync.Once
		releasePause := func() { releasePauseOnce.Do(func() { close(pauseGate) }) }
		defer releasePause()
		pauseEntered := make(chan struct{}, 1)
		var callCount atomic.Int32
		col.SetSnapshotHooksForTest(
			func() {
				if callCount.Add(1) == 2 {
					select {
					case pauseEntered <- struct{}{}:
					default:
					}
					<-pauseGate
				}
			},
			func() { frameDone <- struct{}{} },
		)
		col.Start(sub)

		// Frame 1 (Seq=1) 逐出无 Start 的 conn-a (100/50)。
		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-hb-overwrite",
			ReceivedAt:  baseNow,
			SessionID:   1,
			CompleteSeq: 1,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
					{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
				},
			},
		})
		waitDone(t, frameDone, "frame 1")

		// 用一条心跳将消费协程停在屏障上，随后投递另一条 nil 心跳并立刻被完整 Frame 2 (Seq=2) 覆盖。
		sub.deliver(mihomo.Snapshot{
			InstanceID: "inst-hb-overwrite",
			ReceivedAt: baseNow.Add(200 * time.Millisecond),
			SessionID:  1,
			Data:       &mihomo.ConnectionsData{Memory: 256},
		})
		waitDone(t, pauseEntered, "pause barrier")

		sub.deliver(mihomo.Snapshot{
			InstanceID: "inst-hb-overwrite",
			ReceivedAt: baseNow.Add(400 * time.Millisecond),
			SessionID:  1,
			Data:       &mihomo.ConnectionsData{Memory: 512},
		})
		if !sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-hb-overwrite",
			ReceivedAt:  baseNow.Add(time.Second),
			SessionID:   1,
			CompleteSeq: 2,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 125, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
				},
			},
		}) {
			t.Fatal("expected frame 2 to overwrite unread nil heartbeat")
		}
		if sub.Dropped() != 1 {
			t.Fatalf("expected Dropped()==1 for overwritten heartbeat, got %d", sub.Dropped())
		}

		releasePause()
		waitDone(t, frameDone, "barrier heartbeat")
		waitDone(t, frameDone, "frame 2")

		// 被覆盖的只是 nil 心跳，生产完整帧序号 1->2 连续，应精确计入差值 25/10（合计 135/70/2，零误基线）。
		if got := col.Status().BaselinedConnections; got != 0 {
			t.Fatalf("expected BaselinedConnections=0 when only nil heartbeat was overwritten, got %d", got)
		}
		if su, sd, sc := rtStore.SummaryDelta("inst-hb-overwrite"); su != 135 || sd != 70 || sc != 2 {
			t.Fatalf("SummaryDelta after overwritten nil heartbeat = %d/%d/%d, want 135/70/2", su, sd, sc)
		}
	})

	t.Run("known_start_survives_hub_drop_and_reconnect", func(t *testing.T) {
		rtStore := realtime.NewStore(60, quietLogger())
		sub := newFakeHubSub()
		col := collector.New(collector.Options{
			InstanceID:           "inst-start-gap",
			Writer:               &hookCommitWriter{},
			Realtime:             rtStore,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return baseNow },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		frameDone := make(chan struct{}, 4)
		col.SetSnapshotHooksForTest(nil, func() { frameDone <- struct{}{} })
		col.Start(sub)

		startStr := baseNow.Add(time.Second).Format(time.RFC3339Nano)
		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-start-gap",
			ReceivedAt:  baseNow,
			SessionID:   1,
			CompleteSeq: 1,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Start: startStr, Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
					{ID: "conn-z", Start: startStr, Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
				},
			},
		})
		waitDone(t, frameDone, "frame 1")

		// 跨重连 + 缺帧（Session 2 Seq 5），但 Start 相同：仍按已知同一连接精确算差 25/10 -> 135/70/2。
		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-start-gap",
			ReceivedAt:  baseNow.Add(5 * time.Second),
			SessionID:   2,
			CompleteSeq: 5,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Start: startStr, Upload: 125, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
				},
			},
		})
		waitDone(t, frameDone, "frame 2")
		if got := col.Status().BaselinedConnections; got != 0 {
			t.Fatalf("expected BaselinedConnections=0 for matching Start across gap, got %d", got)
		}
		if su, sd, sc := rtStore.SummaryDelta("inst-start-gap"); su != 135 || sd != 70 || sc != 2 {
			t.Fatalf("SummaryDelta for matching Start across gap = %d/%d/%d, want 135/70/2", su, sd, sc)
		}
	})

	t.Run("explicit_observed_absence_still_counts_as_new_connection", func(t *testing.T) {
		rtStore := realtime.NewStore(60, quietLogger())
		sub := newFakeHubSub()
		col := collector.New(collector.Options{
			InstanceID:           "inst-explicit-absence",
			Writer:               &hookCommitWriter{},
			Realtime:             rtStore,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return baseNow },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		frameDone := make(chan struct{}, 6)
		col.SetSnapshotHooksForTest(nil, func() { frameDone <- struct{}{} })
		col.Start(sub)

		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-explicit-absence",
			ReceivedAt:  baseNow,
			SessionID:   1,
			CompleteSeq: 1,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
					{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
				},
			},
		})
		waitDone(t, frameDone, "frame 1")

		// 明确消费到不含 conn-a 的完整帧 Seq=2。
		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-explicit-absence",
			ReceivedAt:  baseNow.Add(time.Second),
			SessionID:   1,
			CompleteSeq: 2,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
				},
			},
		})
		waitDone(t, frameDone, "frame 2")

		// Seq=3 同名无 Start conn-a 重现：已明确观测缺席，必须按全新连接计入 125/60/1 -> 合计 235/120/3。
		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-explicit-absence",
			ReceivedAt:  baseNow.Add(2 * time.Second),
			SessionID:   1,
			CompleteSeq: 3,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 125, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
				},
			},
		})
		waitDone(t, frameDone, "frame 3")
		if got := col.Status().BaselinedConnections; got != 0 {
			t.Fatalf("expected BaselinedConnections=0 after explicit observed absence, got %d", got)
		}
		if su, sd, sc := rtStore.SummaryDelta("inst-explicit-absence"); su != 235 || sd != 120 || sc != 3 {
			t.Fatalf("SummaryDelta after explicit absence = %d/%d/%d, want 235/120/3", su, sd, sc)
		}
	})

	t.Run("missing_producer_metadata_always_conservatively_rebaselines", func(t *testing.T) {
		rtStore := realtime.NewStore(60, quietLogger())
		sub := newFakeHubSub()
		col := collector.New(collector.Options{
			InstanceID:           "inst-no-seq-meta",
			Writer:               &hookCommitWriter{},
			Realtime:             rtStore,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return baseNow },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		frameDone := make(chan struct{}, 6)
		col.SetSnapshotHooksForTest(nil, func() { frameDone <- struct{}{} })
		col.Start(sub)

		// 无生产者序号元数据（SessionID/CompleteSeq 均为 0），即使 sub.Dropped()==0 也不能猜测连续性：
		// Frame 1 逐出无 Start 的 conn-a (100/50)，Frame 2 紧随其后但缺元数据，必须走保守重基线。
		sub.deliver(mihomo.Snapshot{
			InstanceID: "inst-no-seq-meta",
			ReceivedAt: baseNow,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
					{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
				},
			},
		})
		waitDone(t, frameDone, "frame 1")

		sub.deliver(mihomo.Snapshot{
			InstanceID: "inst-no-seq-meta",
			ReceivedAt: baseNow.Add(time.Second),
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 125, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
				},
			},
		})
		waitDone(t, frameDone, "frame 2")

		if sub.Dropped() != 0 {
			t.Fatalf("expected Dropped()==0 in zero-drop no-metadata case, got %d", sub.Dropped())
		}
		if got := col.Status().BaselinedConnections; got != 1 {
			t.Fatalf("expected BaselinedConnections=1 when producer seq metadata missing (even with Dropped==0), got %d", got)
		}
		if su, sd, sc := rtStore.SummaryDelta("inst-no-seq-meta"); su != 110 || sd != 60 || sc != 2 {
			t.Fatalf("SummaryDelta without producer metadata = %d/%d/%d, want conservative baseline 110/60/2", su, sd, sc)
		}
	})

	t.Run("missing_metadata_to_sequenced_recovery_does_not_reuse_evicted_counters", func(t *testing.T) {
		rtStore := realtime.NewStore(60, quietLogger())
		sub := newFakeHubSub()
		col := collector.New(collector.Options{
			InstanceID:           "inst-meta-recover",
			Writer:               &hookCommitWriter{},
			Realtime:             rtStore,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return baseNow },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		frameDone := make(chan struct{}, 6)
		col.SetSnapshotHooksForTest(nil, func() { frameDone <- struct{}{} })
		col.Start(sub)

		// Frame 1 无生产者元数据：逐出无 Start 的 conn-a (100/50)，保留 conn-z (10/10) -> 110/60/2。
		sub.deliver(mihomo.Snapshot{
			InstanceID: "inst-meta-recover",
			ReceivedAt: baseNow,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
					{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
				},
			},
		})
		waitDone(t, frameDone, "unsequenced frame 1")

		// Frame 2 恢复携带生产者序号 (Session=1, Seq=1)：从无序号帧切回有序号帧不可凭本地顺序视作连续，必须保守重基线。
		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-meta-recover",
			ReceivedAt:  baseNow.Add(time.Second),
			SessionID:   1,
			CompleteSeq: 1,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 125, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
				},
			},
		})
		waitDone(t, frameDone, "sequenced frame 2")

		if got := col.Status().BaselinedConnections; got != 1 {
			t.Fatalf("expected BaselinedConnections=1 on unsequenced->sequenced transition, got %d", got)
		}
		if su, sd, sc := rtStore.SummaryDelta("inst-meta-recover"); su != 110 || sd != 60 || sc != 2 {
			t.Fatalf("SummaryDelta on unsequenced->sequenced transition = %d/%d/%d, want 110/60/2", su, sd, sc)
		}

		// Frame 3 (Session=1, Seq=2)：连续有序号帧继续增长 20/30 -> 130/90/2。
		sub.deliver(mihomo.Snapshot{
			InstanceID:  "inst-meta-recover",
			ReceivedAt:  baseNow.Add(2 * time.Second),
			SessionID:   1,
			CompleteSeq: 2,
			Data: &mihomo.ConnectionsData{
				Connections: []mihomo.Connection{
					{ID: "conn-a", Upload: 145, Download: 90, Metadata: mihomo.ConnectionMetadata{Host: "x.example.com", DestinationIP: "192.0.2.1"}},
				},
			},
		})
		waitDone(t, frameDone, "sequenced frame 3")
		if su, sd, sc := rtStore.SummaryDelta("inst-meta-recover"); su != 130 || sd != 90 || sc != 2 {
			t.Fatalf("SummaryDelta after continuous sequenced growth = %d/%d/%d, want 130/90/2", su, sd, sc)
		}
	})

	t.Run("gap_rebaseline_preserves_never_counted_and_already_counted_semantics", func(t *testing.T) {
		t.Run("never_counted_evicted_connection_counts_on_first_confirmed_delta", func(t *testing.T) {
			rtStore := realtime.NewStore(60, quietLogger())
			sub := newFakeHubSub()
			col := collector.New(collector.Options{
				InstanceID:           "inst-gap-uncounted",
				Writer:               &hookCommitWriter{},
				Realtime:             rtStore,
				Logger:               quietLogger(),
				Clock:                func() time.Time { return baseNow },
				MaxActiveConnections: 1,
			})
			defer col.Stop(ctx)

			frameDone := make(chan struct{}, 8)
			pauseGate := make(chan struct{})
			var releasePauseOnce sync.Once
			releasePause := func() { releasePauseOnce.Do(func() { close(pauseGate) }) }
			defer releasePause()
			pauseEntered := make(chan struct{}, 1)
			var callCount atomic.Int32
			col.SetSnapshotHooksForTest(
				func() {
					if callCount.Add(1) == 2 {
						select {
						case pauseEntered <- struct{}{}:
						default:
						}
						<-pauseGate
					}
				},
				func() { frameDone <- struct{}{} },
			)
			col.Start(sub)

			// Frame 1 (Seq=1): conn-a 为 0/0（counted=false）且因活跃度低于 conn-z(10/10, counted=true) 被逐出。
			sub.deliver(mihomo.Snapshot{
				InstanceID:  "inst-gap-uncounted",
				ReceivedAt:  baseNow,
				SessionID:   1,
				CompleteSeq: 1,
				Data: &mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-a", Upload: 0, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "idle.example.com", DestinationIP: "192.0.2.1"}},
						{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
					},
				},
			})
			waitDone(t, frameDone, "frame 1")
			if su, sd, sc := rtStore.SummaryDelta("inst-gap-uncounted"); su != 10 || sd != 10 || sc != 1 {
				t.Fatalf("after frame 1 SummaryDelta = %d/%d/%d, want 10/10/1", su, sd, sc)
			}

			// 屏障暂停后让 Frame 3 (Seq=3) 覆盖 Frame 2 (Seq=2)，制造真实 Hub 缺帧。
			sub.deliver(mihomo.Snapshot{
				InstanceID: "inst-gap-uncounted",
				ReceivedAt: baseNow.Add(500 * time.Millisecond),
				SessionID:  1,
				Data:       &mihomo.ConnectionsData{Memory: 256},
			})
			waitDone(t, pauseEntered, "pause barrier")

			sub.deliver(mihomo.Snapshot{
				InstanceID:  "inst-gap-uncounted",
				ReceivedAt:  baseNow.Add(time.Second),
				SessionID:   1,
				CompleteSeq: 2,
				Data: &mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
					},
				},
			})
			if !sub.deliver(mihomo.Snapshot{
				InstanceID:  "inst-gap-uncounted",
				ReceivedAt:  baseNow.Add(2 * time.Second),
				SessionID:   1,
				CompleteSeq: 3,
				Data: &mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-a", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "idle.example.com", DestinationIP: "192.0.2.1"}},
					},
				},
			}) {
				t.Fatal("expected frame 3 to overwrite unread frame 2")
			}
			releasePause()
			waitDone(t, frameDone, "barrier heartbeat")
			waitDone(t, frameDone, "frame 3")

			// 缺帧重现 100/50 只建字节基线（绝不把 100/50 全量累计），仍为 10/10/1。
			if got := col.Status().BaselinedConnections; got != 1 {
				t.Fatalf("expected BaselinedConnections=1 after gap rebaseline, got %d", got)
			}
			if su, sd, sc := rtStore.SummaryDelta("inst-gap-uncounted"); su != 10 || sd != 10 || sc != 1 {
				t.Fatalf("after frame 3 gap rebaseline SummaryDelta = %d/%d/%d, want 10/10/1", su, sd, sc)
			}

			// Frame 4 (Seq=4): 出现可确认增量 20/10（120/60），因前次明确未计数，必须补计 1 次连接 -> 30/20/2。
			sub.deliver(mihomo.Snapshot{
				InstanceID:  "inst-gap-uncounted",
				ReceivedAt:  baseNow.Add(3 * time.Second),
				SessionID:   1,
				CompleteSeq: 4,
				Data: &mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-a", Upload: 120, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "idle.example.com", DestinationIP: "192.0.2.1"}},
					},
				},
			})
			waitDone(t, frameDone, "frame 4")
			if su, sd, sc := rtStore.SummaryDelta("inst-gap-uncounted"); su != 30 || sd != 20 || sc != 2 {
				t.Fatalf("after first confirmed delta SummaryDelta = %d/%d/%d, want 30/20/2", su, sd, sc)
			}
		})

		t.Run("already_counted_evicted_connection_does_not_double_count", func(t *testing.T) {
			rtStore := realtime.NewStore(60, quietLogger())
			sub := newFakeHubSub()
			col := collector.New(collector.Options{
				InstanceID:           "inst-gap-counted",
				Writer:               &hookCommitWriter{},
				Realtime:             rtStore,
				Logger:               quietLogger(),
				Clock:                func() time.Time { return baseNow },
				MaxActiveConnections: 1,
			})
			defer col.Stop(ctx)

			frameDone := make(chan struct{}, 8)
			col.SetSnapshotHooksForTest(nil, func() { frameDone <- struct{}{} })
			col.Start(sub)

			// Frame 1 (Seq=1): conn-a (100/50, counted=true) 被逐出，conn-z (10/10, counted=true) 保留 -> 110/60/2。
			sub.deliver(mihomo.Snapshot{
				InstanceID:  "inst-gap-counted",
				ReceivedAt:  baseNow,
				SessionID:   1,
				CompleteSeq: 1,
				Data: &mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-a", Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "counted.example.com", DestinationIP: "192.0.2.1"}},
						{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
					},
				},
			})
			waitDone(t, frameDone, "frame 1")

			// Seq=3 跳过 Seq=2 -> 保守重基线，前次已计过保持 counted=true。
			sub.deliver(mihomo.Snapshot{
				InstanceID:  "inst-gap-counted",
				ReceivedAt:  baseNow.Add(2 * time.Second),
				SessionID:   1,
				CompleteSeq: 3,
				Data: &mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-a", Upload: 125, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "counted.example.com", DestinationIP: "192.0.2.1"}},
					},
				},
			})
			waitDone(t, frameDone, "frame 3")

			// Seq=4 增长 20/30 -> 不得重复计连接数，应为 130/90/2。
			sub.deliver(mihomo.Snapshot{
				InstanceID:  "inst-gap-counted",
				ReceivedAt:  baseNow.Add(3 * time.Second),
				SessionID:   1,
				CompleteSeq: 4,
				Data: &mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-a", Upload: 145, Download: 90, Metadata: mihomo.ConnectionMetadata{Host: "counted.example.com", DestinationIP: "192.0.2.1"}},
					},
				},
			})
			waitDone(t, frameDone, "frame 4")
			if su, sd, sc := rtStore.SummaryDelta("inst-gap-counted"); su != 130 || sd != 90 || sc != 2 {
				t.Fatalf("after growth of already-counted evicted conn SummaryDelta = %d/%d/%d, want 130/90/2", su, sd, sc)
			}
		})

		t.Run("already_counted_evicted_connection_reappearing_at_zero_does_not_double_count", func(t *testing.T) {
			rtStore := realtime.NewStore(60, quietLogger())
			sub := newFakeHubSub()
			col := collector.New(collector.Options{
				InstanceID:           "inst-gap-counted-zero",
				Writer:               &hookCommitWriter{},
				Realtime:             rtStore,
				Logger:               quietLogger(),
				Clock:                func() time.Time { return baseNow },
				MaxActiveConnections: 1,
			})
			defer col.Stop(ctx)

			frameDone := make(chan struct{}, 8)
			col.SetSnapshotHooksForTest(nil, func() { frameDone <- struct{}{} })
			col.Start(sub)

			// Frame 1 (Seq=1): conn-a (100/0, counted=true) 被逐出，conn-z (10/10, counted=true) 保留 -> 110/10/2。
			sub.deliver(mihomo.Snapshot{
				InstanceID:  "inst-gap-counted-zero",
				ReceivedAt:  baseNow,
				SessionID:   1,
				CompleteSeq: 1,
				Data: &mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-a", Upload: 100, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "zero-reappear.example.com", DestinationIP: "192.0.2.1"}},
						{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
					},
				},
			})
			waitDone(t, frameDone, "frame 1")

			// Frame 3 (Seq=3 缺帧): conn-a 以 0/0 重现（无双向回退或新 Start 证据），仅建 0/0 基线并保留 counted=true。
			sub.deliver(mihomo.Snapshot{
				InstanceID:  "inst-gap-counted-zero",
				ReceivedAt:  baseNow.Add(2 * time.Second),
				SessionID:   1,
				CompleteSeq: 3,
				Data: &mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-a", Upload: 0, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "zero-reappear.example.com", DestinationIP: "192.0.2.1"}},
					},
				},
			})
			waitDone(t, frameDone, "frame 3")

			if got := col.Status().BaselinedConnections; got != 1 {
				t.Fatalf("expected BaselinedConnections=1 after gap 0/0 rebaseline, got %d", got)
			}

			// Frame 4 (Seq=4): conn-a 上行确认增量 20/0 -> 保持前次已计数状态不重计，应为 130/10/2。
			sub.deliver(mihomo.Snapshot{
				InstanceID:  "inst-gap-counted-zero",
				ReceivedAt:  baseNow.Add(3 * time.Second),
				SessionID:   1,
				CompleteSeq: 4,
				Data: &mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-a", Upload: 20, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "zero-reappear.example.com", DestinationIP: "192.0.2.1"}},
					},
				},
			})
			waitDone(t, frameDone, "frame 4")
			if su, sd, sc := rtStore.SummaryDelta("inst-gap-counted-zero"); su != 130 || sd != 10 || sc != 2 {
				t.Fatalf("after 0/0 gap rebaseline + 20/0 growth SummaryDelta = %d/%d/%d, want 130/10/2", su, sd, sc)
			}
		})

		t.Run("dual_reset_after_gap_restarts_connection_count_matrix", func(t *testing.T) {
			cases := []struct {
				name           string
				evictUp        int64
				evictDown      int64
				reappearUp     int64
				reappearDown   int64
				nextUp         int64
				nextDown       int64
				wantMidUp      int64
				wantMidDown    int64
				wantMidConns   int64
				wantFinalUp    int64
				wantFinalDown  int64
				wantFinalConns int64
			}{
				{
					name:           "dual_reset_to_zero_then_confirmed_delta",
					evictUp:        100,
					evictDown:      50,
					reappearUp:     0,
					reappearDown:   0,
					nextUp:         20,
					nextDown:       10,
					wantMidUp:      110,
					wantMidDown:    60,
					wantMidConns:   2,
					wantFinalUp:    130,
					wantFinalDown:  70,
					wantFinalConns: 3,
				},
				{
					name:           "dual_reset_to_nonzero_ambiguous_frame_excludes_raw_bytes",
					evictUp:        100,
					evictDown:      50,
					reappearUp:     10,
					reappearDown:   5,
					nextUp:         30,
					nextDown:       15,
					wantMidUp:      110,
					wantMidDown:    60,
					wantMidConns:   2,
					wantFinalUp:    130,
					wantFinalDown:  70,
					wantFinalConns: 3,
				},
				{
					name:           "dual_reset_without_subsequent_growth_does_not_count",
					evictUp:        100,
					evictDown:      50,
					reappearUp:     0,
					reappearDown:   0,
					nextUp:         0,
					nextDown:       0,
					wantMidUp:      110,
					wantMidDown:    60,
					wantMidConns:   2,
					wantFinalUp:    110,
					wantFinalDown:  60,
					wantFinalConns: 2,
				},
				{
					name:           "single_dir_reset_when_other_dir_unchanged_keeps_counted",
					evictUp:        100,
					evictDown:      50,
					reappearUp:     0,
					reappearDown:   50,
					nextUp:         20,
					nextDown:       60,
					wantMidUp:      110,
					wantMidDown:    60,
					wantMidConns:   2,
					wantFinalUp:    130,
					wantFinalDown:  70,
					wantFinalConns: 2,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					instID := "inst-dual-" + tc.name
					rtStore := realtime.NewStore(60, quietLogger())
					sub := newFakeHubSub()
					col := collector.New(collector.Options{
						InstanceID:           instID,
						Writer:               &hookCommitWriter{},
						Realtime:             rtStore,
						Logger:               quietLogger(),
						Clock:                func() time.Time { return baseNow },
						MaxActiveConnections: 1,
					})
					defer col.Stop(ctx)

					frameDone := make(chan struct{}, 8)
					col.SetSnapshotHooksForTest(nil, func() { frameDone <- struct{}{} })
					col.Start(sub)

					// Frame 1 (Seq=1): conn-a 被逐出，conn-z (10/10) 保留。
					sub.deliver(mihomo.Snapshot{
						InstanceID:  instID,
						ReceivedAt:  baseNow,
						SessionID:   1,
						CompleteSeq: 1,
						Data: &mihomo.ConnectionsData{
							Connections: []mihomo.Connection{
								{ID: "conn-a", Upload: tc.evictUp, Download: tc.evictDown, Metadata: mihomo.ConnectionMetadata{Host: "dual.example.com", DestinationIP: "192.0.2.1"}},
								{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
							},
						},
					})
					waitDone(t, frameDone, "frame 1")

					// Frame 3 (Seq=3 缺帧): conn-a 重现，不计入有歧义帧自身字节，并按双/单向回退判定新计数周期。
					sub.deliver(mihomo.Snapshot{
						InstanceID:  instID,
						ReceivedAt:  baseNow.Add(2 * time.Second),
						SessionID:   1,
						CompleteSeq: 3,
						Data: &mihomo.ConnectionsData{
							Connections: []mihomo.Connection{
								{ID: "conn-a", Upload: tc.reappearUp, Download: tc.reappearDown, Metadata: mihomo.ConnectionMetadata{Host: "dual.example.com", DestinationIP: "192.0.2.1"}},
							},
						},
					})
					waitDone(t, frameDone, "frame 3")

					if su, sd, sc := rtStore.SummaryDelta(instID); su != tc.wantMidUp || sd != tc.wantMidDown || sc != tc.wantMidConns {
						t.Fatalf("after gap rebaseline SummaryDelta = %d/%d/%d, want %d/%d/%d",
							su, sd, sc, tc.wantMidUp, tc.wantMidDown, tc.wantMidConns)
					}

					// Frame 4 (Seq=4): 连续确认帧。
					sub.deliver(mihomo.Snapshot{
						InstanceID:  instID,
						ReceivedAt:  baseNow.Add(3 * time.Second),
						SessionID:   1,
						CompleteSeq: 4,
						Data: &mihomo.ConnectionsData{
							Connections: []mihomo.Connection{
								{ID: "conn-a", Upload: tc.nextUp, Download: tc.nextDown, Metadata: mihomo.ConnectionMetadata{Host: "dual.example.com", DestinationIP: "192.0.2.1"}},
							},
						},
					})
					waitDone(t, frameDone, "frame 4")

					if su, sd, sc := rtStore.SummaryDelta(instID); su != tc.wantFinalUp || sd != tc.wantFinalDown || sc != tc.wantFinalConns {
						t.Fatalf("after confirmed delta SummaryDelta = %d/%d/%d, want %d/%d/%d",
							su, sd, sc, tc.wantFinalUp, tc.wantFinalDown, tc.wantFinalConns)
					}
				})
			}
		})

		t.Run("ambiguous_reentry_with_added_old_start_preserves_evicted_counted_evidence", func(t *testing.T) {
			oldStart := baseNow.Add(-5 * time.Minute).Format(time.RFC3339Nano)
			cases := []struct {
				name           string
				evictUp        int64
				evictDown      int64
				reappearUp     int64
				reappearDown   int64
				nextUp         int64
				nextDown       int64
				wantFinalUp    int64
				wantFinalDown  int64
				wantFinalConns int64
			}{
				{
					// 前次明确未计数（0/0, counted=false），下一帧补出早于启动时刻的旧 Start 且已有流量 50/0：
					// 逐出计数证据优先于启动前推断，不得被 preexisting 覆盖为 counted=true，首个确认增量必须补计 1 次。
					name:           "uncounted_evicted_plus_old_start_nonzero",
					evictUp:        0,
					evictDown:      0,
					reappearUp:     50,
					reappearDown:   0,
					nextUp:         70,
					nextDown:       0,
					wantFinalUp:    30,
					wantFinalDown:  10,
					wantFinalConns: 2,
				},
				{
					// 前次已计数（100/0, counted=true），下一帧补出早于启动时刻的旧 Start 且单向归零 0/0：
					// 逐出计数证据优先于启动前推断，不得被 preexisting 覆盖为 counted=false 造成重复计数。
					name:           "counted_single_dir_evicted_plus_old_start_zero",
					evictUp:        100,
					evictDown:      0,
					reappearUp:     0,
					reappearDown:   0,
					nextUp:         20,
					nextDown:       0,
					wantFinalUp:    130,
					wantFinalDown:  10,
					wantFinalConns: 2,
				},
				{
					// 前次双方向均已计数（100/50, counted=true），下一帧补出旧 Start 且双方向同时归零 0/0：
					// 双向回退开启新计数周期，首个确认增量补计 1 次。
					name:           "counted_dual_dir_evicted_plus_old_start_dual_reset",
					evictUp:        100,
					evictDown:      50,
					reappearUp:     0,
					reappearDown:   0,
					nextUp:         20,
					nextDown:       10,
					wantFinalUp:    130,
					wantFinalDown:  70,
					wantFinalConns: 3,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					instID := "inst-oldstart-" + tc.name
					rtStore := realtime.NewStore(60, quietLogger())
					sub := newFakeHubSub()
					col := collector.New(collector.Options{
						InstanceID:           instID,
						Writer:               &hookCommitWriter{},
						Realtime:             rtStore,
						Logger:               quietLogger(),
						Clock:                func() time.Time { return baseNow },
						MaxActiveConnections: 1,
					})
					defer col.Stop(ctx)

					frameDone := make(chan struct{}, 8)
					col.SetSnapshotHooksForTest(nil, func() { frameDone <- struct{}{} })
					col.Start(sub)

					// Frame 1 (Seq=1): 无 Start 的 conn-a 被逐出，conn-z (10/10) 保留。
					sub.deliver(mihomo.Snapshot{
						InstanceID:  instID,
						ReceivedAt:  baseNow,
						SessionID:   1,
						CompleteSeq: 1,
						Data: &mihomo.ConnectionsData{
							Connections: []mihomo.Connection{
								{ID: "conn-a", Upload: tc.evictUp, Download: tc.evictDown, Metadata: mihomo.ConnectionMetadata{Host: "oldstart.example.com", DestinationIP: "192.0.2.1"}},
								{ID: "conn-z", Upload: 10, Download: 10, Metadata: mihomo.ConnectionMetadata{Host: "stay.example.com", DestinationIP: "192.0.2.2"}},
							},
						},
					})
					waitDone(t, frameDone, "frame 1")

					// Frame 2 (Seq=2): 紧邻下一帧，仅新样本补出早于启动时刻的 oldStart -> 同时触发 evictedAmbiguous 与 preexisting。
					sub.deliver(mihomo.Snapshot{
						InstanceID:  instID,
						ReceivedAt:  baseNow.Add(time.Second),
						SessionID:   1,
						CompleteSeq: 2,
						Data: &mihomo.ConnectionsData{
							Connections: []mihomo.Connection{
								{ID: "conn-a", Start: oldStart, Upload: tc.reappearUp, Download: tc.reappearDown, Metadata: mihomo.ConnectionMetadata{Host: "oldstart.example.com", DestinationIP: "192.0.2.1"}},
							},
						},
					})
					waitDone(t, frameDone, "frame 2")

					// Frame 3 (Seq=3): 首个确认增量帧。
					sub.deliver(mihomo.Snapshot{
						InstanceID:  instID,
						ReceivedAt:  baseNow.Add(2 * time.Second),
						SessionID:   1,
						CompleteSeq: 3,
						Data: &mihomo.ConnectionsData{
							Connections: []mihomo.Connection{
								{ID: "conn-a", Start: oldStart, Upload: tc.nextUp, Download: tc.nextDown, Metadata: mihomo.ConnectionMetadata{Host: "oldstart.example.com", DestinationIP: "192.0.2.1"}},
							},
						},
					})
					waitDone(t, frameDone, "frame 3")

					if su, sd, sc := rtStore.SummaryDelta(instID); su != tc.wantFinalUp || sd != tc.wantFinalDown || sc != tc.wantFinalConns {
						t.Fatalf("after old-start ambiguous reentry + delta SummaryDelta = %d/%d/%d, want %d/%d/%d",
							su, sd, sc, tc.wantFinalUp, tc.wantFinalDown, tc.wantFinalConns)
					}
				})
			}
		})
	})
}

func TestCollectorOverflowPrioritizesRememberedDifferentStartIdentity(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	seedOverflow := func(t *testing.T, instID string) (*collector.Collector, *realtime.Store) {
		t.Helper()
		rtStore := realtime.NewStore(60, quietLogger())
		col := collector.New(collector.Options{
			InstanceID:           instID,
			Writer:               &hookCommitWriter{},
			Realtime:             rtStore,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return baseNow },
			MaxActiveConnections: 1,
		})
		t.Cleanup(func() { col.Stop(ctx) })

		// Frame 1 (cap=1, 3 条连接):
		// 按确定性淘汰序，conn-a (12:00:10) 超出有界驱逐记忆被遗忘（触发 overflowDegraded, overflowMaxStart=12:00:10），
		// conn-b (12:00:20) 留存在有界驱逐记忆中，conn-c (12:00:30) 留在活跃表。初始合计 300/0/3。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-a", Start: baseNow.Add(10 * time.Second).Format(time.RFC3339Nano), Upload: 100, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "192.0.2.1"}},
				{ID: "conn-b", Start: baseNow.Add(20 * time.Second).Format(time.RFC3339Nano), Upload: 100, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "192.0.2.2"}},
				{ID: "conn-c", Start: baseNow.Add(30 * time.Second).Format(time.RFC3339Nano), Upload: 100, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "c.example.com", DestinationIP: "192.0.2.3"}},
			},
		})
		if st := col.Status(); !st.OverflowDegraded {
			t.Fatalf("expected OverflowDegraded=true after seeding 3 conns with cap=1, got %+v", st)
		}
		if su, sd, sc := rtStore.SummaryDelta(instID); su != 300 || sd != 0 || sc != 3 {
			t.Fatalf("seed SummaryDelta = %d/%d/%d, want 300/0/3", su, sd, sc)
		}
		return col, rtStore
	}

	t.Run("remembered_different_start_counts_even_when_earlier_than_overflow_high_watermark", func(t *testing.T) {
		col, rtStore := seedOverflow(t, "inst-ov-diff-start")
		// 模拟校时回拨后，有界记忆中的 conn-b 以与旧值（12:00:20）不同的可信 Start（12:00:05 >= startedAtMS，
		// 但 <= overflowMaxStart=12:00:10）作为新连接重入并携带 40 字节：身份已确证为新连接，必须计入 340/0/4。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-b", Start: baseNow.Add(5 * time.Second).Format(time.RFC3339Nano), Upload: 40, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "192.0.2.2"}},
			},
		})
		if su, sd, sc := rtStore.SummaryDelta("inst-ov-diff-start"); su != 340 || sd != 0 || sc != 4 {
			t.Fatalf("remembered different-Start reentry under overflow SummaryDelta = %d/%d/%d, want 340/0/4", su, sd, sc)
		}
		if got := col.Status().OverflowBaselined; got != 0 {
			t.Fatalf("confirmed different-Start reentry should not increment OverflowBaselined, got %d", got)
		}
	})

	t.Run("remembered_different_start_before_collector_startup_still_respects_preexisting", func(t *testing.T) {
		col, rtStore := seedOverflow(t, "inst-ov-diff-preexisting")
		// 新样本 Start 明显早于采集器启动时刻（超出启动宽限期）：虽确证为不同连接，仍应遵循既有 preexisting 启动前基线规则（不计 40/0 与新连接）。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-b", Start: baseNow.Add(-5 * time.Minute).Format(time.RFC3339Nano), Upload: 40, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "192.0.2.2"}},
			},
		})
		if su, sd, sc := rtStore.SummaryDelta("inst-ov-diff-preexisting"); su != 300 || sd != 0 || sc != 3 {
			t.Fatalf("preexisting different-Start reentry SummaryDelta = %d/%d/%d, want 300/0/3", su, sd, sc)
		}
	})

	t.Run("forgotten_and_startless_connections_remain_conservatively_baselined_under_overflow", func(t *testing.T) {
		col, rtStore := seedOverflow(t, "inst-ov-unknown")
		// 已遗忘的 conn-a（Start <= overflowMaxStart）与无 Start 的未知连接 conn-d 均仍按超限降级保守建基线。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-a", Start: baseNow.Add(5 * time.Second).Format(time.RFC3339Nano), Upload: 40, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "192.0.2.1"}},
				{ID: "conn-d", Start: "", Upload: 50, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "d.example.com", DestinationIP: "192.0.2.4"}},
			},
		})
		if su, sd, sc := rtStore.SummaryDelta("inst-ov-unknown"); su != 300 || sd != 0 || sc != 3 {
			t.Fatalf("forgotten/startless reentry under overflow SummaryDelta = %d/%d/%d, want conservative 300/0/3", su, sd, sc)
		}
		if got := col.Status().OverflowBaselined; got != 2 {
			t.Fatalf("expected OverflowBaselined=2 for forgotten+startless conns, got %d", got)
		}
	})

	t.Run("remembered_same_start_under_overflow_preserves_single_and_dual_reset", func(t *testing.T) {
		for _, dual := range []bool{false, true} {
			name := "single_reset"
			if dual {
				name = "dual_reset"
			}
			t.Run(name, func(t *testing.T) {
				instID := "inst-ov-same-" + name
				rtStore := realtime.NewStore(60, quietLogger())
				col := collector.New(collector.Options{
					InstanceID:           instID,
					Writer:               &hookCommitWriter{},
					Realtime:             rtStore,
					Logger:               quietLogger(),
					Clock:                func() time.Time { return baseNow },
					MaxActiveConnections: 1,
				})
				defer col.Stop(ctx)

				bStart := baseNow.Add(20 * time.Second).Format(time.RFC3339Nano)
				var bInitDown int64
				if dual {
					bInitDown = 50
				}
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-a", Start: baseNow.Add(10 * time.Second).Format(time.RFC3339Nano), Upload: 100, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "192.0.2.1"}},
						{ID: "conn-b", Start: bStart, Upload: 100, Download: bInitDown, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "192.0.2.2"}},
						{ID: "conn-c", Start: baseNow.Add(30 * time.Second).Format(time.RFC3339Nano), Upload: 100, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "c.example.com", DestinationIP: "192.0.2.3"}},
					},
				})

				// 同 Start 重入并复位至 20/10（或 20/0）：单向复位不增连接数，双向复位增 1 连接数。
				var nextDown int64
				if dual {
					nextDown = 10
				}
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-b", Start: bStart, Upload: 20, Download: nextDown, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "192.0.2.2"}},
					},
				})
				wantDown := bInitDown + nextDown
				wantConns := int64(3)
				if dual {
					wantConns = 4
				}
				if su, sd, sc := rtStore.SummaryDelta(instID); su != 320 || sd != wantDown || sc != wantConns {
					t.Fatalf("same-Start %s under overflow SummaryDelta = %d/%d/%d, want 320/%d/%d",
						name, su, sd, sc, wantDown, wantConns)
				}
			})
		}
	})
}

func TestCollectorActiveChangedStartIdentityUpdatesEvictionBaseline(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	t.Run("changed_start_evicted_on_first_appearance_not_counted_twice", func(t *testing.T) {
		instID := "inst-active-diff-evicted"
		rtStore := realtime.NewStore(60, quietLogger())
		col := collector.New(collector.Options{
			InstanceID:           instID,
			Writer:               &hookCommitWriter{},
			Realtime:             rtStore,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return baseNow },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		t1 := baseNow.Add(10 * time.Second).Format(time.RFC3339Nano)
		t2 := baseNow.Add(20 * time.Second).Format(time.RFC3339Nano)
		t3 := baseNow.Add(30 * time.Second).Format(time.RFC3339Nano)
		t4 := baseNow.Add(40 * time.Second).Format(time.RFC3339Nano)

		// Frame 1 (cap=1): conn-b 以旧 Start=t1 活跃建档（100/50/1）。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-b", Start: t1, Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "192.0.2.2"}},
			},
		})
		if su, sd, sc := rtStore.SummaryDelta(instID); su != 100 || sd != 50 || sc != 1 {
			t.Fatalf("frame 1 SummaryDelta = %d/%d/%d, want 100/50/1", su, sd, sc)
		}

		// Frame 2 (cap=1): 同 ID 的 conn-b 以明确不同的新 Start=t2 携带 40/0 出现，同时另两条连接（合计 20/0）触发超限驱逐：
		// conn-b (t2) 保留在有界驱逐记忆中，conn-z (t4) 留在活跃表，conn-a (t3) 落入超限遗忘 -> 合计应为 160/50/4。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-a", Start: t3, Upload: 10, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "192.0.2.1"}},
				{ID: "conn-b", Start: t2, Upload: 40, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "192.0.2.2"}},
				{ID: "conn-z", Start: t4, Upload: 10, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "z.example.com", DestinationIP: "192.0.2.3"}},
			},
		})
		if su, sd, sc := rtStore.SummaryDelta(instID); su != 160 || sd != 50 || sc != 4 {
			t.Fatalf("frame 2 SummaryDelta = %d/%d/%d, want 160/50/4", su, sd, sc)
		}

		// Frame 3: conn-b 以相同新 Start=t2 增长至 50/0：有界驱逐记忆已更新为 t2/40/0，仅计确认差值 +10/0，不得重复计全量或新连接 -> 170/50/4。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-b", Start: t2, Upload: 50, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "192.0.2.2"}},
			},
		})
		if su, sd, sc := rtStore.SummaryDelta(instID); su != 170 || sd != 50 || sc != 4 {
			t.Fatalf("frame 3 SummaryDelta = %d/%d/%d, want 170/50/4", su, sd, sc)
		}
	})

	t.Run("changed_start_kept_active_updates_baseline_and_counts_incrementally", func(t *testing.T) {
		instID := "inst-active-diff-kept"
		rtStore := realtime.NewStore(60, quietLogger())
		col := collector.New(collector.Options{
			InstanceID:           instID,
			Writer:               &hookCommitWriter{},
			Realtime:             rtStore,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return baseNow },
			MaxActiveConnections: 4,
		})
		defer col.Stop(ctx)

		t1 := baseNow.Add(10 * time.Second).Format(time.RFC3339Nano)
		t2 := baseNow.Add(20 * time.Second).Format(time.RFC3339Nano)

		// Frame 1: conn-b (t1, 100/50) 活跃 -> 100/50/1。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-b", Start: t1, Upload: 100, Download: 50, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "192.0.2.2"}},
			},
		})

		// Frame 2: conn-b 以不同 Start=t2 且更高字节 120/60 出现（不触发回退，但确证为新连接）且未被逐出 -> 计全量 120/60 与新连接 220/110/2。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-b", Start: t2, Upload: 120, Download: 60, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "192.0.2.2"}},
			},
		})
		if su, sd, sc := rtStore.SummaryDelta(instID); su != 220 || sd != 110 || sc != 2 {
			t.Fatalf("frame 2 (changed Start kept active) SummaryDelta = %d/%d/%d, want 220/110/2", su, sd, sc)
		}

		// Frame 3: 同新 Start=t2 继续增长至 150/80 -> 仅计差值 +30/+20 -> 250/130/2。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-b", Start: t2, Upload: 150, Download: 80, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "192.0.2.2"}},
			},
		})
		if su, sd, sc := rtStore.SummaryDelta(instID); su != 250 || sd != 130 || sc != 2 {
			t.Fatalf("frame 3 SummaryDelta = %d/%d/%d, want 250/130/2", su, sd, sc)
		}
	})

	t.Run("changed_start_from_active_under_overflow_and_preexisting_grace", func(t *testing.T) {
		instID := "inst-active-diff-overflow"
		rtStore := realtime.NewStore(60, quietLogger())
		col := collector.New(collector.Options{
			InstanceID:           instID,
			Writer:               &hookCommitWriter{},
			Realtime:             rtStore,
			Logger:               quietLogger(),
			Clock:                func() time.Time { return baseNow },
			MaxActiveConnections: 1,
		})
		defer col.Stop(ctx)

		// Frame 1: 触发超限（conn-a 12:00:10 遗忘，conn-b 12:00:20 记忆，conn-c 12:00:30 活跃）-> 300/0/3。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-a", Start: baseNow.Add(10 * time.Second).Format(time.RFC3339Nano), Upload: 100, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "a.example.com", DestinationIP: "192.0.2.1"}},
				{ID: "conn-b", Start: baseNow.Add(20 * time.Second).Format(time.RFC3339Nano), Upload: 100, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "b.example.com", DestinationIP: "192.0.2.2"}},
				{ID: "conn-c", Start: baseNow.Add(30 * time.Second).Format(time.RFC3339Nano), Upload: 100, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "c.example.com", DestinationIP: "192.0.2.3"}},
			},
		})

		// Frame 2: 活跃表中的 conn-c 在超限状态下出现不同可信 Start=12:00:05（<= overflowMaxStart，>= startedAtMS）与 40/0 -> 身份确证为新连接，计 340/0/4。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-c", Start: baseNow.Add(5 * time.Second).Format(time.RFC3339Nano), Upload: 40, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "c.example.com", DestinationIP: "192.0.2.3"}},
			},
		})
		if su, sd, sc := rtStore.SummaryDelta(instID); su != 340 || sd != 0 || sc != 4 {
			t.Fatalf("active changed-Start under overflow SummaryDelta = %d/%d/%d, want 340/0/4", su, sd, sc)
		}

		// Frame 3: 活跃表中的 conn-c 若切换为早于启动宽限期的旧 Start（-5m），仍遵循 preexisting 仅建基线不计 25/0 -> 保持 340/0/4。
		col.ProcessSnapshot(&mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{ID: "conn-c", Start: baseNow.Add(-5 * time.Minute).Format(time.RFC3339Nano), Upload: 25, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "c.example.com", DestinationIP: "192.0.2.3"}},
			},
		})
		if su, sd, sc := rtStore.SummaryDelta(instID); su != 340 || sd != 0 || sc != 4 {
			t.Fatalf("active changed-Start preexisting SummaryDelta = %d/%d/%d, want 340/0/4", su, sd, sc)
		}
	})
}

func TestConnectionStartNumericBoundaryAndActiveContinuity(t *testing.T) {
	t.Run("numeric_rounding_and_overflow_boundaries", func(t *testing.T) {
		invalidCases := []struct {
			name string
			val  any
		}{
			{name: "rounded_zero_float_0.0001", val: 0.0001},
			{name: "rounded_zero_string_0.0001", val: "0.0001"},
			{name: "rounded_zero_below_half_ms", val: 0.0004999},
			{name: "rounded_zero_string_below_half_ms", val: "0.0004999"},
			{name: "rounded_zero_tiny_positive", val: 1e-9},
			{name: "zero_float", val: 0.0},
			{name: "negative_float", val: -0.001},
			{name: "nan_float", val: math.NaN()},
			{name: "pos_inf_float", val: math.Inf(1)},
			{name: "neg_inf_float", val: math.Inf(-1)},
			{name: "nan_string", val: "NaN"},
			{name: "pos_inf_string", val: "Inf"},
			{name: "neg_inf_string", val: "-Inf"},
			{name: "overflow_1e20_float", val: 1e20},
			{name: "overflow_1e20_string", val: "1e20"},
			{name: "overflow_1e308_float", val: 1e308},
			{name: "overflow_2pow63_float", val: math.Ldexp(1, 63)},
			{name: "overflow_2pow63_string", val: "9223372036854775808"},
			{name: "overflow_maxint64_half_round_string", val: "9223372036854775807.5"},
		}
		startedAt := time.Date(2026, 10, 9, 8, 0, 0, 0, time.UTC).UnixMilli()
		for _, tc := range invalidCases {
			if got, ok := collector.ParseConnectionStartMS(tc.val); ok || got != 0 {
				t.Errorf("%s: ParseConnectionStartMS(%#v) = (%d, %v), want (0, false)", tc.name, tc.val, got, ok)
			}
			if collector.IsPreexistingConnection(tc.val, startedAt) {
				t.Errorf("%s: IsPreexistingConnection(%#v) = true, want false", tc.name, tc.val)
			}
		}

		maxSafeFloat := math.Nextafter(math.Ldexp(1, 63), 0)
		validCases := []struct {
			name string
			val  any
			want int64
		}{
			{name: "rounding_half_ms_float", val: 0.0005, want: 1},
			{name: "rounding_half_ms_string", val: "0.0005", want: 1},
			{name: "one_ms_float", val: 0.001, want: 1},
			{name: "valid_seconds_int", val: 1_760_000_000, want: 1_760_000_000_000},
			{name: "valid_seconds_int64", val: int64(1_760_000_000), want: 1_760_000_000_000},
			{name: "valid_ms_int64", val: int64(1_760_000_000_500), want: 1_760_000_000_500},
			{name: "valid_max_int64", val: int64(math.MaxInt64), want: math.MaxInt64},
			{name: "valid_max_int64_string", val: "9223372036854775807", want: math.MaxInt64},
			{name: "valid_seconds_float", val: 1_760_000_000.25, want: 1_760_000_000_250},
			{name: "valid_seconds_string", val: "1760000000.25", want: 1_760_000_000_250},
			{name: "valid_ms_string", val: "1760000000500", want: 1_760_000_000_500},
			{name: "valid_max_representable_float", val: maxSafeFloat, want: int64(maxSafeFloat)},
		}
		for _, tc := range validCases {
			got, ok := collector.ParseConnectionStartMS(tc.val)
			if !ok || got != tc.want {
				t.Errorf("%s: ParseConnectionStartMS(%#v) = (%d, %v), want (%d, true)", tc.name, tc.val, got, ok, tc.want)
			}
		}
	})

	t.Run("abnormal_numeric_start_does_not_split_active_connection", func(t *testing.T) {
		ctx := context.Background()
		for _, badStart := range []string{"0.0001", "0.0004999", "1e20", "9223372036854775808"} {
			t.Run("bad_start_"+badStart, func(t *testing.T) {
				baseNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
				instID := "inst-start-boundary"
				rtStore := realtime.NewStore(60, quietLogger())
				col := collector.New(collector.Options{
					InstanceID: instID,
					Writer:     &hookCommitWriter{},
					Realtime:   rtStore,
					Logger:     quietLogger(),
					Clock:      func() time.Time { return baseNow },
				})
				defer col.Stop(ctx)

				validStart := baseNow.Add(1 * time.Second).Format(time.RFC3339Nano)
				// Frame 1: 正常新连接建基线 100/0，计数 1。
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-stable", Start: validStart, Upload: 100, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "stable.example.com", DestinationIP: "192.0.2.10"}},
					},
				})
				if su, sd, sc := rtStore.SummaryDelta(instID); su != 100 || sd != 0 || sc != 1 {
					t.Fatalf("frame 1 SummaryDelta = %d/%d/%d, want 100/0/1", su, sd, sc)
				}

				// Frame 2: 同一活跃连接偶发上报舍入为 0 或越界的数值 Start：不可信，必须沿用原连接基线仅计增量 +50。
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-stable", Start: badStart, Upload: 150, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "stable.example.com", DestinationIP: "192.0.2.10"}},
					},
				})
				if su, sd, sc := rtStore.SummaryDelta(instID); su != 150 || sd != 0 || sc != 1 {
					t.Fatalf("frame 2 (badStart=%s) SummaryDelta = %d/%d/%d, want 150/0/1", badStart, su, sd, sc)
				}

				// Frame 3: 恢复原合法 Start 上报累计 160：仅计增量 +10，总计 160/0/1（绝不得拆成 260/0/2）。
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-stable", Start: validStart, Upload: 160, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "stable.example.com", DestinationIP: "192.0.2.10"}},
					},
				})
				if su, sd, sc := rtStore.SummaryDelta(instID); su != 160 || sd != 0 || sc != 1 {
					t.Fatalf("frame 3 (restored validStart after badStart=%s) SummaryDelta = %d/%d/%d, want 160/0/1", badStart, su, sd, sc)
				}

				// Frame 4: 同 ID 后续确实换为另一合法新 Start（+20s）且累计 30：仍按已确认新连接全计 -> 190/0/2。
				col.ProcessSnapshot(&mihomo.ConnectionsData{
					Connections: []mihomo.Connection{
						{ID: "conn-stable", Start: baseNow.Add(20 * time.Second).Format(time.RFC3339Nano), Upload: 30, Download: 0, Metadata: mihomo.ConnectionMetadata{Host: "stable.example.com", DestinationIP: "192.0.2.10"}},
					},
				})
				if su, sd, sc := rtStore.SummaryDelta(instID); su != 190 || sd != 0 || sc != 2 {
					t.Fatalf("frame 4 (genuinely different valid Start) SummaryDelta = %d/%d/%d, want 190/0/2", su, sd, sc)
				}
			})
		}
	})

	t.Run("wire_json_number_and_string_start_share_identity", func(t *testing.T) {
		ctx := context.Background()
		baseNow := time.Unix(1_760_000_000, 0).UTC()

		unmarshalFrame := func(t *testing.T, raw string) *mihomo.ConnectionsData {
			t.Helper()
			var data mihomo.ConnectionsData
			if err := json.Unmarshal([]byte(raw), &data); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			return &data
		}

		t.Run("fractional_seconds_number_and_string_not_split", func(t *testing.T) {
			instID := "inst-wire-frac-sec"
			rtStore := realtime.NewStore(60, quietLogger())
			col := collector.New(collector.Options{
				InstanceID: instID,
				Writer:     &hookCommitWriter{},
				Realtime:   rtStore,
				Logger:     quietLogger(),
				Clock:      func() time.Time { return baseNow },
			})
			defer col.Stop(ctx)

			// Frame 1: 真实 JSON 裸小数秒 1760000001.25，累计 100 -> 100/0/1。
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-wire","start":1760000001.25,"upload":100,"download":0,"metadata":{"host":"wire.example.com","destinationIP":"192.0.2.11"}}]}`))
			if su, sd, sc := rtStore.SummaryDelta(instID); su != 100 || sd != 0 || sc != 1 {
				t.Fatalf("frame 1 SummaryDelta = %d/%d/%d, want 100/0/1", su, sd, sc)
			}

			// Frame 2: 同连接以等值字符串 "1760000001.25" 上报累计 160 -> 必须识别为同一连接仅补 +60，总计 160/0/1（绝非 260/0/2）。
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-wire","start":"1760000001.25","upload":160,"download":0,"metadata":{"host":"wire.example.com","destinationIP":"192.0.2.11"}}]}`))
			if su, sd, sc := rtStore.SummaryDelta(instID); su != 160 || sd != 0 || sc != 1 {
				t.Fatalf("frame 2 (string matching wire number) SummaryDelta = %d/%d/%d, want 160/0/1", su, sd, sc)
			}

			// Frame 3: 裸小数 1760000001.250 累计 180 -> 同一连接 +20 -> 180/0/1。
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-wire","start":1760000001.250,"upload":180,"download":0,"metadata":{"host":"wire.example.com","destinationIP":"192.0.2.11"}}]}`))
			if su, sd, sc := rtStore.SummaryDelta(instID); su != 180 || sd != 0 || sc != 1 {
				t.Fatalf("frame 3 (trailing zero fractional number) SummaryDelta = %d/%d/%d, want 180/0/1", su, sd, sc)
			}

			// Frame 4: 真实不同的合法小数秒 1760000002.75 累计 30 -> 确认新连接全计 -> 210/0/2。
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-wire","start":1760000002.75,"upload":30,"download":0,"metadata":{"host":"wire.example.com","destinationIP":"192.0.2.11"}}]}`))
			if su, sd, sc := rtStore.SummaryDelta(instID); su != 210 || sd != 0 || sc != 2 {
				t.Fatalf("frame 4 (genuinely different fractional Start) SummaryDelta = %d/%d/%d, want 210/0/2", su, sd, sc)
			}
		})

		t.Run("integer_milliseconds_and_abnormal_wire_numbers", func(t *testing.T) {
			instID := "inst-wire-ms"
			rtStore := realtime.NewStore(60, quietLogger())
			col := collector.New(collector.Options{
				InstanceID: instID,
				Writer:     &hookCommitWriter{},
				Realtime:   rtStore,
				Logger:     quietLogger(),
				Clock:      func() time.Time { return baseNow },
			})
			defer col.Stop(ctx)

			// 整数毫秒裸数字与同值字符串等价。
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-ms","start":1760000001250,"upload":100,"download":0,"metadata":{"host":"ms.example.com","destinationIP":"192.0.2.12"}}]}`))
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-ms","start":"1760000001250","upload":140,"download":0,"metadata":{"host":"ms.example.com","destinationIP":"192.0.2.12"}}]}`))
			// 夹杂 JSON 裸异常数值 0.0001 与 1e20 不得拆分原连接。
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-ms","start":0.0001,"upload":150,"download":0,"metadata":{"host":"ms.example.com","destinationIP":"192.0.2.12"}}]}`))
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-ms","start":1e20,"upload":155,"download":0,"metadata":{"host":"ms.example.com","destinationIP":"192.0.2.12"}}]}`))
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-ms","start":1760000001250,"upload":160,"download":0,"metadata":{"host":"ms.example.com","destinationIP":"192.0.2.12"}}]}`))
			if su, sd, sc := rtStore.SummaryDelta(instID); su != 160 || sd != 0 || sc != 1 {
				t.Fatalf("wire integer ms + abnormal numbers SummaryDelta = %d/%d/%d, want 160/0/1", su, sd, sc)
			}

			// 真正不同的毫秒整数 Start -> 新连接 +40 -> 200/0/2。
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-ms","start":1760000009999,"upload":40,"download":0,"metadata":{"host":"ms.example.com","destinationIP":"192.0.2.12"}}]}`))
			if su, sd, sc := rtStore.SummaryDelta(instID); su != 200 || sd != 0 || sc != 2 {
				t.Fatalf("wire genuinely different ms Start SummaryDelta = %d/%d/%d, want 200/0/2", su, sd, sc)
			}
		})

		t.Run("subms_numeric_seconds_matches_rfc3339_utc_and_non_utc_offsets", func(t *testing.T) {
			instID := "inst-wire-subms-eq"
			rtStore := realtime.NewStore(60, quietLogger())
			col := collector.New(collector.Options{
				InstanceID: instID,
				Writer:     &hookCommitWriter{},
				Realtime:   rtStore,
				Logger:     quietLogger(),
				Clock:      func() time.Time { return baseNow },
			})
			defer col.Stop(ctx)

			// 1760000001.0006 == 2025-10-09T08:53:21.0006Z == 2025-10-09T16:53:21.0006+08:00 == 1.7600000010006e9（同舍入毫秒 1760000001001）。
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-eq","start":1760000001.0006,"upload":100,"download":0,"metadata":{"host":"eq.example.com","destinationIP":"192.0.2.13"}}]}`))
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-eq","start":"2025-10-09T08:53:21.0006Z","upload":140,"download":0,"metadata":{"host":"eq.example.com","destinationIP":"192.0.2.13"}}]}`))
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-eq","start":"2025-10-09T16:53:21.0006+08:00","upload":150,"download":0,"metadata":{"host":"eq.example.com","destinationIP":"192.0.2.13"}}]}`))
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-eq","start":"1.7600000010006e9","upload":160,"download":0,"metadata":{"host":"eq.example.com","destinationIP":"192.0.2.13"}}]}`))
			if su, sd, sc := rtStore.SummaryDelta(instID); su != 160 || sd != 0 || sc != 1 {
				t.Fatalf("equivalent sub-ms numeric/RFC3339/offset/scientific SummaryDelta = %d/%d/%d, want 160/0/1", su, sd, sc)
			}

			// 真正相差 1ms 的另一时刻（.0004Z 舍入到 1760000001000 != 1760000001001）-> 识别为新连接 +25 -> 185/0/2。
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-eq","start":"2025-10-09T08:53:21.0004Z","upload":25,"download":0,"metadata":{"host":"eq.example.com","destinationIP":"192.0.2.13"}}]}`))
			if su, sd, sc := rtStore.SummaryDelta(instID); su != 185 || sd != 0 || sc != 2 {
				t.Fatalf("distinct 1ms RFC3339 Start SummaryDelta = %d/%d/%d, want 185/0/2", su, sd, sc)
			}
		})

		t.Run("large_int64_ms_matches_equivalent_decimal_and_scientific_spellings", func(t *testing.T) {
			instID := "inst-wire-large-int-eq"
			rtStore := realtime.NewStore(60, quietLogger())
			col := collector.New(collector.Options{
				InstanceID: instID,
				Writer:     &hookCommitWriter{},
				Realtime:   rtStore,
				Logger:     quietLogger(),
				Clock:      func() time.Time { return baseNow },
			})
			defer col.Stop(ctx)

			// 2^53 + 1 = 9007199254740993，在裸整数、.0 小数、科学计数法下必须归一化为同一精确毫秒。
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-big","start":9007199254740993,"upload":100,"download":0,"metadata":{"host":"big.example.com","destinationIP":"192.0.2.14"}}]}`))
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-big","start":9007199254740993.0,"upload":140,"download":0,"metadata":{"host":"big.example.com","destinationIP":"192.0.2.14"}}]}`))
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-big","start":"9.007199254740993e15","upload":160,"download":0,"metadata":{"host":"big.example.com","destinationIP":"192.0.2.14"}}]}`))
			if su, sd, sc := rtStore.SummaryDelta(instID); su != 160 || sd != 0 || sc != 1 {
				t.Fatalf("equivalent large int64 / .0 / scientific SummaryDelta = %d/%d/%d, want 160/0/1", su, sd, sc)
			}

			// 真正不同的大整数 9007199254740994 -> 新连接 +30 -> 190/0/2。
			col.ProcessSnapshot(unmarshalFrame(t, `{"connections":[{"id":"conn-big","start":9007199254740994,"upload":30,"download":0,"metadata":{"host":"big.example.com","destinationIP":"192.0.2.14"}}]}`))
			if su, sd, sc := rtStore.SummaryDelta(instID); su != 190 || sd != 0 || sc != 2 {
				t.Fatalf("distinct large int64 Start SummaryDelta = %d/%d/%d, want 190/0/2", su, sd, sc)
			}
		})

		t.Run("unified_rfc3339_and_decimal_rounding_and_overflow_bounds", func(t *testing.T) {
			if got, ok := collector.ParseConnectionStartMS("1970-01-01T00:00:00.000499999Z"); ok || got != 0 {
				t.Fatalf("RFC3339 <0.5ms = (%d, %v), want (0, false)", got, ok)
			}
			if got, ok := collector.ParseConnectionStartMS("1970-01-01T00:00:00.0005Z"); !ok || got != 1 {
				t.Fatalf("RFC3339 0.5ms = (%d, %v), want (1, true)", got, ok)
			}
			if got, ok := collector.ParseConnectionStartMS("9223372036854775807.0"); !ok || got != math.MaxInt64 {
				t.Fatalf("MaxInt64.0 = (%d, %v), want (%d, true)", got, ok, int64(math.MaxInt64))
			}
			if got, ok := collector.ParseConnectionStartMS("9223372036854775807.5"); ok || got != 0 {
				t.Fatalf("MaxInt64.5 overflow = (%d, %v), want (0, false)", got, ok)
			}
			if got, ok := collector.ParseConnectionStartMS(strings.Repeat("9", 200)); ok || got != 0 {
				t.Fatalf("overlong numeric string = (%d, %v), want (0, false)", got, ok)
			}
		})

		t.Run("float64_exact_half_ms_matches_big_rat_without_double_rounding", func(t *testing.T) {
			// 独立 math/big.Rat 参考实现：对精确有理数执行单次半远离零舍入至 [1, math.MaxInt64]。
			exactRef := func(v float64) (int64, bool) {
				if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
					return 0, false
				}
				r := new(big.Rat).SetFloat64(v)
				if r == nil {
					return 0, false
				}
				if v < 1e12 {
					r.Mul(r, big.NewRat(1000, 1))
				}
				// 半远离零舍入：floor(r + 1/2)
				r.Add(r, big.NewRat(1, 2))
				q := new(big.Int).Quo(r.Num(), r.Denom())
				if q.Sign() <= 0 || !q.IsInt64() {
					return 0, false
				}
				return q.Int64(), true
			}

			// 验证典型二次舍入陷阱：1760000001.0004999637603759765625 与其十进制字面量在有理数上严格相等。
			const trapFloat = 1760000001.0004999637603759765625
			const trapText = "1760000001.0004999637603759765625"
			ratFromFloat := new(big.Rat).SetFloat64(trapFloat)
			ratFromText, ok := new(big.Rat).SetString(trapText)
			if !ok || ratFromFloat.Cmp(ratFromText) != 0 {
				t.Fatalf("expected trapFloat and trapText to be identical rationals")
			}
			gotText, okText := collector.ParseConnectionStartMS(trapText)
			gotFloat, okFloat := collector.ParseConnectionStartMS(trapFloat)
			wantTrap, wantOK := exactRef(trapFloat)
			if !wantOK || wantTrap != 1_760_000_001_000 {
				t.Fatalf("unexpected big.Rat reference for trapFloat: (%d, %v)", wantTrap, wantOK)
			}
			if !okText || gotText != wantTrap {
				t.Fatalf("ParseConnectionStartMS(%q) = (%d, %v), want (%d, true)", trapText, gotText, okText, wantTrap)
			}
			if !okFloat || gotFloat != wantTrap {
				t.Fatalf("ParseConnectionStartMS(float64(%v)) = (%d, %v), want (%d, true)", trapFloat, gotFloat, okFloat, wantTrap)
			}

			// 覆盖严格低于、正好等于、严格高于半毫秒的可精确表示浮点对照与上下界极值。
			samples := []float64{
				math.SmallestNonzeroFloat64,
				math.Nextafter(0.0005, 0),
				0.0005,
				math.Nextafter(0.0005, math.Inf(1)),
				math.Nextafter(trapFloat, 0),
				trapFloat,
				math.Nextafter(trapFloat, math.Inf(1)),
				1_760_000_001.0005,
				math.Nextafter(1_760_000_001.0005, 0),
				math.Nextafter(1_760_000_001.0005, math.Inf(1)),
				1_000_000_000.0004999,
				math.Nextafter(1_000_000_000.0005, 0),
				math.Nextafter(1_000_000_000.0005, math.Inf(1)),
				math.Nextafter(999_999_999_999.9995, 0),
				999_999_999_999.9995,
				math.Nextafter(1e12, 0),
				1e12,
				math.Nextafter(1_000_000_000_000.5, 0),
				1_000_000_000_000.5,
				math.Nextafter(1_000_000_000_000.5, math.Inf(1)),
				math.Nextafter(math.Ldexp(1, 63), 0),
				math.Ldexp(1, 63),
				math.MaxFloat64,
			}
			for _, v := range samples {
				want, wantValid := exactRef(v)
				got, gotValid := collector.ParseConnectionStartMS(v)
				if gotValid != wantValid || got != want {
					t.Errorf("ParseConnectionStartMS(float64(%.20g)) = (%d, %v), want (%d, %v) by exact big.Rat",
						v, got, gotValid, want, wantValid)
				}
			}
		})
	})
}
