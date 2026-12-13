package writer_test

import (
	"context"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/storage"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

// TestFlushInboundMinuteAndHourlyConsistency 验证 M7 D4 / C3：
// 多次 FlushInbound 在同分钟内 upsert 累加，在跨分钟同小时内分别写分钟行并累加到同一小时行，
// 分钟表聚合总和与小时表严格一致，全零增量不产生空行。
func TestFlushInboundMinuteAndHourlyConsistency(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	w := writer.New(db, nil)
	defer w.Close()

	ctx := context.Background()
	t1 := time.Date(2026, 12, 13, 10, 5, 10, 0, time.UTC)
	t2 := time.Date(2026, 12, 13, 10, 5, 40, 0, time.UTC) // 同一分钟
	t3 := time.Date(2026, 12, 13, 10, 6, 15, 0, time.UTC) // 下一分钟，同一小时

	// 全零增量应直接跳过
	if err := w.FlushInbound(ctx, t1, []writer.InboundRouteDelta{
		{RouteID: "r-zero", ListenerType: "direct"},
	}, []writer.InboundTunnelDelta{
		{ServerID: "s-zero", ProxyName: "p0", ProxyType: "tcp"},
	}); err != nil {
		t.Fatalf("flush zero: %v", err)
	}

	if err := w.FlushInbound(ctx, t1, []writer.InboundRouteDelta{
		{RouteID: "r1", ExposureID: "exp1", ListenerType: "direct", Requests: 2, BytesIn: 100, BytesOut: 500, Status2xx: 2, WSUpgrades: 1, WSBytesIn: 50, WSBytesOut: 80},
		{RouteID: "", ExposureID: "", ListenerType: "direct", Requests: 1, BytesIn: 0, BytesOut: 19, Status4xx: 1},
	}, []writer.InboundTunnelDelta{
		{ServerID: "srv1", ProxyName: "web", ProxyType: "https", Conns: 3, BytesIn: 1000, BytesOut: 4000},
	}); err != nil {
		t.Fatalf("flush t1: %v", err)
	}

	if err := w.FlushInbound(ctx, t2, []writer.InboundRouteDelta{
		{RouteID: "r1", ExposureID: "exp1", ListenerType: "direct", Requests: 1, BytesIn: 40, BytesOut: 200, Status5xx: 1, WSBytesIn: 10, WSBytesOut: 20},
	}, []writer.InboundTunnelDelta{
		{ServerID: "srv1", ProxyName: "web", ProxyType: "https", Conns: 2, BytesIn: 500, BytesOut: 1500},
	}); err != nil {
		t.Fatalf("flush t2: %v", err)
	}

	if err := w.FlushInbound(ctx, t3, []writer.InboundRouteDelta{
		{RouteID: "r1", ExposureID: "exp1", ListenerType: "direct", Requests: 4, BytesIn: 300, BytesOut: 900, Status2xx: 3, Status3xx: 1},
	}, []writer.InboundTunnelDelta{
		{ServerID: "srv1", ProxyName: "web", ProxyType: "https", Conns: 1, BytesIn: 250, BytesOut: 750},
	}); err != nil {
		t.Fatalf("flush t3: %v", err)
	}

	// 验证全零行未被写入
	var zeroCnt int
	if err := db.ReadDB().QueryRow(`SELECT COUNT(*) FROM inbound_route_minute_stats WHERE route_id = 'r-zero'`).Scan(&zeroCnt); err != nil || zeroCnt != 0 {
		t.Fatalf("zero route row should not exist: count=%d err=%v", zeroCnt, err)
	}

	// 验证分钟表求和与小时表逐列一致（路由表）
	var mReq, mIn, mOut, m2, m3, m4, m5, mWSU, mWSIn, mWSOut int64
	if err := db.ReadDB().QueryRow(`SELECT SUM(requests), SUM(bytes_in), SUM(bytes_out), SUM(status_2xx), SUM(status_3xx), SUM(status_4xx), SUM(status_5xx), SUM(ws_upgrades), SUM(ws_bytes_in), SUM(ws_bytes_out)
		FROM inbound_route_minute_stats WHERE route_id = 'r1' AND exposure_id = 'exp1' AND listener_type = 'direct'`).
		Scan(&mReq, &mIn, &mOut, &m2, &m3, &m4, &m5, &mWSU, &mWSIn, &mWSOut); err != nil {
		t.Fatalf("sum route minutes: %v", err)
	}
	var hReq, hIn, hOut, h2, h3, h4, h5, hWSU, hWSIn, hWSOut int64
	if err := db.ReadDB().QueryRow(`SELECT requests, bytes_in, bytes_out, status_2xx, status_3xx, status_4xx, status_5xx, ws_upgrades, ws_bytes_in, ws_bytes_out
		FROM inbound_route_hourly_stats WHERE route_id = 'r1' AND exposure_id = 'exp1' AND listener_type = 'direct' AND hour = '2026-12-13T10:00:00'`).
		Scan(&hReq, &hIn, &hOut, &h2, &h3, &h4, &h5, &hWSU, &hWSIn, &hWSOut); err != nil {
		t.Fatalf("read route hour: %v", err)
	}
	if mReq != 7 || mIn != 440 || mOut != 1600 || m2 != 5 || m3 != 1 || m4 != 0 || m5 != 1 || mWSU != 1 || mWSIn != 60 || mWSOut != 100 {
		t.Fatalf("unexpected route minute sums: req=%d in=%d out=%d 2xx=%d 3xx=%d 4xx=%d 5xx=%d wsu=%d wsin=%d wsout=%d",
			mReq, mIn, mOut, m2, m3, m4, m5, mWSU, mWSIn, mWSOut)
	}
	if mReq != hReq || mIn != hIn || mOut != hOut || m2 != h2 || m3 != h3 || m4 != h4 || m5 != h5 || mWSU != hWSU || mWSIn != hWSIn || mWSOut != hWSOut {
		t.Fatalf("route minute sums != hourly row")
	}

	// 验证隧道表分钟汇总与小时表一致
	var tmConns, tmIn, tmOut, thConns, thIn, thOut int64
	if err := db.ReadDB().QueryRow(`SELECT SUM(conns), SUM(bytes_in), SUM(bytes_out) FROM inbound_tunnel_minute_stats WHERE server_id='srv1' AND proxy_name='web'`).
		Scan(&tmConns, &tmIn, &tmOut); err != nil {
		t.Fatalf("sum tunnel minutes: %v", err)
	}
	if err := db.ReadDB().QueryRow(`SELECT conns, bytes_in, bytes_out FROM inbound_tunnel_hourly_stats WHERE server_id='srv1' AND proxy_name='web' AND hour='2026-12-13T10:00:00'`).
		Scan(&thConns, &thIn, &thOut); err != nil {
		t.Fatalf("read tunnel hour: %v", err)
	}
	if tmConns != 6 || tmIn != 1750 || tmOut != 6250 || tmConns != thConns || tmIn != thIn || tmOut != thOut {
		t.Fatalf("tunnel mismatch: min=(%d,%d,%d) hour=(%d,%d,%d)", tmConns, tmIn, tmOut, thConns, thIn, thOut)
	}
}
