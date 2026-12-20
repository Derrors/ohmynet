package traffic_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

// TestRecentSourceIPsReturnsWindowedUniqueIPsOnly 覆盖：
// traffic 暴露的 RecentSourceIPs 仅返回最近窗口内的去重源 IP 列表（合并 DB 与实时视图），不含旧窗口数据或连接明细。
func TestRecentSourceIPsReturnsWindowedUniqueIPsOnly(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	env := newTrafficTestEnv(t, now)
	ctx := context.Background()

	// 1. 写入两条 DB 分钟统计：一条在 5 分钟前（窗口内），一条在 30 分钟前（窗口外）
	if err := env.trafficSvc.Writer().WriteTrafficBatch(ctx, env.instID, []writer.TrafficUpdate{
		{
			Domain:      "recent.example.com",
			IP:          "192.0.2.10",
			SourceIP:    "192.168.1.10",
			Chain:       "Proxy",
			Chains:      []string{"Proxy"},
			Rule:        "MATCH",
			Upload:      100,
			Download:    200,
			TimestampMS: now.Add(-5 * time.Minute).UnixMilli(),
		},
		{
			Domain:      "old.example.com",
			IP:          "192.0.2.11",
			SourceIP:    "192.168.1.99",
			Chain:       "Proxy",
			Chains:      []string{"Proxy"},
			Rule:        "MATCH",
			Upload:      100,
			Download:    200,
			TimestampMS: now.Add(-30 * time.Minute).UnixMilli(),
		},
	}); err != nil {
		t.Fatalf("WriteTrafficBatch: %v", err)
	}

	// 2. 注入一条尚未落盘的实时源 IP（IPv6）
	env.trafficSvc.Realtime().RecordTraffic(env.instID, realtime.TrafficMeta{
		Domain:   "live.example.com",
		IP:       "198.51.100.1",
		SourceIP: "2001:db8::42",
		Chains:   []string{"DIRECT"},
		Rule:     "DIRECT",
		Upload:   50,
		Download: 60,
	}, 1, now.UnixMilli())

	ips, err := env.trafficSvc.RecentSourceIPs(ctx, 10*time.Minute)
	if err != nil {
		t.Fatalf("RecentSourceIPs: %v", err)
	}
	want := []string{"192.168.1.10", "2001:db8::42"}
	if !reflect.DeepEqual(ips, want) {
		t.Fatalf("RecentSourceIPs = %v, want %v (old 192.168.1.99 must be excluded)", ips, want)
	}
}
