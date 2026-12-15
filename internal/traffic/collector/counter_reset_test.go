package collector_test

import (
	"context"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/traffic/collector"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
)

func TestCollectorDirectionalCounterReset(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	makeSnap := func(id string, up, down int64) *mihomo.ConnectionsData {
		return &mihomo.ConnectionsData{
			Connections: []mihomo.Connection{
				{
					ID:          id,
					Upload:      up,
					Download:    down,
					Start:       "2026-12-16T00:00:05Z",
					Chains:      []string{"Proxy"},
					Rule:        "Match",
					RulePayload: "",
					Metadata: mihomo.ConnectionMetadata{
						Host:          "reset.example.com",
						DestinationIP: "203.0.113.42",
						SourceIP:      "192.168.1.42",
					},
				},
			},
		}
	}

	t.Run("upload_only_regression_keeps_download_delta_and_connection_count", func(t *testing.T) {
		now = time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
		rt := realtime.NewStore(180, quietLogger())
		col := collector.New(collector.Options{
			InstanceID:    "inst-up-reset",
			Realtime:      rt,
			Logger:        quietLogger(),
			Clock:         clock,
			FlushInterval: time.Hour,
		})
		defer col.Stop(context.Background())

		now = time.Date(2026, 12, 16, 0, 0, 10, 0, time.UTC)
		col.ProcessSnapshot(makeSnap("c-up", 1000, 2000))
		// 仅上行回退（1000 -> 120），下行正常增长（2000 -> 2500，差值 500）。
		now = now.Add(time.Second)
		col.ProcessSnapshot(makeSnap("c-up", 120, 2500))

		up, down, conns := rt.SummaryDelta("inst-up-reset")
		if up != 1120 || down != 2500 || conns != 1 {
			t.Fatalf("upload-only regression mismatch: got (%d, %d, %d), want (1120, 2500, 1)", up, down, conns)
		}
		if col.Status().CounterResets != 1 {
			t.Fatalf("expected counter_resets=1, got %d", col.Status().CounterResets)
		}
	})

	t.Run("download_only_regression_keeps_upload_delta_and_connection_count", func(t *testing.T) {
		now = time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
		rt := realtime.NewStore(180, quietLogger())
		col := collector.New(collector.Options{
			InstanceID:    "inst-down-reset",
			Realtime:      rt,
			Logger:        quietLogger(),
			Clock:         clock,
			FlushInterval: time.Hour,
		})
		defer col.Stop(context.Background())

		now = time.Date(2026, 12, 16, 0, 0, 10, 0, time.UTC)
		col.ProcessSnapshot(makeSnap("c-down", 1000, 2000))
		// 仅下行回退（2000 -> 300），上行正常增长（1000 -> 1400，差值 400）。
		now = now.Add(time.Second)
		col.ProcessSnapshot(makeSnap("c-down", 1400, 300))

		up, down, conns := rt.SummaryDelta("inst-down-reset")
		if up != 1400 || down != 2300 || conns != 1 {
			t.Fatalf("download-only regression mismatch: got (%d, %d, %d), want (1400, 2300, 1)", up, down, conns)
		}
		if col.Status().CounterResets != 1 {
			t.Fatalf("expected counter_resets=1, got %d", col.Status().CounterResets)
		}
	})

	t.Run("both_directions_regression_recounts_as_new_connection", func(t *testing.T) {
		now = time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
		rt := realtime.NewStore(180, quietLogger())
		col := collector.New(collector.Options{
			InstanceID:    "inst-both-reset",
			Realtime:      rt,
			Logger:        quietLogger(),
			Clock:         clock,
			FlushInterval: time.Hour,
		})
		defer col.Stop(context.Background())

		now = time.Date(2026, 12, 16, 0, 0, 10, 0, time.UTC)
		col.ProcessSnapshot(makeSnap("c-both", 1000, 2000))
		// 双方向同时回退：按新连接重新计数。
		now = now.Add(time.Second)
		col.ProcessSnapshot(makeSnap("c-both", 30, 70))

		up, down, conns := rt.SummaryDelta("inst-both-reset")
		if up != 1030 || down != 2070 || conns != 2 {
			t.Fatalf("both-direction regression mismatch: got (%d, %d, %d), want (1030, 2070, 2)", up, down, conns)
		}
		if col.Status().CounterResets != 1 {
			t.Fatalf("expected counter_resets=1, got %d", col.Status().CounterResets)
		}
	})
}
