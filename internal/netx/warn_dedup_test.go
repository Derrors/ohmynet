package netx

import (
	"fmt"
	"testing"
	"time"
)

func TestPeerWarnDeduperTableDriven(t *testing.T) {
	base := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	type step struct {
		key    string
		offset time.Duration
		want   bool
	}
	tests := []struct {
		name    string
		window  time.Duration
		maxKeys int
		nilRec  bool
		steps   []step
	}{
		{
			name:   "nil_receiver_always_allows",
			nilRec: true,
			steps: []step{
				{key: "a", offset: 0, want: true},
				{key: "a", offset: time.Second, want: true},
			},
		},
		{
			name:    "suppress_within_window_and_allow_at_boundary",
			window:  30 * time.Second,
			maxKeys: 8,
			steps: []step{
				{key: "peer-1", offset: 0, want: true},
				{key: "peer-1", offset: 10 * time.Second, want: false},
				{key: "peer-1", offset: 29 * time.Second, want: false},
				{key: "peer-2", offset: 15 * time.Second, want: true},
				{key: "peer-1", offset: 30 * time.Second, want: true},
				{key: "peer-1", offset: 31 * time.Second, want: false},
			},
		},
		{
			name:    "empty_key_normalized_to_unknown",
			window:  time.Minute,
			maxKeys: 8,
			steps: []step{
				{key: "", offset: 0, want: true},
				{key: "unknown", offset: 5 * time.Second, want: false},
				{key: "", offset: 10 * time.Second, want: false},
				{key: "unknown", offset: time.Minute, want: true},
			},
		},
		{
			name:    "non_positive_args_use_safe_defaults",
			window:  0,
			maxKeys: -5,
			steps: []step{
				{key: "k", offset: 0, want: true},
				{key: "k", offset: 59 * time.Second, want: false},
				{key: "k", offset: time.Minute, want: true},
			},
		},
		{
			name:    "expired_keys_pruned_before_reset",
			window:  10 * time.Second,
			maxKeys: 2,
			steps: []step{
				{key: "old", offset: 0, want: true},
				{key: "active", offset: 8 * time.Second, want: true},
				// 到达 maxKeys=2，在 12s 时 "old" 已过期会被精确清理，而 "active"（距今 4s）必须保留不被重置。
				{key: "fresh", offset: 12 * time.Second, want: true},
				{key: "active", offset: 13 * time.Second, want: false},
				{key: "fresh", offset: 13 * time.Second, want: false},
			},
		},
		{
			name:    "active_keys_reaching_max_triggers_reset",
			window:  time.Minute,
			maxKeys: 3,
			steps: []step{
				{key: "k1", offset: 0, want: true},
				{key: "k2", offset: time.Second, want: true},
				{key: "k3", offset: 2 * time.Second, want: true},
				// 全部 3 个 key 均未过期，写入第 4 个 key 时触发整表重置；
				// 随后立即检查 k1 必须返回 true（若删除重置逻辑则会返回 false）。
				{key: "k4", offset: 3 * time.Second, want: true},
				{key: "k4", offset: 4 * time.Second, want: false},
				{key: "k1", offset: 4 * time.Second, want: true},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var d *PeerWarnDeduper
			if !tc.nilRec {
				d = NewPeerWarnDeduper(tc.window, tc.maxKeys)
			}
			for i, st := range tc.steps {
				got := d.ShouldLog(st.key, base.Add(st.offset))
				if got != st.want {
					t.Fatalf("step %d (key=%q offset=%v): got %v, want %v", i, st.key, st.offset, got, st.want)
				}
			}
		})
	}

	// 额外断言高基数突发输入不会导致 map 突破 maxKeys 上限。
	t.Run("bounded_map_size_under_high_cardinality", func(t *testing.T) {
		const maxKeys = 4
		d := NewPeerWarnDeduper(time.Minute, maxKeys)
		for i := 0; i < 50; i++ {
			if !d.ShouldLog(fmt.Sprintf("burst-%d", i), base.Add(time.Duration(i)*time.Millisecond)) {
				t.Fatalf("unique burst key %d should be logged", i)
			}
			d.mu.Lock()
			sz := len(d.lastSeen)
			d.mu.Unlock()
			if sz > maxKeys {
				t.Fatalf("lastSeen size %d exceeded maxKeys %d", sz, maxKeys)
			}
		}
	})
}
