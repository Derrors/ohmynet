package collector_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/traffic/collector"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

type countingFailWriter struct {
	mu      sync.Mutex
	fail    bool
	calls   atomic.Int32
	written int64
}

func (w *countingFailWriter) WriteTrafficBatch(_ context.Context, _ string, updates []writer.TrafficUpdate) error {
	w.calls.Add(1)
	w.mu.Lock()
	shouldFail := w.fail
	w.mu.Unlock()
	if shouldFail {
		return errors.New("simulated sqlite busy")
	}
	var sum int64
	for _, u := range updates {
		sum += u.Download
	}
	w.mu.Lock()
	w.written += sum
	w.mu.Unlock()
	return nil
}

func (w *countingFailWriter) WriteCountryBatch(_ context.Context, _ string, _ []writer.CountryUpdate) error {
	return nil
}

// TestCollectorFlushBackoffSuppressesSizeTriggeredFlushes 验证连续写失败时使用注入时钟指数退避，
// 退避期间即使缓冲条目达到 FlushMaxBufferSize 也不再每帧触发刷盘，恢复后重置退避。
func TestCollectorFlushBackoffSuppressesSizeTriggeredFlushes(t *testing.T) {
	t.Parallel()
	var clockMu sync.Mutex
	cur := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		cur = cur.Add(d)
		clockMu.Unlock()
	}

	fw := &countingFailWriter{fail: true}
	col := collector.New(collector.Options{
		InstanceID:         "inst-backoff",
		Writer:             fw,
		Clock:              nowFn,
		FlushMaxBufferSize: 3,
	})

	// 首次快照达到 3 条，触发第 1 次刷盘失败 -> 进入 5s 初始退避。
	sendSnap := func(batchIdx int) {
		conns := make([]mihomo.Connection, 0, 3)
		for i := 0; i < 3; i++ {
			conns = append(conns, mihomo.Connection{
				ID:       fmt.Sprintf("c-%d-%d", batchIdx, i),
				Upload:   10,
				Download: 100,
				Metadata: mihomo.ConnectionMetadata{
					Host:     fmt.Sprintf("h-%d-%d.example.com", batchIdx, i),
					SourceIP: "192.168.1.10",
				},
				Chains: []string{"Proxy"},
				Rule:   "MATCH",
			})
		}
		col.ProcessSnapshot(&mihomo.ConnectionsData{Connections: conns})
	}

	sendSnap(0)
	if got := fw.calls.Load(); got != 1 {
		t.Fatalf("expected 1st flush attempt on threshold, got %d", got)
	}

	// 退避期（< 5s）内每秒到达新快照且条目数持续超限，不得继续触发刷盘。
	for i := 1; i <= 4; i++ {
		advance(1 * time.Second)
		sendSnap(i)
	}
	if got := fw.calls.Load(); got != 1 {
		t.Fatalf("expected size-triggered flushes suppressed during 5s backoff, got %d flush attempts", got)
	}

	// 前进满 5s 后触发第 2 次刷盘失败 -> 进入 10s 退避。
	advance(1 * time.Second)
	sendSnap(5)
	if got := fw.calls.Load(); got != 2 {
		t.Fatalf("expected 2nd flush attempt after 5s backoff elapsed, got %d", got)
	}

	// 10s 退避期间（9s 内）继续静默。
	advance(9 * time.Second)
	sendSnap(6)
	if got := fw.calls.Load(); got != 2 {
		t.Fatalf("expected 3rd attempt suppressed during 10s backoff, got %d", got)
	}

	// 10s 满后解除故障，下一次触发立即成功并复位退避。
	fw.mu.Lock()
	fw.fail = false
	fw.mu.Unlock()
	advance(1 * time.Second)
	sendSnap(7)
	if got := fw.calls.Load(); got != 3 {
		t.Fatalf("expected 3rd flush attempt after 10s backoff elapsed, got %d", got)
	}

	// 复位退避后立即再来一批达到阈值的快照应立刻刷盘（无残留退避）。
	advance(1 * time.Second)
	sendSnap(8)
	if got := fw.calls.Load(); got != 4 {
		t.Fatalf("expected backoff reset after success (4th flush immediate), got %d", got)
	}
}
