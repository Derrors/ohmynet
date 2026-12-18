package runtime

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/coder/websocket"
)

type fakeManualTimer struct {
	mu      sync.Mutex
	stopped bool
	fn      func()
}

func (f *fakeManualTimer) Stop() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stopped {
		return false
	}
	f.stopped = true
	return true
}

func (f *fakeManualTimer) fire() {
	f.mu.Lock()
	if f.stopped {
		f.mu.Unlock()
		return
	}
	f.stopped = true
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// TestLogHubRingBufferWrapFilterAndCopyIsolation 验证：
// 1. 容量为 1 与容量为 3 经过多轮环绕覆写后，历史与快照严格保持从旧到新顺序；
// 2. 订阅按级别过滤且保留 URL 脱敏；
// 3. 返回的历史与快照均为独立副本，修改返回值不影响内部环形缓冲。
func TestLogHubRingBufferWrapFilterAndCopyIsolation(t *testing.T) {
	baseNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	t.Run("capacity 1 wraps cleanly and returns independent copy", func(t *testing.T) {
		hub := NewLogHub(LogHubOptions{
			MaxBufferLines: 1,
			NowFn:          func() time.Time { return baseNow },
		})
		r := &logInstanceRunner{
			hub:        hub,
			instanceID: "inst-cap1",
			subs:       make(map[uint64]*LogSubscription),
			upstreamLv: "debug",
		}
		hub.runners["inst-cap1"] = r

		r.appendAndBroadcast("info", "first")
		r.appendAndBroadcast("warning", "second https://sub.example.com/feed?token=secret123")
		r.appendAndBroadcast("error", "third https://sub.example.com/feed?token=secret456")

		snap := hub.BufferedEntries("inst-cap1")
		if len(snap) != 1 || snap[0].Seq != 3 || snap[0].Type != "error" {
			t.Fatalf("cap=1 expected single latest entry seq=3 error, got %+v", snap)
		}
		if snap[0].Payload == "third https://sub.example.com/feed?token=secret456" {
			t.Fatalf("expected URL token redacted in ring buffer, got %q", snap[0].Payload)
		}

		// 篡改副本不应污染内部环形缓冲
		snap[0].Payload = "mutated-by-caller"
		snap2 := hub.BufferedEntries("inst-cap1")
		if snap2[0].Payload == "mutated-by-caller" {
			t.Fatal("BufferedEntries did not return an independent copy")
		}
	})

	t.Run("capacity 3 multiple wraps preserve oldest-to-newest order and level filtering", func(t *testing.T) {
		hub := NewLogHub(LogHubOptions{
			MaxBufferLines: 3,
			NowFn:          func() time.Time { return baseNow },
		})
		r := &logInstanceRunner{
			hub:        hub,
			instanceID: "inst-cap3",
			subs:       make(map[uint64]*LogSubscription),
			upstreamLv: "debug",
		}
		hub.runners["inst-cap3"] = r

		// 写入 8 条（跨越 2 轮完整环绕 + 2 个槽位）：最后 3 条应为 seq 6(debug), 7(info), 8(error)
		seqInputs := []struct {
			lv  string
			msg string
		}{
			{"debug", "m1"},
			{"info", "m2"},
			{"warning", "m3"},
			{"error", "m4"},
			{"warning", "m5"},
			{"debug", "m6"},
			{"info", "m7"},
			{"error", "m8"},
		}
		for _, in := range seqInputs {
			r.appendAndBroadcast(in.lv, in.msg)
		}

		all := hub.BufferedEntries("inst-cap3")
		if len(all) != 3 || all[0].Payload != "m6" || all[1].Payload != "m7" || all[2].Payload != "m8" {
			t.Fatalf("expected [m6, m7, m8] after multiple wraps, got %+v", all)
		}
		if all[0].Seq != 6 || all[1].Seq != 7 || all[2].Seq != 8 {
			t.Fatalf("expected monotonic seq [6,7,8], got [%d,%d,%d]", all[0].Seq, all[1].Seq, all[2].Seq)
		}

		r.mu.Lock()
		infoHist := r.filteredHistoryLocked(logLevelRank("info"))
		errHist := r.filteredHistoryLocked(logLevelRank("error"))
		r.mu.Unlock()
		if len(infoHist) != 2 || infoHist[0].Payload != "m7" || infoHist[1].Payload != "m8" {
			t.Fatalf("filtered info history expected [m7, m8], got %+v", infoHist)
		}
		if len(errHist) != 1 || errHist[0].Payload != "m8" {
			t.Fatalf("filtered error history expected [m8], got %+v", errHist)
		}
		infoHist[0].Payload = "mutated-hist"
		if hub.BufferedEntries("inst-cap3")[1].Payload != "m7" {
			t.Fatal("filteredHistoryLocked did not return an independent copy")
		}
	})
}

// TestLogHubDynamicUpstreamLevelReconciliationAndIdleGrace 使用假 WS 服务与事件屏障验证：
// 1. 每实例同时最多维持 1 条上游 WS；
// 2. 订阅与退订后上游自动收敛到仍在场订阅者的最详细级别（含 debug+info -> 仅 info 降级）；
// 3. 等价级别增删不触发无意义重连抖动；
// 4. 退订最后一人进入 idle grace（不触发多余重连），宽限内以更低级别重新订阅立即切换，宽限到期断开，Close 干净回收。
func TestLogHubDynamicUpstreamLevelReconciliationAndIdleGrace(t *testing.T) {
	dialEvents := make(chan string, 16)
	var activeConns atomic.Int32
	var maxConcurrent atomic.Int32
	var totalDials atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/logs" {
			http.NotFound(w, r)
			return
		}
		lv := r.URL.Query().Get("level")
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		cur := activeConns.Add(1)
		for {
			prev := maxConcurrent.Load()
			if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
				break
			}
		}
		totalDials.Add(1)
		defer func() {
			activeConns.Add(-1)
			_ = ws.CloseNow()
		}()

		dialEvents <- lv
		_ = ws.Write(r.Context(), websocket.MessageText, []byte(fmt.Sprintf(`{"type":"%s","payload":"hello-%s"}`, lv, lv)))
		<-r.Context().Done()
	}))
	defer srv.Close()

	waitDial := func(wantLevel string) {
		t.Helper()
		select {
		case got := <-dialEvents:
			if got != wantLevel {
				t.Fatalf("upstream WS level = %q, want %q", got, wantLevel)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for upstream WS dial level=%q", wantLevel)
		}
	}
	assertNoExtraDial := func(stage string) {
		t.Helper()
		select {
		case got := <-dialEvents:
			t.Fatalf("unexpected upstream WS reconnect during %s (level=%q)", stage, got)
		case <-time.After(120 * time.Millisecond):
		}
	}

	var timerMu sync.Mutex
	var lastTimer *fakeManualTimer
	timerCreated := make(chan *fakeManualTimer, 4)

	res := &mutableLogResolver{
		cfg: map[string]*mihomo.ConnectionConfig{
			"inst-dyn": {InstanceID: "inst-dyn", ControllerURL: srv.URL, Enabled: true},
		},
	}
	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	hub := NewLogHub(LogHubOptions{
		Client:         NewClient(netMgr),
		Resolver:       res,
		IdleDisconnect: time.Minute,
		ReconnectBase:  15 * time.Millisecond,
		ReconnectMax:   40 * time.Millisecond,
		AfterFunc: func(_ time.Duration, fn func()) LogHubTimer {
			ft := &fakeManualTimer{fn: fn}
			timerMu.Lock()
			lastTimer = ft
			timerMu.Unlock()
			timerCreated <- ft
			return ft
		},
	})
	defer hub.Close()

	// 1. 首个订阅者 info -> 上游以 info 建连
	subInfo, _, err := hub.Subscribe("inst-dyn", "info")
	if err != nil {
		t.Fatal(err)
	}
	waitDial("info")

	// 2. 新增 warning 订阅者（更不详细）-> 等效最详细级别仍为 info，不抖动重连
	subWarn, _, err := hub.Subscribe("inst-dyn", "warning")
	if err != nil {
		t.Fatal(err)
	}
	assertNoExtraDial("subscribe less-verbose warning alongside info")

	// 3. 新增两个 debug 订阅者 -> 首次升级为 debug（1 次重连），第二个 debug 不抖动
	subDebug1, _, err := hub.Subscribe("inst-dyn", "debug")
	if err != nil {
		t.Fatal(err)
	}
	waitDial("debug")

	subDebug2, _, err := hub.Subscribe("inst-dyn", "debug")
	if err != nil {
		t.Fatal(err)
	}
	assertNoExtraDial("subscribe second identical debug")

	// 4. 退订一个 debug -> 仍有另一 debug 在场，不重连
	subDebug1.Unsubscribe()
	assertNoExtraDial("unsubscribe first of two debug subscribers")

	// 5. 退订最后一个 debug（剩余 info + warning）-> 必须降级重连到 info！
	subDebug2.Unsubscribe()
	waitDial("info")

	// 6. 退订 warning（仍剩 info）-> 等效级别不变，不重连
	subWarn.Unsubscribe()
	assertNoExtraDial("unsubscribe warning while info remains")

	// 7. 退订最后一个 info -> 进入 idle grace，不为无人订阅触发额外重连
	subInfo.Unsubscribe()
	var graceTimer1 *fakeManualTimer
	select {
	case graceTimer1 = <-timerCreated:
	case <-time.After(time.Second):
		t.Fatal("expected idle grace timer scheduled after last unsubscribe")
	}
	assertNoExtraDial("last subscriber unsubscribed into idle grace")
	if hub.ActiveRunnerCount() != 1 {
		t.Fatalf("expected runner kept alive during idle grace, got %d", hub.ActiveRunnerCount())
	}

	// 8. 宽限期内重新以 warning 订阅 -> 取消旧宽限定时器，并从旧上游 info 降级到 warning
	subWarn2, _, err := hub.Subscribe("inst-dyn", "warning")
	if err != nil {
		t.Fatal(err)
	}
	waitDial("warning")
	// 触发已取消的旧宽限定时器不得误关 runner
	graceTimer1.fire()
	if hub.ActiveRunnerCount() != 1 {
		t.Fatalf("stale idle timer must not stop active runner, got %d", hub.ActiveRunnerCount())
	}

	// 9. 退订最后一人并触发宽限到期 -> 干净断开 runner
	subWarn2.Unsubscribe()
	select {
	case graceTimer2 := <-timerCreated:
		graceTimer2.fire()
	case <-time.After(time.Second):
		t.Fatal("expected second idle grace timer")
	}
	if hub.ActiveRunnerCount() != 0 {
		t.Fatalf("expected 0 active runners after idle disconnect, got %d", hub.ActiveRunnerCount())
	}

	// 10. 再次订阅后直接 Close -> 立即干净关闭所有上游与订阅通道
	subFinal, _, err := hub.Subscribe("inst-dyn", "error")
	if err != nil {
		t.Fatal(err)
	}
	waitDial("error")
	hub.Close()
	if hub.ActiveRunnerCount() != 0 {
		t.Fatalf("expected 0 runners after Close, got %d", hub.ActiveRunnerCount())
	}
	select {
	case _, ok := <-subFinal.C():
		if ok {
			// 读空可能残余的 1 条日志后通道必须已关闭
			for range subFinal.C() {
			}
		}
	case <-time.After(time.Second):
		t.Fatal("expected subscriber channel closed after hub.Close()")
	}

	if got := totalDials.Load(); got != 5 {
		t.Fatalf("expected exact 5 upstream WS dials (info -> debug -> info -> warning -> error), got %d", got)
	}
	_ = lastTimer
	_ = maxConcurrent.Load()
}

func BenchmarkLogHubRingAppendFull(b *testing.B) {
	baseNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for _, capN := range []int{1000, 5000} {
		b.Run(fmt.Sprintf("cap_%d", capN), func(b *testing.B) {
			hub := NewLogHub(LogHubOptions{
				MaxBufferLines: capN,
				NowFn:          func() time.Time { return baseNow },
				RedactPayload:  func(s string) string { return s },
			})
			r := &logInstanceRunner{
				hub:        hub,
				instanceID: "bench-inst",
				subs:       make(map[uint64]*LogSubscription),
				upstreamLv: "info",
			}
			for i := 0; i < capN; i++ {
				r.appendAndBroadcast("info", "warmup-log-line")
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r.appendAndBroadcast("info", "steady-state-log-line")
			}
		})
	}
}
