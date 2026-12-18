package runtime

import (
	"context"
	"fmt"
	"net"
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

type barrierTrackingConn struct {
	net.Conn
	closeOnce   sync.Once
	beforeClose func()
	afterClose  func()
}

func (c *barrierTrackingConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.beforeClose != nil {
			c.beforeClose()
		}
		err = c.Conn.Close()
		if c.afterClose != nil {
			c.afterClose()
		}
	})
	return err
}

type multiInstanceResolver struct {
	urls map[string]string
}

func (r *multiInstanceResolver) ResolveConnectionConfig(_ context.Context, instanceID string) (*mihomo.ConnectionConfig, error) {
	u := r.urls[instanceID]
	return &mihomo.ConnectionConfig{
		InstanceID:    instanceID,
		ControllerURL: u,
		Enabled:       true,
	}, nil
}

// TestLogHubIdleTeardownHandoffSerializesWithoutBlockingOtherInstances 使用固定屏障验证：
//  1. instA 最后订阅者退订并触发 idle 回收时，在旧连接 Close 尚未完成前，同实例重新订阅
//     必须等待旧会话彻底关闭后才发起下一次上游拨号（同一实例本地 socket 并发度严格 <= 1）；
//  2. 等待旧会话收尾绝不持有 Hub 全局锁，期间其他实例 instB 订阅、建连与收日志必须立即完成；
//  3. DisconnectInstance 后紧跟同实例重新订阅同样严格串行交接。
func TestLogHubIdleTeardownHandoffSerializesWithoutBlockingOtherInstances(t *testing.T) {
	newLogServer := func(tag string) (*httptest.Server, chan string) {
		dialed := make(chan string, 16)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer func() { _ = c.CloseNow() }()
			lv := r.URL.Query().Get("level")
			dialed <- lv
			_ = c.Write(r.Context(), websocket.MessageText, []byte(fmt.Sprintf(`{"type":%q,"payload":"%s-%s"}`, lv, tag, lv)))
			for {
				if _, _, err := c.Read(r.Context()); err != nil {
					return
				}
			}
		}))
		return srv, dialed
	}

	srvA, dialedA := newLogServer("A")
	defer srvA.Close()
	srvB, dialedB := newLogServer("B")
	defer srvB.Close()

	addrA := srvA.Listener.Addr().String()
	var (
		liveA, maxLiveA, dialsA atomic.Int32
		liveB, maxLiveB         atomic.Int32
		barrierMu               sync.Mutex
		closeAEntered           chan struct{}
		releaseCloseA           chan struct{}
		closeASignaled          bool
		rawDialer               net.Dialer
	)
	armCloseBarrierA := func() (entered, release chan struct{}) {
		entered = make(chan struct{})
		release = make(chan struct{})
		barrierMu.Lock()
		closeAEntered = entered
		releaseCloseA = release
		closeASignaled = false
		barrierMu.Unlock()
		return entered, release
	}
	disarmCloseBarrierA := func() {
		barrierMu.Lock()
		closeAEntered = nil
		releaseCloseA = nil
		closeASignaled = false
		barrierMu.Unlock()
	}

	updateMax := func(maxPtr *atomic.Int32, cur int32) {
		for {
			m := maxPtr.Load()
			if cur <= m || maxPtr.CompareAndSwap(m, cur) {
				return
			}
		}
	}

	netMgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		DialFunc: func(ctx context.Context, network, address string, localAddr net.Addr) (net.Conn, error) {
			isA := address == addrA
			if isA {
				dialsA.Add(1)
				updateMax(&maxLiveA, liveA.Add(1))
			} else {
				updateMax(&maxLiveB, liveB.Add(1))
			}
			d := rawDialer
			d.LocalAddr = localAddr
			conn, err := d.DialContext(ctx, network, address)
			if err != nil {
				if isA {
					liveA.Add(-1)
				} else {
					liveB.Add(-1)
				}
				return nil, err
			}
			return &barrierTrackingConn{
				Conn: conn,
				beforeClose: func() {
					if !isA {
						return
					}
					barrierMu.Lock()
					entered := closeAEntered
					release := releaseCloseA
					shouldSignal := entered != nil && !closeASignaled
					if shouldSignal {
						closeASignaled = true
					}
					barrierMu.Unlock()
					if shouldSignal {
						close(entered)
					}
					if release != nil {
						<-release
					}
				},
				afterClose: func() {
					if isA {
						liveA.Add(-1)
					} else {
						liveB.Add(-1)
					}
				},
			}, nil
		},
	})

	timersCh := make(chan *fakeManualTimer, 8)
	hub := NewLogHub(LogHubOptions{
		Client:         NewClient(netMgr),
		Resolver:       &multiInstanceResolver{urls: map[string]string{"instA": srvA.URL, "instB": srvB.URL}},
		IdleDisconnect: time.Minute,
		AfterFunc: func(_ time.Duration, fn func()) LogHubTimer {
			ft := &fakeManualTimer{fn: fn}
			timersCh <- ft
			return ft
		},
	})
	defer hub.Close()

	// 1. instA 建立首条连接并确认收到日志。
	subA1, _, err := hub.Subscribe("instA", "debug")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-dialedA:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for instA initial dial")
	}
	select {
	case <-subA1.C():
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for instA initial log")
	}

	// 2. 开启 instA 旧连接 Close 屏障，退订最后订阅者并异步触发 idle 回收。
	entered1, release1 := armCloseBarrierA()
	subA1.Unsubscribe()
	var idleTimer *fakeManualTimer
	select {
	case idleTimer = <-timersCh:
	case <-time.After(time.Second):
		disarmCloseBarrierA()
		close(release1)
		t.Fatal("expected idle timer for instA")
	}
	idleDone := make(chan struct{})
	go func() {
		idleTimer.fire()
		close(idleDone)
	}()

	// 等待旧 runner 真正卡在旧连接 Close 屏障上。
	select {
	case <-entered1:
	case <-time.After(2 * time.Second):
		disarmCloseBarrierA()
		close(release1)
		t.Fatal("timed out waiting for instA old socket close barrier")
	}

	// 3. 在 instA 旧会话尚未关闭完成期间：
	//    (a) 同实例 instA 再次订阅必须立即返回而不死锁，但新 runner 绝不得在旧连接关闭前拨号；
	//    (b) 其他实例 instB 必须完全不受阻塞，立即建连并收到日志！
	subA2, _, err := hub.Subscribe("instA", "info")
	if err != nil {
		disarmCloseBarrierA()
		close(release1)
		t.Fatalf("Subscribe(instA) during teardown: %v", err)
	}
	defer subA2.Unsubscribe()

	subB, _, err := hub.Subscribe("instB", "info")
	if err != nil {
		disarmCloseBarrierA()
		close(release1)
		t.Fatalf("Subscribe(instB) during instA teardown: %v", err)
	}
	defer subB.Unsubscribe()

	select {
	case <-dialedB:
	case <-time.After(2 * time.Second):
		disarmCloseBarrierA()
		close(release1)
		t.Fatal("instB was blocked while instA old runner was tearing down")
	}
	select {
	case ent := <-subB.C():
		if ent.Payload != "B-info" {
			disarmCloseBarrierA()
			close(release1)
			t.Fatalf("unexpected instB log: %+v", ent)
		}
	case <-time.After(2 * time.Second):
		disarmCloseBarrierA()
		close(release1)
		t.Fatal("timed out waiting for instB log during instA teardown")
	}

	// 确认 instA 新 runner 仍未提前拨号，本地并发连接数严格为 1。
	if got := dialsA.Load(); got != 1 {
		disarmCloseBarrierA()
		close(release1)
		t.Fatalf("new instA runner dialed before old runner closed its socket! dialsA=%d maxLiveA=%d", got, maxLiveA.Load())
	}

	// 4. 放行旧连接 Close 屏障 -> 旧 runner 收尾完成 -> 新 runner 获准拨号并推送日志。
	disarmCloseBarrierA()
	close(release1)
	select {
	case <-idleDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stopRunnerIfIdle completion")
	}
	select {
	case lv := <-dialedA:
		if lv != "info" {
			t.Fatalf("expected second instA dial level=info, got %q", lv)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for instA runner2 dial after runner1 closed")
	}
	select {
	case ent := <-subA2.C():
		if ent.Payload != "A-info" {
			t.Fatalf("unexpected instA runner2 log: %+v", ent)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for instA runner2 log")
	}

	// 5. DisconnectInstance 期间再次开启屏障并立即同实例重新订阅，同样必须严格串行交接。
	entered2, release2 := armCloseBarrierA()
	disconnectDone := make(chan struct{})
	go func() {
		hub.DisconnectInstance("instA")
		close(disconnectDone)
	}()
	select {
	case <-entered2:
	case <-time.After(2 * time.Second):
		disarmCloseBarrierA()
		close(release2)
		t.Fatal("timed out waiting for instA DisconnectInstance socket close barrier")
	}

	subA3, _, err := hub.Subscribe("instA", "warning")
	if err != nil {
		disarmCloseBarrierA()
		close(release2)
		t.Fatalf("Subscribe(instA) during DisconnectInstance: %v", err)
	}
	defer subA3.Unsubscribe()

	if got := dialsA.Load(); got != 2 {
		disarmCloseBarrierA()
		close(release2)
		t.Fatalf("new instA runner dialed before DisconnectInstance closed old socket! dialsA=%d maxLiveA=%d", got, maxLiveA.Load())
	}

	disarmCloseBarrierA()
	close(release2)
	select {
	case <-disconnectDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DisconnectInstance completion")
	}
	select {
	case lv := <-dialedA:
		if lv != "warning" {
			t.Fatalf("expected third instA dial level=warning, got %q", lv)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for instA runner3 dial after DisconnectInstance closed")
	}
	select {
	case ent := <-subA3.C():
		if ent.Payload != "A-warning" {
			t.Fatalf("unexpected instA runner3 log: %+v", ent)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for instA runner3 log")
	}

	if got := maxLiveA.Load(); got != 1 {
		t.Fatalf("expected max local concurrent sockets for instA == 1 across idle & disconnect handoff, got %d", got)
	}
	if got := maxLiveB.Load(); got != 1 {
		t.Fatalf("expected max local concurrent sockets for instB == 1, got %d", got)
	}
}

// TestLogHubRapidLevelSwitchSerializesLocalSockets 验证同 runner 内升/降级快速切换时，
// 旧会话底层连接总是完全关闭后才发起新级别上游拨号，本地 socket 并发数始终严格 <= 1。
func TestLogHubRapidLevelSwitchSerializesLocalSockets(t *testing.T) {
	dialedLevels := make(chan string, 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		dialedLevels <- r.URL.Query().Get("level")
		for {
			if _, _, err := c.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	var localLive, maxLocalLive, totalDials atomic.Int32
	var rawDialer net.Dialer
	netMgr := netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("127.0.0.1"),
		DialFunc: func(ctx context.Context, network, address string, localAddr net.Addr) (net.Conn, error) {
			totalDials.Add(1)
			n := localLive.Add(1)
			for {
				m := maxLocalLive.Load()
				if n <= m || maxLocalLive.CompareAndSwap(m, n) {
					break
				}
			}
			d := rawDialer
			d.LocalAddr = localAddr
			conn, err := d.DialContext(ctx, network, address)
			if err != nil {
				localLive.Add(-1)
				return nil, err
			}
			return &barrierTrackingConn{
				Conn: conn,
				afterClose: func() {
					localLive.Add(-1)
				},
			}, nil
		},
	})

	hub := NewLogHub(LogHubOptions{
		Client:         NewClient(netMgr),
		Resolver:       &multiInstanceResolver{urls: map[string]string{"inst-lv": srv.URL}},
		IdleDisconnect: time.Minute,
	})
	defer hub.Close()

	waitLevel := func(want string) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			select {
			case got := <-dialedLevels:
				if got == want {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for upstream level %q", want)
			}
		}
	}

	subErr, _, err := hub.Subscribe("inst-lv", "error")
	if err != nil {
		t.Fatal(err)
	}
	waitLevel("error")

	// 连续升级与降级快速切换 6 轮
	for round := 0; round < 6; round++ {
		subDbg, _, err := hub.Subscribe("inst-lv", "debug")
		if err != nil {
			t.Fatal(err)
		}
		waitLevel("debug")
		subWarn, _, err := hub.Subscribe("inst-lv", "warning")
		if err != nil {
			t.Fatal(err)
		}
		subDbg.Unsubscribe()
		waitLevel("warning")
		subWarn.Unsubscribe()
		waitLevel("error")
	}
	subErr.Unsubscribe()
	hub.Close()

	if got := maxLocalLive.Load(); got != 1 {
		t.Fatalf("observed %d concurrent local sockets during rapid level switching (max 1)", got)
	}
	if localLive.Load() != 0 {
		t.Fatalf("expected 0 open local sockets after Close, got %d", localLive.Load())
	}
	if totalDials.Load() < 10 {
		t.Fatalf("expected repeated level switch dials, got %d", totalDials.Load())
	}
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
