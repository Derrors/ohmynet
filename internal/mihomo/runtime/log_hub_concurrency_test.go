package runtime_test

import (
	"net/http"
	"net/http/httptest"
	goruntime "runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mruntime "github.com/Derrors/ohmynet/internal/mihomo/runtime"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/coder/websocket"
)

// 并发订阅/退订 + 极短空闲断连，验证：(1) 同一时刻每实例最多 1 条上游 WS；(2) 全部退订后 runner 清理；(3) 无 goroutine 泄漏。
func TestLogHubConcurrentSubUnsub(t *testing.T) {
	var live, maxLive atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		n := live.Add(1)
		for {
			m := maxLive.Load()
			if n <= m || maxLive.CompareAndSwap(m, n) {
				break
			}
		}
		defer live.Add(-1)
		defer func() { _ = c.CloseNow() }()
		// 读取直到客户端关闭
		for {
			if _, _, err := c.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	before := goruntime.NumGoroutine()
	hub := mruntime.NewLogHub(mruntime.LogHubOptions{
		Client:         mruntime.NewClient(netx.NewManager(netx.Config{})),
		Resolver:       &staticLogHubResolver{url: srv.URL},
		IdleDisconnect: time.Millisecond,
	})

	levels := []string{"debug", "info", "warning", "error", "silent"}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				sub, _, err := hub.Subscribe("inst1", levels[(g+i)%len(levels)])
				if err != nil {
					t.Error(err)
					return
				}
				if i%7 == 0 {
					time.Sleep(2 * time.Millisecond)
				}
				sub.Unsubscribe()
				sub.Unsubscribe() // 幂等
			}
		}(g)
	}
	wg.Wait()

	deadline := time.Now().Add(3 * time.Second)
	for hub.ActiveRunnerCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := hub.ActiveRunnerCount(); n != 0 {
		t.Errorf("runner not cleaned up after all unsubscribed: %d", n)
	}
	for live.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := live.Load(); n != 0 {
		t.Errorf("upstream WS still open: %d", n)
	}
	if m := maxLive.Load(); m > 1 {
		t.Errorf("observed %d concurrent upstream WS for one instance (max 1)", m)
	}
	hub.Close()
	srv.CloseClientConnections()
	leakDeadline := time.Now().Add(3 * time.Second)
	for goruntime.NumGoroutine() > before+3 && time.Now().Before(leakDeadline) {
		goruntime.Gosched()
		time.Sleep(10 * time.Millisecond)
	}
	if after := goruntime.NumGoroutine(); after > before+3 {
		buf := make([]byte, 1<<16)
		n := goruntime.Stack(buf, true)
		t.Errorf("goroutine leak: before=%d after=%d\n%s", before, after, buf[:n])
	}
}
