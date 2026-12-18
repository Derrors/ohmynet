package runtime_test

import (
	"context"
	"net"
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

type ownershipTrackingConn struct {
	net.Conn
	closeOnce sync.Once
	onClosed  func()
}

func (c *ownershipTrackingConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClosed != nil {
			c.onClosed()
		}
	})
	return err
}

// 并发订阅/退订 + 极短空闲断连，验证：
//  1. 直接观测客户端本地连接所有权（DialFunc + Close），同一时刻每实例严格最多 1 条在途/存活上游 WS 连接
//     （剥离服务端 handler defer 记账延后造成的假重叠干扰，直测真实本地 socket 生命周期）；
//  2. 全部退订后 runner 与服务端上游 WS 均彻底收尾清理；
//  3. 无 goroutine 泄漏。
func TestLogHubConcurrentSubUnsub(t *testing.T) {
	var peerLive atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		peerLive.Add(1)
		defer peerLive.Add(-1)
		defer func() { _ = c.CloseNow() }()
		// 读取直到客户端关闭
		for {
			if _, _, err := c.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	var localLive, maxLocalLive, totalLocalDials atomic.Int32
	var rawDialer net.Dialer
	netMgr := netx.NewManager(netx.Config{
		DialFunc: func(ctx context.Context, network, address string, localAddr net.Addr) (net.Conn, error) {
			totalLocalDials.Add(1)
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
			return &ownershipTrackingConn{
				Conn: conn,
				onClosed: func() {
					localLive.Add(-1)
				},
			}, nil
		},
	})

	before := goruntime.NumGoroutine()
	hub := mruntime.NewLogHub(mruntime.LogHubOptions{
		Client:         mruntime.NewClient(netMgr),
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
	for (localLive.Load() != 0 || peerLive.Load() != 0) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := localLive.Load(); n != 0 {
		t.Errorf("local upstream socket still open: %d", n)
	}
	if n := peerLive.Load(); n != 0 {
		t.Errorf("upstream WS peer handler still open: %d", n)
	}
	if totalLocalDials.Load() == 0 {
		t.Errorf("expected at least 1 upstream WS dial to be observed")
	}
	if m := maxLocalLive.Load(); m > 1 {
		t.Errorf("observed %d concurrent local upstream WS sockets for one instance (max 1)", m)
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
