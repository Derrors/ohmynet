package runtime

import (
	"context"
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

type mutableLogResolver struct {
	mu  sync.RWMutex
	cfg map[string]*mihomo.ConnectionConfig
}

func (r *mutableLogResolver) ResolveConnectionConfig(_ context.Context, instanceID string) (*mihomo.ConnectionConfig, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.cfg[instanceID]
	if !ok || c == nil {
		return nil, mihomo.ErrNotFound
	}
	cp := *c
	return &cp, nil
}

func (r *mutableLogResolver) set(instanceID string, cfg *mihomo.ConnectionConfig) {
	r.mu.Lock()
	r.cfg[instanceID] = cfg
	r.mu.Unlock()
}

func TestLogHubReloadBetweenResolveAndActiveCleanReconnectsToNewConfig(t *testing.T) {
	var oldHits atomic.Int32
	oldSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		oldHits.Add(1)
		_ = ws.Write(r.Context(), websocket.MessageText, []byte(`{"type":"info","payload":"from-old"}`))
		<-r.Context().Done()
	}))
	defer oldSrv.Close()

	newConnected := make(chan struct{}, 1)
	newSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		select {
		case newConnected <- struct{}{}:
		default:
		}
		_ = ws.Write(r.Context(), websocket.MessageText, []byte(`{"type":"info","payload":"from-new"}`))
		<-r.Context().Done()
	}))
	defer newSrv.Close()

	res := &mutableLogResolver{
		cfg: map[string]*mihomo.ConnectionConfig{
			"inst-log-reload": {InstanceID: "inst-log-reload", ControllerURL: oldSrv.URL, Enabled: true},
		},
	}
	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	hub := NewLogHub(LogHubOptions{
		Client:         NewClient(netMgr),
		Resolver:       res,
		IdleDisconnect: time.Minute,
		ReconnectBase:  20 * time.Millisecond,
		ReconnectMax:   50 * time.Millisecond,
	})
	defer hub.Close()

	var fired atomic.Bool
	hub.afterResolveHook = func(instanceID string) {
		if fired.CompareAndSwap(false, true) {
			res.set(instanceID, &mihomo.ConnectionConfig{
				InstanceID:    instanceID,
				ControllerURL: newSrv.URL,
				Enabled:       true,
			})
			hub.NotifyInstanceChanged(instanceID)
		}
	}

	sub, _, err := hub.Subscribe("inst-log-reload", "info")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Unsubscribe()

	select {
	case <-newConnected:
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("log hub failed to reconnect to new config after NotifyInstanceChanged in resolve-to-cancel window (oldHits=%d)", oldHits.Load())
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case ent := <-sub.C():
			if ent.Payload == "from-new" {
				return
			}
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatal("did not receive log entry from new controller after reload")
}

func TestLogHubHeartbeatClosesHalfOpenAndReconnectsWhileSilentPongStaysAlive(t *testing.T) {
	t.Run("half_open_without_pong_closes_and_reconnects", func(t *testing.T) {
		var attempts atomic.Int32
		firstConnected := make(chan struct{}, 1)
		reconnected := make(chan struct{}, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ws, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer ws.CloseNow()

			n := attempts.Add(1)
			if n == 1 {
				select {
				case firstConnected <- struct{}{}:
				default:
				}
				// 第一次连接模拟半开：不调用 ws.Read，因此不会回应任何 Ping 控制帧。
				<-r.Context().Done()
				return
			}
			// 第二次重连后正常消费控制帧（自动回 Pong）并推送日志。
			go func() {
				for {
					if _, _, err := ws.Read(r.Context()); err != nil {
						return
					}
				}
			}()
			select {
			case reconnected <- struct{}{}:
			default:
			}
			_ = ws.Write(r.Context(), websocket.MessageText, []byte(`{"type":"info","payload":"recovered-after-half-open"}`))
			<-r.Context().Done()
		}))
		defer srv.Close()

		var clockMu sync.Mutex
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		nowFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		advance := func(d time.Duration) {
			clockMu.Lock()
			now = now.Add(d)
			clockMu.Unlock()
		}

		tickCh := make(chan time.Time)
		pingResults := make(chan error, 8)

		res := &mutableLogResolver{
			cfg: map[string]*mihomo.ConnectionConfig{
				"inst-half-open": {InstanceID: "inst-half-open", ControllerURL: srv.URL, Enabled: true},
			},
		}
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
		hub := NewLogHub(LogHubOptions{
			Client:            NewClient(netMgr),
			Resolver:          res,
			IdleDisconnect:    time.Minute,
			HeartbeatInterval: time.Second,
			HeartbeatTimeout:  120 * time.Millisecond,
			ReconnectBase:     10 * time.Millisecond,
			ReconnectMax:      30 * time.Millisecond,
			NowFn:             nowFn,
		})
		hub.heartbeatTickCh = tickCh
		hub.heartbeatPingTimeout = 40 * time.Millisecond
		hub.onHeartbeatPing = func(err error) {
			select {
			case pingResults <- err:
			default:
			}
		}
		defer hub.Close()

		sub, _, err := hub.Subscribe("inst-half-open", "info")
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Unsubscribe()

		select {
		case <-firstConnected:
		case <-time.After(3 * time.Second):
			t.Fatal("initial half-open WS did not connect")
		}

		// 第 1 次节拍（未推进时钟）：借无缓冲 tickCh 同步确保 StartWSHeartbeat 已完成初始 Touch(t0)，
		// 同时半开对端不回 Pong 导致 Ping 失败。
		select {
		case tickCh <- nowFn():
		case <-time.After(3 * time.Second):
			t.Fatal("heartbeat loop did not consume tick #1")
		}
		select {
		case pErr := <-pingResults:
			if pErr == nil {
				t.Fatal("expected half-open Ping to fail without Pong")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for half-open Ping failure on tick #1")
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("connection closed prematurely before HeartbeatTimeout (attempts=%d)", got)
		}

		// 第 2 次节拍：推进 50ms (< 120ms)，半开 Ping 仍失败且不得刷新活跃时间。
		advance(50 * time.Millisecond)
		select {
		case tickCh <- nowFn():
		case <-time.After(3 * time.Second):
			t.Fatal("heartbeat loop did not consume tick #2")
		}
		select {
		case pErr := <-pingResults:
			if pErr == nil {
				t.Fatal("expected half-open Ping to fail without Pong on tick #2")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for half-open Ping failure on tick #2")
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("connection closed prematurely at 50ms < 120ms (attempts=%d)", got)
		}

		// 第 3 次节拍：累计静默时间达到 130ms > 120ms，心跳看门狗必须确定性断连并触发重连。
		advance(80 * time.Millisecond)
		select {
		case tickCh <- nowFn():
		case <-time.After(3 * time.Second):
			t.Fatal("heartbeat loop did not consume tick #3")
		}

		select {
		case <-reconnected:
		case <-time.After(3 * time.Second):
			t.Fatalf("log hub did not terminate and reconnect half-open WS session (attempts=%d)", attempts.Load())
		}

		select {
		case ent := <-sub.C():
			if ent.Payload != "recovered-after-half-open" {
				t.Fatalf("unexpected log payload after reconnect: %q", ent.Payload)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("did not receive log entry after half-open reconnect")
		}
	})

	t.Run("silent_log_stream_with_pong_stays_connected", func(t *testing.T) {
		var attempts atomic.Int32
		connected := make(chan struct{}, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ws, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer ws.CloseNow()
			attempts.Add(1)
			select {
			case connected <- struct{}{}:
			default:
			}
			// 保持只读控制帧（自动回 Pong），但故意不发送任何日志消息，验证静默日志流不会被误杀。
			for {
				if _, _, err := ws.Read(r.Context()); err != nil {
					return
				}
			}
		}))
		defer srv.Close()

		var clockMu sync.Mutex
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		nowFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		advance := func(d time.Duration) {
			clockMu.Lock()
			now = now.Add(d)
			clockMu.Unlock()
		}

		tickCh := make(chan time.Time)
		pingResults := make(chan error, 8)

		res := &mutableLogResolver{
			cfg: map[string]*mihomo.ConnectionConfig{
				"inst-silent-ok": {InstanceID: "inst-silent-ok", ControllerURL: srv.URL, Enabled: true},
			},
		}
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
		hub := NewLogHub(LogHubOptions{
			Client:            NewClient(netMgr),
			Resolver:          res,
			IdleDisconnect:    time.Minute,
			HeartbeatInterval: time.Second,
			HeartbeatTimeout:  100 * time.Millisecond,
			ReconnectBase:     10 * time.Millisecond,
			ReconnectMax:      30 * time.Millisecond,
			NowFn:             nowFn,
		})
		hub.heartbeatTickCh = tickCh
		hub.heartbeatPingTimeout = 3 * time.Second
		hub.onHeartbeatPing = func(err error) {
			select {
			case pingResults <- err:
			default:
			}
		}
		defer hub.Close()

		sub, _, err := hub.Subscribe("inst-silent-ok", "info")
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Unsubscribe()

		select {
		case <-connected:
		case <-time.After(3 * time.Second):
			t.Fatal("silent log WS did not connect")
		}

		// 先在 t0 同步一次节拍，确保初始 Touch(t0) 已完成，再推进 5 个心跳周期（每周期 60ms < 100ms，累计 300ms = 3x HeartbeatTimeout，期间无任何业务日志）：
		// 每次 Ping 收到健康 Pong 后都会刷新活跃时间，因此同一条连接必须保持存活且零重连。
		select {
		case tickCh <- nowFn():
		case <-time.After(3 * time.Second):
			t.Fatal("heartbeat loop did not consume initial sync tick")
		}
		select {
		case pErr := <-pingResults:
			if pErr != nil {
				t.Fatalf("expected healthy Pong on initial sync tick, got err=%v", pErr)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for Pong on initial sync tick")
		}
		for i := 1; i <= 5; i++ {
			advance(60 * time.Millisecond)
			select {
			case tickCh <- nowFn():
			case <-time.After(3 * time.Second):
				t.Fatalf("heartbeat loop did not consume tick #%d (attempts=%d)", i, attempts.Load())
			}
			select {
			case pErr := <-pingResults:
				if pErr != nil {
					t.Fatalf("expected healthy Pong on tick #%d, got err=%v (attempts=%d)", i, pErr, attempts.Load())
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out waiting for Pong on tick #%d", i)
			}
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("silent log stream with healthy Pong should stay connected without reconnecting, got attempts=%d", got)
		}
	})
}
