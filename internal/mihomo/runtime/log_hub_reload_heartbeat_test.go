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
		reconnected := make(chan struct{}, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ws, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer ws.CloseNow()

			n := attempts.Add(1)
			if n == 1 {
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
			HeartbeatInterval: 40 * time.Millisecond,
			HeartbeatTimeout:  120 * time.Millisecond,
			ReconnectBase:     20 * time.Millisecond,
			ReconnectMax:      50 * time.Millisecond,
		})
		defer hub.Close()

		sub, _, err := hub.Subscribe("inst-half-open", "info")
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Unsubscribe()

		select {
		case <-reconnected:
		case <-time.After(1500 * time.Millisecond):
			t.Fatalf("log hub did not terminate and reconnect half-open WS session (attempts=%d)", attempts.Load())
		}

		select {
		case ent := <-sub.C():
			if ent.Payload != "recovered-after-half-open" {
				t.Fatalf("unexpected log payload after reconnect: %q", ent.Payload)
			}
		case <-time.After(1500 * time.Millisecond):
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
			HeartbeatInterval: 40 * time.Millisecond,
			HeartbeatTimeout:  120 * time.Millisecond,
			ReconnectBase:     20 * time.Millisecond,
			ReconnectMax:      50 * time.Millisecond,
		})
		defer hub.Close()

		sub, _, err := hub.Subscribe("inst-silent-ok", "info")
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Unsubscribe()

		select {
		case <-connected:
		case <-time.After(2 * time.Second):
			t.Fatal("silent log WS did not connect")
		}

		// 等待远超 HeartbeatTimeout (120ms) 的时间，确认连接没有被断开重连。
		time.Sleep(320 * time.Millisecond)
		if got := attempts.Load(); got != 1 {
			t.Fatalf("silent log stream with healthy Pong should stay connected without reconnecting, got attempts=%d", got)
		}
	})
}
