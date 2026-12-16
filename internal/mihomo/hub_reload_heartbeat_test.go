package mihomo

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/coder/websocket"
)

type mutableTestResolver struct {
	mu  sync.RWMutex
	cfg map[string]*ConnectionConfig
}

func (r *mutableTestResolver) ResolveConnectionConfig(_ context.Context, instanceID string) (*ConnectionConfig, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.cfg[instanceID]
	if !ok || c == nil {
		return nil, ErrNotFound
	}
	cp := *c
	return &cp, nil
}

func (r *mutableTestResolver) set(instanceID string, cfg *ConnectionConfig) {
	r.mu.Lock()
	r.cfg[instanceID] = cfg
	r.mu.Unlock()
}

func TestHubReloadBetweenResolveAndActiveCancelReconnectsToNewConfig(t *testing.T) {
	var oldHits atomic.Int32
	oldSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		oldHits.Add(1)
		_ = ws.Write(r.Context(), websocket.MessageText, []byte(`{"connections":[]}`))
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
		_ = ws.Write(r.Context(), websocket.MessageText, []byte(`{"connections":[{"id":"from-new","upload":1,"download":2}]}`))
		<-r.Context().Done()
	}))
	defer newSrv.Close()

	res := &mutableTestResolver{
		cfg: map[string]*ConnectionConfig{
			"inst-reload": {InstanceID: "inst-reload", ControllerURL: oldSrv.URL, Enabled: true},
		},
	}
	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	hub := NewHub(HubOptions{
		Client:        NewReadOnlyClient(netMgr),
		Resolver:      res,
		ReconnectBase: 20 * time.Millisecond,
		ReconnectMax:  50 * time.Millisecond,
	})
	defer hub.Close()

	var fired atomic.Bool
	hub.afterResolveHook = func(instanceID string) {
		if fired.CompareAndSwap(false, true) {
			// 在 ResolveConnectionConfig 返回旧配置之后、登记 activeCancel 之前，
			// 切换配置到 newSrv 并触发 NotifyInstanceChanged。
			res.set(instanceID, &ConnectionConfig{
				InstanceID:    instanceID,
				ControllerURL: newSrv.URL,
				Enabled:       true,
			})
			hub.NotifyInstanceChanged(instanceID)
		}
	}

	sub, err := hub.Subscribe("inst-reload")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Unsubscribe()

	select {
	case <-newConnected:
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("hub failed to reconnect to new config after NotifyInstanceChanged in resolve-to-cancel window (oldHits=%d)", oldHits.Load())
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case snap := <-sub.C():
			if snap.Data != nil && len(snap.Data.Connections) == 1 && snap.Data.Connections[0].ID == "from-new" {
				return
			}
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatal("did not receive snapshot from new controller after reload")
}
