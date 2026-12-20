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
	t.Parallel()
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

func TestHubStampsSessionAndCompleteSeqSkippingNilHeartbeats(t *testing.T) {
	t.Parallel()
	var connNum atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		n := connNum.Add(1)
		if n == 1 {
			// 第 1 次会话：完整帧 #1 -> 仅 memory 心跳帧（不递增 CompleteSeq）-> 完整帧 #2 -> 断开触发重连。
			_ = ws.Write(r.Context(), websocket.MessageText, []byte(`{"connections":[{"id":"c1","upload":10,"download":20}]}`))
			_ = ws.Write(r.Context(), websocket.MessageText, []byte(`{"memory":1024}`))
			_ = ws.Write(r.Context(), websocket.MessageText, []byte(`{"connections":[{"id":"c1","upload":30,"download":40}]}`))
			time.Sleep(80 * time.Millisecond)
			_ = ws.Close(websocket.StatusNormalClosure, "reconnect test")
			return
		}
		// 第 2 次会话：新 SessionID，CompleteSeq 从 1 重新计数。
		_ = ws.Write(r.Context(), websocket.MessageText, []byte(`{"connections":[{"id":"c2","upload":5,"download":6}]}`))
		<-r.Context().Done()
	}))
	defer srv.Close()

	res := &mutableTestResolver{
		cfg: map[string]*ConnectionConfig{
			"inst-seq": {InstanceID: "inst-seq", ControllerURL: srv.URL, Enabled: true},
		},
	}
	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	hub := NewHub(HubOptions{
		Client:        NewReadOnlyClient(netMgr),
		Resolver:      res,
		ReconnectBase: 15 * time.Millisecond,
		ReconnectMax:  30 * time.Millisecond,
	})
	defer hub.Close()

	sub, err := hub.Subscribe("inst-seq")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Unsubscribe()

	var (
		firstSession uint64
		seenSeq1     bool
		seenSeq2     bool
		seenNewSess  bool
	)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !seenNewSess {
		select {
		case snap, ok := <-sub.C():
			if !ok {
				t.Fatal("subscription channel closed unexpectedly")
			}
			if snap.SessionID == 0 {
				t.Fatalf("expected non-zero SessionID, got %+v", snap)
			}
			if firstSession == 0 {
				firstSession = snap.SessionID
			}
			if snap.Data == nil || snap.Data.Connections == nil {
				if snap.CompleteSeq != 0 {
					t.Fatalf("nil-connections heartbeat must not advance CompleteSeq, got %+v", snap)
				}
				continue
			}
			if snap.SessionID == firstSession {
				switch snap.CompleteSeq {
				case 1:
					seenSeq1 = true
				case 2:
					seenSeq2 = true
				default:
					t.Fatalf("unexpected CompleteSeq in first session: %+v", snap)
				}
			} else {
				if snap.SessionID <= firstSession {
					t.Fatalf("reconnect SessionID did not advance: first=%d next=%d", firstSession, snap.SessionID)
				}
				if snap.CompleteSeq != 1 {
					t.Fatalf("expected CompleteSeq=1 on fresh session, got %+v", snap)
				}
				seenNewSess = true
			}
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !seenSeq1 && !seenSeq2 {
		t.Fatal("expected at least one complete snapshot from first session")
	}
	if !seenNewSess {
		t.Fatal("expected snapshot from reconnected session with incremented SessionID")
	}
}
