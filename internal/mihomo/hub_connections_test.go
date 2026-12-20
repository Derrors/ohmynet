package mihomo_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/coder/websocket"
)

type singleConnConfigResolver struct {
	cfg *mihomo.ConnectionConfig
}

func (r *singleConnConfigResolver) ResolveConnectionConfig(_ context.Context, _ string) (*mihomo.ConnectionConfig, error) {
	return r.cfg, nil
}

// TestHubConnectionsAllPathsSingleflightAndSizeLimit 验证活动连接快照的全部回退路径、singleflight 与体积上限：
//  1. Hub 中有活跃 runner 且 WS 快照 <= 5 秒：直接复用，不发起 HTTP 请求；
//  2. 无 runner（未开启 collect_traffic）：回退 GET /connections，缓存 10 秒，并发请求经 singleflight 合并为 1 次；
//  3. 有 runner 但最新快照已超过 5 秒：走 HTTP 回退；
//  4. 响应体超过 16 MiB 时报错（不截断继续使用）。
func TestHubConnectionsAllPathsSingleflightAndSizeLimit(t *testing.T) {
	t.Parallel()
	var httpGetCount atomic.Int32
	var wsSent atomic.Bool
	var sendOversized atomic.Bool
	var delayHTTP atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connections" {
			http.NotFound(w, r)
			return
		}
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer func() { _ = c.Close(websocket.StatusNormalClosure, "") }()
			payload, _ := json.Marshal(mihomo.ConnectionsData{
				DownloadTotal: 100,
				UploadTotal:   50,
				Connections: []mihomo.Connection{
					{ID: "ws-conn-1", Rule: "MATCH", Chains: []string{"Proxy"}},
				},
			})
			_ = c.Write(r.Context(), websocket.MessageText, payload)
			wsSent.Store(true)
			<-r.Context().Done()
			return
		}

		httpGetCount.Add(1)
		if delayHTTP.Load() {
			time.Sleep(80 * time.Millisecond)
		}
		if sendOversized.Load() {
			w.Header().Set("Content-Type", "application/json")
			// 超过 16 MiB 的响应体
			chunk := strings.Repeat("a", 1024*1024)
			for i := 0; i < 17; i++ {
				_, _ = w.Write([]byte(chunk))
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mihomo.ConnectionsData{
			DownloadTotal: 200,
			UploadTotal:   80,
			Connections: []mihomo.Connection{
				{ID: "http-conn-1", Rule: "DOMAIN-SUFFIX", Chains: []string{"DIRECT"}},
			},
		})
	}))
	defer srv.Close()

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	netMgr := netx.NewManager(netx.Config{})
	hub := mihomo.NewHub(mihomo.HubOptions{
		Client:   mihomo.NewReadOnlyClient(netMgr),
		Resolver: &singleConnConfigResolver{cfg: &mihomo.ConnectionConfig{InstanceID: "inst1", ControllerURL: srv.URL, Enabled: true}},
		NowFn:    nowFn,
	})
	defer hub.Close()

	ctx := context.Background()

	// 场景 A：无 runner（collect_traffic=false）+ 并发 singleflight 合并 + 10 秒缓存
	delayHTTP.Store(true)
	var wg sync.WaitGroup
	errs := make([]error, 10)
	snaps := make([]*mihomo.Snapshot, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			snaps[idx], errs[idx] = hub.GetConnectionsSnapshot(ctx, "inst1")
		}(i)
	}
	wg.Wait()
	delayHTTP.Store(false)

	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d failed: %v", i, err)
		}
		if snaps[i] == nil || snaps[i].Data == nil || len(snaps[i].Data.Connections) != 1 || snaps[i].Data.Connections[0].ID != "http-conn-1" {
			t.Fatalf("unexpected fallback snapshot: %+v", snaps[i])
		}
	}
	if got := httpGetCount.Load(); got != 1 {
		t.Fatalf("A1 singleflight expected exactly 1 upstream GET /connections for 10 concurrent callers, got %d", got)
	}

	// 8 秒后仍在 10 秒缓存内，不触发新请求
	advance(8 * time.Second)
	if _, err := hub.GetConnectionsSnapshot(ctx, "inst1"); err != nil {
		t.Fatalf("cached snapshot failed: %v", err)
	}
	if got := httpGetCount.Load(); got != 1 {
		t.Fatalf("expected 10s cache hit, got %d HTTP calls", got)
	}

	// 超过 10 秒缓存失效，触发第 2 次 HTTP 请求
	advance(3 * time.Second)
	if _, err := hub.GetConnectionsSnapshot(ctx, "inst1"); err != nil {
		t.Fatalf("post-TTL fallback failed: %v", err)
	}
	if got := httpGetCount.Load(); got != 2 {
		t.Fatalf("expected 2nd HTTP call after 10s TTL, got %d", got)
	}

	// 场景 B：有活跃 runner 且快照鲜度 <= 5 秒 -> 直接复用 WS 快照，零 HTTP 请求
	sub, err := hub.Subscribe("inst1")
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Unsubscribe()
	select {
	case <-sub.C():
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for WS snapshot")
	}

	snapWS, err := hub.GetConnectionsSnapshot(ctx, "inst1")
	if err != nil {
		t.Fatalf("GetConnectionsSnapshot(active runner): %v", err)
	}
	if snapWS.Data == nil || len(snapWS.Data.Connections) != 1 || snapWS.Data.Connections[0].ID != "ws-conn-1" {
		t.Fatalf("expected WS snapshot ws-conn-1, got %+v", snapWS)
	}
	if got := httpGetCount.Load(); got != 2 {
		t.Fatalf("active fresh runner should NOT trigger HTTP GET, got %d calls", got)
	}

	// 场景 C：runner 快照超过 5 秒 -> 自动回退 HTTP GET /connections
	hub.InvalidateConnectionsCache("inst1")
	advance(6 * time.Second)
	snapStale, err := hub.GetConnectionsSnapshot(ctx, "inst1")
	if err != nil {
		t.Fatalf("GetConnectionsSnapshot(stale runner): %v", err)
	}
	if snapStale.Data == nil || len(snapStale.Data.Connections) != 1 || snapStale.Data.Connections[0].ID != "http-conn-1" {
		t.Fatalf("expected HTTP fallback snapshot when WS snapshot > 5s stale, got %+v", snapStale)
	}
	if got := httpGetCount.Load(); got != 3 {
		t.Fatalf("expected 3rd HTTP call on stale runner snapshot, got %d", got)
	}

	// 场景 D：响应体超过 16 MiB 必须报错（不截断继续使用）
	hub.InvalidateConnectionsCache("inst1")
	sendOversized.Store(true)
	if _, err := hub.GetConnectionsSnapshot(ctx, "inst1"); err == nil || !strings.Contains(err.Error(), "exceeds size limit") {
		t.Fatalf("expected size limit error for >16 MiB response, got: %v", err)
	}
}

func TestValidateSpeedtestURLA2(t *testing.T) {
	t.Parallel()
	if _, err := mihomo.ValidateSpeedtestURL("", true); err != nil {
		t.Fatalf("expected empty allowed when allowEmpty=true: %v", err)
	}
	if _, err := mihomo.ValidateSpeedtestURL("", false); err == nil {
		t.Fatal("expected empty rejected when allowEmpty=false")
	}
	if _, err := mihomo.ValidateSpeedtestURL(mihomo.DefaultSpeedtestURL, false); err != nil {
		t.Fatalf("expected DefaultSpeedtestURL valid: %v", err)
	}
	if _, err := mihomo.ValidateSpeedtestURL("http://example.com/204", false); err != nil {
		t.Fatalf("expected http://example.com/204 valid: %v", err)
	}
	for _, bad := range []string{
		"file:///etc/passwd",
		"ftp://example.com/204",
		"https://user:pass@example.com/204",
		"https://example.com/" + strings.Repeat("a", 520),
		"https://example.com/bad\nline",
		"not-a-url",
	} {
		if _, err := mihomo.ValidateSpeedtestURL(bad, false); err == nil {
			t.Errorf("expected invalid speedtest url %q rejected", bad)
		}
	}
}

type switchingConnConfigResolver struct {
	mu  sync.Mutex
	url string
}

func (r *switchingConnConfigResolver) set(u string) { r.mu.Lock(); r.url = u; r.mu.Unlock() }
func (r *switchingConnConfigResolver) ResolveConnectionConfig(_ context.Context, id string) (*mihomo.ConnectionConfig, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return &mihomo.ConnectionConfig{InstanceID: id, ControllerURL: r.url, Enabled: true}, nil
}

// controller 地址变更发生在 HTTP 回退请求飞行期间时，旧 controller 的结果不得在失效之后回填缓存。
func TestFallbackCacheInvalidationDuringInflight(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	oldSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
		_ = json.NewEncoder(w).Encode(mihomo.ConnectionsData{Connections: []mihomo.Connection{{ID: "old-ctrl-conn"}}})
	}))
	defer oldSrv.Close()
	newSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(mihomo.ConnectionsData{Connections: []mihomo.Connection{{ID: "new-ctrl-conn"}}})
	}))
	defer newSrv.Close()

	res := &switchingConnConfigResolver{url: oldSrv.URL}
	hub := mihomo.NewHub(mihomo.HubOptions{
		Client:   mihomo.NewReadOnlyClient(netx.NewManager(netx.Config{})),
		Resolver: res,
	})
	defer hub.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = hub.GetConnectionsSnapshot(context.Background(), "inst1")
	}()
	<-started
	res.set(newSrv.URL)
	hub.NotifyInstanceChanged("inst1")
	close(release)
	<-done

	snap, err := hub.GetConnectionsForDeleteCheck(context.Background(), "inst1")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Data.Connections) != 1 || snap.Data.Connections[0].ID != "new-ctrl-conn" {
		t.Errorf("expected fresh snapshot from new controller after invalidation, got: %+v", snap.Data.Connections)
	}
}
