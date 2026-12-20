package mihomo_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/coder/websocket"
)

// TestCalculateBackoffDelayPortedFromNekoMaster 移植自 neko-master:
// apps/collector/src/shared/utils/backoff.test.ts
func TestCalculateBackoffDelayPortedFromNekoMaster(t *testing.T) {
	t.Parallel()
	t.Run("grows exponentially and caps at maxDelay (no jitter)", func(t *testing.T) {
		if got := mihomo.CalculateBackoffDelay(0, time.Second, 60*time.Second, false); got != time.Second {
			t.Fatalf("attempt 0: got %v, want 1s", got)
		}
		if got := mihomo.CalculateBackoffDelay(1, time.Second, 60*time.Second, false); got != 2*time.Second {
			t.Fatalf("attempt 1: got %v, want 2s", got)
		}
		if got := mihomo.CalculateBackoffDelay(2, time.Second, 60*time.Second, false); got != 4*time.Second {
			t.Fatalf("attempt 2: got %v, want 4s", got)
		}
		if got := mihomo.CalculateBackoffDelay(10, time.Second, 60*time.Second, false); got != 60*time.Second {
			t.Fatalf("attempt 10: got %v, want 60s", got)
		}
	})

	t.Run("with jitter stays within [capped/2, capped]", func(t *testing.T) {
		for attempt := 0; attempt < 8; attempt++ {
			capped := mihomo.CalculateBackoffDelay(attempt, time.Second, 60*time.Second, false)
			for i := 0; i < 200; i++ {
				delay := mihomo.CalculateBackoffDelay(attempt, time.Second, 60*time.Second, true)
				if delay < capped/2 || delay > capped {
					t.Fatalf("attempt %d: delay %v outside [%v, %v]", attempt, delay, capped/2, capped)
				}
			}
		}
	})

	t.Run("jitter produces varied delays (not lockstep)", func(t *testing.T) {
		seen := make(map[time.Duration]struct{})
		for i := 0; i < 100; i++ {
			seen[mihomo.CalculateBackoffDelay(3, time.Second, 60*time.Second, true)] = struct{}{}
		}
		if len(seen) <= 1 {
			t.Fatalf("expected varied jitter delays, got %d unique values", len(seen))
		}
	})
}

// TestReadOnlyClientWhitelistAndHeaderAuth 验证：
// 1. 只允许 GET 方法，POST/PUT/PATCH/DELETE 均被方法白名单拒绝；
// 2. secret 必须经由 Authorization: Bearer 头传递，绝不写入 URL 查询串；
// 3. ValidateControllerURL 拒绝内嵌 userinfo 或 ?token=/secret=。
func TestReadOnlyClientWhitelistAndHeaderAuth(t *testing.T) {
	t.Parallel()
	var (
		mu             sync.Mutex
		seenAuthHeader string
		seenRawQuery   string
		seenMethod     string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenMethod = r.Method
		seenAuthHeader = r.Header.Get("Authorization")
		seenRawQuery = r.URL.RawQuery
		mu.Unlock()
		if r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"1.19.0","meta":true}`))
			return
		}
		if r.URL.Path == "/connections" {
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close(websocket.StatusNormalClosure, "")
			_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"downloadTotal":10,"uploadTotal":5,"connections":[]}`))
			for {
				if _, _, err := conn.Read(r.Context()); err != nil {
					return
				}
			}
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	netMgr := newLoopbackNetMgr()
	client := mihomo.NewReadOnlyClient(netMgr)
	ctx := context.Background()

	// 1. 禁止所有非 GET 写方法（不发出网络请求）
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		err := client.DoReadOnlyJSON(ctx, m, srv.URL, "/configs", "test-secret", nil)
		if !errors.Is(err, mihomo.ErrWriteMethodForbidden) {
			t.Fatalf("method %s: expected ErrWriteMethodForbidden, got %v", m, err)
		}
	}

	// 2. GET /version 经由 Authorization: Bearer 传递，且 URL 无 token query
	ver, err := client.TestVersion(ctx, srv.URL, "secret-value-xyz")
	if err != nil {
		t.Fatalf("TestVersion failed: %v", err)
	}
	if ver.Version != "1.19.0" || !ver.Meta {
		t.Fatalf("unexpected version: %+v", ver)
	}
	mu.Lock()
	if seenMethod != http.MethodGet || seenAuthHeader != "Bearer secret-value-xyz" || seenRawQuery != "" {
		t.Fatalf("unexpected HTTP request: method=%q auth=%q query=%q", seenMethod, seenAuthHeader, seenRawQuery)
	}
	mu.Unlock()

	// 3. WS /connections 经由 Authorization: Bearer 传递，且 URL 无 token query
	wsConn, err := client.DialConnections(ctx, srv.URL, "ws-secret-123")
	if err != nil {
		t.Fatalf("DialConnections failed: %v", err)
	}
	_ = wsConn.Close(websocket.StatusNormalClosure, "")
	mu.Lock()
	if seenAuthHeader != "Bearer ws-secret-123" || seenRawQuery != "" {
		t.Fatalf("unexpected WS upgrade headers/query: auth=%q query=%q", seenAuthHeader, seenRawQuery)
	}
	mu.Unlock()

	// 4. URL 校验拒绝 ?token=、?secret= 和内嵌 userinfo
	for _, bad := range []string{
		"http://127.0.0.1:9090?token=abc",
		"http://127.0.0.1:9090?secret=abc",
		"http://user:pass@127.0.0.1:9090",
		"ws://127.0.0.1:9090",
	} {
		if _, err := mihomo.ValidateControllerURL(bad); !errors.Is(err, mihomo.ErrInvalidInput) {
			t.Fatalf("expected invalid URL %q rejected, got %v", bad, err)
		}
	}

	// 5. WS /connections 禁止跟随 HTTP 302 重定向，防止 Authorization: Bearer 泄露到目标端口/明文地址。
	var redirectTargetHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		http.Error(w, "must never be reached", http.StatusInternalServerError)
	}))
	defer redirectTarget.Close()

	redirectingCtrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL+"/connections", http.StatusFound)
	}))
	defer redirectingCtrl.Close()

	if conn, err := client.DialConnections(ctx, redirectingCtrl.URL, "secret-must-not-forward"); err == nil {
		_ = conn.CloseNow()
		t.Fatalf("expected DialConnections to reject HTTP redirect")
	}
	if got := redirectTargetHits.Load(); got != 0 {
		t.Fatalf("WS dial followed redirect and sent %d requests to target!", got)
	}
}

// TestConnectionUnmarshalNormalizesStashCountersAndNumericIDs 验证对数字 ID 与 Stash 风格对象计数器的归一化。
func TestConnectionUnmarshalNormalizesStashCountersAndNumericIDs(t *testing.T) {
	t.Parallel()
	raw := `{
		"downloadTotal": 500,
		"uploadTotal": 200,
		"connections": [
			{
				"id": 42,
				"upload": {"current": 10, "max": 50, "total": 123, "last": 10},
				"download": {"total": 456},
				"start": 1700000000,
				"chains": ["ProxyA", "RuleGroup"],
				"rule": "RuleSet",
				"rulePayload": "demo",
				"metadata": {"host": "app.example.com", "destinationIP": "203.0.113.10", "sourceIP": "192.168.1.20"}
			}
		]
	}`
	var data mihomo.ConnectionsData
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if len(data.Connections) != 1 {
		t.Fatalf("expected 1 connection, got %d", len(data.Connections))
	}
	c := data.Connections[0]
	if c.ID != "42" || c.Upload != 123 || c.Download != 456 || c.Start != "1700000000" {
		t.Fatalf("unexpected normalized connection: %+v", c)
	}
}

// TestConnectionUnmarshalPreservesNumericStartPrecision 验证 JSON 裸数字 start 保留亚秒小数与大整数精度，
// 避免与同内容字符串在下游归一化时出现偏差或提前舍入溢出。
func TestConnectionUnmarshalPreservesNumericStartPrecision(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		rawJSON string
		want    string
	}{
		{
			name:    "fractional_seconds_number",
			rawJSON: `{"id":"c1","start":1760000001.25}`,
			want:    "1760000001.25",
		},
		{
			name:    "fractional_seconds_string",
			rawJSON: `{"id":"c1","start":"1760000001.25"}`,
			want:    "1760000001.25",
		},
		{
			name:    "integer_ms_number",
			rawJSON: `{"id":"c1","start":1760000001250}`,
			want:    "1760000001250",
		},
		{
			name:    "tiny_positive_number_not_rounded_to_zero_string",
			rawJSON: `{"id":"c1","start":0.0001}`,
			want:    "0.0001",
		},
		{
			name:    "overflow_number_not_wrapped_to_negative_int64",
			rawJSON: `{"id":"c1","start":1e20}`,
			want:    "1e20",
		},
		{
			name:    "zero_number_ignored",
			rawJSON: `{"id":"c1","start":0}`,
			want:    "",
		},
		{
			name:    "negative_number_ignored",
			rawJSON: `{"id":"c1","start":-10}`,
			want:    "",
		},
		{
			name:    "null_and_non_number_ignored",
			rawJSON: `{"id":"c1","start":false}`,
			want:    "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var conn mihomo.Connection
			if err := json.Unmarshal([]byte(tc.rawJSON), &conn); err != nil {
				t.Fatalf("unmarshal %s: %v", tc.rawJSON, err)
			}
			if conn.Start != tc.want {
				t.Fatalf("%s: Connection.Start = %q, want %q", tc.name, conn.Start, tc.want)
			}
		})
	}
}

// BenchmarkConnectionUnmarshalNumericStart 测量单条带裸数值 Start 连接的 JSON 反序列化分配开销。
func BenchmarkConnectionUnmarshalNumericStart(b *testing.B) {
	payload := []byte(`{"id":"42","upload":123,"download":456,"start":1760000001.25,"chains":["ProxyA"],"rule":"MATCH","metadata":{"host":"bench.example.com","destinationIP":"192.0.2.1"}}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var c mihomo.Connection
		if err := json.Unmarshal(payload, &c); err != nil {
			b.Fatal(err)
		}
		if c.Start == "" {
			b.Fatal("empty start")
		}
	}
}

type staticConfigResolver struct {
	mu   sync.RWMutex
	cfgs map[string]*mihomo.ConnectionConfig
}

func (r *staticConfigResolver) ResolveConnectionConfig(_ context.Context, id string) (*mihomo.ConnectionConfig, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.cfgs[id]
	if !ok {
		return nil, mihomo.ErrNotFound
	}
	cp := *c
	return &cp, nil
}

func (r *staticConfigResolver) Set(id string, c *mihomo.ConnectionConfig) {
	r.mu.Lock()
	r.cfgs[id] = c
	r.mu.Unlock()
}

// TestHubSharedSubscriptionSlowConsumerDropAndReload 验证共享订阅、慢消费者丢帧与重载行为：
// 1. 多订阅者复用同一条 WS 连接；
// 2. 慢消费者只保留最新一份快照并记录覆盖次数，绝不阻塞快消费者与 WS 读取；
// 3. 无订阅者时自动断开 WS 连接；
// 4. 配置变更时自动以新 secret 重连。
func TestHubSharedSubscriptionSlowConsumerDropAndReload(t *testing.T) {
	t.Parallel()
	var (
		connCount     atomic.Int32
		activeConns   atomic.Int32
		authMu        sync.Mutex
		authSeen      []string
		pushCh        = make(chan string, 32)
		serverReadyCh = make(chan struct{}, 8)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		connCount.Add(1)
		activeConns.Add(1)
		authMu.Lock()
		authSeen = append(authSeen, r.Header.Get("Authorization"))
		authMu.Unlock()
		defer func() {
			activeConns.Add(-1)
			_ = conn.Close(websocket.StatusNormalClosure, "")
		}()

		select {
		case serverReadyCh <- struct{}{}:
		default:
		}

		// 读循环用于响应 ping/close，避免阻塞写循环。
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			for {
				if _, _, err := conn.Read(r.Context()); err != nil {
					return
				}
			}
		}()

		for {
			select {
			case <-r.Context().Done():
				return
			case <-readDone:
				return
			case msg := <-pushCh:
				if err := conn.Write(r.Context(), websocket.MessageText, []byte(msg)); err != nil {
					return
				}
			}
		}
	}))
	defer srv.Close()

	resolver := &staticConfigResolver{
		cfgs: map[string]*mihomo.ConnectionConfig{
			"inst1": {
				InstanceID:    "inst1",
				ControllerURL: srv.URL,
				Secret:        "tok-v1",
				Enabled:       true,
			},
		},
	}

	hub := mihomo.NewHub(mihomo.HubOptions{
		Client:            mihomo.NewReadOnlyClient(newLoopbackNetMgr()),
		Resolver:          resolver,
		HeartbeatInterval: 200 * time.Millisecond,
		HeartbeatTimeout:  600 * time.Millisecond,
		ReconnectBase:     50 * time.Millisecond,
		ReconnectMax:      200 * time.Millisecond,
	})
	defer hub.Close()

	// 订阅两个消费者（fast + slow），验证仅建立 1 条 WS 连接。
	fastSub, err := hub.Subscribe("inst1")
	if err != nil {
		t.Fatal(err)
	}
	slowSub, err := hub.Subscribe("inst1")
	if err != nil {
		t.Fatal(err)
	}

	select {
	case <-serverReadyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for hub websocket connection")
	}

	if got := connCount.Load(); got != 1 {
		t.Fatalf("expected single shared WS connection for 2 subscribers, got %d", got)
	}

	// 连续发 5 帧，fastSub 及时读取全部 5 帧，slowSub 暂不读取，应触发覆盖并只保留最后 1 帧。
	for i := 1; i <= 5; i++ {
		payload, _ := json.Marshal(mihomo.ConnectionsData{
			UploadTotal: int64(i * 100),
			Connections: []mihomo.Connection{},
		})
		pushCh <- string(payload)
		select {
		case snap := <-fastSub.C():
			if snap.Data.UploadTotal != int64(i*100) {
				t.Fatalf("fastSub got uploadTotal=%d, want %d", snap.Data.UploadTotal, i*100)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("fastSub blocked at frame %d", i)
		}
	}

	// 确定性等待 hub 完成对 slowSub 第 5 帧的扇出覆盖（不再依赖 fastSub 与 slowSub 在 map 中的遍历顺序）。
	dropDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(dropDeadline) {
		if slowSub.Dropped() == 4 && hub.Status("inst1").DroppedSnapshots == 4 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if slowSub.Dropped() != 4 || hub.Status("inst1").DroppedSnapshots != 4 {
		t.Fatalf("timed out waiting for slowSub fan-out completion: slowSub.Dropped=%d hub.Dropped=%d",
			slowSub.Dropped(), hub.Status("inst1").DroppedSnapshots)
	}

	// slowSub 读出的应是最新一帧（500），且恰好被覆盖 4 次。
	select {
	case snap := <-slowSub.C():
		if snap.Data.UploadTotal != 500 {
			t.Fatalf("slowSub expected latest frame 500, got %d", snap.Data.UploadTotal)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slowSub did not receive latest snapshot")
	}
	if slowSub.Dropped() != 4 {
		t.Fatalf("expected slowSub dropped=4, got %d", slowSub.Dropped())
	}
	st := hub.Status("inst1")
	if !st.Connected || st.SubscriberCount != 2 || st.DroppedSnapshots != 4 {
		t.Fatalf("unexpected hub status: %+v", st)
	}

	// 配置更新（secret 换为 tok-v2），通知 Hub 自动重连并用新 secret 建连。
	resolver.Set("inst1", &mihomo.ConnectionConfig{
		InstanceID:    "inst1",
		ControllerURL: srv.URL,
		Secret:        "tok-v2",
		Enabled:       true,
	})
	hub.NotifyInstanceChanged("inst1")

	select {
	case <-serverReadyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for hub reconnect after config change")
	}
	authMu.Lock()
	gotAuths := append([]string(nil), authSeen...)
	authMu.Unlock()
	if len(gotAuths) < 2 || gotAuths[len(gotAuths)-1] != "Bearer tok-v2" {
		t.Fatalf("expected reconnect with Bearer tok-v2, got %v", gotAuths)
	}

	// 所有订阅者退订后，WS 连接应自动关闭。
	fastSub.Unsubscribe()
	slowSub.Unsubscribe()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if activeConns.Load() == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if activeConns.Load() != 0 {
		t.Fatalf("expected WS disconnected when no subscribers remain, active=%d", activeConns.Load())
	}
}

// TestHubHeartbeatWatchdogTerminatesSilentConn 验证心跳看门狗：
// 当底层 TCP 静默且不响应 Ping（模拟网关假死/NAT 超时）超过 HeartbeatTimeout 时，Hub 强制断开并自动重连。
func TestHubHeartbeatWatchdogTerminatesSilentConn(t *testing.T) {
	t.Parallel()
	var dialCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		n := dialCount.Add(1)
		if n == 1 {
			// 第 1 次连接：不读不写，因此不会回应 Ping 帧，模拟半死 TCP 连接。
			<-r.Context().Done()
			return
		}
		// 第 2 次连接（重连后）：正常推送帧并回应控制帧。
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"uploadTotal":777,"connections":[]}`))
		for {
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	resolver := &staticConfigResolver{
		cfgs: map[string]*mihomo.ConnectionConfig{
			"inst-hb": {
				InstanceID:    "inst-hb",
				ControllerURL: srv.URL,
				Enabled:       true,
			},
		},
	}

	hub := mihomo.NewHub(mihomo.HubOptions{
		Client:            mihomo.NewReadOnlyClient(newLoopbackNetMgr()),
		Resolver:          resolver,
		HeartbeatInterval: 60 * time.Millisecond,
		HeartbeatTimeout:  150 * time.Millisecond,
		ReconnectBase:     30 * time.Millisecond,
		ReconnectMax:      80 * time.Millisecond,
	})
	defer hub.Close()

	sub, err := hub.Subscribe("inst-hb")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Unsubscribe()

	select {
	case snap := <-sub.C():
		if snap.Data.UploadTotal != 777 {
			t.Fatalf("expected reconnected snapshot 777, got %d", snap.Data.UploadTotal)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for heartbeat watchdog reconnect (dialCount=%d)", dialCount.Load())
	}
	if dialCount.Load() < 2 {
		t.Fatalf("expected at least 2 WS dials after watchdog termination, got %d", dialCount.Load())
	}
}

// TestMihomoInstancesServiceCRUDResolveAndDeleteHooks 验证实例 CRUD、RBAC、默认实例确定排序、
// /test 只读测试以及删除时先停采刷盘再按 delete_traffic 清理。
func TestMihomoInstancesServiceCRUDResolveAndDeleteHooks(t *testing.T) {
	t.Parallel()
	mockCtrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/version" {
			http.Error(w, "forbidden", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer my-ctrl-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"1.19.1","meta":true}`))
	}))
	defer mockCtrl.Close()

	dataDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(dataDir, "pb_data"))

	auditSvc := audit.NewService(app, nil)
	authSvc := auth.NewService(app, auditSvc, nil)
	setupTok, _, setupTokErr := authSvc.EnsureSetupToken(context.Background(), t.TempDir(), "127.0.0.1:8787", slog.New(slog.DiscardHandler))
	if setupTokErr != nil {
		t.Fatalf("EnsureSetupToken: %v", setupTokErr)
	}
	km, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, km, auditSvc)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	adminRes, _, err := authSvc.Setup(ctx, "127.0.0.1", auth.SetupInput{
		Token:    setupTok,
		Email:    "admin@example.com",
		Password: "StrongPassword123!",
		Name:     "Admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	// 创建一个 viewer 验证 RBAC
	usersCol, _ := app.FindCollectionByNameOrId("users")
	viewerRec := core.NewRecord(usersCol)
	viewerRec.SetEmail("viewer@example.com")
	viewerRec.SetPassword("ViewerPassword123!")
	viewerRec.Set("name", "Viewer")
	viewerRec.Set("role", auth.RoleViewer)
	if err := app.Save(viewerRec); err != nil {
		t.Fatal(err)
	}
	viewerTok, err := viewerRec.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	secMeta, err := secSvc.Create(ctx, adminRes.User.ID, "127.0.0.1", secret.CreateInput{
		Name:  "mihomo-secret",
		Kind:  "mihomo",
		Value: "my-ctrl-secret",
	})
	if err != nil {
		t.Fatal(err)
	}

	svc, err := mihomo.NewService(mihomo.ServiceConfig{
		App:     app,
		NetMgr:  newLoopbackNetMgr(),
		Secrets: secSvc,
		Audit:   auditSvc,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)

	var (
		deletedOrder []string
		deletedFlag  bool
	)
	svc.RegisterHooks(mihomo.InstanceHooks{
		OnBeforeDelete: func(_ context.Context, id string, deleteTraffic bool) error {
			deletedOrder = append(deletedOrder, "before_delete:"+id)
			deletedFlag = deleteTraffic
			return nil
		},
	})

	router, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: app, Router: router}
	svc.RegisterRoutes(se)
	mux, err := router.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(method, target, tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if tok != "" {
			req.Header.Set("Authorization", tok)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}

	// viewer 禁止写操作（403），允许读（200）
	if w := doReq(http.MethodPost, "/api/mihomo/instances", viewerTok, `{"name":"x","controller_url":"`+mockCtrl.URL+`"}`); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer create, got %d", w.Code)
	}
	if w := doReq(http.MethodGet, "/api/mihomo/instances", viewerTok, ""); w.Code != http.StatusOK {
		t.Fatalf("expected 200 for viewer list, got %d", w.Code)
	}

	// 创建两个实例：第一个 enabled=false，第二个 enabled=true & collect_traffic=true
	w1 := doReq(http.MethodPost, "/api/mihomo/instances", adminRes.Token,
		`{"name":"disabled-first","controller_url":"`+mockCtrl.URL+`","enabled":false,"collect_traffic":true}`)
	if w1.Code != http.StatusCreated {
		t.Fatalf("create inst1: %d %s", w1.Code, w1.Body.String())
	}
	var inst1 mihomo.InstanceDTO
	_ = json.Unmarshal(w1.Body.Bytes(), &inst1)

	w2 := doReq(http.MethodPost, "/api/mihomo/instances", adminRes.Token,
		`{"name":"active-home","controller_url":"`+mockCtrl.URL+`","secret":"`+secMeta.ID+`","enabled":true,"collect_traffic":true}`)
	if w2.Code != http.StatusCreated {
		t.Fatalf("create inst2: %d %s", w2.Code, w2.Body.String())
	}
	var inst2 mihomo.InstanceDTO
	_ = json.Unmarshal(w2.Body.Bytes(), &inst2)
	if strings.Contains(w2.Body.String(), "my-ctrl-secret") {
		t.Fatalf("secret plaintext leaked in response")
	}

	// 默认 ResolveInstance("") 应选中 enabled && collect_traffic 的 inst2；支持按 ID 和 name 查找。
	defInst, err := svc.ResolveInstance(ctx, "")
	if err != nil || defInst.ID != inst2.ID {
		t.Fatalf("expected default instance %s, got %+v err=%v", inst2.ID, defInst, err)
	}
	byName, err := svc.ResolveInstance(ctx, "disabled-first")
	if err != nil || byName.ID != inst1.ID {
		t.Fatalf("expected resolve by name -> %s, got %+v err=%v", inst1.ID, byName, err)
	}

	// POST /api/mihomo/instances/{id}/test -> 200 ok=true
	wTest := doReq(http.MethodPost, "/api/mihomo/instances/"+inst2.ID+"/test", adminRes.Token, "")
	if wTest.Code != http.StatusOK {
		t.Fatalf("test instance: %d %s", wTest.Code, wTest.Body.String())
	}
	var testRes mihomo.TestResult
	_ = json.Unmarshal(wTest.Body.Bytes(), &testRes)
	if !testRes.OK || testRes.Version == nil || testRes.Version.Version != "1.19.1" {
		t.Fatalf("unexpected test result: %+v", testRes)
	}

	// PUT 更新实例名称时不传 secret 字段，必须保留原有 secret 引用且 /test 仍成功。
	wUpdKeep := doReq(http.MethodPut, "/api/mihomo/instances/"+inst2.ID, adminRes.Token,
		`{"name":"active-home-renamed"}`)
	if wUpdKeep.Code != http.StatusOK {
		t.Fatalf("update rename without secret failed: %d %s", wUpdKeep.Code, wUpdKeep.Body.String())
	}
	var inst2Renamed mihomo.InstanceDTO
	_ = json.Unmarshal(wUpdKeep.Body.Bytes(), &inst2Renamed)
	if inst2Renamed.Name != "active-home-renamed" || inst2Renamed.Secret != secMeta.ID {
		t.Fatalf("expected secret %q preserved when omitted in PUT, got %+v", secMeta.ID, inst2Renamed)
	}
	wTestAfterRename := doReq(http.MethodPost, "/api/mihomo/instances/"+inst2.ID+"/test", adminRes.Token, "")
	var testResAfter mihomo.TestResult
	_ = json.Unmarshal(wTestAfterRename.Body.Bytes(), &testResAfter)
	if !testResAfter.OK {
		t.Fatalf("expected /test still OK after secret-omitted PUT, got %+v", testResAfter)
	}

	// 显式传 "secret": "" 清除 secret；重新绑定后，显式传 "secret": null 也清除 secret。
	wClearEmpty := doReq(http.MethodPut, "/api/mihomo/instances/"+inst2.ID, adminRes.Token, `{"secret":""}`)
	if wClearEmpty.Code != http.StatusOK {
		t.Fatalf("clear secret with empty string failed: %d %s", wClearEmpty.Code, wClearEmpty.Body.String())
	}
	var inst2Cleared mihomo.InstanceDTO
	_ = json.Unmarshal(wClearEmpty.Body.Bytes(), &inst2Cleared)
	if inst2Cleared.Secret != "" {
		t.Fatalf("expected secret cleared on explicit empty string, got %q", inst2Cleared.Secret)
	}
	wRebind := doReq(http.MethodPut, "/api/mihomo/instances/"+inst2.ID, adminRes.Token, `{"secret":"`+secMeta.ID+`"}`)
	if wRebind.Code != http.StatusOK {
		t.Fatalf("rebind secret failed: %d %s", wRebind.Code, wRebind.Body.String())
	}
	wClearNull := doReq(http.MethodPut, "/api/mihomo/instances/"+inst2.ID, adminRes.Token, `{"secret":null}`)
	if wClearNull.Code != http.StatusOK {
		t.Fatalf("clear secret with null failed: %d %s", wClearNull.Code, wClearNull.Body.String())
	}
	var inst2ClearedNull mihomo.InstanceDTO
	_ = json.Unmarshal(wClearNull.Body.Bytes(), &inst2ClearedNull)
	if inst2ClearedNull.Secret != "" {
		t.Fatalf("expected secret cleared on explicit null, got %q", inst2ClearedNull.Secret)
	}

	// 禁止将 DDNS（cloudflare）类型的密钥绑定到 mihomo 实例（防止凭据以 Bearer 头发往任意主机）。
	cfSec, err := secSvc.Create(ctx, adminRes.User.ID, "127.0.0.1", secret.CreateInput{
		Name:  "cf-ddns-token",
		Kind:  "cloudflare",
		Value: "cf-super-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	wBadScope := doReq(http.MethodPost, "/api/mihomo/instances", adminRes.Token,
		`{"name":"bad-scope","controller_url":"`+mockCtrl.URL+`","secret":"`+cfSec.ID+`"}`)
	if wBadScope.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when binding cloudflare secret to mihomo instance, got %d %s", wBadScope.Code, wBadScope.Body.String())
	}

	// DELETE ?delete_traffic=true 应触发 OnBeforeDelete 且传 deleteTraffic=true
	wDel := doReq(http.MethodDelete, "/api/mihomo/instances/"+inst2.ID+"?delete_traffic=true", adminRes.Token, "")
	if wDel.Code != http.StatusNoContent {
		t.Fatalf("delete instance: %d %s", wDel.Code, wDel.Body.String())
	}
	if len(deletedOrder) != 1 || deletedOrder[0] != "before_delete:"+inst2.ID || !deletedFlag {
		t.Fatalf("expected OnBeforeDelete(id, true) called, got order=%v flag=%v", deletedOrder, deletedFlag)
	}
}

func newLoopbackNetMgr() *netx.Manager {
	return netx.NewManager(netx.Config{
		OverrideSourceV4: netip.MustParseAddr("192.168.1.10"),
	})
}

// TestReadOnlyClientRejectsControllerURLQueryAndFragment 覆盖：
// ValidateControllerURL 与 ReadOnlyClient 对含 ?x=、?、#x、# 的 controller_url 一律拒绝且不发出任何网络请求，
// 同时允许带反向代理子路径前缀并规范化去掉尾斜杠。
func TestReadOnlyClientRejectsControllerURLQueryAndFragment(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"1.19.0","meta":true}`))
	}))
	defer srv.Close()

	// 允许带路径前缀并去掉尾斜杠
	gotNorm, err := mihomo.ValidateControllerURL(srv.URL + "/mihomo/api/")
	if err != nil {
		t.Fatalf("expected path prefix allowed, got err=%v", err)
	}
	if strings.HasSuffix(gotNorm, "/") || !strings.HasSuffix(gotNorm, "/mihomo/api") {
		t.Fatalf("expected normalized prefix without trailing slash, got %q", gotNorm)
	}

	client := mihomo.NewReadOnlyClient(newLoopbackNetMgr())
	ctx := context.Background()

	badURLs := []string{
		srv.URL + "/configs?x=",
		srv.URL + "/configs?",
		srv.URL + "?x=1",
		srv.URL + "?",
		srv.URL + "#frag",
		srv.URL + "#",
		srv.URL + "/api?force=true#x",
	}
	for _, raw := range badURLs {
		if _, err := mihomo.ValidateControllerURL(raw); err == nil {
			t.Errorf("ValidateControllerURL(%q) expected error, got nil", raw)
		}
		if _, err := client.TestVersion(ctx, raw, "tok"); err == nil {
			t.Errorf("ReadOnlyClient.TestVersion(%q) expected error, got nil", raw)
		} else if strings.Contains(err.Error(), raw) {
			t.Errorf("ReadOnlyClient error echoed controller URL %q: %v", raw, err)
		}
		if _, err := client.GetConnections(ctx, raw, "tok"); err == nil {
			t.Errorf("ReadOnlyClient.GetConnections(%q) expected error, got nil", raw)
		}
		if _, err := client.DialConnections(ctx, raw, "tok"); err == nil {
			t.Errorf("ReadOnlyClient.DialConnections(%q) expected error, got nil", raw)
		}
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("expected 0 HTTP requests sent for rejected controller URLs, got %d", got)
	}
}

// TestLegacyStoredControllerURLWithQueryFlagsNeedsResaveAndBlocksRequests 覆盖：
// 若数据库中已有历史保存的带 query controller_url，GetInstance/ListInstances 标记 controller_url_needs_resave=true，
// TestInstance 拒绝请求且返回固定文案（不回显 URL）；重新保存合法地址后标志清零。
func TestLegacyStoredControllerURLWithQueryFlagsNeedsResaveAndBlocksRequests(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	app := pbtest.NewAppAt(t, filepath.Join(dataDir, "pb_data"))

	auditSvc := audit.NewService(app, nil)
	km, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	secSvc, err := secret.NewService(app, km, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := mihomo.NewService(mihomo.ServiceConfig{
		App:     app,
		NetMgr:  newLoopbackNetMgr(),
		Secrets: secSvc,
		Audit:   auditSvc,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)

	var hits atomic.Int32
	mockCtrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 忽略宿主机外部进程（如本地 IDE 端口转发自动发现守护进程）对新监听回环端口发起的
		// 无认证 HTML `GET /` 探测，仅统计来自 controller 客户端的请求。
		if r.URL.Path != "/" || r.URL.RawQuery != "" || strings.Contains(r.Header.Get("Accept"), "application/json") || r.Header.Get("Authorization") != "" {
			hits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"1.19.1","meta":true}`))
	}))
	defer mockCtrl.Close()

	col, err := app.FindCollectionByNameOrId("mihomo_instances")
	if err != nil {
		t.Fatal(err)
	}
	legacyURL := mockCtrl.URL + "/configs?x=legacy"
	rec := core.NewRecord(col)
	rec.Set("name", "legacy-inst")
	rec.Set("controller_url", legacyURL)
	rec.Set("enabled", true)
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	dto, err := svc.GetInstance(ctx, rec.Id)
	if err != nil {
		t.Fatalf("GetInstance: %v", err)
	}
	if !dto.ControllerURLNeedsResave {
		t.Fatalf("expected controller_url_needs_resave=true for legacy query URL, got false")
	}

	testRes, err := svc.TestInstance(ctx, "admin", "127.0.0.1", rec.Id)
	if err != nil {
		t.Fatalf("TestInstance returned unexpected error: %v", err)
	}
	if testRes.OK {
		t.Fatalf("expected TestInstance to reject legacy query URL")
	}
	if strings.Contains(testRes.Error, legacyURL) || strings.Contains(testRes.Error, "legacy") {
		t.Fatalf("expected fixed error without echoing controller URL, got %q", testRes.Error)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 requests hit mock controller for legacy query URL, got %d", hits.Load())
	}

	updated, err := svc.UpdateInstance(ctx, "admin", "127.0.0.1", rec.Id, mihomo.InstanceInput{
		ControllerURL: mockCtrl.URL,
	})
	if err != nil {
		t.Fatalf("UpdateInstance with clean URL: %v", err)
	}
	if updated.ControllerURLNeedsResave {
		t.Fatalf("expected controller_url_needs_resave=false after saving clean controller URL")
	}
}
