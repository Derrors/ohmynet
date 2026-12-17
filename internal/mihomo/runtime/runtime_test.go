package runtime_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	mruntime "github.com/Derrors/ohmynet/internal/mihomo/runtime"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/coder/websocket"
)

// TestRuntimeEndpointWhitelistTable 覆盖 §6 #1 所有允许与拒绝的方法和路径（含 /configs、/restart、query 变体、路径穿越、%2F 等）。
func TestRuntimeEndpointWhitelistTable(t *testing.T) {
	allowed := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/proxies"},
		{http.MethodGet, "/proxies/Proxy"},
		{http.MethodGet, "/proxies/HK%20Node%2001"},
		{http.MethodPut, "/proxies/Proxy"},
		{http.MethodGet, "/proxies/HK-01/delay?timeout=5000&url=http%3A%2F%2Fexample.com%2F204"},
		{http.MethodGet, "/group/Auto-HK/delay?timeout=3000&url=https%3A%2F%2Fexample.com%2F204"},
		{http.MethodGet, "/providers/proxies"},
		{http.MethodPut, "/providers/proxies/provider-a"},
		{http.MethodGet, "/providers/proxies/provider-a/healthcheck"},
		{http.MethodDelete, "/connections/conn-1234"},
		{http.MethodDelete, "/connections"},
		{http.MethodGet, "/logs?level=info"},
		{http.MethodGet, "/logs?level=debug"},
		{http.MethodGet, "/logs"},
	}
	for _, tc := range allowed {
		if err := mruntime.ValidateRequest(tc.method, tc.path); err != nil {
			t.Errorf("expected ALLOWED %s %s, got error: %v", tc.method, tc.path, err)
		}
	}

	longSeg := strings.Repeat("a", 257)
	forbidden := []struct {
		method string
		path   string
	}{
		{http.MethodPut, "/configs"},
		{http.MethodPut, "/configs?force=true"},
		{http.MethodPatch, "/configs"},
		{http.MethodGet, "/configs"},
		{http.MethodPost, "/restart"},
		{http.MethodPost, "/upgrade"},
		{http.MethodPost, "/upgrade/ui"},
		{http.MethodPost, "/cache/fakeip/flush"},
		{http.MethodGet, "/debug/pprof"},
		{http.MethodGet, "/dns/query?name=example.com"},
		{http.MethodGet, "/rules"},
		{http.MethodDelete, "/proxies/Proxy"},
		{http.MethodPost, "/proxies/Proxy"},
		{http.MethodGet, "/proxies/Proxy?force=true"},
		{http.MethodPut, "/proxies/Proxy?force=true"},
		{http.MethodGet, "/proxies/a/b"},
		{http.MethodGet, "/proxies/.."},
		{http.MethodGet, "/proxies/foo..bar"},
		{http.MethodPut, "/proxies/foo%2Fbar"},
		{http.MethodPut, "/proxies/foo%2fbar"},
		{http.MethodPut, "/proxies/" + longSeg},
		{http.MethodGet, "/proxies/HK/delay?timeout=500&url=http%3A%2F%2Fexample.com%2F204"},
		{http.MethodGet, "/proxies/HK/delay?timeout=15000&url=http%3A%2F%2Fexample.com%2F204"},
		{http.MethodGet, "/proxies/HK/delay?timeout=5000&url=file%3A%2F%2F%2Fetc%2Fpasswd"},
		{http.MethodGet, "/proxies/HK/delay?timeout=5000&url=http%3A%2F%2Fuser%3Apass%40example.com%2F204"},
		{http.MethodGet, "/proxies/HK/delay?timeout=5000&url=http%3A%2F%2Fexample.com%2F204&extra=1"},
		{http.MethodGet, "/logs?level=trace"},
		{http.MethodGet, "/logs?level=info&token=secret"},
		{http.MethodDelete, "/connections/a/b"},
		{http.MethodDelete, "/connections/.."},
		{http.MethodDelete, "/connections?force=true"},
		{http.MethodGet, "/providers/rules"},
		{http.MethodPut, "/providers/rules/r1"},
	}
	for _, tc := range forbidden {
		if err := mruntime.ValidateRequest(tc.method, tc.path); err == nil {
			t.Errorf("expected FORBIDDEN %s %s, got nil", tc.method, tc.path)
		}
	}
}

// TestRuntimeResponseFieldWhitelistSentinel 覆盖 §6 #6：server、password、uuid、controller secret、provider URL 绝不出现在响应中。
func TestRuntimeResponseFieldWhitelistSentinel(t *testing.T) {
	const (
		sentinelServer  = "203.0.113.222"
		sentinelPass    = "SENTINEL_NODE_PASSWORD_777"
		sentinelUUID    = "11111111-2222-3333-4444-SENTINELUUID"
		sentinelCtrlSec = "SENTINEL_CONTROLLER_SECRET_888"
		sentinelSubURL  = "https://sub.example.com/sub?token=SENTINEL_SUB_TOKEN_999"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+sentinelCtrlSec {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/proxies":
			_, _ = fmt.Fprintf(w, `{
				"proxies": {
					"HK-01": {
						"name": "HK-01",
						"type": "Shadowsocks",
						"alive": true,
						"udp": true,
						"server": %q,
						"port": 8443,
						"password": %q,
						"uuid": %q,
						"secret": %q,
						"history": [{"time":"2026-12-11T00:00:00Z","delay":42}]
					}
				}
			}`, sentinelServer, sentinelPass, sentinelUUID, sentinelCtrlSec)
		case "/providers/proxies":
			_, _ = fmt.Fprintf(w, `{
				"providers": {
					"sub-a": {
						"name": "sub-a",
						"vehicleType": "HTTP",
						"updatedAt": "2026-12-11T10:00:00Z",
						"url": %q,
						"proxies": [{
							"name": "HK-01",
							"type": "Shadowsocks",
							"alive": true,
							"udp": true,
							"server": %q,
							"password": %q,
							"uuid": %q,
							"history": [{"delay": 55}]
						}]
					}
				}
			}`, sentinelSubURL, sentinelServer, sentinelPass, sentinelUUID)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cli := mruntime.NewClient(netx.NewManager(netx.Config{}))
	ctx := context.Background()

	proxies, err := cli.GetProxies(ctx, srv.URL, sentinelCtrlSec)
	if err != nil {
		t.Fatalf("GetProxies: %v", err)
	}
	if proxies["HK-01"].Delay != 42 || !proxies["HK-01"].Alive || !proxies["HK-01"].UDP {
		t.Fatalf("unexpected whitelisted proxy item: %+v", proxies["HK-01"])
	}

	provs, err := cli.GetProxyProviders(ctx, srv.URL, sentinelCtrlSec)
	if err != nil {
		t.Fatalf("GetProxyProviders: %v", err)
	}
	if provs["sub-a"].Count != 1 || provs["sub-a"].VehicleType != "HTTP" {
		t.Fatalf("unexpected whitelisted provider item: %+v", provs["sub-a"])
	}

	b1, _ := json.Marshal(proxies)
	b2, _ := json.Marshal(provs)
	combined := string(b1) + "\n" + string(b2)
	for _, s := range []string{sentinelServer, sentinelPass, sentinelUUID, sentinelCtrlSec, sentinelSubURL} {
		if strings.Contains(combined, s) {
			t.Errorf("sentinel %q leaked in runtime whitelisted output: %s", s, combined)
		}
	}
}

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

func (f *fakeManualTimer) Fire() {
	f.mu.Lock()
	if f.stopped {
		f.mu.Unlock()
		return
	}
	f.stopped = true
	fn := f.fn
	f.mu.Unlock()
	fn()
}

type testLogConfigResolver struct {
	url    string
	secret string
}

func (r *testLogConfigResolver) ResolveConnectionConfig(_ context.Context, id string) (*mihomo.ConnectionConfig, error) {
	return &mihomo.ConnectionConfig{
		InstanceID:    id,
		ControllerURL: r.url,
		Secret:        r.secret,
		Enabled:       true,
	}, nil
}

// TestLogHubSharedWSIdleDisconnectRingBufferAndURLRedaction 覆盖 §6 #5 全部要求：
//  1. 多个订阅者共享同一条上游 WS；
//  2. 最后一个订阅者离开后 60 秒断开（注入可控定时器，离开前复用、60 秒触发后关闭）；
//  3. 环形缓冲上限 1000 行；
//  4. 日志行含带 token 的 provider URL 在入缓冲前即完成脱敏（哨兵 0 泄漏）；
//  5. 非法日志级别被拒绝。
func TestLogHubSharedWSIdleDisconnectRingBufferAndURLRedaction(t *testing.T) {
	const sentinelToken = "SENTINEL_LOG_PROVIDER_TOKEN_555"

	var dialCount atomic.Int32
	sendCh := make(chan [2]string, 1300)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/logs" {
			http.NotFound(w, r)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		dialCount.Add(1)
		defer func() { _ = c.Close(websocket.StatusNormalClosure, "") }()

		for {
			select {
			case <-r.Context().Done():
				return
			case msg := <-sendCh:
				b, _ := json.Marshal(map[string]string{"type": msg[0], "payload": msg[1]})
				if err := c.Write(r.Context(), websocket.MessageText, b); err != nil {
					return
				}
			}
		}
	}))
	defer srv.Close()

	var timerMu sync.Mutex
	var lastTimer *fakeManualTimer
	var lastDelay time.Duration

	hub := mruntime.NewLogHub(mruntime.LogHubOptions{
		Client:   mruntime.NewClient(netx.NewManager(netx.Config{})),
		Resolver: &testLogConfigResolver{url: srv.URL},
		AfterFunc: func(d time.Duration, fn func()) mruntime.LogHubTimer {
			timerMu.Lock()
			defer timerMu.Unlock()
			tm := &fakeManualTimer{fn: fn}
			lastTimer = tm
			lastDelay = d
			return tm
		},
	})
	defer hub.Close()

	// 非法日志级别被拒绝
	if _, _, err := hub.Subscribe("inst1", "verbose"); err == nil {
		t.Fatal("expected invalid log level rejected")
	}

	// 两个订阅者共享 1 条上游 WS
	sub1, _, err := hub.Subscribe("inst1", "info")
	if err != nil {
		t.Fatalf("Subscribe sub1: %v", err)
	}
	sub2, _, err := hub.Subscribe("inst1", "info")
	if err != nil {
		t.Fatalf("Subscribe sub2: %v", err)
	}

	// 发送一条含上游 token 的 provider 报错日志
	sendCh <- [2]string{"warning", "pull error: https://sub.example.com/profile?token=" + sentinelToken + " returned 500"}

	select {
	case e1 := <-sub1.C():
		if strings.Contains(e1.Payload, sentinelToken) {
			t.Fatalf("token leaked into sub1 log entry: %q", e1.Payload)
		}
		if !strings.Contains(e1.Payload, "https://sub.example.com/") {
			t.Fatalf("expected scheme+host preserved in redacted log payload, got: %q", e1.Payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for sub1 log entry")
	}
	select {
	case e2 := <-sub2.C():
		if strings.Contains(e2.Payload, sentinelToken) {
			t.Fatalf("token leaked into sub2 log entry: %q", e2.Payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for sub2 log entry")
	}

	if got := dialCount.Load(); got != 1 {
		t.Fatalf("expected 1 shared upstream WS for 2 subscribers, got %d", got)
	}

	// 灌入 1100 行，校验环形缓冲上限精确为 1000 行
	for i := 0; i < 1100; i++ {
		sendCh <- [2]string{"info", fmt.Sprintf("line-%04d", i)}
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		buf := hub.BufferedEntries("inst1")
		if len(buf) == 1000 && buf[len(buf)-1].Payload == "line-1099" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	buf := hub.BufferedEntries("inst1")
	if len(buf) != 1000 {
		t.Fatalf("expected ring buffer capped at 1000, got %d", len(buf))
	}
	if buf[0].Payload != "line-0100" || buf[999].Payload != "line-1099" {
		t.Fatalf("unexpected ring window: first=%q last=%q", buf[0].Payload, buf[999].Payload)
	}
	for _, ent := range buf {
		if strings.Contains(ent.Payload, sentinelToken) {
			t.Fatalf("sentinel token leaked in ring buffer: %+v", ent)
		}
	}

	// 退订全部订阅者 -> 启动 60 秒空闲定时器，期间仍保活；新订阅者加入则取消定时器并复用原连接
	sub1.Unsubscribe()
	sub2.Unsubscribe()
	timerMu.Lock()
	gotDelay := lastDelay
	tm1 := lastTimer
	timerMu.Unlock()
	if gotDelay != 60*time.Second || tm1 == nil {
		t.Fatalf("expected 60s idle disconnect timer scheduled, got delay=%v timer=%v", gotDelay, tm1)
	}
	if hub.ActiveRunnerCount() != 1 {
		t.Fatalf("expected runner still alive before 60s idle timeout")
	}

	sub3, hist, err := hub.Subscribe("inst1", "info")
	if err != nil {
		t.Fatalf("Subscribe sub3 during grace window: %v", err)
	}
	if len(hist) != 1000 {
		t.Fatalf("expected 1000 buffered history lines on reconnect, got %d", len(hist))
	}
	// 触发已取消的旧定时器不应断开连接
	tm1.Fire()
	if hub.ActiveRunnerCount() != 1 {
		t.Fatalf("cancelled timer should not stop runner")
	}
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("expected same upstream WS reused during 60s grace window, got %d dials", got)
	}

	// 再次退订最后一个订阅者，并触发新的 60 秒空闲定时器 -> 上游 WS 断开
	sub3.Unsubscribe()
	timerMu.Lock()
	tm2 := lastTimer
	timerMu.Unlock()
	tm2.Fire()
	if hub.ActiveRunnerCount() != 0 {
		t.Fatalf("expected 0 active runners after 60s idle disconnect, got %d", hub.ActiveRunnerCount())
	}
}

// TestRuntimeClientRejectsControllerURLQueryAndFragment 覆盖 B1 #4：
// 运行时客户端（HTTP + Logs WS）对含 ?x=、?、#x、# 的 controller_url 一律拒绝、零网络请求、错误信息不回显地址。
func TestRuntimeClientRejectsControllerURLQueryAndFragment(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Logf("ignoring external probe without test secret: %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := mruntime.NewClient(netx.NewManager(netx.Config{}))
	ctx := context.Background()

	badBaseURLs := []string{
		srv.URL + "/configs?x=",
		srv.URL + "/configs?",
		srv.URL + "?x=1",
		srv.URL + "?",
		srv.URL + "#frag",
		srv.URL + "#",
	}
	for _, base := range badBaseURLs {
		if err := c.SelectProxy(ctx, base, "tok", "Proxy", "NodeA"); err == nil {
			t.Errorf("SelectProxy(%q) expected error, got nil", base)
		} else if strings.Contains(err.Error(), base) {
			t.Errorf("SelectProxy error echoed base URL %q: %v", base, err)
		}
		if _, err := c.GetProxies(ctx, base, "tok"); err == nil {
			t.Errorf("GetProxies(%q) expected error, got nil", base)
		}
		if err := c.UpdateProxyProvider(ctx, base, "tok", "sub1"); err == nil {
			t.Errorf("UpdateProxyProvider(%q) expected error, got nil", base)
		}
		if _, err := c.DialLogsWS(ctx, base, "tok", "info"); err == nil {
			t.Errorf("DialLogsWS(%q) expected error, got nil", base)
		}
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("expected 0 requests sent to server for invalid controller URLs, got %d", got)
	}
}

// 传输层错误不得将 controller 地址、查询参数或 secret 泄漏到返回错误文本中。
func TestRuntimeErrorRedactsControllerAddressAndSecret(t *testing.T) {
	c := mruntime.NewClient(netx.NewManager(netx.Config{}))
	ctrl := "http://127.0.0.1:1/?k=CTRLQUERYSENTINEL"
	_, err := c.GetProxies(context.Background(), ctrl, "SECRETSENTINEL")
	if err == nil {
		t.Fatal("expected dial error")
	}
	if strings.Contains(err.Error(), "SECRETSENTINEL") {
		t.Errorf("controller secret leaked in error: %v", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1:1") || strings.Contains(err.Error(), "CTRLQUERYSENTINEL") {
		t.Errorf("controller address leaked in error text: %v", err)
	}
}
