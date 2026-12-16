package proxy_test

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/proxy"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/coder/websocket"
)

type trackUnsubConsoleLogSub struct {
	ch      chan proxy.ConsoleLogEntry
	unsubCh chan struct{}
	once    sync.Once
}

func (s *trackUnsubConsoleLogSub) C() <-chan proxy.ConsoleLogEntry { return s.ch }
func (s *trackUnsubConsoleLogSub) Unsubscribe() {
	s.once.Do(func() {
		close(s.ch)
		close(s.unsubCh)
	})
}

func newConsoleServiceWithUserLookup(t *testing.T) (core.App, *proxy.Service, *stubRuntimeConsole, string) {
	t.Helper()
	tmpDir := t.TempDir()
	app := pbtest.NewAppAt(t, tmpDir+"/pb_data")
	mk, err := secret.LoadOrGenerateMasterKey(secret.KeyConfig{
		DataRootDir:    tmpDir,
		UseExplicitEnv: true,
	})
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	auditSvc := audit.NewService(app, nil)
	secretSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatalf("new secret service: %v", err)
	}
	instCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatalf("find mihomo_instances: %v", err)
	}
	inst := core.NewRecord(instCol)
	inst.Set("name", "console-stream-inst")
	inst.Set("controller_url", "http://127.0.0.1:9090")
	inst.Set("enabled", true)
	if err := app.Save(inst); err != nil {
		t.Fatalf("save instance: %v", err)
	}

	stub := &stubRuntimeConsole{}
	svc, err := proxy.NewService(proxy.ServiceConfig{
		App:             app,
		MasterKey:       mk,
		Secrets:         secretSvc,
		Audit:           auditSvc,
		MihomoInstances: newTestMihomoService(t, app),
		RuntimeConsole:  stub,
		UserLookup: func(userID string) (string, bool, error) {
			rec, err := app.FindRecordById(collections.CollectionUsers, userID)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return "", false, nil
				}
				return "", false, err
			}
			if rec == nil {
				return "", false, nil
			}
			return rec.TokenKey(), true, nil
		},
	})
	if err != nil {
		t.Fatalf("new proxy service: %v", err)
	}
	t.Cleanup(svc.Stop)
	return app, svc, stub, inst.Id
}

// TestConsoleLogsWSRevalidatesDeletedUserAfterAccept 验证建连登记后重新校验用户与代数：
// 即使在 Accept 之后、吊销钩子触发之前用户已被删除，服务端也必须在推首帧前以 4003 断开。
func TestConsoleLogsWSRevalidatesDeletedUserAfterAccept(t *testing.T) {
	t.Parallel()
	app, svc, stub, instID := newConsoleServiceWithUserLookup(t)
	stub.subscribeLogsFn = func(_, _ string) ([]proxy.ConsoleLogEntry, proxy.ConsoleLogSubscription, error) {
		return []proxy.ConsoleLogEntry{{Seq: 1, Payload: "must-not-deliver"}}, &noopConsoleLogSub{ch: make(chan proxy.ConsoleLogEntry)}, nil
	}

	usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatalf("find users collection: %v", err)
	}
	userRec := core.NewRecord(usersCol)
	userRec.SetEmail("race-del@example.com")
	userRec.SetPassword("StrongPass123!")
	userRec.Set("name", "RaceUser")
	userRec.Set("role", "viewer")
	if err := app.Save(userRec); err != nil {
		t.Fatalf("save user: %v", err)
	}

	// 在 Accept 之后直接删除数据库中的用户记录（模拟 DB 已删、但吊销钩子尚未调用的窗口）。
	svc.SetConsoleWSAfterAcceptHook(func(_ string) {
		_ = app.Delete(userRec)
	})
	defer svc.SetConsoleWSAfterAcceptHook(nil)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		svc.ServeConsoleLogsWS(w, r, instID)
	}))
	defer srv.Close()

	tk, err := svc.IssueConsoleLogTicket(userRec.Id, userRec.TokenKey(), instID)
	if err != nil {
		t.Fatalf("IssueConsoleLogTicket: %v", err)
	}

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/proxy/instances/" + instID + "/console/logs/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient:   srv.Client(),
		Subprotocols: []string{"ohmynet-ticket." + tk.Ticket},
		HTTPHeader:   http.Header{"Origin": []string{srv.URL}},
	})
	if err != nil {
		return
	}
	defer conn.CloseNow()

	_, msg, rErr := conn.Read(ctx)
	if rErr == nil {
		t.Fatalf("expected 4003 close for user deleted during accept window, but received message: %s", string(msg))
	}
	if status := websocket.CloseStatus(rErr); status != websocket.StatusCode(4003) {
		t.Fatalf("expected close status 4003, got %v (err=%v)", status, rErr)
	}
}

// TestConsoleLogsWSRejectsQueryTicket 验证控制台日志 WS 拒绝通过查询串 ?ticket= 传递票据。
func TestConsoleLogsWSRejectsQueryTicket(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)
	h.console.subscribeLogsFn = func(_, _ string) ([]proxy.ConsoleLogEntry, proxy.ConsoleLogSubscription, error) {
		return []proxy.ConsoleLogEntry{}, &noopConsoleLogSub{ch: make(chan proxy.ConsoleLogEntry)}, nil
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.svc.ServeConsoleLogsWS(w, r, h.instanceID)
	}))
	defer srv.Close()

	tk, err := h.svc.IssueConsoleLogTicket("u-qt", "tok-qt", h.instanceID)
	if err != nil {
		t.Fatalf("IssueConsoleLogTicket: %v", err)
	}
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/proxy/instances/" + h.instanceID + "/console/logs/ws?ticket=" + tk.Ticket
	conn, resp, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPClient: srv.Client(),
		HTTPHeader: http.Header{"Origin": []string{srv.URL}},
	})
	if conn != nil {
		_ = conn.CloseNow()
	}
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401 rejecting ?ticket= on console logs WS, got resp=%v err=%v", resp, err)
	}
}

// TestConsoleLogsWSKeepaliveClosesSilentPeerAndUnsubscribesUpstream 验证半开 WS 连接未回复 Pong 时，
// 服务端 Ping/Pong 保活会主动断开连接、释放连接槽并退订上游日志流。
func TestConsoleLogsWSKeepaliveClosesSilentPeerAndUnsubscribesUpstream(t *testing.T) {
	t.Parallel()
	h := newConsoleTestHarness(t)
	h.svc.SetConsoleWSKeepalive(30*time.Millisecond, 60*time.Millisecond)

	unsubCh := make(chan struct{})
	h.console.subscribeLogsFn = func(_, _ string) ([]proxy.ConsoleLogEntry, proxy.ConsoleLogSubscription, error) {
		return []proxy.ConsoleLogEntry{}, &trackUnsubConsoleLogSub{
			ch:      make(chan proxy.ConsoleLogEntry),
			unsubCh: unsubCh,
		}, nil
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.svc.ServeConsoleLogsWS(w, r, h.instanceID)
	}))
	defer srv.Close()

	tk, err := h.svc.IssueConsoleLogTicket("u-ka", "tok-ka", h.instanceID)
	if err != nil {
		t.Fatalf("IssueConsoleLogTicket: %v", err)
	}

	// 用原始 TCP 完成 WebSocket 升级后停止读取与回复 Pong，确定性模拟半开黑洞对端。
	addr := strings.TrimPrefix(srv.URL, "http://")
	rawConn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial raw tcp: %v", err)
	}
	defer rawConn.Close()

	upgradeReq := "GET /api/proxy/instances/" + h.instanceID + "/console/logs/ws?level=info HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Origin: " + srv.URL + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Protocol: ohmynet-ticket." + tk.Ticket + "\r\n\r\n"
	if _, err := rawConn.Write([]byte(upgradeReq)); err != nil {
		t.Fatalf("write upgrade req: %v", err)
	}
	buf := make([]byte, 1024)
	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := rawConn.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "101 Switching Protocols") {
		t.Fatalf("expected 101 upgrade, got %q err=%v", string(buf[:n]), err)
	}

	// 半开对端不再回复 Pong：服务端应在保活超时后断开并触发上游 SubscribeLogs.Unsubscribe()。
	select {
	case <-unsubCh:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream log subscription was NOT unsubscribed after WS keepalive timeout on silent peer")
	}
}

// TestConsoleLogsWSUserLookupErrorDoesNotReportRevoked 验证 UserLookup 返回数据库故障时：
// 1. 升级前返回 HTTP 500（非 401 session revoked）；
// 2. 升级后激活阶段失败以 1011 InternalError 关闭（非 4003 Session revoked）。
func TestConsoleLogsWSUserLookupErrorDoesNotReportRevoked(t *testing.T) {
	t.Parallel()
	app := pbtest.NewApp(t)
	mk, err := secret.LoadMasterKeyForApp(app, secret.KeyConfig{DataRootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	auditSvc := audit.NewService(app, nil)
	secretSvc, err := secret.NewService(app, mk, auditSvc)
	if err != nil {
		t.Fatal(err)
	}
	instCol, err := app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		t.Fatal(err)
	}
	inst := core.NewRecord(instCol)
	inst.Set("name", "ws-dberr-inst")
	inst.Set("controller_url", "http://127.0.0.1:9090")
	inst.Set("enabled", true)
	if err := app.Save(inst); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var lookupErr error
	svc, err := proxy.NewService(proxy.ServiceConfig{
		App:             app,
		MasterKey:       mk,
		Secrets:         secretSvc,
		Audit:           auditSvc,
		MihomoInstances: newTestMihomoService(t, app),
		RuntimeConsole:  &stubRuntimeConsole{},
		UserLookup: func(string) (string, bool, error) {
			mu.Lock()
			defer mu.Unlock()
			if lookupErr != nil {
				return "", false, lookupErr
			}
			return "tk-ok", true, nil
		},
	})
	if err != nil {
		t.Fatalf("proxy.NewService: %v", err)
	}
	t.Cleanup(svc.Stop)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		svc.ServeConsoleLogsWS(w, r, inst.Id)
	}))
	defer srv.Close()

	// 1. 升级前 UserLookup 返回 DB 错误 -> HTTP 500
	tk1, err := svc.IssueConsoleLogTicket("u-err", "tk-ok", inst.Id)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	lookupErr = errors.New("simulated users db read timeout")
	mu.Unlock()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/proxy/instances/" + inst.Id + "/console/logs/ws"
	conn1, resp1, dialErr1 := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPClient:   srv.Client(),
		HTTPHeader:   http.Header{"Origin": []string{srv.URL}},
		Subprotocols: []string{"ohmynet-ticket." + tk1.Ticket},
	})
	if conn1 != nil {
		_ = conn1.CloseNow()
	}
	if dialErr1 == nil || resp1 == nil || resp1.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500 on pre-upgrade DB lookup error, got resp=%v err=%v", resp1, dialErr1)
	}

	// 2. Accept 后、Activate 前注入 DB 错误 -> 关闭码 1011 InternalError（而非 4003 Session revoked）
	mu.Lock()
	lookupErr = nil
	mu.Unlock()
	svc.SetConsoleWSAfterAcceptHook(func(string) {
		mu.Lock()
		lookupErr = errors.New("simulated users db read timeout after accept")
		mu.Unlock()
	})
	tk2, err := svc.IssueConsoleLogTicket("u-err", "tk-ok", inst.Id)
	if err != nil {
		t.Fatal(err)
	}
	conn2, _, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPClient:   srv.Client(),
		HTTPHeader:   http.Header{"Origin": []string{srv.URL}},
		Subprotocols: []string{"ohmynet-ticket." + tk2.Ticket},
	})
	if err != nil {
		t.Fatalf("dial ws for post-accept error test: %v", err)
	}
	defer conn2.CloseNow()
	_, _, readErr := conn2.Read(context.Background())
	if code := websocket.CloseStatus(readErr); code != websocket.StatusInternalError {
		t.Fatalf("expected close code %d (StatusInternalError) on post-accept DB lookup error, got %d (err=%v)", websocket.StatusInternalError, code, readErr)
	}
}
