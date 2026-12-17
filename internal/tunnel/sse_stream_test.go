package tunnel_test

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func createTunnelTestUser(t *testing.T, app core.App) (userID, tokenKey string) {
	t.Helper()
	col, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
	if err != nil {
		t.Fatal(err)
	}
	u := core.NewRecord(col)
	u.SetEmail("sse-admin@example.com")
	u.SetPassword("StrongPass123!")
	u.Set("role", "admin")
	if err := app.Save(u); err != nil {
		t.Fatal(err)
	}
	return u.Id, u.TokenKey()
}

func TestTunnelLogSSEOutlivesServerWriteTimeout(t *testing.T) {
	t.Parallel()
	env := setupTunnelTestEnv(t)
	env.tunnelSvc.SetSSEHeartbeatInterval(40 * time.Millisecond)

	logPath := frpengine.SharedLogPath(filepath.Join(env.dataRoot, "tunnel"))
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte("2026-12-15 12:00:00.000 [I] [c.go:1] [ohmynet:srvA] initial-replay-line\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pbRouter, err := apis.NewRouter(env.app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: env.app, Router: pbRouter}
	env.tunnelSvc.RegisterRoutes(se)
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	// 模拟 PocketBase 的服务器级 WriteTimeout（缩短为 180ms 以便快速验证 SSE 清除整体写截止时间）。
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:      mux,
		WriteTimeout: 180 * time.Millisecond,
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	userID, tokenKey := createTunnelTestUser(t, env.app)
	ticketResp, err := env.tunnelSvc.IssueLogTicket(userID, tokenKey)
	if err != nil {
		t.Fatalf("issue ticket: %v", err)
	}
	ticket := ticketResp.Ticket

	reqCtx, cancelReq := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelReq()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://"+ln.Addr().String()+"/api/tunnel/servers/all/logs/stream?ticket="+ticket, nil)
	if err != nil {
		t.Fatal(err)
	}
	sseClient := &http.Client{Transport: &http.Transport{}}
	defer sseClient.CloseIdleConnections()
	resp, err := sseClient.Do(req)
	if err != nil {
		t.Fatalf("open SSE stream: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d, want 200", resp.StatusCode)
	}

	scanner := bufio.NewScanner(resp.Body)
	gotInitial := false
	gotInitialID := ""
	lastID := ""
	gotReplayEnd := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "id: ") {
			lastID = strings.TrimSpace(strings.TrimPrefix(line, "id: "))
		}
		if strings.Contains(line, "initial-replay-line") {
			gotInitial = true
			gotInitialID = lastID
		}
		if strings.HasPrefix(line, "event: replay-end") {
			gotReplayEnd = true
			break
		}
	}
	if !gotInitial || !gotReplayEnd || gotInitialID == "" {
		t.Fatalf("did not receive initial replay (%v, id=%q) and replay-end (%v): err=%v", gotInitial, gotInitialID, gotReplayEnd, scanner.Err())
	}

	// 等待超过服务器 WriteTimeout（180ms）后追加两条逐字节相同的突发日志行，
	// 流必须依然存活且为每条相同内容分配各自唯一且单调的 id:（文件偏移）。
	time.Sleep(280 * time.Millisecond)
	const burstLine = "2026-12-15 12:00:01.000 [I] [c.go:2] [ohmynet:srvA] post-writetimeout-line\n"
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(burstLine + burstLine); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	var postIDs []string
	curID := ""
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "id: ") {
			curID = strings.TrimSpace(strings.TrimPrefix(line, "id: "))
		}
		if strings.Contains(line, "post-writetimeout-line") {
			postIDs = append(postIDs, curID)
			if len(postIDs) == 2 {
				break
			}
		}
	}
	if len(postIDs) != 2 || postIDs[0] == "" || postIDs[1] == "" || postIDs[0] == postIDs[1] || postIDs[0] == gotInitialID {
		t.Fatalf("expected 2 distinct non-empty SSE event IDs for identical burst lines, got initial=%q post=%v (scanner err=%v)", gotInitialID, postIDs, scanner.Err())
	}
}

func TestTunnelLogSSEDisconnectsStalledPeerAndReleasesSlot(t *testing.T) {
	t.Parallel()
	env := setupTunnelTestEnv(t)
	env.tunnelSvc.SetSSEHeartbeatInterval(40 * time.Millisecond)
	env.tunnelSvc.SetSSEWriteTimeout(120 * time.Millisecond)

	logPath := frpengine.SharedLogPath(filepath.Join(env.dataRoot, "tunnel"))
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		t.Fatal(err)
	}
	// 预写足够大的回放日志，配合小接收缓冲区快速填满 TCP 窗口触发单次写超时。
	bigLine := "2026-12-15 12:00:00.000 [I] [c.go:1] [ohmynet:srvStall] " + strings.Repeat("X", 8192) + "\n"
	var sb strings.Builder
	for i := 0; i < 40; i++ {
		sb.WriteString(bigLine)
	}
	if err := os.WriteFile(logPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	pbRouter, err := apis.NewRouter(env.app)
	if err != nil {
		t.Fatal(err)
	}
	se := &core.ServeEvent{App: env.app, Router: pbRouter}
	env.tunnelSvc.RegisterRoutes(se)
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	userID, tokenKey := createTunnelTestUser(t, env.app)
	ticketResp, err := env.tunnelSvc.IssueLogTicket(userID, tokenKey)
	if err != nil {
		t.Fatalf("issue ticket: %v", err)
	}

	dialer := &net.Dialer{Timeout: 2 * time.Second}
	rawConn, err := dialer.DialContext(context.Background(), "tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial SSE server: %v", err)
	}
	defer func() { _ = rawConn.Close() }()
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096)
	}

	reqLine := "GET /api/tunnel/servers/all/logs/stream?ticket=" + ticketResp.Ticket + " HTTP/1.1\r\n" +
		"Host: " + ln.Addr().String() + "\r\n\r\n"
	if _, err := rawConn.Write([]byte(reqLine)); err != nil {
		t.Fatalf("write request: %v", err)
	}

	// 只读响应头，随后完全停止读取，并持续追加日志以填满内核发送缓冲区，验证服务端在有限时间内断开并释放连接槽。
	br := bufio.NewReader(rawConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("expected HTTP 200 status line, got %q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read response header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	// 持续追加大行直到服务端触发单次写截止时间并释放连接槽。
	stopWriter := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		chunk := strings.Repeat(bigLine, 32)
		for {
			select {
			case <-stopWriter:
				return
			default:
			}
			f, fErr := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
			if fErr == nil {
				_, _ = f.WriteString(chunk)
				_ = f.Close()
			}
			time.Sleep(30 * time.Millisecond)
		}
	}()
	defer func() {
		close(stopWriter)
		<-writerDone
	}()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if env.tunnelSvc.ActiveLogStreamCount() == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("stalled SSE peer did not disconnect and release slot within 4s (active=%d)", env.tunnelSvc.ActiveLogStreamCount())
}
