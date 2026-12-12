package stdio_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mcp/stdio"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestCLIFlagPolicyAndValidationD11 覆盖 §7 #7 参数校验：
// - 不提供 --token 命令行参数；
// - 拒绝 http:// 到公网地址与公网域名，允许回环、RFC1918、ULA 与 https://；
// - 拒绝权限宽于 0600 的 token 文件，接受 0600 与环境变量 OHMYNET_MCP_TOKEN；
// - 拒绝服务端 3xx 重定向且不泄露 token。
func TestCLIFlagPolicyAndValidationD11(t *testing.T) {
	cmd := stdio.NewCommand(nil)
	if cmd.Flags().Lookup("token") != nil {
		t.Fatalf("D11 violation: ohmynet mcp must NOT expose a --token CLI flag")
	}
	if cmd.Flags().Lookup("server") == nil || cmd.Flags().Lookup("token-file") == nil {
		t.Fatalf("expected --server and --token-file flags")
	}

	// URL 策略校验
	allowedURLs := []string{
		"http://127.0.0.1:8787",
		"http://[::1]:8787",
		"http://localhost:8787",
		"http://192.168.1.10:8787",
		"http://10.0.0.5:8787",
		"http://[fd00::1]:8787",
		"https://nas.example.com:8443",
		"https://203.0.113.10:8443",
	}
	for _, raw := range allowedURLs {
		if _, _, err := stdio.ValidateServerURL(raw); err != nil {
			t.Fatalf("expected URL %q to be allowed, got: %v", raw, err)
		}
	}

	rejectedURLs := []string{
		"",
		"ftp://127.0.0.1:8787",
		"http://203.0.113.10:8787",
		"http://198.51.100.5:8787",
		"http://nas.example.com:8787",
		"http://user:pass@127.0.0.1:8787",
		"https://127.0.0.1:8787/?token=abc",
		"http://100.64.1.2:8787", // CGNAT 非 RFC1918 私网
	}
	for _, raw := range rejectedURLs {
		if _, _, err := stdio.ValidateServerURL(raw); err == nil {
			t.Fatalf("expected URL %q to be rejected", raw)
		}
	}

	// Token 文件权限校验（拒绝 0644，接受 0600）
	dir := t.TempDir()
	widePath := filepath.Join(dir, "wide.token")
	if err := os.WriteFile(widePath, []byte("omn_mcp_SECRETTOKEN_WIDE_1234567890\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(widePath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := stdio.LoadToken(widePath, nil); !errors.Is(err, stdio.ErrInvalidTokenFile) {
		t.Fatalf("expected ErrInvalidTokenFile for 0644 token file, got: %v", err)
	}

	strictPath := filepath.Join(dir, "strict.token")
	if err := os.WriteFile(strictPath, []byte("  omn_mcp_SECRETTOKEN_STRICT_1234567890  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gotTok, err := stdio.LoadToken(strictPath, nil)
	if err != nil || gotTok != "omn_mcp_SECRETTOKEN_STRICT_1234567890" {
		t.Fatalf("LoadToken(0600) = %q err=%v", gotTok, err)
	}

	// 环境变量回退
	envTok, err := stdio.LoadToken("", func(k string) string {
		if k == stdio.EnvMCPToken {
			return "omn_mcp_ENVTOKEN_1234567890"
		}
		return ""
	})
	if err != nil || envTok != "omn_mcp_ENVTOKEN_1234567890" {
		t.Fatalf("LoadToken(env) = %q err=%v", envTok, err)
	}
	if _, err := stdio.LoadToken("", func(string) string { return "" }); !errors.Is(err, stdio.ErrMissingToken) {
		t.Fatalf("expected ErrMissingToken when both empty, got: %v", err)
	}

	// 拒绝 3xx 重定向，且目标重定向服务器不收到任何请求
	targetHit := false
	redirTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer redirTarget.Close()

	redirSrc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirTarget.URL+"/steal", http.StatusFound)
	}))
	defer redirSrc.Close()

	bridge, err := stdio.NewBridge(stdio.BridgeConfig{
		ServerURL: redirSrc.URL,
		Token:     "omn_mcp_REDIR_SECRET_1234567890",
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	if _, err := bridge.FetchTools(context.Background()); !errors.Is(err, stdio.ErrRedirectRejected) {
		t.Fatalf("expected ErrRedirectRejected on 302, got: %v", err)
	}
	if targetHit {
		t.Fatalf("redirect target must never be contacted")
	}
}

// TestStdioPipeInitializePingToolsListCallAndPureJSONRPCStdout 覆盖 §7 #7：
// - 用内存管道驱动 stdio 完成 initialize、ping、tools/list、tools/call（含 429 转 MCP 错误）；
// - 验证 stdout 的第一字节与每一行都是合法 JSON-RPC；
// - 验证 stderr 日志绝不包含明文 token。
func TestStdioPipeInitializePingToolsListCallAndPureJSONRPCStdout(t *testing.T) {
	const secretToken = "omn_mcp_UNITTEST_PLAIN_SECRET_9876543210"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secretToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/mcp/v1/tools":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tools":[{"name":"get_network_profile","category":"diagnostics","description":"Latest profile","input_schema":{"type":"object","properties":{},"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}},{"name":"rate_limited_tool","category":"diagnostics","description":"Simulated 429","input_schema":{"type":"object","properties":{},"additionalProperties":false},"annotations":{"readOnlyHint":true,"destructiveHint":false}}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/mcp/v1/tools/get_network_profile/call":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"nat_type":"double_nat","has_public_ipv4":false}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/mcp/v1/tools/rate_limited_tool/call":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"code":429,"message":"MCP token rate limit exceeded","retry_after":12}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	bridge, err := stdio.NewBridge(stdio.BridgeConfig{
		ServerURL: srv.URL,
		Token:     secretToken,
		Logger:    logger,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- bridge.Run(ctx, &sdkmcp.IOTransport{
			Reader: c2sR,
			Writer: s2cW,
		})
	}()

	// 捕获所有 stdout 字节以逐行验证 JSON-RPC 纯净性（D11）。
	var stdoutCapture bytes.Buffer
	teeOut := io.TeeReader(s2cR, &stdoutCapture)
	scanner := bufio.NewScanner(teeOut)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	send := func(msg string) {
		t.Helper()
		if _, err := io.WriteString(c2sW, msg+"\n"); err != nil {
			t.Fatalf("write stdin: %v", err)
		}
	}
	readResp := func() map[string]any {
		t.Helper()
		if !scanner.Scan() {
			t.Fatalf("unexpected EOF reading stdout: %v", scanner.Err())
		}
		line := scanner.Text()
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("stdout line is not valid JSON: %q err=%v", line, err)
		}
		if obj["jsonrpc"] != "2.0" {
			t.Fatalf("stdout line missing jsonrpc=2.0: %q", line)
		}
		return obj
	}

	// 1. initialize（协商 2025-11-25 以测试 ping / tools/list / tools/call 完整交互）
	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test-pipe","version":"1.0"}}}`)
	initResp := readResp()
	if initResp["error"] != nil {
		t.Fatalf("initialize error: %+v", initResp["error"])
	}
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	// 2. ping
	send(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	pingResp := readResp()
	if pingResp["error"] != nil {
		t.Fatalf("ping error: %+v", pingResp["error"])
	}

	// 3. tools/list
	send(`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`)
	listResp := readResp()
	if listResp["error"] != nil {
		t.Fatalf("tools/list error: %+v", listResp["error"])
	}
	resMap := listResp["result"].(map[string]any)
	toolsArr := resMap["tools"].([]any)
	if len(toolsArr) != 2 {
		t.Fatalf("expected 2 tools in tools/list, got %d", len(toolsArr))
	}
	firstTool := toolsArr[0].(map[string]any)
	ann := firstTool["annotations"].(map[string]any)
	if ann["readOnlyHint"] != true || ann["destructiveHint"] != false {
		t.Fatalf("expected readOnlyHint=true destructiveHint=false, got %+v", ann)
	}

	// 4. tools/call 成功
	send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_network_profile","arguments":{}}}`)
	callResp := readResp()
	if callResp["error"] != nil {
		t.Fatalf("tools/call protocol error: %+v", callResp["error"])
	}
	callRes := callResp["result"].(map[string]any)
	if isErr, _ := callRes["isError"].(bool); isErr {
		t.Fatalf("expected successful tool result, got isError=true: %+v", callRes)
	}

	// 5. tools/call 429 -> 转为 MCP 工具错误（isError=true）
	send(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"rate_limited_tool","arguments":{}}}`)
	rlResp := readResp()
	rlRes := rlResp["result"].(map[string]any)
	if isErr, _ := rlRes["isError"].(bool); !isErr {
		t.Fatalf("expected 429 to map to MCP isError=true, got %+v", rlRes)
	}

	_ = c2sW.Close()
	if runErr := <-runErrCh; runErr != nil && !errors.Is(runErr, io.EOF) && !errors.Is(runErr, context.Canceled) {
		t.Fatalf("bridge.Run returned unexpected error: %v", runErr)
	}

	// 校验 stdout 第一字节为 '{' 且每一行都是合法 JSON-RPC 2.0
	rawOut := stdoutCapture.Bytes()
	if len(rawOut) == 0 || rawOut[0] != '{' {
		t.Fatalf("stdout must start with JSON object '{', got prefix: %q", string(rawOut[:min(20, len(rawOut))]))
	}
	for i, ln := range strings.Split(strings.TrimSpace(string(rawOut)), "\n") {
		var frame map[string]any
		if err := json.Unmarshal([]byte(ln), &frame); err != nil || frame["jsonrpc"] != "2.0" {
			t.Fatalf("stdout line %d is not valid JSON-RPC: %q", i+1, ln)
		}
	}

	// 校验 stderr 日志绝不含明文 token
	if strings.Contains(logBuf.String(), secretToken) {
		t.Fatalf("D11 violation: stderr log leaked plaintext token: %s", logBuf.String())
	}
}
