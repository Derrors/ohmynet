// Package stdio 实现 `ohmynet mcp` 薄桥子命令：通过官方 MCP Go SDK 在 stdio 上提供只读 MCP 协议，
// 并将工具清单与工具调用转发给 ohmynet 服务端 `/api/mcp/v1/*`。
//
// 安全边界（D1/D11/D12/§6）：
//   - 不打开数据库、不读取数据目录、不监听任何端口、不导入任何业务包或 PocketBase；
//   - 全部网络请求经 internal/netx 发起，禁止重定向，超时 30 秒；
//   - stdout 专用于 MCP JSON-RPC 协议帧，日志仅输出到 stderr 且永不含 token 明文。
package stdio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/version"
	"github.com/Derrors/ohmynet/internal/netx"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
)

const (
	// DefaultServerURL 为 `ohmynet mcp` 默认连接的本地 ohmynet 控制面地址（D11）。
	DefaultServerURL = "http://127.0.0.1:8787"
	// EnvMCPToken 为读取 MCP token 的默认环境变量名（D11）。
	EnvMCPToken = "OHMYNET_MCP_TOKEN"
	// DefaultHTTPTimeout 为单次服务端 HTTP 请求超时（D11：30 秒）。
	DefaultHTTPTimeout = 30 * time.Second
	// MaxHTTPResponseBytes 为单次服务端 HTTP 响应读取字节上限（防异常大包占用内存）。
	MaxHTTPResponseBytes = 512 * 1024
)

var (
	// ErrInvalidServerURL 表示 --server 地址不合法（如 http:// 指向公网地址、包含凭据或不支持协议）。
	ErrInvalidServerURL = errors.New("invalid mcp server URL")
	// ErrInvalidTokenFile 表示 --token-file 不存在、为目录或文件权限宽于 0600。
	ErrInvalidTokenFile = errors.New("invalid mcp token file")
	// ErrMissingToken 表示环境变量 OHMYNET_MCP_TOKEN 与 --token-file 均未提供有效 token。
	ErrMissingToken = errors.New("missing MCP token (set OHMYNET_MCP_TOKEN or --token-file)")
	// ErrRedirectRejected 表示服务端返回 3xx 重定向，客户端已拒绝跟随（D11）。
	ErrRedirectRejected = errors.New("redirects are not allowed for MCP client")
)

// RemoteToolAnnotations 描述服务端返回的工具只读注解。
type RemoteToolAnnotations struct {
	ReadOnlyHint    bool  `json:"readOnlyHint"`
	DestructiveHint *bool `json:"destructiveHint,omitempty"`
	IdempotentHint  bool  `json:"idempotentHint"`
	OpenWorldHint   *bool `json:"openWorldHint,omitempty"`
}

// RemoteTool 描述 GET /api/mcp/v1/tools 返回的单条工具定义。
type RemoteTool struct {
	Name        string                `json:"name"`
	Category    string                `json:"category"`
	Description string                `json:"description"`
	InputSchema json.RawMessage       `json:"input_schema"`
	Annotations RemoteToolAnnotations `json:"annotations"`
}

type remoteToolsResponse struct {
	Tools []RemoteTool `json:"tools"`
}

type remoteErrorBody struct {
	Code       int    `json:"code"`
	Message    string `json:"message"`
	RetryAfter int    `json:"retry_after,omitempty"`
}

// BridgeConfig 配置 stdio MCP 薄桥。
type BridgeConfig struct {
	ServerURL string
	Token     string
	Timeout   time.Duration
	NetMgr    *netx.Manager
	Logger    *slog.Logger
}

// Bridge 为 stdio MCP 协议与服务端 /api/mcp/v1/* 之间的无状态薄桥。
type Bridge struct {
	baseURL     *url.URL
	token       string
	tokenPrefix string
	httpClient  *http.Client
	logger      *slog.Logger
}

// NewCommand 构建 `ohmynet mcp` 子命令（D11：不提供 --token 参数，只支持 --server 与 --token-file / OHMYNET_MCP_TOKEN）。
func NewCommand(logger *slog.Logger) *cobra.Command {
	var (
		serverURL string
		tokenFile string
	)

	cmd := &cobra.Command{
		Use:          "mcp",
		Args:         cobra.NoArgs,
		Short:        "Run read-only MCP stdio bridge against an ohmynet server",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			errLog := logger
			if errLog == nil {
				errLog = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
			}
			tok, err := LoadToken(tokenFile, os.Getenv)
			if err != nil {
				return err
			}
			bridge, err := NewBridge(BridgeConfig{
				ServerURL: serverURL,
				Token:     tok,
				Timeout:   DefaultHTTPTimeout,
				Logger:    errLog,
			})
			if err != nil {
				return err
			}
			errLog.Info("starting ohmynet mcp stdio bridge",
				"server", bridge.baseURL.String(),
				"token_prefix", bridge.tokenPrefix,
				"version", version.Version,
			)
			return bridge.Run(cmd.Context(), &sdkmcp.StdioTransport{})
		},
	}

	cmd.Flags().StringVar(&serverURL, "server", DefaultServerURL, "ohmynet server base URL (http:// loopback/private LAN only, or https://)")
	cmd.Flags().StringVar(&tokenFile, "token-file", "", "path to file containing MCP token (permissions must be 0600 or stricter; falls back to OHMYNET_MCP_TOKEN)")

	return cmd
}

// LoadToken 从 --token-file 或环境变量 OHMYNET_MCP_TOKEN 读取 MCP token（D11）。
// 当 tokenFile 权限宽于 0600（任一 group/other 权限位非零）时拒绝启动。
func LoadToken(tokenFile string, envLookup func(string) string) (string, error) {
	path := strings.TrimSpace(tokenFile)
	if path != "" {
		info, err := os.Stat(path)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidTokenFile, err)
		}
		if info.IsDir() {
			return "", fmt.Errorf("%w: path is a directory", ErrInvalidTokenFile)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return "", fmt.Errorf("%w: file mode %04o is too permissive (must be 0600 or stricter)", ErrInvalidTokenFile, perm)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("%w: read file: %v", ErrInvalidTokenFile, err)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", fmt.Errorf("%w: token file is empty", ErrMissingToken)
		}
		return tok, nil
	}

	if envLookup == nil {
		envLookup = os.Getenv
	}
	tok := strings.TrimSpace(envLookup(EnvMCPToken))
	if tok == "" {
		return "", ErrMissingToken
	}
	return tok, nil
}

// ValidateServerURL 校验 D11 规定的服务端地址策略：
//   - 仅允许 http:// 或 https://，禁止 userinfo、query 与 fragment；
//   - http:// 仅允许回环地址（127.0.0.0/8、::1、localhost）或私网地址（RFC 1918、IPv6 ULA fc00::/7），拒绝公网明文 HTTP；
//   - https:// 允许任意非 fake-ip 地址。
func ValidateServerURL(raw string) (*url.URL, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, false, fmt.Errorf("%w: server URL is empty", ErrInvalidServerURL)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrInvalidServerURL, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return nil, false, fmt.Errorf("%w: scheme must be http or https", ErrInvalidServerURL)
	}
	if u.User != nil {
		return nil, false, fmt.Errorf("%w: userinfo in server URL is not allowed", ErrInvalidServerURL)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, false, fmt.Errorf("%w: query and fragment are not allowed", ErrInvalidServerURL)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, false, fmt.Errorf("%w: host is required", ErrInvalidServerURL)
	}

	requirePrivateOrLoopback := scheme == "http"
	if requirePrivateOrLoopback {
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if !isAllowedHTTPIP(ip) {
				return nil, false, fmt.Errorf("%w: plaintext http:// is only allowed for loopback or private LAN addresses (got %s)", ErrInvalidServerURL, ip.Unmap())
			}
		} else {
			lower := strings.ToLower(strings.TrimSuffix(host, "."))
			// 对于带点号的域名（如 example.com），直接拒绝明文 http://；
			// 仅放行 localhost 或单标签内网主机名，并由拨号阶段 CheckTargetIP 二次校验解析出的目标 IP。
			if lower != "localhost" && strings.Contains(lower, ".") {
				return nil, false, fmt.Errorf("%w: plaintext http:// to domain %q is not allowed (use https:// or a loopback/LAN IP)", ErrInvalidServerURL, host)
			}
		}
	}

	normalized := &url.URL{
		Scheme: scheme,
		Host:   u.Host,
		Path:   strings.TrimRight(u.Path, "/"),
	}
	return normalized, requirePrivateOrLoopback, nil
}

func isAllowedHTTPIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return true
	}
	// RFC 1918 IPv4（10/8, 172.16/12, 192.168/16）与 IPv6 ULA（fc00::/7）
	return ip.IsPrivate()
}

// NewBridge 初始化 MCP stdio 薄桥（通过 netx 构造禁止重定向、30 秒超时的 HTTP 客户端）。
func NewBridge(cfg BridgeConfig) (*Bridge, error) {
	baseURL, requirePrivateOrLoopback, err := ValidateServerURL(cfg.ServerURL)
	if err != nil {
		return nil, err
	}
	tok := strings.TrimSpace(cfg.Token)
	if tok == "" {
		return nil, ErrMissingToken
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultHTTPTimeout
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}

	netMgr := cfg.NetMgr
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{
			Tracer: netx.NewTracer(netx.TraceEnabledFromEnv(), logger, nil),
		})
	}

	var checkTargetIP func(netip.Addr) error
	if requirePrivateOrLoopback {
		checkTargetIP = func(ip netip.Addr) error {
			if !isAllowedHTTPIP(ip) {
				return fmt.Errorf("%w: resolved IP %s is not loopback or private LAN for http://", ErrInvalidServerURL, ip.Unmap())
			}
			return nil
		}
	}

	client := netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:         timeout,
		DisableRedirect: true,
		CheckTargetIP:   checkTargetIP,
	})

	return &Bridge{
		baseURL:     baseURL,
		token:       tok,
		tokenPrefix: tokenPrefixForLog(tok),
		httpClient:  client,
		logger:      logger,
	}, nil
}

// FetchTools 从服务端 GET /api/mcp/v1/tools 拉取当前 token 可见的只读工具清单。
func (b *Bridge) FetchTools(ctx context.Context) ([]RemoteTool, error) {
	body, status, err := b.doSameOrigin(ctx, http.MethodGet, "/api/mcp/v1/tools", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("fetch MCP tools failed (HTTP %d): %s", status, b.extractErrorMessage(body, status))
	}
	var resp remoteToolsResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decode MCP tools response: %w", err)
	}
	return resp.Tools, nil
}

// CallTool 向服务端 POST /api/mcp/v1/tools/{name}/call 转发一次工具调用。
func (b *Bridge) CallTool(ctx context.Context, name string, rawArgs json.RawMessage) ([]byte, int, error) {
	trimmedArgs := bytes.TrimSpace(rawArgs)
	if len(trimmedArgs) == 0 || bytes.Equal(trimmedArgs, []byte("null")) {
		trimmedArgs = []byte(`{}`)
	}
	endpoint := "/api/mcp/v1/tools/" + url.PathEscape(strings.TrimSpace(name)) + "/call"
	return b.doSameOrigin(ctx, http.MethodPost, endpoint, trimmedArgs)
}

func (b *Bridge) doSameOrigin(ctx context.Context, method, relPath string, payload []byte) ([]byte, int, error) {
	reqURL := *b.baseURL
	reqURL.Path = b.baseURL.Path + relPath
	// D11：强制同源校验，确保 token 绝不发送到 --server 之外的任何源。
	if reqURL.Scheme != b.baseURL.Scheme || reqURL.Host != b.baseURL.Host {
		return nil, 0, fmt.Errorf("refusing cross-origin MCP request to %s", reqURL.Host)
	}

	var bodyReader io.Reader
	if payload != nil {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL.String(), bodyReader)
	if err != nil {
		return nil, 0, b.scrubError(err)
	}
	req.Header.Set("Authorization", "Bearer "+b.token)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return nil, 0, b.scrubError(err)
	}
	defer resp.Body.Close()

	// D11：显式拒绝一切 3xx 重定向，不跟随且不透传 token。
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, resp.StatusCode, fmt.Errorf("%w (HTTP %d)", ErrRedirectRejected, resp.StatusCode)
	}

	limited := io.LimitReader(resp.Body, MaxHTTPResponseBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, resp.StatusCode, b.scrubError(err)
	}
	if len(raw) > MaxHTTPResponseBytes {
		return nil, resp.StatusCode, fmt.Errorf("server response exceeded %d bytes", MaxHTTPResponseBytes)
	}
	return raw, resp.StatusCode, nil
}

// NewMCPServer 从服务端拉取工具清单并构建官方 SDK MCP Server 实例（所有工具均强制标注只读）。
func (b *Bridge) NewMCPServer(ctx context.Context) (*sdkmcp.Server, error) {
	tools, err := b.FetchTools(ctx)
	if err != nil {
		return nil, err
	}

	srv := sdkmcp.NewServer(&sdkmcp.Implementation{
		Name:    "ohmynet",
		Version: version.Version,
	}, nil)

	for _, rt := range tools {
		toolDef := rt
		schema := toolDef.InputSchema
		if len(bytes.TrimSpace(schema)) == 0 {
			schema = json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`)
		}
		destructive := false
		openWorld := false
		srv.AddTool(&sdkmcp.Tool{
			Name:        toolDef.Name,
			Description: toolDef.Description,
			InputSchema: schema,
			Annotations: &sdkmcp.ToolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: &destructive,
				IdempotentHint:  true,
				OpenWorldHint:   &openWorld,
			},
		}, b.makeToolHandler(toolDef.Name))
	}

	b.logger.Info("registered read-only MCP tools from server",
		"count", len(tools),
		"token_prefix", b.tokenPrefix,
	)
	return srv, nil
}

func (b *Bridge) makeToolHandler(toolName string) sdkmcp.ToolHandler {
	return func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		var args json.RawMessage
		if req != nil && req.Params != nil {
			args = req.Params.Arguments
		}
		body, status, err := b.CallTool(ctx, toolName, args)
		if err != nil {
			b.logger.Warn("mcp tool call transport failed",
				"tool", toolName,
				"token_prefix", b.tokenPrefix,
				"error", b.scrubString(err.Error()),
			)
			return &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{
					&sdkmcp.TextContent{Text: b.scrubString(err.Error())},
				},
			}, nil
		}
		if status != http.StatusOK {
			msg := b.extractErrorMessage(body, status)
			b.logger.Warn("mcp tool call returned error status",
				"tool", toolName,
				"status", status,
				"token_prefix", b.tokenPrefix,
			)
			return &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{
					&sdkmcp.TextContent{Text: fmt.Sprintf("HTTP %d: %s", status, msg)},
				},
			}, nil
		}
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{
				&sdkmcp.TextContent{Text: string(body)},
			},
		}, nil
	}
}

// Run 启动薄桥并在指定传输（默认 StdioTransport）上提供 MCP 服务直至上下文取消或 EOF。
func (b *Bridge) Run(ctx context.Context, transport sdkmcp.Transport) error {
	srv, err := b.NewMCPServer(ctx)
	if err != nil {
		return err
	}
	if transport == nil {
		transport = &sdkmcp.StdioTransport{}
	}
	return srv.Run(ctx, transport)
}

func (b *Bridge) extractErrorMessage(body []byte, status int) string {
	var parsed remoteErrorBody
	if err := json.Unmarshal(body, &parsed); err == nil && strings.TrimSpace(parsed.Message) != "" {
		msg := b.scrubString(parsed.Message)
		if status == http.StatusTooManyRequests && parsed.RetryAfter > 0 {
			return fmt.Sprintf("%s (retry after %ds)", msg, parsed.RetryAfter)
		}
		return msg
	}
	text := strings.TrimSpace(string(body))
	if text == "" {
		return http.StatusText(status)
	}
	if len(text) > 256 {
		text = text[:256]
	}
	return b.scrubString(text)
}

func (b *Bridge) scrubString(s string) string {
	if b.token == "" || s == "" {
		return s
	}
	return strings.ReplaceAll(s, b.token, b.tokenPrefix+"...")
}

func (b *Bridge) scrubError(err error) error {
	if err == nil {
		return nil
	}
	if b.token != "" && strings.Contains(err.Error(), b.token) {
		return errors.New(b.scrubString(err.Error()))
	}
	return err
}

func tokenPrefixForLog(tok string) string {
	t := strings.TrimSpace(tok)
	if len(t) >= 12 {
		return t[:12]
	}
	if len(t) == 0 {
		return ""
	}
	return t[:min(4, len(t))] + "..."
}
