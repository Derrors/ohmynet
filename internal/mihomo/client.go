// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/modules/collector/gateway.collector.ts
package mihomo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/coder/websocket"
)

const (
	defaultHTTPTimeout          = 8 * time.Second
	connectionsFallbackTimeout  = 5 * time.Second
	defaultDialTimeout          = 10 * time.Second
	maxVersionBodyBytes         = 64 * 1024
	maxConnectionsFallbackBytes = 16 * 1024 * 1024 // A1：连接快照 HTTP 回退上限 16 MiB，超限报错不截断
	maxGatewayBodyBytes         = 16 * 1024 * 1024 // 兼容包含数千规则与数百代理节点的 controller JSON 响应
	maxWSMessageReadBytes       = 32 * 1024 * 1024 // 兼容数千并发连接的大型 /connections 帧
)

// allowedControllerMethods 显式白名单：M2a 阶段仅允许对 mihomo controller 发起只读 GET 请求，
// 任何写方法（POST/PUT/PATCH/DELETE）一律拒绝。
var allowedControllerMethods = map[string]bool{
	http.MethodGet: true,
}

// ReadOnlyClient 封装对 mihomo controller 的只读 HTTP/WebSocket 访问。
// 所有出站连接均通过 internal/netx 发起；凭据仅经由 Authorization: Bearer 请求头传递，绝不写入 URL。
type ReadOnlyClient struct {
	netMgr *netx.Manager
}

// NewReadOnlyClient 创建基于 netx 的只读 mihomo controller 客户端。
func NewReadOnlyClient(netMgr *netx.Manager) *ReadOnlyClient {
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{})
	}
	return &ReadOnlyClient{netMgr: netMgr}
}

// ValidateControllerURL 规范化并校验 mihomo controller 地址：
// 仅允许 http/https，禁止内嵌 userinfo 或携带 token/secret 查询参数。
func ValidateControllerURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: controller_url is required", ErrInvalidInput)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid controller_url: %v", ErrInvalidInput, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%w: controller_url scheme must be http or https", ErrInvalidInput)
	}
	if u.Host == "" {
		return "", fmt.Errorf("%w: controller_url must include host", ErrInvalidInput)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: controller_url must not embed credentials", ErrInvalidInput)
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			lk := strings.ToLower(k)
			if lk == "token" || lk == "secret" || lk == "auth" || lk == "authorization" {
				return "", fmt.Errorf("%w: controller_url must not carry %q in query string; store secret in secret vault", ErrInvalidInput, k)
			}
		}
	}
	u.Fragment = ""
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

// DoReadOnlyJSON 执行经过方法白名单校验的只读 HTTP 请求（仅允许 GET，响应体上限 64 KiB）。
func (c *ReadOnlyClient) DoReadOnlyJSON(ctx context.Context, method, controllerURL, path, secret string, out any) error {
	return c.DoReadOnlyJSONWithLimit(ctx, method, controllerURL, path, secret, maxVersionBodyBytes, out)
}

// DoReadOnlyJSONWithLimit 执行经过方法白名单校验的只读 HTTP 请求（仅允许 GET），并限制响应体最大字节数。
func (c *ReadOnlyClient) DoReadOnlyJSONWithLimit(ctx context.Context, method, controllerURL, path, secret string, maxBytes int64, out any) error {
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	if !allowedControllerMethods[upperMethod] {
		return fmt.Errorf("%w: method %q is not in read-only whitelist", ErrWriteMethodForbidden, upperMethod)
	}
	if maxBytes <= 0 {
		maxBytes = maxVersionBodyBytes
	}

	baseURL, err := ValidateControllerURL(controllerURL)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	fullURL := baseURL + path

	req, err := http.NewRequestWithContext(ctx, upperMethod, fullURL, nil)
	if err != nil {
		return fmt.Errorf("build controller request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}

	httpClient := c.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:         defaultHTTPTimeout,
		DisableRedirect: true,
	})
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request mihomo controller %s: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return fmt.Errorf("read mihomo controller response: %w", err)
	}
	if int64(len(body)) > maxBytes {
		return fmt.Errorf("mihomo controller %s response exceeds size limit (%d bytes)", path, maxBytes)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("mihomo controller authentication failed (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("mihomo controller returned HTTP %d", resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("decode mihomo controller %s response: %w", path, err)
		}
	}
	return nil
}

// TestVersion 只读调用 GET /version 验证 controller 连通性与 secret 有效性。
func (c *ReadOnlyClient) TestVersion(ctx context.Context, controllerURL, secret string) (*VersionInfo, error) {
	var info VersionInfo
	if err := c.DoReadOnlyJSON(ctx, http.MethodGet, controllerURL, "/version", secret, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// GetConnections 只读调用 GET /connections 获取当前活动连接快照（M4b A1 回退通道）：
// 超时 5 秒、响应体上限 16 MiB（超限报错不截断），不另开 WebSocket。
func (c *ReadOnlyClient) GetConnections(ctx context.Context, controllerURL, secret string) (*ConnectionsData, error) {
	reqCtx, cancel := context.WithTimeout(ctx, connectionsFallbackTimeout)
	defer cancel()
	var data ConnectionsData
	if err := c.DoReadOnlyJSONWithLimit(reqCtx, http.MethodGet, controllerURL, "/connections", secret, maxConnectionsFallbackBytes, &data); err != nil {
		return nil, err
	}
	return &data, nil
}

// DialConnections 订阅 mihomo /connections WebSocket（严格通过 netx HTTPClient 建连，
// 凭据通过 Authorization: Bearer 头传递，绝不将 token 放入 URL）。
func (c *ReadOnlyClient) DialConnections(ctx context.Context, controllerURL, secret string) (*websocket.Conn, error) {
	baseURL, err := ValidateControllerURL(controllerURL)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}

	originScheme := strings.ToLower(u.Scheme)
	wsScheme := "ws"
	if originScheme == "https" {
		wsScheme = "wss"
	}

	wsURL := *u
	wsURL.Scheme = wsScheme
	wsURL.Path = strings.TrimRight(u.Path, "/") + "/connections"
	wsURL.RawQuery = "" // 绝不在 URL query 中携带 token/secret

	headers := http.Header{}
	headers.Set("Origin", originScheme+"://"+u.Host)
	if secret != "" {
		headers.Set("Authorization", "Bearer "+secret)
	}

	httpClient := c.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:              defaultDialTimeout,
		DisableRedirect:      true, // M4：禁止跟随重定向，避免 Authorization: Bearer 头被转发到其他端口或降级到 HTTP
		DisableClientTimeout: true, // WS 长连接不能设置整体 http.Client.Timeout
	})
	dialCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
	defer cancel()

	conn, resp, err := websocket.Dial(dialCtx, wsURL.String(), &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: headers,
	})
	if err != nil {
		if resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			return nil, fmt.Errorf("mihomo websocket authentication failed (HTTP %d)", resp.StatusCode)
		}
		return nil, fmt.Errorf("dial mihomo /connections websocket: %w", err)
	}
	conn.SetReadLimit(maxWSMessageReadBytes)
	return conn, nil
}
