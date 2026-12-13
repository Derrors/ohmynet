// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/modules/collector/gateway.collector.ts
package mihomo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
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
	netMgr    *netx.Manager
	redactKey []byte
}

// NewReadOnlyClient 创建基于 netx 的只读 mihomo controller 客户端。
func NewReadOnlyClient(netMgr *netx.Manager) *ReadOnlyClient {
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{})
	}
	return &ReadOnlyClient{netMgr: netMgr}
}

// SetRedactKey 注入安装级脱敏 HMAC 密钥（用于脱敏控制器非 2xx 错误响应中的 URL 与凭据，M4b review-1 B1）。
func (c *ReadOnlyClient) SetRedactKey(key []byte) {
	if len(key) == 0 {
		c.redactKey = nil
		return
	}
	c.redactKey = append([]byte(nil), key...)
}

// allowedReadOnlyPaths 定义只读客户端允许请求的端点白名单（仅 GET、无 query，M4b B1）。
var allowedReadOnlyPaths = map[string]bool{
	"/version":           true,
	"/connections":       true,
	"/proxies":           true,
	"/rules":             true,
	"/providers/proxies": true,
}

// ValidateControllerURL 规范化并校验 mihomo controller 地址（M4b B1）：
//   - 仅允许 http/https，必须含非空 hostname，禁止控制字符；
//   - 禁止内嵌 userinfo，禁止任何 query（含单独的 `?`）与 fragment（含单独的 `#`）；
//   - 允许带反向代理路径前缀，规范化后去除尾部 `/`；
//   - 错误文案固定，绝不回显原始 controller 地址（S4）。
func ValidateControllerURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: controller_url is required", ErrInvalidInput)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", fmt.Errorf("%w: controller_url contains control characters", ErrInvalidInput)
		}
	}
	if strings.Contains(trimmed, "?") {
		return "", fmt.Errorf("%w: controller_url must not contain query string (please re-save controller address)", ErrInvalidInput)
	}
	if strings.Contains(trimmed, "#") {
		return "", fmt.Errorf("%w: controller_url must not contain fragment (please re-save controller address)", ErrInvalidInput)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid controller_url", ErrInvalidInput)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%w: controller_url scheme must be http or https", ErrInvalidInput)
	}
	if u.Host == "" || strings.TrimSpace(u.Hostname()) == "" {
		return "", fmt.Errorf("%w: controller_url must include host", ErrInvalidInput)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: controller_url must not embed credentials", ErrInvalidInput)
	}
	if u.ForceQuery || u.RawQuery != "" {
		return "", fmt.Errorf("%w: controller_url must not contain query string (please re-save controller address)", ErrInvalidInput)
	}
	if u.Fragment != "" {
		return "", fmt.Errorf("%w: controller_url must not contain fragment (please re-save controller address)", ErrInvalidInput)
	}
	u.Scheme = scheme
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = strings.TrimRight(u.RawPath, "/")
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	return u.String(), nil
}

// BuildControllerRequestURL 使用 url.URL 结构化拼接 controller 基址与端点路径/查询串（M4b B1），
// 禁止字符串拼接，并返回去除尾部斜杠的 baseEscPrefix 供发请求前对最终 req.URL 做二次白名单校验。
func BuildControllerRequestURL(controllerURL, endpointPathWithQuery string) (target *url.URL, baseEscPrefix string, err error) {
	baseStr, err := ValidateControllerURL(controllerURL)
	if err != nil {
		return nil, "", err
	}
	baseU, err := url.Parse(baseStr)
	if err != nil {
		return nil, "", fmt.Errorf("%w: invalid controller_url", ErrInvalidInput)
	}
	ep := strings.TrimSpace(endpointPathWithQuery)
	if ep == "" || strings.Contains(ep, "#") {
		return nil, "", fmt.Errorf("%w: invalid controller endpoint path", ErrInvalidInput)
	}
	if !strings.HasPrefix(ep, "/") {
		ep = "/" + ep
	}
	rawPathPart, rawQueryPart, hasQuery := strings.Cut(ep, "?")
	if hasQuery && rawQueryPart == "" {
		return nil, "", fmt.Errorf("%w: invalid empty query in controller endpoint", ErrInvalidInput)
	}
	unescPath, err := url.PathUnescape(rawPathPart)
	if err != nil {
		return nil, "", fmt.Errorf("%w: invalid controller endpoint path encoding", ErrInvalidInput)
	}

	basePath := strings.TrimRight(baseU.Path, "/")
	baseEsc := strings.TrimRight(baseU.EscapedPath(), "/")

	out := *baseU
	out.Path = basePath + unescPath
	out.RawPath = baseEsc + rawPathPart
	out.RawQuery = rawQueryPart
	out.ForceQuery = false
	out.Fragment = ""
	return &out, baseEsc, nil
}

// ExtractRelativeEndpoint 从最终构造的 req.URL 中去除 controller 路径前缀，返回转义路径与查询串供二次白名单校验（M4b B1）。
func ExtractRelativeEndpoint(u *url.URL, baseEscPrefix string) (relEscPath string, rawQuery string, ok bool) {
	if u == nil || u.Fragment != "" || u.ForceQuery {
		return "", "", false
	}
	fullEsc := u.EscapedPath()
	if baseEscPrefix != "" {
		if !strings.HasPrefix(fullEsc, baseEscPrefix+"/") {
			return "", "", false
		}
		relEscPath = strings.TrimPrefix(fullEsc, baseEscPrefix)
	} else {
		relEscPath = fullEsc
	}
	if !strings.HasPrefix(relEscPath, "/") {
		return "", "", false
	}
	return relEscPath, u.RawQuery, true
}

func checkReadOnlyEndpoint(method, relEscPath, rawQuery string) error {
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	if !allowedControllerMethods[upperMethod] {
		return fmt.Errorf("%w: method %q is not in read-only whitelist", ErrWriteMethodForbidden, upperMethod)
	}
	if rawQuery != "" {
		// M7 D1：仅放行 GET /connections?interval=500 这一种组合，其余 query 一律拒绝。
		if !(upperMethod == http.MethodGet && relEscPath == "/connections" && rawQuery == "interval=500") {
			return fmt.Errorf("%w: read-only endpoint %q forbids query string", ErrWriteMethodForbidden, relEscPath)
		}
	}
	if !allowedReadOnlyPaths[relEscPath] {
		return fmt.Errorf("%w: path %q is not in read-only whitelist", ErrWriteMethodForbidden, relEscPath)
	}
	return nil
}

// DoReadOnlyJSON 执行经过方法与路径白名单校验的只读 HTTP 请求（仅允许 GET，响应体上限 64 KiB）。
func (c *ReadOnlyClient) DoReadOnlyJSON(ctx context.Context, method, controllerURL, path, secret string, out any) error {
	return c.DoReadOnlyJSONWithLimit(ctx, method, controllerURL, path, secret, maxVersionBodyBytes, out)
}

func sanitizeControllerTransportError(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "controller request timed out"
	case errors.Is(err, context.Canceled):
		return "controller request canceled"
	default:
		return "controller connection failed"
	}
}

// DoReadOnlyJSONWithLimit 执行经过方法与路径白名单校验的只读 HTTP 请求（仅允许 GET），并限制响应体最大字节数。
func (c *ReadOnlyClient) DoReadOnlyJSONWithLimit(ctx context.Context, method, controllerURL, path, secret string, maxBytes int64, out any) error {
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	if !allowedControllerMethods[upperMethod] {
		return fmt.Errorf("%w: method %q is not in read-only whitelist", ErrWriteMethodForbidden, upperMethod)
	}
	if maxBytes <= 0 {
		maxBytes = maxVersionBodyBytes
	}

	targetURL, baseEscPrefix, err := BuildControllerRequestURL(controllerURL, path)
	if err != nil {
		return err
	}
	relEscPath, rawQuery, ok := ExtractRelativeEndpoint(targetURL, baseEscPrefix)
	if !ok {
		return fmt.Errorf("%w: invalid final controller endpoint", ErrWriteMethodForbidden)
	}
	if err := checkReadOnlyEndpoint(upperMethod, relEscPath, rawQuery); err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, upperMethod, targetURL.String(), nil)
	if err != nil {
		return fmt.Errorf("%w: failed to build controller request", ErrInvalidInput)
	}
	// 发请求前对最终 req.URL 再次校验白名单（B1）。
	finalRel, finalQuery, finalOK := ExtractRelativeEndpoint(req.URL, baseEscPrefix)
	if !finalOK {
		return fmt.Errorf("%w: invalid final controller request URL", ErrWriteMethodForbidden)
	}
	if err := checkReadOnlyEndpoint(req.Method, finalRel, finalQuery); err != nil {
		return err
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
		return fmt.Errorf("request mihomo controller %s: %s", finalRel, sanitizeControllerTransportError(err))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return fmt.Errorf("read mihomo controller response: %s", sanitizeControllerTransportError(err))
	}
	if int64(len(body)) > maxBytes {
		return fmt.Errorf("mihomo controller %s response exceeds size limit (%d bytes)", finalRel, maxBytes)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("mihomo controller authentication failed (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if msg := redact.UpstreamErrorMessageWithKey(c.redactKey, body, false, 256); msg != "" {
			return fmt.Errorf("mihomo controller returned HTTP %d: %s", resp.StatusCode, msg)
		}
		return fmt.Errorf("mihomo controller returned HTTP %d", resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("decode mihomo controller %s response: %s", finalRel, redact.StringURLsWithKey(c.redactKey, err.Error()))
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

// DialConnections 使用默认 1000ms 间隔订阅 mihomo /connections WebSocket（严格不带 query，
// 凭据通过 Authorization: Bearer 头传递，绝不将 token 放入 URL）。
func (c *ReadOnlyClient) DialConnections(ctx context.Context, controllerURL, secret string) (*websocket.Conn, error) {
	return c.DialConnectionsWithInterval(ctx, controllerURL, secret, DefaultSampleIntervalMS)
}

// DialConnectionsWithInterval 按指定采样间隔（仅允许 1000 或 500；0 按 1000 处理）订阅 mihomo /connections WebSocket：
//   - 1000ms：不携带任何 query，与默认口径逐字节一致；
//   - 500ms：仅附加 interval=500；
//   - 凭据始终只通过 Authorization: Bearer 请求头传递，绝不出现在 URL query 中。
func (c *ReadOnlyClient) DialConnectionsWithInterval(ctx context.Context, controllerURL, secret string, intervalMS int) (*websocket.Conn, error) {
	if intervalMS == 0 {
		intervalMS = DefaultSampleIntervalMS
	}
	if _, err := ValidateSampleIntervalMS(intervalMS); err != nil {
		return nil, err
	}
	endpoint := "/connections"
	if intervalMS == FastSampleIntervalMS {
		endpoint = "/connections?interval=500"
	}

	targetURL, baseEscPrefix, err := BuildControllerRequestURL(controllerURL, endpoint)
	if err != nil {
		return nil, err
	}
	finalRel, finalQuery, ok := ExtractRelativeEndpoint(targetURL, baseEscPrefix)
	if !ok {
		return nil, fmt.Errorf("%w: invalid final connections websocket URL", ErrWriteMethodForbidden)
	}
	if err := checkReadOnlyEndpoint(http.MethodGet, finalRel, finalQuery); err != nil {
		return nil, err
	}

	originScheme := strings.ToLower(targetURL.Scheme)
	wsScheme := "ws"
	if originScheme == "https" {
		wsScheme = "wss"
	}

	wsURL := *targetURL
	wsURL.Scheme = wsScheme
	// 严格仅保留经过白名单校验的 query（1000ms 为空，500ms 为 interval=500），绝不携带 token/secret。
	wsURL.RawQuery = finalQuery
	wsURL.ForceQuery = false

	headers := http.Header{}
	headers.Set("Origin", originScheme+"://"+targetURL.Host)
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
		return nil, fmt.Errorf("dial mihomo /connections websocket: %s", sanitizeControllerTransportError(err))
	}
	conn.SetReadLimit(maxWSMessageReadBytes)
	return conn, nil
}
