// Package runtime 提供受白名单严格约束的 mihomo 实时控制台客户端与日志共享 Hub（M4b D1/D2/D3）。
//
// Runtime client design is adapted in part from neko-cube
// (https://github.com/serenader2014/neko-cube, commit 1f1b2ba73446, MIT License):
// mihomo-runtime-client.ts (behavior only; strict endpoint whitelist, response field whitelist,
// netx outbound, and audit/rate-limit enforcement are ohmynet additions).
//
// 本包绝不改写任何配置文件，绝不调用 PUT/PATCH /configs、/restart、/upgrade、/cache、/debug 或 /dns/query。
package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/coder/websocket"
)

const (
	// MaxSegmentLen 为路径段（组名、节点名、provider 名、连接 ID）的最大长度（§2.2）。
	MaxSegmentLen = 256
	// MinDelayTimeoutMS / MaxDelayTimeoutMS 为测速超时范围（1000–10000 ms，§2.2）。
	MinDelayTimeoutMS = 1000
	MaxDelayTimeoutMS = 10000
	// DefaultDelayTimeoutMS 为未指定时的默认测速超时。
	DefaultDelayTimeoutMS = 5000

	defaultRuntimeHTTPTimeout = 10 * time.Second
	defaultLogsDialTimeout    = 10 * time.Second
	maxRuntimeBodyBytes       = 16 * 1024 * 1024
	maxLogsWSMessageBytes     = 1 * 1024 * 1024
)

var (
	// ErrEndpointForbidden 表示请求的控制器方法或路径不在 M4b 运行时白名单中（D1/D2/§2.2）。
	ErrEndpointForbidden = errors.New("mihomo runtime endpoint is forbidden (not in whitelist)")
	// ErrInvalidParam 表示运行时请求参数（名称、测速 URL、超时或日志级别）不合法。
	ErrInvalidParam = errors.New("invalid mihomo runtime parameter")
	// ErrUpstreamStatus 表示 mihomo controller 返回非 2xx HTTP 状态。
	ErrUpstreamStatus = errors.New("mihomo controller returned error status")
)

// UpstreamStatusError 表示 mihomo controller 返回非 2xx HTTP 状态及其已脱敏的错误消息（M4b review-1 B1）。
// Message 已经过 core/redact 统一脱敏，绝不含上游订阅 token、凭据或敏感 query 参数。
type UpstreamStatusError struct {
	StatusCode int
	Message    string
}

func (e *UpstreamStatusError) Error() string {
	if e == nil {
		return ErrUpstreamStatus.Error()
	}
	if e.Message != "" {
		return fmt.Sprintf("%s: HTTP %d: %s", ErrUpstreamStatus.Error(), e.StatusCode, e.Message)
	}
	return fmt.Sprintf("%s: HTTP %d", ErrUpstreamStatus.Error(), e.StatusCode)
}

func (e *UpstreamStatusError) Unwrap() error {
	return ErrUpstreamStatus
}

// ProxyItem 为经过字段白名单裁剪的代理组/节点视图（§2.1 / D3：绝不含 server、port、password、uuid 等敏感定义）。
type ProxyItem struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Now      string   `json:"now,omitempty"`
	All      []string `json:"all,omitempty"`
	Delay    int      `json:"delay"`
	Alive    bool     `json:"alive"`
	UDP      bool     `json:"udp"`
	Provider string   `json:"provider,omitempty"`
}

// ProviderItem 为经过字段白名单裁剪的 proxy-provider 视图（绝不含 url、header 或凭据）。
type ProviderItem struct {
	Name        string      `json:"name"`
	VehicleType string      `json:"vehicle_type"`
	UpdatedAt   string      `json:"updated_at,omitempty"`
	Count       int         `json:"count"`
	Proxies     []ProxyItem `json:"proxies"`
}

// DelayResult 表示单节点测速返回结果。
type DelayResult struct {
	Delay int `json:"delay"`
}

// Client 为受严格端点白名单保护的 mihomo 运行时客户端（D2）。
// 仅本包可构造此客户端，其他模块（如 internal/proxy）须通过注入接口调用。
type Client struct {
	netMgr    *netx.Manager
	redactKey []byte
}

// NewClient 创建基于 netx 的 mihomo 运行时客户端。
func NewClient(netMgr *netx.Manager) *Client {
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{})
	}
	return &Client{netMgr: netMgr}
}

// SetRedactKey 注入安装级脱敏 HMAC 密钥（用于脱敏控制器错误响应中的 URL 与凭据，M4b review-1 B1）。
func (c *Client) SetRedactKey(key []byte) {
	if len(key) == 0 {
		c.redactKey = nil
		return
	}
	c.redactKey = append([]byte(nil), key...)
}

// ValidateSegment 校验控制器 URL 路径段（组名、节点名、provider 名、连接 ID，§2.2）：
//   - 非空且字节长度 <= 256；
//   - 禁止路径分隔符（/、\）、路径穿越（..）、已编码斜杠（%2f/%5c）、NUL 与控制字符。
func ValidateSegment(seg string) error {
	if seg == "" {
		return fmt.Errorf("%w: path segment is required", ErrInvalidParam)
	}
	if len(seg) > MaxSegmentLen {
		return fmt.Errorf("%w: path segment exceeds %d bytes", ErrInvalidParam, MaxSegmentLen)
	}
	if seg == "." || seg == ".." || strings.Contains(seg, "..") {
		return fmt.Errorf("%w: path traversal segment is forbidden", ErrInvalidParam)
	}
	if strings.ContainsAny(seg, `/\`) {
		return fmt.Errorf("%w: path separator is forbidden in segment", ErrInvalidParam)
	}
	lower := strings.ToLower(seg)
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
		return fmt.Errorf("%w: encoded separator is forbidden in segment", ErrInvalidParam)
	}
	for i := 0; i < len(seg); i++ {
		if seg[i] < 0x20 || seg[i] == 0x7f {
			return fmt.Errorf("%w: control character is forbidden in segment", ErrInvalidParam)
		}
	}
	return nil
}

// ValidateDelayTimeout 校验测速超时在 1000–10000 ms 之间（§2.2）。
func ValidateDelayTimeout(timeoutMS int) (int, error) {
	if timeoutMS == 0 {
		return DefaultDelayTimeoutMS, nil
	}
	if timeoutMS < MinDelayTimeoutMS || timeoutMS > MaxDelayTimeoutMS {
		return 0, fmt.Errorf("%w: timeout must be between %d and %d ms", ErrInvalidParam, MinDelayTimeoutMS, MaxDelayTimeoutMS)
	}
	return timeoutMS, nil
}

// ValidateLogLevel 校验日志级别只能是 debug / info / warning / error / silent 之一（§2.2）。
func ValidateLogLevel(level string) (string, error) {
	lv := strings.ToLower(strings.TrimSpace(level))
	switch lv {
	case "debug", "info", "warning", "error", "silent":
		return lv, nil
	default:
		return "", fmt.Errorf("%w: invalid log level %q", ErrInvalidParam, level)
	}
}

// ValidateRequest 校验 (method, rawPathWithQuery) 是否严格命中 §2.2 运行时端点白名单。
// 任何未在白名单中的方法、路径（含 /configs、/restart、/upgrade、/cache、/debug、/dns/query 等）一律拒绝。
func ValidateRequest(method, rawPathWithQuery string) error {
	m := strings.ToUpper(strings.TrimSpace(method))
	if rawPathWithQuery == "" || !strings.HasPrefix(rawPathWithQuery, "/") {
		return fmt.Errorf("%w: path must start with '/'", ErrEndpointForbidden)
	}
	if strings.Contains(rawPathWithQuery, `\`) || strings.Contains(rawPathWithQuery, "//") {
		return fmt.Errorf("%w: malformed path %q", ErrEndpointForbidden, rawPathWithQuery)
	}

	rawPath := rawPathWithQuery
	rawQuery := ""
	if idx := strings.IndexByte(rawPathWithQuery, '?'); idx >= 0 {
		rawPath = rawPathWithQuery[:idx]
		rawQuery = rawPathWithQuery[idx+1:]
	}
	// 拒绝未解码路径中出现字面 ".." 或编码斜杠
	lowerRaw := strings.ToLower(rawPath)
	if strings.Contains(lowerRaw, "%2f") || strings.Contains(lowerRaw, "%5c") || strings.Contains(lowerRaw, "%00") {
		return fmt.Errorf("%w: encoded separator forbidden in path", ErrEndpointForbidden)
	}

	segs := strings.Split(strings.TrimPrefix(rawPath, "/"), "/")
	for _, s := range segs {
		if s == "." || s == ".." {
			return fmt.Errorf("%w: dot segment forbidden", ErrEndpointForbidden)
		}
	}

	// 检查任意含转义的段在解码后是否仍合法
	checkEscapedSeg := func(rawSeg string) error {
		dec, err := url.PathUnescape(rawSeg)
		if err != nil {
			return fmt.Errorf("%w: invalid percent-encoding in segment", ErrEndpointForbidden)
		}
		if err := ValidateSegment(dec); err != nil {
			return fmt.Errorf("%w: %v", ErrEndpointForbidden, err)
		}
		return nil
	}

	switch {
	case m == http.MethodGet && rawPath == "/proxies" && rawQuery == "":
		return nil
	case m == http.MethodGet && len(segs) == 2 && segs[0] == "proxies" && rawQuery == "":
		return checkEscapedSeg(segs[1])
	case m == http.MethodPut && len(segs) == 2 && segs[0] == "proxies" && rawQuery == "":
		return checkEscapedSeg(segs[1])
	case m == http.MethodGet && len(segs) == 3 && segs[0] == "proxies" && segs[2] == "delay":
		if err := checkEscapedSeg(segs[1]); err != nil {
			return err
		}
		return validateDelayQueryParams(rawQuery)
	case m == http.MethodGet && len(segs) == 3 && segs[0] == "group" && segs[2] == "delay":
		if err := checkEscapedSeg(segs[1]); err != nil {
			return err
		}
		return validateDelayQueryParams(rawQuery)
	case m == http.MethodGet && rawPath == "/providers/proxies" && rawQuery == "":
		return nil
	case m == http.MethodPut && len(segs) == 3 && segs[0] == "providers" && segs[1] == "proxies" && rawQuery == "":
		return checkEscapedSeg(segs[2])
	case m == http.MethodGet && len(segs) == 4 && segs[0] == "providers" && segs[1] == "proxies" && segs[3] == "healthcheck" && rawQuery == "":
		return checkEscapedSeg(segs[2])
	case m == http.MethodDelete && len(segs) == 2 && segs[0] == "connections" && rawQuery == "":
		return checkEscapedSeg(segs[1])
	case m == http.MethodDelete && rawPath == "/connections" && rawQuery == "":
		return nil
	case m == http.MethodGet && rawPath == "/logs":
		q, err := url.ParseQuery(rawQuery)
		if err != nil {
			return fmt.Errorf("%w: invalid logs query", ErrEndpointForbidden)
		}
		for k := range q {
			if k != "level" {
				return fmt.Errorf("%w: unexpected query param %q on /logs", ErrEndpointForbidden, k)
			}
		}
		if lv := q.Get("level"); lv != "" {
			if _, err := ValidateLogLevel(lv); err != nil {
				return fmt.Errorf("%w: %v", ErrEndpointForbidden, err)
			}
		}
		return nil
	default:
		return fmt.Errorf("%w: %s %s", ErrEndpointForbidden, m, rawPath)
	}
}

func validateDelayQueryParams(rawQuery string) error {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return fmt.Errorf("%w: invalid delay query", ErrEndpointForbidden)
	}
	for k := range q {
		if k != "url" && k != "timeout" {
			return fmt.Errorf("%w: unexpected query param %q on delay endpoint", ErrEndpointForbidden, k)
		}
	}
	if _, err := mihomo.ValidateSpeedtestURL(q.Get("url"), false); err != nil {
		return fmt.Errorf("%w: %v", ErrEndpointForbidden, err)
	}
	timeoutStr := q.Get("timeout")
	tv, err := strconv.Atoi(timeoutStr)
	if err != nil {
		return fmt.Errorf("%w: invalid timeout query param", ErrEndpointForbidden)
	}
	if _, err := ValidateDelayTimeout(tv); err != nil {
		return fmt.Errorf("%w: %v", ErrEndpointForbidden, err)
	}
	return nil
}

// rawProxyPayload 仅反序列化白名单字段，天然丢弃 server、port、password、uuid、cipher 等敏感字段（D3 / §2.1）。
type rawProxyPayload struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Now     string   `json:"now"`
	All     []string `json:"all"`
	Alive   bool     `json:"alive"`
	UDP     bool     `json:"udp"`
	History []struct {
		Delay int `json:"delay"`
	} `json:"history"`
}

func (rp rawProxyPayload) toWhitelistedItem(fallbackName, provider string) ProxyItem {
	name := rp.Name
	if name == "" {
		name = fallbackName
	}
	delay := 0
	if len(rp.History) > 0 {
		delay = rp.History[len(rp.History)-1].Delay
	}
	var all []string
	if len(rp.All) > 0 {
		all = append([]string(nil), rp.All...)
	}
	return ProxyItem{
		Name:     name,
		Type:     rp.Type,
		Now:      rp.Now,
		All:      all,
		Delay:    delay,
		Alive:    rp.Alive,
		UDP:      rp.UDP,
		Provider: provider,
	}
}

// sanitizeRuntimeTransportError 将底层 *url.Error / *net.OpError 归一为不含 controller 地址、端口、query 与凭据的固定原因（B1/S4/D3）。
func sanitizeRuntimeTransportError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "request timed out"
	}
	if errors.Is(err, context.Canceled) {
		return "request canceled"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "request timed out"
	}
	if strings.Contains(strings.ToLower(err.Error()), "redirect") {
		return "redirect forbidden"
	}
	return "controller unreachable or connection failed"
}

func (c *Client) doWhitelistedJSON(
	ctx context.Context,
	method, controllerURL, pathWithQuery, secret string,
	reqBody any,
	timeout time.Duration,
	out any,
) error {
	if err := ValidateRequest(method, pathWithQuery); err != nil {
		return err
	}
	targetURL, baseEscPrefix, err := mihomo.BuildControllerRequestURL(controllerURL, pathWithQuery)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidParam, err)
	}
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode runtime request body: %w", err)
		}
		bodyReader = bytes.NewReader(b)
	}
	if timeout <= 0 {
		timeout = defaultRuntimeHTTPTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, method, targetURL.String(), bodyReader)
	if err != nil {
		return fmt.Errorf("%w: failed to build controller request", ErrInvalidParam)
	}
	// B1：发请求前对最终 req.URL 再执行一次白名单校验（方法、去掉 base 前缀后的路径、query 键集合）。
	finalRel, finalQuery, ok := mihomo.ExtractRelativeEndpoint(req.URL, baseEscPrefix)
	if !ok {
		return fmt.Errorf("%w: invalid final runtime request URL", ErrEndpointForbidden)
	}
	finalPathWithQuery := finalRel
	if finalQuery != "" {
		finalPathWithQuery += "?" + finalQuery
	}
	if err := ValidateRequest(req.Method, finalPathWithQuery); err != nil {
		return err
	}

	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}

	httpClient := c.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:         timeout,
		DisableRedirect: true,
	})
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrUpstreamStatus, sanitizeRuntimeTransportError(err))
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRuntimeBodyBytes+1))
	if err != nil {
		return fmt.Errorf("%w: failed to read controller response", ErrUpstreamStatus)
	}
	if int64(len(raw)) > maxRuntimeBodyBytes {
		return fmt.Errorf("%w: controller response exceeds %d bytes", ErrUpstreamStatus, maxRuntimeBodyBytes)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return &UpstreamStatusError{
			StatusCode: resp.StatusCode,
			Message:    "authentication failed",
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := redact.UpstreamErrorMessageWithKey(c.redactKey, raw, true, 256)
		return &UpstreamStatusError{
			StatusCode: resp.StatusCode,
			Message:    msg,
		}
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("%w: invalid JSON response from controller", ErrUpstreamStatus)
		}
	}
	return nil
}

// GetProxies 调用 GET /proxies 并按字段白名单组装返回。
func (c *Client) GetProxies(ctx context.Context, controllerURL, secret string) (map[string]ProxyItem, error) {
	var raw struct {
		Proxies map[string]rawProxyPayload `json:"proxies"`
	}
	if err := c.doWhitelistedJSON(ctx, http.MethodGet, controllerURL, "/proxies", secret, nil, defaultRuntimeHTTPTimeout, &raw); err != nil {
		return nil, err
	}
	out := make(map[string]ProxyItem, len(raw.Proxies))
	for name, p := range raw.Proxies {
		out[name] = p.toWhitelistedItem(name, "")
	}
	return out, nil
}

// GetProxy 调用 GET /proxies/{name} 并按字段白名单组装返回。
func (c *Client) GetProxy(ctx context.Context, controllerURL, secret, name string) (*ProxyItem, error) {
	if err := ValidateSegment(name); err != nil {
		return nil, err
	}
	var raw rawProxyPayload
	p := "/proxies/" + url.PathEscape(name)
	if err := c.doWhitelistedJSON(ctx, http.MethodGet, controllerURL, p, secret, nil, defaultRuntimeHTTPTimeout, &raw); err != nil {
		return nil, err
	}
	item := raw.toWhitelistedItem(name, "")
	return &item, nil
}

// SelectProxy 调用 PUT /proxies/{name} 切换 Selector 组的当前选中成员。
func (c *Client) SelectProxy(ctx context.Context, controllerURL, secret, group, member string) error {
	if err := ValidateSegment(group); err != nil {
		return err
	}
	if strings.TrimSpace(member) == "" || len(member) > MaxSegmentLen {
		return fmt.Errorf("%w: invalid target member name", ErrInvalidParam)
	}
	p := "/proxies/" + url.PathEscape(group)
	return c.doWhitelistedJSON(ctx, http.MethodPut, controllerURL, p, secret, map[string]string{"name": member}, defaultRuntimeHTTPTimeout, nil)
}

// DelayProxy 调用 GET /proxies/{name}/delay?url=&timeout= 执行单节点测速。
func (c *Client) DelayProxy(ctx context.Context, controllerURL, secret, name, testURL string, timeoutMS int) (*DelayResult, error) {
	if err := ValidateSegment(name); err != nil {
		return nil, err
	}
	cleanURL, err := mihomo.ValidateSpeedtestURL(testURL, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidParam, err)
	}
	cleanTimeout, err := ValidateDelayTimeout(timeoutMS)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("url", cleanURL)
	q.Set("timeout", strconv.Itoa(cleanTimeout))
	p := "/proxies/" + url.PathEscape(name) + "/delay?" + q.Encode()

	var res DelayResult
	httpTimeout := time.Duration(cleanTimeout)*time.Millisecond + 3*time.Second
	if err := c.doWhitelistedJSON(ctx, http.MethodGet, controllerURL, p, secret, nil, httpTimeout, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// DelayGroup 调用 GET /group/{name}/delay?url=&timeout= 执行整组测速。
func (c *Client) DelayGroup(ctx context.Context, controllerURL, secret, group, testURL string, timeoutMS int) (map[string]int, error) {
	if err := ValidateSegment(group); err != nil {
		return nil, err
	}
	cleanURL, err := mihomo.ValidateSpeedtestURL(testURL, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidParam, err)
	}
	cleanTimeout, err := ValidateDelayTimeout(timeoutMS)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("url", cleanURL)
	q.Set("timeout", strconv.Itoa(cleanTimeout))
	p := "/group/" + url.PathEscape(group) + "/delay?" + q.Encode()

	res := make(map[string]int)
	httpTimeout := time.Duration(cleanTimeout)*time.Millisecond + 5*time.Second
	if err := c.doWhitelistedJSON(ctx, http.MethodGet, controllerURL, p, secret, nil, httpTimeout, &res); err != nil {
		return nil, err
	}
	return res, nil
}

// GetProxyProviders 调用 GET /providers/proxies 并按字段白名单组装返回（绝不含 url/header/凭据）。
func (c *Client) GetProxyProviders(ctx context.Context, controllerURL, secret string) (map[string]ProviderItem, error) {
	var raw struct {
		Providers map[string]struct {
			Name        string            `json:"name"`
			VehicleType string            `json:"vehicleType"`
			UpdatedAt   string            `json:"updatedAt"`
			Proxies     []rawProxyPayload `json:"proxies"`
		} `json:"providers"`
	}
	if err := c.doWhitelistedJSON(ctx, http.MethodGet, controllerURL, "/providers/proxies", secret, nil, defaultRuntimeHTTPTimeout, &raw); err != nil {
		return nil, err
	}
	out := make(map[string]ProviderItem, len(raw.Providers))
	for name, pr := range raw.Providers {
		pName := pr.Name
		if pName == "" {
			pName = name
		}
		items := make([]ProxyItem, 0, len(pr.Proxies))
		for _, node := range pr.Proxies {
			items = append(items, node.toWhitelistedItem("", pName))
		}
		out[name] = ProviderItem{
			Name:        pName,
			VehicleType: pr.VehicleType,
			UpdatedAt:   pr.UpdatedAt,
			Count:       len(items),
			Proxies:     items,
		}
	}
	return out, nil
}

// UpdateProxyProvider 调用 PUT /providers/proxies/{name} 刷新 HTTP 类型 proxy-provider。
func (c *Client) UpdateProxyProvider(ctx context.Context, controllerURL, secret, name string) error {
	if err := ValidateSegment(name); err != nil {
		return err
	}
	p := "/providers/proxies/" + url.PathEscape(name)
	return c.doWhitelistedJSON(ctx, http.MethodPut, controllerURL, p, secret, nil, 30*time.Second, nil)
}

// HealthCheckProxyProvider 调用 GET /providers/proxies/{name}/healthcheck 触发 provider 健康检查。
func (c *Client) HealthCheckProxyProvider(ctx context.Context, controllerURL, secret, name string) error {
	if err := ValidateSegment(name); err != nil {
		return err
	}
	p := "/providers/proxies/" + url.PathEscape(name) + "/healthcheck"
	return c.doWhitelistedJSON(ctx, http.MethodGet, controllerURL, p, secret, nil, 30*time.Second, nil)
}

// DeleteConnection 调用 DELETE /connections/{id} 关闭单条连接。
func (c *Client) DeleteConnection(ctx context.Context, controllerURL, secret, connID string) error {
	if err := ValidateSegment(connID); err != nil {
		return err
	}
	p := "/connections/" + url.PathEscape(connID)
	return c.doWhitelistedJSON(ctx, http.MethodDelete, controllerURL, p, secret, nil, defaultRuntimeHTTPTimeout, nil)
}

// DeleteAllConnections 调用 DELETE /connections 关闭全部活动连接。
func (c *Client) DeleteAllConnections(ctx context.Context, controllerURL, secret string) error {
	return c.doWhitelistedJSON(ctx, http.MethodDelete, controllerURL, "/connections", secret, nil, defaultRuntimeHTTPTimeout, nil)
}

// DialLogsWS 建立 mihomo /logs?level=<level> 上游 WebSocket 连接（凭据仅通过 Authorization: Bearer 头传递）。
func (c *Client) DialLogsWS(ctx context.Context, controllerURL, secret, level string) (*websocket.Conn, error) {
	cleanLevel, err := ValidateLogLevel(level)
	if err != nil {
		return nil, err
	}
	pathWithQuery := "/logs?level=" + url.QueryEscape(cleanLevel)
	if err := ValidateRequest(http.MethodGet, pathWithQuery); err != nil {
		return nil, err
	}
	targetURL, baseEscPrefix, err := mihomo.BuildControllerRequestURL(controllerURL, pathWithQuery)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidParam, err)
	}
	finalRel, finalQuery, ok := mihomo.ExtractRelativeEndpoint(targetURL, baseEscPrefix)
	if !ok {
		return nil, fmt.Errorf("%w: invalid final logs websocket URL", ErrEndpointForbidden)
	}
	if err := ValidateRequest(http.MethodGet, finalRel+"?"+finalQuery); err != nil {
		return nil, err
	}

	originScheme := strings.ToLower(targetURL.Scheme)
	wsScheme := "ws"
	if originScheme == "https" {
		wsScheme = "wss"
	}

	wsURL := *targetURL
	wsURL.Scheme = wsScheme

	headers := http.Header{}
	headers.Set("Origin", originScheme+"://"+targetURL.Host)
	if secret != "" {
		headers.Set("Authorization", "Bearer "+secret)
	}

	httpClient := c.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:              defaultLogsDialTimeout,
		DisableRedirect:      true,
		DisableClientTimeout: true,
	})
	dialCtx, cancel := context.WithTimeout(ctx, defaultLogsDialTimeout)
	defer cancel()

	conn, resp, err := websocket.Dial(dialCtx, wsURL.String(), &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: headers,
	})
	if err != nil {
		if resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			return nil, fmt.Errorf("%w: logs websocket auth failed (HTTP %d)", ErrUpstreamStatus, resp.StatusCode)
		}
		return nil, fmt.Errorf("%w: logs websocket %s", ErrUpstreamStatus, sanitizeRuntimeTransportError(err))
	}
	conn.SetReadLimit(maxLogsWSMessageBytes)
	return conn, nil
}
