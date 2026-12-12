package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/coder/websocket"
)

const (
	defaultHTTPTimeout    = 8 * time.Second
	defaultDialTimeout    = 10 * time.Second
	maxVersionBytes       = 64 * 1024
	maxWSReadBytes        = 32 * 1024 * 1024
	minIntervalMS         = 50
	maxIntervalMS         = 60_000
	envMihomoSecret       = "MIHOMO_SECRET"
)

var (
	// ErrWriteMethodForbidden 拒绝任何非只读 GET 请求，防止误向 mihomo controller 写入配置或动作。
	ErrWriteMethodForbidden = errors.New("mihomo controller write method forbidden: only GET is allowed")
	// ErrPathForbidden 仅允许 /version、/connections、/traffic 三个只读端点。
	ErrPathForbidden = errors.New("mihomo controller path not in read-only whitelist")
	// ErrInvalidConfig 表示 controller URL 或 interval 参数不合法。
	ErrInvalidConfig = errors.New("invalid collect-bench client config")
)

var allowedMethods = map[string]bool{
	http.MethodGet: true,
}

var allowedPaths = map[string]bool{
	"/version":     true,
	"/connections": true,
	"/traffic":     true,
}

// TrafficTick 表示 mihomo /traffic WebSocket 每秒推送的全局速率。
type TrafficTick struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

// ReadOnlyBenchClient 封装对 mihomo controller 的严格只读访问（仅 GET，仅白名单路径，仅请求头传 secret）。
type ReadOnlyBenchClient struct {
	baseURL    *url.URL
	secret     string
	httpClient *http.Client
	wsClient   *http.Client
}

// NewReadOnlyBenchClient 创建基于 netx 的只读基准客户端（禁止重定向、仅发往回环或私网 controller）。
func NewReadOnlyBenchClient(rawControllerURL, secret string, netMgr *netx.Manager) (*ReadOnlyBenchClient, error) {
	normStr, err := mihomo.ValidateControllerURL(rawControllerURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	u, err := url.Parse(normStr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{})
	}
	httpClient := netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:         defaultHTTPTimeout,
		DisableRedirect: true,
	})
	wsClient := netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:         0, // WebSocket 长连接不设整体响应超时
		DisableRedirect: true,
	})
	return &ReadOnlyBenchClient{
		baseURL:    u,
		secret:     strings.TrimSpace(secret),
		httpClient: httpClient,
		wsClient:   wsClient,
	}, nil
}

// RedactSecret 从任意字符串中清除 secret，保证日志与输出文件绝不泄露凭据。
func RedactSecret(s, secret string) string {
	sec := strings.TrimSpace(secret)
	if sec == "" || s == "" {
		return s
	}
	return strings.ReplaceAll(s, sec, "[REDACTED]")
}

func (c *ReadOnlyBenchClient) redactErr(err error) error {
	if err == nil {
		return nil
	}
	if c.secret == "" {
		return err
	}
	msg := RedactSecret(err.Error(), c.secret)
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}

func (c *ReadOnlyBenchClient) buildEndpointURL(endpointPath string, query url.Values, ws bool) (*url.URL, error) {
	if !allowedPaths[endpointPath] {
		return nil, fmt.Errorf("%w: %q", ErrPathForbidden, endpointPath)
	}
	u := *c.baseURL
	if ws {
		if u.Scheme == "https" {
			u.Scheme = "wss"
		} else {
			u.Scheme = "ws"
		}
	}
	u.Path = strings.TrimRight(c.baseURL.Path, "/") + endpointPath
	u.RawPath = ""
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	} else {
		u.RawQuery = ""
	}
	u.Fragment = ""
	return &u, nil
}

func (c *ReadOnlyBenchClient) authHeaders() http.Header {
	h := make(http.Header, 2)
	h.Set("Accept", "application/json")
	if c.secret != "" {
		h.Set("Authorization", "Bearer "+c.secret)
	}
	return h
}

// DoReadOnly 执行受方法白名单与路径白名单双重约束的 HTTP 请求；任何非 GET 或非白名单路径均在发包前拒绝。
func (c *ReadOnlyBenchClient) DoReadOnly(ctx context.Context, method, endpointPath string) ([]byte, int, error) {
	upper := strings.ToUpper(strings.TrimSpace(method))
	if !allowedMethods[upper] {
		return nil, 0, fmt.Errorf("%w: got %q", ErrWriteMethodForbidden, method)
	}
	target, err := c.buildEndpointURL(endpointPath, nil, false)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, upper, target.String(), nil)
	if err != nil {
		return nil, 0, c.redactErr(err)
	}
	req.Header = c.authHeaders()

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, c.redactErr(err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxVersionBytes+1))
	if err != nil {
		return nil, resp.StatusCode, c.redactErr(err)
	}
	if len(body) > maxVersionBytes {
		return nil, resp.StatusCode, fmt.Errorf("response body exceeds %d bytes", maxVersionBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return body, resp.StatusCode, fmt.Errorf("controller %s returned HTTP %d", endpointPath, resp.StatusCode)
	}
	return body, resp.StatusCode, nil
}

// GetVersion 调用只读 GET /version 获取 mihomo 版本信息。
func (c *ReadOnlyBenchClient) GetVersion(ctx context.Context) (*mihomo.VersionInfo, error) {
	body, _, err := c.DoReadOnly(ctx, http.MethodGet, "/version")
	if err != nil {
		return nil, err
	}
	var info mihomo.VersionInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, fmt.Errorf("decode /version: %w", err)
	}
	return &info, nil
}

// DialConnections 订阅只读 WebSocket /connections?interval=<ms>。
func (c *ReadOnlyBenchClient) DialConnections(ctx context.Context, intervalMS int) (*websocket.Conn, error) {
	if intervalMS < minIntervalMS || intervalMS > maxIntervalMS {
		return nil, fmt.Errorf("%w: interval_ms %d out of range [%d, %d]", ErrInvalidConfig, intervalMS, minIntervalMS, maxIntervalMS)
	}
	q := url.Values{}
	q.Set("interval", strconv.Itoa(intervalMS))
	target, err := c.buildEndpointURL("/connections", q, true)
	if err != nil {
		return nil, err
	}
	conn, _, err := websocket.Dial(ctx, target.String(), &websocket.DialOptions{
		HTTPClient: c.wsClient,
		HTTPHeader: c.authHeaders(),
	})
	if err != nil {
		return nil, c.redactErr(err)
	}
	conn.SetReadLimit(maxWSReadBytes)
	return conn, nil
}

// DialTraffic 订阅只读 WebSocket /traffic（每秒速率参照流）。
func (c *ReadOnlyBenchClient) DialTraffic(ctx context.Context) (*websocket.Conn, error) {
	target, err := c.buildEndpointURL("/traffic", nil, true)
	if err != nil {
		return nil, err
	}
	conn, _, err := websocket.Dial(ctx, target.String(), &websocket.DialOptions{
		HTTPClient: c.wsClient,
		HTTPHeader: c.authHeaders(),
	})
	if err != nil {
		return nil, c.redactErr(err)
	}
	conn.SetReadLimit(64 * 1024)
	return conn, nil
}
