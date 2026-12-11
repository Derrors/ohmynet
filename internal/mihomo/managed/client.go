package managed

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	defaultConfigClientTimeout = 15 * time.Second
	maxControllerRespBytes     = 16 * 1024 * 1024
)

// ConfigClient 是仅限托管块模块使用的受限 mihomo controller 写客户端（M3a §2.5 / D2 / C4）。
// 严格限制在以下白名单内：
//   - PUT /configs（可选 ?force=true）
//   - PUT /proxies/{name}
//   - GET /proxies
//   - GET /rules
//
// 其他任何 HTTP 方法或路径均返回 ErrWriteMethodForbidden。
type ConfigClient struct {
	netMgr    *netx.Manager
	redactKey []byte
}

// newConfigClient 使用未导出构造函数将写客户端限定在 managed 包内部使用。
func newConfigClient(netMgr *netx.Manager) *ConfigClient {
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{})
	}
	return &ConfigClient{netMgr: netMgr}
}

// setRedactKey 注入安装级脱敏 HMAC 密钥（用于脱敏控制器错误正文中的 URL 与凭据，M4b review-1 B1）。
func (c *ConfigClient) setRedactKey(key []byte) {
	if len(key) == 0 {
		c.redactKey = nil
		return
	}
	c.redactKey = append([]byte(nil), key...)
}

// ProxyInfo 表示 GET /proxies 返回的单条策略组或节点信息。
type ProxyInfo struct {
	Name string   `json:"name"`
	Type string   `json:"type"`
	Now  string   `json:"now"`
	All  []string `json:"all"`
}

// RuleInfo 表示 GET /rules 返回的单条规则信息。
type RuleInfo struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

// ProxyProviderInfo 表示 GET /providers/proxies 返回的单个 provider 摘要（仅用于写后节点数校验，M4a §5 #3）。
type ProxyProviderInfo struct {
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	VehicleType string      `json:"vehicleType"`
	Proxies     []ProxyInfo `json:"proxies"`
}

// checkAllowedEndpoint 严格校验请求方法与路径是否在白名单内。
func checkAllowedEndpoint(method, rawPath string) error {
	m := strings.ToUpper(strings.TrimSpace(method))
	p := strings.TrimSpace(rawPath)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	pathOnly, rawQuery, _ := strings.Cut(p, "?")

	switch m {
	case http.MethodGet:
		if rawQuery != "" {
			return fmt.Errorf("%w: %s %s query string is not allowed", ErrWriteMethodForbidden, m, rawPath)
		}
		if pathOnly == "/proxies" || pathOnly == "/rules" || pathOnly == "/providers/proxies" {
			return nil
		}
	case http.MethodPut:
		if pathOnly == "/configs" {
			if rawQuery == "" || rawQuery == "force=true" {
				return nil
			}
			return fmt.Errorf("%w: PUT /configs only allows empty query or force=true", ErrWriteMethodForbidden)
		}
		if strings.HasPrefix(pathOnly, "/proxies/") && rawQuery == "" {
			seg := strings.TrimPrefix(pathOnly, "/proxies/")
			if seg != "" && !strings.Contains(seg, "/") && seg != "." && seg != ".." {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: %s %s is not in config client whitelist", ErrWriteMethodForbidden, m, rawPath)
}

// DoJSON 执行经过严格方法与路径白名单校验的 controller 请求（M4b B1：使用 url.URL 构造并对最终 req.URL 二次校验）。
// 所有出站流量经由 netx 发起，禁用重定向，凭据仅通过 Authorization: Bearer 头传递。
func (c *ConfigClient) DoJSON(ctx context.Context, method, controllerURL, path, secret string, reqBody any, out any) error {
	if err := checkAllowedEndpoint(method, path); err != nil {
		return err
	}
	targetURL, baseEscPrefix, err := mihomo.BuildControllerRequestURL(controllerURL, path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode controller request body: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(strings.TrimSpace(method)), targetURL.String(), bodyReader)
	if err != nil {
		return fmt.Errorf("build controller request: %w", err)
	}
	// B1：发请求前对最终 req.URL 再执行一次白名单校验（方法、去掉 base 前缀后的路径与 query）。
	finalRel, finalQuery, ok := mihomo.ExtractRelativeEndpoint(req.URL, baseEscPrefix)
	if !ok {
		return fmt.Errorf("%w: invalid final controller request URL", ErrWriteMethodForbidden)
	}
	finalPathWithQuery := finalRel
	if finalQuery != "" {
		finalPathWithQuery += "?" + finalQuery
	}
	if err := checkAllowedEndpoint(req.Method, finalPathWithQuery); err != nil {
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
		Timeout:         defaultConfigClientTimeout,
		DisableRedirect: true,
	})
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request mihomo controller %s %s failed", req.Method, finalRel)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxControllerRespBytes+1))
	if err != nil {
		return fmt.Errorf("read mihomo controller %s response failed", finalRel)
	}
	if int64(len(body)) > maxControllerRespBytes {
		return fmt.Errorf("mihomo controller response exceeds limit (%d bytes)", maxControllerRespBytes)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("mihomo controller authentication failed (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := redact.UpstreamErrorMessageWithKey(c.redactKey, body, true, 256)
		if msg != "" {
			return fmt.Errorf("mihomo controller %s %s returned HTTP %d: %s", req.Method, finalRel, resp.StatusCode, msg)
		}
		return fmt.Errorf("mihomo controller %s %s returned HTTP %d", req.Method, finalRel, resp.StatusCode)
	}
	if out != nil && len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("decode mihomo controller %s response: %s", finalRel, redact.StringURLsWithKey(c.redactKey, err.Error()))
		}
	}
	return nil
}

// GetProxies 调用 GET /proxies 获取所有策略组及其当前选中项。
func (c *ConfigClient) GetProxies(ctx context.Context, controllerURL, secret string) (map[string]ProxyInfo, error) {
	var resp struct {
		Proxies map[string]ProxyInfo `json:"proxies"`
	}
	if err := c.DoJSON(ctx, http.MethodGet, controllerURL, "/proxies", secret, nil, &resp); err != nil {
		return nil, err
	}
	if resp.Proxies == nil {
		return map[string]ProxyInfo{}, nil
	}
	return resp.Proxies, nil
}

// GetRules 调用 GET /rules 获取当前生效的规则列表（供写后校验使用）。
func (c *ConfigClient) GetRules(ctx context.Context, controllerURL, secret string) ([]RuleInfo, error) {
	var resp struct {
		Rules []RuleInfo `json:"rules"`
	}
	if err := c.DoJSON(ctx, http.MethodGet, controllerURL, "/rules", secret, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Rules, nil
}

// GetProxyProviders 调用 GET /providers/proxies 获取当前加载的 proxy-providers 及其节点数（供 M4a §5 #3 写后校验使用）。
func (c *ConfigClient) GetProxyProviders(ctx context.Context, controllerURL, secret string) (map[string]ProxyProviderInfo, error) {
	var resp struct {
		Providers map[string]ProxyProviderInfo `json:"providers"`
	}
	if err := c.DoJSON(ctx, http.MethodGet, controllerURL, "/providers/proxies", secret, nil, &resp); err != nil {
		return nil, err
	}
	if resp.Providers == nil {
		return map[string]ProxyProviderInfo{}, nil
	}
	return resp.Providers, nil
}

// ReloadConfig 调用 PUT /configs?force=true 通知 mihomo 重载配置文件。
// reloadPath 为空时发送 {"path":""}，由 mihomo 重载其默认配置文件。
func (c *ConfigClient) ReloadConfig(ctx context.Context, controllerURL, secret, reloadPath string) error {
	payload := map[string]string{
		"path": strings.TrimSpace(reloadPath),
	}
	return c.DoJSON(ctx, http.MethodPut, controllerURL, "/configs?force=true", secret, payload, nil)
}

// SelectProxy 调用 PUT /proxies/{name} 恢复 Selector 策略组的选中项。
func (c *ConfigClient) SelectProxy(ctx context.Context, controllerURL, secret, groupName, proxyName string) error {
	group := strings.TrimSpace(groupName)
	if group == "" {
		return fmt.Errorf("%w: proxy group name is required", ErrInvalidInput)
	}
	escaped := url.PathEscape(group)
	payload := map[string]string{
		"name": proxyName,
	}
	return c.DoJSON(ctx, http.MethodPut, controllerURL, "/proxies/"+escaped, secret, payload, nil)
}
