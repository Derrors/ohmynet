package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

const (
	// DefaultCloudflareBaseURL 为 Cloudflare API v4 官方入口。
	// 官方文档：https://developers.cloudflare.com/api/resources/dns/subresources/records/
	DefaultCloudflareBaseURL = "https://api.cloudflare.com/client/v4"
	maxCloudflareBodyBytes   = 1024 * 1024
)

type zoneIDCache struct {
	mu    sync.RWMutex
	zones map[string]string // baseURL + "|" + zoneName -> zoneID
}

func newZoneIDCache() *zoneIDCache {
	return &zoneIDCache{zones: make(map[string]string)}
}

func (c *zoneIDCache) get(key string) (string, bool) {
	if c == nil {
		return "", false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.zones[key]
	return v, ok
}

func (c *zoneIDCache) set(key, id string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.zones) >= 512 {
		clear(c.zones)
	}
	c.zones[key] = id
}

// CloudflareConfig 配置 Cloudflare API v4 客户端。
type CloudflareConfig struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
	ZoneCache  *zoneIDCache
}

// CloudflareProvider 实现 Cloudflare API v4 的 DNS 记录管理。
type CloudflareProvider struct {
	baseURL   string
	token     string
	client    *http.Client
	zoneCache *zoneIDCache
}

type cfCredentialJSON struct {
	APIToken string `json:"api_token"`
	Token    string `json:"token"`
}

func parseCloudflareToken(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: cloudflare api token is empty", ErrInvalidCredential)
	}
	if strings.HasPrefix(trimmed, "{") {
		var parsed cfCredentialJSON
		if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
			return "", fmt.Errorf("%w: invalid cloudflare credential JSON", ErrInvalidCredential)
		}
		tok := strings.TrimSpace(parsed.APIToken)
		if tok == "" {
			tok = strings.TrimSpace(parsed.Token)
		}
		if tok == "" {
			return "", fmt.Errorf("%w: cloudflare credential JSON missing api_token", ErrInvalidCredential)
		}
		return tok, nil
	}
	return trimmed, nil
}

// NewCloudflare 创建 Cloudflare DNS 服务商实例。
func NewCloudflare(cfg CloudflareConfig) (*CloudflareProvider, error) {
	tok, err := parseCloudflareToken(cfg.Token)
	if err != nil {
		return nil, err
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultCloudflareBaseURL
	}
	cache := cfg.ZoneCache
	if cache == nil {
		cache = newZoneIDCache()
	}
	client := cfg.HTTPClient
	if client == nil {
		return nil, fmt.Errorf("cloudflare provider requires a netx http client")
	}
	return &CloudflareProvider{
		baseURL:   baseURL,
		token:     tok,
		client:    client,
		zoneCache: cache,
	}, nil
}

// Type 返回服务商类型标识 "cloudflare"。
func (p *CloudflareProvider) Type() string {
	return TypeCloudflare
}

type cfAPIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	TotalPages int `json:"total_pages"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
}

type cfEnvelope[T any] struct {
	Success    bool          `json:"success"`
	Errors     []cfAPIError  `json:"errors"`
	Result     T             `json:"result"`
	ResultInfo *cfResultInfo `json:"result_info"`
}

type cfZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cfDNSRecord struct {
	ID      string `json:"id"`
	ZoneID  string `json:"zone_id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

type cfVerifyResult struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// ValidateCredential 调用 Cloudflare /user/tokens/verify 验证 Bearer API Token 有效性。
func (p *CloudflareProvider) ValidateCredential(ctx context.Context) error {
	var env cfEnvelope[cfVerifyResult]
	if err := p.doJSON(ctx, http.MethodGet, "/user/tokens/verify", nil, &env); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidCredential, err)
	}
	if env.Result.Status != "" && !strings.EqualFold(env.Result.Status, "active") {
		return fmt.Errorf("%w: token status is %s", ErrInvalidCredential, env.Result.Status)
	}
	return nil
}

// List 查询指定 zone、域名与记录类型的远端记录（自动处理分页）。
func (p *CloudflareProvider) List(ctx context.Context, zone, name, recordType string) ([]Record, error) {
	normZone, fqdn, _, err := NormalizeZoneAndName(zone, name)
	if err != nil {
		return nil, err
	}
	zoneID, err := p.resolveZoneID(ctx, normZone)
	if err != nil {
		return nil, err
	}

	out := make([]Record, 0, 4)
	for page := 1; page <= 50; page++ {
		q := url.Values{}
		q.Set("name", fqdn)
		if recordType != "" {
			q.Set("type", strings.ToUpper(strings.TrimSpace(recordType)))
		}
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", "100")

		var env cfEnvelope[[]cfDNSRecord]
		path := fmt.Sprintf("/zones/%s/dns_records?%s", url.PathEscape(zoneID), q.Encode())
		if err := p.doJSON(ctx, http.MethodGet, path, nil, &env); err != nil {
			return nil, err
		}
		for _, item := range env.Result {
			out = append(out, Record{
				ID:      item.ID,
				Zone:    normZone,
				Name:    strings.ToLower(strings.TrimSuffix(item.Name, ".")),
				Type:    strings.ToUpper(item.Type),
				Value:   item.Content,
				TTL:     item.TTL,
				Proxied: item.Proxied,
			})
		}
		if env.ResultInfo == nil || env.ResultInfo.TotalPages <= page || len(env.Result) == 0 {
			break
		}
	}
	return out, nil
}

// Upsert 创建或更新单条 Cloudflare DNS 记录（若 rec.ID 非空则 PUT 覆写，否则 POST 新建）。
func (p *CloudflareProvider) Upsert(ctx context.Context, rec Record) (Record, error) {
	normZone, fqdn, _, err := NormalizeZoneAndName(rec.Zone, rec.Name)
	if err != nil {
		return Record{}, err
	}
	zoneID, err := p.resolveZoneID(ctx, normZone)
	if err != nil {
		return Record{}, err
	}

	ttl := rec.TTL
	if ttl <= 0 {
		ttl = 1 // Cloudflare 1 表示 Automatic TTL
	}
	payload := map[string]any{
		"type":    strings.ToUpper(strings.TrimSpace(rec.Type)),
		"name":    fqdn,
		"content": strings.TrimSpace(rec.Value),
		"ttl":     ttl,
		"proxied": rec.Proxied,
	}

	var env cfEnvelope[cfDNSRecord]
	if rec.ID != "" {
		path := fmt.Sprintf("/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(rec.ID))
		if err := p.doJSON(ctx, http.MethodPut, path, payload, &env); err != nil {
			return Record{}, err
		}
	} else {
		path := fmt.Sprintf("/zones/%s/dns_records", url.PathEscape(zoneID))
		if err := p.doJSON(ctx, http.MethodPost, path, payload, &env); err != nil {
			return Record{}, err
		}
	}

	return Record{
		ID:      env.Result.ID,
		Zone:    normZone,
		Name:    strings.ToLower(strings.TrimSuffix(env.Result.Name, ".")),
		Type:    strings.ToUpper(env.Result.Type),
		Value:   env.Result.Content,
		TTL:     env.Result.TTL,
		Proxied: env.Result.Proxied,
	}, nil
}

// Delete 删除指定的 Cloudflare DNS 记录（幂等：若 rec.ID 为空则尝试先 List 定位）。
func (p *CloudflareProvider) Delete(ctx context.Context, rec Record) error {
	normZone, fqdn, _, err := NormalizeZoneAndName(rec.Zone, rec.Name)
	if err != nil {
		return err
	}
	zoneID, err := p.resolveZoneID(ctx, normZone)
	if err != nil {
		return err
	}

	recordID := strings.TrimSpace(rec.ID)
	if recordID == "" {
		existing, err := p.List(ctx, normZone, fqdn, rec.Type)
		if err != nil {
			return err
		}
		if len(existing) == 0 {
			return nil
		}
		recordID = existing[0].ID
	}

	var env cfEnvelope[struct {
		ID string `json:"id"`
	}]
	path := fmt.Sprintf("/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(recordID))
	if err := p.doJSON(ctx, http.MethodDelete, path, nil, &env); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "81044") || strings.Contains(strings.ToLower(err.Error()), "not found") {
			return nil
		}
		return err
	}
	return nil
}

// AddTXT 新增一条 Cloudflare TXT 记录（严格 POST 新建，不覆写同名已有 TXT 记录）。
func (p *CloudflareProvider) AddTXT(ctx context.Context, zone, fqdn, value string, ttl int) error {
	normZone, normFQDN, _, err := NormalizeZoneAndName(zone, fqdn)
	if err != nil {
		return err
	}
	val := NormalizeTXTValue(value)
	if val == "" {
		return fmt.Errorf("cloudflare AddTXT: value is required")
	}
	zoneID, err := p.resolveZoneID(ctx, normZone)
	if err != nil {
		return err
	}
	if ttl <= 0 {
		ttl = 120
	}
	payload := map[string]any{
		"type":    "TXT",
		"name":    normFQDN,
		"content": val,
		"ttl":     ttl,
	}
	var env cfEnvelope[cfDNSRecord]
	path := fmt.Sprintf("/zones/%s/dns_records", url.PathEscape(zoneID))
	if err := p.doJSON(ctx, http.MethodPost, path, payload, &env); err != nil {
		// 81057 = Record already exists（幂等容忍）
		if strings.Contains(err.Error(), "[81057]") || strings.Contains(strings.ToLower(err.Error()), "already exists") {
			return nil
		}
		return err
	}
	return nil
}

// RemoveTXT 仅删除 Cloudflare 上与指定 value 完全匹配的 TXT 记录，保留同域名下的其他 TXT 记录。
func (p *CloudflareProvider) RemoveTXT(ctx context.Context, zone, fqdn, value string) error {
	normZone, normFQDN, _, err := NormalizeZoneAndName(zone, fqdn)
	if err != nil {
		return err
	}
	want := NormalizeTXTValue(value)
	if want == "" {
		return nil
	}
	zoneID, err := p.resolveZoneID(ctx, normZone)
	if err != nil {
		return err
	}
	existing, err := p.List(ctx, normZone, normFQDN, "TXT")
	if err != nil {
		return err
	}
	for _, rec := range existing {
		if NormalizeTXTValue(rec.Value) != want {
			continue
		}
		var env cfEnvelope[struct {
			ID string `json:"id"`
		}]
		path := fmt.Sprintf("/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(rec.ID))
		if err := p.doJSON(ctx, http.MethodDelete, path, nil, &env); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "81044") || strings.Contains(strings.ToLower(err.Error()), "not found") {
				continue
			}
			return err
		}
	}
	return nil
}

// ListZones 列出当前 Cloudflare Token 可访问的全部域名 Zone（分页查询，M3d A1）。
func (p *CloudflareProvider) ListZones(ctx context.Context) ([]string, error) {
	seen := make(map[string]struct{})
	out := make([]string, 0, 8)
	for page := 1; page <= 20; page++ {
		q := url.Values{}
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", "50")

		var env cfEnvelope[[]cfZone]
		if err := p.doJSON(ctx, http.MethodGet, "/zones?"+q.Encode(), nil, &env); err != nil {
			return nil, err
		}
		for _, z := range env.Result {
			name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z.Name), "."))
			if name == "" {
				continue
			}
			p.zoneCache.set(p.baseURL+"|"+name, z.ID)
			if _, ok := seen[name]; !ok {
				seen[name] = struct{}{}
				out = append(out, name)
			}
		}
		if env.ResultInfo == nil || env.ResultInfo.TotalPages <= page || len(env.Result) == 0 {
			break
		}
	}
	return out, nil
}

func (p *CloudflareProvider) resolveZoneID(ctx context.Context, normZone string) (string, error) {
	cacheKey := p.baseURL + "|" + normZone
	if id, ok := p.zoneCache.get(cacheKey); ok {
		return id, nil
	}

	for page := 1; page <= 20; page++ {
		q := url.Values{}
		q.Set("name", normZone)
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", "50")

		var env cfEnvelope[[]cfZone]
		if err := p.doJSON(ctx, http.MethodGet, "/zones?"+q.Encode(), nil, &env); err != nil {
			return "", err
		}
		for _, z := range env.Result {
			if strings.EqualFold(strings.TrimSuffix(z.Name, "."), normZone) {
				p.zoneCache.set(cacheKey, z.ID)
				return z.ID, nil
			}
		}
		if env.ResultInfo == nil || env.ResultInfo.TotalPages <= page || len(env.Result) == 0 {
			break
		}
	}
	return "", fmt.Errorf("%w: %s", ErrZoneNotFound, normZone)
}

func (p *CloudflareProvider) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, p.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare request failed: %s", scrubSecrets(err.Error(), p.token))
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxCloudflareBodyBytes+1))
	_ = resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("read cloudflare response: %w", readErr)
	}
	if len(body) > maxCloudflareBodyBytes {
		return fmt.Errorf("cloudflare response exceeds 1MB limit")
	}

	// 先检查标准 Cloudflare envelope 错误字段
	var errEnv cfEnvelope[json.RawMessage]
	if json.Unmarshal(body, &errEnv) == nil {
		if !errEnv.Success {
			if len(errEnv.Errors) > 0 {
				e := errEnv.Errors[0]
				return fmt.Errorf("cloudflare api error [%d]: %s", e.Code, scrubSecrets(e.Message, p.token))
			}
			return fmt.Errorf("cloudflare api error: HTTP %d", resp.StatusCode)
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("cloudflare api HTTP %d", resp.StatusCode)
	}

	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("decode cloudflare response: %w", err)
		}
	}
	return nil
}
