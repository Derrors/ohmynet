package mihomo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

const (
	// DefaultGatewayCacheTTL 为 gateway 只读接口的服务端缓存时长，避免前端轮询压垮 mihomo。
	DefaultGatewayCacheTTL = 10 * time.Second

	gatewayEndpointProxies         = "proxies"
	gatewayEndpointRules           = "rules"
	gatewayEndpointProviderProxies = "providers/proxies"
)

// ErrGatewayUpstream 表示无法从上游 mihomo controller 获取 gateway 只读数据。
var ErrGatewayUpstream = errors.New("failed to fetch mihomo gateway data")

// GatewayDelayHistory 表示代理节点的延迟测速历史条目（只读透传）。
type GatewayDelayHistory struct {
	Time  string `json:"time"`
	Delay int    `json:"delay"`
}

// GatewayProxy 表示脱敏后的单个代理或代理组信息（不含节点凭据、配置路径等敏感字段）。
type GatewayProxy struct {
	Alive   bool                  `json:"alive"`
	Name    string                `json:"name"`
	Type    string                `json:"type"`
	Now     string                `json:"now,omitempty"`
	All     []string              `json:"all,omitempty"`
	History []GatewayDelayHistory `json:"history,omitempty"`
}

// GatewayProxiesResponse 为 GET /api/mihomo/instances/{id}/gateway/proxies 返回结构。
type GatewayProxiesResponse struct {
	Proxies map[string]GatewayProxy `json:"proxies"`
}

// GatewayProvider 表示脱敏后的代理集合信息（显式剔除本地 path、订阅 URL 与凭据）。
type GatewayProvider struct {
	Name        string         `json:"name"`
	Type        string         `json:"type"`
	VehicleType string         `json:"vehicleType"`
	Proxies     []GatewayProxy `json:"proxies"`
}

// GatewayProvidersResponse 为 GET /api/mihomo/instances/{id}/gateway/providers/proxies 返回结构。
type GatewayProvidersResponse struct {
	Providers map[string]GatewayProvider `json:"providers"`
}

// GatewayRule 表示脱敏后的单条分流规则信息。
type GatewayRule struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
	Size    int    `json:"size,omitempty"`
}

// GatewayRulesResponse 为 GET /api/mihomo/instances/{id}/gateway/rules 返回结构。
type GatewayRulesResponse struct {
	Rules []GatewayRule `json:"rules"`
}

type gatewayCacheEntry struct {
	payload   []byte
	expiresAt time.Time
}

type gatewayCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	now     func() time.Time
	entries map[string]gatewayCacheEntry
}

func newGatewayCache(ttl time.Duration, nowFn func() time.Time) *gatewayCache {
	if ttl <= 0 {
		ttl = DefaultGatewayCacheTTL
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &gatewayCache{
		ttl:     ttl,
		now:     nowFn,
		entries: make(map[string]gatewayCacheEntry),
	}
}

func (c *gatewayCache) key(instanceID, endpoint string) string {
	return instanceID + "\x00" + endpoint
}

func (c *gatewayCache) get(instanceID, endpoint string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[c.key(instanceID, endpoint)]
	if !ok || !c.now().Before(ent.expiresAt) {
		if ok {
			delete(c.entries, c.key(instanceID, endpoint))
		}
		return nil, false
	}
	cp := make([]byte, len(ent.payload))
	copy(cp, ent.payload)
	return cp, true
}

func (c *gatewayCache) set(instanceID, endpoint string, payload []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := make([]byte, len(payload))
	copy(cp, payload)
	c.entries[c.key(instanceID, endpoint)] = gatewayCacheEntry{
		payload:   cp,
		expiresAt: c.now().Add(c.ttl),
	}
}

func (c *gatewayCache) invalidateInstance(instanceID string) {
	prefix := instanceID + "\x00"
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.entries {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			delete(c.entries, k)
		}
	}
}

// GetGatewayProxies 只读获取 mihomo /proxies（带 10s 缓存，严格字段白名单脱敏）。
func (s *Service) GetGatewayProxies(ctx context.Context, instanceID string) ([]byte, error) {
	return s.getGatewayEndpoint(ctx, instanceID, gatewayEndpointProxies, "/proxies", func(cfg *ConnectionConfig) (any, error) {
		var raw GatewayProxiesResponse
		if err := s.client.DoReadOnlyJSONWithLimit(ctx, http.MethodGet, cfg.ControllerURL, "/proxies", cfg.Secret, maxGatewayBodyBytes, &raw); err != nil {
			return nil, err
		}
		if raw.Proxies == nil {
			raw.Proxies = map[string]GatewayProxy{}
		}
		return raw, nil
	})
}

// GetGatewayRules 只读获取 mihomo /rules（带 10s 缓存，严格字段白名单脱敏）。
func (s *Service) GetGatewayRules(ctx context.Context, instanceID string) ([]byte, error) {
	return s.getGatewayEndpoint(ctx, instanceID, gatewayEndpointRules, "/rules", func(cfg *ConnectionConfig) (any, error) {
		var raw GatewayRulesResponse
		if err := s.client.DoReadOnlyJSONWithLimit(ctx, http.MethodGet, cfg.ControllerURL, "/rules", cfg.Secret, maxGatewayBodyBytes, &raw); err != nil {
			return nil, err
		}
		if raw.Rules == nil {
			raw.Rules = []GatewayRule{}
		}
		return raw, nil
	})
}

// GetGatewayProviderProxies 只读获取 mihomo /providers/proxies（带 10s 缓存，严格剔除本地 path、订阅 URL 等敏感字段）。
func (s *Service) GetGatewayProviderProxies(ctx context.Context, instanceID string) ([]byte, error) {
	return s.getGatewayEndpoint(ctx, instanceID, gatewayEndpointProviderProxies, "/providers/proxies", func(cfg *ConnectionConfig) (any, error) {
		var raw GatewayProvidersResponse
		if err := s.client.DoReadOnlyJSONWithLimit(ctx, http.MethodGet, cfg.ControllerURL, "/providers/proxies", cfg.Secret, maxGatewayBodyBytes, &raw); err != nil {
			return nil, err
		}
		if raw.Providers == nil {
			raw.Providers = map[string]GatewayProvider{}
		}
		for k, p := range raw.Providers {
			if p.Proxies == nil {
				p.Proxies = []GatewayProxy{}
				raw.Providers[k] = p
			}
		}
		return raw, nil
	})
}

func (s *Service) getGatewayEndpoint(
	ctx context.Context,
	instanceID, endpoint, path string,
	fetch func(cfg *ConnectionConfig) (any, error),
) ([]byte, error) {
	if s.gwCache != nil {
		if cached, ok := s.gwCache.get(instanceID, endpoint); ok {
			return cached, nil
		}
	}

	cfg, err := s.ResolveConnectionConfig(ctx, instanceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, err
		}
		return nil, fmt.Errorf("%w (%s): %v", ErrGatewayUpstream, path, err)
	}

	val, err := fetch(cfg)
	if err != nil {
		return nil, fmt.Errorf("%w (%s): %v", ErrGatewayUpstream, path, err)
	}

	raw, err := json.Marshal(val)
	if err != nil {
		return nil, fmt.Errorf("encode gateway %s response: %w", path, err)
	}
	if s.gwCache != nil {
		s.gwCache.set(instanceID, endpoint, raw)
	}
	return raw, nil
}
