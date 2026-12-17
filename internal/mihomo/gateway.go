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

var (
	// ErrGatewayUpstream 表示无法从上游 mihomo controller 获取 gateway 只读数据。
	ErrGatewayUpstream = errors.New("failed to fetch mihomo gateway data")
	// ErrInstanceDisabled 表示目标 mihomo 实例已被禁用，拒绝向上游 controller 发起请求。
	ErrInstanceDisabled = errors.New("mihomo instance is disabled")
)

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

type gatewayInflight struct {
	done    chan struct{}
	gen     uint64
	waiters int
	payload []byte
	err     error
}

type gatewayCache struct {
	mu       sync.Mutex
	ttl      time.Duration
	now      func() time.Time
	entries  map[string]gatewayCacheEntry
	gen      map[string]uint64
	inflight map[string]*gatewayInflight
}

func newGatewayCache(ttl time.Duration, nowFn func() time.Time) *gatewayCache {
	if ttl <= 0 {
		ttl = DefaultGatewayCacheTTL
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &gatewayCache{
		ttl:      ttl,
		now:      nowFn,
		entries:  make(map[string]gatewayCacheEntry),
		gen:      make(map[string]uint64),
		inflight: make(map[string]*gatewayInflight),
	}
}

func (c *gatewayCache) key(instanceID, endpoint string) string {
	return instanceID + "\x00" + endpoint
}

func (c *gatewayCache) getOrStart(instanceID, endpoint string) (cached []byte, hit bool, wait *gatewayInflight, call *gatewayInflight, gen uint64) {
	k := c.key(instanceID, endpoint)
	c.mu.Lock()
	defer c.mu.Unlock()
	if ent, ok := c.entries[k]; ok {
		if c.now().Before(ent.expiresAt) {
			cp := make([]byte, len(ent.payload))
			copy(cp, ent.payload)
			return cp, true, nil, nil, c.gen[instanceID]
		}
		delete(c.entries, k)
	}
	if existing, ok := c.inflight[k]; ok {
		existing.waiters++
		return nil, false, existing, nil, existing.gen
	}
	curGen := c.gen[instanceID]
	created := &gatewayInflight{
		done: make(chan struct{}),
		gen:  curGen,
	}
	c.inflight[k] = created
	return nil, false, nil, created, curGen
}

func (c *gatewayCache) finish(instanceID, endpoint string, call *gatewayInflight, payload []byte, err error) {
	k := c.key(instanceID, endpoint)
	c.mu.Lock()
	if cur, ok := c.inflight[k]; ok && cur == call {
		delete(c.inflight, k)
	}
	if err == nil && c.gen[instanceID] == call.gen {
		cp := make([]byte, len(payload))
		copy(cp, payload)
		c.entries[k] = gatewayCacheEntry{
			payload:   cp,
			expiresAt: c.now().Add(c.ttl),
		}
	}
	call.payload = payload
	call.err = err
	close(call.done)
	c.mu.Unlock()
}

func (c *gatewayCache) invalidateInstance(instanceID string) {
	prefix := instanceID + "\x00"
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen[instanceID]++
	for k := range c.entries {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			delete(c.entries, k)
		}
	}
	for k := range c.inflight {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			delete(c.inflight, k)
		}
	}
}

// GetGatewayProxies 只读获取 mihomo /proxies（带 10s 缓存，严格字段白名单脱敏）。
func (s *Service) GetGatewayProxies(ctx context.Context, instanceID string) ([]byte, error) {
	return s.getGatewayEndpoint(ctx, instanceID, gatewayEndpointProxies, "/proxies", func(fetchCtx context.Context, cfg *ConnectionConfig) (any, error) {
		var raw GatewayProxiesResponse
		if err := s.client.DoReadOnlyJSONWithLimit(fetchCtx, http.MethodGet, cfg.ControllerURL, "/proxies", cfg.Secret, maxGatewayBodyBytes, &raw); err != nil {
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
	return s.getGatewayEndpoint(ctx, instanceID, gatewayEndpointRules, "/rules", func(fetchCtx context.Context, cfg *ConnectionConfig) (any, error) {
		var raw GatewayRulesResponse
		if err := s.client.DoReadOnlyJSONWithLimit(fetchCtx, http.MethodGet, cfg.ControllerURL, "/rules", cfg.Secret, maxGatewayBodyBytes, &raw); err != nil {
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
	return s.getGatewayEndpoint(ctx, instanceID, gatewayEndpointProviderProxies, "/providers/proxies", func(fetchCtx context.Context, cfg *ConnectionConfig) (any, error) {
		var raw GatewayProvidersResponse
		if err := s.client.DoReadOnlyJSONWithLimit(fetchCtx, http.MethodGet, cfg.ControllerURL, "/providers/proxies", cfg.Secret, maxGatewayBodyBytes, &raw); err != nil {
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
	fetch func(fetchCtx context.Context, cfg *ConnectionConfig) (any, error),
) ([]byte, error) {
	var ownedCall *gatewayInflight
	if s.gwCache != nil {
		cached, hit, wait, call, _ := s.gwCache.getOrStart(instanceID, endpoint)
		if hit {
			return cached, nil
		}
		if wait != nil {
			select {
			case <-wait.done:
				if wait.err != nil {
					return nil, wait.err
				}
				cp := make([]byte, len(wait.payload))
				copy(cp, wait.payload)
				return cp, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		ownedCall = call
	}

	var (
		raw []byte
		err error
	)
	defer func() {
		if ownedCall != nil && s.gwCache != nil {
			s.gwCache.finish(instanceID, endpoint, ownedCall, raw, err)
		}
	}()

	// 使用独立于首个请求取消信号的超时上下文执行共享 singleflight 拉取，避免首个调用方取消导致同批等待者全部失败。
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()

	cfg, err := s.ResolveConnectionConfig(fetchCtx, instanceID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, err
		}
		err = fmt.Errorf("%w (%s): %v", ErrGatewayUpstream, path, err)
		return nil, err
	}
	if !cfg.Enabled {
		err = ErrInstanceDisabled
		return nil, err
	}

	val, fetchErr := fetch(fetchCtx, cfg)
	if fetchErr != nil {
		err = fmt.Errorf("%w (%s): %v", ErrGatewayUpstream, path, fetchErr)
		return nil, err
	}

	raw, err = json.Marshal(val)
	if err != nil {
		err = fmt.Errorf("encode gateway %s response: %w", path, err)
		return nil, err
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return cp, nil
}
