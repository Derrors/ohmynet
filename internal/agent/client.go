package agent

import (
	"bytes"
	"container/list"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	defaultAgentHTTPTimeout   = 10 * time.Second
	maxAgentPooledTimeout     = 20 * time.Second // 覆盖最长单次操作（Probe 20s），单次截止时间由每请求 context 独立控制
	maxAgentResponseBytes     = 256 << 10        // 256 KiB
	maxAgentPooledClients     = 64               // Agent 私有连接池槽位上限（LRU 淘汰并关闭闲置连接）
	maxDeletedAgentTombstones = 4096             // 已删除 agent 防迟到请求重登记的有界墓碑上限
)

type agentContextKey struct{}
type targetFamilyContextKey struct{}

// WithAgentID 在上下文中标记本次请求归属的已落库 agent ID。
// 仅非空 agent ID 允许按安全身份复用 Agent 私有连接池；空 ID（如配对阶段）始终使用临时客户端并立即关闭闲置连接。
func WithAgentID(ctx context.Context, agentID string) context.Context {
	clean := strings.TrimSpace(agentID)
	if clean == "" {
		return ctx
	}
	return context.WithValue(ctx, agentContextKey{}, clean)
}

func agentIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(agentContextKey{}).(string)
	return strings.TrimSpace(id)
}

func targetFamilyFromContext(ctx context.Context) int {
	if ctx == nil {
		return netx.FamilyAny
	}
	f, _ := ctx.Value(targetFamilyContextKey{}).(int)
	if f == netx.FamilyV4 || f == netx.FamilyV6 {
		return f
	}
	return netx.FamilyAny
}

// agentTransportKey 仅以安全身份与实际生效的网络绑定/解析作用域区分复用槽位，
// 绝不包含任何 token、配对码、可变请求字段或共享探测缓存的瞬时失效代次。
type agentTransportKey struct {
	agentID           string
	endpoint          string // 规范化目的端（https://host:port，域名小写、IPv6 规范化）
	spkiSHA256        string // 规范化预期叶证书 SPKI SHA-256 指纹
	family            int    // 生效目标地址族
	sourceV4          netip.Addr
	sourceV6          netip.Addr
	dnsUpstreamsKey   string
	netMgr            *netx.Manager
	hasCustomResolver bool
	resolverGen       uint64
}

type pooledAgentClient struct {
	key      agentTransportKey
	client   *http.Client
	lastUsed uint64
}

type agentPoolState struct {
	epoch     uint64
	inFlight  int
	poolCount int
}

// boundedIDSet 维护严格有界且无重复历史项的 ID 集合（map + 双向链表，O(1) 增删与移尾）。
// 删除成员时同步从顺序链表摘除，保证反复增删同一 ID 不会遗留旧位置并在超限时误删当前有效标记。
type boundedIDSet struct {
	max   int
	items map[string]*list.Element
	order *list.List
}

func newBoundedIDSet(max int) *boundedIDSet {
	return &boundedIDSet{
		max:   max,
		items: make(map[string]*list.Element),
		order: list.New(),
	}
}

func (s *boundedIDSet) has(id string) bool {
	if s == nil {
		return false
	}
	_, ok := s.items[id]
	return ok
}

func (s *boundedIDSet) add(id string) {
	if s == nil || s.max <= 0 {
		return
	}
	if elem, ok := s.items[id]; ok {
		s.order.MoveToBack(elem)
		return
	}
	for s.order.Len() >= s.max {
		front := s.order.Front()
		if front == nil {
			break
		}
		oldest := s.order.Remove(front).(string)
		delete(s.items, oldest)
	}
	s.items[id] = s.order.PushBack(id)
}

func (s *boundedIDSet) remove(id string) {
	if s == nil {
		return
	}
	if elem, ok := s.items[id]; ok {
		s.order.Remove(elem)
		delete(s.items, id)
	}
}

// Client 封装通过 netx 绑定物理网卡 + TLS 1.3 SPKI 公钥固定访问 ohmynet-agent 的客户端，
// 并维护一个 Agent 所有、有界且可关闭的按安全身份隔离的连接复用池。
type Client struct {
	netMgr *netx.Manager

	poolMu         sync.Mutex
	closed         bool
	resolveHostFn  func(ctx context.Context, host string) ([]netip.Addr, error)
	resolverGen    uint64
	maxPoolEntries int
	pool           map[agentTransportKey]*pooledAgentClient
	lruSeq         uint64
	agentStates    map[string]*agentPoolState
	disabledAgents *boundedIDSet
	deletedAgents  *boundedIDSet
}

// NewClient 创建 agent HTTP 客户端包装器。
func NewClient(netMgr *netx.Manager) *Client {
	return &Client{
		netMgr:         netMgr,
		maxPoolEntries: maxAgentPooledClients,
		pool:           make(map[agentTransportKey]*pooledAgentClient),
		agentStates:    make(map[string]*agentPoolState),
		disabledAgents: newBoundedIDSet(maxDeletedAgentTombstones),
		deletedAgents:  newBoundedIDSet(maxDeletedAgentTombstones),
	}
}

func (c *Client) ensurePoolInitLocked() {
	if c.maxPoolEntries <= 0 {
		c.maxPoolEntries = maxAgentPooledClients
	}
	if c.pool == nil {
		c.pool = make(map[agentTransportKey]*pooledAgentClient)
	}
	if c.agentStates == nil {
		c.agentStates = make(map[string]*agentPoolState)
	}
	if c.disabledAgents == nil {
		c.disabledAgents = newBoundedIDSet(maxDeletedAgentTombstones)
	}
	if c.deletedAgents == nil {
		c.deletedAgents = newBoundedIDSet(maxDeletedAgentTombstones)
	}
}

// SetResolveHostFunc 设置或替换自定义主机解析器，并递增解析器代次以失效旧连接池条目。
func (c *Client) SetResolveHostFunc(fn func(ctx context.Context, host string) ([]netip.Addr, error)) {
	if c == nil {
		return
	}
	c.poolMu.Lock()
	c.ensurePoolInitLocked()
	c.resolveHostFn = fn
	c.resolverGen++
	toClose := make([]*http.Client, 0, len(c.pool))
	for k, entry := range c.pool {
		toClose = append(toClose, entry.client)
		delete(c.pool, k)
	}
	for id, st := range c.agentStates {
		st.epoch++
		st.poolCount = 0
		if st.inFlight <= 0 {
			delete(c.agentStates, id)
		}
	}
	c.poolMu.Unlock()
	for _, hc := range toClose {
		hc.CloseIdleConnections()
	}
}

// AllowAgent 在新配对 agent 成功落库后解除同名 ID 的历史删除与禁用标记（不影响已有其他 agent）。
func (c *Client) AllowAgent(agentID string) {
	clean := strings.TrimSpace(agentID)
	if c == nil || clean == "" {
		return
	}
	c.poolMu.Lock()
	c.deletedAgents.remove(clean)
	c.disabledAgents.remove(clean)
	c.poolMu.Unlock()
}

// DisableAgent 在禁用 agent 时回收并关闭其全部复用连接，递增代次并阻止禁用期间任何请求重新登记常驻池项。
func (c *Client) DisableAgent(agentID string) {
	clean := strings.TrimSpace(agentID)
	if c == nil || clean == "" {
		return
	}
	c.poolMu.Lock()
	toClose := c.evictAgentLocked(clean, false, true)
	c.poolMu.Unlock()
	for _, hc := range toClose {
		hc.CloseIdleConnections()
	}
}

// EnableAgent 在重新启用 agent 后解除禁用标记，恢复常驻连接池复用。
func (c *Client) EnableAgent(agentID string) {
	clean := strings.TrimSpace(agentID)
	if c == nil || clean == "" {
		return
	}
	c.poolMu.Lock()
	c.disabledAgents.remove(clean)
	c.poolMu.Unlock()
}

// DeleteAgent 在 agent 成功删除后回收并关闭其全部复用连接，并登记有界删除标记，
// 防止已删除 agent 的在途或迟到请求把旧客户端重新写入连接池。
func (c *Client) DeleteAgent(agentID string) {
	clean := strings.TrimSpace(agentID)
	if c == nil || clean == "" {
		return
	}
	c.poolMu.Lock()
	toClose := c.evictAgentLocked(clean, true, false)
	c.poolMu.Unlock()
	for _, hc := range toClose {
		hc.CloseIdleConnections()
	}
}

// Close 关闭 Agent 私有连接池内的全部闲置连接并阻止后续请求再次登记（用于服务停机）。
func (c *Client) Close() {
	if c == nil {
		return
	}
	c.poolMu.Lock()
	c.ensurePoolInitLocked()
	c.closed = true
	toClose := make([]*http.Client, 0, len(c.pool))
	for k, entry := range c.pool {
		toClose = append(toClose, entry.client)
		delete(c.pool, k)
	}
	for id, st := range c.agentStates {
		st.epoch++
		st.poolCount = 0
		if st.inFlight <= 0 {
			delete(c.agentStates, id)
		}
	}
	c.poolMu.Unlock()
	for _, hc := range toClose {
		hc.CloseIdleConnections()
	}
}

func (c *Client) evictAgentLocked(agentID string, markDeleted, markDisabled bool) []*http.Client {
	c.ensurePoolInitLocked()
	var toClose []*http.Client
	for k, entry := range c.pool {
		if k.agentID == agentID {
			toClose = append(toClose, entry.client)
			delete(c.pool, k)
		}
	}
	if st, ok := c.agentStates[agentID]; ok {
		st.epoch++
		st.poolCount = 0
		if st.inFlight <= 0 {
			delete(c.agentStates, agentID)
		}
	}
	if markDisabled {
		c.disabledAgents.add(agentID)
	}
	if markDeleted {
		c.disabledAgents.remove(agentID)
		c.deletedAgents.add(agentID)
	}
	return toClose
}

func (c *Client) ensureAgentStateLocked(agentID string) *agentPoolState {
	c.ensurePoolInitLocked()
	st, ok := c.agentStates[agentID]
	if !ok {
		st = &agentPoolState{}
		c.agentStates[agentID] = st
	}
	return st
}

// newPinnedHTTPClient 为 internal/agent 包内唯一构造 *http.Client 的入口（由 AST 守卫强制）：
// 全部出站均经 netx.Manager.NewHTTPClient（自建 DNS 拒绝 fake-ip + 绑定物理源地址 + 禁用代理），
// 并在 TLS 1.3 握手阶段执行 SPKI SHA-256 固定校验（指纹不符时立即断连，绝不发送配对码或 token）。
func (c *Client) newPinnedHTTPClient(
	spkiSHA256 string,
	family int,
	scope netx.BindingScope,
	resolveHostFn func(ctx context.Context, host string) ([]netip.Addr, error),
	timeout time.Duration,
	disableClientTimeout bool,
) (*http.Client, error) {
	if c == nil || c.netMgr == nil {
		return nil, errors.New("agent client requires netx manager")
	}
	verifier, err := agentproto.NewSPKIVerifier(spkiSHA256)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = defaultAgentHTTPTimeout
	}
	var resolveHost func(ctx context.Context, host string, family int) ([]netip.Addr, error)
	if resolveHostFn != nil {
		fn := resolveHostFn
		resolveHost = func(ctx context.Context, host string, _ int) ([]netip.Addr, error) {
			if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
				return []netip.Addr{ip.Unmap()}, nil
			}
			return fn(ctx, host)
		}
	}
	return c.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:               timeout,
		Family:                family,
		SourceV4:              scope.SourceV4,
		SourceV6:              scope.SourceV6,
		DisableClientTimeout:  disableClientTimeout,
		DisableRedirect:       true,
		TLSMinVersion:         tls.VersionTLS13,
		InsecureSkipVerify:    true, // 仅与 VerifyPeerCertificate SPKI 固定配对使用
		VerifyPeerCertificate: verifier,
		ResolveHost:           resolveHost,
	}), nil
}

// ValidateAgentURL 校验并规范化 agent 地址（仅允许 https://host:port，不允许路径/查询/userinfo）。
func ValidateAgentURL(raw string) (normalized string, host string, err error) {
	u, parseErr := url.Parse(strings.TrimSpace(raw))
	if parseErr != nil {
		return "", "", fmt.Errorf("%w: invalid agent url", ErrInvalidInput)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", "", fmt.Errorf("%w: agent url must use https://", ErrInvalidInput)
	}
	if u.User != nil {
		return "", "", fmt.Errorf("%w: agent url must not contain userinfo", ErrInvalidInput)
	}
	if u.Hostname() == "" || u.Port() == "" {
		return "", "", fmt.Errorf("%w: agent url must include host and port (https://host:port)", ErrInvalidInput)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", "", fmt.Errorf("%w: agent url must not include path, query, or fragment", ErrInvalidInput)
	}
	return "https://" + u.Host, u.Hostname(), nil
}

func canonicalAgentEndpoint(rawURL string) (endpoint string, literalFamily int, err error) {
	normURL, rawHost, err := ValidateAgentURL(rawURL)
	if err != nil {
		return "", netx.FamilyAny, err
	}
	u, parseErr := url.Parse(normURL)
	if parseErr != nil {
		return "", netx.FamilyAny, fmt.Errorf("%w: invalid agent url", ErrInvalidInput)
	}
	port := u.Port()
	host := strings.TrimSpace(rawHost)
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		ip = ip.Unmap()
		host = ip.String()
		if ip.Is4() {
			literalFamily = netx.FamilyV4
		} else if ip.Is6() {
			literalFamily = netx.FamilyV6
		}
	} else {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
	}
	return "https://" + net.JoinHostPort(host, port), literalFamily, nil
}

func (c *Client) Pair(ctx context.Context, baseURL, spki, pairCode, clientName string) (*agentproto.PairResponse, error) {
	var out agentproto.PairResponse
	err := c.doJSON(ctx, http.MethodPost, baseURL, spki, agentproto.PathPair, "", "", agentproto.PairRequest{
		PairCode:   pairCode,
		ClientName: clientName,
	}, &out, 10*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetInfo(ctx context.Context, baseURL, spki, token string) (*agentproto.InfoResponse, error) {
	var out agentproto.InfoResponse
	err := c.doJSON(ctx, http.MethodGet, baseURL, spki, agentproto.PathInfo, token, "", nil, &out, 8*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetFRPSConfig(ctx context.Context, baseURL, spki, token string) (*agentproto.GetFRPSConfigResponse, error) {
	var out agentproto.GetFRPSConfigResponse
	err := c.doJSON(ctx, http.MethodGet, baseURL, spki, agentproto.PathFRPSConfig, token, "", nil, &out, 8*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) PutFRPSConfig(ctx context.Context, baseURL, spki, token, ifMatch string, req agentproto.PutFRPSConfigRequest) (*agentproto.PutFRPSConfigResponse, error) {
	var out agentproto.PutFRPSConfigResponse
	err := c.doJSON(ctx, http.MethodPut, baseURL, spki, agentproto.PathFRPSConfig, token, ifMatch, req, &out, 15*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetFRPSStatus(ctx context.Context, baseURL, spki, token string) (*agentproto.FRPSStatusResponse, error) {
	var out agentproto.FRPSStatusResponse
	err := c.doJSON(ctx, http.MethodGet, baseURL, spki, agentproto.PathFRPSStatus, token, "", nil, &out, 8*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Probe(ctx context.Context, baseURL, spki, token string, req agentproto.ProbeRequest) (*agentproto.ProbeResponse, error) {
	var out agentproto.ProbeResponse
	err := c.doJSON(ctx, http.MethodPost, baseURL, spki, agentproto.PathProbe, token, "", req, &out, 20*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) RotateToken(ctx context.Context, baseURL, spki, token string) (*agentproto.TokenRotateResponse, error) {
	var out agentproto.TokenRotateResponse
	err := c.doJSON(ctx, http.MethodPost, baseURL, spki, agentproto.PathTokenRotate, token, "", nil, &out, 8*time.Second)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ConfirmToken(ctx context.Context, baseURL, spki, pendingToken string) error {
	var out agentproto.TokenConfirmResponse
	err := c.doJSON(ctx, http.MethodPost, baseURL, spki, agentproto.PathTokenConfirm, pendingToken, "", nil, &out, 8*time.Second)
	if err != nil {
		if errors.Is(err, ErrAuthFailed) {
			return fmt.Errorf("%w: %v", ErrPendingTokenInvalid, err)
		}
		return err
	}
	return nil
}

func (c *Client) RevokeToken(ctx context.Context, baseURL, spki, token string) error {
	var out agentproto.TokenRevokeResponse
	return c.doJSON(ctx, http.MethodPost, baseURL, spki, agentproto.PathTokenRevoke, token, "", nil, &out, 8*time.Second)
}

func (c *Client) acquireClientForRequest(
	ctx context.Context,
	canonicalEndpoint string,
	normSPKI string,
	effectiveFamily int,
	scope netx.BindingScope,
	opTimeout time.Duration,
) (
	hc *http.Client,
	key agentTransportKey,
	st *agentPoolState,
	startEpoch uint64,
	pooled bool,
	fromCache bool,
	err error,
) {
	if c == nil || c.netMgr == nil {
		return nil, agentTransportKey{}, nil, 0, false, false, errors.New("agent client requires netx manager")
	}

	agentID := agentIDFromContext(ctx)
	allowPool := agentID != "" && opTimeout <= maxAgentPooledTimeout

	c.poolMu.Lock()
	c.ensurePoolInitLocked()
	resolveFn := c.resolveHostFn
	resolverGen := c.resolverGen

	if allowPool && !c.closed {
		if !c.deletedAgents.has(agentID) && !c.disabledAgents.has(agentID) {
			key = agentTransportKey{
				agentID:           agentID,
				endpoint:          canonicalEndpoint,
				spkiSHA256:        normSPKI,
				family:            effectiveFamily,
				sourceV4:          scope.SourceV4,
				sourceV6:          scope.SourceV6,
				dnsUpstreamsKey:   scope.DNSUpstreamsKey,
				netMgr:            c.netMgr,
				hasCustomResolver: resolveFn != nil,
				resolverGen:       resolverGen,
			}
			st = c.ensureAgentStateLocked(agentID)
			st.inFlight++
			startEpoch = st.epoch
			pooled = true
			if entry, ok := c.pool[key]; ok {
				c.lruSeq++
				entry.lastUsed = c.lruSeq
				hc = entry.client
				fromCache = true
			}
		}
	}
	c.poolMu.Unlock()

	if hc != nil {
		return hc, key, st, startEpoch, pooled, fromCache, nil
	}

	if pooled {
		hc, err = c.newPinnedHTTPClient(normSPKI, effectiveFamily, scope, resolveFn, maxAgentPooledTimeout, true)
		if err != nil {
			c.finishClientForRequest(key, st, startEpoch, nil, false, false)
			return nil, agentTransportKey{}, nil, 0, false, false, err
		}
		return hc, key, st, startEpoch, true, false, nil
	}

	// 无 agent ID（如配对阶段）、已停机、已删除或超长超时：始终使用一次性客户端并在请求后立即关闭闲置连接。
	hc, err = c.newPinnedHTTPClient(normSPKI, effectiveFamily, scope, resolveFn, opTimeout, false)
	if err != nil {
		return nil, agentTransportKey{}, nil, 0, false, false, err
	}
	return hc, agentTransportKey{}, nil, 0, false, false, nil
}

func (c *Client) finishClientForRequest(
	key agentTransportKey,
	st *agentPoolState,
	startEpoch uint64,
	hc *http.Client,
	fromCache bool,
	canCache bool,
) {
	if c == nil || st == nil {
		if hc != nil {
			hc.CloseIdleConnections()
		}
		return
	}

	var toClose []*http.Client
	c.poolMu.Lock()
	c.ensurePoolInitLocked()
	stale := c.closed || c.deletedAgents.has(key.agentID) || c.disabledAgents.has(key.agentID) || st.epoch != startEpoch

	if hc != nil {
		if fromCache {
			if stale || c.pool[key] == nil || c.pool[key].client != hc {
				toClose = append(toClose, hc)
			}
		} else if canCache && !stale {
			if existing, ok := c.pool[key]; ok {
				c.lruSeq++
				existing.lastUsed = c.lruSeq
				toClose = append(toClose, hc)
			} else {
				// 同一 agent + 目的端 + SPKI + 地址族若因绑定源/DNS/egress 变更产生新键，主动回收旧绑定条目。
				for k, entry := range c.pool {
					if k.agentID == key.agentID &&
						k.endpoint == key.endpoint &&
						k.spkiSHA256 == key.spkiSHA256 &&
						k.family == key.family {
						toClose = append(toClose, entry.client)
						delete(c.pool, k)
						if st.poolCount > 0 {
							st.poolCount--
						}
					}
				}
				if len(c.pool) >= c.maxPoolEntries {
					if evicted := c.evictLRULocked(); evicted != nil {
						toClose = append(toClose, evicted)
					}
				}
				c.lruSeq++
				c.pool[key] = &pooledAgentClient{
					key:      key,
					client:   hc,
					lastUsed: c.lruSeq,
				}
				st.poolCount++
			}
		} else {
			toClose = append(toClose, hc)
		}
	}

	if st.inFlight > 0 {
		st.inFlight--
	}
	if st.inFlight <= 0 && st.poolCount <= 0 && c.agentStates[key.agentID] == st {
		delete(c.agentStates, key.agentID)
	}
	c.poolMu.Unlock()

	for _, victim := range toClose {
		victim.CloseIdleConnections()
	}
}

func (c *Client) evictLRULocked() *http.Client {
	var oldestKey agentTransportKey
	var oldestEntry *pooledAgentClient
	for k, entry := range c.pool {
		if oldestEntry == nil || entry.lastUsed < oldestEntry.lastUsed {
			oldestKey = k
			oldestEntry = entry
		}
	}
	if oldestEntry == nil {
		return nil
	}
	delete(c.pool, oldestKey)
	if st, ok := c.agentStates[oldestKey.agentID]; ok {
		if st.poolCount > 0 {
			st.poolCount--
		}
		if st.inFlight <= 0 && st.poolCount <= 0 {
			delete(c.agentStates, oldestKey.agentID)
		}
	}
	return oldestEntry.client
}

func (c *Client) doJSON(
	ctx context.Context,
	method string,
	baseURL string,
	spki string,
	path string,
	bearerToken string,
	ifMatch string,
	reqBody any,
	respDst any,
	timeout time.Duration,
) error {
	if c == nil || c.netMgr == nil {
		return errors.New("agent client requires netx manager")
	}
	if timeout <= 0 {
		timeout = defaultAgentHTTPTimeout
	}

	canonicalEndpoint, literalFamily, err := canonicalAgentEndpoint(baseURL)
	if err != nil {
		return err
	}
	normSPKI, err := agentproto.NormalizeSPKISHA256(spki)
	if err != nil {
		return err
	}

	var rawReq []byte
	if reqBody != nil {
		rawReq, err = json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode agent request: %w", err)
		}
	}

	effectiveFamily := targetFamilyFromContext(ctx)
	if effectiveFamily == netx.FamilyAny && literalFamily != netx.FamilyAny {
		effectiveFamily = literalFamily
	}

	scope := c.netMgr.BindingScope()
	hc, key, st, startEpoch, pooled, fromCache, err := c.acquireClientForRequest(
		ctx, canonicalEndpoint, normSPKI, effectiveFamily, scope, timeout,
	)
	if err != nil {
		return err
	}

	canCache := false
	defer func() {
		if pooled {
			c.finishClientForRequest(key, st, startEpoch, hc, fromCache, canCache)
		} else {
			hc.CloseIdleConnections()
		}
	}()

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyReader io.Reader
	if rawReq != nil {
		bodyReader = bytes.NewReader(rawReq)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, strings.TrimRight(canonicalEndpoint, "/")+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build agent request: %w", err)
	}
	if rawReq != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", `"`+strings.Trim(ifMatch, `"`)+`"`)
	}

	resp, err := hc.Do(req)
	if err != nil {
		if errors.Is(err, agentproto.ErrSPKIMismatch) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrUnreachable, err)
	}

	rawResp, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAgentResponseBytes))
	_ = resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("%w: read agent response: %w", ErrUnreachable, readErr)
	}
	// 仅在完整读到 EOF（响应体未触及截断上限）且已关闭 Body 归还连接后允许保留进池。
	if len(rawResp) < maxAgentResponseBytes {
		canCache = true
	}

	if resp.StatusCode >= 400 {
		var errBody agentproto.ErrorResponse
		_ = json.Unmarshal(rawResp, &errBody)
		msg := strings.TrimSpace(errBody.Message)
		if msg == "" {
			msg = fmt.Sprintf("agent returned HTTP %d", resp.StatusCode)
		}
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			if errBody.Code == "invalid_pending_token" {
				return fmt.Errorf("%w: %s", ErrPendingTokenInvalid, msg)
			}
			return fmt.Errorf("%w: %s", ErrAuthFailed, msg)
		case http.StatusPreconditionFailed:
			return fmt.Errorf("%w: %s", ErrVersionConflict, msg)
		case http.StatusBadRequest:
			return fmt.Errorf("%w: %s", ErrInvalidInput, msg)
		default:
			return fmt.Errorf("agent API error (%d %s): %s", resp.StatusCode, errBody.Code, msg)
		}
	}

	if respDst != nil {
		if len(bytes.TrimSpace(rawResp)) == 0 {
			canCache = false
			if ctxErr := reqCtx.Err(); ctxErr != nil {
				return fmt.Errorf("%w: %w", ErrUnreachable, ctxErr)
			}
			return fmt.Errorf("decode agent response: empty response body (HTTP %d)", resp.StatusCode)
		}
		if err := json.Unmarshal(rawResp, respDst); err != nil {
			return fmt.Errorf("decode agent response: %w", err)
		}
	}
	return nil
}
