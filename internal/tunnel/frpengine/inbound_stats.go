package frpengine

import (
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"

	frpproxy "github.com/fatedier/frp/client/proxy"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
)

const (
	// InboundServerIDAnnotation 为注入运行期 frpc 代理配置的不透明记录 ID 注解键（M7 D3）。
	// frp v0.71.1 会在 msg.NewProxy 中将 Annotations 发送给 frps，因此该值严格只允许存不透明 PocketBase 记录 ID，
	// 严禁包含服务器名称、域名或 IP 地址，且仅在 frpengine 运行期内存副本上注入，不写入数据库或 frpc.toml 导出。
	InboundServerIDAnnotation = "ohmynet.server_id"

	// InboundUnknownServerID 为无法确定 server_id 归属时的兜底桶标识（绝不丢弃、绝不 panic）。
	InboundUnknownServerID = "unknown"
)

// TunnelCounterKey 唯一标识单个 (server_id, proxy_name, proxy_type) 隧道计数桶。
type TunnelCounterKey struct {
	ServerID  string
	ProxyName string
	ProxyType string
}

// InboundTunnelDelta 表示单个隧道桶自上次交换以来的原子增量（M7 D3/D4）。
type InboundTunnelDelta struct {
	ServerID  string
	ProxyName string
	ProxyType string
	Conns     int64
	BytesIn   int64
	BytesOut  int64
}

// TunnelCounter 保存单条 frp 代理的热路径无锁原子计数器。
// 指针由 InboundTunnelRegistry 跨 frpc 重启与热加载持久持有，计数持续累加，不清零、不重复。
type TunnelCounter struct {
	key         TunnelCounterKey
	conns       atomic.Int64
	bytesIn     atomic.Int64
	bytesOut    atomic.Int64
	activeConns atomic.Int64
}

func (c *TunnelCounter) swapDelta() (InboundTunnelDelta, bool) {
	d := InboundTunnelDelta{
		ServerID:  c.key.ServerID,
		ProxyName: c.key.ProxyName,
		ProxyType: c.key.ProxyType,
		Conns:     c.conns.Swap(0),
		BytesIn:   c.bytesIn.Swap(0),
		BytesOut:  c.bytesOut.Swap(0),
	}
	return d, d.Conns != 0 || d.BytesIn != 0 || d.BytesOut != 0
}

// InboundTunnelRegistry 维护按 (server_id, proxy_name, proxy_type) 索引的 frpc 线缆入站计数注册表。
// 支持每个 Engine 独立实例（测试间零串扰），同时支持显式重置与删除服务器后延迟回收。
type InboundTunnelRegistry struct {
	mu             sync.Mutex
	counters       map[TunnelCounterKey]*TunnelCounter
	deletedServers map[string]bool
}

// NewInboundTunnelRegistry 创建独立的 frpc 入站计数注册表。
func NewInboundTunnelRegistry() *InboundTunnelRegistry {
	return &InboundTunnelRegistry{
		counters:       make(map[TunnelCounterKey]*TunnelCounter),
		deletedServers: make(map[string]bool),
	}
}

// GetOrCreate 返回指定键的持久计数器指针；若该 server_id 之前被标为已删除但又被重新创建，自动恢复活跃状态。
func (r *InboundTunnelRegistry) GetOrCreate(serverID, proxyName, proxyType string) *TunnelCounter {
	sid := strings.TrimSpace(serverID)
	if sid == "" {
		sid = InboundUnknownServerID
	}
	name := strings.TrimSpace(proxyName)
	if name == "" {
		name = "unknown"
	}
	ptype := strings.ToLower(strings.TrimSpace(proxyType))
	if ptype == "" {
		ptype = "unknown"
	}
	key := TunnelCounterKey{
		ServerID:  sid,
		ProxyName: name,
		ProxyType: ptype,
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.deletedServers, sid)
	if ctr, ok := r.counters[key]; ok {
		return ctr
	}
	ctr := &TunnelCounter{key: key}
	r.counters[key] = ctr
	return ctr
}

// MarkServerDeleted 标记指定 frp_server 已删除：其残留计数会在下一次 SwapDeltas 刷盘后丢弃回收（M7 D3 §4.4）。
func (r *InboundTunnelRegistry) MarkServerDeleted(serverID string) {
	sid := strings.TrimSpace(serverID)
	if sid == "" {
		return
	}
	r.mu.Lock()
	r.deletedServers[sid] = true
	r.mu.Unlock()
}

// Reset 清空注册表内全部计数（仅供测试隔离使用）。
func (r *InboundTunnelRegistry) Reset() {
	r.mu.Lock()
	r.counters = make(map[TunnelCounterKey]*TunnelCounter)
	r.deletedServers = make(map[string]bool)
	r.mu.Unlock()
}

// SwapDeltas 原子交换并取出全部非零增量供每 30 秒刷盘使用；
// 对已标记删除的 frp_server，若本次已将残留计数归零（或已为 0）且无活跃连接，则回收该计数桶。
func (r *InboundTunnelRegistry) SwapDeltas() []InboundTunnelDelta {
	r.mu.Lock()
	defer r.mu.Unlock()

	var out []InboundTunnelDelta
	for key, ctr := range r.counters {
		d, nonZero := ctr.swapDelta()
		if nonZero {
			out = append(out, d)
		}
		if r.deletedServers[key.ServerID] && ctr.activeConns.Load() <= 0 {
			// 本次已取出残留增量（如有）且无在途连接，清理该已删除服务器的计数桶。
			delete(r.counters, key)
		}
	}
	// 若已删除服务器下不再有残留计数桶，同步清理删除标记避免集合增长。
	for sid := range r.deletedServers {
		stillHas := false
		for key := range r.counters {
			if key.ServerID == sid {
				stillHas = true
				break
			}
		}
		if !stillHas {
			delete(r.deletedServers, sid)
		}
	}
	return out
}

// process-wide 路由表：将进程级唯一注册的 frp ProxyFactory 按 serverID 路由回对应 Engine 的注册表，
// 保证多个 Engine / 并行单元测试之间彻底隔离，同时不改变全局 factory 注册一次性的约束。
var (
	installInboundFactoriesOnce sync.Once
	inboundFactoryInstallCount  atomic.Int64

	inboundRouterMu        sync.RWMutex
	inboundRegistryBySrv   = make(map[string]*InboundTunnelRegistry)
	defaultFallbackInbound = NewInboundTunnelRegistry()
)

// DefaultFallbackInboundRegistry 返回未绑定 server_id 的兜底注册表（存放 server_id="unknown" 桶，避免丢弃或 panic）。
func DefaultFallbackInboundRegistry() *InboundTunnelRegistry {
	return defaultFallbackInbound
}

// InboundFactoryInstallCount 返回进程内 RegisterProxyFactory 包装初始化的执行次数（供测试断言严格等于 1）。
func InboundFactoryInstallCount() int64 {
	return inboundFactoryInstallCount.Load()
}

func bindServerInboundRegistry(serverID string, reg *InboundTunnelRegistry) {
	sid := strings.TrimSpace(serverID)
	if sid == "" || reg == nil {
		return
	}
	inboundRouterMu.Lock()
	inboundRegistryBySrv[sid] = reg
	inboundRouterMu.Unlock()
}

func unbindServerInboundRegistry(serverID string, reg *InboundTunnelRegistry) {
	sid := strings.TrimSpace(serverID)
	if sid == "" {
		return
	}
	inboundRouterMu.Lock()
	if cur, ok := inboundRegistryBySrv[sid]; ok && (reg == nil || cur == reg) {
		delete(inboundRegistryBySrv, sid)
	}
	inboundRouterMu.Unlock()
}

func unbindAllForInboundRegistry(reg *InboundTunnelRegistry) {
	if reg == nil {
		return
	}
	inboundRouterMu.Lock()
	for sid, cur := range inboundRegistryBySrv {
		if cur == reg {
			delete(inboundRegistryBySrv, sid)
		}
	}
	inboundRouterMu.Unlock()
}

func resolveInboundCounter(cfg v1.ProxyConfigurer, proxyType string) *TunnelCounter {
	var serverID, proxyName string
	if cfg != nil {
		if base := cfg.GetBaseConfig(); base != nil {
			proxyName = base.Name
			if base.Annotations != nil {
				serverID = strings.TrimSpace(base.Annotations[InboundServerIDAnnotation])
			}
		}
	}
	if serverID == "" {
		serverID = InboundUnknownServerID
	}

	inboundRouterMu.RLock()
	reg := inboundRegistryBySrv[serverID]
	inboundRouterMu.RUnlock()
	if reg == nil {
		reg = defaultFallbackInbound
	}
	return reg.GetOrCreate(serverID, proxyName, proxyType)
}

// EnsureInboundProxyFactoriesInstalled 在进程生命周期内一次性通过 client/proxy.RegisterProxyFactory
// 包装 7 种经 frps 中继的代理类型（TCP/HTTP/HTTPS/STCP/TCPMux/UDP/SUDP）；
// XTCP 数据面不经 workConn，故意不注册包装；绝不触碰 internal/agentd/frps.go。
func EnsureInboundProxyFactoriesInstalled() {
	installInboundFactoriesOnce.Do(func() {
		wrap := func(zero v1.ProxyConfigurer, ptype string, ctor func(*frpproxy.BaseProxy, v1.ProxyConfigurer) frpproxy.Proxy) {
			frpproxy.RegisterProxyFactory(reflect.TypeOf(zero), func(base *frpproxy.BaseProxy, cfg v1.ProxyConfigurer) frpproxy.Proxy {
				inner := ctor(base, cfg)
				if inner == nil {
					return nil
				}
				return &inboundCountingProxy{
					Proxy:   inner,
					counter: resolveInboundCounter(cfg, ptype),
				}
			})
		}

		wrap(&v1.TCPProxyConfig{}, "tcp", frpproxy.NewGeneralTCPProxy)
		wrap(&v1.HTTPProxyConfig{}, "http", frpproxy.NewGeneralTCPProxy)
		wrap(&v1.HTTPSProxyConfig{}, "https", frpproxy.NewGeneralTCPProxy)
		wrap(&v1.STCPProxyConfig{}, "stcp", frpproxy.NewGeneralTCPProxy)
		wrap(&v1.TCPMuxProxyConfig{}, "tcpmux", frpproxy.NewGeneralTCPProxy)
		wrap(&v1.UDPProxyConfig{}, "udp", frpproxy.NewUDPProxy)
		wrap(&v1.SUDPProxyConfig{}, "sudp", frpproxy.NewSUDPProxy)

		inboundFactoryInstallCount.Add(1)
	})
}

// annotateProxyConfigsForInbound 克隆代理配置并在内存副本上附加不透明 server_id 注解，
// 不修改调用方传入的原始切片，也不写入数据库或导出的 frpc.toml。
func annotateProxyConfigsForInbound(serverID string, items []ProxyItem) []v1.ProxyConfigurer {
	out := make([]v1.ProxyConfigurer, 0, len(items))
	sid := strings.TrimSpace(serverID)
	for _, p := range items {
		if p.Config == nil {
			continue
		}
		cloned := p.Config.Clone()
		if base := cloned.GetBaseConfig(); base != nil && sid != "" {
			if base.Annotations == nil {
				base.Annotations = map[string]string{InboundServerIDAnnotation: sid}
			} else {
				cp := make(map[string]string, len(base.Annotations)+1)
				for k, v := range base.Annotations {
					cp[k] = v
				}
				cp[InboundServerIDAnnotation] = sid
				base.Annotations = cp
			}
		}
		out = append(out, cloned)
	}
	return out
}

type inboundCountingProxy struct {
	frpproxy.Proxy
	counter *TunnelCounter
}

func (p *inboundCountingProxy) InWorkConn(workConn net.Conn, m *msg.StartWorkConn) {
	if p.counter != nil && workConn != nil {
		p.counter.conns.Add(1)
		p.counter.activeConns.Add(1)
		workConn = &tunnelCountingConn{
			Conn: workConn,
			ctr:  p.counter,
		}
	}
	p.Proxy.InWorkConn(workConn, m)
}

// tunnelCountingConn 包装 frpc workConn，在 Read/Write 热路径零分配原子累加线缆字节（边传边计）。
//   - Read：frps -> frpc（访客到 NAS 方向）计入 bytes_in；
//   - Write：frpc -> frps（NAS 到访客方向）计入 bytes_out。
type tunnelCountingConn struct {
	net.Conn
	ctr       *TunnelCounter
	closeOnce sync.Once
}

func (c *tunnelCountingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.ctr.bytesIn.Add(int64(n))
	}
	return n, err
}

func (c *tunnelCountingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.ctr.bytesOut.Add(int64(n))
	}
	return n, err
}

func (c *tunnelCountingConn) Close() error {
	c.closeOnce.Do(func() {
		c.ctr.activeConns.Add(-1)
	})
	return c.Conn.Close()
}

func (c *tunnelCountingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
