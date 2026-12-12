package inboundbench

import (
	"net"
	"reflect"
	"sync"
	"sync/atomic"

	clientproxy "github.com/fatedier/frp/client/proxy"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
)

const (
	// AnnotationServerID 用于在多 frp_server 同进程共存时区分同名代理。
	AnnotationServerID = "ohmynet.server_id"
)

// ProxyTrafficStats 记录单个 frpc 代理的实时连接数与线缆字节数（全内存原子计数，零采样漏计）。
type ProxyTrafficStats struct {
	Conns       atomic.Int64
	ActiveConns atomic.Int64
	BytesIn     atomic.Int64 // 从 frps 读入 frpc（访客入站方向）
	BytesOut    atomic.Int64 // 从 frpc 写往 frps（服务响应出站方向）
}

// ProxyTrafficSnapshot 为单条代理的只读计数快照。
type ProxyTrafficSnapshot struct {
	Conns       int64
	ActiveConns int64
	BytesIn     int64
	BytesOut    int64
}

func (p *ProxyTrafficStats) Snapshot() ProxyTrafficSnapshot {
	return ProxyTrafficSnapshot{
		Conns:       p.Conns.Load(),
		ActiveConns: p.ActiveConns.Load(),
		BytesIn:     p.BytesIn.Load(),
		BytesOut:    p.BytesOut.Load(),
	}
}

// FRPCStatsRegistry 维护进程内所有内嵌 frpc 代理的流量计数器（按 serverID/proxyName 键控）。
type FRPCStatsRegistry struct {
	mu    sync.RWMutex
	stats map[string]*ProxyTrafficStats
}

func NewFRPCStatsRegistry() *FRPCStatsRegistry {
	return &FRPCStatsRegistry{stats: make(map[string]*ProxyTrafficStats)}
}

func makeProxyKey(serverID, proxyName string) string {
	if serverID == "" {
		return proxyName
	}
	return serverID + "/" + proxyName
}

func (r *FRPCStatsRegistry) GetOrCreate(serverID, proxyName string) *ProxyTrafficStats {
	key := makeProxyKey(serverID, proxyName)
	r.mu.RLock()
	st, ok := r.stats[key]
	r.mu.RUnlock()
	if ok {
		return st
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if st, ok = r.stats[key]; ok {
		return st
	}
	st = &ProxyTrafficStats{}
	r.stats[key] = st
	return st
}

func (r *FRPCStatsRegistry) Snapshot(serverID, proxyName string) ProxyTrafficSnapshot {
	key := makeProxyKey(serverID, proxyName)
	r.mu.RLock()
	st, ok := r.stats[key]
	r.mu.RUnlock()
	if !ok {
		return ProxyTrafficSnapshot{}
	}
	return st.Snapshot()
}

var (
	frpcHookOnce      sync.Once
	activeFRPCRegMu   sync.RWMutex
	activeFRPCReg     *FRPCStatsRegistry
)

type countingClientProxy struct {
	clientproxy.Proxy
	serverID  string
	proxyName string
	registry  *FRPCStatsRegistry
}

func (p *countingClientProxy) InWorkConn(workConn net.Conn, m *msg.StartWorkConn) {
	if p.registry == nil {
		p.Proxy.InWorkConn(workConn, m)
		return
	}
	st := p.registry.GetOrCreate(p.serverID, p.proxyName)
	st.Conns.Add(1)
	st.ActiveConns.Add(1)
	wrapped := &countingConn{
		Conn:     workConn,
		bytesIn:  &st.BytesIn,
		bytesOut: &st.BytesOut,
		active:   &st.ActiveConns,
	}
	p.Proxy.InWorkConn(wrapped, m)
}

// InstallFRPCCountingHook 通过 frp v0.71.1 导出的 client/proxy.RegisterProxyFactory
// 包装全部中继代理类型（TCP/HTTP/HTTPS/STCP/TCPMux/UDP/SUDP），在 InWorkConn 入口零侵入注入字节计数器。
// 注意：XTCP 的 P2P 数据面经 NAT 打洞直连，不经过 workConn，本钩子仅覆盖经 frps 中继的代理类型。
func InstallFRPCCountingHook(reg *FRPCStatsRegistry) {
	activeFRPCRegMu.Lock()
	activeFRPCReg = reg
	activeFRPCRegMu.Unlock()

	frpcHookOnce.Do(func() {
		wrap := func(confType reflect.Type, baseFactory func(*clientproxy.BaseProxy, v1.ProxyConfigurer) clientproxy.Proxy) {
			clientproxy.RegisterProxyFactory(confType, func(bp *clientproxy.BaseProxy, cfg v1.ProxyConfigurer) clientproxy.Proxy {
				inner := baseFactory(bp, cfg)
				if inner == nil {
					return nil
				}
				activeFRPCRegMu.RLock()
				curReg := activeFRPCReg
				activeFRPCRegMu.RUnlock()
				if curReg == nil {
					return inner
				}
				baseCfg := cfg.GetBaseConfig()
				proxyName := ""
				serverID := ""
				if baseCfg != nil {
					proxyName = baseCfg.Name
					if baseCfg.Annotations != nil {
						serverID = baseCfg.Annotations[AnnotationServerID]
					}
				}
				return &countingClientProxy{
					Proxy:     inner,
					serverID:  serverID,
					proxyName: proxyName,
					registry:  curReg,
				}
			})
		}

		for _, cfg := range []v1.ProxyConfigurer{
			&v1.TCPProxyConfig{},
			&v1.HTTPProxyConfig{},
			&v1.HTTPSProxyConfig{},
			&v1.STCPProxyConfig{},
			&v1.TCPMuxProxyConfig{},
		} {
			wrap(reflect.TypeOf(cfg), clientproxy.NewGeneralTCPProxy)
		}
		wrap(reflect.TypeFor[*v1.UDPProxyConfig](), clientproxy.NewUDPProxy)
		wrap(reflect.TypeFor[*v1.SUDPProxyConfig](), clientproxy.NewSUDPProxy)
	})
}
