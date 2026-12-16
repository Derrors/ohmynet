package tunnel

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TunnelServerStatusStored 为 M6c MCP get_tunnel_status 返回的单个 frp 服务器只读状态视图（不含任何 token/凭据/导出配置）。
type TunnelServerStatusStored struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	ServerAddr        string `json:"server_addr"`
	ServerPort        int    `json:"server_port"`
	Protocol          string `json:"protocol,omitempty"`
	AgentLinked       bool   `json:"agent_linked"`
	Enabled           bool   `json:"enabled"`
	State             string `json:"state"`
	BoundLocalIP      string `json:"bound_local_ip,omitempty"`
	ProxyCount        int    `json:"proxy_count"`
	OnlineProxyCount  int    `json:"online_proxy_count"`
	LastError         string `json:"last_error,omitempty"`
	LastStateChangeAt string `json:"last_state_change_at,omitempty"`
}

// TunnelProxyStatusStored 为 M6c MCP get_tunnel_status 返回的单个 frp 代理只读状态视图（不含密钥/密码）。
type TunnelProxyStatusStored struct {
	ID            string   `json:"id"`
	ServerID      string   `json:"server_id"`
	ServerName    string   `json:"server_name,omitempty"`
	Name          string   `json:"name"`
	ProxyType     string   `json:"proxy_type"`
	LocalIP       string   `json:"local_ip"`
	LocalPort     int      `json:"local_port"`
	RemotePort    int      `json:"remote_port,omitempty"`
	Subdomain     string   `json:"subdomain,omitempty"`
	CustomDomains []string `json:"custom_domains,omitempty"`
	Enabled       bool     `json:"enabled"`
	Status        string   `json:"status"`
	LastError     string   `json:"last_error,omitempty"`
	OwnedBy       string   `json:"owned_by,omitempty"`
}

// TunnelStatusStored 汇总所有 frp 服务器与代理的已存储只读状态。
type TunnelStatusStored struct {
	Servers []TunnelServerStatusStored `json:"servers"`
	Proxies []TunnelProxyStatusStored  `json:"proxies"`
}

// ListTunnelStatusStored 供 M6c MCP 只读工具查询 frp 服务器与代理的已存储连接状态及脱敏错误（D4/D9）：
// 不建立任何网络连接、不读取任何密钥、不导出配置文本。
func (s *Service) ListTunnelStatusStored(_ context.Context) (*TunnelStatusStored, error) {
	srvCol, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionFRPServers, err)
	}
	var srvRecs []*core.Record
	if err := s.app.RecordQuery(srvCol).OrderBy("name ASC", "id ASC").All(&srvRecs); err != nil {
		return nil, fmt.Errorf("list frp servers: %w", err)
	}

	proxyCol, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionFRPProxies, err)
	}
	var proxyRecs []*core.Record
	if err := s.app.RecordQuery(proxyCol).OrderBy("server ASC", "name ASC", "id ASC").All(&proxyRecs); err != nil {
		return nil, fmt.Errorf("list frp proxies: %w", err)
	}

	proxyCountBySrv := make(map[string]int, len(srvRecs))
	onlineCountBySrv := make(map[string]int, len(srvRecs))
	for _, r := range proxyRecs {
		sid := r.GetString("server")
		proxyCountBySrv[sid]++
		if strings.TrimSpace(r.GetString("boot_status")) == "online" {
			onlineCountBySrv[sid]++
		}
	}

	s.serverStateMu.RLock()
	changedAtSnapshot := make(map[string]string, len(s.serverStateChangedAt))
	for id, ts := range s.serverStateChangedAt {
		if !ts.IsZero() {
			changedAtSnapshot[id] = ts.UTC().Format("2006-01-02T15:04:05Z")
		}
	}
	s.serverStateMu.RUnlock()

	srvNameByID := make(map[string]string, len(srvRecs))
	servers := make([]TunnelServerStatusStored, 0, len(srvRecs))
	for _, r := range srvRecs {
		name := r.GetString("name")
		srvNameByID[r.Id] = name
		state := strings.TrimSpace(r.GetString("status"))
		if state == "" {
			state = string(frpengine.ServerStateStopped)
		}
		boundIP := r.GetString("bound_local_ip")
		if s.engine != nil {
			if liveIP := s.engine.BoundLocalIP(r.Id); liveIP != "" {
				boundIP = liveIP
			}
		}
		lastErr := sanitizeTunnelError(r.GetString("last_error"))
		changedAt := changedAtSnapshot[r.Id]
		if changedAt == "" {
			if upd := r.GetDateTime("updated").Time(); !upd.IsZero() {
				changedAt = upd.UTC().Format("2006-01-02T15:04:05Z")
			}
		}
		var tr frpengine.TransportSpec
		if rawTr := strings.TrimSpace(r.GetString("transport")); rawTr != "" {
			_ = json.Unmarshal([]byte(rawTr), &tr)
		}
		servers = append(servers, TunnelServerStatusStored{
			ID:                r.Id,
			Name:              name,
			ServerAddr:        r.GetString("server_addr"),
			ServerPort:        r.GetInt("server_port"),
			Protocol:          tr.Protocol,
			AgentLinked:       strings.TrimSpace(r.GetString("agent")) != "",
			Enabled:           r.GetBool("enabled"),
			State:             state,
			BoundLocalIP:      boundIP,
			ProxyCount:        proxyCountBySrv[r.Id],
			OnlineProxyCount:  onlineCountBySrv[r.Id],
			LastError:         lastErr,
			LastStateChangeAt: changedAt,
		})
	}

	proxies := make([]TunnelProxyStatusStored, 0, len(proxyRecs))
	for _, r := range proxyRecs {
		srvID := r.GetString("server")
		status := strings.TrimSpace(r.GetString("boot_status"))
		if status == "" {
			status = "offline"
		}
		proxies = append(proxies, TunnelProxyStatusStored{
			ID:            r.Id,
			ServerID:      srvID,
			ServerName:    srvNameByID[srvID],
			Name:          r.GetString("name"),
			ProxyType:     r.GetString("proxy_type"),
			LocalIP:       r.GetString("local_ip"),
			LocalPort:     r.GetInt("local_port"),
			RemotePort:    r.GetInt("remote_port"),
			Subdomain:     r.GetString("subdomain"),
			CustomDomains: decodeStringSlice(r, "custom_domains"),
			Enabled:       r.GetBool("enabled"),
			Status:        status,
			LastError:     sanitizeTunnelError(r.GetString("last_error")),
			OwnedBy:       r.GetString("owned_by"),
		})
	}

	return &TunnelStatusStored{
		Servers: servers,
		Proxies: proxies,
	}, nil
}

func sanitizeTunnelError(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	return redact.SanitizeDisplayString(redact.TextWithKey(nil, s), 256)
}
