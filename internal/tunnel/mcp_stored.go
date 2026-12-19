package tunnel

import (
	"context"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TunnelServerStatusStored 为 MCP get_tunnel_status 返回的单个已发布 frp 服务器只读状态视图（不含任何 token/凭据/导出配置）。
type TunnelServerStatusStored struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	ServerAddr          string `json:"server_addr"`
	ServerPort          int    `json:"server_port"`
	Protocol            string `json:"protocol,omitempty"`
	AgentLinked         bool   `json:"agent_linked"`
	Enabled             bool   `json:"enabled"`
	State               string `json:"state"`
	BoundLocalIP        string `json:"bound_local_ip,omitempty"`
	ProxyCount          int    `json:"proxy_count"`
	OnlineProxyCount    int    `json:"online_proxy_count"`
	LastError           string `json:"last_error,omitempty"`
	LastStateChangeAt   string `json:"last_state_change_at,omitempty"`
	Published           bool   `json:"published"`
	PendingAction       string `json:"pending_action,omitempty"`
	HasPendingChanges   bool   `json:"has_pending_changes"`
	PendingChangesCount int    `json:"pending_changes_count"`
}

// TunnelProxyStatusStored 为 MCP get_tunnel_status 返回的单个已发布 frp 代理只读状态视图（不含密钥/密码）。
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
	Published     bool     `json:"published"`
	PendingAction string   `json:"pending_action,omitempty"`
}

// TunnelStatusStored 汇总所有已发布 frp 服务器与代理的只读状态及待发布变更标记。
type TunnelStatusStored struct {
	Servers             []TunnelServerStatusStored `json:"servers"`
	Proxies             []TunnelProxyStatusStored  `json:"proxies"`
	HasPendingChanges   bool                       `json:"has_pending_changes"`
	PendingChangesCount int                        `json:"pending_changes_count"`
}

// ListTunnelStatusStored 供 MCP 只读工具查询 frp 服务器与代理的已发布（applied）配置状态、脱敏错误及待发布变更标记：
// 不建立任何网络连接、不读取任何密钥、不导出配置文本。
func (s *Service) ListTunnelStatusStored(_ context.Context) (*TunnelStatusStored, error) {
	srvRecs, proxyRecs, visitorRecs, err := s.loadTunnelStoredRecords()
	if err != nil {
		return nil, err
	}

	proxiesBySrv, proxyCountBySrv, onlineCountBySrv, err := indexAppliedProxiesByServer(proxyRecs, len(srvRecs))
	if err != nil {
		return nil, err
	}
	visitorsBySrv := make(map[string][]*core.Record, len(srvRecs))
	for _, r := range visitorRecs {
		sid := r.GetString("server")
		visitorsBySrv[sid] = append(visitorsBySrv[sid], r)
	}

	changedAtSnapshot := s.snapshotServerStateChangedAt()

	totalPending := 0
	srvNameByID := make(map[string]string, len(srvRecs))
	servers := make([]TunnelServerStatusStored, 0, len(srvRecs))
	for _, r := range srvRecs {
		srvPending, pErr := countServerPendingChanges(r, proxiesBySrv[r.Id], visitorsBySrv[r.Id])
		if pErr != nil {
			return nil, pErr
		}
		totalPending += srvPending

		ap, decErr := decodeAppliedServer(r)
		if decErr != nil {
			return nil, decErr
		}
		if ap == nil {
			// 未发布服务器尚未生效，仅计入全局待发布计数，不作为已发布状态返回。
			continue
		}
		srvNameByID[r.Id] = ap.Name
		item, bErr := s.buildStoredServerStatus(r, ap, srvPending, changedAtSnapshot, proxyCountBySrv[r.Id], onlineCountBySrv[r.Id])
		if bErr != nil {
			return nil, bErr
		}
		servers = append(servers, item)
	}

	proxies, err := buildStoredProxyStatuses(proxyRecs, srvNameByID)
	if err != nil {
		return nil, err
	}

	return &TunnelStatusStored{
		Servers:             servers,
		Proxies:             proxies,
		HasPendingChanges:   totalPending > 0,
		PendingChangesCount: totalPending,
	}, nil
}

func (s *Service) loadTunnelStoredRecords() (srvs, proxies, visitors []*core.Record, err error) {
	srvCol, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("find %s collection: %w", collections.CollectionFRPServers, err)
	}
	if err := s.app.RecordQuery(srvCol).OrderBy("name ASC", "id ASC").All(&srvs); err != nil {
		return nil, nil, nil, fmt.Errorf("list frp servers: %w", err)
	}

	proxyCol, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPProxies)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("find %s collection: %w", collections.CollectionFRPProxies, err)
	}
	if err := s.app.RecordQuery(proxyCol).OrderBy("server ASC", "name ASC", "id ASC").All(&proxies); err != nil {
		return nil, nil, nil, fmt.Errorf("list frp proxies: %w", err)
	}

	visitorCol, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPVisitors)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("find %s collection: %w", collections.CollectionFRPVisitors, err)
	}
	if err := s.app.RecordQuery(visitorCol).OrderBy("server ASC", "name ASC", "id ASC").All(&visitors); err != nil {
		return nil, nil, nil, fmt.Errorf("list frp visitors: %w", err)
	}
	return srvs, proxies, visitors, nil
}

func indexAppliedProxiesByServer(proxyRecs []*core.Record, srvCount int) (
	proxiesBySrv map[string][]*core.Record,
	proxyCountBySrv map[string]int,
	onlineCountBySrv map[string]int,
	err error,
) {
	proxiesBySrv = make(map[string][]*core.Record, srvCount)
	proxyCountBySrv = make(map[string]int, srvCount)
	onlineCountBySrv = make(map[string]int, srvCount)
	for _, r := range proxyRecs {
		sid := r.GetString("server")
		proxiesBySrv[sid] = append(proxiesBySrv[sid], r)
		ap, decErr := decodeAppliedProxy(r)
		if decErr != nil {
			return nil, nil, nil, decErr
		}
		if ap != nil {
			proxyCountBySrv[sid]++
			if strings.TrimSpace(r.GetString("boot_status")) == "online" {
				onlineCountBySrv[sid]++
			}
		}
	}
	return proxiesBySrv, proxyCountBySrv, onlineCountBySrv, nil
}

func (s *Service) snapshotServerStateChangedAt() map[string]string {
	s.serverStateMu.RLock()
	defer s.serverStateMu.RUnlock()
	changedAtSnapshot := make(map[string]string, len(s.serverStateChangedAt))
	for id, ts := range s.serverStateChangedAt {
		if !ts.IsZero() {
			changedAtSnapshot[id] = ts.UTC().Format("2006-01-02T15:04:05Z")
		}
	}
	return changedAtSnapshot
}

func (s *Service) buildStoredServerStatus(
	r *core.Record,
	ap *AppliedServerConfig,
	srvPending int,
	changedAtSnapshot map[string]string,
	proxyCount, onlineCount int,
) (TunnelServerStatusStored, error) {
	srvPendingAct, actErr := serverPendingAction(r)
	if actErr != nil {
		return TunnelServerStatusStored{}, actErr
	}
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
	return TunnelServerStatusStored{
		ID:                  r.Id,
		Name:                ap.Name,
		ServerAddr:          ap.ServerAddr,
		ServerPort:          ap.ServerPort,
		Protocol:            ap.Transport.Protocol,
		AgentLinked:         ap.Agent != "",
		Enabled:             ap.Enabled,
		State:               state,
		BoundLocalIP:        boundIP,
		ProxyCount:          proxyCount,
		OnlineProxyCount:    onlineCount,
		LastError:           lastErr,
		LastStateChangeAt:   changedAt,
		Published:           true,
		PendingAction:       srvPendingAct,
		HasPendingChanges:   srvPending > 0,
		PendingChangesCount: srvPending,
	}, nil
}

func buildStoredProxyStatuses(proxyRecs []*core.Record, srvNameByID map[string]string) ([]TunnelProxyStatusStored, error) {
	proxies := make([]TunnelProxyStatusStored, 0, len(proxyRecs))
	for _, r := range proxyRecs {
		ap, decErr := decodeAppliedProxy(r)
		if decErr != nil {
			return nil, decErr
		}
		if ap == nil {
			continue
		}
		srvID := r.GetString("server")
		if _, srvPublished := srvNameByID[srvID]; !srvPublished {
			continue
		}
		pxyAct, actErr := proxyPendingAction(r)
		if actErr != nil {
			return nil, actErr
		}
		status := strings.TrimSpace(r.GetString("boot_status"))
		if status == "" {
			status = "offline"
		}
		proxies = append(proxies, TunnelProxyStatusStored{
			ID:            r.Id,
			ServerID:      srvID,
			ServerName:    srvNameByID[srvID],
			Name:          ap.Name,
			ProxyType:     ap.ProxyType,
			LocalIP:       ap.LocalIP,
			LocalPort:     ap.LocalPort,
			RemotePort:    ap.RemotePort,
			Subdomain:     ap.Subdomain,
			CustomDomains: ap.CustomDomains,
			Enabled:       ap.Enabled,
			Status:        status,
			LastError:     sanitizeTunnelError(r.GetString("last_error")),
			OwnedBy:       r.GetString("owned_by"),
			Published:     true,
			PendingAction: pxyAct,
		})
	}
	return proxies, nil
}

func sanitizeTunnelError(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	return redact.SanitizeDisplayString(redact.TextWithKey(nil, s), 256)
}
