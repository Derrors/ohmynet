package tunnel

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// SetAgentProvider 在服务装配完成后注入 agent 模块的只读配置提供方（design §9）。
func (s *Service) SetAgentProvider(p AgentProvider) {
	s.agentProviderMu.Lock()
	s.agentProvider = p
	s.agentProviderMu.Unlock()
}

func (s *Service) getAgentProvider() AgentProvider {
	s.agentProviderMu.RLock()
	defer s.agentProviderMu.RUnlock()
	return s.agentProvider
}

// applyAgentDerivedInput 在 frp_server 关联 VPS agent 时，从 agent 模块派生只读连接字段（M3c §5.1、Q1 #3）。
func (s *Service) applyAgentDerivedInput(ctx context.Context, in ServerInput) (ServerInput, error) {
	agentID := strings.TrimSpace(in.AgentID)
	if agentID == "" {
		in.AgentID = ""
		return in, nil
	}
	prov := s.getAgentProvider()
	if prov == nil {
		return in, fmt.Errorf("%w: agent module is unavailable", ErrInvalidInput)
	}
	spec, err := prov.ResolveLinkedServerConfig(ctx, agentID)
	if err != nil {
		return in, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	in.AgentID = spec.AgentID
	in.ServerAddr = spec.ServerAddr
	in.ServerPort = spec.ServerPort
	in.AuthMethod = "token"
	in.AuthSecret = spec.AuthSecretID
	in.TLSTrustedCA = spec.FRPSCACertPEM
	in.TLSInsecureSkipVerify = false
	tlsOn := true
	in.Transport.TLS.Enable = &tlsOn
	in.Transport.TLS.ServerName = spec.FRPSServerName
	return in, nil
}

// CheckAgentReferences 列出所有关联了指定 agentID 的 frp_servers，供 agent 删除前强制检查（Q4 #1：返回 409）。
func (s *Service) CheckAgentReferences(_ context.Context, agentID string) ([]string, error) {
	cleanID := strings.TrimSpace(agentID)
	if cleanID == "" {
		return nil, nil
	}
	recs, err := s.app.FindAllRecords(collections.CollectionFRPServers, dbx.HashExp{"agent": cleanID})
	if err != nil {
		return nil, err
	}
	refs := make([]string, 0, len(recs))
	for _, r := range recs {
		refs = append(refs, fmt.Sprintf("frp_server:%s (%s)", r.GetString("name"), r.Id))
	}
	return refs, nil
}

// ListServerStatuses 只读返回所有 FrpServer 的当前状态、脱敏后的 last_error 与最近一次状态变化时间（M6a D10 / §6）。
// 该方法不建立任何网络连接，也不触发 frpc 启动或重载。
func (s *Service) ListServerStatuses(_ context.Context) ([]ServerStatusSummary, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionFRPServers, err)
	}
	var srvs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("name ASC", "id ASC").All(&srvs); err != nil {
		return nil, fmt.Errorf("list frp servers: %w", err)
	}

	s.serverStateMu.RLock()
	changedAtSnapshot := make(map[string]time.Time, len(s.serverStateChangedAt))
	for id, ts := range s.serverStateChangedAt {
		changedAtSnapshot[id] = ts
	}
	s.serverStateMu.RUnlock()

	out := make([]ServerStatusSummary, 0, len(srvs))
	for _, srv := range srvs {
		state := strings.TrimSpace(srv.GetString("status"))
		if state == "" {
			state = string(frpengine.ServerStateStopped)
		}
		lastErr := strings.TrimSpace(srv.GetString("last_error"))
		if lastErr != "" {
			lastErr = redact.SanitizeDisplayString(redact.TextWithKey(nil, lastErr), 256)
		}
		changedAt := ""
		if ts, ok := changedAtSnapshot[srv.Id]; ok && !ts.IsZero() {
			changedAt = ts.UTC().Format(time.RFC3339)
		} else if upd := srv.GetDateTime("updated").Time(); !upd.IsZero() {
			changedAt = upd.UTC().Format(time.RFC3339)
		}
		out = append(out, ServerStatusSummary{
			ID:                srv.Id,
			Name:              srv.GetString("name"),
			Enabled:           srv.GetBool("enabled"),
			State:             state,
			LastError:         lastErr,
			LastStateChangeAt: changedAt,
		})
	}
	return out, nil
}

// ListAgentTCPProxyTargets 列出所有关联 VPS agent 的启用 frp_server 上已启用的 TCP 代理端口，供 netdiag 执行 frps_port 探测（§4.2）。
func (s *Service) ListAgentTCPProxyTargets(_ context.Context) ([]AgentTCPProxyTarget, error) {
	srvs, err := s.app.FindAllRecords(collections.CollectionFRPServers)
	if err != nil {
		return nil, err
	}
	var out []AgentTCPProxyTarget
	for _, srv := range srvs {
		agentID := strings.TrimSpace(srv.GetString("agent"))
		if agentID == "" || !srv.GetBool("enabled") {
			continue
		}
		proxies, pErr := s.listProxyRecords(srv.Id)
		if pErr != nil {
			continue
		}
		for _, p := range proxies {
			if !p.GetBool("enabled") || strings.ToLower(strings.TrimSpace(p.GetString("proxy_type"))) != "tcp" {
				continue
			}
			rport := p.GetInt("remote_port")
			if rport < 1 || rport > 65535 {
				continue
			}
			out = append(out, AgentTCPProxyTarget{
				AgentID:    agentID,
				ServerID:   srv.Id,
				ServerName: srv.GetString("name"),
				ProxyID:    p.Id,
				ProxyName:  p.GetString("name"),
				RemotePort: rport,
			})
		}
	}
	return out, nil
}

// OnAgentFRPSConfigApplied 在 agent 的 frps 配置 Apply/Revert 成功或 frps CA 变化后，
// 自动同步所有关联 frp_servers 的派生字段并热重载运行中的 frpc（§5.2、Q1 #4）。
func (s *Service) OnAgentFRPSConfigApplied(ctx context.Context, agentID string) {
	cleanID := strings.TrimSpace(agentID)
	if cleanID == "" {
		return
	}
	prov := s.getAgentProvider()
	if prov == nil {
		return
	}
	spec, err := prov.ResolveLinkedServerConfig(ctx, cleanID)
	if err != nil {
		s.logger.Warn("resolve linked agent frps config failed during hot-sync", "agent_id", cleanID, "error", err)
		return
	}
	srvs, err := s.app.FindAllRecords(collections.CollectionFRPServers, dbx.HashExp{"agent": cleanID})
	if err != nil {
		return
	}
	for _, srv := range srvs {
		unlock := s.lockServer(srv.Id)
		fresh, fErr := s.findServerRecord(srv.Id)
		if fErr != nil {
			unlock()
			continue
		}
		prevAddr := strings.TrimSpace(fresh.GetString("server_addr"))
		prevIPs := decodeStringSlice(fresh, "resolved_ips")
		tr := decodeTransportSpec(fresh)
		tlsOn := true
		tr.TLS.Enable = &tlsOn
		tr.TLS.ServerName = spec.FRPSServerName

		addrChanged := !strings.EqualFold(prevAddr, spec.ServerAddr)
		cols := map[string]any{
			"server_addr":              spec.ServerAddr,
			"server_port":              spec.ServerPort,
			"auth_method":              "token",
			"auth_secret":              spec.AuthSecretID,
			"tls_trusted_ca":           spec.FRPSCACertPEM,
			"tls_insecure_skip_verify": false,
			"transport":                mustJSON(tr),
		}
		if addrChanged {
			cols["resolved_ips"] = "[]"
			cols["resolved_at"] = ""
		}
		if uErr := updateServerColsTx(s.app, fresh.Id, cols); uErr != nil {
			s.logger.Warn("sync linked frp_server from agent failed", "server_id", fresh.Id, "agent_id", cleanID, "error", uErr)
			unlock()
			continue
		}
		enabled := fresh.GetBool("enabled")
		unlock()

		if enabled && addrChanged {
			s.clearLastTargetIP(fresh.Id)
			_ = s.refreshSingleServerByID(ctx, fresh.Id, prevIPs)
		}
		if enabled && s.engine.IsRunning(fresh.Id) {
			// RequestReload 重新加载配置并通过 CommonConfigHash 自动重启至新端口/token/CA。
			s.engine.RequestReload(fresh.Id)
		} else if enabled && s.engine.IsSupervised(fresh.Id) {
			// 退避等待期间下发新配置时立即重置退避并唤醒监管协程重试。
			s.engine.WakeSupervisor(fresh.Id)
		} else if enabled && fresh.GetBool("auto_start") && fresh.GetString("status") == string(frpengine.ServerStateError) {
			if startErr := s.engine.StartSupervised(fresh.Id); startErr != nil {
				s.logger.Warn("start supervised frpc after agent sync failed", "server_id", fresh.Id, "error", startErr)
			}
		}
	}
}

// Engine 返回底层 PocketBase 无关的 frpengine 实例（仅供测试与只读观测）。
