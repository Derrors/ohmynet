package tunnel

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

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

// CheckAgentReferences 列出所有在期望配置、已发布（applied）配置或在途手动发布 Plan 中关联了指定 agentID 的 frp_servers，供 agent 删除前强制检查（返回 409）。
func (s *Service) CheckAgentReferences(_ context.Context, agentID string) ([]string, error) {
	cleanID := strings.TrimSpace(agentID)
	if cleanID == "" {
		return nil, nil
	}
	for {
		genBefore, activePlan := s.agentPublishingState(cleanID)
		if activePlan != "" {
			return []string{fmt.Sprintf("frp_publish_plan:%s.agent(%s)", activePlan, cleanID)}, nil
		}
		recs, err := s.app.FindAllRecords(collections.CollectionFRPServers)
		if err != nil {
			return nil, err
		}
		refs := make([]string, 0)
		for _, r := range recs {
			desiredMatch := strings.TrimSpace(r.GetString("agent")) == cleanID
			ap, decErr := decodeAppliedServer(r)
			if decErr != nil {
				return nil, decErr
			}
			appliedMatch := ap != nil && ap.Agent == cleanID
			if desiredMatch || appliedMatch {
				refs = append(refs, fmt.Sprintf("frp_server:%s (%s)", r.GetString("name"), r.Id))
			}
		}
		if len(refs) > 0 {
			return refs, nil
		}
		genAfter, activePlanAfter := s.agentPublishingState(cleanID)
		if activePlanAfter != "" {
			return []string{fmt.Sprintf("frp_publish_plan:%s.agent(%s)", activePlanAfter, cleanID)}, nil
		}
		if genAfter == genBefore {
			return refs, nil
		}
	}
}

// ListServerStatuses 只读返回所有 FrpServer 的当前状态、脱敏后的 last_error 与最近一次状态变化时间。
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
		ap, decErr := decodeAppliedServer(srv)
		if decErr != nil {
			return nil, decErr
		}
		if ap == nil {
			continue
		}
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
			Name:              ap.Name,
			Enabled:           ap.Enabled,
			State:             state,
			LastError:         lastErr,
			LastStateChangeAt: changedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// ListAgentTCPProxyTargets 列出所有已发布且关联 VPS agent 的启用 frp_server 上已发布启用的 TCP 代理端口，供 netdiag 执行 frps_port 探测。
func (s *Service) ListAgentTCPProxyTargets(_ context.Context) ([]AgentTCPProxyTarget, error) {
	srvs, err := s.app.FindAllRecords(collections.CollectionFRPServers)
	if err != nil {
		return nil, err
	}
	var out []AgentTCPProxyTarget
	for _, srv := range srvs {
		ap, decErr := decodeAppliedServer(srv)
		if decErr != nil {
			return nil, decErr
		}
		if ap == nil || ap.Agent == "" || !ap.Enabled {
			continue
		}
		proxies, pErr := s.listProxyRecords(srv.Id)
		if pErr != nil {
			continue
		}
		for _, p := range proxies {
			pp, pDecErr := decodeAppliedProxy(p)
			if pDecErr != nil {
				return nil, pDecErr
			}
			if pp == nil || !pp.Enabled || pp.ProxyType != "tcp" {
				continue
			}
			if pp.RemotePort < 1 || pp.RemotePort > 65535 {
				continue
			}
			out = append(out, AgentTCPProxyTarget{
				AgentID:    ap.Agent,
				ServerID:   srv.Id,
				ServerName: ap.Name,
				ProxyID:    p.Id,
				ProxyName:  pp.Name,
				RemotePort: pp.RemotePort,
			})
		}
	}
	return out, nil
}

// OnAgentFRPSConfigApplied 在 agent 的 frps 配置 Apply/Revert 成功或 frps CA 变化后，
// 自动同步所有关联 frp_servers 的派生字段（同时更新期望列与已发布 applied 中对应的派生字段），
// 仅热重载派生变更而不顺带发布其他手动待发布修改。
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
	// 若当前存在在途手动发布（含可能已暂时物理删除后又将回滚重建的关联服务器），
	// 先登记待补同步，待手动发布释放后再重放一次同步，确保不丢失任何 Agent 配置更新。
	s.recordDeferredAgentSyncIfManualPublishActive(cleanID)

	srvs, err := s.app.FindAllRecords(collections.CollectionFRPServers)
	if err != nil {
		return
	}
	for _, srv := range srvs {
		desiredLinked := strings.TrimSpace(srv.GetString("agent")) == cleanID
		appliedPrev, prevErr := decodeAppliedServer(srv)
		if prevErr != nil {
			s.logger.Error("skip agent hot-sync on server with corrupt applied JSON", "server_id", srv.Id, "error", prevErr)
			continue
		}
		appliedLinked := appliedPrev != nil && appliedPrev.Agent == cleanID
		if !desiredLinked && !appliedLinked {
			continue
		}

		unlock := s.lockServer(srv.Id)
		if s.deferAgentSyncIfServerPublishing(srv.Id, cleanID) {
			unlock()
			continue
		}
		fresh, fErr := s.findServerRecord(srv.Id)
		if fErr != nil {
			unlock()
			continue
		}
		desiredLinked = strings.TrimSpace(fresh.GetString("agent")) == cleanID
		curApplied, curErr := decodeAppliedServer(fresh)
		if curErr != nil {
			unlock()
			s.logger.Error("skip agent hot-sync on server with corrupt applied JSON", "server_id", srv.Id, "error", curErr)
			continue
		}
		appliedLinked = curApplied != nil && curApplied.Agent == cleanID
		if !desiredLinked && !appliedLinked {
			unlock()
			continue
		}

		cols := make(map[string]any)
		if desiredLinked {
			tr := decodeTransportSpec(fresh)
			tlsOn := true
			tr.TLS.Enable = &tlsOn
			tr.TLS.ServerName = spec.FRPSServerName
			cols["server_addr"] = spec.ServerAddr
			cols["server_port"] = spec.ServerPort
			cols["auth_method"] = "token"
			cols["auth_secret"] = spec.AuthSecretID
			cols["tls_trusted_ca"] = spec.FRPSCACertPEM
			cols["tls_insecure_skip_verify"] = false
			cols["transport"] = mustJSON(tr)
		}

		prevIPs := decodeStringSlice(fresh, "resolved_ips")
		addrChanged := false
		appliedEnabled := false
		appliedAutoStart := false
		if appliedLinked {
			addrChanged = !strings.EqualFold(strings.TrimSpace(curApplied.ServerAddr), spec.ServerAddr)
			updatedApplied := *curApplied
			tlsOn := true
			updatedApplied.ServerAddr = spec.ServerAddr
			updatedApplied.ServerPort = spec.ServerPort
			updatedApplied.AuthMethod = "token"
			updatedApplied.AuthSecret = spec.AuthSecretID
			updatedApplied.TLSTrustedCA = spec.FRPSCACertPEM
			updatedApplied.TLSInsecureSkipVerify = false
			updatedApplied.Transport.TLS.Enable = &tlsOn
			updatedApplied.Transport.TLS.ServerName = spec.FRPSServerName
			updatedApplied = normalizeAppliedServer(updatedApplied)
			encodedApplied, encErr := encodeAppliedJSON(updatedApplied)
			if encErr != nil {
				s.logger.Warn("encode synced frp_server applied config failed", "server_id", fresh.Id, "agent_id", cleanID, "error", encErr)
				unlock()
				continue
			}
			cols["applied"] = encodedApplied
			if addrChanged {
				cols["resolved_ips"] = "[]"
				cols["resolved_at"] = ""
			}
			appliedEnabled = updatedApplied.Enabled
			appliedAutoStart = updatedApplied.AutoStart
		}

		if len(cols) == 0 {
			unlock()
			continue
		}
		if uErr := updateServerColsTx(s.app, fresh.Id, cols); uErr != nil {
			s.logger.Warn("sync linked frp_server from agent failed", "server_id", fresh.Id, "agent_id", cleanID, "error", uErr)
			unlock()
			continue
		}
		curStatus := fresh.GetString("status")
		unlock()

		if !appliedLinked || !appliedEnabled {
			continue
		}
		if addrChanged {
			s.clearLastTargetIP(fresh.Id)
			_ = s.refreshSingleServerByID(ctx, fresh.Id, prevIPs)
		}
		if s.engine.IsRunning(fresh.Id) {
			// RequestReload 按 applied 重新加载并通过 CommonConfigHash 自动重启至新端口/token/CA，不触碰未发布的手动修改。
			s.engine.RequestReload(fresh.Id)
		} else if s.engine.IsSupervised(fresh.Id) {
			s.engine.WakeSupervisor(fresh.Id)
		} else if appliedAutoStart && curStatus == string(frpengine.ServerStateError) {
			if startErr := s.engine.StartSupervised(fresh.Id); startErr != nil {
				s.logger.Warn("start supervised frpc after agent sync failed", "server_id", fresh.Id, "error", startErr)
			}
		}
	}
}

// Engine 返回底层 PocketBase 无关的 frpengine 实例（仅供测试与只读观测）。
