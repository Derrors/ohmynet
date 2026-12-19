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

// SetAgentProvider 在服务装配完成后注入 agent 模块的只读配置提供方（docs/design.md §9）。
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

// applyAgentDerivedInput 在 frp_server 关联 VPS agent 时，从 agent 模块派生只读连接字段。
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

type agentReloadTask struct {
	serverID         string
	addrChanged      bool
	prevIPs          []string
	appliedAutoStart bool
	curStatus        string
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

	reloadTasks := make(map[string]agentReloadTask)

	// 按 agentID 串行化配置解析与写库（锁序：agentSyncLock < serverLock < publishMu），
	// 确保在锁内读取最新 Agent 配置，并结合 publishGen 双检杜绝并发 OpDelete+回滚漏重放。
	unlockAgent := s.lockAgentSync(cleanID)
	for attempt := 0; attempt < 8; attempt++ {
		spec, err := prov.ResolveLinkedServerConfig(ctx, cleanID)
		if err != nil {
			s.logger.Warn("resolve linked agent frps config failed during hot-sync", "agent_id", cleanID, "error", err)
			break
		}
		genBefore, _ := s.recordDeferredAgentSyncAndCheckGen(cleanID)
		if hook := s.getBeforeAgentSyncScanHook(); hook != nil {
			hook(cleanID)
		}

		srvs, err := s.app.FindAllRecords(collections.CollectionFRPServers)
		if err != nil {
			break
		}
		for _, srv := range srvs {
			task, needReload := s.syncSingleServerFromAgent(srv, cleanID, spec)
			if !needReload {
				continue
			}
			prevTask, exists := reloadTasks[task.serverID]
			if !exists {
				reloadTasks[task.serverID] = task
			} else {
				prevTask.addrChanged = prevTask.addrChanged || task.addrChanged
				prevTask.appliedAutoStart = task.appliedAutoStart
				prevTask.curStatus = task.curStatus
				reloadTasks[task.serverID] = prevTask
			}
		}

		// 遍历写库后复检在途发布与代次：
		//   - 若存在在途手动发布，已登记 pendingAgentSync，等待 releaseManualPublish 补重放；
		//   - 若无在途手动发布但代次前进（说明扫描期间发生了完整的 OpDelete+回滚），立即重扫补同步。
		genAfter, activeAfter := s.recordDeferredAgentSyncAndCheckGen(cleanID)
		if activeAfter || genAfter == genBefore {
			break
		}
	}
	unlockAgent()

	s.executeAgentReloadTasks(ctx, reloadTasks)
}

func (s *Service) syncSingleServerFromAgent(srv *core.Record, cleanID string, spec *AgentLinkedServerSpec) (agentReloadTask, bool) {
	desiredLinked := strings.TrimSpace(srv.GetString("agent")) == cleanID
	appliedPrev, prevErr := decodeAppliedServer(srv)
	if prevErr != nil {
		s.logger.Error("skip agent hot-sync on server with corrupt applied JSON", "server_id", srv.Id, "error", prevErr)
		return agentReloadTask{}, false
	}
	appliedLinked := appliedPrev != nil && appliedPrev.Agent == cleanID
	if !desiredLinked && !appliedLinked {
		return agentReloadTask{}, false
	}

	unlock := s.lockServer(srv.Id)
	defer unlock()

	if s.deferAgentSyncIfServerPublishing(srv.Id, cleanID) {
		return agentReloadTask{}, false
	}
	fresh, fErr := s.findServerRecord(srv.Id)
	if fErr != nil {
		return agentReloadTask{}, false
	}
	desiredLinked = strings.TrimSpace(fresh.GetString("agent")) == cleanID
	curApplied, curErr := decodeAppliedServer(fresh)
	if curErr != nil {
		s.logger.Error("skip agent hot-sync on server with corrupt applied JSON", "server_id", srv.Id, "error", curErr)
		return agentReloadTask{}, false
	}
	appliedLinked = curApplied != nil && curApplied.Agent == cleanID
	if !desiredLinked && !appliedLinked {
		return agentReloadTask{}, false
	}

	const maxServerTLSTrustedCABytes = 65536
	if len(spec.FRPSCACertPEM) > maxServerTLSTrustedCABytes {
		s.logger.Warn("agent frps CA cert exceeds frp_servers.tls_trusted_ca 64 KiB limit; skipping hot-sync",
			"server_id", fresh.Id, "agent_id", cleanID, "bytes", len(spec.FRPSCACertPEM))
		return agentReloadTask{}, false
	}

	prevIPs := decodeStringSlice(fresh, "resolved_ips")
	cols, addrChanged, appliedEnabled, appliedAutoStart, ok := s.buildAgentSyncedServerCols(
		fresh, cleanID, spec, desiredLinked, appliedLinked, curApplied,
	)
	if !ok || len(cols) == 0 {
		return agentReloadTask{}, false
	}
	if uErr := updateServerColsTx(s.app, fresh.Id, cols); uErr != nil {
		s.logger.Warn("sync linked frp_server from agent failed", "server_id", fresh.Id, "agent_id", cleanID, "error", uErr)
		return agentReloadTask{}, false
	}
	if !appliedLinked || !appliedEnabled {
		return agentReloadTask{}, false
	}
	return agentReloadTask{
		serverID:         fresh.Id,
		addrChanged:      addrChanged,
		prevIPs:          prevIPs,
		appliedAutoStart: appliedAutoStart,
		curStatus:        fresh.GetString("status"),
	}, true
}

func (s *Service) buildAgentSyncedServerCols(
	fresh *core.Record,
	cleanID string,
	spec *AgentLinkedServerSpec,
	desiredLinked, appliedLinked bool,
	curApplied *AppliedServerConfig,
) (cols map[string]any, addrChanged, appliedEnabled, appliedAutoStart, ok bool) {
	cols = make(map[string]any)
	if desiredLinked {
		tr := decodeTransportSpec(fresh)
		tlsOn := true
		tr.TLS.Enable = &tlsOn
		tr.TLS.ServerName = spec.FRPSServerName
		syncedDesired := desiredServerConfigFromRecord(fresh)
		syncedDesired.ServerAddr = spec.ServerAddr
		syncedDesired.ServerPort = spec.ServerPort
		syncedDesired.AuthMethod = "token"
		syncedDesired.AuthSecret = spec.AuthSecretID
		syncedDesired.TLSTrustedCA = spec.FRPSCACertPEM
		syncedDesired.TLSInsecureSkipVerify = false
		syncedDesired.Transport = tr
		if _, encErr := encodeAppliedJSON(normalizeAppliedServer(syncedDesired)); encErr != nil {
			s.logger.Warn("synced desired frp_server config exceeds applied JSON limit; skipping hot-sync",
				"server_id", fresh.Id, "agent_id", cleanID, "error", encErr)
			return nil, false, false, false, false
		}
		cols["server_addr"] = spec.ServerAddr
		cols["server_port"] = spec.ServerPort
		cols["auth_method"] = "token"
		cols["auth_secret"] = spec.AuthSecretID
		cols["tls_trusted_ca"] = spec.FRPSCACertPEM
		cols["tls_insecure_skip_verify"] = false
		cols["transport"] = mustJSON(tr)
	}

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
			return nil, false, false, false, false
		}
		cols["applied"] = encodedApplied
		if addrChanged {
			cols["resolved_ips"] = "[]"
			cols["resolved_at"] = ""
		}
		appliedEnabled = updatedApplied.Enabled
		appliedAutoStart = updatedApplied.AutoStart
	}

	return cols, addrChanged, appliedEnabled, appliedAutoStart, true
}

func (s *Service) executeAgentReloadTasks(ctx context.Context, reloadTasks map[string]agentReloadTask) {
	for _, task := range reloadTasks {
		if task.addrChanged {
			s.clearLastTargetIP(task.serverID)
			_ = s.refreshSingleServerByID(ctx, task.serverID, task.prevIPs)
		}
		if s.engine.IsRunning(task.serverID) {
			// RequestReload 按 applied 重新加载并通过 CommonConfigHash 自动重启至新端口/token/CA，不触碰未发布的手动修改。
			s.engine.RequestReload(task.serverID)
		} else if s.engine.IsSupervised(task.serverID) {
			s.engine.WakeSupervisor(task.serverID)
		} else if task.appliedAutoStart && task.curStatus == string(frpengine.ServerStateError) {
			if startErr := s.engine.StartSupervised(task.serverID); startErr != nil {
				s.logger.Warn("start supervised frpc after agent sync failed", "server_id", task.serverID, "error", startErr)
			}
		}
	}
}

// Engine 返回底层 PocketBase 无关的 frpengine 实例（仅供测试与只读观测）。
