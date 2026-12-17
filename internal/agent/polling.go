package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/tlsutil"
	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/dbx"
)

// Start 校验必需依赖后启动每分钟状态巡检与每 10 分钟地址解析/TUN 排除同步循环（§5.3）。
func (s *Service) Start(ctx context.Context) error {
	if err := s.ValidateRequiredDeps(); err != nil {
		return err
	}
	s.reconcileOrphanTUNExcludeOwners(ctx)

	s.schedRunner.Start(ctx, "agent.polling", s.logger, func(runCtx context.Context) {
		pollTicker := time.NewTicker(s.pollInterval)
		resolveTicker := time.NewTicker(s.resolveInterval)
		defer pollTicker.Stop()
		defer resolveTicker.Stop()

		// 启动后先执行一次异步巡检与地址解析。
		s.PollAllAgents(runCtx)
		s.RefreshAllAgentDNS(runCtx)

		for {
			select {
			case <-runCtx.Done():
				return
			case <-pollTicker.C:
				s.PollAllAgents(runCtx)
			case <-resolveTicker.C:
				s.RefreshAllAgentDNS(runCtx)
			}
		}
	})
	return nil
}

// Stop 优雅停止后台巡检循环。
func (s *Service) Stop() {
	s.schedRunner.Stop()
}

// OnMihomoInstanceChanged 在 mihomo 实例新建或 manage_config 变更时补齐/清理 agent:<id> TUN 排除条目（D7）。
func (s *Service) OnMihomoInstanceChanged(ctx context.Context) {
	s.reconcileOrphanTUNExcludeOwners(ctx)
	recs, err := s.app.FindAllRecords(collections.CollectionAgents)
	if err != nil {
		return
	}
	for _, rec := range recs {
		if !rec.GetBool("enabled") {
			continue
		}
		ips := decodeStringSlice(rec, "resolved_ips")
		if len(ips) == 0 {
			_ = s.RefreshAgentDNS(ctx, rec.Id)
			continue
		}
		s.syncAgentTUNExclude(ctx, rec.Id, rec.GetString("name"), rec.GetString("url"), true, ips)
	}
}

func (s *Service) PollAllAgents(ctx context.Context) {
	recs, err := s.app.FindAllRecords(collections.CollectionAgents)
	if err != nil {
		return
	}
	for _, rec := range recs {
		if ctx.Err() != nil {
			return
		}
		if !rec.GetBool("enabled") {
			continue
		}
		_, _ = s.PollAgent(ctx, rec.Id)
	}
}

// PollAgent 拉取单个 agent 的 /v1/info 与 /v1/frps/status，区分 online/offline/fingerprint_mismatch/auth_failed，
// 并在 frps CA 证书变更时自动更新、写审计并联动热重载关联 frpc（Q1 #4）。
func (s *Service) PollAgent(ctx context.Context, agentID string) (*AgentDTO, error) {
	unlock := s.lockAgent(agentID)
	defer unlock()

	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	info, err := s.getInfoWithRecoveryLocked(ctx, rec)
	if err != nil {
		s.handleAgentCallFailure(ctx, rec, err)
		if fresh, fErr := s.findAgentRecord(agentID); fErr == nil {
			dto := s.recordToAgentDTO(fresh)
			return &dto, err
		}
		return nil, err
	}

	frpsStatus, stErr := s.getFRPSStatusWithRecoveryLocked(ctx, rec)

	cols := map[string]any{
		"status":                      StatusOnline,
		"last_error":                  "",
		"last_seen":                   s.now().UTC().Format(time.RFC3339),
		"version":                     info.Version,
		"frp_version":                 info.FRPVersion,
		"capabilities":                mustJSON(info.Capabilities),
		"public_ips":                  mustJSON(info.PublicIPs),
		"allow_private_probe_targets": info.AllowPrivateProbeTargets,
		"self_addr_configured":        info.SelfAddrConfigured,
		"in_container":                info.InContainer,
	}
	if stErr == nil && frpsStatus != nil {
		cols["last_frps_status"] = mustJSON(frpsStatus)
	}

	// Q1 #4：检测 agent 的 frps CA 证书变化。
	caChanged := false
	newCA := strings.TrimSpace(info.FRPSCACertPEM)
	oldCA := strings.TrimSpace(rec.GetString("frps_ca_cert_pem"))
	if newCA != "" {
		if valErr := tlsutil.ValidatePublicCertificatePEM(newCA); valErr != nil {
			s.logger.Warn("agent returned invalid frps_ca_cert_pem; ignoring", "agent_id", agentID, "error", valErr)
		} else if newCA != oldCA {
			cols["frps_ca_cert_pem"] = newCA
			if oldCA != "" {
				caChanged = true
				cols["frps_ca_changed_at"] = s.now().UTC().Format(time.RFC3339)
			}
		}
	}

	if err := s.updateAgentRuntimeCols(agentID, cols); err != nil {
		return nil, err
	}

	if caChanged {
		s.logger.Warn("agent frps CA certificate changed; updating linked frp servers", "agent_id", agentID, "name", rec.GetString("name"))
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  SystemActorAgent,
			Action: "agent.frps_ca_changed",
			Target: agentID,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"name": rec.GetString("name"),
			},
		})
		s.notifyFRPSConfigApplied(ctx, agentID)
	}

	fresh, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, err
	}
	dto := s.recordToAgentDTO(fresh)
	return &dto, nil
}

// RefreshAllAgentDNS 每 10 分钟重新解析所有启用 agent 的地址并更新 TUN 排除（§5.3、D7）。
func (s *Service) RefreshAllAgentDNS(ctx context.Context) {
	recs, err := s.app.FindAllRecords(collections.CollectionAgents)
	if err != nil {
		return
	}
	for _, rec := range recs {
		if ctx.Err() != nil {
			return
		}
		if !rec.GetBool("enabled") {
			continue
		}
		_ = s.RefreshAgentDNS(ctx, rec.Id)
	}
	s.reconcileOrphanTUNExcludeOwners(ctx)
}

// RefreshAgentDNS 解析单个 agent 的主机地址（netx 拒绝 fake-ip）并同步 agent:<id> TUN 排除条目（D7）。
func (s *Service) RefreshAgentDNS(ctx context.Context, agentID string) error {
	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return err
	}
	if !rec.GetBool("enabled") {
		return nil
	}
	_, host, err := ValidateAgentURL(rec.GetString("url"))
	if err != nil {
		return err
	}

	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var addrs []netip.Addr
	if s.resolveHostFn != nil {
		addrs, err = s.resolveHostFn(rctx, host)
	} else {
		addrs, err = s.netMgr.ResolveHost(rctx, host, netx.FamilyAny, 5*time.Second)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.logger.Warn("agent host resolution failed", "agent_id", agentID, "host", host, "error", err)
		return err
	}

	ipStrs := make([]string, 0, len(addrs))
	for _, a := range addrs {
		ip := a.Unmap()
		if netx.IsFakeIP(ip) {
			return fmt.Errorf("%w: agent host %s resolved to fake-ip %s", netx.ErrDNSFakeIPHijack, host, ip)
		}
		ipStrs = append(ipStrs, ip.String())
	}
	sort.Strings(ipStrs)

	unlock := s.lockAgent(agentID)
	defer unlock()
	fresh, err := s.findAgentRecord(agentID)
	if err != nil || !fresh.GetBool("enabled") {
		return nil
	}
	_ = s.updateAgentRuntimeCols(agentID, map[string]any{
		"resolved_ips": mustJSON(ipStrs),
		"resolved_at":  s.now().UTC().Format(time.RFC3339),
	})
	s.syncAgentTUNExclude(ctx, agentID, fresh.GetString("name"), fresh.GetString("url"), true, ipStrs)
	return nil
}

// ResolveLinkedServerConfig 实现供 tunnel 模块读取的关联配置接口（design §9、Q1 #3、§7 #8）：
// 始终读取「已成功 Apply 到 agent」的 applied_config 与 applied_auth_token，
// 确保尚未 Apply 或 Apply 失败的期望配置绝不会提前切入关联的 frp_server。

// ListProbeAgents 返回可用于 netdiag 入站探测的已启用 agent 摘要列表。
func (s *Service) ListProbeAgents(_ context.Context) ([]ProbeAgentSummary, error) {
	recs, err := s.app.FindAllRecords(collections.CollectionAgents)
	if err != nil {
		return nil, err
	}
	out := make([]ProbeAgentSummary, 0, len(recs))
	for _, r := range recs {
		if !r.GetBool("enabled") {
			continue
		}
		var pub agentproto.PublicIPInfo
		_ = json.Unmarshal([]byte(r.GetString("public_ips")), &pub)
		out = append(out, ProbeAgentSummary{
			ID:                       r.Id,
			Name:                     r.GetString("name"),
			Status:                   r.GetString("status"),
			AllowPrivateProbeTargets: r.GetBool("allow_private_probe_targets"),
			PublicIPs:                pub,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ProbeTargets 通过指定 agent 执行入站可达性探测（供 netdiag 模块调用，§4.2）。
func (s *Service) ProbeTargets(ctx context.Context, agentID string, targets []agentproto.ProbeTarget) (*agentproto.ProbeResponse, error) {
	unlock := s.lockAgent(agentID)
	defer unlock()

	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, err
	}
	tok, err := s.resolveActiveTokenWithRecoveryLocked(ctx, rec)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Probe(ctx, rec.GetString("url"), rec.GetString("spki_sha256"), tok, agentproto.ProbeRequest{
		Targets: targets,
	})
	if err != nil {
		s.handleAgentCallFailure(ctx, rec, err)
		return nil, err
	}
	return resp, nil
}

// resolveActiveTokenWithRecoveryLocked 实现 Q4 #3 挂起待确认 token 的自动恢复逻辑：
// 若存在 pending_token，先用 pending_token 尝试调 POST /v1/token/confirm：
// - 确认成功 -> 切换为正式 token，删除旧 token；
// - agent 返回 ErrPendingTokenInvalid（超时/已失效）-> 丢弃 pending_token，继续用旧 token；
// - 网络暂时不可达 -> 保留 pending_token 以便下次继续重试，返回错误。

func (s *Service) syncAgentTUNExclude(ctx context.Context, agentID, name, rawURL string, enabled bool, ips []string) {
	if s.mihomoManaged == nil {
		return
	}
	owner := "agent:" + agentID
	var desired []managedspec.OwnerEntrySpec
	if enabled {
		for _, ipStr := range ips {
			addr, err := netip.ParseAddr(ipStr)
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if addr.IsLoopback() || netx.IsFakeIP(addr) {
				continue
			}
			cidr := addr.String() + "/32"
			if addr.Is6() {
				cidr = addr.String() + "/128"
			}
			desired = append(desired, managedspec.OwnerEntrySpec{
				Kind:  managedspec.KindRouteExclude,
				Value: cidr,
				Note:  fmt.Sprintf("VPS agent %s (%s)", name, rawURL),
			})
		}
	}
	if _, err := s.mihomoManaged.OwnerSync(ctx, SystemActorAgent, owner, desired); err != nil {
		s.logger.Warn("sync agent TUN exclude entries failed", "agent_id", agentID, "error", err)
	}
}

func (s *Service) reconcileOrphanTUNExcludeOwners(ctx context.Context) {
	if s.mihomoManaged == nil {
		return
	}
	owners, err := s.mihomoManaged.ListOwnersByPrefix(ctx, "agent:")
	if err != nil {
		return
	}
	for _, owner := range owners {
		agentID := strings.TrimPrefix(owner, "agent:")
		if agentID == "" {
			continue
		}
		unlock := s.lockAgent(agentID)
		rec, rErr := s.app.FindRecordById(collections.CollectionAgents, agentID)
		alive := rErr == nil && rec != nil && rec.GetBool("enabled")
		if !alive {
			_, _ = s.mihomoManaged.OwnerSync(ctx, SystemActorAgent, owner, nil)
		}
		unlock()
	}
}

func (s *Service) updateAgentRuntimeCols(agentID string, cols map[string]any) error {
	if strings.TrimSpace(agentID) == "" || len(cols) == 0 {
		return nil
	}
	sets := make([]string, 0, len(cols)+1)
	params := dbx.Params{
		"id":  agentID,
		"upd": s.now().UTC().Format("2006-01-02 15:04:05.000Z"),
	}
	for k, v := range cols {
		sets = append(sets, fmt.Sprintf("[[%s]] = {:%s}", k, k))
		params[k] = v
	}
	sets = append(sets, "[[updated]] = {:upd}")
	q := fmt.Sprintf("UPDATE {{%s}} SET %s WHERE [[id]] = {:id}", collections.CollectionAgents, strings.Join(sets, ", "))
	_, err := s.app.DB().NewQuery(q).Bind(params).Execute()
	return err
}
