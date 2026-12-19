package proxy

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/mihomo"
)

// ConsoleGetProxies 获取经过字段白名单裁剪的策略组、节点列表与完整映射。
func (s *Service) ConsoleGetProxies(ctx context.Context, instanceID string) (*ConsoleProxiesResponse, error) {
	inst, err := s.requireConsoleInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	rawProxies, err := s.runtimeConsole.GetProxies(ctx, inst.ID)
	if err != nil {
		return nil, err
	}

	// 合并 proxy-providers 归属信息（返回所属 provider，不因 provider 端点不可用而中断主列表）。
	nodeProvider := make(map[string]string)
	if rawProviders, pErr := s.runtimeConsole.GetProxyProviders(ctx, inst.ID); pErr == nil {
		provNames := make([]string, 0, len(rawProviders))
		for k := range rawProviders {
			provNames = append(provNames, k)
		}
		sort.Strings(provNames)
		for _, pk := range provNames {
			pr := rawProviders[pk]
			pName := pr.Name
			if pName == "" {
				pName = pk
			}
			for _, node := range pr.Proxies {
				if node.Name != "" {
					if _, exists := nodeProvider[node.Name]; !exists {
						nodeProvider[node.Name] = pName
					}
				}
			}
		}
	}

	// 优先按 proxy_groups 表中用户编排顺序排列策略组，其余按字母序（GLOBAL 置底）。
	dbGroupOrder := make(map[string]int)
	if grps, gErr := s.listGroupRecords(inst.ID); gErr == nil {
		for idx, g := range grps {
			dbGroupOrder[g.GetString("name")] = idx + 1
		}
	}

	sanitized := make(map[string]ConsoleProxyItem, len(rawProxies))
	groups := make([]ConsoleProxyItem, 0)
	nodes := make([]ConsoleProxyItem, 0)
	for name, item := range rawProxies {
		sp := sanitizeConsoleProxyItem(item)
		if sp.Name == "" {
			sp.Name = name
		}
		if sp.Provider == "" {
			if pn, ok := nodeProvider[sp.Name]; ok {
				sp.Provider = pn
			}
		}
		sanitized[sp.Name] = sp
		if isConsoleGroupType(sp.Type, len(sp.All) > 0) {
			groups = append(groups, sp)
		} else {
			nodes = append(nodes, sp)
		}
	}

	sort.Slice(groups, func(i, j int) bool {
		if groups[i].Name == "GLOBAL" && groups[j].Name != "GLOBAL" {
			return false
		}
		if groups[j].Name == "GLOBAL" && groups[i].Name != "GLOBAL" {
			return true
		}
		oi, hasI := dbGroupOrder[groups[i].Name]
		oj, hasJ := dbGroupOrder[groups[j].Name]
		if hasI && hasJ && oi != oj {
			return oi < oj
		}
		if hasI != hasJ {
			return hasI
		}
		return groups[i].Name < groups[j].Name
	})
	sort.Slice(nodes, func(i, j int) bool {
		return nodes[i].Name < nodes[j].Name
	})

	effURL := ""
	if instSettings, sErr := s.getInstanceSettings(s.app, inst.ID); sErr == nil {
		effURL = instSettings.SpeedtestURL
	}
	if effURL == "" {
		effURL = mihomo.DefaultSpeedtestURL
	}
	return &ConsoleProxiesResponse{
		InstanceID:            inst.ID,
		EffectiveSpeedtestURL: effURL,
		Groups:                groups,
		Nodes:                 nodes,
		Proxies:               sanitized,
	}, nil
}

// ConsoleSelectProxy 切换 Selector 策略组的当前节点。
// 严格校验实时 GET /proxies 结果中该组类型为 Selector 且 member 属于其成员，成功时写审计。
func (s *Service) ConsoleSelectProxy(ctx context.Context, actor, ip, instanceID, group, member string) (*ConsoleSelectResult, error) {
	inst, err := s.requireConsoleInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if err := s.checkConsoleWriteRateLimit(actor); err != nil {
		return nil, err
	}
	if err := validateConsoleSegment(group); err != nil {
		return nil, fmt.Errorf("%w: group: %v", ErrInvalidInput, err)
	}
	member = strings.TrimSpace(member)
	if member == "" || len(member) > ConsoleSegmentMaxLen {
		return nil, fmt.Errorf("%w: member name is required and must be <= %d bytes", ErrInvalidInput, ConsoleSegmentMaxLen)
	}

	liveProxies, err := s.runtimeConsole.GetProxies(ctx, inst.ID)
	if err != nil {
		return nil, err
	}
	liveGroup, ok := liveProxies[group]
	if !ok {
		return nil, fmt.Errorf("%w: proxy group %q not found on controller", ErrNotFound, group)
	}
	if !strings.EqualFold(strings.TrimSpace(liveGroup.Type), "Selector") {
		return nil, fmt.Errorf("%w: proxy %q has type %q, only Selector groups can be switched", ErrInvalidInput, group, liveGroup.Type)
	}
	if !slices.Contains(liveGroup.All, member) {
		return nil, fmt.Errorf("%w: %q is not a member of Selector group %q", ErrInvalidInput, member, group)
	}

	oldVal := liveGroup.Now
	if err := s.runtimeConsole.SelectProxy(ctx, inst.ID, group, member); err != nil {
		return nil, err
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.console.select",
		Target: inst.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":   inst.ID,
			"instance_name": inst.Name,
			"group":         group,
			"old":           oldVal,
			"new":           member,
		},
		IP: ip,
	})
	return &ConsoleSelectResult{
		Group: group,
		Old:   oldVal,
		Now:   member,
	}, nil
}

// ConsoleDelayProxy 执行单节点测速。不写审计，只记 debug 日志。
func (s *Service) ConsoleDelayProxy(ctx context.Context, actor, instanceID, name, reqURL string, timeoutMS int) (*ConsoleDelayProxyResult, error) {
	inst, err := s.requireConsoleInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if err := validateConsoleSegment(name); err != nil {
		return nil, fmt.Errorf("%w: proxy name: %v", ErrInvalidInput, err)
	}
	cleanTimeout, err := validateConsoleDelayTimeout(timeoutMS)
	if err != nil {
		return nil, err
	}
	testURL, err := s.resolveSpeedtestURL(inst, "", reqURL)
	if err != nil {
		return nil, err
	}

	release, err := s.acquireDelaySlot(actor, inst.ID, "")
	if err != nil {
		return nil, err
	}
	defer release()

	displayURL := RedactPublicOrURLWithKey(s.redactKey, testURL)
	delay, err := s.runtimeConsole.DelayProxy(ctx, inst.ID, name, testURL, cleanTimeout)
	if err != nil {
		if s.logger != nil {
			s.logger.Debug("console proxy delay failed",
				"instance_id", inst.ID,
				"actor", actor,
				"proxy", name,
				"url", displayURL,
				"timeout_ms", cleanTimeout,
				"error", err,
			)
		}
		return nil, err
	}

	if s.logger != nil {
		s.logger.Debug("console proxy delay completed",
			"instance_id", inst.ID,
			"actor", actor,
			"proxy", name,
			"url", displayURL,
			"timeout_ms", cleanTimeout,
			"delay_ms", delay,
		)
	}
	return &ConsoleDelayProxyResult{
		Name:      name,
		Delay:     delay,
		URL:       displayURL,
		TimeoutMS: cleanTimeout,
	}, nil
}

// ConsoleDelayGroup 执行整组测速。同一组正在测速时拒绝重复发起；不写审计，只记 debug 日志。
func (s *Service) ConsoleDelayGroup(ctx context.Context, actor, instanceID, group, reqURL string, timeoutMS int) (*ConsoleDelayGroupResult, error) {
	inst, err := s.requireConsoleInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if err := validateConsoleSegment(group); err != nil {
		return nil, fmt.Errorf("%w: group name: %v", ErrInvalidInput, err)
	}
	cleanTimeout, err := validateConsoleDelayTimeout(timeoutMS)
	if err != nil {
		return nil, err
	}
	testURL, err := s.resolveSpeedtestURL(inst, group, reqURL)
	if err != nil {
		return nil, err
	}

	release, err := s.acquireDelaySlot(actor, inst.ID, group)
	if err != nil {
		return nil, err
	}
	defer release()

	displayURL := RedactPublicOrURLWithKey(s.redactKey, testURL)
	delays, err := s.runtimeConsole.DelayGroup(ctx, inst.ID, group, testURL, cleanTimeout)
	if err != nil {
		if s.logger != nil {
			s.logger.Debug("console group delay failed",
				"instance_id", inst.ID,
				"actor", actor,
				"group", group,
				"url", displayURL,
				"timeout_ms", cleanTimeout,
				"error", err,
			)
		}
		return nil, err
	}
	if delays == nil {
		delays = map[string]int{}
	}

	if s.logger != nil {
		s.logger.Debug("console group delay completed",
			"instance_id", inst.ID,
			"actor", actor,
			"group", group,
			"url", displayURL,
			"timeout_ms", cleanTimeout,
			"tested_count", len(delays),
		)
	}
	return &ConsoleDelayGroupResult{
		Group:     group,
		Delays:    delays,
		URL:       displayURL,
		TimeoutMS: cleanTimeout,
	}, nil
}

// ConsoleGetProviders 获取经过字段白名单裁剪的 proxy-provider 列表。
func (s *Service) ConsoleGetProviders(ctx context.Context, instanceID string) ([]ConsoleProviderItem, error) {
	inst, err := s.requireConsoleInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	raw, err := s.runtimeConsole.GetProxyProviders(ctx, inst.ID)
	if err != nil {
		return nil, err
	}
	out := make([]ConsoleProviderItem, 0, len(raw))
	for k, pr := range raw {
		sp := sanitizeConsoleProviderItem(pr)
		if sp.Name == "" {
			sp.Name = k
		}
		out = append(out, sp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// ConsoleRefreshProvider 刷新 HTTP 类型的 proxy-provider。
// File 类型由 ohmynet 管理，禁止通过控制台刷新。
func (s *Service) ConsoleRefreshProvider(ctx context.Context, actor, ip, instanceID, name string) (*ConsoleProviderRefreshResult, error) {
	inst, err := s.requireConsoleInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if err := s.checkConsoleWriteRateLimit(actor); err != nil {
		return nil, err
	}
	if err := validateConsoleSegment(name); err != nil {
		return nil, fmt.Errorf("%w: provider name: %v", ErrInvalidInput, err)
	}

	providers, err := s.runtimeConsole.GetProxyProviders(ctx, inst.ID)
	if err != nil {
		return nil, err
	}
	pr, ok := providers[name]
	if !ok {
		return nil, fmt.Errorf("%w: proxy provider %q not found on controller", ErrNotFound, name)
	}
	if !strings.EqualFold(strings.TrimSpace(pr.VehicleType), "HTTP") {
		return nil, fmt.Errorf("%w: provider %q has vehicleType %q; only HTTP providers can be refreshed from console", ErrInvalidInput, name, pr.VehicleType)
	}

	oldCount := pr.Count
	oldUpdated := pr.UpdatedAt
	if err := s.runtimeConsole.UpdateProxyProvider(ctx, inst.ID, name); err != nil {
		return nil, err
	}

	newCount := oldCount
	newUpdated := oldUpdated
	if refreshed, rErr := s.runtimeConsole.GetProxyProviders(ctx, inst.ID); rErr == nil {
		if after, ok := refreshed[name]; ok {
			newCount = after.Count
			newUpdated = after.UpdatedAt
		}
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.console.provider_refresh",
		Target: inst.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":    inst.ID,
			"instance_name":  inst.Name,
			"provider":       name,
			"old_count":      oldCount,
			"new_count":      newCount,
			"old_updated_at": oldUpdated,
			"new_updated_at": newUpdated,
		},
		IP: ip,
	})
	return &ConsoleProviderRefreshResult{
		Name:         name,
		OldCount:     oldCount,
		NewCount:     newCount,
		OldUpdatedAt: oldUpdated,
		UpdatedAt:    newUpdated,
	}, nil
}

// ConsoleHealthCheckProvider 触发 proxy-provider 健康检查。
func (s *Service) ConsoleHealthCheckProvider(ctx context.Context, actor, ip, instanceID, name string) error {
	inst, err := s.requireConsoleInstance(ctx, instanceID)
	if err != nil {
		return err
	}
	if err := s.checkConsoleWriteRateLimit(actor); err != nil {
		return err
	}
	if err := validateConsoleSegment(name); err != nil {
		return fmt.Errorf("%w: provider name: %v", ErrInvalidInput, err)
	}

	providers, err := s.runtimeConsole.GetProxyProviders(ctx, inst.ID)
	if err != nil {
		return err
	}
	pr, ok := providers[name]
	if !ok {
		return fmt.Errorf("%w: proxy provider %q not found on controller", ErrNotFound, name)
	}
	if err := s.runtimeConsole.HealthCheckProxyProvider(ctx, inst.ID, name); err != nil {
		return err
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.console.provider_healthcheck",
		Target: inst.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":   inst.ID,
			"instance_name": inst.Name,
			"provider":      name,
			"vehicle_type":  pr.VehicleType,
			"count":         pr.Count,
		},
		IP: ip,
	})
	return nil
}

// ConsoleGetConnections 获取控制台活动连接快照（优先复用 Hub 5s 内快照，否则 10s 缓存+singleflight HTTP 回退）。
func (s *Service) ConsoleGetConnections(ctx context.Context, instanceID string) (*ConsoleConnectionsSnapshot, error) {
	inst, err := s.requireConsoleInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	snap, err := s.runtimeConsole.GetConnectionsSnapshot(ctx, inst.ID)
	if err != nil {
		return nil, err
	}
	out := sanitizeConsoleConnectionsSnapshot(snap)
	if out.InstanceID == "" {
		out.InstanceID = inst.ID
	}
	return out, nil
}

// ConsoleCloseConnection 关闭单条活动连接。
// 先核对连接 ID 存在于当前快照（允许 10s 过期），审计 old 字段记录 host、rule 与 chains。
func (s *Service) ConsoleCloseConnection(ctx context.Context, actor, ip, instanceID, connID string) error {
	inst, err := s.requireConsoleInstance(ctx, instanceID)
	if err != nil {
		return err
	}
	if err := s.checkConsoleWriteRateLimit(actor); err != nil {
		return err
	}
	if err := validateConsoleSegment(connID); err != nil {
		return fmt.Errorf("%w: connection id: %v", ErrInvalidInput, err)
	}

	snap, err := s.runtimeConsole.GetConnectionsForDeleteCheck(ctx, inst.ID)
	if err != nil {
		return err
	}
	var target *ConsoleConnectionItem
	if snap != nil {
		for i := range snap.Connections {
			if snap.Connections[i].ID == connID {
				target = &snap.Connections[i]
				break
			}
		}
	}
	if target == nil {
		return fmt.Errorf("%w: connection %q not found in active connections snapshot", ErrNotFound, connID)
	}

	if err := s.runtimeConsole.DeleteConnection(ctx, inst.ID, connID); err != nil {
		return err
	}
	s.runtimeConsole.InvalidateConnectionsCache(inst.ID)

	host := strings.TrimSpace(target.Metadata.Host)
	if host == "" {
		host = strings.TrimSpace(target.Metadata.SniffHost)
	}
	if host == "" {
		host = strings.TrimSpace(target.Metadata.DestinationIP)
	}
	chains := append([]string(nil), target.Chains...)
	if chains == nil {
		chains = []string{}
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.console.connection_close",
		Target: inst.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":   inst.ID,
			"instance_name": inst.Name,
			"connection_id": connID,
			"old": map[string]any{
				"host":         host,
				"rule":         target.Rule,
				"rule_payload": target.RulePayload,
				"chains":       chains,
			},
			"new": "closed",
		},
		IP: ip,
	})
	return nil
}

// ConsoleCloseAllConnections 关闭全部活动连接。必须显式传入 confirm=true。
func (s *Service) ConsoleCloseAllConnections(ctx context.Context, actor, ip, instanceID string, confirm bool) (int, error) {
	inst, err := s.requireConsoleInstance(ctx, instanceID)
	if err != nil {
		return 0, err
	}
	if err := s.checkConsoleWriteRateLimit(actor); err != nil {
		return 0, err
	}
	if !confirm {
		return 0, fmt.Errorf("%w: confirm=true is required to close all connections", ErrInvalidInput)
	}

	oldCount := 0
	if snap, sErr := s.runtimeConsole.GetConnectionsForDeleteCheck(ctx, inst.ID); sErr == nil && snap != nil {
		oldCount = len(snap.Connections)
	}
	if err := s.runtimeConsole.DeleteAllConnections(ctx, inst.ID); err != nil {
		return 0, err
	}
	s.runtimeConsole.InvalidateConnectionsCache(inst.ID)

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.console.connections_close_all",
		Target: inst.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":   inst.ID,
			"instance_name": inst.Name,
			"old_count":     oldCount,
			"new":           "all_closed",
		},
		IP: ip,
	})
	return oldCount, nil
}
