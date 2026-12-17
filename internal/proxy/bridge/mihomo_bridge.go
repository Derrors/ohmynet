// Package bridge 负责将 mihomo 托管配置与运行时控制台能力适配为 internal/proxy 所需接口，
// 并将 proxy.Service 适配为 internal/mihomo/managed 所需的反向回调接口，使组合根仅保留构造与注入。
package bridge

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	mihomoruntime "github.com/Derrors/ohmynet/internal/mihomo/runtime"
	"github.com/Derrors/ohmynet/internal/proxy"
)

// NewMihomoConfigBridge 构造将 managed.Service 适配为 proxy.MihomoConfigBridge 的桥接实例。
func NewMihomoConfigBridge(svc *managed.Service) proxy.MihomoConfigBridge {
	return &mihomoConfigBridge{svc: svc}
}

type mihomoConfigBridge struct {
	svc *managed.Service
}

func (a *mihomoConfigBridge) ReadConfigAndProviders(ctx context.Context, instanceID string) ([]byte, string, map[string][]byte, map[string]string, error) {
	cfg, cfgSHA, provs, provSHAs, err := a.svc.ReadConfigAndProviders(ctx, instanceID)
	if err != nil {
		return nil, "", nil, nil, translateManagedError(err)
	}
	return cfg, cfgSHA, provs, provSHAs, nil
}

func (a *mihomoConfigBridge) ReadConfigAndProviderSHAs(ctx context.Context, instanceID string) (string, map[string]string, error) {
	cfgSHA, provSHAs, err := a.svc.ReadConfigAndProviderSHAs(ctx, instanceID)
	if err != nil {
		return "", nil, translateManagedError(err)
	}
	return cfgSHA, provSHAs, nil
}

func (a *mihomoConfigBridge) ReplaceTopLevelSections(raw []byte, desiredSections map[string]string, sectionPresent map[string]bool) ([]byte, string, error) {
	res, err := managed.ReplaceTopLevelSections(raw, desiredSections, sectionPresent)
	if err != nil {
		return nil, "", translateManagedError(err)
	}
	return res.NewBytes, res.AfterSHA256, nil
}

func (a *mihomoConfigBridge) ExtractTopLevelSections(raw []byte, keys []string) (map[string]string, map[string]bool, error) {
	sections, present, err := managed.ExtractTopLevelSections(raw, keys)
	if err != nil {
		return nil, nil, translateManagedError(err)
	}
	return sections, present, nil
}

func (a *mihomoConfigBridge) ExecuteProxyFull(ctx context.Context, actor, ip string, spec proxy.ConfigApplySpec) (*reconcile.Result, error) {
	mode := spec.Mode
	if mode == "" {
		mode = managed.ChangeKindProxyFull
	}
	res, err := a.svc.ExecuteProxyFull(ctx, actor, ip, managed.ProxyFullApplySpec{
		PlanID:                 spec.PlanID,
		InstanceID:             spec.InstanceID,
		Mode:                   mode,
		ExpectedConfigSHA256:   spec.ExpectedConfigSHA256,
		ExpectedProviderSHA256: spec.ExpectedProviderSHA256,
		NewConfigBytes:         spec.NewConfigBytes,
		DesiredProviderFiles:   spec.DesiredProviderFiles,
		ExpectedProviderCounts: spec.ExpectedProviderCounts,
		ExpectedRuleCount:      spec.ExpectedRuleCount,
		SnapshotNote:           spec.SnapshotNote,
		AuditAction:            spec.AuditAction,
		AuditDetail:            spec.AuditDetail,
	})
	if err != nil {
		return res, translateManagedError(err)
	}
	return res, nil
}

func (a *mihomoConfigBridge) ListSnapshots(ctx context.Context, instanceID string) ([]proxy.ConfigSnapshotSummary, error) {
	items, err := a.svc.ListSnapshots(ctx, instanceID)
	if err != nil {
		return nil, translateManagedError(err)
	}
	out := make([]proxy.ConfigSnapshotSummary, 0, len(items))
	for _, it := range items {
		out = append(out, proxy.ConfigSnapshotSummary{
			ID:          it.ID,
			Target:      it.Target,
			ContentHash: it.ContentHash,
			Encrypted:   it.Encrypted,
			Parent:      it.Parent,
			CreatedBy:   it.CreatedBy,
			AppliedAt:   it.AppliedAt,
			Note:        it.Note,
			Created:     it.Created,
		})
	}
	return out, nil
}

func (a *mihomoConfigBridge) ReadSnapshotBundle(ctx context.Context, instanceID, snapshotID string) (*proxy.ConfigSnapshotBundle, *proxy.ConfigSnapshotSummary, error) {
	bundle, meta, err := a.svc.ReadSnapshotBundle(ctx, instanceID, snapshotID)
	if err != nil {
		return nil, nil, translateManagedError(err)
	}
	var outBundle *proxy.ConfigSnapshotBundle
	if bundle != nil {
		outBundle = &proxy.ConfigSnapshotBundle{
			Version:       bundle.Version,
			ConfigYAML:    bundle.ConfigYAML,
			ProviderFiles: bundle.ProviderFiles,
		}
	}
	var outMeta *proxy.ConfigSnapshotSummary
	if meta != nil {
		outMeta = &proxy.ConfigSnapshotSummary{
			ID:          meta.ID,
			Target:      meta.Target,
			ContentHash: meta.ContentHash,
			Encrypted:   meta.Encrypted,
			Parent:      meta.Parent,
			CreatedBy:   meta.CreatedBy,
			AppliedAt:   meta.AppliedAt,
			Note:        meta.Note,
			Created:     meta.Created,
		}
	}
	return outBundle, outMeta, nil
}

func (a *mihomoConfigBridge) ListEnabledDirectRules(ctx context.Context, instanceID string) ([]proxy.ManagedDirectRule, error) {
	entries, err := a.svc.ListEnabledDirectRules(ctx, instanceID)
	if err != nil {
		return nil, translateManagedError(err)
	}
	out := make([]proxy.ManagedDirectRule, 0, len(entries))
	for _, e := range entries {
		out = append(out, proxy.ManagedDirectRule{
			Value:   e.Value,
			OwnedBy: e.OwnedBy,
		})
	}
	return out, nil
}

func (a *mihomoConfigBridge) ListUnknownProviderFiles(ctx context.Context, instanceID string, desiredFiles map[string]bool) ([]string, error) {
	items, err := a.svc.ListUnknownProviderFiles(ctx, instanceID, desiredFiles)
	if err != nil {
		return nil, translateManagedError(err)
	}
	return items, nil
}

func translateManagedError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, managed.ErrConfigModifiedExternally):
		return fmt.Errorf("%w: %v", proxy.ErrExternalModification, err)
	case errors.Is(err, managed.ErrManageConfigDisabled):
		return fmt.Errorf("%w: %v", proxy.ErrManageConfigRequired, err)
	case errors.Is(err, managed.ErrVerifyFailed):
		return fmt.Errorf("%w: %v", proxy.ErrVerifyFailed, err)
	case errors.Is(err, managed.ErrNotFound):
		return fmt.Errorf("%w: %v", proxy.ErrNotFound, err)
	case errors.Is(err, managed.ErrConflict):
		return fmt.Errorf("%w: %v", proxy.ErrConflict, err)
	case errors.Is(err, managed.ErrInvalidInput), errors.Is(err, managed.ErrUnsupportedYAML):
		return fmt.Errorf("%w: %v", proxy.ErrInvalidInput, err)
	default:
		return err
	}
}

// NewManagedFullModeProxyBridge 构造将 proxy.Service 适配为 managed.FullModeProxyBridge 的桥接实例，
// 支持 full 接管模式下的托管直连规则同步与自动应用。
func NewManagedFullModeProxyBridge(svc *proxy.Service) managed.FullModeProxyBridge {
	return &managedFullModeProxyBridge{svc: svc}
}

type managedFullModeProxyBridge struct {
	svc *proxy.Service
}

func (a *managedFullModeProxyBridge) OnManagedDirectRulesChanged(ctx context.Context, actor, instanceID, owner string, autoApplyOwned bool) (*managed.FullModeOwnerSyncResult, error) {
	planID, hasChanges, autoApplied, skipped, skipReason, planErr, applyErr, warnCodes :=
		a.svc.OnManagedDirectRulesChanged(ctx, actor, instanceID, owner, autoApplyOwned)
	return &managed.FullModeOwnerSyncResult{
		PlanID:              planID,
		HasChanges:          hasChanges,
		AutoApplied:         autoApplied,
		AutoApplySkipped:    skipped,
		AutoApplySkipReason: skipReason,
		PlanError:           planErr,
		ApplyError:          applyErr,
		WarningCodes:        warnCodes,
	}, nil
}

// NewManagedProxyStateBridge 构造将 proxy.Service 适配为 managed.ProxyStateBridge 的桥接实例，
// 供 mihomo 托管配置模块读写实例的代理接管模式与已部署状态。
func NewManagedProxyStateBridge(svc *proxy.Service) managed.ProxyStateBridge {
	return &managedProxyStateBridge{svc: svc}
}

type managedProxyStateBridge struct {
	svc *proxy.Service
}

func (a *managedProxyStateBridge) GetProxyState(ctx context.Context, instanceID string) (managed.ProxyInstanceState, error) {
	if a.svc == nil {
		return managed.ProxyInstanceState{}, fmt.Errorf("%w: proxy service is nil", managed.ErrDependencyMissing)
	}
	st, err := a.svc.GetProxyInstanceState(ctx, instanceID)
	if err != nil {
		return managed.ProxyInstanceState{}, err
	}
	counts := make(map[string]int, len(st.LastApplyState.ProviderNodeCounts))
	for k, v := range st.LastApplyState.ProviderNodeCounts {
		counts[k] = v
	}
	return managed.ProxyInstanceState{
		ProxyMode:       st.ProxyMode,
		LastApplySHA256: st.LastApplySHA256,
		LastApplyState: managed.ProxyApplyState{
			ManagedProviderFiles: append([]string(nil), st.LastApplyState.ManagedProviderFiles...),
			ProviderNodeCounts:   counts,
			DeployedRef:          st.LastApplyState.DeployedRef,
			DeployedAt:           st.LastApplyState.DeployedAt,
		},
	}, nil
}

func (a *managedProxyStateBridge) AdvanceProxyApplySHA(ctx context.Context, instanceID, expectedBeforeSHA, afterSHA string) error {
	if a.svc == nil {
		return fmt.Errorf("%w: proxy service is nil", managed.ErrDependencyMissing)
	}
	return a.svc.AdvanceProxyApplySHA(ctx, instanceID, expectedBeforeSHA, afterSHA)
}

func (a *managedProxyStateBridge) SaveProxyFullApplyState(ctx context.Context, instanceID, afterSHA string, nextState *managed.ProxyApplyState) error {
	if a.svc == nil {
		return fmt.Errorf("%w: proxy service is nil", managed.ErrDependencyMissing)
	}
	var converted *proxy.ProxyApplyState
	if nextState != nil {
		counts := make(map[string]int, len(nextState.ProviderNodeCounts))
		for k, v := range nextState.ProviderNodeCounts {
			counts[k] = v
		}
		converted = &proxy.ProxyApplyState{
			ManagedProviderFiles: append([]string(nil), nextState.ManagedProviderFiles...),
			ProviderNodeCounts:   counts,
			DeployedRef:          nextState.DeployedRef,
			DeployedAt:           nextState.DeployedAt,
		}
	}
	return a.svc.SaveProxyFullApplyState(ctx, instanceID, afterSHA, converted)
}

func (a *managedProxyStateBridge) RecordApplyWarnings(ctx context.Context, instanceID string, warnings []reconcile.StepWarning, baseline managed.ApplyWarningsBaseline) error {
	if a.svc == nil {
		return fmt.Errorf("%w: proxy service is nil", managed.ErrDependencyMissing)
	}
	return a.svc.RecordApplyWarnings(ctx, instanceID, warnings, proxy.ApplyWarningsBaseline{
		CheckPaths:      baseline.CheckPaths,
		ConfigPath:      baseline.ConfigPath,
		ReloadPath:      baseline.ReloadPath,
		RequireFullMode: baseline.RequireFullMode,
	})
}

// NewRuntimeConsoleBridge 构造将 mihomo 运行时客户端、LogHub 与 Hub 适配为 proxy.RuntimeConsoleBridge 的桥接实例。
func NewRuntimeConsoleBridge(mihomoSvc *mihomo.Service, client *mihomoruntime.Client, logHub *mihomoruntime.LogHub, logger *slog.Logger) proxy.RuntimeConsoleBridge {
	return &runtimeConsoleBridge{
		mihomoSvc: mihomoSvc,
		client:    client,
		logHub:    logHub,
		logger:    logger,
	}
}

type runtimeConsoleBridge struct {
	mihomoSvc *mihomo.Service
	client    *mihomoruntime.Client
	logHub    *mihomoruntime.LogHub
	logger    *slog.Logger
}

func (a *runtimeConsoleBridge) resolveConfig(ctx context.Context, instanceID string) (*mihomo.ConnectionConfig, error) {
	if a.mihomoSvc == nil || a.client == nil {
		return nil, proxy.ErrConsoleUnavailable
	}
	cfg, err := a.mihomoSvc.ResolveConnectionConfig(ctx, instanceID)
	if err != nil {
		if errors.Is(err, mihomo.ErrNotFound) {
			return nil, proxy.ErrNotFound
		}
		if a.logger != nil {
			a.logger.Warn("resolve mihomo controller config failed", "instance_id", instanceID, "error", err)
		}
		return nil, fmt.Errorf("%w: failed to resolve mihomo controller configuration", proxy.ErrUpstream)
	}
	if cfg == nil || !cfg.Enabled {
		return nil, fmt.Errorf("%w: mihomo instance is disabled", proxy.ErrConflict)
	}
	return cfg, nil
}

// translateRuntimeError 将运行时客户端或 Hub 错误映射为不含 controller 地址的固定对外错误文案，
// 原始诊断详情仅记录至服务端 slog。
func (a *runtimeConsoleBridge) translateRuntimeError(op, instanceID string, err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, mihomoruntime.ErrInvalidParam),
		errors.Is(err, mihomoruntime.ErrEndpointForbidden),
		errors.Is(err, mihomo.ErrInvalidInput):
		return fmt.Errorf("%w: %v", proxy.ErrInvalidInput, err)
	case errors.Is(err, mihomo.ErrNotFound):
		return fmt.Errorf("%w: mihomo instance not found", proxy.ErrNotFound)
	case errors.Is(err, mihomoruntime.ErrUpstreamStatus):
		if a.logger != nil {
			a.logger.Warn("mihomo runtime upstream error", "op", op, "instance_id", instanceID, "error", err)
		}
		// 对外响应仅保留 HTTP 状态码与经 core/redact 脱敏后的上游消息，
		// 传输层错误/超时等无状态码分支返回固定文案，绝不透传原始错误细节。
		var upErr *mihomoruntime.UpstreamStatusError
		if errors.As(err, &upErr) && upErr.StatusCode > 0 {
			if upErr.Message != "" {
				return fmt.Errorf("%w: HTTP %d: %s", proxy.ErrUpstream, upErr.StatusCode, upErr.Message)
			}
			return fmt.Errorf("%w: HTTP %d", proxy.ErrUpstream, upErr.StatusCode)
		}
		return fmt.Errorf("%w: mihomo controller request failed", proxy.ErrUpstream)
	default:
		if a.logger != nil {
			a.logger.Warn("mihomo runtime console request failed", "op", op, "instance_id", instanceID, "error", err)
		}
		return fmt.Errorf("%w: mihomo controller request failed", proxy.ErrUpstream)
	}
}

func convertRuntimeProxyItem(in mihomoruntime.ProxyItem) proxy.ConsoleProxyItem {
	var all []string
	if len(in.All) > 0 {
		all = append([]string(nil), in.All...)
	}
	return proxy.ConsoleProxyItem{
		Name:     in.Name,
		Type:     in.Type,
		Now:      in.Now,
		All:      all,
		Delay:    in.Delay,
		Alive:    in.Alive,
		UDP:      in.UDP,
		Provider: in.Provider,
	}
}

func convertMihomoConnectionsSnapshot(snap *mihomo.Snapshot) *proxy.ConsoleConnectionsSnapshot {
	if snap == nil {
		return &proxy.ConsoleConnectionsSnapshot{Connections: []proxy.ConsoleConnectionItem{}}
	}
	out := &proxy.ConsoleConnectionsSnapshot{
		InstanceID:  snap.InstanceID,
		CapturedAt:  snap.ReceivedAt.UTC().Format(time.RFC3339),
		Connections: []proxy.ConsoleConnectionItem{},
	}
	if snap.Data == nil {
		return out
	}
	out.DownloadTotal = snap.Data.DownloadTotal
	out.UploadTotal = snap.Data.UploadTotal
	out.Memory = snap.Data.Memory
	out.Connections = make([]proxy.ConsoleConnectionItem, 0, len(snap.Data.Connections))
	for _, c := range snap.Data.Connections {
		chains := append([]string(nil), c.Chains...)
		if chains == nil {
			chains = []string{}
		}
		out.Connections = append(out.Connections, proxy.ConsoleConnectionItem{
			ID: c.ID,
			Metadata: proxy.ConsoleConnectionMetadata{
				Network:         c.Metadata.Network,
				Type:            c.Metadata.Type,
				SourceIP:        c.Metadata.SourceIP,
				SourcePort:      c.Metadata.SourcePort,
				DestinationIP:   c.Metadata.DestinationIP,
				DestinationPort: c.Metadata.DestinationPort,
				Host:            c.Metadata.Host,
				SniffHost:       c.Metadata.SniffHost,
				DNSMode:         c.Metadata.DNSMode,
				Process:         c.Metadata.Process,
				InboundName:     c.Metadata.InboundName,
			},
			Upload:      c.Upload,
			Download:    c.Download,
			Start:       c.Start,
			Chains:      chains,
			Rule:        c.Rule,
			RulePayload: c.RulePayload,
		})
	}
	return out
}

func (a *runtimeConsoleBridge) GetProxies(ctx context.Context, instanceID string) (map[string]proxy.ConsoleProxyItem, error) {
	cfg, err := a.resolveConfig(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	raw, err := a.client.GetProxies(ctx, cfg.ControllerURL, cfg.Secret)
	if err != nil {
		return nil, a.translateRuntimeError("get_proxies", instanceID, err)
	}
	out := make(map[string]proxy.ConsoleProxyItem, len(raw))
	for k, v := range raw {
		out[k] = convertRuntimeProxyItem(v)
	}
	return out, nil
}

func (a *runtimeConsoleBridge) GetProxy(ctx context.Context, instanceID, name string) (*proxy.ConsoleProxyItem, error) {
	cfg, err := a.resolveConfig(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	item, err := a.client.GetProxy(ctx, cfg.ControllerURL, cfg.Secret, name)
	if err != nil {
		return nil, a.translateRuntimeError("get_proxy", instanceID, err)
	}
	out := convertRuntimeProxyItem(*item)
	return &out, nil
}

func (a *runtimeConsoleBridge) SelectProxy(ctx context.Context, instanceID, group, member string) error {
	cfg, err := a.resolveConfig(ctx, instanceID)
	if err != nil {
		return err
	}
	return a.translateRuntimeError("select_proxy", instanceID, a.client.SelectProxy(ctx, cfg.ControllerURL, cfg.Secret, group, member))
}

func (a *runtimeConsoleBridge) DelayProxy(ctx context.Context, instanceID, name, testURL string, timeoutMS int) (int, error) {
	cfg, err := a.resolveConfig(ctx, instanceID)
	if err != nil {
		return 0, err
	}
	res, err := a.client.DelayProxy(ctx, cfg.ControllerURL, cfg.Secret, name, testURL, timeoutMS)
	if err != nil {
		return 0, a.translateRuntimeError("delay_proxy", instanceID, err)
	}
	return res.Delay, nil
}

func (a *runtimeConsoleBridge) DelayGroup(ctx context.Context, instanceID, group, testURL string, timeoutMS int) (map[string]int, error) {
	cfg, err := a.resolveConfig(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	res, err := a.client.DelayGroup(ctx, cfg.ControllerURL, cfg.Secret, group, testURL, timeoutMS)
	if err != nil {
		return nil, a.translateRuntimeError("delay_group", instanceID, err)
	}
	return res, nil
}

func (a *runtimeConsoleBridge) GetProxyProviders(ctx context.Context, instanceID string) (map[string]proxy.ConsoleProviderItem, error) {
	cfg, err := a.resolveConfig(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	raw, err := a.client.GetProxyProviders(ctx, cfg.ControllerURL, cfg.Secret)
	if err != nil {
		return nil, a.translateRuntimeError("get_providers", instanceID, err)
	}
	out := make(map[string]proxy.ConsoleProviderItem, len(raw))
	for k, v := range raw {
		nodes := make([]proxy.ConsoleProxyItem, 0, len(v.Proxies))
		for _, p := range v.Proxies {
			nodes = append(nodes, convertRuntimeProxyItem(p))
		}
		out[k] = proxy.ConsoleProviderItem{
			Name:        v.Name,
			VehicleType: v.VehicleType,
			UpdatedAt:   v.UpdatedAt,
			Count:       v.Count,
			Proxies:     nodes,
		}
	}
	return out, nil
}

func (a *runtimeConsoleBridge) UpdateProxyProvider(ctx context.Context, instanceID, name string) error {
	cfg, err := a.resolveConfig(ctx, instanceID)
	if err != nil {
		return err
	}
	return a.translateRuntimeError("update_provider", instanceID, a.client.UpdateProxyProvider(ctx, cfg.ControllerURL, cfg.Secret, name))
}

func (a *runtimeConsoleBridge) HealthCheckProxyProvider(ctx context.Context, instanceID, name string) error {
	cfg, err := a.resolveConfig(ctx, instanceID)
	if err != nil {
		return err
	}
	return a.translateRuntimeError("healthcheck_provider", instanceID, a.client.HealthCheckProxyProvider(ctx, cfg.ControllerURL, cfg.Secret, name))
}

func (a *runtimeConsoleBridge) GetConnectionsSnapshot(ctx context.Context, instanceID string) (*proxy.ConsoleConnectionsSnapshot, error) {
	if a.mihomoSvc == nil || a.mihomoSvc.Hub() == nil {
		return nil, proxy.ErrConsoleUnavailable
	}
	snap, err := a.mihomoSvc.Hub().GetConnectionsSnapshot(ctx, instanceID)
	if err != nil {
		return nil, a.translateRuntimeError("get_connections", instanceID, err)
	}
	return convertMihomoConnectionsSnapshot(snap), nil
}

func (a *runtimeConsoleBridge) GetConnectionsForDeleteCheck(ctx context.Context, instanceID string) (*proxy.ConsoleConnectionsSnapshot, error) {
	if a.mihomoSvc == nil || a.mihomoSvc.Hub() == nil {
		return nil, proxy.ErrConsoleUnavailable
	}
	snap, err := a.mihomoSvc.Hub().GetConnectionsForDeleteCheck(ctx, instanceID)
	if err != nil {
		return nil, a.translateRuntimeError("get_connections_delete_check", instanceID, err)
	}
	return convertMihomoConnectionsSnapshot(snap), nil
}

func (a *runtimeConsoleBridge) DeleteConnection(ctx context.Context, instanceID, connID string) error {
	cfg, err := a.resolveConfig(ctx, instanceID)
	if err != nil {
		return err
	}
	return a.translateRuntimeError("delete_connection", instanceID, a.client.DeleteConnection(ctx, cfg.ControllerURL, cfg.Secret, connID))
}

func (a *runtimeConsoleBridge) DeleteAllConnections(ctx context.Context, instanceID string) error {
	cfg, err := a.resolveConfig(ctx, instanceID)
	if err != nil {
		return err
	}
	return a.translateRuntimeError("delete_all_connections", instanceID, a.client.DeleteAllConnections(ctx, cfg.ControllerURL, cfg.Secret))
}

func (a *runtimeConsoleBridge) InvalidateConnectionsCache(instanceID string) {
	if a.mihomoSvc != nil && a.mihomoSvc.Hub() != nil {
		a.mihomoSvc.Hub().InvalidateConnectionsCache(instanceID)
	}
}

func (a *runtimeConsoleBridge) SubscribeLogs(instanceID, level string) ([]proxy.ConsoleLogEntry, proxy.ConsoleLogSubscription, error) {
	if a.logHub == nil {
		return nil, nil, proxy.ErrConsoleUnavailable
	}
	sub, hist, err := a.logHub.Subscribe(instanceID, level)
	if err != nil {
		return nil, nil, a.translateRuntimeError("subscribe_logs", instanceID, err)
	}
	backlog := make([]proxy.ConsoleLogEntry, 0, len(hist))
	for _, h := range hist {
		backlog = append(backlog, proxy.ConsoleLogEntry{
			Seq:     h.Seq,
			Time:    h.Time,
			Type:    h.Type,
			Payload: h.Payload,
		})
	}
	adapter := newConsoleLogSubAdapter(sub)
	return backlog, adapter, nil
}

type logSubSource interface {
	C() <-chan mihomoruntime.LogEntry
	Unsubscribe()
}

type consoleLogSubAdapter struct {
	sub  logSubSource
	ch   chan proxy.ConsoleLogEntry
	quit chan struct{}
	once sync.Once
}

func newConsoleLogSubAdapter(sub logSubSource) *consoleLogSubAdapter {
	adapter := &consoleLogSubAdapter{
		sub:  sub,
		ch:   make(chan proxy.ConsoleLogEntry, 128),
		quit: make(chan struct{}),
	}
	go func() {
		defer close(adapter.ch)
		for {
			select {
			case <-adapter.quit:
				return
			case ent, ok := <-sub.C():
				if !ok {
					return
				}
				select {
				case adapter.ch <- proxy.ConsoleLogEntry{
					Seq:     ent.Seq,
					Time:    ent.Time,
					Type:    ent.Type,
					Payload: ent.Payload,
				}:
				case <-adapter.quit:
					return
				}
			}
		}
	}()
	return adapter
}

func (a *consoleLogSubAdapter) C() <-chan proxy.ConsoleLogEntry {
	return a.ch
}

func (a *consoleLogSubAdapter) Unsubscribe() {
	a.once.Do(func() {
		close(a.quit)
		a.sub.Unsubscribe()
	})
}
