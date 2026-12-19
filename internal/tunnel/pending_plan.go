package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// 差异生成（新增、修改、删除、启停；凭据仅展示密钥 ID，证书与插件私钥均脱敏）
// -----------------------------------------------------------------------------

type fieldDiffBuilder struct {
	diffs []TunnelFieldDiff
}

func (b *fieldDiffBuilder) add(field string, before, after any) {
	if canonicalJSONString(before) != canonicalJSONString(after) {
		b.diffs = append(b.diffs, TunnelFieldDiff{Field: field, Before: before, After: after})
	}
}

func summarizePEMForDiff(pem string) string {
	trimmed := strings.TrimSpace(pem)
	if trimmed == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(trimmed))
	return fmt.Sprintf("PEM(sha256:%s)", hex.EncodeToString(sum[:6]))
}

func diffServerFields(before, after AppliedServerConfig) []TunnelFieldDiff {
	var b fieldDiffBuilder
	b.add("name", before.Name, after.Name)
	b.add("agent", before.Agent, after.Agent)
	b.add("server_addr", before.ServerAddr, after.ServerAddr)
	b.add("server_port", before.ServerPort, after.ServerPort)
	b.add("user", before.User, after.User)
	b.add("auth_method", before.AuthMethod, after.AuthMethod)
	b.add("auth_secret", before.AuthSecret, after.AuthSecret)
	b.add("auth_config", before.AuthConfig, after.AuthConfig)
	b.add("transport", before.Transport, after.Transport)
	b.add("log_config", before.LogConfig, after.LogConfig)
	b.add("metadatas", before.Metadatas, after.Metadatas)
	b.add("tls_client_key", before.TLSClientKey, after.TLSClientKey)
	b.add("tls_client_cert", summarizePEMForDiff(before.TLSClientCert), summarizePEMForDiff(after.TLSClientCert))
	b.add("tls_trusted_ca", summarizePEMForDiff(before.TLSTrustedCA), summarizePEMForDiff(after.TLSTrustedCA))
	b.add("tls_insecure_skip_verify", before.TLSInsecureSkipVerify, after.TLSInsecureSkipVerify)
	b.add("description", before.Description, after.Description)
	b.add("enabled", before.Enabled, after.Enabled)
	b.add("auto_start", before.AutoStart, after.AutoStart)
	return b.diffs
}

func diffProxyFields(before, after AppliedProxyConfig) []TunnelFieldDiff {
	var b fieldDiffBuilder
	b.add("name", before.Name, after.Name)
	b.add("proxy_type", before.ProxyType, after.ProxyType)
	b.add("local_ip", before.LocalIP, after.LocalIP)
	b.add("local_port", before.LocalPort, after.LocalPort)
	b.add("remote_port", before.RemotePort, after.RemotePort)
	b.add("subdomain", before.Subdomain, after.Subdomain)
	b.add("custom_domains", before.CustomDomains, after.CustomDomains)
	b.add("transport", before.Transport, after.Transport)
	b.add("plugin", frpengine.RedactPrivateKeyPEMInMap(before.Plugin), frpengine.RedactPrivateKeyPEMInMap(after.Plugin))
	b.add("secret_key", before.SecretKey, after.SecretKey)
	b.add("http_password", before.HTTPPassword, after.HTTPPassword)
	b.add("plugin_password", before.PluginPassword, after.PluginPassword)
	b.add("plugin_tls_key", before.PluginTLSKey, after.PluginTLSKey)
	b.add("allow_users", before.AllowUsers, after.AllowUsers)
	b.add("health_check", before.HealthCheck, after.HealthCheck)
	b.add("options", before.Options, after.Options)
	b.add("description", before.Description, after.Description)
	b.add("enabled", before.Enabled, after.Enabled)
	return b.diffs
}

func diffVisitorFields(before, after AppliedVisitorConfig) []TunnelFieldDiff {
	var b fieldDiffBuilder
	b.add("name", before.Name, after.Name)
	b.add("visitor_type", before.VisitorType, after.VisitorType)
	b.add("server_name", before.ServerName, after.ServerName)
	b.add("server_user", before.ServerUser, after.ServerUser)
	b.add("secret_key", before.SecretKey, after.SecretKey)
	b.add("bind_addr", before.BindAddr, after.BindAddr)
	b.add("bind_port", before.BindPort, after.BindPort)
	b.add("keep_tunnel_open", before.KeepTunnelOpen, after.KeepTunnelOpen)
	b.add("fallback_to", before.FallbackTo, after.FallbackTo)
	b.add("fallback_timeout_ms", before.FallbackTimeoutMs, after.FallbackTimeoutMs)
	b.add("transport", before.Transport, after.Transport)
	b.add("description", before.Description, after.Description)
	b.add("enabled", before.Enabled, after.Enabled)
	return b.diffs
}

func classifyUpdateAction(fields []TunnelFieldDiff, beforeEnabled, afterEnabled bool) string {
	if len(fields) == 1 && fields[0].Field == "enabled" {
		if afterEnabled && !beforeEnabled {
			return "enable"
		}
		if !afterEnabled && beforeEnabled {
			return "disable"
		}
	}
	return "update"
}

// redactManualServerChangeState 对暴露于 Plan.Changes[].Before/After 中的手动变更状态执行脱敏，
// 确保 proxy.plugin 中的任何 PEM 私钥与 diff 字段一样经过脱敏处理，不原样返回给调用方或写入审计。
func redactManualServerChangeState(st *ManualServerChangeState) *ManualServerChangeState {
	if st == nil {
		return nil
	}
	cp := *st
	if len(st.Proxies) > 0 {
		cp.Proxies = make([]ManualProxySnapshotEntry, len(st.Proxies))
		for i, p := range st.Proxies {
			pc := p
			pc.Config.Plugin = frpengine.RedactPrivateKeyPEMInMap(p.Config.Plugin)
			if p.DesiredConfig != nil {
				dc := *p.DesiredConfig
				dc.Plugin = frpengine.RedactPrivateKeyPEMInMap(dc.Plugin)
				pc.DesiredConfig = &dc
			}
			cp.Proxies[i] = pc
		}
	}
	return &cp
}

// -----------------------------------------------------------------------------
// 期望状态校验与 Plan 预览
// -----------------------------------------------------------------------------

func (s *Service) checkServerDeleteAllowed(ctx context.Context, srvID string, proxies []*core.Record) error {
	for _, p := range proxies {
		if owner := strings.TrimSpace(p.GetString("owned_by")); owner != "" {
			return fmt.Errorf("%w: proxy %q is owned by %q", ErrOwnedByReadOnly, p.GetString("name"), owner)
		}
	}
	s.serverRefCheckersMu.RLock()
	refCheckers := append([]func(ctx context.Context, serverID string) ([]string, error)(nil), s.serverRefCheckers...)
	s.serverRefCheckersMu.RUnlock()
	for _, fn := range refCheckers {
		extRefs, extErr := fn(ctx, srvID)
		if extErr != nil {
			return fmt.Errorf("check external references for frp server %s: %w", srvID, extErr)
		}
		if len(extRefs) > 0 {
			return fmt.Errorf("%w: frp server is still referenced by %s", ErrConflict, strings.Join(extRefs, ", "))
		}
	}
	return nil
}

func (s *Service) validateServerDesiredState(ctx context.Context, dbApp core.App, srv *core.Record, proxies, visitors []*core.Record, planServerSet map[string]bool) error {
	if srv.GetBool("pending_delete") {
		return s.checkServerDeleteAllowed(ctx, srv.Id, proxies)
	}
	if len(planServerSet) == 0 {
		planServerSet = map[string]bool{srv.Id: true}
	}
	desiredSrv := desiredServerConfigFromRecord(srv)
	if _, err := s.validateServerInput(ctx, appliedServerToInput(desiredSrv), desiredSrv.Enabled); err != nil {
		return err
	}
	if err := s.ensureUniqueServerNameForPlan(dbApp, desiredSrv.Name, srv.Id, planServerSet); err != nil {
		return err
	}

	activeVisitorIDs := make(map[string]struct{}, len(visitors))
	for _, v := range visitors {
		if !v.GetBool("pending_delete") {
			activeVisitorIDs[v.Id] = struct{}{}
		}
	}

	// 构造同一服务器发布后的生效代理集合（含 owned 代理与非待删手动代理）用于名称与端口/域名冲突校验。
	effectiveProxies := make([]effectiveProxyEntry, 0, len(proxies))
	seenProxyNames := make(map[string]struct{}, len(proxies))
	for _, p := range proxies {
		owner := strings.TrimSpace(p.GetString("owned_by"))
		if owner != "" {
			cfg := desiredProxyConfigFromRecord(p)
			ap, err := decodeAppliedProxy(p)
			if err != nil {
				return err
			}
			if ap != nil {
				cfg = *ap
			}
			if _, dup := seenProxyNames[cfg.Name]; dup {
				return fmt.Errorf("%w: duplicate proxy name %q on server %s", ErrConflict, cfg.Name, srv.Id)
			}
			seenProxyNames[cfg.Name] = struct{}{}
			effectiveProxies = append(effectiveProxies, effectiveProxyFromApplied(p.Id, srv.Id, owner, cfg))
			continue
		}
		if p.GetBool("pending_delete") {
			continue
		}
		dp := desiredProxyConfigFromRecord(p)
		if _, dup := seenProxyNames[dp.Name]; dup {
			return fmt.Errorf("%w: duplicate proxy name %q on server %s", ErrConflict, dp.Name, srv.Id)
		}
		seenProxyNames[dp.Name] = struct{}{}
		if _, err := s.validateProxyInput(ctx, appliedProxyToInput(dp), dp.Enabled); err != nil {
			return fmt.Errorf("proxy %q: %w", dp.Name, err)
		}
		effectiveProxies = append(effectiveProxies, effectiveProxyFromApplied(p.Id, srv.Id, "", dp))
	}
	for _, ep := range effectiveProxies {
		if ep.OwnedBy != "" {
			continue
		}
		if err := checkProxyConflictsAgainst(ep, effectiveProxies); err != nil {
			return err
		}
	}

	// 构造本次 Plan 发布后的全宿主机生效访问者集合（本 Plan 内服务器用期望状态，其余服务器用已发布 applied 状态且保留其未发布 pending_delete 占用）。
	effectiveVisitors, err := buildEffectiveVisitorsForPlan(dbApp, planServerSet)
	if err != nil {
		return err
	}

	seenVisitorNames := make(map[string]struct{}, len(visitors))
	for _, v := range visitors {
		if v.GetBool("pending_delete") {
			continue
		}
		dv := desiredVisitorConfigFromRecord(v)
		if _, dup := seenVisitorNames[dv.Name]; dup {
			return fmt.Errorf("%w: duplicate visitor name %q on server %s", ErrConflict, dv.Name, srv.Id)
		}
		seenVisitorNames[dv.Name] = struct{}{}
		if dv.FallbackTo != "" {
			if _, ok := activeVisitorIDs[dv.FallbackTo]; !ok || dv.FallbackTo == v.Id {
				return fmt.Errorf("%w: visitor %q fallback_to references unavailable visitor", ErrInvalidInput, dv.Name)
			}
		}
		if _, err := s.validateVisitorInput(ctx, srv.Id, v.Id, appliedVisitorToInput(dv), dv.Enabled); err != nil {
			return fmt.Errorf("visitor %q: %w", dv.Name, err)
		}
		if err := checkVisitorConflictsAgainst(effectiveVisitorFromApplied(v.Id, srv.Id, dv), effectiveVisitors); err != nil {
			return err
		}
	}
	return nil
}

type invalidServerPreviewInfo struct {
	name string
	op   string
	err  error
}

// PreviewPendingChanges 扫描全部（或指定）服务器的待发布手动 frp 变更，校验期望状态并生成待确认 Plan。
//   - 单服务器预览时，校验失败直接返回错误；
//   - 全量预览时，若单台服务器校验失败，在对应 ServerPlanPreview.ValidationError 中报告，其余合法服务器仍可正常预览并生成可执行 Plan。
func (s *Service) PreviewPendingChanges(ctx context.Context, actor, serverID string) (*TunnelPlanPreview, error) {
	if err := s.ensureNoManualPublishActive(); err != nil {
		return nil, err
	}
	scopeID := strings.TrimSpace(serverID)
	srvIDs, err := s.resolvePendingPreviewServerIDs(scopeID)
	if err != nil {
		return nil, err
	}

	planID := "tun_" + core.GenerateDefaultRandomId()
	plan := &reconcile.Plan{
		ID:     planID,
		Source: ModuleName,
	}

	validSet, pendingIDs, err := s.filterPendingPreviewServerIDs(srvIDs, scopeID)
	if err != nil {
		return nil, err
	}

	invalidServers, err := s.convergeValidPreviewServers(ctx, pendingIDs, validSet, scopeID)
	if err != nil {
		return nil, err
	}

	previews, warnings, fingerprints, affectedIDs, err := s.collectPreviewServerPlans(plan, pendingIDs, validSet, invalidServers, scopeID)
	if err != nil {
		return nil, err
	}

	if err := s.ensureNoManualPublishActive(); err != nil {
		return nil, err
	}
	if len(plan.Changes) == 0 {
		return &TunnelPlanPreview{
			PlanID:     planID,
			Noop:       true,
			HasChanges: false,
			Plan:       plan,
			Servers:    previews,
			Warnings:   warnings,
		}, nil
	}

	plan.Warns = warnings
	expiresAt := time.Now().UTC().Add(tunnelPlanTTL)
	scopeKey := scopeID
	if scopeKey == "" {
		scopeKey = "all"
	}
	s.plans.Put(planID, scopeKey, strings.TrimSpace(actor), &pendingTunnelPlan{
		Plan:         plan,
		Fingerprints: fingerprints,
		ServerIDs:    affectedIDs,
		ExpiresAt:    expiresAt,
	})

	return &TunnelPlanPreview{
		PlanID:     planID,
		ExpiresAt:  expiresAt.Format(time.RFC3339),
		Noop:       false,
		HasChanges: true,
		Plan:       plan,
		Servers:    previews,
		Warnings:   warnings,
	}, nil
}

func (s *Service) resolvePendingPreviewServerIDs(scopeID string) ([]string, error) {
	if scopeID != "" {
		if _, err := s.findServerRecord(scopeID); err != nil {
			return nil, err
		}
		return []string{scopeID}, nil
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("id ASC").All(&recs); err != nil {
		return nil, err
	}
	srvIDs := make([]string, 0, len(recs))
	for _, r := range recs {
		srvIDs = append(srvIDs, r.Id)
	}
	return srvIDs, nil
}

// filterPendingPreviewServerIDs 先筛选本次预览真正包含待发布变更的服务器集合。
func (s *Service) filterPendingPreviewServerIDs(srvIDs []string, scopeID string) (map[string]bool, []string, error) {
	validSet := make(map[string]bool, len(srvIDs))
	pendingIDs := make([]string, 0, len(srvIDs))
	for _, sid := range srvIDs {
		cnt, skipped, err := s.countPendingForPreviewServer(sid, scopeID)
		if err != nil {
			return nil, nil, err
		}
		if skipped {
			continue
		}
		if cnt > 0 {
			validSet[sid] = true
			pendingIDs = append(pendingIDs, sid)
		}
	}
	return validSet, pendingIDs, nil
}

func (s *Service) countPendingForPreviewServer(sid, scopeID string) (int, bool, error) {
	unlock := s.lockServer(sid)
	defer unlock()

	srv, err := s.findServerRecord(sid)
	if err != nil {
		if errors.Is(err, ErrNotFound) && scopeID == "" {
			return 0, true, nil
		}
		return 0, false, err
	}
	proxies, err := s.listProxyRecords(sid)
	if err != nil {
		return 0, false, err
	}
	visitors, err := s.listVisitorRecords(sid)
	if err != nil {
		return 0, false, err
	}
	cnt, err := countServerPendingChanges(srv, proxies, visitors)
	return cnt, false, err
}

// convergeValidPreviewServers 迭代收敛合法服务器集合：全量预览中若有服务器校验失败，将其移出 validSet 后重新评估其余服务器
// （被排除的服务器在跨服务器冲突校验中按其已发布 applied 状态参与计算）。
func (s *Service) convergeValidPreviewServers(
	ctx context.Context,
	pendingIDs []string,
	validSet map[string]bool,
	scopeID string,
) (map[string]invalidServerPreviewInfo, error) {
	invalidServers := make(map[string]invalidServerPreviewInfo)
	for {
		removedAny := false
		for _, sid := range pendingIDs {
			if !validSet[sid] {
				continue
			}
			info, notFound, fatalErr := s.validatePreviewServerLocked(ctx, sid, validSet, scopeID)
			if fatalErr != nil {
				return nil, fatalErr
			}
			if notFound {
				delete(validSet, sid)
				removedAny = true
				continue
			}
			if info != nil {
				delete(validSet, sid)
				invalidServers[sid] = *info
				removedAny = true
			}
		}
		if !removedAny {
			break
		}
	}
	return invalidServers, nil
}

func (s *Service) validatePreviewServerLocked(
	ctx context.Context,
	sid string,
	validSet map[string]bool,
	scopeID string,
) (*invalidServerPreviewInfo, bool, error) {
	unlock := s.lockServer(sid)
	defer unlock()

	srv, err := s.findServerRecord(sid)
	if err != nil {
		if errors.Is(err, ErrNotFound) && scopeID == "" {
			return nil, true, nil
		}
		return nil, false, err
	}
	proxies, err := s.listProxyRecords(sid)
	if err != nil {
		return nil, false, err
	}
	visitors, err := s.listVisitorRecords(sid)
	if err != nil {
		return nil, false, err
	}
	vErr := s.validateServerDesiredState(ctx, s.app, srv, proxies, visitors, validSet)
	if vErr == nil {
		return nil, false, nil
	}
	if scopeID != "" || errors.Is(vErr, ErrCorruptAppliedState) {
		return nil, false, vErr
	}
	srvName := srv.GetString("name")
	srvOp := reconcile.OpUpdate
	if srv.GetBool("pending_delete") {
		srvOp = reconcile.OpDelete
	} else if ap, _ := decodeAppliedServer(srv); ap == nil {
		srvOp = reconcile.OpCreate
	}
	return &invalidServerPreviewInfo{name: srvName, op: srvOp, err: vErr}, false, nil
}

func (s *Service) collectPreviewServerPlans(
	plan *reconcile.Plan,
	pendingIDs []string,
	validSet map[string]bool,
	invalidServers map[string]invalidServerPreviewInfo,
	scopeID string,
) ([]ServerPlanPreview, []string, map[string]serverFingerprints, []string, error) {
	previews := make([]ServerPlanPreview, 0)
	fingerprints := make(map[string]serverFingerprints)
	affectedIDs := make([]string, 0)
	var warnings []string

	for _, sid := range pendingIDs {
		if inv, bad := invalidServers[sid]; bad {
			safeMsg := redact.TextWithKey(nil, inv.err.Error())
			previews = append(previews, ServerPlanPreview{
				ServerID:        sid,
				ServerName:      inv.name,
				Op:              inv.op,
				Items:           []TunnelDiffItem{},
				ValidationError: safeMsg,
			})
			continue
		}
		if !validSet[sid] {
			continue
		}
		change, srvPreview, srvWarns, fp, ok, err := s.buildPreviewServerPlanLocked(sid, scopeID)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if !ok {
			continue
		}
		plan.Changes = append(plan.Changes, change)
		previews = append(previews, srvPreview)
		warnings = append(warnings, srvWarns...)
		fingerprints[sid] = fp
		affectedIDs = append(affectedIDs, sid)
	}
	return previews, warnings, fingerprints, affectedIDs, nil
}

func (s *Service) buildPreviewServerPlanLocked(sid, scopeID string) (reconcile.Change, ServerPlanPreview, []string, serverFingerprints, bool, error) {
	unlock := s.lockServer(sid)
	defer unlock()

	srv, err := s.findServerRecord(sid)
	if err != nil {
		if errors.Is(err, ErrNotFound) && scopeID == "" {
			return reconcile.Change{}, ServerPlanPreview{}, nil, serverFingerprints{}, false, nil
		}
		return reconcile.Change{}, ServerPlanPreview{}, nil, serverFingerprints{}, false, err
	}
	proxies, err := s.listProxyRecords(sid)
	if err != nil {
		return reconcile.Change{}, ServerPlanPreview{}, nil, serverFingerprints{}, false, err
	}
	visitors, err := s.listVisitorRecords(sid)
	if err != nil {
		return reconcile.Change{}, ServerPlanPreview{}, nil, serverFingerprints{}, false, err
	}
	cnt, err := countServerPendingChanges(srv, proxies, visitors)
	if err != nil {
		return reconcile.Change{}, ServerPlanPreview{}, nil, serverFingerprints{}, false, err
	}
	if cnt == 0 {
		return reconcile.Change{}, ServerPlanPreview{}, nil, serverFingerprints{}, false, nil
	}
	fp, err := computeFingerprintsFromRecords(srv, proxies, visitors)
	if err != nil {
		return reconcile.Change{}, ServerPlanPreview{}, nil, serverFingerprints{}, false, err
	}
	change, srvPreview, srvWarns, err := buildServerChangeAndPreview(srv, proxies, visitors, fp)
	if err != nil {
		return reconcile.Change{}, ServerPlanPreview{}, nil, serverFingerprints{}, false, err
	}
	return change, srvPreview, srvWarns, fp, true, nil
}

func buildServerChangeAndPreview(
	srv *core.Record,
	proxies, visitors []*core.Record,
	fp serverFingerprints,
) (reconcile.Change, ServerPlanPreview, []string, error) {
	desiredSrv := desiredServerConfigFromRecord(srv)
	appliedSrv, err := decodeAppliedServer(srv)
	if err != nil {
		return reconcile.Change{}, ServerPlanPreview{}, nil, err
	}
	srvPendingDelete := srv.GetBool("pending_delete")

	// 构建 Before 与 After 手动状态快照（不含 owned_by != "" 的代理）。
	beforeState := &ManualServerChangeState{
		Kind:                manualServerChangeKind,
		ServerID:            srv.Id,
		Server:              appliedSrv,
		DesiredServer:       &desiredSrv,
		ServerPendingDelete: srvPendingDelete,
		Proxies:             make([]ManualProxySnapshotEntry, 0),
		Visitors:            make([]ManualVisitorSnapshotEntry, 0),
	}
	afterState := &ManualServerChangeState{
		Kind:     manualServerChangeKind,
		ServerID: srv.Id,
		Deleted:  srvPendingDelete,
		Proxies:  make([]ManualProxySnapshotEntry, 0),
		Visitors: make([]ManualVisitorSnapshotEntry, 0),
	}

	op, diffItems, warnings := buildServerLevelChangeDiff(srv.Id, desiredSrv, appliedSrv, srvPendingDelete, afterState)

	diffItems, err = appendManualProxiesChangeDiff(proxies, srvPendingDelete, beforeState, afterState, diffItems)
	if err != nil {
		return reconcile.Change{}, ServerPlanPreview{}, nil, err
	}

	diffItems, err = appendVisitorsChangeDiff(visitors, srvPendingDelete, beforeState, afterState, diffItems)
	if err != nil {
		return reconcile.Change{}, ServerPlanPreview{}, nil, err
	}

	stepPayload := &manualPlanStepPayload{
		ServerID:     srv.Id,
		Expected:     fp,
		RevertBefore: beforeState,
	}
	ch := reconcile.Change{
		Module:     ModuleName,
		Target:     serverTarget(srv.Id),
		Op:         op,
		Before:     redactManualServerChangeState(beforeState),
		After:      redactManualServerChangeState(afterState),
		Reversible: true,
		Payload: map[string]any{
			tunnelManualPayloadKey: stepPayload,
		},
	}
	srvName := desiredSrv.Name
	if srvPendingDelete && appliedSrv != nil && appliedSrv.Name != "" {
		srvName = appliedSrv.Name
	}
	srvPreview := ServerPlanPreview{
		ServerID:   srv.Id,
		ServerName: srvName,
		Op:         op,
		Items:      diffItems,
	}
	return ch, srvPreview, warnings, nil
}

func buildServerLevelChangeDiff(
	serverID string,
	desiredSrv AppliedServerConfig,
	appliedSrv *AppliedServerConfig,
	srvPendingDelete bool,
	afterState *ManualServerChangeState,
) (op string, diffItems []TunnelDiffItem, warnings []string) {
	op = reconcile.OpUpdate
	if srvPendingDelete {
		op = reconcile.OpDelete
		name := desiredSrv.Name
		if appliedSrv != nil && appliedSrv.Name != "" {
			name = appliedSrv.Name
		}
		diffItems = append(diffItems, TunnelDiffItem{
			ResourceKind: "server",
			ResourceID:   serverID,
			Name:         name,
			Action:       "delete",
		})
		return op, diffItems, warnings
	}

	afterSrvCopy := desiredSrv
	afterState.Server = &afterSrvCopy
	if appliedSrv == nil {
		op = reconcile.OpCreate
		diffItems = append(diffItems, TunnelDiffItem{
			ResourceKind: "server",
			ResourceID:   serverID,
			Name:         desiredSrv.Name,
			Action:       "create",
		})
	} else {
		fields := diffServerFields(*appliedSrv, desiredSrv)
		if len(fields) > 0 {
			diffItems = append(diffItems, TunnelDiffItem{
				ResourceKind: "server",
				ResourceID:   serverID,
				Name:         desiredSrv.Name,
				Action:       classifyUpdateAction(fields, appliedSrv.Enabled, desiredSrv.Enabled),
				Fields:       fields,
			})
		}
	}
	if desiredSrv.Enabled && isServerTLSMissingCA(desiredSrv.Transport, desiredSrv.TLSTrustedCA, desiredSrv.TLSInsecureSkipVerify) {
		warnings = append(warnings, fmt.Sprintf("server %q: %s", desiredSrv.Name, frpengine.ErrTLSCAUnverified.Error()))
	}
	return op, diffItems, warnings
}

func appendManualProxiesChangeDiff(
	proxies []*core.Record,
	srvPendingDelete bool,
	beforeState, afterState *ManualServerChangeState,
	diffItems []TunnelDiffItem,
) ([]TunnelDiffItem, error) {
	for _, p := range proxies {
		if strings.TrimSpace(p.GetString("owned_by")) != "" {
			continue
		}
		dp := desiredProxyConfigFromRecord(p)
		ap, err := decodeAppliedProxy(p)
		if err != nil {
			return nil, err
		}
		pDel := p.GetBool("pending_delete")

		dpCopy := dp
		if ap != nil {
			beforeState.Proxies = append(beforeState.Proxies, ManualProxySnapshotEntry{
				ID:            p.Id,
				Config:        *ap,
				DesiredConfig: &dpCopy,
				PendingDelete: pDel,
			})
		} else {
			beforeState.Proxies = append(beforeState.Proxies, ManualProxySnapshotEntry{
				ID:            p.Id,
				DesiredConfig: &dpCopy,
				Unpublished:   true,
				PendingDelete: pDel,
			})
		}

		if srvPendingDelete || pDel {
			if ap != nil {
				diffItems = append(diffItems, TunnelDiffItem{
					ResourceKind: "proxy",
					ResourceID:   p.Id,
					Name:         ap.Name,
					Action:       "delete",
				})
			}
			continue
		}

		afterState.Proxies = append(afterState.Proxies, ManualProxySnapshotEntry{
			ID:     p.Id,
			Config: dp,
		})
		if ap == nil {
			diffItems = append(diffItems, TunnelDiffItem{
				ResourceKind: "proxy",
				ResourceID:   p.Id,
				Name:         dp.Name,
				Action:       "create",
			})
		} else {
			fields := diffProxyFields(*ap, dp)
			if len(fields) > 0 {
				diffItems = append(diffItems, TunnelDiffItem{
					ResourceKind: "proxy",
					ResourceID:   p.Id,
					Name:         dp.Name,
					Action:       classifyUpdateAction(fields, ap.Enabled, dp.Enabled),
					Fields:       fields,
				})
			}
		}
	}
	return diffItems, nil
}

func appendVisitorsChangeDiff(
	visitors []*core.Record,
	srvPendingDelete bool,
	beforeState, afterState *ManualServerChangeState,
	diffItems []TunnelDiffItem,
) ([]TunnelDiffItem, error) {
	visitorNameByID := make(map[string]string, len(visitors))
	appliedVisitorNameByID := make(map[string]string, len(visitors))
	for _, v := range visitors {
		visitorNameByID[v.Id] = strings.TrimSpace(v.GetString("name"))
		av, err := decodeAppliedVisitor(v)
		if err != nil {
			return nil, err
		}
		if av != nil {
			appliedVisitorNameByID[v.Id] = av.Name
		}
	}

	for _, v := range visitors {
		dv := desiredVisitorConfigFromRecord(v)
		av, err := decodeAppliedVisitor(v)
		if err != nil {
			return nil, err
		}
		vDel := v.GetBool("pending_delete")

		dvCopy := dv
		if av != nil {
			beforeState.Visitors = append(beforeState.Visitors, ManualVisitorSnapshotEntry{
				ID:             v.Id,
				Config:         *av,
				DesiredConfig:  &dvCopy,
				FallbackToName: appliedVisitorNameByID[av.FallbackTo],
				PendingDelete:  vDel,
			})
		} else {
			beforeState.Visitors = append(beforeState.Visitors, ManualVisitorSnapshotEntry{
				ID:             v.Id,
				DesiredConfig:  &dvCopy,
				FallbackToName: visitorNameByID[dv.FallbackTo],
				Unpublished:    true,
				PendingDelete:  vDel,
			})
		}

		if srvPendingDelete || vDel {
			if av != nil {
				diffItems = append(diffItems, TunnelDiffItem{
					ResourceKind: "visitor",
					ResourceID:   v.Id,
					Name:         av.Name,
					Action:       "delete",
				})
			}
			continue
		}

		afterState.Visitors = append(afterState.Visitors, ManualVisitorSnapshotEntry{
			ID:             v.Id,
			Config:         dv,
			FallbackToName: visitorNameByID[dv.FallbackTo],
		})
		if av == nil {
			diffItems = append(diffItems, TunnelDiffItem{
				ResourceKind: "visitor",
				ResourceID:   v.Id,
				Name:         dv.Name,
				Action:       "create",
			})
		} else {
			fields := diffVisitorFields(*av, dv)
			if len(fields) > 0 {
				diffItems = append(diffItems, TunnelDiffItem{
					ResourceKind: "visitor",
					ResourceID:   v.Id,
					Name:         dv.Name,
					Action:       classifyUpdateAction(fields, av.Enabled, dv.Enabled),
					Fields:       fields,
				})
			}
		}
	}
	return diffItems, nil
}
