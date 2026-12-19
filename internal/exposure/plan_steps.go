package exposure

import (
	"context"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/tunnel"
)

// applyStepsState 汇总两阶段步骤构建过程中的预览信息、覆盖检查与保留资源集合。
type applyStepsState struct {
	certPreview        *CertPreviewInfo
	frpPreview         *FRPProxyPreviewInfo
	portMappingPreview *PortMappingPreviewInfo
	dnsPreviews        []DNSPreviewItem
	overwriteRecs      []OverwriteRecordSummary
	dnsChecks          []plannedDNSCheck
	retainedCertIDs    map[string]struct{}
	reusedExternalID   string
	matchedRouteHost   string
	matchedProxyKey    string
	desiredDNSKeys     map[string]struct{}
	warnings           []string
}

func newApplyStepsState(desiredDNSCount int) *applyStepsState {
	return &applyStepsState{
		retainedCertIDs: make(map[string]struct{}),
		desiredDNSKeys:  make(map[string]struct{}, desiredDNSCount),
	}
}

// appendCertApplyStep 构建 Phase 1.1 ACME 证书步骤（优先复用已覆盖有效证书）。
func appendCertApplyStep(plan *reconcile.Plan, st *applyStepsState, owner, hostname string, certPlan desiredCertPlan, ownedCerts []acme.CertificateDTO) {
	if !certPlan.needed {
		st.certPreview = &CertPreviewInfo{Mode: "none"}
		return
	}
	if certPlan.reusedCert != nil {
		c := certPlan.reusedCert
		if certPlan.reusedOwned {
			st.retainedCertIDs[c.ID] = struct{}{}
		} else {
			st.reusedExternalID = c.ID
		}
		chgSt := &acme.OwnedCertChangeState{
			Owner:         owner,
			CertID:        c.ID,
			Domains:       append([]string(nil), c.Domains...),
			AccountID:     c.AccountID,
			DNSProviderID: c.DNSProviderID,
			KeyType:       c.KeyType,
			Reused:        true,
		}
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     acme.ModuleName,
			Target:     fmt.Sprintf("acme:%s", hostname),
			Op:         reconcile.OpNoop,
			Before:     chgSt,
			After:      chgSt,
			Reversible: false,
		})
		st.certPreview = &CertPreviewInfo{
			Mode:          "reuse",
			CertificateID: c.ID,
			Domains:       append([]string(nil), c.Domains...),
			OwnedBy:       c.OwnedBy,
			NotAfter:      c.NotAfter,
		}
		return
	}

	// 若已有同域名的未签发 owned 证书，也保留其 ID，防止 Phase 2 误删
	var existingPending *acme.CertificateDTO
	for i := range ownedCerts {
		if len(ownedCerts[i].Domains) == 1 && strings.EqualFold(ownedCerts[i].Domains[0], hostname) {
			existingPending = &ownedCerts[i]
			st.retainedCertIDs[ownedCerts[i].ID] = struct{}{}
			break
		}
	}
	after := &acme.OwnedCertChangeState{
		Owner:         owner,
		Domains:       certPlan.domains,
		AccountID:     certPlan.accountID,
		DNSProviderID: certPlan.dnsProvider,
		KeyType:       acme.KeyTypeEC256,
	}
	if existingPending != nil {
		after.CertID = existingPending.ID
	}
	plan.Changes = append(plan.Changes, reconcile.Change{
		Module:     acme.ModuleName,
		Target:     fmt.Sprintf("acme:%s", hostname),
		Op:         reconcile.OpCreate,
		Before:     nil,
		After:      after,
		Reversible: true,
	})
	st.certPreview = &CertPreviewInfo{
		Mode:          "issue",
		CertificateID: after.CertID,
		Domains:       append([]string(nil), certPlan.domains...),
		OwnedBy:       owner,
	}
}

// appendIngressApplyStep 构建 Phase 1.2 Ingress 路由步骤。
func appendIngressApplyStep(plan *reconcile.Plan, st *applyStepsState, owner string, desiredRoute *ingress.OwnedRouteChangeState, ownedRoutes []ingress.RouteDTO) {
	if desiredRoute == nil {
		return
	}
	st.matchedRouteHost = desiredRoute.Hostname
	var existing *ingress.RouteDTO
	for i := range ownedRoutes {
		if strings.EqualFold(ownedRoutes[i].Hostname, desiredRoute.Hostname) {
			existing = &ownedRoutes[i]
			break
		}
	}
	target := fmt.Sprintf("ingress:%s", desiredRoute.Hostname)
	if existing == nil {
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     ingress.ModuleName,
			Target:     target,
			Op:         reconcile.OpCreate,
			Before:     nil,
			After:      desiredRoute,
			Reversible: true,
		})
		return
	}
	before := routeDTOToChangeState(*existing, owner)
	if routeStateEqual(before, desiredRoute) {
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     ingress.ModuleName,
			Target:     target,
			Op:         reconcile.OpNoop,
			Before:     before,
			After:      desiredRoute,
			Reversible: false,
		})
		return
	}
	plan.Changes = append(plan.Changes, reconcile.Change{
		Module:     ingress.ModuleName,
		Target:     target,
		Op:         reconcile.OpUpdate,
		Before:     before,
		After:      desiredRoute,
		Reversible: true,
	})
}

// appendTunnelApplyStep 构建 Phase 1.3 Tunnel frp 代理步骤。
func appendTunnelApplyStep(plan *reconcile.Plan, st *applyStepsState, owner string, desiredProxy *tunnel.OwnedProxyChangeState, ownedProxies []tunnel.ProxyDTO) {
	if desiredProxy == nil {
		return
	}
	st.matchedProxyKey = proxyIdentityKey(desiredProxy.ServerID, desiredProxy.Name)
	var existing *tunnel.ProxyDTO
	for i := range ownedProxies {
		if proxyIdentityKey(ownedProxies[i].ServerID, ownedProxies[i].Name) == st.matchedProxyKey {
			existing = &ownedProxies[i]
			break
		}
	}
	target := fmt.Sprintf("tunnel:%s:%s", desiredProxy.ServerID, desiredProxy.Name)
	var op string
	if existing == nil {
		op = reconcile.OpCreate
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     tunnel.ModuleName,
			Target:     target,
			Op:         reconcile.OpCreate,
			Before:     nil,
			After:      desiredProxy,
			Reversible: true,
		})
	} else {
		before := proxyDTOToChangeState(*existing, owner)
		if proxyStateEqual(before, desiredProxy) {
			op = reconcile.OpNoop
			plan.Changes = append(plan.Changes, reconcile.Change{
				Module:     tunnel.ModuleName,
				Target:     target,
				Op:         reconcile.OpNoop,
				Before:     before,
				After:      desiredProxy,
				Reversible: false,
			})
		} else {
			op = reconcile.OpUpdate
			plan.Changes = append(plan.Changes, reconcile.Change{
				Module:     tunnel.ModuleName,
				Target:     target,
				Op:         reconcile.OpUpdate,
				Before:     before,
				After:      desiredProxy,
				Reversible: true,
			})
		}
	}
	st.frpPreview = &FRPProxyPreviewInfo{
		Op:                   op,
		ServerID:             desiredProxy.ServerID,
		Name:                 desiredProxy.Name,
		ProxyType:            desiredProxy.ProxyType,
		Target:               joinHostPort(desiredProxy.LocalIP, desiredProxy.LocalPort),
		ProxyProtocolVersion: desiredProxy.ProxyProtocolVersion,
	}
}

// appendPortMappingApplyStep 构建 Phase 1.3b UPnP 端口映射步骤（执行顺序：ACME → ingress → port_mapping → DNS）。
func appendPortMappingApplyStep(plan *reconcile.Plan, st *applyStepsState, pfPlanResult *device.PortMappingPlanResult) {
	if pfPlanResult == nil {
		return
	}
	plan.Changes = append(plan.Changes, pfPlanResult.Changes...)
	pmOp := reconcile.OpCreate
	for _, ch := range pfPlanResult.Changes {
		if ch.Op == reconcile.OpCreate || ch.Op == reconcile.OpUpdate {
			pmOp = ch.Op
		}
	}
	st.portMappingPreview = &PortMappingPreviewInfo{
		Op:              pmOp,
		IGDLocationHost: pfPlanResult.IGDLocationHost,
		ExternalPort:    pfPlanResult.ExternalPort,
		InternalClient:  pfPlanResult.InternalClient,
		InternalPort:    pfPlanResult.InternalPort,
		Protocol:        "TCP",
		LeaseSeconds:    pfPlanResult.LeaseSeconds,
		WANIPv4:         pfPlanResult.WANIPv4,
		Description:     pfPlanResult.Description,
	}
}

// appendDNSApplySteps 构建 Phase 1.4 DDNS 变更步骤（最后写入，先准备数据路径再引导访客）。
func (s *Service) appendDNSApplySteps(ctx context.Context, plan *reconcile.Plan, st *applyStepsState, owner string, desiredDNS []desiredDNSItem, ownedDNS []ddns.RecordDTO) error {
	for _, d := range desiredDNS {
		key := dnsTupleKey(d.spec.ProviderID, d.spec.Zone, d.spec.Name, d.spec.Type)
		st.desiredDNSKeys[key] = struct{}{}

		existingLocal := findOwnedDNSRecordByKey(ownedDNS, key)
		knownRemoteID := ""
		if existingLocal != nil {
			knownRemoteID = existingLocal.RemoteID
		}
		remote, rErr := s.ddns.InspectRemoteRecord(ctx, d.spec.ProviderID, d.spec.Zone, d.spec.Name, d.spec.Type, knownRemoteID)
		if rErr != nil {
			return fmt.Errorf("inspect remote DNS record %s/%s: %w", d.spec.Name, d.spec.Type, rErr)
		}

		after := buildDesiredDNSChangeState(d, owner, existingLocal, remote)
		target := fmt.Sprintf("dns:%s:%s/%s", d.providerType, d.spec.Name, d.spec.Type)
		change, prevVal, overwrite := s.resolveDNSApplyChange(d, owner, target, existingLocal, remote, after)
		if overwrite != nil {
			st.overwriteRecs = append(st.overwriteRecs, *overwrite)
		}

		idx := len(plan.Changes)
		plan.Changes = append(plan.Changes, change)
		st.dnsPreviews = append(st.dnsPreviews, DNSPreviewItem{
			Op:                change.Op,
			ProviderID:        d.spec.ProviderID,
			Zone:              d.spec.Zone,
			Name:              d.spec.Name,
			Type:              d.spec.Type,
			Value:             d.resolvedIP,
			PreviousValue:     prevVal,
			TTL:               d.spec.TTL,
			Proxied:           d.spec.Proxied,
			OverwriteExisting: overwrite != nil,
		})
		if existingLocal == nil {
			st.dnsChecks = append(st.dnsChecks, buildPlannedDNSCheck(d, knownRemoteID, idx, remote))
		}
	}
	return nil
}

func findOwnedDNSRecordByKey(ownedDNS []ddns.RecordDTO, key string) *ddns.RecordDTO {
	for i := range ownedDNS {
		if dnsTupleKey(ownedDNS[i].Provider, ownedDNS[i].Zone, ownedDNS[i].Name, ownedDNS[i].Type) == key {
			return &ownedDNS[i]
		}
	}
	return nil
}

func buildDesiredDNSChangeState(d desiredDNSItem, owner string, existingLocal *ddns.RecordDTO, remote *provider.Record) *ddns.ChangeState {
	after := &ddns.ChangeState{
		ProviderID:       d.spec.ProviderID,
		ProviderType:     d.providerType,
		Zone:             d.spec.Zone,
		Name:             d.spec.Name,
		Type:             d.spec.Type,
		Value:            d.resolvedIP,
		TTL:              d.spec.TTL,
		Proxied:          d.spec.Proxied,
		Owner:            owner,
		SourceKind:       d.spec.SourceKind,
		StaticIP:         d.spec.StaticIP,
		ExistingSourceID: d.spec.ExistingSourceID,
		VerifyNS:         d.spec.VerifyNS,
	}
	if remote != nil {
		after.RemoteID = remote.ID
	} else if existingLocal != nil {
		after.RemoteID = existingLocal.RemoteID
	}
	if existingLocal != nil {
		after.LocalRecordID = existingLocal.ID
	}
	return after
}

func (s *Service) resolveDNSApplyChange(
	d desiredDNSItem,
	owner, target string,
	existingLocal *ddns.RecordDTO,
	remote *provider.Record,
	after *ddns.ChangeState,
) (reconcile.Change, string, *OverwriteRecordSummary) {
	switch {
	case existingLocal == nil && remote == nil:
		return reconcile.Change{
			Module:     ddns.ModuleName,
			Target:     target,
			Op:         reconcile.OpCreate,
			Before:     nil,
			After:      after,
			Reversible: true,
		}, "", nil

	case existingLocal == nil && remote != nil:
		// 远端存在非 ohmynet 管理的同名同类型记录：标记覆盖，携带 ExistingRemote 与 Before(Owner="")，
		// 使 Apply 校验 ID 一致性且回滚时恢复原值并移除本地记录。
		remoteCopy := *remote
		after.ExistingRemote = &remoteCopy
		before := &ddns.ChangeState{
			ProviderID:   d.spec.ProviderID,
			ProviderType: d.providerType,
			Zone:         d.spec.Zone,
			Name:         d.spec.Name,
			Type:         d.spec.Type,
			Value:        remote.Value,
			TTL:          remote.TTL,
			Proxied:      remote.Proxied,
			RemoteID:     remote.ID,
			Owner:        "",
		}
		change := reconcile.Change{
			Module:     ddns.ModuleName,
			Target:     target,
			Op:         reconcile.OpUpdate,
			Before:     before,
			After:      after,
			Reversible: true,
		}
		overwrite := &OverwriteRecordSummary{
			ProviderID: d.spec.ProviderID,
			Zone:       d.spec.Zone,
			Name:       d.spec.Name,
			Type:       d.spec.Type,
			OldValue:   remote.Value,
			NewValue:   d.resolvedIP,
			RemoteID:   remote.ID,
		}
		return change, remote.Value, overwrite

	default:
		change, prevVal := s.resolveOwnedDNSApplyChange(d, owner, target, existingLocal, remote, after)
		return change, prevVal, nil
	}
}

func (s *Service) resolveOwnedDNSApplyChange(
	d desiredDNSItem,
	owner, target string,
	existingLocal *ddns.RecordDTO,
	remote *provider.Record,
	after *ddns.ChangeState,
) (reconcile.Change, string) {
	// 本地已存在同 owner 的受管 DNS 记录
	before := s.dnsDTOToChangeState(*existingLocal, owner)
	var prevVal string
	if remote != nil {
		before.Value = remote.Value
		before.TTL = remote.TTL
		before.Proxied = remote.Proxied
		before.RemoteID = remote.ID
		prevVal = remote.Value
	} else {
		prevVal = existingLocal.LastIP
	}
	remoteMatches := remote != nil &&
		strings.EqualFold(strings.TrimSpace(remote.Value), d.resolvedIP) &&
		(remote.TTL == 0 || remote.TTL == d.spec.TTL) &&
		(d.providerType != provider.TypeCloudflare || remote.Proxied == d.spec.Proxied)
	localMatches := existingLocal.Enabled &&
		existingLocal.TTL == d.spec.TTL &&
		existingLocal.Proxied == d.spec.Proxied &&
		existingLocal.VerifyNS == d.spec.VerifyNS &&
		strings.EqualFold(strings.TrimSpace(existingLocal.LastIP), d.resolvedIP) &&
		dnsLocalSourceMatches(*existingLocal, d.spec)

	if remoteMatches && localMatches {
		return reconcile.Change{
			Module:     ddns.ModuleName,
			Target:     target,
			Op:         reconcile.OpNoop,
			Before:     before,
			After:      after,
			Reversible: false,
		}, prevVal
	}
	return reconcile.Change{
		Module:     ddns.ModuleName,
		Target:     target,
		Op:         reconcile.OpUpdate,
		Before:     before,
		After:      after,
		Reversible: true,
	}, prevVal
}

func buildPlannedDNSCheck(d desiredDNSItem, knownRemoteID string, idx int, remote *provider.Record) plannedDNSCheck {
	chk := plannedDNSCheck{
		ProviderID:    d.spec.ProviderID,
		Zone:          d.spec.Zone,
		Name:          d.spec.Name,
		Type:          d.spec.Type,
		ExpectedValue: d.resolvedIP,
		KnownRemoteID: knownRemoteID,
		ChangeIndex:   idx,
	}
	if remote != nil {
		chk.PreviewHadRemote = true
		chk.PreviewRemoteVal = remote.Value
		chk.PreviewRemoteID = remote.ID
	}
	return chk
}

// appendPhase2CleanupSteps 构建 Phase 2 清理不再需要的旧 owned 对象步骤（逆序：ddns → port_mapping → tunnel → ingress → acme）。
func (s *Service) appendPhase2CleanupSteps(
	ctx context.Context,
	plan *reconcile.Plan,
	st *applyStepsState,
	owner string,
	pfPlanResult *device.PortMappingPlanResult,
	ownedCerts []acme.CertificateDTO,
	ownedRoutes []ingress.RouteDTO,
	ownedProxies []tunnel.ProxyDTO,
	ownedDNS []ddns.RecordDTO,
	ownedPM *device.PortMappingDTO,
) error {
	for _, r := range ownedDNS {
		key := dnsTupleKey(r.Provider, r.Zone, r.Name, r.Type)
		if _, keep := st.desiredDNSKeys[key]; keep {
			continue
		}
		chgSt := s.dnsDTOToChangeState(r, owner)
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     ddns.ModuleName,
			Target:     fmt.Sprintf("dns:%s:%s/%s", chgSt.ProviderType, chgSt.Name, chgSt.Type),
			Op:         reconcile.OpDelete,
			Before:     chgSt,
			After:      nil,
			Reversible: true,
		})
		st.dnsPreviews = append(st.dnsPreviews, DNSPreviewItem{
			Op:            reconcile.OpDelete,
			ProviderID:    r.Provider,
			Zone:          r.Zone,
			Name:          r.Name,
			Type:          r.Type,
			PreviousValue: r.LastIP,
			TTL:           r.TTL,
			Proxied:       r.Proxied,
		})
	}

	if ownedPM != nil && pfPlanResult == nil && s.portMappings != nil {
		if avail := s.portMappings.EvaluatePortForwardAvailability(ctx); !avail.SwitchEnabled {
			if w := portMappingSwitchDisabledWarning(ownedPM); w != "" {
				st.warnings = append(st.warnings, w)
			}
		}
		delChanges, delErr := s.portMappings.PlanDeleteOwnedPortMappings(ctx, owner)
		if delErr != nil {
			return delErr
		}
		plan.Changes = append(plan.Changes, delChanges...)
	}

	for _, p := range ownedProxies {
		if st.matchedProxyKey != "" && proxyIdentityKey(p.ServerID, p.Name) == st.matchedProxyKey {
			continue
		}
		chgSt := proxyDTOToChangeState(p, owner)
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     tunnel.ModuleName,
			Target:     fmt.Sprintf("tunnel:%s:%s", p.ServerID, p.Name),
			Op:         reconcile.OpDelete,
			Before:     chgSt,
			After:      nil,
			Reversible: true,
		})
	}

	for _, rt := range ownedRoutes {
		if st.matchedRouteHost != "" && strings.EqualFold(rt.Hostname, st.matchedRouteHost) {
			continue
		}
		chgSt := routeDTOToChangeState(rt, owner)
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     ingress.ModuleName,
			Target:     fmt.Sprintf("ingress:%s", rt.Hostname),
			Op:         reconcile.OpDelete,
			Before:     chgSt,
			After:      nil,
			Reversible: true,
		})
	}

	for _, c := range ownedCerts {
		if _, keep := st.retainedCertIDs[c.ID]; keep {
			continue
		}
		chgSt := &acme.OwnedCertChangeState{
			Owner:         owner,
			CertID:        c.ID,
			Domains:       append([]string(nil), c.Domains...),
			AccountID:     c.AccountID,
			DNSProviderID: c.DNSProviderID,
			KeyType:       c.KeyType,
		}
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     acme.ModuleName,
			Target:     fmt.Sprintf("acme:%s", strings.Join(c.Domains, ",")),
			Op:         reconcile.OpDelete,
			Before:     chgSt,
			After:      nil,
			Reversible: false,
		})
	}
	return nil
}
