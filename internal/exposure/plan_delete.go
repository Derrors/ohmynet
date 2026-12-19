package exposure

import (
	"context"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/tunnel"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func (s *Service) buildTeardownReconcilePlan(
	ctx context.Context,
	action string,
	expRec *core.Record,
	ownedCerts []acme.CertificateDTO,
	ownedRoutes []ingress.RouteDTO,
	ownedProxies []tunnel.ProxyDTO,
	ownedDNS []ddns.RecordDTO,
	ownedPM *device.PortMappingDTO,
) (*reconcile.Plan, []DNSPreviewItem, *PortMappingPreviewInfo, *FRPProxyPreviewInfo, *CertPreviewInfo, []string, error) {
	owner := OwnerKey(expRec.Id)
	planID := newRandomID("expp_")
	plan := &reconcile.Plan{
		ID:     planID,
		Source: owner,
	}

	// 逆序拆除：ddns -> port_mapping -> tunnel -> ingress -> (delete 时) acme
	dnsPreviews := s.appendTeardownDNSChanges(plan, owner, ownedDNS)
	pmPreview, warnings, err := s.appendTeardownPortMappingChanges(ctx, plan, owner, ownedPM)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	frpPreview := appendTeardownTunnelChanges(plan, owner, ownedProxies)
	appendTeardownIngressChanges(plan, owner, ownedRoutes)
	certPreview := appendTeardownCertChanges(plan, action, owner, ownedCerts)

	return plan, dnsPreviews, pmPreview, frpPreview, certPreview, warnings, nil
}

func (s *Service) appendTeardownDNSChanges(plan *reconcile.Plan, owner string, ownedDNS []ddns.RecordDTO) []DNSPreviewItem {
	var dnsPreviews []DNSPreviewItem
	for _, r := range ownedDNS {
		st := s.dnsDTOToChangeState(r, owner)
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     ddns.ModuleName,
			Target:     fmt.Sprintf("dns:%s:%s/%s", st.ProviderType, st.Name, st.Type),
			Op:         reconcile.OpDelete,
			Before:     st,
			After:      nil,
			Reversible: true,
		})
		dnsPreviews = append(dnsPreviews, DNSPreviewItem{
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
	return dnsPreviews
}

func (s *Service) appendTeardownPortMappingChanges(
	ctx context.Context,
	plan *reconcile.Plan,
	owner string,
	ownedPM *device.PortMappingDTO,
) (*PortMappingPreviewInfo, []string, error) {
	if ownedPM == nil || s.portMappings == nil {
		return nil, nil, nil
	}
	var warnings []string
	if avail := s.portMappings.EvaluatePortForwardAvailability(ctx); !avail.SwitchEnabled {
		if w := portMappingSwitchDisabledWarning(ownedPM); w != "" {
			warnings = append(warnings, w)
		}
	}
	pmDelChanges, pmErr := s.portMappings.PlanDeleteOwnedPortMappings(ctx, owner)
	if pmErr != nil {
		return nil, nil, pmErr
	}
	plan.Changes = append(plan.Changes, pmDelChanges...)
	pmPreview := &PortMappingPreviewInfo{
		Op:              reconcile.OpDelete,
		IGDLocationHost: ownedPM.IGDLocationHost,
		ExternalPort:    ownedPM.ExternalPort,
		InternalClient:  ownedPM.InternalClient,
		InternalPort:    ownedPM.InternalPort,
		Protocol:        ownedPM.Protocol,
		LeaseSeconds:    ownedPM.LeaseSeconds,
		Description:     ownedPM.Description,
	}
	return pmPreview, warnings, nil
}

func appendTeardownTunnelChanges(plan *reconcile.Plan, owner string, ownedProxies []tunnel.ProxyDTO) *FRPProxyPreviewInfo {
	var frpPreview *FRPProxyPreviewInfo
	for _, p := range ownedProxies {
		st := proxyDTOToChangeState(p, owner)
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     tunnel.ModuleName,
			Target:     fmt.Sprintf("tunnel:%s:%s", p.ServerID, p.Name),
			Op:         reconcile.OpDelete,
			Before:     st,
			After:      nil,
			Reversible: true,
		})
		if frpPreview == nil {
			frpPreview = &FRPProxyPreviewInfo{
				Op:                   reconcile.OpDelete,
				ServerID:             p.ServerID,
				Name:                 p.Name,
				ProxyType:            p.ProxyType,
				Target:               joinHostPort(p.LocalIP, p.LocalPort),
				ProxyProtocolVersion: extractProxyProtocolVersion(p.Transport),
			}
		}
	}
	return frpPreview
}

func appendTeardownIngressChanges(plan *reconcile.Plan, owner string, ownedRoutes []ingress.RouteDTO) {
	for _, rt := range ownedRoutes {
		st := routeDTOToChangeState(rt, owner)
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     ingress.ModuleName,
			Target:     fmt.Sprintf("ingress:%s", rt.Hostname),
			Op:         reconcile.OpDelete,
			Before:     st,
			After:      nil,
			Reversible: true,
		})
	}
}

func appendTeardownCertChanges(plan *reconcile.Plan, action, owner string, ownedCerts []acme.CertificateDTO) *CertPreviewInfo {
	if action == PlanActionDelete {
		// 删除 Exposure 时连同 owned 证书一起删除（私钥删除后无法恢复，故 Reversible=false）。
		var certPreview *CertPreviewInfo
		for _, c := range ownedCerts {
			st := &acme.OwnedCertChangeState{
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
				Before:     st,
				After:      nil,
				Reversible: false,
			})
			if certPreview == nil {
				certPreview = &CertPreviewInfo{
					Mode:          "delete",
					CertificateID: c.ID,
					Domains:       append([]string(nil), c.Domains...),
					OwnedBy:       c.OwnedBy,
					NotAfter:      c.NotAfter,
				}
			}
		}
		if certPreview == nil {
			return &CertPreviewInfo{Mode: "none"}
		}
		return certPreview
	}
	// 禁用（disable）或首次 Apply 补偿清理时保留 owned 证书，避免重新启用或重试时再次签发。
	if len(ownedCerts) > 0 {
		c := ownedCerts[0]
		return &CertPreviewInfo{
			Mode:          "keep",
			CertificateID: c.ID,
			Domains:       append([]string(nil), c.Domains...),
			OwnedBy:       c.OwnedBy,
			NotAfter:      c.NotAfter,
		}
	}
	return &CertPreviewInfo{Mode: "none"}
}

func (s *Service) buildTeardownPlan(
	ctx context.Context,
	actor, action string,
	expRec *core.Record,
	ownedCerts []acme.CertificateDTO,
	ownedRoutes []ingress.RouteDTO,
	ownedProxies []tunnel.ProxyDTO,
	ownedDNS []ddns.RecordDTO,
	ownedPM *device.PortMappingDTO,
	fingerprint string,
) (*PlanPreviewDTO, error) {
	hostname := expRec.GetString("hostname")
	plan, dnsPreviews, pmPreview, frpPreview, certPreview, warnings, err := s.buildTeardownReconcilePlan(
		ctx, action, expRec, ownedCerts, ownedRoutes, ownedProxies, ownedDNS, ownedPM,
	)
	if err != nil {
		return nil, err
	}
	planID := plan.ID

	mihomoInfo := s.buildMihomoPreview(ctx, expRec.GetBool("mihomo_link"), hostname, action)
	hasChanges := planHasEffectiveChanges(plan) || action == PlanActionDelete || expRec.GetBool("enabled")

	expiresAt := s.now().Add(s.planTTL)
	preview := &PlanPreviewDTO{
		PlanID:           planID,
		ExposureID:       expRec.Id,
		Action:           action,
		ResolvedStrategy: expRec.GetString("resolved_strategy"),
		ResolveReason:    expRec.GetString("resolve_reason"),
		IPv6Port:         expRec.GetInt("ipv6_port"),
		PlanFingerprint:  fingerprint,
		ExpiresAt:        expiresAt,
		HasChanges:       hasChanges,
		Certificate:      certPreview,
		FRPProxy:         frpPreview,
		PortMapping:      pmPreview,
		DNSRecords:       dnsPreviews,
		Mihomo:           mihomoInfo,
		Warnings:         warnings,
		Groups:           groupPlanChanges(plan.Changes),
		Plan:             plan,
	}

	s.storePendingPlan(&pendingExposurePlan{
		id:               planID,
		exposureID:       expRec.Id,
		action:           action,
		createdBy:        actor,
		expiresAt:        expiresAt,
		fingerprint:      fingerprint,
		resolvedStrategy: preview.ResolvedStrategy,
		resolveReason:    preview.ResolveReason,
		ipv6Port:         preview.IPv6Port,
		plan:             plan,
		preview:          preview,
	})
	return preview, nil
}

func portMappingSwitchDisabledWarning(pm *device.PortMappingDTO) string {
	if pm == nil {
		return ""
	}
	if pm.PermanentLease || pm.LeaseSeconds == 0 {
		return "需要先打开 UPnP 端口映射开关才能删除路由器上的映射；当前映射为永久租期，不会自动失效"
	}
	remSec := pm.RemainingSec
	if remSec <= 0 {
		return "需要先打开 UPnP 端口映射开关才能删除路由器上的映射；有限租期的映射已到达租期上限"
	}
	remMin := (remSec + 59) / 60
	return fmt.Sprintf("需要先打开 UPnP 端口映射开关才能删除路由器上的映射；有限租期的映射会在 %d 分钟内自动失效", remMin)
}
