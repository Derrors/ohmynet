package exposure

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/tunnel"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// PreviewPlan 生成 Exposure 的聚合变更计划预览（严格只读，不落库、不触发外部写操作）。
func (s *Service) PreviewPlan(ctx context.Context, actor, exposureID, rawAction string) (*PlanPreviewDTO, error) {
	action := strings.ToLower(strings.TrimSpace(rawAction))
	if action == "" {
		action = PlanActionApply
	}
	switch action {
	case PlanActionApply, PlanActionEnable, PlanActionDisable, PlanActionDelete:
	default:
		return nil, fmt.Errorf("%w: unsupported plan action %q (allowed: apply, enable, disable, delete)", ErrInvalidInput, rawAction)
	}

	expRec, err := s.findExposureRecord(exposureID)
	if err != nil {
		return nil, err
	}
	svcRec, err := s.findServiceRecord(expRec.GetString("service"))
	if err != nil {
		return nil, fmt.Errorf("%w: referenced service %q not found", ErrPrecheckFailed, expRec.GetString("service"))
	}

	owner := OwnerKey(expRec.Id)
	ownedCerts, ownedRoutes, ownedProxies, ownedDNS, ownedPM, err := s.snapshotOwnerResources(ctx, owner)
	if err != nil {
		return nil, err
	}

	fingerprint := s.computeExposureFingerprint(ctx, expRec, svcRec, ownedCerts, ownedRoutes, ownedProxies, ownedDNS, ownedPM)

	switch action {
	case PlanActionDisable, PlanActionDelete:
		return s.buildTeardownPlan(ctx, actor, action, expRec, ownedCerts, ownedRoutes, ownedProxies, ownedDNS, ownedPM, fingerprint)
	default:
		return s.buildApplyPlan(ctx, actor, action, expRec, svcRec, ownedCerts, ownedRoutes, ownedProxies, ownedDNS, ownedPM, fingerprint)
	}
}

func (s *Service) buildApplyPlan(
	ctx context.Context,
	actor, action string,
	expRec, svcRec *core.Record,
	ownedCerts []acme.CertificateDTO,
	ownedRoutes []ingress.RouteDTO,
	ownedProxies []tunnel.ProxyDTO,
	ownedDNS []ddns.RecordDTO,
	ownedPM *device.PortMappingDTO,
	fingerprint string,
) (*PlanPreviewDTO, error) {
	owner := OwnerKey(expRec.Id)
	hostname := expRec.GetString("hostname")
	tlsMode := expRec.GetString("tls_mode")

	// 1. 二次约束与策略解析
	strat, err := s.resolveApplyStrategyAndPrecheck(ctx, owner, expRec, svcRec)
	if err != nil {
		return nil, err
	}
	warnings := append([]string(nil), strat.warnings...)

	// 2. 推导各模块期望受管对象
	desired, err := s.buildDesiredApplyResources(ctx, owner, expRec, svcRec, strat)
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, desired.warnings...)

	// 3. 三类同名冲突预检（命中任一即返回 409 并列出全部冲突，不写任何对象）
	if err := s.checkAllManualConflicts(owner, desired.desiredRoute, desired.desiredProxy, desired.desiredDNS); err != nil {
		return nil, err
	}

	// 4. 生成两阶段有序聚合 Plan
	//   Phase 1（准备与切换）：acme → ingress → tunnel → port_mapping → ddns
	//   Phase 2（清理旧对象）：ddns → port_mapping → tunnel → ingress → acme
	planID := newRandomID("expp_")
	plan := &reconcile.Plan{
		ID:     planID,
		Source: owner,
	}

	steps := newApplyStepsState(len(desired.desiredDNS))
	appendCertApplyStep(plan, steps, owner, hostname, desired.certPlan, ownedCerts)
	appendIngressApplyStep(plan, steps, owner, desired.desiredRoute, ownedRoutes)
	appendTunnelApplyStep(plan, steps, owner, desired.desiredProxy, ownedProxies)
	appendPortMappingApplyStep(plan, steps, strat.pfPlanResult)
	if err := s.appendDNSApplySteps(ctx, plan, steps, owner, desired.desiredDNS, ownedDNS); err != nil {
		return nil, err
	}
	if err := s.appendPhase2CleanupSteps(ctx, plan, steps, owner, strat.pfPlanResult, ownedCerts, ownedRoutes, ownedProxies, ownedDNS, ownedPM); err != nil {
		return nil, err
	}
	warnings = append(warnings, steps.warnings...)

	if len(steps.overwriteRecs) > 0 {
		warnings = append(warnings, fmt.Sprintf("远端存在 %d 条非 ohmynet 管理的同名 DNS 记录，Apply 时需显式勾选覆盖确认（confirm_overwrite=true）", len(steps.overwriteRecs)))
	}
	plan.Warns = append([]string(nil), warnings...)

	mihomoInfo := s.buildMihomoPreview(ctx, expRec.GetBool("mihomo_link"), hostname, action)
	frpHTTPSPort := strat.frpVhostPort
	frpHTTPPort := 0
	if tlsMode == TLSModeNone {
		frpHTTPPort = strat.frpVhostPort
		frpHTTPSPort = 0
	}
	visitorURLs := computeVisitorURLs(strat.resolvedStrategy, tlsMode, hostname, frpHTTPSPort, frpHTTPPort, strat.ipv6Port, strat.pfExternalPort)

	expiresAt := s.now().Add(s.planTTL)
	preview := &PlanPreviewDTO{
		PlanID:            planID,
		ExposureID:        expRec.Id,
		Action:            action,
		ResolvedStrategy:  strat.resolvedStrategy,
		ResolveReason:     strat.resolveReason,
		IPv6Port:          strat.ipv6Port,
		PFExternalPort:    strat.pfExternalPort,
		PFInternalPort:    strat.pfInternalPort,
		PlanFingerprint:   fingerprint,
		ExpiresAt:         expiresAt,
		HasChanges:        planHasEffectiveChanges(plan) || !expRec.GetBool("enabled") || expRec.GetString("resolved_strategy") != strat.resolvedStrategy,
		OverwriteExisting: len(steps.overwriteRecs) > 0,
		OverwriteRecords:  steps.overwriteRecs,
		Certificate:       steps.certPreview,
		FRPProxy:          steps.frpPreview,
		PortMapping:       steps.portMappingPreview,
		DNSRecords:        steps.dnsPreviews,
		Mihomo:            mihomoInfo,
		Groups:            groupPlanChanges(plan.Changes),
		Plan:              plan,
		Warnings:          warnings,
		VisitorURLs:       visitorURLs,
	}

	s.storePendingPlan(&pendingExposurePlan{
		id:               planID,
		exposureID:       expRec.Id,
		action:           action,
		createdBy:        actor,
		expiresAt:        expiresAt,
		fingerprint:      fingerprint,
		resolvedStrategy: strat.resolvedStrategy,
		resolveReason:    strat.resolveReason,
		ipv6Port:         strat.ipv6Port,
		pfExternalPort:   strat.pfExternalPort,
		pfInternalPort:   strat.pfInternalPort,
		reusedCertID:     steps.reusedExternalID,
		dnsChecks:        steps.dnsChecks,
		plan:             plan,
		preview:          preview,
	})
	return preview, nil
}

func (s *Service) checkAllManualConflicts(
	owner string,
	desiredRoute *ingress.OwnedRouteChangeState,
	desiredProxy *tunnel.OwnedProxyChangeState,
	desiredDNS []desiredDNSItem,
) error {
	var conflicts []ConflictItem

	if desiredRoute != nil && s.ingress != nil {
		ce, err := s.ingress.CheckManualRouteConflict(desiredRoute.Hostname, owner)
		if err != nil {
			return err
		}
		if ce != nil {
			conflicts = append(conflicts, ConflictItem{
				Resource:      ce.Resource,
				ConflictID:    ce.ConflictID,
				ConflictOwner: ce.ConflictOwner,
				Detail:        ce.Detail,
			})
		}
	}

	if desiredProxy != nil && s.tunnel != nil {
		seenProxyConflict := make(map[string]bool)
		checkProxy := func(domain string) error {
			ce, err := s.tunnel.CheckManualProxyConflict(desiredProxy.ServerID, desiredProxy.Name, domain, owner)
			if err != nil {
				return err
			}
			if ce != nil && !seenProxyConflict[ce.ConflictID] {
				seenProxyConflict[ce.ConflictID] = true
				conflicts = append(conflicts, ConflictItem{
					Resource:      ce.Resource,
					ConflictID:    ce.ConflictID,
					ConflictOwner: ce.ConflictOwner,
					Detail:        ce.Detail,
				})
			}
			return nil
		}
		if len(desiredProxy.CustomDomains) == 0 {
			if err := checkProxy(""); err != nil {
				return err
			}
		} else {
			for _, domain := range desiredProxy.CustomDomains {
				if err := checkProxy(domain); err != nil {
					return err
				}
			}
		}
	}

	if s.ddns != nil {
		for _, d := range desiredDNS {
			ce, err := s.ddns.CheckManualRecordConflict(d.spec.ProviderID, d.spec.Zone, d.spec.Name, d.spec.Type, owner)
			if err != nil {
				return err
			}
			if ce != nil {
				conflicts = append(conflicts, ConflictItem{
					Resource:      ce.Resource,
					ConflictID:    ce.ConflictID,
					ConflictOwner: ce.ConflictOwner,
					Detail:        ce.Detail,
				})
			}
		}
	}

	if len(conflicts) > 0 {
		return &ConflictError{Conflicts: conflicts}
	}
	return nil
}

func (s *Service) buildMihomoPreview(ctx context.Context, mihomoLink bool, hostname, action string) *MihomoPreviewInfo {
	info := &MihomoPreviewInfo{
		Enabled: mihomoLink,
	}
	if action == PlanActionDisable || action == PlanActionDelete {
		info.Action = "clear"
		info.Entries = []string{fmt.Sprintf("clear DIRECT & fake-ip-filter for %s", hostname)}
	} else if !mihomoLink {
		info.Action = "skipped"
		info.Mode = "disabled"
		info.Note = "已关闭 mihomo 联动，不写入 DIRECT 规则与 fake-ip-filter"
		return info
	} else {
		info.Action = "sync"
		info.Entries = []string{
			fmt.Sprintf("DIRECT: DOMAIN,%s", hostname),
			fmt.Sprintf("fake-ip-filter: %s", hostname),
		}
	}

	if s.mihomoManaged == nil {
		info.Mode = "no_managed_instances"
		info.Note = "当前未启用 mihomo 托管配置，将跳过 mihomo 联动"
		return info
	}
	summary, err := s.mihomoManaged.ManagedStatusSummary(ctx)
	if err != nil || summary == nil || summary.ManagedInstances == 0 {
		info.Mode = "no_managed_instances"
		info.Note = "当前没有开启配置托管（manage_config=true）的 mihomo 实例，将跳过 mihomo 联动"
		return info
	}

	info.ManagedInstances = summary.ManagedInstances
	for _, inst := range summary.Instances {
		if !inst.ManageConfig {
			continue
		}
		if inst.AutoApplyOwned {
			info.AutoApplyInstances++
		} else {
			info.ManualConfirmCount++
		}
	}
	switch {
	case info.AutoApplyInstances > 0 && info.ManualConfirmCount == 0:
		info.Mode = "auto_apply"
		info.Note = fmt.Sprintf("Apply 成功后将自动应用到 %d 个已开启自动同步的 mihomo 实例", info.AutoApplyInstances)
	case info.ManualConfirmCount > 0 && info.AutoApplyInstances == 0:
		info.Mode = "pending_confirm"
		info.Note = fmt.Sprintf("Apply 成功后将为 %d 个 mihomo 实例生成待确认变更，请前往 mihomo 设置页确认应用", info.ManualConfirmCount)
	default:
		info.Mode = "mixed"
		info.Note = fmt.Sprintf("Apply 成功后 %d 个 mihomo 实例将自动应用，%d 个实例需要前往 mihomo 设置页确认", info.AutoApplyInstances, info.ManualConfirmCount)
	}
	return info
}

func (s *Service) snapshotOwnerResources(ctx context.Context, owner string) (
	[]acme.CertificateDTO,
	[]ingress.RouteDTO,
	[]tunnel.ProxyDTO,
	[]ddns.RecordDTO,
	*device.PortMappingDTO,
	error,
) {
	var (
		certs   []acme.CertificateDTO
		routes  []ingress.RouteDTO
		proxies []tunnel.ProxyDTO
		records []ddns.RecordDTO
		pm      *device.PortMappingDTO
		err     error
	)
	if s.acme != nil {
		if certs, err = s.acme.ListOwned(ctx, owner); err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("list owned certs: %w", err)
		}
	}
	if s.ingress != nil {
		if routes, err = s.ingress.ListOwned(ctx, owner); err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("list owned routes: %w", err)
		}
	}
	if s.tunnel != nil {
		if proxies, err = s.tunnel.ListOwned(ctx, owner); err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("list owned proxies: %w", err)
		}
	}
	if s.ddns != nil {
		if records, err = s.ddns.ListOwned(owner); err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("list owned dns records: %w", err)
		}
	}
	if s.portMappings != nil {
		if pm, err = s.portMappings.GetOwnedPortMapping(ctx, owner); err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("get owned port mapping: %w", err)
		}
	}
	return certs, routes, proxies, records, pm, nil
}

type fpCert struct {
	ID      string   `json:"id"`
	Domains []string `json:"domains"`
	Status  string   `json:"status"`
	Account string   `json:"account"`
	Prov    string   `json:"prov"`
	NotAft  string   `json:"not_after"`
}

type fpRoute struct {
	ID       string `json:"id"`
	Host     string `json:"host"`
	Upstream string `json:"upstream"`
	Skip     bool   `json:"skip"`
	Access   string `json:"access"`
	Auth     string `json:"auth"`
	Admin    bool   `json:"admin"`
	Enabled  bool   `json:"enabled"`
}

type fpProxy struct {
	ID      string   `json:"id"`
	Server  string   `json:"server"`
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	IP      string   `json:"ip"`
	Port    int      `json:"port"`
	Domains []string `json:"domains"`
	PPV     string   `json:"ppv"`
	Enabled bool     `json:"enabled"`
}

type fpDNS struct {
	ID       string `json:"id"`
	Prov     string `json:"prov"`
	Zone     string `json:"zone"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Source   string `json:"source"`
	TTL      int    `json:"ttl"`
	Proxied  bool   `json:"proxied"`
	Enabled  bool   `json:"enabled"`
	LastIP   string `json:"last_ip"`
	RemoteID string `json:"remote_id"`
}

type fpPortMapping struct {
	Owner           string `json:"owner"`
	IGDLocationHost string `json:"igd_location_host"`
	ExternalPort    int    `json:"external_port"`
	Protocol        string `json:"protocol"`
	InternalClient  string `json:"internal_client"`
	InternalPort    int    `json:"internal_port"`
	Description     string `json:"description"`
	LeaseSeconds    int    `json:"lease_seconds"`
}

// computeExposureFingerprint 计算 Exposure、Service、派生 agent 配置、被复用证书与相关模块所有者对象的稳定 SHA-256 摘要。
// 绝不包含任何密钥明文，仅包含配置字段、secret ID 和受管对象元数据。
func (s *Service) computeExposureFingerprint(
	ctx context.Context,
	expRec, svcRec *core.Record,
	certs []acme.CertificateDTO,
	routes []ingress.RouteDTO,
	proxies []tunnel.ProxyDTO,
	records []ddns.RecordDTO,
	pm *device.PortMappingDTO,
) string {
	// 将从 agent 派生的公网 IP / vhost 端口以及可能被复用的外部有效证书一并纳入指纹，避免预览后漂移。
	payload := map[string]any{
		"exposure":      buildExposureRecordFingerprintMap(expRec),
		"service":       buildServiceRecordFingerprintMap(svcRec),
		"derived_frp":   s.buildDerivedFRPFingerprint(ctx, expRec),
		"covering_cert": s.buildCoveringCertFingerprint(ctx, expRec),
		"certs":         buildFingerprintCerts(certs),
		"routes":        buildFingerprintRoutes(routes),
		"proxies":       buildFingerprintProxies(proxies),
		"dns":           buildFingerprintDNS(records),
		"port_mapping":  buildFingerprintPortMapping(pm),
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func buildFingerprintCerts(certs []acme.CertificateDTO) []fpCert {
	cList := make([]fpCert, 0, len(certs))
	for _, c := range certs {
		cList = append(cList, fpCert{
			ID: c.ID, Domains: c.Domains, Status: c.Status, Account: c.AccountID, Prov: c.DNSProviderID, NotAft: c.NotAfter,
		})
	}
	sort.Slice(cList, func(i, j int) bool { return cList[i].ID < cList[j].ID })
	return cList
}

func buildFingerprintRoutes(routes []ingress.RouteDTO) []fpRoute {
	rList := make([]fpRoute, 0, len(routes))
	for _, r := range routes {
		rList = append(rList, fpRoute{
			ID: r.ID, Host: r.Hostname, Upstream: r.Upstream, Skip: r.UpstreamTLSSkipVerify,
			Access: r.Access, Auth: r.BasicAuthSecretID, Admin: r.AllowAdminUI, Enabled: r.Enabled,
		})
	}
	sort.Slice(rList, func(i, j int) bool { return rList[i].Host < rList[j].Host })
	return rList
}

func buildFingerprintProxies(proxies []tunnel.ProxyDTO) []fpProxy {
	pList := make([]fpProxy, 0, len(proxies))
	for _, p := range proxies {
		pList = append(pList, fpProxy{
			ID: p.ID, Server: p.ServerID, Name: p.Name, Type: p.ProxyType,
			IP: p.LocalIP, Port: p.LocalPort, Domains: p.CustomDomains,
			PPV: extractProxyProtocolVersion(p.Transport), Enabled: p.Enabled,
		})
	}
	sort.Slice(pList, func(i, j int) bool { return pList[i].Server+":"+pList[i].Name < pList[j].Server+":"+pList[j].Name })
	return pList
}

func buildFingerprintDNS(records []ddns.RecordDTO) []fpDNS {
	dList := make([]fpDNS, 0, len(records))
	for _, d := range records {
		dList = append(dList, fpDNS{
			ID: d.ID, Prov: d.Provider, Zone: d.Zone, Name: d.Name, Type: d.Type,
			Source: d.Source, TTL: d.TTL, Proxied: d.Proxied, Enabled: d.Enabled,
			LastIP: d.LastIP, RemoteID: d.RemoteID,
		})
	}
	sort.Slice(dList, func(i, j int) bool {
		return dnsTupleKey(dList[i].Prov, dList[i].Zone, dList[i].Name, dList[i].Type) <
			dnsTupleKey(dList[j].Prov, dList[j].Zone, dList[j].Name, dList[j].Type)
	})
	return dList
}

func (s *Service) buildDerivedFRPFingerprint(ctx context.Context, expRec *core.Record) map[string]any {
	frpInfo := s.resolveFRPInfoFromRecord(ctx, expRec)
	if frpInfo == nil || !frpInfo.agentLinked {
		return nil
	}
	return map[string]any{
		"agent_id":         frpInfo.agentID,
		"public_ipv4":      frpInfo.publicIPv4,
		"public_ipv6":      frpInfo.publicIPv6,
		"vhost_https_port": frpInfo.vhostHTTPSPort,
		"vhost_http_port":  frpInfo.vhostHTTPPort,
	}
}

func (s *Service) buildCoveringCertFingerprint(ctx context.Context, expRec *core.Record) map[string]any {
	if expRec.GetString("tls_mode") != TLSModeACME || s.acme == nil {
		return nil
	}
	cov, cErr := s.acme.FindCoveringCertificate(ctx, expRec.GetString("hostname"))
	if cErr != nil || cov == nil {
		return nil
	}
	return map[string]any{
		"id":        cov.ID,
		"owned_by":  cov.OwnedBy,
		"status":    cov.Status,
		"not_after": cov.NotAfter,
	}
}

func buildFingerprintPortMapping(pm *device.PortMappingDTO) *fpPortMapping {
	if pm == nil {
		return nil
	}
	return &fpPortMapping{
		Owner:           pm.Owner,
		IGDLocationHost: pm.IGDLocationHost,
		ExternalPort:    pm.ExternalPort,
		Protocol:        pm.Protocol,
		InternalClient:  pm.InternalClient,
		InternalPort:    pm.InternalPort,
		Description:     pm.Description,
		LeaseSeconds:    pm.LeaseSeconds,
	}
}

func buildExposureRecordFingerprintMap(expRec *core.Record) map[string]any {
	return map[string]any{
		"id":                   expRec.Id,
		"service":              expRec.GetString("service"),
		"hostname":             expRec.GetString("hostname"),
		"strategy":             expRec.GetString("strategy"),
		"resolved_strategy":    expRec.GetString("resolved_strategy"),
		"tls_mode":             expRec.GetString("tls_mode"),
		"access":               expRec.GetString("access"),
		"basic_auth":           expRec.GetString("basic_auth"),
		"allow_admin_ui":       expRec.GetBool("allow_admin_ui"),
		"frp_server":           expRec.GetString("frp_server"),
		"frp_public_ipv4":      expRec.GetString("frp_public_ipv4"),
		"frp_public_ipv6":      expRec.GetString("frp_public_ipv6"),
		"frp_enable_ipv6":      expRec.GetBool("frp_enable_ipv6"),
		"frp_vhost_https_port": expRec.GetInt("frp_vhost_https_port"),
		"frp_vhost_http_port":  expRec.GetInt("frp_vhost_http_port"),
		"ipv6_port":            expRec.GetInt("ipv6_port"),
		"ipv6_ip_source":       expRec.GetString("ipv6_ip_source"),
		"pf_external_port":     expRec.GetInt("pf_external_port"),
		"pf_internal_port":     expRec.GetInt("pf_internal_port"),
		"dns_provider":         expRec.GetString("dns_provider"),
		"dns_zone":             expRec.GetString("dns_zone"),
		"dns_ttl":              expRec.GetInt("dns_ttl"),
		"dns_proxied":          expRec.GetBool("dns_proxied"),
		"acme_account":         expRec.GetString("acme_account"),
		"mihomo_link":          expRec.GetBool("mihomo_link"),
		"enabled":              expRec.GetBool("enabled"),
	}
}

func buildServiceRecordFingerprintMap(svcRec *core.Record) map[string]any {
	return map[string]any{
		"id":                       svcRec.Id,
		"scheme":                   svcRec.GetString("scheme"),
		"host":                     svcRec.GetString("host"),
		"port":                     svcRec.GetInt("port"),
		"upstream_tls_skip_verify": svcRec.GetBool("upstream_tls_skip_verify"),
	}
}

// portMappingSwitchDisabledWarning 在全局 UPnP 开关关闭且存在受管映射时生成拆除预览提示。

func (s *Service) storePendingPlan(p *pendingExposurePlan) {
	if p == nil {
		return
	}
	s.plans.Put(p.id, p.exposureID, p.createdBy, p)
}

func ownedProxyName(exposureID, hostname, proxyType string) string {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(hostname))))
	return fmt.Sprintf("exp-%s-%s-%s", exposureID, hex.EncodeToString(h[:4]), proxyType)
}

func proxyIdentityKey(serverID, name string) string {
	return serverID + "\x00" + name
}

func dnsTupleKey(providerID, zone, name, recType string) string {
	return strings.TrimSpace(providerID) + "\x00" +
		strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), ".")) + "\x00" +
		strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".")) + "\x00" +
		strings.ToUpper(strings.TrimSpace(recType))
}

func routeDTOToChangeState(rt ingress.RouteDTO, owner string) *ingress.OwnedRouteChangeState {
	return &ingress.OwnedRouteChangeState{
		Owner:                 owner,
		Hostname:              rt.Hostname,
		Upstream:              rt.Upstream,
		UpstreamTLSSkipVerify: rt.UpstreamTLSSkipVerify,
		Access:                rt.Access,
		BasicAuthSecretID:     rt.BasicAuthSecretID,
		AllowAdminUI:          rt.AllowAdminUI,
		Enabled:               rt.Enabled,
	}
}

func routeStateEqual(a, b *ingress.OwnedRouteChangeState) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Hostname, b.Hostname) &&
		a.Upstream == b.Upstream &&
		a.UpstreamTLSSkipVerify == b.UpstreamTLSSkipVerify &&
		a.Access == b.Access &&
		a.BasicAuthSecretID == b.BasicAuthSecretID &&
		a.AllowAdminUI == b.AllowAdminUI &&
		a.Enabled == b.Enabled
}

func proxyDTOToChangeState(p tunnel.ProxyDTO, owner string) *tunnel.OwnedProxyChangeState {
	return &tunnel.OwnedProxyChangeState{
		Owner:                owner,
		ServerID:             p.ServerID,
		Name:                 p.Name,
		ProxyType:            p.ProxyType,
		LocalIP:              p.LocalIP,
		LocalPort:            p.LocalPort,
		CustomDomains:        append([]string(nil), p.CustomDomains...),
		ProxyProtocolVersion: extractProxyProtocolVersion(p.Transport),
		Description:          p.Description,
		Enabled:              p.Enabled,
	}
}

func proxyStateEqual(a, b *tunnel.OwnedProxyChangeState) bool {
	if a == nil || b == nil {
		return false
	}
	if a.ServerID != b.ServerID || a.Name != b.Name || a.ProxyType != b.ProxyType ||
		a.LocalIP != b.LocalIP || a.LocalPort != b.LocalPort ||
		a.ProxyProtocolVersion != b.ProxyProtocolVersion || a.Enabled != b.Enabled {
		return false
	}
	if len(a.CustomDomains) != len(b.CustomDomains) {
		return false
	}
	for i := range a.CustomDomains {
		if !strings.EqualFold(a.CustomDomains[i], b.CustomDomains[i]) {
			return false
		}
	}
	return true
}

func extractProxyProtocolVersion(transport map[string]any) string {
	if len(transport) == 0 {
		return ""
	}
	v, ok := transport["proxyProtocolVersion"].(string)
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(v))
}

func (s *Service) dnsDTOToChangeState(r ddns.RecordDTO, owner string) *ddns.ChangeState {
	st := &ddns.ChangeState{
		ProviderID:    r.Provider,
		ProviderType:  r.ProviderType,
		Zone:          r.Zone,
		Name:          r.Name,
		Type:          r.Type,
		Value:         r.LastIP,
		TTL:           r.TTL,
		Proxied:       r.Proxied,
		RemoteID:      r.RemoteID,
		Owner:         owner,
		SourceKind:    r.SourceKind,
		VerifyNS:      r.VerifyNS,
		LocalRecordID: r.ID,
	}
	if s.ddns != nil && r.Source != "" {
		if srcDTO, err := s.ddns.GetIPSource(r.Source); err == nil && srcDTO != nil && strings.TrimSpace(srcDTO.OwnedBy) == "" {
			st.SourceKind = "existing"
			st.ExistingSourceID = srcDTO.ID
		}
	}
	if st.SourceKind == ipsource.KindStatic {
		st.StaticIP = r.LastIP
	}
	return st
}

func dnsLocalSourceMatches(existing ddns.RecordDTO, spec ddns.OwnedRecordSpec) bool {
	if spec.SourceKind == "existing" {
		return existing.Source == spec.ExistingSourceID
	}
	return existing.SourceKind == spec.SourceKind
}

func planHasEffectiveChanges(p *reconcile.Plan) bool {
	if p == nil {
		return false
	}
	for _, c := range p.Changes {
		if c.Op != reconcile.OpNoop {
			return true
		}
	}
	return false
}

func groupPlanChanges(changes []reconcile.Change) []ModulePlanGroup {
	order := []string{acme.ModuleName, ingress.ModuleName, tunnel.ModuleName, ddns.ModuleName}
	byMod := make(map[string][]reconcile.Change)
	for _, c := range changes {
		byMod[c.Module] = append(byMod[c.Module], c)
	}
	groups := make([]ModulePlanGroup, 0, len(byMod))
	seen := make(map[string]struct{})
	for _, m := range order {
		if list, ok := byMod[m]; ok && len(list) > 0 {
			groups = append(groups, ModulePlanGroup{Module: m, Changes: list})
			seen[m] = struct{}{}
		}
	}
	for m, list := range byMod {
		if _, ok := seen[m]; !ok && len(list) > 0 {
			groups = append(groups, ModulePlanGroup{Module: m, Changes: list})
		}
	}
	return groups
}
