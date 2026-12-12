package exposure

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/tunnel"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type desiredDNSItem struct {
	spec         ddns.OwnedRecordSpec
	providerType string
	resolvedIP   string
	staticV6Warn bool
}

type desiredCertPlan struct {
	needed      bool
	reusedCert  *acme.CertificateDTO // 非空表示复用现有证书（含外部证书或自身已有有效证书）
	reusedOwned bool                 // 若为自身已有有效证书则不标为外部复用，且保留不删
	domains     []string
	accountID   string
	dnsProvider string
}

// PreviewPlan 生成 Exposure 的聚合变更计划预览（严格只读，不落库、不触发外部写操作，M3d §4）。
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
	owner := OwnerKey(expRec.Id)
	hostname := expRec.GetString("hostname")

	planID := newRandomID("expp_")
	plan := &reconcile.Plan{
		ID:     planID,
		Source: owner,
	}

	var dnsPreviews []DNSPreviewItem
	// 逆序拆除（§4.3 / M6b D12）：ddns → port_mapping → tunnel → ingress → (delete 时) acme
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

	var warnings []string
	var pmPreview *PortMappingPreviewInfo
	if ownedPM != nil && s.portMappings != nil {
		if avail := s.portMappings.EvaluatePortForwardAvailability(ctx); !avail.SwitchEnabled {
			if w := portMappingSwitchDisabledWarning(ownedPM); w != "" {
				warnings = append(warnings, w)
			}
		}
		pmDelChanges, pmErr := s.portMappings.PlanDeleteOwnedPortMappings(ctx, owner)
		if pmErr != nil {
			return nil, pmErr
		}
		plan.Changes = append(plan.Changes, pmDelChanges...)
		pmPreview = &PortMappingPreviewInfo{
			Op:              reconcile.OpDelete,
			IGDLocationHost: ownedPM.IGDLocationHost,
			ExternalPort:    ownedPM.ExternalPort,
			InternalClient:  ownedPM.InternalClient,
			InternalPort:    ownedPM.InternalPort,
			Protocol:        ownedPM.Protocol,
			LeaseSeconds:    ownedPM.LeaseSeconds,
			Description:     ownedPM.Description,
		}
	}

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

	var certPreview *CertPreviewInfo
	if action == PlanActionDelete {
		// 删除 Exposure 时连同 owned 证书一起删除（私钥删除后无法恢复，故 Reversible=false）。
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
			certPreview = &CertPreviewInfo{Mode: "none"}
		}
	} else {
		// 禁用（disable）时保留 owned 证书（§4.3），避免重新启用时再次签发。
		if len(ownedCerts) > 0 {
			c := ownedCerts[0]
			certPreview = &CertPreviewInfo{
				Mode:          "keep",
				CertificateID: c.ID,
				Domains:       append([]string(nil), c.Domains...),
				OwnedBy:       c.OwnedBy,
				NotAfter:      c.NotAfter,
			}
		} else {
			certPreview = &CertPreviewInfo{Mode: "none"}
		}
	}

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
	strategy := expRec.GetString("strategy")
	tlsMode := expRec.GetString("tls_mode")
	access := expRec.GetString("access")
	basicAuth := expRec.GetString("basic_auth")
	allowAdminUI := expRec.GetBool("allow_admin_ui")
	dnsProviderID := expRec.GetString("dns_provider")
	dnsTTL := expRec.GetInt("dns_ttl")
	if dnsTTL <= 0 {
		dnsTTL = ddns.DefaultTTL
	}
	dnsProxied := expRec.GetBool("dns_proxied")

	svcScheme := svcRec.GetString("scheme")
	svcHost := svcRec.GetString("host")
	svcPort := svcRec.GetInt("port")
	svcSkipVerify := svcRec.GetBool("upstream_tls_skip_verify")

	// 二次校验组合约束与管理界面保护（防止 Service 或系统配置在草稿保存后发生变化）
	if tlsMode == TLSModePassthrough && svcScheme != "https" {
		return nil, fmt.Errorf("%w: tls_mode=passthrough requires an https service (current service %q is %s)", ErrPrecheckFailed, svcRec.GetString("name"), svcScheme)
	}
	if !allowAdminUI && s.ingress != nil {
		if err := s.ingress.CheckAdminUIProtection(ctx, svcHost, svcPort); err != nil {
			if errors.Is(err, ingress.ErrAdminUIProtected) {
				return nil, ErrAdminUIProtected
			}
			return nil, fmt.Errorf("%w: %v", ErrPrecheckFailed, err)
		}
	}

	// 二次校验 hostname 与 dns_provider zone 归属（§2.2 / A1）
	if s.ddns == nil {
		return nil, fmt.Errorf("%w: ddns manager unavailable", ErrPrecheckFailed)
	}
	dnsZone, provType, err := s.ddns.ResolveZoneForHostname(ctx, dnsProviderID, hostname)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPrecheckFailed, err)
	}

	frpInfo := s.resolveFRPInfoFromRecord(ctx, expRec)
	var warnings []string

	// 1. 解析实际策略并校验策略前提（§4.2 / §5.2 / M6b D3–D10）
	var (
		resolvedStrategy string
		resolveReason    string
		ipv6Port         int
		pfExternalPort   int
		pfInternalPort   int
		pfPlanResult     *device.PortMappingPlanResult
		frpVhostPort     int
		frpPublicIPv4    string
		frpPublicIPv6    string
	)
	if frpInfo != nil {
		frpPublicIPv4 = strings.TrimSpace(frpInfo.publicIPv4)
		frpPublicIPv6 = strings.TrimSpace(frpInfo.publicIPv6)
	}
	if frpPublicIPv4 == "" {
		frpPublicIPv4 = strings.TrimSpace(expRec.GetString("frp_public_ipv4"))
	}
	if frpPublicIPv6 == "" {
		frpPublicIPv6 = strings.TrimSpace(expRec.GetString("frp_public_ipv6"))
	}

	switch strategy {
	case StrategyAuto:
		autoRes, aErr := s.resolveAutoStrategy(ctx, expRec, frpInfo)
		if aErr != nil {
			return nil, aErr
		}
		resolvedStrategy = autoRes.resolvedStrategy
		resolveReason = autoRes.resolveReason
		ipv6Port = autoRes.ipv6Port
		warnings = append(warnings, autoRes.warnings...)
		if frpInfo != nil {
			frpVhostPort = frpInfo.vhostHTTPSPort
		}

	case StrategyFRP:
		frpChk := s.evaluateFRPForStrategy(ctx, expRec, frpInfo)
		if !frpChk.available {
			return nil, fmt.Errorf("%w: %s", ErrPrecheckFailed, frpChk.reason)
		}
		resolvedStrategy = StrategyFRP
		frpVhostPort = frpChk.vhostPort
		frpPublicIPv4 = frpChk.publicIPv4

	case StrategyIPv6:
		port, w, v6Err := s.resolveExplicitIPv6Port(ctx, 0)
		if v6Err != nil {
			return nil, v6Err
		}
		resolvedStrategy = StrategyIPv6
		ipv6Port = port
		warnings = append(warnings, w...)
		warnings = append(warnings, "仅 IPv6 直连生效，纯 IPv4 访客不可达")

	case StrategyHybrid:
		frpChk := s.evaluateFRPForStrategy(ctx, expRec, frpInfo)
		if !frpChk.available {
			return nil, fmt.Errorf("%w: hybrid strategy requires frp: %s", ErrPrecheckFailed, frpChk.reason)
		}
		port, w, v6Err := s.resolveExplicitIPv6Port(ctx, frpChk.vhostPort)
		if v6Err != nil {
			return nil, v6Err
		}
		resolvedStrategy = StrategyHybrid
		ipv6Port = port
		frpVhostPort = frpChk.vhostPort
		frpPublicIPv4 = frpChk.publicIPv4
		warnings = append(warnings, w...)

	case StrategyPortForward:
		if tlsMode != TLSModeACME {
			return nil, fmt.Errorf("%w: strategy=port_forward only supports tls_mode=acme", ErrPrecheckFailed)
		}
		if access != AccessPublic && access != AccessBasicAuth {
			return nil, fmt.Errorf("%w: strategy=port_forward only supports access=public or basic_auth", ErrPrecheckFailed)
		}
		if s.portMappings == nil || s.ingress == nil {
			return nil, fmt.Errorf("%w: port_mapping or ingress module unavailable", ErrPrecheckFailed)
		}
		// D5：由 ingress 只读查询接受局域网 IPv4 的 direct 监听端口，绝不在 exposure 里解析 ingress 设置。
		v4Ports, allDirectPorts, dErr := s.ingress.DirectIPv4ListenPorts(ctx, "")
		if dErr != nil {
			return nil, fmt.Errorf("%w: inspect ingress direct listen ports: %v", ErrPrecheckFailed, dErr)
		}
		if len(allDirectPorts) == 0 {
			return nil, fmt.Errorf("%w: ingress direct_listen is not configured", ErrPrecheckFailed)
		}
		if len(v4Ports) == 0 {
			return nil, &device.PortMappingError{
				ReasonCode: device.ReasonInternalPortIPv6Only,
				Message:    "ingress direct_listen only binds IPv6 or loopback addresses; port_forward requires an IPv4-accessible direct port",
			}
		}
		pfInternalPort = v4Ports[0]
		pfExternalPort = expRec.GetInt("pf_external_port")
		if pfExternalPort == 0 {
			pfExternalPort = pfInternalPort
		}
		// D6 / D7 / D8：Plan 阶段执行全局开关 + 门槛 G (a–d) + 冲突检查。
		pmRes, pmErr := s.portMappings.PlanPortMapping(ctx, owner, pfExternalPort, pfInternalPort)
		if pmErr != nil {
			return nil, pmErr
		}
		// D5 精检：结合物理网卡局域网 IPv4 复核所选内部端口是否真正接受该 IPv4 入站连接。
		acceptsActual, aErr := s.ingress.DirectPortAcceptsIPv4(ctx, pfInternalPort, pmRes.InternalClient)
		if aErr != nil {
			return nil, fmt.Errorf("%w: check ingress direct IPv4 port: %v", ErrPrecheckFailed, aErr)
		}
		if !acceptsActual {
			matched := 0
			for _, candidate := range v4Ports[1:] {
				if okCand, cErr := s.ingress.DirectPortAcceptsIPv4(ctx, candidate, pmRes.InternalClient); cErr == nil && okCand {
					matched = candidate
					break
				}
			}
			if matched == 0 {
				return nil, &device.PortMappingError{
					ReasonCode: device.ReasonInternalPortIPv6Only,
					Message:    fmt.Sprintf("ingress direct port %d cannot accept connections on NAS LAN IPv4 %s", pfInternalPort, pmRes.InternalClient),
				}
			}
			pfInternalPort = matched
			if expRec.GetInt("pf_external_port") == 0 {
				pfExternalPort = pfInternalPort
			}
			pmRes, pmErr = s.portMappings.PlanPortMapping(ctx, owner, pfExternalPort, pfInternalPort)
			if pmErr != nil {
				return nil, pmErr
			}
		}
		resolvedStrategy = StrategyPortForward
		resolveReason = fmt.Sprintf("UPnP 端口映射 %d/TCP -> %s:%d（公网 WAN %s）", pfExternalPort, pmRes.InternalClient, pfInternalPort, pmRes.WANIPv4)
		pfPlanResult = pmRes

	default:
		return nil, fmt.Errorf("%w: unsupported strategy %q", ErrInvalidInput, strategy)
	}

	if tlsMode == TLSModePassthrough || tlsMode == TLSModeNone {
		warnings = append(warnings, "简单模式绕过 ingress，不提供访问控制与独立 TLS 终止")
	}

	// 2. 推导各模块期望对象
	// 2a. ACME 证书（仅 tls_mode=acme 需要，D6：优先复用）
	certPlan, err := s.resolveDesiredCert(ctx, owner, hostname, tlsMode, expRec.GetString("acme_account"), dnsProviderID)
	if err != nil {
		return nil, err
	}

	// 2b. Ingress 路由（仅 tls_mode=acme 需要；passthrough/none 绕过 ingress）
	var desiredRoute *ingress.OwnedRouteChangeState
	if tlsMode == TLSModeACME {
		desiredRoute = &ingress.OwnedRouteChangeState{
			Owner:                 owner,
			Hostname:              hostname,
			Upstream:              formatUpstreamURL(svcScheme, svcHost, svcPort),
			UpstreamTLSSkipVerify: svcScheme == "https" && svcSkipVerify,
			Access:                access,
			BasicAuthSecretID:     basicAuth,
			AllowAdminUI:          allowAdminUI,
			Enabled:               true,
		}
	}

	// 2c. Tunnel frp 代理（仅 frp / hybrid 需要）
	var desiredProxy *tunnel.OwnedProxyChangeState
	if resolvedStrategy == StrategyFRP || resolvedStrategy == StrategyHybrid {
		frpServerID := expRec.GetString("frp_server")
		proxyType := "https"
		localIP := svcHost
		localPort := svcPort
		ppv := ""
		if tlsMode == TLSModeACME {
			ingHost, ingPort, ok := s.ingress.FRPListenHostPort(ctx)
			if !ok {
				return nil, fmt.Errorf("%w: ingress frp_listen is not configured", ErrPrecheckFailed)
			}
			proxyType = "https"
			localIP = ingHost
			localPort = ingPort
			ppv = "v2"
		} else if tlsMode == TLSModePassthrough {
			proxyType = "https"
		} else if tlsMode == TLSModeNone {
			proxyType = "http"
		}
		desiredProxy = &tunnel.OwnedProxyChangeState{
			Owner:                owner,
			ServerID:             frpServerID,
			Name:                 ownedProxyName(expRec.Id, hostname, proxyType),
			ProxyType:            proxyType,
			LocalIP:              localIP,
			LocalPort:            localPort,
			CustomDomains:        []string{hostname},
			ProxyProtocolVersion: ppv,
			Description:          fmt.Sprintf("Managed by exposure %s (%s)", expRec.Id, hostname),
			Enabled:              true,
		}
	}

	// 2d. DDNS 记录（§5.1）
	desiredDNS, err := s.resolveDesiredDNS(ctx, expRec, resolvedStrategy, dnsProviderID, dnsZone, provType, hostname, dnsTTL, dnsProxied, frpPublicIPv4, frpPublicIPv6)
	if err != nil {
		return nil, err
	}
	for _, d := range desiredDNS {
		if d.staticV6Warn {
			warnings = append(warnings, "已选择静态 IPv6 来源，IPv6 前缀变化时需手动更新")
		}
	}

	// 3. §4.2 三类同名冲突预检（命中任一即返回 409 并列出全部冲突，不写任何对象）
	if err := s.checkAllManualConflicts(owner, desiredRoute, desiredProxy, desiredDNS); err != nil {
		return nil, err
	}

	// 4. 生成两阶段有序聚合 Plan（§4.3）
	//   Phase 1（准备与切换）：acme → ingress → tunnel → ddns
	//   Phase 2（清理旧对象）：ddns → tunnel → ingress → acme
	planID := newRandomID("expp_")
	plan := &reconcile.Plan{
		ID:     planID,
		Source: owner,
	}

	var (
		certPreview        *CertPreviewInfo
		frpPreview         *FRPProxyPreviewInfo
		portMappingPreview *PortMappingPreviewInfo
		dnsPreviews        []DNSPreviewItem
		overwriteRecs      []OverwriteRecordSummary
		dnsChecks          []plannedDNSCheck
		retainedCertIDs    = make(map[string]struct{})
		reusedExternalID   string
	)

	// --- Phase 1.1: ACME ---
	if certPlan.needed {
		if certPlan.reusedCert != nil {
			c := certPlan.reusedCert
			if certPlan.reusedOwned {
				retainedCertIDs[c.ID] = struct{}{}
			} else {
				reusedExternalID = c.ID
			}
			st := &acme.OwnedCertChangeState{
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
				Before:     st,
				After:      st,
				Reversible: false,
			})
			certPreview = &CertPreviewInfo{
				Mode:          "reuse",
				CertificateID: c.ID,
				Domains:       append([]string(nil), c.Domains...),
				OwnedBy:       c.OwnedBy,
				NotAfter:      c.NotAfter,
			}
		} else {
			// 若已有同域名的未签发 owned 证书，也保留其 ID，防止 Phase 2 误删
			var existingPending *acme.CertificateDTO
			for i := range ownedCerts {
				if len(ownedCerts[i].Domains) == 1 && strings.EqualFold(ownedCerts[i].Domains[0], hostname) {
					existingPending = &ownedCerts[i]
					retainedCertIDs[ownedCerts[i].ID] = struct{}{}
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
			certPreview = &CertPreviewInfo{
				Mode:          "issue",
				CertificateID: after.CertID,
				Domains:       append([]string(nil), certPlan.domains...),
				OwnedBy:       owner,
			}
		}
	} else {
		certPreview = &CertPreviewInfo{Mode: "none"}
	}

	// --- Phase 1.2: Ingress ---
	var matchedRouteHost string
	if desiredRoute != nil {
		matchedRouteHost = desiredRoute.Hostname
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
		} else {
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
			} else {
				plan.Changes = append(plan.Changes, reconcile.Change{
					Module:     ingress.ModuleName,
					Target:     target,
					Op:         reconcile.OpUpdate,
					Before:     before,
					After:      desiredRoute,
					Reversible: true,
				})
			}
		}
	}

	// --- Phase 1.3: Tunnel ---
	var matchedProxyKey string
	if desiredProxy != nil {
		matchedProxyKey = proxyIdentityKey(desiredProxy.ServerID, desiredProxy.Name)
		var existing *tunnel.ProxyDTO
		for i := range ownedProxies {
			if proxyIdentityKey(ownedProxies[i].ServerID, ownedProxies[i].Name) == matchedProxyKey {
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
		frpPreview = &FRPProxyPreviewInfo{
			Op:                   op,
			ServerID:             desiredProxy.ServerID,
			Name:                 desiredProxy.Name,
			ProxyType:            desiredProxy.ProxyType,
			Target:               joinHostPort(desiredProxy.LocalIP, desiredProxy.LocalPort),
			ProxyProtocolVersion: desiredProxy.ProxyProtocolVersion,
		}
	}

	// --- Phase 1.3b: UPnP Port Mapping（D12 顺序：ACME → ingress → port_mapping → DNS） ---
	if pfPlanResult != nil {
		plan.Changes = append(plan.Changes, pfPlanResult.Changes...)
		pmOp := reconcile.OpCreate
		for _, ch := range pfPlanResult.Changes {
			if ch.Op == reconcile.OpCreate || ch.Op == reconcile.OpUpdate {
				pmOp = ch.Op
			}
		}
		portMappingPreview = &PortMappingPreviewInfo{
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

	// --- Phase 1.4: DDNS（最后写入，先准备数据路径再引导访客，§4.3） ---
	desiredDNSKeys := make(map[string]struct{}, len(desiredDNS))
	for _, d := range desiredDNS {
		key := dnsTupleKey(d.spec.ProviderID, d.spec.Zone, d.spec.Name, d.spec.Type)
		desiredDNSKeys[key] = struct{}{}

		var existingLocal *ddns.RecordDTO
		for i := range ownedDNS {
			if dnsTupleKey(ownedDNS[i].Provider, ownedDNS[i].Zone, ownedDNS[i].Name, ownedDNS[i].Type) == key {
				existingLocal = &ownedDNS[i]
				break
			}
		}

		knownRemoteID := ""
		if existingLocal != nil {
			knownRemoteID = existingLocal.RemoteID
		}
		remote, rErr := s.ddns.InspectRemoteRecord(ctx, d.spec.ProviderID, d.spec.Zone, d.spec.Name, d.spec.Type, knownRemoteID)
		if rErr != nil {
			return nil, fmt.Errorf("inspect remote DNS record %s/%s: %w", d.spec.Name, d.spec.Type, rErr)
		}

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

		target := fmt.Sprintf("dns:%s:%s/%s", d.providerType, d.spec.Name, d.spec.Type)
		var (
			change     reconcile.Change
			prevVal    string
			overwrites bool
		)

		switch {
		case existingLocal == nil && remote == nil:
			change = reconcile.Change{
				Module:     ddns.ModuleName,
				Target:     target,
				Op:         reconcile.OpCreate,
				Before:     nil,
				After:      after,
				Reversible: true,
			}

		case existingLocal == nil && remote != nil:
			// 远端存在非 ohmynet 管理的同名同类型记录（A3 / B1）：标记覆盖，携带 ExistingRemote 与 Before(Owner="")，
			// 使 Apply 校验 ID 一致性且回滚时恢复原值并移除本地记录。
			overwrites = true
			prevVal = remote.Value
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
			change = reconcile.Change{
				Module:     ddns.ModuleName,
				Target:     target,
				Op:         reconcile.OpUpdate,
				Before:     before,
				After:      after,
				Reversible: true,
			}
			overwriteRecs = append(overwriteRecs, OverwriteRecordSummary{
				ProviderID: d.spec.ProviderID,
				Zone:       d.spec.Zone,
				Name:       d.spec.Name,
				Type:       d.spec.Type,
				OldValue:   remote.Value,
				NewValue:   d.resolvedIP,
				RemoteID:   remote.ID,
			})

		default:
			// 本地已存在同 owner 的受管 DNS 记录
			before := s.dnsDTOToChangeState(*existingLocal, owner)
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
				change = reconcile.Change{
					Module:     ddns.ModuleName,
					Target:     target,
					Op:         reconcile.OpNoop,
					Before:     before,
					After:      after,
					Reversible: false,
				}
			} else {
				change = reconcile.Change{
					Module:     ddns.ModuleName,
					Target:     target,
					Op:         reconcile.OpUpdate,
					Before:     before,
					After:      after,
					Reversible: true,
				}
			}
		}

		idx := len(plan.Changes)
		plan.Changes = append(plan.Changes, change)
		dnsPreviews = append(dnsPreviews, DNSPreviewItem{
			Op:                change.Op,
			ProviderID:        d.spec.ProviderID,
			Zone:              d.spec.Zone,
			Name:              d.spec.Name,
			Type:              d.spec.Type,
			Value:             d.resolvedIP,
			PreviousValue:     prevVal,
			TTL:               d.spec.TTL,
			Proxied:           d.spec.Proxied,
			OverwriteExisting: overwrites,
		})
		if existingLocal == nil {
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
			dnsChecks = append(dnsChecks, chk)
		}
	}

	// --- Phase 2: 清理不再需要的旧 owned 对象（逆序：ddns → port_mapping → tunnel → ingress → acme） ---
	for _, r := range ownedDNS {
		key := dnsTupleKey(r.Provider, r.Zone, r.Name, r.Type)
		if _, keep := desiredDNSKeys[key]; keep {
			continue
		}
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

	if ownedPM != nil && pfPlanResult == nil && s.portMappings != nil {
		if avail := s.portMappings.EvaluatePortForwardAvailability(ctx); !avail.SwitchEnabled {
			if w := portMappingSwitchDisabledWarning(ownedPM); w != "" {
				warnings = append(warnings, w)
			}
		}
		delChanges, delErr := s.portMappings.PlanDeleteOwnedPortMappings(ctx, owner)
		if delErr != nil {
			return nil, delErr
		}
		plan.Changes = append(plan.Changes, delChanges...)
	}

	for _, p := range ownedProxies {
		if matchedProxyKey != "" && proxyIdentityKey(p.ServerID, p.Name) == matchedProxyKey {
			continue
		}
		st := proxyDTOToChangeState(p, owner)
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     tunnel.ModuleName,
			Target:     fmt.Sprintf("tunnel:%s:%s", p.ServerID, p.Name),
			Op:         reconcile.OpDelete,
			Before:     st,
			After:      nil,
			Reversible: true,
		})
	}

	for _, rt := range ownedRoutes {
		if matchedRouteHost != "" && strings.EqualFold(rt.Hostname, matchedRouteHost) {
			continue
		}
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

	for _, c := range ownedCerts {
		if _, keep := retainedCertIDs[c.ID]; keep {
			continue
		}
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
	}

	if len(overwriteRecs) > 0 {
		warnings = append(warnings, fmt.Sprintf("远端存在 %d 条非 ohmynet 管理的同名 DNS 记录，Apply 时需显式勾选覆盖确认（confirm_overwrite=true）", len(overwriteRecs)))
	}
	plan.Warns = append([]string(nil), warnings...)

	mihomoInfo := s.buildMihomoPreview(ctx, expRec.GetBool("mihomo_link"), hostname, action)
	frpHTTPSPort := frpVhostPort
	frpHTTPPort := 0
	if tlsMode == TLSModeNone {
		frpHTTPPort = frpVhostPort
		frpHTTPSPort = 0
	}
	visitorURLs := computeVisitorURLs(resolvedStrategy, tlsMode, hostname, frpHTTPSPort, frpHTTPPort, ipv6Port, pfExternalPort)

	expiresAt := s.now().Add(s.planTTL)
	preview := &PlanPreviewDTO{
		PlanID:            planID,
		ExposureID:        expRec.Id,
		Action:            action,
		ResolvedStrategy:  resolvedStrategy,
		ResolveReason:     resolveReason,
		IPv6Port:          ipv6Port,
		PFExternalPort:    pfExternalPort,
		PFInternalPort:    pfInternalPort,
		PlanFingerprint:   fingerprint,
		ExpiresAt:         expiresAt,
		HasChanges:        planHasEffectiveChanges(plan) || !expRec.GetBool("enabled") || expRec.GetString("resolved_strategy") != resolvedStrategy,
		OverwriteExisting: len(overwriteRecs) > 0,
		OverwriteRecords:  overwriteRecs,
		Certificate:       certPreview,
		FRPProxy:          frpPreview,
		PortMapping:       portMappingPreview,
		DNSRecords:        dnsPreviews,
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
		resolvedStrategy: resolvedStrategy,
		resolveReason:    resolveReason,
		ipv6Port:         ipv6Port,
		pfExternalPort:   pfExternalPort,
		pfInternalPort:   pfInternalPort,
		reusedCertID:     reusedExternalID,
		dnsChecks:        dnsChecks,
		plan:             plan,
		preview:          preview,
	})
	return preview, nil
}

func (s *Service) resolveDesiredCert(ctx context.Context, owner, hostname, tlsMode, accountID, dnsProviderID string) (desiredCertPlan, error) {
	if tlsMode != TLSModeACME {
		return desiredCertPlan{needed: false}, nil
	}
	if s.acme == nil {
		return desiredCertPlan{}, fmt.Errorf("%w: acme manager unavailable", ErrPrecheckFailed)
	}
	// D6：优先查找覆盖 hostname 的有效证书（精确匹配优先于单层通配，任何所有者均算）
	covering, err := s.acme.FindCoveringCertificate(ctx, hostname)
	if err != nil {
		return desiredCertPlan{}, fmt.Errorf("find covering certificate: %w", err)
	}
	if covering != nil {
		return desiredCertPlan{
			needed:      true,
			reusedCert:  covering,
			reusedOwned: strings.TrimSpace(covering.OwnedBy) == owner,
		}, nil
	}

	// 需要新签证书：校验 acme_account 和 dns_provider 可用（§4.2）
	accID := strings.TrimSpace(accountID)
	if accID == "" {
		return desiredCertPlan{}, fmt.Errorf("%w: tls_mode=acme requires acme_account when no existing valid certificate covers %q", ErrPrecheckFailed, hostname)
	}
	if _, err := s.acme.GetAccount(ctx, accID); err != nil {
		return desiredCertPlan{}, fmt.Errorf("%w: acme_account %q is unavailable: %v", ErrPrecheckFailed, accID, err)
	}
	if strings.TrimSpace(dnsProviderID) == "" {
		return desiredCertPlan{}, fmt.Errorf("%w: dns_provider is required for ACME DNS-01 issuance", ErrPrecheckFailed)
	}
	return desiredCertPlan{
		needed:      true,
		domains:     []string{hostname},
		accountID:   accID,
		dnsProvider: dnsProviderID,
	}, nil
}

func (s *Service) resolveDesiredDNS(
	ctx context.Context,
	expRec *core.Record,
	resolvedStrategy, providerID, zone, provType, hostname string,
	ttl int,
	proxied bool,
	frpPublicIPv4, frpPublicIPv6 string,
) ([]desiredDNSItem, error) {
	effProxied := proxied && provType == provider.TypeCloudflare
	var items []desiredDNSItem

	addStatic := func(recType, ip string) error {
		spec := ddns.OwnedRecordSpec{
			ProviderID: providerID,
			Zone:       zone,
			Name:       hostname,
			Type:       recType,
			SourceKind: ipsource.KindStatic,
			StaticIP:   ip,
			TTL:        ttl,
			Proxied:    effProxied,
			VerifyNS:   true,
		}
		resolved, err := s.ddns.ResolveOwnedSpecIP(ctx, spec)
		if err != nil {
			return fmt.Errorf("%w: resolve %s record IP: %v", ErrPrecheckFailed, recType, err)
		}
		items = append(items, desiredDNSItem{
			spec:         spec,
			providerType: provType,
			resolvedIP:   resolved,
		})
		return nil
	}

	addNASIPv6 := func() error {
		v6SrcID := strings.TrimSpace(expRec.GetString("ipv6_ip_source"))
		spec := ddns.OwnedRecordSpec{
			ProviderID: providerID,
			Zone:       zone,
			Name:       hostname,
			Type:       "AAAA",
			SourceKind: ipsource.KindInterface,
			TTL:        ttl,
			Proxied:    effProxied,
			VerifyNS:   true,
		}
		staticWarn := false
		if v6SrcID != "" {
			srcDTO, err := s.ddns.GetIPSource(v6SrcID)
			if err != nil {
				return fmt.Errorf("%w: referenced ipv6_ip_source %q not found", ErrPrecheckFailed, v6SrcID)
			}
			if srcDTO.OwnedBy != "" {
				return fmt.Errorf("%w: ipv6_ip_source %q is owned by %q", ErrPrecheckFailed, srcDTO.Name, srcDTO.OwnedBy)
			}
			if srcDTO.Family != 6 || (srcDTO.Kind != ipsource.KindInterface && srcDTO.Kind != ipsource.KindStatic) {
				return fmt.Errorf("%w: ipv6_ip_source %q must be IPv6 interface or static", ErrPrecheckFailed, srcDTO.Name)
			}
			spec.SourceKind = "existing"
			spec.ExistingSourceID = v6SrcID
			staticWarn = srcDTO.Kind == ipsource.KindStatic
		}
		resolved, err := s.ddns.ResolveOwnedSpecIP(ctx, spec)
		if err != nil {
			return fmt.Errorf("%w: resolve NAS IPv6 address for AAAA record: %v", ErrPrecheckFailed, err)
		}
		items = append(items, desiredDNSItem{
			spec:         spec,
			providerType: provType,
			resolvedIP:   resolved,
			staticV6Warn: staticWarn,
		})
		return nil
	}

	switch resolvedStrategy {
	case StrategyFRP:
		if err := addStatic("A", frpPublicIPv4); err != nil {
			return nil, err
		}
		if expRec.GetBool("frp_enable_ipv6") && strings.TrimSpace(frpPublicIPv6) != "" {
			if err := addStatic("AAAA", frpPublicIPv6); err != nil {
				return nil, err
			}
		}
	case StrategyIPv6:
		if err := addNASIPv6(); err != nil {
			return nil, err
		}
	case StrategyHybrid:
		if err := addStatic("A", frpPublicIPv4); err != nil {
			return nil, err
		}
		if err := addNASIPv6(); err != nil {
			return nil, err
		}
	case StrategyPortForward:
		// M6b D11：port_forward 只建单条 A 记录，来源为 ipsource.KindUPnPWAN（由 DDNS 跟随路由器公网 WAN 地址）。
		spec := ddns.OwnedRecordSpec{
			ProviderID: providerID,
			Zone:       zone,
			Name:       hostname,
			Type:       "A",
			SourceKind: ipsource.KindUPnPWAN,
			TTL:        ttl,
			Proxied:    effProxied,
			VerifyNS:   true,
		}
		resolved, err := s.ddns.ResolveOwnedSpecIP(ctx, spec)
		if err != nil {
			return nil, fmt.Errorf("%w: resolve UPnP WAN IPv4 for A record: %v", ErrPrecheckFailed, err)
		}
		items = append(items, desiredDNSItem{
			spec:         spec,
			providerType: provType,
			resolvedIP:   resolved,
		})
	}
	return items, nil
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
		for _, domain := range desiredProxy.CustomDomains {
			ce, err := s.tunnel.CheckManualProxyConflict(desiredProxy.ServerID, domain, owner)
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

// computeExposureFingerprint 计算 Exposure、Service、派生 agent 配置、被复用证书与相关模块所有者对象的稳定 SHA-256 摘要（§4.4 / S1）。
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

	cList := make([]fpCert, 0, len(certs))
	for _, c := range certs {
		cList = append(cList, fpCert{
			ID: c.ID, Domains: c.Domains, Status: c.Status, Account: c.AccountID, Prov: c.DNSProviderID, NotAft: c.NotAfter,
		})
	}
	sort.Slice(cList, func(i, j int) bool { return cList[i].ID < cList[j].ID })

	rList := make([]fpRoute, 0, len(routes))
	for _, r := range routes {
		rList = append(rList, fpRoute{
			ID: r.ID, Host: r.Hostname, Upstream: r.Upstream, Skip: r.UpstreamTLSSkipVerify,
			Access: r.Access, Auth: r.BasicAuthSecretID, Admin: r.AllowAdminUI, Enabled: r.Enabled,
		})
	}
	sort.Slice(rList, func(i, j int) bool { return rList[i].Host < rList[j].Host })

	pList := make([]fpProxy, 0, len(proxies))
	for _, p := range proxies {
		pList = append(pList, fpProxy{
			ID: p.ID, Server: p.ServerID, Name: p.Name, Type: p.ProxyType,
			IP: p.LocalIP, Port: p.LocalPort, Domains: p.CustomDomains,
			PPV: extractProxyProtocolVersion(p.Transport), Enabled: p.Enabled,
		})
	}
	sort.Slice(pList, func(i, j int) bool { return pList[i].Server+":"+pList[i].Name < pList[j].Server+":"+pList[j].Name })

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

	// S1：将从 agent 派生的公网 IP / vhost 端口以及可能被复用的外部有效证书一并纳入指纹，避免预览后漂移。
	var derivedFRP map[string]any
	if frpInfo := s.resolveFRPInfoFromRecord(ctx, expRec); frpInfo != nil && frpInfo.agentLinked {
		derivedFRP = map[string]any{
			"agent_id":         frpInfo.agentID,
			"public_ipv4":      frpInfo.publicIPv4,
			"public_ipv6":      frpInfo.publicIPv6,
			"vhost_https_port": frpInfo.vhostHTTPSPort,
			"vhost_http_port":  frpInfo.vhostHTTPPort,
		}
	}
	var coveringCert map[string]any
	if expRec.GetString("tls_mode") == TLSModeACME && s.acme != nil {
		if cov, cErr := s.acme.FindCoveringCertificate(ctx, expRec.GetString("hostname")); cErr == nil && cov != nil {
			coveringCert = map[string]any{
				"id":        cov.ID,
				"owned_by":  cov.OwnedBy,
				"status":    cov.Status,
				"not_after": cov.NotAfter,
			}
		}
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
	var fpPM *fpPortMapping
	if pm != nil {
		fpPM = &fpPortMapping{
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

	payload := map[string]any{
		"exposure": map[string]any{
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
		},
		"service": map[string]any{
			"id":                       svcRec.Id,
			"scheme":                   svcRec.GetString("scheme"),
			"host":                     svcRec.GetString("host"),
			"port":                     svcRec.GetInt("port"),
			"upstream_tls_skip_verify": svcRec.GetBool("upstream_tls_skip_verify"),
		},
		"derived_frp":   derivedFRP,
		"covering_cert": coveringCert,
		"certs":         cList,
		"routes":        rList,
		"proxies":       pList,
		"dns":           dList,
		"port_mapping":  fpPM,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// portMappingSwitchDisabledWarning 在全局 UPnP 开关关闭且存在受管映射时生成拆除预览提示（M6b review-1 S2）。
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

func (s *Service) storePendingPlan(p *pendingExposurePlan) {
	now := s.now()
	s.plansMu.Lock()
	for id, old := range s.plans {
		if now.After(old.expiresAt) || old.used {
			delete(s.plans, id)
		}
	}
	s.plans[p.id] = p
	s.plansMu.Unlock()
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

// _ ensures time import is retained when needed.
var _ = time.Second
