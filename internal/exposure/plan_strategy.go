package exposure

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/acme"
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

// resolvedApplyStrategy 保存 Apply Plan 阶段策略解析与前置校验后的输出。
type resolvedApplyStrategy struct {
	dnsZone          string
	provType         string
	resolvedStrategy string
	resolveReason    string
	ipv6Port         int
	pfExternalPort   int
	pfInternalPort   int
	pfPlanResult     *device.PortMappingPlanResult
	frpVhostPort     int
	frpPublicIPv4    string
	frpPublicIPv6    string
	warnings         []string
}

// desiredApplyResources 汇总一次 Apply 计划在各子模块中推导出的期望受管对象。
type desiredApplyResources struct {
	certPlan     desiredCertPlan
	desiredRoute *ingress.OwnedRouteChangeState
	desiredProxy *tunnel.OwnedProxyChangeState
	desiredDNS   []desiredDNSItem
	warnings     []string
}

// resolveApplyStrategyAndPrecheck 执行二次约束校验、DNS zone 归属校验与策略决议（auto/frp/ipv6/hybrid/port_forward）。
func (s *Service) resolveApplyStrategyAndPrecheck(
	ctx context.Context,
	owner string,
	expRec, svcRec *core.Record,
) (*resolvedApplyStrategy, error) {
	hostname := expRec.GetString("hostname")
	strategy := expRec.GetString("strategy")
	tlsMode := expRec.GetString("tls_mode")
	access := expRec.GetString("access")
	allowAdminUI := expRec.GetBool("allow_admin_ui")
	dnsProviderID := expRec.GetString("dns_provider")

	svcScheme := svcRec.GetString("scheme")
	svcHost := svcRec.GetString("host")
	svcPort := svcRec.GetInt("port")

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
	out := &resolvedApplyStrategy{
		dnsZone:  dnsZone,
		provType: provType,
	}
	if frpInfo != nil {
		out.frpPublicIPv4 = strings.TrimSpace(frpInfo.publicIPv4)
		out.frpPublicIPv6 = strings.TrimSpace(frpInfo.publicIPv6)
	}
	if out.frpPublicIPv4 == "" {
		out.frpPublicIPv4 = strings.TrimSpace(expRec.GetString("frp_public_ipv4"))
	}
	if out.frpPublicIPv6 == "" {
		out.frpPublicIPv6 = strings.TrimSpace(expRec.GetString("frp_public_ipv6"))
	}

	// 1. 解析实际策略并校验策略前提（§4.2 / §5.2 / M6b D3–D10）
	switch strategy {
	case StrategyAuto:
		autoRes, aErr := s.resolveAutoStrategy(ctx, expRec, frpInfo)
		if aErr != nil {
			return nil, aErr
		}
		out.resolvedStrategy = autoRes.resolvedStrategy
		out.resolveReason = autoRes.resolveReason
		out.ipv6Port = autoRes.ipv6Port
		out.warnings = append(out.warnings, autoRes.warnings...)
		if frpInfo != nil {
			out.frpVhostPort = frpInfo.vhostHTTPSPort
		}

	case StrategyFRP:
		frpChk := s.evaluateFRPForStrategy(ctx, expRec, frpInfo)
		if !frpChk.available {
			return nil, fmt.Errorf("%w: %s", ErrPrecheckFailed, frpChk.reason)
		}
		out.resolvedStrategy = StrategyFRP
		out.frpVhostPort = frpChk.vhostPort
		out.frpPublicIPv4 = frpChk.publicIPv4

	case StrategyIPv6:
		port, w, v6Err := s.resolveExplicitIPv6Port(ctx, 0)
		if v6Err != nil {
			return nil, v6Err
		}
		out.resolvedStrategy = StrategyIPv6
		out.ipv6Port = port
		out.warnings = append(out.warnings, w...)
		out.warnings = append(out.warnings, "仅 IPv6 直连生效，纯 IPv4 访客不可达")

	case StrategyHybrid:
		frpChk := s.evaluateFRPForStrategy(ctx, expRec, frpInfo)
		if !frpChk.available {
			return nil, fmt.Errorf("%w: hybrid strategy requires frp: %s", ErrPrecheckFailed, frpChk.reason)
		}
		port, w, v6Err := s.resolveExplicitIPv6Port(ctx, frpChk.vhostPort)
		if v6Err != nil {
			return nil, v6Err
		}
		out.resolvedStrategy = StrategyHybrid
		out.ipv6Port = port
		out.frpVhostPort = frpChk.vhostPort
		out.frpPublicIPv4 = frpChk.publicIPv4
		out.warnings = append(out.warnings, w...)

	case StrategyPortForward:
		if err := s.resolvePortForwardStrategy(ctx, owner, expRec, tlsMode, access, out); err != nil {
			return nil, err
		}

	default:
		return nil, fmt.Errorf("%w: unsupported strategy %q", ErrInvalidInput, strategy)
	}

	if tlsMode == TLSModePassthrough || tlsMode == TLSModeNone {
		out.warnings = append(out.warnings, "简单模式绕过 ingress，不提供访问控制与独立 TLS 终止")
	}
	return out, nil
}

func (s *Service) resolvePortForwardStrategy(
	ctx context.Context,
	owner string,
	expRec *core.Record,
	tlsMode, access string,
	out *resolvedApplyStrategy,
) error {
	if tlsMode != TLSModeACME {
		return fmt.Errorf("%w: strategy=port_forward only supports tls_mode=acme", ErrPrecheckFailed)
	}
	if access != AccessPublic && access != AccessBasicAuth {
		return fmt.Errorf("%w: strategy=port_forward only supports access=public or basic_auth", ErrPrecheckFailed)
	}
	if s.portMappings == nil || s.ingress == nil {
		return fmt.Errorf("%w: port_mapping or ingress module unavailable", ErrPrecheckFailed)
	}
	// D5：由 ingress 只读查询接受局域网 IPv4 的 direct 监听端口，绝不在 exposure 里解析 ingress 设置。
	v4Ports, allDirectPorts, dErr := s.ingress.DirectIPv4ListenPorts(ctx, "")
	if dErr != nil {
		return fmt.Errorf("%w: inspect ingress direct listen ports: %v", ErrPrecheckFailed, dErr)
	}
	if len(allDirectPorts) == 0 {
		return fmt.Errorf("%w: ingress direct_listen is not configured", ErrPrecheckFailed)
	}
	if len(v4Ports) == 0 {
		return &device.PortMappingError{
			ReasonCode: device.ReasonInternalPortIPv6Only,
			Message:    "ingress direct_listen only binds IPv6 or loopback addresses; port_forward requires an IPv4-accessible direct port",
		}
	}
	pfInternalPort := v4Ports[0]
	pfExternalPort := expRec.GetInt("pf_external_port")
	if pfExternalPort == 0 {
		pfExternalPort = pfInternalPort
	}
	// D6 / D7 / D8：Plan 阶段执行全局开关 + 门槛 G (a–d) + 冲突检查。
	pmRes, pmErr := s.portMappings.PlanPortMapping(ctx, owner, pfExternalPort, pfInternalPort)
	if pmErr != nil {
		return pmErr
	}
	// D5 精检：结合物理网卡局域网 IPv4 复核所选内部端口是否真正接受该 IPv4 入站连接。
	acceptsActual, aErr := s.ingress.DirectPortAcceptsIPv4(ctx, pfInternalPort, pmRes.InternalClient)
	if aErr != nil {
		return fmt.Errorf("%w: check ingress direct IPv4 port: %v", ErrPrecheckFailed, aErr)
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
			return &device.PortMappingError{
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
			return pmErr
		}
	}
	out.pfInternalPort = pfInternalPort
	out.pfExternalPort = pfExternalPort
	out.resolvedStrategy = StrategyPortForward
	out.resolveReason = fmt.Sprintf("UPnP 端口映射 %d/TCP -> %s:%d（公网 WAN %s）", pfExternalPort, pmRes.InternalClient, pfInternalPort, pmRes.WANIPv4)
	out.pfPlanResult = pmRes
	return nil
}

// buildDesiredApplyResources 根据决议后的策略推导 ACME、Ingress、Tunnel 与 DDNS 四类期望对象。
func (s *Service) buildDesiredApplyResources(
	ctx context.Context,
	owner string,
	expRec, svcRec *core.Record,
	st *resolvedApplyStrategy,
) (*desiredApplyResources, error) {
	hostname := expRec.GetString("hostname")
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
	if st.resolvedStrategy == StrategyFRP || st.resolvedStrategy == StrategyHybrid {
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
	desiredDNS, err := s.resolveDesiredDNS(ctx, expRec, st.resolvedStrategy, dnsProviderID, st.dnsZone, st.provType, hostname, dnsTTL, dnsProxied, st.frpPublicIPv4, st.frpPublicIPv6)
	if err != nil {
		return nil, err
	}
	var warnings []string
	for _, d := range desiredDNS {
		if d.staticV6Warn {
			warnings = append(warnings, "已选择静态 IPv6 来源，IPv6 前缀变化时需手动更新")
		}
	}

	return &desiredApplyResources{
		certPlan:     certPlan,
		desiredRoute: desiredRoute,
		desiredProxy: desiredProxy,
		desiredDNS:   desiredDNS,
		warnings:     warnings,
	}, nil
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
