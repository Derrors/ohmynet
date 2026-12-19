package exposure

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/tunnel"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type resolvedFRPInfo struct {
	serverName     string
	agentLinked    bool
	agentID        string
	serverEnabled  bool
	serverRunning  bool
	publicIPv4     string
	publicIPv6     string
	vhostHTTPSPort int
	vhostHTTPPort  int
}

// ListExposures 列出全部 Exposure 及其派生只读字段与状态。
func (s *Service) ListExposures(ctx context.Context) ([]ExposureDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created DESC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]ExposureDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.exposureRecordToDTO(ctx, r))
	}
	return out, nil
}

// GetExposure 返回单个 Exposure 详情。
func (s *Service) GetExposure(ctx context.Context, id string) (*ExposureDTO, error) {
	rec, err := s.findExposureRecord(id)
	if err != nil {
		return nil, err
	}
	dto := s.exposureRecordToDTO(ctx, rec)
	return &dto, nil
}

// CreateExposure 创建一条 Exposure 草案（保存时严格校验策略/TLS/访问控制组合约束、zone 归属与管理界面保护；尚未执行外部变更）。
func (s *Service) CreateExposure(ctx context.Context, actor, ip string, in ExposureInput) (*ExposureDTO, error) {
	s.svcRefMu.RLock()
	norm, err := s.validateExposureInput(ctx, in, "")
	if err != nil {
		s.svcRefMu.RUnlock()
		return nil, err
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		s.svcRefMu.RUnlock()
		return nil, err
	}
	rec := core.NewRecord(col)
	applyNormalizedExposure(rec, norm)
	rec.Set("enabled", false)
	rec.Set("status", StatusDraft)
	rec.Set("resolved_strategy", "")
	rec.Set("resolve_reason", "")
	rec.Set("last_error", "")
	rec.Set("plan_fingerprint", "")
	if err := s.app.Save(rec); err != nil {
		s.svcRefMu.RUnlock()
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: exposure for hostname %q already exists", ErrConflict, norm.hostname)
		}
		return nil, fmt.Errorf("create exposure: %w", err)
	}
	s.svcRefMu.RUnlock()

	dto := s.exposureRecordToDTO(ctx, rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "exposure.create",
		Target: dto.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"service":        dto.Service,
			"hostname":       dto.Hostname,
			"strategy":       dto.Strategy,
			"tls_mode":       dto.TLSMode,
			"access":         dto.Access,
			"allow_admin_ui": dto.AllowAdminUI,
			"dns_provider":   dto.DNSProvider,
			"dns_zone":       dto.DNSZone,
			"mihomo_link":    dto.MihomoLink,
		},
		IP: ip,
	})
	return &dto, nil
}

// UpdateExposure 更新 Exposure 期望配置（保存时同样校验组合约束；不自动 Apply，需后续预览并 Apply）。
func (s *Service) UpdateExposure(ctx context.Context, actor, ip, id string, in ExposureInput) (*ExposureDTO, error) {
	unlock := s.lockExposure(id)
	defer unlock()

	rec, err := s.findExposureRecord(id)
	if err != nil {
		return nil, err
	}
	if rec.GetString("status") == StatusApplying {
		return nil, ErrApplyInProgress
	}

	s.svcRefMu.RLock()
	norm, err := s.validateExposureInput(ctx, in, rec.Id)
	if err != nil {
		s.svcRefMu.RUnlock()
		return nil, err
	}
	applyNormalizedExposure(rec, norm)
	switch rec.GetString("status") {
	case StatusActive, StatusDegraded, StatusError:
		rec.Set("status", StatusPending)
	}
	if err := s.app.Save(rec); err != nil {
		s.svcRefMu.RUnlock()
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: exposure for hostname %q already exists", ErrConflict, norm.hostname)
		}
		return nil, fmt.Errorf("update exposure: %w", err)
	}
	s.svcRefMu.RUnlock()

	dto := s.exposureRecordToDTO(ctx, rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "exposure.update",
		Target: dto.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"service":        dto.Service,
			"hostname":       dto.Hostname,
			"strategy":       dto.Strategy,
			"tls_mode":       dto.TLSMode,
			"access":         dto.Access,
			"allow_admin_ui": dto.AllowAdminUI,
			"dns_provider":   dto.DNSProvider,
			"dns_zone":       dto.DNSZone,
			"mihomo_link":    dto.MihomoLink,
			"status":         dto.Status,
		},
		IP: ip,
	})
	return &dto, nil
}

// DeleteDraftExposure 仅允许直接删除从未 Apply（无任何外部/内部受管对象）的草稿 Exposure；
// 若已存在受管对象，必须通过 PreviewPlan(action="delete") + Apply 走逆序拆解流程。
func (s *Service) DeleteDraftExposure(ctx context.Context, actor, ip, id string) error {
	unlock := s.lockExposure(id)
	defer unlock()

	rec, err := s.findExposureRecord(id)
	if err != nil {
		return err
	}
	if rec.GetString("status") == StatusApplying {
		return ErrApplyInProgress
	}
	owner := OwnerKey(rec.Id)
	hasOwned, err := s.ownerHasAnyManagedResources(ctx, owner)
	if err != nil {
		return err
	}
	if hasOwned {
		return fmt.Errorf("%w: exposure %q still has managed resources; preview and apply a delete plan instead", ErrConflict, rec.GetString("hostname"))
	}

	hostname := rec.GetString("hostname")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete draft exposure: %w", err)
	}
	s.notifyOwnDomainsChanged()
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "exposure.delete_draft",
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{"hostname": hostname},
		IP:     ip,
	})
	return nil
}

type normalizedExposure struct {
	serviceID         string
	hostname          string
	strategy          string
	tlsMode           string
	access            string
	basicAuth         string
	allowAdminUI      bool
	frpServer         string
	frpPublicIPv4     string
	frpPublicIPv6     string
	frpEnableIPv6     bool
	frpVhostHTTPSPort int
	frpVhostHTTPPort  int
	ipv6IPSource      string
	pfExternalPort    int
	dnsProvider       string
	dnsZone           string
	dnsTTL            int
	dnsProxied        bool
	acmeAccount       string
	mihomoLink        bool
}

func applyNormalizedExposure(rec *core.Record, n normalizedExposure) {
	rec.Set("service", n.serviceID)
	rec.Set("hostname", n.hostname)
	rec.Set("strategy", n.strategy)
	rec.Set("tls_mode", n.tlsMode)
	rec.Set("access", n.access)
	rec.Set("basic_auth", n.basicAuth)
	rec.Set("allow_admin_ui", n.allowAdminUI)
	rec.Set("frp_server", n.frpServer)
	rec.Set("frp_public_ipv4", n.frpPublicIPv4)
	rec.Set("frp_public_ipv6", n.frpPublicIPv6)
	rec.Set("frp_enable_ipv6", n.frpEnableIPv6)
	rec.Set("frp_vhost_https_port", n.frpVhostHTTPSPort)
	rec.Set("frp_vhost_http_port", n.frpVhostHTTPPort)
	rec.Set("ipv6_ip_source", n.ipv6IPSource)
	rec.Set("pf_external_port", n.pfExternalPort)
	rec.Set("dns_provider", n.dnsProvider)
	rec.Set("dns_zone", n.dnsZone)
	rec.Set("dns_ttl", n.dnsTTL)
	rec.Set("dns_proxied", n.dnsProxied)
	rec.Set("acme_account", n.acmeAccount)
	rec.Set("mihomo_link", n.mihomoLink)
}

func (s *Service) validateExposureInput(ctx context.Context, in ExposureInput, excludeID string) (normalizedExposure, error) {
	var out normalizedExposure

	// 1-2. 校验关联 Service 与 hostname 唯一性
	svcRec, hostname, err := s.validateExposureServiceAndHost(in, excludeID)
	if err != nil {
		return out, err
	}
	out.serviceID = svcRec.Id
	out.hostname = hostname

	// 3. 校验 dns_provider、最长后缀 zone、TTL 与代理开关
	if err := s.validateExposureDNSConfig(ctx, in, hostname, &out); err != nil {
		return out, err
	}

	// 4. 校验 strategy / tls_mode / access 枚举、组合约束与端口转发外网端口
	if err := s.validateExposureStrategyAndAccess(in, svcRec.GetString("scheme"), &out); err != nil {
		return out, err
	}

	// 5. 校验管理界面保护（docs/design.md §1 原则 6）
	if in.AllowAdminUI != nil {
		out.allowAdminUI = *in.AllowAdminUI
	}
	if !out.allowAdminUI && s.ingress != nil {
		if err := s.ingress.CheckAdminUIProtection(ctx, svcRec.GetString("host"), svcRec.GetInt("port")); err != nil {
			if errors.Is(err, ingress.ErrAdminUIProtected) {
				return out, ErrAdminUIProtected
			}
			return out, err
		}
	}

	// 6. 校验 basic_auth 密钥引用（仅读元数据，绝不解析明文）
	if err := s.validateExposureBasicAuthRef(ctx, in, &out); err != nil {
		return out, err
	}

	// 7. 校验 frp_server 及关联/手动字段
	if err := s.validateExposureFRPConfig(ctx, in, &out); err != nil {
		return out, err
	}

	// 8-10. 校验可选 ipv6_ip_source、acme_account 与 mihomo_link 默认值
	if err := s.validateExposureOptionalRefs(ctx, in, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (s *Service) validateExposureServiceAndHost(in ExposureInput, excludeID string) (*core.Record, string, error) {
	svcID := strings.TrimSpace(in.Service)
	if svcID == "" {
		return nil, "", fmt.Errorf("%w: service is required", ErrInvalidInput)
	}
	svcRec, err := s.findServiceRecord(svcID)
	if err != nil {
		return nil, "", fmt.Errorf("%w: referenced service %q not found", ErrInvalidInput, svcID)
	}

	hostname, err := normalizeFQDNNoWildcard(in.Hostname)
	if err != nil {
		return nil, "", err
	}

	expCol, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return nil, "", err
	}
	var dup []*core.Record
	q := s.app.RecordQuery(expCol).Where(dbx.HashExp{"hostname": hostname})
	if excludeID != "" {
		q = q.AndWhere(dbx.Not(dbx.HashExp{"id": excludeID}))
	}
	if err := q.Limit(1).All(&dup); err != nil {
		return nil, "", err
	}
	if len(dup) > 0 {
		return nil, "", fmt.Errorf("%w: exposure for hostname %q already exists (id=%s)", ErrConflict, hostname, dup[0].Id)
	}
	return svcRec, hostname, nil
}

func (s *Service) validateExposureDNSConfig(ctx context.Context, in ExposureInput, hostname string, out *normalizedExposure) error {
	dnsProvID := strings.TrimSpace(in.DNSProvider)
	if dnsProvID == "" {
		return fmt.Errorf("%w: dns_provider is required", ErrInvalidInput)
	}
	if s.ddns == nil {
		return errors.New("ddns manager unavailable")
	}
	zone, provType, err := s.ddns.ResolveZoneForHostname(ctx, dnsProvID, hostname)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	out.dnsProvider = dnsProvID
	out.dnsZone = zone

	ttl := ddns.DefaultTTL
	if in.DNSTTL != nil && *in.DNSTTL > 0 {
		ttl = *in.DNSTTL
	}
	if ttl < 1 || ttl > 86400 {
		return fmt.Errorf("%w: dns_ttl must be between 1 and 86400", ErrInvalidInput)
	}
	out.dnsTTL = ttl
	if in.DNSProxied != nil && *in.DNSProxied {
		if provType != provider.TypeCloudflare {
			return fmt.Errorf("%w: dns_proxied is only supported for Cloudflare DNS providers", ErrInvalidInput)
		}
		out.dnsProxied = true
	}
	return nil
}

func (s *Service) validateExposureStrategyAndAccess(in ExposureInput, svcScheme string, out *normalizedExposure) error {
	strategy := strings.ToLower(strings.TrimSpace(in.Strategy))
	switch strategy {
	case StrategyAuto, StrategyFRP, StrategyIPv6, StrategyHybrid, StrategyPortForward:
	default:
		return fmt.Errorf("%w: strategy must be auto, frp, ipv6, hybrid, or port_forward", ErrInvalidInput)
	}
	out.strategy = strategy

	tlsMode := strings.ToLower(strings.TrimSpace(in.TLSMode))
	if tlsMode == "" {
		tlsMode = TLSModeACME
	}
	switch tlsMode {
	case TLSModeACME, TLSModePassthrough, TLSModeNone:
	default:
		return fmt.Errorf("%w: tls_mode must be acme, passthrough, or none", ErrInvalidInput)
	}
	out.tlsMode = tlsMode

	access := strings.ToLower(strings.TrimSpace(in.Access))
	if access == "" {
		access = AccessPublic
	}
	switch access {
	case AccessPublic, AccessBasicAuth, AccessLANOnly:
	default:
		return fmt.Errorf("%w: access must be public, basic_auth, or lan_only", ErrInvalidInput)
	}
	out.access = access

	// 策略与访问控制组合约束校验
	switch tlsMode {
	case TLSModePassthrough:
		if strategy != StrategyFRP {
			return fmt.Errorf("%w: tls_mode=passthrough is only allowed with strategy=frp", ErrInvalidInput)
		}
		if svcScheme != "https" {
			return fmt.Errorf("%w: tls_mode=passthrough requires an https service (got %s)", ErrInvalidInput, svcScheme)
		}
		if access != AccessPublic {
			return fmt.Errorf("%w: tls_mode=passthrough bypasses ingress and only supports access=public", ErrInvalidInput)
		}
	case TLSModeNone:
		if strategy != StrategyFRP {
			return fmt.Errorf("%w: tls_mode=none is only allowed with strategy=frp", ErrInvalidInput)
		}
		if access != AccessPublic {
			return fmt.Errorf("%w: tls_mode=none bypasses ingress and only supports access=public", ErrInvalidInput)
		}
	}

	// lan_only 不能用于 frp / hybrid / port_forward；port_forward 只允许 tls_mode=acme 与 access=public|basic_auth。
	if strategy == StrategyPortForward {
		if tlsMode != TLSModeACME {
			return fmt.Errorf("%w: strategy=port_forward only supports tls_mode=acme", ErrInvalidInput)
		}
		if access != AccessPublic && access != AccessBasicAuth {
			return fmt.Errorf("%w: strategy=port_forward only supports access=public or basic_auth (lan_only is not allowed)", ErrInvalidInput)
		}
	}
	if access == AccessLANOnly && (strategy == StrategyFRP || strategy == StrategyHybrid) {
		return fmt.Errorf("%w: access=lan_only cannot be combined with strategy=%s because ingress frp listener rejects lan_only traffic; use strategy=ipv6 instead", ErrInvalidInput, strategy)
	}

	// 校验可选 pf_external_port（0 表示默认等于内部端口；非 0 须在 1024–65535 且不得与管理界面端口冲突）。
	if in.PFExternalPort != nil && *in.PFExternalPort != 0 {
		p := *in.PFExternalPort
		if p < 1024 || p > 65535 {
			return fmt.Errorf("%w: pf_external_port must be between 1024 and 65535", ErrInvalidInput)
		}
		if s.ingress != nil {
			if adminPort := s.ingress.AdminHTTPPort(); adminPort > 0 && p == adminPort {
				return fmt.Errorf("%w: pf_external_port %d conflicts with ohmynet admin UI port", ErrInvalidInput, p)
			}
		}
		out.pfExternalPort = p
	}
	return nil
}

func (s *Service) validateExposureBasicAuthRef(ctx context.Context, in ExposureInput, out *normalizedExposure) error {
	if out.access != AccessBasicAuth {
		return nil
	}
	secID := strings.TrimSpace(in.BasicAuth)
	if secID == "" {
		return fmt.Errorf("%w: basic_auth secret ID is required when access=basic_auth", ErrInvalidInput)
	}
	if s.secrets == nil {
		return errors.New("secret metadata store unavailable")
	}
	meta, err := s.secrets.Get(ctx, secID)
	if err != nil || meta == nil {
		return fmt.Errorf("%w: referenced basic_auth secret %q not found", ErrInvalidInput, secID)
	}
	if meta.Kind != secret.KindBasicAuth {
		return fmt.Errorf("%w: secret %q has kind %q, expected %q", ErrInvalidInput, secID, meta.Kind, secret.KindBasicAuth)
	}
	out.basicAuth = secID
	return nil
}

func (s *Service) validateExposureFRPConfig(ctx context.Context, in ExposureInput, out *normalizedExposure) error {
	frpServerID := strings.TrimSpace(in.FRPServer)
	if (out.strategy == StrategyFRP || out.strategy == StrategyHybrid) && frpServerID == "" {
		return fmt.Errorf("%w: frp_server is required when strategy=%s", ErrInvalidInput, out.strategy)
	}
	if frpServerID == "" {
		return nil
	}
	if s.tunnel == nil {
		return errors.New("tunnel manager unavailable")
	}
	frpInfo, err := s.resolveFRPServerInfo(ctx, frpServerID, in.FRPPublicIPv4, in.FRPPublicIPv6, in.FRPVhostHTTPSPort, in.FRPVhostHTTPPort)
	if err != nil {
		return err
	}
	out.frpServer = frpServerID
	if !frpInfo.agentLinked {
		pubV4, err := validateOptionalPublicIP(in.FRPPublicIPv4, 4)
		if err != nil {
			return fmt.Errorf("frp_public_ipv4: %w", err)
		}
		if (out.strategy == StrategyFRP || out.strategy == StrategyHybrid) && pubV4 == "" {
			return fmt.Errorf("%w: frp_public_ipv4 is required when frp_server is not linked to an agent", ErrInvalidInput)
		}
		pubV6, err := validateOptionalPublicIP(in.FRPPublicIPv6, 6)
		if err != nil {
			return fmt.Errorf("frp_public_ipv6: %w", err)
		}
		out.frpPublicIPv4 = pubV4
		out.frpPublicIPv6 = pubV6
		if in.FRPVhostHTTPSPort != nil {
			if *in.FRPVhostHTTPSPort < 0 || *in.FRPVhostHTTPSPort > 65535 {
				return fmt.Errorf("%w: frp_vhost_https_port must be 0..65535", ErrInvalidInput)
			}
			out.frpVhostHTTPSPort = *in.FRPVhostHTTPSPort
		}
		if in.FRPVhostHTTPPort != nil {
			if *in.FRPVhostHTTPPort < 0 || *in.FRPVhostHTTPPort > 65535 {
				return fmt.Errorf("%w: frp_vhost_http_port must be 0..65535", ErrInvalidInput)
			}
			out.frpVhostHTTPPort = *in.FRPVhostHTTPPort
		}
	} else {
		// 关联 agent 时从 agent 只读派生（若 agent 处于桥接容器未配置 --self-addr 导致 public_ips 为空，允许保留手填兜底）
		if frpInfo.publicIPv4 != "" {
			out.frpPublicIPv4 = frpInfo.publicIPv4
		} else if strings.TrimSpace(in.FRPPublicIPv4) != "" {
			pubV4, err := validateOptionalPublicIP(in.FRPPublicIPv4, 4)
			if err != nil {
				return fmt.Errorf("frp_public_ipv4: %w", err)
			}
			out.frpPublicIPv4 = pubV4
		}
		if frpInfo.publicIPv6 != "" {
			out.frpPublicIPv6 = frpInfo.publicIPv6
		} else if strings.TrimSpace(in.FRPPublicIPv6) != "" {
			pubV6, err := validateOptionalPublicIP(in.FRPPublicIPv6, 6)
			if err != nil {
				return fmt.Errorf("frp_public_ipv6: %w", err)
			}
			out.frpPublicIPv6 = pubV6
		}
		out.frpVhostHTTPSPort = frpInfo.vhostHTTPSPort
		out.frpVhostHTTPPort = frpInfo.vhostHTTPPort
	}
	if in.FRPEnableIPv6 != nil {
		out.frpEnableIPv6 = *in.FRPEnableIPv6
	}
	return nil
}

func (s *Service) validateExposureOptionalRefs(ctx context.Context, in ExposureInput, out *normalizedExposure) error {
	// 8. 校验可选 ipv6_ip_source（只允许未托管、family=6、kind 为 interface 或 static）
	v6SrcID := strings.TrimSpace(in.IPv6IPSource)
	if v6SrcID != "" {
		srcDTO, err := s.ddns.GetIPSource(v6SrcID)
		if err != nil {
			return fmt.Errorf("%w: referenced ipv6_ip_source %q not found", ErrInvalidInput, v6SrcID)
		}
		if srcDTO.OwnedBy != "" {
			return fmt.Errorf("%w: ipv6_ip_source %q is owned by %q; choose an unmanaged IP source", ErrInvalidInput, srcDTO.Name, srcDTO.OwnedBy)
		}
		if srcDTO.Family != 6 {
			return fmt.Errorf("%w: ipv6_ip_source %q must be an IPv6 (family=6) source", ErrInvalidInput, srcDTO.Name)
		}
		if srcDTO.Kind != ipsource.KindInterface && srcDTO.Kind != ipsource.KindStatic {
			return fmt.Errorf("%w: ipv6_ip_source %q must be kind interface or static (got %q)", ErrInvalidInput, srcDTO.Name, srcDTO.Kind)
		}
		out.ipv6IPSource = srcDTO.ID
	}

	// 9. 校验可选 acme_account
	accID := strings.TrimSpace(in.ACMEAccount)
	if accID != "" && s.acme != nil {
		if _, err := s.acme.GetAccount(ctx, accID); err != nil {
			return fmt.Errorf("%w: referenced acme_account %q not found", ErrInvalidInput, accID)
		}
		out.acmeAccount = accID
	}

	// 10. mihomo_link 默认 true
	out.mihomoLink = true
	if in.MihomoLink != nil {
		out.mihomoLink = *in.MihomoLink
	}
	return nil
}

func (s *Service) resolveFRPServerInfo(ctx context.Context, serverID, fallbackIPv4, fallbackIPv6 string, fallbackHTTPSPort, fallbackHTTPPort *int) (*resolvedFRPInfo, error) {
	srv, err := s.tunnel.GetPublishedServer(ctx, serverID)
	if err != nil {
		if errors.Is(err, tunnel.ErrServerUnavailable) {
			return nil, fmt.Errorf("%w: referenced frp_server %q is not published or is pending deletion", ErrInvalidInput, serverID)
		}
		return nil, fmt.Errorf("%w: referenced frp_server %q not found", ErrInvalidInput, serverID)
	}
	info := &resolvedFRPInfo{
		serverName:    srv.Name,
		agentLinked:   strings.TrimSpace(srv.AgentID) != "",
		agentID:       strings.TrimSpace(srv.AgentID),
		serverEnabled: srv.Enabled,
		serverRunning: s.tunnel.IsServerRunning(srv.ID),
		publicIPv4:    strings.TrimSpace(fallbackIPv4),
		publicIPv6:    strings.TrimSpace(fallbackIPv6),
	}
	if fallbackHTTPSPort != nil {
		info.vhostHTTPSPort = *fallbackHTTPSPort
	}
	if fallbackHTTPPort != nil {
		info.vhostHTTPPort = *fallbackHTTPPort
	}
	if info.agentLinked && s.agent != nil {
		if linked, lErr := s.agent.ResolveLinkedServerConfig(ctx, info.agentID); lErr == nil && linked != nil {
			info.vhostHTTPSPort = linked.VhostHTTPSPort
			info.vhostHTTPPort = linked.VhostHTTPPort
			if len(linked.PublicIPv4) > 0 {
				info.publicIPv4 = linked.PublicIPv4[0]
			}
			if len(linked.PublicIPv6) > 0 {
				info.publicIPv6 = linked.PublicIPv6[0]
			}
		}
	}
	return info, nil
}

func (s *Service) resolveFRPInfoFromRecord(ctx context.Context, rec *core.Record) *resolvedFRPInfo {
	srvID := strings.TrimSpace(rec.GetString("frp_server"))
	if srvID == "" || s.tunnel == nil {
		return nil
	}
	httpsPort := rec.GetInt("frp_vhost_https_port")
	httpPort := rec.GetInt("frp_vhost_http_port")
	info, err := s.resolveFRPServerInfo(ctx, srvID, rec.GetString("frp_public_ipv4"), rec.GetString("frp_public_ipv6"), &httpsPort, &httpPort)
	if err != nil {
		return nil
	}
	return info
}

func (s *Service) findExposureRecord(id string) (*core.Record, error) {
	rec, err := s.app.FindRecordById(collections.CollectionExposures, strings.TrimSpace(id))
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) exposureRecordToDTO(ctx context.Context, r *core.Record) ExposureDTO {
	dto := ExposureDTO{
		ID:                  r.Id,
		Service:             r.GetString("service"),
		Hostname:            r.GetString("hostname"),
		Strategy:            r.GetString("strategy"),
		ResolvedStrategy:    r.GetString("resolved_strategy"),
		ResolveReason:       r.GetString("resolve_reason"),
		TLSMode:             r.GetString("tls_mode"),
		Access:              r.GetString("access"),
		BasicAuth:           r.GetString("basic_auth"),
		AllowAdminUI:        r.GetBool("allow_admin_ui"),
		FRPServer:           r.GetString("frp_server"),
		FRPPublicIPv4:       r.GetString("frp_public_ipv4"),
		FRPPublicIPv6:       r.GetString("frp_public_ipv6"),
		FRPEnableIPv6:       r.GetBool("frp_enable_ipv6"),
		FRPVhostHTTPSPort:   r.GetInt("frp_vhost_https_port"),
		FRPVhostHTTPPort:    r.GetInt("frp_vhost_http_port"),
		IPv6Port:            r.GetInt("ipv6_port"),
		IPv6IPSource:        r.GetString("ipv6_ip_source"),
		PFExternalPort:      r.GetInt("pf_external_port"),
		PFInternalPort:      r.GetInt("pf_internal_port"),
		DNSProvider:         r.GetString("dns_provider"),
		DNSZone:             r.GetString("dns_zone"),
		DNSTTL:              r.GetInt("dns_ttl"),
		DNSProxied:          r.GetBool("dns_proxied"),
		ACMEAccount:         r.GetString("acme_account"),
		MihomoLink:          r.GetBool("mihomo_link"),
		Enabled:             r.GetBool("enabled"),
		Status:              r.GetString("status"),
		StatusDetail:        decodeStatusDetail(r.GetString("status_detail")),
		LastAppliedAt:       r.GetString("last_applied_at"),
		LastError:           r.GetString("last_error"),
		PlanFingerprint:     r.GetString("plan_fingerprint"),
		SimpleModeNoControl: r.GetString("tls_mode") == TLSModePassthrough || r.GetString("tls_mode") == TLSModeNone,
		Created:             r.GetString("created"),
		Updated:             r.GetString("updated"),
	}
	if dto.DNSTTL <= 0 {
		dto.DNSTTL = ddns.DefaultTTL
	}
	if svcRec, err := s.findServiceRecord(dto.Service); err == nil {
		dto.ServiceName = svcRec.GetString("name")
		dto.ServiceUpstream = formatUpstreamURL(svcRec.GetString("scheme"), svcRec.GetString("host"), svcRec.GetInt("port"))
	}
	if s.ddns != nil && dto.DNSProvider != "" {
		if prov, err := s.ddns.GetProvider(ctx, dto.DNSProvider); err == nil && prov != nil {
			dto.DNSProviderName = prov.Name
		}
	}
	if frpInfo := s.resolveFRPInfoFromRecord(ctx, r); frpInfo != nil {
		dto.FRPServerName = frpInfo.serverName
		dto.FRPAgentLinked = frpInfo.agentLinked
		if frpInfo.agentLinked {
			if frpInfo.publicIPv4 != "" {
				dto.FRPPublicIPv4 = frpInfo.publicIPv4
			}
			if frpInfo.publicIPv6 != "" {
				dto.FRPPublicIPv6 = frpInfo.publicIPv6
			}
			dto.FRPVhostHTTPSPort = frpInfo.vhostHTTPSPort
			dto.FRPVhostHTTPPort = frpInfo.vhostHTTPPort
		}
	}
	effStrat := dto.ResolvedStrategy
	if effStrat == "" && dto.Strategy != StrategyAuto {
		effStrat = dto.Strategy
	}
	pfPort := dto.PFExternalPort
	if pfPort == 0 {
		pfPort = dto.PFInternalPort
	}
	dto.VisitorURLs = computeVisitorURLs(effStrat, dto.TLSMode, dto.Hostname, dto.FRPVhostHTTPSPort, dto.FRPVhostHTTPPort, dto.IPv6Port, pfPort)
	return dto
}

func computeVisitorURLs(resolvedStrategy, tlsMode, hostname string, frpHTTPSPort, frpHTTPPort, ipv6Port, pfExternalPort int) []string {
	if hostname == "" || resolvedStrategy == "" {
		return nil
	}
	switch resolvedStrategy {
	case StrategyFRP:
		if tlsMode == TLSModeNone {
			return []string{formatVisitorURL("http", hostname, frpHTTPPort)}
		}
		return []string{formatVisitorURL("https", hostname, frpHTTPSPort)}
	case StrategyIPv6:
		return []string{formatVisitorURL("https", hostname, ipv6Port)}
	case StrategyHybrid:
		port := frpHTTPSPort
		if port == 0 {
			port = ipv6Port
		}
		return []string{formatVisitorURL("https", hostname, port)}
	case StrategyPortForward:
		if pfExternalPort > 0 {
			return []string{formatVisitorURL("https", hostname, pfExternalPort)}
		}
		return nil
	default:
		return nil
	}
}

func (s *Service) ownerHasAnyManagedResources(ctx context.Context, owner string) (bool, error) {
	if s.ddns != nil {
		list, err := s.ddns.ListOwned(owner)
		if err != nil {
			return false, fmt.Errorf("check owned dns records: %w", err)
		}
		if len(list) > 0 {
			return true, nil
		}
	}
	if s.acme != nil {
		list, err := s.acme.ListOwned(ctx, owner)
		if err != nil {
			return false, fmt.Errorf("check owned certificates: %w", err)
		}
		if len(list) > 0 {
			return true, nil
		}
	}
	if s.ingress != nil {
		list, err := s.ingress.ListOwned(ctx, owner)
		if err != nil {
			return false, fmt.Errorf("check owned ingress routes: %w", err)
		}
		if len(list) > 0 {
			return true, nil
		}
	}
	if s.tunnel != nil {
		list, err := s.tunnel.ListOwned(ctx, owner)
		if err != nil {
			return false, fmt.Errorf("check owned frp proxies: %w", err)
		}
		if len(list) > 0 {
			return true, nil
		}
	}
	if s.portMappings != nil {
		pm, err := s.portMappings.GetOwnedPortMapping(ctx, owner)
		if err != nil {
			return false, fmt.Errorf("check owned port mapping: %w", err)
		}
		if pm != nil {
			return true, nil
		}
	}
	return false, nil
}
