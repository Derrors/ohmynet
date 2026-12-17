package exposure

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/device"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RefreshAllStatuses 按联动项只读刷新所有已启用 Exposure 的健康状态（每 5 分钟执行一次，M3d §6）。
// 严格只读外部模块，绝不自动修复或自动切换策略（D5）。
func (s *Service) RefreshAllStatuses(ctx context.Context) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"enabled": true}).All(&recs); err != nil {
		return
	}
	for _, r := range recs {
		if ctx.Err() != nil {
			return
		}
		_, _ = s.RefreshExposureStatus(ctx, r.Id)
	}
}

// RefreshExposureStatus 对单条 Exposure 执行一次只读健康状态刷新并返回最新视图（M3d §6）。
func (s *Service) RefreshExposureStatus(ctx context.Context, exposureID string) (*ExposureDTO, error) {
	unlock := s.lockExposure(exposureID)
	defer unlock()

	expRec, err := s.findExposureRecord(exposureID)
	if err != nil {
		return nil, err
	}
	st := expRec.GetString("status")
	if st == StatusApplying || st == StatusDraft || st == StatusDisabled {
		dto := s.exposureRecordToDTO(ctx, expRec)
		return &dto, nil
	}
	keepPending := st == StatusPending
	s.refreshExposureStatusLocked(ctx, expRec, keepPending)
	dto := s.exposureRecordToDTO(ctx, expRec)
	return &dto, nil
}

func (s *Service) refreshExposureStatusLocked(ctx context.Context, expRec *core.Record, keepPending bool) {
	if expRec == nil || !expRec.GetBool("enabled") {
		return
	}
	owner := OwnerKey(expRec.Id)
	hostname := expRec.GetString("hostname")
	resolvedStrategy := expRec.GetString("resolved_strategy")
	if resolvedStrategy == "" && expRec.GetString("strategy") != StrategyAuto {
		resolvedStrategy = expRec.GetString("strategy")
	}
	tlsMode := expRec.GetString("tls_mode")
	prevDetail := decodeStatusDetail(expRec.GetString("status_detail"))

	detail := &ExposureStatusDetail{
		CheckedAt:         s.now().UTC().Format(time.RFC3339),
		SimpleModeWarning: tlsMode == TLSModePassthrough || tlsMode == TLSModeNone,
	}
	if prevDetail != nil {
		detail.AppliedHostname = prevDetail.AppliedHostname
		detail.NeedsReplan = prevDetail.NeedsReplan
		detail.RecoveryState = prevDetail.RecoveryState
		detail.RecoveryHintCode = prevDetail.RecoveryHintCode
		detail.InterruptedAction = prevDetail.InterruptedAction
		detail.ReusedCertID = prevDetail.ReusedCertID
		detail.MihomoSyncError = prevDetail.MihomoSyncError
	}
	effectiveHost := detail.AppliedHostname
	if effectiveHost == "" {
		effectiveHost = hostname
	}

	var degradedReasons []string
	addDegraded := func(reason string) {
		if strings.TrimSpace(reason) != "" {
			degradedReasons = append(degradedReasons, reason)
		}
	}

	// 1. 证书健康检查（含复用证书被删除/失效检测，M3d D6 / §6）
	detail.Certificate = s.checkCertificateHealth(ctx, owner, effectiveHost, tlsMode, detail.ReusedCertID)
	if detail.Certificate != nil && detail.Certificate.Status == StatusDegraded {
		addDegraded("certificate: " + detail.Certificate.Message)
	}

	// 2. Ingress 路由健康检查（§6）
	detail.Ingress = s.checkIngressHealth(ctx, owner, effectiveHost, tlsMode)
	if detail.Ingress != nil && detail.Ingress.Status == StatusDegraded {
		addDegraded("ingress: " + detail.Ingress.Message)
	}

	// 3. FRP 代理健康检查（§6）
	frpInfo := s.resolveFRPInfoFromRecord(ctx, expRec)
	detail.Tunnel = s.checkTunnelHealth(ctx, owner, effectiveHost, resolvedStrategy, expRec.GetString("frp_server"))
	if detail.Tunnel != nil && detail.Tunnel.Status == StatusDegraded {
		addDegraded("frp: " + detail.Tunnel.Message)
	}

	// 3b. UPnP 端口映射健康检查（M6b §3 #5 / D13 限频观察）
	detail.PortMapping = s.checkPortMappingHealth(ctx, owner, resolvedStrategy)
	if detail.PortMapping != nil && detail.PortMapping.Status == StatusDegraded {
		addDegraded("port_mapping: " + detail.PortMapping.Message)
	}

	// 4. DNS 记录健康检查（§6）
	detail.DNS = s.checkDNSHealth(ctx, expRec, owner, effectiveHost, resolvedStrategy, frpInfo)
	if detail.DNS != nil && detail.DNS.Status == StatusDegraded {
		addDegraded("dns: " + detail.DNS.Message)
	}

	// 5. Mihomo 托管块按 owner 只读状态检查（§6 / M3：核对本 Exposure 条目是否存在且已应用）
	detail.Mihomo = s.checkMihomoHealth(ctx, owner, effectiveHost, expRec.GetBool("mihomo_link"), detail.MihomoSyncError)
	if detail.Mihomo != nil && detail.Mihomo.Status == StatusDegraded {
		addDegraded("mihomo: " + detail.Mihomo.Message)
	}

	// 6. D5：若 strategy=auto，只读评估是否有新策略建议（绝不自动切换）
	if expRec.GetString("strategy") == StrategyAuto {
		detail.SuggestReplan = s.evaluateAutoReplanSuggestion(ctx, expRec, frpInfo)
	}

	detail.DegradedReasons = degradedReasons
	expRec.Set("status_detail", encodeJSON(detail))

	if !keepPending {
		if len(degradedReasons) > 0 {
			expRec.Set("status", StatusDegraded)
		} else {
			expRec.Set("status", StatusActive)
		}
	}
	_ = s.app.Save(expRec)
}

func (s *Service) checkCertificateHealth(ctx context.Context, owner, hostname, tlsMode, reusedCertID string) *ComponentHealth {
	if tlsMode != TLSModeACME {
		return &ComponentHealth{Status: "not_applicable", Message: fmt.Sprintf("tls_mode=%s does not manage certificates", tlsMode)}
	}
	if s.acme == nil {
		return &ComponentHealth{Status: StatusDegraded, Message: "acme module unavailable"}
	}

	// 优先校验被复用的外部证书（D6：若被复用的证书被删除、过期或取消 deploy_ingress，立刻标为 degraded）
	if strings.TrimSpace(reusedCertID) != "" {
		valid, notAfter, reason := s.acme.CertificateCoversHostname(ctx, reusedCertID, hostname)
		if !valid {
			return &ComponentHealth{
				Status:   StatusDegraded,
				ObjectID: reusedCertID,
				Reused:   true,
				NotAfter: notAfter,
				Message:  fmt.Sprintf("reused certificate %s invalid: %s", reusedCertID, reason),
			}
		}
		return &ComponentHealth{
			Status:   "ok",
			ObjectID: reusedCertID,
			Reused:   true,
			NotAfter: notAfter,
		}
	}

	owned, err := s.acme.ListOwned(ctx, owner)
	if err != nil {
		return &ComponentHealth{Status: StatusDegraded, Message: fmt.Sprintf("list owned certs failed: %v", err)}
	}
	for _, c := range owned {
		valid, notAfter, _ := s.acme.CertificateCoversHostname(ctx, c.ID, hostname)
		if valid {
			return &ComponentHealth{
				Status:   "ok",
				ObjectID: c.ID,
				NotAfter: notAfter,
			}
		}
	}
	// 若无自有证书，再检查是否存在有效覆盖证书（例如手动接管前状态）
	if cov, cErr := s.acme.FindCoveringCertificate(ctx, hostname); cErr == nil && cov != nil {
		return &ComponentHealth{
			Status:   "ok",
			ObjectID: cov.ID,
			Reused:   cov.OwnedBy != owner,
			NotAfter: cov.NotAfter,
		}
	}
	if len(owned) > 0 {
		c := owned[0]
		_, notAfter, reason := s.acme.CertificateCoversHostname(ctx, c.ID, hostname)
		if reason == "" {
			reason = fmt.Sprintf("certificate status=%s", c.Status)
		}
		return &ComponentHealth{
			Status:   StatusDegraded,
			ObjectID: c.ID,
			NotAfter: notAfter,
			Message:  reason,
		}
	}
	return &ComponentHealth{Status: StatusDegraded, Message: fmt.Sprintf("no valid certificate covers %s", hostname)}
}

func (s *Service) checkIngressHealth(ctx context.Context, owner, hostname, tlsMode string) *ComponentHealth {
	if tlsMode != TLSModeACME {
		return &ComponentHealth{Status: "not_applicable", Message: fmt.Sprintf("tls_mode=%s bypasses ingress", tlsMode)}
	}
	if s.ingress == nil {
		return &ComponentHealth{Status: StatusDegraded, Message: "ingress module unavailable"}
	}
	routes, err := s.ingress.ListOwned(ctx, owner)
	if err != nil {
		return &ComponentHealth{Status: StatusDegraded, Message: fmt.Sprintf("list owned routes failed: %v", err)}
	}
	for _, rt := range routes {
		if strings.EqualFold(rt.Hostname, hostname) {
			if !rt.Enabled {
				return &ComponentHealth{
					Status:   StatusDegraded,
					ObjectID: rt.ID,
					Message:  "owned ingress route is disabled",
				}
			}
			return &ComponentHealth{
				Status:   "ok",
				ObjectID: rt.ID,
			}
		}
	}
	return &ComponentHealth{Status: StatusDegraded, Message: fmt.Sprintf("owned ingress route for %s is missing", hostname)}
}

func (s *Service) checkTunnelHealth(ctx context.Context, owner, hostname, resolvedStrategy, frpServerID string) *ComponentHealth {
	if resolvedStrategy != StrategyFRP && resolvedStrategy != StrategyHybrid {
		return &ComponentHealth{Status: "not_applicable", Message: fmt.Sprintf("strategy=%s does not use frp", resolvedStrategy)}
	}
	if s.tunnel == nil {
		return &ComponentHealth{Status: StatusDegraded, Message: "tunnel module unavailable"}
	}
	if !s.tunnel.IsServerRunning(frpServerID) {
		return &ComponentHealth{Status: StatusDegraded, Message: fmt.Sprintf("frp server %s is not running", frpServerID)}
	}
	proxies, err := s.tunnel.ListOwned(ctx, owner)
	if err != nil {
		return &ComponentHealth{Status: StatusDegraded, Message: fmt.Sprintf("list owned proxies failed: %v", err)}
	}
	for _, p := range proxies {
		if p.ServerID != frpServerID {
			continue
		}
		matchedHost := false
		for _, d := range p.CustomDomains {
			if strings.EqualFold(d, hostname) {
				matchedHost = true
				break
			}
		}
		if !matchedHost {
			continue
		}
		if !p.Enabled {
			return &ComponentHealth{Status: StatusDegraded, ObjectID: p.ID, Message: "owned frp proxy is disabled"}
		}
		if p.BootStatus == "online" {
			return &ComponentHealth{Status: "ok", ObjectID: p.ID}
		}
		msg := fmt.Sprintf("frp proxy %q is %s", p.Name, p.BootStatus)
		if p.LastError != "" {
			msg += ": " + p.LastError
		}
		return &ComponentHealth{Status: StatusDegraded, ObjectID: p.ID, Message: msg}
	}
	return &ComponentHealth{Status: StatusDegraded, Message: fmt.Sprintf("owned frp proxy for %s is missing", hostname)}
}

func (s *Service) checkPortMappingHealth(ctx context.Context, owner, resolvedStrategy string) *PortMappingHealth {
	if resolvedStrategy != StrategyPortForward {
		return nil
	}
	if s.portMappings == nil {
		return &PortMappingHealth{Status: StatusDegraded, Message: "port_mapping module unavailable"}
	}
	dto, err := s.portMappings.ObservePortMapping(ctx, owner)
	if err != nil {
		return &PortMappingHealth{Status: StatusDegraded, Message: fmt.Sprintf("observe port mapping failed: %v", err)}
	}
	if dto == nil {
		return &PortMappingHealth{Status: StatusDegraded, Message: "owned UPnP port mapping is missing"}
	}
	return portMappingDTOToHealth(dto)
}

func portMappingDTOToHealth(dto *device.PortMappingDTO) *PortMappingHealth {
	if dto == nil {
		return nil
	}
	status := "ok"
	msg := dto.LastError
	if dto.Status != device.PortMappingStatusActive {
		status = StatusDegraded
		if msg == "" {
			msg = fmt.Sprintf("port mapping status is %s", dto.Status)
		}
	}
	return &PortMappingHealth{
		Status:           status,
		Message:          msg,
		ObjectID:         dto.ID,
		IGDLocationHost:  dto.IGDLocationHost,
		ExternalPort:     dto.ExternalPort,
		InternalClient:   dto.InternalClient,
		InternalPort:     dto.InternalPort,
		Protocol:         dto.Protocol,
		LeaseSeconds:     dto.LeaseSeconds,
		RemainingSeconds: dto.RemainingSec,
		PermanentLease:   dto.PermanentLease,
		LastRenewedAt:    dto.LastRenewedAt,
		ExpiresAt:        dto.ExpiresAt,
	}
}

func (s *Service) checkDNSHealth(ctx context.Context, expRec *core.Record, owner, hostname, resolvedStrategy string, frpInfo *resolvedFRPInfo) *ComponentHealth {
	if s.ddns == nil {
		return &ComponentHealth{Status: StatusDegraded, Message: "ddns module unavailable"}
	}
	records, err := s.ddns.ListOwned(owner)
	if err != nil {
		return &ComponentHealth{Status: StatusDegraded, Message: fmt.Sprintf("list owned dns records failed: %v", err)}
	}

	expectedTypes := map[string]string{} // type -> expectedIP (empty means dynamic interface IPv6)
	pubV4 := strings.TrimSpace(expRec.GetString("frp_public_ipv4"))
	pubV6 := strings.TrimSpace(expRec.GetString("frp_public_ipv6"))
	if frpInfo != nil {
		if frpInfo.publicIPv4 != "" {
			pubV4 = frpInfo.publicIPv4
		}
		if frpInfo.publicIPv6 != "" {
			pubV6 = frpInfo.publicIPv6
		}
	}

	switch resolvedStrategy {
	case StrategyFRP:
		expectedTypes["A"] = pubV4
		if expRec.GetBool("frp_enable_ipv6") && pubV6 != "" {
			expectedTypes["AAAA"] = pubV6
		}
	case StrategyIPv6:
		expectedTypes["AAAA"] = s.expectedNASIPv6ForHealth(ctx, expRec)
	case StrategyHybrid:
		expectedTypes["A"] = pubV4
		expectedTypes["AAAA"] = s.expectedNASIPv6ForHealth(ctx, expRec)
	case StrategyPortForward:
		// M6b D11：port_forward 仅建单条 A 记录（由 upnp_wan 动态跟随；若解析非公网地址则 rec.LastError 非空，下方即判为 degraded）。
		expectedTypes["A"] = ""
	}

	byType := make(map[string]ddns.RecordDTO)
	for _, r := range records {
		if strings.EqualFold(r.Name, hostname) {
			byType[strings.ToUpper(r.Type)] = r
		}
	}

	var firstID, expectedSummary, actualSummary string
	for recType, wantIP := range expectedTypes {
		rec, ok := byType[recType]
		if !ok {
			return &ComponentHealth{
				Status:     StatusDegraded,
				ExpectedIP: wantIP,
				Message:    fmt.Sprintf("owned DNS %s record for %s is missing", recType, hostname),
			}
		}
		if firstID == "" {
			firstID = rec.ID
		}
		if !rec.Enabled {
			return &ComponentHealth{
				Status:   StatusDegraded,
				ObjectID: rec.ID,
				Message:  fmt.Sprintf("owned DNS %s record is disabled", recType),
			}
		}
		if rec.LastError != "" {
			return &ComponentHealth{
				Status:     StatusDegraded,
				ObjectID:   rec.ID,
				ExpectedIP: wantIP,
				ActualIP:   rec.LastIP,
				Message:    fmt.Sprintf("DNS %s sync/verify error: %s", recType, rec.LastError),
			}
		}
		if wantIP != "" && !strings.EqualFold(strings.TrimSpace(rec.LastIP), wantIP) {
			return &ComponentHealth{
				Status:     StatusDegraded,
				ObjectID:   rec.ID,
				ExpectedIP: wantIP,
				ActualIP:   rec.LastIP,
				Message:    fmt.Sprintf("DNS %s record value %q does not match expected %q", recType, rec.LastIP, wantIP),
			}
		}
		if expectedSummary != "" {
			expectedSummary += ", "
			actualSummary += ", "
		}
		expectedSummary += recType + ":" + wantIP
		actualSummary += recType + ":" + rec.LastIP
	}

	return &ComponentHealth{
		Status:     "ok",
		ObjectID:   firstID,
		ExpectedIP: expectedSummary,
		ActualIP:   actualSummary,
	}
}

func (s *Service) expectedNASIPv6ForHealth(ctx context.Context, expRec *core.Record) string {
	if s.ddns == nil {
		return ""
	}
	v6SrcID := strings.TrimSpace(expRec.GetString("ipv6_ip_source"))
	spec := ddns.OwnedRecordSpec{
		ProviderID: expRec.GetString("dns_provider"),
		Zone:       expRec.GetString("dns_zone"),
		Name:       expRec.GetString("hostname"),
		Type:       "AAAA",
		SourceKind: ipsource.KindInterface,
	}
	if v6SrcID != "" {
		spec.SourceKind = "existing"
		spec.ExistingSourceID = v6SrcID
	}
	ip, err := s.ddns.ResolveOwnedSpecIP(ctx, spec)
	if err != nil {
		return ""
	}
	return ip
}

func (s *Service) checkMihomoHealth(ctx context.Context, owner, hostname string, mihomoLink bool, lastSyncErr string) *ComponentHealth {
	if !mihomoLink {
		return &ComponentHealth{Status: "not_applicable", Message: "mihomo_link is disabled"}
	}
	if strings.TrimSpace(lastSyncErr) != "" {
		return &ComponentHealth{
			Status:  StatusDegraded,
			Message: fmt.Sprintf("mihomo OwnerSync failed (%s); retry sync via POST /api/exposures/{id}/mihomo-sync", lastSyncErr),
		}
	}
	if s.mihomoManaged == nil {
		return &ComponentHealth{Status: "skipped", Message: "mihomo managed config module unavailable"}
	}
	st, err := s.mihomoManaged.OwnerManagedStatus(ctx, owner, mihomoEntriesForExposure(hostname))
	if err != nil {
		return &ComponentHealth{Status: StatusDegraded, Message: fmt.Sprintf("check mihomo owner entries failed: %v", err)}
	}
	if st == nil || st.ManagedInstances == 0 {
		return &ComponentHealth{Status: "skipped", Message: "no mihomo instances have manage_config enabled"}
	}
	if len(st.MissingInstances) > 0 {
		return &ComponentHealth{
			Status:  StatusDegraded,
			Message: fmt.Sprintf("mihomo managed entries missing on instance(s): %s", strings.Join(st.MissingInstances, ", ")),
		}
	}
	if len(st.ErrorInstances) > 0 {
		return &ComponentHealth{
			Status:  StatusDegraded,
			Message: fmt.Sprintf("mihomo managed check failed on instance(s): %s", strings.Join(st.ErrorInstances, "; ")),
		}
	}
	if st.PendingInstances > 0 {
		return &ComponentHealth{
			Status:       StatusPending,
			PendingCount: st.PendingInstances,
			Message:      fmt.Sprintf("%d mihomo instance(s) have pending changes for this exposure awaiting confirmation", st.PendingInstances),
		}
	}
	return &ComponentHealth{Status: "ok", Message: fmt.Sprintf("applied across %d managed mihomo instance(s)", st.SyncedInstances)}
}

var _ = acme.StatusValid
