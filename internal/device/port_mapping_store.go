package device

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// GetOwnedPortMapping 只读查询本地 DB 中指定所有者的端口映射视图（零 SOAP 请求）。
func (s *Service) GetOwnedPortMapping(_ context.Context, owner string) (*PortMappingDTO, error) {
	recs, err := s.findPortMappingRecordsByOwner(strings.TrimSpace(owner))
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	dto := s.recordToPortMappingDTO(recs[0], s.now().UTC())
	return &dto, nil
}

// ListManagedPortMappings 只读列出全部受管端口映射记录（GET /api/device/port-mappings，零 SOAP 请求）。
func (s *Service) ListManagedPortMappings(_ context.Context) ([]PortMappingDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionPortMappings)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("external_port ASC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	now := s.now().UTC()
	items := make([]PortMappingDTO, 0, len(recs))
	for _, r := range recs {
		items = append(items, s.recordToPortMappingDTO(r, now))
	}
	return items, nil
}

// CachedRouterOrphanPortMappings 返回最近一次孤儿扫描缓存的路由器端孤儿映射及扫描时间（零 SOAP 请求）。
func (s *Service) CachedRouterOrphanPortMappings() ([]PortMappingOrphanEntry, string) {
	s.pmStateMu.Lock()
	defer s.pmStateMu.Unlock()
	out := make([]PortMappingOrphanEntry, len(s.pmCachedOrphans))
	copy(out, s.pmCachedOrphans)
	ts := ""
	if !s.pmLastOrphanScanAt.IsZero() {
		ts = s.pmLastOrphanScanAt.UTC().Format(time.RFC3339)
	}
	return out, ts
}

// ListOrphanPortMappings 汇总本地 DB 孤立记录与最近扫描发现的路由器端 ohmynet:* 孤儿映射（供 Exposure 孤儿页使用，零 SOAP 请求）。
func (s *Service) ListOrphanPortMappings(ctx context.Context, existingExposureIDs map[string]bool) ([]PortMappingOrphanEntry, error) {
	managed, err := s.ListManagedPortMappings(ctx)
	if err != nil {
		return nil, err
	}
	seenKey := make(map[string]struct{}, len(managed))
	orphans := make([]PortMappingOrphanEntry, 0)

	for _, m := range managed {
		if !strings.HasPrefix(m.Owner, "exposure:") {
			continue
		}
		expID := strings.TrimPrefix(m.Owner, "exposure:")
		if existingExposureIDs[expID] {
			continue
		}
		key := fmt.Sprintf("%s:%d:%s", m.IGDLocationHost, m.ExternalPort, strings.ToUpper(m.Protocol))
		seenKey[key] = struct{}{}
		orphans = append(orphans, PortMappingOrphanEntry{
			Owner:           m.Owner,
			IGDLocationHost: m.IGDLocationHost,
			ExternalPort:    m.ExternalPort,
			Protocol:        m.Protocol,
			InternalClient:  m.InternalClient,
			InternalPort:    m.InternalPort,
			LeaseSeconds:    m.LeaseSeconds,
			Description:     m.Description,
			Source:          "db",
			RecordID:        m.ID,
		})
	}

	routerOrphans, _ := s.CachedRouterOrphanPortMappings()
	for _, ro := range routerOrphans {
		if strings.HasPrefix(ro.Owner, "exposure:") {
			expID := strings.TrimPrefix(ro.Owner, "exposure:")
			if existingExposureIDs[expID] {
				continue
			}
		}
		key := fmt.Sprintf("%s:%d:%s", ro.IGDLocationHost, ro.ExternalPort, strings.ToUpper(ro.Protocol))
		if _, dup := seenKey[key]; dup {
			continue
		}
		seenKey[key] = struct{}{}
		orphans = append(orphans, ro)
	}
	return orphans, nil
}

// ScanOrphanPortMappings 遍历路由器当前映射表（最多 128 条）找出 description 以 ohmynet: 开头但无本地受管记录的孤儿映射。
// 开关关闭时手动调用返回 ErrPortMappingDisabled（HTTP 409），自动调用静默返回且发 0 请求；手动调用 10 分钟内限频返回 ErrOrphanScanRateLimited（HTTP 429）。
func (s *Service) ScanOrphanPortMappings(ctx context.Context, actor, ip string, manual bool) (*OrphanPortMappingScanResult, error) {
	if !s.IsPortMappingEnabled() {
		if manual {
			return nil, ErrPortMappingDisabled
		}
		return &OrphanPortMappingScanResult{Orphans: []PortMappingOrphanEntry{}}, nil
	}

	now := s.now().UTC()
	if manual {
		s.pmStateMu.Lock()
		if !s.pmLastManualScan.IsZero() && now.Sub(s.pmLastManualScan) < PortMappingManualOrphanScanCooldown {
			s.pmStateMu.Unlock()
			return nil, ErrOrphanScanRateLimited
		}
		s.pmLastManualScan = now
		s.pmStateMu.Unlock()
	} else {
		s.pmStateMu.Lock()
		s.pmLastAutoScan = now
		s.pmStateMu.Unlock()
	}

	pm := s.portMapperClient()
	if pm == nil {
		return nil, &PortMappingError{
			ReasonCode: ReasonIGDNotFound,
			Message:    "UPnP IGD client is not configured",
			Cause:      upnpigd.ErrIGDNotFound,
		}
	}
	ep, err := pm.LocateGateway(ctx)
	if err != nil {
		return nil, wrapUPnPError(err)
	}
	entries, err := pm.ListMappingsOnEndpoint(ctx, ep, upnpigd.MaxGenericScanEntries)
	if err != nil {
		return nil, wrapUPnPError(err)
	}

	managed, err := s.ListManagedPortMappings(ctx)
	if err != nil {
		return nil, err
	}
	managedSet := make(map[string]bool, len(managed))
	for _, m := range managed {
		if m.Status == PortMappingStatusRemoved {
			continue
		}
		k := fmt.Sprintf("%s:%d:%s", m.IGDLocationHost, m.ExternalPort, strings.ToUpper(m.Protocol))
		managedSet[k] = true
		if m.Description != "" {
			managedSet["desc:"+m.Description] = true
		}
	}

	orphans := make([]PortMappingOrphanEntry, 0)
	for _, e := range entries {
		if !strings.HasPrefix(e.Description, "ohmynet:") {
			continue
		}
		k := fmt.Sprintf("%s:%d:%s", ep.LocationHost, e.ExternalPort, strings.ToUpper(e.Protocol))
		if managedSet[k] && managedSet["desc:"+e.Description] {
			continue
		}
		orphans = append(orphans, PortMappingOrphanEntry{
			Owner:           ownerFromDescription(e.Description),
			IGDLocationHost: ep.LocationHost,
			ExternalPort:    e.ExternalPort,
			Protocol:        strings.ToUpper(e.Protocol),
			InternalClient:  e.InternalClient,
			InternalPort:    e.InternalPort,
			LeaseSeconds:    e.LeaseDuration,
			Description:     e.Description,
			Source:          "router",
		})
	}

	s.pmStateMu.Lock()
	s.pmCachedOrphans = append([]PortMappingOrphanEntry(nil), orphans...)
	s.pmLastOrphanScanAt = now
	s.pmStateMu.Unlock()

	if (manual || len(orphans) > 0) && s.audit != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "device.port_mapping.scan_orphans",
			Target: ep.LocationHost,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"manual":        manual,
				"scanned_count": len(entries),
				"orphan_count":  len(orphans),
			},
			IP: ip,
		})
	}

	s.logger.Info("upnp port mapping orphan scan completed",
		"manual", manual,
		"scanned_count", len(entries),
		"orphan_count", len(orphans),
	)

	return &OrphanPortMappingScanResult{
		ScannedCount: len(entries),
		Orphans:      orphans,
		ScannedAt:    now.Format(time.RFC3339),
	}, nil
}

func (s *Service) validatePortMappingPorts(externalPort, internalPort int) error {
	if externalPort < upnpigd.MinExternalPort || externalPort > upnpigd.MaxExternalPort {
		return fmt.Errorf("%w: external port %d must be between %d and %d", ErrInvalidInput, externalPort, upnpigd.MinExternalPort, upnpigd.MaxExternalPort)
	}
	if internalPort < 1 || internalPort > upnpigd.MaxExternalPort {
		return fmt.Errorf("%w: internal port %d must be between 1 and %d", ErrInvalidInput, internalPort, upnpigd.MaxExternalPort)
	}
	if ap := s.adminHTTPPort(); ap > 0 && externalPort == ap {
		return fmt.Errorf("%w: external port %d conflicts with ohmynet admin UI port", ErrInvalidInput, externalPort)
	}
	return nil
}

func isPublicRoutableWANIPv4(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	if !netx.IsPublicGlobalIP(ip) {
		return false
	}
	b := ip.As4()
	// 额外拦截 0.0.0.0/8、192.0.0.0/24（IETF 协议保留）、240.0.0.0/4（Class E 保留与 255.255.255.255 广播）。
	if b[0] == 0 || b[0] >= 240 {
		return false
	}
	if b[0] == 192 && b[1] == 0 && b[2] == 0 {
		return false
	}
	return true
}

func parsePublicWANIPv4(raw string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if !isPublicRoutableWANIPv4(ip) {
		return netip.Addr{}, false
	}
	return ip, true
}

func isMatchingOwnedEntry(entry *adapter.PortMappingEntry, wantDesc, wantClient string, wantIntPort int) bool {
	if entry == nil {
		return false
	}
	if strings.TrimSpace(entry.Description) != strings.TrimSpace(wantDesc) {
		return false
	}
	if wantClient != "" && strings.TrimSpace(entry.InternalClient) != strings.TrimSpace(wantClient) {
		return false
	}
	if wantIntPort > 0 && entry.InternalPort != wantIntPort {
		return false
	}
	if entry.Protocol != "" && !strings.EqualFold(entry.Protocol, upnpigd.ProtocolTCP) {
		return false
	}
	return true
}

func wrapUPnPError(err error) error {
	if err == nil {
		return nil
	}
	var pme *PortMappingError
	if errors.As(err, &pme) {
		return pme
	}
	var fault *upnpigd.SOAPFaultError
	if errors.As(err, &fault) {
		code := fault.ReasonCode
		if code == "" {
			switch {
			case errors.Is(err, upnpigd.ErrPortMappingConflict):
				code = ReasonPortMappingConflict
			case errors.Is(err, upnpigd.ErrSamePortRequired):
				code = ReasonSamePortRequired
			case errors.Is(err, upnpigd.ErrRouterDenied):
				code = ReasonRouterDenied
			}
		}
		if code != "" {
			return &PortMappingError{
				ReasonCode: code,
				Message:    redact.SanitizeAndRedactDisplayString(nil, fault.Error(), 256),
				Cause:      err,
			}
		}
	}
	switch {
	case errors.Is(err, upnpigd.ErrPortMappingDisabled):
		return &PortMappingError{ReasonCode: ReasonPortMappingDisabled, Message: "UPnP port mapping is disabled", Cause: err}
	case errors.Is(err, upnpigd.ErrIGDNotGateway):
		return &PortMappingError{ReasonCode: ReasonIGDNotGateway, Message: "UPnP IGD responder is not the default gateway", Cause: err}
	case errors.Is(err, upnpigd.ErrIGDNotFound):
		return &PortMappingError{ReasonCode: ReasonIGDNotFound, Message: "UPnP IGD was not found on the default gateway", Cause: err}
	case errors.Is(err, upnpigd.ErrPortMappingConflict):
		return &PortMappingError{ReasonCode: ReasonPortMappingConflict, Message: "external port is already mapped on the router", Cause: err}
	case errors.Is(err, upnpigd.ErrSamePortRequired):
		return &PortMappingError{ReasonCode: ReasonSamePortRequired, Message: "router requires external port to equal internal port", Cause: err}
	case errors.Is(err, upnpigd.ErrRouterDenied):
		return &PortMappingError{ReasonCode: ReasonRouterDenied, Message: "router denied or disabled UPnP port mapping control", Cause: err}
	default:
		return err
	}
}

func extractPortMappingReasonCode(err error) string {
	var pme *PortMappingError
	if errors.As(err, &pme) {
		return pme.ReasonCode
	}
	return ""
}

func (s *Service) auditAndNotifyPortMapping(ctx context.Context, owner, kind, severity, title, message string, detail map[string]any) {
	now := s.now().UTC()
	dedupKey := owner + "|" + kind
	s.pmStateMu.Lock()
	last := s.pmLastNotify[dedupKey]
	if !last.IsZero() && now.Sub(last) < PortMappingNotifyDedupWindow {
		s.pmStateMu.Unlock()
		return
	}
	s.pmLastNotify[dedupKey] = now
	s.pmStateMu.Unlock()

	if s.audit != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  audit.SystemActor(ModuleNamePortMapping),
			Action: "device.port_mapping." + kind,
			Target: owner,
			Result: audit.ResultOK,
			Detail: detail,
		})
	}
	if s.notifier != nil {
		_ = s.notifier.Notify(ctx, notify.Event{
			Module:     ModuleNamePortMapping,
			Event:      "port_mapping_" + kind,
			Severity:   severity,
			TargetID:   owner,
			Title:      title,
			Message:    message,
			Detail:     detail,
			OccurredAt: now,
		})
	}
}

func (s *Service) findPortMappingByTuple(igdHost string, extPort int, proto string) (*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionPortMappings)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	err = s.app.RecordQuery(col).Where(dbx.HashExp{
		"igd_location_host": igdHost,
		"external_port":     extPort,
		"protocol":          strings.ToUpper(proto),
	}).Limit(1).All(&recs)
	if err != nil || len(recs) == 0 {
		return nil, err
	}
	return recs[0], nil
}

func (s *Service) findPortMappingRecordsByOwner(owner string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionPortMappings)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	err = s.app.RecordQuery(col).Where(dbx.HashExp{"owner": owner}).OrderBy("external_port ASC", "id ASC").All(&recs)
	return recs, err
}

func (s *Service) listActiveOrDegradedPortMappingRecords() ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionPortMappings)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	err = s.app.RecordQuery(col).
		Where(dbx.In("status", PortMappingStatusActive, PortMappingStatusDegraded)).
		OrderBy("external_port ASC", "id ASC").
		All(&recs)
	return recs, err
}

func (s *Service) upsertPortMappingRecord(owner string, ep *upnpigd.GatewayEndpoint, entry *adapter.PortMappingEntry, leaseSec int, status string, now time.Time, lastErr string) error {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionPortMappings)
	if err != nil {
		return err
	}
	rec, err := s.findPortMappingByTuple(ep.LocationHost, entry.ExternalPort, upnpigd.ProtocolTCP)
	if err != nil {
		return err
	}
	if rec == nil {
		rec = core.NewRecord(col)
	}
	rec.Set("owner", owner)
	rec.Set("igd_location_host", ep.LocationHost)
	rec.Set("service_type", ep.ServiceType)
	rec.Set("external_port", entry.ExternalPort)
	rec.Set("protocol", upnpigd.ProtocolTCP)
	rec.Set("internal_client", entry.InternalClient)
	rec.Set("internal_port", entry.InternalPort)
	rec.Set("lease_seconds", leaseSec)
	rec.Set("description", entry.Description)
	rec.Set("status", status)
	rec.Set("last_renewed_at", now.UTC().Format(time.RFC3339))
	if leaseSec > 0 {
		rec.Set("expires_at", now.UTC().Add(time.Duration(leaseSec)*time.Second).Format(time.RFC3339))
	} else {
		rec.Set("expires_at", "")
	}
	rec.Set("last_error", redact.SanitizeAndRedactDisplayString(nil, lastErr, 512))
	return s.app.Save(rec)
}

func (s *Service) removePortMappingDBAndCache(owner, oldHost, curHost string, extPort int) {
	for _, host := range []string{oldHost, curHost} {
		if strings.TrimSpace(host) == "" {
			continue
		}
		if rec, err := s.findPortMappingByTuple(host, extPort, upnpigd.ProtocolTCP); err == nil && rec != nil {
			if owner == "" || rec.GetString("owner") == owner {
				_ = s.app.Delete(rec)
			}
		}
	}
	s.pmStateMu.Lock()
	if len(s.pmCachedOrphans) > 0 {
		filtered := s.pmCachedOrphans[:0]
		for _, o := range s.pmCachedOrphans {
			if o.ExternalPort == extPort && (o.IGDLocationHost == oldHost || o.IGDLocationHost == curHost || curHost == "") {
				continue
			}
			filtered = append(filtered, o)
		}
		s.pmCachedOrphans = filtered
	}
	if owner != "" {
		delete(s.pmLastObserve, owner)
	}
	s.pmStateMu.Unlock()
}

func (s *Service) recordToPortMappingDTO(rec *core.Record, now time.Time) PortMappingDTO {
	lease := rec.GetInt("lease_seconds")
	expStr := rec.GetString("expires_at")
	var remaining int64
	if lease > 0 && expStr != "" {
		if expTime := parseRecordTime(expStr); !expTime.IsZero() {
			rem := int64(expTime.Sub(now).Seconds())
			if rem > 0 {
				remaining = rem
			}
		}
	}
	return PortMappingDTO{
		ID:              rec.Id,
		Owner:           rec.GetString("owner"),
		IGDLocationHost: rec.GetString("igd_location_host"),
		ServiceType:     rec.GetString("service_type"),
		ExternalPort:    rec.GetInt("external_port"),
		Protocol:        rec.GetString("protocol"),
		InternalClient:  rec.GetString("internal_client"),
		InternalPort:    rec.GetInt("internal_port"),
		LeaseSeconds:    lease,
		PermanentLease:  lease == 0,
		Description:     rec.GetString("description"),
		Status:          rec.GetString("status"),
		LastRenewedAt:   normalizeRFC3339(rec.GetString("last_renewed_at")),
		ExpiresAt:       normalizeRFC3339(expStr),
		RemainingSec:    remaining,
		LastError:       rec.GetString("last_error"),
		Created:         rec.GetString("created"),
		Updated:         rec.GetString("updated"),
	}
}

func parseRecordTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.000Z",
		"2006-01-02 15:04:05Z",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func normalizeRFC3339(raw string) string {
	t := parseRecordTime(raw)
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}
