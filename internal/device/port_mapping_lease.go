package device

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RunPortMappingRenewalTick 执行一轮端口映射续租巡检（入口 3：续租，D4 / D7 / §3 #4）。
// 租期过半时检查 D6 开关与门槛 G（a–d），不满足时停止续租、标记 degraded、写审计并发去重通知，发往路由器的写请求数为 0。
func (s *Service) RunPortMappingRenewalTick(ctx context.Context) int {
	recs, err := s.listActiveOrDegradedPortMappingRecords()
	if err != nil || len(recs) == 0 {
		return 0
	}

	now := s.now().UTC()
	processed := 0
	for _, rec := range recs {
		if ctx.Err() != nil {
			break
		}
		lease := rec.GetInt("lease_seconds")
		if lease <= 0 {
			// D4：永久租期不按时间续租，漂移交由 Observe 检查
			continue
		}
		lastRenewed := parseRecordTime(rec.GetString("last_renewed_at"))
		if lastRenewed.IsZero() {
			lastRenewed = parseRecordTime(rec.GetString("created"))
		}
		halfLease := time.Duration(lease/2) * time.Second
		if !lastRenewed.IsZero() && now.Before(lastRenewed.Add(halfLease)) {
			continue
		}
		processed++
		s.renewSinglePortMappingRecord(ctx, rec, now)
	}
	return processed
}

func (s *Service) renewSinglePortMappingRecord(ctx context.Context, rec *core.Record, now time.Time) {
	owner := rec.GetString("owner")
	extPort := rec.GetInt("external_port")
	intPort := rec.GetInt("internal_port")
	desc := rec.GetString("description")
	if desc == "" {
		desc = PortMappingDescriptionForOwner(owner)
	}
	prevStatus := rec.GetString("status")
	prevErr := strings.TrimSpace(rec.GetString("last_error"))

	// 入口 3（续租）：发任何写动作前必须通过 D6 开关与门槛 G（a–d）。
	gate, err := s.checkGateG(ctx)
	if err != nil {
		msg := redact.SanitizeDisplayString(redact.TextWithKey(nil, err.Error()), 256)
		rec.Set("status", PortMappingStatusDegraded)
		rec.Set("last_error", msg)
		_ = s.app.Save(rec)
		s.auditAndNotifyPortMapping(ctx, owner, "renew_gate_failed", notify.SeverityWarn,
			fmt.Sprintf("Port mapping %d/TCP renewal paused", extPort),
			msg,
			map[string]any{
				"owner":         owner,
				"external_port": extPort,
				"reason_code":   extractPortMappingReasonCode(err),
			},
		)
		return
	}

	pm := s.portMapperClient()
	internalClient := gate.ep.EgressIPv4.Unmap().String()

	// 续租前检查路由器当前映射是否被他人替换（D8）。
	existing, getErr := pm.GetMappingOnEndpoint(ctx, gate.ep, extPort)
	rebuilt := false
	if getErr != nil {
		if errors.Is(getErr, upnpigd.ErrMappingNotFound) {
			rebuilt = true
		} else {
			msg := redact.SanitizeDisplayString(redact.TextWithKey(nil, wrapUPnPError(getErr).Error()), 256)
			rec.Set("status", PortMappingStatusDegraded)
			rec.Set("last_error", msg)
			_ = s.app.Save(rec)
			if prevStatus == PortMappingStatusActive || prevErr == "" {
				s.auditAndNotifyPortMapping(ctx, owner, "renew_failed", notify.SeverityWarn,
					fmt.Sprintf("Port mapping %d/TCP renewal failed", extPort),
					msg,
					map[string]any{"owner": owner, "external_port": extPort},
				)
			}
			return
		}
	} else if !isMatchingOwnedEntry(existing, desc, internalClient, intPort) {
		msg := fmt.Sprintf("port mapping %d/TCP on router was replaced by another entry; refusing to overwrite", extPort)
		rec.Set("status", PortMappingStatusDegraded)
		rec.Set("last_error", msg)
		_ = s.app.Save(rec)
		s.auditAndNotifyPortMapping(ctx, owner, "drift_foreign", notify.SeverityCritical,
			fmt.Sprintf("Port mapping %d/TCP conflict detected", extPort),
			msg,
			map[string]any{"owner": owner, "external_port": extPort},
		)
		return
	}

	desiredLease := gate.leaseSeconds
	if desiredLease <= 0 {
		desiredLease = DefaultPortMappingLeaseSeconds
	}
	entry, effectiveLease, permFallback, addErr := s.addMappingWith725Fallback(ctx, gate.ep, extPort, intPort, desiredLease, desc)
	if addErr != nil {
		msg := redact.SanitizeDisplayString(redact.TextWithKey(nil, addErr.Error()), 256)
		rec.Set("status", PortMappingStatusDegraded)
		rec.Set("last_error", msg)
		_ = s.app.Save(rec)
		if prevStatus == PortMappingStatusActive || prevErr == "" {
			s.auditAndNotifyPortMapping(ctx, owner, "renew_failed", notify.SeverityWarn,
				fmt.Sprintf("Port mapping %d/TCP renewal failed", extPort),
				msg,
				map[string]any{"owner": owner, "external_port": extPort, "reason_code": extractPortMappingReasonCode(addErr)},
			)
		}
		return
	}

	_ = s.upsertPortMappingRecord(owner, gate.ep, entry, effectiveLease, PortMappingStatusActive, now, "")
	if permFallback {
		s.auditAndNotifyPortMapping(ctx, owner, "permanent_lease", notify.SeverityWarn,
			fmt.Sprintf("Port mapping %d/TCP fell back to permanent lease", extPort),
			"router returned 725 OnlyPermanentLeasesSupported; mapping will remain active even after ohmynet stops",
			map[string]any{"owner": owner, "external_port": extPort},
		)
	} else if rebuilt {
		s.auditAndNotifyPortMapping(ctx, owner, "rebuilt", notify.SeverityInfo,
			fmt.Sprintf("Port mapping %d/TCP was missing and automatically rebuilt", extPort),
			fmt.Sprintf("rebuilt %d/TCP -> %s:%d after router drop", extPort, entry.InternalClient, entry.InternalPort),
			map[string]any{"owner": owner, "external_port": extPort, "internal_port": entry.InternalPort},
		)
	}
	// §3 #4：常规续租成功不写审计，避免刷屏。
}

// ObservePortMapping 检查指定所有者的受管映射是否存在漂移（入口 4：自动重建，D13 限频每 5 分钟最多 1 次，§3 #5）。
// 当路由器上映射丢失时，仅当 D6 开关开启且门槛 G（a–d）全部通过才自动重建，否则标记 degraded 且发往路由器的写请求数为 0。
func (s *Service) ObservePortMapping(ctx context.Context, owner string) (*PortMappingDTO, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, nil
	}
	recs, err := s.findPortMappingRecordsByOwner(cleanOwner)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	rec := recs[0]
	now := s.now().UTC()

	// D6 / §8：全局开关关闭时不向路由器发送任何 D2 动作（含 GetSpecificPortMappingEntry），直接标记 degraded。
	if !s.IsPortMappingEnabled() {
		if rec.GetString("status") == PortMappingStatusActive {
			rec.Set("status", PortMappingStatusDegraded)
			rec.Set("last_error", "UPnP port mapping switch is disabled")
			_ = s.app.Save(rec)
		}
		dto := s.recordToPortMappingDTO(rec, now)
		return &dto, nil
	}

	// D13：健康检查读取映射状态每 5 分钟最多 1 次。
	s.pmStateMu.Lock()
	lastObs := s.pmLastObserve[cleanOwner]
	if !lastObs.IsZero() && now.Sub(lastObs) < PortMappingObserveMinInterval {
		s.pmStateMu.Unlock()
		dto := s.recordToPortMappingDTO(rec, now)
		return &dto, nil
	}
	s.pmLastObserve[cleanOwner] = now
	s.pmStateMu.Unlock()

	pm := s.portMapperClient()
	if pm == nil {
		dto := s.recordToPortMappingDTO(rec, now)
		return &dto, nil
	}
	ep, locErr := pm.LocateGateway(ctx)
	if locErr != nil {
		msg := redact.SanitizeDisplayString(redact.TextWithKey(nil, wrapUPnPError(locErr).Error()), 256)
		rec.Set("status", PortMappingStatusDegraded)
		rec.Set("last_error", msg)
		_ = s.app.Save(rec)
		dto := s.recordToPortMappingDTO(rec, now)
		return &dto, nil
	}

	extPort := rec.GetInt("external_port")
	intPort := rec.GetInt("internal_port")
	desc := rec.GetString("description")
	if desc == "" {
		desc = PortMappingDescriptionForOwner(cleanOwner)
	}
	internalClient := ep.EgressIPv4.Unmap().String()

	existing, getErr := pm.GetMappingOnEndpoint(ctx, ep, extPort)
	switch {
	case getErr == nil:
		if isMatchingOwnedEntry(existing, desc, internalClient, intPort) {
			if rec.GetString("status") != PortMappingStatusActive || rec.GetString("last_error") != "" {
				rec.Set("status", PortMappingStatusActive)
				rec.Set("last_error", "")
				_ = s.app.Save(rec)
			}
		} else {
			msg := fmt.Sprintf("port mapping %d/TCP on router was modified by another entry", extPort)
			rec.Set("status", PortMappingStatusDegraded)
			rec.Set("last_error", msg)
			_ = s.app.Save(rec)
			s.auditAndNotifyPortMapping(ctx, cleanOwner, "drift_foreign", notify.SeverityCritical,
				fmt.Sprintf("Port mapping %d/TCP drift detected", extPort),
				msg,
				map[string]any{"owner": cleanOwner, "external_port": extPort},
			)
		}

	case errors.Is(getErr, upnpigd.ErrMappingNotFound):
		// 映射丢失（如路由器重启）：入口 4（自动重建）必须通过完整门槛 G（a–d）！
		gate, gateErr := s.checkGateG(ctx)
		if gateErr != nil {
			msg := fmt.Sprintf("port mapping missing on router and auto-rebuild blocked: %s", redact.SanitizeDisplayString(redact.TextWithKey(nil, gateErr.Error()), 200))
			rec.Set("status", PortMappingStatusDegraded)
			rec.Set("last_error", msg)
			_ = s.app.Save(rec)
			s.auditAndNotifyPortMapping(ctx, cleanOwner, "rebuild_gate_failed", notify.SeverityWarn,
				fmt.Sprintf("Port mapping %d/TCP missing; auto-rebuild blocked", extPort),
				msg,
				map[string]any{
					"owner":         cleanOwner,
					"external_port": extPort,
					"reason_code":   extractPortMappingReasonCode(gateErr),
				},
			)
			dto := s.recordToPortMappingDTO(rec, now)
			return &dto, nil
		}

		desiredLease := gate.leaseSeconds
		if rec.GetInt("lease_seconds") == 0 {
			desiredLease = 0
		}
		entry, effectiveLease, _, addErr := s.addMappingWith725Fallback(ctx, gate.ep, extPort, intPort, desiredLease, desc)
		if addErr != nil {
			msg := redact.SanitizeDisplayString(redact.TextWithKey(nil, addErr.Error()), 256)
			rec.Set("status", PortMappingStatusDegraded)
			rec.Set("last_error", msg)
			_ = s.app.Save(rec)
			s.auditAndNotifyPortMapping(ctx, cleanOwner, "rebuild_failed", notify.SeverityWarn,
				fmt.Sprintf("Port mapping %d/TCP auto-rebuild failed", extPort),
				msg,
				map[string]any{"owner": cleanOwner, "external_port": extPort},
			)
		} else {
			_ = s.upsertPortMappingRecord(cleanOwner, gate.ep, entry, effectiveLease, PortMappingStatusActive, now, "")
			// 重新读取已更新记录
			if updatedRecs, fErr := s.findPortMappingRecordsByOwner(cleanOwner); fErr == nil && len(updatedRecs) > 0 {
				rec = updatedRecs[0]
			}
			s.auditAndNotifyPortMapping(ctx, cleanOwner, "rebuilt", notify.SeverityInfo,
				fmt.Sprintf("Port mapping %d/TCP automatically rebuilt", extPort),
				fmt.Sprintf("missing router mapping %d/TCP -> %s:%d was automatically rebuilt", extPort, entry.InternalClient, entry.InternalPort),
				map[string]any{"owner": cleanOwner, "external_port": extPort, "internal_port": intPort, "lease_seconds": effectiveLease},
			)
		}

	default:
		msg := redact.SanitizeDisplayString(redact.TextWithKey(nil, wrapUPnPError(getErr).Error()), 256)
		rec.Set("status", PortMappingStatusDegraded)
		rec.Set("last_error", msg)
		_ = s.app.Save(rec)
	}

	dto := s.recordToPortMappingDTO(rec, now)
	return &dto, nil
}

func (s *Service) portMappingLoop(ctx context.Context) {
	for {
		if !s.IsPortMappingEnabled() {
			// 全局开关关闭时完全静默，绝不发包（M6b D6 / §8）。
			select {
			case <-ctx.Done():
				return
			case <-s.pmSchedReset:
				continue
			}
		}

		s.RunPortMappingRenewalTick(ctx)

		// D13：开关打开时每 6 小时自动执行一次孤儿扫描。
		s.pmStateMu.Lock()
		lastAuto := s.pmLastAutoScan
		s.pmStateMu.Unlock()
		if lastAuto.IsZero() || s.now().UTC().Sub(lastAuto) >= PortMappingAutoOrphanScanInterval {
			_, _ = s.ScanOrphanPortMappings(ctx, audit.SystemActor(ModuleNamePortMapping), "", false)
		}

		timer := time.NewTimer(portMappingRenewalPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.pmSchedReset:
			timer.Stop()
			continue
		case <-timer.C:
		}
	}
}
