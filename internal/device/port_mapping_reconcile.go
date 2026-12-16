package device

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

var _ reconcile.StepApplier = (*portMappingReconcileModule)(nil)

// PortMappingModule 返回实现 reconcile.StepApplier 的 port_mapping 模块实例（M6b D12）。
func (s *Service) PortMappingModule() reconcile.StepApplier {
	return &portMappingReconcileModule{svc: s}
}

type portMappingReconcileModule struct {
	svc *Service
}

func (m *portMappingReconcileModule) Name() string { return ModuleNamePortMapping }

func (m *portMappingReconcileModule) ApplyChange(ctx context.Context, c reconcile.Change) error {
	return m.svc.applyPortMappingChange(ctx, c)
}

func (m *portMappingReconcileModule) RevertChange(ctx context.Context, c reconcile.Change) error {
	return m.svc.revertPortMappingChange(ctx, c)
}

// PlanPortMapping 为指定所有者规划 UPnP 端口映射变更（M6b D6/D7/D8）：
// 校验 D6 全局开关、D3 端口范围与管理界面冲突、D7 门槛 G（a–d）及 D8 冲突检查。
func (s *Service) PlanPortMapping(ctx context.Context, owner string, externalPort, internalPort int) (*PortMappingPlanResult, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	if err := s.validatePortMappingPorts(externalPort, internalPort); err != nil {
		return nil, err
	}

	// 入口 1（Plan）：完整校验 D6 开关与门槛 G（a–d）。
	gate, err := s.checkGateG(ctx)
	if err != nil {
		return nil, err
	}

	desc := PortMappingDescriptionForOwner(cleanOwner)
	internalClient := gate.ep.EgressIPv4.Unmap().String()

	// D8：写前先查询 ("", externalPort, "TCP")，确认未被他人占用。
	pm := s.portMapperClient()
	existingRouter, err := pm.GetMappingOnEndpoint(ctx, gate.ep, externalPort)
	if err != nil && !errors.Is(err, upnpigd.ErrMappingNotFound) {
		return nil, wrapUPnPError(err)
	}
	routerOwnedSame := false
	if existingRouter != nil {
		if isMatchingOwnedEntry(existingRouter, desc, internalClient, internalPort) {
			routerOwnedSame = true
		} else {
			return nil, &PortMappingError{
				ReasonCode: ReasonPortMappingConflict,
				Message:    fmt.Sprintf("external port %d/TCP is already mapped on the router by another entry", externalPort),
				Params:     map[string]any{"external_port": externalPort},
				Cause:      upnpigd.ErrPortMappingConflict,
			}
		}
	}

	// 检查本地 DB 是否已被其他 owner 占用同一外部端口，以及当前 owner 是否已有旧映射。
	if dupRec, dErr := s.findPortMappingByTuple(gate.ep.LocationHost, externalPort, upnpigd.ProtocolTCP); dErr == nil && dupRec != nil {
		if strings.TrimSpace(dupRec.GetString("owner")) != cleanOwner {
			return nil, &PortMappingError{
				ReasonCode: ReasonPortMappingConflict,
				Message:    fmt.Sprintf("external port %d/TCP is already managed by %s", externalPort, dupRec.GetString("owner")),
				Params:     map[string]any{"external_port": externalPort},
				Cause:      upnpigd.ErrPortMappingConflict,
			}
		}
	}

	desired := PortMappingChangeState{
		Owner:           cleanOwner,
		IGDLocationHost: gate.ep.LocationHost,
		ServiceType:     gate.ep.ServiceType,
		ExternalPort:    externalPort,
		Protocol:        upnpigd.ProtocolTCP,
		InternalClient:  internalClient,
		InternalPort:    internalPort,
		LeaseSeconds:    gate.leaseSeconds,
		Description:     desc,
	}

	existingRecs, err := s.findPortMappingRecordsByOwner(cleanOwner)
	if err != nil {
		return nil, err
	}

	changes := make([]reconcile.Change, 0, 2)
	var sameTupleBefore *PortMappingChangeState
	for _, r := range existingRecs {
		st := recordToChangeState(r)
		if st.IGDLocationHost == desired.IGDLocationHost && st.ExternalPort == desired.ExternalPort && st.Protocol == desired.Protocol {
			cp := st
			sameTupleBefore = &cp
			continue
		}
		// 旧映射端口或网关不同：先删除旧映射（按 D8 仅删自己的）。
		changes = append(changes, reconcile.Change{
			Module:     ModuleNamePortMapping,
			Target:     fmt.Sprintf("port_mapping:%s:%d/TCP", st.IGDLocationHost, st.ExternalPort),
			Op:         reconcile.OpDelete,
			Before:     st,
			Reversible: true,
		})
	}

	switch {
	case sameTupleBefore != nil:
		op := reconcile.OpUpdate
		if routerOwnedSame &&
			sameTupleBefore.InternalClient == desired.InternalClient &&
			sameTupleBefore.InternalPort == desired.InternalPort &&
			sameTupleBefore.Description == desired.Description {
			// 路由器和 DB 均已存在一致映射：作为 OpUpdate 续租/确认状态
			op = reconcile.OpUpdate
		}
		changes = append(changes, reconcile.Change{
			Module:     ModuleNamePortMapping,
			Target:     fmt.Sprintf("port_mapping:%s:%d/TCP", desired.IGDLocationHost, desired.ExternalPort),
			Op:         op,
			Before:     *sameTupleBefore,
			After:      desired,
			Reversible: true,
		})
	default:
		changes = append(changes, reconcile.Change{
			Module:     ModuleNamePortMapping,
			Target:     fmt.Sprintf("port_mapping:%s:%d/TCP", desired.IGDLocationHost, desired.ExternalPort),
			Op:         reconcile.OpCreate,
			After:      desired,
			Reversible: true,
		})
	}

	return &PortMappingPlanResult{
		Changes:         changes,
		IGDLocationHost: gate.ep.LocationHost,
		ServiceType:     gate.ep.ServiceType,
		ExternalPort:    externalPort,
		InternalClient:  internalClient,
		InternalPort:    internalPort,
		LeaseSeconds:    gate.leaseSeconds,
		WANIPv4:         gate.wanIPv4.String(),
		Description:     desc,
	}, nil
}

// PlanDeleteOwnedPortMappings 为指定所有者生成拆除端口映射的 Reconciler 变更列表。
func (s *Service) PlanDeleteOwnedPortMappings(_ context.Context, owner string) ([]reconcile.Change, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	recs, err := s.findPortMappingRecordsByOwner(cleanOwner)
	if err != nil {
		return nil, err
	}
	changes := make([]reconcile.Change, 0, len(recs))
	for _, r := range recs {
		st := recordToChangeState(r)
		changes = append(changes, reconcile.Change{
			Module:     ModuleNamePortMapping,
			Target:     fmt.Sprintf("port_mapping:%s:%d/TCP", st.IGDLocationHost, st.ExternalPort),
			Op:         reconcile.OpDelete,
			Before:     st,
			Reversible: true,
		})
	}
	return changes, nil
}

// PlanDeleteOrphanPortMapping 为孤儿清理流程构造单条端口映射删除变更（D14）。
func (s *Service) PlanDeleteOrphanPortMapping(orphan PortMappingOrphanEntry) reconcile.Change {
	st := PortMappingChangeState{
		Owner:           orphan.Owner,
		IGDLocationHost: orphan.IGDLocationHost,
		ExternalPort:    orphan.ExternalPort,
		Protocol:        upnpigd.ProtocolTCP,
		InternalClient:  orphan.InternalClient,
		InternalPort:    orphan.InternalPort,
		LeaseSeconds:    orphan.LeaseSeconds,
		Description:     orphan.Description,
	}
	return reconcile.Change{
		Module:     ModuleNamePortMapping,
		Target:     fmt.Sprintf("port_mapping:%s:%d/TCP", orphan.IGDLocationHost, orphan.ExternalPort),
		Op:         reconcile.OpDelete,
		Before:     st,
		Reversible: false,
	}
}

func (s *Service) applyPortMappingChange(ctx context.Context, c reconcile.Change) error {
	switch c.Op {
	case reconcile.OpNoop:
		return nil

	case reconcile.OpCreate, reconcile.OpUpdate:
		after, err := decodePortMappingChangeState(c.After)
		if err != nil {
			return err
		}
		if err := s.validatePortMappingPorts(after.ExternalPort, after.InternalPort); err != nil {
			return err
		}

		// 入口 2（Apply）：发出写动作前再次校验 D6 开关与门槛 G（a–d）（D7）。
		gate, err := s.checkGateG(ctx)
		if err != nil {
			return err
		}
		pm := s.portMapperClient()
		internalClient := gate.ep.EgressIPv4.Unmap().String()
		desc := after.Description
		if desc == "" {
			desc = PortMappingDescriptionForOwner(after.Owner)
		}

		// D8：写入前再次查询当前端口占用情况，绝不覆盖他人映射。
		existingRouter, err := pm.GetMappingOnEndpoint(ctx, gate.ep, after.ExternalPort)
		if err != nil && !errors.Is(err, upnpigd.ErrMappingNotFound) {
			return wrapUPnPError(err)
		}
		reusedSame := false
		if existingRouter != nil {
			if isMatchingOwnedEntry(existingRouter, desc, internalClient, after.InternalPort) {
				reusedSame = true
			} else if c.Op == reconcile.OpUpdate && existingRouter.Description == desc && existingRouter.InternalClient == internalClient && strings.EqualFold(existingRouter.Protocol, upnpigd.ProtocolTCP) {
				// 本人原有映射更新内部端口，允许覆盖自己
			} else {
				return &PortMappingError{
					ReasonCode: ReasonPortMappingConflict,
					Message:    fmt.Sprintf("external port %d/TCP is occupied by another mapping on the router", after.ExternalPort),
					Params:     map[string]any{"external_port": after.ExternalPort},
					Cause:      upnpigd.ErrPortMappingConflict,
				}
			}
		}

		lease := after.LeaseSeconds
		if lease <= 0 {
			lease = gate.leaseSeconds
		}
		entry, effectiveLease, permFallback, err := s.addMappingWith725Fallback(ctx, gate.ep, after.ExternalPort, after.InternalPort, lease, desc)
		if err != nil {
			return err
		}

		stepKey := portMappingStepKey(after.Owner, gate.ep.LocationHost, after.ExternalPort)
		s.recordPortMappingStepMutation(stepKey, portMappingStepMutation{
			applied:    true,
			reusedSame: reusedSame,
		})

		now := s.now().UTC()
		if err := s.upsertPortMappingRecord(after.Owner, gate.ep, entry, effectiveLease, PortMappingStatusActive, now, ""); err != nil {
			// 本地落库失败但路由器已写入：返回错误以触发 RevertChange 清理路由器映射
			return fmt.Errorf("save port_mapping record: %w", err)
		}

		if permFallback {
			reconcile.AddStepWarningCode(ctx, "port_mapping_permanent_lease", map[string]any{
				"external_port": after.ExternalPort,
			})
		}
		reconcile.SetStepDetail(ctx, "igd_location_host", gate.ep.LocationHost)
		reconcile.SetStepDetail(ctx, "external_port", after.ExternalPort)
		reconcile.SetStepDetail(ctx, "internal_client", entry.InternalClient)
		reconcile.SetStepDetail(ctx, "internal_port", entry.InternalPort)
		reconcile.SetStepDetail(ctx, "lease_seconds", effectiveLease)
		reconcile.SetStepDetail(ctx, "permanent_lease", effectiveLease == 0)

		if s.audit != nil {
			audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
				Actor:  audit.SystemActor(ModuleNamePortMapping),
				Action: "device.port_mapping.apply",
				Target: fmt.Sprintf("%s:%d/TCP", gate.ep.LocationHost, after.ExternalPort),
				Result: audit.ResultOK,
				Detail: map[string]any{
					"owner":           after.Owner,
					"external_port":   after.ExternalPort,
					"internal_port":   after.InternalPort,
					"lease_seconds":   effectiveLease,
					"permanent_lease": effectiveLease == 0,
				},
			})
		}
		return nil

	case reconcile.OpDelete:
		before, err := decodePortMappingChangeState(c.Before)
		if err != nil {
			return err
		}
		return s.deleteOwnedMappingSafe(ctx, before, true)

	default:
		return fmt.Errorf("unsupported port_mapping change op %q", c.Op)
	}
}

func (s *Service) revertPortMappingChange(ctx context.Context, c reconcile.Change) error {
	switch c.Op {
	case reconcile.OpNoop:
		return nil

	case reconcile.OpCreate:
		after, err := decodePortMappingChangeState(c.After)
		if err != nil {
			return err
		}
		stepKey := portMappingStepKey(after.Owner, after.IGDLocationHost, after.ExternalPort)
		mut, ok := s.popPortMappingStepMutation(stepKey)
		if !ok || !mut.applied {
			return nil
		}
		if mut.reusedSame {
			// 本步只是续租了原先就存在的同 owner 映射，回滚时不删除原映射
			return nil
		}
		return s.deleteOwnedMappingSafe(ctx, after, false)

	case reconcile.OpUpdate:
		before, err := decodePortMappingChangeState(c.Before)
		if err != nil {
			return err
		}
		after, _ := decodePortMappingChangeState(c.After)
		checkKey := portMappingStepKey(before.Owner, before.IGDLocationHost, before.ExternalPort)
		if after != nil {
			checkKey = portMappingStepKey(after.Owner, after.IGDLocationHost, after.ExternalPort)
		}
		mut, ok := s.popPortMappingStepMutation(checkKey)
		if !ok || !mut.applied {
			return nil
		}
		gate, gErr := s.checkGateG(ctx)
		if gErr != nil {
			return gErr
		}
		entry, effectiveLease, _, addErr := s.addMappingWith725Fallback(ctx, gate.ep, before.ExternalPort, before.InternalPort, before.LeaseSeconds, before.Description)
		if addErr != nil {
			return addErr
		}
		return s.upsertPortMappingRecord(before.Owner, gate.ep, entry, effectiveLease, PortMappingStatusActive, s.now().UTC(), "")

	case reconcile.OpDelete:
		before, err := decodePortMappingChangeState(c.Before)
		if err != nil {
			return err
		}
		stepKey := portMappingStepKey(before.Owner, before.IGDLocationHost, before.ExternalPort)
		mut, ok := s.popPortMappingStepMutation(stepKey)
		if !ok || !mut.deletedRouter {
			return nil
		}
		gate, gErr := s.checkGateG(ctx)
		if gErr != nil {
			return gErr
		}
		entry, effectiveLease, _, addErr := s.addMappingWith725Fallback(ctx, gate.ep, before.ExternalPort, before.InternalPort, before.LeaseSeconds, before.Description)
		if addErr != nil {
			return addErr
		}
		return s.upsertPortMappingRecord(before.Owner, gate.ep, entry, effectiveLease, PortMappingStatusActive, s.now().UTC(), "")

	default:
		return fmt.Errorf("unsupported port_mapping revert op %q", c.Op)
	}
}

// deleteOwnedMappingSafe 严格遵循 M6b D8 执行删除：
// 删除前先查询路由器当前条目，仅当条目仍属于 ohmynet 本映射时执行删除；
// 714（已不存在）视为成功；条目已变成他人的，跳过删除、发出告警并清理本地记录。
func (s *Service) deleteOwnedMappingSafe(ctx context.Context, target *PortMappingChangeState, trackStep bool) error {
	if !s.IsPortMappingEnabled() {
		return &PortMappingError{
			ReasonCode: ReasonPortMappingDisabled,
			Message:    "UPnP port mapping is disabled",
			Cause:      ErrPortMappingDisabled,
		}
	}
	pm := s.portMapperClient()
	if pm == nil {
		return &PortMappingError{
			ReasonCode: ReasonIGDNotFound,
			Message:    "UPnP IGD client is not configured",
			Cause:      upnpigd.ErrIGDNotFound,
		}
	}
	ep, err := pm.LocateGateway(ctx)
	if err != nil {
		return wrapUPnPError(err)
	}

	desc := target.Description
	if desc == "" && target.Owner != "" {
		desc = PortMappingDescriptionForOwner(target.Owner)
	}
	wantClient := target.InternalClient
	if wantClient == "" {
		wantClient = ep.EgressIPv4.Unmap().String()
	}

	existing, err := pm.GetMappingOnEndpoint(ctx, ep, target.ExternalPort)
	switch {
	case errors.Is(err, upnpigd.ErrMappingNotFound):
		// D8 / §3 #3：714 视为删除成功
		s.removePortMappingDBAndCache(target.Owner, target.IGDLocationHost, ep.LocationHost, target.ExternalPort)
		return nil
	case err != nil:
		return wrapUPnPError(err)
	}

	// D8：校验条目是否仍为本映射（描述、内部地址、内部端口匹配）
	if !isMatchingOwnedEntry(existing, desc, wantClient, target.InternalPort) {
		reconcile.AddStepWarningCode(ctx, "port_mapping_delete_skipped_foreign", map[string]any{
			"external_port": target.ExternalPort,
		})
		if s.audit != nil {
			audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
				Actor:  audit.SystemActor(ModuleNamePortMapping),
				Action: "device.port_mapping.delete_skipped_foreign",
				Target: fmt.Sprintf("%s:%d/TCP", ep.LocationHost, target.ExternalPort),
				Result: audit.ResultOK,
				Detail: map[string]any{
					"owner":         target.Owner,
					"external_port": target.ExternalPort,
					"expected_desc": desc,
					"actual_desc":   redact.SanitizeDisplayString(existing.Description, 64),
				},
			})
		}
		s.removePortMappingDBAndCache(target.Owner, target.IGDLocationHost, ep.LocationHost, target.ExternalPort)
		return nil
	}

	if err := pm.DeleteMappingOnEndpoint(ctx, ep, target.ExternalPort); err != nil {
		return wrapUPnPError(err)
	}
	if trackStep {
		stepKey := portMappingStepKey(target.Owner, target.IGDLocationHost, target.ExternalPort)
		s.recordPortMappingStepMutation(stepKey, portMappingStepMutation{
			applied:       true,
			deletedRouter: true,
		})
	}
	s.removePortMappingDBAndCache(target.Owner, target.IGDLocationHost, ep.LocationHost, target.ExternalPort)
	if s.audit != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  audit.SystemActor(ModuleNamePortMapping),
			Action: "device.port_mapping.delete",
			Target: fmt.Sprintf("%s:%d/TCP", ep.LocationHost, target.ExternalPort),
			Result: audit.ResultOK,
			Detail: map[string]any{
				"owner":         target.Owner,
				"external_port": target.ExternalPort,
			},
		})
	}
	return nil
}

// addMappingWith725Fallback 执行写入并在路由器返回 SOAP 725（仅支持永久租期）时按 D4 回退为 lease=0。
func (s *Service) addMappingWith725Fallback(ctx context.Context, ep *upnpigd.GatewayEndpoint, extPort, intPort, lease int, desc string) (*adapter.PortMappingEntry, int, bool, error) {
	pm := s.portMapperClient()
	entry, err := pm.AddMappingOnEndpoint(ctx, ep, adapter.PortMappingAddRequest{
		ExternalPort:  extPort,
		InternalPort:  intPort,
		LeaseDuration: lease,
		Description:   desc,
	})
	if err == nil {
		return entry, lease, false, nil
	}
	if lease > 0 && errors.Is(err, upnpigd.ErrOnlyPermanentLeases) {
		entry0, err0 := pm.AddMappingOnEndpoint(ctx, ep, adapter.PortMappingAddRequest{
			ExternalPort:  extPort,
			InternalPort:  intPort,
			LeaseDuration: 0,
			Description:   desc,
		})
		if err0 != nil {
			return nil, 0, false, wrapUPnPError(err0)
		}
		return entry0, 0, true, nil
	}
	return nil, 0, false, wrapUPnPError(err)
}

func recordToChangeState(rec *core.Record) PortMappingChangeState {
	return PortMappingChangeState{
		Owner:           rec.GetString("owner"),
		IGDLocationHost: rec.GetString("igd_location_host"),
		ServiceType:     rec.GetString("service_type"),
		ExternalPort:    rec.GetInt("external_port"),
		Protocol:        rec.GetString("protocol"),
		InternalClient:  rec.GetString("internal_client"),
		InternalPort:    rec.GetInt("internal_port"),
		LeaseSeconds:    rec.GetInt("lease_seconds"),
		Description:     rec.GetString("description"),
	}
}

func decodePortMappingChangeState(v any) (*PortMappingChangeState, error) {
	if v == nil {
		return nil, errors.New("port_mapping change state is nil")
	}
	switch s := v.(type) {
	case *PortMappingChangeState:
		if s == nil {
			return nil, errors.New("port_mapping change state is nil")
		}
		return s, nil
	case PortMappingChangeState:
		return &s, nil
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("encode port_mapping change state: %w", err)
		}
		var out PortMappingChangeState
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("decode port_mapping change state: %w", err)
		}
		return &out, nil
	}
}

func portMappingStepKey(owner, igdHost string, extPort int) string {
	return fmt.Sprintf("%s|%s|%d", strings.TrimSpace(owner), strings.TrimSpace(igdHost), extPort)
}

func (s *Service) recordPortMappingStepMutation(key string, m portMappingStepMutation) {
	s.pmStateMu.Lock()
	s.pmAppliedMutations[key] = m
	s.pmStateMu.Unlock()
}

func (s *Service) popPortMappingStepMutation(key string) (portMappingStepMutation, bool) {
	s.pmStateMu.Lock()
	m, ok := s.pmAppliedMutations[key]
	delete(s.pmAppliedMutations, key)
	s.pmStateMu.Unlock()
	return m, ok
}
