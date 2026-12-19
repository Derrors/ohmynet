package exposure

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/tunnel"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ScanOrphans 只读扫描所有跨模块中 owned_by=exposure:<id> 但对应 Exposure 已不存在的孤儿对象。
// 严格只读，绝不自动删除任何对象（尤其绝不自动删除 DNS 记录），仅记录并供前端触发预览清理 Plan。
func (s *Service) ScanOrphans(ctx context.Context) (*OrphanSummaryDTO, error) {
	validOwners, err := s.loadAllValidExposureOwners()
	if err != nil {
		return nil, err
	}

	var items []OrphanItem

	if s.ddns != nil {
		records, err := s.ddns.ListAllOwnedByPrefix(OwnerPrefix)
		if err != nil {
			return nil, fmt.Errorf("scan orphan dns records: %w", err)
		}
		for _, r := range records {
			if _, ok := validOwners[r.OwnedBy]; !ok {
				items = append(items, OrphanItem{
					Module:  ddns.ModuleName,
					Owner:   r.OwnedBy,
					ID:      r.ID,
					Summary: fmt.Sprintf("%s %s (%s -> %s)", r.Type, r.Name, r.Zone, r.LastIP),
				})
			}
		}
	}

	if s.portMappings != nil {
		validIDs := make(map[string]bool, len(validOwners))
		for owner := range validOwners {
			validIDs[strings.TrimPrefix(owner, OwnerPrefix)] = true
		}
		pmOrphans, err := s.portMappings.ListOrphanPortMappings(ctx, validIDs)
		if err != nil {
			return nil, fmt.Errorf("scan orphan port mappings: %w", err)
		}
		for _, o := range pmOrphans {
			id := o.RecordID
			if id == "" {
				id = fmt.Sprintf("%s:%d/%s", o.IGDLocationHost, o.ExternalPort, o.Protocol)
			}
			items = append(items, OrphanItem{
				Module:  device.ModuleNamePortMapping,
				Owner:   o.Owner,
				ID:      id,
				Summary: fmt.Sprintf("%d/%s -> %s:%d (%s, %s)", o.ExternalPort, o.Protocol, o.InternalClient, o.InternalPort, o.Description, o.Source),
			})
		}
	}

	if s.tunnel != nil {
		proxies, err := s.tunnel.ListAllOwnedByPrefix(ctx, OwnerPrefix)
		if err != nil {
			return nil, fmt.Errorf("scan orphan frp proxies: %w", err)
		}
		for _, p := range proxies {
			if _, ok := validOwners[p.OwnedBy]; !ok {
				items = append(items, OrphanItem{
					Module:  tunnel.ModuleName,
					Owner:   p.OwnedBy,
					ID:      p.ID,
					Summary: fmt.Sprintf("%s (%s on server %s)", p.Name, p.ProxyType, p.ServerID),
				})
			}
		}
	}

	if s.ingress != nil {
		routes, err := s.ingress.ListAllOwnedByPrefix(ctx, OwnerPrefix)
		if err != nil {
			return nil, fmt.Errorf("scan orphan ingress routes: %w", err)
		}
		for _, rt := range routes {
			if _, ok := validOwners[rt.OwnedBy]; !ok {
				items = append(items, OrphanItem{
					Module:  ingress.ModuleName,
					Owner:   rt.OwnedBy,
					ID:      rt.ID,
					Summary: fmt.Sprintf("%s -> %s", rt.Hostname, rt.Upstream),
				})
			}
		}
	}

	if s.acme != nil {
		certs, err := s.acme.ListAllOwnedByPrefix(ctx, OwnerPrefix)
		if err != nil {
			return nil, fmt.Errorf("scan orphan certificates: %w", err)
		}
		for _, c := range certs {
			if _, ok := validOwners[c.OwnedBy]; !ok {
				items = append(items, OrphanItem{
					Module:  acme.ModuleName,
					Owner:   c.OwnedBy,
					ID:      c.ID,
					Summary: fmt.Sprintf("cert %s (%s)", strings.Join(c.Domains, ","), c.Status),
				})
			}
		}
	}

	if s.mihomoManaged != nil {
		owners, err := s.mihomoManaged.ListOwnersByPrefix(ctx, OwnerPrefix)
		if err != nil {
			return nil, fmt.Errorf("scan orphan mihomo entries: %w", err)
		}
		for _, owner := range owners {
			if _, ok := validOwners[owner]; !ok {
				items = append(items, OrphanItem{
					Module:  "mihomo",
					Owner:   owner,
					ID:      owner,
					Summary: fmt.Sprintf("mihomo DIRECT/fake-ip-filter entries for %s", owner),
				})
			}
		}
	}

	if items == nil {
		items = []OrphanItem{}
	}
	summary := &OrphanSummaryDTO{
		CheckedAt: s.now().UTC().Format(time.RFC3339),
		Count:     len(items),
		Items:     items,
	}

	s.orphansMu.Lock()
	s.lastOrphan = summary
	s.orphansMu.Unlock()

	if len(items) > 0 {
		s.logger.Warn("detected orphan exposure managed resources (read-only scan, no auto-delete)", "count", len(items))
	}
	return summary, nil
}

// GetOrphans 返回当前孤儿对象清单（触发一次只读实时扫描，确保展示结果最新）。
func (s *Service) GetOrphans(ctx context.Context) (*OrphanSummaryDTO, error) {
	return s.ScanOrphans(ctx)
}

// PreviewOrphanCleanupPlan 为孤儿受管对象生成待确认清理 Plan（仅生成 Plan，绝不自动删除）。
// ownerFilter 为空时纳入全部孤儿对象，非空时仅清理指定 owner（如 "exposure:<id>"）。
func (s *Service) PreviewOrphanCleanupPlan(ctx context.Context, actor, ownerFilter string) (*OrphanPlanPreviewDTO, error) {
	validOwners, err := s.loadAllValidExposureOwners()
	if err != nil {
		return nil, err
	}
	filter := strings.TrimSpace(ownerFilter)

	planID := newRandomID("exporph_")
	plan := &reconcile.Plan{
		ID:     planID,
		Source: "exposure:orphans",
	}
	var (
		items        []OrphanItem
		mihomoOwners = make(map[string]struct{})
		warnings     []string
	)

	matches := func(owner string) bool {
		if _, valid := validOwners[owner]; valid {
			return false
		}
		if filter != "" && owner != filter {
			return false
		}
		return true
	}

	// 逆序清理：ddns → port_mapping → tunnel → ingress → acme，随后登记待清空的 mihomo 所有者
	if err := s.appendOrphanDDNSChanges(plan, &items, matches); err != nil {
		return nil, err
	}
	if err := s.appendOrphanPortMappingChanges(ctx, plan, &items, validOwners, matches); err != nil {
		return nil, err
	}
	if err := s.appendOrphanTunnelChanges(ctx, plan, &items, matches); err != nil {
		return nil, err
	}
	if err := s.appendOrphanIngressChanges(ctx, plan, &items, matches); err != nil {
		return nil, err
	}
	if err := s.appendOrphanACMEChanges(ctx, plan, &items, matches); err != nil {
		return nil, err
	}
	if err := s.collectOrphanMihomoItems(ctx, &items, mihomoOwners, matches); err != nil {
		return nil, err
	}

	if items == nil {
		items = []OrphanItem{}
	}
	if len(mihomoOwners) > 0 {
		warnings = append(warnings, fmt.Sprintf("清理确认后还将清空 %d 个孤儿所有者对应的 mihomo 托管条目", len(mihomoOwners)))
	}

	orphanOwnerList := make([]string, 0, len(mihomoOwners))
	for o := range mihomoOwners {
		orphanOwnerList = append(orphanOwnerList, o)
	}
	sort.Strings(orphanOwnerList)

	expiresAt := s.now().Add(s.planTTL)
	s.orphanPlans.Put(planID, "orphans", actor, &pendingOrphanPlan{
		id:           planID,
		createdBy:    actor,
		expiresAt:    expiresAt,
		orphanOwners: orphanOwnerList,
		items:        items,
		plan:         plan,
	})

	return &OrphanPlanPreviewDTO{
		PlanID:    planID,
		ExpiresAt: expiresAt,
		Items:     items,
		Plan:      plan,
		Warnings:  warnings,
	}, nil
}

func (s *Service) appendOrphanDDNSChanges(plan *reconcile.Plan, items *[]OrphanItem, matches func(string) bool) error {
	if s.ddns == nil {
		return nil
	}
	records, err := s.ddns.ListAllOwnedByPrefix(OwnerPrefix)
	if err != nil {
		return fmt.Errorf("list orphan dns records: %w", err)
	}
	for _, r := range records {
		if !matches(r.OwnedBy) {
			continue
		}
		st := s.dnsDTOToChangeState(r, r.OwnedBy)
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     ddns.ModuleName,
			Target:     fmt.Sprintf("dns:%s:%s/%s", st.ProviderType, st.Name, st.Type),
			Op:         reconcile.OpDelete,
			Before:     st,
			After:      nil,
			Reversible: true,
		})
		*items = append(*items, OrphanItem{
			Module:  ddns.ModuleName,
			Owner:   r.OwnedBy,
			ID:      r.ID,
			Summary: fmt.Sprintf("%s %s (%s -> %s)", r.Type, r.Name, r.Zone, r.LastIP),
		})
	}
	return nil
}

func (s *Service) appendOrphanPortMappingChanges(
	ctx context.Context,
	plan *reconcile.Plan,
	items *[]OrphanItem,
	validOwners map[string]struct{},
	matches func(string) bool,
) error {
	if s.portMappings == nil {
		return nil
	}
	validIDs := make(map[string]bool, len(validOwners))
	for owner := range validOwners {
		validIDs[strings.TrimPrefix(owner, OwnerPrefix)] = true
	}
	pmOrphans, err := s.portMappings.ListOrphanPortMappings(ctx, validIDs)
	if err != nil {
		return fmt.Errorf("list orphan port mappings: %w", err)
	}
	for _, o := range pmOrphans {
		if !matches(o.Owner) {
			continue
		}
		plan.Changes = append(plan.Changes, s.portMappings.PlanDeleteOrphanPortMapping(o))
		id := o.RecordID
		if id == "" {
			id = fmt.Sprintf("%s:%d/%s", o.IGDLocationHost, o.ExternalPort, o.Protocol)
		}
		*items = append(*items, OrphanItem{
			Module:  device.ModuleNamePortMapping,
			Owner:   o.Owner,
			ID:      id,
			Summary: fmt.Sprintf("%d/%s -> %s:%d (%s, %s)", o.ExternalPort, o.Protocol, o.InternalClient, o.InternalPort, o.Description, o.Source),
		})
	}
	return nil
}

func (s *Service) appendOrphanTunnelChanges(ctx context.Context, plan *reconcile.Plan, items *[]OrphanItem, matches func(string) bool) error {
	if s.tunnel == nil {
		return nil
	}
	proxies, err := s.tunnel.ListAllOwnedByPrefix(ctx, OwnerPrefix)
	if err != nil {
		return fmt.Errorf("list orphan frp proxies: %w", err)
	}
	for _, p := range proxies {
		if !matches(p.OwnedBy) {
			continue
		}
		st := proxyDTOToChangeState(p, p.OwnedBy)
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     tunnel.ModuleName,
			Target:     fmt.Sprintf("tunnel:%s:%s", p.ServerID, p.Name),
			Op:         reconcile.OpDelete,
			Before:     st,
			After:      nil,
			Reversible: true,
		})
		*items = append(*items, OrphanItem{
			Module:  tunnel.ModuleName,
			Owner:   p.OwnedBy,
			ID:      p.ID,
			Summary: fmt.Sprintf("%s (%s on server %s)", p.Name, p.ProxyType, p.ServerID),
		})
	}
	return nil
}

func (s *Service) appendOrphanIngressChanges(ctx context.Context, plan *reconcile.Plan, items *[]OrphanItem, matches func(string) bool) error {
	if s.ingress == nil {
		return nil
	}
	routes, err := s.ingress.ListAllOwnedByPrefix(ctx, OwnerPrefix)
	if err != nil {
		return fmt.Errorf("list orphan ingress routes: %w", err)
	}
	for _, rt := range routes {
		if !matches(rt.OwnedBy) {
			continue
		}
		st := routeDTOToChangeState(rt, rt.OwnedBy)
		plan.Changes = append(plan.Changes, reconcile.Change{
			Module:     ingress.ModuleName,
			Target:     fmt.Sprintf("ingress:%s", rt.Hostname),
			Op:         reconcile.OpDelete,
			Before:     st,
			After:      nil,
			Reversible: true,
		})
		*items = append(*items, OrphanItem{
			Module:  ingress.ModuleName,
			Owner:   rt.OwnedBy,
			ID:      rt.ID,
			Summary: fmt.Sprintf("%s -> %s", rt.Hostname, rt.Upstream),
		})
	}
	return nil
}

func (s *Service) appendOrphanACMEChanges(ctx context.Context, plan *reconcile.Plan, items *[]OrphanItem, matches func(string) bool) error {
	if s.acme == nil {
		return nil
	}
	certs, err := s.acme.ListAllOwnedByPrefix(ctx, OwnerPrefix)
	if err != nil {
		return fmt.Errorf("list orphan certs: %w", err)
	}
	for _, c := range certs {
		if !matches(c.OwnedBy) {
			continue
		}
		st := &acme.OwnedCertChangeState{
			Owner:         c.OwnedBy,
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
		*items = append(*items, OrphanItem{
			Module:  acme.ModuleName,
			Owner:   c.OwnedBy,
			ID:      c.ID,
			Summary: fmt.Sprintf("cert %s (%s)", strings.Join(c.Domains, ","), c.Status),
		})
	}
	return nil
}

func (s *Service) collectOrphanMihomoItems(
	ctx context.Context,
	items *[]OrphanItem,
	mihomoOwners map[string]struct{},
	matches func(string) bool,
) error {
	if s.mihomoManaged == nil {
		return nil
	}
	owners, err := s.mihomoManaged.ListOwnersByPrefix(ctx, OwnerPrefix)
	if err != nil {
		return fmt.Errorf("list orphan mihomo owners: %w", err)
	}
	for _, owner := range owners {
		if !matches(owner) {
			continue
		}
		mihomoOwners[owner] = struct{}{}
		*items = append(*items, OrphanItem{
			Module:  "mihomo",
			Owner:   owner,
			ID:      owner,
			Summary: fmt.Sprintf("mihomo DIRECT/fake-ip-filter entries for %s", owner),
		})
	}
	return nil
}

// ApplyOrphanCleanupPlan 在管理员确认后执行孤儿清理 Plan。
func (s *Service) ApplyOrphanCleanupPlan(ctx context.Context, actor, ip, planID string) (*reconcile.Result, error) {
	cleanPlanID := strings.TrimSpace(planID)
	pending, consumeErr := s.orphanPlans.ConsumeIf(cleanPlanID, "", func(p *pendingOrphanPlan) error {
		if s.now().After(p.expiresAt) {
			return ErrPlanExpired
		}
		return nil
	})
	if consumeErr != nil {
		if errors.Is(consumeErr, ErrPlanExpired) {
			s.orphanPlans.Delete(cleanPlanID)
			return nil, ErrPlanExpired
		}
		if errors.Is(consumeErr, planstore.ErrNotFound) {
			if _, wasUsed := s.usedOrphanPlans.Peek(cleanPlanID); wasUsed {
				return nil, ErrPlanAlreadyUsed
			}
			return nil, ErrPlanNotFound
		}
		return nil, consumeErr
	}
	s.usedOrphanPlans.Put(cleanPlanID, "orphans", pending.createdBy, cleanPlanID)
	planCopy := clonePlan(pending.plan)
	orphanOwners := append([]string(nil), pending.orphanOwners...)
	itemCount := len(pending.items)

	var (
		res *reconcile.Result
		err error
	)
	if len(planCopy.Changes) > 0 {
		res, err = s.reconciler.Execute(ctx, actor, planCopy)
		if err != nil {
			audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
				Actor:  actor,
				Action: "exposure.orphans.cleanup",
				Target: planID,
				Result: audit.ResultError,
				Detail: map[string]any{"item_count": itemCount, "error": truncateErr(err.Error())},
				IP:     ip,
			})
			return res, err
		}
	} else {
		res = &reconcile.Result{
			PlanID:  planCopy.ID,
			Source:  planCopy.Source,
			Success: true,
		}
	}

	if s.mihomoManaged != nil {
		for _, owner := range orphanOwners {
			if _, mErr := s.mihomoManaged.OwnerSync(ctx, SystemActorExposure, owner, nil); mErr != nil {
				s.logger.Warn("clear orphan mihomo entries failed", "owner", owner, "error", mErr)
			}
		}
	}

	_, _ = s.ScanOrphans(ctx)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "exposure.orphans.cleanup",
		Target: planID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"item_count":         itemCount,
			"cleared_mihomo_cnt": len(orphanOwners),
		},
		IP: ip,
	})
	return res, nil
}

func (s *Service) loadAllValidExposureOwners() (map[string]struct{}, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).All(&recs); err != nil {
		return nil, err
	}
	out := make(map[string]struct{}, len(recs))
	for _, r := range recs {
		out[OwnerKey(r.Id)] = struct{}{}
	}
	return out, nil
}
