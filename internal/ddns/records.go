package ddns

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// DNS Records 读 + PATCH enabled + Plan / Apply / Sync
// -----------------------------------------------------------------------------

// ListRecords 列出全部 DDNS 记录及其同步状态。
func (s *Service) ListRecords() ([]RecordDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDNSRecords)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]RecordDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.enrichRecordDTO(r))
	}
	return out, nil
}

// GetRecord 返回单条 DDNS 记录详情。
func (s *Service) GetRecord(id string) (*RecordDTO, error) {
	r, err := s.app.FindRecordById(collections.CollectionDNSRecords, id)
	if err != nil {
		return nil, ErrNotFound
	}
	dto := s.enrichRecordDTO(r)
	return &dto, nil
}

// SetRecordEnabled 仅修改记录的 enabled 开关（不触碰远端 DNS 记录）；拒绝操作 owned_by 非空的记录。
func (s *Service) SetRecordEnabled(ctx context.Context, actor, ip, id string, enabled bool) (*RecordDTO, error) {
	rec, err := s.app.FindRecordById(collections.CollectionDNSRecords, id)
	if err != nil {
		return nil, ErrNotFound
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return nil, fmt.Errorf("%w: dns record is managed by %q and cannot be toggled manually", ErrOwnedByReadOnly, owner)
	}
	rec.Set("enabled", enabled)
	if enabled {
		rec.Set("next_retry_at", "")
	}
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("update record enabled: %w", err)
	}
	dto := s.enrichRecordDTO(rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ddns.record.toggle",
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": dto.Name, "type": dto.Type, "enabled": enabled},
		IP:     ip,
	})
	return &dto, nil
}

// PreviewCreatePlan 为拟新建的 DDNS 记录生成预览 Plan（不写本地库、不写远端）。
func (s *Service) PreviewCreatePlan(ctx context.Context, actor string, in RecordDraft) (*PlanPreview, error) {
	normDraft, provRec, srcCfg, err := s.validateRecordDraft(in, "")
	if err != nil {
		return nil, err
	}

	desiredIP, err := s.ipResolver.Resolve(ctx, srcCfg)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve ip source %q: %v", ErrInvalidInput, srcCfg.Name, err)
	}

	p, err := s.buildProviderFromRecord(ctx, provRec)
	if err != nil {
		return nil, err
	}
	remoteList, err := p.List(ctx, normDraft.Zone, normDraft.Name, normDraft.Type)
	if err != nil {
		return nil, fmt.Errorf("list remote records: %w", err)
	}
	existing := matchRemoteRecord(remoteList, "")

	plan, err := s.Plan(ctx, PlanDesired{
		Source:         "ddns:create:" + normDraft.Name,
		ProviderID:     provRec.Id,
		ProviderType:   provRec.GetString("type"),
		Zone:           normDraft.Zone,
		Name:           normDraft.Name,
		Type:           normDraft.Type,
		Value:          desiredIP.String(),
		TTL:            normDraft.TTL,
		Proxied:        normDraft.Proxied,
		KnownRemoteID:  "",
		ExistingRemote: existing,
	})
	if err != nil {
		return nil, err
	}

	pending := s.plans.Put(&PendingPlan{
		ID:                plan.ID,
		CreatedBy:         actor,
		Action:            PlanActionCreate,
		Draft:             normDraft,
		DesiredIP:         desiredIP.String(),
		OverwriteExisting: existing != nil,
		ExpectedRemote:    existing,
		Plan:              plan,
		LockKeys:          []string{recordLockKey(normDraft.Provider, normDraft.Zone, normDraft.Name, normDraft.Type)},
	})

	return pendingToPreview(pending), nil
}

// PreviewRecordPlan 为已有 DDNS 记录生成 sync / update / delete 预览 Plan（不写本地库、不写远端）。
// 拒绝操作 owned_by 非空的托管记录。
func (s *Service) PreviewRecordPlan(ctx context.Context, actor, recordID string, req RecordPlanRequest) (*PlanPreview, error) {
	rec, err := s.app.FindRecordById(collections.CollectionDNSRecords, recordID)
	if err != nil {
		return nil, ErrNotFound
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return nil, fmt.Errorf("%w: dns record is managed by %q and cannot be modified or deleted manually", ErrOwnedByReadOnly, owner)
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = PlanActionSync
	}
	if action != PlanActionSync && action != PlanActionUpdate && action != PlanActionDelete {
		return nil, fmt.Errorf("%w: unsupported plan action %q", ErrInvalidInput, action)
	}

	oldKey := recordLockKey(rec.GetString("provider"), rec.GetString("zone"), rec.GetString("name"), rec.GetString("type"))
	if action == PlanActionDelete {
		return s.previewDeleteRecordPlan(ctx, actor, rec, oldKey, req.DeleteRemote)
	}
	return s.previewSyncOrUpdateRecordPlan(ctx, actor, rec, action, oldKey, req.Draft)
}

func (s *Service) previewDeleteRecordPlan(ctx context.Context, actor string, rec *core.Record, oldKey string, deleteRemote bool) (*PlanPreview, error) {
	provRec, err := s.app.FindRecordById(collections.CollectionDNSProviders, rec.GetString("provider"))
	if err != nil {
		return nil, fmt.Errorf("find provider: %w", err)
	}
	var existing *provider.Record
	if deleteRemote {
		p, err := s.buildProviderFromRecord(ctx, provRec)
		if err != nil {
			return nil, err
		}
		list, err := p.List(ctx, rec.GetString("zone"), rec.GetString("name"), rec.GetString("type"))
		if err != nil {
			return nil, fmt.Errorf("list remote records: %w", err)
		}
		existing = matchRemoteRecord(list, rec.GetString("remote_id"))
	}

	plan, err := s.Plan(ctx, PlanDesired{
		Source:         "ddns:" + rec.Id,
		ProviderID:     provRec.Id,
		ProviderType:   provRec.GetString("type"),
		Zone:           rec.GetString("zone"),
		Name:           rec.GetString("name"),
		Type:           rec.GetString("type"),
		KnownRemoteID:  rec.GetString("remote_id"),
		Delete:         true,
		DeleteRemote:   deleteRemote,
		ExistingRemote: existing,
	})
	if err != nil {
		return nil, err
	}
	pending := s.plans.Put(&PendingPlan{
		ID:                       plan.ID,
		CreatedBy:                actor,
		Action:                   PlanActionDelete,
		RecordID:                 rec.Id,
		DeleteRemote:             deleteRemote,
		ExpectedRemote:           existing,
		ExpectedLocalUpdated:     rec.GetString("updated"),
		ExpectedLocalFingerprint: recordLocalFingerprint(rec),
		Plan:                     plan,
		LockKeys:                 []string{oldKey},
	})
	return pendingToPreview(pending), nil
}

func (s *Service) previewSyncOrUpdateRecordPlan(ctx context.Context, actor string, rec *core.Record, action, oldKey string, reqDraft *RecordDraft) (*PlanPreview, error) {
	var draft RecordDraft
	if action == PlanActionUpdate {
		if reqDraft == nil {
			return nil, fmt.Errorf("%w: draft is required for update plan", ErrInvalidInput)
		}
		draft = *reqDraft
	} else {
		en := rec.GetBool("enabled")
		draft = RecordDraft{
			Provider: rec.GetString("provider"),
			Zone:     rec.GetString("zone"),
			Name:     rec.GetString("name"),
			Type:     rec.GetString("type"),
			Source:   rec.GetString("source"),
			TTL:      rec.GetInt("ttl"),
			Proxied:  rec.GetBool("proxied"),
			Enabled:  &en,
			VerifyNS: rec.GetBool("verify_ns"),
		}
	}

	normDraft, provRec, srcCfg, err := s.validateRecordDraft(draft, rec.Id)
	if err != nil {
		return nil, err
	}
	desiredIP, err := s.ipResolver.Resolve(ctx, srcCfg)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve ip source %q: %v", ErrInvalidInput, srcCfg.Name, err)
	}

	p, err := s.buildProviderFromRecord(ctx, provRec)
	if err != nil {
		return nil, err
	}
	remoteList, err := p.List(ctx, normDraft.Zone, normDraft.Name, normDraft.Type)
	if err != nil {
		return nil, fmt.Errorf("list remote records: %w", err)
	}

	knownRemoteID := rec.GetString("remote_id")
	if normDraft.Provider != rec.GetString("provider") ||
		normDraft.Zone != rec.GetString("zone") ||
		normDraft.Name != rec.GetString("name") ||
		normDraft.Type != rec.GetString("type") {
		knownRemoteID = ""
	}
	existing := matchRemoteRecord(remoteList, knownRemoteID)

	plan, err := s.Plan(ctx, PlanDesired{
		Source:         "ddns:" + rec.Id,
		ProviderID:     provRec.Id,
		ProviderType:   provRec.GetString("type"),
		Zone:           normDraft.Zone,
		Name:           normDraft.Name,
		Type:           normDraft.Type,
		Value:          desiredIP.String(),
		TTL:            normDraft.TTL,
		Proxied:        normDraft.Proxied,
		KnownRemoteID:  knownRemoteID,
		ExistingRemote: existing,
	})
	if err != nil {
		return nil, err
	}

	newKey := recordLockKey(normDraft.Provider, normDraft.Zone, normDraft.Name, normDraft.Type)
	lockKeys := uniqueSortedStrings(oldKey, newKey)

	pending := s.plans.Put(&PendingPlan{
		ID:                       plan.ID,
		CreatedBy:                actor,
		Action:                   action,
		RecordID:                 rec.Id,
		Draft:                    normDraft,
		DesiredIP:                desiredIP.String(),
		OverwriteExisting:        existing != nil && (knownRemoteID == "" || existing.ID != knownRemoteID),
		ExpectedRemote:           existing,
		ExpectedLocalUpdated:     rec.GetString("updated"),
		ExpectedLocalFingerprint: recordLocalFingerprint(rec),
		Plan:                     plan,
		LockKeys:                 lockKeys,
	})
	return pendingToPreview(pending), nil
}

// ApplyPlan 执行预览过的内存 Plan：
//   - 严格校验创建者（换用户返回 403）、10 分钟有效期、单次执行；
//   - 与定时同步共用记录互斥锁；
//   - 执行前校验本地记录配置并重新 List 远端做漂移检测（发现漂移返回 409）；
//   - 经由 Reconciler 执行远端变更，随后落库本地配置；若远端成功而本地落库失败，明确写入审计与 ManualActions。
func (s *Service) ApplyPlan(ctx context.Context, actor, ip, planID string) (*ApplyResponse, error) {
	inspected, err := s.plans.InspectForApply(planID, actor)
	if err != nil {
		return nil, err
	}

	unlock := s.lockKeys(inspected.LockKeys)
	defer unlock()

	// 持锁后先校验本地记录是否在预览后发生变更或被删除（防止并发预览互相覆盖）。
	var currentLocalRec *core.Record
	if inspected.RecordID != "" {
		rec, findErr := s.app.FindRecordById(collections.CollectionDNSRecords, inspected.RecordID)
		if findErr != nil {
			return nil, ErrPlanLocalDrifted
		}
		if rec.GetString("updated") != inspected.ExpectedLocalUpdated ||
			recordLocalFingerprint(rec) != inspected.ExpectedLocalFingerprint {
			return nil, ErrPlanLocalDrifted
		}
		if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
			return nil, fmt.Errorf("%w: dns record is managed by %q and cannot be modified via manual DDNS apply", ErrOwnedByReadOnly, owner)
		}
		currentLocalRec = rec
	}

	// 在持有记录锁后再次做远端漂移检查（除非是本地不删远端的删除操作）。
	if inspected.Action != PlanActionDelete || inspected.DeleteRemote {
		targetProvider := inspected.Draft.Provider
		targetZone := inspected.Draft.Zone
		targetName := inspected.Draft.Name
		targetType := inspected.Draft.Type
		if inspected.Action == PlanActionDelete && currentLocalRec != nil {
			targetProvider = currentLocalRec.GetString("provider")
			targetZone = currentLocalRec.GetString("zone")
			targetName = currentLocalRec.GetString("name")
			targetType = currentLocalRec.GetString("type")
		}
		p, err := s.buildProvider(ctx, targetProvider)
		if err != nil {
			return nil, err
		}
		curList, err := p.List(ctx, targetZone, targetName, targetType)
		if err != nil {
			return nil, fmt.Errorf("drift check list remote records: %w", err)
		}
		prefID := ""
		if inspected.ExpectedRemote != nil {
			prefID = inspected.ExpectedRemote.ID
		}
		current := matchRemoteRecord(curList, prefID)
		if !sameRemoteRecord(inspected.ExpectedRemote, current) {
			return nil, ErrPlanDrifted
		}
	}

	// 原子消费该 Plan，保证同一 Plan 绝不会被并发或重复执行两次。
	pending, err := s.plans.Consume(planID, actor)
	if err != nil {
		return nil, err
	}

	res, execErr := s.reconciler.Execute(ctx, actor, pending.Plan)
	if execErr != nil || !res.Success {
		if execErr == nil {
			execErr = res.Err
		}
		var manual []reconcile.ManualAction
		if res != nil {
			manual = res.ManualActions
		}
		return &ApplyResponse{
			Success:       false,
			Action:        pending.Action,
			Result:        res,
			ManualActions: manual,
		}, execErr
	}

	remoteMutated := false
	for _, st := range res.Steps {
		if st.Change.Op != reconcile.OpNoop && st.Status == reconcile.StatusApplied {
			remoteMutated = true
			break
		}
	}

	// 远端成功后落库本地 dns_records
	persistedRec, deletedID, persistErr := s.persistAfterApply(pending)
	if persistErr != nil {
		cleanErr := redact.TextWithKey(nil, persistErr.Error())
		manualActions := append([]reconcile.ManualAction(nil), res.ManualActions...)
		if remoteMutated {
			var ch reconcile.Change
			if len(pending.Plan.Changes) > 0 {
				ch = pending.Plan.Changes[0]
			}
			manualActions = append(manualActions, reconcile.ManualAction{
				Change: ch,
				Reason: fmt.Sprintf("远端 DNS 已变更，但本地数据库保存失败（%s）；请核对远端记录并重新同步本地配置", cleanErr),
			})
		}
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "ddns.apply.local_persist_failed",
			Target: pending.ID,
			Result: audit.ResultError,
			Detail: map[string]any{
				"plan_id":        pending.ID,
				"action":         pending.Action,
				"remote_mutated": remoteMutated,
				"error":          cleanErr,
				"manual_actions": manualActions,
			},
			IP: ip,
		})
		return &ApplyResponse{
			Success:            false,
			Action:             pending.Action,
			Result:             res,
			LocalPersistFailed: true,
			ManualActions:      manualActions,
		}, fmt.Errorf("remote DNS updated but local database persistence failed: %w", persistErr)
	}

	resp := &ApplyResponse{
		Success:         true,
		Action:          pending.Action,
		Record:          persistedRec,
		DeletedRecordID: deletedID,
		Result:          res,
	}

	// 可选权威 DNS 校验：仅告警，绝不回滚。
	if pending.Action != PlanActionDelete && persistedRec != nil && persistedRec.VerifyNS {
		ok, warn := s.VerifyAuthoritativeNS(ctx, persistedRec.Zone, persistedRec.Name, persistedRec.Type, pending.DesiredIP)
		resp.NSVerified = &ok
		if warn != "" {
			resp.Warnings = append(resp.Warnings, warn)
		}
	}

	return resp, nil
}

func (s *Service) persistAfterApply(pending *PendingPlan) (*RecordDTO, string, error) {
	if s.localPersistHook != nil {
		if err := s.localPersistHook(pending.Action); err != nil {
			return nil, "", err
		}
	}

	nowStr := s.now().UTC().Format(time.RFC3339)
	switch pending.Action {
	case PlanActionDelete:
		rec, err := s.app.FindRecordById(collections.CollectionDNSRecords, pending.RecordID)
		if err != nil {
			return nil, pending.RecordID, nil
		}
		if err := s.app.Delete(rec); err != nil {
			return nil, "", err
		}
		return nil, pending.RecordID, nil

	case PlanActionCreate:
		col, err := s.app.FindCollectionByNameOrId(collections.CollectionDNSRecords)
		if err != nil {
			return nil, "", err
		}
		rec := core.NewRecord(col)
		s.applyDraftToRecord(rec, pending.Draft)
		rec.Set("owned_by", "") // 空值表示手动管理
		rec.Set("last_ip", pending.DesiredIP)
		rec.Set("last_sync", nowStr)
		rec.Set("last_error", "")
		rec.Set("fail_count", 0)
		rec.Set("next_retry_at", "")
		remoteID := s.takeAppliedRemoteID(pending.Draft.Provider, pending.Draft.Zone, pending.Draft.Name, pending.Draft.Type)
		if remoteID == "" && pending.ExpectedRemote != nil {
			remoteID = pending.ExpectedRemote.ID
		}
		rec.Set("remote_id", remoteID)
		if err := s.app.Save(rec); err != nil {
			return nil, "", err
		}
		dto := s.enrichRecordDTO(rec)
		return &dto, "", nil

	case PlanActionUpdate, PlanActionSync:
		rec, err := s.app.FindRecordById(collections.CollectionDNSRecords, pending.RecordID)
		if err != nil {
			return nil, "", err
		}
		if pending.Action == PlanActionUpdate {
			s.applyDraftToRecord(rec, pending.Draft)
		}
		rec.Set("last_ip", pending.DesiredIP)
		rec.Set("last_sync", nowStr)
		rec.Set("last_error", "")
		rec.Set("fail_count", 0)
		rec.Set("next_retry_at", "")
		remoteID := s.takeAppliedRemoteID(pending.Draft.Provider, pending.Draft.Zone, pending.Draft.Name, pending.Draft.Type)
		if remoteID != "" {
			rec.Set("remote_id", remoteID)
		} else if pending.ExpectedRemote != nil && pending.ExpectedRemote.ID != "" {
			rec.Set("remote_id", pending.ExpectedRemote.ID)
		}
		if err := s.app.Save(rec); err != nil {
			return nil, "", err
		}
		dto := s.enrichRecordDTO(rec)
		return &dto, "", nil
	default:
		return nil, "", fmt.Errorf("unknown plan action %q", pending.Action)
	}
}

func (s *Service) applyDraftToRecord(rec *core.Record, draft RecordDraft) {
	rec.Set("provider", draft.Provider)
	rec.Set("zone", draft.Zone)
	rec.Set("name", draft.Name)
	rec.Set("type", draft.Type)
	rec.Set("source", draft.Source)
	rec.Set("ttl", draft.TTL)
	rec.Set("proxied", draft.Proxied)
	enabled := true
	if draft.Enabled != nil {
		enabled = *draft.Enabled
	}
	rec.Set("enabled", enabled)
	rec.Set("verify_ns", draft.VerifyNS)
}

func (s *Service) validateRecordDraft(in RecordDraft, excludeRecordID string) (RecordDraft, *core.Record, ipsource.Config, error) {
	provID := strings.TrimSpace(in.Provider)
	srcID := strings.TrimSpace(in.Source)
	if provID == "" || srcID == "" {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: provider and source are required", ErrInvalidInput)
	}

	provRec, err := s.app.FindRecordById(collections.CollectionDNSProviders, provID)
	if err != nil {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: dns provider %q not found", ErrInvalidInput, provID)
	}
	provType := provRec.GetString("type")
	if !s.registry.IsSupported(provType) {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: provider type %q is not enabled", ErrInvalidInput, provType)
	}

	srcRec, err := s.app.FindRecordById(collections.CollectionIPSources, srcID)
	if err != nil {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: ip source %q not found", ErrInvalidInput, srcID)
	}
	// 手动 DDNS 记录不得引用其他模块托管的 owned ip_source。
	if owner := strings.TrimSpace(srcRec.GetString("owned_by")); owner != "" {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: ip source %q is managed by %q and cannot be referenced by manual DDNS records", ErrOwnedByReadOnly, srcRec.GetString("name"), owner)
	}

	recType := strings.ToUpper(strings.TrimSpace(in.Type))
	if recType != "A" && recType != "AAAA" {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: record type must be A or AAAA", ErrInvalidInput)
	}
	wantFamily := netx.FamilyV4
	if recType == "AAAA" {
		wantFamily = netx.FamilyV6
	}
	if srcRec.GetInt("family") != wantFamily {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: record type %s requires an IPv%d source, got IPv%d", ErrInvalidInput, recType, wantFamily, srcRec.GetInt("family"))
	}

	normZone, fqdn, _, err := provider.NormalizeZoneAndName(in.Zone, in.Name)
	if err != nil {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	ttl := in.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl < 1 || ttl > 86400 {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: ttl must be between 1 and 86400", ErrInvalidInput)
	}

	proxied := in.Proxied && provType == provider.TypeCloudflare

	// 校验 (provider, zone, name, type) 唯一性
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDNSRecords)
	if err != nil {
		return RecordDraft{}, nil, ipsource.Config{}, err
	}
	var dup []*core.Record
	q := s.app.RecordQuery(col).Where(dbx.HashExp{
		"provider": provID,
		"zone":     normZone,
		"name":     fqdn,
		"type":     recType,
	})
	if excludeRecordID != "" {
		q = q.AndWhere(dbx.Not(dbx.HashExp{"id": excludeRecordID}))
	}
	if err := q.Limit(1).All(&dup); err != nil {
		return RecordDraft{}, nil, ipsource.Config{}, err
	}
	if len(dup) > 0 {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: record (%s, %s, %s) already exists for this provider", ErrConflict, normZone, fqdn, recType)
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	out := RecordDraft{
		Provider: provID,
		Zone:     normZone,
		Name:     fqdn,
		Type:     recType,
		Source:   srcID,
		TTL:      ttl,
		Proxied:  proxied,
		Enabled:  &enabled,
		VerifyNS: in.VerifyNS,
	}
	srcCfg := ipsource.Config{
		ID:     srcRec.Id,
		Name:   srcRec.GetString("name"),
		Kind:   srcRec.GetString("kind"),
		Family: srcRec.GetInt("family"),
		Params: json.RawMessage(srcRec.GetString("params")),
	}
	return out, provRec, srcCfg, nil
}

func (s *Service) enrichRecordDTO(r *core.Record) RecordDTO {
	dto := RecordDTO{
		ID:          r.Id,
		Provider:    r.GetString("provider"),
		Zone:        r.GetString("zone"),
		Name:        r.GetString("name"),
		Type:        r.GetString("type"),
		Source:      r.GetString("source"),
		TTL:         r.GetInt("ttl"),
		Proxied:     r.GetBool("proxied"),
		OwnedBy:     r.GetString("owned_by"),
		Enabled:     r.GetBool("enabled"),
		VerifyNS:    r.GetBool("verify_ns"),
		LastIP:      r.GetString("last_ip"),
		LastSync:    r.GetString("last_sync"),
		LastError:   r.GetString("last_error"),
		RemoteID:    r.GetString("remote_id"),
		NextRetryAt: r.GetString("next_retry_at"),
		FailCount:   r.GetInt("fail_count"),
		Created:     r.GetString("created"),
		Updated:     r.GetString("updated"),
	}
	if prov, err := s.app.FindRecordById(collections.CollectionDNSProviders, dto.Provider); err == nil {
		dto.ProviderName = prov.GetString("name")
		dto.ProviderType = prov.GetString("type")
	}
	if src, err := s.app.FindRecordById(collections.CollectionIPSources, dto.Source); err == nil {
		dto.SourceName = src.GetString("name")
		dto.SourceKind = src.GetString("kind")
	}
	return dto
}
