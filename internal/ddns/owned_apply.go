package ddns

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ownedStepMutation 记录单次 owned ApplyChange 实际对远端与本地执行的变更，确保 RevertChange 只回滚本步修改的内容。
type ownedStepMutation struct {
	applied         bool
	createdRemoteID string
	overwroteRemote *provider.Record
	deletedOwned    bool
}

func ownedStepTrackKey(owner, providerID, zone, name, recType string) string {
	return strings.TrimSpace(owner) + "|" + recordLockKey(providerID, zone, name, recType)
}

func (s *Service) clearOwnedStepMutation(key string) {
	s.ownedStepsMu.Lock()
	delete(s.ownedAppliedSteps, key)
	s.ownedStepsMu.Unlock()
}

func (s *Service) recordOwnedStepMutation(key string, m ownedStepMutation) {
	s.ownedStepsMu.Lock()
	s.ownedAppliedSteps[key] = m
	s.ownedStepsMu.Unlock()
}

func (s *Service) popOwnedStepMutation(key string) (ownedStepMutation, bool) {
	s.ownedStepsMu.Lock()
	m, ok := s.ownedAppliedSteps[key]
	delete(s.ownedAppliedSteps, key)
	s.ownedStepsMu.Unlock()
	return m, ok
}

// ensureOwnedIPSourceForRecord 为每条受管 DNS 记录维护独占的 owned ip_source（粒度为每条记录独立，不跨记录共享）。
func (s *Service) ensureOwnedIPSourceForRecord(owner, sourceKind string, family int, staticIP, existingSourceID, fqdn, recType string, existingLocal *core.Record) (string, error) {
	if sourceKind == "existing" {
		srcID := strings.TrimSpace(existingSourceID)
		if srcID == "" {
			return "", fmt.Errorf("%w: existing_source_id is required", ErrInvalidInput)
		}
		srcRec, err := s.app.FindRecordById(collections.CollectionIPSources, srcID)
		if err != nil {
			return "", fmt.Errorf("%w: referenced ip source %q not found", ErrInvalidInput, srcID)
		}
		if strings.TrimSpace(srcRec.GetString("owned_by")) != "" {
			return "", fmt.Errorf("%w: cannot reference owned ip source %q", ErrOwnedByReadOnly, srcID)
		}
		return srcRec.Id, nil
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionIPSources)
	if err != nil {
		return "", err
	}

	var rawParams json.RawMessage
	switch sourceKind {
	case ipsource.KindStatic:
		rawParams, _ = json.Marshal(ipsource.StaticParams{IP: strings.TrimSpace(staticIP)})
	case ipsource.KindInterface:
		rawParams = json.RawMessage(`{}`)
	case ipsource.KindUPnPWAN:
		rawParams = json.RawMessage(`{}`)
	default:
		return "", fmt.Errorf("%w: unsupported owned source kind %q", ErrInvalidInput, sourceKind)
	}
	normParams, err := ipsource.ValidateConfig(sourceKind, family, rawParams)
	if err != nil {
		return "", err
	}

	// 若当前本地记录已有同 owner 且仅被本条记录独占引用的 owned ip_source，原地更新；否则为本条记录新建独立 ip_source。
	var rec *core.Record
	if existingLocal != nil {
		curSrcID := strings.TrimSpace(existingLocal.GetString("source"))
		if curSrcID != "" {
			if curSrc, findErr := s.app.FindRecordById(collections.CollectionIPSources, curSrcID); findErr == nil &&
				strings.TrimSpace(curSrc.GetString("owned_by")) == owner {
				refs, refErr := s.findReferencingRecords("source", curSrc.Id)
				if refErr == nil && (len(refs) == 0 || (len(refs) == 1 && refs[0].ID == existingLocal.Id)) {
					rec = curSrc
				}
			}
		}
	}

	if rec == nil {
		baseName := fmt.Sprintf("owned:%s:%s:%s", owner, strings.ToUpper(strings.TrimSpace(recType)), strings.ToLower(strings.TrimSpace(fqdn)))
		if len(baseName) > 120 {
			h := sha256.Sum256([]byte(baseName))
			baseName = baseName[:100] + ":" + hex.EncodeToString(h[:8])
		}
		rec = core.NewRecord(col)
		rec.Set("name", baseName)
		rec.Set("owned_by", owner)
	}
	rec.Set("kind", sourceKind)
	rec.Set("family", family)
	rec.Set("params", string(normParams))
	if err := s.app.Save(rec); err != nil {
		// 极罕见的名称冲突兜底（追加唯一哈希）
		h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", owner, recType, fqdn, s.now().UnixNano())))
		fallbackName := fmt.Sprintf("owned:%s:v%d:%s", owner, family, hex.EncodeToString(h[:8]))
		if len(fallbackName) > 128 {
			fallbackName = fallbackName[:128]
		}
		rec.Set("name", fallbackName)
		if err2 := s.app.Save(rec); err2 != nil {
			return "", fmt.Errorf("save owned ip source: %w", err2)
		}
	}
	return rec.Id, nil
}

// cleanupUnreferencedOwnedIPSources 仅清理 owned_by == owner 且不再被任何 dns_records 引用的 ip_sources。
func (s *Service) cleanupUnreferencedOwnedIPSources(owner string) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return
	}
	srcCol, err := s.app.FindCollectionByNameOrId(collections.CollectionIPSources)
	if err != nil {
		return
	}
	var ownedSrcs []*core.Record
	if err := s.app.RecordQuery(srcCol).Where(dbx.HashExp{"owned_by": cleanOwner}).All(&ownedSrcs); err != nil {
		return
	}
	for _, src := range ownedSrcs {
		refs, rErr := s.findReferencingRecords("source", src.Id)
		if rErr == nil && len(refs) == 0 {
			_ = s.app.Delete(src)
		}
	}
}

func (s *Service) applyOwnedChange(ctx context.Context, c reconcile.Change) error {
	after, err := decodeChangeState(c.After)
	if err != nil {
		return err
	}
	var before *ChangeState
	if c.Before != nil {
		before, _ = decodeChangeState(c.Before)
	}
	return s.applyOwnedUpsert(ctx, after, c.Op, before, true)
}

func findRemoteByID(list []provider.Record, id string) (provider.Record, bool) {
	target := strings.TrimSpace(id)
	if target == "" {
		return provider.Record{}, false
	}
	for _, r := range list {
		if strings.TrimSpace(r.ID) == target {
			return r, true
		}
	}
	return provider.Record{}, false
}

func (s *Service) applyOwnedUpsert(ctx context.Context, after *ChangeState, op string, before *ChangeState, trackStep bool) error {
	lockKey := recordLockKey(after.ProviderID, after.Zone, after.Name, after.Type)
	unlock := s.lockKeys([]string{lockKey})
	defer unlock()

	stepKey := ownedStepTrackKey(after.Owner, after.ProviderID, after.Zone, after.Name, after.Type)
	if trackStep {
		// 先清除旧记录，避免失败回滚时误读前一次执行留下的记录。
		s.clearOwnedStepMutation(stepKey)
	}

	if conflict, err := s.CheckManualRecordConflict(after.ProviderID, after.Zone, after.Name, after.Type, after.Owner); err != nil {
		return err
	} else if conflict != nil {
		return conflict
	}

	localRec, err := s.findLocalRecordByTuple(after.ProviderID, after.Zone, after.Name, after.Type)
	if err != nil {
		return err
	}

	p, err := s.buildProvider(ctx, after.ProviderID)
	if err != nil {
		return err
	}

	// 核心安全守卫：写入前检查远端真实状态，严禁静默覆盖不归 ohmynet 管理的记录！
	existingList, err := p.List(ctx, after.Zone, after.Name, after.Type)
	if err != nil {
		return fmt.Errorf("list remote DNS records before owned write: %w", err)
	}

	targetRemoteID, overwroteRemote, isNewRemote, err := resolveOwnedUpsertRemoteTarget(localRec, after, op, before, existingList)
	if err != nil {
		return err
	}

	rec := provider.Record{
		ID:      targetRemoteID,
		Zone:    after.Zone,
		Name:    after.Name,
		Type:    after.Type,
		Value:   after.Value,
		TTL:     after.TTL,
		Proxied: after.Proxied,
	}
	updated, err := p.Upsert(ctx, rec)
	if err != nil {
		return err
	}

	// 远端写入成功后立刻登记本步变更（即使后续本地落库失败，RevertChange 也能精确回滚本步写入的 ID 或恢复原值）。
	if trackStep {
		mut := ownedStepMutation{
			applied:         true,
			overwroteRemote: overwroteRemote,
		}
		if isNewRemote {
			mut.createdRemoteID = strings.TrimSpace(updated.ID)
		}
		s.recordOwnedStepMutation(stepKey, mut)
	}
	s.rememberAppliedRemoteID(after.ProviderID, after.Zone, after.Name, after.Type, updated.ID)

	savedRec, err := s.persistOwnedRecordAfterUpsert(localRec, after, updated.ID)
	if err != nil {
		return err
	}

	reconcile.SetStepDetail(ctx, "record_id", savedRec.Id)
	reconcile.SetStepDetail(ctx, "remote_id", updated.ID)
	reconcile.SetStepDetail(ctx, "value", after.Value)

	if after.VerifyNS {
		ok, warn := s.VerifyAuthoritativeNS(ctx, after.Zone, after.Name, after.Type, after.Value)
		reconcile.SetStepDetail(ctx, "ns_verified", ok)
		if warn != "" {
			reconcile.AddStepWarning(ctx, warn)
		}
	}
	return nil
}

func resolveOwnedUpsertRemoteTarget(
	localRec *core.Record,
	after *ChangeState,
	op string,
	before *ChangeState,
	existingList []provider.Record,
) (targetRemoteID string, overwroteRemote *provider.Record, isNewRemote bool, err error) {
	// 提取用户显式确认覆盖的远端记录快照（可能经由 OpCreate.After.ExistingRemote 或 OpUpdate.Before(Owner=="") 传入）。
	var confirmedRemote *provider.Record
	if after.ExistingRemote != nil && strings.TrimSpace(after.ExistingRemote.ID) != "" {
		cp := *after.ExistingRemote
		confirmedRemote = &cp
	} else if op == reconcile.OpUpdate && before != nil && strings.TrimSpace(before.Owner) == "" && strings.TrimSpace(before.RemoteID) != "" {
		confirmedRemote = &provider.Record{
			ID:      strings.TrimSpace(before.RemoteID),
			Zone:    before.Zone,
			Name:    before.Name,
			Type:    before.Type,
			Value:   before.Value,
			TTL:     before.TTL,
			Proxied: before.Proxied,
		}
	}

	if localRec != nil {
		// 本地已有同 owner 托管行：只允许操作本地记载的 remote_id（若远端被外部删掉则新建，若被外部换成了陌生 ID 则报漂移）。
		ownedRemoteID := strings.TrimSpace(localRec.GetString("remote_id"))
		if ownedRemoteID == "" && before != nil && strings.TrimSpace(before.Owner) == strings.TrimSpace(after.Owner) {
			ownedRemoteID = strings.TrimSpace(before.RemoteID)
		}
		switch {
		case len(existingList) == 0:
			return "", nil, true, nil
		case ownedRemoteID != "":
			if _, ok := findRemoteByID(existingList, ownedRemoteID); ok {
				return ownedRemoteID, nil, false, nil
			}
			if confirmedRemote != nil {
				if matched, ok := findRemoteByID(existingList, confirmedRemote.ID); ok {
					cp := matched
					return matched.ID, &cp, false, nil
				}
				return "", nil, false, fmt.Errorf("%w: remote DNS record for %s (%s) changed (expected id=%s)", ErrPlanDrifted, after.Name, after.Type, confirmedRemote.ID)
			}
			return "", nil, false, fmt.Errorf("%w: remote DNS record for %s (%s) no longer matches managed id=%s; please preview again", ErrPlanDrifted, after.Name, after.Type, ownedRemoteID)
		default:
			return "", nil, false, fmt.Errorf("%w: remote DNS record for %s (%s) exists without matching managed remote_id; please preview again", ErrPlanDrifted, after.Name, after.Type)
		}
	}

	// 本地没有该 owner 的记录（首次新建或覆盖外部记录）
	if len(existingList) == 0 {
		return "", nil, true, nil
	}
	if confirmedRemote != nil {
		matched, ok := findRemoteByID(existingList, confirmedRemote.ID)
		if !ok {
			return "", nil, false, fmt.Errorf("%w: remote DNS record for %s (%s) changed since preview (expected id=%s); please preview again", ErrPlanDrifted, after.Name, after.Type, confirmedRemote.ID)
		}
		cp := matched
		return matched.ID, &cp, false, nil
	}
	return "", nil, false, fmt.Errorf("%w: unmanaged remote DNS record %s (%s, id=%s) already exists; please preview again and confirm overwrite", ErrPlanDrifted, after.Name, after.Type, existingList[0].ID)
}

func (s *Service) persistOwnedRecordAfterUpsert(localRec *core.Record, after *ChangeState, remoteID string) (*core.Record, error) {
	family := netx.FamilyV4
	if strings.EqualFold(after.Type, "AAAA") {
		family = netx.FamilyV6
	}
	srcKind := after.SourceKind
	if srcKind == "" {
		srcKind = ipsource.KindStatic
	}
	staticIP := after.StaticIP
	if srcKind == ipsource.KindStatic && staticIP == "" {
		staticIP = after.Value
	}
	srcID, err := s.ensureOwnedIPSourceForRecord(after.Owner, srcKind, family, staticIP, after.ExistingSourceID, after.Name, after.Type, localRec)
	if err != nil {
		return nil, err
	}

	if localRec == nil {
		col, cErr := s.app.FindCollectionByNameOrId(collections.CollectionDNSRecords)
		if cErr != nil {
			return nil, cErr
		}
		localRec = core.NewRecord(col)
	}
	nowStr := s.now().UTC().Format(time.RFC3339)
	localRec.Set("provider", after.ProviderID)
	localRec.Set("zone", after.Zone)
	localRec.Set("name", after.Name)
	localRec.Set("type", after.Type)
	localRec.Set("source", srcID)
	ttl := after.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	localRec.Set("ttl", ttl)
	localRec.Set("proxied", after.Proxied)
	localRec.Set("owned_by", after.Owner)
	localRec.Set("enabled", true)
	localRec.Set("verify_ns", after.VerifyNS)
	localRec.Set("last_ip", after.Value)
	localRec.Set("last_sync", nowStr)
	localRec.Set("last_error", "")
	localRec.Set("fail_count", 0)
	localRec.Set("next_retry_at", "")
	localRec.Set("remote_id", remoteID)
	if err := s.app.Save(localRec); err != nil {
		return nil, fmt.Errorf("persist owned dns record: %w", err)
	}
	s.cleanupUnreferencedOwnedIPSources(after.Owner)
	return localRec, nil
}

func (s *Service) applyOwnedDelete(ctx context.Context, before *ChangeState, trackStep bool) error {
	lockKey := recordLockKey(before.ProviderID, before.Zone, before.Name, before.Type)
	unlock := s.lockKeys([]string{lockKey})
	defer unlock()

	stepKey := ownedStepTrackKey(before.Owner, before.ProviderID, before.Zone, before.Name, before.Type)
	if trackStep {
		s.clearOwnedStepMutation(stepKey)
	}

	localRec, err := s.findLocalRecordByTuple(before.ProviderID, before.Zone, before.Name, before.Type)
	if err != nil {
		return err
	}
	// 本地没有属于该 owner 的托管行时，绝不触碰远端（禁止按名称盲删非 ohmynet 管理的记录）！
	if localRec == nil {
		s.cleanupUnreferencedOwnedIPSources(before.Owner)
		return nil
	}
	existingOwner := strings.TrimSpace(localRec.GetString("owned_by"))
	if existingOwner != strings.TrimSpace(before.Owner) {
		return &OwnerConflictError{
			ConflictID:    localRec.Id,
			ConflictOwner: existingOwner,
			Resource:      "dns_record",
			Detail:        fmt.Sprintf("cannot delete dns record %s (%s): owned by %q, not %q", before.Name, before.Type, existingOwner, before.Owner),
		}
	}

	// 仅删除本地 owned 行明确记载的 remote_id；为空时禁止调用 provider.Delete。
	remoteID := strings.TrimSpace(localRec.GetString("remote_id"))
	if remoteID != "" {
		p, err := s.buildProvider(ctx, before.ProviderID)
		if err != nil {
			return err
		}
		if err := p.Delete(ctx, provider.Record{
			ID:   remoteID,
			Zone: before.Zone,
			Name: before.Name,
			Type: before.Type,
		}); err != nil && !errors.Is(err, provider.ErrRecordNotFound) {
			return err
		}
	}
	if trackStep {
		s.recordOwnedStepMutation(stepKey, ownedStepMutation{
			applied:      true,
			deletedOwned: true,
		})
	}

	if err := s.app.Delete(localRec); err != nil {
		return fmt.Errorf("delete local owned dns record: %w", err)
	}
	s.cleanupUnreferencedOwnedIPSources(before.Owner)
	return nil
}

func (s *Service) revertOwnedChange(ctx context.Context, c reconcile.Change) error {
	switch c.Op {
	case reconcile.OpCreate:
		after, err := decodeChangeState(c.After)
		if err != nil {
			return err
		}
		stepKey := ownedStepTrackKey(after.Owner, after.ProviderID, after.Zone, after.Name, after.Type)
		mut, ok := s.popOwnedStepMutation(stepKey)
		// 若本步未写入过远端（例如失败在 List/漂移校验/Upsert 故障），绝不碰远端！
		if !ok || !mut.applied {
			return nil
		}

		lockKey := recordLockKey(after.ProviderID, after.Zone, after.Name, after.Type)
		unlock := s.lockKeys([]string{lockKey})
		defer unlock()

		p, err := s.buildProvider(ctx, after.ProviderID)
		if err != nil {
			return err
		}
		switch {
		case mut.overwroteRemote != nil:
			// 本步覆盖的是用户确认过的远端未纳管记录 -> 恢复原值，绝不删除！
			if _, err := p.Upsert(ctx, *mut.overwroteRemote); err != nil {
				return err
			}
		case mut.createdRemoteID != "":
			// 本步新建的远端记录 -> 仅删除本步写入的明确 ID。
			if err := p.Delete(ctx, provider.Record{
				ID:   mut.createdRemoteID,
				Zone: after.Zone,
				Name: after.Name,
				Type: after.Type,
			}); err != nil && !errors.Is(err, provider.ErrRecordNotFound) {
				return err
			}
		}
		if localRec, fErr := s.findLocalRecordByTuple(after.ProviderID, after.Zone, after.Name, after.Type); fErr == nil && localRec != nil && strings.TrimSpace(localRec.GetString("owned_by")) == after.Owner {
			_ = s.app.Delete(localRec)
		}
		s.cleanupUnreferencedOwnedIPSources(after.Owner)
		return nil

	case reconcile.OpUpdate:
		before, err := decodeChangeState(c.Before)
		if err != nil {
			return err
		}
		after, _ := decodeChangeState(c.After)
		owner := before.Owner
		if owner == "" && after != nil {
			owner = after.Owner
		}
		stepKey := ownedStepTrackKey(owner, before.ProviderID, before.Zone, before.Name, before.Type)
		mut, ok := s.popOwnedStepMutation(stepKey)
		// 若本步 OpUpdate 未曾修改远端（例如漂移校验或 Upsert 失败），直接返回不做破坏性回滚。
		if !ok || !mut.applied {
			return nil
		}

		// 更新前本身是同 owner 管理的记录：恢复远端与本地记录。
		if strings.TrimSpace(before.Owner) != "" {
			restore := *before
			if mut.createdRemoteID != "" {
				restore.RemoteID = mut.createdRemoteID
				restore.ExistingRemote = &provider.Record{
					ID:      mut.createdRemoteID,
					Zone:    before.Zone,
					Name:    before.Name,
					Type:    before.Type,
					Value:   before.Value,
					TTL:     before.TTL,
					Proxied: before.Proxied,
				}
			}
			return s.applyOwnedUpsert(ctx, &restore, reconcile.OpUpdate, &restore, false)
		}

		// 更新前是外部未纳管的远端记录：恢复原值（若本步因外部提前删掉而新建则删除本步新建 ID），并移除本次新建的本地 owned 行。
		lockKey := recordLockKey(before.ProviderID, before.Zone, before.Name, before.Type)
		unlock := s.lockKeys([]string{lockKey})
		defer unlock()

		p, err := s.buildProvider(ctx, before.ProviderID)
		if err != nil {
			return err
		}
		switch {
		case mut.overwroteRemote != nil:
			if _, err := p.Upsert(ctx, *mut.overwroteRemote); err != nil {
				return err
			}
		case mut.createdRemoteID != "":
			if err := p.Delete(ctx, provider.Record{
				ID:   mut.createdRemoteID,
				Zone: before.Zone,
				Name: before.Name,
				Type: before.Type,
			}); err != nil && !errors.Is(err, provider.ErrRecordNotFound) {
				return err
			}
		}
		if after != nil && after.Owner != "" {
			if localRec, fErr := s.findLocalRecordByTuple(after.ProviderID, after.Zone, after.Name, after.Type); fErr == nil && localRec != nil && strings.TrimSpace(localRec.GetString("owned_by")) == after.Owner {
				_ = s.app.Delete(localRec)
			}
			s.cleanupUnreferencedOwnedIPSources(after.Owner)
		}
		return nil

	case reconcile.OpDelete:
		before, err := decodeChangeState(c.Before)
		if err != nil {
			return err
		}
		stepKey := ownedStepTrackKey(before.Owner, before.ProviderID, before.Zone, before.Name, before.Type)
		mut, ok := s.popOwnedStepMutation(stepKey)
		if !ok || !mut.applied {
			return nil
		}
		// 恢复被本步删除的 owned 记录（原 remote_id 已删，需清空后新建）
		restore := *before
		restore.RemoteID = ""
		return s.applyOwnedUpsert(ctx, &restore, reconcile.OpCreate, nil, false)

	default:
		return fmt.Errorf("unsupported ddns owned revert op %q", c.Op)
	}
}
