package device

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// Confirm 将待确认设备标记为已确认，并可选更新名称与设备类型。
func (s *Service) Confirm(ctx context.Context, actor, ip, id string, in ConfirmInput) (*DeviceDTO, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrNotFound
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	rec, err := s.app.FindRecordById(collections.CollectionDevices, id)
	if err != nil {
		return nil, ErrNotFound
	}

	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" {
			return nil, fmt.Errorf("%w: name cannot be empty", ErrInvalidInput)
		}
		if utf8.RuneCountInString(name) > maxNameLength {
			return nil, fmt.Errorf("%w: name exceeds %d characters", ErrInvalidInput, maxNameLength)
		}
		rec.Set("name", name)
	}
	if in.Kind != nil {
		kind, kErr := ValidateKind(*in.Kind, false)
		if kErr != nil {
			return nil, kErr
		}
		rec.Set("kind", kind)
	}
	if in.Model != nil {
		model := strings.TrimSpace(*in.Model)
		if utf8.RuneCountInString(model) > maxModelLength {
			return nil, fmt.Errorf("%w: model exceeds %d characters", ErrInvalidInput, maxModelLength)
		}
		rec.Set("model", model)
		rec.Set("model_source", ModelSourceManual)
	}
	rec.Set("kind_source", KindSourceManual)
	rec.Set("name_source", NameSourceManual)
	rec.Set("confirmed", true)
	if rec.GetString("source") == "" {
		rec.Set("source", SourceManual)
	}

	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("confirm device: %w", err)
	}

	dto := recordToDTO(rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: ActionDeviceConfirm,
		Target: dto.ID,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{
			"name": dto.Name,
			"kind": dto.Kind,
		},
	})
	return &dto, nil
}

// MergeInto 将待确认源设备合并到目标已有设备并删除源记录：
//   - 仅允许 confirmed=false 的待确认设备作为合并源，已确认设备返回 409 ErrConflict；
//   - 绝不覆写目标设备用户已维护的 name、kind、notes、手动 ips 与手动 vendor（含用户主动清空的 vendor）；
//   - 目标 MAC 为空时迁移源 MAC，目标已有 MAC 时把源 MAC 及源 alias_macs 并入目标 alias_macs（去重、上限 16、全局唯一冲突返回 409）；
//   - 合并非冲突的 discovered_ips、空的 hostname/vendor 及时间边界。
func (s *Service) MergeInto(ctx context.Context, actor, ip, sourceID, targetID string) (*DeviceDTO, error) {
	sourceID = strings.TrimSpace(sourceID)
	targetID = strings.TrimSpace(targetID)
	if sourceID == "" || targetID == "" {
		return nil, fmt.Errorf("%w: source and target device IDs are required", ErrInvalidInput)
	}
	if sourceID == targetID {
		return nil, fmt.Errorf("%w: cannot merge a device into itself", ErrInvalidInput)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	devCol, err := s.app.FindCollectionByNameOrId(collections.CollectionDevices)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionDevices, err)
	}
	srcRec, err := s.app.FindRecordById(devCol, sourceID)
	if err != nil {
		return nil, ErrNotFound
	}
	// 已确认设备不得作为合并源，防止丢失其名称、备注、手动 IP 与适配器配置。
	if srcRec.GetBool("confirmed") {
		return nil, fmt.Errorf("%w: confirmed device cannot be used as merge source", ErrConflict)
	}
	dstRec, err := s.app.FindRecordById(devCol, targetID)
	if err != nil {
		return nil, ErrNotFound
	}

	srcMAC, _ := NormalizeMAC(srcRec.GetString("mac"))
	dstMAC, _ := NormalizeMAC(dstRec.GetString("mac"))
	srcAliases := decodeStringArrayField(srcRec, "alias_macs")
	dstAliases := decodeStringArrayField(dstRec, "alias_macs")

	finalPrimaryMAC := dstMAC
	migratedPrimary := false
	rawMergedAliases := make([]string, 0, len(dstAliases)+len(srcAliases)+1)
	rawMergedAliases = append(rawMergedAliases, dstAliases...)
	if finalPrimaryMAC == "" && srcMAC != "" {
		finalPrimaryMAC = srcMAC
		migratedPrimary = true
	} else if srcMAC != "" {
		rawMergedAliases = append(rawMergedAliases, srcMAC)
	}
	rawMergedAliases = append(rawMergedAliases, srcAliases...)

	finalAliases, aErr := NormalizeAliasMACs(finalPrimaryMAC, rawMergedAliases)
	if aErr != nil {
		return nil, fmt.Errorf("%w: %v", ErrConflict, aErr)
	}
	if err := s.ensureMergedMACsUniqueLocked(devCol, srcRec.Id, dstRec.Id, finalPrimaryMAC, finalAliases); err != nil {
		return nil, err
	}
	dstDips := s.mergeSourceDiscoveredIPs(srcRec, dstRec)

	// 事务中先删除源设备以释放 MAC 唯一约束，再保存目标设备。
	err = s.app.RunInTransaction(func(txApp core.App) error {
		if err := txApp.Delete(srcRec); err != nil {
			return fmt.Errorf("delete merged source device: %w", err)
		}
		applyMergedSourceFields(srcRec, dstRec, migratedPrimary, finalPrimaryMAC, finalAliases, dstDips)
		if err := txApp.Save(dstRec); err != nil {
			return fmt.Errorf("save merge target device: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	dto := recordToDTO(dstRec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: ActionDeviceMerge,
		Target: dstRec.Id,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{
			"source_id": sourceID,
			"target_id": targetID,
		},
	})
	return &dto, nil
}

// ensureMergedMACsUniqueLocked 校验合并后的全部 MAC（主 MAC + alias_macs）不与任何第三台设备冲突（返回 409）。
func (s *Service) ensureMergedMACsUniqueLocked(devCol *core.Collection, srcID, dstID, primaryMAC string, aliases []string) error {
	wantMACs := make(map[string]struct{}, 1+len(aliases))
	if primaryMAC != "" {
		wantMACs[primaryMAC] = struct{}{}
	}
	for _, am := range aliases {
		wantMACs[am] = struct{}{}
	}
	if len(wantMACs) == 0 {
		return nil
	}
	var allDevs []*core.Record
	if err := s.app.RecordQuery(devCol).All(&allDevs); err != nil {
		return fmt.Errorf("check merge MAC uniqueness: %w", err)
	}
	for _, r := range allDevs {
		if r.Id == srcID || r.Id == dstID {
			continue
		}
		if em, mErr := NormalizeMAC(r.GetString("mac")); mErr == nil && em != "" {
			if _, conflict := wantMACs[em]; conflict {
				return fmt.Errorf("%w: MAC address %q is already assigned to device %q (%s)", ErrConflict, em, r.GetString("name"), r.Id)
			}
		}
		for _, ea := range decodeStringArrayField(r, "alias_macs") {
			if na, mErr := NormalizeMAC(ea); mErr == nil && na != "" {
				if _, conflict := wantMACs[na]; conflict {
					return fmt.Errorf("%w: MAC address %q is already assigned as alias to device %q (%s)", ErrConflict, na, r.GetString("name"), r.Id)
				}
			}
		}
	}
	return nil
}

func (s *Service) mergeSourceDiscoveredIPs(srcRec, dstRec *core.Record) []DiscoveredIP {
	srcDips := decodeDiscoveredIPsField(srcRec)
	dstDips := decodeDiscoveredIPsField(dstRec)

	dstManualSet := make(map[string]struct{})
	for _, mip := range decodeStringArrayField(dstRec, "ips") {
		if norm, nErr := NormalizeIP(mip); nErr == nil {
			dstManualSet[norm] = struct{}{}
		}
	}

	for _, d := range srcDips {
		if _, isManual := dstManualSet[d.IP]; isManual {
			continue
		}
		ts, _ := time.Parse(time.RFC3339, d.LastSeen)
		if ts.IsZero() {
			ts = s.now().UTC()
		}
		if len(d.Sources) == 0 {
			dstDips, _ = upsertDiscoveredIP(dstDips, d.IP, d.Family, "", ts)
		} else {
			for _, srcTag := range d.Sources {
				dstDips, _ = upsertDiscoveredIP(dstDips, d.IP, d.Family, srcTag, ts)
			}
		}
	}
	return dstDips
}

func applyMergedSourceFields(
	srcRec, dstRec *core.Record,
	migratedPrimary bool,
	finalPrimaryMAC string,
	finalAliases []string,
	dstDips []DiscoveredIP,
) {
	if migratedPrimary {
		dstRec.Set("mac", finalPrimaryMAC)
		dstRec.Set("mac_randomized", IsRandomizedMAC(finalPrimaryMAC))
	}
	dstRec.Set("alias_macs", finalAliases)
	dstRec.Set("discovered_ips", dstDips)
	if strings.TrimSpace(dstRec.GetString("hostname")) == "" &&
		strings.TrimSpace(dstRec.GetString("hostname_source")) != HostnameSourceManual &&
		strings.TrimSpace(srcRec.GetString("hostname")) != "" {
		dstRec.Set("hostname", srcRec.GetString("hostname"))
		dstRec.Set("hostname_source", srcRec.GetString("hostname_source"))
	}
	if strings.TrimSpace(dstRec.GetString("vendor")) == "" &&
		strings.TrimSpace(dstRec.GetString("vendor_source")) != VendorSourceManual &&
		strings.TrimSpace(srcRec.GetString("vendor")) != "" {
		dstRec.Set("vendor", srcRec.GetString("vendor"))
		dstRec.Set("vendor_source", srcRec.GetString("vendor_source"))
	}
	if strings.TrimSpace(dstRec.GetString("model")) == "" &&
		strings.TrimSpace(dstRec.GetString("model_source")) != ModelSourceManual &&
		strings.TrimSpace(srcRec.GetString("model")) != "" {
		dstRec.Set("model", srcRec.GetString("model"))
		dstRec.Set("model_source", srcRec.GetString("model_source"))
	}
	if srcFirst := srcRec.GetDateTime("first_seen").Time(); !srcFirst.IsZero() {
		dstFirst := dstRec.GetDateTime("first_seen").Time()
		if dstFirst.IsZero() || srcFirst.Before(dstFirst) {
			dstRec.Set("first_seen", srcFirst)
		}
	}
	if srcLast := srcRec.GetDateTime("last_seen").Time(); !srcLast.IsZero() {
		advanceLastSeen(dstRec, srcLast)
	}
}

// IgnoreDevice 将待确认设备的 MAC 加入忽略列表并删除该待确认记录。
func (s *Service) IgnoreDevice(ctx context.Context, actor, ip, id, note string) (*IgnoredMACDTO, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrNotFound
	}
	note = strings.TrimSpace(note)
	if utf8.RuneCountInString(note) > maxIgnoreNoteLength {
		return nil, fmt.Errorf("%w: note exceeds %d characters", ErrInvalidInput, maxIgnoreNoteLength)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	rec, err := s.app.FindRecordById(collections.CollectionDevices, id)
	if err != nil {
		return nil, ErrNotFound
	}
	if rec.GetBool("confirmed") {
		return nil, fmt.Errorf("%w: only unconfirmed devices can be ignored directly; delete or add MAC to ignore list", ErrConflict)
	}
	mac, err := NormalizeMAC(rec.GetString("mac"))
	if err != nil || mac == "" {
		return nil, fmt.Errorf("%w: device has no MAC address to ignore", ErrInvalidInput)
	}

	ignCol, err := s.app.FindCollectionByNameOrId(collections.CollectionDeviceIgnoredMACs)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionDeviceIgnoredMACs, err)
	}

	var saved *core.Record
	err = s.app.RunInTransaction(func(txApp core.App) error {
		var existing []*core.Record
		if err := txApp.RecordQuery(ignCol).Where(dbx.HashExp{"mac": mac}).Limit(1).All(&existing); err != nil {
			return err
		}
		if len(existing) > 0 {
			saved = existing[0]
			if note != "" {
				saved.Set("note", note)
				if err := txApp.Save(saved); err != nil {
					return err
				}
			}
		} else {
			saved = core.NewRecord(ignCol)
			saved.Set("mac", mac)
			saved.Set("note", note)
			if err := txApp.Save(saved); err != nil {
				return err
			}
		}
		if err := txApp.Delete(rec); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("ignore device: %w", err)
	}

	dto := ignoredMACRecordToDTO(saved)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: ActionDeviceIgnore,
		Target: id,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{
			"ignored_id": dto.ID,
		},
	})
	return &dto, nil
}

// IgnoreMAC 直接将指定 MAC 加入忽略表。
func (s *Service) IgnoreMAC(ctx context.Context, actor, ip string, in IgnoreMACInput) (*IgnoredMACDTO, error) {
	mac, err := NormalizeMAC(in.MAC)
	if err != nil || mac == "" {
		return nil, fmt.Errorf("%w: valid MAC address is required", ErrInvalidInput)
	}
	note := strings.TrimSpace(in.Note)
	if utf8.RuneCountInString(note) > maxIgnoreNoteLength {
		return nil, fmt.Errorf("%w: note exceeds %d characters", ErrInvalidInput, maxIgnoreNoteLength)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	ignCol, err := s.app.FindCollectionByNameOrId(collections.CollectionDeviceIgnoredMACs)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionDeviceIgnoredMACs, err)
	}

	var existing []*core.Record
	if err := s.app.RecordQuery(ignCol).Where(dbx.HashExp{"mac": mac}).Limit(1).All(&existing); err != nil {
		return nil, err
	}
	if len(existing) > 0 {
		return nil, fmt.Errorf("%w: MAC %q is already ignored", ErrConflict, mac)
	}

	var saved *core.Record
	err = s.app.RunInTransaction(func(txApp core.App) error {
		rec := core.NewRecord(ignCol)
		rec.Set("mac", mac)
		rec.Set("note", note)
		if err := txApp.Save(rec); err != nil {
			return err
		}
		saved = rec

		// 若已存在同 MAC 的待确认设备（confirmed=false），一并清理；绝不删除已确认设备。
		if devCol, dErr := txApp.FindCollectionByNameOrId(collections.CollectionDevices); dErr == nil {
			var pending []*core.Record
			if qErr := txApp.RecordQuery(devCol).
				Where(dbx.HashExp{"mac": mac, "confirmed": false}).
				All(&pending); qErr == nil {
				for _, p := range pending {
					if delErr := txApp.Delete(p); delErr != nil {
						return delErr
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, fmt.Errorf("%w: MAC %q is already ignored", ErrConflict, mac)
		}
		return nil, fmt.Errorf("save ignored mac: %w", err)
	}

	dto := ignoredMACRecordToDTO(saved)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: ActionDeviceIgnore,
		Target: dto.ID,
		Result: audit.ResultOK,
		IP:     ip,
	})
	return &dto, nil
}

// ListIgnoredMACs 列出全部被忽略的 MAC。
func (s *Service) ListIgnoredMACs(_ context.Context) ([]IgnoredMACDTO, error) {
	ignCol, err := s.app.FindCollectionByNameOrId(collections.CollectionDeviceIgnoredMACs)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionDeviceIgnoredMACs, err)
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(ignCol).OrderBy("created DESC", "id DESC").All(&recs); err != nil {
		return nil, fmt.Errorf("list ignored macs: %w", err)
	}
	out := make([]IgnoredMACDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, ignoredMACRecordToDTO(r))
	}
	return out, nil
}

// UnignoreMAC 从忽略列表中移除指定记录。
func (s *Service) UnignoreMAC(ctx context.Context, actor, ip, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrNotFound
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	rec, err := s.app.FindRecordById(collections.CollectionDeviceIgnoredMACs, id)
	if err != nil {
		return ErrNotFound
	}
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete ignored mac: %w", err)
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: ActionDeviceUnignore,
		Target: id,
		Result: audit.ResultOK,
		IP:     ip,
	})
	return nil
}

func ignoredMACRecordToDTO(r *core.Record) IgnoredMACDTO {
	return IgnoredMACDTO{
		ID:      r.Id,
		MAC:     r.GetString("mac"),
		Note:    r.GetString("note"),
		Created: r.GetDateTime("created").String(),
	}
}
