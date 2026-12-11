package device

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// Confirm 将待确认设备标记为已确认，并可选更新名称与设备类型（M5 D3）。
func (s *Service) Confirm(ctx context.Context, actor, ip, id string, in ConfirmInput) (*DeviceDTO, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrNotFound
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	rec, err := s.app.FindRecordById(migrations.CollectionDevices, id)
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
	rec.Set("confirmed", true)
	if rec.GetString("source") == "" {
		rec.Set("source", SourceManual)
	}

	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("confirm device: %w", err)
	}

	dto := recordToDTO(rec)
	s.recordAudit(ctx, audit.Event{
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

// MergeInto 将源设备（通常为待确认设备）合并到目标已有设备并删除源记录（M5 D3）：
//   - 绝不覆写目标设备用户已维护的 name、kind、notes、手动 ips 与手动 vendor；
//   - 若目标设备 MAC 为空而源设备有 MAC，则迁移 MAC 与 mac_randomized；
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

	srcRec, err := s.app.FindRecordById(migrations.CollectionDevices, sourceID)
	if err != nil {
		return nil, ErrNotFound
	}
	dstRec, err := s.app.FindRecordById(migrations.CollectionDevices, targetID)
	if err != nil {
		return nil, ErrNotFound
	}

	srcMAC := strings.TrimSpace(srcRec.GetString("mac"))
	dstMAC := strings.TrimSpace(dstRec.GetString("mac"))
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

	// 事务中先删除源设备以释放 MAC 唯一约束，再保存目标设备。
	err = s.app.RunInTransaction(func(txApp core.App) error {
		if err := txApp.Delete(srcRec); err != nil {
			return fmt.Errorf("delete merged source device: %w", err)
		}

		if dstMAC == "" && srcMAC != "" {
			dstRec.Set("mac", srcMAC)
			dstRec.Set("mac_randomized", IsRandomizedMAC(srcMAC))
		}
		dstRec.Set("discovered_ips", dstDips)
		if strings.TrimSpace(dstRec.GetString("hostname")) == "" && strings.TrimSpace(srcRec.GetString("hostname")) != "" {
			dstRec.Set("hostname", srcRec.GetString("hostname"))
			dstRec.Set("hostname_source", srcRec.GetString("hostname_source"))
		}
		if strings.TrimSpace(dstRec.GetString("vendor")) == "" && strings.TrimSpace(srcRec.GetString("vendor")) != "" {
			dstRec.Set("vendor", srcRec.GetString("vendor"))
			dstRec.Set("vendor_source", srcRec.GetString("vendor_source"))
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

		if err := txApp.Save(dstRec); err != nil {
			return fmt.Errorf("save merge target device: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	dto := recordToDTO(dstRec)
	s.recordAudit(ctx, audit.Event{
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

// IgnoreDevice 将待确认设备的 MAC 加入忽略列表并删除该待确认记录（M5 D3）。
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

	rec, err := s.app.FindRecordById(migrations.CollectionDevices, id)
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

	ignCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionDeviceIgnoredMACs)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", migrations.CollectionDeviceIgnoredMACs, err)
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
	s.recordAudit(ctx, audit.Event{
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

	ignCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionDeviceIgnoredMACs)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", migrations.CollectionDeviceIgnoredMACs, err)
	}

	var existing []*core.Record
	if err := s.app.RecordQuery(ignCol).Where(dbx.HashExp{"mac": mac}).Limit(1).All(&existing); err != nil {
		return nil, err
	}
	if len(existing) > 0 {
		return nil, fmt.Errorf("%w: MAC %q is already ignored", ErrConflict, mac)
	}

	rec := core.NewRecord(ignCol)
	rec.Set("mac", mac)
	rec.Set("note", note)
	if err := s.app.Save(rec); err != nil {
		if isUniqueConstraintErr(err) {
			return nil, fmt.Errorf("%w: MAC %q is already ignored", ErrConflict, mac)
		}
		return nil, fmt.Errorf("save ignored mac: %w", err)
	}

	dto := ignoredMACRecordToDTO(rec)
	s.recordAudit(ctx, audit.Event{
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
	ignCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionDeviceIgnoredMACs)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", migrations.CollectionDeviceIgnoredMACs, err)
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

	rec, err := s.app.FindRecordById(migrations.CollectionDeviceIgnoredMACs, id)
	if err != nil {
		return ErrNotFound
	}
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete ignored mac: %w", err)
	}
	s.recordAudit(ctx, audit.Event{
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
