package device

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ServiceConfig 配置设备服务依赖。
type ServiceConfig struct {
	App    core.App
	Audit  *audit.Service
	Logger *slog.Logger
}

// Service 管理受管设备清单（CRUD、唯一性校验与审计）。
type Service struct {
	app    core.App
	audit  *audit.Service
	logger *slog.Logger

	writeMu sync.Mutex
}

// NewService 创建设备管理服务。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.App == nil {
		return nil, errors.New("device service requires non-nil app")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		app:    cfg.App,
		audit:  cfg.Audit,
		logger: logger,
	}, nil
}

// List 按名称升序返回全部设备记录。
func (s *Service) List(_ context.Context) ([]DeviceDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDevices)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", migrations.CollectionDevices, err)
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("name ASC", "id ASC").All(&recs); err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	items := make([]DeviceDTO, 0, len(recs))
	for _, r := range recs {
		items = append(items, recordToDTO(r))
	}
	return items, nil
}

// Get 按 ID 返回单个设备。
func (s *Service) Get(_ context.Context, id string) (*DeviceDTO, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(migrations.CollectionDevices, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, ErrNotFound
	}
	dto := recordToDTO(rec)
	return &dto, nil
}

// Create 新建设备记录，执行类型/MAC/IP 规范化、跨设备 MAC/IP 冲突校验并写入审计日志。
func (s *Service) Create(ctx context.Context, actor, ip string, in CreateInput) (*DeviceDTO, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: name is required", ErrInvalidInput)
	}
	if utf8.RuneCountInString(name) > maxNameLength {
		return nil, fmt.Errorf("%w: name exceeds %d characters", ErrInvalidInput, maxNameLength)
	}
	kind, err := ValidateKind(in.Kind, true)
	if err != nil {
		return nil, err
	}
	mac, err := NormalizeMAC(in.MAC)
	if err != nil {
		return nil, err
	}
	ips, err := NormalizeIPs(in.IPs)
	if err != nil {
		return nil, err
	}
	notes := strings.TrimSpace(in.Notes)
	if utf8.RuneCountInString(notes) > maxNotesLength {
		return nil, fmt.Errorf("%w: notes exceeds %d characters", ErrInvalidInput, maxNotesLength)
	}
	site := strings.TrimSpace(in.Site)
	if utf8.RuneCountInString(site) > maxSiteLength {
		return nil, fmt.Errorf("%w: site exceeds %d characters", ErrInvalidInput, maxSiteLength)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDevices)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", migrations.CollectionDevices, err)
	}
	if err := s.checkUniquenessLocked(col, "", mac, ips); err != nil {
		return nil, err
	}

	rec := core.NewRecord(col)
	rec.Set("name", name)
	rec.Set("kind", kind)
	rec.Set("mac", mac)
	rec.Set("ips", ips)
	rec.Set("notes", notes)
	rec.Set("site", site)

	if err := s.app.Save(rec); err != nil {
		if isUniqueConstraintErr(err) {
			return nil, fmt.Errorf("%w: MAC address %q is already in use", ErrConflict, mac)
		}
		return nil, fmt.Errorf("save device: %w", err)
	}

	dto := recordToDTO(rec)
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: ActionDeviceCreate,
		Target: dto.ID,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{
			"name":     dto.Name,
			"kind":     dto.Kind,
			"mac":      dto.MAC,
			"ip_count": len(dto.IPs),
		},
	})
	return &dto, nil
}

// Update 更新设备记录（支持全量或部分字段），保持 MAC 与 IP 跨设备唯一并写入审计日志。
func (s *Service) Update(ctx context.Context, actor, ip, id string, in UpdateInput) (*DeviceDTO, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrNotFound
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDevices)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", migrations.CollectionDevices, err)
	}
	rec, err := s.app.FindRecordById(col, id)
	if err != nil {
		return nil, ErrNotFound
	}

	cur := recordToDTO(rec)
	name := cur.Name
	kind := cur.Kind
	mac := cur.MAC
	ips := cur.IPs
	notes := cur.Notes
	site := cur.Site

	if in.Name != nil {
		name = strings.TrimSpace(*in.Name)
		if name == "" {
			return nil, fmt.Errorf("%w: name cannot be empty", ErrInvalidInput)
		}
		if utf8.RuneCountInString(name) > maxNameLength {
			return nil, fmt.Errorf("%w: name exceeds %d characters", ErrInvalidInput, maxNameLength)
		}
	}
	if in.Kind != nil {
		k, err := ValidateKind(*in.Kind, false)
		if err != nil {
			return nil, err
		}
		kind = k
	}
	if in.MAC != nil {
		m, err := NormalizeMAC(*in.MAC)
		if err != nil {
			return nil, err
		}
		mac = m
	}
	if in.IPs != nil {
		normIPs, err := NormalizeIPs(*in.IPs)
		if err != nil {
			return nil, err
		}
		ips = normIPs
	}
	if in.Notes != nil {
		notes = strings.TrimSpace(*in.Notes)
		if utf8.RuneCountInString(notes) > maxNotesLength {
			return nil, fmt.Errorf("%w: notes exceeds %d characters", ErrInvalidInput, maxNotesLength)
		}
	}
	if in.Site != nil {
		site = strings.TrimSpace(*in.Site)
		if utf8.RuneCountInString(site) > maxSiteLength {
			return nil, fmt.Errorf("%w: site exceeds %d characters", ErrInvalidInput, maxSiteLength)
		}
	}

	if err := s.checkUniquenessLocked(col, rec.Id, mac, ips); err != nil {
		return nil, err
	}

	rec.Set("name", name)
	rec.Set("kind", kind)
	rec.Set("mac", mac)
	rec.Set("ips", ips)
	rec.Set("notes", notes)
	rec.Set("site", site)

	if err := s.app.Save(rec); err != nil {
		if isUniqueConstraintErr(err) {
			return nil, fmt.Errorf("%w: MAC address %q is already in use", ErrConflict, mac)
		}
		return nil, fmt.Errorf("update device: %w", err)
	}

	dto := recordToDTO(rec)
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: ActionDeviceUpdate,
		Target: dto.ID,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{
			"name":     dto.Name,
			"kind":     dto.Kind,
			"mac":      dto.MAC,
			"ip_count": len(dto.IPs),
		},
	})
	return &dto, nil
}

// Delete 删除设备记录并写入审计日志。
func (s *Service) Delete(ctx context.Context, actor, ip, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrNotFound
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	rec, err := s.app.FindRecordById(migrations.CollectionDevices, id)
	if err != nil {
		return ErrNotFound
	}
	name := rec.GetString("name")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete device: %w", err)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: ActionDeviceDelete,
		Target: id,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{
			"name": name,
		},
	})
	return nil
}

func (s *Service) checkUniquenessLocked(col *core.Collection, excludeID, mac string, ips []string) error {
	if mac != "" {
		q := s.app.RecordQuery(col).Where(dbx.HashExp{"mac": mac})
		if excludeID != "" {
			q = q.AndWhere(dbx.NewExp("id != {:id}", dbx.Params{"id": excludeID}))
		}
		var dup []*core.Record
		if err := q.Limit(1).All(&dup); err != nil {
			return fmt.Errorf("check device mac uniqueness: %w", err)
		}
		if len(dup) > 0 {
			return fmt.Errorf("%w: MAC address %q is already assigned to device %q (%s)",
				ErrConflict, mac, dup[0].GetString("name"), dup[0].Id)
		}
	}

	if len(ips) == 0 {
		return nil
	}

	want := make(map[string]struct{}, len(ips))
	for _, addr := range ips {
		want[addr] = struct{}{}
	}

	var all []*core.Record
	if err := s.app.RecordQuery(col).All(&all); err != nil {
		return fmt.Errorf("check device IP uniqueness: %w", err)
	}
	for _, r := range all {
		if r.Id == excludeID {
			continue
		}
		for _, existingIP := range decodeStringArrayField(r, "ips") {
			norm, err := NormalizeIP(existingIP)
			if err != nil {
				norm = existingIP
			}
			if _, conflict := want[norm]; conflict {
				return fmt.Errorf("%w: IP address %q is already assigned to device %q (%s)",
					ErrConflict, norm, r.GetString("name"), r.Id)
			}
		}
	}
	return nil
}

func recordToDTO(r *core.Record) DeviceDTO {
	kind := r.GetString("kind")
	if kind == "" {
		kind = KindClient
	}
	ips := decodeStringArrayField(r, "ips")
	if ips == nil {
		ips = []string{}
	}
	caps := decodeStringArrayField(r, "capabilities")
	lastSeen := ""
	if dt := r.GetDateTime("last_seen"); !dt.IsZero() {
		lastSeen = dt.String()
	}
	return DeviceDTO{
		ID:           r.Id,
		Name:         r.GetString("name"),
		Kind:         kind,
		MAC:          r.GetString("mac"),
		IPs:          ips,
		Vendor:       r.GetString("vendor"),
		Adapter:      r.GetString("adapter"),
		Capabilities: caps,
		LastSeen:     lastSeen,
		Notes:        r.GetString("notes"),
		Site:         r.GetString("site"),
		Created:      r.GetDateTime("created").String(),
		Updated:      r.GetDateTime("updated").String(),
	}
}

func decodeStringArrayField(r *core.Record, field string) []string {
	raw := strings.TrimSpace(r.GetString(field))
	if raw == "" || raw == "null" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "constraint failed")
}

func (s *Service) recordAudit(ctx context.Context, ev audit.Event) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(ctx, ev); err != nil {
		s.logger.Warn("failed to record device audit event", "action", ev.Action, "target", ev.Target, "error", err)
	}
}
