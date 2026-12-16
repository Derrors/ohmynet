package exposure

import (
	"context"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ListServices 列出所有内网服务，附带关联设备名与引用 Exposure 数量（§2.1）。
func (s *Service) ListServices(_ context.Context) ([]ServiceDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionServices)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("name ASC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	devNames := s.loadDeviceNameMap()
	expCounts := s.loadServiceExposureCountMap()
	out := make([]ServiceDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, serviceRecordToDTO(r, devNames, expCounts))
	}
	return out, nil
}

// GetService 返回单个内网服务详情。
func (s *Service) GetService(_ context.Context, id string) (*ServiceDTO, error) {
	rec, err := s.findServiceRecord(id)
	if err != nil {
		return nil, err
	}
	dto := serviceRecordToDTO(rec, s.loadDeviceNameMap(), s.loadServiceExposureCountMap())
	return &dto, nil
}

// CreateService 创建内网服务（校验唯一名、可选关联设备、scheme/host/port，§2.1）。
func (s *Service) CreateService(ctx context.Context, actor, ip string, in ServiceInput) (*ServiceDTO, error) {
	name, devID, scheme, host, port, skipVerify, note, err := s.validateServiceInput(in, "")
	if err != nil {
		return nil, err
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionServices)
	if err != nil {
		return nil, err
	}
	rec := core.NewRecord(col)
	rec.Set("name", name)
	rec.Set("device", devID)
	rec.Set("scheme", scheme)
	rec.Set("host", host)
	rec.Set("port", port)
	rec.Set("upstream_tls_skip_verify", skipVerify)
	rec.Set("note", note)
	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: service name %q already exists", ErrConflict, name)
		}
		return nil, fmt.Errorf("create service: %w", err)
	}

	dto := serviceRecordToDTO(rec, s.loadDeviceNameMap(), s.loadServiceExposureCountMap())
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "exposure.service.create",
		Target: dto.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":                     dto.Name,
			"device":                   dto.Device,
			"scheme":                   dto.Scheme,
			"host":                     dto.Host,
			"port":                     dto.Port,
			"upstream_tls_skip_verify": dto.UpstreamTLSSkipVerify,
		},
		IP: ip,
	})
	return &dto, nil
}

// UpdateService 更新内网服务，并将所有引用该服务的 Exposure 标为需要重新规划（不自动 Apply，§2.1 / A4）：
//   - 原状态为 active / degraded / error → 置为 pending，在 status_detail 记录 needs_replan=service_changed；
//   - 原状态为 draft / disabled → 保持不变；
//   - 原状态为 applying → 登记待 Apply job 结束后再置为 pending；
//   - 审计日志记录受影响的 Exposure ID 列表。
func (s *Service) UpdateService(ctx context.Context, actor, ip, id string, in ServiceInput) (*ServiceDTO, error) {
	// 与 CreateExposure/UpdateExposure（持 svcRefMu.RLock）及 DeleteService 互斥，
	// 防止并发把 Service 改为 http 与创建/更新 passthrough Exposure 产生非法组合。
	// 注意锁序：先释放 svcRefMu 再逐个获取 lockExposure，避免与 UpdateExposure 发生锁序反转。
	s.svcRefMu.Lock()
	rec, err := s.findServiceRecord(id)
	if err != nil {
		s.svcRefMu.Unlock()
		return nil, err
	}
	name, devID, scheme, host, port, skipVerify, note, err := s.validateServiceInput(in, rec.Id)
	if err != nil {
		s.svcRefMu.Unlock()
		return nil, err
	}

	// 检查是否有 passthrough 暴露引用该服务，若把 scheme 改为 http 则拒绝（§2.3：passthrough 要求 Service 为 https）
	refExps, err := s.findExposuresByService(rec.Id)
	if err != nil {
		s.svcRefMu.Unlock()
		return nil, err
	}
	if scheme != "https" {
		for _, exp := range refExps {
			if exp.GetString("tls_mode") == TLSModePassthrough {
				s.svcRefMu.Unlock()
				return nil, fmt.Errorf("%w: cannot change service scheme to %q while passthrough exposure %q (%s) requires https", ErrConflict, scheme, exp.GetString("hostname"), exp.Id)
			}
		}
	}

	rec.Set("name", name)
	rec.Set("device", devID)
	rec.Set("scheme", scheme)
	rec.Set("host", host)
	rec.Set("port", port)
	rec.Set("upstream_tls_skip_verify", skipVerify)
	rec.Set("note", note)
	if err := s.app.Save(rec); err != nil {
		s.svcRefMu.Unlock()
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: service name %q already exists", ErrConflict, name)
		}
		return nil, fmt.Errorf("update service: %w", err)
	}
	s.svcRefMu.Unlock()

	affectedIDs := make([]string, 0, len(refExps))
	for _, exp := range refExps {
		unlock := s.lockExposure(exp.Id)
		fresh, fErr := s.findExposureRecord(exp.Id)
		if fErr != nil {
			unlock()
			continue
		}
		curStatus := fresh.GetString("status")
		switch curStatus {
		case StatusActive, StatusDegraded, StatusError, StatusPending:
			detail := decodeStatusDetail(fresh.GetString("status_detail"))
			if detail == nil {
				detail = &ExposureStatusDetail{}
			}
			detail.NeedsReplan = "service_changed"
			fresh.Set("status", StatusPending)
			fresh.Set("status_detail", encodeJSON(detail))
			if saveErr := s.app.Save(fresh); saveErr == nil {
				affectedIDs = append(affectedIDs, fresh.Id)
			}
		case StatusApplying:
			s.jobsMu.Lock()
			s.serviceChangedWhileApplying[fresh.Id] = true
			s.jobsMu.Unlock()
			affectedIDs = append(affectedIDs, fresh.Id)
		case StatusDraft, StatusDisabled:
			// A4：draft / disabled 保持不变
		}
		unlock()
	}

	dto := serviceRecordToDTO(rec, s.loadDeviceNameMap(), s.loadServiceExposureCountMap())
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "exposure.service.update",
		Target: dto.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":                     dto.Name,
			"scheme":                   dto.Scheme,
			"host":                     dto.Host,
			"port":                     dto.Port,
			"upstream_tls_skip_verify": dto.UpstreamTLSSkipVerify,
			"affected_exposures":       affectedIDs,
		},
		IP: ip,
	})
	return &dto, nil
}

// DeleteService 删除内网服务；若被任何 Exposure 引用，返回 409 ReferenceError 并列出引用方（§2.1 / S2）。
func (s *Service) DeleteService(ctx context.Context, actor, ip, id string) error {
	s.svcRefMu.Lock()
	rec, err := s.findServiceRecord(id)
	if err != nil {
		s.svcRefMu.Unlock()
		return err
	}
	refExps, err := s.findExposuresByService(rec.Id)
	if err != nil {
		s.svcRefMu.Unlock()
		return err
	}
	if len(refExps) > 0 {
		s.svcRefMu.Unlock()
		items := make([]ReferenceItem, 0, len(refExps))
		for _, exp := range refExps {
			items = append(items, ReferenceItem{
				ID:       exp.Id,
				Hostname: exp.GetString("hostname"),
				Status:   exp.GetString("status"),
			})
		}
		return &ReferenceError{Resource: "service", References: items}
	}

	name := rec.GetString("name")
	if err := s.app.Delete(rec); err != nil {
		s.svcRefMu.Unlock()
		return fmt.Errorf("delete service: %w", err)
	}
	s.svcRefMu.Unlock()
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "exposure.service.delete",
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": name},
		IP:     ip,
	})
	return nil
}

func (s *Service) validateServiceInput(in ServiceInput, excludeID string) (name, devID, scheme, host string, port int, skipVerify bool, note string, err error) {
	name = strings.TrimSpace(in.Name)
	if name == "" || len(name) > 128 {
		return "", "", "", "", 0, false, "", fmt.Errorf("%w: service name is required (max 128 chars)", ErrInvalidInput)
	}
	scheme = strings.ToLower(strings.TrimSpace(in.Scheme))
	if scheme != "http" && scheme != "https" {
		return "", "", "", "", 0, false, "", fmt.Errorf("%w: service scheme must be http or https", ErrInvalidInput)
	}
	host, err = validateServiceHost(in.Host)
	if err != nil {
		return "", "", "", "", 0, false, "", err
	}
	port = in.Port
	if port < 1 || port > 65535 {
		return "", "", "", "", 0, false, "", fmt.Errorf("%w: service port must be between 1 and 65535", ErrInvalidInput)
	}
	if in.UpstreamTLSSkipVerify != nil && scheme == "https" {
		skipVerify = *in.UpstreamTLSSkipVerify
	}
	devID = strings.TrimSpace(in.Device)
	if devID != "" && s.devices != nil {
		if _, dErr := s.devices.Get(context.Background(), devID); dErr != nil {
			return "", "", "", "", 0, false, "", fmt.Errorf("%w: referenced device %q not found", ErrInvalidInput, devID)
		}
	}
	note = strings.TrimSpace(in.Note)
	if len(note) > 500 {
		return "", "", "", "", 0, false, "", fmt.Errorf("%w: service note exceeds 500 chars", ErrInvalidInput)
	}

	col, cErr := s.app.FindCollectionByNameOrId(collections.CollectionServices)
	if cErr != nil {
		return "", "", "", "", 0, false, "", cErr
	}
	var existing []*core.Record
	q := s.app.RecordQuery(col).Where(dbx.HashExp{"name": name})
	if excludeID != "" {
		q = q.AndWhere(dbx.Not(dbx.HashExp{"id": excludeID}))
	}
	if qErr := q.Limit(1).All(&existing); qErr != nil {
		return "", "", "", "", 0, false, "", qErr
	}
	if len(existing) > 0 {
		return "", "", "", "", 0, false, "", fmt.Errorf("%w: service name %q already exists", ErrConflict, name)
	}
	return name, devID, scheme, host, port, skipVerify, note, nil
}

func (s *Service) findServiceRecord(id string) (*core.Record, error) {
	rec, err := s.app.FindRecordById(collections.CollectionServices, strings.TrimSpace(id))
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) findExposuresByService(serviceID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"service": serviceID}).OrderBy("created ASC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	return recs, nil
}

func (s *Service) loadDeviceNameMap() map[string]string {
	out := make(map[string]string)
	if s.devices == nil {
		return out
	}
	list, err := s.devices.List(context.Background())
	if err != nil {
		return out
	}
	for _, d := range list {
		out[d.ID] = d.Name
	}
	return out
}

func (s *Service) loadServiceExposureCountMap() map[string]int {
	out := make(map[string]int)
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return out
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).All(&recs); err != nil {
		return out
	}
	for _, r := range recs {
		out[r.GetString("service")]++
	}
	return out
}

func serviceRecordToDTO(r *core.Record, devNames map[string]string, expCounts map[string]int) ServiceDTO {
	devID := strings.TrimSpace(r.GetString("device"))
	return ServiceDTO{
		ID:                    r.Id,
		Name:                  r.GetString("name"),
		Device:                devID,
		DeviceName:            devNames[devID],
		Scheme:                r.GetString("scheme"),
		Host:                  r.GetString("host"),
		Port:                  r.GetInt("port"),
		UpstreamTLSSkipVerify: r.GetBool("upstream_tls_skip_verify"),
		Note:                  r.GetString("note"),
		ExposureCount:         expCounts[r.Id],
		Created:               r.GetString("created"),
		Updated:               r.GetString("updated"),
	}
}
