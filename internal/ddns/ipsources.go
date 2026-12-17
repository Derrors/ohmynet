package ddns

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// IP Sources CRUD（本地配置，可直接增删改；被记录引用时拒绝删除）
// -----------------------------------------------------------------------------

// ListIPSources 列出全部 IP 来源配置。
func (s *Service) ListIPSources() ([]IPSourceDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionIPSources)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]IPSourceDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, ipSourceRecordToDTO(r))
	}
	return out, nil
}

// CreateIPSource 创建 IP 来源配置。
func (s *Service) CreateIPSource(ctx context.Context, actor, ip string, in IPSourceInput) (*IPSourceDTO, error) {
	name := strings.TrimSpace(in.Name)
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if name == "" {
		return nil, fmt.Errorf("%w: ip source name is required", ErrInvalidInput)
	}
	normParams, err := ipsource.ValidateConfig(kind, in.Family, in.Params)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionIPSources)
	if err != nil {
		return nil, err
	}
	if exists, err := s.nameExists(col, name, ""); err != nil {
		return nil, err
	} else if exists {
		return nil, fmt.Errorf("%w: ip source name %q already exists", ErrConflict, name)
	}

	rec := core.NewRecord(col)
	rec.Set("name", name)
	rec.Set("kind", kind)
	rec.Set("family", in.Family)
	rec.Set("params", string(normParams))
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("create ip source: %w", err)
	}

	dto := ipSourceRecordToDTO(rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ddns.ipsource.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": name, "kind": kind, "family": in.Family},
		IP:     ip,
	})
	return &dto, nil
}

// UpdateIPSource 更新 IP 来源配置（拒绝修改 owned_by 非空的托管来源，M3d A2）。
func (s *Service) UpdateIPSource(ctx context.Context, actor, ip, id string, in IPSourceInput) (*IPSourceDTO, error) {
	rec, err := s.app.FindRecordById(collections.CollectionIPSources, id)
	if err != nil {
		return nil, ErrNotFound
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return nil, fmt.Errorf("%w: ip source is managed by %q and is read-only", ErrOwnedByReadOnly, owner)
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = rec.GetString("name")
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = rec.GetString("kind")
	}
	family := in.Family
	if family == 0 {
		family = rec.GetInt("family")
	}
	// 若被已有记录引用，禁止把地址族改为与现有记录类型（A=4 / AAAA=6）冲突的值。
	if family != rec.GetInt("family") {
		refs, refErr := s.findReferencingRecords("source", id)
		if refErr != nil {
			return nil, refErr
		}
		for _, rr := range refs {
			wantFam := 4
			if rr.Type == "AAAA" {
				wantFam = 6
			}
			if wantFam != family {
				return nil, fmt.Errorf("%w: cannot change family to IPv%d while referenced by %s record %s", ErrConflict, family, rr.Type, rr.Name)
			}
		}
	}

	// M3d M7 #3：若被外部模块（如 exposure.ipv6_ip_source）引用，禁止改为违反 A2 约束的 family 或 kind。
	if family != rec.GetInt("family") || kind != rec.GetString("kind") {
		s.refCheckersMu.RLock()
		checkers := append([]ProviderRefChecker(nil), s.ipSourceRefCheckers...)
		s.refCheckersMu.RUnlock()
		for _, check := range checkers {
			extRefs, extErr := check(ctx, id)
			if extErr != nil {
				return nil, fmt.Errorf("check external references for ip source %s: %w", id, extErr)
			}
			for _, er := range extRefs {
				if er.Type == "exposure_ipv6_source" {
					if family != 6 || (kind != ipsource.KindInterface && kind != ipsource.KindStatic) {
						return nil, fmt.Errorf("%w: ip source is referenced by exposure %q (%s) and must stay IPv6 interface or static", ErrConflict, er.Name, er.ID)
					}
				}
			}
		}
	}

	params := in.Params
	if len(params) == 0 {
		params = json.RawMessage(rec.GetString("params"))
	}
	normParams, err := ipsource.ValidateConfig(kind, family, params)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	col := rec.Collection()
	if exists, err := s.nameExists(col, name, rec.Id); err != nil {
		return nil, err
	} else if exists {
		return nil, fmt.Errorf("%w: ip source name %q already exists", ErrConflict, name)
	}

	rec.Set("name", name)
	rec.Set("kind", kind)
	rec.Set("family", family)
	rec.Set("params", string(normParams))
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("update ip source: %w", err)
	}

	dto := ipSourceRecordToDTO(rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ddns.ipsource.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": name, "kind": kind, "family": family},
		IP:     ip,
	})
	return &dto, nil
}

// DeleteIPSource 删除 IP 来源；拒绝删除 owned_by 非空的托管来源，若被任何 dns_records 或外部模块引用返回 409 ReferenceError。
func (s *Service) DeleteIPSource(ctx context.Context, actor, ip, id string) error {
	rec, err := s.app.FindRecordById(collections.CollectionIPSources, id)
	if err != nil {
		return ErrNotFound
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return fmt.Errorf("%w: ip source is managed by %q and is read-only", ErrOwnedByReadOnly, owner)
	}
	refs, err := s.findReferencingRecords("source", id)
	if err != nil {
		return err
	}
	s.refCheckersMu.RLock()
	checkers := append([]ProviderRefChecker(nil), s.ipSourceRefCheckers...)
	s.refCheckersMu.RUnlock()
	for _, check := range checkers {
		extRefs, extErr := check(ctx, id)
		if extErr != nil {
			return fmt.Errorf("check external references for ip source %s: %w", id, extErr)
		}
		refs = append(refs, extRefs...)
	}
	if len(refs) > 0 {
		return &ReferenceError{Resource: "ip_source", Records: refs}
	}
	name := rec.GetString("name")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete ip source: %w", err)
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ddns.ipsource.delete",
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": name},
		IP:     ip,
	})
	return nil
}

func ipSourceRecordToDTO(r *core.Record) IPSourceDTO {
	raw := strings.TrimSpace(r.GetString("params"))
	if raw == "" {
		raw = "{}"
	}
	return IPSourceDTO{
		ID:      r.Id,
		Name:    r.GetString("name"),
		Kind:    r.GetString("kind"),
		Family:  r.GetInt("family"),
		Params:  json.RawMessage(raw),
		OwnedBy: strings.TrimSpace(r.GetString("owned_by")),
		Created: r.GetString("created"),
		Updated: r.GetString("updated"),
	}
}
