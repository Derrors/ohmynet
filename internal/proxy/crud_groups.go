package proxy

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type GroupDTO struct {
	ID            string         `json:"id"`
	Instance      string         `json:"instance"`
	Name          string         `json:"name"`
	Type          string         `json:"type"`
	Members       []string       `json:"members"`
	Use           []string       `json:"use"`
	Filter        string         `json:"filter"`
	ExcludeFilter string         `json:"exclude_filter"`
	Options       map[string]any `json:"options,omitempty"`
	Order         int            `json:"order"`
	Created       string         `json:"created"`
	Updated       string         `json:"updated"`
}

type GroupInput struct {
	Name          string         `json:"name"`
	Type          string         `json:"type"`
	Members       []string       `json:"members"`
	Use           []string       `json:"use"`
	Filter        string         `json:"filter"`
	ExcludeFilter string         `json:"exclude_filter"`
	Options       map[string]any `json:"options,omitempty"`
	Order         *int           `json:"order,omitempty"`
}

// -----------------------------------------------------------------------------
// Groups CRUD & Member Preview
// -----------------------------------------------------------------------------

func (s *Service) ListGroups(ctx context.Context, instanceID string) ([]GroupDTO, error) {
	if _, err := s.getInstance(ctx, instanceID); err != nil {
		return nil, err
	}
	recs, err := s.listGroupRecords(instanceID)
	if err != nil {
		return nil, err
	}
	out := make([]GroupDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, recordToGroupDTO(r))
	}
	return out, nil
}

func (s *Service) CreateGroup(ctx context.Context, actor, ip, instanceID string, in GroupInput) (*GroupDTO, error) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if err := validateGroupInput(in); err != nil {
		return nil, err
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyGroups)
	if err != nil {
		return nil, err
	}
	existing, _ := s.listGroupRecords(inst.ID)
	order := len(existing) + 1
	if in.Order != nil && *in.Order > 0 {
		order = *in.Order
	}
	rec := core.NewRecord(col)
	rec.Set("instance", inst.ID)
	rec.Set("name", strings.TrimSpace(in.Name))
	rec.Set("type", strings.ToLower(strings.TrimSpace(in.Type)))
	rec.Set("members", nonNilStrings(in.Members))
	rec.Set("use", nonNilStrings(in.Use))
	rec.Set("filter", in.Filter)
	rec.Set("exclude_filter", in.ExcludeFilter)
	rec.Set("options", in.Options)
	rec.Set("order", order)
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("%w: save proxy group: %v", ErrConflict, err)
	}
	dto := recordToGroupDTO(rec)
	s.markInstanceModelChanged(inst.ID)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.group.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": inst.ID, "name": dto.Name, "type": dto.Type},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) UpdateGroup(ctx context.Context, actor, ip, groupID string, in GroupInput) (*GroupDTO, error) {
	rec, err := s.app.FindRecordById(collections.CollectionProxyGroups, strings.TrimSpace(groupID))
	if err != nil {
		return nil, ErrNotFound
	}
	if strings.TrimSpace(in.Name) == "" {
		in.Name = rec.GetString("name")
	}
	if strings.TrimSpace(in.Type) == "" {
		in.Type = rec.GetString("type")
	}
	if err := validateGroupInput(in); err != nil {
		return nil, err
	}
	rec.Set("name", strings.TrimSpace(in.Name))
	rec.Set("type", strings.ToLower(strings.TrimSpace(in.Type)))
	rec.Set("members", nonNilStrings(in.Members))
	rec.Set("use", nonNilStrings(in.Use))
	rec.Set("filter", in.Filter)
	rec.Set("exclude_filter", in.ExcludeFilter)
	rec.Set("options", in.Options)
	if in.Order != nil && *in.Order > 0 {
		rec.Set("order", *in.Order)
	}
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("%w: update proxy group: %v", ErrConflict, err)
	}
	dto := recordToGroupDTO(rec)
	s.markInstanceModelChanged(dto.Instance)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.group.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": dto.Instance, "name": dto.Name, "type": dto.Type},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) DeleteGroup(ctx context.Context, actor, ip, groupID string) error {
	rec, err := s.app.FindRecordById(collections.CollectionProxyGroups, strings.TrimSpace(groupID))
	if err != nil {
		return ErrNotFound
	}
	instID := rec.GetString("instance")
	name := rec.GetString("name")
	if err := s.app.Delete(rec); err != nil {
		return err
	}
	s.markInstanceModelChanged(instID)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.group.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": instID, "name": name},
		IP:     ip,
	})
	return nil
}

func (s *Service) ReorderGroups(ctx context.Context, actor, ip, instanceID string, orderedIDs []string) error {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyGroups)
	if err != nil {
		return err
	}
	return s.reorderRecords(ctx, actor, ip, instanceID, col, "proxy.group.reorder", orderedIDs)
}

// PreviewGroupMembers 按 use + filter + exclude_filter 计算策略组实际会匹配到的节点名列表（供 UI 组预览，§8）。
func (s *Service) PreviewGroupMembers(ctx context.Context, instanceID string, useSources []string, filter, excludeFilter string) ([]string, error) {
	if _, err := s.getInstance(ctx, instanceID); err != nil {
		return nil, err
	}
	var filterRe, excludeRe *regexp.Regexp
	var err error
	if strings.TrimSpace(filter) != "" {
		filterRe, err = regexp.Compile(filter)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid filter regex: %v", ErrInvalidInput, err)
		}
	}
	if strings.TrimSpace(excludeFilter) != "" {
		excludeRe, err = regexp.Compile(excludeFilter)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid exclude_filter regex: %v", ErrInvalidInput, err)
		}
	}

	wantUse := make(map[string]bool, len(useSources))
	for _, u := range useSources {
		if t := strings.TrimSpace(u); t != "" {
			wantUse[t] = true
		}
	}
	srcRecs, err := s.listSourceRecords(instanceID)
	if err != nil {
		return nil, err
	}
	matched := make([]string, 0)
	for _, sr := range srcRecs {
		if !sr.GetBool("enabled") || !wantUse[sr.GetString("name")] {
			continue
		}
		rawNodes, hasSnap, err := s.loadLatestSnapshotNodes(ctx, sr)
		if err != nil || !hasSnap {
			continue
		}
		procRes, err := ProcessNodes(rawNodes, ProcessOptions{
			IsSubscription:      sr.GetString("kind") == SourceKindSubscription,
			PlaceholderKeywords: s.placeholderKeywords,
			Filter:              sr.GetString("filter"),
			ExcludeFilter:       sr.GetString("exclude_filter"),
			RenameRules:         decodeJSONField[[]RenameRule](sr, "rename_rules"),
			NamePrefix:          sr.GetString("name_prefix"),
			Deduplicate:         sr.GetString("kind") == SourceKindSubscription,
		})
		if err != nil {
			continue
		}
		for _, n := range procRes.Nodes {
			name := n.Name()
			if filterRe != nil && !filterRe.MatchString(name) {
				continue
			}
			if excludeRe != nil && excludeRe.MatchString(name) {
				continue
			}
			matched = append(matched, name)
		}
	}
	return matched, nil
}

func (s *Service) listGroupRecords(instanceID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyGroups)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	err = s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": strings.TrimSpace(instanceID)}).
		OrderBy("order ASC", "name ASC", "id ASC").
		All(&recs)
	return recs, err
}

func recordToGroupDTO(r *core.Record) GroupDTO {
	return GroupDTO{
		ID:            r.Id,
		Instance:      r.GetString("instance"),
		Name:          r.GetString("name"),
		Type:          r.GetString("type"),
		Members:       nonNilStrings(decodeJSONField[[]string](r, "members")),
		Use:           nonNilStrings(decodeJSONField[[]string](r, "use")),
		Filter:        r.GetString("filter"),
		ExcludeFilter: r.GetString("exclude_filter"),
		Options:       decodeJSONField[map[string]any](r, "options"),
		Order:         r.GetInt("order"),
		Created:       r.GetString("created"),
		Updated:       r.GetString("updated"),
	}
}

func (s *Service) reorderRecords(ctx context.Context, actor, ip, instanceID string, col *core.Collection, auditAction string, orderedIDs []string) error {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return err
	}
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		for idx, id := range orderedIDs {
			rec, err := txApp.FindRecordById(col, strings.TrimSpace(id))
			if err != nil {
				return fmt.Errorf("%w: record %q not found", ErrNotFound, id)
			}
			if rec.GetString("instance") != inst.ID {
				return fmt.Errorf("%w: record %q does not belong to instance %q", ErrInvalidInput, id, inst.ID)
			}
			rec.Set("order", idx+1)
			if err := txApp.Save(rec); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	s.markInstanceModelChanged(inst.ID)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: auditAction,
		Target: inst.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{"count": len(orderedIDs)},
		IP:     ip,
	})
	return nil
}

func validateGroupInput(in GroupInput) error {
	if strings.TrimSpace(in.Name) == "" || len(strings.TrimSpace(in.Name)) > 128 {
		return fmt.Errorf("%w: group name must be 1..128 characters", ErrInvalidInput)
	}
	if !AllowedGroupTypes[strings.ToLower(strings.TrimSpace(in.Type))] {
		return fmt.Errorf("%w: unsupported group type %q", ErrInvalidInput, in.Type)
	}
	if strings.TrimSpace(in.Filter) != "" {
		if _, err := compileMihomoGroupFilter(in.Filter, "", ""); err != nil {
			return fmt.Errorf("%w: invalid group filter regex: %v", ErrInvalidInput, err)
		}
	}
	if strings.TrimSpace(in.ExcludeFilter) != "" {
		if _, err := compileMihomoGroupFilter("", in.ExcludeFilter, ""); err != nil {
			return fmt.Errorf("%w: invalid group exclude_filter regex: %v", ErrInvalidInput, err)
		}
	}
	return ValidateGroupOptions(in.Options)
}
