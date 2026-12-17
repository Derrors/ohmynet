package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type RuleProviderDTO struct {
	ID            string         `json:"id"`
	Instance      string         `json:"instance"`
	Name          string         `json:"name"`
	URLSecret     string         `json:"url_secret,omitempty"`
	HeadersSecret string         `json:"headers_secret,omitempty"`
	HasURL        bool           `json:"has_url"`
	HasHeaders    bool           `json:"has_headers"`
	Definition    map[string]any `json:"definition"`
	Order         int            `json:"order"`
	Created       string         `json:"created"`
	Updated       string         `json:"updated"`
}

type RuleProviderInput struct {
	Name          string         `json:"name"`
	URL           *string        `json:"url,omitempty"`
	URLSecret     string         `json:"url_secret,omitempty"`
	Headers       map[string]any `json:"headers,omitempty"`
	HeadersSecret string         `json:"headers_secret,omitempty"`
	Definition    map[string]any `json:"definition"`
	Order         *int           `json:"order,omitempty"`
}

type RuleDTO struct {
	ID       string `json:"id"`
	Instance string `json:"instance"`
	Order    int    `json:"order"`
	Raw      string `json:"raw"`
	Enabled  bool   `json:"enabled"`
	Note     string `json:"note"`
	Created  string `json:"created"`
	Updated  string `json:"updated"`
}

type RuleInput struct {
	Raw     string `json:"raw"`
	Enabled *bool  `json:"enabled,omitempty"`
	Note    string `json:"note,omitempty"`
	Order   *int   `json:"order,omitempty"`
}

// -----------------------------------------------------------------------------
// Rule Providers & Rules CRUD
// -----------------------------------------------------------------------------

func (s *Service) ListRuleProviders(ctx context.Context, instanceID string) ([]RuleProviderDTO, error) {
	if _, err := s.getInstance(ctx, instanceID); err != nil {
		return nil, err
	}
	recs, err := s.listRuleProviderRecords(instanceID)
	if err != nil {
		return nil, err
	}
	out := make([]RuleProviderDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, recordToRuleProviderDTO(r))
	}
	return out, nil
}

func (s *Service) CreateRuleProvider(ctx context.Context, actor, ip, instanceID string, in RuleProviderInput) (*RuleProviderDTO, error) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: rule provider name is required", ErrInvalidInput)
	}
	if err := ValidateRawOptionsNoSecrets(in.Definition); err != nil {
		return nil, err
	}
	if err := s.validateProxySecretRef(ctx, in.URLSecret); err != nil {
		return nil, err
	}
	if err := s.validateProxySecretRef(ctx, in.HeadersSecret); err != nil {
		return nil, err
	}
	urlSecID := strings.TrimSpace(in.URLSecret)
	if in.URL != nil && strings.TrimSpace(*in.URL) != "" {
		urlSecID, err = s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-rp-url-"+name, strings.TrimSpace(*in.URL))
		if err != nil {
			return nil, err
		}
	}
	hdrSecID := strings.TrimSpace(in.HeadersSecret)
	if len(in.Headers) > 0 {
		b, _ := json.Marshal(in.Headers)
		hdrSecID, err = s.createOrUpdateManagedSecret(ctx, actor, ip, "", "proxy-rp-hdr-"+name, string(b))
		if err != nil {
			return nil, err
		}
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyRuleProviders)
	if err != nil {
		return nil, err
	}
	existing, _ := s.listRuleProviderRecords(inst.ID)
	order := len(existing) + 1
	if in.Order != nil && *in.Order > 0 {
		order = *in.Order
	}
	rec := core.NewRecord(col)
	rec.Set("instance", inst.ID)
	rec.Set("name", name)
	rec.Set("url_secret", urlSecID)
	rec.Set("headers_secret", hdrSecID)
	rec.Set("definition", in.Definition)
	rec.Set("order", order)
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("%w: save rule provider: %v", ErrConflict, err)
	}
	dto := recordToRuleProviderDTO(rec)
	s.markInstanceModelChanged(inst.ID)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.rule_provider.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": inst.ID, "name": dto.Name},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) UpdateRuleProvider(ctx context.Context, actor, ip, id string, in RuleProviderInput) (*RuleProviderDTO, error) {
	rec, err := s.app.FindRecordById(collections.CollectionProxyRuleProviders, strings.TrimSpace(id))
	if err != nil {
		return nil, ErrNotFound
	}
	instID := rec.GetString("instance")
	if _, err := s.getInstance(ctx, instID); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = rec.GetString("name")
	}
	if err := ValidateRawOptionsNoSecrets(in.Definition); err != nil {
		return nil, err
	}
	urlSecID := rec.GetString("url_secret")
	if in.URL != nil {
		if strings.TrimSpace(*in.URL) == "" {
			urlSecID = ""
		} else {
			urlSecID, err = s.createOrUpdateManagedSecret(ctx, actor, ip, urlSecID, "proxy-rp-url-"+name, strings.TrimSpace(*in.URL))
			if err != nil {
				return nil, err
			}
		}
	} else if strings.TrimSpace(in.URLSecret) != "" {
		if err := s.validateProxySecretRef(ctx, in.URLSecret); err != nil {
			return nil, err
		}
		urlSecID = strings.TrimSpace(in.URLSecret)
	}

	hdrSecID := rec.GetString("headers_secret")
	if in.Headers != nil {
		if len(in.Headers) == 0 {
			hdrSecID = ""
		} else {
			raw, _ := json.Marshal(in.Headers)
			hdrSecID, err = s.createOrUpdateManagedSecret(ctx, actor, ip, hdrSecID, "proxy-rp-hdr-"+name, string(raw))
			if err != nil {
				return nil, err
			}
		}
	} else if strings.TrimSpace(in.HeadersSecret) != "" {
		if err := s.validateProxySecretRef(ctx, in.HeadersSecret); err != nil {
			return nil, err
		}
		hdrSecID = strings.TrimSpace(in.HeadersSecret)
	}

	rec.Set("name", name)
	rec.Set("url_secret", urlSecID)
	rec.Set("headers_secret", hdrSecID)
	if in.Definition != nil {
		rec.Set("definition", in.Definition)
	}
	if in.Order != nil && *in.Order > 0 {
		rec.Set("order", *in.Order)
	}
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("%w: update rule provider: %v", ErrConflict, err)
	}
	dto := recordToRuleProviderDTO(rec)
	s.markInstanceModelChanged(instID)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.rule_provider.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": instID, "name": dto.Name},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) DeleteRuleProvider(ctx context.Context, actor, ip, id string) error {
	rec, err := s.app.FindRecordById(collections.CollectionProxyRuleProviders, strings.TrimSpace(id))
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
		Action: "proxy.rule_provider.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": instID, "name": name},
		IP:     ip,
	})
	return nil
}

// ListManagedDirectRules 经由 MihomoConfigBridge 只读返回该实例的托管 rule_direct 列表（供规则页展示“由 X 管理”，不直接查询 mihomo_managed_entries，A4 #3 / §8）。
func (s *Service) ListManagedDirectRules(ctx context.Context, instanceID string) ([]ManagedDirectRule, error) {
	if _, err := s.getInstance(ctx, instanceID); err != nil {
		return nil, err
	}
	if s.mihomoConfig == nil {
		return []ManagedDirectRule{}, nil
	}
	items, err := s.mihomoConfig.ListEnabledDirectRules(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	if items == nil {
		return []ManagedDirectRule{}, nil
	}
	return items, nil
}

func (s *Service) ListRules(ctx context.Context, instanceID string) ([]RuleDTO, error) {
	if _, err := s.getInstance(ctx, instanceID); err != nil {
		return nil, err
	}
	recs, err := s.listRuleRecords(instanceID)
	if err != nil {
		return nil, err
	}
	out := make([]RuleDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, recordToRuleDTO(r))
	}
	return out, nil
}

func isMatchRuleRaw(raw string) bool {
	parsed, err := ParseAndValidateRule(raw)
	if err != nil {
		return false
	}
	return strings.EqualFold(parsed.Type, "MATCH")
}

func (s *Service) CreateRule(ctx context.Context, actor, ip, instanceID string, in RuleInput) (*RuleDTO, error) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseAndValidateRule(in.Raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	var createdRec *core.Record
	err = s.app.RunInTransaction(func(txApp core.App) error {
		col, cErr := txApp.FindCollectionByNameOrId(collections.CollectionProxyRules)
		if cErr != nil {
			return cErr
		}
		var order int
		if in.Order != nil && *in.Order > 0 {
			order = *in.Order
		} else {
			var existing []*core.Record
			if qErr := txApp.RecordQuery(col).
				Where(dbx.HashExp{"instance": inst.ID}).
				OrderBy("order ASC", "id ASC").
				All(&existing); qErr != nil {
				return qErr
			}
			matchIdx := -1
			for i, r := range existing {
				if isMatchRuleRaw(r.GetString("raw")) {
					matchIdx = i
					break
				}
			}
			if matchIdx >= 0 {
				// M4c R4：未指定 order 且存在 MATCH 时，默认插到第一条 MATCH 规则之前，后续规则依次后移。
				insertOrder := existing[matchIdx].GetInt("order")
				if insertOrder <= 0 {
					insertOrder = matchIdx + 1
				}
				if matchIdx > 0 {
					if prevOrder := existing[matchIdx-1].GetInt("order"); prevOrder >= insertOrder {
						insertOrder = prevOrder + 1
					}
				}
				order = insertOrder
				prevShifted := insertOrder
				for _, r := range existing[matchIdx:] {
					nextOrder := r.GetInt("order") + 1
					if nextOrder <= prevShifted {
						nextOrder = prevShifted + 1
					}
					r.Set("order", nextOrder)
					if sErr := txApp.Save(r); sErr != nil {
						return sErr
					}
					prevShifted = nextOrder
				}
			} else {
				maxOrder := 0
				for _, r := range existing {
					if o := r.GetInt("order"); o > maxOrder {
						maxOrder = o
					}
				}
				order = maxOrder + 1
			}
		}

		rec := core.NewRecord(col)
		rec.Set("instance", inst.ID)
		rec.Set("order", order)
		rec.Set("raw", parsed.Raw)
		rec.Set("enabled", enabled)
		rec.Set("note", strings.TrimSpace(in.Note))
		if sErr := txApp.Save(rec); sErr != nil {
			return sErr
		}
		createdRec = rec
		return nil
	})
	if err != nil {
		return nil, err
	}
	dto := recordToRuleDTO(createdRec)
	s.markInstanceModelChanged(inst.ID)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.rule.create",
		Target: createdRec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": inst.ID, "order": dto.Order, "type": parsed.Type},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) UpdateRule(ctx context.Context, actor, ip, ruleID string, in RuleInput) (*RuleDTO, error) {
	rec, err := s.app.FindRecordById(collections.CollectionProxyRules, strings.TrimSpace(ruleID))
	if err != nil {
		return nil, ErrNotFound
	}
	if strings.TrimSpace(in.Raw) != "" {
		parsed, err := ParseAndValidateRule(in.Raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		rec.Set("raw", parsed.Raw)
	}
	if in.Enabled != nil {
		rec.Set("enabled", *in.Enabled)
	}
	if in.Order != nil && *in.Order > 0 {
		rec.Set("order", *in.Order)
	}
	rec.Set("note", strings.TrimSpace(in.Note))
	if err := s.app.Save(rec); err != nil {
		return nil, err
	}
	dto := recordToRuleDTO(rec)
	s.markInstanceModelChanged(dto.Instance)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.rule.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": dto.Instance, "order": dto.Order, "enabled": dto.Enabled},
		IP:     ip,
	})
	return &dto, nil
}

func (s *Service) DeleteRule(ctx context.Context, actor, ip, ruleID string) error {
	rec, err := s.app.FindRecordById(collections.CollectionProxyRules, strings.TrimSpace(ruleID))
	if err != nil {
		return ErrNotFound
	}
	instID := rec.GetString("instance")
	if err := s.app.Delete(rec); err != nil {
		return err
	}
	s.markInstanceModelChanged(instID)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.rule.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"instance_id": instID},
		IP:     ip,
	})
	return nil
}

func (s *Service) ReorderRules(ctx context.Context, actor, ip, instanceID string, orderedIDs []string) error {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyRules)
	if err != nil {
		return err
	}
	return s.reorderRecords(ctx, actor, ip, instanceID, col, "proxy.rule.reorder", orderedIDs)
}

func (s *Service) listRuleProviderRecords(instanceID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyRuleProviders)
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

func (s *Service) listRuleRecords(instanceID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyRules)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	err = s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": strings.TrimSpace(instanceID)}).
		OrderBy("order ASC", "id ASC").
		All(&recs)
	return recs, err
}

func recordToRuleProviderDTO(r *core.Record) RuleProviderDTO {
	def := decodeJSONField[map[string]any](r, "definition")
	if def == nil {
		def = map[string]any{}
	}
	return RuleProviderDTO{
		ID:            r.Id,
		Instance:      r.GetString("instance"),
		Name:          r.GetString("name"),
		URLSecret:     r.GetString("url_secret"),
		HeadersSecret: r.GetString("headers_secret"),
		HasURL:        strings.TrimSpace(r.GetString("url_secret")) != "",
		HasHeaders:    strings.TrimSpace(r.GetString("headers_secret")) != "",
		Definition:    def,
		Order:         r.GetInt("order"),
		Created:       r.GetString("created"),
		Updated:       r.GetString("updated"),
	}
}

func recordToRuleDTO(r *core.Record) RuleDTO {
	return RuleDTO{
		ID:       r.Id,
		Instance: r.GetString("instance"),
		Order:    r.GetInt("order"),
		Raw:      r.GetString("raw"),
		Enabled:  r.GetBool("enabled"),
		Note:     r.GetString("note"),
		Created:  r.GetString("created"),
		Updated:  r.GetString("updated"),
	}
}
