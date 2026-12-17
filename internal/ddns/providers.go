package ddns

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns/provider"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// DNS Providers CRUD（本地配置，可直接增删改；被记录引用时拒绝删除）
// -----------------------------------------------------------------------------

// ListProviders 列出所有 DNS 服务商元数据（绝不含凭据明文）。
func (s *Service) ListProviders(ctx context.Context) ([]ProviderDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]ProviderDTO, 0, len(recs))
	for _, r := range recs {
		// 若 fake 未启用，即使库中残留历史 fake 记录也按策略不暴露。
		if !s.registry.IsSupported(r.GetString("type")) {
			continue
		}
		out = append(out, s.providerRecordToDTO(ctx, r))
	}
	return out, nil
}

// CreateProvider 创建 DNS 服务商配置。
func (s *Service) CreateProvider(ctx context.Context, actor, ip string, in ProviderInput) (*ProviderDTO, error) {
	name := strings.TrimSpace(in.Name)
	pType := strings.ToLower(strings.TrimSpace(in.Type))
	credID := strings.TrimSpace(in.Credential)
	if name == "" {
		return nil, fmt.Errorf("%w: provider name is required", ErrInvalidInput)
	}
	if !s.registry.IsSupported(pType) {
		return nil, fmt.Errorf("%w: unsupported provider type %q", ErrInvalidInput, pType)
	}
	if err := s.validateProviderCredentialRef(ctx, pType, credID); err != nil {
		return nil, err
	}
	var zones []string
	if in.Zones != nil {
		var zErr error
		zones, zErr = provider.NormalizeZones(*in.Zones)
		if zErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, zErr)
		}
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
	if err != nil {
		return nil, err
	}
	if exists, err := s.nameExists(col, name, ""); err != nil {
		return nil, err
	} else if exists {
		return nil, fmt.Errorf("%w: provider name %q already exists", ErrConflict, name)
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	rec := core.NewRecord(col)
	rec.Set("name", name)
	rec.Set("type", pType)
	rec.Set("credential", credID)
	rec.Set("zones", encodeZonesJSON(zones))
	rec.Set("enabled", enabled)
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("create dns provider: %w", err)
	}

	dto := s.providerRecordToDTO(ctx, rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ddns.provider.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": name, "type": pType, "enabled": enabled},
		IP:     ip,
	})
	return &dto, nil
}

// UpdateProvider 更新 DNS 服务商配置（修改凭据引用后下次同步自然生效，无需 Plan）。
func (s *Service) UpdateProvider(ctx context.Context, actor, ip, id string, in ProviderInput) (*ProviderDTO, error) {
	rec, err := s.app.FindRecordById(collections.CollectionDNSProviders, id)
	if err != nil {
		return nil, ErrNotFound
	}
	if !s.registry.IsSupported(rec.GetString("type")) {
		return nil, ErrNotFound
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = rec.GetString("name")
	}
	pType := strings.ToLower(strings.TrimSpace(in.Type))
	if pType == "" {
		pType = rec.GetString("type")
	}
	if !s.registry.IsSupported(pType) {
		return nil, fmt.Errorf("%w: unsupported provider type %q", ErrInvalidInput, pType)
	}
	credID := strings.TrimSpace(in.Credential)
	if credID == "" && pType != provider.TypeFake {
		credID = rec.GetString("credential")
	}
	if err := s.validateProviderCredentialRef(ctx, pType, credID); err != nil {
		return nil, err
	}

	col := rec.Collection()
	if exists, err := s.nameExists(col, name, rec.Id); err != nil {
		return nil, err
	} else if exists {
		return nil, fmt.Errorf("%w: provider name %q already exists", ErrConflict, name)
	}

	rec.Set("name", name)
	rec.Set("type", pType)
	rec.Set("credential", credID)
	if in.Zones != nil {
		zones, zErr := provider.NormalizeZones(*in.Zones)
		if zErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, zErr)
		}
		rec.Set("zones", encodeZonesJSON(zones))
	}
	if in.Enabled != nil {
		rec.Set("enabled", *in.Enabled)
	}
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("update dns provider: %w", err)
	}
	s.invalidateProviderZoneCache(rec.Id)

	dto := s.providerRecordToDTO(ctx, rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ddns.provider.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": name, "type": pType, "enabled": rec.GetBool("enabled")},
		IP:     ip,
	})
	return &dto, nil
}

// DeleteProvider 删除 DNS 服务商；若仍被任何 dns_records 或外部模块（如 ACME 证书、待清理 TXT）引用，返回 409 ReferenceError。
func (s *Service) DeleteProvider(ctx context.Context, actor, ip, id string) error {
	rec, err := s.app.FindRecordById(collections.CollectionDNSProviders, id)
	if err != nil {
		return ErrNotFound
	}
	refs, err := s.findReferencingRecords("provider", id)
	if err != nil {
		return err
	}
	s.refCheckersMu.RLock()
	checkers := append([]ProviderRefChecker(nil), s.providerRefCheckers...)
	s.refCheckersMu.RUnlock()
	for _, check := range checkers {
		extRefs, extErr := check(ctx, id)
		if extErr != nil {
			return fmt.Errorf("check external references for dns provider %s: %w", id, extErr)
		}
		refs = append(refs, extRefs...)
	}
	if len(refs) > 0 {
		return &ReferenceError{Resource: "dns_provider", Records: refs}
	}
	name := rec.GetString("name")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete dns provider: %w", err)
	}
	s.invalidateProviderZoneCache(id)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ddns.provider.delete",
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": name},
		IP:     ip,
	})
	return nil
}

// ValidateProvider 通过 secret.Resolve 读取一次凭据并向服务商校验有效性。
func (s *Service) ValidateProvider(ctx context.Context, actor, ip, id string) error {
	p, err := s.buildProvider(ctx, id)
	if err != nil {
		return err
	}
	err = p.ValidateCredential(ctx)
	res := audit.ResultOK
	detail := map[string]any{"provider_type": p.Type()}
	if err != nil {
		res = audit.ResultError
		detail["error"] = err.Error()
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ddns.provider.validate",
		Target: id,
		Result: res,
		Detail: detail,
		IP:     ip,
	})
	return err
}

func (s *Service) validateProviderCredentialRef(ctx context.Context, pType, credID string) error {
	if pType == provider.TypeFake {
		if credID == "" {
			return nil
		}
	} else if credID == "" {
		return fmt.Errorf("%w: credential secret ID is required for %s provider", ErrInvalidInput, pType)
	}
	if s.secrets == nil {
		return errors.New("secret store unavailable")
	}
	meta, err := s.secrets.Get(ctx, credID)
	if err != nil || meta == nil {
		return fmt.Errorf("%w: referenced secret %q not found", ErrInvalidInput, credID)
	}
	if !secret.IsKindAllowedForModule(ModuleName, meta.Kind) {
		return fmt.Errorf("%w: %w", ErrInvalidInput, secret.ScopeMismatchError(ModuleName, credID, meta.Kind))
	}
	return nil
}

// buildProvider 每次按需经由 secret.Resolve(WithCaller(ctx, "ddns"), id) 获取明文并构造一次性客户端，
// 明文生命周期绝不跨越单次同步/调用。
func (s *Service) buildProvider(ctx context.Context, providerID string) (provider.Provider, error) {
	provRec, err := s.app.FindRecordById(collections.CollectionDNSProviders, providerID)
	if err != nil {
		return nil, ErrNotFound
	}
	return s.buildProviderFromRecord(ctx, provRec)
}

func (s *Service) buildProviderFromRecord(ctx context.Context, provRec *core.Record) (provider.Provider, error) {
	pType := provRec.GetString("type")
	credID := strings.TrimSpace(provRec.GetString("credential"))

	plaintext := ""
	if credID != "" {
		if s.secrets == nil {
			return nil, errors.New("secret store unavailable")
		}
		val, err := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), credID)
		if err != nil {
			return nil, fmt.Errorf("resolve secret for provider %q: %w", provRec.GetString("name"), err)
		}
		plaintext = val
	} else if pType != provider.TypeFake {
		return nil, fmt.Errorf("%w: provider %q has no credential configured", provider.ErrInvalidCredential, provRec.GetString("name"))
	}

	return s.registry.Build(pType, provRec.Id, plaintext)
}

func (s *Service) providerRecordToDTO(ctx context.Context, r *core.Record) ProviderDTO {
	credID := r.GetString("credential")
	credName := ""
	if credID != "" && s.secrets != nil {
		if meta, err := s.secrets.Get(ctx, credID); err == nil && meta != nil {
			credName = meta.Name
		}
	}
	return ProviderDTO{
		ID:             r.Id,
		Name:           r.GetString("name"),
		Type:           r.GetString("type"),
		Credential:     credID,
		CredentialName: credName,
		Zones:          decodeZonesJSON(r.GetString("zones")),
		Enabled:        r.GetBool("enabled"),
		Created:        r.GetString("created"),
		Updated:        r.GetString("updated"),
	}
}
