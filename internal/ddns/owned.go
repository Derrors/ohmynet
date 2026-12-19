package ddns

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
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

const providerZoneCacheTTL = 5 * time.Minute

func encodeZonesJSON(zones []string) string {
	if len(zones) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(zones)
	return string(b)
}

func decodeZonesJSON(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func (s *Service) invalidateProviderZoneCache(providerID string) {
	s.zoneCacheMu.Lock()
	delete(s.zoneCache, providerID)
	s.zoneCacheMu.Unlock()
}

// GetProvider 返回单个 DNS 服务商元数据，供外部模块通过只读接口查询。
func (s *Service) GetProvider(ctx context.Context, providerID string) (*ProviderDTO, error) {
	cleanID := strings.TrimSpace(providerID)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionDNSProviders, cleanID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("find dns provider %q: %w", cleanID, err)
	}
	if !s.registry.IsSupported(rec.GetString("type")) {
		return nil, ErrNotFound
	}
	dto := s.providerRecordToDTO(ctx, rec)
	return &dto, nil
}

// GetIPSource 返回单个 IP 来源配置（供 exposure 校验 ipv6_ip_source）。
func (s *Service) GetIPSource(id string) (*IPSourceDTO, error) {
	rec, err := s.app.FindRecordById(collections.CollectionIPSources, strings.TrimSpace(id))
	if err != nil {
		return nil, ErrNotFound
	}
	dto := ipSourceRecordToDTO(rec)
	return &dto, nil
}

// ListProviderZones 读取指定 DNS 服务商托管的 zone 列表（供服务商表单「从服务商读取」按钮与 hostname 校验使用）：
// - fake 服务商仅返回显式配置的 zones，未配置时报错拒绝；
// - Cloudflare / 阿里云调用 provider.ListZones（带 5 分钟短时缓存，forceRefresh=true 时强制穿透缓存）。
func (s *Service) ListProviderZones(ctx context.Context, providerID string, forceRefresh bool) ([]string, error) {
	provRec, err := s.app.FindRecordById(collections.CollectionDNSProviders, strings.TrimSpace(providerID))
	if err != nil {
		return nil, ErrNotFound
	}
	pType := provRec.GetString("type")
	if !s.registry.IsSupported(pType) {
		return nil, ErrNotFound
	}

	if pType == provider.TypeFake {
		configured := decodeZonesJSON(provRec.GetString("zones"))
		if len(configured) == 0 {
			return nil, fmt.Errorf("%w: fake DNS provider %q has no zones configured; configure zones explicitly in provider settings", ErrInvalidInput, provRec.GetString("name"))
		}
		return configured, nil
	}

	if !forceRefresh {
		s.zoneCacheMu.RLock()
		cached, ok := s.zoneCache[provRec.Id]
		s.zoneCacheMu.RUnlock()
		if ok && s.now().Before(cached.expiresAt) {
			return append([]string(nil), cached.zones...), nil
		}
	}

	p, err := s.buildProviderFromRecord(ctx, provRec)
	if err != nil {
		return nil, err
	}
	zl, ok := p.(provider.ZoneLister)
	if !ok {
		return nil, fmt.Errorf("%w: provider %q (%s) does not support listing zones; configure zones manually in provider settings", ErrInvalidInput, provRec.GetString("name"), pType)
	}
	rawZones, err := zl.ListZones(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list zones from %s provider %q (token may lack zone-list permission; please configure zones manually in DNS provider settings): %w", pType, provRec.GetString("name"), err)
	}
	zones, normErr := provider.NormalizeZones(rawZones)
	if normErr != nil {
		return nil, fmt.Errorf("normalize provider zones: %w", normErr)
	}
	sort.Strings(zones)

	s.zoneCacheMu.Lock()
	s.zoneCache[provRec.Id] = cachedProviderZones{
		zones:     append([]string(nil), zones...),
		expiresAt: s.now().Add(providerZoneCacheTTL),
	}
	s.zoneCacheMu.Unlock()
	return zones, nil
}

// ResolveZoneForHostname 按最长后缀匹配校验 hostname 是否属于指定 dns_provider 管理的 zone：
// - dns_providers.zones 非空时以它为准，越界拒绝；
// - dns_providers.zones 为空时：fake 拒绝并要求显式配置；真实服务商调用 ListZones（带缓存），失败返回可操作错误，绝不回退放行。
func (s *Service) ResolveZoneForHostname(ctx context.Context, providerID, hostname string) (zone string, provType string, err error) {
	provRec, err := s.app.FindRecordById(collections.CollectionDNSProviders, strings.TrimSpace(providerID))
	if err != nil {
		return "", "", fmt.Errorf("%w: dns provider %q not found", ErrNotFound, providerID)
	}
	pType := provRec.GetString("type")
	if !s.registry.IsSupported(pType) {
		return "", "", fmt.Errorf("%w: dns provider type %q is not enabled", ErrInvalidInput, pType)
	}
	if !provRec.GetBool("enabled") {
		return "", "", fmt.Errorf("%w: dns provider %q is disabled", ErrInvalidInput, provRec.GetString("name"))
	}

	zones := decodeZonesJSON(provRec.GetString("zones"))
	if len(zones) == 0 {
		if pType == provider.TypeFake {
			return "", "", fmt.Errorf("%w: fake DNS provider %q must explicitly configure zones before creating exposures", ErrInvalidInput, provRec.GetString("name"))
		}
		zones, err = s.ListProviderZones(ctx, provRec.Id, false)
		if err != nil {
			return "", "", err
		}
		if len(zones) == 0 {
			return "", "", fmt.Errorf("%w: dns provider %q returned no managed zones; configure zones manually in provider settings", ErrInvalidInput, provRec.GetString("name"))
		}
	}

	matched, ok := provider.MatchLongestZone(hostname, zones)
	if !ok {
		return "", "", fmt.Errorf("%w: hostname %q does not fall under any zone managed by dns provider %q (%s)", ErrInvalidInput, hostname, provRec.GetString("name"), strings.Join(zones, ", "))
	}
	return matched, pType, nil
}

// CheckManualRecordConflict 检查 (provider, zone, name, type) 是否与手动 DDNS 记录或其他所有者冲突。
func (s *Service) CheckManualRecordConflict(providerID, zone, name, recType, owner string) (*OwnerConflictError, error) {
	normZone, fqdn, _, err := provider.NormalizeZoneAndName(zone, name)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	rt := strings.ToUpper(strings.TrimSpace(recType))
	rec, err := s.findLocalRecordByTuple(strings.TrimSpace(providerID), normZone, fqdn, rt)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, nil
	}
	existingOwner := strings.TrimSpace(rec.GetString("owned_by"))
	if existingOwner == strings.TrimSpace(owner) {
		return nil, nil
	}
	ownerDesc := "manual DDNS record"
	if existingOwner != "" {
		ownerDesc = fmt.Sprintf("owner %q", existingOwner)
	}
	return &OwnerConflictError{
		ConflictID:    rec.Id,
		ConflictOwner: existingOwner,
		Resource:      "dns_record",
		Detail:        fmt.Sprintf("dns record (%s %s in zone %s) conflicts with existing %s (id=%s)", rt, fqdn, normZone, ownerDesc, rec.Id),
	}, nil
}

// ListOwned 列出属于指定所有者（如 "exposure:<id>"）的全部本地 DNS 记录。
func (s *Service) ListOwned(owner string) ([]RecordDTO, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDNSRecords)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"owned_by": cleanOwner}).
		OrderBy("name ASC", "type ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	out := make([]RecordDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.enrichRecordDTO(r))
	}
	return out, nil
}

// ListAllOwnedByPrefix 列出所有 owned_by 以指定前缀（如 "exposure:"）开头的 DNS 记录，供孤儿扫描使用。
func (s *Service) ListAllOwnedByPrefix(prefix string) ([]RecordDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDNSRecords)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.NewExp("[[owned_by]] LIKE {:pfx}", dbx.Params{"pfx": prefix + "%"})).
		OrderBy("owned_by ASC", "name ASC", "type ASC").
		All(&recs); err != nil {
		return nil, err
	}
	out := make([]RecordDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.enrichRecordDTO(r))
	}
	return out, nil
}

// InspectRemoteRecord 查询远端服务商当前匹配的同名同类型记录（供 Exposure 预览与 Apply 时 confirm_overwrite 重检）。
func (s *Service) InspectRemoteRecord(ctx context.Context, providerID, zone, name, recType, knownRemoteID string) (*provider.Record, error) {
	normZone, fqdn, _, err := provider.NormalizeZoneAndName(zone, name)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	rt := strings.ToUpper(strings.TrimSpace(recType))
	p, err := s.buildProvider(ctx, strings.TrimSpace(providerID))
	if err != nil {
		return nil, err
	}
	list, err := p.List(ctx, normZone, fqdn, rt)
	if err != nil {
		return nil, fmt.Errorf("list remote DNS records: %w", err)
	}
	return matchRemoteRecord(list, strings.TrimSpace(knownRemoteID)), nil
}

// ResolveOwnedSpecIP 根据 OwnedRecordSpec 解析当前目标公网 IP（只读，不落库，供 Exposure 生成 Plan 使用）。
func (s *Service) ResolveOwnedSpecIP(ctx context.Context, spec OwnedRecordSpec) (string, error) {
	recType := strings.ToUpper(strings.TrimSpace(spec.Type))
	if recType != "A" && recType != "AAAA" {
		return "", fmt.Errorf("%w: record type must be A or AAAA", ErrInvalidInput)
	}
	family := netx.FamilyV4
	if recType == "AAAA" {
		family = netx.FamilyV6
	}
	srcCfg, err := s.buildIPSourceConfigForOwnedSpec(spec, family)
	if err != nil {
		return "", err
	}
	resolved, err := s.ipResolver.Resolve(ctx, srcCfg)
	if err != nil {
		return "", err
	}
	return resolved.String(), nil
}

// UpsertOwnedRecord 按所有者幂等创建或更新一条受管 DNS 记录及其远端解析值。
func (s *Service) UpsertOwnedRecord(ctx context.Context, owner string, spec OwnedRecordSpec) (*RecordDTO, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	normSpec, provType, desiredIP, err := s.normalizeAndResolveOwnedSpec(ctx, spec)
	if err != nil {
		return nil, err
	}
	state := &ChangeState{
		ProviderID:       normSpec.ProviderID,
		ProviderType:     provType,
		Zone:             normSpec.Zone,
		Name:             normSpec.Name,
		Type:             normSpec.Type,
		Value:            desiredIP,
		TTL:              normSpec.TTL,
		Proxied:          normSpec.Proxied,
		Owner:            cleanOwner,
		SourceKind:       normSpec.SourceKind,
		StaticIP:         normSpec.StaticIP,
		ExistingSourceID: normSpec.ExistingSourceID,
		VerifyNS:         normSpec.VerifyNS,
	}
	if err := s.applyOwnedUpsert(ctx, state, reconcile.OpCreate, nil, false); err != nil {
		return nil, err
	}
	rec, err := s.findLocalRecordByTuple(normSpec.ProviderID, normSpec.Zone, normSpec.Name, normSpec.Type)
	if err != nil || rec == nil {
		return nil, fmt.Errorf("reload upserted owned dns record: %w", err)
	}
	dto := s.enrichRecordDTO(rec)
	return &dto, nil
}

// DeleteOwnedRecord 按所有者幂等删除一条受管 DNS 记录（远端 + 本地 + 仅属于同 owner 且无引用的 owned ip_source）。
func (s *Service) DeleteOwnedRecord(ctx context.Context, owner string, key OwnedRecordKey) error {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	normZone, fqdn, _, err := provider.NormalizeZoneAndName(key.Zone, key.Name)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	rt := strings.ToUpper(strings.TrimSpace(key.Type))
	provID := strings.TrimSpace(key.ProviderID)

	before := &ChangeState{
		ProviderID: provID,
		Zone:       normZone,
		Name:       fqdn,
		Type:       rt,
		Owner:      cleanOwner,
	}
	if existing, fErr := s.findLocalRecordByTuple(provID, normZone, fqdn, rt); fErr == nil && existing != nil {
		before.RemoteID = existing.GetString("remote_id")
		before.LocalRecordID = existing.Id
	}
	return s.applyOwnedDelete(ctx, before, false)
}

func (s *Service) normalizeAndResolveOwnedSpec(ctx context.Context, spec OwnedRecordSpec) (OwnedRecordSpec, string, string, error) {
	provID := strings.TrimSpace(spec.ProviderID)
	if provID == "" {
		return OwnedRecordSpec{}, "", "", fmt.Errorf("%w: provider_id is required", ErrInvalidInput)
	}
	provRec, err := s.app.FindRecordById(collections.CollectionDNSProviders, provID)
	if err != nil {
		return OwnedRecordSpec{}, "", "", fmt.Errorf("%w: dns provider %q not found", ErrInvalidInput, provID)
	}
	provType := provRec.GetString("type")
	if !s.registry.IsSupported(provType) {
		return OwnedRecordSpec{}, "", "", fmt.Errorf("%w: provider type %q is not enabled", ErrInvalidInput, provType)
	}
	normZone, fqdn, _, err := provider.NormalizeZoneAndName(spec.Zone, spec.Name)
	if err != nil {
		return OwnedRecordSpec{}, "", "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	recType := strings.ToUpper(strings.TrimSpace(spec.Type))
	if recType != "A" && recType != "AAAA" {
		return OwnedRecordSpec{}, "", "", fmt.Errorf("%w: record type must be A or AAAA", ErrInvalidInput)
	}
	ttl := spec.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ttl < 1 || ttl > 86400 {
		return OwnedRecordSpec{}, "", "", fmt.Errorf("%w: ttl must be between 1 and 86400", ErrInvalidInput)
	}
	proxied := spec.Proxied && provType == provider.TypeCloudflare

	norm := OwnedRecordSpec{
		ProviderID:       provID,
		Zone:             normZone,
		Name:             fqdn,
		Type:             recType,
		SourceKind:       strings.ToLower(strings.TrimSpace(spec.SourceKind)),
		StaticIP:         strings.TrimSpace(spec.StaticIP),
		ExistingSourceID: strings.TrimSpace(spec.ExistingSourceID),
		TTL:              ttl,
		Proxied:          proxied,
		VerifyNS:         spec.VerifyNS,
	}
	desiredIP, err := s.ResolveOwnedSpecIP(ctx, norm)
	if err != nil {
		return OwnedRecordSpec{}, "", "", err
	}
	return norm, provType, desiredIP, nil
}

func (s *Service) buildIPSourceConfigForOwnedSpec(spec OwnedRecordSpec, family int) (ipsource.Config, error) {
	kind := strings.ToLower(strings.TrimSpace(spec.SourceKind))
	switch kind {
	case ipsource.KindStatic:
		ipStr := strings.TrimSpace(spec.StaticIP)
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			return ipsource.Config{}, fmt.Errorf("%w: invalid static IP %q", ErrInvalidInput, spec.StaticIP)
		}
		if err := ipsource.ValidatePublicRecordIP(addr, family); err != nil {
			return ipsource.Config{}, err
		}
		params, _ := json.Marshal(ipsource.StaticParams{IP: addr.Unmap().String()})
		return ipsource.Config{
			Kind:   ipsource.KindStatic,
			Family: family,
			Params: params,
		}, nil

	case ipsource.KindInterface:
		return ipsource.Config{
			Kind:   ipsource.KindInterface,
			Family: family,
			Params: json.RawMessage(`{}`),
		}, nil

	case ipsource.KindUPnPWAN:
		if family != netx.FamilyV4 {
			return ipsource.Config{}, fmt.Errorf("%w: upnp_wan ip source only supports IPv4 A records", ErrInvalidInput)
		}
		return ipsource.Config{
			Kind:   ipsource.KindUPnPWAN,
			Family: family,
			Params: json.RawMessage(`{}`),
		}, nil

	case "existing":
		srcID := strings.TrimSpace(spec.ExistingSourceID)
		if srcID == "" {
			return ipsource.Config{}, fmt.Errorf("%w: existing_source_id is required when source_kind=existing", ErrInvalidInput)
		}
		srcRec, err := s.app.FindRecordById(collections.CollectionIPSources, srcID)
		if err != nil {
			return ipsource.Config{}, fmt.Errorf("%w: ip source %q not found", ErrInvalidInput, srcID)
		}
		if strings.TrimSpace(srcRec.GetString("owned_by")) != "" {
			return ipsource.Config{}, fmt.Errorf("%w: cannot reference owned ip source %q", ErrOwnedByReadOnly, srcID)
		}
		if srcRec.GetInt("family") != family {
			return ipsource.Config{}, fmt.Errorf("%w: ip source %q family IPv%d does not match IPv%d", ErrInvalidInput, srcRec.GetString("name"), srcRec.GetInt("family"), family)
		}
		k := srcRec.GetString("kind")
		if k != ipsource.KindInterface && k != ipsource.KindStatic {
			return ipsource.Config{}, fmt.Errorf("%w: ipv6_ip_source only allows interface or static kind, got %q", ErrInvalidInput, k)
		}
		return ipsource.Config{
			ID:     srcRec.Id,
			Name:   srcRec.GetString("name"),
			Kind:   k,
			Family: srcRec.GetInt("family"),
			Params: json.RawMessage(srcRec.GetString("params")),
		}, nil

	default:
		return ipsource.Config{}, fmt.Errorf("%w: unsupported owned source_kind %q", ErrInvalidInput, spec.SourceKind)
	}
}

func (s *Service) findLocalRecordByTuple(providerID, normZone, fqdn, recType string) (*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDNSRecords)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	err = s.app.RecordQuery(col).Where(dbx.HashExp{
		"provider": providerID,
		"zone":     normZone,
		"name":     fqdn,
		"type":     recType,
	}).Limit(1).All(&recs)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	return recs[0], nil
}

// ownedStepMutation、applyOwnedChange 与 revertOwnedChange 位于 owned_apply.go。
