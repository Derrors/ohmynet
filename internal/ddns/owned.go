package ddns

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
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

// GetIPSource 返回单个 IP 来源配置（供 exposure 校验 ipv6_ip_source，M3d A2 / C2）。
func (s *Service) GetIPSource(id string) (*IPSourceDTO, error) {
	rec, err := s.app.FindRecordById(collections.CollectionIPSources, strings.TrimSpace(id))
	if err != nil {
		return nil, ErrNotFound
	}
	dto := ipSourceRecordToDTO(rec)
	return &dto, nil
}

// ListProviderZones 读取指定 DNS 服务商托管的 zone 列表（供服务商表单「从服务商读取」按钮与 hostname 校验使用，M3d A1）：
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

// ResolveZoneForHostname 按最长后缀匹配校验 hostname 是否属于指定 dns_provider 管理的 zone（M3d §2.2 / A1）：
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

// CheckManualRecordConflict 检查 (provider, zone, name, type) 是否与手动 DDNS 记录或其他所有者冲突（M3d §3 / §4.2）。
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

// ListOwned 列出属于指定所有者（如 "exposure:<id>"）的全部本地 DNS 记录（M3d §3）。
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

// ListAllOwnedByPrefix 列出所有 owned_by 以指定前缀（如 "exposure:"）开头的 DNS 记录，供孤儿扫描使用（M3d §3）。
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

// InspectRemoteRecord 查询远端服务商当前匹配的同名同类型记录（供 Exposure 预览与 Apply 时 confirm_overwrite 重检，M3d A3）。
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

// UpsertOwnedRecord 按所有者幂等创建或更新一条受管 DNS 记录及其远端解析值（M3d §3）。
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

// DeleteOwnedRecord 按所有者幂等删除一条受管 DNS 记录（远端 + 本地 + 仅属于同 owner 且无引用的 owned ip_source，M3d §3 / A2）。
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

// ownedStepMutation 记录单次 owned ApplyChange 实际对远端与本地执行的变更，确保 RevertChange 只回滚本步修改的内容（M3d B1）。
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

// ensureOwnedIPSourceForRecord 为每条受管 DNS 记录维护独占的 owned ip_source（M3d A2 / M1：粒度为每条记录独立，不跨记录共享）。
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

	// 若当前本地记录已有同 owner 且仅被本条记录独占引用的 owned ip_source，原地更新；否则为本条记录新建独立 ip_source（M1）。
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

// cleanupUnreferencedOwnedIPSources 仅清理 owned_by == owner 且不再被任何 dns_records 引用的 ip_sources（M3d A2）。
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
		// 先清除旧记录，避免失败回滚时误读前一次执行留下的记录（M3d B1）。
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

	// B1 核心守卫：写入前检查远端真实状态，严禁静默覆盖不归 ohmynet 管理的记录！
	existingList, err := p.List(ctx, after.Zone, after.Name, after.Type)
	if err != nil {
		return fmt.Errorf("list remote DNS records before owned write: %w", err)
	}

	var (
		targetRemoteID  string
		overwroteRemote *provider.Record
		isNewRemote     bool
	)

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
			targetRemoteID = ""
			isNewRemote = true
		case ownedRemoteID != "":
			if _, ok := findRemoteByID(existingList, ownedRemoteID); ok {
				targetRemoteID = ownedRemoteID
			} else if confirmedRemote != nil {
				if matched, ok := findRemoteByID(existingList, confirmedRemote.ID); ok {
					targetRemoteID = matched.ID
					cp := matched
					overwroteRemote = &cp
				} else {
					return fmt.Errorf("%w: remote DNS record for %s (%s) changed (expected id=%s)", ErrPlanDrifted, after.Name, after.Type, confirmedRemote.ID)
				}
			} else {
				return fmt.Errorf("%w: remote DNS record for %s (%s) no longer matches managed id=%s; please preview again", ErrPlanDrifted, after.Name, after.Type, ownedRemoteID)
			}
		default:
			return fmt.Errorf("%w: remote DNS record for %s (%s) exists without matching managed remote_id; please preview again", ErrPlanDrifted, after.Name, after.Type)
		}
	} else {
		// 本地没有该 owner 的记录（首次新建或覆盖外部记录）
		if len(existingList) == 0 {
			targetRemoteID = ""
			isNewRemote = true
		} else if confirmedRemote != nil {
			matched, ok := findRemoteByID(existingList, confirmedRemote.ID)
			if !ok {
				return fmt.Errorf("%w: remote DNS record for %s (%s) changed since preview (expected id=%s); please preview again", ErrPlanDrifted, after.Name, after.Type, confirmedRemote.ID)
			}
			targetRemoteID = matched.ID
			cp := matched
			overwroteRemote = &cp
		} else {
			return fmt.Errorf("%w: unmanaged remote DNS record %s (%s, id=%s) already exists; please preview again and confirm overwrite", ErrPlanDrifted, after.Name, after.Type, existingList[0].ID)
		}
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
		return err
	}

	if localRec == nil {
		col, cErr := s.app.FindCollectionByNameOrId(collections.CollectionDNSRecords)
		if cErr != nil {
			return cErr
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
	localRec.Set("remote_id", updated.ID)
	if err := s.app.Save(localRec); err != nil {
		return fmt.Errorf("persist owned dns record: %w", err)
	}
	s.cleanupUnreferencedOwnedIPSources(after.Owner)

	reconcile.SetStepDetail(ctx, "record_id", localRec.Id)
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
	// B1 #3：本地没有属于该 owner 的托管行时，绝不触碰远端（禁止按名称盲删非 ohmynet 管理的记录）！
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

	// B1 #3 & #4：仅删除本地 owned 行明确记载的 remote_id；为空时禁止调用 provider.Delete。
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
		// B1 #2：若本步未写入过远端（例如失败在 List/漂移校验/Upsert 故障），绝不碰远端！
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
		// B1：若本步 OpUpdate 未曾修改远端（例如漂移校验或 Upsert 失败），直接返回不做破坏性回滚。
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
