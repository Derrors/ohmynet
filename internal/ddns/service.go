package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const maxSyncRelockAttempts = 5

// SecretStore 定义 ddns 依赖的最小密钥库接口，严格遵守模块边界（不直接查 secrets 表）。
type SecretStore interface {
	Get(ctx context.Context, id string) (*secret.Metadata, error)
	Resolve(ctx context.Context, id string) (string, error)
}

// ProviderRefChecker 由外部模块（如 acme）注入，在删除 DNS 服务商前检查跨模块引用，遵循模块边界（M12）。
type ProviderRefChecker func(ctx context.Context, providerID string) ([]RefRecord, error)

// ServiceConfig 配置 DDNS 业务服务。
type ServiceConfig struct {
	App                      core.App
	NetMgr                   *netx.Manager
	Secrets                  SecretStore
	Audit                    audit.Recorder
	Reconciler               *reconcile.Executor
	Registry                 *provider.Registry
	IPResolver               *ipsource.Resolver
	Logger                   *slog.Logger
	PlanTTL                  time.Duration
	SyncInterval             time.Duration
	Now                      func() time.Time
	AuthoritativeDNSOverride string // 仅测试使用（指向本地 miekg/dns 服务器）
}

// Service 管理 DDNS 服务商、IP 来源、记录配置、预览/执行 Reconciler 与定时同步循环。
type Service struct {
	app                      core.App
	netMgr                   *netx.Manager
	secrets                  SecretStore
	audit                    audit.Recorder
	reconciler               *reconcile.Executor
	registry                 *provider.Registry
	ipResolver               *ipsource.Resolver
	logger                   *slog.Logger
	plans                    *planStore
	syncInterval             time.Duration
	now                      func() time.Time
	authoritativeDNSOverride string

	// recordLocks 保证同一条记录的 Plan Apply、手动 Sync 与定时 Sync 严格互斥，绝不并发写远端。
	locksMu     sync.Mutex
	recordLocks map[string]*sync.Mutex

	// appliedRemoteIDs 记录 ApplyChange 刚刚写入远端返回的 remote_id，供同一次执行落库使用。
	remoteIDMu       sync.Mutex
	appliedRemoteIDs map[string]string

	// ownedStepsMu 记录单次 owned ApplyChange 实际写入远端的变更详情，供 RevertChange 精确回滚（M3d B1）。
	ownedStepsMu      sync.Mutex
	ownedAppliedSteps map[string]ownedStepMutation

	// localPersistHook 仅供单元测试注入「远端成功但本地落库失败」场景。
	localPersistHook func(action string) error
	// beforeSyncLockHook 与 onSyncLockedHook 仅供单元测试验证加锁重检与持锁键一致性。
	beforeSyncLockHook func(recordID, lockKey string)
	onSyncLockedHook   func(heldKey, recordName string)

	schedMu     sync.Mutex
	schedCancel context.CancelFunc
	schedDone   chan struct{}

	refCheckersMu       sync.RWMutex
	providerRefCheckers []ProviderRefChecker
	ipSourceRefCheckers []ProviderRefChecker

	zoneCacheMu sync.RWMutex
	zoneCache   map[string]cachedProviderZones
}

type cachedProviderZones struct {
	zones     []string
	expiresAt time.Time
}

// NewService 创建 DDNS 服务并将自身作为 "ddns" 模块注册到 Reconciler。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.App == nil {
		return nil, errors.New("ddns service requires app")
	}
	if cfg.Reconciler == nil {
		return nil, errors.New("ddns service requires reconciler")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	reg := cfg.Registry
	if reg == nil {
		reg = provider.NewRegistry(provider.RegistryConfig{NetMgr: cfg.NetMgr})
	}
	syncInterval := cfg.SyncInterval
	if syncInterval <= 0 {
		syncInterval = DefaultSyncInterval
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	svc := &Service{
		app:                      cfg.App,
		netMgr:                   cfg.NetMgr,
		secrets:                  cfg.Secrets,
		audit:                    cfg.Audit,
		reconciler:               cfg.Reconciler,
		registry:                 reg,
		ipResolver:               cfg.IPResolver,
		logger:                   logger,
		plans:                    newPlanStore(cfg.PlanTTL, nowFn),
		syncInterval:             syncInterval,
		now:                      nowFn,
		authoritativeDNSOverride: cfg.AuthoritativeDNSOverride,
		recordLocks:              make(map[string]*sync.Mutex),
		appliedRemoteIDs:         make(map[string]string),
		ownedAppliedSteps:        make(map[string]ownedStepMutation),
		zoneCache:                make(map[string]cachedProviderZones),
	}

	if err := cfg.Reconciler.Register(svc); err != nil {
		return nil, fmt.Errorf("register ddns module in reconciler: %w", err)
	}
	return svc, nil
}

// SetLocalPersistHook 仅供测试模拟本地落库异常。
func (s *Service) SetLocalPersistHook(fn func(action string) error) {
	s.localPersistHook = fn
}

// SetSyncLockHooks 仅供测试在同步加锁前/持稳正确锁后插入回调。
func (s *Service) SetSyncLockHooks(beforeLock func(recordID, lockKey string), onLocked func(heldKey, recordName string)) {
	s.beforeSyncLockHook = beforeLock
	s.onSyncLockedHook = onLocked
}

// IsLockKeyHeldForTest 仅供测试非阻塞探测指定 (provider, zone, name, type) 的记录锁是否正被持有。
func (s *Service) IsLockKeyHeldForTest(providerID, zone, name, recType string) bool {
	key := recordLockKey(providerID, zone, name, recType)
	s.locksMu.Lock()
	m, ok := s.recordLocks[key]
	s.locksMu.Unlock()
	if !ok {
		return false
	}
	if m.TryLock() {
		m.Unlock()
		return false
	}
	return true
}

// FakeProviderEnabled 返回当前环境是否启用了 dev/test 专用 fake 服务商。
func (s *Service) FakeProviderEnabled() bool {
	return s.registry.FakeEnabled()
}

// SupportedProviderTypes 返回当前允许的服务商类型列表。
func (s *Service) SupportedProviderTypes() []string {
	return s.registry.SupportedTypes()
}

// Registry 返回服务商注册中心（供测试访问 FakeStore）。
func (s *Service) Registry() *provider.Registry {
	return s.registry
}

// -----------------------------------------------------------------------------
// DNS Providers CRUD（本地配置，可直接增删改；被记录引用时拒绝删除）
// -----------------------------------------------------------------------------

// ListProviders 列出所有 DNS 服务商元数据（绝不含凭据明文）。
func (s *Service) ListProviders(ctx context.Context) ([]ProviderDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDNSProviders)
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

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDNSProviders)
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
	s.recordAudit(ctx, audit.Event{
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
	rec, err := s.app.FindRecordById(migrations.CollectionDNSProviders, id)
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
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "ddns.provider.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": name, "type": pType, "enabled": rec.GetBool("enabled")},
		IP:     ip,
	})
	return &dto, nil
}

// RegisterProviderRefChecker 注册删除 DNS 服务商前的跨模块引用检查器（供 acme / exposure 检查引用，M12 / M3d）。
func (s *Service) RegisterProviderRefChecker(fn ProviderRefChecker) {
	if fn == nil {
		return
	}
	s.refCheckersMu.Lock()
	s.providerRefCheckers = append(s.providerRefCheckers, fn)
	s.refCheckersMu.Unlock()
}

// RegisterIPSourceRefChecker 注册删除 IP 来源前的跨模块引用检查器（供 exposure 检查 ipv6_ip_source 引用，M3d A2）。
func (s *Service) RegisterIPSourceRefChecker(fn ProviderRefChecker) {
	if fn == nil {
		return
	}
	s.refCheckersMu.Lock()
	s.ipSourceRefCheckers = append(s.ipSourceRefCheckers, fn)
	s.refCheckersMu.Unlock()
}

// FindSecretReferences 返回引用指定密钥 ID 的 DNS 服务商列表（供 secret.Service 删除前检查，S13）。
func (s *Service) FindSecretReferences(_ context.Context, secretID string) ([]string, error) {
	secretID = strings.TrimSpace(secretID)
	if secretID == "" || s.app == nil {
		return nil, nil
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDNSProviders)
	if err != nil {
		return nil, nil
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"credential": secretID}).All(&recs); err != nil {
		return nil, err
	}
	refs := make([]string, 0, len(recs))
	for _, r := range recs {
		refs = append(refs, fmt.Sprintf("dns_provider:%s", r.GetString("name")))
	}
	return refs, nil
}

// DeleteProvider 删除 DNS 服务商；若仍被任何 dns_records 或外部模块（如 ACME 证书、待清理 TXT）引用，返回 409 ReferenceError。
func (s *Service) DeleteProvider(ctx context.Context, actor, ip, id string) error {
	rec, err := s.app.FindRecordById(migrations.CollectionDNSProviders, id)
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
	s.recordAudit(ctx, audit.Event{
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
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "ddns.provider.validate",
		Target: id,
		Result: res,
		Detail: detail,
		IP:     ip,
	})
	return err
}

// -----------------------------------------------------------------------------
// IP Sources CRUD（本地配置，可直接增删改；被记录引用时拒绝删除）
// -----------------------------------------------------------------------------

// ListIPSources 列出全部 IP 来源配置。
func (s *Service) ListIPSources() ([]IPSourceDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionIPSources)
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

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionIPSources)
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
	s.recordAudit(ctx, audit.Event{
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
	rec, err := s.app.FindRecordById(migrations.CollectionIPSources, id)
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
	s.recordAudit(ctx, audit.Event{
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
	rec, err := s.app.FindRecordById(migrations.CollectionIPSources, id)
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
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "ddns.ipsource.delete",
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": name},
		IP:     ip,
	})
	return nil
}

// -----------------------------------------------------------------------------
// DNS Records 读 + PATCH enabled + Plan / Apply / Sync
// -----------------------------------------------------------------------------

// ListRecords 列出全部 DDNS 记录及其同步状态。
func (s *Service) ListRecords() ([]RecordDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDNSRecords)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]RecordDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.enrichRecordDTO(r))
	}
	return out, nil
}

// GetRecord 返回单条 DDNS 记录详情。
func (s *Service) GetRecord(id string) (*RecordDTO, error) {
	r, err := s.app.FindRecordById(migrations.CollectionDNSRecords, id)
	if err != nil {
		return nil, ErrNotFound
	}
	dto := s.enrichRecordDTO(r)
	return &dto, nil
}

// SetRecordEnabled 仅修改记录的 enabled 开关（不触碰远端 DNS 记录）；拒绝操作 owned_by 非空的记录（M3d D4）。
func (s *Service) SetRecordEnabled(ctx context.Context, actor, ip, id string, enabled bool) (*RecordDTO, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionDNSRecords, id)
	if err != nil {
		return nil, ErrNotFound
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return nil, fmt.Errorf("%w: dns record is managed by %q and cannot be toggled manually", ErrOwnedByReadOnly, owner)
	}
	rec.Set("enabled", enabled)
	if enabled {
		rec.Set("next_retry_at", "")
	}
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("update record enabled: %w", err)
	}
	dto := s.enrichRecordDTO(rec)
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "ddns.record.toggle",
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": dto.Name, "type": dto.Type, "enabled": enabled},
		IP:     ip,
	})
	return &dto, nil
}

// PreviewCreatePlan 为拟新建的 DDNS 记录生成预览 Plan（不写本地库、不写远端）。
func (s *Service) PreviewCreatePlan(ctx context.Context, actor string, in RecordDraft) (*PlanPreview, error) {
	normDraft, provRec, srcCfg, err := s.validateRecordDraft(in, "")
	if err != nil {
		return nil, err
	}

	desiredIP, err := s.ipResolver.Resolve(ctx, srcCfg)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve ip source %q: %v", ErrInvalidInput, srcCfg.Name, err)
	}

	p, err := s.buildProviderFromRecord(ctx, provRec)
	if err != nil {
		return nil, err
	}
	remoteList, err := p.List(ctx, normDraft.Zone, normDraft.Name, normDraft.Type)
	if err != nil {
		return nil, fmt.Errorf("list remote records: %w", err)
	}
	existing := matchRemoteRecord(remoteList, "")

	plan, err := s.Plan(ctx, PlanDesired{
		Source:         "ddns:create:" + normDraft.Name,
		ProviderID:     provRec.Id,
		ProviderType:   provRec.GetString("type"),
		Zone:           normDraft.Zone,
		Name:           normDraft.Name,
		Type:           normDraft.Type,
		Value:          desiredIP.String(),
		TTL:            normDraft.TTL,
		Proxied:        normDraft.Proxied,
		KnownRemoteID:  "",
		ExistingRemote: existing,
	})
	if err != nil {
		return nil, err
	}

	pending := s.plans.Put(&PendingPlan{
		ID:                plan.ID,
		CreatedBy:         actor,
		Action:            PlanActionCreate,
		Draft:             normDraft,
		DesiredIP:         desiredIP.String(),
		OverwriteExisting: existing != nil,
		ExpectedRemote:    existing,
		Plan:              plan,
		LockKeys:          []string{recordLockKey(normDraft.Provider, normDraft.Zone, normDraft.Name, normDraft.Type)},
	})

	return pendingToPreview(pending), nil
}

// PreviewRecordPlan 为已有 DDNS 记录生成 sync / update / delete 预览 Plan（不写本地库、不写远端）。
// 拒绝操作 owned_by 非空的托管记录（M3d D4）。
func (s *Service) PreviewRecordPlan(ctx context.Context, actor, recordID string, req RecordPlanRequest) (*PlanPreview, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionDNSRecords, recordID)
	if err != nil {
		return nil, ErrNotFound
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return nil, fmt.Errorf("%w: dns record is managed by %q and cannot be modified or deleted manually", ErrOwnedByReadOnly, owner)
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = PlanActionSync
	}
	if action != PlanActionSync && action != PlanActionUpdate && action != PlanActionDelete {
		return nil, fmt.Errorf("%w: unsupported plan action %q", ErrInvalidInput, action)
	}

	oldKey := recordLockKey(rec.GetString("provider"), rec.GetString("zone"), rec.GetString("name"), rec.GetString("type"))

	// 删除预览
	if action == PlanActionDelete {
		provRec, err := s.app.FindRecordById(migrations.CollectionDNSProviders, rec.GetString("provider"))
		if err != nil {
			return nil, fmt.Errorf("find provider: %w", err)
		}
		var existing *provider.Record
		if req.DeleteRemote {
			p, err := s.buildProviderFromRecord(ctx, provRec)
			if err != nil {
				return nil, err
			}
			list, err := p.List(ctx, rec.GetString("zone"), rec.GetString("name"), rec.GetString("type"))
			if err != nil {
				return nil, fmt.Errorf("list remote records: %w", err)
			}
			existing = matchRemoteRecord(list, rec.GetString("remote_id"))
		}

		plan, err := s.Plan(ctx, PlanDesired{
			Source:         "ddns:" + rec.Id,
			ProviderID:     provRec.Id,
			ProviderType:   provRec.GetString("type"),
			Zone:           rec.GetString("zone"),
			Name:           rec.GetString("name"),
			Type:           rec.GetString("type"),
			KnownRemoteID:  rec.GetString("remote_id"),
			Delete:         true,
			DeleteRemote:   req.DeleteRemote,
			ExistingRemote: existing,
		})
		if err != nil {
			return nil, err
		}
		pending := s.plans.Put(&PendingPlan{
			ID:                       plan.ID,
			CreatedBy:                actor,
			Action:                   PlanActionDelete,
			RecordID:                 rec.Id,
			DeleteRemote:             req.DeleteRemote,
			ExpectedRemote:           existing,
			ExpectedLocalUpdated:     rec.GetString("updated"),
			ExpectedLocalFingerprint: recordLocalFingerprint(rec),
			Plan:                     plan,
			LockKeys:                 []string{oldKey},
		})
		return pendingToPreview(pending), nil
	}

	// sync 或 update 预览
	var draft RecordDraft
	if action == PlanActionUpdate {
		if req.Draft == nil {
			return nil, fmt.Errorf("%w: draft is required for update plan", ErrInvalidInput)
		}
		draft = *req.Draft
	} else {
		en := rec.GetBool("enabled")
		draft = RecordDraft{
			Provider: rec.GetString("provider"),
			Zone:     rec.GetString("zone"),
			Name:     rec.GetString("name"),
			Type:     rec.GetString("type"),
			Source:   rec.GetString("source"),
			TTL:      rec.GetInt("ttl"),
			Proxied:  rec.GetBool("proxied"),
			Enabled:  &en,
			VerifyNS: rec.GetBool("verify_ns"),
		}
	}

	normDraft, provRec, srcCfg, err := s.validateRecordDraft(draft, rec.Id)
	if err != nil {
		return nil, err
	}
	desiredIP, err := s.ipResolver.Resolve(ctx, srcCfg)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve ip source %q: %v", ErrInvalidInput, srcCfg.Name, err)
	}

	p, err := s.buildProviderFromRecord(ctx, provRec)
	if err != nil {
		return nil, err
	}
	remoteList, err := p.List(ctx, normDraft.Zone, normDraft.Name, normDraft.Type)
	if err != nil {
		return nil, fmt.Errorf("list remote records: %w", err)
	}

	knownRemoteID := rec.GetString("remote_id")
	if normDraft.Provider != rec.GetString("provider") ||
		normDraft.Zone != rec.GetString("zone") ||
		normDraft.Name != rec.GetString("name") ||
		normDraft.Type != rec.GetString("type") {
		knownRemoteID = ""
	}
	existing := matchRemoteRecord(remoteList, knownRemoteID)

	plan, err := s.Plan(ctx, PlanDesired{
		Source:         "ddns:" + rec.Id,
		ProviderID:     provRec.Id,
		ProviderType:   provRec.GetString("type"),
		Zone:           normDraft.Zone,
		Name:           normDraft.Name,
		Type:           normDraft.Type,
		Value:          desiredIP.String(),
		TTL:            normDraft.TTL,
		Proxied:        normDraft.Proxied,
		KnownRemoteID:  knownRemoteID,
		ExistingRemote: existing,
	})
	if err != nil {
		return nil, err
	}

	newKey := recordLockKey(normDraft.Provider, normDraft.Zone, normDraft.Name, normDraft.Type)
	lockKeys := uniqueSortedStrings(oldKey, newKey)

	pending := s.plans.Put(&PendingPlan{
		ID:                       plan.ID,
		CreatedBy:                actor,
		Action:                   action,
		RecordID:                 rec.Id,
		Draft:                    normDraft,
		DesiredIP:                desiredIP.String(),
		OverwriteExisting:        existing != nil && (knownRemoteID == "" || existing.ID != knownRemoteID),
		ExpectedRemote:           existing,
		ExpectedLocalUpdated:     rec.GetString("updated"),
		ExpectedLocalFingerprint: recordLocalFingerprint(rec),
		Plan:                     plan,
		LockKeys:                 lockKeys,
	})
	return pendingToPreview(pending), nil
}

// ApplyPlan 执行预览过的内存 Plan：
//   - 严格校验创建者（换用户返回 403）、10 分钟有效期、单次执行；
//   - 与定时同步共用记录互斥锁；
//   - 执行前校验本地记录配置（S1）并重新 List 远端做漂移检测（发现漂移返回 409）；
//   - 经由 Reconciler 执行远端变更，随后落库本地配置；若远端成功而本地落库失败，明确写入审计与 ManualActions。
func (s *Service) ApplyPlan(ctx context.Context, actor, ip, planID string) (*ApplyResponse, error) {
	inspected, err := s.plans.InspectForApply(planID, actor)
	if err != nil {
		return nil, err
	}

	unlock := s.lockKeys(inspected.LockKeys)
	defer unlock()

	// 持锁后先校验本地记录是否在预览后发生变更或被删除（S1：防止并发预览互相覆盖）。
	var currentLocalRec *core.Record
	if inspected.RecordID != "" {
		rec, findErr := s.app.FindRecordById(migrations.CollectionDNSRecords, inspected.RecordID)
		if findErr != nil {
			return nil, ErrPlanLocalDrifted
		}
		if rec.GetString("updated") != inspected.ExpectedLocalUpdated ||
			recordLocalFingerprint(rec) != inspected.ExpectedLocalFingerprint {
			return nil, ErrPlanLocalDrifted
		}
		if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
			return nil, fmt.Errorf("%w: dns record is managed by %q and cannot be modified via manual DDNS apply", ErrOwnedByReadOnly, owner)
		}
		currentLocalRec = rec
	}

	// 在持有记录锁后再次做远端漂移检查（除非是本地不删远端的删除操作）。
	if inspected.Action != PlanActionDelete || inspected.DeleteRemote {
		targetProvider := inspected.Draft.Provider
		targetZone := inspected.Draft.Zone
		targetName := inspected.Draft.Name
		targetType := inspected.Draft.Type
		if inspected.Action == PlanActionDelete && currentLocalRec != nil {
			targetProvider = currentLocalRec.GetString("provider")
			targetZone = currentLocalRec.GetString("zone")
			targetName = currentLocalRec.GetString("name")
			targetType = currentLocalRec.GetString("type")
		}
		p, err := s.buildProvider(ctx, targetProvider)
		if err != nil {
			return nil, err
		}
		curList, err := p.List(ctx, targetZone, targetName, targetType)
		if err != nil {
			return nil, fmt.Errorf("drift check list remote records: %w", err)
		}
		prefID := ""
		if inspected.ExpectedRemote != nil {
			prefID = inspected.ExpectedRemote.ID
		}
		current := matchRemoteRecord(curList, prefID)
		if !sameRemoteRecord(inspected.ExpectedRemote, current) {
			return nil, ErrPlanDrifted
		}
	}

	// 原子消费该 Plan，保证同一 Plan 绝不会被并发或重复执行两次。
	pending, err := s.plans.Consume(planID, actor)
	if err != nil {
		return nil, err
	}

	res, execErr := s.reconciler.Execute(ctx, actor, pending.Plan)
	if execErr != nil || !res.Success {
		if execErr == nil {
			execErr = res.Err
		}
		var manual []reconcile.ManualAction
		if res != nil {
			manual = res.ManualActions
		}
		return &ApplyResponse{
			Success:       false,
			Action:        pending.Action,
			Result:        res,
			ManualActions: manual,
		}, execErr
	}

	remoteMutated := false
	for _, st := range res.Steps {
		if st.Change.Op != reconcile.OpNoop && st.Status == reconcile.StatusApplied {
			remoteMutated = true
			break
		}
	}

	// 远端成功后落库本地 dns_records
	persistedRec, deletedID, persistErr := s.persistAfterApply(pending)
	if persistErr != nil {
		manualActions := append([]reconcile.ManualAction(nil), res.ManualActions...)
		if remoteMutated {
			var ch reconcile.Change
			if len(pending.Plan.Changes) > 0 {
				ch = pending.Plan.Changes[0]
			}
			manualActions = append(manualActions, reconcile.ManualAction{
				Change: ch,
				Reason: fmt.Sprintf("远端 DNS 已变更，但本地数据库保存失败（%v）；请核对远端记录并重新同步本地配置", persistErr),
			})
		}
		s.recordAudit(ctx, audit.Event{
			Actor:  actor,
			Action: "ddns.apply.local_persist_failed",
			Target: pending.ID,
			Result: audit.ResultError,
			Detail: map[string]any{
				"plan_id":        pending.ID,
				"action":         pending.Action,
				"remote_mutated": remoteMutated,
				"error":          persistErr.Error(),
				"manual_actions": manualActions,
			},
			IP: ip,
		})
		return &ApplyResponse{
			Success:            false,
			Action:             pending.Action,
			Result:             res,
			LocalPersistFailed: true,
			ManualActions:      manualActions,
		}, fmt.Errorf("remote DNS updated but local database persistence failed: %w", persistErr)
	}

	resp := &ApplyResponse{
		Success:         true,
		Action:          pending.Action,
		Record:          persistedRec,
		DeletedRecordID: deletedID,
		Result:          res,
	}

	// 可选权威 DNS 校验：仅告警，绝不回滚。
	if pending.Action != PlanActionDelete && persistedRec != nil && persistedRec.VerifyNS {
		ok, warn := s.VerifyAuthoritativeNS(ctx, persistedRec.Zone, persistedRec.Name, persistedRec.Type, pending.DesiredIP)
		resp.NSVerified = &ok
		if warn != "" {
			resp.Warnings = append(resp.Warnings, warn)
		}
	}

	return resp, nil
}

// SyncRecord 手动立即同步单条已有记录（与 Apply 和定时同步共用记录锁）。
// 拒绝手动同步 owned_by 非空的记录（定时调度器 RunScheduledSync 仍可按 IP 来源刷新，M3d D4 / §5.3）。
func (s *Service) SyncRecord(ctx context.Context, actor, ip, recordID string) (*SyncResponse, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionDNSRecords, recordID)
	if err != nil {
		return nil, ErrNotFound
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return nil, fmt.Errorf("%w: dns record is managed by %q and cannot be manually synced", ErrOwnedByReadOnly, owner)
	}
	return s.syncSingleRecord(ctx, rec, actor, ip, true)
}

// RunScheduledSync 执行一轮定时巡检：仅处理已启用且不在退避冷却中的记录，只在 IP 变化时更新远端。
func (s *Service) RunScheduledSync(ctx context.Context) error {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDNSRecords)
	if err != nil {
		return err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"enabled": true}).All(&recs); err != nil {
		return err
	}

	now := s.now().UTC()
	for _, r := range recs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if nextStr := strings.TrimSpace(r.GetString("next_retry_at")); nextStr != "" {
			if nextTime, err := time.Parse(time.RFC3339, nextStr); err == nil && now.Before(nextTime) {
				continue
			}
		}
		if _, err := s.syncSingleRecord(ctx, r, audit.SystemActor(ModuleName), "", false); err != nil {
			s.logger.Warn("scheduled ddns sync failed",
				"record_id", r.Id,
				"name", r.GetString("name"),
				"error", err,
			)
		}
	}
	return nil
}

func (s *Service) syncSingleRecord(ctx context.Context, initialRec *core.Record, actor, ip string, forceCheckRemote bool) (*SyncResponse, error) {
	// 加锁后必须重新加载记录并核对锁键：若记录在加锁前被改名/改区/改类型/换服务商，
	// 释放旧锁并以最新键重试，确保写入远端时严格持有最新键的互斥锁（M1）。
	cur := initialRec
	var (
		unlock  func()
		heldKey string
	)
	for attempt := 0; attempt < maxSyncRelockAttempts; attempt++ {
		lockKey := recordLockKey(cur.GetString("provider"), cur.GetString("zone"), cur.GetString("name"), cur.GetString("type"))
		if s.beforeSyncLockHook != nil {
			s.beforeSyncLockHook(cur.Id, lockKey)
		}
		u := s.lockKeys([]string{lockKey})

		fresh, err := s.app.FindRecordById(migrations.CollectionDNSRecords, cur.Id)
		if err != nil {
			u()
			return nil, ErrNotFound
		}
		freshKey := recordLockKey(fresh.GetString("provider"), fresh.GetString("zone"), fresh.GetString("name"), fresh.GetString("type"))
		if freshKey == lockKey {
			cur = fresh
			heldKey = lockKey
			unlock = u
			break
		}
		u()
		cur = fresh
	}
	if unlock == nil {
		return nil, fmt.Errorf("%w: record lock key kept changing during sync", ErrConflict)
	}
	defer unlock()

	rec := cur
	if s.onSyncLockedHook != nil {
		s.onSyncLockedHook(heldKey, rec.GetString("name"))
	}

	// 定时同步在持稳锁后重新检查 enabled 与退避时间 next_retry_at，避免刚停用或刚进入退避的记录仍被同步。
	if !forceCheckRemote {
		if !rec.GetBool("enabled") {
			dto := s.enrichRecordDTO(rec)
			return &SyncResponse{Changed: false, Record: &dto}, nil
		}
		if nextStr := strings.TrimSpace(rec.GetString("next_retry_at")); nextStr != "" {
			if nextTime, err := time.Parse(time.RFC3339, nextStr); err == nil && s.now().UTC().Before(nextTime) {
				dto := s.enrichRecordDTO(rec)
				return &SyncResponse{Changed: false, Record: &dto}, nil
			}
		}
	}

	provRec, err := s.app.FindRecordById(migrations.CollectionDNSProviders, rec.GetString("provider"))
	if err != nil {
		s.markSyncFailure(ctx, rec, actor, ip, fmt.Errorf("provider not found: %w", err))
		return nil, err
	}
	if !provRec.GetBool("enabled") {
		err := fmt.Errorf("provider %q is disabled", provRec.GetString("name"))
		s.markSyncFailure(ctx, rec, actor, ip, err)
		return nil, err
	}

	srcRec, err := s.app.FindRecordById(migrations.CollectionIPSources, rec.GetString("source"))
	if err != nil {
		s.markSyncFailure(ctx, rec, actor, ip, fmt.Errorf("ip source not found: %w", err))
		return nil, err
	}
	srcCfg := ipsource.Config{
		ID:     srcRec.Id,
		Name:   srcRec.GetString("name"),
		Kind:   srcRec.GetString("kind"),
		Family: srcRec.GetInt("family"),
		Params: json.RawMessage(srcRec.GetString("params")),
	}

	resolvedIP, err := s.ipResolver.Resolve(ctx, srcCfg)
	if err != nil {
		s.markSyncFailure(ctx, rec, actor, ip, err)
		return nil, err
	}

	// 定时同步优化：IP 未变化且上次同步无错误、已有 remote_id 时不写远端也不产生无意义 Plan。
	if !forceCheckRemote &&
		rec.GetString("last_ip") == resolvedIP.String() &&
		rec.GetString("remote_id") != "" &&
		rec.GetString("last_error") == "" {
		dto := s.enrichRecordDTO(rec)
		return &SyncResponse{Changed: false, Record: &dto}, nil
	}

	plan, err := s.Plan(ctx, PlanDesired{
		Source:        "ddns:" + rec.Id,
		ProviderID:    provRec.Id,
		ProviderType:  provRec.GetString("type"),
		Zone:          rec.GetString("zone"),
		Name:          rec.GetString("name"),
		Type:          rec.GetString("type"),
		Value:         resolvedIP.String(),
		TTL:           rec.GetInt("ttl"),
		Proxied:       rec.GetBool("proxied"),
		KnownRemoteID: rec.GetString("remote_id"),
	})
	if err != nil {
		s.markSyncFailure(ctx, rec, actor, ip, err)
		return nil, err
	}

	isNoop := len(plan.Changes) == 0 || (len(plan.Changes) == 1 && plan.Changes[0].Op == reconcile.OpNoop)
	if isNoop {
		remoteID := rec.GetString("remote_id")
		if len(plan.Changes) == 1 {
			if st, decErr := decodeChangeState(plan.Changes[0].Before); decErr == nil && st.RemoteID != "" {
				remoteID = st.RemoteID
			}
		}
		nowStr := s.now().UTC().Format(time.RFC3339)
		rec.Set("last_ip", resolvedIP.String())
		rec.Set("last_sync", nowStr)
		rec.Set("last_error", "")
		rec.Set("fail_count", 0)
		rec.Set("next_retry_at", "")
		if remoteID != "" {
			rec.Set("remote_id", remoteID)
		}
		_ = s.app.Save(rec)
		dto := s.enrichRecordDTO(rec)
		return &SyncResponse{Changed: false, Record: &dto}, nil
	}

	res, execErr := s.reconciler.Execute(ctx, actor, plan)
	if execErr != nil || !res.Success {
		if execErr == nil && res != nil {
			execErr = res.Err
		}
		s.markSyncFailure(ctx, rec, actor, ip, execErr)
		return nil, execErr
	}

	remoteID := s.takeAppliedRemoteID(provRec.Id, rec.GetString("zone"), rec.GetString("name"), rec.GetString("type"))
	if remoteID == "" {
		remoteID = rec.GetString("remote_id")
	}

	nowStr := s.now().UTC().Format(time.RFC3339)
	rec.Set("last_ip", resolvedIP.String())
	rec.Set("last_sync", nowStr)
	rec.Set("last_error", "")
	rec.Set("fail_count", 0)
	rec.Set("next_retry_at", "")
	if remoteID != "" {
		rec.Set("remote_id", remoteID)
	}
	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("save synced ddns record: %w", err)
	}

	dto := s.enrichRecordDTO(rec)
	resp := &SyncResponse{
		Changed: true,
		Record:  &dto,
		Result:  res,
	}
	if dto.VerifyNS {
		ok, warn := s.VerifyAuthoritativeNS(ctx, dto.Zone, dto.Name, dto.Type, resolvedIP.String())
		resp.NSVerified = &ok
		if warn != "" {
			resp.Warnings = append(resp.Warnings, warn)
		}
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "ddns.sync",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":        dto.Name,
			"type":        dto.Type,
			"ip":          resolvedIP.String(),
			"warnings":    resp.Warnings,
			"ns_verified": resp.NSVerified,
		},
		IP: ip,
	})
	return resp, nil
}

func (s *Service) markSyncFailure(ctx context.Context, rec *core.Record, actor, ip string, syncErr error) {
	failCount := rec.GetInt("fail_count") + 1
	backoff := computeBackoff(failCount)
	nextRetry := s.now().UTC().Add(backoff).Format(time.RFC3339)

	rec.Set("fail_count", failCount)
	rec.Set("last_error", syncErr.Error())
	rec.Set("next_retry_at", nextRetry)
	_ = s.app.Save(rec)

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "ddns.sync",
		Target: rec.Id,
		Result: audit.ResultError,
		Detail: map[string]any{
			"name":          rec.GetString("name"),
			"type":          rec.GetString("type"),
			"fail_count":    failCount,
			"next_retry_at": nextRetry,
			"error":         syncErr.Error(),
		},
		IP: ip,
	})
}

// ComputeBackoff 计算指数退避时长（1m, 2m, 4m, 8m, 16m, 32m, 上限 1h）。
func computeBackoff(failCount int) time.Duration {
	if failCount <= 1 {
		return MinBackoff
	}
	shift := failCount - 1
	if shift > 10 {
		return MaxBackoff
	}
	d := MinBackoff << shift
	if d > MaxBackoff || d <= 0 {
		return MaxBackoff
	}
	return d
}

// Start 启动 DDNS 定时巡检循环（默认每 5 分钟）；重复调用幂等。
func (s *Service) Start(ctx context.Context) {
	s.schedMu.Lock()
	defer s.schedMu.Unlock()
	if s.schedCancel != nil {
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.schedCancel = cancel
	s.schedDone = done

	go func() {
		defer close(done)
		ticker := time.NewTicker(s.syncInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				if err := s.RunScheduledSync(runCtx); err != nil && !errors.Is(err, context.Canceled) {
					s.logger.Warn("ddns scheduled sync pass error", "error", err)
				}
			}
		}
	}()
}

// Stop 优雅停止 DDNS 定时巡检循环。
func (s *Service) Stop() {
	s.schedMu.Lock()
	cancel := s.schedCancel
	done := s.schedDone
	s.schedCancel = nil
	s.schedDone = nil
	s.schedMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// -----------------------------------------------------------------------------
// 内部辅助函数
// -----------------------------------------------------------------------------

func (s *Service) persistAfterApply(pending *PendingPlan) (*RecordDTO, string, error) {
	if s.localPersistHook != nil {
		if err := s.localPersistHook(pending.Action); err != nil {
			return nil, "", err
		}
	}

	nowStr := s.now().UTC().Format(time.RFC3339)
	switch pending.Action {
	case PlanActionDelete:
		rec, err := s.app.FindRecordById(migrations.CollectionDNSRecords, pending.RecordID)
		if err != nil {
			return nil, pending.RecordID, nil
		}
		if err := s.app.Delete(rec); err != nil {
			return nil, "", err
		}
		return nil, pending.RecordID, nil

	case PlanActionCreate:
		col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDNSRecords)
		if err != nil {
			return nil, "", err
		}
		rec := core.NewRecord(col)
		s.applyDraftToRecord(rec, pending.Draft)
		rec.Set("owned_by", "") // M1 恒为空，表示手动管理
		rec.Set("last_ip", pending.DesiredIP)
		rec.Set("last_sync", nowStr)
		rec.Set("last_error", "")
		rec.Set("fail_count", 0)
		rec.Set("next_retry_at", "")
		remoteID := s.takeAppliedRemoteID(pending.Draft.Provider, pending.Draft.Zone, pending.Draft.Name, pending.Draft.Type)
		if remoteID == "" && pending.ExpectedRemote != nil {
			remoteID = pending.ExpectedRemote.ID
		}
		rec.Set("remote_id", remoteID)
		if err := s.app.Save(rec); err != nil {
			return nil, "", err
		}
		dto := s.enrichRecordDTO(rec)
		return &dto, "", nil

	case PlanActionUpdate, PlanActionSync:
		rec, err := s.app.FindRecordById(migrations.CollectionDNSRecords, pending.RecordID)
		if err != nil {
			return nil, "", err
		}
		if pending.Action == PlanActionUpdate {
			s.applyDraftToRecord(rec, pending.Draft)
		}
		rec.Set("last_ip", pending.DesiredIP)
		rec.Set("last_sync", nowStr)
		rec.Set("last_error", "")
		rec.Set("fail_count", 0)
		rec.Set("next_retry_at", "")
		remoteID := s.takeAppliedRemoteID(pending.Draft.Provider, pending.Draft.Zone, pending.Draft.Name, pending.Draft.Type)
		if remoteID != "" {
			rec.Set("remote_id", remoteID)
		} else if pending.ExpectedRemote != nil && pending.ExpectedRemote.ID != "" {
			rec.Set("remote_id", pending.ExpectedRemote.ID)
		}
		if err := s.app.Save(rec); err != nil {
			return nil, "", err
		}
		dto := s.enrichRecordDTO(rec)
		return &dto, "", nil
	default:
		return nil, "", fmt.Errorf("unknown plan action %q", pending.Action)
	}
}

func (s *Service) applyDraftToRecord(rec *core.Record, draft RecordDraft) {
	rec.Set("provider", draft.Provider)
	rec.Set("zone", draft.Zone)
	rec.Set("name", draft.Name)
	rec.Set("type", draft.Type)
	rec.Set("source", draft.Source)
	rec.Set("ttl", draft.TTL)
	rec.Set("proxied", draft.Proxied)
	enabled := true
	if draft.Enabled != nil {
		enabled = *draft.Enabled
	}
	rec.Set("enabled", enabled)
	rec.Set("verify_ns", draft.VerifyNS)
}

func (s *Service) validateRecordDraft(in RecordDraft, excludeRecordID string) (RecordDraft, *core.Record, ipsource.Config, error) {
	provID := strings.TrimSpace(in.Provider)
	srcID := strings.TrimSpace(in.Source)
	if provID == "" || srcID == "" {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: provider and source are required", ErrInvalidInput)
	}

	provRec, err := s.app.FindRecordById(migrations.CollectionDNSProviders, provID)
	if err != nil {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: dns provider %q not found", ErrInvalidInput, provID)
	}
	provType := provRec.GetString("type")
	if !s.registry.IsSupported(provType) {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: provider type %q is not enabled", ErrInvalidInput, provType)
	}

	srcRec, err := s.app.FindRecordById(migrations.CollectionIPSources, srcID)
	if err != nil {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: ip source %q not found", ErrInvalidInput, srcID)
	}
	// M3d A2：手动 DDNS 记录不得引用其他模块托管的 owned ip_source。
	if owner := strings.TrimSpace(srcRec.GetString("owned_by")); owner != "" {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: ip source %q is managed by %q and cannot be referenced by manual DDNS records", ErrOwnedByReadOnly, srcRec.GetString("name"), owner)
	}

	recType := strings.ToUpper(strings.TrimSpace(in.Type))
	if recType != "A" && recType != "AAAA" {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: record type must be A or AAAA", ErrInvalidInput)
	}
	wantFamily := netx.FamilyV4
	if recType == "AAAA" {
		wantFamily = netx.FamilyV6
	}
	if srcRec.GetInt("family") != wantFamily {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: record type %s requires an IPv%d source, got IPv%d", ErrInvalidInput, recType, wantFamily, srcRec.GetInt("family"))
	}

	normZone, fqdn, _, err := provider.NormalizeZoneAndName(in.Zone, in.Name)
	if err != nil {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	ttl := in.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl < 1 || ttl > 86400 {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: ttl must be between 1 and 86400", ErrInvalidInput)
	}

	proxied := in.Proxied && provType == provider.TypeCloudflare

	// 校验 (provider, zone, name, type) 唯一性
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDNSRecords)
	if err != nil {
		return RecordDraft{}, nil, ipsource.Config{}, err
	}
	var dup []*core.Record
	q := s.app.RecordQuery(col).Where(dbx.HashExp{
		"provider": provID,
		"zone":     normZone,
		"name":     fqdn,
		"type":     recType,
	})
	if excludeRecordID != "" {
		q = q.AndWhere(dbx.Not(dbx.HashExp{"id": excludeRecordID}))
	}
	if err := q.Limit(1).All(&dup); err != nil {
		return RecordDraft{}, nil, ipsource.Config{}, err
	}
	if len(dup) > 0 {
		return RecordDraft{}, nil, ipsource.Config{}, fmt.Errorf("%w: record (%s, %s, %s) already exists for this provider", ErrConflict, normZone, fqdn, recType)
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	out := RecordDraft{
		Provider: provID,
		Zone:     normZone,
		Name:     fqdn,
		Type:     recType,
		Source:   srcID,
		TTL:      ttl,
		Proxied:  proxied,
		Enabled:  &enabled,
		VerifyNS: in.VerifyNS,
	}
	srcCfg := ipsource.Config{
		ID:     srcRec.Id,
		Name:   srcRec.GetString("name"),
		Kind:   srcRec.GetString("kind"),
		Family: srcRec.GetInt("family"),
		Params: json.RawMessage(srcRec.GetString("params")),
	}
	return out, provRec, srcCfg, nil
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
	provRec, err := s.app.FindRecordById(migrations.CollectionDNSProviders, providerID)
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

func (s *Service) findReferencingRecords(field, targetID string) ([]RefRecord, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDNSRecords)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{field: targetID}).All(&recs); err != nil {
		return nil, err
	}
	out := make([]RefRecord, 0, len(recs))
	for _, r := range recs {
		out = append(out, RefRecord{
			ID:   r.Id,
			Zone: r.GetString("zone"),
			Name: r.GetString("name"),
			Type: r.GetString("type"),
		})
	}
	return out, nil
}

func (s *Service) nameExists(col *core.Collection, name, excludeID string) (bool, error) {
	var existing []*core.Record
	q := s.app.RecordQuery(col).Where(dbx.HashExp{"name": name})
	if excludeID != "" {
		q = q.AndWhere(dbx.Not(dbx.HashExp{"id": excludeID}))
	}
	if err := q.Limit(1).All(&existing); err != nil {
		return false, err
	}
	return len(existing) > 0, nil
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

func (s *Service) enrichRecordDTO(r *core.Record) RecordDTO {
	dto := RecordDTO{
		ID:          r.Id,
		Provider:    r.GetString("provider"),
		Zone:        r.GetString("zone"),
		Name:        r.GetString("name"),
		Type:        r.GetString("type"),
		Source:      r.GetString("source"),
		TTL:         r.GetInt("ttl"),
		Proxied:     r.GetBool("proxied"),
		OwnedBy:     r.GetString("owned_by"),
		Enabled:     r.GetBool("enabled"),
		VerifyNS:    r.GetBool("verify_ns"),
		LastIP:      r.GetString("last_ip"),
		LastSync:    r.GetString("last_sync"),
		LastError:   r.GetString("last_error"),
		RemoteID:    r.GetString("remote_id"),
		NextRetryAt: r.GetString("next_retry_at"),
		FailCount:   r.GetInt("fail_count"),
		Created:     r.GetString("created"),
		Updated:     r.GetString("updated"),
	}
	if prov, err := s.app.FindRecordById(migrations.CollectionDNSProviders, dto.Provider); err == nil {
		dto.ProviderName = prov.GetString("name")
		dto.ProviderType = prov.GetString("type")
	}
	if src, err := s.app.FindRecordById(migrations.CollectionIPSources, dto.Source); err == nil {
		dto.SourceName = src.GetString("name")
		dto.SourceKind = src.GetString("kind")
	}
	return dto
}

func (s *Service) recordAudit(ctx context.Context, ev audit.Event) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(ctx, ev); err != nil {
		s.logger.Warn("failed to record ddns audit event", "action", ev.Action, "error", err)
	}
}

func (s *Service) lockKeys(keys []string) func() {
	sorted := uniqueSortedStrings(keys...)
	mus := make([]*sync.Mutex, 0, len(sorted))

	s.locksMu.Lock()
	for _, k := range sorted {
		m, ok := s.recordLocks[k]
		if !ok {
			m = &sync.Mutex{}
			s.recordLocks[k] = m
		}
		mus = append(mus, m)
	}
	s.locksMu.Unlock()

	for _, m := range mus {
		m.Lock()
	}
	return func() {
		for i := len(mus) - 1; i >= 0; i-- {
			mus[i].Unlock()
		}
	}
}

func (s *Service) rememberAppliedRemoteID(providerID, zone, name, recType, remoteID string) {
	if remoteID == "" {
		return
	}
	key := recordLockKey(providerID, zone, name, recType)
	s.remoteIDMu.Lock()
	s.appliedRemoteIDs[key] = remoteID
	s.remoteIDMu.Unlock()
}

func (s *Service) takeAppliedRemoteID(providerID, zone, name, recType string) string {
	key := recordLockKey(providerID, zone, name, recType)
	s.remoteIDMu.Lock()
	id := s.appliedRemoteIDs[key]
	delete(s.appliedRemoteIDs, key)
	s.remoteIDMu.Unlock()
	return id
}

func recordLockKey(providerID, zone, name, recType string) string {
	return strings.ToLower(providerID + "|" + zone + "|" + name + "|" + recType)
}

func recordLocalFingerprint(rec *core.Record) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s|%d|%t|%t|%t|%s",
		rec.GetString("provider"),
		rec.GetString("zone"),
		rec.GetString("name"),
		rec.GetString("type"),
		rec.GetString("source"),
		rec.GetInt("ttl"),
		rec.GetBool("proxied"),
		rec.GetBool("enabled"),
		rec.GetBool("verify_ns"),
		rec.GetString("remote_id"),
	)
}

func uniqueSortedStrings(xs ...string) []string {
	seen := make(map[string]struct{}, len(xs))
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if x == "" {
			continue
		}
		if _, ok := seen[x]; !ok {
			seen[x] = struct{}{}
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

func pendingToPreview(p *PendingPlan) *PlanPreview {
	var draftCopy *RecordDraft
	if p.Action != PlanActionDelete {
		d := p.Draft
		draftCopy = &d
	}
	return &PlanPreview{
		PlanID:            p.ID,
		Action:            p.Action,
		RecordID:          p.RecordID,
		ExpiresAt:         p.ExpiresAt,
		DesiredIP:         p.DesiredIP,
		DeleteRemote:      p.DeleteRemote,
		OverwriteExisting: p.OverwriteExisting,
		ExistingRemote:    p.ExpectedRemote,
		Plan:              p.Plan,
		Draft:             draftCopy,
	}
}
