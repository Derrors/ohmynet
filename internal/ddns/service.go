package ddns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns/ipsource"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"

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

	schedRunner schedule.Runner

	refCheckersMu              sync.RWMutex
	providerRefCheckers        []ProviderRefChecker
	unnamedProviderRefCheckers int
	providerRefCheckerCounts   map[string]int
	ipSourceRefCheckers        []ProviderRefChecker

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

// RegisterProviderRefChecker 注册匿名 DNS 服务商引用检查器（仅供单元测试使用；生产组合根须使用 RegisterNamedProviderRefChecker）。
func (s *Service) RegisterProviderRefChecker(fn ProviderRefChecker) {
	if fn == nil {
		return
	}
	s.refCheckersMu.Lock()
	s.providerRefCheckers = append(s.providerRefCheckers, fn)
	s.unnamedProviderRefCheckers++
	s.refCheckersMu.Unlock()
}

// RegisterNamedProviderRefChecker 按模块名注册删除 DNS 服务商前的跨模块引用检查器，
// 拒绝空模块名或空回调，供组合根核对全部必需模块均已具名注册且无遗漏、多余或重复。
func (s *Service) RegisterNamedProviderRefChecker(module string, fn ProviderRefChecker) error {
	mod := strings.TrimSpace(module)
	if mod == "" {
		return fmt.Errorf("%w: ProviderRefChecker module name must not be empty", ErrInvalidInput)
	}
	if fn == nil {
		return fmt.Errorf("%w: nil ProviderRefChecker for module %q", ErrDependencyMissing, mod)
	}
	s.refCheckersMu.Lock()
	s.providerRefCheckers = append(s.providerRefCheckers, fn)
	if s.providerRefCheckerCounts == nil {
		s.providerRefCheckerCounts = make(map[string]int)
	}
	s.providerRefCheckerCounts[mod]++
	s.refCheckersMu.Unlock()
	return nil
}

// RegisterIPSourceRefChecker 注册删除 IP 来源前的跨模块引用检查器。
func (s *Service) RegisterIPSourceRefChecker(fn ProviderRefChecker) {
	if fn == nil {
		return
	}
	s.refCheckersMu.Lock()
	s.ipSourceRefCheckers = append(s.ipSourceRefCheckers, fn)
	s.refCheckersMu.Unlock()
}

// ValidateIPSourceRefChecker 校验删除 IP 来源所需的跨模块引用检查器已注册。
func (s *Service) ValidateIPSourceRefChecker() error {
	if s == nil {
		return nil
	}
	s.refCheckersMu.RLock()
	ipCount := len(s.ipSourceRefCheckers)
	s.refCheckersMu.RUnlock()
	if ipCount == 0 {
		return fmt.Errorf("%w: IPSourceRefChecker", ErrDependencyMissing)
	}
	return nil
}

// ValidateRequiredDeps 校验删除 DNS 服务商与 IP 来源所需的跨模块引用检查器均已注册且无同名重复。
func (s *Service) ValidateRequiredDeps() error {
	if s == nil {
		return nil
	}
	s.refCheckersMu.RLock()
	provCount := len(s.providerRefCheckers)
	var dupes []string
	for mod, n := range s.providerRefCheckerCounts {
		if n > 1 {
			dupes = append(dupes, fmt.Sprintf("%s(%d)", mod, n))
		}
	}
	s.refCheckersMu.RUnlock()
	var errs []error
	if provCount == 0 {
		errs = append(errs, fmt.Errorf("%w: ProviderRefChecker", ErrDependencyMissing))
	}
	if len(dupes) > 0 {
		sort.Strings(dupes)
		errs = append(errs, fmt.Errorf("%w: duplicate ProviderRefChecker for module(s): %s", ErrDependencyMissing, strings.Join(dupes, ", ")))
	}
	if err := s.ValidateIPSourceRefChecker(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// ValidateNamedProviderRefCheckers 校验给定非空必需模块全集与已注册模块集合严格双向相等、无未命名注册项且无同名重复。
func (s *Service) ValidateNamedProviderRefCheckers(requiredModules ...string) error {
	if s == nil {
		return nil
	}
	s.refCheckersMu.RLock()
	provCount := len(s.providerRefCheckers)
	unnamed := s.unnamedProviderRefCheckers
	counts := make(map[string]int, len(s.providerRefCheckerCounts))
	for mod, n := range s.providerRefCheckerCounts {
		counts[mod] = n
	}
	s.refCheckersMu.RUnlock()

	var errs []error
	reqSet := make(map[string]bool, len(requiredModules))
	for _, raw := range requiredModules {
		mod := strings.TrimSpace(raw)
		if mod == "" {
			errs = append(errs, fmt.Errorf("%w: empty required ProviderRefChecker module name", ErrDependencyMissing))
			continue
		}
		if reqSet[mod] {
			errs = append(errs, fmt.Errorf("%w: duplicate required ProviderRefChecker module %q", ErrDependencyMissing, mod))
			continue
		}
		reqSet[mod] = true
	}
	if len(reqSet) == 0 {
		errs = append(errs, fmt.Errorf("%w: required ProviderRefChecker modules must not be empty", ErrDependencyMissing))
	}
	if provCount == 0 {
		errs = append(errs, fmt.Errorf("%w: ProviderRefChecker", ErrDependencyMissing))
	}
	if unnamed > 0 {
		errs = append(errs, fmt.Errorf("%w: unnamed ProviderRefChecker registration(s) (%d) not allowed", ErrDependencyMissing, unnamed))
	}

	var missing []string
	var unexpected []string
	var dupes []string
	for mod := range reqSet {
		n := counts[mod]
		if n == 0 {
			missing = append(missing, mod)
		} else if n > 1 {
			dupes = append(dupes, fmt.Sprintf("%s(%d)", mod, n))
		}
	}
	for mod, n := range counts {
		if !reqSet[mod] {
			unexpected = append(unexpected, mod)
			if n > 1 {
				dupes = append(dupes, fmt.Sprintf("%s(%d)", mod, n))
			}
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		errs = append(errs, fmt.Errorf("%w: missing ProviderRefChecker for module(s): %s", ErrDependencyMissing, strings.Join(missing, ", ")))
	}
	if len(unexpected) > 0 {
		sort.Strings(unexpected)
		errs = append(errs, fmt.Errorf("%w: unexpected ProviderRefChecker for module(s): %s", ErrDependencyMissing, strings.Join(unexpected, ", ")))
	}
	if len(dupes) > 0 {
		sort.Strings(dupes)
		errs = append(errs, fmt.Errorf("%w: duplicate ProviderRefChecker for module(s): %s", ErrDependencyMissing, strings.Join(dupes, ", ")))
	}
	return errors.Join(errs...)
}

// FindSecretReferences 返回引用指定密钥 ID 的 DNS 服务商列表（供 secret.Service 删除前检查，S13）。
func (s *Service) FindSecretReferences(_ context.Context, secretID string) ([]string, error) {
	secretID = strings.TrimSpace(secretID)
	if secretID == "" || s.app == nil {
		return nil, nil
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDNSProviders)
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

func (s *Service) findReferencingRecords(field, targetID string) ([]RefRecord, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionDNSRecords)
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
