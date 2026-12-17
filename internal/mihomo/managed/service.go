package managed

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	defaultPlanTTL    = 10 * time.Minute
	maxPlanEntries    = 128
	maxPlanTotalBytes = 32 << 20 // 32 MiB

	payloadKeyPendingPlan = "pending_plan"
	payloadKeyProxyFull   = "proxy_full"
	payloadKeyActor       = "actor"
)

// SecretStore 定义托管块模块依赖的最小密钥库接口。
type SecretStore interface {
	Resolve(ctx context.Context, id string) (string, error)
}

// ServiceConfig 配置 mihomo 托管块服务。
type ServiceConfig struct {
	App        core.App
	NetMgr     *netx.Manager
	Secrets    SecretStore
	Snapshots  snapshot.Store
	Audit      audit.Recorder
	Reconciler *reconcile.Executor
	Logger     *slog.Logger
	PlanTTL    time.Duration
	Now        func() time.Time
	// RedactKey 为安装级脱敏 HMAC 密钥（由组合根从 MasterKey 派生后注入，未注入时由 core/redact 回退进程随机密钥）。
	RedactKey []byte
	// ProxyState 为必需依赖：可在构造时传入，或在组合根装配完 proxy 服务后通过 SetProxyStateBridge 注入；缺失时校验返回 ErrDependencyMissing。
	ProxyState ProxyStateBridge
}

func payloadActor(payload map[string]any) string {
	if payload != nil {
		if v, ok := payload[payloadKeyActor].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return "system:mihomo_config"
}

type pendingPlan struct {
	id                 string
	instanceID         string
	instanceName       string
	target             string // Change.Target（mihomo:<name>:config，仅用于展示与审计）
	snapshotTarget     string // 快照归属键（mihomo_config:<instance_id>）
	configPath         string // 生成或执行该计划时对应的实例 config_path 基线
	reloadPath         string // 生成或执行该计划时对应的实例 reload_path 基线
	mode               string // apply | rollback
	rollbackSnapshotID string
	beforeSHA256       string
	afterSHA256        string
	newBytes           []byte // 仅驻留内存，绝不序列化到 JSON / DB / Audit
	expectedDirectVals []string
	snapNote           string
	plan               *reconcile.Plan
	preview            *PlanPreviewResponse
}

type writtenState struct {
	instanceID       string
	configPath       string
	reloadPath       string
	controllerURL    string
	secretID         string
	origMode         os.FileMode
	origUID          int
	origGID          int
	hasOrigOwner     bool
	writtenHash      string
	backupSnapshotID string
	wroteFile        bool
	beforeSelectors  map[string]string
}

// Service 管理 mihomo 配置文件托管条目、漂移检测、Plan/Apply 与加密快照回滚。
type Service struct {
	app        core.App
	secrets    SecretStore
	snapshots  snapshot.Store
	audit      audit.Recorder
	reconciler *reconcile.Executor
	client     *ConfigClient
	logger     *slog.Logger
	planTTL    time.Duration
	now        func() time.Time

	locksMu       sync.Mutex
	instanceLocks map[string]*sync.Mutex

	plans *planstore.Store[*pendingPlan]

	writesMu          sync.Mutex
	activeWrites      map[string]*writtenState
	activeProxyWrites map[string]*proxyWrittenState

	fs        FileSystem
	redactKey []byte

	bridgeMu    sync.RWMutex
	proxyBridge FullModeProxyBridge
	proxyState  ProxyStateBridge

	// 测试钩子：允许在写入后/回滚前确定性注入外部文件改动等故障场景。
	beforeRevertHook func(configPath string)
}

// NewService 创建 mihomo 托管块服务并在 Reconciler 中注册 "mihomo_config" 模块。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.App == nil {
		return nil, errors.New("mihomo managed service requires app")
	}
	if cfg.Reconciler == nil {
		return nil, errors.New("mihomo managed service requires reconciler")
	}
	if cfg.Snapshots == nil {
		return nil, errors.New("mihomo managed service requires snapshot store")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	planTTL := cfg.PlanTTL
	if planTTL <= 0 {
		planTTL = defaultPlanTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	cfgClient := newConfigClient(cfg.NetMgr)
	if len(cfg.RedactKey) > 0 {
		cfgClient.setRedactKey(cfg.RedactKey)
	}
	svc := &Service{
		app:           cfg.App,
		secrets:       cfg.Secrets,
		snapshots:     cfg.Snapshots,
		audit:         cfg.Audit,
		reconciler:    cfg.Reconciler,
		client:        cfgClient,
		logger:        logger,
		planTTL:       planTTL,
		now:           nowFn,
		fs:            osFileSystem{},
		redactKey:     append([]byte(nil), cfg.RedactKey...),
		proxyState:    cfg.ProxyState,
		instanceLocks: make(map[string]*sync.Mutex),
		plans: planstore.New(planstore.Config[*pendingPlan]{
			TTL:           planTTL,
			MaxEntries:    maxPlanEntries,
			MaxTotalBytes: maxPlanTotalBytes,
			SizeFunc: func(p *pendingPlan) int64 {
				if p == nil {
					return 0
				}
				return int64(len(p.newBytes))
			},
			Now: nowFn,
		}),
		activeWrites:      make(map[string]*writtenState),
		activeProxyWrites: make(map[string]*proxyWrittenState),
	}
	if err := cfg.Reconciler.Register(svc); err != nil {
		return nil, fmt.Errorf("register %s module in reconciler: %w", ModuleName, err)
	}
	return svc, nil
}

// SetBeforeRevertHook 仅供测试在 RevertChange 读取文件前模拟外部篡改。
func (s *Service) SetBeforeRevertHook(fn func(configPath string)) {
	s.beforeRevertHook = fn
}

// Name 实现 reconcile.Module。
func (s *Service) Name() string {
	return ModuleName
}

// Plan 实现 reconcile.Module：接受实例 ID（string）并返回对应实例的托管变更 Plan。
func (s *Service) Plan(ctx context.Context, desired any) (*reconcile.Plan, error) {
	instID, ok := desired.(string)
	if !ok || strings.TrimSpace(instID) == "" {
		return nil, fmt.Errorf("%w: mihomo_config Plan expects instance ID string", ErrInvalidInput)
	}
	pending, err := s.buildApplyPlan(ctx, strings.TrimSpace(instID))
	if err != nil {
		return nil, err
	}
	s.storePendingPlan(pending)
	return pending.plan, nil
}

// -----------------------------------------------------------------------------
// 托管条目 CRUD
// -----------------------------------------------------------------------------

// ListEntries 列出指定 mihomo 实例的全部声明式托管条目。
func (s *Service) ListEntries(_ context.Context, instanceID string) ([]Entry, error) {
	if _, err := s.findInstanceRecord(instanceID); err != nil {
		return nil, err
	}
	return s.listEntriesByInstance(instanceID)
}

// CreateEntry 在指定 mihomo 实例下新建一条手动托管条目（owned_by 为空）。
func (s *Service) CreateEntry(ctx context.Context, actor, ip, instanceID string, in EntryInput) (*Entry, error) {
	inst, err := s.findInstanceRecord(instanceID)
	if err != nil {
		return nil, err
	}
	kind, normVal, err := ValidateAndNormalizeEntry(in.Kind, in.Value)
	if err != nil {
		return nil, err
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoManagedEntries)
	if err != nil {
		return nil, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	rec := core.NewRecord(col)
	rec.Set("instance", inst.Id)
	rec.Set("kind", kind)
	rec.Set("value", normVal)
	rec.Set("owned_by", "")
	rec.Set("note", strings.TrimSpace(in.Note))
	rec.Set("enabled", enabled)

	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: managed entry (%s, %s) already exists for this instance", ErrConflict, kind, normVal)
		}
		return nil, fmt.Errorf("create managed entry: %w", err)
	}

	dto := recordToEntry(rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "mihomo.managed.entry.create",
		Target: targetForInstance(inst.GetString("name")),
		Result: audit.ResultOK,
		Detail: map[string]any{
			"entry_id": dto.ID,
			"kind":     dto.Kind,
			"value":    dto.Value,
			"enabled":  dto.Enabled,
		},
		IP: ip,
	})
	return &dto, nil
}

// UpdateEntry 修改一条手动托管条目；若 owned_by 非空则拒绝修改（外部模块只读）。
func (s *Service) UpdateEntry(ctx context.Context, actor, ip, instanceID, entryID string, in EntryInput) (*Entry, error) {
	inst, err := s.findInstanceRecord(instanceID)
	if err != nil {
		return nil, err
	}
	rec, err := s.findEntryRecord(inst.Id, entryID)
	if err != nil {
		return nil, err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return nil, fmt.Errorf("%w: entry is owned by %q and is read-only", ErrConflict, owner)
	}

	rawKind := in.Kind
	if strings.TrimSpace(rawKind) == "" {
		rawKind = rec.GetString("kind")
	}
	rawVal := in.Value
	if strings.TrimSpace(rawVal) == "" {
		rawVal = rec.GetString("value")
	}
	kind, normVal, err := ValidateAndNormalizeEntry(rawKind, rawVal)
	if err != nil {
		return nil, err
	}

	rec.Set("kind", kind)
	rec.Set("value", normVal)
	rec.Set("note", strings.TrimSpace(in.Note))
	if in.Enabled != nil {
		rec.Set("enabled", *in.Enabled)
	}
	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: managed entry (%s, %s) already exists for this instance", ErrConflict, kind, normVal)
		}
		return nil, fmt.Errorf("update managed entry: %w", err)
	}

	dto := recordToEntry(rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "mihomo.managed.entry.update",
		Target: targetForInstance(inst.GetString("name")),
		Result: audit.ResultOK,
		Detail: map[string]any{
			"entry_id": dto.ID,
			"kind":     dto.Kind,
			"value":    dto.Value,
			"enabled":  dto.Enabled,
		},
		IP: ip,
	})
	return &dto, nil
}

// DeleteEntry 删除一条手动托管条目；若 owned_by 非空则拒绝删除。
func (s *Service) DeleteEntry(ctx context.Context, actor, ip, instanceID, entryID string) error {
	inst, err := s.findInstanceRecord(instanceID)
	if err != nil {
		return err
	}
	rec, err := s.findEntryRecord(inst.Id, entryID)
	if err != nil {
		return err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return fmt.Errorf("%w: entry is owned by %q and cannot be deleted directly", ErrConflict, owner)
	}
	kind := rec.GetString("kind")
	val := rec.GetString("value")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete managed entry: %w", err)
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "mihomo.managed.entry.delete",
		Target: targetForInstance(inst.GetString("name")),
		Result: audit.ResultOK,
		Detail: map[string]any{
			"entry_id": entryID,
			"kind":     kind,
			"value":    val,
		},
		IP: ip,
	})
	return nil
}

// ListSnapshots 列出指定实例的加密快照历史（仅返回时间、操作者、摘要，永不含正文；按实例 ID 归档，M3）。
func (s *Service) ListSnapshots(ctx context.Context, instanceID string) ([]SnapshotSummary, error) {
	inst, err := s.findInstanceRecord(instanceID)
	if err != nil {
		return nil, err
	}
	snapTarget := snapshotTargetForInstance(inst.Id)
	list, err := s.snapshots.List(ctx, snapTarget)
	if err != nil {
		return nil, err
	}
	out := make([]SnapshotSummary, 0, len(list))
	for _, sn := range list {
		if sn.Module != ModuleName {
			continue
		}
		item := SnapshotSummary{
			ID:          sn.ID,
			Target:      sn.Target,
			ContentHash: sn.ContentHash,
			Encrypted:   sn.Encrypted,
			Parent:      sn.Parent,
			CreatedBy:   sn.CreatedBy,
			Note:        sn.Note,
			Created:     sn.Created.UTC().Format(time.RFC3339),
		}
		if sn.AppliedAt != nil {
			item.AppliedAt = sn.AppliedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, item)
	}
	return out, nil
}

// OnAfterDeleteInstance 供 mihomo.Service.RegisterHooks 注册的实例删除后级联清理钩子（M3 / 建议 3）：
// 在实例记录已确认删除后再清理该实例的全部托管条目、该实例归档的加密快照（mihomo_config:<id>）与未执行 Plan，并写入审计日志。
func (s *Service) OnAfterDeleteInstance(ctx context.Context, instanceID string, _ bool) error {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil
	}
	lock := s.instanceLock(id)
	lock.Lock()
	defer lock.Unlock()

	entriesDeleted := 0
	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoManagedEntries); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).Where(dbx.HashExp{"instance": id}).All(&recs); err != nil {
			return fmt.Errorf("list managed entries for deleted instance %s: %w", id, err)
		}
		for _, r := range recs {
			if err := s.app.Delete(r); err != nil {
				return fmt.Errorf("delete managed entry %s: %w", r.Id, err)
			}
			entriesDeleted++
		}
	}

	snapTarget := snapshotTargetForInstance(id)
	snapshotsDeleted, err := s.snapshots.DeleteByTarget(ctx, ModuleName, snapTarget)
	if err != nil {
		return fmt.Errorf("delete snapshots for instance %s: %w", id, err)
	}

	s.plans.DeleteScope(id)

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  audit.SystemActor(ModuleName),
		Action: "mihomo.managed.instance.cleanup",
		Target: snapTarget,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":       id,
			"entries_deleted":   entriesDeleted,
			"snapshots_deleted": snapshotsDeleted,
		},
	})
	return nil
}

// -----------------------------------------------------------------------------
// 内部辅助函数
// -----------------------------------------------------------------------------

func (s *Service) requireManagedInstance(instanceID string) (*core.Record, string, error) {
	inst, err := s.findInstanceRecord(instanceID)
	if err != nil {
		return nil, "", err
	}
	if !inst.GetBool("enabled") {
		return nil, "", fmt.Errorf("%w: mihomo instance %q is disabled", ErrInvalidInput, inst.GetString("name"))
	}
	if !inst.GetBool("manage_config") {
		return nil, "", fmt.Errorf("%w: mihomo instance %q has manage_config disabled", ErrManageConfigDisabled, inst.GetString("name"))
	}
	configPath := strings.TrimSpace(inst.GetString("config_path"))
	if configPath == "" {
		return nil, "", fmt.Errorf("%w: mihomo instance %q has no config_path configured", ErrInvalidInput, inst.GetString("name"))
	}
	info, err := os.Lstat(configPath)
	if err != nil {
		return nil, "", fmt.Errorf("%w: config_path for instance %q is unreadable: %v", ErrInvalidInput, inst.GetString("name"), err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, "", fmt.Errorf("%w: config_path for instance %q must not be a symlink", ErrInvalidInput, inst.GetString("name"))
	}
	if !info.Mode().IsRegular() {
		return nil, "", fmt.Errorf("%w: config_path for instance %q is not a regular file", ErrInvalidInput, inst.GetString("name"))
	}
	return inst, configPath, nil
}

func (s *Service) resolveInstanceSecret(ctx context.Context, secretID string) (string, error) {
	if secretID == "" {
		return "", nil
	}
	if s.secrets == nil {
		return "", errors.New("secret store unavailable")
	}
	plain, err := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), secretID)
	if err != nil {
		return "", fmt.Errorf("resolve mihomo secret: %w", err)
	}
	return plain, nil
}

func (s *Service) findInstanceRecord(instanceID string) (*core.Record, error) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionMihomoInstances, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) findEntryRecord(instanceID, entryID string) (*core.Record, error) {
	rec, err := s.app.FindRecordById(collections.CollectionMihomoManagedEntries, strings.TrimSpace(entryID))
	if err != nil || rec.GetString("instance") != instanceID {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) listEntriesByInstance(instanceID string) ([]Entry, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoManagedEntries)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": instanceID}).
		OrderBy("kind ASC", "value ASC").
		All(&recs); err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(recs))
	for _, r := range recs {
		out = append(out, recordToEntry(r))
	}
	return out, nil
}

func (s *Service) latestSnapshotID(ctx context.Context, target string) string {
	list, err := s.snapshots.List(ctx, target)
	if err != nil || len(list) == 0 {
		return ""
	}
	return list[0].ID
}

func (s *Service) instanceLock(instanceID string) *sync.Mutex {
	s.locksMu.Lock()
	defer s.locksMu.Unlock()
	if l, ok := s.instanceLocks[instanceID]; ok {
		return l
	}
	l := &sync.Mutex{}
	s.instanceLocks[instanceID] = l
	return l
}

func (s *Service) storePendingPlan(p *pendingPlan) {
	s.plans.Put(p.id, p.instanceID, "", p)
}

func (s *Service) consumePendingPlan(instanceID, planID string) (*pendingPlan, error) {
	wantInst := strings.TrimSpace(instanceID)
	p, err := s.plans.ConsumeIf(planID, "", func(p *pendingPlan) error {
		if p == nil || p.instanceID != wantInst {
			return ErrPlanExpired
		}
		return nil
	})
	if err != nil {
		return nil, ErrPlanExpired
	}
	return p, nil
}

func (s *Service) setWrittenState(key string, st *writtenState) {
	s.writesMu.Lock()
	s.activeWrites[key] = st
	s.writesMu.Unlock()
}

func (s *Service) popWrittenState(key string) *writtenState {
	s.writesMu.Lock()
	defer s.writesMu.Unlock()
	st := s.activeWrites[key]
	delete(s.activeWrites, key)
	return st
}

func writeStateKey(target, beforeHash, afterHash string) string {
	return target + "|" + beforeHash + "|" + afterHash
}

func targetForInstance(instanceName string) string {
	return "mihomo:" + strings.TrimSpace(instanceName) + ":config"
}

func snapshotTargetForInstance(instanceID string) string {
	return ModuleName + ":" + strings.TrimSpace(instanceID)
}

func recordToEntry(r *core.Record) Entry {
	return Entry{
		ID:       r.Id,
		Instance: r.GetString("instance"),
		Kind:     r.GetString("kind"),
		Value:    r.GetString("value"),
		OwnedBy:  r.GetString("owned_by"),
		Note:     r.GetString("note"),
		Enabled:  r.GetBool("enabled"),
		Created:  r.GetString("created"),
		Updated:  r.GetString("updated"),
	}
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func mapString(v any, key string) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	s, _ := m[key].(string)
	return s
}
