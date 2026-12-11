package managed

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	defaultPlanTTL = 10 * time.Minute
	maxPlanEntries = 128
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
}

type actorCtxKey struct{}

func withActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorCtxKey{}, actor)
}

func actorFromCtx(ctx context.Context) string {
	if ctx == nil {
		return "system:mihomo_config"
	}
	if v, ok := ctx.Value(actorCtxKey{}).(string); ok && v != "" {
		return v
	}
	return "system:mihomo_config"
}

type pendingPlan struct {
	id                 string
	instanceID         string
	instanceName       string
	target             string // Change.Target（mihomo:<name>:config，仅用于展示与审计）
	snapshotTarget     string // 快照归属键（mihomo_config:<instance_id>，M3）
	mode               string // apply | rollback
	rollbackSnapshotID string
	beforeSHA256       string
	afterSHA256        string
	newBytes           []byte // 仅驻留内存，绝不序列化到 JSON / DB / Audit
	expectedDirectVals []string
	snapNote           string
	plan               *reconcile.Plan
	preview            *PlanPreviewResponse
	expiresAt          time.Time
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

type planExecCtxKey struct{}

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

	plansMu sync.Mutex
	plans   map[string]*pendingPlan

	writesMu          sync.Mutex
	activeWrites      map[string]*writtenState
	activeProxyWrites map[string]*proxyWrittenState

	fs FileSystem

	bridgeMu    sync.RWMutex
	proxyBridge FullModeProxyBridge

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
		app:               cfg.App,
		secrets:           cfg.Secrets,
		snapshots:         cfg.Snapshots,
		audit:             cfg.Audit,
		reconciler:        cfg.Reconciler,
		client:            cfgClient,
		logger:            logger,
		planTTL:           planTTL,
		now:               nowFn,
		fs:                osFileSystem{},
		instanceLocks:     make(map[string]*sync.Mutex),
		plans:             make(map[string]*pendingPlan),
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

// Observe 实现 reconcile.Module：返回全部已开启 config_path 的 mihomo 实例的观测摘要（不含文件正文）。
func (s *Service) Observe(ctx context.Context) (any, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionMihomoInstances)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	reports := make([]ObserveReport, 0, len(recs))
	for _, r := range recs {
		rep, _ := s.ObserveInstance(ctx, r.Id)
		if rep != nil {
			reports = append(reports, *rep)
		}
	}
	return reports, nil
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

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionMihomoManagedEntries)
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
	s.recordAudit(ctx, audit.Event{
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
	s.recordAudit(ctx, audit.Event{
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
	s.recordAudit(ctx, audit.Event{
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

// -----------------------------------------------------------------------------
// 漂移观测（M3a §2.6）
// -----------------------------------------------------------------------------

// ObserveInstance 读取配置文件并与数据库中的托管条目对比，识别三类漂移：
// missing_in_file（标记被删除或尚未应用）、modified_externally（条目被外部修改）、orphan_in_file（外部残留）。
func (s *Service) ObserveInstance(_ context.Context, instanceID string) (*ObserveReport, error) {
	inst, err := s.findInstanceRecord(instanceID)
	if err != nil {
		return nil, err
	}
	rep := &ObserveReport{
		InstanceID:   inst.Id,
		InstanceName: inst.GetString("name"),
		ConfigPath:   strings.TrimSpace(inst.GetString("config_path")),
		ManageConfig: inst.GetBool("manage_config"),
		FileEntries:  []ManagedItem{},
		Drifts:       []DriftItem{},
		InSync:       true,
	}

	dbEntries, err := s.listEntriesByInstance(inst.Id)
	if err != nil {
		return nil, err
	}
	if rep.ConfigPath == "" {
		rep.Error = "config_path is not configured for this instance"
		rep.InSync = len(dbEntries) == 0
		return rep, nil
	}
	raw, _, err := readRegularConfigFile(rep.ConfigPath)
	if err != nil {
		rep.Error = err.Error()
		rep.InSync = false
		return rep, nil
	}

	inspected, err := InspectConfig(raw)
	if err != nil {
		rep.Error = err.Error()
		rep.InSync = false
		return rep, nil
	}

	rep.FileSHA256 = inspected.SHA256
	if inspected.ManagedItems != nil {
		rep.FileEntries = inspected.ManagedItems
	}
	rep.Warnings = inspected.Warnings

	// 构建 DB 期望集合（仅 enabled=true）与文件托管集合对比
	dbEnabled := make(map[entryKey]Entry)
	for _, e := range dbEntries {
		if e.Enabled {
			dbEnabled[entryKey{e.Kind, e.Value}] = e
		}
	}

	fileMatched := make(map[entryKey]bool)
	for _, fm := range rep.FileEntries {
		k := entryKey{fm.Kind, fm.Value}
		dbItem, exists := dbEnabled[k]
		if !exists {
			// 检查是否同 kind/域名但被外部修改了内容（例如 DOMAIN,foo.com,PROXY # ohmynet:managed）
			if matchedDB, ok := findModifiedMatch(fm, dbEnabled); ok {
				fileMatched[entryKey{matchedDB.Kind, matchedDB.Value}] = true
				rep.Drifts = append(rep.Drifts, DriftItem{
					Type:     "modified_externally",
					Section:  fm.Section,
					Kind:     fm.Kind,
					Value:    matchedDB.Value,
					Rendered: fm.Rendered,
					OwnedBy:  fm.OwnedBy,
					Code:     DriftCodeModifiedExternally,
					Params: map[string]any{
						"actual":   fm.Rendered,
						"expected": RenderEntryValue(matchedDB.Kind, matchedDB.Value),
					},
				})
				continue
			}
			rep.Drifts = append(rep.Drifts, DriftItem{
				Type:     "orphan_in_file",
				Section:  fm.Section,
				Kind:     fm.Kind,
				Value:    fm.Value,
				Rendered: fm.Rendered,
				OwnedBy:  fm.OwnedBy,
				Code:     DriftCodeOrphanInFile,
				Params: map[string]any{
					"rendered": fm.Rendered,
				},
			})
			continue
		}

		fileMatched[k] = true
		expectedRendered := RenderEntryValue(dbItem.Kind, dbItem.Value)
		if fm.OwnedBy != dbItem.OwnedBy || !strings.EqualFold(fm.Rendered, expectedRendered) {
			rep.Drifts = append(rep.Drifts, DriftItem{
				Type:     "modified_externally",
				Section:  fm.Section,
				Kind:     fm.Kind,
				Value:    dbItem.Value,
				Rendered: fm.Rendered,
				OwnedBy:  fm.OwnedBy,
				Code:     DriftCodeModifiedExternally,
				Params: map[string]any{
					"actual":   fm.Rendered,
					"expected": expectedRendered,
				},
			})
		}
	}

	// 检查 DB 中有但文件中缺失（标记被删或尚未应用）
	for _, e := range dbEntries {
		if !e.Enabled {
			continue
		}
		k := entryKey{e.Kind, e.Value}
		if fileMatched[k] {
			continue
		}
		rendered := RenderEntryValue(e.Kind, e.Value)
		rep.Drifts = append(rep.Drifts, DriftItem{
			Type:     "missing_in_file",
			Section:  SectionForKind(e.Kind),
			Kind:     e.Kind,
			Value:    e.Value,
			Rendered: rendered,
			OwnedBy:  e.OwnedBy,
			Code:     DriftCodeMissingInFile,
			Params: map[string]any{
				"rendered": rendered,
			},
		})
	}

	rep.InSync = len(rep.Drifts) == 0
	return rep, nil
}

type entryKey struct {
	kind  string
	value string
}

func findModifiedMatch(fm ManagedItem, dbEnabled map[entryKey]Entry) (Entry, bool) {
	if fm.Kind != KindRuleDirect {
		return Entry{}, false
	}
	parts := strings.Split(fm.Rendered, ",")
	if len(parts) < 2 {
		return Entry{}, false
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parts[1]), "."))
	if e, ok := dbEnabled[entryKey{KindRuleDirect, domain}]; ok {
		return e, true
	}
	return Entry{}, false
}

// -----------------------------------------------------------------------------
// Plan 预览（应用与回滚）
// -----------------------------------------------------------------------------

// PreviewApply 为指定实例生成应用托管条目的 Plan 预览（只读，不修改文件，绝不含正文或 diff 上下文）。
func (s *Service) PreviewApply(ctx context.Context, instanceID string) (*PlanPreviewResponse, error) {
	pending, err := s.buildApplyPlan(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	s.storePendingPlan(pending)
	return pending.preview, nil
}

// PreviewRollback 为指定实例生成「回滚到指定加密快照」的 Plan 预览（同样经由 Executor、审计与前置哈希校验）。
func (s *Service) PreviewRollback(ctx context.Context, instanceID, snapshotID string) (*PlanPreviewResponse, error) {
	inst, configPath, err := s.requireManagedInstance(instanceID)
	if err != nil {
		return nil, err
	}
	// M3：full 模式下禁用 M3a 整文件回滚（避免漏还原 provider 文件、跳过覆盖告警或破坏 last_proxy_apply_sha256），
	// 请改用 proxy 配置快照回滚接口（支持 scope=proxy_keys 或 scope=full_file，A4 #2）。
	if strings.EqualFold(strings.TrimSpace(inst.GetString("proxy_mode")), "full") {
		return nil, fmt.Errorf("%w: instance is in proxy_mode=full; use proxy snapshot rollback (scope=proxy_keys or full_file) instead", ErrConflict)
	}
	target := targetForInstance(inst.GetString("name"))
	snapTarget := snapshotTargetForInstance(inst.Id)

	origBytes, _, err := readRegularConfigFile(configPath)
	if err != nil {
		return nil, err
	}
	curInspected, err := InspectConfig(origBytes)
	if err != nil {
		return nil, err
	}

	snap, plainContent, err := s.snapshots.GetDecrypted(ctx, snapshotID)
	if err != nil {
		if errors.Is(err, snapshot.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if snap.Module != ModuleName || snap.Target != snapTarget {
		return nil, fmt.Errorf("%w: snapshot %q does not belong to instance %q", ErrInvalidInput, snapshotID, inst.GetString("name"))
	}

	bundle, _ := DecodeSnapshotBundle(plainContent)
	snapBytes := []byte(bundle.ConfigYAML)
	targetInspected, err := InspectConfig(snapBytes)
	if err != nil {
		return nil, fmt.Errorf("snapshot content is not valid YAML: %w", err)
	}

	latestSnapID := s.latestSnapshotID(ctx, snapTarget)
	changes := diffManagedSnapshots(curInspected.ManagedItems, targetInspected.ManagedItems)
	warnings := []WarningItem{
		{Code: WarnReloadTunInterrupt},
	}
	if !targetInspected.StoreSelected {
		warnings = append(warnings, WarningItem{Code: WarnRollbackStoreSelectedOff})
	}

	// M2：比较去掉托管行后的非托管正文哈希，若有差异则仅返回变动行数（绝不返回正文内容），并提示数据库条目不同步。
	unmanagedChangedLines := 0
	curUnmanaged := StripManagedLinesBytes(origBytes)
	targetUnmanaged := StripManagedLinesBytes(snapBytes)
	if SHA256Hex(curUnmanaged) != SHA256Hex(targetUnmanaged) {
		unmanagedChangedLines = countChangedLines(string(curUnmanaged), string(targetUnmanaged))
		if unmanagedChangedLines < 1 {
			unmanagedChangedLines = 1
		}
		warnings = append(warnings, WarningItem{
			Code:   WarnRollbackRevertsUnmanaged,
			Params: map[string]any{"lines": unmanagedChangedLines},
		})
	}

	noop := curInspected.SHA256 == targetInspected.SHA256
	if !noop {
		warnings = append(warnings, WarningItem{Code: WarnRollbackDBOutOfSync})
	}

	var expectedDirect []string
	for _, m := range targetInspected.ManagedItems {
		if m.Kind == KindRuleDirect {
			expectedDirect = append(expectedDirect, m.Value)
		}
	}

	planID := core.GenerateDefaultRandomId()
	op := reconcile.OpUpdate
	if noop {
		op = reconcile.OpNoop
	}

	change := reconcile.Change{
		Module: ModuleName,
		Target: target,
		Op:     op,
		Before: map[string]any{
			"sha256":      curInspected.SHA256,
			"snapshot_id": latestSnapID,
		},
		After: map[string]any{
			"sha256":                  targetInspected.SHA256,
			"rollback_to_snapshot_id": snap.ID,
			"unmanaged_changed_lines": unmanagedChangedLines,
			"entries":                 summarizeManagedItems(targetInspected.ManagedItems),
			"changes":                 changes,
		},
		Reversible: true,
	}

	plan := &reconcile.Plan{
		ID:      planID,
		Source:  fmt.Sprintf("mihomo_config:rollback:%s:%s", inst.Id, snap.ID),
		Changes: []reconcile.Change{change},
		Warns:   FormatPlanWarns(warnings),
	}
	preview := &PlanPreviewResponse{
		PlanID:                planID,
		InstanceID:            inst.Id,
		InstanceName:          inst.GetString("name"),
		Target:                target,
		Mode:                  "rollback",
		RollbackSnapshotID:    snap.ID,
		BeforeSHA256:          curInspected.SHA256,
		AfterSHA256:           targetInspected.SHA256,
		Noop:                  noop,
		UnmanagedChangedLines: unmanagedChangedLines,
		Changes:               nonNilChanges(changes),
		Warnings:              warnings,
	}

	pending := &pendingPlan{
		id:                 planID,
		instanceID:         inst.Id,
		instanceName:       inst.GetString("name"),
		target:             target,
		snapshotTarget:     snapTarget,
		mode:               "rollback",
		rollbackSnapshotID: snap.ID,
		beforeSHA256:       curInspected.SHA256,
		afterSHA256:        targetInspected.SHA256,
		newBytes:           snapBytes,
		expectedDirectVals: expectedDirect,
		snapNote:           fmt.Sprintf("backup before rollback to %s", snap.ID),
		plan:               plan,
		preview:            preview,
		expiresAt:          s.now().Add(s.planTTL),
	}
	s.storePendingPlan(pending)
	return preview, nil
}

func (s *Service) buildApplyPlan(ctx context.Context, instanceID string) (*pendingPlan, error) {
	inst, configPath, err := s.requireManagedInstance(instanceID)
	if err != nil {
		return nil, err
	}
	target := targetForInstance(inst.GetString("name"))
	snapTarget := snapshotTargetForInstance(inst.Id)

	origBytes, _, err := readRegularConfigFile(configPath)
	if err != nil {
		return nil, err
	}
	entries, err := s.listEntriesByInstance(inst.Id)
	if err != nil {
		return nil, err
	}

	editOpts := EditOptions{
		SkipRules: strings.EqualFold(strings.TrimSpace(inst.GetString("proxy_mode")), "full"),
	}
	editRes, err := EditConfigWithOptions(origBytes, entries, editOpts)
	if err != nil {
		return nil, err
	}

	latestSnapID := s.latestSnapshotID(ctx, snapTarget)
	planID := core.GenerateDefaultRandomId()
	noop := editRes.BeforeSHA256 == editRes.AfterSHA256
	op := reconcile.OpUpdate
	if noop {
		op = reconcile.OpNoop
	}

	addCount, removeCount := countChanges(editRes.Changes)
	snapNote := fmt.Sprintf("backup before apply (+%d / -%d)", addCount, removeCount)

	change := reconcile.Change{
		Module: ModuleName,
		Target: target,
		Op:     op,
		Before: map[string]any{
			"sha256":      editRes.BeforeSHA256,
			"snapshot_id": latestSnapID,
		},
		After: map[string]any{
			"sha256":  editRes.AfterSHA256,
			"entries": summarizeManagedItems(editRes.AfterManaged),
			"changes": nonNilChanges(editRes.Changes),
		},
		Reversible: true,
	}

	plan := &reconcile.Plan{
		ID:      planID,
		Source:  fmt.Sprintf("mihomo_config:apply:%s", inst.Id),
		Changes: []reconcile.Change{change},
		Warns:   FormatPlanWarns(editRes.Warnings),
	}
	preview := &PlanPreviewResponse{
		PlanID:       planID,
		InstanceID:   inst.Id,
		InstanceName: inst.GetString("name"),
		Target:       target,
		Mode:         "apply",
		BeforeSHA256: editRes.BeforeSHA256,
		AfterSHA256:  editRes.AfterSHA256,
		Noop:         noop,
		Changes:      nonNilChanges(editRes.Changes),
		Warnings:     editRes.Warnings,
	}

	return &pendingPlan{
		id:                 planID,
		instanceID:         inst.Id,
		instanceName:       inst.GetString("name"),
		target:             target,
		snapshotTarget:     snapTarget,
		mode:               "apply",
		beforeSHA256:       editRes.BeforeSHA256,
		afterSHA256:        editRes.AfterSHA256,
		newBytes:           editRes.NewBytes,
		expectedDirectVals: editRes.EffectiveDirectVals,
		snapNote:           snapNote,
		plan:               plan,
		preview:            preview,
		expiresAt:          s.now().Add(s.planTTL),
	}, nil
}

// -----------------------------------------------------------------------------
// Apply、写后校验与回滚（M3a §2.4）
// -----------------------------------------------------------------------------

// ApplyPlan 通过 Reconciler Executor 执行之前预览生成的 Plan（带实例级互斥锁与完整审计）。
func (s *Service) ApplyPlan(ctx context.Context, actor, ip, instanceID, planID string) (*reconcile.Result, error) {
	pending, err := s.consumePendingPlan(instanceID, planID)
	if err != nil {
		return nil, err
	}

	lock := s.instanceLock(pending.instanceID)
	lock.Lock()
	defer lock.Unlock()

	execCtx := context.WithValue(withActor(ctx, actor), planExecCtxKey{}, pending)
	res, execErr := s.reconciler.Execute(execCtx, actor, pending.plan)

	// 额外记录一条含操作者 IP 的摘要审计（绝不含正文）
	auditResult := audit.ResultOK
	if execErr != nil {
		auditResult = audit.ResultError
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "mihomo.managed." + pending.mode,
		Target: pending.target,
		Result: auditResult,
		Detail: map[string]any{
			"plan_id":              pending.id,
			"instance_id":          pending.instanceID,
			"before_sha256":        pending.beforeSHA256,
			"after_sha256":         pending.afterSHA256,
			"changes_count":        len(pending.preview.Changes),
			"rollback_snapshot_id": pending.rollbackSnapshotID,
		},
		IP: ip,
	})
	return res, execErr
}

// ApplyChange 实现 reconcile.Module：执行单步配置文件修改、加密快照、原子写回、重载、写后校验与策略组恢复。
func (s *Service) ApplyChange(ctx context.Context, c reconcile.Change) error {
	if proxyPayload, ok := ctx.Value(proxyFullExecCtxKey{}).(*proxyFullExecPayload); ok && proxyPayload != nil {
		return s.applyProxyFullChange(ctx, c, proxyPayload)
	}
	pending, _ := ctx.Value(planExecCtxKey{}).(*pendingPlan)
	if pending == nil {
		return fmt.Errorf("%w: missing pending plan payload for %s", ErrPlanExpired, c.Target)
	}

	inst, configPath, err := s.requireManagedInstance(pending.instanceID)
	if err != nil {
		return err
	}

	// 第 1 步：前置哈希检查（同时读取权限与属主，拒绝符号链接 S11）
	origBytes, origStat, err := readRegularConfigFile(configPath)
	if err != nil {
		return err
	}
	origMode := origStat.Mode().Perm()
	origUID, origGID, hasOrigOwner := extractFileOwner(origStat)

	curHash := SHA256Hex(origBytes)
	if curHash != pending.beforeSHA256 {
		return fmt.Errorf("%w: config file was modified externally, please re-preview plan", ErrConfigModifiedExternally)
	}

	// 第 2 步：加密保存当前全文快照（D4，M3：按实例 ID 归档 mihomo_config:<instance_id>）；
	// full 模式下连同当前 provider 文件一起打包为 Bundle 快照，保持与 proxy 回滚路径一致。
	now := s.now().UTC()
	snapContent := string(origBytes)
	isFullMode := strings.EqualFold(strings.TrimSpace(inst.GetString("proxy_mode")), "full")
	if isFullMode {
		if origProvs, _, pErr := ReadAllManagedProviderFiles(s.getFS(), configPath); pErr == nil {
			prevSt := DecodeProxyApplyState(inst.GetRaw("last_proxy_apply_state"))
			if bJSON, bErr := EncodeSnapshotBundleWithManaged(origBytes, origProvs, prevSt.ManagedProviderFiles); bErr == nil {
				snapContent = bJSON
			}
		}
	}
	snapRec, _, err := s.snapshots.Save(ctx, snapshot.SaveInput{
		Module:    ModuleName,
		Target:    pending.snapshotTarget,
		Content:   snapContent,
		Encrypted: true,
		CreatedBy: actorFromCtx(ctx),
		AppliedAt: &now,
		Note:      pending.snapNote,
	})
	if err != nil {
		return fmt.Errorf("save encrypted backup snapshot: %w", err)
	}
	reconcile.SetStepDetail(ctx, "backup_snapshot_id", snapRec.ID)

	// 提前解析 controller 凭据并记录重载前策略组选择（只读 GET /proxies）
	controllerURL := inst.GetString("controller_url")
	reloadPath := strings.TrimSpace(inst.GetString("reload_path"))
	secretID := strings.TrimSpace(inst.GetString("secret"))
	secretPlain, err := s.resolveInstanceSecret(ctx, secretID)
	if err != nil {
		return err
	}

	beforeProxies, err := s.client.GetProxies(ctx, controllerURL, secretPlain)
	if err != nil {
		return fmt.Errorf("query selector groups before reload: %w", err)
	}
	beforeSelectors := extractSelectorChoices(beforeProxies)

	// 第 3 步：同目录临时文件 + fsync + rename 原子写入，保留原权限位与属主（尽力 chown）
	if err := atomicWriteFilePreserveMode(configPath, pending.newBytes, origMode, origUID, origGID, hasOrigOwner); err != nil {
		return fmt.Errorf("atomic write mihomo config: %w", err)
	}

	// 记录已写入状态，供失败时的 RevertChange 使用
	stateKey := writeStateKey(c.Target, pending.beforeSHA256, pending.afterSHA256)
	s.setWrittenState(stateKey, &writtenState{
		instanceID:       inst.Id,
		configPath:       configPath,
		reloadPath:       reloadPath,
		controllerURL:    controllerURL,
		secretID:         secretID,
		origMode:         origMode,
		origUID:          origUID,
		origGID:          origGID,
		hasOrigOwner:     hasOrigOwner,
		writtenHash:      pending.afterSHA256,
		backupSnapshotID: snapRec.ID,
		wroteFile:        true,
		beforeSelectors:  beforeSelectors,
	})

	// 第 4 步：PUT /configs 重载
	if err := s.client.ReloadConfig(ctx, controllerURL, secretPlain, reloadPath); err != nil {
		return fmt.Errorf("reload mihomo config: %w", err)
	}

	// 第 5 步：GET /rules 写后校验（确认每条 rule_direct 已生效）
	rules, err := s.client.GetRules(ctx, controllerURL, secretPlain)
	if err != nil {
		return fmt.Errorf("%w: query GET /rules after reload: %v", ErrVerifyFailed, err)
	}
	if missing := findMissingDirectRules(rules, pending.expectedDirectVals); len(missing) > 0 {
		joined := strings.Join(missing, ", ")
		return reconcile.WrapCodedError(
			fmt.Errorf("%w: direct rules missing after mihomo reload: %s", ErrVerifyFailed, joined),
			ErrCodeVerifyMissingDirectRules,
			map[string]any{"missing": joined},
		)
	}

	// 写入与校验全部通过，清理回滚暂存态
	s.popWrittenState(stateKey)

	// B1：full 模式下若托管块写入前的哈希等于 last_proxy_apply_sha256，同步推进 last_proxy_apply_sha256 到写入后哈希，
	// 防止后续 A5 rule_direct 与 D6 订阅自动应用将其误判为「外部修改」而永久卡死。
	if isFullMode {
		if freshInst, fErr := s.app.FindRecordById(migrations.CollectionMihomoInstances, inst.Id); fErr == nil {
			if strings.TrimSpace(freshInst.GetString("last_proxy_apply_sha256")) == pending.beforeSHA256 {
				freshInst.Set("last_proxy_apply_sha256", pending.afterSHA256)
				if saveErr := s.app.Save(freshInst); saveErr != nil {
					s.logger.Warn("failed to advance last_proxy_apply_sha256 after managed apply", "instance_id", inst.Id, "error", saveErr)
				}
			}
		}
	}

	// 第 6 步：恢复 Selector 策略组选择（失败仅告警，不回滚）
	s.restoreSelectors(ctx, controllerURL, secretPlain, beforeSelectors)

	return nil
}

// RevertChange 实现 reconcile.Module：仅当当前文件哈希等于本次写入后的哈希时，才从加密快照写回并重载；
// 否则说明文件又被外部修改，返回错误以由 Executor 记录 ManualAction。
func (s *Service) RevertChange(ctx context.Context, c reconcile.Change) error {
	beforeHash := mapString(c.Before, "sha256")
	afterHash := mapString(c.After, "sha256")
	stateKey := writeStateKey(c.Target, beforeHash, afterHash)

	kind := mapString(c.After, "kind")
	if kind == ChangeKindProxyFull || kind == ChangeKindProxyRollback {
		pst := s.popProxyWrittenState(stateKey)
		return s.revertProxyFullChange(ctx, pst)
	}

	st := s.popWrittenState(stateKey)
	if st == nil || !st.wroteFile {
		// Apply 在写盘之前就已失败（如前置哈希检查不通过），无需回滚磁盘文件。
		return nil
	}

	if s.beforeRevertHook != nil {
		s.beforeRevertHook(st.configPath)
	}

	curBytes, _, err := readRegularConfigFile(st.configPath)
	if err != nil {
		return reconcile.WrapCodedError(
			fmt.Errorf("%w: failed to read config file; restore manually from encrypted snapshot %s (%v)",
				ErrManualRollbackRequired, st.backupSnapshotID, err),
			ErrCodeManualRollbackReadFailed,
			map[string]any{
				"snapshot_id": st.backupSnapshotID,
				"error":       err.Error(),
			},
		)
	}
	if SHA256Hex(curBytes) != st.writtenHash {
		return reconcile.WrapCodedError(
			fmt.Errorf("%w: config file was modified externally after write; refusing automatic overwrite — restore manually from encrypted snapshot %s",
				ErrManualRollbackRequired, st.backupSnapshotID),
			ErrCodeManualRollbackExternalEdit,
			map[string]any{
				"snapshot_id": st.backupSnapshotID,
			},
		)
	}

	_, origContent, err := s.snapshots.GetDecrypted(ctx, st.backupSnapshotID)
	if err != nil {
		return fmt.Errorf("decrypt backup snapshot %s: %w", st.backupSnapshotID, err)
	}
	if err := atomicWriteFilePreserveMode(st.configPath, []byte(origContent), st.origMode, st.origUID, st.origGID, st.hasOrigOwner); err != nil {
		return fmt.Errorf("restore backup snapshot %s to disk: %w", st.backupSnapshotID, err)
	}

	secretPlain, err := s.resolveInstanceSecret(ctx, st.secretID)
	if err != nil {
		return fmt.Errorf("resolve secret for rollback reload: %w", err)
	}
	if err := s.client.ReloadConfig(ctx, st.controllerURL, secretPlain, st.reloadPath); err != nil {
		return fmt.Errorf("reload mihomo after rollback (restored from snapshot %s): %w", st.backupSnapshotID, err)
	}
	s.restoreSelectors(ctx, st.controllerURL, secretPlain, st.beforeSelectors)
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
	if col, err := s.app.FindCollectionByNameOrId(migrations.CollectionMihomoManagedEntries); err == nil {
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

	s.plansMu.Lock()
	for pid, p := range s.plans {
		if p.instanceID == id {
			delete(s.plans, pid)
		}
	}
	s.plansMu.Unlock()

	s.recordAudit(ctx, audit.Event{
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

func (s *Service) restoreSelectors(ctx context.Context, controllerURL, secretPlain string, beforeSelectors map[string]string) {
	if len(beforeSelectors) == 0 {
		return
	}
	afterProxies, err := s.client.GetProxies(ctx, controllerURL, secretPlain)
	if err != nil {
		reconcile.AddStepWarningCode(ctx, WarnSelectorQueryFailed, map[string]any{
			"error": err.Error(),
		})
		return
	}

	groups := make([]string, 0, len(beforeSelectors))
	for g := range beforeSelectors {
		groups = append(groups, g)
	}
	sort.Strings(groups)

	var restored []string
	for _, group := range groups {
		prevNow := beforeSelectors[group]
		afterInfo, exists := afterProxies[group]
		if !exists || !strings.EqualFold(afterInfo.Type, "Selector") {
			continue
		}
		if afterInfo.Now == prevNow {
			continue
		}
		if !containsString(afterInfo.All, prevNow) {
			reconcile.AddStepWarningCode(ctx, WarnSelectorOptionMissing, map[string]any{
				"group":  group,
				"option": prevNow,
			})
			continue
		}
		if err := s.client.SelectProxy(ctx, controllerURL, secretPlain, group, prevNow); err != nil {
			reconcile.AddStepWarningCode(ctx, WarnSelectorRestoreFailed, map[string]any{
				"group":  group,
				"option": prevNow,
				"error":  err.Error(),
			})
			continue
		}
		restored = append(restored, fmt.Sprintf("%s=%s", group, prevNow))
	}
	if len(restored) > 0 {
		reconcile.SetStepDetail(ctx, "restored_selectors", restored)
	}
}

func extractSelectorChoices(proxies map[string]ProxyInfo) map[string]string {
	out := make(map[string]string)
	for name, info := range proxies {
		if strings.EqualFold(info.Type, "Selector") && info.Now != "" {
			key := name
			if key == "" {
				key = info.Name
			}
			out[key] = info.Now
		}
	}
	return out
}

func findMissingDirectRules(rules []RuleInfo, expectedDomains []string) []string {
	if len(expectedDomains) == 0 {
		return nil
	}
	present := make(map[string]bool, len(rules))
	for _, r := range rules {
		if strings.EqualFold(strings.TrimSpace(r.Type), "DOMAIN") && strings.EqualFold(strings.TrimSpace(r.Proxy), "DIRECT") {
			payload := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Payload), "."))
			present[payload] = true
		}
	}
	var missing []string
	for _, dom := range expectedDomains {
		norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
		if !present[norm] {
			missing = append(missing, norm)
		}
	}
	sort.Strings(missing)
	return missing
}

func atomicWriteFilePreserveMode(path string, data []byte, mode os.FileMode, uid, gid int, hasOwner bool) error {
	if mode == 0 {
		mode = 0o600
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ohmynet-mihomo-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode.Perm()); err != nil {
		_ = tmp.Close()
		return err
	}
	if hasOwner {
		// S11: 尽力保留原文件属主（非 root 环境下忽略 EPERM）
		_ = tmp.Chown(uid, gid)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func extractFileOwner(info os.FileInfo) (uid, gid int, ok bool) {
	if info == nil {
		return 0, 0, false
	}
	if st, matched := info.Sys().(*syscall.Stat_t); matched && st != nil {
		return int(st.Uid), int(st.Gid), true
	}
	return 0, 0, false
}

func readRegularConfigFile(path string) ([]byte, os.FileInfo, error) {
	cleaned := strings.TrimSpace(path)
	if cleaned == "" {
		return nil, nil, fmt.Errorf("%w: config_path is empty", ErrInvalidInput)
	}
	// S11: 使用 Lstat 明确拒绝符号链接，防止原子 rename 破坏符号链接或跨目录篡改
	info, err := os.Lstat(cleaned)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: stat config_path %q: %v", ErrInvalidInput, cleaned, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%w: config_path %q must not be a symlink; configure the real file path directly", ErrInvalidInput, cleaned)
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: config_path %q is not a regular file", ErrInvalidInput, cleaned)
	}
	raw, err := os.ReadFile(cleaned)
	if err != nil {
		return nil, nil, fmt.Errorf("read config_path %q: %w", cleaned, err)
	}
	return raw, info, nil
}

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
	rec, err := s.app.FindRecordById(migrations.CollectionMihomoInstances, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) findEntryRecord(instanceID, entryID string) (*core.Record, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionMihomoManagedEntries, strings.TrimSpace(entryID))
	if err != nil || rec.GetString("instance") != instanceID {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) listEntriesByInstance(instanceID string) ([]Entry, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionMihomoManagedEntries)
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
	s.plansMu.Lock()
	defer s.plansMu.Unlock()
	now := s.now()
	for id, item := range s.plans {
		if now.After(item.expiresAt) {
			delete(s.plans, id)
		}
	}
	if len(s.plans) >= maxPlanEntries {
		// 淘汰最早过期的一项
		var oldestID string
		var oldestExp time.Time
		for id, item := range s.plans {
			if oldestID == "" || item.expiresAt.Before(oldestExp) {
				oldestID = id
				oldestExp = item.expiresAt
			}
		}
		if oldestID != "" {
			delete(s.plans, oldestID)
		}
	}
	s.plans[p.id] = p
}

func (s *Service) consumePendingPlan(instanceID, planID string) (*pendingPlan, error) {
	s.plansMu.Lock()
	defer s.plansMu.Unlock()
	p, ok := s.plans[strings.TrimSpace(planID)]
	if !ok {
		return nil, ErrPlanExpired
	}
	if p.instanceID != strings.TrimSpace(instanceID) {
		return nil, ErrPlanExpired
	}
	if s.now().After(p.expiresAt) {
		delete(s.plans, p.id)
		return nil, ErrPlanExpired
	}
	delete(s.plans, p.id)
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

// countChangedLines 计算两份非托管正文之间的差异行数（仅统计增删行总数，绝不返回任何正文内容，M2）。
func countChangedLines(a, b string) int {
	diff := snapshot.UnifiedDiff("current", a, "snapshot", b)
	if diff == "" {
		return 0
	}
	count := 0
	for _, line := range strings.Split(diff, "\n") {
		if len(line) == 0 {
			continue
		}
		if (line[0] == '+' && !strings.HasPrefix(line, "+++")) || (line[0] == '-' && !strings.HasPrefix(line, "---")) {
			count++
		}
	}
	return count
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

func summarizeManagedItems(items []ManagedItem) []map[string]string {
	out := make([]map[string]string, 0, len(items))
	for _, m := range items {
		row := map[string]string{
			"section":  m.Section,
			"kind":     m.Kind,
			"value":    m.Value,
			"rendered": m.Rendered,
		}
		if m.OwnedBy != "" {
			row["owned_by"] = m.OwnedBy
		}
		out = append(out, row)
	}
	return out
}

func diffManagedSnapshots(cur, target []ManagedItem) []EntryChange {
	type k struct {
		kind    string
		value   string
		ownedBy string
	}
	curMap := make(map[k]ManagedItem, len(cur))
	for _, m := range cur {
		curMap[k{m.Kind, m.Value, m.OwnedBy}] = m
	}
	tarMap := make(map[k]ManagedItem, len(target))
	for _, m := range target {
		tarMap[k{m.Kind, m.Value, m.OwnedBy}] = m
	}

	var out []EntryChange
	for key, m := range curMap {
		if _, exists := tarMap[key]; !exists {
			out = append(out, EntryChange{
				Section:  m.Section,
				Kind:     m.Kind,
				Action:   "remove",
				Value:    m.Value,
				Rendered: m.Rendered,
				OwnedBy:  m.OwnedBy,
			})
		}
	}
	for key, m := range tarMap {
		if _, exists := curMap[key]; !exists {
			out = append(out, EntryChange{
				Section:  m.Section,
				Kind:     m.Kind,
				Action:   "add",
				Value:    m.Value,
				Rendered: m.Rendered,
				OwnedBy:  m.OwnedBy,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Section != out[j].Section {
			return out[i].Section < out[j].Section
		}
		if out[i].Action != out[j].Action {
			return out[i].Action < out[j].Action
		}
		return out[i].Value < out[j].Value
	})
	return out
}

func countChanges(changes []EntryChange) (adds, removes int) {
	for _, c := range changes {
		if c.Action == "add" {
			adds++
		} else if c.Action == "remove" {
			removes++
		}
	}
	return adds, removes
}

func nonNilChanges(in []EntryChange) []EntryChange {
	if in == nil {
		return []EntryChange{}
	}
	return in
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

func (s *Service) recordAudit(ctx context.Context, ev audit.Event) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(ctx, ev); err != nil {
		s.logger.Warn("failed to record mihomo managed audit event", "action", ev.Action, "error", err)
	}
}
