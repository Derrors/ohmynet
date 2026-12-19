package mihomo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// SecretStore 定义 mihomo 模块依赖的最小密钥库接口，遵循模块边界（不直接读写 secrets 表）。
type SecretStore interface {
	Get(ctx context.Context, id string) (*secret.Metadata, error)
	Resolve(ctx context.Context, id string) (string, error)
}

// InstanceHooks 允许下游模块（如 traffic、managed、proxy）监听 mihomo 实例的增删改生命周期事件。
type InstanceHooks struct {
	// OnInstanceChanged 在实例创建或更新提交之后调用（仅执行内存缓存失效或异步通知）。
	OnInstanceChanged func(dto InstanceDTO)
	// OnInstanceUpdated 在 UpdateInstance 事务成功提交之后调用，携带已提交前后的实例快照，
	// 供下游模块在严守事务边界（不在未提交事务内修改内存）的前提下执行精准提交后清理。
	OnInstanceUpdated func(before, after InstanceDTO)
	// OnInstanceUpdatedInTx 在 UpdateInstance 的同一数据库事务内、保存实例记录之后调用。
	// 钩子必须使用传入的 txApp 执行同事务写操作，且严禁修改进程内状态或获取任何模块的进程内锁（避免事务回滚残留与死锁）。
	// 任一钩子返回错误时，整个实例更新事务回滚。
	OnInstanceUpdatedInTx func(ctx context.Context, txApp core.App, before, after InstanceDTO) error
	// OnBeforeDelete 在删除实例记录前调用：仅执行可逆准备（如停止采集并等待最后一次刷盘完成），
	// 不得在此阶段删除流量历史或其他不可逆状态；若后续删除失败，将调用 OnDeleteAborted 恢复。
	OnBeforeDelete func(ctx context.Context, instanceID string, deleteTraffic bool) error
	// OnDeleteAborted 在删除实例记录失败（或前置钩子中途失败）时调用，用于恢复 OnBeforeDelete 暂停的采集与 Hub 订阅。
	OnDeleteAborted func(dto InstanceDTO)
	// OnAfterDelete 在实例记录删除成功后调用：执行不可逆级联清理（如按 deleteTraffic 删除流量历史、清理 commitStates、托管条目与加密快照）。
	OnAfterDelete func(ctx context.Context, instanceID string, deleteTraffic bool) error
}

// ServiceConfig 配置 mihomo 实例管理与共享连接服务。
type ServiceConfig struct {
	App             core.App
	NetMgr          *netx.Manager
	Secrets         SecretStore
	Audit           audit.Recorder
	Logger          *slog.Logger
	HubOptions      *HubOptions
	GatewayCacheTTL time.Duration
	GatewayNow      func() time.Time
	// RedactKey 为安装级脱敏 HMAC 密钥（由组合根从 MasterKey 派生后注入，未注入时由 core/redact 回退进程随机密钥）。
	RedactKey []byte
}

type instanceNotifyLock struct {
	mu   sync.Mutex
	refs int
}

// Service 管理 mihomo_instances CRUD、只读连通测试与共享 /connections 订阅 Hub。
type Service struct {
	app     core.App
	secrets SecretStore
	audit   audit.Recorder
	logger  *slog.Logger
	client  *ReadOnlyClient
	hub     *Hub
	gwCache *gatewayCache

	hooksMu       sync.RWMutex
	hooks         []InstanceHooks
	notifyLocksMu sync.Mutex
	notifyLocks   map[string]*instanceNotifyLock // 按实例 ID 串行化 UpdateInstance 后置通知与 DeleteInstance 后置清理
}

const postDeleteCleanupTimeout = 30 * time.Second

// NewService 创建 mihomo 服务实例。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.App == nil {
		return nil, errors.New("mihomo service requires app")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	client := NewReadOnlyClient(cfg.NetMgr)
	if len(cfg.RedactKey) > 0 {
		client.SetRedactKey(cfg.RedactKey)
	}
	svc := &Service{
		app:         cfg.App,
		secrets:     cfg.Secrets,
		audit:       cfg.Audit,
		logger:      logger,
		client:      client,
		gwCache:     newGatewayCache(cfg.GatewayCacheTTL, cfg.GatewayNow),
		notifyLocks: make(map[string]*instanceNotifyLock),
	}

	hubOpts := HubOptions{
		Client:   client,
		Resolver: svc,
		Logger:   logger,
	}
	if cfg.HubOptions != nil {
		hubOpts = *cfg.HubOptions
		if hubOpts.Client == nil {
			hubOpts.Client = client
		}
		if hubOpts.Resolver == nil {
			hubOpts.Resolver = svc
		}
		if hubOpts.Logger == nil {
			hubOpts.Logger = logger
		}
	}
	svc.hub = NewHub(hubOpts)
	return svc, nil
}

// Client 返回底层只读 controller 客户端。
func (s *Service) Client() *ReadOnlyClient {
	return s.client
}

// Hub 返回共享 /connections 订阅 Hub。
func (s *Service) Hub() *Hub {
	return s.hub
}

// Subscribe 订阅指定 mihomo 实例的 /connections 快照流（实现 traffic 模块的订阅接口）。
func (s *Service) Subscribe(instanceID string) (*Subscription, error) {
	return s.hub.Subscribe(instanceID)
}

// HubStatus 返回指定实例当前的 Hub 状态与丢弃统计。
func (s *Service) HubStatus(instanceID string) HubInstanceStatus {
	return s.hub.Status(instanceID)
}

// RegisterHooks 注册实例生命周期回调（供 traffic 等模块同步启停采集或删除数据）。
func (s *Service) RegisterHooks(h InstanceHooks) {
	s.hooksMu.Lock()
	s.hooks = append(s.hooks, h)
	s.hooksMu.Unlock()
}

// lockInstanceNotify 获取指定实例 ID 的引用计数互斥锁，使同一实例的更新通知与删除清理严格串行，
// 同时允许不同实例并发执行通知与清理，避免单个慢实例阻塞全局。
func (s *Service) lockInstanceNotify(instanceID string) func() {
	s.notifyLocksMu.Lock()
	if s.notifyLocks == nil {
		s.notifyLocks = make(map[string]*instanceNotifyLock)
	}
	entry, ok := s.notifyLocks[instanceID]
	if !ok {
		entry = &instanceNotifyLock{}
		s.notifyLocks[instanceID] = entry
	}
	entry.refs++
	s.notifyLocksMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		s.notifyLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 && s.notifyLocks[instanceID] == entry {
			delete(s.notifyLocks, instanceID)
		}
		s.notifyLocksMu.Unlock()
	}
}

// Stop 关闭 Hub 与全部底层 WS 连接。
func (s *Service) Stop() {
	if s.hub != nil {
		s.hub.Close()
	}
}

// NotifySecretChanged 在密钥元数据（如 kind）或密文变更时通知引用该密钥的 mihomo 实例立即重连。
func (s *Service) NotifySecretChanged(secretID string) {
	ids := s.InstanceIDsBySecret(secretID)
	for _, id := range ids {
		if s.gwCache != nil {
			s.gwCache.invalidateInstance(id)
		}
		if s.hub != nil {
			s.hub.NotifyInstanceChanged(id)
		}
	}
}

// InstanceIDsBySecret 返回所有引用了指定密钥 ID 的 mihomo 实例 ID（供组合根钩子联动日志 Hub，避免跨模块查表）。
func (s *Service) InstanceIDsBySecret(secretID string) []string {
	secretID = strings.TrimSpace(secretID)
	if secretID == "" || s.app == nil {
		return nil
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		return nil
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"secret": secretID}).All(&recs); err != nil {
		return nil
	}
	ids := make([]string, 0, len(recs))
	for _, r := range recs {
		ids = append(ids, r.Id)
	}
	return ids
}

// FindSecretReferences 返回所有引用了指定密钥 ID 的 mihomo 实例名称（供 secret.Service 删除前检查）。
func (s *Service) FindSecretReferences(_ context.Context, secretID string) ([]string, error) {
	secretID = strings.TrimSpace(secretID)
	if secretID == "" || s.app == nil {
		return nil, nil
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		return nil, nil
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"secret": secretID}).All(&recs); err != nil {
		return nil, err
	}
	refs := make([]string, 0, len(recs))
	for _, r := range recs {
		refs = append(refs, fmt.Sprintf("mihomo_instance:%s", r.GetString("name")))
	}
	return refs, nil
}

// ResolveConnectionConfig 实现 ConfigResolver：按需从 PocketBase 读取配置并从密钥库解析 secret。
func (s *Service) ResolveConnectionConfig(ctx context.Context, instanceID string) (*ConnectionConfig, error) {
	rec, err := s.app.FindRecordById(collections.CollectionMihomoInstances, instanceID)
	if err != nil {
		return nil, ErrNotFound
	}
	cfg := &ConnectionConfig{
		InstanceID:       rec.Id,
		ControllerURL:    rec.GetString("controller_url"),
		Enabled:          rec.GetBool("enabled"),
		SampleIntervalMS: NormalizeSampleIntervalMS(rec.GetInt("sample_interval_ms")),
	}
	if !cfg.Enabled {
		return cfg, nil
	}
	if secID := strings.TrimSpace(rec.GetString("secret")); secID != "" {
		if s.secrets == nil {
			return nil, errors.New("secret store unavailable")
		}
		plain, err := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), secID)
		if err != nil {
			return nil, fmt.Errorf("resolve mihomo secret: %w", err)
		}
		cfg.Secret = plain
	}
	return cfg, nil
}

// ListInstances 按 created ASC, id ASC 的确定顺序返回全部 mihomo 实例。
func (s *Service) ListInstances(ctx context.Context) ([]InstanceDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]InstanceDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToDTO(ctx, r))
	}
	return out, nil
}

// GetInstance 按 ID 获取单个 mihomo 实例元数据。
func (s *Service) GetInstance(ctx context.Context, id string) (*InstanceDTO, error) {
	rec, err := s.app.FindRecordById(collections.CollectionMihomoInstances, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	dto := s.recordToDTO(ctx, rec)
	return &dto, nil
}

// GetInstanceInTx 在调用方持有的数据库事务内按 ID 读取单个 mihomo 实例元数据，
// 供其他模块在同事务内一致性地检查实例状态而不直接查询 mihomo_instances 表。
func (s *Service) GetInstanceInTx(_ context.Context, txApp core.App, id string) (*InstanceDTO, error) {
	if txApp == nil {
		return nil, fmt.Errorf("%w: txApp is required", ErrInvalidInput)
	}
	rec, err := txApp.FindRecordById(collections.CollectionMihomoInstances, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	dto := s.recordToDTOSimple(rec)
	return &dto, nil
}

// ResolveInstance 解析实例标识：
//   - 当 idOrName 非空时：先按 ID 匹配，再按唯一 name 匹配；
//   - 当 idOrName 为空时：按 created ASC, id ASC 取第一个 enabled=true && collect_traffic=true 的实例，
//     若无则兜底取第一个实例；全空返回 ErrNotFound。
func (s *Service) ResolveInstance(ctx context.Context, idOrName string) (*InstanceDTO, error) {
	key := strings.TrimSpace(idOrName)
	if key != "" {
		if rec, err := s.app.FindRecordById(collections.CollectionMihomoInstances, key); err == nil {
			dto := s.recordToDTO(ctx, rec)
			return &dto, nil
		}
		col, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
		if err != nil {
			return nil, err
		}
		var byName []*core.Record
		if err := s.app.RecordQuery(col).Where(dbx.HashExp{"name": key}).Limit(1).All(&byName); err != nil {
			return nil, err
		}
		if len(byName) > 0 {
			dto := s.recordToDTO(ctx, byName[0])
			return &dto, nil
		}
		return nil, ErrNotFound
	}

	all, err := s.ListInstances(ctx)
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, ErrNotFound
	}
	for i := range all {
		if all[i].Enabled && all[i].CollectTraffic {
			cp := all[i]
			return &cp, nil
		}
	}
	cp := all[0]
	return &cp, nil
}

// CreateInstance 新建 mihomo 实例记录并通知下游订阅者。
func (s *Service) CreateInstance(ctx context.Context, actor, ip string, in InstanceInput) (*InstanceDTO, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: instance name is required", ErrInvalidInput)
	}
	ctrlURL, err := ValidateControllerURL(in.ControllerURL)
	if err != nil {
		return nil, err
	}
	secretID := strings.TrimSpace(in.Secret.Value)
	if err := s.validateSecretRef(ctx, secretID); err != nil {
		return nil, err
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoInstances)
	if err != nil {
		return nil, err
	}
	if exists, err := s.nameExists(s.app, col, name, ""); err != nil {
		return nil, err
	} else if exists {
		return nil, fmt.Errorf("%w: mihomo instance name %q already exists", ErrConflict, name)
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	collectTraffic := true
	if in.CollectTraffic != nil {
		collectTraffic = *in.CollectTraffic
	}
	manageConfig := false
	if in.ManageConfig != nil {
		manageConfig = *in.ManageConfig
	}
	autoApplyOwned := false
	if in.AutoApplyOwned != nil {
		autoApplyOwned = *in.AutoApplyOwned
	}

	sampleIntervalMS := DefaultSampleIntervalMS
	if in.SampleIntervalMS != nil {
		sampleIntervalMS, err = ValidateSampleIntervalMS(*in.SampleIntervalMS)
		if err != nil {
			return nil, err
		}
	}

	rec := core.NewRecord(col)
	rec.Set("name", name)
	rec.Set("controller_url", ctrlURL)
	rec.Set("secret", secretID)
	rec.Set("config_path", strings.TrimSpace(in.ConfigPath.Value))
	rec.Set("reload_path", strings.TrimSpace(in.ReloadPath.Value))
	rec.Set("manage_config", manageConfig)
	rec.Set("auto_apply_owned", autoApplyOwned)
	rec.Set("enabled", enabled)
	rec.Set("collect_traffic", collectTraffic)
	rec.Set("sample_interval_ms", sampleIntervalMS)

	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("create mihomo instance: %w", err)
	}

	dto := s.recordToDTO(ctx, rec)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "mihomo.instance.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":               dto.Name,
			"controller_url":     dto.ControllerURL,
			"enabled":            dto.Enabled,
			"collect_traffic":    dto.CollectTraffic,
			"sample_interval_ms": dto.SampleIntervalMS,
			"manage_config":      dto.ManageConfig,
			"auto_apply_owned":   dto.AutoApplyOwned,
			"has_secret":         dto.Secret != "",
		},
		IP: ip,
	})
	s.notifyChanged(dto)
	return &dto, nil
}

type validatedInstanceUpdate struct {
	ctrlURL              string
	hasNewCtrlURL        bool
	secretID             string
	sampleMS             int
	hasNewSampleInterval bool
}

// validateUpdateInstanceInput 依次校验更新输入中的控制器地址、密钥引用和采样间隔。
func (s *Service) validateUpdateInstanceInput(ctx context.Context, in InstanceInput) (validatedInstanceUpdate, error) {
	var out validatedInstanceUpdate
	if strings.TrimSpace(in.ControllerURL) != "" {
		u, err := ValidateControllerURL(in.ControllerURL)
		if err != nil {
			return out, err
		}
		out.ctrlURL = u
		out.hasNewCtrlURL = true
	}
	if in.Secret.Set {
		out.secretID = strings.TrimSpace(in.Secret.Value)
		if err := s.validateSecretRef(ctx, out.secretID); err != nil {
			return out, err
		}
	}
	if in.SampleIntervalMS != nil {
		ms, err := ValidateSampleIntervalMS(*in.SampleIntervalMS)
		if err != nil {
			return out, err
		}
		out.sampleMS = ms
		out.hasNewSampleInterval = true
	}
	return out, nil
}

// applyInstanceUpdateInTx 在写事务内加载实例、校验重名、保存字段、执行事务内钩子并采样变更序号。
func (s *Service) applyInstanceUpdateInTx(
	ctx context.Context,
	txApp core.App,
	id string,
	in InstanceInput,
	validated validatedInstanceUpdate,
	hooks []InstanceHooks,
) (InstanceDTO, InstanceDTO, error) {
	var beforeDTO, afterDTO InstanceDTO
	rec, err := txApp.FindRecordById(collections.CollectionMihomoInstances, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return beforeDTO, afterDTO, ErrNotFound
		}
		return beforeDTO, afterDTO, err
	}
	beforeDTO = s.recordToDTOSimple(rec)

	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = rec.GetString("name")
	}
	ctrlURL := rec.GetString("controller_url")
	if validated.hasNewCtrlURL {
		ctrlURL = validated.ctrlURL
	}
	secretID := rec.GetString("secret")
	if in.Secret.Set {
		secretID = validated.secretID
	}
	configPath := rec.GetString("config_path")
	if in.ConfigPath.Set {
		configPath = strings.TrimSpace(in.ConfigPath.Value)
	}
	reloadPath := rec.GetString("reload_path")
	if in.ReloadPath.Set {
		reloadPath = strings.TrimSpace(in.ReloadPath.Value)
	}

	if exists, err := s.nameExists(txApp, rec.Collection(), name, rec.Id); err != nil {
		return beforeDTO, afterDTO, err
	} else if exists {
		return beforeDTO, afterDTO, fmt.Errorf("%w: mihomo instance name %q already exists", ErrConflict, name)
	}

	finalSampleIntervalMS := beforeDTO.SampleIntervalMS
	if validated.hasNewSampleInterval {
		finalSampleIntervalMS = validated.sampleMS
	}
	finalManageConfig := beforeDTO.ManageConfig
	if in.ManageConfig != nil {
		finalManageConfig = *in.ManageConfig
	}

	rec.Set("name", name)
	rec.Set("controller_url", ctrlURL)
	rec.Set("secret", secretID)
	rec.Set("config_path", configPath)
	rec.Set("reload_path", reloadPath)
	rec.Set("manage_config", finalManageConfig)
	if in.AutoApplyOwned != nil {
		rec.Set("auto_apply_owned", *in.AutoApplyOwned)
	}
	if in.Enabled != nil {
		rec.Set("enabled", *in.Enabled)
	}
	if in.CollectTraffic != nil {
		rec.Set("collect_traffic", *in.CollectTraffic)
	}
	rec.Set("sample_interval_ms", finalSampleIntervalMS)

	if err := txApp.Save(rec); err != nil {
		return beforeDTO, afterDTO, fmt.Errorf("update mihomo instance: %w", err)
	}
	afterDTO = s.recordToDTOSimple(rec)

	for _, h := range hooks {
		if h.OnInstanceUpdatedInTx != nil {
			if err := h.OnInstanceUpdatedInTx(ctx, txApp, beforeDTO, afterDTO); err != nil {
				return beforeDTO, afterDTO, err
			}
		}
	}
	// 在 SQLite 写事务提交点采样单调序号（不修改任何进程内映射；若事务回滚则不会派发后置通知）。
	afterDTO.MutationSeq = NextInstanceMutationSeq()
	return beforeDTO, afterDTO, nil
}

// notifyInstanceUpdated 在事务提交后串行读取最新实例状态、失效缓存并派发 Hub 与下游变更通知。
func (s *Service) notifyInstanceUpdated(ctx context.Context, beforeDTO, afterDTO InstanceDTO) InstanceDTO {
	dto := afterDTO
	unlockNotify := s.lockInstanceNotify(afterDTO.ID)
	defer unlockNotify()
	if freshRec, findErr := s.app.FindRecordById(collections.CollectionMihomoInstances, afterDTO.ID); findErr == nil {
		dto = s.recordToDTO(ctx, freshRec)
		if s.gwCache != nil {
			s.gwCache.invalidateInstance(afterDTO.ID)
		}
		s.hub.NotifyInstanceChanged(afterDTO.ID)
		s.notifyChanged(dto)
		s.notifyUpdated(beforeDTO, afterDTO)
	}
	return dto
}

func buildInstanceUpdateAuditDetail(beforeDTO, dto InstanceDTO) map[string]any {
	return map[string]any{
		"name":            dto.Name,
		"controller_url":  dto.ControllerURL,
		"enabled":         dto.Enabled,
		"collect_traffic": dto.CollectTraffic,
		"sample_interval_ms": map[string]any{
			"from": beforeDTO.SampleIntervalMS,
			"to":   dto.SampleIntervalMS,
		},
		"manage_config": map[string]any{
			"from": beforeDTO.ManageConfig,
			"to":   dto.ManageConfig,
		},
		"auto_apply_owned": map[string]any{
			"from": beforeDTO.AutoApplyOwned,
			"to":   dto.AutoApplyOwned,
		},
		"has_secret": dto.Secret != "",
	}
}

// UpdateInstance 在单个数据库事务中更新 mihomo 实例配置并调用事务内钩子（任一钩子失败则整体回滚）；
// 提交后再通知 Hub 重连及下游钩子执行内存缓存失效。
func (s *Service) UpdateInstance(ctx context.Context, actor, ip, id string, in InstanceInput) (*InstanceDTO, error) {
	validated, err := s.validateUpdateInstanceInput(ctx, in)
	if err != nil {
		return nil, err
	}

	// 进入数据库事务前复制钩子快照，避免在事务内获取进程内锁。
	s.hooksMu.RLock()
	hooks := append([]InstanceHooks(nil), s.hooks...)
	s.hooksMu.RUnlock()

	var (
		beforeDTO InstanceDTO
		afterDTO  InstanceDTO
	)
	if err := s.app.RunInTransaction(func(txApp core.App) error {
		var txErr error
		beforeDTO, afterDTO, txErr = s.applyInstanceUpdateInTx(ctx, txApp, id, in, validated, hooks)
		return txErr
	}); err != nil {
		return nil, err
	}

	dto := s.notifyInstanceUpdated(ctx, beforeDTO, afterDTO)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "mihomo.instance.update",
		Target: afterDTO.ID,
		Result: audit.ResultOK,
		Detail: buildInstanceUpdateAuditDetail(beforeDTO, dto),
		IP:     ip,
	})
	return &dto, nil
}

// DeleteInstance 删除 mihomo 实例：先停止采集并等待最后一次刷盘，再删除实例记录；
// 若删库失败则按逆序恢复（重新读取最新实例记录），仅在删除成功后才使用脱离请求取消的独立超时上下文
// 执行不可逆清理（流量历史、commitStates、托管条目与快照），清理失败会在返回值与审计日志中体现。
func (s *Service) DeleteInstance(ctx context.Context, actor, ip, id string, deleteTraffic bool) error {
	rec, err := s.app.FindRecordById(collections.CollectionMihomoInstances, id)
	if err != nil {
		return ErrNotFound
	}
	name := rec.GetString("name")

	// 1. 先通知下游模块执行可逆准备（持久化待清理标记、停止采集并完成最终刷盘）；不可逆清理延后到 OnAfterDelete。
	s.hooksMu.RLock()
	hooks := append([]InstanceHooks(nil), s.hooks...)
	s.hooksMu.RUnlock()

	abortHooks := func(upTo int) {
		if upTo < 0 {
			return
		}
		freshRec, findErr := s.app.FindRecordById(collections.CollectionMihomoInstances, id)
		if findErr != nil {
			return
		}
		freshDTO := s.recordToDTO(context.WithoutCancel(ctx), freshRec)
		for j := upTo; j >= 0; j-- {
			if hooks[j].OnDeleteAborted != nil {
				hooks[j].OnDeleteAborted(freshDTO)
			}
		}
	}

	for i, h := range hooks {
		if h.OnBeforeDelete != nil {
			if err := h.OnBeforeDelete(ctx, id, deleteTraffic); err != nil {
				abortHooks(i - 1)
				return fmt.Errorf("stop collector / prepare delete for instance %s: %w", id, err)
			}
		}
	}

	// 2. 删除实例记录；若失败则按逆序通知下游按最新库中记录恢复采集与撤销待清理标记，保留流量历史完好。
	if err := s.app.Delete(rec); err != nil {
		abortHooks(len(hooks) - 1)
		return fmt.Errorf("delete mihomo instance: %w", err)
	}

	// 3. 实例记录删除成功后，使用脱离请求取消且带独立超时的上下文断开 Hub 连接、清理缓存并执行不可逆清理。
	cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), postDeleteCleanupTimeout)
	defer cleanupCancel()

	unlockNotify := s.lockInstanceNotify(id)
	if s.gwCache != nil {
		s.gwCache.invalidateInstance(id)
	}
	s.hub.DisconnectInstance(id)
	var cleanupErrs []error
	for _, h := range hooks {
		if h.OnAfterDelete != nil {
			if hookErr := h.OnAfterDelete(cleanupCtx, id, deleteTraffic); hookErr != nil {
				cleanupErrs = append(cleanupErrs, hookErr)
				s.logger.Warn("post-delete cleanup hook failed for mihomo instance",
					"instance_id", id,
					"error", redact.TextWithKey(nil, hookErr.Error()),
				)
			}
		}
	}
	unlockNotify()

	detail := map[string]any{
		"name":           name,
		"delete_traffic": deleteTraffic,
	}
	auditResult := audit.ResultOK
	var retErr error
	if len(cleanupErrs) > 0 {
		joined := errors.Join(cleanupErrs...)
		auditResult = audit.ResultError
		detail["cleanup_error"] = redact.TextWithKey(nil, joined.Error())
		retErr = fmt.Errorf("mihomo instance %s deleted, but post-delete cleanup failed: %w", id, joined)
	}
	audit.RecordOrWarn(cleanupCtx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "mihomo.instance.delete",
		Target: id,
		Result: auditResult,
		Detail: detail,
		IP:     ip,
	})
	return retErr
}

// TestInstance 只读调用 GET /version 校验实例地址和 secret 是否可用。
func (s *Service) TestInstance(ctx context.Context, actor, ip, id string) (*TestResult, error) {
	rec, err := s.app.FindRecordById(collections.CollectionMihomoInstances, id)
	if err != nil {
		return nil, ErrNotFound
	}

	secretPlain := ""
	if secID := strings.TrimSpace(rec.GetString("secret")); secID != "" {
		if s.secrets == nil {
			return nil, errors.New("secret store unavailable")
		}
		val, err := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), secID)
		if err != nil {
			errMsg := "failed to resolve secret credential"
			if errors.Is(err, secret.ErrScopeMismatch) {
				errMsg = err.Error()
			}
			return &TestResult{
				OK:    false,
				Error: errMsg,
			}, nil
		}
		secretPlain = val
	}

	start := time.Now()
	ver, err := s.client.TestVersion(ctx, rec.GetString("controller_url"), secretPlain)
	latency := time.Since(start).Milliseconds()

	res := &TestResult{
		OK:        err == nil,
		LatencyMS: latency,
		Version:   ver,
	}
	auditResult := audit.ResultOK
	if err != nil {
		res.Error = err.Error()
		auditResult = audit.ResultError
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "mihomo.instance.test",
		Target: id,
		Result: auditResult,
		Detail: map[string]any{
			"name":       rec.GetString("name"),
			"latency_ms": latency,
			"ok":         res.OK,
		},
		IP: ip,
	})
	return res, nil
}

func (s *Service) validateSecretRef(ctx context.Context, secretID string) error {
	if secretID == "" {
		return nil
	}
	if s.secrets == nil {
		return errors.New("secret store unavailable")
	}
	meta, err := s.secrets.Get(ctx, secretID)
	if err != nil || meta == nil {
		return fmt.Errorf("%w: referenced secret %q not found", ErrInvalidInput, secretID)
	}
	if !secret.IsKindAllowedForModule(ModuleName, meta.Kind) {
		return fmt.Errorf("%w: %w", ErrInvalidInput, secret.ScopeMismatchError(ModuleName, secretID, meta.Kind))
	}
	return nil
}

func (s *Service) nameExists(qApp core.App, col *core.Collection, name, excludeID string) (bool, error) {
	var existing []*core.Record
	q := qApp.RecordQuery(col).Where(dbx.HashExp{"name": name})
	if excludeID != "" {
		q = q.AndWhere(dbx.Not(dbx.HashExp{"id": excludeID}))
	}
	if err := q.Limit(1).All(&existing); err != nil {
		return false, err
	}
	return len(existing) > 0, nil
}

func (s *Service) recordToDTOSimple(r *core.Record) InstanceDTO {
	rawCtrlURL := r.GetString("controller_url")
	_, ctrlURLErr := ValidateControllerURL(rawCtrlURL)
	return InstanceDTO{
		ID:                       r.Id,
		Name:                     r.GetString("name"),
		ControllerURL:            rawCtrlURL,
		ControllerURLNeedsResave: ctrlURLErr != nil,
		Secret:                   r.GetString("secret"),
		ConfigPath:               r.GetString("config_path"),
		ReloadPath:               r.GetString("reload_path"),
		ManageConfig:             r.GetBool("manage_config"),
		AutoApplyOwned:           r.GetBool("auto_apply_owned"),
		Enabled:                  r.GetBool("enabled"),
		CollectTraffic:           r.GetBool("collect_traffic"),
		SampleIntervalMS:         NormalizeSampleIntervalMS(r.GetInt("sample_interval_ms")),
		Created:                  r.GetString("created"),
		Updated:                  r.GetString("updated"),
	}
}

func (s *Service) recordToDTO(ctx context.Context, r *core.Record) InstanceDTO {
	dto := s.recordToDTOSimple(r)
	if dto.Secret != "" && s.secrets != nil {
		if meta, err := s.secrets.Get(ctx, dto.Secret); err == nil && meta != nil {
			dto.SecretName = meta.Name
		}
	}
	return dto
}

func (s *Service) notifyChanged(dto InstanceDTO) {
	s.hooksMu.RLock()
	hooks := append([]InstanceHooks(nil), s.hooks...)
	s.hooksMu.RUnlock()
	for _, h := range hooks {
		if h.OnInstanceChanged != nil {
			h.OnInstanceChanged(dto)
		}
	}
}

func (s *Service) notifyUpdated(before, after InstanceDTO) {
	s.hooksMu.RLock()
	hooks := append([]InstanceHooks(nil), s.hooks...)
	s.hooksMu.RUnlock()
	for _, h := range hooks {
		if h.OnInstanceUpdated != nil {
			h.OnInstanceUpdated(before, after)
		}
	}
}
