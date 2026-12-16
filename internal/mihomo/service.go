package mihomo

import (
	"context"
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
	// OnInstanceChanged 在实例创建或更新后调用。
	OnInstanceChanged func(dto InstanceDTO)
	// OnConfigPathChanged 在实例 config_path 或 reload_path 发生变化时调用（清除先前导入记录有效性）。
	OnConfigPathChanged func(instanceID string)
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

// NotifySecretChanged 在密钥元数据（如 kind）或密文变更时通知引用该密钥的 mihomo 实例立即重连（R2）。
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

// ClearImportLayout 清空指定 mihomo 实例的 proxy_import_layout 字段（供 proxy 模块经由组合根回调调用，遵循表归属边界）。
func (s *Service) ClearImportLayout(instanceID string) error {
	id := strings.TrimSpace(instanceID)
	if id == "" || s.app == nil {
		return nil
	}
	rec, err := s.app.FindRecordById(collections.CollectionMihomoInstances, id)
	if err != nil || rec == nil {
		return nil
	}
	rec.Set("proxy_import_layout", "")
	return s.app.Save(rec)
}

// FindSecretReferences 返回所有引用了指定密钥 ID 的 mihomo 实例名称（供 secret.Service 删除前检查，S13）。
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
		return nil, ErrNotFound
	}
	dto := s.recordToDTO(ctx, rec)
	return &dto, nil
}

// ResolveInstance 解析实例标识（遵循 qa.md Q3）：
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
	if exists, err := s.nameExists(col, name, ""); err != nil {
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

	if in.AutoApplySubscriptions != nil && *in.AutoApplySubscriptions {
		return nil, fmt.Errorf("%w: auto_apply_subscriptions requires proxy_mode=full", ErrInvalidInput)
	}
	speedtestURL, err := ValidateSpeedtestURL(in.SpeedtestURL.Value, true)
	if err != nil {
		return nil, err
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
	rec.Set("proxy_mode", "off")
	rec.Set("auto_apply_subscriptions", false)
	rec.Set("speedtest_url", speedtestURL)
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

// UpdateInstance 更新 mihomo 实例配置，并触发 Hub 自动重连及下游钩子同步。
func (s *Service) UpdateInstance(ctx context.Context, actor, ip, id string, in InstanceInput) (*InstanceDTO, error) {
	rec, err := s.app.FindRecordById(collections.CollectionMihomoInstances, id)
	if err != nil {
		return nil, ErrNotFound
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = rec.GetString("name")
	}
	ctrlURL := rec.GetString("controller_url")
	if strings.TrimSpace(in.ControllerURL) != "" {
		ctrlURL, err = ValidateControllerURL(in.ControllerURL)
		if err != nil {
			return nil, err
		}
	}
	// M6：未传 secret 字段时保留原值；显式传 "" 或 null 时清空，传非空 ID 时校验并更新。
	secretID := rec.GetString("secret")
	if in.Secret.Set {
		secretID = strings.TrimSpace(in.Secret.Value)
		if err := s.validateSecretRef(ctx, secretID); err != nil {
			return nil, err
		}
	}
	configPath := rec.GetString("config_path")
	if in.ConfigPath.Set {
		configPath = strings.TrimSpace(in.ConfigPath.Value)
	}
	reloadPath := rec.GetString("reload_path")
	if in.ReloadPath.Set {
		reloadPath = strings.TrimSpace(in.ReloadPath.Value)
	}
	speedtestURL := rec.GetString("speedtest_url")
	if in.SpeedtestURL.Set {
		validated, vErr := ValidateSpeedtestURL(in.SpeedtestURL.Value, true)
		if vErr != nil {
			return nil, vErr
		}
		speedtestURL = validated
	}

	col := rec.Collection()
	if exists, err := s.nameExists(col, name, rec.Id); err != nil {
		return nil, err
	} else if exists {
		return nil, fmt.Errorf("%w: mihomo instance name %q already exists", ErrConflict, name)
	}

	prevManageConfig := rec.GetBool("manage_config")
	prevAutoApplyOwned := rec.GetBool("auto_apply_owned")
	prevSampleIntervalMS := NormalizeSampleIntervalMS(rec.GetInt("sample_interval_ms"))
	prevConfigPath := strings.TrimSpace(rec.GetString("config_path"))
	prevReloadPath := strings.TrimSpace(rec.GetString("reload_path"))
	configPathChanged := configPath != prevConfigPath || reloadPath != prevReloadPath

	finalSampleIntervalMS := prevSampleIntervalMS
	if in.SampleIntervalMS != nil {
		validatedInterval, iErr := ValidateSampleIntervalMS(*in.SampleIntervalMS)
		if iErr != nil {
			return nil, iErr
		}
		finalSampleIntervalMS = validatedInterval
	}

	finalManageConfig := prevManageConfig
	if in.ManageConfig != nil {
		finalManageConfig = *in.ManageConfig
	}
	finalProxyMode := strings.ToLower(strings.TrimSpace(rec.GetString("proxy_mode")))
	if finalProxyMode != "full" {
		finalProxyMode = "off"
	}

	// M4 #1 & #2：先执行复位（关闭 manage_config 或修改 config_path/reload_path 时强制退回 off 并清空基线），
	// 再校验 auto_apply_subscriptions 必须要求最终 proxy_mode == full，防止同请求绕过不变量。
	if !finalManageConfig || configPathChanged {
		finalProxyMode = "off"
		rec.Set("proxy_mode", "off")
		rec.Set("auto_apply_subscriptions", false)
		if configPathChanged {
			rec.Set("last_proxy_apply_sha256", "")
			rec.Set("last_proxy_apply_state", nil)
		}
	}
	if in.AutoApplySubscriptions != nil {
		if *in.AutoApplySubscriptions && finalProxyMode != "full" {
			return nil, fmt.Errorf("%w: auto_apply_subscriptions requires proxy_mode=full", ErrInvalidInput)
		}
		rec.Set("auto_apply_subscriptions", *in.AutoApplySubscriptions)
	}

	rec.Set("name", name)
	rec.Set("controller_url", ctrlURL)
	rec.Set("secret", secretID)
	rec.Set("config_path", configPath)
	rec.Set("reload_path", reloadPath)
	rec.Set("speedtest_url", speedtestURL)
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

	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("update mihomo instance: %w", err)
	}

	if configPathChanged {
		s.hooksMu.RLock()
		hooks := append([]InstanceHooks(nil), s.hooks...)
		s.hooksMu.RUnlock()
		for _, h := range hooks {
			if h.OnConfigPathChanged != nil {
				h.OnConfigPathChanged(rec.Id)
			}
		}
	}

	dto := s.recordToDTO(ctx, rec)
	unlockNotify := s.lockInstanceNotify(rec.Id)
	if freshRec, findErr := s.app.FindRecordById(collections.CollectionMihomoInstances, rec.Id); findErr == nil {
		dto = s.recordToDTO(ctx, freshRec)
		if s.gwCache != nil {
			s.gwCache.invalidateInstance(rec.Id)
		}
		s.hub.NotifyInstanceChanged(rec.Id)
		s.notifyChanged(dto)
	}
	unlockNotify()
	auditDetail := map[string]any{
		"name":            dto.Name,
		"controller_url":  dto.ControllerURL,
		"enabled":         dto.Enabled,
		"collect_traffic": dto.CollectTraffic,
		"sample_interval_ms": map[string]any{
			"from": prevSampleIntervalMS,
			"to":   dto.SampleIntervalMS,
		},
		"manage_config": map[string]any{
			"from": prevManageConfig,
			"to":   dto.ManageConfig,
		},
		"auto_apply_owned": map[string]any{
			"from": prevAutoApplyOwned,
			"to":   dto.AutoApplyOwned,
		},
		"has_secret": dto.Secret != "",
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "mihomo.instance.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: auditDetail,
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

func (s *Service) recordToDTO(ctx context.Context, r *core.Record) InstanceDTO {
	secID := r.GetString("secret")
	secName := ""
	if secID != "" && s.secrets != nil {
		if meta, err := s.secrets.Get(ctx, secID); err == nil && meta != nil {
			secName = meta.Name
		}
	}
	proxyMode := strings.TrimSpace(r.GetString("proxy_mode"))
	if proxyMode == "" {
		proxyMode = "off"
	}
	rawCtrlURL := r.GetString("controller_url")
	_, ctrlURLErr := ValidateControllerURL(rawCtrlURL)
	return InstanceDTO{
		ID:                       r.Id,
		Name:                     r.GetString("name"),
		ControllerURL:            rawCtrlURL,
		ControllerURLNeedsResave: ctrlURLErr != nil,
		Secret:                   secID,
		SecretName:               secName,
		ConfigPath:               r.GetString("config_path"),
		ReloadPath:               r.GetString("reload_path"),
		ManageConfig:             r.GetBool("manage_config"),
		AutoApplyOwned:           r.GetBool("auto_apply_owned"),
		ProxyMode:                proxyMode,
		AutoApplySubscriptions:   r.GetBool("auto_apply_subscriptions"),
		LastProxyApplySHA256:     r.GetString("last_proxy_apply_sha256"),
		SpeedtestURL:             r.GetString("speedtest_url"),
		Enabled:                  r.GetBool("enabled"),
		CollectTraffic:           r.GetBool("collect_traffic"),
		SampleIntervalMS:         NormalizeSampleIntervalMS(r.GetInt("sample_interval_ms")),
		Created:                  r.GetString("created"),
		Updated:                  r.GetString("updated"),
	}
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
