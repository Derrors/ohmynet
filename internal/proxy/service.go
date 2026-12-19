package proxy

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
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	defaultPlanTTL                     = 10 * time.Minute
	maxPlanEntries                     = 64
	maxPlansPerInstance                = 2
	maxPlanTotalBytes                  = 32 << 20 // 32 MiB
	pendingInstanceCleanupsSettingsKey = "ohmynet.proxy.pending_instance_cleanups"
)

// SecretStore 定义 proxy 模块依赖的最小密钥库接口（所有密钥限定 kind="proxy"）。
type SecretStore interface {
	Create(ctx context.Context, actor, ip string, in secret.CreateInput) (*secret.Metadata, error)
	Update(ctx context.Context, actor, ip, id string, in secret.UpdateInput) (*secret.Metadata, error)
	Delete(ctx context.Context, actor, ip, id string) error
	Get(ctx context.Context, id string) (*secret.Metadata, error)
	List(ctx context.Context) ([]secret.Metadata, error)
	Resolve(ctx context.Context, id string) (string, error)
	ResolveWithRevision(ctx context.Context, id string) (string, secret.ValueRevision, error)
	ValueRevisionInApp(app core.App, id string) (secret.ValueRevision, error)
}

// ConfigSnapshotSummary 描述 mihomo_config 加密快照元数据（不含正文）。
type ConfigSnapshotSummary struct {
	ID          string `json:"id"`
	Target      string `json:"target"`
	ContentHash string `json:"content_hash"`
	Encrypted   bool   `json:"encrypted"`
	Parent      string `json:"parent"`
	CreatedBy   string `json:"created_by"`
	AppliedAt   string `json:"applied_at,omitempty"`
	Note        string `json:"note"`
	Created     string `json:"created"`
}

// ConfigSnapshotBundle 表示从 mihomo_config 解密得到的多文件快照内容（仅驻留内存）。
type ConfigSnapshotBundle struct {
	Version       int
	ConfigYAML    string
	ProviderFiles map[string]string
}

// ConfigApplySpec 表示 proxy 模块提交给 mihomo_config 模块执行的写入规范。
type ConfigApplySpec struct {
	PlanID                 string
	InstanceID             string
	Mode                   string // proxy_full | proxy_rollback
	ExpectedConfigSHA256   string
	ExpectedProviderSHA256 map[string]string
	NewConfigBytes         []byte
	DesiredProviderFiles   map[string][]byte
	ExpectedProviderCounts map[string]int
	ExpectedRuleCount      int
	SnapshotNote           string
	AuditAction            string
	AuditDetail            map[string]any
}

// MihomoConfigBridge 定义 proxy 模块访问 mihomo_config 写能力、加密快照与托管 rule_direct 的最小接口。
// 通过该接口由 core/server 注入 managed.Service 适配器，使 internal/proxy 完全不导入 internal/mihomo/managed。
type MihomoConfigBridge interface {
	ReadConfigAndProviders(ctx context.Context, instanceID string) (configBytes []byte, configSHA string, providerFiles map[string][]byte, providerSHAs map[string]string, err error)
	ReadConfigAndProviderSHAs(ctx context.Context, instanceID string) (configSHA string, providerSHAs map[string]string, err error)
	ReplaceTopLevelSections(raw []byte, desiredSections map[string]string, sectionPresent map[string]bool) (newBytes []byte, afterSHA string, err error)
	ExtractTopLevelSections(raw []byte, keys []string) (sections map[string]string, present map[string]bool, err error)
	ExecuteProxyFull(ctx context.Context, actor, ip string, spec ConfigApplySpec) (*reconcile.Result, error)
	ListSnapshots(ctx context.Context, instanceID string) ([]ConfigSnapshotSummary, error)
	ReadSnapshotBundle(ctx context.Context, instanceID, snapshotID string) (*ConfigSnapshotBundle, *ConfigSnapshotSummary, error)
	ListEnabledDirectRules(ctx context.Context, instanceID string) ([]ManagedDirectRule, error)
	ListUnknownProviderFiles(ctx context.Context, instanceID string, desiredFiles map[string]bool) ([]string, error)
}

// WarnDeployedArtifactSaveFailed 表示已应用配置，但加密已部署记录保存失败（后续可按哈希补建或重新应用刷新）。
const WarnDeployedArtifactSaveFailed = "proxy.deployed_artifact_save_failed"

// ProxyApplyState 持久化在 proxy_instance_settings.last_apply_state 字段中（节点数基线 / 托管文件清单 / 已部署记录引用 / 最近一次应用告警）。
type ProxyApplyState struct {
	ManagedProviderFiles []string                `json:"managed_provider_files,omitempty"`
	ProviderNodeCounts   map[string]int          `json:"provider_node_counts,omitempty"`
	DeployedRef          string                  `json:"deployed_ref,omitempty"`
	DeployedAt           string                  `json:"deployed_at,omitempty"`
	LastApplyWarnings    []reconcile.StepWarning `json:"last_apply_warnings,omitempty"`
	LastApplyWarningsAt  string                  `json:"last_apply_warnings_at,omitempty"`
}

type applyWarningsEntry struct {
	warnings []reconcile.StepWarning
	at       string
	seq      uint64
}

// ServiceConfig 配置 proxy 模块服务。
type ServiceConfig struct {
	App                 core.App
	MasterKey           *secret.MasterKey
	NetMgr              *netx.Manager
	Secrets             SecretStore
	Audit               audit.Recorder
	MihomoInstances     MihomoInstanceReader
	MihomoConfig        MihomoConfigBridge
	RuntimeConsole      RuntimeConsoleBridge
	UserLookup          streamguard.UserLookupFunc
	DeviceLookup        func(ctx context.Context, deviceID string) (name string, exists bool, err error)
	Notifier            notify.Notifier
	Fetcher             *SubscriptionFetcher
	PlaceholderKeywords []string
	Logger              *slog.Logger
	PlanTTL             time.Duration
	Now                 func() time.Time
}

// Service 管理代理配置（订阅、快照、手动节点、策略组、规则、导入往返校验、预览、Apply、控制台与按设备订阅）。
type Service struct {
	app                   core.App
	masterKey             *secret.MasterKey
	netMgr                *netx.Manager
	redactKey             []byte
	secrets               SecretStore
	audit                 audit.Recorder
	instances             MihomoInstanceReader
	mihomoConfig          MihomoConfigBridge
	runtimeConsole        RuntimeConsoleBridge
	deviceLookup          func(ctx context.Context, deviceID string) (name string, exists bool, err error)
	notifier              notify.Notifier
	fetcher               *SubscriptionFetcher
	placeholderKeywords   []string
	logger                *slog.Logger
	planTTL               time.Duration
	beforeRefreshCommitTx func() // 仅单测使用的提交事务前屏障钩子，生产恒为 nil
	now                   func() time.Time

	console                         *consoleState
	subLimit                        *subFailRateLimiter
	subLocalWarn                    *netx.PeerWarnDeduper
	subCache                        *deviceSubCache
	subPanic                        func()              // 仅供内部单测注入 /sub/ handler panic 验证脱敏恢复
	beforeSaveDeployedHook          func(instID string) // 仅供内部单测注入 Apply 与自动应用交错同步点
	beforeSubFetchUpdate            func(subID string)  // 仅供内部单测在拉取统计定向 UPDATE 前注入并发轮换/停用
	beforeApplySettingsTxHook       func(instID string) // 仅供并发测试在 ApplyInstanceSettings 持锁后进入事务前注入同步点
	beforeAdvanceApplySHAHook       func(instID string) // 仅供并发测试在 AdvanceProxyApplySHA 进入事务前注入同步点
	beforeSaveFullApplyStateHook    func(instID string) // 仅供并发测试在 SaveProxyFullApplyState 进入事务前注入同步点
	beforeImportRoundTripSaveHook   func(instID string) // 仅供并发测试在导入往返结果写回前注入同步点
	beforeRecordApplyWarningsTxHook func(instID string) // 仅供并发测试在 RecordApplyWarnings 进入事务前注入同步点
	onInstanceLockContendedHook     func(instID string) // 仅供并发测试观察第二个调用方在实例锁上进入等待

	instLocksMu sync.Mutex
	instLocks   map[string]*sync.Mutex

	sourceRefreshMu    sync.Mutex
	sourceRefreshLocks map[string]*sourceRefreshSlot

	applyWarningsMu          sync.RWMutex
	applyWarnings            map[string]applyWarningsEntry
	applyWarningsClearedUpTo map[string]uint64

	pendingCleanupMu sync.Mutex

	dirtyMu    sync.RWMutex
	dirtyInst  map[string]bool
	cleanKnown map[string]bool

	plans *planstore.Store[*pendingProxyPlan]
	sched schedule.Runner
}

// NewService 创建 proxy 模块服务实例。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.App == nil {
		return nil, errors.New("proxy service requires app")
	}
	if cfg.MasterKey == nil || len(cfg.MasterKey.Bytes) != secret.MasterKeySize {
		return nil, errors.New("proxy service requires valid master key")
	}
	if cfg.MihomoInstances == nil {
		return nil, errors.New("proxy service requires mihomo instance reader")
	}
	if cfg.UserLookup == nil {
		return nil, errors.New("proxy service requires UserLookup")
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
	fetcher := cfg.Fetcher
	if fetcher == nil {
		fetcher = NewSubscriptionFetcher(cfg.NetMgr, nil)
	}
	notifier := cfg.Notifier
	if notifier == nil {
		notifier = notify.NewAuditLogNotifier(cfg.Audit, logger)
	}
	return &Service{
		app:                      cfg.App,
		masterKey:                cfg.MasterKey,
		netMgr:                   cfg.NetMgr,
		redactKey:                DeriveRedactHMACKey(cfg.MasterKey),
		secrets:                  cfg.Secrets,
		audit:                    cfg.Audit,
		instances:                cfg.MihomoInstances,
		mihomoConfig:             cfg.MihomoConfig,
		runtimeConsole:           cfg.RuntimeConsole,
		deviceLookup:             cfg.DeviceLookup,
		notifier:                 notifier,
		fetcher:                  fetcher,
		placeholderKeywords:      append([]string(nil), cfg.PlaceholderKeywords...),
		logger:                   logger,
		planTTL:                  planTTL,
		now:                      nowFn,
		console:                  newConsoleState(cfg.UserLookup, nowFn),
		subLimit:                 newSubFailRateLimiter(subRateLimiterMaxKeys),
		subLocalWarn:             netx.NewPeerWarnDeduper(subLocalWarnWindow, subLocalWarnMaxKeys),
		subCache:                 newDeviceSubCache(deviceSubCacheMaxEntries, deviceSubCacheMaxBytes),
		instLocks:                make(map[string]*sync.Mutex),
		sourceRefreshLocks:       make(map[string]*sourceRefreshSlot),
		applyWarnings:            make(map[string]applyWarningsEntry),
		applyWarningsClearedUpTo: make(map[string]uint64),
		dirtyInst:                make(map[string]bool),
		cleanKnown:               make(map[string]bool),
		plans: planstore.New(planstore.Config[*pendingProxyPlan]{
			TTL:           planTTL,
			MaxEntries:    maxPlanEntries,
			MaxPerScope:   maxPlansPerInstance,
			MaxTotalBytes: maxPlanTotalBytes,
			SizeFunc:      pendingProxyPlanSize,
			Now:           nowFn,
		}),
	}, nil
}

// InstanceProxyStatus 汇总单个 mihomo 实例的代理接管状态（供实例接管页、控制台与 Exposure 页展示）。
type InstanceProxyStatus struct {
	InstanceID             string                  `json:"instance_id"`
	InstanceName           string                  `json:"instance_name"`
	ManageConfig           bool                    `json:"manage_config"`
	ProxyMode              string                  `json:"proxy_mode"`
	AutoApplySubscriptions bool                    `json:"auto_apply_subscriptions"`
	SpeedtestURL           string                  `json:"speedtest_url,omitempty"`
	EffectiveSpeedtestURL  string                  `json:"effective_speedtest_url"`
	LastProxyApplySHA256   string                  `json:"last_proxy_apply_sha256,omitempty"`
	CurrentConfigSHA256    string                  `json:"current_config_sha256,omitempty"`
	ExternallyModified     bool                    `json:"externally_modified"`
	CanEnableFull          bool                    `json:"can_enable_full"`
	LatestImportID         string                  `json:"latest_import_id,omitempty"`
	LatestImportAt         string                  `json:"latest_import_at,omitempty"`
	LatestRoundTripOK      bool                    `json:"latest_round_trip_ok"`
	Counts                 ImportCounts            `json:"counts"`
	HasPendingChanges      bool                    `json:"has_pending_changes"`
	PendingError           string                  `json:"pending_error,omitempty"`
	LastApplyWarnings      []reconcile.StepWarning `json:"last_apply_warnings,omitempty"`
	LastApplyWarningsAt    string                  `json:"last_apply_warnings_at,omitempty"`
}

// GetInstanceStatus 查询实例当前的代理配置接管状态（只读）。
func (s *Service) GetInstanceStatus(ctx context.Context, instanceID string) (*InstanceProxyStatus, error) {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	instSettings, err := s.getInstanceSettings(s.app, inst.ID)
	if err != nil {
		return nil, fmt.Errorf("read proxy instance settings: %w", err)
	}
	mode := instSettings.ProxyMode
	speedtestURL := instSettings.SpeedtestURL
	effectiveSpeedtestURL := speedtestURL
	if effectiveSpeedtestURL == "" {
		effectiveSpeedtestURL = mihomo.DefaultSpeedtestURL
	}
	st := &InstanceProxyStatus{
		InstanceID:             inst.ID,
		InstanceName:           inst.Name,
		ManageConfig:           inst.ManageConfig,
		ProxyMode:              mode,
		AutoApplySubscriptions: instSettings.AutoApplySubscriptions,
		SpeedtestURL:           speedtestURL,
		EffectiveSpeedtestURL:  effectiveSpeedtestURL,
		LastProxyApplySHA256:   instSettings.LastApplySHA256,
		LastApplyWarnings:      cloneStepWarnings(instSettings.LastApplyState.LastApplyWarnings),
		LastApplyWarningsAt:    strings.TrimSpace(instSettings.LastApplyState.LastApplyWarningsAt),
	}
	if len(st.LastApplyWarnings) == 0 {
		if memWarns, memAt := s.getMemoryApplyWarnings(inst.ID); len(memWarns) > 0 {
			st.LastApplyWarnings = memWarns
			st.LastApplyWarningsAt = memAt
		}
	}

	var (
		srcs  []*core.Record
		mns   []*core.Record
		grps  []*core.Record
		rps   []*core.Record
		rules []*core.Record
	)
	if list, err := s.listSourceRecords(inst.ID); err == nil {
		srcs = list
		st.Counts.Sources = len(list)
	}
	if list, err := s.listManualNodeRecords(inst.ID); err == nil {
		mns = list
		st.Counts.ManualNodes = len(list)
	}
	if list, err := s.listGroupRecords(inst.ID); err == nil {
		grps = list
		st.Counts.Groups = len(list)
	}
	if list, err := s.listRuleProviderRecords(inst.ID); err == nil {
		rps = list
		st.Counts.RuleProviders = len(list)
	}
	if list, err := s.listRuleRecords(inst.ID); err == nil {
		rules = list
		st.Counts.Rules = len(list)
	}

	var (
		curProvSHAs map[string]string
		readErr     error
	)
	if s.mihomoConfig != nil {
		if mds, err := s.mihomoConfig.ListEnabledDirectRules(ctx, inst.ID); err == nil {
			st.Counts.ManagedRules = len(mds)
		}
		if st.ManageConfig {
			if curSHA, provSHAs, err := s.mihomoConfig.ReadConfigAndProviderSHAs(ctx, inst.ID); err == nil {
				st.CurrentConfigSHA256 = curSHA
				curProvSHAs = provSHAs
				if st.LastProxyApplySHA256 != "" && curSHA != st.LastProxyApplySHA256 {
					st.ExternallyModified = true
				}
			} else {
				readErr = err
			}
		}
	}

	importMatchesDisk := false
	if latestImp, err := s.latestImportRecord(inst.ID); err == nil && latestImp != nil {
		st.LatestImportID = latestImp.Id
		st.LatestImportAt = latestImp.GetString("imported_at")
		st.LatestRoundTripOK = latestImp.GetBool("round_trip_ok")
		if st.LatestRoundTripOK {
			impSHA := strings.TrimSpace(latestImp.GetString("source_sha256"))
			importMatchesDisk = impSHA != "" && (st.CurrentConfigSHA256 == "" || impSHA == st.CurrentConfigSHA256)
		}
	}
	st.CanEnableFull = st.ManageConfig && st.LatestRoundTripOK && importMatchesDisk

	// 轻量判定待应用变更：不再在每次状态轮询时触发完整编译、YAML 重解析与 unified diff（完整 diff 保留在 Preview 接口）。
	if mode == ProxyModeFull && st.ManageConfig && s.mihomoConfig != nil {
		if readErr != nil {
			st.PendingError = readErr.Error()
		} else {
			st.HasPendingChanges = s.hasLightweightPendingChanges(inst, instSettings, st, curProvSHAs, srcs, mns, grps, rps, rules)
		}
	}
	return st, nil
}

// SwitchProxyMode 切换实例的 proxy_mode（off <-> full）。
// 切换到 full 前强制校验：manage_config=true、最近一次导入通过往返等价校验且磁盘 config.yaml 哈希未变化；
// 实际写回在数据库事务内重读实例与设置并复核前置条件，防止覆盖并发实例更新触发的复位。
func (s *Service) SwitchProxyMode(ctx context.Context, actor, ip, instanceID, targetMode string) (*InstanceProxyStatus, error) {
	mode := strings.ToLower(strings.TrimSpace(targetMode))
	if mode != ProxyModeOff && mode != ProxyModeFull {
		return nil, fmt.Errorf("%w: proxy_mode must be 'off' or 'full'", ErrInvalidInput)
	}
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}
	lock := s.instanceLock(inst.ID)
	s.acquireInstanceLock(inst.ID, lock)

	inst, err = s.getInstance(ctx, inst.ID)
	if err != nil {
		lock.Unlock()
		return nil, err
	}

	var curSHA string
	if mode == ProxyModeFull {
		if !inst.ManageConfig {
			lock.Unlock()
			return nil, ErrManageConfigRequired
		}
		latestImp, err := s.latestImportRecord(inst.ID)
		if err != nil || latestImp == nil || !latestImp.GetBool("round_trip_ok") {
			lock.Unlock()
			return nil, fmt.Errorf("%w: latest import must pass round-trip equivalence check before enabling full mode", ErrImportRequired)
		}
		// 切换 full 模式前核对当前磁盘 config.yaml 哈希是否仍等于最近一次通过往返校验的导入哈希；
		// 若导入后文件被改动过，必须重新导入并再次验证往返等价（返回 409）。
		if s.mihomoConfig != nil {
			var rErr error
			curSHA, _, rErr = s.mihomoConfig.ReadConfigAndProviderSHAs(ctx, inst.ID)
			if rErr != nil {
				lock.Unlock()
				return nil, fmt.Errorf("read current config before enabling full mode: %w", rErr)
			}
			impSHA := strings.TrimSpace(latestImp.GetString("source_sha256"))
			if impSHA == "" || curSHA != impSHA {
				lock.Unlock()
				return nil, fmt.Errorf("%w: config file changed since last import (imported=%s, current=%s); please re-import before enabling full mode", ErrImportRequired, impSHA, curSHA)
			}
		}
	}

	var (
		prevMode        string
		oldDeployedRef  string
		modeOffResetSeq uint64
		instName        = inst.Name
	)
	if txErr := s.app.RunInTransaction(func(txApp core.App) error {
		txInst, iErr := s.getInstanceInTx(ctx, txApp, inst.ID)
		if iErr != nil {
			return iErr
		}
		instName = txInst.Name
		if mode == ProxyModeFull {
			if !txInst.ManageConfig {
				return ErrManageConfigRequired
			}
			if strings.TrimSpace(txInst.ConfigPath) != strings.TrimSpace(inst.ConfigPath) ||
				strings.TrimSpace(txInst.ReloadPath) != strings.TrimSpace(inst.ReloadPath) {
				return fmt.Errorf("%w: instance config path changed; please re-import before enabling full mode", ErrImportRequired)
			}
			txImp, impErr := s.latestImportRecordInApp(txApp, txInst.ID)
			if impErr != nil || txImp == nil || !txImp.GetBool("round_trip_ok") {
				return fmt.Errorf("%w: latest import must pass round-trip equivalence check before enabling full mode", ErrImportRequired)
			}
			if curSHA != "" && strings.TrimSpace(txImp.GetString("source_sha256")) != curSHA {
				return fmt.Errorf("%w: config file changed since last import; please re-import before enabling full mode", ErrImportRequired)
			}
		}

		_, uErr := s.upsertInstanceSettingsInTx(txApp, txInst.ID, func(rec *core.Record, cur InstanceSettings) (bool, error) {
			prevMode = cur.ProxyMode
			rec.Set("proxy_mode", mode)
			if mode == ProxyModeFull {
				if curSHA != "" && cur.LastApplySHA256 == "" {
					rec.Set("last_apply_sha256", curSHA)
				}
			} else {
				rec.Set("auto_apply_subscriptions", false)
				// 切出 full 模式时清空 deployed_ref 与历史应用告警，避免后续重导再切回 full 下发旧记录或残留不可操作告警。
				st := cur.LastApplyState
				if strings.TrimSpace(st.DeployedRef) != "" || st.DeployedAt != "" ||
					len(st.LastApplyWarnings) > 0 || st.LastApplyWarningsAt != "" {
					oldDeployedRef = strings.TrimSpace(st.DeployedRef)
					st.DeployedRef = ""
					st.DeployedAt = ""
					st.LastApplyWarnings = nil
					st.LastApplyWarningsAt = ""
					rec.Set("last_apply_state", st)
				}
				modeOffResetSeq = mihomo.NextInstanceMutationSeq()
			}
			return true, nil
		})
		return uErr
	}); txErr != nil {
		lock.Unlock()
		return nil, txErr
	}

	if mode == ProxyModeOff {
		s.clearMemoryApplyWarningsUpTo(inst.ID, modeOffResetSeq)
		if oldDeployedRef != "" && s.secrets != nil {
			_ = s.secrets.Delete(ctx, actor, ip, oldDeployedRef)
		}
		if cleanErr := s.cleanupDeployedArtifactSecrets(ctx, actor, ip, inst.ID, ""); cleanErr != nil && s.logger != nil {
			s.logger.Warn("failed to clean up proxy deployed artifact secrets on mode off", "instance_id", inst.ID, "error", cleanErr)
		}
		s.invalidateDeviceSubCacheForInstance(inst.ID)
	} else {
		s.clearInstanceDirty(inst.ID)
		s.invalidateDeviceSubCacheForInstance(inst.ID)
	}
	lock.Unlock()

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.instance.mode",
		Target: inst.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_name": instName,
			"from":          prevMode,
			"to":            mode,
		},
		IP: ip,
	})
	return s.GetInstanceStatus(ctx, inst.ID)
}

// InstanceSettingsInput 表示实例级代理设置的部分更新输入。
type InstanceSettingsInput struct {
	AutoApplySubscriptions *bool   `json:"auto_apply_subscriptions,omitempty"`
	SpeedtestURL           *string `json:"speedtest_url,omitempty"`
}

// ApplyInstanceSettings 更新实例级代理设置（auto_apply_subscriptions 与 speedtest_url）。
// 整个读改写过程受 proxy 实例锁保护，并在数据库事务内重读实例与设置后写回，
// 防止与并发设置更新、模式切换或 mihomo 实例更新复位发生丢更新或覆盖复位。
func (s *Service) ApplyInstanceSettings(ctx context.Context, actor, ip, instanceID string, in InstanceSettingsInput) (*InstanceProxyStatus, error) {
	if in.AutoApplySubscriptions == nil && in.SpeedtestURL == nil {
		return nil, fmt.Errorf("%w: at least one setting field is required", ErrInvalidInput)
	}
	var cleanURL string
	if in.SpeedtestURL != nil {
		validated, vErr := mihomo.ValidateSpeedtestURL(*in.SpeedtestURL, true)
		if vErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, vErr)
		}
		cleanURL = validated
	}

	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil, err
	}

	lock := s.instanceLock(inst.ID)
	s.acquireInstanceLock(inst.ID, lock)

	if s.beforeApplySettingsTxHook != nil {
		s.beforeApplySettingsTxHook(inst.ID)
	}

	var detail map[string]any
	if txErr := s.app.RunInTransaction(func(txApp core.App) error {
		txInst, iErr := s.getInstanceInTx(ctx, txApp, inst.ID)
		if iErr != nil {
			return iErr
		}
		detail = map[string]any{
			"instance_name": txInst.Name,
		}
		_, uErr := s.upsertInstanceSettingsInTx(txApp, txInst.ID, func(rec *core.Record, cur InstanceSettings) (bool, error) {
			if in.AutoApplySubscriptions != nil {
				autoApplySubs := *in.AutoApplySubscriptions
				if autoApplySubs && (!txInst.ManageConfig || cur.ProxyMode != ProxyModeFull) {
					return false, fmt.Errorf("%w: auto_apply_subscriptions requires proxy_mode=full", ErrReadOnlyMode)
				}
				rec.Set("auto_apply_subscriptions", autoApplySubs)
				detail["auto_apply_subscriptions"] = map[string]bool{"from": cur.AutoApplySubscriptions, "to": autoApplySubs}
			}
			if in.SpeedtestURL != nil {
				rec.Set("speedtest_url", cleanURL)
				detail["speedtest_url"] = map[string]string{"from": cur.SpeedtestURL, "to": cleanURL}
			}
			return true, nil
		})
		return uErr
	}); txErr != nil {
		lock.Unlock()
		return nil, txErr
	}
	lock.Unlock()

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.instance.settings",
		Target: inst.ID,
		Result: audit.ResultOK,
		Detail: detail,
		IP:     ip,
	})
	return s.GetInstanceStatus(ctx, inst.ID)
}

// FindSecretReferences 实现 secret.RefChecker：阻止删除仍被 proxy_sources、proxy_rule_providers 或已部署记录引用的密钥。
func (s *Service) FindSecretReferences(ctx context.Context, secretID string) ([]string, error) {
	sid := strings.TrimSpace(secretID)
	if sid == "" {
		return nil, nil
	}
	var refs []string
	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxySources); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).
			Where(dbx.Or(dbx.HashExp{"url_secret": sid}, dbx.HashExp{"headers_secret": sid})).
			All(&recs); err == nil {
			for _, r := range recs {
				refs = append(refs, fmt.Sprintf("proxy_source:%s", r.GetString("name")))
			}
		}
	}
	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyRuleProviders); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).
			Where(dbx.Or(dbx.HashExp{"url_secret": sid}, dbx.HashExp{"headers_secret": sid})).
			All(&recs); err == nil {
			for _, r := range recs {
				refs = append(refs, fmt.Sprintf("proxy_rule_provider:%s", r.GetString("name")))
			}
		}
	}
	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyInstanceSettings); err == nil {
		var settingsRecs []*core.Record
		if err := s.app.RecordQuery(col).All(&settingsRecs); err == nil {
			for _, sr := range settingsRecs {
				st := decodeProxyApplyState(sr.GetRaw("last_apply_state"))
				if strings.TrimSpace(st.DeployedRef) == sid {
					instID := strings.TrimSpace(sr.GetString("instance"))
					instLabel := instID
					if inst, iErr := s.getInstance(ctx, instID); iErr == nil && inst != nil && strings.TrimSpace(inst.Name) != "" {
						instLabel = inst.Name
					}
					refs = append(refs, fmt.Sprintf("proxy_deployed_artifact:%s", instLabel))
				}
			}
		}
	}
	return refs, nil
}
