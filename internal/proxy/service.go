package proxy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/settings"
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

// SecretStore 定义 proxy 模块依赖的最小密钥库接口（所有密钥限定 kind="proxy"，D7）。
type SecretStore interface {
	Create(ctx context.Context, actor, ip string, in secret.CreateInput) (*secret.Metadata, error)
	Update(ctx context.Context, actor, ip, id string, in secret.UpdateInput) (*secret.Metadata, error)
	Delete(ctx context.Context, actor, ip, id string) error
	Get(ctx context.Context, id string) (*secret.Metadata, error)
	List(ctx context.Context) ([]secret.Metadata, error)
	Resolve(ctx context.Context, id string) (string, error)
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

// ConfigApplySpec 表示 proxy 模块提交给 mihomo_config 模块执行的写入规范（D2）。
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
// 通过该接口由 core/server 注入 managed.Service 适配器，使 internal/proxy 完全不导入 internal/mihomo/managed（D2、A4 #3）。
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

// ProxyApplyState 映射 mihomo_instances.last_proxy_apply_state 字段（B4 节点数基线 / M9 托管文件清单 / M4b A3 已部署记录引用）。
type ProxyApplyState struct {
	ManagedProviderFiles []string       `json:"managed_provider_files,omitempty"`
	ProviderNodeCounts   map[string]int `json:"provider_node_counts,omitempty"`
	DeployedRef          string         `json:"deployed_ref,omitempty"`
	DeployedAt           string         `json:"deployed_at,omitempty"`
}

// ServiceConfig 配置 proxy 模块服务。
type ServiceConfig struct {
	App            core.App
	MasterKey      *secret.MasterKey
	NetMgr         *netx.Manager
	Secrets        SecretStore
	Audit          audit.Recorder
	MihomoConfig   MihomoConfigBridge
	RuntimeConsole RuntimeConsoleBridge
	UserLookup     func(userID string) (tokenKey string, ok bool)
	DeviceLookup   func(ctx context.Context, deviceID string) (name string, exists bool, err error)
	// ClearImportLayout 可选回调：在实例 config_path/reload_path 变更时清空实例的 proxy_import_layout（Wave 3 经 mihomo.Service 注入；为空时回退直接更新表）。
	ClearImportLayout   func(instanceID string) error
	Notifier            notify.Notifier
	Fetcher             *SubscriptionFetcher
	PlaceholderKeywords []string
	Logger              *slog.Logger
	PlanTTL             time.Duration
	Now                 func() time.Time
}

// Service 管理 M4a/M4b 代理配置（订阅、快照、手动节点、策略组、规则、导入往返校验、预览、Apply、控制台与按设备订阅）。
type Service struct {
	app                 core.App
	masterKey           *secret.MasterKey
	netMgr              *netx.Manager
	redactKey           []byte
	secrets             SecretStore
	audit               audit.Recorder
	mihomoConfig        MihomoConfigBridge
	runtimeConsole      RuntimeConsoleBridge
	deviceLookup        func(ctx context.Context, deviceID string) (name string, exists bool, err error)
	clearImportLayout   func(instanceID string) error
	notifier            notify.Notifier
	fetcher             *SubscriptionFetcher
	placeholderKeywords []string
	logger              *slog.Logger
	planTTL             time.Duration
	now                 func() time.Time

	console                *consoleState
	subLimit               *subFailRateLimiter
	subLocalWarn           *netx.PeerWarnDeduper
	subCache               *deviceSubCache
	subPanic               func()              // 仅供 A4 内部单测注入 /sub/ handler panic 验证脱敏恢复
	beforeSaveDeployedHook func(instID string) // 仅供 M3 内部单测注入 Apply 与自动应用交错同步点
	beforeSubFetchUpdate   func(subID string)  // 仅供 B2 内部单测在拉取统计定向 UPDATE 前注入并发轮换/停用

	instLocksMu sync.Mutex
	instLocks   map[string]*sync.Mutex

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
		app:                 cfg.App,
		masterKey:           cfg.MasterKey,
		netMgr:              cfg.NetMgr,
		redactKey:           DeriveRedactHMACKey(cfg.MasterKey),
		secrets:             cfg.Secrets,
		audit:               cfg.Audit,
		mihomoConfig:        cfg.MihomoConfig,
		runtimeConsole:      cfg.RuntimeConsole,
		deviceLookup:        cfg.DeviceLookup,
		clearImportLayout:   cfg.ClearImportLayout,
		notifier:            notifier,
		fetcher:             fetcher,
		placeholderKeywords: append([]string(nil), cfg.PlaceholderKeywords...),
		logger:              logger,
		planTTL:             planTTL,
		now:                 nowFn,
		console:             newConsoleState(cfg.UserLookup, nowFn),
		subLimit:            newSubFailRateLimiter(subRateLimiterMaxKeys),
		subLocalWarn:        netx.NewPeerWarnDeduper(subLocalWarnWindow, subLocalWarnMaxKeys),
		subCache:            newDeviceSubCache(deviceSubCacheMaxEntries, deviceSubCacheMaxBytes),
		instLocks:           make(map[string]*sync.Mutex),
		dirtyInst:           make(map[string]bool),
		cleanKnown:          make(map[string]bool),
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
	InstanceID             string       `json:"instance_id"`
	InstanceName           string       `json:"instance_name"`
	ManageConfig           bool         `json:"manage_config"`
	ProxyMode              string       `json:"proxy_mode"`
	AutoApplySubscriptions bool         `json:"auto_apply_subscriptions"`
	SpeedtestURL           string       `json:"speedtest_url,omitempty"`
	EffectiveSpeedtestURL  string       `json:"effective_speedtest_url"`
	LastProxyApplySHA256   string       `json:"last_proxy_apply_sha256,omitempty"`
	CurrentConfigSHA256    string       `json:"current_config_sha256,omitempty"`
	ExternallyModified     bool         `json:"externally_modified"`
	CanEnableFull          bool         `json:"can_enable_full"`
	LatestImportID         string       `json:"latest_import_id,omitempty"`
	LatestImportAt         string       `json:"latest_import_at,omitempty"`
	LatestRoundTripOK      bool         `json:"latest_round_trip_ok"`
	Counts                 ImportCounts `json:"counts"`
	HasPendingChanges      bool         `json:"has_pending_changes"`
	PendingError           string       `json:"pending_error,omitempty"`
}

// GetInstanceStatus 查询实例当前的代理配置接管状态（只读）。
func (s *Service) GetInstanceStatus(ctx context.Context, instanceID string) (*InstanceProxyStatus, error) {
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return nil, err
	}
	mode := normalizeProxyMode(inst.GetString("proxy_mode"))
	speedtestURL := strings.TrimSpace(inst.GetString("speedtest_url"))
	effectiveSpeedtestURL := speedtestURL
	if effectiveSpeedtestURL == "" {
		effectiveSpeedtestURL = mihomo.DefaultSpeedtestURL
	}
	st := &InstanceProxyStatus{
		InstanceID:             inst.Id,
		InstanceName:           inst.GetString("name"),
		ManageConfig:           inst.GetBool("manage_config"),
		ProxyMode:              mode,
		AutoApplySubscriptions: inst.GetBool("auto_apply_subscriptions"),
		SpeedtestURL:           speedtestURL,
		EffectiveSpeedtestURL:  effectiveSpeedtestURL,
		LastProxyApplySHA256:   strings.TrimSpace(inst.GetString("last_proxy_apply_sha256")),
	}

	var (
		srcs  []*core.Record
		mns   []*core.Record
		grps  []*core.Record
		rps   []*core.Record
		rules []*core.Record
	)
	if list, err := s.listSourceRecords(inst.Id); err == nil {
		srcs = list
		st.Counts.Sources = len(list)
	}
	if list, err := s.listManualNodeRecords(inst.Id); err == nil {
		mns = list
		st.Counts.ManualNodes = len(list)
	}
	if list, err := s.listGroupRecords(inst.Id); err == nil {
		grps = list
		st.Counts.Groups = len(list)
	}
	if list, err := s.listRuleProviderRecords(inst.Id); err == nil {
		rps = list
		st.Counts.RuleProviders = len(list)
	}
	if list, err := s.listRuleRecords(inst.Id); err == nil {
		rules = list
		st.Counts.Rules = len(list)
	}

	var (
		curProvSHAs map[string]string
		readErr     error
	)
	if s.mihomoConfig != nil {
		if mds, err := s.mihomoConfig.ListEnabledDirectRules(ctx, inst.Id); err == nil {
			st.Counts.ManagedRules = len(mds)
		}
		if st.ManageConfig {
			if curSHA, provSHAs, err := s.mihomoConfig.ReadConfigAndProviderSHAs(ctx, inst.Id); err == nil {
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
	if latestImp, err := s.latestImportRecord(inst.Id); err == nil && latestImp != nil {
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
			st.HasPendingChanges = s.hasLightweightPendingChanges(inst, st, curProvSHAs, srcs, mns, grps, rps, rules)
		}
	}
	return st, nil
}

// SwitchProxyMode 切换实例的 proxy_mode（off <-> full，D3）。
// 切换到 full 前强制校验：manage_config=true 且最近一次导入通过语义往返等价校验（round_trip_ok=true）。
func (s *Service) SwitchProxyMode(ctx context.Context, actor, ip, instanceID, targetMode string) (*InstanceProxyStatus, error) {
	mode := strings.ToLower(strings.TrimSpace(targetMode))
	if mode != ProxyModeOff && mode != ProxyModeFull {
		return nil, fmt.Errorf("%w: proxy_mode must be 'off' or 'full'", ErrInvalidInput)
	}
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return nil, err
	}
	lock := s.instanceLock(inst.Id)
	lock.Lock()
	inst, err = s.findInstance(inst.Id)
	if err != nil {
		lock.Unlock()
		return nil, err
	}
	prevMode := normalizeProxyMode(inst.GetString("proxy_mode"))

	if mode == ProxyModeFull {
		if !inst.GetBool("manage_config") {
			lock.Unlock()
			return nil, ErrManageConfigRequired
		}
		latestImp, err := s.latestImportRecord(inst.Id)
		if err != nil || latestImp == nil || !latestImp.GetBool("round_trip_ok") {
			lock.Unlock()
			return nil, fmt.Errorf("%w: latest import must pass round-trip equivalence check before enabling full mode", ErrImportRequired)
		}
		// M4 #3：切换 full 模式前核对当前磁盘 config.yaml 哈希是否仍等于最近一次通过往返校验的导入哈希；
		// 若导入后文件被改动过，必须重新导入并再次验证往返等价（返回 409）。
		if s.mihomoConfig != nil {
			curSHA, _, rErr := s.mihomoConfig.ReadConfigAndProviderSHAs(ctx, inst.Id)
			if rErr != nil {
				lock.Unlock()
				return nil, fmt.Errorf("read current config before enabling full mode: %w", rErr)
			}
			impSHA := strings.TrimSpace(latestImp.GetString("source_sha256"))
			if impSHA == "" || curSHA != impSHA {
				lock.Unlock()
				return nil, fmt.Errorf("%w: config file changed since last import (imported=%s, current=%s); please re-import before enabling full mode", ErrImportRequired, impSHA, curSHA)
			}
			if strings.TrimSpace(inst.GetString("last_proxy_apply_sha256")) == "" {
				inst.Set("last_proxy_apply_sha256", curSHA)
			}
		}
	}

	inst.Set("proxy_mode", mode)
	var oldDeployedRef string
	if mode == ProxyModeOff {
		inst.Set("auto_apply_subscriptions", false)
		// M10：切出 full 模式时清空 deployed_ref 并删除对应加密记录，避免后续重导再切回 full 下发旧记录。
		st := decodeProxyApplyState(inst.GetRaw("last_proxy_apply_state"))
		if strings.TrimSpace(st.DeployedRef) != "" || st.DeployedAt != "" {
			oldDeployedRef = strings.TrimSpace(st.DeployedRef)
			st.DeployedRef = ""
			st.DeployedAt = ""
			inst.Set("last_proxy_apply_state", st)
		}
	}
	if err := s.app.Save(inst); err != nil {
		lock.Unlock()
		return nil, fmt.Errorf("update instance proxy_mode: %w", err)
	}
	if mode == ProxyModeOff {
		if oldDeployedRef != "" && s.secrets != nil {
			_ = s.secrets.Delete(ctx, actor, ip, oldDeployedRef)
		}
		if cleanErr := s.cleanupDeployedArtifactSecrets(ctx, actor, ip, inst.Id, ""); cleanErr != nil && s.logger != nil {
			s.logger.Warn("failed to clean up proxy deployed artifact secrets on mode off", "instance_id", inst.Id, "error", cleanErr)
		}
		s.invalidateDeviceSubCacheForInstance(inst.Id)
	} else {
		s.clearInstanceDirty(inst.Id)
		s.invalidateDeviceSubCacheForInstance(inst.Id)
	}
	lock.Unlock()

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.instance.mode",
		Target: inst.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_name": inst.GetString("name"),
			"from":          prevMode,
			"to":            mode,
		},
		IP: ip,
	})
	return s.GetInstanceStatus(ctx, inst.Id)
}

// InstanceSettingsInput 表示实例级代理设置的部分更新输入（M4a D6 + M4b A2）。
type InstanceSettingsInput struct {
	AutoApplySubscriptions *bool   `json:"auto_apply_subscriptions,omitempty"`
	SpeedtestURL           *string `json:"speedtest_url,omitempty"`
}

// UpdateInstanceSettings 更新实例级 auto_apply_subscriptions 设置（保留 M4a 既有签名兼容性）。
func (s *Service) UpdateInstanceSettings(ctx context.Context, actor, ip, instanceID string, autoApplySubs bool) (*InstanceProxyStatus, error) {
	return s.ApplyInstanceSettings(ctx, actor, ip, instanceID, InstanceSettingsInput{
		AutoApplySubscriptions: &autoApplySubs,
	})
}

// ApplyInstanceSettings 更新实例级代理设置（auto_apply_subscriptions 与 speedtest_url，M4b A2）。
func (s *Service) ApplyInstanceSettings(ctx context.Context, actor, ip, instanceID string, in InstanceSettingsInput) (*InstanceProxyStatus, error) {
	inst, err := s.findInstance(instanceID)
	if err != nil {
		return nil, err
	}
	if in.AutoApplySubscriptions == nil && in.SpeedtestURL == nil {
		return nil, fmt.Errorf("%w: at least one setting field is required", ErrInvalidInput)
	}
	detail := map[string]any{
		"instance_name": inst.GetString("name"),
	}
	if in.AutoApplySubscriptions != nil {
		autoApplySubs := *in.AutoApplySubscriptions
		if autoApplySubs && normalizeProxyMode(inst.GetString("proxy_mode")) != ProxyModeFull {
			return nil, fmt.Errorf("%w: auto_apply_subscriptions requires proxy_mode=full", ErrReadOnlyMode)
		}
		prev := inst.GetBool("auto_apply_subscriptions")
		inst.Set("auto_apply_subscriptions", autoApplySubs)
		detail["auto_apply_subscriptions"] = map[string]bool{"from": prev, "to": autoApplySubs}
	}
	if in.SpeedtestURL != nil {
		cleanURL, vErr := mihomo.ValidateSpeedtestURL(*in.SpeedtestURL, true)
		if vErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidInput, vErr)
		}
		prevURL := strings.TrimSpace(inst.GetString("speedtest_url"))
		inst.Set("speedtest_url", cleanURL)
		detail["speedtest_url"] = map[string]string{"from": prevURL, "to": cleanURL}
	}
	if err := s.app.Save(inst); err != nil {
		return nil, fmt.Errorf("update proxy instance settings: %w", err)
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.instance.settings",
		Target: inst.Id,
		Result: audit.ResultOK,
		Detail: detail,
		IP:     ip,
	})
	return s.GetInstanceStatus(ctx, inst.Id)
}

// OnInstanceConfigPathChanged 在实例 config_path 或 reload_path 变化后使既有导入记录失效（M4 #2），
// 确保重新开启 full 模式前必须对新配置文件重新执行导入与往返等价校验。
func (s *Service) OnInstanceConfigPathChanged(instanceID string) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxyImports)
	if err != nil {
		return
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"instance": id, "round_trip_ok": true}).
		All(&recs); err != nil {
		return
	}
	for _, r := range recs {
		r.Set("round_trip_ok", false)
		_ = s.app.Save(r)
	}
	if s.clearImportLayout != nil {
		_ = s.clearImportLayout(id)
	} else if inst, findErr := s.app.FindRecordById(collections.CollectionMihomoInstances, id); findErr == nil {
		inst.Set("proxy_import_layout", nil)
		_ = s.app.Save(inst)
	}
	s.markInstanceModelChanged(id)
}

// FindSecretReferences 实现 secret.RefChecker：阻止删除仍被 proxy_sources 或 proxy_rule_providers 引用的密钥。
func (s *Service) FindSecretReferences(_ context.Context, secretID string) ([]string, error) {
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
	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionMihomoInstances); err == nil {
		var insts []*core.Record
		if err := s.app.RecordQuery(col).All(&insts); err == nil {
			for _, inst := range insts {
				st := decodeProxyApplyState(inst.GetRaw("last_proxy_apply_state"))
				if strings.TrimSpace(st.DeployedRef) == sid {
					refs = append(refs, fmt.Sprintf("proxy_deployed_artifact:%s", inst.GetString("name")))
				}
			}
		}
	}
	return refs, nil
}

// OnBeforeDeleteInstance 在删除 mihomo 实例记录之前先持久化待清理标记：
// 若删库成功但后续清理失败或进程中断，下次启动可据此补完；若删库失败则由 OnDeleteAbortedInstance 撤销。
func (s *Service) OnBeforeDeleteInstance(_ context.Context, instanceID string, _ bool) error {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil
	}
	if err := s.markPendingInstanceCleanup(id); err != nil {
		return fmt.Errorf("persist pending proxy cleanup marker for instance %s: %w", id, err)
	}
	return nil
}

// OnDeleteAbortedInstance 在删除 mihomo 实例记录失败时撤销先前登记的待清理标记。
func (s *Service) OnDeleteAbortedInstance(dto mihomo.InstanceDTO) {
	id := strings.TrimSpace(dto.ID)
	if id == "" {
		return
	}
	if err := s.unmarkPendingInstanceCleanup(id); err != nil && s.logger != nil {
		s.logger.Warn("failed to clear pending proxy cleanup marker after aborted instance delete", "instance_id", id, "error", err)
	}
}

// OnAfterDeleteInstance 在 mihomo 实例被删除后级联清理该实例关联的全部 proxy_* 数据、加密已部署记录及未执行 Plan。
// 任意表查询/删除或密钥清理失败都会汇总返回、在审计日志中记录 ResultError，并保留待清理标记待下次启动补完。
func (s *Service) OnAfterDeleteInstance(ctx context.Context, instanceID string, _ bool) error {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil
	}
	return s.cleanupInstanceData(ctx, id, "after_delete")
}

// RecoverPendingInstanceCleanups 在启动时扫描并补完上次实例删除后未完成（或被中断）的 proxy 级联清理任务。
// 若标记对应的 mihomo 实例记录仍存在（说明在删库前崩溃），仅清除无效标记而不触碰任何数据。
func (s *Service) RecoverPendingInstanceCleanups(ctx context.Context) error {
	pending, err := s.listPendingInstanceCleanups()
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("failed to load pending proxy instance cleanups", "error", err)
		}
		return err
	}
	if len(pending) == 0 {
		return nil
	}
	var errs []error
	for _, id := range pending {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if _, findErr := s.app.FindRecordById(collections.CollectionMihomoInstances, id); findErr == nil {
			// 实例记录仍在，说明删除未落库；撤销残留标记并保留业务数据。
			if clearErr := s.unmarkPendingInstanceCleanup(id); clearErr != nil {
				errs = append(errs, fmt.Errorf("clear stale proxy cleanup marker for live instance %s: %w", id, clearErr))
			}
			continue
		} else if !errors.Is(findErr, sql.ErrNoRows) {
			errs = append(errs, fmt.Errorf("check mihomo instance %s existence before proxy cleanup recovery: %w", id, findErr))
			continue
		}
		if cleanErr := s.cleanupInstanceData(ctx, id, "startup_recovery"); cleanErr != nil {
			errs = append(errs, fmt.Errorf("recover proxy cleanup for instance %s: %w", id, cleanErr))
		}
	}
	return errors.Join(errs...)
}

func (s *Service) cleanupInstanceData(ctx context.Context, id, trigger string) error {
	lock := s.instanceLock(id)
	lock.Lock()
	defer lock.Unlock()

	var errs []error

	// 先删除该实例下全部来源关联的快照，再删其他表；单步失败不中断其余表的尽力清理，但所有错误均汇总上报。
	srcs, srcErr := s.listSourceRecords(id)
	if srcErr != nil {
		errs = append(errs, fmt.Errorf("list proxy_sources for instance %s: %w", id, srcErr))
	} else if len(srcs) > 0 {
		snapCol, colErr := s.app.FindCollectionByNameOrId(collections.CollectionProxySnapshots)
		if colErr != nil {
			errs = append(errs, fmt.Errorf("find %s collection: %w", collections.CollectionProxySnapshots, colErr))
		} else {
			for _, src := range srcs {
				var snaps []*core.Record
				if qErr := s.app.RecordQuery(snapCol).Where(dbx.HashExp{"source": src.Id}).All(&snaps); qErr != nil {
					errs = append(errs, fmt.Errorf("list %s for source %s: %w", collections.CollectionProxySnapshots, src.Id, qErr))
					continue
				}
				for _, sn := range snaps {
					if delErr := s.app.Delete(sn); delErr != nil && !errors.Is(delErr, sql.ErrNoRows) {
						errs = append(errs, fmt.Errorf("delete %s %s: %w", collections.CollectionProxySnapshots, sn.Id, delErr))
					}
				}
			}
		}
	}

	for _, colName := range []string{
		collections.CollectionProxyDeviceSubscriptions,
		collections.CollectionProxyImports,
		collections.CollectionProxyRules,
		collections.CollectionProxyRuleProviders,
		collections.CollectionProxyGroups,
		collections.CollectionProxyNodesManual,
		collections.CollectionProxySources,
	} {
		col, colErr := s.app.FindCollectionByNameOrId(colName)
		if colErr != nil {
			errs = append(errs, fmt.Errorf("find %s collection: %w", colName, colErr))
			continue
		}
		var recs []*core.Record
		if qErr := s.app.RecordQuery(col).Where(dbx.HashExp{"instance": id}).All(&recs); qErr != nil {
			errs = append(errs, fmt.Errorf("list %s for instance %s: %w", colName, id, qErr))
			continue
		}
		for _, r := range recs {
			if delErr := s.app.Delete(r); delErr != nil && !errors.Is(delErr, sql.ErrNoRows) {
				errs = append(errs, fmt.Errorf("delete %s %s: %w", colName, r.Id, delErr))
			}
		}
	}

	s.plans.DeleteScope(id)
	s.invalidateDeviceSubCacheForInstance(id)
	s.clearInstanceDirty(id)

	// 清理密钥库中属于该实例的加密已部署记录（proxy-deployed-<id>*），不留孤儿密钥。
	if secErr := s.cleanupDeployedArtifactSecrets(ctx, audit.SystemActor(ModuleName), "127.0.0.1", id, ""); secErr != nil {
		errs = append(errs, secErr)
	}

	cleanupErr := errors.Join(errs...)
	if cleanupErr != nil {
		// 确保待清理标记已落盘（即使 OnAfterDeleteInstance 被直接调用而未经 OnBeforeDeleteInstance），以便重启后自动补完。
		if markErr := s.markPendingInstanceCleanup(id); markErr != nil {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("persist pending proxy cleanup marker: %w", markErr))
		}
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  audit.SystemActor(ModuleName),
			Action: "proxy.instance.cleanup",
			Target: id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"instance_id": id,
				"trigger":     trigger,
				"error":       redact.SanitizeAndRedactDisplayString(s.redactKey, cleanupErr.Error(), 512),
			},
			IP: "127.0.0.1",
		})
		return cleanupErr
	}

	if unmarkErr := s.unmarkPendingInstanceCleanup(id); unmarkErr != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  audit.SystemActor(ModuleName),
			Action: "proxy.instance.cleanup",
			Target: id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"instance_id": id,
				"trigger":     trigger,
				"error":       redact.SanitizeAndRedactDisplayString(s.redactKey, unmarkErr.Error(), 512),
			},
			IP: "127.0.0.1",
		})
		return fmt.Errorf("clear pending proxy cleanup marker for instance %s: %w", id, unmarkErr)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  audit.SystemActor(ModuleName),
		Action: "proxy.instance.cleanup",
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id": id,
			"trigger":     trigger,
		},
		IP: "127.0.0.1",
	})
	return nil
}

func (s *Service) listPendingInstanceCleanups() ([]string, error) {
	s.pendingCleanupMu.Lock()
	defer s.pendingCleanupMu.Unlock()
	ids, found, err := settings.Get[[]string](s.app, pendingInstanceCleanupsSettingsKey)
	if err != nil {
		return nil, err
	}
	if !found || len(ids) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

func (s *Service) markPendingInstanceCleanup(instanceID string) error {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil
	}
	s.pendingCleanupMu.Lock()
	defer s.pendingCleanupMu.Unlock()
	ids, _, err := settings.Get[[]string](s.app, pendingInstanceCleanupsSettingsKey)
	if err != nil {
		return err
	}
	for _, cur := range ids {
		if strings.TrimSpace(cur) == id {
			return nil
		}
	}
	ids = append(ids, id)
	return settings.Set(s.app, pendingInstanceCleanupsSettingsKey, ids)
}

func (s *Service) unmarkPendingInstanceCleanup(instanceID string) error {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil
	}
	s.pendingCleanupMu.Lock()
	defer s.pendingCleanupMu.Unlock()
	ids, found, err := settings.Get[[]string](s.app, pendingInstanceCleanupsSettingsKey)
	if err != nil {
		return err
	}
	if !found || len(ids) == 0 {
		return nil
	}
	filtered := make([]string, 0, len(ids))
	changed := false
	for _, cur := range ids {
		if strings.TrimSpace(cur) == id {
			changed = true
			continue
		}
		if trimmed := strings.TrimSpace(cur); trimmed != "" {
			filtered = append(filtered, trimmed)
		}
	}
	if !changed {
		return nil
	}
	return settings.Set(s.app, pendingInstanceCleanupsSettingsKey, filtered)
}

// -----------------------------------------------------------------------------
// 轻量状态脏标记与设备订阅缓存失效辅助
// -----------------------------------------------------------------------------

// DeviceSubCacheStats 返回 /sub/{token} 编译缓存的统计指标（条目数、字节数、命中次数、编译次数）。
func (s *Service) DeviceSubCacheStats() (entries int, totalBytes int64, hits int64, compiles int64) {
	if s == nil || s.subCache == nil {
		return 0, 0, 0, 0
	}
	return s.subCache.Stats()
}

func (s *Service) invalidateDeviceSubCacheForInstance(instanceID string) {
	if s != nil && s.subCache != nil {
		s.subCache.InvalidateInstance(strings.TrimSpace(instanceID))
	}
}

func (s *Service) invalidateDeviceSubCacheForSub(subID string) {
	if s != nil && s.subCache != nil {
		s.subCache.InvalidateSub(strings.TrimSpace(subID))
	}
}

func (s *Service) markInstanceModelChanged(instanceID string) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return
	}
	s.dirtyMu.Lock()
	s.dirtyInst[id] = true
	s.cleanKnown[id] = true
	s.dirtyMu.Unlock()
	s.invalidateDeviceSubCacheForInstance(id)
}

func (s *Service) markInstanceApplied(instanceID string) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return
	}
	s.dirtyMu.Lock()
	delete(s.dirtyInst, id)
	s.cleanKnown[id] = true
	s.dirtyMu.Unlock()
	s.invalidateDeviceSubCacheForInstance(id)
}

func (s *Service) clearInstanceDirty(instanceID string) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return
	}
	s.dirtyMu.Lock()
	delete(s.dirtyInst, id)
	s.cleanKnown[id] = true
	s.dirtyMu.Unlock()
}

func (s *Service) hasLightweightPendingChanges(
	inst *core.Record,
	st *InstanceProxyStatus,
	curProvSHAs map[string]string,
	srcs, mns, grps, rps, rules []*core.Record,
) bool {
	if st.ExternallyModified {
		return true
	}

	s.dirtyMu.RLock()
	dirty := s.dirtyInst[inst.Id]
	known := s.cleanKnown[inst.Id]
	s.dirtyMu.RUnlock()
	if dirty {
		return true
	}

	// 检查受管 provider 文件集合是否与磁盘不一致（无需解析 YAML 内容）。
	lastState := decodeProxyApplyState(inst.GetRaw("last_proxy_apply_state"))
	for _, fn := range lastState.ManagedProviderFiles {
		if _, ok := curProvSHAs[fn]; !ok {
			return true
		}
	}
	for _, src := range srcs {
		if src.GetBool("enabled") && src.GetString("kind") == SourceKindSubscription && strings.TrimSpace(src.GetString("last_success_snapshot")) != "" {
			if _, ok := curProvSHAs[src.Id+".yaml"]; !ok {
				return true
			}
		}
	}

	// 服务重启后尚未建立内存态时，按同一时钟域（PocketBase updated 时间戳）比对各业务表记录与实例最近一次保存时间。
	if !known {
		if instUpdated, ok := parsePBTimestamp(inst.GetString("updated")); ok {
			for _, recs := range [][]*core.Record{srcs, mns, grps, rps, rules} {
				for _, r := range recs {
					if t, tOK := parsePBTimestamp(r.GetString("updated")); tOK && t.After(instUpdated) {
						return true
					}
				}
			}
		}
	}
	return false
}

func parsePBTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.000Z",
		"2006-01-02 15:04:05Z",
		"2006-01-02 15:04:05.000-07:00",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// -----------------------------------------------------------------------------
// 内部通用辅助函数
// -----------------------------------------------------------------------------

func (s *Service) instanceLock(instanceID string) *sync.Mutex {
	s.instLocksMu.Lock()
	defer s.instLocksMu.Unlock()
	m, ok := s.instLocks[instanceID]
	if !ok {
		m = &sync.Mutex{}
		s.instLocks[instanceID] = m
	}
	return m
}

func (s *Service) findInstance(instanceID string) (*core.Record, error) {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		return nil, fmt.Errorf("%w: instance id is required", ErrInvalidInput)
	}
	rec, err := s.app.FindRecordById(collections.CollectionMihomoInstances, id)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func normalizeProxyMode(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), ProxyModeFull) {
		return ProxyModeFull
	}
	return ProxyModeOff
}

func (s *Service) resolveProxySecret(ctx context.Context, secretID string) (string, error) {
	sid := strings.TrimSpace(secretID)
	if sid == "" {
		return "", nil
	}
	if s.secrets == nil {
		return "", errors.New("secret store unavailable")
	}
	return s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), sid)
}

func (s *Service) validateProxySecretRef(ctx context.Context, secretID string) error {
	sid := strings.TrimSpace(secretID)
	if sid == "" {
		return nil
	}
	if s.secrets == nil {
		return errors.New("secret store unavailable")
	}
	meta, err := s.secrets.Get(ctx, sid)
	if err != nil || meta == nil {
		return fmt.Errorf("%w: secret %q not found", ErrInvalidInput, sid)
	}
	if !secret.IsKindAllowedForModule(ModuleName, meta.Kind) {
		return fmt.Errorf("%w: %w", ErrInvalidInput, secret.ScopeMismatchError(ModuleName, sid, meta.Kind))
	}
	return nil
}

// createOrUpdateManagedSecret 将订阅 URL 或 Header JSON 写入 kind="proxy" 密钥库，永不落明文到业务表（D7）。
func (s *Service) createOrUpdateManagedSecret(ctx context.Context, actor, ip, existingID, namePrefix, plainVal string) (string, error) {
	if s.secrets == nil {
		return "", errors.New("secret store unavailable")
	}
	if strings.TrimSpace(existingID) != "" {
		kind := secret.KindProxy
		val := plainVal
		if _, err := s.secrets.Update(ctx, actor, ip, existingID, secret.UpdateInput{
			Kind:  &kind,
			Value: &val,
		}); err != nil {
			return "", err
		}
		return existingID, nil
	}
	meta, err := s.secrets.Create(ctx, actor, ip, secret.CreateInput{
		Name:  fmt.Sprintf("%s-%s", namePrefix, core.GenerateDefaultRandomId()[:8]),
		Kind:  secret.KindProxy,
		Value: plainVal,
	})
	if err != nil {
		return "", err
	}
	return meta.ID, nil
}

func decodeJSONField[T any](rec *core.Record, field string) T {
	var zero T
	raw := rec.GetRaw(field)
	if raw == nil {
		return zero
	}
	var b []byte
	switch x := raw.(type) {
	case string:
		b = []byte(x)
	case []byte:
		b = x
	default:
		b, _ = json.Marshal(x)
	}
	if len(strings.TrimSpace(string(b))) == 0 || strings.TrimSpace(string(b)) == "null" {
		return zero
	}
	// M10：对于动态 map[string]any 字段，使用 json.Decoder.UseNumber() 保留 64 位整数（如 > 2^53）的完整精度，
	// 防止 JSON 反序列化为 float64 造成落库重编译与原文件失真。
	var out T
	if _, isAnyMap := any(out).(map[string]any); isAnyMap {
		if m, err := decodeJSONMapWithExactNumbers(b); err == nil {
			return any(m).(T)
		}
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return zero
	}
	return out
}

func decodeJSONMapWithExactNumbers(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	norm := normalizeJSONNumbers(raw)
	if norm == nil {
		return nil, nil
	}
	m, ok := norm.(map[string]any)
	if !ok {
		return nil, errors.New("expected JSON object")
	}
	return m, nil
}

func normalizeJSONNumbers(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeJSONNumbers(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = normalizeJSONNumbers(item)
		}
		return out
	case json.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
				if iv >= math.MinInt && iv <= math.MaxInt {
					return int(iv)
				}
				return iv
			}
			if uv, err := strconv.ParseUint(s, 10, 64); err == nil {
				return uv
			}
		}
		if fv, err := x.Float64(); err == nil {
			return fv
		}
		return s
	default:
		return x
	}
}

func decodeProxyApplyState(raw any) ProxyApplyState {
	var out ProxyApplyState
	if raw == nil {
		return out
	}
	var b []byte
	switch x := raw.(type) {
	case string:
		b = []byte(x)
	case []byte:
		b = x
	default:
		b, _ = json.Marshal(x)
	}
	if len(bytes.TrimSpace(b)) == 0 || string(bytes.TrimSpace(b)) == "null" {
		return out
	}
	_ = json.Unmarshal(b, &out)
	return out
}
