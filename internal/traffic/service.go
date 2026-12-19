package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/traffic/collector"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/retention"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
	"github.com/Derrors/ohmynet/internal/traffic/writer"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// InstanceProvider 定义 traffic 模块对 mihomo 模块的最小接口依赖（遵循设计文档 §9 模块边界）。
type InstanceProvider interface {
	ListInstances(ctx context.Context) ([]mihomo.InstanceDTO, error)
	ResolveInstance(ctx context.Context, raw string) (*mihomo.InstanceDTO, error)
	Subscribe(instanceID string) (*mihomo.Subscription, error)
	HubStatus(instanceID string) mihomo.HubInstanceStatus
	RegisterHooks(hooks mihomo.InstanceHooks)
}

// OwnDomainSource 定义 traffic 查询已启用自有服务域名集合的最小接口（遵循 docs/design.md §9 模块边界）。
type OwnDomainSource interface {
	EnabledHostnames(ctx context.Context) (map[string]struct{}, error)
}

// ServiceConfig 配置流量控制面服务。
type ServiceConfig struct {
	App         core.App
	DataRootDir string
	DBPath      string // 可选覆盖 traffic.db 路径（测试可用 ":memory:"）
	Mihomo      InstanceProvider
	NetMgr      *netx.Manager
	Secrets     geoip.SecretResolver
	Audit       audit.Recorder
	UserLookup  streamguard.UserLookupFunc
	Logger      *slog.Logger
	Clock       func() time.Time

	// 测试调优钩子（零值使用默认值）
	FlushInterval        time.Duration
	FlushMaxBufferSize   int
	InboundFlushInterval time.Duration
	QueryTimeout         time.Duration
	FaviconOptions       *FaviconProxyOptions
}

// InstanceStatusView 描述 /api/traffic/status 中单个实例的完整采集与连接指标。
type InstanceStatusView struct {
	InstanceID           string    `json:"instance_id"`
	Name                 string    `json:"name"`
	Enabled              bool      `json:"enabled"`
	CollectTraffic       bool      `json:"collect_traffic"`
	Connected            bool      `json:"connected"`
	CollectorRunning     bool      `json:"collector_running"`
	TrackedConnections   int       `json:"tracked_connections"`
	BufferSize           int       `json:"buffer_size"`
	GeoBufferSize        int       `json:"geo_buffer_size"`
	DroppedSnapshots     int64     `json:"dropped_snapshots"`
	ReconnectCount       int64     `json:"reconnect_count"`
	CounterResets        int64     `json:"counter_resets"`
	BaselinedConnections int64     `json:"baselined_connections"`
	CapacityEvictions    int64     `json:"capacity_evictions"`
	OverflowDegraded     bool      `json:"overflow_degraded,omitempty"`
	OverflowBaselined    int64     `json:"overflow_baselined,omitempty"`
	LastMessageAt        time.Time `json:"last_message_at,omitempty"`
	LastSnapshotAt       time.Time `json:"last_snapshot_at,omitempty"`
	LastFlushAt          time.Time `json:"last_flush_at,omitempty"`
	LastError            string    `json:"last_error,omitempty"`
	LastErrorCode        string    `json:"last_error_code,omitempty"`
	LastFlushError       string    `json:"last_flush_error,omitempty"`
}

// StatusResponse 为 GET /api/traffic/status 的返回结构。
type StatusResponse struct {
	Instances []InstanceStatusView `json:"instances"`
	Writer    writer.FlushMetrics  `json:"writer"`
	GeoIP     geoip.Status         `json:"geoip"`
	WSClients int                  `json:"ws_clients"`
}

type geoLookupAdapter struct {
	svc *geoip.Service
}

func (a geoLookupAdapter) Lookup(ctx context.Context, ip string) (*geoip.Location, error) {
	if a.svc == nil {
		return nil, nil
	}
	return a.svc.Lookup(ctx, ip), nil
}

// Service 聚合 traffic.db、单写落库器、实时内存视图、只读查询仓储、GeoIP、分层保留、
// 每实例采集器与 WebSocket 实时推送服务。
type Service struct {
	app            core.App
	dataRootDir    string
	defaultMMDBDir string
	mihomo         InstanceProvider
	secrets        geoip.SecretResolver
	audit          audit.Recorder
	userLookup     streamguard.UserLookupFunc
	logger         *slog.Logger
	clock          func() time.Time

	flushInterval        time.Duration
	flushMaxBufferSize   int
	inboundFlushInterval time.Duration
	queryTimeout         time.Duration

	inboundMu        sync.RWMutex
	inboundRouteSrc  InboundRouteDrainSource
	inboundTunnelSrc InboundTunnelDrainSource
	inboundLabels    InboundLabelResolver
	deviceIPIndex    DeviceIPIndexReader
	inboundFlushMu   sync.Mutex
	inboundPending   *inboundPendingBuffer

	inboundRunner schedule.Runner

	db        *storage.DB
	writer    *writer.Writer
	realtime  *realtime.Store
	repo      *query.Repository
	geo       *geoip.Service
	retention *retention.Service
	ws        *WSServer
	favicon   *faviconProxy

	settingsWriteMu        sync.Mutex
	settingsMu             sync.RWMutex
	settings               Settings
	settingsGen            uint64
	startupPendingProvider string
	startupPendingGen      uint64
	clearMetaMu            sync.Mutex
	saveSettingsFn         func(Settings) error

	colMu      sync.Mutex
	started    bool
	stopped    bool
	collectors map[string]*collector.Collector

	// commitStatesMu 保护按实例维度的无锁乐观提交代状态表：
	// 写路径在 tx.Commit() 与清空 RealtimeStore 期间递增提交代为奇数（永不等待读者），
	// 查询路径通过只读 WAL 事务 + RealtimeStore 零拷贝读锁视图校验提交代一致，彻底消除读写锁反转。
	commitStatesMu           sync.Mutex
	commitStates             map[string]*instanceCommitState
	afterReadTxPinHook       func(instanceID string, attempt int)
	afterRealtimePinHook     func(instanceID string, attempt int)
	beforeSettingsUnlockHook func()
	consistentReadRetries    atomic.Int64

	// ownDomainsMu 缓存当前已启用 Exposure 的自有服务域名集合，
	// 通过代计数器防并发失效回填旧值，并附 5 分钟兜底 TTL。
	ownDomainsMu        sync.RWMutex
	ownDomainSrc        OwnDomainSource
	ownDomainsCache     map[string]struct{}
	ownDomainsLoaded    bool
	ownDomainsGen       uint64
	ownDomainsExpiresAt time.Time
}

const (
	ownDomainsCacheTTL = 5 * time.Minute

	// DefaultQueryTimeout 为所有只读流量查询的统一默认超时时间，防止慢查询或死等拖垮只读连接池。
	DefaultQueryTimeout = 10 * time.Second

	// maxConsistentReadRetries 为乐观一致性读在持续遇到并发提交时的最大重试次数。
	maxConsistentReadRetries = 16
)

// ErrConsistentReadExhausted 表示乐观一致性读在连续遇到并发提交窗口后达到最大重试上限。
var ErrConsistentReadExhausted = errors.New("consistent traffic snapshot retry limit exceeded")

// instanceCommitState 跟踪单个实例的「数据库提交 + 实时增量清空」边界世代（seqlock 语义）。
// gen 为偶数表示静止态，奇数表示正在执行 tx.Commit() 与 RealtimeStore 清理；
// 写路径仅通过 seqMu 串行自身，从不等待任何读者，从而彻底消除与写队列之间的锁反转。
type instanceCommitState struct {
	seqMu  sync.Mutex
	gen    atomic.Uint64
	waitMu sync.Mutex
	waitCh chan struct{}
}

func (st *instanceCommitState) beginCommit() func() {
	st.seqMu.Lock()
	st.waitMu.Lock()
	if st.waitCh == nil {
		st.waitCh = make(chan struct{})
	}
	st.waitMu.Unlock()
	st.gen.Add(1) // 变为奇数：标记提交窗口开启

	return func() {
		st.gen.Add(1) // 变为下一个偶数：标记提交与实时清理均已完成
		st.waitMu.Lock()
		ch := st.waitCh
		st.waitCh = nil
		st.waitMu.Unlock()
		if ch != nil {
			close(ch)
		}
		st.seqMu.Unlock()
	}
}

func (st *instanceCommitState) waitCommitDone(ctx context.Context) error {
	st.waitMu.Lock()
	if st.gen.Load()&1 == 0 {
		st.waitMu.Unlock()
		return nil
	}
	ch := st.waitCh
	if ch == nil {
		ch = make(chan struct{})
		st.waitCh = ch
	}
	st.waitMu.Unlock()

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) nowTime() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// SetOwnDomainSource 注入自有服务域名数据源（由 exposure.Service 提供）并清空旧缓存。
func (s *Service) SetOwnDomainSource(src OwnDomainSource) {
	s.ownDomainsMu.Lock()
	s.ownDomainSrc = src
	s.ownDomainsCache = nil
	s.ownDomainsLoaded = false
	s.ownDomainsExpiresAt = time.Time{}
	s.ownDomainsGen++
	s.ownDomainsMu.Unlock()
}

// InvalidateOwnDomains 在 Exposure 启用/禁用/删除/改域名后失效自有域名内存缓存。
func (s *Service) InvalidateOwnDomains() {
	s.ownDomainsMu.Lock()
	s.ownDomainsCache = nil
	s.ownDomainsLoaded = false
	s.ownDomainsExpiresAt = time.Time{}
	s.ownDomainsGen++
	s.ownDomainsMu.Unlock()
}

func (s *Service) getOwnDomains(ctx context.Context) map[string]struct{} {
	now := s.nowTime()
	s.ownDomainsMu.RLock()
	src := s.ownDomainSrc
	gen := s.ownDomainsGen
	if s.ownDomainsLoaded && now.Before(s.ownDomainsExpiresAt) {
		cached := s.ownDomainsCache
		s.ownDomainsMu.RUnlock()
		return cached
	}
	s.ownDomainsMu.RUnlock()

	if src == nil {
		return nil
	}
	fresh, err := src.EnabledHostnames(ctx)
	if err != nil {
		s.logger.Warn("load own service hostnames failed", "error", err)
		return nil
	}
	norm := make(map[string]struct{}, len(fresh))
	for h := range fresh {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if clean != "" {
			norm[clean] = struct{}{}
		}
	}
	s.ownDomainsMu.Lock()
	// 仅当数据源未切换且代计数未变化（期间无并发失效）时才回填缓存，防止回填旧值。
	if s.ownDomainSrc == src && s.ownDomainsGen == gen {
		s.ownDomainsCache = norm
		s.ownDomainsLoaded = true
		s.ownDomainsExpiresAt = s.nowTime().Add(ownDomainsCacheTTL)
	}
	s.ownDomainsMu.Unlock()
	return norm
}

func (s *Service) annotateOwnServiceDomains(ctx context.Context, list []realtime.DomainStats) {
	if len(list) == 0 {
		return
	}
	own := s.getOwnDomains(ctx)
	if len(own) == 0 {
		return
	}
	for i := range list {
		norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(list[i].Domain), "."))
		_, list[i].OwnService = own[norm]
	}
}

func (s *Service) instanceCommitState(instanceID string) *instanceCommitState {
	s.commitStatesMu.Lock()
	st, ok := s.commitStates[instanceID]
	if !ok {
		st = &instanceCommitState{}
		s.commitStates[instanceID] = st
	}
	s.commitStatesMu.Unlock()
	return st
}

// BeginInstanceCommit 标记指定实例进入「事务提交 + 清空实时增量」原子边界并返回结束函数。
// 该操作仅与同实例其他提交串行，绝不等待任何只读查询。
func (s *Service) BeginInstanceCommit(instanceID string) func() {
	return s.instanceCommitState(instanceID).beginCommit()
}

func (s *Service) withQueryTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := s.queryTimeout
	if timeout <= 0 {
		timeout = DefaultQueryTimeout
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= timeout {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

func (s *Service) withReadTx(ctx context.Context, fn func(qCtx context.Context, txRepo *query.Repository) error) error {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()
	tx, err := s.db.ReadDB().BeginTx(qCtx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	return fn(qCtx, s.repo.WithReadTx(tx))
}

// withConsistentRead 在不阻塞任何刷盘写入的前提下，获取指定实例在 SQLite WAL 只读事务
// 与 RealtimeStore 内存视图之间严格一致的读视图；读事务在 fn 返回后立即释放。
// 代数核对在 WAL 钉住后拿到实时读锁时立即执行并绑定零拷贝 epoch，因此后续 SQL 查询耗时
// 与并发刷盘互不干扰；仅在 WAL 钉住到获取实时读锁的极短窗口内遇到提交才重试（最多 16 次）。
func (s *Service) withConsistentRead(
	ctx context.Context,
	instanceID string,
	includeRT bool,
	fn func(qCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error,
) error {
	if !includeRT {
		return s.withReadTx(ctx, func(qCtx context.Context, txRepo *query.Repository) error {
			return fn(qCtx, txRepo, nil)
		})
	}

	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()
	st := s.instanceCommitState(instanceID)

	for attempt := 0; attempt < maxConsistentReadRetries; attempt++ {
		if err := qCtx.Err(); err != nil {
			return err
		}
		gen1 := st.gen.Load()
		for gen1&1 == 1 {
			if err := st.waitCommitDone(qCtx); err != nil {
				return err
			}
			gen1 = st.gen.Load()
		}

		tx, err := s.db.ReadDB().BeginTx(qCtx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return err
		}
		// 访问真实表以在 SQLite WAL 模式下立即锁定当前只读快照的 read-mark。
		var metaKey string
		if err := tx.QueryRowContext(qCtx, `SELECT key FROM traffic_meta LIMIT 1`).Scan(&metaKey); err != nil && !errors.Is(err, sql.ErrNoRows) {
			_ = tx.Rollback()
			return err
		}

		if hook := s.afterReadTxPinHook; hook != nil {
			hook(instanceID, attempt)
		}

		var gen2 uint64
		pinned, ok := s.realtime.PinInstance(instanceID, func() bool {
			gen2 = st.gen.Load()
			return gen2 == gen1
		})
		if !ok {
			_ = tx.Rollback()
			// WAL 钉住到获取实时读锁的极短窗口内发生了提交，丢弃空事务并在提交结束后立即重试（不浪费任何 SQL）。
			s.consistentReadRetries.Add(1)
			if gen2&1 == 1 {
				if err := st.waitCommitDone(qCtx); err != nil {
					return err
				}
			}
			continue
		}

		if hook := s.afterRealtimePinHook; hook != nil {
			hook(instanceID, attempt)
		}

		err = fn(qCtx, s.repo.WithReadTx(tx), &pinned)
		_ = tx.Rollback()
		return err
	}
	return fmt.Errorf("%w after %d attempts", ErrConsistentReadExhausted, maxConsistentReadRetries)
}

// NewService 初始化流量服务及其内部组件（打开独立的 traffic.db 并完成迁移）。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.UserLookup == nil {
		return nil, errors.New("traffic service requires UserLookup")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	dbPath := cfg.DBPath
	if dbPath == "" {
		if cfg.DataRootDir == "" {
			return nil, errors.New("traffic service requires DataRootDir or DBPath")
		}
		dbPath = filepath.Join(cfg.DataRootDir, trafficDBFilename)
	}
	defaultMMDBDir := ""
	if cfg.DataRootDir != "" {
		defaultMMDBDir = filepath.Join(cfg.DataRootDir, defaultMMDBSubdir)
	}

	db, err := storage.OpenWithClock(dbPath, clock)
	if err != nil {
		return nil, fmt.Errorf("open traffic.db: %w", err)
	}

	// 启动时清理历史误归属的裸规则名（幂等且空库几乎 0 耗时）。
	if _, err := normalize.CleanupMisattributedRuleNames(context.Background(), db.WriteDB()); err != nil {
		logger.Warn("cleanup misattributed rule names failed", "error", err)
	}

	initialSettings := loadSettingsFromApp(cfg.App, cfg.DataRootDir, logger)
	rtStore := realtime.NewStore(180, logger)
	rtStore.SetClock(clock)
	w := writer.New(db, clock)
	repo := query.NewRepository(db, clock)
	geoSvc := geoip.NewService(geoip.ServiceOptions{
		Config:         initialSettings.toGeoIPConfig(defaultMMDBDir),
		DefaultMMDBDir: defaultMMDBDir,
		NetMgr:         cfg.NetMgr,
		Cache:          db,
		Secrets:        cfg.Secrets,
		Logger:         logger,
		Now:            clock,
	})
	retSvc := retention.New(
		db,
		initialSettings.toRetentionConfig(),
		logger,
		clock,
		repo.Router().SetMinuteRetentionDays,
	)
	repo.Router().SetHourlyRetentionDays(initialSettings.RetentionHourlyDays)

	favOpts := FaviconProxyOptions{
		NetMgr: cfg.NetMgr,
		Now:    clock,
	}
	if cfg.DataRootDir != "" {
		favOpts.CacheDir = filepath.Join(cfg.DataRootDir, faviconCacheSubdir)
	}
	if cfg.FaviconOptions != nil {
		override := *cfg.FaviconOptions
		if override.CacheDir != "" {
			favOpts.CacheDir = override.CacheDir
		}
		if override.NetMgr != nil {
			favOpts.NetMgr = override.NetMgr
		}
		if override.Now != nil {
			favOpts.Now = override.Now
		}
		if override.CacheTTL > 0 {
			favOpts.CacheTTL = override.CacheTTL
		}
		if override.MaxCacheBytes > 0 {
			favOpts.MaxCacheBytes = override.MaxCacheBytes
		}
		if override.FailCooldown > 0 {
			favOpts.FailCooldown = override.FailCooldown
		}
		if override.MaxReqPerMinute > 0 {
			favOpts.MaxReqPerMinute = override.MaxReqPerMinute
		}
		if override.FaviconIMBase != "" {
			favOpts.FaviconIMBase = override.FaviconIMBase
		}
		if override.GoogleBase != "" {
			favOpts.GoogleBase = override.GoogleBase
		}
		if override.clearRetryBase > 0 {
			favOpts.clearRetryBase = override.clearRetryBase
		}
		if override.clearRetryMax > 0 {
			favOpts.clearRetryMax = override.clearRetryMax
		}
		if override.afterRecoverySettledHook != nil {
			favOpts.afterRecoverySettledHook = override.afterRecoverySettledHook
		}
		if override.readDirFn != nil {
			favOpts.readDirFn = override.readDirFn
		}
		if override.readFileFn != nil {
			favOpts.readFileFn = override.readFileFn
		}
		if override.atomicWriteFn != nil {
			favOpts.atomicWriteFn = override.atomicWriteFn
		}
		if override.removeFileFn != nil {
			favOpts.removeFileFn = override.removeFileFn
		}
	}

	svc := &Service{
		app:                  cfg.App,
		dataRootDir:          cfg.DataRootDir,
		defaultMMDBDir:       defaultMMDBDir,
		mihomo:               cfg.Mihomo,
		secrets:              cfg.Secrets,
		audit:                cfg.Audit,
		userLookup:           cfg.UserLookup,
		logger:               logger,
		clock:                clock,
		flushInterval:        cfg.FlushInterval,
		flushMaxBufferSize:   cfg.FlushMaxBufferSize,
		inboundFlushInterval: cfg.InboundFlushInterval,
		queryTimeout:         cfg.QueryTimeout,
		inboundPending:       newInboundPendingBuffer(0, clock, logger),
		db:                   db,
		writer:               w,
		realtime:             rtStore,
		repo:                 repo,
		geo:                  geoSvc,
		retention:            retSvc,
		favicon:              newFaviconProxy(favOpts),
		settings:             initialSettings,
		settingsGen:          1,
		collectors:           make(map[string]*collector.Collector),
		commitStates:         make(map[string]*instanceCommitState),
	}
	svc.favicon.confirmClearFn = svc.clearFaviconMetaIfDone
	if cfg.FaviconOptions != nil && cfg.FaviconOptions.confirmClearWrap != nil {
		svc.favicon.confirmClearFn = cfg.FaviconOptions.confirmClearWrap(svc.favicon.confirmClearFn)
	}
	svc.favicon.onRecoverySettled = svc.resumeStartupFaviconIfUnchanged
	dbClearPending, pendingErr := db.GetFaviconClearPending(context.Background())
	if pendingErr != nil {
		logger.Warn("failed to load persisted favicon clear pending state; assuming clear pending conservatively", "error", pendingErr)
		dbClearPending = true
	}
	if initialSettings.FaviconProvider == FaviconProviderOff {
		_ = svc.favicon.SetProvider(FaviconProviderOff)
		if clearErr := svc.favicon.ClearCache(); clearErr != nil {
			logger.Warn("favicon cache clear incomplete at startup; proxy disabled and clear remains pending until filesystem recovers",
				"error", clearErr)
			if svc.favicon.ClearIntentPending() {
				svc.persistFaviconClearIntent(context.Background())
			}
		}
	} else {
		if dbClearPending {
			svc.favicon.MarkClearPending()
		}
		// 先在 settingsMu 写锁下安全登记启动待恢复目标与设置代次，再调用可能拉起后台恢复协程的 SetProvider：
		// 即使后台协程在 SetProvider 返回前就完成核验/确认并触发回调，也能看到一致目标且零竞态收敛。
		svc.settingsMu.Lock()
		svc.startupPendingProvider = initialSettings.FaviconProvider
		svc.startupPendingGen = svc.settingsGen
		svc.settingsMu.Unlock()
		if err := svc.favicon.SetProvider(initialSettings.FaviconProvider); err != nil {
			// 启动阶段目录核验、旧清理或持久确认暂不可用时，保留已提交的管理员配置不被改写为 off，
			// 仅将代理运行态暂时挂起并绑定当前设置代次；待后台恢复完成且期间无新的设置提交时自动恢复生效。
			logger.Warn("favicon proxy temporarily paused at startup pending cache verification or clear confirmation",
				"provider", initialSettings.FaviconProvider, "error", err)
			if svc.favicon.ClearIntentPending() {
				svc.persistFaviconClearIntent(context.Background())
			}
			// 若后台恢复已在 SetProvider 返回前提前收敛（ClearPending 变为 false），补做一次幂等恢复避免丢失通知。
			if !svc.favicon.ClearPending() {
				svc.resumeStartupFaviconIfUnchanged()
			}
		} else {
			svc.settingsMu.Lock()
			if svc.startupPendingGen == svc.settingsGen && svc.startupPendingProvider == initialSettings.FaviconProvider {
				svc.startupPendingProvider = ""
				svc.startupPendingGen = 0
			}
			svc.settingsMu.Unlock()
		}
	}
	svc.ws = newWSServer(svc)

	if cfg.Mihomo != nil {
		cfg.Mihomo.RegisterHooks(mihomo.InstanceHooks{
			OnInstanceChanged: func(dto mihomo.InstanceDTO) {
				svc.syncInstanceCollector(dto)
			},
			OnBeforeDelete: func(ctx context.Context, instanceID string, deleteTraffic bool) error {
				return svc.handleInstanceBeforeDelete(ctx, instanceID, deleteTraffic)
			},
			OnDeleteAborted: func(dto mihomo.InstanceDTO) {
				svc.handleInstanceDeleteAborted(dto)
			},
			OnAfterDelete: func(ctx context.Context, instanceID string, deleteTraffic bool) error {
				return svc.handleInstanceAfterDelete(ctx, instanceID, deleteTraffic)
			},
		})
	}

	return svc, nil
}

// App 返回底层 PocketBase App 实例（供 server.RegisterHooks 挂载用户生命周期钩子）。
func (s *Service) App() core.App { return s.app }

// DB 返回底层 traffic.db 封装（供测试与诊断检查使用）。
func (s *Service) DB() *storage.DB { return s.db }

// Writer 返回单写落库器（供测试注入刷盘钩子使用）。
func (s *Service) Writer() *writer.Writer { return s.writer }

// Realtime 返回内存实时增量存储。
func (s *Service) Realtime() *realtime.Store { return s.realtime }

// Repo 返回只读查询仓储。
func (s *Service) Repo() *query.Repository { return s.repo }

// GeoIP 返回 GeoIP 服务。
func (s *Service) GeoIP() *geoip.Service { return s.geo }

// WS 返回 WebSocket 推送与一次性票据服务。
func (s *Service) WS() *WSServer { return s.ws }

// Start 校验必需依赖后启动所有已启用采集的 mihomo 实例采集器以及分层保留清理后台任务。
func (s *Service) Start(ctx context.Context) error {
	if err := s.ValidateRequiredDeps(); err != nil {
		return err
	}
	s.colMu.Lock()
	if s.started || s.stopped {
		s.colMu.Unlock()
		return nil
	}
	s.started = true
	s.colMu.Unlock()

	s.retention.Start(ctx)
	s.startInboundFlusher(ctx)

	if s.mihomo != nil {
		instances, err := s.mihomo.ListInstances(ctx)
		if err != nil {
			s.logger.Warn("failed to list mihomo instances on traffic start", "error", err)
		} else {
			s.recoverPendingInstanceCleanups(ctx, instances)
			for _, inst := range instances {
				s.syncInstanceCollector(inst)
			}
		}
	}
	return nil
}

func (s *Service) recoverPendingInstanceCleanups(ctx context.Context, existingInstances []mihomo.InstanceDTO) {
	pendings, err := s.db.ListPendingInstanceCleanups(ctx)
	if err != nil {
		s.logger.Warn("failed to list pending mihomo instance cleanups on traffic start", "error", err)
		return
	}
	if len(pendings) == 0 {
		return
	}
	existing := make(map[string]struct{}, len(existingInstances))
	for _, inst := range existingInstances {
		existing[inst.ID] = struct{}{}
	}
	for _, item := range pendings {
		if _, alive := existing[item.InstanceID]; alive {
			// 实例仍存在（上次删除中止或进程在删库前崩溃）：丢弃过期标记，不动历史数据。
			if err := s.db.ClearPendingInstanceCleanup(ctx, item.InstanceID); err != nil {
				s.logger.Warn("failed to clear stale pending cleanup marker for existing instance",
					"instance_id", item.InstanceID, "error", err)
			}
			continue
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		err := s.handleInstanceAfterDelete(cleanupCtx, item.InstanceID, item.DeleteTraffic)
		cancel()
		if err != nil {
			s.logger.Warn("failed to recover pending cleanup for deleted mihomo instance",
				"instance_id", item.InstanceID, "delete_traffic", item.DeleteTraffic, "error", err)
			continue
		}
		s.logger.Info("recovered pending cleanup for deleted mihomo instance",
			"instance_id", item.InstanceID, "delete_traffic", item.DeleteTraffic)
	}
}

// HasCollector 报告指定实例当前是否注册了活跃的流量采集器（供测试与内部诊断检查使用）。
func (s *Service) HasCollector(instanceID string) bool {
	s.colMu.Lock()
	_, ok := s.collectors[instanceID]
	s.colMu.Unlock()
	return ok
}

// Stop 优雅关闭所有采集器（含最终刷盘）、WebSocket 连接、保留任务、GeoIP 协程、写落库器与 traffic.db。
func (s *Service) Stop() {
	s.colMu.Lock()
	if s.stopped {
		s.colMu.Unlock()
		return
	}
	s.stopped = true
	cols := make([]*collector.Collector, 0, len(s.collectors))
	for _, c := range s.collectors {
		cols = append(cols, c)
	}
	s.collectors = make(map[string]*collector.Collector)
	s.colMu.Unlock()

	s.stopInboundFlusher()
	s.retention.Stop()
	s.ws.Close()
	if s.favicon != nil {
		s.favicon.Stop()
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	for _, c := range cols {
		c.Stop(stopCtx)
	}
	cancel()

	s.geo.Close()
	s.writer.Close()
	if err := s.db.Close(); err != nil {
		s.logger.Warn("failed to close traffic.db cleanly", "error", err)
	}
}

func (s *Service) syncInstanceCollector(inst mihomo.InstanceDTO) {
	shouldCollect := inst.Enabled && inst.CollectTraffic

	s.colMu.Lock()
	if s.stopped || !s.started {
		s.colMu.Unlock()
		return
	}
	existing := s.collectors[inst.ID]
	if !shouldCollect {
		delete(s.collectors, inst.ID)
		s.colMu.Unlock()
		if existing != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			existing.Stop(ctx)
			cancel()
		}
		return
	}
	if existing != nil {
		// 实例已在采集：配置变更已由 mihomo Hub 触发自动重连，保留采集器基线避免重复记账。
		s.colMu.Unlock()
		return
	}

	sub, err := s.mihomo.Subscribe(inst.ID)
	if err != nil {
		s.colMu.Unlock()
		s.logger.Warn("failed to subscribe mihomo instance for traffic collection", "instance_id", inst.ID, "error", err)
		return
	}

	instID := inst.ID
	col := collector.New(collector.Options{
		InstanceID: instID,
		Writer:     s.writer,
		Realtime:   s.realtime,
		GeoLookup:  geoLookupAdapter{svc: s.geo},
		CommitLock: func() func() {
			waitStart := time.Now()
			done := s.BeginInstanceCommit(instID)
			s.writer.RecordLockWait(time.Since(waitStart))
			return done
		},
		OnTrafficUpdate:    s.ws.NotifyTrafficUpdate,
		Logger:             s.logger,
		Clock:              s.clock,
		FlushInterval:      s.flushInterval,
		FlushMaxBufferSize: s.flushMaxBufferSize,
	})
	s.collectors[inst.ID] = col
	s.colMu.Unlock()

	col.Start(sub)
	s.logger.Info("started traffic collector for mihomo instance", "instance_id", inst.ID, "name", inst.Name)
}

func (s *Service) handleInstanceBeforeDelete(ctx context.Context, instanceID string, deleteTraffic bool) error {
	// 1. 先在 traffic.db 中写入「待清理」标记（在 app.Delete 之前）：
	// 若删库成功后清理失败或进程崩溃，下次启动可据此补完；若删库失败则由 OnDeleteAborted 撤销。
	if err := s.db.SetPendingInstanceCleanup(ctx, instanceID, deleteTraffic); err != nil {
		return fmt.Errorf("persist pending instance cleanup marker: %w", err)
	}

	// 2. 停止采集并等待最后一次刷盘完成（可逆操作）；不可逆的流量历史删除与 commitStates 清理移到 OnAfterDelete。
	s.colMu.Lock()
	col := s.collectors[instanceID]
	delete(s.collectors, instanceID)
	s.colMu.Unlock()

	if col != nil {
		col.Stop(ctx)
	}
	return nil
}

func (s *Service) handleInstanceDeleteAborted(dto mihomo.InstanceDTO) {
	clearCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := s.db.ClearPendingInstanceCleanup(clearCtx, dto.ID); err != nil {
		s.logger.Warn("failed to clear pending cleanup marker after aborted instance delete",
			"instance_id", dto.ID, "error", err)
	}
	cancel()
	s.syncInstanceCollector(dto)
}

func (s *Service) handleInstanceAfterDelete(ctx context.Context, instanceID string, deleteTraffic bool) error {
	// 防御删除窗口内并发 UpdateInstance 重新挂起采集器：先摘除并停止残留采集器。
	s.colMu.Lock()
	col := s.collectors[instanceID]
	delete(s.collectors, instanceID)
	s.colMu.Unlock()
	if col != nil {
		col.Stop(ctx)
	}

	s.realtime.ClearInstance(instanceID)

	// 在单事务内按 delete_traffic 清理流量记录并删除待清理标记；若失败回滚，标记留待重启恢复。
	if err := s.db.CompleteInstanceCleanup(ctx, instanceID, deleteTraffic); err != nil {
		return fmt.Errorf("delete instance traffic data: %w", err)
	}

	// 清理该实例的提交代状态条目（在途查询仍持有本地指针，完成时无影响）。
	s.commitStatesMu.Lock()
	delete(s.commitStates, instanceID)
	s.commitStatesMu.Unlock()
	return nil
}

// -----------------------------------------------------------------------------
// Settings & Status
// -----------------------------------------------------------------------------

// faviconClearPendingLocked 报告对外可见的待清理/待核验/待持久确认或启动暂挂恢复状态（调用方须持有 s.settingsMu 读锁或写锁）。
// 只要启动暂挂目标尚未与有效 provider 原子同步恢复，对外始终保持 pending=true，消除「提前退警为已关闭且清空」的观察窗口。
func (s *Service) faviconClearPendingLocked() bool {
	if s.favicon != nil && s.favicon.ClearPending() {
		return true
	}
	return s.startupPendingProvider != ""
}

// GetFaviconConfig 返回只读网站图标开关视图（供已登录用户包括 viewer 查询，零出网请求）。
// 反映代理当前实际生效状态（含启动临时挂起与待清理/待核验/待持久确认状态）。
func (s *Service) GetFaviconConfig() FaviconConfigView {
	s.settingsMu.RLock()
	prov := s.settings.FaviconProvider
	if s.favicon != nil {
		prov = s.favicon.EffectiveProvider()
	}
	clearPending := s.faviconClearPendingLocked()
	s.settingsMu.RUnlock()
	if prov == "" {
		prov = FaviconProviderOff
	}
	return FaviconConfigView{
		Enabled:           prov != FaviconProviderOff,
		Provider:          prov,
		CacheClearPending: clearPending,
	}
}

// FetchFavicon 按当前配置代理拉取指定域名的网站图标；关闭时直接返回 ErrFaviconDisabled。
// 通过空 provider 交由 faviconProxy 在单锁内原子绑定当前生效配置与 clearGen，避免关闭竞态回写旧文件。
func (s *Service) FetchFavicon(ctx context.Context, domain string) (*FaviconResult, error) {
	return s.fetchFavicon(ctx, domain, "")
}

func (s *Service) fetchFavicon(ctx context.Context, domain, expectedProvider string) (*FaviconResult, error) {
	if s.favicon == nil {
		return nil, ErrFaviconDisabled
	}
	return s.favicon.FetchMatching(ctx, expectedProvider, domain)
}

// GetSettings 返回当前生效的流量与 GeoIP 配置及状态（若存在历史不安全 URL 则自动打码）。
func (s *Service) GetSettings() SettingsResponse {
	s.settingsMu.RLock()
	cfg := s.settings
	clearPending := s.faviconClearPendingLocked()
	s.settingsMu.RUnlock()
	return SettingsResponse{
		Settings:                 cfg.maskedForResponse(),
		GeoIPStatus:              s.geo.Status(),
		FaviconCacheClearPending: clearPending,
	}
}

// FindSecretReferences 返回引用指定 secretID 的流量/GeoIP 设置项（匹配 secret.RefChecker），
// 防止正在使用的 MaxMind License Key 在密钥库中被误删。
func (s *Service) FindSecretReferences(_ context.Context, secretID string) ([]string, error) {
	sid := strings.TrimSpace(secretID)
	if sid == "" {
		return nil, nil
	}
	s.settingsMu.RLock()
	currentRef := strings.TrimSpace(s.settings.GeoIPMaxMindLicenseSecret)
	s.settingsMu.RUnlock()
	if currentRef == sid {
		return []string{"traffic_settings:geoip_maxmind_license_secret"}, nil
	}
	if s.app != nil {
		stored, found, err := settings.Get[Settings](s.app, SettingsKey)
		if err != nil {
			return nil, err
		}
		if found && strings.TrimSpace(stored.GeoIPMaxMindLicenseSecret) == sid {
			return []string{"traffic_settings:geoip_maxmind_license_secret"}, nil
		}
	}
	return nil, nil
}

// persistFaviconClearIntent 在 clearMetaMu 串行保护下将已提交的待清理意图写入 traffic_meta。
func (s *Service) persistFaviconClearIntent(ctx context.Context) {
	if s.db == nil || s.favicon == nil {
		return
	}
	s.clearMetaMu.Lock()
	defer s.clearMetaMu.Unlock()
	if !s.favicon.ClearIntentPending() {
		return
	}
	if err := s.db.SetFaviconClearPending(ctx, true); err != nil {
		s.logger.Warn("failed to persist favicon clear pending intent", "error", err)
	}
}

// clearFaviconMetaIfDone 在 clearMetaMu 串行保护下按逻辑清理代次确认清除 traffic_meta 中的旧待清理标记：
//   - 若期间已提交新的关闭清理意图或清理代次已推进，则跳过删除并显式返回 clearConfirmSuperseded（绝不返回成功覆写新代状态）；
//   - 若底层写失败，返回 clearConfirmFailed 与错误，供 faviconProxy 保持 clearConfirmPending 按退避仅重试确认写；
//   - 仅当同代持久标记成功清除时返回 clearConfirmDone。
func (s *Service) clearFaviconMetaIfDone(ctx context.Context, expectedEpoch uint64) (clearConfirmOutcome, error) {
	if s.db == nil || s.favicon == nil {
		return clearConfirmDone, nil
	}
	s.clearMetaMu.Lock()
	defer s.clearMetaMu.Unlock()
	if s.favicon.ClearIntentPending() || s.favicon.ClearIntentEpoch() != expectedEpoch {
		// 期间已提交新的关闭清理意图或代次已推进：保留 traffic_meta='1' 并显式回报已被新代取代。
		return clearConfirmSuperseded, nil
	}
	if err := s.db.SetFaviconClearPending(ctx, false); err != nil {
		return clearConfirmFailed, err
	}
	return clearConfirmDone, nil
}

// resumeStartupFaviconIfUnchanged 在后台目录核验、旧清理或持久确认全部收敛后，
// 仅当启动阶段暂挂的已授权配置代次未被后续设置更新取代时，原子恢复原已授权的 favicon 服务商。
func (s *Service) resumeStartupFaviconIfUnchanged() {
	s.settingsWriteMu.Lock()
	defer s.settingsWriteMu.Unlock()
	s.resumeStartupFaviconLocked()
}

// resumeStartupFaviconLocked 是后台回调与同步更新失败路径共享的启动暂挂收敛状态机（调用方须已持有 s.settingsWriteMu）。
func (s *Service) resumeStartupFaviconLocked() {
	s.colMu.Lock()
	stopped := s.stopped
	s.colMu.Unlock()
	if stopped || s.favicon == nil {
		return
	}

	s.settingsMu.RLock()
	targetProv := s.startupPendingProvider
	targetGen := s.startupPendingGen
	curGen := s.settingsGen
	curProv := s.settings.FaviconProvider
	s.settingsMu.RUnlock()

	if targetProv == "" || targetProv == FaviconProviderOff || targetGen != curGen || curProv != targetProv {
		return
	}
	if err := s.favicon.EnsureClearCompleted(); err != nil {
		return
	}

	s.settingsMu.Lock()
	if s.startupPendingProvider == targetProv && s.startupPendingGen == s.settingsGen && s.settings.FaviconProvider == targetProv && !s.favicon.ClearPending() {
		s.favicon.setEnabledProviderSync(targetProv)
		s.startupPendingProvider = ""
		s.startupPendingGen = 0
	}
	s.settingsMu.Unlock()
}

// UpdateSettings 校验、持久化并热应用流量与 GeoIP 设置，同时写入审计日志。
func (s *Service) UpdateSettings(ctx context.Context, actor, sourceIP string, in Settings) (SettingsResponse, error) {
	return s.updateSettings(ctx, actor, sourceIP, in, true)
}

func (s *Service) updateSettings(ctx context.Context, actor, sourceIP string, in Settings, cumulativeProvided bool) (SettingsResponse, error) {
	s.settingsWriteMu.Lock()
	defer s.settingsWriteMu.Unlock()

	if !cumulativeProvided {
		s.settingsMu.RLock()
		in.RetentionCumulativeDays = s.settings.RetentionCumulativeDays
		s.settingsMu.RUnlock()
	}

	norm, err := normalizeAndValidateSettings(in, s.defaultMMDBDir)
	if err != nil {
		return SettingsResponse{}, err
	}
	if norm.GeoIPMaxMindLicenseSecret != "" && s.secrets != nil {
		if getter, ok := s.secrets.(interface {
			Get(ctx context.Context, id string) (*secret.Metadata, error)
		}); ok {
			meta, err := getter.Get(ctx, norm.GeoIPMaxMindLicenseSecret)
			if err != nil || meta == nil {
				return SettingsResponse{}, fmt.Errorf("%w: referenced geoip_maxmind_license_secret %q not found", ErrInvalidSettings, norm.GeoIPMaxMindLicenseSecret)
			}
			if !secret.IsKindAllowedForModule(geoip.ModuleName, meta.Kind) {
				return SettingsResponse{}, fmt.Errorf("%w: %w", ErrInvalidSettings, secret.ScopeMismatchError(geoip.ModuleName, norm.GeoIPMaxMindLicenseSecret, meta.Kind))
			}
		}
	}

	// 重新启用网站图标代理前必须先完成任何尚未结束的旧缓存清理，避免越过失败清理重建或复用旧缓存。
	ensuredClear := false
	if s.favicon != nil && norm.FaviconProvider != FaviconProviderOff {
		if err := s.favicon.EnsureClearCompleted(); err != nil {
			return SettingsResponse{}, fmt.Errorf("%w: %w", ErrFaviconClearPending, err)
		}
		ensuredClear = true
	}

	// 先持久化正式设置（唯一事实源）：保存失败时直接返回错误，不写 traffic_meta、不修改内存配置与代理状态，
	// 防止一次返回 500 的失败关闭请求在重启后留下未提交清理意图并误清有效缓存。
	// 若上述同步 EnsureClearCompleted 刚刚消耗了启动暂挂的最后一个 pending，则在此复用同一把 settingsWriteMu
	// 立即补做启动暂挂恢复，避免旧已授权 provider 停留在 off 且后台协程因无 pending 退出。
	if s.saveSettingsFn != nil {
		if err := s.saveSettingsFn(norm); err != nil {
			if ensuredClear {
				s.resumeStartupFaviconLocked()
			}
			return SettingsResponse{}, fmt.Errorf("save traffic settings: %w", err)
		}
	} else if s.app != nil {
		if err := settings.Set(s.app, SettingsKey, norm); err != nil {
			if ensuredClear {
				s.resumeStartupFaviconLocked()
			}
			return SettingsResponse{}, fmt.Errorf("save traffic settings: %w", err)
		}
	}

	// 在同一把 settingsMu 写锁内同步推进设置代次、清除启动暂挂状态并切换内存配置与代理生效 provider/代次（零磁盘 I/O），
	// 彻底闭合「配置已为 off 但代理仍按旧 provider 接收请求」的可见性窗口，并确保并发关闭决策绝不被启动恢复覆写。
	s.settingsMu.Lock()
	s.settingsGen++
	s.startupPendingProvider = ""
	s.startupPendingGen = 0
	if s.favicon != nil {
		if norm.FaviconProvider == FaviconProviderOff {
			s.favicon.disableSyncLocked()
		} else {
			s.favicon.setEnabledProviderSync(norm.FaviconProvider)
		}
	}
	s.settings = norm
	if hook := s.beforeSettingsUnlockHook; hook != nil {
		hook()
	}
	s.settingsMu.Unlock()

	// 仅在关闭设置已成功提交后才在独立于 favicons/ 目录的 traffic.db 中记录待清理意图并执行物理清理与持久确认；
	// 若目录只读、I/O 异常或持久确认写失败，则保留待完成屏障并由后台退避协程自动重试收敛。
	if s.favicon != nil && norm.FaviconProvider == FaviconProviderOff {
		s.persistFaviconClearIntent(ctx)
		if clearErr := s.favicon.ClearCache(); clearErr != nil {
			s.logger.Warn("favicon cache clear or confirmation incomplete; proxy disabled and clear remains pending until recovery",
				"error", clearErr)
		}
	}

	s.geo.UpdateConfig(norm.toGeoIPConfig(s.defaultMMDBDir))
	s.retention.UpdateConfig(norm.toRetentionConfig())
	s.repo.Router().SetMinuteRetentionDays(norm.RetentionMinuteDays)
	s.repo.Router().SetHourlyRetentionDays(norm.RetentionHourlyDays)

	if s.audit != nil {
		s.settingsMu.RLock()
		auditClearPending := s.faviconClearPendingLocked()
		s.settingsMu.RUnlock()
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "traffic.settings.update",
			Target: SettingsKey,
			Result: audit.ResultOK,
			IP:     sourceIP,
			Detail: map[string]any{
				"retention_minute_days":       norm.RetentionMinuteDays,
				"retention_hourly_days":       norm.RetentionHourlyDays,
				"retention_cumulative_days":   norm.RetentionCumulativeDays,
				"auto_cleanup":                norm.AutoCleanup,
				"geoip_mode":                  norm.GeoIPMode,
				"geoip_auto_download":         norm.GeoIPAutoDownload,
				"favicon_provider":            norm.FaviconProvider,
				"favicon_cache_clear_pending": auditClearPending,
			},
		})
	}

	return s.GetSettings(), nil
}

// DownloadGeoIP 手动触发一次 MMDB 下载校验与热加载并写入审计日志。
func (s *Service) DownloadGeoIP(ctx context.Context, actor, sourceIP string) (*geoip.DownloadResult, error) {
	res, err := s.geo.DownloadMMDB(ctx)
	if s.audit != nil {
		result := audit.ResultOK
		detail := map[string]any{}
		if err != nil {
			result = audit.ResultError
			detail["error"] = err.Error()
		} else if res != nil {
			detail["updated"] = res.Updated
		}
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "traffic.geoip.download",
			Target: "geoip_mmdb",
			Result: result,
			IP:     sourceIP,
			Detail: detail,
		})
	}
	return res, err
}

// Status 返回所有受管 mihomo 实例的采集状态、落库性能指标与 GeoIP 状态。
func (s *Service) Status(ctx context.Context) (StatusResponse, error) {
	var instances []mihomo.InstanceDTO
	if s.mihomo != nil {
		var err error
		instances, err = s.mihomo.ListInstances(ctx)
		if err != nil {
			return StatusResponse{}, err
		}
	}

	s.colMu.Lock()
	colMap := make(map[string]*collector.Collector, len(s.collectors))
	for id, c := range s.collectors {
		colMap[id] = c
	}
	s.colMu.Unlock()

	views := make([]InstanceStatusView, 0, len(instances))
	for _, inst := range instances {
		v := InstanceStatusView{
			InstanceID:     inst.ID,
			Name:           inst.Name,
			Enabled:        inst.Enabled,
			CollectTraffic: inst.CollectTraffic,
		}
		if s.mihomo != nil {
			hs := s.mihomo.HubStatus(inst.ID)
			v.Connected = hs.Connected
			v.DroppedSnapshots = hs.DroppedSnapshots
			v.ReconnectCount = hs.ReconnectCount
			v.LastMessageAt = hs.LastMessageAt
			v.LastError = hs.LastError
			v.LastErrorCode = hs.LastErrorCode
		}
		if c := colMap[inst.ID]; c != nil {
			cs := c.Status()
			v.CollectorRunning = cs.Running
			v.TrackedConnections = cs.TrackedConnections
			v.BufferSize = cs.BufferSize
			v.GeoBufferSize = cs.GeoBufferSize
			if cs.DroppedSnapshots > v.DroppedSnapshots {
				v.DroppedSnapshots = cs.DroppedSnapshots
			}
			v.CounterResets = cs.CounterResets
			v.BaselinedConnections = cs.BaselinedConnections
			v.CapacityEvictions = cs.CapacityEvictions
			v.OverflowDegraded = cs.OverflowDegraded
			v.OverflowBaselined = cs.OverflowBaselined
			v.LastSnapshotAt = cs.LastSnapshotAt
			v.LastFlushAt = cs.LastFlushAt
			v.LastFlushError = cs.LastFlushError
		}
		views = append(views, v)
	}

	return StatusResponse{
		Instances: views,
		Writer:    s.writer.Metrics(),
		GeoIP:     s.geo.Status(),
		WSClients: s.ws.ClientCount(),
	}, nil
}

// -----------------------------------------------------------------------------
// Instance Resolution & Query Facade (DB + Realtime Merge)
// -----------------------------------------------------------------------------

// ResolveInstance 按 ID 或名称解析目标实例；raw 为空时按 created ASC, id ASC 选首个已启用采集实例。
func (s *Service) ResolveInstance(ctx context.Context, raw string) (*mihomo.InstanceDTO, error) {
	if s.mihomo == nil {
		return nil, ErrInstanceNotFound
	}
	dto, err := s.mihomo.ResolveInstance(ctx, raw)
	if err != nil {
		if errors.Is(err, mihomo.ErrNotFound) {
			return nil, ErrInstanceNotFound
		}
		return nil, err
	}
	return dto, nil
}

func (s *Service) trackedConnectionsCount(instanceID string) int {
	s.colMu.Lock()
	c := s.collectors[instanceID]
	s.colMu.Unlock()
	if c == nil {
		return 0
	}
	return c.Status().TrackedConnections
}

// GetSummary 查询单实例概览统计并合并实时内存增量。
func (s *Service) GetSummary(ctx context.Context, inst *mihomo.InstanceDTO, tr query.TimeRange) (realtime.StatsSummary, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	refNow := s.clock().UTC()
	includeRT := s.repo.Router().ShouldIncludeRealtimeAt(tr, refNow)
	var (
		sum         query.SummaryTotals
		topDomains  []realtime.DomainStats
		topIPs      []realtime.IPStats
		proxyStats  []realtime.ProxyStats
		ruleStats   []realtime.RuleStats
		hourlyStats []realtime.HourlyStats
		todayUp     int64
		todayDown   int64
	)

	if err := s.withConsistentRead(qCtx, inst.ID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		dbSum, err := txRepo.GetSummary(txCtx, inst.ID, tr.Start, tr.End)
		if err != nil {
			return err
		}
		dbTopDomains, err := txRepo.GetTopDomainsLight(txCtx, inst.ID, 10, tr.Start, tr.End)
		if err != nil {
			return err
		}
		dbTopIPs, err := txRepo.GetTopIPsLight(txCtx, inst.ID, 10, tr.Start, tr.End)
		if err != nil {
			return err
		}
		dbProxyStats, err := txRepo.GetProxyStats(txCtx, inst.ID, tr.Start, tr.End)
		if err != nil {
			return err
		}
		dbRuleStats, err := txRepo.GetRuleStats(txCtx, inst.ID, tr.Start, tr.End)
		if err != nil {
			return err
		}
		// hourlyStats 与 neko-master stats.service.ts:277 保持一致，直接读取落库小时统计（不合并未刷盘内存增量）。
		dbHourlyStats, err := txRepo.GetHourlyStats(txCtx, inst.ID, 24, tr.Start, tr.End)
		if err != nil {
			return err
		}
		dbTodayUp, dbTodayDown, todayWin, err := txRepo.GetTrafficInRangeAt(txCtx, inst.ID, tr.Start, tr.End, refNow)
		if err != nil {
			return err
		}

		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				up, down, conns := v.SummaryDelta()
				dbSum.TotalUpload += up
				dbSum.TotalDownload += down
				dbSum.TotalConnections += conns
				dbTopDomains = v.MergeDomains(dbTopDomains, 10)
				dbTopIPs = v.MergeIPs(dbTopIPs, 10)
				dbProxyStats = mergeProxyStatsFirstHop(v.MergeProxies(dbProxyStats))
				dbRuleStats = v.MergeRules(dbRuleStats)
				dUp, dDown := v.RangeDelta(todayWin.StartKey, todayWin.EndKey, todayWin.Hourly)
				dbTodayUp += dUp
				dbTodayDown += dDown
			})
			dbTopIPs = txRepo.PopulateGeoIPs(txCtx, dbTopIPs)
		}

		sum = dbSum
		topDomains = dbTopDomains
		topIPs = dbTopIPs
		proxyStats = dbProxyStats
		ruleStats = dbRuleStats
		hourlyStats = dbHourlyStats
		todayUp = dbTodayUp
		todayDown = dbTodayDown
		return nil
	}); err != nil {
		return realtime.StatsSummary{}, err
	}
	s.annotateOwnServiceDomains(qCtx, topDomains)

	return realtime.StatsSummary{
		Instance: &realtime.InstanceSummaryInfo{
			ID:             inst.ID,
			Name:           inst.Name,
			Enabled:        inst.Enabled,
			CollectTraffic: inst.CollectTraffic,
		},
		TotalConnections:  sum.TotalConnections,
		TotalUpload:       sum.TotalUpload,
		TotalDownload:     sum.TotalDownload,
		TotalDomains:      sum.UniqueDomains,
		TotalIPs:          sum.UniqueIPs,
		TotalRules:        len(ruleStats),
		TotalProxies:      len(proxyStats),
		TodayUpload:       todayUp,
		TodayDownload:     todayDown,
		ActiveConnections: s.trackedConnectionsCount(inst.ID),
		TopDomains:        topDomains,
		TopIPs:            topIPs,
		ProxyStats:        proxyStats,
		RuleStats:         ruleStats,
		HourlyStats:       hourlyStats,
	}, nil
}

// GetGlobalSummary 查询所有实例的全局流量汇总（与 neko-master stats.service.ts:464 一致，直接读库不合并实时增量）。
func (s *Service) GetGlobalSummary(ctx context.Context) (realtime.GlobalSummary, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	instCount := 0
	if s.mihomo != nil {
		if list, err := s.mihomo.ListInstances(qCtx); err == nil {
			instCount = len(list)
		}
	}
	var out realtime.GlobalSummary
	if err := s.withReadTx(qCtx, func(txCtx context.Context, txRepo *query.Repository) error {
		var err error
		out, err = txRepo.GetGlobalSummary(txCtx, instCount)
		return err
	}); err != nil {
		return realtime.GlobalSummary{}, err
	}
	return out, nil
}

// GetDomainsPaginated 分页查询域名统计并按需合并实时增量（对齐 neko-master stats.service.ts:470-490；支持 own_service 标注与过滤）。
func (s *Service) GetDomainsPaginated(ctx context.Context, instanceID string, tr query.TimeRange, opts realtime.PageOptions) (realtime.PaginatedDomainStats, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	ownSet := s.getOwnDomains(qCtx)
	if opts.OwnServiceOnly {
		if len(ownSet) == 0 {
			return realtime.PaginatedDomainStats{Data: []realtime.DomainStats{}, Total: 0}, nil
		}
		opts.OwnDomains = ownSet
	}

	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var res realtime.PaginatedDomainStats
	if err := s.withConsistentRead(qCtx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		dbRes, err := txRepo.GetDomainStatsPaginated(txCtx, instanceID, opts, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				res = v.MergeDomainsPage(dbRes, opts)
			})
			return nil
		}
		res = dbRes
		return nil
	}); err != nil {
		return realtime.PaginatedDomainStats{Data: []realtime.DomainStats{}}, err
	}
	if len(ownSet) > 0 {
		for i := range res.Data {
			norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(res.Data[i].Domain), "."))
			_, res.Data[i].OwnService = ownSet[norm]
		}
	}
	return res, nil
}

// GetIPsPaginated 分页查询目标 IP 统计并按需合并实时增量与 GeoIP 缓存（对齐 neko-master stats.service.ts:537-557）。
func (s *Service) GetIPsPaginated(ctx context.Context, instanceID string, tr query.TimeRange, opts realtime.PageOptions) (realtime.PaginatedIPStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out realtime.PaginatedIPStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		dbRes, err := txRepo.GetIPStatsPaginated(txCtx, instanceID, opts, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			var merged realtime.PaginatedIPStats
			rt.WithRead(func(v *realtime.InstanceView) {
				merged = v.MergeIPsPage(dbRes, opts)
			})
			merged.Data = txRepo.PopulateGeoIPs(txCtx, merged.Data)
			out = merged
			return nil
		}
		out = dbRes
		return nil
	}); err != nil {
		return realtime.PaginatedIPStats{Data: []realtime.IPStats{}}, err
	}
	return out, nil
}

// GetProxyStats 查询代理统计并按首跳合并实时增量。
func (s *Service) GetProxyStats(ctx context.Context, instanceID string, tr query.TimeRange) ([]realtime.ProxyStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.ProxyStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetProxyStats(txCtx, instanceID, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = mergeProxyStatsFirstHop(v.MergeProxies(base))
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetProxyDomains 查询某代理链下域名排行并合并实时增量。
func (s *Service) GetProxyDomains(ctx context.Context, instanceID, chain string, tr query.TimeRange, limit int) ([]realtime.DomainStats, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.DomainStats
	if err := s.withConsistentRead(qCtx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetProxyDomains(txCtx, instanceID, chain, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeProxyDomains(chain, base, limit)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	s.annotateOwnServiceDomains(qCtx, out)
	return out, nil
}

// GetProxyIPs 查询某代理链下 IP 排行并合并实时增量。
func (s *Service) GetProxyIPs(ctx context.Context, instanceID, chain string, tr query.TimeRange, limit int) ([]realtime.IPStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.IPStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetProxyIPs(txCtx, instanceID, chain, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			var merged []realtime.IPStats
			rt.WithRead(func(v *realtime.InstanceView) {
				merged = v.MergeProxyIPs(chain, base, limit)
			})
			out = txRepo.PopulateGeoIPs(txCtx, merged)
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetRuleStats 查询规则统计并合并实时增量。
func (s *Service) GetRuleStats(ctx context.Context, instanceID string, tr query.TimeRange) ([]realtime.RuleStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.RuleStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetRuleStats(txCtx, instanceID, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeRules(base)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetRuleDomains 查询某规则下域名排行并合并实时增量。
func (s *Service) GetRuleDomains(ctx context.Context, instanceID, rule string, tr query.TimeRange, limit int) ([]realtime.DomainStats, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.DomainStats
	if err := s.withConsistentRead(qCtx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetRuleDomains(txCtx, instanceID, rule, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeRuleDomains(rule, base, limit)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	s.annotateOwnServiceDomains(qCtx, out)
	return out, nil
}

// GetRuleIPs 查询某规则下 IP 排行并合并实时增量。
func (s *Service) GetRuleIPs(ctx context.Context, instanceID, rule string, tr query.TimeRange, limit int) ([]realtime.IPStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.IPStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetRuleIPs(txCtx, instanceID, rule, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			var merged []realtime.IPStats
			rt.WithRead(func(v *realtime.InstanceView) {
				merged = v.MergeRuleIPs(rule, base, limit)
			})
			out = txRepo.PopulateGeoIPs(txCtx, merged)
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetRuleChainFlow 查询单规则链流向图并按需合并实时增量。
func (s *Service) GetRuleChainFlow(ctx context.Context, instanceID, rule string, tr query.TimeRange) (realtime.RuleChainFlow, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out realtime.RuleChainFlow
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		var rtRows []realtime.RuleChainRow
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				rtRows = v.RuleChainDeltas()
			})
		}
		var err error
		out, err = txRepo.GetRuleChainFlow(txCtx, instanceID, rule, tr.Start, tr.End, rtRows)
		return err
	}); err != nil {
		return realtime.RuleChainFlow{}, err
	}
	return out, nil
}

// GetAllRuleChainFlows 查询全量规则链流向 DAG 并按需合并实时增量。
func (s *Service) GetAllRuleChainFlows(ctx context.Context, instanceID string, tr query.TimeRange) (realtime.RuleChainFlowAll, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out realtime.RuleChainFlowAll
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		var rtRows []realtime.RuleChainRow
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				rtRows = v.RuleChainDeltas()
			})
		}
		var err error
		out, err = txRepo.GetAllRuleChainFlows(txCtx, instanceID, tr.Start, tr.End, rtRows)
		return err
	}); err != nil {
		return realtime.RuleChainFlowAll{}, err
	}
	return out, nil
}

// GetCountryStats 查询国家/地区流量统计并合并实时增量。
func (s *Service) GetCountryStats(ctx context.Context, instanceID string, tr query.TimeRange, limit int) ([]realtime.CountryStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.CountryStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetCountryStats(txCtx, instanceID, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeCountries(base, limit)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetDeviceStats 查询设备流量统计并合并实时增量。
func (s *Service) GetDeviceStats(ctx context.Context, instanceID string, tr query.TimeRange, limit int) ([]realtime.DeviceStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.DeviceStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetDevices(txCtx, instanceID, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeDevices(base, limit)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// RecentSourceIPs 返回最近 window 时间窗口内所有已启用 mihomo 实例上观测到的去重源 IP 列表。
// 仅暴露源 IP 字符串，不包含任何连接明细、域名或流量计数；供 device 模块经最小接口只读消费。
func (s *Service) RecentSourceIPs(ctx context.Context, window time.Duration) ([]string, error) {
	if window <= 0 {
		window = 10 * time.Minute
	}
	if window > 24*time.Hour {
		window = 24 * time.Hour
	}
	if s.mihomo == nil {
		return []string{}, nil
	}
	instances, err := s.mihomo.ListInstances(ctx)
	if err != nil {
		return nil, fmt.Errorf("list mihomo instances for recent source IPs: %w", err)
	}
	now := s.clock().UTC()
	tr := query.TimeRange{
		Start: now.Add(-window).Format(time.RFC3339),
		End:   now.Format(time.RFC3339),
	}
	seen := make(map[string]struct{})
	for _, inst := range instances {
		if !inst.Enabled {
			continue
		}
		devs, err := s.GetDeviceStats(ctx, inst.ID, tr, 500)
		if err != nil {
			continue
		}
		for _, d := range devs {
			ip := strings.TrimSpace(d.SourceIP)
			if ip != "" {
				seen[ip] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out, nil
}

// GetDeviceDomains 查询指定设备的域名排行并合并实时增量。
func (s *Service) GetDeviceDomains(ctx context.Context, instanceID, sourceIP string, tr query.TimeRange, limit int) ([]realtime.DomainStats, error) {
	qCtx, cancel := s.withQueryTimeout(ctx)
	defer cancel()

	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.DomainStats
	if err := s.withConsistentRead(qCtx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetDeviceDomains(txCtx, instanceID, sourceIP, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeDeviceDomains(sourceIP, base, limit)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	s.annotateOwnServiceDomains(qCtx, out)
	return out, nil
}

// GetDeviceIPs 查询指定设备的 IP 排行并合并实时增量。
func (s *Service) GetDeviceIPs(ctx context.Context, instanceID, sourceIP string, tr query.TimeRange, limit int) ([]realtime.IPStats, error) {
	includeRT := s.repo.Router().ShouldIncludeRealtime(tr)
	var out []realtime.IPStats
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, err := txRepo.GetDeviceIPs(txCtx, instanceID, sourceIP, limit, tr.Start, tr.End)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			var merged []realtime.IPStats
			rt.WithRead(func(v *realtime.InstanceView) {
				merged = v.MergeDeviceIPs(sourceIP, base, limit)
			})
			out = txRepo.PopulateGeoIPs(txCtx, merged)
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetHourlyStats 查询小时统计（与 neko-master stats.service.ts:1428 一致，直接读库）。
func (s *Service) GetHourlyStats(ctx context.Context, instanceID string, tr query.TimeRange, hours int) ([]realtime.HourlyStats, error) {
	var out []realtime.HourlyStats
	if err := s.withReadTx(ctx, func(txCtx context.Context, txRepo *query.Repository) error {
		var err error
		out, err = txRepo.GetHourlyStats(txCtx, instanceID, hours, tr.Start, tr.End)
		return err
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// RevokeUser 断开指定用户的全部活跃流量 WebSocket 连接并作废其所有未消费票据。
func (s *Service) RevokeUser(userID string) int {
	if s == nil || s.ws == nil {
		return 0
	}
	return s.ws.RevokeUser(userID)
}

// RevokeUserIfTokenKeyChanged 仅断开并作废与当前用户 tokenKey 不匹配的旧会话 WS 与票据。
func (s *Service) RevokeUserIfTokenKeyChanged(userID, currentTokenKey string) int {
	if s == nil || s.ws == nil {
		return 0
	}
	return s.ws.RevokeUserIfTokenKeyChanged(userID, currentTokenKey)
}

// GetTrafficTrend 查询原始粒度流量趋势并合并实时增量（统一参考时刻、闭区间及分钟/小时桶口径）。
func (s *Service) GetTrafficTrend(ctx context.Context, instanceID string, tr query.TimeRange, minutes int) ([]realtime.TrafficTrendPoint, error) {
	refNow := s.clock().UTC()
	includeRT := s.repo.Router().ShouldIncludeRealtimeAt(tr, refNow)
	var out []realtime.TrafficTrendPoint
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, effBucket, win, err := txRepo.GetTrafficTrendAt(txCtx, instanceID, minutes, tr.Start, tr.End, refNow)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				out = v.MergeTrendInWindow(base, win.StartKey, win.EndKey, win.Hourly, effBucket, 0)
			})
			return nil
		}
		out = base
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// GetTrafficTrendAggregated 查询分桶聚合流量趋势；当实际分桶与请求分桶不同（如超过分钟保留期自动升档至 60m）
// 时在每个点上标注 bucketMinutes（对照 stats.service.test.ts），并以统一参考时刻对齐 SQLite 与实时窗口。
func (s *Service) GetTrafficTrendAggregated(
	ctx context.Context,
	instanceID string,
	tr query.TimeRange,
	minutes int,
	bucketMinutes int,
	tzOffsetMinutes int,
) ([]realtime.TrafficTrendPoint, error) {
	refNow := s.clock().UTC()
	includeRT := s.repo.Router().ShouldIncludeRealtimeAt(tr, refNow)
	var (
		points          []realtime.TrafficTrendPoint
		effectiveBucket int
	)
	if err := s.withConsistentRead(ctx, instanceID, includeRT, func(txCtx context.Context, txRepo *query.Repository, rt *realtime.PinnedInstance) error {
		base, effBucket, win, err := txRepo.GetTrafficTrendAggregatedAt(txCtx, instanceID, minutes, bucketMinutes, tr.Start, tr.End, tzOffsetMinutes, refNow)
		if err != nil {
			return err
		}
		if includeRT && rt != nil {
			rt.WithRead(func(v *realtime.InstanceView) {
				base = v.MergeTrendInWindow(base, win.StartKey, win.EndKey, win.Hourly, effBucket, tzOffsetMinutes)
			})
		}
		points = base
		effectiveBucket = effBucket
		return nil
	}); err != nil {
		return nil, err
	}
	if effectiveBucket != bucketMinutes {
		out := make([]realtime.TrafficTrendPoint, len(points))
		for i, pt := range points {
			pt.BucketMinutes = effectiveBucket
			out[i] = pt
		}
		return out, nil
	}
	return points, nil
}

func mergeProxyStatsFirstHop(rows []realtime.ProxyStats) []realtime.ProxyStats {
	merged := make(map[string]realtime.ProxyStats, len(rows))
	for _, r := range rows {
		hop := strings.TrimSpace(strings.Split(r.Chain, ">")[0])
		if hop == "" {
			hop = "DIRECT"
		}
		cur, exists := merged[hop]
		if exists {
			cur.TotalUpload += r.TotalUpload
			cur.TotalDownload += r.TotalDownload
			cur.TotalConnections += r.TotalConnections
			cur.LastSeen = normalize.MaxTimestamp(cur.LastSeen, r.LastSeen)
			merged[hop] = cur
		} else {
			r.Chain = hop
			r.LastSeen = normalize.CanonicalizeTimestamp(r.LastSeen)
			merged[hop] = r
		}
	}
	out := make([]realtime.ProxyStats, 0, len(merged))
	for _, p := range merged {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		ti := out[i].TotalUpload + out[i].TotalDownload
		tj := out[j].TotalUpload + out[j].TotalDownload
		if ti != tj {
			return ti > tj
		}
		return out[i].Chain < out[j].Chain
	})
	return out
}
