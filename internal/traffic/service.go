package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/schedule"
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

	favOpts := buildFaviconProxyOptions(cfg, clock)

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
	svc.initStartupFaviconState(cfg, initialSettings)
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

func buildFaviconProxyOptions(cfg ServiceConfig, clock func() time.Time) FaviconProxyOptions {
	favOpts := FaviconProxyOptions{
		NetMgr: cfg.NetMgr,
		Now:    clock,
	}
	if cfg.DataRootDir != "" {
		favOpts.CacheDir = filepath.Join(cfg.DataRootDir, faviconCacheSubdir)
	}
	if cfg.FaviconOptions == nil {
		return favOpts
	}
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
	return favOpts
}

func (s *Service) initStartupFaviconState(cfg ServiceConfig, initialSettings Settings) {
	s.favicon.confirmClearFn = s.clearFaviconMetaIfDone
	if cfg.FaviconOptions != nil && cfg.FaviconOptions.confirmClearWrap != nil {
		s.favicon.confirmClearFn = cfg.FaviconOptions.confirmClearWrap(s.favicon.confirmClearFn)
	}
	s.favicon.onRecoverySettled = s.resumeStartupFaviconIfUnchanged
	dbClearPending, pendingErr := s.db.GetFaviconClearPending(context.Background())
	if pendingErr != nil {
		s.logger.Warn("failed to load persisted favicon clear pending state; assuming clear pending conservatively", "error", pendingErr)
		dbClearPending = true
	}
	if initialSettings.FaviconProvider == FaviconProviderOff {
		_ = s.favicon.SetProvider(FaviconProviderOff)
		if clearErr := s.favicon.ClearCache(); clearErr != nil {
			s.logger.Warn("favicon cache clear incomplete at startup; proxy disabled and clear remains pending until filesystem recovers",
				"error", clearErr)
			if s.favicon.ClearIntentPending() {
				s.persistFaviconClearIntent(context.Background())
			}
		}
		return
	}
	if dbClearPending {
		s.favicon.MarkClearPending()
	}
	// 先在 settingsMu 写锁下安全登记启动待恢复目标与设置代次，再调用可能拉起后台恢复协程的 SetProvider：
	// 即使后台协程在 SetProvider 返回前就完成核验/确认并触发回调，也能看到一致目标且零竞态收敛。
	s.settingsMu.Lock()
	s.startupPendingProvider = initialSettings.FaviconProvider
	s.startupPendingGen = s.settingsGen
	s.settingsMu.Unlock()
	if err := s.favicon.SetProvider(initialSettings.FaviconProvider); err != nil {
		// 启动阶段目录核验、旧清理或持久确认暂不可用时，保留已提交的管理员配置不被改写为 off，
		// 仅将代理运行态暂时挂起并绑定当前设置代次；待后台恢复完成且期间无新的设置提交时自动恢复生效。
		s.logger.Warn("favicon proxy temporarily paused at startup pending cache verification or clear confirmation",
			"provider", initialSettings.FaviconProvider, "error", err)
		if s.favicon.ClearIntentPending() {
			s.persistFaviconClearIntent(context.Background())
		}
		// 若后台恢复已在 SetProvider 返回前提前收敛（ClearPending 变为 false），补做一次幂等恢复避免丢失通知。
		if !s.favicon.ClearPending() {
			s.resumeStartupFaviconIfUnchanged()
		}
		return
	}
	s.settingsMu.Lock()
	if s.startupPendingGen == s.settingsGen && s.startupPendingProvider == initialSettings.FaviconProvider {
		s.startupPendingProvider = ""
		s.startupPendingGen = 0
	}
	s.settingsMu.Unlock()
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
