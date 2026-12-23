// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/modules/geo/geo.service.ts
package geoip

import (
	"container/list"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/netx/ipclass"
)

const (
	// MaxOnlineQueueSize 为在线查询等待队列上限（与 neko-master 一致：100）。
	MaxOnlineQueueSize = 100
	// DefaultOnlineMinInterval 为在线请求最小间隔（与 neko-master 一致：100ms）。
	DefaultOnlineMinInterval = 100 * time.Millisecond
	// DefaultFailCooldown 为单个 IP 在线查询失败后的冷却时间（与 neko-master 一致：30 分钟）。
	DefaultFailCooldown = 30 * time.Minute
	// DefaultUnknownCacheTTL 为在线查询返回 Unknown 时的独立负缓存 TTL，避免冷却期内反复回源。
	DefaultUnknownCacheTTL = 15 * time.Minute
	// DefaultDownloadTimeout 为整轮 MMDB 下载校验的整体截止时间。
	DefaultDownloadTimeout = 5 * time.Minute
	// DefaultMemoryCacheMaxEntries 为内存缓存条目上限（与 neko-master 一致：50000）。
	DefaultMemoryCacheMaxEntries = 50000
	// DefaultPersistFlushInterval 为 GeoIP 持久缓存合批落盘的最大定时等待间隔。
	DefaultPersistFlushInterval = 2 * time.Second
	// DefaultPersistBatchSize 为单个 SQLite 写事务批量落盘的最大 IP 数。
	DefaultPersistBatchSize = 256
	// DefaultPersistMaxPending 为待落盘去重缓冲区的最大 IP 容量（超限时按最旧丢弃以防无界积压）。
	DefaultPersistMaxPending = 4096
	// DefaultPersistWriteTimeout 为单批 GeoIP 缓存写库的超时上限。
	DefaultPersistWriteTimeout = 5 * time.Second
	// DefaultPersistCloseTimeout 为正常关闭时排空待落盘 GeoIP 缓存的有界等待上限。
	DefaultPersistCloseTimeout = 5 * time.Second
	// DefaultDiskCacheMaxAge 为磁盘 geoip_cache 的内部默认最大留存时间（30 天）。
	DefaultDiskCacheMaxAge = 30 * 24 * time.Hour
	// DefaultDiskCacheMaxEntries 为磁盘 geoip_cache 的内部默认最大 IP 条目数（100,000）。
	DefaultDiskCacheMaxEntries = 100000
	// DefaultPersistPruneEveryWrites 为持续写入流中触发一次有界缓存收敛的累计落盘条目阈值。
	DefaultPersistPruneEveryWrites = 1000
	// onlineHTTPTimeout 为单次在线查询请求超时。
	onlineHTTPTimeout   = 8 * time.Second
	maxOnlineRespBytes  = 64 * 1024
	failedCleanupPeriod = 10 * time.Minute
	maxHTTPRedirects    = 5
)

// ServiceOptions 配置 GeoIP 服务依赖与调优参数（便于测试缩短间隔与上限）。
type ServiceOptions struct {
	Config                  Config
	DefaultMMDBDir          string
	NetMgr                  *netx.Manager
	Cache                   CacheStore
	Secrets                 SecretResolver
	Logger                  *slog.Logger
	Now                     func() time.Time
	OnlineMinInterval       time.Duration
	FailCooldown            time.Duration
	UnknownCacheTTL         time.Duration
	DownloadTimeout         time.Duration
	MaxQueueSize            int
	MemoryCacheMax          int
	MMDBRecheck             time.Duration
	DownloadInterval        time.Duration
	MaxMindBaseURL          string // 仅测试覆盖 MaxMind 下载基地址
	PersistFlushInterval    time.Duration
	PersistBatchSize        int
	PersistMaxPending       int
	PersistWriteTimeout     time.Duration
	PersistCloseTimeout     time.Duration
	DiskCacheMaxAge         time.Duration
	DiskCacheMaxEntries     int
	PersistPruneEveryWrites int
}

type downloadCall struct {
	done       chan struct{}
	gen        uint64
	hasSecret  bool
	secretHash [32]byte
	res        *DownloadResult
	err        error
}

// Service 提供线程安全的 GeoIP 解析服务（支持 local / local_first / online 三种模式）。
type Service struct {
	netMgr                  *netx.Manager
	cache                   CacheStore
	batchCache              BatchCacheStore
	prunableCache           PrunableCacheStore
	secrets                 SecretResolver
	logger                  *slog.Logger
	now                     func() time.Time
	defaultMMDBDir          string
	onlineMinInt            time.Duration
	failCooldown            time.Duration
	unknownCacheTTL         time.Duration
	downloadTimeout         time.Duration
	maxQueueSize            int
	memCacheMax             int
	downloadInterval        time.Duration
	maxMindBaseURL          string
	persistFlushInterval    time.Duration
	persistBatchSize        int
	persistMaxPending       int
	persistWriteTimeout     time.Duration
	persistCloseTimeout     time.Duration
	diskCacheMaxAge         time.Duration
	diskCacheMaxEntries     int
	persistPruneEveryWrites int

	// testCheckTargetIP、testRootCAs、testClassifyIP 与 singleflight 同步钩子仅在测试中使用；
	// 生产路径始终使用 ipclass.CheckPublic、ClassifyIP 与系统信任根。
	testCheckTargetIP  func(netip.Addr) error
	testRootCAs        *x509.CertPool
	testClassifyIP     func(string) (IPClass, netip.Addr)
	testOnDownloadJoin func()
	testOnOnlineJoin   func()

	cfgMu  sync.RWMutex
	cfg    Config
	cfgGen uint64

	mmdb *mmdbManager

	memMu        sync.Mutex
	memCache     map[string]*Location
	memOrder     []string
	unknownCache map[string]*unknownCacheEntry
	unknownOrder *list.List
	failedIPs    map[string]time.Time
	lastFailGC   time.Time

	inflightMu     sync.Mutex
	inflightClosed bool
	inflight       map[string]*inflightCall

	downloadMu       sync.Mutex
	downloadClosed   bool
	downloadInflight *downloadCall

	queueMu        sync.Mutex
	queue          []onlineJob
	queueSignal    chan struct{}
	onlineDisabled bool
	closed         bool

	onlineMu     sync.Mutex
	onlineCtx    context.Context
	onlineCancel context.CancelFunc

	onlineFailCount   atomic.Uint64
	onlineFailLogMu   sync.Mutex
	onlineLastFailLog time.Time

	persistMu          sync.Mutex
	persistPending     map[string]CacheEntry
	persistOrder       []string
	persistClosed      bool
	persistDropped     uint64
	persistLastDropLog time.Time
	persistWake        chan struct{}
	persistStopCh      chan struct{}
	persistCtx         context.Context
	persistCancel      context.CancelFunc
	persistWG          sync.WaitGroup

	workerCtx          context.Context
	workerCancel       context.CancelFunc
	workerWG           sync.WaitGroup
	autoDownloadRunner schedule.Runner
}

type resolvedServiceOptions struct {
	netMgr                  *netx.Manager
	logger                  *slog.Logger
	now                     func() time.Time
	onlineMinInt            time.Duration
	failCooldown            time.Duration
	unknownCacheTTL         time.Duration
	downloadTimeout         time.Duration
	maxQueueSize            int
	memCacheMax             int
	downloadInterval        time.Duration
	persistFlushInterval    time.Duration
	persistBatchSize        int
	persistMaxPending       int
	persistWriteTimeout     time.Duration
	persistCloseTimeout     time.Duration
	diskCacheMaxAge         time.Duration
	diskCacheMaxEntries     int
	persistPruneEveryWrites int
}

// resolveServiceOptions 补齐 GeoIP 服务的默认依赖与调优阈值。
func resolveServiceOptions(opts ServiceOptions) resolvedServiceOptions {
	netMgr := opts.NetMgr
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{})
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	onlineMinInt := opts.OnlineMinInterval
	if onlineMinInt < 0 {
		onlineMinInt = 0
	} else if onlineMinInt == 0 {
		onlineMinInt = DefaultOnlineMinInterval
	}
	failCooldown := opts.FailCooldown
	if failCooldown <= 0 {
		failCooldown = DefaultFailCooldown
	}
	unknownTTL := opts.UnknownCacheTTL
	if unknownTTL <= 0 {
		unknownTTL = DefaultUnknownCacheTTL
	}
	dlTimeout := opts.DownloadTimeout
	if dlTimeout <= 0 {
		dlTimeout = DefaultDownloadTimeout
	}
	maxQueue := opts.MaxQueueSize
	if maxQueue <= 0 {
		maxQueue = MaxOnlineQueueSize
	}
	memMax := opts.MemoryCacheMax
	if memMax <= 0 {
		memMax = DefaultMemoryCacheMaxEntries
	}
	dlInterval := opts.DownloadInterval
	if dlInterval <= 0 {
		dlInterval = DefaultDownloadInterval
	}
	persistFlushInt := opts.PersistFlushInterval
	if persistFlushInt <= 0 {
		persistFlushInt = DefaultPersistFlushInterval
	}
	persistBatch := opts.PersistBatchSize
	if persistBatch <= 0 {
		persistBatch = DefaultPersistBatchSize
	}
	persistMaxPending := opts.PersistMaxPending
	if persistMaxPending <= 0 {
		persistMaxPending = DefaultPersistMaxPending
	}
	if persistMaxPending < persistBatch {
		persistMaxPending = persistBatch
	}
	persistWriteTimeout := opts.PersistWriteTimeout
	if persistWriteTimeout <= 0 {
		persistWriteTimeout = DefaultPersistWriteTimeout
	}
	persistCloseTimeout := opts.PersistCloseTimeout
	if persistCloseTimeout <= 0 {
		persistCloseTimeout = DefaultPersistCloseTimeout
	}
	diskMaxAge := opts.DiskCacheMaxAge
	if diskMaxAge <= 0 {
		diskMaxAge = DefaultDiskCacheMaxAge
	}
	diskMaxEntries := opts.DiskCacheMaxEntries
	if diskMaxEntries <= 0 {
		diskMaxEntries = DefaultDiskCacheMaxEntries
	}
	pruneEvery := opts.PersistPruneEveryWrites
	if pruneEvery <= 0 {
		pruneEvery = DefaultPersistPruneEveryWrites
	}
	return resolvedServiceOptions{
		netMgr:                  netMgr,
		logger:                  logger,
		now:                     nowFn,
		onlineMinInt:            onlineMinInt,
		failCooldown:            failCooldown,
		unknownCacheTTL:         unknownTTL,
		downloadTimeout:         dlTimeout,
		maxQueueSize:            maxQueue,
		memCacheMax:             memMax,
		downloadInterval:        dlInterval,
		persistFlushInterval:    persistFlushInt,
		persistBatchSize:        persistBatch,
		persistMaxPending:       persistMaxPending,
		persistWriteTimeout:     persistWriteTimeout,
		persistCloseTimeout:     persistCloseTimeout,
		diskCacheMaxAge:         diskMaxAge,
		diskCacheMaxEntries:     diskMaxEntries,
		persistPruneEveryWrites: pruneEvery,
	}
}

// NewService 创建并启动 GeoIP 服务（含在线请求串行限速 worker 与可选周级下载检查协程）。
func NewService(opts ServiceOptions) *Service {
	resolved := resolveServiceOptions(opts)
	batchCache, _ := opts.Cache.(BatchCacheStore)
	prunableCache, _ := opts.Cache.(PrunableCacheStore)

	ctx, cancel := context.WithCancel(context.Background())
	onlineCtx, onlineCancel := context.WithCancel(ctx)
	normCfg := NormalizeConfig(opts.Config, opts.DefaultMMDBDir)
	s := &Service{
		netMgr:                  resolved.netMgr,
		cache:                   opts.Cache,
		batchCache:              batchCache,
		prunableCache:           prunableCache,
		secrets:                 opts.Secrets,
		logger:                  resolved.logger,
		now:                     resolved.now,
		defaultMMDBDir:          opts.DefaultMMDBDir,
		onlineMinInt:            resolved.onlineMinInt,
		failCooldown:            resolved.failCooldown,
		unknownCacheTTL:         resolved.unknownCacheTTL,
		downloadTimeout:         resolved.downloadTimeout,
		maxQueueSize:            resolved.maxQueueSize,
		memCacheMax:             resolved.memCacheMax,
		downloadInterval:        resolved.downloadInterval,
		maxMindBaseURL:          opts.MaxMindBaseURL,
		persistFlushInterval:    resolved.persistFlushInterval,
		persistBatchSize:        resolved.persistBatchSize,
		persistMaxPending:       resolved.persistMaxPending,
		persistWriteTimeout:     resolved.persistWriteTimeout,
		persistCloseTimeout:     resolved.persistCloseTimeout,
		diskCacheMaxAge:         resolved.diskCacheMaxAge,
		diskCacheMaxEntries:     resolved.diskCacheMaxEntries,
		persistPruneEveryWrites: resolved.persistPruneEveryWrites,
		cfg:                     normCfg,
		cfgGen:                  1,
		mmdb:                    newMMDBManager(opts.MMDBRecheck, resolved.now, resolved.logger),
		memCache:                make(map[string]*Location),
		unknownCache:            make(map[string]*unknownCacheEntry),
		unknownOrder:            list.New(),
		failedIPs:               make(map[string]time.Time),
		inflight:                make(map[string]*inflightCall),
		queueSignal:             make(chan struct{}, 1),
		onlineDisabled:          normCfg.Mode == ModeLocal,
		onlineCtx:               onlineCtx,
		onlineCancel:            onlineCancel,
		workerCtx:               ctx,
		workerCancel:            cancel,
	}

	if batchCache != nil {
		pCtx, pCancel := context.WithCancel(context.Background())
		s.persistPending = make(map[string]CacheEntry)
		s.persistWake = make(chan struct{}, 1)
		s.persistStopCh = make(chan struct{})
		s.persistCtx = pCtx
		s.persistCancel = pCancel
		s.persistWG.Add(1)
		go s.runPersistWorker()
	}

	s.workerWG.Add(1)
	go s.runOnlineWorker()

	s.autoDownloadRunner.StartLoop(ctx, schedule.LoopOptions{
		Name:     "geoip.auto_download",
		Interval: resolved.downloadInterval,
		Logger:   resolved.logger,
	}, func(runCtx context.Context) {
		cfg := s.Config()
		if !cfg.AutoDownload {
			return
		}
		if _, err := s.DownloadMMDB(runCtx); err != nil {
			s.logger.Warn("scheduled GeoIP MMDB auto-download failed", "error", err)
		}
	})

	return s
}

// Config 返回当前生效配置的副本。
func (s *Service) Config() Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

func (s *Service) configSnapshot() (Config, uint64) {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg, s.cfgGen
}

// UpdateConfig 动态更新 GeoIP 配置，并在目录变化时重新检测 MMDB。
// 当切到严格 local 模式时，立即清空待发在线队列并取消在途在线请求，保证严格不出网。
func (s *Service) UpdateConfig(next Config) Config {
	norm := NormalizeConfig(next, s.defaultMMDBDir)
	s.cfgMu.Lock()
	oldDir := s.cfg.MMDBDir
	oldMode := s.cfg.Mode
	if !downloadConfigEqual(s.cfg, norm) {
		s.cfgGen++
	}
	s.cfg = norm
	s.cfgMu.Unlock()

	if norm.Mode == ModeLocal {
		s.disableAndDrainOnline()
	} else {
		s.queueMu.Lock()
		s.onlineDisabled = false
		s.queueMu.Unlock()
	}

	if norm.MMDBDir != oldDir {
		_ = s.mmdb.Reload(norm.MMDBDir)
	}
	// 切换模式时清空内存缓存中的 Unknown 占位项，以便 local_first/online 能立即回源补全。
	if norm.Mode != oldMode && (norm.Mode == ModeLocalFirst || norm.Mode == ModeOnline) {
		s.purgeUnknownFromMemCache()
	}
	return norm
}

func (s *Service) disableAndDrainOnline() {
	s.queueMu.Lock()
	s.onlineDisabled = true
	pending := s.queue
	s.queue = nil
	s.queueMu.Unlock()

	// 取消当前在途的在线查询 ctx，并预建新的 onlineCtx 供后续切回在线模式时使用。
	s.onlineMu.Lock()
	oldCancel := s.onlineCancel
	s.onlineCtx, s.onlineCancel = context.WithCancel(s.workerCtx)
	s.onlineMu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}

	for _, job := range pending {
		job.result <- nil
	}
}

func (s *Service) currentOnlineContext() context.Context {
	s.onlineMu.Lock()
	ctx := s.onlineCtx
	s.onlineMu.Unlock()
	if ctx == nil {
		return s.workerCtx
	}
	return ctx
}

// Status 返回当前 GeoIP 的无副作用只读状态（兼容 neko-master configuredProvider/effectiveProvider 语义）。
func (s *Service) Status() Status {
	cfg := s.Config()
	missing := MissingMMDBFiles(cfg.MMDBDir)
	ready := len(missing) == 0

	effective := cfg.Mode
	if cfg.Mode == ModeLocalFirst {
		if ready {
			effective = ModeLocal
		} else {
			effective = ModeOnline
		}
	}
	// 注意：ModeLocal 下即使 MMDB 未就绪，effective 仍为 ModeLocal（绝不回退在线）。

	safeOnlineURL, _ := MaskUnsafeURL("geoip_online_api_url", cfg.OnlineAPIURL, false)
	return Status{
		ConfiguredMode:       cfg.Mode,
		EffectiveMode:        effective,
		MMDBDir:              cfg.MMDBDir,
		LocalMMDBReady:       ready,
		MissingMMDBFiles:     missing,
		OnlineAPIURL:         safeOnlineURL,
		AutoDownload:         cfg.AutoDownload,
		OnlineLookupFailures: s.onlineFailCount.Load(),
	}
}

// ReloadMMDB 强制重新加载本地 MMDB（供测试或运维手动刷新使用）。
func (s *Service) ReloadMMDB() error {
	err := s.mmdb.Reload(s.Config().MMDBDir)
	if err == nil {
		s.purgeUnknownFromMemCache()
	}
	return err
}

func (s *Service) targetIPChecker() func(netip.Addr) error {
	if s.testCheckTargetIP != nil {
		return s.testCheckTargetIP
	}
	return ipclass.CheckPublic
}

func downloadConfigEqual(a, b Config) bool {
	return a.MMDBDir == b.MMDBDir &&
		a.DownloadSource == b.DownloadSource &&
		a.CustomCityURL == b.CustomCityURL &&
		a.CustomASNURL == b.CustomASNURL &&
		a.CustomCountryURL == b.CustomCountryURL &&
		a.MaxMindAccountID == b.MaxMindAccountID &&
		a.MaxMindLicenseKeySecretID == b.MaxMindLicenseKeySecretID
}

// buildSafeCheckRedirect 为 GeoIP 在线查询和 MMDB 下载构造安全的重定向校验回调：
//   - 限制最大重定向跳数；
//   - 禁止任何跳从 HTTPS 降级到 HTTP（覆盖 HTTP -> HTTPS -> HTTP 跳转链，以及 httpsOnly=true 时的任何非 HTTPS 跳转）；
//   - 禁止在跳转 URL 中内嵌 userinfo，同时允许对象存储预签名查询参数；
//   - 剥离所有凭据请求头（Authorization / Proxy-Authorization / Cookie），防止凭据泄漏到跳转目标；
//   - 目标 IP 仍由底层 GuardedDialContext 逐跳按统一公网分类校验。
func buildSafeCheckRedirect(origScheme string, httpsOnly bool) func(req *http.Request, via []*http.Request) error {
	baseRequireHTTPS := httpsOnly || strings.EqualFold(origScheme, "https")
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxHTTPRedirects {
			return fmt.Errorf("stopped after %d redirects", maxHTTPRedirects)
		}
		if req == nil || req.URL == nil {
			return errors.New("redirect target URL is empty")
		}
		requireHTTPS := baseRequireHTTPS
		if !requireHTTPS {
			for _, prev := range via {
				if prev != nil && prev.URL != nil && strings.EqualFold(prev.URL.Scheme, "https") {
					requireHTTPS = true
					break
				}
			}
		}
		if err := validateRedirectURL(req.URL.String(), requireHTTPS); err != nil {
			return err
		}
		req.Header.Del("Authorization")
		req.Header.Del("Proxy-Authorization")
		req.Header.Del("Cookie")
		return nil
	}
}

// Lookup 同步查询单个 IP 的地理与 ASN 信息（按当前模式路由，并对私有/保留/fake-ip/文档地址拦截）。
func (s *Service) Lookup(ctx context.Context, rawIP string) *Location {
	var cls IPClass
	var addr netip.Addr
	if s.testClassifyIP != nil {
		cls, addr = s.testClassifyIP(rawIP)
	} else {
		cls, addr = ClassifyIP(rawIP)
	}
	switch cls {
	case IPClassInvalid:
		return nil
	case IPClassLocal:
		return LocalLocation()
	case IPClassReserved:
		return ReservedLocation()
	}

	ip := addr.String()
	cfg := s.Config()

	// 1. 内存缓存命中
	if loc := s.getMemCache(ip); loc != nil {
		if cfg.Mode == ModeLocal || !isUnknownCountry(loc) {
			return loc
		}
	}

	// 2. 持久缓存命中（traffic.db geoip_cache）
	if s.cache != nil {
		if cached, err := s.cache.GetGeoIPCache(ctx, ip); err == nil && cached != nil {
			if cfg.Mode == ModeLocal || !isUnknownCountry(cached) {
				s.clearFailed(ip)
				s.putMemCache(ip, cached)
				return cached
			}
		}
	}

	// 3. 本地 MMDB 查询（local 与 local_first 模式）
	if cfg.Mode == ModeLocal || cfg.Mode == ModeLocalFirst {
		loc, ready, err := s.mmdb.Lookup(cfg.MMDBDir, addr)
		if err != nil {
			s.logger.Warn("local MMDB lookup error", "error", err)
		}
		if ready && loc != nil {
			if cfg.Mode == ModeLocal {
				// local 模式严格不走在线查询，即使为 Unknown 也直接返回并缓存。
				s.saveCaches(ctx, ip, loc)
				return loc
			}
			if !isUnknownCountry(loc) {
				s.saveCaches(ctx, ip, loc)
				return loc
			}
			// local_first 下本地未命中有效国家：尝试在线回源。
			// 若在线返回有效国家，则补齐本地已查到的非空字段（如 ASN）并保存缓存；
			// 若在线失败或返回 Unknown，则保留本地 MMDB 字段（ASN 等）并照常写入缓存。
			if onlineLoc := s.lookupOnlineSingleflight(ctx, ip); onlineLoc != nil {
				if !isUnknownCountry(onlineLoc) {
					merged := mergeFallbackLocationFields(onlineLoc, loc)
					if merged != nil && *merged != *onlineLoc {
						s.saveCaches(ctx, ip, merged)
					}
					return merged
				}
				merged := mergeFallbackLocationFields(loc, onlineLoc)
				s.putUnknownCache(ip, merged)
				s.saveCaches(ctx, ip, merged)
				return merged
			}
			s.saveCaches(ctx, ip, loc)
			return loc
		}
		if cfg.Mode == ModeLocal {
			// local 模式 MMDB 未就绪时绝不发往在线服务！
			return nil
		}
	}

	// 4. 在线查询（online 模式，或 local_first 下本地 MMDB 未就绪时）
	return s.lookupOnlineSingleflight(ctx, ip)
}

// Close 停止在线 worker、自动下载循环，有界排空待落盘 GeoIP 缓存并释放本地 MMDB 句柄。
func (s *Service) Close() {
	s.workerCancel()
	s.autoDownloadRunner.Stop()

	s.inflightMu.Lock()
	s.inflightClosed = true
	s.inflightMu.Unlock()

	s.downloadMu.Lock()
	s.downloadClosed = true
	s.downloadMu.Unlock()

	s.queueMu.Lock()
	s.closed = true
	pending := s.queue
	s.queue = nil
	s.queueMu.Unlock()

	for _, job := range pending {
		job.result <- nil
	}

	s.workerWG.Wait()

	// 先等待在线查询协程退出，再关闭并有界排空批量缓存持久化协程，避免遗漏最后一批在线结果；
	// 若已有写库批次阻塞，persistCloseTimeout 到期后自动取消 persistCtx，确保 Close 有界返回。
	var closeDeadlineTimer *time.Timer
	s.persistMu.Lock()
	if !s.persistClosed {
		s.persistClosed = true
		if s.persistStopCh != nil {
			close(s.persistStopCh)
		}
		if s.persistCancel != nil {
			closeDeadlineTimer = time.AfterFunc(s.persistCloseTimeout, s.persistCancel)
		}
	}
	s.persistMu.Unlock()
	s.persistWG.Wait()
	if closeDeadlineTimer != nil {
		closeDeadlineTimer.Stop()
	}
	if s.persistCancel != nil {
		s.persistCancel()
	}

	s.mmdb.Close()
}

// PruneDiskCache 按内部默认的年龄与条目上限对磁盘 geoip_cache 执行有界分批收敛。
func (s *Service) PruneDiskCache(ctx context.Context) (expiredDeleted, evictedDeleted int64, err error) {
	if s.prunableCache == nil {
		return 0, 0, nil
	}
	var cutoff time.Time
	if s.diskCacheMaxAge > 0 {
		cutoff = s.now().UTC().Add(-s.diskCacheMaxAge)
	}
	return s.prunableCache.PruneGeoIPCache(ctx, cutoff, s.diskCacheMaxEntries)
}

func (s *Service) classifyIP(rawIP string) (IPClass, netip.Addr) {
	if s.testClassifyIP != nil {
		return s.testClassifyIP(rawIP)
	}
	return ClassifyIP(rawIP)
}
