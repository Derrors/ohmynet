// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/modules/geo/geo.service.ts
package geoip

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	// MaxOnlineQueueSize 为在线查询等待队列上限（与规格 §4 / neko-master 一致：100）。
	MaxOnlineQueueSize = 100
	// DefaultOnlineMinInterval 为在线请求最小间隔（与规格 §4 / neko-master 一致：100ms）。
	DefaultOnlineMinInterval = 100 * time.Millisecond
	// DefaultFailCooldown 为单个 IP 在线查询失败后的冷却时间（与规格 §4 / neko-master 一致：30 分钟）。
	DefaultFailCooldown = 30 * time.Minute
	// DefaultMemoryCacheMaxEntries 为内存缓存条目上限（与规格 §4 / neko-master 一致：50000）。
	DefaultMemoryCacheMaxEntries = 50000
	// onlineHTTPTimeout 为单次在线查询请求超时。
	onlineHTTPTimeout   = 8 * time.Second
	maxOnlineRespBytes  = 64 * 1024
	failedCleanupPeriod = 10 * time.Minute
)

// ServiceOptions 配置 GeoIP 服务依赖与调优参数（便于测试缩短间隔与上限）。
type ServiceOptions struct {
	Config            Config
	DefaultMMDBDir    string
	NetMgr            *netx.Manager
	Cache             CacheStore
	Secrets           SecretResolver
	Logger            *slog.Logger
	Now               func() time.Time
	OnlineMinInterval time.Duration
	FailCooldown      time.Duration
	MaxQueueSize      int
	MemoryCacheMax    int
	MMDBRecheck       time.Duration
	DownloadInterval  time.Duration
	MaxMindBaseURL    string // 仅测试覆盖 MaxMind 下载基地址
}

type onlineJob struct {
	ip     string
	result chan *Location
}

type inflightCall struct {
	done chan struct{}
	res  *Location
}

// Service 提供线程安全的 GeoIP 解析服务（支持 local / local_first / online 三种模式）。
type Service struct {
	netMgr           *netx.Manager
	cache            CacheStore
	secrets          SecretResolver
	logger           *slog.Logger
	now              func() time.Time
	defaultMMDBDir   string
	onlineMinInt     time.Duration
	failCooldown     time.Duration
	maxQueueSize     int
	memCacheMax      int
	downloadInterval time.Duration
	maxMindBaseURL   string

	cfgMu sync.RWMutex
	cfg   Config

	mmdb *mmdbManager

	memMu      sync.Mutex
	memCache   map[string]*Location
	memOrder   []string
	failedIPs  map[string]time.Time
	lastFailGC time.Time

	inflightMu sync.Mutex
	inflight   map[string]*inflightCall

	queueMu        sync.Mutex
	queue          []onlineJob
	queueSignal    chan struct{}
	onlineDisabled bool
	closed         bool

	onlineMu     sync.Mutex
	onlineCtx    context.Context
	onlineCancel context.CancelFunc

	workerCtx          context.Context
	workerCancel       context.CancelFunc
	workerWG           sync.WaitGroup
	autoDownloadRunner schedule.Runner
}

// NewService 创建并启动 GeoIP 服务（含在线请求串行限速 worker 与可选周级下载检查协程）。
func NewService(opts ServiceOptions) *Service {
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

	ctx, cancel := context.WithCancel(context.Background())
	onlineCtx, onlineCancel := context.WithCancel(ctx)
	normCfg := NormalizeConfig(opts.Config, opts.DefaultMMDBDir)
	s := &Service{
		netMgr:           netMgr,
		cache:            opts.Cache,
		secrets:          opts.Secrets,
		logger:           logger,
		now:              nowFn,
		defaultMMDBDir:   opts.DefaultMMDBDir,
		onlineMinInt:     onlineMinInt,
		failCooldown:     failCooldown,
		maxQueueSize:     maxQueue,
		memCacheMax:      memMax,
		downloadInterval: dlInterval,
		maxMindBaseURL:   opts.MaxMindBaseURL,
		cfg:              normCfg,
		mmdb:             newMMDBManager(opts.MMDBRecheck, nowFn, logger),
		memCache:         make(map[string]*Location),
		failedIPs:        make(map[string]time.Time),
		inflight:         make(map[string]*inflightCall),
		queueSignal:      make(chan struct{}, 1),
		onlineDisabled:   normCfg.Mode == ModeLocal,
		onlineCtx:        onlineCtx,
		onlineCancel:     onlineCancel,
		workerCtx:        ctx,
		workerCancel:     cancel,
	}

	s.workerWG.Add(1)
	go s.runOnlineWorker()

	s.autoDownloadRunner.StartLoop(ctx, schedule.LoopOptions{
		Name:     "geoip.auto_download",
		Interval: dlInterval,
		Logger:   logger,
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

// UpdateConfig 动态更新 GeoIP 配置，并在目录变化时重新检测 MMDB。
// 当切到严格 local 模式时，立即清空待发在线队列并取消在途在线请求，保证严格不出网（B4）。
func (s *Service) UpdateConfig(next Config) Config {
	norm := NormalizeConfig(next, s.defaultMMDBDir)
	s.cfgMu.Lock()
	oldDir := s.cfg.MMDBDir
	oldMode := s.cfg.Mode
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
		ConfiguredMode:   cfg.Mode,
		EffectiveMode:    effective,
		MMDBDir:          cfg.MMDBDir,
		LocalMMDBReady:   ready,
		MissingMMDBFiles: missing,
		OnlineAPIURL:     safeOnlineURL,
		AutoDownload:     cfg.AutoDownload,
	}
}

// ReloadMMDB 强制重新加载本地 MMDB（供测试或运维手动刷新使用）。
func (s *Service) ReloadMMDB() error {
	return s.mmdb.Reload(s.Config().MMDBDir)
}

// Lookup 同步查询单个 IP 的地理与 ASN 信息（按当前模式路由，并对私有/保留/fake-ip/文档地址拦截）。
func (s *Service) Lookup(ctx context.Context, rawIP string) *Location {
	cls, addr := ClassifyIP(rawIP)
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
			// local_first 下本地未命中有效国家：尝试在线回源，在线失败时仍回退本地结果。
			if onlineLoc := s.lookupOnlineSingleflight(ctx, ip); onlineLoc != nil {
				return onlineLoc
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

// LookupAsync 异步查询单个 IP，绝不阻塞调用方（供流量采集器调用）。
func (s *Service) LookupAsync(ip string, cb func(*Location)) {
	if cb == nil {
		return
	}
	cls, _ := ClassifyIP(ip)
	switch cls {
	case IPClassInvalid:
		return
	case IPClassLocal:
		cb(LocalLocation())
		return
	case IPClassReserved:
		cb(ReservedLocation())
		return
	}

	// 内存缓存快路径：避免为热点 IP 创建多余 goroutine。
	cfg := s.Config()
	if loc := s.getMemCache(ip); loc != nil && (cfg.Mode == ModeLocal || !isUnknownCountry(loc)) {
		cb(loc)
		return
	}

	s.workerWG.Add(1)
	go func() {
		defer s.workerWG.Done()
		if loc := s.Lookup(s.workerCtx, ip); loc != nil {
			cb(loc)
		}
	}()
}

// Close 停止在线 worker、自动下载循环并释放本地 MMDB 句柄。
func (s *Service) Close() {
	s.workerCancel()
	s.autoDownloadRunner.Stop()

	s.queueMu.Lock()
	s.closed = true
	pending := s.queue
	s.queue = nil
	s.queueMu.Unlock()

	for _, job := range pending {
		job.result <- nil
	}

	s.workerWG.Wait()
	s.mmdb.Close()
}

func (s *Service) lookupOnlineSingleflight(ctx context.Context, ip string) *Location {
	// 二次安全防线：发往在线队列前再次确认当前非严格 local 模式，且只放行公网单播 IP。
	if s.Config().Mode == ModeLocal {
		return nil
	}
	if cls, _ := ClassifyIP(ip); cls != IPClassPublic {
		return nil
	}
	if s.isInFailCooldown(ip) {
		return nil
	}

	s.inflightMu.Lock()
	if call, ok := s.inflight[ip]; ok {
		s.inflightMu.Unlock()
		select {
		case <-call.done:
			return call.res
		case <-ctx.Done():
			return nil
		}
	}
	call := &inflightCall{done: make(chan struct{})}
	s.inflight[ip] = call
	s.inflightMu.Unlock()

	res := s.enqueueOnline(ctx, ip)

	call.res = res
	close(call.done)

	s.inflightMu.Lock()
	delete(s.inflight, ip)
	s.inflightMu.Unlock()

	return res
}

func (s *Service) enqueueOnline(ctx context.Context, ip string) *Location {
	resCh := make(chan *Location, 1)

	s.queueMu.Lock()
	if s.closed || s.onlineDisabled {
		s.queueMu.Unlock()
		return nil
	}
	if len(s.queue) >= s.maxQueueSize {
		s.queueMu.Unlock()
		s.logger.Warn("geoip online queue overflow, dropping lookup", "max_queue", s.maxQueueSize)
		return nil
	}
	s.queue = append(s.queue, onlineJob{ip: ip, result: resCh})
	s.queueMu.Unlock()

	select {
	case s.queueSignal <- struct{}{}:
	default:
	}

	select {
	case loc := <-resCh:
		return loc
	case <-ctx.Done():
		return nil
	case <-s.workerCtx.Done():
		return nil
	}
}

func (s *Service) runOnlineWorker() {
	defer s.workerWG.Done()

	var lastReq time.Time
	for {
		job, ok := s.popNextJob()
		if !ok {
			select {
			case <-s.workerCtx.Done():
				return
			case <-s.queueSignal:
				continue
			}
		}

		// 限速：确保两次在线请求间隔不少于 onlineMinInt（默认 100ms）。
		if s.Config().Mode == ModeLocal {
			job.result <- nil
			continue
		}
		if !lastReq.IsZero() && s.onlineMinInt > 0 {
			wait := s.onlineMinInt - s.now().Sub(lastReq)
			if wait > 0 {
				onlineCtx := s.currentOnlineContext()
				timer := time.NewTimer(wait)
				select {
				case <-s.workerCtx.Done():
					timer.Stop()
					job.result <- nil
					return
				case <-onlineCtx.Done():
					timer.Stop()
					job.result <- nil
					continue
				case <-timer.C:
				}
			}
		}

		if s.Config().Mode == ModeLocal {
			job.result <- nil
			continue
		}
		loc := s.fetchOnline(s.currentOnlineContext(), job.ip)
		lastReq = s.now()
		s.maybeCleanupFailedIPs()
		job.result <- loc
	}
}

func (s *Service) popNextJob() (onlineJob, bool) {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	if len(s.queue) == 0 {
		return onlineJob{}, false
	}
	job := s.queue[0]
	s.queue[0] = onlineJob{}
	s.queue = s.queue[1:]
	if len(s.queue) == 0 {
		s.queue = nil
	} else if cap(s.queue) > 32 && len(s.queue)*2 < cap(s.queue) {
		compacted := make([]onlineJob, len(s.queue))
		copy(compacted, s.queue)
		s.queue = compacted
	}
	return job, true
}

func (s *Service) fetchOnline(ctx context.Context, ip string) *Location {
	// 终极安全防线：发起 HTTP 请求前再次核验当前模式非严格 local 且目标为公网单播 IP（B4）。
	cfg := s.Config()
	if cfg.Mode == ModeLocal {
		return nil
	}
	if cls, _ := ClassifyIP(ip); cls != IPClassPublic {
		return nil
	}

	lookupURL, err := buildOnlineLookupURL(cfg.OnlineAPIURL, ip)
	if err != nil {
		s.markFailed(ip)
		return nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, onlineHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, lookupURL, nil)
	if err != nil {
		s.markFailed(ip)
		return nil
	}
	req.Header.Set("Accept", "application/json")

	httpClient := s.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout: onlineHTTPTimeout,
	})
	resp, err := httpClient.Do(req)
	if err != nil {
		// 若因切到 local 模式被主动取消，不写入失败冷却表。
		if s.Config().Mode != ModeLocal {
			s.markFailed(ip)
		}
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.markFailed(ip)
		return nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOnlineRespBytes))
	if err != nil {
		s.markFailed(ip)
		return nil
	}

	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		s.markFailed(ip)
		return nil
	}

	var loc *Location
	if reserved, _ := payload["reserved"].(bool); reserved {
		loc = ReservedLocation()
	} else {
		loc = &Location{
			Country:       anyToString(payload["country"], "Unknown"),
			CountryName:   anyToString(payload["country_name"], "Unknown"),
			City:          anyToString(payload["city"], ""),
			ASN:           anyToString(payload["asn"], ""),
			ASName:        anyToString(payload["as_name"], ""),
			ASDomain:      anyToString(payload["as_domain"], ""),
			Continent:     anyToString(payload["continent"], "Unknown"),
			ContinentName: anyToString(payload["continent_name"], "Unknown"),
		}
	}

	s.saveCaches(ctx, ip, loc)
	return loc
}

func (s *Service) saveCaches(ctx context.Context, ip string, loc *Location) {
	if loc == nil {
		return
	}
	s.clearFailed(ip)
	s.putMemCache(ip, loc)
	if s.cache != nil {
		if err := s.cache.SaveGeoIPCache(ctx, ip, loc); err != nil {
			s.logger.Warn("failed to persist geoip cache", "error", err)
		}
	}
}

func (s *Service) getMemCache(ip string) *Location {
	s.memMu.Lock()
	defer s.memMu.Unlock()
	loc := s.memCache[ip]
	if loc == nil {
		return nil
	}
	cp := *loc
	return &cp
}

func (s *Service) putMemCache(ip string, loc *Location) {
	if loc == nil {
		return
	}
	cp := *loc
	s.memMu.Lock()
	defer s.memMu.Unlock()
	if _, exists := s.memCache[ip]; !exists {
		s.memOrder = append(s.memOrder, ip)
	}
	s.memCache[ip] = &cp

	popped := false
	for len(s.memCache) > s.memCacheMax && len(s.memOrder) > 0 {
		oldest := s.memOrder[0]
		s.memOrder[0] = ""
		s.memOrder = s.memOrder[1:]
		popped = true
		delete(s.memCache, oldest)
	}
	if popped {
		if len(s.memOrder) == 0 {
			s.memOrder = nil
		} else if cap(s.memOrder) > 64 && len(s.memOrder)*2 < cap(s.memOrder) {
			compacted := make([]string, len(s.memOrder))
			copy(compacted, s.memOrder)
			s.memOrder = compacted
		}
	}
}

func (s *Service) purgeUnknownFromMemCache() {
	s.memMu.Lock()
	defer s.memMu.Unlock()
	prevLen := len(s.memOrder)
	kept := s.memOrder[:0]
	for _, ip := range s.memOrder {
		loc := s.memCache[ip]
		if loc == nil || isUnknownCountry(loc) {
			delete(s.memCache, ip)
			continue
		}
		kept = append(kept, ip)
	}
	for i := len(kept); i < prevLen; i++ {
		s.memOrder[i] = ""
	}
	if len(kept) == 0 {
		s.memOrder = nil
	} else if cap(kept) > 64 && len(kept)*2 < cap(kept) {
		compacted := make([]string, len(kept))
		copy(compacted, kept)
		s.memOrder = compacted
	} else {
		s.memOrder = kept
	}
}

func (s *Service) isInFailCooldown(ip string) bool {
	s.memMu.Lock()
	defer s.memMu.Unlock()
	failedAt, ok := s.failedIPs[ip]
	if !ok {
		return false
	}
	return s.now().Sub(failedAt) < s.failCooldown
}

func (s *Service) markFailed(ip string) {
	s.memMu.Lock()
	s.failedIPs[ip] = s.now()
	s.memMu.Unlock()
}

func (s *Service) clearFailed(ip string) {
	s.memMu.Lock()
	delete(s.failedIPs, ip)
	s.memMu.Unlock()
}

func (s *Service) maybeCleanupFailedIPs() {
	now := s.now()
	s.memMu.Lock()
	defer s.memMu.Unlock()
	if now.Sub(s.lastFailGC) < failedCleanupPeriod {
		return
	}
	s.lastFailGC = now
	for ip, failedAt := range s.failedIPs {
		if now.Sub(failedAt) >= s.failCooldown {
			delete(s.failedIPs, ip)
		}
	}
}

func buildOnlineLookupURL(baseURL, ip string) (string, error) {
	safeBase, err := ValidateSafeURL("geoip_online_api_url", baseURL, false)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(safeBase)
	if err != nil {
		return "", fmt.Errorf("invalid geoip online api url")
	}
	q := u.Query()
	q.Set("ip", ip)
	if !q.Has("meituan") {
		q.Set("meituan", "false")
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func anyToString(v any, fallback string) string {
	switch x := v.(type) {
	case string:
		t := strings.TrimSpace(x)
		if t != "" {
			return t
		}
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case int:
		return strconv.Itoa(x)
	}
	return fallback
}

func isUnknownCountry(loc *Location) bool {
	if loc == nil {
		return true
	}
	c := strings.TrimSpace(loc.Country)
	return c == "" || strings.EqualFold(c, "unknown")
}
