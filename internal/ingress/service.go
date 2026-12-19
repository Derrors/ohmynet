package ingress

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// basicAuthVerifiedCacheTTL 为 Basic Auth 成功凭据的 HMAC 缓存有效期（5 分钟）。
	basicAuthVerifiedCacheTTL = 5 * time.Minute
	// basicAuthVerifiedCacheMax 限制内存缓存条目上限，避免异常流量耗尽内存。
	basicAuthVerifiedCacheMax = 1024
	// defaultCertRetryBaseDelay 为启动时首次加载证书失败后的初始退避间隔。
	defaultCertRetryBaseDelay = 2 * time.Second
	// defaultCertRetryMaxDelay 为启动证书加载重试的最大退避上限。
	defaultCertRetryMaxDelay = 60 * time.Second
)

// ServiceConfig 配置统一入口服务。
type ServiceConfig struct {
	App                core.App
	NetMgr             *netx.Manager
	Secrets            SecretStore
	CertProvider       CertificateProvider // 必需依赖（亦可启动前经 SetCertificateProvider 注入）
	Audit              audit.Recorder
	Reconciler         *reconcile.Executor // 可选：提供时将 ingress 注册为 reconcile.StepApplier（仅处理 owned 对象）
	AdminHTTPAddr      string              // ohmynet 管理界面实际监听地址，用于端口冲突校验与管理界面反代保护
	Logger             *slog.Logger
	AccessLogger       *slog.Logger
	LocalAllIPs        func() ([]netip.Addr, error)         // 仅测试覆盖使用，默认 netMgr.LocalAllIPs
	VerifyBasicAuth    func(stored, user, pass string) bool // 仅测试覆盖使用，默认 secret.VerifyBasicAuth
	Now                func() time.Time
	CertRetryBaseDelay time.Duration // 可选：启动证书加载失败重试初始退避，默认 2s
	CertRetryMaxDelay  time.Duration // 可选：启动证书加载失败重试最大退避，默认 60s
}

type secretAuthEpoch struct {
	global uint64
	secret uint64
}

type authVerifiedEntry struct {
	expiresAt time.Time
	secretID  string
}

// Service 管理 ingress 监听设置、TLS 证书热更新、入口路由 CRUD 与反向代理转发。
// 路由与监听修改为进程内生效操作，不经由 Reconciler，但均记录审计并立即生效。
type Service struct {
	app                       core.App
	netMgr                    *netx.Manager
	secrets                   SecretStore
	audit                     audit.Recorder
	adminHTTPAddr             string
	logger                    *slog.Logger
	accessLogger              *slog.Logger
	now                       func() time.Time
	localAllIPsFn             func() ([]netip.Addr, error)
	verifyBasicAuthFn         func(stored, user, pass string) bool
	basicAuthHMACKey          [32]byte
	basicAuthCookieKey        [32]byte
	maxConnectionsOverride    int           // 仅供内部测试调低单监听器并发连接上限
	maxConnsPerSourceOverride int           // 仅供内部测试调低单来源并发连接上限
	readHeaderTimeoutOverride time.Duration // 仅供内部测试调短慢速请求头超时

	certProviderMu sync.RWMutex
	certProvider   CertificateProvider

	certReloadMu             sync.Mutex
	certLoadErrMu            sync.RWMutex
	certLoadErr              string
	certRetryBaseDelay       time.Duration
	certRetryMaxDelay        time.Duration
	certRetryWaitFn          func(ctx context.Context, delay time.Duration) error
	beforeStartCertRetryHook func() // 仅包内测试用于卡住 Start 与 startCertRetry 之间的窗口
	onRetryBeforeReloadHook  func() // 仅包内测试用于确定性观测重试协程已离开 waitCertRetry
	onCertReloadContended    func() // 仅包内测试用于确定性观测并发 ReloadCertificates 锁竞争
	certRetryMu              sync.Mutex
	stopped                  bool
	certRetryCancel          context.CancelFunc
	certRetryWG              sync.WaitGroup

	certStore                  *CertStore
	rateLimiter                *BasicAuthRateLimiter
	lanTopoWarn                *netx.PeerWarnDeduper
	transportSecure            *adminTokenTransport
	transportSkipVerify        *adminTokenTransport
	transportSecureNoAdmin     *http.Transport
	transportSkipVerifyNoAdmin *http.Transport

	routes            atomic.Pointer[routeTable]
	inboundStats      *InboundStatsRegistry
	ingressProtoToken atomic.Value // 存储进程内随机字符串，供管理界面反代覆写受信任协议头
	adminHTTPAddrVal  atomic.Value // 存储 ohmynet 管理界面实际监听地址（并发安全，支持动态绑定端口更新）

	authCacheMu       sync.RWMutex
	authCacheGen      uint64                         // 缓存代数：clearAuthCache 与密钥失效均递增，用于判断是否允许写回缓存
	authGlobalEpoch   uint64                         // 全局凭据代数：无指定 secretID 的全量失效时递增
	authSecretEpochs  map[string]uint64              // 按 secretID 维护的 Cookie 凭据代数：单个密钥更新/删除仅使该密钥的 Cookie 失效
	authCache         map[string]string              // secretID -> stored JSON (user + bcrypt hash, never plaintext password)
	authVerifiedCache map[[32]byte]authVerifiedEntry // HMAC-SHA256(key, secretID|user|pass) -> 过期时间与归属 secretID（仅存验证成功）

	// reloadMu 串行化 Start / Stop / UpdateSettings 对监听器的启停与状态切换，避免并发重载泄漏 TCP 端口；
	// 锁序约定：reloadMu 始终先于 listenerMu 获取，listenerMu 仅用于保护 listeners/started/curSettings 瞬时读写。
	reloadMu    sync.Mutex
	listenerMu  sync.Mutex
	started     bool
	curSettings Settings
	listeners   []*activeListener
}

// NewService 创建统一入口服务。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.App == nil {
		return nil, errors.New("ingress service requires app")
	}
	if cfg.Secrets == nil {
		return nil, errors.New("ingress service requires secret store")
	}
	netMgr := cfg.NetMgr
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{})
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	accessLogger := cfg.AccessLogger
	if accessLogger == nil {
		accessLogger = logger
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	allIPsFn := cfg.LocalAllIPs
	if allIPsFn == nil {
		allIPsFn = netMgr.LocalAllIPs
	}
	verifyFn := cfg.VerifyBasicAuth
	if verifyFn == nil {
		verifyFn = secret.VerifyBasicAuth
	}

	var hmacKey [32]byte
	if _, err := rand.Read(hmacKey[:]); err != nil {
		return nil, fmt.Errorf("generate ingress basic_auth cache HMAC key: %w", err)
	}
	var cookieKey [32]byte
	if _, err := rand.Read(cookieKey[:]); err != nil {
		return nil, fmt.Errorf("generate ingress basic_auth cookie signing key: %w", err)
	}

	certRetryBase := cfg.CertRetryBaseDelay
	if certRetryBase <= 0 {
		certRetryBase = defaultCertRetryBaseDelay
	}
	certRetryMax := cfg.CertRetryMaxDelay
	if certRetryMax <= 0 {
		certRetryMax = defaultCertRetryMaxDelay
	}
	if certRetryMax < certRetryBase {
		certRetryMax = certRetryBase
	}

	svc := &Service{
		app:                cfg.App,
		netMgr:             netMgr,
		secrets:            cfg.Secrets,
		certProvider:       cfg.CertProvider,
		certRetryBaseDelay: certRetryBase,
		certRetryMaxDelay:  certRetryMax,
		audit:              cfg.Audit,
		adminHTTPAddr:      strings.TrimSpace(cfg.AdminHTTPAddr),
		logger:             logger,
		accessLogger:       accessLogger,
		now:                nowFn,
		localAllIPsFn:      allIPsFn,
		verifyBasicAuthFn:  verifyFn,
		basicAuthHMACKey:   hmacKey,
		basicAuthCookieKey: cookieKey,
		inboundStats:       NewInboundStatsRegistry(),
		certStore:          NewCertStore(nowFn),
		rateLimiter:        NewBasicAuthRateLimiter(nowFn),
		lanTopoWarn:        netx.NewPeerWarnDeduper(time.Minute, 256),
		authSecretEpochs:   make(map[string]uint64),
		authCache:          make(map[string]string),
		authVerifiedCache:  make(map[[32]byte]authVerifiedEntry),
	}
	svc.transportSecure = svc.newAdminTokenTransport(netMgr, netx.HTTPClientOptions{
		Family: netx.FamilyAny,
	})
	svc.transportSkipVerify = svc.newAdminTokenTransport(netMgr, netx.HTTPClientOptions{
		Family:             netx.FamilyAny,
		InsecureSkipVerify: true,
	})
	svc.transportSecureNoAdmin = svc.wrapAdminUIGuardTransport(netMgr.NewReverseProxyTransport(netx.HTTPClientOptions{
		Family: netx.FamilyAny,
	}))
	svc.transportSkipVerifyNoAdmin = svc.wrapAdminUIGuardTransport(netMgr.NewReverseProxyTransport(netx.HTTPClientOptions{
		Family:             netx.FamilyAny,
		InsecureSkipVerify: true,
	}))
	svc.routes.Store(&routeTable{
		exact:     make(map[string]*compiledRoute),
		wildcards: make(map[string]*compiledRoute),
	})
	svc.adminHTTPAddrVal.Store(strings.TrimSpace(cfg.AdminHTTPAddr))
	if cfg.Reconciler != nil {
		if err := cfg.Reconciler.Register(svc); err != nil {
			return nil, fmt.Errorf("register %s module in reconciler: %w", ModuleName, err)
		}
	}
	return svc, nil
}

// Start 校验必需依赖、加载已持久化的监听设置、证书与路由，并启动已配置的 direct / frp 监听器。
func (s *Service) Start(ctx context.Context) error {
	if err := s.ValidateRequiredDeps(); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s.isStopped() {
		return nil
	}
	if err := s.ReloadCertificates(ctx); err != nil {
		s.logger.Warn("initial ingress certificate load failed; scheduling retry with exponential backoff", "error", err)
		if s.beforeStartCertRetryHook != nil {
			s.beforeStartCertRetryHook()
		}
		s.startCertRetry(ctx)
	}
	if s.isStopped() {
		return nil
	}
	if err := s.ReloadRoutes(ctx); err != nil {
		s.logger.Warn("initial ingress route load failed", "error", err)
	}

	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	if s.isStopped() {
		return nil
	}

	st, err := s.GetSettings(ctx)
	if err != nil {
		s.logger.Warn("load ingress settings failed; falling back to empty listeners", "error", err)
		st = Settings{DirectListen: []string{}}
	}

	s.listenerMu.Lock()
	s.started = true
	s.curSettings = st
	s.listenerMu.Unlock()

	s.applyListenersLocked(st)
	if warn := s.detectFallbackUplinkWarning(); warn != nil {
		s.logger.Warn("ingress running in isolated container/LXC network namespace with fallback uplink; review lan_only isolation boundary",
			"code", warn.Code,
			"uplink_kind", warn.UplinkKind,
			"interface", warn.Interface,
			"detail", warn.Message,
		)
	}
	return nil
}

// SetAdminHTTPAddr 动态设置 ohmynet 管理界面的实际监听地址（用于端口冲突校验与管理界面令牌注入校验）。
func (s *Service) SetAdminHTTPAddr(addr string) {
	if s == nil {
		return
	}
	s.adminHTTPAddrVal.Store(strings.TrimSpace(addr))
}

func (s *Service) adminHTTPAddrValue() string {
	if s == nil {
		return ""
	}
	if v, ok := s.adminHTTPAddrVal.Load().(string); ok {
		return v
	}
	return strings.TrimSpace(s.adminHTTPAddr)
}

// SetIngressProtoToken 注入进程内随机校验令牌，用于经本机 ingress 转发到管理界面时覆写受信任的接入协议头。
func (s *Service) SetIngressProtoToken(token string) {
	if s == nil {
		return
	}
	s.ingressProtoToken.Store(strings.TrimSpace(token))
}

func (s *Service) ingressProtoTokenValue() string {
	if s == nil {
		return ""
	}
	v, _ := s.ingressProtoToken.Load().(string)
	return v
}

// Stop 优雅关闭所有运行中的 ingress 监听器、停止启动期证书重试协程并释放连接池。
func (s *Service) Stop() {
	s.certRetryMu.Lock()
	s.stopped = true
	cancel := s.certRetryCancel
	s.certRetryCancel = nil
	s.certRetryMu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.certRetryWG.Wait()

	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	s.listenerMu.Lock()
	s.started = false
	old := s.listeners
	s.listeners = nil
	s.listenerMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, ln := range old {
		ln.stop(ctx)
	}
	s.transportSecure.CloseIdleConnections()
	s.transportSkipVerify.CloseIdleConnections()
	s.transportSecureNoAdmin.CloseIdleConnections()
	s.transportSkipVerifyNoAdmin.CloseIdleConnections()
}

// SetCertificateProvider 运行时注入必需的证书提供者（通常在 acme 初始化后由组合根装配调用）。
func (s *Service) SetCertificateProvider(p CertificateProvider) {
	s.certProviderMu.Lock()
	s.certProvider = p
	s.certProviderMu.Unlock()
}

// ValidateRequiredDeps 校验所有可延迟注入的必需跨模块依赖是否均已就绪。
func (s *Service) ValidateRequiredDeps() error {
	if s == nil {
		return nil
	}
	s.certProviderMu.RLock()
	provider := s.certProvider
	s.certProviderMu.RUnlock()
	if provider == nil {
		return fmt.Errorf("%w: CertificateProvider", ErrDependencyMissing)
	}
	return nil
}

// ReloadCertificates 从已注入的证书提供者串行热重载所有可部署证书（不重启监听器）。
func (s *Service) ReloadCertificates(ctx context.Context) error {
	return s.reloadCertificates(ctx, false)
}

func (s *Service) lockCertReload() {
	if s.certReloadMu.TryLock() {
		return
	}
	if s.onCertReloadContended != nil {
		s.onCertReloadContended()
	}
	s.certReloadMu.Lock()
}

func (s *Service) isStopped() bool {
	s.certRetryMu.Lock()
	stopped := s.stopped
	s.certRetryMu.Unlock()
	return stopped
}

func (s *Service) reloadCertificates(ctx context.Context, fromRetry bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.lockCertReload()
	defer s.certReloadMu.Unlock()

	// 服务已停机时无论重试还是外部调用均直接短路退出，绝不覆写既有快照或 certLoadErr。
	if s.isStopped() {
		return context.Canceled
	}
	// 调用方或后台重试上下文在拿锁前已取消/超时时直接退出，不得污染或覆写既有 certLoadErr。
	if err := ctx.Err(); err != nil {
		return err
	}

	s.certProviderMu.RLock()
	provider := s.certProvider
	s.certProviderMu.RUnlock()
	if provider == nil {
		err := fmt.Errorf("%w: CertificateProvider", ErrDependencyMissing)
		if !fromRetry {
			s.setCertLoadError(err)
		}
		return err
	}

	err := s.certStore.ReloadFromProvider(ctx, provider, s.secrets, s.logger)
	if err != nil {
		if s.isStopped() {
			return err
		}
		if ctx.Err() != nil {
			return err
		}
		s.setCertLoadError(err)
		return err
	}

	s.setCertLoadError(nil)
	s.cancelCertRetry()
	return nil
}

func (s *Service) setCertLoadError(err error) {
	s.certLoadErrMu.Lock()
	if err != nil {
		s.certLoadErr = err.Error()
	} else {
		s.certLoadErr = ""
	}
	s.certLoadErrMu.Unlock()
}

func (s *Service) getCertLoadError() string {
	s.certLoadErrMu.RLock()
	msg := s.certLoadErr
	s.certLoadErrMu.RUnlock()
	return msg
}

func (s *Service) cancelCertRetry() {
	s.certRetryMu.Lock()
	cancel := s.certRetryCancel
	s.certRetryCancel = nil
	s.certRetryMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *Service) waitCertRetry(ctx context.Context, delay time.Duration) error {
	if s.certRetryWaitFn != nil {
		return s.certRetryWaitFn(ctx, delay)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (s *Service) startCertRetry(parentCtx context.Context) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	s.certRetryMu.Lock()
	if s.stopped {
		s.certRetryMu.Unlock()
		return
	}
	if s.certRetryCancel != nil {
		s.certRetryCancel()
	}
	retryCtx, cancel := context.WithCancel(parentCtx)
	s.certRetryCancel = cancel
	s.certRetryWG.Add(1)
	s.certRetryMu.Unlock()

	go func() {
		defer s.certRetryWG.Done()
		defer cancel()

		delay := s.certRetryBaseDelay
		if delay <= 0 {
			delay = defaultCertRetryBaseDelay
		}
		maxDelay := s.certRetryMaxDelay
		if maxDelay < delay {
			maxDelay = delay
		}

		for {
			if err := s.waitCertRetry(retryCtx, delay); err != nil {
				return
			}
			if s.onRetryBeforeReloadHook != nil {
				s.onRetryBeforeReloadHook()
			}
			if err := s.reloadCertificates(retryCtx, true); err == nil {
				s.logger.Info("ingress startup certificate retry succeeded", "loaded_certs", s.certStore.LoadedCount())
				return
			} else if retryCtx.Err() != nil || s.isStopped() {
				return
			} else {
				s.logger.Warn("ingress startup certificate retry failed; backing off",
					"next_delay", delay.String(),
					"error", err,
				)
			}
			delay *= 2
			if delay > maxDelay {
				delay = maxDelay
			}
		}
	}()
}

// InvalidateSecret 针对指定 secretID 精准清理其 basic_auth 哈希缓存及已验证凭据缓存，
// 并仅递增该 secretID 的 Cookie 凭据代数，使其他路由的合法免限流 Cookie 与并发校验不受无关密钥变更影响。
func (s *Service) InvalidateSecret(secretID string) {
	cleanID := strings.TrimSpace(secretID)
	if cleanID == "" {
		s.InvalidateSecretCache()
		return
	}
	s.authCacheMu.Lock()
	s.authCacheGen++
	if s.authSecretEpochs == nil {
		s.authSecretEpochs = make(map[string]uint64)
	}
	s.authSecretEpochs[cleanID]++
	delete(s.authCache, cleanID)
	for k, entry := range s.authVerifiedCache {
		if entry.secretID == cleanID {
			delete(s.authVerifiedCache, k)
		}
	}
	s.authCacheMu.Unlock()
}

// InvalidateSecretCache 全量清空内存中的 basic_auth 哈希缓存及已验证凭据 HMAC 缓存，
// 并递增全局 Cookie 凭据代数，使此前签发的免限流 Cookie 立即失效而不触发 bcrypt。
func (s *Service) InvalidateSecretCache() {
	s.authCacheMu.Lock()
	s.authCacheGen++
	s.authGlobalEpoch++
	s.authCache = make(map[string]string)
	s.authVerifiedCache = make(map[[32]byte]authVerifiedEntry)
	s.authCacheMu.Unlock()
}

// clearAuthCache 仅清空内存缓存并递增缓存代数，不递增 Cookie 凭据代数（供路由重载使用，避免无关路由变更导致全部 Basic Auth Cookie 失效）。
func (s *Service) clearAuthCache() {
	s.authCacheMu.Lock()
	s.authCacheGen++
	s.authCache = make(map[string]string)
	s.authVerifiedCache = make(map[[32]byte]authVerifiedEntry)
	s.authCacheMu.Unlock()
}

// DrainInboundStats 原子交换并取出自上次刷盘以来的全部非零入站路由增量。
func (s *Service) DrainInboundStats() []InboundRouteDelta {
	if s == nil || s.inboundStats == nil {
		return nil
	}
	return s.inboundStats.SwapDeltas()
}

// ReloadRoutes 从数据库热重载全部已启用的入口路由表（不重启监听器，立即生效）。
func (s *Service) ReloadRoutes(_ context.Context) error {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionIngressRoutes)
	if err != nil {
		return err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("hostname ASC", "id ASC").All(&recs); err != nil {
		return err
	}

	next := &routeTable{
		exact:     make(map[string]*compiledRoute),
		wildcards: make(map[string]*compiledRoute),
	}
	activeKeys := make(map[RouteCounterKey]bool, len(recs)*2)

	for _, rec := range recs {
		if !rec.GetBool("enabled") {
			continue
		}
		host, err := NormalizeRouteHostname(rec.GetString("hostname"))
		if err != nil {
			continue
		}
		targetURL, _, _, err := ValidateUpstreamURL(rec.GetString("upstream"))
		if err != nil {
			continue
		}
		access, err := ValidateAccessMode(rec.GetString("access"))
		if err != nil {
			continue
		}
		skipVerify := rec.GetBool("upstream_tls_skip_verify")
		allowAdmin := rec.GetBool("allow_admin_ui")
		exposureID := extractExposureID(rec.GetString("owned_by"))
		var directCtr, frpCtr *RouteCounter
		if s.inboundStats != nil {
			directCtr = s.inboundStats.GetOrCreate(rec.Id, ListenerDirect, exposureID)
			frpCtr = s.inboundStats.GetOrCreate(rec.Id, ListenerFRP, exposureID)
			activeKeys[RouteCounterKey{RouteID: rec.Id, ListenerType: ListenerDirect}] = true
			activeKeys[RouteCounterKey{RouteID: rec.Id, ListenerType: ListenerFRP}] = true
		}
		cr := &compiledRoute{
			id:                    rec.Id,
			hostname:              host,
			upstreamURL:           targetURL,
			upstreamTLSSkipVerify: skipVerify,
			access:                access,
			basicAuthSecretID:     strings.TrimSpace(rec.GetString("basic_auth")),
			proxy:                 s.buildReverseProxy(targetURL, skipVerify, access == AccessBasicAuth, allowAdmin),
			directCounter:         directCtr,
			frpCounter:            frpCtr,
		}
		if strings.HasPrefix(host, "*.") {
			next.wildcards[strings.TrimPrefix(host, "*.")] = cr
		} else {
			next.exact[host] = cr
		}
		next.total++
	}

	if s.inboundStats != nil {
		s.inboundStats.SetActiveKeys(activeKeys)
	}
	s.routes.Store(next)
	s.clearAuthCache()
	return nil
}

// -----------------------------------------------------------------------------
// 监听设置与运行状态
// -----------------------------------------------------------------------------

// GetSettings 读取当前持久化的 ingress 监听设置（未配置时默认全空不监听）。
func (s *Service) GetSettings(_ context.Context) (Settings, error) {
	def := Settings{DirectListen: []string{}}
	st, found, err := settings.Get[Settings](s.app, SettingsKey)
	if err != nil || !found {
		return def, err
	}
	if st.DirectListen == nil {
		st.DirectListen = []string{}
	}
	return st, nil
}

// UpdateSettings 校验、持久化并立即重新应用 ingress 监听配置（自动重启受影响的监听器）。
func (s *Service) UpdateSettings(ctx context.Context, actor, ip string, in Settings) (*StatusResponse, error) {
	validated, err := NormalizeAndValidateSettings(in, s.adminHTTPAddrValue())
	if err != nil {
		return nil, err
	}

	s.reloadMu.Lock()
	if err := settings.Set(s.app, SettingsKey, validated); err != nil {
		s.reloadMu.Unlock()
		return nil, fmt.Errorf("persist ingress settings: %w", err)
	}

	s.listenerMu.Lock()
	s.curSettings = validated
	running := s.started
	s.listenerMu.Unlock()

	if running {
		s.applyListenersLocked(validated)
	}
	s.reloadMu.Unlock()

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ingress.settings.update",
		Target: SettingsKey,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"direct_listen": validated.DirectListen,
			"frp_listen":    validated.FRPListen,
		},
		IP: ip,
	})
	return s.Status(ctx)
}

// Status 返回监听器状态、当前配置、已加载证书数和路由数。
func (s *Service) Status(ctx context.Context) (*StatusResponse, error) {
	st, err := s.GetSettings(ctx)
	if err != nil {
		return nil, err
	}
	s.listenerMu.Lock()
	statuses := make([]ListenerStatus, 0, len(s.listeners))
	for _, ln := range s.listeners {
		statuses = append(statuses, ListenerStatus{
			Type:      ln.listenerType,
			Address:   ln.configAddr,
			Listening: ln.errMsg == "" && ln.rawListener != nil,
			BoundAddr: ln.boundAddr,
			Error:     ln.errMsg,
		})
	}
	s.listenerMu.Unlock()

	routeCount := 0
	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionIngressRoutes); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err == nil {
			routeCount = len(recs)
		}
	}

	return &StatusResponse{
		Settings:              st,
		Listeners:             statuses,
		LoadedCerts:           s.certStore.LoadedCount(),
		CertLoadError:         s.getCertLoadError(),
		RouteCount:            routeCount,
		FallbackUplinkWarning: s.detectFallbackUplinkWarning(),
	}, nil
}

// detectFallbackUplinkWarning 在当前网络命名空间走容器/LXC 上联口回退时返回结构化告警，
// 并按 veth 与 macvlan/ipvlan 分别给出准确说明。
func (s *Service) detectFallbackUplinkWarning() *FallbackUplinkWarning {
	if s == nil || s.netMgr == nil {
		return nil
	}
	eg, err := s.netMgr.PhysicalEgress()
	if err != nil || eg == nil || !eg.FallbackUplink {
		return nil
	}
	kind := strings.ToLower(strings.TrimSpace(eg.FallbackUplinkKind))
	if kind == "" {
		kind = "veth"
	}
	iface := strings.TrimSpace(eg.Interface)
	switch kind {
	case "macvlan", "ipvlan":
		return &FallbackUplinkWarning{
			Code:       "fallback_uplink_l2_virtual",
			UplinkKind: kind,
			Interface:  iface,
			Message: fmt.Sprintf(
				"ohmynet is running in an isolated network namespace with a %s uplink (%s). Although %s preserves peer source IPs without NAT rewriting, host interfaces and bridges are not visible here; peers on the same segment are evaluated against this namespace topology and the uplink default gateway is denied for lan_only. Use network_mode: host or native installation for full host topology checks.",
				kind, iface, kind,
			),
		}
	default:
		return &FallbackUplinkWarning{
			Code:       "fallback_uplink_veth",
			UplinkKind: kind,
			Interface:  iface,
			Message: fmt.Sprintf(
				"ohmynet is running in an isolated network namespace with a %s uplink (%s). Traffic forwarded via the default gateway (such as docker-proxy or a host reverse proxy) is rejected by lan_only, but other containers on the same bridge network cannot be distinguished from LAN peers and will be allowed; when LXC is bridged directly to the LAN, both LAN devices and other containers on the same bridge are allowed. Use network_mode: host or native installation if you rely on lan_only.",
				kind, iface,
			),
		}
	}
}

type listenerKey struct {
	listenerType string
	configAddr   string
}

// applyListenersLocked 必须在持有 s.reloadMu 时调用，按 (listenerType, configAddr) 做差量启停：
// 先停止被移除的监听器，保持未变化的健康监听器继续运行（不断开活跃连接），重试之前失败的占位项，
// 最后按配置顺序组装并启动新增监听器（Status 与 DirectListenPorts 均依赖配置顺序）。
func (s *Service) applyListenersLocked(st Settings) {
	s.listenerMu.Lock()
	old := s.listeners
	running := s.started
	if !running {
		s.listeners = nil
	}
	s.listenerMu.Unlock()

	if !running {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		for _, ln := range old {
			ln.stop(stopCtx)
		}
		cancel()
		return
	}

	desired := make([]listenerKey, 0, len(st.DirectListen)+1)
	for _, addr := range st.DirectListen {
		desired = append(desired, listenerKey{listenerType: ListenerDirect, configAddr: addr})
	}
	if st.FRPListen != "" {
		desired = append(desired, listenerKey{listenerType: ListenerFRP, configAddr: st.FRPListen})
	}
	desiredSet := make(map[listenerKey]bool, len(desired))
	for _, k := range desired {
		desiredSet[k] = true
	}

	kept := make(map[listenerKey]*activeListener, len(old))
	toStop := make([]*activeListener, 0, len(old))
	for _, ln := range old {
		k := listenerKey{listenerType: ln.listenerType, configAddr: ln.configAddr}
		// 仅保留仍在目标配置中且当前健康监听中的实例；之前失败的占位项（errMsg != "" 或 rawListener == nil）不保留以便重试。
		if desiredSet[k] && ln.errMsg == "" && ln.rawListener != nil {
			if _, dup := kept[k]; !dup {
				kept[k] = ln
				continue
			}
		}
		toStop = append(toStop, ln)
	}

	if len(toStop) > 0 {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		for _, ln := range toStop {
			ln.stop(stopCtx)
		}
		cancel()
	}

	nextList := make([]*activeListener, 0, len(desired))
	for _, k := range desired {
		if existing, ok := kept[k]; ok {
			nextList = append(nextList, existing)
			continue
		}
		ln, err := s.startListener(k.listenerType, k.configAddr)
		if err != nil {
			if hint := lowPortBindHint(k.configAddr, err); hint != "" {
				s.logger.Warn("failed to start ingress listener", "type", k.listenerType, "addr", k.configAddr, "error", err, "hint", hint)
			} else {
				s.logger.Warn("failed to start ingress listener", "type", k.listenerType, "addr", k.configAddr, "error", err)
			}
			nextList = append(nextList, &activeListener{
				listenerType: k.listenerType,
				configAddr:   k.configAddr,
				errMsg:       err.Error(),
			})
			continue
		}
		nextList = append(nextList, ln)
	}

	s.listenerMu.Lock()
	s.listeners = nextList
	s.listenerMu.Unlock()
}

// lowPortBindHint 在绑定 1024 以下特权端口遇到 EACCES 时返回排障提示。
func lowPortBindHint(addr string, err error) string {
	if err == nil || !errors.Is(err, syscall.EACCES) {
		return ""
	}
	_, portStr, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		return ""
	}
	port, convErr := strconv.Atoi(portStr)
	if convErr != nil || port <= 0 || port >= 1024 {
		return ""
	}
	return "binding port <1024 failed with EACCES: missing CAP_NET_BIND_SERVICE; in container deployments check cap_add NET_BIND_SERVICE and ensure exec-form ENTRYPOINT is not wrapped by a shell (see docs/deploy.md)"
}

// -----------------------------------------------------------------------------
// 入口路由 CRUD（立即热生效 + 审计，不经由 Reconciler）
// -----------------------------------------------------------------------------

// ListRoutes 等路由管理与管理界面保护逻辑位于 routes.go 与 admin_guard.go。
