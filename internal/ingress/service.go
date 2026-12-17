package ingress

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// basicAuthVerifiedCacheTTL 为 M4 要求：Basic Auth 成功凭据的 HMAC 缓存有效期（5 分钟）。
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
	Reconciler         *reconcile.Executor // 可选：提供时将 ingress 注册为 reconcile.StepApplier（M3d D2，仅处理 owned 对象）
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
		isCtxAbort := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
		if (ctx.Err() != nil || fromRetry) && isCtxAbort {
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

// DrainInboundStats 原子交换并取出自上次刷盘以来的全部非零入站路由增量（M7 D2/D4）。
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

// lowPortBindHint 在绑定 1024 以下特权端口遇到 EACCES 时返回排障提示（M8 R1 M1 #3）。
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

// ListRoutes 列出所有入口路由并附带每条路由当前匹配的证书状态。
func (s *Service) ListRoutes(_ context.Context) ([]RouteDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionIngressRoutes)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("hostname ASC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]RouteDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToRouteDTO(r))
	}
	return out, nil
}

// GetRoute 返回单条入口路由详情。
func (s *Service) GetRoute(_ context.Context, id string) (*RouteDTO, error) {
	rec, err := s.findRouteRecord(id)
	if err != nil {
		return nil, err
	}
	dto := s.recordToRouteDTO(rec)
	return &dto, nil
}

// CreateRoute 新建入口路由（校验管理界面保护与 basic_auth 密钥作用域），保存后立即热加载生效。
func (s *Service) CreateRoute(ctx context.Context, actor, ip string, in RouteInput) (*RouteDTO, error) {
	host, err := NormalizeRouteHostname(in.Hostname)
	if err != nil {
		return nil, err
	}
	upstreamURL, upHost, upPort, err := ValidateUpstreamURL(in.Upstream)
	if err != nil {
		return nil, err
	}
	access, err := ValidateAccessMode(in.Access)
	if err != nil {
		return nil, err
	}

	allowAdmin := false
	if in.AllowAdminUI != nil {
		allowAdmin = *in.AllowAdminUI
	}
	if !allowAdmin {
		if err := s.checkAdminUIProtection(ctx, upHost, upPort); err != nil {
			return nil, err
		}
	}

	basicAuthID := strings.TrimSpace(in.BasicAuthSecretID)
	if err := s.validateBasicAuthBinding(ctx, access, basicAuthID); err != nil {
		return nil, err
	}
	if access != AccessBasicAuth {
		basicAuthID = ""
	}

	skipVerify := false
	if in.UpstreamTLSSkipVerify != nil {
		skipVerify = *in.UpstreamTLSSkipVerify
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionIngressRoutes)
	if err != nil {
		return nil, err
	}
	rec := core.NewRecord(col)
	rec.Set("hostname", host)
	rec.Set("upstream", upstreamURL.String())
	rec.Set("upstream_tls_skip_verify", skipVerify)
	rec.Set("access", access)
	rec.Set("basic_auth", basicAuthID)
	rec.Set("allow_admin_ui", allowAdmin)
	rec.Set("enabled", enabled)
	rec.Set("owned_by", "")

	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: ingress route for hostname %q already exists", ErrConflict, host)
		}
		return nil, fmt.Errorf("create ingress route: %w", err)
	}

	_ = s.ReloadRoutes(ctx)
	dto := s.recordToRouteDTO(rec)

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ingress.route.create",
		Target: dto.Hostname,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"route_id":                 dto.ID,
			"upstream":                 dto.Upstream,
			"upstream_tls_skip_verify": dto.UpstreamTLSSkipVerify,
			"access":                   dto.Access,
			"allow_admin_ui":           dto.AllowAdminUI,
			"enabled":                  dto.Enabled,
		},
		IP: ip,
	})
	return &dto, nil
}

// UpdateRoute 修改手动入口路由（owned_by 非空时只读拒绝），保存后立即热加载生效。
func (s *Service) UpdateRoute(ctx context.Context, actor, ip, id string, in RouteInput) (*RouteDTO, error) {
	rec, err := s.findRouteRecord(id)
	if err != nil {
		return nil, err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return nil, fmt.Errorf("%w: ingress route is owned by %q and is read-only", ErrConflict, owner)
	}

	hostRaw := in.Hostname
	if strings.TrimSpace(hostRaw) == "" {
		hostRaw = rec.GetString("hostname")
	}
	host, err := NormalizeRouteHostname(hostRaw)
	if err != nil {
		return nil, err
	}

	upRaw := in.Upstream
	if strings.TrimSpace(upRaw) == "" {
		upRaw = rec.GetString("upstream")
	}
	upstreamURL, upHost, upPort, err := ValidateUpstreamURL(upRaw)
	if err != nil {
		return nil, err
	}

	accRaw := in.Access
	if strings.TrimSpace(accRaw) == "" {
		accRaw = rec.GetString("access")
	}
	access, err := ValidateAccessMode(accRaw)
	if err != nil {
		return nil, err
	}

	allowAdmin := rec.GetBool("allow_admin_ui")
	if in.AllowAdminUI != nil {
		allowAdmin = *in.AllowAdminUI
	}
	if !allowAdmin {
		if err := s.checkAdminUIProtection(ctx, upHost, upPort); err != nil {
			return nil, err
		}
	}

	basicAuthID := strings.TrimSpace(in.BasicAuthSecretID)
	if basicAuthID == "" && access == AccessBasicAuth {
		basicAuthID = strings.TrimSpace(rec.GetString("basic_auth"))
	}
	if err := s.validateBasicAuthBinding(ctx, access, basicAuthID); err != nil {
		return nil, err
	}
	if access != AccessBasicAuth {
		basicAuthID = ""
	}

	rec.Set("hostname", host)
	rec.Set("upstream", upstreamURL.String())
	if in.UpstreamTLSSkipVerify != nil {
		rec.Set("upstream_tls_skip_verify", *in.UpstreamTLSSkipVerify)
	}
	rec.Set("access", access)
	rec.Set("basic_auth", basicAuthID)
	rec.Set("allow_admin_ui", allowAdmin)
	if in.Enabled != nil {
		rec.Set("enabled", *in.Enabled)
	}

	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: ingress route for hostname %q already exists", ErrConflict, host)
		}
		return nil, fmt.Errorf("update ingress route: %w", err)
	}

	_ = s.ReloadRoutes(ctx)
	dto := s.recordToRouteDTO(rec)

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ingress.route.update",
		Target: dto.Hostname,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"route_id":                 dto.ID,
			"upstream":                 dto.Upstream,
			"upstream_tls_skip_verify": dto.UpstreamTLSSkipVerify,
			"access":                   dto.Access,
			"allow_admin_ui":           dto.AllowAdminUI,
			"enabled":                  dto.Enabled,
		},
		IP: ip,
	})
	return &dto, nil
}

// DeleteRoute 删除手动入口路由并立即热加载生效。
func (s *Service) DeleteRoute(ctx context.Context, actor, ip, id string) error {
	rec, err := s.findRouteRecord(id)
	if err != nil {
		return err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return fmt.Errorf("%w: ingress route is owned by %q and is read-only", ErrConflict, owner)
	}
	host := rec.GetString("hostname")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete ingress route: %w", err)
	}
	_ = s.ReloadRoutes(ctx)

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "ingress.route.delete",
		Target: host,
		Result: audit.ResultOK,
		Detail: map[string]any{"route_id": id},
		IP:     ip,
	})
	return nil
}

// -----------------------------------------------------------------------------
// 管理界面保护与辅助逻辑
// -----------------------------------------------------------------------------

// checkAdminUIProtection 实现 M3a §4.4 管理界面保护（保存时检查）：
// 解析上游地址，若其指向 ohmynet 管理界面的监听地址（包括通配 0.0.0.0 / :: 对应本机所有地址），
// 拒绝保存除非显式开启 allow_admin_ui=true。
func (s *Service) checkAdminUIProtection(ctx context.Context, upstreamHost string, upstreamPort int) error {
	adminAddr := s.adminHTTPAddrValue()
	if adminAddr == "" {
		return nil
	}
	_, adminPort, err := parseAddrPort(adminAddr)
	if err != nil || adminPort == 0 || upstreamPort != adminPort {
		return nil
	}

	var upstreamIPs []netip.Addr
	cleanHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(upstreamHost)), ".")
	if ip, err := netip.ParseAddr(cleanHost); err == nil {
		ip = ip.Unmap()
		if ip.IsUnspecified() {
			upstreamIPs = append(upstreamIPs, netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1"))
		} else {
			upstreamIPs = append(upstreamIPs, ip)
		}
	} else if cleanHost == "localhost" {
		upstreamIPs = append(upstreamIPs, netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1"))
	} else if s.netMgr != nil {
		if resolved, err := s.netMgr.ResolveHost(ctx, cleanHost, netx.FamilyAny, 3*time.Second); err == nil {
			upstreamIPs = append(upstreamIPs, resolved...)
		}
	}

	for _, uip := range upstreamIPs {
		if s.isAdminUIAddr(uip, upstreamPort) {
			return ErrAdminUIProtected
		}
	}
	return nil
}

// isAdminUIAddr 判断给定目标 IP 与端口是否指向 ohmynet 管理界面监听地址（供保存时与拨号时复用，S10）。
func (s *Service) isAdminUIAddr(ip netip.Addr, port int) bool {
	adminAddr := s.adminHTTPAddrValue()
	if adminAddr == "" || !ip.IsValid() || port <= 0 {
		return false
	}
	adminHost, adminPort, err := parseAddrPort(adminAddr)
	if err != nil || adminPort == 0 || port != adminPort {
		return false
	}
	var localIPs []netip.Addr
	if isWildcardBindHost(adminHost) && !ip.Unmap().IsLoopback() {
		localIPs, _ = s.snapshotLocalIPs()
	}
	return isAdminUIAddrWithLocalIPs(adminHost, adminPort, ip, port, localIPs)
}

func (s *Service) snapshotLocalIPs() ([]netip.Addr, error) {
	if s.localAllIPsFn == nil {
		return nil, nil
	}
	return s.localAllIPsFn()
}

func addrInSlice(target netip.Addr, list []netip.Addr) bool {
	uip := target.Unmap()
	for _, lip := range list {
		if uip == lip.Unmap() {
			return true
		}
	}
	return false
}

func isAdminUIAddrWithLocalIPs(adminHost string, adminPort int, ip netip.Addr, port int, localIPs []netip.Addr) bool {
	if adminPort == 0 || !ip.IsValid() || port != adminPort {
		return false
	}
	uip := ip.Unmap()

	if isWildcardBindHost(adminHost) {
		if uip.IsLoopback() {
			return true
		}
		return addrInSlice(uip, localIPs)
	}

	if adminIP, err := netip.ParseAddr(adminHost); err == nil {
		adminIP = adminIP.Unmap()
		if uip == adminIP {
			return true
		}
		if adminIP.IsLoopback() && uip.IsLoopback() && adminIP.Is4() && uip.Is4() {
			return true
		}
	}
	return false
}

func sha256Sum(raw []byte) string {
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

// DirectTLSProbeInfo 描述当前监听中的 direct 入口端口及其期望证书指纹，供 netdiag §4.2 入站可达性校验使用。
type DirectTLSProbeInfo struct {
	ListenAddr string
	Port       int
	SNI        string
	CertSHA256 string
}

// ActiveDirectTLSInfo 返回所有运行中的 direct 监听器端口与当前加载证书的只读摘要（不暴露私钥）。
func (s *Service) ActiveDirectTLSInfo() []DirectTLSProbeInfo {
	sni, fp, ok := s.certStore.FirstValidCertTarget()
	if !ok {
		return nil
	}
	s.listenerMu.Lock()
	defer s.listenerMu.Unlock()
	var out []DirectTLSProbeInfo
	for _, al := range s.listeners {
		if al == nil || al.listenerType != ListenerDirect || al.rawListener == nil {
			continue
		}
		bound := al.boundAddr
		if bound == "" {
			bound = al.rawListener.Addr().String()
		}
		_, port, err := parseAddrPort(bound)
		if err != nil || port <= 0 {
			continue
		}
		out = append(out, DirectTLSProbeInfo{
			ListenAddr: al.configAddr,
			Port:       port,
			SNI:        sni,
			CertSHA256: fp,
		})
	}
	return out
}

// isConnToAdminUI checks whether an established connection targets admin UI.
func (s *Service) isConnToAdminUI(conn net.Conn) bool {
	if conn == nil || conn.RemoteAddr() == nil {
		return false
	}
	if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		ap := tcpAddr.AddrPort()
		return s.isAdminUIAddr(ap.Addr(), int(ap.Port()))
	}
	host, portStr, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
	if err != nil {
		return false
	}
	return s.isAdminUIAddr(ip, port)
}

type ingressAdminProtoCtxKey struct{}

type verifiedAdminDialAddrKey struct{}

var errNotAdminTarget = errors.New("dial target is not ohmynet admin listener")

// adminTokenTransport 在把请求交给带内部令牌的连接池前先校验目标地址是否指向 ohmynet 管理监听，
// 并在拨号层复核底层远端地址；普通上游直接走无令牌 regular 连接池，不会因回退路径提前关闭请求体。
const (
	adminTargetCacheTTL         = 30 * time.Second
	adminTargetNegativeCacheTTL = 5 * time.Second
	adminTargetCacheMaxEntries  = 256
)

type adminTargetCacheKey struct {
	adminAddr string
	host      string
	port      int
}

type adminTargetCacheEntry struct {
	pinnedAddr string
	isAdmin    bool
	expiresAt  time.Time
}

type adminTokenTransport struct {
	svc       *Service
	adminOnly *http.Transport
	regular   *http.Transport

	cacheMu sync.Mutex
	cache   map[adminTargetCacheKey]adminTargetCacheEntry
}

func (s *Service) newAdminTokenTransport(netMgr *netx.Manager, opts netx.HTTPClientOptions) *adminTokenTransport {
	regular := netMgr.NewReverseProxyTransport(opts)
	adminOnly := netMgr.NewReverseProxyTransport(opts)
	baseDial := adminOnly.DialContext
	adminOnly.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialAddr := addr
		if pinned, ok := ctx.Value(verifiedAdminDialAddrKey{}).(string); ok && pinned != "" {
			dialAddr = pinned
		}
		if host, portStr, splitErr := net.SplitHostPort(dialAddr); splitErr == nil {
			if port, pErr := strconv.Atoi(portStr); pErr == nil {
				cleanHost := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
				if ip, ipErr := netip.ParseAddr(cleanHost); ipErr == nil {
					if !s.isAdminUIAddr(ip, port) {
						return nil, errNotAdminTarget
					}
				}
			}
		}
		conn, err := baseDial(ctx, network, dialAddr)
		if err != nil {
			return nil, err
		}
		if !s.isConnToAdminUI(conn) {
			_ = conn.Close()
			return nil, errNotAdminTarget
		}
		return conn, nil
	}
	return &adminTokenTransport{
		svc:       s,
		adminOnly: adminOnly,
		regular:   regular,
		cache:     make(map[adminTargetCacheKey]adminTargetCacheEntry),
	}
}

func (t *adminTokenTransport) lookupCachedTarget(key adminTargetCacheKey, now time.Time) (string, bool, bool) {
	t.cacheMu.Lock()
	defer t.cacheMu.Unlock()
	entry, ok := t.cache[key]
	if !ok {
		return "", false, false
	}
	if !now.Before(entry.expiresAt) {
		delete(t.cache, key)
		return "", false, false
	}
	return entry.pinnedAddr, entry.isAdmin, true
}

func (t *adminTokenTransport) storeCachedTarget(key adminTargetCacheKey, pinnedAddr string, isAdmin bool, now time.Time) {
	t.cacheMu.Lock()
	defer t.cacheMu.Unlock()
	if len(t.cache) >= adminTargetCacheMaxEntries {
		for k, v := range t.cache {
			if !now.Before(v.expiresAt) {
				delete(t.cache, k)
			}
		}
		if len(t.cache) >= adminTargetCacheMaxEntries {
			clear(t.cache)
		}
	}
	ttl := adminTargetCacheTTL
	if !isAdmin {
		ttl = adminTargetNegativeCacheTTL
	}
	t.cache[key] = adminTargetCacheEntry{
		pinnedAddr: pinnedAddr,
		isAdmin:    isAdmin,
		expiresAt:  now.Add(ttl),
	}
}

// resolveAdminTarget 在交由 adminOnly 连接池前先判定请求目标是否为已校验的管理监听地址。
// 若目标为 IP 字面量直接比对；若为主机名则经 netx.ResolveHost 按与拨号一致的规则解析并固定拨号 IP（结果按 host:port 缓存 30s）。
func (t *adminTokenTransport) resolveAdminTarget(ctx context.Context, u *url.URL) (string, bool) {
	if u == nil || t.svc == nil {
		return "", false
	}
	adminAddr := t.svc.adminHTTPAddrValue()
	if adminAddr == "" {
		return "", false
	}
	host := strings.TrimSuffix(strings.TrimPrefix(u.Hostname(), "["), "]")
	if host == "" {
		return "", false
	}
	portStr := u.Port()
	if portStr == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			portStr = "443"
		case "http":
			portStr = "80"
		default:
			return "", false
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return "", false
	}
	adminHost, adminPort, splitErr := parseAddrPort(adminAddr)
	if splitErr != nil || adminPort == 0 || port != adminPort {
		return "", false
	}

	cleanHost := strings.TrimSuffix(strings.ToLower(host), ".")
	now := t.svc.now()
	cacheKey := adminTargetCacheKey{adminAddr: adminAddr, host: cleanHost, port: port}
	if pinned, isAdmin, hit := t.lookupCachedTarget(cacheKey, now); hit {
		return pinned, isAdmin
	}

	if ip, ipErr := netip.ParseAddr(cleanHost); ipErr == nil {
		var localIPs []netip.Addr
		var localErr error
		if isWildcardBindHost(adminHost) && !ip.Unmap().IsLoopback() {
			localIPs, localErr = t.svc.snapshotLocalIPs()
		}
		if isAdminUIAddrWithLocalIPs(adminHost, adminPort, ip, port, localIPs) {
			pinned := net.JoinHostPort(ip.Unmap().String(), portStr)
			t.storeCachedTarget(cacheKey, pinned, true, now)
			return pinned, true
		}
		if localErr == nil {
			t.storeCachedTarget(cacheKey, "", false, now)
		}
		return "", false
	}

	var ips []netip.Addr
	if cleanHost == "localhost" {
		ips = []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}
	} else if t.svc.netMgr != nil {
		resolved, lookupErr := t.svc.netMgr.ResolveHost(ctx, cleanHost, netx.FamilyAny, 3*time.Second)
		if lookupErr != nil || len(resolved) == 0 {
			return "", false
		}
		ips = resolved
	} else {
		return "", false
	}

	needLocalIPs := isWildcardBindHost(adminHost)
	if !needLocalIPs {
		for _, ip := range ips {
			if !ip.Unmap().IsLoopback() {
				needLocalIPs = true
				break
			}
		}
	}
	var localIPs []netip.Addr
	var localErr error
	if needLocalIPs {
		localIPs, localErr = t.svc.snapshotLocalIPs()
	}

	var matched string
	for _, ip := range ips {
		ip = ip.Unmap()
		if isAdminUIAddrWithLocalIPs(adminHost, adminPort, ip, port, localIPs) {
			if matched == "" {
				matched = net.JoinHostPort(ip.String(), portStr)
			}
			continue
		}
		// 双栈本机主机名可能同时解析出不监听管理端口的本机地址（如仅绑 IPv4 时的本机 AAAA），
		// 仅当出现不属于本机的外部地址（DNS 污染/重绑定）时才拒绝注入管理令牌。
		if !ip.IsLoopback() && !addrInSlice(ip, localIPs) {
			if localErr == nil {
				t.storeCachedTarget(cacheKey, "", false, now)
			}
			return "", false
		}
	}
	isAdmin := matched != ""
	if isAdmin || localErr == nil {
		t.storeCachedTarget(cacheKey, matched, isAdmin, now)
	}
	return matched, isAdmin
}

func (t *adminTokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Del(streamguard.HeaderIngressProto)
	req.Header.Del(streamguard.HeaderIngressToken)

	proto, hasProto := req.Context().Value(ingressAdminProtoCtxKey{}).(string)
	tok := t.svc.ingressProtoTokenValue()
	if hasProto && proto != "" && tok != "" {
		if pinnedAddr, ok := t.resolveAdminTarget(req.Context(), req.URL); ok {
			outCtx := context.WithValue(req.Context(), verifiedAdminDialAddrKey{}, pinnedAddr)
			out := req.Clone(outCtx)
			out.Header.Set(streamguard.HeaderIngressProto, proto)
			out.Header.Set(streamguard.HeaderIngressToken, tok)
			resp, err := t.adminOnly.RoundTrip(out)
			if err == nil || !errors.Is(err, errNotAdminTarget) {
				return resp, err
			}
			// 仅在无请求体或可通过 GetBody 重建请求体时才允许回退，避免读取已被关闭的 Body。
			if req.Body != nil && req.Body != http.NoBody {
				if req.GetBody == nil {
					return nil, err
				}
				rebuilt, rbErr := req.GetBody()
				if rbErr != nil {
					return nil, err
				}
				req = req.Clone(req.Context())
				req.Body = rebuilt
			}
		}
	}
	return t.regular.RoundTrip(req)
}

func (t *adminTokenTransport) CloseIdleConnections() {
	if t == nil {
		return
	}
	if t.adminOnly != nil {
		t.adminOnly.CloseIdleConnections()
	}
	if t.regular != nil {
		t.regular.CloseIdleConnections()
	}
}

// wrapAdminUIGuardTransport 为未开启 allow_admin_ui 的路由包裹拨号期管理界面保护（S10）：
// 防止上游域名在保存时解析失败或 DNS 变更后绕过管理界面保护。
func (s *Service) wrapAdminUIGuardTransport(tr *http.Transport) *http.Transport {
	baseDial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if host, portStr, splitErr := net.SplitHostPort(addr); splitErr == nil {
			if port, pErr := strconv.Atoi(portStr); pErr == nil {
				cleanHost := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
				if ip, ipErr := netip.ParseAddr(cleanHost); ipErr == nil {
					if s.isAdminUIAddr(ip, port) {
						return nil, ErrAdminUIProtected
					}
				}
			}
		}
		conn, err := baseDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if s.isConnToAdminUI(conn) {
			_ = conn.Close()
			return nil, ErrAdminUIProtected
		}
		return conn, nil
	}
	return tr
}

// FindSecretReferences 返回引用指定 basic_auth 密钥的入口路由列表，供密钥库删除前检查（S13）。
func (s *Service) FindSecretReferences(_ context.Context, secretID string) ([]string, error) {
	cleanID := strings.TrimSpace(secretID)
	if cleanID == "" || s.app == nil {
		return nil, nil
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionIngressRoutes)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"basic_auth": cleanID}).
		OrderBy("hostname ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	refs := make([]string, 0, len(recs))
	for _, r := range recs {
		refs = append(refs, fmt.Sprintf("ingress_route:%s(%s)", r.GetString("hostname"), r.Id))
	}
	return refs, nil
}

func (s *Service) basicAuthCacheKey(secretID, user, pass string) [32]byte {
	mac := hmac.New(sha256.New, s.basicAuthHMACKey[:])
	var lenBuf [8]byte
	for _, part := range []string{secretID, user, pass} {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(part)))
		_, _ = mac.Write(lenBuf[:])
		_, _ = mac.Write([]byte(part))
	}
	var sum [32]byte
	mac.Sum(sum[:0])
	return sum
}

func (s *Service) epochForSecretLocked(secretID string) secretAuthEpoch {
	return secretAuthEpoch{
		global: s.authGlobalEpoch,
		secret: s.authSecretEpochs[secretID],
	}
}

func (s *Service) currentSecretEpoch(secretID string) secretAuthEpoch {
	s.authCacheMu.RLock()
	epoch := s.epochForSecretLocked(secretID)
	s.authCacheMu.RUnlock()
	return epoch
}

func (s *Service) isBasicAuthVerifiedCached(key [32]byte, secretID string) (bool, secretAuthEpoch) {
	now := s.now()
	s.authCacheMu.RLock()
	entry, ok := s.authVerifiedCache[key]
	epoch := s.epochForSecretLocked(secretID)
	s.authCacheMu.RUnlock()
	return ok && entry.secretID == secretID && now.Before(entry.expiresAt), epoch
}

// cacheBasicAuthVerifiedIfCurrent 在该密钥与全局凭据代数均未变更的前提下写入验证缓存。
// 返回 false 表示校验期间发生了凭据失效或轮换，调用方不得放行旧结果，而应重新解析并复核最新密钥。
func (s *Service) cacheBasicAuthVerifiedIfCurrent(key [32]byte, secretID string, expectedGen uint64, expectedEpoch secretAuthEpoch) bool {
	now := s.now()
	exp := now.Add(basicAuthVerifiedCacheTTL)
	s.authCacheMu.Lock()
	defer s.authCacheMu.Unlock()
	if s.epochForSecretLocked(secretID) != expectedEpoch {
		return false
	}
	if s.authCacheGen != expectedGen {
		// 仅发生 clearAuthCache（如 ReloadRoutes）而凭据代数未变：不写回缓存，但本次校验依然有效。
		return true
	}
	if len(s.authVerifiedCache) >= basicAuthVerifiedCacheMax {
		for k, v := range s.authVerifiedCache {
			if !now.Before(v.expiresAt) {
				delete(s.authVerifiedCache, k)
			}
		}
		if len(s.authVerifiedCache) >= basicAuthVerifiedCacheMax {
			s.authVerifiedCache = make(map[[32]byte]authVerifiedEntry)
		}
	}
	s.authVerifiedCache[key] = authVerifiedEntry{expiresAt: exp, secretID: secretID}
	return true
}

func (s *Service) validateBasicAuthBinding(ctx context.Context, access, secretID string) error {
	if access != AccessBasicAuth {
		return nil
	}
	if secretID == "" {
		return fmt.Errorf("%w: basic_auth secret is required when access is basic_auth", ErrInvalidInput)
	}
	meta, err := s.secrets.Get(ctx, secretID)
	if err != nil {
		return fmt.Errorf("%w: basic_auth secret %q not found", ErrInvalidInput, secretID)
	}
	if meta.Kind != secret.KindBasicAuth {
		return secret.ScopeMismatchError(ModuleName, meta.ID, meta.Kind)
	}
	return nil
}

func (s *Service) resolveBasicAuthSecret(ctx context.Context, secretID string) (string, uint64, secretAuthEpoch, error) {
	if secretID == "" {
		return "", 0, secretAuthEpoch{}, errors.New("empty basic_auth secret id")
	}
	const maxResolveAttempts = 3
	for attempt := 0; attempt < maxResolveAttempts; attempt++ {
		s.authCacheMu.RLock()
		gen := s.authCacheGen
		epoch := s.epochForSecretLocked(secretID)
		cached, ok := s.authCache[secretID]
		s.authCacheMu.RUnlock()
		if ok {
			return cached, gen, epoch, nil
		}

		val, err := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), secretID)
		if err != nil {
			return "", 0, secretAuthEpoch{}, err
		}

		s.authCacheMu.Lock()
		curEpoch := s.epochForSecretLocked(secretID)
		if curEpoch == epoch {
			// 仅缓存代数变化（如 ReloadRoutes）而凭据代数未变时，本次读到的值仍有效：
			// 不写回缓存，直接返回结果而不触发无谓重试。
			if s.authCacheGen == gen {
				s.authCache[secretID] = val
			}
			s.authCacheMu.Unlock()
			return val, gen, epoch, nil
		}
		// 解析期间该密钥（或全局）凭据代数发生了变化：丢弃此次过期结果（绝不写回缓存）并重读最新值。
		s.authCacheMu.Unlock()
	}
	return "", 0, secretAuthEpoch{}, errors.New("basic_auth secret rotated concurrently during resolve")
}

func (s *Service) findRouteRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionIngressRoutes, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) recordToRouteDTO(r *core.Record) RouteDTO {
	host := r.GetString("hostname")
	certStatus, certID, certNotAfter := s.certStore.LookupStatus(host)
	return RouteDTO{
		ID:                    r.Id,
		Hostname:              host,
		Upstream:              r.GetString("upstream"),
		UpstreamTLSSkipVerify: r.GetBool("upstream_tls_skip_verify"),
		Access:                r.GetString("access"),
		BasicAuthSecretID:     r.GetString("basic_auth"),
		AllowAdminUI:          r.GetBool("allow_admin_ui"),
		Enabled:               r.GetBool("enabled"),
		OwnedBy:               r.GetString("owned_by"),
		CertStatus:            certStatus,
		CertID:                certID,
		CertNotAfter:          certNotAfter,
		Created:               r.GetString("created"),
		Updated:               r.GetString("updated"),
	}
}
