package ingress

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ServiceConfig 配置统一入口服务。
type ServiceConfig struct {
	App               core.App
	NetMgr            *netx.Manager
	Secrets           SecretStore
	Audit             audit.Recorder
	AdminHTTPAddr     string // ohmynet 管理界面实际监听地址，用于端口冲突校验与管理界面反代保护
	Logger            *slog.Logger
	AccessLogger      *slog.Logger
	LANPrefixCacheTTL time.Duration
	LocalV6Prefixes   func() ([]netip.Prefix, error) // 仅测试覆盖使用，默认 netMgr.LocalGlobalIPv6Prefixes
	LocalAllIPs       func() ([]netip.Addr, error)   // 仅测试覆盖使用，默认 netMgr.LocalAllIPs
	Now               func() time.Time
}

// Service 管理 ingress 监听设置、TLS 证书热更新、入口路由 CRUD 与反向代理转发。
// 路由与监听修改为进程内生效操作，不经由 Reconciler，但均记录审计并立即生效。
type Service struct {
	app           core.App
	netMgr        *netx.Manager
	secrets       SecretStore
	audit         audit.Recorder
	adminHTTPAddr string
	logger        *slog.Logger
	accessLogger  *slog.Logger
	now           func() time.Time
	localAllIPsFn func() ([]netip.Addr, error)

	certStore           *CertStore
	lanChecker          *LANChecker
	rateLimiter         *BasicAuthRateLimiter
	transportSecure     *http.Transport
	transportSkipVerify *http.Transport

	routes atomic.Pointer[routeTable]

	authCacheMu sync.RWMutex
	authCache   map[string]string // secretID -> stored JSON (user + bcrypt hash, never plaintext password)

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
	prefixFn := cfg.LocalV6Prefixes
	if prefixFn == nil {
		prefixFn = netMgr.LocalGlobalIPv6Prefixes
	}
	allIPsFn := cfg.LocalAllIPs
	if allIPsFn == nil {
		allIPsFn = netMgr.LocalAllIPs
	}

	svc := &Service{
		app:           cfg.App,
		netMgr:        netMgr,
		secrets:       cfg.Secrets,
		audit:         cfg.Audit,
		adminHTTPAddr: strings.TrimSpace(cfg.AdminHTTPAddr),
		logger:        logger,
		accessLogger:  accessLogger,
		now:           nowFn,
		localAllIPsFn: allIPsFn,
		certStore:     NewCertStore(nowFn),
		lanChecker:    NewLANChecker(prefixFn, cfg.LANPrefixCacheTTL, nowFn),
		rateLimiter:   NewBasicAuthRateLimiter(nowFn),
		transportSecure: netMgr.NewReverseProxyTransport(netx.HTTPClientOptions{
			Family: netx.FamilyAny,
		}),
		transportSkipVerify: netMgr.NewReverseProxyTransport(netx.HTTPClientOptions{
			Family:             netx.FamilyAny,
			InsecureSkipVerify: true,
		}),
		authCache: make(map[string]string),
	}
	svc.routes.Store(&routeTable{
		exact:     make(map[string]*compiledRoute),
		wildcards: make(map[string]*compiledRoute),
	})
	return svc, nil
}

// Start 加载已持久化的监听设置、证书与路由，并启动已配置的 direct / frp 监听器。
func (s *Service) Start(ctx context.Context) error {
	if err := s.ReloadCertificates(ctx); err != nil {
		s.logger.Warn("initial ingress certificate load failed", "error", err)
	}
	if err := s.ReloadRoutes(ctx); err != nil {
		s.logger.Warn("initial ingress route load failed", "error", err)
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

	s.applyListeners(st)
	return nil
}

// Stop 优雅关闭所有运行中的 ingress 监听器并释放连接池。
func (s *Service) Stop() {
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
}

// ReloadCertificates 从数据库热重载所有 deploy_ingress=true 且 status=valid 的证书（不重启监听器）。
func (s *Service) ReloadCertificates(ctx context.Context) error {
	return s.certStore.Reload(ctx, s.app, s.secrets, s.logger)
}

// InvalidateSecretCache 清空内存中的 basic_auth 哈希缓存（密钥更新/删除后调用）。
func (s *Service) InvalidateSecretCache() {
	s.authCacheMu.Lock()
	s.authCache = make(map[string]string)
	s.authCacheMu.Unlock()
}

// ReloadRoutes 从数据库热重载全部已启用的入口路由表（不重启监听器，立即生效）。
func (s *Service) ReloadRoutes(_ context.Context) error {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes)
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
		cr := &compiledRoute{
			id:                    rec.Id,
			hostname:              host,
			upstreamURL:           targetURL,
			upstreamTLSSkipVerify: skipVerify,
			access:                access,
			basicAuthSecretID:     strings.TrimSpace(rec.GetString("basic_auth")),
			proxy:                 s.buildReverseProxy(targetURL, skipVerify, access == AccessBasicAuth),
		}
		if strings.HasPrefix(host, "*.") {
			next.wildcards[strings.TrimPrefix(host, "*.")] = cr
		} else {
			next.exact[host] = cr
		}
		next.total++
	}

	s.routes.Store(next)
	s.InvalidateSecretCache()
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
	validated, err := NormalizeAndValidateSettings(in, s.adminHTTPAddr)
	if err != nil {
		return nil, err
	}
	if err := settings.Set(s.app, SettingsKey, validated); err != nil {
		return nil, fmt.Errorf("persist ingress settings: %w", err)
	}

	s.listenerMu.Lock()
	s.curSettings = validated
	running := s.started
	s.listenerMu.Unlock()

	if running {
		s.applyListeners(validated)
	}

	s.recordAudit(ctx, audit.Event{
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
	if col, err := s.app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err == nil {
			routeCount = len(recs)
		}
	}

	return &StatusResponse{
		Settings:    st,
		Listeners:   statuses,
		LoadedCerts: s.certStore.LoadedCount(),
		RouteCount:  routeCount,
	}, nil
}

func (s *Service) applyListeners(st Settings) {
	s.listenerMu.Lock()
	old := s.listeners
	s.listeners = nil
	s.listenerMu.Unlock()

	stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	for _, ln := range old {
		ln.stop(stopCtx)
	}
	cancel()

	var startedList []*activeListener
	for _, addr := range st.DirectListen {
		ln, err := s.startListener(ListenerDirect, addr)
		if err != nil {
			s.logger.Warn("failed to start ingress direct listener", "addr", addr, "error", err)
			startedList = append(startedList, &activeListener{
				listenerType: ListenerDirect,
				configAddr:   addr,
				errMsg:       err.Error(),
			})
			continue
		}
		startedList = append(startedList, ln)
	}
	if st.FRPListen != "" {
		ln, err := s.startListener(ListenerFRP, st.FRPListen)
		if err != nil {
			s.logger.Warn("failed to start ingress frp listener", "addr", st.FRPListen, "error", err)
			startedList = append(startedList, &activeListener{
				listenerType: ListenerFRP,
				configAddr:   st.FRPListen,
				errMsg:       err.Error(),
			})
		} else {
			startedList = append(startedList, ln)
		}
	}

	s.listenerMu.Lock()
	s.listeners = startedList
	s.listenerMu.Unlock()
}

// -----------------------------------------------------------------------------
// 入口路由 CRUD（立即热生效 + 审计，不经由 Reconciler）
// -----------------------------------------------------------------------------

// ListRoutes 列出所有入口路由并附带每条路由当前匹配的证书状态。
func (s *Service) ListRoutes(_ context.Context) ([]RouteDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes)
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

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes)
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

	s.recordAudit(ctx, audit.Event{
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

	s.recordAudit(ctx, audit.Event{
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

	s.recordAudit(ctx, audit.Event{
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

// checkAdminUIProtection 实现 M3a §4.4 管理界面保护：
// 解析上游地址，若其指向 ohmynet 管理界面的监听地址（包括通配 0.0.0.0 / :: 对应本机所有地址），
// 拒绝保存除非显式开启 allow_admin_ui=true。
func (s *Service) checkAdminUIProtection(ctx context.Context, upstreamHost string, upstreamPort int) error {
	if s.adminHTTPAddr == "" {
		return nil
	}
	adminHost, adminPort, err := parseAddrPort(s.adminHTTPAddr)
	if err != nil || adminPort == 0 || upstreamPort != adminPort {
		return nil
	}

	adminIPs := make(map[netip.Addr]struct{})
	if isWildcardBindHost(adminHost) {
		adminIPs[netip.MustParseAddr("127.0.0.1")] = struct{}{}
		adminIPs[netip.MustParseAddr("::1")] = struct{}{}
		if s.localAllIPsFn != nil {
			if localIPs, err := s.localAllIPsFn(); err == nil {
				for _, ip := range localIPs {
					adminIPs[ip.Unmap()] = struct{}{}
				}
			}
		}
	} else if ip, err := netip.ParseAddr(adminHost); err == nil {
		adminIPs[ip.Unmap()] = struct{}{}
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
		resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if resolved, err := s.netMgr.Resolver(3*time.Second).LookupIP(resolveCtx, cleanHost, netx.FamilyAny); err == nil {
			upstreamIPs = append(upstreamIPs, resolved...)
		}
	}

	for _, uip := range upstreamIPs {
		uip = uip.Unmap()
		if _, matched := adminIPs[uip]; matched {
			return ErrAdminUIProtected
		}
		if uip.IsLoopback() {
			if _, hasV4Loop := adminIPs[netip.MustParseAddr("127.0.0.1")]; hasV4Loop && uip.Is4() {
				return ErrAdminUIProtected
			}
		}
	}
	return nil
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

func (s *Service) resolveBasicAuthSecret(ctx context.Context, secretID string) (string, error) {
	if secretID == "" {
		return "", errors.New("empty basic_auth secret id")
	}
	s.authCacheMu.RLock()
	cached, ok := s.authCache[secretID]
	s.authCacheMu.RUnlock()
	if ok {
		return cached, nil
	}

	val, err := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), secretID)
	if err != nil {
		return "", err
	}
	s.authCacheMu.Lock()
	s.authCache[secretID] = val
	s.authCacheMu.Unlock()
	return val, nil
}

func (s *Service) findRouteRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(migrations.CollectionIngressRoutes, cleanID)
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

func (s *Service) recordAudit(ctx context.Context, ev audit.Event) {
	if s.audit == nil {
		return
	}
	_ = s.audit.Record(ctx, ev)
}
