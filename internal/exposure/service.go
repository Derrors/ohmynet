package exposure

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ServiceConfig 配置 Exposure 编排服务。
type ServiceConfig struct {
	App                    core.App
	Reconciler             *reconcile.Executor
	Audit                  audit.Recorder
	Logger                 *slog.Logger
	Secrets                SecretMetaReader
	Devices                DeviceReader
	PortMappings           PortMappingManager
	DDNS                   DDNSManager
	ACME                   ACMEManager
	Ingress                IngressManager
	Tunnel                 TunnelManager
	Agent                  AgentManager
	Netdiag                NetdiagInspector
	MihomoManaged          MihomoManagedSyncer
	PlanTTL                time.Duration
	HealthInterval         time.Duration
	OrphanInterval         time.Duration
	ApplyTimeout           time.Duration
	StopWaitTimeout        time.Duration
	StartupRecoveryTimeout time.Duration
	Now                    func() time.Time
}

type pendingExposurePlan struct {
	id               string
	exposureID       string
	action           string
	createdBy        string
	expiresAt        time.Time
	fingerprint      string
	resolvedStrategy string
	resolveReason    string
	ipv6Port         int
	pfExternalPort   int
	pfInternalPort   int
	reusedCertID     string
	dnsChecks        []plannedDNSCheck
	plan             *reconcile.Plan
	preview          *PlanPreviewDTO
}

type plannedDNSCheck struct {
	ProviderID       string
	Zone             string
	Name             string
	Type             string
	ExpectedValue    string
	KnownRemoteID    string
	PreviewHadRemote bool
	PreviewRemoteVal string
	PreviewRemoteID  string
	ChangeIndex      int
}

type pendingOrphanPlan struct {
	id           string
	createdBy    string
	expiresAt    time.Time
	orphanOwners []string
	items        []OrphanItem
	plan         *reconcile.Plan
}

// Service 管理内网 Service、Exposure 编排、聚合 Plan、异步 Apply、健康检查与孤儿扫描。
type Service struct {
	app                    core.App
	reconciler             *reconcile.Executor
	audit                  audit.Recorder
	logger                 *slog.Logger
	secrets                SecretMetaReader
	devices                DeviceReader
	portMappings           PortMappingManager
	ddns                   DDNSManager
	acme                   ACMEManager
	ingress                IngressManager
	tunnel                 TunnelManager
	agent                  AgentManager
	netdiag                NetdiagInspector
	mihomoManaged          MihomoManagedSyncer
	planTTL                time.Duration
	healthInterval         time.Duration
	orphanInterval         time.Duration
	applyTimeout           time.Duration
	stopWaitTimeout        time.Duration
	startupRecoveryTimeout time.Duration
	now                    func() time.Time

	lifecycleMu               sync.Mutex
	lifecycleCtx              context.Context
	lifecycleCancel           context.CancelFunc
	stopStartLink             func() bool
	recoveryDone              chan struct{}
	startupRecoveryCtxFactory func(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc)

	expLocksMu sync.Mutex
	expLocks   map[string]*sync.Mutex

	// svcRefMu 防止 DeleteService 与 CreateExposure/UpdateExposure 并发产生悬空 service 引用（M3d S2）。
	// 锁序：始终在 expLocks 之后获取，DeleteService 不获取 expLocks，无死锁环。
	svcRefMu sync.RWMutex

	plans           *planstore.Store[*pendingExposurePlan]
	usedPlans       *planstore.Store[string]
	orphanPlans     *planstore.Store[*pendingOrphanPlan]
	usedOrphanPlans *planstore.Store[string]

	jobsMu                      sync.Mutex
	activeJobs                  map[string]string // exposureID -> jobID
	serviceChangedWhileApplying map[string]bool   // exposureID -> true if Service modified during active Apply (A4)
	jobWG                       sync.WaitGroup

	orphansMu  sync.RWMutex
	lastOrphan *OrphanSummaryDTO

	hookMu             sync.RWMutex
	onOwnDomainsChange func()

	schedRunner schedule.Runner
}

// NewService 创建 Exposure 编排服务。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.App == nil {
		return nil, errors.New("exposure service requires app")
	}
	if cfg.Reconciler == nil {
		return nil, errors.New("exposure service requires reconciler")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	planTTL := cfg.PlanTTL
	if planTTL <= 0 {
		planTTL = DefaultPlanTTL
	}
	healthInterval := cfg.HealthInterval
	if healthInterval <= 0 {
		healthInterval = DefaultHealthInterval
	}
	orphanInterval := cfg.OrphanInterval
	if orphanInterval <= 0 {
		orphanInterval = DefaultOrphanInterval
	}
	applyTimeout := cfg.ApplyTimeout
	if applyTimeout <= 0 {
		applyTimeout = DefaultApplyTimeout
	}
	stopWaitTimeout := cfg.StopWaitTimeout
	if stopWaitTimeout <= 0 {
		stopWaitTimeout = DefaultStopWaitTimeout
	}
	startupRecoveryTimeout := cfg.StartupRecoveryTimeout
	if startupRecoveryTimeout <= 0 {
		startupRecoveryTimeout = DefaultStartupRecoveryTimeout
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	// 为 planstore 设置较长物理保留期以便逻辑过期窗口内准确区分 ErrPlanExpired 与 ErrPlanNotFound。
	storeTTL := planTTL * 2
	if storeTTL < planTTL+30*time.Minute {
		storeTTL = planTTL + 30*time.Minute
	}

	lifeCtx, lifeCancel := context.WithCancel(context.Background())

	return &Service{
		app:                    cfg.App,
		reconciler:             cfg.Reconciler,
		audit:                  cfg.Audit,
		logger:                 logger,
		secrets:                cfg.Secrets,
		devices:                cfg.Devices,
		portMappings:           cfg.PortMappings,
		ddns:                   cfg.DDNS,
		acme:                   cfg.ACME,
		ingress:                cfg.Ingress,
		tunnel:                 cfg.Tunnel,
		agent:                  cfg.Agent,
		netdiag:                cfg.Netdiag,
		mihomoManaged:          cfg.MihomoManaged,
		planTTL:                planTTL,
		healthInterval:         healthInterval,
		orphanInterval:         orphanInterval,
		applyTimeout:           applyTimeout,
		stopWaitTimeout:        stopWaitTimeout,
		startupRecoveryTimeout: startupRecoveryTimeout,
		now:                    nowFn,
		lifecycleCtx:           lifeCtx,
		lifecycleCancel:        lifeCancel,
		expLocks:               make(map[string]*sync.Mutex),
		plans: planstore.New[*pendingExposurePlan](planstore.Config[*pendingExposurePlan]{
			TTL:         storeTTL,
			MaxEntries:  128,
			MaxPerScope: 8,
			Now:         nowFn,
		}),
		usedPlans: planstore.New[string](planstore.Config[string]{
			TTL:        storeTTL,
			MaxEntries: 128,
			Now:        nowFn,
		}),
		orphanPlans: planstore.New[*pendingOrphanPlan](planstore.Config[*pendingOrphanPlan]{
			TTL:        storeTTL,
			MaxEntries: 32,
			Now:        nowFn,
		}),
		usedOrphanPlans: planstore.New[string](planstore.Config[string]{
			TTL:        storeTTL,
			MaxEntries: 32,
			Now:        nowFn,
		}),
		activeJobs:                  make(map[string]string),
		serviceChangedWhileApplying: make(map[string]bool),
	}, nil
}

// SetOnOwnDomainsChanged 注册自有域名集合变化回调（用于失效 traffic 模块缓存，M3d §3）。
func (s *Service) SetOnOwnDomainsChanged(fn func()) {
	s.hookMu.Lock()
	s.onOwnDomainsChange = fn
	s.hookMu.Unlock()
}

// PortForwardAvailability 返回 port_forward 策略基于只读画像与全局开关的可用性评估（零 SOAP 请求，M6b §4）。
func (s *Service) PortForwardAvailability(ctx context.Context) device.PortForwardAvailability {
	if s.portMappings == nil {
		return device.PortForwardAvailability{
			Available:  false,
			ReasonCode: device.ReasonPortMappingDisabled,
			Reason:     "port_mapping module is not configured",
			Checks:     []device.PortForwardCheckItem{},
		}
	}
	return s.portMappings.EvaluatePortForwardAvailability(ctx)
}

func (s *Service) notifyOwnDomainsChanged() {
	s.hookMu.RLock()
	fn := s.onOwnDomainsChange
	s.hookMu.RUnlock()
	if fn != nil {
		fn()
	}
}

func (s *Service) lockExposure(exposureID string) func() {
	s.expLocksMu.Lock()
	mu, ok := s.expLocks[exposureID]
	if !ok {
		mu = &sync.Mutex{}
		s.expLocks[exposureID] = mu
	}
	s.expLocksMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

func (s *Service) currentLifecycleCtx() context.Context {
	s.lifecycleMu.Lock()
	ctx := s.lifecycleCtx
	s.lifecycleMu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// SetStartupRecoveryTimeout 设置启动恢复阶段单个 Exposure 的拆除超时上限（主要供测试注入短超时）。
func (s *Service) SetStartupRecoveryTimeout(d time.Duration) {
	if d <= 0 {
		return
	}
	s.lifecycleMu.Lock()
	s.startupRecoveryTimeout = d
	s.lifecycleMu.Unlock()
}

// SetStartupRecoveryContextFactoryForTest 注入启动恢复阶段单个 Exposure 超时上下文构造函数（仅供测试确定性触发超时）。
func (s *Service) SetStartupRecoveryContextFactoryForTest(fn func(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc)) {
	s.lifecycleMu.Lock()
	s.startupRecoveryCtxFactory = fn
	s.lifecycleMu.Unlock()
}

func (s *Service) newStartupRecoveryExpContext(parent context.Context) (context.Context, context.CancelFunc) {
	s.lifecycleMu.Lock()
	d := s.startupRecoveryTimeout
	factory := s.startupRecoveryCtxFactory
	s.lifecycleMu.Unlock()
	if d <= 0 {
		d = DefaultStartupRecoveryTimeout
	}
	if factory != nil {
		return factory(parent, d)
	}
	return context.WithTimeout(parent, d)
}

// WaitStartupRecovery 等待最近一次 Start 触发的异步启动恢复协程结束，供测试实现确定性同步。
func (s *Service) WaitStartupRecovery(ctx context.Context) error {
	s.lifecycleMu.Lock()
	ch := s.recoveryDone
	s.lifecycleMu.Unlock()
	if ch == nil {
		return nil
	}
	if ctx == nil {
		<-ch
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Start 在进程启动时：
// 1. 绑定 Service 生命周期上下文，供后台 Apply 任务与异步启动恢复作为父上下文；
// 2. 异步启动中断任务恢复（绝不阻塞管理监听启动，每个 Exposure 单独限时并与 Apply 共用同一把锁）；
// 3. 启动首次孤儿对象扫描、5 分钟只读健康检查循环与每小时孤儿扫描循环。
func (s *Service) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.lifecycleMu.Lock()
	if s.stopStartLink != nil {
		s.stopStartLink()
		s.stopStartLink = nil
	}
	if s.lifecycleCtx == nil || s.lifecycleCtx.Err() != nil {
		s.lifecycleCtx, s.lifecycleCancel = context.WithCancel(context.Background())
	}
	lifeCtx := s.lifecycleCtx
	cancelFn := s.lifecycleCancel
	s.stopStartLink = context.AfterFunc(ctx, cancelFn)
	recDone := make(chan struct{})
	s.recoveryDone = recDone
	s.lifecycleMu.Unlock()

	s.jobWG.Add(1)
	go func() {
		defer s.jobWG.Done()
		defer close(recDone)
		s.recoverInterruptedJobsOnStartup(lifeCtx)
	}()

	s.schedRunner.Start(ctx, "exposure.scheduler", s.logger, func(runCtx context.Context) {
		if _, err := s.ScanOrphans(runCtx); err != nil && runCtx.Err() == nil {
			s.logger.Warn("initial exposure orphan scan failed", "error", err)
		}

		healthTicker := time.NewTicker(s.healthInterval)
		orphanTicker := time.NewTicker(s.orphanInterval)
		defer healthTicker.Stop()
		defer orphanTicker.Stop()

		for {
			select {
			case <-runCtx.Done():
				return
			case <-healthTicker.C:
				s.RefreshAllStatuses(runCtx)
			case <-orphanTicker.C:
				if _, err := s.ScanOrphans(runCtx); err != nil && runCtx.Err() == nil {
					s.logger.Warn("periodic exposure orphan scan failed", "error", err)
				}
			}
		}
	})
}

// Stop 取消 Service 生命周期上下文（通知所有在途 Apply 立即进入 Executor 逆序回滚），
// 停止后台定时任务，并在覆盖回滚超时的等待上限（默认 35 秒）内等待在途任务收敛退出。
func (s *Service) Stop() {
	s.lifecycleMu.Lock()
	if s.stopStartLink != nil {
		s.stopStartLink()
		s.stopStartLink = nil
	}
	if s.lifecycleCancel != nil {
		s.lifecycleCancel()
	}
	s.lifecycleMu.Unlock()

	s.schedRunner.Stop()
	waitDone := make(chan struct{})
	go func() {
		s.jobWG.Wait()
		close(waitDone)
	}()
	waitTimeout := s.stopWaitTimeout
	if waitTimeout <= 0 {
		waitTimeout = DefaultStopWaitTimeout
	}
	select {
	case <-waitDone:
	case <-time.After(waitTimeout):
		s.logger.Warn("timed out waiting for in-flight exposure apply jobs to finish rollback", "timeout", waitTimeout.String())
	}
}

// EnabledHostnames 实现 traffic.OwnDomainSource：仅返回已生效（最近一次成功 Apply 写入）的小写域名集合（M3d §3 / M5）。
// 未 Apply 的草稿或已修改但尚未重新 Apply 的期望域名不会提前混入集合，确保自有服务标注与真实运行路径一致。
func (s *Service) EnabledHostnames(_ context.Context) (map[string]struct{}, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"enabled": true}).All(&recs); err != nil {
		return nil, err
	}
	out := make(map[string]struct{}, len(recs))
	for _, r := range recs {
		st := r.GetString("status")
		if st != StatusActive && st != StatusDegraded && st != StatusPending {
			continue
		}
		detail := decodeStatusDetail(r.GetString("status_detail"))
		if detail == nil {
			continue
		}
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(detail.AppliedHostname), "."))
		if h != "" {
			out[h] = struct{}{}
		}
	}
	return out, nil
}

// OnMihomoInstanceChanged 监听 mihomo 实例变更钩子：
// 当实例 manage_config=true 时，将所有已启用且开启 mihomo_link 的 Exposure 已生效域名条目同步到该实例（M3d §3 / M5）。
func (s *Service) OnMihomoInstanceChanged(dto mihomo.InstanceDTO) {
	if s.mihomoManaged == nil || !dto.ManageConfig {
		return
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"enabled": true, "mihomo_link": true}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		s.logger.Warn("list enabled exposures for mihomo backfill failed", "instance_id", dto.ID, "error", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, r := range recs {
		st := r.GetString("status")
		if st != StatusActive && st != StatusDegraded && st != StatusPending {
			continue
		}
		host := r.GetString("hostname")
		if detail := decodeStatusDetail(r.GetString("status_detail")); detail != nil && detail.AppliedHostname != "" {
			host = detail.AppliedHostname
		}
		entries := mihomoEntriesForExposure(host)
		if _, err := s.mihomoManaged.OwnerSyncInstance(ctx, SystemActorExposure, dto.ID, OwnerKey(r.Id), entries); err != nil {
			s.logger.Warn("backfill exposure mihomo entries on instance failed",
				"instance_id", dto.ID,
				"exposure_id", r.Id,
				"error", err,
			)
		}
	}
}

// -----------------------------------------------------------------------------
// 跨模块引用检查回调（供 ddns / acme / tunnel / secret 在删除前检查 Exposure 引用）
// -----------------------------------------------------------------------------

// CheckDNSProviderReferences 返回引用指定 dns_provider 的 Exposure 列表（供 ddns.DeleteProvider 拦截）。
func (s *Service) CheckDNSProviderReferences(_ context.Context, providerID string) ([]ddns.RefRecord, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return nil, nil
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"dns_provider": strings.TrimSpace(providerID)}).All(&recs); err != nil {
		return nil, err
	}
	out := make([]ddns.RefRecord, 0, len(recs))
	for _, r := range recs {
		out = append(out, ddns.RefRecord{
			ID:   r.Id,
			Zone: r.GetString("dns_zone"),
			Name: r.GetString("hostname"),
			Type: "exposure",
		})
	}
	return out, nil
}

// CheckIPSourceReferences 返回通过 ipv6_ip_source 引用指定 ip_source 的 Exposure 列表（M3d A2）。
func (s *Service) CheckIPSourceReferences(_ context.Context, sourceID string) ([]ddns.RefRecord, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return nil, nil
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"ipv6_ip_source": strings.TrimSpace(sourceID)}).All(&recs); err != nil {
		return nil, err
	}
	out := make([]ddns.RefRecord, 0, len(recs))
	for _, r := range recs {
		out = append(out, ddns.RefRecord{
			ID:   r.Id,
			Zone: r.GetString("dns_zone"),
			Name: r.GetString("hostname"),
			Type: "exposure_ipv6_source",
		})
	}
	return out, nil
}

// CheckACMEAccountReferences 返回引用指定 acme_account 的 Exposure 摘要（供 acme.DeleteAccount 拦截）。
func (s *Service) CheckACMEAccountReferences(_ context.Context, accountID string) ([]string, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return nil, nil
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"acme_account": strings.TrimSpace(accountID)}).All(&recs); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, fmt.Sprintf("exposure:%s (%s)", r.GetString("hostname"), r.Id))
	}
	return out, nil
}

// CheckFRPServerReferences 返回引用指定 frp_server 的 Exposure 摘要（供 tunnel.DeleteServer 拦截）。
func (s *Service) CheckFRPServerReferences(_ context.Context, serverID string) ([]string, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return nil, nil
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"frp_server": strings.TrimSpace(serverID)}).All(&recs); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, fmt.Sprintf("exposure:%s (%s)", r.GetString("hostname"), r.Id))
	}
	return out, nil
}

// FindSecretReferences 返回通过 basic_auth 引用指定密钥 ID 的 Exposure 列表（供 secret.Delete 拦截）。
func (s *Service) FindSecretReferences(_ context.Context, secretID string) ([]string, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures)
	if err != nil {
		return nil, nil
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"basic_auth": strings.TrimSpace(secretID)}).All(&recs); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, fmt.Sprintf("exposure:%s (%s)", r.GetString("hostname"), r.Id))
	}
	return out, nil
}

// -----------------------------------------------------------------------------
// 通用辅助函数
// -----------------------------------------------------------------------------

func mihomoEntriesForExposure(hostname string) []managedspec.OwnerEntrySpec {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if h == "" {
		return nil
	}
	return []managedspec.OwnerEntrySpec{
		{Kind: managedspec.KindRuleDirect, Value: h, Note: "exposure direct rule"},
		{Kind: managedspec.KindFakeIPFilter, Value: h, Note: "exposure fake-ip bypass"},
	}
}

func newRandomID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func formatUpstreamURL(scheme, host string, port int) string {
	h := strings.TrimSpace(host)
	if ip, err := netip.ParseAddr(h); err == nil && ip.Is6() {
		return fmt.Sprintf("%s://[%s]:%d", scheme, ip.String(), port)
	}
	return fmt.Sprintf("%s://%s:%d", scheme, h, port)
}

func formatVisitorURL(scheme, hostname string, port int) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if (scheme == "https" && (port == 0 || port == 443)) || (scheme == "http" && (port == 0 || port == 80)) {
		return fmt.Sprintf("%s://%s", scheme, h)
	}
	return fmt.Sprintf("%s://%s:%d", scheme, h, port)
}

func decodeStatusDetail(raw string) *ExposureStatusDetail {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" || trimmed == "{}" {
		return nil
	}
	var out ExposureStatusDetail
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil
	}
	return &out
}

func encodeJSON(v any) string {
	if v == nil {
		return "{}"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func normalizeFQDNNoWildcard(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if h == "" || len(h) > 253 {
		return "", fmt.Errorf("%w: hostname is required", ErrInvalidInput)
	}
	if strings.Contains(h, "*") {
		return "", fmt.Errorf("%w: exposure hostname %q must be a full domain, wildcards are not allowed", ErrInvalidInput, raw)
	}
	if strings.ContainsAny(h, " \t\r\n/:;@,") {
		return "", fmt.Errorf("%w: hostname %q contains illegal characters", ErrInvalidInput, raw)
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", fmt.Errorf("%w: hostname must be a domain name, not an IP address", ErrInvalidInput)
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%w: hostname %q must have at least two labels", ErrInvalidInput, raw)
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", fmt.Errorf("%w: invalid label in hostname %q", ErrInvalidInput, raw)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return "", fmt.Errorf("%w: invalid character in hostname %q", ErrInvalidInput, raw)
			}
		}
	}
	return h, nil
}

func validateServiceHost(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" || len(h) > 255 {
		return "", fmt.Errorf("%w: service host is required", ErrInvalidInput)
	}
	if strings.ContainsAny(h, " \t\r\n/:;@,") {
		return "", fmt.Errorf("%w: service host %q must be an IP literal or hostname without scheme/port", ErrInvalidInput, raw)
	}
	// 去掉可能包裹 IPv6 的方括号
	trimmed := strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		if ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return "", fmt.Errorf("%w: invalid service IP %q", ErrInvalidInput, raw)
		}
		return ip.Unmap().String(), nil
	}
	// 校验局域网主机名（如 localhost、nas.local、upstream）
	lower := strings.ToLower(strings.TrimSuffix(trimmed, "."))
	labels := strings.Split(lower, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", fmt.Errorf("%w: invalid service hostname %q", ErrInvalidInput, raw)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", fmt.Errorf("%w: invalid character in service host %q", ErrInvalidInput, raw)
			}
		}
	}
	return lower, nil
}

func validateOptionalPublicIP(raw string, family int) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid IPv%d address %q", ErrInvalidInput, family, raw)
	}
	addr = addr.Unmap()
	if family == 4 && !addr.Is4() {
		return "", fmt.Errorf("%w: %q is not an IPv4 address", ErrInvalidInput, raw)
	}
	if family == 6 && !addr.Is6() {
		return "", fmt.Errorf("%w: %q is not an IPv6 address", ErrInvalidInput, raw)
	}
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsPrivate() {
		return "", fmt.Errorf("%w: %q is not a public IPv%d address", ErrInvalidInput, raw, family)
	}
	return addr.String(), nil
}

func joinHostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}
