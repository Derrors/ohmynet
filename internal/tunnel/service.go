package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	defaultResolveTimeout  = 5 * time.Second
	defaultResolveInterval = 10 * time.Minute
)

// SecretStore 定义 tunnel 模块依赖的最小密钥库接口（遵循 design §9 模块边界）。
type SecretStore interface {
	Create(ctx context.Context, actor, ip string, in secret.CreateInput) (*secret.Metadata, error)
	Get(ctx context.Context, id string) (*secret.Metadata, error)
	List(ctx context.Context) ([]secret.Metadata, error)
	Resolve(ctx context.Context, id string) (string, error)
	Delete(ctx context.Context, actor, ip, id string) error
}

// ManagedSyncer 定义 tunnel 模块同步 mihomo TUN 排除条目所需的最小托管接口（不直接读写 mihomo_managed_entries）。
type ManagedSyncer interface {
	managedspec.OwnerSyncer
	OwnerSyncInstance(ctx context.Context, actor, instanceID, owner string, entries []managedspec.OwnerEntrySpec) (*managedspec.OwnerSyncInstanceResult, error)
	ListOwnersByPrefix(ctx context.Context, prefix string) ([]string, error)
}

// AgentProvider 定义 tunnel 模块按 agent ID 读取派生 frps 连接配置与关联锁的最小接口（design §9，禁止直接查询 agents 表）。
type AgentProvider interface {
	ResolveLinkedServerConfig(ctx context.Context, agentID string) (*AgentLinkedServerSpec, error)
	LockAgentLink(agentID string) func()
}

// ActorDisplayFunc 按快照或审计中的用户记录 ID 查询可读展示名与角色（由组合根从 core/auth 注入，不直接访问 users 表）。
type ActorDisplayFunc func(userID string) (label string, role string, found bool, err error)

// ServiceConfig 配置 tunnel 业务服务。
type ServiceConfig struct {
	App                         core.App
	DataRootDir                 string
	NetMgr                      *netx.Manager
	Secrets                     SecretStore
	Snapshots                   snapshot.Store
	MihomoManaged               ManagedSyncer
	AgentProvider               AgentProvider
	Reconciler                  *reconcile.Executor
	Audit                       audit.Recorder
	UserLookup                  streamguard.UserLookupFunc
	ActorDisplayLookup          ActorDisplayFunc
	Logger                      *slog.Logger
	ResolveTimeout              time.Duration
	ResolveInterval             time.Duration
	StartupStableWindow         time.Duration
	ProxyCheckInterval          time.Duration
	ReloadDelay                 time.Duration
	ReconnectRefreshMinInterval time.Duration
	RetryInitialDelay           time.Duration
	RetryMaxDelay               time.Duration
	RetryJitter                 float64
	RestartMinInterval          time.Duration
	ConnectFailoverThreshold    int
	EngineClock                 frpengine.Clock
	// ResolveHostFunc 可选覆盖主机名解析逻辑（主要用于单元测试）。
	ResolveHostFunc func(ctx context.Context, host string) ([]netip.Addr, error)
	// SelectLocalIPFunc 可选覆盖物理出口源 IP 选择逻辑（主要用于单元测试）。
	SelectLocalIPFunc func(target netip.Addr) (netip.Addr, error)
}

// Service 管理 frp_servers / frp_proxies / frp_visitors CRUD、netx 出站绑定与解析、
// frpengine 运行期调度、TUN 排除自动同步、podux 导入导出与日志 SSE 流。
type Service struct {
	app                core.App
	dataDir            string
	netMgr             *netx.Manager
	secrets            SecretStore
	snapshots          snapshot.Store
	reconciler         *reconcile.Executor
	mihomoManaged      ManagedSyncer
	agentProviderMu    sync.RWMutex
	agentProvider      AgentProvider
	audit              audit.Recorder
	logger             *slog.Logger
	actorDisplayLookup ActorDisplayFunc
	engine             *frpengine.Engine
	plans              *planstore.Store[*pendingTunnelPlan]
	resolveTimeout     time.Duration
	resolveInterval    time.Duration
	resolveHostFn      func(ctx context.Context, host string) ([]netip.Addr, error)
	selectLocalIPFn    func(target netip.Addr) (netip.Addr, error)

	// agentSyncLocks 按 agentID 串行化 OnAgentFRPSConfigApplied（含 ResolveLinkedServerConfig 与写库），
	// 严格位于 serverLocks 之外（锁序：agentSyncLock < serverLock < publishMu），消除延后重放与实时热同步并发造成的 ABA 旧配置覆盖。
	agentSyncLocksMu sync.Mutex
	agentSyncLocks   map[string]*refMutex

	// serverLocks 按 server ID 串行化 UpdateServer、DeleteServer 与解析结果写回/TUN 同步（review-1 B2/B3）。
	// 网络 DNS 解析始终在锁外执行，避免慢解析阻塞其他操作；采用引用计数在无人持有/等待时自动释放（M3b review-2 §2 #2）。
	serverLocksMu sync.Mutex
	serverLocks   map[string]*refMutex

	// publishMu 保护正在执行 Reconciler 手动发布的全局互斥与保留资源集合（叶子锁，仅保护内存映射，绝不持锁等待其他锁或 I/O）。
	// 同一时刻仅允许一个手动 Plan 处于在途发布与潜在回滚窗口，阻止跨服务器并发发布+回滚竞态，
	// 保护涉及服务器的 Before/After 名称、关联 Agent 与引用密钥免被抢占或提前删除，并隔离同服务器系统写路径与延迟的 Agent 同步。
	publishMu             sync.Mutex
	publishGen            uint64
	activeManualPlanID    string
	publishingServers     map[string]string
	publishingServerNames map[string]string
	publishingAgentIDs    map[string]string
	publishingSecretIDs   map[string]string
	pendingAgentSync      map[string]struct{}

	schedRunner schedule.Runner

	streamGuard     *streamguard.Guard
	sseWriteTimeout atomic.Int64

	serverRefCheckersMu sync.RWMutex
	serverRefCheckers   []func(ctx context.Context, serverID string) ([]string, error)

	// serverStateChangedAt 记录每个 FrpServer 最近一次 frpc 状态迁移时间（供链路诊断只读关联）。
	serverStateMu        sync.RWMutex
	serverLastState      map[string]frpengine.ServerState
	serverStateChangedAt map[string]time.Time

	// lastTargetIP 记录每个服务器最近一次选定的目标 IP，在多 A/AAAA 顺序轮转时保持目标稳定，避免无谓重启。
	targetIPMu   sync.RWMutex
	lastTargetIP map[string]netip.Addr

	testHooksMu                  sync.RWMutex
	beforeManualApplyLockHook    func(serverID string)
	afterManualApplyDBHook       func(serverID string)
	beforeManualApplyReloadHook  func(serverID string) error
	beforeManualRevertHook       func(serverID string) error
	beforeOwnedUpsertLockHook    func(serverID string)
	beforeAgentSyncScanHook      func(agentID string)
	onAgentSyncLockContendedHook func(agentID string)
}

// ServerStatusSummary 描述单个 FrpServer 的只读运行状态摘要（供 netdiag M6a D10/§6 读取，绝不触发新连接）。
type ServerStatusSummary struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Enabled           bool   `json:"enabled"`
	State             string `json:"state"`
	LastError         string `json:"last_error,omitempty"`
	LastStateChangeAt string `json:"last_state_change_at,omitempty"`
}

type refMutex struct {
	mu   sync.Mutex
	refs int
}

func (s *Service) lockServer(serverID string) func() {
	s.serverLocksMu.Lock()
	if s.serverLocks == nil {
		s.serverLocks = make(map[string]*refMutex)
	}
	rm, ok := s.serverLocks[serverID]
	if !ok {
		rm = &refMutex{}
		s.serverLocks[serverID] = rm
	}
	rm.refs++
	s.serverLocksMu.Unlock()

	rm.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			rm.mu.Unlock()
			s.serverLocksMu.Lock()
			rm.refs--
			if rm.refs <= 0 && s.serverLocks[serverID] == rm {
				delete(s.serverLocks, serverID)
			}
			s.serverLocksMu.Unlock()
		})
	}
}

func (s *Service) serverLockCount() int {
	s.serverLocksMu.Lock()
	defer s.serverLocksMu.Unlock()
	return len(s.serverLocks)
}

type manualPublishReservations struct {
	ServerIDs []string
	Names     []string
	AgentIDs  []string
	SecretIDs []string
}

func (s *Service) acquireManualPublish(planID string, res manualPublishReservations) error {
	s.publishMu.Lock()
	defer s.publishMu.Unlock()
	if s.activeManualPlanID != "" && s.activeManualPlanID != planID {
		return fmt.Errorf("%w: another frp publish plan is currently in progress", ErrConflict)
	}
	if s.publishingServers == nil {
		s.publishingServers = make(map[string]string)
	}
	if s.publishingServerNames == nil {
		s.publishingServerNames = make(map[string]string)
	}
	if s.publishingAgentIDs == nil {
		s.publishingAgentIDs = make(map[string]string)
	}
	if s.publishingSecretIDs == nil {
		s.publishingSecretIDs = make(map[string]string)
	}
	for _, sid := range res.ServerIDs {
		clean := strings.TrimSpace(sid)
		if clean == "" {
			continue
		}
		if activePlan, busy := s.publishingServers[clean]; busy && activePlan != "" && activePlan != planID {
			return fmt.Errorf("%w: frp server %s has an active publish in progress", ErrConflict, clean)
		}
	}
	s.publishGen++
	s.activeManualPlanID = planID
	for _, sid := range res.ServerIDs {
		if clean := strings.TrimSpace(sid); clean != "" {
			s.publishingServers[clean] = planID
		}
	}
	for _, name := range res.Names {
		if clean := strings.TrimSpace(name); clean != "" {
			s.publishingServerNames[clean] = planID
		}
	}
	for _, aid := range res.AgentIDs {
		if clean := strings.TrimSpace(aid); clean != "" {
			s.publishingAgentIDs[clean] = planID
		}
	}
	for _, secID := range res.SecretIDs {
		if clean := strings.TrimSpace(secID); clean != "" {
			s.publishingSecretIDs[clean] = planID
		}
	}
	return nil
}

func (s *Service) releaseManualPublish(planID string) []string {
	s.publishMu.Lock()
	defer s.publishMu.Unlock()
	s.publishGen++
	if s.activeManualPlanID == planID {
		s.activeManualPlanID = ""
	}
	for sid, owner := range s.publishingServers {
		if owner == planID {
			delete(s.publishingServers, sid)
		}
	}
	for name, owner := range s.publishingServerNames {
		if owner == planID {
			delete(s.publishingServerNames, name)
		}
	}
	for aid, owner := range s.publishingAgentIDs {
		if owner == planID {
			delete(s.publishingAgentIDs, aid)
		}
	}
	for secID, owner := range s.publishingSecretIDs {
		if owner == planID {
			delete(s.publishingSecretIDs, secID)
		}
	}
	if s.activeManualPlanID != "" || len(s.pendingAgentSync) == 0 {
		return nil
	}
	agentIDs := make([]string, 0, len(s.pendingAgentSync))
	for aid := range s.pendingAgentSync {
		agentIDs = append(agentIDs, aid)
	}
	s.pendingAgentSync = nil
	sort.Strings(agentIDs)
	return agentIDs
}

func (s *Service) agentPublishingState(agentID string) (uint64, string) {
	clean := strings.TrimSpace(agentID)
	s.publishMu.Lock()
	gen := s.publishGen
	activePlan := s.publishingAgentIDs[clean]
	s.publishMu.Unlock()
	return gen, activePlan
}

func (s *Service) secretPublishingState(secretID string) (uint64, string) {
	clean := strings.TrimSpace(secretID)
	s.publishMu.Lock()
	gen := s.publishGen
	activePlan := s.publishingSecretIDs[clean]
	s.publishMu.Unlock()
	return gen, activePlan
}

func (s *Service) ensureNoManualPublishActive() error {
	s.publishMu.Lock()
	activePlan := s.activeManualPlanID
	s.publishMu.Unlock()
	if activePlan != "" {
		return fmt.Errorf("%w: another frp publish plan is currently in progress", ErrConflict)
	}
	return nil
}

func (s *Service) ensureServerNotPublishing(serverID string) error {
	clean := strings.TrimSpace(serverID)
	s.publishMu.Lock()
	activePlan := s.publishingServers[clean]
	s.publishMu.Unlock()
	if activePlan != "" {
		return fmt.Errorf("%w: frp server %s is currently publishing changes", ErrConflict, clean)
	}
	return nil
}

func (s *Service) ensureServerNameNotPublishing(name string) error {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return nil
	}
	s.publishMu.Lock()
	activePlan := s.publishingServerNames[clean]
	s.publishMu.Unlock()
	if activePlan != "" {
		return fmt.Errorf("%w: frp server name %q is reserved by an active publish", ErrConflict, clean)
	}
	return nil
}

func (s *Service) isServerNamePublishing(name string) bool {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return false
	}
	s.publishMu.Lock()
	activePlan := s.publishingServerNames[clean]
	s.publishMu.Unlock()
	return activePlan != ""
}

func (s *Service) snapshotPublishingServerNames() []string {
	s.publishMu.Lock()
	defer s.publishMu.Unlock()
	if len(s.publishingServerNames) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.publishingServerNames))
	for name := range s.publishingServerNames {
		out = append(out, name)
	}
	return out
}

func (s *Service) lockAgentSync(agentID string) func() {
	s.agentSyncLocksMu.Lock()
	if s.agentSyncLocks == nil {
		s.agentSyncLocks = make(map[string]*refMutex)
	}
	rm, ok := s.agentSyncLocks[agentID]
	if !ok {
		rm = &refMutex{}
		s.agentSyncLocks[agentID] = rm
	}
	rm.refs++
	s.agentSyncLocksMu.Unlock()

	if !rm.mu.TryLock() {
		if hook := s.getOnAgentSyncLockContendedHook(); hook != nil {
			hook(agentID)
		}
		rm.mu.Lock()
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			rm.mu.Unlock()
			s.agentSyncLocksMu.Lock()
			rm.refs--
			if rm.refs <= 0 && s.agentSyncLocks[agentID] == rm {
				delete(s.agentSyncLocks, agentID)
			}
			s.agentSyncLocksMu.Unlock()
		})
	}
}

func (s *Service) recordDeferredAgentSyncAndCheckGen(agentID string) (uint64, bool) {
	clean := strings.TrimSpace(agentID)
	s.publishMu.Lock()
	gen := s.publishGen
	active := s.activeManualPlanID != ""
	if active && clean != "" {
		if s.pendingAgentSync == nil {
			s.pendingAgentSync = make(map[string]struct{})
		}
		s.pendingAgentSync[clean] = struct{}{}
	}
	s.publishMu.Unlock()
	return gen, active
}

func (s *Service) deferAgentSyncIfServerPublishing(serverID, agentID string) bool {
	cleanSrv := strings.TrimSpace(serverID)
	cleanAgent := strings.TrimSpace(agentID)
	s.publishMu.Lock()
	busy := s.publishingServers[cleanSrv] != ""
	if busy && cleanAgent != "" {
		if s.pendingAgentSync == nil {
			s.pendingAgentSync = make(map[string]struct{})
		}
		s.pendingAgentSync[cleanAgent] = struct{}{}
	}
	s.publishMu.Unlock()
	return busy
}

// NewService 初始化 tunnel 服务与底层 PocketBase 无关的 frpengine.Engine。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.App == nil {
		return nil, errors.New("tunnel service requires app")
	}
	if cfg.Secrets == nil {
		return nil, errors.New("tunnel service requires secrets store")
	}
	if cfg.NetMgr == nil {
		return nil, errors.New("tunnel service requires netx manager")
	}
	if cfg.Reconciler == nil {
		return nil, errors.New("tunnel service requires reconciler")
	}
	if cfg.Snapshots == nil {
		return nil, errors.New("tunnel service requires snapshot store")
	}
	if cfg.UserLookup == nil {
		return nil, errors.New("tunnel service requires UserLookup")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	dataRoot := strings.TrimSpace(cfg.DataRootDir)
	if dataRoot == "" {
		dataRoot = filepath.Dir(cfg.App.DataDir())
	}
	tunnelDataDir := filepath.Join(dataRoot, "tunnel")

	resolveTimeout := cfg.ResolveTimeout
	if resolveTimeout <= 0 {
		resolveTimeout = defaultResolveTimeout
	}
	resolveInterval := cfg.ResolveInterval
	if resolveInterval <= 0 {
		resolveInterval = defaultResolveInterval
	}

	app := cfg.App
	userLookup := cfg.UserLookup
	svc := &Service{
		app:                app,
		dataDir:            tunnelDataDir,
		netMgr:             cfg.NetMgr,
		secrets:            cfg.Secrets,
		snapshots:          cfg.Snapshots,
		reconciler:         cfg.Reconciler,
		mihomoManaged:      cfg.MihomoManaged,
		agentProvider:      cfg.AgentProvider,
		audit:              cfg.Audit,
		logger:             logger,
		actorDisplayLookup: cfg.ActorDisplayLookup,
		plans: planstore.New[*pendingTunnelPlan](planstore.Config[*pendingTunnelPlan]{
			TTL:           tunnelPlanTTL,
			MaxEntries:    tunnelPlanMaxEntries,
			MaxPerScope:   tunnelPlanMaxPerScope,
			MaxTotalBytes: tunnelPlanMaxTotalBytes,
		}),
		resolveTimeout:  resolveTimeout,
		resolveInterval: resolveInterval,
		resolveHostFn:   cfg.ResolveHostFunc,
		selectLocalIPFn: cfg.SelectLocalIPFunc,
		streamGuard: streamguard.New(streamguard.Config{
			UserLookup: userLookup,
		}),
		serverLastState:       make(map[string]frpengine.ServerState),
		serverStateChangedAt:  make(map[string]time.Time),
		lastTargetIP:          make(map[string]netip.Addr),
		publishingServers:     make(map[string]string),
		publishingServerNames: make(map[string]string),
		publishingAgentIDs:    make(map[string]string),
		publishingSecretIDs:   make(map[string]string),
	}

	eng, err := frpengine.New(frpengine.Options{
		DataDir:                     tunnelDataDir,
		Loader:                      svc.loadRuntimeBundle,
		Observer:                    svc,
		Logger:                      logger,
		ReloadDelay:                 cfg.ReloadDelay,
		StartupStableWindow:         cfg.StartupStableWindow,
		ProxyCheckInterval:          cfg.ProxyCheckInterval,
		ReconnectRefreshMinInterval: cfg.ReconnectRefreshMinInterval,
		RetryInitialDelay:           cfg.RetryInitialDelay,
		RetryMaxDelay:               cfg.RetryMaxDelay,
		RetryJitter:                 cfg.RetryJitter,
		RestartMinInterval:          cfg.RestartMinInterval,
		ConnectFailoverThreshold:    cfg.ConnectFailoverThreshold,
		Clock:                       cfg.EngineClock,
		OnBeforeReconnect: func(ctx context.Context, serverID string) {
			_ = svc.refreshSingleServerByID(ctx, serverID, nil)
		},
		OnConnectFailover: svc.handleConnectFailover,
	})
	if err != nil {
		return nil, fmt.Errorf("init frp engine: %w", err)
	}
	svc.engine = eng
	if err := cfg.Reconciler.Register(svc); err != nil {
		return nil, fmt.Errorf("register %s module in reconciler: %w", ModuleName, err)
	}
	return svc, nil
}

// DrainInboundStats 原子交换并取出自上次刷盘以来的全部非零 frpc 入站隧道增量（含兜底 unknown 桶，M7 D3/D4）。
func (s *Service) DrainInboundStats() []frpengine.InboundTunnelDelta {
	if s == nil || s.engine == nil {
		return nil
	}
	out := s.engine.DrainInboundStats()
	if fb := frpengine.DefaultFallbackInboundRegistry().SwapDeltas(); len(fb) > 0 {
		out = append(out, fb...)
	}
	return out
}

func (s *Service) Engine() *frpengine.Engine {
	return s.engine
}

// -----------------------------------------------------------------------------
// 密钥引用检查（M3a S13 / M3b §2 & Q3 #3）与密文更新通知
// -----------------------------------------------------------------------------

// FindSecretReferences 检查指定密钥 ID 是否正被任何 frp_servers、frp_proxies 或 frp_visitors
// 的期望配置或已发布（applied）配置引用，确保仍被运行中配置依赖的密钥不可删除。
// 覆盖全部 7 个凭据引用字段：
//   - frp_servers: auth_secret, tls_client_key
//   - frp_proxies: secret_key, http_password, plugin_password, plugin_tls_key
//   - frp_visitors: secret_key
func (s *Service) FindSecretReferences(_ context.Context, secretID string) ([]string, error) {
	cleanID := strings.TrimSpace(secretID)
	if cleanID == "" {
		return nil, nil
	}
	for {
		genBefore, activePlan := s.secretPublishingState(cleanID)
		if activePlan != "" {
			return []string{fmt.Sprintf("frp_publish_plan:%s.secret(%s)", activePlan, cleanID)}, nil
		}
		refs, err := s.findSecretDBReferences(cleanID)
		if err != nil {
			return nil, err
		}
		if len(refs) > 0 {
			return refs, nil
		}
		genAfter, activePlanAfter := s.secretPublishingState(cleanID)
		if activePlanAfter != "" {
			return []string{fmt.Sprintf("frp_publish_plan:%s.secret(%s)", activePlanAfter, cleanID)}, nil
		}
		if genAfter == genBefore {
			return refs, nil
		}
	}
}

func (s *Service) findSecretDBReferences(cleanID string) ([]string, error) {
	var refs []string

	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err != nil {
			return nil, err
		}
		for _, r := range recs {
			if strings.TrimSpace(r.GetString("auth_secret")) == cleanID {
				refs = append(refs, fmt.Sprintf("frp_server:%s(%s).auth_secret", r.Id, r.GetString("name")))
			}
			if strings.TrimSpace(r.GetString("tls_client_key")) == cleanID {
				refs = append(refs, fmt.Sprintf("frp_server:%s(%s).tls_client_key", r.Id, r.GetString("name")))
			}
			ap, decErr := decodeAppliedServer(r)
			if decErr != nil {
				return nil, decErr
			}
			if ap != nil {
				if ap.AuthSecret == cleanID {
					refs = append(refs, fmt.Sprintf("frp_server:%s(%s).applied.auth_secret", r.Id, ap.Name))
				}
				if ap.TLSClientKey == cleanID {
					refs = append(refs, fmt.Sprintf("frp_server:%s(%s).applied.tls_client_key", r.Id, ap.Name))
				}
			}
		}
	}

	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPProxies); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err != nil {
			return nil, err
		}
		for _, r := range recs {
			for _, field := range []string{"secret_key", "http_password", "plugin_password", "plugin_tls_key"} {
				if strings.TrimSpace(r.GetString(field)) == cleanID {
					refs = append(refs, fmt.Sprintf("frp_proxy:%s(%s).%s", r.Id, r.GetString("name"), field))
				}
			}
			ap, decErr := decodeAppliedProxy(r)
			if decErr != nil {
				return nil, decErr
			}
			if ap != nil {
				if ap.SecretKey == cleanID {
					refs = append(refs, fmt.Sprintf("frp_proxy:%s(%s).applied.secret_key", r.Id, ap.Name))
				}
				if ap.HTTPPassword == cleanID {
					refs = append(refs, fmt.Sprintf("frp_proxy:%s(%s).applied.http_password", r.Id, ap.Name))
				}
				if ap.PluginPassword == cleanID {
					refs = append(refs, fmt.Sprintf("frp_proxy:%s(%s).applied.plugin_password", r.Id, ap.Name))
				}
				if ap.PluginTLSKey == cleanID {
					refs = append(refs, fmt.Sprintf("frp_proxy:%s(%s).applied.plugin_tls_key", r.Id, ap.Name))
				}
			}
		}
	}

	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPVisitors); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err != nil {
			return nil, err
		}
		for _, r := range recs {
			if strings.TrimSpace(r.GetString("secret_key")) == cleanID {
				refs = append(refs, fmt.Sprintf("frp_visitor:%s(%s).secret_key", r.Id, r.GetString("name")))
			}
			ap, decErr := decodeAppliedVisitor(r)
			if decErr != nil {
				return nil, decErr
			}
			if ap != nil && ap.SecretKey == cleanID {
				refs = append(refs, fmt.Sprintf("frp_visitor:%s(%s).applied.secret_key", r.Id, ap.Name))
			}
		}
	}

	return refs, nil
}

// NotifySecretChanged 在密钥库轮换某条 frp 密钥后，通知已发布配置（applied）中引用该密钥的运行中 frpc 重新加载或重启。
func (s *Service) NotifySecretChanged(secretID string) {
	cleanID := strings.TrimSpace(secretID)
	if cleanID == "" {
		return
	}
	restartServers := make(map[string]struct{})
	reloadServers := make(map[string]struct{})

	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPServers); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err == nil {
			for _, r := range recs {
				ap, decErr := decodeAppliedServer(r)
				if decErr != nil {
					s.logger.Error("skip secret-change notify for server with corrupt applied JSON", "server_id", r.Id, "error", decErr)
					continue
				}
				if ap != nil && (ap.AuthSecret == cleanID || ap.TLSClientKey == cleanID) {
					restartServers[r.Id] = struct{}{}
				}
			}
		}
	}
	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPProxies); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err == nil {
			for _, r := range recs {
				ap, decErr := decodeAppliedProxy(r)
				if decErr != nil {
					s.logger.Error("skip secret-change notify for proxy with corrupt applied JSON", "proxy_id", r.Id, "error", decErr)
					continue
				}
				if ap != nil &&
					(ap.SecretKey == cleanID || ap.HTTPPassword == cleanID || ap.PluginPassword == cleanID || ap.PluginTLSKey == cleanID) {
					reloadServers[r.GetString("server")] = struct{}{}
				}
			}
		}
	}
	if col, err := s.app.FindCollectionByNameOrId(collections.CollectionFRPVisitors); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).All(&recs); err == nil {
			for _, r := range recs {
				ap, decErr := decodeAppliedVisitor(r)
				if decErr != nil {
					s.logger.Error("skip secret-change notify for visitor with corrupt applied JSON", "visitor_id", r.Id, "error", decErr)
					continue
				}
				if ap != nil && ap.SecretKey == cleanID {
					reloadServers[r.GetString("server")] = struct{}{}
				}
			}
		}
	}

	for srvID := range restartServers {
		if s.engine.IsRunning(srvID) {
			s.engine.RequestRestart(srvID)
		} else if s.engine.IsSupervised(srvID) {
			s.engine.WakeSupervisor(srvID)
		}
	}
	for srvID := range reloadServers {
		if _, already := restartServers[srvID]; already {
			continue
		}
		if s.engine.IsRunning(srvID) {
			s.engine.RequestReload(srvID)
		} else if s.engine.IsSupervised(srvID) {
			s.engine.WakeSupervisor(srvID)
		}
	}
}

// -----------------------------------------------------------------------------
// 校验与辅助函数（Q1、Q3）
// -----------------------------------------------------------------------------

func (s *Service) validateFRPSecretRef(ctx context.Context, field, secretID string) (string, error) {
	id := strings.TrimSpace(secretID)
	if id == "" {
		return "", nil
	}
	meta, err := s.secrets.Get(ctx, id)
	if err != nil {
		return "", fmt.Errorf("%w: %s references invalid secret %q", ErrInvalidInput, field, id)
	}
	if !secret.IsKindAllowedForModule(SecretCallerModule, meta.Kind) {
		return "", secret.ScopeMismatchError(SecretCallerModule, id, meta.Kind)
	}
	return id, nil
}

func (s *Service) resolveFRPSecret(ctx context.Context, secretID string) (string, error) {
	return s.secrets.Resolve(secret.WithCaller(ctx, SecretCallerModule), strings.TrimSpace(secretID))
}

func (s *Service) cleanupUnreferencedSecrets(ctx context.Context, actor, ip string, ids []string) {
	for _, id := range dedupeNonEmpty(ids) {
		if err := s.secrets.Delete(ctx, actor, ip, id); err != nil {
			var inUse *secret.InUseError
			if errors.As(err, &inUse) || errors.Is(err, secret.ErrNotFound) {
				continue
			}
			s.logger.Warn("cascade delete unreferenced frp secret failed", "secret_id", id, "error", err)
		}
	}
}

func checkNoPlaintextSecretsInJSON(fieldName string, v any) error {
	if v == nil {
		return nil
	}
	if hit, found := frpengine.FindPlaintextSecretField(v); found {
		return fmt.Errorf("%w: %s.%s", ErrPlaintextSecret, fieldName, hit)
	}
	return nil
}

func checkNoPrivateKeyInPublicPEM(fieldName, pemText string) error {
	if strings.TrimSpace(pemText) == "" {
		return nil
	}
	if frpengine.ContainsPrivateKeyPEM(pemText) {
		return fmt.Errorf("%w: %s must contain only public certificate PEM, not a private key", ErrPlaintextSecret, fieldName)
	}
	if err := frpengine.ValidatePublicCertificatePEM(pemText); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrInvalidInput, fieldName, err)
	}
	return nil
}

func decodeTransportSpec(r *core.Record) frpengine.TransportSpec {
	var tr frpengine.TransportSpec
	_ = r.UnmarshalJSONField("transport", &tr)
	if tr.Protocol == "" {
		tr.Protocol = "tcp"
	}
	return tr
}

func decodeLogSpec(r *core.Record) frpengine.LogSpec {
	var lg frpengine.LogSpec
	_ = r.UnmarshalJSONField("log_config", &lg)
	if lg.Level == "" {
		lg.Level = "info"
	}
	if lg.MaxDays <= 0 {
		lg.MaxDays = 3
	}
	return lg
}

func decodeJSONMap(r *core.Record, field string) map[string]any {
	var out map[string]any
	_ = r.UnmarshalJSONField(field, &out)
	if out == nil {
		return map[string]any{}
	}
	return out
}

func decodeStringMap(r *core.Record, field string) map[string]string {
	var out map[string]string
	_ = r.UnmarshalJSONField(field, &out)
	if out == nil {
		return map[string]string{}
	}
	return out
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func addrsToStrings(addrs []netip.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, ip := range addrs {
		out = append(out, ip.Unmap().String())
	}
	return out
}

func parseNonFakeIPs(raw []string) []netip.Addr {
	out := make([]netip.Addr, 0, len(raw))
	for _, s := range raw {
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if !netx.IsFakeIP(ip) {
			out = append(out, ip)
		}
	}
	return out
}

func proxySecretIDs(p *core.Record) []string {
	return dedupeNonEmpty([]string{
		p.GetString("secret_key"),
		p.GetString("http_password"),
		p.GetString("plugin_password"),
		p.GetString("plugin_tls_key"),
	})
}

func collectServerSecretIDs(srv *core.Record, proxies, visitors []*core.Record) ([]string, error) {
	ids := []string{
		srv.GetString("auth_secret"),
		srv.GetString("tls_client_key"),
	}
	apSrv, err := decodeAppliedServer(srv)
	if err != nil {
		return nil, err
	}
	if apSrv != nil {
		ids = append(ids, apSrv.AuthSecret, apSrv.TLSClientKey)
	}
	for _, p := range proxies {
		ids = append(ids, proxySecretIDs(p)...)
		ap, err := decodeAppliedProxy(p)
		if err != nil {
			return nil, err
		}
		if ap != nil {
			ids = append(ids, ap.SecretKey, ap.HTTPPassword, ap.PluginPassword, ap.PluginTLSKey)
		}
	}
	for _, v := range visitors {
		ids = append(ids, v.GetString("secret_key"))
		av, err := decodeAppliedVisitor(v)
		if err != nil {
			return nil, err
		}
		if av != nil {
			ids = append(ids, av.SecretKey)
		}
	}
	return dedupeNonEmpty(ids), nil
}

func dedupeNonEmpty(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func toStringSet(in []string) map[string]struct{} {
	out := make(map[string]struct{}, len(in))
	for _, s := range in {
		out[s] = struct{}{}
	}
	return out
}

func stringMapToAny(m map[string]string) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func anyMapToStringMap(m map[string]any) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

func toStringSlice(v any) []string {
	switch x := v.(type) {
	case []string:
		return append([]string(nil), x...)
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	default:
		return nil
	}
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func placeholderIfSet(secretID string) string {
	if strings.TrimSpace(secretID) != "" {
		return "placeholder"
	}
	return ""
}

const maxTruncatedErrRunes = 1800

// truncateErr 先做凭据脱敏，再清理不可见控制字符（将换行与制表折叠为单空格，丢弃 NUL/ESC/BEL 等控制符）并按 UTF-8 rune 截断，
// 避免远端错误文本泄露凭据、注入控制序列或在多字节字符中间截断破坏 UTF-8。
func truncateErr(s string) string {
	s = strings.TrimSpace(redact.TextWithKey(nil, s))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxTruncatedErrRunes))
	runes := 0
	lastSpace := false
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			if runes > 0 && !lastSpace {
				if runes >= maxTruncatedErrRunes {
					break
				}
				b.WriteByte(' ')
				runes++
				lastSpace = true
			}
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		if runes >= maxTruncatedErrRunes {
			break
		}
		b.WriteRune(r)
		runes++
		lastSpace = r == ' '
	}
	return strings.TrimSpace(b.String())
}

func mapSaveError(err error, uniqueMsg string) error {
	if err == nil {
		return nil
	}
	var ve *ValidationError
	if errors.As(err, &ve) {
		return err
	}
	var oce *OwnerConflictError
	if errors.As(err, &oce) {
		return err
	}
	if errors.Is(err, ErrConflict) || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrUnsupportedAtRuntime) {
		return err
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "unique") {
		return fmt.Errorf("%w: %s", ErrConflict, uniqueMsg)
	}
	return err
}
