package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/mihomo"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	v1 "github.com/fatedier/frp/pkg/config/v1"
)

const (
	defaultResolveTimeout  = 5 * time.Second
	defaultResolveInterval = 10 * time.Minute
	logTicketTTL           = 30 * time.Second
)

// SecretStore 定义 tunnel 模块依赖的最小密钥库接口（遵循 design §9 模块边界）。
type SecretStore interface {
	Create(ctx context.Context, actor, ip string, in secret.CreateInput) (*secret.Metadata, error)
	Get(ctx context.Context, id string) (*secret.Metadata, error)
	Resolve(ctx context.Context, id string) (string, error)
	Delete(ctx context.Context, actor, ip, id string) error
}

// ManagedSyncer 定义 tunnel 模块同步 mihomo TUN 排除条目所需的最小托管接口（不直接读写 mihomo_managed_entries）。
type ManagedSyncer interface {
	OwnerSync(ctx context.Context, actor, owner string, entries []managed.OwnerEntrySpec) (*managed.OwnerSyncResult, error)
	OwnerSyncInstance(ctx context.Context, actor, instanceID, owner string, entries []managed.OwnerEntrySpec) (*managed.OwnerSyncInstanceResult, error)
	ListOwnersByPrefix(ctx context.Context, prefix string) ([]string, error)
}

// AgentProvider 定义 tunnel 模块按 agent ID 读取派生 frps 连接配置与关联锁的最小接口（design §9，禁止直接查询 agents 表）。
type AgentProvider interface {
	ResolveLinkedServerConfig(ctx context.Context, agentID string) (*AgentLinkedServerSpec, error)
	LockAgentLink(agentID string) func()
}

// ServiceConfig 配置 tunnel 业务服务。
type ServiceConfig struct {
	App                         core.App
	DataRootDir                 string
	NetMgr                      *netx.Manager
	Secrets                     SecretStore
	MihomoManaged               ManagedSyncer
	AgentProvider               AgentProvider
	Reconciler                  *reconcile.Executor // 可选：提供时将 tunnel 注册为 reconcile.Module（M3d D2，仅处理 owned 对象）
	Audit                       audit.Recorder
	Logger                      *slog.Logger
	ResolveTimeout              time.Duration
	ResolveInterval             time.Duration
	StartupStableWindow         time.Duration
	ProxyCheckInterval          time.Duration
	ReloadDelay                 time.Duration
	ReconnectRefreshMinInterval time.Duration
	// ResolveHostFunc 可选覆盖主机名解析逻辑（主要用于单元测试）。
	ResolveHostFunc func(ctx context.Context, host string) ([]netip.Addr, error)
	// SelectLocalIPFunc 可选覆盖物理出口源 IP 选择逻辑（主要用于单元测试）。
	SelectLocalIPFunc func(target netip.Addr) (netip.Addr, error)
}

type logTicketEntry struct {
	userID    string
	expiresAt time.Time
}

// Service 管理 frp_servers / frp_proxies / frp_visitors CRUD、netx 出站绑定与解析、
// frpengine 运行期调度、TUN 排除自动同步、podux 导入导出与日志 SSE 流。
type Service struct {
	app             core.App
	dataDir         string
	netMgr          *netx.Manager
	secrets         SecretStore
	mihomoManaged   ManagedSyncer
	agentProviderMu sync.RWMutex
	agentProvider   AgentProvider
	audit           audit.Recorder
	logger          *slog.Logger
	engine          *frpengine.Engine
	resolveTimeout  time.Duration
	resolveInterval time.Duration
	resolveHostFn   func(ctx context.Context, host string) ([]netip.Addr, error)
	selectLocalIPFn func(target netip.Addr) (netip.Addr, error)

	// serverLocks 按 server ID 串行化 UpdateServer、DeleteServer 与解析结果写回/TUN 同步（review-1 B2/B3）。
	// 网络 DNS 解析始终在锁外执行，避免慢解析阻塞其他操作；采用引用计数在无人持有/等待时自动释放（M3b review-2 §2 #2）。
	serverLocksMu sync.Mutex
	serverLocks   map[string]*refMutex

	schedMu     sync.Mutex
	schedCancel context.CancelFunc
	schedDone   chan struct{}

	ticketsMu sync.Mutex
	tickets   map[string]logTicketEntry

	serverRefCheckersMu sync.RWMutex
	serverRefCheckers   []func(ctx context.Context, serverID string) ([]string, error)

	// serverStateChangedAt 记录每个 FrpServer 最近一次 frpc 状态迁移时间（供 M6a D10 只读关联）。
	serverStateMu        sync.RWMutex
	serverLastState      map[string]frpengine.ServerState
	serverStateChangedAt map[string]time.Time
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

	svc := &Service{
		app:                  cfg.App,
		dataDir:              tunnelDataDir,
		netMgr:               cfg.NetMgr,
		secrets:              cfg.Secrets,
		mihomoManaged:        cfg.MihomoManaged,
		agentProvider:        cfg.AgentProvider,
		audit:                cfg.Audit,
		logger:               logger,
		resolveTimeout:       resolveTimeout,
		resolveInterval:      resolveInterval,
		resolveHostFn:        cfg.ResolveHostFunc,
		selectLocalIPFn:      cfg.SelectLocalIPFunc,
		tickets:              make(map[string]logTicketEntry),
		serverLastState:      make(map[string]frpengine.ServerState),
		serverStateChangedAt: make(map[string]time.Time),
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
		OnBeforeReconnect: func(ctx context.Context, serverID string) {
			_ = svc.refreshSingleServerByID(ctx, serverID, nil)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("init frp engine: %w", err)
	}
	svc.engine = eng
	if cfg.Reconciler != nil {
		if err := cfg.Reconciler.Register(svc); err != nil {
			return nil, fmt.Errorf("register %s module in reconciler: %w", ModuleName, err)
		}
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

// SetAgentProvider 在服务装配完成后注入 agent 模块的只读配置提供方（design §9）。
func (s *Service) SetAgentProvider(p AgentProvider) {
	s.agentProviderMu.Lock()
	s.agentProvider = p
	s.agentProviderMu.Unlock()
}

func (s *Service) getAgentProvider() AgentProvider {
	s.agentProviderMu.RLock()
	defer s.agentProviderMu.RUnlock()
	return s.agentProvider
}

// applyAgentDerivedInput 在 frp_server 关联 VPS agent 时，从 agent 模块派生只读连接字段（M3c §5.1、Q1 #3）。
func (s *Service) applyAgentDerivedInput(ctx context.Context, in ServerInput) (ServerInput, error) {
	agentID := strings.TrimSpace(in.AgentID)
	if agentID == "" {
		in.AgentID = ""
		return in, nil
	}
	prov := s.getAgentProvider()
	if prov == nil {
		return in, fmt.Errorf("%w: agent module is unavailable", ErrInvalidInput)
	}
	spec, err := prov.ResolveLinkedServerConfig(ctx, agentID)
	if err != nil {
		return in, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	in.AgentID = spec.AgentID
	in.ServerAddr = spec.ServerAddr
	in.ServerPort = spec.ServerPort
	in.AuthMethod = "token"
	in.AuthSecret = spec.AuthSecretID
	in.TLSTrustedCA = spec.FRPSCACertPEM
	in.TLSInsecureSkipVerify = false
	tlsOn := true
	in.Transport.TLS.Enable = &tlsOn
	in.Transport.TLS.ServerName = spec.FRPSServerName
	return in, nil
}

// CheckAgentReferences 列出所有关联了指定 agentID 的 frp_servers，供 agent 删除前强制检查（Q4 #1：返回 409）。
func (s *Service) CheckAgentReferences(_ context.Context, agentID string) ([]string, error) {
	cleanID := strings.TrimSpace(agentID)
	if cleanID == "" {
		return nil, nil
	}
	recs, err := s.app.FindAllRecords(migrations.CollectionFRPServers, dbx.HashExp{"agent": cleanID})
	if err != nil {
		return nil, err
	}
	refs := make([]string, 0, len(recs))
	for _, r := range recs {
		refs = append(refs, fmt.Sprintf("frp_server:%s (%s)", r.GetString("name"), r.Id))
	}
	return refs, nil
}

// ListServerStatuses 只读返回所有 FrpServer 的当前状态、脱敏后的 last_error 与最近一次状态变化时间（M6a D10 / §6）。
// 该方法不建立任何网络连接，也不触发 frpc 启动或重载。
func (s *Service) ListServerStatuses(_ context.Context) ([]ServerStatusSummary, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPServers)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", migrations.CollectionFRPServers, err)
	}
	var srvs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("name ASC", "id ASC").All(&srvs); err != nil {
		return nil, fmt.Errorf("list frp servers: %w", err)
	}

	s.serverStateMu.RLock()
	changedAtSnapshot := make(map[string]time.Time, len(s.serverStateChangedAt))
	for id, ts := range s.serverStateChangedAt {
		changedAtSnapshot[id] = ts
	}
	s.serverStateMu.RUnlock()

	out := make([]ServerStatusSummary, 0, len(srvs))
	for _, srv := range srvs {
		state := strings.TrimSpace(srv.GetString("status"))
		if state == "" {
			state = string(frpengine.ServerStateStopped)
		}
		lastErr := strings.TrimSpace(srv.GetString("last_error"))
		if lastErr != "" {
			lastErr = redact.SanitizeDisplayString(redact.StringURLs(lastErr), 256)
		}
		changedAt := ""
		if ts, ok := changedAtSnapshot[srv.Id]; ok && !ts.IsZero() {
			changedAt = ts.UTC().Format(time.RFC3339)
		} else if upd := srv.GetDateTime("updated").Time(); !upd.IsZero() {
			changedAt = upd.UTC().Format(time.RFC3339)
		}
		out = append(out, ServerStatusSummary{
			ID:                srv.Id,
			Name:              srv.GetString("name"),
			Enabled:           srv.GetBool("enabled"),
			State:             state,
			LastError:         lastErr,
			LastStateChangeAt: changedAt,
		})
	}
	return out, nil
}

// ListAgentTCPProxyTargets 列出所有关联 VPS agent 的启用 frp_server 上已启用的 TCP 代理端口，供 netdiag 执行 frps_port 探测（§4.2）。
func (s *Service) ListAgentTCPProxyTargets(_ context.Context) ([]AgentTCPProxyTarget, error) {
	srvs, err := s.app.FindAllRecords(migrations.CollectionFRPServers)
	if err != nil {
		return nil, err
	}
	var out []AgentTCPProxyTarget
	for _, srv := range srvs {
		agentID := strings.TrimSpace(srv.GetString("agent"))
		if agentID == "" || !srv.GetBool("enabled") {
			continue
		}
		proxies, pErr := s.listProxyRecords(srv.Id)
		if pErr != nil {
			continue
		}
		for _, p := range proxies {
			if !p.GetBool("enabled") || strings.ToLower(strings.TrimSpace(p.GetString("proxy_type"))) != "tcp" {
				continue
			}
			rport := p.GetInt("remote_port")
			if rport < 1 || rport > 65535 {
				continue
			}
			out = append(out, AgentTCPProxyTarget{
				AgentID:    agentID,
				ServerID:   srv.Id,
				ServerName: srv.GetString("name"),
				ProxyID:    p.Id,
				ProxyName:  p.GetString("name"),
				RemotePort: rport,
			})
		}
	}
	return out, nil
}

// OnAgentFRPSConfigApplied 在 agent 的 frps 配置 Apply/Revert 成功或 frps CA 变化后，
// 自动同步所有关联 frp_servers 的派生字段并热重载运行中的 frpc（§5.2、Q1 #4）。
func (s *Service) OnAgentFRPSConfigApplied(ctx context.Context, agentID string) {
	cleanID := strings.TrimSpace(agentID)
	if cleanID == "" {
		return
	}
	prov := s.getAgentProvider()
	if prov == nil {
		return
	}
	spec, err := prov.ResolveLinkedServerConfig(ctx, cleanID)
	if err != nil {
		s.logger.Warn("resolve linked agent frps config failed during hot-sync", "agent_id", cleanID, "error", err)
		return
	}
	srvs, err := s.app.FindAllRecords(migrations.CollectionFRPServers, dbx.HashExp{"agent": cleanID})
	if err != nil {
		return
	}
	for _, srv := range srvs {
		unlock := s.lockServer(srv.Id)
		fresh, fErr := s.findServerRecord(srv.Id)
		if fErr != nil {
			unlock()
			continue
		}
		prevAddr := strings.TrimSpace(fresh.GetString("server_addr"))
		prevIPs := decodeStringSlice(fresh, "resolved_ips")
		tr := decodeTransportSpec(fresh)
		tlsOn := true
		tr.TLS.Enable = &tlsOn
		tr.TLS.ServerName = spec.FRPSServerName

		addrChanged := !strings.EqualFold(prevAddr, spec.ServerAddr)
		cols := map[string]any{
			"server_addr":              spec.ServerAddr,
			"server_port":              spec.ServerPort,
			"auth_method":              "token",
			"auth_secret":              spec.AuthSecretID,
			"tls_trusted_ca":           spec.FRPSCACertPEM,
			"tls_insecure_skip_verify": false,
			"transport":                mustJSON(tr),
		}
		if addrChanged {
			cols["resolved_ips"] = "[]"
			cols["resolved_at"] = ""
		}
		if uErr := updateServerColsTx(s.app, fresh.Id, cols); uErr != nil {
			s.logger.Warn("sync linked frp_server from agent failed", "server_id", fresh.Id, "agent_id", cleanID, "error", uErr)
			unlock()
			continue
		}
		enabled := fresh.GetBool("enabled")
		unlock()

		if enabled && addrChanged {
			_ = s.refreshSingleServerByID(ctx, fresh.Id, prevIPs)
		}
		if enabled && s.engine.IsRunning(fresh.Id) {
			// RequestReload 重新加载配置并通过 CommonConfigHash 自动重启至新端口/token/CA。
			s.engine.RequestReload(fresh.Id)
		} else if enabled && fresh.GetBool("auto_start") && fresh.GetString("status") == string(frpengine.ServerStateError) {
			go func(id string) {
				_ = s.engine.Start(id)
			}(fresh.Id)
		}
	}
}

// Engine 返回底层 PocketBase 无关的 frpengine 实例（仅供测试与只读观测）。
func (s *Service) Engine() *frpengine.Engine {
	return s.engine
}

// -----------------------------------------------------------------------------
// 生命周期管理（M3b §4 #7、§3 #4）
// -----------------------------------------------------------------------------

// updateServerColsTx 仅更新 frp_servers 指定的列（用于运行时列或配置列分别更新，互不覆写，M3b review-2 §2 #1）。
func updateServerColsTx(dbApp core.App, serverID string, cols map[string]any) error {
	if strings.TrimSpace(serverID) == "" || len(cols) == 0 {
		return nil
	}
	sets := make([]string, 0, len(cols)+1)
	params := dbx.Params{
		"id":  serverID,
		"upd": time.Now().UTC().Format("2006-01-02 15:04:05.000Z"),
	}
	for k, v := range cols {
		sets = append(sets, fmt.Sprintf("[[%s]] = {:%s}", k, k))
		params[k] = v
	}
	sets = append(sets, "[[updated]] = {:upd}")
	q := fmt.Sprintf("UPDATE {{%s}} SET %s WHERE [[id]] = {:id}", migrations.CollectionFRPServers, strings.Join(sets, ", "))
	_, err := dbApp.DB().NewQuery(q).Bind(params).Execute()
	return err
}

func (s *Service) updateServerRuntimeCols(serverID string, cols map[string]any) error {
	return updateServerColsTx(s.app, serverID, cols)
}

// updateProxyColsTx 仅更新 frp_proxies 指定的列（用于运行时列或配置列分别更新，互不覆写）。
func updateProxyColsTx(dbApp core.App, proxyID string, cols map[string]any) error {
	if strings.TrimSpace(proxyID) == "" || len(cols) == 0 {
		return nil
	}
	sets := make([]string, 0, len(cols)+1)
	params := dbx.Params{
		"id":  proxyID,
		"upd": time.Now().UTC().Format("2006-01-02 15:04:05.000Z"),
	}
	for k, v := range cols {
		sets = append(sets, fmt.Sprintf("[[%s]] = {:%s}", k, k))
		params[k] = v
	}
	sets = append(sets, "[[updated]] = {:upd}")
	q := fmt.Sprintf("UPDATE {{%s}} SET %s WHERE [[id]] = {:id}", migrations.CollectionFRPProxies, strings.Join(sets, ", "))
	_, err := dbApp.DB().NewQuery(q).Bind(params).Execute()
	return err
}

// updateProxyRuntimeCols 仅更新 frp_proxies 的运行时列（boot_status / last_error），绝不覆盖配置列（review-1 B2）。
func (s *Service) updateProxyRuntimeCols(proxyID string, cols map[string]any) error {
	return updateProxyColsTx(s.app, proxyID, cols)
}

// ResetRuntimeStatus 在进程启动时将所有 server 状态重置为 stopped、所有代理状态重置为 offline。
func (s *Service) ResetRuntimeStatus() error {
	upd := time.Now().UTC().Format("2006-01-02 15:04:05.000Z")
	_, _ = s.app.DB().NewQuery(
		fmt.Sprintf("UPDATE {{%s}} SET [[status]] = {:st}, [[bound_local_ip]] = '', [[updated]] = {:upd} WHERE [[status]] != {:st} OR [[bound_local_ip]] != ''", migrations.CollectionFRPServers),
	).Bind(dbx.Params{"st": string(frpengine.ServerStateStopped), "upd": upd}).Execute()
	_, _ = s.app.DB().NewQuery(
		fmt.Sprintf("UPDATE {{%s}} SET [[boot_status]] = 'offline', [[updated]] = {:upd} WHERE [[boot_status]] != 'offline'", migrations.CollectionFRPProxies),
	).Bind(dbx.Params{"upd": upd}).Execute()
	return nil
}

// Start 重置运行状态、兜底清理孤儿 TUN 排除条目、启动 10 分钟定时重新解析循环，并异步自动启动所有 auto_start=true 的已启用服务器。
func (s *Service) Start(ctx context.Context) {
	if err := s.ResetRuntimeStatus(); err != nil {
		s.logger.Warn("reset tunnel runtime status failed", "error", err)
	}
	s.reconcileOrphanTUNExcludeOwners(ctx)

	s.schedMu.Lock()
	if s.schedCancel != nil {
		s.schedMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.schedCancel = cancel
	s.schedDone = done
	s.schedMu.Unlock()

	go func() {
		defer close(done)
		s.autoStartServers(runCtx)

		ticker := time.NewTicker(s.resolveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				s.RefreshAllServers(runCtx)
			}
		}
	}()
}

// Stop 停止后台定时解析并优雅关闭所有运行中的 frpc 实例（最长等待 10s），同时等待在途的
// frpengine observer 回调结束（上限 5s）。返回之后，不会再有任何 observer 回调访问 app（M4c R1）。
func (s *Service) Stop() {
	s.schedMu.Lock()
	cancel := s.schedCancel
	done := s.schedDone
	s.schedCancel = nil
	s.schedDone = nil
	s.schedMu.Unlock()

	if cancel != nil {
		cancel()
	}
	s.engine.StopAll()
	if done != nil {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}
}

func (s *Service) autoStartServers(ctx context.Context) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPServers)
	if err != nil {
		return
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"enabled": true, "auto_start": true}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		s.logger.Warn("query auto_start frp servers failed", "error", err)
		return
	}
	for _, r := range recs {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if err := s.engine.Start(r.Id); err != nil {
			s.logger.Warn("auto-start frp server failed",
				"server_id", r.Id,
				"name", r.GetString("name"),
				"error", err,
			)
		}
	}
}

// -----------------------------------------------------------------------------
// frpengine.Observer 实现（写回 DB 状态、写审计与日志）
// -----------------------------------------------------------------------------

// OnServerState 在 frpc 状态迁移时仅写回运行时列（不覆写用户并发编辑的配置列，review-1 B2）。
func (s *Service) OnServerState(serverID string, state frpengine.ServerState, boundLocalIP string, lastErr string) {
	s.serverStateMu.Lock()
	if s.serverLastState == nil {
		s.serverLastState = make(map[string]frpengine.ServerState)
	}
	if s.serverStateChangedAt == nil {
		s.serverStateChangedAt = make(map[string]time.Time)
	}
	if prev, ok := s.serverLastState[serverID]; !ok || prev != state {
		s.serverLastState[serverID] = state
		s.serverStateChangedAt[serverID] = time.Now().UTC()
	}
	s.serverStateMu.Unlock()

	cols := map[string]any{
		"status":         string(state),
		"bound_local_ip": strings.TrimSpace(boundLocalIP),
	}
	if lastErr != "" || state == frpengine.ServerStateRunning || state == frpengine.ServerStateStarting {
		cols["last_error"] = truncateErr(lastErr)
	}
	if err := s.updateServerRuntimeCols(serverID, cols); err != nil {
		s.logger.Warn("persist frp server state failed", "server_id", serverID, "state", state, "error", err)
	}
}

// OnProxiesObserved 在代理在线/离线/错误状态变化时仅写回运行时列并写入审计日志（M3b §4 #5、review-1 B2）。
func (s *Service) OnProxiesObserved(serverID string, states []frpengine.ProxyRuntimeState) {
	for _, st := range states {
		if st.ID == "" {
			continue
		}
		rec, err := s.app.FindRecordById(migrations.CollectionFRPProxies, st.ID)
		if err != nil {
			continue
		}
		nextStatus := "offline"
		if st.Online {
			nextStatus = "online"
		} else if st.LastError != "" || strings.Contains(strings.ToLower(st.Phase), "err") {
			nextStatus = "error"
		}
		prevStatus := rec.GetString("boot_status")
		prevErr := rec.GetString("last_error")
		nextErr := truncateErr(st.LastError)
		if prevStatus == nextStatus && prevErr == nextErr {
			continue
		}
		if err := s.updateProxyRuntimeCols(st.ID, map[string]any{
			"boot_status": nextStatus,
			"last_error":  nextErr,
		}); err != nil {
			s.logger.Warn("persist frp proxy state failed", "proxy_id", st.ID, "error", err)
			continue
		}
		if prevStatus != nextStatus {
			s.logger.Info("frp proxy status changed",
				"server_id", serverID,
				"proxy_id", st.ID,
				"name", rec.GetString("name"),
				"from", prevStatus,
				"to", nextStatus,
			)
			s.recordAudit(context.Background(), audit.Event{
				Actor:  SystemActorTunnel,
				Action: "tunnel.proxy.status_change",
				Target: st.ID,
				Result: audit.ResultOK,
				Detail: map[string]any{
					"server_id": serverID,
					"name":      rec.GetString("name"),
					"from":      prevStatus,
					"to":        nextStatus,
					"phase":     st.Phase,
				},
			})
		}
	}
}

// OnUnexpectedExit 记录 frpc 意外退出日志与审计（M3b §4 #5）。
func (s *Service) OnUnexpectedExit(serverID string, exitErr error) {
	errMsg := ""
	if exitErr != nil {
		errMsg = truncateErr(exitErr.Error())
	}
	s.logger.Warn("frpc exited unexpectedly", "server_id", serverID, "error", errMsg)
	s.recordAudit(context.Background(), audit.Event{
		Actor:  SystemActorTunnel,
		Action: "tunnel.server.unexpected_exit",
		Target: serverID,
		Result: audit.ResultError,
		Detail: map[string]any{
			"error": errMsg,
		},
	})
}

// OnStopped 在 frpc 正常停止后记录回调。
func (s *Service) OnStopped(serverID string) {
	s.logger.Info("frpc stopped", "server_id", serverID)
}

// -----------------------------------------------------------------------------
// DNS 解析（经由 netx.Resolver）与物理出口源 IP 绑定（M3b §3、Q4）
// -----------------------------------------------------------------------------

func (s *Service) resolveServerAddr(ctx context.Context, host string) ([]netip.Addr, error) {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: server_addr is required", ErrInvalidInput)
	}
	rctx, cancel := context.WithTimeout(ctx, s.resolveTimeout)
	defer cancel()

	var ips []netip.Addr
	var err error
	if s.resolveHostFn != nil {
		ips, err = s.resolveHostFn(rctx, trimmed)
	} else {
		ips, err = s.netMgr.ResolveHost(rctx, trimmed, netx.FamilyAny, s.resolveTimeout)
	}
	if err != nil {
		if errors.Is(err, netx.ErrDNSFakeIPHijack) {
			return nil, fmt.Errorf("%w: %v", ErrFakeIPRejected, err)
		}
		return nil, err
	}

	seen := make(map[netip.Addr]struct{}, len(ips))
	out := make([]netip.Addr, 0, len(ips))
	for _, raw := range ips {
		ip := raw.Unmap()
		if !ip.IsValid() {
			continue
		}
		if netx.IsFakeIP(ip) {
			return nil, fmt.Errorf("%w: %s resolved to %s", ErrFakeIPRejected, trimmed, ip)
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid IP addresses resolved for %q", trimmed)
	}
	return out, nil
}

func (s *Service) selectSourceIPForTarget(target netip.Addr) (netip.Addr, error) {
	target = target.Unmap()
	if s.selectLocalIPFn != nil {
		src, err := s.selectLocalIPFn(target)
		if err != nil {
			return netip.Addr{}, err
		}
		src = src.Unmap()
		if !src.IsValid() || src.Is4() != target.Is4() {
			return netip.Addr{}, fmt.Errorf("selected source IP %v does not match target %s family", src, target)
		}
		return src, nil
	}

	if target.IsLoopback() {
		if target.Is4() {
			return netip.MustParseAddr("127.0.0.1"), nil
		}
		return netip.MustParseAddr("::1"), nil
	}

	egress, err := s.netMgr.PhysicalEgress()
	if err != nil {
		return netip.Addr{}, fmt.Errorf("select physical egress for %s: %w", target, err)
	}
	if target.Is4() {
		if egress.IPv4.IsValid() {
			return egress.IPv4.Unmap(), nil
		}
		return netip.Addr{}, fmt.Errorf("no physical IPv4 egress address available for %s", target)
	}
	if egress.IPv6.IsValid() {
		return egress.IPv6.Unmap(), nil
	}
	return netip.Addr{}, fmt.Errorf("no physical IPv6 egress address available for %s", target)
}

func (s *Service) chooseTargetAndSourceIP(ips []netip.Addr) (netip.Addr, netip.Addr, error) {
	var lastErr error
	for _, raw := range ips {
		ip := raw.Unmap()
		if netx.IsFakeIP(ip) {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("%w: %s", ErrFakeIPRejected, ip)
		}
		src, err := s.selectSourceIPForTarget(ip)
		if err == nil {
			return ip, src, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return netip.Addr{}, netip.Addr{}, lastErr
	}
	return netip.Addr{}, netip.Addr{}, errors.New("no resolved IP matched an available egress address family")
}

// RefreshAllServers 对所有已启用服务器执行一次定时重新解析（§3 #4、Q4 #2、review-1 B2/B3/M4）：
//   - 解析成功后始终幂等同步 TUN 排除，地址变化时重启运行中的 frpc；
//   - 结束时兜底清理所有不属于现存且启用服务器的孤儿 frp_server:* 托管条目（B3）。
func (s *Service) RefreshAllServers(ctx context.Context) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPServers)
	if err != nil {
		return
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"enabled": true}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		s.logger.Warn("list enabled frp servers for re-resolve failed", "error", err)
		return
	}

	for _, rec := range recs {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = s.refreshSingleServerByID(ctx, rec.Id, nil)
	}
	if ctx.Err() == nil {
		s.reconcileOrphanTUNExcludeOwners(ctx)
	}
}

// ResolveServer 手动触发单台服务器的重新解析与 TUN 排除同步。
func (s *Service) ResolveServer(ctx context.Context, actor, ip, serverID string) (*ServerDTO, error) {
	if _, err := s.findServerRecord(serverID); err != nil {
		return nil, err
	}
	resolveErr := s.refreshSingleServerByID(ctx, serverID, nil)
	reloaded, err := s.findServerRecord(serverID)
	if err != nil {
		return nil, err
	}
	res := audit.ResultOK
	detail := map[string]any{
		"name":         reloaded.GetString("name"),
		"server_addr":  reloaded.GetString("server_addr"),
		"resolved_ips": decodeStringSlice(reloaded, "resolved_ips"),
	}
	if resolveErr != nil {
		res = audit.ResultError
		detail["error"] = resolveErr.Error()
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.resolve",
		Target: reloaded.Id,
		Result: res,
		Detail: detail,
		IP:     ip,
	})
	dto := s.recordToServerDTO(reloaded)
	if resolveErr != nil {
		return &dto, resolveErr
	}
	return &dto, nil
}

// refreshSingleServerByID 在锁外执行网络解析，并在 per-server 锁内重读最新记录：
//   - 若解析期间记录已被删除、禁用或修改了 server_addr，直接丢弃本次结果（B2/B3）；
//   - 若 ctx 已取消（如服务关停），不写入误导性的 context canceled 到 last_error（S2）；
//   - 仅更新运行时列（resolved_ips/resolved_at/last_error），不覆盖用户并发修改的配置列（B2）；
//   - 每次解析成功都幂等同步 TUN 排除并支持共享 IP 接管（M4/M5）。
func (s *Service) refreshSingleServerByID(ctx context.Context, serverID string, prevIPsOverride []string) error {
	unlock := s.lockServer(serverID)
	snap, err := s.findServerRecord(serverID)
	if err != nil || !snap.GetBool("enabled") {
		unlock()
		return nil
	}
	addr := strings.TrimSpace(snap.GetString("server_addr"))
	snapOldIPs := decodeStringSlice(snap, "resolved_ips")
	unlock()

	ips, resErr := s.resolveServerAddr(ctx, addr)
	if ctx.Err() != nil {
		// S2：服务关停/上下文取消期间不写库，避免将 context canceled 写入 last_error。
		return ctx.Err()
	}

	unlock = s.lockServer(serverID)
	fresh, err := s.app.FindRecordById(migrations.CollectionFRPServers, serverID)
	if err != nil || !fresh.GetBool("enabled") || !strings.EqualFold(strings.TrimSpace(fresh.GetString("server_addr")), addr) {
		// B2/B3：解析期间记录被删除、禁用或改地址，丢弃陈旧结果，绝不写回旧值也不复活托管条目。
		unlock()
		return nil
	}
	freshOldIPs := decodeStringSlice(fresh, "resolved_ips")

	if resErr != nil {
		s.logger.Warn("frp server DNS re-resolution failed; keeping previous resolved_ips if any",
			"server_id", serverID,
			"server_addr", addr,
			"kept_ips", freshOldIPs,
			"error", resErr,
		)
		if len(freshOldIPs) == 0 || !s.engine.IsRunning(serverID) {
			_ = s.updateServerRuntimeCols(serverID, map[string]any{
				"last_error": truncateErr(resErr.Error()),
			})
		}
		unlock()
		return resErr
	}

	newIPs := addrsToStrings(ips)
	changed := !slices.Equal(freshOldIPs, newIPs)

	cols := map[string]any{
		"resolved_ips": mustJSON(newIPs),
		"resolved_at":  time.Now().UTC().Format(time.RFC3339),
	}
	curLastErr := fresh.GetString("last_error")
	if fresh.GetString("status") != string(frpengine.ServerStateError) ||
		strings.Contains(curLastErr, "resolve") ||
		strings.Contains(curLastErr, "fake-ip") {
		cols["last_error"] = ""
	}
	if err := s.updateServerRuntimeCols(serverID, cols); err != nil {
		s.logger.Warn("save resolved_ips failed", "server_id", serverID, "error", err)
		unlock()
		return err
	}

	// M5：把修改前/快照旧 IP 与当前旧 IP 合并，确保改地址后共享 IP 能交给同 IP 的其他服务器。
	effectivePrev := dedupeNonEmpty(append(append(append([]string(nil), prevIPsOverride...), snapOldIPs...), freshOldIPs...))
	// M4 + B3：在持有 per-server 锁期间始终幂等同步本 server 的 TUN 排除条目。
	dropped := s.syncServerTUNExcludeOwnedLocked(ctx, serverID, fresh.GetString("name"), addr, true, newIPs, effectivePrev)
	unlock()

	if len(dropped) > 0 {
		s.handoffSharedIPs(ctx, serverID, dropped)
	}
	if changed && s.engine.IsRunning(serverID) {
		s.logger.Info("frp server resolved IPs changed; restarting frpc",
			"server_id", serverID,
			"old_ips", freshOldIPs,
			"new_ips", newIPs,
		)
		s.engine.RequestRestart(serverID)
	}
	return nil
}

// -----------------------------------------------------------------------------
// TUN 排除同步（M3b §5、Q4）
// -----------------------------------------------------------------------------

func ownerKeyForServer(serverID string) string {
	return OwnerPrefixFRPServer + strings.TrimSpace(serverID)
}

func ipsToTUNExcludeEntries(serverName, serverAddr string, ips []string) []managed.OwnerEntrySpec {
	if len(ips) == 0 {
		return nil
	}
	note := fmt.Sprintf("frp server %s (%s)", strings.TrimSpace(serverName), strings.TrimSpace(serverAddr))
	entries := make([]managed.OwnerEntrySpec, 0, len(ips))
	for _, raw := range ips {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if netx.IsFakeIP(ip) {
			continue
		}
		cidr := ip.String() + "/32"
		if ip.Is6() {
			cidr = ip.String() + "/128"
		}
		entries = append(entries, managed.OwnerEntrySpec{
			Kind:  managed.KindRouteExclude,
			Value: cidr,
			Note:  note,
		})
	}
	return entries
}

// syncServerTUNExcludeOwnedLocked 在持有 serverID 锁的前提下同步本服务器的 TUN 排除条目，
// 返回本次移除的旧 IP 列表，由调用方在释放锁后调用 handoffSharedIPs 交接给同 IP 的其他服务器（避免锁序反转）。
func (s *Service) syncServerTUNExcludeOwnedLocked(
	ctx context.Context,
	serverID, serverName, serverAddr string,
	enabled bool,
	currentIPs, prevIPs []string,
) []string {
	if s.mihomoManaged == nil || strings.TrimSpace(serverID) == "" {
		return nil
	}
	var entries []managed.OwnerEntrySpec
	if enabled {
		entries = ipsToTUNExcludeEntries(serverName, serverAddr, currentIPs)
	}
	if _, err := s.mihomoManaged.OwnerSync(ctx, SystemActorTunnel, ownerKeyForServer(serverID), entries); err != nil {
		s.logger.Warn("sync mihomo TUN exclude for frp server failed", "server_id", serverID, "error", err)
	}
	if len(prevIPs) == 0 {
		return nil
	}
	curSet := make(map[string]struct{}, len(currentIPs))
	if enabled {
		for _, ip := range currentIPs {
			curSet[ip] = struct{}{}
		}
	}
	dropped := make([]string, 0)
	for _, old := range prevIPs {
		if _, still := curSet[old]; !still {
			dropped = append(dropped, old)
		}
	}
	return dropped
}

// reconcileOrphanTUNExcludeOwners 兜底扫描并清理所有不对应「现存且已启用 frp_servers」的 frp_server:* 托管条目（review-1 B3 / S4）。
func (s *Service) reconcileOrphanTUNExcludeOwners(ctx context.Context) {
	if s.mihomoManaged == nil {
		return
	}
	owners, err := s.mihomoManaged.ListOwnersByPrefix(ctx, OwnerPrefixFRPServer)
	if err != nil {
		s.logger.Warn("list frp_server managed owners failed", "error", err)
		return
	}
	if len(owners) == 0 {
		return
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPServers)
	if err != nil {
		return
	}
	var enabledRecs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"enabled": true}).All(&enabledRecs); err != nil {
		return
	}
	activeOwners := make(map[string]struct{}, len(enabledRecs))
	for _, r := range enabledRecs {
		activeOwners[ownerKeyForServer(r.Id)] = struct{}{}
	}
	for _, owner := range owners {
		if _, active := activeOwners[owner]; active {
			continue
		}
		srvID := strings.TrimPrefix(owner, OwnerPrefixFRPServer)
		unlock := s.lockServer(srvID)
		// 锁内再次核对，防止与刚刚重新启用的 server 竞态
		if fresh, err := s.app.FindRecordById(migrations.CollectionFRPServers, srvID); err == nil && fresh.GetBool("enabled") {
			unlock()
			continue
		}
		if _, err := s.mihomoManaged.OwnerSync(ctx, SystemActorTunnel, owner, nil); err != nil {
			s.logger.Warn("cleanup orphan frp_server TUN exclude owner failed", "owner", owner, "error", err)
		}
		unlock()
	}
}

func (s *Service) handoffSharedIPs(ctx context.Context, excludeServerID string, droppedIPs []string) {
	if s.mihomoManaged == nil || len(droppedIPs) == 0 {
		return
	}
	droppedSet := make(map[string]struct{}, len(droppedIPs))
	for _, ip := range droppedIPs {
		droppedSet[ip] = struct{}{}
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPServers)
	if err != nil {
		return
	}
	var others []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"enabled": true}).
		AndWhere(dbx.Not(dbx.HashExp{"id": excludeServerID})).
		OrderBy("created ASC", "id ASC").
		All(&others); err != nil {
		return
	}
	for _, other := range others {
		otherIPs := decodeStringSlice(other, "resolved_ips")
		overlaps := false
		for _, ip := range otherIPs {
			if _, hit := droppedSet[ip]; hit {
				overlaps = true
				break
			}
		}
		if overlaps {
			entries := ipsToTUNExcludeEntries(other.GetString("name"), other.GetString("server_addr"), otherIPs)
			_, _ = s.mihomoManaged.OwnerSync(ctx, SystemActorTunnel, ownerKeyForServer(other.Id), entries)
		}
	}
}

// OnMihomoInstanceChanged 监听 mihomo 实例变更钩子：
// 当实例 manage_config=true（含 false→true 切换）时，自动将所有已启用 frp 服务器的解析地址补齐到该实例（Q4 #1）。
func (s *Service) OnMihomoInstanceChanged(dto mihomo.InstanceDTO) {
	if s.mihomoManaged == nil || !dto.ManageConfig {
		return
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPServers)
	if err != nil {
		return
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"enabled": true}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		s.logger.Warn("list enabled frp servers for mihomo backfill failed", "instance_id", dto.ID, "error", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// S4：先兜底清理该实例/全局残留的已禁用或已删除 server 孤儿条目，再补齐所有已启用 server。
	s.reconcileOrphanTUNExcludeOwners(ctx)
	for _, r := range recs {
		entries := ipsToTUNExcludeEntries(r.GetString("name"), r.GetString("server_addr"), decodeStringSlice(r, "resolved_ips"))
		if len(entries) == 0 {
			continue
		}
		if _, err := s.mihomoManaged.OwnerSyncInstance(ctx, SystemActorTunnel, dto.ID, ownerKeyForServer(r.Id), entries); err != nil {
			s.logger.Warn("backfill frp TUN exclude on mihomo instance failed",
				"instance_id", dto.ID,
				"server_id", r.Id,
				"error", err,
			)
		}
	}
}

// -----------------------------------------------------------------------------
// frpengine.ConfigLoader（运行期组装：netx 解析、物理源 IP、密钥库解密、Q1/Q5 校验）
// -----------------------------------------------------------------------------

func isServerTLSEnabled(tr frpengine.TransportSpec) bool {
	proto := strings.ToLower(strings.TrimSpace(tr.Protocol))
	if proto == "wss" {
		return true
	}
	if tr.TLS.Enable == nil {
		return true
	}
	return *tr.TLS.Enable
}

func isServerTLSUnverified(tr frpengine.TransportSpec, caPEM string, insecureSkip bool) bool {
	return isServerTLSEnabled(tr) && strings.TrimSpace(caPEM) == "" && insecureSkip
}

func isServerTLSMissingCA(tr frpengine.TransportSpec, caPEM string, insecureSkip bool) bool {
	return isServerTLSEnabled(tr) && strings.TrimSpace(caPEM) == "" && !insecureSkip
}

func (s *Service) loadRuntimeBundle(ctx context.Context, serverID string) (*frpengine.RuntimeBundle, error) {
	unlock := s.lockServer(serverID)
	rec, err := s.findServerRecord(serverID)
	if err != nil {
		unlock()
		return nil, err
	}
	if !rec.GetBool("enabled") {
		name := rec.GetString("name")
		unlock()
		return nil, fmt.Errorf("%w: server %q is disabled", ErrConflict, name)
	}
	transportSpec := decodeTransportSpec(rec)
	authMethod := strings.ToLower(strings.TrimSpace(rec.GetString("auth_method")))
	if reason := serverUnsupportedReason(authMethod, transportSpec); reason != "" {
		_ = s.updateServerRuntimeCols(serverID, map[string]any{"last_error": truncateErr(reason)})
		unlock()
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAtRuntime, reason)
	}
	// Q5 / review-1 B1：开启 TLS（含 wss）但无 CA 且未显式开启不校验时拒绝启动
	if isServerTLSMissingCA(transportSpec, rec.GetString("tls_trusted_ca"), rec.GetBool("tls_insecure_skip_verify")) {
		_ = s.updateServerRuntimeCols(serverID, map[string]any{
			"status":     string(frpengine.ServerStateError),
			"last_error": frpengine.ErrTLSCAUnverified.Error(),
		})
		unlock()
		return nil, frpengine.ErrTLSCAUnverified
	}
	addr := strings.TrimSpace(rec.GetString("server_addr"))
	oldIPs := decodeStringSlice(rec, "resolved_ips")
	unlock()

	// 在锁外执行网络 DNS 解析（§3 #4），拒绝 fake-ip。
	resolvedAddrs, resErr := s.resolveServerAddr(ctx, addr)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	unlock = s.lockServer(serverID)
	fresh, err := s.app.FindRecordById(migrations.CollectionFRPServers, serverID)
	if err != nil {
		unlock()
		return nil, fmt.Errorf("%w: server deleted during startup", ErrNotFound)
	}
	if !fresh.GetBool("enabled") {
		name := fresh.GetString("name")
		unlock()
		return nil, fmt.Errorf("%w: server %q is disabled", ErrConflict, name)
	}
	if !strings.EqualFold(strings.TrimSpace(fresh.GetString("server_addr")), addr) {
		unlock()
		return nil, fmt.Errorf("%w: server_addr changed during resolution", ErrConflict)
	}
	freshOldIPs := decodeStringSlice(fresh, "resolved_ips")

	var droppedIPs []string
	if resErr != nil {
		if errors.Is(resErr, ErrFakeIPRejected) {
			_ = s.updateServerRuntimeCols(serverID, map[string]any{"last_error": truncateErr(resErr.Error())})
			unlock()
			return nil, resErr
		}
		// 瞬时解析失败时，如已有上次有效且非 fake-ip 的缓存地址，沿用并告警（§3 #4）
		cachedAddrs := parseNonFakeIPs(freshOldIPs)
		if len(cachedAddrs) == 0 {
			_ = s.updateServerRuntimeCols(serverID, map[string]any{"last_error": truncateErr(resErr.Error())})
			unlock()
			return nil, fmt.Errorf("resolve server_addr %q: %w", addr, resErr)
		}
		s.logger.Warn("re-resolution before frpc connect failed; falling back to last resolved_ips",
			"server_id", serverID,
			"server_addr", addr,
			"fallback_ips", freshOldIPs,
			"error", resErr,
		)
		resolvedAddrs = cachedAddrs
	} else {
		newIPs := addrsToStrings(resolvedAddrs)
		_ = s.updateServerRuntimeCols(serverID, map[string]any{
			"resolved_ips": mustJSON(newIPs),
			"resolved_at":  time.Now().UTC().Format(time.RFC3339),
		})
		effectivePrev := dedupeNonEmpty(append(append([]string(nil), oldIPs...), freshOldIPs...))
		droppedIPs = s.syncServerTUNExcludeOwnedLocked(ctx, serverID, fresh.GetString("name"), addr, true, newIPs, effectivePrev)
	}
	rec = fresh
	transportSpec = decodeTransportSpec(rec)
	unlock()

	if len(droppedIPs) > 0 {
		s.handoffSharedIPs(ctx, serverID, droppedIPs)
	}

	targetIP, sourceIP, err := s.chooseTargetAndSourceIP(resolvedAddrs)
	if err != nil {
		_ = s.updateServerRuntimeCols(serverID, map[string]any{"last_error": truncateErr(err.Error())})
		return nil, err
	}

	sentinels := make([]string, 0, 8)
	authSpec, authSecretVal, err := s.buildAuthSpec(ctx, rec, true)
	if err != nil {
		return nil, err
	}
	if authSecretVal != "" {
		sentinels = append(sentinels, authSecretVal)
	}

	tlsKeyPEM := ""
	if keyID := strings.TrimSpace(rec.GetString("tls_client_key")); keyID != "" {
		val, err := s.resolveFRPSecret(ctx, keyID)
		if err != nil {
			return nil, fmt.Errorf("resolve tls_client_key: %w", err)
		}
		tlsKeyPEM = val
		sentinels = append(sentinels, val)
	}

	serverSpec := frpengine.ServerSpec{
		OriginalAddr:          strings.TrimSpace(rec.GetString("server_addr")),
		ResolvedIP:            targetIP.String(),
		ConnectLocalIP:        sourceIP.String(),
		ServerPort:            rec.GetInt("server_port"),
		User:                  strings.TrimSpace(rec.GetString("user")),
		Auth:                  authSpec,
		Transport:             transportSpec,
		Log:                   decodeLogSpec(rec),
		Metadatas:             decodeStringMap(rec, "metadatas"),
		TLSClientCert:         rec.GetString("tls_client_cert"),
		TLSClientKey:          tlsKeyPEM,
		TLSTrustedCA:          rec.GetString("tls_trusted_ca"),
		TLSInsecureSkipVerify: rec.GetBool("tls_insecure_skip_verify"),
	}

	commonCfg, err := frpengine.BuildClientCommonConfig(serverSpec)
	if err != nil {
		return nil, err
	}

	// 加载已启用代理：遇到 Q1 禁用项或单项非法配置时仅跳过该代理并写 last_error，不阻塞整路 frpc（Q1）。
	proxyRecs, err := s.listProxyRecords(serverID)
	if err != nil {
		return nil, err
	}
	proxyItems := make([]frpengine.ProxyItem, 0, len(proxyRecs))
	monitored := make([]frpengine.ProxyIdentity, 0, len(proxyRecs))
	for _, p := range proxyRecs {
		if !p.GetBool("enabled") {
			continue
		}
		pluginMap := decodeJSONMap(p, "plugin")
		if reason := proxyUnsupportedReason(p.GetString("proxy_type"), p.GetString("local_ip"), pluginMap); reason != "" {
			s.markProxyRuntimeError(p, reason)
			continue
		}
		pSpec, pSentinels, err := s.buildProxySpec(ctx, p, true, false)
		if err != nil {
			s.markProxyRuntimeError(p, err.Error())
			continue
		}
		cfg, err := frpengine.BuildProxyConfig(pSpec)
		if err != nil {
			s.markProxyRuntimeError(p, err.Error())
			continue
		}
		sentinels = append(sentinels, pSentinels...)
		proxyItems = append(proxyItems, frpengine.ProxyItem{ID: p.Id, Config: cfg})
		monitored = append(monitored, frpengine.ProxyIdentity{ID: p.Id, Name: pSpec.Name, Enabled: true})
	}

	// 加载已启用访问者：同样对 Q1 禁用项（如 xtcp）仅跳过该条。
	visitorRecs, err := s.listVisitorRecords(serverID)
	if err != nil {
		return nil, err
	}
	visitorNameByID := make(map[string]string, len(visitorRecs))
	for _, v := range visitorRecs {
		visitorNameByID[v.Id] = strings.TrimSpace(v.GetString("name"))
	}
	visitorCfgs := make([]v1.VisitorConfigurer, 0, len(visitorRecs))
	for _, v := range visitorRecs {
		if !v.GetBool("enabled") {
			continue
		}
		if reason := visitorUnsupportedReason(v.GetString("visitor_type"), v.GetString("bind_addr")); reason != "" {
			s.logger.Warn("skipping disabled visitor type at runtime",
				"server_id", serverID,
				"visitor_id", v.Id,
				"name", v.GetString("name"),
				"reason", reason,
			)
			continue
		}
		vSpec, vSentinels, err := s.buildVisitorSpec(ctx, v, visitorNameByID, true, false)
		if err != nil {
			s.logger.Warn("skipping invalid visitor at runtime", "server_id", serverID, "visitor_id", v.Id, "error", err)
			continue
		}
		cfg, err := frpengine.BuildVisitorConfig(vSpec)
		if err != nil {
			s.logger.Warn("skipping invalid visitor config at runtime", "server_id", serverID, "visitor_id", v.Id, "error", err)
			continue
		}
		sentinels = append(sentinels, vSentinels...)
		visitorCfgs = append(visitorCfgs, cfg)
	}

	return &frpengine.RuntimeBundle{
		ServerID:        rec.Id,
		ServerName:      rec.GetString("name"),
		Common:          commonCfg,
		CommonHash:      frpengine.CommonConfigHash(commonCfg),
		BoundLocalIP:    sourceIP.String(),
		Proxies:         proxyItems,
		Visitors:        visitorCfgs,
		MonitoredProxy:  monitored,
		SecretSentinels: sentinels,
	}, nil
}

func (s *Service) markProxyRuntimeError(p *core.Record, reason string) {
	_ = s.updateProxyRuntimeCols(p.Id, map[string]any{
		"boot_status": "error",
		"last_error":  truncateErr(reason),
	})
}

// -----------------------------------------------------------------------------
// Server CRUD & 运行控制
// -----------------------------------------------------------------------------

// ListServers 返回所有 frp 服务器及其代理/访问者计数。
func (s *Service) ListServers(_ context.Context) ([]ServerDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPServers)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]ServerDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToServerDTO(r))
	}
	return out, nil
}

// GetServer 返回单个服务器详情。
func (s *Service) GetServer(_ context.Context, id string) (*ServerDTO, error) {
	rec, err := s.findServerRecord(id)
	if err != nil {
		return nil, err
	}
	dto := s.recordToServerDTO(rec)
	return &dto, nil
}

// CreateServer 创建 frp 服务器配置；若 enabled=true 则立即经由 netx.Resolver 解析（5s 超时）并同步 TUN 排除（Q4 #2）。
func (s *Service) CreateServer(ctx context.Context, actor, ip string, in ServerInput) (*ServerDTO, error) {
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	autoStart := false
	if in.AutoStart != nil {
		autoStart = *in.AutoStart
	}

	// S4: 关联 agent 时持有 linkLock（锁序：agentLock -> serverLock -> linkLock），
	// 与 agent.DeleteAgent 的引用检查和删除串行化，防止并发绕过 409 保护。
	unlockLink := func() {}
	if agentID := strings.TrimSpace(in.AgentID); agentID != "" {
		if prov := s.getAgentProvider(); prov != nil {
			unlockLink = prov.LockAgentLink(agentID)
		}
	}

	in, err := s.applyAgentDerivedInput(ctx, in)
	if err != nil {
		unlockLink()
		return nil, err
	}

	norm, err := s.validateServerInput(ctx, in, enabled)
	if err != nil {
		unlockLink()
		return nil, err
	}
	norm.AgentID = in.AgentID

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPServers)
	if err != nil {
		unlockLink()
		return nil, err
	}
	if err := s.ensureUniqueServerName(norm.Name, ""); err != nil {
		unlockLink()
		return nil, err
	}

	rec := core.NewRecord(col)
	applyServerFields(rec, norm, enabled, autoStart)
	rec.Set("owned_by", "")
	rec.Set("status", string(frpengine.ServerStateStopped))
	rec.Set("last_error", "")
	rec.Set("resolved_ips", "[]")
	rec.Set("resolved_at", "")
	rec.Set("bound_local_ip", "")

	if err := s.app.Save(rec); err != nil {
		unlockLink()
		return nil, mapSaveError(err, "server name already exists")
	}
	unlockLink()

	// Q4 #2：启用状态下立即执行一次解析（5s 超时）；解析失败或 fake-ip 不阻塞保存，不写 TUN 排除条目。
	if enabled {
		_ = s.refreshSingleServerByID(ctx, rec.Id, nil)
		if reloaded, rerr := s.findServerRecord(rec.Id); rerr == nil {
			rec = reloaded
		}
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":                     rec.GetString("name"),
			"server_addr":              rec.GetString("server_addr"),
			"server_port":              rec.GetInt("server_port"),
			"auth_method":              rec.GetString("auth_method"),
			"enabled":                  enabled,
			"auto_start":               autoStart,
			"tls_insecure_skip_verify": norm.TLSInsecureSkipVerify,
		},
		IP: ip,
	})
	if norm.TLSInsecureSkipVerify {
		s.recordAudit(ctx, audit.Event{
			Actor:  actor,
			Action: "tunnel.server.tls_insecure_changed",
			Target: rec.Id,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"name": rec.GetString("name"),
				"from": false,
				"to":   true,
			},
			IP: ip,
		})
	}

	dto := s.recordToServerDTO(rec)
	if isServerTLSEnabled(norm.Transport) && norm.TLSTrustedCA != "" && norm.TLSInsecureSkipVerify {
		dto.Warnings = append(dto.Warnings, "同时设置了 frps CA 与跳过证书校验，运行期将以 CA 严格校验为准")
	}
	return &dto, nil
}

// UpdateServer 更新 frp 服务器配置，按需立即重新解析、更新 TUN 排除并热重启运行中的 frpc。
func (s *Service) UpdateServer(ctx context.Context, actor, ip, id string, in ServerInput) (*ServerDTO, error) {
	unlock := s.lockServer(id)
	rec, err := s.findServerRecord(id)
	if err != nil {
		unlock()
		return nil, err
	}

	prevEnabled := rec.GetBool("enabled")
	prevAddr := strings.TrimSpace(rec.GetString("server_addr"))
	prevIPs := decodeStringSlice(rec, "resolved_ips")
	prevInsecure := rec.GetBool("tls_insecure_skip_verify")

	enabled := prevEnabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	autoStart := rec.GetBool("auto_start")
	if in.AutoStart != nil {
		autoStart = *in.AutoStart
	}

	// S4: 持有 serverLock 后再取 linkLock（严格满足锁序 agentLock -> serverLock -> linkLock）。
	unlockLink := func() {}
	if agentID := strings.TrimSpace(in.AgentID); agentID != "" {
		if prov := s.getAgentProvider(); prov != nil {
			unlockLink = prov.LockAgentLink(agentID)
		}
	}

	in, err = s.applyAgentDerivedInput(ctx, in)
	if err != nil {
		unlockLink()
		unlock()
		return nil, err
	}

	norm, err := s.validateServerInput(ctx, in, enabled)
	if err != nil {
		unlockLink()
		unlock()
		return nil, err
	}
	norm.AgentID = in.AgentID
	if err := s.ensureUniqueServerName(norm.Name, rec.Id); err != nil {
		unlockLink()
		unlock()
		return nil, err
	}

	applyServerFields(rec, norm, enabled, autoStart)
	addrChanged := !strings.EqualFold(prevAddr, norm.ServerAddr)
	configCols := serverConfigCols(norm, enabled, autoStart, addrChanged)
	if err := updateServerColsTx(s.app, rec.Id, configCols); err != nil {
		unlockLink()
		unlock()
		return nil, mapSaveError(err, "server name already exists")
	}
	unlockLink()

	var droppedForHandoff []string
	if !enabled {
		if s.engine.IsRunning(rec.Id) {
			_ = s.engine.Stop(rec.Id)
		}
		if prevEnabled || len(prevIPs) > 0 {
			droppedForHandoff = s.syncServerTUNExcludeOwnedLocked(ctx, rec.Id, norm.Name, norm.ServerAddr, false, nil, prevIPs)
		}
		unlock()
		if len(droppedForHandoff) > 0 {
			s.handoffSharedIPs(ctx, rec.Id, droppedForHandoff)
		}
	} else {
		unlock()
		switch {
		case addrChanged || !prevEnabled || len(prevIPs) == 0:
			// M5：把修改前的 prevIPs 透传给 refreshSingleServerByID，确保改地址成功后共享 IP 交给其他同 IP 服务器。
			resErr := s.refreshSingleServerByID(ctx, rec.Id, prevIPs)
			if resErr != nil && addrChanged {
				// 地址变更后新地址解析失败（或命中 fake-ip）：清掉旧地址的 TUN 排除、触发共享 IP 交接并停止旧连接。
				u2 := s.lockServer(rec.Id)
				var dropped []string
				if cur, cerr := s.app.FindRecordById(migrations.CollectionFRPServers, rec.Id); cerr == nil && strings.EqualFold(strings.TrimSpace(cur.GetString("server_addr")), norm.ServerAddr) {
					dropped = s.syncServerTUNExcludeOwnedLocked(ctx, rec.Id, cur.GetString("name"), norm.ServerAddr, false, nil, prevIPs)
				}
				u2()
				if len(dropped) > 0 {
					s.handoffSharedIPs(ctx, rec.Id, dropped)
				}
				if s.engine.IsRunning(rec.Id) {
					_ = s.engine.Stop(rec.Id)
				}
			} else if resErr == nil && s.engine.IsRunning(rec.Id) {
				s.engine.RequestRestart(rec.Id)
			}
		default:
			// 地址未变且本来就已启用：若正在运行，通过 Reconcile 检测 common 变更触发重启或热重载。
			if s.engine.IsRunning(rec.Id) {
				s.engine.RequestReload(rec.Id)
			}
		}
	}

	if reloaded, rerr := s.findServerRecord(rec.Id); rerr == nil {
		rec = reloaded
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":                     rec.GetString("name"),
			"server_addr":              rec.GetString("server_addr"),
			"server_port":              rec.GetInt("server_port"),
			"enabled":                  enabled,
			"addr_changed":             addrChanged,
			"tls_insecure_skip_verify": norm.TLSInsecureSkipVerify,
		},
		IP: ip,
	})
	if prevInsecure != norm.TLSInsecureSkipVerify {
		s.recordAudit(ctx, audit.Event{
			Actor:  actor,
			Action: "tunnel.server.tls_insecure_changed",
			Target: rec.Id,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"name": rec.GetString("name"),
				"from": prevInsecure,
				"to":   norm.TLSInsecureSkipVerify,
			},
			IP: ip,
		})
	}

	dto := s.recordToServerDTO(rec)
	if isServerTLSEnabled(norm.Transport) && norm.TLSTrustedCA != "" && norm.TLSInsecureSkipVerify {
		dto.Warnings = append(dto.Warnings, "同时设置了 frps CA 与跳过证书校验，运行期将以 CA 严格校验为准")
	}
	return &dto, nil
}

// DeleteServer 停止 frpc、级联删除所属 proxies/visitors、移除 TUN 排除条目并清理不再被引用的关联密钥（§2、§5、Q3 #3、review-1 B3/S3）。
func (s *Service) DeleteServer(ctx context.Context, actor, ip, id string) error {
	unlock := s.lockServer(id)
	rec, err := s.findServerRecord(id)
	if err != nil {
		unlock()
		return err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		unlock()
		return fmt.Errorf("%w: owned by %q", ErrOwnedByReadOnly, owner)
	}

	// 检查子代理/访问者是否有 owned_by 保护
	proxies, err := s.listProxyRecords(rec.Id)
	if err != nil {
		unlock()
		return err
	}
	for _, p := range proxies {
		if owner := strings.TrimSpace(p.GetString("owned_by")); owner != "" {
			unlock()
			return fmt.Errorf("%w: proxy %q is owned by %q", ErrOwnedByReadOnly, p.GetString("name"), owner)
		}
	}
	visitors, err := s.listVisitorRecords(rec.Id)
	if err != nil {
		unlock()
		return err
	}
	for _, v := range visitors {
		if owner := strings.TrimSpace(v.GetString("owned_by")); owner != "" {
			unlock()
			return fmt.Errorf("%w: visitor %q is owned by %q", ErrOwnedByReadOnly, v.GetString("name"), owner)
		}
	}

	s.serverRefCheckersMu.RLock()
	refCheckers := append([]func(ctx context.Context, serverID string) ([]string, error)(nil), s.serverRefCheckers...)
	s.serverRefCheckersMu.RUnlock()
	for _, fn := range refCheckers {
		extRefs, extErr := fn(ctx, rec.Id)
		if extErr != nil {
			unlock()
			return fmt.Errorf("check external references for frp server %s: %w", rec.Id, extErr)
		}
		if len(extRefs) > 0 {
			unlock()
			return fmt.Errorf("%w: frp server is still referenced by %s", ErrConflict, strings.Join(extRefs, ", "))
		}
	}

	// S3：停止运行中的 frpc；若停止超时失败则中止删除，避免遗留孤儿 frpc 实例。
	if s.engine.IsRunning(rec.Id) {
		if stopErr := s.engine.Stop(rec.Id); stopErr != nil {
			unlock()
			return fmt.Errorf("stop frpc before delete: %w", stopErr)
		}
	}

	prevIPs := decodeStringSlice(rec, "resolved_ips")
	serverName := rec.GetString("name")
	secretIDs := collectServerSecretIDs(rec, proxies, visitors)

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		for _, v := range visitors {
			if err := txApp.Delete(v); err != nil {
				return err
			}
		}
		for _, p := range proxies {
			if err := txApp.Delete(p); err != nil {
				return err
			}
		}
		return txApp.Delete(rec)
	}); err != nil {
		unlock()
		return fmt.Errorf("delete frp server: %w", err)
	}

	// 清理落盘的插件证书/TLS 临时目录，并标记入站计数桶在下次刷盘后回收（M7 D3 §4.4）
	_ = os.RemoveAll(filepath.Join(s.dataDir, "certs", rec.Id))
	s.engine.MarkServerDeleted(rec.Id)

	// B3：在持有 per-server 锁内同步清空 TUN 排除条目，彻底杜绝并发解析复活条目。
	if s.mihomoManaged != nil {
		if _, err := s.mihomoManaged.OwnerSync(ctx, SystemActorTunnel, ownerKeyForServer(rec.Id), nil); err != nil {
			s.logger.Warn("clear mihomo TUN exclude for deleted frp server failed", "server_id", rec.Id, "error", err)
		}
	}
	unlock()

	// 锁外触发共享 IP 交接（M5）与未引用密钥清理（Q3 #3）
	if len(prevIPs) > 0 {
		s.handoffSharedIPs(ctx, rec.Id, prevIPs)
	}
	s.cleanupUnreferencedSecrets(ctx, actor, ip, secretIDs)

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":             serverName,
			"deleted_proxies":  len(proxies),
			"deleted_visitors": len(visitors),
		},
		IP: ip,
	})
	return nil
}

// StartServer 手动启动指定服务器的 frpc 实例。
func (s *Service) StartServer(ctx context.Context, actor, ip, id string) (*ServerDTO, error) {
	rec, err := s.findServerRecord(id)
	if err != nil {
		return nil, err
	}
	if !rec.GetBool("enabled") {
		return nil, fmt.Errorf("%w: server %q is disabled", ErrConflict, rec.GetString("name"))
	}
	tr := decodeTransportSpec(rec)
	if reason := serverUnsupportedReason(rec.GetString("auth_method"), tr); reason != "" {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAtRuntime, reason)
	}
	if isServerTLSMissingCA(tr, rec.GetString("tls_trusted_ca"), rec.GetBool("tls_insecure_skip_verify")) {
		_ = s.updateServerRuntimeCols(rec.Id, map[string]any{
			"status":     string(frpengine.ServerStateError),
			"last_error": frpengine.ErrTLSCAUnverified.Error(),
		})
		s.recordAudit(ctx, audit.Event{
			Actor:  actor,
			Action: "tunnel.server.start",
			Target: rec.Id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"name":  rec.GetString("name"),
				"error": frpengine.ErrTLSCAUnverified.Error(),
			},
			IP: ip,
		})
		return nil, frpengine.ErrTLSCAUnverified
	}

	startErr := s.engine.Start(rec.Id)
	res := audit.ResultOK
	detail := map[string]any{"name": rec.GetString("name")}
	if startErr != nil {
		res = audit.ResultError
		detail["error"] = truncateErr(startErr.Error())
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.start",
		Target: rec.Id,
		Result: res,
		Detail: detail,
		IP:     ip,
	})
	if startErr != nil {
		return nil, startErr
	}
	reloaded, err := s.findServerRecord(rec.Id)
	if err != nil {
		return nil, err
	}
	dto := s.recordToServerDTO(reloaded)
	return &dto, nil
}

// StopServer 手动停止指定服务器的 frpc 实例。
func (s *Service) StopServer(ctx context.Context, actor, ip, id string) (*ServerDTO, error) {
	rec, err := s.findServerRecord(id)
	if err != nil {
		return nil, err
	}
	stopErr := s.engine.Stop(rec.Id)
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.stop",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": rec.GetString("name")},
		IP:     ip,
	})
	if stopErr != nil {
		return nil, stopErr
	}
	reloaded, err := s.findServerRecord(rec.Id)
	if err != nil {
		return nil, err
	}
	dto := s.recordToServerDTO(reloaded)
	return &dto, nil
}

// RestartServer 重启指定服务器的 frpc 实例（若未运行则直接启动）。
func (s *Service) RestartServer(ctx context.Context, actor, ip, id string) (*ServerDTO, error) {
	rec, err := s.findServerRecord(id)
	if err != nil {
		return nil, err
	}
	if !rec.GetBool("enabled") {
		return nil, fmt.Errorf("%w: server %q is disabled", ErrConflict, rec.GetString("name"))
	}
	if s.engine.IsRunning(rec.Id) {
		s.engine.RequestRestart(rec.Id)
	} else if err := s.engine.Start(rec.Id); err != nil {
		return nil, err
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.server.restart",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": rec.GetString("name")},
		IP:     ip,
	})
	reloaded, err := s.findServerRecord(rec.Id)
	if err != nil {
		return nil, err
	}
	dto := s.recordToServerDTO(reloaded)
	return &dto, nil
}

// -----------------------------------------------------------------------------
// Proxy CRUD & 批量启停
// -----------------------------------------------------------------------------

// ListProxies 列出指定服务器下的全部代理。
func (s *Service) ListProxies(_ context.Context, serverID string) ([]ProxyDTO, error) {
	if _, err := s.findServerRecord(serverID); err != nil {
		return nil, err
	}
	recs, err := s.listProxyRecords(serverID)
	if err != nil {
		return nil, err
	}
	out := make([]ProxyDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToProxyDTO(r))
	}
	return out, nil
}

// CreateProxy 在指定服务器下新建一条代理，并在服务器运行时触发 300ms 合并热加载。
func (s *Service) CreateProxy(ctx context.Context, actor, ip, serverID string, in ProxyInput) (*ProxyDTO, error) {
	srv, err := s.findServerRecord(serverID)
	if err != nil {
		return nil, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	norm, err := s.validateProxyInput(ctx, in, enabled)
	if err != nil {
		return nil, err
	}

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPProxies)
	if err != nil {
		return nil, err
	}
	rec := core.NewRecord(col)
	rec.Set("server", srv.Id)
	applyProxyFields(rec, norm, enabled)
	rec.Set("boot_status", "offline")
	rec.Set("last_error", "")
	rec.Set("owned_by", "")

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := ensureUniqueProxyNameTx(txApp, srv.Id, norm.Name, ""); err != nil {
			return err
		}
		if err := checkProxyConflicts(txApp, rec); err != nil {
			return err
		}
		return txApp.Save(rec)
	}); err != nil {
		return nil, mapSaveError(err, "proxy name already exists on this server")
	}

	if s.engine.IsRunning(srv.Id) {
		s.engine.RequestReload(srv.Id)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.proxy.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id":  srv.Id,
			"name":       norm.Name,
			"proxy_type": norm.ProxyType,
			"enabled":    enabled,
		},
		IP: ip,
	})
	dto := s.recordToProxyDTO(rec)
	return &dto, nil
}

// UpdateProxy 更新单条代理配置，触发热加载，并清理被替换掉且不再被引用的旧密钥（Q3 #3）。
// 拒绝手动修改 owned_by 非空的代理（M3d D4）。
func (s *Service) UpdateProxy(ctx context.Context, actor, ip, id string, in ProxyInput) (*ProxyDTO, error) {
	rec, err := s.findProxyRecord(id)
	if err != nil {
		return nil, err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return nil, fmt.Errorf("%w: proxy %q is owned by %q and cannot be modified manually", ErrOwnedByReadOnly, rec.GetString("name"), owner)
	}
	serverID := rec.GetString("server")
	enabled := rec.GetBool("enabled")
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	norm, err := s.validateProxyInput(ctx, in, enabled)
	if err != nil {
		return nil, err
	}

	oldSecrets := proxySecretIDs(rec)
	applyProxyFields(rec, norm, enabled)
	proxyCols := proxyConfigCols(norm, enabled)

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := ensureUniqueProxyNameTx(txApp, serverID, norm.Name, rec.Id); err != nil {
			return err
		}
		if err := checkProxyConflicts(txApp, rec); err != nil {
			return err
		}
		return updateProxyColsTx(txApp, rec.Id, proxyCols)
	}); err != nil {
		return nil, mapSaveError(err, "proxy name already exists on this server")
	}
	if reloaded, rerr := s.findProxyRecord(rec.Id); rerr == nil {
		rec = reloaded
	}

	// 若某些密钥引用被解绑，清理孤儿密钥
	newSecretSet := toStringSet(proxySecretIDs(rec))
	detached := make([]string, 0)
	for _, oldID := range oldSecrets {
		if _, kept := newSecretSet[oldID]; !kept {
			detached = append(detached, oldID)
		}
	}
	if len(detached) > 0 {
		s.cleanupUnreferencedSecrets(ctx, actor, ip, detached)
	}

	if s.engine.IsRunning(serverID) {
		s.engine.RequestReload(serverID)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.proxy.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id":  serverID,
			"name":       norm.Name,
			"proxy_type": norm.ProxyType,
			"enabled":    enabled,
		},
		IP: ip,
	})
	dto := s.recordToProxyDTO(rec)
	return &dto, nil
}

// DeleteProxy 删除单条代理（拒绝手动删除 owned_by 非空记录）并级联清理不再被引用的密钥（Q3 #3）。
func (s *Service) DeleteProxy(ctx context.Context, actor, ip, id string) error {
	rec, err := s.findProxyRecord(id)
	if err != nil {
		return err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return fmt.Errorf("%w: owned by %q", ErrOwnedByReadOnly, owner)
	}
	serverID := rec.GetString("server")
	name := rec.GetString("name")
	secretIDs := proxySecretIDs(rec)

	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete frp proxy: %w", err)
	}
	s.cleanupUnreferencedSecrets(ctx, actor, ip, secretIDs)

	if s.engine.IsRunning(serverID) {
		s.engine.RequestReload(serverID)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.proxy.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id": serverID,
			"name":      name,
		},
		IP: ip,
	})
	return nil
}

// BatchSetProxiesEnabled 批量启用或禁用代理（全事务原子校验端口/域名冲突与 Q1 限制）。
func (s *Service) BatchSetProxiesEnabled(ctx context.Context, actor, ip string, in BatchEnableInput) (*BatchEnableResult, error) {
	ids := dedupeNonEmpty(in.IDs)
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: ids is required", ErrInvalidInput)
	}

	affectedServers := make(map[string]struct{})
	updated := 0

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		for _, id := range ids {
			rec, err := txApp.FindRecordById(migrations.CollectionFRPProxies, id)
			if err != nil {
				return fmt.Errorf("%w: proxy %s", ErrNotFound, id)
			}
			if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
				return fmt.Errorf("%w: proxy %q is owned by %q and cannot be toggled manually", ErrOwnedByReadOnly, rec.GetString("name"), owner)
			}
			if in.Enabled {
				if reason := proxyUnsupportedReason(rec.GetString("proxy_type"), rec.GetString("local_ip"), decodeJSONMap(rec, "plugin")); reason != "" {
					return fmt.Errorf("%w: proxy %q: %s", ErrUnsupportedAtRuntime, rec.GetString("name"), reason)
				}
			}
			if rec.GetBool("enabled") == in.Enabled {
				continue
			}
			rec.Set("enabled", in.Enabled)
			if !in.Enabled {
				rec.Set("boot_status", "offline")
				rec.Set("last_error", "")
			}
			if err := checkProxyConflicts(txApp, rec); err != nil {
				return err
			}
			if err := txApp.Save(rec); err != nil {
				return err
			}
			affectedServers[rec.GetString("server")] = struct{}{}
			updated++
		}
		return nil
	}); err != nil {
		return nil, err
	}

	for srvID := range affectedServers {
		if s.engine.IsRunning(srvID) {
			s.engine.RequestReload(srvID)
		}
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.proxy.batch_enable",
		Target: fmt.Sprintf("count:%d", updated),
		Result: audit.ResultOK,
		Detail: map[string]any{
			"enabled": in.Enabled,
			"ids":     ids,
			"updated": updated,
		},
		IP: ip,
	})
	return &BatchEnableResult{Updated: updated}, nil
}

// -----------------------------------------------------------------------------
// Visitor CRUD & 批量启停
// -----------------------------------------------------------------------------

// ListVisitors 列出指定服务器下的全部访问者。
func (s *Service) ListVisitors(_ context.Context, serverID string) ([]VisitorDTO, error) {
	if _, err := s.findServerRecord(serverID); err != nil {
		return nil, err
	}
	recs, err := s.listVisitorRecords(serverID)
	if err != nil {
		return nil, err
	}
	out := make([]VisitorDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToVisitorDTO(r))
	}
	return out, nil
}

// CreateVisitor 在指定服务器下新建一条访问者。
func (s *Service) CreateVisitor(ctx context.Context, actor, ip, serverID string, in VisitorInput) (*VisitorDTO, error) {
	srv, err := s.findServerRecord(serverID)
	if err != nil {
		return nil, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	norm, err := s.validateVisitorInput(ctx, srv.Id, "", in, enabled)
	if err != nil {
		return nil, err
	}

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPVisitors)
	if err != nil {
		return nil, err
	}
	rec := core.NewRecord(col)
	rec.Set("server", srv.Id)
	applyVisitorFields(rec, norm, enabled)
	rec.Set("owned_by", "")

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := ensureUniqueVisitorNameTx(txApp, srv.Id, norm.Name, ""); err != nil {
			return err
		}
		if err := checkVisitorConflicts(txApp, rec); err != nil {
			return err
		}
		return txApp.Save(rec)
	}); err != nil {
		return nil, mapSaveError(err, "visitor name already exists on this server")
	}

	if s.engine.IsRunning(srv.Id) {
		s.engine.RequestReload(srv.Id)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.visitor.create",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id":    srv.Id,
			"name":         norm.Name,
			"visitor_type": norm.VisitorType,
			"enabled":      enabled,
		},
		IP: ip,
	})
	dto := s.recordToVisitorDTO(rec)
	return &dto, nil
}

// UpdateVisitor 更新单条访问者配置。
func (s *Service) UpdateVisitor(ctx context.Context, actor, ip, id string, in VisitorInput) (*VisitorDTO, error) {
	rec, err := s.findVisitorRecord(id)
	if err != nil {
		return nil, err
	}
	serverID := rec.GetString("server")
	enabled := rec.GetBool("enabled")
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	norm, err := s.validateVisitorInput(ctx, serverID, rec.Id, in, enabled)
	if err != nil {
		return nil, err
	}

	oldSecret := strings.TrimSpace(rec.GetString("secret_key"))
	applyVisitorFields(rec, norm, enabled)

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		if err := ensureUniqueVisitorNameTx(txApp, serverID, norm.Name, rec.Id); err != nil {
			return err
		}
		if err := checkVisitorConflicts(txApp, rec); err != nil {
			return err
		}
		return txApp.Save(rec)
	}); err != nil {
		return nil, mapSaveError(err, "visitor name already exists on this server")
	}

	if oldSecret != "" && oldSecret != strings.TrimSpace(rec.GetString("secret_key")) {
		s.cleanupUnreferencedSecrets(ctx, actor, ip, []string{oldSecret})
	}

	if s.engine.IsRunning(serverID) {
		s.engine.RequestReload(serverID)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.visitor.update",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id":    serverID,
			"name":         norm.Name,
			"visitor_type": norm.VisitorType,
			"enabled":      enabled,
		},
		IP: ip,
	})
	dto := s.recordToVisitorDTO(rec)
	return &dto, nil
}

// DeleteVisitor 删除单条访问者（受 owned_by 保护）并级联清理不再被引用的关联密钥。
func (s *Service) DeleteVisitor(ctx context.Context, actor, ip, id string) error {
	rec, err := s.findVisitorRecord(id)
	if err != nil {
		return err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return fmt.Errorf("%w: owned by %q", ErrOwnedByReadOnly, owner)
	}
	serverID := rec.GetString("server")
	name := rec.GetString("name")
	secID := strings.TrimSpace(rec.GetString("secret_key"))

	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete frp visitor: %w", err)
	}
	if secID != "" {
		s.cleanupUnreferencedSecrets(ctx, actor, ip, []string{secID})
	}

	if s.engine.IsRunning(serverID) {
		s.engine.RequestReload(serverID)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.visitor.delete",
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"server_id": serverID,
			"name":      name,
		},
		IP: ip,
	})
	return nil
}

// BatchSetVisitorsEnabled 批量启用或禁用访问者（全事务校验端口冲突与 Q1 限制）。
func (s *Service) BatchSetVisitorsEnabled(ctx context.Context, actor, ip string, in BatchEnableInput) (*BatchEnableResult, error) {
	ids := dedupeNonEmpty(in.IDs)
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: ids is required", ErrInvalidInput)
	}

	affectedServers := make(map[string]struct{})
	updated := 0

	if err := s.app.RunInTransaction(func(txApp core.App) error {
		for _, id := range ids {
			rec, err := txApp.FindRecordById(migrations.CollectionFRPVisitors, id)
			if err != nil {
				return fmt.Errorf("%w: visitor %s", ErrNotFound, id)
			}
			if in.Enabled {
				if reason := visitorUnsupportedReason(rec.GetString("visitor_type"), rec.GetString("bind_addr")); reason != "" {
					return fmt.Errorf("%w: visitor %q: %s", ErrUnsupportedAtRuntime, rec.GetString("name"), reason)
				}
			}
			if rec.GetBool("enabled") == in.Enabled {
				continue
			}
			rec.Set("enabled", in.Enabled)
			if err := checkVisitorConflicts(txApp, rec); err != nil {
				return err
			}
			if err := txApp.Save(rec); err != nil {
				return err
			}
			affectedServers[rec.GetString("server")] = struct{}{}
			updated++
		}
		return nil
	}); err != nil {
		return nil, err
	}

	for srvID := range affectedServers {
		if s.engine.IsRunning(srvID) {
			s.engine.RequestReload(srvID)
		}
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "tunnel.visitor.batch_enable",
		Target: fmt.Sprintf("count:%d", updated),
		Result: audit.ResultOK,
		Detail: map[string]any{
			"enabled": in.Enabled,
			"ids":     ids,
			"updated": updated,
		},
		IP: ip,
	})
	return &BatchEnableResult{Updated: updated}, nil
}

// -----------------------------------------------------------------------------
// 导出 frpc.toml & 日志查询/SSE 票据（M3b §4 #3、#6、Q2、Q3）
// -----------------------------------------------------------------------------

// ExportServerToml 导出指定服务器的 frpc.toml；默认脱敏（includeSecrets=false），
// 勾选 includeSecrets=true 时需由 HTTP 层校验管理员身份，并在此写入审计日志。
func (s *Service) ExportServerToml(ctx context.Context, actor, ip, serverID string, includeSecrets bool) (*ExportResponse, error) {
	rec, err := s.findServerRecord(serverID)
	if err != nil {
		return nil, err
	}

	authSpec, _, err := s.buildAuthSpec(ctx, rec, includeSecrets)
	if err != nil {
		return nil, err
	}
	tlsKeyPEM := ""
	if keyID := strings.TrimSpace(rec.GetString("tls_client_key")); keyID != "" {
		if includeSecrets {
			val, err := s.resolveFRPSecret(ctx, keyID)
			if err != nil {
				return nil, fmt.Errorf("resolve tls_client_key: %w", err)
			}
			tlsKeyPEM = val
		} else {
			tlsKeyPEM = frpengine.RedactedValue
		}
	}

	srvSpec := frpengine.ServerSpec{
		OriginalAddr:          strings.TrimSpace(rec.GetString("server_addr")),
		ServerPort:            rec.GetInt("server_port"),
		User:                  strings.TrimSpace(rec.GetString("user")),
		Auth:                  authSpec,
		Transport:             decodeTransportSpec(rec),
		Log:                   decodeLogSpec(rec),
		Metadatas:             decodeStringMap(rec, "metadatas"),
		TLSClientCert:         rec.GetString("tls_client_cert"),
		TLSClientKey:          tlsKeyPEM,
		TLSTrustedCA:          rec.GetString("tls_trusted_ca"),
		TLSInsecureSkipVerify: rec.GetBool("tls_insecure_skip_verify"),
		ForExport:             true,
	}

	proxyRecs, err := s.listProxyRecords(serverID)
	if err != nil {
		return nil, err
	}
	proxySpecs := make([]frpengine.ProxySpec, 0, len(proxyRecs))
	for _, p := range proxyRecs {
		spec, _, err := s.buildProxySpec(ctx, p, includeSecrets, true)
		if err != nil {
			return nil, err
		}
		proxySpecs = append(proxySpecs, spec)
	}

	visitorRecs, err := s.listVisitorRecords(serverID)
	if err != nil {
		return nil, err
	}
	visitorNameByID := make(map[string]string, len(visitorRecs))
	for _, v := range visitorRecs {
		visitorNameByID[v.Id] = strings.TrimSpace(v.GetString("name"))
	}
	visitorSpecs := make([]frpengine.VisitorSpec, 0, len(visitorRecs))
	for _, v := range visitorRecs {
		spec, _, err := s.buildVisitorSpec(ctx, v, visitorNameByID, includeSecrets, true)
		if err != nil {
			return nil, err
		}
		visitorSpecs = append(visitorSpecs, spec)
	}

	out, err := frpengine.ExportToml(frpengine.ExportInput{
		Server:         srvSpec,
		Proxies:        proxySpecs,
		Visitors:       visitorSpecs,
		IncludeSecrets: includeSecrets,
	})
	if err != nil {
		return nil, err
	}

	// 导出带凭据时强制记录审计日志（M3b §4 #6）
	if includeSecrets {
		s.recordAudit(ctx, audit.Event{
			Actor:  actor,
			Action: "tunnel.server.export_with_secrets",
			Target: rec.Id,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"name":            rec.GetString("name"),
				"include_secrets": true,
				"proxy_count":     len(proxySpecs),
				"visitor_count":   len(visitorSpecs),
			},
			IP: ip,
		})
	}

	return &ExportResponse{
		ServerID:       rec.Id,
		ServerName:     rec.GetString("name"),
		IncludeSecrets: includeSecrets,
		TOML:           string(out.TOML),
		CertFiles:      out.CertFiles,
	}, nil
}

// TailLogs 返回指定服务器（或 "all"）的最近日志行。
func (s *Service) TailLogs(_ context.Context, serverID, minLevel string, limit int) (*LogsResponse, error) {
	if serverID != frpengine.AllServers {
		if _, err := s.findServerRecord(serverID); err != nil {
			return nil, err
		}
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	lines, err := s.engine.TailLogs(serverID, minLevel, s.serverNameMap(), limit)
	if err != nil {
		if errors.Is(err, frpengine.ErrLogNotFound) {
			return &LogsResponse{ServerID: serverID, Lines: []string{}}, nil
		}
		return nil, err
	}
	if lines == nil {
		lines = []string{}
	}
	return &LogsResponse{
		ServerID: serverID,
		Lines:    lines,
	}, nil
}

// IssueLogTicket 为当前登录用户签发 30 秒一次性 SSE 日志流票据，避免在 EventSource URL 中传递长效 JWT。
func (s *Service) IssueLogTicket(userID string) (*LogTicketResponse, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	tok := hex.EncodeToString(raw[:])
	now := time.Now()

	s.ticketsMu.Lock()
	for k, v := range s.tickets {
		if now.After(v.expiresAt) {
			delete(s.tickets, k)
		}
	}
	s.tickets[tok] = logTicketEntry{
		userID:    userID,
		expiresAt: now.Add(logTicketTTL),
	}
	s.ticketsMu.Unlock()

	return &LogTicketResponse{
		Ticket:           tok,
		ExpiresInSeconds: int(logTicketTTL.Seconds()),
	}, nil
}

// ConsumeLogTicket 校验并一次性消费 SSE 日志流票据。
func (s *Service) ConsumeLogTicket(tok string) (string, bool) {
	clean := strings.TrimSpace(tok)
	if clean == "" {
		return "", false
	}
	now := time.Now()
	s.ticketsMu.Lock()
	defer s.ticketsMu.Unlock()
	ent, ok := s.tickets[clean]
	if !ok {
		return "", false
	}
	delete(s.tickets, clean)
	if now.After(ent.expiresAt) {
		return "", false
	}
	return ent.userID, true
}

func (s *Service) serverNameMap() map[string]string {
	out := make(map[string]string)
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPServers)
	if err != nil {
		return out
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).All(&recs); err != nil {
		return out
	}
	for _, r := range recs {
		out[r.Id] = r.GetString("name")
	}
	return out
}

// -----------------------------------------------------------------------------
// 密钥引用检查（M3a S13 / M3b §2 & Q3 #3）与密文更新通知
// -----------------------------------------------------------------------------

// FindSecretReferences 检查指定密钥 ID 是否正被任何 frp_servers、frp_proxies 或 frp_visitors 引用。
// 覆盖全部 7 个凭据引用字段：
//   - frp_servers: auth_secret, tls_client_key
//   - frp_proxies: secret_key, http_password, plugin_password, plugin_tls_key
//   - frp_visitors: secret_key
func (s *Service) FindSecretReferences(_ context.Context, secretID string) ([]string, error) {
	cleanID := strings.TrimSpace(secretID)
	if cleanID == "" {
		return nil, nil
	}
	var refs []string

	if col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPServers); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).
			Where(dbx.Or(
				dbx.HashExp{"auth_secret": cleanID},
				dbx.HashExp{"tls_client_key": cleanID},
			)).
			All(&recs); err != nil {
			return nil, err
		}
		for _, r := range recs {
			if r.GetString("auth_secret") == cleanID {
				refs = append(refs, fmt.Sprintf("frp_server:%s(%s).auth_secret", r.Id, r.GetString("name")))
			}
			if r.GetString("tls_client_key") == cleanID {
				refs = append(refs, fmt.Sprintf("frp_server:%s(%s).tls_client_key", r.Id, r.GetString("name")))
			}
		}
	}

	if col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPProxies); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).
			Where(dbx.Or(
				dbx.HashExp{"secret_key": cleanID},
				dbx.HashExp{"http_password": cleanID},
				dbx.HashExp{"plugin_password": cleanID},
				dbx.HashExp{"plugin_tls_key": cleanID},
			)).
			All(&recs); err != nil {
			return nil, err
		}
		for _, r := range recs {
			for _, field := range []string{"secret_key", "http_password", "plugin_password", "plugin_tls_key"} {
				if r.GetString(field) == cleanID {
					refs = append(refs, fmt.Sprintf("frp_proxy:%s(%s).%s", r.Id, r.GetString("name"), field))
				}
			}
		}
	}

	if col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPVisitors); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).
			Where(dbx.HashExp{"secret_key": cleanID}).
			All(&recs); err != nil {
			return nil, err
		}
		for _, r := range recs {
			refs = append(refs, fmt.Sprintf("frp_visitor:%s(%s).secret_key", r.Id, r.GetString("name")))
		}
	}

	return refs, nil
}

// NotifySecretChanged 在密钥库轮换某条 frp 密钥后，通知引用它的运行中 frpc 重新加载或重启。
func (s *Service) NotifySecretChanged(secretID string) {
	cleanID := strings.TrimSpace(secretID)
	if cleanID == "" {
		return
	}
	restartServers := make(map[string]struct{})
	reloadServers := make(map[string]struct{})

	if col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPServers); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).
			Where(dbx.Or(dbx.HashExp{"auth_secret": cleanID}, dbx.HashExp{"tls_client_key": cleanID})).
			All(&recs); err == nil {
			for _, r := range recs {
				restartServers[r.Id] = struct{}{}
			}
		}
	}
	if col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPProxies); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).
			Where(dbx.Or(
				dbx.HashExp{"secret_key": cleanID},
				dbx.HashExp{"http_password": cleanID},
				dbx.HashExp{"plugin_password": cleanID},
				dbx.HashExp{"plugin_tls_key": cleanID},
			)).
			All(&recs); err == nil {
			for _, r := range recs {
				reloadServers[r.GetString("server")] = struct{}{}
			}
		}
	}
	if col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPVisitors); err == nil {
		var recs []*core.Record
		if err := s.app.RecordQuery(col).
			Where(dbx.HashExp{"secret_key": cleanID}).
			All(&recs); err == nil {
			for _, r := range recs {
				reloadServers[r.GetString("server")] = struct{}{}
			}
		}
	}

	for srvID := range restartServers {
		if s.engine.IsRunning(srvID) {
			s.engine.RequestRestart(srvID)
		}
	}
	for srvID := range reloadServers {
		if _, already := restartServers[srvID]; already {
			continue
		}
		if s.engine.IsRunning(srvID) {
			s.engine.RequestReload(srvID)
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

func (s *Service) validateServerInput(ctx context.Context, in ServerInput, enabled bool) (ServerInput, error) {
	out := in
	out.Name = strings.TrimSpace(in.Name)
	out.ServerAddr = strings.TrimSpace(in.ServerAddr)
	out.User = strings.TrimSpace(in.User)
	out.Description = strings.TrimSpace(in.Description)
	out.TLSClientCert = strings.TrimSpace(in.TLSClientCert)
	out.TLSTrustedCA = strings.TrimSpace(in.TLSTrustedCA)

	if out.Name == "" || len(out.Name) > 128 {
		return out, fmt.Errorf("%w: server name is required (max 128 chars)", ErrInvalidInput)
	}
	if out.ServerAddr == "" || len(out.ServerAddr) > 255 {
		return out, fmt.Errorf("%w: server_addr is required", ErrInvalidInput)
	}
	if out.ServerPort == 0 {
		out.ServerPort = 7000
	}
	if out.ServerPort < 1 || out.ServerPort > 65535 {
		return out, fmt.Errorf("%w: server_port must be 1-65535", ErrInvalidInput)
	}

	am := strings.ToLower(strings.TrimSpace(in.AuthMethod))
	if am == "" {
		am = "token"
	}
	if !frpengine.AllStoredAuthMethods[am] {
		return out, fmt.Errorf("%w: unsupported auth_method %q", ErrInvalidInput, am)
	}
	out.AuthMethod = am

	proto := strings.ToLower(strings.TrimSpace(in.Transport.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	if !frpengine.AllStoredProtocols[proto] {
		return out, fmt.Errorf("%w: unsupported transport protocol %q", ErrInvalidInput, proto)
	}
	out.Transport.Protocol = proto

	if strings.TrimSpace(out.Transport.ProxyURL) != "" {
		return out, fmt.Errorf("%w: transport.proxy_url is forbidden", ErrInvalidInput)
	}

	if enabled {
		if reason := serverUnsupportedReason(out.AuthMethod, out.Transport); reason != "" {
			return out, fmt.Errorf("%w: %s", ErrUnsupportedAtRuntime, reason)
		}
	}

	// Q3：拒绝 JSON 字段中的明文凭据与公开证书字段中的私钥 PEM
	if err := checkNoPlaintextSecretsInJSON("auth_config", out.AuthConfig); err != nil {
		return out, err
	}
	if err := checkNoPlaintextSecretsInJSON("metadatas", stringMapToAny(out.Metadatas)); err != nil {
		return out, err
	}
	if err := checkNoPrivateKeyInPublicPEM("tls_client_cert", out.TLSClientCert); err != nil {
		return out, err
	}
	if err := checkNoPrivateKeyInPublicPEM("tls_trusted_ca", out.TLSTrustedCA); err != nil {
		return out, err
	}

	// 校验密钥库引用作用域（仅允许 kind="frp"）
	authSec, err := s.validateFRPSecretRef(ctx, "auth_secret", out.AuthSecret)
	if err != nil {
		return out, err
	}
	out.AuthSecret = authSec

	tlsKeySec, err := s.validateFRPSecretRef(ctx, "tls_client_key", out.TLSClientKey)
	if err != nil {
		return out, err
	}
	out.TLSClientKey = tlsKeySec

	if out.AuthConfig == nil {
		out.AuthConfig = map[string]any{}
	}
	if out.Metadatas == nil {
		out.Metadatas = map[string]string{}
	}
	if out.LogConfig.Level == "" {
		out.LogConfig.Level = "info"
	}
	if out.LogConfig.MaxDays <= 0 {
		out.LogConfig.MaxDays = 3
	}
	return out, nil
}

func (s *Service) validateProxyInput(ctx context.Context, in ProxyInput, enabled bool) (ProxyInput, error) {
	return s.validateProxyInputCore(ctx, in, enabled, false)
}

func (s *Service) validateProxyInputCore(ctx context.Context, in ProxyInput, enabled, fromImport bool) (ProxyInput, error) {
	out := in
	out.Name = strings.TrimSpace(in.Name)
	out.ProxyType = strings.ToLower(strings.TrimSpace(in.ProxyType))
	if out.ProxyType == "" {
		out.ProxyType = "tcp"
	}
	out.LocalIP = strings.TrimSpace(in.LocalIP)
	out.Subdomain = strings.TrimSpace(in.Subdomain)
	out.Description = strings.TrimSpace(in.Description)

	if out.Name == "" || len(out.Name) > 128 {
		return out, fmt.Errorf("%w: proxy name is required (max 128 chars)", ErrInvalidInput)
	}
	if !frpengine.AllStoredProxyTypes[out.ProxyType] {
		return out, fmt.Errorf("%w: unsupported proxy_type %q", ErrInvalidInput, out.ProxyType)
	}
	if out.LocalPort < 0 || out.LocalPort > 65535 {
		return out, fmt.Errorf("%w: local_port must be 0-65535", ErrInvalidInput)
	}
	if out.RemotePort < 0 || out.RemotePort > 65535 {
		return out, fmt.Errorf("%w: remote_port must be 0-65535", ErrInvalidInput)
	}

	// Q1 #4：API 校验时始终拒绝域名 local_ip；导入遇域名时已设为 enabled=false（由导入层标记禁用并提示）
	if out.LocalIP != "" && (!fromImport || enabled) {
		if err := frpengine.ValidateLocalTargetHost(out.LocalIP); err != nil {
			return out, fmt.Errorf("%w: local_ip: %v", ErrInvalidInput, err)
		}
	}

	// M1：在凭据/字段校验前统一按去下划线/连字符并转小写规整键名，防止大小写变体绕过 localAddr/crtPath 等校验。
	var err error
	if len(out.Transport) > 0 {
		out.Transport, err = frpengine.CanonicalizeTransportMap(out.Transport)
		if err != nil {
			return out, fmt.Errorf("%w: transport: %v", ErrInvalidInput, err)
		}
	}
	if len(out.Plugin) > 0 {
		out.Plugin, err = frpengine.CanonicalizePluginMap(out.Plugin)
		if err != nil {
			return out, fmt.Errorf("%w: plugin: %v", ErrInvalidInput, err)
		}
	}
	if len(out.HealthCheck) > 0 {
		out.HealthCheck, err = frpengine.CanonicalizeHealthCheckMap(out.HealthCheck)
		if err != nil {
			return out, fmt.Errorf("%w: health_check: %v", ErrInvalidInput, err)
		}
	}
	if len(out.Options) > 0 {
		out.Options, err = frpengine.CanonicalizeOptionsMap(out.Options)
		if err != nil {
			return out, fmt.Errorf("%w: options: %v", ErrInvalidInput, err)
		}
	}

	// Q3：严禁 JSON 字段携带明文凭据（不回显哨兵值，API 与导入共享同一校验，review-1 B4）
	if err := checkNoPlaintextSecretsInJSON("transport", out.Transport); err != nil {
		return out, err
	}
	if err := checkNoPlaintextSecretsInJSON("plugin", out.Plugin); err != nil {
		return out, err
	}
	if err := checkNoPlaintextSecretsInJSON("health_check", out.HealthCheck); err != nil {
		return out, err
	}
	if err := checkNoPlaintextSecretsInJSON("options", out.Options); err != nil {
		return out, err
	}

	// 校验插件字段：localAddr 仅接受 IP/localhost；static_file localPath 必须绝对路径；crtPath 只接受 CERTIFICATE PEM（B5/M1）
	if len(out.Plugin) > 0 {
		if rawType, ok := out.Plugin["type"].(string); ok && strings.TrimSpace(rawType) != "" {
			pt := strings.ToLower(strings.TrimSpace(rawType))
			out.Plugin["type"] = pt
			if !frpengine.AllStoredPlugins[pt] {
				return out, fmt.Errorf("%w: unsupported plugin type %q", ErrInvalidInput, pt)
			}
			if pt == "static_file" && (!fromImport || enabled) {
				lp, _ := out.Plugin["localPath"].(string)
				lp = strings.TrimSpace(lp)
				if lp == "" || !filepath.IsAbs(lp) {
					return out, fmt.Errorf("%w: static_file plugin requires an absolute localPath", ErrInvalidInput)
				}
			}
		}
		if rawAddr, ok := out.Plugin["localAddr"].(string); ok && strings.TrimSpace(rawAddr) != "" && (!fromImport || enabled) {
			if err := frpengine.ValidateLocalAddr(rawAddr); err != nil {
				return out, fmt.Errorf("%w: plugin.localAddr: %v", ErrInvalidInput, err)
			}
		}
		if rawCrt, ok := out.Plugin["crtPath"].(string); ok && strings.Contains(strings.ToUpper(rawCrt), "-----BEGIN") {
			if err := checkNoPrivateKeyInPublicPEM("plugin.crtPath", rawCrt); err != nil {
				return out, err
			}
		}
	}

	if enabled {
		if reason := proxyUnsupportedReason(out.ProxyType, out.LocalIP, out.Plugin); reason != "" {
			return out, fmt.Errorf("%w: %s", ErrUnsupportedAtRuntime, reason)
		}
	}

	// 校验全部 4 个代理凭据引用（Q3）
	if out.SecretKey, err = s.validateFRPSecretRef(ctx, "secret_key", out.SecretKey); err != nil {
		return out, err
	}
	if out.HTTPPassword, err = s.validateFRPSecretRef(ctx, "http_password", out.HTTPPassword); err != nil {
		return out, err
	}
	if out.PluginPassword, err = s.validateFRPSecretRef(ctx, "plugin_password", out.PluginPassword); err != nil {
		return out, err
	}
	if out.PluginTLSKey, err = s.validateFRPSecretRef(ctx, "plugin_tls_key", out.PluginTLSKey); err != nil {
		return out, err
	}

	// 若未启用（或属于 Q1 禁用但保留模型的类型），跳过运行期 frp 校验；否则用 BuildProxyConfig 做完整结构校验
	if enabled {
		spec := frpengine.ProxySpec{
			ID:             "validate",
			Name:           out.Name,
			ProxyType:      out.ProxyType,
			LocalIP:        out.LocalIP,
			LocalPort:      out.LocalPort,
			RemotePort:     out.RemotePort,
			Subdomain:      out.Subdomain,
			CustomDomains:  out.CustomDomains,
			Transport:      out.Transport,
			Plugin:         out.Plugin,
			AllowUsers:     out.AllowUsers,
			HealthCheck:    out.HealthCheck,
			Options:        out.Options,
			SecretKey:      placeholderIfSet(out.SecretKey),
			HTTPPassword:   placeholderIfSet(out.HTTPPassword),
			PluginPassword: placeholderIfSet(out.PluginPassword),
			PluginTLSKey:   placeholderIfSet(out.PluginTLSKey),
		}
		if _, err := frpengine.BuildProxyConfig(spec); err != nil {
			return out, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
	}

	if out.CustomDomains == nil {
		out.CustomDomains = []string{}
	}
	if out.AllowUsers == nil {
		out.AllowUsers = []string{}
	}
	if out.Transport == nil {
		out.Transport = map[string]any{}
	}
	if out.Plugin == nil {
		out.Plugin = map[string]any{}
	}
	if out.HealthCheck == nil {
		out.HealthCheck = map[string]any{}
	}
	if out.Options == nil {
		out.Options = map[string]any{}
	}
	return out, nil
}

func (s *Service) validateVisitorInput(ctx context.Context, serverID, selfID string, in VisitorInput, enabled bool) (VisitorInput, error) {
	return s.validateVisitorInputCore(ctx, serverID, selfID, in, enabled, false)
}

func (s *Service) validateVisitorInputCore(ctx context.Context, serverID, selfID string, in VisitorInput, enabled, fromImport bool) (VisitorInput, error) {
	out := in
	out.Name = strings.TrimSpace(in.Name)
	out.VisitorType = strings.ToLower(strings.TrimSpace(in.VisitorType))
	out.ServerName = strings.TrimSpace(in.ServerName)
	out.ServerUser = strings.TrimSpace(in.ServerUser)
	out.BindAddr = strings.TrimSpace(in.BindAddr)
	out.FallbackTo = strings.TrimSpace(in.FallbackTo)
	out.Description = strings.TrimSpace(in.Description)

	if out.Name == "" || len(out.Name) > 128 {
		return out, fmt.Errorf("%w: visitor name is required (max 128 chars)", ErrInvalidInput)
	}
	if !frpengine.AllStoredVisitorTypes[out.VisitorType] {
		return out, fmt.Errorf("%w: unsupported visitor_type %q", ErrInvalidInput, out.VisitorType)
	}
	if out.ServerName == "" {
		return out, fmt.Errorf("%w: server_name is required", ErrInvalidInput)
	}
	if out.BindPort < -1 || out.BindPort > 65535 {
		return out, fmt.Errorf("%w: bind_port must be -1..65535", ErrInvalidInput)
	}
	if out.BindAddr != "" && (!fromImport || enabled) {
		if err := frpengine.ValidateLocalTargetHost(out.BindAddr); err != nil {
			return out, fmt.Errorf("%w: bind_addr: %v", ErrInvalidInput, err)
		}
	}
	var err error
	if len(out.Transport) > 0 {
		out.Transport, err = frpengine.CanonicalizeTransportMap(out.Transport)
		if err != nil {
			return out, fmt.Errorf("%w: transport: %v", ErrInvalidInput, err)
		}
	}
	if err := checkNoPlaintextSecretsInJSON("transport", out.Transport); err != nil {
		return out, err
	}
	if enabled {
		if reason := visitorUnsupportedReason(out.VisitorType, out.BindAddr); reason != "" {
			return out, fmt.Errorf("%w: %s", ErrUnsupportedAtRuntime, reason)
		}
	}

	if out.SecretKey, err = s.validateFRPSecretRef(ctx, "secret_key", out.SecretKey); err != nil {
		return out, err
	}

	if out.FallbackTo != "" && serverID != "" {
		if out.FallbackTo == selfID && selfID != "" {
			return out, fmt.Errorf("%w: visitor cannot fallback to itself", ErrInvalidInput)
		}
		target, err := s.findVisitorRecord(out.FallbackTo)
		if err != nil || target.GetString("server") != serverID {
			return out, fmt.Errorf("%w: fallback_to must reference a visitor on the same server", ErrInvalidInput)
		}
	}

	if out.Transport == nil {
		out.Transport = map[string]any{}
	}
	return out, nil
}

// -----------------------------------------------------------------------------
// 数据库记录读写与转换辅助
// -----------------------------------------------------------------------------

func (s *Service) findServerRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(migrations.CollectionFRPServers, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) findProxyRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(migrations.CollectionFRPProxies, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) findVisitorRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(migrations.CollectionFRPVisitors, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) listProxyRecords(serverID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPProxies)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"server": serverID}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	return recs, nil
}

func (s *Service) listVisitorRecords(serverID string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionFRPVisitors)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"server": serverID}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	return recs, nil
}

func (s *Service) ensureUniqueServerName(name, excludeID string) error {
	exprs := []dbx.Expression{dbx.HashExp{"name": name}}
	if excludeID != "" {
		exprs = append(exprs, dbx.Not(dbx.HashExp{"id": excludeID}))
	}
	recs, err := s.app.FindAllRecords(migrations.CollectionFRPServers, exprs...)
	if err != nil {
		return err
	}
	if len(recs) > 0 {
		return fmt.Errorf("%w: server name %q already exists", ErrConflict, name)
	}
	return nil
}

func ensureUniqueProxyNameTx(txApp core.App, serverID, name, excludeID string) error {
	exprs := []dbx.Expression{dbx.HashExp{"server": serverID, "name": name}}
	if excludeID != "" {
		exprs = append(exprs, dbx.Not(dbx.HashExp{"id": excludeID}))
	}
	recs, err := txApp.FindAllRecords(migrations.CollectionFRPProxies, exprs...)
	if err != nil {
		return err
	}
	if len(recs) > 0 {
		return fmt.Errorf("%w: proxy name %q already exists on this server", ErrConflict, name)
	}
	return nil
}

func ensureUniqueVisitorNameTx(txApp core.App, serverID, name, excludeID string) error {
	exprs := []dbx.Expression{dbx.HashExp{"server": serverID, "name": name}}
	if excludeID != "" {
		exprs = append(exprs, dbx.Not(dbx.HashExp{"id": excludeID}))
	}
	recs, err := txApp.FindAllRecords(migrations.CollectionFRPVisitors, exprs...)
	if err != nil {
		return err
	}
	if len(recs) > 0 {
		return fmt.Errorf("%w: visitor name %q already exists on this server", ErrConflict, name)
	}
	return nil
}

func applyServerFields(rec *core.Record, in ServerInput, enabled, autoStart bool) {
	rec.Set("name", in.Name)
	rec.Set("agent", strings.TrimSpace(in.AgentID))
	rec.Set("server_addr", in.ServerAddr)
	rec.Set("server_port", in.ServerPort)
	rec.Set("user", in.User)
	rec.Set("auth_method", in.AuthMethod)
	rec.Set("auth_secret", in.AuthSecret)
	rec.Set("auth_config", mustJSON(in.AuthConfig))
	rec.Set("transport", mustJSON(in.Transport))
	rec.Set("log_config", mustJSON(in.LogConfig))
	rec.Set("metadatas", mustJSON(in.Metadatas))
	rec.Set("tls_client_key", in.TLSClientKey)
	rec.Set("tls_client_cert", in.TLSClientCert)
	rec.Set("tls_trusted_ca", in.TLSTrustedCA)
	rec.Set("tls_insecure_skip_verify", in.TLSInsecureSkipVerify)
	rec.Set("description", in.Description)
	rec.Set("enabled", enabled)
	rec.Set("auto_start", autoStart)
}

// serverConfigCols 构造仅含配置列的 SQL 更新集（不碰 status / last_error / bound_local_ip，仅在地址变化时清空 resolved_*）。
func serverConfigCols(in ServerInput, enabled, autoStart, addrChanged bool) map[string]any {
	cols := map[string]any{
		"name":                     in.Name,
		"agent":                    strings.TrimSpace(in.AgentID),
		"server_addr":              in.ServerAddr,
		"server_port":              in.ServerPort,
		"user":                     in.User,
		"auth_method":              in.AuthMethod,
		"auth_secret":              in.AuthSecret,
		"auth_config":              mustJSON(in.AuthConfig),
		"transport":                mustJSON(in.Transport),
		"log_config":               mustJSON(in.LogConfig),
		"metadatas":                mustJSON(in.Metadatas),
		"tls_client_key":           in.TLSClientKey,
		"tls_client_cert":          in.TLSClientCert,
		"tls_trusted_ca":           in.TLSTrustedCA,
		"tls_insecure_skip_verify": in.TLSInsecureSkipVerify,
		"description":              in.Description,
		"enabled":                  enabled,
		"auto_start":               autoStart,
	}
	if addrChanged {
		cols["resolved_ips"] = "[]"
		cols["resolved_at"] = ""
	}
	return cols
}

func applyProxyFields(rec *core.Record, in ProxyInput, enabled bool) {
	rec.Set("name", in.Name)
	rec.Set("proxy_type", in.ProxyType)
	rec.Set("local_ip", in.LocalIP)
	rec.Set("local_port", in.LocalPort)
	rec.Set("remote_port", in.RemotePort)
	rec.Set("subdomain", in.Subdomain)
	rec.Set("custom_domains", mustJSON(in.CustomDomains))
	rec.Set("transport", mustJSON(in.Transport))
	rec.Set("plugin", mustJSON(in.Plugin))
	rec.Set("secret_key", in.SecretKey)
	rec.Set("http_password", in.HTTPPassword)
	rec.Set("plugin_password", in.PluginPassword)
	rec.Set("plugin_tls_key", in.PluginTLSKey)
	rec.Set("allow_users", mustJSON(in.AllowUsers))
	rec.Set("health_check", mustJSON(in.HealthCheck))
	rec.Set("options", mustJSON(in.Options))
	rec.Set("description", in.Description)
	rec.Set("enabled", enabled)
}

// proxyConfigCols 构造仅含配置列的 SQL 更新集（enabled=true 时不碰 boot_status / last_error，避免覆写 OnProxiesObserved 回调）。
func proxyConfigCols(in ProxyInput, enabled bool) map[string]any {
	cols := map[string]any{
		"name":            in.Name,
		"proxy_type":      in.ProxyType,
		"local_ip":        in.LocalIP,
		"local_port":      in.LocalPort,
		"remote_port":     in.RemotePort,
		"subdomain":       in.Subdomain,
		"custom_domains":  mustJSON(in.CustomDomains),
		"transport":       mustJSON(in.Transport),
		"plugin":          mustJSON(in.Plugin),
		"secret_key":      in.SecretKey,
		"http_password":   in.HTTPPassword,
		"plugin_password": in.PluginPassword,
		"plugin_tls_key":  in.PluginTLSKey,
		"allow_users":     mustJSON(in.AllowUsers),
		"health_check":    mustJSON(in.HealthCheck),
		"options":         mustJSON(in.Options),
		"description":     in.Description,
		"enabled":         enabled,
	}
	if !enabled {
		cols["boot_status"] = "offline"
		cols["last_error"] = ""
	}
	return cols
}

func applyVisitorFields(rec *core.Record, in VisitorInput, enabled bool) {
	rec.Set("name", in.Name)
	rec.Set("visitor_type", in.VisitorType)
	rec.Set("server_name", in.ServerName)
	rec.Set("server_user", in.ServerUser)
	rec.Set("secret_key", in.SecretKey)
	rec.Set("bind_addr", in.BindAddr)
	rec.Set("bind_port", in.BindPort)
	rec.Set("keep_tunnel_open", in.KeepTunnelOpen)
	rec.Set("fallback_to", in.FallbackTo)
	rec.Set("fallback_timeout_ms", in.FallbackTimeoutMs)
	rec.Set("transport", mustJSON(in.Transport))
	rec.Set("description", in.Description)
	rec.Set("enabled", enabled)
}

func (s *Service) buildAuthSpec(ctx context.Context, rec *core.Record, resolveSecrets bool) (frpengine.AuthSpec, string, error) {
	am := strings.ToLower(strings.TrimSpace(rec.GetString("auth_method")))
	if am == "" {
		am = "token"
	}
	cfg := decodeJSONMap(rec, "auth_config")
	spec := frpengine.AuthSpec{
		Method: am,
	}
	if rawScopes, ok := cfg["additional_scopes"]; ok {
		spec.AdditionalScopes = toStringSlice(rawScopes)
	} else if rawScopes, ok := cfg["additionalScopes"]; ok {
		spec.AdditionalScopes = toStringSlice(rawScopes)
	}
	spec.OIDCClientID = firstString(cfg, "oidc_client_id", "clientID", "client_id")
	spec.OIDCAudience = firstString(cfg, "oidc_audience", "audience")
	spec.OIDCScope = firstString(cfg, "oidc_scope", "scope")
	spec.OIDCTokenEndpointURL = firstString(cfg, "oidc_token_endpoint_url", "tokenEndpointURL", "token_endpoint_url")
	spec.OIDCTrustedCAPEM = firstString(cfg, "oidc_trusted_ca", "trustedCaFile", "trusted_ca")
	if v, ok := cfg["oidc_insecure_skip_verify"].(bool); ok {
		spec.OIDCInsecureSkipVerify = v
	} else if v, ok := cfg["insecureSkipVerify"].(bool); ok {
		spec.OIDCInsecureSkipVerify = v
	}
	if rawParams, ok := cfg["oidc_additional_params"].(map[string]any); ok {
		spec.OIDCAdditionalParams = anyMapToStringMap(rawParams)
	} else if rawParams, ok := cfg["additionalEndpointParams"].(map[string]any); ok {
		spec.OIDCAdditionalParams = anyMapToStringMap(rawParams)
	}

	secVal := ""
	secID := strings.TrimSpace(rec.GetString("auth_secret"))
	if secID != "" && am != "none" {
		if resolveSecrets {
			val, err := s.resolveFRPSecret(ctx, secID)
			if err != nil {
				return spec, "", fmt.Errorf("resolve auth_secret: %w", err)
			}
			secVal = val
		} else {
			secVal = frpengine.RedactedValue
		}
		if am == "oidc" {
			spec.OIDCClientSecret = secVal
		} else {
			spec.Token = secVal
		}
	}
	return spec, secVal, nil
}

func (s *Service) buildProxySpec(ctx context.Context, p *core.Record, resolveSecrets, forExport bool) (frpengine.ProxySpec, []string, error) {
	var sentinels []string
	getSec := func(field string) (string, error) {
		id := strings.TrimSpace(p.GetString(field))
		if id == "" {
			return "", nil
		}
		if !resolveSecrets {
			return frpengine.RedactedValue, nil
		}
		val, err := s.resolveFRPSecret(ctx, id)
		if err != nil {
			return "", fmt.Errorf("resolve proxy %s: %w", field, err)
		}
		sentinels = append(sentinels, val)
		return val, nil
	}

	secKey, err := getSec("secret_key")
	if err != nil {
		return frpengine.ProxySpec{}, nil, err
	}
	httpPwd, err := getSec("http_password")
	if err != nil {
		return frpengine.ProxySpec{}, nil, err
	}
	plugPwd, err := getSec("plugin_password")
	if err != nil {
		return frpengine.ProxySpec{}, nil, err
	}
	plugKey, err := getSec("plugin_tls_key")
	if err != nil {
		return frpengine.ProxySpec{}, nil, err
	}

	return frpengine.ProxySpec{
		ID:             p.Id,
		Name:           strings.TrimSpace(p.GetString("name")),
		ProxyType:      strings.TrimSpace(p.GetString("proxy_type")),
		LocalIP:        strings.TrimSpace(p.GetString("local_ip")),
		LocalPort:      p.GetInt("local_port"),
		RemotePort:     p.GetInt("remote_port"),
		Subdomain:      strings.TrimSpace(p.GetString("subdomain")),
		CustomDomains:  decodeStringSlice(p, "custom_domains"),
		Transport:      decodeJSONMap(p, "transport"),
		Plugin:         decodeJSONMap(p, "plugin"),
		SecretKey:      secKey,
		HTTPPassword:   httpPwd,
		PluginPassword: plugPwd,
		PluginTLSKey:   plugKey,
		AllowUsers:     decodeStringSlice(p, "allow_users"),
		HealthCheck:    decodeJSONMap(p, "health_check"),
		Options:        decodeJSONMap(p, "options"),
		ForExport:      forExport,
	}, sentinels, nil
}

func (s *Service) buildVisitorSpec(ctx context.Context, v *core.Record, visitorNameByID map[string]string, resolveSecrets, forExport bool) (frpengine.VisitorSpec, []string, error) {
	var sentinels []string
	secKey := ""
	if id := strings.TrimSpace(v.GetString("secret_key")); id != "" {
		if resolveSecrets {
			val, err := s.resolveFRPSecret(ctx, id)
			if err != nil {
				return frpengine.VisitorSpec{}, nil, fmt.Errorf("resolve visitor secret_key: %w", err)
			}
			secKey = val
			sentinels = append(sentinels, val)
		} else {
			secKey = frpengine.RedactedValue
		}
	}

	fallbackName := ""
	if fbID := strings.TrimSpace(v.GetString("fallback_to")); fbID != "" {
		fallbackName = visitorNameByID[fbID]
	}

	return frpengine.VisitorSpec{
		ID:                v.Id,
		Name:              strings.TrimSpace(v.GetString("name")),
		VisitorType:       strings.TrimSpace(v.GetString("visitor_type")),
		ServerName:        strings.TrimSpace(v.GetString("server_name")),
		ServerUser:        strings.TrimSpace(v.GetString("server_user")),
		SecretKey:         secKey,
		BindAddr:          strings.TrimSpace(v.GetString("bind_addr")),
		BindPort:          v.GetInt("bind_port"),
		KeepTunnelOpen:    v.GetBool("keep_tunnel_open"),
		FallbackToName:    fallbackName,
		FallbackTimeoutMs: v.GetInt("fallback_timeout_ms"),
		Transport:         decodeJSONMap(v, "transport"),
		ForExport:         forExport,
	}, sentinels, nil
}

func (s *Service) recordToServerDTO(r *core.Record) ServerDTO {
	tr := decodeTransportSpec(r)
	am := r.GetString("auth_method")

	proxies, _ := s.listProxyRecords(r.Id)
	onlineCount := 0
	for _, p := range proxies {
		if p.GetString("boot_status") == "online" {
			onlineCount++
		}
	}
	visitors, _ := s.listVisitorRecords(r.Id)

	status := r.GetString("status")
	if status == "" {
		status = string(frpengine.ServerStateStopped)
	}
	boundIP := r.GetString("bound_local_ip")
	if liveIP := s.engine.BoundLocalIP(r.Id); liveIP != "" {
		boundIP = liveIP
	}

	rawCert := r.GetString("tls_client_cert")
	rawCA := r.GetString("tls_trusted_ca")
	insecureSkip := r.GetBool("tls_insecure_skip_verify")
	agentID := strings.TrimSpace(r.GetString("agent"))
	agentName := ""
	agentCAChangedAt := ""
	if agentID != "" {
		if prov := s.getAgentProvider(); prov != nil {
			if spec, err := prov.ResolveLinkedServerConfig(context.Background(), agentID); err == nil && spec != nil {
				agentName = spec.AgentName
				agentCAChangedAt = spec.FRPSCAChangedAt
			}
		}
	}

	return ServerDTO{
		ID:                    r.Id,
		Name:                  r.GetString("name"),
		ServerAddr:            r.GetString("server_addr"),
		ServerPort:            r.GetInt("server_port"),
		User:                  r.GetString("user"),
		AuthMethod:            am,
		AuthSecret:            r.GetString("auth_secret"),
		AuthConfig:            decodeJSONMap(r, "auth_config"),
		Transport:             tr,
		LogConfig:             decodeLogSpec(r),
		Metadatas:             decodeStringMap(r, "metadatas"),
		TLSClientKey:          r.GetString("tls_client_key"),
		TLSClientCert:         frpengine.RedactPublicPEM(rawCert),
		TLSTrustedCA:          frpengine.RedactPublicPEM(rawCA),
		TLSInsecureSkipVerify: insecureSkip,
		TLSUnverified:         isServerTLSUnverified(tr, rawCA, insecureSkip),
		Description:           r.GetString("description"),
		Enabled:               r.GetBool("enabled"),
		AutoStart:             r.GetBool("auto_start"),
		OwnedBy:               r.GetString("owned_by"),
		AgentID:               agentID,
		AgentName:             agentName,
		AgentFRPSCAChangedAt:  agentCAChangedAt,
		Status:                status,
		LastError:             r.GetString("last_error"),
		ResolvedIPs:           decodeStringSlice(r, "resolved_ips"),
		ResolvedAt:            r.GetString("resolved_at"),
		BoundLocalIP:          boundIP,
		ProxyCount:            len(proxies),
		OnlineProxyCount:      onlineCount,
		VisitorCount:          len(visitors),
		UnsupportedReason:     serverUnsupportedReason(am, tr),
		Created:               r.GetString("created"),
		Updated:               r.GetString("updated"),
	}
}

func (s *Service) recordToProxyDTO(r *core.Record) ProxyDTO {
	plug := frpengine.RedactPrivateKeyPEMInMap(decodeJSONMap(r, "plugin"))
	boot := r.GetString("boot_status")
	if boot == "" {
		boot = "offline"
	}
	return ProxyDTO{
		ID:                r.Id,
		ServerID:          r.GetString("server"),
		Name:              r.GetString("name"),
		ProxyType:         r.GetString("proxy_type"),
		LocalIP:           r.GetString("local_ip"),
		LocalPort:         r.GetInt("local_port"),
		RemotePort:        r.GetInt("remote_port"),
		Subdomain:         r.GetString("subdomain"),
		CustomDomains:     decodeStringSlice(r, "custom_domains"),
		Transport:         decodeJSONMap(r, "transport"),
		Plugin:            plug,
		SecretKey:         r.GetString("secret_key"),
		HTTPPassword:      r.GetString("http_password"),
		PluginPassword:    r.GetString("plugin_password"),
		PluginTLSKey:      r.GetString("plugin_tls_key"),
		AllowUsers:        decodeStringSlice(r, "allow_users"),
		HealthCheck:       decodeJSONMap(r, "health_check"),
		Options:           decodeJSONMap(r, "options"),
		Description:       r.GetString("description"),
		Enabled:           r.GetBool("enabled"),
		BootStatus:        boot,
		LastError:         r.GetString("last_error"),
		OwnedBy:           r.GetString("owned_by"),
		UnsupportedReason: proxyUnsupportedReason(r.GetString("proxy_type"), r.GetString("local_ip"), plug),
		Created:           r.GetString("created"),
		Updated:           r.GetString("updated"),
	}
}

func (s *Service) recordToVisitorDTO(r *core.Record) VisitorDTO {
	return VisitorDTO{
		ID:                r.Id,
		ServerID:          r.GetString("server"),
		Name:              r.GetString("name"),
		VisitorType:       r.GetString("visitor_type"),
		ServerName:        r.GetString("server_name"),
		ServerUser:        r.GetString("server_user"),
		SecretKey:         r.GetString("secret_key"),
		BindAddr:          r.GetString("bind_addr"),
		BindPort:          r.GetInt("bind_port"),
		KeepTunnelOpen:    r.GetBool("keep_tunnel_open"),
		FallbackTo:        r.GetString("fallback_to"),
		FallbackTimeoutMs: r.GetInt("fallback_timeout_ms"),
		Transport:         decodeJSONMap(r, "transport"),
		Description:       r.GetString("description"),
		Enabled:           r.GetBool("enabled"),
		OwnedBy:           r.GetString("owned_by"),
		UnsupportedReason: visitorUnsupportedReason(r.GetString("visitor_type"), r.GetString("bind_addr")),
		Created:           r.GetString("created"),
		Updated:           r.GetString("updated"),
	}
}

func (s *Service) recordAudit(ctx context.Context, ev audit.Event) {
	if s.audit == nil {
		return
	}
	_ = s.audit.Record(ctx, ev)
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

func collectServerSecretIDs(srv *core.Record, proxies, visitors []*core.Record) []string {
	ids := []string{
		srv.GetString("auth_secret"),
		srv.GetString("tls_client_key"),
	}
	for _, p := range proxies {
		ids = append(ids, proxySecretIDs(p)...)
	}
	for _, v := range visitors {
		ids = append(ids, v.GetString("secret_key"))
	}
	return dedupeNonEmpty(ids)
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

func truncateErr(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 1800 {
		return s[:1800]
	}
	return s
}

func mapSaveError(err error, uniqueMsg string) error {
	if err == nil {
		return nil
	}
	var ve *ValidationError
	if errors.As(err, &ve) {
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
