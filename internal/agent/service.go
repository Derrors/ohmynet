package agent

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/mihomo/managed"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type coreRecordAlias = core.Record

// SecretStore 定义 agent 模块所需的密钥库接口（支持测试注入写库失败场景，§7 #3）。
type SecretStore interface {
	Create(ctx context.Context, actor, ip string, in secret.CreateInput) (*secret.Metadata, error)
	Update(ctx context.Context, actor, ip, id string, in secret.UpdateInput) (*secret.Metadata, error)
	Delete(ctx context.Context, actor, ip, id string) error
	Get(ctx context.Context, id string) (*secret.Metadata, error)
	Resolve(ctx context.Context, id string) (string, error)
}

// MihomoOwnerSyncer 定义 agent 同步 mihomo TUN 排除（agent:<id>）的最小接口（D7）。
type MihomoOwnerSyncer interface {
	OwnerSync(ctx context.Context, actor, owner string, entries []managed.OwnerEntrySpec) (*managed.OwnerSyncResult, error)
	ListOwnersByPrefix(ctx context.Context, prefix string) ([]string, error)
}

// ServiceConfig 配置 ohmynet 侧 agent 管理服务。
type ServiceConfig struct {
	App             core.App
	NetMgr          *netx.Manager
	Secrets         SecretStore
	Snapshots       snapshot.Store
	Executor        *reconcile.Executor
	MihomoManaged   MihomoOwnerSyncer
	Audit           audit.Recorder
	Logger          *slog.Logger
	Now             func() time.Time
	PollInterval    time.Duration
	ResolveInterval time.Duration
	ResolveHostFunc func(ctx context.Context, host string) ([]netip.Addr, error)
}

type agentRefMutex struct {
	mu   sync.Mutex
	refs int
}

// Service 管理已配对 VPS agent、frps Reconciler、定时巡检、CA 变更联动与 TUN 排除同步。
type Service struct {
	app             core.App
	netMgr          *netx.Manager
	client          *Client
	secrets         SecretStore
	snapshots       snapshot.Store
	executor        *reconcile.Executor
	mihomoManaged   MihomoOwnerSyncer
	audit           audit.Recorder
	logger          *slog.Logger
	now             func() time.Time
	pollInterval    time.Duration
	resolveInterval time.Duration
	resolveHostFn   func(ctx context.Context, host string) ([]netip.Addr, error)

	locksMu    sync.Mutex
	agentLocks map[string]*agentRefMutex

	linkLocksMu    sync.Mutex
	agentLinkLocks map[string]*agentRefMutex // S4: 仅用于序列化 DeleteAgent 与 tunnel 关联操作（锁序：agentLock -> serverLock -> linkLock）

	plansMu sync.Mutex
	plans   map[string]*cachedFRPSPlan

	applyPlanMu     sync.Mutex
	activeApplyPlan map[string]*cachedFRPSPlan

	hooksMu             sync.RWMutex
	frpServerRefChecker func(ctx context.Context, agentID string) ([]string, error)
	onFRPSConfigApplied func(ctx context.Context, agentID string)

	schedMu     sync.Mutex
	schedCancel context.CancelFunc
	schedDone   chan struct{}
}

// NewService 创建 agent 服务实例。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.App == nil {
		return nil, errors.New("agent service requires app")
	}
	if cfg.NetMgr == nil {
		return nil, errors.New("agent service requires netx manager")
	}
	if cfg.Secrets == nil {
		return nil, errors.New("agent service requires secrets store")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	pollInt := cfg.PollInterval
	if pollInt <= 0 {
		pollInt = DefaultPollInterval
	}
	resolveInt := cfg.ResolveInterval
	if resolveInt <= 0 {
		resolveInt = DefaultResolveInterval
	}
	return &Service{
		app:             cfg.App,
		netMgr:          cfg.NetMgr,
		client:          NewClient(cfg.NetMgr),
		secrets:         cfg.Secrets,
		snapshots:       cfg.Snapshots,
		executor:        cfg.Executor,
		mihomoManaged:   cfg.MihomoManaged,
		audit:           cfg.Audit,
		logger:          logger,
		now:             nowFn,
		pollInterval:    pollInt,
		resolveInterval: resolveInt,
		resolveHostFn:   cfg.ResolveHostFunc,
		agentLocks:      make(map[string]*agentRefMutex),
		agentLinkLocks:  make(map[string]*agentRefMutex),
		plans:           make(map[string]*cachedFRPSPlan),
		activeApplyPlan: make(map[string]*cachedFRPSPlan),
	}, nil
}

// SetFRPServerRefChecker 注入删除 agent 前检查关联 frp_servers 的回调（Q4 #1，遵循模块边界）。
func (s *Service) SetFRPServerRefChecker(fn func(ctx context.Context, agentID string) ([]string, error)) {
	s.hooksMu.Lock()
	s.frpServerRefChecker = fn
	s.hooksMu.Unlock()
}

// SetOnFRPSConfigApplied 注入 agent frps 配置或 CA 更新成功后的回调，用于联动热加载关联 frpc（§5.2、Q1 #4）。
func (s *Service) SetOnFRPSConfigApplied(fn func(ctx context.Context, agentID string)) {
	s.hooksMu.Lock()
	s.onFRPSConfigApplied = fn
	s.hooksMu.Unlock()
}

func (s *Service) notifyFRPSConfigApplied(ctx context.Context, agentID string) {
	s.hooksMu.RLock()
	fn := s.onFRPSConfigApplied
	s.hooksMu.RUnlock()
	if fn != nil {
		fn(ctx, agentID)
	}
}

func (s *Service) lockAgent(agentID string) func() {
	return lockRefMutex(&s.locksMu, s.agentLocks, agentID)
}

// LockAgentLink 获取指定 agent 的关联引用互斥锁（S4）：
// 用于串行化 DeleteAgent 的引用校验+删除与 tunnel CreateServer/UpdateServer 关联操作，
// 严格遵守锁序 agentLock -> serverLock -> linkLock，防止并发绕过 409 关联保护且绝不死锁。
func (s *Service) LockAgentLink(agentID string) func() {
	cleanID := strings.TrimSpace(agentID)
	if cleanID == "" {
		return func() {}
	}
	return lockRefMutex(&s.linkLocksMu, s.agentLinkLocks, cleanID)
}

func lockRefMutex(mapMu *sync.Mutex, table map[string]*agentRefMutex, key string) func() {
	mapMu.Lock()
	rm, ok := table[key]
	if !ok {
		rm = &agentRefMutex{}
		table[key] = rm
	}
	rm.refs++
	mapMu.Unlock()

	rm.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			rm.mu.Unlock()
			mapMu.Lock()
			rm.refs--
			if rm.refs <= 0 && table[key] == rm {
				delete(table, key)
			}
			mapMu.Unlock()
		})
	}
}

// Start 启动每分钟状态巡检与每 10 分钟地址解析/TUN 排除同步循环（§5.3）。
func (s *Service) Start(ctx context.Context) {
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
		pollTicker := time.NewTicker(s.pollInterval)
		resolveTicker := time.NewTicker(s.resolveInterval)
		defer pollTicker.Stop()
		defer resolveTicker.Stop()

		// 启动后先执行一次异步巡检与地址解析。
		s.PollAllAgents(runCtx)
		s.RefreshAllAgentDNS(runCtx)

		for {
			select {
			case <-runCtx.Done():
				return
			case <-pollTicker.C:
				s.PollAllAgents(runCtx)
			case <-resolveTicker.C:
				s.RefreshAllAgentDNS(runCtx)
			}
		}
	}()
}

// Stop 优雅停止后台巡检循环。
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
	if done != nil {
		<-done
	}
}

// OnMihomoInstanceChanged 在 mihomo 实例新建或 manage_config 变更时补齐/清理 agent:<id> TUN 排除条目（D7）。
func (s *Service) OnMihomoInstanceChanged(ctx context.Context) {
	s.reconcileOrphanTUNExcludeOwners(ctx)
	recs, err := s.app.FindAllRecords(migrations.CollectionAgents)
	if err != nil {
		return
	}
	for _, rec := range recs {
		if !rec.GetBool("enabled") {
			continue
		}
		ips := decodeStringSlice(rec, "resolved_ips")
		if len(ips) == 0 {
			_ = s.RefreshAgentDNS(ctx, rec.Id)
			continue
		}
		s.syncAgentTUNExclude(ctx, rec.Id, rec.GetString("name"), rec.GetString("url"), true, ips)
	}
}

// CheckSecretReferences 实现 secret.RefChecker：检查密钥是否正被 agents 或 agent_frps_configs 引用（§5.1）。
func (s *Service) CheckSecretReferences(_ context.Context, secretID string) ([]string, error) {
	cleanID := strings.TrimSpace(secretID)
	if cleanID == "" {
		return nil, nil
	}
	var refs []string
	if recs, err := s.app.FindAllRecords(migrations.CollectionAgents, dbx.Or(
		dbx.HashExp{"token": cleanID},
		dbx.HashExp{"pending_token": cleanID},
	)); err == nil {
		for _, r := range recs {
			refs = append(refs, fmt.Sprintf("agent:%s", r.GetString("name")))
		}
	}
	if cfgRecs, err := s.app.FindAllRecords(migrations.CollectionAgentFRPSConfigs, dbx.Or(
		dbx.HashExp{"auth_token": cleanID},
		dbx.HashExp{"applied_auth_token": cleanID},
	)); err == nil {
		for _, r := range cfgRecs {
			refs = append(refs, fmt.Sprintf("agent_frps_config:%s", r.GetString("agent")))
		}
	}
	return refs, nil
}

// PairAgent 执行一次性配对：先以 SPKI 固定连接验证 agent 身份再发送配对码，将换取的长期 token 存入密钥库 kind=agent（§3 #2）。
func (s *Service) PairAgent(ctx context.Context, actor, ip string, in PairInput) (*AgentDTO, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 128 {
		return nil, fmt.Errorf("%w: agent name is required (max 128 chars)", ErrInvalidInput)
	}
	normURL, host, err := ValidateAgentURL(in.URL)
	if err != nil {
		return nil, err
	}
	normSPKI, err := agentproto.NormalizeSPKISHA256(in.SPKISHA256)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	pairCode := strings.TrimSpace(in.PairCode)
	if pairCode == "" {
		return nil, fmt.Errorf("%w: pair_code is required", ErrInvalidInput)
	}
	if err := s.ensureUniqueAgentName(name, ""); err != nil {
		return nil, err
	}

	// 通过 netx SPKI 固定客户端发起配对（指纹不符在 TLS 握手即断开，不发出配对码）。
	pairResp, err := s.client.Pair(ctx, normURL, normSPKI, pairCode, "ohmynet")
	if err != nil {
		s.recordAudit(ctx, audit.Event{
			Actor:  actor,
			Action: "agent.pair",
			Target: name,
			Result: audit.ResultError,
			Detail: map[string]any{
				"url":         normURL,
				"spki_sha256": normSPKI,
				"error":       sanitizeError(err),
			},
			IP: ip,
		})
		return nil, err
	}
	if strings.TrimSpace(pairResp.Token) == "" {
		return nil, errors.New("agent returned empty token")
	}

	frpsCA := strings.TrimSpace(pairResp.AgentInfo.FRPSCACertPEM)
	if frpsCA != "" {
		if err := frpengine.ValidatePublicCertificatePEM(frpsCA); err != nil {
			// S2: CA 校验失败时主动吊销刚签发的 token，避免 agent 侧残留孤儿客户端。
			_ = s.client.RevokeToken(ctx, normURL, normSPKI, pairResp.Token)
			return nil, fmt.Errorf("agent returned invalid frps CA certificate: %w", err)
		}
	}

	// 将长期 token 存入密钥库 kind=agent。
	secMeta, err := s.secrets.Create(ctx, actor, ip, secret.CreateInput{
		Name:        fmt.Sprintf("agent-%s-token-%s", sanitizeSecretNamePart(name), shortRandHex(4)),
		Kind:        secret.KindAgent,
		Description: fmt.Sprintf("Paired bearer token for VPS agent %s", name),
		Value:       pairResp.Token,
	})
	if err != nil {
		// 写密钥库失败时尝试撤销刚签发的 token，避免 agent 侧残留孤儿客户端。
		_ = s.client.RevokeToken(ctx, normURL, normSPKI, pairResp.Token)
		return nil, fmt.Errorf("save agent token to secret store: %w", err)
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	// 拉取当前 frps 配置与状态（若失败不阻塞配对，稍后由巡检补齐）。
	initialFRPSCfg := agentproto.DefaultFRPSConfig()
	initialAppliedVer := "0"
	initialConfigured := false
	if curCfg, cfgErr := s.client.GetFRPSConfig(ctx, normURL, normSPKI, pairResp.Token); cfgErr == nil && curCfg != nil {
		initialAppliedVer = curCfg.Version
		if curCfg.Configured {
			initialFRPSCfg = curCfg.Config
			initialConfigured = true
		}
	}
	var initialFRPSStatus *agentproto.FRPSStatusResponse
	if st, stErr := s.client.GetFRPSStatus(ctx, normURL, normSPKI, pairResp.Token); stErr == nil {
		initialFRPSStatus = st
	}

	var agentRec *core.Record
	err = s.app.RunInTransaction(func(txApp core.App) error {
		agCol, cErr := txApp.FindCollectionByNameOrId(migrations.CollectionAgents)
		if cErr != nil {
			return cErr
		}
		rec := core.NewRecord(agCol)
		rec.Set("name", name)
		rec.Set("url", normURL)
		rec.Set("spki_sha256", normSPKI)
		rec.Set("token", secMeta.ID)
		rec.Set("pending_token", "")
		rec.Set("enabled", enabled)
		rec.Set("status", StatusOnline)
		rec.Set("last_error", "")
		rec.Set("last_seen", s.now().UTC().Format(time.RFC3339))
		rec.Set("version", pairResp.AgentInfo.Version)
		rec.Set("frp_version", pairResp.AgentInfo.FRPVersion)
		rec.Set("capabilities", mustJSON(pairResp.AgentInfo.Capabilities))
		rec.Set("public_ips", mustJSON(pairResp.AgentInfo.PublicIPs))
		rec.Set("resolved_ips", "[]")
		rec.Set("resolved_at", "")
		rec.Set("allow_private_probe_targets", pairResp.AgentInfo.AllowPrivateProbeTargets)
		rec.Set("self_addr_configured", pairResp.AgentInfo.SelfAddrConfigured)
		rec.Set("in_container", pairResp.AgentInfo.InContainer)
		rec.Set("frps_ca_cert_pem", frpsCA)
		rec.Set("frps_ca_changed_at", "")
		if initialFRPSStatus != nil {
			rec.Set("last_frps_status", mustJSON(initialFRPSStatus))
		}
		if err := txApp.Save(rec); err != nil {
			return mapSaveError(err, "agent name already exists")
		}

		cfgCol, cErr := txApp.FindCollectionByNameOrId(migrations.CollectionAgentFRPSConfigs)
		if cErr != nil {
			return cErr
		}
		cfgRec := core.NewRecord(cfgCol)
		cfgRec.Set("agent", rec.Id)
		cfgRec.Set("config", mustJSON(initialFRPSCfg))
		cfgRec.Set("auth_token", "")
		if initialConfigured {
			cfgRec.Set("applied_config", mustJSON(initialFRPSCfg))
		}
		cfgRec.Set("applied_version", initialAppliedVer)
		cfgRec.Set("last_applied_at", "")
		if err := txApp.Save(cfgRec); err != nil {
			return err
		}
		agentRec = rec
		return nil
	})
	if err != nil {
		_ = s.client.RevokeToken(ctx, normURL, normSPKI, pairResp.Token)
		_ = s.secrets.Delete(ctx, actor, ip, secMeta.ID)
		return nil, err
	}

	// 立即解析 agent 地址并触发 D7 TUN 排除同步（解析失败不阻塞保存）。
	_ = host
	_ = s.RefreshAgentDNS(ctx, agentRec.Id)
	if fresh, fErr := s.findAgentRecord(agentRec.Id); fErr == nil {
		agentRec = fresh
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "agent.pair",
		Target: agentRec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":                        name,
			"url":                         normURL,
			"spki_sha256":                 normSPKI,
			"version":                     pairResp.AgentInfo.Version,
			"allow_private_probe_targets": pairResp.AgentInfo.AllowPrivateProbeTargets,
		},
		IP: ip,
	})

	dto := s.recordToAgentDTO(agentRec)
	return &dto, nil
}

// ListAgents 列出所有已配对 VPS agent（不含凭据明文）。
func (s *Service) ListAgents(_ context.Context) ([]AgentDTO, error) {
	recs, err := s.app.FindAllRecords(migrations.CollectionAgents)
	if err != nil {
		return nil, err
	}
	sort.Slice(recs, func(i, j int) bool {
		return recs[i].GetString("name") < recs[j].GetString("name")
	})
	out := make([]AgentDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToAgentDTO(r))
	}
	return out, nil
}

// GetAgent 获取单个 agent 详情（含期望 frps 配置与最新状态缓存）。
func (s *Service) GetAgent(_ context.Context, id string) (*AgentDTO, error) {
	rec, err := s.findAgentRecord(id)
	if err != nil {
		return nil, err
	}
	dto := s.recordToAgentDTO(rec)
	return &dto, nil
}

// UpdateAgent 更新 agent 名称、启用状态或确认清除 CA 变更提示。
func (s *Service) UpdateAgent(ctx context.Context, actor, ip, id string, in UpdateAgentInput) (*AgentDTO, error) {
	unlock := s.lockAgent(id)
	defer unlock()

	rec, err := s.findAgentRecord(id)
	if err != nil {
		return nil, err
	}
	cols := map[string]any{}
	prevEnabled := rec.GetBool("enabled")
	nextEnabled := prevEnabled

	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" || len(name) > 128 {
			return nil, fmt.Errorf("%w: agent name is required (max 128 chars)", ErrInvalidInput)
		}
		if name != rec.GetString("name") {
			if err := s.ensureUniqueAgentName(name, id); err != nil {
				return nil, err
			}
			cols["name"] = name
		}
	}
	if in.Enabled != nil {
		nextEnabled = *in.Enabled
		cols["enabled"] = nextEnabled
	}
	if in.AckFRPSCAChanged != nil && *in.AckFRPSCAChanged {
		cols["frps_ca_changed_at"] = ""
	}
	if len(cols) > 0 {
		if err := s.updateAgentRuntimeCols(id, cols); err != nil {
			return nil, mapSaveError(err, "agent name already exists")
		}
	}

	fresh, err := s.findAgentRecord(id)
	if err != nil {
		return nil, err
	}
	if prevEnabled != nextEnabled {
		if !nextEnabled {
			s.syncAgentTUNExclude(ctx, id, fresh.GetString("name"), fresh.GetString("url"), false, nil)
		} else {
			ips := decodeStringSlice(fresh, "resolved_ips")
			if len(ips) > 0 {
				s.syncAgentTUNExclude(ctx, id, fresh.GetString("name"), fresh.GetString("url"), true, ips)
			}
		}
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "agent.update",
		Target: id,
		Result: audit.ResultOK,
		Detail: cols,
		IP:     ip,
	})
	dto := s.recordToAgentDTO(fresh)
	return &dto, nil
}

// SaveDesiredFRPSConfig 保存 ohmynet 侧期望的 frps 白名单配置与 auth_token 密钥引用（尚未推送到 agent，需经预览确认与 Apply）。
func (s *Service) SaveDesiredFRPSConfig(ctx context.Context, actor, ip, agentID string, in DesiredFRPSConfigInput) (*DesiredFRPSConfigDTO, error) {
	if _, err := s.findAgentRecord(agentID); err != nil {
		return nil, err
	}
	normCfg, err := agentproto.NormalizeAndValidateFRPSConfig(in.Config)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	secID := strings.TrimSpace(in.AuthTokenSecretID)
	if secID == "" {
		return nil, fmt.Errorf("%w: auth_token_secret_id is required", ErrInvalidInput)
	}
	meta, err := s.secrets.Get(ctx, secID)
	if err != nil {
		return nil, fmt.Errorf("%w: auth_token secret not found", ErrInvalidInput)
	}
	if !secret.IsKindAllowedForModule(ReconcilerModuleName, meta.Kind) {
		return nil, secret.ScopeMismatchError(ReconcilerModuleName, secID, meta.Kind)
	}

	cfgRec, err := s.findOrInitFRPSConfigRecord(agentID)
	if err != nil {
		return nil, err
	}
	cfgRec.Set("config", mustJSON(normCfg))
	cfgRec.Set("auth_token", secID)
	if err := s.app.Save(cfgRec); err != nil {
		return nil, err
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "agent.frps_config.save",
		Target: agentID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"bind_port":            normCfg.BindPort,
			"vhost_http_port":      normCfg.VhostHTTPPort,
			"vhost_https_port":     normCfg.VhostHTTPSPort,
			"tls_force":            normCfg.EffectiveTLSForce(),
			"auth_token_secret_id": secID,
		},
		IP: ip,
	})
	dto := recordToDesiredFRPSDTO(cfgRec)
	return &dto, nil
}

// RotateToken 执行两阶段 token 换发（Q4 #3）：
// 1. 调 POST /v1/token/rotate 获取待确认新 token（10 分钟有效，旧 token 仍有效）；
// 2. 先将新 token 写入密钥库（kind=agent）并记为 pending_token；若写库失败直接返回，旧 token 完好无损；
// 3. 用新 token 调 POST /v1/token/confirm；成功后切换正式 token 并立即删除旧密钥；
// 4. 若 confirm 网络失败，保留 pending_token，下次访问自动重试 confirm；若 pending 已超时则自动回退到旧 token。
func (s *Service) RotateToken(ctx context.Context, actor, ip, agentID string) (*AgentDTO, error) {
	unlock := s.lockAgent(agentID)
	defer unlock()

	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, err
	}

	activeToken, err := s.resolveActiveTokenWithRecoveryLocked(ctx, rec)
	if err != nil {
		return nil, err
	}

	baseURL := rec.GetString("url")
	spki := rec.GetString("spki_sha256")
	rotResp, err := s.client.RotateToken(ctx, baseURL, spki, activeToken)
	if err != nil {
		s.handleAgentCallFailure(ctx, rec, err)
		return nil, err
	}
	if strings.TrimSpace(rotResp.Token) == "" {
		return nil, errors.New("agent returned empty rotated token")
	}

	// 1. 先把新 token 作为「待确认」写入密钥库（写库失败时旧 token 完全不受影响）。
	pendingMeta, err := s.secrets.Create(ctx, actor, ip, secret.CreateInput{
		Name:        fmt.Sprintf("agent-%s-token-%s", sanitizeSecretNamePart(rec.GetString("name")), shortRandHex(4)),
		Kind:        secret.KindAgent,
		Description: fmt.Sprintf("Rotated bearer token for VPS agent %s", rec.GetString("name")),
		Value:       rotResp.Token,
	})
	if err != nil {
		s.recordAudit(ctx, audit.Event{
			Actor:  actor,
			Action: "agent.token.rotate",
			Target: agentID,
			Result: audit.ResultError,
			Detail: map[string]any{"stage": "secret_create", "error": sanitizeError(err)},
			IP:     ip,
		})
		return nil, fmt.Errorf("store rotated agent token: %w", err)
	}

	oldPendingID := strings.TrimSpace(rec.GetString("pending_token"))
	if err := s.updateAgentRuntimeCols(agentID, map[string]any{"pending_token": pendingMeta.ID}); err != nil {
		_ = s.secrets.Delete(ctx, actor, ip, pendingMeta.ID)
		return nil, err
	}
	if oldPendingID != "" && oldPendingID != pendingMeta.ID {
		_ = s.secrets.Delete(ctx, actor, ip, oldPendingID)
	}

	// 2. 用新 token 调 POST /v1/token/confirm 使新 token 正式生效并作废旧 token。
	if err := s.client.ConfirmToken(ctx, baseURL, spki, rotResp.Token); err != nil {
		if errors.Is(err, ErrPendingTokenInvalid) {
			_ = s.updateAgentRuntimeCols(agentID, map[string]any{"pending_token": ""})
			_ = s.secrets.Delete(ctx, actor, ip, pendingMeta.ID)
		}
		s.recordAudit(ctx, audit.Event{
			Actor:  actor,
			Action: "agent.token.rotate",
			Target: agentID,
			Result: audit.ResultError,
			Detail: map[string]any{"stage": "confirm", "pending_kept": !errors.Is(err, ErrPendingTokenInvalid), "error": sanitizeError(err)},
			IP:     ip,
		})
		return nil, err
	}

	oldTokenID := strings.TrimSpace(rec.GetString("token"))
	if err := s.updateAgentRuntimeCols(agentID, map[string]any{
		"token":         pendingMeta.ID,
		"pending_token": "",
		"status":        StatusOnline,
		"last_error":    "",
		"last_seen":     s.now().UTC().Format(time.RFC3339),
	}); err != nil {
		return nil, err
	}
	if oldTokenID != "" && oldTokenID != pendingMeta.ID {
		if delErr := s.secrets.Delete(ctx, actor, ip, oldTokenID); delErr != nil {
			s.logger.Warn("failed to delete superseded agent token secret", "secret_id", oldTokenID, "error", delErr)
		}
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "agent.token.rotate",
		Target: agentID,
		Result: audit.ResultOK,
		Detail: map[string]any{"name": rec.GetString("name")},
		IP:     ip,
	})

	fresh, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, err
	}
	dto := s.recordToAgentDTO(fresh)
	return &dto, nil
}

// DeleteAgent 解除配对并删除 agent 记录（Q4 #1 & §3 #6）：
// - 若仍有 frp_servers 关联该 agent，即使 force=true 也必须返回 409 Conflict；
// - 先尝试在 agent 侧吊销当前 token；agent 不可达时仅当 force=true 允许强制删除；
// - 清理关联密钥、加密快照与 mihomo agent:<id> TUN 排除条目。
func (s *Service) DeleteAgent(ctx context.Context, actor, ip, agentID string, force bool) error {
	unlock := s.lockAgent(agentID)
	defer unlock()

	// S4: 持有 linkLock 串行化删除检查与 tunnel 关联写入（锁序 agentLock -> serverLock -> linkLock）。
	unlockLink := s.LockAgentLink(agentID)
	defer unlockLink()

	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return err
	}

	// Q4 #1：存在关联 frp_server 时一律返回 409 Conflict（强制删除同样受限）。
	s.hooksMu.RLock()
	refChecker := s.frpServerRefChecker
	s.hooksMu.RUnlock()
	if refChecker != nil {
		refs, refErr := refChecker(ctx, agentID)
		if refErr != nil {
			return fmt.Errorf("check referencing frp servers: %w", refErr)
		}
		if len(refs) > 0 {
			return &InUseError{AgentID: agentID, References: refs}
		}
	}

	baseURL := rec.GetString("url")
	spki := rec.GetString("spki_sha256")
	name := rec.GetString("name")
	tokenID := strings.TrimSpace(rec.GetString("token"))
	pendingID := strings.TrimSpace(rec.GetString("pending_token"))

	revokedRemote := false
	if activeTok, tokErr := s.resolveActiveTokenWithRecoveryLocked(ctx, rec); tokErr == nil && activeTok != "" {
		if revErr := s.client.RevokeToken(ctx, baseURL, spki, activeTok); revErr != nil {
			if !force && !errors.Is(revErr, ErrAuthFailed) {
				return fmt.Errorf("%w: revoke remote agent token failed (use force=true to remove local record): %v", ErrUnreachable, revErr)
			}
			s.logger.Warn("remote token revoke skipped/failed on force delete", "agent_id", agentID, "error", sanitizeError(revErr))
		} else {
			revokedRemote = true
		}
	} else if !force && tokErr != nil {
		return tokErr
	}

	// 清理 mihomo agent:<id> TUN 排除条目。
	s.syncAgentTUNExclude(ctx, agentID, name, baseURL, false, nil)

	// 清理关联的加密快照。
	if s.snapshots != nil {
		_, _ = s.snapshots.DeleteByTarget(ctx, ReconcilerModuleName, frpsSnapshotTarget(agentID))
	}

	// 删除 agent 记录（级联删除 agent_frps_configs）。
	var frpsAuthSecretID string
	if cfgRec, cErr := s.findFRPSConfigRecord(agentID); cErr == nil && cfgRec != nil {
		frpsAuthSecretID = strings.TrimSpace(cfgRec.GetString("auth_token"))
	}
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete agent record: %w", err)
	}

	// 清理仅属于本 agent 的 token / pending_token 密钥（frp auth_token 若不再被其他资源引用才可保留由用户管理或忽略 InUse）。
	for _, secID := range []string{tokenID, pendingID} {
		if secID != "" {
			if delErr := s.secrets.Delete(ctx, actor, ip, secID); delErr != nil && !errors.Is(delErr, secret.ErrNotFound) {
				s.logger.Warn("cleanup agent secret failed", "secret_id", secID, "error", delErr)
			}
		}
	}
	_ = frpsAuthSecretID

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "agent.delete",
		Target: agentID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":           name,
			"force":          force,
			"revoked_remote": revokedRemote,
		},
		IP: ip,
	})
	return nil
}

// PollAllAgents 拉取所有已启用 agent 的 /v1/info 与 /v1/frps/status（§5.3）。
func (s *Service) PollAllAgents(ctx context.Context) {
	recs, err := s.app.FindAllRecords(migrations.CollectionAgents)
	if err != nil {
		return
	}
	for _, rec := range recs {
		if ctx.Err() != nil {
			return
		}
		if !rec.GetBool("enabled") {
			continue
		}
		_, _ = s.PollAgent(ctx, rec.Id)
	}
}

// PollAgent 拉取单个 agent 的 /v1/info 与 /v1/frps/status，区分 online/offline/fingerprint_mismatch/auth_failed，
// 并在 frps CA 证书变更时自动更新、写审计并联动热重载关联 frpc（Q1 #4）。
func (s *Service) PollAgent(ctx context.Context, agentID string) (*AgentDTO, error) {
	unlock := s.lockAgent(agentID)
	defer unlock()

	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	info, err := s.getInfoWithRecoveryLocked(ctx, rec)
	if err != nil {
		s.handleAgentCallFailure(ctx, rec, err)
		if fresh, fErr := s.findAgentRecord(agentID); fErr == nil {
			dto := s.recordToAgentDTO(fresh)
			return &dto, err
		}
		return nil, err
	}

	frpsStatus, stErr := s.getFRPSStatusWithRecoveryLocked(ctx, rec)

	cols := map[string]any{
		"status":                      StatusOnline,
		"last_error":                  "",
		"last_seen":                   s.now().UTC().Format(time.RFC3339),
		"version":                     info.Version,
		"frp_version":                 info.FRPVersion,
		"capabilities":                mustJSON(info.Capabilities),
		"public_ips":                  mustJSON(info.PublicIPs),
		"allow_private_probe_targets": info.AllowPrivateProbeTargets,
		"self_addr_configured":        info.SelfAddrConfigured,
		"in_container":                info.InContainer,
	}
	if stErr == nil && frpsStatus != nil {
		cols["last_frps_status"] = mustJSON(frpsStatus)
	}

	// Q1 #4：检测 agent 的 frps CA 证书变化。
	caChanged := false
	newCA := strings.TrimSpace(info.FRPSCACertPEM)
	oldCA := strings.TrimSpace(rec.GetString("frps_ca_cert_pem"))
	if newCA != "" {
		if valErr := frpengine.ValidatePublicCertificatePEM(newCA); valErr != nil {
			s.logger.Warn("agent returned invalid frps_ca_cert_pem; ignoring", "agent_id", agentID, "error", valErr)
		} else if newCA != oldCA {
			cols["frps_ca_cert_pem"] = newCA
			if oldCA != "" {
				caChanged = true
				cols["frps_ca_changed_at"] = s.now().UTC().Format(time.RFC3339)
			}
		}
	}

	if err := s.updateAgentRuntimeCols(agentID, cols); err != nil {
		return nil, err
	}

	if caChanged {
		s.logger.Warn("agent frps CA certificate changed; updating linked frp servers", "agent_id", agentID, "name", rec.GetString("name"))
		s.recordAudit(ctx, audit.Event{
			Actor:  SystemActorAgent,
			Action: "agent.frps_ca_changed",
			Target: agentID,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"name": rec.GetString("name"),
			},
		})
		s.notifyFRPSConfigApplied(ctx, agentID)
	}

	fresh, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, err
	}
	dto := s.recordToAgentDTO(fresh)
	return &dto, nil
}

// RefreshAllAgentDNS 每 10 分钟重新解析所有启用 agent 的地址并更新 TUN 排除（§5.3、D7）。
func (s *Service) RefreshAllAgentDNS(ctx context.Context) {
	recs, err := s.app.FindAllRecords(migrations.CollectionAgents)
	if err != nil {
		return
	}
	for _, rec := range recs {
		if ctx.Err() != nil {
			return
		}
		if !rec.GetBool("enabled") {
			continue
		}
		_ = s.RefreshAgentDNS(ctx, rec.Id)
	}
	s.reconcileOrphanTUNExcludeOwners(ctx)
}

// RefreshAgentDNS 解析单个 agent 的主机地址（netx 拒绝 fake-ip）并同步 agent:<id> TUN 排除条目（D7）。
func (s *Service) RefreshAgentDNS(ctx context.Context, agentID string) error {
	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return err
	}
	if !rec.GetBool("enabled") {
		return nil
	}
	_, host, err := ValidateAgentURL(rec.GetString("url"))
	if err != nil {
		return err
	}

	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var addrs []netip.Addr
	if s.resolveHostFn != nil {
		addrs, err = s.resolveHostFn(rctx, host)
	} else {
		addrs, err = s.netMgr.ResolveHost(rctx, host, netx.FamilyAny, 5*time.Second)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.logger.Warn("agent host resolution failed", "agent_id", agentID, "host", host, "error", err)
		return err
	}

	ipStrs := make([]string, 0, len(addrs))
	for _, a := range addrs {
		ip := a.Unmap()
		if netx.IsFakeIP(ip) {
			return fmt.Errorf("%w: agent host %s resolved to fake-ip %s", netx.ErrDNSFakeIPHijack, host, ip)
		}
		ipStrs = append(ipStrs, ip.String())
	}
	sort.Strings(ipStrs)

	unlock := s.lockAgent(agentID)
	defer unlock()
	fresh, err := s.findAgentRecord(agentID)
	if err != nil || !fresh.GetBool("enabled") {
		return nil
	}
	_ = s.updateAgentRuntimeCols(agentID, map[string]any{
		"resolved_ips": mustJSON(ipStrs),
		"resolved_at":  s.now().UTC().Format(time.RFC3339),
	})
	s.syncAgentTUNExclude(ctx, agentID, fresh.GetString("name"), fresh.GetString("url"), true, ipStrs)
	return nil
}

// ResolveLinkedServerConfig 实现供 tunnel 模块读取的关联配置接口（design §9、Q1 #3、§7 #8）：
// 始终读取「已成功 Apply 到 agent」的 applied_config 与 applied_auth_token，
// 确保尚未 Apply 或 Apply 失败的期望配置绝不会提前切入关联的 frp_server。
func (s *Service) ResolveLinkedServerConfig(_ context.Context, agentID string) (*LinkedFRPSServerConfig, error) {
	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, err
	}
	_, host, err := ValidateAgentURL(rec.GetString("url"))
	if err != nil {
		return nil, err
	}
	cfgRec, err := s.findFRPSConfigRecord(agentID)
	if err != nil || cfgRec == nil {
		return nil, fmt.Errorf("%w: agent %q has no frps configuration yet", ErrInvalidInput, rec.GetString("name"))
	}
	rawApplied := strings.TrimSpace(cfgRec.GetString("applied_config"))
	authSecID := strings.TrimSpace(cfgRec.GetString("applied_auth_token"))
	if rawApplied == "" || rawApplied == "null" || authSecID == "" {
		return nil, fmt.Errorf("%w: agent %q frps configuration has not been applied yet; configure and apply frps first", ErrInvalidInput, rec.GetString("name"))
	}
	var frpsCfg agentproto.FRPSConfig
	if err := json.Unmarshal([]byte(rawApplied), &frpsCfg); err != nil || frpsCfg.BindPort < 1 || frpsCfg.BindPort > 65535 {
		return nil, fmt.Errorf("%w: agent %q applied frps bind_port is not configured", ErrInvalidInput, rec.GetString("name"))
	}
	caPEM := strings.TrimSpace(rec.GetString("frps_ca_cert_pem"))
	if caPEM == "" {
		return nil, fmt.Errorf("%w: agent %q has no frps CA certificate yet; poll agent first", ErrInvalidInput, rec.GetString("name"))
	}
	var pubIPs agentproto.PublicIPInfo
	if rawPub := strings.TrimSpace(rec.GetString("public_ips")); rawPub != "" && rawPub != "null" {
		_ = json.Unmarshal([]byte(rawPub), &pubIPs)
	}
	return &LinkedFRPSServerConfig{
		AgentID:         rec.Id,
		AgentName:       rec.GetString("name"),
		ServerAddr:      host,
		ServerPort:      frpsCfg.BindPort,
		VhostHTTPSPort:  frpsCfg.VhostHTTPSPort,
		VhostHTTPPort:   frpsCfg.VhostHTTPPort,
		PublicIPv4:      append([]string(nil), pubIPs.IPv4...),
		PublicIPv6:      append([]string(nil), pubIPs.IPv6...),
		AuthSecretID:    authSecID,
		FRPSCACertPEM:   caPEM,
		FRPSServerName:  agentproto.FRPSInternalServerName,
		FRPSCAChangedAt: rec.GetString("frps_ca_changed_at"),
	}, nil
}

// ListProbeAgents 返回可用于 netdiag 入站探测的已启用 agent 摘要列表。
func (s *Service) ListProbeAgents(_ context.Context) ([]ProbeAgentSummary, error) {
	recs, err := s.app.FindAllRecords(migrations.CollectionAgents)
	if err != nil {
		return nil, err
	}
	out := make([]ProbeAgentSummary, 0, len(recs))
	for _, r := range recs {
		if !r.GetBool("enabled") {
			continue
		}
		var pub agentproto.PublicIPInfo
		_ = json.Unmarshal([]byte(r.GetString("public_ips")), &pub)
		out = append(out, ProbeAgentSummary{
			ID:                       r.Id,
			Name:                     r.GetString("name"),
			Status:                   r.GetString("status"),
			AllowPrivateProbeTargets: r.GetBool("allow_private_probe_targets"),
			PublicIPs:                pub,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ProbeTargets 通过指定 agent 执行入站可达性探测（供 netdiag 模块调用，§4.2）。
func (s *Service) ProbeTargets(ctx context.Context, agentID string, targets []agentproto.ProbeTarget) (*agentproto.ProbeResponse, error) {
	unlock := s.lockAgent(agentID)
	defer unlock()

	rec, err := s.findAgentRecord(agentID)
	if err != nil {
		return nil, err
	}
	tok, err := s.resolveActiveTokenWithRecoveryLocked(ctx, rec)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Probe(ctx, rec.GetString("url"), rec.GetString("spki_sha256"), tok, agentproto.ProbeRequest{
		Targets: targets,
	})
	if err != nil {
		s.handleAgentCallFailure(ctx, rec, err)
		return nil, err
	}
	return resp, nil
}

// resolveActiveTokenWithRecoveryLocked 实现 Q4 #3 挂起待确认 token 的自动恢复逻辑：
// 若存在 pending_token，先用 pending_token 尝试调 POST /v1/token/confirm：
// - 确认成功 -> 切换为正式 token，删除旧 token；
// - agent 返回 ErrPendingTokenInvalid（超时/已失效）-> 丢弃 pending_token，继续用旧 token；
// - 网络暂时不可达 -> 保留 pending_token 以便下次继续重试，返回错误。
func (s *Service) resolveActiveTokenWithRecoveryLocked(ctx context.Context, rec *core.Record) (string, error) {
	agentID := rec.Id
	baseURL := rec.GetString("url")
	spki := rec.GetString("spki_sha256")

	pendingID := strings.TrimSpace(rec.GetString("pending_token"))
	if pendingID != "" {
		pendingPlain, pErr := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), pendingID)
		if pErr != nil {
			// pending 密钥不存在则清理字段回退旧 token
			_ = s.updateAgentRuntimeCols(agentID, map[string]any{"pending_token": ""})
			rec.Set("pending_token", "")
		} else {
			confirmErr := s.client.ConfirmToken(ctx, baseURL, spki, strings.TrimSpace(pendingPlain))
			if confirmErr == nil {
				oldTokenID := strings.TrimSpace(rec.GetString("token"))
				_ = s.updateAgentRuntimeCols(agentID, map[string]any{
					"token":         pendingID,
					"pending_token": "",
				})
				rec.Set("token", pendingID)
				rec.Set("pending_token", "")
				if oldTokenID != "" && oldTokenID != pendingID {
					_ = s.secrets.Delete(ctx, SystemActorAgent, "", oldTokenID)
				}
				return strings.TrimSpace(pendingPlain), nil
			}
			if errors.Is(confirmErr, ErrPendingTokenInvalid) {
				// pending 已超时/失效：丢弃 pending_token，回退到仍有效的旧 token。
				_ = s.updateAgentRuntimeCols(agentID, map[string]any{"pending_token": ""})
				rec.Set("pending_token", "")
				_ = s.secrets.Delete(ctx, SystemActorAgent, "", pendingID)
			} else {
				// SPKI 不符或网络中断：保留 pending_token，返回错误。
				return "", confirmErr
			}
		}
	}

	tokenID := strings.TrimSpace(rec.GetString("token"))
	if tokenID == "" {
		return "", ErrAuthFailed
	}
	plain, err := s.secrets.Resolve(secret.WithCaller(ctx, ModuleName), tokenID)
	if err != nil {
		return "", fmt.Errorf("resolve agent token: %w", err)
	}
	return strings.TrimSpace(plain), nil
}

func (s *Service) getInfoWithRecoveryLocked(ctx context.Context, rec *core.Record) (*agentproto.InfoResponse, error) {
	tok, err := s.resolveActiveTokenWithRecoveryLocked(ctx, rec)
	if err != nil {
		return nil, err
	}
	return s.client.GetInfo(ctx, rec.GetString("url"), rec.GetString("spki_sha256"), tok)
}

func (s *Service) getFRPSStatusWithRecoveryLocked(ctx context.Context, rec *core.Record) (*agentproto.FRPSStatusResponse, error) {
	tok, err := s.resolveActiveTokenWithRecoveryLocked(ctx, rec)
	if err != nil {
		return nil, err
	}
	return s.client.GetFRPSStatus(ctx, rec.GetString("url"), rec.GetString("spki_sha256"), tok)
}

func (s *Service) getFRPSConfigWithRecovery(ctx context.Context, rec *core.Record) (*agentproto.GetFRPSConfigResponse, error) {
	tok, err := s.resolveActiveTokenWithRecoveryLocked(ctx, rec)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.GetFRPSConfig(ctx, rec.GetString("url"), rec.GetString("spki_sha256"), tok)
	if err != nil {
		s.handleAgentCallFailure(ctx, rec, err)
		return nil, err
	}
	return resp, nil
}

func (s *Service) putFRPSConfigWithRecovery(ctx context.Context, rec *core.Record, ifMatch string, req agentproto.PutFRPSConfigRequest) (*agentproto.PutFRPSConfigResponse, error) {
	tok, err := s.resolveActiveTokenWithRecoveryLocked(ctx, rec)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.PutFRPSConfig(ctx, rec.GetString("url"), rec.GetString("spki_sha256"), tok, ifMatch, req)
	if err != nil {
		if !errors.Is(err, ErrVersionConflict) && !errors.Is(err, ErrInvalidInput) {
			s.handleAgentCallFailure(ctx, rec, err)
		}
		return nil, err
	}
	return resp, nil
}

// handleAgentCallFailure 区分指纹不符、认证失败与普通离线，并在进入指纹不符/认证失败时写审计（§5.3）。
func (s *Service) handleAgentCallFailure(ctx context.Context, rec *core.Record, callErr error) {
	if callErr == nil || ctx.Err() != nil {
		return
	}
	prevStatus := rec.GetString("status")
	nextStatus := StatusOffline
	auditAction := ""
	switch {
	case errors.Is(callErr, agentproto.ErrSPKIMismatch):
		nextStatus = StatusFingerprintMismatch
		auditAction = "agent.status.fingerprint_mismatch"
	case errors.Is(callErr, ErrAuthFailed):
		nextStatus = StatusAuthFailed
		auditAction = "agent.status.auth_failed"
	}

	errMsg := sanitizeError(callErr)
	_ = s.updateAgentRuntimeCols(rec.Id, map[string]any{
		"status":     nextStatus,
		"last_error": errMsg,
	})
	if auditAction != "" && prevStatus != nextStatus {
		s.recordAudit(ctx, audit.Event{
			Actor:  SystemActorAgent,
			Action: auditAction,
			Target: rec.Id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"name":        rec.GetString("name"),
				"url":         rec.GetString("url"),
				"prev_status": prevStatus,
				"next_status": nextStatus,
				"error":       errMsg,
			},
		})
	}
}

func (s *Service) syncAgentTUNExclude(ctx context.Context, agentID, name, rawURL string, enabled bool, ips []string) {
	if s.mihomoManaged == nil {
		return
	}
	owner := "agent:" + agentID
	var desired []managed.OwnerEntrySpec
	if enabled {
		for _, ipStr := range ips {
			addr, err := netip.ParseAddr(ipStr)
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if addr.IsLoopback() || netx.IsFakeIP(addr) {
				continue
			}
			cidr := addr.String() + "/32"
			if addr.Is6() {
				cidr = addr.String() + "/128"
			}
			desired = append(desired, managed.OwnerEntrySpec{
				Kind:  managed.KindRouteExclude,
				Value: cidr,
				Note:  fmt.Sprintf("VPS agent %s (%s)", name, rawURL),
			})
		}
	}
	if _, err := s.mihomoManaged.OwnerSync(ctx, SystemActorAgent, owner, desired); err != nil {
		s.logger.Warn("sync agent TUN exclude entries failed", "agent_id", agentID, "error", err)
	}
}

func (s *Service) reconcileOrphanTUNExcludeOwners(ctx context.Context) {
	if s.mihomoManaged == nil {
		return
	}
	owners, err := s.mihomoManaged.ListOwnersByPrefix(ctx, "agent:")
	if err != nil {
		return
	}
	for _, owner := range owners {
		agentID := strings.TrimPrefix(owner, "agent:")
		if agentID == "" {
			continue
		}
		unlock := s.lockAgent(agentID)
		rec, rErr := s.app.FindRecordById(migrations.CollectionAgents, agentID)
		alive := rErr == nil && rec != nil && rec.GetBool("enabled")
		if !alive {
			_, _ = s.mihomoManaged.OwnerSync(ctx, SystemActorAgent, owner, nil)
		}
		unlock()
	}
}

func (s *Service) updateAgentRuntimeCols(agentID string, cols map[string]any) error {
	if strings.TrimSpace(agentID) == "" || len(cols) == 0 {
		return nil
	}
	sets := make([]string, 0, len(cols)+1)
	params := dbx.Params{
		"id":  agentID,
		"upd": s.now().UTC().Format("2006-01-02 15:04:05.000Z"),
	}
	for k, v := range cols {
		sets = append(sets, fmt.Sprintf("[[%s]] = {:%s}", k, k))
		params[k] = v
	}
	sets = append(sets, "[[updated]] = {:upd}")
	q := fmt.Sprintf("UPDATE {{%s}} SET %s WHERE [[id]] = {:id}", migrations.CollectionAgents, strings.Join(sets, ", "))
	_, err := s.app.DB().NewQuery(q).Bind(params).Execute()
	return err
}

func (s *Service) findAgentRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(migrations.CollectionAgents, cleanID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) findFRPSConfigRecord(agentID string) (*core.Record, error) {
	recs, err := s.app.FindAllRecords(migrations.CollectionAgentFRPSConfigs, dbx.HashExp{"agent": agentID})
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	return recs[0], nil
}

func (s *Service) findOrInitFRPSConfigRecord(agentID string) (*core.Record, error) {
	rec, err := s.findFRPSConfigRecord(agentID)
	if err != nil {
		return nil, err
	}
	if rec != nil {
		return rec, nil
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionAgentFRPSConfigs)
	if err != nil {
		return nil, err
	}
	r := core.NewRecord(col)
	r.Set("agent", agentID)
	r.Set("config", mustJSON(agentproto.DefaultFRPSConfig()))
	r.Set("auth_token", "")
	r.Set("applied_version", "0")
	if err := s.app.Save(r); err != nil {
		return nil, err
	}
	return r, nil
}

func (s *Service) ensureUniqueAgentName(name, excludeID string) error {
	recs, err := s.app.FindAllRecords(migrations.CollectionAgents, dbx.HashExp{"name": name})
	if err != nil {
		return err
	}
	for _, r := range recs {
		if r.Id != excludeID {
			return fmt.Errorf("%w: agent name %q already exists", ErrConflict, name)
		}
	}
	return nil
}

func (s *Service) recordToAgentDTO(rec *core.Record) AgentDTO {
	var caps []string
	_ = json.Unmarshal([]byte(rec.GetString("capabilities")), &caps)
	var pub agentproto.PublicIPInfo
	_ = json.Unmarshal([]byte(rec.GetString("public_ips")), &pub)
	resolved := decodeStringSlice(rec, "resolved_ips")

	var lastStatus *agentproto.FRPSStatusResponse
	if raw := strings.TrimSpace(rec.GetString("last_frps_status")); raw != "" && raw != "null" {
		var st agentproto.FRPSStatusResponse
		if json.Unmarshal([]byte(raw), &st) == nil {
			lastStatus = &st
		}
	}

	var desiredDTO *DesiredFRPSConfigDTO
	if cfgRec, err := s.findFRPSConfigRecord(rec.Id); err == nil && cfgRec != nil {
		d := recordToDesiredFRPSDTO(cfgRec)
		desiredDTO = &d
	}

	status := rec.GetString("status")
	if status == "" {
		status = StatusUnknown
	}
	return AgentDTO{
		ID:                       rec.Id,
		Name:                     rec.GetString("name"),
		URL:                      rec.GetString("url"),
		SPKISHA256:               rec.GetString("spki_sha256"),
		TokenSecretID:            rec.GetString("token"),
		HasPendingToken:          strings.TrimSpace(rec.GetString("pending_token")) != "",
		Enabled:                  rec.GetBool("enabled"),
		Status:                   status,
		LastError:                rec.GetString("last_error"),
		LastSeen:                 rec.GetString("last_seen"),
		Version:                  rec.GetString("version"),
		FRPVersion:               rec.GetString("frp_version"),
		Capabilities:             caps,
		PublicIPs:                pub,
		ResolvedIPs:              resolved,
		ResolvedAt:               rec.GetString("resolved_at"),
		AllowPrivateProbeTargets: rec.GetBool("allow_private_probe_targets"),
		SelfAddrConfigured:       rec.GetBool("self_addr_configured"),
		InContainer:              rec.GetBool("in_container"),
		FRPSCACertConfigured:     strings.TrimSpace(rec.GetString("frps_ca_cert_pem")) != "",
		FRPSCAChangedAt:          rec.GetString("frps_ca_changed_at"),
		LastFRPSStatus:           lastStatus,
		DesiredFRPSConfig:        desiredDTO,
		Created:                  rec.GetDateTime("created").String(),
		Updated:                  rec.GetDateTime("updated").String(),
	}
}

func recordToDesiredFRPSDTO(cfgRec *core.Record) DesiredFRPSConfigDTO {
	var appliedCfg *agentproto.FRPSConfig
	if raw := strings.TrimSpace(cfgRec.GetString("applied_config")); raw != "" && raw != "null" {
		var c agentproto.FRPSConfig
		if json.Unmarshal([]byte(raw), &c) == nil && c.BindPort > 0 {
			appliedCfg = &c
		}
	}
	return DesiredFRPSConfigDTO{
		Config:                   decodeFRPSConfig(cfgRec),
		AuthTokenSecretID:        cfgRec.GetString("auth_token"),
		AppliedConfig:            appliedCfg,
		AppliedAuthTokenSecretID: cfgRec.GetString("applied_auth_token"),
		AppliedVersion:           cfgRec.GetString("applied_version"),
		LastAppliedAt:            cfgRec.GetString("last_applied_at"),
	}
}

func decodeFRPSConfig(cfgRec *core.Record) agentproto.FRPSConfig {
	cfg := agentproto.DefaultFRPSConfig()
	raw := strings.TrimSpace(cfgRec.GetString("config"))
	if raw != "" && raw != "null" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	return cfg
}

func decodeStringSlice(rec *core.Record, field string) []string {
	raw := strings.TrimSpace(rec.GetString(field))
	if raw == "" || raw == "null" {
		return nil
	}
	var out []string
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func mapSaveError(err error, conflictMsg string) error {
	if err == nil {
		return nil
	}
	if strings.Contains(strings.ToLower(err.Error()), "unique") {
		return fmt.Errorf("%w: %s", ErrConflict, conflictMsg)
	}
	return err
}

func sanitizeError(err error) string {
	if err == nil {
		return ""
	}
	s := strings.TrimSpace(err.Error())
	if len(s) > 512 {
		return s[:512]
	}
	return s
}

func sanitizeSecretNamePart(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
		if b.Len() >= 32 {
			break
		}
	}
	if b.Len() == 0 {
		return "vps"
	}
	return strings.Trim(b.String(), "-")
}

func shortRandHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomPlanID() string {
	return "agp_" + shortRandHex(8)
}

func (s *Service) recordAudit(ctx context.Context, ev audit.Event) {
	if s.audit == nil {
		return
	}
	_ = s.audit.Record(ctx, ev)
}
