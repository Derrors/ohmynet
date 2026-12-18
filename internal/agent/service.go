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
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"
	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	agentPlanStoreMaxEntries  = 64
	agentPlanStoreMaxPerScope = 4
)

type coreRecordAlias = core.Record

// SecretStore 定义 agent 模块所需的密钥库接口（支持测试注入写库失败场景）。
type SecretStore interface {
	Create(ctx context.Context, actor, ip string, in secret.CreateInput) (*secret.Metadata, error)
	Update(ctx context.Context, actor, ip, id string, in secret.UpdateInput) (*secret.Metadata, error)
	Delete(ctx context.Context, actor, ip, id string) error
	Get(ctx context.Context, id string) (*secret.Metadata, error)
	List(ctx context.Context) ([]secret.Metadata, error)
	Resolve(ctx context.Context, id string) (string, error)
}

func agentSystemOwner(agentID string) string {
	return "agent:" + strings.TrimSpace(agentID)
}

// MihomoOwnerSyncer 定义 agent 同步 mihomo TUN 排除（agent:<id>）的最小接口。
type MihomoOwnerSyncer interface {
	managedspec.OwnerSyncer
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
	agentLinkLocks map[string]*agentRefMutex // 仅用于序列化 DeleteAgent 与 tunnel 关联操作（锁序：agentLock -> serverLock -> linkLock）

	beforeScheduledPollLockHook func(agentID string) // 仅同包并发测试用于固定屏障；生产路径为 nil

	plans *planstore.Store[*cachedFRPSPlan]

	hooksMu             sync.RWMutex
	frpServerRefChecker func(ctx context.Context, agentID string) ([]string, error)
	onFRPSConfigApplied func(ctx context.Context, agentID string)

	schedRunner schedule.Runner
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
	client := NewClient(cfg.NetMgr)
	if cfg.ResolveHostFunc != nil {
		client.SetResolveHostFunc(cfg.ResolveHostFunc)
	}
	return &Service{
		app:             cfg.App,
		netMgr:          cfg.NetMgr,
		client:          client,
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
		plans: planstore.New[*cachedFRPSPlan](planstore.Config[*cachedFRPSPlan]{
			TTL:         DefaultPlanTTL,
			MaxEntries:  agentPlanStoreMaxEntries,
			MaxPerScope: agentPlanStoreMaxPerScope,
			Now:         nowFn,
		}),
	}, nil
}

// SetFRPServerRefChecker 注入删除 agent 前检查关联 frp_servers 的回调（遵循模块边界）。
func (s *Service) SetFRPServerRefChecker(fn func(ctx context.Context, agentID string) ([]string, error)) {
	s.hooksMu.Lock()
	s.frpServerRefChecker = fn
	s.hooksMu.Unlock()
}

// SetOnFRPSConfigApplied 注入 agent frps 配置或 CA 更新成功后的回调，用于联动热加载关联 frpc。
func (s *Service) SetOnFRPSConfigApplied(fn func(ctx context.Context, agentID string)) {
	s.hooksMu.Lock()
	s.onFRPSConfigApplied = fn
	s.hooksMu.Unlock()
}

// ValidateRequiredDeps 校验 agent 服务必需的跨模块延迟依赖均已注入。
func (s *Service) ValidateRequiredDeps() error {
	if s == nil {
		return nil
	}
	s.hooksMu.RLock()
	refChecker := s.frpServerRefChecker
	onApplied := s.onFRPSConfigApplied
	s.hooksMu.RUnlock()
	var errs []error
	if refChecker == nil {
		errs = append(errs, fmt.Errorf("%w: FRPServerRefChecker", ErrDependencyMissing))
	}
	if onApplied == nil {
		errs = append(errs, fmt.Errorf("%w: OnFRPSConfigApplied", ErrDependencyMissing))
	}
	return errors.Join(errs...)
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

// LockAgentLink 获取指定 agent 的关联引用互斥锁：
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

// CheckSecretReferences 实现 secret.RefChecker：检查密钥是否正被 agents 或 agent_frps_configs 引用。
func (s *Service) CheckSecretReferences(_ context.Context, secretID string) ([]string, error) {
	cleanID := strings.TrimSpace(secretID)
	if cleanID == "" {
		return nil, nil
	}
	var refs []string
	recs, err := s.app.FindAllRecords(collections.CollectionAgents, dbx.Or(
		dbx.HashExp{"token": cleanID},
		dbx.HashExp{"pending_token": cleanID},
	))
	if err != nil {
		return nil, fmt.Errorf("check %s secret references: %w", collections.CollectionAgents, err)
	}
	for _, r := range recs {
		refs = append(refs, fmt.Sprintf("agent:%s", r.GetString("name")))
	}
	cfgRecs, err := s.app.FindAllRecords(collections.CollectionAgentFRPSConfigs, dbx.Or(
		dbx.HashExp{"auth_token": cleanID},
		dbx.HashExp{"applied_auth_token": cleanID},
	))
	if err != nil {
		return nil, fmt.Errorf("check %s secret references: %w", collections.CollectionAgentFRPSConfigs, err)
	}
	for _, r := range cfgRecs {
		refs = append(refs, fmt.Sprintf("agent_frps_config:%s", r.GetString("agent")))
	}
	return refs, nil
}

// NotifySecretChanged 在密钥库更新或删除密钥后调用（由 server 装配钩子触发）：
// 若变更的密钥正被某 agent 的认证令牌或 frps 配置引用，则立即失效该 agent 缓存的待执行 frps 预览计划，
// 避免在密钥轮换后应用基于旧密钥生成的过期 diff 计划。
func (s *Service) NotifySecretChanged(secretID string) {
	cleanID := strings.TrimSpace(secretID)
	if cleanID == "" || s.app == nil {
		return
	}
	affected := make(map[string]struct{})
	if recs, err := s.app.FindAllRecords(collections.CollectionAgents, dbx.Or(
		dbx.HashExp{"token": cleanID},
		dbx.HashExp{"pending_token": cleanID},
	)); err == nil {
		for _, r := range recs {
			affected[r.Id] = struct{}{}
		}
	}
	if cfgRecs, err := s.app.FindAllRecords(collections.CollectionAgentFRPSConfigs, dbx.Or(
		dbx.HashExp{"auth_token": cleanID},
		dbx.HashExp{"applied_auth_token": cleanID},
	)); err == nil {
		for _, r := range cfgRecs {
			if agentID := strings.TrimSpace(r.GetString("agent")); agentID != "" {
				affected[agentID] = struct{}{}
			}
		}
	}
	for agentID := range affected {
		s.plans.DeleteScope(agentID)
		s.logger.Info("agent secret changed; invalidated cached frps plans", "agent_id", agentID, "secret_id", cleanID)
	}
}

func (s *Service) findAgentRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionAgents, cleanID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) findFRPSConfigRecord(agentID string) (*core.Record, error) {
	recs, err := s.app.FindAllRecords(collections.CollectionAgentFRPSConfigs, dbx.HashExp{"agent": agentID})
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
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionAgentFRPSConfigs)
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
	recs, err := s.app.FindAllRecords(collections.CollectionAgents, dbx.HashExp{"name": name})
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
	s := strings.TrimSpace(redact.TextWithKey(nil, err.Error()))
	runes := []rune(s)
	if len(runes) > 512 {
		return string(runes[:512])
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
	trimmed := strings.Trim(b.String(), "-")
	if trimmed == "" {
		return "vps"
	}
	return trimmed
}

func shortRandHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomPlanID() string {
	return "agp_" + shortRandHex(8)
}
