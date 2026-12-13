package acme

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/go-acme/lego/v4/challenge/dns01"
)

const acmePlanStoreMaxEntries = 128

// DNSProviderInfo 描述 ACME 所需的 DNS 服务商最小只读信息（不含凭据明文）。
type DNSProviderInfo struct {
	ID           string
	Name         string
	Type         string
	CredentialID string
}

// DNSProviderInfoReader 抽象 DNS 服务商只读查询能力（通常由 ddns 模块提供，避免跨模块直接查询 dns_providers 表）。
// 未注入时自动回退到内置数据库查询，保持向后兼容。
type DNSProviderInfoReader interface {
	GetDNSProviderInfo(ctx context.Context, id string) (*DNSProviderInfo, error)
	ListDNSProviderInfos(ctx context.Context) ([]DNSProviderInfo, error)
}

// IngressHostnameReader 抽象 ingress 路由域名列表只读查询能力（通常由 ingress 模块提供，避免跨模块直接查询 ingress_routes 表）。
// 未注入时自动回退到内置数据库查询，保持向后兼容。
type IngressHostnameReader interface {
	ListIngressHostnames(ctx context.Context) ([]string, error)
}

// DeployableCertPEM 描述可供 ingress 加载的证书链与私钥 PEM 材料。
type DeployableCertPEM struct {
	ID          string
	CertPEM     string
	KeySecretID string
	KeyPEM      string
}

// ServiceConfig 配置 ACME 服务。
type ServiceConfig struct {
	App                      core.App
	NetMgr                   *netx.Manager
	Secrets                  SecretStore
	Audit                    audit.Recorder
	Reconciler               *reconcile.Executor
	Registry                 *provider.Registry
	DNSProviders             DNSProviderInfoReader // 可选：提供时替代直接查询 dns_providers 表
	IngressHostnames         IngressHostnameReader // 可选：提供时替代直接查询 ingress_routes 表
	Logger                   *slog.Logger
	ExportRoot               string // 默认从 OHMYNET_CERT_EXPORT_ROOT 读取
	PlanTTL                  time.Duration
	RenewBefore              time.Duration
	RenewCheckInterval       time.Duration
	InitialRenewDelay        time.Duration // 默认 1 分钟（M5）
	PropagationTimeout       time.Duration
	PollingInterval          time.Duration
	AuthoritativeDNSOverride string // 测试/隔离环境（如 Pebble challtestsrv）权威 DNS 地址 IP:port
	ExtraDNS01Options        []dns01.ChallengeOption
	OnCertUpdated            func(ctx context.Context) error
	Now                      func() time.Time
	IssueFunc                IssueFunc
	RegisterAccountFunc      RegisterAccountFunc
}

type pendingIssuePlan struct {
	id        string
	certID    string
	expiresAt time.Time
	plan      *reconcile.Plan
	preview   *IssuePreviewResponse
}

// Service 管理 ACME 账户、证书生命周期、DNS-01 挑战清理、自动续签调度与文件导出。
type Service struct {
	app                      core.App
	netMgr                   *netx.Manager
	secrets                  SecretStore
	audit                    audit.Recorder
	reconciler               *reconcile.Executor
	registry                 *provider.Registry
	logger                   *slog.Logger
	exportRoot               string
	planTTL                  time.Duration
	renewBefore              time.Duration
	renewCheckInterval       time.Duration
	initialRenewDelay        time.Duration
	propagationTimeout       time.Duration
	pollingInterval          time.Duration
	authoritativeDNSOverride string
	extraDNS01Opts           []dns01.ChallengeOption
	now                      func() time.Time
	issueFunc                IssueFunc
	registerAccountFunc      RegisterAccountFunc

	hookMu                sync.RWMutex
	onCertUpdated         func(ctx context.Context) error
	dnsProviderReader     DNSProviderInfoReader
	ingressHostnameReader IngressHostnameReader

	certLocksMu     sync.Mutex
	certIssueLocks  map[string]*sync.Mutex // 串行化单张证书的签发/续签（跨网络 I/O）
	certRecordLocks map[string]*sync.Mutex // 保护单张证书记录的短事务读改写（Update/Delete/Scheduler/ApplyChange，M9）

	plans *planstore.Store[*pendingIssuePlan]

	ownedCertMu       sync.Mutex
	ownedAppliedCerts map[string]string // owner|target -> created cert ID (for rollback)

	accountRefCheckersMu sync.RWMutex
	accountRefCheckers   []func(ctx context.Context, accountID string) ([]string, error)

	schedRunner schedule.Runner
}

// NewService 创建 ACME 服务并将其作为 "acme" 模块注册到 Reconciler。
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.App == nil {
		return nil, errors.New("acme service requires app")
	}
	if cfg.Reconciler == nil {
		return nil, errors.New("acme service requires reconciler")
	}
	if cfg.Secrets == nil {
		return nil, errors.New("acme service requires secret store")
	}
	netMgr := cfg.NetMgr
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{})
	}
	reg := cfg.Registry
	if reg == nil {
		reg = provider.NewRegistry(provider.RegistryConfig{NetMgr: netMgr})
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	exportRoot := strings.TrimSpace(cfg.ExportRoot)
	if exportRoot == "" {
		exportRoot = strings.TrimSpace(os.Getenv(EnvCertExportRoot))
	}
	planTTL := cfg.PlanTTL
	if planTTL <= 0 {
		planTTL = DefaultPlanTTL
	}
	renewBefore := cfg.RenewBefore
	if renewBefore <= 0 {
		renewBefore = DefaultRenewBefore
	}
	renewInterval := cfg.RenewCheckInterval
	if renewInterval <= 0 {
		renewInterval = DefaultRenewCheckInterval
	}
	initialDelay := cfg.InitialRenewDelay
	if initialDelay <= 0 {
		initialDelay = DefaultInitialRenewDelay
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	svc := &Service{
		app:                      cfg.App,
		netMgr:                   netMgr,
		secrets:                  cfg.Secrets,
		audit:                    cfg.Audit,
		reconciler:               cfg.Reconciler,
		registry:                 reg,
		logger:                   logger,
		exportRoot:               exportRoot,
		planTTL:                  planTTL,
		renewBefore:              renewBefore,
		renewCheckInterval:       renewInterval,
		initialRenewDelay:        initialDelay,
		propagationTimeout:       cfg.PropagationTimeout,
		pollingInterval:          cfg.PollingInterval,
		authoritativeDNSOverride: strings.TrimSpace(cfg.AuthoritativeDNSOverride),
		extraDNS01Opts:           append([]dns01.ChallengeOption(nil), cfg.ExtraDNS01Options...),
		onCertUpdated:            cfg.OnCertUpdated,
		dnsProviderReader:        cfg.DNSProviders,
		ingressHostnameReader:    cfg.IngressHostnames,
		now:                      nowFn,
		issueFunc:                cfg.IssueFunc,
		registerAccountFunc:      cfg.RegisterAccountFunc,
		certIssueLocks:           make(map[string]*sync.Mutex),
		certRecordLocks:          make(map[string]*sync.Mutex),
		plans: planstore.New[*pendingIssuePlan](planstore.Config[*pendingIssuePlan]{
			TTL:        planTTL,
			MaxEntries: acmePlanStoreMaxEntries,
			Now:        nowFn,
		}),
		ownedAppliedCerts: make(map[string]string),
	}

	if err := cfg.Reconciler.Register(svc); err != nil {
		return nil, fmt.Errorf("register %s module in reconciler: %w", ModuleName, err)
	}
	return svc, nil
}

// SetOnCertUpdated 注册证书变更后的回调（例如通知 ingress 热更新内存证书表）。
func (s *Service) SetOnCertUpdated(fn func(ctx context.Context) error) {
	s.hookMu.Lock()
	s.onCertUpdated = fn
	s.hookMu.Unlock()
}

// SetDNSProviderInfoReader 运行时注入 DNS 服务商只读查询接口（Wave 3 server 装配使用）。
func (s *Service) SetDNSProviderInfoReader(r DNSProviderInfoReader) {
	s.hookMu.Lock()
	s.dnsProviderReader = r
	s.hookMu.Unlock()
}

// SetIngressHostnameReader 运行时注入 ingress 路由域名列表只读查询接口（Wave 3 server 装配使用）。
func (s *Service) SetIngressHostnameReader(r IngressHostnameReader) {
	s.hookMu.Lock()
	s.ingressHostnameReader = r
	s.hookMu.Unlock()
}

// ExportEnabled 返回是否配置了允许导出的根目录。
func (s *Service) ExportEnabled() bool {
	return s.exportRoot != ""
}

// ListDeployableCertificates 返回所有 deploy_ingress=true 且 status ∈ {valid, pending, renewing} 的证书材料，
// 供 Wave 3 桥接至 ingress.CertificateProvider，避免 ingress 直接查询 certificates 表。
func (s *Service) ListDeployableCertificates(ctx context.Context) ([]DeployableCertPEM, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionCertificates)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{
			"deploy_ingress": true,
			"status":         []any{StatusValid, StatusPending, StatusRenewing},
		}).
		OrderBy("updated DESC", "id DESC").
		All(&recs); err != nil {
		return nil, err
	}

	acmeCtx := secret.WithCaller(ctx, ModuleName)
	out := make([]DeployableCertPEM, 0, len(recs))
	for _, rec := range recs {
		certPEM := strings.TrimSpace(rec.GetString("cert_pem"))
		keyID := strings.TrimSpace(rec.GetString("key"))
		if certPEM == "" || keyID == "" {
			continue
		}
		keyPEM, err := s.secrets.Resolve(acmeCtx, keyID)
		if err != nil {
			s.logger.Warn("failed to resolve TLS private key for deployable certificate", "cert_id", rec.Id, "error", err)
			continue
		}
		out = append(out, DeployableCertPEM{
			ID:          rec.Id,
			CertPEM:     certPEM,
			KeySecretID: keyID,
			KeyPEM:      keyPEM,
		})
	}
	return out, nil
}

// GetCertificatePEM 按证书 ID 返回公开证书链 PEM 与解密后的私钥 PEM（供跨模块只读消费）。
func (s *Service) GetCertificatePEM(ctx context.Context, certID string) (certPEM, keyPEM string, err error) {
	rec, err := s.findCertRecord(certID)
	if err != nil {
		return "", "", err
	}
	certPEM = strings.TrimSpace(rec.GetString("cert_pem"))
	keyID := strings.TrimSpace(rec.GetString("key"))
	if certPEM == "" || keyID == "" {
		return "", "", fmt.Errorf("%w: certificate %q has no issued material", ErrNotFound, certID)
	}
	acmeCtx := secret.WithCaller(ctx, ModuleName)
	keyPEM, err = s.secrets.Resolve(acmeCtx, keyID)
	if err != nil {
		return "", "", fmt.Errorf("resolve certificate private key: %w", err)
	}
	return certPEM, keyPEM, nil
}

func (s *Service) getDNSProviderReader() DNSProviderInfoReader {
	s.hookMu.RLock()
	defer s.hookMu.RUnlock()
	return s.dnsProviderReader
}

func (s *Service) getIngressHostnameReader() IngressHostnameReader {
	s.hookMu.RLock()
	defer s.hookMu.RUnlock()
	return s.ingressHostnameReader
}

func (s *Service) getDNSProviderInfo(ctx context.Context, id string) (*DNSProviderInfo, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, fmt.Errorf("%w: dns_provider is required", ErrInvalidInput)
	}
	if reader := s.getDNSProviderReader(); reader != nil {
		info, err := reader.GetDNSProviderInfo(ctx, cleanID)
		if err != nil || info == nil {
			return nil, fmt.Errorf("%w: dns_provider %q not found", ErrInvalidInput, cleanID)
		}
		return info, nil
	}
	rec, err := s.app.FindRecordById(migrations.CollectionDNSProviders, cleanID)
	if err != nil {
		return nil, fmt.Errorf("%w: dns_provider %q not found", ErrInvalidInput, cleanID)
	}
	return &DNSProviderInfo{
		ID:           rec.Id,
		Name:         rec.GetString("name"),
		Type:         rec.GetString("type"),
		CredentialID: rec.GetString("credential"),
	}, nil
}

func (s *Service) findAndCheckDNSProvider(ctx context.Context, id string) (*DNSProviderInfo, error) {
	info, err := s.getDNSProviderInfo(ctx, id)
	if err != nil {
		return nil, err
	}
	provType := strings.ToLower(strings.TrimSpace(info.Type))
	if !s.registry.IsSupported(provType) {
		return nil, fmt.Errorf("%w: dns_provider type %q is not enabled", ErrInvalidInput, provType)
	}
	return info, nil
}

func (s *Service) issueLockForCert(certID string) *sync.Mutex {
	s.certLocksMu.Lock()
	defer s.certLocksMu.Unlock()
	mu, ok := s.certIssueLocks[certID]
	if !ok {
		mu = &sync.Mutex{}
		s.certIssueLocks[certID] = mu
	}
	return mu
}

func (s *Service) recordLockForCert(certID string) *sync.Mutex {
	s.certLocksMu.Lock()
	defer s.certLocksMu.Unlock()
	mu, ok := s.certRecordLocks[certID]
	if !ok {
		mu = &sync.Mutex{}
		s.certRecordLocks[certID] = mu
	}
	return mu
}

// ProviderReference 描述引用某 DNS 服务商的 ACME 资源（证书或待清理 TXT），供 ddns 删除前检查（M12）。
type ProviderReference struct {
	ID   string
	Zone string
	Name string
	Type string
}

// FindDNSProviderReferences 检查指定 DNS 服务商是否仍被任何证书或待清理 TXT 引用（M12）。
func (s *Service) FindDNSProviderReferences(_ context.Context, providerID string) ([]ProviderReference, error) {
	pid := strings.TrimSpace(providerID)
	if pid == "" || s.app == nil {
		return nil, nil
	}
	var refs []ProviderReference
	if certCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionCertificates); err == nil {
		var certs []*core.Record
		if err := s.app.RecordQuery(certCol).Where(dbx.HashExp{"dns_provider": pid}).All(&certs); err != nil {
			return nil, err
		}
		for _, c := range certs {
			domains := decodeDomains(c.GetString("domains"))
			refs = append(refs, ProviderReference{
				ID:   c.Id,
				Name: strings.Join(domains, ","),
				Type: "acme_certificate",
			})
		}
	}
	if txtCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionACMEPendingTXT); err == nil {
		var txts []*core.Record
		if err := s.app.RecordQuery(txtCol).Where(dbx.HashExp{"provider": pid}).All(&txts); err != nil {
			return nil, err
		}
		for _, tRec := range txts {
			refs = append(refs, ProviderReference{
				ID:   tRec.Id,
				Zone: tRec.GetString("zone"),
				Name: tRec.GetString("fqdn"),
				Type: "acme_pending_txt",
			})
		}
	}
	return refs, nil
}

// FindSecretReferences 返回引用指定密钥 ID 的 ACME 账户与证书列表（供 secret.Service 删除前检查，S13）。
func (s *Service) FindSecretReferences(_ context.Context, secretID string) ([]string, error) {
	sid := strings.TrimSpace(secretID)
	if sid == "" || s.app == nil {
		return nil, nil
	}
	var refs []string
	if accCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionACMEAccounts); err == nil {
		var accs []*core.Record
		if err := s.app.RecordQuery(accCol).Where(dbx.HashExp{"key": sid}).All(&accs); err != nil {
			return nil, err
		}
		for _, a := range accs {
			refs = append(refs, fmt.Sprintf("acme_account:%s", a.Id))
		}
	}
	if certCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionCertificates); err == nil {
		var certs []*core.Record
		if err := s.app.RecordQuery(certCol).Where(dbx.HashExp{"key": sid}).All(&certs); err != nil {
			return nil, err
		}
		for _, c := range certs {
			refs = append(refs, fmt.Sprintf("certificate:%s", c.Id))
		}
	}
	return refs, nil
}

func (s *Service) storePendingPlan(p *pendingIssuePlan) {
	if p == nil {
		return
	}
	entry := s.plans.Put(p.id, p.certID, "", p)
	p.expiresAt = entry.ExpiresAt
}

func (s *Service) consumePendingPlan(planID, certID string) (*pendingIssuePlan, error) {
	cleanPlanID := strings.TrimSpace(planID)
	cleanCertID := strings.TrimSpace(certID)
	p, err := s.plans.ConsumeIf(cleanPlanID, "", func(item *pendingIssuePlan) error {
		if item.certID != cleanCertID {
			return fmt.Errorf("%w: plan %q does not belong to certificate %q", ErrInvalidInput, planID, certID)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, planstore.ErrNotFound) {
			return nil, fmt.Errorf("%w: plan %q not found or expired; please preview again", ErrNotFound, planID)
		}
		return nil, err
	}
	return p, nil
}

func (s *Service) notifyCertUpdated(ctx context.Context) error {
	s.hookMu.RLock()
	fn := s.onCertUpdated
	s.hookMu.RUnlock()
	if fn != nil {
		return fn(ctx)
	}
	return nil
}

func (s *Service) recordAudit(ctx context.Context, ev audit.Event) {
	if s.audit == nil {
		return
	}
	_ = s.audit.Record(ctx, ev)
}

type dnsProvBrief struct {
	name string
	typ  string
}

func (s *Service) loadDNSProviderInfoMap(ctx context.Context) map[string]dnsProvBrief {
	out := make(map[string]dnsProvBrief)
	if reader := s.getDNSProviderReader(); reader != nil {
		infos, err := reader.ListDNSProviderInfos(ctx)
		if err != nil {
			return out
		}
		for _, info := range infos {
			out[info.ID] = dnsProvBrief{
				name: info.Name,
				typ:  info.Type,
			}
		}
		return out
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionDNSProviders)
	if err != nil {
		return out
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).All(&recs); err != nil {
		return out
	}
	for _, r := range recs {
		out[r.Id] = dnsProvBrief{
			name: r.GetString("name"),
			typ:  r.GetString("type"),
		}
	}
	return out
}

func (s *Service) loadIngressHostnames(ctx context.Context) []string {
	if reader := s.getIngressHostnameReader(); reader != nil {
		hosts, err := reader.ListIngressHostnames(ctx)
		if err != nil {
			return nil
		}
		return hosts
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionIngressRoutes)
	if err != nil {
		return nil
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("hostname ASC").All(&recs); err != nil {
		return nil
	}
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		if h := strings.TrimSpace(r.GetString("hostname")); h != "" {
			out = append(out, h)
		}
	}
	return out
}
