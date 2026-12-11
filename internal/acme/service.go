package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

// IssueResult 表示一次 ACME 签发/续签返回的证书链与私钥 PEM。
type IssueResult struct {
	CertPEM []byte
	KeyPEM  []byte
}

// IssueFunc 允许单元测试注入自定义签发器（验证调度、退避、落库顺序与清理），默认使用 lego v4。
type IssueFunc func(ctx context.Context, req IssueRequest) (*IssueResult, error)

// IssueRequest 携带签发所需的全部上下文信息。
type IssueRequest struct {
	CertID        string
	Domains       []string
	KeyType       certcrypto.KeyType
	DirectoryURL  string
	Email         string
	RegURI        string
	AccountKeyPEM string
	CABundle      string
	ProviderID    string
	ProviderType  string
	TXTProvider   provider.TXTProvider
}

// RegisterAccountFunc 允许单元测试注入自定义账户注册回调，默认使用 lego v4。
type RegisterAccountFunc func(ctx context.Context, directoryURL, email, caBundle string, accountKey crypto.PrivateKey) (string, error)

// ServiceConfig 配置 ACME 服务。
type ServiceConfig struct {
	App                      core.App
	NetMgr                   *netx.Manager
	Secrets                  SecretStore
	Audit                    audit.Recorder
	Reconciler               *reconcile.Executor
	Registry                 *provider.Registry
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

	hookMu        sync.RWMutex
	onCertUpdated func(ctx context.Context) error

	certLocksMu     sync.Mutex
	certIssueLocks  map[string]*sync.Mutex // 串行化单张证书的签发/续签（跨网络 I/O）
	certRecordLocks map[string]*sync.Mutex // 保护单张证书记录的短事务读改写（Update/Delete/Scheduler/ApplyChange，M9）

	plansMu sync.Mutex
	plans   map[string]*pendingIssuePlan

	ownedCertMu       sync.Mutex
	ownedAppliedCerts map[string]string // owner|target -> created cert ID (for rollback)

	accountRefCheckersMu sync.RWMutex
	accountRefCheckers   []func(ctx context.Context, accountID string) ([]string, error)

	schedMu     sync.Mutex
	schedCancel context.CancelFunc
	schedDone   chan struct{}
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
		now:                      nowFn,
		issueFunc:                cfg.IssueFunc,
		registerAccountFunc:      cfg.RegisterAccountFunc,
		certIssueLocks:           make(map[string]*sync.Mutex),
		certRecordLocks:          make(map[string]*sync.Mutex),
		plans:                    make(map[string]*pendingIssuePlan),
		ownedAppliedCerts:        make(map[string]string),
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

// ExportEnabled 返回是否配置了允许导出的根目录。
func (s *Service) ExportEnabled() bool {
	return s.exportRoot != ""
}

// Name 实现 reconcile.Module。
func (s *Service) Name() string {
	return ModuleName
}

// Observe 实现 reconcile.Module，返回证书元数据与状态摘要（绝不含私钥）。
func (s *Service) Observe(ctx context.Context) (any, error) {
	return s.ListCertificates(ctx)
}

// -----------------------------------------------------------------------------
// ACME 账户管理
// -----------------------------------------------------------------------------

type legoAccountUser struct {
	email string
	reg   *registration.Resource
	key   crypto.PrivateKey
}

func (u *legoAccountUser) GetEmail() string                        { return u.email }
func (u *legoAccountUser) GetRegistration() *registration.Resource { return u.reg }
func (u *legoAccountUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

// ListAccounts 列出全部 ACME 账户元数据（不含私钥）。
func (s *Service) ListAccounts(_ context.Context) ([]AccountDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionACMEAccounts)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	out := make([]AccountDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, recordToAccountDTO(r))
	}
	return out, nil
}

// GetAccount 返回单个 ACME 账户元数据（不含私钥）。
func (s *Service) GetAccount(_ context.Context, id string) (*AccountDTO, error) {
	rec, err := s.findAccountRecord(id)
	if err != nil {
		return nil, err
	}
	dto := recordToAccountDTO(rec)
	return &dto, nil
}

// CreateAccount 生成 ECDSA P-256 账户私钥、向 CA 注册账户并将私钥以 kind=acme_account 加密存入密钥库。
func (s *Service) CreateAccount(ctx context.Context, actor, ip string, in AccountInput) (*AccountDTO, error) {
	ca, dirURL, err := DirectoryURLForCA(in.CA, in.DirectoryURL)
	if err != nil {
		return nil, err
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if email != "" && (!strings.Contains(email, "@") || strings.ContainsAny(email, " \t\r\n")) {
		return nil, fmt.Errorf("%w: invalid email %q", ErrInvalidInput, in.Email)
	}

	caBundle := ""
	if ca == CACustom {
		caBundle = strings.TrimSpace(in.CABundle)
		if _, err := ValidateCABundle(caBundle); err != nil {
			return nil, err
		}
	} else if strings.TrimSpace(in.CABundle) != "" {
		return nil, fmt.Errorf("%w: ca_bundle is only allowed for custom CA", ErrInvalidInput)
	}

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionACMEAccounts)
	if err != nil {
		return nil, err
	}
	var dup []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"directory_url": dirURL, "email": email}).
		Limit(1).
		All(&dup); err == nil && len(dup) > 0 {
		return nil, fmt.Errorf("%w: ACME account for (%s, %s) already exists", ErrConflict, dirURL, email)
	}

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ACME account key: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("marshal ACME account key: %w", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	regFn := s.registerAccountFunc
	if regFn == nil {
		regFn = s.registerAccountWithLego
	}
	regURI, err := regFn(ctx, dirURL, email, caBundle, privKey)
	if err != nil {
		s.recordAudit(ctx, audit.Event{
			Actor:  actor,
			Action: "acme.account.create",
			Target: dirURL,
			Result: audit.ResultError,
			Detail: map[string]any{"ca": ca, "email": email, "error": err.Error()},
			IP:     ip,
		})
		return nil, fmt.Errorf("register ACME account with CA: %w", err)
	}

	secName := fmt.Sprintf("acme-account-%s-%s", ca, core.GenerateDefaultRandomId())
	secMeta, err := s.secrets.Create(ctx, actor, ip, secret.CreateInput{
		Name:        secName,
		Kind:        secret.KindACMEAccount,
		Value:       keyPEM,
		Description: fmt.Sprintf("ACME account key (%s %s)", ca, email),
	})
	if err != nil {
		return nil, fmt.Errorf("store ACME account key in secret vault: %w", err)
	}

	rec := core.NewRecord(col)
	rec.Set("ca", ca)
	rec.Set("directory_url", dirURL)
	rec.Set("email", email)
	rec.Set("key", secMeta.ID)
	rec.Set("registration_uri", regURI)
	rec.Set("ca_bundle", caBundle)
	if err := s.app.Save(rec); err != nil {
		_ = s.secrets.Delete(ctx, actor, ip, secMeta.ID)
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("%w: ACME account for (%s, %s) already exists", ErrConflict, dirURL, email)
		}
		return nil, fmt.Errorf("save ACME account: %w", err)
	}

	dto := recordToAccountDTO(rec)
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "acme.account.create",
		Target: dto.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"ca":               dto.CA,
			"directory_url":    dto.DirectoryURL,
			"email":            dto.Email,
			"registration_uri": dto.RegistrationURI,
		},
		IP: ip,
	})
	return &dto, nil
}

// DeleteAccount 删除未被证书引用的 ACME 账户及其密钥。
func (s *Service) DeleteAccount(ctx context.Context, actor, ip, id string) error {
	rec, err := s.findAccountRecord(id)
	if err != nil {
		return err
	}
	certCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionCertificates)
	if err == nil {
		var refs []*core.Record
		if err := s.app.RecordQuery(certCol).Where(dbx.HashExp{"account": rec.Id}).Limit(1).All(&refs); err == nil && len(refs) > 0 {
			return fmt.Errorf("%w: ACME account is still referenced by certificate %s", ErrConflict, refs[0].Id)
		}
	}
	s.accountRefCheckersMu.RLock()
	checkers := append([]func(ctx context.Context, accountID string) ([]string, error)(nil), s.accountRefCheckers...)
	s.accountRefCheckersMu.RUnlock()
	for _, fn := range checkers {
		extRefs, extErr := fn(ctx, rec.Id)
		if extErr != nil {
			return fmt.Errorf("check external references for ACME account %s: %w", rec.Id, extErr)
		}
		if len(extRefs) > 0 {
			return fmt.Errorf("%w: ACME account is still referenced by %s", ErrConflict, strings.Join(extRefs, ", "))
		}
	}

	keyID := rec.GetString("key")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete ACME account: %w", err)
	}
	if keyID != "" {
		_ = s.secrets.Delete(ctx, actor, ip, keyID)
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "acme.account.delete",
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"ca":            rec.GetString("ca"),
			"directory_url": rec.GetString("directory_url"),
		},
		IP: ip,
	})
	return nil
}

func (s *Service) registerAccountWithLego(ctx context.Context, directoryURL, email, caBundle string, accountKey crypto.PrivateKey) (string, error) {
	ensureLegoCNAMEDisabled()
	user := &legoAccountUser{
		email: email,
		key:   accountKey,
	}
	httpClient, err := s.newACMEHTTPClient(caBundle)
	if err != nil {
		return "", err
	}
	cfg := lego.NewConfig(user)
	cfg.CADirURL = directoryURL
	cfg.HTTPClient = httpClient

	client, err := lego.NewClient(cfg)
	if err != nil {
		return "", fmt.Errorf("create lego client: %w", err)
	}
	_ = ctx
	reg, err := client.Registration.Register(registration.RegisterOptions{
		TermsOfServiceAgreed: true,
	})
	if err != nil {
		return "", err
	}
	return reg.URI, nil
}

// -----------------------------------------------------------------------------
// 证书 CRUD
// -----------------------------------------------------------------------------

// ListCertificates 列出所有证书及其关联的账户、DNS 服务商和匹配中的 ingress 路由名称。
func (s *Service) ListCertificates(_ context.Context) ([]CertificateDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionCertificates)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created DESC", "id DESC").All(&recs); err != nil {
		return nil, err
	}

	accountCAs := s.loadAccountCAMap()
	provInfo := s.loadDNSProviderInfoMap()
	ingressHostnames := s.loadIngressHostnames()

	out := make([]CertificateDTO, 0, len(recs))
	for _, r := range recs {
		dto := s.recordToCertificateDTO(r, accountCAs, provInfo, ingressHostnames)
		out = append(out, dto)
	}
	return out, nil
}

// GetCertificate 返回单个证书的视图。
func (s *Service) GetCertificate(_ context.Context, id string) (*CertificateDTO, error) {
	rec, err := s.findCertRecord(id)
	if err != nil {
		return nil, err
	}
	dto := s.recordToCertificateDTO(rec, s.loadAccountCAMap(), s.loadDNSProviderInfoMap(), s.loadIngressHostnames())
	return &dto, nil
}

// CreateCertificate 创建一条待签发的证书配置记录（不立即触发签发；需通过预览 -> 应用流程）。
func (s *Service) CreateCertificate(ctx context.Context, actor, ip string, in CertificateInput) (*CertificateDTO, error) {
	domains, err := NormalizeDomains(in.Domains)
	if err != nil {
		return nil, err
	}
	keyType, _, err := NormalizeKeyType(in.KeyType)
	if err != nil {
		return nil, err
	}
	if _, err := s.findAccountRecord(in.AccountID); err != nil {
		return nil, fmt.Errorf("%w: invalid account: %v", ErrInvalidInput, err)
	}
	if _, err := s.findAndCheckDNSProvider(in.DNSProviderID); err != nil {
		return nil, err
	}
	rawExportDir := ""
	if in.ExportDir != nil {
		rawExportDir = *in.ExportDir
	}
	exportDir, err := s.validateExportDirInput(rawExportDir)
	if err != nil {
		return nil, err
	}

	deployIngress := true
	if in.DeployIngress != nil {
		deployIngress = *in.DeployIngress
	}

	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionCertificates)
	if err != nil {
		return nil, err
	}
	domainsJSON, err := json.Marshal(domains)
	if err != nil {
		return nil, err
	}

	rec := core.NewRecord(col)
	rec.Set("domains", string(domainsJSON))
	rec.Set("account", strings.TrimSpace(in.AccountID))
	rec.Set("dns_provider", strings.TrimSpace(in.DNSProviderID))
	rec.Set("key_type", keyType)
	rec.Set("status", StatusPending)
	rec.Set("deploy_ingress", deployIngress)
	rec.Set("export_dir", exportDir)
	rec.Set("owned_by", "")
	rec.Set("fail_count", 0)
	rec.Set("daily_attempts", 0)

	if err := s.app.Save(rec); err != nil {
		return nil, fmt.Errorf("create certificate: %w", err)
	}

	dto := s.recordToCertificateDTO(rec, s.loadAccountCAMap(), s.loadDNSProviderInfoMap(), s.loadIngressHostnames())
	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "acme.cert.create",
		Target: dto.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"domains":        dto.Domains,
			"account":        dto.AccountID,
			"dns_provider":   dto.DNSProviderID,
			"key_type":       dto.KeyType,
			"deploy_ingress": dto.DeployIngress,
			"export_dir":     dto.ExportDir,
		},
		IP: ip,
	})
	return &dto, nil
}

// UpdateCertificate 更新手动证书配置（owned_by 非空时拒绝修改）。
// R2 裁定：
// - 修改 domains 时状态改为 pending（旧证书仍保留，ingress 按叶子证书 SAN 继续服务它实际覆盖的旧域名）；
// - 仅修改 key_type 或 account 时保持原状态（如 valid），不从 ingress 卸载有效证书；
// - domains / key_type / account 任一变更时返回 EffectiveOnNextIssue=true 供 UI 提示「将在下次签发时生效」；
// M9：持有证书记录锁，与并发签发/续签互斥，防止覆盖；
// S8：未提供 export_dir 时保留原值，仅显式传入时更新或清空。
func (s *Service) UpdateCertificate(ctx context.Context, actor, ip, id string, in CertificateInput) (*CertificateDTO, error) {
	cleanID := strings.TrimSpace(id)
	recMu := s.recordLockForCert(cleanID)
	recMu.Lock()

	rec, err := s.findCertRecord(cleanID)
	if err != nil {
		recMu.Unlock()
		return nil, err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		recMu.Unlock()
		return nil, fmt.Errorf("%w: certificate is owned by %q and is read-only", ErrConflict, owner)
	}

	prevDomains := decodeDomains(rec.GetString("domains"))
	prevAccount := rec.GetString("account")
	prevKeyType := rec.GetString("key_type")
	prevDeploy := rec.GetBool("deploy_ingress")

	domainsChanged := false
	reissueConfigChanged := false
	if len(in.Domains) > 0 {
		domains, err := NormalizeDomains(in.Domains)
		if err != nil {
			recMu.Unlock()
			return nil, err
		}
		if !slices.Equal(prevDomains, domains) {
			domainsChanged = true
		}
		b, _ := json.Marshal(domains)
		rec.Set("domains", string(b))
	}
	if strings.TrimSpace(in.AccountID) != "" {
		accID := strings.TrimSpace(in.AccountID)
		if _, err := s.findAccountRecord(accID); err != nil {
			recMu.Unlock()
			return nil, fmt.Errorf("%w: invalid account: %v", ErrInvalidInput, err)
		}
		if accID != prevAccount {
			reissueConfigChanged = true
		}
		rec.Set("account", accID)
	}
	if strings.TrimSpace(in.DNSProviderID) != "" {
		if _, err := s.findAndCheckDNSProvider(in.DNSProviderID); err != nil {
			recMu.Unlock()
			return nil, err
		}
		rec.Set("dns_provider", strings.TrimSpace(in.DNSProviderID))
	}
	if strings.TrimSpace(in.KeyType) != "" {
		kt, _, err := NormalizeKeyType(in.KeyType)
		if err != nil {
			recMu.Unlock()
			return nil, err
		}
		if kt != prevKeyType {
			reissueConfigChanged = true
		}
		rec.Set("key_type", kt)
	}
	if in.DeployIngress != nil {
		rec.Set("deploy_ingress", *in.DeployIngress)
	}
	if in.ExportDir != nil {
		exportDir, err := s.validateExportDirInput(*in.ExportDir)
		if err != nil {
			recMu.Unlock()
			return nil, err
		}
		rec.Set("export_dir", exportDir)
	}

	if domainsChanged {
		rec.Set("status", StatusPending)
		rec.Set("last_error", "")
		rec.Set("fail_count", 0)
		rec.Set("next_attempt_at", "")
	}

	if err := s.app.Save(rec); err != nil {
		recMu.Unlock()
		return nil, fmt.Errorf("update certificate: %w", err)
	}
	newDeploy := rec.GetBool("deploy_ingress")
	dto := s.recordToCertificateDTO(rec, s.loadAccountCAMap(), s.loadDNSProviderInfoMap(), s.loadIngressHostnames())
	if domainsChanged || reissueConfigChanged {
		dto.EffectiveOnNextIssue = true
	}
	recMu.Unlock()

	if prevDeploy != newDeploy {
		_ = s.notifyCertUpdated(ctx)
	}

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "acme.cert.update",
		Target: dto.ID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"domains":                 dto.Domains,
			"deploy_ingress":          dto.DeployIngress,
			"export_dir":              dto.ExportDir,
			"domains_changed":         domainsChanged,
			"reissue_config_changed":  reissueConfigChanged,
			"effective_on_next_issue": dto.EffectiveOnNextIssue,
			"status":                  dto.Status,
		},
		IP: ip,
	})
	return &dto, nil
}

// DeleteCertificate 删除证书及其私钥，并通知 ingress 卸载该证书；返回原匹配该证书的 ingress 路由列表供提示（M9：持记录锁）。
func (s *Service) DeleteCertificate(ctx context.Context, actor, ip, id string) ([]string, error) {
	cleanID := strings.TrimSpace(id)
	recMu := s.recordLockForCert(cleanID)
	recMu.Lock()

	rec, err := s.findCertRecord(cleanID)
	if err != nil {
		recMu.Unlock()
		return nil, err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		recMu.Unlock()
		return nil, fmt.Errorf("%w: certificate is owned by %q and is read-only", ErrConflict, owner)
	}

	domains := decodeDomains(rec.GetString("domains"))
	usedBy := matchIngressHostnames(domains, s.loadIngressHostnames())
	keyID := rec.GetString("key")

	if err := s.app.Delete(rec); err != nil {
		recMu.Unlock()
		return nil, fmt.Errorf("delete certificate: %w", err)
	}
	recMu.Unlock()

	if keyID != "" {
		_ = s.secrets.Delete(ctx, actor, ip, keyID)
	}
	_ = s.notifyCertUpdated(ctx)

	s.recordAudit(ctx, audit.Event{
		Actor:  actor,
		Action: "acme.cert.delete",
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"domains":        domains,
			"ingress_routes": usedBy,
		},
		IP: ip,
	})
	return usedBy, nil
}

// -----------------------------------------------------------------------------
// Reconciler Plan / Preview / Apply（签发与续签）
// -----------------------------------------------------------------------------

// Plan 实现 reconcile.Module：为指定证书 ID 构建签发/续签 Plan（Reversible=false，绝不含私钥）。
func (s *Service) Plan(ctx context.Context, desired any) (*reconcile.Plan, error) {
	certID, ok := desired.(string)
	if !ok || strings.TrimSpace(certID) == "" {
		return nil, fmt.Errorf("%w: acme Plan expects certificate ID string", ErrInvalidInput)
	}
	pending, err := s.buildIssuePlan(ctx, strings.TrimSpace(certID))
	if err != nil {
		return nil, err
	}
	s.storePendingPlan(pending)
	return pending.plan, nil
}

// PreviewIssue 为指定证书生成签发/续签 Plan 预览（只读，不触碰远端 DNS 或 CA）。
func (s *Service) PreviewIssue(ctx context.Context, certID string) (*IssuePreviewResponse, error) {
	pending, err := s.buildIssuePlan(ctx, strings.TrimSpace(certID))
	if err != nil {
		return nil, err
	}
	s.storePendingPlan(pending)
	return pending.preview, nil
}

// ApplyIssue 执行已预览的证书签发 Plan；M11：必须携带非空且有效的 plan_id，禁止跳过预览直接签发。
func (s *Service) ApplyIssue(ctx context.Context, actor, _ /*ip*/, certID, planID string) (*reconcile.Result, error) {
	if strings.TrimSpace(planID) == "" {
		return nil, fmt.Errorf("%w: plan_id is required; preview issuance first", ErrInvalidInput)
	}
	p, err := s.consumePendingPlan(planID, certID)
	if err != nil {
		return nil, err
	}
	return s.reconciler.Execute(ctx, actor, p.plan)
}

// RenewNow 立即续签指定证书（无需事先预览，仅供 /renew 接口使用；M11）。
func (s *Service) RenewNow(ctx context.Context, actor, _ /*ip*/, certID string) (*reconcile.Result, error) {
	p, err := s.buildIssuePlan(ctx, strings.TrimSpace(certID))
	if err != nil {
		return nil, err
	}
	return s.reconciler.Execute(ctx, actor, p.plan)
}

func (s *Service) buildIssuePlan(_ context.Context, certID string) (*pendingIssuePlan, error) {
	rec, err := s.findCertRecord(certID)
	if err != nil {
		return nil, err
	}
	acc, err := s.findAccountRecord(rec.GetString("account"))
	if err != nil {
		return nil, fmt.Errorf("%w: certificate account missing: %v", ErrInvalidInput, err)
	}
	dnsProv, err := s.findAndCheckDNSProvider(rec.GetString("dns_provider"))
	if err != nil {
		return nil, err
	}

	domains := decodeDomains(rec.GetString("domains"))
	if len(domains) == 0 {
		return nil, fmt.Errorf("%w: certificate has no valid domains", ErrInvalidInput)
	}
	challenges := ChallengeRecordsForDomains(domains)

	var warnings []WarningItem
	if acc.GetString("ca") == CALetsEncrypt {
		warnings = append(warnings, WarningItem{Code: WarnLEProductionRateLimit})
	}
	exportDir := strings.TrimSpace(rec.GetString("export_dir"))
	if exportDir != "" && s.exportRoot == "" {
		warnings = append(warnings, WarningItem{
			Code: WarnExportRootNotSet,
			Params: map[string]any{
				"export_dir": exportDir,
				"env_var":    EnvCertExportRoot,
			},
		})
	}

	op := reconcile.OpCreate
	if rec.GetString("cert_pem") != "" {
		op = reconcile.OpUpdate
	}
	planID := fmt.Sprintf("acme-%s-%s", rec.Id, core.GenerateDefaultRandomId())
	target := fmt.Sprintf("acme:%s:%s", rec.Id, domains[0])
	change := reconcile.Change{
		Module:     ModuleName,
		Target:     target,
		Op:         op,
		Reversible: false,
		Before: map[string]any{
			"status":     rec.GetString("status"),
			"not_after":  rec.GetString("not_after"),
			"fail_count": rec.GetInt("fail_count"),
		},
		After: map[string]any{
			"certificate_id":    rec.Id,
			"domains":           domains,
			"ca":                acc.GetString("ca"),
			"directory_url":     acc.GetString("directory_url"),
			"dns_provider_id":   dnsProv.Id,
			"dns_provider_name": dnsProv.GetString("name"),
			"dns_provider_type": dnsProv.GetString("type"),
			"challenge_records": challenges,
			"key_type":          rec.GetString("key_type"),
			"deploy_ingress":    rec.GetBool("deploy_ingress"),
			"export_dir":        exportDir,
		},
	}

	plan := &reconcile.Plan{
		ID:      planID,
		Source:  ModuleName,
		Changes: []reconcile.Change{change},
		Warns:   FormatPlanWarns(warnings),
	}

	expiresAt := s.now().UTC().Add(s.planTTL)
	preview := &IssuePreviewResponse{
		PlanID:           planID,
		ExpiresAt:        expiresAt.Format(time.RFC3339),
		CertificateID:    rec.Id,
		Domains:          domains,
		CA:               acc.GetString("ca"),
		DirectoryURL:     acc.GetString("directory_url"),
		DNSProviderID:    dnsProv.Id,
		DNSProviderName:  dnsProv.GetString("name"),
		DNSProviderType:  dnsProv.GetString("type"),
		ChallengeRecords: challenges,
		DeployIngress:    rec.GetBool("deploy_ingress"),
		ExportDir:        exportDir,
		Warnings:         warnings,
		Plan:             plan,
	}
	return &pendingIssuePlan{
		id:        planID,
		certID:    rec.Id,
		expiresAt: expiresAt,
		plan:      plan,
		preview:   preview,
	}, nil
}

// ApplyChange 实现 reconcile.Module：执行真正的 DNS-01 签发、落库、热更新 ingress 与文件导出；
// 同时支持外部所有者（owned_by 非空，如 Exposure 聚合 Plan）的幂等创建签发与删除。
// M9：使用两级证书锁（issueLock 串行化签发，recordLock 保护短事务读改写）并在写入前重新读取最新记录，
// 防止覆盖签发期间并发发生的 export_dir/deploy_ingress 修改，或在证书已被删除时产生孤儿私钥；
// 若由 system:scheduler 发起，在锁内重检续签资格避免重复签发。
func (s *Service) ApplyChange(ctx context.Context, change reconcile.Change) error {
	if change.Op == reconcile.OpNoop {
		return nil
	}
	if handled, err := s.applyOwnedChangeIfApplicable(ctx, change); handled {
		return err
	}

	afterMap, ok := change.After.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: unexpected acme change payload", ErrInvalidInput)
	}
	certID, _ := afterMap["certificate_id"].(string)
	if certID == "" {
		return fmt.Errorf("%w: missing certificate_id in acme change", ErrInvalidInput)
	}
	return s.issueCertByID(ctx, certID)
}

func (s *Service) issueCertByID(ctx context.Context, certID string) error {
	issueMu := s.issueLockForCert(certID)
	issueMu.Lock()
	defer issueMu.Unlock()

	recMu := s.recordLockForCert(certID)
	now := s.now().UTC()
	today := now.Format("2006-01-02")

	// Phase 1（持记录锁）：重读最新记录，校验调度资格与当日次数上限，仅更新尝试计数与状态
	recMu.Lock()
	rec, err := s.findCertRecord(certID)
	if err != nil {
		recMu.Unlock()
		return err
	}
	if isSchedulerOrigin(ctx) {
		due, _ := s.evaluateRenewalEligibility(rec, now, today)
		if !due {
			recMu.Unlock()
			reconcile.SetStepDetail(ctx, "skipped_reason", "no_longer_due")
			return reconcile.ErrStepSkipped
		}
	}
	accountID := rec.GetString("account")
	acc, err := s.findAccountRecord(accountID)
	if err != nil {
		recMu.Unlock()
		return err
	}
	dnsProvRec, err := s.findAndCheckDNSProvider(rec.GetString("dns_provider"))
	if err != nil {
		recMu.Unlock()
		return err
	}

	attempts := rec.GetInt("daily_attempts")
	if rec.GetString("daily_attempts_date") != today {
		attempts = 0
	}
	if attempts >= MaxDailyAttempts {
		recMu.Unlock()
		return fmt.Errorf("%w: certificate %s already attempted %d times on %s", ErrDailyLimitReached, certID, attempts, today)
	}

	domains := decodeDomains(rec.GetString("domains"))
	normKeyType, legoKeyType, err := NormalizeKeyType(rec.GetString("key_type"))
	if err != nil {
		recMu.Unlock()
		s.recordIssueFailureByID(certID, now, err)
		return err
	}

	accountKeyID := acc.GetString("key")
	dirURL := acc.GetString("directory_url")
	email := acc.GetString("email")
	regURI := acc.GetString("registration_uri")
	caBundle := acc.GetString("ca_bundle")

	// 记录当日尝试次数
	rec.Set("daily_attempts", attempts+1)
	rec.Set("daily_attempts_date", today)
	if !hasCurrentlyValidCert(rec, now) {
		rec.Set("status", StatusRenewing)
	}
	if err := s.app.Save(rec); err != nil {
		recMu.Unlock()
		return fmt.Errorf("update certificate attempt state: %w", err)
	}
	recMu.Unlock()

	// Phase 2（不持记录锁，允许签发期间并发编辑/删除证书而不死锁）：解密凭据并向 CA 签发
	acmeCtx := secret.WithCaller(ctx, ModuleName)
	accountKeyPEM, err := s.secrets.Resolve(acmeCtx, accountKeyID)
	if err != nil {
		s.recordIssueFailureByID(certID, now, fmt.Errorf("resolve ACME account key: %w", err))
		return err
	}

	txtProv, err := s.buildTXTProvider(acmeCtx, dnsProvRec)
	if err != nil {
		s.recordIssueFailureByID(certID, now, err)
		return err
	}

	// 无论签发成功或中途异常退出，退出前一律补清该证书关联的所有残留 TXT 记录。
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		s.cleanupPendingTXTForCert(cleanupCtx, certID)
	}()

	req := IssueRequest{
		CertID:        certID,
		Domains:       domains,
		KeyType:       legoKeyType,
		DirectoryURL:  dirURL,
		Email:         email,
		RegURI:        regURI,
		AccountKeyPEM: accountKeyPEM,
		CABundle:      caBundle,
		ProviderID:    dnsProvRec.Id,
		ProviderType:  dnsProvRec.GetString("type"),
		TXTProvider:   txtProv,
	}

	issueFn := s.issueFunc
	if issueFn == nil {
		issueFn = s.issueWithLego
	}
	res, err := issueFn(ctx, req)
	if err != nil {
		s.recordIssueFailureByID(certID, now, err)
		return err
	}
	if res == nil || len(res.CertPEM) == 0 || len(res.KeyPEM) == 0 {
		err = errors.New("ACME issuer returned empty certificate or private key")
		s.recordIssueFailureByID(certID, now, err)
		return err
	}

	notBefore, notAfter, err := ParseLeafCertificateValidity(res.CertPEM)
	if err != nil {
		s.recordIssueFailureByID(certID, now, err)
		return err
	}

	// Phase 3（持记录锁重读最新记录）：防止覆盖签发期间对 export_dir/deploy_ingress 的修改，并在证书已被删除时避免写入孤儿私钥。
	// R2 裁定：比较 domains、key_type、account 三个字段，签发期间任一字段被改过时不把状态写成 valid，而是保持 pending。
	recMu.Lock()
	freshRec, err := s.findCertRecord(certID)
	if err != nil {
		recMu.Unlock()
		return err
	}
	freshKeyType, _, _ := NormalizeKeyType(freshRec.GetString("key_type"))
	configChangedDuringIssue := !slices.Equal(decodeDomains(freshRec.GetString("domains")), domains) ||
		freshRec.GetString("account") != accountID ||
		freshKeyType != normKeyType

	oldKeyID := freshRec.GetString("key")
	newKeyName := fmt.Sprintf("acme-tls-key-%s-%s", freshRec.Id, core.GenerateDefaultRandomId())
	newKeyMeta, err := s.secrets.Create(ctx, audit.SystemActor(ModuleName), "", secret.CreateInput{
		Name:        newKeyName,
		Kind:        secret.KindTLSKey,
		Value:       string(res.KeyPEM),
		Description: fmt.Sprintf("TLS private key for certificate %s (%s)", freshRec.Id, domains[0]),
	})
	if err != nil {
		recMu.Unlock()
		s.recordIssueFailureByID(certID, now, fmt.Errorf("store TLS private key: %w", err))
		return err
	}

	if configChangedDuringIssue {
		freshRec.Set("status", StatusPending)
	} else {
		freshRec.Set("status", StatusValid)
	}
	freshRec.Set("cert_pem", string(res.CertPEM))
	freshRec.Set("key", newKeyMeta.ID)
	freshRec.Set("not_before", notBefore.Format(time.RFC3339))
	freshRec.Set("not_after", notAfter.Format(time.RFC3339))
	freshRec.Set("last_error", "")
	freshRec.Set("fail_count", 0)
	freshRec.Set("next_attempt_at", "")
	if err := s.app.Save(freshRec); err != nil {
		// 写库失败，清理本次未引用的新私钥，并恢复状态避免一直停在 renewing（S8）
		_ = s.secrets.Delete(ctx, audit.SystemActor(ModuleName), "", newKeyMeta.ID)
		recMu.Unlock()
		s.recordIssueFailureByID(certID, now, fmt.Errorf("persist issued certificate: %w", err))
		return fmt.Errorf("persist issued certificate: %w", err)
	}
	deployIngress := freshRec.GetBool("deploy_ingress")
	exportDir := strings.TrimSpace(freshRec.GetString("export_dir"))
	recMu.Unlock()

	// 写库成功后清理旧私钥（freshRec 已指向 newKeyMeta.ID，不会触发 S13 引用拦截）
	if oldKeyID != "" && oldKeyID != newKeyMeta.ID {
		_ = s.secrets.Delete(ctx, audit.SystemActor(ModuleName), "", oldKeyID)
	}

	// 2. 热更新 ingress 内存证书表
	if deployIngress {
		if hookErr := s.notifyCertUpdated(ctx); hookErr != nil {
			reconcile.AddStepWarningCode(ctx, WarnIngressReloadFailed, map[string]any{
				"error": hookErr.Error(),
			})
		}
	}

	// 3. 文件导出（如配置了 export_dir，使用最新记录里的 export_dir）
	exportedPath := ""
	if exportDir != "" {
		if s.exportRoot == "" {
			reconcile.AddStepWarningCode(ctx, WarnExportRootNotSet, map[string]any{
				"export_dir": exportDir,
				"env_var":    EnvCertExportRoot,
			})
		} else {
			outDir, expErr := ExportCertificate(s.exportRoot, exportDir, res.CertPEM, res.KeyPEM)
			if expErr != nil {
				reconcile.AddStepWarningCode(ctx, WarnExportFailed, map[string]any{
					"export_dir": exportDir,
					"error":      expErr.Error(),
				})
			} else {
				exportedPath = outDir
			}
		}
	}

	reconcile.SetStepDetail(ctx, "certificate_id", freshRec.Id)
	reconcile.SetStepDetail(ctx, "domains", domains)
	reconcile.SetStepDetail(ctx, "not_before", notBefore.Format(time.RFC3339))
	reconcile.SetStepDetail(ctx, "not_after", notAfter.Format(time.RFC3339))
	if configChangedDuringIssue {
		reconcile.SetStepDetail(ctx, "config_changed_during_issue", true)
	}
	if exportedPath != "" {
		reconcile.SetStepDetail(ctx, "exported_dir", exportedPath)
	}
	return nil
}

// RevertChange 实现 reconcile.Module：
// - 对于外部所有者（Exposure）新建并签发的 owned 证书（Reversible=true），回滚时删除该 owned 证书及私钥并重载 ingress（M3d §4.3）；
// - 手动证书签发或删除不可自动回滚，返回明确错误。
func (s *Service) RevertChange(ctx context.Context, change reconcile.Change) error {
	if handled, err := s.revertOwnedChangeIfApplicable(ctx, change); handled {
		return err
	}
	return fmt.Errorf("ACME certificate issuance (%s) is irreversible and cannot be rolled back automatically", change.Target)
}

func (s *Service) issueWithLego(ctx context.Context, req IssueRequest) (*IssueResult, error) {
	ensureLegoCNAMEDisabled()

	accountKey, err := parsePrivateKeyPEM(req.AccountKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse ACME account private key: %w", err)
	}
	user := &legoAccountUser{
		email: req.Email,
		key:   accountKey,
	}
	if req.RegURI != "" {
		user.reg = &registration.Resource{URI: req.RegURI}
	}

	httpClient, err := s.newACMEHTTPClient(req.CABundle)
	if err != nil {
		return nil, err
	}
	cfg := lego.NewConfig(user)
	cfg.CADirURL = req.DirectoryURL
	cfg.Certificate.KeyType = req.KeyType
	cfg.HTTPClient = httpClient

	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("init lego client: %w", err)
	}
	if user.reg == nil {
		reg, regErr := client.Registration.ResolveAccountByKey()
		if regErr != nil {
			return nil, fmt.Errorf("resolve ACME account registration: %w", regErr)
		}
		user.reg = reg
	}

	dnsProv := newDNS01ChallengeProvider(
		ctx,
		s.app,
		s.netMgr,
		req.TXTProvider,
		req.ProviderID,
		req.ProviderType,
		req.CertID,
		s.authoritativeDNSOverride,
		s.propagationTimeout,
		s.pollingInterval,
		s.logger,
	)

	opts := make([]dns01.ChallengeOption, 0, len(s.extraDNS01Opts)+1)
	opts = append(opts, s.extraDNS01Opts...)
	// 必须最后注册 WrapPreCheck，确保无论外部传入何种递归 DNS 选项，传播检查全部走 netx.Resolver
	opts = append(opts, dns01.WrapPreCheck(dnsProv.PreCheck))

	if err := client.Challenge.SetDNS01Provider(dnsProv, opts...); err != nil {
		return nil, fmt.Errorf("configure lego DNS-01 provider: %w", err)
	}

	certRes, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: req.Domains,
		Bundle:  true,
	})
	if err != nil {
		return nil, fmt.Errorf("obtain ACME certificate: %w", err)
	}

	return &IssueResult{
		CertPEM: certRes.Certificate,
		KeyPEM:  certRes.PrivateKey,
	}, nil
}

// -----------------------------------------------------------------------------
// 待清理 TXT 记录补清（失败路径 + 启动补清）
// -----------------------------------------------------------------------------

// CleanupAllPendingTXT 扫描 acme_pending_txt 中残留的挑战 TXT 记录并逐条按值清理；
// 对每张关联证书先 TryLock 签发锁，避免并发签发窗口内误删进行中的挑战记录。
func (s *Service) CleanupAllPendingTXT(ctx context.Context) int {
	return s.cleanupPendingTXTBefore(ctx, time.Time{})
}

// CleanupStartupPendingTXT 供进程启动时补清上次异常中断残留的 TXT 记录（M3a review-3 建议 2）：
// 1. 仅清理创建时间早于进程启动时刻 cutoff 的记录，防止启动 goroutine 与首个并发签发请求竞态；
// 2. 对每张关联证书先 TryLock 签发锁，锁被占用说明正在签发中，直接跳过。
func (s *Service) CleanupStartupPendingTXT(ctx context.Context, cutoff time.Time) int {
	return s.cleanupPendingTXTBefore(ctx, cutoff)
}

// CleanupStalePendingTXT 供 12 小时定时巡检调用（R1）：
// 1. 仅清理创建时间早于 propagationTimeout + 5 分钟的陈旧记录；
// 2. 对每张关联证书先 TryLock 签发锁，锁被占用说明正在签发中，直接跳过，绝不误删进行中的 DNS-01 挑战 TXT。
func (s *Service) CleanupStalePendingTXT(ctx context.Context) int {
	cutoff := s.now().UTC().Add(-(s.propagationTimeout + 5*time.Minute))
	return s.cleanupPendingTXTBefore(ctx, cutoff)
}

func (s *Service) cleanupPendingTXTBefore(ctx context.Context, cutoff time.Time) int {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionACMEPendingTXT)
	if err != nil {
		return 0
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC").All(&recs); err != nil {
		s.logger.Warn("failed to query acme_pending_txt for cleanup", "error", err)
		return 0
	}
	if len(recs) == 0 {
		return 0
	}

	var orphanGroup []*core.Record
	byCert := make(map[string][]*core.Record)
	certOrder := make([]string, 0)

	for _, r := range recs {
		if !cutoff.IsZero() {
			created := r.GetDateTime("created").Time().UTC()
			if !created.IsZero() && !created.Before(cutoff) {
				continue
			}
		}
		certID := strings.TrimSpace(r.GetString("cert_id"))
		if certID == "" {
			orphanGroup = append(orphanGroup, r)
			continue
		}
		if _, exists := byCert[certID]; !exists {
			certOrder = append(certOrder, certID)
		}
		byCert[certID] = append(byCert[certID], r)
	}

	cleaned := 0
	if len(orphanGroup) > 0 {
		cleaned += s.cleanupPendingRecords(ctx, orphanGroup)
	}
	for _, certID := range certOrder {
		if ctx.Err() != nil {
			break
		}
		issueMu := s.issueLockForCert(certID)
		if !issueMu.TryLock() {
			continue
		}
		cleaned += s.cleanupPendingRecords(ctx, byCert[certID])
		issueMu.Unlock()
	}
	return cleaned
}

func (s *Service) cleanupPendingTXTForCert(ctx context.Context, certID string) int {
	if certID == "" {
		return 0
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionACMEPendingTXT)
	if err != nil {
		return 0
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).Where(dbx.HashExp{"cert_id": certID}).All(&recs); err != nil {
		return 0
	}
	return s.cleanupPendingRecords(ctx, recs)
}

func (s *Service) cleanupPendingRecords(ctx context.Context, recs []*core.Record) int {
	if len(recs) == 0 {
		return 0
	}
	acmeCtx := secret.WithCaller(ctx, ModuleName)
	provCache := make(map[string]provider.TXTProvider)
	cleaned := 0

	for _, r := range recs {
		provID := r.GetString("provider")
		zone := r.GetString("zone")
		fqdn := r.GetString("fqdn")
		val := r.GetString("value")

		txtProv, cached := provCache[provID]
		if !cached {
			dnsRec, err := s.app.FindRecordById(migrations.CollectionDNSProviders, provID)
			if err != nil {
				// DNS 服务商本身已被删除，无法远端清理，移除孤立待清理记录避免无限堆积
				_ = s.app.Delete(r)
				continue
			}
			built, err := s.buildTXTProvider(acmeCtx, dnsRec)
			if err != nil {
				s.logger.Warn("failed to build DNS provider for pending TXT cleanup", "provider_id", provID, "error", err)
				continue
			}
			txtProv = built
			provCache[provID] = txtProv
		}

		if err := txtProv.RemoveTXT(ctx, zone, fqdn, val); err != nil {
			s.logger.Warn("failed to clean up pending ACME TXT record", "fqdn", fqdn, "error", err)
			continue
		}
		if err := s.app.Delete(r); err == nil {
			cleaned++
		}
	}
	return cleaned
}

// -----------------------------------------------------------------------------
// 内部辅助函数
// -----------------------------------------------------------------------------

func (s *Service) newACMEHTTPClient(caBundle string) (*http.Client, error) {
	pool, err := ValidateCABundle(caBundle)
	if err != nil {
		return nil, err
	}
	return s.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout: 60 * time.Second,
		Family:  netx.FamilyAny,
		RootCAs: pool,
	}), nil
}

func (s *Service) buildTXTProvider(acmeCtx context.Context, dnsProvRec *core.Record) (provider.TXTProvider, error) {
	provType := strings.ToLower(strings.TrimSpace(dnsProvRec.GetString("type")))
	credID := strings.TrimSpace(dnsProvRec.GetString("credential"))
	credPlain := ""
	if credID != "" {
		resolved, err := s.secrets.Resolve(acmeCtx, credID)
		if err != nil {
			return nil, fmt.Errorf("resolve DNS provider credential: %w", err)
		}
		credPlain = resolved
	} else if provType != provider.TypeFake {
		return nil, fmt.Errorf("%w: DNS provider %q has no credential configured", ErrInvalidInput, dnsProvRec.GetString("name"))
	}

	built, err := s.registry.Build(provType, dnsProvRec.Id, credPlain)
	if err != nil {
		return nil, fmt.Errorf("build DNS provider %q: %w", provType, err)
	}
	txtProv, ok := built.(provider.TXTProvider)
	if !ok {
		return nil, fmt.Errorf("%w: DNS provider %q does not support DNS-01 TXT records", ErrInvalidInput, provType)
	}
	return txtProv, nil
}

func (s *Service) recordIssueFailureByID(certID string, now time.Time, issueErr error) {
	recMu := s.recordLockForCert(certID)
	recMu.Lock()
	defer recMu.Unlock()

	rec, err := s.findCertRecord(certID)
	if err != nil {
		// 证书在签发期间已被删除，不写入孤立更新
		return
	}
	failCount := rec.GetInt("fail_count") + 1
	backoff := ComputeBackoff(failCount)
	nextAt := now.Add(backoff).UTC().Format(time.RFC3339)

	rec.Set("fail_count", failCount)
	rec.Set("next_attempt_at", nextAt)
	rec.Set("last_error", truncateError(issueErr.Error(), 2048))

	// R2 裁定：
	// - 若现有证书仍在有效期内且叶子证书 SAN 完整覆盖当前配置的全部 domains（例如续签或仅改 key_type/account 失败），保持 valid；
	// - 若现有证书有效但不覆盖修改后的 domains，保持 pending，绝不得写回 valid；
	// - 若已过期置为 expired；从未签发成功过置为 failed。
	if hasCurrentlyValidCert(rec, now) {
		if CertCoversAllDomains([]byte(rec.GetString("cert_pem")), decodeDomains(rec.GetString("domains"))) {
			rec.Set("status", StatusValid)
		} else {
			rec.Set("status", StatusPending)
		}
	} else if isCertExpired(rec, now) {
		rec.Set("status", StatusExpired)
	} else {
		rec.Set("status", StatusFailed)
	}
	_ = s.app.Save(rec)
}

func hasCurrentlyValidCert(rec *core.Record, now time.Time) bool {
	if strings.TrimSpace(rec.GetString("cert_pem")) == "" || strings.TrimSpace(rec.GetString("key")) == "" {
		return false
	}
	na, err := time.Parse(time.RFC3339, strings.TrimSpace(rec.GetString("not_after")))
	if err != nil {
		return false
	}
	return na.After(now)
}

func isCertExpired(rec *core.Record, now time.Time) bool {
	na, err := time.Parse(time.RFC3339, strings.TrimSpace(rec.GetString("not_after")))
	if err != nil {
		return false
	}
	return !na.After(now)
}

func (s *Service) validateExportDirInput(raw string) (string, error) {
	rel, err := ValidateExportDirRelative(raw)
	if err != nil {
		return "", err
	}
	if rel == "" {
		return "", nil
	}
	if s.exportRoot == "" {
		return "", ErrExportDisabled
	}
	if _, err := ResolveSafeExportDir(s.exportRoot, rel); err != nil {
		return "", err
	}
	return rel, nil
}

func (s *Service) findAccountRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(migrations.CollectionACMEAccounts, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) findCertRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(migrations.CollectionCertificates, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (s *Service) findAndCheckDNSProvider(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, fmt.Errorf("%w: dns_provider is required", ErrInvalidInput)
	}
	rec, err := s.app.FindRecordById(migrations.CollectionDNSProviders, cleanID)
	if err != nil {
		return nil, fmt.Errorf("%w: dns_provider %q not found", ErrInvalidInput, cleanID)
	}
	provType := strings.ToLower(strings.TrimSpace(rec.GetString("type")))
	if !s.registry.IsSupported(provType) {
		return nil, fmt.Errorf("%w: dns_provider type %q is not enabled", ErrInvalidInput, provType)
	}
	return rec, nil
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
	s.plansMu.Lock()
	defer s.plansMu.Unlock()
	now := s.now().UTC()
	for id, old := range s.plans {
		if now.After(old.expiresAt) {
			delete(s.plans, id)
		}
	}
	s.plans[p.id] = p
}

func (s *Service) consumePendingPlan(planID, certID string) (*pendingIssuePlan, error) {
	s.plansMu.Lock()
	defer s.plansMu.Unlock()
	p, ok := s.plans[strings.TrimSpace(planID)]
	if !ok {
		return nil, fmt.Errorf("%w: plan %q not found or expired; please preview again", ErrNotFound, planID)
	}
	delete(s.plans, p.id)
	if s.now().UTC().After(p.expiresAt) {
		return nil, fmt.Errorf("%w: plan %q has expired; please preview again", ErrConflict, planID)
	}
	if p.certID != strings.TrimSpace(certID) {
		return nil, fmt.Errorf("%w: plan %q does not belong to certificate %q", ErrInvalidInput, planID, certID)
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

func (s *Service) loadAccountCAMap() map[string]string {
	out := make(map[string]string)
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionACMEAccounts)
	if err != nil {
		return out
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).All(&recs); err != nil {
		return out
	}
	for _, r := range recs {
		out[r.Id] = r.GetString("ca")
	}
	return out
}

type dnsProvBrief struct {
	name string
	typ  string
}

func (s *Service) loadDNSProviderInfoMap() map[string]dnsProvBrief {
	out := make(map[string]dnsProvBrief)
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

func (s *Service) loadIngressHostnames() []string {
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

func matchIngressHostnames(certDomains, ingressHostnames []string) []string {
	var matched []string
	for _, host := range ingressHostnames {
		if DomainMatchesCert(host, certDomains) {
			matched = append(matched, host)
		}
	}
	return matched
}

func recordToAccountDTO(r *core.Record) AccountDTO {
	return AccountDTO{
		ID:              r.Id,
		CA:              r.GetString("ca"),
		DirectoryURL:    r.GetString("directory_url"),
		Email:           r.GetString("email"),
		KeyID:           r.GetString("key"),
		RegistrationURI: r.GetString("registration_uri"),
		HasCABundle:     strings.TrimSpace(r.GetString("ca_bundle")) != "",
		Created:         r.GetString("created"),
		Updated:         r.GetString("updated"),
	}
}

func (s *Service) recordToCertificateDTO(r *core.Record, accCAs map[string]string, provMap map[string]dnsProvBrief, ingressHosts []string) CertificateDTO {
	domains := decodeDomains(r.GetString("domains"))
	accID := r.GetString("account")
	provID := r.GetString("dns_provider")
	pb := provMap[provID]

	status := r.GetString("status")
	if status == StatusValid && isCertExpired(r, s.now().UTC()) {
		status = StatusExpired
	}

	return CertificateDTO{
		ID:                r.Id,
		Domains:           domains,
		AccountID:         accID,
		AccountCA:         accCAs[accID],
		DNSProviderID:     provID,
		DNSProviderName:   pb.name,
		DNSProviderType:   pb.typ,
		KeyType:           r.GetString("key_type"),
		Status:            status,
		CertPEM:           r.GetString("cert_pem"),
		KeyID:             r.GetString("key"),
		NotBefore:         r.GetString("not_before"),
		NotAfter:          r.GetString("not_after"),
		LastError:         r.GetString("last_error"),
		FailCount:         r.GetInt("fail_count"),
		NextAttemptAt:     r.GetString("next_attempt_at"),
		DailyAttempts:     r.GetInt("daily_attempts"),
		DailyAttemptsDate: r.GetString("daily_attempts_date"),
		DeployIngress:     r.GetBool("deploy_ingress"),
		ExportDir:         r.GetString("export_dir"),
		OwnedBy:           r.GetString("owned_by"),
		IngressRoutes:     matchIngressHostnames(domains, ingressHosts),
		Created:           r.GetString("created"),
		Updated:           r.GetString("updated"),
	}
}

func decodeDomains(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return []string{}
	}
	return out
}

func parsePrivateKeyPEM(raw string) (crypto.PrivateKey, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, errors.New("no PEM block found in private key")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported private key PEM format")
}

func truncateError(msg string, maxLen int) string {
	if len(msg) <= maxLen {
		return msg
	}
	return msg[:maxLen]
}
