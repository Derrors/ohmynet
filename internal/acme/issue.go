package acme

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/netx"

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

type certIssueAttempt struct {
	accountID    string
	accountKeyID string
	dirURL       string
	email        string
	regURI       string
	caBundle     string
	dnsProvInfo  *DNSProviderInfo
	domains      []string
	normKeyType  string
	legoKeyType  certcrypto.KeyType
}

type persistedCertOutcome struct {
	certID                   string
	deployIngress            bool
	exportDir                string
	configChangedDuringIssue bool
}

func (s *Service) issueCertByID(ctx context.Context, certID string) (issueErr error) {
	issueMu := s.issueLockForCert(certID)
	if !issueMu.TryLock() {
		s.hookMu.RLock()
		contendedFn := s.onIssueLockContendedHook
		s.hookMu.RUnlock()
		if contendedFn != nil {
			contendedFn(certID)
		}
		issueMu.Lock()
	}
	defer issueMu.Unlock()
	defer func() {
		// 若签发失败（非跳过），在仍持有签发锁时执行一次受管导出残留恢复：
		// 覆盖「启动恢复因 TryLock 跳过、随后该次并发签发也失败」的边界，避免崩溃残留滞留至下次成功签发或重启。
		if issueErr != nil && !errors.Is(issueErr, reconcile.ErrStepSkipped) {
			s.recoverCertExportWithIssueLockHeld(ctx, certID, s.now().UTC(), true)
		}
	}()

	recMu := s.recordLockForCert(certID)
	now := s.now().UTC()
	today := now.Format("2006-01-02")

	// Phase 1（持记录锁）：重读最新记录，校验调度资格与当日次数上限，仅更新尝试计数与状态
	attempt, err := s.prepareCertIssueAttempt(ctx, recMu, certID, now, today)
	if err != nil {
		return err
	}

	// Phase 2（不持记录锁，允许签发期间并发编辑/删除证书而不死锁）：解密凭据并向 CA 签发
	acmeCtx := secret.WithCaller(ctx, ModuleName)
	accountKeyPEM, err := s.secrets.Resolve(acmeCtx, attempt.accountKeyID)
	if err != nil {
		s.recordIssueFailureByID(certID, now, fmt.Errorf("resolve ACME account key: %w", err))
		return err
	}

	txtProv, err := s.buildTXTProvider(acmeCtx, attempt.dnsProvInfo)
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
		Domains:       attempt.domains,
		KeyType:       attempt.legoKeyType,
		DirectoryURL:  attempt.dirURL,
		Email:         attempt.email,
		RegURI:        attempt.regURI,
		AccountKeyPEM: accountKeyPEM,
		CABundle:      attempt.caBundle,
		ProviderID:    attempt.dnsProvInfo.ID,
		ProviderType:  attempt.dnsProvInfo.Type,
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

	// Phase 3（持记录锁重读最新记录）：保存新证书与私钥，避免覆盖并发编辑或写入孤儿私钥。
	outcome, err := s.persistIssuedCertificate(ctx, recMu, certID, attempt, res, notBefore, notAfter, now)
	if err != nil {
		return err
	}

	// Phase 4：热更新 ingress 证书表、按需文件导出并记录 reconcile 步骤详情。
	s.deployAndExportIssuedCertificate(ctx, outcome, attempt, res, notBefore, notAfter)
	return nil
}

func (s *Service) prepareCertIssueAttempt(
	ctx context.Context,
	recMu *sync.Mutex,
	certID string,
	now time.Time,
	today string,
) (*certIssueAttempt, error) {
	recMu.Lock()
	rec, err := s.findCertRecord(certID)
	if err != nil {
		recMu.Unlock()
		return nil, err
	}
	if isSchedulerOrigin(ctx) {
		due, _ := s.evaluateRenewalEligibility(rec, now, today)
		if !due {
			recMu.Unlock()
			reconcile.SetStepDetail(ctx, "skipped_reason", "no_longer_due")
			return nil, reconcile.ErrStepSkipped
		}
	}
	accountID := rec.GetString("account")
	acc, err := s.findAccountRecord(accountID)
	if err != nil {
		recMu.Unlock()
		return nil, err
	}
	dnsProvInfo, err := s.findAndCheckDNSProvider(ctx, rec.GetString("dns_provider"))
	if err != nil {
		recMu.Unlock()
		return nil, err
	}

	attempts := rec.GetInt("daily_attempts")
	if rec.GetString("daily_attempts_date") != today {
		attempts = 0
	}
	if attempts >= MaxDailyAttempts {
		recMu.Unlock()
		return nil, fmt.Errorf("%w: certificate %s already attempted %d times on %s", ErrDailyLimitReached, certID, attempts, today)
	}

	domains := decodeDomains(rec.GetString("domains"))
	normKeyType, legoKeyType, err := NormalizeKeyType(rec.GetString("key_type"))
	if err != nil {
		recMu.Unlock()
		s.recordIssueFailureByID(certID, now, err)
		return nil, err
	}

	attempt := &certIssueAttempt{
		accountID:    accountID,
		accountKeyID: acc.GetString("key"),
		dirURL:       acc.GetString("directory_url"),
		email:        acc.GetString("email"),
		regURI:       acc.GetString("registration_uri"),
		caBundle:     acc.GetString("ca_bundle"),
		dnsProvInfo:  dnsProvInfo,
		domains:      domains,
		normKeyType:  normKeyType,
		legoKeyType:  legoKeyType,
	}

	// 记录当日尝试次数
	rec.Set("daily_attempts", attempts+1)
	rec.Set("daily_attempts_date", today)
	if !hasCurrentlyValidCert(rec, now) {
		rec.Set("status", StatusRenewing)
	}
	if err := s.app.Save(rec); err != nil {
		recMu.Unlock()
		return nil, fmt.Errorf("update certificate attempt state: %w", err)
	}
	recMu.Unlock()
	return attempt, nil
}

func (s *Service) persistIssuedCertificate(
	ctx context.Context,
	recMu *sync.Mutex,
	certID string,
	attempt *certIssueAttempt,
	res *IssueResult,
	notBefore, notAfter, now time.Time,
) (*persistedCertOutcome, error) {
	// 持记录锁重读最新记录：防止覆盖签发期间对 export_dir/deploy_ingress 的修改，并在证书已被删除时避免写入孤儿私钥。
	// 比较 domains、key_type、account 三个字段，签发期间任一字段被改过时不把状态写成 valid，而是保持 pending。
	recMu.Lock()
	freshRec, err := s.findCertRecord(certID)
	if err != nil {
		recMu.Unlock()
		return nil, err
	}
	freshKeyType, _, _ := NormalizeKeyType(freshRec.GetString("key_type"))
	configChangedDuringIssue := !slices.Equal(decodeDomains(freshRec.GetString("domains")), attempt.domains) ||
		freshRec.GetString("account") != attempt.accountID ||
		freshKeyType != attempt.normKeyType

	oldKeyID := freshRec.GetString("key")
	newKeyName := fmt.Sprintf("acme-tls-key-%s-%s", freshRec.Id, core.GenerateDefaultRandomId())
	newKeyMeta, err := s.secrets.Create(ctx, audit.SystemActor(ModuleName), "", secret.CreateInput{
		Name:        newKeyName,
		Kind:        secret.KindTLSKey,
		Value:       string(res.KeyPEM),
		Description: fmt.Sprintf("TLS private key for certificate %s (%s)", freshRec.Id, attempt.domains[0]),
	})
	if err != nil {
		recMu.Unlock()
		s.recordIssueFailureByID(certID, now, fmt.Errorf("store TLS private key: %w", err))
		return nil, err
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
		// 写库失败，清理本次未引用的新私钥，并恢复状态避免一直停在 renewing
		_ = s.secrets.Delete(ctx, audit.SystemActor(ModuleName), "", newKeyMeta.ID)
		recMu.Unlock()
		s.recordIssueFailureByID(certID, now, fmt.Errorf("persist issued certificate: %w", err))
		return nil, fmt.Errorf("persist issued certificate: %w", err)
	}
	outcome := &persistedCertOutcome{
		certID:                   freshRec.Id,
		deployIngress:            freshRec.GetBool("deploy_ingress"),
		exportDir:                strings.TrimSpace(freshRec.GetString("export_dir")),
		configChangedDuringIssue: configChangedDuringIssue,
	}
	recMu.Unlock()

	// 写库成功后清理旧私钥（freshRec 已指向 newKeyMeta.ID，不会触发密钥引用拦截）
	if oldKeyID != "" && oldKeyID != newKeyMeta.ID {
		_ = s.secrets.Delete(ctx, audit.SystemActor(ModuleName), "", oldKeyID)
	}
	return outcome, nil
}

func (s *Service) deployAndExportIssuedCertificate(
	ctx context.Context,
	outcome *persistedCertOutcome,
	attempt *certIssueAttempt,
	res *IssueResult,
	notBefore, notAfter time.Time,
) {
	// 热更新 ingress 内存证书表
	if outcome.deployIngress {
		if hookErr := s.notifyCertUpdated(ctx); hookErr != nil {
			s.logger.Warn("reload ingress certificates after issuance failed",
				"cert_id", outcome.certID,
				"error", hookErr,
			)
			reconcile.AddStepWarningCode(ctx, WarnIngressReloadFailed, map[string]any{
				"error": hookErr.Error(),
			})
		}
	}

	// 文件导出（如配置了 export_dir，使用最新记录里的 export_dir）
	exportedPath := ""
	if outcome.exportDir != "" {
		if s.exportRoot == "" {
			reconcile.AddStepWarningCode(ctx, WarnExportRootNotSet, map[string]any{
				"export_dir": outcome.exportDir,
				"env_var":    EnvCertExportRoot,
			})
		} else {
			outDir, expErr := s.exportCertificateChecked(outcome.certID, outcome.exportDir, res.CertPEM, res.KeyPEM)
			if expErr != nil {
				reconcile.AddStepWarningCode(ctx, WarnExportFailed, map[string]any{
					"export_dir": outcome.exportDir,
					"error":      expErr.Error(),
				})
			} else {
				exportedPath = outDir
			}
		}
	}

	reconcile.SetStepDetail(ctx, "certificate_id", outcome.certID)
	reconcile.SetStepDetail(ctx, "domains", attempt.domains)
	reconcile.SetStepDetail(ctx, "not_before", notBefore.Format(time.RFC3339))
	reconcile.SetStepDetail(ctx, "not_after", notAfter.Format(time.RFC3339))
	if outcome.configChangedDuringIssue {
		reconcile.SetStepDetail(ctx, "config_changed_during_issue", true)
	}
	if exportedPath != "" {
		reconcile.SetStepDetail(ctx, "exported_dir", exportedPath)
	}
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

// CleanupStartupPendingTXT 供进程启动时补清上次异常中断残留的 TXT 记录：
// 1. 仅清理创建时间早于进程启动时刻 cutoff 的记录，防止启动 goroutine 与首个并发签发请求竞态；
// 2. 对每张关联证书先 TryLock 签发锁，锁被占用说明正在签发中，直接跳过。
func (s *Service) CleanupStartupPendingTXT(ctx context.Context, cutoff time.Time) int {
	return s.cleanupPendingTXTBefore(ctx, cutoff)
}

// CleanupStalePendingTXT 供 12 小时定时巡检调用：
// 1. 仅清理创建时间早于 propagationTimeout + 5 分钟的陈旧记录；
// 2. 对每张关联证书先 TryLock 签发锁，锁被占用说明正在签发中，直接跳过，绝不误删进行中的 DNS-01 挑战 TXT。
func (s *Service) CleanupStalePendingTXT(ctx context.Context) int {
	cutoff := s.now().UTC().Add(-(s.propagationTimeout + 5*time.Minute))
	return s.cleanupPendingTXTBefore(ctx, cutoff)
}

func (s *Service) cleanupPendingTXTBefore(ctx context.Context, cutoff time.Time) int {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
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
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionACMEPendingTXT)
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
			dnsInfo, err := s.getDNSProviderInfo(ctx, provID)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					// DNS 服务商本身已被删除，无法远端清理，移除孤立待清理记录避免无限堆积
					_ = s.app.Delete(r)
					continue
				}
				s.logger.Warn("failed to lookup DNS provider for pending TXT cleanup", "provider_id", provID, "error", err)
				continue
			}
			built, err := s.buildTXTProvider(acmeCtx, dnsInfo)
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

func (s *Service) buildTXTProvider(acmeCtx context.Context, dnsProv *DNSProviderInfo) (provider.TXTProvider, error) {
	if dnsProv == nil {
		return nil, fmt.Errorf("%w: dns_provider is required", ErrInvalidInput)
	}
	provType := strings.ToLower(strings.TrimSpace(dnsProv.Type))
	credID := strings.TrimSpace(dnsProv.CredentialID)
	credPlain := ""
	if credID != "" {
		resolved, err := s.secrets.Resolve(acmeCtx, credID)
		if err != nil {
			return nil, fmt.Errorf("resolve DNS provider credential: %w", err)
		}
		credPlain = resolved
	} else if provType != provider.TypeFake {
		return nil, fmt.Errorf("%w: DNS provider %q has no credential configured", ErrInvalidInput, dnsProv.Name)
	}

	built, err := s.registry.Build(provType, dnsProv.ID, credPlain)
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

	// 状态收敛规则：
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
	clean := redact.TextWithKey(nil, msg)
	runes := []rune(clean)
	if maxLen <= 0 || len(runes) <= maxLen {
		return clean
	}
	return string(runes[:maxLen])
}
