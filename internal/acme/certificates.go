package acme

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// -----------------------------------------------------------------------------
// 证书 CRUD
// -----------------------------------------------------------------------------

// ListCertificates 列出所有证书及其关联的账户、DNS 服务商和匹配中的 ingress 路由名称。
func (s *Service) ListCertificates(ctx context.Context) ([]CertificateDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created DESC", "id DESC").All(&recs); err != nil {
		return nil, err
	}

	accountCAs := s.loadAccountCAMap()
	provInfo, err := s.loadDNSProviderInfoMap(ctx)
	if err != nil {
		return nil, err
	}
	ingressHostnames, err := s.loadIngressHostnames(ctx)
	if err != nil {
		return nil, err
	}

	out := make([]CertificateDTO, 0, len(recs))
	for _, r := range recs {
		dto := s.recordToCertificateDTO(r, accountCAs, provInfo, ingressHostnames)
		out = append(out, dto)
	}
	return out, nil
}

// GetCertificate 返回单个证书的视图。
func (s *Service) GetCertificate(ctx context.Context, id string) (*CertificateDTO, error) {
	rec, err := s.findCertRecord(id)
	if err != nil {
		return nil, err
	}
	provInfo, err := s.loadDNSProviderInfoMap(ctx)
	if err != nil {
		return nil, err
	}
	ingressHostnames, err := s.loadIngressHostnames(ctx)
	if err != nil {
		return nil, err
	}
	dto := s.recordToCertificateDTO(rec, s.loadAccountCAMap(), provInfo, ingressHostnames)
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
	dnsProv, err := s.findAndCheckDNSProvider(ctx, in.DNSProviderID)
	if err != nil {
		return nil, err
	}
	ingressHostnames, err := s.loadIngressHostnames(ctx)
	if err != nil {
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

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionCertificates)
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

	if exportDir != "" {
		s.exportDirConfigMu.Lock()
		if dupErr := s.checkExportDirUniqueLocked(exportDir, ""); dupErr != nil {
			s.exportDirConfigMu.Unlock()
			return nil, dupErr
		}
		err = s.app.Save(rec)
		s.exportDirConfigMu.Unlock()
	} else {
		err = s.app.Save(rec)
	}
	if err != nil {
		return nil, fmt.Errorf("create certificate: %w", err)
	}

	provInfo := map[string]dnsProvBrief{
		dnsProv.ID: {name: dnsProv.Name, typ: dnsProv.Type},
	}
	dto := s.recordToCertificateDTO(rec, s.loadAccountCAMap(), provInfo, ingressHostnames)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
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
// 状态更新规则：
// - 修改 domains 时状态改为 pending（旧证书仍保留，ingress 按叶子证书 SAN 继续服务它实际覆盖的旧域名）；
// - 仅修改 key_type 或 account 时保持原状态（如 valid），不从 ingress 卸载有效证书；
// - domains / key_type / account 任一变更时返回 EffectiveOnNextIssue=true 供 UI 提示「将在下次签发时生效」；
// 持有证书记录锁，与并发签发/续签互斥，防止覆盖；
// 未提供 export_dir 时保留原值，仅显式传入时更新或清空。
func (s *Service) UpdateCertificate(ctx context.Context, actor, ip, id string, in CertificateInput) (*CertificateDTO, error) {
	cleanID := strings.TrimSpace(id)
	recMu := s.recordLockForCert(cleanID)
	recMu.Lock()
	res, err := s.updateCertificateLocked(ctx, cleanID, in)
	recMu.Unlock()
	if err != nil {
		return nil, err
	}

	dto := res.dto
	var reloadErr error
	if res.prevDeploy != res.newDeploy {
		if err := s.notifyCertUpdated(ctx); err != nil {
			reloadErr = err
			s.logger.Warn("reload ingress certificates after certificate update failed",
				"cert_id", dto.ID,
				"deploy_ingress", res.newDeploy,
				"error", err,
			)
			dto.Warnings = append(dto.Warnings, WarningItem{
				Code:   WarnIngressReloadFailed,
				Params: map[string]any{"error": err.Error()},
			})
		}
	}

	detail := map[string]any{
		"domains":                 dto.Domains,
		"deploy_ingress":          dto.DeployIngress,
		"export_dir":              dto.ExportDir,
		"domains_changed":         res.domainsChanged,
		"reissue_config_changed":  res.reissueConfigChanged,
		"effective_on_next_issue": dto.EffectiveOnNextIssue,
		"status":                  dto.Status,
	}
	if reloadErr != nil {
		detail["reload_error"] = reloadErr.Error()
		detail["warnings"] = dto.Warnings
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "acme.cert.update",
		Target: dto.ID,
		Result: audit.ResultOK,
		Detail: detail,
		IP:     ip,
	})
	return &dto, nil
}

type certificateUpdateResult struct {
	dto                  CertificateDTO
	prevDeploy           bool
	newDeploy            bool
	domainsChanged       bool
	reissueConfigChanged bool
}

func (s *Service) updateCertificateLocked(ctx context.Context, cleanID string, in CertificateInput) (*certificateUpdateResult, error) {
	rec, err := s.findCertRecord(cleanID)
	if err != nil {
		return nil, err
	}
	if owner := strings.TrimSpace(rec.GetString("owned_by")); owner != "" {
		return nil, fmt.Errorf("%w: certificate is owned by %q and is read-only", ErrConflict, owner)
	}

	prevDeploy := rec.GetBool("deploy_ingress")
	domainsChanged, reissueConfigChanged, exportDirChanged, newExportDir, err := s.applyCertificateUpdateFields(ctx, rec, in)
	if err != nil {
		return nil, err
	}

	provInfo, err := s.loadDNSProviderInfoMap(ctx)
	if err != nil {
		return nil, err
	}
	ingressHostnames, err := s.loadIngressHostnames(ctx)
	if err != nil {
		return nil, err
	}

	if err := s.saveCertificateRecordLocked(rec, exportDirChanged, newExportDir); err != nil {
		return nil, err
	}
	dto := s.recordToCertificateDTO(rec, s.loadAccountCAMap(), provInfo, ingressHostnames)
	if domainsChanged || reissueConfigChanged {
		dto.EffectiveOnNextIssue = true
	}
	return &certificateUpdateResult{
		dto:                  dto,
		prevDeploy:           prevDeploy,
		newDeploy:            rec.GetBool("deploy_ingress"),
		domainsChanged:       domainsChanged,
		reissueConfigChanged: reissueConfigChanged,
	}, nil
}

func (s *Service) applyCertificateUpdateFields(
	ctx context.Context,
	rec *core.Record,
	in CertificateInput,
) (domainsChanged, reissueConfigChanged, exportDirChanged bool, newExportDir string, err error) {
	prevDomains := decodeDomains(rec.GetString("domains"))
	prevAccount := rec.GetString("account")
	prevKeyType := rec.GetString("key_type")

	if len(in.Domains) > 0 {
		domains, dErr := NormalizeDomains(in.Domains)
		if dErr != nil {
			return false, false, false, "", dErr
		}
		if !slices.Equal(prevDomains, domains) {
			domainsChanged = true
		}
		b, _ := json.Marshal(domains)
		rec.Set("domains", string(b))
	}
	if strings.TrimSpace(in.AccountID) != "" {
		accID := strings.TrimSpace(in.AccountID)
		if _, aErr := s.findAccountRecord(accID); aErr != nil {
			return false, false, false, "", fmt.Errorf("%w: invalid account: %v", ErrInvalidInput, aErr)
		}
		if accID != prevAccount {
			reissueConfigChanged = true
		}
		rec.Set("account", accID)
	}
	if strings.TrimSpace(in.DNSProviderID) != "" {
		if _, pErr := s.findAndCheckDNSProvider(ctx, in.DNSProviderID); pErr != nil {
			return false, false, false, "", pErr
		}
		rec.Set("dns_provider", strings.TrimSpace(in.DNSProviderID))
	}
	if strings.TrimSpace(in.KeyType) != "" {
		kt, _, kErr := NormalizeKeyType(in.KeyType)
		if kErr != nil {
			return false, false, false, "", kErr
		}
		if kt != prevKeyType {
			reissueConfigChanged = true
		}
		rec.Set("key_type", kt)
	}
	if in.DeployIngress != nil {
		rec.Set("deploy_ingress", *in.DeployIngress)
	}
	newExportDir = strings.TrimSpace(rec.GetString("export_dir"))
	if in.ExportDir != nil {
		exportDir, eErr := s.validateExportDirInput(*in.ExportDir)
		if eErr != nil {
			return false, false, false, "", eErr
		}
		newExportDir = exportDir
		exportDirChanged = true
		rec.Set("export_dir", exportDir)
	}
	if domainsChanged {
		rec.Set("status", StatusPending)
		rec.Set("last_error", "")
		rec.Set("fail_count", 0)
		rec.Set("next_attempt_at", "")
	}
	return domainsChanged, reissueConfigChanged, exportDirChanged, newExportDir, nil
}

func (s *Service) saveCertificateRecordLocked(rec *core.Record, exportDirChanged bool, newExportDir string) error {
	var err error
	if exportDirChanged && newExportDir != "" {
		s.exportDirConfigMu.Lock()
		if dupErr := s.checkExportDirUniqueLocked(newExportDir, rec.Id); dupErr != nil {
			s.exportDirConfigMu.Unlock()
			return dupErr
		}
		err = s.app.Save(rec)
		s.exportDirConfigMu.Unlock()
	} else {
		err = s.app.Save(rec)
	}
	if err != nil {
		return fmt.Errorf("update certificate: %w", err)
	}
	return nil
}

// DeleteCertificate 删除证书及其私钥，并通知 ingress 卸载该证书；返回原匹配该证书的 ingress 路由列表与附加告警（持记录锁）。
func (s *Service) DeleteCertificate(ctx context.Context, actor, ip, id string) (*DeleteCertificateResult, error) {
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
	ingressHostnames, err := s.loadIngressHostnames(ctx)
	if err != nil {
		recMu.Unlock()
		return nil, err
	}
	usedBy := matchIngressHostnames(domains, ingressHostnames)
	keyID := rec.GetString("key")

	if err := s.app.Delete(rec); err != nil {
		recMu.Unlock()
		return nil, fmt.Errorf("delete certificate: %w", err)
	}
	recMu.Unlock()

	if keyID != "" {
		if delKeyErr := s.secrets.Delete(ctx, actor, ip, keyID); delKeyErr != nil {
			s.logger.Warn("delete certificate private key secret failed", "cert_id", id, "secret_id", keyID, "error", delKeyErr)
		}
	}

	res := &DeleteCertificateResult{
		UsedByIngressRoutes: usedBy,
	}
	var reloadErr error
	if err := s.notifyCertUpdated(ctx); err != nil {
		reloadErr = err
		s.logger.Warn("reload ingress certificates after certificate delete failed",
			"cert_id", id,
			"domains", domains,
			"error", err,
		)
		res.Warnings = append(res.Warnings, WarningItem{
			Code:   WarnIngressReloadFailed,
			Params: map[string]any{"error": err.Error()},
		})
	}

	detail := map[string]any{
		"domains":        domains,
		"ingress_routes": usedBy,
	}
	if reloadErr != nil {
		detail["reload_error"] = reloadErr.Error()
		detail["warnings"] = res.Warnings
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "acme.cert.delete",
		Target: id,
		Result: audit.ResultOK,
		Detail: detail,
		IP:     ip,
	})
	return res, nil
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

// checkExportDirUniqueLocked 检查是否已有其他证书占用同一导出目录：
// 除比较规范化后的相对路径外，还会通过 ResolveSafeExportDir 解析最长已存在前缀的符号链接，
// 拒绝通过符号链接别名指向同一真实目录的不同证书配置。
func (s *Service) checkExportDirUniqueLocked(exportDir, excludeCertID string) error {
	if exportDir == "" {
		return nil
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		return err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).All(&recs); err != nil {
		return err
	}
	targetResolved := ""
	if s.exportRoot != "" {
		targetResolved, _ = ResolveSafeExportDir(s.exportRoot, exportDir)
	}
	for _, r := range recs {
		if r.Id == excludeCertID {
			continue
		}
		otherRaw := strings.TrimSpace(r.GetString("export_dir"))
		if otherRaw == "" {
			continue
		}
		otherNorm, normErr := ValidateExportDirRelative(otherRaw)
		if normErr == nil && otherNorm == exportDir {
			return fmt.Errorf("%w: export_dir %q is already assigned to another certificate", ErrConflict, exportDir)
		}
		if targetResolved != "" && s.exportRoot != "" {
			if otherResolved, rErr := ResolveSafeExportDir(s.exportRoot, otherRaw); rErr == nil && otherResolved == targetResolved {
				return fmt.Errorf("%w: export_dir %q resolves to the same directory as another certificate", ErrConflict, exportDir)
			}
		}
	}
	return nil
}

// findConflictingExportCertLocked 查找除 excludeCertID 外是否还有其他证书解析到同一真实目录 canonicalTarget。
func (s *Service) findConflictingExportCert(excludeCertID, canonicalTarget string) (string, error) {
	if canonicalTarget == "" || s.exportRoot == "" {
		return "", nil
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		return "", err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).All(&recs); err != nil {
		return "", err
	}
	for _, r := range recs {
		if r.Id == excludeCertID {
			continue
		}
		otherRaw := strings.TrimSpace(r.GetString("export_dir"))
		if otherRaw == "" {
			continue
		}
		if otherResolved, rErr := ResolveSafeExportDir(s.exportRoot, otherRaw); rErr == nil && otherResolved == canonicalTarget {
			return r.Id, nil
		}
	}
	return "", nil
}

// exportCertificateChecked 在持有目标真实目录锁后复核该目录是否同时被其他证书占用（防止保存后新增符号链接别名），
// 检测到冲突时记录告警并拒绝写入；否则执行成对原子导出。
func (s *Service) exportCertificateChecked(certID, exportDir string, certPEM, keyPEM []byte) (string, error) {
	return exportCertificateLockedCheck(s.exportRoot, exportDir, certPEM, keyPEM, func(realTarget string) error {
		conflictID, err := s.findConflictingExportCert(certID, realTarget)
		if err != nil {
			return fmt.Errorf("verify export_dir uniqueness: %w", err)
		}
		if conflictID != "" {
			s.logger.Warn("refusing ACME certificate export because multiple certificates resolve to the same target directory",
				"cert_id", certID,
				"conflicting_cert_id", conflictID,
				"export_dir", exportDir,
				"resolved_dir", realTarget,
			)
			return fmt.Errorf("%w: export_dir %q resolves to the same directory as certificate %s", ErrConflict, exportDir, conflictID)
		}
		return nil
	})
}

func (s *Service) findCertRecord(id string) (*core.Record, error) {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionCertificates, cleanID)
	if err != nil {
		return nil, ErrNotFound
	}
	return rec, nil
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
