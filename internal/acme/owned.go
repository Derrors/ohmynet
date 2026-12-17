package acme

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// OwnedCertChangeState 存储在 Exposure 聚合 Plan 的 acme Change.Before/After 中（绝不含私钥，M3d §3 / C6）。
type OwnedCertChangeState struct {
	Owner         string   `json:"owned_by"`
	CertID        string   `json:"certificate_id,omitempty"`
	Domains       []string `json:"domains,omitempty"`
	AccountID     string   `json:"account,omitempty"`
	DNSProviderID string   `json:"dns_provider,omitempty"`
	KeyType       string   `json:"key_type,omitempty"`
	Reused        bool     `json:"reused,omitempty"`
}

// RegisterAccountRefChecker 注册删除 ACME 账户前的跨模块引用检查器（如 exposure 引用，M3d）。
func (s *Service) RegisterAccountRefChecker(fn func(ctx context.Context, accountID string) ([]string, error)) {
	if fn == nil {
		return
	}
	s.accountRefCheckersMu.Lock()
	s.accountRefCheckers = append(s.accountRefCheckers, fn)
	s.accountRefCheckersMu.Unlock()
}

// FindCoveringCertificate 查找已存在的有效证书（status=valid、deploy_ingress=true、未过期），
// 其叶子证书实际 SAN（DNSNames）覆盖目标 hostname（支持精确匹配和单层通配符，任何所有者均算，M3d D6 / §3）。
// 精确匹配优先于单层通配符，同级别优先有效期最晚者。
func (s *Service) FindCoveringCertificate(ctx context.Context, hostname string) (*CertificateDTO, error) {
	target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if target == "" {
		return nil, fmt.Errorf("%w: hostname is required", ErrInvalidInput)
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{
			"status":         StatusValid,
			"deploy_ingress": true,
		}).
		OrderBy("not_after DESC", "updated DESC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}

	now := s.now().UTC()
	var (
		bestExact       *core.Record
		bestExactExpiry time.Time
		bestWild        *core.Record
		bestWildExpiry  time.Time
	)

	for _, rec := range recs {
		certPEM := strings.TrimSpace(rec.GetString("cert_pem"))
		if certPEM == "" || strings.TrimSpace(rec.GetString("key")) == "" {
			continue
		}
		leaf, parseErr := parseLeafX509Certificate([]byte(certPEM))
		if parseErr != nil {
			continue
		}
		notAfter := leaf.NotAfter.UTC()
		if !notAfter.After(now) {
			continue
		}
		exactHit, wildHit := leafSANMatchesHostname(leaf.DNSNames, target)
		if exactHit {
			if bestExact == nil || notAfter.After(bestExactExpiry) {
				bestExact = rec
				bestExactExpiry = notAfter
			}
		} else if wildHit {
			if bestWild == nil || notAfter.After(bestWildExpiry) {
				bestWild = rec
				bestWildExpiry = notAfter
			}
		}
	}

	chosen := bestExact
	if chosen == nil {
		chosen = bestWild
	}
	if chosen == nil {
		return nil, nil
	}
	provMap, err := s.loadDNSProviderInfoMap(ctx)
	if err != nil {
		return nil, err
	}
	ingHosts, err := s.loadIngressHostnames(ctx)
	if err != nil {
		return nil, err
	}
	dto := s.recordToCertificateDTO(chosen, s.loadAccountCAMap(), provMap, ingHosts)
	return &dto, nil
}

// CertificateCoversHostname 校验指定证书 ID 当前是否仍处于 valid、deploy_ingress=true、未过期且叶子 SAN 覆盖 hostname（供 Exposure 健康检查，M3d §6）。
func (s *Service) CertificateCoversHostname(_ context.Context, certID, hostname string) (valid bool, notAfter string, reason string) {
	target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	rec, err := s.findCertRecord(strings.TrimSpace(certID))
	if err != nil {
		return false, "", "certificate not found (may have been deleted)"
	}
	notAfter = rec.GetString("not_after")
	if rec.GetString("status") != StatusValid {
		return false, notAfter, fmt.Sprintf("certificate status is %s", rec.GetString("status"))
	}
	if !rec.GetBool("deploy_ingress") {
		return false, notAfter, "certificate is not deployed to ingress"
	}
	certPEM := strings.TrimSpace(rec.GetString("cert_pem"))
	if certPEM == "" {
		return false, notAfter, "certificate PEM is empty"
	}
	leaf, err := parseLeafX509Certificate([]byte(certPEM))
	if err != nil {
		return false, notAfter, "certificate PEM is invalid"
	}
	now := s.now().UTC()
	if !leaf.NotAfter.UTC().After(now) {
		return false, leaf.NotAfter.UTC().Format(time.RFC3339), "certificate has expired"
	}
	exactHit, wildHit := leafSANMatchesHostname(leaf.DNSNames, target)
	if !exactHit && !wildHit {
		return false, leaf.NotAfter.UTC().Format(time.RFC3339), fmt.Sprintf("certificate SAN does not cover %s", target)
	}
	return true, leaf.NotAfter.UTC().Format(time.RFC3339), ""
}

// EnsureOwnedCertificate 幂等创建或复用属于指定所有者的证书记录（owned_by=owner, deploy_ingress=true）。
// 仅准备记录而不自动触发首次签发；首次签发由 Exposure 的 Apply（经 Reconciler ApplyChange）触发（M3d §3）。
func (s *Service) EnsureOwnedCertificate(ctx context.Context, owner string, domains []string, accountID, dnsProviderID string) (*CertificateDTO, error) {
	dto, _, err := s.ensureOwnedCertificate(ctx, owner, domains, accountID, dnsProviderID)
	return dto, err
}

func (s *Service) ensureOwnedCertificate(ctx context.Context, owner string, domains []string, accountID, dnsProviderID string) (*CertificateDTO, bool, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, false, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	normDomains, err := NormalizeDomains(domains)
	if err != nil {
		return nil, false, err
	}
	accID := strings.TrimSpace(accountID)
	if _, err := s.findAccountRecord(accID); err != nil {
		return nil, false, fmt.Errorf("%w: invalid acme account: %v", ErrInvalidInput, err)
	}
	provID := strings.TrimSpace(dnsProviderID)
	dnsProv, err := s.findAndCheckDNSProvider(ctx, provID)
	if err != nil {
		return nil, false, err
	}
	ingHosts, err := s.loadIngressHostnames(ctx)
	if err != nil {
		return nil, false, err
	}
	provMap := map[string]dnsProvBrief{
		dnsProv.ID: {name: dnsProv.Name, typ: dnsProv.Type},
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		return nil, false, err
	}
	var ownedRecs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"owned_by": cleanOwner}).
		OrderBy("created ASC", "id ASC").
		All(&ownedRecs); err != nil {
		return nil, false, err
	}
	for _, r := range ownedRecs {
		if slices.Equal(decodeDomains(r.GetString("domains")), normDomains) {
			recMu := s.recordLockForCert(r.Id)
			recMu.Lock()
			fresh, fErr := s.findCertRecord(r.Id)
			if fErr != nil {
				recMu.Unlock()
				continue
			}
			changed := false
			if fresh.GetString("account") != accID {
				fresh.Set("account", accID)
				changed = true
			}
			if fresh.GetString("dns_provider") != provID {
				fresh.Set("dns_provider", provID)
				changed = true
			}
			if !fresh.GetBool("deploy_ingress") {
				fresh.Set("deploy_ingress", true)
				changed = true
			}
			if changed {
				if saveErr := s.app.Save(fresh); saveErr != nil {
					recMu.Unlock()
					return nil, false, fmt.Errorf("update owned certificate: %w", saveErr)
				}
			}
			dto := s.recordToCertificateDTO(fresh, s.loadAccountCAMap(), provMap, ingHosts)
			recMu.Unlock()
			return &dto, false, nil
		}
	}

	b, _ := json.Marshal(normDomains)
	rec := core.NewRecord(col)
	rec.Set("domains", string(b))
	rec.Set("account", accID)
	rec.Set("dns_provider", provID)
	rec.Set("key_type", KeyTypeEC256)
	rec.Set("status", StatusPending)
	rec.Set("deploy_ingress", true)
	rec.Set("export_dir", "")
	rec.Set("owned_by", cleanOwner)
	if err := s.app.Save(rec); err != nil {
		return nil, false, fmt.Errorf("create owned certificate: %w", err)
	}
	dto := s.recordToCertificateDTO(rec, s.loadAccountCAMap(), provMap, ingHosts)
	return &dto, true, nil
}

// ReleaseOwnedCertificate 幂等删除指定所有者持有的证书及其私钥并热重载 ingress（M3d §3）。
// 当 certID 非空时仅删除该证书（若属于其他所有者返回 ErrOwnerConflict）；当 certID 为空时删除该所有者的全部证书。
func (s *Service) ReleaseOwnedCertificate(ctx context.Context, owner string, certID string) error {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	cleanID := strings.TrimSpace(certID)

	if cleanID != "" {
		recMu := s.recordLockForCert(cleanID)
		recMu.Lock()
		rec, err := s.findCertRecord(cleanID)
		if err != nil {
			recMu.Unlock()
			if errors.Is(err, ErrNotFound) {
				return nil // 幂等
			}
			return err
		}
		existingOwner := strings.TrimSpace(rec.GetString("owned_by"))
		if existingOwner != cleanOwner {
			recMu.Unlock()
			return fmt.Errorf("%w: certificate %s is owned by %q, not %q", ErrOwnerConflict, cleanID, existingOwner, cleanOwner)
		}
		keyID := rec.GetString("key")
		domains := decodeDomains(rec.GetString("domains"))
		if err := s.app.Delete(rec); err != nil {
			recMu.Unlock()
			return fmt.Errorf("delete owned certificate %s: %w", cleanID, err)
		}
		recMu.Unlock()

		if keyID != "" {
			if delKeyErr := s.secrets.Delete(ctx, audit.SystemActor(ModuleName), "", keyID); delKeyErr != nil {
				s.logger.Warn("delete owned certificate private key secret failed", "cert_id", cleanID, "secret_id", keyID, "error", delKeyErr)
			}
		}
		detail := map[string]any{"owner": cleanOwner, "domains": domains}
		if reloadErr := s.notifyCertUpdated(ctx); reloadErr != nil {
			s.logger.Warn("reload ingress certificates after releasing owned certificate failed",
				"cert_id", cleanID,
				"owner", cleanOwner,
				"error", reloadErr,
			)
			reconcile.AddStepWarningCode(ctx, WarnIngressReloadFailed, map[string]any{
				"error": reloadErr.Error(),
			})
			detail["reload_error"] = reloadErr.Error()
		}
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  audit.SystemActor(ModuleName),
			Action: "acme.cert.release_owned",
			Target: cleanID,
			Result: audit.ResultOK,
			Detail: detail,
		})
		return nil
	}

	ownedIDs, err := s.listOwnedCertIDs(cleanOwner)
	if err != nil {
		return err
	}
	for _, cid := range ownedIDs {
		if err := s.ReleaseOwnedCertificate(ctx, cleanOwner, cid); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) listOwnedCertIDs(owner string) ([]string, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"owned_by": owner}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(recs))
	for _, r := range recs {
		ids = append(ids, r.Id)
	}
	return ids, nil
}

// ListOwned 列出指定所有者的全部证书元数据（不含私钥）。
func (s *Service) ListOwned(ctx context.Context, owner string) ([]CertificateDTO, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"owned_by": cleanOwner}).
		OrderBy("created ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	accMap := s.loadAccountCAMap()
	provMap, err := s.loadDNSProviderInfoMap(ctx)
	if err != nil {
		return nil, err
	}
	ingHosts, err := s.loadIngressHostnames(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]CertificateDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToCertificateDTO(r, accMap, provMap, ingHosts))
	}
	return out, nil
}

// ListAllOwnedByPrefix 列出所有 owned_by 以指定前缀（如 "exposure:"）开头的证书，供孤儿扫描使用。
func (s *Service) ListAllOwnedByPrefix(ctx context.Context, prefix string) ([]CertificateDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.NewExp("[[owned_by]] LIKE {:pfx}", dbx.Params{"pfx": prefix + "%"})).
		OrderBy("owned_by ASC", "created ASC", "id ASC").
		All(&recs); err != nil {
		return nil, err
	}
	accMap := s.loadAccountCAMap()
	provMap, err := s.loadDNSProviderInfoMap(ctx)
	if err != nil {
		return nil, err
	}
	ingHosts, err := s.loadIngressHostnames(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]CertificateDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, s.recordToCertificateDTO(r, accMap, provMap, ingHosts))
	}
	return out, nil
}

func (s *Service) applyOwnedChangeIfApplicable(ctx context.Context, change reconcile.Change) (bool, error) {
	if change.Op == reconcile.OpDelete {
		before, ok := decodeOwnedCertState(change.Before)
		if !ok || strings.TrimSpace(before.Owner) == "" {
			return false, nil
		}
		return true, s.ReleaseOwnedCertificate(ctx, before.Owner, before.CertID)
	}

	after, ok := decodeOwnedCertState(change.After)
	if !ok || strings.TrimSpace(after.Owner) == "" {
		return false, nil
	}
	if after.Reused {
		return true, nil
	}

	// 1. 先清除同 key 的历史跟踪，仅当本步新建了证书记录时才登记供回滚释放（M3d M2）。
	trackKey := ownedCertTrackKey(after.Owner, change.Target)
	s.ownedCertMu.Lock()
	delete(s.ownedAppliedCerts, trackKey)
	s.ownedCertMu.Unlock()

	certDTO, created, err := s.ensureOwnedCertificate(ctx, after.Owner, after.Domains, after.AccountID, after.DNSProviderID)
	if err != nil {
		return true, err
	}
	if created {
		s.ownedCertMu.Lock()
		s.ownedAppliedCerts[trackKey] = certDTO.ID
		s.ownedCertMu.Unlock()
	}

	// 幂等重入保护：若该 owned 证书已经处于 valid 且未过期且叶子 SAN 完整覆盖目标域名，则不再重复签发
	if certDTO.Status == StatusValid && len(after.Domains) > 0 {
		allCovered := true
		for _, d := range after.Domains {
			if okCov, _, _ := s.CertificateCoversHostname(ctx, certDTO.ID, d); !okCov {
				allCovered = false
				break
			}
		}
		if allCovered {
			reconcile.SetStepDetail(ctx, "certificate_id", certDTO.ID)
			reconcile.SetStepDetail(ctx, "already_valid", true)
			return true, nil
		}
	}

	// 2. 复用现有 ApplyChange 签发路径
	if err := s.issueCertByID(ctx, certDTO.ID); err != nil {
		return true, err
	}
	return true, nil
}

func (s *Service) revertOwnedChangeIfApplicable(ctx context.Context, change reconcile.Change) (bool, error) {
	if change.Op != reconcile.OpCreate && change.Op != reconcile.OpUpdate {
		return false, nil
	}
	after, ok := decodeOwnedCertState(change.After)
	if !ok || strings.TrimSpace(after.Owner) == "" {
		return false, nil
	}
	if after.Reused {
		return true, nil
	}

	// M3d M2：只有本步新建了该证书记录时才释放；本步未新建（复用既有 valid/failed/expired 证书）回滚时必须保留。
	trackKey := ownedCertTrackKey(after.Owner, change.Target)
	s.ownedCertMu.Lock()
	certID, wasCreatedByThisStep := s.ownedAppliedCerts[trackKey]
	delete(s.ownedAppliedCerts, trackKey)
	s.ownedCertMu.Unlock()

	if !wasCreatedByThisStep || certID == "" {
		return true, nil
	}
	return true, s.ReleaseOwnedCertificate(ctx, after.Owner, certID)
}

func ownedCertTrackKey(owner, target string) string {
	return strings.TrimSpace(owner) + "|" + strings.TrimSpace(target)
}

func decodeOwnedCertState(v any) (*OwnedCertChangeState, bool) {
	if v == nil {
		return nil, false
	}
	switch s := v.(type) {
	case *OwnedCertChangeState:
		if s == nil || strings.TrimSpace(s.Owner) == "" {
			return nil, false
		}
		return s, true
	case OwnedCertChangeState:
		if strings.TrimSpace(s.Owner) == "" {
			return nil, false
		}
		return &s, true
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, false
		}
		var out OwnedCertChangeState
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, false
		}
		if strings.TrimSpace(out.Owner) == "" {
			return nil, false
		}
		return &out, true
	}
}

func parseLeafX509Certificate(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	return x509.ParseCertificate(block.Bytes)
}

// leafSANMatchesHostname 判断叶子证书 SAN（DNSNames）是否精确匹配或单层通配覆盖 target。
func leafSANMatchesHostname(dnsNames []string, target string) (exact bool, wildcard bool) {
	t := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	if t == "" {
		return false, false
	}
	for _, raw := range dnsNames {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if d == "" {
			continue
		}
		if d == t {
			exact = true
			continue
		}
		if strings.HasPrefix(d, "*.") {
			suffix := strings.TrimPrefix(d, "*.")
			if strings.HasSuffix(t, "."+suffix) {
				prefix := strings.TrimSuffix(t, "."+suffix)
				if prefix != "" && !strings.Contains(prefix, ".") {
					wildcard = true
				}
			}
		}
	}
	return exact, wildcard
}
