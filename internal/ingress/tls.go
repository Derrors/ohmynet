package ingress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/secret"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

type loadedCertEntry struct {
	certID   string
	notAfter time.Time
	tlsCert  *tls.Certificate
}

type certSnapshot struct {
	exact     map[string]*loadedCertEntry
	wildcards map[string]*loadedCertEntry // suffix without "*.", e.g. "example.com"
	total     int
}

// CertStore 维护 ingress 在内存中加载的 TLS 证书集合，支持原子热更新与严格 SNI 匹配（绝不提供默认证书）。
type CertStore struct {
	snap atomic.Pointer[certSnapshot]
	now  func() time.Time
}

// NewCertStore 创建空的内存证书存储。
func NewCertStore(nowFn func() time.Time) *CertStore {
	if nowFn == nil {
		nowFn = time.Now
	}
	cs := &CertStore{now: nowFn}
	cs.snap.Store(&certSnapshot{
		exact:     make(map[string]*loadedCertEntry),
		wildcards: make(map[string]*loadedCertEntry),
	})
	return cs
}

// CertificateMaterial 描述一张可供 ingress 加载的 TLS 证书材料（由 CertificateProvider 提供，避免跨模块直接读 certificates 表）。
type CertificateMaterial struct {
	ID          string
	CertPEM     string
	KeySecretID string
	KeyPEM      string // 若 Provider 已解析明文私钥 PEM 则直接使用，否则由 ingress 通过 SecretStore 解析 KeySecretID
}

// CertificateProvider 抽象可部署到 ingress 的 TLS 证书列表查询能力（通常由 acme 模块实现）。
// 为 nil 时，ingress 回退到内置数据库查询以保持兼容。
type CertificateProvider interface {
	ListIngressCertificates(ctx context.Context) ([]CertificateMaterial, error)
}

// Reload 从数据库重新加载所有 deploy_ingress=true、叶子证书未过期且 status ∈ {valid, pending, renewing} 的证书并原子切换内存快照（R2 裁定）。
// 叶子证书 SAN 映射已保证绝不会把旧证书下发给它未覆盖的新域名。
func (cs *CertStore) Reload(ctx context.Context, app core.App, secrets SecretStore, logger *slog.Logger) error {
	if app == nil || secrets == nil {
		return nil
	}
	col, err := app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		return err
	}
	var recs []*core.Record
	if err := app.RecordQuery(col).
		Where(dbx.HashExp{
			"deploy_ingress": true,
			"status":         []any{"valid", "pending", "renewing"},
		}).
		OrderBy("updated DESC", "id DESC").
		All(&recs); err != nil {
		return err
	}

	materials := make([]CertificateMaterial, 0, len(recs))
	for _, rec := range recs {
		materials = append(materials, CertificateMaterial{
			ID:          rec.Id,
			CertPEM:     strings.TrimSpace(rec.GetString("cert_pem")),
			KeySecretID: strings.TrimSpace(rec.GetString("key")),
		})
	}
	return cs.loadMaterials(ctx, materials, secrets, logger)
}

// ReloadFromProvider 通过注入的 CertificateProvider 重新加载可部署证书并原子切换内存快照。
func (cs *CertStore) ReloadFromProvider(ctx context.Context, provider CertificateProvider, secrets SecretStore, logger *slog.Logger) error {
	if provider == nil {
		return nil
	}
	materials, err := provider.ListIngressCertificates(ctx)
	if err != nil {
		return err
	}
	return cs.loadMaterials(ctx, materials, secrets, logger)
}

func (cs *CertStore) loadMaterials(ctx context.Context, materials []CertificateMaterial, secrets SecretStore, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}

	next := &certSnapshot{
		exact:     make(map[string]*loadedCertEntry),
		wildcards: make(map[string]*loadedCertEntry),
	}
	ingCtx := secret.WithCaller(ctx, ModuleName)
	now := cs.now().UTC()

	for _, mat := range materials {
		certPEM := strings.TrimSpace(mat.CertPEM)
		keyPEM := strings.TrimSpace(mat.KeyPEM)
		keyID := strings.TrimSpace(mat.KeySecretID)
		if certPEM == "" || (keyPEM == "" && keyID == "") {
			continue
		}
		if keyPEM == "" {
			if secrets == nil {
				logger.Warn("missing secret store to resolve TLS private key for ingress certificate", "cert_id", mat.ID)
				continue
			}
			resolved, err := secrets.Resolve(ingCtx, keyID)
			if err != nil {
				logger.Warn("failed to resolve TLS private key for ingress certificate", "cert_id", mat.ID, "error", err)
				continue
			}
			keyPEM = resolved
		}
		pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			logger.Warn("failed to parse X509 key pair for ingress certificate", "cert_id", mat.ID, "error", err)
			continue
		}
		if len(pair.Certificate) == 0 {
			logger.Warn("ingress certificate missing leaf x509 block", "cert_id", mat.ID)
			continue
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			logger.Warn("failed to parse leaf x509 certificate for ingress", "cert_id", mat.ID, "error", err)
			continue
		}
		pair.Leaf = leaf

		notAfter := pair.Leaf.NotAfter.UTC()
		if !notAfter.IsZero() && !notAfter.After(now) {
			// 已过期证书不再提供给新 TLS 握手
			continue
		}

		// M6：严格仅使用叶子证书 SAN（Leaf.DNSNames）中实际覆盖的域名建立 SNI 映射，
		// 绝不信任数据库中的 domains 字段，避免改域名后对新域名下发旧证书。
		if len(pair.Leaf.DNSNames) == 0 {
			logger.Warn("ingress leaf certificate has no DNS SAN entries", "cert_id", mat.ID)
			continue
		}

		entry := &loadedCertEntry{
			certID:   mat.ID,
			notAfter: notAfter,
			tlsCert:  &pair,
		}
		added := false
		for _, rawD := range pair.Leaf.DNSNames {
			d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawD), "."))
			if d == "" {
				continue
			}
			added = true
			if strings.HasPrefix(d, "*.") {
				suffix := strings.TrimPrefix(d, "*.")
				if existing, ok := next.wildcards[suffix]; !ok || entry.notAfter.After(existing.notAfter) {
					next.wildcards[suffix] = entry
				}
			} else {
				if existing, ok := next.exact[d]; !ok || entry.notAfter.After(existing.notAfter) {
					next.exact[d] = entry
				}
			}
		}
		if added {
			next.total++
		}
	}

	cs.snap.Store(next)
	return nil
}

// GetCertificate 实现 tls.Config.GetCertificate：
// 严格按 SNI 选择证书（精确匹配优先，其次单层通配符），同时实时校验证书未过期（S12），
// 无有效匹配时返回错误使握手失败，绝不返回默认证书。
func (cs *CertStore) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello == nil {
		return nil, errors.New("tls: missing ClientHelloInfo")
	}
	sni := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hello.ServerName), "."))
	if sni == "" {
		return nil, errors.New("tls: SNI server name is required")
	}
	now := cs.now().UTC()
	entry := cs.matchValidEntry(sni, now)
	if entry == nil || entry.tlsCert == nil {
		return nil, fmt.Errorf("tls: no valid ingress certificate matching SNI %q", sni)
	}
	return entry.tlsCert, nil
}

func (cs *CertStore) matchValidEntry(hostname string, now time.Time) *loadedCertEntry {
	snap := cs.snap.Load()
	if snap == nil {
		return nil
	}
	isFresh := func(e *loadedCertEntry) bool {
		return e != nil && e.tlsCert != nil && (e.notAfter.IsZero() || e.notAfter.After(now))
	}
	if strings.HasPrefix(hostname, "*.") {
		if e := snap.wildcards[strings.TrimPrefix(hostname, "*.")]; isFresh(e) {
			return e
		}
		return nil
	}
	if exact, ok := snap.exact[hostname]; ok && isFresh(exact) {
		return exact
	}
	if dot := strings.IndexByte(hostname, '.'); dot > 0 && dot+1 < len(hostname) {
		if wc, ok := snap.wildcards[hostname[dot+1:]]; ok && isFresh(wc) {
			return wc
		}
	}
	return nil
}

// LookupStatus 返回指定路由 hostname 当前匹配的证书状态（用于 UI 展示与无证标红）。
func (cs *CertStore) LookupStatus(hostname string) (status string, certID string, notAfter string) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if h == "" {
		return CertStatusMissing, "", ""
	}
	entry := cs.matchEntry(h)
	if entry == nil {
		return CertStatusMissing, "", ""
	}
	now := cs.now().UTC()
	if !entry.notAfter.IsZero() {
		notAfter = entry.notAfter.Format(time.RFC3339)
		if !entry.notAfter.After(now) {
			return CertStatusExpired, entry.certID, notAfter
		}
		if entry.notAfter.Before(now.Add(15 * 24 * time.Hour)) {
			return CertStatusExpiring, entry.certID, notAfter
		}
	}
	return CertStatusValid, entry.certID, notAfter
}

// LoadedCount 返回当前内存中已加载的有效证书张数。
func (cs *CertStore) LoadedCount() int {
	return cs.snap.Load().total
}

// FirstValidCertTarget 返回任一张已加载有效证书的一个 SNI 域名及其叶子证书 SHA-256 指纹（供 netdiag §4.2 TLS 入站核验使用）。
func (cs *CertStore) FirstValidCertTarget() (sni string, certSHA256 string, ok bool) {
	snap := cs.snap.Load()
	if snap == nil {
		return "", "", false
	}
	now := cs.now().UTC()
	for host, entry := range snap.exact {
		if entry != nil && entry.tlsCert != nil && entry.tlsCert.Leaf != nil && (entry.notAfter.IsZero() || entry.notAfter.After(now)) {
			return host, certLeafSHA256(entry.tlsCert.Leaf), true
		}
	}
	for suffix, entry := range snap.wildcards {
		if entry != nil && entry.tlsCert != nil && entry.tlsCert.Leaf != nil && (entry.notAfter.IsZero() || entry.notAfter.After(now)) {
			return "probe." + suffix, certLeafSHA256(entry.tlsCert.Leaf), true
		}
	}
	return "", "", false
}

func certLeafSHA256(leaf *x509.Certificate) string {
	if leaf == nil {
		return ""
	}
	sum := sha256Sum(leaf.Raw)
	return "sha256:" + sum
}

func (cs *CertStore) matchEntry(hostname string) *loadedCertEntry {
	snap := cs.snap.Load()
	if snap == nil {
		return nil
	}
	// 如果路由本身是通配符 *.example.com，直接按通配符后缀查
	if strings.HasPrefix(hostname, "*.") {
		return snap.wildcards[strings.TrimPrefix(hostname, "*.")]
	}
	if exact, ok := snap.exact[hostname]; ok {
		return exact
	}
	// 单层通配符匹配：sub.example.com -> suffix "example.com"
	if dot := strings.IndexByte(hostname, '.'); dot > 0 && dot+1 < len(hostname) {
		suffix := hostname[dot+1:]
		if wc, ok := snap.wildcards[suffix]; ok {
			return wc
		}
	}
	return nil
}

// BuildTLSConfig 构造符合 M3a §4.3 安全要求的 tls.Config：
// TLS 最低 1.2，ALPN 为 h2 + http/1.1，严禁配置默认证书。
func (cs *CertStore) BuildTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: cs.GetCertificate,
	}
}
