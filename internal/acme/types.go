// Package acme 实现基于 lego v4 的 ACME 账户管理、DNS-01 证书签发/续签调度与安全文件导出。
// 所有出站 HTTP 与 DNS 传播检查均严格经由 internal/netx，杜绝未绑定源地址请求被宿主机 TUN 劫持。
package acme

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/lego"
)

const (
	// ModuleName 为 ACME 在 Reconciler 与密钥作用域中的模块名。
	ModuleName = "acme"

	// CA 枚举值。
	CALetsEncrypt        = "letsencrypt"
	CALetsEncryptStaging = "letsencrypt_staging"
	CACustom             = "custom"

	// 证书私钥类型枚举值。
	KeyTypeEC256   = "ec256"
	KeyTypeEC384   = "ec384"
	KeyTypeRSA2048 = "rsa2048"
	KeyTypeRSA4096 = "rsa4096"

	// 证书生命周期状态枚举值。
	StatusPending  = "pending"
	StatusValid    = "valid"
	StatusRenewing = "renewing"
	StatusFailed   = "failed"
	StatusExpired  = "expired"

	// DefaultRenewBefore 默认在到期前 30 天内触发自动续签。
	DefaultRenewBefore = 30 * 24 * time.Hour
	// DefaultRenewCheckInterval 默认每 12 小时巡检一次待续签证书。
	DefaultRenewCheckInterval = 12 * time.Hour
	// DefaultInitialRenewDelay 默认服务启动后首次续签检查的延迟时长（1 分钟，M5）。
	DefaultInitialRenewDelay = 1 * time.Minute
	// DefaultPlanTTL 默认预览 Plan 有效期。
	DefaultPlanTTL = 10 * time.Minute
	// MaxDailyAttempts 单张证书每 UTC 自然日最多尝试签发/续签次数（防撞 CA 限频）。
	MaxDailyAttempts = 4
	// InitialBackoff 失败后首次退避时长（1 小时，指数增长至 24 小时封顶）。
	InitialBackoff = 1 * time.Hour
	// MaxBackoff 失败退避上限（24 小时）。
	MaxBackoff = 24 * time.Hour

	// EnvCertExportRoot 指定允许导出证书文件的根目录；未设置时禁用文件导出。
	EnvCertExportRoot = "OHMYNET_CERT_EXPORT_ROOT"

	// 结构化告警码（M13 / R3：由前端按当前语言环境翻译）。
	WarnLEProductionRateLimit = "acme.le_production_rate_limit"
	WarnExportRootNotSet      = "acme.export_root_not_set"
	WarnIngressReloadFailed   = "acme.ingress_reload_failed"
	WarnExportFailed          = "acme.export_failed"
)

// WarningItem 表示 ACME 签发预览中的结构化告警（告警码 + 参数，M13）。
type WarningItem struct {
	Code   string         `json:"code"`
	Params map[string]any `json:"params,omitempty"`
}

// FormatPlanWarns 将结构化告警转换为 Plan.Warns 使用的纯代码列表。
func FormatPlanWarns(items []WarningItem) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, w := range items {
		out = append(out, w.Code)
	}
	return out
}

var (
	// ErrNotFound 表示请求的 ACME 账户或证书记录不存在。
	ErrNotFound = errors.New("acme resource not found")
	// ErrConflict 表示存在唯一性冲突或对象被外部模块拥有/锁定。
	ErrConflict = errors.New("acme resource conflict")
	// ErrOwnerConflict 表示操作对象属于其他所有者，拒绝越权覆盖或删除（M3d §3）。
	ErrOwnerConflict = errors.New("acme certificate owned by another owner")
	// ErrInvalidInput 表示输入参数不合法。
	ErrInvalidInput = errors.New("invalid acme input")
	// ErrExportDisabled 表示未配置 OHMYNET_CERT_EXPORT_ROOT，证书导出已禁用。
	ErrExportDisabled = errors.New("certificate file export is disabled (OHMYNET_CERT_EXPORT_ROOT not set)")
	// ErrUnsafeExportPath 表示 export_dir 包含路径穿越、绝对路径或逃逸出根目录的符号链接。
	ErrUnsafeExportPath = errors.New("unsafe certificate export path")
	// ErrDailyLimitReached 表示该证书今日签发/续签尝试次数已达上限。
	ErrDailyLimitReached = errors.New("certificate daily ACME attempt limit reached")
	// ErrDependencyMissing 表示必需的跨模块依赖接口尚未注入。
	ErrDependencyMissing = errors.New("acme required dependency not configured")
)

// SecretStore 定义 acme 依赖的最小密钥库接口，遵循模块边界（不直接查 secrets 表）。
type SecretStore interface {
	Create(ctx context.Context, actor, ip string, in secret.CreateInput) (*secret.Metadata, error)
	Get(ctx context.Context, id string) (*secret.Metadata, error)
	Resolve(ctx context.Context, id string) (string, error)
	Delete(ctx context.Context, actor, ip, id string) error
}

// AccountDTO 为 API 返回的 ACME 账户视图（绝不含私钥，仅含密钥 ID）。
type AccountDTO struct {
	ID              string `json:"id"`
	CA              string `json:"ca"`
	DirectoryURL    string `json:"directory_url"`
	Email           string `json:"email"`
	KeyID           string `json:"key"`
	RegistrationURI string `json:"registration_uri"`
	HasCABundle     bool   `json:"has_ca_bundle"`
	Created         string `json:"created"`
	Updated         string `json:"updated"`
}

// AccountInput 为创建 ACME 账户的请求体。
type AccountInput struct {
	CA           string `json:"ca"`
	DirectoryURL string `json:"directory_url,omitempty"`
	Email        string `json:"email,omitempty"`
	CABundle     string `json:"ca_bundle,omitempty"`
}

// CertificateDTO 为 API 返回的证书视图（cert_pem 为公开链，绝不含私钥明文）。
type CertificateDTO struct {
	ID                   string        `json:"id"`
	Domains              []string      `json:"domains"`
	AccountID            string        `json:"account"`
	AccountCA            string        `json:"account_ca,omitempty"`
	DNSProviderID        string        `json:"dns_provider"`
	DNSProviderName      string        `json:"dns_provider_name,omitempty"`
	DNSProviderType      string        `json:"dns_provider_type,omitempty"`
	KeyType              string        `json:"key_type"`
	Status               string        `json:"status"`
	CertPEM              string        `json:"cert_pem,omitempty"`
	KeyID                string        `json:"key,omitempty"`
	NotBefore            string        `json:"not_before,omitempty"`
	NotAfter             string        `json:"not_after,omitempty"`
	LastError            string        `json:"last_error,omitempty"`
	FailCount            int           `json:"fail_count"`
	NextAttemptAt        string        `json:"next_attempt_at,omitempty"`
	DailyAttempts        int           `json:"daily_attempts"`
	DailyAttemptsDate    string        `json:"daily_attempts_date,omitempty"`
	DeployIngress        bool          `json:"deploy_ingress"`
	ExportDir            string        `json:"export_dir,omitempty"`
	OwnedBy              string        `json:"owned_by,omitempty"`
	IngressRoutes        []string      `json:"ingress_routes,omitempty"`          // 当前引用/匹配此证书的 ingress 路由主机名提示
	EffectiveOnNextIssue bool          `json:"effective_on_next_issue,omitempty"` // R2：配置变更将在下次签发时生效的提示标志
	Warnings             []WarningItem `json:"warnings,omitempty"`                // 更新后的附加告警（例如 ingress 热重载失败）
	Created              string        `json:"created"`
	Updated              string        `json:"updated"`
}

// DeleteCertificateResult 表示删除证书后的受影响路由与附加告警（如 ingress 卸载重载失败）。
type DeleteCertificateResult struct {
	UsedByIngressRoutes []string      `json:"used_by_ingress_routes"`
	Warnings            []WarningItem `json:"warnings,omitempty"`
}

// CertificateInput 为创建/更新证书配置的请求体。
// ExportDir 使用指针以支持部分更新语义（省略字段时保留原值，显式传 "" 时清空，S8）。
type CertificateInput struct {
	Domains       []string `json:"domains"`
	AccountID     string   `json:"account"`
	DNSProviderID string   `json:"dns_provider"`
	KeyType       string   `json:"key_type,omitempty"`
	DeployIngress *bool    `json:"deploy_ingress,omitempty"`
	ExportDir     *string  `json:"export_dir,omitempty"`
}

// IssuePreviewResponse 为签发/续签 Plan 预览响应（绝不含私钥）。
type IssuePreviewResponse struct {
	PlanID           string        `json:"plan_id"`
	ExpiresAt        string        `json:"expires_at"`
	CertificateID    string        `json:"certificate_id"`
	Domains          []string      `json:"domains"`
	CA               string        `json:"ca"`
	DirectoryURL     string        `json:"directory_url"`
	DNSProviderID    string        `json:"dns_provider_id"`
	DNSProviderName  string        `json:"dns_provider_name"`
	DNSProviderType  string        `json:"dns_provider_type"`
	ChallengeRecords []string      `json:"challenge_records"`
	DeployIngress    bool          `json:"deploy_ingress"`
	ExportDir        string        `json:"export_dir,omitempty"`
	Warnings         []WarningItem `json:"warnings,omitempty"`
	Plan             any           `json:"plan"`
}

// DirectoryURLForCA 根据 CA 类型规范化并校验 ACME directory URL（S5：自定义 CA 仅允许 https 且规范化 URL）。
func DirectoryURLForCA(ca, customURL string) (string, string, error) {
	normCA := strings.ToLower(strings.TrimSpace(ca))
	switch normCA {
	case CALetsEncrypt:
		return CALetsEncrypt, lego.LEDirectoryProduction, nil
	case CALetsEncryptStaging:
		return CALetsEncryptStaging, lego.LEDirectoryStaging, nil
	case CACustom:
		raw := strings.TrimSpace(customURL)
		if raw == "" {
			return "", "", fmt.Errorf("%w: directory_url is required for custom CA", ErrInvalidInput)
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return "", "", fmt.Errorf("%w: invalid custom directory_url %q", ErrInvalidInput, customURL)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" {
			return "", "", fmt.Errorf("%w: custom directory_url scheme must be https", ErrInvalidInput)
		}
		if u.User != nil {
			return "", "", fmt.Errorf("%w: directory_url must not embed credentials", ErrInvalidInput)
		}
		u.Scheme = "https"
		u.Host = strings.ToLower(u.Host)
		u.Fragment = ""
		if len(u.Path) > 1 {
			u.Path = strings.TrimRight(u.Path, "/")
		}
		return CACustom, u.String(), nil
	default:
		return "", "", fmt.Errorf("%w: unsupported CA %q (allowed: letsencrypt, letsencrypt_staging, custom)", ErrInvalidInput, ca)
	}
}

// ValidateCABundle 校验可选的自定义 CA PEM 根证书包。
func ValidateCABundle(raw string) (*x509.CertPool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(trimmed)) {
		return nil, fmt.Errorf("%w: ca_bundle contains no valid PEM certificates", ErrInvalidInput)
	}
	return pool, nil
}

// NormalizeKeyType 校验并规范化证书私钥算法枚举，默认返回 ec256。
func NormalizeKeyType(raw string) (string, certcrypto.KeyType, error) {
	kt := strings.ToLower(strings.TrimSpace(raw))
	if kt == "" {
		kt = KeyTypeEC256
	}
	switch kt {
	case KeyTypeEC256:
		return KeyTypeEC256, certcrypto.EC256, nil
	case KeyTypeEC384:
		return KeyTypeEC384, certcrypto.EC384, nil
	case KeyTypeRSA2048:
		return KeyTypeRSA2048, certcrypto.RSA2048, nil
	case KeyTypeRSA4096:
		return KeyTypeRSA4096, certcrypto.RSA4096, nil
	default:
		return "", "", fmt.Errorf("%w: unsupported key_type %q (allowed: ec256, ec384, rsa2048, rsa4096)", ErrInvalidInput, raw)
	}
}

// NormalizeDomains 规范化证书域名列表：小写、去尾点、合法性校验、保序去重（第一个作为 CN）。
func NormalizeDomains(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: at least one domain is required", ErrInvalidInput)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(item), "."))
		if err := validateCertDomain(d); err != nil {
			return nil, err
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one valid domain is required", ErrInvalidInput)
	}
	return out, nil
}

func validateCertDomain(d string) error {
	if d == "" || len(d) > 253 {
		return fmt.Errorf("%w: invalid domain %q", ErrInvalidInput, d)
	}
	if strings.ContainsAny(d, " \t\r\n,/:;@") {
		return fmt.Errorf("%w: domain %q contains illegal characters", ErrInvalidInput, d)
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return fmt.Errorf("%w: IP address %q is not a valid ACME domain", ErrInvalidInput, d)
	}
	check := d
	if strings.HasPrefix(d, "*.") {
		check = strings.TrimPrefix(d, "*.")
		if strings.Contains(check, "*") {
			return fmt.Errorf("%w: multi-level wildcard %q is not allowed", ErrInvalidInput, d)
		}
	} else if strings.Contains(d, "*") {
		return fmt.Errorf("%w: invalid wildcard placement in %q", ErrInvalidInput, d)
	}

	labels := strings.Split(check, ".")
	if len(labels) < 2 {
		return fmt.Errorf("%w: domain %q must contain at least two labels", ErrInvalidInput, d)
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return fmt.Errorf("%w: invalid label in domain %q", ErrInvalidInput, d)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("%w: invalid hyphen in domain %q", ErrInvalidInput, d)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return fmt.Errorf("%w: invalid character %q in domain %q", ErrInvalidInput, c, d)
			}
		}
	}
	return nil
}

// ChallengeRecordsForDomains 计算待创建的临时 _acme-challenge TXT 域名列表（保序去重）。
func ChallengeRecordsForDomains(domains []string) []string {
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		base := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), ".")), "*.")
		if base == "" {
			continue
		}
		fqdn := "_acme-challenge." + base
		if _, ok := seen[fqdn]; ok {
			continue
		}
		seen[fqdn] = struct{}{}
		out = append(out, fqdn)
	}
	return out
}

// ParseLeafCertificateValidity 解析证书 PEM 链中首个叶子证书的 NotBefore / NotAfter。
func ParseLeafCertificateValidity(certPEM []byte) (time.Time, time.Time, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return time.Time{}, time.Time{}, errors.New("certificate PEM contains no PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("parse leaf x509 certificate: %w", err)
	}
	return cert.NotBefore.UTC(), cert.NotAfter.UTC(), nil
}

// ParseLeafDNSNames 解析证书 PEM 链中首个叶子证书实际包含的 DNS SAN 列表。
func ParseLeafDNSNames(certPEM []byte) ([]string, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("certificate PEM contains no PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse leaf x509 certificate: %w", err)
	}
	return cert.DNSNames, nil
}

// CertCoversAllDomains 判断叶子证书的 DNS SAN 是否完整覆盖期望域名列表中的每一项（R2）。
func CertCoversAllDomains(certPEM []byte, domains []string) bool {
	if len(certPEM) == 0 || len(domains) == 0 {
		return false
	}
	sanNames, err := ParseLeafDNSNames(certPEM)
	if err != nil || len(sanNames) == 0 {
		return false
	}
	for _, d := range domains {
		if !DomainMatchesCert(d, sanNames) {
			return false
		}
	}
	return true
}

// DomainMatchesCert 判断给定 hostname 是否能被证书的域名列表（支持精确匹配和单层通配符）覆盖。
func DomainMatchesCert(hostname string, certDomains []string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if h == "" {
		return false
	}
	for _, cd := range certDomains {
		c := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cd), "."))
		if c == h {
			return true
		}
		if strings.HasPrefix(c, "*.") {
			suffix := strings.TrimPrefix(c, "*.")
			// 单层通配匹配：host 形如 a.example.com，不允许匹配 example.com 或 a.b.example.com
			if strings.HasPrefix(h, "*.") && h == c {
				return true
			}
			if strings.HasSuffix(h, "."+suffix) {
				prefix := strings.TrimSuffix(h, "."+suffix)
				if prefix != "" && !strings.Contains(prefix, ".") {
					return true
				}
			}
		}
	}
	return false
}

// ComputeBackoff 计算第 failCount 次（1-indexed）失败后的指数退避时长：1h -> 2h -> 4h -> 8h -> 16h -> 24h 封顶。
func ComputeBackoff(failCount int) time.Duration {
	if failCount <= 1 {
		return InitialBackoff
	}
	shift := failCount - 1
	if shift > 6 {
		return MaxBackoff
	}
	d := InitialBackoff << shift
	if d > MaxBackoff || d <= 0 {
		return MaxBackoff
	}
	return d
}
