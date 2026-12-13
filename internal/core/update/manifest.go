// Package update 实现 ohmynet 发布清单签名验签、安全归档解包、数据快照回滚与签名自更新能力（M8 D1/D4）。
package update

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

const (
	// ManifestSchemaVersion 为发布清单格式版本号。
	ManifestSchemaVersion = 1
	// DefaultPublisher 为默认发布者标识。
	DefaultPublisher = "Derrors/ohmynet"
	// MaxManifestSizeBytes 为单个清单或签名文件的最大允许字节数（1 MiB）。
	MaxManifestSizeBytes int64 = 1 * 1024 * 1024
	// MaxArchiveSizeBytes 为单个发布 tar.gz 归档的最大允许字节数（200 MiB，M8 §2 #4）。
	MaxArchiveSizeBytes int64 = 200 * 1024 * 1024
	// MaxInflatedArchiveBytes 为解包后总字节数上限（512 MiB，防 gzip/tar 炸弹）。
	MaxInflatedArchiveBytes int64 = 512 * 1024 * 1024
	// CurrentTrafficDBSchema 为当前构建支持的 traffic.db PRAGMA user_version。
	CurrentTrafficDBSchema = 2
	// CurrentPBMigration 为当前构建包含的最新 PocketBase 迁移文件数字前缀。
	CurrentPBMigration = "1700000016"
	// DefaultUserAgent 为更新出站请求使用的通用 User-Agent（不携带本机隐私信息，M8 §5.3）。
	DefaultUserAgent = "ohmynet-updater/1"
)

var (
	// ErrNoTrustedKeys 表示当前二进制未内置更新验签公钥，拒绝执行更新。
	ErrNoTrustedKeys = errors.New("update refused: no trusted Ed25519 public keys embedded in this build")
	// ErrSignatureInvalid 表示清单 Ed25519 签名验证失败。
	ErrSignatureInvalid = errors.New("manifest Ed25519 signature verification failed")
	// ErrManifestMismatch 表示清单字段与预期发布者、版本、平台或安全约束不符。
	ErrManifestMismatch = errors.New("release manifest validation failed")
	// ErrUntrustedHost 表示下载地址或重定向目标不在允许的 HTTPS GitHub 发布主机白名单内。
	ErrUntrustedHost = errors.New("untrusted release download URL or host")
	// ErrSizeLimitExceeded 表示下载内容或解包体积超过上限。
	ErrSizeLimitExceeded = errors.New("release download or archive exceeds size limit")
	// ErrArchiveIntegrity 表示归档文件大小或 SHA-256 校验失败。
	ErrArchiveIntegrity = errors.New("release archive size or sha256 mismatch")
	// ErrDowngradeNotAllowed 表示目标版本低于当前版本且未显式指定 --allow-downgrade。
	ErrDowngradeNotAllowed = errors.New("downgrade refused without --allow-downgrade")
	// ErrSchemaDowngradeRequiresSnapshot 表示目标版本数据结构旧于当前数据且未指定 --restore-snapshot。
	ErrSchemaDowngradeRequiresSnapshot = errors.New("cross-schema downgrade requires --restore-snapshot <id>")
	// ErrDevVersionRequiresExplicitTarget 表示开发版本（非 semver）执行 apply 时必须显式指定 --version。
	ErrDevVersionRequiresExplicitTarget = errors.New("development build cannot auto-compare versions; pass explicit --version")
	// ErrUnsupportedUpgradePath 表示当前版本低于清单要求的 min_supported_from。
	ErrUnsupportedUpgradePath = errors.New("current version is below manifest min_supported_from")
)

var (
	sha256HexPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	pbMigPattern      = regexp.MustCompile(`^[0-9]{6,20}$`)
	publisherSlugRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	supportedTargets  = map[string]bool{"linux_amd64": true, "linux_arm64": true}
	allowedHostLookup = map[string]bool{
		"api.github.com":                       true,
		"github.com":                           true,
		"release-assets.githubusercontent.com": true,
		"objects.githubusercontent.com":        true,
	}
)

// Manifest 为单目标平台发布清单（manifest-<target>.json）的规范结构（M8 §2 #4、§5.5、qa Q2）。
// 签名对象为清单文件的原始字节，不做任何规范化处理。
type Manifest struct {
	Schema           int    `json:"schema"`
	Publisher        string `json:"publisher"`
	Version          string `json:"version"`
	Target           string `json:"target"`
	Asset            string `json:"asset"`
	Size             int64  `json:"size"`
	SHA256           string `json:"sha256"`
	CreatedAt        string `json:"created_at"`
	TrafficDBSchema  int    `json:"traffic_db_schema"`
	PBMigration      string `json:"pb_migration"`
	MinSupportedFrom string `json:"min_supported_from,omitempty"`
}

// CurrentTarget 返回当前运行环境的发布目标平台标识（如 linux_amd64、linux_arm64）。
func CurrentTarget() string {
	return runtime.GOOS + "_" + runtime.GOARCH
}

// IsSupportedTarget 判断目标平台是否为受支持的 Linux 平台。
func IsSupportedTarget(target string) bool {
	return supportedTargets[target]
}

// AssetFilename 返回指定版本与目标平台的标准 tar.gz 文件名。
func AssetFilename(ver, target string) string {
	return fmt.Sprintf("ohmynet_%s_%s.tar.gz", ver, target)
}

// AgentAssetFilename 返回指定版本与目标平台的 ohmynet-agent 标准 tar.gz 文件名。
func AgentAssetFilename(ver, target string) string {
	return fmt.Sprintf("ohmynet-agent_%s_%s.tar.gz", ver, target)
}

// ManifestFilename 返回指定目标平台的清单文件名。
func ManifestFilename(target string) string {
	return fmt.Sprintf("manifest-%s.json", target)
}

// ManifestSigFilename 返回指定目标平台的清单签名文件名。
func ManifestSigFilename(target string) string {
	return fmt.Sprintf("manifest-%s.json.sig", target)
}

// AgentManifestFilename 返回指定目标平台的 ohmynet-agent 清单文件名。
func AgentManifestFilename(target string) string {
	return fmt.Sprintf("manifest-agent-%s.json", target)
}

// AgentManifestSigFilename 返回指定目标平台的 ohmynet-agent 清单签名文件名。
func AgentManifestSigFilename(target string) string {
	return fmt.Sprintf("manifest-agent-%s.json.sig", target)
}

// IsValidReleaseVersion 判断版本字符串是否为带 v 前缀的合法语义化版本（qa Q2）。
func IsValidReleaseVersion(v string) bool {
	return strings.HasPrefix(v, "v") && semver.IsValid(v)
}

// ValidateDownloadURL 校验发布物下载链接或重定向目标：仅允许 HTTPS、443 端口、无凭据，且主机在 GitHub 发布白名单内。
func ValidateDownloadURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("%w: invalid URL: %v", ErrUntrustedHost, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: only https scheme is allowed (got %q)", ErrUntrustedHost, u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("%w: URL userinfo is forbidden", ErrUntrustedHost)
	}
	port := u.Port()
	if port != "" && port != "443" {
		return fmt.Errorf("%w: unexpected port %q", ErrUntrustedHost, port)
	}
	host := strings.ToLower(u.Hostname())
	if !allowedHostLookup[host] {
		return fmt.Errorf("%w: host %q is not in release allowlist", ErrUntrustedHost, host)
	}
	return nil
}

// PublicKeyToSPKIPEM 将 32 字节 Ed25519 公钥编码为标准 PKIX SPKI PEM（供 OpenSSL 3 验签）。
func PublicKeyToSPKIPEM(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key length: %d", len(pub))
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal Ed25519 public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// ParsePrivateKeyFile 解析 Ed25519 私钥文件（支持 PKCS#8 PEM，以及 32B seed / 64B 私钥的 hex 或 base64）。
func ParsePrivateKeyFile(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key file: %w", err)
	}
	if block, _ := pem.Decode(raw); block != nil {
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 Ed25519 private key: %w", err)
		}
		priv, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("private key is %T, want Ed25519", key)
		}
		return priv, nil
	}
	text := strings.TrimSpace(string(raw))
	if b, err := hex.DecodeString(text); err == nil {
		switch len(b) {
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(b), nil
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(b), nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(text); err == nil {
			switch len(b) {
			case ed25519.SeedSize:
				return ed25519.NewKeyFromSeed(b), nil
			case ed25519.PrivateKeySize:
				return ed25519.PrivateKey(b), nil
			}
		}
	}
	return nil, errors.New("unsupported Ed25519 private key format (expected PKCS#8 PEM, hex, or base64)")
}

// SignManifestRaw 直接对清单原始字节做 Ed25519 签名（不做规范化，与 OpenSSL 3 -rawin 完全兼容）。
func SignManifestRaw(priv ed25519.PrivateKey, rawManifest []byte) []byte {
	return ed25519.Sign(priv, rawManifest)
}

// VerifyManifestRaw 按严格顺序验签并校验控制面 ohmynet 清单字段：
//  1. 至少存在一把受信 Ed25519 公钥；
//  2. 使用原始字节验证 64 字节 Ed25519 签名；
//  3. 严格解析 JSON 并逐项校验 schema、publisher、version、target、asset、size、sha256、schema 字段。
func VerifyManifestRaw(rawManifest, sig []byte, keys []ed25519.PublicKey, expectedPublisher, expectedTarget, expectedVersion string) (*Manifest, error) {
	return verifyManifestRaw(rawManifest, sig, keys, expectedPublisher, expectedTarget, expectedVersion, false)
}

// VerifyAgentManifestRaw 验签并校验 ohmynet-agent 独立发布清单：
// 严格要求 asset 匹配 ohmynet-agent_<ver>_<target>.tar.gz 且不携带控制面数据库 schema 字段，防止与控制面清单混淆。
func VerifyAgentManifestRaw(rawManifest, sig []byte, keys []ed25519.PublicKey, expectedPublisher, expectedTarget, expectedVersion string) (*Manifest, error) {
	return verifyManifestRaw(rawManifest, sig, keys, expectedPublisher, expectedTarget, expectedVersion, true)
}

func verifyManifestRaw(rawManifest, sig []byte, keys []ed25519.PublicKey, expectedPublisher, expectedTarget, expectedVersion string, isAgent bool) (*Manifest, error) {
	if len(keys) == 0 {
		return nil, ErrNoTrustedKeys
	}
	if len(rawManifest) == 0 || int64(len(rawManifest)) > MaxManifestSizeBytes {
		return nil, fmt.Errorf("%w: manifest size %d out of bounds", ErrManifestMismatch, len(rawManifest))
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: invalid signature length %d", ErrSignatureInvalid, len(sig))
	}

	verified := false
	for _, pub := range keys {
		if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, rawManifest, sig) {
			verified = true
			break
		}
	}
	if !verified {
		return nil, ErrSignatureInvalid
	}

	dec := json.NewDecoder(bytes.NewReader(rawManifest))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: decode JSON: %v", ErrManifestMismatch, err)
	}
	// 拒绝尾随多余 token
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing content in manifest JSON", ErrManifestMismatch)
	}

	if m.Schema != ManifestSchemaVersion {
		return nil, fmt.Errorf("%w: unsupported schema %d (want %d)", ErrManifestMismatch, m.Schema, ManifestSchemaVersion)
	}
	if !publisherSlugRe.MatchString(m.Publisher) {
		return nil, fmt.Errorf("%w: invalid publisher %q", ErrManifestMismatch, m.Publisher)
	}
	if expectedPublisher != "" && m.Publisher != expectedPublisher {
		return nil, fmt.Errorf("%w: publisher %q != expected %q", ErrManifestMismatch, m.Publisher, expectedPublisher)
	}
	if !IsSupportedTarget(m.Target) {
		return nil, fmt.Errorf("%w: unsupported target %q", ErrManifestMismatch, m.Target)
	}
	if expectedTarget != "" && m.Target != expectedTarget {
		return nil, fmt.Errorf("%w: target %q != expected %q", ErrManifestMismatch, m.Target, expectedTarget)
	}
	if !IsValidReleaseVersion(m.Version) {
		return nil, fmt.Errorf("%w: invalid semver version %q", ErrManifestMismatch, m.Version)
	}
	if expectedVersion != "" && m.Version != expectedVersion {
		return nil, fmt.Errorf("%w: version %q != expected %q", ErrManifestMismatch, m.Version, expectedVersion)
	}
	wantAsset := AssetFilename(m.Version, m.Target)
	if isAgent {
		wantAsset = AgentAssetFilename(m.Version, m.Target)
	}
	if m.Asset != wantAsset || strings.ContainsAny(m.Asset, `/\`) || strings.Contains(m.Asset, "..") {
		return nil, fmt.Errorf("%w: unexpected asset %q (want %q)", ErrManifestMismatch, m.Asset, wantAsset)
	}
	if m.Size <= 0 || m.Size > MaxArchiveSizeBytes {
		return nil, fmt.Errorf("%w: archive size %d out of allowed bounds (1..%d)", ErrSizeLimitExceeded, m.Size, MaxArchiveSizeBytes)
	}
	if !sha256HexPattern.MatchString(m.SHA256) {
		return nil, fmt.Errorf("%w: invalid sha256 %q", ErrManifestMismatch, m.SHA256)
	}
	if _, err := time.Parse(time.RFC3339, m.CreatedAt); err != nil {
		return nil, fmt.Errorf("%w: invalid created_at %q: %v", ErrManifestMismatch, m.CreatedAt, err)
	}
	if isAgent {
		if m.TrafficDBSchema != 0 || m.PBMigration != "" {
			return nil, fmt.Errorf("%w: agent manifest must not set database schema fields", ErrManifestMismatch)
		}
	} else {
		if m.TrafficDBSchema <= 0 {
			return nil, fmt.Errorf("%w: invalid traffic_db_schema %d", ErrManifestMismatch, m.TrafficDBSchema)
		}
		if !pbMigPattern.MatchString(m.PBMigration) {
			return nil, fmt.Errorf("%w: invalid pb_migration %q", ErrManifestMismatch, m.PBMigration)
		}
	}
	if m.MinSupportedFrom != "" && !IsValidReleaseVersion(m.MinSupportedFrom) {
		return nil, fmt.Errorf("%w: invalid min_supported_from %q", ErrManifestMismatch, m.MinSupportedFrom)
	}
	return &m, nil
}

// VerifyArchiveFile 核对本地归档文件的精确字节大小与 SHA-256 摘要。
func VerifyArchiveFile(archivePath string, expectedSize int64, expectedSHA256 string) error {
	if expectedSize <= 0 || expectedSize > MaxArchiveSizeBytes {
		return fmt.Errorf("%w: expected size %d out of bounds", ErrSizeLimitExceeded, expectedSize)
	}
	fi, err := os.Stat(archivePath)
	if err != nil {
		return fmt.Errorf("stat archive: %w", err)
	}
	if fi.Size() > MaxArchiveSizeBytes {
		return fmt.Errorf("%w: archive size %d exceeds %d", ErrSizeLimitExceeded, fi.Size(), MaxArchiveSizeBytes)
	}
	if fi.Size() != expectedSize {
		return fmt.Errorf("%w: size %d != manifest %d", ErrArchiveIntegrity, fi.Size(), expectedSize)
	}
	gotHash, err := SHA256File(archivePath)
	if err != nil {
		return err
	}
	if gotHash != strings.ToLower(expectedSHA256) {
		return fmt.Errorf("%w: sha256 %s != manifest %s", ErrArchiveIntegrity, gotHash, expectedSHA256)
	}
	return nil
}

// SHA256File 计算文件的十六进制小写 SHA-256 摘要。
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VersionTransitionOptions 描述一次版本变更前的安全校验参数（M8 §5.5 与 qa Q2）。
type VersionTransitionOptions struct {
	ExplicitVersion        bool
	AllowDowngrade         bool
	RestoreSnapshotID      string
	CurrentTrafficDBSchema int
	CurrentPBMigration     string
}

// CheckVersionTransition 依据 semver 与数据结构版本号校验从 currentVersion 切换到 targetManifest 是否合法。
func CheckVersionTransition(currentVersion string, target *Manifest, opts VersionTransitionOptions) error {
	if target == nil {
		return errors.New("nil target manifest")
	}
	if !IsValidReleaseVersion(target.Version) {
		return fmt.Errorf("%w: target version %q is not valid semver", ErrManifestMismatch, target.Version)
	}

	curIsSemver := IsValidReleaseVersion(currentVersion)
	if !curIsSemver {
		// 非 semver 开发构建（dev、m7 等）不参与自动比较，apply 时必须显式指定 --version（qa Q2）。
		if !opts.ExplicitVersion {
			return fmt.Errorf("%w (current=%q)", ErrDevVersionRequiresExplicitTarget, currentVersion)
		}
	} else {
		if target.MinSupportedFrom != "" && semver.Compare(currentVersion, target.MinSupportedFrom) < 0 {
			return fmt.Errorf("%w: current %s < min_supported_from %s", ErrUnsupportedUpgradePath, currentVersion, target.MinSupportedFrom)
		}
		if semver.Compare(target.Version, currentVersion) < 0 {
			if !opts.AllowDowngrade {
				return fmt.Errorf("%w: target %s < current %s", ErrDowngradeNotAllowed, target.Version, currentVersion)
			}
		}
	}

	// 跨数据结构版本降级检查：即使当前是开发版本或显式允许降级，只要目标版本的数据结构旧于当前磁盘数据，就必须指定快照。
	trafficOlder := opts.CurrentTrafficDBSchema > 0 && target.TrafficDBSchema < opts.CurrentTrafficDBSchema
	pbOlder := opts.CurrentPBMigration != "" && compareMigrationID(target.PBMigration, opts.CurrentPBMigration) < 0
	if trafficOlder || pbOlder {
		if !opts.AllowDowngrade && curIsSemver && semver.Compare(target.Version, currentVersion) < 0 {
			return fmt.Errorf("%w: target %s < current %s", ErrDowngradeNotAllowed, target.Version, currentVersion)
		}
		if strings.TrimSpace(opts.RestoreSnapshotID) == "" {
			return fmt.Errorf("%w: target schema (traffic=%d, pb=%s) is older than current data (traffic=%d, pb=%s)",
				ErrSchemaDowngradeRequiresSnapshot,
				target.TrafficDBSchema, target.PBMigration,
				opts.CurrentTrafficDBSchema, opts.CurrentPBMigration,
			)
		}
	}
	return nil
}

func compareMigrationID(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}
