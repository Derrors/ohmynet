package secret

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/settings"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// masterKeyFingerprintSettingKey 为通过 internal/core/settings 持久化主密钥指纹的配置键。
	masterKeyFingerprintSettingKey = "ohmynet.master_key_fingerprint"

	// 密钥类型枚举值。
	KindMihomo      = "mihomo"
	KindGeoIP       = "geoip"
	KindMaxMind     = "maxmind"
	KindCloudflare  = "cloudflare"
	KindAliyun      = "aliyun"
	KindDNSPod      = "dnspod"
	KindACMEAccount = "acme_account"
	KindTLSKey      = "tls_key"
	KindBasicAuth   = "basic_auth"
	KindFRP         = "frp"
	KindAgent       = "agent"
	KindProxy       = "proxy"
	KindDevice      = "device"
	KindGeneric     = "generic"
)

// AllowedKinds 定义新建和修改密钥时允许的 kind 枚举值。
var AllowedKinds = []string{
	KindMihomo,
	KindGeoIP,
	KindMaxMind,
	KindCloudflare,
	KindAliyun,
	KindDNSPod,
	KindACMEAccount,
	KindTLSKey,
	KindBasicAuth,
	KindFRP,
	KindAgent,
	KindProxy,
	KindDevice,
	KindGeneric,
}

var allowedKindsSet = map[string]bool{
	KindMihomo:      true,
	KindGeoIP:       true,
	KindMaxMind:     true,
	KindCloudflare:  true,
	KindAliyun:      true,
	KindDNSPod:      true,
	KindACMEAccount: true,
	KindTLSKey:      true,
	KindBasicAuth:   true,
	KindFRP:         true,
	KindAgent:       true,
	KindProxy:       true,
	KindDevice:      true,
	KindGeneric:     true,
}

var (
	// ErrNotFound 表示密钥记录不存在。
	ErrNotFound = errors.New("secret not found")
	// ErrAlreadyExists 表示同名密钥已存在。
	ErrAlreadyExists = errors.New("secret name already exists")
	// ErrInvalidInput 表示创建或更新参数非法。
	ErrInvalidInput = errors.New("invalid secret input")
	// ErrMasterKeyMismatch 表示当前主密钥与持久化指纹不匹配，禁止写入新密文以避免混合密钥。
	ErrMasterKeyMismatch = errors.New("master key mismatch: restore the original master key before creating or updating secret values")
	// ErrScopeMismatch 表示调用模块无权引用或解密该 kind 的密钥。
	ErrScopeMismatch = errors.New("secret kind does not match caller module scope")
	// ErrImmutableSecret 表示系统自动生成的私钥类密钥（tls_key、acme_account）禁止通过 API 修改 kind 或密文值。
	ErrImmutableSecret = errors.New("system-managed secret kind and value cannot be modified")
	// ErrInUse 表示密钥仍被其他业务资源引用，拒绝删除。
	ErrInUse = errors.New("secret is still referenced by active resources")
	// ErrDependencyMissing 表示必需的跨模块引用检查器尚未注册。
	ErrDependencyMissing = errors.New("secret required dependency not configured")
)

// InUseError 携带阻止删除密钥的引用对象列表。
type InUseError struct {
	SecretID   string   `json:"secret_id"`
	References []string `json:"references"`
}

func (e *InUseError) Error() string {
	return fmt.Sprintf("%s: %s", ErrInUse.Error(), strings.Join(e.References, ", "))
}

func (e *InUseError) Unwrap() error {
	return ErrInUse
}

// RefChecker 由各业务模块注入，用于在删除密钥前检查是否存在活跃引用（遵循模块边界，secret 包不直接查业务表）。
type RefChecker func(ctx context.Context, secretID string) ([]string, error)

// IsSystemManagedKind 返回该 kind 是否为系统自动生成的托管密钥类型（禁止通过外部 API 手动新建或修改 kind/值）。
func IsSystemManagedKind(kind string) bool {
	k := strings.ToLower(strings.TrimSpace(kind))
	return k == KindTLSKey || k == KindACMEAccount || k == KindAgent
}

// ValidateKind 校验并规范化密钥类型枚举；allowEmpty 为 true 时空值默认回退为 "generic"（用于新建兼容）。
func ValidateKind(raw string, allowEmpty bool) (string, error) {
	k := strings.ToLower(strings.TrimSpace(raw))
	if k == "" {
		if allowEmpty {
			return KindGeneric, nil
		}
		return "", fmt.Errorf("%w: kind is required (allowed: %s)", ErrInvalidInput, strings.Join(AllowedKinds, ", "))
	}
	if !allowedKindsSet[k] {
		return "", fmt.Errorf("%w: invalid kind %q (allowed: %s)", ErrInvalidInput, raw, strings.Join(AllowedKinds, ", "))
	}
	return k, nil
}

// ExpectedKindHint 返回指定模块期望的密钥 kind 提示文本（用于可操作错误消息）。
func ExpectedKindHint(module string) string {
	switch strings.ToLower(strings.TrimSpace(module)) {
	case "mihomo", "mihomo_config":
		return KindMihomo
	case "geoip":
		return KindMaxMind + " 或 " + KindGeoIP
	case "ddns":
		return KindCloudflare + "/" + KindAliyun + "/" + KindDNSPod + "/" + KindGeneric
	case "acme":
		return KindACMEAccount + "/" + KindTLSKey + "/" + KindCloudflare + "/" + KindAliyun + "/" + KindDNSPod + "/" + KindGeneric
	case "ingress":
		return KindTLSKey + " 或 " + KindBasicAuth
	case "tunnel":
		return KindFRP
	case "agent":
		return KindAgent + " 或 " + KindFRP
	case "agent_frps":
		return KindFRP
	case "proxy":
		return KindProxy
	case "device":
		return KindDevice
	default:
		return KindGeneric
	}
}

// ScopeMismatchError 构造携带明确修复指引的 ErrScopeMismatch 错误。
func ScopeMismatchError(module, secretID, actualKind string) error {
	expected := ExpectedKindHint(module)
	actual := strings.TrimSpace(actualKind)
	if actual == "" {
		actual = "<empty>"
	}
	return fmt.Errorf("%w: 密钥类型不符，请把 kind 改为 %s (secret=%q current_kind=%q module=%q)",
		ErrScopeMismatch, expected, secretID, actual, module)
}

// IsKindAllowedForModule 校验密钥类型（kind）是否允许被指定业务模块引用与解密：
//   - mihomo / mihomo_config：仅允许 kind == "mihomo"
//   - geoip：仅允许 kind == "geoip" 或 "maxmind"
//   - ddns：禁止使用 mihomo / geoip / maxmind / acme_account / tls_key / basic_auth / frp / agent / proxy / device 专用密钥
//   - acme：仅允许 acme_account、tls_key 与 DNS 服务商 kind（cloudflare / aliyun / dnspod / generic）
//   - ingress：仅允许 tls_key、basic_auth
//   - tunnel：仅允许 kind == "frp"
//   - agent：允许 kind == "agent"（配对 token，仅 agent 模块可用）与 kind == "frp"（agent_frps_configs.auth_token）
//   - agent_frps：仅允许 kind == "frp"
//   - proxy：仅允许 kind == "proxy"
//   - device：仅允许 kind == "device"
func IsKindAllowedForModule(module, kind string) bool {
	m := strings.ToLower(strings.TrimSpace(module))
	k := strings.ToLower(strings.TrimSpace(kind))
	switch m {
	case "mihomo", "mihomo_config":
		return k == KindMihomo
	case "geoip":
		return k == KindGeoIP || k == KindMaxMind
	case "ddns":
		return k != KindMihomo &&
			k != KindGeoIP &&
			k != KindMaxMind &&
			k != KindACMEAccount &&
			k != KindTLSKey &&
			k != KindBasicAuth &&
			k != KindFRP &&
			k != KindAgent &&
			k != KindProxy &&
			k != KindDevice
	case "acme":
		switch k {
		case KindACMEAccount, KindTLSKey, KindCloudflare, KindAliyun, KindDNSPod, KindGeneric:
			return true
		default:
			return false
		}
	case "ingress":
		return k == KindTLSKey || k == KindBasicAuth
	case "tunnel":
		return k == KindFRP
	case "agent":
		return k == KindAgent || k == KindFRP
	case "agent_frps":
		return k == KindFRP
	case "proxy":
		return k == KindProxy
	case "device":
		return k == KindDevice
	default:
		// 未知模块（含未携带 caller 的 "unknown"）绝不允许解密高敏专用凭据。
		return k != KindTLSKey && k != KindACMEAccount && k != KindBasicAuth && k != KindFRP && k != KindAgent && k != KindProxy && k != KindDevice
	}
}

type storedKeyFingerprint struct {
	Fingerprint string `json:"fingerprint"`
	KeyVersion  int    `json:"key_version"`
}

type callerContextKey struct{}

// WithCaller 将调用模块名写入 context，供 Resolve 写入审计日志时标识调用方。
func WithCaller(ctx context.Context, module string) context.Context {
	return context.WithValue(ctx, callerContextKey{}, strings.TrimSpace(module))
}

// CallerFromContext 从 context 提取调用模块名。
func CallerFromContext(ctx context.Context) string {
	if ctx == nil {
		return "unknown"
	}
	if v, ok := ctx.Value(callerContextKey{}).(string); ok && v != "" {
		return v
	}
	return "unknown"
}

// Metadata 是对外暴露的密钥元数据，绝不包含明文、密文或 nonce。
type Metadata struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	Description string    `json:"description"`
	SystemOwner string    `json:"system_owner,omitempty"`
	KeyVersion  int       `json:"key_version"`
	Created     time.Time `json:"created"`
	Updated     time.Time `json:"updated"`
}

// CreateInput 定义创建密钥的输入。SystemOwner 仅供系统内部代码路径写入，不接受外部 JSON 反序列化。
type CreateInput struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Description string `json:"description"`
	Value       string `json:"value"`
	SystemOwner string `json:"-"`
}

// UpdateInput 定义更新密钥的输入；Value 为 nil 或空字符串表示保持原密文不变。
type UpdateInput struct {
	Name        *string `json:"name"`
	Kind        *string `json:"kind"`
	Description *string `json:"description"`
	Value       *string `json:"value"`
}

// ValueRevision 是密钥密文快照的不透明内部修订标记（仅用于并发提交前检测同 ID 密钥值原地变更；
// 绝不对外暴露到 API、错误信息或日志中）。
type ValueRevision struct {
	sum [32]byte
}

// String 固定返回脱敏占位，避免意外格式化泄漏内部摘要材料。
func (r ValueRevision) String() string {
	return "[redacted-secret-revision]"
}

// IsZero 判断修订标记是否为空值。
func (r ValueRevision) IsZero() bool {
	return r.sum == ([32]byte{})
}

// Equal 判断两份修订标记是否指向同一份密文快照。
func (r ValueRevision) Equal(other ValueRevision) bool {
	return subtle.ConstantTimeCompare(r.sum[:], other.sum[:]) == 1
}

func writeHashString(h interface{ Write([]byte) (int, error) }, s string) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(len(s)))
	_, _ = h.Write(buf[:])
	_, _ = h.Write([]byte(s))
}

func computeValueRevisionFields(id, kind string, keyVersion int, nonce, ciphertext string) ValueRevision {
	h := sha256.New()
	writeHashString(h, id)
	writeHashString(h, kind)
	var kv [8]byte
	binary.BigEndian.PutUint64(kv[:], uint64(keyVersion))
	_, _ = h.Write(kv[:])
	writeHashString(h, nonce)
	writeHashString(h, ciphertext)
	var rev ValueRevision
	copy(rev.sum[:], h.Sum(nil))
	return rev
}

func computeValueRevision(rec *core.Record) ValueRevision {
	return computeValueRevisionFields(
		rec.Id,
		rec.GetString("kind"),
		rec.GetInt("key_version"),
		rec.GetString("nonce"),
		rec.GetString("ciphertext"),
	)
}

// Resolver 定义供后续业务模块依赖的内部只读解密接口。
type Resolver interface {
	Resolve(ctx context.Context, id string) (string, error)
}

// Service 管理加密密钥的持久化、元数据查询与内部解密。
type Service struct {
	app         core.App
	key         *MasterKey
	audit       audit.Recorder
	logger      *slog.Logger
	keyMismatch bool

	refCheckersMu      sync.RWMutex
	refCheckers        []RefChecker
	unnamedRefCheckers int
	refCheckerCounts   map[string]int
}

// SetLogger 注入日志记录器（供审计写入失败等路径记录脱敏告警）。
func (s *Service) SetLogger(logger *slog.Logger) {
	if logger != nil {
		s.logger = logger
	}
}

// RegisterRefCheckerForTest 注册匿名跨模块引用检查回调（仅供单元测试使用；生产组合根须使用 RegisterNamedRefChecker）。
func (s *Service) RegisterRefCheckerForTest(fn RefChecker) {
	if fn == nil {
		return
	}
	s.refCheckersMu.Lock()
	s.refCheckers = append(s.refCheckers, fn)
	s.unnamedRefCheckers++
	s.refCheckersMu.Unlock()
}

// RegisterNamedRefChecker 按模块名注册删除密钥前的跨模块引用检查回调，
// 拒绝空模块名或空回调，供组合根核对全部必需模块均已具名注册且无遗漏、多余或重复。
func (s *Service) RegisterNamedRefChecker(module string, fn RefChecker) error {
	mod := strings.TrimSpace(module)
	if mod == "" {
		return fmt.Errorf("%w: RefChecker module name must not be empty", ErrInvalidInput)
	}
	if fn == nil {
		return fmt.Errorf("%w: nil RefChecker for module %q", ErrDependencyMissing, mod)
	}
	s.refCheckersMu.Lock()
	s.refCheckers = append(s.refCheckers, fn)
	if s.refCheckerCounts == nil {
		s.refCheckerCounts = make(map[string]int)
	}
	s.refCheckerCounts[mod]++
	s.refCheckersMu.Unlock()
	return nil
}

// ValidateRequiredDeps 校验删除密钥前所需的跨模块引用检查器已注册且不存在同名重复注册。
func (s *Service) ValidateRequiredDeps() error {
	if s == nil {
		return nil
	}
	s.refCheckersMu.RLock()
	count := len(s.refCheckers)
	var dupes []string
	for mod, n := range s.refCheckerCounts {
		if n > 1 {
			dupes = append(dupes, fmt.Sprintf("%s(%d)", mod, n))
		}
	}
	s.refCheckersMu.RUnlock()

	var errs []error
	if count == 0 {
		errs = append(errs, fmt.Errorf("%w: RefChecker", ErrDependencyMissing))
	}
	if len(dupes) > 0 {
		sort.Strings(dupes)
		errs = append(errs, fmt.Errorf("%w: duplicate RefChecker for module(s): %s", ErrDependencyMissing, strings.Join(dupes, ", ")))
	}
	return errors.Join(errs...)
}

// ValidateNamedRefCheckers 校验给定非空必需模块全集与已注册模块集合严格双向相等、无未命名注册项且无同名重复。
func (s *Service) ValidateNamedRefCheckers(requiredModules ...string) error {
	if s == nil {
		return nil
	}
	s.refCheckersMu.RLock()
	total := len(s.refCheckers)
	unnamed := s.unnamedRefCheckers
	counts := make(map[string]int, len(s.refCheckerCounts))
	for mod, n := range s.refCheckerCounts {
		counts[mod] = n
	}
	s.refCheckersMu.RUnlock()

	var errs []error
	reqSet := make(map[string]bool, len(requiredModules))
	for _, raw := range requiredModules {
		mod := strings.TrimSpace(raw)
		if mod == "" {
			errs = append(errs, fmt.Errorf("%w: empty required RefChecker module name", ErrDependencyMissing))
			continue
		}
		if reqSet[mod] {
			errs = append(errs, fmt.Errorf("%w: duplicate required RefChecker module %q", ErrDependencyMissing, mod))
			continue
		}
		reqSet[mod] = true
	}
	if len(reqSet) == 0 {
		errs = append(errs, fmt.Errorf("%w: required RefChecker modules must not be empty", ErrDependencyMissing))
	}
	if total == 0 {
		errs = append(errs, fmt.Errorf("%w: RefChecker", ErrDependencyMissing))
	}
	if unnamed > 0 {
		errs = append(errs, fmt.Errorf("%w: unnamed RefChecker registration(s) (%d) not allowed", ErrDependencyMissing, unnamed))
	}

	var missing []string
	var unexpected []string
	var dupes []string
	for mod := range reqSet {
		n := counts[mod]
		if n == 0 {
			missing = append(missing, mod)
		} else if n > 1 {
			dupes = append(dupes, fmt.Sprintf("%s(%d)", mod, n))
		}
	}
	for mod, n := range counts {
		if !reqSet[mod] {
			unexpected = append(unexpected, mod)
			if n > 1 {
				dupes = append(dupes, fmt.Sprintf("%s(%d)", mod, n))
			}
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		errs = append(errs, fmt.Errorf("%w: missing RefChecker for module(s): %s", ErrDependencyMissing, strings.Join(missing, ", ")))
	}
	if len(unexpected) > 0 {
		sort.Strings(unexpected)
		errs = append(errs, fmt.Errorf("%w: unexpected RefChecker for module(s): %s", ErrDependencyMissing, strings.Join(unexpected, ", ")))
	}
	if len(dupes) > 0 {
		sort.Strings(dupes)
		errs = append(errs, fmt.Errorf("%w: duplicate RefChecker for module(s): %s", ErrDependencyMissing, strings.Join(dupes, ", ")))
	}
	return errors.Join(errs...)
}

// NewService 创建密钥库服务实例，并校验或初始化主密钥指纹。
// 若当前主密钥与持久化指纹不一致，启动不崩溃，而是进入 keyMismatch 状态：
// 禁止创建新密钥或更新密文，避免密钥库进入不可恢复的混合密钥状态。
func NewService(app core.App, key *MasterKey, recorder audit.Recorder) (*Service, error) {
	if key == nil || len(key.Bytes) != MasterKeySize {
		return nil, errors.New("valid 32-byte master key is required")
	}

	svc := &Service{
		app:    app,
		key:    key,
		audit:  recorder,
		logger: slog.Default(),
	}

	mismatch, err := svc.verifyOrInitFingerprint()
	if err != nil {
		return nil, fmt.Errorf("verify master key fingerprint: %w", err)
	}
	svc.keyMismatch = mismatch
	if mismatch {
		slog.Error("master key fingerprint mismatch; secret creation, value updates, and decryption are blocked until the original master key is restored",
			"source", key.Source,
		)
	}

	return svc, nil
}

// KeyMismatch 返回当前加载的主密钥是否与数据库持久化的主密钥指纹不一致。
func (s *Service) KeyMismatch() bool {
	return s.keyMismatch
}

func (s *Service) verifyOrInitFingerprint() (bool, error) {
	currentFP := MasterKeyFingerprint(s.key.Bytes)

	stored, found, err := settings.Get[storedKeyFingerprint](s.app, masterKeyFingerprintSettingKey)
	if err != nil {
		return false, fmt.Errorf("read stored master key fingerprint: %w", err)
	}
	if found {
		if stored.Fingerprint == "" {
			return false, errors.New("stored master key fingerprint is empty")
		}
		if subtle.ConstantTimeCompare([]byte(stored.Fingerprint), []byte(currentFP)) != 1 {
			return true, nil
		}
		return false, nil
	}

	// 尚未持久化指纹：若已有存量密钥，先尝试解密一条验证主密钥一致性，
	// 防止用错误主密钥覆盖写入指纹；若为空库则直接首次写入指纹。
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionSecrets)
	if err != nil {
		return false, fmt.Errorf("find secrets collection: %w", err)
	}
	var existing []*core.Record
	if err := s.app.RecordQuery(col).Limit(1).All(&existing); err != nil {
		return false, fmt.Errorf("check existing secrets: %w", err)
	}
	if len(existing) > 0 {
		rec := existing[0]
		if _, decErr := decryptValue(s.key.Bytes, rec.Id, rec.GetString("ciphertext"), rec.GetString("nonce")); decErr != nil {
			return true, nil
		}
	}

	if err := settings.Set(s.app, masterKeyFingerprintSettingKey, storedKeyFingerprint{
		Fingerprint: currentFP,
		KeyVersion:  s.key.Version,
	}); err != nil {
		return false, fmt.Errorf("persist master key fingerprint: %w", err)
	}

	return false, nil
}

// List 返回所有密钥的元数据列表（按创建时间倒序），永不含明文或密文。
func (s *Service) List(_ context.Context) ([]Metadata, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionSecrets)
	if err != nil {
		return nil, fmt.Errorf("find secrets collection: %w", err)
	}

	var records []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created DESC", "id DESC").All(&records); err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}

	items := make([]Metadata, 0, len(records))
	for _, r := range records {
		items = append(items, recordToMetadata(r))
	}
	return items, nil
}

// Get 返回单条密钥的元数据，永不含明文或密文。
func (s *Service) Get(_ context.Context, id string) (*Metadata, error) {
	rec, err := s.findByID(id)
	if err != nil {
		return nil, err
	}
	meta := recordToMetadata(rec)
	return &meta, nil
}

// Create 加密并保存一条新密钥。主密钥不匹配时拒绝写入。
func (s *Service) Create(ctx context.Context, actor, ip string, in CreateInput) (*Metadata, error) {
	if s.keyMismatch {
		return nil, ErrMasterKeyMismatch
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: name is required", ErrInvalidInput)
	}
	if in.Value == "" {
		return nil, fmt.Errorf("%w: value is required", ErrInvalidInput)
	}
	kind, err := ValidateKind(in.Kind, true)
	if err != nil {
		return nil, err
	}
	valueToStore := in.Value
	if kind == KindBasicAuth {
		prepared, err := PrepareBasicAuthValue(in.Value)
		if err != nil {
			return nil, err
		}
		valueToStore = prepared
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionSecrets)
	if err != nil {
		return nil, fmt.Errorf("find secrets collection: %w", err)
	}

	if exists, err := s.nameExists(col, name, ""); err != nil {
		return nil, err
	} else if exists {
		return nil, ErrAlreadyExists
	}

	// 预先生成固定记录 ID，使加密 AAD 在首次保存前即与数据库记录 ID 绑定。
	recordID := core.GenerateDefaultRandomId()
	enc, err := encryptValue(s.key.Bytes, s.key.Version, recordID, valueToStore)
	if err != nil {
		return nil, fmt.Errorf("encrypt secret: %w", err)
	}

	rec := core.NewRecord(col)
	rec.Id = recordID
	rec.Set("name", name)
	rec.Set("kind", kind)
	rec.Set("description", strings.TrimSpace(in.Description))
	rec.Set("system_owner", strings.TrimSpace(in.SystemOwner))
	rec.Set("ciphertext", enc.Ciphertext)
	rec.Set("nonce", enc.Nonce)
	rec.Set("key_version", enc.KeyVersion)

	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrAlreadyExists
		}
		return nil, fmt.Errorf("save secret: %w", err)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: audit.ActionSecretCreate,
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":        name,
			"kind":        rec.GetString("kind"),
			"key_version": enc.KeyVersion,
		},
		IP: ip,
	})

	meta := recordToMetadata(rec)
	return &meta, nil
}

// Update 更新密钥元数据；当且仅当 in.Value 非空时重新加密密文，留空则保留原密文。
func (s *Service) Update(ctx context.Context, actor, ip, id string, in UpdateInput) (*Metadata, error) {
	rec, err := s.findByID(id)
	if err != nil {
		return nil, err
	}

	col := rec.Collection()
	updatedValue := false

	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" {
			return nil, fmt.Errorf("%w: name cannot be empty", ErrInvalidInput)
		}
		if name != rec.GetString("name") {
			if exists, err := s.nameExists(col, name, rec.Id); err != nil {
				return nil, err
			} else if exists {
				return nil, ErrAlreadyExists
			}
			rec.Set("name", name)
		}
	}
	prevKind := rec.GetString("kind")
	effectiveKind := prevKind
	if in.Kind != nil {
		kind, err := ValidateKind(*in.Kind, false)
		if err != nil {
			return nil, err
		}
		if IsSystemManagedKind(prevKind) && kind != prevKind {
			return nil, fmt.Errorf("%w: cannot change kind of system-managed secret %q from %q to %q", ErrImmutableSecret, rec.Id, prevKind, kind)
		}
		if !IsSystemManagedKind(prevKind) && IsSystemManagedKind(kind) {
			return nil, fmt.Errorf("%w: cannot change secret kind to system-managed kind %q", ErrImmutableSecret, kind)
		}
		effectiveKind = kind
		rec.Set("kind", kind)
	}
	if in.Description != nil {
		rec.Set("description", strings.TrimSpace(*in.Description))
	}
	hasNewValue := in.Value != nil && *in.Value != ""
	if IsSystemManagedKind(prevKind) && hasNewValue {
		return nil, fmt.Errorf("%w: cannot modify value of system-managed secret %q (%s)", ErrImmutableSecret, rec.Id, prevKind)
	}
	if effectiveKind == KindBasicAuth && prevKind != KindBasicAuth && !hasNewValue {
		return nil, fmt.Errorf("%w: changing kind to basic_auth requires a new username/password value", ErrInvalidInput)
	}
	if hasNewValue {
		if s.keyMismatch {
			return nil, ErrMasterKeyMismatch
		}
		valueToStore := *in.Value
		if effectiveKind == KindBasicAuth {
			prepared, err := PrepareBasicAuthValue(*in.Value)
			if err != nil {
				return nil, err
			}
			valueToStore = prepared
		}
		enc, err := encryptValue(s.key.Bytes, s.key.Version, rec.Id, valueToStore)
		if err != nil {
			return nil, fmt.Errorf("encrypt secret: %w", err)
		}
		rec.Set("ciphertext", enc.Ciphertext)
		rec.Set("nonce", enc.Nonce)
		rec.Set("key_version", enc.KeyVersion)
		updatedValue = true
	}

	if err := s.app.Save(rec); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrAlreadyExists
		}
		return nil, fmt.Errorf("update secret: %w", err)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: audit.ActionSecretUpdate,
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name":          rec.GetString("name"),
			"kind":          rec.GetString("kind"),
			"value_updated": updatedValue,
		},
		IP: ip,
	})

	meta := recordToMetadata(rec)
	return &meta, nil
}

// Delete 删除指定密钥记录；若仍被任何业务资源引用，返回 InUseError（HTTP 409）。
func (s *Service) Delete(ctx context.Context, actor, ip, id string) error {
	rec, err := s.findByID(id)
	if err != nil {
		return err
	}

	s.refCheckersMu.RLock()
	checkers := append([]RefChecker(nil), s.refCheckers...)
	s.refCheckersMu.RUnlock()
	var refs []string
	for _, fn := range checkers {
		found, checkErr := fn(ctx, rec.Id)
		if checkErr != nil {
			return fmt.Errorf("check secret references: %w", checkErr)
		}
		refs = append(refs, found...)
	}
	if len(refs) > 0 {
		return &InUseError{
			SecretID:   rec.Id,
			References: refs,
		}
	}

	name := rec.GetString("name")
	if err := s.app.Delete(rec); err != nil {
		return fmt.Errorf("delete secret: %w", err)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: audit.ActionSecretDelete,
		Target: id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"name": name,
		},
		IP: ip,
	})
	return nil
}

// Resolve 解密返回指定 ID 密钥的明文，供内部模块调用；每次调用均写入审计日志且绝不记录明文。
// 若主密钥不匹配或密文/AAD 校验失败，返回 ErrDecryptFailed 且绝不修改或删除原记录。
func (s *Service) Resolve(ctx context.Context, id string) (string, error) {
	plaintext, _, err := s.ResolveWithRevision(ctx, id)
	return plaintext, err
}

// ResolveWithRevision 解密返回指定 ID 密钥的明文，并从同一条记录读取中同步计算内部值修订标记。
// 审计日志仅在事务外记录且绝不含明文或修订摘要材料；记录存在但作用域不匹配或解密失败时仍返回对应修订标记，
// 以便调用方在提交前检测该密钥是否已被原地修复或替换。
func (s *Service) ResolveWithRevision(ctx context.Context, id string) (string, ValueRevision, error) {
	caller := CallerFromContext(ctx)
	actor := audit.SystemActor(caller)

	rec, err := s.findByID(id)
	if err != nil {
		reason := "read_failed"
		if errors.Is(err, ErrNotFound) {
			reason = "not_found"
		}
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: audit.ActionSecretResolve,
			Target: id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"module": caller,
				"reason": reason,
			},
		})
		return "", ValueRevision{}, err
	}

	rev := computeValueRevision(rec)
	if !IsKindAllowedForModule(caller, rec.GetString("kind")) {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: audit.ActionSecretResolve,
			Target: id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"module": caller,
				"kind":   rec.GetString("kind"),
				"reason": "scope_mismatch",
			},
		})
		return "", rev, ScopeMismatchError(caller, rec.Id, rec.GetString("kind"))
	}

	plaintext, err := decryptValue(
		s.key.Bytes,
		rec.Id,
		rec.GetString("ciphertext"),
		rec.GetString("nonce"),
	)
	if err != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: audit.ActionSecretResolve,
			Target: rec.Id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"module":      caller,
				"name":        rec.GetString("name"),
				"key_version": rec.GetInt("key_version"),
				"reason":      "decrypt_failed",
			},
		})
		return "", rev, fmt.Errorf("%w: secret %q (id=%s)", ErrDecryptFailed, rec.GetString("name"), rec.Id)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: audit.ActionSecretResolve,
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"module":      caller,
			"name":        rec.GetString("name"),
			"key_version": rec.GetInt("key_version"),
		},
	})
	return plaintext, rev, nil
}

// ValueRevisionInApp 在给定的 PocketBase App（含事务视图 txApp）上只读计算指定 ID 密钥的当前值修订标记。
// 不写审计日志、不解密明文；直接查询 secrets 窄列以严格区分记录缺失（ErrNotFound）与底层数据库/表读取失败。
func (s *Service) ValueRevisionInApp(app core.App, id string) (ValueRevision, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return ValueRevision{}, ErrNotFound
	}
	if app == nil {
		app = s.app
	}
	var row struct {
		ID         string `db:"id"`
		Kind       string `db:"kind"`
		KeyVersion int    `db:"key_version"`
		Nonce      string `db:"nonce"`
		Ciphertext string `db:"ciphertext"`
	}
	err := app.DB().
		Select("id", "kind", "key_version", "nonce", "ciphertext").
		From(collections.CollectionSecrets).
		Where(dbx.HashExp{"id": id}).
		One(&row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ValueRevision{}, ErrNotFound
		}
		return ValueRevision{}, fmt.Errorf("read secret revision %q: %w", id, err)
	}
	return computeValueRevisionFields(row.ID, row.Kind, row.KeyVersion, row.Nonce, row.Ciphertext), nil
}

func (s *Service) findByID(id string) (*core.Record, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrNotFound
	}
	rec, err := s.app.FindRecordById(collections.CollectionSecrets, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("find secret %q: %w", id, err)
	}
	return rec, nil
}

func (s *Service) nameExists(col *core.Collection, name, excludeID string) (bool, error) {
	q := s.app.DB().Select("COUNT(*)").From(col.Name).Where(dbx.HashExp{"name": name})
	if excludeID != "" {
		q.AndWhere(dbx.Not(dbx.HashExp{"id": excludeID}))
	}
	var count int
	if err := q.Row(&count); err != nil {
		return false, fmt.Errorf("check secret name uniqueness: %w", err)
	}
	return count > 0, nil
}

func recordToMetadata(r *core.Record) Metadata {
	return Metadata{
		ID:          r.Id,
		Name:        r.GetString("name"),
		Kind:        r.GetString("kind"),
		Description: r.GetString("description"),
		SystemOwner: strings.TrimSpace(r.GetString("system_owner")),
		KeyVersion:  r.GetInt("key_version"),
		Created:     r.GetDateTime("created").Time().UTC(),
		Updated:     r.GetDateTime("updated").Time().UTC(),
	}
}
