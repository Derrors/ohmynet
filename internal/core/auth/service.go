package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/hook"
	"golang.org/x/crypto/bcrypt"
)

const (
	// MinPasswordLength 管理员与普通用户密码的最小长度要求。
	MinPasswordLength = 8
	// RoleAdmin 管理员角色（允许读与写操作）。
	RoleAdmin = "admin"
	// RoleViewer 只读角色（默认角色，无写操作权限）。
	RoleViewer = "viewer"
	// DefaultSetupTokenFilename 为未初始化时写入数据根目录的一次性初始化令牌文件名。
	DefaultSetupTokenFilename = "setup.token"
	// setupTokenRandomBytes 为一次性 setup token 的随机字节数（48 位十六进制字符）。
	setupTokenRandomBytes = 24
)

var (
	// ErrAlreadyInitialized 表示系统已存在用户，拒绝重复初始化。
	ErrAlreadyInitialized = errors.New("system is already initialized")
	// ErrInvalidSetupToken 表示未提供初始化令牌或令牌不匹配。
	ErrInvalidSetupToken = errors.New("invalid or missing setup token")
	// ErrInvalidInput 表示请求参数不合法。
	ErrInvalidInput = errors.New("invalid auth input")
	// ErrInvalidCredentials 表示邮箱或密码错误。
	ErrInvalidCredentials = errors.New("invalid email or password")
	// ErrRateLimited 表示账号或 IP 登录失败过多已被限流。
	ErrRateLimited = errors.New("too many failed login attempts, please try again later")

	// dummyPasswordHash 用于账号不存在时执行恒定开销校验，降低用户枚举侧信道。
	dummyPasswordHash, _ = bcrypt.GenerateFromPassword([]byte("ohmynet-dummy-password-check"), bcrypt.DefaultCost)
)

// PublicAPIPaths 显式列出无需登录即可访问的自定义接口路径（供审计与安全审查核对）。
var PublicAPIPaths = []string{
	"GET /api/health",
	"GET /api/auth/status",
	"POST /api/auth/setup",
	"POST /api/auth/login",
}

// UserInfo 表示对外返回的用户公开信息（不含密码哈希）。
type UserInfo struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
	Role  string `json:"role"`
}

// SetupInput 定义首次初始化创建管理员的输入，必须携带启动生成的一次性 token。
type SetupInput struct {
	Token    string `json:"token"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Name     string `json:"name"`
}

// LoginInput 定义登录请求体。
type LoginInput struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// AuthResult 表示初始化或登录成功后的返回数据。
type AuthResult struct {
	Token string   `json:"token"`
	User  UserInfo `json:"user"`
}

// UserRole 返回用户记录的有效角色。
// 遵循最小权限原则（fail-closed）：仅当 role 字段明确为 "admin" 时返回 admin，空值或未知值一律按 viewer 处理。
func UserRole(r *core.Record) string {
	if r != nil && r.GetString("role") == RoleAdmin {
		return RoleAdmin
	}
	return RoleViewer
}

// RequireUser 要求请求已通过 ohmynet users 集合鉴权（拒绝未登录 401，拒绝 superuser 等其他集合 403）。
func RequireUser() *hook.Handler[*core.RequestEvent] {
	return apis.RequireAuth(collections.CollectionUsers)
}

// RequireRole 要求请求用户为 ohmynet users 集合且具备指定角色之一，否则返回 403。
func RequireRole(allowedRoles ...string) *hook.Handler[*core.RequestEvent] {
	return &hook.Handler[*core.RequestEvent]{
		Id: "ohmynetRequireRole",
		Func: func(e *core.RequestEvent) error {
			if e.Auth == nil {
				return e.UnauthorizedError("The request requires valid record authorization token.", nil)
			}
			if e.Auth.Collection().Name != collections.CollectionUsers {
				return e.ForbiddenError("The authorized record is not allowed to perform this action.", nil)
			}
			role := UserRole(e.Auth)
			if !slices.Contains(allowedRoles, role) {
				return e.ForbiddenError("Insufficient permissions for this operation.", nil)
			}
			return e.Next()
		},
	}
}

// Service 实现用户一次性初始化、登录鉴权、令牌吊销与原子限流审计。
type Service struct {
	app            core.App
	audit          audit.Recorder
	logger         *slog.Logger
	limiter        *LoginLimiter
	setupLimiter   *LoginLimiter
	setupMu        sync.Mutex
	setupToken     string
	setupTokenPath string
}

// NewService 创建认证服务实例。
func NewService(app core.App, recorder audit.Recorder, limiter *LoginLimiter) *Service {
	if limiter == nil {
		limiter = NewLoginLimiter(LimiterConfig{})
	}
	return &Service{
		app:          app,
		audit:        recorder,
		logger:       slog.Default(),
		limiter:      limiter,
		setupLimiter: NewLoginLimiter(LimiterConfig{}),
	}
}

// SetLogger 注入日志记录器（供审计写入失败等路径记录脱敏告警）。
func (s *Service) SetLogger(logger *slog.Logger) {
	if logger != nil {
		s.logger = logger
	}
}

// LookupUserTokenKey 按用户 ID 查询 ohmynet users 集合当前 tokenKey。
// 用户不存在（sql.ErrNoRows）返回 ("", false, nil)；数据库或其他查询故障返回 ("", false, err)。
func (s *Service) LookupUserTokenKey(userID string) (string, bool, error) {
	if s == nil || s.app == nil {
		return "", false, errors.New("auth service app is nil")
	}
	rec, err := s.app.FindRecordById(collections.CollectionUsers, userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		return "", false, err
	}
	if rec == nil {
		return "", false, nil
	}
	return rec.TokenKey(), true, nil
}

// LookupUserInfo 按用户 ID 查询最小只读用户展示信息（姓名、邮箱与角色），
// 供其他模块将审计/快照中的用户记录 ID 转换为可读名称而不直接访问 users 表。
func (s *Service) LookupUserInfo(userID string) (UserInfo, bool, error) {
	if s == nil || s.app == nil {
		return UserInfo{}, false, errors.New("auth service app is nil")
	}
	cleanID := strings.TrimSpace(userID)
	if cleanID == "" {
		return UserInfo{}, false, nil
	}
	rec, err := s.app.FindRecordById(collections.CollectionUsers, cleanID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserInfo{}, false, nil
		}
		return UserInfo{}, false, err
	}
	if rec == nil {
		return UserInfo{}, false, nil
	}
	return recordToUserInfo(rec), true, nil
}

// SetSetupLimiter 允许替换初始化接口专用按 IP 限流器（供测试或自定义限流策略使用）。
func (s *Service) SetSetupLimiter(limiter *LoginLimiter) {
	if limiter == nil {
		limiter = NewLoginLimiter(LimiterConfig{})
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	s.setupLimiter = limiter
}

// SetSetupToken 直接配置当前内存中的一次性 setup token 及关联文件路径（供测试或自定义启动流程使用）。
func (s *Service) SetSetupToken(token, tokenPath string) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	s.setupToken = strings.TrimSpace(token)
	s.setupTokenPath = tokenPath
}

// EnsureSetupToken 在服务启动时检查初始化状态：
//   - 若尚未初始化，则使用 crypto/rand 生成一次性 setup token，写入 <dataRootDir>/setup.token（0600），
//     并在启动日志中仅输出令牌文件路径与读取提示（严禁输出令牌明文与带令牌的 URL，M8 D6）；
//   - 若已初始化，则清理残留的 setup.token 文件，不生成任何 token。
func (s *Service) EnsureSetupToken(_ context.Context, dataRootDir, httpAddr string, logger *slog.Logger) (string, string, error) {
	if logger == nil {
		logger = slog.Default()
	}

	s.setupMu.Lock()
	defer s.setupMu.Unlock()

	tokenPath := filepath.Join(dataRootDir, DefaultSetupTokenFilename)

	count, err := s.countUsers(s.app)
	if err != nil {
		return "", "", err
	}
	if count > 0 {
		s.setupToken = ""
		s.setupTokenPath = ""
		_ = os.Remove(tokenPath)
		return "", "", nil
	}

	raw := make([]byte, setupTokenRandomBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("generate setup token: %w", err)
	}
	token := hex.EncodeToString(raw)

	if err := writeTokenFile0600(tokenPath, token+"\n"); err != nil {
		return "", "", err
	}

	s.setupToken = token
	s.setupTokenPath = tokenPath

	setupURL := ""
	if httpAddr != "" {
		setupURL = fmt.Sprintf("http://%s/setup", httpAddr)
	}
	readCmd := fmt.Sprintf("cat %s", tokenPath)
	if isContainerEnv() {
		readCmd = fmt.Sprintf("docker exec ohmynet cat %s (or on host: cat ./data/%s)", tokenPath, DefaultSetupTokenFilename)
	} else if strings.HasPrefix(filepath.Clean(tokenPath), "/var/lib/ohmynet") {
		readCmd = fmt.Sprintf("sudo cat %s", tokenPath)
	}
	logger.Info("ohmynet is not initialized; read the one-time setup token from file to create the first administrator",
		"token_file", tokenPath,
		"read_command", readCmd,
		"setup_url", setupURL,
	)

	return token, tokenPath, nil
}

func isContainerEnv() bool {
	if strings.TrimSpace(os.Getenv("OHMYNET_IN_CONTAINER")) == "1" {
		return true
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return true
	}
	return false
}

func writeTokenFile0600(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create setup token directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("write setup token file %q: %w", path, err)
	}
	writeErr := func() error {
		if err := f.Chmod(0o600); err != nil {
			return err
		}
		if _, err := f.WriteString(content); err != nil {
			return err
		}
		return f.Sync()
	}()
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("write setup token file %q: %w", path, writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close setup token file %q: %w", path, closeErr)
	}
	return nil
}

// IsInitialized 返回系统中是否已存在至少一个 ohmynet 用户。
func (s *Service) IsInitialized(_ context.Context) (bool, error) {
	count, err := s.countUsers(s.app)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// Setup 校验一次性 setup token 后创建首个管理员用户，并受按 IP 原子限流保护。
// 若已存在用户或 token 缺失/不匹配均拒绝调用；成功后立即销毁内存与磁盘上的 setup token。
func (s *Service) Setup(ctx context.Context, ip string, in SetupInput) (*AuthResult, time.Duration, error) {
	s.setupMu.Lock()
	limiter := s.setupLimiter
	s.setupMu.Unlock()

	if limiter != nil {
		if ok, retryAfter := limiter.Acquire("", ip); !ok {
			audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
				Actor:  "anonymous",
				Action: audit.ActionAuthSetup,
				Target: "setup",
				Result: audit.ResultError,
				Detail: map[string]any{
					"reason":              "rate_limited",
					"retry_after_seconds": int(retryAfter.Seconds()),
				},
				IP: ip,
			})
			return nil, retryAfter, ErrRateLimited
		}
	}

	s.setupMu.Lock()
	defer s.setupMu.Unlock()

	count, err := s.countUsers(s.app)
	if err != nil {
		return nil, 0, err
	}
	if count > 0 {
		return nil, 0, ErrAlreadyInitialized
	}

	provided := strings.TrimSpace(in.Token)
	if s.setupToken == "" || provided == "" || subtle.ConstantTimeCompare([]byte(s.setupToken), []byte(provided)) != 1 {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  "anonymous",
			Action: audit.ActionAuthSetup,
			Target: "setup",
			Result: audit.ResultError,
			Detail: map[string]any{
				"reason": "invalid_setup_token",
			},
			IP: ip,
		})
		return nil, 0, ErrInvalidSetupToken
	}

	email := strings.ToLower(strings.TrimSpace(in.Email))
	if _, err := mail.ParseAddress(email); err != nil {
		return nil, 0, fmt.Errorf("%w: valid email is required", ErrInvalidInput)
	}
	if len(in.Password) < MinPasswordLength {
		return nil, 0, fmt.Errorf("%w: password must be at least %d characters", ErrInvalidInput, MinPasswordLength)
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		if at := strings.IndexByte(email, '@'); at > 0 {
			name = email[:at]
		} else {
			name = "Admin"
		}
	}

	var created *core.Record
	err = s.app.RunInTransaction(func(txApp core.App) error {
		txCount, err := s.countUsers(txApp)
		if err != nil {
			return err
		}
		if txCount > 0 {
			return ErrAlreadyInitialized
		}

		col, err := txApp.FindCollectionByNameOrId(collections.CollectionUsers)
		if err != nil {
			return fmt.Errorf("find users collection: %w", err)
		}

		rec := core.NewRecord(col)
		rec.SetEmail(email)
		rec.SetPassword(in.Password)
		rec.SetVerified(true)
		rec.Set("name", name)
		rec.Set("role", RoleAdmin)

		if err := txApp.Save(rec); err != nil {
			return fmt.Errorf("create admin user: %w", err)
		}
		created = rec
		return nil
	})
	if err != nil {
		return nil, 0, err
	}

	if limiter != nil {
		limiter.RecordSuccess("", ip)
	}

	// 初始化成功后立即作废内存令牌并删除磁盘文件。
	tokenPath := s.setupTokenPath
	s.setupToken = ""
	s.setupTokenPath = ""
	if tokenPath != "" {
		_ = os.Remove(tokenPath)
	}

	token, err := created.NewAuthToken()
	if err != nil {
		return nil, 0, fmt.Errorf("generate auth token: %w", err)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  created.Id,
		Action: audit.ActionAuthSetup,
		Target: created.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"email": email,
			"role":  RoleAdmin,
		},
		IP: ip,
	})

	return &AuthResult{
		Token: token,
		User:  recordToUserInfo(created),
	}, 0, nil
}

// Login 校验邮箱与密码，受账号与 IP 原子限流保护，成功或失败均写入审计日志。
func (s *Service) Login(ctx context.Context, ip string, in LoginInput) (*AuthResult, time.Duration, error) {
	email := normalizeAccount(in.Email)
	if email == "" || in.Password == "" {
		return nil, 0, fmt.Errorf("%w: email and password are required", ErrInvalidInput)
	}

	// 原子检查并预占失败次数，消除并发登录请求绕过限流的 TOCTOU 窗口。
	if ok, retryAfter := s.limiter.Acquire(email, ip); !ok {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  email,
			Action: audit.ActionAuthLoginFailure,
			Target: email,
			Result: audit.ResultError,
			Detail: map[string]any{
				"reason":      "rate_limited",
				"retry_after": int(retryAfter.Seconds()),
			},
			IP: ip,
		})
		return nil, retryAfter, ErrRateLimited
	}

	rec, err := s.app.FindAuthRecordByEmail(collections.CollectionUsers, email)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, 0, fmt.Errorf("find user: %w", err)
		}
		// 账号不存在时执行恒定开销比较以减少时序差异。
		_ = bcrypt.CompareHashAndPassword(dummyPasswordHash, []byte(in.Password))
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  email,
			Action: audit.ActionAuthLoginFailure,
			Target: email,
			Result: audit.ResultError,
			Detail: map[string]any{
				"reason": "invalid_credentials",
			},
			IP: ip,
		})
		return nil, 0, ErrInvalidCredentials
	}

	if !rec.ValidatePassword(in.Password) {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  rec.Id,
			Action: audit.ActionAuthLoginFailure,
			Target: rec.Id,
			Result: audit.ResultError,
			Detail: map[string]any{
				"email":  email,
				"reason": "invalid_credentials",
			},
			IP: ip,
		})
		return nil, 0, ErrInvalidCredentials
	}

	s.limiter.RecordSuccess(email, ip)
	token, err := rec.NewAuthToken()
	if err != nil {
		return nil, 0, fmt.Errorf("generate auth token: %w", err)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  rec.Id,
		Action: audit.ActionAuthLoginSuccess,
		Target: rec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"email": email,
		},
		IP: ip,
	})

	return &AuthResult{
		Token: token,
		User:  recordToUserInfo(rec),
	}, 0, nil
}

// Logout 轮换该用户的 tokenKey 以立即吊销全部旧 token，并写入登出审计日志。
func (s *Service) Logout(ctx context.Context, user *core.Record, ip string) error {
	if user == nil {
		return nil
	}
	user.RefreshTokenKey()
	if err := s.app.Save(user); err != nil {
		return fmt.Errorf("revoke user tokens on logout: %w", err)
	}

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  user.Id,
		Action: audit.ActionAuthLogout,
		Target: user.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"email": user.Email(),
		},
		IP: ip,
	})
	return nil
}

func (s *Service) countUsers(app core.App) (int, error) {
	var count int
	if err := app.DB().Select("COUNT(*)").From(collections.CollectionUsers).Row(&count); err != nil {
		return 0, fmt.Errorf("count users: %w", err)
	}
	return count, nil
}

func recordToUserInfo(r *core.Record) UserInfo {
	return UserInfo{
		ID:    r.Id,
		Email: r.Email(),
		Name:  r.GetString("name"),
		Role:  UserRole(r),
	}
}
