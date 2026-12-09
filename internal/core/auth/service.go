package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"golang.org/x/crypto/bcrypt"
)

const (
	// MinPasswordLength 管理员与普通用户密码的最小长度要求。
	MinPasswordLength = 8
	// RoleAdmin 管理员角色。
	RoleAdmin = "admin"
	// RoleViewer 只读角色。
	RoleViewer = "viewer"
)

var (
	// ErrAlreadyInitialized 表示系统已存在用户，拒绝重复初始化。
	ErrAlreadyInitialized = errors.New("system is already initialized")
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

// SetupInput 定义首次初始化创建管理员的输入。
type SetupInput struct {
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

// Service 实现用户初始化、登录鉴权与限流审计。
type Service struct {
	app     core.App
	audit   audit.Recorder
	limiter *LoginLimiter
	setupMu sync.Mutex
}

// NewService 创建认证服务实例。
func NewService(app core.App, recorder audit.Recorder, limiter *LoginLimiter) *Service {
	if limiter == nil {
		limiter = NewLoginLimiter(LimiterConfig{})
	}
	return &Service{
		app:     app,
		audit:   recorder,
		limiter: limiter,
	}
}

// RegisterHooks 挂接 PocketBase 内置密码登录钩子，确保直接调用集合登录接口也受同一限流与审计约束。
func (s *Service) RegisterHooks() {
	s.app.OnRecordAuthWithPasswordRequest(migrations.CollectionUsers).BindFunc(func(e *core.RecordAuthWithPasswordRequestEvent) error {
		ip := e.RealIP()
		if ok, retryAfter := s.limiter.Allow(e.Identity, ip); !ok {
			s.recordAudit(e.Request.Context(), audit.Event{
				Actor:  normalizeAccount(e.Identity),
				Action: audit.ActionAuthLoginFailure,
				Target: normalizeAccount(e.Identity),
				Result: audit.ResultError,
				Detail: map[string]any{
					"reason":      "rate_limited",
					"retry_after": int(retryAfter.Seconds()),
					"via":         "pocketbase",
				},
				IP: ip,
			})
			return e.TooManyRequestsError("Too many failed login attempts. Please try again later.", nil)
		}

		err := e.Next()
		if err != nil {
			s.limiter.RecordFailure(e.Identity, ip)
			actor := normalizeAccount(e.Identity)
			if e.Record != nil {
				actor = e.Record.Id
			}
			s.recordAudit(e.Request.Context(), audit.Event{
				Actor:  actor,
				Action: audit.ActionAuthLoginFailure,
				Target: normalizeAccount(e.Identity),
				Result: audit.ResultError,
				Detail: map[string]any{
					"reason": "invalid_credentials",
					"via":    "pocketbase",
				},
				IP: ip,
			})
			return err
		}

		s.limiter.RecordSuccess(e.Identity, ip)
		if e.Record != nil {
			s.recordAudit(e.Request.Context(), audit.Event{
				Actor:  e.Record.Id,
				Action: audit.ActionAuthLoginSuccess,
				Target: e.Record.Id,
				Result: audit.ResultOK,
				Detail: map[string]any{
					"email": e.Record.Email(),
					"via":   "pocketbase",
				},
				IP: ip,
			})
		}
		return nil
	})
}

// IsInitialized 返回系统中是否已存在至少一个 ohmynet 用户。
func (s *Service) IsInitialized(_ context.Context) (bool, error) {
	count, err := s.countUsers(s.app)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// Setup 创建首个管理员用户。若系统中已存在任意用户，必须拒绝调用（互斥锁 + 事务防并发抢先）。
func (s *Service) Setup(ctx context.Context, ip string, in SetupInput) (*AuthResult, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if _, err := mail.ParseAddress(email); err != nil {
		return nil, fmt.Errorf("%w: valid email is required", ErrInvalidInput)
	}
	if len(in.Password) < MinPasswordLength {
		return nil, fmt.Errorf("%w: password must be at least %d characters", ErrInvalidInput, MinPasswordLength)
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		if at := strings.IndexByte(email, '@'); at > 0 {
			name = email[:at]
		} else {
			name = "Admin"
		}
	}

	s.setupMu.Lock()
	defer s.setupMu.Unlock()

	var created *core.Record
	err := s.app.RunInTransaction(func(txApp core.App) error {
		count, err := s.countUsers(txApp)
		if err != nil {
			return err
		}
		if count > 0 {
			return ErrAlreadyInitialized
		}

		col, err := txApp.FindCollectionByNameOrId(migrations.CollectionUsers)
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
		return nil, err
	}

	token, err := created.NewAuthToken()
	if err != nil {
		return nil, fmt.Errorf("generate auth token: %w", err)
	}

	s.recordAudit(ctx, audit.Event{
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
	}, nil
}

// Login 校验邮箱与密码，受账号与 IP 双重限流保护，成功或失败均写入审计日志。
func (s *Service) Login(ctx context.Context, ip string, in LoginInput) (*AuthResult, time.Duration, error) {
	email := normalizeAccount(in.Email)
	if email == "" || in.Password == "" {
		return nil, 0, fmt.Errorf("%w: email and password are required", ErrInvalidInput)
	}

	if ok, retryAfter := s.limiter.Allow(email, ip); !ok {
		s.recordAudit(ctx, audit.Event{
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

	rec, err := s.app.FindAuthRecordByEmail(migrations.CollectionUsers, email)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, 0, fmt.Errorf("find user: %w", err)
		}
		// 账号不存在时执行恒定开销比较以减少时序差异。
		_ = bcrypt.CompareHashAndPassword(dummyPasswordHash, []byte(in.Password))
		s.limiter.RecordFailure(email, ip)
		s.recordAudit(ctx, audit.Event{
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
		s.limiter.RecordFailure(email, ip)
		s.recordAudit(ctx, audit.Event{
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

	s.recordAudit(ctx, audit.Event{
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

// RecordLogout 记录用户登出审计日志。
func (s *Service) RecordLogout(ctx context.Context, user *core.Record, ip string) {
	if user == nil {
		return
	}
	s.recordAudit(ctx, audit.Event{
		Actor:  user.Id,
		Action: audit.ActionAuthLogout,
		Target: user.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"email": user.Email(),
		},
		IP: ip,
	})
}

func (s *Service) countUsers(app core.App) (int, error) {
	var count int
	if err := app.DB().Select("COUNT(*)").From(migrations.CollectionUsers).Row(&count); err != nil {
		return 0, fmt.Errorf("count users: %w", err)
	}
	return count, nil
}

func (s *Service) recordAudit(ctx context.Context, ev audit.Event) {
	if s.audit == nil {
		return
	}
	_ = s.audit.Record(ctx, ev)
}

func recordToUserInfo(r *core.Record) UserInfo {
	role := r.GetString("role")
	if role == "" {
		role = RoleAdmin
	}
	return UserInfo{
		ID:    r.Id,
		Email: r.Email(),
		Name:  r.GetString("name"),
		Role:  role,
	}
}
