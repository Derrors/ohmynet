package auth

import (
	"errors"
	"math"
	"net/http"
	"strconv"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册认证与初始化相关 HTTP 路由。
// 显式免登录接口：GET /api/auth/status、POST /api/auth/setup、POST /api/auth/login。
// 其余接口均通过 apis.RequireAuth() 要求登录。
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	se.Router.GET("/api/auth/status", s.handleStatus)
	se.Router.POST("/api/auth/setup", s.handleSetup)
	se.Router.POST("/api/auth/login", s.handleLogin)

	se.Router.POST("/api/auth/logout", s.handleLogout).Bind(apis.RequireAuth())
	se.Router.GET("/api/auth/me", s.handleMe).Bind(apis.RequireAuth())
}

func (s *Service) handleStatus(e *core.RequestEvent) error {
	initialized, err := s.IsInitialized(e.Request.Context())
	if err != nil {
		return e.InternalServerError("failed to check initialization status", err)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"initialized": initialized,
	})
}

func (s *Service) handleSetup(e *core.RequestEvent) error {
	var in SetupInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}

	res, err := s.Setup(e.Request.Context(), e.RealIP(), in)
	if err != nil {
		switch {
		case errors.Is(err, ErrAlreadyInitialized):
			return e.ForbiddenError("system is already initialized", nil)
		case errors.Is(err, ErrInvalidInput):
			return e.BadRequestError(err.Error(), nil)
		default:
			return e.InternalServerError("failed to initialize administrator", nil)
		}
	}
	return e.JSON(http.StatusCreated, res)
}

func (s *Service) handleLogin(e *core.RequestEvent) error {
	var in LoginInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}

	res, retryAfter, err := s.Login(e.Request.Context(), e.RealIP(), in)
	if err != nil {
		switch {
		case errors.Is(err, ErrRateLimited):
			secs := int(math.Ceil(retryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			e.Response.Header().Set("Retry-After", strconv.Itoa(secs))
			return e.JSON(http.StatusTooManyRequests, map[string]any{
				"code":        http.StatusTooManyRequests,
				"message":     ErrRateLimited.Error(),
				"retry_after": secs,
			})
		case errors.Is(err, ErrInvalidInput):
			return e.BadRequestError(err.Error(), nil)
		case errors.Is(err, ErrInvalidCredentials):
			return e.UnauthorizedError(ErrInvalidCredentials.Error(), nil)
		default:
			return e.InternalServerError("login failed", nil)
		}
	}

	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleLogout(e *core.RequestEvent) error {
	s.RecordLogout(e.Request.Context(), e.Auth, e.RealIP())
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleMe(e *core.RequestEvent) error {
	return e.JSON(http.StatusOK, recordToUserInfo(e.Auth))
}
