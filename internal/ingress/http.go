package ingress

import (
	"errors"
	"net/http"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/secret"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册统一入口（监听设置、状态、路由 CRUD）HTTP 路由。
// 读接口需登录（RequireUser），写接口需管理员（RequireRole(RoleAdmin)）。
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	userAuth := auth.RequireUser()
	adminOnly := auth.RequireRole(auth.RoleAdmin)

	se.Router.GET("/api/ingress/status", s.handleStatus).Bind(userAuth)
	se.Router.GET("/api/ingress/settings", s.handleGetSettings).Bind(userAuth)
	se.Router.PUT("/api/ingress/settings", s.handleUpdateSettings).Bind(adminOnly)

	se.Router.GET("/api/ingress/routes", s.handleListRoutes).Bind(userAuth)
	se.Router.GET("/api/ingress/routes/{id}", s.handleGetRoute).Bind(userAuth)
	se.Router.POST("/api/ingress/routes", s.handleCreateRoute).Bind(adminOnly)
	se.Router.PUT("/api/ingress/routes/{id}", s.handleUpdateRoute).Bind(adminOnly)
	se.Router.DELETE("/api/ingress/routes/{id}", s.handleDeleteRoute).Bind(adminOnly)
}

func (s *Service) handleStatus(e *core.RequestEvent) error {
	st, err := s.Status(e.Request.Context())
	if err != nil {
		return s.writeIngressError(e, err)
	}
	return e.JSON(http.StatusOK, st)
}

func (s *Service) handleGetSettings(e *core.RequestEvent) error {
	st, err := s.GetSettings(e.Request.Context())
	if err != nil {
		return s.writeIngressError(e, err)
	}
	return e.JSON(http.StatusOK, st)
}

func (s *Service) handleUpdateSettings(e *core.RequestEvent) error {
	var in Settings
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	st, err := s.UpdateSettings(e.Request.Context(), actorID(e), e.RealIP(), in)
	if err != nil {
		return s.writeIngressError(e, err)
	}
	return e.JSON(http.StatusOK, st)
}

func (s *Service) handleListRoutes(e *core.RequestEvent) error {
	items, err := s.ListRoutes(e.Request.Context())
	if err != nil {
		return s.writeIngressError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetRoute(e *core.RequestEvent) error {
	item, err := s.GetRoute(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeIngressError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleCreateRoute(e *core.RequestEvent) error {
	var in RouteInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateRoute(e.Request.Context(), actorID(e), e.RealIP(), in)
	if err != nil {
		return s.writeIngressError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateRoute(e *core.RequestEvent) error {
	var in RouteInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateRoute(e.Request.Context(), actorID(e), e.RealIP(), e.Request.PathValue("id"), in)
	if err != nil {
		return s.writeIngressError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteRoute(e *core.RequestEvent) error {
	if err := s.DeleteRoute(e.Request.Context(), actorID(e), e.RealIP(), e.Request.PathValue("id")); err != nil {
		return s.writeIngressError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func actorID(e *core.RequestEvent) string {
	if e.Auth != nil {
		return e.Auth.Id
	}
	return "unknown"
}

func (s *Service) writeIngressError(e *core.RequestEvent, err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return e.NotFoundError(err.Error(), nil)
	case errors.Is(err, ErrConflict):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		})
	case errors.Is(err, ErrAdminUIProtected):
		return e.JSON(http.StatusForbidden, map[string]any{
			"code":    http.StatusForbidden,
			"message": err.Error(),
		})
	case errors.Is(err, ErrInvalidInput), errors.Is(err, secret.ErrScopeMismatch):
		return e.BadRequestError(err.Error(), nil)
	default:
		return e.InternalServerError(err.Error(), nil)
	}
}
