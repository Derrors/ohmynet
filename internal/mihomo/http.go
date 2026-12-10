package mihomo

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/auth"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册 mihomo 实例管理 HTTP 路由。
// 读接口需登录（RequireUser），写接口与测试接口需管理员（RequireRole(RoleAdmin)）。
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	userAuth := auth.RequireUser()
	adminOnly := auth.RequireRole(auth.RoleAdmin)

	se.Router.GET("/api/mihomo/instances", s.handleListInstances).Bind(userAuth)
	se.Router.GET("/api/mihomo/instances/{id}", s.handleGetInstance).Bind(userAuth)
	se.Router.POST("/api/mihomo/instances", s.handleCreateInstance).Bind(adminOnly)
	se.Router.PUT("/api/mihomo/instances/{id}", s.handleUpdateInstance).Bind(adminOnly)
	se.Router.DELETE("/api/mihomo/instances/{id}", s.handleDeleteInstance).Bind(adminOnly)
	se.Router.POST("/api/mihomo/instances/{id}/test", s.handleTestInstance).Bind(adminOnly)
}

func (s *Service) handleListInstances(e *core.RequestEvent) error {
	items, err := s.ListInstances(e.Request.Context())
	if err != nil {
		return writeMihomoError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetInstance(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	item, err := s.GetInstance(e.Request.Context(), id)
	if err != nil {
		return writeMihomoError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleCreateInstance(e *core.RequestEvent) error {
	var in InstanceInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateInstance(e.Request.Context(), actorID(e), e.RealIP(), in)
	if err != nil {
		return writeMihomoError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateInstance(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in InstanceInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateInstance(e.Request.Context(), actorID(e), e.RealIP(), id, in)
	if err != nil {
		return writeMihomoError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteInstance(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	raw := strings.ToLower(strings.TrimSpace(e.Request.URL.Query().Get("delete_traffic")))
	deleteTraffic := raw == "1" || raw == "true" || raw == "yes"
	if err := s.DeleteInstance(e.Request.Context(), actorID(e), e.RealIP(), id, deleteTraffic); err != nil {
		return writeMihomoError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleTestInstance(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	res, err := s.TestInstance(e.Request.Context(), actorID(e), e.RealIP(), id)
	if err != nil {
		return writeMihomoError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func actorID(e *core.RequestEvent) string {
	if e.Auth != nil {
		return e.Auth.Id
	}
	return "unknown"
}

func writeMihomoError(e *core.RequestEvent, err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return e.NotFoundError(err.Error(), nil)
	case errors.Is(err, ErrConflict):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		})
	case errors.Is(err, ErrInvalidInput):
		return e.BadRequestError(err.Error(), nil)
	case errors.Is(err, ErrWriteMethodForbidden):
		return e.ForbiddenError(err.Error(), nil)
	default:
		return e.InternalServerError(err.Error(), nil)
	}
}
