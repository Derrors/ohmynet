package device

import (
	"errors"
	"net/http"

	"github.com/Derrors/ohmynet/internal/core/auth"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册 /api/devices REST 路由：读接口需登录，写接口仅管理员。
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	userAuth := auth.RequireUser()
	adminOnly := auth.RequireRole(auth.RoleAdmin)

	se.Router.GET("/api/devices", s.handleList).Bind(userAuth)
	se.Router.GET("/api/devices/{id}", s.handleGet).Bind(userAuth)
	se.Router.POST("/api/devices", s.handleCreate).Bind(adminOnly)
	se.Router.PUT("/api/devices/{id}", s.handleUpdate).Bind(adminOnly)
	se.Router.PATCH("/api/devices/{id}", s.handleUpdate).Bind(adminOnly)
	se.Router.DELETE("/api/devices/{id}", s.handleDelete).Bind(adminOnly)
}

func (s *Service) handleList(e *core.RequestEvent) error {
	items, err := s.List(e.Request.Context())
	if err != nil {
		return writeDeviceError(e, err)
	}
	kinds := append([]string(nil), AllowedKinds...)
	return e.JSON(http.StatusOK, map[string]any{
		"items":         items,
		"allowed_kinds": kinds,
	})
}

func (s *Service) handleGet(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	item, err := s.Get(e.Request.Context(), id)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleCreate(e *core.RequestEvent) error {
	var in CreateInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.Create(e.Request.Context(), actorID(e), e.RealIP(), in)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdate(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in UpdateInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.Update(e.Request.Context(), actorID(e), e.RealIP(), id, in)
	if err != nil {
		return writeDeviceError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDelete(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	if err := s.Delete(e.Request.Context(), actorID(e), e.RealIP(), id); err != nil {
		return writeDeviceError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func actorID(e *core.RequestEvent) string {
	if e.Auth != nil {
		return e.Auth.Id
	}
	return "unknown"
}

func writeDeviceError(e *core.RequestEvent, err error) error {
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
	default:
		return e.InternalServerError(err.Error(), nil)
	}
}
