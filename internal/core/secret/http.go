package secret

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/httperr"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册密钥库自定义接口。
// 所有接口仅允许 ohmynet users 集合访问；写操作（创建/更新/删除）额外要求 admin 角色。
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	g := se.Router.Group("/api/secrets")
	g.Bind(auth.RequireUser())

	g.GET("", s.handleList)
	g.GET("/{id}", s.handleGet)

	adminOnly := auth.RequireRole(auth.RoleAdmin)
	g.POST("", s.handleCreate).Bind(adminOnly)
	g.PATCH("/{id}", s.handleUpdate).Bind(adminOnly)
	g.PUT("/{id}", s.handleUpdate).Bind(adminOnly)
	g.DELETE("/{id}", s.handleDelete).Bind(adminOnly)
}

func (s *Service) handleList(e *core.RequestEvent) error {
	items, err := s.List(e.Request.Context())
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	kinds := append([]string(nil), AllowedKinds...)
	return e.JSON(http.StatusOK, map[string]any{
		"items":         items,
		"allowed_kinds": kinds,
	})
}

func (s *Service) handleGet(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	meta, err := s.Get(e.Request.Context(), id)
	if err != nil {
		return s.mapServiceError(e, err)
	}
	return e.JSON(http.StatusOK, meta)
}

func (s *Service) handleCreate(e *core.RequestEvent) error {
	var in CreateInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	// system_owner 仅允许系统内部路径写入，绝不经 HTTP API 设置。
	in.SystemOwner = ""
	// R4 / S2：系统托管密钥（tls_key / acme_account）禁止经 HTTP API 手动新建，仅允许 ACME 等内部模块通过 Service 创建。
	if IsSystemManagedKind(in.Kind) {
		return e.JSON(http.StatusForbidden, map[string]any{
			"code":    http.StatusForbidden,
			"message": fmt.Sprintf("%s: cannot create system-managed secret kind %q via API", ErrImmutableSecret.Error(), strings.ToLower(strings.TrimSpace(in.Kind))),
		})
	}

	meta, err := s.Create(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in)
	if err != nil {
		return s.mapServiceError(e, err)
	}
	return e.JSON(http.StatusCreated, meta)
}

func (s *Service) handleUpdate(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in UpdateInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}

	meta, err := s.Update(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, in)
	if err != nil {
		return s.mapServiceError(e, err)
	}
	return e.JSON(http.StatusOK, meta)
}

func (s *Service) handleDelete(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	if err := s.Delete(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id); err != nil {
		return s.mapServiceError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) mapServiceError(e *core.RequestEvent, err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return e.NotFoundError("secret not found", nil)
	case errors.Is(err, ErrAlreadyExists):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": "secret name already exists",
		})
	case errors.Is(err, ErrMasterKeyMismatch):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": ErrMasterKeyMismatch.Error(),
		})
	case errors.Is(err, ErrImmutableSecret):
		return e.JSON(http.StatusForbidden, map[string]any{
			"code":    http.StatusForbidden,
			"message": err.Error(),
		})
	case errors.Is(err, ErrInUse):
		var inUse *InUseError
		refs := []string{}
		if errors.As(err, &inUse) {
			refs = inUse.References
		}
		return e.JSON(http.StatusConflict, map[string]any{
			"code":       http.StatusConflict,
			"message":    err.Error(),
			"references": refs,
		})
	case errors.Is(err, ErrInvalidInput):
		return e.BadRequestError(err.Error(), nil)
	default:
		return httperr.WriteInternal(e, s.logger, err)
	}
}
