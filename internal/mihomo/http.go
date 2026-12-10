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

	// M2b §6：只读 gateway 代理接口（RequireUser，仅 GET，服务端 10s 缓存，剥离敏感字段）
	se.Router.GET("/api/mihomo/instances/{id}/gateway/proxies", s.handleGatewayProxies).Bind(userAuth)
	se.Router.GET("/api/mihomo/instances/{id}/gateway/rules", s.handleGatewayRules).Bind(userAuth)
	se.Router.GET("/api/mihomo/instances/{id}/gateway/providers/proxies", s.handleGatewayProviderProxies).Bind(userAuth)
}

func (s *Service) handleListInstances(e *core.RequestEvent) error {
	items, err := s.ListInstances(e.Request.Context())
	if err != nil {
		return s.writeMihomoError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetInstance(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	item, err := s.GetInstance(e.Request.Context(), id)
	if err != nil {
		return s.writeMihomoError(e, err)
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
		return s.writeMihomoError(e, err)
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
		return s.writeMihomoError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteInstance(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	raw := strings.ToLower(strings.TrimSpace(e.Request.URL.Query().Get("delete_traffic")))
	deleteTraffic := raw == "1" || raw == "true" || raw == "yes"
	if err := s.DeleteInstance(e.Request.Context(), actorID(e), e.RealIP(), id, deleteTraffic); err != nil {
		return s.writeMihomoError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleTestInstance(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	res, err := s.TestInstance(e.Request.Context(), actorID(e), e.RealIP(), id)
	if err != nil {
		return s.writeMihomoError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleGatewayProxies(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	raw, err := s.GetGatewayProxies(e.Request.Context(), id)
	if err != nil {
		return s.writeMihomoError(e, err)
	}
	return e.Blob(http.StatusOK, "application/json", raw)
}

func (s *Service) handleGatewayRules(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	raw, err := s.GetGatewayRules(e.Request.Context(), id)
	if err != nil {
		return s.writeMihomoError(e, err)
	}
	return e.Blob(http.StatusOK, "application/json", raw)
}

func (s *Service) handleGatewayProviderProxies(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	raw, err := s.GetGatewayProviderProxies(e.Request.Context(), id)
	if err != nil {
		return s.writeMihomoError(e, err)
	}
	return e.Blob(http.StatusOK, "application/json", raw)
}

func actorID(e *core.RequestEvent) string {
	if e.Auth != nil {
		return e.Auth.Id
	}
	return "unknown"
}

func (s *Service) writeMihomoError(e *core.RequestEvent, err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return e.NotFoundError(err.Error(), nil)
	case errors.Is(err, ErrConflict), errors.Is(err, ErrInstanceDisabled):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		})
	case errors.Is(err, ErrInvalidInput):
		return e.BadRequestError(err.Error(), nil)
	case errors.Is(err, ErrWriteMethodForbidden):
		return e.ForbiddenError(err.Error(), nil)
	case errors.Is(err, ErrGatewayUpstream):
		if s != nil && s.logger != nil {
			s.logger.Warn("mihomo gateway upstream request failed", "path", e.Request.URL.Path, "error", err)
		}
		return e.JSON(http.StatusBadGateway, map[string]any{
			"code":    http.StatusBadGateway,
			"message": "mihomo controller gateway request failed",
		})
	default:
		return e.InternalServerError(err.Error(), nil)
	}
}
