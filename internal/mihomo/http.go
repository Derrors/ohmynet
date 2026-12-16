package mihomo

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/httperr"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const maxInstanceRequestBodyBytes = 1 << 20 // 1 MiB

var rejectedProxyInstanceFields = []string{
	"proxy_mode",
	"auto_apply_subscriptions",
	"last_proxy_apply_sha256",
	"last_proxy_apply_state",
	"speedtest_url",
	"proxy_import_layout",
}

// bindInstanceInput 解析实例创建/更新请求体，显式拒绝已迁出至 proxy_instance_settings 的字段，
// 返回 400 并提示改用 proxy 的模式与设置接口（绝不静默忽略）。
func bindInstanceInput(e *core.RequestEvent) (InstanceInput, error) {
	var in InstanceInput
	if e.Request == nil || e.Request.Body == nil {
		return in, fmt.Errorf("%w: invalid request body", ErrInvalidInput)
	}
	raw, err := io.ReadAll(io.LimitReader(e.Request.Body, maxInstanceRequestBodyBytes+1))
	if err != nil {
		return in, fmt.Errorf("%w: failed to read request body", ErrInvalidInput)
	}
	if len(raw) > maxInstanceRequestBodyBytes {
		return in, fmt.Errorf("%w: request body too large", ErrInvalidInput)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return in, fmt.Errorf("%w: invalid request body", ErrInvalidInput)
	}
	rejectedSet := make(map[string]struct{}, len(rejectedProxyInstanceFields))
	for _, key := range rejectedProxyInstanceFields {
		rejectedSet[strings.ToLower(key)] = struct{}{}
	}
	var rejected []string
	seenRejected := make(map[string]struct{})
	for rawKey := range fields {
		lower := strings.ToLower(rawKey)
		if _, exists := rejectedSet[lower]; exists {
			if _, dup := seenRejected[lower]; !dup {
				seenRejected[lower] = struct{}{}
				rejected = append(rejected, lower)
			}
		}
	}
	sort.Strings(rejected)
	if len(rejected) > 0 {
		return in, fmt.Errorf(
			"%w: field(s) %s are managed by proxy instance settings; use /api/proxy/instances/{id}/mode or /api/proxy/instances/{id}/settings instead",
			ErrInvalidInput,
			strings.Join(rejected, ", "),
		)
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return in, fmt.Errorf("%w: invalid request body", ErrInvalidInput)
	}
	return in, nil
}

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
	in, err := bindInstanceInput(e)
	if err != nil {
		return s.writeMihomoError(e, err)
	}
	item, err := s.CreateInstance(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in)
	if err != nil {
		return s.writeMihomoError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateInstance(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	in, err := bindInstanceInput(e)
	if err != nil {
		return s.writeMihomoError(e, err)
	}
	item, err := s.UpdateInstance(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, in)
	if err != nil {
		return s.writeMihomoError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteInstance(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	raw := strings.ToLower(strings.TrimSpace(e.Request.URL.Query().Get("delete_traffic")))
	deleteTraffic := raw == "1" || raw == "true" || raw == "yes"
	if err := s.DeleteInstance(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, deleteTraffic); err != nil {
		return s.writeMihomoError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleTestInstance(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	res, err := s.TestInstance(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id)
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
		return httperr.WriteBadGateway(e, s.logger, httperr.CodeBadGateway, "mihomo controller gateway request failed", err)
	default:
		return httperr.WriteInternal(e, s.logger, err)
	}
}
