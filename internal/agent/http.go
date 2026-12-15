package agent

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Derrors/ohmynet/internal/agentproto"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/httperr"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/snapshot"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册 VPS agent 管理与 frps Reconciler HTTP 路由：
//   - GET    /api/agents（已登录用户可读）
//   - GET    /api/agents/{id}（已登录用户可读）
//   - POST   /api/agents/pair（admin）
//   - PUT    /api/agents/{id}（admin）
//   - DELETE /api/agents/{id}?force=true（admin；存在关联 frp_servers 时一律 409）
//   - POST   /api/agents/{id}/poll（admin）
//   - POST   /api/agents/{id}/rotate-token（admin）
//   - PUT    /api/agents/{id}/frps/config（admin）
//   - POST   /api/agents/{id}/frps/preview（admin）
//   - POST   /api/agents/{id}/frps/apply（admin）
//   - GET    /api/agents/{id}/frps/snapshots（已登录用户可读）
//   - POST   /api/agents/{id}/frps/snapshots/{snapId}/preview-revert（admin）
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	g := se.Router.Group("/api/agents")
	g.Bind(auth.RequireUser())

	adminOnly := auth.RequireRole(auth.RoleAdmin)

	g.GET("", s.handleListAgents)
	g.POST("/pair", s.handlePairAgent).Bind(adminOnly)
	g.GET("/{id}", s.handleGetAgent)
	g.PUT("/{id}", s.handleUpdateAgent).Bind(adminOnly)
	g.DELETE("/{id}", s.handleDeleteAgent).Bind(adminOnly)
	g.POST("/{id}/poll", s.handlePollAgent).Bind(adminOnly)
	g.POST("/{id}/rotate-token", s.handleRotateToken).Bind(adminOnly)

	g.PUT("/{id}/frps/config", s.handleSaveDesiredFRPSConfig).Bind(adminOnly)
	g.POST("/{id}/frps/preview", s.handlePreviewFRPSConfig).Bind(adminOnly)
	g.POST("/{id}/frps/apply", s.handleApplyFRPSPlan).Bind(adminOnly)
	g.GET("/{id}/frps/snapshots", s.handleListFRPSSnapshots)
	g.POST("/{id}/frps/snapshots/{snapId}/preview-revert", s.handlePreviewRevertFRPSConfig).Bind(adminOnly)
}

func (s *Service) handleListAgents(e *core.RequestEvent) error {
	items, err := s.ListAgents(e.Request.Context())
	if err != nil {
		return s.mapAgentHTTPError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetAgent(e *core.RequestEvent) error {
	item, err := s.GetAgent(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.mapAgentHTTPError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handlePairAgent(e *core.RequestEvent) error {
	var in PairInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	dto, err := s.PairAgent(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in)
	if err != nil {
		return s.mapAgentHTTPError(e, err)
	}
	return e.JSON(http.StatusCreated, dto)
}

func (s *Service) handleUpdateAgent(e *core.RequestEvent) error {
	var in UpdateAgentInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	dto, err := s.UpdateAgent(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), in)
	if err != nil {
		return s.mapAgentHTTPError(e, err)
	}
	return e.JSON(http.StatusOK, dto)
}

func (s *Service) handleDeleteAgent(e *core.RequestEvent) error {
	force := strings.EqualFold(strings.TrimSpace(e.Request.URL.Query().Get("force")), "true") ||
		strings.TrimSpace(e.Request.URL.Query().Get("force")) == "1"
	if err := s.DeleteAgent(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), force); err != nil {
		return s.mapAgentHTTPError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handlePollAgent(e *core.RequestEvent) error {
	dto, err := s.PollAgent(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.mapAgentHTTPError(e, err)
	}
	return e.JSON(http.StatusOK, dto)
}

func (s *Service) handleRotateToken(e *core.RequestEvent) error {
	dto, err := s.RotateToken(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"))
	if err != nil {
		return s.mapAgentHTTPError(e, err)
	}
	return e.JSON(http.StatusOK, dto)
}

func (s *Service) handleSaveDesiredFRPSConfig(e *core.RequestEvent) error {
	var in DesiredFRPSConfigInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	dto, err := s.SaveDesiredFRPSConfig(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), in)
	if err != nil {
		return s.mapAgentHTTPError(e, err)
	}
	return e.JSON(http.StatusOK, dto)
}

func (s *Service) handlePreviewFRPSConfig(e *core.RequestEvent) error {
	preview, err := s.PreviewFRPSConfig(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.mapAgentHTTPError(e, err)
	}
	return e.JSON(http.StatusOK, preview)
}

func (s *Service) handlePreviewRevertFRPSConfig(e *core.RequestEvent) error {
	preview, err := s.PreviewRevertFRPSConfig(e.Request.Context(), e.Request.PathValue("id"), e.Request.PathValue("snapId"))
	if err != nil {
		return s.mapAgentHTTPError(e, err)
	}
	return e.JSON(http.StatusOK, preview)
}

func (s *Service) handleApplyFRPSPlan(e *core.RequestEvent) error {
	var body struct {
		PlanID string `json:"plan_id"`
	}
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	res, err := s.ApplyFRPSPlan(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), body.PlanID)
	if err != nil {
		return s.mapAgentHTTPError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleListFRPSSnapshots(e *core.RequestEvent) error {
	items, err := s.ListFRPSSnapshots(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.mapAgentHTTPError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) mapAgentHTTPError(e *core.RequestEvent, err error) error {
	var inUse *InUseError
	if errors.As(err, &inUse) {
		return e.JSON(http.StatusConflict, map[string]any{
			"code":       http.StatusConflict,
			"message":    "agent is still referenced by frp servers; unlink or remove those frp servers first",
			"references": inUse.References,
		})
	}
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, snapshot.ErrNotFound):
		return e.NotFoundError(err.Error(), nil)
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrPlanNotFound), errors.Is(err, secret.ErrScopeMismatch):
		return e.BadRequestError(err.Error(), nil)
	case errors.Is(err, ErrConflict), errors.Is(err, ErrVersionConflict):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		})
	case errors.Is(err, agentproto.ErrSPKIMismatch):
		var extra map[string]any
		var spkiErr *agentproto.SPKIMismatchError
		if errors.As(err, &spkiErr) {
			extra = map[string]any{
				"expected_spki": spkiErr.Expected,
				"actual_spki":   spkiErr.Actual,
			}
		}
		return httperr.Write5xx(e, s.logger, http.StatusBadGateway, "fingerprint_mismatch", "agent TLS certificate fingerprint mismatch", err, extra)
	case errors.Is(err, ErrAuthFailed):
		return httperr.WriteBadGateway(e, s.logger, "auth_failed", "agent authentication failed", err)
	case errors.Is(err, ErrUnreachable):
		return httperr.WriteBadGateway(e, s.logger, "unreachable", "agent unreachable", err)
	default:
		return httperr.WriteInternal(e, s.logger, err)
	}
}
