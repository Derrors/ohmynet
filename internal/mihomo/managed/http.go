package managed

import (
	"errors"
	"net/http"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/httperr"
	"github.com/Derrors/ohmynet/internal/core/reconcile"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册 mihomo 托管块、漂移检查、预览/应用与加密快照回滚路由。
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	userAuth := auth.RequireUser()
	adminOnly := auth.RequireRole(auth.RoleAdmin)

	base := "/api/mihomo/instances/{id}/managed"
	se.Router.GET("/api/mihomo/managed/status", s.handleStatusSummary).Bind(userAuth)
	se.Router.GET(base+"/entries", s.handleListEntries).Bind(userAuth)
	se.Router.POST(base+"/entries", s.handleCreateEntry).Bind(adminOnly)
	se.Router.PUT(base+"/entries/{entryId}", s.handleUpdateEntry).Bind(adminOnly)
	se.Router.DELETE(base+"/entries/{entryId}", s.handleDeleteEntry).Bind(adminOnly)

	se.Router.GET(base+"/drift", s.handleObserveDrift).Bind(userAuth)
	se.Router.POST(base+"/plan", s.handlePreviewApply).Bind(adminOnly)
	se.Router.POST(base+"/apply", s.handleApplyPlan).Bind(adminOnly)

	se.Router.GET(base+"/snapshots", s.handleListSnapshots).Bind(userAuth)
	se.Router.POST(base+"/snapshots/{snapId}/plan-rollback", s.handlePreviewRollback).Bind(adminOnly)
}

func (s *Service) handleStatusSummary(e *core.RequestEvent) error {
	summary, err := s.ManagedStatusSummary(e.Request.Context())
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, summary)
}

func (s *Service) handleListEntries(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	items, err := s.ListEntries(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateEntry(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in EntryInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateEntry(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateEntry(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	entryID := e.Request.PathValue("entryId")
	var in EntryInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateEntry(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, entryID, in)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteEntry(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	entryID := e.Request.PathValue("entryId")
	if err := s.DeleteEntry(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, entryID); err != nil {
		return s.writeError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleObserveDrift(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	rep, err := s.ObserveInstance(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, rep)
}

func (s *Service) handlePreviewApply(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	preview, err := s.PreviewApply(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, preview)
}

func (s *Service) handleApplyPlan(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var req ApplyRequest
	if err := e.BindBody(&req); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	res, err := s.ApplyPlan(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, req.PlanID)
	if err != nil {
		if res != nil {
			extra := map[string]any{"result": res}
			if code, params, ok := reconcile.ExtractCodedError(err); ok {
				extra["error_code"] = code
				if len(params) > 0 {
					extra["error_params"] = params
				}
			}
			if errors.Is(err, ErrConfigModifiedExternally) || errors.Is(err, ErrManageConfigDisabled) || errors.Is(err, ErrPlanExpired) {
				extra["code"] = http.StatusConflict
				extra["message"] = err.Error()
				return e.JSON(http.StatusConflict, extra)
			}
			if errors.Is(err, ErrVerifyFailed) {
				return httperr.Write5xx(e, s.logger, http.StatusBadGateway, httperr.CodeBadGateway, "mihomo configuration verification failed", err, extra)
			}
			return httperr.Write5xx(e, s.logger, http.StatusInternalServerError, httperr.CodeInternalError, "failed to apply managed mihomo plan", err, extra)
		}
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleListSnapshots(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	items, err := s.ListSnapshots(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handlePreviewRollback(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	snapID := e.Request.PathValue("snapId")
	preview, err := s.PreviewRollback(e.Request.Context(), id, snapID)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, preview)
}

func (s *Service) writeError(e *core.RequestEvent, err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return e.NotFoundError(err.Error(), nil)
	case errors.Is(err, ErrManageConfigDisabled), errors.Is(err, ErrConflict), errors.Is(err, ErrConfigModifiedExternally), errors.Is(err, ErrPlanExpired):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		})
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrUnsupportedYAML):
		return e.BadRequestError(err.Error(), nil)
	case errors.Is(err, ErrWriteMethodForbidden):
		return e.ForbiddenError(err.Error(), nil)
	default:
		return httperr.WriteInternal(e, s.logger, err)
	}
}
