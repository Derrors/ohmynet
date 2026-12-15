package exposure

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/httperr"
	"github.com/Derrors/ohmynet/internal/device"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册 Service、Exposure、异步 Job 与孤儿对象相关 HTTP 接口。
//   - 所有读接口需登录（RequireUser）
//   - 所有写接口、Plan 预览/Apply 与孤儿清理需管理员权限（RequireRole(RoleAdmin)）
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	// 内网服务（services）
	se.Router.GET("/api/services", s.handleListServices).Bind(auth.RequireUser())
	se.Router.GET("/api/services/{id}", s.handleGetService).Bind(auth.RequireUser())
	se.Router.POST("/api/services", s.handleCreateService).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.PUT("/api/services/{id}", s.handleUpdateService).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.DELETE("/api/services/{id}", s.handleDeleteService).Bind(auth.RequireRole(auth.RoleAdmin))

	// M6b 策略只读可用性评估（仅管理员，只读环境画像与全局开关，绝不发 SOAP，§4）
	se.Router.GET("/api/exposure/strategies/port_forward/availability", s.handlePortForwardAvailability).Bind(auth.RequireRole(auth.RoleAdmin))

	// 孤儿受管对象（静态路由置于 {id} 之前）
	se.Router.GET("/api/exposures/orphans", s.handleGetOrphans).Bind(auth.RequireUser())
	se.Router.POST("/api/exposures/orphans/plan", s.handlePreviewOrphanPlan).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.POST("/api/exposures/orphans/plans/{planId}/apply", s.handleApplyOrphanPlan).Bind(auth.RequireRole(auth.RoleAdmin))

	// 异步 Apply 任务查询（使用独立顶层路径，避免与 /api/exposures/{id}/jobs 交叉通配冲突）
	se.Router.GET("/api/exposure-jobs/{jobId}", s.handleGetJob).Bind(auth.RequireUser())

	// 服务暴露（exposures）
	se.Router.GET("/api/exposures", s.handleListExposures).Bind(auth.RequireUser())
	se.Router.GET("/api/exposures/{id}", s.handleGetExposure).Bind(auth.RequireUser())
	se.Router.POST("/api/exposures", s.handleCreateExposure).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.PUT("/api/exposures/{id}", s.handleUpdateExposure).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.DELETE("/api/exposures/{id}", s.handleDeleteDraftExposure).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.POST("/api/exposures/{id}/plan", s.handlePreviewExposurePlan).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.POST("/api/exposures/{id}/plans/{planId}/apply", s.handleApplyExposurePlan).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.GET("/api/exposures/{id}/jobs", s.handleListExposureJobs).Bind(auth.RequireUser())
	se.Router.POST("/api/exposures/{id}/health", s.handleRefreshExposureHealth).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.POST("/api/exposures/{id}/mihomo-sync", s.handleRetryMihomoSync).Bind(auth.RequireRole(auth.RoleAdmin))
}

func (s *Service) handlePortForwardAvailability(e *core.RequestEvent) error {
	return e.JSON(http.StatusOK, s.PortForwardAvailability(e.Request.Context()))
}

func (s *Service) handleListServices(e *core.RequestEvent) error {
	items, err := s.ListServices(e.Request.Context())
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetService(e *core.RequestEvent) error {
	item, err := s.GetService(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleCreateService(e *core.RequestEvent) error {
	var in ServiceInput
	if err := json.NewDecoder(io.LimitReader(e.Request.Body, 1<<20)).Decode(&in); err != nil {
		return e.BadRequestError("invalid service request body", err)
	}
	item, err := s.CreateService(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in)
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateService(e *core.RequestEvent) error {
	var in ServiceInput
	if err := json.NewDecoder(io.LimitReader(e.Request.Body, 1<<20)).Decode(&in); err != nil {
		return e.BadRequestError("invalid service request body", err)
	}
	item, err := s.UpdateService(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), in)
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteService(e *core.RequestEvent) error {
	if err := s.DeleteService(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id")); err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"deleted": true})
}

func (s *Service) handleListExposures(e *core.RequestEvent) error {
	items, err := s.ListExposures(e.Request.Context())
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetExposure(e *core.RequestEvent) error {
	item, err := s.GetExposure(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleCreateExposure(e *core.RequestEvent) error {
	var in ExposureInput
	if err := json.NewDecoder(io.LimitReader(e.Request.Body, 1<<20)).Decode(&in); err != nil {
		return e.BadRequestError("invalid exposure request body", err)
	}
	item, err := s.CreateExposure(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in)
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateExposure(e *core.RequestEvent) error {
	var in ExposureInput
	if err := json.NewDecoder(io.LimitReader(e.Request.Body, 1<<20)).Decode(&in); err != nil {
		return e.BadRequestError("invalid exposure request body", err)
	}
	item, err := s.UpdateExposure(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), in)
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteDraftExposure(e *core.RequestEvent) error {
	if err := s.DeleteDraftExposure(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id")); err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"deleted": true})
}

func (s *Service) handlePreviewExposurePlan(e *core.RequestEvent) error {
	var req PlanRequest
	if e.Request.Body != nil {
		dec := json.NewDecoder(io.LimitReader(e.Request.Body, 1<<20))
		if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			return e.BadRequestError("invalid plan request body", err)
		}
	}
	preview, err := s.PreviewPlan(e.Request.Context(), auth.ActorFromEvent(e), e.Request.PathValue("id"), req.Action)
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, preview)
}

func (s *Service) handleApplyExposurePlan(e *core.RequestEvent) error {
	var req ApplyRequest
	if e.Request.Body != nil {
		dec := json.NewDecoder(io.LimitReader(e.Request.Body, 1<<20))
		if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			return e.BadRequestError("invalid apply request body", err)
		}
	}
	accepted, err := s.ApplyPlan(
		e.Request.Context(),
		auth.ActorFromEvent(e),
		e.RealIP(),
		e.Request.PathValue("id"),
		e.Request.PathValue("planId"),
		req,
	)
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusAccepted, accepted)
}

func (s *Service) handleListExposureJobs(e *core.RequestEvent) error {
	limit, _ := strconv.Atoi(e.Request.URL.Query().Get("limit"))
	items, err := s.ListJobs(e.Request.PathValue("id"), limit)
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleGetJob(e *core.RequestEvent) error {
	item, err := s.GetJob(e.Request.PathValue("jobId"))
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleRefreshExposureHealth(e *core.RequestEvent) error {
	item, err := s.RefreshExposureStatus(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleRetryMihomoSync(e *core.RequestEvent) error {
	item, err := s.RetryMihomoSync(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"))
	if err != nil {
		if item != nil {
			return httperr.Write5xx(e, s.logger, http.StatusBadGateway, httperr.CodeBadGateway, "failed to sync mihomo configuration", err, map[string]any{
				"exposure": item,
			})
		}
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleGetOrphans(e *core.RequestEvent) error {
	summary, err := s.GetOrphans(e.Request.Context())
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, summary)
}

func (s *Service) handlePreviewOrphanPlan(e *core.RequestEvent) error {
	var body struct {
		Owner string `json:"owner"`
	}
	if e.Request.Body != nil {
		dec := json.NewDecoder(io.LimitReader(e.Request.Body, 1<<20))
		if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			return e.BadRequestError("invalid orphan plan request body", err)
		}
	}
	preview, err := s.PreviewOrphanCleanupPlan(e.Request.Context(), auth.ActorFromEvent(e), body.Owner)
	if err != nil {
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, preview)
}

func (s *Service) handleApplyOrphanPlan(e *core.RequestEvent) error {
	res, err := s.ApplyOrphanCleanupPlan(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("planId"))
	if err != nil {
		if res != nil {
			return httperr.Write5xx(e, s.logger, http.StatusInternalServerError, httperr.CodeInternalError, "orphan cleanup failed", err, map[string]any{
				"result": res,
			})
		}
		return s.writeExposureError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"success": true,
		"result":  res,
	})
}

func (s *Service) writeExposureError(e *core.RequestEvent, err error) error {
	var refErr *ReferenceError
	if errors.As(err, &refErr) {
		return e.JSON(http.StatusConflict, map[string]any{
			"code":       http.StatusConflict,
			"message":    refErr.Error(),
			"resource":   refErr.Resource,
			"references": refErr.References,
		})
	}
	var confErr *ConflictError
	if errors.As(err, &confErr) {
		return e.JSON(http.StatusConflict, map[string]any{
			"code":      http.StatusConflict,
			"message":   confErr.Error(),
			"conflicts": confErr.Conflicts,
		})
	}
	var owErr *ConfirmOverwriteError
	if errors.As(err, &owErr) {
		return e.JSON(http.StatusConflict, map[string]any{
			"code":                       http.StatusConflict,
			"message":                    owErr.Error(),
			"confirm_overwrite_required": true,
			"overwrite_records":          owErr.Records,
		})
	}
	var pmErr *device.PortMappingError
	if errors.As(err, &pmErr) {
		if pmErr.ReasonCode == device.ReasonPortMappingConflict || pmErr.ReasonCode == device.ReasonPortMappingDisabled {
			return e.JSON(http.StatusConflict, map[string]any{
				"code":        http.StatusConflict,
				"reason_code": pmErr.ReasonCode,
				"message":     pmErr.Error(),
			})
		}
		return e.JSON(http.StatusBadRequest, map[string]any{
			"code":        http.StatusBadRequest,
			"reason_code": pmErr.ReasonCode,
			"message":     pmErr.Error(),
		})
	}
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrPlanNotFound):
		return e.NotFoundError(err.Error(), nil)
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrPrecheckFailed), errors.Is(err, ErrAdminUIProtected):
		return e.BadRequestError(err.Error(), nil)
	case errors.Is(err, ErrConflict),
		errors.Is(err, ErrPlanExpired),
		errors.Is(err, ErrPlanAlreadyUsed),
		errors.Is(err, ErrPlanFingerprintMismatch),
		errors.Is(err, ErrApplyInProgress):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		})
	default:
		return httperr.WriteInternal(e, s.logger, err)
	}
}
