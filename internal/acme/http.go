package acme

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/httperr"
	"github.com/Derrors/ohmynet/internal/core/secret"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册 ACME 账户与证书管理 HTTP 路由。
// 读接口需登录（RequireUser），写/预览/签发接口需管理员（RequireRole(RoleAdmin)）。
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	userAuth := auth.RequireUser()
	adminOnly := auth.RequireRole(auth.RoleAdmin)

	se.Router.GET("/api/acme/accounts", s.handleListAccounts).Bind(userAuth)
	se.Router.GET("/api/acme/accounts/{id}", s.handleGetAccount).Bind(userAuth)
	se.Router.POST("/api/acme/accounts", s.handleCreateAccount).Bind(adminOnly)
	se.Router.DELETE("/api/acme/accounts/{id}", s.handleDeleteAccount).Bind(adminOnly)

	se.Router.GET("/api/acme/certificates", s.handleListCertificates).Bind(userAuth)
	se.Router.GET("/api/acme/certificates/{id}", s.handleGetCertificate).Bind(userAuth)
	se.Router.POST("/api/acme/certificates", s.handleCreateCertificate).Bind(adminOnly)
	se.Router.PUT("/api/acme/certificates/{id}", s.handleUpdateCertificate).Bind(adminOnly)
	se.Router.DELETE("/api/acme/certificates/{id}", s.handleDeleteCertificate).Bind(adminOnly)
	se.Router.POST("/api/acme/certificates/{id}/preview", s.handlePreviewIssue).Bind(adminOnly)
	se.Router.POST("/api/acme/certificates/{id}/apply", s.handleApplyIssue).Bind(adminOnly)
	se.Router.POST("/api/acme/certificates/{id}/renew", s.handleRenewNow).Bind(adminOnly)
}

func (s *Service) handleListAccounts(e *core.RequestEvent) error {
	items, err := s.ListAccounts(e.Request.Context())
	if err != nil {
		return s.writeACMEError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"items":          items,
		"export_enabled": s.ExportEnabled(),
	})
}

func (s *Service) handleGetAccount(e *core.RequestEvent) error {
	item, err := s.GetAccount(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeACMEError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleCreateAccount(e *core.RequestEvent) error {
	var in AccountInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateAccount(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in)
	if err != nil {
		return s.writeACMEError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleDeleteAccount(e *core.RequestEvent) error {
	if err := s.DeleteAccount(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id")); err != nil {
		return s.writeACMEError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleListCertificates(e *core.RequestEvent) error {
	items, err := s.ListCertificates(e.Request.Context())
	if err != nil {
		return s.writeACMEError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"items":          items,
		"export_enabled": s.ExportEnabled(),
	})
}

func (s *Service) handleGetCertificate(e *core.RequestEvent) error {
	item, err := s.GetCertificate(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeACMEError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleCreateCertificate(e *core.RequestEvent) error {
	var in CertificateInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateCertificate(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in)
	if err != nil {
		return s.writeACMEError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateCertificate(e *core.RequestEvent) error {
	var in CertificateInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateCertificate(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), in)
	if err != nil {
		return s.writeACMEError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteCertificate(e *core.RequestEvent) error {
	res, err := s.DeleteCertificate(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeACMEError(e, err)
	}
	payload := map[string]any{
		"deleted":                true,
		"used_by_ingress_routes": res.UsedByIngressRoutes,
	}
	if len(res.Warnings) > 0 {
		payload["warnings"] = res.Warnings
	}
	return e.JSON(http.StatusOK, payload)
}

func (s *Service) handlePreviewIssue(e *core.RequestEvent) error {
	preview, err := s.PreviewIssue(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeACMEError(e, err)
	}
	return e.JSON(http.StatusOK, preview)
}

type applyIssueRequest struct {
	PlanID string `json:"plan_id"`
}

func (s *Service) handleApplyIssue(e *core.RequestEvent) error {
	var req applyIssueRequest
	if err := e.BindBody(&req); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	if strings.TrimSpace(req.PlanID) == "" {
		return e.BadRequestError("plan_id is required; preview issuance first", nil)
	}
	rep, err := s.ApplyIssue(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), req.PlanID)
	if err != nil {
		if rep != nil {
			return e.JSON(http.StatusConflict, rep)
		}
		return s.writeACMEError(e, err)
	}
	return e.JSON(http.StatusOK, rep)
}

func (s *Service) handleRenewNow(e *core.RequestEvent) error {
	rep, err := s.RenewNow(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"))
	if err != nil {
		if rep != nil {
			return e.JSON(http.StatusConflict, rep)
		}
		return s.writeACMEError(e, err)
	}
	return e.JSON(http.StatusOK, rep)
}

func (s *Service) writeACMEError(e *core.RequestEvent, err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return e.NotFoundError(err.Error(), nil)
	case errors.Is(err, ErrConflict), errors.Is(err, ErrDailyLimitReached):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		})
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrUnsafeExportPath), errors.Is(err, ErrExportDisabled), errors.Is(err, secret.ErrScopeMismatch):
		return e.BadRequestError(err.Error(), nil)
	default:
		return httperr.WriteInternal(e, s.logger, err)
	}
}
