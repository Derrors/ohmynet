package netdiag

import (
	"errors"
	"math"
	"net/http"
	"strconv"

	"github.com/Derrors/ohmynet/internal/core/auth"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册网络诊断相关 HTTP 接口：
//   - GET /api/netdiag/latest（需登录）
//   - GET /api/netdiag/reports（需登录，分页）
//   - POST /api/netdiag/run（admin）
//   - GET /api/netdiag/settings（需登录）
//   - PUT /api/netdiag/settings（admin）
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	se.Router.GET("/api/netdiag/latest", s.handleLatest).Bind(auth.RequireUser())
	se.Router.GET("/api/netdiag/reports", s.handleListReports).Bind(auth.RequireUser())
	se.Router.POST("/api/netdiag/run", s.handleRun).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.GET("/api/netdiag/settings", s.handleGetSettings).Bind(auth.RequireUser())
	se.Router.PUT("/api/netdiag/settings", s.handlePutSettings).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.GET("/api/netdiag/inbound/local-targets", s.handleInboundLocalTargets).Bind(auth.RequireUser())
	se.Router.POST("/api/netdiag/inbound/candidate-ports", s.handleCandidatePortCheck).Bind(auth.RequireRole(auth.RoleAdmin))
	se.Router.POST("/api/netdiag/inbound/probe", s.handleInboundPortProbe).Bind(auth.RequireRole(auth.RoleAdmin))
	s.registerLinkRoutes(se)
}

func (s *Service) handleLatest(e *core.RequestEvent) error {
	rec, err := s.LatestReport()
	if err != nil {
		if errors.Is(err, ErrNoReport) {
			return e.JSON(http.StatusOK, map[string]any{
				"report": nil,
			})
		}
		return e.InternalServerError("failed to query latest diagnostic report", err)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"report": rec,
	})
}

func (s *Service) handleListReports(e *core.RequestEvent) error {
	q := e.Request.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	perPage, _ := strconv.Atoi(q.Get("per_page"))

	res, err := s.ListReports(page, perPage)
	if err != nil {
		return e.InternalServerError("failed to list diagnostic reports", err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleRun(e *core.RequestEvent) error {
	actor := ""
	if e.Auth != nil {
		actor = e.Auth.Id
	}
	rec, err := s.Run(e.Request.Context(), TriggerManual, actor, e.RealIP())
	if err != nil {
		var cdErr *CooldownError
		if errors.As(err, &cdErr) {
			secs := int(math.Ceil(cdErr.RetryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			e.Response.Header().Set("Retry-After", strconv.Itoa(secs))
			return e.JSON(http.StatusTooManyRequests, map[string]any{
				"code":        http.StatusTooManyRequests,
				"message":     cdErr.Error(),
				"retry_after": secs,
			})
		}
		return e.InternalServerError("failed to run network diagnostics", err)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"report": rec,
	})
}

func isAdminRequest(e *core.RequestEvent) bool {
	return e != nil && e.Auth != nil && e.Auth.GetString("role") == auth.RoleAdmin
}

func (s *Service) handleGetSettings(e *core.RequestEvent) error {
	cfg, warns, err := s.GetSettings()
	if err != nil {
		return e.InternalServerError("failed to load netdiag settings", err)
	}
	if !isAdminRequest(e) && cfg.Link != nil {
		cp := *cfg.Link
		cp.ProxyURL = ""
		cfg.Link = &cp
	}
	return e.JSON(http.StatusOK, map[string]any{
		"settings": cfg,
		"warnings": warns,
	})
}

func (s *Service) handlePutSettings(e *core.RequestEvent) error {
	var in Settings
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	actor := ""
	if e.Auth != nil {
		actor = e.Auth.Id
	}
	saved, warns, err := s.UpdateSettings(e.Request.Context(), actor, e.RealIP(), in)
	if err != nil {
		if errors.Is(err, ErrInvalidSettings) {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.InternalServerError("failed to save netdiag settings", err)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"settings": saved,
		"warnings": warns,
	})
}

func (s *Service) handleInboundLocalTargets(e *core.RequestEvent) error {
	targets, defaultV6 := s.LocalProbeTargets(e.Request.Context())
	return e.JSON(http.StatusOK, map[string]any{
		"default_ipv6":  defaultV6,
		"default_ports": DefaultCandidatePorts,
		"targets":       targets,
	})
}

func (s *Service) handleCandidatePortCheck(e *core.RequestEvent) error {
	var in CandidatePortCheckInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	actor := ""
	if e.Auth != nil {
		actor = e.Auth.Id
	}
	rep, err := s.RunCandidatePortCheck(e.Request.Context(), actor, e.RealIP(), in)
	if err != nil {
		switch {
		case errors.Is(err, ErrCandidateCheckInProgress):
			return e.JSON(http.StatusConflict, map[string]any{
				"code":    http.StatusConflict,
				"message": "candidate port check is already in progress",
			})
		case errors.Is(err, ErrNoAgentAvailable):
			return e.JSON(http.StatusConflict, map[string]any{
				"code":    http.StatusConflict,
				"message": "no VPS agent configured; pair an agent first",
			})
		case errors.Is(err, ErrInboundInvalid):
			return e.BadRequestError(err.Error(), nil)
		default:
			return e.InternalServerError(err.Error(), nil)
		}
	}
	return e.JSON(http.StatusOK, rep)
}

func (s *Service) handleInboundPortProbe(e *core.RequestEvent) error {
	var in InboundPortProbeInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	actor := ""
	if e.Auth != nil {
		actor = e.Auth.Id
	}
	res, err := s.RunInboundPortProbe(e.Request.Context(), actor, e.RealIP(), in)
	if err != nil {
		switch {
		case errors.Is(err, ErrNoAgentAvailable):
			return e.JSON(http.StatusConflict, map[string]any{
				"code":    http.StatusConflict,
				"message": "no VPS agent configured; pair an agent first",
			})
		case errors.Is(err, ErrInboundInvalid):
			return e.BadRequestError(err.Error(), nil)
		default:
			return e.InternalServerError(err.Error(), nil)
		}
	}
	return e.JSON(http.StatusOK, res)
}
