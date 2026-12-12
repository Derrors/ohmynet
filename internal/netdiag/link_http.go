package netdiag

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/netdiag/linkprobe"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func (s *Service) registerLinkRoutes(se *core.ServeEvent) {
	requireUser := auth.RequireUser()
	requireAdmin := auth.RequireRole(auth.RoleAdmin)

	se.Router.GET("/api/netdiag/link/status", s.handleLinkStatus).Bind(requireUser)
	se.Router.GET("/api/netdiag/link/samples", s.handleLinkSamples).Bind(requireUser)
	se.Router.GET("/api/netdiag/link/targets", s.handleLinkListTargets).Bind(requireUser)
	se.Router.POST("/api/netdiag/link/targets/recommended", s.handleLinkApplyRecommendedTargets).Bind(requireAdmin)
	se.Router.POST("/api/netdiag/link/targets", s.handleLinkCreateTarget).Bind(requireAdmin)
	se.Router.PUT("/api/netdiag/link/targets/{id}", s.handleLinkUpdateTarget).Bind(requireAdmin)
	se.Router.DELETE("/api/netdiag/link/targets/{id}", s.handleLinkDeleteTarget).Bind(requireAdmin)
	se.Router.POST("/api/netdiag/link/run", s.handleLinkRun).Bind(requireAdmin)
}

func (s *Service) handleLinkStatus(e *core.RequestEvent) error {
	status, err := s.GetLinkStatus(e.Request.Context())
	if err != nil {
		return e.InternalServerError("failed to query link diagnostics status", err)
	}
	if !isAdminRequest(e) {
		for i := range status.Targets {
			status.Targets[i].Target.Address = ""
		}
	}
	return e.JSON(http.StatusOK, status)
}

func (s *Service) handleLinkSamples(e *core.RequestEvent) error {
	q := e.Request.URL.Query()
	targetID := strings.TrimSpace(q.Get("target"))
	path := strings.TrimSpace(q.Get("path"))

	from, err := parseOptionalTimestamp(q.Get("from"))
	if err != nil {
		return e.BadRequestError("invalid from timestamp: "+err.Error(), nil)
	}
	to, err := parseOptionalTimestamp(q.Get("to"))
	if err != nil {
		return e.BadRequestError("invalid to timestamp: "+err.Error(), nil)
	}

	resp, err := s.QueryLinkSamples(e.Request.Context(), targetID, path, from, to)
	if err != nil {
		if errors.Is(err, ErrLinkInvalidQuery) {
			return e.BadRequestError(err.Error(), nil)
		}
		return e.InternalServerError("failed to query link probe samples", err)
	}
	return e.JSON(http.StatusOK, resp)
}

func (s *Service) handleLinkListTargets(e *core.RequestEvent) error {
	items, err := s.ListLinkTargets(e.Request.Context())
	if err != nil {
		return e.InternalServerError("failed to list link probe targets", err)
	}
	if !isAdminRequest(e) {
		for i := range items {
			items[i].Address = ""
		}
	}
	return e.JSON(http.StatusOK, map[string]any{
		"items":           items,
		"icmp_capability": s.linkICMPCapability(),
	})
}

func (s *Service) handleLinkCreateTarget(e *core.RequestEvent) error {
	var in linkprobe.TargetSpec
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	actor := ""
	if e.Auth != nil {
		actor = e.Auth.Id
	}
	created, err := s.CreateLinkTarget(e.Request.Context(), actor, e.RealIP(), in)
	if err != nil {
		return writeLinkTargetError(e, err)
	}
	return e.JSON(http.StatusCreated, created)
}

func (s *Service) handleLinkApplyRecommendedTargets(e *core.RequestEvent) error {
	actor := ""
	if e.Auth != nil {
		actor = e.Auth.Id
	}
	items, added, err := s.ApplyRecommendedLinkTargets(e.Request.Context(), actor, e.RealIP())
	if err != nil {
		return writeLinkTargetError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"items": items,
		"added": added,
	})
}

func (s *Service) handleLinkUpdateTarget(e *core.RequestEvent) error {
	id := strings.TrimSpace(e.Request.PathValue("id"))
	var in linkprobe.TargetSpec
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	actor := ""
	if e.Auth != nil {
		actor = e.Auth.Id
	}
	updated, err := s.UpdateLinkTarget(e.Request.Context(), actor, e.RealIP(), id, in)
	if err != nil {
		return writeLinkTargetError(e, err)
	}
	return e.JSON(http.StatusOK, updated)
}

func (s *Service) handleLinkDeleteTarget(e *core.RequestEvent) error {
	id := strings.TrimSpace(e.Request.PathValue("id"))
	actor := ""
	if e.Auth != nil {
		actor = e.Auth.Id
	}
	if err := s.DeleteLinkTarget(e.Request.Context(), actor, e.RealIP(), id); err != nil {
		return writeLinkTargetError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"deleted": true})
}

func (s *Service) handleLinkRun(e *core.RequestEvent) error {
	var in LinkRunRequest
	if e.Request.Body != nil {
		if err := e.BindBody(&in); err != nil && !errors.Is(err, io.EOF) {
			return e.BadRequestError("invalid request body", nil)
		}
	}
	actor := ""
	if e.Auth != nil {
		actor = e.Auth.Id
	}
	res, err := s.RunLinkProbes(e.Request.Context(), actor, e.RealIP(), in)
	if err != nil {
		return writeLinkTargetError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func writeLinkTargetError(e *core.RequestEvent, err error) error {
	switch {
	case errors.Is(err, ErrLinkTargetNotFound):
		return e.NotFoundError(err.Error(), nil)
	case errors.Is(err, ErrLinkProbeDisabled),
		errors.Is(err, ErrLinkTargetDisabled),
		errors.Is(err, ErrLinkTargetDuplicate):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		})
	case errors.Is(err, linkprobe.ErrInvalidTarget),
		errors.Is(err, linkprobe.ErrBlockedTarget),
		errors.Is(err, linkprobe.ErrSSHPortDisallowed),
		errors.Is(err, ErrLinkICMPUnavailable),
		errors.Is(err, ErrLinkTargetLimit):
		return e.BadRequestError(err.Error(), nil)
	default:
		return e.InternalServerError("link probe operation failed", err)
	}
}

func parseOptionalTimestamp(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, nil
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts.UTC(), nil
	}
	if ts, err := time.Parse(time.RFC3339, s); err == nil {
		return ts.UTC(), nil
	}
	if sec, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.Unix(sec, 0).UTC(), nil
	}
	return time.Time{}, errors.New("expected RFC3339 timestamp or unix seconds")
}
