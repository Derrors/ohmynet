package traffic

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/httperr"
	"github.com/Derrors/ohmynet/internal/traffic/query"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func parseInboundLimitParam(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil {
		return 0, query.ErrInboundInvalidQuery
	}
	return query.ValidateInboundLimit(n)
}

func (s *Service) writeInboundQueryError(e *core.RequestEvent, err error) error {
	if errors.Is(err, query.ErrInboundInvalidQuery) || errors.Is(err, query.ErrInvalidTimeRange) {
		return e.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
	return httperr.WriteInternal(e, s.logger, err)
}

func (s *Service) handleInboundSummary(e *core.RequestEvent) error {
	q := e.Request.URL.Query()
	res, err := s.GetInboundSummary(e.Request.Context(), q.Get("start"), q.Get("end"), q.Get("window"), q.Get("granularity"))
	if err != nil {
		return s.writeInboundQueryError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleInboundTrend(e *core.RequestEvent) error {
	q := e.Request.URL.Query()
	res, err := s.GetInboundTrend(
		e.Request.Context(),
		q.Get("scope"),
		q.Get("id"),
		q.Get("listener"),
		q.Get("start"),
		q.Get("end"),
		q.Get("window"),
		q.Get("granularity"),
	)
	if err != nil {
		return s.writeInboundQueryError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleInboundRoutes(e *core.RequestEvent) error {
	q := e.Request.URL.Query()
	lim, err := parseInboundLimitParam(q.Get("limit"))
	if err != nil {
		return s.writeInboundQueryError(e, err)
	}
	includeUnmatched := true
	if raw := strings.ToLower(strings.TrimSpace(q.Get("include_unmatched"))); raw == "0" || raw == "false" {
		includeUnmatched = false
	}
	res, err := s.GetInboundRoutes(
		e.Request.Context(),
		q.Get("route_id"),
		q.Get("exposure_id"),
		q.Get("listener"),
		q.Get("start"),
		q.Get("end"),
		q.Get("window"),
		q.Get("granularity"),
		includeUnmatched,
		lim,
	)
	if err != nil {
		return s.writeInboundQueryError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleInboundExposures(e *core.RequestEvent) error {
	q := e.Request.URL.Query()
	lim, err := parseInboundLimitParam(q.Get("limit"))
	if err != nil {
		return s.writeInboundQueryError(e, err)
	}
	res, err := s.GetInboundExposures(
		e.Request.Context(),
		q.Get("exposure_id"),
		q.Get("start"),
		q.Get("end"),
		q.Get("window"),
		q.Get("granularity"),
		lim,
	)
	if err != nil {
		return s.writeInboundQueryError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleInboundTunnels(e *core.RequestEvent) error {
	q := e.Request.URL.Query()
	lim, err := parseInboundLimitParam(q.Get("limit"))
	if err != nil {
		return s.writeInboundQueryError(e, err)
	}
	res, err := s.GetInboundTunnels(
		e.Request.Context(),
		q.Get("server_id"),
		q.Get("proxy_name"),
		q.Get("start"),
		q.Get("end"),
		q.Get("window"),
		q.Get("granularity"),
		lim,
	)
	if err != nil {
		return s.writeInboundQueryError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}
