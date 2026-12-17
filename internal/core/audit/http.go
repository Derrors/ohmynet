package audit

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/httperr"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/hook"
)

// RegisterRoutes 注册审计日志查询接口；鉴权中间件由调用方注入（通常为 auth.RequireUser()），缺失时立即中止注册。
func (s *Service) RegisterRoutes(se *core.ServeEvent, requireUser *hook.Handler[*core.RequestEvent]) {
	if requireUser == nil {
		panic("audit.Service.RegisterRoutes requires non-nil auth middleware")
	}
	se.Router.GET("/api/audit", s.handleQuery).Bind(requireUser)
}

func (s *Service) handleQuery(e *core.RequestEvent) error {
	q := e.Request.URL.Query()
	filter := QueryFilter{
		Action: strings.TrimSpace(q.Get("action")),
		Actor:  strings.TrimSpace(q.Get("actor")),
	}

	if v := q.Get("page"); v != "" {
		page, err := strconv.Atoi(v)
		if err != nil || page < 1 {
			return e.BadRequestError("invalid page parameter", nil)
		}
		filter.Page = page
	}
	if v := q.Get("perPage"); v != "" {
		perPage, err := strconv.Atoi(v)
		if err != nil || perPage < 1 {
			return e.BadRequestError("invalid perPage parameter", nil)
		}
		filter.PerPage = perPage
	}
	if v := strings.TrimSpace(q.Get("from")); v != "" {
		t, err := parseQueryTime(v)
		if err != nil {
			return e.BadRequestError("invalid from timestamp (expected RFC3339 or YYYY-MM-DD)", nil)
		}
		filter.From = &t
	}
	if v := strings.TrimSpace(q.Get("to")); v != "" {
		t, err := parseQueryTime(v)
		if err != nil {
			return e.BadRequestError("invalid to timestamp (expected RFC3339 or YYYY-MM-DD)", nil)
		}
		// 若只传日期（YYYY-MM-DD），按当天结束时间处理以包含当日全部日志。
		if len(v) == len("2006-01-02") {
			t = t.Add(24*time.Hour - time.Millisecond)
		}
		filter.To = &t
	}

	res, err := s.Query(e.Request.Context(), filter)
	if err != nil {
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, res)
}

func parseQueryTime(v string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", v); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, http.ErrNotSupported
}
