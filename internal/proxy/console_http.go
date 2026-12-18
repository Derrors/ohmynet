package proxy

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/auth"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/hook"
)

func (s *Service) registerConsoleRoutes(se *core.ServeEvent, userAuth, adminOnly *hook.Handler[*core.RequestEvent]) {
	base := "/api/proxy/instances/{id}/console"

	// 策略组与节点（只读）
	se.Router.GET(base+"/proxies", s.handleConsoleGetProxies).Bind(userAuth)
	// Selector 切换（管理员写操作，写审计 + 限速）
	se.Router.PUT(base+"/proxies/{name}", s.handleConsoleSelectProxy).Bind(adminOnly)
	// 单节点测速与整组测速（管理员操作，并发 + 频率上限，仅 debug 日志）
	se.Router.POST(base+"/proxies/{name}/delay", s.handleConsoleDelayProxy).Bind(adminOnly)
	se.Router.POST(base+"/groups/{name}/delay", s.handleConsoleDelayGroup).Bind(adminOnly)

	// proxy-provider（列表只读；刷新与健康检查限管理员，写审计）
	se.Router.GET(base+"/providers", s.handleConsoleGetProviders).Bind(userAuth)
	se.Router.POST(base+"/providers/{name}/refresh", s.handleConsoleRefreshProvider).Bind(adminOnly)
	se.Router.POST(base+"/providers/{name}/healthcheck", s.handleConsoleHealthCheckProvider).Bind(adminOnly)

	// 活动连接（只读复用 Hub 与 HTTP 回退；关闭单个与关闭全部限管理员，写审计）
	se.Router.GET(base+"/connections", s.handleConsoleGetConnections).Bind(userAuth)
	se.Router.DELETE(base+"/connections/{connId}", s.handleConsoleCloseConnection).Bind(adminOnly)
	se.Router.DELETE(base+"/connections", s.handleConsoleCloseAllConnections).Bind(adminOnly)

	// 实时日志（一次性票据 + 同源校验 WebSocket，不接受 ?token=）
	se.Router.POST(base+"/logs/ticket", s.handleConsoleIssueLogTicket).Bind(userAuth)
	se.Router.GET(base+"/logs/ws", s.handleConsoleLogsWS)
}

func (s *Service) handleConsoleGetProxies(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	res, err := s.ConsoleGetProxies(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleConsoleSelectProxy(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	group := e.Request.PathValue("name")
	var body struct {
		Name string `json:"name"`
	}
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	res, err := s.ConsoleSelectProxy(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, group, body.Name)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

type consoleDelayRequest struct {
	URL     string `json:"url"`
	Timeout int    `json:"timeout"`
}

func parseConsoleDelayRequest(e *core.RequestEvent) (consoleDelayRequest, error) {
	var req consoleDelayRequest
	if e.Request.ContentLength > 0 {
		if err := e.BindBody(&req); err != nil {
			return consoleDelayRequest{}, err
		}
	}
	if strings.TrimSpace(req.URL) == "" {
		req.URL = strings.TrimSpace(e.Request.URL.Query().Get("url"))
	}
	if req.Timeout == 0 {
		if raw := strings.TrimSpace(e.Request.URL.Query().Get("timeout")); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil {
				return consoleDelayRequest{}, err
			}
			req.Timeout = v
		}
	}
	return req, nil
}

func (s *Service) handleConsoleDelayProxy(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	name := e.Request.PathValue("name")
	req, err := parseConsoleDelayRequest(e)
	if err != nil {
		return e.BadRequestError("invalid delay request parameters", nil)
	}
	res, err := s.ConsoleDelayProxy(e.Request.Context(), auth.ActorFromEvent(e), id, name, req.URL, req.Timeout)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleConsoleDelayGroup(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	group := e.Request.PathValue("name")
	req, err := parseConsoleDelayRequest(e)
	if err != nil {
		return e.BadRequestError("invalid delay request parameters", nil)
	}
	res, err := s.ConsoleDelayGroup(e.Request.Context(), auth.ActorFromEvent(e), id, group, req.URL, req.Timeout)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleConsoleGetProviders(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	items, err := s.ConsoleGetProviders(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleConsoleRefreshProvider(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	name := e.Request.PathValue("name")
	res, err := s.ConsoleRefreshProvider(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, name)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleConsoleHealthCheckProvider(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	name := e.Request.PathValue("name")
	if err := s.ConsoleHealthCheckProvider(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, name); err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"name": name, "ok": true})
}

func (s *Service) handleConsoleGetConnections(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	snap, err := s.ConsoleGetConnections(e.Request.Context(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, snap)
}

func (s *Service) handleConsoleCloseConnection(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	connID := e.Request.PathValue("connId")
	if err := s.ConsoleCloseConnection(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, connID); err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"id": connID, "closed": true})
}

func (s *Service) handleConsoleCloseAllConnections(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var body struct {
		Confirm bool `json:"confirm"`
	}
	if e.Request.ContentLength > 0 {
		if err := e.BindBody(&body); err != nil {
			return e.BadRequestError("invalid request body", nil)
		}
	}
	prevCount, err := s.ConsoleCloseAllConnections(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), id, body.Confirm)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{
		"closed_all":     true,
		"previous_count": prevCount,
	})
}

func (s *Service) handleConsoleIssueLogTicket(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	if e.Auth == nil {
		return e.UnauthorizedError("authentication required", nil)
	}
	res, err := s.IssueConsoleLogTicket(e.Auth.Id, e.Auth.TokenKey(), id)
	if err != nil {
		return s.writeError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleConsoleLogsWS(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	s.ServeConsoleLogsWS(e.Response, e.Request, id)
	return nil
}
