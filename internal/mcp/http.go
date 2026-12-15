package mcp

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/hook"
)

const (
	mcpTokenStoreKey    = "ohmynet.mcp.token"
	maxCallRequestBytes = 64 * 1024
)

// RegisterRoutes 注册 MCP 管理接口（仅管理员会话）与 MCP 工具调用接口（仅专用 MCP token，D2/D13）。
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	adminOnly := auth.RequireRole(auth.RoleAdmin)
	mcpAuth := s.requireMCPToken()

	// 管理员 token 管理接口（现有会话鉴权，D13 不改变现有鉴权模型）。
	se.Router.GET("/api/mcp/tokens", s.handleListTokens).Bind(adminOnly)
	se.Router.POST("/api/mcp/tokens", s.handleCreateToken).Bind(adminOnly)
	se.Router.PATCH("/api/mcp/tokens/{id}", s.handleUpdateToken).Bind(adminOnly)
	se.Router.DELETE("/api/mcp/tokens/{id}", s.handleDeleteToken).Bind(adminOnly)

	// MCP 专用只读工具接口（仅接受 omn_mcp_* token，拒绝管理员/查看者会话 token，D2）。
	// PocketBase v0.43+ 全局默认挂载 pbRejectUnknownToken（e.Auth==nil 且带 Authorization 头即返回 401），
	// 自定义 MCP token 路由需显式解绑该全局中间件，由 requireMCPToken 统一校验并审计。
	se.Router.GET("/api/mcp/v1/tools", s.handleListTools).
		Bind(mcpAuth).
		Unbind(apis.DefaultRejectUnknownTokenMiddlewareId)
	se.Router.POST("/api/mcp/v1/tools/{name}/call", s.handleCallTool).
		Bind(mcpAuth).
		Unbind(apis.DefaultRejectUnknownTokenMiddlewareId)
}

func (s *Service) requireMCPToken() *hook.Handler[*core.RequestEvent] {
	return &hook.Handler[*core.RequestEvent]{
		Id: "ohmynetRequireMCPToken",
		Func: func(e *core.RequestEvent) error {
			// D2：若携带的是普通 PocketBase 会话 JWT（不是 omn_mcp_*），明确拒绝为 401。
			raw := extractBearerToken(e.Request.Header.Get("Authorization"))
			tok, reason, err := s.authenticateMCPToken(raw)
			if err != nil {
				ip := e.RealIP()
				if s.authFailDedupe.ShouldLog(ip, s.now()) {
					audit.RecordOrWarn(e.Request.Context(), s.audit, s.logger, audit.Event{
						Time:   s.now().UTC(),
						Actor:  "mcp:anonymous",
						Action: AuditActionAuthFailure,
						Target: e.Request.URL.Path,
						Result: audit.ResultError,
						IP:     ip,
						Detail: map[string]any{
							"reason": reason,
						},
					})
				}
				return e.JSON(http.StatusUnauthorized, map[string]any{
					"code":    http.StatusUnauthorized,
					"message": "Invalid or missing MCP token.",
				})
			}
			e.Set(mcpTokenStoreKey, tok)
			return e.Next()
		},
	}
}

func extractBearerToken(authHeader string) string {
	h := strings.TrimSpace(authHeader)
	if h == "" {
		return ""
	}
	const prefix = "bearer "
	if len(h) >= len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
		return strings.TrimSpace(h[len(prefix):])
	}
	return ""
}

func tokenFromEvent(e *core.RequestEvent) *authenticatedToken {
	tok, _ := e.Get(mcpTokenStoreKey).(*authenticatedToken)
	return tok
}

func adminActorID(e *core.RequestEvent) string {
	if e != nil && e.Auth != nil {
		return e.Auth.Id
	}
	return "admin"
}

func (s *Service) handleListTokens(e *core.RequestEvent) error {
	items, err := s.ListTokens(e.Request.Context())
	if err != nil {
		return writeMCPError(e, err)
	}
	cats := append([]string(nil), AllCategories...)
	return e.JSON(http.StatusOK, map[string]any{
		"items":      items,
		"categories": cats,
	})
}

func (s *Service) handleCreateToken(e *core.RequestEvent) error {
	var in CreateTokenInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	res, err := s.CreateToken(e.Request.Context(), adminActorID(e), e.RealIP(), in)
	if err != nil {
		return writeMCPError(e, err)
	}
	return e.JSON(http.StatusCreated, res)
}

func (s *Service) handleUpdateToken(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	var in UpdateTokenInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	dto, err := s.UpdateToken(e.Request.Context(), adminActorID(e), e.RealIP(), id, in)
	if err != nil {
		return writeMCPError(e, err)
	}
	return e.JSON(http.StatusOK, dto)
}

func (s *Service) handleDeleteToken(e *core.RequestEvent) error {
	id := e.Request.PathValue("id")
	if err := s.DeleteToken(e.Request.Context(), adminActorID(e), e.RealIP(), id); err != nil {
		return writeMCPError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleListTools(e *core.RequestEvent) error {
	tok := tokenFromEvent(e)
	if tok == nil {
		return e.JSON(http.StatusUnauthorized, map[string]any{
			"code":    http.StatusUnauthorized,
			"message": "Invalid or missing MCP token.",
		})
	}
	if allowed, retryAfter := s.allowTokenRequest(e.Request.Context(), tok, e.RealIP(), "/api/mcp/v1/tools"); !allowed {
		return writeRateLimitError(e, retryAfter)
	}
	return e.JSON(http.StatusOK, ToolsListResponse{
		Tools: s.toolsForToken(tok),
	})
}

func (s *Service) handleCallTool(e *core.RequestEvent) error {
	tok := tokenFromEvent(e)
	if tok == nil {
		return e.JSON(http.StatusUnauthorized, map[string]any{
			"code":    http.StatusUnauthorized,
			"message": "Invalid or missing MCP token.",
		})
	}
	toolName := e.Request.PathValue("name")

	var rawBody []byte
	if e.Request.Body != nil {
		limited := io.LimitReader(e.Request.Body, maxCallRequestBytes+1)
		b, err := io.ReadAll(limited)
		if err != nil {
			return e.BadRequestError("failed to read request body", nil)
		}
		if len(b) > maxCallRequestBytes {
			return e.BadRequestError("request body too large", nil)
		}
		rawBody = b
	}

	outcome, retryAfter, err := s.callToolForToken(e.Request.Context(), tok, e.RealIP(), toolName, json.RawMessage(rawBody))
	if err != nil {
		if errors.Is(err, ErrRateLimited) {
			return writeRateLimitError(e, retryAfter)
		}
		return writeMCPError(e, err)
	}

	e.Response.Header().Set("Content-Type", "application/json; charset=utf-8")
	e.Response.WriteHeader(http.StatusOK)
	_, err = e.Response.Write(outcome.Payload)
	return err
}

func writeRateLimitError(e *core.RequestEvent, retryAfter time.Duration) error {
	secs := int(retryAfter.Seconds())
	if secs < 1 {
		secs = 1
	}
	e.Response.Header().Set("Retry-After", strconv.Itoa(secs))
	return e.JSON(http.StatusTooManyRequests, map[string]any{
		"code":        http.StatusTooManyRequests,
		"message":     "MCP token rate limit exceeded (60 calls/minute).",
		"retry_after": secs,
	})
}

func writeMCPError(e *core.RequestEvent, err error) error {
	switch {
	case errors.Is(err, ErrUnauthorized):
		return e.JSON(http.StatusUnauthorized, map[string]any{
			"code":    http.StatusUnauthorized,
			"message": err.Error(),
		})
	case errors.Is(err, ErrForbidden):
		return e.JSON(http.StatusForbidden, map[string]any{
			"code":    http.StatusForbidden,
			"message": err.Error(),
		})
	case errors.Is(err, ErrNotFound):
		return e.JSON(http.StatusNotFound, map[string]any{
			"code":    http.StatusNotFound,
			"message": err.Error(),
		})
	case errors.Is(err, ErrConflict):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		})
	case errors.Is(err, ErrInvalidInput):
		return e.JSON(http.StatusBadRequest, map[string]any{
			"code":    http.StatusBadRequest,
			"message": err.Error(),
		})
	case errors.Is(err, ErrReaderUnavailable):
		return e.JSON(http.StatusServiceUnavailable, map[string]any{
			"code":    http.StatusServiceUnavailable,
			"message": err.Error(),
		})
	default:
		return e.JSON(http.StatusInternalServerError, map[string]any{
			"code":    http.StatusInternalServerError,
			"message": "internal mcp error",
		})
	}
}
