package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/httperr"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// RegisterRoutes 注册 /api/tunnel/* 全部管理、导出、日志与导入路由：
//   - 只读接口（服务器/代理/访问者列表、能力矩阵、脱敏导出、日志与 SSE 票据）：RequireUser；
//   - 写操作、启停重启、手动解析、包含凭据导出、导入预览与确认：RequireRole(RoleAdmin)。
func (s *Service) RegisterRoutes(se *core.ServeEvent) {
	userAuth := auth.RequireUser()
	adminOnly := auth.RequireRole(auth.RoleAdmin)

	se.Router.GET("/api/tunnel/capabilities", s.handleCapabilities).Bind(userAuth)

	// 服务器管理
	se.Router.GET("/api/tunnel/servers", s.handleListServers).Bind(userAuth)
	se.Router.GET("/api/tunnel/servers/{id}", s.handleGetServer).Bind(userAuth)
	se.Router.POST("/api/tunnel/servers", s.handleCreateServer).Bind(adminOnly)
	se.Router.PUT("/api/tunnel/servers/{id}", s.handleUpdateServer).Bind(adminOnly)
	se.Router.DELETE("/api/tunnel/servers/{id}", s.handleDeleteServer).Bind(adminOnly)

	// 运行控制与解析
	se.Router.POST("/api/tunnel/servers/{id}/start", s.handleStartServer).Bind(adminOnly)
	se.Router.POST("/api/tunnel/servers/{id}/stop", s.handleStopServer).Bind(adminOnly)
	se.Router.POST("/api/tunnel/servers/{id}/restart", s.handleRestartServer).Bind(adminOnly)
	se.Router.POST("/api/tunnel/servers/{id}/resolve", s.handleResolveServer).Bind(adminOnly)

	// 导出（脱敏导出 RequireUser；include_secrets=true 在 handler 内强校验 RoleAdmin 并写审计）
	se.Router.GET("/api/tunnel/servers/{id}/export", s.handleExportServer).Bind(userAuth)

	// 日志尾部快照与 SSE 实时流（通过 30s 一次性 ticket 鉴权，避免 URL 泄露长效 JWT）
	se.Router.GET("/api/tunnel/servers/{id}/logs", s.handleTailLogs).Bind(userAuth)
	se.Router.POST("/api/tunnel/logs/ticket", s.handleIssueLogTicket).Bind(userAuth)
	se.Router.GET("/api/tunnel/servers/{id}/logs/stream", s.handleStreamLogs)

	// 代理 CRUD 与批量启停
	se.Router.GET("/api/tunnel/servers/{id}/proxies", s.handleListProxies).Bind(userAuth)
	se.Router.POST("/api/tunnel/servers/{id}/proxies", s.handleCreateProxy).Bind(adminOnly)
	se.Router.PUT("/api/tunnel/proxies/{id}", s.handleUpdateProxy).Bind(adminOnly)
	se.Router.DELETE("/api/tunnel/proxies/{id}", s.handleDeleteProxy).Bind(adminOnly)
	se.Router.POST("/api/tunnel/proxies/batch", s.handleBatchProxies).Bind(adminOnly)

	// 访问者 CRUD 与批量启停
	se.Router.GET("/api/tunnel/servers/{id}/visitors", s.handleListVisitors).Bind(userAuth)
	se.Router.POST("/api/tunnel/servers/{id}/visitors", s.handleCreateVisitor).Bind(adminOnly)
	se.Router.PUT("/api/tunnel/visitors/{id}", s.handleUpdateVisitor).Bind(adminOnly)
	se.Router.DELETE("/api/tunnel/visitors/{id}", s.handleDeleteVisitor).Bind(adminOnly)
	se.Router.POST("/api/tunnel/visitors/batch", s.handleBatchVisitors).Bind(adminOnly)

	// podux 导入（.toml 或 .zip，<= 1 MiB；在读取请求体前即生效 BodyLimit）
	importBodyLimit := apis.BodyLimit(MaxImportUploadBytes + (64 << 10))
	se.Router.POST("/api/tunnel/import/preview", s.handleImportPreview).Bind(adminOnly, importBodyLimit)
	se.Router.POST("/api/tunnel/import/confirm", s.handleImportConfirm).Bind(adminOnly, importBodyLimit)

	// Reconciler 预览、应用、放弃待发布变更与服务器快照回滚
	se.Router.POST("/api/tunnel/plans/preview", s.handlePreviewPlan).Bind(adminOnly)
	se.Router.POST("/api/tunnel/plans/{id}/apply", s.handleApplyPlan).Bind(adminOnly)
	se.Router.POST("/api/tunnel/pending/discard", s.handleDiscardPending).Bind(adminOnly)
	se.Router.GET("/api/tunnel/servers/{id}/snapshots", s.handleListServerSnapshots).Bind(userAuth)
	se.Router.POST("/api/tunnel/servers/{id}/snapshots/{snapId}/rollback", s.handleRollbackServerSnapshot).Bind(adminOnly)
}

func (s *Service) handleCapabilities(e *core.RequestEvent) error {
	return e.JSON(http.StatusOK, Capabilities())
}

func (s *Service) handleListServers(e *core.RequestEvent) error {
	items, err := s.ListServers(e.Request.Context())
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	totalPending := 0
	for _, it := range items {
		totalPending += it.PendingChangesCount
	}
	return e.JSON(http.StatusOK, map[string]any{
		"items":                 items,
		"pending_changes_count": totalPending,
	})
}

func (s *Service) handleGetServer(e *core.RequestEvent) error {
	item, err := s.GetServer(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleCreateServer(e *core.RequestEvent) error {
	var in ServerInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateServer(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateServer(e *core.RequestEvent) error {
	var in ServerInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateServer(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), in)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteServer(e *core.RequestEvent) error {
	if err := s.DeleteServer(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id")); err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleStartServer(e *core.RequestEvent) error {
	item, err := s.StartServer(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleStopServer(e *core.RequestEvent) error {
	item, err := s.StopServer(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleRestartServer(e *core.RequestEvent) error {
	item, err := s.RestartServer(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleResolveServer(e *core.RequestEvent) error {
	item, err := s.ResolveServer(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleExportServer(e *core.RequestEvent) error {
	includeSecrets := strings.EqualFold(strings.TrimSpace(e.Request.URL.Query().Get("include_secrets")), "true") ||
		strings.TrimSpace(e.Request.URL.Query().Get("include_secrets")) == "1"

	if includeSecrets {
		if !auth.IsAdmin(e) {
			audit.RecordOrWarn(e.Request.Context(), s.audit, s.logger, audit.Event{
				Actor:  auth.ActorFromEvent(e),
				Action: "tunnel.server.export_with_secrets",
				Target: e.Request.PathValue("id"),
				Result: audit.ResultError,
				Detail: map[string]any{"status": http.StatusForbidden, "reason": "admin role required"},
				IP:     e.RealIP(),
			})
			return e.ForbiddenError("exporting with secrets requires admin role", nil)
		}
	}

	out, err := s.ExportServerToml(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), includeSecrets)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, out)
}

func (s *Service) handleTailLogs(e *core.RequestEvent) error {
	serverID := e.Request.PathValue("id")
	minLevel := strings.TrimSpace(e.Request.URL.Query().Get("level"))
	limit := 200
	if raw := strings.TrimSpace(e.Request.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	out, err := s.TailLogs(e.Request.Context(), serverID, minLevel, limit)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, out)
}

func (s *Service) handleIssueLogTicket(e *core.RequestEvent) error {
	if !auth.IsAuthenticatedUser(e) {
		return e.UnauthorizedError("authentication required", nil)
	}
	resp, err := s.IssueLogTicket(e.Auth.Id, e.Auth.TokenKey())
	if err != nil {
		var rlErr *streamguard.TicketRateLimitError
		if errors.As(err, &rlErr) {
			retryAfter := rlErr.RetryAfterSeconds
			if retryAfter <= 0 {
				retryAfter = 60
			}
			e.Response.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			return e.JSON(http.StatusTooManyRequests, map[string]any{
				"code":    http.StatusTooManyRequests,
				"message": err.Error(),
			})
		}
		return httperr.WriteInternal(e, s.logger, err)
	}
	return e.JSON(http.StatusOK, resp)
}

func (s *Service) handleStreamLogs(e *core.RequestEvent) error {
	// 0. 无论成功或拒绝，第一时间从 URL 与 RequestURI 中提取并擦除 ?ticket= / ?token=，避免落入 PocketBase _logs。
	ticket, tkErr := streamguard.ExtractAndScrubQueryTicket(e.Request)

	// 1. 服务端协议同源校验（防跨站或跨协议请求消耗票据）。
	if !s.streamGuard.VerifySameOrigin(e.Request) {
		return e.ForbiddenError("cross-origin stream connection rejected", nil)
	}
	if tkErr != nil {
		return e.UnauthorizedError(tkErr.Error(), nil)
	}

	// 2. 先校验目标 server 存在性，避免非法路径消耗一次性票据。
	serverID := e.Request.PathValue("id")
	if serverID != frpengine.AllServers {
		if _, err := s.findServerRecord(serverID); err != nil {
			return s.writeTunnelError(e, err)
		}
	}

	// 3. 通过 streamguard 校验一次性会话绑定票据或已认证 users 会话，并原子预占单用户并发连接槽位。
	var (
		resv *streamguard.Reservation
		err  error
	)
	if auth.IsAuthenticatedUser(e) {
		resv, err = s.streamGuard.AcquireSession(e.Auth.Id, e.Auth.TokenKey())
	} else {
		resv, err = s.streamGuard.AcquireTicket(ticket, "")
	}
	if err != nil {
		switch {
		case errors.Is(err, streamguard.ErrTooManyConns):
			return e.JSON(http.StatusTooManyRequests, map[string]any{
				"code":    http.StatusTooManyRequests,
				"message": "too many concurrent log streams for user",
			})
		case errors.Is(err, streamguard.ErrClosed):
			return e.JSON(http.StatusServiceUnavailable, map[string]any{
				"code":    http.StatusServiceUnavailable,
				"message": "server shutting down",
			})
		case errors.Is(err, streamguard.ErrUserLookupFailed):
			return httperr.Write5xx(e, s.logger, http.StatusInternalServerError, httperr.CodeInternalError, "session verification unavailable", err, nil)
		default:
			return e.UnauthorizedError("valid log stream ticket or authentication required", nil)
		}
	}
	defer resv.Release()

	minLevel := strings.TrimSpace(e.Request.URL.Query().Get("level"))

	w := e.Response
	flusher, ok := w.(http.Flusher)
	if !ok {
		return httperr.Write5xx(e, s.logger, http.StatusInternalServerError, httperr.CodeInternalError, "streaming unsupported", nil, nil)
	}

	// 清除 HTTP 服务级整体 WriteTimeout（如 PocketBase 的 5 分钟写超时），
	// 并为每次 SSE 写入与心跳刷出施加短的单次写截止时间，防止慢/失联对端无限期占用连接槽。
	sseW := streamguard.NewDeadlineSSEWriter(w, flusher, s.sseWriteTimeoutValue())
	defer sseW.Close()

	streamCtx, streamCancel := context.WithCancel(e.Request.Context())
	handle, err := resv.Activate(func(streamguard.CloseReason) {
		streamCancel()
		sseW.Interrupt()
	})
	if err != nil {
		streamCancel()
		switch {
		case errors.Is(err, streamguard.ErrTooManyConns):
			return e.JSON(http.StatusTooManyRequests, map[string]any{
				"code":    http.StatusTooManyRequests,
				"message": "too many concurrent log streams for user",
			})
		case errors.Is(err, streamguard.ErrClosed):
			return e.JSON(http.StatusServiceUnavailable, map[string]any{
				"code":    http.StatusServiceUnavailable,
				"message": "server shutting down",
			})
		case errors.Is(err, streamguard.ErrUserLookupFailed):
			return httperr.Write5xx(e, s.logger, http.StatusInternalServerError, httperr.CodeInternalError, "session verification unavailable", err, nil)
		default:
			return e.UnauthorizedError("stream session revoked", nil)
		}
	}
	defer func() {
		streamCancel()
		handle.Release()
	}()

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if err := streamguard.FlushSSE(sseW, sseW); err != nil {
		return nil
	}

	err = s.engine.StreamLog(
		serverID,
		minLevel,
		s.serverNameMap(),
		streamCtx,
		sseW,
		sseW,
	)
	if err != nil {
		if errors.Is(err, frpengine.ErrLogNotFound) {
			_, _ = io.WriteString(sseW, "event: replay-end\ndata: {}\n\n")
			_ = streamguard.FlushSSE(sseW, sseW)
			return nil
		}
		if !errors.Is(err, streamCtx.Err()) {
			s.logger.Debug("tunnel SSE log stream ended", "server_id", serverID, "error", err)
		}
	}
	return nil
}

func (s *Service) handleListProxies(e *core.RequestEvent) error {
	items, err := s.ListProxies(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateProxy(e *core.RequestEvent) error {
	var in ProxyInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateProxy(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), in)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateProxy(e *core.RequestEvent) error {
	var in ProxyInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateProxy(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), in)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteProxy(e *core.RequestEvent) error {
	if err := s.DeleteProxy(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id")); err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleBatchProxies(e *core.RequestEvent) error {
	var in BatchEnableInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	res, err := s.BatchSetProxiesEnabled(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleListVisitors(e *core.RequestEvent) error {
	items, err := s.ListVisitors(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateVisitor(e *core.RequestEvent) error {
	var in VisitorInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.CreateVisitor(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), in)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusCreated, item)
}

func (s *Service) handleUpdateVisitor(e *core.RequestEvent) error {
	var in VisitorInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	item, err := s.UpdateVisitor(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id"), in)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, item)
}

func (s *Service) handleDeleteVisitor(e *core.RequestEvent) error {
	if err := s.DeleteVisitor(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), e.Request.PathValue("id")); err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

func (s *Service) handleBatchVisitors(e *core.RequestEvent) error {
	var in BatchEnableInput
	if err := e.BindBody(&in); err != nil {
		return e.BadRequestError("invalid request body", nil)
	}
	res, err := s.BatchSetVisitorsEnabled(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), in)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleImportPreview(e *core.RequestEvent) error {
	raw, filename, _, err := readImportRequest(e)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	preview, err := s.PreviewPoduxImport(e.Request.Context(), raw, filename)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, preview)
}

func (s *Service) handleImportConfirm(e *core.RequestEvent) error {
	raw, filename, opts, err := readImportRequest(e)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	res, err := s.ConfirmPoduxImport(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), raw, filename, opts)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

// parseTunnelScopeRequest 严格解析 preview/discard 请求的 server_id 范围：
// 仅空请求体或 `{}` 表示全局作用域；禁止未知 query 参数、重复或显式空串 `?server_id=`、
// `{"server_id": null}`、`{"server_id": ""}`、非对象 JSON、未知字段与尾随数据，
// 且若 query 与 body 同时指定 server_id 但不一致则返回 400。
func parseTunnelScopeRequest(e *core.RequestEvent) (string, error) {
	query := e.Request.URL.Query()
	for k := range query {
		if k != "server_id" {
			return "", fmt.Errorf("%w: unknown query parameter %q", ErrInvalidInput, k)
		}
	}
	queryID := ""
	if qVals, present := query["server_id"]; present {
		if len(qVals) > 1 {
			return "", fmt.Errorf("%w: duplicate server_id query parameter", ErrInvalidInput)
		}
		queryID = strings.TrimSpace(qVals[0])
		if queryID == "" {
			return "", fmt.Errorf("%w: server_id query parameter must not be empty", ErrInvalidInput)
		}
	}
	var bodyID string
	if e.Request.Body != nil {
		const maxScopeBodyBytes = 64 * 1024
		raw, err := io.ReadAll(io.LimitReader(e.Request.Body, maxScopeBodyBytes+1))
		if err != nil {
			return "", fmt.Errorf("%w: failed to read request body", ErrInvalidInput)
		}
		if len(raw) > maxScopeBodyBytes {
			return "", fmt.Errorf("%w: request body too large", ErrInvalidInput)
		}
		if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 {
			if trimmed[0] != '{' {
				return "", fmt.Errorf("%w: JSON request body must be an object", ErrInvalidInput)
			}
			var obj map[string]json.RawMessage
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			if err := dec.Decode(&obj); err != nil || obj == nil {
				return "", fmt.Errorf("%w: invalid JSON request body", ErrInvalidInput)
			}
			if err := dec.Decode(&struct{}{}); err != io.EOF {
				return "", fmt.Errorf("%w: invalid trailing data in request body", ErrInvalidInput)
			}
			for k := range obj {
				if k != "server_id" {
					return "", fmt.Errorf("%w: unknown field %q in request body", ErrInvalidInput, k)
				}
			}
			if rawServerID, present := obj["server_id"]; present {
				rawVal := bytes.TrimSpace(rawServerID)
				if len(rawVal) == 0 || bytes.Equal(rawVal, []byte("null")) {
					return "", fmt.Errorf("%w: server_id must be a non-empty string", ErrInvalidInput)
				}
				var parsed string
				if err := json.Unmarshal(rawVal, &parsed); err != nil {
					return "", fmt.Errorf("%w: server_id must be a string", ErrInvalidInput)
				}
				bodyID = strings.TrimSpace(parsed)
				if bodyID == "" {
					return "", fmt.Errorf("%w: server_id must not be empty", ErrInvalidInput)
				}
			}
		}
	}
	if queryID != "" && bodyID != "" && queryID != bodyID {
		return "", fmt.Errorf("%w: conflicting server_id between query parameter and request body", ErrInvalidInput)
	}
	if bodyID != "" {
		return bodyID, nil
	}
	return queryID, nil
}

func (s *Service) handlePreviewPlan(e *core.RequestEvent) error {
	serverID, err := parseTunnelScopeRequest(e)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	preview, err := s.PreviewPendingChanges(e.Request.Context(), auth.ActorFromEvent(e), serverID)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, preview)
}

func (s *Service) handleApplyPlan(e *core.RequestEvent) error {
	planID := strings.TrimSpace(e.Request.PathValue("id"))
	resp, err := s.ApplyPendingPlan(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), planID)
	if err != nil {
		if resp != nil && resp.Result != nil {
			// Plan 执行阶段失败（含部分回滚与人工介入项）：按统一契约返回脱敏后的结构化执行结果，避免丢弃 rollback_error 与 manual_actions。
			return httperr.Write5xx(e, s.logger, http.StatusInternalServerError, "tunnel_apply_failed", "apply frp configuration changes failed", err, map[string]any{
				"plan_id":         resp.PlanID,
				"success":         false,
				"servers_applied": resp.ServersApplied,
				"snapshot_ids":    resp.SnapshotIDs,
				"result":          resp.Result,
				"manual_actions":  resp.Result.ManualActions,
			})
		}
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, resp)
}

func (s *Service) handleDiscardPending(e *core.RequestEvent) error {
	serverID, err := parseTunnelScopeRequest(e)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	res, err := s.DiscardPendingChanges(e.Request.Context(), auth.ActorFromEvent(e), e.RealIP(), serverID)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

func (s *Service) handleListServerSnapshots(e *core.RequestEvent) error {
	items, err := s.ListServerSnapshots(e.Request.Context(), e.Request.PathValue("id"))
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleRollbackServerSnapshot(e *core.RequestEvent) error {
	res, err := s.RollbackServerFromSnapshot(
		e.Request.Context(),
		auth.ActorFromEvent(e),
		e.RealIP(),
		e.Request.PathValue("id"),
		e.Request.PathValue("snapId"),
	)
	if err != nil {
		return s.writeTunnelError(e, err)
	}
	return e.JSON(http.StatusOK, res)
}

type jsonImportPayload struct {
	TomlContent        string             `json:"toml_content"`
	Filename           string             `json:"filename"`
	ConflictMode       ImportConflictMode `json:"conflict_mode"`
	ServerNameOverride string             `json:"server_name_override"`
	AutoStart          bool               `json:"auto_start"`
}

func readImportRequest(e *core.RequestEvent) ([]byte, string, ImportConfirmOptions, error) {
	const maxRequestBodyBytes = MaxImportUploadBytes + (64 << 10)
	ct := strings.ToLower(e.Request.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := e.Request.ParseMultipartForm(maxRequestBodyBytes); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "too large") {
				return nil, "", ImportConfirmOptions{}, ErrPayloadTooLarge
			}
			return nil, "", ImportConfirmOptions{}, fmt.Errorf("%w: failed to parse multipart form (max 1 MiB)", ErrInvalidInput)
		}
		file, header, err := e.Request.FormFile("file")
		if err != nil {
			return nil, "", ImportConfirmOptions{}, fmt.Errorf("%w: file field is required", ErrInvalidInput)
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, MaxImportUploadBytes+1))
		if err != nil {
			return nil, "", ImportConfirmOptions{}, fmt.Errorf("%w: read uploaded file failed", ErrInvalidInput)
		}
		if len(data) > MaxImportUploadBytes {
			return nil, "", ImportConfirmOptions{}, ErrPayloadTooLarge
		}
		opts := ImportConfirmOptions{
			ConflictMode:       ImportConflictMode(strings.TrimSpace(e.Request.FormValue("conflict_mode"))),
			ServerNameOverride: strings.TrimSpace(e.Request.FormValue("server_name_override")),
			AutoStart:          strings.EqualFold(strings.TrimSpace(e.Request.FormValue("auto_start")), "true"),
		}
		filename := ""
		if header != nil {
			filename = header.Filename
		}
		return data, filename, opts, nil
	}

	// JSON 载荷（适用于直接粘贴 frpc.toml 文本；M3：使用与 BodyLimit 一致的上限，超限明确报体积超限而非 invalid JSON）
	body, err := io.ReadAll(io.LimitReader(e.Request.Body, maxRequestBodyBytes+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) || strings.Contains(strings.ToLower(err.Error()), "too large") {
			return nil, "", ImportConfirmOptions{}, ErrPayloadTooLarge
		}
		return nil, "", ImportConfirmOptions{}, fmt.Errorf("%w: read request body failed", ErrInvalidInput)
	}
	if len(body) > maxRequestBodyBytes {
		return nil, "", ImportConfirmOptions{}, ErrPayloadTooLarge
	}
	var payload jsonImportPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, "", ImportConfirmOptions{}, fmt.Errorf("%w: invalid JSON body", ErrInvalidInput)
	}
	raw := []byte(payload.TomlContent)
	if len(raw) > MaxImportUploadBytes {
		return nil, "", ImportConfirmOptions{}, ErrPayloadTooLarge
	}
	opts := ImportConfirmOptions{
		ConflictMode:       payload.ConflictMode,
		ServerNameOverride: payload.ServerNameOverride,
		AutoStart:          payload.AutoStart,
	}
	return raw, payload.Filename, opts, nil
}

func (s *Service) writeTunnelError(e *core.RequestEvent, err error) error {
	var ve *ValidationError
	if errors.As(err, &ve) {
		if ve.Code == CodePortConflict || ve.Code == CodeDomainConflict || ve.Code == CodeBindConflict {
			return e.JSON(http.StatusConflict, map[string]any{
				"code":    http.StatusConflict,
				"message": ve.Message,
				"field":   ve.Field,
				"reason":  ve.Code,
				"params":  ve.Params,
			})
		}
		return e.JSON(http.StatusBadRequest, map[string]any{
			"code":    http.StatusBadRequest,
			"message": ve.Message,
			"field":   ve.Field,
			"reason":  ve.Code,
			"params":  ve.Params,
		})
	}

	var ownerConflict *OwnerConflictError
	if errors.As(err, &ownerConflict) {
		payload := map[string]any{
			"code":           http.StatusConflict,
			"reason":         "owner_conflict",
			"message":        ownerConflict.Detail,
			"conflict_id":    ownerConflict.ConflictID,
			"conflict_owner": ownerConflict.ConflictOwner,
			"resource":       ownerConflict.Resource,
		}
		if ownerConflict.ConflictName != "" {
			payload["conflict_name"] = ownerConflict.ConflictName
		}
		if ownerConflict.ConflictField != "" {
			payload["conflict_field"] = ownerConflict.ConflictField
		}
		return e.JSON(http.StatusConflict, payload)
	}

	switch {
	case errors.Is(err, ErrNotFound):
		return e.NotFoundError(err.Error(), nil)
	case errors.Is(err, planstore.ErrActorMismatch):
		return e.ForbiddenError(err.Error(), nil)
	case errors.Is(err, ErrPlanDrifted):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"reason":  CodePlanDrifted,
			"message": err.Error(),
		})
	case errors.Is(err, ErrPlanExpired):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"reason":  CodePlanExpired,
			"message": err.Error(),
		})
	case errors.Is(err, ErrPayloadTooLarge):
		return e.JSON(http.StatusRequestEntityTooLarge, map[string]any{
			"code":    http.StatusRequestEntityTooLarge,
			"message": err.Error(),
		})
	case errors.Is(err, ErrOwnedByReadOnly):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		})
	case errors.Is(err, ErrConflict),
		errors.Is(err, ErrServerUnavailable):
		return e.JSON(http.StatusConflict, map[string]any{
			"code":    http.StatusConflict,
			"message": err.Error(),
		})
	case errors.Is(err, ErrPlaintextSecret),
		errors.Is(err, ErrInvalidInput),
		errors.Is(err, ErrUnsupportedAtRuntime),
		errors.Is(err, ErrFakeIPRejected),
		errors.Is(err, secret.ErrScopeMismatch),
		errors.Is(err, frpengine.ErrInvalidConfig),
		errors.Is(err, frpengine.ErrFakeIPRejected),
		errors.Is(err, frpengine.ErrProxyURLForbidden),
		errors.Is(err, frpengine.ErrTLSCAUnverified),
		errors.Is(err, frpengine.ErrUnsupportedProtocol),
		errors.Is(err, frpengine.ErrUnsupportedAuthMethod),
		errors.Is(err, frpengine.ErrUnsupportedProxyType),
		errors.Is(err, frpengine.ErrUnsupportedPlugin),
		errors.Is(err, frpengine.ErrLocalHostNotLiteral):
		return e.BadRequestError(err.Error(), nil)
	default:
		return httperr.WriteInternal(e, s.logger, err)
	}
}
