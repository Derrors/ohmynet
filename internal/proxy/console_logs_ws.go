package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/httperr"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/coder/websocket"
)

// -----------------------------------------------------------------------------
// 实时日志 WebSocket（票据、同源、吊销、连接槽与保活统一委托 internal/core/streamguard）
// -----------------------------------------------------------------------------

// SetConsoleIngressToken 设置本机 ingress 转发协议校验令牌。
func (s *Service) SetConsoleIngressToken(token string) {
	if s.console != nil && s.console.logGuard != nil {
		s.console.logGuard.SetIngressToken(token)
	}
}

// IssueConsoleLogTicket 为已登录用户签发 30 秒有效、绑定用户与实例的一次性实时日志 WS 票据。
func (s *Service) IssueConsoleLogTicket(userID, tokenKey, instanceID string) (ConsoleLogTicketResponse, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return ConsoleLogTicketResponse{}, fmt.Errorf("%w: user ID is required", ErrInvalidInput)
	}
	inst, err := s.requireConsoleInstance(context.Background(), instanceID)
	if err != nil {
		return ConsoleLogTicketResponse{}, err
	}

	res, err := s.console.logGuard.IssueTicket(userID, tokenKey, inst.ID)
	if err != nil {
		var rlErr *streamguard.TicketRateLimitError
		if errors.As(err, &rlErr) {
			return ConsoleLogTicketResponse{}, &RateLimitError{
				RetryAfterSeconds: rlErr.RetryAfterSeconds,
				Message:           "too many console log ticket requests, please retry later",
			}
		}
		return ConsoleLogTicketResponse{}, err
	}
	return res, nil
}

// RevokeConsoleUser 断开指定用户的全部控制台日志 WS 连接并作废待用票据（如删号时调用）。
func (s *Service) RevokeConsoleUser(userID string) int {
	if s.console == nil || s.console.logGuard == nil {
		return 0
	}
	return s.console.logGuard.RevokeUser(userID)
}

// RevokeConsoleUserIfTokenKeyChanged 在用户登出或改密导致 tokenKey 变更时断开旧控制台日志 WS 并作废旧票据。
func (s *Service) RevokeConsoleUserIfTokenKeyChanged(userID, currentTokenKey string) int {
	if s.console == nil || s.console.logGuard == nil {
		return 0
	}
	return s.console.logGuard.RevokeUserIfTokenKeyChanged(userID, currentTokenKey)
}

func (s *Service) closeConsoleLogsWS() {
	if s.console == nil || s.console.logGuard == nil {
		return
	}
	s.console.logGuard.Close()
}

// ServeConsoleLogsWS 处理 GET /api/proxy/instances/{id}/console/logs/ws 实时日志 WebSocket 握手与推送。
func (s *Service) ServeConsoleLogsWS(w http.ResponseWriter, r *http.Request, instanceID string) {
	instID, level, matchedProto, resv, ok := s.prepareConsoleLogsWSUpgrade(w, r, instanceID)
	if !ok {
		return
	}
	defer resv.Release()

	acceptOpts := &websocket.AcceptOptions{
		// 同源与协议一致性已由上方 streamguard.VerifySameOrigin 严格校验；跳过 coder/websocket
		// 的二次字符串比对，避免默认端口（:80/:443）等合法同源请求被误拒。
		InsecureSkipVerify: true,
	}
	if matchedProto != "" {
		acceptOpts.Subprotocols = []string{matchedProto}
	}
	conn, rawConn, err := streamguard.AcceptWS(w, r, acceptOpts)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("console log websocket accept failed", "error", err)
		}
		return
	}
	conn.SetReadLimit(consoleLogWSReadLimitBytes)

	resv.RunAfterAcceptHook()

	connCtx, cancel := context.WithCancel(context.Background())
	handle, ok := s.activateConsoleLogsWS(resv, conn, rawConn, cancel)
	if !ok {
		return
	}

	defer func() {
		cancel()
		_ = conn.CloseNow()
		handle.Release()
	}()

	backlog, sub, err := s.runtimeConsole.SubscribeLogs(instID, level)
	if err != nil {
		_ = conn.Close(websocket.StatusInternalError, "failed to subscribe logs")
		return
	}
	defer sub.Unsubscribe()

	s.pumpConsoleLogsWS(connCtx, cancel, conn, instID, level, backlog, sub)
}

// prepareConsoleLogsWSUpgrade 在 WS 升级前依次执行子协议票据提取、同源校验、日志级别验证、实例检查与一次性票据预占。
func (s *Service) prepareConsoleLogsWSUpgrade(
	w http.ResponseWriter,
	r *http.Request,
	instanceID string,
) (instID, level, matchedProto string, resv *streamguard.Reservation, ok bool) {
	// 0. 严格仅从 Sec-WebSocket-Protocol 子协议提取票据，并第一时间剥离 URL 中非法出现的 ?ticket= / ?token=。
	ticket, matchedProto, tkErr := streamguard.ExtractWSSubprotocolTicket(r)
	if errors.Is(tkErr, streamguard.ErrForbiddenQueryToken) || errors.Is(tkErr, streamguard.ErrForbiddenQueryTicket) {
		http.Error(w, tkErr.Error(), http.StatusUnauthorized)
		return "", "", "", nil, false
	}

	// 1. 强制服务端协议同源校验（防 CSWSH，拒绝时不消耗票据）。
	if !s.console.logGuard.VerifySameOrigin(r) {
		if s.logger != nil {
			s.logger.Warn("console log websocket rejected by same-origin check",
				"reason", s.console.logGuard.SameOriginMismatchReason(r),
			)
		}
		http.Error(w, "cross-origin WebSocket connection rejected", http.StatusForbidden)
		return "", "", "", nil, false
	}

	// 2. 校验日志级别（参数非法时不消耗票据）。
	level, err := validateConsoleLogLevel(r.URL.Query().Get("level"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return "", "", "", nil, false
	}

	// 3. 核验一次性票据并原子预占单用户连接槽位。
	if tkErr != nil {
		http.Error(w, tkErr.Error(), http.StatusUnauthorized)
		return "", "", "", nil, false
	}
	inst, err := s.requireConsoleInstance(r.Context(), instanceID)
	if err != nil {
		switch s.statusForError(err) {
		case http.StatusNotFound:
			http.Error(w, err.Error(), http.StatusNotFound)
		case http.StatusBadRequest:
			http.Error(w, err.Error(), http.StatusBadRequest)
		case http.StatusConflict:
			http.Error(w, err.Error(), http.StatusConflict)
		case http.StatusServiceUnavailable:
			httperr.WriteStd5xx(w, r, s.logger, http.StatusServiceUnavailable, "service temporarily unavailable", err)
		default:
			httperr.WriteStd5xx(w, r, s.logger, http.StatusInternalServerError, "internal server error", err)
		}
		return "", "", "", nil, false
	}

	resv, err = s.console.logGuard.AcquireTicket(ticket, inst.ID)
	if err != nil {
		switch {
		case errors.Is(err, streamguard.ErrTooManyConns):
			http.Error(w, "too many concurrent console log WebSocket connections for user", http.StatusTooManyRequests)
		case errors.Is(err, streamguard.ErrClosed):
			http.Error(w, "server shutting down", http.StatusServiceUnavailable)
		case errors.Is(err, streamguard.ErrUserLookupFailed):
			httperr.WriteStd5xx(w, r, s.logger, http.StatusInternalServerError, "session verification unavailable", err)
		default:
			http.Error(w, err.Error(), http.StatusUnauthorized)
		}
		return "", "", "", nil, false
	}
	return inst.ID, level, matchedProto, resv, true
}

func (s *Service) activateConsoleLogsWS(
	resv *streamguard.Reservation,
	conn *websocket.Conn,
	rawConn net.Conn,
	cancel context.CancelFunc,
) (*streamguard.ConnHandle, bool) {
	handle, err := resv.Activate(func(reason streamguard.CloseReason) {
		if reason == streamguard.CloseReasonRevoked {
			streamguard.CloseWSBounded(conn, rawConn, streamguard.CloseCodeSessionRevoked, "Session revoked", streamguard.DefaultWSCloseTimeout)
		} else {
			streamguard.CloseWSBounded(conn, rawConn, websocket.StatusGoingAway, "server shutting down", streamguard.DefaultWSCloseTimeout)
		}
		cancel()
	})
	if err != nil {
		cancel()
		switch {
		case errors.Is(err, streamguard.ErrSessionRevoked):
			streamguard.CloseWSBounded(conn, rawConn, streamguard.CloseCodeSessionRevoked, "Session revoked", streamguard.DefaultWSCloseTimeout)
		case errors.Is(err, streamguard.ErrUserLookupFailed):
			s.logger.Warn("console log websocket user verification failed during activation", "error", err)
			streamguard.CloseWSBounded(conn, rawConn, websocket.StatusInternalError, "session verification unavailable", streamguard.DefaultWSCloseTimeout)
		case errors.Is(err, streamguard.ErrTooManyConns):
			streamguard.CloseWSBounded(conn, rawConn, websocket.StatusPolicyViolation, "too many concurrent connections", streamguard.DefaultWSCloseTimeout)
		default:
			streamguard.CloseWSBounded(conn, rawConn, websocket.StatusGoingAway, "server shutting down", streamguard.DefaultWSCloseTimeout)
		}
		return nil, false
	}
	return handle, true
}

func (s *Service) pumpConsoleLogsWS(
	connCtx context.Context,
	cancel context.CancelFunc,
	conn *websocket.Conn,
	instID, level string,
	backlog []ConsoleLogEntry,
	sub ConsoleLogSubscription,
) {
	// 发送内存环形缓冲快照（不含任何明文 URL 凭据）。
	if backlog == nil {
		backlog = []ConsoleLogEntry{}
	}
	if err := writeConsoleWSJSON(connCtx, conn, map[string]any{
		"type":        "snapshot",
		"instance_id": instID,
		"level":       level,
		"entries":     backlog,
	}); err != nil {
		return
	}

	// 启动读取协程以及时感知浏览器关闭帧、Pong 帧或断开事件。
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			if _, _, rErr := conn.Read(connCtx); rErr != nil {
				cancel()
				return
			}
		}
	}()

	// 服务端定期发送 Ping，Pong 超时即断开半开连接并释放连接槽与上游日志订阅。
	pingInt, pongTimeout := s.console.logGuard.WSKeepalive()
	stopKeepalive := streamguard.StartWSKeepalive(connCtx, conn, func() {
		cancel()
		_ = conn.CloseNow()
	}, pingInt, pongTimeout)
	defer stopKeepalive()

	for {
		select {
		case <-connCtx.Done():
			stopKeepalive()
			<-readDone
			return
		case entry, ok := <-sub.C():
			if !ok {
				_ = conn.Close(websocket.StatusNormalClosure, "log stream closed")
				cancel()
				stopKeepalive()
				<-readDone
				return
			}
			if err := writeConsoleWSJSON(connCtx, conn, map[string]any{
				"type":  "log",
				"entry": entry,
			}); err != nil {
				cancel()
				stopKeepalive()
				<-readDone
				return
			}
		}
	}
}

func writeConsoleWSJSON(ctx context.Context, conn *websocket.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, consoleLogWSWriteTimeout)
	defer cancel()
	return conn.Write(wctx, websocket.MessageText, b)
}
