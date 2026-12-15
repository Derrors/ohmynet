package server

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/proxy"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/hook"
)

// WrapSubHTTPHandler 在 PocketBase 路由与 _logs 请求日志层之外包装 http.Handler：
//   - 任何匹配 /sub 或 /sub/*（经 path.Clean、大小写无关，并同时检查 Path、RawPath 与 RequestURI）的请求均直接拦截处理，
//     完全不进入 PocketBase 路由与 _logs 表（覆盖 200/404/429、/SUB/*、/%73ub/*、/sub%2F*、/sub/<t>/extra、?x=<t> 等全部变体）；
//   - 内置脱敏 panic 恢复：发生 panic 时仅返回 500 并写不含 token/URL/recover 内容的固定日志。
func WrapSubHTTPHandler(next http.Handler, svc *proxy.Service, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !redact.IsSubRequestPath(r) {
			if next != nil {
				next.ServeHTTP(w, r)
			}
			return
		}

		defer func() {
			if rec := recover(); rec != nil {
				// 严禁将 recover() 值、原始 URL 或带路径栈写入日志，避免设备订阅 token 泄露。
				logger.Error("panic recovered in device subscription handler",
					"method", r.Method,
					"path", redact.SubRedactedPath,
				)
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("internal server error\n"))
			}
		}()

		if svc == nil {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found\n"))
			return
		}

		if token, ok := extractCanonicalSubToken(r); ok {
			svc.ServeDeviceSubscription(w, r, token)
			return
		}
		svc.ServeSubInvalidPath(w, r)
	})
}

// subLogsScrubMiddleware 为 PocketBase 路由层纵深防御中间件（位于 activityLogger 内侧）：
//  1. 清理任意 /api/* 请求 Referer 头中可能携带的 /sub/<token>；
//  2. 若测试或调用方绕过 WrapSubHTTPHandler 直接调用 pbRouter，在返回至 activityLogger 前
//     改写 URL.Path/RawPath/RawQuery/RequestURI，确保 token 绝不落入 PocketBase _logs 表。
func subLogsScrubMiddleware() *hook.Handler[*core.RequestEvent] {
	return &hook.Handler[*core.RequestEvent]{
		Id:       "ohmynetSubLogsScrub",
		Priority: apis.DefaultActivityLoggerMiddlewarePriority + 1,
		Func: func(e *core.RequestEvent) error {
			if e.Request != nil {
				redact.ScrubSubRefererHeader(e.Request)
				// 兜底确保返回至 PocketBase activityLogger 记录 _logs 前，任何 URL 查询串中的 ticket/token 均已擦除。
				defer streamguard.ScrubSensitiveQueryParams(e.Request)
			}
			isSub := redact.IsSubRequestPath(e.Request)
			if isSub {
				defer redact.ScrubSubRequestForLogs(e.Request)
			}
			return e.Next()
		},
	}
}

// extractCanonicalSubToken 仅放行严格规范的 `/sub/<single-segment>` 路径：
// 拒绝大小写变体（/SUB/、/Sub/）、百分号编码前缀（/%73ub/、/sub%2F）、尾斜杠（/sub/<t>/）与多余子路径（/sub/<t>/extra）。
func extractCanonicalSubToken(r *http.Request) (string, bool) {
	if r == nil || r.URL == nil {
		return "", false
	}
	if r.URL.RawPath != "" {
		return "", false
	}
	if !strings.HasPrefix(r.URL.Path, "/sub/") {
		return "", false
	}
	token := strings.TrimPrefix(r.URL.Path, "/sub/")
	if token == "" || strings.Contains(token, "/") || strings.Contains(token, "\\") {
		return "", false
	}
	if r.RequestURI != "" {
		rawPath := r.RequestURI
		if qIdx := strings.IndexByte(rawPath, '?'); qIdx >= 0 {
			rawPath = rawPath[:qIdx]
		}
		if !strings.HasPrefix(rawPath, "/sub/") {
			return "", false
		}
		rawTok := strings.TrimPrefix(rawPath, "/sub/")
		lowerRaw := strings.ToLower(rawTok)
		if rawTok == "" || strings.ContainsAny(rawTok, `/\`) ||
			strings.Contains(lowerRaw, "%2f") || strings.Contains(lowerRaw, "%5c") {
			return "", false
		}
	}
	return token, true
}
