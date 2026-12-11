package server

import (
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/Derrors/ohmynet/internal/proxy"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/hook"
)

const (
	subRedactedPath    = "/sub/[redacted]"
	subRedactedReferer = "[redacted-sub-referer]"
)

// WrapSubHTTPHandler 在 PocketBase 路由与 _logs 请求日志层之外包装 http.Handler（M4b §3.4 / A4）：
//   - 任何匹配 /sub 或 /sub/*（经 path.Clean、大小写无关，并同时检查 Path、RawPath 与 RequestURI）的请求均直接拦截处理，
//     完全不进入 PocketBase 路由与 _logs 表（覆盖 200/404/429、/SUB/*、/%73ub/*、/sub%2F*、/sub/<t>/extra、?x=<t> 等全部变体）；
//   - 内置脱敏 panic 恢复：发生 panic 时仅返回 500 并写不含 token/URL/recover 内容的固定日志。
func WrapSubHTTPHandler(next http.Handler, svc *proxy.Service, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isSubRequestPath(r) {
			if next != nil {
				next.ServeHTTP(w, r)
			}
			return
		}

		defer func() {
			if rec := recover(); rec != nil {
				// A4：严禁将 recover() 值、原始 URL 或带路径栈写入日志，避免设备订阅 token 泄露。
				logger.Error("panic recovered in device subscription handler",
					"method", r.Method,
					"path", subRedactedPath,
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
				scrubSubRefererHeader(e.Request)
			}
			isSub := isSubRequestPath(e.Request)
			if isSub {
				defer scrubSubRequestForLogs(e.Request)
			}
			return e.Next()
		},
	}
}

func isSubRequestPath(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	candidates := make([]string, 0, 4)
	if r.URL.Path != "" {
		candidates = append(candidates, r.URL.Path)
	}
	if r.URL.RawPath != "" {
		candidates = append(candidates, r.URL.RawPath)
	}
	if r.RequestURI != "" {
		rawTarget := r.RequestURI
		if qIdx := strings.IndexAny(rawTarget, "?#"); qIdx >= 0 {
			rawTarget = rawTarget[:qIdx]
		}
		if rawTarget != "" {
			candidates = append(candidates, rawTarget)
			if pathPart := extractPathFromPossibleAbsoluteTarget(rawTarget); pathPart != "" && pathPart != rawTarget {
				candidates = append(candidates, pathPart)
			}
		}
	}

	for _, cand := range candidates {
		if matchesSubPrefixIterative(cand) {
			return true
		}
	}
	return false
}

// matchesSubPrefixIterative 迭代百分号解码（最多 8 轮，直到不再变化）并检查是否为 /sub 或 /sub/*（S6）。
// 同时处理多级编码（如 /%252573ub/<t>）与矩阵路径参数（如 /sub;x/<t>）。
func matchesSubPrefixIterative(raw string) bool {
	cur := raw
	for i := 0; i < 8; i++ {
		if matchesSubPrefix(cur) {
			return true
		}
		next := lenientPercentDecodeOnce(cur)
		if next == cur {
			break
		}
		cur = next
	}
	return matchesSubPrefix(cur)
}

func matchesSubPrefix(p string) bool {
	if p == "" {
		return false
	}
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	if pathPart := extractPathFromPossibleAbsoluteTarget(p); pathPart != "" {
		p = pathPart
	}
	normalized := strings.ReplaceAll(p, "\\", "/")
	if !strings.HasPrefix(normalized, "/") {
		normalized = "/" + normalized
	}
	// S6：剥离每个路径段中的矩阵参数（如 /sub;x/<t> -> /sub/<t>），再做 path.Clean 与大小写无关比较。
	segs := strings.Split(normalized, "/")
	for i, seg := range segs {
		if semi := strings.IndexByte(seg, ';'); semi >= 0 {
			segs[i] = seg[:semi]
		}
	}
	cleaned := strings.ToLower(path.Clean(strings.Join(segs, "/")))
	return cleaned == "/sub" || strings.HasPrefix(cleaned, "/sub/")
}

func extractPathFromPossibleAbsoluteTarget(target string) string {
	if idx := strings.Index(target, "://"); idx > 0 {
		rest := target[idx+3:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			return rest[slash:]
		}
		return "/"
	}
	return ""
}

func lenientPercentDecodeOnce(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := hexNibble(s[i+1])
			lo, ok2 := hexNibble(s[i+2])
			if ok1 && ok2 {
				b.WriteByte((hi << 4) | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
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

func scrubSubRefererHeader(r *http.Request) {
	ref := r.Header.Get("Referer")
	if ref == "" {
		return
	}
	if matchesSubPrefixIterative(ref) {
		r.Header.Set("Referer", subRedactedReferer)
		return
	}
	if u, err := url.Parse(ref); err == nil {
		if matchesSubPrefixIterative(u.Path) || matchesSubPrefixIterative(u.RawPath) {
			r.Header.Set("Referer", subRedactedReferer)
			return
		}
	}
	lower := strings.ToLower(ref)
	if strings.Contains(lower, "/sub/") || strings.Contains(lower, "%73ub") || strings.Contains(lower, "sub%2f") {
		r.Header.Set("Referer", subRedactedReferer)
	}
}

func scrubSubRequestForLogs(r *http.Request) {
	if r == nil {
		return
	}
	if r.URL != nil {
		r.URL.Path = subRedactedPath
		r.URL.RawPath = ""
		r.URL.RawQuery = ""
		r.URL.Fragment = ""
	}
	r.RequestURI = subRedactedPath
	scrubSubRefererHeader(r)
}
