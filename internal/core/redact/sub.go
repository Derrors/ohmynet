package redact

import (
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"
)

const (
	// SubRedactedPath 为设备订阅路径 /sub/* 写入日志时使用的统一脱敏占位符。
	SubRedactedPath = "/sub/[redacted]"
	// SubRedactedReferer 为包含 /sub/* 订阅路径的 Referer 头脱敏占位符。
	SubRedactedReferer = "[redacted-sub-referer]"
)

// IsSubRequestPath 判断 HTTP 请求路径是否为 /sub 或 /sub/*（涵盖大小写变体、多级百分号编码、
// 反斜杠、矩阵参数与绝对 URI 形式，并同时检查 URL.Path、URL.RawPath 与 RequestURI）。
func IsSubRequestPath(r *http.Request) bool {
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
		if MatchesSubPrefixIterative(cand) {
			return true
		}
	}
	return false
}

// IsSubRequestPathWithBase 在 IsSubRequestPath 基础上额外结合上游基础 URL 路径（例如上游配置为 http://host/sub），
// 防止客户端访问 /<token> 经反向代理拼接为 /sub/<token> 后在访问日志或错误日志中泄露令牌。
func IsSubRequestPathWithBase(base *url.URL, r *http.Request) bool {
	if IsSubRequestPath(r) {
		return true
	}
	if base == nil || r == nil || r.URL == nil {
		return false
	}
	basePaths := make([]string, 0, 2)
	if base.Path != "" && base.Path != "/" {
		basePaths = append(basePaths, base.Path)
	}
	if base.RawPath != "" && base.RawPath != "/" && base.RawPath != base.Path {
		basePaths = append(basePaths, base.RawPath)
	}
	if len(basePaths) == 0 {
		return false
	}

	reqPaths := make([]string, 0, 3)
	if r.URL.Path != "" {
		reqPaths = append(reqPaths, r.URL.Path)
	}
	if r.URL.RawPath != "" && r.URL.RawPath != r.URL.Path {
		reqPaths = append(reqPaths, r.URL.RawPath)
	}
	if r.RequestURI != "" {
		rawTarget := r.RequestURI
		if qIdx := strings.IndexAny(rawTarget, "?#"); qIdx >= 0 {
			rawTarget = rawTarget[:qIdx]
		}
		if rawTarget != "" {
			if pathPart := extractPathFromPossibleAbsoluteTarget(rawTarget); pathPart != "" {
				reqPaths = append(reqPaths, pathPart)
			} else {
				reqPaths = append(reqPaths, rawTarget)
			}
		}
	}
	if len(reqPaths) == 0 {
		reqPaths = append(reqPaths, "/")
	}

	for _, bp := range basePaths {
		if MatchesSubPrefixIterative(bp) {
			return true
		}
		for _, rp := range reqPaths {
			if MatchesSubPrefixIterative(joinBaseAndReqPath(bp, rp)) {
				return true
			}
		}
	}
	return false
}

func joinBaseAndReqPath(basePath, reqPath string) string {
	aslash := strings.HasSuffix(basePath, "/")
	bslash := strings.HasPrefix(reqPath, "/")
	switch {
	case aslash && bslash:
		return basePath + reqPath[1:]
	case !aslash && !bslash:
		return basePath + "/" + reqPath
	default:
		return basePath + reqPath
	}
}

// SanitizeSubRequestPath 返回可安全写入日志的请求路径：命中 /sub 或 /sub/* 时返回 SubRedactedPath，
// 其他路径原样返回 r.URL.Path（不含查询串）。
func SanitizeSubRequestPath(r *http.Request) string {
	return SanitizeSubRequestPathWithBase(nil, r)
}

// SanitizeSubRequestPathWithBase 结合上游基础 URL 路径返回可安全写入日志的请求路径。
func SanitizeSubRequestPathWithBase(base *url.URL, r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	if IsSubRequestPathWithBase(base, r) {
		return SubRedactedPath
	}
	return r.URL.Path
}

// SanitizeSubError 脱敏反向代理或 HTTP 传输错误文本中的 /sub/* 订阅路径与 URL 凭据：
//   - 若 err 为 *url.Error 且其 URL 命中 /sub/*（或当前请求本身命中 /sub/*），将 URL 路径替换为 SubRedactedPath；
//   - 若文本中仍残留原始请求路径片段或带凭据 URL，一并替换为脱敏占位符。
func SanitizeSubError(r *http.Request, err error) string {
	return SanitizeSubErrorWithBase(nil, r, err)
}

// SanitizeSubErrorWithBase 在 SanitizeSubError 基础上结合上游基础 URL 路径脱敏错误文本中的订阅令牌。
func SanitizeSubErrorWithBase(base *url.URL, r *http.Request, err error) string {
	if err == nil {
		return ""
	}
	isSubReq := IsSubRequestPathWithBase(base, r)

	var ue *url.Error
	if errors.As(err, &ue) && ue != nil {
		rawURL := ue.URL
		if rawURL != "" && (isSubReq || MatchesSubPrefixIterative(rawURL)) {
			sanitizedURL := SubRedactedPath
			if u, parseErr := url.Parse(rawURL); parseErr == nil && u.Scheme != "" && u.Host != "" {
				if host, ok := safeURLHost(rawURL, u.Host); ok {
					sanitizedURL = u.Scheme + "://" + host + SubRedactedPath
				}
			}
			inner := ""
			if ue.Err != nil {
				inner = scrubRemainingSubPath(r, StringURLs(ue.Err.Error()), isSubReq)
			}
			return ue.Op + " \"" + sanitizedURL + "\": " + inner
		}
	}

	msg := StringURLs(err.Error())
	if isSubReq || MatchesSubPrefixIterative(msg) {
		msg = scrubRemainingSubPath(r, msg, isSubReq)
	}
	return msg
}

func scrubRemainingSubPath(r *http.Request, msg string, forceScrubRequestPath bool) string {
	if r == nil || r.URL == nil || msg == "" {
		return msg
	}
	for _, cand := range []string{r.URL.RawPath, r.URL.Path} {
		if cand != "" && cand != "/" && cand != SubRedactedPath && (forceScrubRequestPath || MatchesSubPrefixIterative(cand)) {
			msg = strings.ReplaceAll(msg, cand, SubRedactedPath)
		}
	}
	return msg
}

// MatchesSubPrefixIterative 迭代百分号解码（最多 8 轮，直到不再变化）并检查是否为 /sub 或 /sub/*。
// 同时处理多级编码（如 /%252573ub/<t>）与矩阵路径参数（如 /sub;x/<t>）。
func MatchesSubPrefixIterative(raw string) bool {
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
	// 剥离每个路径段中的矩阵参数（如 /sub;x/<t> -> /sub/<t>），再做 path.Clean 与大小写无关比较。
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

// ScrubSubRefererHeader 清理 HTTP 请求 Referer 头中可能携带的 /sub/* 订阅路径。
func ScrubSubRefererHeader(r *http.Request) {
	if r == nil {
		return
	}
	ref := r.Header.Get("Referer")
	if ref == "" {
		return
	}
	if MatchesSubPrefixIterative(ref) {
		r.Header.Set("Referer", SubRedactedReferer)
		return
	}
	if u, err := url.Parse(ref); err == nil {
		if MatchesSubPrefixIterative(u.Path) || MatchesSubPrefixIterative(u.RawPath) {
			r.Header.Set("Referer", SubRedactedReferer)
			return
		}
	}
	lower := strings.ToLower(ref)
	if strings.Contains(lower, "/sub/") || strings.Contains(lower, "%73ub") || strings.Contains(lower, "sub%2f") {
		r.Header.Set("Referer", SubRedactedReferer)
	}
}

// ScrubSubRequestForLogs 改写请求对象中的路径、查询串与 Referer，确保下游请求日志记录器不会写入订阅 token。
func ScrubSubRequestForLogs(r *http.Request) {
	if r == nil {
		return
	}
	if r.URL != nil {
		r.URL.Path = SubRedactedPath
		r.URL.RawPath = ""
		r.URL.RawQuery = ""
		r.URL.Fragment = ""
	}
	r.RequestURI = SubRedactedPath
	ScrubSubRefererHeader(r)
}
