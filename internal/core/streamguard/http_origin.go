package streamguard

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"strings"
)

type verifiedSchemeCtxKey struct{}

// NewIngressProtoToken 生成 256-bit 加密随机十六进制令牌，供进程内 ingress 与控制面校验转发协议头。
func NewIngressProtoToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// WithVerifiedScheme 将经服务端校验可信的客户端接入协议（"http" / "https"）写入请求上下文。
func WithVerifiedScheme(ctx context.Context, scheme string) context.Context {
	s := strings.ToLower(strings.TrimSpace(scheme))
	if s != "http" && s != "https" {
		return ctx
	}
	return context.WithValue(ctx, verifiedSchemeCtxKey{}, s)
}

// VerifiedSchemeFromContext 读取已校验的服务端接入协议；未设置返回空字符串。
func VerifiedSchemeFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	s, _ := ctx.Value(verifiedSchemeCtxKey{}).(string)
	return s
}

// StripAndVerifyIngressProto 读取并立即从请求头剥离内部协议头与令牌头；
// 仅当令牌与 expectedToken 常量时间匹配时，才把该协议写入请求上下文。
func StripAndVerifyIngressProto(r *http.Request, expectedToken string) *http.Request {
	if r == nil {
		return nil
	}
	rawTok := strings.TrimSpace(r.Header.Get(HeaderIngressToken))
	rawProto := strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderIngressProto)))
	r.Header.Del(HeaderIngressToken)
	r.Header.Del(HeaderIngressProto)

	if expectedToken == "" || rawTok == "" {
		return r
	}
	if subtle.ConstantTimeCompare([]byte(rawTok), []byte(expectedToken)) != 1 {
		return r
	}
	if rawProto != "http" && rawProto != "https" {
		return r
	}
	return r.WithContext(WithVerifiedScheme(r.Context(), rawProto))
}

// IsViaIngress 判断请求是否经本机内置 ingress 转发（已通过中间件验证，或携带匹配的内部令牌头）。
func IsViaIngress(r *http.Request, expectedToken string) bool {
	if r == nil {
		return false
	}
	if s := VerifiedSchemeFromContext(r.Context()); s == "http" || s == "https" {
		return true
	}
	if expectedToken != "" {
		rawTok := strings.TrimSpace(r.Header.Get(HeaderIngressToken))
		rawProto := strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderIngressProto)))
		if rawTok != "" &&
			subtle.ConstantTimeCompare([]byte(rawTok), []byte(expectedToken)) == 1 &&
			(rawProto == "http" || rawProto == "https") {
			return true
		}
	}
	return false
}

// RequestScheme 返回服务端判定的实际请求协议（"https" 或 "http"）：
//  1. 若直连为 TLS（r.TLS != nil），返回 "https"；
//  2. 若上下文已有经校验的本机 ingress 协议，返回该协议；
//  3. 若调用方直接传入未经过中间件的请求且携带匹配 expectedToken 的本机 ingress 协议头，校验并剥离后返回；
//  4. 其余情况一律返回 "http"，绝不信任客户端自带的 X-Forwarded-Proto 或 Origin 协议。
func RequestScheme(r *http.Request, expectedToken string) string {
	if r == nil {
		return "http"
	}
	if r.TLS != nil {
		return "https"
	}
	if s := VerifiedSchemeFromContext(r.Context()); s == "http" || s == "https" {
		return s
	}
	if expectedToken != "" {
		rawTok := strings.TrimSpace(r.Header.Get(HeaderIngressToken))
		rawProto := strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderIngressProto)))
		r.Header.Del(HeaderIngressToken)
		r.Header.Del(HeaderIngressProto)
		if rawTok != "" &&
			subtle.ConstantTimeCompare([]byte(rawTok), []byte(expectedToken)) == 1 &&
			(rawProto == "http" || rawProto == "https") {
			return rawProto
		}
	}
	return "http"
}

// VerifySameOrigin 基于服务端判定的实际协议与 Host 校验浏览器 Origin 头，防御跨站与跨协议劫持。
// 非浏览器客户端（未携带 Origin 头）放行；携带 Origin 头时必须同时满足协议一致与主机端口一致。
func VerifySameOrigin(r *http.Request, expectedToken string) bool {
	if r == nil {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	originScheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if originScheme != "http" && originScheme != "https" {
		return false
	}
	if u.Host == "" {
		return false
	}
	reqHost := strings.TrimSpace(r.Host)
	if reqHost == "" {
		return false
	}

	serverScheme := RequestScheme(r, expectedToken)
	if originScheme != serverScheme {
		return false
	}
	return normalizeHostPort(u.Host, serverScheme) == normalizeHostPort(reqHost, serverScheme)
}

func normalizeHostPort(hostport, scheme string) string {
	h := strings.ToLower(strings.TrimSpace(hostport))
	host, port, err := net.SplitHostPort(h)
	if err != nil {
		return strings.Trim(h, "[]")
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		return strings.Trim(host, "[]")
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), port)
}

// ScrubSensitiveQueryParams 从请求 URL 的 RawQuery 与 RequestURI 中立即剥离 ticket 和 token 查询参数，
// 防止一次性票据或误传凭据落入 PocketBase _logs 或其他请求日志。
func ScrubSensitiveQueryParams(r *http.Request) {
	if r == nil || r.URL == nil {
		return
	}
	changed := false
	if r.URL.RawQuery != "" {
		q := r.URL.Query()
		if q.Has("ticket") {
			q.Del("ticket")
			changed = true
		}
		if q.Has("token") {
			q.Del("token")
			changed = true
		}
		if changed {
			r.URL.RawQuery = q.Encode()
			r.RequestURI = r.URL.RequestURI()
		}
	}
	if !changed && strings.Contains(r.RequestURI, "?") {
		lower := strings.ToLower(r.RequestURI)
		if strings.Contains(lower, "ticket=") || strings.Contains(lower, "token=") {
			r.RequestURI = r.URL.RequestURI()
		}
	}
}

// ExtractWSSubprotocolTicket 严格仅从 Sec-WebSocket-Protocol 子协议提取一次性票据。
// 无论成功或拒绝，均第一时间剥离 URL 中的 ?ticket= 和 ?token=；若查询串中携带了 ?token= 或 ?ticket= 一律拒绝。
func ExtractWSSubprotocolTicket(r *http.Request) (ticket string, matchedSubprotocol string, err error) {
	if r == nil {
		return "", "", ErrTicketRequired
	}
	var hadToken, hadTicket bool
	if r.URL != nil && r.URL.RawQuery != "" {
		q := r.URL.Query()
		hadToken = q.Has("token")
		hadTicket = q.Has("ticket")
		if hadToken || hadTicket {
			q.Del("token")
			q.Del("ticket")
			r.URL.RawQuery = q.Encode()
			r.RequestURI = r.URL.RequestURI()
		}
	}
	if hadToken {
		return "", "", ErrForbiddenQueryToken
	}
	if hadTicket {
		return "", "", ErrForbiddenQueryTicket
	}
	for _, hdr := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, part := range strings.Split(hdr, ",") {
			p := strings.TrimSpace(part)
			if strings.HasPrefix(p, SubprotocolTicketPrefix) {
				if t := strings.TrimSpace(strings.TrimPrefix(p, SubprotocolTicketPrefix)); t != "" {
					return t, p, nil
				}
			}
		}
	}
	return "", "", ErrTicketRequired
}

// ExtractAndScrubQueryTicket 从 SSE 请求查询参数提取 ?ticket= 并立即将其从 r.URL 与 r.RequestURI 擦除。
// 若查询参数携带 ?token= 则同样擦除并返回 ErrForbiddenQueryToken。
func ExtractAndScrubQueryTicket(r *http.Request) (string, error) {
	if r == nil || r.URL == nil || r.URL.RawQuery == "" {
		return "", nil
	}
	q := r.URL.Query()
	hadToken := q.Has("token")
	hadTicket := q.Has("ticket")
	ticket := strings.TrimSpace(q.Get("ticket"))
	if hadToken || hadTicket {
		q.Del("token")
		q.Del("ticket")
		r.URL.RawQuery = q.Encode()
		r.RequestURI = r.URL.RequestURI()
	}
	if hadToken {
		return "", ErrForbiddenQueryToken
	}
	return ticket, nil
}
