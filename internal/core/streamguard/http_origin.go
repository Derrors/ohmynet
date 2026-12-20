package streamguard

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

type verifiedSchemeCtxKey struct{}
type verifiedIngressCtxKey struct{}

// ParseTrustedProxies 解析并校验可信反向代理 IP/CIDR 列表（用于采信外部反代的 X-Forwarded-Proto）。
// 单个 IP 自动规范化为 /32 或 /128；拒绝 0.0.0.0/0 与 ::/0 等全网通配，防止任意客户端伪造协议头。
func ParseTrustedProxies(raw []string) ([]netip.Prefix, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[netip.Prefix]struct{}, len(raw))
	out := make([]netip.Prefix, 0, len(raw))
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			token := strings.TrimSpace(part)
			if token == "" {
				continue
			}
			var pfx netip.Prefix
			if strings.Contains(token, "/") {
				parsed, err := netip.ParsePrefix(token)
				if err != nil {
					return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", token, err)
				}
				if parsed.Addr().Is4In6() {
					// 将 ::ffff:x.x.x.x/n 规范化为 IPv4 CIDR。
					v4Bits := parsed.Bits() - 96
					if v4Bits < 0 || v4Bits > 32 {
						return nil, fmt.Errorf("invalid IPv4-mapped trusted proxy CIDR %q", token)
					}
					parsed = netip.PrefixFrom(parsed.Addr().Unmap(), v4Bits)
				}
				pfx = parsed.Masked()
			} else {
				addr, err := netip.ParseAddr(token)
				if err != nil {
					return nil, fmt.Errorf("invalid trusted proxy IP %q: %w", token, err)
				}
				addr = addr.Unmap()
				pfx = netip.PrefixFrom(addr, addr.BitLen())
			}
			if pfx.Bits() == 0 {
				return nil, fmt.Errorf("trusted proxy CIDR %q must not match all addresses", token)
			}
			if _, dup := seen[pfx]; dup {
				continue
			}
			seen[pfx] = struct{}{}
			out = append(out, pfx)
		}
	}
	return out, nil
}

// ParseTrustedProxiesEnv 从环境变量字符串（逗号分隔的 IP/CIDR）解析可信反向代理列表。
func ParseTrustedProxiesEnv(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	return ParseTrustedProxies([]string{raw})
}

func parseRemoteAddrIP(remoteAddr string) (netip.Addr, bool) {
	raw := strings.TrimSpace(remoteAddr)
	if raw == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	if zoneIdx := strings.IndexByte(raw, '%'); zoneIdx >= 0 {
		raw = raw[:zoneIdx]
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isTrustedProxyPeer(remoteAddr string, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return false
	}
	ip, ok := parseRemoteAddrIP(remoteAddr)
	if !ok {
		return false
	}
	for _, pfx := range trusted {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func parseForwardedProto(r *http.Request) string {
	if r == nil {
		return ""
	}
	raw := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if raw == "" {
		return ""
	}
	if idx := strings.IndexByte(raw, ','); idx >= 0 {
		raw = raw[:idx]
	}
	proto := strings.ToLower(strings.TrimSpace(raw))
	if proto == "https" || proto == "http" {
		return proto
	}
	return ""
}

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
// 仅当令牌与 expectedToken 常量时间匹配时，才把该协议与内置 ingress 标记写入请求上下文。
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
	ctx := WithVerifiedScheme(r.Context(), rawProto)
	ctx = context.WithValue(ctx, verifiedIngressCtxKey{}, true)
	return r.WithContext(ctx)
}

// StripAndVerifyRequestScheme 统一确定服务端可信接入协议：
//  1. 优先校验并剥离内置 ingress 内部协议头与令牌头；
//  2. 若非内置 ingress 且非直连 TLS，仅当直连 TCP 对端 IP（r.RemoteAddr）命中管理员显式配置的
//     trustedProxies 白名单时，才采信 X-Forwarded-Proto（"http"/"https"）写入上下文；
//  3. 未配置可信反代或对端不在白名单中时，完全忽略 X-Forwarded-Proto。
func StripAndVerifyRequestScheme(r *http.Request, expectedToken string, trustedProxies []netip.Prefix) *http.Request {
	r = StripAndVerifyIngressProto(r, expectedToken)
	if r == nil || r.TLS != nil {
		return r
	}
	if VerifiedSchemeFromContext(r.Context()) != "" {
		return r
	}
	if len(trustedProxies) == 0 || !isTrustedProxyPeer(r.RemoteAddr, trustedProxies) {
		return r
	}
	if proto := parseForwardedProto(r); proto != "" {
		return r.WithContext(WithVerifiedScheme(r.Context(), proto))
	}
	return r
}

// IsViaIngress 判断请求是否经本机内置 ingress 转发（已通过中间件验证，或携带匹配的内部令牌头）。
func IsViaIngress(r *http.Request, expectedToken string) bool {
	if r == nil {
		return false
	}
	if via, _ := r.Context().Value(verifiedIngressCtxKey{}).(bool); via {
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

// SameOriginMismatchReason 返回脱敏的同源校验失败类别（不含主机名、IP 或票据），供服务端告警日志排查反代配置。
func SameOriginMismatchReason(r *http.Request, expectedToken string) string {
	if r == nil {
		return "nil_request"
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return ""
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return "invalid_origin"
	}
	originScheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if originScheme != "http" && originScheme != "https" {
		return "invalid_origin_scheme"
	}
	reqHost := strings.TrimSpace(r.Host)
	if reqHost == "" {
		return "missing_host"
	}
	serverScheme := RequestScheme(r, expectedToken)
	if originScheme != serverScheme {
		return fmt.Sprintf("scheme_mismatch(origin=%s,server=%s)", originScheme, serverScheme)
	}
	if normalizeHostPort(u.Host, serverScheme) != normalizeHostPort(reqHost, serverScheme) {
		return "host_mismatch"
	}
	return ""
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
