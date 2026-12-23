package server

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"path"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/auth"
	"github.com/Derrors/ohmynet/internal/core/streamguard"
	"github.com/Derrors/ohmynet/internal/proxy"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/hook"
)

// RouteOptions 控制路由注册时的可选行为（如显式开启 CORS、配置可信反向代理、放行 PocketBase 管理后台）。
type RouteOptions struct {
	AllowedOrigins []string
	TrustedProxies []netip.Prefix
	EnablePBAdmin  bool
}

// RegisterRoutesWithOptions 注册路由并根据选项配置 CORS：
// 先卸载 PocketBase apis.Serve 默认绑定的通配 CORS 中间件，仅在显式配置非空 AllowedOrigins 时启用 CORS；
// 默认阻止 PocketBase 内置 /_/ 管理后台，仅当 opts.EnablePBAdmin=true 时放行。
func RegisterRoutesWithOptions(se *core.ServeEvent, svcs *Services, webFS fs.FS, opts RouteOptions) {
	se.Router.Unbind(apis.DefaultCorsMiddlewareId)
	if !opts.EnablePBAdmin {
		se.Router.Bind(pbAdminGuardMiddleware())
		// 显式拦截精确路径 "GET /_"，阻止 Go ServeMux 对 "GET /_/{path...}" 自动返回 307 重定向暴露后台存在。
		se.Router.GET("/_", func(e *core.RequestEvent) error {
			return e.NotFoundError("The requested resource wasn't found.", nil)
		})
	}
	if origins := cleanOrigins(opts.AllowedOrigins); len(origins) > 0 {
		se.Router.Bind(apis.CORS(apis.CORSConfig{
			AllowOrigins: origins,
			AllowMethods: []string{
				http.MethodGet,
				http.MethodHead,
				http.MethodPut,
				http.MethodPatch,
				http.MethodPost,
				http.MethodDelete,
			},
		}))
	}

	se.Router.Bind(ingressProtoMiddleware(svcs.IngressProtoToken, opts.TrustedProxies))
	se.Router.Bind(proxy.SubLogsScrubMiddleware())
	se.Router.Bind(healthEnrichMiddleware(svcs.Secret.KeyMismatch))

	svcs.Auth.RegisterRoutes(se)
	svcs.Secret.RegisterRoutes(se)
	svcs.Audit.RegisterRoutes(se, auth.RequireUser())
	if svcs.Netdiag != nil {
		svcs.Netdiag.RegisterRoutes(se)
	}
	if svcs.DDNS != nil {
		svcs.DDNS.RegisterRoutes(se)
	}
	if svcs.Device != nil {
		svcs.Device.RegisterRoutes(se)
	}
	if svcs.Mihomo != nil {
		svcs.Mihomo.RegisterRoutes(se)
	}
	if svcs.MihomoManaged != nil {
		svcs.MihomoManaged.RegisterRoutes(se)
	}
	if svcs.Proxy != nil {
		svcs.Proxy.RegisterRoutes(se)
	}
	if svcs.ACME != nil {
		svcs.ACME.RegisterRoutes(se)
	}
	if svcs.Ingress != nil {
		svcs.Ingress.RegisterRoutes(se)
	}
	if svcs.Tunnel != nil {
		svcs.Tunnel.RegisterRoutes(se)
	}
	if svcs.Agent != nil {
		svcs.Agent.RegisterRoutes(se)
	}
	if svcs.Exposure != nil {
		svcs.Exposure.RegisterRoutes(se)
	}
	if svcs.Traffic != nil {
		svcs.Traffic.RegisterRoutes(se)
	}
	if svcs.MCP != nil {
		svcs.MCP.RegisterRoutes(se)
	}
	registerUpdateStatusRoutes(se, svcs)

	if webFS != nil {
		se.Router.GET("/{path...}", spaHandler(webFS))
	}
}

func cleanOrigins(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, o := range raw {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// spaHandler 提供前端静态文件与 SPA 路由回退，同时显式排除 /api/* 与 /_/* 避免被回退覆盖，
// 并对所有 HTML 响应附加严格 Content-Security-Policy 头。
func spaHandler(webFS fs.FS) func(*core.RequestEvent) error {
	staticHandler := apis.Static(webFS, true)
	return func(e *core.RequestEvent) error {
		p := e.Request.URL.Path
		if p == "/api" || strings.HasPrefix(p, "/api/") || p == "/_" || strings.HasPrefix(p, "/_/") {
			return e.NotFoundError("The requested resource wasn't found.", nil)
		}
		if _, err := fs.Stat(webFS, "index.html"); err != nil {
			return e.NotFoundError("Frontend assets are not bundled in this build.", nil)
		}
		e.Response.Header().Set("X-Content-Type-Options", "nosniff")
		if servesHTML(webFS, p) {
			e.Response.Header().Set("Content-Security-Policy", buildFrontendCSP(e.Request))
			e.Response.Header().Set("Referrer-Policy", "no-referrer")
		}
		return staticHandler(e)
	}
}

func servesHTML(webFS fs.FS, rawPath string) bool {
	cleaned := strings.TrimPrefix(path.Clean("/"+rawPath), "/")
	if cleaned == "" || cleaned == "." || strings.HasSuffix(strings.ToLower(cleaned), ".html") {
		return true
	}
	st, err := fs.Stat(webFS, cleaned)
	if err != nil || st.IsDir() {
		// 不存在或目录路径会由 apis.Static 回退到 index.html
		return true
	}
	return false
}

func pbAdminGuardMiddleware() *hook.Handler[*core.RequestEvent] {
	return &hook.Handler[*core.RequestEvent]{
		Id:       "ohmynetPBAdminGuard",
		Priority: apis.DefaultActivityLoggerMiddlewarePriority + 1,
		Func: func(e *core.RequestEvent) error {
			if e.Request != nil {
				p := e.Request.URL.Path
				if p == "/_" || strings.HasPrefix(p, "/_/") {
					return e.NotFoundError("The requested resource wasn't found.", nil)
				}
			}
			return e.Next()
		},
	}
}

func ingressProtoMiddleware(expectedToken string, trustedProxies []netip.Prefix) *hook.Handler[*core.RequestEvent] {
	return &hook.Handler[*core.RequestEvent]{
		Id:       "ohmynetIngressProto",
		Priority: apis.DefaultActivityLoggerMiddlewarePriority + 2,
		Func: func(e *core.RequestEvent) error {
			if e.Request != nil {
				e.Request = streamguard.StripAndVerifyRequestScheme(e.Request, expectedToken, trustedProxies)
			}
			return e.Next()
		},
	}
}

// buildFrontendCSP 构造前端 HTML 的 Content-Security-Policy 头：
// 禁用第三方资源与 unsafe-eval，并按当前请求的 Host 与服务端判定协议动态补齐同源 ws:/wss: 连接白名单。
func buildFrontendCSP(r *http.Request) string {
	connectSrc := "'self'"
	if host := sanitizeCSPHost(r.Host); host != "" {
		isHTTPS := streamguard.RequestScheme(r, "") == "https"
		if isHTTPS {
			connectSrc = fmt.Sprintf("'self' wss://%s", host)
		} else {
			connectSrc = fmt.Sprintf("'self' ws://%s wss://%s", host, host)
		}
	}
	return fmt.Sprintf(
		"default-src 'self'; img-src 'self' data:; connect-src %s; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
		connectSrc,
	)
}

func sanitizeCSPHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" || len(h) > 255 {
		return ""
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == ':' || c == '[' || c == ']'
		if !ok {
			return ""
		}
	}
	return h
}
