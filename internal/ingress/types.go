// Package ingress 实现统一 HTTPS 反向代理入口，支持 direct（IPv6/LAN）与 frp（仅回环 + 强制 PROXY protocol）
// 两类监听、按 SNI 严格选择证书、Host/SNI 一致性校验、lan_only/basic_auth 访问控制与管理界面保护。
package ingress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/secret"
)

const (
	// ModuleName 为 ingress 在密钥作用域与配置中的模块标识。
	ModuleName = "ingress"

	// SettingsKey 为 core/settings 中保存 ingress 监听配置的键名。
	SettingsKey = "ohmynet.ingress.settings"

	// ListenerType 监听类型枚举。
	ListenerDirect = "direct"
	ListenerFRP    = "frp"

	// AccessMode 路由访问控制策略枚举。
	AccessPublic    = "public"
	AccessBasicAuth = "basic_auth"
	AccessLANOnly   = "lan_only"

	// CertStatus 路由匹配的证书状态。
	CertStatusValid    = "valid"
	CertStatusExpiring = "expiring"
	CertStatusMissing  = "missing"
	CertStatusExpired  = "expired"
)

var (
	// ErrNotFound 表示路由或引用的密钥不存在。
	ErrNotFound = errors.New("ingress resource not found")
	// ErrConflict 表示域名冲突或对象由外部模块拥有只读。
	ErrConflict = errors.New("ingress resource conflict")
	// ErrOwnerConflict 表示目标域名路由已被手动管理或其他所有者占用（M3d §3）。
	ErrOwnerConflict = errors.New("ingress route owned by another owner or managed manually")
	// ErrInvalidInput 表示监听地址或路由输入不合法。
	ErrInvalidInput = errors.New("invalid ingress input")
	// ErrAdminUIProtected 表示上游指向 ohmynet 管理界面且未显式开启 allow_admin_ui。
	ErrAdminUIProtected = errors.New("upstream points to ohmynet admin UI; set allow_admin_ui=true explicitly to allow")
	// ErrDependencyMissing 表示必需的跨模块依赖接口尚未注入。
	ErrDependencyMissing = errors.New("ingress required dependency not configured")
)

// SecretStore 定义 ingress 依赖的最小密钥库接口。
type SecretStore interface {
	Get(ctx context.Context, id string) (*secret.Metadata, error)
	Resolve(ctx context.Context, id string) (string, error)
}

// Settings 为 ingress 监听配置（持久化在 core/settings）。
type Settings struct {
	DirectListen []string `json:"direct_listen"`
	FRPListen    string   `json:"frp_listen"`
}

// ListenerStatus 描述单个监听器的实时运行状态。
type ListenerStatus struct {
	Type      string `json:"type"` // direct | frp
	Address   string `json:"address"`
	Listening bool   `json:"listening"`
	BoundAddr string `json:"bound_addr,omitempty"`
	Error     string `json:"error,omitempty"`
}

// RouteDTO 为 API 返回的入口路由视图（含匹配证书状态，不含任何密钥明文）。
type RouteDTO struct {
	ID                    string `json:"id"`
	Hostname              string `json:"hostname"`
	Upstream              string `json:"upstream"`
	UpstreamTLSSkipVerify bool   `json:"upstream_tls_skip_verify"`
	Access                string `json:"access"`
	BasicAuthSecretID     string `json:"basic_auth,omitempty"`
	AllowAdminUI          bool   `json:"allow_admin_ui"`
	Enabled               bool   `json:"enabled"`
	OwnedBy               string `json:"owned_by,omitempty"`
	CertStatus            string `json:"cert_status"`
	CertID                string `json:"cert_id,omitempty"`
	CertNotAfter          string `json:"cert_not_after,omitempty"`
	Created               string `json:"created"`
	Updated               string `json:"updated"`
}

// RouteInput 为创建/更新入口路由的请求体。
type RouteInput struct {
	Hostname              string `json:"hostname"`
	Upstream              string `json:"upstream"`
	UpstreamTLSSkipVerify *bool  `json:"upstream_tls_skip_verify,omitempty"`
	Access                string `json:"access"`
	BasicAuthSecretID     string `json:"basic_auth,omitempty"`
	AllowAdminUI          *bool  `json:"allow_admin_ui,omitempty"`
	Enabled               *bool  `json:"enabled,omitempty"`
}

// FallbackUplinkWarning 描述出口选择走了容器/LXC 上联口回退时的 lan_only 边界告警。
type FallbackUplinkWarning struct {
	Code       string `json:"code"`        // fallback_uplink_veth | fallback_uplink_l2_virtual
	UplinkKind string `json:"uplink_kind"` // veth | macvlan | ipvlan
	Interface  string `json:"interface,omitempty"`
	Message    string `json:"message"`
}

// StatusResponse 返回监听器运行状态、证书数量、路由总数、证书加载错误状态与容器回退告警（如有）。
type StatusResponse struct {
	Settings              Settings               `json:"settings"`
	Listeners             []ListenerStatus       `json:"listeners"`
	LoadedCerts           int                    `json:"loaded_certs"`
	CertLoadError         string                 `json:"cert_load_error,omitempty"`
	RouteCount            int                    `json:"route_count"`
	FallbackUplinkWarning *FallbackUplinkWarning `json:"fallback_uplink_warning,omitempty"`
}

// NormalizeRouteHostname 校验并规范化路由域名（精确域名或单层通配符 *.example.com）。
func NormalizeRouteHostname(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if h == "" || len(h) > 253 {
		return "", fmt.Errorf("%w: hostname is required", ErrInvalidInput)
	}
	if strings.ContainsAny(h, " \t\r\n/:;@,") {
		return "", fmt.Errorf("%w: hostname %q contains illegal characters", ErrInvalidInput, raw)
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", fmt.Errorf("%w: hostname must be a domain name, not an IP address", ErrInvalidInput)
	}
	check := h
	if strings.HasPrefix(h, "*.") {
		check = strings.TrimPrefix(h, "*.")
		if strings.Contains(check, "*") {
			return "", fmt.Errorf("%w: multi-level wildcard %q is not allowed", ErrInvalidInput, raw)
		}
	} else if strings.Contains(h, "*") {
		return "", fmt.Errorf("%w: invalid wildcard placement in %q", ErrInvalidInput, raw)
	}
	labels := strings.Split(check, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%w: hostname %q must contain at least two labels", ErrInvalidInput, raw)
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", fmt.Errorf("%w: invalid label in hostname %q", ErrInvalidInput, raw)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return "", fmt.Errorf("%w: invalid character in hostname %q", ErrInvalidInput, raw)
			}
		}
	}
	return h, nil
}

// ValidateUpstreamURL 校验并规范化上游地址：仅允许 http:// 或 https://，可附带可选基础路径，不允许嵌入 userinfo。
func ValidateUpstreamURL(raw string) (*url.URL, string, int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", 0, fmt.Errorf("%w: upstream URL is required", ErrInvalidInput)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, "", 0, fmt.Errorf("%w: invalid upstream URL: %v", ErrInvalidInput, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, "", 0, fmt.Errorf("%w: upstream scheme must be http or https", ErrInvalidInput)
	}
	if u.Host == "" {
		return nil, "", 0, fmt.Errorf("%w: upstream must include host", ErrInvalidInput)
	}
	if u.User != nil {
		return nil, "", 0, fmt.Errorf("%w: upstream URL must not embed credentials", ErrInvalidInput)
	}
	u.Scheme = scheme
	u.Fragment = ""

	host := u.Hostname()
	if host == "" {
		return nil, "", 0, fmt.Errorf("%w: upstream host is empty", ErrInvalidInput)
	}
	portStr := u.Port()
	var port int
	if portStr == "" {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	} else {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, "", 0, fmt.Errorf("%w: invalid upstream port %q", ErrInvalidInput, portStr)
		}
		port = p
	}
	return u, host, port, nil
}

// ValidateAccessMode 校验访问控制模式枚举。
func ValidateAccessMode(raw string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(raw))
	switch m {
	case AccessPublic, AccessBasicAuth, AccessLANOnly:
		return m, nil
	default:
		return "", fmt.Errorf("%w: invalid access mode %q (allowed: public, basic_auth, lan_only)", ErrInvalidInput, raw)
	}
}

// stripHostPortLower 提取 HTTP Host 头中的纯主机名（剥离端口并小写化、去尾点）。
func stripHostPortLower(rawHost string) string {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return ""
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}
