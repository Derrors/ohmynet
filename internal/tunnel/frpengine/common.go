// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/frpconfig/common.go
//   - internal/application/frpc/service.go (proxy/visitor config assembly)
package frpengine

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/Derrors/ohmynet/internal/netx"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/config/v1/validation"
)

var (
	// ErrInvalidConfig 表示 frp 配置参数不合法。
	ErrInvalidConfig = errors.New("invalid frp configuration")
	// ErrFakeIPRejected 表示解析出的服务端 IP 落在 fake-ip 网段（198.18.0.0/15），拒绝启动。
	ErrFakeIPRejected = errors.New("resolved server IP is in fake-ip range")
	// ErrUnsupportedProtocol 表示传输协议不在出站绑定白名单内（kcp/quic 忽略 connectServerLocalIP）。
	ErrUnsupportedProtocol = errors.New("transport protocol is disabled because frp cannot bind connectServerLocalIP")
	// ErrUnsupportedAuthMethod 表示认证方式在运行期禁用（oidc 使用写死的未绑定 http.DefaultClient）。
	ErrUnsupportedAuthMethod = errors.New("auth method is disabled because frp cannot bind outbound HTTP client")
	// ErrUnsupportedProxyType 表示代理或访问者类型在运行期禁用（xtcp 依赖未绑定 STUN UDP）。
	ErrUnsupportedProxyType = errors.New("proxy/visitor type is disabled because STUN NAT hole punching cannot be bound")
	// ErrUnsupportedPlugin 表示客户端插件在运行期禁用（http_proxy/socks5 允许未绑定出站代理）。
	ErrUnsupportedPlugin = errors.New("client plugin type is disabled for outbound binding safety")
	// ErrLocalHostNotLiteral 表示代理 local_ip 或插件 localAddr 使用了域名而非 IP 字面量或 localhost。
	ErrLocalHostNotLiteral = errors.New("local target host must be an IP literal or localhost (domains are forbidden)")
	// ErrProxyURLForbidden 表示配置包含被禁止的 transport.proxyURL。
	ErrProxyURLForbidden = errors.New("transport.proxyURL is forbidden")
	// ErrTLSCAUnverified 表示启用 TLS（含 wss）但未提供 CA 证书且未显式开启 tls_insecure_skip_verify。
	ErrTLSCAUnverified = errors.New("未提供 frps CA，无法校验证书；请填写 CA，或显式选择不校验")
)

// AllowedRuntimeProtocols 为经绑定测试验证确实遵循 ConnectServerLocalIP 的传输协议白名单。
var AllowedRuntimeProtocols = map[string]bool{
	"tcp":       true,
	"websocket": true,
	"wss":       true,
}

// AllowedRuntimeProxyTypes 为本阶段运行期允许的代理类型白名单（xtcp 禁用）。
var AllowedRuntimeProxyTypes = map[string]bool{
	"tcp":    true,
	"udp":    true,
	"http":   true,
	"https":  true,
	"tcpmux": true,
	"stcp":   true,
	"sudp":   true,
}

// AllowedRuntimeVisitorTypes 为本阶段运行期允许的访问者类型白名单（xtcp 禁用）。
var AllowedRuntimeVisitorTypes = map[string]bool{
	"stcp": true,
	"sudp": true,
}

// AllowedRuntimePlugins 为本阶段运行期允许的 7 个本地服务类客户端插件白名单。
var AllowedRuntimePlugins = map[string]bool{
	v1.PluginHTTPS2HTTP:       true,
	v1.PluginHTTPS2HTTPS:      true,
	v1.PluginHTTP2HTTP:        true,
	v1.PluginHTTP2HTTPS:       true,
	v1.PluginTLS2Raw:          true,
	v1.PluginStaticFile:       true,
	v1.PluginUnixDomainSocket: true,
}

// AllowedRuntimeAuthMethods 为本阶段运行期允许的认证方式白名单（oidc 禁用）。
var AllowedRuntimeAuthMethods = map[string]bool{
	"token": true,
	"none":  true,
}

// AllStoredProtocols 为数据模型与导入导出保留支持的全部 frp 传输协议。
var AllStoredProtocols = map[string]bool{
	"tcp": true, "websocket": true, "wss": true, "kcp": true, "quic": true,
}

// AllStoredAuthMethods 为数据模型与导入导出保留支持的全部 frp 认证方式。
var AllStoredAuthMethods = map[string]bool{
	"token": true, "oidc": true, "none": true,
}

// AllStoredPlugins 为数据模型与导入导出保留支持的全部 frp 客户端插件。
var AllStoredPlugins = map[string]bool{
	v1.PluginHTTPS2HTTP:       true,
	v1.PluginHTTPS2HTTPS:      true,
	v1.PluginHTTP2HTTP:        true,
	v1.PluginHTTP2HTTPS:       true,
	v1.PluginTLS2Raw:          true,
	v1.PluginStaticFile:       true,
	v1.PluginUnixDomainSocket: true,
	v1.PluginHTTPProxy:        true,
	v1.PluginSocks5:           true,
}

// AllStoredProxyTypes 为数据模型与导入导出保留支持的全部 podux 代理类型。
var AllStoredProxyTypes = map[string]bool{
	"tcp": true, "udp": true, "http": true, "https": true,
	"tcpmux": true, "stcp": true, "xtcp": true, "sudp": true,
}

// AllStoredVisitorTypes 为数据模型与导入导出保留支持的全部 podux 访问者类型。
var AllStoredVisitorTypes = map[string]bool{
	"stcp": true, "sudp": true, "xtcp": true,
}

// TransportSpec 描述与 frpc 传输相关的持久化配置白名单字段（不含 proxyURL）。
type TransportSpec struct {
	Protocol                string       `json:"protocol,omitempty"`
	TCPMux                  *bool        `json:"tcp_mux,omitempty"`
	TCPMuxKeepaliveInterval int64        `json:"tcp_mux_keepalive_interval,omitempty"`
	DialServerTimeout       int64        `json:"dial_server_timeout,omitempty"`
	DialServerKeepAlive     int64        `json:"dial_server_keepalive,omitempty"`
	HeartbeatInterval       int64        `json:"heartbeat_interval,omitempty"`
	HeartbeatTimeout        int64        `json:"heartbeat_timeout,omitempty"`
	PoolCount               int          `json:"pool_count,omitempty"`
	ProxyURL                string       `json:"proxy_url,omitempty"`
	TLS                     TLSTransport `json:"tls,omitempty"`
}

// TLSTransport 描述 frpc 与 frps 之间的 TLS 配置（不含私钥明文）。
type TLSTransport struct {
	Enable                    *bool  `json:"enable,omitempty"`
	DisableCustomTLSFirstByte *bool  `json:"disable_custom_tls_first_byte,omitempty"`
	ServerName                string `json:"server_name,omitempty"`
}

// AuthSpec 描述认证的非敏感配置与解密后的运行时凭据（仅在内存中传递，绝不持久化明文）。
type AuthSpec struct {
	Method                 string            `json:"method,omitempty"` // token | oidc | none
	Token                  string            `json:"-"`                // 仅内存中由密钥库解密注入
	AdditionalScopes       []string          `json:"additional_scopes,omitempty"`
	OIDCClientID           string            `json:"oidc_client_id,omitempty"`
	OIDCClientSecret       string            `json:"-"` // 仅内存中由密钥库解密注入
	OIDCAudience           string            `json:"oidc_audience,omitempty"`
	OIDCScope              string            `json:"oidc_scope,omitempty"`
	OIDCTokenEndpointURL   string            `json:"oidc_token_endpoint_url,omitempty"`
	OIDCAdditionalParams   map[string]string `json:"oidc_additional_params,omitempty"`
	OIDCTrustedCAPEM       string            `json:"oidc_trusted_ca,omitempty"`
	OIDCInsecureSkipVerify bool              `json:"oidc_insecure_skip_verify,omitempty"`
}

// LogSpec 描述 frpc 日志级别与保留天数。
type LogSpec struct {
	Level   string `json:"level,omitempty"`
	MaxDays int64  `json:"max_days,omitempty"`
}

// ServerSpec 是传给 BuildClientCommonConfig 的完整输入。
// 运行期调用时，ResolvedIP 与 ConnectLocalIP 必填且必须为非 fake-ip 的 IP 字面量；
// 导出模式（ForExport=true）下允许保留原始 ServerAddr 且放行 oidc/kcp/quic 以便完整导出备份。
type ServerSpec struct {
	OriginalAddr          string
	ResolvedIP            string
	ConnectLocalIP        string
	ServerPort            int
	User                  string
	Auth                  AuthSpec
	Transport             TransportSpec
	Log                   LogSpec
	Metadatas             map[string]string
	TLSClientCert         string
	TLSClientKey          string // 仅内存中由密钥库解密注入
	TLSTrustedCA          string
	TLSInsecureSkipVerify bool // 仅在未提供 CA 时生效；若同时提供 CA 则以 CA 校验为准
	ForExport             bool
}

// FormatConnectServerLocalIP 将源 IP 格式化为 github.com/fatedier/golib/net.newTCPDialer 可正确解析的格式。
// golib/net/dial.go:99 使用 fmt.Sprintf("%s:", op.laddr) 调用 net.ResolveTCPAddr，裸 IPv6（如 ::1）会因冒号冲突
// 解析失败并静默退化为未绑定；给 IPv6 补方括号（"[::1]"）后，"[::1]:" 可正确绑定 IPv6 源地址。
func FormatConnectServerLocalIP(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is6() {
		return "[" + ip.String() + "]"
	}
	return ip.String()
}

type resolvedClientCommonInputs struct {
	proto          string
	authMethod     string
	serverAddr     string
	connectLocalIP string
	tlsServerName  string
}

type resolvedClientTLSConfig struct {
	serverName string
	certFile   string
	keyFile    string
	trustedCA  string
}

func resolveClientCommonInputs(spec ServerSpec) (resolvedClientCommonInputs, error) {
	if spec.ServerPort < 1 || spec.ServerPort > 65535 {
		return resolvedClientCommonInputs{}, fmt.Errorf("%w: invalid server_port %d", ErrInvalidConfig, spec.ServerPort)
	}
	if strings.TrimSpace(spec.Transport.ProxyURL) != "" {
		return resolvedClientCommonInputs{}, ErrProxyURLForbidden
	}

	proto := strings.ToLower(strings.TrimSpace(spec.Transport.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	if !spec.ForExport && !AllowedRuntimeProtocols[proto] {
		return resolvedClientCommonInputs{}, fmt.Errorf("%w: %q (allowed: tcp, websocket, wss)", ErrUnsupportedProtocol, proto)
	}

	authMethod := strings.ToLower(strings.TrimSpace(spec.Auth.Method))
	if authMethod == "" {
		authMethod = "token"
	}
	if !spec.ForExport && authMethod == "oidc" {
		return resolvedClientCommonInputs{}, fmt.Errorf("%w: oidc", ErrUnsupportedAuthMethod)
	}

	var serverAddr string
	var connectLocalIP string
	origAddr := strings.TrimSpace(spec.OriginalAddr)

	if spec.ForExport {
		serverAddr = origAddr
		if serverAddr == "" {
			serverAddr = strings.TrimSpace(spec.ResolvedIP)
		}
		if serverAddr == "" {
			return resolvedClientCommonInputs{}, fmt.Errorf("%w: server_addr is required", ErrInvalidConfig)
		}
		connectLocalIP = ""
	} else {
		resolvedStr := strings.TrimSpace(spec.ResolvedIP)
		resolvedIP, err := netip.ParseAddr(resolvedStr)
		if err != nil {
			return resolvedClientCommonInputs{}, fmt.Errorf("%w: resolved_ip %q must be an IP literal", ErrInvalidConfig, resolvedStr)
		}
		resolvedIP = resolvedIP.Unmap()
		if netx.IsFakeIP(resolvedIP) {
			return resolvedClientCommonInputs{}, fmt.Errorf("%w: %s", ErrFakeIPRejected, resolvedIP)
		}
		serverAddr = resolvedIP.String()

		localStr := strings.TrimSpace(spec.ConnectLocalIP)
		if localStr == "" {
			return resolvedClientCommonInputs{}, fmt.Errorf("%w: connect_local_ip is required for outbound binding", ErrInvalidConfig)
		}
		localIP, err := netip.ParseAddr(strings.Trim(localStr, "[]"))
		if err != nil {
			return resolvedClientCommonInputs{}, fmt.Errorf("%w: connect_local_ip %q must be an IP literal", ErrInvalidConfig, localStr)
		}
		localIP = localIP.Unmap()
		if netx.IsFakeIP(localIP) {
			return resolvedClientCommonInputs{}, fmt.Errorf("%w: local bind IP %s is in fake-ip range", ErrFakeIPRejected, localIP)
		}
		if resolvedIP.Is4() != localIP.Is4() {
			return resolvedClientCommonInputs{}, fmt.Errorf("%w: address family mismatch between resolved_ip %s and connect_local_ip %s", ErrInvalidConfig, resolvedIP, localIP)
		}
		connectLocalIP = FormatConnectServerLocalIP(localIP)
	}

	// 决定 TLS ServerName：显式配置优先，其次使用原始 server_addr（仅当不是 IP 字面量或需要用于 SNI 时保留原始主机名）。
	tlsServerName := strings.TrimSpace(spec.Transport.TLS.ServerName)
	if tlsServerName == "" && origAddr != "" {
		tlsServerName = origAddr
	}

	return resolvedClientCommonInputs{
		proto:          proto,
		authMethod:     authMethod,
		serverAddr:     serverAddr,
		connectLocalIP: connectLocalIP,
		tlsServerName:  tlsServerName,
	}, nil
}

func buildClientAuthConfig(authMethod string, auth AuthSpec) (v1.AuthClientConfig, error) {
	var cfg v1.AuthClientConfig
	switch authMethod {
	case "none":
		return v1.AuthClientConfig{Method: v1.AuthMethodToken}, nil
	case "token":
		cfg.Method = v1.AuthMethodToken
		cfg.Token = auth.Token
		for _, s := range auth.AdditionalScopes {
			if st := strings.TrimSpace(s); st != "" {
				cfg.AdditionalScopes = append(cfg.AdditionalScopes, v1.AuthScope(st))
			}
		}
		return cfg, nil
	case "oidc":
		cfg.Method = v1.AuthMethodOIDC
		cfg.OIDC = v1.AuthOIDCClientConfig{
			ClientID:                 auth.OIDCClientID,
			ClientSecret:             auth.OIDCClientSecret,
			Audience:                 auth.OIDCAudience,
			Scope:                    auth.OIDCScope,
			TokenEndpointURL:         auth.OIDCTokenEndpointURL,
			TrustedCaFile:            auth.OIDCTrustedCAPEM,
			InsecureSkipVerify:       auth.OIDCInsecureSkipVerify,
			AdditionalEndpointParams: copyStringMap(auth.OIDCAdditionalParams),
		}
		for _, s := range auth.AdditionalScopes {
			if st := strings.TrimSpace(s); st != "" {
				cfg.AdditionalScopes = append(cfg.AdditionalScopes, v1.AuthScope(st))
			}
		}
		return cfg, nil
	default:
		return cfg, fmt.Errorf("%w: invalid auth_method %q", ErrInvalidConfig, authMethod)
	}
}

func resolveClientTLSConfig(spec ServerSpec, tlsEnabled bool, tlsServerName string) (resolvedClientTLSConfig, error) {
	if !tlsEnabled {
		// 关闭 TLS 时剥离残留材料，防止导出或运行期泄露（对齐 podux TestDisabledTLSExportDropsResidualMaterial）
		return resolvedClientTLSConfig{}, nil
	}
	trustedCA := strings.TrimSpace(spec.TLSTrustedCA)
	clientCert := strings.TrimSpace(spec.TLSClientCert)
	if !spec.ForExport {
		// frp 在 TrustedCaFile 为空时默认 InsecureSkipVerify=true；
		// 必须在运行期拒绝无 CA 且未显式勾选 tls_insecure_skip_verify 的连接。
		if trustedCA == "" && !spec.TLSInsecureSkipVerify {
			return resolvedClientTLSConfig{}, ErrTLSCAUnverified
		}
		if trustedCA != "" {
			if err := ValidatePublicCertificatePEM(trustedCA); err != nil {
				return resolvedClientTLSConfig{}, fmt.Errorf("%w: tls_trusted_ca: %v", ErrInvalidConfig, err)
			}
		}
		if clientCert != "" {
			if err := ValidatePublicCertificatePEM(clientCert); err != nil {
				return resolvedClientTLSConfig{}, fmt.Errorf("%w: tls_client_cert: %v", ErrInvalidConfig, err)
			}
		}
	}
	out := resolvedClientTLSConfig{
		serverName: tlsServerName,
	}
	if clientCert != "" && strings.TrimSpace(spec.TLSClientKey) != "" {
		out.certFile = clientCert
		out.keyFile = spec.TLSClientKey
	}
	// 当 CA 与 tls_insecure_skip_verify 同时设置时，仍传入 TrustedCaFile，以 CA 严格校验为准。
	if trustedCA != "" {
		out.trustedCA = trustedCA
	}
	return out, nil
}

// BuildClientCommonConfig 是 internal/tunnel 及 internal/tunnel/frpengine 中唯一允许构造
// v1.ClientCommonConfig 的函数（由 AST 守卫强制检查）。
// 它统一强约束：
//  1. ServerAddr 使用经 netx.Resolver 解析并拒绝 fake-ip 的 IP 字面量（非导出模式）；
//  2. Transport.ConnectServerLocalIP 绑定物理出口同族源地址（IPv6 自动补方括号）；
//  3. Transport.TLS.ServerName 在启用 TLS 时设为原始域名（或显式配置的 server_name）；
//  4. DNSServer 固定留空、Transport.ProxyURL 固定留空并拒绝配置 proxyURL；
//  5. 运行期强制校验协议白名单（tcp/websocket/wss）与认证白名单（token/none，拒绝 oidc）。
func BuildClientCommonConfig(spec ServerSpec) (*v1.ClientCommonConfig, error) {
	resolved, err := resolveClientCommonInputs(spec)
	if err != nil {
		return nil, err
	}
	authCfg, err := buildClientAuthConfig(resolved.authMethod, spec.Auth)
	if err != nil {
		return nil, err
	}

	loginFailExit := false
	c := &v1.ClientCommonConfig{
		ServerAddr:    resolved.serverAddr,
		ServerPort:    spec.ServerPort,
		User:          strings.TrimSpace(spec.User),
		DNSServer:     "", // 严禁设置 dnsServer，避免修改全局 net.DefaultResolver
		LoginFailExit: &loginFailExit,
		Auth:          authCfg,
	}

	// Log
	c.Log.Level = strings.TrimSpace(spec.Log.Level)
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	c.Log.MaxDays = spec.Log.MaxDays
	if c.Log.MaxDays <= 0 {
		c.Log.MaxDays = 3
	}

	// Transport
	c.Transport.Protocol = resolved.proto
	c.Transport.ConnectServerLocalIP = resolved.connectLocalIP
	c.Transport.ProxyURL = "" // 严禁设置 proxyURL
	c.Transport.TCPMux = spec.Transport.TCPMux
	c.Transport.TCPMuxKeepaliveInterval = spec.Transport.TCPMuxKeepaliveInterval
	c.Transport.DialServerTimeout = spec.Transport.DialServerTimeout
	c.Transport.DialServerKeepAlive = spec.Transport.DialServerKeepAlive
	c.Transport.HeartbeatInterval = spec.Transport.HeartbeatInterval
	c.Transport.HeartbeatTimeout = spec.Transport.HeartbeatTimeout
	c.Transport.PoolCount = spec.Transport.PoolCount

	c.Transport.TLS.Enable = spec.Transport.TLS.Enable
	c.Transport.TLS.DisableCustomTLSFirstByte = spec.Transport.TLS.DisableCustomTLSFirstByte
	c.Transport.TLS.Complete()

	tlsEnabled := (c.Transport.TLS.Enable != nil && *c.Transport.TLS.Enable) || resolved.proto == "wss"
	tlsResolved, err := resolveClientTLSConfig(spec, tlsEnabled, resolved.tlsServerName)
	if err != nil {
		return nil, err
	}
	c.Transport.TLS.ServerName = tlsResolved.serverName
	c.Transport.TLS.CertFile = tlsResolved.certFile
	c.Transport.TLS.KeyFile = tlsResolved.keyFile
	c.Transport.TLS.TrustedCaFile = tlsResolved.trustedCA

	if len(spec.Metadatas) > 0 {
		c.Metadatas = copyStringMap(spec.Metadatas)
	}

	// 在副本上执行 Complete + Validate，避免 os.Getenv("http_proxy") 污染配置对象（对齐 podux NormalizeCommon）。
	validateCopy := *c
	if err := validateCopy.Complete(); err != nil {
		return nil, fmt.Errorf("%w: complete common config: %v", ErrInvalidConfig, err)
	}
	validateCopy.Transport.ProxyURL = ""
	if _, err := validation.NewConfigValidator(nil).ValidateClientCommonConfig(&validateCopy); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	return c, nil
}

// CommonConfigHash 计算公共配置（含解析 IP、绑定源 IP、凭据和证书 PEM）的 SHA-256，用于判定热重载是否需要整路重启。
func CommonConfigHash(c *v1.ClientCommonConfig) [32]byte {
	b, _ := json.Marshal(c)
	return sha256.Sum256(b)
}

// ValidateLocalTargetHost 检查代理 local_ip 或插件 localAddr 中的主机部分是否仅为 IP 字面量或 localhost。
// 禁止域名，避免 frpc 用系统 DNS 解析落入 mihomo fake-ip 网段。
func ValidateLocalTargetHost(host string) error {
	h := strings.TrimSpace(host)
	if h == "" {
		return nil // 空值由 frp 默认补 127.0.0.1
	}
	if strings.EqualFold(h, "localhost") {
		return nil
	}
	unbracketed := strings.Trim(h, "[]")
	ip, err := netip.ParseAddr(unbracketed)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrLocalHostNotLiteral, h)
	}
	if netx.IsFakeIP(ip.Unmap()) {
		return fmt.Errorf("%w: %s", ErrFakeIPRejected, ip.Unmap())
	}
	return nil
}

// ValidateLocalAddr 检查 host:port 形式的插件 localAddr，确保主机部分是 IP 字面量或 localhost 且端口合法。
func ValidateLocalAddr(addr string) error {
	a := strings.TrimSpace(addr)
	if a == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(a)
	if err != nil {
		// 兼容仅传 host 的场景
		return ValidateLocalTargetHost(a)
	}
	return ValidateLocalTargetHost(host)
}

// proxyOptionKeys 为每种代理类型允许从 options 合并进入 frp 配置的键白名单（移植自 podux）。
var proxyOptionKeys = map[string][]string{
	"tcp":    {"loadBalancer"},
	"http":   {"locations", "httpUser", "httpPassword", "hostHeaderRewrite", "requestHeaders", "responseHeaders", "routeByHTTPUser", "loadBalancer"},
	"tcpmux": {"httpUser", "httpPassword", "routeByHTTPUser", "multiplexer", "loadBalancer"},
}

var canonicalTransportKeys = map[string]string{
	"useencryption":        "useEncryption",
	"usecompression":       "useCompression",
	"bandwidthlimit":       "bandwidthLimit",
	"bandwidthlimitmode":   "bandwidthLimitMode",
	"proxyprotocolversion": "proxyProtocolVersion",
}

var canonicalOptionKeys = map[string]string{
	"locations":         "locations",
	"httpuser":          "httpUser",
	"httppassword":      "httpPassword",
	"hostheaderrewrite": "hostHeaderRewrite",
	"requestheaders":    "requestHeaders",
	"responseheaders":   "responseHeaders",
	"routebyhttpuser":   "routeByHTTPUser",
	"multiplexer":       "multiplexer",
	"loadbalancer":      "loadBalancer",
}

var canonicalHealthCheckKeys = map[string]string{
	"type":            "type",
	"timeoutseconds":  "timeoutSeconds",
	"maxfailed":       "maxFailed",
	"intervalseconds": "intervalSeconds",
	"path":            "path",
	"httpheaders":     "httpHeaders",
}

var canonicalPluginKeys = map[string]string{
	"type":              "type",
	"localaddr":         "localAddr",
	"crtpath":           "crtPath",
	"certfile":          "crtPath",
	"certpem":           "crtPath",
	"keypath":           "keyPath",
	"keyfile":           "keyPath",
	"hostheaderrewrite": "hostHeaderRewrite",
	"requestheaders":    "requestHeaders",
	"localpath":         "localPath",
	"stripprefix":       "stripPrefix",
	"strippathprefix":   "stripPathPrefix",
	"httpuser":          "httpUser",
	"httppassword":      "httpPassword",
	"httppasswd":        "httpPassword",
	"password":          "httpPassword",
	"passwd":            "httpPassword",
	"unixpath":          "unixPath",
	"enablehttp2":       "enableHTTP2",
}

func normalizeConfigKey(k string) string {
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(strings.TrimSpace(k)))
}

func canonicalizeMapKeys(in map[string]any, canonical map[string]string) (map[string]any, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string]any, len(in))
	seenNorm := make(map[string]string, len(in))
	for k, v := range in {
		norm := normalizeConfigKey(k)
		if prevKey, dup := seenNorm[norm]; dup {
			return nil, fmt.Errorf("%w: conflicting duplicate keys %q and %q", ErrInvalidConfig, prevKey, k)
		}
		seenNorm[norm] = k
		if target, ok := canonical[norm]; ok {
			out[target] = v
		} else {
			out[k] = v
		}
	}
	return out, nil
}

// CanonicalizePluginMap 将插件配置键按去下划线/连字符并转小写规则统一规整为 frp 规范 camelCase 键，
// 防止通过大小写变体（如 LocalAddr）绕过 localAddr/localPath/crtPath 校验。
func CanonicalizePluginMap(in map[string]any) (map[string]any, error) {
	return canonicalizeMapKeys(in, canonicalPluginKeys)
}

// CanonicalizeOptionsMap 规整代理 options 顶层键名并拒绝大小写冲突键。
func CanonicalizeOptionsMap(in map[string]any) (map[string]any, error) {
	return canonicalizeMapKeys(in, canonicalOptionKeys)
}

// CanonicalizeTransportMap 规整代理/访问者 transport 顶层键名并拒绝大小写冲突键。
func CanonicalizeTransportMap(in map[string]any) (map[string]any, error) {
	return canonicalizeMapKeys(in, canonicalTransportKeys)
}

// CanonicalizeHealthCheckMap 规整代理 healthCheck 顶层键名并拒绝大小写冲突键。
func CanonicalizeHealthCheckMap(in map[string]any) (map[string]any, error) {
	return canonicalizeMapKeys(in, canonicalHealthCheckKeys)
}

// ProxySpec 描述一条待组装为 frp ProxyConfigurer 的代理输入（凭据已由上层从密钥库解密注入）。
type ProxySpec struct {
	ID             string
	Name           string // 裸 name，不再拼 -<id>
	ProxyType      string
	LocalIP        string
	LocalPort      int
	RemotePort     int
	Subdomain      string
	CustomDomains  []string
	Transport      map[string]any
	Plugin         map[string]any
	SecretKey      string // 仅内存注入（stcp/xtcp/sudp）
	HTTPPassword   string // 仅内存注入（http/tcpmux options.httpPassword）
	PluginPassword string // 仅内存注入（static_file 等插件 httpPassword）
	PluginTLSKey   string // 仅内存注入（https2http/https2https/tls2raw 私钥 PEM）
	AllowUsers     []string
	HealthCheck    map[string]any
	Options        map[string]any
	ForExport      bool
}

// BuildProxyConfig 将 ProxySpec 组装并校验为 frp v1.ProxyConfigurer（使用裸 Name）。
func BuildProxyConfig(spec ProxySpec) (v1.ProxyConfigurer, error) {
	pType, name, err := validateProxySpecBasics(spec)
	if err != nil {
		return nil, err
	}

	proxyData := initProxyConfigData(name, pType, spec)

	// 规范化 transport（不区分大小写及 snake_case -> camelCase，拒绝冲突键）
	if len(spec.Transport) > 0 {
		tr, err := CanonicalizeTransportMap(spec.Transport)
		if err != nil {
			return nil, fmt.Errorf("proxy %s transport: %w", name, err)
		}
		if len(tr) > 0 {
			proxyData["transport"] = tr
		}
	}

	if err := applyProxyOptionsAndFilterByType(name, pType, spec, proxyData); err != nil {
		return nil, err
	}

	if len(spec.Plugin) > 0 {
		plug, err := buildProxyPluginData(name, spec)
		if err != nil {
			return nil, err
		}
		if plug != nil {
			proxyData["plugin"] = plug
		}
	}

	// 规范化 healthCheck
	if len(spec.HealthCheck) > 0 {
		hc, err := CanonicalizeHealthCheckMap(spec.HealthCheck)
		if err != nil {
			return nil, fmt.Errorf("proxy %s healthCheck: %w", name, err)
		}
		if t, _ := hc["type"].(string); strings.TrimSpace(t) != "" {
			proxyData["healthCheck"] = hc
		}
	}

	jsonBytes, err := json.Marshal(proxyData)
	if err != nil {
		return nil, fmt.Errorf("marshal proxy %s: %w", name, err)
	}
	cfg := v1.NewProxyConfigurerByType(v1.ProxyType(pType))
	if cfg == nil {
		return nil, fmt.Errorf("%w: unsupported proxy type %q", ErrInvalidConfig, pType)
	}
	if err := json.Unmarshal(jsonBytes, cfg); err != nil {
		return nil, fmt.Errorf("proxy %s: %w", name, err)
	}
	cfg.Complete()
	if !spec.ForExport {
		// 纵深防御：在 json.Unmarshal 到 frp 具体类型后再直接校验结构体字段，彻底阻断键名大小写绕过。
		if err := validateBuiltProxyTargets(name, cfg); err != nil {
			return nil, err
		}
	}
	if err := validation.ValidateProxyConfigurerForClient(cfg); err != nil {
		return nil, fmt.Errorf("%w: proxy %s: %v", ErrInvalidConfig, name, err)
	}
	return cfg, nil
}

func validateProxySpecBasics(spec ProxySpec) (pType, name string, err error) {
	pType = strings.ToLower(strings.TrimSpace(spec.ProxyType))
	if pType == "" {
		pType = "tcp"
	}
	if !AllStoredProxyTypes[pType] {
		return "", "", fmt.Errorf("%w: unsupported proxy type %q", ErrInvalidConfig, pType)
	}
	if !spec.ForExport && !AllowedRuntimeProxyTypes[pType] {
		return "", "", fmt.Errorf("%w: %q", ErrUnsupportedProxyType, pType)
	}
	name = strings.TrimSpace(spec.Name)
	if name == "" {
		return "", "", fmt.Errorf("%w: proxy name is required", ErrInvalidConfig)
	}
	if !spec.ForExport {
		if err := ValidateLocalTargetHost(spec.LocalIP); err != nil {
			return "", "", fmt.Errorf("proxy %s local_ip: %w", name, err)
		}
	}
	return pType, name, nil
}

func initProxyConfigData(name, pType string, spec ProxySpec) map[string]any {
	proxyData := map[string]any{
		"name": name,
		"type": pType,
	}
	if strings.TrimSpace(spec.LocalIP) != "" {
		proxyData["localIP"] = strings.TrimSpace(spec.LocalIP)
	}
	if spec.LocalPort > 0 {
		proxyData["localPort"] = spec.LocalPort
	}
	if spec.RemotePort > 0 {
		proxyData["remotePort"] = spec.RemotePort
	}
	if strings.TrimSpace(spec.Subdomain) != "" {
		proxyData["subdomain"] = strings.TrimSpace(spec.Subdomain)
	}
	if len(spec.CustomDomains) > 0 {
		proxyData["customDomains"] = spec.CustomDomains
	}
	if spec.SecretKey != "" {
		proxyData["secretKey"] = spec.SecretKey
	}
	if len(spec.AllowUsers) > 0 {
		proxyData["allowUsers"] = spec.AllowUsers
	}
	return proxyData
}

func applyProxyOptionsAndFilterByType(name, pType string, spec ProxySpec, proxyData map[string]any) error {
	// 合并 options 白名单键 + 注入密钥库解密后的 httpPassword
	opts, err := CanonicalizeOptionsMap(spec.Options)
	if err != nil {
		return fmt.Errorf("proxy %s options: %w", name, err)
	}
	if spec.HTTPPassword != "" && (pType == "http" || pType == "tcpmux") {
		if opts == nil {
			opts = map[string]any{}
		}
		opts["httpPassword"] = spec.HTTPPassword
	}
	for _, key := range proxyOptionKeys[pType] {
		if v, ok := opts[key]; ok && !isEmptyOption(v) {
			proxyData[key] = v
		}
	}

	// 按代理类型清理不适用字段（与 podux 一致）
	switch pType {
	case "http", "https":
		delete(proxyData, "remotePort")
		delete(proxyData, "secretKey")
		delete(proxyData, "allowUsers")
	case "tcpmux":
		delete(proxyData, "remotePort")
		delete(proxyData, "secretKey")
		delete(proxyData, "allowUsers")
		if proxyData["multiplexer"] == nil {
			proxyData["multiplexer"] = string(v1.TCPMultiplexerHTTPConnect)
		}
	case "stcp", "sudp", "xtcp":
		delete(proxyData, "remotePort")
		delete(proxyData, "subdomain")
		delete(proxyData, "customDomains")
	default:
		delete(proxyData, "secretKey")
		delete(proxyData, "allowUsers")
	}
	return nil
}

// buildProxyPluginData 规范化 plugin 并检查白名单、localAddr、static_file 绝对路径及注入密钥库私钥/密码。
func buildProxyPluginData(name string, spec ProxySpec) (map[string]any, error) {
	plug, err := CanonicalizePluginMap(spec.Plugin)
	if err != nil {
		return nil, fmt.Errorf("proxy %s plugin: %w", name, err)
	}
	plugType, _ := plug["type"].(string)
	plugType = strings.ToLower(strings.TrimSpace(plugType))
	if plugType == "" {
		return nil, nil
	}
	plug["type"] = plugType
	if !spec.ForExport && !AllowedRuntimePlugins[plugType] {
		return nil, fmt.Errorf("%w: plugin %q", ErrUnsupportedPlugin, plugType)
	}
	if !spec.ForExport {
		if localAddr, ok := plug["localAddr"].(string); ok && strings.TrimSpace(localAddr) != "" {
			if err := ValidateLocalAddr(localAddr); err != nil {
				return nil, fmt.Errorf("proxy %s plugin.localAddr: %w", name, err)
			}
		}
		if plugType == v1.PluginStaticFile {
			lp, _ := plug["localPath"].(string)
			if !filepath.IsAbs(strings.TrimSpace(lp)) {
				return nil, fmt.Errorf("%w: static_file plugin localPath must be an absolute path", ErrInvalidConfig)
			}
		}
		if crtPath, ok := plug["crtPath"].(string); ok && strings.TrimSpace(crtPath) != "" && isPEM(crtPath) {
			if err := ValidatePublicCertificatePEM(crtPath); err != nil {
				return nil, fmt.Errorf("proxy %s plugin.crtPath: %w: %v", name, ErrInvalidConfig, err)
			}
		}
	}
	if spec.PluginPassword != "" {
		plug["httpPassword"] = spec.PluginPassword
	}
	if spec.PluginTLSKey != "" && (plugType == v1.PluginHTTPS2HTTP || plugType == v1.PluginHTTPS2HTTPS || plugType == v1.PluginTLS2Raw) {
		plug["keyPath"] = spec.PluginTLSKey
	}
	return plug, nil
}

func validateBuiltProxyTargets(name string, cfg v1.ProxyConfigurer) error {
	base := cfg.GetBaseConfig()
	if base == nil {
		return nil
	}
	if err := ValidateLocalTargetHost(base.LocalIP); err != nil {
		return fmt.Errorf("proxy %s local_ip: %w", name, err)
	}
	switch opt := base.Plugin.ClientPluginOptions.(type) {
	case *v1.HTTP2HTTPSPluginOptions:
		if err := ValidateLocalAddr(opt.LocalAddr); err != nil {
			return fmt.Errorf("proxy %s plugin.localAddr: %w", name, err)
		}
	case *v1.HTTP2HTTPPluginOptions:
		if err := ValidateLocalAddr(opt.LocalAddr); err != nil {
			return fmt.Errorf("proxy %s plugin.localAddr: %w", name, err)
		}
	case *v1.HTTPS2HTTPPluginOptions:
		if err := ValidateLocalAddr(opt.LocalAddr); err != nil {
			return fmt.Errorf("proxy %s plugin.localAddr: %w", name, err)
		}
	case *v1.HTTPS2HTTPSPluginOptions:
		if err := ValidateLocalAddr(opt.LocalAddr); err != nil {
			return fmt.Errorf("proxy %s plugin.localAddr: %w", name, err)
		}
	case *v1.TLS2RawPluginOptions:
		if err := ValidateLocalAddr(opt.LocalAddr); err != nil {
			return fmt.Errorf("proxy %s plugin.localAddr: %w", name, err)
		}
	case *v1.StaticFilePluginOptions:
		if !filepath.IsAbs(strings.TrimSpace(opt.LocalPath)) {
			return fmt.Errorf("%w: static_file plugin localPath must be an absolute path", ErrInvalidConfig)
		}
	case *v1.HTTPProxyPluginOptions, *v1.Socks5PluginOptions:
		return fmt.Errorf("%w: plugin %q", ErrUnsupportedPlugin, base.Plugin.Type)
	}
	return nil
}

// VisitorSpec 描述一条待组装为 frp VisitorConfigurer 的访问者输入。
type VisitorSpec struct {
	ID                string
	Name              string // 裸 name
	VisitorType       string
	ServerName        string
	ServerUser        string
	SecretKey         string // 仅内存注入
	BindAddr          string
	BindPort          int
	KeepTunnelOpen    bool
	FallbackToName    string // 已解析为目标访问者的裸 name
	FallbackTimeoutMs int
	Transport         map[string]any
	ForExport         bool
}

// BuildVisitorConfig 将 VisitorSpec 组装并校验为 frp v1.VisitorConfigurer（使用裸 Name）。
func BuildVisitorConfig(spec VisitorSpec) (v1.VisitorConfigurer, error) {
	vType := strings.ToLower(strings.TrimSpace(spec.VisitorType))
	if !AllStoredVisitorTypes[vType] {
		return nil, fmt.Errorf("%w: unsupported visitor type %q", ErrInvalidConfig, vType)
	}
	if !spec.ForExport && !AllowedRuntimeVisitorTypes[vType] {
		return nil, fmt.Errorf("%w: visitor type %q", ErrUnsupportedProxyType, vType)
	}
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: visitor name is required", ErrInvalidConfig)
	}
	bindAddr := strings.TrimSpace(spec.BindAddr)
	if bindAddr == "" {
		bindAddr = "127.0.0.1"
	}
	if !spec.ForExport {
		if err := ValidateLocalTargetHost(bindAddr); err != nil {
			return nil, fmt.Errorf("visitor %s bind_addr: %w", name, err)
		}
	}

	data := map[string]any{
		"name":       name,
		"type":       vType,
		"serverName": strings.TrimSpace(spec.ServerName),
		"secretKey":  spec.SecretKey,
		"bindAddr":   bindAddr,
		"bindPort":   spec.BindPort,
	}
	if strings.TrimSpace(spec.ServerUser) != "" {
		data["serverUser"] = strings.TrimSpace(spec.ServerUser)
	}
	if len(spec.Transport) > 0 {
		tr, err := CanonicalizeTransportMap(spec.Transport)
		if err != nil {
			return nil, fmt.Errorf("visitor %s transport: %w", name, err)
		}
		if len(tr) > 0 {
			data["transport"] = tr
		}
	}
	if vType == "xtcp" {
		data["keepTunnelOpen"] = spec.KeepTunnelOpen
		if strings.TrimSpace(spec.FallbackToName) != "" {
			data["fallbackTo"] = strings.TrimSpace(spec.FallbackToName)
			if spec.FallbackTimeoutMs > 0 {
				data["fallbackTimeoutMs"] = spec.FallbackTimeoutMs
			}
		}
	}

	jsonBytes, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("marshal visitor %s: %w", name, err)
	}
	cfg := v1.NewVisitorConfigurerByType(v1.VisitorType(vType))
	if cfg == nil {
		return nil, fmt.Errorf("%w: unsupported visitor type %q", ErrInvalidConfig, vType)
	}
	if err := json.Unmarshal(jsonBytes, cfg); err != nil {
		return nil, fmt.Errorf("visitor %s: %w", name, err)
	}
	cfg.Complete()
	if !spec.ForExport {
		if base := cfg.GetBaseConfig(); base != nil {
			if err := ValidateLocalTargetHost(base.BindAddr); err != nil {
				return nil, fmt.Errorf("visitor %s bind_addr: %w", name, err)
			}
		}
	}
	if err := validation.ValidateVisitorConfigurer(cfg); err != nil {
		return nil, fmt.Errorf("%w: visitor %s: %v", ErrInvalidConfig, name, err)
	}
	return cfg, nil
}

func copyStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if k != "" {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isEmptyOption(v any) bool {
	if v == nil {
		return true
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x) == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	default:
		return false
	}
}
