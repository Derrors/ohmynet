// Ported and adapted from Derrors/podux@b8b12a47085c (Apache-2.0):
//   - internal/application/importer/normalize.go
//   - internal/application/importer/service.go
package tunnel

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"

	"github.com/pelletier/go-toml/v2"
)

// ==================== TOML 解析模型 ====================

type tomlFrpClientConfig struct {
	ServerAddr string              `toml:"serverAddr"`
	ServerPort int                 `toml:"serverPort"`
	User       string              `toml:"user"`
	DNSServer  string              `toml:"dnsServer"`
	Auth       tomlAuthConfig      `toml:"auth"`
	Log        tomlLogConfig       `toml:"log"`
	Transport  tomlTransportConfig `toml:"transport"`
	Metadatas  map[string]string   `toml:"metadatas"`
	Proxies    []tomlProxyConfig   `toml:"proxies"`
	Visitors   []tomlVisitorConfig `toml:"visitors"`
}

type tomlAuthConfig struct {
	Method           string         `toml:"method"`
	Token            string         `toml:"token"`
	AdditionalScopes []string       `toml:"additionalScopes"`
	OIDC             tomlOIDCConfig `toml:"oidc"`
}

type tomlOIDCConfig struct {
	ClientID                 string            `toml:"clientID"`
	ClientSecret             string            `toml:"clientSecret"`
	Audience                 string            `toml:"audience"`
	Scope                    string            `toml:"scope"`
	TokenEndpointURL         string            `toml:"tokenEndpointURL"`
	AdditionalEndpointParams map[string]string `toml:"additionalEndpointParams"`
	TrustedCaFile            string            `toml:"trustedCaFile"`
	InsecureSkipVerify       bool              `toml:"insecureSkipVerify"`
}

type tomlLogConfig struct {
	Level   string `toml:"level"`
	MaxDays int64  `toml:"maxDays"`
}

type tomlTransportConfig struct {
	Protocol                string        `toml:"protocol"`
	ProxyURL                string        `toml:"proxyURL"`
	TCPMux                  *bool         `toml:"tcpMux"`
	TCPMuxKeepaliveInterval int64         `toml:"tcpMuxKeepaliveInterval"`
	DialServerTimeout       int64         `toml:"dialServerTimeout"`
	DialServerKeepalive     int64         `toml:"dialServerKeepalive"`
	HeartbeatInterval       int64         `toml:"heartbeatInterval"`
	HeartbeatTimeout        int64         `toml:"heartbeatTimeout"`
	PoolCount               int           `toml:"poolCount"`
	TLS                     tomlTLSConfig `toml:"tls"`
}

type tomlTLSConfig struct {
	Enable                    *bool  `toml:"enable"`
	DisableCustomTLSFirstByte *bool  `toml:"disableCustomTLSFirstByte"`
	ServerName                string `toml:"serverName"`
	CertFile                  string `toml:"certFile"`
	KeyFile                   string `toml:"keyFile"`
	TrustedCaFile             string `toml:"trustedCaFile"`
}

type tomlProxyConfig struct {
	Name          string         `toml:"name"`
	Type          string         `toml:"type"`
	LocalIP       string         `toml:"localIP"`
	LocalPort     int            `toml:"localPort"`
	RemotePort    int            `toml:"remotePort"`
	Subdomain     string         `toml:"subdomain"`
	CustomDomains []string       `toml:"customDomains"`
	Transport     map[string]any `toml:"transport"`
	SecretKey     string         `toml:"secretKey"`
	AllowUsers    []string       `toml:"allowUsers"`
	HealthCheck   map[string]any `toml:"healthCheck"`
	Plugin        map[string]any `toml:"plugin"`

	// 存入 frp_proxies.options（httpPassword 拆入密钥库 http_password，绝不写进 options JSON）
	Locations         []string       `toml:"locations"`
	HTTPUser          string         `toml:"httpUser"`
	HTTPPassword      string         `toml:"httpPassword"`
	HostHeaderRewrite string         `toml:"hostHeaderRewrite"`
	RequestHeaders    map[string]any `toml:"requestHeaders"`
	ResponseHeaders   map[string]any `toml:"responseHeaders"`
	RouteByHTTPUser   string         `toml:"routeByHTTPUser"`
	Multiplexer       string         `toml:"multiplexer"`
	LoadBalancer      map[string]any `toml:"loadBalancer"`
}

type tomlVisitorConfig struct {
	Name              string         `toml:"name"`
	Type              string         `toml:"type"`
	ServerName        string         `toml:"serverName"`
	ServerUser        string         `toml:"serverUser"`
	SecretKey         string         `toml:"secretKey"`
	BindAddr          string         `toml:"bindAddr"`
	BindPort          int            `toml:"bindPort"`
	KeepTunnelOpen    bool           `toml:"keepTunnelOpen"`
	FallbackTo        string         `toml:"fallbackTo"`
	FallbackTimeoutMs int            `toml:"fallbackTimeoutMs"`
	Transport         map[string]any `toml:"transport"`
}

// ==================== 内部解析产物（仅内存持有待入库凭据，绝不通过 Preview 返回） ====================

type parsedImportBundle struct {
	format   string
	server   parsedImportServer
	proxies  []parsedImportProxy
	visitors []parsedImportVisitor
	warnings []ImportWarning
}

type parsedImportServer struct {
	name           string
	serverAddr     string
	serverPort     int
	user           string
	authMethod     string
	authSecretVal  string // 待写入 secrets（kind=frp）的明文
	authConfig     map[string]any
	transport      frpengine.TransportSpec
	logConfig      frpengine.LogSpec
	metadatas      map[string]string
	tlsClientCert  string
	tlsClientKey   string // 待写入 secrets（kind=frp）的私钥 PEM
	tlsTrustedCA   string
	willDisable    bool
	disableReasons []string
	willReject     bool
	rejectReasons  []string
	secretFields   []string
}

type parsedImportProxy struct {
	name              string
	originalName      string
	proxyType         string
	localIP           string
	localPort         int
	remotePort        int
	subdomain         string
	customDomains     []string
	transport         map[string]any
	plugin            map[string]any
	allowUsers        []string
	healthCheck       map[string]any
	options           map[string]any
	secretKeyVal      string
	httpPasswordVal   string
	pluginPasswordVal string
	pluginTLSKeyVal   string
	pluginType        string
	willDisable       bool
	disableReasons    []string
	willReject        bool
	rejectReasons     []string
	secretFields      []string
}

type parsedImportVisitor struct {
	name               string
	originalName       string
	visitorType        string
	serverName         string
	originalServerName string
	serverUser         string
	secretKeyVal       string
	bindAddr           string
	bindPort           int
	keepTunnelOpen     bool
	fallbackTo         string // 已去后缀的目标访问者裸名
	fallbackTimeoutMs  int
	transport          map[string]any
	willDisable        bool
	disableReasons     []string
	willReject         bool
	rejectReasons      []string
	secretFields       []string
}

type importWarningCollector struct {
	items []ImportWarning
}

func (c *importWarningCollector) add(code, target, detail string) {
	for _, w := range c.items {
		if w.Code == code && w.Target == target && w.Detail == detail {
			return
		}
	}
	c.items = append(c.items, ImportWarning{Code: code, Target: target, Detail: detail})
}

// ==================== TOML 规整、校验与转换 ====================

func parseTomlToBundle(format string, tomlBytes []byte, zipCerts map[string]string) (*parsedImportBundle, error) {
	var cfg tomlFrpClientConfig
	if err := toml.Unmarshal(tomlBytes, &cfg); err != nil {
		return nil, fmt.Errorf("%w: TOML parse failed: %v", ErrInvalidInput, err)
	}

	warns := &importWarningCollector{}
	srv, err := parseImportedServerSection(&cfg, zipCerts, warns)
	if err != nil {
		return nil, err
	}

	// 只有当文件中所有有效代理名和访问者名都带 podux "-<15位ID>" 后缀时才整体剥离，避免把用户自定义名误剥成重名或断连
	shouldStripPodux, anyMatchedPodux := detectPoduxSuffixConvention(cfg.Proxies, cfg.Visitors)
	if !shouldStripPodux && anyMatchedPodux {
		warns.add(WarnPoduxSuffixKept, srv.name, "mixed naming detected (not all proxies/visitors carry podux ID suffix); kept original names without stripping")
	}

	proxies, err := parseImportedProxies(cfg.Proxies, shouldStripPodux, zipCerts, warns)
	if err != nil {
		return nil, err
	}

	visitors, err := parseImportedVisitors(cfg.Visitors, shouldStripPodux, warns)
	if err != nil {
		return nil, err
	}

	return &parsedImportBundle{
		format:   format,
		server:   srv,
		proxies:  proxies,
		visitors: visitors,
		warnings: warns.items,
	}, nil
}

func parseImportedServerSection(cfg *tomlFrpClientConfig, zipCerts map[string]string, warns *importWarningCollector) (parsedImportServer, error) {
	// 基础字段规整（移植自 podux normalize.go）
	cfg.ServerAddr = strings.TrimSpace(cfg.ServerAddr)
	if cfg.ServerAddr == "" {
		return parsedImportServer{}, fmt.Errorf("%w: serverAddr is required", ErrInvalidInput)
	}
	if cfg.ServerPort == 0 {
		cfg.ServerPort = 7000
	}
	if cfg.ServerPort < 1 || cfg.ServerPort > 65535 {
		return parsedImportServer{}, fmt.Errorf("%w: invalid serverPort %d", ErrInvalidInput, cfg.ServerPort)
	}

	am := strings.ToLower(strings.TrimSpace(cfg.Auth.Method))
	switch am {
	case "":
		am = "token"
	case "none":
		// podux 回归不变量：auth.method = "none" 不得复活休眠的 auth.token！
		cfg.Auth.Token = ""
		cfg.Auth.OIDC.ClientSecret = ""
	case "token", "oidc":
	default:
		return parsedImportServer{}, fmt.Errorf("%w: unsupported auth.method %q", ErrInvalidInput, cfg.Auth.Method)
	}

	proto := strings.ToLower(strings.TrimSpace(cfg.Transport.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	if !frpengine.AllStoredProtocols[proto] {
		return parsedImportServer{}, fmt.Errorf("%w: unsupported transport.protocol %q", ErrInvalidInput, proto)
	}

	if cfg.Log.Level == "" {
		cfg.Log.Level = "info"
	}
	if cfg.Log.MaxDays <= 0 {
		cfg.Log.MaxDays = 3
	}

	srv := parsedImportServer{
		name:       fmt.Sprintf("%s:%d", cfg.ServerAddr, cfg.ServerPort),
		serverAddr: cfg.ServerAddr,
		serverPort: cfg.ServerPort,
		user:       strings.TrimSpace(cfg.User),
		authMethod: am,
		authConfig: map[string]any{},
		logConfig: frpengine.LogSpec{
			Level:   cfg.Log.Level,
			MaxDays: cfg.Log.MaxDays,
		},
		metadatas: cfg.Metadatas,
	}
	if srv.metadatas == nil {
		srv.metadatas = map[string]string{}
	}

	// TLS 默认 enable=true（与 frp v0.72.1 及 podux 一致）
	tlsEnable := true
	if cfg.Transport.TLS.Enable != nil {
		tlsEnable = *cfg.Transport.TLS.Enable
	}
	srv.transport = frpengine.TransportSpec{
		Protocol:                proto,
		TCPMux:                  cfg.Transport.TCPMux,
		TCPMuxKeepaliveInterval: cfg.Transport.TCPMuxKeepaliveInterval,
		DialServerTimeout:       cfg.Transport.DialServerTimeout,
		DialServerKeepAlive:     cfg.Transport.DialServerKeepalive,
		HeartbeatInterval:       cfg.Transport.HeartbeatInterval,
		HeartbeatTimeout:        cfg.Transport.HeartbeatTimeout,
		PoolCount:               cfg.Transport.PoolCount,
		TLS: frpengine.TLSTransport{
			Enable:                    &tlsEnable,
			DisableCustomTLSFirstByte: cfg.Transport.TLS.DisableCustomTLSFirstByte,
			ServerName:                strings.TrimSpace(cfg.Transport.TLS.ServerName),
		},
	}

	applyImportedServerRuntimeFlags(cfg, proto, am, &srv, warns)
	applyImportedServerAuth(cfg, am, zipCerts, &srv, warns)
	applyImportedServerTLS(cfg, zipCerts, &srv, warns)

	// 在预览阶段即用存储层同一规则检查 server JSON 字段（metadatas、auth_config），绝不静默丢弃、绝不明文入库
	if err := checkNoPlaintextSecretsInJSON("auth_config", srv.authConfig); err != nil {
		srv.willReject = true
		srv.rejectReasons = append(srv.rejectReasons, err.Error())
		warns.add(WarnObjectRejected, srv.name, err.Error())
	}
	if err := checkNoPlaintextSecretsInJSON("metadatas", stringMapToAny(srv.metadatas)); err != nil {
		srv.willReject = true
		srv.rejectReasons = append(srv.rejectReasons, err.Error())
		warns.add(WarnObjectRejected, srv.name, err.Error())
	}
	return srv, nil
}

func applyImportedServerRuntimeFlags(cfg *tomlFrpClientConfig, proto, am string, srv *parsedImportServer, warns *importWarningCollector) {
	if !frpengine.AllowedRuntimeProtocols[proto] {
		reason := fmt.Sprintf("transport.protocol %q is disabled at runtime (cannot bind physical egress)", proto)
		srv.willDisable = true
		srv.disableReasons = append(srv.disableReasons, reason)
		warns.add(WarnUnsupportedProtocol, srv.name, reason)
	}
	if !frpengine.AllowedRuntimeAuthMethods[am] {
		reason := fmt.Sprintf("auth.method %q is disabled at runtime (uses unbound http.DefaultClient)", am)
		srv.willDisable = true
		srv.disableReasons = append(srv.disableReasons, reason)
		warns.add(WarnUnsupportedAuthMethod, srv.name, reason)
	}
	if strings.TrimSpace(cfg.Transport.ProxyURL) != "" {
		reason := "transport.proxyURL is forbidden and was stripped"
		srv.willDisable = true
		srv.disableReasons = append(srv.disableReasons, reason)
		warns.add(WarnProxyURLStripped, srv.name, reason)
	}
	if strings.TrimSpace(cfg.DNSServer) != "" {
		reason := "dnsServer is forbidden (ohmynet uses netx.Resolver) and was stripped"
		srv.willDisable = true
		srv.disableReasons = append(srv.disableReasons, reason)
		warns.add(WarnDNSServerStripped, srv.name, reason)
	}
}

func applyImportedServerAuth(cfg *tomlFrpClientConfig, am string, zipCerts map[string]string, srv *parsedImportServer, warns *importWarningCollector) {
	// 提取服务器认证配置与凭据（不回显）
	if len(cfg.Auth.AdditionalScopes) > 0 {
		srv.authConfig["additional_scopes"] = cfg.Auth.AdditionalScopes
	}
	if am == "token" {
		if tok := cleanImportedSecret(cfg.Auth.Token); tok != "" {
			srv.authSecretVal = tok
			srv.secretFields = append(srv.secretFields, "auth_secret")
		}
		return
	}
	if am != "oidc" {
		return
	}
	if cfg.Auth.OIDC.ClientID != "" {
		srv.authConfig["oidc_client_id"] = cfg.Auth.OIDC.ClientID
	}
	if cfg.Auth.OIDC.Audience != "" {
		srv.authConfig["oidc_audience"] = cfg.Auth.OIDC.Audience
	}
	if cfg.Auth.OIDC.Scope != "" {
		srv.authConfig["oidc_scope"] = cfg.Auth.OIDC.Scope
	}
	if cfg.Auth.OIDC.TokenEndpointURL != "" {
		srv.authConfig["oidc_token_endpoint_url"] = cfg.Auth.OIDC.TokenEndpointURL
	}
	if len(cfg.Auth.OIDC.AdditionalEndpointParams) > 0 {
		srv.authConfig["oidc_additional_params"] = cfg.Auth.OIDC.AdditionalEndpointParams
	}
	if cfg.Auth.OIDC.InsecureSkipVerify {
		srv.authConfig["oidc_insecure_skip_verify"] = true
	}
	if ca, ignored, invalidErr := resolveImportedPEM(cfg.Auth.OIDC.TrustedCaFile, zipCerts, false); invalidErr != nil {
		reason := fmt.Sprintf("auth.oidc.trustedCaFile: %v", invalidErr)
		srv.willReject = true
		srv.rejectReasons = append(srv.rejectReasons, reason)
		warns.add(WarnObjectRejected, srv.name, reason)
	} else if ignored {
		warns.add(WarnTLSFilePathIgnored, srv.name, "auth.oidc.trustedCaFile file path ignored")
	} else if ca != "" {
		srv.authConfig["oidc_trusted_ca"] = ca
	}
	if sec := cleanImportedSecret(cfg.Auth.OIDC.ClientSecret); sec != "" {
		srv.authSecretVal = sec
		srv.secretFields = append(srv.secretFields, "auth_secret")
	}
}

func applyImportedServerTLS(cfg *tomlFrpClientConfig, zipCerts map[string]string, srv *parsedImportServer, warns *importWarningCollector) {
	// 服务器 TLS 证书与私钥（私钥仅进入密钥库，不落明文字段；zip 与内联 PEM 同等校验 CERTIFICATE 块）
	if certPEM, ignored, invalidErr := resolveImportedPEM(cfg.Transport.TLS.CertFile, zipCerts, false); invalidErr != nil {
		reason := fmt.Sprintf("transport.tls.certFile: %v", invalidErr)
		srv.willReject = true
		srv.rejectReasons = append(srv.rejectReasons, reason)
		warns.add(WarnObjectRejected, srv.name, reason)
	} else if ignored {
		warns.add(WarnTLSFilePathIgnored, srv.name, "transport.tls.certFile file path ignored")
	} else {
		srv.tlsClientCert = certPEM
	}
	if keyPEM, ignored, invalidErr := resolveImportedPEM(cfg.Transport.TLS.KeyFile, zipCerts, true); invalidErr != nil {
		reason := fmt.Sprintf("transport.tls.keyFile: %v", invalidErr)
		srv.willReject = true
		srv.rejectReasons = append(srv.rejectReasons, reason)
		warns.add(WarnObjectRejected, srv.name, reason)
	} else if ignored {
		warns.add(WarnTLSFilePathIgnored, srv.name, "transport.tls.keyFile file path ignored")
	} else if keyPEM != "" {
		srv.tlsClientKey = keyPEM
		srv.secretFields = append(srv.secretFields, "tls_client_key")
	}
	if caPEM, ignored, invalidErr := resolveImportedPEM(cfg.Transport.TLS.TrustedCaFile, zipCerts, false); invalidErr != nil {
		reason := fmt.Sprintf("transport.tls.trustedCaFile: %v", invalidErr)
		srv.willReject = true
		srv.rejectReasons = append(srv.rejectReasons, reason)
		warns.add(WarnObjectRejected, srv.name, reason)
	} else if ignored {
		warns.add(WarnTLSFilePathIgnored, srv.name, "transport.tls.trustedCaFile file path ignored")
	} else {
		srv.tlsTrustedCA = caPEM
	}

	// TLS 开启（含 wss）但无 CA 时，导入设为 disabled 并提示需要补充 CA 或显式选择不校验；绝不替用户开启不校验。
	if isServerTLSEnabled(srv.transport) && strings.TrimSpace(srv.tlsTrustedCA) == "" && !srv.willReject {
		reason := "未提供 frps CA，无法校验证书；需要补充 CA，或显式选择不校验"
		srv.willDisable = true
		srv.disableReasons = append(srv.disableReasons, reason)
		warns.add(WarnTLSCAMissing, srv.name, reason)
	}
}

// parseImportedProxies 解析代理列表（含 podux 后缀剥离、重名检测、运行期禁用项与明文密钥检查）。
func parseImportedProxies(rawProxies []tomlProxyConfig, shouldStripPodux bool, zipCerts map[string]string, warns *importWarningCollector) ([]parsedImportProxy, error) {
	seenProxyNames := map[string]bool{}
	proxies := make([]parsedImportProxy, 0, len(rawProxies))
	for _, p := range rawProxies {
		pp, skip, err := parseSingleImportProxy(p, shouldStripPodux, seenProxyNames, zipCerts, warns)
		if err != nil {
			return nil, err
		}
		if skip {
			continue
		}
		proxies = append(proxies, pp)
	}
	return proxies, nil
}

func parseSingleImportProxy(
	p tomlProxyConfig,
	shouldStripPodux bool,
	seenProxyNames map[string]bool,
	zipCerts map[string]string,
	warns *importWarningCollector,
) (parsedImportProxy, bool, error) {
	pType := strings.ToLower(strings.TrimSpace(p.Type))
	if pType == "" {
		pType = "tcp"
	}
	if !frpengine.AllStoredProxyTypes[pType] {
		warns.add(WarnUnsupportedProxySkipped, p.Name, fmt.Sprintf("unsupported proxy type %q skipped", pType))
		return parsedImportProxy{}, true, nil
	}
	rawName := strings.TrimSpace(p.Name)
	if rawName == "" {
		return parsedImportProxy{}, false, fmt.Errorf("%w: proxy name is required", ErrInvalidInput)
	}
	cleanName, stripped := rawName, false
	if shouldStripPodux {
		cleanName, stripped = stripPoduxSuffix(rawName)
		if stripped {
			warns.add(WarnPoduxSuffixStripped, cleanName, fmt.Sprintf("stripped podux ID suffix from proxy %q", rawName))
		}
	}
	if seenProxyNames[cleanName] {
		return parsedImportProxy{}, false, fmt.Errorf("%w: duplicate proxy name %q in imported configuration", ErrInvalidInput, cleanName)
	}
	seenProxyNames[cleanName] = true

	// 用 frp 原生校验验证基本字段合法性（跳过暂存路径证书）
	if err := validateImportedProxyStruct(pType, p); err != nil {
		return parsedImportProxy{}, false, fmt.Errorf("%w: invalid imported proxy %q: %v", ErrInvalidInput, cleanName, err)
	}

	pp := parsedImportProxy{
		name:          cleanName,
		proxyType:     pType,
		localIP:       strings.TrimSpace(p.LocalIP),
		localPort:     p.LocalPort,
		remotePort:    p.RemotePort,
		subdomain:     strings.TrimSpace(p.Subdomain),
		customDomains: nonNilStrings(p.CustomDomains),
		transport:     clonePlainMap(p.Transport),
		allowUsers:    nonNilStrings(p.AllowUsers),
		healthCheck:   clonePlainMap(p.HealthCheck),
		options:       map[string]any{},
		plugin:        map[string]any{},
	}
	if stripped {
		pp.originalName = rawName
	}

	extractImportedProxyOptions(p, &pp)
	applyImportedProxyPlugin(p.Plugin, cleanName, zipCerts, &pp, warns)
	checkImportedProxyPolicies(pType, cleanName, &pp, warns)
	return pp, false, nil
}

func extractImportedProxyOptions(p tomlProxyConfig, pp *parsedImportProxy) {
	// 分离 options 与 httpPassword（绝不将 httpPassword 写入 options JSON）
	if len(p.Locations) > 0 {
		pp.options["locations"] = p.Locations
	}
	if p.HTTPUser != "" {
		pp.options["httpUser"] = p.HTTPUser
	}
	if pwd := cleanImportedSecret(p.HTTPPassword); pwd != "" {
		pp.httpPasswordVal = pwd
		pp.secretFields = append(pp.secretFields, "http_password")
	}
	if p.HostHeaderRewrite != "" {
		pp.options["hostHeaderRewrite"] = p.HostHeaderRewrite
	}
	if len(p.RequestHeaders) > 0 {
		pp.options["requestHeaders"] = p.RequestHeaders
	}
	if len(p.ResponseHeaders) > 0 {
		pp.options["responseHeaders"] = p.ResponseHeaders
	}
	if p.RouteByHTTPUser != "" {
		pp.options["routeByHTTPUser"] = p.RouteByHTTPUser
	}
	if p.Multiplexer != "" {
		pp.options["multiplexer"] = p.Multiplexer
	}
	if len(p.LoadBalancer) > 0 {
		pp.options["loadBalancer"] = p.LoadBalancer
	}
	if sk := cleanImportedSecret(p.SecretKey); sk != "" {
		pp.secretKeyVal = sk
		pp.secretFields = append(pp.secretFields, "secret_key")
	}
}

// applyImportedProxyPlugin 先按不区分大小写/下划线规整 plugin 键名，再提取密钥库字段并保留未知字段供明文守卫拦截。
func applyImportedProxyPlugin(rawPlugin map[string]any, cleanName string, zipCerts map[string]string, pp *parsedImportProxy, warns *importWarningCollector) {
	if len(rawPlugin) == 0 {
		return
	}
	canonPlug, cerr := frpengine.CanonicalizePluginMap(rawPlugin)
	if cerr != nil {
		reason := fmt.Sprintf("plugin: %v", cerr)
		pp.willReject = true
		pp.rejectReasons = append(pp.rejectReasons, reason)
		warns.add(WarnObjectRejected, cleanName, reason)
		return
	}
	for k, v := range canonPlug {
		switch k {
		case "type":
			if s, ok := v.(string); ok {
				pp.pluginType = strings.ToLower(strings.TrimSpace(s))
				pp.plugin["type"] = pp.pluginType
			}
		case "httpPassword":
			if s, ok := v.(string); ok {
				if pwd := cleanImportedSecret(s); pwd != "" {
					pp.pluginPasswordVal = pwd
					pp.secretFields = append(pp.secretFields, "plugin_password")
				}
			}
		case "keyPath":
			if s, ok := v.(string); ok {
				if keyPEM, ignored, invalidErr := resolveImportedPEM(s, zipCerts, true); invalidErr != nil {
					reason := fmt.Sprintf("plugin.keyPath: %v", invalidErr)
					pp.willReject = true
					pp.rejectReasons = append(pp.rejectReasons, reason)
					warns.add(WarnObjectRejected, cleanName, reason)
				} else if ignored {
					warns.add(WarnTLSFilePathIgnored, cleanName, "plugin.keyPath file path ignored")
				} else if keyPEM != "" {
					pp.pluginTLSKeyVal = keyPEM
					pp.secretFields = append(pp.secretFields, "plugin_tls_key")
				}
			}
		case "crtPath":
			if s, ok := v.(string); ok {
				if crtPEM, ignored, invalidErr := resolveImportedPEM(s, zipCerts, false); invalidErr != nil {
					reason := fmt.Sprintf("plugin.crtPath: %v", invalidErr)
					pp.willReject = true
					pp.rejectReasons = append(pp.rejectReasons, reason)
					warns.add(WarnObjectRejected, cleanName, reason)
				} else if ignored {
					warns.add(WarnTLSFilePathIgnored, cleanName, "plugin.crtPath file path ignored")
				} else if crtPEM != "" {
					pp.plugin["crtPath"] = crtPEM
				}
			}
		default:
			// 不再静默丢弃未知凭据键，交由下方明文守卫显式拒绝该代理并在预览中列出原因
			pp.plugin[k] = v
		}
	}
}

// checkImportedProxyPolicies 执行运行期禁用项、插件目标字面量检测与代理 JSON 明文凭据校验。
func checkImportedProxyPolicies(pType, cleanName string, pp *parsedImportProxy, warns *importWarningCollector) {
	if !frpengine.AllowedRuntimeProxyTypes[pType] {
		reason := fmt.Sprintf("proxy type %q is disabled at runtime", pType)
		pp.willDisable = true
		pp.disableReasons = append(pp.disableReasons, reason)
		warns.add(WarnUnsupportedProxyType, cleanName, reason)
	}
	if pp.localIP != "" {
		if err := frpengine.ValidateLocalTargetHost(pp.localIP); err != nil {
			reason := fmt.Sprintf("local_ip %q rejected (must be IP literal or localhost)", pp.localIP)
			pp.willDisable = true
			pp.disableReasons = append(pp.disableReasons, reason)
			warns.add(WarnHostnameLocalTarget, cleanName, reason)
		}
	}
	if pp.pluginType != "" && !frpengine.AllowedRuntimePlugins[pp.pluginType] {
		reason := fmt.Sprintf("plugin %q is disabled at runtime (unbound outbound forward proxy)", pp.pluginType)
		pp.willDisable = true
		pp.disableReasons = append(pp.disableReasons, reason)
		warns.add(WarnUnsupportedPlugin, cleanName, reason)
	}
	if rawAddr, ok := pp.plugin["localAddr"].(string); ok && strings.TrimSpace(rawAddr) != "" {
		if err := frpengine.ValidateLocalAddr(rawAddr); err != nil {
			reason := fmt.Sprintf("plugin.localAddr %q rejected (must be IP literal or localhost)", rawAddr)
			pp.willDisable = true
			pp.disableReasons = append(pp.disableReasons, reason)
			warns.add(WarnHostnameLocalTarget, cleanName, reason)
		}
	}
	if pp.pluginType == "static_file" {
		lp, _ := pp.plugin["localPath"].(string)
		if strings.TrimSpace(lp) == "" || !filepath.IsAbs(strings.TrimSpace(lp)) {
			reason := "static_file localPath must be an absolute path"
			pp.willDisable = true
			pp.disableReasons = append(pp.disableReasons, reason)
			warns.add(WarnRelativeStaticFilePath, cleanName, reason)
		}
	}

	// 在预览阶段即用与 API 相同的明文凭据规则校验代理 JSON 字段，未通过的对象标记拒绝并在预览说明原因
	for _, pair := range []struct {
		field string
		val   map[string]any
	}{
		{"transport", pp.transport},
		{"plugin", pp.plugin},
		{"health_check", pp.healthCheck},
		{"options", pp.options},
	} {
		if err := checkNoPlaintextSecretsInJSON(pair.field, pair.val); err != nil {
			pp.willReject = true
			pp.rejectReasons = append(pp.rejectReasons, err.Error())
			warns.add(WarnObjectRejected, cleanName, err.Error())
		}
	}
}

// parseImportedVisitors 解析访问者列表（与代理共享同一剥离判定）。
func parseImportedVisitors(rawVisitors []tomlVisitorConfig, shouldStripPodux bool, warns *importWarningCollector) ([]parsedImportVisitor, error) {
	seenVisitorNames := map[string]bool{}
	visitors := make([]parsedImportVisitor, 0, len(rawVisitors))
	for _, v := range rawVisitors {
		vType := strings.ToLower(strings.TrimSpace(v.Type))
		if !frpengine.AllStoredVisitorTypes[vType] {
			warns.add(WarnUnsupportedVisitorSkipped, v.Name, fmt.Sprintf("unsupported visitor type %q skipped", v.Type))
			continue
		}
		rawName := strings.TrimSpace(v.Name)
		if rawName == "" {
			return nil, fmt.Errorf("%w: visitor name is required", ErrInvalidInput)
		}
		cleanName, strippedName := rawName, false
		cleanServerName, strippedSrvName := strings.TrimSpace(v.ServerName), false
		cleanFallback := strings.TrimSpace(v.FallbackTo)
		if shouldStripPodux {
			cleanName, strippedName = stripPoduxSuffix(rawName)
			if strippedName {
				warns.add(WarnPoduxSuffixStripped, cleanName, fmt.Sprintf("stripped podux ID suffix from visitor %q", rawName))
			}
			cleanServerName, strippedSrvName = stripPoduxSuffix(v.ServerName)
			if strippedSrvName {
				warns.add(WarnPoduxSuffixStripped, cleanName, fmt.Sprintf("stripped podux ID suffix from visitor serverName %q", v.ServerName))
			}
			cleanFallback, _ = stripPoduxSuffix(v.FallbackTo)
		}
		if seenVisitorNames[cleanName] {
			return nil, fmt.Errorf("%w: duplicate visitor name %q in imported configuration", ErrInvalidInput, cleanName)
		}
		seenVisitorNames[cleanName] = true

		pv := parsedImportVisitor{
			name:              cleanName,
			visitorType:       vType,
			serverName:        cleanServerName,
			serverUser:        strings.TrimSpace(v.ServerUser),
			bindAddr:          strings.TrimSpace(v.BindAddr),
			bindPort:          v.BindPort,
			keepTunnelOpen:    v.KeepTunnelOpen,
			fallbackTo:        cleanFallback,
			fallbackTimeoutMs: v.FallbackTimeoutMs,
			transport:         clonePlainMap(v.Transport),
		}
		if strippedName {
			pv.originalName = rawName
		}
		if strippedSrvName {
			pv.originalServerName = strings.TrimSpace(v.ServerName)
		}
		if sk := cleanImportedSecret(v.SecretKey); sk != "" {
			pv.secretKeyVal = sk
			pv.secretFields = append(pv.secretFields, "secret_key")
		}
		if !frpengine.AllowedRuntimeVisitorTypes[vType] {
			reason := fmt.Sprintf("visitor type %q is disabled at runtime", vType)
			pv.willDisable = true
			pv.disableReasons = append(pv.disableReasons, reason)
			warns.add(WarnUnsupportedVisitorType, cleanName, reason)
		}
		if pv.bindAddr != "" {
			if err := frpengine.ValidateLocalTargetHost(pv.bindAddr); err != nil {
				reason := fmt.Sprintf("bind_addr %q rejected (must be IP literal or localhost)", pv.bindAddr)
				pv.willDisable = true
				pv.disableReasons = append(pv.disableReasons, reason)
				warns.add(WarnHostnameLocalTarget, cleanName, reason)
			}
		}
		if err := checkNoPlaintextSecretsInJSON("transport", pv.transport); err != nil {
			pv.willReject = true
			pv.rejectReasons = append(pv.rejectReasons, err.Error())
			warns.add(WarnObjectRejected, cleanName, err.Error())
		}
		visitors = append(visitors, pv)
	}
	return visitors, nil
}
