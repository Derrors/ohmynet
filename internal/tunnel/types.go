package tunnel

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/tunnel/frpengine"
)

const (
	// ModuleName 为 tunnel 模块在 Reconciler 中注册的唯一名称（M3d D2）。
	ModuleName = "tunnel"

	// SecretCallerModule 是 tunnel 模块调用密钥库时的作用域标识（仅允许 kind="frp"）。
	SecretCallerModule = "tunnel"

	// OwnerPrefixFRPServer 是写入 mihomo 托管条目的所有者前缀（frp_server:<id>）。
	OwnerPrefixFRPServer = "frp_server:"

	// SystemActorTunnel 是系统自动同步 TUN 排除或后台任务写入审计日志的 actor 标识。
	SystemActorTunnel = "system:tunnel"

	// MaxImportUploadBytes 限制 podux 导入文件（.toml 或 .zip）的最大体积为 1 MiB（M3b §6）。
	MaxImportUploadBytes = 1 << 20

	// MaxImportZipExtractedBytes 限制 zip 解压后总字节数上限，防止 zip 炸弹（M3b §6）。
	MaxImportZipExtractedBytes = 4 << 20

	// MaxImportZipEntries 限制 zip 内的最大文件数。
	MaxImportZipEntries = 256
)

// 校验冲突错误码（移植自 podux internal/application/proxy/conflicts.go）。
const (
	CodePortConflict   = "validation_port_conflict"
	CodeDomainConflict = "validation_domain_conflict"
	CodeBindConflict   = "validation_bind_conflict"
	CodePlanDrifted    = "plan_drifted"
	CodePlanExpired    = "plan_expired"
)

// 待发布状态枚举。
const (
	PendingActionNone   = ""
	PendingActionCreate = "create"
	PendingActionUpdate = "update"
	PendingActionDelete = "delete"
)

// 导入告警码。
const (
	WarnTLSFilePathIgnored        = "tls_file_path_ignored"
	WarnUnsupportedProxySkipped   = "unsupported_proxy_skipped"
	WarnUnsupportedVisitorSkipped = "unsupported_visitor_skipped"
	WarnUnsupportedProtocol       = "unsupported_protocol"
	WarnUnsupportedAuthMethod     = "unsupported_auth_method"
	WarnUnsupportedProxyType      = "unsupported_proxy_type"
	WarnUnsupportedVisitorType    = "unsupported_visitor_type"
	WarnUnsupportedPlugin         = "unsupported_plugin"
	WarnProxyURLStripped          = "proxy_url_stripped"
	WarnDNSServerStripped         = "dns_server_stripped"
	WarnHostnameLocalTarget       = "hostname_local_target"
	WarnRelativeStaticFilePath    = "relative_static_file_path"
	WarnPoduxSuffixStripped       = "podux_suffix_stripped"
	WarnPoduxSuffixKept           = "podux_suffix_kept"
	WarnTLSCAMissing              = "tls_ca_missing"
	WarnObjectRejected            = "object_rejected"
	WarnServerNameConflict        = "server_name_conflict"
	WarnSnapshotSaveFailed        = "tunnel.snapshot_save_failed"
)

var (
	// ErrNotFound 表示服务器、代理或访问者不存在。
	ErrNotFound = errors.New("tunnel resource not found")
	// ErrConflict 表示唯一约束、端口/域名/监听地址冲突或资源状态冲突。
	ErrConflict = errors.New("tunnel resource conflict")
	// ErrInvalidInput 表示请求参数不合法。
	ErrInvalidInput = errors.New("invalid tunnel input")
	// ErrPayloadTooLarge 表示导入载荷超出 1 MiB 上限（HTTP 413，review-1 M3）。
	ErrPayloadTooLarge = errors.New("import payload exceeds 1 MiB limit")
	// ErrOwnedByReadOnly 表示被其他模块（如 Exposure）通过 owned_by 持有的资源禁止手动修改、启停或删除（M3d D4）。
	ErrOwnedByReadOnly = errors.New("resource is managed by another module and is read-only")
	// ErrOwnerConflict 表示目标代理名称或域名已被手动代理或其他所有者占用（M3d §3 / §4.2）。
	ErrOwnerConflict = errors.New("frp proxy conflicts with manual proxy or another owner")
	// ErrUnsupportedAtRuntime 表示该协议、认证方式、代理类型或插件在本阶段运行期已禁用（M3b Q1）。
	ErrUnsupportedAtRuntime = errors.New("feature is disabled at runtime because it cannot bind to physical egress")
	// ErrFakeIPRejected 表示目标地址解析结果命中 mihomo fake-ip 网段（198.18.0.0/15），拒绝启动与写入排除。
	ErrFakeIPRejected = errors.New("resolved address is in fake-ip range")
	// ErrPlaintextSecret 表示 JSON 扩展字段中包含明文凭据键或私钥 PEM（M3b Q3）。
	ErrPlaintextSecret = errors.New("plaintext credentials are forbidden in JSON fields; store them in the secrets vault")
	// ErrPlanExpired 表示待执行的 frp 配置变更计划不存在或已过期，需要重新预览。
	ErrPlanExpired = errors.New("tunnel plan has expired or not found, please preview again")
	// ErrPlanDrifted 表示预览之后服务器期望配置或已发布状态已发生变化，拒绝应用并要求重新预览。
	ErrPlanDrifted = errors.New("tunnel configuration changed since preview, please preview again")
	// ErrServerUnavailable 表示 frp 服务器尚未发布或正处于待删除状态，暂不可供外部模块使用。
	ErrServerUnavailable = errors.New("frp server is not published or is pending deletion")
	// ErrCorruptAppliedState 表示数据库中的 applied JSON 已损坏，绝不能当作「从未发布」放行。
	ErrCorruptAppliedState = errors.New("corrupt applied frp state")
	// ErrDependencyMissing 表示必需的跨模块依赖或引用检查器尚未注入。
	ErrDependencyMissing = errors.New("tunnel required dependency not configured")
)

// PublishedServerView 描述 frp_servers 经 Reconciler 发布后的只读视图，供外部模块（如 exposure、traffic）消费。
type PublishedServerView struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	AgentID    string `json:"agent_id,omitempty"`
	ServerAddr string `json:"server_addr"`
	ServerPort int    `json:"server_port"`
	Enabled    bool   `json:"enabled"`
	AutoStart  bool   `json:"auto_start"`
}

// PublishedProxyView 描述 frp_proxies 经 Reconciler 发布后的只读视图，供外部模块消费。
type PublishedProxyView struct {
	ID         string         `json:"id"`
	ServerID   string         `json:"server_id"`
	Name       string         `json:"name"`
	ProxyType  string         `json:"proxy_type"`
	Transport  map[string]any `json:"transport,omitempty"`
	Encrypted  bool           `json:"encrypted,omitempty"`
	Compressed bool           `json:"compressed,omitempty"`
	Enabled    bool           `json:"enabled"`
	OwnedBy    string         `json:"owned_by,omitempty"`
}

// ValidationError 携带字段名与错误码（如冲突的代理/访问者名），供前端精确高亮与翻译。
type ValidationError struct {
	Field   string         `json:"field"`
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Params  map[string]any `json:"params,omitempty"`
}

func (e *ValidationError) Error() string {
	return e.Message
}

func (e *ValidationError) Unwrap() error {
	switch e.Code {
	case CodePortConflict, CodeDomainConflict, CodeBindConflict:
		return ErrConflict
	default:
		return ErrInvalidInput
	}
}

// DisabledFeatureInfo 描述一项在 Q1 中被运行期禁用的能力及其原因，供 UI 置灰展示。
type DisabledFeatureInfo struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// CapabilitiesDTO 暴露本阶段 Q1 允许与禁用的协议、认证、代理类型、访问者类型和插件清单。
type CapabilitiesDTO struct {
	AllowedProtocols     []string              `json:"allowed_protocols"`
	DisabledProtocols    []DisabledFeatureInfo `json:"disabled_protocols"`
	AllowedAuthMethods   []string              `json:"allowed_auth_methods"`
	DisabledAuthMethods  []DisabledFeatureInfo `json:"disabled_auth_methods"`
	AllowedProxyTypes    []string              `json:"allowed_proxy_types"`
	DisabledProxyTypes   []DisabledFeatureInfo `json:"disabled_proxy_types"`
	AllowedVisitorTypes  []string              `json:"allowed_visitor_types"`
	DisabledVisitorTypes []DisabledFeatureInfo `json:"disabled_visitor_types"`
	AllowedPlugins       []string              `json:"allowed_plugins"`
	DisabledPlugins      []DisabledFeatureInfo `json:"disabled_plugins"`
}

// Capabilities 返回 M3b Q1 裁定后的运行期能力矩阵。
func Capabilities() CapabilitiesDTO {
	return CapabilitiesDTO{
		AllowedProtocols: []string{"tcp", "websocket", "wss"},
		DisabledProtocols: []DisabledFeatureInfo{
			{Name: "kcp", Reason: "frp KCP dialer (golib/net/dial.go) ignores ConnectServerLocalIP and cannot bind physical egress"},
			{Name: "quic", Reason: "frp QUIC connector (client/connector.go) calls quic.DialAddr without binding ConnectServerLocalIP"},
		},
		AllowedAuthMethods: []string{"token", "none"},
		DisabledAuthMethods: []DisabledFeatureInfo{
			{Name: "oidc", Reason: "frp OIDC authenticator hardcodes http.DefaultClient and cannot inject netx outbound client"},
		},
		AllowedProxyTypes: []string{"tcp", "udp", "http", "https", "tcpmux", "stcp", "sudp"},
		DisabledProxyTypes: []DisabledFeatureInfo{
			{Name: "xtcp", Reason: "frp XTCP NAT traversal uses unbound STUN UDP sockets and system DNS"},
		},
		AllowedVisitorTypes: []string{"stcp", "sudp"},
		DisabledVisitorTypes: []DisabledFeatureInfo{
			{Name: "xtcp", Reason: "frp XTCP visitor NAT traversal uses unbound STUN UDP sockets and system DNS"},
		},
		AllowedPlugins: []string{
			"https2http", "https2https", "http2http", "http2https",
			"tls2raw", "static_file", "unix_domain_socket",
		},
		DisabledPlugins: []DisabledFeatureInfo{
			{Name: "http_proxy", Reason: "acts as an unbound outbound forward proxy bypassing physical egress binding"},
			{Name: "socks5", Reason: "acts as an unbound outbound forward proxy bypassing physical egress binding"},
		},
	}
}

// ServerDTO 描述对外返回的 frp_servers 视图（绝不包含密钥明文）。
type ServerDTO struct {
	ID                         string                  `json:"id"`
	Name                       string                  `json:"name"`
	ServerAddr                 string                  `json:"server_addr"`
	ServerPort                 int                     `json:"server_port"`
	User                       string                  `json:"user"`
	AuthMethod                 string                  `json:"auth_method"`
	AuthSecret                 string                  `json:"auth_secret"`
	AuthConfig                 map[string]any          `json:"auth_config"`
	Transport                  frpengine.TransportSpec `json:"transport"`
	LogConfig                  frpengine.LogSpec       `json:"log_config"`
	Metadatas                  map[string]string       `json:"metadatas"`
	TLSClientKey               string                  `json:"tls_client_key"`
	TLSClientCert              string                  `json:"tls_client_cert"`
	TLSTrustedCA               string                  `json:"tls_trusted_ca"`
	TLSInsecureSkipVerify      bool                    `json:"tls_insecure_skip_verify"`
	TLSUnverified              bool                    `json:"tls_unverified"`
	Warnings                   []string                `json:"warnings,omitempty"`
	Description                string                  `json:"description"`
	Enabled                    bool                    `json:"enabled"`
	AutoStart                  bool                    `json:"auto_start"`
	AgentID                    string                  `json:"agent_id,omitempty"`
	AgentName                  string                  `json:"agent_name,omitempty"`
	AgentFRPSCAChangedAt       string                  `json:"agent_frps_ca_changed_at,omitempty"`
	Status                     string                  `json:"status"`
	LastError                  string                  `json:"last_error"`
	ResolvedIPs                []string                `json:"resolved_ips"`
	ResolvedAt                 string                  `json:"resolved_at"`
	BoundLocalIP               string                  `json:"bound_local_ip"`
	ProxyCount                 int                     `json:"proxy_count"`
	OnlineProxyCount           int                     `json:"online_proxy_count"`
	VisitorCount               int                     `json:"visitor_count"`
	Published                  bool                    `json:"published"`
	PublishedEnabled           bool                    `json:"published_enabled"`
	PendingAction              string                  `json:"pending_action,omitempty"`
	PendingChangesCount        int                     `json:"pending_changes_count"`
	UnsupportedReason          string                  `json:"unsupported_reason,omitempty"`
	PublishedUnsupportedReason string                  `json:"published_unsupported_reason,omitempty"`
	Created                    string                  `json:"created"`
	Updated                    string                  `json:"updated"`
}

// ServerInput 描述创建/更新 frp_servers 的输入参数。
type ServerInput struct {
	Name                  string                  `json:"name"`
	AgentID               string                  `json:"agent_id,omitempty"`
	ServerAddr            string                  `json:"server_addr"`
	ServerPort            int                     `json:"server_port"`
	User                  string                  `json:"user"`
	AuthMethod            string                  `json:"auth_method"`
	AuthSecret            string                  `json:"auth_secret"`
	AuthConfig            map[string]any          `json:"auth_config"`
	Transport             frpengine.TransportSpec `json:"transport"`
	LogConfig             frpengine.LogSpec       `json:"log_config"`
	Metadatas             map[string]string       `json:"metadatas"`
	TLSClientKey          string                  `json:"tls_client_key"`
	TLSClientCert         string                  `json:"tls_client_cert"`
	TLSTrustedCA          string                  `json:"tls_trusted_ca"`
	TLSInsecureSkipVerify bool                    `json:"tls_insecure_skip_verify"`
	Description           string                  `json:"description"`
	Enabled               *bool                   `json:"enabled"`
	AutoStart             *bool                   `json:"auto_start"`
}

// AgentLinkedServerSpec 描述从 VPS agent 派生的只读 frp_server 连接字段（M3c §5.1、Q1 #3、M3d §3）。
type AgentLinkedServerSpec struct {
	AgentID         string
	AgentName       string
	ServerAddr      string
	ServerPort      int
	VhostHTTPSPort  int
	VhostHTTPPort   int
	PublicIPv4      []string
	PublicIPv6      []string
	AuthSecretID    string
	FRPSCACertPEM   string
	FRPSServerName  string
	FRPSCAChangedAt string
}

// AgentTCPProxyTarget 描述关联了 VPS agent 的 frp_server 上已启用的 TCP 代理端口，供 netdiag 执行 frps_port 探测（§4.2）。
type AgentTCPProxyTarget struct {
	AgentID    string `json:"agent_id"`
	ServerID   string `json:"server_id"`
	ServerName string `json:"server_name"`
	ProxyID    string `json:"proxy_id"`
	ProxyName  string `json:"proxy_name"`
	RemotePort int    `json:"remote_port"`
}

// ProxyDTO 描述对外返回的 frp_proxies 视图（所有凭据仅为密钥库 ID）。
type ProxyDTO struct {
	ID                string         `json:"id"`
	ServerID          string         `json:"server"`
	Name              string         `json:"name"`
	ProxyType         string         `json:"proxy_type"`
	LocalIP           string         `json:"local_ip"`
	LocalPort         int            `json:"local_port"`
	RemotePort        int            `json:"remote_port"`
	Subdomain         string         `json:"subdomain"`
	CustomDomains     []string       `json:"custom_domains"`
	Transport         map[string]any `json:"transport"`
	Plugin            map[string]any `json:"plugin"`
	SecretKey         string         `json:"secret_key"`
	HTTPPassword      string         `json:"http_password"`
	PluginPassword    string         `json:"plugin_password"`
	PluginTLSKey      string         `json:"plugin_tls_key"`
	AllowUsers        []string       `json:"allow_users"`
	HealthCheck       map[string]any `json:"health_check"`
	Options           map[string]any `json:"options"`
	Description       string         `json:"description"`
	Enabled           bool           `json:"enabled"`
	BootStatus        string         `json:"boot_status"`
	LastError         string         `json:"last_error"`
	OwnedBy           string         `json:"owned_by"`
	Published         bool           `json:"published"`
	PendingAction     string         `json:"pending_action,omitempty"`
	UnsupportedReason string         `json:"unsupported_reason,omitempty"`
	Created           string         `json:"created"`
	Updated           string         `json:"updated"`
}

// ProxyInput 描述创建/更新 frp_proxies 的输入参数。
type ProxyInput struct {
	Name           string         `json:"name"`
	ProxyType      string         `json:"proxy_type"`
	LocalIP        string         `json:"local_ip"`
	LocalPort      int            `json:"local_port"`
	RemotePort     int            `json:"remote_port"`
	Subdomain      string         `json:"subdomain"`
	CustomDomains  []string       `json:"custom_domains"`
	Transport      map[string]any `json:"transport"`
	Plugin         map[string]any `json:"plugin"`
	SecretKey      string         `json:"secret_key"`
	HTTPPassword   string         `json:"http_password"`
	PluginPassword string         `json:"plugin_password"`
	PluginTLSKey   string         `json:"plugin_tls_key"`
	AllowUsers     []string       `json:"allow_users"`
	HealthCheck    map[string]any `json:"health_check"`
	Options        map[string]any `json:"options"`
	Description    string         `json:"description"`
	Enabled        *bool          `json:"enabled"`
}

// VisitorDTO 描述对外返回的 frp_visitors 视图。
type VisitorDTO struct {
	ID                string         `json:"id"`
	ServerID          string         `json:"server"`
	Name              string         `json:"name"`
	VisitorType       string         `json:"visitor_type"`
	ServerName        string         `json:"server_name"`
	ServerUser        string         `json:"server_user"`
	SecretKey         string         `json:"secret_key"`
	BindAddr          string         `json:"bind_addr"`
	BindPort          int            `json:"bind_port"`
	KeepTunnelOpen    bool           `json:"keep_tunnel_open"`
	FallbackTo        string         `json:"fallback_to"`
	FallbackTimeoutMs int            `json:"fallback_timeout_ms"`
	Transport         map[string]any `json:"transport"`
	Description       string         `json:"description"`
	Enabled           bool           `json:"enabled"`
	Published         bool           `json:"published"`
	PendingAction     string         `json:"pending_action,omitempty"`
	UnsupportedReason string         `json:"unsupported_reason,omitempty"`
	Created           string         `json:"created"`
	Updated           string         `json:"updated"`
}

// VisitorInput 描述创建/更新 frp_visitors 的输入参数。
type VisitorInput struct {
	Name              string         `json:"name"`
	VisitorType       string         `json:"visitor_type"`
	ServerName        string         `json:"server_name"`
	ServerUser        string         `json:"server_user"`
	SecretKey         string         `json:"secret_key"`
	BindAddr          string         `json:"bind_addr"`
	BindPort          int            `json:"bind_port"`
	KeepTunnelOpen    bool           `json:"keep_tunnel_open"`
	FallbackTo        string         `json:"fallback_to"`
	FallbackTimeoutMs int            `json:"fallback_timeout_ms"`
	Transport         map[string]any `json:"transport"`
	Description       string         `json:"description"`
	Enabled           *bool          `json:"enabled"`
}

// BatchEnableInput 描述代理或访问者的批量启停请求。
type BatchEnableInput struct {
	IDs     []string `json:"ids"`
	Enabled bool     `json:"enabled"`
}

// BatchEnableResult 描述批量启停结果。
type BatchEnableResult struct {
	Updated int `json:"updated"`
}

// ExportResponse 描述 frpc.toml 导出接口响应。
type ExportResponse struct {
	ServerID       string                       `json:"server_id"`
	ServerName     string                       `json:"server_name"`
	IncludeSecrets bool                         `json:"include_secrets"`
	TOML           string                       `json:"toml"`
	CertFiles      []frpengine.ExportedCertFile `json:"cert_files,omitempty"`
}

// LogsResponse 描述服务器日志尾部快照响应。
type LogsResponse struct {
	ServerID string               `json:"server_id"`
	Lines    []string             `json:"lines"`
	Entries  []frpengine.LogEntry `json:"entries,omitempty"`
}

// LogTicketResponse 描述用于 SSE 日志流鉴权的一次性短期票据。
type LogTicketResponse struct {
	Ticket           string `json:"ticket"`
	ExpiresInSeconds int    `json:"expires_in_seconds"`
}

// ImportWarning 描述导入预览或执行中产生的告警条目。
type ImportWarning struct {
	Code   string `json:"code"`
	Target string `json:"target,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// ImportPreviewServer 描述导入预览中的服务器信息（只标明将入库的凭据字段，绝不回显明文）。
type ImportPreviewServer struct {
	Name           string   `json:"name"`
	ServerAddr     string   `json:"server_addr"`
	ServerPort     int      `json:"server_port"`
	User           string   `json:"user"`
	AuthMethod     string   `json:"auth_method"`
	Protocol       string   `json:"protocol"`
	TLSEnabled     bool     `json:"tls_enabled"`
	IsDuplicate    bool     `json:"is_duplicate"`
	NameConflict   bool     `json:"name_conflict,omitempty"`
	ExistingID     string   `json:"existing_id,omitempty"`
	SecretFields   []string `json:"secret_fields"`
	WillDisable    bool     `json:"will_disable"`
	DisableReasons []string `json:"disable_reasons,omitempty"`
	WillReject     bool     `json:"will_reject,omitempty"`
	RejectReasons  []string `json:"reject_reasons,omitempty"`
}

// ImportPreviewProxy 描述导入预览中的单条代理信息（绝不回显明文凭据）。
type ImportPreviewProxy struct {
	Name           string   `json:"name"`
	OriginalName   string   `json:"original_name,omitempty"`
	ProxyType      string   `json:"proxy_type"`
	LocalIP        string   `json:"local_ip"`
	LocalPort      int      `json:"local_port"`
	RemotePort     int      `json:"remote_port"`
	Subdomain      string   `json:"subdomain,omitempty"`
	CustomDomains  []string `json:"custom_domains,omitempty"`
	PluginType     string   `json:"plugin_type,omitempty"`
	IsDuplicate    bool     `json:"is_duplicate"`
	ExistingID     string   `json:"existing_id,omitempty"`
	SecretFields   []string `json:"secret_fields"`
	WillDisable    bool     `json:"will_disable"`
	DisableReasons []string `json:"disable_reasons,omitempty"`
	WillReject     bool     `json:"will_reject,omitempty"`
	RejectReasons  []string `json:"reject_reasons,omitempty"`
}

// ImportPreviewVisitor 描述导入预览中的单条访问者信息（绝不回显明文凭据）。
type ImportPreviewVisitor struct {
	Name               string   `json:"name"`
	OriginalName       string   `json:"original_name,omitempty"`
	VisitorType        string   `json:"visitor_type"`
	ServerName         string   `json:"server_name"`
	OriginalServerName string   `json:"original_server_name,omitempty"`
	BindAddr           string   `json:"bind_addr"`
	BindPort           int      `json:"bind_port"`
	IsDuplicate        bool     `json:"is_duplicate"`
	ExistingID         string   `json:"existing_id,omitempty"`
	SecretFields       []string `json:"secret_fields"`
	WillDisable        bool     `json:"will_disable"`
	DisableReasons     []string `json:"disable_reasons,omitempty"`
	WillReject         bool     `json:"will_reject,omitempty"`
	RejectReasons      []string `json:"reject_reasons,omitempty"`
}

// ImportPreviewResponse 描述 podux 导入预览响应。
type ImportPreviewResponse struct {
	Format   string                 `json:"format"` // "toml" | "zip"
	Server   ImportPreviewServer    `json:"server"`
	Proxies  []ImportPreviewProxy   `json:"proxies"`
	Visitors []ImportPreviewVisitor `json:"visitors"`
	Warnings []ImportWarning        `json:"warnings"`
}

// ImportConflictMode 描述导入遇到同名 server/proxy/visitor 时的处理策略（M3b §6 仅允许 skip 或 rename，禁止 overwrite）。
type ImportConflictMode string

const (
	ConflictSkip   ImportConflictMode = "skip"
	ConflictRename ImportConflictMode = "rename"
)

// ImportConfirmOptions 控制确认导入时的行为。
type ImportConfirmOptions struct {
	ConflictMode       ImportConflictMode `json:"conflict_mode"` // "skip" | "rename"
	ServerNameOverride string             `json:"server_name_override,omitempty"`
	AutoStart          bool               `json:"auto_start,omitempty"`
}

// ImportConfirmResult 描述确认导入后的创建统计。
type ImportConfirmResult struct {
	ServerID         string          `json:"server_id"`
	ServerName       string          `json:"server_name"`
	ServerAction     string          `json:"server_action"` // "created" | "renamed" | "skipped"
	ProxiesCreated   int             `json:"proxies_created"`
	ProxiesRenamed   int             `json:"proxies_renamed"`
	ProxiesSkipped   int             `json:"proxies_skipped"`
	ProxiesDisabled  int             `json:"proxies_disabled"`
	ProxiesRejected  int             `json:"proxies_rejected,omitempty"`
	VisitorsCreated  int             `json:"visitors_created"`
	VisitorsRenamed  int             `json:"visitors_renamed"`
	VisitorsSkipped  int             `json:"visitors_skipped"`
	VisitorsDisabled int             `json:"visitors_disabled"`
	VisitorsRejected int             `json:"visitors_rejected,omitempty"`
	SecretsCreated   int             `json:"secrets_created"`
	Warnings         []ImportWarning `json:"warnings"`
}

// serverUnsupportedReason 计算服务器是否存在 Q1 运行期禁用项，返回人类可读说明（空字符串表示支持运行）。
func serverUnsupportedReason(authMethod string, transport frpengine.TransportSpec) string {
	var reasons []string
	proto := strings.ToLower(strings.TrimSpace(transport.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	if !frpengine.AllowedRuntimeProtocols[proto] {
		reasons = append(reasons, fmt.Sprintf("transport protocol %q is disabled at runtime (cannot bind physical egress)", proto))
	}
	am := strings.ToLower(strings.TrimSpace(authMethod))
	if am == "" {
		am = "token"
	}
	if !frpengine.AllowedRuntimeAuthMethods[am] {
		reasons = append(reasons, fmt.Sprintf("auth method %q is disabled at runtime (uses unbound http.DefaultClient)", am))
	}
	if strings.TrimSpace(transport.ProxyURL) != "" {
		reasons = append(reasons, "transport.proxyURL is forbidden (bypasses physical egress)")
	}
	return strings.Join(reasons, "; ")
}

// proxyUnsupportedReason 计算代理是否存在 Q1 运行期禁用项。
func proxyUnsupportedReason(proxyType, localIP string, plugin map[string]any) string {
	var reasons []string
	pt := strings.ToLower(strings.TrimSpace(proxyType))
	if pt == "" {
		pt = "tcp"
	}
	if !frpengine.AllowedRuntimeProxyTypes[pt] {
		reasons = append(reasons, fmt.Sprintf("proxy type %q is disabled at runtime (uses unbound STUN/NAT hole punching)", pt))
	}
	if strings.TrimSpace(localIP) != "" {
		if err := frpengine.ValidateLocalTargetHost(localIP); err != nil {
			reasons = append(reasons, fmt.Sprintf("local_ip: %v", err))
		}
	}
	if len(plugin) > 0 {
		canonPlug, err := frpengine.CanonicalizePluginMap(plugin)
		if err != nil {
			reasons = append(reasons, fmt.Sprintf("plugin: %v", err))
		} else {
			if rawType, ok := canonPlug["type"].(string); ok && strings.TrimSpace(rawType) != "" {
				plugType := strings.ToLower(strings.TrimSpace(rawType))
				if !frpengine.AllowedRuntimePlugins[plugType] {
					reasons = append(reasons, fmt.Sprintf("plugin %q is disabled at runtime (unbound outbound forward proxy)", plugType))
				}
			}
			if rawAddr, ok := canonPlug["localAddr"].(string); ok && strings.TrimSpace(rawAddr) != "" {
				if err := frpengine.ValidateLocalAddr(rawAddr); err != nil {
					reasons = append(reasons, fmt.Sprintf("plugin.localAddr: %v", err))
				}
			}
		}
	}
	return strings.Join(reasons, "; ")
}

// visitorUnsupportedReason 计算访问者是否存在 Q1 运行期禁用项。
func visitorUnsupportedReason(visitorType, bindAddr string) string {
	var reasons []string
	vt := strings.ToLower(strings.TrimSpace(visitorType))
	if !frpengine.AllowedRuntimeVisitorTypes[vt] {
		reasons = append(reasons, fmt.Sprintf("visitor type %q is disabled at runtime (uses unbound STUN/NAT hole punching)", vt))
	}
	if strings.TrimSpace(bindAddr) != "" {
		if err := frpengine.ValidateLocalTargetHost(bindAddr); err != nil {
			reasons = append(reasons, fmt.Sprintf("bind_addr: %v", err))
		}
	}
	return strings.Join(reasons, "; ")
}

// -----------------------------------------------------------------------------
// 手动 frp 配置 Reconciler：已发布规范化配置、Plan 预览、应用、放弃与快照回滚类型
// -----------------------------------------------------------------------------

// AppliedServerConfig 保存 frp_servers.applied 中的规范化服务器配置（仅含密钥 ID，绝不含明文凭据）。
type AppliedServerConfig struct {
	Name                  string                  `json:"name"`
	Agent                 string                  `json:"agent"`
	ServerAddr            string                  `json:"server_addr"`
	ServerPort            int                     `json:"server_port"`
	User                  string                  `json:"user"`
	AuthMethod            string                  `json:"auth_method"`
	AuthSecret            string                  `json:"auth_secret"`
	AuthConfig            map[string]any          `json:"auth_config"`
	Transport             frpengine.TransportSpec `json:"transport"`
	LogConfig             frpengine.LogSpec       `json:"log_config"`
	Metadatas             map[string]string       `json:"metadatas"`
	TLSClientKey          string                  `json:"tls_client_key"`
	TLSClientCert         string                  `json:"tls_client_cert"`
	TLSTrustedCA          string                  `json:"tls_trusted_ca"`
	TLSInsecureSkipVerify bool                    `json:"tls_insecure_skip_verify"`
	Description           string                  `json:"description"`
	Enabled               bool                    `json:"enabled"`
	AutoStart             bool                    `json:"auto_start"`
}

// AppliedProxyConfig 保存 frp_proxies.applied 中的规范化代理配置（仅含密钥 ID，绝不含明文凭据）。
type AppliedProxyConfig struct {
	Name           string         `json:"name"`
	ProxyType      string         `json:"proxy_type"`
	LocalIP        string         `json:"local_ip"`
	LocalPort      int            `json:"local_port"`
	RemotePort     int            `json:"remote_port"`
	Subdomain      string         `json:"subdomain"`
	CustomDomains  []string       `json:"custom_domains"`
	Transport      map[string]any `json:"transport"`
	Plugin         map[string]any `json:"plugin"`
	SecretKey      string         `json:"secret_key"`
	HTTPPassword   string         `json:"http_password"`
	PluginPassword string         `json:"plugin_password"`
	PluginTLSKey   string         `json:"plugin_tls_key"`
	AllowUsers     []string       `json:"allow_users"`
	HealthCheck    map[string]any `json:"health_check"`
	Options        map[string]any `json:"options"`
	Description    string         `json:"description"`
	Enabled        bool           `json:"enabled"`
}

// AppliedVisitorConfig 保存 frp_visitors.applied 中的规范化访问者配置（仅含密钥 ID，绝不含明文凭据）。
type AppliedVisitorConfig struct {
	Name              string         `json:"name"`
	VisitorType       string         `json:"visitor_type"`
	ServerName        string         `json:"server_name"`
	ServerUser        string         `json:"server_user"`
	SecretKey         string         `json:"secret_key"`
	BindAddr          string         `json:"bind_addr"`
	BindPort          int            `json:"bind_port"`
	KeepTunnelOpen    bool           `json:"keep_tunnel_open"`
	FallbackTo        string         `json:"fallback_to"`
	FallbackTimeoutMs int            `json:"fallback_timeout_ms"`
	Transport         map[string]any `json:"transport"`
	Description       string         `json:"description"`
	Enabled           bool           `json:"enabled"`
}

// ManualProxySnapshotEntry 表示服务器快照或 Change 状态中的单条手动代理条目。
type ManualProxySnapshotEntry struct {
	ID            string              `json:"id"`
	Config        AppliedProxyConfig  `json:"config"`
	DesiredConfig *AppliedProxyConfig `json:"desired_config,omitempty"`
	Unpublished   bool                `json:"unpublished,omitempty"`
	PendingDelete bool                `json:"pending_delete,omitempty"`
}

// ManualVisitorSnapshotEntry 表示服务器快照或 Change 状态中的单条手动访问者条目。
type ManualVisitorSnapshotEntry struct {
	ID             string                `json:"id"`
	Config         AppliedVisitorConfig  `json:"config"`
	DesiredConfig  *AppliedVisitorConfig `json:"desired_config,omitempty"`
	FallbackToName string                `json:"fallback_to_name,omitempty"`
	Unpublished    bool                  `json:"unpublished,omitempty"`
	PendingDelete  bool                  `json:"pending_delete,omitempty"`
}

// ManualServerChangeState 作为单台服务器手动配置变更的 reconcile.Change.Before / After 状态（仅含密钥 ID）。
type ManualServerChangeState struct {
	Kind                string                       `json:"kind"` // "manual_server"
	ServerID            string                       `json:"server_id"`
	Deleted             bool                         `json:"deleted,omitempty"`
	Server              *AppliedServerConfig         `json:"server,omitempty"`
	DesiredServer       *AppliedServerConfig         `json:"desired_server,omitempty"`
	ServerPendingDelete bool                         `json:"server_pending_delete,omitempty"`
	Proxies             []ManualProxySnapshotEntry   `json:"proxies"`
	Visitors            []ManualVisitorSnapshotEntry `json:"visitors"`
}

// ServerSnapshotContent 为持久化到 core/snapshot 中的单台服务器手动配置快照载荷（仅含密钥 ID，不含明文）。
type ServerSnapshotContent struct {
	Version  int                          `json:"version"`
	ServerID string                       `json:"server_id"`
	Server   *AppliedServerConfig         `json:"server,omitempty"`
	Proxies  []ManualProxySnapshotEntry   `json:"proxies"`
	Visitors []ManualVisitorSnapshotEntry `json:"visitors"`
}

// ServerSnapshotSummary 描述单条服务器快照的摘要信息。
type ServerSnapshotSummary struct {
	ID           string `json:"id"`
	Target       string `json:"target"`
	ContentHash  string `json:"content_hash"`
	Parent       string `json:"parent"`
	CreatedBy    string `json:"created_by"`
	ActorKind    string `json:"actor_kind"`
	ActorLabel   string `json:"actor_label,omitempty"`
	AppliedAt    string `json:"applied_at,omitempty"`
	Note         string `json:"note"`
	Action       string `json:"action"` // "baseline" | "applied" | "deleted"
	Created      string `json:"created"`
	ServerName   string `json:"server_name,omitempty"`
	ProxyCount   int    `json:"proxy_count"`
	VisitorCount int    `json:"visitor_count"`
	Deleted      bool   `json:"deleted,omitempty"`
}

// TunnelFieldDiff 描述单项资源的字段级前后差异（凭据仅显示密钥 ID）。
type TunnelFieldDiff struct {
	Field  string `json:"field"`
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
}

// TunnelDiffItem 描述预览中单条服务器、代理或访问者的待发布差异。
type TunnelDiffItem struct {
	ResourceKind string            `json:"resource_kind"` // "server" | "proxy" | "visitor"
	ResourceID   string            `json:"resource_id"`
	Name         string            `json:"name"`
	Action       string            `json:"action"` // "create" | "update" | "delete" | "enable" | "disable"
	Fields       []TunnelFieldDiff `json:"fields,omitempty"`
}

// ServerPlanPreview 描述单台服务器在 Plan 预览中的差异清单。
type ServerPlanPreview struct {
	ServerID        string           `json:"server_id"`
	ServerName      string           `json:"server_name"`
	Op              string           `json:"op"` // "create" | "update" | "delete"
	Items           []TunnelDiffItem `json:"items"`
	ValidationError string           `json:"validation_error,omitempty"`
}

// TunnelPlanPreview 描述手动 frp 配置变更的预览结果。
type TunnelPlanPreview struct {
	PlanID     string              `json:"plan_id"`
	ExpiresAt  string              `json:"expires_at"`
	Noop       bool                `json:"noop"`
	HasChanges bool                `json:"has_changes"`
	Plan       *reconcile.Plan     `json:"plan"`
	Servers    []ServerPlanPreview `json:"servers"`
	Warnings   []string            `json:"warnings,omitempty"`
}

// TunnelPlanApplyResponse 描述执行手动 frp 配置变更计划的结果。
type TunnelPlanApplyResponse struct {
	PlanID         string            `json:"plan_id"`
	Success        bool              `json:"success"`
	ServersApplied int               `json:"servers_applied"`
	SnapshotIDs    map[string]string `json:"snapshot_ids,omitempty"`
	Result         *reconcile.Result `json:"result,omitempty"`
}

// DiscardPendingResult 描述放弃待发布变更的统计结果。
type DiscardPendingResult struct {
	DiscardedServers int `json:"discarded_servers"`
	DeletedItems     int `json:"deleted_items"`
	RestoredItems    int `json:"restored_items"`
}

// RollbackServerResult 描述将快照载入期望状态的结果。
type RollbackServerResult struct {
	ServerID            string `json:"server_id"`
	SnapshotID          string `json:"snapshot_id"`
	PendingChangesCount int    `json:"pending_changes_count"`
}
