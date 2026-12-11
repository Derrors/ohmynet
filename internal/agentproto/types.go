// Package agentproto 定义 ohmynet 与 VPS 端 ohmynet-agent 共用的版本化 HTTPS JSON 协议（/v1/...）、
// SPKI SHA-256 指纹固定工具以及 frps 白名单配置校验与字段级 diff。
package agentproto

const (
	// API 路径常量（/v1）。
	PathPair         = "/v1/pair"
	PathInfo         = "/v1/info"
	PathFRPSConfig   = "/v1/frps/config"
	PathFRPSStatus   = "/v1/frps/status"
	PathProbe        = "/v1/probe"
	PathTokenRotate  = "/v1/token/rotate"
	PathTokenConfirm = "/v1/token/confirm"
	PathTokenRevoke  = "/v1/token/revoke"

	// 通用协议限制（M3c §2.4 / §4.1）。
	MaxRequestBodyBytes = 64 << 10 // 64 KiB
	MaxProbeTargets     = 16
	MaxProbeTimeoutSec  = 5
	DefaultProbeTimeout = 3

	// FRPSInternalServerName 为 agent 为内嵌 frps 签发的自签 CA/服务端证书固定 SAN（M3c Q1）。
	FRPSInternalServerName = "ohmynet-frps.internal"

	// NonceLinePrefix 为候选端口检查时 ohmynet 临时监听回写的单行前缀（§4.2）。
	NonceLinePrefix = "OHMYNET-NONCE "

	// 探测模式常量（§4.1）。
	ProbeModeTCP      = "tcp"
	ProbeModeTLS      = "tls"
	ProbeModeNonce    = "nonce"
	ProbeModeFRPSPort = "frps_port"

	// 探测结果状态常量（§4.1、M3c review-1 M3）。
	ProbeStatusOpen          = "open"
	ProbeStatusRefused       = "refused"
	ProbeStatusTimeout       = "timeout"
	ProbeStatusUnreachable   = "unreachable"
	ProbeStatusNoRouteFamily = "no_route_family"
	ProbeStatusRejected      = "rejected"
	ProbeStatusSkipped       = "skipped"
)

// ErrorResponse 为 agent 所有错误响应的统一结构（不回显请求体与凭据）。
type ErrorResponse struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// PairRequest 为 POST /v1/pair 请求体。
type PairRequest struct {
	PairCode   string `json:"pair_code"`
	ClientName string `json:"client_name,omitempty"`
}

// PairResponse 为 POST /v1/pair 成功响应，返回一次性的 32 字节长期随机 token（hex/base64url）。
type PairResponse struct {
	Token     string       `json:"token"`
	ClientID  string       `json:"client_id"`
	AgentInfo InfoResponse `json:"agent_info"`
}

// PublicIPInfo 描述 agent 所在主机的网卡公网地址族可用性。
type PublicIPInfo struct {
	IPv4          []string `json:"ipv4,omitempty"`
	IPv6          []string `json:"ipv6,omitempty"`
	IPv4Available bool     `json:"ipv4_available"`
	IPv6Available bool     `json:"ipv6_available"`
}

// InfoResponse 为 GET /v1/info 响应体。
type InfoResponse struct {
	Version                  string       `json:"version"`
	FRPVersion               string       `json:"frp_version"`
	UptimeSeconds            int64        `json:"uptime_seconds"`
	SPKISHA256               string       `json:"spki_sha256"`
	FRPSCACertPEM            string       `json:"frps_ca_cert_pem"`
	FRPSServerName           string       `json:"frps_server_name"`
	FRPSBindAddr             string       `json:"frps_bind_addr"`
	PublicIPs                PublicIPInfo `json:"public_ips"`
	Capabilities             []string     `json:"capabilities"`
	AllowPrivateProbeTargets bool         `json:"allow_private_probe_targets"`
	SelfAddrConfigured       bool         `json:"self_addr_configured"`
	InContainer              bool         `json:"in_container"`
}

// GetFRPSConfigResponse 为 GET /v1/frps/config 响应体（绝不返回 auth.token 明文）。
type GetFRPSConfigResponse struct {
	Version      string     `json:"version"`
	Configured   bool       `json:"configured"`
	Config       FRPSConfig `json:"config"`
	AuthTokenSet bool       `json:"auth_token_set"`
}

// PutFRPSConfigRequest 为 PUT /v1/frps/config 请求体（需附带 If-Match 版本头）。
// AuthToken 为 nil 时保持现有 token；非 nil 时必须非空并替换现有 token。
type PutFRPSConfigRequest struct {
	Config    FRPSConfig `json:"config"`
	AuthToken *string    `json:"auth_token,omitempty"`
}

// PutFRPSConfigResponse 为 PUT /v1/frps/config 成功响应。
type PutFRPSConfigResponse struct {
	Version      string             `json:"version"`
	Config       FRPSConfig         `json:"config"`
	AuthTokenSet bool               `json:"auth_token_set"`
	Status       FRPSStatusResponse `json:"status"`
}

// FRPSProxyStatus 描述内嵌 frps 上单个代理的在线状态、端口与今日流量统计。
type FRPSProxyStatus struct {
	Name            string `json:"name"`
	Type            string `json:"type"`
	Status          string `json:"status"` // online | offline
	User            string `json:"user,omitempty"`
	ClientID        string `json:"client_id,omitempty"`
	RemotePort      int    `json:"remote_port,omitempty"`
	CurConns        int64  `json:"cur_conns"`
	TodayTrafficIn  int64  `json:"today_traffic_in"`
	TodayTrafficOut int64  `json:"today_traffic_out"`
	LastStartAt     int64  `json:"last_start_at,omitempty"`
	LastCloseAt     int64  `json:"last_close_at,omitempty"`
}

// FRPSStatusResponse 为 GET /v1/frps/status 响应体。
type FRPSStatusResponse struct {
	Running          bool              `json:"running"`
	ConfigVersion    string            `json:"config_version"`
	Generation       uint64            `json:"generation"`
	LastError        string            `json:"last_error,omitempty"`
	BindAddr         string            `json:"bind_addr"`
	BindPort         int               `json:"bind_port"`
	VhostHTTPPort    int               `json:"vhost_http_port,omitempty"`
	VhostHTTPSPort   int               `json:"vhost_https_port,omitempty"`
	ClientCounts     int64             `json:"client_counts"`
	CurConns         int64             `json:"cur_conns"`
	TodayTrafficIn   int64             `json:"today_traffic_in"`
	TodayTrafficOut  int64             `json:"today_traffic_out"`
	ProxyTypeCounts  map[string]int64  `json:"proxy_type_counts,omitempty"`
	ActiveTCPPorts   []int             `json:"active_tcp_ports,omitempty"`
	Proxies          []FRPSProxyStatus `json:"proxies"`
	MetricsScopeNote string            `json:"metrics_scope_note"` // Q2 #4 口径说明
}

// ProbeTarget 描述单条入站可达性探测目标（§4.1）。
type ProbeTarget struct {
	IP         string `json:"ip,omitempty"`
	Port       int    `json:"port"`
	Mode       string `json:"mode"` // tcp | tls | nonce | frps_port
	SNI        string `json:"sni,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"` // 1..5s
}

// ProbeRequest 为 POST /v1/probe 请求体（最多 16 个目标）。
type ProbeRequest struct {
	Targets []ProbeTarget `json:"targets"`
}

// ProbeResult 描述单个目标的探测结果。
type ProbeResult struct {
	IP            string `json:"ip,omitempty"`
	Port          int    `json:"port"`
	Mode          string `json:"mode"`
	Status        string `json:"status"` // open | refused | timeout | unreachable | no_route_family | rejected | skipped
	DurationMS    int64  `json:"duration_ms"`
	Error         string `json:"error,omitempty"`
	CertSHA256    string `json:"cert_sha256,omitempty"`    // tls 模式：对端叶子证书 SHA-256 指纹
	TLSVersion    string `json:"tls_version,omitempty"`    // tls 模式：协商的 TLS 版本
	TLSNegotiated string `json:"tls_negotiated,omitempty"` // tls 模式：ALPN / cipher suite
	Nonce         string `json:"nonce,omitempty"`          // nonce 模式：仅前缀匹配时返回读取到的随机 nonce（M6）
	NonceMatched  *bool  `json:"nonce_matched,omitempty"`  // nonce 模式：前缀是否匹配（M6）
}

// ProbeResponse 为 POST /v1/probe 响应体。
type ProbeResponse struct {
	Results []ProbeResult `json:"results"`
}

// TokenRotateResponse 为 POST /v1/token/rotate 响应体（Q4 #3：新 token 为待确认态，10 分钟有效）。
type TokenRotateResponse struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
}

// TokenConfirmResponse 为 POST /v1/token/confirm 响应体。
type TokenConfirmResponse struct {
	Confirmed bool `json:"confirmed"`
}

// TokenRevokeResponse 为 POST /v1/token/revoke 响应体。
type TokenRevokeResponse struct {
	Revoked bool `json:"revoked"`
}
