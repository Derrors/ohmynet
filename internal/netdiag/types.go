package netdiag

import (
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	TriggerManual    = "manual"
	TriggerScheduled = "scheduled"

	NATDoubleNAT = "double_nat"
	NATCGNAT     = "cgnat"
	NATPublic    = "public"
	NATUnknown   = "unknown"

	PathIPv6Direct  = "ipv6_direct"
	PathFRP         = "frp"
	PathPortForward = "port_forward"

	SeverityInfo   = "info"
	SeverityWarn   = "warn"
	SeverityAction = "action"

	// 系统 DNS 检测三态：正常、被 fake-ip 劫持、检测失败。
	DNSStatusOK       = "ok"
	DNSStatusHijacked = "hijacked"
	DNSStatusFailed   = "failed"

	// 稳定的推荐建议代码（前端据此通过 i18n 渲染多语言文案）。
	RecDoubleNATBridgeONT    = "double_nat_bridge_ont"
	RecNoPublicIPv4Contact   = "no_public_ipv4_contact_isp"
	RecCGNATContactISP       = "cgnat_contact_isp"
	RecTUNHijacksUnicast     = "tun_hijacks_unicast"
	RecTUNHijacksMulticast   = "tun_hijacks_multicast"
	RecDNSFakeIPDetected     = "dns_fakeip_detected"
	RecSystemDNSFailed       = "system_dns_failed"
	RecIPv6PrefixChanged     = "ipv6_prefix_changed"
	RecEchoInconsistent      = "echo_inconsistent"
	RecUPnPUnavailable       = "upnp_unavailable"
	RecUPnPNotDefaultGateway = "upnp_not_default_gateway"
	RecNoIPv6CheckRouter     = "no_ipv6_check_router"
	RecIPv6EgressMismatch    = "ipv6_egress_mismatch"
	RecCustomDNSUnhealthy    = "custom_dns_unhealthy"
	RecPlaintextEchoSettings = "plaintext_echo_sources"
)

// Profile 表示一次网络环境诊断的完整环境画像。
type Profile struct {
	GeneratedAt     time.Time        `json:"generated_at"`
	Trigger         string           `json:"trigger"`
	DurationMS      int64            `json:"duration_ms"`
	Egress          EgressReport     `json:"egress"`
	TUN             TUNReport        `json:"tun"`
	Router          RouterReport     `json:"router"`
	PublicIPv4      EchoSummary      `json:"public_ipv4"`
	NAT             NATReport        `json:"nat"`
	IPv6            IPv6Report       `json:"ipv6"`
	DNS             DNSReport        `json:"dns"`
	Inbound         *InboundReport   `json:"inbound,omitempty"`
	ExposurePaths   []ExposurePath   `json:"exposure_paths"`
	Recommendations []Recommendation `json:"recommendations"`
	Warnings        []string         `json:"warnings,omitempty"`
	Error           string           `json:"error,omitempty"`
}

// EgressReport 描述物理出口网卡、源地址与默认网关。
type EgressReport struct {
	Interface  string `json:"interface"`
	IPv4       string `json:"ipv4,omitempty"`
	IPv4Prefix int    `json:"ipv4_prefix,omitempty"`
	GatewayV4  string `json:"gateway_v4,omitempty"`
	IPv6       string `json:"ipv6,omitempty"`
	IPv6Prefix int    `json:"ipv6_prefix,omitempty"`
	GatewayV6  string `json:"gateway_v6,omitempty"`
	Error      string `json:"error,omitempty"`
}

// TUNRouteCheck 记录一次内核 RTM_GETROUTE（未绑定 vs 绑定物理源地址）出口对比。
type TUNRouteCheck struct {
	Target              string `json:"target"`
	Kind                string `json:"kind"` // unicast | multicast
	UnboundDev          string `json:"unbound_dev,omitempty"`
	BoundDev            string `json:"bound_dev,omitempty"`
	HijackedWhenUnbound bool   `json:"hijacked_when_unbound"`
	RestoredWhenBound   bool   `json:"restored_when_bound"`
	Error               string `json:"error,omitempty"`
}

// TUNReport 描述宿主机 TUN 设备、策略路由规则及内核路由查询判定结论。
type TUNReport struct {
	Present               bool            `json:"present"`
	Interfaces            []string        `json:"interfaces,omitempty"`
	PolicyRuleCount       int             `json:"policy_rule_count"`
	PolicyRules           []netx.RuleInfo `json:"policy_rules,omitempty"`
	RouteChecks           []TUNRouteCheck `json:"route_checks,omitempty"`
	HijacksUnicast        bool            `json:"hijacks_unicast"`
	HijacksMulticast      bool            `json:"hijacks_multicast"`
	BoundRestoresPhysical bool            `json:"bound_restores_physical"`
}

// RouterReport 描述通过只读 SSDP + UPnP IGD 获取的路由器信息与 WAN 状态。
type RouterReport struct {
	Discovered       bool   `json:"discovered"`
	SenderIP         string `json:"sender_ip,omitempty"`
	IsDefaultGateway bool   `json:"is_default_gateway"`
	Manufacturer     string `json:"manufacturer,omitempty"`
	ModelName        string `json:"model_name,omitempty"`
	FriendlyName     string `json:"friendly_name,omitempty"`
	Location         string `json:"location,omitempty"`
	ControlURL       string `json:"control_url,omitempty"`
	ServiceType      string `json:"service_type,omitempty"`
	WANIPv4          string `json:"wan_ipv4,omitempty"`
	ConnectionStatus string `json:"connection_status,omitempty"`
	ConnectionType   string `json:"connection_type,omitempty"`
	UptimeSeconds    uint64 `json:"uptime_seconds,omitempty"`
	Error            string `json:"error,omitempty"`
}

// EchoResult 记录单个回显源的探测结果。
type EchoResult struct {
	Source    string `json:"source"`
	IP        string `json:"ip,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// EchoSummary 记录多源公网 IP 回显的多数决结论。
type EchoSummary struct {
	Status     string       `json:"status"` // ok | inconsistent | unavailable
	IP         string       `json:"ip,omitempty"`
	Consistent bool         `json:"consistent"`
	Results    []EchoResult `json:"results,omitempty"`
}

// NATReport 记录 NAT 类型判定枚举与依据。
type NATReport struct {
	Type          string `json:"type"` // double_nat | cgnat | public | unknown
	HasPublicIPv4 bool   `json:"has_public_ipv4"`
	Basis         string `json:"basis"`
	Detail        string `json:"detail"`
}

// IPv6AddrReport 记录网卡上单个 IPv6 地址及其稳定/临时/弃用标志。
type IPv6AddrReport struct {
	Address     string `json:"address"`
	PrefixLen   int    `json:"prefix_len"`
	Scope       int    `json:"scope"`
	Temporary   bool   `json:"temporary"`
	Deprecated  bool   `json:"deprecated"`
	Permanent   bool   `json:"permanent"`
	ULA         bool   `json:"ula"`
	PreferedLft int    `json:"prefered_lft"`
	ValidLft    int    `json:"valid_lft"`
	Selected    bool   `json:"selected"`
}

// IPv6Report 描述本机 IPv6 地址、首选稳定地址、公网出口回显与前缀变化。
type IPv6Report struct {
	Available          bool             `json:"available"`
	PreferredStable    string           `json:"preferred_stable,omitempty"`
	Prefix             string           `json:"prefix,omitempty"`
	PrefixLength       int              `json:"prefix_length,omitempty"`
	Addresses          []IPv6AddrReport `json:"addresses,omitempty"`
	Echo               EchoSummary      `json:"echo"`
	EgressMatchesLocal bool             `json:"egress_matches_local"`
	PrefixChanged      bool             `json:"prefix_changed"`
	PreviousPrefix     string           `json:"previous_prefix,omitempty"`
}

// DNSReport 记录系统 DNS 检测三态（hijacked / ok / failed）与自建解析器健康状态。
type DNSReport struct {
	ProbeHost            string   `json:"probe_host"`
	SystemStatus         string   `json:"system_status"` // ok | hijacked | failed
	SystemIPs            []string `json:"system_ips,omitempty"`
	SystemFakeIPHijacked bool     `json:"system_fakeip_hijacked"`
	SystemError          string   `json:"system_error,omitempty"`
	CustomUpstreams      []string `json:"custom_upstreams,omitempty"`
	CustomIPs            []string `json:"custom_ips,omitempty"`
	CustomHealthy        bool     `json:"custom_healthy"`
	CustomError          string   `json:"custom_error,omitempty"`
}

// ExposurePath 描述一条服务暴露路径的可用性与原因代码。
type ExposurePath struct {
	Path       string `json:"path"` // ipv6_direct | frp | port_forward
	Available  bool   `json:"available"`
	ReasonCode string `json:"reason_code"`
	Reason     string `json:"reason"`
}

// Recommendation 描述规则引擎输出的改进建议（前端按 Code 进行 i18n 渲染）。
type Recommendation struct {
	Code     string            `json:"code"`
	Severity string            `json:"severity"` // info | warn | action
	Params   map[string]string `json:"params,omitempty"`
}

// ReportRecord 表示持久化在 netdiag_reports 中的单条历史报告。
type ReportRecord struct {
	ID            string   `json:"id"`
	Created       string   `json:"created"`
	Trigger       string   `json:"trigger"`
	DurationMS    int64    `json:"duration_ms"`
	NATType       string   `json:"nat_type"`
	HasPublicIPv4 bool     `json:"has_public_ipv4"`
	HasIPv6       bool     `json:"has_ipv6"`
	Error         string   `json:"error,omitempty"`
	Profile       *Profile `json:"profile,omitempty"`
}

// ReportPage 表示历史诊断报告分页结果。
type ReportPage struct {
	Page       int            `json:"page"`
	PerPage    int            `json:"per_page"`
	TotalItems int            `json:"total_items"`
	TotalPages int            `json:"total_pages"`
	Items      []ReportRecord `json:"items"`
}
