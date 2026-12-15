// Package adapter 定义家庭网络设备适配器能力接口与只读状态模型（docs/design.md §5.11 / M5 §4.1）。
package adapter

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Capability 标识设备适配器支持的能力枚举。
type Capability string

const (
	// CapWANStatus 表示只读 WAN 状态与地址能力。
	CapWANStatus Capability = "wan_status"
	// CapOpticalStatus 表示只读 PON 注册状态与光功率/温度/电压/偏置电流能力。
	CapOpticalStatus Capability = "optical_status"
	// CapUptime 表示只读设备在线时长能力。
	CapUptime Capability = "uptime"
	// CapPortMapping 表示 UPnP IGD 端口映射能力（docs/design.md §5.11 / M6b D1）。
	CapPortMapping Capability = "port_mapping"
)

// 标准化适配器错误分类，禁止暴露凭据、Cookie、会话令牌或原始页面正文。
const (
	ErrCategoryUnreachable         = "unreachable"
	ErrCategoryAuthFailed          = "auth_failed"
	ErrCategorySessionExpired      = "session_expired"
	ErrCategoryParseFailed         = "parse_failed"
	ErrCategoryRateLimited         = "rate_limited"
	ErrCategoryUnsupportedFirmware = "unsupported_firmware"
)

// AdapterError 携带规范化错误分类与脱敏后的简短消息。
type AdapterError struct {
	Category string
	Message  string
}

func (e *AdapterError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message == "" {
		return e.Category
	}
	return fmt.Sprintf("%s: %s", e.Category, e.Message)
}

// ErrorCategory 从任意 error 中提取标准错误分类（未包装时回退 unreachable）。
func ErrorCategory(err error) string {
	if err == nil {
		return ""
	}
	var ae *AdapterError
	if errors.As(err, &ae) && ae.Category != "" {
		return ae.Category
	}
	return ErrCategoryUnreachable
}

// DeviceInfo 表示适配器 Probe 返回的基础设备只读信息（绝不含序列号/LOID）。
type DeviceInfo struct {
	Vendor          string `json:"vendor,omitempty"`
	Model           string `json:"model,omitempty"`
	FirmwareVersion string `json:"firmware_version,omitempty"`
	HardwareVersion string `json:"hardware_version,omitempty"`
	PONMode         string `json:"pon_mode,omitempty"`
}

// WANStatus 表示只读 WAN 口白名单状态与地址（仅用于显示与 netdiag 交叉验证，不作为 DDNS 来源；绝不含 PPPoE 用户名、MAC 或 DNS）。
type WANStatus struct {
	IPv4            string `json:"ipv4,omitempty"`
	IPv6            string `json:"ipv6,omitempty"`
	IPv6Prefix      string `json:"ipv6_prefix,omitempty"`
	Gateway         string `json:"gateway,omitempty"`
	IPv6Gateway     string `json:"ipv6_gateway,omitempty"`
	ConnectionState string `json:"connection_state,omitempty"`
	ConnectionType  string `json:"connection_type,omitempty"`
}

// OpticalStatus 表示只读 PON 与光模块读数（取得到哪些返回哪些，超范围字段置 nil 并记告警）。
type OpticalStatus struct {
	PONStatus     string   `json:"pon_status,omitempty"`
	PONRegistered *bool    `json:"pon_registered,omitempty"`
	RxPowerDBm    *float64 `json:"rx_power_dbm,omitempty"`
	TxPowerDBm    *float64 `json:"tx_power_dbm,omitempty"`
	TemperatureC  *float64 `json:"temperature_c,omitempty"`
	VoltageV      *float64 `json:"voltage_v,omitempty"`
	BiasCurrentMA *float64 `json:"bias_current_ma,omitempty"`
}

// UptimeStatus 表示设备只读在线时长。
type UptimeStatus struct {
	UptimeSeconds *uint64 `json:"uptime_seconds,omitempty"`
}

// EndpointCallStat 记录单次光猫会话中某个只读端点的访问次数与最近 HTTP 状态码（qa.md A1 #2，不含任何响应体或凭据）。
type EndpointCallStat struct {
	Method     string `json:"method"`
	Target     string `json:"target"`
	StatusCode int    `json:"status_code"`
	Count      int    `json:"count"`
}

// ONTSnapshot 汇总单次「登录 → 读取状态 → 登出」会话中获得的全部只读数据。
type ONTSnapshot struct {
	ReadAt            time.Time          `json:"read_at"`
	Device            *DeviceInfo        `json:"device,omitempty"`
	Optical           *OpticalStatus     `json:"optical,omitempty"`
	WAN               *WANStatus         `json:"wan,omitempty"`
	Uptime            *UptimeStatus      `json:"uptime,omitempty"`
	Warnings          []string           `json:"warnings,omitempty"`
	FirmwareFamily    string             `json:"firmware_family,omitempty"`
	LoginPath         string             `json:"login_path,omitempty"`
	ResolvedEndpoints map[string]string  `json:"resolved_endpoints,omitempty"`
	EndpointStats     []EndpointCallStat `json:"endpoint_stats,omitempty"`
}

// Adapter 定义设计文档 §5.11 的基础设备适配器接口。
type Adapter interface {
	Name() string
	Capabilities() []Capability
	Probe(ctx context.Context) (*DeviceInfo, error)
}

// WANStatusReader 定义只读 WAN 状态能力接口（M5 §4.1）。
type WANStatusReader interface {
	ReadWANStatus(ctx context.Context) (*WANStatus, error)
}

// OpticalStatusReader 定义只读光模块与 PON 状态能力接口（M5 §4.1）。
type OpticalStatusReader interface {
	ReadOpticalStatus(ctx context.Context) (*OpticalStatus, error)
}

// UptimeReader 定义只读在线时长能力接口（M5 §4.1）。
type UptimeReader interface {
	ReadUptime(ctx context.Context) (*UptimeStatus, error)
}

// ONTSnapshotReader 在单次无状态会话中读取全部只读状态并在返回前登出（M5 D8）。
type ONTSnapshotReader interface {
	Adapter
	WANStatusReader
	OpticalStatusReader
	UptimeReader
	ReadSnapshot(ctx context.Context) (*ONTSnapshot, error)
}

// PortMappingEntry 表示路由器上的一条 UPnP IGD 端口映射条目（M6b D1/D2/D8）。
type PortMappingEntry struct {
	RemoteHost     string `json:"remote_host"`
	ExternalPort   int    `json:"external_port"`
	Protocol       string `json:"protocol"`
	InternalPort   int    `json:"internal_port"`
	InternalClient string `json:"internal_client"`
	Enabled        bool   `json:"enabled"`
	Description    string `json:"description"`
	LeaseDuration  int    `json:"lease_duration"`
}

// PortMappingAddRequest 描述通过 UPnP IGD 添加或续租端口映射的调用入参（M6b D3/D4）。
// 注意：NewInternalClient 由写客户端固定取与 IGD 通信的物理出口 IPv4 源地址，不由调用方传入。
type PortMappingAddRequest struct {
	ExternalPort  int
	InternalPort  int
	LeaseDuration int
	Description   string
}

// PortMapper 定义 docs/design.md §5.11 的可选端口映射能力接口（M6b D1）。
type PortMapper interface {
	Adapter
	GetExternalIPv4(ctx context.Context) (string, error)
	GetMapping(ctx context.Context, externalPort int) (*PortMappingEntry, error)
	ListMappings(ctx context.Context, maxEntries int) ([]PortMappingEntry, error)
	AddMapping(ctx context.Context, req PortMappingAddRequest) (*PortMappingEntry, error)
	DeleteMapping(ctx context.Context, externalPort int) error
}

// ValidateOpticalRanges 按 M5 §4.3 #3 校验光模块读数范围：
// 超出合理物理范围的字段置为 nil 并返回告警列表，不视为失败错误。
func ValidateOpticalRanges(st *OpticalStatus) []string {
	if st == nil {
		return nil
	}
	var warnings []string
	if st.RxPowerDBm != nil && (*st.RxPowerDBm < -40.0 || *st.RxPowerDBm > 10.0) {
		warnings = append(warnings, fmt.Sprintf("rx_power_dbm out of valid range [-40, +10] dBm (got %.2f), cleared", *st.RxPowerDBm))
		st.RxPowerDBm = nil
	}
	if st.TxPowerDBm != nil && (*st.TxPowerDBm < -40.0 || *st.TxPowerDBm > 10.0) {
		warnings = append(warnings, fmt.Sprintf("tx_power_dbm out of valid range [-40, +10] dBm (got %.2f), cleared", *st.TxPowerDBm))
		st.TxPowerDBm = nil
	}
	if st.TemperatureC != nil && (*st.TemperatureC < -40.0 || *st.TemperatureC > 120.0) {
		warnings = append(warnings, fmt.Sprintf("temperature_c out of valid range [-40, +120] C (got %.2f), cleared", *st.TemperatureC))
		st.TemperatureC = nil
	}
	if st.VoltageV != nil && (*st.VoltageV < 0.0 || *st.VoltageV > 10.0) {
		warnings = append(warnings, fmt.Sprintf("voltage_v out of valid range [0, 10] V (got %.2f), cleared", *st.VoltageV))
		st.VoltageV = nil
	}
	if st.BiasCurrentMA != nil && (*st.BiasCurrentMA < 0.0 || *st.BiasCurrentMA > 200.0) {
		warnings = append(warnings, fmt.Sprintf("bias_current_ma out of valid range [0, 200] mA (got %.2f), cleared", *st.BiasCurrentMA))
		st.BiasCurrentMA = nil
	}
	return warnings
}
