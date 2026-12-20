// Package device 管理家庭网络设备清单、自动发现观测合并、待确认与忽略流程、
// 设备适配器（如 zte-ont-web）及逻辑拓扑。
package device

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	// ModuleName 为设备模块名称（用于审计日志与密钥作用域标记）。
	ModuleName = "device"

	KindONT    = "ont"
	KindRouter = "router"
	KindSwitch = "switch"
	KindHost   = "host"
	KindClient = "client"

	SourceManual     = "manual"
	SourceDiscovered = "discovered"

	ObsSourceNeighbor = "neighbor"
	ObsSourceMDNS     = "mdns"
	ObsSourceSSDP     = "ssdp"
	ObsSourcePTR      = "ptr"
	ObsSourceTraffic  = "traffic"

	KindSourceManual = "manual"
	KindSourceAuto   = "auto"

	NameSourceManual = "manual"
	NameSourceAuto   = "auto"

	VendorSourceManual = "manual"
	VendorSourceOUI    = "oui"
	VendorSourceMDNS   = "mdns"
	VendorSourceSSDP   = "ssdp"

	ModelSourceManual = "manual"
	ModelSourceMDNS   = "mdns"
	ModelSourceSSDP   = "ssdp"

	HostnameSourceManual = "manual"
	HostnameSourceMDNS   = "mdns"
	HostnameSourceSSDP   = "ssdp"
	HostnameSourcePTR    = "ptr"

	ActionDeviceCreate      = "device.create"
	ActionDeviceUpdate      = "device.update"
	ActionDeviceDelete      = "device.delete"
	ActionDeviceConfirm     = "device.confirm"
	ActionDeviceMerge       = "device.merge"
	ActionDeviceIgnore      = "device.ignore"
	ActionDeviceUnignore    = "device.unignore"
	ActionAdapterConfigure  = "device.adapter.configure"
	ActionAdapterRefresh    = "device.adapter.refresh"
	ActionDiscoverySettings = "device.discovery.settings"
	ActionDiscoveryRun      = "device.discovery.run"

	maxNameLength          = 128
	maxVendorLength        = 128
	maxModelLength         = 128
	maxHostnameLength      = 255
	maxNotesLength         = 2000
	maxIgnoreNoteLength    = 512
	maxSiteLength          = 64
	maxIPsPerDev           = 128
	maxAliasMACsPerDev     = 16
	maxDiscoveredIPsPerDev = 64
	maxObsDetailBytes      = 8 * 1024

	// DefaultIPv4TTL 为发现到的 IPv4 地址默认存活期（24 小时）。
	DefaultIPv4TTL = 24 * time.Hour
	// DefaultIPv6TTL 为发现到的 IPv6 地址默认存活期（2 小时，适配隐私地址轮换）。
	DefaultIPv6TTL = 2 * time.Hour
	// DefaultObservationRetentionDays 为 device_observations 默认保留天数（30 天）。
	DefaultObservationRetentionDays = 30
)

// AllowedKinds 定义设备类型合法枚举值。
var AllowedKinds = []string{
	KindONT,
	KindRouter,
	KindSwitch,
	KindHost,
	KindClient,
}

var allowedKindSet = map[string]bool{
	KindONT:    true,
	KindRouter: true,
	KindSwitch: true,
	KindHost:   true,
	KindClient: true,
}

type deviceNotFoundError string

func (e deviceNotFoundError) Error() string  { return string(e) }
func (deviceNotFoundError) IsNotFound() bool { return true }

var (
	// ErrNotFound 表示目标设备或记录不存在。
	ErrNotFound error = deviceNotFoundError("device not found")
	// ErrInvalidInput 表示请求参数不合法（如缺少名称、非法 MAC/IP 或设备类型）。
	ErrInvalidInput = errors.New("invalid device input")
	// ErrConflict 表示 MAC 或 IP 已被其他设备占用，或状态不允许该操作。
	ErrConflict = errors.New("device conflict")
)

// OUILookupFunc 根据规范化 MAC 查询 IEEE OUI 厂商名称；未命中返回空串。
type OUILookupFunc func(mac string) string

// DiscoveredIP 表示由发现流程观测并按 MAC 归并到设备的单条 IP 记录。
type DiscoveredIP struct {
	IP       string   `json:"ip"`
	Family   int      `json:"family"` // 4 or 6
	LastSeen string   `json:"last_seen"`
	Sources  []string `json:"sources"`
}

// IPConflict 描述自动发现到的 IP 与另一设备手动维护 IP 冲突的只读提示。
type IPConflict struct {
	IP                 string `json:"ip"`
	ManualDeviceID     string `json:"manual_device_id"`
	ManualDeviceName   string `json:"manual_device_name"`
	DiscoveredDeviceID string `json:"discovered_device_id,omitempty"`
	DiscoveredMAC      string `json:"discovered_mac,omitempty"`
}

// AdapterConfigView 是对外返回的设备适配器配置视图，永不包含明文密码。
type AdapterConfigView struct {
	Adapter                string  `json:"adapter"`
	Address                string  `json:"address"`
	Username               string  `json:"username"`
	AccountType            string  `json:"account_type,omitempty"`
	PasswordSet            bool    `json:"password_set"`
	PollIntervalSec        int     `json:"poll_interval_sec"`
	LowRxPowerThresholdDBm float64 `json:"low_rx_power_threshold_dbm"`
	Enabled                bool    `json:"enabled"`
}

// AdapterStatus 存储设备适配器最近一次只读探测结果与错误分类。
type AdapterStatus struct {
	State                     string   `json:"state"` // ok | auth_failed | session_expired | unreachable | parse_failed | rate_limited | unsupported_firmware | idle
	LastReadAt                string   `json:"last_read_at,omitempty"`
	LastSuccessAt             string   `json:"last_success_at,omitempty"`
	ErrorCategory             string   `json:"error_category,omitempty"`
	ErrorMessage              string   `json:"error_message,omitempty"`
	ConsecutiveSessionExpired int      `json:"consecutive_session_expired,omitempty"`
	AutoPollPaused            bool     `json:"auto_poll_paused"`
	AlertActive               bool     `json:"alert_active"`
	AlertReason               string   `json:"alert_reason,omitempty"`
	PONStatus                 string   `json:"pon_status,omitempty"`
	PONRegistered             *bool    `json:"pon_registered,omitempty"`
	RxPowerDBm                *float64 `json:"rx_power_dbm,omitempty"`
	TxPowerDBm                *float64 `json:"tx_power_dbm,omitempty"`
	TemperatureC              *float64 `json:"temperature_c,omitempty"`
	VoltageV                  *float64 `json:"voltage_v,omitempty"`
	BiasCurrentMA             *float64 `json:"bias_current_ma,omitempty"`
	WANIPv4                   string   `json:"wan_ipv4,omitempty"`
	WANIPv6                   string   `json:"wan_ipv6,omitempty"`
	WANIPv6Prefix             string   `json:"wan_ipv6_prefix,omitempty"`
	WANGateway                string   `json:"wan_gateway,omitempty"`
	WANIPv6Gateway            string   `json:"wan_ipv6_gateway,omitempty"`
	WANConnectionState        string   `json:"wan_connection_state,omitempty"`
	WANConnectionType         string   `json:"wan_connection_type,omitempty"`
	UptimeSeconds             *uint64  `json:"uptime_seconds,omitempty"`
	Model                     string   `json:"model,omitempty"`
	FirmwareVersion           string   `json:"firmware_version,omitempty"`
	HardwareVersion           string   `json:"hardware_version,omitempty"`
	PONMode                   string   `json:"pon_mode,omitempty"`
	Warnings                  []string `json:"warnings,omitempty"`
}

// DeviceDTO 表示对外返回的设备记录。
type DeviceDTO struct {
	ID             string             `json:"id"`
	Name           string             `json:"name"`
	NameSource     string             `json:"name_source,omitempty"`
	Kind           string             `json:"kind"`
	KindSource     string             `json:"kind_source,omitempty"`
	MAC            string             `json:"mac"`
	AliasMACs      []string           `json:"alias_macs"`
	IPs            []string           `json:"ips"`
	DiscoveredIPs  []DiscoveredIP     `json:"discovered_ips"`
	Source         string             `json:"source"`
	Confirmed      bool               `json:"confirmed"`
	Hostname       string             `json:"hostname,omitempty"`
	HostnameSource string             `json:"hostname_source,omitempty"`
	MACRandomized  bool               `json:"mac_randomized"`
	Vendor         string             `json:"vendor,omitempty"`
	VendorSource   string             `json:"vendor_source,omitempty"`
	Model          string             `json:"model,omitempty"`
	ModelSource    string             `json:"model_source,omitempty"`
	Adapter        string             `json:"adapter,omitempty"`
	AdapterConfig  *AdapterConfigView `json:"adapter_config,omitempty"`
	AdapterStatus  *AdapterStatus     `json:"adapter_status,omitempty"`
	Capabilities   []string           `json:"capabilities,omitempty"`
	FirstSeen      string             `json:"first_seen,omitempty"`
	LastSeen       string             `json:"last_seen,omitempty"`
	IPConflicts    []IPConflict       `json:"ip_conflicts,omitempty"`
	Notes          string             `json:"notes"`
	Site           string             `json:"site,omitempty"`
	Created        string             `json:"created"`
	Updated        string             `json:"updated"`
}

// CreateInput 定义新建设备的请求参数。
type CreateInput struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind,omitempty"`
	MAC      string   `json:"mac,omitempty"`
	IPs      []string `json:"ips,omitempty"`
	Hostname string   `json:"hostname,omitempty"`
	Vendor   string   `json:"vendor,omitempty"`
	Model    string   `json:"model,omitempty"`
	Notes    string   `json:"notes,omitempty"`
	Site     string   `json:"site,omitempty"`
}

// UpdateInput 定义更新设备的请求参数（指针字段支持部分更新 PATCH 与全量 PUT）。
type UpdateInput struct {
	Name              *string   `json:"name,omitempty"`
	Kind              *string   `json:"kind,omitempty"`
	MAC               *string   `json:"mac,omitempty"`
	AliasMACs         *[]string `json:"alias_macs,omitempty"`
	IPs               *[]string `json:"ips,omitempty"`
	Hostname          *string   `json:"hostname,omitempty"`
	ResetHostnameAuto *bool     `json:"reset_hostname_auto,omitempty"`
	Vendor            *string   `json:"vendor,omitempty"`
	ResetVendorAuto   *bool     `json:"reset_vendor_auto,omitempty"`
	Model             *string   `json:"model,omitempty"`
	ResetModelAuto    *bool     `json:"reset_model_auto,omitempty"`
	Notes             *string   `json:"notes,omitempty"`
	Site              *string   `json:"site,omitempty"`
}

// ConfirmInput 定义确认待确认设备时的可选参数。
type ConfirmInput struct {
	Name  *string `json:"name,omitempty"`
	Kind  *string `json:"kind,omitempty"`
	Model *string `json:"model,omitempty"`
}

// MergeDeviceInput 定义将待确认设备合并到已有设备的请求参数。
type MergeDeviceInput struct {
	TargetDeviceID string `json:"target_device_id"`
}

// IgnoreInput 定义忽略待确认设备时的可选备注。
type IgnoreInput struct {
	Note string `json:"note,omitempty"`
}

// IgnoreMACInput 定义直接添加忽略 MAC 的请求参数。
type IgnoreMACInput struct {
	MAC  string `json:"mac"`
	Note string `json:"note,omitempty"`
}

// ObservationDTO 表示单条原始观测记录。
type ObservationDTO struct {
	ID        string         `json:"id"`
	MAC       string         `json:"mac"`
	IP        string         `json:"ip"`
	Source    string         `json:"source"`
	Hostname  string         `json:"hostname,omitempty"`
	Detail    map[string]any `json:"detail,omitempty"`
	Interface string         `json:"interface,omitempty"`
	FirstSeen string         `json:"first_seen,omitempty"`
	LastSeen  string         `json:"last_seen,omitempty"`
}

// IgnoredMACDTO 表示单条被忽略的 MAC 记录。
type IgnoredMACDTO struct {
	ID      string `json:"id"`
	MAC     string `json:"mac"`
	Note    string `json:"note,omitempty"`
	Created string `json:"created"`
}

// ObservationInput 是各发现来源提交给合并引擎的标准化单条观测。
type ObservationInput struct {
	MAC         string
	IP          string
	LinkLocalIP string
	Source      string
	Hostname    string
	Detail      map[string]any
	Interface   string
	ObservedAt  time.Time
}

// MergeOptions 配置单轮观测合并的时间、地址 TTL 与本地默认网关提示。
type MergeOptions struct {
	Now        time.Time
	IPv4TTL    time.Duration
	IPv6TTL    time.Duration
	GatewayIPs []string
}

// MergeResult 记录单轮观测合并的脱敏统计结果。
type MergeResult struct {
	CreatedDevices          int          `json:"created_devices"`
	UpdatedDevices          int          `json:"updated_devices"`
	IgnoredMACs             int          `json:"ignored_macs"`
	IPMoves                 int          `json:"ip_moves"`
	ExpiredIPs              int          `json:"expired_ips"`
	ObservationUpsertErrors int          `json:"observation_upsert_errors,omitempty"`
	Conflicts               []IPConflict `json:"conflicts,omitempty"`
	UnmatchedTrafficIPs     []string     `json:"unmatched_traffic_ips,omitempty"`
}

// ValidateKind 校验并规范化设备类型；allowEmpty 为 true 时默认返回 "client"。
func ValidateKind(raw string, allowEmpty bool) (string, error) {
	k := strings.ToLower(strings.TrimSpace(raw))
	if k == "" {
		if allowEmpty {
			return KindClient, nil
		}
		return "", fmt.Errorf("%w: kind is required (allowed: %s)", ErrInvalidInput, strings.Join(AllowedKinds, ", "))
	}
	if !allowedKindSet[k] {
		return "", fmt.Errorf("%w: unsupported device kind %q (allowed: %s)", ErrInvalidInput, raw, strings.Join(AllowedKinds, ", "))
	}
	return k, nil
}

// NormalizeMAC 将常见 MAC 写法（00:00:5e:00:53:01、00-00-5E-00-53-01、0000.5e00.5301、00005e005301）
// 规范化为小写冒号分隔格式；空串原样返回空串。
func NormalizeMAC(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	hexOnly := strings.NewReplacer(":", "", "-", "", ".", "").Replace(trimmed)
	if len(hexOnly) != 12 {
		return "", fmt.Errorf("%w: invalid MAC address %q (expected 48-bit hex MAC)", ErrInvalidInput, raw)
	}
	lower := strings.ToLower(hexOnly)
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return "", fmt.Errorf("%w: invalid MAC address %q", ErrInvalidInput, raw)
		}
	}
	return fmt.Sprintf("%s:%s:%s:%s:%s:%s",
		lower[0:2], lower[2:4], lower[4:6], lower[6:8], lower[8:10], lower[10:12],
	), nil
}

// NormalizeAliasMACs 规范化并去重附属 MAC 列表（剔除空串与主 MAC 自身，上限 maxAliasMACsPerDev）。
func NormalizeAliasMACs(primaryMAC string, raw []string) ([]string, error) {
	if len(raw) > maxAliasMACsPerDev {
		return nil, fmt.Errorf("%w: too many alias MACs (%d > max %d)", ErrInvalidInput, len(raw), maxAliasMACsPerDev)
	}
	normPrimary, _ := NormalizeMAC(primaryMAC)
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw)+1)
	if normPrimary != "" {
		seen[normPrimary] = struct{}{}
	}
	for _, item := range raw {
		if strings.TrimSpace(item) == "" {
			continue
		}
		norm, err := NormalizeMAC(item)
		if err != nil {
			return nil, err
		}
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	if len(out) > maxAliasMACsPerDev {
		return nil, fmt.Errorf("%w: too many alias MACs (%d > max %d)", ErrInvalidInput, len(out), maxAliasMACsPerDev)
	}
	return out, nil
}

// IsRandomizedMAC 判断 MAC 地址是否为本地管理（locally administered）随机单播 MAC。
// IEEE 802 规范：首字节 bit 1（0x02）为 1 表示 locally administered，bit 0（0x01）为 0 表示单播。
func IsRandomizedMAC(raw string) bool {
	norm, err := NormalizeMAC(raw)
	if err != nil || norm == "" {
		return false
	}
	b, err := hex.DecodeString(norm[0:2])
	if err != nil || len(b) != 1 {
		return false
	}
	return (b[0]&0x02) != 0 && (b[0]&0x01) == 0
}

// IsInvalidDiscoveryMAC 判断 MAC 是否为全零、广播或多播 MAC（发现流程一律忽略）。
func IsInvalidDiscoveryMAC(raw string) bool {
	norm, err := NormalizeMAC(raw)
	if err != nil || norm == "" {
		return true
	}
	if norm == "00:00:00:00:00:00" || norm == "ff:ff:ff:ff:ff:ff" {
		return true
	}
	b, err := hex.DecodeString(norm[0:2])
	if err != nil || len(b) != 1 {
		return true
	}
	// bit 0 为 1 表示组播/广播 MAC
	return (b[0] & 0x01) != 0
}

// NormalizeIP 使用 netip 将 IPv4/IPv6 字面量规范化（压缩 IPv6、解包 IPv4-mapped IPv6，禁止 zone）。
func NormalizeIP(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty IP address", ErrInvalidInput)
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid IP address %q", ErrInvalidInput, raw)
	}
	if addr.Zone() != "" {
		return "", fmt.Errorf("%w: IP address %q must not include zone identifier", ErrInvalidInput, raw)
	}
	return addr.Unmap().String(), nil
}

// NormalizeDiscoveryIP 校验并规范化发现来源中的 IP：
// 拒绝未指定、回环、多播与 fake-ip（198.18.0.0/15、fc00::/18），并区分是否为链路本地地址（fe80::/10 或 169.254.0.0/16）。
func NormalizeDiscoveryIP(raw string) (ip string, family int, isLinkLocal bool, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, false, false
	}
	if idx := strings.IndexByte(trimmed, '%'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return "", 0, false, false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return "", 0, false, false
	}
	if netx.IsFakeIP(addr) {
		return "", 0, false, false
	}
	fam := 4
	if addr.Is6() {
		fam = 6
	}
	return addr.String(), fam, addr.IsLinkLocalUnicast(), true
}

// NormalizeIPs 规范化并去重 IP 列表（保留输入顺序，忽略空白条目；先校验输入条数上限以防畸形大数组）。
func NormalizeIPs(raw []string) ([]string, error) {
	if len(raw) > maxIPsPerDev {
		return nil, fmt.Errorf("%w: too many IPs (%d > max %d)", ErrInvalidInput, len(raw), maxIPsPerDev)
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		if strings.TrimSpace(item) == "" {
			continue
		}
		norm, err := NormalizeIP(item)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}
