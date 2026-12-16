package device

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/settings"
)

const (
	// DiscoverySettingsKey 为设备发现设置在 _params 表中的配置键。
	DiscoverySettingsKey = "ohmynet.device.discovery"

	minNeighborIntervalSec = 15
	maxNeighborIntervalSec = 3600
	defaultNeighborIntSec  = 60

	// MinActiveIntervalSec 为 mDNS + SSDP 主动查询的硬下限（M5 D5：合计每分钟最多 1 次）。
	MinActiveIntervalSec = 60
	maxActiveIntervalSec = 86400
	defaultActiveIntSec  = 300 // 默认 5 分钟

	minIPv4TTLHours     = 1
	maxIPv4TTLHours     = 720
	defaultIPv4TTLHours = 24

	minIPv6TTLHours     = 1
	maxIPv6TTLHours     = 168
	defaultIPv6TTLHours = 2
)

// DiscoverySettings 描述设备发现全局配置（M5 §3.3 / D5 / C3）。
// Enabled 默认关闭，仅在用户显式开启后才会执行后台轮询与主动查询。
type DiscoverySettings struct {
	Enabled             bool   `json:"enabled"`
	NeighborEnabled     bool   `json:"neighbor_enabled"`
	MDNSEnabled         bool   `json:"mdns_enabled"`
	SSDPEnabled         bool   `json:"ssdp_enabled"`
	PTREnabled          bool   `json:"ptr_enabled"`
	TrafficEnabled      bool   `json:"traffic_enabled"`
	NeighborIntervalSec int    `json:"neighbor_interval_sec"`
	ActiveIntervalSec   int    `json:"active_interval_sec"`
	IPv4TTLHours        int    `json:"ipv4_ttl_hours"`
	IPv6TTLHours        int    `json:"ipv6_ttl_hours"`
	Interface           string `json:"interface"`
}

// DefaultDiscoverySettings 返回默认设备发现设置（总开关与 PTR 反查默认关闭）。
func DefaultDiscoverySettings() DiscoverySettings {
	return DiscoverySettings{
		Enabled:             false,
		NeighborEnabled:     true,
		MDNSEnabled:         true,
		SSDPEnabled:         true,
		PTREnabled:          false,
		TrafficEnabled:      true,
		NeighborIntervalSec: defaultNeighborIntSec,
		ActiveIntervalSec:   defaultActiveIntSec,
		IPv4TTLHours:        defaultIPv4TTLHours,
		IPv6TTLHours:        defaultIPv6TTLHours,
		Interface:           "",
	}
}

// ValidateDiscoverySettings 校验并规范化发现配置，强制执行 D5 频率下限。
func ValidateDiscoverySettings(in DiscoverySettings) (DiscoverySettings, error) {
	out := in
	out.Interface = strings.TrimSpace(out.Interface)
	if len(out.Interface) > 64 {
		return out, fmt.Errorf("%w: interface name too long", ErrInvalidInput)
	}
	if out.NeighborIntervalSec == 0 {
		out.NeighborIntervalSec = defaultNeighborIntSec
	}
	if out.NeighborIntervalSec < minNeighborIntervalSec || out.NeighborIntervalSec > maxNeighborIntervalSec {
		return out, fmt.Errorf("%w: neighbor_interval_sec must be between %d and %d", ErrInvalidInput, minNeighborIntervalSec, maxNeighborIntervalSec)
	}
	if out.ActiveIntervalSec == 0 {
		out.ActiveIntervalSec = defaultActiveIntSec
	}
	if out.ActiveIntervalSec < MinActiveIntervalSec || out.ActiveIntervalSec > maxActiveIntervalSec {
		return out, fmt.Errorf("%w: active_interval_sec must be between %d and %d (D5 rate limit)", ErrInvalidInput, MinActiveIntervalSec, maxActiveIntervalSec)
	}
	if out.IPv4TTLHours == 0 {
		out.IPv4TTLHours = defaultIPv4TTLHours
	}
	if out.IPv4TTLHours < minIPv4TTLHours || out.IPv4TTLHours > maxIPv4TTLHours {
		return out, fmt.Errorf("%w: ipv4_ttl_hours must be between %d and %d", ErrInvalidInput, minIPv4TTLHours, maxIPv4TTLHours)
	}
	if out.IPv6TTLHours == 0 {
		out.IPv6TTLHours = defaultIPv6TTLHours
	}
	if out.IPv6TTLHours < minIPv6TTLHours || out.IPv6TTLHours > maxIPv6TTLHours {
		return out, fmt.Errorf("%w: ipv6_ttl_hours must be between %d and %d", ErrInvalidInput, minIPv6TTLHours, maxIPv6TTLHours)
	}
	return out, nil
}

// GetDiscoverySettings 读取持久化的设备发现配置（不存在时返回默认值：Enabled=false）。
func (s *Service) GetDiscoverySettings() DiscoverySettings {
	st, ok, err := settings.Get[DiscoverySettings](s.app, DiscoverySettingsKey)
	if err != nil || !ok {
		return DefaultDiscoverySettings()
	}
	norm, vErr := ValidateDiscoverySettings(st)
	if vErr != nil {
		return DefaultDiscoverySettings()
	}
	return norm
}

// UpdateDiscoverySettings 保存设备发现配置、写入审计并唤醒后台调度器。
func (s *Service) UpdateDiscoverySettings(ctx context.Context, actor, ip string, in DiscoverySettings) (DiscoverySettings, error) {
	norm, err := ValidateDiscoverySettings(in)
	if err != nil {
		return DiscoverySettings{}, err
	}
	if err := settings.Set(s.app, DiscoverySettingsKey, norm); err != nil {
		return DiscoverySettings{}, fmt.Errorf("save discovery settings: %w", err)
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: ActionDiscoverySettings,
		Target: DiscoverySettingsKey,
		Result: audit.ResultOK,
		IP:     ip,
		Detail: map[string]any{
			"enabled":               norm.Enabled,
			"neighbor_enabled":      norm.NeighborEnabled,
			"mdns_enabled":          norm.MDNSEnabled,
			"ssdp_enabled":          norm.SSDPEnabled,
			"ptr_enabled":           norm.PTREnabled,
			"traffic_enabled":       norm.TrafficEnabled,
			"neighbor_interval_sec": norm.NeighborIntervalSec,
			"active_interval_sec":   norm.ActiveIntervalSec,
			"ipv4_ttl_hours":        norm.IPv4TTLHours,
			"ipv6_ttl_hours":        norm.IPv6TTLHours,
			"interface":             norm.Interface,
		},
	})
	s.signalSchedulerReset()
	return norm, nil
}

func (st DiscoverySettings) ipv4TTL() time.Duration {
	return time.Duration(st.IPv4TTLHours) * time.Hour
}

func (st DiscoverySettings) ipv6TTL() time.Duration {
	return time.Duration(st.IPv6TTLHours) * time.Hour
}
