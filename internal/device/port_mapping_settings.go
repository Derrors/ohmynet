package device

import (
	"context"
	"errors"
	"fmt"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/settings"
)

const (
	// PortMappingSettingsKey 为 UPnP 端口映射全局开关与租期设置的持久化键（M6b D6）。
	PortMappingSettingsKey = "ohmynet.device.port_mapping"

	// DefaultPortMappingLeaseSeconds 为端口映射默认有限租期（D4：3600 秒）。
	DefaultPortMappingLeaseSeconds = 3600
	// MinPortMappingLeaseSeconds 为允许配置的最小有限租期（D4：1800 秒）。
	MinPortMappingLeaseSeconds = 1800
	// MaxPortMappingLeaseSeconds 为允许配置的最大有限租期（D4：86400 秒）。
	MaxPortMappingLeaseSeconds = 86400
)

var (
	// ErrPortMappingDisabled 表示 UPnP 端口映射全局开关已关闭（D6）。
	ErrPortMappingDisabled = errors.New("UPnP port mapping is disabled")
	// ErrOrphanScanRateLimited 表示手动孤儿扫描触发过于频繁（§4：每 10 分钟最多一次）。
	ErrOrphanScanRateLimited = errors.New("port mapping orphan scan is rate limited (at most once every 10 minutes)")
	// ErrConfirmRequired 表示开启 UPnP 端口映射全局开关时必须显式传 confirm=true（§4 / D6）。
	ErrConfirmRequired = errors.New("enabling UPnP port mapping requires explicit confirm=true")
)

// PortMappingSettings 描述 UPnP 端口映射全局配置（M6b D4 / D6）。
type PortMappingSettings struct {
	Enabled      bool `json:"enabled"`
	LeaseSeconds int  `json:"lease_seconds"`
}

// PortMappingSettingsUpdateInput 描述 PUT /api/device/port-mapping/settings 的请求载荷。
type PortMappingSettingsUpdateInput struct {
	Enabled      *bool `json:"enabled,omitempty"`
	LeaseSeconds *int  `json:"lease_seconds,omitempty"`
	Confirm      bool  `json:"confirm"`
}

// DefaultPortMappingSettings 返回默认配置（全局开关默认关闭，默认租期 3600 秒）。
func DefaultPortMappingSettings() PortMappingSettings {
	return PortMappingSettings{
		Enabled:      false,
		LeaseSeconds: DefaultPortMappingLeaseSeconds,
	}
}

func normalizePortMappingSettings(in PortMappingSettings) PortMappingSettings {
	out := in
	if out.LeaseSeconds < MinPortMappingLeaseSeconds || out.LeaseSeconds > MaxPortMappingLeaseSeconds {
		out.LeaseSeconds = DefaultPortMappingLeaseSeconds
	}
	return out
}

// GetPortMappingSettings 读取当前 UPnP 端口映射设置（缺省为 enabled=false, lease_seconds=3600）。
func (s *Service) GetPortMappingSettings() PortMappingSettings {
	def := DefaultPortMappingSettings()
	cfg, ok, err := settings.Get[PortMappingSettings](s.app, PortMappingSettingsKey)
	if err != nil || !ok {
		return def
	}
	return normalizePortMappingSettings(cfg)
}

// IsPortMappingEnabled 返回当前全局 UPnP 端口映射开关状态（供 upnpigd.Client 第二道防线实时查询，D6）。
func (s *Service) IsPortMappingEnabled() bool {
	return s.GetPortMappingSettings().Enabled
}

// UpdatePortMappingSettings 校验并持久化 UPnP 端口映射开关与租期，并写入审计日志（D6 / §4）。
// 当开关从关闭变为开启时，必须显式传入 confirm=true。
func (s *Service) UpdatePortMappingSettings(ctx context.Context, actor, ip string, in PortMappingSettingsUpdateInput) (PortMappingSettings, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	cur := s.GetPortMappingSettings()
	next := cur

	if in.Enabled != nil {
		if *in.Enabled && !cur.Enabled && !in.Confirm {
			return PortMappingSettings{}, fmt.Errorf("%w: %w", ErrInvalidInput, ErrConfirmRequired)
		}
		next.Enabled = *in.Enabled
	}
	if in.LeaseSeconds != nil {
		v := *in.LeaseSeconds
		if v < MinPortMappingLeaseSeconds || v > MaxPortMappingLeaseSeconds {
			return PortMappingSettings{}, fmt.Errorf("%w: lease_seconds must be between %d and %d", ErrInvalidInput, MinPortMappingLeaseSeconds, MaxPortMappingLeaseSeconds)
		}
		next.LeaseSeconds = v
	}

	if err := settings.Set(s.app, PortMappingSettingsKey, next); err != nil {
		return PortMappingSettings{}, fmt.Errorf("save port mapping settings: %w", err)
	}

	if s.audit != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "device.port_mapping.settings.update",
			Target: PortMappingSettingsKey,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"enabled":          next.Enabled,
				"previous_enabled": cur.Enabled,
				"lease_seconds":    next.LeaseSeconds,
				"confirmed":        in.Confirm,
			},
			IP: ip,
		})
	}

	s.signalPortMappingReset()
	return next, nil
}
