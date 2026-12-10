// Package device 管理家庭网络设备清单（PocketBase devices 集合与 /api/devices CRUD）。
// 结构与 docs/design.md §4 对齐：M2b 阶段支持手动维护设备名、类型、MAC 与 IP 列表，
// 并预留 vendor、adapter、capabilities、last_seen 给 M5 自动发现与设备适配器。
package device

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const (
	// ModuleName 为设备模块名称（用于审计日志标记）。
	ModuleName = "device"

	KindONT    = "ont"
	KindRouter = "router"
	KindSwitch = "switch"
	KindHost   = "host"
	KindClient = "client"

	ActionDeviceCreate = "device.create"
	ActionDeviceUpdate = "device.update"
	ActionDeviceDelete = "device.delete"

	maxNameLength  = 128
	maxNotesLength = 2000
	maxSiteLength  = 64
	maxIPsPerDev   = 128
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

var (
	// ErrNotFound 表示目标设备不存在。
	ErrNotFound = errors.New("device not found")
	// ErrInvalidInput 表示请求参数不合法（如缺少名称、非法 MAC/IP 或设备类型）。
	ErrInvalidInput = errors.New("invalid device input")
	// ErrConflict 表示 MAC 或 IP 已被其他设备占用。
	ErrConflict = errors.New("device conflict")
)

// DeviceDTO 表示对外返回的设备记录。
type DeviceDTO struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	MAC          string   `json:"mac"`
	IPs          []string `json:"ips"`
	Vendor       string   `json:"vendor,omitempty"`
	Adapter      string   `json:"adapter,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
	LastSeen     string   `json:"last_seen,omitempty"`
	Notes        string   `json:"notes"`
	Site         string   `json:"site,omitempty"`
	Created      string   `json:"created"`
	Updated      string   `json:"updated"`
}

// CreateInput 定义新建设备的请求参数。
type CreateInput struct {
	Name  string   `json:"name"`
	Kind  string   `json:"kind,omitempty"`
	MAC   string   `json:"mac,omitempty"`
	IPs   []string `json:"ips,omitempty"`
	Notes string   `json:"notes,omitempty"`
	Site  string   `json:"site,omitempty"`
}

// UpdateInput 定义更新设备的请求参数（指针字段支持部分更新 PATCH 与全量 PUT）。
type UpdateInput struct {
	Name  *string   `json:"name,omitempty"`
	Kind  *string   `json:"kind,omitempty"`
	MAC   *string   `json:"mac,omitempty"`
	IPs   *[]string `json:"ips,omitempty"`
	Notes *string   `json:"notes,omitempty"`
	Site  *string   `json:"site,omitempty"`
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

// NormalizeMAC 将常见 MAC 写法（aa:bb:cc:dd:ee:ff、AA-BB-CC-DD-EE-FF、aabb.ccdd.eeff、aabbccddeeff）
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
