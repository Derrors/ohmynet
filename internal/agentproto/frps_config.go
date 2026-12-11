package agentproto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"
	"unicode"
)

// ErrInvalidFRPSConfig 表示 frps 配置违反白名单或字段值约束。
var ErrInvalidFRPSConfig = errors.New("invalid frps config")

// PortRange 描述 frps allowPorts 的单个端口或端口范围。
type PortRange struct {
	Start  int `json:"start,omitempty"`
	End    int `json:"end,omitempty"`
	Single int `json:"single,omitempty"`
}

// FRPSConfig 定义允许通过 agent API 管理的 frps 严格白名单配置（M3c §2.3、Q1 #1）：
// 仅开放 bindPort、vhostHTTPPort、vhostHTTPSPort、subDomainHost、transport.tls.force、
// transport.maxPoolCount、allowPorts、maxPortsPerClient、log.level（以及独立传递的 auth_token）。
// 明确排除 webServer、httpPlugins、sshTunnelGateway、enablePrometheus、kcpBindPort、quicBindPort、bindAddr 与 TLS 证书路径。
type FRPSConfig struct {
	BindPort          int         `json:"bind_port"`
	VhostHTTPPort     int         `json:"vhost_http_port,omitempty"`
	VhostHTTPSPort    int         `json:"vhost_https_port,omitempty"`
	SubDomainHost     string      `json:"sub_domain_host,omitempty"`
	TLSForce          *bool       `json:"tls_force,omitempty"`
	MaxPoolCount      int64       `json:"max_pool_count,omitempty"`
	AllowPorts        []PortRange `json:"allow_ports,omitempty"`
	MaxPortsPerClient int64       `json:"max_ports_per_client,omitempty"`
	LogLevel          string      `json:"log_level,omitempty"`
}

// ConfigFieldDiff 描述 Reconciler Plan 中的单字段 diff（凭据绝不出现明文）。
type ConfigFieldDiff struct {
	Field  string `json:"field"`
	Action string `json:"action"` // add | update | remove | unchanged
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
}

// DefaultFRPSConfig 返回符合 M3c Q1 #5 建议的默认 frps 配置（默认开启 transport.tls.force=true）。
func DefaultFRPSConfig() FRPSConfig {
	tlsForce := true
	return FRPSConfig{
		BindPort:          7000,
		TLSForce:          &tlsForce,
		MaxPoolCount:      5,
		MaxPortsPerClient: 0,
		LogLevel:          "info",
	}
}

// EffectiveTLSForce 返回归一化后的 transport.tls.force 布尔值（nil 视为 true，符合 Q1 #5）。
func (c FRPSConfig) EffectiveTLSForce() bool {
	if c.TLSForce == nil {
		return true
	}
	return *c.TLSForce
}

// NormalizeAndValidateFRPSConfig 校验并规范化 frps 白名单配置。
func NormalizeAndValidateFRPSConfig(in FRPSConfig) (FRPSConfig, error) {
	out := in

	if out.BindPort < 1 || out.BindPort > 65535 {
		return FRPSConfig{}, fmt.Errorf("%w: bind_port must be between 1 and 65535", ErrInvalidFRPSConfig)
	}
	if out.VhostHTTPPort < 0 || out.VhostHTTPPort > 65535 {
		return FRPSConfig{}, fmt.Errorf("%w: vhost_http_port must be between 0 and 65535", ErrInvalidFRPSConfig)
	}
	if out.VhostHTTPSPort < 0 || out.VhostHTTPSPort > 65535 {
		return FRPSConfig{}, fmt.Errorf("%w: vhost_https_port must be between 0 and 65535", ErrInvalidFRPSConfig)
	}
	if out.VhostHTTPPort > 0 && out.VhostHTTPSPort > 0 && out.VhostHTTPPort == out.VhostHTTPSPort {
		return FRPSConfig{}, fmt.Errorf("%w: vhost_http_port and vhost_https_port must not be equal", ErrInvalidFRPSConfig)
	}

	out.SubDomainHost = strings.TrimSpace(out.SubDomainHost)
	if len(out.SubDomainHost) > 253 {
		return FRPSConfig{}, fmt.Errorf("%w: sub_domain_host exceeds 253 characters", ErrInvalidFRPSConfig)
	}
	for _, r := range out.SubDomainHost {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return FRPSConfig{}, fmt.Errorf("%w: sub_domain_host contains invalid whitespace or control characters", ErrInvalidFRPSConfig)
		}
	}

	tlsForce := out.EffectiveTLSForce()
	out.TLSForce = &tlsForce

	if out.MaxPoolCount == 0 {
		out.MaxPoolCount = 5
	}
	if out.MaxPoolCount < 1 || out.MaxPoolCount > 1000 {
		return FRPSConfig{}, fmt.Errorf("%w: max_pool_count must be between 1 and 1000", ErrInvalidFRPSConfig)
	}

	if out.MaxPortsPerClient < 0 || out.MaxPortsPerClient > 65535 {
		return FRPSConfig{}, fmt.Errorf("%w: max_ports_per_client must be between 0 and 65535", ErrInvalidFRPSConfig)
	}

	if len(out.AllowPorts) > 64 {
		return FRPSConfig{}, fmt.Errorf("%w: allow_ports cannot exceed 64 entries", ErrInvalidFRPSConfig)
	}
	if len(out.AllowPorts) > 0 {
		cleaned := make([]PortRange, 0, len(out.AllowPorts))
		for i, pr := range out.AllowPorts {
			if pr.Single != 0 {
				if pr.Start != 0 || pr.End != 0 {
					return FRPSConfig{}, fmt.Errorf("%w: allow_ports[%d] cannot combine single with start/end", ErrInvalidFRPSConfig, i)
				}
				if pr.Single < 1 || pr.Single > 65535 {
					return FRPSConfig{}, fmt.Errorf("%w: allow_ports[%d].single out of range", ErrInvalidFRPSConfig, i)
				}
				cleaned = append(cleaned, PortRange{Single: pr.Single})
			} else {
				if pr.Start < 1 || pr.Start > 65535 || pr.End < 1 || pr.End > 65535 || pr.Start > pr.End {
					return FRPSConfig{}, fmt.Errorf("%w: allow_ports[%d] range [%d..%d] is invalid", ErrInvalidFRPSConfig, i, pr.Start, pr.End)
				}
				if pr.Start == pr.End {
					cleaned = append(cleaned, PortRange{Single: pr.Start})
				} else {
					cleaned = append(cleaned, PortRange{Start: pr.Start, End: pr.End})
				}
			}
		}
		sort.Slice(cleaned, func(i, j int) bool {
			ai := cleaned[i].Single
			if ai == 0 {
				ai = cleaned[i].Start
			}
			aj := cleaned[j].Single
			if aj == 0 {
				aj = cleaned[j].Start
			}
			if ai != aj {
				return ai < aj
			}
			return cleaned[i].End < cleaned[j].End
		})
		out.AllowPorts = cleaned
	} else {
		out.AllowPorts = nil
	}

	level := strings.ToLower(strings.TrimSpace(out.LogLevel))
	if level == "" {
		level = "info"
	}
	switch level {
	case "trace", "debug", "info", "warn", "error":
		out.LogLevel = level
	default:
		return FRPSConfig{}, fmt.Errorf("%w: invalid log_level %q (allowed: trace, debug, info, warn, error)", ErrInvalidFRPSConfig, out.LogLevel)
	}

	return out, nil
}

// DecodeStrictJSON 使用 DisallowUnknownFields 解码受限长度 JSON，拒绝任何白名单外字段与尾随垃圾数据。
func DecodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

// FormatAllowPorts 将端口范围列表格式化为可读字符串（如 "10000-20000,30000"），用于 diff 展示。
func FormatAllowPorts(ranges []PortRange) string {
	if len(ranges) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if r.Single > 0 {
			parts = append(parts, fmt.Sprintf("%d", r.Single))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", r.Start, r.End))
		}
	}
	return strings.Join(parts, ",")
}

// DiffFRPSConfig 计算当前 agent 配置与期望配置的字段级 diff（token 仅以状态标签展示，绝不含明文）。
// tokenStatus 取值："unchanged" | "set" | "changed"。
func DiffFRPSConfig(current FRPSConfig, currentConfigured bool, desired FRPSConfig, tokenStatus string) []ConfigFieldDiff {
	curNorm, _ := NormalizeAndValidateFRPSConfig(current)
	desNorm, _ := NormalizeAndValidateFRPSConfig(desired)

	diffs := make([]ConfigFieldDiff, 0, 10)
	addField := func(name string, before, after any) {
		if !currentConfigured {
			diffs = append(diffs, ConfigFieldDiff{Field: name, Action: "add", After: after})
			return
		}
		if reflect.DeepEqual(before, after) {
			return
		}
		diffs = append(diffs, ConfigFieldDiff{Field: name, Action: "update", Before: before, After: after})
	}

	addField("bind_port", curNorm.BindPort, desNorm.BindPort)
	addField("vhost_http_port", curNorm.VhostHTTPPort, desNorm.VhostHTTPPort)
	addField("vhost_https_port", curNorm.VhostHTTPSPort, desNorm.VhostHTTPSPort)
	addField("sub_domain_host", curNorm.SubDomainHost, desNorm.SubDomainHost)
	addField("tls_force", curNorm.EffectiveTLSForce(), desNorm.EffectiveTLSForce())
	addField("max_pool_count", curNorm.MaxPoolCount, desNorm.MaxPoolCount)
	addField("allow_ports", FormatAllowPorts(curNorm.AllowPorts), FormatAllowPorts(desNorm.AllowPorts))
	addField("max_ports_per_client", curNorm.MaxPortsPerClient, desNorm.MaxPortsPerClient)
	addField("log_level", curNorm.LogLevel, desNorm.LogLevel)

	switch tokenStatus {
	case "set":
		diffs = append(diffs, ConfigFieldDiff{Field: "auth_token", Action: "add", After: "set"})
	case "changed":
		diffs = append(diffs, ConfigFieldDiff{Field: "auth_token", Action: "update", Before: "set", After: "will_replace"})
	}
	return diffs
}
