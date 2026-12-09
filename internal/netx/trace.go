package netx

import (
	"log/slog"
	"os"
	"strings"
)

const (
	// EnvNetTrace 控制是否开启出站 socket 实际内核地址追踪日志（默认关闭）。
	EnvNetTrace = "OHMYNET_NET_TRACE"
)

// TraceEvent 记录一次出站连接的实际内核地址信息。
// LocalAddr 和 RemoteAddr 必须来源于建立连接后的内核实际返回（conn.LocalAddr / conn.RemoteAddr），
// 不得填入配置期望值，也不得包含凭据或完整 URL query。
type TraceEvent struct {
	Kind       string `json:"kind"` // dial | dns | ssdp
	Proto      string `json:"proto"`
	Host       string `json:"host,omitempty"`
	LocalAddr  string `json:"local_addr"`
	RemoteAddr string `json:"remote_addr"`
	Err        string `json:"error,omitempty"`
}

// Tracer 负责按开关输出出站连接追踪日志，并支持在测试中挂载回调钩子断言内核实际地址。
type Tracer struct {
	enabled bool
	logger  *slog.Logger
	hook    func(TraceEvent)
}

// NewTracer 创建出站追踪器。
func NewTracer(enabled bool, logger *slog.Logger, hook func(TraceEvent)) *Tracer {
	if logger == nil {
		logger = slog.Default()
	}
	return &Tracer{
		enabled: enabled,
		logger:  logger,
		hook:    hook,
	}
}

// TraceEnabledFromEnv 读取 OHMYNET_NET_TRACE 环境变量（仅 "1" / "true" 开启，默认关闭）。
func TraceEnabledFromEnv() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(EnvNetTrace)))
	return v == "1" || v == "true"
}

// Enabled 返回追踪是否开启。
func (t *Tracer) Enabled() bool {
	return t != nil && (t.enabled || t.hook != nil)
}

// Log 输出一条出站连接追踪记录。
func (t *Tracer) Log(ev TraceEvent) {
	if t == nil {
		return
	}
	if t.hook != nil {
		t.hook(ev)
	}
	if !t.enabled {
		return
	}
	attrs := []any{
		"kind", ev.Kind,
		"proto", ev.Proto,
		"local_addr", ev.LocalAddr,
		"remote_addr", ev.RemoteAddr,
	}
	if ev.Host != "" {
		attrs = append(attrs, "host", ev.Host)
	}
	if ev.Err != "" {
		attrs = append(attrs, "error", ev.Err)
	}
	t.logger.Info("netx outbound trace", attrs...)
}
