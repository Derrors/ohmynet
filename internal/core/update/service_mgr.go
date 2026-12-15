package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// DefaultHealthCheckTimeout 为升级后健康检查等待超时（M8 §5.4）。
const DefaultHealthCheckTimeout = 60 * time.Second

// ServiceManager 抽象服务的启停、运行状态查询与健康检查，生产实现为 systemd，单元测试可替换为假实现（M8 §5.7 / R1 S4）。
type ServiceManager interface {
	IsActive(ctx context.Context) (bool, error)
	Stop(ctx context.Context) error
	Start(ctx context.Context) error
	HealthCheck(ctx context.Context, expectedVersion string, timeout time.Duration) error
}

// SystemdServiceManager 通过 systemctl 管理 ohmynet.service，并轮询 /api/health 验证目标版本。
type SystemdServiceManager struct {
	UnitName     string
	HealthURL    string
	HTTPClient   *http.Client
	PollInterval time.Duration
}

// HealthURLFromListenAddr 根据 OHMYNET_LISTEN 推导本机健康检查 URL（将通配地址 0.0.0.0 / :: 归一化为回环地址）。
func HealthURLFromListenAddr(listenAddr string) string {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = "127.0.0.1:8787"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://127.0.0.1:8787/api/health"
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/api/health"
}

func (m *SystemdServiceManager) unit() string {
	if strings.TrimSpace(m.UnitName) != "" {
		return m.UnitName
	}
	return "ohmynet.service"
}

// newSystemctlCmd 构造运行在独立进程组（Setpgid: true）中的 systemctl 子进程，
// 避免终端 Ctrl-C 或 systemd 停止信号先于 Go 上下文取消直接杀死 systemctl 子进程导致状态竞态。
func newSystemctlCmd(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}

// IsActive 调用 systemctl is-active 查询服务当前运行状态，并结合标准输出的状态字判定：
//   - 退出码 0（active / reloading），或退出码 3 且状态字为 active / reloading / activating：视为运行中（覆盖自动重启间隙与重载中）；
//   - 退出码 3 且状态字为 inactive / failed / deactivating（不存在的单元亦输出 inactive 并返回 3）：视为未运行；
//   - 其他非 0 退出码（如 dbus 通信失败）、退出码 3 但状态字未知，或被信号终止：一律返回错误。
func (m *SystemdServiceManager) IsActive(ctx context.Context) (bool, error) {
	cmd := newSystemctlCmd(ctx, "is-active", m.unit())
	out, err := cmd.Output()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if exitErr.ExitCode() == 3 {
			state := strings.TrimSpace(string(out))
			switch state {
			case "active", "reloading", "activating":
				return true, nil
			case "inactive", "failed", "deactivating":
				return false, nil
			default:
				return false, fmt.Errorf("systemctl is-active %s: unexpected state %q (%w)", m.unit(), state, err)
			}
		}
		if stderr := strings.TrimSpace(string(exitErr.Stderr)); stderr != "" {
			return false, fmt.Errorf("systemctl is-active %s: %w (%s)", m.unit(), err, stderr)
		}
	}
	return false, fmt.Errorf("systemctl is-active %s: %w", m.unit(), err)
}

// Stop 调用 systemctl stop 停止服务。
func (m *SystemdServiceManager) Stop(ctx context.Context) error {
	cmd := newSystemctlCmd(ctx, "stop", m.unit())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl stop %s: %w (%s)", m.unit(), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Start 调用 systemctl start 启动服务。
func (m *SystemdServiceManager) Start(ctx context.Context) error {
	cmd := newSystemctlCmd(ctx, "start", m.unit())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl start %s: %w (%s)", m.unit(), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// HealthCheck 在 timeout 内轮询 GET /api/health，要求返回 HTTP 200 且 data.version 等于 expectedVersion。
func (m *SystemdServiceManager) HealthCheck(ctx context.Context, expectedVersion string, timeout time.Duration) error {
	if m.HTTPClient == nil {
		return fmt.Errorf("health check HTTP client is nil")
	}
	healthURL := strings.TrimSpace(m.HealthURL)
	if healthURL == "" {
		healthURL = "http://127.0.0.1:8787/api/health"
	}
	if timeout <= 0 {
		timeout = DefaultHealthCheckTimeout
	}
	interval := m.PollInterval
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}

	deadline := time.Now().Add(timeout)
	var lastErr error

	for {
		if err := probeHealthOnce(ctx, m.HTTPClient, healthURL, expectedVersion); err == nil {
			return nil
		} else {
			lastErr = err
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("health check %s timed out after %s (want version %q): last error: %w", healthURL, timeout, expectedVersion, lastErr)
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("health check cancelled: %w (last error: %v)", ctx.Err(), lastErr)
		case <-time.After(interval):
		}
	}
}

func probeHealthOnce(ctx context.Context, client *http.Client, healthURL, expectedVersion string) error {
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, healthURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UpdaterUserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Data struct {
			Version string `json:"version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return fmt.Errorf("invalid health JSON: %w", err)
	}
	if parsed.Data.Version != expectedVersion {
		return fmt.Errorf("version mismatch: got %q, want %q", parsed.Data.Version, expectedVersion)
	}
	return nil
}
