package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"

	"github.com/spf13/cobra"
)

const (
	// DefaultHealthcheckURL 为 ohmynet healthcheck 子命令默认探测地址。
	DefaultHealthcheckURL = "http://127.0.0.1:8787/api/health"
	// EnvHealthcheckURL 允许通过环境变量覆盖默认健康检查 URL（适用于自定义监听端口场景）。
	EnvHealthcheckURL = "OHMYNET_HEALTHCHECK_URL"

	defaultHealthcheckTimeout = 5 * time.Second
	maxHealthcheckBodyBytes   = 64 * 1024
)

func (rt *Runtime) newHealthcheckCommand() *cobra.Command {
	var (
		targetURL string
		timeout   time.Duration
	)

	cmd := &cobra.Command{
		Use:          "healthcheck",
		Args:         cobra.NoArgs,
		Short:        "Probe the local ohmynet /api/health endpoint (for container HEALTHCHECK)",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rawURL := strings.TrimSpace(targetURL)
			if rawURL == "" {
				rawURL = strings.TrimSpace(os.Getenv(EnvHealthcheckURL))
			}
			if rawURL == "" {
				rawURL = DefaultHealthcheckURL
			}
			return RunHealthcheck(cmd.Context(), rawURL, timeout)
		},
	}

	cmd.Flags().StringVar(
		&targetURL,
		"url",
		"",
		"health endpoint URL to probe (defaults to OHMYNET_HEALTHCHECK_URL or "+DefaultHealthcheckURL+")",
	)
	cmd.Flags().DurationVar(
		&timeout,
		"timeout",
		defaultHealthcheckTimeout,
		"timeout for the health probe request",
	)

	return cmd
}

// RunHealthcheck 请求指定 /api/health 地址并校验 HTTP 200 及合法 JSON 响应体。
func RunHealthcheck(ctx context.Context, rawURL string, timeout time.Duration) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("invalid healthcheck URL %q", rawURL)
	}
	if timeout <= 0 {
		timeout = defaultHealthcheckTimeout
	}
	if ctx == nil {
		ctx = context.Background()
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fmt.Errorf("build healthcheck request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	mgr := netx.NewManager(netx.Config{})
	defer mgr.CloseIdleConnections()

	client := mgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects are not allowed for healthcheck")
		},
	})

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck unexpected status: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHealthcheckBodyBytes))
	if err != nil {
		return fmt.Errorf("read healthcheck response: %w", err)
	}
	var payload struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return fmt.Errorf("decode healthcheck response: %w", err)
	}
	if payload.Code != http.StatusOK {
		return fmt.Errorf("healthcheck response code=%d, want 200", payload.Code)
	}
	return nil
}
