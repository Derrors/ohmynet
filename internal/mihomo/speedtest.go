package mihomo

import (
	"fmt"
	"net/url"
	"strings"
)

const (
	// DefaultSpeedtestURL 与 mihomo 上游默认的延迟探测地址一致。
	// 按 M4b A2 约定，该字面量在整个代码库中仅在此具名常量中出现一次；测试一律使用 example.com/httptest 或引用本常量名。
	DefaultSpeedtestURL = "https://www.gstatic.com/generate_204"

	// MaxSpeedtestURLLen 为测速 URL 允许的最大长度（§2.2）。
	MaxSpeedtestURLLen = 512
)

// ValidateSpeedtestURL 校验测速探测 URL（供实例设置接口与控制台测速接口共用，M4b §2.2 / A2）：
//   - 若 allowEmpty=true 且输入为空白，返回 "", nil；
//   - 仅允许 http / https 协议，长度上限 512，必须包含 host，禁止携带 userinfo；
//   - 不做 SSRF 过滤（测速请求由 mihomo 经代理节点发出，不经过 ohmynet 出站）。
func ValidateSpeedtestURL(raw string, allowEmpty bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if allowEmpty {
			return "", nil
		}
		return "", fmt.Errorf("%w: speedtest url is required", ErrInvalidInput)
	}
	if len(trimmed) > MaxSpeedtestURLLen {
		return "", fmt.Errorf("%w: speedtest url exceeds %d bytes", ErrInvalidInput, MaxSpeedtestURLLen)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", fmt.Errorf("%w: speedtest url contains control characters", ErrInvalidInput)
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid speedtest url: %v", ErrInvalidInput, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%w: speedtest url scheme must be http or https", ErrInvalidInput)
	}
	if u.Host == "" || strings.TrimSpace(u.Hostname()) == "" {
		return "", fmt.Errorf("%w: speedtest url must include host", ErrInvalidInput)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: speedtest url must not contain userinfo", ErrInvalidInput)
	}
	u.Scheme = scheme
	return u.String(), nil
}
