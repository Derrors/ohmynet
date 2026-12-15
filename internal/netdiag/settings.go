// Package netdiag 实现家庭网络环境诊断（物理出口、TUN 干扰、只读 UPnP IGD、
// 多源公网 IPv4/IPv6 回显共识、NAT 类型、IPv6 前缀变化、DNS fake-ip 劫持与规则引擎建议）。
package netdiag

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"sync"

	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/internal/netx/ipclass"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// SettingsKey 为 netdiag 配置在 core/settings 中的持久化键名。
	SettingsKey = "ohmynet.netdiag.settings"

	// DefaultIntervalMinutes 为默认定时诊断间隔（30 分钟）。
	DefaultIntervalMinutes = 30
	// MinIntervalMinutes 为允许的最短定时诊断间隔（10 分钟）。
	MinIntervalMinutes = 10
	// MaxIntervalMinutes 为允许的最长定时诊断间隔（24 小时）。
	MaxIntervalMinutes = 1440

	// MinEchoSourcesV4 为 IPv4 回显源最少条数（至少 3 个以支持多数决）。
	MinEchoSourcesV4 = 3
	// MinEchoSourcesV6 为 IPv6 回显源最少条数（至少 2 个以支持多数决共识）。
	MinEchoSourcesV6 = 2
	// MaxEchoSources 为回显源列表最大长度上限。
	MaxEchoSources = 10
	// MaxDNSUpstreams 为 DNS 上游列表最大长度上限。
	MaxDNSUpstreams = 10

	// DefaultLinkWindowRounds 为链路诊断状态判定默认窗口轮数（D7）。
	DefaultLinkWindowRounds = 6
	// MinLinkWindowRounds 为链路诊断状态判定窗口轮数下限（§2）。
	MinLinkWindowRounds = 3
	// MaxLinkWindowRounds 为链路诊断状态判定窗口轮数上限（§2）。
	MaxLinkWindowRounds = 20
)

// DefaultEchoSourcesV4 为默认 IPv4 公网回显源（纯文本 HTTPS，含中国大陆直连可用源与海外回退源）。
var DefaultEchoSourcesV4 = []string{
	"https://ip.3322.net",
	"https://myip.ipip.net/s",
	"https://ifconfig.me/ip",
	"https://v4.ident.me",
	"https://ipv4.icanhazip.com",
}

// DefaultEchoSourcesV6 为默认 IPv6 公网回显源（纯文本 HTTPS）。
var DefaultEchoSourcesV6 = []string{
	"https://ipv6.ddnspod.com",
	"https://v6.ident.me",
	"https://ipv6.icanhazip.com",
	"https://api6.ipify.org",
	"https://v6.ip.zxinc.org/getip",
}

// ErrInvalidSettings 表示诊断配置校验失败。
var ErrInvalidSettings = errors.New("invalid netdiag settings")

// LinkSettings 定义 M6a 链路诊断子配置（§2 / D2 / D7 / D12）。
type LinkSettings struct {
	Enabled      bool   `json:"enabled"`
	ProxyURL     string `json:"proxy_url"`
	WindowRounds int    `json:"window_rounds"`
	Notify       bool   `json:"notify"`
}

// DefaultLinkSettings 返回链路诊断默认配置（默认关闭、代理为空、窗口 6 轮、通知开启）。
func DefaultLinkSettings() LinkSettings {
	return LinkSettings{
		Enabled:      false,
		ProxyURL:     "",
		WindowRounds: DefaultLinkWindowRounds,
		Notify:       true,
	}
}

// ValidateAndNormalizeLinkSettings 校验并规范化链路诊断配置：
//   - proxy_url 允许为空；非空时必须为回环 IP 字面量（127.0.0.0/8 或 [::1]）的 http:// 或 socks5:// 地址（禁止 localhost）；
//   - window_rounds 必须在 3–20 范围内。
func ValidateAndNormalizeLinkSettings(in LinkSettings) (LinkSettings, error) {
	if in.WindowRounds < MinLinkWindowRounds || in.WindowRounds > MaxLinkWindowRounds {
		return LinkSettings{}, fmt.Errorf("%w: link.window_rounds must be between %d and %d", ErrInvalidSettings, MinLinkWindowRounds, MaxLinkWindowRounds)
	}
	proxyURL := strings.TrimSpace(in.ProxyURL)
	if proxyURL != "" {
		norm, err := netx.ValidateLoopbackProxyURL(proxyURL)
		if err != nil {
			return LinkSettings{}, fmt.Errorf("%w: link.proxy_url: %s", ErrInvalidSettings, redact.StringURLs(err.Error()))
		}
		proxyURL = norm
	}
	return LinkSettings{
		Enabled:      in.Enabled,
		ProxyURL:     proxyURL,
		WindowRounds: in.WindowRounds,
		Notify:       in.Notify,
	}, nil
}

// Settings 定义网络诊断可持久化配置项。
type Settings struct {
	EchoSourcesV4   []string      `json:"echo_sources_v4"`
	EchoSourcesV6   []string      `json:"echo_sources_v6"`
	DNSUpstreams    []string      `json:"dns_upstreams"`
	IntervalMinutes int           `json:"interval_minutes"`
	Link            *LinkSettings `json:"link,omitempty"`
}

// DefaultSettings 返回默认诊断配置副本。
func DefaultSettings() Settings {
	linkCfg := DefaultLinkSettings()
	return Settings{
		EchoSourcesV4:   append([]string(nil), DefaultEchoSourcesV4...),
		EchoSourcesV6:   append([]string(nil), DefaultEchoSourcesV6...),
		DNSUpstreams:    append([]string(nil), netx.DefaultDNSUpstreams...),
		IntervalMinutes: DefaultIntervalMinutes,
		Link:            &linkCfg,
	}
}

// ValidateAndNormalizeSettings 严格校验并规范化诊断配置，并返回非阻断告警（如 http:// 明文回显源）。
func ValidateAndNormalizeSettings(in Settings) (Settings, []string, error) {
	if in.IntervalMinutes < MinIntervalMinutes || in.IntervalMinutes > MaxIntervalMinutes {
		return Settings{}, nil, fmt.Errorf("%w: interval_minutes must be between %d and %d", ErrInvalidSettings, MinIntervalMinutes, MaxIntervalMinutes)
	}

	v4, warnsV4, err := validateEchoURLList("echo_sources_v4", in.EchoSourcesV4, MinEchoSourcesV4, MaxEchoSources)
	if err != nil {
		return Settings{}, nil, err
	}
	v6, warnsV6, err := validateEchoURLList("echo_sources_v6", in.EchoSourcesV6, MinEchoSourcesV6, MaxEchoSources)
	if err != nil {
		return Settings{}, nil, err
	}

	if len(in.DNSUpstreams) == 0 || len(in.DNSUpstreams) > MaxDNSUpstreams {
		return Settings{}, nil, fmt.Errorf("%w: dns_upstreams must contain between 1 and %d IP literals", ErrInvalidSettings, MaxDNSUpstreams)
	}
	dnsSeen := make(map[string]struct{}, len(in.DNSUpstreams))
	dnsNorm := make([]string, 0, len(in.DNSUpstreams))
	for _, raw := range in.DNSUpstreams {
		norm, _, err := netx.NormalizeDNSUpstream(raw)
		if err != nil {
			return Settings{}, nil, fmt.Errorf("%w: %s", ErrInvalidSettings, redact.StringURLs(err.Error()))
		}
		if _, dup := dnsSeen[norm]; !dup {
			dnsSeen[norm] = struct{}{}
			dnsNorm = append(dnsNorm, norm)
		}
	}

	linkCfg := DefaultLinkSettings()
	if in.Link != nil {
		validatedLink, err := ValidateAndNormalizeLinkSettings(*in.Link)
		if err != nil {
			return Settings{}, nil, err
		}
		linkCfg = validatedLink
	}

	var warns []string
	warns = append(warns, warnsV4...)
	warns = append(warns, warnsV6...)

	return Settings{
		EchoSourcesV4:   v4,
		EchoSourcesV6:   v6,
		DNSUpstreams:    dnsNorm,
		IntervalMinutes: in.IntervalMinutes,
		Link:            &linkCfg,
	}, warns, nil
}

func validateSingleEchoURL(field, raw string) (string, bool, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, fmt.Errorf("%w: %s contains empty URL", ErrInvalidSettings, field)
	}
	safeURL := redact.StringURLs(s)
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", false, fmt.Errorf("%w: %s has invalid URL %q", ErrInvalidSettings, field, safeURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", false, fmt.Errorf("%w: %s URL %q must use https:// or http://", ErrInvalidSettings, field, safeURL)
	}
	if u.User != nil {
		return "", false, fmt.Errorf("%w: %s URL %q must not embed credentials", ErrInvalidSettings, field, safeURL)
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "", false, fmt.Errorf("%w: %s URL %q targets disallowed local host", ErrInvalidSettings, field, safeURL)
	}
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		if checkErr := ipclass.CheckPublic(ip); checkErr != nil {
			return "", false, fmt.Errorf("%w: %s URL %q targets disallowed IP: %v", ErrInvalidSettings, field, safeURL, checkErr)
		}
	}
	return s, scheme == "http", nil
}

func validateEchoURLList(field string, list []string, minLen, maxLen int) ([]string, []string, error) {
	if len(list) < minLen || len(list) > maxLen {
		return nil, nil, fmt.Errorf("%w: %s must contain between %d and %d URLs", ErrInvalidSettings, field, minLen, maxLen)
	}
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	var warns []string
	hasHTTP := false

	for _, raw := range list {
		s, isHTTP, err := validateSingleEchoURL(field, raw)
		if err != nil {
			return nil, nil, err
		}
		if isHTTP {
			hasHTTP = true
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	if len(out) < minLen {
		return nil, nil, fmt.Errorf("%w: %s must contain at least %d distinct URLs", ErrInvalidSettings, field, minLen)
	}
	if hasHTTP {
		warns = append(warns, fmt.Sprintf("%s_uses_plaintext_http", field))
	}
	return out, warns, nil
}

func sanitizeEchoURLListForLoad(field string, list, defaults []string, minLen, maxLen int) ([]string, []string) {
	seen := make(map[string]struct{}, len(list)+len(defaults))
	out := make([]string, 0, max(len(list), minLen))
	var warns []string
	stripped := 0
	hasHTTP := false

	for _, raw := range list {
		s, isHTTP, err := validateSingleEchoURL(field, raw)
		if err != nil {
			stripped++
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		if len(out) >= maxLen {
			stripped++
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
		if isHTTP {
			hasHTTP = true
		}
	}
	if stripped > 0 {
		warns = append(warns, fmt.Sprintf("%s_invalid_stripped", field))
	}
	if len(out) < minLen {
		for _, def := range defaults {
			if len(out) >= minLen {
				break
			}
			if _, dup := seen[def]; dup {
				continue
			}
			seen[def] = struct{}{}
			out = append(out, def)
		}
		warns = append(warns, fmt.Sprintf("%s_defaults_filled", field))
	}
	if hasHTTP {
		warns = append(warns, fmt.Sprintf("%s_uses_plaintext_http", field))
	}
	return out, warns
}

func sanitizeLoadedSettings(stored Settings) (Settings, []string) {
	defaults := DefaultSettings()
	var warns []string

	v4, warnsV4 := sanitizeEchoURLListForLoad("echo_sources_v4", stored.EchoSourcesV4, defaults.EchoSourcesV4, MinEchoSourcesV4, MaxEchoSources)
	v6, warnsV6 := sanitizeEchoURLListForLoad("echo_sources_v6", stored.EchoSourcesV6, defaults.EchoSourcesV6, MinEchoSourcesV6, MaxEchoSources)
	warns = append(warns, warnsV4...)
	warns = append(warns, warnsV6...)

	interval := stored.IntervalMinutes
	if interval < MinIntervalMinutes || interval > MaxIntervalMinutes {
		interval = defaults.IntervalMinutes
		warns = append(warns, "interval_minutes_reset_to_default")
	}

	dnsSeen := make(map[string]struct{}, len(stored.DNSUpstreams))
	dnsNorm := make([]string, 0, len(stored.DNSUpstreams))
	dnsDropped := false
	for _, raw := range stored.DNSUpstreams {
		norm, _, err := netx.NormalizeDNSUpstream(raw)
		if err != nil {
			dnsDropped = true
			continue
		}
		if _, dup := dnsSeen[norm]; dup {
			continue
		}
		if len(dnsNorm) >= MaxDNSUpstreams {
			dnsDropped = true
			continue
		}
		dnsSeen[norm] = struct{}{}
		dnsNorm = append(dnsNorm, norm)
	}
	if len(dnsNorm) == 0 {
		dnsNorm = defaults.DNSUpstreams
		dnsDropped = true
	}
	if dnsDropped {
		warns = append(warns, "dns_upstreams_sanitized")
	}

	linkCfg := DefaultLinkSettings()
	if stored.Link != nil {
		linkCfg.Enabled = stored.Link.Enabled
		linkCfg.Notify = stored.Link.Notify
		linkSanitized := false
		if stored.Link.WindowRounds >= MinLinkWindowRounds && stored.Link.WindowRounds <= MaxLinkWindowRounds {
			linkCfg.WindowRounds = stored.Link.WindowRounds
		} else {
			linkSanitized = true
		}
		proxyURL := strings.TrimSpace(stored.Link.ProxyURL)
		if proxyURL != "" {
			if norm, err := netx.ValidateLoopbackProxyURL(proxyURL); err == nil {
				linkCfg.ProxyURL = norm
			} else {
				linkSanitized = true
			}
		}
		if linkSanitized {
			warns = append(warns, "link_settings_sanitized")
		}
	}

	recovered := Settings{
		EchoSourcesV4:   v4,
		EchoSourcesV6:   v6,
		DNSUpstreams:    dnsNorm,
		IntervalMinutes: interval,
		Link:            &linkCfg,
	}
	if _, _, err := ValidateAndNormalizeSettings(recovered); err != nil {
		return defaults, []string{"settings_fallback_defaults"}
	}
	if len(warns) == 0 {
		warns = []string{"settings_fallback_defaults"}
	}
	return recovered, warns
}

var (
	settingsWarnMu    sync.Mutex
	settingsWarnState = make(map[string]string)
)

const maxSettingsWarnScopes = 128

func settingsWarnScope(app core.App) string {
	if app == nil {
		return ""
	}
	if dir := strings.TrimSpace(app.DataDir()); dir != "" {
		return dir
	}
	return fmt.Sprintf("%p", app)
}

func settingsSanitizeSignature(stored Settings, warns []string) string {
	raw, _ := json.Marshal(struct {
		Settings Settings `json:"s"`
		Warns    []string `json:"w"`
	}{Settings: stored, Warns: warns})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

func shouldLogSettingsSanitizeWarn(scope, sig string) bool {
	settingsWarnMu.Lock()
	defer settingsWarnMu.Unlock()
	if prev, ok := settingsWarnState[scope]; ok && prev == sig {
		return false
	}
	if len(settingsWarnState) >= maxSettingsWarnScopes {
		clear(settingsWarnState)
	}
	settingsWarnState[scope] = sig
	return true
}

func clearSettingsSanitizeWarn(scope string) {
	settingsWarnMu.Lock()
	delete(settingsWarnState, scope)
	settingsWarnMu.Unlock()
}

// LoadSettings 从 core/settings 读取持久化诊断配置；未配置时返回默认值。
// 若持久化配置中存在因安全策略收紧而不再合法的单个条目，仅剔除/修正不合规项并保留其余有效字段，
// 同时通过 warns 与脱敏日志（同一份配置进程内仅记录一次，变更后重新记录）向用户和运维明确告警，绝不静默丢弃整份配置。
func LoadSettings(app core.App) (Settings, []string, error) {
	stored, found, err := settings.Get[Settings](app, SettingsKey)
	if err != nil {
		return DefaultSettings(), nil, err
	}
	scope := settingsWarnScope(app)
	if !found {
		clearSettingsSanitizeWarn(scope)
		return DefaultSettings(), nil, nil
	}
	norm, warns, err := ValidateAndNormalizeSettings(stored)
	if err != nil {
		recovered, recWarns := sanitizeLoadedSettings(stored)
		for i, w := range recWarns {
			recWarns[i] = redact.TextWithKey(nil, w)
		}
		if app != nil && app.Logger() != nil {
			sig := settingsSanitizeSignature(stored, recWarns)
			if shouldLogSettingsSanitizeWarn(scope, sig) {
				app.Logger().Warn("persisted netdiag settings sanitized on load",
					"error", redact.TextWithKey(nil, err.Error()),
					"warnings", recWarns,
				)
			}
		}
		return recovered, recWarns, nil
	}
	clearSettingsSanitizeWarn(scope)
	return norm, warns, nil
}

// SaveSettings 校验并持久化诊断配置到 core/settings。
func SaveSettings(app core.App, in Settings) (Settings, []string, error) {
	norm, warns, err := ValidateAndNormalizeSettings(in)
	if err != nil {
		return Settings{}, nil, err
	}
	if err := settings.Set(app, SettingsKey, norm); err != nil {
		return Settings{}, nil, err
	}
	return norm, warns, nil
}
