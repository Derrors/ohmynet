// Package traffic 编排 ohmynet 流量统计控制面：采集器生命周期、traffic.db 查询与实时合并、
// GeoIP/保留期设置、WebSocket 一次性票据推送以及全部 /api/traffic/* 接口。
package traffic

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"

	"github.com/Derrors/ohmynet/internal/core/settings"
	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/retention"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// SettingsKey 为存储在 PocketBase _params 中的流量与 GeoIP 统一配置键。
	SettingsKey = "ohmynet.traffic.settings"
	// ModuleName 为流量模块名称（用于审计日志标记）。
	ModuleName = "traffic"

	minRetentionDays  = 1
	maxMinuteDays     = 90
	maxHourlyDays     = 365
	minCumulativeDays = 0
	maxCumulativeDays = 3650
	defaultMMDBSubdir = "geoip"
	trafficDBFilename = "traffic.db"
)

type trafficNotFoundError string

func (e trafficNotFoundError) Error() string  { return string(e) }
func (trafficNotFoundError) IsNotFound() bool { return true }

var (
	// ErrInvalidSettings 表示流量或 GeoIP 设置校验失败。
	ErrInvalidSettings = errors.New("invalid traffic settings")
	// ErrMissingMMDBFiles 表示切到 strict local 模式时必需的本地 MMDB 文件缺失。
	ErrMissingMMDBFiles = errors.New("required local MMDB files are missing")
	// ErrInstanceNotFound 表示请求的 mihomo 实例不存在或未配置。
	ErrInstanceNotFound error = trafficNotFoundError("no mihomo instance specified or active")
)

// MissingMMDBError 携带缺失的 MMDB 文件清单，供 HTTP 层返回 400 结构化提示。
type MissingMMDBError struct {
	MMDBDir string
	Missing []string
}

func (e *MissingMMDBError) Error() string {
	return fmt.Sprintf("local GeoIP mode requires MMDB files in %q (missing: %s)", e.MMDBDir, strings.Join(e.Missing, ", "))
}

func (e *MissingMMDBError) Unwrap() error {
	return ErrMissingMMDBFiles
}

// Settings 定义通过 /api/traffic/settings 管理的流量保留与 GeoIP 配置。
// 注意：MaxMind License Key 仅保存密钥库 ID（geoip_maxmind_license_secret），绝不保存明文；
// retention_cumulative_days 不使用 omitempty，以确保显式 0（永久保留）在落库与响应中完整保留。
type Settings struct {
	RetentionMinuteDays       int    `json:"retention_minute_days"`
	RetentionHourlyDays       int    `json:"retention_hourly_days"`
	RetentionCumulativeDays   int    `json:"retention_cumulative_days"`
	AutoCleanup               bool   `json:"auto_cleanup"`
	GeoIPMode                 string `json:"geoip_mode"`
	GeoIPMMDBDir              string `json:"geoip_mmdb_dir"`
	GeoIPOnlineAPIURL         string `json:"geoip_online_api_url"`
	GeoIPAutoDownload         bool   `json:"geoip_auto_download"`
	GeoIPDownloadSource       string `json:"geoip_download_source"`
	GeoIPMaxMindAccountID     string `json:"geoip_maxmind_account_id"`
	GeoIPMaxMindLicenseSecret string `json:"geoip_maxmind_license_secret"`
	GeoIPCustomCityURL        string `json:"geoip_custom_city_url"`
	GeoIPCustomASNURL         string `json:"geoip_custom_asn_url"`
	GeoIPCustomCountryURL     string `json:"geoip_custom_country_url"`
	FaviconProvider           string `json:"favicon_provider"`
}

// SettingsResponse 为 GET/PUT /api/traffic/settings 返回的完整结构（含当前只读 GeoIP 状态与图标缓存清理状态）。
type SettingsResponse struct {
	Settings
	GeoIPStatus              geoip.Status `json:"geoip_status"`
	FaviconCacheClearPending bool         `json:"favicon_cache_clear_pending"`
}

// DefaultSettings 返回默认配置（7 天分钟级 / 30 天小时级 / 90 天累计保留 / local_first / 自动下载关闭）。
func DefaultSettings(dataRootDir string) Settings {
	defaultDir := ""
	if dataRootDir != "" {
		defaultDir = filepath.Join(dataRootDir, defaultMMDBSubdir)
	}
	return Settings{
		RetentionMinuteDays:     retention.DefaultMinuteRetentionDays,
		RetentionHourlyDays:     retention.DefaultHourlyRetentionDays,
		RetentionCumulativeDays: retention.DefaultCumulativeRetentionDays,
		AutoCleanup:             true,
		GeoIPMode:               geoip.ModeLocalFirst,
		GeoIPMMDBDir:            defaultDir,
		GeoIPOnlineAPIURL:       geoip.DefaultOnlineAPIURL,
		GeoIPAutoDownload:       false,
		GeoIPDownloadSource:     geoip.DownloadSourceMaxMind,
		FaviconProvider:         FaviconProviderOff,
	}
}

func (s Settings) toRetentionConfig() retention.Config {
	return retention.Config{
		MinuteDays:     s.RetentionMinuteDays,
		HourlyDays:     s.RetentionHourlyDays,
		CumulativeDays: s.RetentionCumulativeDays,
		AutoCleanup:    s.AutoCleanup,
	}
}

func (s Settings) toGeoIPConfig(defaultMMDBDir string) geoip.Config {
	return geoip.NormalizeConfig(geoip.Config{
		Mode:                      s.GeoIPMode,
		MMDBDir:                   s.GeoIPMMDBDir,
		OnlineAPIURL:              s.GeoIPOnlineAPIURL,
		AutoDownload:              s.GeoIPAutoDownload,
		DownloadSource:            s.GeoIPDownloadSource,
		MaxMindAccountID:          s.GeoIPMaxMindAccountID,
		MaxMindLicenseKeySecretID: s.GeoIPMaxMindLicenseSecret,
		CustomCityURL:             s.GeoIPCustomCityURL,
		CustomASNURL:              s.GeoIPCustomASNURL,
		CustomCountryURL:          s.GeoIPCustomCountryURL,
	}, defaultMMDBDir)
}

func normalizeAndValidateSettings(in Settings, defaultMMDBDir string) (Settings, error) {
	if in.RetentionMinuteDays == 0 {
		in.RetentionMinuteDays = retention.DefaultMinuteRetentionDays
	}
	if in.RetentionHourlyDays == 0 {
		in.RetentionHourlyDays = retention.DefaultHourlyRetentionDays
	}
	if in.RetentionMinuteDays < minRetentionDays || in.RetentionMinuteDays > maxMinuteDays {
		return in, fmt.Errorf("%w: retention_minute_days must be between %d and %d", ErrInvalidSettings, minRetentionDays, maxMinuteDays)
	}
	if in.RetentionHourlyDays < minRetentionDays || in.RetentionHourlyDays > maxHourlyDays {
		return in, fmt.Errorf("%w: retention_hourly_days must be between %d and %d", ErrInvalidSettings, minRetentionDays, maxHourlyDays)
	}
	if in.RetentionHourlyDays < in.RetentionMinuteDays {
		return in, fmt.Errorf("%w: retention_hourly_days must be >= retention_minute_days", ErrInvalidSettings)
	}
	if in.RetentionCumulativeDays < minCumulativeDays || in.RetentionCumulativeDays > maxCumulativeDays {
		return in, fmt.Errorf("%w: retention_cumulative_days must be between %d and %d", ErrInvalidSettings, minCumulativeDays, maxCumulativeDays)
	}

	mode := strings.ToLower(strings.TrimSpace(in.GeoIPMode))
	if mode == "" {
		mode = geoip.ModeLocalFirst
	}
	switch mode {
	case geoip.ModeLocal, geoip.ModeLocalFirst, geoip.ModeOnline:
	default:
		return in, fmt.Errorf("%w: unsupported geoip_mode %q (must be local, local_first, or online)", ErrInvalidSettings, in.GeoIPMode)
	}
	in.GeoIPMode = mode

	in.GeoIPMMDBDir = strings.TrimSpace(in.GeoIPMMDBDir)
	if in.GeoIPMMDBDir == "" {
		in.GeoIPMMDBDir = defaultMMDBDir
	}

	in.GeoIPOnlineAPIURL = strings.TrimSpace(in.GeoIPOnlineAPIURL)
	if in.GeoIPOnlineAPIURL == "" {
		in.GeoIPOnlineAPIURL = geoip.DefaultOnlineAPIURL
	}
	if safe, err := geoip.ValidateSafeURL("geoip_online_api_url", in.GeoIPOnlineAPIURL, false); err != nil {
		return in, fmt.Errorf("%w: %v", ErrInvalidSettings, err)
	} else {
		in.GeoIPOnlineAPIURL = safe
	}

	src := strings.ToLower(strings.TrimSpace(in.GeoIPDownloadSource))
	if src == "" {
		src = geoip.DownloadSourceMaxMind
	}
	if src != geoip.DownloadSourceMaxMind && src != geoip.DownloadSourceCustom {
		return in, fmt.Errorf("%w: geoip_download_source must be maxmind or custom", ErrInvalidSettings)
	}
	in.GeoIPDownloadSource = src

	in.GeoIPMaxMindAccountID = strings.TrimSpace(in.GeoIPMaxMindAccountID)
	in.GeoIPMaxMindLicenseSecret = strings.TrimSpace(in.GeoIPMaxMindLicenseSecret)
	in.GeoIPCustomCityURL = strings.TrimSpace(in.GeoIPCustomCityURL)
	in.GeoIPCustomASNURL = strings.TrimSpace(in.GeoIPCustomASNURL)
	in.GeoIPCustomCountryURL = strings.TrimSpace(in.GeoIPCustomCountryURL)

	for _, pair := range []struct {
		field string
		ptr   *string
	}{
		{"geoip_custom_city_url", &in.GeoIPCustomCityURL},
		{"geoip_custom_asn_url", &in.GeoIPCustomASNURL},
		{"geoip_custom_country_url", &in.GeoIPCustomCountryURL},
	} {
		if *pair.ptr != "" {
			safe, err := geoip.ValidateSafeURL(pair.field, *pair.ptr, true)
			if err != nil {
				return in, fmt.Errorf("%w: %v", ErrInvalidSettings, err)
			}
			*pair.ptr = safe
		}
	}

	// 校验网站图标代理开关（默认 off，仅允许 off / faviconim / google）
	favProv := strings.ToLower(strings.TrimSpace(in.FaviconProvider))
	if favProv == "" {
		favProv = FaviconProviderOff
	}
	switch favProv {
	case FaviconProviderOff, FaviconProviderFaviconIM, FaviconProviderGoogle:
	default:
		return in, fmt.Errorf("%w: unsupported favicon_provider %q (must be off, faviconim, or google)", ErrInvalidSettings, in.FaviconProvider)
	}
	in.FaviconProvider = favProv

	// 切换到严格 local 模式时校验本地 MMDB 文件存在，缺失时返回结构化错误（对照 neko-master geo.service.test.ts）。
	if in.GeoIPMode == geoip.ModeLocal {
		if missing := geoip.MissingMMDBFiles(in.GeoIPMMDBDir); len(missing) > 0 {
			return in, &MissingMMDBError{MMDBDir: in.GeoIPMMDBDir, Missing: missing}
		}
	}

	return in, nil
}

func (s Settings) maskedForResponse() Settings {
	out := s
	out.GeoIPOnlineAPIURL, _ = geoip.MaskUnsafeURL("geoip_online_api_url", out.GeoIPOnlineAPIURL, false)
	out.GeoIPCustomCityURL, _ = geoip.MaskUnsafeURL("geoip_custom_city_url", out.GeoIPCustomCityURL, true)
	out.GeoIPCustomASNURL, _ = geoip.MaskUnsafeURL("geoip_custom_asn_url", out.GeoIPCustomASNURL, true)
	out.GeoIPCustomCountryURL, _ = geoip.MaskUnsafeURL("geoip_custom_country_url", out.GeoIPCustomCountryURL, true)
	return out
}

type storedTrafficSettings struct {
	Settings
	RetentionCumulativeDays *int `json:"retention_cumulative_days"`
}

func loadSettingsFromApp(app core.App, dataRootDir string, logger *slog.Logger) Settings {
	def := DefaultSettings(dataRootDir)
	if app == nil {
		return def
	}
	raw, found, err := settings.Get[storedTrafficSettings](app, SettingsKey)
	if err != nil || !found {
		return def
	}
	stored := raw.Settings
	if logger == nil {
		logger = slog.Default()
	}
	// 补齐新增或缺失字段的默认值；区分旧主库缺失 retention_cumulative_days（默认 90）与显式保存的 0（永久保留）。
	if stored.RetentionMinuteDays <= 0 {
		stored.RetentionMinuteDays = def.RetentionMinuteDays
	}
	if stored.RetentionHourlyDays <= 0 {
		stored.RetentionHourlyDays = def.RetentionHourlyDays
	}
	if raw.RetentionCumulativeDays == nil {
		stored.RetentionCumulativeDays = def.RetentionCumulativeDays
	} else if *raw.RetentionCumulativeDays < minCumulativeDays || *raw.RetentionCumulativeDays > maxCumulativeDays {
		logger.Warn("stored retention_cumulative_days out of valid range; falling back to default",
			"stored", *raw.RetentionCumulativeDays,
			"default", def.RetentionCumulativeDays,
		)
		stored.RetentionCumulativeDays = def.RetentionCumulativeDays
	} else {
		stored.RetentionCumulativeDays = *raw.RetentionCumulativeDays
	}
	if stored.GeoIPMode == "" {
		stored.GeoIPMode = def.GeoIPMode
	}
	if stored.GeoIPMMDBDir == "" {
		stored.GeoIPMMDBDir = def.GeoIPMMDBDir
	}
	if stored.GeoIPOnlineAPIURL == "" {
		stored.GeoIPOnlineAPIURL = def.GeoIPOnlineAPIURL
	}
	if stored.GeoIPDownloadSource == "" {
		stored.GeoIPDownloadSource = def.GeoIPDownloadSource
	}
	if stored.FaviconProvider == "" {
		stored.FaviconProvider = def.FaviconProvider
	}

	// 加载存量设置时执行同样的 URL 安全校验；不通过时记录告警（脱敏 URL，不落凭据）并在 GET 响应中打码。
	for _, chk := range []struct {
		field     string
		val       string
		httpsOnly bool
	}{
		{"geoip_online_api_url", stored.GeoIPOnlineAPIURL, false},
		{"geoip_custom_city_url", stored.GeoIPCustomCityURL, true},
		{"geoip_custom_asn_url", stored.GeoIPCustomASNURL, true},
		{"geoip_custom_country_url", stored.GeoIPCustomCountryURL, true},
	} {
		if strings.TrimSpace(chk.val) == "" {
			continue
		}
		if _, vErr := geoip.ValidateSafeURL(chk.field, chk.val, chk.httpsOnly); vErr != nil {
			logger.Warn("stored traffic setting URL failed safety validation and will be masked in API responses; please update it to remove embedded credentials",
				"field", chk.field,
				"url", geoip.SanitizeURLForError(chk.val),
				"reason", vErr.Error(),
			)
		}
	}
	return stored
}
