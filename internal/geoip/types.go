// Package geoip 提供本地 MMDB（City/ASN/Country 热加载与可选自动下载）与在线 GeoIP 查询
// （请求队列、限速、失败冷却、并发合并与内存/持久双层缓存）。
//
// Core online lookup, caching, rate-limiting, and GeoIP normalization logic is ported from
// foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/geo/geo.service.ts
//   - packages/shared/src/geo-ip-utils.ts
package geoip

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// ModuleName 为 geoip 模块名称（用于密钥库调用方标记）。
	ModuleName = "geoip"

	// ModeLocal 严格只查本地 MMDB，绝不向任何在线服务发送 IP（有意区别于 neko-master 的回退行为）。
	ModeLocal = "local"
	// ModeLocalFirst 先查本地 MMDB，未就绪或未命中有效国家时回退在线查询（新安装默认模式）。
	ModeLocalFirst = "local_first"
	// ModeOnline 仅使用在线 GeoIP 服务。
	ModeOnline = "online"

	// DownloadSourceMaxMind 使用 MaxMind 官方账号 ID + License Key 下载 GeoLite2 数据库。
	DownloadSourceMaxMind = "maxmind"
	// DownloadSourceCustom 使用用户自定义的下载地址。
	DownloadSourceCustom = "custom"

	// DefaultOnlineAPIURL 为默认在线查询接口（与 neko-master 一致）。
	DefaultOnlineAPIURL = "https://api.ipinfo.es/ipinfo"
	// DefaultDownloadInterval 为默认 MMDB 自动更新检查周期（7 天）。
	DefaultDownloadInterval = 7 * 24 * time.Hour

	CityMMDBFile    = "GeoLite2-City.mmdb"
	ASNMMDBFile     = "GeoLite2-ASN.mmdb"
	CountryMMDBFile = "GeoLite2-Country.mmdb"
)

// Location 描述一条完整的 GeoIP / ASN 查询结果，字段与 traffic.db geoip_cache 一一对应。
type Location struct {
	Country       string `json:"country"`
	CountryName   string `json:"country_name"`
	City          string `json:"city"`
	ASN           string `json:"asn"`
	ASName        string `json:"as_name"`
	ASDomain      string `json:"as_domain"`
	Continent     string `json:"continent"`
	ContinentName string `json:"continent_name"`
}

// GeoIPInfo 为查询接口向前端返回的规范化精简结构（对应 neko-master packages/shared GeoIPInfo）。
type GeoIPInfo struct {
	CountryCode    string `json:"countryCode"`
	CountryName    string `json:"countryName"`
	City           string `json:"city"`
	ASOrganization string `json:"asOrganization"`
}

// NormalizeGeoIPArray 将四元组数组 [countryCode, countryName, city, asOrganization] 规范化为 GeoIPInfo，
// 保留空城市字符串（与 neko-master geoip-array 语义完全一致）。
func NormalizeGeoIPArray(arr []string) *GeoIPInfo {
	if len(arr) == 0 {
		return nil
	}
	get := func(i int) string {
		if i < len(arr) {
			return arr[i]
		}
		return ""
	}
	code := get(0)
	name := get(1)
	if name == "" {
		name = code
	}
	city := get(2)
	org := get(3)
	if code == "" && name == "" && city == "" && org == "" {
		return nil
	}
	return &GeoIPInfo{
		CountryCode:    code,
		CountryName:    name,
		City:           city,
		ASOrganization: org,
	}
}

// ToInfo 将 Location 转为面向查询接口的 GeoIPInfo。
func (l *Location) ToInfo() *GeoIPInfo {
	if l == nil {
		return nil
	}
	return NormalizeGeoIPArray([]string{l.Country, l.CountryName, l.City, l.ASName})
}

// Config 定义 GeoIP 服务的可动态更新配置（存于 core/settings 的 ohmynet.traffic.*）。
type Config struct {
	Mode                      string `json:"geoip_mode"`                   // local | local_first | online
	MMDBDir                   string `json:"geoip_mmdb_dir"`               // 本地 MMDB 目录
	OnlineAPIURL              string `json:"geoip_online_api_url"`         // 在线查询地址
	AutoDownload              bool   `json:"geoip_auto_download"`          // 默认 false
	DownloadSource            string `json:"geoip_download_source"`        // maxmind | custom
	MaxMindAccountID          string `json:"geoip_maxmind_account_id"`     // MaxMind Account ID
	MaxMindLicenseKeySecretID string `json:"geoip_maxmind_license_secret"` // 密钥库 secrets ID
	CustomCityURL             string `json:"geoip_custom_city_url"`
	CustomASNURL              string `json:"geoip_custom_asn_url"`
	CustomCountryURL          string `json:"geoip_custom_country_url"`
}

// NormalizeConfig 补齐默认值并规范化模式字符串。
func NormalizeConfig(c Config, defaultMMDBDir string) Config {
	c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	switch c.Mode {
	case ModeLocal, ModeLocalFirst, ModeOnline:
	default:
		c.Mode = ModeLocalFirst
	}
	c.MMDBDir = strings.TrimSpace(c.MMDBDir)
	if c.MMDBDir == "" {
		c.MMDBDir = defaultMMDBDir
	}
	c.OnlineAPIURL = strings.TrimSpace(c.OnlineAPIURL)
	if c.OnlineAPIURL == "" {
		c.OnlineAPIURL = DefaultOnlineAPIURL
	}
	c.DownloadSource = strings.ToLower(strings.TrimSpace(c.DownloadSource))
	if c.DownloadSource != DownloadSourceMaxMind && c.DownloadSource != DownloadSourceCustom {
		c.DownloadSource = DownloadSourceMaxMind
	}
	return c
}

// Status 描述当前 GeoIP 子系统的就绪与运行状态（无副作用只读返回）。
type Status struct {
	ConfiguredMode       string   `json:"configured_mode"`
	EffectiveMode        string   `json:"effective_mode"`
	MMDBDir              string   `json:"mmdb_dir"`
	LocalMMDBReady       bool     `json:"local_mmdb_ready"`
	MissingMMDBFiles     []string `json:"missing_mmdb_files"`
	OnlineAPIURL         string   `json:"online_api_url"`
	AutoDownload         bool     `json:"auto_download"`
	OnlineLookupFailures uint64   `json:"online_lookup_failures,omitempty"`
}

// CacheFutureSkewTolerance 为 GeoIP 缓存时间戳相对参考时钟允许的正向漂移容差；
// 超出该容差的未来时间戳视为异常时钟超前产物，排序优先级严格低于有效时钟窗口内的记录。
const CacheFutureSkewTolerance = time.Minute

// ShouldReplaceCacheTimestamp 统一定义 GeoIP 缓存新旧判定全序（供入队合并、批内去重与写库共享）：
//  1. 有效时钟（<= refNow + CacheFutureSkewTolerance）严格优先于异常未来时钟（> refNow + CacheFutureSkewTolerance）；
//  2. 同属有效或同属异常未来时，较新或相等时间戳（>=）覆盖较旧时间戳。
func ShouldReplaceCacheTimestamp(existingTS, incomingTS, refNow time.Time) bool {
	futureLimit := refNow.UTC().Add(CacheFutureSkewTolerance)
	existingFuture := existingTS.UTC().After(futureLimit)
	incomingFuture := incomingTS.UTC().After(futureLimit)
	switch {
	case existingFuture && !incomingFuture:
		return true
	case !existingFuture && incomingFuture:
		return false
	default:
		return !incomingTS.UTC().Before(existingTS.UTC())
	}
}

// CacheEntry 表示一条带写入时间戳的 GeoIP 持久缓存条目（用于按 IP 合并后的批量落盘）。
type CacheEntry struct {
	IP        string
	Location  *Location
	QueriedAt time.Time
}

// CacheStore 定义 GeoIP 与 ASN 持久化缓存接口（由 traffic.db 实现，解耦包依赖）。
type CacheStore interface {
	GetGeoIPCache(ctx context.Context, ip string) (*Location, error)
	SaveGeoIPCache(ctx context.Context, ip string, loc *Location) error
}

// BatchCacheStore 为可选扩展接口：支持按批单事务写入 GeoIP 持久缓存。
type BatchCacheStore interface {
	CacheStore
	SaveGeoIPCacheBatch(ctx context.Context, entries []CacheEntry) error
}

// PrunableCacheStore 为可选扩展接口：支持按年龄与条目上限分批清理 GeoIP 持久缓存。
type PrunableCacheStore interface {
	PruneGeoIPCache(ctx context.Context, cutoff time.Time, maxEntries int) (expiredDeleted int64, evictedDeleted int64, err error)
}

// SecretResolver 按需从密钥库解析 MaxMind License Key（不直接查 secrets 表）。
type SecretResolver interface {
	Resolve(ctx context.Context, id string) (string, error)
}

var sensitiveQueryTokens = map[string]bool{
	"token":       true,
	"secret":      true,
	"key":         true,
	"license":     true,
	"auth":        true,
	"password":    true,
	"passwd":      true,
	"pwd":         true,
	"credential":  true,
	"credentials": true,
	"signature":   true,
	"sig":         true,
}

var sensitiveQueryExact = map[string]bool{
	"apikey":       true,
	"accesstoken":  true,
	"licensekey":   true,
	"authtoken":    true,
	"clientsecret": true,
	"privatekey":   true,
	"bearertoken":  true,
}

// isSensitiveQueryKey 按参数名精确匹配或按 "_" / "-" 分词后再匹配敏感凭据词，
// 避免子串匹配误伤合法参数名（如 design、author、monkey 等）。
func isSensitiveQueryKey(rawKey string) bool {
	lk := strings.ToLower(strings.TrimSpace(rawKey))
	if lk == "" {
		return false
	}
	if sensitiveQueryTokens[lk] || sensitiveQueryExact[lk] {
		return true
	}
	for _, tok := range strings.FieldsFunc(lk, func(r rune) bool {
		return r == '_' || r == '-'
	}) {
		if sensitiveQueryTokens[tok] || sensitiveQueryExact[tok] {
			return true
		}
	}
	return false
}

// ValidateSafeURL 校验 GeoIP 在线查询与自定义 MMDB 下载 URL：
//   - 仅允许 http/https（httpsOnly 为 true 时仅允许 https）；
//   - 严禁内嵌 userinfo（user:pass@host）；
//   - 严禁在 query 参数中携带凭据参数（按精确名或 _/- 分词匹配）。
func ValidateSafeURL(field, raw string, httpsOnly bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%s must be a valid URL", field)
	}
	scheme := strings.ToLower(u.Scheme)
	if httpsOnly {
		if scheme != "https" {
			return "", fmt.Errorf("%s must use https scheme", field)
		}
	} else if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%s must be a valid http(s) URL", field)
	}
	if u.User != nil {
		return "", fmt.Errorf("%s must not embed credentials in URL", field)
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			if isSensitiveQueryKey(k) {
				return "", fmt.Errorf("%s must not carry credential query parameter %q; store secrets in secret vault", field, k)
			}
		}
	}
	u.Fragment = ""
	return u.String(), nil
}

// validateRedirectURL 校验 HTTP 重定向目标 URL：
//   - 仅允许 http/https（requireHTTPS 为 true 时仅允许 https，防止 HTTPS 降级到 HTTP）；
//   - 严禁内嵌 userinfo；
//   - 不套用面向用户配置的查询参数黑名单，以兼容对象存储预签名下载地址（如 X-Amz-Signature / sig）。
func validateRedirectURL(raw string, requireHTTPS bool) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("redirect_url is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return fmt.Errorf("redirect_url must be a valid URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if requireHTTPS {
		if scheme != "https" {
			return fmt.Errorf("refusing redirect scheme downgrade to %q", u.Scheme)
		}
	} else if scheme != "http" && scheme != "https" {
		return fmt.Errorf("redirect_url must use http or https scheme, got %q", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("redirect_url must not embed credentials in URL")
	}
	return nil
}

// MaskUnsafeURL 对已存储但不符合安全规范的 URL 进行凭据打码（用于 GET 响应脱敏）。
// 若 URL 合法原样返回且 unsafe=false；若不合法返回打码后的 URL 且 unsafe=true。
func MaskUnsafeURL(field, raw string, httpsOnly bool) (masked string, unsafe bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	if _, err := ValidateSafeURL(field, trimmed, httpsOnly); err == nil {
		return trimmed, false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "<redacted-invalid-url>", true
	}
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			if isSensitiveQueryKey(k) {
				q.Set(k, "REDACTED")
			}
		}
		u.RawQuery = q.Encode()
	}
	u.Fragment = ""
	return u.String(), true
}

// SanitizeURLForError 去除 URL 中的 userinfo、query 与 fragment，防止日志/审计/错误响应泄露凭据。
func SanitizeURLForError(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "<invalid-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}
