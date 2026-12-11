package proxy

import (
	"context"
	"errors"
	"strings"
	"time"
)

const (
	// ModuleName 表示 proxy 模块名称（用于密钥调用域、审计与快照归属）。
	ModuleName = "proxy"

	// ProxyModeOff 表示实例未开启代理配置全量接管（只读模式，默认值）。
	ProxyModeOff = "off"
	// ProxyModeFull 表示实例已通过导入往返校验并开启 5 顶层键全量接管。
	ProxyModeFull = "full"

	// 来源类型（D4）。
	SourceKindSubscription    = "subscription"
	SourceKindPassthroughHTTP = "passthrough_http"
	SourceKindLocalFile       = "local_file"

	// 快照状态。
	SnapshotStatusOK     = "ok"
	SnapshotStatusFailed = "failed"

	// 策略组类型（§2）。
	GroupTypeSelect      = "select"
	GroupTypeURLTest     = "url-test"
	GroupTypeFallback    = "fallback"
	GroupTypeLoadBalance = "load-balance"
	GroupTypeRelay       = "relay"

	// 订阅抓取限制与默认值（§2、§3）。
	DefaultUserAgent          = "clash.meta"
	DefaultRefreshIntervalSec = 21600
	MinRefreshIntervalSec     = 600
	DefaultFetchTimeout       = 30 * time.Second
	MaxSubscriptionBytes      = 10 << 20 // 10 MiB 硬上限
	MaxRedirects              = 5
	MaxNodeNameRunes          = 128
	ConsecutiveFailureNotify  = 3
	MaxSuccessSnapshotsPerSrc = 10
	FailedSnapshotRetention   = 7 * 24 * time.Hour

	// ManagedProvidersDirName 是 ohmynet 托管 provider 文件在 config 目录下的固定子目录名（§5 #4）。
	ManagedProvidersDirName = "ohmynet-providers"

	// ManagedRuleCommentPrefix 是托管块 rule_direct 行的注释前缀，与 M3a 逐字节一致（A5 #1）。
	ManagedRuleCommentPrefix = "# ohmynet:managed"
)

var (
	// ErrInvalidInput 表示输入参数不合法。
	ErrInvalidInput = errors.New("invalid proxy input")
	// ErrNotFound 表示请求的代理配置对象不存在。
	ErrNotFound = errors.New("proxy resource not found")
	// ErrConflict 表示存在冲突（如重名、外部修改或未通过往返校验禁止开启 full 模式）。
	ErrConflict = errors.New("proxy conflict")
	// ErrForbiddenSSRF 表示目标地址命中 SSRF 拦截规则。
	ErrForbiddenSSRF = errors.New("subscription URL blocked by SSRF policy")
	// ErrHTTPSDowngrade 表示订阅抓取重定向试图从 HTTPS 降级到 HTTP。
	ErrHTTPSDowngrade = errors.New("subscription redirect HTTPS to HTTP downgrade forbidden")
	// ErrTooManyRedirects 表示订阅抓取重定向次数超出上限。
	ErrTooManyRedirects = errors.New("subscription fetch exceeded maximum redirects")
	// ErrResponseTooLarge 表示订阅响应体超过 10 MiB 硬上限。
	ErrResponseTooLarge = errors.New("subscription content exceeds 10 MiB limit")
	// ErrUnsupportedFormat 表示订阅内容无法识别为 Clash YAML、Base64 URI 或明文 URI。
	ErrUnsupportedFormat = errors.New("unsupported subscription format")
	// ErrCompileFailed 表示代理配置编译校验失败（§4.2）。
	ErrCompileFailed = errors.New("proxy compile failed")
	// ErrReadOnlyMode 表示实例处于 proxy_mode=off，禁止写入配置。
	ErrReadOnlyMode = errors.New("instance proxy_mode is off")
	// ErrManageConfigRequired 表示实例未开启 manage_config=true。
	ErrManageConfigRequired = errors.New("instance manage_config must be enabled")
	// ErrImportRequired 表示尚未完成通过往返等价校验的导入，禁止切换到 full 模式。
	ErrImportRequired = errors.New("round-trip equivalent import is required before enabling full mode")
	// ErrExternalModification 表示配置文件或 provider 文件在 Plan 之后被外部修改（409）。
	ErrExternalModification = errors.New("mihomo config or provider file modified externally")
	// ErrForbiddenField 表示包含被安全策略禁止的字段（如 raw_options 中含敏感键，或组中含 interface-name/routing-mark）。
	ErrForbiddenField = errors.New("forbidden field in proxy configuration")
	// ErrPlanExpired 表示预览 Plan 已过期或不存在。
	ErrPlanExpired = errors.New("proxy plan expired or not found")
	// ErrVerifyFailed 表示写入并触发 mihomo 重载或写后校验失败（已触发回滚）。
	ErrVerifyFailed = errors.New("mihomo reload or post-apply verification failed")
	// ErrRateLimited 表示操作触发速率或并发上限（429）。
	ErrRateLimited = errors.New("rate limit exceeded")
	// ErrUpstream 表示 mihomo controller 上游请求失败（502）。
	ErrUpstream = errors.New("mihomo controller upstream error")
	// ErrConsoleUnavailable 表示运行时控制台桥接未就绪。
	ErrConsoleUnavailable = errors.New("mihomo runtime console is unavailable")
	// ErrDeployedArtifactMissing 表示实例尚未有已部署记录（需先 Apply 一次，M4b A3）。
	ErrDeployedArtifactMissing = errors.New("no deployed proxy artifact available; please apply proxy configuration first")
)

// RateLimitError 携带退避秒数的限速错误（429 Too Many Requests）。
type RateLimitError struct {
	RetryAfterSeconds int
	Message           string
}

func (e *RateLimitError) Error() string {
	if e != nil && strings.TrimSpace(e.Message) != "" {
		return e.Message
	}
	return ErrRateLimited.Error()
}

func (e *RateLimitError) Unwrap() error { return ErrRateLimited }

// AllowedProxyTypes 定义订阅与节点处理允许的协议类型白名单（§3 #3）。
var AllowedProxyTypes = map[string]bool{
	"ss":        true,
	"ssr":       true,
	"vmess":     true,
	"vless":     true,
	"trojan":    true,
	"hysteria":  true,
	"hysteria2": true,
	"tuic":      true,
	"anytls":    true,
	"wireguard": true,
	"snell":     true,
	"socks5":    true,
	"http":      true,
}

// AllowedGroupTypes 定义合法的策略组类型集合（§2）。
var AllowedGroupTypes = map[string]bool{
	GroupTypeSelect:      true,
	GroupTypeURLTest:     true,
	GroupTypeFallback:    true,
	GroupTypeLoadBalance: true,
	GroupTypeRelay:       true,
}

// BuiltinPolicies 定义 mihomo 内置策略目标名。
var BuiltinPolicies = map[string]bool{
	"DIRECT":      true,
	"REJECT":      true,
	"REJECT-DROP": true,
	"PASS":        true,
	"COMPATIBLE":  true,
}

// NormalizeMihomoKey 按上游 mihomo structure 解码规则规范化键名（MetaCubeX/mihomo@0455d0d common/structure/structure.go:505-522）：
// 去空白、转小写并将下划线 `_` 统一替换为连字符 `-`，防止通过大小写或下划线变体（如 Interface_Name、dialer_proxy）绕过安全检查（B3）。
func NormalizeMihomoKey(key string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(key)), "_", "-")
}

// ForbiddenSubscriptionNodeKeys 定义订阅节点中必须剥离的危险键（§3 #3，均按 NormalizeMihomoKey 匹配）。
var ForbiddenSubscriptionNodeKeys = []string{
	"interface-name",
	"routing-mark",
	"dialer-proxy",
}

var forbiddenSubscriptionNodeKeySet = map[string]bool{
	"interface-name": true,
	"routing-mark":   true,
	"dialer-proxy":   true,
}

// IsForbiddenSubscriptionNodeKey 判断节点键名（经 mihomo 规范化后）是否属于订阅必须剥离的危险字段（B3）。
func IsForbiddenSubscriptionNodeKey(key string) bool {
	return forbiddenSubscriptionNodeKeySet[NormalizeMihomoKey(key)]
}

// AllowedProviderOverrideKeys 定义 subscription / local_file 来源的 override 字段白名单（§4.3）。
var AllowedProviderOverrideKeys = map[string]bool{
	"additional-prefix": true,
	"additional-suffix": true,
	"udp":               true,
	"skip-cert-verify":  true,
	"proxy-name":        true,
}

// ForbiddenProviderOverrideKeys 定义 subscription / local_file 来源明确禁止的 override 字段（§4.3）。
var ForbiddenProviderOverrideKeys = map[string]bool{
	"dialer-proxy":   true,
	"interface-name": true,
	"routing-mark":   true,
}

// AllowedGroupOptionKeys 定义策略组字段白名单（§4.4）。
var AllowedGroupOptionKeys = map[string]bool{
	"name":                  true,
	"type":                  true,
	"proxies":               true,
	"use":                   true,
	"filter":                true,
	"exclude-filter":        true,
	"exclude-type":          true,
	"url":                   true,
	"interval":              true,
	"tolerance":             true,
	"lazy":                  true,
	"timeout":               true,
	"max-failed-times":      true,
	"strategy":              true,
	"disable-udp":           true,
	"hidden":                true,
	"icon":                  true,
	"include-all":           true,
	"include-all-proxies":   true,
	"include-all-providers": true,
	"expected-status":       true,
}

// ForbiddenGroupOptionKeys 定义策略组中一律拒绝的出口控制字段（§4.4）。
var ForbiddenGroupOptionKeys = map[string]bool{
	"interface-name": true,
	"routing-mark":   true,
}

// SensitiveRedactKeys 定义全文 diff 脱敏、API 脱敏与 raw_options 禁写检查所覆盖的敏感键名集合（§7、A4 #1、B2、B3）。
var SensitiveRedactKeys = map[string]bool{
	"password":       true,
	"uuid":           true,
	"private-key":    true,
	"pre-shared-key": true,
	"auth":           true,
	"auth-str":       true,
	"authentication": true,
	"token":          true,
	"secret":         true,
	"psk":            true,
	"obfs-password":  true,
	"short-id":       true,
	"public-key":     true,
}

// IsSensitiveKey 判断给定键名（经 mihomo 规范化后）是否属于必须脱敏或在 raw_options 中禁止明文存储的敏感键。
func IsSensitiveKey(key string) bool {
	k := NormalizeMihomoKey(key)
	if k == "url" || k == "header" || k == "headers" {
		return true
	}
	return SensitiveRedactKeys[k]
}

// ProxyNode 表示一条规范化后的 Clash/mihomo 代理节点定义。
// 为保持输出确定性与协议完整字段兼容，核心字段与扩展字段统一保存在 map 中，
// 通过固定键序渲染为 YAML。
type ProxyNode map[string]any

// Name 返回节点名称。
func (n ProxyNode) Name() string {
	v, _ := n["name"].(string)
	return strings.TrimSpace(v)
}

// Type 返回规范化小写的节点协议类型。
func (n ProxyNode) Type() string {
	v, _ := n["type"].(string)
	return strings.ToLower(strings.TrimSpace(v))
}

// Server 返回节点服务器地址。
func (n ProxyNode) Server() string {
	v, _ := n["server"].(string)
	return strings.TrimSpace(v)
}

// Port 返回节点端口（兼容 int / int64 / float64 / string）。
func (n ProxyNode) Port() int {
	return anyToInt(n["port"])
}

// Clone 深拷贝节点 map。
func (n ProxyNode) Clone() ProxyNode {
	if n == nil {
		return nil
	}
	cp := deepCopyValue(map[string]any(n))
	m, _ := cp.(map[string]any)
	return ProxyNode(m)
}

// RenameRule 描述订阅节点名称正则替换规则（§2）。
type RenameRule struct {
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement"`
}

// UserInfo 表示从响应头 subscription-userinfo 解析得到的订阅流量与到期信息（§3 #6）。
type UserInfo struct {
	Upload   int64 `json:"upload,omitempty"`
	Download int64 `json:"download,omitempty"`
	Total    int64 `json:"total,omitempty"`
	Expire   int64 `json:"expire,omitempty"` // Unix 秒级时间戳，0 表示未知或永不过期
}

// ParseResult 表示订阅原文解析结果。
type ParseResult struct {
	Format   string      `json:"format"` // clash_yaml | base64_uri | plain_uri
	Nodes    []ProxyNode `json:"nodes"`
	Warnings []string    `json:"warnings,omitempty"`
}

// ProcessOptions 配置节点清洗、过滤、去重与重命名参数。
type ProcessOptions struct {
	// IsSubscription 为 true 时执行订阅安全策略：剥离 interface-name/routing-mark/dialer-proxy，并执行占位节点过滤。
	// 手动节点（false）保留合法字段且不做占位过滤（A2）。
	IsSubscription bool
	// PlaceholderKeywords 可覆盖默认的占位节点名称关键字列表（§3 #4）。
	PlaceholderKeywords []string
	// Filter 正则白名单（匹配节点名）。
	Filter string
	// ExcludeFilter 正则黑名单（排除节点名）。
	ExcludeFilter string
	// RenameRules 顺序执行的正则替换规则。
	RenameRules []RenameRule
	// NamePrefix 追加到节点名前的前缀。
	NamePrefix string
	// Deduplicate 是否按 neko-cube 指纹去重（订阅默认开启）。
	Deduplicate bool
}

// ProcessResult 表示节点处理流水线的输出。
type ProcessResult struct {
	Nodes        []ProxyNode `json:"nodes"`
	DroppedCount int         `json:"dropped_count"`
	DedupedCount int         `json:"deduped_count"`
	Warnings     []string    `json:"warnings,omitempty"`
}

// NotifyEvent 表示代理模块向上游通知器发送的告警事件（A1，便于后续直接替换为 internal/core/notify）。
type NotifyEvent struct {
	Module     string         `json:"module"`
	Event      string         `json:"event"`
	Severity   string         `json:"severity"` // warning | error | info
	InstanceID string         `json:"instance_id,omitempty"`
	SourceID   string         `json:"source_id,omitempty"`
	SourceName string         `json:"source_name,omitempty"`
	Title      string         `json:"title"`
	Message    string         `json:"message"`
	Detail     map[string]any `json:"detail,omitempty"`
	OccurredAt time.Time      `json:"occurred_at"`
}

// Notifier 定义最小通知接口（A1）：当前默认实现写审计与告警日志，后续可直接对接 internal/core/notify。
type Notifier interface {
	Notify(ctx context.Context, ev NotifyEvent) error
}

// deepCopyValue 递归深拷贝基础 Go 值（map / slice）。
func deepCopyValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = deepCopyValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = deepCopyValue(val)
		}
		return out
	case []string:
		out := make([]string, len(x))
		copy(out, x)
		return out
	default:
		return v
	}
}
