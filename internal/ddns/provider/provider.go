// Package provider 定义 DDNS 服务商适配接口及 Cloudflare、阿里云 DNS、开发态内存 fake 实现。
package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	TypeCloudflare = "cloudflare"
	TypeAliyun     = "aliyun"
	TypeFake       = "fake"

	// DefaultProviderTimeout 为服务商 HTTP 请求默认超时（10 秒）。
	DefaultProviderTimeout = 10 * time.Second
)

var (
	// ErrUnsupportedProvider 表示不支持或未启用的服务商类型。
	ErrUnsupportedProvider = errors.New("unsupported dns provider type")
	// ErrInvalidCredential 表示凭据格式不合法或校验未通过。
	ErrInvalidCredential = errors.New("invalid dns provider credential")
	// ErrZoneNotFound 表示远端服务商未找到指定域名 Zone。
	ErrZoneNotFound = errors.New("dns zone not found")
	// ErrRecordNotFound 表示远端服务商未找到目标 DNS 记录。
	ErrRecordNotFound = errors.New("dns record not found")
	// ErrRecordIDRequired 表示删除远端 DNS 记录时必须提供明确的记录 ID，禁止按名称盲删（M3d B1）。
	ErrRecordIDRequired = errors.New("dns record ID is required for delete")
)

// Record 表示远端 DNS 服务商中的单条 A / AAAA 解析记录。
type Record struct {
	ID      string `json:"id,omitempty"`
	Zone    string `json:"zone"`
	Name    string `json:"name"` // 规范化 FQDN（小写，无尾随点），如 nas.example.com 或 example.com
	Type    string `json:"type"` // A | AAAA
	Value   string `json:"value"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied,omitempty"`
}

// Provider 定义 DDNS 服务商必须实现的标准接口。
// 安全约定：返回的 error 文本严禁包含任何 API Token、AccessKeyId 或 AccessKeySecret。
type Provider interface {
	Type() string
	List(ctx context.Context, zone, name, recordType string) ([]Record, error)
	Upsert(ctx context.Context, rec Record) (Record, error)
	Delete(ctx context.Context, rec Record) error
	ValidateCredential(ctx context.Context) error
}

// TXTProvider 是供 ACME DNS-01 挑战使用的可选扩展接口。
// 与 DDNS 的 Upsert 不同，AddTXT 与 RemoveTXT 严格按值操作，确保同一 _acme-challenge
// 名称下的多个 TXT 值（例如同时申请 example.com 与 *.example.com）互不覆盖。
type TXTProvider interface {
	AddTXT(ctx context.Context, zone, fqdn, value string, ttl int) error
	RemoveTXT(ctx context.Context, zone, fqdn, value string) error
}

// ZoneLister 是供 Exposure 与服务商表单读取该账号下所管理域名列表的可选扩展接口（M3d A1）。
type ZoneLister interface {
	ListZones(ctx context.Context) ([]string, error)
}

// NormalizeZones 校验并规范化 zone 列表（去空白、小写、去尾随点、去重排序）。
func NormalizeZones(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, z := range raw {
		norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		if norm == "" {
			continue
		}
		if strings.Contains(norm, "*") || strings.ContainsAny(norm, " \t\r\n/:;@,") || !strings.Contains(norm, ".") {
			return nil, fmt.Errorf("invalid dns zone %q", z)
		}
		labels := strings.Split(norm, ".")
		for _, lbl := range labels {
			if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
				return nil, fmt.Errorf("invalid dns zone %q", z)
			}
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

// MatchLongestZone 在给定 zone 列表中按最长后缀匹配目标 hostname，返回匹配的 zone 与是否命中（M3d §2.2 / A1）。
func MatchLongestZone(hostname string, zones []string) (string, bool) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if h == "" {
		return "", false
	}
	best := ""
	for _, rawZ := range zones {
		z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawZ), "."))
		if z == "" {
			continue
		}
		if h == z || strings.HasSuffix(h, "."+z) {
			if len(z) > len(best) {
				best = z
			}
		}
	}
	return best, best != ""
}

// Registry 负责按服务商类型构造单次调用生命周期的 Provider 实例。
// fake 服务商默认不注册，仅当 enableFake 为 true（--dev 或 OHMYNET_ENABLE_FAKE_DNS=1）时可见。
type Registry struct {
	netMgr              *netx.Manager
	timeout             time.Duration
	enableFake          bool
	fakeStore           *FakeStore
	fakeChalltestsrvURL string
	cfBaseURL           string
	aliBaseURL          string
	cfZoneMap           *zoneIDCache
}

// RegistryConfig 配置服务商注册中心。
type RegistryConfig struct {
	NetMgr              *netx.Manager
	Timeout             time.Duration
	EnableFake          bool
	FakeStore           *FakeStore
	FakeChalltestsrvURL string // fake 服务商写入 pebble-challtestsrv 管理 API 的默认基地址（可选）
	CloudflareBase      string // 仅测试覆盖使用
	AliyunBase          string // 仅测试覆盖使用
}

// NewRegistry 创建服务商注册中心。
func NewRegistry(cfg RegistryConfig) *Registry {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultProviderTimeout
	}
	var fakeStore *FakeStore
	if cfg.EnableFake {
		fakeStore = cfg.FakeStore
		if fakeStore == nil {
			fakeStore = NewFakeStore()
		}
	}
	return &Registry{
		netMgr:              cfg.NetMgr,
		timeout:             timeout,
		enableFake:          cfg.EnableFake,
		fakeStore:           fakeStore,
		fakeChalltestsrvURL: strings.TrimRight(strings.TrimSpace(cfg.FakeChalltestsrvURL), "/"),
		cfBaseURL:           cfg.CloudflareBase,
		aliBaseURL:          cfg.AliyunBase,
		cfZoneMap:           newZoneIDCache(),
	}
}

// FakeEnabled 返回当前运行时是否允许使用 fake 服务商。
func (r *Registry) FakeEnabled() bool {
	return r != nil && r.enableFake
}

// FakeStore 返回内置 fake 存储（未启用时返回 nil）。
func (r *Registry) FakeStore() *FakeStore {
	if r == nil || !r.enableFake {
		return nil
	}
	return r.fakeStore
}

// SupportedTypes 返回当前允许创建和使用的服务商类型列表。
func (r *Registry) SupportedTypes() []string {
	types := []string{TypeCloudflare, TypeAliyun}
	if r.enableFake {
		types = append(types, TypeFake)
	}
	return types
}

// IsSupported 判断给定服务商类型在当前配置下是否可见可用。
func (r *Registry) IsSupported(providerType string) bool {
	switch providerType {
	case TypeCloudflare, TypeAliyun:
		return true
	case TypeFake:
		return r.enableFake
	default:
		return false
	}
}

// Build 根据类型与当次解密后的明文凭据构造一次性 Provider 实例（不缓存明文凭据）。
func (r *Registry) Build(providerType, providerID, credentialPlaintext string) (Provider, error) {
	if !r.IsSupported(providerType) {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedProvider, providerType)
	}

	httpClient := r.newHTTPClient()
	switch providerType {
	case TypeCloudflare:
		return NewCloudflare(CloudflareConfig{
			BaseURL:    r.cfBaseURL,
			Token:      credentialPlaintext,
			HTTPClient: httpClient,
			ZoneCache:  r.cfZoneMap,
		})
	case TypeAliyun:
		return NewAliyun(AliyunConfig{
			BaseURL:    r.aliBaseURL,
			Credential: credentialPlaintext,
			HTTPClient: httpClient,
		})
	case TypeFake:
		challURL := parseFakeChalltestsrvURL(credentialPlaintext, r.fakeChalltestsrvURL)
		return NewFakeProviderWithOptions(FakeProviderOptions{
			ProviderID:      providerID,
			Store:           r.fakeStore,
			ChalltestsrvURL: challURL,
			HTTPClient:      httpClient,
		}), nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedProvider, providerType)
	}
}

func (r *Registry) newHTTPClient() *http.Client {
	if r.netMgr != nil {
		return r.netMgr.NewHTTPClient(netx.HTTPClientOptions{
			Timeout: r.timeout,
			Family:  netx.FamilyAny,
		})
	}
	// 无 netMgr 注入时的降级路径（仅单测直接构造 Provider 时使用）。
	return netx.NewManager(netx.Config{}).NewHTTPClient(netx.HTTPClientOptions{
		Timeout: r.timeout,
		Family:  netx.FamilyAny,
	})
}

// NormalizeZoneAndName 将 zone 与记录名（支持 "@"、相对主机记录如 "nas" 或完整 FQDN 如 "nas.example.com"）
// 规范化为 (zone, fqdn, rr)。
func NormalizeZoneAndName(zone, name string) (normZone, fqdn, rr string, err error) {
	normZone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if normZone == "" || !strings.Contains(normZone, ".") {
		return "", "", "", fmt.Errorf("invalid dns zone %q", zone)
	}

	raw := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if raw == "" || raw == "@" || raw == normZone {
		return normZone, normZone, "@", nil
	}
	if strings.HasSuffix(raw, "."+normZone) {
		rel := strings.TrimSuffix(raw, "."+normZone)
		if rel == "" {
			return "", "", "", fmt.Errorf("invalid dns record name %q for zone %q", name, normZone)
		}
		return normZone, raw, rel, nil
	}
	// 相对子域名（不含 zone 后缀）
	if strings.ContainsAny(raw, " \t/\\") {
		return "", "", "", fmt.Errorf("invalid dns record name %q", name)
	}
	return normZone, raw + "." + normZone, raw, nil
}

// NormalizeTXTValue 规范化 DNS TXT 记录值，剥离 Cloudflare 等服务商返回的外层双引号并还原转义字符。
// 支持单段 `"token"` 及多段拼接 `"part1" "part2"` 格式。
func NormalizeTXTValue(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, `"`) {
		return s
	}
	var out strings.Builder
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] != '"' {
			// 非严格双引号分段，退回原样去首尾引号
			return strings.Trim(s, `"`)
		}
		i++
		closed := false
		for i < len(s) {
			if s[i] == '\\' && i+1 < len(s) {
				out.WriteByte(s[i+1])
				i += 2
				continue
			}
			if s[i] == '"' {
				i++
				closed = true
				break
			}
			out.WriteByte(s[i])
			i++
		}
		if !closed {
			return strings.Trim(s, `"`)
		}
	}
	return out.String()
}

// scrubSecrets 确保返回给调用方或写入审计/数据库的错误信息中不泄露明文凭据。
func scrubSecrets(msg string, secrets ...string) string {
	out := msg
	for _, s := range secrets {
		s = strings.TrimSpace(s)
		if len(s) >= 4 {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	return out
}
