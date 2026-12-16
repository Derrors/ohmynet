package netdiag

import (
	"context"
	"errors"
	"time"

	"github.com/Derrors/ohmynet/internal/netdiag/linkprobe"
	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	// MaxLinkProbeTargets 为链路诊断目标总数上限（D4）。
	MaxLinkProbeTargets = 20
	// MaxConcurrentLinkTargets 为同一时刻并发探测的目标数上限（D3）。
	MaxConcurrentLinkTargets = 4
	// LinkTargetMinCooldown 为单目标最短探测间隔与手动触发冷却时间（D3：每分钟最多 1 轮）。
	LinkTargetMinCooldown = 60 * time.Second
	// LinkSampleRetention 为原始样本保留时长（D9：7 天）。
	LinkSampleRetention = 7 * 24 * time.Hour
	// LinkHourlyRetention 为小时聚合保留时长（D9：90 天）。
	LinkHourlyRetention = 90 * 24 * time.Hour
	// LinkSamplesHourlyThreshold 为样本查询自动切换至小时聚合的时间跨度阈值（§4：48 小时）。
	LinkSamplesHourlyThreshold = 48 * time.Hour
	// LinkSamplesMaxPoints 为单次 samples 接口最多返回的点数（§4：2000 点）。
	LinkSamplesMaxPoints = 2000
	// LinkNotifyDedupWindow 为同一目标同一类型通知的去重窗口（D11：30 分钟）。
	LinkNotifyDedupWindow = 30 * time.Minute
	// LinkBaselineWindow 为状态判定 p50 基线计算的时间窗（D7：最近 24 小时成功样本）。
	LinkBaselineWindow = 24 * time.Hour

	// LinkStateSettingsKey 为链路诊断去抖状态、综合定位起始时间与通知去重时间戳的持久化键名。
	LinkStateSettingsKey = "ohmynet.netdiag.link_state"

	// 路径状态常量（D7 + A2）。
	LinkPathStateOK           = "ok"
	LinkPathStateDegraded     = "degraded"
	LinkPathStateDown         = "down"
	LinkPathStateUnknown      = "unknown"
	LinkPathStateUnconfigured = "unconfigured"
	LinkPathStateProxyError   = "proxy_error"

	// 综合定位结论码（D8 + A1）。
	DiagNoData               = "no_data"
	DiagHealthy              = "healthy"
	DiagLocalEgressDown      = "local_egress_down"      // 规则 ①
	DiagDNSFailure           = "dns_failure"            // 规则 ②
	DiagIntlDirectRestricted = "intl_direct_restricted" // 规则 ③（不告警）
	DiagVPSFailure           = "vps_failure"            // 规则 ④
	DiagProxyError           = "proxy_error"            // 规则 ⑤
	DiagPartialFailure       = "partial_failure"        // 规则 ⑥

	pbDateLayout = "2006-01-02 15:04:05.000Z"
)

type linkNotFoundError string

func (e linkNotFoundError) Error() string  { return string(e) }
func (linkNotFoundError) IsNotFound() bool { return true }

type linkInvalidInputError string

func (e linkInvalidInputError) Error() string      { return string(e) }
func (linkInvalidInputError) IsInvalidInput() bool { return true }

var (
	// ErrLinkTargetNotFound 表示指定链路诊断目标不存在。
	ErrLinkTargetNotFound error = linkNotFoundError("link probe target not found")
	// ErrLinkTargetLimit 表示已达到最多 20 个链路诊断目标的上限（D4）。
	ErrLinkTargetLimit = errors.New("maximum number of link probe targets (20) reached")
	// ErrLinkICMPUnavailable 表示本机内核禁止非特权 ICMP ping socket（D6）。
	ErrLinkICMPUnavailable = errors.New("unprivileged ICMP is unavailable on this host")
	// ErrLinkInvalidQuery 表示链路样本或目标查询参数不合法。
	ErrLinkInvalidQuery error = linkInvalidInputError("invalid link probe query")
	// ErrLinkProbeDisabled 表示链路诊断总开关关闭，禁止发起探测（M2 / D12）。
	ErrLinkProbeDisabled = errors.New("link diagnostics is disabled; enable it in settings before probing")
	// ErrLinkTargetDisabled 表示显式指定的探测目标处于禁用状态（M2）。
	ErrLinkTargetDisabled = errors.New("link probe target is disabled")
	// ErrLinkTargetDuplicate 表示已存在相同类型与规范化地址的目标（S1）。
	ErrLinkTargetDuplicate = errors.New("a link probe target with the same kind and address already exists")
)

// FrpServerStatus 描述从 tunnel 模块只读获取的单个 FrpServer 状态（M6a D10 / §6）。
type FrpServerStatus struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Enabled           bool   `json:"enabled"`
	State             string `json:"state"`
	LastError         string `json:"last_error,omitempty"`
	LastStateChangeAt string `json:"last_state_change_at,omitempty"`
}

// FrpStatusReader 定义 netdiag 只读读取 tunnel FrpServer 状态所需的最小接口（§6，禁止直查 frp_servers 表）。
type FrpStatusReader interface {
	ListServerStatuses(ctx context.Context) ([]FrpServerStatus, error)
}

// LinkTarget 表示持久化的链路诊断目标。
type LinkTarget struct {
	linkprobe.TargetSpec
	Created string `json:"created,omitempty"`
	Updated string `json:"updated,omitempty"`
}

// LinkSamplePoint 表示单条原始探测样本（不存储真实 IP、HTTP 响应头或响应体）。
type LinkSamplePoint struct {
	At             string  `json:"at"`
	OK             bool    `json:"ok"`
	ErrorCategory  string  `json:"error_category,omitempty"`
	DNSMs          float64 `json:"dns_ms"`
	ConnectMs      float64 `json:"connect_ms"`
	TLSMs          float64 `json:"tls_ms"`
	TTFBMs         float64 `json:"ttfb_ms"`
	TotalMs        float64 `json:"total_ms"`
	HTTPStatus     int     `json:"http_status"`
	RemoteIPFamily int     `json:"remote_ip_family"`
}

// LinkHourlyPoint 表示单条小时级聚合指标。
type LinkHourlyPoint struct {
	Hour     string  `json:"hour"`
	Count    int     `json:"count"`
	OKCount  int     `json:"ok_count"`
	LossRate float64 `json:"loss_rate"`
	P50Ms    float64 `json:"p50_ms"`
	P95Ms    float64 `json:"p95_ms"`
	JitterMs float64 `json:"jitter_ms"`
}

// LinkPathStatus 描述单个「目标 × 路径」的当前去抖状态与窗口统计。
type LinkPathStatus struct {
	Path           string           `json:"path"`
	State          string           `json:"state"`
	RawState       string           `json:"raw_state,omitempty"`
	StateSince     string           `json:"state_since,omitempty"`
	Latest         *LinkSamplePoint `json:"latest,omitempty"`
	WindowCount    int              `json:"window_count"`
	WindowOK       int              `json:"window_ok"`
	LossRate       float64          `json:"loss_rate"`
	BaselineP50Ms  *float64         `json:"baseline_p50_ms,omitempty"`
	WindowP50Ms    *float64         `json:"window_p50_ms,omitempty"`
	WindowP95Ms    *float64         `json:"window_p95_ms,omitempty"`
	WindowJitterMs *float64         `json:"window_jitter_ms,omitempty"`
}

// LinkTargetStatus 描述单个目标的双路径状态及关联的 FrpServer 状态。
type LinkTargetStatus struct {
	Target    LinkTarget       `json:"target"`
	Direct    *LinkPathStatus  `json:"direct,omitempty"`
	Proxy     *LinkPathStatus  `json:"proxy,omitempty"`
	FRPStatus *FrpServerStatus `json:"frp_status,omitempty"`
}

// LinkDiagnosis 描述规则化综合定位结论（D8 / A1 / M3）。
type LinkDiagnosis struct {
	Code            string            `json:"code"`
	Rule            int               `json:"rule"`
	Alert           bool              `json:"alert"`
	ProxyUncompared bool              `json:"proxy_uncompared,omitempty"`
	Summary         string            `json:"summary"`
	Evidence        []string          `json:"evidence"`
	Since           string            `json:"since,omitempty"`
	AffectedFRP     []FrpServerStatus `json:"affected_frp,omitempty"`
}

// LinkStatusResponse 为 GET /api/netdiag/link/status 及 M6c MCP 复用的服务层返回结构。
type LinkStatusResponse struct {
	Enabled         bool                `json:"enabled"`
	ProxyConfigured bool                `json:"proxy_configured"`
	WindowRounds    int                 `json:"window_rounds"`
	ICMPCapability  netx.ICMPCapability `json:"icmp_capability"`
	Diagnosis       LinkDiagnosis       `json:"diagnosis"`
	Targets         []LinkTargetStatus  `json:"targets"`
	FRPServers      []FrpServerStatus   `json:"frp_servers"`
	UpdatedAt       string              `json:"updated_at"`
}

// LinkSamplesResponse 为 GET /api/netdiag/link/samples 及 M6c MCP 复用的服务层返回结构。
type LinkSamplesResponse struct {
	TargetID   string            `json:"target"`
	Path       string            `json:"path"`
	From       string            `json:"from"`
	To         string            `json:"to"`
	Resolution string            `json:"resolution"` // raw | hourly
	Truncated  bool              `json:"truncated"`
	Raw        []LinkSamplePoint `json:"raw,omitempty"`
	Hourly     []LinkHourlyPoint `json:"hourly,omitempty"`
}

// LinkRunRequest 描述手动「立即探测」请求参数。
type LinkRunRequest struct {
	TargetIDs []string `json:"target_ids,omitempty"`
}

// LinkRunResult 描述手动探测结果（含冷却命中目标的最近一轮缓存结果，D3）。
type LinkRunResult struct {
	Executed []string                `json:"executed"`
	Cached   []string                `json:"cached"`
	Results  []linkprobe.ProbeResult `json:"results"`
	Status   *LinkStatusResponse     `json:"status,omitempty"`
}

// PathDebounceState 保存单条「目标 × 路径」的去抖状态机上下文（A2）。
type PathDebounceState struct {
	ConfirmedState string `json:"confirmed_state"`
	ConfirmedSince string `json:"confirmed_since,omitempty"`
	PendingState   string `json:"pending_state,omitempty"`
	PendingCount   int    `json:"pending_count,omitempty"`
}

// LinkPersistedState 持久化于 core/settings[ohmynet.netdiag.link_state]，用于跨重启保留去抖与通知去重。
type LinkPersistedState struct {
	Paths           map[string]PathDebounceState `json:"paths"`
	DiagnosisCode   string                       `json:"diagnosis_code,omitempty"`
	DiagnosisSince  string                       `json:"diagnosis_since,omitempty"`
	LastNotifyByKey map[string]string            `json:"last_notify_by_key,omitempty"`
}

// RecommendedLinkTargets 返回规格 §3.3 定义的 7 个公开推荐目标（不含任何 VPS）。
func RecommendedLinkTargets() []linkprobe.TargetSpec {
	return []linkprobe.TargetSpec{
		{
			Name:        "AliDNS",
			Kind:        linkprobe.KindDNS,
			Address:     "223.5.5.5",
			QueryName:   linkprobe.DefaultDNSQueryName,
			Paths:       []string{linkprobe.PathDirect},
			Region:      linkprobe.RegionCN,
			Enabled:     true,
			IntervalSec: linkprobe.DefaultIntervalSec,
			Sort:        10,
		},
		{
			Name:        "DNSPod",
			Kind:        linkprobe.KindDNS,
			Address:     "119.29.29.29",
			QueryName:   linkprobe.DefaultDNSQueryName,
			Paths:       []string{linkprobe.PathDirect},
			Region:      linkprobe.RegionCN,
			Enabled:     true,
			IntervalSec: linkprobe.DefaultIntervalSec,
			Sort:        20,
		},
		{
			Name:        "Cloudflare DNS",
			Kind:        linkprobe.KindDNS,
			Address:     "1.1.1.1",
			QueryName:   linkprobe.DefaultDNSQueryName,
			Paths:       []string{linkprobe.PathDirect},
			Region:      linkprobe.RegionIntl,
			Enabled:     true,
			IntervalSec: linkprobe.DefaultIntervalSec,
			Sort:        30,
		},
		{
			Name:        "Google DNS",
			Kind:        linkprobe.KindDNS,
			Address:     "8.8.8.8",
			QueryName:   linkprobe.DefaultDNSQueryName,
			Paths:       []string{linkprobe.PathDirect},
			Region:      linkprobe.RegionIntl,
			Enabled:     true,
			IntervalSec: linkprobe.DefaultIntervalSec,
			Sort:        40,
		},
		{
			Name:        "百度",
			Kind:        linkprobe.KindHTTPS,
			Address:     "https://www.baidu.com/",
			Paths:       []string{linkprobe.PathDirect},
			Region:      linkprobe.RegionCN,
			Enabled:     true,
			IntervalSec: linkprobe.DefaultIntervalSec,
			Sort:        50,
		},
		{
			Name:        "GitHub",
			Kind:        linkprobe.KindHTTPS,
			Address:     "https://github.com/",
			Paths:       []string{linkprobe.PathDirect, linkprobe.PathProxy},
			Region:      linkprobe.RegionIntl,
			Enabled:     true,
			IntervalSec: linkprobe.DefaultIntervalSec,
			Sort:        60,
		},
		{
			Name:        "Google 204",
			Kind:        linkprobe.KindHTTPS,
			Address:     "https://www.google.com/generate_204",
			Paths:       []string{linkprobe.PathDirect, linkprobe.PathProxy},
			Region:      linkprobe.RegionIntl,
			Enabled:     true,
			IntervalSec: linkprobe.DefaultIntervalSec,
			Sort:        70,
		},
	}
}
