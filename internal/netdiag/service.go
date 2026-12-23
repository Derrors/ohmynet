package netdiag

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/netdiag/linkprobe"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// MaxStoredReports 为 netdiag_reports 集合最大保留条数，超出时删除最旧记录。
	MaxStoredReports = 500
	// DefaultManualCooldown 为手动触发诊断的冷却时长（60 秒）。
	DefaultManualCooldown = 60 * time.Second

	defaultReportsPage    = 1
	defaultReportsPerPage = 20
	maxReportsPerPage     = 100
)

var (
	// ErrNoReport 表示尚未生成任何网络诊断报告。
	ErrNoReport = errors.New("no network diagnostic report available yet")
	// ErrCooldownActive 表示手动触发诊断处于 60 秒冷却期内。
	ErrCooldownActive = errors.New("manual diagnostic trigger is on cooldown")
)

// CooldownError 携带剩余冷却时长供 HTTP 429 Retry-After 使用。
type CooldownError struct {
	RetryAfter time.Duration
}

func (e *CooldownError) Error() string {
	return fmt.Sprintf("%s (retry after %ds)", ErrCooldownActive.Error(), int(math.Ceil(e.RetryAfter.Seconds())))
}

func (e *CooldownError) Unwrap() error {
	return ErrCooldownActive
}

// Provider 定义 netdiag 对外暴露给 ddns 与后续 exposure 模块的最小只读接口。
type Provider interface {
	Latest(ctx context.Context) (*Profile, error)
}

type inflightRun struct {
	done chan struct{}
	rec  *ReportRecord
	err  error
}

// Service 管理网络诊断执行、60s 手动冷却、并发合并、历史存储（500 条裁剪）、设置持久化与定时巡检。
type Service struct {
	app            core.App
	netMgr         *netx.Manager
	engine         *Engine
	upnp           UPnPClient
	echo           EchoClient
	audit          audit.Recorder
	logger         *slog.Logger
	manualCooldown time.Duration
	maxReports     int
	now            func() time.Time

	runMu            sync.Mutex
	inflight         *inflightRun
	lastManualFinish time.Time

	diagRunner    schedule.Runner
	linkRunner    schedule.Runner
	settingsReset chan struct{}

	inboundMu        sync.RWMutex
	agentProber      InboundAgentProber
	ingressInspector InboundIngressInspector
	frpsInspector    InboundFRPSProxyInspector
	listenTCPFn      func(network, addr string) (net.Listener, error)
	candidateTimeout time.Duration
	candidateCheckMu sync.Mutex // 全局互斥，防止两次候选端口检查同时监听互相误报 skipped_in_use

	// 链路诊断探测、调度、去抖状态、frp 只读关联与通知。
	linkProber                 linkprobe.Prober
	linkDepsMu                 sync.RWMutex
	frpStatusReader            FrpStatusReader
	notifier                   notify.Notifier
	linkMu                     sync.Mutex
	linkEvalMu                 sync.Mutex
	linkTargetMu               sync.Mutex
	linkSem                    chan struct{}
	linkWake                   chan struct{}
	linkSchedTick              time.Duration
	linkJitterFn               func() float64
	linkLastProbeAt            map[string]time.Time
	linkNextRunAt              map[string]time.Time
	linkInflight               map[string]bool
	linkLastMaintAt            time.Time
	linkLastAggHour            time.Time
	afterSampleExistsCheckHook func(targetID string) // 仅供同包并发测试注入 DeleteLinkTarget 窗口
	afterEvalListTargetsHook   func()                // 仅供同包并发测试注入 DeleteLinkTarget 窗口
}

// ServiceConfig 配置 netdiag Service。
type ServiceConfig struct {
	App             core.App
	NetMgr          *netx.Manager
	UPnP            UPnPClient
	Echo            EchoClient
	SystemDNSProber SystemDNSProber
	Audit           audit.Recorder
	Notifier        notify.Notifier
	LinkProber      linkprobe.Prober
	FrpStatusReader FrpStatusReader
	LinkSchedTick   time.Duration
	LinkJitterFn    func() float64
	Logger          *slog.Logger
	ManualCooldown  time.Duration
	MaxReports      int
	Now             func() time.Time
}

// NewService 创建 netdiag 服务实例，并将持久化的 DNS 上游同步到 netx.Manager。
func NewService(cfg ServiceConfig) *Service {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	upnp := cfg.UPnP
	if upnp == nil {
		upnp = NewReadOnlyUPnPClient(cfg.NetMgr, logger)
	}
	echo := cfg.Echo
	if echo == nil {
		echo = NewMultiSourceEchoClient(cfg.NetMgr)
	}
	cooldown := cfg.ManualCooldown
	if cooldown <= 0 {
		cooldown = DefaultManualCooldown
	}
	maxReports := cfg.MaxReports
	if maxReports <= 0 {
		maxReports = MaxStoredReports
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	eng := NewEngine(EngineConfig{
		NetMgr:          cfg.NetMgr,
		UPnP:            upnp,
		Echo:            echo,
		SystemDNSProber: cfg.SystemDNSProber,
		Now:             nowFn,
	})

	linkProber := cfg.LinkProber
	if linkProber == nil {
		linkProber = linkprobe.NewNetxProber(linkprobe.NetxProberConfig{
			NetMgr: cfg.NetMgr,
			Now:    nowFn,
		})
	}
	notifier := cfg.Notifier
	if notifier == nil && cfg.Audit != nil {
		notifier = notify.NewAuditLogNotifier(cfg.Audit, logger)
	}

	svc := &Service{
		app:             cfg.App,
		netMgr:          cfg.NetMgr,
		engine:          eng,
		upnp:            upnp,
		echo:            echo,
		audit:           cfg.Audit,
		logger:          logger,
		manualCooldown:  cooldown,
		maxReports:      maxReports,
		now:             nowFn,
		settingsReset:   make(chan struct{}, 1),
		linkProber:      linkProber,
		frpStatusReader: cfg.FrpStatusReader,
		notifier:        notifier,
		linkSem:         make(chan struct{}, MaxConcurrentLinkTargets),
		linkWake:        make(chan struct{}, 1),
		linkSchedTick:   cfg.LinkSchedTick,
		linkJitterFn:    cfg.LinkJitterFn,
		linkLastProbeAt: make(map[string]time.Time),
		linkNextRunAt:   make(map[string]time.Time),
		linkInflight:    make(map[string]bool),
	}

	// 启动时将已保存的 DNS 上游同步到共享 netx.Manager，保证 ddns 与 netdiag 共用一致配置。
	if cfg.App != nil && cfg.NetMgr != nil {
		if st, _, err := LoadSettings(cfg.App); err == nil {
			cfg.NetMgr.SetDNSUpstreams(st.DNSUpstreams)
		}
	}

	return svc
}

// UPnPClient 返回只读 UPnP 客户端（供 ddns upnp_wan 来源复用）。
func (s *Service) UPnPClient() UPnPClient {
	return s.upnp
}

// QueryPublicIP 复用 netdiag 配置的多源回显客户端获取当前公网 IPv4 或 IPv6（供 ddns http_echo 来源复用）。
func (s *Service) QueryPublicIP(ctx context.Context, family int) (netip.Addr, error) {
	st, _, err := LoadSettings(s.app)
	if err != nil {
		st = DefaultSettings()
	}
	egress, _ := s.netMgr.PhysicalEgress()
	var srcV4, srcV6 netip.Addr
	if egress != nil {
		srcV4 = egress.IPv4
		srcV6 = egress.IPv6
	}
	sources := st.EchoSourcesV4
	if family == netx.FamilyV6 {
		sources = st.EchoSourcesV6
	}
	summary := s.echo.QueryPublicIP(ctx, family, sources, srcV4, srcV6, st.DNSUpstreams)
	if summary.Status != EchoStatusOK || summary.IP == "" {
		return netip.Addr{}, fmt.Errorf("public IPv%d echo status=%s", family, summary.Status)
	}
	ip, err := netip.ParseAddr(summary.IP)
	if err != nil {
		return netip.Addr{}, err
	}
	return ip.Unmap(), nil
}

// Latest 返回最近一次保存的网络环境画像（供 ddns 与后续 exposure 模块调用）。
func (s *Service) Latest(_ context.Context) (*Profile, error) {
	rec, err := s.LatestReport()
	if err != nil {
		return nil, err
	}
	return rec.Profile, nil
}

// LatestReport 返回最新一条持久化报告记录。
func (s *Service) LatestReport() (*ReportRecord, error) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionNetdiagReports)
	if err != nil {
		return nil, err
	}
	var records []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created DESC", "rowid DESC").Limit(1).All(&records); err != nil {
		return nil, fmt.Errorf("query latest netdiag report: %w", err)
	}
	if len(records) == 0 {
		return nil, ErrNoReport
	}
	return recordToReport(records[0], true)
}

// ListReports 分页查询历史网络诊断报告（按时间倒序）。
func (s *Service) ListReports(page, perPage int) (*ReportPage, error) {
	if page < 1 {
		page = defaultReportsPage
	}
	if perPage < 1 {
		perPage = defaultReportsPerPage
	}
	if perPage > maxReportsPerPage {
		perPage = maxReportsPerPage
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionNetdiagReports)
	if err != nil {
		return nil, err
	}

	var total int
	if err := s.app.DB().Select("COUNT(*)").From(collections.CollectionNetdiagReports).Row(&total); err != nil {
		return nil, fmt.Errorf("count netdiag reports: %w", err)
	}

	var records []*core.Record
	offset := int64((page - 1) * perPage)
	if err := s.app.RecordQuery(col).
		OrderBy("created DESC", "rowid DESC").
		Limit(int64(perPage)).
		Offset(offset).
		All(&records); err != nil {
		return nil, fmt.Errorf("list netdiag reports: %w", err)
	}

	items := make([]ReportRecord, 0, len(records))
	for _, r := range records {
		item, err := recordToReport(r, true)
		if err != nil {
			continue
		}
		items = append(items, *item)
	}

	totalPages := 0
	if total > 0 {
		totalPages = (total + perPage - 1) / perPage
	}
	return &ReportPage{
		Page:       page,
		PerPage:    perPage,
		TotalItems: total,
		TotalPages: totalPages,
		Items:      items,
	}, nil
}

// ListReportsStored 供 MCP 只读工具查询历史诊断报告列表（仅读 netdiag_reports 已存储记录，零出站、支持上限 500 条）。
func (s *Service) ListReportsStored(limit int) ([]ReportRecord, int, error) {
	if limit < 1 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionNetdiagReports)
	if err != nil {
		return nil, 0, err
	}
	var total int
	if err := s.app.DB().Select("COUNT(*)").From(collections.CollectionNetdiagReports).Row(&total); err != nil {
		return nil, 0, fmt.Errorf("count netdiag reports: %w", err)
	}
	var records []*core.Record
	if err := s.app.RecordQuery(col).
		OrderBy("created DESC", "rowid DESC").
		Limit(int64(limit)).
		All(&records); err != nil {
		return nil, 0, fmt.Errorf("list stored netdiag reports: %w", err)
	}
	items := make([]ReportRecord, 0, len(records))
	for _, r := range records {
		item, err := recordToReport(r, true)
		if err != nil {
			continue
		}
		items = append(items, *item)
	}
	return items, total, nil
}

// StoredReportSummary 表示供只读接口（如 MCP list_network_reports）返回的诊断报告摘要。
type StoredReportSummary struct {
	ID              string           `json:"id"`
	Created         string           `json:"created"`
	Trigger         string           `json:"trigger"`
	DurationMS      int64            `json:"duration_ms"`
	NATType         string           `json:"nat_type"`
	HasPublicIPv4   bool             `json:"has_public_ipv4"`
	HasIPv6         bool             `json:"has_ipv6"`
	Error           string           `json:"error"`
	GeneratedAt     *time.Time       `json:"generated_at,omitempty"`
	ExposurePaths   []ExposurePath   `json:"exposure_paths"`
	Recommendations []Recommendation `json:"recommendations"`
}

// StoredNetworkProfileView 表示供只读接口返回的最新网络诊断画像（无报告时 Available=false）。
type StoredNetworkProfileView struct {
	Available bool          `json:"available"`
	Message   string        `json:"message,omitempty"`
	Report    *ReportRecord `json:"-"`
}

// TopologySummary 表示供设备拓扑与端口映射模块消费的只读网络诊断摘要（含 port_forward 可用性）。
type TopologySummary struct {
	Available             bool
	GeneratedAt           time.Time
	Interface             string
	NASIPv4               string
	NASIPv4Prefix         int
	GatewayV4             string
	NASIPv6               string
	GatewayV6             string
	NATType               string
	HasPublicIPv4         bool
	PublicIPv4            string
	PublicIPv4Consistent  bool
	PortForwardAvailable  bool
	PortForwardReasonCode string
	PortForwardReason     string
	RouterFound           bool
	RouterModel           string
	RouterVendor          string
	RouterFriendly        string
	RouterWANIPv4         string
	RouterIsGW            bool
}

// LatestTopologySummary 返回最新网络诊断画像的拓扑摘要（在 netdiag 内部完成 port_forward 路径选取）。
func (s *Service) LatestTopologySummary(ctx context.Context) (*TopologySummary, error) {
	prof, err := s.Latest(ctx)
	if err != nil || prof == nil {
		return nil, err
	}
	var (
		pfAvail  bool
		pfCode   string
		pfReason string
	)
	for _, p := range prof.ExposurePaths {
		if p.Path == PathPortForward {
			pfAvail = p.Available
			pfCode = p.ReasonCode
			pfReason = p.Reason
			break
		}
	}
	return &TopologySummary{
		Available:             true,
		GeneratedAt:           prof.GeneratedAt,
		Interface:             prof.Egress.Interface,
		NASIPv4:               prof.Egress.IPv4,
		NASIPv4Prefix:         prof.Egress.IPv4Prefix,
		GatewayV4:             prof.Egress.GatewayV4,
		NASIPv6:               prof.Egress.IPv6,
		GatewayV6:             prof.Egress.GatewayV6,
		NATType:               prof.NAT.Type,
		HasPublicIPv4:         prof.NAT.HasPublicIPv4,
		PublicIPv4:            prof.PublicIPv4.IP,
		PublicIPv4Consistent:  prof.PublicIPv4.Consistent,
		PortForwardAvailable:  pfAvail,
		PortForwardReasonCode: pfCode,
		PortForwardReason:     pfReason,
		RouterFound:           prof.Router.Discovered,
		RouterModel:           prof.Router.ModelName,
		RouterVendor:          prof.Router.Manufacturer,
		RouterFriendly:        prof.Router.FriendlyName,
		RouterWANIPv4:         prof.Router.WANIPv4,
		RouterIsGW:            prof.Router.IsDefaultGateway,
	}, nil
}

// LatestNetworkProfileStored 返回最新持久化网络诊断报告；尚无报告时返回 Available=false 而非错误。
func (s *Service) LatestNetworkProfileStored() (*StoredNetworkProfileView, error) {
	rep, err := s.LatestReport()
	if err != nil {
		if errors.Is(err, ErrNoReport) {
			return &StoredNetworkProfileView{
				Available: false,
				Message:   "no stored network diagnostic report available yet",
			}, nil
		}
		return nil, err
	}
	return &StoredNetworkProfileView{
		Available: true,
		Report:    rep,
	}, nil
}

// ListReportSummariesStored 查询历史诊断报告的裁剪摘要与总数（零出站，供只读消费者使用）。
func (s *Service) ListReportSummariesStored(limit int) ([]StoredReportSummary, int, error) {
	reports, total, err := s.ListReportsStored(limit)
	if err != nil {
		return nil, 0, err
	}
	items := make([]StoredReportSummary, 0, len(reports))
	for _, r := range reports {
		entry := StoredReportSummary{
			ID:              r.ID,
			Created:         r.Created,
			Trigger:         r.Trigger,
			DurationMS:      r.DurationMS,
			NATType:         r.NATType,
			HasPublicIPv4:   r.HasPublicIPv4,
			HasIPv6:         r.HasIPv6,
			Error:           r.Error,
			ExposurePaths:   []ExposurePath{},
			Recommendations: []Recommendation{},
		}
		if r.Profile != nil {
			genAt := r.Profile.GeneratedAt
			entry.GeneratedAt = &genAt
			if r.Profile.ExposurePaths != nil {
				entry.ExposurePaths = r.Profile.ExposurePaths
			}
			if r.Profile.Recommendations != nil {
				entry.Recommendations = r.Profile.Recommendations
			}
		}
		items = append(items, entry)
	}
	return items, total, nil
}

// GetSettings 读取当前诊断配置及非阻断警告。
func (s *Service) GetSettings() (Settings, []string, error) {
	return LoadSettings(s.app)
}

// UpdateSettings 校验并保存诊断配置，同时同步更新 netx DNS 上游与定时调度周期。
// 若调用方未传递 Link 字段（例如仅更新环境诊断项），保留原有持久化 Link 配置，避免意外重置链路诊断开关或代理地址。
func (s *Service) UpdateSettings(ctx context.Context, actor, ip string, in Settings) (Settings, []string, error) {
	if in.Link == nil && s.app != nil {
		if cur, _, err := LoadSettings(s.app); err == nil && cur.Link != nil {
			cp := *cur.Link
			in.Link = &cp
		}
	}
	saved, warns, err := SaveSettings(s.app, in)
	if err != nil {
		return Settings{}, nil, err
	}
	if s.netMgr != nil {
		s.netMgr.SetDNSUpstreams(saved.DNSUpstreams)
	}
	select {
	case s.settingsReset <- struct{}{}:
	default:
	}
	s.notifyLinkScheduler()

	if s.audit != nil {
		linkDetail := map[string]any{}
		if saved.Link != nil {
			linkDetail["link_enabled"] = saved.Link.Enabled
			linkDetail["link_proxy_configured"] = saved.Link.ProxyURL != ""
			linkDetail["link_window_rounds"] = saved.Link.WindowRounds
			linkDetail["link_notify"] = saved.Link.Notify
		}
		detail := map[string]any{
			"interval_minutes": saved.IntervalMinutes,
			"echo_v4_count":    len(saved.EchoSourcesV4),
			"echo_v6_count":    len(saved.EchoSourcesV6),
			"dns_upstreams":    saved.DNSUpstreams,
			"warnings":         warns,
		}
		for k, v := range linkDetail {
			detail[k] = v
		}
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "netdiag.settings.update",
			Target: SettingsKey,
			Result: audit.ResultOK,
			Detail: detail,
			IP:     ip,
		})
	}
	return saved, warns, nil
}

// Run 执行一次网络诊断：
//   - 若当前已有执行中的诊断，并发调用自动合并等待同一次结果；
//   - 手动触发受 60 秒冷却保护，冷却期内返回 CooldownError；
//   - 完成后写入 netdiag_reports 并裁剪超出 500 条的最旧记录。
func (s *Service) Run(ctx context.Context, trigger, actor, ip string) (*ReportRecord, error) {
	if trigger != TriggerManual && trigger != TriggerScheduled {
		trigger = TriggerManual
	}

	s.runMu.Lock()
	if s.inflight != nil {
		in := s.inflight
		s.runMu.Unlock()
		select {
		case <-in.done:
			return in.rec, in.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	if trigger == TriggerManual && !s.lastManualFinish.IsZero() {
		elapsed := s.now().Sub(s.lastManualFinish)
		if elapsed < s.manualCooldown {
			retryAfter := s.manualCooldown - elapsed
			s.runMu.Unlock()
			return nil, &CooldownError{RetryAfter: retryAfter}
		}
	}

	in := &inflightRun{done: make(chan struct{})}
	s.inflight = in
	s.runMu.Unlock()

	// 使用独立超时上下文执行单次探测，避免合并等待中某一个调用方取消导致所有调用方同时中断。
	probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	rec, err := s.executeAndStore(probeCtx, trigger, actor, ip)
	cancel()

	s.runMu.Lock()
	in.rec = rec
	in.err = err
	if trigger == TriggerManual && err == nil {
		s.lastManualFinish = s.now()
	}
	s.inflight = nil
	close(in.done)
	s.runMu.Unlock()

	return rec, err
}

func (s *Service) executeAndStore(ctx context.Context, trigger, actor, ip string) (*ReportRecord, error) {
	cfg, warns, err := LoadSettings(s.app)
	if err != nil {
		cfg = DefaultSettings()
	}

	var prevProfile *Profile
	if latest, err := s.LatestReport(); err == nil && latest != nil {
		prevProfile = latest.Profile
	}

	profile := s.engine.RunProbe(ctx, cfg, warns, prevProfile, trigger)
	profile.Inbound = s.buildInboundReport(ctx, profile, prevProfile)

	payload, err := json.Marshal(profile)
	if err != nil {
		return nil, fmt.Errorf("marshal netdiag profile: %w", err)
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionNetdiagReports)
	if err != nil {
		return nil, fmt.Errorf("find %s collection: %w", collections.CollectionNetdiagReports, err)
	}

	pbRec := core.NewRecord(col)
	pbRec.Set("report_json", string(payload))
	pbRec.Set("nat_type", profile.NAT.Type)
	pbRec.Set("has_public_ipv4", profile.NAT.HasPublicIPv4)
	pbRec.Set("has_ipv6", profile.IPv6.Available)
	pbRec.Set("trigger", trigger)
	pbRec.Set("duration_ms", profile.DurationMS)
	pbRec.Set("error", profile.Error)

	if err := s.app.Save(pbRec); err != nil {
		return nil, fmt.Errorf("save netdiag report: %w", err)
	}

	if err := s.pruneOldReports(); err != nil {
		s.logger.Warn("failed to prune old netdiag reports", "error", err)
	}

	if s.audit != nil {
		if actor == "" {
			actor = audit.SystemActor("netdiag")
		}
		res := audit.ResultOK
		if profile.Error != "" {
			res = audit.ResultError
		}
		if shouldRecord, stateChanged := shouldRecordRunAudit(trigger, profile, prevProfile); shouldRecord {
			detail := map[string]any{
				"trigger":         trigger,
				"nat_type":        profile.NAT.Type,
				"has_public_ipv4": profile.NAT.HasPublicIPv4,
				"has_ipv6":        profile.IPv6.Available,
				"prefix_changed":  profile.IPv6.PrefixChanged,
				"duration_ms":     profile.DurationMS,
			}
			if stateChanged {
				detail["state_changed"] = true
			}
			audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
				Actor:  actor,
				Action: "netdiag.run",
				Target: pbRec.Id,
				Result: res,
				Detail: detail,
				IP:     ip,
			})
		}
		if profile.IPv6.PrefixChanged {
			audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
				Actor:  audit.SystemActor("netdiag"),
				Action: "netdiag.ipv6_prefix_changed",
				Target: pbRec.Id,
				Result: audit.ResultOK,
				Detail: map[string]any{
					"previous_prefix": profile.IPv6.PreviousPrefix,
					"current_prefix":  profile.IPv6.Prefix,
				},
			})
		}
	}

	return recordToReport(pbRec, true)
}

// shouldRecordRunAudit 决定本次诊断是否需要写入 netdiag.run 审计事件：
// 手动触发、巡检出错、首次巡检以及关键网络画像发生状态变更时写入；
// 例行定时巡检成功且状态稳定无变化时跳过，避免审计日志被重复例行巡检淹没。
func shouldRecordRunAudit(trigger string, cur, prev *Profile) (record bool, stateChanged bool) {
	if trigger != TriggerScheduled {
		return true, false
	}
	if cur == nil || cur.Error != "" || prev == nil {
		return true, false
	}
	changed := cur.NAT.Type != prev.NAT.Type ||
		cur.NAT.HasPublicIPv4 != prev.NAT.HasPublicIPv4 ||
		cur.IPv6.Available != prev.IPv6.Available ||
		cur.IPv6.PrefixChanged ||
		cur.PublicIPv4.Status != prev.PublicIPv4.Status ||
		cur.PublicIPv4.IP != prev.PublicIPv4.IP ||
		cur.Router.Discovered != prev.Router.Discovered ||
		cur.Router.ConnectionStatus != prev.Router.ConnectionStatus ||
		cur.TUN.Present != prev.TUN.Present ||
		cur.DNS.SystemStatus != prev.DNS.SystemStatus ||
		cur.DNS.CustomHealthy != prev.DNS.CustomHealthy
	if changed {
		return true, true
	}
	return false, false
}

func (s *Service) pruneOldReports() error {
	var total int
	if err := s.app.DB().Select("COUNT(*)").From(collections.CollectionNetdiagReports).Row(&total); err != nil {
		return err
	}
	excess := total - s.maxReports
	if excess <= 0 {
		return nil
	}

	col, err := s.app.FindCollectionByNameOrId(collections.CollectionNetdiagReports)
	if err != nil {
		return err
	}
	var oldest []*core.Record
	if err := s.app.RecordQuery(col).
		OrderBy("created ASC", "rowid ASC").
		Limit(int64(excess)).
		All(&oldest); err != nil {
		return err
	}
	for _, r := range oldest {
		if err := s.app.Delete(r); err != nil {
			return err
		}
	}
	return nil
}

// Start 启动定时诊断巡检协程与链路诊断动态调度协程；重复调用是幂等的。
func (s *Service) Start(ctx context.Context) {
	s.diagRunner.Start(ctx, "netdiag.probe", s.logger, func(runCtx context.Context) {
		for {
			interval := s.currentInterval()
			timer := time.NewTimer(interval)
			select {
			case <-runCtx.Done():
				timer.Stop()
				return
			case <-s.settingsReset:
				timer.Stop()
				continue
			case <-timer.C:
				if _, err := s.Run(runCtx, TriggerScheduled, audit.SystemActor("netdiag"), ""); err != nil && !errors.Is(err, context.Canceled) {
					s.logger.Warn("scheduled netdiag run failed", "error", err)
				}
			}
		}
	})
	s.linkRunner.Start(ctx, "netdiag.link", s.logger, s.runLinkSchedulerLoop)
}

// Stop 优雅停止定时巡检协程与链路诊断调度协程。
func (s *Service) Stop() {
	s.diagRunner.Stop()
	s.linkRunner.Stop()
}

func (s *Service) currentInterval() time.Duration {
	cfg, _, err := LoadSettings(s.app)
	if err != nil || cfg.IntervalMinutes < MinIntervalMinutes {
		return time.Duration(DefaultIntervalMinutes) * time.Minute
	}
	return time.Duration(cfg.IntervalMinutes) * time.Minute
}

func recordToReport(rec *core.Record, includeProfile bool) (*ReportRecord, error) {
	out := &ReportRecord{
		ID:            rec.Id,
		Created:       rec.GetString("created"),
		Trigger:       rec.GetString("trigger"),
		DurationMS:    int64(rec.GetInt("duration_ms")),
		NATType:       rec.GetString("nat_type"),
		HasPublicIPv4: rec.GetBool("has_public_ipv4"),
		HasIPv6:       rec.GetBool("has_ipv6"),
		Error:         rec.GetString("error"),
	}
	if includeProfile {
		raw := rec.GetString("report_json")
		if raw != "" {
			var p Profile
			if err := json.Unmarshal([]byte(raw), &p); err != nil {
				return nil, fmt.Errorf("decode netdiag report %s: %w", rec.Id, err)
			}
			out.Profile = &p
		}
	}
	return out, nil
}
