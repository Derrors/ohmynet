package device

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/device/adapter"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"
	"github.com/Derrors/ohmynet/internal/netx"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	// ModuleNamePortMapping 为 device 模块在 Reconciler 中注册的端口映射模块名（M6b §0 / D12）。
	ModuleNamePortMapping = "port_mapping"

	// PortMappingStatusActive / Degraded / Error / Removed 为 port_mappings.status 枚举。
	PortMappingStatusActive   = "active"
	PortMappingStatusDegraded = "degraded"
	PortMappingStatusError    = "error"
	PortMappingStatusRemoved  = "removed"

	// ProfileMaxAgeForPortForward 为门槛 G(a) 允许的环境画像最大有效期（D7：24 小时）。
	ProfileMaxAgeForPortForward = 24 * time.Hour

	// PortMappingObserveMinInterval 为健康检查读取映射状态的最小间隔（D13：每 5 分钟最多 1 次）。
	PortMappingObserveMinInterval = 5 * time.Minute
	// PortMappingManualOrphanScanCooldown 为手动孤儿扫描冷却期（§4：每 10 分钟最多 1 次）。
	PortMappingManualOrphanScanCooldown = 10 * time.Minute
	// PortMappingAutoOrphanScanInterval 为自动孤儿扫描周期（D13：开关打开时每 6 小时 1 次）。
	PortMappingAutoOrphanScanInterval = 6 * time.Hour
	// PortMappingNotifyDedupWindow 为同一映射同一通知类型的去重窗口（§3 #4：30 分钟）。
	PortMappingNotifyDedupWindow = 30 * time.Minute
	// portMappingRenewalPollInterval 为后台续租巡检唤醒间隔。
	portMappingRenewalPollInterval = 1 * time.Minute

	// M6b §3 #7 稳定前置检查与错误原因码（供前端 i18n 直接映射）。
	ReasonPortMappingDisabled  = "port_mapping_disabled"
	ReasonProfileMissing       = "profile_missing"
	ReasonProfileStale         = "profile_stale"
	ReasonDoubleNAT            = "port_forward_double_nat"
	ReasonCGNAT                = "port_forward_cgnat"
	ReasonNATUnknown           = "port_forward_nat_unknown"
	ReasonWANNotPublic         = "wan_not_public"
	ReasonWANMismatch          = "wan_mismatch"
	ReasonIGDNotFound          = "igd_not_found"
	ReasonIGDNotGateway        = "igd_not_gateway"
	ReasonInternalPortIPv6Only = "internal_port_ipv6_only"
	ReasonPortMappingConflict  = "port_mapping_conflict"
	ReasonSamePortRequired     = "same_port_required"
	ReasonRouterDenied         = "router_denied"
)

// PortMappingError 表示携带稳定 reason code 的端口映射前置检查或执行错误（实现 reconcile.CodedError）。
type PortMappingError struct {
	ReasonCode string         `json:"reason_code"`
	Message    string         `json:"message"`
	Params     map[string]any `json:"params,omitempty"`
	Cause      error          `json:"-"`
}

func (e *PortMappingError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	return e.ReasonCode
}

func (e *PortMappingError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func (e *PortMappingError) ErrorCode() string {
	if e == nil {
		return ""
	}
	return e.ReasonCode
}

func (e *PortMappingError) ErrorParams() map[string]any {
	if e == nil {
		return nil
	}
	return e.Params
}

// PortForwardCheckItem 描述门槛 G 单个只读检查项的状态（GET /api/exposure/strategies/port_forward/availability）。
type PortForwardCheckItem struct {
	Key        string `json:"key"`
	OK         bool   `json:"ok"`
	ReasonCode string `json:"reason_code,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// PortForwardAvailability 描述 port_forward 策略基于只读画像与开关状态的可用性视图（零 SOAP 请求，§4）。
type PortForwardAvailability struct {
	Available         bool                   `json:"available"`
	SwitchEnabled     bool                   `json:"switch_enabled"`
	ProfileAgeSeconds int64                  `json:"profile_age_seconds,omitempty"`
	NATType           string                 `json:"nat_type,omitempty"`
	ReasonCode        string                 `json:"reason_code,omitempty"`
	Reason            string                 `json:"reason,omitempty"`
	Checks            []PortForwardCheckItem `json:"checks"`
}

// PortMappingDTO 描述本地 port_mappings 表中的受管端口映射记录视图。
type PortMappingDTO struct {
	ID              string `json:"id"`
	Owner           string `json:"owner"`
	IGDLocationHost string `json:"igd_location_host"`
	ServiceType     string `json:"service_type"`
	ExternalPort    int    `json:"external_port"`
	Protocol        string `json:"protocol"`
	InternalClient  string `json:"internal_client"`
	InternalPort    int    `json:"internal_port"`
	LeaseSeconds    int    `json:"lease_seconds"`
	PermanentLease  bool   `json:"permanent_lease"`
	Description     string `json:"description"`
	Status          string `json:"status"`
	LastRenewedAt   string `json:"last_renewed_at,omitempty"`
	ExpiresAt       string `json:"expires_at,omitempty"`
	RemainingSec    int64  `json:"remaining_seconds,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	Created         string `json:"created"`
	Updated         string `json:"updated"`
}

// PortMappingOrphanEntry 描述在路由器上发现或本地孤立的 ohmynet:* 端口映射条目（D14）。
type PortMappingOrphanEntry struct {
	Owner           string `json:"owner"`
	IGDLocationHost string `json:"igd_location_host"`
	ExternalPort    int    `json:"external_port"`
	Protocol        string `json:"protocol"`
	InternalClient  string `json:"internal_client"`
	InternalPort    int    `json:"internal_port"`
	LeaseSeconds    int    `json:"lease_seconds"`
	Description     string `json:"description"`
	Source          string `json:"source"` // router | db
	RecordID        string `json:"record_id,omitempty"`
}

// OrphanPortMappingScanResult 描述孤儿扫描接口返回的扫描汇总。
type OrphanPortMappingScanResult struct {
	ScannedCount int                      `json:"scanned_count"`
	Orphans      []PortMappingOrphanEntry `json:"orphans"`
	ScannedAt    string                   `json:"scanned_at"`
}

// PortMappingChangeState 存储在 reconcile.Change.Before / After 中的端口映射状态。
type PortMappingChangeState struct {
	Owner           string `json:"owner"`
	IGDLocationHost string `json:"igd_location_host,omitempty"`
	ServiceType     string `json:"service_type,omitempty"`
	ExternalPort    int    `json:"external_port"`
	Protocol        string `json:"protocol"`
	InternalClient  string `json:"internal_client,omitempty"`
	InternalPort    int    `json:"internal_port"`
	LeaseSeconds    int    `json:"lease_seconds"`
	Description     string `json:"description"`
}

// PortMappingPlanResult 描述一次 port_mapping 规划产出（供 Exposure 纳入声明式 Plan）。
type PortMappingPlanResult struct {
	Changes         []reconcile.Change `json:"changes"`
	IGDLocationHost string             `json:"igd_location_host"`
	ServiceType     string             `json:"service_type"`
	ExternalPort    int                `json:"external_port"`
	InternalClient  string             `json:"internal_client"`
	InternalPort    int                `json:"internal_port"`
	LeaseSeconds    int                `json:"lease_seconds"`
	WANIPv4         string             `json:"wan_ipv4"`
	Description     string             `json:"description"`
}

// portMappingStepMutation 记录单次 ApplyChange 实际对路由器所做变更，确保 RevertChange 精准且不误删已有他人映射。
type portMappingStepMutation struct {
	applied       bool
	reusedSame    bool
	deletedRouter bool
}

type gateGResult struct {
	ep           *upnpigd.GatewayEndpoint
	wanIPv4      netip.Addr
	profileSnap  *NetdiagTopologySnapshot
	leaseSeconds int
}

// SetPortMapper 动态注入或替换 UPnP IGD 端口映射客户端。
func (s *Service) SetPortMapper(pm *upnpigd.Client) {
	s.portMapperMu.Lock()
	s.portMapper = pm
	s.portMapperMu.Unlock()
}

// SetAdminPortFunc 动态注入管理界面端口查询函数（用于 D3 禁止外部端口与管理界面冲突）。
func (s *Service) SetAdminPortFunc(fn func() int) {
	s.portMapperMu.Lock()
	s.adminPort = fn
	s.portMapperMu.Unlock()
}

func (s *Service) adminHTTPPort() int {
	s.portMapperMu.RLock()
	fn := s.adminPort
	s.portMapperMu.RUnlock()
	if fn == nil {
		return 0
	}
	return fn()
}

func (s *Service) portMapperClient() *upnpigd.Client {
	s.portMapperMu.RLock()
	defer s.portMapperMu.RUnlock()
	return s.portMapper
}

// PortMappingDescriptionForOwner 根据所有者标识（exposure:<id>）生成符合 D3 约定的映射描述（ohmynet:<id>）。
func PortMappingDescriptionForOwner(owner string) string {
	trimmed := strings.TrimSpace(owner)
	if strings.HasPrefix(trimmed, "exposure:") {
		return "ohmynet:" + strings.TrimPrefix(trimmed, "exposure:")
	}
	if strings.HasPrefix(trimmed, "ohmynet:") {
		return trimmed
	}
	return "ohmynet:" + trimmed
}

func ownerFromDescription(desc string) string {
	trimmed := strings.TrimSpace(desc)
	if !strings.HasPrefix(trimmed, "ohmynet:") {
		return ""
	}
	suffix := strings.TrimPrefix(trimmed, "ohmynet:")
	if suffix == "" {
		return ""
	}
	if strings.HasPrefix(suffix, "exposure:") {
		return suffix
	}
	return "exposure:" + suffix
}

// EvaluatePortForwardAvailability 严格只读检查画像与开关状态，返回 port_forward 策略可用性与逐项检查（绝不发 SOAP，§4）。
func (s *Service) EvaluatePortForwardAvailability(ctx context.Context) PortForwardAvailability {
	st := s.GetPortMappingSettings()
	now := s.now().UTC()
	out := PortForwardAvailability{
		SwitchEnabled: st.Enabled,
		Checks:        make([]PortForwardCheckItem, 0, 5),
	}

	var snap *NetdiagTopologySnapshot
	if np := s.getNetdiagProvider(); np != nil {
		if fetched, err := np.LatestTopologySnapshot(ctx); err == nil {
			snap = fetched
		}
	}

	// 1. 环境画像存在且未过期（<=24h）
	profileOK := false
	var profileErrCode, profileErrMsg string
	if snap == nil || !snap.Available {
		profileErrCode = ReasonProfileMissing
		profileErrMsg = "no network diagnostics profile available; run network diagnostics first"
	} else {
		out.NATType = snap.NATType
		if snap.GeneratedAt.IsZero() {
			profileErrCode = ReasonProfileStale
			profileErrMsg = "network diagnostics profile timestamp is missing or stale (>24h)"
		} else {
			age := now.Sub(snap.GeneratedAt)
			if age < 0 {
				age = 0
			}
			out.ProfileAgeSeconds = int64(age.Seconds())
			if age > ProfileMaxAgeForPortForward {
				profileErrCode = ReasonProfileStale
				profileErrMsg = "network diagnostics profile is older than 24 hours; run diagnostics again"
			} else {
				profileOK = true
			}
		}
	}
	out.Checks = append(out.Checks, PortForwardCheckItem{
		Key:        "profile",
		OK:         profileOK,
		ReasonCode: profileErrCode,
		Detail:     profileErrMsg,
	})

	// 2. NAT 与 port_forward 路径评估
	natOK := false
	var natErrCode, natErrMsg string
	if snap != nil && snap.Available {
		pfAvail, pfCode, pfReason := deriveProfilePortForward(snap)
		if pfAvail {
			natOK = true
		} else {
			natErrCode = pfCode
			natErrMsg = pfReason
		}
	} else {
		natErrCode = ReasonProfileMissing
		natErrMsg = "network diagnostics profile is required to determine NAT type"
	}
	out.Checks = append(out.Checks, PortForwardCheckItem{
		Key:        "nat",
		OK:         natOK,
		ReasonCode: natErrCode,
		Detail:     natErrMsg,
	})

	// 3. 公网 IPv4 出口与路由器 WAN 一致性（基于画像，不发 SOAP）
	pubOK := false
	var pubErrCode, pubErrMsg string
	if snap != nil && snap.Available {
		pubIP, pubValid := parsePublicWANIPv4(snap.PublicIPv4)
		wanIP, wanValid := parsePublicWANIPv4(snap.RouterWANIPv4)
		switch {
		case !pubValid || !snap.PublicIPv4Consistent:
			pubErrCode = ReasonNATUnknown
			pubErrMsg = "public IPv4 echo majority is unavailable or inconsistent"
		case snap.RouterWANIPv4 != "" && !wanValid:
			pubErrCode = ReasonWANNotPublic
			pubErrMsg = "router WAN IPv4 is not a public routable address"
		case wanValid && pubIP != wanIP:
			pubErrCode = ReasonWANMismatch
			pubErrMsg = "router WAN IPv4 does not match public egress IPv4"
		default:
			pubOK = true
		}
	} else {
		pubErrCode = ReasonProfileMissing
	}
	out.Checks = append(out.Checks, PortForwardCheckItem{
		Key:        "public_ipv4",
		OK:         pubOK,
		ReasonCode: pubErrCode,
		Detail:     pubErrMsg,
	})

	// 4. 默认网关 IGD（基于画像，不发 SOAP）
	igdOK := false
	var igdErrCode, igdErrMsg string
	if snap != nil && snap.Available {
		switch {
		case !snap.RouterFound:
			igdErrCode = ReasonIGDNotFound
			igdErrMsg = "no UPnP IGD device discovered in latest diagnostics"
		case !snap.RouterIsGW:
			igdErrCode = ReasonIGDNotGateway
			igdErrMsg = "discovered UPnP IGD is not the default gateway"
		default:
			igdOK = true
		}
	} else {
		igdErrCode = ReasonProfileMissing
	}
	out.Checks = append(out.Checks, PortForwardCheckItem{
		Key:        "gateway_igd",
		OK:         igdOK,
		ReasonCode: igdErrCode,
		Detail:     igdErrMsg,
	})

	// 5. 全局 UPnP 端口映射开关（D6）
	switchItem := PortForwardCheckItem{
		Key: "switch",
		OK:  st.Enabled,
	}
	if !st.Enabled {
		switchItem.ReasonCode = ReasonPortMappingDisabled
		switchItem.Detail = "UPnP port mapping switch is disabled in Settings -> Devices"
	}
	out.Checks = append(out.Checks, switchItem)

	// 主原因优先级：画像缺失/过期 → NAT 环境（双重 NAT / CGNAT / 未知）→ WAN 公网/一致 → 默认网关 IGD → 全局开关关闭。
	// 确保在双重 NAT 参考环境中即使开关关闭，表单也直接展示双重 NAT 原因与改桥接建议（M6b §5 / §8）。
	switch {
	case !profileOK:
		out.ReasonCode = profileErrCode
		out.Reason = profileErrMsg
	case !natOK:
		out.ReasonCode = natErrCode
		out.Reason = natErrMsg
	case !pubOK:
		out.ReasonCode = pubErrCode
		out.Reason = pubErrMsg
	case !igdOK:
		out.ReasonCode = igdErrCode
		out.Reason = igdErrMsg
	case !st.Enabled:
		out.ReasonCode = ReasonPortMappingDisabled
		out.Reason = switchItem.Detail
	default:
		out.Available = true
		out.ReasonCode = "port_forward_available"
		out.Reason = "UPnP port forwarding prerequisites are met"
	}
	return out
}

func deriveProfilePortForward(snap *NetdiagTopologySnapshot) (bool, string, string) {
	if snap == nil || !snap.Available {
		return false, ReasonProfileMissing, "no network diagnostics profile available"
	}
	if snap.PortForwardAvailable {
		return true, "port_forward_available", snap.PortForwardReason
	}
	if snap.PortForwardReasonCode != "" {
		return false, snap.PortForwardReasonCode, snap.PortForwardReason
	}
	switch snap.NATType {
	case "public":
		if snap.HasPublicIPv4 {
			return true, "port_forward_available", "Router WAN holds a direct public IPv4 address without double NAT"
		}
		return false, ReasonNATUnknown, "Cannot confirm direct public IPv4 on router WAN"
	case "double_nat":
		return false, ReasonDoubleNAT, "Double NAT detected: router WAN has a private address behind the upstream ONT"
	case "cgnat":
		return false, ReasonCGNAT, "Carrier-grade NAT (100.64.0.0/10) blocks inbound IPv4 port forwarding"
	default:
		return false, ReasonNATUnknown, "Cannot confirm direct public IPv4 on router WAN"
	}
}

// checkGateG 执行 M6b D7 核心安全闸全项实时校验（D6 开关 + (a) 画像可用且<=24h + (d) 默认网关 IGD + (b) 实时公网 WAN IPv4 + (c) 与画像公网出口一致）。
// 在 Plan、Apply、续租、自动重建 4 个入口均强制调用，任一项失败直接返回带 reason code 的 *PortMappingError，绝不发出任何写动作。
func (s *Service) checkGateG(ctx context.Context) (*gateGResult, error) {
	st := s.GetPortMappingSettings()
	if !st.Enabled {
		return nil, &PortMappingError{
			ReasonCode: ReasonPortMappingDisabled,
			Message:    "UPnP port mapping is disabled in Settings -> Devices",
			Cause:      ErrPortMappingDisabled,
		}
	}

	// (a) netdiag 画像存在、<=24h 且 port_forward 路径为 available，并具一致的公网回显 IPv4。
	var snap *NetdiagTopologySnapshot
	if np := s.getNetdiagProvider(); np != nil {
		if fetched, err := np.LatestTopologySnapshot(ctx); err == nil {
			snap = fetched
		}
	}
	if snap == nil || !snap.Available {
		return nil, &PortMappingError{
			ReasonCode: ReasonProfileMissing,
			Message:    "network diagnostics profile is missing; run diagnostics first",
		}
	}
	if snap.GeneratedAt.IsZero() || s.now().UTC().Sub(snap.GeneratedAt) > ProfileMaxAgeForPortForward {
		return nil, &PortMappingError{
			ReasonCode: ReasonProfileStale,
			Message:    "network diagnostics profile is older than 24 hours; run diagnostics again",
		}
	}
	pfAvail, pfCode, pfReason := deriveProfilePortForward(snap)
	if !pfAvail {
		msg := pfReason
		if msg == "" {
			msg = fmt.Sprintf("port_forward is unavailable (%s)", pfCode)
		}
		return nil, &PortMappingError{
			ReasonCode: pfCode,
			Message:    msg,
		}
	}
	profilePublicIP, ok := parsePublicWANIPv4(snap.PublicIPv4)
	if !ok || !snap.PublicIPv4Consistent {
		return nil, &PortMappingError{
			ReasonCode: ReasonNATUnknown,
			Message:    "network diagnostics profile lacks a consistent public IPv4 echo address",
		}
	}

	// (d) 默认网关 IGD 定位与校验（复用 internal/upnp 校验）。
	pm := s.portMapperClient()
	if pm == nil {
		return nil, &PortMappingError{
			ReasonCode: ReasonIGDNotFound,
			Message:    "UPnP IGD client is not configured",
			Cause:      upnpigd.ErrIGDNotFound,
		}
	}
	ep, err := pm.LocateGateway(ctx)
	if err != nil {
		return nil, wrapUPnPError(err)
	}

	// (b) 实时查询 GetExternalIPAddress，必须为可路由公网 IPv4（拒绝私网、CGNAT、保留地址、0.0.0.0）。
	wanIP, err := pm.GetExternalIPv4OnEndpoint(ctx, ep)
	if err != nil {
		return nil, wrapUPnPError(err)
	}
	if !isPublicRoutableWANIPv4(wanIP) {
		return nil, &PortMappingError{
			ReasonCode: ReasonWANNotPublic,
			Message:    fmt.Sprintf("router WAN IPv4 %s is not a public routable address", wanIP),
		}
	}

	// (c) 实时 WAN IPv4 必须等于画像中多数回显得到的公网出口 IPv4。
	if wanIP.Unmap() != profilePublicIP {
		return nil, &PortMappingError{
			ReasonCode: ReasonWANMismatch,
			Message:    "router live WAN IPv4 does not match public egress IPv4 from diagnostics profile",
		}
	}

	return &gateGResult{
		ep:           ep,
		wanIPv4:      wanIP.Unmap(),
		profileSnap:  snap,
		leaseSeconds: st.LeaseSeconds,
	}, nil
}

// GetOwnedPortMapping 只读查询本地 DB 中指定所有者的端口映射视图（零 SOAP 请求）。
func (s *Service) GetOwnedPortMapping(_ context.Context, owner string) (*PortMappingDTO, error) {
	recs, err := s.findPortMappingRecordsByOwner(strings.TrimSpace(owner))
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	dto := s.recordToPortMappingDTO(recs[0], s.now().UTC())
	return &dto, nil
}

// ListManagedPortMappings 只读列出全部受管端口映射记录（GET /api/device/port-mappings，零 SOAP 请求）。
func (s *Service) ListManagedPortMappings(_ context.Context) ([]PortMappingDTO, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionPortMappings)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("external_port ASC", "id ASC").All(&recs); err != nil {
		return nil, err
	}
	now := s.now().UTC()
	items := make([]PortMappingDTO, 0, len(recs))
	for _, r := range recs {
		items = append(items, s.recordToPortMappingDTO(r, now))
	}
	return items, nil
}

// CachedRouterOrphanPortMappings 返回最近一次孤儿扫描缓存的路由器端孤儿映射及扫描时间（零 SOAP 请求）。
func (s *Service) CachedRouterOrphanPortMappings() ([]PortMappingOrphanEntry, string) {
	s.pmStateMu.Lock()
	defer s.pmStateMu.Unlock()
	out := make([]PortMappingOrphanEntry, len(s.pmCachedOrphans))
	copy(out, s.pmCachedOrphans)
	ts := ""
	if !s.pmLastOrphanScanAt.IsZero() {
		ts = s.pmLastOrphanScanAt.UTC().Format(time.RFC3339)
	}
	return out, ts
}

// ListOrphanPortMappings 汇总本地 DB 孤立记录与最近扫描发现的路由器端 ohmynet:* 孤儿映射（供 Exposure 孤儿页使用，零 SOAP 请求）。
func (s *Service) ListOrphanPortMappings(ctx context.Context, existingExposureIDs map[string]bool) ([]PortMappingOrphanEntry, error) {
	managed, err := s.ListManagedPortMappings(ctx)
	if err != nil {
		return nil, err
	}
	seenKey := make(map[string]struct{}, len(managed))
	orphans := make([]PortMappingOrphanEntry, 0)

	for _, m := range managed {
		if !strings.HasPrefix(m.Owner, "exposure:") {
			continue
		}
		expID := strings.TrimPrefix(m.Owner, "exposure:")
		if existingExposureIDs[expID] {
			continue
		}
		key := fmt.Sprintf("%s:%d:%s", m.IGDLocationHost, m.ExternalPort, strings.ToUpper(m.Protocol))
		seenKey[key] = struct{}{}
		orphans = append(orphans, PortMappingOrphanEntry{
			Owner:           m.Owner,
			IGDLocationHost: m.IGDLocationHost,
			ExternalPort:    m.ExternalPort,
			Protocol:        m.Protocol,
			InternalClient:  m.InternalClient,
			InternalPort:    m.InternalPort,
			LeaseSeconds:    m.LeaseSeconds,
			Description:     m.Description,
			Source:          "db",
			RecordID:        m.ID,
		})
	}

	routerOrphans, _ := s.CachedRouterOrphanPortMappings()
	for _, ro := range routerOrphans {
		if strings.HasPrefix(ro.Owner, "exposure:") {
			expID := strings.TrimPrefix(ro.Owner, "exposure:")
			if existingExposureIDs[expID] {
				continue
			}
		}
		key := fmt.Sprintf("%s:%d:%s", ro.IGDLocationHost, ro.ExternalPort, strings.ToUpper(ro.Protocol))
		if _, dup := seenKey[key]; dup {
			continue
		}
		seenKey[key] = struct{}{}
		orphans = append(orphans, ro)
	}
	return orphans, nil
}

// ScanOrphanPortMappings 遍历路由器当前映射表（最多 128 条）找出 description 以 ohmynet: 开头但无本地受管记录的孤儿映射（D13/D14/§4）。
// 开关关闭时手动调用返回 ErrPortMappingDisabled（HTTP 409），自动调用静默返回且发 0 请求；手动调用 10 分钟内限频返回 ErrOrphanScanRateLimited（HTTP 429）。
func (s *Service) ScanOrphanPortMappings(ctx context.Context, actor, ip string, manual bool) (*OrphanPortMappingScanResult, error) {
	if !s.IsPortMappingEnabled() {
		if manual {
			return nil, ErrPortMappingDisabled
		}
		return &OrphanPortMappingScanResult{Orphans: []PortMappingOrphanEntry{}}, nil
	}

	now := s.now().UTC()
	if manual {
		s.pmStateMu.Lock()
		if !s.pmLastManualScan.IsZero() && now.Sub(s.pmLastManualScan) < PortMappingManualOrphanScanCooldown {
			s.pmStateMu.Unlock()
			return nil, ErrOrphanScanRateLimited
		}
		s.pmLastManualScan = now
		s.pmStateMu.Unlock()
	} else {
		s.pmStateMu.Lock()
		s.pmLastAutoScan = now
		s.pmStateMu.Unlock()
	}

	pm := s.portMapperClient()
	if pm == nil {
		return nil, &PortMappingError{
			ReasonCode: ReasonIGDNotFound,
			Message:    "UPnP IGD client is not configured",
			Cause:      upnpigd.ErrIGDNotFound,
		}
	}
	ep, err := pm.LocateGateway(ctx)
	if err != nil {
		return nil, wrapUPnPError(err)
	}
	entries, err := pm.ListMappingsOnEndpoint(ctx, ep, upnpigd.MaxGenericScanEntries)
	if err != nil {
		return nil, wrapUPnPError(err)
	}

	managed, err := s.ListManagedPortMappings(ctx)
	if err != nil {
		return nil, err
	}
	managedSet := make(map[string]bool, len(managed))
	for _, m := range managed {
		if m.Status == PortMappingStatusRemoved {
			continue
		}
		k := fmt.Sprintf("%s:%d:%s", m.IGDLocationHost, m.ExternalPort, strings.ToUpper(m.Protocol))
		managedSet[k] = true
		if m.Description != "" {
			managedSet["desc:"+m.Description] = true
		}
	}

	orphans := make([]PortMappingOrphanEntry, 0)
	for _, e := range entries {
		if !strings.HasPrefix(e.Description, "ohmynet:") {
			continue
		}
		k := fmt.Sprintf("%s:%d:%s", ep.LocationHost, e.ExternalPort, strings.ToUpper(e.Protocol))
		if managedSet[k] && managedSet["desc:"+e.Description] {
			continue
		}
		orphans = append(orphans, PortMappingOrphanEntry{
			Owner:           ownerFromDescription(e.Description),
			IGDLocationHost: ep.LocationHost,
			ExternalPort:    e.ExternalPort,
			Protocol:        strings.ToUpper(e.Protocol),
			InternalClient:  e.InternalClient,
			InternalPort:    e.InternalPort,
			LeaseSeconds:    e.LeaseDuration,
			Description:     e.Description,
			Source:          "router",
		})
	}

	s.pmStateMu.Lock()
	s.pmCachedOrphans = append([]PortMappingOrphanEntry(nil), orphans...)
	s.pmLastOrphanScanAt = now
	s.pmStateMu.Unlock()

	if (manual || len(orphans) > 0) && s.audit != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "device.port_mapping.scan_orphans",
			Target: ep.LocationHost,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"manual":        manual,
				"scanned_count": len(entries),
				"orphan_count":  len(orphans),
			},
			IP: ip,
		})
	}

	s.logger.Info("upnp port mapping orphan scan completed",
		"manual", manual,
		"scanned_count", len(entries),
		"orphan_count", len(orphans),
	)

	return &OrphanPortMappingScanResult{
		ScannedCount: len(entries),
		Orphans:      orphans,
		ScannedAt:    now.Format(time.RFC3339),
	}, nil
}

func (s *Service) validatePortMappingPorts(externalPort, internalPort int) error {
	if externalPort < upnpigd.MinExternalPort || externalPort > upnpigd.MaxExternalPort {
		return fmt.Errorf("%w: external port %d must be between %d and %d", ErrInvalidInput, externalPort, upnpigd.MinExternalPort, upnpigd.MaxExternalPort)
	}
	if internalPort < 1 || internalPort > upnpigd.MaxExternalPort {
		return fmt.Errorf("%w: internal port %d must be between 1 and %d", ErrInvalidInput, internalPort, upnpigd.MaxExternalPort)
	}
	if ap := s.adminHTTPPort(); ap > 0 && externalPort == ap {
		return fmt.Errorf("%w: external port %d conflicts with ohmynet admin UI port", ErrInvalidInput, externalPort)
	}
	return nil
}

func isPublicRoutableWANIPv4(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	if !netx.IsPublicGlobalIP(ip) {
		return false
	}
	b := ip.As4()
	// 额外拦截 0.0.0.0/8、192.0.0.0/24（IETF 协议保留）、240.0.0.0/4（Class E 保留与 255.255.255.255 广播）。
	if b[0] == 0 || b[0] >= 240 {
		return false
	}
	if b[0] == 192 && b[1] == 0 && b[2] == 0 {
		return false
	}
	return true
}

func parsePublicWANIPv4(raw string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if !isPublicRoutableWANIPv4(ip) {
		return netip.Addr{}, false
	}
	return ip, true
}

func isMatchingOwnedEntry(entry *adapter.PortMappingEntry, wantDesc, wantClient string, wantIntPort int) bool {
	if entry == nil {
		return false
	}
	if strings.TrimSpace(entry.Description) != strings.TrimSpace(wantDesc) {
		return false
	}
	if wantClient != "" && strings.TrimSpace(entry.InternalClient) != strings.TrimSpace(wantClient) {
		return false
	}
	if wantIntPort > 0 && entry.InternalPort != wantIntPort {
		return false
	}
	if entry.Protocol != "" && !strings.EqualFold(entry.Protocol, upnpigd.ProtocolTCP) {
		return false
	}
	return true
}

func wrapUPnPError(err error) error {
	if err == nil {
		return nil
	}
	var pme *PortMappingError
	if errors.As(err, &pme) {
		return pme
	}
	var fault *upnpigd.SOAPFaultError
	if errors.As(err, &fault) {
		code := fault.ReasonCode
		if code == "" {
			switch {
			case errors.Is(err, upnpigd.ErrPortMappingConflict):
				code = ReasonPortMappingConflict
			case errors.Is(err, upnpigd.ErrSamePortRequired):
				code = ReasonSamePortRequired
			case errors.Is(err, upnpigd.ErrRouterDenied):
				code = ReasonRouterDenied
			}
		}
		if code != "" {
			return &PortMappingError{
				ReasonCode: code,
				Message:    redact.SanitizeDisplayString(redact.TextWithKey(nil, fault.Error()), 256),
				Cause:      err,
			}
		}
	}
	switch {
	case errors.Is(err, upnpigd.ErrPortMappingDisabled):
		return &PortMappingError{ReasonCode: ReasonPortMappingDisabled, Message: "UPnP port mapping is disabled", Cause: err}
	case errors.Is(err, upnpigd.ErrIGDNotGateway):
		return &PortMappingError{ReasonCode: ReasonIGDNotGateway, Message: "UPnP IGD responder is not the default gateway", Cause: err}
	case errors.Is(err, upnpigd.ErrIGDNotFound):
		return &PortMappingError{ReasonCode: ReasonIGDNotFound, Message: "UPnP IGD was not found on the default gateway", Cause: err}
	case errors.Is(err, upnpigd.ErrPortMappingConflict):
		return &PortMappingError{ReasonCode: ReasonPortMappingConflict, Message: "external port is already mapped on the router", Cause: err}
	case errors.Is(err, upnpigd.ErrSamePortRequired):
		return &PortMappingError{ReasonCode: ReasonSamePortRequired, Message: "router requires external port to equal internal port", Cause: err}
	case errors.Is(err, upnpigd.ErrRouterDenied):
		return &PortMappingError{ReasonCode: ReasonRouterDenied, Message: "router denied or disabled UPnP port mapping control", Cause: err}
	default:
		return err
	}
}

func extractPortMappingReasonCode(err error) string {
	var pme *PortMappingError
	if errors.As(err, &pme) {
		return pme.ReasonCode
	}
	return ""
}

func (s *Service) auditAndNotifyPortMapping(ctx context.Context, owner, kind, severity, title, message string, detail map[string]any) {
	now := s.now().UTC()
	dedupKey := owner + "|" + kind
	s.pmStateMu.Lock()
	last := s.pmLastNotify[dedupKey]
	if !last.IsZero() && now.Sub(last) < PortMappingNotifyDedupWindow {
		s.pmStateMu.Unlock()
		return
	}
	s.pmLastNotify[dedupKey] = now
	s.pmStateMu.Unlock()

	if s.audit != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  audit.SystemActor(ModuleNamePortMapping),
			Action: "device.port_mapping." + kind,
			Target: owner,
			Result: audit.ResultOK,
			Detail: detail,
		})
	}
	if s.notifier != nil {
		_ = s.notifier.Notify(ctx, notify.Event{
			Module:     ModuleNamePortMapping,
			Event:      "port_mapping_" + kind,
			Severity:   severity,
			TargetID:   owner,
			Title:      title,
			Message:    message,
			Detail:     detail,
			OccurredAt: now,
		})
	}
}

func (s *Service) findPortMappingByTuple(igdHost string, extPort int, proto string) (*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionPortMappings)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	err = s.app.RecordQuery(col).Where(dbx.HashExp{
		"igd_location_host": igdHost,
		"external_port":     extPort,
		"protocol":          strings.ToUpper(proto),
	}).Limit(1).All(&recs)
	if err != nil || len(recs) == 0 {
		return nil, err
	}
	return recs[0], nil
}

func (s *Service) findPortMappingRecordsByOwner(owner string) ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionPortMappings)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	err = s.app.RecordQuery(col).Where(dbx.HashExp{"owner": owner}).OrderBy("external_port ASC", "id ASC").All(&recs)
	return recs, err
}

func (s *Service) listActiveOrDegradedPortMappingRecords() ([]*core.Record, error) {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionPortMappings)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	err = s.app.RecordQuery(col).
		Where(dbx.In("status", PortMappingStatusActive, PortMappingStatusDegraded)).
		OrderBy("external_port ASC", "id ASC").
		All(&recs)
	return recs, err
}

func (s *Service) upsertPortMappingRecord(owner string, ep *upnpigd.GatewayEndpoint, entry *adapter.PortMappingEntry, leaseSec int, status string, now time.Time, lastErr string) error {
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionPortMappings)
	if err != nil {
		return err
	}
	rec, err := s.findPortMappingByTuple(ep.LocationHost, entry.ExternalPort, upnpigd.ProtocolTCP)
	if err != nil {
		return err
	}
	if rec == nil {
		rec = core.NewRecord(col)
	}
	rec.Set("owner", owner)
	rec.Set("igd_location_host", ep.LocationHost)
	rec.Set("service_type", ep.ServiceType)
	rec.Set("external_port", entry.ExternalPort)
	rec.Set("protocol", upnpigd.ProtocolTCP)
	rec.Set("internal_client", entry.InternalClient)
	rec.Set("internal_port", entry.InternalPort)
	rec.Set("lease_seconds", leaseSec)
	rec.Set("description", entry.Description)
	rec.Set("status", status)
	rec.Set("last_renewed_at", now.UTC().Format(time.RFC3339))
	if leaseSec > 0 {
		rec.Set("expires_at", now.UTC().Add(time.Duration(leaseSec)*time.Second).Format(time.RFC3339))
	} else {
		rec.Set("expires_at", "")
	}
	rec.Set("last_error", redact.SanitizeDisplayString(redact.TextWithKey(nil, lastErr), 512))
	return s.app.Save(rec)
}

func (s *Service) removePortMappingDBAndCache(owner, oldHost, curHost string, extPort int) {
	for _, host := range []string{oldHost, curHost} {
		if strings.TrimSpace(host) == "" {
			continue
		}
		if rec, err := s.findPortMappingByTuple(host, extPort, upnpigd.ProtocolTCP); err == nil && rec != nil {
			if owner == "" || rec.GetString("owner") == owner {
				_ = s.app.Delete(rec)
			}
		}
	}
	s.pmStateMu.Lock()
	if len(s.pmCachedOrphans) > 0 {
		filtered := s.pmCachedOrphans[:0]
		for _, o := range s.pmCachedOrphans {
			if o.ExternalPort == extPort && (o.IGDLocationHost == oldHost || o.IGDLocationHost == curHost || curHost == "") {
				continue
			}
			filtered = append(filtered, o)
		}
		s.pmCachedOrphans = filtered
	}
	if owner != "" {
		delete(s.pmLastObserve, owner)
	}
	s.pmStateMu.Unlock()
}

func (s *Service) recordToPortMappingDTO(rec *core.Record, now time.Time) PortMappingDTO {
	lease := rec.GetInt("lease_seconds")
	expStr := rec.GetString("expires_at")
	var remaining int64
	if lease > 0 && expStr != "" {
		if expTime := parseRecordTime(expStr); !expTime.IsZero() {
			rem := int64(expTime.Sub(now).Seconds())
			if rem > 0 {
				remaining = rem
			}
		}
	}
	return PortMappingDTO{
		ID:              rec.Id,
		Owner:           rec.GetString("owner"),
		IGDLocationHost: rec.GetString("igd_location_host"),
		ServiceType:     rec.GetString("service_type"),
		ExternalPort:    rec.GetInt("external_port"),
		Protocol:        rec.GetString("protocol"),
		InternalClient:  rec.GetString("internal_client"),
		InternalPort:    rec.GetInt("internal_port"),
		LeaseSeconds:    lease,
		PermanentLease:  lease == 0,
		Description:     rec.GetString("description"),
		Status:          rec.GetString("status"),
		LastRenewedAt:   normalizeRFC3339(rec.GetString("last_renewed_at")),
		ExpiresAt:       normalizeRFC3339(expStr),
		RemainingSec:    remaining,
		LastError:       rec.GetString("last_error"),
		Created:         rec.GetString("created"),
		Updated:         rec.GetString("updated"),
	}
}

func parseRecordTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.000Z",
		"2006-01-02 15:04:05Z",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func normalizeRFC3339(raw string) string {
	t := parseRecordTime(raw)
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}
