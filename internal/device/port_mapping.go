package device

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/device/adapter/upnpigd"
)

const (
	// ModuleNamePortMapping 为 device 模块在 Reconciler 中注册的端口映射模块名。
	ModuleNamePortMapping = "port_mapping"

	// PortMappingStatusActive / Degraded / Error / Removed 为 port_mappings.status 枚举。
	PortMappingStatusActive   = "active"
	PortMappingStatusDegraded = "degraded"
	PortMappingStatusError    = "error"
	PortMappingStatusRemoved  = "removed"

	// ProfileMaxAgeForPortForward 为门槛 G(a) 允许的环境画像最大有效期（24 小时）。
	ProfileMaxAgeForPortForward = 24 * time.Hour

	// PortMappingObserveMinInterval 为健康检查读取映射状态的最小间隔（每 5 分钟最多 1 次）。
	PortMappingObserveMinInterval = 5 * time.Minute
	// PortMappingManualOrphanScanCooldown 为手动孤儿扫描冷却期（每 10 分钟最多 1 次）。
	PortMappingManualOrphanScanCooldown = 10 * time.Minute
	// PortMappingAutoOrphanScanInterval 为自动孤儿扫描周期（开关打开时每 6 小时 1 次）。
	PortMappingAutoOrphanScanInterval = 6 * time.Hour
	// PortMappingNotifyDedupWindow 为同一映射同一通知类型的去重窗口（30 分钟）。
	PortMappingNotifyDedupWindow = 30 * time.Minute
	// portMappingRenewalPollInterval 为后台续租巡检唤醒间隔。
	portMappingRenewalPollInterval = 1 * time.Minute

	// UPnP 端口映射稳定前置检查与错误原因码（供前端 i18n 直接映射）。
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

// PortForwardAvailability 描述 port_forward 策略基于只读画像与开关状态的可用性视图（零 SOAP 请求）。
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

// PortMappingOrphanEntry 描述在路由器上发现或本地孤立的 ohmynet:* 端口映射条目。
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

// SetAdminPortFunc 动态注入管理界面端口查询函数（用于禁止外部端口与管理界面冲突）。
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

// PortMappingDescriptionForOwner 根据所有者标识（exposure:<id>）生成标准映射描述（ohmynet:<id>）。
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

// EvaluatePortForwardAvailability 严格只读检查画像与开关状态，返回 port_forward 策略可用性与逐项检查（绝不发 SOAP）。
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

	profileItem, natType, profileAgeSec := evaluatePortForwardProfileCheck(snap, now)
	out.NATType = natType
	out.ProfileAgeSeconds = profileAgeSec
	natItem := evaluatePortForwardNATCheck(snap)
	pubItem := evaluatePortForwardPublicIPv4Check(snap)
	igdItem := evaluatePortForwardIGDCheck(snap)
	switchItem := PortForwardCheckItem{
		Key: "switch",
		OK:  st.Enabled,
	}
	if !st.Enabled {
		switchItem.ReasonCode = ReasonPortMappingDisabled
		switchItem.Detail = "UPnP port mapping switch is disabled in Settings -> Devices"
	}
	out.Checks = append(out.Checks, profileItem, natItem, pubItem, igdItem, switchItem)

	// 主原因优先级：画像缺失/过期 → NAT 环境（双重 NAT / CGNAT / 未知）→ WAN 公网/一致 → 默认网关 IGD → 全局开关关闭。
	// 确保在双重 NAT 参考环境中即使开关关闭，表单也直接展示双重 NAT 原因与改桥接建议。
	switch {
	case !profileItem.OK:
		out.ReasonCode = profileItem.ReasonCode
		out.Reason = profileItem.Detail
	case !natItem.OK:
		out.ReasonCode = natItem.ReasonCode
		out.Reason = natItem.Detail
	case !pubItem.OK:
		out.ReasonCode = pubItem.ReasonCode
		out.Reason = pubItem.Detail
	case !igdItem.OK:
		out.ReasonCode = igdItem.ReasonCode
		out.Reason = igdItem.Detail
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

func evaluatePortForwardProfileCheck(snap *NetdiagTopologySnapshot, now time.Time) (PortForwardCheckItem, string, int64) {
	item := PortForwardCheckItem{Key: "profile"}
	if snap == nil || !snap.Available {
		item.ReasonCode = ReasonProfileMissing
		item.Detail = "no network diagnostics profile available; run network diagnostics first"
		return item, "", 0
	}
	natType := snap.NATType
	if snap.GeneratedAt.IsZero() {
		item.ReasonCode = ReasonProfileStale
		item.Detail = "network diagnostics profile timestamp is missing or stale (>24h)"
		return item, natType, 0
	}
	age := now.Sub(snap.GeneratedAt)
	if age < 0 {
		age = 0
	}
	ageSec := int64(age.Seconds())
	if age > ProfileMaxAgeForPortForward {
		item.ReasonCode = ReasonProfileStale
		item.Detail = "network diagnostics profile is older than 24 hours; run diagnostics again"
		return item, natType, ageSec
	}
	item.OK = true
	return item, natType, ageSec
}

func evaluatePortForwardNATCheck(snap *NetdiagTopologySnapshot) PortForwardCheckItem {
	item := PortForwardCheckItem{Key: "nat"}
	if snap == nil || !snap.Available {
		item.ReasonCode = ReasonProfileMissing
		item.Detail = "network diagnostics profile is required to determine NAT type"
		return item
	}
	pfAvail, pfCode, pfReason := deriveProfilePortForward(snap)
	if pfAvail {
		item.OK = true
		return item
	}
	item.ReasonCode = pfCode
	item.Detail = pfReason
	return item
}

func evaluatePortForwardPublicIPv4Check(snap *NetdiagTopologySnapshot) PortForwardCheckItem {
	item := PortForwardCheckItem{Key: "public_ipv4"}
	if snap == nil || !snap.Available {
		item.ReasonCode = ReasonProfileMissing
		return item
	}
	pubIP, pubValid := parsePublicWANIPv4(snap.PublicIPv4)
	wanIP, wanValid := parsePublicWANIPv4(snap.RouterWANIPv4)
	switch {
	case !pubValid || !snap.PublicIPv4Consistent:
		item.ReasonCode = ReasonNATUnknown
		item.Detail = "public IPv4 echo majority is unavailable or inconsistent"
	case snap.RouterWANIPv4 != "" && !wanValid:
		item.ReasonCode = ReasonWANNotPublic
		item.Detail = "router WAN IPv4 is not a public routable address"
	case wanValid && pubIP != wanIP:
		item.ReasonCode = ReasonWANMismatch
		item.Detail = "router WAN IPv4 does not match public egress IPv4"
	default:
		item.OK = true
	}
	return item
}

func evaluatePortForwardIGDCheck(snap *NetdiagTopologySnapshot) PortForwardCheckItem {
	item := PortForwardCheckItem{Key: "gateway_igd"}
	if snap == nil || !snap.Available {
		item.ReasonCode = ReasonProfileMissing
		return item
	}
	switch {
	case !snap.RouterFound:
		item.ReasonCode = ReasonIGDNotFound
		item.Detail = "no UPnP IGD device discovered in latest diagnostics"
	case !snap.RouterIsGW:
		item.ReasonCode = ReasonIGDNotGateway
		item.Detail = "discovered UPnP IGD is not the default gateway"
	default:
		item.OK = true
	}
	return item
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

// checkGateG 执行端口映射安全闸全项实时校验（全局开关 + (a) 画像可用且<=24h + (d) 默认网关 IGD + (b) 实时公网 WAN IPv4 + (c) 与画像公网出口一致）。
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
