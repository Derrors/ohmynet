package device

import (
	"context"
	"encoding/json"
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

// PortMappingDTO 为 port_mappings 集合的只读视图。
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

// PortMappingModule 返回实现 reconcile.Module 的 port_mapping 模块实例（M6b D12）。
func (s *Service) PortMappingModule() reconcile.Module {
	return &portMappingReconcileModule{svc: s}
}

type portMappingReconcileModule struct {
	svc *Service
}

func (m *portMappingReconcileModule) Name() string { return ModuleNamePortMapping }

func (m *portMappingReconcileModule) Observe(ctx context.Context) (any, error) {
	return m.svc.ListManagedPortMappings(ctx)
}

func (m *portMappingReconcileModule) Plan(_ context.Context, _ any) (*reconcile.Plan, error) {
	return nil, fmt.Errorf("%w: port_mapping module only executes changes as part of an aggregated plan", ErrInvalidInput)
}

func (m *portMappingReconcileModule) ApplyChange(ctx context.Context, c reconcile.Change) error {
	return m.svc.applyPortMappingChange(ctx, c)
}

func (m *portMappingReconcileModule) RevertChange(ctx context.Context, c reconcile.Change) error {
	return m.svc.revertPortMappingChange(ctx, c)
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

	// (d) 默认网关 IGD 定位与校验（复用 netdiag 校验）。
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

// PlanPortMapping 为指定所有者规划 UPnP 端口映射变更（M6b D6/D7/D8）：
// 校验 D6 全局开关、D3 端口范围与管理界面冲突、D7 门槛 G（a–d）及 D8 冲突检查。
func (s *Service) PlanPortMapping(ctx context.Context, owner string, externalPort, internalPort int) (*PortMappingPlanResult, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	if err := s.validatePortMappingPorts(externalPort, internalPort); err != nil {
		return nil, err
	}

	// 入口 1（Plan）：完整校验 D6 开关与门槛 G（a–d）。
	gate, err := s.checkGateG(ctx)
	if err != nil {
		return nil, err
	}

	desc := PortMappingDescriptionForOwner(cleanOwner)
	internalClient := gate.ep.EgressIPv4.Unmap().String()

	// D8：写前先查询 ("", externalPort, "TCP")，确认未被他人占用。
	pm := s.portMapperClient()
	existingRouter, err := pm.GetMappingOnEndpoint(ctx, gate.ep, externalPort)
	if err != nil && !errors.Is(err, upnpigd.ErrMappingNotFound) {
		return nil, wrapUPnPError(err)
	}
	routerOwnedSame := false
	if existingRouter != nil {
		if isMatchingOwnedEntry(existingRouter, desc, internalClient, internalPort) {
			routerOwnedSame = true
		} else {
			return nil, &PortMappingError{
				ReasonCode: ReasonPortMappingConflict,
				Message:    fmt.Sprintf("external port %d/TCP is already mapped on the router by another entry", externalPort),
				Params:     map[string]any{"external_port": externalPort},
				Cause:      upnpigd.ErrPortMappingConflict,
			}
		}
	}

	// 检查本地 DB 是否已被其他 owner 占用同一外部端口，以及当前 owner 是否已有旧映射。
	if dupRec, dErr := s.findPortMappingByTuple(gate.ep.LocationHost, externalPort, upnpigd.ProtocolTCP); dErr == nil && dupRec != nil {
		if strings.TrimSpace(dupRec.GetString("owner")) != cleanOwner {
			return nil, &PortMappingError{
				ReasonCode: ReasonPortMappingConflict,
				Message:    fmt.Sprintf("external port %d/TCP is already managed by %s", externalPort, dupRec.GetString("owner")),
				Params:     map[string]any{"external_port": externalPort},
				Cause:      upnpigd.ErrPortMappingConflict,
			}
		}
	}

	desired := PortMappingChangeState{
		Owner:           cleanOwner,
		IGDLocationHost: gate.ep.LocationHost,
		ServiceType:     gate.ep.ServiceType,
		ExternalPort:    externalPort,
		Protocol:        upnpigd.ProtocolTCP,
		InternalClient:  internalClient,
		InternalPort:    internalPort,
		LeaseSeconds:    gate.leaseSeconds,
		Description:     desc,
	}

	existingRecs, err := s.findPortMappingRecordsByOwner(cleanOwner)
	if err != nil {
		return nil, err
	}

	changes := make([]reconcile.Change, 0, 2)
	var sameTupleBefore *PortMappingChangeState
	for _, r := range existingRecs {
		st := recordToChangeState(r)
		if st.IGDLocationHost == desired.IGDLocationHost && st.ExternalPort == desired.ExternalPort && st.Protocol == desired.Protocol {
			cp := st
			sameTupleBefore = &cp
			continue
		}
		// 旧映射端口或网关不同：先删除旧映射（按 D8 仅删自己的）。
		changes = append(changes, reconcile.Change{
			Module:     ModuleNamePortMapping,
			Target:     fmt.Sprintf("port_mapping:%s:%d/TCP", st.IGDLocationHost, st.ExternalPort),
			Op:         reconcile.OpDelete,
			Before:     st,
			Reversible: true,
		})
	}

	switch {
	case sameTupleBefore != nil:
		op := reconcile.OpUpdate
		if routerOwnedSame &&
			sameTupleBefore.InternalClient == desired.InternalClient &&
			sameTupleBefore.InternalPort == desired.InternalPort &&
			sameTupleBefore.Description == desired.Description {
			// 路由器和 DB 均已存在一致映射：作为 OpUpdate 续租/确认状态
			op = reconcile.OpUpdate
		}
		changes = append(changes, reconcile.Change{
			Module:     ModuleNamePortMapping,
			Target:     fmt.Sprintf("port_mapping:%s:%d/TCP", desired.IGDLocationHost, desired.ExternalPort),
			Op:         op,
			Before:     *sameTupleBefore,
			After:      desired,
			Reversible: true,
		})
	default:
		changes = append(changes, reconcile.Change{
			Module:     ModuleNamePortMapping,
			Target:     fmt.Sprintf("port_mapping:%s:%d/TCP", desired.IGDLocationHost, desired.ExternalPort),
			Op:         reconcile.OpCreate,
			After:      desired,
			Reversible: true,
		})
	}

	return &PortMappingPlanResult{
		Changes:         changes,
		IGDLocationHost: gate.ep.LocationHost,
		ServiceType:     gate.ep.ServiceType,
		ExternalPort:    externalPort,
		InternalClient:  internalClient,
		InternalPort:    internalPort,
		LeaseSeconds:    gate.leaseSeconds,
		WANIPv4:         gate.wanIPv4.String(),
		Description:     desc,
	}, nil
}

// PlanDeleteOwnedPortMappings 为指定所有者生成拆除端口映射的 Reconciler 变更列表。
func (s *Service) PlanDeleteOwnedPortMappings(_ context.Context, owner string) ([]reconcile.Change, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, fmt.Errorf("%w: owner is required", ErrInvalidInput)
	}
	recs, err := s.findPortMappingRecordsByOwner(cleanOwner)
	if err != nil {
		return nil, err
	}
	changes := make([]reconcile.Change, 0, len(recs))
	for _, r := range recs {
		st := recordToChangeState(r)
		changes = append(changes, reconcile.Change{
			Module:     ModuleNamePortMapping,
			Target:     fmt.Sprintf("port_mapping:%s:%d/TCP", st.IGDLocationHost, st.ExternalPort),
			Op:         reconcile.OpDelete,
			Before:     st,
			Reversible: true,
		})
	}
	return changes, nil
}

// PlanDeleteOrphanPortMapping 为孤儿清理流程构造单条端口映射删除变更（D14）。
func (s *Service) PlanDeleteOrphanPortMapping(orphan PortMappingOrphanEntry) reconcile.Change {
	st := PortMappingChangeState{
		Owner:           orphan.Owner,
		IGDLocationHost: orphan.IGDLocationHost,
		ExternalPort:    orphan.ExternalPort,
		Protocol:        upnpigd.ProtocolTCP,
		InternalClient:  orphan.InternalClient,
		InternalPort:    orphan.InternalPort,
		LeaseSeconds:    orphan.LeaseSeconds,
		Description:     orphan.Description,
	}
	return reconcile.Change{
		Module:     ModuleNamePortMapping,
		Target:     fmt.Sprintf("port_mapping:%s:%d/TCP", orphan.IGDLocationHost, orphan.ExternalPort),
		Op:         reconcile.OpDelete,
		Before:     st,
		Reversible: false,
	}
}

func (s *Service) applyPortMappingChange(ctx context.Context, c reconcile.Change) error {
	switch c.Op {
	case reconcile.OpNoop:
		return nil

	case reconcile.OpCreate, reconcile.OpUpdate:
		after, err := decodePortMappingChangeState(c.After)
		if err != nil {
			return err
		}
		if err := s.validatePortMappingPorts(after.ExternalPort, after.InternalPort); err != nil {
			return err
		}

		// 入口 2（Apply）：发出写动作前再次校验 D6 开关与门槛 G（a–d）（D7）。
		gate, err := s.checkGateG(ctx)
		if err != nil {
			return err
		}
		pm := s.portMapperClient()
		internalClient := gate.ep.EgressIPv4.Unmap().String()
		desc := after.Description
		if desc == "" {
			desc = PortMappingDescriptionForOwner(after.Owner)
		}

		// D8：写入前再次查询当前端口占用情况，绝不覆盖他人映射。
		existingRouter, err := pm.GetMappingOnEndpoint(ctx, gate.ep, after.ExternalPort)
		if err != nil && !errors.Is(err, upnpigd.ErrMappingNotFound) {
			return wrapUPnPError(err)
		}
		reusedSame := false
		if existingRouter != nil {
			if isMatchingOwnedEntry(existingRouter, desc, internalClient, after.InternalPort) {
				reusedSame = true
			} else if c.Op == reconcile.OpUpdate && existingRouter.Description == desc && existingRouter.InternalClient == internalClient && strings.EqualFold(existingRouter.Protocol, upnpigd.ProtocolTCP) {
				// 本人原有映射更新内部端口，允许覆盖自己
			} else {
				return &PortMappingError{
					ReasonCode: ReasonPortMappingConflict,
					Message:    fmt.Sprintf("external port %d/TCP is occupied by another mapping on the router", after.ExternalPort),
					Params:     map[string]any{"external_port": after.ExternalPort},
					Cause:      upnpigd.ErrPortMappingConflict,
				}
			}
		}

		lease := after.LeaseSeconds
		if lease <= 0 {
			lease = gate.leaseSeconds
		}
		entry, effectiveLease, permFallback, err := s.addMappingWith725Fallback(ctx, gate.ep, after.ExternalPort, after.InternalPort, lease, desc)
		if err != nil {
			return err
		}

		stepKey := portMappingStepKey(after.Owner, gate.ep.LocationHost, after.ExternalPort)
		s.recordPortMappingStepMutation(stepKey, portMappingStepMutation{
			applied:    true,
			reusedSame: reusedSame,
		})

		now := s.now().UTC()
		if err := s.upsertPortMappingRecord(after.Owner, gate.ep, entry, effectiveLease, PortMappingStatusActive, now, ""); err != nil {
			// 本地落库失败但路由器已写入：返回错误以触发 RevertChange 清理路由器映射
			return fmt.Errorf("save port_mapping record: %w", err)
		}

		if permFallback {
			reconcile.AddStepWarningCode(ctx, "port_mapping_permanent_lease", map[string]any{
				"external_port": after.ExternalPort,
			})
		}
		reconcile.SetStepDetail(ctx, "igd_location_host", gate.ep.LocationHost)
		reconcile.SetStepDetail(ctx, "external_port", after.ExternalPort)
		reconcile.SetStepDetail(ctx, "internal_client", entry.InternalClient)
		reconcile.SetStepDetail(ctx, "internal_port", entry.InternalPort)
		reconcile.SetStepDetail(ctx, "lease_seconds", effectiveLease)
		reconcile.SetStepDetail(ctx, "permanent_lease", effectiveLease == 0)

		if s.audit != nil {
			_ = s.audit.Record(ctx, audit.Event{
				Actor:  audit.SystemActor(ModuleNamePortMapping),
				Action: "device.port_mapping.apply",
				Target: fmt.Sprintf("%s:%d/TCP", gate.ep.LocationHost, after.ExternalPort),
				Result: audit.ResultOK,
				Detail: map[string]any{
					"owner":           after.Owner,
					"external_port":   after.ExternalPort,
					"internal_port":   after.InternalPort,
					"lease_seconds":   effectiveLease,
					"permanent_lease": effectiveLease == 0,
				},
			})
		}
		return nil

	case reconcile.OpDelete:
		before, err := decodePortMappingChangeState(c.Before)
		if err != nil {
			return err
		}
		return s.deleteOwnedMappingSafe(ctx, before, true)

	default:
		return fmt.Errorf("unsupported port_mapping change op %q", c.Op)
	}
}

func (s *Service) revertPortMappingChange(ctx context.Context, c reconcile.Change) error {
	switch c.Op {
	case reconcile.OpNoop:
		return nil

	case reconcile.OpCreate:
		after, err := decodePortMappingChangeState(c.After)
		if err != nil {
			return err
		}
		stepKey := portMappingStepKey(after.Owner, after.IGDLocationHost, after.ExternalPort)
		mut, ok := s.popPortMappingStepMutation(stepKey)
		if !ok || !mut.applied {
			return nil
		}
		if mut.reusedSame {
			// 本步只是续租了原先就存在的同 owner 映射，回滚时不删除原映射
			return nil
		}
		return s.deleteOwnedMappingSafe(ctx, after, false)

	case reconcile.OpUpdate:
		before, err := decodePortMappingChangeState(c.Before)
		if err != nil {
			return err
		}
		after, _ := decodePortMappingChangeState(c.After)
		checkKey := portMappingStepKey(before.Owner, before.IGDLocationHost, before.ExternalPort)
		if after != nil {
			checkKey = portMappingStepKey(after.Owner, after.IGDLocationHost, after.ExternalPort)
		}
		mut, ok := s.popPortMappingStepMutation(checkKey)
		if !ok || !mut.applied {
			return nil
		}
		gate, gErr := s.checkGateG(ctx)
		if gErr != nil {
			return gErr
		}
		entry, effectiveLease, _, addErr := s.addMappingWith725Fallback(ctx, gate.ep, before.ExternalPort, before.InternalPort, before.LeaseSeconds, before.Description)
		if addErr != nil {
			return addErr
		}
		return s.upsertPortMappingRecord(before.Owner, gate.ep, entry, effectiveLease, PortMappingStatusActive, s.now().UTC(), "")

	case reconcile.OpDelete:
		before, err := decodePortMappingChangeState(c.Before)
		if err != nil {
			return err
		}
		stepKey := portMappingStepKey(before.Owner, before.IGDLocationHost, before.ExternalPort)
		mut, ok := s.popPortMappingStepMutation(stepKey)
		if !ok || !mut.deletedRouter {
			return nil
		}
		gate, gErr := s.checkGateG(ctx)
		if gErr != nil {
			return gErr
		}
		entry, effectiveLease, _, addErr := s.addMappingWith725Fallback(ctx, gate.ep, before.ExternalPort, before.InternalPort, before.LeaseSeconds, before.Description)
		if addErr != nil {
			return addErr
		}
		return s.upsertPortMappingRecord(before.Owner, gate.ep, entry, effectiveLease, PortMappingStatusActive, s.now().UTC(), "")

	default:
		return fmt.Errorf("unsupported port_mapping revert op %q", c.Op)
	}
}

// deleteOwnedMappingSafe 严格遵循 M6b D8 执行删除：
// 删除前先查询路由器当前条目，仅当条目仍属于 ohmynet 本映射时执行删除；
// 714（已不存在）视为成功；条目已变成他人的，跳过删除、发出告警并清理本地记录。
func (s *Service) deleteOwnedMappingSafe(ctx context.Context, target *PortMappingChangeState, trackStep bool) error {
	if !s.IsPortMappingEnabled() {
		return &PortMappingError{
			ReasonCode: ReasonPortMappingDisabled,
			Message:    "UPnP port mapping is disabled",
			Cause:      ErrPortMappingDisabled,
		}
	}
	pm := s.portMapperClient()
	if pm == nil {
		return &PortMappingError{
			ReasonCode: ReasonIGDNotFound,
			Message:    "UPnP IGD client is not configured",
			Cause:      upnpigd.ErrIGDNotFound,
		}
	}
	ep, err := pm.LocateGateway(ctx)
	if err != nil {
		return wrapUPnPError(err)
	}

	desc := target.Description
	if desc == "" && target.Owner != "" {
		desc = PortMappingDescriptionForOwner(target.Owner)
	}
	wantClient := target.InternalClient
	if wantClient == "" {
		wantClient = ep.EgressIPv4.Unmap().String()
	}

	existing, err := pm.GetMappingOnEndpoint(ctx, ep, target.ExternalPort)
	switch {
	case errors.Is(err, upnpigd.ErrMappingNotFound):
		// D8 / §3 #3：714 视为删除成功
		s.removePortMappingDBAndCache(target.Owner, target.IGDLocationHost, ep.LocationHost, target.ExternalPort)
		return nil
	case err != nil:
		return wrapUPnPError(err)
	}

	// D8：校验条目是否仍为本映射（描述、内部地址、内部端口匹配）
	if !isMatchingOwnedEntry(existing, desc, wantClient, target.InternalPort) {
		reconcile.AddStepWarningCode(ctx, "port_mapping_delete_skipped_foreign", map[string]any{
			"external_port": target.ExternalPort,
		})
		if s.audit != nil {
			_ = s.audit.Record(ctx, audit.Event{
				Actor:  audit.SystemActor(ModuleNamePortMapping),
				Action: "device.port_mapping.delete_skipped_foreign",
				Target: fmt.Sprintf("%s:%d/TCP", ep.LocationHost, target.ExternalPort),
				Result: audit.ResultOK,
				Detail: map[string]any{
					"owner":         target.Owner,
					"external_port": target.ExternalPort,
					"expected_desc": desc,
					"actual_desc":   redact.SanitizeDisplayString(existing.Description, 64),
				},
			})
		}
		s.removePortMappingDBAndCache(target.Owner, target.IGDLocationHost, ep.LocationHost, target.ExternalPort)
		return nil
	}

	if err := pm.DeleteMappingOnEndpoint(ctx, ep, target.ExternalPort); err != nil {
		return wrapUPnPError(err)
	}
	if trackStep {
		stepKey := portMappingStepKey(target.Owner, target.IGDLocationHost, target.ExternalPort)
		s.recordPortMappingStepMutation(stepKey, portMappingStepMutation{
			applied:       true,
			deletedRouter: true,
		})
	}
	s.removePortMappingDBAndCache(target.Owner, target.IGDLocationHost, ep.LocationHost, target.ExternalPort)
	if s.audit != nil {
		_ = s.audit.Record(ctx, audit.Event{
			Actor:  audit.SystemActor(ModuleNamePortMapping),
			Action: "device.port_mapping.delete",
			Target: fmt.Sprintf("%s:%d/TCP", ep.LocationHost, target.ExternalPort),
			Result: audit.ResultOK,
			Detail: map[string]any{
				"owner":         target.Owner,
				"external_port": target.ExternalPort,
			},
		})
	}
	return nil
}

// addMappingWith725Fallback 执行写入并在路由器返回 SOAP 725（仅支持永久租期）时按 D4 回退为 lease=0。
func (s *Service) addMappingWith725Fallback(ctx context.Context, ep *upnpigd.GatewayEndpoint, extPort, intPort, lease int, desc string) (*adapter.PortMappingEntry, int, bool, error) {
	pm := s.portMapperClient()
	entry, err := pm.AddMappingOnEndpoint(ctx, ep, adapter.PortMappingAddRequest{
		ExternalPort:  extPort,
		InternalPort:  intPort,
		LeaseDuration: lease,
		Description:   desc,
	})
	if err == nil {
		return entry, lease, false, nil
	}
	if lease > 0 && errors.Is(err, upnpigd.ErrOnlyPermanentLeases) {
		entry0, err0 := pm.AddMappingOnEndpoint(ctx, ep, adapter.PortMappingAddRequest{
			ExternalPort:  extPort,
			InternalPort:  intPort,
			LeaseDuration: 0,
			Description:   desc,
		})
		if err0 != nil {
			return nil, 0, false, wrapUPnPError(err0)
		}
		return entry0, 0, true, nil
	}
	return nil, 0, false, wrapUPnPError(err)
}

// RunPortMappingRenewalTick 执行一轮端口映射续租巡检（入口 3：续租，D4 / D7 / §3 #4）。
// 租期过半时检查 D6 开关与门槛 G（a–d），不满足时停止续租、标记 degraded、写审计并发去重通知，发往路由器的写请求数为 0。
func (s *Service) RunPortMappingRenewalTick(ctx context.Context) int {
	recs, err := s.listActiveOrDegradedPortMappingRecords()
	if err != nil || len(recs) == 0 {
		return 0
	}

	now := s.now().UTC()
	processed := 0
	for _, rec := range recs {
		if ctx.Err() != nil {
			break
		}
		lease := rec.GetInt("lease_seconds")
		if lease <= 0 {
			// D4：永久租期不按时间续租，漂移交由 Observe 检查
			continue
		}
		lastRenewed := parseRecordTime(rec.GetString("last_renewed_at"))
		if lastRenewed.IsZero() {
			lastRenewed = parseRecordTime(rec.GetString("created"))
		}
		halfLease := time.Duration(lease/2) * time.Second
		if !lastRenewed.IsZero() && now.Before(lastRenewed.Add(halfLease)) {
			continue
		}
		processed++
		s.renewSinglePortMappingRecord(ctx, rec, now)
	}
	return processed
}

func (s *Service) renewSinglePortMappingRecord(ctx context.Context, rec *core.Record, now time.Time) {
	owner := rec.GetString("owner")
	extPort := rec.GetInt("external_port")
	intPort := rec.GetInt("internal_port")
	desc := rec.GetString("description")
	if desc == "" {
		desc = PortMappingDescriptionForOwner(owner)
	}
	prevStatus := rec.GetString("status")
	prevErr := strings.TrimSpace(rec.GetString("last_error"))

	// 入口 3（续租）：发任何写动作前必须通过 D6 开关与门槛 G（a–d）。
	gate, err := s.checkGateG(ctx)
	if err != nil {
		msg := redact.SanitizeDisplayString(err.Error(), 256)
		rec.Set("status", PortMappingStatusDegraded)
		rec.Set("last_error", msg)
		_ = s.app.Save(rec)
		s.auditAndNotifyPortMapping(ctx, owner, "renew_gate_failed", notify.SeverityWarn,
			fmt.Sprintf("Port mapping %d/TCP renewal paused", extPort),
			msg,
			map[string]any{
				"owner":         owner,
				"external_port": extPort,
				"reason_code":   extractPortMappingReasonCode(err),
			},
		)
		return
	}

	pm := s.portMapperClient()
	internalClient := gate.ep.EgressIPv4.Unmap().String()

	// 续租前检查路由器当前映射是否被他人替换（D8）。
	existing, getErr := pm.GetMappingOnEndpoint(ctx, gate.ep, extPort)
	rebuilt := false
	if getErr != nil {
		if errors.Is(getErr, upnpigd.ErrMappingNotFound) {
			rebuilt = true
		} else {
			msg := redact.SanitizeDisplayString(wrapUPnPError(getErr).Error(), 256)
			rec.Set("status", PortMappingStatusDegraded)
			rec.Set("last_error", msg)
			_ = s.app.Save(rec)
			if prevStatus == PortMappingStatusActive || prevErr == "" {
				s.auditAndNotifyPortMapping(ctx, owner, "renew_failed", notify.SeverityWarn,
					fmt.Sprintf("Port mapping %d/TCP renewal failed", extPort),
					msg,
					map[string]any{"owner": owner, "external_port": extPort},
				)
			}
			return
		}
	} else if !isMatchingOwnedEntry(existing, desc, internalClient, intPort) {
		msg := fmt.Sprintf("port mapping %d/TCP on router was replaced by another entry; refusing to overwrite", extPort)
		rec.Set("status", PortMappingStatusDegraded)
		rec.Set("last_error", msg)
		_ = s.app.Save(rec)
		s.auditAndNotifyPortMapping(ctx, owner, "drift_foreign", notify.SeverityCritical,
			fmt.Sprintf("Port mapping %d/TCP conflict detected", extPort),
			msg,
			map[string]any{"owner": owner, "external_port": extPort},
		)
		return
	}

	desiredLease := gate.leaseSeconds
	if desiredLease <= 0 {
		desiredLease = DefaultPortMappingLeaseSeconds
	}
	entry, effectiveLease, permFallback, addErr := s.addMappingWith725Fallback(ctx, gate.ep, extPort, intPort, desiredLease, desc)
	if addErr != nil {
		msg := redact.SanitizeDisplayString(addErr.Error(), 256)
		rec.Set("status", PortMappingStatusDegraded)
		rec.Set("last_error", msg)
		_ = s.app.Save(rec)
		if prevStatus == PortMappingStatusActive || prevErr == "" {
			s.auditAndNotifyPortMapping(ctx, owner, "renew_failed", notify.SeverityWarn,
				fmt.Sprintf("Port mapping %d/TCP renewal failed", extPort),
				msg,
				map[string]any{"owner": owner, "external_port": extPort, "reason_code": extractPortMappingReasonCode(addErr)},
			)
		}
		return
	}

	_ = s.upsertPortMappingRecord(owner, gate.ep, entry, effectiveLease, PortMappingStatusActive, now, "")
	if permFallback {
		s.auditAndNotifyPortMapping(ctx, owner, "permanent_lease", notify.SeverityWarn,
			fmt.Sprintf("Port mapping %d/TCP fell back to permanent lease", extPort),
			"router returned 725 OnlyPermanentLeasesSupported; mapping will remain active even after ohmynet stops",
			map[string]any{"owner": owner, "external_port": extPort},
		)
	} else if rebuilt {
		s.auditAndNotifyPortMapping(ctx, owner, "rebuilt", notify.SeverityInfo,
			fmt.Sprintf("Port mapping %d/TCP was missing and automatically rebuilt", extPort),
			fmt.Sprintf("rebuilt %d/TCP -> %s:%d after router drop", extPort, entry.InternalClient, entry.InternalPort),
			map[string]any{"owner": owner, "external_port": extPort, "internal_port": entry.InternalPort},
		)
	}
	// §3 #4：常规续租成功不写审计，避免刷屏。
}

// ObservePortMapping 检查指定所有者的受管映射是否存在漂移（入口 4：自动重建，D13 限频每 5 分钟最多 1 次，§3 #5）。
// 当路由器上映射丢失时，仅当 D6 开关开启且门槛 G（a–d）全部通过才自动重建，否则标记 degraded 且发往路由器的写请求数为 0。
func (s *Service) ObservePortMapping(ctx context.Context, owner string) (*PortMappingDTO, error) {
	cleanOwner := strings.TrimSpace(owner)
	if cleanOwner == "" {
		return nil, nil
	}
	recs, err := s.findPortMappingRecordsByOwner(cleanOwner)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}
	rec := recs[0]
	now := s.now().UTC()

	// D6 / §8：全局开关关闭时不向路由器发送任何 D2 动作（含 GetSpecificPortMappingEntry），直接标记 degraded。
	if !s.IsPortMappingEnabled() {
		if rec.GetString("status") == PortMappingStatusActive {
			rec.Set("status", PortMappingStatusDegraded)
			rec.Set("last_error", "UPnP port mapping switch is disabled")
			_ = s.app.Save(rec)
		}
		dto := s.recordToPortMappingDTO(rec, now)
		return &dto, nil
	}

	// D13：健康检查读取映射状态每 5 分钟最多 1 次。
	s.pmStateMu.Lock()
	lastObs := s.pmLastObserve[cleanOwner]
	if !lastObs.IsZero() && now.Sub(lastObs) < PortMappingObserveMinInterval {
		s.pmStateMu.Unlock()
		dto := s.recordToPortMappingDTO(rec, now)
		return &dto, nil
	}
	s.pmLastObserve[cleanOwner] = now
	s.pmStateMu.Unlock()

	pm := s.portMapperClient()
	if pm == nil {
		dto := s.recordToPortMappingDTO(rec, now)
		return &dto, nil
	}
	ep, locErr := pm.LocateGateway(ctx)
	if locErr != nil {
		msg := redact.SanitizeDisplayString(wrapUPnPError(locErr).Error(), 256)
		rec.Set("status", PortMappingStatusDegraded)
		rec.Set("last_error", msg)
		_ = s.app.Save(rec)
		dto := s.recordToPortMappingDTO(rec, now)
		return &dto, nil
	}

	extPort := rec.GetInt("external_port")
	intPort := rec.GetInt("internal_port")
	desc := rec.GetString("description")
	if desc == "" {
		desc = PortMappingDescriptionForOwner(cleanOwner)
	}
	internalClient := ep.EgressIPv4.Unmap().String()

	existing, getErr := pm.GetMappingOnEndpoint(ctx, ep, extPort)
	switch {
	case getErr == nil:
		if isMatchingOwnedEntry(existing, desc, internalClient, intPort) {
			if rec.GetString("status") != PortMappingStatusActive || rec.GetString("last_error") != "" {
				rec.Set("status", PortMappingStatusActive)
				rec.Set("last_error", "")
				_ = s.app.Save(rec)
			}
		} else {
			msg := fmt.Sprintf("port mapping %d/TCP on router was modified by another entry", extPort)
			rec.Set("status", PortMappingStatusDegraded)
			rec.Set("last_error", msg)
			_ = s.app.Save(rec)
			s.auditAndNotifyPortMapping(ctx, cleanOwner, "drift_foreign", notify.SeverityCritical,
				fmt.Sprintf("Port mapping %d/TCP drift detected", extPort),
				msg,
				map[string]any{"owner": cleanOwner, "external_port": extPort},
			)
		}

	case errors.Is(getErr, upnpigd.ErrMappingNotFound):
		// 映射丢失（如路由器重启）：入口 4（自动重建）必须通过完整门槛 G（a–d）！
		gate, gateErr := s.checkGateG(ctx)
		if gateErr != nil {
			msg := fmt.Sprintf("port mapping missing on router and auto-rebuild blocked: %s", redact.SanitizeDisplayString(gateErr.Error(), 200))
			rec.Set("status", PortMappingStatusDegraded)
			rec.Set("last_error", msg)
			_ = s.app.Save(rec)
			s.auditAndNotifyPortMapping(ctx, cleanOwner, "rebuild_gate_failed", notify.SeverityWarn,
				fmt.Sprintf("Port mapping %d/TCP missing; auto-rebuild blocked", extPort),
				msg,
				map[string]any{
					"owner":         cleanOwner,
					"external_port": extPort,
					"reason_code":   extractPortMappingReasonCode(gateErr),
				},
			)
			dto := s.recordToPortMappingDTO(rec, now)
			return &dto, nil
		}

		desiredLease := gate.leaseSeconds
		if rec.GetInt("lease_seconds") == 0 {
			desiredLease = 0
		}
		entry, effectiveLease, _, addErr := s.addMappingWith725Fallback(ctx, gate.ep, extPort, intPort, desiredLease, desc)
		if addErr != nil {
			msg := redact.SanitizeDisplayString(addErr.Error(), 256)
			rec.Set("status", PortMappingStatusDegraded)
			rec.Set("last_error", msg)
			_ = s.app.Save(rec)
			s.auditAndNotifyPortMapping(ctx, cleanOwner, "rebuild_failed", notify.SeverityWarn,
				fmt.Sprintf("Port mapping %d/TCP auto-rebuild failed", extPort),
				msg,
				map[string]any{"owner": cleanOwner, "external_port": extPort},
			)
		} else {
			_ = s.upsertPortMappingRecord(cleanOwner, gate.ep, entry, effectiveLease, PortMappingStatusActive, now, "")
			// 重新读取已更新记录
			if updatedRecs, fErr := s.findPortMappingRecordsByOwner(cleanOwner); fErr == nil && len(updatedRecs) > 0 {
				rec = updatedRecs[0]
			}
			s.auditAndNotifyPortMapping(ctx, cleanOwner, "rebuilt", notify.SeverityInfo,
				fmt.Sprintf("Port mapping %d/TCP automatically rebuilt", extPort),
				fmt.Sprintf("missing router mapping %d/TCP -> %s:%d was automatically rebuilt", extPort, entry.InternalClient, entry.InternalPort),
				map[string]any{"owner": cleanOwner, "external_port": extPort, "internal_port": intPort, "lease_seconds": effectiveLease},
			)
		}

	default:
		msg := redact.SanitizeDisplayString(wrapUPnPError(getErr).Error(), 256)
		rec.Set("status", PortMappingStatusDegraded)
		rec.Set("last_error", msg)
		_ = s.app.Save(rec)
	}

	dto := s.recordToPortMappingDTO(rec, now)
	return &dto, nil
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
		_ = s.audit.Record(ctx, audit.Event{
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

	return &OrphanPortMappingScanResult{
		ScannedCount: len(entries),
		Orphans:      orphans,
		ScannedAt:    now.Format(time.RFC3339),
	}, nil
}

func (s *Service) portMappingLoop(ctx context.Context, done chan struct{}) {
	defer close(done)

	for {
		if !s.IsPortMappingEnabled() {
			// 全局开关关闭时完全静默，绝不发包（M6b D6 / §8）。
			select {
			case <-ctx.Done():
				return
			case <-s.pmSchedReset:
				continue
			}
		}

		s.RunPortMappingRenewalTick(ctx)

		// D13：开关打开时每 6 小时自动执行一次孤儿扫描。
		s.pmStateMu.Lock()
		lastAuto := s.pmLastAutoScan
		s.pmStateMu.Unlock()
		if lastAuto.IsZero() || s.now().UTC().Sub(lastAuto) >= PortMappingAutoOrphanScanInterval {
			_, _ = s.ScanOrphanPortMappings(ctx, audit.SystemActor(ModuleNamePortMapping), "", false)
		}

		timer := time.NewTimer(portMappingRenewalPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.pmSchedReset:
			timer.Stop()
			continue
		case <-timer.C:
		}
	}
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
				Message:    redact.SanitizeDisplayString(fault.Error(), 256),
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
		_ = s.audit.Record(ctx, audit.Event{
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
	rec.Set("last_error", redact.SanitizeDisplayString(lastErr, 512))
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

func recordToChangeState(rec *core.Record) PortMappingChangeState {
	return PortMappingChangeState{
		Owner:           rec.GetString("owner"),
		IGDLocationHost: rec.GetString("igd_location_host"),
		ServiceType:     rec.GetString("service_type"),
		ExternalPort:    rec.GetInt("external_port"),
		Protocol:        rec.GetString("protocol"),
		InternalClient:  rec.GetString("internal_client"),
		InternalPort:    rec.GetInt("internal_port"),
		LeaseSeconds:    rec.GetInt("lease_seconds"),
		Description:     rec.GetString("description"),
	}
}

func decodePortMappingChangeState(v any) (*PortMappingChangeState, error) {
	if v == nil {
		return nil, errors.New("port_mapping change state is nil")
	}
	switch s := v.(type) {
	case *PortMappingChangeState:
		if s == nil {
			return nil, errors.New("port_mapping change state is nil")
		}
		return s, nil
	case PortMappingChangeState:
		return &s, nil
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("encode port_mapping change state: %w", err)
		}
		var out PortMappingChangeState
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("decode port_mapping change state: %w", err)
		}
		return &out, nil
	}
}

func portMappingStepKey(owner, igdHost string, extPort int) string {
	return fmt.Sprintf("%s|%s|%d", strings.TrimSpace(owner), strings.TrimSpace(igdHost), extPort)
}

func (s *Service) recordPortMappingStepMutation(key string, m portMappingStepMutation) {
	s.pmStateMu.Lock()
	s.pmAppliedMutations[key] = m
	s.pmStateMu.Unlock()
}

func (s *Service) popPortMappingStepMutation(key string) (portMappingStepMutation, bool) {
	s.pmStateMu.Lock()
	m, ok := s.pmAppliedMutations[key]
	delete(s.pmAppliedMutations, key)
	s.pmStateMu.Unlock()
	return m, ok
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
