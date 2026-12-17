// Package exposure 实现 Service 与 Exposure（frp / ipv6 / hybrid / auto）编排层。
// 严格遵循 design §9 模块边界（M3d D1 / C2）：
//   - exposure 只读写 services、exposures、exposure_jobs 三张自有表；
//   - 所有跨模块读写一律经由依赖接口（ddns / acme / ingress / tunnel / agent / netdiag / mihomo/managed / device / secret 元数据），
//     绝不直接读写其他模块的 PocketBase 集合，且绝不解析任何密钥明文（仅持有 secret ID）。
package exposure

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Derrors/ohmynet/internal/acme"
	"github.com/Derrors/ohmynet/internal/agent"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/secret"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/ingress"
	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"
	"github.com/Derrors/ohmynet/internal/netdiag"
	"github.com/Derrors/ohmynet/internal/tunnel"
)

const (
	// ModuleName 为 exposure 模块标识。
	ModuleName = "exposure"
	// OwnerPrefix 为所有跨模块受管对象统一使用的所有者前缀（exposure:<id>）。
	OwnerPrefix = "exposure:"
	// SystemActorExposure 为后台健康检查/孤儿同步/mihomo 联动使用的系统 actor。
	SystemActorExposure = "system:exposure"

	// 策略枚举。
	StrategyAuto        = "auto"
	StrategyFRP         = "frp"
	StrategyIPv6        = "ipv6"
	StrategyHybrid      = "hybrid"
	StrategyPortForward = "port_forward"

	// TLS 模式枚举。
	TLSModeACME        = "acme"
	TLSModePassthrough = "passthrough"
	TLSModeNone        = "none"

	// 访问控制枚举。
	AccessPublic    = "public"
	AccessBasicAuth = "basic_auth"
	AccessLANOnly   = "lan_only"

	// Exposure 生命周期状态枚举。
	StatusDraft    = "draft"
	StatusPending  = "pending"
	StatusApplying = "applying"
	StatusActive   = "active"
	StatusDegraded = "degraded"
	StatusError    = "error"
	StatusDisabled = "disabled"

	// 异步 Apply 任务状态枚举。
	JobStatusRunning   = "running"
	JobStatusSucceeded = "succeeded"
	JobStatusFailed    = "failed"

	// 中断任务恢复状态枚举（写入 ExposureStatusDetail 与 JobDTO，供前端与审计展示）。
	RecoveryStateRolledBackOnShutdown = "rolled_back_on_shutdown"
	RecoveryStateInterrupted          = "interrupted"
	RecoveryStateCompensated          = "interrupted_compensated"
	RecoveryStateManualReconcile      = "interrupted_manual_reconcile"
	RecoveryStateCompensationFailed   = "interrupted_compensation_failed"

	// 中断恢复辅助提示码（细化人工处理原因，供前端展示操作指引）。
	RecoveryHintPortMappingDisabled = "port_mapping_disabled"

	// Plan 动作枚举。
	PlanActionApply           = "apply"
	PlanActionEnable          = "enable"
	PlanActionDisable         = "disable"
	PlanActionDelete          = "delete"
	PlanActionStartupRecovery = "startup_recovery"

	// 默认定时与超时常量。
	DefaultPlanTTL                = 10 * time.Minute
	DefaultHealthInterval         = 5 * time.Minute
	DefaultOrphanInterval         = 1 * time.Hour
	StaleProfileAge               = 24 * time.Hour
	DefaultApplyTimeout           = 10 * time.Minute
	DefaultStopWaitTimeout        = 35 * time.Second // 覆盖 reconcile.Executor 30s 回滚超时并留出落库余量
	DefaultStartupRecoveryTimeout = 30 * time.Second // 启动恢复阶段单个 Exposure 的独立拆除限时
)

type exposureNotFoundError string

func (e exposureNotFoundError) Error() string  { return string(e) }
func (exposureNotFoundError) IsNotFound() bool { return true }

var (
	ErrNotFound                 error = exposureNotFoundError("exposure resource not found")
	ErrInvalidInput                   = errors.New("invalid exposure input")
	ErrConflict                       = errors.New("exposure resource conflict")
	ErrAdminUIProtected               = errors.New("service points to ohmynet admin UI; set allow_admin_ui=true explicitly to allow")
	ErrPrecheckFailed                 = errors.New("exposure precheck failed")
	ErrPlanNotFound                   = errors.New("exposure plan not found")
	ErrPlanExpired                    = errors.New("exposure plan has expired, please preview again")
	ErrPlanAlreadyUsed                = errors.New("exposure plan has already been applied")
	ErrPlanFingerprintMismatch        = errors.New("exposure state changed since preview, please preview again")
	ErrConfirmOverwriteRequired       = errors.New("remote DNS record exists outside ohmynet management; explicit confirm_overwrite=true is required")
	ErrApplyInProgress                = errors.New("another apply job is already running for this exposure")
)

// OwnerKey 返回指定 Exposure ID 的标准所有者标识（exposure:<id>）。
func OwnerKey(exposureID string) string {
	return OwnerPrefix + exposureID
}

// ReferenceError 表示尝试删除仍被 Exposure 引用的 Service（HTTP 409）。
type ReferenceError struct {
	Resource   string          `json:"resource"`
	References []ReferenceItem `json:"references"`
}

// ReferenceItem 描述引用某 Service 的 Exposure 摘要。
type ReferenceItem struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	Status   string `json:"status"`
}

func (e *ReferenceError) Error() string {
	return fmt.Sprintf("cannot delete %s: still referenced by %d exposure(s)", e.Resource, len(e.References))
}

func (e *ReferenceError) Unwrap() error { return ErrConflict }

// ConflictItem 描述 §4.2 预检发现的一条同名冲突对象。
type ConflictItem struct {
	Resource      string `json:"resource"`
	ConflictID    string `json:"conflict_id"`
	ConflictOwner string `json:"conflict_owner,omitempty"`
	Detail        string `json:"detail"`
}

// ConflictError 汇总 §4.2 预检命中的全部同名冲突（HTTP 409，不自动接管）。
type ConflictError struct {
	Conflicts []ConflictItem `json:"conflicts"`
}

func (e *ConflictError) Error() string {
	if len(e.Conflicts) == 0 {
		return "exposure conflict detected"
	}
	return fmt.Sprintf("exposure precheck conflict: %s", e.Conflicts[0].Detail)
}

func (e *ConflictError) Unwrap() error { return ErrConflict }

// OverwriteRecordSummary 描述将被覆盖的远端未纳管 DNS 记录（绝不含凭据）。
type OverwriteRecordSummary struct {
	ProviderID string `json:"provider_id"`
	Zone       string `json:"zone"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	OldValue   string `json:"old_value"`
	NewValue   string `json:"new_value"`
	RemoteID   string `json:"remote_id,omitempty"`
}

// ConfirmOverwriteError 表示远端存在非 ohmynet 管理的同名记录且未传 confirm_overwrite=true（M3d A3）。
type ConfirmOverwriteError struct {
	Records []OverwriteRecordSummary `json:"overwrite_records"`
}

func (e *ConfirmOverwriteError) Error() string {
	return ErrConfirmOverwriteRequired.Error()
}

func (e *ConfirmOverwriteError) Unwrap() error { return ErrConfirmOverwriteRequired }

// -----------------------------------------------------------------------------
// 跨模块依赖接口（遵循 design §9 / C2，exposure 绝不直接查其他模块的表）
// -----------------------------------------------------------------------------

// SecretMetaReader 仅提供密钥元数据查询（不提供 Resolve），从接口层面杜绝 exposure 读取明文（C6）。
type SecretMetaReader interface {
	Get(ctx context.Context, id string) (*secret.Metadata, error)
}

// DeviceReader 提供只读设备查询（校验 service.device 关联与展示设备名）。
type DeviceReader interface {
	Get(ctx context.Context, id string) (*device.DeviceDTO, error)
	List(ctx context.Context) ([]device.DeviceDTO, error)
}

// DDNSManager 定义 exposure 依赖的 ddns 模块所有者接口与只读查询（§3）。
type DDNSManager interface {
	GetProvider(ctx context.Context, providerID string) (*ddns.ProviderDTO, error)
	GetIPSource(id string) (*ddns.IPSourceDTO, error)
	ResolveZoneForHostname(ctx context.Context, providerID, hostname string) (zone string, provType string, err error)
	CheckManualRecordConflict(providerID, zone, name, recType, owner string) (*ddns.OwnerConflictError, error)
	ListOwned(owner string) ([]ddns.RecordDTO, error)
	ListAllOwnedByPrefix(prefix string) ([]ddns.RecordDTO, error)
	ResolveOwnedSpecIP(ctx context.Context, spec ddns.OwnedRecordSpec) (string, error)
	InspectRemoteRecord(ctx context.Context, providerID, zone, name, recType, knownRemoteID string) (*provider.Record, error)
}

// ACMEManager 定义 exposure 依赖的 acme 模块所有者接口与证书覆盖查询（§3）。
type ACMEManager interface {
	GetAccount(ctx context.Context, id string) (*acme.AccountDTO, error)
	FindCoveringCertificate(ctx context.Context, hostname string) (*acme.CertificateDTO, error)
	CertificateCoversHostname(ctx context.Context, certID, hostname string) (valid bool, notAfter string, reason string)
	ListOwned(ctx context.Context, owner string) ([]acme.CertificateDTO, error)
	ListAllOwnedByPrefix(ctx context.Context, prefix string) ([]acme.CertificateDTO, error)
}

// IngressManager 定义 exposure 依赖的 ingress 模块所有者接口、管理界面检查与监听查询（§3 / M6b D5）。
type IngressManager interface {
	CheckAdminUIProtection(ctx context.Context, upstreamHost string, upstreamPort int) error
	DirectListenPorts(ctx context.Context) []int
	DirectPortAcceptsIPv4(ctx context.Context, port int, localIPv4 string) (bool, error)
	DirectIPv4ListenPorts(ctx context.Context, localIPv4 string) (ipv4Ports []int, allDirectPorts []int, err error)
	AdminHTTPPort() int
	FRPListenHostPort(ctx context.Context) (host string, port int, ok bool)
	CheckManualRouteConflict(hostname, owner string) (*ingress.OwnerConflictError, error)
	ListOwned(ctx context.Context, owner string) ([]ingress.RouteDTO, error)
	ListAllOwnedByPrefix(ctx context.Context, prefix string) ([]ingress.RouteDTO, error)
}

// PortMappingManager 定义 exposure 使用 device 模块 UPnP 端口映射能力的最小接口（M6b §6，禁止直读 port_mappings 表）。
type PortMappingManager interface {
	EvaluatePortForwardAvailability(ctx context.Context) device.PortForwardAvailability
	PlanPortMapping(ctx context.Context, owner string, externalPort, internalPort int) (*device.PortMappingPlanResult, error)
	PlanDeleteOwnedPortMappings(ctx context.Context, owner string) ([]reconcile.Change, error)
	PlanDeleteOrphanPortMapping(orphan device.PortMappingOrphanEntry) reconcile.Change
	ObservePortMapping(ctx context.Context, owner string) (*device.PortMappingDTO, error)
	GetOwnedPortMapping(ctx context.Context, owner string) (*device.PortMappingDTO, error)
	ListOrphanPortMappings(ctx context.Context, existingExposureIDs map[string]bool) ([]device.PortMappingOrphanEntry, error)
}

// TunnelManager 定义 exposure 依赖的 tunnel 模块所有者接口与已发布服务器只读查询。
type TunnelManager interface {
	GetPublishedServer(ctx context.Context, id string) (*tunnel.PublishedServerView, error)
	IsServerRunning(serverID string) bool
	CheckManualProxyConflict(serverID, proxyName, hostname, owner string) (*tunnel.OwnerConflictError, error)
	ListOwned(ctx context.Context, owner string) ([]tunnel.ProxyDTO, error)
	ListAllOwnedByPrefix(ctx context.Context, prefix string) ([]tunnel.ProxyDTO, error)
}

// AgentManager 定义 exposure 读取关联 agent 已生效配置与公网 IP 的只读接口（§3）。
type AgentManager interface {
	ResolveLinkedServerConfig(ctx context.Context, agentID string) (*agent.LinkedFRPSServerConfig, error)
}

// NetdiagInspector 定义 exposure 读取最新网络环境画像与入站端口结果的只读接口（§3）。
type NetdiagInspector interface {
	ExposurePaths() (paths []netdiag.ExposurePath, generatedAt time.Time, ok bool)
	InboundIPv6Port(port int) (open bool, checkedAt time.Time, ok bool)
}

// MihomoManagedSyncer 定义 exposure 同步 mihomo DIRECT/fake-ip-filter 托管条目与只读状态的接口（D3 / §6 / M3）。
type MihomoManagedSyncer interface {
	OwnerSync(ctx context.Context, actor, owner string, entries []managedspec.OwnerEntrySpec) (*managedspec.OwnerSyncResult, error)
	OwnerSyncInstance(ctx context.Context, actor, instanceID, owner string, entries []managedspec.OwnerEntrySpec) (*managedspec.OwnerSyncInstanceResult, error)
	ListOwnersByPrefix(ctx context.Context, prefix string) ([]string, error)
	ManagedStatusSummary(ctx context.Context) (*managedspec.ManagedStatusSummary, error)
	OwnerManagedStatus(ctx context.Context, owner string, expected []managedspec.OwnerEntrySpec) (*managedspec.OwnerEntryStatus, error)
}

// -----------------------------------------------------------------------------
// API DTO 与输入模型
// -----------------------------------------------------------------------------

// ServiceDTO 为内网服务的对外视图。
type ServiceDTO struct {
	ID                    string `json:"id"`
	Name                  string `json:"name"`
	Device                string `json:"device,omitempty"`
	DeviceName            string `json:"device_name,omitempty"`
	Scheme                string `json:"scheme"`
	Host                  string `json:"host"`
	Port                  int    `json:"port"`
	UpstreamTLSSkipVerify bool   `json:"upstream_tls_skip_verify"`
	Note                  string `json:"note"`
	ExposureCount         int    `json:"exposure_count"`
	Created               string `json:"created"`
	Updated               string `json:"updated"`
}

// ServiceInput 为创建/更新 Service 的请求体。
type ServiceInput struct {
	Name                  string `json:"name"`
	Device                string `json:"device"`
	Scheme                string `json:"scheme"`
	Host                  string `json:"host"`
	Port                  int    `json:"port"`
	UpstreamTLSSkipVerify *bool  `json:"upstream_tls_skip_verify,omitempty"`
	Note                  string `json:"note"`
}

// ComponentHealth 描述单个联动组件（证书、ingress、frp、DNS、mihomo）的只读健康状态（§6）。
type ComponentHealth struct {
	Status       string `json:"status"` // ok | degraded | pending | skipped | not_applicable
	Message      string `json:"message,omitempty"`
	ObjectID     string `json:"object_id,omitempty"`
	Reused       bool   `json:"reused,omitempty"`
	NotAfter     string `json:"not_after,omitempty"`
	ExpectedIP   string `json:"expected_ip,omitempty"`
	ActualIP     string `json:"actual_ip,omitempty"`
	PendingCount int    `json:"pending_count,omitempty"`
}

// PortMappingHealth 描述 Exposure 详情中 port_mapping 组件的健康与租期视图（M6b §3 #5 / §5）。
type PortMappingHealth struct {
	Status           string `json:"status"` // ok | degraded | not_applicable
	Message          string `json:"message,omitempty"`
	ObjectID         string `json:"object_id,omitempty"`
	IGDLocationHost  string `json:"igd_location_host,omitempty"`
	ExternalPort     int    `json:"external_port,omitempty"`
	InternalClient   string `json:"internal_client,omitempty"`
	InternalPort     int    `json:"internal_port,omitempty"`
	Protocol         string `json:"protocol,omitempty"`
	LeaseSeconds     int    `json:"lease_seconds"`
	RemainingSeconds int64  `json:"remaining_seconds,omitempty"`
	PermanentLease   bool   `json:"permanent_lease,omitempty"`
	LastRenewedAt    string `json:"last_renewed_at,omitempty"`
	ExpiresAt        string `json:"expires_at,omitempty"`
}

// PortMappingPreviewInfo 展示预览计划中的 UPnP 端口映射目标（M6b §4 / §5）。
type PortMappingPreviewInfo struct {
	Op              string `json:"op"`
	IGDLocationHost string `json:"igd_location_host,omitempty"`
	ExternalPort    int    `json:"external_port"`
	InternalClient  string `json:"internal_client,omitempty"`
	InternalPort    int    `json:"internal_port"`
	Protocol        string `json:"protocol"`
	LeaseSeconds    int    `json:"lease_seconds"`
	WANIPv4         string `json:"wan_ipv4,omitempty"`
	Description     string `json:"description,omitempty"`
}

// ExposureStatusDetail 按联动项分别记录 Exposure 的最新状态与提示（§6）。
type ExposureStatusDetail struct {
	CheckedAt         string             `json:"checked_at,omitempty"`
	AppliedHostname   string             `json:"applied_hostname,omitempty"`
	NeedsReplan       string             `json:"needs_replan,omitempty"`
	RecoveryState     string             `json:"recovery_state,omitempty"`
	RecoveryHintCode  string             `json:"recovery_hint_code,omitempty"`
	InterruptedAction string             `json:"interrupted_action,omitempty"`
	SuggestReplan     string             `json:"suggest_replan,omitempty"`
	ReusedCertID      string             `json:"reused_cert_id,omitempty"`
	MihomoSyncError   string             `json:"mihomo_sync_error,omitempty"`
	Certificate       *ComponentHealth   `json:"certificate,omitempty"`
	Ingress           *ComponentHealth   `json:"ingress,omitempty"`
	Tunnel            *ComponentHealth   `json:"tunnel,omitempty"`
	PortMapping       *PortMappingHealth `json:"port_mapping,omitempty"`
	DNS               *ComponentHealth   `json:"dns,omitempty"`
	Mihomo            *ComponentHealth   `json:"mihomo,omitempty"`
	DegradedReasons   []string           `json:"degraded_reasons,omitempty"`
	SimpleModeWarning bool               `json:"simple_mode_warning,omitempty"`
}

// ExposureDTO 为 Exposure 的对外视图（绝不含任何密钥明文）。
type ExposureDTO struct {
	ID                  string                `json:"id"`
	Service             string                `json:"service"`
	ServiceName         string                `json:"service_name,omitempty"`
	ServiceUpstream     string                `json:"service_upstream,omitempty"`
	Hostname            string                `json:"hostname"`
	Strategy            string                `json:"strategy"`
	ResolvedStrategy    string                `json:"resolved_strategy,omitempty"`
	ResolveReason       string                `json:"resolve_reason,omitempty"`
	TLSMode             string                `json:"tls_mode"`
	Access              string                `json:"access"`
	BasicAuth           string                `json:"basic_auth,omitempty"`
	AllowAdminUI        bool                  `json:"allow_admin_ui"`
	FRPServer           string                `json:"frp_server,omitempty"`
	FRPServerName       string                `json:"frp_server_name,omitempty"`
	FRPAgentLinked      bool                  `json:"frp_agent_linked"`
	FRPPublicIPv4       string                `json:"frp_public_ipv4,omitempty"`
	FRPPublicIPv6       string                `json:"frp_public_ipv6,omitempty"`
	FRPEnableIPv6       bool                  `json:"frp_enable_ipv6"`
	FRPVhostHTTPSPort   int                   `json:"frp_vhost_https_port,omitempty"`
	FRPVhostHTTPPort    int                   `json:"frp_vhost_http_port,omitempty"`
	IPv6Port            int                   `json:"ipv6_port,omitempty"`
	IPv6IPSource        string                `json:"ipv6_ip_source,omitempty"`
	PFExternalPort      int                   `json:"pf_external_port,omitempty"`
	PFInternalPort      int                   `json:"pf_internal_port,omitempty"`
	DNSProvider         string                `json:"dns_provider"`
	DNSProviderName     string                `json:"dns_provider_name,omitempty"`
	DNSZone             string                `json:"dns_zone,omitempty"`
	DNSTTL              int                   `json:"dns_ttl"`
	DNSProxied          bool                  `json:"dns_proxied"`
	ACMEAccount         string                `json:"acme_account,omitempty"`
	MihomoLink          bool                  `json:"mihomo_link"`
	Enabled             bool                  `json:"enabled"`
	Status              string                `json:"status"`
	StatusDetail        *ExposureStatusDetail `json:"status_detail,omitempty"`
	LastAppliedAt       string                `json:"last_applied_at,omitempty"`
	LastError           string                `json:"last_error,omitempty"`
	PlanFingerprint     string                `json:"plan_fingerprint,omitempty"`
	VisitorURLs         []string              `json:"visitor_urls,omitempty"`
	SimpleModeNoControl bool                  `json:"simple_mode_no_control,omitempty"`
	Created             string                `json:"created"`
	Updated             string                `json:"updated"`
}

// ExposureInput 为创建/更新 Exposure 的请求体。
type ExposureInput struct {
	Service           string `json:"service"`
	Hostname          string `json:"hostname"`
	Strategy          string `json:"strategy"`
	TLSMode           string `json:"tls_mode"`
	Access            string `json:"access"`
	BasicAuth         string `json:"basic_auth,omitempty"`
	AllowAdminUI      *bool  `json:"allow_admin_ui,omitempty"`
	FRPServer         string `json:"frp_server,omitempty"`
	FRPPublicIPv4     string `json:"frp_public_ipv4,omitempty"`
	FRPPublicIPv6     string `json:"frp_public_ipv6,omitempty"`
	FRPEnableIPv6     *bool  `json:"frp_enable_ipv6,omitempty"`
	FRPVhostHTTPSPort *int   `json:"frp_vhost_https_port,omitempty"`
	FRPVhostHTTPPort  *int   `json:"frp_vhost_http_port,omitempty"`
	IPv6IPSource      string `json:"ipv6_ip_source,omitempty"`
	PFExternalPort    *int   `json:"pf_external_port,omitempty"`
	DNSProvider       string `json:"dns_provider"`
	DNSTTL            *int   `json:"dns_ttl,omitempty"`
	DNSProxied        *bool  `json:"dns_proxied,omitempty"`
	ACMEAccount       string `json:"acme_account,omitempty"`
	MihomoLink        *bool  `json:"mihomo_link,omitempty"`
}

// PlanRequest 为 POST /api/exposures/{id}/plan 的请求体。
type PlanRequest struct {
	Action string `json:"action"` // apply | enable | disable | delete
}

// ModulePlanGroup 将聚合 Plan 按模块分组展示（§4.5）。
type ModulePlanGroup struct {
	Module  string             `json:"module"`
	Changes []reconcile.Change `json:"changes"`
}

// DNSPreviewItem 展示单条 DNS 记录的目标值与远端覆盖提示（§4.5）。
type DNSPreviewItem struct {
	Op                string `json:"op"`
	ProviderID        string `json:"provider_id"`
	Zone              string `json:"zone"`
	Name              string `json:"name"`
	Type              string `json:"type"`
	Value             string `json:"value"`
	PreviousValue     string `json:"previous_value,omitempty"`
	TTL               int    `json:"ttl"`
	Proxied           bool   `json:"proxied"`
	OverwriteExisting bool   `json:"overwrite_existing"`
}

// CertPreviewInfo 展示证书复用或新签结论（§4.5）。
type CertPreviewInfo struct {
	Mode          string   `json:"mode"` // reuse | issue | keep | delete | none
	CertificateID string   `json:"certificate_id,omitempty"`
	Domains       []string `json:"domains,omitempty"`
	OwnedBy       string   `json:"owned_by,omitempty"`
	NotAfter      string   `json:"not_after,omitempty"`
}

// FRPProxyPreviewInfo 展示 frp 代理类型与目标（§4.5）。
type FRPProxyPreviewInfo struct {
	Op                   string `json:"op"`
	ServerID             string `json:"server_id"`
	Name                 string `json:"name"`
	ProxyType            string `json:"proxy_type"`
	Target               string `json:"target"`
	ProxyProtocolVersion string `json:"proxy_protocol_version,omitempty"`
}

// MihomoPreviewInfo 展示 Apply 成功后将通过 OwnerSync 生成的 mihomo 条目与生效模式（D3 / §4.5）。
type MihomoPreviewInfo struct {
	Enabled            bool     `json:"enabled"`
	Action             string   `json:"action"` // sync | clear | skipped
	Entries            []string `json:"entries,omitempty"`
	Mode               string   `json:"mode"` // auto_apply | pending_confirm | mixed | no_managed_instances | disabled
	ManagedInstances   int      `json:"managed_instances"`
	AutoApplyInstances int      `json:"auto_apply_instances"`
	ManualConfirmCount int      `json:"manual_confirm_instances"`
	Note               string   `json:"note"`
}

// PlanPreviewDTO 为 Exposure 聚合变更计划预览响应（§4.5，绝不含凭据）。
type PlanPreviewDTO struct {
	PlanID            string                   `json:"plan_id"`
	ExposureID        string                   `json:"exposure_id"`
	Action            string                   `json:"action"`
	ResolvedStrategy  string                   `json:"resolved_strategy,omitempty"`
	ResolveReason     string                   `json:"resolve_reason,omitempty"`
	IPv6Port          int                      `json:"ipv6_port,omitempty"`
	PFExternalPort    int                      `json:"pf_external_port,omitempty"`
	PFInternalPort    int                      `json:"pf_internal_port,omitempty"`
	PlanFingerprint   string                   `json:"plan_fingerprint"`
	ExpiresAt         time.Time                `json:"expires_at"`
	HasChanges        bool                     `json:"has_changes"`
	OverwriteExisting bool                     `json:"overwrite_existing"`
	OverwriteRecords  []OverwriteRecordSummary `json:"overwrite_records,omitempty"`
	Certificate       *CertPreviewInfo         `json:"certificate,omitempty"`
	FRPProxy          *FRPProxyPreviewInfo     `json:"frp_proxy,omitempty"`
	PortMapping       *PortMappingPreviewInfo  `json:"port_mapping,omitempty"`
	DNSRecords        []DNSPreviewItem         `json:"dns_records,omitempty"`
	Mihomo            *MihomoPreviewInfo       `json:"mihomo,omitempty"`
	Groups            []ModulePlanGroup        `json:"groups"`
	Plan              *reconcile.Plan          `json:"plan"`
	Warnings          []string                 `json:"warnings,omitempty"`
	VisitorURLs       []string                 `json:"visitor_urls,omitempty"`
}

// ApplyRequest 为 POST /api/exposures/{id}/plans/{planId}/apply 的请求体。
type ApplyRequest struct {
	ConfirmOverwrite bool `json:"confirm_overwrite"`
}

// ApplyAcceptedResponse 为异步 Apply 的 202 Accepted 响应（D7）。
type ApplyAcceptedResponse struct {
	JobID      string `json:"job_id"`
	ExposureID string `json:"exposure_id"`
	PlanID     string `json:"plan_id"`
	Action     string `json:"action"`
	Status     string `json:"status"`
}

// JobDTO 为异步 Apply 任务状态与执行结果视图（D7）。
type JobDTO struct {
	ID            string            `json:"id"`
	ExposureID    string            `json:"exposure_id"`
	PlanID        string            `json:"plan_id"`
	Action        string            `json:"action"`
	Status        string            `json:"status"`
	RecoveryState string            `json:"recovery_state,omitempty"`
	Result        *reconcile.Result `json:"result,omitempty"`
	Error         string            `json:"error,omitempty"`
	Actor         string            `json:"actor,omitempty"`
	StartedAt     string            `json:"started_at"`
	FinishedAt    string            `json:"finished_at,omitempty"`
	Created       string            `json:"created"`
	Updated       string            `json:"updated"`
}

// OrphanItem 描述单个已不存在对应 Exposure 的孤儿受管对象（§3）。
type OrphanItem struct {
	Module  string `json:"module"`
	Owner   string `json:"owner"`
	ID      string `json:"id"`
	Summary string `json:"summary"`
}

// OrphanSummaryDTO 汇总孤儿扫描结果。
type OrphanSummaryDTO struct {
	CheckedAt string       `json:"checked_at"`
	Count     int          `json:"count"`
	Items     []OrphanItem `json:"items"`
}

// OrphanPlanPreviewDTO 为孤儿清理计划预览响应（确认后才执行，绝不自动删除 DNS，§3）。
type OrphanPlanPreviewDTO struct {
	PlanID    string          `json:"plan_id"`
	ExpiresAt time.Time       `json:"expires_at"`
	Items     []OrphanItem    `json:"items"`
	Plan      *reconcile.Plan `json:"plan"`
	Warnings  []string        `json:"warnings,omitempty"`
}
