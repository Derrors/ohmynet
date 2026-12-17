// Package agent 实现 ohmynet 控制面侧的 VPS agent 管理模块（配对、SPKI 固定通道、
// 两阶段 token 换发、frps 配置 Reconciler 与加密快照回滚、定时巡检与 TUN 排除联动）。
package agent

import (
	"errors"
	"time"

	"github.com/Derrors/ohmynet/internal/agentproto"
)

const (
	// ModuleName 为 agent 模块标识（用于密钥库作用域校验）。
	ModuleName = "agent"
	// ReconcilerModuleName 为 Reconciler 与快照注册名（§5.2）。
	ReconcilerModuleName = "agent_frps"
	// SystemActorAgent 为定时巡检与联动写审计时使用的系统操作者。
	SystemActorAgent = "system:agent"

	StatusUnknown             = "unknown"
	StatusOnline              = "online"
	StatusOffline             = "offline"
	StatusFingerprintMismatch = "fingerprint_mismatch"
	StatusAuthFailed          = "auth_failed"

	DefaultPollInterval    = 1 * time.Minute  // §5.3：每分钟拉取 /v1/info 与 /v1/frps/status
	DefaultResolveInterval = 10 * time.Minute // §5.3：每 10 分钟重新解析地址触发 TUN 排除
	DefaultPlanTTL         = 10 * time.Minute
)

var (
	ErrNotFound            = errors.New("agent not found")
	ErrConflict            = errors.New("agent conflict")
	ErrInvalidInput        = errors.New("invalid agent input")
	ErrInUse               = errors.New("agent is still referenced by frp servers")
	ErrPlanNotFound        = errors.New("frps config plan not found or expired")
	ErrAuthFailed          = errors.New("agent authentication failed")
	ErrVersionConflict     = errors.New("agent frps config version mismatch")
	ErrUnreachable         = errors.New("agent is unreachable")
	ErrPendingTokenInvalid = errors.New("agent rejected pending token")
	ErrDependencyMissing   = errors.New("agent required dependency not configured")
)

// InUseError 携带阻止删除 agent 的关联 frp_servers 列表（Q4 #1：返回 409 Conflict）。
type InUseError struct {
	AgentID    string   `json:"agent_id"`
	References []string `json:"references"`
}

func (e *InUseError) Error() string {
	return ErrInUse.Error()
}

func (e *InUseError) Unwrap() error {
	return ErrInUse
}

// PairInput 描述配对新 VPS agent 的用户输入。
type PairInput struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	SPKISHA256 string `json:"spki_sha256"`
	PairCode   string `json:"pair_code"`
	Enabled    *bool  `json:"enabled,omitempty"`
}

// UpdateAgentInput 允许修改名称、启用状态或确认清除 CA 变更提示。
type UpdateAgentInput struct {
	Name             *string `json:"name,omitempty"`
	Enabled          *bool   `json:"enabled,omitempty"`
	AckFRPSCAChanged *bool   `json:"ack_frps_ca_changed,omitempty"`
}

// DesiredFRPSConfigInput 描述在 ohmynet 侧保存的期望 frps 配置（白名单字段 + frp 密钥库引用）。
type DesiredFRPSConfigInput struct {
	Config            agentproto.FRPSConfig `json:"config"`
	AuthTokenSecretID string                `json:"auth_token_secret_id"`
}

// AgentDTO 为对外返回的 agent 视图（绝不包含任何 token 明文）。
type AgentDTO struct {
	ID                       string                         `json:"id"`
	Name                     string                         `json:"name"`
	URL                      string                         `json:"url"`
	SPKISHA256               string                         `json:"spki_sha256"`
	TokenSecretID            string                         `json:"token_secret_id,omitempty"`
	HasPendingToken          bool                           `json:"has_pending_token"`
	Enabled                  bool                           `json:"enabled"`
	Status                   string                         `json:"status"`
	LastError                string                         `json:"last_error,omitempty"`
	LastSeen                 string                         `json:"last_seen,omitempty"`
	Version                  string                         `json:"version,omitempty"`
	FRPVersion               string                         `json:"frp_version,omitempty"`
	Capabilities             []string                       `json:"capabilities,omitempty"`
	PublicIPs                agentproto.PublicIPInfo        `json:"public_ips"`
	ResolvedIPs              []string                       `json:"resolved_ips,omitempty"`
	ResolvedAt               string                         `json:"resolved_at,omitempty"`
	AllowPrivateProbeTargets bool                           `json:"allow_private_probe_targets"`
	SelfAddrConfigured       bool                           `json:"self_addr_configured"`
	InContainer              bool                           `json:"in_container"`
	FRPSCACertConfigured     bool                           `json:"frps_ca_cert_configured"`
	FRPSCAChangedAt          string                         `json:"frps_ca_changed_at,omitempty"`
	LastFRPSStatus           *agentproto.FRPSStatusResponse `json:"last_frps_status,omitempty"`
	DesiredFRPSConfig        *DesiredFRPSConfigDTO          `json:"desired_frps_config,omitempty"`
	Created                  string                         `json:"created"`
	Updated                  string                         `json:"updated"`
}

// DesiredFRPSConfigDTO 描述持久化在 agent_frps_configs 中的期望与已应用配置（不含 token 明文）。
type DesiredFRPSConfigDTO struct {
	Config                   agentproto.FRPSConfig  `json:"config"`
	AuthTokenSecretID        string                 `json:"auth_token_secret_id"`
	AppliedConfig            *agentproto.FRPSConfig `json:"applied_config,omitempty"`
	AppliedAuthTokenSecretID string                 `json:"applied_auth_token_secret_id,omitempty"`
	AppliedVersion           string                 `json:"applied_version,omitempty"`
	LastAppliedAt            string                 `json:"last_applied_at,omitempty"`
}

// FRPSPlanPreview 为 Reconciler Plan 的前端预览响应（凭据仅显示状态标签，绝不泄露明文）。
type FRPSPlanPreview struct {
	PlanID            string                       `json:"plan_id"`
	AgentID           string                       `json:"agent_id"`
	AgentName         string                       `json:"agent_name"`
	Target            string                       `json:"target"`
	Mode              string                       `json:"mode"` // apply | revert
	SnapshotID        string                       `json:"snapshot_id,omitempty"`
	CurrentVersion    string                       `json:"current_version"`
	CurrentConfigured bool                         `json:"current_configured"`
	Noop              bool                         `json:"noop"`
	Diffs             []agentproto.ConfigFieldDiff `json:"diffs"`
	Warnings          []string                     `json:"warnings,omitempty"`
}

// LinkedFRPSServerConfig 供 tunnel 与 exposure 模块派生关联 frp_server 的只读连接字段（design §9，不直接读 agents 表，M3d §3）。
type LinkedFRPSServerConfig struct {
	AgentID         string
	AgentName       string
	ServerAddr      string
	ServerPort      int
	VhostHTTPSPort  int
	VhostHTTPPort   int
	PublicIPv4      []string
	PublicIPv6      []string
	AuthSecretID    string
	FRPSCACertPEM   string
	FRPSServerName  string
	FRPSCAChangedAt string
}

// ProbeAgentSummary 供 netdiag 发现可用在线 agent 的最小摘要。
type ProbeAgentSummary struct {
	ID                       string
	Name                     string
	Status                   string
	AllowPrivateProbeTargets bool
	PublicIPs                agentproto.PublicIPInfo
}

// encryptedFRPSSnapshotPayload 为加密存储在 snapshots 表中的 frps 完整快照（含 token 明文，供回滚使用；绝不对外明文暴露）。
type encryptedFRPSSnapshotPayload struct {
	Configured   bool                  `json:"configured"`
	Version      string                `json:"version"`
	Config       agentproto.FRPSConfig `json:"config"`
	AuthToken    string                `json:"auth_token"`
	AuthSecretID string                `json:"auth_secret_id,omitempty"`
	CapturedAt   string                `json:"captured_at"`
}
