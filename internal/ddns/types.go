// Package ddns 实现 DDNS 服务商配置、IP 来源管理、Reconciler 计划预览与执行、
// 定时同步（含指数退避与记录互斥锁）及可选权威 DNS 校验。
package ddns

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/ddns/provider"
)

const (
	// ModuleName 为 DDNS 模块在 Reconciler 中注册的唯一名称。
	ModuleName = "ddns"

	// DefaultTTL 为记录未指定 TTL 时的默认值（秒）。
	DefaultTTL = 300
	// DefaultPlanTTL 为内存预览 Plan 的有效期（10 分钟）。
	DefaultPlanTTL = 10 * time.Minute
	// DefaultSyncInterval 为定时巡检同步间隔（5 分钟）。
	DefaultSyncInterval = 5 * time.Minute
	// MinBackoff 为同步失败首次指数退避时长（1 分钟）。
	MinBackoff = 1 * time.Minute
	// MaxBackoff 为同步失败指数退避上限（1 小时）。
	MaxBackoff = 1 * time.Hour

	PlanActionCreate = "create"
	PlanActionUpdate = "update"
	PlanActionSync   = "sync"
	PlanActionDelete = "delete"
)

type ddnsNotFoundError string

func (e ddnsNotFoundError) Error() string  { return string(e) }
func (ddnsNotFoundError) IsNotFound() bool { return true }

var (
	// ErrNotFound 表示目标服务商、IP 来源、记录或 Plan 不存在。
	ErrNotFound error = ddnsNotFoundError("ddns resource not found")
	// ErrInvalidInput 表示请求参数不合法。
	ErrInvalidInput = errors.New("invalid ddns input")
	// ErrConflict 表示存在唯一性冲突或资源正在被引用。
	ErrConflict = errors.New("ddns resource conflict")
	// ErrOwnerConflict 表示目标记录已被手动管理或其他所有者占用（M3d §3）。
	ErrOwnerConflict = errors.New("ddns record owned by another owner or managed manually")
	// ErrOwnedByReadOnly 表示受外部所有者托管的记录或 IP 来源禁止手动修改、启停、同步或删除（M3d D4）。
	ErrOwnedByReadOnly = errors.New("ddns resource is managed by another module and is read-only")
	// ErrPlanForbidden 表示当前用户不是该 Plan 的创建者，无权执行。
	ErrPlanForbidden = errors.New("plan belongs to another user")
	// ErrPlanExpired 表示预览 Plan 已过期，需要重新生成预览。
	ErrPlanExpired = errors.New("plan has expired, please preview again")
	// ErrPlanAlreadyUsed 表示预览 Plan 已被执行过，不能重复执行。
	ErrPlanAlreadyUsed = errors.New("plan has already been applied")
	// ErrPlanDrifted 表示远端 DNS 状态在预览之后已发生变化，要求重新预览。
	ErrPlanDrifted = errors.New("remote DNS state drifted since preview, please preview again")
	// ErrPlanLocalDrifted 表示本地记录配置在预览之后已发生变化或被删除，要求重新预览。
	ErrPlanLocalDrifted = fmt.Errorf("%w: local record changed since preview", ErrPlanDrifted)
	// ErrDependencyMissing 表示必需的跨模块引用检查器尚未注册。
	ErrDependencyMissing = errors.New("ddns required dependency not configured")
)

// ReferenceError 表示尝试删除仍被 DDNS 记录或外部模块（如 ACME 证书、待清理 TXT）引用的服务商或 IP 来源。
type ReferenceError struct {
	Resource string      `json:"resource"`
	Records  []RefRecord `json:"referencing_records"`
}

func (e *ReferenceError) Error() string {
	return "cannot delete " + e.Resource + ": still referenced by active records"
}

func (e *ReferenceError) Unwrap() error {
	return ErrConflict
}

// RefRecord 标识引用某服务商或 IP 来源的 DDNS 记录摘要。
type RefRecord struct {
	ID   string `json:"id"`
	Zone string `json:"zone"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// OwnerConflictError 携带同名冲突的既有对象 ID 与所有者信息，供 Exposure 预检返回 409（M3d §3 / §4.2）。
type OwnerConflictError struct {
	ConflictID    string `json:"conflict_id"`
	ConflictOwner string `json:"conflict_owner,omitempty"`
	Resource      string `json:"resource"`
	Detail        string `json:"detail"`
}

func (e *OwnerConflictError) Error() string {
	return e.Detail
}

func (e *OwnerConflictError) Unwrap() error {
	return ErrOwnerConflict
}

// ProviderDTO 为对外返回的 DNS 服务商配置（绝不含凭据明文）。
type ProviderDTO struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	Credential     string   `json:"credential"`                // secrets 记录 ID
	CredentialName string   `json:"credential_name,omitempty"` // 关联密钥名称（仅元数据）
	Zones          []string `json:"zones"`                     // 显式配置的托管域名列表（M3d A1）
	Enabled        bool     `json:"enabled"`
	Created        string   `json:"created"`
	Updated        string   `json:"updated"`
}

// ProviderInput 为创建或更新 DNS 服务商的请求体。
type ProviderInput struct {
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Credential string    `json:"credential"`
	Zones      *[]string `json:"zones,omitempty"`
	Enabled    *bool     `json:"enabled"`
}

// IPSourceDTO 为对外返回的 IP 来源配置。
type IPSourceDTO struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Kind    string          `json:"kind"`
	Family  int             `json:"family"`
	Params  json.RawMessage `json:"params"`
	OwnedBy string          `json:"owned_by,omitempty"`
	Created string          `json:"created"`
	Updated string          `json:"updated"`
}

// IPSourceInput 为创建或更新 IP 来源的请求体。
type IPSourceInput struct {
	Name   string          `json:"name"`
	Kind   string          `json:"kind"`
	Family int             `json:"family"`
	Params json.RawMessage `json:"params"`
}

// RecordDTO 为对外返回的 DDNS 记录与同步状态。
type RecordDTO struct {
	ID           string `json:"id"`
	Provider     string `json:"provider"`
	ProviderName string `json:"provider_name,omitempty"`
	ProviderType string `json:"provider_type,omitempty"`
	Zone         string `json:"zone"`
	Name         string `json:"name"`
	Type         string `json:"type"`
	Source       string `json:"source"`
	SourceName   string `json:"source_name,omitempty"`
	SourceKind   string `json:"source_kind,omitempty"`
	TTL          int    `json:"ttl"`
	Proxied      bool   `json:"proxied"`
	OwnedBy      string `json:"owned_by"`
	Enabled      bool   `json:"enabled"`
	VerifyNS     bool   `json:"verify_ns"`
	LastIP       string `json:"last_ip"`
	LastSync     string `json:"last_sync"`
	LastError    string `json:"last_error"`
	RemoteID     string `json:"remote_id"`
	NextRetryAt  string `json:"next_retry_at"`
	FailCount    int    `json:"fail_count"`
	Created      string `json:"created"`
	Updated      string `json:"updated"`
}

// RecordDraft 表示创建或编辑 DDNS 记录的期望配置（通过 Plan 预览后由 Apply 落库）。
type RecordDraft struct {
	Provider string `json:"provider"`
	Zone     string `json:"zone"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Source   string `json:"source"`
	TTL      int    `json:"ttl"`
	Proxied  bool   `json:"proxied"`
	Enabled  *bool  `json:"enabled"`
	VerifyNS bool   `json:"verify_ns"`
}

// RecordPlanRequest 为 POST /api/ddns/records/{id}/plan 的请求体。
type RecordPlanRequest struct {
	Action       string       `json:"action"` // sync | update | delete（默认 sync）
	DeleteRemote bool         `json:"delete_remote"`
	Draft        *RecordDraft `json:"draft,omitempty"`
}

// PlanPreview 为生成预览后返回给前端确认的完整计划对象。
type PlanPreview struct {
	PlanID            string           `json:"plan_id"`
	Action            string           `json:"action"`
	RecordID          string           `json:"record_id,omitempty"`
	ExpiresAt         time.Time        `json:"expires_at"`
	DesiredIP         string           `json:"desired_ip,omitempty"`
	DeleteRemote      bool             `json:"delete_remote,omitempty"`
	OverwriteExisting bool             `json:"overwrite_existing,omitempty"`
	ExistingRemote    *provider.Record `json:"existing_remote,omitempty"`
	Plan              *reconcile.Plan  `json:"plan"`
	Draft             *RecordDraft     `json:"draft,omitempty"`
}

// ApplyResponse 为 POST /api/ddns/plans/{id}/apply 的响应结果。
type ApplyResponse struct {
	Success            bool                     `json:"success"`
	Action             string                   `json:"action"`
	Record             *RecordDTO               `json:"record,omitempty"`
	DeletedRecordID    string                   `json:"deleted_record_id,omitempty"`
	Result             *reconcile.Result        `json:"result"`
	LocalPersistFailed bool                     `json:"local_persist_failed,omitempty"`
	ManualActions      []reconcile.ManualAction `json:"manual_actions,omitempty"`
	Warnings           []string                 `json:"warnings,omitempty"`
	NSVerified         *bool                    `json:"ns_verified,omitempty"`
}

// SyncResponse 为 POST /api/ddns/records/{id}/sync 的响应结果。
type SyncResponse struct {
	Changed    bool              `json:"changed"`
	Record     *RecordDTO        `json:"record"`
	Result     *reconcile.Result `json:"result,omitempty"`
	Warnings   []string          `json:"warnings,omitempty"`
	NSVerified *bool             `json:"ns_verified,omitempty"`
}

// OwnedRecordKey 唯一标识一条受外部所有者托管的 DNS 记录（M3d §3）。
type OwnedRecordKey struct {
	ProviderID string `json:"provider_id"`
	Zone       string `json:"zone"`
	Name       string `json:"name"`
	Type       string `json:"type"`
}

// OwnedRecordSpec 描述外部所有者（如 exposure:<id>）声明的一条期望 DNS 记录（M3d §3 / A2）。
type OwnedRecordSpec struct {
	ProviderID       string `json:"provider_id"`
	Zone             string `json:"zone"`
	Name             string `json:"name"`
	Type             string `json:"type"`                         // A | AAAA
	SourceKind       string `json:"source_kind"`                  // static | interface | existing
	StaticIP         string `json:"static_ip,omitempty"`          // SourceKind=static 时必填
	ExistingSourceID string `json:"existing_source_id,omitempty"` // SourceKind=existing 时引用未托管的 ip_source
	TTL              int    `json:"ttl"`
	Proxied          bool   `json:"proxied"`
	VerifyNS         bool   `json:"verify_ns"`
}

// ChangeState 存储在 reconcile.Change.Before / After 中的完整远端记录状态。
// 当 Owner 非空时，ddns.ApplyChange / RevertChange 同步维护本地 dns_records 与 owned ip_sources。
type ChangeState struct {
	ProviderID       string           `json:"provider_id"`
	ProviderType     string           `json:"provider_type"`
	Zone             string           `json:"zone"`
	Name             string           `json:"name"`
	Type             string           `json:"type"`
	Value            string           `json:"value"`
	TTL              int              `json:"ttl"`
	Proxied          bool             `json:"proxied,omitempty"`
	RemoteID         string           `json:"remote_id,omitempty"`
	Owner            string           `json:"owner,omitempty"`
	SourceKind       string           `json:"source_kind,omitempty"`
	StaticIP         string           `json:"static_ip,omitempty"`
	ExistingSourceID string           `json:"existing_source_id,omitempty"`
	VerifyNS         bool             `json:"verify_ns,omitempty"`
	LocalRecordID    string           `json:"local_record_id,omitempty"`
	ExistingRemote   *provider.Record `json:"existing_remote,omitempty"` // M3d B1: 用户显式确认覆盖的远端未纳管记录快照
}
