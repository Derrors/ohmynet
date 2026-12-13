// Package managedspec 定义跨模块共享的 mihomo 托管配置值类型与同步契约（零 PocketBase / YAML 依赖），
// 使 agent、tunnel、exposure 等业务模块无需导入 internal/mihomo/managed 即可声明托管条目。
package managedspec

import "context"

const (
	// 托管条目类型枚举。
	KindRuleDirect   = "rule_direct"
	KindFakeIPFilter = "fake_ip_filter"
	KindRouteExclude = "route_exclude"
)

// WarningItem 表示带告警码与参数的结构化告警（供前端按 locale 翻译）。
type WarningItem struct {
	Code   string         `json:"code"`
	Params map[string]any `json:"params,omitempty"`
}

// OwnerEntrySpec 描述由外部模块（如 tunnel 的 frp_server:<id> 或 exposure:<id>）声明的一条期望托管条目。
type OwnerEntrySpec struct {
	Kind  string
	Value string
	Note  string
}

// OwnerSyncInstanceResult 描述单个受管 mihomo 实例同步外部所有者条目后的结果。
type OwnerSyncInstanceResult struct {
	InstanceID          string        `json:"instance_id"`
	InstanceName        string        `json:"instance_name"`
	Added               int           `json:"added"`
	Removed             int           `json:"removed"`
	SkippedConflict     int           `json:"skipped_conflict"`
	PlanID              string        `json:"plan_id,omitempty"`
	HasChanges          bool          `json:"has_changes"`
	AutoApplied         bool          `json:"auto_applied"`
	AutoApplySkipped    bool          `json:"auto_apply_skipped,omitempty"`
	AutoApplySkipReason string        `json:"auto_apply_skip_reason,omitempty"`
	Warnings            []WarningItem `json:"warnings,omitempty"`
	SyncError           string        `json:"sync_error,omitempty"`
	PlanError           string        `json:"plan_error,omitempty"`
	ApplyError          string        `json:"apply_error,omitempty"`
}

// OwnerSyncResult 汇总一次 OwnerSync 对全部 mihomo 实例的同步结果。
type OwnerSyncResult struct {
	Owner          string                    `json:"owner"`
	ManagedCount   int                       `json:"managed_count"`
	UnmanagedCount int                       `json:"unmanaged_count"`
	Instances      []OwnerSyncInstanceResult `json:"instances"`
}

// ManagedStatusInstance 描述单个 mihomo 实例的托管状态与待应用变更摘要。
type ManagedStatusInstance struct {
	InstanceID         string        `json:"instance_id"`
	InstanceName       string        `json:"instance_name"`
	ManageConfig       bool          `json:"manage_config"`
	AutoApplyOwned     bool          `json:"auto_apply_owned"`
	Enabled            bool          `json:"enabled"`
	HasPendingChanges  bool          `json:"has_pending_changes"`
	PendingChangeCount int           `json:"pending_change_count"`
	Warnings           []WarningItem `json:"warnings,omitempty"`
	Error              string        `json:"error,omitempty"`
}

// ManagedStatusSummary 汇总全局 mihomo 托管配置状态。
type ManagedStatusSummary struct {
	TotalInstances       int                     `json:"total_instances"`
	ManagedInstances     int                     `json:"managed_instances"`
	UnmanagedInstances   int                     `json:"unmanaged_instances"`
	PendingInstances     int                     `json:"pending_instances"`
	HasAnyPendingChanges bool                    `json:"has_any_pending_changes"`
	Instances            []ManagedStatusInstance `json:"instances"`
}

// OwnerEntryStatus 描述指定外部所有者（如 exposure:<id>）的期望托管条目在所有受管 mihomo 实例上的落库与生效状态。
type OwnerEntryStatus struct {
	Owner            string   `json:"owner"`
	ManagedInstances int      `json:"managed_instances"`
	SyncedInstances  int      `json:"synced_instances"`
	PendingInstances int      `json:"pending_instances"`
	MissingInstances []string `json:"missing_instances,omitempty"`
	ErrorInstances   []string `json:"error_instances,omitempty"`
}

// OwnerSyncer 抽象 mihomo 托管配置对外部所有者的同步与状态查询能力。
type OwnerSyncer interface {
	OwnerSync(ctx context.Context, actor, owner string, entries []OwnerEntrySpec) (*OwnerSyncResult, error)
}
