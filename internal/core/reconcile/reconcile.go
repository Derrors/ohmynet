// Package reconcile 定义声明式变更计划（Plan）与统一执行回滚引擎（Executor）。
package reconcile

import "context"

const (
	OpCreate = "create"
	OpUpdate = "update"
	OpDelete = "delete"
	OpNoop   = "noop"
)

// IsValidOp 检查变更动作 op 是否为受支持的值。
func IsValidOp(op string) bool {
	switch op {
	case OpCreate, OpUpdate, OpDelete, OpNoop:
		return true
	default:
		return false
	}
}

// StepStatus 表示单条变更在一次 Plan 执行中的最终状态。
type StepStatus string

const (
	StatusApplied      StepStatus = "applied"
	StatusFailed       StepStatus = "failed"
	StatusReverted     StepStatus = "reverted"
	StatusRevertFailed StepStatus = "revert_failed"
	StatusSkipped      StepStatus = "skipped"
)

// Change 描述单个目标资源上的一步原子变更。
type Change struct {
	// Module 指定负责执行与回滚该步骤的模块名，Executor 按此字段路由（不解析 Target 前缀）。
	Module string `json:"module"`
	// Target 描述目标资源（如 "dns:cloudflare:nas.example.com/AAAA"），仅用于展示与审计。
	Target string `json:"target"`
	// Op 为变更动作：create | update | delete | noop。
	Op string `json:"op"`
	// Before 记录变更前的原状态，供 RevertChange 恢复。
	Before any `json:"before,omitempty"`
	// After 记录变更后的目标状态。
	After any `json:"after,omitempty"`
	// Reversible 表示该步骤是否支持自动回滚。
	Reversible bool `json:"reversible"`
}

// Plan 表示由单个模块或聚合编排（如 Exposure）生成的有序变更计划。
type Plan struct {
	ID      string   `json:"id"`
	Source  string   `json:"source"`
	Changes []Change `json:"changes"`
	Warns   []string `json:"warns,omitempty"`
}

// StepResult 记录 Plan 中单一步骤的执行与回滚结果。
type StepResult struct {
	Change        Change         `json:"change"`
	Status        StepStatus     `json:"status"`
	Error         string         `json:"error,omitempty"`
	RollbackError string         `json:"rollback_error,omitempty"`
	Warnings      []string       `json:"warnings,omitempty"`
	Detail        map[string]any `json:"detail,omitempty"`
}

type stepRecorder struct {
	warnings []string
	detail   map[string]any
}

type stepRecorderKey struct{}

// withStepRecorder 在执行单步变更时绑定上下文记录器，供模块向 StepResult 报告非致命告警与摘要。
func withStepRecorder(ctx context.Context, rec *stepRecorder) context.Context {
	return context.WithValue(ctx, stepRecorderKey{}, rec)
}

// AddStepWarning 在 ApplyChange 执行期间向当前 StepResult 追加一条非致命告警（如策略组选择恢复失败）。
func AddStepWarning(ctx context.Context, warning string) {
	if ctx == nil || warning == "" {
		return
	}
	if rec, ok := ctx.Value(stepRecorderKey{}).(*stepRecorder); ok && rec != nil {
		rec.warnings = append(rec.warnings, warning)
	}
}

// SetStepDetail 在 ApplyChange 执行期间向当前 StepResult 附加结构化摘要字段（严禁写入密文或配置正文）。
func SetStepDetail(ctx context.Context, key string, value any) {
	if ctx == nil || key == "" {
		return
	}
	if rec, ok := ctx.Value(stepRecorderKey{}).(*stepRecorder); ok && rec != nil {
		if rec.detail == nil {
			rec.detail = make(map[string]any)
		}
		rec.detail[key] = value
	}
}

// ManualAction 表示回滚过程中无法自动恢复、需要人工处理的步骤。
type ManualAction struct {
	Change Change `json:"change"`
	Reason string `json:"reason"`
}

// Result 表示一次 Plan 执行的完整结果。
type Result struct {
	PlanID        string         `json:"plan_id"`
	Source        string         `json:"source"`
	Success       bool           `json:"success"`
	Steps         []StepResult   `json:"steps"`
	ManualActions []ManualAction `json:"manual_actions,omitempty"`
	Err           error          `json:"-"`
}

// Module 定义接入 Reconciler 的业务模块接口。
// 模块不直接提供整份 Plan 的 Apply：执行、逆序回滚和审计统一由 Executor 负责。
//
// 安全约定：所有方法返回的 error 文本可能被持久化到审计日志 detail 中，
// 实现者必须确保错误信息中绝不包含任何密钥、token、密码或敏感凭据明文。
type Module interface {
	// Name 返回模块唯一名称，用于 Executor 路由。
	Name() string
	// Plan 根据期望状态生成变更计划（只读，不修改外部系统）。
	Plan(ctx context.Context, desired any) (*Plan, error)
	// Observe 观测外部系统实际状态，用于漂移检测。
	Observe(ctx context.Context) (any, error)
	// ApplyChange 执行单条变更。实现必须满足幂等性（重复执行同一变更不产生副作用）。
	ApplyChange(ctx context.Context, c Change) error
	// RevertChange 依据 c.Before 回滚已执行或部分生效的单条变更。实现必须满足幂等性。
	RevertChange(ctx context.Context, c Change) error
}
