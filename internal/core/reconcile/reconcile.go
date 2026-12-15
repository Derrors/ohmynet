// Package reconcile 定义声明式变更计划（Plan）与统一执行回滚引擎（Executor）。
package reconcile

import (
	"context"
	"errors"

	"github.com/Derrors/ohmynet/internal/core/redact"
)

// ErrStepSkipped 可由模块在 ApplyChange 中返回，表示重检后该步骤无需执行（例如调度器发现证书已被并发续签）。
// Executor 将该步骤标记为 StatusSkipped（不会记为 StatusApplied，也不会触发失败或回滚）。
var ErrStepSkipped = errors.New("reconcile step skipped")

// StepWarning 表示结构化的单步执行告警（告警码 + 插值参数），供前端按语言翻译（R3 / C11）。
type StepWarning struct {
	Code   string         `json:"code"`
	Params map[string]any `json:"params,omitempty"`
}

// CodedError 由模块返回，用于为步骤错误或 ManualAction 附加可供前端翻译的结构化错误码与参数（R3）。
type CodedError interface {
	error
	ErrorCode() string
	ErrorParams() map[string]any
}

type codedError struct {
	err    error
	code   string
	params map[string]any
}

func (e *codedError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return e.code
}

func (e *codedError) Unwrap() error { return e.err }

func (e *codedError) ErrorCode() string { return e.code }

func (e *codedError) ErrorParams() map[string]any { return e.params }

// WrapCodedError 将错误包装为携带结构化错误码与参数的 CodedError（保留 errors.Is / errors.As 链），
// 并在写入参数前统一做凭据脱敏。
func WrapCodedError(err error, code string, params map[string]any) error {
	return &codedError{err: err, code: code, params: sanitizeParams(params)}
}

// ExtractCodedError 从错误链中提取结构化错误码与已做凭据脱敏的参数副本。
func ExtractCodedError(err error) (string, map[string]any, bool) {
	var ce CodedError
	if errors.As(err, &ce) && ce.ErrorCode() != "" {
		return ce.ErrorCode(), sanitizeParams(ce.ErrorParams()), true
	}
	return "", nil, false
}

func sanitizeParams(params map[string]any) map[string]any {
	if len(params) == 0 {
		return nil
	}
	out := make(map[string]any, len(params))
	for k, v := range params {
		out[k] = sanitizeValue(v)
	}
	return out
}

func sanitizeValue(v any) any {
	switch x := v.(type) {
	case string:
		return redact.TextWithKey(nil, x)
	case []string:
		cp := make([]string, len(x))
		for i, item := range x {
			cp[i] = redact.TextWithKey(nil, item)
		}
		return cp
	case []any:
		cp := make([]any, len(x))
		for i, item := range x {
			cp[i] = sanitizeValue(item)
		}
		return cp
	case map[string]any:
		return sanitizeParams(x)
	default:
		return v
	}
}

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
	// Payload 保存仅在内存中传递给 ApplyChange/RevertChange 的运行时执行载荷（如待写入配置字节或计划上下文），
	// 严禁 JSON 序列化，且 Executor 会在写入 StepResult / ManualAction 前清空该字段，避免泄露到 API 或审计日志。
	Payload map[string]any `json:"-"`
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
	ErrorCode     string         `json:"error_code,omitempty"`
	ErrorParams   map[string]any `json:"error_params,omitempty"`
	RollbackError string         `json:"rollback_error,omitempty"`
	Warnings      []string       `json:"warnings,omitempty"`
	WarningCodes  []StepWarning  `json:"warning_codes,omitempty"`
	Detail        map[string]any `json:"detail,omitempty"`
}

type stepRecorder struct {
	warnings     []string
	warningCodes []StepWarning
	detail       map[string]any
}

type stepRecorderKey struct{}

// withStepRecorder 在执行单步变更时绑定上下文记录器，供模块向 StepResult 报告非致命告警与摘要。
func withStepRecorder(ctx context.Context, rec *stepRecorder) context.Context {
	return context.WithValue(ctx, stepRecorderKey{}, rec)
}

// AddStepWarning 在 ApplyChange 执行期间向当前 StepResult 追加一条纯文本非致命告警（自动脱敏凭据）。
func AddStepWarning(ctx context.Context, warning string) {
	if ctx == nil || warning == "" {
		return
	}
	if rec, ok := ctx.Value(stepRecorderKey{}).(*stepRecorder); ok && rec != nil {
		rec.warnings = append(rec.warnings, redact.TextWithKey(nil, warning))
	}
}

// AddStepWarningCode 在 ApplyChange 执行期间向当前 StepResult 追加一条结构化非致命告警（R3 / C11，参数自动脱敏）。
func AddStepWarningCode(ctx context.Context, code string, params map[string]any) {
	if ctx == nil || code == "" {
		return
	}
	if rec, ok := ctx.Value(stepRecorderKey{}).(*stepRecorder); ok && rec != nil {
		rec.warningCodes = append(rec.warningCodes, StepWarning{
			Code:   code,
			Params: sanitizeParams(params),
		})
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
	Change Change         `json:"change"`
	Reason string         `json:"reason"`
	Code   string         `json:"code,omitempty"`
	Params map[string]any `json:"params,omitempty"`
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

// StepApplier 定义接入 Reconciler 执行器的最小步骤执行契约。
// 仅在聚合 Plan（如 Exposure）中执行单步变更与回滚的模块（如 ingress、tunnel、port_mapping）直接实现本接口即可，
// 无需伪造返回运行时错误的空壳 Plan 方法。
//
// 安全约定：所有方法返回的 error 文本可能被持久化到审计日志 detail 中，
// 实现者必须确保错误信息中绝不包含任何密钥、token、密码或敏感凭据明文。
type StepApplier interface {
	// Name 返回模块唯一名称，用于 Executor 路由。
	Name() string
	// ApplyChange 执行单条变更。实现必须满足幂等性（重复执行同一变更不产生副作用）。
	ApplyChange(ctx context.Context, c Change) error
	// RevertChange 依据 c.Before 回滚已执行或部分生效的单条变更。实现必须满足幂等性。
	RevertChange(ctx context.Context, c Change) error
}

// Module 定义支持独立声明式 Plan 生成与步骤执行的完整 Reconciler 业务模块接口。
// 模块不直接提供整份 Plan 的 Apply：执行、逆序回滚和审计统一由 Executor 负责。
type Module interface {
	StepApplier
	// Plan 根据期望状态生成变更计划（只读，不修改外部系统）。
	Plan(ctx context.Context, desired any) (*Plan, error)
}
