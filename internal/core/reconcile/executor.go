package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/redact"
)

const (
	// DefaultRollbackTimeout 为回滚阶段使用的独立超时时间。
	DefaultRollbackTimeout = 30 * time.Second
)

var (
	// ErrInvalidPlan 表示传入的 Plan 为空或结构非法。
	ErrInvalidPlan = errors.New("invalid reconcile plan")
	// ErrInvalidOp 表示 Change.Op 取值不在允许范围内。
	ErrInvalidOp = errors.New("invalid reconcile change op")
	// ErrModuleNotRegistered 表示 Plan 引用了尚未注册的模块。
	ErrModuleNotRegistered = errors.New("reconcile module not registered")
	// ErrModuleAlreadyRegistered 表示重复注册同名模块。
	ErrModuleAlreadyRegistered = errors.New("reconcile module already registered")
)

// Executor 持有注册的模块（StepApplier / Module），负责校验、按序执行 Plan 并在失败或取消时逆序回滚，同时写入审计日志。
type Executor struct {
	mu              sync.RWMutex
	modules         map[string]StepApplier
	audit           audit.Recorder
	logger          *slog.Logger
	rollbackTimeout time.Duration
}

// Option 配置 Executor 可选参数。
type Option func(*Executor)

// WithLogger 注入日志记录器（供审计写入失败等路径记录告警）。
func WithLogger(logger *slog.Logger) Option {
	return func(e *Executor) {
		if logger != nil {
			e.logger = logger
		}
	}
}

// NewExecutor 创建 Reconciler 执行器。
func NewExecutor(recorder audit.Recorder, opts ...Option) *Executor {
	e := &Executor{
		modules:         make(map[string]StepApplier),
		audit:           recorder,
		logger:          slog.Default(),
		rollbackTimeout: DefaultRollbackTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e
}

// Register 注册模块（StepApplier 或完整 Module）供 Executor 按 Change.Module 路由调用。
func (e *Executor) Register(m StepApplier) error {
	if m == nil {
		return errors.New("module must not be nil")
	}
	name := strings.TrimSpace(m.Name())
	if name == "" {
		return errors.New("module name must not be empty")
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if _, exists := e.modules[name]; exists {
		return fmt.Errorf("%w: %s", ErrModuleAlreadyRegistered, name)
	}
	e.modules[name] = m
	return nil
}

// ExecuteOptions 控制 Executor.ExecuteWithOptions 的执行与回滚行为。
type ExecuteOptions struct {
	// NoRollback 禁止在步骤失败或上下文取消时触发逆序回滚（用于启动拆除补偿等单向拆除场景）。
	NoRollback bool
	// SkipRollbackWhen 若非空且在执行失败后返回 true，则跳过逆序回滚；返回 false 时按默认策略逆序回滚。
	SkipRollbackWhen func() bool
	// PreStepWarnings 为指定步骤索引预置结构化告警（如 OpNoop 在前置校验阶段产生的告警），
	// 确保返回结果与 Executor 写入的 reconcile.execute 审计记录均包含该告警。
	PreStepWarnings map[int][]StepWarning
}

// Execute 校验并按顺序执行 Plan 中的每一步变更。
// 执行前先整体校验所有步骤的 Op 合法性与模块注册情况；
// 任一步失败或 ctx 取消时，停止执行后续步骤，并使用脱离原取消状态的独立超时上下文按逆序回滚：
// - 失败的那一步（可能已部分生效）若可回滚则最先回滚，若不可回滚则记入 ManualActions；
// - 随后按逆序回滚此前已成功执行的步骤。
func (e *Executor) Execute(ctx context.Context, actor string, p *Plan) (*Result, error) {
	return e.ExecuteWithOptions(ctx, actor, p, ExecuteOptions{})
}

// ExecuteWithOptions 按给定选项执行 Plan，支持在单向拆除或收缩中止场景下跳过逆序回滚并仍写入审计日志。
func (e *Executor) ExecuteWithOptions(ctx context.Context, actor string, p *Plan, opts ExecuteOptions) (*Result, error) {
	if p == nil {
		return nil, ErrInvalidPlan
	}

	res := &Result{
		PlanID: p.ID,
		Source: p.Source,
		Steps:  make([]StepResult, len(p.Changes)),
	}
	for i, c := range p.Changes {
		res.Steps[i] = StepResult{
			Change: stripChangePayload(c),
			Status: StatusSkipped,
		}
	}

	// 1. 执行前整体校验 Op 取值与模块注册。
	if err := validateChanges(p.Changes); err != nil {
		res.Err = err
		e.writeAudit(ctx, actor, p, res)
		return res, err
	}
	resolvedMods, err := e.resolveModules(p.Changes)
	if err != nil {
		res.Err = err
		e.writeAudit(ctx, actor, p, res)
		return res, err
	}

	// 2. 顺序执行每一步变更。
	appliedIndices, failedIdx, execErr := executePlanSteps(ctx, p, opts, resolvedMods, res)
	if execErr == nil {
		res.Success = true
		e.writeAudit(ctx, actor, p, res)
		return res, nil
	}

	// 单向拆除或满足调用方指定的跳过条件（如关停中止收缩任务）时跳过逆序回滚，避免反向重建已删除的资源，同时仍使用独立上下文记录审计。
	if opts.NoRollback || (opts.SkipRollbackWhen != nil && opts.SkipRollbackWhen()) {
		res.Err = execErr
		auditCtx, auditCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer auditCancel()
		e.writeAudit(auditCtx, actor, p, res)
		return res, res.Err
	}

	// 3. 触发逆序回滚：使用 context.WithoutCancel 搭配独立超时，避免原 ctx 取消导致回滚立即失败。
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.rollbackTimeout)
	defer cancel()

	rollbackErrs := rollbackExecutedSteps(rollbackCtx, p, resolvedMods, appliedIndices, failedIdx, res)
	if len(rollbackErrs) > 0 {
		res.Err = errors.Join(append([]error{execErr}, rollbackErrs...)...)
	} else {
		res.Err = execErr
	}

	e.writeAudit(rollbackCtx, actor, p, res)
	return res, res.Err
}

func executePlanSteps(
	ctx context.Context,
	p *Plan,
	opts ExecuteOptions,
	resolvedMods []StepApplier,
	res *Result,
) (appliedIndices []int, failedIdx int, execErr error) {
	failedIdx = -1
	for i, c := range p.Changes {
		if err := ctx.Err(); err != nil {
			execErr = fmt.Errorf("plan execution canceled before step %d (%s): %w", i, c.Target, err)
			break
		}

		if len(opts.PreStepWarnings) > 0 {
			if preWarns := opts.PreStepWarnings[i]; len(preWarns) > 0 {
				for _, w := range preWarns {
					res.Steps[i].WarningCodes = append(res.Steps[i].WarningCodes, StepWarning{
						Code:   w.Code,
						Params: sanitizeParams(w.Params),
					})
				}
			}
		}

		if c.Op == OpNoop {
			res.Steps[i].Status = StatusApplied
			continue
		}

		rec := &stepRecorder{}
		stepCtx := withStepRecorder(ctx, rec)
		if err := resolvedMods[i].ApplyChange(stepCtx, c); err != nil {
			if errors.Is(err, ErrStepSkipped) {
				res.Steps[i].Status = StatusSkipped
				res.Steps[i].Warnings = rec.warnings
				res.Steps[i].WarningCodes = append(res.Steps[i].WarningCodes, rec.warningCodes...)
				res.Steps[i].Detail = rec.detail
				continue
			}
			res.Steps[i].Status = StatusFailed
			res.Steps[i].Error = redact.TextWithKey(nil, err.Error())
			if code, params, ok := ExtractCodedError(err); ok {
				res.Steps[i].ErrorCode = code
				res.Steps[i].ErrorParams = params
			}
			res.Steps[i].Warnings = rec.warnings
			res.Steps[i].WarningCodes = append(res.Steps[i].WarningCodes, rec.warningCodes...)
			res.Steps[i].Detail = rec.detail
			failedIdx = i
			execErr = fmt.Errorf("apply step %d (%s/%s): %w", i, c.Module, c.Target, err)
			break
		}

		res.Steps[i].Status = StatusApplied
		res.Steps[i].Warnings = rec.warnings
		res.Steps[i].WarningCodes = append(res.Steps[i].WarningCodes, rec.warningCodes...)
		res.Steps[i].Detail = rec.detail
		appliedIndices = append(appliedIndices, i)
	}
	return appliedIndices, failedIdx, execErr
}

func rollbackExecutedSteps(
	rollbackCtx context.Context,
	p *Plan,
	resolvedMods []StepApplier,
	appliedIndices []int,
	failedIdx int,
	res *Result,
) []error {
	var rollbackErrs []error

	// 若某一步在 ApplyChange 中返回错误，该步可能已部分生效，必须最先回滚（或提示人工处理）。
	if failedIdx >= 0 {
		c := p.Changes[failedIdx]
		if !c.Reversible {
			res.ManualActions = append(res.ManualActions, ManualAction{
				Change: stripChangePayload(c),
				Reason: "step failed during apply and is not reversible; partial changes may remain and require manual intervention",
				Code:   "reconcile.manual_irreversible_failed",
			})
		} else if err := resolvedMods[failedIdx].RevertChange(rollbackCtx, c); err != nil {
			recordRevertFailure(res, failedIdx, c, "rollback of failed step failed: %s", err)
			rollbackErrs = append(rollbackErrs, fmt.Errorf("revert failed step %d (%s/%s): %w", failedIdx, c.Module, c.Target, err))
		} else {
			res.Steps[failedIdx].Status = StatusReverted
		}
	}

	// 再按逆序回滚之前已成功的步骤。
	for j := len(appliedIndices) - 1; j >= 0; j-- {
		idx := appliedIndices[j]
		c := p.Changes[idx]

		if !c.Reversible {
			res.ManualActions = append(res.ManualActions, ManualAction{
				Change: stripChangePayload(c),
				Reason: "step is not reversible; manual intervention required",
				Code:   "reconcile.manual_irreversible",
			})
			continue
		}

		if err := resolvedMods[idx].RevertChange(rollbackCtx, c); err != nil {
			recordRevertFailure(res, idx, c, "rollback failed: %s", err)
			rollbackErrs = append(rollbackErrs, fmt.Errorf("revert step %d (%s/%s): %w", idx, c.Module, c.Target, err))
			continue
		}

		res.Steps[idx].Status = StatusReverted
	}
	return rollbackErrs
}

func recordRevertFailure(res *Result, idx int, c Change, reasonFormat string, err error) {
	redactedErr := redact.TextWithKey(nil, err.Error())
	res.Steps[idx].Status = StatusRevertFailed
	res.Steps[idx].RollbackError = redactedErr
	ma := ManualAction{
		Change: stripChangePayload(c),
		Reason: fmt.Sprintf(reasonFormat, redactedErr),
	}
	if code, params, ok := ExtractCodedError(err); ok {
		ma.Code = code
		ma.Params = params
	}
	res.ManualActions = append(res.ManualActions, ma)
}

func stripChangePayload(c Change) Change {
	c.Payload = nil
	return c
}

func validateChanges(changes []Change) error {
	for i, c := range changes {
		if !IsValidOp(c.Op) {
			return fmt.Errorf("%w: step %d (%s) has unsupported op %q", ErrInvalidOp, i, c.Target, c.Op)
		}
	}
	return nil
}

func (e *Executor) resolveModules(changes []Change) ([]StepApplier, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	resolved := make([]StepApplier, len(changes))
	var missing []string
	seenMissing := make(map[string]struct{})

	for i, c := range changes {
		name := strings.TrimSpace(c.Module)
		if name == "" {
			return nil, fmt.Errorf("%w: step %d (%s) has empty module name", ErrModuleNotRegistered, i, c.Target)
		}
		mod, ok := e.modules[name]
		if !ok {
			if _, dup := seenMissing[name]; !dup {
				seenMissing[name] = struct{}{}
				missing = append(missing, name)
			}
			continue
		}
		resolved[i] = mod
	}

	if len(missing) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrModuleNotRegistered, strings.Join(missing, ", "))
	}
	return resolved, nil
}

func (e *Executor) writeAudit(ctx context.Context, actor string, p *Plan, res *Result) {
	if e.audit == nil {
		return
	}

	auditResult := audit.ResultOK
	if !res.Success {
		auditResult = audit.ResultError
	}

	stepSummary := make([]map[string]any, 0, len(res.Steps))
	for _, st := range res.Steps {
		entry := map[string]any{
			"module": st.Change.Module,
			"target": st.Change.Target,
			"op":     st.Change.Op,
			"status": string(st.Status),
		}
		if st.Error != "" {
			entry["error"] = st.Error
		}
		if st.ErrorCode != "" {
			entry["error_code"] = st.ErrorCode
		}
		if st.RollbackError != "" {
			entry["rollback_error"] = st.RollbackError
		}
		if len(st.Warnings) > 0 {
			entry["warnings"] = st.Warnings
		}
		if len(st.WarningCodes) > 0 {
			entry["warning_codes"] = st.WarningCodes
		}
		if len(st.Detail) > 0 {
			entry["detail"] = st.Detail
		}
		stepSummary = append(stepSummary, entry)
	}

	detail := map[string]any{
		"plan_id":        p.ID,
		"source":         p.Source,
		"steps":          stepSummary,
		"manual_actions": len(res.ManualActions),
	}
	if res.Err != nil {
		detail["error"] = res.Err.Error()
	}

	target := p.Source
	if target == "" {
		target = p.ID
	}

	// 使用脱离取消的上下文保证审计记录在取消场景下也能落盘。
	auditCtx := context.WithoutCancel(ctx)
	audit.RecordOrWarn(auditCtx, e.audit, e.logger, audit.Event{
		Actor:  actor,
		Action: audit.ActionReconcileExecute,
		Target: target,
		Result: auditResult,
		Detail: detail,
	})
}
