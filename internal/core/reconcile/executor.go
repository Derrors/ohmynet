package reconcile

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
)

const (
	// DefaultRollbackTimeout 为回滚阶段使用的独立超时时间。
	DefaultRollbackTimeout = 30 * time.Second
)

var (
	// ErrInvalidPlan 表示传入的 Plan 为空或结构非法。
	ErrInvalidPlan = errors.New("invalid reconcile plan")
	// ErrModuleNotRegistered 表示 Plan 引用了尚未注册的模块。
	ErrModuleNotRegistered = errors.New("reconcile module not registered")
	// ErrModuleAlreadyRegistered 表示重复注册同名模块。
	ErrModuleAlreadyRegistered = errors.New("reconcile module already registered")
)

// Executor 持有注册的模块，负责校验、按序执行 Plan 并在失败或取消时逆序回滚，同时写入审计日志。
type Executor struct {
	mu              sync.RWMutex
	modules         map[string]Module
	audit           audit.Recorder
	rollbackTimeout time.Duration
}

// Option 配置 Executor 可选参数。
type Option func(*Executor)

// WithRollbackTimeout 设置回滚阶段独立超时时间。
func WithRollbackTimeout(d time.Duration) Option {
	return func(e *Executor) {
		if d > 0 {
			e.rollbackTimeout = d
		}
	}
}

// NewExecutor 创建 Reconciler 执行器。
func NewExecutor(recorder audit.Recorder, opts ...Option) *Executor {
	e := &Executor{
		modules:         make(map[string]Module),
		audit:           recorder,
		rollbackTimeout: DefaultRollbackTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e
}

// Register 注册模块供 Executor 按 Change.Module 路由调用。
func (e *Executor) Register(m Module) error {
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

// Execute 校验并按顺序执行 Plan 中的每一步变更。
// 执行前先校验所有引用模块均已注册；任一步失败或 ctx 取消时，停止执行后续步骤，
// 并使用脱离原取消状态的独立超时上下文，按逆序回滚已成功且 Reversible=true 的步骤。
func (e *Executor) Execute(ctx context.Context, actor string, p *Plan) (*Result, error) {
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
			Change: c,
			Status: StatusSkipped,
		}
	}

	// 1. 执行前整体校验所有步骤涉及的模块是否均已注册。
	resolvedMods, err := e.resolveModules(p.Changes)
	if err != nil {
		res.Err = err
		e.writeAudit(ctx, actor, p, res)
		return res, err
	}

	// 2. 顺序执行每一步变更。
	var appliedIndices []int
	var execErr error

	for i, c := range p.Changes {
		if err := ctx.Err(); err != nil {
			execErr = fmt.Errorf("plan execution canceled before step %d (%s): %w", i, c.Target, err)
			break
		}

		if c.Op == OpNoop {
			res.Steps[i].Status = StatusApplied
			continue
		}

		if err := resolvedMods[i].ApplyChange(ctx, c); err != nil {
			res.Steps[i].Status = StatusFailed
			res.Steps[i].Error = err.Error()
			execErr = fmt.Errorf("apply step %d (%s/%s): %w", i, c.Module, c.Target, err)
			break
		}

		res.Steps[i].Status = StatusApplied
		appliedIndices = append(appliedIndices, i)
	}

	// 若最后一步成功返回期间 ctx 刚好被取消且未全部完成，上面循环下一轮会捕获；
	// 若全部步骤已执行完但没有失败，则直接成功返回。
	if execErr == nil {
		res.Success = true
		e.writeAudit(ctx, actor, p, res)
		return res, nil
	}

	// 3. 触发逆序回滚：使用 context.WithoutCancel 搭配独立超时，避免原 ctx 取消导致回滚立即失败。
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.rollbackTimeout)
	defer cancel()

	var rollbackErrs []error
	for j := len(appliedIndices) - 1; j >= 0; j-- {
		idx := appliedIndices[j]
		c := p.Changes[idx]

		if !c.Reversible {
			res.ManualActions = append(res.ManualActions, ManualAction{
				Change: c,
				Reason: "step is not reversible; manual intervention required",
			})
			continue
		}

		if err := resolvedMods[idx].RevertChange(rollbackCtx, c); err != nil {
			res.Steps[idx].Status = StatusRevertFailed
			res.Steps[idx].RollbackError = err.Error()
			res.ManualActions = append(res.ManualActions, ManualAction{
				Change: c,
				Reason: fmt.Sprintf("rollback failed: %v", err),
			})
			rollbackErrs = append(rollbackErrs, fmt.Errorf("revert step %d (%s/%s): %w", idx, c.Module, c.Target, err))
			continue
		}

		res.Steps[idx].Status = StatusReverted
	}

	if len(rollbackErrs) > 0 {
		res.Err = errors.Join(append([]error{execErr}, rollbackErrs...)...)
	} else {
		res.Err = execErr
	}

	e.writeAudit(rollbackCtx, actor, p, res)
	return res, res.Err
}

func (e *Executor) resolveModules(changes []Change) ([]Module, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	resolved := make([]Module, len(changes))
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
		if st.RollbackError != "" {
			entry["rollback_error"] = st.RollbackError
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
	_ = e.audit.Record(auditCtx, audit.Event{
		Actor:  actor,
		Action: audit.ActionReconcileExecute,
		Target: target,
		Result: auditResult,
		Detail: detail,
	})
}
