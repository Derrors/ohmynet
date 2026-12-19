package exposure

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/device"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func (s *Service) recordStartupRecoveryJob(exposureID, planID, status string, res *reconcile.Result, recoveryState, errMsg, startedAt, finishedAt string) {
	jobCol, err := s.app.FindCollectionByNameOrId(collections.CollectionExposureJobs)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("lookup exposure_jobs collection for startup recovery job failed",
				"exposure_id", exposureID,
				"error", err,
			)
		}
		return
	}
	if strings.TrimSpace(planID) == "" {
		planID = newRandomID("exprec_")
	}
	rec := core.NewRecord(jobCol)
	rec.Set("exposure", exposureID)
	rec.Set("plan_id", planID)
	rec.Set("action", PlanActionStartupRecovery)
	rec.Set("status", status)
	rec.Set("result_json", encodeJobResult(res, recoveryState))
	rec.Set("error", errMsg)
	rec.Set("actor", SystemActorExposure)
	rec.Set("started_at", startedAt)
	rec.Set("finished_at", finishedAt)
	if err := s.app.Save(rec); err != nil && s.logger != nil {
		s.logger.Warn("save startup recovery exposure job failed",
			"exposure_id", exposureID,
			"plan_id", planID,
			"status", status,
			"error", err,
		)
	}
}

func isPortMappingDisabledError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, device.ErrPortMappingDisabled) {
		return true
	}
	var pmErr *device.PortMappingError
	return errors.As(err, &pmErr) && pmErr != nil && pmErr.ReasonCode == device.ReasonPortMappingDisabled
}

// recoverInterruptedJobsOnStartup 在进程启动后异步恢复遗留的中断任务（不阻塞管理监听启动）：
//   - 收缩方向（delete、disable）：无论上次是正常停止还是崩溃中断，按模块当前记录重新生成拆除步骤并单向执行完
//     （失败或超时绝不反向重建已删资源，保持 interrupted 状态在下次启动继续重试）；
//   - 扩张方向（apply、enable）：从未生效（AppliedHostname 为空）按同样单向拆除规则撤掉半成品资源；
//     已生效过则保持现网状态不动，标记 manual_reconcile 与需要重新预览；
//   - 每个 Exposure 单独限时，并获取与用户 ApplyPlan 相同的 Exposure 锁后复核状态，避免并发竞争。
func (s *Service) recoverInterruptedJobsOnStartup(lifeCtx context.Context) {
	if lifeCtx == nil {
		lifeCtx = context.Background()
	}

	candidateSet := make(map[string]struct{})
	if jobCol, err := s.app.FindCollectionByNameOrId(collections.CollectionExposureJobs); err == nil {
		var running []*core.Record
		if qErr := s.app.RecordQuery(jobCol).
			Where(dbx.HashExp{"status": JobStatusRunning}).
			OrderBy("created DESC", "rowid DESC").
			All(&running); qErr == nil {
			for _, j := range running {
				candidateSet[strings.TrimSpace(j.GetString("exposure"))] = struct{}{}
			}
		}
	}

	if expCol, err := s.app.FindCollectionByNameOrId(collections.CollectionExposures); err == nil {
		var allExps []*core.Record
		if qErr := s.app.RecordQuery(expCol).All(&allExps); qErr == nil {
			for _, e := range allExps {
				if e.GetString("status") == StatusApplying {
					candidateSet[e.Id] = struct{}{}
					continue
				}
				if detail := decodeStatusDetail(e.GetString("status_detail")); detail != nil {
					if detail.RecoveryState == RecoveryStateInterrupted || detail.RecoveryState == RecoveryStateCompensationFailed {
						candidateSet[e.Id] = struct{}{}
					}
				}
			}
		}
	}

	compensatedAny := false
	for expID := range candidateSet {
		if lifeCtx.Err() != nil {
			break
		}
		if s.recoverSingleExposureOnStartup(lifeCtx, expID) {
			compensatedAny = true
		}
	}

	if compensatedAny {
		s.notifyOwnDomainsChanged()
	}
}

func (s *Service) recoverSingleExposureOnStartup(lifeCtx context.Context, expID string) bool {
	if lifeCtx.Err() != nil {
		return false
	}

	// 与用户发起的 ApplyPlan / UpdateExposure / DeleteExposure 共用同一把每 Exposure 锁，
	// 并在持锁后重新查询数据库状态与活跃任务，防止异步恢复与用户并发操作竞争。
	unlock := s.lockExposure(expID)
	defer unlock()

	if lifeCtx.Err() != nil {
		return false
	}

	s.jobsMu.Lock()
	activeJobID := s.activeJobs[expID]
	s.jobsMu.Unlock()
	if activeJobID != "" {
		return false
	}

	startedStr := s.now().UTC().Format(time.RFC3339)

	// 在锁内重新加载该 Exposure 的 running 任务与最近一条非启动恢复任务。
	runningJobs, latestNonRecoveryJob := s.loadExposureStartupRecoveryJobsLocked(expID)

	var expRec *core.Record
	if expID != "" {
		if rec, err := s.findExposureRecord(expID); err == nil {
			expRec = rec
		}
	}
	if expID == "" || expRec == nil {
		s.finalizeOrphanRunningJobsLocked(expID, runningJobs)
		return false
	}

	detail := decodeStatusDetail(expRec.GetString("status_detail"))
	if detail == nil {
		detail = &ExposureStatusDetail{}
	}
	hasRunning := len(runningJobs) > 0
	isApplying := expRec.GetString("status") == StatusApplying
	needsRetryInterrupted := detail.RecoveryState == RecoveryStateInterrupted || detail.RecoveryState == RecoveryStateCompensationFailed
	if !hasRunning && !isApplying {
		if !needsRetryInterrupted {
			// 已被并发用户操作处理完毕，直接跳过。
			return false
		}
		if s.clearStaleRecoveryStateIfFinishedLocked(expRec, detail, latestNonRecoveryJob) {
			return false
		}
	}

	action := resolveStartupRecoveryAction(runningJobs, detail, latestNonRecoveryJob)
	recorder := startupRecoveryRecorder{
		svc:         s,
		expID:       expRec.Id,
		runningJobs: runningJobs,
		startedStr:  startedStr,
	}

	wasNeverLive := strings.TrimSpace(detail.AppliedHostname) == ""
	contraction := isContractionAction(action)
	canCompensate := contraction || ((action == PlanActionApply || action == PlanActionEnable) && wasNeverLive)

	// 每个 Exposure 使用独立超时上下文，避免单个缓慢外部请求耗尽其他 Exposure 的恢复预算。
	expCtx, expCancel := s.newStartupRecoveryExpContext(lifeCtx)
	defer expCancel()

	auditCtx, auditCancel := context.WithTimeout(context.WithoutCancel(lifeCtx), 5*time.Second)
	defer auditCancel()

	if canCompensate {
		return s.runStartupCompensationLocked(expCtx, auditCtx, expRec, detail, action, contraction, recorder)
	}
	s.markStartupManualReconcileLocked(auditCtx, expRec, detail, action, recorder)
	return false
}

func (s *Service) loadExposureStartupRecoveryJobsLocked(expID string) ([]*core.Record, *core.Record) {
	var runningJobs []*core.Record
	var latestNonRecoveryJobs []*core.Record
	if jobCol, err := s.app.FindCollectionByNameOrId(collections.CollectionExposureJobs); err == nil {
		_ = s.app.RecordQuery(jobCol).
			Where(dbx.HashExp{"exposure": expID, "status": JobStatusRunning}).
			OrderBy("created DESC", "rowid DESC").
			All(&runningJobs)
		_ = s.app.RecordQuery(jobCol).
			Where(dbx.And(
				dbx.HashExp{"exposure": expID},
				dbx.Not(dbx.HashExp{"action": PlanActionStartupRecovery}),
			)).
			OrderBy("created DESC", "rowid DESC").
			Limit(1).
			All(&latestNonRecoveryJobs)
	}
	var latestNonRecoveryJob *core.Record
	if len(latestNonRecoveryJobs) > 0 {
		latestNonRecoveryJob = latestNonRecoveryJobs[0]
	}
	return runningJobs, latestNonRecoveryJob
}

func (s *Service) finalizeOrphanRunningJobsLocked(expID string, runningJobs []*core.Record) {
	if len(runningJobs) == 0 {
		return
	}
	const msg = "apply job interrupted by process restart; associated exposure no longer exists; check orphan resources"
	res := &reconcile.Result{
		ManualActions: []reconcile.ManualAction{{
			Change: reconcile.Change{Module: ModuleName, Target: expID},
			Reason: msg,
			Code:   "exposure.interrupted_manual_reconcile",
		}},
	}
	finishedStr := s.now().UTC().Format(time.RFC3339)
	for _, j := range runningJobs {
		s.finalizeJobRecord(j.Id, JobStatusFailed, res, RecoveryStateManualReconcile, msg, finishedStr)
	}
}

func (s *Service) clearStaleRecoveryStateIfFinishedLocked(expRec *core.Record, detail *ExposureStatusDetail, latestNonRecoveryJob *core.Record) bool {
	// 仅恢复“确实处于中断态”的任务：若最近一条业务任务已正常结束（非中断态），
	// 说明 Exposure 上的旧 recovery_state 已过时，清理旧标记但不触碰任何已结束任务记录。
	if latestNonRecoveryJob == nil {
		return false
	}
	latestDTO := jobRecordToDTO(latestNonRecoveryJob)
	if latestDTO.Status == JobStatusRunning ||
		latestDTO.RecoveryState == RecoveryStateInterrupted ||
		latestDTO.RecoveryState == RecoveryStateCompensationFailed {
		return false
	}
	detail.RecoveryState = ""
	detail.RecoveryHintCode = ""
	detail.InterruptedAction = ""
	if detail.NeedsReplan == "interrupted_apply" {
		detail.NeedsReplan = ""
	}
	expRec.Set("status_detail", encodeJSON(detail))
	_ = s.app.Save(expRec)
	return true
}

func resolveStartupRecoveryAction(runningJobs []*core.Record, detail *ExposureStatusDetail, latestNonRecoveryJob *core.Record) string {
	// 定位本次恢复对应的原始动作方向：优先取崩溃遗留的 running 任务，其次取持久化记录的 interrupted_action，最后回退到最近一条业务任务。
	if len(runningJobs) > 0 {
		return strings.TrimSpace(runningJobs[0].GetString("action"))
	}
	if strings.TrimSpace(detail.InterruptedAction) != "" {
		return strings.TrimSpace(detail.InterruptedAction)
	}
	if latestNonRecoveryJob != nil {
		return strings.TrimSpace(latestNonRecoveryJob.GetString("action"))
	}
	return ""
}

type startupRecoveryRecorder struct {
	svc         *Service
	expID       string
	runningJobs []*core.Record
	startedStr  string
}

// record 仅对崩溃时仍处于 running（从未结束）的任务调用 finalizeJobRecord；
// 已结束的任务记录绝不改写，而是新增一条 action=startup_recovery 的独立任务记录，保留原错误与原步骤结果。
func (r startupRecoveryRecorder) record(recoveryJobStatus string, res *reconcile.Result, recoveryState, runningJobErr, recoveryJobErr string) {
	finishedStr := r.svc.now().UTC().Format(time.RFC3339)
	if len(r.runningJobs) > 0 {
		for _, j := range r.runningJobs {
			r.svc.finalizeJobRecord(j.Id, JobStatusFailed, res, recoveryState, runningJobErr, finishedStr)
		}
		return
	}
	planID := ""
	if res != nil {
		planID = strings.TrimSpace(res.PlanID)
	}
	r.svc.recordStartupRecoveryJob(r.expID, planID, recoveryJobStatus, res, recoveryState, recoveryJobErr, r.startedStr, finishedStr)
}

func (s *Service) runStartupCompensationLocked(
	expCtx, auditCtx context.Context,
	expRec *core.Record,
	detail *ExposureStatusDetail,
	action string,
	contraction bool,
	recorder startupRecoveryRecorder,
) bool {
	teardownAction := PlanActionDisable
	if action == PlanActionDelete {
		teardownAction = PlanActionDelete
	}
	compRes, compErr := s.compensateInterruptedExposure(expCtx, expRec, teardownAction)
	if compErr != nil {
		if isPortMappingDisabledError(compErr) {
			s.handleStartupCompPortMappingDisabledLocked(auditCtx, expRec, detail, action, compRes, recorder)
			return false
		}
		s.handleStartupCompFailedLocked(auditCtx, expRec, detail, action, contraction, compRes, compErr, recorder)
		return false
	}
	return s.applyStartupCompSuccessLocked(auditCtx, expRec, detail, action, compRes, recorder)
}

func (s *Service) handleStartupCompPortMappingDisabledLocked(
	auditCtx context.Context,
	expRec *core.Record,
	detail *ExposureStatusDetail,
	action string,
	compRes *reconcile.Result,
	recorder startupRecoveryRecorder,
) {
	owner := OwnerKey(expRec.Id)
	const pmDisabledMsg = "interrupted teardown paused because UPnP port mapping is disabled; re-enable UPnP port mapping and re-run disable/delete, or manually remove the router mapping and temporarily re-enable the switch to finish local cleanup"
	detail.RecoveryState = RecoveryStateManualReconcile
	detail.RecoveryHintCode = RecoveryHintPortMappingDisabled
	detail.InterruptedAction = ""
	detail.NeedsReplan = "interrupted_apply"
	expRec.Set("status", StatusError)
	expRec.Set("last_error", pmDisabledMsg)
	expRec.Set("status_detail", encodeJSON(detail))
	if saveErr := s.app.Save(expRec); saveErr != nil {
		s.logger.Warn("failed to save exposure after port-mapping-disabled startup recovery pause", "exposure_id", expRec.Id, "error", saveErr)
	}
	if compRes == nil {
		compRes = &reconcile.Result{}
	}
	compRes.ManualActions = append(compRes.ManualActions, reconcile.ManualAction{
		Change: reconcile.Change{Module: ModuleName, Target: owner},
		Reason: pmDisabledMsg,
		Code:   "exposure.port_mapping_disabled_manual_teardown",
	})
	recorder.record(JobStatusFailed, compRes, RecoveryStateManualReconcile, pmDisabledMsg, pmDisabledMsg)
	audit.RecordOrWarn(auditCtx, s.audit, s.logger, audit.Event{
		Actor:  audit.SystemActor(ModuleName),
		Action: "exposure.startup_recover",
		Target: expRec.Id,
		Result: audit.ResultError,
		Detail: map[string]any{
			"action":             action,
			"recovery_state":     RecoveryStateManualReconcile,
			"recovery_hint_code": RecoveryHintPortMappingDisabled,
			"error":              pmDisabledMsg,
		},
	})
}

func (s *Service) handleStartupCompFailedLocked(
	auditCtx context.Context,
	expRec *core.Record,
	detail *ExposureStatusDetail,
	action string,
	contraction bool,
	compRes *reconcile.Result,
	compErr error,
	recorder startupRecoveryRecorder,
) {
	owner := OwnerKey(expRec.Id)
	errMsg := truncateErr("interrupted exposure teardown did not complete on startup (deleted resources were kept deleted; will retry on next startup): " + compErr.Error())
	failState := RecoveryStateCompensationFailed
	if contraction {
		failState = RecoveryStateInterrupted
	}
	detail.RecoveryState = failState
	detail.RecoveryHintCode = ""
	detail.InterruptedAction = action
	detail.NeedsReplan = "interrupted_apply"
	expRec.Set("status", StatusError)
	expRec.Set("last_error", errMsg)
	expRec.Set("status_detail", encodeJSON(detail))
	if saveErr := s.app.Save(expRec); saveErr != nil {
		s.logger.Warn("failed to save exposure after failed startup compensation", "exposure_id", expRec.Id, "error", saveErr)
	}
	if compRes == nil {
		compRes = &reconcile.Result{}
	}
	compRes.ManualActions = append(compRes.ManualActions, reconcile.ManualAction{
		Change: reconcile.Change{Module: ModuleName, Target: owner},
		Reason: errMsg,
		Code:   "exposure.interrupted_compensation_failed",
	})
	recorder.record(JobStatusFailed, compRes, failState, errMsg, errMsg)
	audit.RecordOrWarn(auditCtx, s.audit, s.logger, audit.Event{
		Actor:  audit.SystemActor(ModuleName),
		Action: "exposure.startup_recover",
		Target: expRec.Id,
		Result: audit.ResultError,
		Detail: map[string]any{
			"action":         action,
			"recovery_state": failState,
			"error":          errMsg,
		},
	})
}

func (s *Service) applyStartupCompSuccessLocked(
	auditCtx context.Context,
	expRec *core.Record,
	detail *ExposureStatusDetail,
	action string,
	compRes *reconcile.Result,
	recorder startupRecoveryRecorder,
) bool {
	const compMsg = "apply job interrupted by process restart; partial managed resources were automatically cleaned up on startup; preview a fresh plan before retrying"
	switch action {
	case PlanActionDelete:
		if delErr := s.app.Delete(expRec); delErr != nil {
			errMsg := truncateErr("interrupted delete cleaned up resources, but failed to delete exposure record: " + delErr.Error())
			detail.RecoveryState = RecoveryStateInterrupted
			detail.RecoveryHintCode = ""
			detail.InterruptedAction = PlanActionDelete
			detail.NeedsReplan = "interrupted_apply"
			expRec.Set("enabled", false)
			expRec.Set("status", StatusError)
			expRec.Set("last_error", errMsg)
			expRec.Set("status_detail", encodeJSON(detail))
			_ = s.app.Save(expRec)
			recorder.record(JobStatusFailed, compRes, RecoveryStateInterrupted, errMsg, errMsg)
			return true
		}
	case PlanActionDisable:
		detail.AppliedHostname = ""
		detail.RecoveryState = RecoveryStateCompensated
		detail.RecoveryHintCode = ""
		detail.InterruptedAction = ""
		detail.NeedsReplan = ""
		expRec.Set("enabled", false)
		expRec.Set("status", StatusDisabled)
		expRec.Set("last_error", "")
		expRec.Set("status_detail", encodeJSON(detail))
		_ = s.app.Save(expRec)
	default:
		detail.RecoveryState = RecoveryStateCompensated
		detail.RecoveryHintCode = ""
		detail.InterruptedAction = ""
		detail.NeedsReplan = "interrupted_apply"
		expRec.Set("status", StatusPending)
		expRec.Set("last_error", "")
		expRec.Set("status_detail", encodeJSON(detail))
		_ = s.app.Save(expRec)
	}

	recorder.record(JobStatusSucceeded, compRes, RecoveryStateCompensated, compMsg, "")
	audit.RecordOrWarn(auditCtx, s.audit, s.logger, audit.Event{
		Actor:  audit.SystemActor(ModuleName),
		Action: "exposure.startup_recover",
		Target: expRec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"action":         action,
			"recovery_state": RecoveryStateCompensated,
		},
	})
	return true
}

func (s *Service) markStartupManualReconcileLocked(
	auditCtx context.Context,
	expRec *core.Record,
	detail *ExposureStatusDetail,
	action string,
	recorder startupRecoveryRecorder,
) {
	// 无法安全自动补偿（已生效 Exposure 的扩张 Apply 中断）：保留既有线上对象，在 Exposure 与 Job 上标明需要人工核对并重新预览。
	const manualMsg = "apply job interrupted by process restart; live resources were left untouched; inspect health, preview a fresh plan, and retry"
	detail.RecoveryState = RecoveryStateManualReconcile
	detail.RecoveryHintCode = ""
	detail.InterruptedAction = ""
	detail.NeedsReplan = "interrupted_apply"
	expRec.Set("status", StatusError)
	expRec.Set("last_error", manualMsg)
	expRec.Set("status_detail", encodeJSON(detail))
	if saveErr := s.app.Save(expRec); saveErr != nil {
		s.logger.Warn("failed to recover applying exposure on startup", "exposure_id", expRec.Id, "error", saveErr)
	}
	manualRes := &reconcile.Result{
		ManualActions: []reconcile.ManualAction{{
			Change: reconcile.Change{Module: ModuleName, Target: OwnerKey(expRec.Id)},
			Reason: manualMsg,
			Code:   "exposure.interrupted_manual_reconcile",
		}},
	}
	recorder.record(JobStatusFailed, manualRes, RecoveryStateManualReconcile, manualMsg, manualMsg)
	audit.RecordOrWarn(auditCtx, s.audit, s.logger, audit.Event{
		Actor:  audit.SystemActor(ModuleName),
		Action: "exposure.startup_recover",
		Target: expRec.Id,
		Result: audit.ResultError,
		Detail: map[string]any{
			"action":         action,
			"recovery_state": RecoveryStateManualReconcile,
		},
	})
}

func (s *Service) compensateInterruptedExposure(ctx context.Context, expRec *core.Record, teardownAction string) (*reconcile.Result, error) {
	owner := OwnerKey(expRec.Id)
	ownedCerts, ownedRoutes, ownedProxies, ownedDNS, ownedPM, err := s.snapshotOwnerResources(ctx, owner)
	if err != nil {
		return nil, fmt.Errorf("snapshot owned resources for startup compensation: %w", err)
	}
	plan, _, _, _, _, _, err := s.buildTeardownReconcilePlan(
		ctx, teardownAction, expRec, ownedCerts, ownedRoutes, ownedProxies, ownedDNS, ownedPM,
	)
	if err != nil {
		return nil, fmt.Errorf("build startup compensation plan: %w", err)
	}
	var res *reconcile.Result
	if len(plan.Changes) > 0 {
		// 启动拆除严格采用单向无回滚模式：失败或超时时绝不反向重建已删除的资源，且仍完整写入审计日志。
		res, err = s.reconciler.ExecuteWithOptions(ctx, SystemActorExposure, plan, reconcile.ExecuteOptions{
			NoRollback: true,
		})
		if err != nil {
			return res, err
		}
	}
	if s.mihomoManaged != nil {
		if syncRes, mErr := s.mihomoManaged.OwnerSync(ctx, SystemActorExposure, owner, nil); extractMihomoSyncError(syncRes, mErr) != "" {
			s.logger.Warn("exposure startup compensation mihomo clear failed", "owner", owner, "error", extractMihomoSyncError(syncRes, mErr))
		}
	}
	return res, nil
}
