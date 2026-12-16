package exposure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/planstore"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/ddns"
	"github.com/Derrors/ohmynet/internal/device"
	"github.com/Derrors/ohmynet/internal/mihomo/managedspec"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// ApplyPlan 异步执行已预览的聚合 Plan（M3d D7 / §4.4 / A3）：
//   - 同步完成 Plan 校验（存在/未用/未过期）、单实例并发互斥、指纹重算（409）、
//     以及 Apply 时刻远端 DNS 重检与 confirm_overwrite 校验（A3）；
//   - 落库 running job 并将 Exposure 置为 applying，启动后台协程按顺序执行并按逆序回滚；
//   - 立即返回 202 Accepted 对应的 ApplyAcceptedResponse。
func (s *Service) ApplyPlan(ctx context.Context, actor, ip, exposureID, planID string, req ApplyRequest) (*ApplyAcceptedResponse, error) {
	unlock := s.lockExposure(exposureID)
	defer unlock()

	expRec, err := s.findExposureRecord(exposureID)
	if err != nil {
		return nil, err
	}
	svcRec, err := s.findServiceRecord(expRec.GetString("service"))
	if err != nil {
		return nil, fmt.Errorf("%w: referenced service %q not found", ErrPrecheckFailed, expRec.GetString("service"))
	}

	// 单 Exposure 并发 Apply 互斥（D7 / §4.4）
	s.jobsMu.Lock()
	_, hasActive := s.activeJobs[expRec.Id]
	s.jobsMu.Unlock()
	if hasActive || expRec.GetString("status") == StatusApplying {
		return nil, ErrApplyInProgress
	}

	// 读取并校验 Plan（TTL 10 分钟、一次性使用）
	cleanPlanID := strings.TrimSpace(planID)
	pending, ok := s.plans.Peek(cleanPlanID)
	if !ok {
		if usedExpID, wasUsed := s.usedPlans.Peek(cleanPlanID); wasUsed && usedExpID == expRec.Id {
			return nil, ErrPlanAlreadyUsed
		}
		return nil, ErrPlanNotFound
	}
	if pending.exposureID != expRec.Id {
		return nil, ErrPlanNotFound
	}
	if s.now().After(pending.expiresAt) {
		s.plans.Delete(cleanPlanID)
		return nil, ErrPlanExpired
	}
	// 复制一份计划切片，避免后续执行期间与并发读取产生数据竞争
	planCopy := clonePlan(pending.plan)
	dnsChecks := append([]plannedDNSCheck(nil), pending.dnsChecks...)

	// 重算 plan_fingerprint，校验 Exposure / Service / 派生 agent 配置 / 复用证书 / owned 对象未在预览后发生变化（§4.4 / S1）
	owner := OwnerKey(expRec.Id)
	ownedCerts, ownedRoutes, ownedProxies, ownedDNS, ownedPM, err := s.snapshotOwnerResources(ctx, owner)
	if err != nil {
		return nil, err
	}
	currentFP := s.computeExposureFingerprint(ctx, expRec, svcRec, ownedCerts, ownedRoutes, ownedProxies, ownedDNS, ownedPM)
	if currentFP != pending.fingerprint {
		return nil, ErrPlanFingerprintMismatch
	}

	// A3：在 Apply 时刻重新观察远端 DNS 状态并强制校验 confirm_overwrite
	if len(dnsChecks) > 0 && s.ddns != nil {
		var unconfirmed []OverwriteRecordSummary
		for _, chk := range dnsChecks {
			remote, rErr := s.ddns.InspectRemoteRecord(ctx, chk.ProviderID, chk.Zone, chk.Name, chk.Type, chk.KnownRemoteID)
			if rErr != nil {
				return nil, fmt.Errorf("re-check remote DNS record %s/%s before apply: %w", chk.Name, chk.Type, rErr)
			}
			if remote != nil {
				if !req.ConfirmOverwrite {
					unconfirmed = append(unconfirmed, OverwriteRecordSummary{
						ProviderID: chk.ProviderID,
						Zone:       chk.Zone,
						Name:       chk.Name,
						Type:       chk.Type,
						OldValue:   remote.Value,
						NewValue:   chk.ExpectedValue,
						RemoteID:   remote.ID,
					})
					continue
				}
				// 已显式 confirm_overwrite=true：按 Apply 时刻最新远端状态更新 Change 与 ExistingRemote，保证 B1 校验 ID 一致且回滚恢复原值
				if chk.ChangeIndex >= 0 && chk.ChangeIndex < len(planCopy.Changes) {
					chg := &planCopy.Changes[chk.ChangeIndex]
					if afterSt, ok := chg.After.(*ddns.ChangeState); ok && afterSt != nil {
						afterCopy := *afterSt
						afterCopy.RemoteID = remote.ID
						remoteCopy := *remote
						afterCopy.ExistingRemote = &remoteCopy
						chg.Op = reconcile.OpUpdate
						chg.Before = &ddns.ChangeState{
							ProviderID:   afterCopy.ProviderID,
							ProviderType: afterCopy.ProviderType,
							Zone:         afterCopy.Zone,
							Name:         afterCopy.Name,
							Type:         afterCopy.Type,
							Value:        remote.Value,
							TTL:          remote.TTL,
							Proxied:      remote.Proxied,
							RemoteID:     remote.ID,
							Owner:        "",
						}
						chg.After = &afterCopy
						chg.Reversible = true
					}
				}
			} else if chk.PreviewHadRemote {
				// 预览时远端存在、Apply 时已被外部删除：转为 OpCreate 并清除 ExistingRemote
				if chk.ChangeIndex >= 0 && chk.ChangeIndex < len(planCopy.Changes) {
					chg := &planCopy.Changes[chk.ChangeIndex]
					if afterSt, ok := chg.After.(*ddns.ChangeState); ok && afterSt != nil {
						afterCopy := *afterSt
						afterCopy.RemoteID = ""
						afterCopy.ExistingRemote = nil
						chg.Op = reconcile.OpCreate
						chg.Before = nil
						chg.After = &afterCopy
						chg.Reversible = true
					}
				}
			}
		}
		if len(unconfirmed) > 0 {
			return nil, &ConfirmOverwriteError{Records: unconfirmed}
		}
	}

	// 原子消费 Plan，确保同一 Plan 仅执行一次
	consumed, err := s.plans.ConsumeIf(cleanPlanID, "", func(p *pendingExposurePlan) error {
		if p.exposureID != expRec.Id {
			return ErrPlanNotFound
		}
		if s.now().After(p.expiresAt) {
			return ErrPlanExpired
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrPlanExpired) {
			s.plans.Delete(cleanPlanID)
			return nil, ErrPlanExpired
		}
		if errors.Is(err, planstore.ErrNotFound) {
			if usedExpID, wasUsed := s.usedPlans.Peek(cleanPlanID); wasUsed && usedExpID == expRec.Id {
				return nil, ErrPlanAlreadyUsed
			}
			return nil, ErrPlanNotFound
		}
		return nil, err
	}
	pending = consumed
	s.usedPlans.Put(cleanPlanID, expRec.Id, pending.createdBy, expRec.Id)

	parentCtx := s.currentLifecycleCtx()
	if parentCtx.Err() != nil {
		return nil, errors.New("exposure service is stopping")
	}

	// 创建持久化 job 记录并将 Exposure 置为 applying
	jobCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionExposureJobs)
	if err != nil {
		return nil, err
	}
	startedAt := s.now().UTC().Format(time.RFC3339)
	jobRec := core.NewRecord(jobCol)
	jobRec.Set("exposure", expRec.Id)
	jobRec.Set("plan_id", pending.id)
	jobRec.Set("action", pending.action)
	jobRec.Set("status", JobStatusRunning)
	jobRec.Set("result_json", "{}")
	jobRec.Set("error", "")
	jobRec.Set("actor", actor)
	jobRec.Set("started_at", startedAt)
	jobRec.Set("finished_at", "")
	if err := s.app.Save(jobRec); err != nil {
		return nil, fmt.Errorf("create exposure job: %w", err)
	}

	prevStatus := expRec.GetString("status")
	hostname := expRec.GetString("hostname")
	mihomoLink := expRec.GetBool("mihomo_link")
	// 新任务开始时立即清除旧的恢复状态，避免后续普通失败或重启误将该 Exposure 当作遗留中断继续恢复。
	if curDetail := decodeStatusDetail(expRec.GetString("status_detail")); curDetail != nil &&
		(curDetail.RecoveryState != "" || curDetail.RecoveryHintCode != "" || curDetail.InterruptedAction != "" || curDetail.NeedsReplan == "interrupted_apply") {
		curDetail.RecoveryState = ""
		curDetail.RecoveryHintCode = ""
		curDetail.InterruptedAction = ""
		if curDetail.NeedsReplan == "interrupted_apply" {
			curDetail.NeedsReplan = ""
		}
		expRec.Set("status_detail", encodeJSON(curDetail))
	}
	expRec.Set("status", StatusApplying)
	expRec.Set("last_error", "")
	if err := s.app.Save(expRec); err != nil {
		jobRec.Set("status", JobStatusFailed)
		jobRec.Set("error", "failed to mark exposure applying")
		jobRec.Set("finished_at", s.now().UTC().Format(time.RFC3339))
		_ = s.app.Save(jobRec)
		return nil, fmt.Errorf("mark exposure applying: %w", err)
	}

	s.jobsMu.Lock()
	s.activeJobs[expRec.Id] = jobRec.Id
	delete(s.serviceChangedWhileApplying, expRec.Id)
	s.jobsMu.Unlock()

	// 异步 Apply 任务的父上下文挂在 Service 生命周期上（脱离单个 HTTP 请求取消，但受 Stop 取消控制）：
	// 扩张方向（apply/enable）在 Stop 时触发 Executor 逆序回滚；收缩方向（delete/disable）在 Stop 时直接中止不回滚。
	bgCtx, cancel := context.WithTimeout(parentCtx, s.applyTimeout)
	s.jobWG.Add(1)
	go func() {
		defer s.jobWG.Done()
		defer cancel()
		s.runApplyJob(bgCtx, parentCtx, actor, ip, expRec.Id, hostname, mihomoLink, prevStatus, jobRec.Id, pending, planCopy)
	}()

	return &ApplyAcceptedResponse{
		JobID:      jobRec.Id,
		ExposureID: expRec.Id,
		PlanID:     pending.id,
		Action:     pending.action,
		Status:     JobStatusRunning,
	}, nil
}

func isContractionAction(action string) bool {
	return action == PlanActionDelete || action == PlanActionDisable
}

func (s *Service) runApplyJob(
	ctx context.Context,
	lifeCtx context.Context,
	actor, ip, exposureID, hostname string,
	mihomoLink bool,
	prevStatus, jobID string,
	pending *pendingExposurePlan,
	plan *reconcile.Plan,
) {
	owner := OwnerKey(exposureID)
	contraction := isContractionAction(pending.action)
	execOpts := reconcile.ExecuteOptions{
		// 仅在进程停机/取消（lifeCtx 已取消）中止收缩任务时跳过回滚；
		// 单纯的 applyTimeout 超时或模块报错不属于停机中断，必须由 Executor 正常逆序回滚。
		SkipRollbackWhen: func() bool {
			return contraction && lifeCtx != nil && lifeCtx.Err() != nil
		},
	}
	res, execErr := s.reconciler.ExecuteWithOptions(ctx, actor, plan, execOpts)

	unlock := s.lockExposure(exposureID)
	defer unlock()

	s.jobsMu.Lock()
	if s.activeJobs[exposureID] == jobID {
		delete(s.activeJobs, exposureID)
	}
	svcChanged := s.serviceChangedWhileApplying[exposureID]
	delete(s.serviceChangedWhileApplying, exposureID)
	s.jobsMu.Unlock()

	finishedAt := s.now().UTC().Format(time.RFC3339)

	if execErr != nil {
		errMsg := truncateErr(execErr.Error())
		// 仅以生命周期上下文状态判定进程关停中断（单纯 applyTimeout 超时不视作中断），
		// 同时避免依赖模块以 %v 包装错误时丢失 recovery_state。
		shutdownCanceled := lifeCtx != nil && lifeCtx.Err() != nil
		recoveryState := ""
		if contraction && shutdownCanceled {
			recoveryState = RecoveryStateInterrupted
		} else if shutdownCanceled {
			if res != nil && len(res.ManualActions) > 0 {
				recoveryState = RecoveryStateManualReconcile
			} else {
				recoveryState = RecoveryStateRolledBackOnShutdown
			}
		}
		if freshExp, fErr := s.findExposureRecord(exposureID); fErr == nil {
			detail := decodeStatusDetail(freshExp.GetString("status_detail"))
			if detail == nil {
				detail = &ExposureStatusDetail{}
			}
			// 无论本次是否为中断，都显式覆盖恢复字段，确保普通失败彻底清掉旧的恢复状态。
			detail.RecoveryState = recoveryState
			detail.RecoveryHintCode = ""
			if recoveryState == RecoveryStateInterrupted || recoveryState == RecoveryStateCompensationFailed {
				detail.InterruptedAction = pending.action
			} else {
				detail.InterruptedAction = ""
			}
			if svcChanged && !contraction {
				freshExp.Set("status", StatusPending)
				detail.NeedsReplan = "service_changed"
			} else if prevStatus == StatusDisabled && pending.action == PlanActionDisable && recoveryState == "" {
				freshExp.Set("status", StatusDisabled)
				if detail.NeedsReplan == "interrupted_apply" {
					detail.NeedsReplan = ""
				}
			} else {
				freshExp.Set("status", StatusError)
				if recoveryState != "" {
					detail.NeedsReplan = "interrupted_apply"
				} else if detail.NeedsReplan == "interrupted_apply" {
					detail.NeedsReplan = ""
				}
			}
			freshExp.Set("status_detail", encodeJSON(detail))
			freshExp.Set("last_error", errMsg)
			_ = s.app.Save(freshExp)
		}
		s.finalizeJobRecord(jobID, JobStatusFailed, res, recoveryState, errMsg, finishedAt)
		auditCtx, auditCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer auditCancel()
		audit.RecordOrWarn(auditCtx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "exposure." + pending.action,
			Target: exposureID,
			Result: audit.ResultError,
			Detail: map[string]any{
				"job_id":            jobID,
				"plan_id":           pending.id,
				"hostname":          hostname,
				"resolved_strategy": pending.resolvedStrategy,
				"recovery_state":    recoveryState,
				"error":             errMsg,
			},
			IP: ip,
		})
		return
	}

	// D3 / M3：先在 Apply 成功后执行 mihomo OwnerSync（不进入 Exposure 回滚链，但失败必须反映在状态与 health 中）
	var mihomoSyncNote string
	if s.mihomoManaged != nil {
		if pending.action == PlanActionDelete || pending.action == PlanActionDisable || !mihomoLink {
			syncRes, mErr := s.mihomoManaged.OwnerSync(ctx, SystemActorExposure, owner, nil)
			if errMsg := extractMihomoSyncError(syncRes, mErr); errMsg != "" {
				mihomoSyncNote = truncateErr(errMsg)
				s.logger.Warn("exposure mihomo clear owner sync failed", "owner", owner, "error", errMsg)
			}
		} else {
			syncRes, mErr := s.mihomoManaged.OwnerSync(ctx, SystemActorExposure, owner, mihomoEntriesForExposure(hostname))
			if errMsg := extractMihomoSyncError(syncRes, mErr); errMsg != "" {
				mihomoSyncNote = truncateErr(errMsg)
				s.logger.Warn("exposure mihomo owner sync failed", "owner", owner, "error", errMsg)
			}
		}
	}

	// 执行成功：更新或删除 Exposure 记录
	var deleteRecordErr error
	switch pending.action {
	case PlanActionDelete:
		if freshExp, fErr := s.findExposureRecord(exposureID); fErr == nil {
			if delErr := s.app.Delete(freshExp); delErr != nil {
				// M7 #2：不能只写日志而让 Exposure 一直卡在 applying；明确标为 error 并让 job 体现该故障。
				deleteRecordErr = delErr
				errText := truncateErr("managed resources removed, but failed to delete exposure record: " + delErr.Error())
				s.logger.Error("failed to delete exposure record after plan succeeded", "exposure_id", exposureID, "error", delErr)
				freshExp.Set("enabled", false)
				freshExp.Set("status", StatusError)
				freshExp.Set("last_error", errText)
				_ = s.app.Save(freshExp)
			}
		}

	case PlanActionDisable:
		if freshExp, fErr := s.findExposureRecord(exposureID); fErr == nil {
			freshExp.Set("enabled", false)
			freshExp.Set("status", StatusDisabled)
			freshExp.Set("last_error", "")
			freshExp.Set("last_applied_at", finishedAt)
			detail := &ExposureStatusDetail{
				CheckedAt:       finishedAt,
				AppliedHostname: "",
				MihomoSyncError: mihomoSyncNote,
			}
			freshExp.Set("status_detail", encodeJSON(detail))
			if svcRec, sErr := s.findServiceRecord(freshExp.GetString("service")); sErr == nil {
				if c, rt, px, dn, pm, snapErr := s.snapshotOwnerResources(ctx, owner); snapErr == nil {
					freshExp.Set("plan_fingerprint", s.computeExposureFingerprint(ctx, freshExp, svcRec, c, rt, px, dn, pm))
				}
			}
			_ = s.app.Save(freshExp)
		}

	default:
		if freshExp, fErr := s.findExposureRecord(exposureID); fErr == nil {
			freshExp.Set("enabled", true)
			freshExp.Set("resolved_strategy", pending.resolvedStrategy)
			freshExp.Set("resolve_reason", pending.resolveReason)
			freshExp.Set("ipv6_port", pending.ipv6Port)
			freshExp.Set("pf_internal_port", pending.pfInternalPort)
			freshExp.Set("last_applied_at", finishedAt)
			freshExp.Set("last_error", "")
			detail := decodeStatusDetail(freshExp.GetString("status_detail"))
			if detail == nil {
				detail = &ExposureStatusDetail{}
			}
			// M5：记录已生效的 hostname（而非未 Apply 的编辑值）；M3：记录本次 OwnerSync 成败。
			detail.AppliedHostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
			detail.ReusedCertID = pending.reusedCertID
			detail.MihomoSyncError = mihomoSyncNote
			detail.RecoveryState = ""
			detail.RecoveryHintCode = ""
			detail.InterruptedAction = ""
			if pending.resolvedStrategy == StrategyPortForward && s.portMappings != nil {
				if pmDTO, pmErr := s.portMappings.GetOwnedPortMapping(ctx, owner); pmErr == nil && pmDTO != nil {
					detail.PortMapping = portMappingDTOToHealth(pmDTO)
				}
			} else {
				detail.PortMapping = nil
			}
			if svcChanged {
				detail.NeedsReplan = "service_changed"
				freshExp.Set("status", StatusPending)
			} else {
				detail.NeedsReplan = ""
				if mihomoSyncNote != "" {
					freshExp.Set("status", StatusDegraded)
				} else {
					freshExp.Set("status", StatusActive)
				}
			}
			freshExp.Set("status_detail", encodeJSON(detail))
			if svcRec, sErr := s.findServiceRecord(freshExp.GetString("service")); sErr == nil {
				if c, rt, px, dn, pm, snapErr := s.snapshotOwnerResources(ctx, owner); snapErr == nil {
					freshExp.Set("plan_fingerprint", s.computeExposureFingerprint(ctx, freshExp, svcRec, c, rt, px, dn, pm))
				}
			}
			_ = s.app.Save(freshExp)
		}
	}

	// §4.3 / M5：Apply、禁用、删除落库后刷新 traffic 模块自有域名缓存
	s.notifyOwnDomainsChanged()

	if deleteRecordErr != nil {
		errText := truncateErr("managed resources removed, but failed to delete exposure record: " + deleteRecordErr.Error())
		s.finalizeJobRecord(jobID, JobStatusFailed, res, "", errText, finishedAt)
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "exposure." + pending.action,
			Target: exposureID,
			Result: audit.ResultError,
			Detail: map[string]any{
				"job_id":   jobID,
				"plan_id":  pending.id,
				"hostname": hostname,
				"error":    errText,
			},
			IP: ip,
		})
		return
	}

	// §6：Apply 成功后按联动项刷新一次只读状态（含 M3 按 owner 核对 mihomo 状态）
	if pending.action == PlanActionApply || pending.action == PlanActionEnable {
		if pending.resolvedStrategy == StrategyFRP || pending.resolvedStrategy == StrategyHybrid {
			s.waitBrieflyForFRPProxyOnline(ctx, owner)
		}
		if freshExp, fErr := s.findExposureRecord(exposureID); fErr == nil {
			s.refreshExposureStatusLocked(ctx, freshExp, svcChanged)
		}
	}

	s.finalizeJobRecord(jobID, JobStatusSucceeded, res, "", "", finishedAt)

	auditDetail := map[string]any{
		"job_id":            jobID,
		"plan_id":           pending.id,
		"hostname":          hostname,
		"resolved_strategy": pending.resolvedStrategy,
		"ipv6_port":         pending.ipv6Port,
	}
	if mihomoSyncNote != "" {
		auditDetail["mihomo_sync_warn"] = mihomoSyncNote
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "exposure." + pending.action,
		Target: exposureID,
		Result: audit.ResultOK,
		Detail: auditDetail,
		IP:     ip,
	})
}

func (s *Service) waitBrieflyForFRPProxyOnline(ctx context.Context, owner string) {
	if s.tunnel == nil {
		return
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	for {
		proxies, err := s.tunnel.ListOwned(ctx, owner)
		if err != nil || len(proxies) == 0 {
			return
		}
		allDecided := true
		for _, p := range proxies {
			if !s.tunnel.IsServerRunning(p.ServerID) {
				return
			}
			if p.BootStatus == "offline" {
				allDecided = false
				break
			}
		}
		if allDecided || time.Now().After(deadline) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

type persistedJobResult struct {
	reconcile.Result
	RecoveryState string `json:"recovery_state,omitempty"`
}

func encodeJobResult(res *reconcile.Result, recoveryState string) string {
	if res == nil && recoveryState == "" {
		return "{}"
	}
	var payload persistedJobResult
	if res != nil {
		payload.Result = *res
	}
	payload.RecoveryState = recoveryState
	return encodeJSON(payload)
}

func (s *Service) finalizeJobRecord(jobID, status string, res *reconcile.Result, recoveryState, errMsg, finishedAt string) {
	rec, err := s.app.FindRecordById(migrations.CollectionExposureJobs, jobID)
	if err != nil {
		return
	}
	rec.Set("status", status)
	if res != nil || recoveryState != "" {
		rec.Set("result_json", encodeJobResult(res, recoveryState))
	}
	rec.Set("error", errMsg)
	rec.Set("finished_at", finishedAt)
	_ = s.app.Save(rec)
}

func (s *Service) recordStartupRecoveryJob(exposureID, planID, status string, res *reconcile.Result, recoveryState, errMsg, startedAt, finishedAt string) {
	jobCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionExposureJobs)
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

// GetJob 返回单个异步 Apply 任务状态与执行结果（D7）。
func (s *Service) GetJob(jobID string) (*JobDTO, error) {
	rec, err := s.app.FindRecordById(migrations.CollectionExposureJobs, strings.TrimSpace(jobID))
	if err != nil {
		return nil, ErrNotFound
	}
	dto := jobRecordToDTO(rec)
	return &dto, nil
}

// ListJobs 返回指定 Exposure 的历史 Apply 任务列表（按创建时间倒序）。
func (s *Service) ListJobs(exposureID string, limit int) ([]JobDTO, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionExposureJobs)
	if err != nil {
		return nil, err
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"exposure": strings.TrimSpace(exposureID)}).
		OrderBy("created DESC", "rowid DESC").
		Limit(int64(limit)).
		All(&recs); err != nil {
		return nil, err
	}
	out := make([]JobDTO, 0, len(recs))
	for _, r := range recs {
		out = append(out, jobRecordToDTO(r))
	}
	return out, nil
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
	if jobCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionExposureJobs); err == nil {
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

	if expCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionExposures); err == nil {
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
	var runningJobs []*core.Record
	var latestNonRecoveryJobs []*core.Record
	if jobCol, err := s.app.FindCollectionByNameOrId(migrations.CollectionExposureJobs); err == nil {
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

	var expRec *core.Record
	if expID != "" {
		if rec, err := s.findExposureRecord(expID); err == nil {
			expRec = rec
		}
	}

	if expID == "" || expRec == nil {
		if len(runningJobs) == 0 {
			return false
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
		// 仅恢复“确实处于中断态”的任务：若最近一条业务任务已正常结束（非中断态），
		// 说明 Exposure 上的旧 recovery_state 已过时，清理旧标记但不触碰任何已结束任务记录。
		if latestNonRecoveryJob != nil {
			latestDTO := jobRecordToDTO(latestNonRecoveryJob)
			if latestDTO.Status != JobStatusRunning &&
				latestDTO.RecoveryState != RecoveryStateInterrupted &&
				latestDTO.RecoveryState != RecoveryStateCompensationFailed {
				detail.RecoveryState = ""
				detail.RecoveryHintCode = ""
				detail.InterruptedAction = ""
				if detail.NeedsReplan == "interrupted_apply" {
					detail.NeedsReplan = ""
				}
				expRec.Set("status_detail", encodeJSON(detail))
				_ = s.app.Save(expRec)
				return false
			}
		}
	}

	// 定位本次恢复对应的原始动作方向：优先取崩溃遗留的 running 任务，其次取持久化记录的 interrupted_action，最后回退到最近一条业务任务。
	action := ""
	if hasRunning {
		action = strings.TrimSpace(runningJobs[0].GetString("action"))
	} else if strings.TrimSpace(detail.InterruptedAction) != "" {
		action = strings.TrimSpace(detail.InterruptedAction)
	} else if latestNonRecoveryJob != nil {
		action = strings.TrimSpace(latestNonRecoveryJob.GetString("action"))
	}

	// 仅对崩溃时仍处于 running（从未结束）的任务调用 finalizeJobRecord；
	// 已结束的任务记录绝不改写，而是新增一条 action=startup_recovery 的独立任务记录，保留原错误与原步骤结果。
	recordRecoveryOutcome := func(recoveryJobStatus string, res *reconcile.Result, recoveryState, runningJobErr, recoveryJobErr string) {
		finishedStr := s.now().UTC().Format(time.RFC3339)
		if hasRunning {
			for _, j := range runningJobs {
				s.finalizeJobRecord(j.Id, JobStatusFailed, res, recoveryState, runningJobErr, finishedStr)
			}
			return
		}
		planID := ""
		if res != nil {
			planID = strings.TrimSpace(res.PlanID)
		}
		s.recordStartupRecoveryJob(expRec.Id, planID, recoveryJobStatus, res, recoveryState, recoveryJobErr, startedStr, finishedStr)
	}

	wasNeverLive := strings.TrimSpace(detail.AppliedHostname) == ""
	contraction := isContractionAction(action)
	canCompensate := contraction || ((action == PlanActionApply || action == PlanActionEnable) && wasNeverLive)

	// 每个 Exposure 使用独立超时上下文，避免单个缓慢外部请求耗尽其他 Exposure 的恢复预算。
	expTimeout := s.getStartupRecoveryTimeout()
	expCtx, expCancel := context.WithTimeout(lifeCtx, expTimeout)
	defer expCancel()

	auditCtx, auditCancel := context.WithTimeout(context.WithoutCancel(lifeCtx), 5*time.Second)
	defer auditCancel()

	if canCompensate {
		owner := OwnerKey(expRec.Id)
		teardownAction := PlanActionDisable
		if action == PlanActionDelete {
			teardownAction = PlanActionDelete
		}
		compRes, compErr := s.compensateInterruptedExposure(expCtx, expRec, teardownAction)
		if compErr != nil {
			if isPortMappingDisabledError(compErr) {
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
				recordRecoveryOutcome(JobStatusFailed, compRes, RecoveryStateManualReconcile, pmDisabledMsg, pmDisabledMsg)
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
				return false
			}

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
			recordRecoveryOutcome(JobStatusFailed, compRes, failState, errMsg, errMsg)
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
			return false
		}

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
				recordRecoveryOutcome(JobStatusFailed, compRes, RecoveryStateInterrupted, errMsg, errMsg)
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

		recordRecoveryOutcome(JobStatusSucceeded, compRes, RecoveryStateCompensated, compMsg, "")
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
	recordRecoveryOutcome(JobStatusFailed, manualRes, RecoveryStateManualReconcile, manualMsg, manualMsg)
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
	return false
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

func jobRecordToDTO(r *core.Record) JobDTO {
	dto := JobDTO{
		ID:         r.Id,
		ExposureID: r.GetString("exposure"),
		PlanID:     r.GetString("plan_id"),
		Action:     r.GetString("action"),
		Status:     r.GetString("status"),
		Error:      r.GetString("error"),
		Actor:      r.GetString("actor"),
		StartedAt:  r.GetString("started_at"),
		FinishedAt: r.GetString("finished_at"),
		Created:    r.GetString("created"),
		Updated:    r.GetString("updated"),
	}
	raw := strings.TrimSpace(r.GetString("result_json"))
	if raw != "" && raw != "{}" && raw != "null" {
		var wrapped persistedJobResult
		if err := json.Unmarshal([]byte(raw), &wrapped); err == nil {
			dto.RecoveryState = wrapped.RecoveryState
			if wrapped.PlanID != "" || len(wrapped.Steps) > 0 || len(wrapped.ManualActions) > 0 || wrapped.Success {
				resCopy := wrapped.Result
				dto.Result = &resCopy
			}
		}
	}
	return dto
}

func clonePlan(p *reconcile.Plan) *reconcile.Plan {
	if p == nil {
		return nil
	}
	out := &reconcile.Plan{
		ID:      p.ID,
		Source:  p.Source,
		Changes: make([]reconcile.Change, len(p.Changes)),
		Warns:   append([]string(nil), p.Warns...),
	}
	copy(out.Changes, p.Changes)
	return out
}

func truncateErr(msg string) string {
	trimmed := strings.TrimSpace(redact.TextWithKey(nil, msg))
	runes := []rune(trimmed)
	if len(runes) > 3800 {
		return string(runes[:3800]) + "..."
	}
	return trimmed
}

func extractMihomoSyncError(res *managedspec.OwnerSyncResult, err error) string {
	var parts []string
	if err != nil {
		parts = append(parts, err.Error())
	}
	if res != nil {
		for _, inst := range res.Instances {
			if inst.SyncError != "" {
				parts = append(parts, fmt.Sprintf("%s: %s", inst.InstanceName, inst.SyncError))
			}
			if inst.PlanError != "" {
				parts = append(parts, fmt.Sprintf("%s plan: %s", inst.InstanceName, inst.PlanError))
			}
			if inst.ApplyError != "" {
				parts = append(parts, fmt.Sprintf("%s apply: %s", inst.InstanceName, inst.ApplyError))
			}
		}
	}
	return redact.TextWithKey(nil, strings.Join(parts, "; "))
}

// RetryMihomoSync 单独重试该 Exposure 的 mihomo OwnerSync（不重建或重跑 Exposure 聚合 Plan，M3d M3）。
func (s *Service) RetryMihomoSync(ctx context.Context, actor, ip, exposureID string) (*ExposureDTO, error) {
	unlock := s.lockExposure(exposureID)
	defer unlock()

	expRec, err := s.findExposureRecord(exposureID)
	if err != nil {
		return nil, err
	}
	st := expRec.GetString("status")
	if st == StatusApplying {
		return nil, ErrApplyInProgress
	}
	if !expRec.GetBool("enabled") || st == StatusDraft || st == StatusDisabled {
		return nil, fmt.Errorf("%w: exposure is not enabled; apply exposure first", ErrInvalidInput)
	}
	if s.mihomoManaged == nil {
		return nil, fmt.Errorf("%w: mihomo managed config service is unavailable", ErrPrecheckFailed)
	}

	owner := OwnerKey(expRec.Id)
	detail := decodeStatusDetail(expRec.GetString("status_detail"))
	if detail == nil {
		detail = &ExposureStatusDetail{}
	}
	host := detail.AppliedHostname
	if host == "" {
		host = expRec.GetString("hostname")
	}

	var entries []managedspec.OwnerEntrySpec
	if expRec.GetBool("mihomo_link") {
		entries = mihomoEntriesForExposure(host)
	}
	syncRes, mErr := s.mihomoManaged.OwnerSync(ctx, SystemActorExposure, owner, entries)
	syncErrMsg := truncateErr(extractMihomoSyncError(syncRes, mErr))
	detail.MihomoSyncError = syncErrMsg
	expRec.Set("status_detail", encodeJSON(detail))
	_ = s.app.Save(expRec)

	s.refreshExposureStatusLocked(ctx, expRec, st == StatusPending)

	auditRes := audit.ResultOK
	auditDetail := map[string]any{"hostname": host, "mihomo_link": expRec.GetBool("mihomo_link")}
	if syncErrMsg != "" {
		auditRes = audit.ResultError
		auditDetail["error"] = syncErrMsg
	}
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "exposure.mihomo_sync",
		Target: expRec.Id,
		Result: auditRes,
		Detail: auditDetail,
		IP:     ip,
	})

	dto := s.exposureRecordToDTO(ctx, expRec)
	if syncErrMsg != "" {
		return &dto, fmt.Errorf("mihomo owner sync failed: %s", syncErrMsg)
	}
	return &dto, nil
}

var _ = errors.New
