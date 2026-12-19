package proxy

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/schedule"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// evaluateAndMaybeAutoApplySubscriptionLocked 严格校验订阅自动应用的三个条件：
//  1. Plan 变更仅涉及 ohmynet 抓取的 provider 文件内容（config.yaml 无变化）；
//  2. 当前 config.yaml 的 SHA-256 与上次 Apply 后记录的 last_apply_sha256 一致；
//  3. 节点数量变化不超过 50%，且不为 0（防止订阅返回空或异常错误页）。
//
// 不满足任一条件时不自动 Apply，生成待确认 Plan 并写入清晰的原因说明。
func (s *Service) evaluateAndMaybeAutoApplySubscriptionLocked(
	ctx context.Context,
	instanceID, sourceID, sourceName string,
	prevNodeCount, newNodeCount int,
) *AutoApplyCheckResult {
	inst, err := s.getInstance(ctx, instanceID)
	if err != nil {
		return nil
	}
	instSettings, err := s.getInstanceSettings(s.app, inst.ID)
	if err != nil {
		return nil
	}
	enabled := instSettings.AutoApplySubscriptions
	out := &AutoApplyCheckResult{Enabled: enabled}

	if instSettings.ProxyMode != ProxyModeFull || !inst.ManageConfig || s.mihomoConfig == nil {
		out.Reason = "instance is not in full proxy mode"
		return out
	}

	pending, err := s.buildPendingApplyPlanLocked(ctx, inst.ID)
	if err != nil {
		out.Reason = fmt.Sprintf("preview plan failed: %v", err)
		return out
	}
	if pending.preview.Noop {
		out.Reason = "no effective changes to apply"
		return out
	}

	// 基于「上次 Apply 时各 provider 文件的节点数」对 Plan 中每一个发生变化的 provider 文件执行自动应用判定：
	//   - 任何变化 provider 节点数为 0、变化超 50%、新建无基线或被删除，整个 Plan 都不得自动应用；
	//   - 防止连续刷新绕过 50% 阈值，也防止把另一来源被拦下的 0 节点快照捎带自动写入。
	lastApplyState := instSettings.LastApplyState
	eligible, reason := checkD6PlanAllProviders(
		instSettings.LastApplySHA256,
		pending.beforeConfigSHA,
		pending.afterConfigSHA,
		pending.preview.Summary.Sources,
		lastApplyState.ProviderNodeCounts,
	)
	out.Eligible = eligible
	out.Reason = reason
	out.PlanID = pending.id

	if !enabled {
		s.storePendingPlan(pending)
		if out.Reason == "" {
			out.Reason = "auto_apply_subscriptions is disabled; awaiting manual confirmation"
		}
		return out
	}
	if !eligible {
		s.storePendingPlan(pending)
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  audit.SystemActor(ModuleName),
			Action: "proxy.auto_apply.skipped",
			Target: inst.ID,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"source_id":       sourceID,
				"source_name":     sourceName,
				"prev_node_count": prevNodeCount,
				"new_node_count":  newNodeCount,
				"reason":          reason,
				"plan_id":         pending.id,
			},
			IP: "127.0.0.1",
		})
		return out
	}

	// 三个条件全部满足 -> 经由 mihomo_config Reconciler 自动 Apply，写审计与快照。
	baseForSource := lastApplyState.ProviderNodeCounts[sourceID+".yaml"]
	applySpec := pending.toConfigApplySpec(
		fmt.Sprintf("auto apply subscription update (%s: %d -> %d nodes)", sourceName, baseForSource, newNodeCount),
		"proxy.subscription.auto_apply",
		map[string]any{
			"source_id":          sourceID,
			"source_name":        sourceName,
			"applied_base_count": baseForSource,
			"new_node_count":     newNodeCount,
			"auto_applied":       true,
		},
	)
	execRes, applyErr := s.mihomoConfig.ExecuteProxyFull(ctx, audit.SystemActor(ModuleName), "127.0.0.1", applySpec)
	if applyErr != nil {
		s.storePendingPlan(pending)
		out.Applied = false
		out.Reason = fmt.Sprintf("auto apply execution failed: %v", applyErr)
		return out
	}
	out.WarningCodes = collectReconcileStepWarningCodes(execRes)
	if s.secrets != nil {
		if _, saveErr := s.saveDeployedArtifactLocked(ctx, audit.SystemActor(ModuleName), "127.0.0.1", inst.ID, "subscription_auto_apply", pending.newConfigBytes, pending.desiredProviderFiles); saveErr != nil {
			if s.logger != nil {
				s.logger.Warn("failed to persist deployed artifact after subscription auto-apply", "instance_id", inst.ID, "error", saveErr)
			}
			out.Warnings = append(out.Warnings, fmt.Sprintf("订阅已自动应用，但已部署记录保存失败（旧引用已清空，后续拉取将按哈希补建）：%v", saveErr))
			out.WarningCodes = append(out.WarningCodes, reconcile.StepWarning{
				Code: WarnDeployedArtifactSaveFailed,
				Params: map[string]any{
					"error": redact.TextWithKey(s.redactKey, saveErr.Error()),
				},
			})
		}
	}
	s.recordApplyWarningsBestEffort(ctx, inst.ID, out.WarningCodes, ApplyWarningsBaseline{
		CheckPaths:      true,
		ConfigPath:      inst.ConfigPath,
		ReloadPath:      inst.ReloadPath,
		RequireFullMode: true,
	})
	s.markInstanceApplied(inst.ID)
	out.Applied = true
	out.Reason = formatAutoApplySuccessReason(out.Warnings, out.WarningCodes)
	return out
}

func formatAutoApplySuccessReason(warnings []string, codes []reconcile.StepWarning) string {
	if len(warnings) == 0 && len(codes) == 0 {
		return "auto-applied subscription update"
	}
	var parts []string
	seen := make(map[string]struct{})
	add := func(s string) {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			parts = append(parts, s)
		}
	}
	for _, w := range codes {
		switch w.Code {
		case "mihomo.proxy_apply_state_save_failed":
			add("deployed state save failed; re-preview and apply to refresh baseline")
		case "mihomo.proxy_apply_state_read_failed":
			add("deployed state read failed; re-preview and apply to refresh baseline")
		case WarnDeployedArtifactSaveFailed:
			add("deployed artifact save failed; re-preview and apply or fetch subscription to backfill")
		case "mihomo.selector_query_failed", "mihomo.selector_option_missing", "mihomo.selector_restore_failed":
			add("selector restore incomplete (" + w.Code + ")")
		default:
			if strings.TrimSpace(w.Code) != "" {
				add(w.Code)
			}
		}
	}
	if len(parts) == 0 && len(warnings) > 0 {
		add(strings.Join(warnings, "; "))
	}
	return fmt.Sprintf("auto-applied subscription update (warning: %s)", strings.Join(parts, "; "))
}

// checkD6PlanAllProviders 对整个 Plan 的所有变化 provider 文件执行严格的自动应用安全条件检查：
//  1. config.yaml 哈希等于上次 Apply 基线（未被外部修改）；
//  2. Plan 仅涉及 provider 文件变化，config.yaml 字节无变化；
//  3. Plan 中每一个变化的 provider 文件都必须：已存在上次 Apply 基线（新建/删除均不自动应用）、新节点数 > 0、
//     且相对上次 Apply 时的节点数变化幅度不超过 50%。
func checkD6PlanAllProviders(
	lastAppliedSHA, currentConfigSHA, afterConfigSHA string,
	sources []SourceDiffSummary,
	lastAppliedCounts map[string]int,
) (bool, string) {
	if strings.TrimSpace(lastAppliedSHA) == "" || strings.TrimSpace(lastAppliedSHA) != strings.TrimSpace(currentConfigSHA) {
		return false, "config.yaml hash differs from last applied baseline (modified externally)"
	}
	if strings.TrimSpace(currentConfigSHA) != strings.TrimSpace(afterConfigSHA) {
		return false, "plan includes config.yaml changes beyond subscription provider files"
	}
	changedProviders := 0
	for _, s := range sources {
		if s.Action == "unchanged" {
			continue
		}
		changedProviders++
		if s.Action != "update" {
			return false, fmt.Sprintf("%s: provider action %q has no applied baseline and requires manual confirmation", s.SourceName, s.Action)
		}
		baseCount, hasBaseline := lastAppliedCounts[s.Filename]
		if !hasBaseline || baseCount <= 0 {
			return false, fmt.Sprintf("%s: no previous non-zero applied baseline node count", s.SourceName)
		}
		ok, reason := checkD6AutoApplyConditions(lastAppliedSHA, currentConfigSHA, afterConfigSHA, baseCount, s.AfterCount)
		if !ok {
			return false, fmt.Sprintf("%s: %s", s.SourceName, reason)
		}
	}
	if changedProviders == 0 {
		return false, "no subscription provider file changes detected"
	}
	return true, ""
}

// checkD6AutoApplyConditions 独立纯函数，检查订阅自动应用的三个条件：
//  1. 节点数不为 0，且相对上次有效节点数变化幅度不超过 50%；
//  2. config.yaml 未被外部修改（当前哈希 == last_apply_sha256）；
//  3. Plan 仅涉及 ohmynet provider 文件内容，config.yaml 自身无任何变化（beforeConfigSHA == afterConfigSHA）。
func checkD6AutoApplyConditions(lastAppliedSHA, currentConfigSHA, afterConfigSHA string, prevNodes, newNodes int) (bool, string) {
	if newNodes <= 0 {
		return false, "new node count is 0 (possible empty subscription or error page)"
	}
	if prevNodes <= 0 {
		return false, "no previous non-zero baseline node count for 50% delta check"
	}
	delta := newNodes - prevNodes
	if delta < 0 {
		delta = -delta
	}
	if delta*2 > prevNodes {
		return false, fmt.Sprintf("node count changed by more than 50%% (%d -> %d)", prevNodes, newNodes)
	}
	if strings.TrimSpace(lastAppliedSHA) == "" || strings.TrimSpace(lastAppliedSHA) != strings.TrimSpace(currentConfigSHA) {
		return false, "config.yaml hash differs from last applied baseline (modified externally)"
	}
	if strings.TrimSpace(currentConfigSHA) != strings.TrimSpace(afterConfigSHA) {
		return false, "plan includes config.yaml changes beyond subscription provider files"
	}
	return true, ""
}

// ValidateRequiredDeps 校验 proxy 服务必需的跨模块依赖均已配置。
func (s *Service) ValidateRequiredDeps() error {
	if s == nil {
		return nil
	}
	if s.deviceLookup == nil {
		return fmt.Errorf("%w: DeviceLookup", ErrDependencyMissing)
	}
	return nil
}

// StartScheduler 校验必需依赖后启动定时刷新调度器（每分钟扫描到期订阅源），并先行恢复上次未完成的实例清理任务。
func (s *Service) StartScheduler(ctx context.Context) error {
	if err := s.ValidateRequiredDeps(); err != nil {
		return err
	}
	if err := s.RecoverPendingInstanceCleanups(ctx); err != nil && s.logger != nil {
		s.logger.Warn("pending proxy instance cleanup recovery finished with errors", "error", err)
	}
	s.sched.StartLoop(ctx, schedule.LoopOptions{
		Name:     "proxy.subscription_refresh",
		Interval: 1 * time.Minute,
		Logger:   s.logger,
	}, s.runDueRefreshes)
	return nil
}

// Stop 停止定时刷新调度器及活跃控制台日志 WebSocket 客户端并等待退出。
func (s *Service) Stop() {
	s.sched.Stop()
	s.closeConsoleLogsWS()
}

func (s *Service) runDueRefreshes(ctx context.Context) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxySources)
	if err != nil {
		return
	}
	var srcs []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"kind": SourceKindSubscription, "enabled": true}).
		OrderBy("instance ASC", "order ASC").
		All(&srcs); err != nil {
		return
	}
	// 按实例分组，同一实例串行刷新。
	byInst := make(map[string][]*core.Record)
	var instOrder []string
	for _, r := range srcs {
		iid := r.GetString("instance")
		if _, ok := byInst[iid]; !ok {
			instOrder = append(instOrder, iid)
		}
		byInst[iid] = append(byInst[iid], r)
	}
	sort.Strings(instOrder)
	now := s.now().UTC()
	for _, iid := range instOrder {
		if ctx.Err() != nil {
			return
		}
		for _, sr := range byInst[iid] {
			if ctx.Err() != nil {
				return
			}
			intervalSec := sr.GetInt("refresh_interval_sec")
			if intervalSec < MinRefreshIntervalSec {
				intervalSec = DefaultRefreshIntervalSec
			}
			// 最多 ±5% 的轻微抖动避免多订阅同时撞击上游。
			jitter := time.Duration(rand.Intn(maxInt(1, intervalSec/20))) * time.Second
			due := true
			if lastStr := strings.TrimSpace(sr.GetString("last_fetch_at")); lastStr != "" {
				if lastT, err := time.Parse(time.RFC3339, lastStr); err == nil {
					if now.Sub(lastT) < time.Duration(intervalSec)*time.Second+jitter {
						due = false
					}
				}
			}
			if !due {
				continue
			}
			res, err := s.RefreshSource(ctx, audit.SystemActor(ModuleName), "127.0.0.1", sr.Id)
			if err != nil && !errors.Is(err, context.Canceled) {
				s.logger.Warn("scheduled subscription refresh error", "source_id", sr.Id, "error", err)
				continue
			}
			if res != nil && res.AutoApply != nil && (len(res.AutoApply.WarningCodes) > 0 || len(res.AutoApply.Warnings) > 0) {
				codes := make([]string, 0, len(res.AutoApply.WarningCodes))
				for _, w := range res.AutoApply.WarningCodes {
					codes = append(codes, w.Code)
				}
				s.logger.Warn("scheduled subscription auto-apply completed with warnings",
					"instance_id", iid,
					"source_id", sr.Id,
					"warning_codes", codes,
					"reason", res.AutoApply.Reason,
				)
			}
		}
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
