package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/schedule"
	"github.com/Derrors/ohmynet/internal/core/secret"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// AutoApplyCheckResult 描述订阅自动应用的条件检查结论。
type AutoApplyCheckResult struct {
	Enabled      bool                    `json:"enabled"`
	Eligible     bool                    `json:"eligible"`
	Applied      bool                    `json:"applied"`
	Reason       string                  `json:"reason,omitempty"`
	PlanID       string                  `json:"plan_id,omitempty"`
	Warnings     []string                `json:"warnings,omitempty"`
	WarningCodes []reconcile.StepWarning `json:"warning_codes,omitempty"`
}

// RefreshResult 描述单次订阅源刷新的结果（凭据不出现在任何字段中）。
type RefreshResult struct {
	SourceID            string                `json:"source_id"`
	SourceName          string                `json:"source_name"`
	SnapshotID          string                `json:"snapshot_id"`
	Status              string                `json:"status"` // ok | failed
	NodeCount           int                   `json:"node_count"`
	PrevNodeCount       int                   `json:"prev_node_count"`
	Changed             bool                  `json:"changed"`
	ConsecutiveFailures int                   `json:"consecutive_failures"`
	Notified            bool                  `json:"notified"`
	Warnings            []string              `json:"warnings,omitempty"`
	Error               string                `json:"error,omitempty"`
	UserInfo            *UserInfo             `json:"userinfo,omitempty"`
	AutoApply           *AutoApplyCheckResult `json:"auto_apply,omitempty"`
}

func sha256Sum(b []byte) [32]byte {
	return sha256.Sum256(b)
}

// RefreshSource 抓取、解析并归档单个 subscription 来源的加密快照（§3 #7、A1、D6）：
//   - 失败时保留上一份成功快照不变，累加 consecutive_failures；仅在连续失败刚好达到 3 次时通知一次（A1）；
//   - 恢复成功时清零 consecutive_failures 并写审计日志，不发恢复通知（A1）；
//   - 成功保留最近 10 份成功快照，失败快照清理早于 7 天的记录（§2）；
//   - 若节点发生变动且实例开启 auto_apply_subscriptions，按 D6 三个条件判断是否自动 Apply，否则生成待确认 Plan。
func (s *Service) RefreshSource(ctx context.Context, actor, ip, sourceID string) (*RefreshResult, error) {
	srcRec, err := s.app.FindRecordById(collections.CollectionProxySources, strings.TrimSpace(sourceID))
	if err != nil {
		return nil, ErrNotFound
	}
	instID := srcRec.GetString("instance")
	lock := s.instanceLock(instID)
	lock.Lock()
	defer lock.Unlock()

	// 重新加载最新记录（锁内防并发竞争）
	srcRec, err = s.app.FindRecordById(collections.CollectionProxySources, srcRec.Id)
	if err != nil {
		return nil, ErrNotFound
	}
	return s.refreshSourceLocked(ctx, actor, ip, srcRec)
}

func (s *Service) refreshSourceLocked(ctx context.Context, actor, ip string, srcRec *core.Record) (*RefreshResult, error) {
	kind := srcRec.GetString("kind")
	if kind != SourceKindSubscription {
		return nil, fmt.Errorf("%w: only subscription sources can be fetched (kind=%q)", ErrInvalidInput, kind)
	}
	instID := srcRec.GetString("instance")
	srcName := srcRec.GetString("name")
	now := s.now().UTC()
	nowStr := now.Format(time.RFC3339)

	// 记录刷新前的成功快照哈希与有效节点数（用于判断是否变化及 D6 50% 阈值校验）。
	prevSnapID := strings.TrimSpace(srcRec.GetString("last_success_snapshot"))
	prevNodeCount := 0
	prevSHA := ""
	if prevSnapID != "" {
		if prevSnap, err := s.app.FindRecordById(collections.CollectionProxySnapshots, prevSnapID); err == nil {
			prevNodeCount = prevSnap.GetInt("node_count")
			prevSHA = prevSnap.GetString("sha256")
		}
	}
	prevConsecFail := srcRec.GetInt("consecutive_failures")

	// 从密钥库解密 URL 与可选 Header（仅驻留内存，绝不打日志）。
	rawURL, err := s.resolveProxySecret(ctx, srcRec.GetString("url_secret"))
	if err != nil {
		return s.recordRefreshFailure(ctx, actor, ip, srcRec, prevNodeCount, prevConsecFail, nowStr, fmt.Errorf("resolve url secret: %w", err))
	}
	headers := map[string]string{}
	if hdrSecID := strings.TrimSpace(srcRec.GetString("headers_secret")); hdrSecID != "" {
		hdrJSON, hErr := s.resolveProxySecret(ctx, hdrSecID)
		if hErr != nil {
			return s.recordRefreshFailure(ctx, actor, ip, srcRec, prevNodeCount, prevConsecFail, nowStr, fmt.Errorf("resolve headers secret: %w", hErr))
		}
		headers = decodeHeadersForFetch(hdrJSON)
	}

	fetchRes, fetchErr := s.fetcher.Fetch(ctx, FetchRequest{
		URL:          rawURL,
		Headers:      headers,
		UserAgent:    srcRec.GetString("user_agent"),
		AllowPrivate: srcRec.GetBool("allow_private"),
	})
	if fetchErr != nil {
		return s.recordRefreshFailure(ctx, actor, ip, srcRec, prevNodeCount, prevConsecFail, nowStr, fetchErr)
	}

	parsed, parseErr := ParseSubscription(fetchRes.Body)
	if parseErr != nil {
		return s.recordRefreshFailure(ctx, actor, ip, srcRec, prevNodeCount, prevConsecFail, nowStr, parseErr)
	}

	procRes, procErr := ProcessNodes(parsed.Nodes, ProcessOptions{
		IsSubscription:      true,
		PlaceholderKeywords: s.placeholderKeywords,
		Filter:              srcRec.GetString("filter"),
		ExcludeFilter:       srcRec.GetString("exclude_filter"),
		RenameRules:         decodeJSONField[[]RenameRule](srcRec, "rename_rules"),
		NamePrefix:          srcRec.GetString("name_prefix"),
		Deduplicate:         true,
	})
	if procErr != nil {
		return s.recordRefreshFailure(ctx, actor, ip, srcRec, prevNodeCount, prevConsecFail, nowStr, procErr)
	}

	allWarnings := append([]string(nil), parsed.Warnings...)
	allWarnings = append(allWarnings, procRes.Warnings...)

	// 加密归档成功快照。
	snapCol, err := s.app.FindCollectionByNameOrId(collections.CollectionProxySnapshots)
	if err != nil {
		return nil, err
	}
	snRec := core.NewRecord(snapCol)
	snRec.Id = core.GenerateDefaultRandomId()
	cipher, nonce, keyVer, err := secret.SealRecord(s.masterKey, secret.ProxySnapshotDomain(), snRec.Id, string(fetchRes.Body))
	if err != nil {
		return nil, fmt.Errorf("encrypt subscription snapshot: %w", err)
	}
	snRec.Set("source", srcRec.Id)
	snRec.Set("fetched_at", nowStr)
	snRec.Set("status", SnapshotStatusOK)
	snRec.Set("content", cipher)
	snRec.Set("nonce", nonce)
	snRec.Set("key_version", keyVer)
	snRec.Set("sha256", fetchRes.SHA256)
	snRec.Set("node_count", len(procRes.Nodes))
	snRec.Set("parse_warnings", allWarnings)
	if err := s.app.Save(snRec); err != nil {
		return nil, fmt.Errorf("save proxy snapshot: %w", err)
	}

	// 更新来源运行时状态；如果此前处于连续失败状态，记录恢复审计事件且不发通知（A1）。
	srcRec.Set("last_fetch_at", nowStr)
	srcRec.Set("last_success_snapshot", snRec.Id)
	srcRec.Set("last_error", "")
	srcRec.Set("consecutive_failures", 0)
	if fetchRes.UserInfo != nil {
		srcRec.Set("userinfo", fetchRes.UserInfo)
	}
	if err := s.app.Save(srcRec); err != nil {
		return nil, fmt.Errorf("update proxy source after refresh: %w", err)
	}

	s.pruneSnapshotsForSource(srcRec.Id, now)

	changed := prevSHA != fetchRes.SHA256 || prevNodeCount != len(procRes.Nodes)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.source.refresh",
		Target: srcRec.Id,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":     instID,
			"source_name":     srcName,
			"snapshot_id":     snRec.Id,
			"node_count":      len(procRes.Nodes),
			"prev_node_count": prevNodeCount,
			"changed":         changed,
			"recovered_from":  prevConsecFail,
		},
		IP: ip,
	})
	if prevConsecFail > 0 {
		// A1 / M11 #2：恢复时写 proxy.source.fetch_recovered 审计，不发通知。
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  audit.SystemActor(ModuleName),
			Action: "proxy.source.fetch_recovered",
			Target: srcRec.Id,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"instance_id":          instID,
				"source_name":          srcName,
				"previous_fail_streak": prevConsecFail,
				"node_count":           len(procRes.Nodes),
			},
			IP: ip,
		})
	}

	res := &RefreshResult{
		SourceID:            srcRec.Id,
		SourceName:          srcName,
		SnapshotID:          snRec.Id,
		Status:              SnapshotStatusOK,
		NodeCount:           len(procRes.Nodes),
		PrevNodeCount:       prevNodeCount,
		Changed:             changed,
		ConsecutiveFailures: 0,
		Warnings:            allWarnings,
		UserInfo:            fetchRes.UserInfo,
	}

	// D6：若节点有变化且实例为 full 模式，评估订阅自动应用的三个条件。
	if changed {
		s.markInstanceModelChanged(instID)
		res.AutoApply = s.evaluateAndMaybeAutoApplySubscriptionLocked(ctx, instID, srcRec.Id, srcName, prevNodeCount, len(procRes.Nodes))
	}
	return res, nil
}

func (s *Service) recordRefreshFailure(
	ctx context.Context,
	actor, ip string,
	srcRec *core.Record,
	prevNodeCount, prevConsecFail int,
	nowStr string,
	cause error,
) (*RefreshResult, error) {
	errMsg := redact.TextWithKey(s.redactKey, cause.Error())
	// S5：按 UTF-8 rune 截断错误信息，避免在多字节字符中间截断。
	errMsg = truncateRunes(errMsg, 512)
	newStreak := prevConsecFail + 1

	// 保存失败快照记录（不覆盖 last_success_snapshot，确保编译不受影响，§3 #7）。
	snapID := ""
	if snapCol, err := s.app.FindCollectionByNameOrId(collections.CollectionProxySnapshots); err == nil {
		snRec := core.NewRecord(snapCol)
		snRec.Set("source", srcRec.Id)
		snRec.Set("fetched_at", nowStr)
		snRec.Set("status", SnapshotStatusFailed)
		snRec.Set("error", errMsg)
		snRec.Set("node_count", 0)
		if err := s.app.Save(snRec); err == nil {
			snapID = snRec.Id
		}
	}

	srcRec.Set("last_fetch_at", nowStr)
	srcRec.Set("last_error", errMsg)
	srcRec.Set("consecutive_failures", newStreak)
	_ = s.app.Save(srcRec)
	s.pruneSnapshotsForSource(srcRec.Id, s.now().UTC())

	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.source.refresh",
		Target: srcRec.Id,
		Result: audit.ResultError,
		Detail: map[string]any{
			"instance_id":          srcRec.GetString("instance"),
			"source_name":          srcRec.GetString("name"),
			"consecutive_failures": newStreak,
			"error":                errMsg,
		},
		IP: ip,
	})

	// A1：仅在同一轮连续失败刚好达到第 3 次时发一次通知，之后不重复告警，直到成功后重置。
	notified := false
	if newStreak == ConsecutiveFailureNotify && s.notifier != nil {
		_ = s.notifier.Notify(ctx, notify.Event{
			Module:     ModuleName,
			Event:      "subscription_fetch_failed",
			Severity:   notify.SeverityWarn,
			TargetID:   srcRec.Id,
			TargetName: srcRec.GetString("name"),
			Title:      fmt.Sprintf("订阅 %s 连续抓取失败 %d 次", srcRec.GetString("name"), newStreak),
			Message:    fmt.Sprintf("已保留上一份成功快照（%d 个节点），最新错误：%s", prevNodeCount, errMsg),
			Detail: map[string]any{
				"instance_id":          srcRec.GetString("instance"),
				"source_id":            srcRec.Id,
				"source_name":          srcRec.GetString("name"),
				"consecutive_failures": newStreak,
				"prev_node_count":      prevNodeCount,
			},
			OccurredAt: s.now().UTC(),
		})
		notified = true
	}

	var autoApply *AutoApplyCheckResult
	if instSettings, sErr := s.getInstanceSettings(s.app, srcRec.GetString("instance")); sErr == nil {
		if instSettings.AutoApplySubscriptions || instSettings.ProxyMode == ProxyModeFull {
			autoApply = &AutoApplyCheckResult{
				Enabled:  instSettings.AutoApplySubscriptions,
				Eligible: false,
				Applied:  false,
				Reason:   "subscription refresh failed; previous snapshot retained: " + errMsg,
			}
		}
	}

	return &RefreshResult{
		SourceID:            srcRec.Id,
		SourceName:          srcRec.GetString("name"),
		SnapshotID:          snapID,
		Status:              SnapshotStatusFailed,
		NodeCount:           0,
		PrevNodeCount:       prevNodeCount,
		ConsecutiveFailures: newStreak,
		Notified:            notified,
		Error:               errMsg,
		AutoApply:           autoApply,
	}, nil
}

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

// checkD6PlanAllProviders 对整个 Plan 的所有变化 provider 文件执行严格的 D6 条件检查（B4）：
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

// pruneSnapshotsForSource 保留最近 10 份成功快照，并清理早于 7 天的失败快照（§2）。
func (s *Service) pruneSnapshotsForSource(sourceID string, now time.Time) {
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionProxySnapshots)
	if err != nil {
		return
	}
	var all []*core.Record
	if err := s.app.RecordQuery(col).
		Where(dbx.HashExp{"source": sourceID}).
		OrderBy("fetched_at DESC", "created DESC").
		All(&all); err != nil {
		return
	}
	okCount := 0
	cutoff := now.Add(-FailedSnapshotRetention)
	for _, r := range all {
		st := r.GetString("status")
		if st == SnapshotStatusOK {
			okCount++
			if okCount > MaxSuccessSnapshotsPerSrc {
				_ = s.app.Delete(r)
			}
			continue
		}
		if t, err := time.Parse(time.RFC3339, r.GetString("fetched_at")); err == nil && t.Before(cutoff) {
			_ = s.app.Delete(r)
		}
	}
}

// StartScheduler 启动订阅定时刷新调度器，并在启动时补完上次中断或失败的实例删除级联清理任务。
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
	// 按实例分组，同一实例串行刷新（§3 #8）。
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

func decodeHeadersForFetch(rawJSON string) map[string]string {
	out := map[string]string{}
	var m map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &m); err != nil {
		return out
	}
	for k, v := range m {
		switch x := v.(type) {
		case string:
			out[k] = x
		case []any:
			if len(x) > 0 {
				out[k] = anyToString(x[0])
			}
		case []string:
			if len(x) > 0 {
				out[k] = x[0]
			}
		}
	}
	return out
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
