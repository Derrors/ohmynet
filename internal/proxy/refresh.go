package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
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

type refreshInputSnapshot struct {
	instanceID      string
	kind            string
	enabled         bool
	urlSecretID     string
	headersSecretID string
	userAgent       string
	allowPrivate    bool
	filter          string
	excludeFilter   string
	renameRules     []RenameRule
	namePrefix      string
	digest          [32]byte
}

func hashWriteString(h interface{ Write([]byte) (int, error) }, s string) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(len(s)))
	_, _ = h.Write(buf[:])
	_, _ = h.Write([]byte(s))
}

func hashWriteBool(h interface{ Write([]byte) (int, error) }, b bool) {
	if b {
		_, _ = h.Write([]byte{1})
	} else {
		_, _ = h.Write([]byte{0})
	}
}

func (s *Service) captureRefreshInputs(ctx context.Context, srcRec *core.Record) (refreshInputSnapshot, string, map[string]string, error) {
	renameRules := nonNilRenameRules(decodeJSONField[[]RenameRule](srcRec, "rename_rules"))
	renameJSON, _ := json.Marshal(renameRules)

	snap := refreshInputSnapshot{
		instanceID:      srcRec.GetString("instance"),
		kind:            srcRec.GetString("kind"),
		enabled:         srcRec.GetBool("enabled"),
		urlSecretID:     strings.TrimSpace(srcRec.GetString("url_secret")),
		headersSecretID: strings.TrimSpace(srcRec.GetString("headers_secret")),
		userAgent:       srcRec.GetString("user_agent"),
		allowPrivate:    srcRec.GetBool("allow_private"),
		filter:          srcRec.GetString("filter"),
		excludeFilter:   srcRec.GetString("exclude_filter"),
		renameRules:     renameRules,
		namePrefix:      srcRec.GetString("name_prefix"),
	}

	var firstErr error
	rawURL, urlErr := s.resolveProxySecret(ctx, snap.urlSecretID)
	urlResolved := urlErr == nil
	var urlHash [32]byte
	if urlResolved {
		urlHash = sha256.Sum256([]byte(rawURL))
	} else {
		firstErr = fmt.Errorf("resolve url secret: %w", urlErr)
	}

	headers := map[string]string{}
	headersResolved := true
	var headersHash [32]byte
	if snap.headersSecretID != "" {
		hdrJSON, hErr := s.resolveProxySecret(ctx, snap.headersSecretID)
		if hErr != nil {
			headersResolved = false
			if firstErr == nil {
				firstErr = fmt.Errorf("resolve headers secret: %w", hErr)
			}
		} else {
			headersHash = sha256.Sum256([]byte(hdrJSON))
			headers = decodeHeadersForFetch(hdrJSON)
		}
	} else {
		headersHash = sha256.Sum256(nil)
	}

	h := sha256.New()
	hashWriteString(h, snap.instanceID)
	hashWriteString(h, snap.kind)
	hashWriteBool(h, snap.enabled)
	hashWriteString(h, snap.urlSecretID)
	hashWriteBool(h, urlResolved)
	_, _ = h.Write(urlHash[:])
	hashWriteString(h, snap.headersSecretID)
	hashWriteBool(h, headersResolved)
	_, _ = h.Write(headersHash[:])
	hashWriteString(h, snap.userAgent)
	hashWriteBool(h, snap.allowPrivate)
	hashWriteString(h, snap.filter)
	hashWriteString(h, snap.excludeFilter)
	hashWriteString(h, string(renameJSON))
	hashWriteString(h, snap.namePrefix)
	copy(snap.digest[:], h.Sum(nil))

	return snap, rawURL, headers, firstErr
}

type secretMetaVersion struct {
	exists      bool
	updatedNano int64
	keyVersion  int
}

func (s *Service) snapshotSecretMeta(ctx context.Context, secretID string) secretMetaVersion {
	sid := strings.TrimSpace(secretID)
	if sid == "" || s.secrets == nil {
		return secretMetaVersion{}
	}
	meta, err := s.secrets.Get(ctx, sid)
	if err != nil || meta == nil {
		return secretMetaVersion{}
	}
	return secretMetaVersion{
		exists:      true,
		updatedNano: meta.Updated.UTC().UnixNano(),
		keyVersion:  meta.KeyVersion,
	}
}

func sourceRecordMatchesRefreshInputs(srcRec *core.Record, want refreshInputSnapshot) bool {
	if srcRec.GetString("instance") != want.instanceID ||
		srcRec.GetString("kind") != want.kind ||
		srcRec.GetBool("enabled") != want.enabled ||
		strings.TrimSpace(srcRec.GetString("url_secret")) != want.urlSecretID ||
		strings.TrimSpace(srcRec.GetString("headers_secret")) != want.headersSecretID ||
		srcRec.GetString("user_agent") != want.userAgent ||
		srcRec.GetBool("allow_private") != want.allowPrivate ||
		srcRec.GetString("filter") != want.filter ||
		srcRec.GetString("exclude_filter") != want.excludeFilter ||
		srcRec.GetString("name_prefix") != want.namePrefix {
		return false
	}
	curRename, _ := json.Marshal(nonNilRenameRules(decodeJSONField[[]RenameRule](srcRec, "rename_rules")))
	wantRename, _ := json.Marshal(nonNilRenameRules(want.renameRules))
	return string(curRename) == string(wantRename)
}

// RefreshSource 抓取、解析并归档单个 subscription 来源的加密快照：
//   - 按来源粒度串行化刷新，下载、解析、处理与快照加密均在实例锁外执行，避免慢上游阻塞同实例配置操作；
//   - 短事务提交前重查实例、来源及全部请求/处理输入（含同一 secret ID 的原地密文更新），过期结果直接返回 ErrNotFound / ErrConflict 不留副作用；
//   - 失败时保留上一份成功快照不变，累加 consecutive_failures；仅在连续失败刚好达到 3 次时通知一次；
//   - 恢复成功时清零 consecutive_failures 并写审计日志，不发恢复通知；
//   - 成功保留最近 10 份成功快照，失败快照清理严格早于 7 天的记录；
//   - 若节点发生变动且实例开启 auto_apply_subscriptions，按提交时最新设置与部署基线判断是否自动 Apply，否则生成待确认 Plan。
func (s *Service) RefreshSource(ctx context.Context, actor, ip, sourceID string) (*RefreshResult, error) {
	sourceID = strings.TrimSpace(sourceID)
	if sourceID == "" {
		return nil, ErrNotFound
	}

	// 阶段 0：按来源串行化并发刷新，防止同一来源旧请求后提交覆写新结果，同时绝不阻塞同实例其他操作。
	releaseSourceLock, err := s.acquireSourceRefreshLock(ctx, sourceID)
	if err != nil {
		return nil, err
	}
	defer releaseSourceLock()

	// 阶段 1：短读来源配置与解密输入（不占实例锁）。
	srcRec, err := s.app.FindRecordById(collections.CollectionProxySources, sourceID)
	if err != nil {
		return nil, ErrNotFound
	}
	if kind := srcRec.GetString("kind"); kind != SourceKindSubscription {
		return nil, fmt.Errorf("%w: only subscription sources can be fetched (kind=%q)", ErrInvalidInput, kind)
	}
	instID := srcRec.GetString("instance")
	if _, err := s.getInstance(ctx, instID); err != nil {
		return nil, err
	}

	startInputs, rawURL, headers, opErr := s.captureRefreshInputs(ctx, srcRec)

	// 阶段 2：锁外执行网络下载、订阅解析、节点处理与快照加密。
	var (
		fetchRes    *FetchResult
		procRes     *ProcessResult
		allWarnings []string
		snapID      string
		cipher      string
		nonce       string
		keyVer      int
	)
	if opErr == nil {
		fetchRes, opErr = s.fetcher.Fetch(ctx, FetchRequest{
			URL:          rawURL,
			Headers:      headers,
			UserAgent:    startInputs.userAgent,
			AllowPrivate: startInputs.allowPrivate,
		})
	}
	if opErr == nil {
		var parsed *ParseResult
		parsed, opErr = ParseSubscription(fetchRes.Body)
		if opErr == nil {
			procRes, opErr = ProcessNodes(parsed.Nodes, ProcessOptions{
				IsSubscription:      true,
				PlaceholderKeywords: s.placeholderKeywords,
				Filter:              startInputs.filter,
				ExcludeFilter:       startInputs.excludeFilter,
				RenameRules:         startInputs.renameRules,
				NamePrefix:          startInputs.namePrefix,
				Deduplicate:         true,
			})
			if opErr == nil {
				allWarnings = append([]string(nil), parsed.Warnings...)
				allWarnings = append(allWarnings, procRes.Warnings...)
				snapID = core.GenerateDefaultRandomId()
				var sealErr error
				cipher, nonce, keyVer, sealErr = secret.SealRecord(s.masterKey, secret.ProxySnapshotDomain(), snapID, string(fetchRes.Body))
				if sealErr != nil {
					return nil, fmt.Errorf("encrypt subscription snapshot: %w", sealErr)
				}
			}
		}
	}
	if opErr != nil && ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
		return nil, ctx.Err()
	}

	// 阶段 3：获取实例锁，先在事务外完成密钥重解析与输入摘要比对（避免 secret.Resolve 审计写入与事务写连接互斥），
	// 再在单次短事务内复核来源记录与密钥元数据并原子提交快照与来源状态。
	lock := s.instanceLock(instID)
	lock.Lock()
	defer lock.Unlock()

	if _, err := s.getInstance(ctx, instID); err != nil {
		return nil, err
	}
	preTxSrc, err := s.app.FindRecordById(collections.CollectionProxySources, sourceID)
	if err != nil {
		return nil, ErrNotFound
	}
	if preTxSrc.GetString("instance") != instID || preTxSrc.GetString("kind") != SourceKindSubscription {
		return nil, fmt.Errorf("%w: proxy source changed during refresh", ErrConflict)
	}
	preTxInputs, _, _, _ := s.captureRefreshInputs(ctx, preTxSrc)
	if preTxInputs.digest != startInputs.digest {
		return nil, fmt.Errorf("%w: proxy source inputs changed during refresh", ErrConflict)
	}
	urlMetaBeforeTx := s.snapshotSecretMeta(ctx, startInputs.urlSecretID)
	hdrMetaBeforeTx := s.snapshotSecretMeta(ctx, startInputs.headersSecretID)

	var (
		commitNow      time.Time
		commitNowStr   string
		srcName        string
		prevSnapID     string
		prevSHA        string
		prevNodeCount  int
		prevConsecFail int
		newStreak      int
		errMsg         string
		committedSnap  string
		keepSnapID     string
	)
	if opErr != nil {
		errMsg = truncateRunes(redact.TextWithKey(s.redactKey, opErr.Error()), 512)
	}

	if txErr := s.app.RunInTransaction(func(txApp core.App) error {
		txSrc, findErr := txApp.FindRecordById(collections.CollectionProxySources, sourceID)
		if findErr != nil {
			return ErrNotFound
		}
		if !sourceRecordMatchesRefreshInputs(txSrc, startInputs) {
			return fmt.Errorf("%w: proxy source inputs changed during refresh", ErrConflict)
		}
		if s.snapshotSecretMeta(ctx, startInputs.urlSecretID) != urlMetaBeforeTx ||
			s.snapshotSecretMeta(ctx, startInputs.headersSecretID) != hdrMetaBeforeTx {
			return fmt.Errorf("%w: proxy source secret changed during refresh", ErrConflict)
		}

		commitNow = s.now().UTC()
		commitNowStr = commitNow.Format(time.RFC3339)
		srcName = txSrc.GetString("name")
		prevSnapID = strings.TrimSpace(txSrc.GetString("last_success_snapshot"))
		prevConsecFail = txSrc.GetInt("consecutive_failures")
		prevSHA, prevNodeCount, _ = s.loadSnapshotMeta(txApp.DB(), prevSnapID)

		snapCol, colErr := txApp.FindCollectionByNameOrId(collections.CollectionProxySnapshots)
		if colErr != nil {
			return colErr
		}

		if opErr == nil {
			snRec := core.NewRecord(snapCol)
			snRec.Id = snapID
			snRec.Set("source", txSrc.Id)
			snRec.Set("fetched_at", commitNowStr)
			snRec.Set("status", SnapshotStatusOK)
			snRec.Set("content", cipher)
			snRec.Set("nonce", nonce)
			snRec.Set("key_version", keyVer)
			snRec.Set("sha256", fetchRes.SHA256)
			snRec.Set("node_count", len(procRes.Nodes))
			snRec.Set("parse_warnings", allWarnings)
			if saveErr := txApp.Save(snRec); saveErr != nil {
				return fmt.Errorf("save proxy snapshot: %w", saveErr)
			}

			txSrc.Set("last_fetch_at", commitNowStr)
			txSrc.Set("last_success_snapshot", snRec.Id)
			txSrc.Set("last_error", "")
			txSrc.Set("consecutive_failures", 0)
			if fetchRes.UserInfo != nil {
				txSrc.Set("userinfo", fetchRes.UserInfo)
			}
			if saveErr := txApp.Save(txSrc); saveErr != nil {
				return fmt.Errorf("update proxy source after refresh: %w", saveErr)
			}
			committedSnap = snRec.Id
			keepSnapID = snRec.Id
			return nil
		}

		newStreak = prevConsecFail + 1
		snRec := core.NewRecord(snapCol)
		snRec.Set("source", txSrc.Id)
		snRec.Set("fetched_at", commitNowStr)
		snRec.Set("status", SnapshotStatusFailed)
		snRec.Set("error", errMsg)
		snRec.Set("node_count", 0)
		if saveErr := txApp.Save(snRec); saveErr != nil {
			return fmt.Errorf("save failed proxy snapshot: %w", saveErr)
		}

		txSrc.Set("last_fetch_at", commitNowStr)
		txSrc.Set("last_error", errMsg)
		txSrc.Set("consecutive_failures", newStreak)
		if saveErr := txApp.Save(txSrc); saveErr != nil {
			return fmt.Errorf("update proxy source after failed refresh: %w", saveErr)
		}
		committedSnap = snRec.Id
		keepSnapID = prevSnapID
		return nil
	}); txErr != nil {
		return nil, txErr
	}

	// 阶段 4：短事务提交成功后的副作用（按最小列保留裁剪、审计、通知、标脏与基于最新基线的自动应用）。
	s.pruneSnapshotsForSource(sourceID, commitNow, keepSnapID)

	if opErr != nil {
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  actor,
			Action: "proxy.source.refresh",
			Target: sourceID,
			Result: audit.ResultError,
			Detail: map[string]any{
				"instance_id":          instID,
				"source_name":          srcName,
				"consecutive_failures": newStreak,
				"error":                errMsg,
			},
			IP: ip,
		})

		// 仅在同一轮连续失败刚好达到第 3 次时发一次通知，之后不重复告警，直到成功后重置。
		notified := false
		if newStreak == ConsecutiveFailureNotify && s.notifier != nil {
			_ = s.notifier.Notify(ctx, notify.Event{
				Module:     ModuleName,
				Event:      "subscription_fetch_failed",
				Severity:   notify.SeverityWarn,
				TargetID:   sourceID,
				TargetName: srcName,
				Title:      fmt.Sprintf("订阅 %s 连续抓取失败 %d 次", srcName, newStreak),
				Message:    fmt.Sprintf("已保留上一份成功快照（%d 个节点），最新错误：%s", prevNodeCount, errMsg),
				Detail: map[string]any{
					"instance_id":          instID,
					"source_id":            sourceID,
					"source_name":          srcName,
					"consecutive_failures": newStreak,
					"prev_node_count":      prevNodeCount,
				},
				OccurredAt: s.now().UTC(),
			})
			notified = true
		}

		var autoApply *AutoApplyCheckResult
		if instSettings, sErr := s.getInstanceSettings(s.app, instID); sErr == nil {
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
			SourceID:            sourceID,
			SourceName:          srcName,
			SnapshotID:          committedSnap,
			Status:              SnapshotStatusFailed,
			NodeCount:           0,
			PrevNodeCount:       prevNodeCount,
			ConsecutiveFailures: newStreak,
			Notified:            notified,
			Error:               errMsg,
			AutoApply:           autoApply,
		}, nil
	}

	changed := prevSHA != fetchRes.SHA256 || prevNodeCount != len(procRes.Nodes)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.source.refresh",
		Target: sourceID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":     instID,
			"source_name":     srcName,
			"snapshot_id":     committedSnap,
			"node_count":      len(procRes.Nodes),
			"prev_node_count": prevNodeCount,
			"changed":         changed,
			"recovered_from":  prevConsecFail,
		},
		IP: ip,
	})
	if prevConsecFail > 0 {
		// 订阅拉取恢复时写 proxy.source.fetch_recovered 审计，不发通知。
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  audit.SystemActor(ModuleName),
			Action: "proxy.source.fetch_recovered",
			Target: sourceID,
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
		SourceID:            sourceID,
		SourceName:          srcName,
		SnapshotID:          committedSnap,
		Status:              SnapshotStatusOK,
		NodeCount:           len(procRes.Nodes),
		PrevNodeCount:       prevNodeCount,
		Changed:             changed,
		ConsecutiveFailures: 0,
		Warnings:            allWarnings,
		UserInfo:            fetchRes.UserInfo,
	}

	// 若节点有变化且实例为 full 模式，按提交时最新设置与部署基线评估订阅自动应用（沿用 proxy -> managed 锁序）。
	if changed {
		s.markInstanceModelChanged(instID)
		res.AutoApply = s.evaluateAndMaybeAutoApplySubscriptionLocked(ctx, instID, sourceID, srcName, prevNodeCount, len(procRes.Nodes))
	}
	return res, nil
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

// pruneSnapshotsForSource 仅通过最小列分批查询保留最近 10 份成功快照（且绝不删除 last_success_snapshot），
// 并清理严格早于 7 天的非成功快照，不将历史加密正文载入内存。
func (s *Service) pruneSnapshotsForSource(sourceID string, now time.Time, keepSnapID string) {
	snapCol, err := s.app.FindCollectionByNameOrId(collections.CollectionProxySnapshots)
	if err != nil {
		return
	}

	keepID := strings.TrimSpace(keepSnapID)
	if keepID == "" {
		keepID = s.loadSourceLastSuccessSnapshotID(s.app.DB(), sourceID)
	}
	keepOther := MaxSuccessSnapshotsPerSrc
	excludeID := ""
	if keepID != "" {
		var exists proxySnapshotIDRow
		if err := proxySnapshotOKExistsQuery(s.app.DB(), sourceID, keepID).One(&exists); err == nil && exists.ID == keepID {
			excludeID = keepID
			keepOther = MaxSuccessSnapshotsPerSrc - 1
		}
	}

	for {
		var rows []proxySnapshotIDRow
		if err := proxySnapshotExcessOKIDsQuery(s.app.DB(), sourceID, excludeID, keepOther, proxySnapshotDeleteBatchSize).All(&rows); err != nil || len(rows) == 0 {
			break
		}
		ids := make([]string, len(rows))
		for i, r := range rows {
			ids[i] = r.ID
		}
		deleted, _ := deleteProxySnapshotIDs(s.app, snapCol, ids, false)
		if deleted == 0 || len(rows) < proxySnapshotDeleteBatchSize {
			break
		}
	}

	cutoff := now.UTC().Add(-FailedSnapshotRetention)
	afterID := ""
	for {
		var rows []proxySnapshotRetentionRow
		if err := proxySnapshotNonOKBatchQuery(s.app.DB(), sourceID, afterID, proxySnapshotDeleteBatchSize).All(&rows); err != nil || len(rows) == 0 {
			break
		}
		afterID = rows[len(rows)-1].ID
		toDelete := make([]string, 0)
		for _, r := range rows {
			if t, ok := parseSnapshotTime(r.FetchedAt); ok && t.Before(cutoff) {
				toDelete = append(toDelete, r.ID)
			}
		}
		if len(toDelete) > 0 {
			_, _ = deleteProxySnapshotIDs(s.app, snapCol, toDelete, false)
		}
		if len(rows) < proxySnapshotDeleteBatchSize {
			break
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
