package proxy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/notify"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/secret"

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

type refreshSecretCheck struct {
	id      string
	missing bool
	rev     secret.ValueRevision
}

type refreshInputSnapshot struct {
	instanceID      string
	kind            string
	enabled         bool
	urlSecretID     string
	headersSecretID string
	urlSecret       refreshSecretCheck
	headersSecret   refreshSecretCheck
	userAgent       string
	allowPrivate    bool
	filter          string
	excludeFilter   string
	renameRules     []RenameRule
	namePrefix      string
}

func isTransientSecretReadError(rev secret.ValueRevision, err error) bool {
	return err != nil && rev.IsZero() && !errors.Is(err, secret.ErrNotFound)
}

func (s *Service) captureRefreshInputs(ctx context.Context, srcRec *core.Record) (refreshInputSnapshot, string, map[string]string, error, error) {
	renameRules := nonNilRenameRules(decodeJSONField[[]RenameRule](srcRec, "rename_rules"))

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
	rawURL, urlRev, urlErr := s.resolveProxySecretWithRevision(ctx, snap.urlSecretID)
	if isTransientSecretReadError(urlRev, urlErr) {
		return snap, "", nil, nil, fmt.Errorf("read url secret: %w", urlErr)
	}
	snap.urlSecret = refreshSecretCheck{
		id:      snap.urlSecretID,
		missing: errors.Is(urlErr, secret.ErrNotFound),
		rev:     urlRev,
	}
	if urlErr != nil {
		firstErr = fmt.Errorf("resolve url secret: %w", urlErr)
	}

	headers := map[string]string{}
	if snap.headersSecretID != "" {
		hdrJSON, hdrRev, hErr := s.resolveProxySecretWithRevision(ctx, snap.headersSecretID)
		if isTransientSecretReadError(hdrRev, hErr) {
			return snap, "", nil, nil, fmt.Errorf("read headers secret: %w", hErr)
		}
		snap.headersSecret = refreshSecretCheck{
			id:      snap.headersSecretID,
			missing: errors.Is(hErr, secret.ErrNotFound),
			rev:     hdrRev,
		}
		if hErr != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("resolve headers secret: %w", hErr)
			}
		} else {
			headers = decodeHeadersForFetch(hdrJSON)
		}
	}

	return snap, rawURL, headers, firstErr, nil
}

func (s *Service) verifyRefreshSecretInTx(txApp core.App, chk refreshSecretCheck) error {
	if chk.id == "" {
		return nil
	}
	if s.secrets == nil {
		return errors.New("secret store unavailable")
	}
	curRev, err := s.secrets.ValueRevisionInApp(txApp, chk.id)
	if err != nil {
		if errors.Is(err, secret.ErrNotFound) {
			if chk.missing {
				return nil
			}
			return fmt.Errorf("%w: proxy source secret changed during refresh", ErrConflict)
		}
		return fmt.Errorf("verify proxy source secret revision: %w", err)
	}
	if chk.missing || chk.rev.IsZero() || !curRev.Equal(chk.rev) {
		return fmt.Errorf("%w: proxy source secret changed during refresh", ErrConflict)
	}
	return nil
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

type refreshFetchedSnapshot struct {
	fetchRes    *FetchResult
	procRes     *ProcessResult
	allWarnings []string
	snapID      string
	cipher      string
	nonce       string
	keyVer      int
}

type refreshCommitOutcome struct {
	commitNow      time.Time
	srcName        string
	prevSHA        string
	prevNodeCount  int
	prevConsecFail int
	newStreak      int
	committedSnap  string
	keepSnapID     string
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
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("load proxy source %q: %w", sourceID, err)
	}
	if kind := srcRec.GetString("kind"); kind != SourceKindSubscription {
		return nil, fmt.Errorf("%w: only subscription sources can be fetched (kind=%q)", ErrInvalidInput, kind)
	}
	instID := srcRec.GetString("instance")
	if _, err := s.getInstance(ctx, instID); err != nil {
		return nil, err
	}

	startInputs, rawURL, headers, opErr, readErr := s.captureRefreshInputs(ctx, srcRec)
	if readErr != nil {
		return nil, readErr
	}

	// 阶段 2：锁外执行网络下载、订阅解析、节点处理与快照加密。
	fetched, opErr, fatalErr := s.fetchAndSealSubscriptionSnapshot(ctx, rawURL, headers, startInputs, opErr)
	if fatalErr != nil {
		return nil, fatalErr
	}

	// 阶段 3：获取实例锁，在单次短事务读视图下原子复核实例、来源记录与密钥值修订标记，再提交快照与来源状态。
	lock := s.instanceLock(instID)
	lock.Lock()
	defer lock.Unlock()

	errMsg := ""
	if opErr != nil {
		errMsg = truncateRunes(redact.TextWithKey(s.redactKey, opErr.Error()), 512)
	}
	if s.beforeRefreshCommitTx != nil {
		s.beforeRefreshCommitTx()
	}

	commit, txErr := s.commitRefreshSnapshotTx(ctx, instID, sourceID, startInputs, fetched, opErr, errMsg)
	if txErr != nil {
		return nil, txErr
	}

	// 阶段 4：短事务提交成功后的副作用（按最小列保留裁剪、审计、通知、标脏与基于最新基线的自动应用）。
	s.pruneSnapshotsForSource(sourceID, commit.commitNow, commit.keepSnapID)

	if opErr != nil {
		return s.finalizeFailedRefresh(ctx, actor, ip, instID, sourceID, commit, errMsg), nil
	}
	return s.finalizeSucceededRefreshLocked(ctx, actor, ip, instID, sourceID, commit, fetched), nil
}

// fetchAndSealSubscriptionSnapshot 在锁外抓取订阅、解析并处理节点、完成快照正文加密。
func (s *Service) fetchAndSealSubscriptionSnapshot(
	ctx context.Context,
	rawURL string,
	headers map[string]string,
	startInputs refreshInputSnapshot,
	opErr error,
) (*refreshFetchedSnapshot, error, error) {
	out := &refreshFetchedSnapshot{}
	if opErr == nil {
		out.fetchRes, opErr = s.fetcher.Fetch(ctx, FetchRequest{
			URL:          rawURL,
			Headers:      headers,
			UserAgent:    startInputs.userAgent,
			AllowPrivate: startInputs.allowPrivate,
		})
	}
	if opErr == nil {
		var parsed *ParseResult
		parsed, opErr = ParseSubscription(out.fetchRes.Body)
		if opErr == nil {
			out.procRes, opErr = ProcessNodes(parsed.Nodes, ProcessOptions{
				IsSubscription:      true,
				PlaceholderKeywords: s.placeholderKeywords,
				Filter:              startInputs.filter,
				ExcludeFilter:       startInputs.excludeFilter,
				RenameRules:         startInputs.renameRules,
				NamePrefix:          startInputs.namePrefix,
				Deduplicate:         true,
			})
			if opErr == nil {
				out.allWarnings = append([]string(nil), parsed.Warnings...)
				out.allWarnings = append(out.allWarnings, out.procRes.Warnings...)
				out.snapID = core.GenerateDefaultRandomId()
				var sealErr error
				out.cipher, out.nonce, out.keyVer, sealErr = secret.SealRecord(s.masterKey, secret.ProxySnapshotDomain(), out.snapID, string(out.fetchRes.Body))
				if sealErr != nil {
					return nil, nil, fmt.Errorf("encrypt subscription snapshot: %w", sealErr)
				}
			}
		}
	}
	if opErr != nil && ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
		return nil, nil, ctx.Err()
	}
	return out, opErr, nil
}

// commitRefreshSnapshotTx 在单次短事务读视图下复核来源/密钥未并发修改，并原子提交快照与来源状态。
func (s *Service) commitRefreshSnapshotTx(
	ctx context.Context,
	instID, sourceID string,
	startInputs refreshInputSnapshot,
	fetched *refreshFetchedSnapshot,
	opErr error,
	errMsg string,
) (refreshCommitOutcome, error) {
	var out refreshCommitOutcome
	txErr := s.app.RunInTransaction(func(txApp core.App) error {
		if _, instErr := s.getInstanceInTx(ctx, txApp, instID); instErr != nil {
			return instErr
		}
		txSrc, findErr := txApp.FindRecordById(collections.CollectionProxySources, sourceID)
		if findErr != nil {
			if errors.Is(findErr, sql.ErrNoRows) {
				return ErrNotFound
			}
			return fmt.Errorf("reload proxy source %q: %w", sourceID, findErr)
		}
		if txSrc.GetString("instance") != instID || txSrc.GetString("kind") != SourceKindSubscription ||
			!sourceRecordMatchesRefreshInputs(txSrc, startInputs) {
			return fmt.Errorf("%w: proxy source inputs changed during refresh", ErrConflict)
		}
		if err := s.verifyRefreshSecretInTx(txApp, startInputs.urlSecret); err != nil {
			return err
		}
		if err := s.verifyRefreshSecretInTx(txApp, startInputs.headersSecret); err != nil {
			return err
		}

		out.commitNow = s.now().UTC()
		commitNowStr := out.commitNow.Format(time.RFC3339)
		out.srcName = txSrc.GetString("name")
		prevSnapID := strings.TrimSpace(txSrc.GetString("last_success_snapshot"))
		out.prevConsecFail = txSrc.GetInt("consecutive_failures")
		out.prevSHA, out.prevNodeCount, _ = s.loadSnapshotMeta(txApp.DB(), prevSnapID)

		snapCol, colErr := txApp.FindCollectionByNameOrId(collections.CollectionProxySnapshots)
		if colErr != nil {
			return colErr
		}

		if opErr == nil {
			snRec := core.NewRecord(snapCol)
			snRec.Id = fetched.snapID
			snRec.Set("source", txSrc.Id)
			snRec.Set("fetched_at", commitNowStr)
			snRec.Set("status", SnapshotStatusOK)
			snRec.Set("content", fetched.cipher)
			snRec.Set("nonce", fetched.nonce)
			snRec.Set("key_version", fetched.keyVer)
			snRec.Set("sha256", fetched.fetchRes.SHA256)
			snRec.Set("node_count", len(fetched.procRes.Nodes))
			snRec.Set("parse_warnings", fetched.allWarnings)
			if saveErr := txApp.Save(snRec); saveErr != nil {
				return fmt.Errorf("save proxy snapshot: %w", saveErr)
			}

			txSrc.Set("last_fetch_at", commitNowStr)
			txSrc.Set("last_success_snapshot", snRec.Id)
			txSrc.Set("last_error", "")
			txSrc.Set("consecutive_failures", 0)
			if fetched.fetchRes.UserInfo != nil {
				txSrc.Set("userinfo", fetched.fetchRes.UserInfo)
			}
			if saveErr := txApp.Save(txSrc); saveErr != nil {
				return fmt.Errorf("update proxy source after refresh: %w", saveErr)
			}
			out.committedSnap = snRec.Id
			out.keepSnapID = snRec.Id
			return nil
		}

		out.newStreak = out.prevConsecFail + 1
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
		txSrc.Set("consecutive_failures", out.newStreak)
		if saveErr := txApp.Save(txSrc); saveErr != nil {
			return fmt.Errorf("update proxy source after failed refresh: %w", saveErr)
		}
		out.committedSnap = snRec.Id
		out.keepSnapID = prevSnapID
		return nil
	})
	return out, txErr
}

// finalizeFailedRefresh 在刷新失败提交后记录审计、触发连续 3 次失败告警并组装返回体。
func (s *Service) finalizeFailedRefresh(
	ctx context.Context,
	actor, ip, instID, sourceID string,
	commit refreshCommitOutcome,
	errMsg string,
) *RefreshResult {
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.source.refresh",
		Target: sourceID,
		Result: audit.ResultError,
		Detail: map[string]any{
			"instance_id":          instID,
			"source_name":          commit.srcName,
			"consecutive_failures": commit.newStreak,
			"error":                errMsg,
		},
		IP: ip,
	})

	// 仅在同一轮连续失败刚好达到第 3 次时发一次通知，之后不重复告警，直到成功后重置。
	notified := false
	if commit.newStreak == ConsecutiveFailureNotify && s.notifier != nil {
		_ = s.notifier.Notify(ctx, notify.Event{
			Module:     ModuleName,
			Event:      "subscription_fetch_failed",
			Severity:   notify.SeverityWarn,
			TargetID:   sourceID,
			TargetName: commit.srcName,
			Title:      fmt.Sprintf("订阅 %s 连续抓取失败 %d 次", commit.srcName, commit.newStreak),
			Message:    fmt.Sprintf("已保留上一份成功快照（%d 个节点），最新错误：%s", commit.prevNodeCount, errMsg),
			Detail: map[string]any{
				"instance_id":          instID,
				"source_id":            sourceID,
				"source_name":          commit.srcName,
				"consecutive_failures": commit.newStreak,
				"prev_node_count":      commit.prevNodeCount,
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
		SourceName:          commit.srcName,
		SnapshotID:          commit.committedSnap,
		Status:              SnapshotStatusFailed,
		NodeCount:           0,
		PrevNodeCount:       commit.prevNodeCount,
		ConsecutiveFailures: commit.newStreak,
		Notified:            notified,
		Error:               errMsg,
		AutoApply:           autoApply,
	}
}

// finalizeSucceededRefreshLocked 在刷新成功提交后记录审计、恢复日志、标脏并评估订阅自动应用。
func (s *Service) finalizeSucceededRefreshLocked(
	ctx context.Context,
	actor, ip, instID, sourceID string,
	commit refreshCommitOutcome,
	fetched *refreshFetchedSnapshot,
) *RefreshResult {
	changed := commit.prevSHA != fetched.fetchRes.SHA256 || commit.prevNodeCount != len(fetched.procRes.Nodes)
	audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
		Actor:  actor,
		Action: "proxy.source.refresh",
		Target: sourceID,
		Result: audit.ResultOK,
		Detail: map[string]any{
			"instance_id":     instID,
			"source_name":     commit.srcName,
			"snapshot_id":     commit.committedSnap,
			"node_count":      len(fetched.procRes.Nodes),
			"prev_node_count": commit.prevNodeCount,
			"changed":         changed,
			"recovered_from":  commit.prevConsecFail,
		},
		IP: ip,
	})
	if commit.prevConsecFail > 0 {
		// 订阅拉取恢复时写 proxy.source.fetch_recovered 审计，不发通知。
		audit.RecordOrWarn(ctx, s.audit, s.logger, audit.Event{
			Actor:  audit.SystemActor(ModuleName),
			Action: "proxy.source.fetch_recovered",
			Target: sourceID,
			Result: audit.ResultOK,
			Detail: map[string]any{
				"instance_id":          instID,
				"source_name":          commit.srcName,
				"previous_fail_streak": commit.prevConsecFail,
				"node_count":           len(fetched.procRes.Nodes),
			},
			IP: ip,
		})
	}

	res := &RefreshResult{
		SourceID:            sourceID,
		SourceName:          commit.srcName,
		SnapshotID:          commit.committedSnap,
		Status:              SnapshotStatusOK,
		NodeCount:           len(fetched.procRes.Nodes),
		PrevNodeCount:       commit.prevNodeCount,
		Changed:             changed,
		ConsecutiveFailures: 0,
		Warnings:            fetched.allWarnings,
		UserInfo:            fetched.fetchRes.UserInfo,
	}

	// 若节点有变化且实例为 full 模式，按提交时最新设置与部署基线评估订阅自动应用（沿用 proxy -> managed 锁序）。
	if changed {
		s.markInstanceModelChanged(instID)
		res.AutoApply = s.evaluateAndMaybeAutoApplySubscriptionLocked(ctx, instID, sourceID, commit.srcName, commit.prevNodeCount, len(fetched.procRes.Nodes))
	}
	return res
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
