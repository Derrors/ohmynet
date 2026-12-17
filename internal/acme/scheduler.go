package acme

import (
	"context"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/internal/core/redact"
	"github.com/Derrors/ohmynet/internal/core/secret"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const schedulerActor = "system:scheduler"

type schedulerOriginKey struct{}

func withSchedulerOrigin(ctx context.Context) context.Context {
	return context.WithValue(ctx, schedulerOriginKey{}, true)
}

func isSchedulerOrigin(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(schedulerOriginKey{}).(bool)
	return v
}

// Start 启动 ACME 后台任务：
// 0. 校验必需的跨模块依赖均已注入，缺失时拒绝启动；
// 1. 启动时立即补清 acme_pending_txt 中因上次异常中断而残留的 TXT 记录；
// 2. 启动约 1 分钟后先执行一次自动续签巡检；
// 3. 随后按 renewCheckInterval（默认 12h）周期巡检续签并重试远端 TXT 残留清理。
func (s *Service) Start(ctx context.Context) error {
	if err := s.ValidateRequiredDeps(); err != nil {
		return err
	}
	startedAt := s.now().UTC()
	s.schedRunner.Start(ctx, "acme.renew", s.logger, func(runCtx context.Context) {
		// 1. 启动时立即恢复已配置导出目录中可能残留的受管临时/备份文件（并在需要时重新导出有效证书）。
		expCtx, cancelExp := context.WithTimeout(runCtx, 30*time.Second)
		if recovered := s.RecoverStartupExports(expCtx); recovered > 0 {
			s.logger.Info("recovered ACME certificate export directories on startup", "count", recovered)
		}
		cancelExp()

		// 2. 启动后仅补清早于启动时刻且未被签发锁占用的残留 TXT，避免与进程启动后立即发起的签发竞态。
		cleanupCtx, cancelCleanup := context.WithTimeout(runCtx, 60*time.Second)
		if cleaned := s.CleanupStartupPendingTXT(cleanupCtx, startedAt); cleaned > 0 {
			s.logger.Info("cleaned up stale pending ACME TXT records on startup", "count", cleaned)
		}
		cancelCleanup()

		// M5：启动延迟（默认 1 分钟）后先检查一次
		initialTimer := time.NewTimer(s.initialRenewDelay)
		select {
		case <-runCtx.Done():
			initialTimer.Stop()
			return
		case <-initialTimer.C:
			s.RenewDueCertificates(runCtx)
		}

		// 随后按 renewCheckInterval 周期执行续签巡检与残留 TXT 补清（S6）
		ticker := time.NewTicker(s.renewCheckInterval)
		defer ticker.Stop()

		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				cCtx, cCancel := context.WithTimeout(runCtx, 60*time.Second)
				// R1：定时清理仅处理超出安全年龄且当前无签发锁占用的陈旧 TXT 记录，避免误删进行中的 DNS-01 挑战。
				if cleaned := s.CleanupStalePendingTXT(cCtx); cleaned > 0 {
					s.logger.Info("cleaned up stale pending ACME TXT records during periodic sweep", "count", cleaned)
				}
				cCancel()
				s.RenewDueCertificates(runCtx)
			}
		}
	})
	return nil
}

// Stop 优雅停止后台续签调度器并等待其退出。
func (s *Service) Stop() {
	s.schedRunner.Stop()
}

// RecoverStartupExports 在服务启动时扫描所有配置了 export_dir 的证书记录：
//   - 先检测存量配置中是否存在多张证书指向同一规范真实目录（含符号链接别名），发现冲突时记录告警并跳过自动恢复/重导，防止互相覆盖；
//   - 对无冲突目录先 TryLock 证书签发锁（issueLockForCert）：若该证书正处于签发中（锁已被占用），记录日志并跳过而不阻塞启动流程；
//   - 成功拿到签发锁后再获取记录锁（recordLockForCert），执行受管残留文件恢复与清理；
//   - 若确实发现并恢复了崩溃残留且该证书当前拥有有效签发材料，则在签发锁保护下立即重新成对导出最新证书与私钥，
//     避免与启动后立即发起的新签发并发交错，也避免目录在下次续签前（最长约 60 天）停留在旧态或残缺态。
func (s *Service) RecoverStartupExports(ctx context.Context) int {
	if s.exportRoot == "" {
		return 0
	}
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		return 0
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC", "id ASC").All(&recs); err != nil {
		s.logger.Warn("failed to list certificates for startup export recovery", "error", redact.TextWithKey(nil, err.Error()))
		return 0
	}

	// 启动期预检存量重复的规范 export_dir（含符号链接别名），冲突证书仅告警并跳过自动重导。
	canonicalOwners := make(map[string][]string, len(recs))
	for _, r := range recs {
		rawDir := strings.TrimSpace(r.GetString("export_dir"))
		if rawDir == "" {
			continue
		}
		if resolved, rErr := ResolveSafeExportDir(s.exportRoot, rawDir); rErr == nil {
			canonicalOwners[resolved] = append(canonicalOwners[resolved], r.Id)
		}
	}
	conflictingCertIDs := make(map[string]bool)
	for resolvedDir, owners := range canonicalOwners {
		if len(owners) <= 1 {
			continue
		}
		s.logger.Warn("detected duplicate ACME export_dir across certificates on startup; skipping automatic recovery and re-export",
			"resolved_dir", resolvedDir,
			"cert_ids", owners,
		)
		for _, id := range owners {
			conflictingCertIDs[id] = true
		}
	}

	recoveredCount := 0
	now := s.now().UTC()
	for _, r := range recs {
		select {
		case <-ctx.Done():
			return recoveredCount
		default:
		}
		if strings.TrimSpace(r.GetString("export_dir")) == "" {
			continue
		}
		if conflictingCertIDs[r.Id] {
			continue
		}

		// 遵守全局锁序 issueLockForCert -> recordLockForCert -> exportDirLock，避免重导与并发新签发交错覆盖；
		// 使用 TryLock 与 CleanupStalePendingTXT 保持一致：若该证书正在签发中（持续数分钟的 DNS-01 流程），直接跳过而不阻塞启动恢复。
		issueMu := s.issueLockForCert(r.Id)
		if !issueMu.TryLock() {
			s.logger.Info("skipping startup ACME export recovery because certificate issuance is in progress",
				"cert_id", r.Id,
			)
			continue
		}
		if s.recoverCertExportWithIssueLockHeld(ctx, r.Id, now, false) {
			recoveredCount++
		}
		issueMu.Unlock()
	}
	return recoveredCount
}

// recoverCertExportWithIssueLockHeld 在调用方已持有 certID 签发锁的前提下，按全局锁序
// issueLockForCert -> recordLockForCert -> exportDirLock 恢复并清理受管导出残留文件；
// 若确有残留且证书当前具备有效签发材料，则在签发锁保护下重新成对导出最新证书与私钥。
// 当 checkConflict 为 true 时，会先校验规范真实目录不存在多证书冲突，避免误触重复目录。
func (s *Service) recoverCertExportWithIssueLockHeld(ctx context.Context, certID string, now time.Time, checkConflict bool) bool {
	if s.exportRoot == "" {
		return false
	}
	recMu := s.recordLockForCert(certID)
	recMu.Lock()
	fresh, findErr := s.findCertRecord(certID)
	if findErr != nil {
		recMu.Unlock()
		return false
	}
	exportDir := strings.TrimSpace(fresh.GetString("export_dir"))
	if exportDir == "" {
		recMu.Unlock()
		return false
	}
	if checkConflict {
		if resolvedDir, rErr := ResolveSafeExportDir(s.exportRoot, exportDir); rErr == nil {
			if conflictID, cErr := s.findConflictingExportCert(fresh.Id, resolvedDir); cErr != nil || conflictID != "" {
				recMu.Unlock()
				s.logger.Warn("skipping ACME export leftover recovery due to conflicting export_dir",
					"cert_id", fresh.Id,
					"conflict_cert_id", conflictID,
					"export_dir", exportDir,
				)
				return false
			}
		}
	}
	hadLeftover, recErr := RecoverExportDir(s.exportRoot, exportDir)
	if recErr != nil {
		recMu.Unlock()
		s.logger.Warn("ACME export leftover recovery failed",
			"cert_id", fresh.Id,
			"export_dir", exportDir,
			"error", redact.TextWithKey(nil, recErr.Error()),
		)
		return false
	}
	if !hadLeftover {
		recMu.Unlock()
		return false
	}

	certPEM := fresh.GetString("cert_pem")
	keyID := strings.TrimSpace(fresh.GetString("key"))
	canReexport := strings.TrimSpace(certPEM) != "" && keyID != "" && hasCurrentlyValidCert(fresh, now)
	recMu.Unlock()

	if canReexport {
		resolveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		keyPEM, keyErr := s.secrets.Resolve(secret.WithCaller(resolveCtx, ModuleName), keyID)
		if keyErr != nil {
			s.logger.Warn("ACME export recovery re-export key resolve failed",
				"cert_id", certID,
				"export_dir", exportDir,
				"error", redact.TextWithKey(nil, keyErr.Error()),
			)
			return true
		}
		if _, expErr := s.exportCertificateChecked(fresh.Id, exportDir, []byte(certPEM), []byte(keyPEM)); expErr != nil {
			s.logger.Warn("ACME export recovery re-export failed",
				"cert_id", certID,
				"export_dir", exportDir,
				"error", redact.TextWithKey(nil, expErr.Error()),
			)
		}
	}
	return true
}

// RenewSummary 记录单轮自动续签巡检结果（供日志与单元测试断言）。
type RenewSummary struct {
	Checked   int
	Attempted int
	Succeeded int
	Failed    int
	Skipped   int
}

// RenewDueCertificates 巡检全部已签发证书，对距 not_after <= RenewBefore（默认 30 天）
// 且未处于退避期、当日尝试次数未达上限（4 次/日）的证书，以 system:scheduler 身份通过 Executor 自动续签。
// M9：处理每张证书前在记录锁下重新读取最新数据库状态，防止覆盖并发续签或手工编辑。
func (s *Service) RenewDueCertificates(ctx context.Context) RenewSummary {
	var summary RenewSummary
	col, err := s.app.FindCollectionByNameOrId(collections.CollectionCertificates)
	if err != nil {
		return summary
	}
	var recs []*core.Record
	if err := s.app.RecordQuery(col).OrderBy("created ASC", "id ASC").All(&recs); err != nil {
		s.logger.Warn("failed to list certificates for renewal check", "error", err)
		return summary
	}

	certIDs := make([]string, 0, len(recs))
	for _, r := range recs {
		certIDs = append(certIDs, r.Id)
	}

	for _, certID := range certIDs {
		if ctx.Err() != nil {
			break
		}
		summary.Checked++

		// M9：每张证书处理前加记录锁重新读取最新记录再判断，避免用过期快照覆写状态
		now := s.now().UTC()
		today := now.Format("2006-01-02")
		due := false
		markedExpired := false

		recMu := s.recordLockForCert(certID)
		recMu.Lock()
		freshRec, findErr := s.findCertRecord(certID)
		if findErr == nil {
			var expired bool
			due, expired = s.evaluateRenewalEligibility(freshRec, now, today)
			if expired && freshRec.GetString("status") == StatusValid {
				freshRec.Set("status", StatusExpired)
				if saveErr := s.app.Save(freshRec); saveErr == nil {
					markedExpired = true
				}
			}
		}
		recMu.Unlock()

		if findErr != nil {
			summary.Skipped++
			continue
		}
		if markedExpired {
			if reloadErr := s.notifyCertUpdated(ctx); reloadErr != nil {
				s.logger.Warn("reload ingress certificates after marking certificate expired failed",
					"cert_id", certID,
					"error", reloadErr,
				)
			}
		}
		if !due {
			summary.Skipped++
			continue
		}

		summary.Attempted++
		pending, err := s.buildIssuePlan(ctx, certID)
		if err != nil {
			s.logger.Warn("failed to build ACME renewal plan", "cert_id", certID, "error", err)
			summary.Failed++
			continue
		}

		rep, execErr := s.reconciler.Execute(withSchedulerOrigin(ctx), schedulerActor, pending.plan)
		if execErr != nil || rep == nil || !rep.Success {
			summary.Failed++
			s.logger.Warn("scheduled ACME certificate renewal failed", "cert_id", certID, "error", execErr)
			continue
		}
		// 建议 1：若在签发锁内重检发现证书已不再到期（所有步骤均为 StatusSkipped），单独计入 Skipped 而非 Succeeded。
		if allStepsSkipped(rep) {
			summary.Attempted--
			summary.Skipped++
			continue
		}
		summary.Succeeded++
	}
	return summary
}

func allStepsSkipped(rep *reconcile.Result) bool {
	if rep == nil || len(rep.Steps) == 0 {
		return false
	}
	for _, st := range rep.Steps {
		if st.Status != reconcile.StatusSkipped {
			return false
		}
	}
	return true
}

func (s *Service) evaluateRenewalEligibility(rec *core.Record, now time.Time, today string) (due bool, expired bool) {
	status := rec.GetString("status")
	// 仅对已签发过（拥有 not_after）的证书做自动续签；从未手动签发的 pending 草案不自动触发
	notAfterStr := strings.TrimSpace(rec.GetString("not_after"))
	if notAfterStr == "" || status == StatusPending {
		return false, false
	}
	notAfter, err := time.Parse(time.RFC3339, notAfterStr)
	if err != nil {
		return false, false
	}
	if !notAfter.After(now) {
		expired = true
	}

	// 检查 30 天（s.renewBefore）阈值
	if now.Add(s.renewBefore).Before(notAfter) {
		return false, expired
	}

	// 检查当日尝试上限（每 UTC 自然日最多 4 次）
	attempts := rec.GetInt("daily_attempts")
	if rec.GetString("daily_attempts_date") != today {
		attempts = 0
	}
	if attempts >= MaxDailyAttempts {
		return false, expired
	}

	// 检查指数退避截止时间
	if nextStr := strings.TrimSpace(rec.GetString("next_attempt_at")); nextStr != "" {
		if nextAt, parseErr := time.Parse(time.RFC3339, nextStr); parseErr == nil {
			if now.Before(nextAt) {
				return false, expired
			}
		}
	}

	return true, expired
}
