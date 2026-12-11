package acme

import (
	"context"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/reconcile"
	"github.com/Derrors/ohmynet/migrations"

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
// 1. 启动时立即补清 acme_pending_txt 中因上次异常中断而残留的 TXT 记录；
// 2. 启动约 1 分钟后先执行一次自动续签巡检（M5，防止频繁重启导致 12h ticker 永远不触发）；
// 3. 随后按 renewCheckInterval（默认 12h）周期巡检续签并重试远端 TXT 残留清理（S6）。
func (s *Service) Start(ctx context.Context) {
	s.schedMu.Lock()
	defer s.schedMu.Unlock()
	if s.schedCancel != nil {
		return
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.schedCancel = cancel
	s.schedDone = done

	startedAt := s.now().UTC()
	go func() {
		defer close(done)
		// 启动后仅补清早于启动时刻且未被签发锁占用的残留 TXT，避免与进程启动后立即发起的签发竞态（M3a review-3 建议 2）。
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
	}()
}

// Stop 优雅停止后台续签调度器并等待其退出。
func (s *Service) Stop() {
	s.schedMu.Lock()
	cancel := s.schedCancel
	done := s.schedDone
	s.schedCancel = nil
	s.schedDone = nil
	s.schedMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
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
	col, err := s.app.FindCollectionByNameOrId(migrations.CollectionCertificates)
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
			_ = s.notifyCertUpdated(ctx)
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
