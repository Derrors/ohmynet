package acme

import (
	"context"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const schedulerActor = "system:scheduler"

// Start 启动 ACME 后台任务：
// 1. 启动时立即补清 acme_pending_txt 中因上次异常中断而残留的 TXT 记录；
// 2. 启动周期性自动续签调度器（默认每 12 小时巡检一次）。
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

	go func() {
		defer close(done)
		// 启动后立即补做上次中断未清理的 TXT 记录
		cleanupCtx, cancelCleanup := context.WithTimeout(runCtx, 60*time.Second)
		if cleaned := s.CleanupAllPendingTXT(cleanupCtx); cleaned > 0 {
			s.logger.Info("cleaned up stale pending ACME TXT records on startup", "count", cleaned)
		}
		cancelCleanup()

		// 启动后延迟少量时间做一次续签检查，然后按 renewCheckInterval 周期执行
		ticker := time.NewTicker(s.renewCheckInterval)
		defer ticker.Stop()

		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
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

	now := s.now().UTC()
	today := now.Format("2006-01-02")

	for _, rec := range recs {
		if ctx.Err() != nil {
			break
		}
		summary.Checked++

		due, expired := s.evaluateRenewalEligibility(rec, now, today)
		if expired && rec.GetString("status") == StatusValid {
			rec.Set("status", StatusExpired)
			_ = s.app.Save(rec)
		}
		if !due {
			summary.Skipped++
			continue
		}

		summary.Attempted++
		pending, err := s.buildIssuePlan(ctx, rec.Id)
		if err != nil {
			s.logger.Warn("failed to build ACME renewal plan", "cert_id", rec.Id, "error", err)
			summary.Failed++
			continue
		}

		rep, execErr := s.reconciler.Execute(ctx, schedulerActor, pending.plan)
		if execErr != nil || rep == nil || !rep.Success {
			summary.Failed++
			s.logger.Warn("scheduled ACME certificate renewal failed", "cert_id", rec.Id, "error", execErr)
			continue
		}
		summary.Succeeded++
	}
	return summary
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
