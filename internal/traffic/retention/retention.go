// Package retention 实现分层数据保留清理（默认分钟级 7 天、小时级 30 天）并与查询路由保持同步。
//
// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/modules/cleanup/cleanup.service.ts
//   - apps/collector/src/database/repositories/config.repository.ts
package retention

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
)

const (
	// DefaultMinuteRetentionDays 默认分钟级事实表保留天数（7 天）。
	DefaultMinuteRetentionDays = 7
	// DefaultHourlyRetentionDays 默认小时级事实表保留天数（30 天）。
	DefaultHourlyRetentionDays = 30
	// DefaultCleanupInterval 默认自动清理检查周期（6 小时）。
	DefaultCleanupInterval = 6 * time.Hour
	// vacuumThresholdRows 单轮清理删除超过该行数时触发 VACUUM。
	vacuumThresholdRows = 10000
)

// Config 定义分层数据保留策略。
type Config struct {
	MinuteDays  int  `json:"minute_retention_days"`
	HourlyDays  int  `json:"hourly_retention_days"`
	AutoCleanup bool `json:"auto_cleanup"`
}

// DefaultConfig 返回默认保留配置（7 天分钟级、30 天小时级、默认开启自动清理）。
func DefaultConfig() Config {
	return Config{
		MinuteDays:  DefaultMinuteRetentionDays,
		HourlyDays:  DefaultHourlyRetentionDays,
		AutoCleanup: true,
	}
}

// CleanupResult 记录单次清理删除的明细行数。
type CleanupResult struct {
	MinuteStatsDeleted   int64
	MinuteDimDeleted     int64
	MinuteCountryDeleted int64
	HourlyStatsDeleted   int64
	HourlyDimDeleted     int64
	HourlyCountryDeleted int64
	Vacuumed             bool
}

// Service 负责定时与按需清理过期的分钟级和小时级统计行。
type Service struct {
	db       *storage.DB
	logger   *slog.Logger
	now      func() time.Time
	interval time.Duration

	cfgMu        sync.RWMutex
	cfg          Config
	onMinuteDays func(days int)

	runMu sync.Mutex

	schedMu     sync.Mutex
	schedCancel context.CancelFunc
	schedDone   chan struct{}
}

// New 创建保留期清理服务。
func New(db *storage.DB, cfg Config, logger *slog.Logger, nowFn func() time.Time, onMinuteDays func(int)) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	cfg = normalizeConfig(cfg)
	if onMinuteDays != nil {
		onMinuteDays(cfg.MinuteDays)
	}
	return &Service{
		db:           db,
		logger:       logger,
		now:          nowFn,
		interval:     DefaultCleanupInterval,
		cfg:          cfg,
		onMinuteDays: onMinuteDays,
	}
}

func normalizeConfig(c Config) Config {
	if c.MinuteDays <= 0 {
		c.MinuteDays = DefaultMinuteRetentionDays
	}
	if c.HourlyDays <= 0 {
		c.HourlyDays = DefaultHourlyRetentionDays
	}
	return c
}

// Config 返回当前保留配置。
func (s *Service) Config() Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

// UpdateConfig 动态更新保留策略，并同步通知查询路由器的分钟级保留天数。
func (s *Service) UpdateConfig(next Config) Config {
	norm := normalizeConfig(next)
	s.cfgMu.Lock()
	s.cfg = norm
	s.cfgMu.Unlock()
	if s.onMinuteDays != nil {
		s.onMinuteDays(norm.MinuteDays)
	}
	return norm
}

// Start 启动定时清理协程（启动后立即执行一次，随后按周期执行）。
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
		if _, err := s.RunCleanup(runCtx); err != nil && runCtx.Err() == nil {
			s.logger.Warn("initial traffic retention cleanup failed", "error", err)
		}
		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				if _, err := s.RunCleanup(runCtx); err != nil && runCtx.Err() == nil {
					s.logger.Warn("scheduled traffic retention cleanup failed", "error", err)
				}
			}
		}
	}()
}

// Stop 优雅停止定时清理协程。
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

// RunCleanup 按当前配置执行一次分层清理（autoCleanup=false 时跳过）。
func (s *Service) RunCleanup(ctx context.Context) (*CleanupResult, error) {
	cfg := s.Config()
	if !cfg.AutoCleanup {
		return &CleanupResult{}, nil
	}
	return s.RunCleanupForce(ctx, cfg.MinuteDays, cfg.HourlyDays)
}

// RunCleanupForce 按指定保留天数立即执行分层清理。
func (s *Service) RunCleanupForce(ctx context.Context, minuteDays, hourlyDays int) (*CleanupResult, error) {
	s.runMu.Lock()
	defer s.runMu.Unlock()

	now := s.now().UTC()
	minuteCutoff := normalize.ToMinuteKey(now.AddDate(0, 0, -minuteDays))
	hourlyCutoff := normalize.ToHourKey(now.AddDate(0, 0, -hourlyDays))

	res := &CleanupResult{}
	if err := s.DeleteOldMinuteStats(ctx, minuteCutoff, res); err != nil {
		return res, err
	}
	if err := s.DeleteOldHourlyStats(ctx, hourlyCutoff, res); err != nil {
		return res, err
	}

	totalDeleted := res.MinuteStatsDeleted + res.HourlyStatsDeleted
	if totalDeleted > vacuumThresholdRows {
		if err := s.db.Vacuum(ctx); err != nil {
			s.logger.Warn("traffic.db vacuum after cleanup failed", "error", err)
		} else {
			res.Vacuumed = true
		}
	}
	return res, nil
}

// DeleteOldMinuteStats 仅清理分钟级事实表（minute_stats / minute_dim_stats / minute_country_stats），
// 绝不触碰小时级事实表（与 neko-master retention.test.ts 一致）。
func (s *Service) DeleteOldMinuteStats(ctx context.Context, cutoffISO string, out *CleanupResult) error {
	minuteCutoff := cutoffISO
	if len(cutoffISO) >= 16 {
		minuteCutoff = cutoffISO[:16] + ":00"
	}
	return s.db.WithWriteTx(ctx, func(tx *sql.Tx) error {
		r1, err := tx.ExecContext(ctx, `DELETE FROM minute_dim_stats WHERE minute < ?`, minuteCutoff)
		if err != nil {
			return fmt.Errorf("delete old minute_dim_stats: %w", err)
		}
		r2, err := tx.ExecContext(ctx, `DELETE FROM minute_country_stats WHERE minute < ?`, minuteCutoff)
		if err != nil {
			return fmt.Errorf("delete old minute_country_stats: %w", err)
		}
		r3, err := tx.ExecContext(ctx, `DELETE FROM minute_stats WHERE minute < ?`, minuteCutoff)
		if err != nil {
			return fmt.Errorf("delete old minute_stats: %w", err)
		}
		if out != nil {
			out.MinuteDimDeleted, _ = r1.RowsAffected()
			out.MinuteCountryDeleted, _ = r2.RowsAffected()
			out.MinuteStatsDeleted, _ = r3.RowsAffected()
		}
		return nil
	})
}

// DeleteOldHourlyStats 清理小时级事实表（hourly_stats / hourly_dim_stats / hourly_country_stats）。
func (s *Service) DeleteOldHourlyStats(ctx context.Context, cutoffHour string, out *CleanupResult) error {
	hourCutoff := cutoffHour
	if len(cutoffHour) >= 13 {
		hourCutoff = cutoffHour[:13] + ":00:00"
	}
	return s.db.WithWriteTx(ctx, func(tx *sql.Tx) error {
		r1, err := tx.ExecContext(ctx, `DELETE FROM hourly_dim_stats WHERE hour < ?`, hourCutoff)
		if err != nil {
			return fmt.Errorf("delete old hourly_dim_stats: %w", err)
		}
		r2, err := tx.ExecContext(ctx, `DELETE FROM hourly_country_stats WHERE hour < ?`, hourCutoff)
		if err != nil {
			return fmt.Errorf("delete old hourly_country_stats: %w", err)
		}
		r3, err := tx.ExecContext(ctx, `DELETE FROM hourly_stats WHERE hour < ?`, hourCutoff)
		if err != nil {
			return fmt.Errorf("delete old hourly_stats: %w", err)
		}
		if out != nil {
			out.HourlyDimDeleted, _ = r1.RowsAffected()
			out.HourlyCountryDeleted, _ = r2.RowsAffected()
			out.HourlyStatsDeleted, _ = r3.RowsAffected()
		}
		return nil
	})
}
