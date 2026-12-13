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

	"github.com/Derrors/ohmynet/internal/core/schedule"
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
	// defaultDeleteBatchSize 每批按 rowid 删除的最大行数，批间释放写锁以免阻塞并发流量刷盘（S6）。
	defaultDeleteBatchSize = 5000
	// checkpointThresholdRows 单轮清理删除超过该行数时执行 incremental_vacuum(200) 与非阻塞被动 WAL checkpoint。
	checkpointThresholdRows = 10000
	// defaultIncrementalVacuumPages 单次大批量删除后渐进回收的最大页数。
	defaultIncrementalVacuumPages = 200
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
	MinuteStatsDeleted         int64
	MinuteDimDeleted           int64
	MinuteCountryDeleted       int64
	InboundRouteMinuteDeleted  int64
	InboundTunnelMinuteDeleted int64
	HourlyStatsDeleted         int64
	HourlyDimDeleted           int64
	HourlyCountryDeleted       int64
	InboundRouteHourlyDeleted  int64
	InboundTunnelHourlyDeleted int64
	IncrementalVacuumed        bool
	Checkpointed               bool
}

// Service 负责定时与按需清理过期的分钟级和小时级统计行。
type Service struct {
	db                  *storage.DB
	logger              *slog.Logger
	now                 func() time.Time
	interval            time.Duration
	batchSize           int
	checkpointThreshold int64

	cfgMu        sync.RWMutex
	cfg          Config
	onMinuteDays func(days int)

	runMu sync.Mutex
	sched schedule.Runner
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
		db:                  db,
		logger:              logger,
		now:                 nowFn,
		interval:            DefaultCleanupInterval,
		batchSize:           defaultDeleteBatchSize,
		checkpointThreshold: checkpointThresholdRows,
		cfg:                 cfg,
		onMinuteDays:        onMinuteDays,
	}
}

// SetBatchSize 设置单批删除行数（主要用于单元测试验证多批次分批删除）。
func (s *Service) SetBatchSize(n int) {
	if n > 0 {
		s.batchSize = n
	}
}

// SetCheckpointThreshold 设置触发 incremental_vacuum 与被动 checkpoint 的删除行数阈值（主要用于单元测试）。
func (s *Service) SetCheckpointThreshold(n int64) {
	if n >= 0 {
		s.checkpointThreshold = n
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
	s.sched.StartLoop(ctx, schedule.LoopOptions{
		Name:           "traffic.retention",
		Interval:       s.interval,
		RunImmediately: true,
		Logger:         s.logger,
	}, func(runCtx context.Context) {
		if _, err := s.RunCleanup(runCtx); err != nil && runCtx.Err() == nil {
			s.logger.Warn("scheduled traffic retention cleanup failed", "error", err)
		}
	})
}

// Stop 优雅停止定时清理协程。
func (s *Service) Stop() {
	s.sched.Stop()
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

	totalDeleted := res.MinuteStatsDeleted + res.MinuteDimDeleted + res.MinuteCountryDeleted +
		res.InboundRouteMinuteDeleted + res.InboundTunnelMinuteDeleted +
		res.HourlyStatsDeleted + res.HourlyDimDeleted + res.HourlyCountryDeleted +
		res.InboundRouteHourlyDeleted + res.InboundTunnelHourlyDeleted
	if totalDeleted > s.checkpointThreshold {
		// 先渐进回收空闲页再执行非阻塞被动 WAL checkpoint + PRAGMA optimize，
		// 既实际回收磁盘空间又避免全库 VACUUM 长时间阻塞流量刷盘。
		if err := s.db.IncrementalVacuum(ctx, defaultIncrementalVacuumPages); err != nil {
			s.logger.Warn("traffic.db incremental vacuum after cleanup failed", "error", err)
		} else {
			res.IncrementalVacuumed = true
		}
		if err := s.db.CheckpointPassive(ctx); err != nil {
			s.logger.Warn("traffic.db passive checkpoint after cleanup failed", "error", err)
		} else {
			res.Checkpointed = true
		}
	}
	return res, nil
}

// deleteTableInBatches 按 rowid 分批删除过期记录，批间释放写锁以让并发流量刷盘及时完成（S6）。
func (s *Service) deleteTableInBatches(ctx context.Context, table, timeCol, cutoff string) (int64, error) {
	batchSize := s.batchSize
	if batchSize <= 0 {
		batchSize = defaultDeleteBatchSize
	}
	q := fmt.Sprintf(`DELETE FROM %s WHERE rowid IN (SELECT rowid FROM %s WHERE %s < ? LIMIT ?)`, table, table, timeCol)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		var deleted int64
		err := s.db.WithWriteTx(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, q, cutoff, batchSize)
			if err != nil {
				return fmt.Errorf("delete old %s: %w", table, err)
			}
			deleted, _ = res.RowsAffected()
			return nil
		})
		if err != nil {
			return total, err
		}
		total += deleted
		if deleted < int64(batchSize) {
			break
		}
	}
	return total, nil
}

// DeleteOldMinuteStats 仅清理分钟级事实表（出站与 M7 入站分钟表），
// 绝不触碰小时级事实表（与 neko-master retention.test.ts 一致）。
func (s *Service) DeleteOldMinuteStats(ctx context.Context, cutoffISO string, out *CleanupResult) error {
	minuteCutoff := cutoffISO
	if len(cutoffISO) >= 16 {
		minuteCutoff = cutoffISO[:16] + ":00"
	}
	d1, err := s.deleteTableInBatches(ctx, "minute_dim_stats", "minute", minuteCutoff)
	if err != nil {
		return err
	}
	d2, err := s.deleteTableInBatches(ctx, "minute_country_stats", "minute", minuteCutoff)
	if err != nil {
		return err
	}
	d3, err := s.deleteTableInBatches(ctx, "minute_stats", "minute", minuteCutoff)
	if err != nil {
		return err
	}
	d4, err := s.deleteTableInBatches(ctx, "inbound_route_minute_stats", "minute", minuteCutoff)
	if err != nil {
		return err
	}
	d5, err := s.deleteTableInBatches(ctx, "inbound_tunnel_minute_stats", "minute", minuteCutoff)
	if err != nil {
		return err
	}
	if out != nil {
		out.MinuteDimDeleted = d1
		out.MinuteCountryDeleted = d2
		out.MinuteStatsDeleted = d3
		out.InboundRouteMinuteDeleted = d4
		out.InboundTunnelMinuteDeleted = d5
	}
	return nil
}

// DeleteOldHourlyStats 清理小时级事实表（出站与 M7 入站小时表）。
func (s *Service) DeleteOldHourlyStats(ctx context.Context, cutoffHour string, out *CleanupResult) error {
	hourCutoff := cutoffHour
	if len(cutoffHour) >= 13 {
		hourCutoff = cutoffHour[:13] + ":00:00"
	}
	d1, err := s.deleteTableInBatches(ctx, "hourly_dim_stats", "hour", hourCutoff)
	if err != nil {
		return err
	}
	d2, err := s.deleteTableInBatches(ctx, "hourly_country_stats", "hour", hourCutoff)
	if err != nil {
		return err
	}
	d3, err := s.deleteTableInBatches(ctx, "hourly_stats", "hour", hourCutoff)
	if err != nil {
		return err
	}
	d4, err := s.deleteTableInBatches(ctx, "inbound_route_hourly_stats", "hour", hourCutoff)
	if err != nil {
		return err
	}
	d5, err := s.deleteTableInBatches(ctx, "inbound_tunnel_hourly_stats", "hour", hourCutoff)
	if err != nil {
		return err
	}
	if out != nil {
		out.HourlyDimDeleted = d1
		out.HourlyCountryDeleted = d2
		out.HourlyStatsDeleted = d3
		out.InboundRouteHourlyDeleted = d4
		out.InboundTunnelHourlyDeleted = d5
	}
	return nil
}
