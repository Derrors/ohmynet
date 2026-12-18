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
	// DefaultCumulativeRetentionDays 默认累计统计与规则映射按最后活动时间保留天数（90 天，0 表示永久）。
	DefaultCumulativeRetentionDays = 90
	// DefaultGeoIPCacheMaxAgeDays 默认磁盘 geoip_cache 的内部最大保留天数（30 天，不作为用户设置项）。
	DefaultGeoIPCacheMaxAgeDays = 30
	// DefaultGeoIPCacheMaxEntries 默认磁盘 geoip_cache 的内部最大条目上限（100,000 个 IP）。
	DefaultGeoIPCacheMaxEntries = 100000
	// DefaultCleanupInterval 默认自动清理检查周期（6 小时）。
	DefaultCleanupInterval = 6 * time.Hour
	// defaultDeleteBatchSize 每批按 rowid 删除的最大行数，批间释放写锁以免阻塞并发流量刷盘。
	defaultDeleteBatchSize = 5000
	// checkpointThresholdRows 单轮清理删除超过该行数时执行 incremental_vacuum(200) 与非阻塞被动 WAL checkpoint。
	checkpointThresholdRows = 10000
	// defaultIncrementalVacuumPages 单次大批量删除后渐进回收的最大页数。
	defaultIncrementalVacuumPages = 200
)

// Config 定义分层数据保留策略（CumulativeDays=0 表示永久保留累计统计行，不影响时序表）。
type Config struct {
	MinuteDays     int  `json:"minute_retention_days"`
	HourlyDays     int  `json:"hourly_retention_days"`
	CumulativeDays int  `json:"cumulative_retention_days"`
	AutoCleanup    bool `json:"auto_cleanup"`
}

// CleanupResult 记录单次清理删除的明细行数（含 10 张时序表、13 张累计计数表、rule_proxy_map 及 geoip_cache）。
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

	DomainStatsDeleted       int64
	IPStatsDeleted           int64
	ProxyStatsDeleted        int64
	RuleStatsDeleted         int64
	CountryStatsDeleted      int64
	DeviceStatsDeleted       int64
	DeviceDomainStatsDeleted int64
	DeviceIPStatsDeleted     int64
	DomainProxyStatsDeleted  int64
	IPProxyStatsDeleted      int64
	RuleChainTrafficDeleted  int64
	RuleDomainTrafficDeleted int64
	RuleIPTrafficDeleted     int64
	RuleProxyMapDeleted      int64

	GeoIPCacheExpiredDeleted int64
	GeoIPCacheEvictedDeleted int64

	IncrementalVacuumed bool
	Checkpointed        bool
}

// CumulativeDeleted 返回全部 13 张累计计数表与 rule_proxy_map 的合计删除行数。
func (r *CleanupResult) CumulativeDeleted() int64 {
	if r == nil {
		return 0
	}
	return r.DomainStatsDeleted + r.IPStatsDeleted + r.ProxyStatsDeleted +
		r.RuleStatsDeleted + r.CountryStatsDeleted + r.DeviceStatsDeleted +
		r.DeviceDomainStatsDeleted + r.DeviceIPStatsDeleted +
		r.DomainProxyStatsDeleted + r.IPProxyStatsDeleted +
		r.RuleChainTrafficDeleted + r.RuleDomainTrafficDeleted +
		r.RuleIPTrafficDeleted + r.RuleProxyMapDeleted
}

// TotalDeleted 返回本轮清理在所有表（时序、累计、映射与 GeoIP 缓存）上的合计删除行数。
func (r *CleanupResult) TotalDeleted() int64 {
	if r == nil {
		return 0
	}
	return r.MinuteStatsDeleted + r.MinuteDimDeleted + r.MinuteCountryDeleted +
		r.InboundRouteMinuteDeleted + r.InboundTunnelMinuteDeleted +
		r.HourlyStatsDeleted + r.HourlyDimDeleted + r.HourlyCountryDeleted +
		r.InboundRouteHourlyDeleted + r.InboundTunnelHourlyDeleted +
		r.CumulativeDeleted() +
		r.GeoIPCacheExpiredDeleted + r.GeoIPCacheEvictedDeleted
}

// Service 负责定时与按需清理过期的分钟级、小时级、累计统计行以及收敛有界 GeoIP 持久缓存。
type Service struct {
	db                  *storage.DB
	logger              *slog.Logger
	now                 func() time.Time
	interval            time.Duration
	batchSize           int
	checkpointThreshold int64
	geoIPMaxAge         time.Duration
	geoIPMaxEntries     int
	afterBatchHook      func(table string, batchNum int)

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
		geoIPMaxAge:         time.Duration(DefaultGeoIPCacheMaxAgeDays) * 24 * time.Hour,
		geoIPMaxEntries:     DefaultGeoIPCacheMaxEntries,
		cfg:                 cfg,
		onMinuteDays:        onMinuteDays,
	}
}

func normalizeConfig(c Config) Config {
	if c.MinuteDays <= 0 {
		c.MinuteDays = DefaultMinuteRetentionDays
	}
	if c.HourlyDays <= 0 {
		c.HourlyDays = DefaultHourlyRetentionDays
	}
	if c.CumulativeDays < 0 {
		c.CumulativeDays = 0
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

// RunCleanup 按当前配置执行一次分层清理与 GeoIP 缓存收敛：
// - AutoCleanup=false 时跳过全部流量统计表（分钟、小时、累计）的自动删除；
// - CumulativeDays=0 时跳过 13 张累计表与 rule_proxy_map，仍执行已启用的分钟/小时清理；
// - geoip_cache 为独立内部缓存，不受 AutoCleanup 或累计天数影响，始终按内部默认上限收敛。
func (s *Service) RunCleanup(ctx context.Context) (*CleanupResult, error) {
	cfg := s.Config()
	return s.runCleanup(ctx, cfg.AutoCleanup, cfg.MinuteDays, cfg.HourlyDays, cfg.CumulativeDays)
}

// RunCleanupForce 按指定保留天数立即执行分层清理（含累计清理与 GeoIP 缓存收敛）。
func (s *Service) RunCleanupForce(ctx context.Context, minuteDays, hourlyDays, cumulativeDays int) (*CleanupResult, error) {
	return s.runCleanup(ctx, true, minuteDays, hourlyDays, cumulativeDays)
}

func (s *Service) runCleanup(ctx context.Context, cleanStats bool, minuteDays, hourlyDays, cumulativeDays int) (*CleanupResult, error) {
	s.runMu.Lock()
	defer s.runMu.Unlock()

	now := s.now().UTC()
	res := &CleanupResult{}

	if cleanStats {
		minuteCutoff := normalize.ToMinuteKey(now.AddDate(0, 0, -minuteDays))
		hourlyCutoff := normalize.ToHourKey(now.AddDate(0, 0, -hourlyDays))

		if err := s.DeleteOldMinuteStats(ctx, minuteCutoff, res); err != nil {
			return res, err
		}
		if err := s.DeleteOldHourlyStats(ctx, hourlyCutoff, res); err != nil {
			return res, err
		}
		if cumulativeDays > 0 {
			cumulativeCutoff := now.AddDate(0, 0, -cumulativeDays)
			if err := s.DeleteOldCumulativeStats(ctx, cumulativeCutoff, res); err != nil {
				return res, err
			}
		}
	}

	if err := s.PruneGeoIPCache(ctx, res); err != nil {
		return res, err
	}

	if res.TotalDeleted() > s.checkpointThreshold {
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

// PruneGeoIPCache 按内部年龄与条目上限分批清理 geoip_cache（与累计保留期解耦）。
func (s *Service) PruneGeoIPCache(ctx context.Context, out *CleanupResult) error {
	var cutoff time.Time
	if s.geoIPMaxAge > 0 {
		cutoff = s.now().UTC().Add(-s.geoIPMaxAge)
	}
	expired, evicted, err := s.db.PruneGeoIPCache(ctx, cutoff, s.geoIPMaxEntries)
	if out != nil {
		out.GeoIPCacheExpiredDeleted = expired
		out.GeoIPCacheEvictedDeleted = evicted
	}
	return err
}

// deleteCumulativeTableInBatches 按 last_seen 索引范围分批删除严格早于截止点的累计统计或映射行。
// 每批在独立短写事务中重新扫描并再次校验 last_seen 谓词，避免跨批次预取 rowid 导致并发刷新行被误删。
func (s *Service) deleteCumulativeTableInBatches(ctx context.Context, table, cutoffCanonical string) (int64, error) {
	batchSize := s.batchSize
	if batchSize <= 0 {
		batchSize = defaultDeleteBatchSize
	}
	q := fmt.Sprintf(`
		DELETE FROM %s
		WHERE rowid IN (
			SELECT rowid FROM %s
			WHERE last_seen >= ?
			  AND last_seen < ?
			  AND LENGTH(last_seen) = 30
			  AND SUBSTR(last_seen, 11, 1) = 'T'
			  AND SUBSTR(last_seen, 20, 1) = '.'
			  AND SUBSTR(last_seen, 30, 1) = 'Z'
			LIMIT ?
		)
		AND last_seen >= ?
		AND last_seen < ?
		AND LENGTH(last_seen) = 30
		AND SUBSTR(last_seen, 11, 1) = 'T'
		AND SUBSTR(last_seen, 20, 1) = '.'
		AND SUBSTR(last_seen, 30, 1) = 'Z'
	`, table, table)

	var total int64
	for batchNum := 1; ; batchNum++ {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		var deleted int64
		err := s.db.WithWriteTx(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, q,
				normalize.CanonicalUTCMin, cutoffCanonical, batchSize,
				normalize.CanonicalUTCMin, cutoffCanonical,
			)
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
		if s.afterBatchHook != nil && deleted > 0 {
			s.afterBatchHook(table, batchNum)
		}
		if deleted < int64(batchSize) {
			break
		}
	}
	return total, nil
}

// DeleteOldCumulativeStats 清理 13 张累计计数表与 rule_proxy_map 中 last_seen 严格早于 cutoff 的整行；
// 边界时刻（last_seen == cutoff）保留，绝不触碰 traffic_meta 与 10 张时序事实表。
func (s *Service) DeleteOldCumulativeStats(ctx context.Context, cutoff time.Time, out *CleanupResult) error {
	cutoffStr := normalize.FormatCanonicalUTC(cutoff.UTC())
	targets := []struct {
		table string
		dest  func(int64)
	}{
		{"domain_stats", func(n int64) {
			if out != nil {
				out.DomainStatsDeleted = n
			}
		}},
		{"ip_stats", func(n int64) {
			if out != nil {
				out.IPStatsDeleted = n
			}
		}},
		{"proxy_stats", func(n int64) {
			if out != nil {
				out.ProxyStatsDeleted = n
			}
		}},
		{"rule_stats", func(n int64) {
			if out != nil {
				out.RuleStatsDeleted = n
			}
		}},
		{"country_stats", func(n int64) {
			if out != nil {
				out.CountryStatsDeleted = n
			}
		}},
		{"device_stats", func(n int64) {
			if out != nil {
				out.DeviceStatsDeleted = n
			}
		}},
		{"device_domain_stats", func(n int64) {
			if out != nil {
				out.DeviceDomainStatsDeleted = n
			}
		}},
		{"device_ip_stats", func(n int64) {
			if out != nil {
				out.DeviceIPStatsDeleted = n
			}
		}},
		{"domain_proxy_stats", func(n int64) {
			if out != nil {
				out.DomainProxyStatsDeleted = n
			}
		}},
		{"ip_proxy_stats", func(n int64) {
			if out != nil {
				out.IPProxyStatsDeleted = n
			}
		}},
		{"rule_chain_traffic", func(n int64) {
			if out != nil {
				out.RuleChainTrafficDeleted = n
			}
		}},
		{"rule_domain_traffic", func(n int64) {
			if out != nil {
				out.RuleDomainTrafficDeleted = n
			}
		}},
		{"rule_ip_traffic", func(n int64) {
			if out != nil {
				out.RuleIPTrafficDeleted = n
			}
		}},
		{"rule_proxy_map", func(n int64) {
			if out != nil {
				out.RuleProxyMapDeleted = n
			}
		}},
	}

	for _, t := range targets {
		n, err := s.deleteCumulativeTableInBatches(ctx, t.table, cutoffStr)
		if err != nil {
			return err
		}
		t.dest(n)
	}
	return nil
}

// deleteTableInBatches 按 rowid 分批删除过期记录，批间释放写锁以让并发流量刷盘及时完成。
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

// DeleteOldMinuteStats 仅清理分钟级事实表（出站与入站分钟表），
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

// DeleteOldHourlyStats 清理小时级事实表（出站与入站小时表）。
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
