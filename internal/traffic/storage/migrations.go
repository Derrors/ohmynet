// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/database/schema.ts
package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/Derrors/ohmynet/internal/traffic/normalize"
)

type schemaMigration struct {
	version int
	name    string
	up      func(ctx context.Context, tx *sql.Tx, now time.Time) error
}

var migrations = []schemaMigration{
	{
		version: 1,
		name:    "initial_traffic_schema",
		up: func(ctx context.Context, tx *sql.Tx, _ time.Time) error {
			return migrateV1(ctx, tx)
		},
	},
	{
		version: 2,
		name:    "inbound_traffic_tables",
		up: func(ctx context.Context, tx *sql.Tx, _ time.Time) error {
			return migrateV2(ctx, tx)
		},
	},
	{
		version: 3,
		name:    "cumulative_retention_and_geoip_cache_consolidation",
		up:      migrateV3,
	},
	{
		version: 4,
		name:    "drop_redundant_dim_secondary_indexes",
		up: func(ctx context.Context, tx *sql.Tx, _ time.Time) error {
			return migrateV4(ctx, tx)
		},
	},
}

func (d *DB) migrate() error {
	ctx := context.Background()
	migNow := d.currentTime()
	return d.WithWriteLock(func(db *sql.DB) error {
		var curVer int
		if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&curVer); err != nil {
			return fmt.Errorf("read traffic.db user_version: %w", err)
		}
		if curVer > CurrentSchemaVersion {
			return fmt.Errorf("traffic.db schema version %d is newer than supported %d", curVer, CurrentSchemaVersion)
		}

		appliedV4OnExisting := curVer > 0 && curVer < 4
		for _, m := range migrations {
			if m.version <= curVer {
				continue
			}
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				return fmt.Errorf("begin migration v%d (%s): %w", m.version, m.name, err)
			}
			if err := m.up(ctx, tx, migNow); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("apply migration v%d (%s): %w", m.version, m.name, err)
			}
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, m.version)); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("set user_version=%d: %w", m.version, err)
			}
			if err := tx.Commit(); err != nil {
				return fmt.Errorf("commit migration v%d (%s): %w", m.version, m.name, err)
			}
			curVer = m.version
		}

		// 若在已有库上应用了 v4 删除冗余索引，且数据库启用了 INCREMENTAL auto_vacuum，
		// 在事务外回收释放的空闲页，立即缩减文件体积。
		if appliedV4OnExisting {
			var autoVac int
			if err := db.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&autoVac); err == nil && autoVac == 2 {
				_, _ = db.ExecContext(ctx, `PRAGMA incremental_vacuum`)
			}
		}
		return nil
	})
}

func migrateV1(ctx context.Context, tx *sql.Tx) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS traffic_meta (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS domain_stats (
			instance_id TEXT NOT NULL,
			domain TEXT NOT NULL,
			ips TEXT,
			total_upload INTEGER DEFAULT 0,
			total_download INTEGER DEFAULT 0,
			total_connections INTEGER DEFAULT 0,
			last_seen DATETIME,
			rules TEXT,
			chains TEXT,
			PRIMARY KEY (instance_id, domain)
		);`,
		`CREATE TABLE IF NOT EXISTS ip_stats (
			instance_id TEXT NOT NULL,
			ip TEXT NOT NULL,
			domains TEXT,
			total_upload INTEGER DEFAULT 0,
			total_download INTEGER DEFAULT 0,
			total_connections INTEGER DEFAULT 0,
			last_seen DATETIME,
			asn TEXT,
			geoip TEXT,
			chains TEXT,
			rules TEXT,
			PRIMARY KEY (instance_id, ip)
		);`,
		`CREATE TABLE IF NOT EXISTS proxy_stats (
			instance_id TEXT NOT NULL,
			chain TEXT NOT NULL,
			total_upload INTEGER DEFAULT 0,
			total_download INTEGER DEFAULT 0,
			total_connections INTEGER DEFAULT 0,
			last_seen DATETIME,
			PRIMARY KEY (instance_id, chain)
		);`,
		`CREATE TABLE IF NOT EXISTS rule_stats (
			instance_id TEXT NOT NULL,
			rule TEXT NOT NULL,
			final_proxy TEXT,
			total_upload INTEGER DEFAULT 0,
			total_download INTEGER DEFAULT 0,
			total_connections INTEGER DEFAULT 0,
			last_seen DATETIME,
			PRIMARY KEY (instance_id, rule)
		);`,
		`CREATE TABLE IF NOT EXISTS rule_proxy_map (
			instance_id TEXT NOT NULL,
			rule TEXT NOT NULL,
			proxy TEXT NOT NULL,
			PRIMARY KEY (instance_id, rule, proxy)
		);`,
		`CREATE TABLE IF NOT EXISTS asn_cache (
			ip TEXT PRIMARY KEY,
			asn TEXT,
			org TEXT,
			queried_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS geoip_cache (
			ip TEXT PRIMARY KEY,
			country TEXT,
			country_name TEXT,
			city TEXT,
			asn TEXT,
			as_name TEXT,
			as_domain TEXT,
			continent TEXT,
			continent_name TEXT,
			queried_at DATETIME DEFAULT CURRENT_TIMESTAMP
		);`,
		`CREATE TABLE IF NOT EXISTS country_stats (
			instance_id TEXT NOT NULL,
			country TEXT NOT NULL,
			country_name TEXT,
			continent TEXT,
			total_upload INTEGER DEFAULT 0,
			total_download INTEGER DEFAULT 0,
			total_connections INTEGER DEFAULT 0,
			last_seen DATETIME,
			PRIMARY KEY (instance_id, country)
		);`,
		`CREATE TABLE IF NOT EXISTS device_stats (
			instance_id TEXT NOT NULL,
			source_ip TEXT NOT NULL,
			total_upload INTEGER DEFAULT 0,
			total_download INTEGER DEFAULT 0,
			total_connections INTEGER DEFAULT 0,
			last_seen DATETIME,
			PRIMARY KEY (instance_id, source_ip)
		);`,
		`CREATE TABLE IF NOT EXISTS device_domain_stats (
			instance_id TEXT NOT NULL,
			source_ip TEXT NOT NULL,
			domain TEXT NOT NULL,
			total_upload INTEGER DEFAULT 0,
			total_download INTEGER DEFAULT 0,
			total_connections INTEGER DEFAULT 0,
			last_seen DATETIME,
			PRIMARY KEY (instance_id, source_ip, domain)
		);`,
		`CREATE TABLE IF NOT EXISTS device_ip_stats (
			instance_id TEXT NOT NULL,
			source_ip TEXT NOT NULL,
			ip TEXT NOT NULL,
			total_upload INTEGER DEFAULT 0,
			total_download INTEGER DEFAULT 0,
			total_connections INTEGER DEFAULT 0,
			last_seen DATETIME,
			PRIMARY KEY (instance_id, source_ip, ip)
		);`,
		`CREATE TABLE IF NOT EXISTS hourly_stats (
			instance_id TEXT NOT NULL,
			hour TEXT NOT NULL,
			upload INTEGER DEFAULT 0,
			download INTEGER DEFAULT 0,
			connections INTEGER DEFAULT 0,
			PRIMARY KEY (instance_id, hour)
		);`,
		`CREATE TABLE IF NOT EXISTS minute_stats (
			instance_id TEXT NOT NULL,
			minute TEXT NOT NULL,
			upload INTEGER DEFAULT 0,
			download INTEGER DEFAULT 0,
			connections INTEGER DEFAULT 0,
			PRIMARY KEY (instance_id, minute)
		);`,
		`CREATE TABLE IF NOT EXISTS minute_dim_stats (
			instance_id TEXT NOT NULL,
			minute TEXT NOT NULL,
			domain TEXT NOT NULL DEFAULT '',
			ip TEXT NOT NULL DEFAULT '',
			source_ip TEXT NOT NULL DEFAULT '',
			chain TEXT NOT NULL,
			rule TEXT NOT NULL,
			upload INTEGER DEFAULT 0,
			download INTEGER DEFAULT 0,
			connections INTEGER DEFAULT 0,
			PRIMARY KEY (instance_id, minute, domain, ip, source_ip, chain, rule)
		);`,
		`CREATE TABLE IF NOT EXISTS minute_country_stats (
			instance_id TEXT NOT NULL,
			minute TEXT NOT NULL,
			country TEXT NOT NULL,
			country_name TEXT,
			continent TEXT,
			upload INTEGER DEFAULT 0,
			download INTEGER DEFAULT 0,
			connections INTEGER DEFAULT 0,
			PRIMARY KEY (instance_id, minute, country)
		);`,
		`CREATE TABLE IF NOT EXISTS hourly_dim_stats (
			instance_id TEXT NOT NULL,
			hour TEXT NOT NULL,
			domain TEXT NOT NULL DEFAULT '',
			ip TEXT NOT NULL DEFAULT '',
			source_ip TEXT NOT NULL DEFAULT '',
			chain TEXT NOT NULL,
			rule TEXT NOT NULL,
			upload INTEGER DEFAULT 0,
			download INTEGER DEFAULT 0,
			connections INTEGER DEFAULT 0,
			PRIMARY KEY (instance_id, hour, domain, ip, source_ip, chain, rule)
		);`,
		`CREATE TABLE IF NOT EXISTS hourly_country_stats (
			instance_id TEXT NOT NULL,
			hour TEXT NOT NULL,
			country TEXT NOT NULL,
			country_name TEXT,
			continent TEXT,
			upload INTEGER DEFAULT 0,
			download INTEGER DEFAULT 0,
			connections INTEGER DEFAULT 0,
			PRIMARY KEY (instance_id, hour, country)
		);`,
		`CREATE TABLE IF NOT EXISTS domain_proxy_stats (
			instance_id TEXT NOT NULL,
			domain TEXT NOT NULL,
			chain TEXT NOT NULL,
			total_upload INTEGER DEFAULT 0,
			total_download INTEGER DEFAULT 0,
			total_connections INTEGER DEFAULT 0,
			last_seen DATETIME,
			PRIMARY KEY (instance_id, domain, chain)
		);`,
		`CREATE TABLE IF NOT EXISTS ip_proxy_stats (
			instance_id TEXT NOT NULL,
			ip TEXT NOT NULL,
			chain TEXT NOT NULL,
			total_upload INTEGER DEFAULT 0,
			total_download INTEGER DEFAULT 0,
			total_connections INTEGER DEFAULT 0,
			last_seen DATETIME,
			domains TEXT,
			PRIMARY KEY (instance_id, ip, chain)
		);`,
		`CREATE TABLE IF NOT EXISTS rule_chain_traffic (
			instance_id TEXT NOT NULL,
			rule TEXT NOT NULL,
			chain TEXT NOT NULL,
			total_upload INTEGER DEFAULT 0,
			total_download INTEGER DEFAULT 0,
			total_connections INTEGER DEFAULT 0,
			last_seen DATETIME,
			PRIMARY KEY (instance_id, rule, chain)
		);`,
		`CREATE TABLE IF NOT EXISTS rule_domain_traffic (
			instance_id TEXT NOT NULL,
			rule TEXT NOT NULL,
			domain TEXT NOT NULL,
			total_upload INTEGER DEFAULT 0,
			total_download INTEGER DEFAULT 0,
			total_connections INTEGER DEFAULT 0,
			last_seen DATETIME,
			PRIMARY KEY (instance_id, rule, domain)
		);`,
		`CREATE TABLE IF NOT EXISTS rule_ip_traffic (
			instance_id TEXT NOT NULL,
			rule TEXT NOT NULL,
			ip TEXT NOT NULL,
			total_upload INTEGER DEFAULT 0,
			total_download INTEGER DEFAULT 0,
			total_connections INTEGER DEFAULT 0,
			last_seen DATETIME,
			PRIMARY KEY (instance_id, rule, ip)
		);`,

		// 非主键前缀的查询索引（移除已被 PRIMARY KEY 前缀覆盖的冗余二级索引，显著降低写入放大与磁盘占用）。
		`CREATE INDEX IF NOT EXISTS idx_domain_proxy_chain ON domain_proxy_stats(instance_id, chain);`,
		`CREATE INDEX IF NOT EXISTS idx_ip_proxy_chain ON ip_proxy_stats(instance_id, chain);`,

		// 前导时间索引：使 retention 跨实例按 minute < ? / hour < ? 批量删除走索引范围扫描而非全表扫描。
		`CREATE INDEX IF NOT EXISTS idx_minute_stats_minute ON minute_stats(minute);`,
		`CREATE INDEX IF NOT EXISTS idx_minute_dim_minute ON minute_dim_stats(minute);`,
		`CREATE INDEX IF NOT EXISTS idx_minute_country_minute ON minute_country_stats(minute);`,
		`CREATE INDEX IF NOT EXISTS idx_hourly_stats_hour ON hourly_stats(hour);`,
		`CREATE INDEX IF NOT EXISTS idx_hourly_dim_hour ON hourly_dim_stats(hour);`,
		`CREATE INDEX IF NOT EXISTS idx_hourly_country_hour ON hourly_country_stats(hour);`,
	}

	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("exec schema statement: %w", err)
		}
	}
	return nil
}

// migrateV2 新增 4 张独立的入站流量统计表（分钟级与小时级，ingress 路由与 frpc 隧道各一组）。
// 严禁修改 v1 的任何表与索引；新表不含任何访客 IP、hostname、域名、远端端口或 User-Agent 列。
func migrateV2(ctx context.Context, tx *sql.Tx) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS inbound_route_minute_stats (
			route_id TEXT NOT NULL,
			exposure_id TEXT NOT NULL,
			listener_type TEXT NOT NULL,
			minute TEXT NOT NULL,
			requests INTEGER NOT NULL DEFAULT 0,
			bytes_in INTEGER NOT NULL DEFAULT 0,
			bytes_out INTEGER NOT NULL DEFAULT 0,
			status_2xx INTEGER NOT NULL DEFAULT 0,
			status_3xx INTEGER NOT NULL DEFAULT 0,
			status_4xx INTEGER NOT NULL DEFAULT 0,
			status_5xx INTEGER NOT NULL DEFAULT 0,
			ws_upgrades INTEGER NOT NULL DEFAULT 0,
			ws_bytes_in INTEGER NOT NULL DEFAULT 0,
			ws_bytes_out INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (route_id, exposure_id, listener_type, minute)
		);`,
		`CREATE TABLE IF NOT EXISTS inbound_route_hourly_stats (
			route_id TEXT NOT NULL,
			exposure_id TEXT NOT NULL,
			listener_type TEXT NOT NULL,
			hour TEXT NOT NULL,
			requests INTEGER NOT NULL DEFAULT 0,
			bytes_in INTEGER NOT NULL DEFAULT 0,
			bytes_out INTEGER NOT NULL DEFAULT 0,
			status_2xx INTEGER NOT NULL DEFAULT 0,
			status_3xx INTEGER NOT NULL DEFAULT 0,
			status_4xx INTEGER NOT NULL DEFAULT 0,
			status_5xx INTEGER NOT NULL DEFAULT 0,
			ws_upgrades INTEGER NOT NULL DEFAULT 0,
			ws_bytes_in INTEGER NOT NULL DEFAULT 0,
			ws_bytes_out INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (route_id, exposure_id, listener_type, hour)
		);`,
		`CREATE TABLE IF NOT EXISTS inbound_tunnel_minute_stats (
			server_id TEXT NOT NULL,
			proxy_name TEXT NOT NULL,
			proxy_type TEXT NOT NULL,
			minute TEXT NOT NULL,
			conns INTEGER NOT NULL DEFAULT 0,
			bytes_in INTEGER NOT NULL DEFAULT 0,
			bytes_out INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (server_id, proxy_name, proxy_type, minute)
		);`,
		`CREATE TABLE IF NOT EXISTS inbound_tunnel_hourly_stats (
			server_id TEXT NOT NULL,
			proxy_name TEXT NOT NULL,
			proxy_type TEXT NOT NULL,
			hour TEXT NOT NULL,
			conns INTEGER NOT NULL DEFAULT 0,
			bytes_in INTEGER NOT NULL DEFAULT 0,
			bytes_out INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (server_id, proxy_name, proxy_type, hour)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_inbound_route_minute_time ON inbound_route_minute_stats(minute);`,
		`CREATE INDEX IF NOT EXISTS idx_inbound_route_minute_exposure ON inbound_route_minute_stats(exposure_id, minute);`,
		`CREATE INDEX IF NOT EXISTS idx_inbound_route_hourly_time ON inbound_route_hourly_stats(hour);`,
		`CREATE INDEX IF NOT EXISTS idx_inbound_route_hourly_exposure ON inbound_route_hourly_stats(exposure_id, hour);`,
		`CREATE INDEX IF NOT EXISTS idx_inbound_tunnel_minute_time ON inbound_tunnel_minute_stats(minute);`,
		`CREATE INDEX IF NOT EXISTS idx_inbound_tunnel_minute_server ON inbound_tunnel_minute_stats(server_id, minute);`,
		`CREATE INDEX IF NOT EXISTS idx_inbound_tunnel_hourly_time ON inbound_tunnel_hourly_stats(hour);`,
		`CREATE INDEX IF NOT EXISTS idx_inbound_tunnel_hourly_server ON inbound_tunnel_hourly_stats(server_id, hour);`,
	}

	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("exec schema v2 statement: %w", err)
		}
	}
	return nil
}

// migrateV3 统一完成三项数据结构升级（单事务保护，不执行基于年龄的不可预览删表/删行）：
//  1. 退役只写不读的 asn_cache：若已有 geoip_cache 行缺少 asn/as_name，仅用 asn_cache 中的非空值补齐，
//     不覆盖既有有效值、不刷新 queried_at、不为纯 ASN 缓存虚构 Geo 行，随后删除 asn_cache；
//  2. 为 rule_proxy_map 增加独立的 last_seen 列，使每条 (instance_id, rule, proxy) 边可按实际观测独立续期；
//  3. 将 13 张累计计数表 + rule_proxy_map 的 last_seen 与 geoip_cache.queried_at 规整为统一 30 字节规范 UTC，
//     保留已有合法时间语义，对缺失/NULL/损坏及旧映射边赋予一次性迁移宽限时间，并建立前导时间索引。
func migrateV3(ctx context.Context, tx *sql.Tx, now time.Time) error {
	grace := now.UTC()

	// 1. 回填缺失的 ASN 信息并退役 asn_cache。
	hasGeoIP, err := txTableExists(ctx, tx, "geoip_cache")
	if err != nil {
		return err
	}
	hasASN, err := txTableExists(ctx, tx, "asn_cache")
	if err != nil {
		return err
	}
	if hasGeoIP && hasASN {
		if _, err := tx.ExecContext(ctx, `
			UPDATE geoip_cache
			SET
				asn = CASE
					WHEN (asn IS NULL OR TRIM(asn) = '')
						AND COALESCE(TRIM((SELECT a.asn FROM asn_cache a WHERE a.ip = geoip_cache.ip)), '') != ''
					THEN TRIM((SELECT a.asn FROM asn_cache a WHERE a.ip = geoip_cache.ip))
					ELSE asn
				END,
				as_name = CASE
					WHEN (as_name IS NULL OR TRIM(as_name) = '')
						AND COALESCE(TRIM((SELECT a.org FROM asn_cache a WHERE a.ip = geoip_cache.ip)), '') != ''
					THEN TRIM((SELECT a.org FROM asn_cache a WHERE a.ip = geoip_cache.ip))
					ELSE as_name
				END
			WHERE EXISTS (SELECT 1 FROM asn_cache a WHERE a.ip = geoip_cache.ip)
			  AND (
				((asn IS NULL OR TRIM(asn) = '')
					AND COALESCE(TRIM((SELECT a.asn FROM asn_cache a WHERE a.ip = geoip_cache.ip)), '') != '')
				OR
				((as_name IS NULL OR TRIM(as_name) = '')
					AND COALESCE(TRIM((SELECT a.org FROM asn_cache a WHERE a.ip = geoip_cache.ip)), '') != '')
			  )
		`); err != nil {
			return fmt.Errorf("backfill missing asn fields into geoip_cache: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS asn_cache;`); err != nil {
		return fmt.Errorf("drop retired asn_cache: %w", err)
	}

	// 2. 为 rule_proxy_map 新增 last_seen 列（历史无时间的边将在下一步获得一次性迁移宽限）。
	hasRuleProxyMap, err := txTableExists(ctx, tx, "rule_proxy_map")
	if err != nil {
		return err
	}
	if hasRuleProxyMap {
		hasLastSeen, err := txTableHasColumn(ctx, tx, "rule_proxy_map", "last_seen")
		if err != nil {
			return err
		}
		if !hasLastSeen {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE rule_proxy_map ADD COLUMN last_seen DATETIME;`); err != nil {
				return fmt.Errorf("add last_seen column to rule_proxy_map: %w", err)
			}
		}
	}

	// 3. 规整 14 张累计/关系表的 last_seen 与 geoip_cache.queried_at，并建立前导时间索引。
	for _, table := range CumulativeRetentionTables {
		exists, err := txTableExists(ctx, tx, table)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		if err := normalizeTableTimestampsTx(ctx, tx, table, "last_seen", grace); err != nil {
			return err
		}
		idxStmt := fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_%s_last_seen ON %s(last_seen);`, table, table)
		if _, err := tx.ExecContext(ctx, idxStmt); err != nil {
			return fmt.Errorf("create last_seen index on %s: %w", table, err)
		}
	}

	if hasGeoIP {
		if err := normalizeTableTimestampsTx(ctx, tx, "geoip_cache", "queried_at", grace); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_geoip_cache_queried_at ON geoip_cache(queried_at, ip);`); err != nil {
			return fmt.Errorf("create queried_at index on geoip_cache: %w", err)
		}
	}

	return nil
}

// migrateV4 删除 minute_dim_stats 与 hourly_dim_stats 上 8 个被联合主键 (instance_id, minute/hour, domain, ip, source_ip, chain, rule)
// 前缀覆盖的冗余二级索引：这些索引在时间范围过滤下无法跳过回表，反而误导优化器放弃主键内全维度预过滤并制造显著 B-Tree 写放大。
func migrateV4(ctx context.Context, tx *sql.Tx) error {
	stmts := []string{
		`DROP INDEX IF EXISTS idx_minute_dim_instance_minute_ip;`,
		`DROP INDEX IF EXISTS idx_minute_dim_instance_minute_chain;`,
		`DROP INDEX IF EXISTS idx_minute_dim_instance_minute_rule;`,
		`DROP INDEX IF EXISTS idx_minute_dim_instance_minute_source;`,
		`DROP INDEX IF EXISTS idx_hourly_dim_instance_hour_ip;`,
		`DROP INDEX IF EXISTS idx_hourly_dim_instance_hour_chain;`,
		`DROP INDEX IF EXISTS idx_hourly_dim_instance_hour_rule;`,
		`DROP INDEX IF EXISTS idx_hourly_dim_instance_hour_source;`,
	}
	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("drop redundant dim index: %w", err)
		}
	}
	return nil
}

func txTableExists(ctx context.Context, tx *sql.Tx, table string) (bool, error) {
	var name string
	err := tx.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name = ?`, table).Scan(&name)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check table %s existence: %w", table, err)
	}
	return true, nil
}

func txTableHasColumn(ctx context.Context, tx *sql.Tx, table, column string) (bool, error) {
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, fmt.Errorf("pragma table_info(%s): %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

const migrateV3TimestampPageSize = 2000

func normalizeTableTimestampsTx(ctx context.Context, tx *sql.Tx, table, column string, grace time.Time) error {
	hasCol, err := txTableHasColumn(ctx, tx, table, column)
	if err != nil || !hasCol {
		return err
	}

	firstPageStmt, err := tx.PrepareContext(ctx, fmt.Sprintf(
		`SELECT rowid, CAST(%s AS TEXT) FROM %s ORDER BY rowid ASC LIMIT ?`,
		column, table,
	))
	if err != nil {
		return fmt.Errorf("prepare %s.%s first page scan: %w", table, column, err)
	}
	defer firstPageStmt.Close()

	nextPageStmt, err := tx.PrepareContext(ctx, fmt.Sprintf(
		`SELECT rowid, CAST(%s AS TEXT) FROM %s WHERE rowid > ? ORDER BY rowid ASC LIMIT ?`,
		column, table,
	))
	if err != nil {
		return fmt.Errorf("prepare %s.%s keyset scan: %w", table, column, err)
	}
	defer nextPageStmt.Close()

	updStmt, err := tx.PrepareContext(ctx, fmt.Sprintf(`UPDATE %s SET %s = ? WHERE rowid = ?`, table, column))
	if err != nil {
		return fmt.Errorf("prepare timestamp update on %s: %w", table, err)
	}
	defer updStmt.Close()

	type tsFix struct {
		rowid int64
		val   string
	}
	// 单页有界缓冲：在同一个 v3 事务内按 rowid keyset 分页读取，关闭当前页游标后立即回写本页，
	// 复用固定容量切片，使内存占用与页大小而非全表行数成正比，且无 OFFSET 二次扫描开销。
	updates := make([]tsFix, 0, migrateV3TimestampPageSize)
	hasCursor := false
	var lastRowID int64

	for {
		var rows *sql.Rows
		if !hasCursor {
			rows, err = firstPageStmt.QueryContext(ctx, migrateV3TimestampPageSize)
		} else {
			rows, err = nextPageStmt.QueryContext(ctx, lastRowID, migrateV3TimestampPageSize)
		}
		if err != nil {
			return fmt.Errorf("scan %s.%s page for timestamp normalization: %w", table, column, err)
		}

		updates = updates[:0]
		scanned := 0
		for rows.Next() {
			var rowid int64
			var raw sql.NullString
			if err := rows.Scan(&rowid, &raw); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan row in %s: %w", table, err)
			}
			scanned++
			lastRowID = rowid
			hasCursor = true
			if raw.Valid && normalize.IsCanonicalUTC(raw.String) {
				continue
			}
			rawStr := ""
			if raw.Valid {
				rawStr = raw.String
			}
			canon, _ := normalize.NormalizeTimestampOrGrace(rawStr, grace)
			updates = append(updates, tsFix{rowid: rowid, val: canon})
		}
		rowErr := rows.Err()
		closeErr := rows.Close()
		if rowErr != nil {
			return fmt.Errorf("iterate %s.%s rows: %w", table, column, rowErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close %s.%s cursor: %w", table, column, closeErr)
		}

		for _, u := range updates {
			if _, err := updStmt.ExecContext(ctx, u.val, u.rowid); err != nil {
				return fmt.Errorf("update %s.%s rowid=%d: %w", table, column, u.rowid, err)
			}
		}

		if scanned < migrateV3TimestampPageSize {
			break
		}
	}
	return nil
}
