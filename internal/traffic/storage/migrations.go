// Ported from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/database/schema.ts
package storage

import (
	"context"
	"database/sql"
	"fmt"
)

type schemaMigration struct {
	version int
	name    string
	up      func(ctx context.Context, tx *sql.Tx) error
}

var migrations = []schemaMigration{
	{
		version: 1,
		name:    "initial_traffic_schema",
		up:      migrateV1,
	},
	{
		version: 2,
		name:    "m7_inbound_traffic_tables",
		up:      migrateV2,
	},
}

func (d *DB) migrate() error {
	ctx := context.Background()
	return d.WithWriteLock(func(db *sql.DB) error {
		var curVer int
		if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&curVer); err != nil {
			return fmt.Errorf("read traffic.db user_version: %w", err)
		}
		if curVer > CurrentSchemaVersion {
			return fmt.Errorf("traffic.db schema version %d is newer than supported %d", curVer, CurrentSchemaVersion)
		}

		for _, m := range migrations {
			if m.version <= curVer {
				continue
			}
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				return fmt.Errorf("begin migration v%d (%s): %w", m.version, m.name, err)
			}
			if err := m.up(ctx, tx); err != nil {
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

		// Indexes (aligned with neko-master schema.ts)
		`CREATE INDEX IF NOT EXISTS idx_device_domain_source_ip ON device_domain_stats(instance_id, source_ip);`,
		`CREATE INDEX IF NOT EXISTS idx_device_ip_source_ip ON device_ip_stats(instance_id, source_ip);`,
		`CREATE INDEX IF NOT EXISTS idx_domain_proxy_chain ON domain_proxy_stats(instance_id, chain);`,
		`CREATE INDEX IF NOT EXISTS idx_ip_proxy_chain ON ip_proxy_stats(instance_id, chain);`,
		`CREATE INDEX IF NOT EXISTS idx_rule_chain_traffic ON rule_chain_traffic(instance_id, rule);`,
		`CREATE INDEX IF NOT EXISTS idx_rule_domain_traffic ON rule_domain_traffic(instance_id, rule);`,
		`CREATE INDEX IF NOT EXISTS idx_rule_ip_traffic ON rule_ip_traffic(instance_id, rule);`,
		`CREATE INDEX IF NOT EXISTS idx_domain_stats_instance ON domain_stats(instance_id);`,
		`CREATE INDEX IF NOT EXISTS idx_ip_stats_instance ON ip_stats(instance_id);`,
		`CREATE INDEX IF NOT EXISTS idx_proxy_stats_instance ON proxy_stats(instance_id);`,
		`CREATE INDEX IF NOT EXISTS idx_rule_stats_instance ON rule_stats(instance_id);`,
		`CREATE INDEX IF NOT EXISTS idx_rule_proxy_map ON rule_proxy_map(instance_id, rule, proxy);`,
		`CREATE INDEX IF NOT EXISTS idx_country_stats_instance ON country_stats(instance_id);`,
		`CREATE INDEX IF NOT EXISTS idx_hourly_stats_instance ON hourly_stats(instance_id);`,
		`CREATE INDEX IF NOT EXISTS idx_minute_stats_instance_minute ON minute_stats(instance_id, minute);`,
		`CREATE INDEX IF NOT EXISTS idx_minute_dim_instance_minute ON minute_dim_stats(instance_id, minute);`,
		`CREATE INDEX IF NOT EXISTS idx_minute_dim_instance_minute_domain ON minute_dim_stats(instance_id, minute, domain);`,
		`CREATE INDEX IF NOT EXISTS idx_minute_dim_instance_minute_ip ON minute_dim_stats(instance_id, minute, ip);`,
		`CREATE INDEX IF NOT EXISTS idx_minute_dim_instance_minute_chain ON minute_dim_stats(instance_id, minute, chain);`,
		`CREATE INDEX IF NOT EXISTS idx_minute_dim_instance_minute_rule ON minute_dim_stats(instance_id, minute, rule);`,
		`CREATE INDEX IF NOT EXISTS idx_minute_dim_instance_minute_source ON minute_dim_stats(instance_id, minute, source_ip);`,
		`CREATE INDEX IF NOT EXISTS idx_minute_country_instance_minute ON minute_country_stats(instance_id, minute);`,
		`CREATE INDEX IF NOT EXISTS idx_hourly_dim_instance_hour ON hourly_dim_stats(instance_id, hour);`,
		`CREATE INDEX IF NOT EXISTS idx_hourly_dim_instance_hour_domain ON hourly_dim_stats(instance_id, hour, domain);`,
		`CREATE INDEX IF NOT EXISTS idx_hourly_dim_instance_hour_ip ON hourly_dim_stats(instance_id, hour, ip);`,
		`CREATE INDEX IF NOT EXISTS idx_hourly_dim_instance_hour_chain ON hourly_dim_stats(instance_id, hour, chain);`,
		`CREATE INDEX IF NOT EXISTS idx_hourly_dim_instance_hour_rule ON hourly_dim_stats(instance_id, hour, rule);`,
		`CREATE INDEX IF NOT EXISTS idx_hourly_dim_instance_hour_source ON hourly_dim_stats(instance_id, hour, source_ip);`,
		`CREATE INDEX IF NOT EXISTS idx_hourly_country_instance_hour ON hourly_country_stats(instance_id, hour);`,
	}

	for _, stmt := range stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("exec schema statement: %w", err)
		}
	}
	return nil
}

// migrateV2 在 M7 新增 4 张独立的入站流量统计表（分钟级与小时级，ingress 路由与 frpc 隧道各一组）。
// 严禁修改 v1 的任何表与索引；新表不含任何访客 IP、hostname、域名、远端端口或 User-Agent 列（M7 D4 / D8）。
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
