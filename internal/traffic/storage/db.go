// Package storage 管理独立的 traffic.db SQLite 数据库（复用 PocketBase 同款 modernc.org/sqlite 驱动，
// WAL 模式、PRAGMA user_version 版本化迁移、读写分离连接池及 GeoIP 持久缓存）。
//
// Table schema and indexes are ported from foru17/neko-master@a45e01de4f78 (MIT License):
//   - apps/collector/src/database/schema.ts
//
// Changes from neko-master:
//   - backend_id INTEGER -> instance_id TEXT
//   - Removed backend_configs, agent_heartbeats, agent_snapshots, auth_config, app_config,
//     surge_policy_cache, backend_health_logs, and deprecated connection_logs.
package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/normalize"

	_ "modernc.org/sqlite" // 复用 PocketBase 已依赖的唯一纯 Go SQLite 驱动（CGO_ENABLED=0）
)

// CurrentSchemaVersion 为当前 traffic.db 的最新 PRAGMA user_version：
// v2 新增 4 张入站统计表；v3 退役只写不读的 asn_cache、为 rule_proxy_map 增加 last_seen、
// 将累计统计表与 geoip_cache 时间规整为规范 UTC 并补齐时间清理索引；
// v4 移除 minute_dim_stats / hourly_dim_stats 上 8 个被主键前缀覆盖的冗余二级索引，显著降低写入放大与磁盘占用。
const CurrentSchemaVersion = 4

const geoIPPruneBatchSize = 5000

// DB 封装独立的 traffic.db 读写连接与写序列化保护。
type DB struct {
	path     string
	now      func() time.Time
	writeSem chan struct{}
	writeDB  *sql.DB
	readDB   *sql.DB
}

// Open 打开或创建独立的 traffic.db，启用 WAL 模式并执行版本化迁移。
// 当 path 为 ":memory:" 时共享单个内存连接以供单元测试使用。
func Open(path string) (*DB, error) {
	return OpenWithClock(path, nil)
}

// OpenWithClock 使用指定时钟打开或创建独立的 traffic.db（供固定时钟测试验证迁移宽限与缓存写入时间）。
func OpenWithClock(path string, nowFn func() time.Time) (*DB, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	isMemory := path == ":memory:" || strings.HasPrefix(path, "file::memory:")
	if !isMemory {
		dir := filepath.Dir(path)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create traffic.db parent dir: %w", err)
			}
		}
	}

	writeParams := "_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-16000)"
	writeDSN := appendDSNParams(path, writeParams)

	writeDB, err := sql.Open("sqlite", writeDSN)
	if err != nil {
		return nil, fmt.Errorf("open traffic.db writer: %w", err)
	}
	// 单写连接确保所有写事务在 WAL 模式下顺序落盘，避免 SQLITE_BUSY。
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)

	if err := writeDB.Ping(); err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("ping traffic.db: %w", err)
	}

	// 新建数据库在写入首个页面（含 WAL 切换与建表）前配置 PRAGMA auto_vacuum = INCREMENTAL，
	// 使后续 retention 批量删除后可通过 PRAGMA incremental_vacuum(N) 渐进回收磁盘空间而无需全库 VACUUM。
	var pageCount int
	if err := writeDB.QueryRow(`PRAGMA page_count`).Scan(&pageCount); err == nil && pageCount == 0 {
		if _, err := writeDB.Exec(`PRAGMA auto_vacuum = INCREMENTAL`); err != nil {
			_ = writeDB.Close()
			return nil, fmt.Errorf("enable incremental auto_vacuum on traffic.db: %w", err)
		}
	}

	if !isMemory {
		var mode string
		if err := writeDB.QueryRow(`PRAGMA journal_mode=WAL`).Scan(&mode); err != nil {
			_ = writeDB.Close()
			return nil, fmt.Errorf("enable WAL mode on traffic.db: %w", err)
		}
	}

	var readDB *sql.DB
	if isMemory {
		readDB = writeDB
	} else {
		readDSN := appendDSNParams(path, "_pragma=busy_timeout(5000)&_pragma=query_only(ON)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-16000)")
		readDB, err = sql.Open("sqlite", readDSN)
		if err != nil {
			_ = writeDB.Close()
			return nil, fmt.Errorf("open traffic.db reader: %w", err)
		}
		readDB.SetMaxOpenConns(8)
		readDB.SetMaxIdleConns(8)
		if err := readDB.Ping(); err != nil {
			_ = readDB.Close()
			_ = writeDB.Close()
			return nil, fmt.Errorf("ping traffic.db reader: %w", err)
		}
	}

	d := &DB{
		path:     path,
		now:      nowFn,
		writeSem: make(chan struct{}, 1),
		writeDB:  writeDB,
		readDB:   readDB,
	}
	if err := d.migrate(); err != nil {
		_ = d.Close()
		return nil, err
	}
	return d, nil
}

func (d *DB) currentTime() time.Time {
	if d != nil && d.now != nil {
		return d.now().UTC()
	}
	return time.Now().UTC()
}

// Path 返回 traffic.db 文件路径。
func (d *DB) Path() string {
	return d.path
}

// ReadDB 返回只读查询连接池（在 WAL 模式下与写入并发运行）。
func (d *DB) ReadDB() *sql.DB {
	return d.readDB
}

// WriteDB 返回底层写连接（仅供内部工具或受 WithWriteTx 保护的调用使用）。
func (d *DB) WriteDB() *sql.DB {
	return d.writeDB
}

// SchemaVersion 返回当前 PRAGMA user_version。
func (d *DB) SchemaVersion() (int, error) {
	var v int
	if err := d.readDB.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return 0, err
	}
	return v, nil
}

// JournalMode 返回当前 PRAGMA journal_mode。
func (d *DB) JournalMode() (string, error) {
	var mode string
	if err := d.writeDB.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		return "", err
	}
	return mode, nil
}

// AutoVacuumMode 返回当前 PRAGMA auto_vacuum（0=NONE, 1=FULL, 2=INCREMENTAL）。
func (d *DB) AutoVacuumMode() (int, error) {
	var mode int
	if err := d.readDB.QueryRow(`PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return 0, err
	}
	return mode, nil
}

func (d *DB) lockWrite(ctx context.Context) error {
	if ctx == nil {
		d.writeSem <- struct{}{}
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	select {
	case d.writeSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *DB) unlockWrite() {
	<-d.writeSem
}

// WithWriteLock 在写互斥锁保护下执行针对 writeDB 的写操作。
func (d *DB) WithWriteLock(fn func(db *sql.DB) error) error {
	d.writeSem <- struct{}{}
	defer d.unlockWrite()
	return fn(d.writeDB)
}

// WithWriteTx 在写互斥锁与单个 SQLite 事务中执行写逻辑，出错自动回滚。
func (d *DB) WithWriteTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return d.WithWriteTxCommit(ctx, fn, nil)
}

// WithWriteTxCommit 在写互斥锁与单个 SQLite 事务中执行写逻辑；
// 等待进入写入口前即响应 ctx 取消，不产生忙轮询；
// 若提供 commitFn，则由调用方在自定义同步临界区（如实例读写锁）内触发 tx.Commit() 并原子清理内存实时增量。
func (d *DB) WithWriteTxCommit(ctx context.Context, fn func(tx *sql.Tx) error, commitFn func(commit func() error) error) error {
	if err := d.lockWrite(ctx); err != nil {
		return fmt.Errorf("acquire traffic.db write lock: %w", err)
	}
	defer d.unlockWrite()

	tx, err := d.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin traffic.db tx: %w", err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if commitFn != nil {
		if err := commitFn(tx.Commit); err != nil {
			_ = tx.Rollback()
			return err
		}
		return nil
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit traffic.db tx: %w", err)
	}
	return nil
}

// IncrementalVacuum 在写锁下执行 PRAGMA incremental_vacuum(pages)，在开启 INCREMENTAL auto_vacuum 时
// 渐进回收空闲页到操作系统，避免全库 VACUUM 带来的长时间停顿。
func (d *DB) IncrementalVacuum(ctx context.Context, pages int) error {
	if pages <= 0 {
		pages = 200
	}
	if err := d.lockWrite(ctx); err != nil {
		return err
	}
	defer d.unlockWrite()
	_, err := d.writeDB.ExecContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, pages))
	return err
}

// CheckpointPassive 在写锁下执行非阻塞被动 WAL checkpoint 与 PRAGMA optimize，不阻塞并发读且不会引发长时间写锁停顿。
func (d *DB) CheckpointPassive(ctx context.Context) error {
	if err := d.lockWrite(ctx); err != nil {
		return err
	}
	defer d.unlockWrite()
	if _, err := d.writeDB.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`); err != nil {
		return err
	}
	_, err := d.writeDB.ExecContext(ctx, `PRAGMA optimize`)
	return err
}

func appendDSNParams(path, params string) string {
	// 对于已使用 file: URI 的路径按 ? / & 追加参数；普通本地文件路径若含 '?' 则先转为 file: URI 并转义 '?'，
	// 防止 modernc.org/sqlite 将文件名中的 '?' 误解析为查询分隔符或拼接出两个 '?'。
	if strings.HasPrefix(path, "file:") {
		if strings.Contains(path, "?") {
			return path + "&" + params
		}
		return path + "?" + params
	}
	if strings.Contains(path, "?") {
		escaped := strings.ReplaceAll(path, "%", "%25")
		escaped = strings.ReplaceAll(escaped, "?", "%3F")
		escaped = strings.ReplaceAll(escaped, "#", "%23")
		return "file:" + escaped + "?" + params
	}
	return path + "?" + params
}

// Close 关闭读写连接。
func (d *DB) Close() error {
	var firstErr error
	if d.readDB != nil && d.readDB != d.writeDB {
		if err := d.readDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if d.writeDB != nil {
		if err := d.writeDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// CumulativeStatTables 列出全部 13 张按 last_seen 适用累计保留期的统计计数表。
var CumulativeStatTables = []string{
	"domain_stats",
	"ip_stats",
	"proxy_stats",
	"rule_stats",
	"country_stats",
	"device_stats",
	"device_domain_stats",
	"device_ip_stats",
	"domain_proxy_stats",
	"ip_proxy_stats",
	"rule_chain_traffic",
	"rule_domain_traffic",
	"rule_ip_traffic",
}

// CumulativeRetentionTables 列出全部 14 张按 last_seen 清理的累计与映射表（13 张累计计数表 + rule_proxy_map 关系表）。
var CumulativeRetentionTables = []string{
	"domain_stats",
	"ip_stats",
	"proxy_stats",
	"rule_stats",
	"country_stats",
	"device_stats",
	"device_domain_stats",
	"device_ip_stats",
	"domain_proxy_stats",
	"ip_proxy_stats",
	"rule_chain_traffic",
	"rule_domain_traffic",
	"rule_ip_traffic",
	"rule_proxy_map",
}

// AllInstanceTables 列出所有按 instance_id 隔离的流量数据表（用于单事务清理与导入）。
var AllInstanceTables = []string{
	"domain_stats",
	"ip_stats",
	"proxy_stats",
	"rule_stats",
	"rule_proxy_map",
	"country_stats",
	"device_stats",
	"device_domain_stats",
	"device_ip_stats",
	"hourly_stats",
	"minute_stats",
	"minute_dim_stats",
	"minute_country_stats",
	"hourly_dim_stats",
	"hourly_country_stats",
	"domain_proxy_stats",
	"ip_proxy_stats",
	"rule_chain_traffic",
	"rule_domain_traffic",
	"rule_ip_traffic",
}

const (
	pendingInstanceCleanupPrefix = "pending_instance_cleanup:"
	faviconClearPendingMetaKey   = "favicon_clear_pending"
)

// GetFaviconClearPending 读取 traffic_meta 中持久化的网站图标磁盘缓存待清理标记。
// 当缓存目录自身处于只读或不可写故障时，该标记仍可在独立于 favicons/ 目录的 traffic.db 中跨重启保留清理意图。
func (d *DB) GetFaviconClearPending(ctx context.Context) (bool, error) {
	var val string
	err := d.readDB.QueryRowContext(ctx,
		`SELECT value FROM traffic_meta WHERE key = ?`,
		faviconClearPendingMetaKey,
	).Scan(&val)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read favicon clear pending state: %w", err)
	}
	return strings.TrimSpace(val) == "1", nil
}

// SetFaviconClearPending 持久化或清除网站图标磁盘缓存待清理标记。
func (d *DB) SetFaviconClearPending(ctx context.Context, pending bool) error {
	return d.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if pending {
			if _, err := tx.ExecContext(ctx,
				`INSERT OR REPLACE INTO traffic_meta (key, value) VALUES (?, '1')`,
				faviconClearPendingMetaKey,
			); err != nil {
				return fmt.Errorf("set favicon clear pending state: %w", err)
			}
			return nil
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM traffic_meta WHERE key = ?`,
			faviconClearPendingMetaKey,
		); err != nil {
			return fmt.Errorf("clear favicon clear pending state: %w", err)
		}
		return nil
	})
}

// PendingInstanceCleanup 表示记录在 traffic.db 中、待完成最终清理的 mihomo 实例标记。
type PendingInstanceCleanup struct {
	InstanceID    string `json:"instance_id"`
	DeleteTraffic bool   `json:"delete_traffic"`
	CreatedAtUnix int64  `json:"created_at_unix"`
}

func pendingInstanceCleanupKey(instanceID string) string {
	return pendingInstanceCleanupPrefix + instanceID
}

// SetPendingInstanceCleanup 在删除实例记录前向 traffic_meta 写入待清理标记，
// 用于在删除成功后清理失败或进程崩溃时由下次启动自动补完清理。
func (d *DB) SetPendingInstanceCleanup(ctx context.Context, instanceID string, deleteTraffic bool) error {
	if instanceID == "" {
		return nil
	}
	payload, err := json.Marshal(PendingInstanceCleanup{
		InstanceID:    instanceID,
		DeleteTraffic: deleteTraffic,
		CreatedAtUnix: time.Now().UTC().Unix(),
	})
	if err != nil {
		return fmt.Errorf("marshal pending instance cleanup %s: %w", instanceID, err)
	}
	return d.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO traffic_meta (key, value) VALUES (?, ?)`,
			pendingInstanceCleanupKey(instanceID), string(payload),
		)
		if err != nil {
			return fmt.Errorf("set pending instance cleanup %s: %w", instanceID, err)
		}
		return nil
	})
}

// ClearPendingInstanceCleanup 撤销指定实例的待清理标记（实例删除失败回滚，或启动恢复发现实例仍存在时调用）。
func (d *DB) ClearPendingInstanceCleanup(ctx context.Context, instanceID string) error {
	if instanceID == "" {
		return nil
	}
	return d.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM traffic_meta WHERE key = ?`, pendingInstanceCleanupKey(instanceID)); err != nil {
			return fmt.Errorf("clear pending instance cleanup %s: %w", instanceID, err)
		}
		return nil
	})
}

// ListPendingInstanceCleanups 列出 traffic_meta 中所有尚未完成的实例待清理标记。
func (d *DB) ListPendingInstanceCleanups(ctx context.Context) ([]PendingInstanceCleanup, error) {
	rows, err := d.readDB.QueryContext(ctx,
		`SELECT key, value FROM traffic_meta WHERE key LIKE ? ORDER BY key ASC`,
		pendingInstanceCleanupPrefix+"%",
	)
	if err != nil {
		return nil, fmt.Errorf("list pending instance cleanups: %w", err)
	}
	defer rows.Close()

	var out []PendingInstanceCleanup
	for rows.Next() {
		var key, val string
		if err := rows.Scan(&key, &val); err != nil {
			return nil, fmt.Errorf("scan pending instance cleanup: %w", err)
		}
		var item PendingInstanceCleanup
		if err := json.Unmarshal([]byte(val), &item); err != nil {
			// 解析失败时按最保守策略保留删除历史标记，避免旧标记永远卡住
			item = PendingInstanceCleanup{
				InstanceID:    strings.TrimPrefix(key, pendingInstanceCleanupPrefix),
				DeleteTraffic: false,
			}
		}
		if item.InstanceID == "" {
			item.InstanceID = strings.TrimPrefix(key, pendingInstanceCleanupPrefix)
		}
		if item.InstanceID != "" {
			out = append(out, item)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending instance cleanups: %w", err)
	}
	return out, nil
}

// CompleteInstanceCleanup 在单事务中按需删除该实例的全部流量统计数据并清除待清理标记；
// 若事务失败回滚，待清理标记保持落盘以便重启恢复。
func (d *DB) CompleteInstanceCleanup(ctx context.Context, instanceID string, deleteTraffic bool) error {
	if instanceID == "" {
		return nil
	}
	return d.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if deleteTraffic {
			for _, table := range AllInstanceTables {
				if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE instance_id = ?`, table), instanceID); err != nil {
					return fmt.Errorf("delete %s for instance %s: %w", table, instanceID, err)
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM traffic_meta WHERE key = ?`, pendingInstanceCleanupKey(instanceID)); err != nil {
			return fmt.Errorf("clear pending instance cleanup %s: %w", instanceID, err)
		}
		return nil
	})
}

// DeleteInstanceData 在单个事务中清除指定 instance_id 的全部流量统计数据（保留共享 geoip_cache）。
func (d *DB) DeleteInstanceData(ctx context.Context, instanceID string) error {
	if instanceID == "" {
		return nil
	}
	return d.WithWriteTx(ctx, func(tx *sql.Tx) error {
		for _, table := range AllInstanceTables {
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE instance_id = ?`, table), instanceID); err != nil {
				return fmt.Errorf("delete %s for instance %s: %w", table, instanceID, err)
			}
		}
		return nil
	})
}

// GetGeoIPCache 实现 geoip.CacheStore：按 IP 从 geoip_cache 读取持久缓存。
func (d *DB) GetGeoIPCache(ctx context.Context, ip string) (*geoip.Location, error) {
	var country, countryName, city, asn, asName, asDomain, continent, continentName sql.NullString
	err := d.readDB.QueryRowContext(ctx, `
		SELECT country, country_name, city, asn, as_name, as_domain, continent, continent_name
		FROM geoip_cache WHERE ip = ?
	`, ip).Scan(&country, &countryName, &city, &asn, &asName, &asDomain, &continent, &continentName)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &geoip.Location{
		Country:       country.String,
		CountryName:   countryName.String,
		City:          city.String,
		ASN:           asn.String,
		ASName:        asName.String,
		ASDomain:      asDomain.String,
		Continent:     continent.String,
		ContinentName: continentName.String,
	}, nil
}

// GetGeoIPCacheBatch 批量查询多个 IP 的 GeoIP 缓存（自动按 500 条分片避免 SQLite 参数上限）。
func (d *DB) GetGeoIPCacheBatch(ctx context.Context, ips []string) (map[string]*geoip.Location, error) {
	filtered := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		filtered = append(filtered, ip)
	}
	out := make(map[string]*geoip.Location, len(filtered))
	if len(filtered) == 0 {
		return out, nil
	}

	const chunkSize = 500
	for start := 0; start < len(filtered); start += chunkSize {
		end := start + chunkSize
		if end > len(filtered) {
			end = len(filtered)
		}
		chunk := filtered[start:end]
		placeholders := strings.Repeat("?,", len(chunk))
		placeholders = placeholders[:len(placeholders)-1]
		args := make([]any, len(chunk))
		for i, ip := range chunk {
			args[i] = ip
		}

		rows, err := d.readDB.QueryContext(ctx, `
			SELECT ip, country, country_name, city, asn, as_name, as_domain, continent, continent_name
			FROM geoip_cache WHERE ip IN (`+placeholders+`)
		`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var ip string
			var country, countryName, city, asn, asName, asDomain, continent, continentName sql.NullString
			if err := rows.Scan(&ip, &country, &countryName, &city, &asn, &asName, &asDomain, &continent, &continentName); err != nil {
				_ = rows.Close()
				return nil, err
			}
			out[ip] = &geoip.Location{
				Country:       country.String,
				CountryName:   countryName.String,
				City:          city.String,
				ASN:           asn.String,
				ASName:        asName.String,
				ASDomain:      asDomain.String,
				Continent:     continent.String,
				ContinentName: continentName.String,
			}
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SaveGeoIPCache 实现 geoip.CacheStore：将单条查询结果写入 geoip_cache（不再双写已退役的 asn_cache）。
// 零值 QueriedAt 会在获取 SQLite 写锁后统一以当前参考时刻补齐，避免等待写锁期间校时导致时间戳与判断基准漂移。
func (d *DB) SaveGeoIPCache(ctx context.Context, ip string, loc *geoip.Location) error {
	if strings.TrimSpace(ip) == "" || loc == nil {
		return nil
	}
	return d.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{{
		IP:       ip,
		Location: loc,
	}})
}

// SaveGeoIPCacheBatch 实现 geoip.BatchCacheStore：
// 在实际取得 SQLite 写锁后的单个写事务内，采样统一的参考时刻完成按 IP 合并去重与批量条件落盘；
// 条件更新与批内去重共享同一参考时刻，防止等待写锁期间发生正向/反向校时造成误拒或误覆写。
func (d *DB) SaveGeoIPCacheBatch(ctx context.Context, entries []geoip.CacheEntry) error {
	if len(entries) == 0 {
		return nil
	}
	hasValid := false
	for _, ent := range entries {
		if strings.TrimSpace(ent.IP) != "" && ent.Location != nil {
			hasValid = true
			break
		}
	}
	if !hasValid {
		return nil
	}

	return d.WithWriteTx(ctx, func(tx *sql.Tx) error {
		now := d.currentTime()
		futureLimitStr := normalize.FormatCanonicalUTC(now.Add(geoip.CacheFutureSkewTolerance))

		order := make([]string, 0, len(entries))
		merged := make(map[string]geoip.CacheEntry, len(entries))
		for _, ent := range entries {
			ip := strings.TrimSpace(ent.IP)
			if ip == "" || ent.Location == nil {
				continue
			}
			ts := ent.QueriedAt
			if ts.IsZero() {
				ts = now
			} else {
				ts = ts.UTC()
			}
			if prev, exists := merged[ip]; exists {
				if geoip.ShouldReplaceCacheTimestamp(prev.QueriedAt, ts, now) {
					merged[ip] = geoip.CacheEntry{IP: ip, Location: ent.Location, QueriedAt: ts}
				}
			} else {
				order = append(order, ip)
				merged[ip] = geoip.CacheEntry{IP: ip, Location: ent.Location, QueriedAt: ts}
			}
		}
		if len(order) == 0 {
			return nil
		}

		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO geoip_cache (ip, country, country_name, city, asn, as_name, as_domain, continent, continent_name, queried_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(ip) DO UPDATE SET
				country = excluded.country,
				country_name = excluded.country_name,
				city = excluded.city,
				asn = excluded.asn,
				as_name = excluded.as_name,
				as_domain = excluded.as_domain,
				continent = excluded.continent,
				continent_name = excluded.continent_name,
				queried_at = excluded.queried_at
			WHERE geoip_cache.queried_at IS NULL
			   OR geoip_cache.queried_at < ?
			   OR (geoip_cache.queried_at > ? AND excluded.queried_at <= ?)
			   OR (
					(geoip_cache.queried_at <= ?) = (excluded.queried_at <= ?)
					AND excluded.queried_at >= geoip_cache.queried_at
			   )
		`)
		if err != nil {
			return fmt.Errorf("prepare geoip_cache batch upsert: %w", err)
		}
		defer stmt.Close()

		for _, ip := range order {
			ent := merged[ip]
			loc := ent.Location
			qTS := normalize.FormatCanonicalUTC(ent.QueriedAt)
			if _, err := stmt.ExecContext(ctx,
				ip,
				loc.Country,
				loc.CountryName,
				loc.City,
				loc.ASN,
				loc.ASName,
				loc.ASDomain,
				loc.Continent,
				loc.ContinentName,
				qTS,
				normalize.CanonicalUTCMin,
				futureLimitStr,
				futureLimitStr,
				futureLimitStr,
				futureLimitStr,
			); err != nil {
				// 严禁将原始目的 IP 写入错误信息或告警日志，仅保留批大小与底层错误类别。
				return fmt.Errorf("upsert geoip_cache batch (size=%d): %w", len(order), err)
			}
		}
		return nil
	})
}

// PruneGeoIPCache 实现 geoip.PrunableCacheStore：
// 分批（每批独立短写事务）清理 geoip_cache，严格遵循「先清过期（含校时遗留的异常未来时间）、再按最旧淘汰超限」顺序；
// 过期判定严格早于 cutoff（边界时刻保留），容量淘汰按 (queried_at ASC, ip ASC) 确定性平手决断。
func (d *DB) PruneGeoIPCache(ctx context.Context, cutoff time.Time, maxEntries int) (expiredDeleted int64, evictedDeleted int64, err error) {
	// 1. 过期优先清理（使用 idx_geoip_cache_queried_at 覆盖索引范围扫描）
	if !cutoff.IsZero() {
		cutoffStr := normalize.FormatCanonicalUTC(cutoff.UTC())
		for {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return expiredDeleted, evictedDeleted, ctxErr
			}
			var deleted int64
			txErr := d.WithWriteTx(ctx, func(tx *sql.Tx) error {
				res, execErr := tx.ExecContext(ctx, `
					DELETE FROM geoip_cache
					WHERE rowid IN (
						SELECT rowid FROM geoip_cache
						WHERE queried_at >= ?
						  AND queried_at < ?
						  AND LENGTH(queried_at) = 30
						  AND SUBSTR(queried_at, 11, 1) = 'T'
						  AND SUBSTR(queried_at, 20, 1) = '.'
						  AND SUBSTR(queried_at, 30, 1) = 'Z'
						LIMIT ?
					)
					AND queried_at >= ?
					AND queried_at < ?
					AND LENGTH(queried_at) = 30
					AND SUBSTR(queried_at, 11, 1) = 'T'
					AND SUBSTR(queried_at, 20, 1) = '.'
					AND SUBSTR(queried_at, 30, 1) = 'Z'
				`,
					normalize.CanonicalUTCMin, cutoffStr, geoIPPruneBatchSize,
					normalize.CanonicalUTCMin, cutoffStr,
				)
				if execErr != nil {
					return fmt.Errorf("prune expired geoip_cache: %w", execErr)
				}
				deleted, _ = res.RowsAffected()
				return nil
			})
			if txErr != nil {
				return expiredDeleted, evictedDeleted, txErr
			}
			expiredDeleted += deleted
			if deleted < geoIPPruneBatchSize {
				break
			}
		}

		// 1b. 清理因宿主机时钟曾超前而遗留的不合理未来 queried_at 行（沿 idx_geoip_cache_queried_at 尾端范围扫描）；
		//     在真正取得写锁后采样当前参考时刻，避免等锁期间时钟校前误删刚进入合法窗口的记录。
		for {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return expiredDeleted, evictedDeleted, ctxErr
			}
			var deleted int64
			txErr := d.WithWriteTx(ctx, func(tx *sql.Tx) error {
				refNow := d.currentTime()
				if cutoff.UTC().After(refNow) {
					refNow = cutoff.UTC()
				}
				futureCutoffStr := normalize.FormatCanonicalUTC(refNow.Add(geoip.CacheFutureSkewTolerance))
				res, execErr := tx.ExecContext(ctx, `
					DELETE FROM geoip_cache
					WHERE rowid IN (
						SELECT rowid FROM geoip_cache
						WHERE queried_at > ?
						  AND queried_at <= ?
						  AND LENGTH(queried_at) = 30
						  AND SUBSTR(queried_at, 11, 1) = 'T'
						  AND SUBSTR(queried_at, 20, 1) = '.'
						  AND SUBSTR(queried_at, 30, 1) = 'Z'
						LIMIT ?
					)
					AND queried_at > ?
					AND queried_at <= ?
					AND LENGTH(queried_at) = 30
					AND SUBSTR(queried_at, 11, 1) = 'T'
					AND SUBSTR(queried_at, 20, 1) = '.'
					AND SUBSTR(queried_at, 30, 1) = 'Z'
				`,
					futureCutoffStr, normalize.CanonicalUTCMax, geoIPPruneBatchSize,
					futureCutoffStr, normalize.CanonicalUTCMax,
				)
				if execErr != nil {
					return fmt.Errorf("prune future-skewed geoip_cache: %w", execErr)
				}
				deleted, _ = res.RowsAffected()
				return nil
			})
			if txErr != nil {
				return expiredDeleted, evictedDeleted, txErr
			}
			expiredDeleted += deleted
			if deleted < geoIPPruneBatchSize {
				break
			}
		}
	}

	// 2. 数量上限淘汰（按 queried_at ASC, ip ASC 沿覆盖索引前部小批淘汰，避免临时排序）
	if maxEntries > 0 {
		for {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return expiredDeleted, evictedDeleted, ctxErr
			}
			var deleted int64
			var done bool
			txErr := d.WithWriteTx(ctx, func(tx *sql.Tx) error {
				var total int64
				if scanErr := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM geoip_cache`).Scan(&total); scanErr != nil {
					return fmt.Errorf("count geoip_cache: %w", scanErr)
				}
				excess := total - int64(maxEntries)
				if excess <= 0 {
					done = true
					return nil
				}
				limit := excess
				if limit > geoIPPruneBatchSize {
					limit = geoIPPruneBatchSize
				}
				res, execErr := tx.ExecContext(ctx, `
					DELETE FROM geoip_cache
					WHERE rowid IN (
						SELECT rowid FROM geoip_cache
						ORDER BY queried_at ASC, ip ASC
						LIMIT ?
					)
				`, limit)
				if execErr != nil {
					return fmt.Errorf("evict excess geoip_cache: %w", execErr)
				}
				deleted, _ = res.RowsAffected()
				if deleted < limit {
					done = true
				}
				return nil
			})
			if txErr != nil {
				return expiredDeleted, evictedDeleted, txErr
			}
			evictedDeleted += deleted
			if done || deleted == 0 {
				break
			}
		}
	}

	return expiredDeleted, evictedDeleted, nil
}
