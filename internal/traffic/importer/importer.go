// Package importer 实现将静态复制出的 neko-master stats.db 副本导入至 ohmynet traffic.db 的离线工具逻辑。
// 使用前必须先停止 neko-master，或先用 cp 同时复制 stats.db、stats.db-wal、stats.db-shm 到静态快照目录；
// 导入器内部仍会将源文件只读暂存到目标数据目录下的 .import-tmp-* 并在复制前后比对 stat 一致性及执行
// PRAGMA integrity_check，同时全程持有 <dir>/.ohmynet.lock 排他锁，确保源目录不受触碰、半写入副本被拒绝且与 serve 互斥（M2、R3）。
package importer

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Derrors/ohmynet/internal/core/datalock"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
	_ "modernc.org/sqlite"
)

const (
	maxStageAttempts       = 3
	defaultStageRetryDelay = 100 * time.Millisecond
)

var (
	// ErrTargetNotEmpty 表示目标实例在 traffic.db 中已存在数据且未传 --force。
	ErrTargetNotEmpty = errors.New("target instance already has traffic data (pass --force to overwrite)")
	// ErrInvalidArgs 表示导入参数缺失或不合法。
	ErrInvalidArgs = errors.New("invalid import arguments")
	// ErrSourceModified 表示源库或其 -wal 在复制暂存期间发生变化（多次重试仍不一致，R3）。
	ErrSourceModified = errors.New("source database changed during staging copy: 请先停止 neko-master，或先用 cp 复制一份再导入")

	stageTestMu     sync.Mutex
	stageAfterCopy  func(attempt int, stageDir string)
	stageRetryDelay = defaultStageRetryDelay
)

// SetStageHooksForTest 仅供单元测试在暂存复制完成后、第二次 stat 之前注入同步/变更钩子（R3）。
func SetStageHooksForTest(afterCopy func(attempt int, stageDir string), retryDelay time.Duration) func() {
	stageTestMu.Lock()
	prevHook := stageAfterCopy
	prevDelay := stageRetryDelay
	stageAfterCopy = afterCopy
	if retryDelay >= 0 {
		stageRetryDelay = retryDelay
	}
	stageTestMu.Unlock()
	return func() {
		stageTestMu.Lock()
		stageAfterCopy = prevHook
		stageRetryDelay = prevDelay
		stageTestMu.Unlock()
	}
}

// Options 描述一次 neko-master 历史数据导入的参数。
type Options struct {
	FromPath        string
	BackendID       int64
	InstanceID      string
	Force           bool
	SkipDataDirLock bool // 若调用方（如 CLI）已在打开 traffic.db 前持有 AcquireServeLock，则置 true 避免同进程重复加锁
}

// Report 记录一次导入各表行数及汇总流量，用于导入后核对一致性。
type Report struct {
	SourcePath        string           `json:"source_path"`
	BackendID         int64            `json:"backend_id"`
	InstanceID        string           `json:"instance_id"`
	TableRows         map[string]int64 `json:"table_rows"`
	TotalRows         int64            `json:"total_rows"`
	HourlyUpload      int64            `json:"hourly_upload"`
	HourlyDownload    int64            `json:"hourly_download"`
	HourlyConnections int64            `json:"hourly_connections"`
	MinuteUpload      int64            `json:"minute_upload"`
	MinuteDownload    int64            `json:"minute_download"`
	MinuteConnections int64            `json:"minute_connections"`
	DomainUpload      int64            `json:"domain_upload"`
	DomainDownload    int64            `json:"domain_download"`
	IPUpload          int64            `json:"ip_upload"`
	IPDownload        int64            `json:"ip_download"`
	DurationMS        int64            `json:"duration_ms"`
}

// tableSpec 定义一张需要导入的表及其目标列（不含首个外键列 backend_id/instance_id）。
type tableSpec struct {
	name        string
	instanceKey bool // true 表示按 backend_id -> instance_id 映射；false 表示全局缓存表
	targetCols  []string
}

var importTables = []tableSpec{
	// 时间序列表
	{name: "hourly_stats", instanceKey: true, targetCols: []string{"hour", "upload", "download", "connections"}},
	{name: "minute_stats", instanceKey: true, targetCols: []string{"minute", "upload", "download", "connections"}},
	{name: "minute_dim_stats", instanceKey: true, targetCols: []string{"minute", "domain", "ip", "source_ip", "chain", "rule", "upload", "download", "connections"}},
	{name: "minute_country_stats", instanceKey: true, targetCols: []string{"minute", "country", "country_name", "continent", "upload", "download", "connections"}},
	{name: "hourly_dim_stats", instanceKey: true, targetCols: []string{"hour", "domain", "ip", "source_ip", "chain", "rule", "upload", "download", "connections"}},
	{name: "hourly_country_stats", instanceKey: true, targetCols: []string{"hour", "country", "country_name", "continent", "upload", "download", "connections"}},

	// 维度聚合表
	{name: "domain_stats", instanceKey: true, targetCols: []string{"domain", "ips", "total_upload", "total_download", "total_connections", "last_seen", "rules", "chains"}},
	{name: "ip_stats", instanceKey: true, targetCols: []string{"ip", "domains", "total_upload", "total_download", "total_connections", "last_seen", "asn", "geoip", "chains", "rules"}},
	{name: "proxy_stats", instanceKey: true, targetCols: []string{"chain", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "rule_stats", instanceKey: true, targetCols: []string{"rule", "final_proxy", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "rule_proxy_map", instanceKey: true, targetCols: []string{"rule", "proxy"}},
	{name: "country_stats", instanceKey: true, targetCols: []string{"country", "country_name", "continent", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "device_stats", instanceKey: true, targetCols: []string{"source_ip", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "device_domain_stats", instanceKey: true, targetCols: []string{"source_ip", "domain", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "device_ip_stats", instanceKey: true, targetCols: []string{"source_ip", "ip", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "domain_proxy_stats", instanceKey: true, targetCols: []string{"domain", "chain", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "ip_proxy_stats", instanceKey: true, targetCols: []string{"ip", "chain", "total_upload", "total_download", "total_connections", "last_seen", "domains"}},
	{name: "rule_chain_traffic", instanceKey: true, targetCols: []string{"rule", "chain", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "rule_domain_traffic", instanceKey: true, targetCols: []string{"rule", "domain", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "rule_ip_traffic", instanceKey: true, targetCols: []string{"rule", "ip", "total_upload", "total_download", "total_connections", "last_seen"}},

	// GeoIP / ASN 全局缓存表
	{name: "geoip_cache", instanceKey: false, targetCols: []string{"ip", "country", "country_name", "city", "asn", "as_name", "as_domain", "continent", "continent_name", "queried_at"}},
	{name: "asn_cache", instanceKey: false, targetCols: []string{"ip", "asn", "org", "queried_at"}},
}

// ImportNeko 以严格只读模式打开 neko-master 副本数据库，在一个事务内将指定 backend_id 的
// 时间序列表、维度表与 geoip/asn 缓存完整导入目标 traffic.db 的指定 instance_id。
func ImportNeko(ctx context.Context, targetDB *storage.DB, opts Options) (*Report, error) {
	if targetDB == nil {
		return nil, fmt.Errorf("%w: target traffic.db is nil", ErrInvalidArgs)
	}
	opts.FromPath = strings.TrimSpace(opts.FromPath)
	opts.InstanceID = strings.TrimSpace(opts.InstanceID)
	if opts.FromPath == "" {
		return nil, fmt.Errorf("%w: --from is required", ErrInvalidArgs)
	}
	if opts.BackendID <= 0 {
		return nil, fmt.Errorf("%w: --backend-id must be > 0", ErrInvalidArgs)
	}
	if opts.InstanceID == "" {
		return nil, fmt.Errorf("%w: --instance is required", ErrInvalidArgs)
	}

	absFrom, err := filepath.Abs(opts.FromPath)
	if err != nil {
		return nil, fmt.Errorf("resolve source path: %w", err)
	}
	if st, err := os.Stat(absFrom); err != nil || st.IsDir() {
		return nil, fmt.Errorf("source database %q not found or is a directory", absFrom)
	}

	// R3 & S10：目标为磁盘路径时，在导入全过程持有 <dir>/.ohmynet.lock 排他锁（防 serve 中途启动），
	// 并将临时暂存副本放在目标数据目录（<dir>/.import-tmp-*）下，避免占用可能容量受限的 tmpfs。
	targetDir := ""
	if targetPath := targetDB.Path(); targetPath != "" && targetPath != ":memory:" && !strings.HasPrefix(targetPath, "file::memory:") {
		targetDir = filepath.Dir(targetPath)
		if !opts.SkipDataDirLock {
			releaseLock, lockErr := datalock.Acquire(targetDir)
			if lockErr != nil {
				return nil, lockErr
			}
			defer releaseLock()
		}
	}

	startedAt := time.Now()
	// M2 & R3：将源库及其 -wal/-shm 只读复制到目标数据目录下的 .import-tmp-*，
	// 复制前后比对 db 与 -wal 的 stat（size、mtime、inode），不一致最多重试 3 次，绝不触碰源目录。
	stagedPath, cleanupStage, err := stageSourceCopy(ctx, absFrom, targetDir)
	if err != nil {
		return nil, err
	}
	defer cleanupStage()

	srcDB, err := openStagedSource(ctx, stagedPath)
	if err != nil {
		return nil, err
	}
	defer srcDB.Close()

	report := &Report{
		SourcePath: absFrom,
		BackendID:  opts.BackendID,
		InstanceID: opts.InstanceID,
		TableRows:  make(map[string]int64, len(importTables)),
	}

	err = targetDB.WithWriteLock(func(wdb *sql.DB) error {
		tx, err := wdb.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin import transaction: %w", err)
		}
		defer func() { _ = tx.Rollback() }()

		hasExisting, err := instanceHasAnyData(ctx, tx, opts.InstanceID)
		if err != nil {
			return err
		}
		if hasExisting && !opts.Force {
			return ErrTargetNotEmpty
		}
		if hasExisting && opts.Force {
			for _, tbl := range importTables {
				if !tbl.instanceKey {
					continue
				}
				if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE instance_id = ?`, tbl.name), opts.InstanceID); err != nil {
					return fmt.Errorf("clear existing rows in %s: %w", tbl.name, err)
				}
			}
		}

		for _, tbl := range importTables {
			n, err := copyTable(ctx, srcDB, tx, tbl, opts.BackendID, opts.InstanceID)
			if err != nil {
				return fmt.Errorf("import table %s: %w", tbl.name, err)
			}
			report.TableRows[tbl.name] = n
			report.TotalRows += n
		}

		// 在提交前直接汇总关键表流量用于核对输出。
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(upload),0), COALESCE(SUM(download),0), COALESCE(SUM(connections),0) FROM hourly_stats WHERE instance_id = ?`, opts.InstanceID).
			Scan(&report.HourlyUpload, &report.HourlyDownload, &report.HourlyConnections)
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(upload),0), COALESCE(SUM(download),0), COALESCE(SUM(connections),0) FROM minute_stats WHERE instance_id = ?`, opts.InstanceID).
			Scan(&report.MinuteUpload, &report.MinuteDownload, &report.MinuteConnections)
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(total_upload),0), COALESCE(SUM(total_download),0) FROM domain_stats WHERE instance_id = ?`, opts.InstanceID).
			Scan(&report.DomainUpload, &report.DomainDownload)
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(total_upload),0), COALESCE(SUM(total_download),0) FROM ip_stats WHERE instance_id = ?`, opts.InstanceID).
			Scan(&report.IPUpload, &report.IPDownload)

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit import transaction: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	report.DurationMS = time.Since(startedAt).Milliseconds()
	return report, nil
}

// stageSourceCopy 将源 SQLite 文件及其同目录下可能存在的 -wal/-shm 以纯只读方式复制到目标数据目录下的
// 隔离临时目录（<targetDir>/.import-tmp-*），确保 SQLite 打开与 WAL 恢复只发生在临时副本内，源目录完全不变（M2）；
// 同时在每次复制前后分别对 db 和 -wal 做 stat（size、mtime、dev、inode）比对，若期间发生写入或 checkpoint
// 导致不一致则自动重试（最多 3 次），仍不一致返回 ErrSourceModified（R3）。
func stageSourceCopy(ctx context.Context, absFrom, stageParentDir string) (string, func(), error) {
	walPath := absFrom + "-wal"
	shmPath := absFrom + "-shm"
	baseName := filepath.Base(absFrom)

	stageTestMu.Lock()
	afterCopy := stageAfterCopy
	retryDelay := stageRetryDelay
	stageTestMu.Unlock()

	for attempt := 1; attempt <= maxStageAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}

		beforeDB, err := statSignature(absFrom)
		if err != nil {
			return "", nil, fmt.Errorf("stat source database before copy: %w", err)
		}
		if !beforeDB.exists {
			return "", nil, fmt.Errorf("source database %q not found", absFrom)
		}
		beforeWAL, err := statSignature(walPath)
		if err != nil {
			return "", nil, fmt.Errorf("stat source -wal before copy: %w", err)
		}

		var tmpDir string
		if stageParentDir != "" {
			if err := os.MkdirAll(stageParentDir, 0o700); err != nil {
				return "", nil, fmt.Errorf("prepare import staging parent dir: %w", err)
			}
			tmpDir, err = os.MkdirTemp(stageParentDir, ".import-tmp-*")
		} else {
			tmpDir, err = os.MkdirTemp("", "ohmynet-neko-import-*")
		}
		if err != nil {
			return "", nil, fmt.Errorf("create import staging dir: %w", err)
		}
		cleanup := func() {
			_ = os.RemoveAll(tmpDir)
		}

		stagedMain := filepath.Join(tmpDir, baseName)
		if err := copyFileReadOnly(absFrom, stagedMain); err != nil {
			cleanup()
			return "", nil, fmt.Errorf("stage source database: %w", err)
		}
		for _, pair := range []struct {
			suffix string
			src    string
		}{
			{"-wal", walPath},
			{"-shm", shmPath},
		} {
			st, statErr := os.Stat(pair.src)
			if statErr != nil {
				if os.IsNotExist(statErr) {
					continue
				}
				cleanup()
				return "", nil, fmt.Errorf("stat source sidecar %s: %w", pair.suffix, statErr)
			}
			if st.IsDir() {
				continue
			}
			if err := copyFileReadOnly(pair.src, stagedMain+pair.suffix); err != nil {
				cleanup()
				return "", nil, fmt.Errorf("stage source sidecar %s: %w", pair.suffix, err)
			}
		}

		if afterCopy != nil {
			afterCopy(attempt, tmpDir)
		}

		afterDB, err := statSignature(absFrom)
		if err != nil {
			cleanup()
			return "", nil, fmt.Errorf("stat source database after copy: %w", err)
		}
		afterWAL, err := statSignature(walPath)
		if err != nil {
			cleanup()
			return "", nil, fmt.Errorf("stat source -wal after copy: %w", err)
		}

		if beforeDB == afterDB && beforeWAL == afterWAL {
			return stagedMain, cleanup, nil
		}

		cleanup()
		if attempt < maxStageAttempts && retryDelay > 0 {
			timer := time.NewTimer(retryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return "", nil, ctx.Err()
			case <-timer.C:
			}
		}
	}

	return "", nil, ErrSourceModified
}

func copyFileReadOnly(srcPath, dstPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return err
	}
	return dst.Close()
}

// openStagedSource 打开隔离临时目录中的副本并执行 PRAGMA integrity_check。
// 副本目录完全隔离，因此 WAL 恢复不会触碰源目录，同时 query_only(1) 禁止对副本执行任何 SQL 写操作。
func openStagedSource(ctx context.Context, stagedPath string) (*sql.DB, error) {
	u := url.URL{
		Scheme: "file",
		Path:   stagedPath,
	}
	q := u.Query()
	q.Add("_pragma", "query_only(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()

	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("open staged source sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping staged source sqlite: %w", err)
	}

	var checkResult string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&checkResult); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("source database integrity_check error: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(checkResult), "ok") {
		_ = db.Close()
		return nil, fmt.Errorf("source database failed integrity_check: %s", checkResult)
	}
	return db, nil
}

func instanceHasAnyData(ctx context.Context, tx *sql.Tx, instanceID string) (bool, error) {
	for _, tbl := range importTables {
		if !tbl.instanceKey {
			continue
		}
		var one int
		err := tx.QueryRowContext(ctx, fmt.Sprintf(`SELECT 1 FROM %s WHERE instance_id = ? LIMIT 1`, tbl.name), instanceID).Scan(&one)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return false, fmt.Errorf("check existing data in %s: %w", tbl.name, err)
		}
	}
	return false, nil
}

func sourceTableColumns(ctx context.Context, srcDB *sql.DB, table string) (map[string]bool, error) {
	var exists string
	err := srcDB.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name = ?`, table).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	rows, err := srcDB.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	return cols, rows.Err()
}

func copyTable(ctx context.Context, srcDB *sql.DB, dstTx *sql.Tx, tbl tableSpec, backendID int64, instanceID string) (int64, error) {
	srcCols, err := sourceTableColumns(ctx, srcDB, tbl.name)
	if err != nil {
		return 0, err
	}
	if len(srcCols) == 0 {
		return 0, nil
	}
	if tbl.instanceKey && !srcCols["backend_id"] {
		return 0, nil
	}

	common := make([]string, 0, len(tbl.targetCols))
	for _, col := range tbl.targetCols {
		if srcCols[col] {
			common = append(common, col)
		}
	}
	if len(common) == 0 {
		return 0, nil
	}

	var selectQ string
	var selectArgs []any
	if tbl.instanceKey {
		selectQ = fmt.Sprintf(`SELECT %s FROM %s WHERE backend_id = ?`, strings.Join(common, ", "), tbl.name)
		selectArgs = []any{backendID}
	} else {
		selectQ = fmt.Sprintf(`SELECT %s FROM %s`, strings.Join(common, ", "), tbl.name)
	}

	dstCols := common
	if tbl.instanceKey {
		dstCols = append([]string{"instance_id"}, common...)
	}
	placeholders := make([]string, len(dstCols))
	for i := range placeholders {
		placeholders[i] = "?"
	}
	insertVerb := "INSERT OR REPLACE"
	if !tbl.instanceKey {
		// S10：geoip_cache / asn_cache 为全局共享缓存表，导入历史库时不覆盖目标库已有缓存记录。
		insertVerb = "INSERT OR IGNORE"
	}
	insertQ := fmt.Sprintf(`%s INTO %s (%s) VALUES (%s)`,
		insertVerb, tbl.name, strings.Join(dstCols, ", "), strings.Join(placeholders, ", "))

	stmt, err := dstTx.PrepareContext(ctx, insertQ)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	rows, err := srcDB.QueryContext(ctx, selectQ, selectArgs...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	rawVals := make([]any, len(common))
	scanDest := make([]any, len(common))
	for i := range rawVals {
		scanDest[i] = &rawVals[i]
	}

	execArgs := make([]any, len(dstCols))
	var count int64
	for rows.Next() {
		if err := rows.Scan(scanDest...); err != nil {
			return count, err
		}
		if tbl.instanceKey {
			execArgs[0] = instanceID
			copy(execArgs[1:], rawVals)
		} else {
			copy(execArgs, rawVals)
		}
		res, err := stmt.ExecContext(ctx, execArgs...)
		if err != nil {
			return count, err
		}
		if n, raErr := res.RowsAffected(); raErr == nil {
			count += n
		} else {
			count++
		}
	}
	if err := rows.Err(); err != nil {
		return count, err
	}
	return count, nil
}

// FormatSummary 返回适合命令行输出的可读核对摘要。
func (r *Report) FormatSummary() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Import completed in %d ms (backend_id=%d -> instance_id=%s)\n", r.DurationMS, r.BackendID, r.InstanceID)
	fmt.Fprintf(&sb, "Total imported rows: %d\n", r.TotalRows)
	fmt.Fprintf(&sb, "  hourly_stats : upload=%d download=%d connections=%d\n", r.HourlyUpload, r.HourlyDownload, r.HourlyConnections)
	fmt.Fprintf(&sb, "  minute_stats : upload=%d download=%d connections=%d\n", r.MinuteUpload, r.MinuteDownload, r.MinuteConnections)
	fmt.Fprintf(&sb, "  domain_stats : upload=%d download=%d\n", r.DomainUpload, r.DomainDownload)
	fmt.Fprintf(&sb, "  ip_stats     : upload=%d download=%d\n", r.IPUpload, r.IPDownload)
	fmt.Fprintf(&sb, "Per-table row counts:\n")
	names := make([]string, 0, len(r.TableRows))
	for k := range r.TableRows {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if r.TableRows[k] > 0 {
			fmt.Fprintf(&sb, "  %-22s %d\n", k, r.TableRows[k])
		}
	}
	return sb.String()
}
