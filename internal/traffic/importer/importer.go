// Package importer 实现将静态复制出的 neko-master stats.db 副本导入至 ohmynet traffic.db 的离线工具逻辑。
// 使用前必须先停止 neko-master，或先用 cp 同时复制 stats.db、stats.db-wal、stats.db-shm 到静态快照目录；
// 导入器内部仍会将源文件只读暂存到目标数据目录下的 .import-tmp-* 并在复制前后比对 stat 一致性及执行
// PRAGMA integrity_check，同时全程持有 <dir>/.ohmynet.lock 排他锁，确保源目录不受触碰、半写入副本被拒绝且与 serve 互斥。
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
	"github.com/Derrors/ohmynet/internal/traffic/normalize"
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
	// ErrSourceModified 表示源库或其 -wal 在复制暂存期间发生变化（多次重试仍不一致）。
	ErrSourceModified = errors.New("source database changed during staging copy: 请先停止 neko-master，或先用 cp 复制一份再导入")

	stageTestMu     sync.Mutex
	stageAfterCopy  func(attempt int, stageDir string)
	stageRetryDelay = defaultStageRetryDelay
)

// SetStageHooksForTest 仅供单元测试在暂存复制完成后、第二次 stat 之前注入同步/变更钩子。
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
	SkipDataDirLock bool             // 若调用方（如 CLI）已在打开 traffic.db 前持有 AcquireServeLock，则置 true 避免同进程重复加锁
	Now             func() time.Time // 可选时钟注入（为空时使用 time.Now，用于确定性宽限时间测试）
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
	name         string
	instanceKey  bool   // true 表示按 backend_id -> instance_id 映射；false 表示全局缓存表
	timestampCol string // 需要规整为规范 UTC 并在缺失/损坏时赋予导入时刻宽限的时间列
	targetCols   []string
}

type sourceASNInfo struct {
	asn string
	org string
}

var importTables = []tableSpec{
	// 时间序列表
	{name: "hourly_stats", instanceKey: true, targetCols: []string{"hour", "upload", "download", "connections"}},
	{name: "minute_stats", instanceKey: true, targetCols: []string{"minute", "upload", "download", "connections"}},
	{name: "minute_dim_stats", instanceKey: true, targetCols: []string{"minute", "domain", "ip", "source_ip", "chain", "rule", "upload", "download", "connections"}},
	{name: "minute_country_stats", instanceKey: true, targetCols: []string{"minute", "country", "country_name", "continent", "upload", "download", "connections"}},
	{name: "hourly_dim_stats", instanceKey: true, targetCols: []string{"hour", "domain", "ip", "source_ip", "chain", "rule", "upload", "download", "connections"}},
	{name: "hourly_country_stats", instanceKey: true, targetCols: []string{"hour", "country", "country_name", "continent", "upload", "download", "connections"}},

	// 维度聚合与映射表（统一规整 last_seen，源表缺失/空/损坏时间赋予导入时刻宽限）
	{name: "domain_stats", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"domain", "ips", "total_upload", "total_download", "total_connections", "last_seen", "rules", "chains"}},
	{name: "ip_stats", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"ip", "domains", "total_upload", "total_download", "total_connections", "last_seen", "asn", "geoip", "chains", "rules"}},
	{name: "proxy_stats", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"chain", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "rule_stats", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"rule", "final_proxy", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "rule_proxy_map", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"rule", "proxy", "last_seen"}},
	{name: "country_stats", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"country", "country_name", "continent", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "device_stats", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"source_ip", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "device_domain_stats", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"source_ip", "domain", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "device_ip_stats", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"source_ip", "ip", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "domain_proxy_stats", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"domain", "chain", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "ip_proxy_stats", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"ip", "chain", "total_upload", "total_download", "total_connections", "last_seen", "domains"}},
	{name: "rule_chain_traffic", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"rule", "chain", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "rule_domain_traffic", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"rule", "domain", "total_upload", "total_download", "total_connections", "last_seen"}},
	{name: "rule_ip_traffic", instanceKey: true, timestampCol: "last_seen", targetCols: []string{"rule", "ip", "total_upload", "total_download", "total_connections", "last_seen"}},

	// GeoIP 全局缓存表（独立 asn_cache 已退役；若源库含 asn_cache，仅用于补齐新导入 geoip_cache 行的缺失 ASN 字段）
	{name: "geoip_cache", instanceKey: false, timestampCol: "queried_at", targetCols: []string{"ip", "country", "country_name", "city", "asn", "as_name", "as_domain", "continent", "continent_name", "queried_at"}},
}

// ImportNeko 以严格只读模式打开 neko-master 副本数据库，在一个事务内将指定 backend_id 的
// 时间序列表、维度/映射表与 geoip 缓存完整导入目标 traffic.db 的指定 instance_id；
// 若源库含旧 asn_cache 表，仅只读读取用于补齐新导入 geoip_cache 行的缺失 ASN 字段。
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

	// 目标为磁盘路径时，在导入全过程持有 <dir>/.ohmynet.lock 排他锁（防 serve 中途启动），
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
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	graceTS := normalize.FormatCanonicalUTC(nowFn().UTC())

	// 将源库及其 -wal/-shm 只读复制到目标数据目录下的 .import-tmp-*，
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

	// 若源 neko 库含旧 asn_cache 表，只读读取其非空 ASN/Org 映射，仅用于补齐新导入 geoip_cache 行的缺失字段。
	sourceASNs, err := loadSourceASNCache(ctx, srcDB)
	if err != nil {
		return nil, fmt.Errorf("read source asn_cache: %w", err)
	}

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
			n, err := copyTable(ctx, srcDB, tx, tbl, opts.BackendID, opts.InstanceID, graceTS, sourceASNs)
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
// 隔离临时目录（<targetDir>/.import-tmp-*），确保 SQLite 打开与 WAL 恢复只发生在临时副本内，源目录完全不变；
// 同时在每次复制前后分别对 db 和 -wal 做 stat（size、mtime、dev、inode）比对，若期间发生写入或 checkpoint
// 导致不一致则自动重试（最多 3 次），仍不一致返回 ErrSourceModified。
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

func loadSourceASNCache(ctx context.Context, srcDB *sql.DB) (map[string]sourceASNInfo, error) {
	cols, err := sourceTableColumns(ctx, srcDB, "asn_cache")
	if err != nil || len(cols) == 0 || !cols["ip"] {
		return nil, err
	}
	asnExpr := "''"
	if cols["asn"] {
		asnExpr = "COALESCE(CAST(asn AS TEXT), '')"
	}
	orgExpr := "''"
	if cols["org"] {
		orgExpr = "COALESCE(CAST(org AS TEXT), '')"
	}
	rows, err := srcDB.QueryContext(ctx, fmt.Sprintf(`SELECT CAST(ip AS TEXT), %s, %s FROM asn_cache`, asnExpr, orgExpr))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]sourceASNInfo)
	for rows.Next() {
		var ip, asn, org sql.NullString
		if err := rows.Scan(&ip, &asn, &org); err != nil {
			return nil, err
		}
		ipStr := strings.TrimSpace(ip.String)
		asnStr := strings.TrimSpace(asn.String)
		orgStr := strings.TrimSpace(org.String)
		if ipStr == "" || (asnStr == "" && orgStr == "") {
			continue
		}
		out[ipStr] = sourceASNInfo{asn: asnStr, org: orgStr}
	}
	return out, rows.Err()
}

func sqlValueString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []byte:
		return string(x)
	default:
		return fmt.Sprint(x)
	}
}

type tableCopyPlan struct {
	commonLen       int
	dstColCount     int
	offset          int
	instanceKey     bool
	srcTSIdx        int
	dstTSIdx        int
	appendMissingTS bool
	enrichGeoASN    bool
	geoIPIdx        int
	geoASNIdx       int
	geoASNameIdx    int
	selectQ         string
	selectArgs      []any
	insertQ         string
}

func buildTableCopyPlan(tbl tableSpec, srcCols map[string]bool, backendID int64, sourceASNs map[string]sourceASNInfo) (tableCopyPlan, bool) {
	common := make([]string, 0, len(tbl.targetCols))
	selectExprs := make([]string, 0, len(tbl.targetCols))
	srcTSIdx := -1
	for _, col := range tbl.targetCols {
		if srcCols[col] {
			if col == tbl.timestampCol {
				srcTSIdx = len(common)
				selectExprs = append(selectExprs, fmt.Sprintf(`CAST(%s AS TEXT)`, col))
			} else {
				selectExprs = append(selectExprs, col)
			}
			common = append(common, col)
		}
	}
	if len(common) == 0 {
		return tableCopyPlan{}, false
	}

	var selectQ string
	var selectArgs []any
	if tbl.instanceKey {
		selectQ = fmt.Sprintf(`SELECT %s FROM %s WHERE backend_id = ?`, strings.Join(selectExprs, ", "), tbl.name)
		selectArgs = []any{backendID}
	} else {
		selectQ = fmt.Sprintf(`SELECT %s FROM %s`, strings.Join(selectExprs, ", "), tbl.name)
	}

	dstCols := make([]string, 0, len(common)+4)
	offset := 0
	if tbl.instanceKey {
		dstCols = append(dstCols, "instance_id")
		offset = 1
	}
	dstColIndex := make(map[string]int, len(common)+4)
	for _, col := range common {
		dstColIndex[col] = len(dstCols)
		dstCols = append(dstCols, col)
	}

	// 若源表缺少时间列（如旧版 neko-master 的 rule_proxy_map 无 last_seen），
	// 在目标列中补齐该列并赋予导入时刻的一次性宽限时间。
	appendMissingTS := false
	dstTSIdx := -1
	if tbl.timestampCol != "" {
		if idx, ok := dstColIndex[tbl.timestampCol]; ok {
			dstTSIdx = idx
		} else {
			appendMissingTS = true
			dstTSIdx = len(dstCols)
			dstColIndex[tbl.timestampCol] = dstTSIdx
			dstCols = append(dstCols, tbl.timestampCol)
		}
	}

	// 导入 geoip_cache 且源库存在可选 asn_cache 时，确保目标插入列包含 asn / as_name，
	// 以便对新导入的 geoip_cache 行补齐缺失 ASN 字段（已有目标行因 INSERT OR IGNORE 不会被覆盖）。
	enrichGeoASN := tbl.name == "geoip_cache" && len(sourceASNs) > 0
	geoIPIdx, geoASNIdx, geoASNameIdx := -1, -1, -1
	if enrichGeoASN {
		if idx, ok := dstColIndex["ip"]; ok {
			geoIPIdx = idx
		} else {
			enrichGeoASN = false
		}
	}
	if enrichGeoASN {
		if idx, ok := dstColIndex["asn"]; ok {
			geoASNIdx = idx
		} else {
			geoASNIdx = len(dstCols)
			dstColIndex["asn"] = geoASNIdx
			dstCols = append(dstCols, "asn")
		}
		if idx, ok := dstColIndex["as_name"]; ok {
			geoASNameIdx = idx
		} else {
			geoASNameIdx = len(dstCols)
			dstColIndex["as_name"] = geoASNameIdx
			dstCols = append(dstCols, "as_name")
		}
	}

	placeholders := make([]string, len(dstCols))
	for i := range placeholders {
		placeholders[i] = "?"
	}
	insertVerb := "INSERT OR REPLACE"
	if !tbl.instanceKey {
		// geoip_cache 为全局共享缓存表，导入历史库时不覆盖目标库已有缓存记录。
		insertVerb = "INSERT OR IGNORE"
	}
	insertQ := fmt.Sprintf(`%s INTO %s (%s) VALUES (%s)`,
		insertVerb, tbl.name, strings.Join(dstCols, ", "), strings.Join(placeholders, ", "))

	return tableCopyPlan{
		commonLen:       len(common),
		dstColCount:     len(dstCols),
		offset:          offset,
		instanceKey:     tbl.instanceKey,
		srcTSIdx:        srcTSIdx,
		dstTSIdx:        dstTSIdx,
		appendMissingTS: appendMissingTS,
		enrichGeoASN:    enrichGeoASN,
		geoIPIdx:        geoIPIdx,
		geoASNIdx:       geoASNIdx,
		geoASNameIdx:    geoASNameIdx,
		selectQ:         selectQ,
		selectArgs:      selectArgs,
		insertQ:         insertQ,
	}, true
}

func populateCopyRowArgs(plan tableCopyPlan, rawVals, execArgs []any, instanceID, graceTS string, sourceASNs map[string]sourceASNInfo) {
	for i := range execArgs {
		execArgs[i] = nil
	}
	if plan.instanceKey {
		execArgs[0] = instanceID
	}
	copy(execArgs[plan.offset:plan.offset+plan.commonLen], rawVals)

	// 统一规整时间列：保留已有合法时间语义；缺失、NULL 或损坏时间赋予本次导入宽限。
	if plan.dstTSIdx >= 0 {
		if plan.appendMissingTS || plan.srcTSIdx < 0 {
			execArgs[plan.dstTSIdx] = graceTS
		} else if parsed, ok := normalize.ParseAnyTimestampUTC(rawVals[plan.srcTSIdx]); ok {
			execArgs[plan.dstTSIdx] = normalize.FormatCanonicalUTC(parsed)
		} else {
			execArgs[plan.dstTSIdx] = graceTS
		}
	}

	if plan.enrichGeoASN {
		ipStr := strings.TrimSpace(sqlValueString(execArgs[plan.geoIPIdx]))
		if info, ok := sourceASNs[ipStr]; ok {
			if strings.TrimSpace(sqlValueString(execArgs[plan.geoASNIdx])) == "" && info.asn != "" {
				execArgs[plan.geoASNIdx] = info.asn
			}
			if strings.TrimSpace(sqlValueString(execArgs[plan.geoASNameIdx])) == "" && info.org != "" {
				execArgs[plan.geoASNameIdx] = info.org
			}
		}
	}
}

func copyTable(ctx context.Context, srcDB *sql.DB, dstTx *sql.Tx, tbl tableSpec, backendID int64, instanceID, graceTS string, sourceASNs map[string]sourceASNInfo) (int64, error) {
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

	plan, ok := buildTableCopyPlan(tbl, srcCols, backendID, sourceASNs)
	if !ok {
		return 0, nil
	}

	stmt, err := dstTx.PrepareContext(ctx, plan.insertQ)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()

	rows, err := srcDB.QueryContext(ctx, plan.selectQ, plan.selectArgs...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	rawVals := make([]any, plan.commonLen)
	scanDest := make([]any, plan.commonLen)
	for i := range rawVals {
		scanDest[i] = &rawVals[i]
	}

	execArgs := make([]any, plan.dstColCount)
	var count int64
	for rows.Next() {
		if err := rows.Scan(scanDest...); err != nil {
			return count, err
		}
		populateCopyRowArgs(plan, rawVals, execArgs, instanceID, graceTS, sourceASNs)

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
