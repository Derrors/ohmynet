package update

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/core/datalock"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	_ "modernc.org/sqlite"
)

const (
	// SnapshotSafetyMarginBytes 为快照所需额外磁盘余量（至少 2 倍当前数据体积 + 32 MiB）。
	SnapshotSafetyMarginBytes uint64 = 32 * 1024 * 1024
	snapshotMetaFileName             = "snapshot-meta.json"

	// RestoreJournalFileName 为崩溃原子恢复使用的意图日志文件名。
	RestoreJournalFileName    = ".restore-journal.json"
	restoreJournalTmpFileName = ".restore-journal.json.tmp"
	restoreJournalVersion     = 1
	restoreStatePrepared      = "prepared"
	restoreStateCommitted     = "committed"
)

// RestoreOutcome 表示快照恢复调用对主库数据的实际影响状态。
type RestoreOutcome int

const (
	// RestoreDataUnchanged 表示主库数据未被改动（写入意图日志前失败，或已通过意图日志完整回滚）。
	RestoreDataUnchanged RestoreOutcome = iota
	// RestoreDataCommitted 表示目标快照已提交至主库位置（即使后续目录同步或备份清理失败）。
	RestoreDataCommitted
	// RestoreDataStateUnknown 表示主库数据状态不确定（切换中途失败且回滚未完成）。
	RestoreDataStateUnknown
)

type restoreJournal struct {
	Version            int      `json:"version"`
	State              string   `json:"state"`
	SnapshotID         string   `json:"snapshot_id"`
	HasSnapshotTraffic bool     `json:"has_snapshot_traffic"`
	HasSnapshotPB      bool     `json:"has_snapshot_pb"`
	HadLiveTraffic     bool     `json:"had_live_traffic"`
	LiveTrafficFiles   []string `json:"live_traffic_files"`
	StagedTrafficFiles []string `json:"staged_traffic_files"`
	HadLivePB          bool     `json:"had_live_pb"`
	CreatedAt          string   `json:"created_at"`
}

// 以下未导出钩子仅用于单元测试模拟进程中断或目录同步失败，生产环境始终为 nil。
var (
	restoreCrashHook           func(stage string) error
	recoverCrashHook           func(stage string) error
	afterJournalRenameSyncHook func(state string) error
)

func isAllowedTrafficExt(ext string) bool {
	return ext == "" || ext == "-wal" || ext == "-shm"
}

func injectRestoreCrash(stage string) error {
	if restoreCrashHook != nil {
		return restoreCrashHook(stage)
	}
	return nil
}

func injectRecoverCrash(stage string) error {
	if recoverCrashHook != nil {
		return recoverCrashHook(stage)
	}
	return nil
}

func fsyncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func fsyncDirTree(root string) error {
	var dirs []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			dirs = append(dirs, path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := fsyncDir(dirs[i]); err != nil {
			return err
		}
	}
	return nil
}

func writeFileSynced(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

func writeRestoreJournal(dataDir string, j restoreJournal) (bool, error) {
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return false, fmt.Errorf("marshal restore journal: %w", err)
	}
	raw = append(raw, '\n')
	tmpPath := filepath.Join(dataDir, restoreJournalTmpFileName)
	finalPath := filepath.Join(dataDir, RestoreJournalFileName)
	if err := writeFileSynced(tmpPath, raw, 0o600); err != nil {
		return false, fmt.Errorf("write temp restore journal: %w", err)
	}
	matchDirOwner(tmpPath, dataDir)
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("commit restore journal: %w", err)
	}
	if afterJournalRenameSyncHook != nil {
		if err := afterJournalRenameSyncHook(j.State); err != nil {
			return true, fmt.Errorf("fsync data dir after journal commit: %w", err)
		}
	}
	if err := fsyncDir(dataDir); err != nil {
		return true, fmt.Errorf("fsync data dir after journal commit: %w", err)
	}
	return true, nil
}

// HasRestoreJournal 返回数据目录中是否存在未清理的快照恢复意图日志。
func HasRestoreJournal(dataDir string) bool {
	if strings.TrimSpace(dataDir) == "" {
		return false
	}
	return fileExists(filepath.Join(dataDir, RestoreJournalFileName))
}

func isNonEmptyBackupPath(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !info.IsDir() {
		return true, nil
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return false, err
	}
	return len(entries) > 0, nil
}

// CheckOrphanPreRestoreBackups 检查在没有恢复意图日志的情况下是否存在非空的恢复备份目录
// （如旧版本恢复中途崩溃遗留的 .pb_data.pre-restore 或 .traffic.pre-restore）。
// 仅忽略空目录（例如写入意图日志前中断留下的空 .traffic.pre-restore）。
func CheckOrphanPreRestoreBackups(dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	candidates := []string{".pb_data.pre-restore", ".traffic.pre-restore"}
	var found []string
	for _, name := range candidates {
		p := filepath.Join(dataDir, name)
		nonEmpty, err := isNonEmptyBackupPath(p)
		if err != nil {
			return fmt.Errorf("inspect pre-restore backup %s: %w; refusing to start (manual recovery required in %s)", p, err, dataDir)
		}
		if nonEmpty {
			found = append(found, name)
		}
	}
	if len(found) > 0 {
		return fmt.Errorf("orphan pre-restore backup (%s) detected in %s without %s; refusing to start or overwrite backups (inspect %s and restore manually before restarting)",
			strings.Join(found, ", "), dataDir, RestoreJournalFileName, dataDir)
	}
	return nil
}

// HasPendingRestoreState 返回数据目录中是否存在待处理的恢复意图日志、临时日志文件或非空遗留备份目录。
func HasPendingRestoreState(dataDir string) bool {
	if strings.TrimSpace(dataDir) == "" {
		return false
	}
	if HasRestoreJournal(dataDir) || fileExists(filepath.Join(dataDir, restoreJournalTmpFileName)) {
		return true
	}
	return CheckOrphanPreRestoreBackups(dataDir) != nil
}

func cleanupRestoreJournalTmp(dataDir string) error {
	tmpPath := filepath.Join(dataDir, restoreJournalTmpFileName)
	if !fileExists(tmpPath) {
		return nil
	}
	if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale temp restore journal %s: %w", tmpPath, err)
	}
	if err := fsyncDir(dataDir); err != nil {
		return fmt.Errorf("fsync data dir after removing temp restore journal: %w", err)
	}
	return nil
}

// cleanupLeftoverRestoreStages 在无 journal 且已确认不存在非空 .pre-restore 孤儿备份时，
// 安全清理残留的 .pb_data.restore-stage 与 .traffic.restore-stage 暂存拷贝目录，
// 并顺带仅以 os.Remove 删除写入 journal 前崩溃遗留的空 .traffic.pre-restore 目录，避免长期占用空间或残留空目录。
func cleanupLeftoverRestoreStages(dataDir string) error {
	removed := false
	for _, name := range []string{".pb_data.restore-stage", ".traffic.restore-stage"} {
		p := filepath.Join(dataDir, name)
		if !fileExists(p) {
			continue
		}
		if err := os.RemoveAll(p); err != nil {
			return fmt.Errorf("remove stale restore staging dir %s: %w", p, err)
		}
		removed = true
	}
	trafficPreRestore := filepath.Join(dataDir, ".traffic.pre-restore")
	if info, err := os.Lstat(trafficPreRestore); err == nil && info.IsDir() {
		// 仅调用 os.Remove（只删除空目录），绝不递归删除可能含备份文件的目录。
		if err := os.Remove(trafficPreRestore); err == nil {
			removed = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove empty stale pre-restore dir %s: %w", trafficPreRestore, err)
		}
	}
	if removed {
		if err := fsyncDir(dataDir); err != nil {
			return fmt.Errorf("fsync data dir after removing restore staging dirs: %w", err)
		}
	}
	return nil
}

// RecoverRestoreJournal 获取数据目录独占锁并恢复任何因崩溃残留的快照切换现场。
func RecoverRestoreJournal(dataDir string, logger *slog.Logger) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	release, err := datalock.Acquire(dataDir)
	if err != nil {
		return err
	}
	defer release()
	return RecoverRestoreJournalLocked(dataDir, logger)
}

// RecoverRestoreJournalLocked 在调用方已持有数据目录独占锁的前提下，检测并恢复残留的快照恢复意图日志：
//   - 无 journal 时：若存在非空的 .pb_data.pre-restore 或 .traffic.pre-restore，一律拒绝并保留备份；否则清理孤立的 .tmp；
//   - state == "prepared"：一致回滚 pb_data 与 traffic.db 至恢复前状态，清理临时目录并删除 journal；
//   - state == "committed"：校验两份目标库完整就位后清理备份目录并删除 journal；
//   - 日志损坏、版本/状态/扩展名非法或主库与备份同时缺失时拒绝启动并返回可操作错误。
func RecoverRestoreJournalLocked(dataDir string, logger *slog.Logger) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	journalPath := filepath.Join(dataDir, RestoreJournalFileName)
	raw, err := os.ReadFile(journalPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if orphanErr := CheckOrphanPreRestoreBackups(dataDir); orphanErr != nil {
				return orphanErr
			}
			if err := cleanupRestoreJournalTmp(dataDir); err != nil {
				return err
			}
			return cleanupLeftoverRestoreStages(dataDir)
		}
		return fmt.Errorf("read restore journal %s: %w (inspect %s before starting)", journalPath, err, dataDir)
	}

	var j restoreJournal
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return fmt.Errorf("corrupt restore journal %s: %w; refusing to start with potentially inconsistent databases (inspect .pb_data.pre-restore, .traffic.pre-restore and snapshots/ under %s)", journalPath, err, dataDir)
	}
	if j.Version != restoreJournalVersion {
		return fmt.Errorf("unsupported restore journal version %d in %s; refusing to start (manual recovery required in %s)", j.Version, journalPath, dataDir)
	}
	for _, ext := range j.LiveTrafficFiles {
		if !isAllowedTrafficExt(ext) {
			return fmt.Errorf("invalid live_traffic_files entry %q in restore journal %s; refusing to start (manual recovery required in %s)", ext, journalPath, dataDir)
		}
	}
	for _, ext := range j.StagedTrafficFiles {
		if !isAllowedTrafficExt(ext) {
			return fmt.Errorf("invalid staged_traffic_files entry %q in restore journal %s; refusing to start (manual recovery required in %s)", ext, journalPath, dataDir)
		}
	}

	trafficStageDir := filepath.Join(dataDir, ".traffic.restore-stage")
	trafficBackupDir := filepath.Join(dataDir, ".traffic.pre-restore")
	pbStage := filepath.Join(dataDir, ".pb_data.restore-stage")
	pbBackup := filepath.Join(dataDir, ".pb_data.pre-restore")
	trafficDest := filepath.Join(dataDir, "traffic.db")
	pbDest := filepath.Join(dataDir, "pb_data")

	switch j.State {
	case restoreStatePrepared:
		// 1. 先一致恢复 pb_data 至恢复前状态。
		if j.HadLivePB {
			if fileExists(pbBackup) {
				if fileExists(pbDest) {
					if err := os.RemoveAll(pbDest); err != nil {
						return fmt.Errorf("remove partially promoted pb_data during rollback: %w", err)
					}
					if err := fsyncDir(dataDir); err != nil {
						return fmt.Errorf("fsync data dir after removing promoted pb_data: %w", err)
					}
				}
				if err := os.Rename(pbBackup, pbDest); err != nil {
					return fmt.Errorf("restore pre-restore pb_data backup: %w", err)
				}
				if err := fsyncDir(dataDir); err != nil {
					return fmt.Errorf("fsync data dir after restoring pb_data: %w", err)
				}
			} else if !fileExists(pbDest) {
				return fmt.Errorf("incomplete restore state in %s: both pb_data and .pb_data.pre-restore are missing; refusing to start with an empty database (restore manually from snapshots/%s)", dataDir, j.SnapshotID)
			}
		} else if fileExists(pbDest) {
			if err := os.RemoveAll(pbDest); err != nil {
				return fmt.Errorf("remove newly promoted pb_data during rollback: %w", err)
			}
			if err := fsyncDir(dataDir); err != nil {
				return fmt.Errorf("fsync data dir after removing promoted pb_data: %w", err)
			}
		}

		if err := injectRecoverCrash("after_recover_pb"); err != nil {
			return err
		}

		// 2. 再一致恢复 traffic.db 及其附属文件至恢复前状态。
		liveTrafficSet := make(map[string]bool, len(j.LiveTrafficFiles))
		for _, ext := range j.LiveTrafficFiles {
			liveTrafficSet[ext] = true
			bk := filepath.Join(trafficBackupDir, "traffic.db"+ext)
			live := trafficDest + ext
			if fileExists(bk) {
				if fileExists(live) {
					if err := os.Remove(live); err != nil {
						return fmt.Errorf("remove promoted traffic.db%s during rollback: %w", ext, err)
					}
				}
				if err := os.Rename(bk, live); err != nil {
					return fmt.Errorf("restore pre-restore traffic.db%s: %w", ext, err)
				}
				if err := fsyncDir(dataDir); err != nil {
					return fmt.Errorf("fsync data dir after restoring traffic.db%s: %w", ext, err)
				}
				if fileExists(trafficBackupDir) {
					_ = fsyncDir(trafficBackupDir)
				}
			} else if !fileExists(live) && ext == "" && j.HadLiveTraffic {
				return fmt.Errorf("incomplete restore state in %s: both traffic.db and .traffic.pre-restore/traffic.db are missing; refusing to start with mixed databases (restore manually from snapshots/%s)", dataDir, j.SnapshotID)
			}
		}
		// 清理恢复前原本不存在、但已被提升到主目录的快照流量文件（如原本无 traffic.db 或多余的 -wal/-shm）。
		for _, ext := range j.StagedTrafficFiles {
			if !liveTrafficSet[ext] {
				live := trafficDest + ext
				if fileExists(live) {
					if err := os.Remove(live); err != nil {
						return fmt.Errorf("remove extra staged traffic.db%s during rollback: %w", ext, err)
					}
				}
			}
		}
		if err := fsyncDir(dataDir); err != nil {
			return fmt.Errorf("fsync data dir after traffic.db rollback: %w", err)
		}

		for _, p := range []string{trafficStageDir, trafficBackupDir, pbStage, pbBackup} {
			if err := os.RemoveAll(p); err != nil {
				return fmt.Errorf("cleanup restore temp %s: %w", p, err)
			}
		}
		if err := fsyncDir(dataDir); err != nil {
			return fmt.Errorf("fsync data dir after temp cleanup: %w", err)
		}
		if err := os.Remove(journalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove restore journal after rollback: %w", err)
		}
		if err := os.Remove(filepath.Join(dataDir, restoreJournalTmpFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove temp restore journal after rollback: %w", err)
		}
		if err := fsyncDir(dataDir); err != nil {
			return fmt.Errorf("fsync data dir after removing journal: %w", err)
		}
		if logger != nil {
			logger.Warn("recovered interrupted snapshot restore by rolling back to pre-restore databases",
				"data_dir", dataDir,
				"snapshot_id", j.SnapshotID,
			)
		}
		return nil

	case restoreStateCommitted:
		if j.HasSnapshotPB && !fileExists(pbDest) {
			return fmt.Errorf("committed restore journal in %s expects pb_data, but pb_data is missing; refusing to start with an empty database (restore manually from snapshots/%s)", dataDir, j.SnapshotID)
		}
		if j.HasSnapshotTraffic && !fileExists(trafficDest) {
			return fmt.Errorf("committed restore journal in %s expects traffic.db, but traffic.db is missing; refusing to start with inconsistent databases (restore manually from snapshots/%s)", dataDir, j.SnapshotID)
		}
		for _, p := range []string{trafficStageDir, trafficBackupDir, pbStage, pbBackup} {
			if err := os.RemoveAll(p); err != nil {
				return fmt.Errorf("cleanup committed restore backup %s: %w", p, err)
			}
		}
		if err := fsyncDir(dataDir); err != nil {
			return fmt.Errorf("fsync data dir after committed cleanup: %w", err)
		}
		if err := os.Remove(journalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove committed restore journal: %w", err)
		}
		if err := os.Remove(filepath.Join(dataDir, restoreJournalTmpFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove temp restore journal after committed cleanup: %w", err)
		}
		if err := fsyncDir(dataDir); err != nil {
			return fmt.Errorf("fsync data dir after removing committed journal: %w", err)
		}
		if logger != nil {
			logger.Warn("recovered interrupted snapshot restore by completing post-commit cleanup",
				"data_dir", dataDir,
				"snapshot_id", j.SnapshotID,
			)
		}
		return nil

	default:
		return fmt.Errorf("unknown restore journal state %q in %s; refusing to start (manual recovery required in %s)", j.State, journalPath, dataDir)
	}
}

var safeSnapshotIDPattern = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,128}$`)

// SnapshotMeta 记录一份升级前数据快照的元数据，便于跨数据结构降级校验与恢复。
type SnapshotMeta struct {
	ID              string `json:"id"`
	CreatedAt       string `json:"created_at"`
	FromVersion     string `json:"from_version"`
	TrafficDBSchema int    `json:"traffic_db_schema"`
	PBMigration     string `json:"pb_migration"`
	HasTrafficDB    bool   `json:"has_traffic_db"`
	HasPBData       bool   `json:"has_pb_data"`
}

// ReadDataDirSchema 以只读方式检测数据目录中当前的 traffic.db schema 版本与最新 ohmynet PocketBase 迁移编号。
func ReadDataDirSchema(dataDir string) (trafficSchema int, pbMigration string, err error) {
	trafficPath := filepath.Join(dataDir, "traffic.db")
	if fileExists(trafficPath) {
		v, qErr := querySQLiteUserVersion(trafficPath)
		if qErr != nil {
			return 0, "", fmt.Errorf("inspect traffic.db schema: %w", qErr)
		}
		trafficSchema = v
	}

	pbDBPath := filepath.Join(dataDir, "pb_data", "data.db")
	if fileExists(pbDBPath) {
		mig, qErr := queryLatestAppPBMigration(pbDBPath)
		if qErr != nil {
			return 0, "", fmt.Errorf("inspect pb_data/data.db migrations: %w", qErr)
		}
		pbMigration = mig
	}
	return trafficSchema, pbMigration, nil
}

func querySQLiteUserVersion(dbPath string) (int, error) {
	dsn := "file:" + filepath.ToSlash(dbPath) + "?mode=ro&_pragma=busy_timeout(2000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return 0, err
	}
	defer func() { _ = db.Close() }()

	var ver int
	if err := db.QueryRow("PRAGMA user_version").Scan(&ver); err != nil {
		return 0, err
	}
	return ver, nil
}

func queryLatestAppPBMigration(dbPath string) (string, error) {
	dsn := "file:" + filepath.ToSlash(dbPath) + "?mode=ro&_pragma=busy_timeout(2000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return "", err
	}
	defer func() { _ = db.Close() }()

	// 构建 PocketBase 内置系统迁移集合，避免把 PocketBase 系统迁移时间戳误判为 ohmynet 应用迁移编号。
	sysMigrations := make(map[string]struct{}, len(core.SystemMigrations.Items()))
	for _, m := range core.SystemMigrations.Items() {
		sysMigrations[m.File] = struct{}{}
	}

	rows, err := db.Query("SELECT file FROM _migrations")
	if err != nil {
		// 尚未初始化 _migrations 表时视为空
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return "", nil
		}
		return "", err
	}
	defer func() { _ = rows.Close() }()

	latest := ""
	for rows.Next() {
		var file string
		if sErr := rows.Scan(&file); sErr != nil {
			return "", sErr
		}
		if _, isSys := sysMigrations[file]; isSys {
			continue
		}
		prefix := extractLeadingDigits(file)
		if prefix == "" {
			continue
		}
		if latest == "" || compareMigrationID(prefix, latest) > 0 {
			latest = prefix
		}
	}
	return latest, rows.Err()
}

func extractLeadingDigits(filename string) string {
	i := 0
	for i < len(filename) && filename[i] >= '0' && filename[i] <= '9' {
		i++
	}
	return filename[:i]
}

// checkpointSQLiteIfWAL 在存在非空 WAL 文件时执行 PRAGMA wal_checkpoint(TRUNCATE)，
// 确保快照复制出的主库文件完全自包含。若服务已干净关闭（无 -wal 文件），则不触碰主库字节。
func checkpointSQLiteIfWAL(ctx context.Context, dbPath string) error {
	if !fileExists(dbPath) {
		return nil
	}
	walPath := dbPath + "-wal"
	info, err := os.Stat(walPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Size() == 0 {
		return nil
	}
	dsn := "file:" + filepath.ToSlash(dbPath) + "?_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open %s for checkpoint: %w", dbPath, err)
	}
	defer func() { _ = db.Close() }()

	var busy, logPages, checkpointed int
	if err := db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &checkpointed); err != nil {
		return fmt.Errorf("wal_checkpoint %s: %w", dbPath, err)
	}
	if busy != 0 {
		return fmt.Errorf("wal_checkpoint %s reported busy=%d (is ohmynet still running?)", dbPath, busy)
	}
	return nil
}

func statfsAvailableBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, fmt.Errorf("statfs %s: %w", dir, err)
	}
	if st.Bsize <= 0 {
		return 0, fmt.Errorf("invalid statfs block size %d", st.Bsize)
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// CreateSnapshot 获取数据目录独占锁，并在服务已停止状态下对 traffic.db（先执行 WAL checkpoint）和 pb_data/ 创建数据快照，
// 检查磁盘余量并自动清理超出 MaxRetainedSnapshots（2 份）的最旧快照。
// protectedIDs 可传入额外需要免于清理的快照 ID（例如降级场景中用户指定的 --restore-snapshot）。
func CreateSnapshot(ctx context.Context, dataDir, fromVersion string, now time.Time, freeSpaceFn func(string) (uint64, error), protectedIDs ...string) (*SnapshotMeta, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("data directory is empty")
	}
	release, err := datalock.Acquire(dataDir)
	if err != nil {
		return nil, err
	}
	defer release()
	return createSnapshotLocked(ctx, dataDir, fromVersion, now, freeSpaceFn, protectedIDs...)
}

func createSnapshotLocked(ctx context.Context, dataDir, fromVersion string, now time.Time, freeSpaceFn func(string) (uint64, error), protectedIDs ...string) (*SnapshotMeta, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("data directory is empty")
	}
	if err := RecoverRestoreJournalLocked(dataDir, nil); err != nil {
		return nil, fmt.Errorf("recover pending restore journal before snapshot: %w", err)
	}
	if freeSpaceFn == nil {
		freeSpaceFn = statfsAvailableBytes
	}
	if now.IsZero() {
		now = time.Now()
	}

	// 1. 先检查磁盘空间，避免在空间不足时制造半成品。
	dataSize, err := estimateSnapshotSourceBytes(dataDir)
	if err != nil {
		return nil, fmt.Errorf("measure data directory size: %w", err)
	}
	required := dataSize*2 + SnapshotSafetyMarginBytes
	avail, err := freeSpaceFn(dataDir)
	if err != nil {
		return nil, fmt.Errorf("check free disk space in %s: %w", dataDir, err)
	}
	if avail < required {
		return nil, fmt.Errorf("insufficient disk space for snapshot in %s: available %d bytes < required %d bytes (data=%d bytes)", dataDir, avail, required, dataSize)
	}

	// 2. 对存在 WAL 的数据库执行 checkpoint（先 traffic.db，再 pb_data 主库/辅助库）。
	trafficPath := filepath.Join(dataDir, "traffic.db")
	if err := checkpointSQLiteIfWAL(ctx, trafficPath); err != nil {
		return nil, err
	}
	pbDir := filepath.Join(dataDir, "pb_data")
	for _, name := range []string{"data.db", "auxiliary.db"} {
		if err := checkpointSQLiteIfWAL(ctx, filepath.Join(pbDir, name)); err != nil {
			return nil, err
		}
	}

	trafficSchema, pbMig, err := ReadDataDirSchema(dataDir)
	if err != nil {
		return nil, err
	}

	// 3. 构建唯一且安全排序的快照目录名：<from-version>-<YYYYMMDDTHHMMSSZ>
	snapshotsRoot := filepath.Join(dataDir, SnapshotsDirName)
	if err := os.MkdirAll(snapshotsRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create snapshots dir: %w", err)
	}
	matchDirOwner(snapshotsRoot, dataDir)

	safeVer := sanitizeVersionForDir(fromVersion)
	baseID := fmt.Sprintf("%s-%s", safeVer, now.UTC().Format("20060102T150405Z"))
	snapID := baseID
	for suffix := 1; fileExists(filepath.Join(snapshotsRoot, snapID)); suffix++ {
		snapID = fmt.Sprintf("%s-%d", baseID, suffix)
	}

	tmpDir := filepath.Join(snapshotsRoot, ".tmp-"+snapID)
	_ = os.RemoveAll(tmpDir)
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return nil, fmt.Errorf("create temp snapshot dir: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	meta := SnapshotMeta{
		ID:              snapID,
		CreatedAt:       now.UTC().Format(time.RFC3339),
		FromVersion:     fromVersion,
		TrafficDBSchema: trafficSchema,
		PBMigration:     pbMig,
	}

	// 复制 traffic.db（及若仍残留的 -wal/-shm）
	if fileExists(trafficPath) {
		if err := copyFileExact(trafficPath, filepath.Join(tmpDir, "traffic.db"), 0o600); err != nil {
			return nil, fmt.Errorf("snapshot traffic.db: %w", err)
		}
		meta.HasTrafficDB = true
		for _, ext := range []string{"-wal", "-shm"} {
			if fileExists(trafficPath + ext) {
				if err := copyFileExact(trafficPath+ext, filepath.Join(tmpDir, "traffic.db"+ext), 0o600); err != nil {
					return nil, fmt.Errorf("snapshot traffic.db%s: %w", ext, err)
				}
			}
		}
	}

	// 递归复制 pb_data/
	if info, sErr := os.Stat(pbDir); sErr == nil && info.IsDir() {
		if err := copyDirRecursive(pbDir, filepath.Join(tmpDir, "pb_data")); err != nil {
			return nil, fmt.Errorf("snapshot pb_data: %w", err)
		}
		meta.HasPBData = true
	}

	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal snapshot metadata: %w", err)
	}
	metaBytes = append(metaBytes, '\n')
	if err := writeFileSynced(filepath.Join(tmpDir, snapshotMetaFileName), metaBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write snapshot metadata: %w", err)
	}

	chownTreeMatchDir(tmpDir, dataDir)
	if err := fsyncDirTree(tmpDir); err != nil {
		return nil, fmt.Errorf("fsync snapshot staging dir: %w", err)
	}

	finalDir := filepath.Join(snapshotsRoot, snapID)
	if err := os.Rename(tmpDir, finalDir); err != nil {
		return nil, fmt.Errorf("commit snapshot %s: %w", snapID, err)
	}
	_ = fsyncDir(snapshotsRoot)
	cleanupTmp = false

	// 清理超出保留上限（最多 2 份）的最旧快照（绝不删除刚创建的这份及调用方显式保护的快照）。
	allProtected := append([]string{snapID}, protectedIDs...)
	_ = pruneOldSnapshots(snapshotsRoot, MaxRetainedSnapshots, allProtected...)
	return &meta, nil
}

// ReadSnapshotMeta 读取指定快照 ID 的元数据并校验 ID 合法性。
func ReadSnapshotMeta(dataDir, snapshotID string) (*SnapshotMeta, error) {
	if err := validateSnapshotID(snapshotID); err != nil {
		return nil, err
	}
	metaPath := filepath.Join(dataDir, SnapshotsDirName, snapshotID, snapshotMetaFileName)
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, fmt.Errorf("read snapshot %q metadata: %w", snapshotID, err)
	}
	var meta SnapshotMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, fmt.Errorf("parse snapshot %q metadata: %w", snapshotID, err)
	}
	if meta.ID == "" {
		meta.ID = snapshotID
	}
	return &meta, nil
}

// RestoreSnapshot 获取数据目录独占锁，并以带意图日志与目录 fsync 的两阶段崩溃原子切换
// 将指定快照中的 traffic.db 与 pb_data/ 完整恢复到数据目录，
// 绝不修改 master.key、setup.token、update-status.json 或 snapshots/。
func RestoreSnapshot(dataDir, snapshotID string) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("data directory is empty")
	}
	release, err := datalock.Acquire(dataDir)
	if err != nil {
		return err
	}
	defer release()
	_, err = restoreSnapshotLocked(dataDir, snapshotID)
	return err
}

func restoreSnapshotLocked(dataDir, snapshotID string) (RestoreOutcome, error) {
	// 入口先恢复任何因上一次崩溃遗留的恢复日志，绝不覆盖或删除未恢复的 .pre-restore 备份。
	if err := RecoverRestoreJournalLocked(dataDir, nil); err != nil {
		if HasRestoreJournal(dataDir) {
			return RestoreDataStateUnknown, fmt.Errorf("recover pending restore journal before restore: %w", err)
		}
		return RestoreDataUnchanged, fmt.Errorf("recover pending restore journal before restore: %w", err)
	}

	meta, err := ReadSnapshotMeta(dataDir, snapshotID)
	if err != nil {
		return RestoreDataUnchanged, err
	}
	snapDir := filepath.Join(dataDir, SnapshotsDirName, snapshotID)
	if meta.HasTrafficDB && !fileExists(filepath.Join(snapDir, "traffic.db")) {
		return RestoreDataUnchanged, fmt.Errorf("snapshot %q missing traffic.db", snapshotID)
	}
	if meta.HasPBData && !fileExists(filepath.Join(snapDir, "pb_data")) {
		return RestoreDataUnchanged, fmt.Errorf("snapshot %q missing pb_data", snapshotID)
	}

	// Phase 1: 完整暂存两份数据库并 fsync，此时尚未触碰任何主库或写入意图日志。
	trafficStageDir := filepath.Join(dataDir, ".traffic.restore-stage")
	trafficBackupDir := filepath.Join(dataDir, ".traffic.pre-restore")
	pbStage := filepath.Join(dataDir, ".pb_data.restore-stage")
	pbBackup := filepath.Join(dataDir, ".pb_data.pre-restore")
	for _, p := range []string{trafficStageDir, trafficBackupDir, pbStage, pbBackup} {
		if err := os.RemoveAll(p); err != nil {
			return RestoreDataUnchanged, fmt.Errorf("clean stale restore temp %s: %w", p, err)
		}
	}

	cleanupStage := true
	abortedByCrash := false
	defer func() {
		if cleanupStage && !abortedByCrash {
			_ = os.RemoveAll(trafficStageDir)
			_ = os.RemoveAll(trafficBackupDir)
			_ = os.RemoveAll(pbStage)
			_ = os.RemoveAll(pbBackup)
		}
	}()

	trafficFiles := []string{"", "-wal", "-shm"}
	stagedTrafficFiles := make([]string, 0, len(trafficFiles))
	if meta.HasTrafficDB {
		if err := os.MkdirAll(trafficStageDir, 0o700); err != nil {
			return RestoreDataUnchanged, fmt.Errorf("create traffic.db restore stage dir: %w", err)
		}
		src := filepath.Join(snapDir, "traffic.db")
		dst := filepath.Join(trafficStageDir, "traffic.db")
		if err := copyFileExact(src, dst, 0o600); err != nil {
			return RestoreDataUnchanged, fmt.Errorf("stage traffic.db restore: %w", err)
		}
		matchDirOwner(dst, dataDir)
		stagedTrafficFiles = append(stagedTrafficFiles, "")
		for _, ext := range []string{"-wal", "-shm"} {
			if fileExists(src + ext) {
				if err := copyFileExact(src+ext, dst+ext, 0o600); err != nil {
					return RestoreDataUnchanged, fmt.Errorf("stage traffic.db%s restore: %w", ext, err)
				}
				matchDirOwner(dst+ext, dataDir)
				stagedTrafficFiles = append(stagedTrafficFiles, ext)
			}
		}
		if err := fsyncDir(trafficStageDir); err != nil {
			return RestoreDataUnchanged, fmt.Errorf("fsync traffic.db restore stage dir: %w", err)
		}
	}

	if meta.HasPBData {
		if err := copyDirRecursive(filepath.Join(snapDir, "pb_data"), pbStage); err != nil {
			return RestoreDataUnchanged, fmt.Errorf("stage pb_data restore: %w", err)
		}
		chownTreeMatchDir(pbStage, dataDir)
		if err := fsyncDirTree(pbStage); err != nil {
			return RestoreDataUnchanged, fmt.Errorf("fsync pb_data restore stage dir: %w", err)
		}
	}

	if err := os.MkdirAll(trafficBackupDir, 0o700); err != nil {
		return RestoreDataUnchanged, fmt.Errorf("create traffic.db pre-restore backup dir: %w", err)
	}
	if err := fsyncDir(dataDir); err != nil {
		return RestoreDataUnchanged, fmt.Errorf("fsync data dir after staging: %w", err)
	}

	trafficDest := filepath.Join(dataDir, "traffic.db")
	pbDest := filepath.Join(dataDir, "pb_data")
	liveTrafficFiles := make([]string, 0, len(trafficFiles))
	for _, ext := range trafficFiles {
		if fileExists(trafficDest + ext) {
			liveTrafficFiles = append(liveTrafficFiles, ext)
		}
	}
	hadLiveTraffic := fileExists(trafficDest)
	hadLivePB := fileExists(pbDest)

	if err := injectRestoreCrash("before_journal_write"); err != nil {
		abortedByCrash = true
		return RestoreDataUnchanged, err
	}

	rollbackOnFailure := func(opErr error) (RestoreOutcome, error) {
		if rbErr := RecoverRestoreJournalLocked(dataDir, nil); rbErr != nil {
			return RestoreDataStateUnknown, fmt.Errorf("%w (rollback recovery also failed: %v)", opErr, rbErr)
		}
		return RestoreDataUnchanged, opErr
	}

	// Phase 2: 写入并 fsync prepared 意图日志后再开始切换主库。
	journal := restoreJournal{
		Version:            restoreJournalVersion,
		State:              restoreStatePrepared,
		SnapshotID:         snapshotID,
		HasSnapshotTraffic: meta.HasTrafficDB,
		HasSnapshotPB:      meta.HasPBData,
		HadLiveTraffic:     hadLiveTraffic,
		LiveTrafficFiles:   liveTrafficFiles,
		StagedTrafficFiles: stagedTrafficFiles,
		HadLivePB:          hadLivePB,
		CreatedAt:          time.Now().UTC().Format(time.RFC3339),
	}
	preparedRenamed, err := writeRestoreJournal(dataDir, journal)
	if err != nil {
		if preparedRenamed {
			cleanupStage = false
			return rollbackOnFailure(err)
		}
		return RestoreDataUnchanged, err
	}
	// journal 落盘后由 RecoverRestoreJournalLocked 统一负责失败回滚与临时目录清理。
	cleanupStage = false

	if err := injectRestoreCrash("after_journal_prepared"); err != nil {
		abortedByCrash = true
		return RestoreDataStateUnknown, err
	}

	// 2A. 移走旧 traffic.db* 至备份目录（每次 rename 后 fsync 目录）。
	for _, ext := range liveTrafficFiles {
		live := trafficDest + ext
		if err := os.Rename(live, filepath.Join(trafficBackupDir, "traffic.db"+ext)); err != nil {
			return rollbackOnFailure(fmt.Errorf("move current traffic.db%s aside: %w", ext, err))
		}
		if err := fsyncDir(trafficBackupDir); err != nil {
			return rollbackOnFailure(fmt.Errorf("fsync traffic backup dir: %w", err))
		}
		if err := fsyncDir(dataDir); err != nil {
			return rollbackOnFailure(fmt.Errorf("fsync data dir after moving traffic.db%s: %w", ext, err))
		}
		if err := injectRestoreCrash("after_move_live_traffic_file:" + ext); err != nil {
			abortedByCrash = true
			return RestoreDataStateUnknown, err
		}
	}
	if err := injectRestoreCrash("after_move_live_traffic"); err != nil {
		abortedByCrash = true
		return RestoreDataStateUnknown, err
	}

	// 2B. 移走旧 pb_data 至备份目录。
	if hadLivePB {
		if err := os.Rename(pbDest, pbBackup); err != nil {
			return rollbackOnFailure(fmt.Errorf("move current pb_data aside: %w", err))
		}
		if err := fsyncDir(dataDir); err != nil {
			return rollbackOnFailure(fmt.Errorf("fsync data dir after moving pb_data: %w", err))
		}
	}
	if err := injectRestoreCrash("after_move_live_pb"); err != nil {
		abortedByCrash = true
		return RestoreDataStateUnknown, err
	}

	// 2C. 提升新 traffic.db* 至主目录。
	for _, ext := range stagedTrafficFiles {
		staged := filepath.Join(trafficStageDir, "traffic.db"+ext)
		if err := os.Rename(staged, trafficDest+ext); err != nil {
			return rollbackOnFailure(fmt.Errorf("promote restored traffic.db%s: %w", ext, err))
		}
		if err := fsyncDir(dataDir); err != nil {
			return rollbackOnFailure(fmt.Errorf("fsync data dir after promoting traffic.db%s: %w", ext, err))
		}
		_ = fsyncDir(trafficStageDir)
		if err := injectRestoreCrash("after_promote_traffic_file:" + ext); err != nil {
			abortedByCrash = true
			return RestoreDataStateUnknown, err
		}
	}
	if err := injectRestoreCrash("after_promote_traffic"); err != nil {
		abortedByCrash = true
		return RestoreDataStateUnknown, err
	}

	// 2D. 提升新 pb_data 至主目录。
	if meta.HasPBData {
		if err := os.Rename(pbStage, pbDest); err != nil {
			return rollbackOnFailure(fmt.Errorf("promote restored pb_data: %w", err))
		}
		if err := fsyncDir(dataDir); err != nil {
			return rollbackOnFailure(fmt.Errorf("fsync data dir after promoting pb_data: %w", err))
		}
	}
	if err := injectRestoreCrash("after_promote_pb"); err != nil {
		abortedByCrash = true
		return RestoreDataStateUnknown, err
	}

	// Phase 3: 两份目标库已全部就位且目录已 fsync，提交 committed 意图日志后再清理旧备份。
	// 一旦 committed 意图日志 rename 落盘，此次切换在语义上已提交：即使随后的目录 fsync 或备份清理失败，
	// 也严禁反向回滚，应明确返回 RestoreDataCommitted，交由恢复流程完成后续清理。
	journal.State = restoreStateCommitted
	committedRenamed, err := writeRestoreJournal(dataDir, journal)
	if err != nil {
		if !committedRenamed {
			return rollbackOnFailure(err)
		}
		return RestoreDataCommitted, fmt.Errorf("committed restore journal fsync failed (target databases are already in place): %w", err)
	}
	if err := injectRestoreCrash("after_journal_committed"); err != nil {
		abortedByCrash = true
		return RestoreDataCommitted, err
	}

	if err := os.RemoveAll(trafficStageDir); err != nil {
		return RestoreDataCommitted, fmt.Errorf("remove traffic restore stage: %w", err)
	}
	if err := os.RemoveAll(trafficBackupDir); err != nil {
		return RestoreDataCommitted, fmt.Errorf("remove traffic pre-restore backup: %w", err)
	}
	if err := fsyncDir(dataDir); err != nil {
		return RestoreDataCommitted, fmt.Errorf("fsync data dir after traffic backup cleanup: %w", err)
	}
	if err := injectRestoreCrash("after_delete_traffic_backup"); err != nil {
		abortedByCrash = true
		return RestoreDataCommitted, err
	}

	if err := os.RemoveAll(pbStage); err != nil {
		return RestoreDataCommitted, fmt.Errorf("remove pb_data restore stage: %w", err)
	}
	if err := os.RemoveAll(pbBackup); err != nil {
		return RestoreDataCommitted, fmt.Errorf("remove pb_data pre-restore backup: %w", err)
	}
	if err := fsyncDir(dataDir); err != nil {
		return RestoreDataCommitted, fmt.Errorf("fsync data dir after pb_data backup cleanup: %w", err)
	}
	if err := injectRestoreCrash("before_journal_delete"); err != nil {
		abortedByCrash = true
		return RestoreDataCommitted, err
	}

	if err := os.Remove(filepath.Join(dataDir, RestoreJournalFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return RestoreDataCommitted, fmt.Errorf("remove restore journal: %w", err)
	}
	if err := fsyncDir(dataDir); err != nil {
		return RestoreDataCommitted, fmt.Errorf("fsync data dir after journal delete: %w", err)
	}
	return RestoreDataCommitted, nil
}

func validateSnapshotID(id string) error {
	if id == "." || !safeSnapshotIDPattern.MatchString(id) || strings.Contains(id, "..") {
		return fmt.Errorf("invalid snapshot id %q", id)
	}
	return nil
}

func sanitizeVersionForDir(ver string) string {
	ver = strings.TrimSpace(ver)
	if ver == "" {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range ver {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || r == '+' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func estimateSnapshotSourceBytes(dataDir string) (uint64, error) {
	var total uint64
	for _, name := range []string{"traffic.db", "traffic.db-wal", "traffic.db-shm"} {
		if info, err := os.Stat(filepath.Join(dataDir, name)); err == nil && info.Mode().IsRegular() {
			total += uint64(info.Size())
		}
	}
	pbDir := filepath.Join(dataDir, "pb_data")
	if info, err := os.Stat(pbDir); err == nil && info.IsDir() {
		err = filepath.WalkDir(pbDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			if fi.Mode().IsRegular() {
				total += uint64(fi.Size())
			}
			return nil
		})
		if err != nil {
			return 0, err
		}
	}
	return total, nil
}

func copyFileExact(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

func copyDirRecursive(srcDir, dstDir string) error {
	return filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		target := dstDir
		if rel != "." {
			target = filepath.Join(dstDir, rel)
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if d.Type()&os.ModeSymlink != 0 {
			// 数据目录内不应存在符号链接，跳过以防越界复制
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		mode := info.Mode().Perm()
		if mode == 0 {
			mode = 0o600
		}
		return copyFileExact(path, target, mode)
	})
}

func chownTreeMatchDir(root, refDir string) {
	if os.Geteuid() != 0 {
		return
	}
	uid, gid, ok := dirOwnerUIDGID(refDir)
	if !ok {
		return
	}
	_ = filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		_ = os.Chown(path, uid, gid)
		return nil
	})
}

func pruneOldSnapshots(snapshotsRoot string, keep int, protectIDs ...string) error {
	if keep <= 0 {
		keep = MaxRetainedSnapshots
	}
	entries, err := os.ReadDir(snapshotsRoot)
	if err != nil {
		return err
	}
	protected := make(map[string]bool, len(protectIDs))
	for _, pid := range protectIDs {
		if trimmed := strings.TrimSpace(pid); trimmed != "" {
			protected[trimmed] = true
		}
	}
	type snapItem struct {
		id      string
		created string
		modTime time.Time
	}
	var items []snapItem
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		created := ""
		if raw, rErr := os.ReadFile(filepath.Join(snapshotsRoot, e.Name(), snapshotMetaFileName)); rErr == nil {
			var m SnapshotMeta
			if json.Unmarshal(raw, &m) == nil {
				created = m.CreatedAt
			}
		}
		items = append(items, snapItem{
			id:      e.Name(),
			created: created,
			modTime: info.ModTime(),
		})
	}
	if len(items) <= keep {
		return nil
	}
	// 最新的排前面（按 CreatedAt 降序，再按 modTime 和 ID 降序）
	sort.Slice(items, func(i, j int) bool {
		if items[i].created != items[j].created {
			return items[i].created > items[j].created
		}
		if !items[i].modTime.Equal(items[j].modTime) {
			return items[i].modTime.After(items[j].modTime)
		}
		return items[i].id > items[j].id
	})
	protectedCount := 0
	for _, it := range items {
		if protected[it.id] {
			protectedCount++
		}
	}
	remainingQuota := keep - protectedCount
	if remainingQuota < 0 {
		remainingQuota = 0
	}
	for _, it := range items {
		if protected[it.id] {
			continue
		}
		if remainingQuota > 0 {
			remainingQuota--
			continue
		}
		_ = os.RemoveAll(filepath.Join(snapshotsRoot, it.id))
	}
	return nil
}
