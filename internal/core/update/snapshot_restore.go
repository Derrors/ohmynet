package update

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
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

type restorePaths struct {
	dataDir          string
	journalPath      string
	journalTmpPath   string
	trafficStageDir  string
	trafficBackupDir string
	pbStage          string
	pbBackup         string
	trafficDest      string
	pbDest           string
}

func newRestorePaths(dataDir string) restorePaths {
	return restorePaths{
		dataDir:          dataDir,
		journalPath:      filepath.Join(dataDir, RestoreJournalFileName),
		journalTmpPath:   filepath.Join(dataDir, restoreJournalTmpFileName),
		trafficStageDir:  filepath.Join(dataDir, ".traffic.restore-stage"),
		trafficBackupDir: filepath.Join(dataDir, ".traffic.pre-restore"),
		pbStage:          filepath.Join(dataDir, ".pb_data.restore-stage"),
		pbBackup:         filepath.Join(dataDir, ".pb_data.pre-restore"),
		trafficDest:      filepath.Join(dataDir, "traffic.db"),
		pbDest:           filepath.Join(dataDir, "pb_data"),
	}
}

func (p restorePaths) tempDirs() []string {
	return []string{p.trafficStageDir, p.trafficBackupDir, p.pbStage, p.pbBackup}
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

// RecoverRestoreJournalLocked 在调用方已持有数据目录独占锁的前提下，检测并恢复残留的快照恢复意图日志：
//   - 无 journal 时：若存在非空的 .pb_data.pre-restore 或 .traffic.pre-restore，一律拒绝并保留备份；否则清理孤立的 .tmp；
//   - state == "prepared"：一致回滚 pb_data 与 traffic.db 至恢复前状态，清理临时目录并删除 journal；
//   - state == "committed"：校验两份目标库完整就位后清理备份目录并删除 journal；
//   - 日志损坏、版本/状态/扩展名非法或主库与备份同时缺失时拒绝启动并返回可操作错误。
func RecoverRestoreJournalLocked(dataDir string, logger *slog.Logger) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	paths := newRestorePaths(dataDir)
	j, exists, err := readAndValidateRestoreJournal(paths)
	if err != nil {
		return err
	}
	if !exists {
		if orphanErr := CheckOrphanPreRestoreBackups(dataDir); orphanErr != nil {
			return orphanErr
		}
		if err := cleanupRestoreJournalTmp(dataDir); err != nil {
			return err
		}
		return cleanupLeftoverRestoreStages(dataDir)
	}

	switch j.State {
	case restoreStatePrepared:
		return recoverPreparedRestore(paths, j, logger)
	case restoreStateCommitted:
		return recoverCommittedRestore(paths, j, logger)
	default:
		return fmt.Errorf("unknown restore journal state %q in %s; refusing to start (manual recovery required in %s)", j.State, paths.journalPath, dataDir)
	}
}

func readAndValidateRestoreJournal(paths restorePaths) (*restoreJournal, bool, error) {
	raw, err := os.ReadFile(paths.journalPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read restore journal %s: %w (inspect %s before starting)", paths.journalPath, err, paths.dataDir)
	}

	var j restoreJournal
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return nil, false, fmt.Errorf("corrupt restore journal %s: %w; refusing to start with potentially inconsistent databases (inspect .pb_data.pre-restore, .traffic.pre-restore and snapshots/ under %s)", paths.journalPath, err, paths.dataDir)
	}
	if j.Version != restoreJournalVersion {
		return nil, false, fmt.Errorf("unsupported restore journal version %d in %s; refusing to start (manual recovery required in %s)", j.Version, paths.journalPath, paths.dataDir)
	}
	for _, ext := range j.LiveTrafficFiles {
		if !isAllowedTrafficExt(ext) {
			return nil, false, fmt.Errorf("invalid live_traffic_files entry %q in restore journal %s; refusing to start (manual recovery required in %s)", ext, paths.journalPath, paths.dataDir)
		}
	}
	for _, ext := range j.StagedTrafficFiles {
		if !isAllowedTrafficExt(ext) {
			return nil, false, fmt.Errorf("invalid staged_traffic_files entry %q in restore journal %s; refusing to start (manual recovery required in %s)", ext, paths.journalPath, paths.dataDir)
		}
	}
	return &j, true, nil
}

func recoverPreparedRestore(paths restorePaths, j *restoreJournal, logger *slog.Logger) error {
	// 1. 先一致恢复 pb_data 至恢复前状态。
	if err := rollbackPreparedPBData(paths, j); err != nil {
		return err
	}
	if err := injectRecoverCrash("after_recover_pb"); err != nil {
		return err
	}
	// 2. 再一致恢复 traffic.db 及其附属文件至恢复前状态。
	if err := rollbackPreparedTrafficDB(paths, j); err != nil {
		return err
	}
	for _, p := range paths.tempDirs() {
		if err := os.RemoveAll(p); err != nil {
			return fmt.Errorf("cleanup restore temp %s: %w", p, err)
		}
	}
	if err := fsyncDir(paths.dataDir); err != nil {
		return fmt.Errorf("fsync data dir after temp cleanup: %w", err)
	}
	if err := os.Remove(paths.journalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove restore journal after rollback: %w", err)
	}
	if err := os.Remove(paths.journalTmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove temp restore journal after rollback: %w", err)
	}
	if err := fsyncDir(paths.dataDir); err != nil {
		return fmt.Errorf("fsync data dir after removing journal: %w", err)
	}
	if logger != nil {
		logger.Warn("recovered interrupted snapshot restore by rolling back to pre-restore databases",
			"data_dir", paths.dataDir,
			"snapshot_id", j.SnapshotID,
		)
	}
	return nil
}

func rollbackPreparedPBData(paths restorePaths, j *restoreJournal) error {
	if j.HadLivePB {
		if fileExists(paths.pbBackup) {
			if fileExists(paths.pbDest) {
				if err := os.RemoveAll(paths.pbDest); err != nil {
					return fmt.Errorf("remove partially promoted pb_data during rollback: %w", err)
				}
				if err := fsyncDir(paths.dataDir); err != nil {
					return fmt.Errorf("fsync data dir after removing promoted pb_data: %w", err)
				}
			}
			if err := os.Rename(paths.pbBackup, paths.pbDest); err != nil {
				return fmt.Errorf("restore pre-restore pb_data backup: %w", err)
			}
			if err := fsyncDir(paths.dataDir); err != nil {
				return fmt.Errorf("fsync data dir after restoring pb_data: %w", err)
			}
		} else if !fileExists(paths.pbDest) {
			return fmt.Errorf("incomplete restore state in %s: both pb_data and .pb_data.pre-restore are missing; refusing to start with an empty database (restore manually from snapshots/%s)", paths.dataDir, j.SnapshotID)
		}
		return nil
	}
	if fileExists(paths.pbDest) {
		if err := os.RemoveAll(paths.pbDest); err != nil {
			return fmt.Errorf("remove newly promoted pb_data during rollback: %w", err)
		}
		if err := fsyncDir(paths.dataDir); err != nil {
			return fmt.Errorf("fsync data dir after removing promoted pb_data: %w", err)
		}
	}
	return nil
}

func rollbackPreparedTrafficDB(paths restorePaths, j *restoreJournal) error {
	liveTrafficSet := make(map[string]bool, len(j.LiveTrafficFiles))
	for _, ext := range j.LiveTrafficFiles {
		liveTrafficSet[ext] = true
		bk := filepath.Join(paths.trafficBackupDir, "traffic.db"+ext)
		live := paths.trafficDest + ext
		if fileExists(bk) {
			if fileExists(live) {
				if err := os.Remove(live); err != nil {
					return fmt.Errorf("remove promoted traffic.db%s during rollback: %w", ext, err)
				}
			}
			if err := os.Rename(bk, live); err != nil {
				return fmt.Errorf("restore pre-restore traffic.db%s: %w", ext, err)
			}
			if err := fsyncDir(paths.dataDir); err != nil {
				return fmt.Errorf("fsync data dir after restoring traffic.db%s: %w", ext, err)
			}
			if fileExists(paths.trafficBackupDir) {
				_ = fsyncDir(paths.trafficBackupDir)
			}
		} else if !fileExists(live) && ext == "" && j.HadLiveTraffic {
			return fmt.Errorf("incomplete restore state in %s: both traffic.db and .traffic.pre-restore/traffic.db are missing; refusing to start with mixed databases (restore manually from snapshots/%s)", paths.dataDir, j.SnapshotID)
		}
	}
	// 清理恢复前原本不存在、但已被提升到主目录的快照流量文件（如原本无 traffic.db 或多余的 -wal/-shm）。
	for _, ext := range j.StagedTrafficFiles {
		if !liveTrafficSet[ext] {
			live := paths.trafficDest + ext
			if fileExists(live) {
				if err := os.Remove(live); err != nil {
					return fmt.Errorf("remove extra staged traffic.db%s during rollback: %w", ext, err)
				}
			}
		}
	}
	if err := fsyncDir(paths.dataDir); err != nil {
		return fmt.Errorf("fsync data dir after traffic.db rollback: %w", err)
	}
	return nil
}

func recoverCommittedRestore(paths restorePaths, j *restoreJournal, logger *slog.Logger) error {
	if j.HasSnapshotPB && !fileExists(paths.pbDest) {
		return fmt.Errorf("committed restore journal in %s expects pb_data, but pb_data is missing; refusing to start with an empty database (restore manually from snapshots/%s)", paths.dataDir, j.SnapshotID)
	}
	if j.HasSnapshotTraffic && !fileExists(paths.trafficDest) {
		return fmt.Errorf("committed restore journal in %s expects traffic.db, but traffic.db is missing; refusing to start with inconsistent databases (restore manually from snapshots/%s)", paths.dataDir, j.SnapshotID)
	}
	for _, p := range paths.tempDirs() {
		if err := os.RemoveAll(p); err != nil {
			return fmt.Errorf("cleanup committed restore backup %s: %w", p, err)
		}
	}
	if err := fsyncDir(paths.dataDir); err != nil {
		return fmt.Errorf("fsync data dir after committed cleanup: %w", err)
	}
	if err := os.Remove(paths.journalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove committed restore journal: %w", err)
	}
	if err := os.Remove(paths.journalTmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove temp restore journal after committed cleanup: %w", err)
	}
	if err := fsyncDir(paths.dataDir); err != nil {
		return fmt.Errorf("fsync data dir after removing committed journal: %w", err)
	}
	if logger != nil {
		logger.Warn("recovered interrupted snapshot restore by completing post-commit cleanup",
			"data_dir", paths.dataDir,
			"snapshot_id", j.SnapshotID,
		)
	}
	return nil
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
	paths := newRestorePaths(dataDir)
	for _, p := range paths.tempDirs() {
		if err := os.RemoveAll(p); err != nil {
			return RestoreDataUnchanged, fmt.Errorf("clean stale restore temp %s: %w", p, err)
		}
	}

	cleanupStage := true
	abortedByCrash := false
	defer func() {
		if cleanupStage && !abortedByCrash {
			for _, p := range paths.tempDirs() {
				_ = os.RemoveAll(p)
			}
		}
	}()

	stagedTrafficFiles, err := stageSnapshotForRestore(paths, snapDir, meta)
	if err != nil {
		return RestoreDataUnchanged, err
	}

	trafficFiles := []string{"", "-wal", "-shm"}
	liveTrafficFiles := make([]string, 0, len(trafficFiles))
	for _, ext := range trafficFiles {
		if fileExists(paths.trafficDest + ext) {
			liveTrafficFiles = append(liveTrafficFiles, ext)
		}
	}
	hadLiveTraffic := fileExists(paths.trafficDest)
	hadLivePB := fileExists(paths.pbDest)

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

	if crashed, err := swapLiveAndStagedDatabases(paths, meta, liveTrafficFiles, stagedTrafficFiles, hadLivePB); err != nil {
		if crashed {
			abortedByCrash = true
			return RestoreDataStateUnknown, err
		}
		return rollbackOnFailure(err)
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

	if crashed, err := cleanupCommittedRestore(paths); err != nil {
		if crashed {
			abortedByCrash = true
		}
		return RestoreDataCommitted, err
	}
	return RestoreDataCommitted, nil
}

func stageSnapshotForRestore(paths restorePaths, snapDir string, meta *SnapshotMeta) ([]string, error) {
	stagedTrafficFiles := make([]string, 0, 3)
	if meta.HasTrafficDB {
		if err := os.MkdirAll(paths.trafficStageDir, 0o700); err != nil {
			return nil, fmt.Errorf("create traffic.db restore stage dir: %w", err)
		}
		src := filepath.Join(snapDir, "traffic.db")
		dst := filepath.Join(paths.trafficStageDir, "traffic.db")
		if err := copyFileExact(src, dst, 0o600); err != nil {
			return nil, fmt.Errorf("stage traffic.db restore: %w", err)
		}
		matchDirOwner(dst, paths.dataDir)
		stagedTrafficFiles = append(stagedTrafficFiles, "")
		for _, ext := range []string{"-wal", "-shm"} {
			if fileExists(src + ext) {
				if err := copyFileExact(src+ext, dst+ext, 0o600); err != nil {
					return nil, fmt.Errorf("stage traffic.db%s restore: %w", ext, err)
				}
				matchDirOwner(dst+ext, paths.dataDir)
				stagedTrafficFiles = append(stagedTrafficFiles, ext)
			}
		}
		if err := fsyncDir(paths.trafficStageDir); err != nil {
			return nil, fmt.Errorf("fsync traffic.db restore stage dir: %w", err)
		}
	}

	if meta.HasPBData {
		if err := copyDirRecursive(filepath.Join(snapDir, "pb_data"), paths.pbStage); err != nil {
			return nil, fmt.Errorf("stage pb_data restore: %w", err)
		}
		chownTreeMatchDir(paths.pbStage, paths.dataDir)
		if err := fsyncDirTree(paths.pbStage); err != nil {
			return nil, fmt.Errorf("fsync pb_data restore stage dir: %w", err)
		}
	}

	if err := os.MkdirAll(paths.trafficBackupDir, 0o700); err != nil {
		return nil, fmt.Errorf("create traffic.db pre-restore backup dir: %w", err)
	}
	if err := fsyncDir(paths.dataDir); err != nil {
		return nil, fmt.Errorf("fsync data dir after staging: %w", err)
	}
	return stagedTrafficFiles, nil
}

func swapLiveAndStagedDatabases(
	paths restorePaths,
	meta *SnapshotMeta,
	liveTrafficFiles []string,
	stagedTrafficFiles []string,
	hadLivePB bool,
) (bool, error) {
	// 2A. 移走旧 traffic.db* 至备份目录（每次 rename 后 fsync 目录）。
	for _, ext := range liveTrafficFiles {
		live := paths.trafficDest + ext
		if err := os.Rename(live, filepath.Join(paths.trafficBackupDir, "traffic.db"+ext)); err != nil {
			return false, fmt.Errorf("move current traffic.db%s aside: %w", ext, err)
		}
		if err := fsyncDir(paths.trafficBackupDir); err != nil {
			return false, fmt.Errorf("fsync traffic backup dir: %w", err)
		}
		if err := fsyncDir(paths.dataDir); err != nil {
			return false, fmt.Errorf("fsync data dir after moving traffic.db%s: %w", ext, err)
		}
		if err := injectRestoreCrash("after_move_live_traffic_file:" + ext); err != nil {
			return true, err
		}
	}
	if err := injectRestoreCrash("after_move_live_traffic"); err != nil {
		return true, err
	}

	// 2B. 移走旧 pb_data 至备份目录。
	if hadLivePB {
		if err := os.Rename(paths.pbDest, paths.pbBackup); err != nil {
			return false, fmt.Errorf("move current pb_data aside: %w", err)
		}
		if err := fsyncDir(paths.dataDir); err != nil {
			return false, fmt.Errorf("fsync data dir after moving pb_data: %w", err)
		}
	}
	if err := injectRestoreCrash("after_move_live_pb"); err != nil {
		return true, err
	}

	// 2C. 提升新 traffic.db* 至主目录。
	for _, ext := range stagedTrafficFiles {
		staged := filepath.Join(paths.trafficStageDir, "traffic.db"+ext)
		if err := os.Rename(staged, paths.trafficDest+ext); err != nil {
			return false, fmt.Errorf("promote restored traffic.db%s: %w", ext, err)
		}
		if err := fsyncDir(paths.dataDir); err != nil {
			return false, fmt.Errorf("fsync data dir after promoting traffic.db%s: %w", ext, err)
		}
		_ = fsyncDir(paths.trafficStageDir)
		if err := injectRestoreCrash("after_promote_traffic_file:" + ext); err != nil {
			return true, err
		}
	}
	if err := injectRestoreCrash("after_promote_traffic"); err != nil {
		return true, err
	}

	// 2D. 提升新 pb_data 至主目录。
	if meta.HasPBData {
		if err := os.Rename(paths.pbStage, paths.pbDest); err != nil {
			return false, fmt.Errorf("promote restored pb_data: %w", err)
		}
		if err := fsyncDir(paths.dataDir); err != nil {
			return false, fmt.Errorf("fsync data dir after promoting pb_data: %w", err)
		}
	}
	if err := injectRestoreCrash("after_promote_pb"); err != nil {
		return true, err
	}
	return false, nil
}

func cleanupCommittedRestore(paths restorePaths) (bool, error) {
	if err := os.RemoveAll(paths.trafficStageDir); err != nil {
		return false, fmt.Errorf("remove traffic restore stage: %w", err)
	}
	if err := os.RemoveAll(paths.trafficBackupDir); err != nil {
		return false, fmt.Errorf("remove traffic pre-restore backup: %w", err)
	}
	if err := fsyncDir(paths.dataDir); err != nil {
		return false, fmt.Errorf("fsync data dir after traffic backup cleanup: %w", err)
	}
	if err := injectRestoreCrash("after_delete_traffic_backup"); err != nil {
		return true, err
	}

	if err := os.RemoveAll(paths.pbStage); err != nil {
		return false, fmt.Errorf("remove pb_data restore stage: %w", err)
	}
	if err := os.RemoveAll(paths.pbBackup); err != nil {
		return false, fmt.Errorf("remove pb_data pre-restore backup: %w", err)
	}
	if err := fsyncDir(paths.dataDir); err != nil {
		return false, fmt.Errorf("fsync data dir after pb_data backup cleanup: %w", err)
	}
	if err := injectRestoreCrash("before_journal_delete"); err != nil {
		return true, err
	}

	if err := os.Remove(paths.journalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("remove restore journal: %w", err)
	}
	if err := fsyncDir(paths.dataDir); err != nil {
		return false, fmt.Errorf("fsync data dir after journal delete: %w", err)
	}
	return false, nil
}
