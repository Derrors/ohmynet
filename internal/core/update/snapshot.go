package update

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	_ "modernc.org/sqlite"
)

const (
	// SnapshotSafetyMarginBytes 为快照所需额外磁盘余量（至少 2 倍当前数据体积 + 32 MiB）。
	SnapshotSafetyMarginBytes uint64 = 32 * 1024 * 1024
	snapshotMetaFileName             = "snapshot-meta.json"
)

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

// CreateSnapshot 在服务已停止状态下对 traffic.db（先执行 WAL checkpoint）和 pb_data/ 创建数据快照，
// 检查磁盘余量并自动清理超出 MaxRetainedSnapshots（2 份）的最旧快照（M8 §5.4 / M9 P0）。
// protectedIDs 可传入额外需要免于清理的快照 ID（例如降级场景中用户指定的 --restore-snapshot）。
func CreateSnapshot(ctx context.Context, dataDir, fromVersion string, now time.Time, freeSpaceFn func(string) (uint64, error), protectedIDs ...string) (*SnapshotMeta, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("data directory is empty")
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
	if err := os.WriteFile(filepath.Join(tmpDir, snapshotMetaFileName), metaBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write snapshot metadata: %w", err)
	}

	chownTreeMatchDir(tmpDir, dataDir)

	finalDir := filepath.Join(snapshotsRoot, snapID)
	if err := os.Rename(tmpDir, finalDir); err != nil {
		return nil, fmt.Errorf("commit snapshot %s: %w", snapID, err)
	}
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

// RestoreSnapshot 以两阶段（先完整暂存校验、再原子切换，任一环节失败时回滚已切换部分）
// 将指定快照中的 traffic.db 与 pb_data/ 完整恢复到数据目录，
// 绝不修改 master.key、setup.token、update-status.json 或 snapshots/。
func RestoreSnapshot(dataDir, snapshotID string) error {
	meta, err := ReadSnapshotMeta(dataDir, snapshotID)
	if err != nil {
		return err
	}
	snapDir := filepath.Join(dataDir, SnapshotsDirName, snapshotID)

	// Phase 1: 完整暂存两份数据库（绝不触碰线上 traffic.db 或 pb_data）。
	trafficStageDir := filepath.Join(dataDir, ".traffic.restore-stage")
	trafficBackupDir := filepath.Join(dataDir, ".traffic.pre-restore")
	pbStage := filepath.Join(dataDir, ".pb_data.restore-stage")
	pbBackup := filepath.Join(dataDir, ".pb_data.pre-restore")
	for _, p := range []string{trafficStageDir, trafficBackupDir, pbStage, pbBackup} {
		_ = os.RemoveAll(p)
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(trafficStageDir)
			_ = os.RemoveAll(pbStage)
		}
	}()

	if meta.HasTrafficDB {
		if err := os.MkdirAll(trafficStageDir, 0o700); err != nil {
			return fmt.Errorf("create traffic.db restore stage dir: %w", err)
		}
		src := filepath.Join(snapDir, "traffic.db")
		dst := filepath.Join(trafficStageDir, "traffic.db")
		if err := copyFileExact(src, dst, 0o600); err != nil {
			return fmt.Errorf("stage traffic.db restore: %w", err)
		}
		matchDirOwner(dst, dataDir)
		for _, ext := range []string{"-wal", "-shm"} {
			if fileExists(src + ext) {
				if err := copyFileExact(src+ext, dst+ext, 0o600); err != nil {
					return fmt.Errorf("stage traffic.db%s restore: %w", ext, err)
				}
				matchDirOwner(dst+ext, dataDir)
			}
		}
	}

	if meta.HasPBData {
		if err := copyDirRecursive(filepath.Join(snapDir, "pb_data"), pbStage); err != nil {
			return fmt.Errorf("stage pb_data restore: %w", err)
		}
		chownTreeMatchDir(pbStage, dataDir)
	}

	// Phase 2: 先备份并切换 traffic.db，再备份并切换 pb_data；若后者失败则自动恢复前者。
	trafficDest := filepath.Join(dataDir, "traffic.db")
	trafficFiles := []string{"", "-wal", "-shm"}
	movedTraffic := make([]string, 0, 3)

	if err := os.MkdirAll(trafficBackupDir, 0o700); err != nil {
		return fmt.Errorf("create traffic.db pre-restore backup dir: %w", err)
	}
	restoreTrafficBackup := func() {
		for _, ext := range trafficFiles {
			_ = os.Remove(trafficDest + ext)
		}
		for _, ext := range movedTraffic {
			_ = os.Rename(filepath.Join(trafficBackupDir, "traffic.db"+ext), trafficDest+ext)
		}
		_ = os.RemoveAll(trafficBackupDir)
	}

	for _, ext := range trafficFiles {
		live := trafficDest + ext
		if fileExists(live) {
			if err := os.Rename(live, filepath.Join(trafficBackupDir, "traffic.db"+ext)); err != nil {
				restoreTrafficBackup()
				return fmt.Errorf("move current traffic.db%s aside: %w", ext, err)
			}
			movedTraffic = append(movedTraffic, ext)
		}
	}

	if meta.HasTrafficDB {
		for _, ext := range trafficFiles {
			staged := filepath.Join(trafficStageDir, "traffic.db"+ext)
			if fileExists(staged) {
				if err := os.Rename(staged, trafficDest+ext); err != nil {
					restoreTrafficBackup()
					return fmt.Errorf("promote restored traffic.db%s: %w", ext, err)
				}
			}
		}
	}

	pbDest := filepath.Join(dataDir, "pb_data")
	hadExistingPB := fileExists(pbDest)
	if hadExistingPB {
		if err := os.Rename(pbDest, pbBackup); err != nil {
			restoreTrafficBackup()
			return fmt.Errorf("move current pb_data aside: %w", err)
		}
	}
	if meta.HasPBData {
		if err := os.Rename(pbStage, pbDest); err != nil {
			if hadExistingPB {
				_ = os.Rename(pbBackup, pbDest)
			}
			restoreTrafficBackup()
			return fmt.Errorf("promote restored pb_data: %w", err)
		}
	}

	// 两份数据库均已切换成功，清理备份与临时目录。
	cleanupStage = false
	_ = os.RemoveAll(trafficStageDir)
	_ = os.RemoveAll(trafficBackupDir)
	_ = os.RemoveAll(pbStage)
	_ = os.RemoveAll(pbBackup)
	return nil
}

func validateSnapshotID(id string) error {
	if !safeSnapshotIDPattern.MatchString(id) || strings.Contains(id, "..") {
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
