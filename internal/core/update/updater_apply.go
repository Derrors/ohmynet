package update

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Derrors/ohmynet/internal/core/datalock"

	"golang.org/x/mod/semver"
)

type applySession struct {
	u            *Updater
	opts         ApplyOptions
	manifest     *Manifest
	sourceLabel  string
	wasActive    bool
	unlockData   func()
	snap         *SnapshotMeta
	dataModified bool
	hadOldBin    bool
	prevBinPath  string
}

func (s *applySession) releaseDataLock() {
	if s.unlockData != nil {
		fn := s.unlockData
		s.unlockData = nil
		fn()
	}
}

func (s *applySession) restoreServiceState() error {
	// 启动前必须先释放数据目录独占锁，确保 serve 能正常持锁启动。
	s.releaseDataLock()
	if !s.wasActive {
		return nil
	}
	startCtx, cancelStart := context.WithTimeout(context.Background(), s.u.rollbackStartTimeout())
	defer cancelStart()
	return s.u.ServiceMgr.Start(startCtx)
}

func (u *Updater) recoverPendingRestoreIfNeeded(ctx context.Context) error {
	if !HasPendingRestoreState(u.DataDir) {
		return nil
	}
	relJournalLock, lockErr := datalock.AcquireWithTimeout(ctx, u.DataDir, u.dataLockTimeout())
	if lockErr != nil {
		return fmt.Errorf("acquire data lock to recover interrupted restore journal: %w", lockErr)
	}
	recErr := RecoverRestoreJournalLocked(u.DataDir, nil)
	relJournalLock()
	if recErr != nil {
		return fmt.Errorf("recover interrupted snapshot restore: %w", recErr)
	}
	return nil
}

// Apply 执行完整的 7 步签名自更新流程，包含并发锁、降级守卫、数据快照、原子替换、60 秒健康检查与自动回滚。
func (u *Updater) Apply(ctx context.Context, opts ApplyOptions) (*ApplyResult, error) {
	if err := u.checkEnvironment(true); err != nil {
		return nil, err
	}
	if u.ServiceMgr == nil {
		return nil, errors.New("service manager is not configured")
	}

	// 1. 排他锁防止并发执行 apply。
	unlock, err := acquireUpdateLock(u.DataDir)
	if err != nil {
		return nil, err
	}
	defer unlock()

	// 若上一次快照恢复中途崩溃留下残留 journal 或遗留备份目录，先在独占锁下恢复或拒绝，避免后续读 schema 或快照看到半成品。
	if err := u.recoverPendingRestoreIfNeeded(ctx); err != nil {
		return nil, err
	}

	// 开发构建禁止自动比较，apply 必须显式指定 --version。
	if !semver.IsValid(u.CurrentVersion) && strings.TrimSpace(opts.Version) == "" {
		return nil, fmt.Errorf("current version %q is a development build; pass --version explicitly to apply", u.CurrentVersion)
	}

	// 在数据目录下创建受保护临时工作目录，失败时自动清空不留半成品。
	tmpDir, err := os.MkdirTemp(u.DataDir, ".update-tmp-*")
	if err != nil {
		return nil, fmt.Errorf("create update staging dir in %s: %w", u.DataDir, err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	_ = os.Chmod(tmpDir, 0o700)

	// 2. 获取并验签清单（先验签，后解析字段）。
	manifest, err := u.fetchAndVerifyManifest(ctx, opts.FromDir, strings.TrimSpace(opts.Version))
	if err != nil {
		return nil, err
	}

	// 3. 检测当前数据结构版本并执行升降级与快照守卫。
	if err := u.validateApplyTransitionAndSnapshot(manifest, opts); err != nil {
		return nil, err
	}

	// 4. 下载或复制归档到数据目录临时路径，严格校验大小、SHA-256 及安全解压。
	newBinPath, sourceLabel, err := u.stageVerifiedBinary(ctx, manifest, opts.FromDir, tmpDir)
	if err != nil {
		return nil, err
	}

	session := &applySession{
		u:           u,
		opts:        opts,
		manifest:    manifest,
		sourceLabel: sourceLabel,
	}
	defer session.releaseDataLock()

	// 5-6. 停服、持锁、恢复残留日志并创建升级前快照。
	if err := session.stopServiceLockAndSnapshot(ctx); err != nil {
		return nil, err
	}

	// 7. 按需恢复降级快照并原子替换二进制，旧版保存为 ohmynet.prev。
	if err := session.applySnapshotAndReplaceBinary(ctx, newBinPath); err != nil {
		return nil, err
	}

	// 8. 若未指定 --no-start，先释放数据目录独占锁，再启动新服务并在 60 秒内完成版本健康检查；失败或取消则自动回滚。
	if !opts.NoStart {
		if err := session.startAndVerifyNewService(ctx); err != nil {
			return nil, err
		}
	}

	u.recordApplyOutcome(u.CurrentVersion, manifest.Version, session.snap.ID, ApplyResultOK, "", sourceLabel)
	return &ApplyResult{
		FromVersion: u.CurrentVersion,
		ToVersion:   manifest.Version,
		SnapshotID:  session.snap.ID,
		Outcome:     ApplyResultOK,
		NoStart:     opts.NoStart,
	}, nil
}

func (u *Updater) validateApplyTransitionAndSnapshot(manifest *Manifest, opts ApplyOptions) error {
	// 取运行中二进制内置 schema 与数据目录实测 schema 的较高值执行升降级守卫。
	liveTrafficSchema, livePBMig, err := ReadDataDirSchema(u.DataDir)
	if err != nil {
		return err
	}
	curTrafficSchema := u.CurrentTrafficDBSchema
	if liveTrafficSchema > curTrafficSchema {
		curTrafficSchema = liveTrafficSchema
	}
	curPBMig := u.CurrentPBMigration
	if livePBMig != "" && (curPBMig == "" || compareMigrationID(livePBMig, curPBMig) > 0) {
		curPBMig = livePBMig
	}

	if err := CheckVersionTransition(u.CurrentVersion, manifest, VersionTransitionOptions{
		ExplicitVersion:        strings.TrimSpace(opts.Version) != "",
		AllowDowngrade:         opts.AllowDowngrade,
		RestoreSnapshotID:      opts.RestoreSnapshot,
		CurrentTrafficDBSchema: curTrafficSchema,
		CurrentPBMigration:     curPBMig,
	}); err != nil {
		return err
	}

	// 若指定了 --restore-snapshot，提前验证快照存在且数据结构不新于目标版本。
	if strings.TrimSpace(opts.RestoreSnapshot) != "" {
		snapMeta, sErr := ReadSnapshotMeta(u.DataDir, opts.RestoreSnapshot)
		if sErr != nil {
			return fmt.Errorf("validate --restore-snapshot: %w", sErr)
		}
		if snapMeta.TrafficDBSchema > manifest.TrafficDBSchema {
			return fmt.Errorf("snapshot %q traffic_db_schema (%d) is newer than target version (%d)",
				snapMeta.ID, snapMeta.TrafficDBSchema, manifest.TrafficDBSchema)
		}
		if snapMeta.PBMigration != "" && compareMigrationID(snapMeta.PBMigration, manifest.PBMigration) > 0 {
			return fmt.Errorf("snapshot %q pb_migration (%s) is newer than target version (%s)",
				snapMeta.ID, snapMeta.PBMigration, manifest.PBMigration)
		}
	}
	return nil
}

func (u *Updater) stageVerifiedBinary(ctx context.Context, manifest *Manifest, fromDir, tmpDir string) (string, string, error) {
	archivePath := filepath.Join(tmpDir, manifest.Asset)
	sourceLabel := "online"
	if strings.TrimSpace(fromDir) != "" {
		sourceLabel = "from-dir"
		srcArchive := filepath.Join(fromDir, manifest.Asset)
		if err := copyFileExact(srcArchive, archivePath, 0o600); err != nil {
			return "", "", fmt.Errorf("copy archive %s: %w", srcArchive, err)
		}
	} else {
		archiveURL := fmt.Sprintf("%s/%s/releases/download/%s/%s",
			strings.TrimRight(u.GitHubReleaseBase, "/"), u.Publisher, manifest.Version, manifest.Asset)
		if err := u.downloadToFile(ctx, archiveURL, archivePath, MaxArchiveSizeBytes); err != nil {
			return "", "", fmt.Errorf("download archive %s: %w", manifest.Asset, err)
		}
	}

	if err := VerifyArchiveFile(archivePath, manifest.Size, manifest.SHA256); err != nil {
		return "", "", err
	}

	extractDir := filepath.Join(tmpDir, "extract")
	if _, err := SafeExtractTarGz(archivePath, extractDir, MaxInflatedArchiveBytes); err != nil {
		return "", "", fmt.Errorf("extract archive: %w", err)
	}
	newBinPath := filepath.Join(extractDir, "ohmynet")
	info, err := os.Lstat(newBinPath)
	if err != nil || !info.Mode().IsRegular() {
		return "", "", errors.New("extracted archive is missing regular ohmynet binary")
	}
	return newBinPath, sourceLabel, nil
}

func (s *applySession) stopServiceLockAndSnapshot(ctx context.Context) error {
	u := s.u
	// 记录服务原状态后停止服务，并获取数据目录独占锁（与 serve、import-neko 共用 .ohmynet.lock），
	// 一直持有到启动新服务（或恢复旧服务）之前；等待超时或上下文取消即中止升级并恢复原服务状态。
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("update canceled before stopping service: %w", err)
	}
	wasActive, activeErr := u.ServiceMgr.IsActive(ctx)
	if activeErr != nil {
		if err := ctx.Err(); err != nil {
			u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, "", ApplyResultError, err.Error(), s.sourceLabel)
			return fmt.Errorf("update canceled while checking service status: %w", err)
		}
		u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, "", ApplyResultError, activeErr.Error(), s.sourceLabel)
		return fmt.Errorf("check service status before update: %w", activeErr)
	}
	s.wasActive = wasActive

	if err := u.ServiceMgr.Stop(ctx); err != nil {
		// 无论 ctx 当时是否已取消，Stop 失败时只要原本在运行都必须无条件调用 Start：
		// 若服务仍在运行，systemctl start 为幂等空操作；若 stop 正在执行，start 会排在其后恢复；
		// 若 stop 仅已排队尚未生效，start 会替换该排队任务，避免重查 IsActive 时误判仍运行而遗漏拉起。
		if s.wasActive {
			if startErr := s.restoreServiceState(); startErr != nil {
				reason := fmt.Sprintf("stop service failed (%v); restore service failed: %v", err, startErr)
				u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, "", ApplyResultError, reason, s.sourceLabel)
				return fmt.Errorf("stop service before update: %w (restore service failed: %v)", err, startErr)
			}
		}
		u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, "", ApplyResultError, err.Error(), s.sourceLabel)
		return fmt.Errorf("stop service before update: %w", err)
	}
	if err := ctx.Err(); err != nil {
		if startErr := s.restoreServiceState(); startErr != nil {
			reason := fmt.Sprintf("update canceled after stopping service (%v); restore service failed: %v", err, startErr)
			u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, "", ApplyResultError, reason, s.sourceLabel)
			return fmt.Errorf("update canceled after stopping service: %w (restore service failed: %v)", err, startErr)
		}
		u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, "", ApplyResultError, err.Error(), s.sourceLabel)
		return fmt.Errorf("update canceled after stopping service: %w", err)
	}

	unlockData, err := datalock.AcquireWithTimeout(ctx, u.DataDir, u.dataLockTimeout())
	if err != nil {
		_ = s.restoreServiceState()
		u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, "", ApplyResultError, err.Error(), s.sourceLabel)
		return fmt.Errorf("acquire data directory lock before snapshot: %w", err)
	}
	s.unlockData = unlockData

	if err := RecoverRestoreJournalLocked(u.DataDir, nil); err != nil {
		s.releaseDataLock()
		u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, "", ApplyResultError, err.Error(), s.sourceLabel)
		return fmt.Errorf("recover interrupted snapshot restore before snapshot: %w", err)
	}
	if err := ctx.Err(); err != nil {
		_ = s.restoreServiceState()
		u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, "", ApplyResultError, err.Error(), s.sourceLabel)
		return fmt.Errorf("update canceled before pre-update snapshot: %w", err)
	}

	// 创建升级前快照（含 WAL checkpoint 与磁盘空间检查；保护 opts.RestoreSnapshot 避免被清理；失败时中止并恢复原服务状态）。
	snap, err := CreateSnapshotLocked(ctx, u.DataDir, u.CurrentVersion, u.Now(), u.FreeSpaceFn, s.opts.RestoreSnapshot)
	if err != nil {
		_ = s.restoreServiceState()
		u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, "", ApplyResultError, err.Error(), s.sourceLabel)
		return fmt.Errorf("create pre-update snapshot: %w", err)
	}
	s.snap = snap
	return nil
}

func (s *applySession) rollbackPreStart(cause error, restoreOldBin bool) error {
	u := s.u
	var rbErrs []error
	if restoreOldBin {
		if s.hadOldBin {
			if bErr := atomicReplaceBinary(s.prevBinPath, u.BinPath); bErr != nil {
				rbErrs = append(rbErrs, fmt.Errorf("restore previous binary %s: %w", s.prevBinPath, bErr))
			}
		} else if rErr := os.Remove(u.BinPath); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
			rbErrs = append(rbErrs, fmt.Errorf("remove newly placed binary %s: %w", u.BinPath, rErr))
		}
	}
	if s.dataModified {
		if _, sErr := u.restoreDataSnapshotLocked(s.snap.ID); sErr != nil {
			rbErrs = append(rbErrs, fmt.Errorf("restore pre-update snapshot %s: %w", s.snap.ID, sErr))
		}
	}
	if len(rbErrs) > 0 {
		s.releaseDataLock()
		rbJoined := errors.Join(rbErrs...)
		reason := fmt.Sprintf("%s (rollback errors: %v)", cause.Error(), rbJoined)
		u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, s.snap.ID, ApplyResultError, reason, s.sourceLabel)
		return fmt.Errorf("%w (rollback failed; refusing to restart service: %v)", cause, rbJoined)
	}
	outcome := ApplyResultError
	if restoreOldBin || s.dataModified {
		outcome = ApplyResultRolledBack
	}
	if startErr := s.restoreServiceState(); startErr != nil {
		reason := fmt.Sprintf("%s (restart service warning: %v)", cause.Error(), startErr)
		u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, s.snap.ID, outcome, reason, s.sourceLabel)
		return fmt.Errorf("%w (restart service warning: %v)", cause, startErr)
	}
	u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, s.snap.ID, outcome, cause.Error(), s.sourceLabel)
	return cause
}

func (s *applySession) applySnapshotAndReplaceBinary(ctx context.Context, newBinPath string) error {
	u := s.u
	if err := ctx.Err(); err != nil {
		return s.rollbackPreStart(fmt.Errorf("update canceled after snapshot: %w", err), false)
	}

	// 若跨数据结构降级指定了 --restore-snapshot，在替换二进制前恢复指定快照。
	// 仅在恢复已提交或数据状态不确定时标记 dataModified；若在写入 journal 前失败或已完整回滚，则数据未动。
	if strings.TrimSpace(s.opts.RestoreSnapshot) != "" {
		outcome, rErr := u.restoreDataSnapshotLocked(s.opts.RestoreSnapshot)
		if outcome != RestoreDataUnchanged {
			s.dataModified = true
		}
		if rErr != nil {
			return s.rollbackPreStart(fmt.Errorf("restore requested snapshot %q: %w", s.opts.RestoreSnapshot, rErr), false)
		}
		if err := ctx.Err(); err != nil {
			return s.rollbackPreStart(fmt.Errorf("update canceled after restoring requested snapshot: %w", err), false)
		}
	}

	// 原子替换二进制，旧版保存为 ohmynet.prev。
	s.prevBinPath = u.BinPath + ".prev"
	s.hadOldBin = fileExists(u.BinPath)
	if s.hadOldBin {
		prevTmp := s.prevBinPath + ".tmp"
		if err := copyFileExact(u.BinPath, prevTmp, 0o755); err != nil {
			_ = os.Remove(prevTmp)
			return s.rollbackPreStart(fmt.Errorf("backup previous binary to %s: %w", s.prevBinPath, err), false)
		}
		if err := os.Rename(prevTmp, s.prevBinPath); err != nil {
			_ = os.Remove(prevTmp)
			return s.rollbackPreStart(fmt.Errorf("commit previous binary backup %s: %w", s.prevBinPath, err), false)
		}
	}

	if err := ctx.Err(); err != nil {
		return s.rollbackPreStart(fmt.Errorf("update canceled before replacing binary: %w", err), false)
	}

	if err := atomicReplaceBinary(newBinPath, u.BinPath); err != nil {
		// atomicReplaceBinary 失败时目标 u.BinPath 尚未被原子替换，无需再写回旧二进制。
		return s.rollbackPreStart(fmt.Errorf("replace binary %s: %w", u.BinPath, err), false)
	}

	if err := ctx.Err(); err != nil {
		return s.rollbackPreStart(fmt.Errorf("update canceled after replacing binary: %w", err), true)
	}
	return nil
}

func (s *applySession) startAndVerifyNewService(ctx context.Context) error {
	u := s.u
	s.releaseDataLock()
	s.dataModified = true
	startErr := u.ServiceMgr.Start(ctx)
	if startErr == nil {
		if cErr := ctx.Err(); cErr != nil {
			startErr = fmt.Errorf("update canceled after starting new service: %w", cErr)
		}
	}
	var healthErr error
	if startErr == nil {
		// HealthCheck 通过即视为升级提交点，不再在通过后二次检查 ctx.Err()，避免误回滚已成功的新版本及新写入数据；
		// 若在 HealthCheck 进行中被取消，HealthCheck 本身会返回取消错误并触发自动回滚。
		healthErr = u.ServiceMgr.HealthCheck(ctx, s.manifest.Version, u.HealthTimeout)
	}
	if startErr != nil || healthErr != nil {
		cause := startErr
		if cause == nil {
			cause = healthErr
		}
		rollbackErr := u.rollback(s.hadOldBin, s.prevBinPath, s.snap.ID, s.wasActive, s.dataModified)
		reason := cause.Error()
		if rollbackErr != nil {
			reason = fmt.Sprintf("%s (rollback warnings: %v)", reason, rollbackErr)
		}
		u.recordApplyOutcome(u.CurrentVersion, s.manifest.Version, s.snap.ID, ApplyResultRolledBack, reason, s.sourceLabel)
		if rollbackErr != nil {
			return fmt.Errorf("update to %s failed (%w) and rollback encountered errors: %v", s.manifest.Version, cause, rollbackErr)
		}
		return fmt.Errorf("update to %s failed (%w); automatically rolled back binary and data to %s (snapshot %s)",
			s.manifest.Version, cause, u.CurrentVersion, s.snap.ID)
	}
	return nil
}

func (u *Updater) rollback(hadOldBin bool, prevBinPath, snapshotID string, restartOld, restoreData bool) error {
	var errs []error
	restoreFailed := false

	stopCtx, cancelStop := context.WithTimeout(context.Background(), u.rollbackStopTimeout())
	stopErr := u.ServiceMgr.Stop(stopCtx)
	cancelStop()
	if stopErr != nil {
		errs = append(errs, fmt.Errorf("stop failed service: %w", stopErr))
	}

	lockTimeout := u.dataLockTimeout()
	lockCtx, cancelLock := context.WithTimeout(context.Background(), lockTimeout)
	unlockData, lockErr := datalock.AcquireWithTimeout(lockCtx, u.DataDir, lockTimeout)
	cancelLock()
	if lockErr != nil {
		restoreFailed = true
		errs = append(errs, fmt.Errorf("acquire data directory lock for rollback: %w", lockErr))
	}
	releaseDataLock := func() {
		if unlockData != nil {
			fn := unlockData
			unlockData = nil
			fn()
		}
	}
	defer releaseDataLock()

	if hadOldBin {
		if err := atomicReplaceBinary(prevBinPath, u.BinPath); err != nil {
			restoreFailed = true
			errs = append(errs, fmt.Errorf("restore previous binary %s: %w", prevBinPath, err))
		}
	}
	if restoreData && lockErr == nil {
		if _, err := u.restoreDataSnapshotLocked(snapshotID); err != nil {
			restoreFailed = true
			errs = append(errs, fmt.Errorf("restore snapshot %s: %w", snapshotID, err))
		}
	}
	releaseDataLock()
	if restartOld {
		if restoreFailed {
			// 二进制或数据快照任一恢复失败时严禁盲目拉起服务，防止版本错配导致数据库损坏。
			errs = append(errs, errors.New("refusing to restart service because binary or snapshot restore failed; manual recovery required"))
		} else {
			startCtx, cancelStart := context.WithTimeout(context.Background(), u.rollbackStartTimeout())
			startErr := u.ServiceMgr.Start(startCtx)
			cancelStart()
			if startErr != nil {
				errs = append(errs, fmt.Errorf("restart rolled-back service: %w", startErr))
			}
		}
	}
	return errors.Join(errs...)
}

func (u *Updater) recordApplyOutcome(fromVer, toVer, snapshotID, outcome, reason, source string) {
	now := u.Now().UTC()
	var st StatusFile
	if prev, err := ReadStatusFile(u.DataDir); err == nil && prev != nil {
		st = *prev
	}
	st.LastApplyAt = now.Format(time.RFC3339)
	st.LastApplyFrom = fromVer
	st.LastApplyTo = toVer
	st.LastApplyResult = outcome
	st.LastApplyError = reason
	if snapshotID != "" {
		st.LastSnapshotID = snapshotID
	}
	if outcome == ApplyResultOK {
		st.CurrentVersion = toVer
		if semver.IsValid(toVer) && semver.IsValid(st.LatestVersion) {
			st.UpdateAvailable = semver.Compare(st.LatestVersion, toVer) > 0
		} else {
			st.UpdateAvailable = false
		}
	} else {
		st.CurrentVersion = fromVer
	}
	_ = WriteStatusFile(u.DataDir, st)

	_ = AppendPendingAudit(u.DataDir, PendingAudit{
		Time:        now,
		FromVersion: fromVer,
		ToVersion:   toVer,
		Result:      outcome,
		Reason:      reason,
		SnapshotID:  snapshotID,
		Source:      source,
	})
}
