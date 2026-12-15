package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/datalock"
)

func seedWALSQLite(t *testing.T, dstPath string, setupSQL string, label string) {
	t.Helper()
	scratch := t.TempDir()
	srcPath := filepath.Join(scratch, "seed.db")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(srcPath))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	if _, err := db.Exec("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;"); err != nil {
		t.Fatalf("enable WAL on %s: %v", dstPath, err)
	}
	if _, err := db.Exec(setupSQL); err != nil {
		t.Fatalf("seed base schema on %s: %v", dstPath, err)
	}
	if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE);"); err != nil {
		t.Fatalf("checkpoint base on %s: %v", dstPath, err)
	}
	// 最新标记仅写入 WAL 帧，若恢复时丢失或错配 -wal 将读回 stale-base 并立即失败。
	if _, err := db.Exec("UPDATE marker SET v = ?;", label); err != nil {
		t.Fatalf("write WAL frame on %s: %v", dstPath, err)
	}
	for _, ext := range []string{"", "-wal", "-shm"} {
		info, statErr := os.Stat(srcPath + ext)
		if statErr != nil {
			t.Fatalf("expected WAL file %s%s to exist: %v", srcPath, ext, statErr)
		}
		if ext == "-wal" && info.Size() == 0 {
			t.Fatalf("expected non-empty WAL file for %s", dstPath)
		}
		if err := copyFileExact(srcPath+ext, dstPath+ext, 0o600); err != nil {
			t.Fatalf("copy %s%s: %v", dstPath, ext, err)
		}
	}
}

func seedLabeledDatabases(t *testing.T, dataDir string, trafficSchema int, label string) {
	t.Helper()
	_ = os.Remove(filepath.Join(dataDir, "traffic.db"))
	_ = os.Remove(filepath.Join(dataDir, "traffic.db-wal"))
	_ = os.Remove(filepath.Join(dataDir, "traffic.db-shm"))
	_ = os.RemoveAll(filepath.Join(dataDir, "pb_data"))
	if err := os.MkdirAll(filepath.Join(dataDir, "pb_data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !fileExists(filepath.Join(dataDir, "master.key")) {
		if err := os.WriteFile(filepath.Join(dataDir, "master.key"), []byte("test-master-key-do-not-touch-0123456789\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	seedWALSQLite(t, filepath.Join(dataDir, "traffic.db"),
		fmt.Sprintf("PRAGMA user_version = %d; CREATE TABLE marker(v TEXT); INSERT INTO marker VALUES ('stale-base');", trafficSchema),
		label,
	)
	seedWALSQLite(t, filepath.Join(dataDir, "pb_data", "data.db"),
		`CREATE TABLE _migrations (file TEXT PRIMARY KEY, applied INTEGER);
		 INSERT INTO _migrations VALUES ('1700000016_m7_mihomo_sample_interval.go', 1);
		 CREATE TABLE marker(v TEXT);
		 INSERT INTO marker VALUES ('stale-base');`,
		label,
	)
}

func readDatabaseLabels(t *testing.T, dataDir string) (trafficLabel, pbLabel string) {
	t.Helper()
	tdb, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dataDir, "traffic.db")))
	if err != nil {
		t.Fatalf("open traffic.db: %v", err)
	}
	defer func() { _ = tdb.Close() }()
	if err := tdb.QueryRow("SELECT v FROM marker LIMIT 1").Scan(&trafficLabel); err != nil {
		t.Fatalf("read traffic.db marker: %v", err)
	}

	pdb, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dataDir, "pb_data", "data.db")))
	if err != nil {
		t.Fatalf("open pb_data/data.db: %v", err)
	}
	defer func() { _ = pdb.Close() }()
	if err := pdb.QueryRow("SELECT v FROM marker LIMIT 1").Scan(&pbLabel); err != nil {
		t.Fatalf("read pb_data/data.db marker: %v", err)
	}
	return trafficLabel, pbLabel
}

func TestDataDirLockMutuallyExcludesSnapshotRestoreApplyAndRollback(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dataDir := t.TempDir()
	seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "old-v1")
	binPath := filepath.Join(t.TempDir(), "ohmynet")
	if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 先在无锁状态下生成一份基准快照，供后续锁互斥测试使用。
	snap, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC), func(string) (uint64, error) { return 1 << 30, nil })
	if err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}

	// 1. 模拟运行中的 ohmynet serve 持有 .ohmynet.lock：
	//    CreateSnapshot、RestoreSnapshot 和 Updater.Apply 都必须拒绝并报错，且 Apply 会恢复服务运行状态。
	rel, err := datalock.Acquire(dataDir)
	if err != nil {
		t.Fatalf("datalock.Acquire: %v", err)
	}
	if _, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Now(), func(string) (uint64, error) { return 1 << 30, nil }); !errors.Is(err, datalock.ErrLocked) {
		rel()
		t.Fatalf("CreateSnapshot expected datalock.ErrLocked, got: %v", err)
	}
	if err := RestoreSnapshot(dataDir, snap.ID); !errors.Is(err, datalock.ErrLocked) {
		rel()
		t.Fatalf("RestoreSnapshot expected datalock.ErrLocked, got: %v", err)
	}

	v2Dir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.2.0", "linux_amd64", CurrentTrafficDBSchema, CurrentPBMigration, "", []byte("ohmynet-v0.2.0"))
	mgrBlocked := &fakeServiceManager{}
	uBlocked := newTestUpdater(t, pub, dataDir, binPath, mgrBlocked)
	uBlocked.DataLockTimeout = 120 * time.Millisecond
	_, applyErr := uBlocked.Apply(context.Background(), ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
	rel()
	if !errors.Is(applyErr, datalock.ErrLocked) {
		t.Fatalf("Updater.Apply expected datalock.ErrLocked when .ohmynet.lock held, got: %v", applyErr)
	}
	events := mgrBlocked.snapshotEvents()
	if len(events) < 2 || events[0] != "stop" || events[len(events)-1] != "start" {
		t.Fatalf("expected Apply to restore service state after lock timeout, events=%v", events)
	}

	// 2. 正常升级与失败回滚路径：
	//    - 快照与回滚恢复阶段必须持有 .ohmynet.lock（外部 Acquire 返回 ErrLocked）；
	//    - 每次调用 ServiceMgr.Start 前必须已释放 .ohmynet.lock（Start 回调内 Acquire 成功）。
	var (
		mu                  sync.Mutex
		lockHeldDuringStart []bool
		lockHeldOnRestore   bool
		startCount          int
	)
	mgrFlow := &fakeServiceManager{
		onStart: func() error {
			startCount++
			r, lErr := datalock.Acquire(dataDir)
			held := errors.Is(lErr, datalock.ErrLocked)
			if lErr == nil {
				r()
			}
			mu.Lock()
			lockHeldDuringStart = append(lockHeldDuringStart, held)
			mu.Unlock()
			return nil
		},
		onHealth: func(string) error {
			return errors.New("simulated new-version health failure")
		},
	}
	uFlow := newTestUpdater(t, pub, dataDir, binPath, mgrFlow)
	uFlow.DataLockTimeout = 500 * time.Millisecond
	uFlow.restoreSnapshotFn = func(dir, sid string) (RestoreOutcome, error) {
		r, lErr := datalock.Acquire(dir)
		if errors.Is(lErr, datalock.ErrLocked) {
			lockHeldOnRestore = true
		} else if lErr == nil {
			r()
		}
		return restoreSnapshotLocked(dir, sid)
	}
	if _, err := uFlow.Apply(context.Background(), ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"}); err == nil {
		t.Fatal("expected Apply to fail and roll back on healthcheck error")
	}
	if !lockHeldOnRestore {
		t.Fatal("expected .ohmynet.lock to be held during rollback RestoreSnapshot")
	}
	if len(lockHeldDuringStart) != 2 || lockHeldDuringStart[0] || lockHeldDuringStart[1] {
		t.Fatalf("expected .ohmynet.lock to be released before every ServiceMgr.Start (new & rollback), got held=%v", lockHeldDuringStart)
	}
}

func TestRestoreSnapshotCrashAtomicityEveryStepAndRecovery(t *testing.T) {
	t.Cleanup(func() {
		restoreCrashHook = nil
		recoverCrashHook = nil
		afterJournalRenameSyncHook = nil
	})
	simErr := errors.New("simulated sudden process crash")

	cases := []struct {
		stage          string
		wantSide       string // "old" or "new"
		verifyPreState func(t *testing.T, dataDir string)
	}{
		{
			stage:    "before_journal_write",
			wantSide: "old",
		},
		{
			stage:    "after_journal_prepared",
			wantSide: "old",
		},
		{
			stage:    "after_move_live_traffic_file:",
			wantSide: "old",
		},
		{
			stage:    "after_move_live_traffic_file:-wal",
			wantSide: "old",
		},
		{
			stage:    "after_move_live_traffic_file:-shm",
			wantSide: "old",
		},
		{
			stage:    "after_move_live_traffic",
			wantSide: "old",
			verifyPreState: func(t *testing.T, dataDir string) {
				if fileExists(filepath.Join(dataDir, "traffic.db")) {
					t.Fatal("expected live traffic.db to be absent in traffic-missing crash window")
				}
			},
		},
		{
			stage:    "after_move_live_pb",
			wantSide: "old",
			verifyPreState: func(t *testing.T, dataDir string) {
				if fileExists(filepath.Join(dataDir, "pb_data")) || fileExists(filepath.Join(dataDir, "traffic.db")) {
					t.Fatal("expected both live pb_data and traffic.db absent in pb-missing crash window")
				}
			},
		},
		{
			stage:    "after_promote_traffic_file:",
			wantSide: "old",
		},
		{
			stage:    "after_promote_traffic_file:-wal",
			wantSide: "old",
		},
		{
			stage:    "after_promote_traffic_file:-shm",
			wantSide: "old",
		},
		{
			stage:    "after_promote_traffic",
			wantSide: "old",
			verifyPreState: func(t *testing.T, dataDir string) {
				if !fileExists(filepath.Join(dataDir, "traffic.db")) || fileExists(filepath.Join(dataDir, "pb_data")) {
					t.Fatal("expected new traffic.db live and pb_data absent in mixed-db crash window")
				}
			},
		},
		{
			stage:    "after_promote_pb",
			wantSide: "old",
		},
		{
			stage:    "after_journal_committed",
			wantSide: "new",
		},
		{
			stage:    "after_delete_traffic_backup",
			wantSide: "new",
		},
		{
			stage:    "before_journal_delete",
			wantSide: "new",
		},
	}

	for _, tc := range cases {
		t.Run(tc.stage, func(t *testing.T) {
			dataDir := t.TempDir()
			// 先写入 WAL 模式目标快照数据（label="new"）并创建快照。
			seedLabeledDatabases(t, dataDir, 1, "new")
			snap, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC), func(string) (uint64, error) { return 1 << 30, nil })
			if err != nil {
				t.Fatalf("create snapshot: %v", err)
			}
			// 让快照内也携带真实 WAL 附属文件，覆盖 stagedTrafficFiles 含 ""/-wal/-shm 的逐文件提升与回滚。
			snapTrafficPath := filepath.Join(dataDir, SnapshotsDirName, snap.ID, "traffic.db")
			seedWALSQLite(t, snapTrafficPath,
				"PRAGMA user_version = 1; CREATE TABLE marker(v TEXT); INSERT INTO marker VALUES ('stale-base');",
				"new",
			)
			// 再把当前主库改写为 WAL 模式 label="old"（含 -wal/-shm），模拟准备恢复快照。
			seedLabeledDatabases(t, dataDir, 2, "old")
			if !fileExists(filepath.Join(dataDir, "traffic.db-wal")) || !fileExists(filepath.Join(dataDir, "traffic.db-shm")) {
				t.Fatal("precondition: expected live traffic.db-wal and traffic.db-shm to exist")
			}

			restoreCrashHook = func(stage string) error {
				if stage == tc.stage {
					return simErr
				}
				return nil
			}
			err = RestoreSnapshot(dataDir, snap.ID)
			restoreCrashHook = nil
			if !errors.Is(err, simErr) {
				t.Fatalf("expected simulated crash at %s, got: %v", tc.stage, err)
			}
			if tc.verifyPreState != nil {
				tc.verifyPreState(t, dataDir)
			}

			// 模拟重启后启动期恢复。
			if err := RecoverRestoreJournal(dataDir, nil); err != nil {
				t.Fatalf("RecoverRestoreJournal after %s failed: %v", tc.stage, err)
			}
			if HasRestoreJournal(dataDir) {
				t.Fatalf("journal must be deleted after recovery for %s", tc.stage)
			}
			gotTraffic, gotPB := readDatabaseLabels(t, dataDir)
			if gotTraffic != tc.wantSide || gotPB != tc.wantSide {
				t.Fatalf("stage %s: inconsistent databases after recovery: traffic=%q pb=%q want=%q", tc.stage, gotTraffic, gotPB, tc.wantSide)
			}
		})
	}

	// 嵌套崩溃测试：在 prepared 回滚恢复了 pb_data、尚未恢复 traffic.db 时再次崩溃，第二次恢复必须仍能一致回到 old。
	t.Run("nested_crash_during_recovery_is_idempotent", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, 1, "new")
		snap, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 15, 2, 1, 0, 0, time.UTC), func(string) (uint64, error) { return 1 << 30, nil })
		if err != nil {
			t.Fatal(err)
		}
		seedLabeledDatabases(t, dataDir, 2, "old")

		restoreCrashHook = func(stage string) error {
			if stage == "after_promote_pb" {
				return simErr
			}
			return nil
		}
		if err := RestoreSnapshot(dataDir, snap.ID); !errors.Is(err, simErr) {
			t.Fatalf("expected crash at after_promote_pb, got %v", err)
		}
		restoreCrashHook = nil

		recoverCrashHook = func(stage string) error {
			if stage == "after_recover_pb" {
				return simErr
			}
			return nil
		}
		if err := RecoverRestoreJournal(dataDir, nil); !errors.Is(err, simErr) {
			t.Fatalf("expected nested recovery crash, got %v", err)
		}
		recoverCrashHook = nil

		if err := RecoverRestoreJournal(dataDir, nil); err != nil {
			t.Fatalf("second recovery failed: %v", err)
		}
		gotTraffic, gotPB := readDatabaseLabels(t, dataDir)
		if gotTraffic != "old" || gotPB != "old" {
			t.Fatalf("expected both old after nested recovery, got traffic=%q pb=%q", gotTraffic, gotPB)
		}
	})

	// 不可判定 / 损坏状态必须拒绝启动，绝不静默删 journal 或以空库启动。
	t.Run("undeterminable_journal_refuses_to_start", func(t *testing.T) {
		// 1. 损坏 JSON
		dirCorrupt := t.TempDir()
		if err := os.WriteFile(filepath.Join(dirCorrupt, RestoreJournalFileName), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := RecoverRestoreJournal(dirCorrupt, nil); err == nil || !strings.Contains(err.Error(), "refusing to start") {
			t.Fatalf("expected refusal on corrupt journal, got: %v", err)
		}
		if !HasRestoreJournal(dirCorrupt) {
			t.Fatal("corrupt journal must remain intact for operator inspection")
		}

		// 2. prepared 状态下主库与备份同时缺失
		dirMissing := t.TempDir()
		j := restoreJournal{
			Version:    restoreJournalVersion,
			State:      restoreStatePrepared,
			SnapshotID: "v0.1.0-snap",
			HadLivePB:  true,
		}
		if _, err := writeRestoreJournal(dirMissing, j); err != nil {
			t.Fatal(err)
		}
		if err := RecoverRestoreJournal(dirMissing, nil); err == nil || !strings.Contains(err.Error(), "refusing to start") {
			t.Fatalf("expected refusal when both live and backup pb_data missing, got: %v", err)
		}

		// 3. committed 状态下主库缺失
		dirCommittedMissing := t.TempDir()
		j2 := restoreJournal{
			Version:       restoreJournalVersion,
			State:         restoreStateCommitted,
			SnapshotID:    "v0.1.0-snap",
			HasSnapshotPB: true,
		}
		if _, err := writeRestoreJournal(dirCommittedMissing, j2); err != nil {
			t.Fatal(err)
		}
		if err := RecoverRestoreJournal(dirCommittedMissing, nil); err == nil || !strings.Contains(err.Error(), "refusing to start") {
			t.Fatalf("expected refusal when committed pb_data missing, got: %v", err)
		}

		// 4. 非白名单附属文件扩展名（防止损坏或畸形 journal 触及无关路径）
		for _, bad := range []struct {
			name   string
			live   []string
			staged []string
		}{
			{name: "bad_live_ext", live: []string{"/../master.key"}},
			{name: "bad_staged_ext", staged: []string{".bak"}},
		} {
			dirBadExt := t.TempDir()
			jBad := restoreJournal{
				Version:            restoreJournalVersion,
				State:              restoreStatePrepared,
				SnapshotID:         "v0.1.0-snap",
				LiveTrafficFiles:   bad.live,
				StagedTrafficFiles: bad.staged,
			}
			if _, err := writeRestoreJournal(dirBadExt, jBad); err != nil {
				t.Fatal(err)
			}
			if err := RecoverRestoreJournal(dirBadExt, nil); err == nil || !strings.Contains(err.Error(), "refusing to start") {
				t.Fatalf("%s: expected refusal on non-whitelisted traffic file ext, got: %v", bad.name, err)
			}
			if !HasRestoreJournal(dirBadExt) {
				t.Fatalf("%s: invalid journal must remain intact for operator inspection", bad.name)
			}
		}
	})

	// Updater.Apply 启动时自动检测并恢复残留 journal。
	t.Run("updater_apply_recovers_residual_journal_before_schema_check", func(t *testing.T) {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "snap-v1")
		snap, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 15, 3, 0, 0, 0, time.UTC), func(string) (uint64, error) { return 1 << 30, nil })
		if err != nil {
			t.Fatal(err)
		}
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "live-before-crash")

		restoreCrashHook = func(stage string) error {
			if stage == "after_move_live_pb" {
				return simErr
			}
			return nil
		}
		_ = RestoreSnapshot(dataDir, snap.ID)
		restoreCrashHook = nil
		if fileExists(filepath.Join(dataDir, "pb_data")) {
			t.Fatal("precondition: pb_data should be missing before update startup recovery")
		}

		binPath := filepath.Join(t.TempDir(), "ohmynet")
		_ = os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755)
		v2Dir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.2.0", "linux_amd64", CurrentTrafficDBSchema, CurrentPBMigration, "", []byte("ohmynet-v0.2.0"))
		mgr := &fakeServiceManager{}
		u := newTestUpdater(t, pub, dataDir, binPath, mgr)
		if _, err := u.Apply(context.Background(), ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"}); err != nil {
			t.Fatalf("Updater.Apply should recover residual journal and succeed, got: %v", err)
		}
		gotTraffic, gotPB := readDatabaseLabels(t, dataDir)
		if gotTraffic != "live-before-crash" || gotPB != "live-before-crash" {
			t.Fatalf("expected live-before-crash databases after update recovery, got traffic=%q pb=%q", gotTraffic, gotPB)
		}
	})
}

func TestUpdaterApplyConditionalSnapshotRestoreAndErrorPropagation(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses read-only directory permissions")
	}

	type tcSpec struct {
		name               string
		downgradeWithSnap  bool
		failPhase          string // "backup_bin", "replace_bin", "requested_restore", "start", "health"
		failRollbackSnap   bool
		wantRestoreCalls   int
		wantErrContains    string
		wantServiceRestart bool
	}

	cases := []tcSpec{
		{
			name:               "backup_prev_binary_fail_without_data_change_skips_restore",
			failPhase:          "backup_bin",
			wantRestoreCalls:   0,
			wantErrContains:    "backup previous binary",
			wantServiceRestart: true,
		},
		{
			name:               "replace_binary_fail_without_data_change_skips_restore",
			failPhase:          "replace_bin",
			wantRestoreCalls:   0,
			wantErrContains:    "replace binary",
			wantServiceRestart: true,
		},
		{
			name:               "backup_prev_binary_fail_after_restore_snapshot_restores_and_restarts",
			downgradeWithSnap:  true,
			failPhase:          "backup_bin",
			wantRestoreCalls:   2, // 1: requested snapshot, 2: pre-update snapshot
			wantErrContains:    "backup previous binary",
			wantServiceRestart: true,
		},
		{
			name:               "backup_prev_binary_fail_after_restore_snapshot_propagates_restore_error",
			downgradeWithSnap:  true,
			failPhase:          "backup_bin",
			failRollbackSnap:   true,
			wantRestoreCalls:   2,
			wantErrContains:    "injected rollback restore error",
			wantServiceRestart: false,
		},
		{
			name:               "requested_restore_fail_unchanged_skips_rollback_and_restarts",
			downgradeWithSnap:  true,
			failPhase:          "requested_restore_unchanged",
			failRollbackSnap:   true,
			wantRestoreCalls:   1,
			wantErrContains:    "simulated pre-commit snapshot failure",
			wantServiceRestart: true,
		},
		{
			name:               "requested_restore_fail_unknown_propagates_rollback_restore_error",
			downgradeWithSnap:  true,
			failPhase:          "requested_restore_unknown",
			failRollbackSnap:   true,
			wantRestoreCalls:   2,
			wantErrContains:    "injected rollback restore error",
			wantServiceRestart: false,
		},
		{
			name:               "requested_restore_fail_committed_restores_pre_update_and_restarts",
			downgradeWithSnap:  true,
			failPhase:          "requested_restore_committed",
			failRollbackSnap:   false,
			wantRestoreCalls:   2,
			wantErrContains:    "simulated post-commit cleanup failure",
			wantServiceRestart: true,
		},
		{
			name:               "new_version_start_fail_restores_data_and_restarts_old",
			failPhase:          "start",
			wantRestoreCalls:   1,
			wantErrContains:    "simulated start failure",
			wantServiceRestart: true,
		},
		{
			name:               "new_version_health_fail_propagates_restore_error_and_refuses_restart",
			failPhase:          "health",
			failRollbackSnap:   true,
			wantRestoreCalls:   1,
			wantErrContains:    "injected rollback restore error",
			wantServiceRestart: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pub, priv, _ := ed25519.GenerateKey(rand.Reader)
			dataDir := t.TempDir()
			seedLabeledDatabases(t, dataDir, 1, "old-schema-1")
			oldSnap, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC), func(string) (uint64, error) { return 1 << 30, nil })
			if err != nil {
				t.Fatal(err)
			}
			seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "cur-v2")

			binDir := t.TempDir()
			binPath := filepath.Join(binDir, "ohmynet")
			if err := os.WriteFile(binPath, []byte("ohmynet-current"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = os.Chmod(binDir, 0o700)
				_ = os.RemoveAll(binPath)
			})

			var releaseDir string
			var applyOpts ApplyOptions
			if tc.downgradeWithSnap {
				releaseDir, _ = buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.1.0", "linux_amd64", 1, CurrentPBMigration, "", []byte("ohmynet-v0.1.0"))
				applyOpts = ApplyOptions{
					FromDir:         releaseDir,
					Version:         "v0.1.0",
					AllowDowngrade:  true,
					RestoreSnapshot: oldSnap.ID,
				}
			} else {
				releaseDir, _ = buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.3.0", "linux_amd64", CurrentTrafficDBSchema, CurrentPBMigration, "", []byte("ohmynet-v0.3.0"))
				applyOpts = ApplyOptions{
					FromDir: releaseDir,
					Version: "v0.3.0",
				}
			}

			switch tc.failPhase {
			case "backup_bin":
				// 只读目录使 copyFileExact(ohmynet.prev.tmp) 失败。
				if err := os.Chmod(binDir, 0o500); err != nil {
					t.Fatal(err)
				}
			case "replace_bin":
				// 在临时替换路径 ohmynet.new 处放置非空目录，使备份旧二进制成功但 atomicReplaceBinary 失败。
				if err := os.MkdirAll(filepath.Join(binPath+".new", "blocker"), 0o700); err != nil {
					t.Fatal(err)
				}
			}

			startCalls := 0
			mgr := &fakeServiceManager{
				onStart: func() error {
					startCalls++
					if tc.failPhase == "start" && startCalls == 1 {
						return errors.New("simulated start failure")
					}
					return nil
				},
				onHealth: func(string) error {
					if tc.failPhase == "health" {
						return errors.New("simulated health failure")
					}
					return nil
				},
			}

			u := newTestUpdater(t, pub, dataDir, binPath, mgr)
			u.CurrentVersion = "v0.2.0"
			u.Now = func() time.Time { return time.Date(2026, 12, 15, 4, 0, 0, 0, time.UTC) }

			restoreCalls := 0
			u.restoreSnapshotFn = func(dir, sid string) (RestoreOutcome, error) {
				restoreCalls++
				if restoreCalls == 1 {
					switch tc.failPhase {
					case "requested_restore_unchanged":
						return RestoreDataUnchanged, errors.New("simulated pre-commit snapshot failure")
					case "requested_restore_unknown":
						return RestoreDataStateUnknown, errors.New("simulated unknown-state snapshot failure")
					case "requested_restore_committed":
						return RestoreDataCommitted, errors.New("simulated post-commit cleanup failure")
					}
				}
				if tc.failRollbackSnap && ((tc.downgradeWithSnap && restoreCalls == 2) || (!tc.downgradeWithSnap && restoreCalls == 1)) {
					return RestoreDataStateUnknown, errors.New("injected rollback restore error")
				}
				return restoreSnapshotLocked(dir, sid)
			}

			_, applyErr := u.Apply(context.Background(), applyOpts)
			if applyErr == nil {
				t.Fatalf("expected Apply error for %s", tc.name)
			}
			if !strings.Contains(applyErr.Error(), tc.wantErrContains) {
				t.Fatalf("Apply error %q does not contain %q", applyErr.Error(), tc.wantErrContains)
			}
			if restoreCalls != tc.wantRestoreCalls {
				t.Fatalf("restoreSnapshot calls = %d, want %d", restoreCalls, tc.wantRestoreCalls)
			}

			events := mgr.snapshotEvents()
			restartedOld := false
			if tc.failPhase == "start" || tc.failPhase == "health" {
				restartedOld = startCalls >= 2
			} else {
				restartedOld = len(events) > 0 && events[len(events)-1] == "start"
			}
			if restartedOld != tc.wantServiceRestart {
				t.Fatalf("service restarted = %v, want %v (events=%v)", restartedOld, tc.wantServiceRestart, events)
			}
		})
	}
}

func TestOrphanPreRestoreBackupsRefuseRecoveryAndPreserveData(t *testing.T) {
	t.Run("non_empty_pb_backup_without_journal_refuses_recovery_and_restore", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, 1, "snap-v1")
		snap, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 15, 5, 0, 0, 0, time.UTC), func(string) (uint64, error) { return 1 << 30, nil })
		if err != nil {
			t.Fatal(err)
		}
		// 模拟旧版本恢复中断：pb_data 移至 .pb_data.pre-restore 且无 journal。
		pbBackup := filepath.Join(dataDir, ".pb_data.pre-restore")
		if err := os.Rename(filepath.Join(dataDir, "pb_data"), pbBackup); err != nil {
			t.Fatal(err)
		}

		if err := RecoverRestoreJournal(dataDir, nil); err == nil || !strings.Contains(err.Error(), "refusing to start") {
			t.Fatalf("expected RecoverRestoreJournal refusal on orphan .pb_data.pre-restore, got: %v", err)
		}
		if err := RestoreSnapshot(dataDir, snap.ID); err == nil {
			t.Fatal("expected RestoreSnapshot to refuse when orphan .pb_data.pre-restore exists")
		}
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		binPath := filepath.Join(t.TempDir(), "ohmynet")
		if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}
		v2Dir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.2.0", "linux_amd64", CurrentTrafficDBSchema, CurrentPBMigration, "", []byte("ohmynet-v0.2.0"))
		mgr := &fakeServiceManager{}
		u := newTestUpdater(t, pub, dataDir, binPath, mgr)
		if _, err := u.Apply(context.Background(), ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"}); err == nil {
			t.Fatal("expected Updater.Apply to refuse when orphan .pb_data.pre-restore exists")
		}
		if len(mgr.snapshotEvents()) != 0 {
			t.Fatalf("Updater.Apply should refuse before stopping service on orphan backup, events=%v", mgr.snapshotEvents())
		}
		if !fileExists(filepath.Join(pbBackup, "data.db")) {
			t.Fatal("orphan .pb_data.pre-restore backup was deleted by RestoreSnapshot or Updater.Apply")
		}
		if fileExists(filepath.Join(dataDir, "pb_data")) {
			t.Fatal("pb_data should not be auto-created on orphan backup refusal")
		}
	})

	t.Run("non_empty_traffic_backup_without_journal_refuses_recovery", func(t *testing.T) {
		dataDir := t.TempDir()
		trafficBackup := filepath.Join(dataDir, ".traffic.pre-restore")
		if err := os.MkdirAll(trafficBackup, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(trafficBackup, "traffic.db"), []byte("legacy-traffic"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := RecoverRestoreJournal(dataDir, nil); err == nil || !strings.Contains(err.Error(), "refusing to start") {
			t.Fatalf("expected refusal on non-empty .traffic.pre-restore, got: %v", err)
		}
		if !fileExists(filepath.Join(trafficBackup, "traffic.db")) {
			t.Fatal("orphan .traffic.pre-restore backup must be preserved")
		}
	})

	t.Run("empty_traffic_backup_dir_without_journal_is_ignored", func(t *testing.T) {
		dataDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dataDir, ".traffic.pre-restore"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := RecoverRestoreJournal(dataDir, nil); err != nil {
			t.Fatalf("empty .traffic.pre-restore dir from pre-journal crash must not block startup, got: %v", err)
		}
	})
}

func TestUpdaterApplyUnchangedDataOnPreJournalRequestedRestoreFailure(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dataDir := t.TempDir()
	seedLabeledDatabases(t, dataDir, 1, "old-schema-1")
	oldSnap, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC), func(string) (uint64, error) { return 1 << 30, nil })
	if err != nil {
		t.Fatal(err)
	}
	// 删除快照内的 pb_data，使恢复在写入 journal 之前失败（数据完全未动）。
	if err := os.RemoveAll(filepath.Join(dataDir, SnapshotsDirName, oldSnap.ID, "pb_data")); err != nil {
		t.Fatal(err)
	}
	seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "cur-v2")

	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "ohmynet")
	if err := os.WriteFile(binPath, []byte("ohmynet-current"), 0o755); err != nil {
		t.Fatal(err)
	}
	releaseDir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.1.0", "linux_amd64", 1, CurrentPBMigration, "", []byte("ohmynet-v0.1.0"))
	mgr := &fakeServiceManager{}
	u := newTestUpdater(t, pub, dataDir, binPath, mgr)
	u.CurrentVersion = "v0.2.0"

	restoreCalls := 0
	u.restoreSnapshotFn = func(dir, sid string) (RestoreOutcome, error) {
		restoreCalls++
		if restoreCalls == 2 {
			return RestoreDataStateUnknown, errors.New("unexpected rollback restore on unchanged data")
		}
		return restoreSnapshotLocked(dir, sid)
	}

	_, applyErr := u.Apply(context.Background(), ApplyOptions{
		FromDir:         releaseDir,
		Version:         "v0.1.0",
		AllowDowngrade:  true,
		RestoreSnapshot: oldSnap.ID,
	})
	if applyErr == nil {
		t.Fatal("expected Apply to fail on corrupt requested snapshot")
	}
	if restoreCalls != 1 {
		t.Fatalf("expected only 1 restore attempt (skip rollback restore when data unchanged), got %d (err=%v)", restoreCalls, applyErr)
	}
	events := mgr.snapshotEvents()
	if len(events) == 0 || events[len(events)-1] != "start" {
		t.Fatalf("expected original service restarted when data was unchanged, events=%v", events)
	}
}

func TestRestoreJournalTempCleanupAndCommittedFsyncFailureSemantics(t *testing.T) {
	t.Cleanup(func() {
		afterJournalRenameSyncHook = nil
	})

	t.Run("removes_stale_journal_tmp_on_recovery", func(t *testing.T) {
		dataDir := t.TempDir()
		tmpPath := filepath.Join(dataDir, restoreJournalTmpFileName)
		if err := os.WriteFile(tmpPath, []byte(`{"partial":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := RecoverRestoreJournal(dataDir, nil); err != nil {
			t.Fatalf("RecoverRestoreJournal failed: %v", err)
		}
		if fileExists(tmpPath) {
			t.Fatal("stale .restore-journal.json.tmp should be removed during recovery")
		}
	})

	t.Run("committed_journal_rename_ok_then_fsync_fail_reports_committed_without_rollback", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, 1, "target-new")
		snap, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 15, 6, 0, 0, 0, time.UTC), func(string) (uint64, error) { return 1 << 30, nil })
		if err != nil {
			t.Fatal(err)
		}
		seedLabeledDatabases(t, dataDir, 2, "before-old")

		syncErr := errors.New("injected post-rename dir fsync failure")
		afterJournalRenameSyncHook = func(state string) error {
			if state == restoreStateCommitted {
				return syncErr
			}
			return nil
		}
		outcome, err := restoreSnapshotLocked(dataDir, snap.ID)
		afterJournalRenameSyncHook = nil

		if !errors.Is(err, syncErr) {
			t.Fatalf("expected injected fsync error, got: %v", err)
		}
		if outcome != RestoreDataCommitted {
			t.Fatalf("outcome = %v, want RestoreDataCommitted", outcome)
		}
		// 已提交的目标库不得被回滚，且 committed journal 保持待清理状态。
		gotTraffic, gotPB := readDatabaseLabels(t, dataDir)
		if gotTraffic != "target-new" || gotPB != "target-new" {
			t.Fatalf("committed databases must not be rolled back; got traffic=%q pb=%q", gotTraffic, gotPB)
		}
		if !HasRestoreJournal(dataDir) {
			t.Fatal("expected committed journal to remain for post-commit cleanup")
		}
		if err := RecoverRestoreJournal(dataDir, nil); err != nil {
			t.Fatalf("subsequent recovery should finish post-commit cleanup: %v", err)
		}
		if HasRestoreJournal(dataDir) {
			t.Fatal("committed journal should be cleaned up after recovery")
		}
		gotTraffic, gotPB = readDatabaseLabels(t, dataDir)
		if gotTraffic != "target-new" || gotPB != "target-new" {
			t.Fatalf("databases after cleanup recovery = (%q, %q), want target-new", gotTraffic, gotPB)
		}
	})
}

func TestUpdaterRollbackUsesIndependentStepTimeouts(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	dataDir := t.TempDir()
	seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "v1")
	snap, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 15, 7, 0, 0, 0, time.UTC), func(string) (uint64, error) { return 1 << 30, nil })
	if err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(t.TempDir(), "ohmynet")
	prevBinPath := binPath + ".prev"
	if err := os.WriteFile(binPath, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prevBinPath, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 让 Stop 耗尽自身的 RollbackStopTimeout，验证随后的锁等待与 Start 各自获得全新超时预算而非立即 DeadlineExceeded。
	var startCtxErr error
	mgr := &timeoutCheckingServiceMgr{
		onStop: func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		},
		onStart: func(ctx context.Context) error {
			startCtxErr = ctx.Err()
			return nil
		},
	}
	u := newTestUpdater(t, pub, dataDir, binPath, mgr)
	u.RollbackStopTimeout = 40 * time.Millisecond
	u.DataLockTimeout = 200 * time.Millisecond
	u.RollbackStartTimeout = 200 * time.Millisecond

	rbErr := u.rollback(true, prevBinPath, snap.ID, true, true)
	if rbErr == nil || !strings.Contains(rbErr.Error(), "stop failed service") {
		t.Fatalf("expected stop timeout error to be recorded, got: %v", rbErr)
	}
	if strings.Contains(rbErr.Error(), "acquire data directory lock") {
		t.Fatalf("lock acquisition should not fail due to exhausted stop context: %v", rbErr)
	}
	if startCtxErr != nil {
		t.Fatalf("Start received an already-expired context from Stop: %v", startCtxErr)
	}
}

type timeoutCheckingServiceMgr struct {
	onStop  func(context.Context) error
	onStart func(context.Context) error
}

func (m *timeoutCheckingServiceMgr) IsActive(context.Context) (bool, error) { return true, nil }
func (m *timeoutCheckingServiceMgr) Stop(ctx context.Context) error         { return m.onStop(ctx) }
func (m *timeoutCheckingServiceMgr) Start(ctx context.Context) error        { return m.onStart(ctx) }
func (m *timeoutCheckingServiceMgr) HealthCheck(context.Context, string, time.Duration) error {
	return nil
}

func TestRecoverCleansLeftoverRestoreStageAndReportsUnknownOnCorruptJournal(t *testing.T) {
	t.Run("cleans_restore_stage_dirs_without_journal_when_no_orphan_backups", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "live")
		pbStage := filepath.Join(dataDir, ".pb_data.restore-stage")
		trStage := filepath.Join(dataDir, ".traffic.restore-stage")
		if err := os.MkdirAll(pbStage, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pbStage, "data.db"), []byte("stage-copy"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(trStage, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(trStage, "traffic.db"), []byte("stage-copy"), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := RecoverRestoreJournal(dataDir, nil); err != nil {
			t.Fatalf("RecoverRestoreJournal: %v", err)
		}
		if fileExists(pbStage) || fileExists(trStage) {
			t.Fatalf("expected leftover restore-stage directories removed, pbStage=%v trStage=%v", fileExists(pbStage), fileExists(trStage))
		}
	})

	t.Run("restore_entry_corrupt_journal_returns_state_unknown", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "v1")
		snap, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), func(string) (uint64, error) { return 1 << 30, nil })
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataDir, RestoreJournalFileName), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		outcome, err := restoreSnapshotLocked(dataDir, snap.ID)
		if err == nil {
			t.Fatal("expected corrupt journal error")
		}
		if outcome != RestoreDataStateUnknown {
			t.Fatalf("expected RestoreDataStateUnknown when pending journal remains after recovery failure, got %v", outcome)
		}
	})

	t.Run("default_rollback_stop_timeout_covers_systemd_stop_grace_period", func(t *testing.T) {
		u := &Updater{}
		if got := u.rollbackStopTimeout(); got < 70*time.Second {
			t.Fatalf("default rollbackStopTimeout = %v, want >= 70s to exceed TimeoutStopSec=60s with headroom", got)
		}
	})

	t.Run("systemctl_commands_use_isolated_process_group", func(t *testing.T) {
		cmd := newSystemctlCmd(context.Background(), "stop", "ohmynet.service")
		if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setpgid {
			t.Fatalf("expected systemctl command to set SysProcAttr.Setpgid=true, got %+v", cmd.SysProcAttr)
		}
	})

	t.Run("cleans_empty_traffic_pre_restore_dir_and_preserves_non_empty", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "live")
		emptyPreRestore := filepath.Join(dataDir, ".traffic.pre-restore")
		if err := os.MkdirAll(emptyPreRestore, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := RecoverRestoreJournal(dataDir, nil); err != nil {
			t.Fatalf("RecoverRestoreJournal with empty .traffic.pre-restore: %v", err)
		}
		if fileExists(emptyPreRestore) {
			t.Fatalf("expected empty .traffic.pre-restore directory to be removed on recovery")
		}

		// 非空 .traffic.pre-restore 仍必须拒绝恢复并完整保留备份文件。
		if err := os.MkdirAll(emptyPreRestore, 0o700); err != nil {
			t.Fatal(err)
		}
		backupFile := filepath.Join(emptyPreRestore, "traffic.db")
		if err := os.WriteFile(backupFile, []byte("real-backup"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := RecoverRestoreJournal(dataDir, nil); err == nil {
			t.Fatalf("expected RecoverRestoreJournal to refuse non-empty .traffic.pre-restore without journal")
		}
		if !fileExists(backupFile) {
			t.Fatalf("non-empty .traffic.pre-restore backup file must not be deleted")
		}
	})
}

func TestUpdaterApplyContextCancelAfterStopAndAfterBinaryReplace(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v2Dir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.2.0", "linux_amd64", CurrentTrafficDBSchema, CurrentPBMigration, "", []byte("ohmynet-v0.2.0"))

	t.Run("cancel_after_service_stop_restores_active_service_without_swapping_binary", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "old-v1")
		binPath := filepath.Join(t.TempDir(), "ohmynet")
		if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		mgr := &fakeServiceManager{
			onStop: func() error {
				cancel()
				return nil
			},
		}
		u := newTestUpdater(t, pub, dataDir, binPath, mgr)
		_, err := u.Apply(ctx, ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled error after cancel following Stop, got: %v", err)
		}

		gotBin, rErr := os.ReadFile(binPath)
		if rErr != nil {
			t.Fatalf("read bin: %v", rErr)
		}
		if string(gotBin) != "ohmynet-v0.1.0" {
			t.Fatalf("binary must remain old version after cancel following Stop, got %q", string(gotBin))
		}

		events := mgr.snapshotEvents()
		if len(events) < 2 || events[0] != "stop" || events[len(events)-1] != "start" {
			t.Fatalf("active service must be restored after cancel following Stop, events=%v", events)
		}

		tLabel, pbLabel := readDatabaseLabels(t, dataDir)
		if tLabel != "old-v1" || pbLabel != "old-v1" {
			t.Fatalf("databases must remain intact, got traffic=%q pb=%q", tLabel, pbLabel)
		}
	})

	t.Run("cancel_after_service_stop_with_clean_db_restores_service_without_swapping_binary", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "old-v1")
		// 模拟服务干净退出后无残留 -wal 文件的场景：checkpointSQLiteIfWAL 不会执行 SQL，
		// Apply 自身必须在关键步骤检查 ctx.Err()，否则会继续替换二进制并返回成功。
		if err := checkpointSQLiteIfWAL(context.Background(), filepath.Join(dataDir, "traffic.db")); err != nil {
			t.Fatal(err)
		}
		if err := checkpointSQLiteIfWAL(context.Background(), filepath.Join(dataDir, "pb_data", "data.db")); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(filepath.Join(dataDir, "traffic.db-wal"))
		_ = os.Remove(filepath.Join(dataDir, "pb_data", "data.db-wal"))

		binPath := filepath.Join(t.TempDir(), "ohmynet")
		if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		mgr := &fakeServiceManager{
			onStop: func() error {
				cancel()
				return nil
			},
		}
		u := newTestUpdater(t, pub, dataDir, binPath, mgr)
		_, err := u.Apply(ctx, ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled error with clean DB after Stop cancel, got: %v", err)
		}
		gotBin, rErr := os.ReadFile(binPath)
		if rErr != nil {
			t.Fatalf("read bin: %v", rErr)
		}
		if string(gotBin) != "ohmynet-v0.1.0" {
			t.Fatalf("binary must remain old version, got %q", string(gotBin))
		}
		events := mgr.snapshotEvents()
		if len(events) < 2 || events[0] != "stop" || events[len(events)-1] != "start" {
			t.Fatalf("active service must be restored, events=%v", events)
		}
	})

	t.Run("cancel_during_stop_error_restores_active_service", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "old-v1")
		binPath := filepath.Join(t.TempDir(), "ohmynet")
		if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var mgr *fakeServiceManager
		mgr = &fakeServiceManager{
			onStop: func() error {
				mgr.setInactive(true)
				cancel()
				return context.Canceled
			},
		}
		u := newTestUpdater(t, pub, dataDir, binPath, mgr)
		_, err := u.Apply(ctx, ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled error, got: %v", err)
		}
		events := mgr.snapshotEvents()
		if len(events) < 2 || events[0] != "stop" || events[len(events)-1] != "start" {
			t.Fatalf("active service must be restored when Stop is canceled, events=%v", events)
		}
	})

	t.Run("stop_error_before_ctx_cancel_rechecks_restarts_and_records_outcome", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "old-v1")
		binPath := filepath.Join(t.TempDir(), "ohmynet")
		if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var mgr *fakeServiceManager
		mgr = &fakeServiceManager{
			onStop: func() error {
				// 模拟 systemctl stop 子进程先被信号杀死且 systemd 停服任务已使服务下线，
				// 而 Go 侧 ctx 在 5ms 后才被取消。
				mgr.setInactive(true)
				time.AfterFunc(5*time.Millisecond, cancel)
				return errors.New("systemctl stop ohmynet.service: signal: interrupt")
			},
		}
		u := newTestUpdater(t, pub, dataDir, binPath, mgr)
		_, err := u.Apply(ctx, ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
		if err == nil {
			t.Fatalf("expected error from Stop failure")
		}
		events := mgr.snapshotEvents()
		if len(events) < 2 || events[0] != "stop" || events[len(events)-1] != "start" {
			t.Fatalf("service stopped when Stop errored before ctx cancel must be restarted, events=%v", events)
		}
		st, sErr := ReadStatusFile(dataDir)
		if sErr != nil || st == nil {
			t.Fatalf("expected update-status.json recorded on Stop error: st=%+v err=%v", st, sErr)
		}
		if st.LastApplyResult != ApplyResultError || !strings.Contains(st.LastApplyError, "signal: interrupt") {
			t.Fatalf("unexpected apply status after Stop error: %+v", st)
		}
	})

	t.Run("stop_error_without_ctx_cancel_rechecks_restarts_when_stopped_and_records_outcome", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "old-v1")
		binPath := filepath.Join(t.TempDir(), "ohmynet")
		if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}

		var mgr *fakeServiceManager
		mgr = &fakeServiceManager{
			onStop: func() error {
				mgr.setInactive(true)
				return errors.New("systemctl stop timed out")
			},
		}
		u := newTestUpdater(t, pub, dataDir, binPath, mgr)
		_, err := u.Apply(context.Background(), ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
		if err == nil {
			t.Fatalf("expected Stop error")
		}
		events := mgr.snapshotEvents()
		if len(events) < 2 || events[0] != "stop" || events[len(events)-1] != "start" {
			t.Fatalf("originally-active service now stopped after Stop error must be restarted, events=%v", events)
		}
		st, sErr := ReadStatusFile(dataDir)
		if sErr != nil || st == nil || st.LastApplyResult != ApplyResultError {
			t.Fatalf("expected LastApplyResult=error recorded on Stop failure, st=%+v err=%v", st, sErr)
		}
	})

	t.Run("stop_error_when_still_active_unconditionally_starts_and_records_outcome", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "old-v1")
		binPath := filepath.Join(t.TempDir(), "ohmynet")
		if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}

		// 模拟 systemd 中 stop 任务仍在队列中（IsActive 此时仍为 true），
		// 若不无条件调用 Start，随后排队的 stop 执行仍会把服务停掉。
		mgr := &fakeServiceManager{
			onStop: func() error {
				return errors.New("systemctl stop interrupted while stop job queued")
			},
		}
		u := newTestUpdater(t, pub, dataDir, binPath, mgr)
		_, err := u.Apply(context.Background(), ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
		if err == nil {
			t.Fatalf("expected Stop error")
		}
		events := mgr.snapshotEvents()
		if len(events) < 2 || events[0] != "stop" || events[len(events)-1] != "start" {
			t.Fatalf("originally-active service must unconditionally call Start on Stop error to override any queued stop job, events=%v", events)
		}
		st, sErr := ReadStatusFile(dataDir)
		if sErr != nil || st == nil || st.LastApplyResult != ApplyResultError {
			t.Fatalf("expected LastApplyResult=error recorded on Stop failure, st=%+v err=%v", st, sErr)
		}
	})

	t.Run("cancel_after_service_stop_keeps_inactive_service_stopped", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "old-v1")
		binPath := filepath.Join(t.TempDir(), "ohmynet")
		if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		mgr := &fakeServiceManager{
			inactive: true,
			onStop: func() error {
				cancel()
				return nil
			},
		}
		u := newTestUpdater(t, pub, dataDir, binPath, mgr)
		_, err := u.Apply(ctx, ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled error, got: %v", err)
		}
		for _, ev := range mgr.snapshotEvents() {
			if ev == "start" {
				t.Fatalf("originally-stopped service must not be started after cancel, events=%v", mgr.snapshotEvents())
			}
		}
	})

	t.Run("cancel_after_binary_replace_rolls_back_binary_data_and_restores_service", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "old-v1")
		binPath := filepath.Join(t.TempDir(), "ohmynet")
		if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		startCalls := 0
		sawNewBin := false
		mgr := &fakeServiceManager{
			onStart: func() error {
				startCalls++
				if startCalls == 1 {
					// 首次 Start 时二进制已完成替换；模拟新版本已动过库同时收到取消信号。
					raw, rErr := os.ReadFile(binPath)
					if rErr == nil && string(raw) == "ohmynet-v0.2.0" {
						sawNewBin = true
					}
					seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "mutated-v2")
					cancel()
				}
				return nil
			},
		}
		u := newTestUpdater(t, pub, dataDir, binPath, mgr)
		_, err := u.Apply(ctx, ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
		if !sawNewBin {
			t.Fatalf("expected binary to be replaced before first Start")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled error after cancel following binary replace, got: %v", err)
		}

		gotBin, rErr := os.ReadFile(binPath)
		if rErr != nil {
			t.Fatalf("read bin after rollback: %v", rErr)
		}
		if string(gotBin) != "ohmynet-v0.1.0" {
			t.Fatalf("binary must be rolled back to old version, got %q", string(gotBin))
		}

		tLabel, pbLabel := readDatabaseLabels(t, dataDir)
		if tLabel != "old-v1" || pbLabel != "old-v1" {
			t.Fatalf("databases must be rolled back to pre-update snapshot, got traffic=%q pb=%q", tLabel, pbLabel)
		}

		events := mgr.snapshotEvents()
		if len(events) < 4 || events[len(events)-2] != "stop" || events[len(events)-1] != "start" {
			t.Fatalf("expected rollback stop + start to restore active service, events=%v", events)
		}

		st, sErr := ReadStatusFile(dataDir)
		if sErr != nil {
			t.Fatalf("read status file: %v", sErr)
		}
		if st.LastApplyResult != ApplyResultRolledBack {
			t.Fatalf("expected LastApplyResult=%q, got %q", ApplyResultRolledBack, st.LastApplyResult)
		}
	})

	t.Run("cancel_during_health_check_rolls_back_binary_data_and_restores_service", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "old-v1")
		binPath := filepath.Join(t.TempDir(), "ohmynet")
		if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		startCalls := 0
		mgr := &fakeServiceManager{
			onStart: func() error {
				startCalls++
				if startCalls == 1 {
					seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "mutated-v2-health")
				}
				return nil
			},
			onHealth: func(string) error {
				cancel()
				return context.Canceled
			},
		}
		u := newTestUpdater(t, pub, dataDir, binPath, mgr)
		_, err := u.Apply(ctx, ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled error, got: %v", err)
		}

		gotBin, rErr := os.ReadFile(binPath)
		if rErr != nil {
			t.Fatalf("read bin: %v", rErr)
		}
		if string(gotBin) != "ohmynet-v0.1.0" {
			t.Fatalf("binary must be rolled back, got %q", string(gotBin))
		}

		tLabel, pbLabel := readDatabaseLabels(t, dataDir)
		if tLabel != "old-v1" || pbLabel != "old-v1" {
			t.Fatalf("databases must be rolled back, got traffic=%q pb=%q", tLabel, pbLabel)
		}
		events := mgr.snapshotEvents()
		if len(events) < 5 || events[len(events)-2] != "stop" || events[len(events)-1] != "start" {
			t.Fatalf("expected rollback stop + start after health cancel, events=%v", events)
		}
	})

	t.Run("cancel_simultaneous_with_health_check_success_commits_upgrade", func(t *testing.T) {
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "old-v1")
		binPath := filepath.Join(t.TempDir(), "ohmynet")
		if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		startCalls := 0
		mgr := &fakeServiceManager{
			onStart: func() error {
				startCalls++
				if startCalls == 1 {
					seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "committed-v2")
				}
				return nil
			},
			onHealth: func(string) error {
				// 模拟健康检查已通过的同一瞬间收到取消信号：通过即视为提交点，不得回滚新版本数据。
				cancel()
				return nil
			},
		}
		u := newTestUpdater(t, pub, dataDir, binPath, mgr)
		res, err := u.Apply(ctx, ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
		if err != nil {
			t.Fatalf("upgrade whose HealthCheck already succeeded must NOT be rolled back on simultaneous cancel, got: %v", err)
		}
		if res == nil || res.Outcome != ApplyResultOK {
			t.Fatalf("expected ApplyResultOK, got %+v", res)
		}
		gotBin, rErr := os.ReadFile(binPath)
		if rErr != nil {
			t.Fatal(rErr)
		}
		if string(gotBin) != "ohmynet-v0.2.0" {
			t.Fatalf("binary must remain committed v0.2.0, got %q", string(gotBin))
		}
		tLabel, pbLabel := readDatabaseLabels(t, dataDir)
		if tLabel != "committed-v2" || pbLabel != "committed-v2" {
			t.Fatalf("new version data must be preserved after HealthCheck succeeded, got traffic=%q pb=%q", tLabel, pbLabel)
		}
	})
}

func TestUpdaterCheckAndApplyCancelDuringDownload(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v2Dir, manifest := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.2.0", "linux_amd64", CurrentTrafficDBSchema, CurrentPBMigration, "", []byte("ohmynet-v0.2.0"))

	manifestName := "manifest-linux_amd64.json"
	rawManifest, err := os.ReadFile(filepath.Join(v2Dir, manifestName))
	if err != nil {
		t.Fatal(err)
	}
	rawSig, err := os.ReadFile(filepath.Join(v2Dir, manifestName+".sig"))
	if err != nil {
		t.Fatal(err)
	}
	rawArchive, err := os.ReadFile(filepath.Join(v2Dir, manifest.Asset))
	if err != nil {
		t.Fatal(err)
	}

	var (
		stallMu        sync.Mutex
		stallPath      string
		stallEnteredCh chan struct{}
		stallReleaseCh chan struct{}
		stallSignaled  atomic.Bool
	)
	setStall := func(path string) (entered chan struct{}, release chan struct{}) {
		entered = make(chan struct{})
		release = make(chan struct{})
		stallSignaled.Store(false)
		stallMu.Lock()
		stallPath = path
		stallEnteredCh = entered
		stallReleaseCh = release
		stallMu.Unlock()
		return entered, release
	}
	clearStall := func() {
		stallMu.Lock()
		stallPath = ""
		stallEnteredCh = nil
		stallReleaseCh = nil
		stallMu.Unlock()
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stallMu.Lock()
		sp, entered, release := stallPath, stallEnteredCh, stallReleaseCh
		stallMu.Unlock()
		if sp != "" && strings.HasSuffix(r.URL.Path, sp) {
			if stallSignaled.CompareAndSwap(false, true) && entered != nil {
				close(entered)
			}
			select {
			case <-r.Context().Done():
				return
			case <-release:
			}
		}

		switch r.URL.Path {
		case "/repos/Derrors/ohmynet/releases/latest":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tag_name":"v0.2.0"}`))
		case "/Derrors/ohmynet/releases/download/v0.2.0/" + manifestName:
			_, _ = w.Write(rawManifest)
		case "/Derrors/ohmynet/releases/download/v0.2.0/" + manifestName + ".sig":
			_, _ = w.Write(rawSig)
		case "/Derrors/ohmynet/releases/download/v0.2.0/" + manifest.Asset:
			_, _ = w.Write(rawArchive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	makeOnlineUpdater := func(t *testing.T) *Updater {
		t.Helper()
		dataDir := t.TempDir()
		seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "old-v1")
		binPath := filepath.Join(t.TempDir(), "ohmynet")
		if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
			t.Fatal(err)
		}
		u := newTestUpdater(t, pub, dataDir, binPath, &fakeServiceManager{})
		u.GitHubAPIBase = srv.URL
		u.GitHubReleaseBase = srv.URL
		u.ValidateURLFn = func(string) error { return nil }
		u.HTTPClient = srv.Client()
		return u
	}

	runUpdateCmdWith := func(u *Updater, ctx context.Context, args ...string) error {
		cmd := newCommand(nil, func(_, _, envFile, _ string) (*Updater, error) {
			if envFile != "" {
				u.EnvFile = envFile
			}
			return u, nil
		})
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		return cmd.ExecuteContext(ctx)
	}

	autoEnvFile := filepath.Join(t.TempDir(), "ohmynet.env")
	if err := os.WriteFile(autoEnvFile, []byte("OHMYNET_UPDATE_POLICY=auto\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. 对照：不取消 ctx 时，update check、update apply 与 update run (policy=auto) 均成功返回 nil。
	if err := runUpdateCmdWith(makeOnlineUpdater(t), context.Background(), "check"); err != nil {
		t.Fatalf("update check control run with live ctx must succeed, err=%v", err)
	}
	if err := runUpdateCmdWith(makeOnlineUpdater(t), context.Background(), "apply", "--version", "v0.2.0"); err != nil {
		t.Fatalf("update apply control run with live ctx must succeed, err=%v", err)
	}
	uLiveRun := makeOnlineUpdater(t)
	if err := runUpdateCmdWith(uLiveRun, context.Background(), "--env-file", autoEnvFile, "run"); err != nil {
		t.Fatalf("update run (policy=auto) control run with live ctx must succeed, err=%v", err)
	}
	gotRunBin, err := os.ReadFile(uLiveRun.BinPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotRunBin) != "ohmynet-v0.2.0" {
		t.Fatalf("update run (policy=auto) control run did not apply v0.2.0 binary, got %q", string(gotRunBin))
	}

	// 2. update check 在下载 manifest 过程中取消 ctx，必须返回 context.Canceled。
	entered, release := setStall("/" + manifestName)
	checkCtx, cancelCheck := context.WithCancel(context.Background())
	defer cancelCheck()
	uCancelCheck := makeOnlineUpdater(t)
	checkErrCh := make(chan error, 1)
	go func() {
		checkErrCh <- runUpdateCmdWith(uCancelCheck, checkCtx, "check")
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("timed out waiting for update check manifest download")
	}
	cancelCheck()
	select {
	case cErr := <-checkErrCh:
		close(release)
		if !errors.Is(cErr, context.Canceled) {
			t.Fatalf("update check canceled during manifest download must return context.Canceled, got: %v", cErr)
		}
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("timed out waiting for update check to abort on ctx cancel")
	}
	clearStall()

	// 3. update apply 在下载归档过程中取消 ctx，必须返回 context.Canceled。
	entered, release = setStall("/" + manifest.Asset)
	applyCtx, cancelApply := context.WithCancel(context.Background())
	defer cancelApply()
	uCancelApply := makeOnlineUpdater(t)
	applyErrCh := make(chan error, 1)
	go func() {
		applyErrCh <- runUpdateCmdWith(uCancelApply, applyCtx, "apply", "--version", "v0.2.0")
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("timed out waiting for update apply archive download")
	}
	cancelApply()
	select {
	case aErr := <-applyErrCh:
		close(release)
		if !errors.Is(aErr, context.Canceled) {
			t.Fatalf("update apply canceled during archive download must return context.Canceled, got: %v", aErr)
		}
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("timed out waiting for update apply to abort on ctx cancel")
	}
	clearStall()

	// 4. update run (policy=auto) 在完成检查后进入自动下载归档期间取消 ctx，必须返回 context.Canceled 且不替换二进制。
	entered, release = setStall("/" + manifest.Asset)
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	uCancelRun := makeOnlineUpdater(t)
	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- runUpdateCmdWith(uCancelRun, runCtx, "--env-file", autoEnvFile, "run")
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("timed out waiting for update run auto-apply archive download")
	}
	cancelRun()
	select {
	case rErr := <-runErrCh:
		close(release)
		if !errors.Is(rErr, context.Canceled) {
			t.Fatalf("update run (policy=auto) canceled during archive download must return context.Canceled, got: %v", rErr)
		}
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("timed out waiting for update run to abort on ctx cancel")
	}
	clearStall()
	gotCancelRunBin, err := os.ReadFile(uCancelRun.BinPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCancelRunBin) != "ohmynet-v0.1.0" {
		t.Fatalf("canceled update run must not replace binary, got %q", string(gotCancelRunBin))
	}
}

func TestUpdaterApplyAbortsAndRecordsErrorWhenIsActiveFails(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v2Dir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.2.0", "linux_amd64", CurrentTrafficDBSchema, CurrentPBMigration, "", []byte("ohmynet-v0.2.0"))

	dataDir := t.TempDir()
	seedLabeledDatabases(t, dataDir, CurrentTrafficDBSchema, "old-v1")
	binPath := filepath.Join(t.TempDir(), "ohmynet")
	if err := os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755); err != nil {
		t.Fatal(err)
	}

	mgr := &fakeServiceManager{
		onIsActive: func() (bool, error) {
			return false, errors.New("systemctl is-active ohmynet.service: dbus connection failed")
		},
	}
	u := newTestUpdater(t, pub, dataDir, binPath, mgr)
	_, err := u.Apply(context.Background(), ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
	if err == nil || !strings.Contains(err.Error(), "dbus connection failed") {
		t.Fatalf("expected Apply to abort with IsActive error, got: %v", err)
	}
	if events := mgr.snapshotEvents(); len(events) != 0 {
		t.Fatalf("Apply must abort before calling Stop/Start when IsActive fails, events=%v", events)
	}
	gotBin, rErr := os.ReadFile(binPath)
	if rErr != nil {
		t.Fatal(rErr)
	}
	if string(gotBin) != "ohmynet-v0.1.0" {
		t.Fatalf("binary must remain untouched on IsActive error, got %q", string(gotBin))
	}
	st, sErr := ReadStatusFile(dataDir)
	if sErr != nil || st == nil {
		t.Fatalf("expected update-status.json recorded on IsActive error, st=%+v err=%v", st, sErr)
	}
	if st.LastApplyResult != ApplyResultError || !strings.Contains(st.LastApplyError, "dbus connection failed") {
		t.Fatalf("unexpected apply status after IsActive failure: %+v", st)
	}
}

func TestSystemdServiceManagerIsActiveExitCodes(t *testing.T) {
	// 注意：使用 t.Setenv 修改 PATH，故不可 t.Parallel()。
	for _, tc := range []struct {
		name       string
		script     string
		wantActive bool
		wantErr    bool
	}{
		{name: "exit_0_active", script: "#!/bin/sh\necho active\nexit 0\n", wantActive: true, wantErr: false},
		{name: "exit_0_reloading", script: "#!/bin/sh\necho reloading\nexit 0\n", wantActive: true, wantErr: false},
		{name: "exit_3_activating", script: "#!/bin/sh\necho activating\nexit 3\n", wantActive: true, wantErr: false},
		{name: "exit_3_reloading", script: "#!/bin/sh\necho reloading\nexit 3\n", wantActive: true, wantErr: false},
		{name: "exit_3_inactive", script: "#!/bin/sh\necho inactive\nexit 3\n", wantActive: false, wantErr: false},
		{name: "exit_3_failed", script: "#!/bin/sh\necho failed\nexit 3\n", wantActive: false, wantErr: false},
		{name: "exit_3_deactivating", script: "#!/bin/sh\necho deactivating\nexit 3\n", wantActive: false, wantErr: false},
		{name: "exit_3_unknown_state_error", script: "#!/bin/sh\necho maintenance\nexit 3\n", wantActive: false, wantErr: true},
		{name: "exit_3_empty_stdout_error", script: "#!/bin/sh\nexit 3\n", wantActive: false, wantErr: true},
		{name: "exit_1_dbus_error", script: "#!/bin/sh\necho 'Failed to connect to bus' >&2\nexit 1\n", wantActive: false, wantErr: true},
		{name: "exit_4_error", script: "#!/bin/sh\nexit 4\n", wantActive: false, wantErr: true},
		{name: "killed_by_signal_error", script: "#!/bin/sh\nkill -INT $$\n", wantActive: false, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubDir := t.TempDir()
			stubPath := filepath.Join(stubDir, "systemctl")
			if err := os.WriteFile(stubPath, []byte(tc.script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))

			mgr := &SystemdServiceManager{UnitName: "ohmynet.service"}
			active, err := mgr.IsActive(context.Background())
			if tc.wantErr {
				if err == nil {
					t.Fatalf("%s: expected error from IsActive, got active=%v err=<nil>", tc.name, active)
				}
				return
			}
			if err != nil || active != tc.wantActive {
				t.Fatalf("%s: got (active=%v, err=%v), want (active=%v, err=<nil>)", tc.name, active, err, tc.wantActive)
			}
		})
	}
}
