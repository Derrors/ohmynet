package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/datalock"
)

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

	tdb, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dataDir, "traffic.db")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tdb.Exec(fmt.Sprintf("PRAGMA user_version = %d; CREATE TABLE marker(v TEXT); INSERT INTO marker VALUES (?);", trafficSchema), label); err != nil {
		_ = tdb.Close()
		t.Fatal(err)
	}
	_ = tdb.Close()

	pdb, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dataDir, "pb_data", "data.db")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pdb.Exec(`
		CREATE TABLE _migrations (file TEXT PRIMARY KEY, applied INTEGER);
		INSERT INTO _migrations VALUES ('1700000016_m7_mihomo_sample_interval.go', 1);
		CREATE TABLE marker(v TEXT);
		INSERT INTO marker VALUES (?);
	`, label); err != nil {
		_ = pdb.Close()
		t.Fatal(err)
	}
	_ = pdb.Close()
}

func readDatabaseLabels(t *testing.T, dataDir string) (trafficLabel, pbLabel string) {
	t.Helper()
	tdb, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dataDir, "traffic.db"))+"?mode=ro")
	if err != nil {
		t.Fatalf("open traffic.db: %v", err)
	}
	defer func() { _ = tdb.Close() }()
	if err := tdb.QueryRow("SELECT v FROM marker LIMIT 1").Scan(&trafficLabel); err != nil {
		t.Fatalf("read traffic.db marker: %v", err)
	}

	pdb, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dataDir, "pb_data", "data.db"))+"?mode=ro")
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
	uFlow.restoreSnapshotFn = func(dir, sid string) error {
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
			// 先写入目标快照数据（label="new"）并创建快照。
			seedLabeledDatabases(t, dataDir, 1, "new")
			snap, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC), func(string) (uint64, error) { return 1 << 30, nil })
			if err != nil {
				t.Fatalf("create snapshot: %v", err)
			}
			// 再把当前主库改写为 label="old"，模拟准备恢复快照。
			seedLabeledDatabases(t, dataDir, 2, "old")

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
		if err := writeRestoreJournal(dirMissing, j); err != nil {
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
		if err := writeRestoreJournal(dirCommittedMissing, j2); err != nil {
			t.Fatal(err)
		}
		if err := RecoverRestoreJournal(dirCommittedMissing, nil); err == nil || !strings.Contains(err.Error(), "refusing to start") {
			t.Fatalf("expected refusal when committed pb_data missing, got: %v", err)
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
			name:               "requested_restore_fail_propagates_rollback_restore_error",
			downgradeWithSnap:  true,
			failPhase:          "requested_restore",
			failRollbackSnap:   true,
			wantRestoreCalls:   2,
			wantErrContains:    "injected rollback restore error",
			wantServiceRestart: false,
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
			u.restoreSnapshotFn = func(dir, sid string) error {
				restoreCalls++
				if tc.failPhase == "requested_restore" && restoreCalls == 1 {
					return errors.New("simulated requested snapshot failure")
				}
				if tc.failRollbackSnap && ((tc.downgradeWithSnap && restoreCalls == 2) || (!tc.downgradeWithSnap && restoreCalls == 1)) {
					return errors.New("injected rollback restore error")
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
