package server_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Derrors/ohmynet/internal/core/datalock"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/core/update"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "modernc.org/sqlite"
)

// TestServeStartupDataLockAndRestoreJournalRecovery 验证 serve 启动时的两项关键保护：
// 1. 数据目录锁被占用时拒绝启动，不新建空 pb_data；
// 2. 检测到中断的快照恢复 journal 时，在 Bootstrap 打开 pb_data 之前完成一致恢复，绝不以空库启动；
// 3. 检测到损坏或无法判定的 journal 时拒绝启动，给出可操作报错且不新建空 pb_data。
func TestServeStartupDataLockAndRestoreJournalRecovery(t *testing.T) {
	t.Parallel()

	t.Run("refuses_start_when_data_dir_locked", func(t *testing.T) {
		t.Parallel()
		dataDir := t.TempDir()
		release, err := datalock.Acquire(dataDir)
		if err != nil {
			t.Fatalf("acquire lock: %v", err)
		}
		defer release()

		args := []string{"--dir", dataDir, "serve", "--http", "127.0.0.1:0"}
		rt := server.NewRuntime(args, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		err = rt.Execute(args)
		if !errors.Is(err, datalock.ErrLocked) {
			t.Fatalf("expected datalock.ErrLocked, got: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(dataDir, "pb_data")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("pb_data must not be created when data dir is locked; stat err=%v", statErr)
		}
	})

	t.Run("recovers_interrupted_restore_journal_before_bootstrap", func(t *testing.T) {
		t.Parallel()
		dataDir := t.TempDir()
		pbDir := filepath.Join(dataDir, "pb_data")

		// 先用模板库在 pb_data 中写入真实用户记录，并写入带版本标记的 traffic.db。
		app := pbtest.NewAppAt(t, pbDir)
		usersCol, err := app.FindCollectionByNameOrId(migrations.CollectionUsers)
		if err != nil {
			t.Fatal(err)
		}
		rec := core.NewRecord(usersCol)
		rec.SetEmail("recovered-admin@example.com")
		rec.SetPassword("StrongPass123!")
		rec.Set("role", "admin")
		if err := app.Save(rec); err != nil {
			t.Fatal(err)
		}
		if err := app.ClearBootstrap(); err != nil {
			t.Fatal(err)
		}

		tdbPath := filepath.Join(dataDir, "traffic.db")
		tdb, err := sql.Open("sqlite", "file:"+filepath.ToSlash(tdbPath))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tdb.Exec("PRAGMA user_version = 2; CREATE TABLE marker(v TEXT); INSERT INTO marker VALUES ('before-crash');"); err != nil {
			_ = tdb.Close()
			t.Fatal(err)
		}
		_ = tdb.Close()

		// 创建一份基准快照，随后人工构造「已将 live pb_data 与 traffic.db 移至备份、尚未 promote」的崩溃现场。
		snap, err := update.CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC), func(string) (uint64, error) { return 1 << 30, nil })
		if err != nil {
			t.Fatalf("CreateSnapshot: %v", err)
		}

		pbBackup := filepath.Join(dataDir, ".pb_data.pre-restore")
		trafficBackupDir := filepath.Join(dataDir, ".traffic.pre-restore")
		if err := os.MkdirAll(trafficBackupDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(pbDir, pbBackup); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tdbPath, filepath.Join(trafficBackupDir, "traffic.db")); err != nil {
			t.Fatal(err)
		}
		// 写入 prepared 态 journal（与 RestoreSnapshot 崩溃在移走 live 两库之后完全一致）。
		journalBytes, err := json.Marshal(map[string]any{
			"version":              1,
			"state":                "prepared",
			"snapshot_id":          snap.ID,
			"has_snapshot_traffic": true,
			"has_snapshot_pb":      true,
			"had_live_traffic":     true,
			"live_traffic_files":   []string{""},
			"staged_traffic_files": []string{""},
			"had_live_pb":          true,
			"created_at":           time.Date(2026, 12, 15, 2, 1, 0, 0, time.UTC).Format(time.RFC3339),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataDir, ".restore-journal.json"), journalBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		// 启动 serve：OnServe 钩子在真正监听端口前中止，以验证 Bootstrap 之前已完成恢复且没有以空库启动。
		sentinelStop := errors.New("stop-after-startup-recovery-check")
		var recoveredUserFound bool

		args := []string{"--dir", dataDir, "serve", "--http", "127.0.0.1:0"}
		rt := server.NewRuntime(args, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		rt.App.OnServe().BindFunc(func(se *core.ServeEvent) error {
			u, fErr := se.App.FindAuthRecordByEmail(migrations.CollectionUsers, "recovered-admin@example.com")
			if fErr == nil && u != nil {
				recoveredUserFound = true
			}
			return sentinelStop
		})

		err = rt.Execute(args)
		if !errors.Is(err, sentinelStop) {
			t.Fatalf("expected sentinelStop after recovery, got: %v", err)
		}
		if !recoveredUserFound {
			t.Fatalf("expected recovered user record in pb_data; serve appears to have opened an empty database")
		}
		if update.HasRestoreJournal(dataDir) {
			t.Fatalf("expected restore journal to be removed after serve startup recovery")
		}

		// 同时验证 traffic.db 已恢复为与 pb_data 同一侧的内容。
		checkDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(tdbPath)+"?mode=ro")
		if err != nil {
			t.Fatalf("open recovered traffic.db: %v", err)
		}
		defer func() { _ = checkDB.Close() }()
		var marker string
		if err := checkDB.QueryRow("SELECT v FROM marker LIMIT 1").Scan(&marker); err != nil {
			t.Fatalf("query traffic.db marker: %v", err)
		}
		if marker != "before-crash" {
			t.Fatalf("traffic.db marker = %q, want %q", marker, "before-crash")
		}
	})

	t.Run("refuses_start_on_corrupt_journal_without_creating_empty_pb_data", func(t *testing.T) {
		t.Parallel()
		dataDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dataDir, ".restore-journal.json"), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}

		args := []string{"--dir", dataDir, "serve", "--http", "127.0.0.1:0"}
		rt := server.NewRuntime(args, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		err := rt.Execute(args)
		if err == nil || !strings.Contains(err.Error(), "recover interrupted snapshot restore") {
			t.Fatalf("expected restore recovery error on corrupt journal, got: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(dataDir, "pb_data")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("pb_data must not be created when journal recovery fails; stat err=%v", statErr)
		}
	})

	t.Run("refuses_start_on_orphan_pre_restore_backup_without_journal", func(t *testing.T) {
		t.Parallel()
		dataDir := t.TempDir()
		pbBackup := filepath.Join(dataDir, ".pb_data.pre-restore")
		if err := os.MkdirAll(pbBackup, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pbBackup, "data.db"), []byte("legacy-pb-backup"), 0o600); err != nil {
			t.Fatal(err)
		}

		args := []string{"--dir", dataDir, "serve", "--http", "127.0.0.1:0"}
		rt := server.NewRuntime(args, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		sentinelServed := errors.New("unexpected-serve-started")
		rt.App.OnServe().BindFunc(func(_ *core.ServeEvent) error {
			return sentinelServed
		})
		err := rt.Execute(args)
		if err == nil || !strings.Contains(err.Error(), "recover interrupted snapshot restore") {
			t.Fatalf("expected serve to refuse start on orphan .pb_data.pre-restore backup, got: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(dataDir, "pb_data")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("pb_data must not be created when orphan backup exists; stat err=%v", statErr)
		}
		if _, statErr := os.Stat(filepath.Join(pbBackup, "data.db")); statErr != nil {
			t.Fatalf("orphan .pb_data.pre-restore backup must remain untouched; stat err=%v", statErr)
		}
	})

	t.Run("superuser_subcommand_holds_datalock_and_refuses_orphan_backup", func(t *testing.T) {
		t.Parallel()
		dataDir := t.TempDir()
		release, err := datalock.Acquire(dataDir)
		if err != nil {
			t.Fatalf("acquire lock: %v", err)
		}
		defer release()

		args := []string{"--dir", dataDir, "superuser", "upsert", "admin@example.com", "StrongPass123!"}
		rt := server.NewRuntime(args, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		err = rt.Execute(args)
		if !errors.Is(err, datalock.ErrLocked) {
			t.Fatalf("expected datalock.ErrLocked for superuser while lock held, got: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(dataDir, "pb_data")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("pb_data must not be created when superuser sees held lock; stat err=%v", statErr)
		}

		release()
		pbBackup := filepath.Join(dataDir, ".pb_data.pre-restore")
		if err := os.MkdirAll(pbBackup, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pbBackup, "data.db"), []byte("legacy"), 0o600); err != nil {
			t.Fatal(err)
		}
		rt2 := server.NewRuntime(args, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		err = rt2.Execute(args)
		if err == nil || !strings.Contains(err.Error(), "pre-restore") {
			t.Fatalf("expected superuser to refuse on orphan pre-restore backup, got: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(dataDir, "pb_data")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("pb_data must not be created when superuser sees orphan backup; stat err=%v", statErr)
		}
	})
}
