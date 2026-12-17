package server_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/core/datalock"
	"github.com/Derrors/ohmynet/internal/core/server"
	"github.com/Derrors/ohmynet/internal/core/update"
	"github.com/Derrors/ohmynet/internal/testutil/pbtest"
	"github.com/Derrors/ohmynet/internal/traffic/importer"
	_ "github.com/Derrors/ohmynet/migrations"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/spf13/cobra"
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
		usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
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
		releaseSnapLock, err := datalock.Acquire(dataDir)
		if err != nil {
			t.Fatalf("acquire datalock for snapshot: %v", err)
		}
		snap, err := update.CreateSnapshotLocked(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC), func(string) (uint64, error) { return 1 << 30, nil })
		releaseSnapLock()
		if err != nil {
			t.Fatalf("CreateSnapshotLocked: %v", err)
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
			u, fErr := se.App.FindAuthRecordByEmail(collections.CollectionUsers, "recovered-admin@example.com")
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

// TestRuntimeExecuteWaitsForNonBootstrapCommandCleanupOnSignal 验证未走 Bootstrap 的子命令（如 update）
// 在收到首个中断信号时会等待命令完成回滚清理并返回非零错误，收到第二个信号时允许强制退出并返回非零错误。
func TestRuntimeExecuteWaitsForNonBootstrapCommandCleanupOnSignal(t *testing.T) {
	t.Run("first_signal_waits_for_cleanup_and_returns_error", func(t *testing.T) {
		dataDir := t.TempDir()
		args := []string{"--dir", dataDir, "update", "test-wait-cleanup"}
		rt := server.NewRuntime(args, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		updateCmd, _, err := rt.RootCmd.Find([]string{"update"})
		if err != nil || updateCmd == nil {
			t.Fatalf("find update command: %v", err)
		}

		startedCh := make(chan struct{})
		canceledCh := make(chan struct{})
		releaseCleanupCh := make(chan struct{})
		var cleanupDone atomic.Bool
		sentinelRollbackErr := errors.New("rolled back after signal cancel")

		updateCmd.AddCommand(&cobra.Command{
			Use:          "test-wait-cleanup",
			SilenceUsage: true,
			RunE: func(cmd *cobra.Command, _ []string) error {
				close(startedCh)
				<-cmd.Context().Done()
				close(canceledCh)
				<-releaseCleanupCh
				cleanupDone.Store(true)
				return sentinelRollbackErr
			},
		})

		errCh := make(chan error, 1)
		go func() {
			errCh <- rt.Execute(args)
		}()

		select {
		case <-startedCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for subcommand start")
		}

		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatalf("send first SIGTERM: %v", err)
		}

		select {
		case <-canceledCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for command context cancellation")
		}

		// 清理尚未完成前，Execute 绝不能提前返回 nil。
		select {
		case earlyErr := <-errCh:
			close(releaseCleanupCh)
			t.Fatalf("Execute returned prematurely before cleanup finished: err=%v, cleanupDone=%v", earlyErr, cleanupDone.Load())
		case <-time.After(60 * time.Millisecond):
		}

		close(releaseCleanupCh)
		select {
		case execErr := <-errCh:
			if !cleanupDone.Load() {
				t.Fatalf("expected cleanup to complete before Execute returned")
			}
			if !errors.Is(execErr, sentinelRollbackErr) {
				t.Fatalf("expected Execute to return rollback error %v, got: %v", sentinelRollbackErr, execErr)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for Execute to finish after cleanup")
		}
	})

	t.Run("first_signal_preserves_command_nil_return_when_command_succeeded", func(t *testing.T) {
		dataDir := t.TempDir()
		args := []string{"--dir", dataDir, "update", "test-nil-after-signal"}
		rt := server.NewRuntime(args, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		updateCmd, _, err := rt.RootCmd.Find([]string{"update"})
		if err != nil || updateCmd == nil {
			t.Fatalf("find update command: %v", err)
		}

		startedCh := make(chan struct{})
		updateCmd.AddCommand(&cobra.Command{
			Use:          "test-nil-after-signal",
			SilenceUsage: true,
			RunE: func(cmd *cobra.Command, _ []string) error {
				close(startedCh)
				<-cmd.Context().Done()
				// 模拟命令在信号到达前刚好完成并返回 nil：Execute 不得覆盖为失败。
				return nil
			},
		})

		errCh := make(chan error, 1)
		go func() {
			errCh <- rt.Execute(args)
		}()

		select {
		case <-startedCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for subcommand start")
		}

		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatalf("send SIGTERM: %v", err)
		}

		select {
		case execErr := <-errCh:
			if execErr != nil {
				t.Fatalf("expected command's own nil return preserved on first signal, got: %v", execErr)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for Execute to return")
		}
	})

	t.Run("long_running_commands_succeed_without_cancel_and_return_canceled_when_canceled", func(t *testing.T) {
		// 1. traffic import-neko：构造合法可成功导入的小 neko 库，先验证不取消时返回 nil，再验证在暂存与入库之间取消返回 context.Canceled。
		srcDB := filepath.Join(t.TempDir(), "stats.db")
		seedValidNekoDBForCancelTest(t, srcDB)

		liveImportDir := t.TempDir()
		liveImportArgs := []string{"--dir", liveImportDir, "traffic", "import-neko", "--from", srcDB, "--backend-id", "1", "--instance", "inst-live"}
		rtImportLive := server.NewRuntime(liveImportArgs, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		rtImportLive.RootCmd.SetArgs(liveImportArgs)
		if err := rtImportLive.RootCmd.ExecuteContext(context.Background()); err != nil {
			t.Fatalf("traffic import-neko control run with live ctx must succeed, got: %v", err)
		}

		cancelImportDir := t.TempDir()
		cancelImportCtx, cancelImport := context.WithCancel(context.Background())
		defer cancelImport()
		restoreStageHook := importer.SetStageHooksForTest(func(_ int, _ string) {
			cancelImport()
		}, -1)
		defer restoreStageHook()

		cancelImportArgs := []string{"--dir", cancelImportDir, "traffic", "import-neko", "--from", srcDB, "--backend-id", "1", "--instance", "inst-cancel"}
		rtImportCancel := server.NewRuntime(cancelImportArgs, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		rtImportCancel.RootCmd.SetArgs(cancelImportArgs)
		if err := rtImportCancel.RootCmd.ExecuteContext(cancelImportCtx); !errors.Is(err, context.Canceled) {
			t.Fatalf("traffic import-neko canceled mid-import must return context.Canceled, got: %v", err)
		}

		// 2. mcp：127.0.0.1 桩服务返回空工具列表 + os.Pipe 作为 stdin；
		//    不取消且关闭 stdin（EOF）时返回 nil；stdin 保持打开并在启动后取消 ctx 时返回 context.Canceled。
		var toolsFetched atomic.Int32
		toolsReadyCh := make(chan struct{})
		mcpStubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/mcp/v1/tools" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"data":{"tools":[]}}`))
				if toolsFetched.Add(1) == 2 {
					close(toolsReadyCh)
				}
				return
			}
			http.NotFound(w, r)
		}))
		defer mcpStubSrv.Close()

		tokFile := filepath.Join(t.TempDir(), "mcp.token")
		if err := os.WriteFile(tokFile, []byte("omn_mcp_testtoken0123456789abcdef\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		mcpArgs := []string{"mcp", "--server", mcpStubSrv.URL, "--token-file", tokFile}

		origStdin := os.Stdin
		defer func() { os.Stdin = origStdin }()

		// 2a. 对照：关闭写端产生干净 EOF，不取消 ctx 应正常返回 nil。
		rEOF, wEOF, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_ = wEOF.Close()
		os.Stdin = rEOF
		rtMCPLive := server.NewRuntime(mcpArgs, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		rtMCPLive.RootCmd.SetArgs(mcpArgs)
		liveMCPErr := rtMCPLive.RootCmd.ExecuteContext(context.Background())
		_ = rEOF.Close()
		os.Stdin = origStdin
		if liveMCPErr != nil {
			t.Fatalf("mcp control run with live ctx and EOF stdin must succeed, got: %v", liveMCPErr)
		}

		// 2b. 取消：保持写端打开使 stdio 阻塞，待工具列表加载完成后取消 ctx，必须返回 context.Canceled。
		rOpen, wOpen, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = wOpen.Close()
			_ = rOpen.Close()
			os.Stdin = origStdin
		}()
		os.Stdin = rOpen
		cancelMCPCtx, cancelMCP := context.WithCancel(context.Background())
		defer cancelMCP()
		rtMCPCancel := server.NewRuntime(mcpArgs, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		rtMCPCancel.RootCmd.SetArgs(mcpArgs)
		mcpErrCh := make(chan error, 1)
		go func() {
			mcpErrCh <- rtMCPCancel.RootCmd.ExecuteContext(cancelMCPCtx)
		}()
		select {
		case <-toolsReadyCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for mcp stub tools fetch")
		}
		// 稍作让步让 stdio 读协程进入阻塞态后取消 ctx。
		time.Sleep(20 * time.Millisecond)
		cancelMCP()
		select {
		case cancelMCPErr := <-mcpErrCh:
			if !errors.Is(cancelMCPErr, context.Canceled) {
				t.Fatalf("mcp canceled while blocking on stdin must return context.Canceled, got: %v", cancelMCPErr)
			}
		case <-time.After(3 * time.Second):
			_ = wOpen.Close()
			t.Fatal("timed out waiting for mcp to exit after ctx cancel")
		}

		// 3. serve（Bootstrap 前）：对照运行在未取消时可进入 OnServe，取消时返回 context.Canceled。
		serveArgs := []string{"--dir", t.TempDir(), "serve", "--http", "127.0.0.1:0"}
		sentinelReachedServe := errors.New("reached-on-serve")
		rtServeLive := server.NewRuntime(serveArgs, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		rtServeLive.App.OnServe().BindFunc(func(_ *core.ServeEvent) error { return sentinelReachedServe })
		rtServeLive.RootCmd.SetArgs(serveArgs)
		if err := rtServeLive.RootCmd.ExecuteContext(context.Background()); !errors.Is(err, sentinelReachedServe) {
			t.Fatalf("serve control run with live ctx expected OnServe hook reached, got: %v", err)
		}

		canceledServeCtx, cancelServe := context.WithCancel(context.Background())
		cancelServe()
		serveCancelArgs := []string{"--dir", t.TempDir(), "serve", "--http", "127.0.0.1:0"}
		rtServeCancel := server.NewRuntime(serveCancelArgs, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		rtServeCancel.RootCmd.SetArgs(serveCancelArgs)
		if err := rtServeCancel.RootCmd.ExecuteContext(canceledServeCtx); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected serve before bootstrap to return context.Canceled, got: %v", err)
		}
	})

	t.Run("second_signal_forces_immediate_non_zero_exit", func(t *testing.T) {
		dataDir := t.TempDir()
		args := []string{"--dir", dataDir, "update", "test-force-second-signal"}
		rt := server.NewRuntime(args, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		updateCmd, _, err := rt.RootCmd.Find([]string{"update"})
		if err != nil || updateCmd == nil {
			t.Fatalf("find update command: %v", err)
		}

		startedCh := make(chan struct{})
		canceledCh := make(chan struct{})
		unblockCh := make(chan struct{})
		goroutineExited := make(chan struct{})

		updateCmd.AddCommand(&cobra.Command{
			Use:          "test-force-second-signal",
			SilenceUsage: true,
			RunE: func(cmd *cobra.Command, _ []string) error {
				defer close(goroutineExited)
				close(startedCh)
				<-cmd.Context().Done()
				close(canceledCh)
				<-unblockCh
				return nil
			},
		})

		errCh := make(chan error, 1)
		go func() {
			errCh <- rt.Execute(args)
		}()

		select {
		case <-startedCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for subcommand start")
		}

		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatalf("send first SIGTERM: %v", err)
		}
		select {
		case <-canceledCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for command context cancel")
		}

		// 确认第一个信号后仍在等待清理，然后再发第二个信号。
		select {
		case earlyErr := <-errCh:
			close(unblockCh)
			<-goroutineExited
			t.Fatalf("Execute returned prematurely after first signal before second signal: err=%v", earlyErr)
		case <-time.After(40 * time.Millisecond):
		}

		// 发送第二个信号强制退出，且必须返回非 nil 错误。
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatalf("send second SIGTERM: %v", err)
		}
		select {
		case execErr := <-errCh:
			if execErr == nil {
				close(unblockCh)
				<-goroutineExited
				t.Fatalf("expected non-nil error on forced exit by second signal")
			}
		case <-time.After(3 * time.Second):
			close(unblockCh)
			<-goroutineExited
			t.Fatal("timed out waiting for forced exit after second signal")
		}

		close(unblockCh)
		<-goroutineExited
	})
}

func seedValidNekoDBForCancelTest(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	stmts := []string{
		`CREATE TABLE hourly_stats (backend_id INTEGER, hour TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, hour))`,
		`CREATE TABLE minute_stats (backend_id INTEGER, minute TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, minute))`,
		`CREATE TABLE domain_stats (backend_id INTEGER, domain TEXT, ips TEXT, total_upload INTEGER, total_download INTEGER, total_connections INTEGER, last_seen TEXT, rules TEXT, chains TEXT, PRIMARY KEY (backend_id, domain))`,
		`INSERT INTO hourly_stats VALUES (1, '2026-12-16T00:00:00', 1000, 2000, 3)`,
		`INSERT INTO minute_stats VALUES (1, '2026-12-16T00:05:00', 1000, 2000, 3)`,
		`INSERT INTO domain_stats VALUES (1, 'app.example.com', '203.0.113.10', 1000, 2000, 3, '2026-12-16T00:05:00Z', 'Proxy', 'NodeUS > Proxy')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("seed neko db %q: %v", s, err)
		}
	}
}
