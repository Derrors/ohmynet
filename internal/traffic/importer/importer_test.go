package importer_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/datalock"
	"github.com/Derrors/ohmynet/internal/traffic/importer"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
	_ "modernc.org/sqlite"
)

func createFakeNekoDB(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	stmts := []string{
		`CREATE TABLE hourly_stats (backend_id INTEGER, hour TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, hour))`,
		`CREATE TABLE minute_stats (backend_id INTEGER, minute TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, minute))`,
		`CREATE TABLE minute_dim_stats (backend_id INTEGER, minute TEXT, domain TEXT, ip TEXT, source_ip TEXT, chain TEXT, rule TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, minute, domain, ip, source_ip, chain, rule))`,
		`CREATE TABLE hourly_dim_stats (backend_id INTEGER, hour TEXT, domain TEXT, ip TEXT, source_ip TEXT, chain TEXT, rule TEXT, upload INTEGER, download INTEGER, connections INTEGER, PRIMARY KEY (backend_id, hour, domain, ip, source_ip, chain, rule))`,
		`CREATE TABLE domain_stats (backend_id INTEGER, domain TEXT, ips TEXT, total_upload INTEGER, total_download INTEGER, total_connections INTEGER, last_seen TEXT, rules TEXT, chains TEXT, PRIMARY KEY (backend_id, domain))`,
		`CREATE TABLE ip_stats (backend_id INTEGER, ip TEXT, domains TEXT, total_upload INTEGER, total_download INTEGER, total_connections INTEGER, last_seen TEXT, asn TEXT, geoip TEXT, chains TEXT, PRIMARY KEY (backend_id, ip))`,
		`CREATE TABLE country_stats (backend_id INTEGER, country TEXT, country_name TEXT, continent TEXT, total_upload INTEGER, total_download INTEGER, total_connections INTEGER, last_seen TEXT, PRIMARY KEY (backend_id, country))`,
		`CREATE TABLE geoip_cache (ip TEXT PRIMARY KEY, country TEXT, country_name TEXT, city TEXT, asn TEXT, as_name TEXT, as_domain TEXT, continent TEXT, continent_name TEXT, queried_at TEXT)`,
		`CREATE TABLE asn_cache (ip TEXT PRIMARY KEY, asn TEXT, org TEXT, queried_at TEXT)`,
		// Ignored legacy/excluded tables (must NOT be imported)
		`CREATE TABLE connection_logs (id INTEGER PRIMARY KEY, backend_id INTEGER, domain TEXT)`,
		`INSERT INTO connection_logs VALUES (1, 1, 'ignored.example.com')`,

		// Backend 1 data
		`INSERT INTO hourly_stats VALUES (1, '2026-12-09T10:00:00', 1000, 5000, 3)`,
		`INSERT INTO minute_stats VALUES (1, '2026-12-09T10:15:00', 1000, 5000, 3)`,
		`INSERT INTO minute_dim_stats VALUES (1, '2026-12-09T10:15:00', 'app.example.com', '203.0.113.10', '192.168.1.5', 'NodeUS > Proxy', 'Proxy', 1000, 5000, 3)`,
		`INSERT INTO hourly_dim_stats VALUES (1, '2026-12-09T10:00:00', 'app.example.com', '203.0.113.10', '192.168.1.5', 'NodeUS > Proxy', 'Proxy', 1000, 5000, 3)`,
		`INSERT INTO domain_stats VALUES (1, 'app.example.com', '203.0.113.10', 1000, 5000, 3, '2026-12-09T10:15:00Z', 'Proxy', 'NodeUS > Proxy')`,
		`INSERT INTO ip_stats VALUES (1, '203.0.113.10', 'app.example.com', 1000, 5000, 3, '2026-12-09T10:15:00Z', 'AS64500', NULL, 'NodeUS > Proxy')`,
		`INSERT INTO country_stats VALUES (1, 'US', 'United States', 'NA', 1000, 5000, 3, '2026-12-09T10:15:00Z')`,
		`INSERT INTO geoip_cache VALUES ('203.0.113.10', 'US', 'United States', 'Seattle', 'AS64500', 'Example Org', 'example.com', 'NA', 'North America', '2026-12-09T10:00:00Z')`,
		`INSERT INTO asn_cache VALUES ('203.0.113.10', 'AS64500', 'Example Org', '2026-12-09T10:00:00Z')`,

		// Backend 2 data (must be excluded when importing backend 1)
		`INSERT INTO hourly_stats VALUES (2, '2026-12-09T10:00:00', 99999, 99999, 99)`,
		`INSERT INTO domain_stats VALUES (2, 'other.example.com', '198.51.100.9', 99999, 99999, 99, '2026-12-09T10:15:00Z', 'DIRECT', 'DIRECT')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
}

func TestImportNekoReadOnlyAtomicAndForceGuard(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcPath := filepath.Join(tmp, "neko-copy.db")
	dstPath := filepath.Join(tmp, "traffic.db")

	createFakeNekoDB(t, srcPath)
	// Make source file read-only at filesystem level to verify strictly read-only open!
	if err := os.Chmod(srcPath, 0o444); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(srcPath, 0o644) }()

	dstDB, err := storage.Open(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	defer dstDB.Close()

	// 1. Clean import into empty instance succeeds
	rep, err := importer.ImportNeko(ctx, dstDB, importer.Options{
		FromPath:   srcPath,
		BackendID:  1,
		InstanceID: "inst-import-1",
	})
	if err != nil {
		t.Fatalf("ImportNeko failed: %v", err)
	}
	if rep.HourlyUpload != 1000 || rep.HourlyDownload != 5000 || rep.HourlyConnections != 3 {
		t.Fatalf("unexpected hourly totals: %+v", rep)
	}
	if rep.TableRows["geoip_cache"] != 1 || rep.TableRows["asn_cache"] != 1 || rep.TableRows["domain_stats"] != 1 {
		t.Fatalf("unexpected table counts: %+v", rep.TableRows)
	}
	if !strings.Contains(rep.FormatSummary(), "instance_id=inst-import-1") {
		t.Fatalf("unexpected summary output: %s", rep.FormatSummary())
	}

	// Verify backend 2 rows were NOT imported
	var domCount int
	if err := dstDB.ReadDB().QueryRow(`SELECT COUNT(*) FROM domain_stats WHERE instance_id='inst-import-1'`).Scan(&domCount); err != nil || domCount != 1 {
		t.Fatalf("expected 1 domain row for inst-import-1, got %d (err=%v)", domCount, err)
	}

	// 2. Re-importing into non-empty instance without --force MUST fail
	_, err = importer.ImportNeko(ctx, dstDB, importer.Options{
		FromPath:   srcPath,
		BackendID:  1,
		InstanceID: "inst-import-1",
		Force:      false,
	})
	if !errors.Is(err, importer.ErrTargetNotEmpty) {
		t.Fatalf("expected ErrTargetNotEmpty without --force, got %v", err)
	}

	// 3. Re-importing with --force replaces cleanly without duplicating totals
	rep2, err := importer.ImportNeko(ctx, dstDB, importer.Options{
		FromPath:   srcPath,
		BackendID:  1,
		InstanceID: "inst-import-1",
		Force:      true,
	})
	if err != nil {
		t.Fatalf("ImportNeko --force failed: %v", err)
	}
	if rep2.HourlyUpload != 1000 || rep2.HourlyDownload != 5000 {
		t.Fatalf("force re-import changed totals: %+v", rep2)
	}
}

func listDirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return names
}

// TestImportNekoDoesNotTouchSourceWALDirAndPreservesWALData 验证 M2：
// 1. WAL 模式源库即使原本没有 -wal/-shm，导入前后源目录文件列表和 mtime 必须完全不变；
// 2. 带有未 checkpoint -wal 的源库能够完整导入 WAL 中的最新数据，且仍不修改源目录；
// 3. 损坏源库在 integrity_check 阶段被拒绝。
func TestImportNekoDoesNotTouchSourceWALDirAndPreservesWALData(t *testing.T) {
	ctx := context.Background()

	// 场景 1：WAL 模式源库（已关闭，无 -wal/-shm 文件）
	srcDir1 := filepath.Join(t.TempDir(), "src-wal-clean")
	if err := os.MkdirAll(srcDir1, 0o755); err != nil {
		t.Fatal(err)
	}
	srcPath1 := filepath.Join(srcDir1, "stats.db")
	createFakeNekoDB(t, srcPath1)
	wdb, err := sql.Open("sqlite", srcPath1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wdb.Exec(`PRAGMA journal_mode=WAL`); err != nil {
		t.Fatal(err)
	}
	if err := wdb.Close(); err != nil {
		t.Fatal(err)
	}
	// 确认源目录此时确实只有 stats.db（无 -wal/-shm）
	_ = os.Remove(srcPath1 + "-wal")
	_ = os.Remove(srcPath1 + "-shm")

	// 固定源文件和源目录 mtime 为过去时间，便于精确断言导入不会触碰源目录。
	fixedTime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(srcPath1, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(srcDir1, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}
	beforeFiles1 := listDirNames(t, srcDir1)
	beforeFileStat1, _ := os.Stat(srcPath1)
	beforeDirStat1, _ := os.Stat(srcDir1)

	dstDB1, err := storage.Open(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer dstDB1.Close()

	rep1, err := importer.ImportNeko(ctx, dstDB1, importer.Options{
		FromPath:   srcPath1,
		BackendID:  1,
		InstanceID: "inst-wal-clean",
	})
	if err != nil {
		t.Fatalf("ImportNeko on clean WAL db failed: %v", err)
	}
	if rep1.HourlyDownload != 5000 {
		t.Fatalf("unexpected imported download: %+v", rep1)
	}

	afterFiles1 := listDirNames(t, srcDir1)
	afterFileStat1, _ := os.Stat(srcPath1)
	afterDirStat1, _ := os.Stat(srcDir1)
	if !slices.Equal(beforeFiles1, afterFiles1) {
		t.Fatalf("source directory files changed after import! before=%v after=%v", beforeFiles1, afterFiles1)
	}
	if !beforeFileStat1.ModTime().Equal(afterFileStat1.ModTime()) {
		t.Fatalf("source db mtime changed: before=%v after=%v", beforeFileStat1.ModTime(), afterFileStat1.ModTime())
	}
	if !beforeDirStat1.ModTime().Equal(afterDirStat1.ModTime()) {
		t.Fatalf("source dir mtime changed: before=%v after=%v", beforeDirStat1.ModTime(), afterDirStat1.ModTime())
	}

	// 场景 2：WAL 模式源库含未 checkpoint 的 -wal 数据（模拟运行中副本）
	srcDir2 := filepath.Join(t.TempDir(), "src-wal-dirty")
	if err := os.MkdirAll(srcDir2, 0o755); err != nil {
		t.Fatal(err)
	}
	srcPath2 := filepath.Join(srcDir2, "stats.db")
	createFakeNekoDB(t, srcPath2)
	liveDB, err := sql.Open("sqlite", srcPath2+"?_pragma=journal_mode(WAL)&_pragma=wal_autocheckpoint(0)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := liveDB.Exec(`INSERT INTO hourly_stats VALUES (1, '2026-12-09T11:00:00', 2222, 8888, 7)`); err != nil {
		t.Fatal(err)
	}
	// 保持 liveDB 打开（此时新数据仅在 stats.db-wal 中，尚未刷回主文件）。
	defer liveDB.Close()

	dstDB2, err := storage.Open(filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer dstDB2.Close()

	rep2, err := importer.ImportNeko(ctx, dstDB2, importer.Options{
		FromPath:   srcPath2,
		BackendID:  1,
		InstanceID: "inst-wal-dirty",
	})
	if err != nil {
		t.Fatalf("ImportNeko on uncheckpointed WAL db failed: %v", err)
	}
	if rep2.HourlyDownload != 5000+8888 || rep2.HourlyUpload != 1000+2222 {
		t.Fatalf("expected WAL data to be imported (up=3222 down=13888), got %+v", rep2)
	}

	// 场景 3：损坏数据库文件被 PRAGMA integrity_check 拒绝
	corruptPath := filepath.Join(t.TempDir(), "corrupt.db")
	if err := os.WriteFile(corruptPath, []byte("this is definitely not a valid sqlite database"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := importer.ImportNeko(ctx, dstDB1, importer.Options{
		FromPath:   corruptPath,
		BackendID:  1,
		InstanceID: "inst-corrupt",
	}); err == nil {
		t.Fatalf("expected corrupt source db to be rejected")
	}
}

// TestImportNekoPreservesExistingGeoCacheAndRefusesRunningServer 验证 S10：
// 1. geoip_cache / asn_cache 使用 INSERT OR IGNORE，绝不覆盖目标库已有缓存；
// 2. 目标目录被 ohmynet serve 锁占用时拒绝导入，释放锁后正常成功。
func TestImportNekoPreservesExistingGeoCacheAndRefusesRunningServer(t *testing.T) {
	ctx := context.Background()
	srcPath := filepath.Join(t.TempDir(), "neko.db")
	createFakeNekoDB(t, srcPath)

	targetDir := t.TempDir()
	dstPath := filepath.Join(targetDir, "traffic.db")
	dstDB, err := storage.Open(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	defer dstDB.Close()

	// 预置目标库中 203.0.113.10 的更新缓存值（与源库的 Seattle / Example Org 不同）。
	if _, err := dstDB.WriteDB().Exec(`
		INSERT INTO geoip_cache (ip, country, country_name, city, asn, as_name, as_domain, continent, continent_name, queried_at)
		VALUES ('203.0.113.10', 'JP', 'Japan', 'Tokyo', 'AS64511', 'Local Newer Org', 'newer.example.com', 'AS', 'Asia', '2026-12-10T00:00:00Z')
	`); err != nil {
		t.Fatal(err)
	}
	if _, err := dstDB.WriteDB().Exec(`
		INSERT INTO asn_cache (ip, asn, org, queried_at)
		VALUES ('203.0.113.10', 'AS64511', 'Local Newer Org', '2026-12-10T00:00:00Z')
	`); err != nil {
		t.Fatal(err)
	}

	// 1. 模拟 ohmynet serve 正在运行（持有数据目录独占锁）：ImportNeko 必须拒绝并返回 ErrLocked！
	releaseLock, err := datalock.Acquire(targetDir)
	if err != nil {
		t.Fatalf("datalock.Acquire failed: %v", err)
	}
	_, err = importer.ImportNeko(ctx, dstDB, importer.Options{
		FromPath:   srcPath,
		BackendID:  1,
		InstanceID: "inst-lock-test",
	})
	if !errors.Is(err, datalock.ErrLocked) {
		releaseLock()
		t.Fatalf("expected datalock.ErrLocked while serve lock held, got %v", err)
	}
	releaseLock()

	// 2. 释放锁后导入成功，且既有 geoip_cache / asn_cache 未被覆盖。
	rep, err := importer.ImportNeko(ctx, dstDB, importer.Options{
		FromPath:   srcPath,
		BackendID:  1,
		InstanceID: "inst-lock-test",
	})
	if err != nil {
		t.Fatalf("ImportNeko after lock release failed: %v", err)
	}
	if rep.TableRows["geoip_cache"] != 0 || rep.TableRows["asn_cache"] != 0 {
		t.Fatalf("expected 0 overwritten cache rows with INSERT OR IGNORE, got geoip=%d asn=%d",
			rep.TableRows["geoip_cache"], rep.TableRows["asn_cache"])
	}

	var city, asnOrg string
	if err := dstDB.ReadDB().QueryRow(`SELECT city FROM geoip_cache WHERE ip = '203.0.113.10'`).Scan(&city); err != nil {
		t.Fatal(err)
	}
	if err := dstDB.ReadDB().QueryRow(`SELECT org FROM asn_cache WHERE ip = '203.0.113.10'`).Scan(&asnOrg); err != nil {
		t.Fatal(err)
	}
	if city != "Tokyo" || asnOrg != "Local Newer Org" {
		t.Fatalf("existing cache was overwritten! city=%q asnOrg=%q", city, asnOrg)
	}
}

// TestImportNekoStatConsistencyRetryExclusiveLockAndDataDirStaging 验证 R3：
// 1. 临时副本放在目标数据目录 <dir>/.import-tmp-* 下而非 os.TempDir()，导入结束自动清理；
// 2. 导入全过程持有 <dir>/.ohmynet.lock 排他锁，并发调用 AcquireServeLock 必须被拒；
// 3. 复制前后对 db 与 -wal 做 stat 比对：前两次变化时自动重试并在第 3 次成功；连续 3 次变化时返回 ErrSourceModified 并提示先停服或 cp。
func TestImportNekoStatConsistencyRetryExclusiveLockAndDataDirStaging(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "stats.db")
	createFakeNekoDB(t, srcPath)

	targetDir := t.TempDir()
	dstDB, err := storage.Open(filepath.Join(targetDir, "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer dstDB.Close()

	// 场景 1：前两次暂存期间模拟 -wal 发生变化（如并发写入），第 3 次稳定 -> 重试成功；
	// 同时在导入期间断言：(a) 临时副本位于 targetDir/.import-tmp-*，(b) targetDir 排他锁正被持有。
	var observedAttempts []int
	var observedStageDir string
	var lockBusyDuringImport bool

	restore := importer.SetStageHooksForTest(func(attempt int, stageDir string) {
		observedAttempts = append(observedAttempts, attempt)
		observedStageDir = stageDir
		// 检查导入期间排他锁确实由 ImportNeko 持有，阻止 serve 中途启动。
		if rel, lockErr := datalock.Acquire(targetDir); errors.Is(lockErr, datalock.ErrLocked) {
			lockBusyDuringImport = true
		} else if lockErr == nil {
			rel()
		}
		if attempt < 3 {
			// 改变源 -wal 的 size/mtime 触发 stat 不一致重试
			_ = os.WriteFile(srcPath+"-wal", []byte(strings.Repeat("x", attempt*16)), 0o600)
			// 清理掉假 -wal 以便第 3 次得到干净副本
			if attempt == 2 {
				_ = os.Remove(srcPath + "-wal")
			}
		}
	}, 0)
	defer restore()

	rep, err := importer.ImportNeko(ctx, dstDB, importer.Options{
		FromPath:   srcPath,
		BackendID:  1,
		InstanceID: "inst-r3-retry-ok",
	})
	if err != nil {
		t.Fatalf("expected import to succeed on 3rd retry, got: %v", err)
	}
	if rep.HourlyDownload != 5000 {
		t.Fatalf("unexpected imported download: %+v", rep)
	}
	if len(observedAttempts) != 3 {
		t.Fatalf("expected 3 staging attempts, got %v", observedAttempts)
	}
	if !lockBusyDuringImport {
		t.Fatalf("expected ImportNeko to hold exclusive data-dir lock during import")
	}
	if filepath.Dir(observedStageDir) != targetDir || !strings.HasPrefix(filepath.Base(observedStageDir), ".import-tmp-") {
		t.Fatalf("expected staging dir under %q/.import-tmp-*, got %q", targetDir, observedStageDir)
	}

	// 导入完成后：锁已释放，且目标目录不残留任何 .import-tmp-* 临时目录。
	relAfter, err := datalock.Acquire(targetDir)
	if err != nil {
		t.Fatalf("expected data-dir lock released after import, got: %v", err)
	}
	relAfter()
	for _, name := range listDirNames(t, targetDir) {
		if strings.HasPrefix(name, ".import-tmp-") {
			t.Fatalf("leftover staging dir %q found in target dir after import", name)
		}
	}

	// 场景 2：3 次暂存期间源文件持续变化 -> 返回 ErrSourceModified 且包含明确操作指引，无残留临时目录。
	var failAttempts int
	restoreFail := importer.SetStageHooksForTest(func(attempt int, _ string) {
		failAttempts = attempt
		tMod := time.Now().Add(time.Duration(attempt) * time.Second)
		_ = os.Chtimes(srcPath, tMod, tMod)
	}, 0)
	defer restoreFail()

	_, err = importer.ImportNeko(ctx, dstDB, importer.Options{
		FromPath:   srcPath,
		BackendID:  1,
		InstanceID: "inst-r3-fail",
	})
	if !errors.Is(err, importer.ErrSourceModified) {
		t.Fatalf("expected ErrSourceModified after 3 unstable attempts, got: %v", err)
	}
	if !strings.Contains(err.Error(), "请先停止 neko-master，或先用 cp 复制一份再导入") {
		t.Fatalf("expected actionable guidance in ErrSourceModified, got: %v", err)
	}
	if failAttempts != 3 {
		t.Fatalf("expected 3 attempts before failing, got %d", failAttempts)
	}
	for _, name := range listDirNames(t, targetDir) {
		if strings.HasPrefix(name, ".import-tmp-") {
			t.Fatalf("leftover staging dir %q found in target dir after failed import", name)
		}
	}
}
