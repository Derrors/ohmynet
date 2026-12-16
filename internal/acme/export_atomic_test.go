package acme

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportCertificatePairedAtomicRollbackOnSecondRenameFailure(t *testing.T) {
	exportRoot := t.TempDir()
	certV1 := []byte("-----BEGIN CERTIFICATE-----\nCERT-V1\n-----END CERTIFICATE-----\n")
	keyV1 := []byte("-----BEGIN PRIVATE KEY-----\nKEY-V1\n-----END PRIVATE KEY-----\n")
	certV2 := []byte("-----BEGIN CERTIFICATE-----\nCERT-V2\n-----END CERTIFICATE-----\n")
	keyV2 := []byte("-----BEGIN PRIVATE KEY-----\nKEY-V2\n-----END PRIVATE KEY-----\n")

	// 1. 首次正常导出 v1，确认文件名、权限与目录无残留。
	outDir, err := ExportCertificate(exportRoot, "site-a", certV1, keyV1)
	if err != nil {
		t.Fatalf("initial ExportCertificate v1: %v", err)
	}
	for name, want := range map[string][]byte{"fullchain.pem": certV1, "privkey.pem": keyV1} {
		p := filepath.Join(outDir, name)
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm = %04o, want 0600", name, fi.Mode().Perm())
		}
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s content mismatch: got=%q err=%v", name, got, err)
		}
	}

	// 2. 在第一次 rename（fullchain.pem）成功、第二次 rename（privkey.pem）时注入失败：
	// 目录内必须完整回滚回 (certV1, keyV1)，不得留下 (certV2, keyV1) 不匹配对或临时/备份文件。
	origRename := exportRenameFn
	t.Cleanup(func() { exportRenameFn = origRename })

	renameCalls := 0
	exportRenameFn = func(oldpath, newpath string) error {
		renameCalls++
		if renameCalls == 2 {
			return errors.New("injected failure on privkey.pem rename")
		}
		return os.Rename(oldpath, newpath)
	}

	if _, err := ExportCertificate(exportRoot, "site-a", certV2, keyV2); err == nil {
		t.Fatal("expected ExportCertificate to fail when second rename fails")
	}

	gotCert, err := os.ReadFile(filepath.Join(outDir, "fullchain.pem"))
	if err != nil || !bytes.Equal(gotCert, certV1) {
		t.Fatalf("fullchain.pem not rolled back to v1: got=%q err=%v", gotCert, err)
	}
	gotKey, err := os.ReadFile(filepath.Join(outDir, "privkey.pem"))
	if err != nil || !bytes.Equal(gotKey, keyV1) {
		t.Fatalf("privkey.pem unexpectedly changed: got=%q err=%v", gotKey, err)
	}
	assertOnlyExpectedExportFiles(t, outDir, []string{"fullchain.pem", "privkey.pem"})

	// 3. 首次导出的全新目录在第二次 rename 失败时，不得留下孤立的 fullchain.pem。
	renameCalls = 0
	if _, err := ExportCertificate(exportRoot, "site-fresh", certV2, keyV2); err == nil {
		t.Fatal("expected fresh ExportCertificate to fail when second rename fails")
	}
	freshDir := filepath.Join(exportRoot, "site-fresh")
	assertOnlyExpectedExportFiles(t, freshDir, nil)

	// 4. 恢复正常 rename 后更新为 v2，验证两个文件匹配且无残留备份/临时文件。
	exportRenameFn = origRename
	if _, err := ExportCertificate(exportRoot, "site-a", certV2, keyV2); err != nil {
		t.Fatalf("ExportCertificate v2: %v", err)
	}
	gotCert, _ = os.ReadFile(filepath.Join(outDir, "fullchain.pem"))
	gotKey, _ = os.ReadFile(filepath.Join(outDir, "privkey.pem"))
	if !bytes.Equal(gotCert, certV2) || !bytes.Equal(gotKey, keyV2) {
		t.Fatalf("expected v2 pair after recovery, got cert=%q key=%q", gotCert, gotKey)
	}
	assertOnlyExpectedExportFiles(t, outDir, []string{"fullchain.pem", "privkey.pem"})
}

func TestExportCertificateRecoversAndCleansLeftoverFilesFromMidRenameCrash(t *testing.T) {
	exportRoot := t.TempDir()
	certV1 := []byte("-----BEGIN CERTIFICATE-----\nCERT-V1\n-----END CERTIFICATE-----\n")
	keyV1 := []byte("-----BEGIN PRIVATE KEY-----\nKEY-V1\n-----END PRIVATE KEY-----\n")
	certV2 := []byte("-----BEGIN CERTIFICATE-----\nCERT-V2\n-----END CERTIFICATE-----\n")
	keyV2 := []byte("-----BEGIN PRIVATE KEY-----\nKEY-V2\n-----END PRIVATE KEY-----\n")
	certV3 := []byte("-----BEGIN CERTIFICATE-----\nCERT-V3\n-----END CERTIFICATE-----\n")
	keyV3 := []byte("-----BEGIN PRIVATE KEY-----\nKEY-V3\n-----END PRIVATE KEY-----\n")

	// 场景 1：模拟进程在两次 rename 之间崩溃：
	// fullchain.pem 已被替换为 certV2，privkey.pem 仍是 keyV1，同时残留 .bak 和 privkey .tmp。
	// 若下次导出在第二次 rename 时再次失败，也必须先恢复成一致的 (certV1, keyV1) 配对，绝不落成不匹配对。
	dir := filepath.Join(exportRoot, "crash-between-renames")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		"fullchain.pem":               certV2,
		"privkey.pem":                 keyV1,
		".ohmynet-fullchain-1111.bak": certV1,
		".ohmynet-privkey-1111.bak":   keyV1,
		".ohmynet-privkey-1111.tmp":   keyV2,
		"user-unrelated-readme.txt":   []byte("keep-me"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	origRename := exportRenameFn
	t.Cleanup(func() { exportRenameFn = origRename })
	renameCalls := 0
	exportRenameFn = func(oldpath, newpath string) error {
		renameCalls++
		if renameCalls == 2 {
			return errors.New("fail second rename after crash recovery")
		}
		return os.Rename(oldpath, newpath)
	}
	if _, err := ExportCertificate(exportRoot, "crash-between-renames", certV3, keyV3); err == nil {
		t.Fatal("expected ExportCertificate to fail on injected rename #2 error")
	}

	// 验证崩溃残留已被恢复为一致的 v1 配对、所有 .ohmynet-* 已清空、且非 .ohmynet-* 文件未被误删。
	gotCert, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	gotKey, _ := os.ReadFile(filepath.Join(dir, "privkey.pem"))
	if !bytes.Equal(gotCert, certV1) || !bytes.Equal(gotKey, keyV1) {
		t.Fatalf("expected consistent v1 pair after crash recovery + rollback, got cert=%q key=%q", gotCert, gotKey)
	}
	assertOnlyExpectedExportFiles(t, dir, []string{"fullchain.pem", "privkey.pem", "user-unrelated-readme.txt"})

	// 场景 2：正常重跑导出 v3 后，目录仅剩最新 (certV3, keyV3) 与用户文件，无任何残留。
	exportRenameFn = origRename
	if _, err := ExportCertificate(exportRoot, "crash-between-renames", certV3, keyV3); err != nil {
		t.Fatalf("ExportCertificate v3 after recovery: %v", err)
	}
	gotCert, _ = os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	gotKey, _ = os.ReadFile(filepath.Join(dir, "privkey.pem"))
	if !bytes.Equal(gotCert, certV3) || !bytes.Equal(gotKey, keyV3) {
		t.Fatalf("expected v3 pair, got cert=%q key=%q", gotCert, gotKey)
	}
	assertOnlyExpectedExportFiles(t, dir, []string{"fullchain.pem", "privkey.pem", "user-unrelated-readme.txt"})

	// 场景 3：两次 rename 都已完成、但进程在删除 .bak 前崩溃时，保留新配对并清理 .bak。
	dirPost := filepath.Join(exportRoot, "crash-after-both-renames")
	if err := os.MkdirAll(dirPost, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		"fullchain.pem":               certV2,
		"privkey.pem":                 keyV2,
		".ohmynet-fullchain-2222.bak": certV1,
		".ohmynet-privkey-2222.bak":   keyV1,
	} {
		if err := os.WriteFile(filepath.Join(dirPost, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	recovered, err := recoverAndCleanLeftoverExportFiles(dirPost, filepath.Join(dirPost, "fullchain.pem"), filepath.Join(dirPost, "privkey.pem"))
	if err != nil {
		t.Fatalf("recoverAndCleanLeftoverExportFiles: %v", err)
	}
	if !recovered {
		t.Fatal("expected recovered=true when .bak leftovers existed")
	}
	gotCert, _ = os.ReadFile(filepath.Join(dirPost, "fullchain.pem"))
	gotKey, _ = os.ReadFile(filepath.Join(dirPost, "privkey.pem"))
	if !bytes.Equal(gotCert, certV2) || !bytes.Equal(gotKey, keyV2) {
		t.Fatalf("expected v2 pair preserved when both renames already finished, got cert=%q key=%q", gotCert, gotKey)
	}
	assertOnlyExpectedExportFiles(t, dirPost, []string{"fullchain.pem", "privkey.pem"})
}

func TestExportLeftoverRecoveryOrphanNoCertBakAndStrictFilenameFilter(t *testing.T) {
	certV1 := []byte("-----BEGIN CERTIFICATE-----\nCERT-V1\n-----END CERTIFICATE-----\n")
	keyV1 := []byte("-----BEGIN PRIVATE KEY-----\nKEY-V1\n-----END PRIVATE KEY-----\n")
	certV2 := []byte("-----BEGIN CERTIFICATE-----\nCERT-V2\n-----END CERTIFICATE-----\n")
	keyV2 := []byte("-----BEGIN PRIVATE KEY-----\nKEY-V2\n-----END PRIVATE KEY-----\n")

	t.Run("orphan_fullchain_from_initial_export_mid_rename_crash_is_removed", func(t *testing.T) {
		// 首次导出在两次 rename 之间崩溃：仅存在新 fullchain.pem 与 .ohmynet-privkey-*.tmp，无 privkey.pem 也无 .bak。
		dir := t.TempDir()
		for name, body := range map[string][]byte{
			"fullchain.pem":             certV2,
			".ohmynet-privkey-3333.tmp": keyV2,
		} {
			if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		recovered, err := recoverAndCleanLeftoverExportFiles(dir, filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"))
		if err != nil {
			t.Fatalf("recoverAndCleanLeftoverExportFiles: %v", err)
		}
		if !recovered {
			t.Fatal("expected recovered=true")
		}
		assertOnlyExpectedExportFiles(t, dir, nil)
	})

	t.Run("only_staged_fullchain_tmp_leftover_cleaned_without_touching_existing_pair", func(t *testing.T) {
		// 仅残留尚未 rename 的 .ohmynet-fullchain-*.tmp：清理临时文件，原有配对保持不变。
		dir := t.TempDir()
		for name, body := range map[string][]byte{
			"fullchain.pem":               certV1,
			"privkey.pem":                 keyV1,
			".ohmynet-fullchain-4444.tmp": certV2,
		} {
			if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		recovered, err := recoverAndCleanLeftoverExportFiles(dir, filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"))
		if err != nil {
			t.Fatalf("recoverAndCleanLeftoverExportFiles: %v", err)
		}
		if !recovered {
			t.Fatal("expected recovered=true")
		}
		gotCert, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
		gotKey, _ := os.ReadFile(filepath.Join(dir, "privkey.pem"))
		if !bytes.Equal(gotCert, certV1) || !bytes.Equal(gotKey, keyV1) {
			t.Fatalf("expected existing v1 pair untouched, got cert=%q key=%q", gotCert, gotKey)
		}
		assertOnlyExpectedExportFiles(t, dir, []string{"fullchain.pem", "privkey.pem"})
	})

	t.Run("no_certBak_with_existing_privkey_and_keyBak_removes_unmatched_new_fullchain", func(t *testing.T) {
		// 导出前无 fullchain.pem（因此无 certBak），但原本已有旧 privkey.pem（因此有 keyBak）；
		// 崩溃发生在 fullchain rename 之后、privkey rename 之前：
		// 必须删除半成品新 fullchain.pem，恢复到「无证书 + 旧私钥」，绝不留下 (certV2, keyV1) 不配对状态。
		dir := t.TempDir()
		for name, body := range map[string][]byte{
			"fullchain.pem":             certV2,
			"privkey.pem":               keyV1,
			".ohmynet-privkey-5555.bak": keyV1,
			".ohmynet-privkey-5555.tmp": keyV2,
		} {
			if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		recovered, err := recoverAndCleanLeftoverExportFiles(dir, filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"))
		if err != nil {
			t.Fatalf("recoverAndCleanLeftoverExportFiles: %v", err)
		}
		if !recovered {
			t.Fatal("expected recovered=true")
		}
		if _, err := os.Lstat(filepath.Join(dir, "fullchain.pem")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected unmatched fullchain.pem removed, stat err=%v", err)
		}
		gotKey, err := os.ReadFile(filepath.Join(dir, "privkey.pem"))
		if err != nil || !bytes.Equal(gotKey, keyV1) {
			t.Fatalf("expected original privkey.pem preserved, got=%q err=%v", gotKey, err)
		}
		assertOnlyExpectedExportFiles(t, dir, []string{"privkey.pem"})
	})

	t.Run("unrelated_dot_ohmynet_files_are_preserved_untouched", func(t *testing.T) {
		// 用户在导出目录自行放置的 .ohmynet-notes.bak / .ohmynet-custom.tmp / .ohmynet-keep 必须原样保留。
		dir := t.TempDir()
		for name, body := range map[string][]byte{
			"fullchain.pem":             certV1,
			"privkey.pem":               keyV1,
			".ohmynet-privkey-6666.bak": keyV1,
			".ohmynet-notes.bak":        []byte("user-notes-bak"),
			".ohmynet-custom.tmp":       []byte("user-custom-tmp"),
			".ohmynet-keep":             []byte("user-keep"),
		} {
			if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		recovered, err := recoverAndCleanLeftoverExportFiles(dir, filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"))
		if err != nil {
			t.Fatalf("recoverAndCleanLeftoverExportFiles: %v", err)
		}
		if !recovered {
			t.Fatal("expected recovered=true for managed .ohmynet-privkey-6666.bak")
		}
		assertOnlyExpectedExportFiles(t, dir, []string{
			"fullchain.pem",
			"privkey.pem",
			".ohmynet-notes.bak",
			".ohmynet-custom.tmp",
			".ohmynet-keep",
		})
		for name, want := range map[string]string{
			".ohmynet-notes.bak":  "user-notes-bak",
			".ohmynet-custom.tmp": "user-custom-tmp",
			".ohmynet-keep":       "user-keep",
		} {
			got, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || string(got) != want {
				t.Fatalf("unrelated file %s corrupted: got=%q want=%q err=%v", name, got, want, err)
			}
		}
	})
}

func assertOnlyExpectedExportFiles(t *testing.T, dir string, want []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", dir, err)
	}
	wantSet := make(map[string]bool, len(want))
	for _, w := range want {
		wantSet[w] = true
	}
	var extras []string
	for _, e := range entries {
		if !wantSet[e.Name()] {
			extras = append(extras, e.Name())
		}
	}
	if len(extras) > 0 || len(entries) != len(want) {
		t.Fatalf("unexpected directory entries in %s: extras=%v total=%d want=%v", dir, extras, len(entries), want)
	}
	for _, w := range want {
		if _, err := os.Lstat(filepath.Join(dir, w)); err != nil {
			t.Fatalf("missing expected file %s: %v", strings.TrimSpace(w), err)
		}
	}
}
