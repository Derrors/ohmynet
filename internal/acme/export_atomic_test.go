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
