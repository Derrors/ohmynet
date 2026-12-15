package managed_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Derrors/ohmynet/internal/mihomo/managed"
)

func TestReadConfigAndProviderSHAsStreamsWithoutReadFileAndRejectsSymlink(t *testing.T) {
	_, svc, _, instID, cfgPath, _ := setupProxyManagedTestEnv(t, nil)
	ctx := context.Background()

	provDir := filepath.Join(filepath.Dir(cfgPath), managed.ManagedProvidersDirName)
	if err := os.MkdirAll(provDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(provDir, "src1.yaml"), []byte("proxies:\n  - name: n1\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	rfs := &recordingFS{}
	svc.SetFileSystem(rfs)

	_, wantCfgSHA, _, wantProvSHAs, err := svc.ReadConfigAndProviders(ctx, instID)
	if err != nil {
		t.Fatalf("ReadConfigAndProviders: %v", err)
	}

	rfs.mu.Lock()
	rfs.readFileCalls = 0
	rfs.openCalls = 0
	rfs.mu.Unlock()

	gotCfgSHA, gotProvSHAs, err := svc.ReadConfigAndProviderSHAs(ctx, instID)
	if err != nil {
		t.Fatalf("ReadConfigAndProviderSHAs: %v", err)
	}
	if gotCfgSHA != wantCfgSHA {
		t.Fatalf("config SHA mismatch: got %s want %s", gotCfgSHA, wantCfgSHA)
	}
	if len(gotProvSHAs) != len(wantProvSHAs) || gotProvSHAs["src1.yaml"] != wantProvSHAs["src1.yaml"] {
		t.Fatalf("provider SHAs mismatch: got %v want %v", gotProvSHAs, wantProvSHAs)
	}

	rfs.mu.Lock()
	readFileCalls := rfs.readFileCalls
	openCalls := rfs.openCalls
	rfs.mu.Unlock()
	if readFileCalls != 0 {
		t.Fatalf("ReadConfigAndProviderSHAs must not call ReadFile, got %d calls", readFileCalls)
	}
	if openCalls != 2 {
		t.Fatalf("expected 2 streaming Open calls (config + 1 provider), got %d", openCalls)
	}

	// 验证符号链接 provider 文件仍被拒绝
	linkTarget := filepath.Join(t.TempDir(), "outside.yaml")
	if err := os.WriteFile(linkTarget, []byte("proxies: []\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linkTarget, filepath.Join(provDir, "evil.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.ReadConfigAndProviderSHAs(ctx, instID); err == nil {
		t.Fatal("expected symlink provider file to be rejected")
	}
}
