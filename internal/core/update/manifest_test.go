package update_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/update"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
)

func TestCurrentSchemaConstantsMatchCodebase(t *testing.T) {
	if update.CurrentTrafficDBSchema != storage.CurrentSchemaVersion {
		t.Fatalf("CurrentTrafficDBSchema=%d != storage.CurrentSchemaVersion=%d", update.CurrentTrafficDBSchema, storage.CurrentSchemaVersion)
	}

	entries, err := os.ReadDir(filepath.Join("..", "..", "..", "migrations"))
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	re := regexp.MustCompile(`^([0-9]+)_.*\.go$`)
	var ids []string
	for _, e := range entries {
		if m := re.FindStringSubmatch(e.Name()); m != nil {
			ids = append(ids, m[1])
		}
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		t.Fatal("no numbered migrations found")
	}
	latest := ids[len(ids)-1]
	if update.CurrentPBMigration != latest {
		t.Fatalf("CurrentPBMigration=%q != latest migration %q", update.CurrentPBMigration, latest)
	}
}

func makeSignedTestManifest(t *testing.T, priv ed25519.PrivateKey, mutate func(*update.Manifest)) ([]byte, []byte, update.Manifest) {
	t.Helper()
	m := update.Manifest{
		Schema:          update.ManifestSchemaVersion,
		Publisher:       update.DefaultPublisher,
		Version:         "v0.2.0",
		Target:          "linux_amd64",
		Asset:           "ohmynet_v0.2.0_linux_amd64.tar.gz",
		Size:            4096,
		SHA256:          strings.Repeat("a", 64),
		CreatedAt:       time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC).Format(time.RFC3339),
		TrafficDBSchema: update.CurrentTrafficDBSchema,
		PBMigration:     update.CurrentPBMigration,
	}
	if mutate != nil {
		mutate(&m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	sig := update.SignManifestRaw(priv, raw)
	return raw, sig, m
}

func TestManifestSignVerifyAndOpenSSLCrossCheck(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	raw, sig, want := makeSignedTestManifest(t, priv1, nil)

	// 1. 多公钥轮换场景：第二把匹配也应通过
	got, err := update.VerifyManifestRaw(raw, sig, []ed25519.PublicKey{pub2, pub1}, update.DefaultPublisher, "linux_amd64", "v0.2.0")
	if err != nil {
		t.Fatalf("VerifyManifestRaw failed: %v", err)
	}
	if *got != want {
		t.Fatalf("verified manifest mismatch: got %+v, want %+v", *got, want)
	}

	// 2. 无内置公钥必须拒绝
	if _, err := update.VerifyManifestRaw(raw, sig, nil, update.DefaultPublisher, "linux_amd64", "v0.2.0"); !errors.Is(err, update.ErrNoTrustedKeys) {
		t.Fatalf("expected ErrNoTrustedKeys, got %v", err)
	}

	// 3. 篡改清单任意 1 字节 -> 拒绝
	tampered := append([]byte(nil), raw...)
	tampered[10] ^= 0x01
	if _, err := update.VerifyManifestRaw(tampered, sig, []ed25519.PublicKey{pub1}, update.DefaultPublisher, "linux_amd64", "v0.2.0"); !errors.Is(err, update.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on tampered manifest, got %v", err)
	}

	// 4. 篡改签名任意 1 字节 -> 拒绝
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 0x80
	if _, err := update.VerifyManifestRaw(raw, badSig, []ed25519.PublicKey{pub1}, update.DefaultPublisher, "linux_amd64", "v0.2.0"); !errors.Is(err, update.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on tampered sig, got %v", err)
	}

	// 5. 平台、版本、发布者不匹配 -> 拒绝
	if _, err := update.VerifyManifestRaw(raw, sig, []ed25519.PublicKey{pub1}, update.DefaultPublisher, "linux_arm64", "v0.2.0"); !errors.Is(err, update.ErrManifestMismatch) {
		t.Fatalf("expected ErrManifestMismatch on wrong target, got %v", err)
	}
	if _, err := update.VerifyManifestRaw(raw, sig, []ed25519.PublicKey{pub1}, update.DefaultPublisher, "linux_amd64", "v0.3.0"); !errors.Is(err, update.ErrManifestMismatch) {
		t.Fatalf("expected ErrManifestMismatch on wrong version, got %v", err)
	}
	if _, err := update.VerifyManifestRaw(raw, sig, []ed25519.PublicKey{pub1}, "Other/repo", "linux_amd64", "v0.2.0"); !errors.Is(err, update.ErrManifestMismatch) {
		t.Fatalf("expected ErrManifestMismatch on wrong publisher, got %v", err)
	}

	// 6. 归档大小超限（> 200 MiB）-> 拒绝
	oversizeRaw, oversizeSig, _ := makeSignedTestManifest(t, priv1, func(m *update.Manifest) {
		m.Size = update.MaxArchiveSizeBytes + 1
	})
	if _, err := update.VerifyManifestRaw(oversizeRaw, oversizeSig, []ed25519.PublicKey{pub1}, update.DefaultPublisher, "linux_amd64", "v0.2.0"); !errors.Is(err, update.ErrSizeLimitExceeded) {
		t.Fatalf("expected ErrSizeLimitExceeded, got %v", err)
	}

	// 7. 跨工具验证：使用本机 OpenSSL 3 验证 Go 签出的 .sig 与 PublicKeyToSPKIPEM 导出的公钥 PEM
	if opensslBin, err := exec.LookPath("openssl"); err == nil {
		tmp := t.TempDir()
		pubPEM, err := update.PublicKeyToSPKIPEM(pub1)
		if err != nil {
			t.Fatal(err)
		}
		pubPath := filepath.Join(tmp, "pub.pem")
		manPath := filepath.Join(tmp, "manifest.json")
		sigPath := filepath.Join(tmp, "manifest.json.sig")
		if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(manPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sigPath, sig, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(opensslBin, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pubPath, "-in", manPath, "-sigfile", sigPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("OpenSSL 3 failed to verify Go Ed25519 signature: %v (%s)", err, string(out))
		}
	}

	// 8. ParsePrivateKeyFile 校验 PKCS#8 PEM 解析
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv1)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "test.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatal(err)
	}
	parsedPriv, err := update.ParsePrivateKeyFile(keyPath)
	if err != nil {
		t.Fatalf("ParsePrivateKeyFile: %v", err)
	}
	if !bytes.Equal(parsedPriv, priv1) {
		t.Fatalf("parsed private key mismatch")
	}
}

func TestValidateDownloadURLAllowlist(t *testing.T) {
	good := []string{
		"https://github.com/Derrors/ohmynet/releases/download/v0.1.0/manifest-linux_amd64.json",
		"https://api.github.com/repos/Derrors/ohmynet/releases/latest",
		"https://objects.githubusercontent.com/github-production-release-asset/123",
		"https://release-assets.githubusercontent.com/github-production-release-asset/456",
	}
	for _, u := range good {
		if err := update.ValidateDownloadURL(u); err != nil {
			t.Fatalf("expected allowed URL %q, got %v", u, err)
		}
	}

	bad := []string{
		"http://github.com/Derrors/ohmynet/releases/latest",
		"https://evil.example.com/ohmynet.tar.gz",
		"https://github.com.evil.example.com/file",
		"https://user:pass@github.com/file",
		"https://github.com:8443/file",
		"file:///etc/passwd",
	}
	for _, u := range bad {
		if err := update.ValidateDownloadURL(u); !errors.Is(err, update.ErrUntrustedHost) {
			t.Fatalf("expected ErrUntrustedHost for %q, got %v", u, err)
		}
	}
}

func TestCheckVersionTransitionAndSchemaDowngrade(t *testing.T) {
	m020 := &update.Manifest{Version: "v0.2.0", TrafficDBSchema: 2, PBMigration: "1700000016"}
	m010SameSchema := &update.Manifest{Version: "v0.1.0", TrafficDBSchema: 2, PBMigration: "1700000016"}
	m010OldSchema := &update.Manifest{Version: "v0.1.0", TrafficDBSchema: 1, PBMigration: "1700000015"}
	mMinFrom := &update.Manifest{Version: "v0.3.0", TrafficDBSchema: 2, PBMigration: "1700000016", MinSupportedFrom: "v0.2.0"}

	// 正常升级 v0.1.0 -> v0.2.0
	if err := update.CheckVersionTransition("v0.1.0", m020, update.VersionTransitionOptions{
		CurrentTrafficDBSchema: 2, CurrentPBMigration: "1700000016",
	}); err != nil {
		t.Fatalf("upgrade should pass: %v", err)
	}

	// 开发版本不传 --version 必须拒绝，显式传 --version 允许
	if err := update.CheckVersionTransition("dev", m020, update.VersionTransitionOptions{}); !errors.Is(err, update.ErrDevVersionRequiresExplicitTarget) {
		t.Fatalf("dev without explicit version should fail, got %v", err)
	}
	if err := update.CheckVersionTransition("m7", m020, update.VersionTransitionOptions{ExplicitVersion: true}); err != nil {
		t.Fatalf("m7 with explicit version should pass: %v", err)
	}

	// min_supported_from 拦截
	if err := update.CheckVersionTransition("v0.1.0", mMinFrom, update.VersionTransitionOptions{}); !errors.Is(err, update.ErrUnsupportedUpgradePath) {
		t.Fatalf("expected ErrUnsupportedUpgradePath, got %v", err)
	}

	// 降级不加 --allow-downgrade -> 拒绝
	if err := update.CheckVersionTransition("v0.2.0", m010SameSchema, update.VersionTransitionOptions{
		CurrentTrafficDBSchema: 2, CurrentPBMigration: "1700000016",
	}); !errors.Is(err, update.ErrDowngradeNotAllowed) {
		t.Fatalf("expected ErrDowngradeNotAllowed, got %v", err)
	}

	// 同 schema 降级加 --allow-downgrade -> 允许
	if err := update.CheckVersionTransition("v0.2.0", m010SameSchema, update.VersionTransitionOptions{
		AllowDowngrade: true, CurrentTrafficDBSchema: 2, CurrentPBMigration: "1700000016",
	}); err != nil {
		t.Fatalf("same-schema downgrade with --allow-downgrade should pass: %v", err)
	}

	// 跨 schema 降级仅加 --allow-downgrade 不带 --restore-snapshot -> 拒绝
	if err := update.CheckVersionTransition("v0.2.0", m010OldSchema, update.VersionTransitionOptions{
		AllowDowngrade: true, CurrentTrafficDBSchema: 2, CurrentPBMigration: "1700000016",
	}); !errors.Is(err, update.ErrSchemaDowngradeRequiresSnapshot) {
		t.Fatalf("expected ErrSchemaDowngradeRequiresSnapshot, got %v", err)
	}

	// 跨 schema 降级同时带 --allow-downgrade 与 --restore-snapshot -> 允许
	if err := update.CheckVersionTransition("v0.2.0", m010OldSchema, update.VersionTransitionOptions{
		AllowDowngrade: true, RestoreSnapshotID: "v0.1.0-20261213T000000Z",
		CurrentTrafficDBSchema: 2, CurrentPBMigration: "1700000016",
	}); err != nil {
		t.Fatalf("cross-schema downgrade with snapshot should pass: %v", err)
	}
}

func makeTarGz(t *testing.T, writeEntries func(*tar.Writer)) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.tar.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	writeEntries(tw)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSafeExtractTarGzRejectsTraversalSymlinkAndSizeBomb(t *testing.T) {
	// 1. 合法归档
	goodArchive := makeTarGz(t, func(tw *tar.Writer) {
		body := []byte("hello-ohmynet")
		_ = tw.WriteHeader(&tar.Header{Name: "ohmynet", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	})
	dest := filepath.Join(t.TempDir(), "out")
	files, err := update.SafeExtractTarGz(goodArchive, dest, 1024*1024)
	if err != nil || len(files) != 1 || files[0] != "ohmynet" {
		t.Fatalf("good extract failed: files=%v err=%v", files, err)
	}

	// 2. 拒绝路径穿越 (..)
	travArchive := makeTarGz(t, func(tw *tar.Writer) {
		body := []byte("evil")
		_ = tw.WriteHeader(&tar.Header{Name: "../escape", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	})
	if _, err := update.SafeExtractTarGz(travArchive, t.TempDir(), 1024*1024); !errors.Is(err, update.ErrUnsafeArchiveEntry) {
		t.Fatalf("expected ErrUnsafeArchiveEntry on traversal, got %v", err)
	}

	// 3. 拒绝绝对路径
	absArchive := makeTarGz(t, func(tw *tar.Writer) {
		body := []byte("evil")
		_ = tw.WriteHeader(&tar.Header{Name: "/etc/evil", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	})
	if _, err := update.SafeExtractTarGz(absArchive, t.TempDir(), 1024*1024); !errors.Is(err, update.ErrUnsafeArchiveEntry) {
		t.Fatalf("expected ErrUnsafeArchiveEntry on absolute path, got %v", err)
	}

	// 4. 拒绝符号链接
	symArchive := makeTarGz(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "link", Linkname: "/etc/passwd", Mode: 0o777, Typeflag: tar.TypeSymlink})
	})
	if _, err := update.SafeExtractTarGz(symArchive, t.TempDir(), 1024*1024); !errors.Is(err, update.ErrUnsafeArchiveEntry) {
		t.Fatalf("expected ErrUnsafeArchiveEntry on symlink, got %v", err)
	}

	// 5. 拒绝解压总大小超限（gzip 炸弹保护）
	bigArchive := makeTarGz(t, func(tw *tar.Writer) {
		body := bytes.Repeat([]byte("A"), 64*1024)
		_ = tw.WriteHeader(&tar.Header{Name: "big.bin", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	})
	if _, err := update.SafeExtractTarGz(bigArchive, t.TempDir(), 16*1024); !errors.Is(err, update.ErrSizeLimitExceeded) {
		t.Fatalf("expected ErrSizeLimitExceeded on inflated limit, got %v", err)
	}
}

func TestVerifyAgentManifestRawIsolation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentMan := update.Manifest{
		Schema:    update.ManifestSchemaVersion,
		Publisher: "Derrors/ohmynet",
		Version:   "v1.0.0",
		Target:    "linux_amd64",
		Asset:     update.AgentAssetFilename("v1.0.0", "linux_amd64"),
		Size:      12345,
		SHA256:    strings.Repeat("b", 64),
		CreatedAt: "2026-12-13T00:00:00Z",
	}
	rawAgent, err := json.MarshalIndent(agentMan, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	agentSig := update.SignManifestRaw(priv, rawAgent)

	// 1. 合法 agent 清单必须通过 VerifyAgentManifestRaw
	got, err := update.VerifyAgentManifestRaw(rawAgent, agentSig, []ed25519.PublicKey{pub}, "Derrors/ohmynet", "linux_amd64", "v1.0.0")
	if err != nil {
		t.Fatalf("VerifyAgentManifestRaw failed: %v", err)
	}
	if got.Asset != "ohmynet-agent_v1.0.0_linux_amd64.tar.gz" {
		t.Fatalf("unexpected agent asset: %q", got.Asset)
	}

	// 2. 控制面 VerifyManifestRaw 必须拒绝 agent 清单，防止误将 agent 装成控制面
	if _, err := update.VerifyManifestRaw(rawAgent, agentSig, []ed25519.PublicKey{pub}, "Derrors/ohmynet", "linux_amd64", "v1.0.0"); !errors.Is(err, update.ErrManifestMismatch) {
		t.Fatalf("expected control-plane verifier to reject agent manifest, got %v", err)
	}

	// 3. VerifyAgentManifestRaw 必须拒绝携带数据库 schema 的清单
	agentMan.TrafficDBSchema = 1
	rawBad, _ := json.Marshal(agentMan)
	badSig := update.SignManifestRaw(priv, rawBad)
	if _, err := update.VerifyAgentManifestRaw(rawBad, badSig, []ed25519.PublicKey{pub}, "Derrors/ohmynet", "linux_amd64", "v1.0.0"); !errors.Is(err, update.ErrManifestMismatch) {
		t.Fatalf("expected agent verifier to reject manifest with traffic_db_schema, got %v", err)
	}
}
