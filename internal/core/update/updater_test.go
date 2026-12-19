package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/audit"
)

type fakeServiceManager struct {
	mu           sync.Mutex
	inactive     bool
	events       []string
	onIsActive   func() (bool, error)
	onStart      func() error
	onStop       func() error
	onHealth     func(expectedVersion string) error
	healthCalled int
}

func (f *fakeServiceManager) IsActive(_ context.Context) (bool, error) {
	f.mu.Lock()
	fn := f.onIsActive
	inactive := f.inactive
	f.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return !inactive, nil
}

func (f *fakeServiceManager) setInactive(v bool) {
	f.mu.Lock()
	f.inactive = v
	f.mu.Unlock()
}

func (f *fakeServiceManager) Stop(_ context.Context) error {
	f.mu.Lock()
	f.events = append(f.events, "stop")
	fn := f.onStop
	f.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return nil
}

func (f *fakeServiceManager) Start(_ context.Context) error {
	f.mu.Lock()
	f.events = append(f.events, "start")
	fn := f.onStart
	f.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return nil
}

func (f *fakeServiceManager) HealthCheck(_ context.Context, expectedVersion string, _ time.Duration) error {
	f.mu.Lock()
	f.healthCalled++
	f.events = append(f.events, "health:"+expectedVersion)
	fn := f.onHealth
	f.mu.Unlock()
	if fn != nil {
		return fn(expectedVersion)
	}
	return nil
}

func (f *fakeServiceManager) snapshotEvents() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.events))
	copy(out, f.events)
	return out
}

type fakeAuditRecorder struct {
	mu     sync.Mutex
	events []audit.Event
}

func (r *fakeAuditRecorder) Record(_ context.Context, ev audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
	return nil
}

func buildSignedReleaseDir(t *testing.T, priv ed25519.PrivateKey, publisher, ver, target string, trafficSchema int, pbMig, minSupportedFrom string, binContent []byte) (dir string, manifest *Manifest) {
	t.Helper()
	dir = t.TempDir()
	asset := fmt.Sprintf("ohmynet_%s_%s.tar.gz", ver, target)
	archivePath := filepath.Join(dir, asset)

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	files := map[string][]byte{
		"ohmynet":              binContent,
		"LICENSE":              []byte("Apache-2.0\n"),
		"NOTICE":               []byte("ohmynet\n"),
		"THIRD_PARTY_LICENSES": []byte("# Licenses\n"),
	}
	for name, body := range files {
		mode := int64(0o644)
		if name == "ohmynet" {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     mode,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatalf("tar header %s: %v", name, err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatalf("tar write %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	if err := os.WriteFile(archivePath, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write archive: %v", err)
	}
	sum := sha256.Sum256(buf.Bytes())

	m := Manifest{
		Schema:           ManifestSchemaVersion,
		Publisher:        publisher,
		Version:          ver,
		Target:           target,
		Asset:            asset,
		Size:             int64(buf.Len()),
		SHA256:           hex.EncodeToString(sum[:]),
		CreatedAt:        "2026-12-13T00:00:00Z",
		TrafficDBSchema:  trafficSchema,
		PBMigration:      pbMig,
		MinSupportedFrom: minSupportedFrom,
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	raw = append(raw, '\n')
	sig := SignManifestRaw(priv, raw)

	manifestName := fmt.Sprintf("manifest-%s.json", target)
	if err := os.WriteFile(filepath.Join(dir, manifestName), raw, 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, manifestName+".sig"), sig, 0o644); err != nil {
		t.Fatalf("write sig: %v", err)
	}
	return dir, &m
}

func seedTestDataDir(t *testing.T, dataDir string, trafficSchema int, appMigrationFile string) (masterKey []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dataDir, "pb_data"), 0o700); err != nil {
		t.Fatalf("mkdir pb_data: %v", err)
	}
	masterKey = []byte("test-master-key-do-not-touch-0123456789\n")
	if err := os.WriteFile(filepath.Join(dataDir, "master.key"), masterKey, 0o600); err != nil {
		t.Fatalf("write master.key: %v", err)
	}

	// Create real SQLite traffic.db with WAL + user_version
	tdb, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dataDir, "traffic.db"))+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("open traffic.db: %v", err)
	}
	if _, err := tdb.Exec(fmt.Sprintf("PRAGMA user_version = %d; CREATE TABLE sample(id INT, v TEXT); INSERT INTO sample VALUES (1, 'before');", trafficSchema)); err != nil {
		t.Fatalf("seed traffic.db: %v", err)
	}
	_ = tdb.Close()

	// Create real SQLite pb_data/data.db including PocketBase system migration 1778828400 (which MUST be ignored!)
	pdb, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dataDir, "pb_data", "data.db"))+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("open pb_data/data.db: %v", err)
	}
	if _, err := pdb.Exec(`
		CREATE TABLE _migrations (file TEXT PRIMARY KEY, applied INTEGER);
		INSERT INTO _migrations VALUES ('1640988000_init.go', 1);
		INSERT INTO _migrations VALUES ('1778828400_normalize_indexes.go', 1);
		INSERT INTO _migrations VALUES ('1700000001_initial_collections.go', 1);
		CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT);
		INSERT INTO kv VALUES ('state', 'original-v0.1.0');
	`); err != nil {
		t.Fatalf("seed pb_data/data.db: %v", err)
	}
	if appMigrationFile != "" {
		if _, err := pdb.Exec(`INSERT OR REPLACE INTO _migrations VALUES (?, 1)`, appMigrationFile); err != nil {
			t.Fatalf("insert app migration: %v", err)
		}
	}
	_ = pdb.Close()
	return masterKey
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func newTestUpdater(t *testing.T, pub ed25519.PublicKey, dataDir, binPath string, mgr ServiceManager) *Updater {
	t.Helper()
	return &Updater{
		CurrentVersion:         "v0.1.0",
		CurrentTrafficDBSchema: CurrentTrafficDBSchema,
		CurrentPBMigration:     CurrentPBMigration,
		Publisher:              "Derrors/ohmynet",
		PublicKeys:             []ed25519.PublicKey{pub},
		Target:                 "linux_amd64",
		DataDir:                dataDir,
		BinPath:                binPath,
		EnvFile:                filepath.Join(dataDir, "ohmynet.env"),
		ServiceMgr:             mgr,
		Now:                    func() time.Time { return time.Date(2026, 12, 13, 4, 0, 0, 0, time.UTC) },
		GetEUID:                func() int { return 0 },
		IsInContainer:          func() bool { return false },
		FreeSpaceFn:            func(string) (uint64, error) { return 10 << 30, nil },
		HealthTimeout:          2 * time.Second,
	}
}

func TestReadDataDirSchemaIgnoresPocketBaseSystemMigrations(t *testing.T) {
	dataDir := t.TempDir()
	seedTestDataDir(t, dataDir, 2, "1700000016_m7_mihomo_sample_interval.go")

	trafficSchema, pbMig, err := ReadDataDirSchema(dataDir)
	if err != nil {
		t.Fatalf("ReadDataDirSchema failed: %v", err)
	}
	if trafficSchema != 2 {
		t.Fatalf("expected trafficSchema=2, got %d", trafficSchema)
	}
	if pbMig != "1700000016" {
		t.Fatalf("expected pbMig=1700000016 (ignoring PB system migration 1778828400), got %q", pbMig)
	}
}

func TestUpdaterPrivilegesContainerAndEmbeddedKeyGuards(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	dataDir := t.TempDir()
	binPath := filepath.Join(t.TempDir(), "ohmynet")
	mgr := &fakeServiceManager{}

	// 1. Non-root rejected
	u := newTestUpdater(t, pub, dataDir, binPath, mgr)
	u.GetEUID = func() int { return 1000 }
	if _, err := u.Status(); !errors.Is(err, ErrNotRoot) {
		t.Fatalf("expected ErrNotRoot, got %v", err)
	}

	// 2. Container rejected
	u2 := newTestUpdater(t, pub, dataDir, binPath, mgr)
	u2.IsInContainer = func() bool { return true }
	if _, err := u2.Apply(context.Background(), ApplyOptions{Version: "v0.2.0"}); !errors.Is(err, ErrRunningInContainer) {
		t.Fatalf("expected ErrRunningInContainer, got %v", err)
	}

	// 3. OHMYNET_IN_CONTAINER=1 reports container=true (no production bypass env exists)
	t.Setenv("OHMYNET_IN_CONTAINER", "1")
	if !IsRunningInContainer() {
		t.Fatal("OHMYNET_IN_CONTAINER=1 must report container=true")
	}

	// 4. Missing embedded keys rejected on check & apply
	u3 := newTestUpdater(t, pub, dataDir, binPath, mgr)
	u3.PublicKeys = nil
	if _, err := u3.Check(context.Background(), CheckOptions{}); !errors.Is(err, ErrNoTrustedKeys) {
		t.Fatalf("expected ErrNoTrustedKeys, got %v", err)
	}
}

func TestUpdaterApplySignatureTamperManifestTamperArchiveAndMismatch(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)

	dataDir := t.TempDir()
	seedTestDataDir(t, dataDir, 2, "1700000016_m7_mihomo_sample_interval.go")
	binPath := filepath.Join(t.TempDir(), "ohmynet")
	origBin := []byte("ohmynet-binary-v0.1.0")
	if err := os.WriteFile(binPath, origBin, 0o755); err != nil {
		t.Fatal(err)
	}

	mgr := &fakeServiceManager{}
	u := newTestUpdater(t, pub, dataDir, binPath, mgr)

	// Case 1: Wrong signing key -> signature verification fails
	badKeyDir, _ := buildSignedReleaseDir(t, wrongPriv, "Derrors/ohmynet", "v0.2.0", "linux_amd64", 2, "1700000016", "", []byte("bad"))
	if _, err := u.Apply(context.Background(), ApplyOptions{FromDir: badKeyDir, Version: "v0.2.0"}); err == nil {
		t.Fatal("expected signature failure for wrong signing key")
	}

	// Case 2: Tampered manifest (1 byte flipped)
	tamperManDir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.2.0", "linux_amd64", 2, "1700000016", "", []byte("v2"))
	manPath := filepath.Join(tamperManDir, "manifest-linux_amd64.json")
	rawMan, _ := os.ReadFile(manPath)
	rawMan[len(rawMan)-3] ^= 0x01
	_ = os.WriteFile(manPath, rawMan, 0o644)
	if _, err := u.Apply(context.Background(), ApplyOptions{FromDir: tamperManDir, Version: "v0.2.0"}); err == nil {
		t.Fatal("expected tampered manifest rejection")
	}

	// Case 3: Tampered archive (1 byte flipped)
	tamperArcDir, m := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.2.0", "linux_amd64", 2, "1700000016", "", []byte("v2"))
	arcPath := filepath.Join(tamperArcDir, m.Asset)
	rawArc, _ := os.ReadFile(arcPath)
	rawArc[len(rawArc)/2] ^= 0x01
	_ = os.WriteFile(arcPath, rawArc, 0o644)
	if _, err := u.Apply(context.Background(), ApplyOptions{FromDir: tamperArcDir, Version: "v0.2.0"}); err == nil {
		t.Fatal("expected tampered archive sha256 rejection")
	}

	// Service must never have been stopped and binary must remain untouched!
	if len(mgr.snapshotEvents()) != 0 {
		t.Fatalf("service must not be touched on verification failure, got events: %v", mgr.snapshotEvents())
	}
	gotBin, _ := os.ReadFile(binPath)
	if !bytes.Equal(gotBin, origBin) {
		t.Fatal("binary modified after failed verification")
	}
}

func TestUpdaterHTTPDownloadSizeLimitAndRedirectAllowlist(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	dataDir := t.TempDir()
	binPath := filepath.Join(t.TempDir(), "ohmynet")
	mgr := &fakeServiceManager{}

	// Serve:
	// - /repos/Derrors/ohmynet/releases/latest -> redirects to evil.example.com (must be refused!)
	// - /oversize -> returns 2 MiB body (exceeds MaxManifestSizeBytes 1 MiB!)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Derrors/ohmynet/releases/latest":
			if r.URL.Query().Get("mode") == "" {
				http.Redirect(w, r, "https://evil.example.com/latest.json", http.StatusFound)
				return
			}
		case "/oversize":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("A"), int(MaxManifestSizeBytes)+64))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	srvURL, _ := url.Parse(srv.URL)
	allowOnlyTestServer := func(raw string) error {
		p, err := url.Parse(raw)
		if err != nil {
			return err
		}
		if p.Host == srvURL.Host {
			return nil
		}
		return ValidateDownloadURL(raw)
	}

	// 1. Non-allowlisted initial host rejected by real ValidateDownloadURL
	uReal := newTestUpdater(t, pub, dataDir, binPath, mgr)
	uReal.GitHubAPIBase = "https://evil.example.com"
	if _, err := uReal.Check(context.Background(), CheckOptions{}); !errors.Is(err, ErrUntrustedHost) {
		t.Fatalf("expected ErrUntrustedHost, got: %v", err)
	}

	// 2. Redirect to non-allowlisted host rejected on hop
	uRedir := newTestUpdater(t, pub, dataDir, binPath, mgr)
	uRedir.ValidateURLFn = allowOnlyTestServer
	uRedir.GitHubAPIBase = srv.URL
	uRedir.HTTPClient = uRedir.buildDownloadHTTPClient()
	if _, err := uRedir.Check(context.Background(), CheckOptions{}); err == nil || !strings.Contains(err.Error(), "redirect refused") {
		t.Fatalf("expected redirect refusal error, got: %v", err)
	}

	// 3. Oversized download rejected with ErrSizeLimitExceeded
	if _, err := uRedir.fetchBytes(context.Background(), srv.URL+"/oversize", MaxManifestSizeBytes, ""); !errors.Is(err, ErrSizeLimitExceeded) {
		t.Fatalf("expected ErrSizeLimitExceeded, got: %v", err)
	}
}

func TestUpdaterApplySuccessAndHealthFailureFullByteForByteRollback(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dataDir := t.TempDir()
	masterKey := seedTestDataDir(t, dataDir, CurrentTrafficDBSchema, "1700000016_m7_mihomo_sample_interval.go")
	binPath := filepath.Join(t.TempDir(), "ohmynet")
	origBin := []byte("ohmynet-binary-v0.1.0-payload")
	if err := os.WriteFile(binPath, origBin, 0o755); err != nil {
		t.Fatal(err)
	}

	// Build v0.2.0 (good) and v0.3.0-bad (will fail health check)
	v2Bin := []byte("ohmynet-binary-v0.2.0-payload")
	v2Dir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.2.0", "linux_amd64", CurrentTrafficDBSchema, CurrentPBMigration, "", v2Bin)

	mgr := &fakeServiceManager{}
	u := newTestUpdater(t, pub, dataDir, binPath, mgr)

	// Step A: Upgrade v0.1.0 -> v0.2.0 succeeds
	res, err := u.Apply(context.Background(), ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
	if err != nil {
		t.Fatalf("upgrade v0.1.0 -> v0.2.0 failed: %v", err)
	}
	if res.FromVersion != "v0.1.0" || res.ToVersion != "v0.2.0" || res.SnapshotID == "" {
		t.Fatalf("unexpected apply result: %+v", res)
	}
	gotBin, _ := os.ReadFile(binPath)
	if !bytes.Equal(gotBin, v2Bin) {
		t.Fatal("binary not replaced with v0.2.0")
	}
	prevBin, _ := os.ReadFile(binPath + ".prev")
	if !bytes.Equal(prevBin, origBin) {
		t.Fatal("ohmynet.prev does not match original v0.1.0 binary")
	}

	// Drain pending audit from successful upgrade
	rec := &fakeAuditRecorder{}
	if n := DrainPendingAudits(context.Background(), dataDir, rec, nil); n != 1 {
		t.Fatalf("expected 1 drained audit event, got %d", n)
	}
	if rec.events[0].Action != audit.ActionSystemUpdate || rec.events[0].Result != audit.ResultOK {
		t.Fatalf("unexpected audit event: %+v", rec.events[0])
	}

	// Record exact pre-upgrade hashes of v0.2.0 state BEFORE attempting v0.3.0-bad
	preTrafficHash := fileSHA256(t, filepath.Join(dataDir, "traffic.db"))
	prePBHash := fileSHA256(t, filepath.Join(dataDir, "pb_data", "data.db"))
	preBinHash := fileSHA256(t, binPath)

	// Step B: Attempt v0.3.0-bad which mutates DB on start and fails health check -> MUST roll back byte-for-byte!
	v3BadBin := []byte("ohmynet-binary-v0.3.0-bad")
	v3BadDir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.3.0-bad", "linux_amd64", CurrentTrafficDBSchema, CurrentPBMigration, "", v3BadBin)

	firstStart := true
	badMgr := &fakeServiceManager{
		onStart: func() error {
			if firstStart {
				firstStart = false
				// Simulate bad binary modifying both databases during failed startup!
				tdb, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dataDir, "traffic.db")))
				if err == nil {
					_, _ = tdb.Exec("INSERT INTO sample VALUES (999, 'corrupted-by-v3-bad')")
					_ = tdb.Close()
				}
				pdb, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dataDir, "pb_data", "data.db")))
				if err == nil {
					_, _ = pdb.Exec("UPDATE kv SET v = 'corrupted-by-v3-bad' WHERE k = 'state'")
					_ = pdb.Close()
				}
			}
			return nil
		},
		onHealth: func(expectedVersion string) error {
			return fmt.Errorf("simulated health failure for %s", expectedVersion)
		},
	}

	u2 := newTestUpdater(t, pub, dataDir, binPath, badMgr)
	u2.CurrentVersion = "v0.2.0"
	u2.Now = func() time.Time { return time.Date(2026, 12, 13, 5, 0, 0, 0, time.UTC) }

	if _, err := u2.Apply(context.Background(), ApplyOptions{FromDir: v3BadDir, Version: "v0.3.0-bad"}); err == nil {
		t.Fatal("expected error when health check fails")
	}

	// Verify exact sequence: stop -> start -> health -> stop -> start (restarted rolled-back service)
	evts := badMgr.snapshotEvents()
	wantEvts := []string{"stop", "start", "health:v0.3.0-bad", "stop", "start"}
	if strings.Join(evts, ",") != strings.Join(wantEvts, ",") {
		t.Fatalf("unexpected service lifecycle events:\n got: %v\nwant: %v", evts, wantEvts)
	}

	// Verify byte-for-byte identity of binary, traffic.db, pb_data/data.db, and untouched master.key!
	if got := fileSHA256(t, binPath); got != preBinHash {
		t.Fatalf("binary not rolled back byte-for-byte: got %s, want %s", got, preBinHash)
	}
	if got := fileSHA256(t, filepath.Join(dataDir, "traffic.db")); got != preTrafficHash {
		t.Fatalf("traffic.db not rolled back byte-for-byte: got %s, want %s", got, preTrafficHash)
	}
	if got := fileSHA256(t, filepath.Join(dataDir, "pb_data", "data.db")); got != prePBHash {
		t.Fatalf("pb_data/data.db not rolled back byte-for-byte: got %s, want %s", got, prePBHash)
	}
	gotKey, _ := os.ReadFile(filepath.Join(dataDir, "master.key"))
	if !bytes.Equal(gotKey, masterKey) {
		t.Fatal("master.key was modified during rollback!")
	}

	st, err := ReadStatusFile(dataDir)
	if err != nil || st == nil {
		t.Fatalf("read status after rollback: %v", err)
	}
	if st.LastApplyResult != ApplyResultRolledBack || !strings.Contains(st.LastApplyError, "simulated health failure") {
		t.Fatalf("unexpected status after rollback: %+v", st)
	}

	if n := DrainPendingAudits(context.Background(), dataDir, rec, nil); n != 1 {
		t.Fatalf("expected 1 drained rollback audit event, got %d", n)
	}
	if rec.events[1].Result != audit.ResultError || rec.events[1].Detail["outcome"] != ApplyResultRolledBack {
		t.Fatalf("unexpected rollback audit event: %+v", rec.events[1])
	}
}

func TestUpdaterInsufficientDiskSpaceAbortsAndRestartsService(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dataDir := t.TempDir()
	seedTestDataDir(t, dataDir, CurrentTrafficDBSchema, "1700000016_m7_mihomo_sample_interval.go")
	binPath := filepath.Join(t.TempDir(), "ohmynet")
	origBin := []byte("ohmynet-v0.1.0")
	_ = os.WriteFile(binPath, origBin, 0o755)

	v2Dir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.2.0", "linux_amd64", CurrentTrafficDBSchema, CurrentPBMigration, "", []byte("ohmynet-v0.2.0"))
	mgr := &fakeServiceManager{}
	u := newTestUpdater(t, pub, dataDir, binPath, mgr)
	u.FreeSpaceFn = func(string) (uint64, error) { return 1024, nil }

	_, err := u.Apply(context.Background(), ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"})
	if err == nil || !strings.Contains(err.Error(), "insufficient disk space") {
		t.Fatalf("expected insufficient disk space error, got: %v", err)
	}
	// Must have stopped service, failed snapshot, restarted service, and NEVER touched binary!
	if got := strings.Join(mgr.snapshotEvents(), ","); got != "stop,start" {
		t.Fatalf("expected service stop then restart on snapshot failure, got %q", got)
	}
	gotBin, _ := os.ReadFile(binPath)
	if !bytes.Equal(gotBin, origBin) {
		t.Fatal("binary modified despite insufficient disk space")
	}
}

func TestUpdaterDowngradeGuardsAndCrossSchemaSnapshotRestore(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dataDir := t.TempDir()
	seedTestDataDir(t, dataDir, 2, "1700000016_m7_mihomo_sample_interval.go")
	binPath := filepath.Join(t.TempDir(), "ohmynet")
	_ = os.WriteFile(binPath, []byte("ohmynet-v0.2.0"), 0o755)

	// Create a valid schema-v2 snapshot before simulating schema-v3 DB
	snapV2, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 13, 1, 0, 0, 0, time.UTC), func(string) (uint64, error) {
		return 10 << 30, nil
	})
	if err != nil {
		t.Fatalf("create v2 snapshot: %v", err)
	}

	// Bump live traffic.db to schema 3
	tdb, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dataDir, "traffic.db")))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = tdb.Exec("PRAGMA user_version = 3; UPDATE sample SET v = 'schema-v3-data';")
	_ = tdb.Close()

	v1Dir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.1.0", "linux_amd64", 2, "1700000016", "", []byte("ohmynet-v0.1.0"))
	mgr := &fakeServiceManager{}
	u := newTestUpdater(t, pub, dataDir, binPath, mgr)
	u.CurrentVersion = "v0.2.0"
	u.CurrentTrafficDBSchema = 3

	// 1. Refused without --allow-downgrade
	if _, err := u.Apply(context.Background(), ApplyOptions{FromDir: v1Dir, Version: "v0.1.0"}); err == nil {
		t.Fatal("expected downgrade refusal without --allow-downgrade")
	}

	// 2. Refused even with --allow-downgrade because schema 3 -> 2 requires --restore-snapshot
	if _, err := u.Apply(context.Background(), ApplyOptions{FromDir: v1Dir, Version: "v0.1.0", AllowDowngrade: true}); err == nil {
		t.Fatal("expected cross-schema downgrade refusal without --restore-snapshot")
	}

	// 3. Succeeds with --allow-downgrade + --restore-snapshot pointing to schema-v2 snapshot
	res, err := u.Apply(context.Background(), ApplyOptions{
		FromDir:         v1Dir,
		Version:         "v0.1.0",
		AllowDowngrade:  true,
		RestoreSnapshot: snapV2.ID,
	})
	if err != nil {
		t.Fatalf("cross-schema downgrade with --restore-snapshot failed: %v", err)
	}
	if res.ToVersion != "v0.1.0" {
		t.Fatalf("unexpected target version: %+v", res)
	}

	// Verify restored traffic.db is back at schema 2!
	gotSchema, _, err := ReadDataDirSchema(dataDir)
	if err != nil || gotSchema != 2 {
		t.Fatalf("expected restored traffic.db schema=2, got %d (err=%v)", gotSchema, err)
	}

	// 4. Dev build requires explicit --version on apply
	uDev := newTestUpdater(t, pub, dataDir, binPath, mgr)
	uDev.CurrentVersion = "dev"
	if _, err := uDev.Apply(context.Background(), ApplyOptions{FromDir: v1Dir}); err == nil || !strings.Contains(err.Error(), "development build") {
		t.Fatalf("expected dev build explicit --version error, got: %v", err)
	}
}

func TestUpdaterConcurrentLockAndSnapshotPruningAndRunPolicies(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dataDir := t.TempDir()
	seedTestDataDir(t, dataDir, 2, "1700000016_m7_mihomo_sample_interval.go")
	binPath := filepath.Join(t.TempDir(), "ohmynet")
	_ = os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755)

	// 1. Concurrent lock rejection
	unlock, err := acquireUpdateLock(dataDir)
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	u := newTestUpdater(t, pub, dataDir, binPath, &fakeServiceManager{})
	if _, err := u.Apply(context.Background(), ApplyOptions{Version: "v0.2.0"}); !errors.Is(err, ErrUpdateInProgress) {
		unlock()
		t.Fatalf("expected ErrUpdateInProgress when lock is held, got %v", err)
	}
	unlock()

	// 2. Snapshot pruning keeps at most MaxRetainedSnapshots (2)
	for i := 1; i <= 3; i++ {
		if _, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", time.Date(2026, 12, 13, i, 0, 0, 0, time.UTC), func(string) (uint64, error) {
			return 10 << 30, nil
		}); err != nil {
			t.Fatalf("create snapshot %d: %v", i, err)
		}
	}
	entries, err := os.ReadDir(filepath.Join(dataDir, SnapshotsDirName))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != MaxRetainedSnapshots {
		t.Fatalf("expected %d retained snapshots after pruning, got %d", MaxRetainedSnapshots, len(entries))
	}

	// 3. Policy=off in Run() skips without touching network
	_ = os.WriteFile(u.EnvFile, []byte("OHMYNET_UPDATE_POLICY=off\n"), 0o640)
	t.Setenv("OHMYNET_UPDATE_POLICY", "")
	u.GitHubAPIBase = "https://invalid.example.invalid"
	if st, err := u.Run(context.Background()); err != nil || st != nil {
		t.Fatalf("expected nil, nil for policy=off, got st=%+v err=%v", st, err)
	}

	// 4. Dev build check records note and UpdateAvailable=false
	v2Dir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.2.0", "linux_amd64", 2, "1700000016", "", []byte("v2"))
	uDev := newTestUpdater(t, pub, dataDir, binPath, &fakeServiceManager{})
	uDev.CurrentVersion = "dev"
	st, err := uDev.Check(context.Background(), CheckOptions{FromDir: v2Dir})
	if err != nil {
		t.Fatalf("dev check failed: %v", err)
	}
	if st.UpdateAvailable || st.LatestVersion != "v0.2.0" || !strings.Contains(st.Note, "development build") {
		t.Fatalf("unexpected dev check status: %+v", st)
	}
}

func TestSystemdServiceManagerHealthCheckAndURLNormalization(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:8787": "http://127.0.0.1:8787/api/health",
		"0.0.0.0:8787":   "http://127.0.0.1:8787/api/health",
		":9000":          "http://127.0.0.1:9000/api/health",
		"[::]:8787":      "http://[::1]:8787/api/health",
	}
	for in, want := range cases {
		if got := HealthURLFromListenAddr(in); got != want {
			t.Fatalf("HealthURLFromListenAddr(%q) = %q, want %q", in, got, want)
		}
	}

	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/health" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		calls++
		c := calls
		mu.Unlock()
		ver := "v0.1.0"
		if c >= 2 {
			ver = "v0.2.0"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"code":200,"message":"API is healthy.","data":{"version":%q}}`, ver)
	}))
	defer srv.Close()

	mgr := &SystemdServiceManager{
		HealthURL:    srv.URL + "/api/health",
		HTTPClient:   srv.Client(),
		PollInterval: 20 * time.Millisecond,
	}
	if err := mgr.HealthCheck(context.Background(), "v0.2.0", 2*time.Second); err != nil {
		t.Fatalf("expected HealthCheck to pass on second poll, got: %v", err)
	}
	if err := mgr.HealthCheck(context.Background(), "v9.9.9", 80*time.Millisecond); err == nil || !strings.Contains(err.Error(), "version mismatch") {
		t.Fatalf("expected version mismatch timeout error, got: %v", err)
	}
}

func TestUpdaterDefaultHealthCheckClientIgnoresProxyEnv(t *testing.T) {
	// 构造不可达的宿主机代理环境变量，并清空 NO_PROXY，模拟 OHMYNET_LISTEN 为局域网地址且环境配置代理的场景。
	t.Setenv("HTTP_PROXY", "http://192.0.2.99:8080")
	t.Setenv("http_proxy", "http://192.0.2.99:8080")
	t.Setenv("HTTPS_PROXY", "http://192.0.2.99:8080")
	t.Setenv("https_proxy", "http://192.0.2.99:8080")
	t.Setenv("ALL_PROXY", "socks5://192.0.2.99:1080")
	t.Setenv("all_proxy", "socks5://192.0.2.99:1080")
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/health" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":200,"message":"API is healthy.","data":{"version":"v0.2.0"}}`))
	}))
	defer srv.Close()

	u, err := NewDefaultUpdater(t.TempDir(), filepath.Join(t.TempDir(), "ohmynet"), filepath.Join(t.TempDir(), "ohmynet.env"), "http://192.168.1.10:8787/api/health")
	if err != nil {
		t.Fatalf("NewDefaultUpdater: %v", err)
	}
	sm, ok := u.ServiceMgr.(*SystemdServiceManager)
	if !ok {
		t.Fatalf("expected *SystemdServiceManager, got %T", u.ServiceMgr)
	}
	tr, ok := sm.HTTPClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport for health check client, got %T", sm.HTTPClient.Transport)
	}

	// 1. 无条件断言健康检查 Transport.Proxy == nil（不依赖进程内缓存一次的 ProxyFromEnvironment，
	//    确保无论测试执行顺序如何都能稳定拦截误用环境代理的回归）；同时核实下载客户端仍启用代理函数。
	if tr.Proxy != nil {
		t.Fatalf("health check transport must set Proxy == nil, got non-nil Proxy func")
	}
	dlTr, ok := u.HTTPClient.Transport.(*http.Transport)
	if !ok || dlTr.Proxy == nil {
		t.Fatalf("download transport must retain environment proxy support, got transport=%T proxy=%v", u.HTTPClient.Transport, dlTr)
	}

	// 2. 端到端通过该客户端请求非回环局域网 HealthURL（仅将目标拨号映射到本地回环测试服务，拒绝任何指向代理地址的拨号）：
	//    若健康检查客户端误用 ProxyFromEnvironment，则会试图连接 192.0.2.99:8080 并失败。
	trClone := tr.Clone()
	trClone.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "192.168.1.10:8787" {
			return nil, fmt.Errorf("unexpected health check dial target %q (proxy env leaked)", addr)
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	sm.HTTPClient = &http.Client{Timeout: sm.HTTPClient.Timeout, Transport: trClone}
	sm.PollInterval = 10 * time.Millisecond
	if err := sm.HealthCheck(context.Background(), "v0.2.0", 2*time.Second); err != nil {
		t.Fatalf("health check should succeed directly without proxy, got: %v", err)
	}
}

func TestUpdaterFailurePreservesStoppedServiceState(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dataDir := t.TempDir()
	seedTestDataDir(t, dataDir, CurrentTrafficDBSchema, "1700000016_m7_mihomo_sample_interval.go")
	binPath := filepath.Join(t.TempDir(), "ohmynet")
	_ = os.WriteFile(binPath, []byte("ohmynet-v0.1.0"), 0o755)
	v2Dir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.2.0", "linux_amd64", CurrentTrafficDBSchema, CurrentPBMigration, "", []byte("ohmynet-v0.2.0"))

	// Case A: Service initially stopped -> snapshot space failure must NOT start service
	mgr1 := &fakeServiceManager{inactive: true}
	u1 := newTestUpdater(t, pub, dataDir, binPath, mgr1)
	u1.FreeSpaceFn = func(string) (uint64, error) { return 512, nil }
	if _, err := u1.Apply(context.Background(), ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"}); err == nil {
		t.Fatal("expected disk space error")
	}
	if got := strings.Join(mgr1.snapshotEvents(), ","); got != "stop" {
		t.Fatalf("originally-stopped service must stay stopped on snapshot failure, got events: %q", got)
	}

	// Case B: Service initially stopped -> health check rollback restores binary+data and leaves service stopped
	mgr2 := &fakeServiceManager{
		inactive: true,
		onHealth: func(string) error { return errors.New("boom") },
	}
	u2 := newTestUpdater(t, pub, dataDir, binPath, mgr2)
	if _, err := u2.Apply(context.Background(), ApplyOptions{FromDir: v2Dir, Version: "v0.2.0"}); err == nil {
		t.Fatal("expected rollback error")
	}
	// Expect stop -> start(new) -> health -> stop(failed new), and NO final start!
	if got := strings.Join(mgr2.snapshotEvents(), ","); got != "stop,start,health:v0.2.0,stop" {
		t.Fatalf("originally-stopped service must not be restarted after rollback, got events: %q", got)
	}
}

type hookAuditRecorder struct {
	mu     sync.Mutex
	events []audit.Event
	onRec  func(ev audit.Event) error
}

func (r *hookAuditRecorder) Record(_ context.Context, ev audit.Event) error {
	if r.onRec != nil {
		if err := r.onRec(ev); err != nil {
			return err
		}
	}
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
	return nil
}

func TestDrainPendingAuditsConcurrentNoDuplicatesAndNoLostAppends(t *testing.T) {
	t.Run("concurrent drains write each record exactly once", func(t *testing.T) {
		dataDir := t.TempDir()
		const totalEvents = 5
		for i := 1; i <= totalEvents; i++ {
			if err := AppendPendingAudit(dataDir, PendingAudit{
				Time:        time.Date(2026, 12, 13, 4, i, 0, 0, time.UTC),
				FromVersion: fmt.Sprintf("v0.%d.0", i-1),
				ToVersion:   fmt.Sprintf("v0.%d.0", i),
				Result:      ApplyResultOK,
			}); err != nil {
				t.Fatalf("append %d: %v", i, err)
			}
		}

		rec := &hookAuditRecorder{
			onRec: func(audit.Event) error {
				time.Sleep(10 * time.Millisecond)
				return nil
			},
		}

		const workers = 16
		start := make(chan struct{})
		var wg sync.WaitGroup
		var totalWritten int
		var sumMu sync.Mutex
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				n := DrainPendingAudits(context.Background(), dataDir, rec, nil)
				sumMu.Lock()
				totalWritten += n
				sumMu.Unlock()
			}()
		}
		close(start)
		wg.Wait()

		if totalWritten != totalEvents || len(rec.events) != totalEvents {
			t.Fatalf("expected exactly %d drained events (no duplicates), got written=%d recorded=%d", totalEvents, totalWritten, len(rec.events))
		}
		seen := make(map[string]bool)
		for _, ev := range rec.events {
			if seen[ev.Target] {
				t.Fatalf("duplicate audit target recorded: %s", ev.Target)
			}
			seen[ev.Target] = true
		}
	})

	t.Run("append during active drain is never lost", func(t *testing.T) {
		dataDir := t.TempDir()
		if err := AppendPendingAudit(dataDir, PendingAudit{
			Time:        time.Date(2026, 12, 13, 5, 0, 0, 0, time.UTC),
			FromVersion: "v0.1.0",
			ToVersion:   "v0.2.0",
			Result:      ApplyResultOK,
		}); err != nil {
			t.Fatal(err)
		}

		entered := make(chan struct{})
		proceed := make(chan struct{})
		var once sync.Once
		rec := &hookAuditRecorder{
			onRec: func(ev audit.Event) error {
				if ev.Target == "v0.2.0" {
					once.Do(func() {
						close(entered)
						<-proceed
					})
				}
				return nil
			},
		}

		done := make(chan int, 1)
		go func() {
			done <- DrainPendingAudits(context.Background(), dataDir, rec, nil)
		}()

		<-entered
		// Append a brand-new record right while the first drain is mid-way through writing to DB!
		if err := AppendPendingAudit(dataDir, PendingAudit{
			Time:        time.Date(2026, 12, 13, 5, 1, 0, 0, time.UTC),
			FromVersion: "v0.2.0",
			ToVersion:   "v0.3.0",
			Result:      ApplyResultRolledBack,
			Reason:      "health check failed",
		}); err != nil {
			t.Fatalf("concurrent append during drain: %v", err)
		}
		close(proceed)

		if n1 := <-done; n1 != 1 {
			t.Fatalf("first drain expected 1, got %d", n1)
		}
		// Second drain MUST see the concurrently appended v0.3.0 event!
		if n2 := DrainPendingAudits(context.Background(), dataDir, rec, nil); n2 != 1 {
			t.Fatalf("second drain expected 1 (concurrently appended event must not be lost), got %d", n2)
		}
		if len(rec.events) != 2 || rec.events[0].Target != "v0.2.0" || rec.events[1].Target != "v0.3.0" {
			t.Fatalf("unexpected recorded sequence: %+v", rec.events)
		}
	})

	t.Run("failed record is re-enqueued without clobbering concurrent append", func(t *testing.T) {
		dataDir := t.TempDir()
		_ = AppendPendingAudit(dataDir, PendingAudit{FromVersion: "v0.1.0", ToVersion: "v0.2.0", Result: ApplyResultOK})
		_ = AppendPendingAudit(dataDir, PendingAudit{FromVersion: "v0.2.0", ToVersion: "v0.3.0", Result: ApplyResultOK})

		failOnce := true
		rec := &hookAuditRecorder{
			onRec: func(ev audit.Event) error {
				if ev.Target == "v0.3.0" && failOnce {
					failOnce = false
					// Concurrent append arrives right before failure re-enqueue
					_ = AppendPendingAudit(dataDir, PendingAudit{FromVersion: "v0.3.0", ToVersion: "v0.4.0", Result: ApplyResultOK})
					return errors.New("transient DB lock")
				}
				return nil
			},
		}

		if n1 := DrainPendingAudits(context.Background(), dataDir, rec, nil); n1 != 1 {
			t.Fatalf("first drain expected 1 succeeded, got %d", n1)
		}
		if n2 := DrainPendingAudits(context.Background(), dataDir, rec, nil); n2 != 2 {
			t.Fatalf("second drain expected 2 (v0.4.0 + re-enqueued v0.3.0), got %d", n2)
		}
		if len(rec.events) != 3 {
			t.Fatalf("expected 3 total unique events, got %d", len(rec.events))
		}
	})
}

func TestRestoreSnapshotProtectedFromPruneAndAtomicOnFailure(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dataDir := t.TempDir()
	seedTestDataDir(t, dataDir, 1, "1700000015_m6c_mcp.go")
	binPath := filepath.Join(t.TempDir(), "ohmynet")
	_ = os.WriteFile(binPath, []byte("ohmynet-v0.3.0"), 0o755)

	// Create 2 prior snapshots (MaxRetainedSnapshots = 2): snap1 (oldest, v1 schema) and snap2 (newer, v2 schema)
	t1 := time.Date(2026, 12, 13, 1, 0, 0, 0, time.UTC)
	snap1, err := CreateSnapshot(context.Background(), dataDir, "v0.1.0", t1, func(string) (uint64, error) { return 1 << 30, nil })
	if err != nil {
		t.Fatalf("create snap1: %v", err)
	}

	// Mutate DB to newer schema v2 and take snap2
	_ = os.Remove(filepath.Join(dataDir, "traffic.db"))
	_ = os.RemoveAll(filepath.Join(dataDir, "pb_data"))
	seedTestDataDir(t, dataDir, 2, "1700000016_m7_mihomo_sample_interval.go")
	t2 := time.Date(2026, 12, 13, 2, 0, 0, 0, time.UTC)
	_, err = CreateSnapshot(context.Background(), dataDir, "v0.2.0", t2, func(string) (uint64, error) { return 1 << 30, nil })
	if err != nil {
		t.Fatalf("create snap2: %v", err)
	}

	// Downgrade from v0.3.0 -> v0.1.0 explicitly requesting the OLDEST snapshot (snap1).
	// Previously, CreateSnapshot inside Apply could prune snap1 before RestoreSnapshot ran!
	v1Dir, _ := buildSignedReleaseDir(t, priv, "Derrors/ohmynet", "v0.1.0", "linux_amd64", 1, "1700000015", "", []byte("ohmynet-v0.1.0"))
	mgr := &fakeServiceManager{}
	u := newTestUpdater(t, pub, dataDir, binPath, mgr)
	u.CurrentVersion = "v0.3.0"
	u.Now = func() time.Time { return time.Date(2026, 12, 13, 3, 0, 0, 0, time.UTC) }

	res, err := u.Apply(context.Background(), ApplyOptions{
		FromDir:         v1Dir,
		Version:         "v0.1.0",
		AllowDowngrade:  true,
		RestoreSnapshot: snap1.ID,
	})
	if err != nil {
		t.Fatalf("expected downgrade with oldest --restore-snapshot %s to succeed, got: %v", snap1.ID, err)
	}
	if res.ToVersion != "v0.1.0" {
		t.Fatalf("unexpected ToVersion: %+v", res)
	}
	schemaAfter, _, err := ReadDataDirSchema(dataDir)
	if err != nil || schemaAfter != 1 {
		t.Fatalf("expected traffic_db_schema restored to 1, got %d (err=%v)", schemaAfter, err)
	}

	// Now verify atomic RestoreSnapshot: corrupt a snapshot by deleting its pb_data dir while meta claims HasPBData=true.
	badSnapDir := filepath.Join(dataDir, SnapshotsDirName, res.SnapshotID)
	_ = os.RemoveAll(filepath.Join(badSnapDir, "pb_data"))
	beforeTraffic, err := os.ReadFile(filepath.Join(dataDir, "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := RestoreSnapshot(dataDir, res.SnapshotID); err == nil {
		t.Fatal("expected RestoreSnapshot to fail when pb_data is missing in snapshot")
	}
	afterTraffic, err := os.ReadFile(filepath.Join(dataDir, "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	if string(beforeTraffic) != string(afterTraffic) {
		t.Fatal("failed RestoreSnapshot mutated live traffic.db instead of staging atomically")
	}

	// Verify Updater.rollback() refuses to Start() service when RestoreSnapshot fails!
	mgr2 := &fakeServiceManager{}
	u2 := newTestUpdater(t, pub, dataDir, binPath, mgr2)
	rbErr := u2.rollback(false, "", res.SnapshotID, true, true)
	if rbErr == nil || !strings.Contains(rbErr.Error(), "refusing to restart") {
		t.Fatalf("expected rollback to refuse restarting mismatched service, got: %v", rbErr)
	}
	for _, ev := range mgr2.snapshotEvents() {
		if ev == "start" {
			t.Fatalf("rollback must NOT call Start() when RestoreSnapshot fails; events=%v", mgr2.snapshotEvents())
		}
	}
}

func TestRecoverOrphanDrainingAuditsAndReadEnvFile(t *testing.T) {
	dataDir := t.TempDir()
	// Simulate an orphaned .draining file from a dead PID (999999999)
	orphanPath := filepath.Join(dataDir, PendingAuditFileName+".draining-999999999-deadbeef")
	raw := `[{"time":"2026-12-13T05:00:00Z","from_version":"v0.1.0","to_version":"v0.2.0","result":"ok"}]`
	if err := os.WriteFile(orphanPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := RecoverOrphanDrainingAudits(dataDir, time.Hour, nil); n != 1 {
		t.Fatalf("expected 1 recovered orphan audit, got %d", n)
	}
	if fileExists(orphanPath) {
		t.Fatal("expected orphan draining file to be removed after recovery")
	}
	rec := &hookAuditRecorder{}
	if drained := DrainPendingAudits(context.Background(), dataDir, rec, nil); drained != 1 || len(rec.events) != 1 {
		t.Fatalf("expected recovered orphan event to drain cleanly, got drained=%d len=%d", drained, len(rec.events))
	}

	// Verify hardened systemd EnvironmentFile parsing (; comments, line continuations, escaped quotes)
	envFile := filepath.Join(dataDir, "test.env")
	envContent := strings.Join([]string{
		"# hash comment",
		"; semicolon comment",
		`OHMYNET_LISTEN="127.0.0.1:8787"`,
		"OHMYNET_UPDATE_POLICY=au\\",
		"to",
		`QUOTED="hello \"world\" \\ path"`,
		`SINGLE='keep \"literal\"'`,
	}, "\n")
	if err := os.WriteFile(envFile, []byte(envContent), 0o600); err != nil {
		t.Fatal(err)
	}
	got := ReadEnvFile(envFile)
	if got["OHMYNET_LISTEN"] != "127.0.0.1:8787" ||
		got["OHMYNET_UPDATE_POLICY"] != "auto" ||
		got["QUOTED"] != `hello "world" \ path` ||
		got["SINGLE"] != `keep \"literal\"` {
		t.Fatalf("unexpected ReadEnvFile result: %#v", got)
	}
}
