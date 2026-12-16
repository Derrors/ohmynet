package managed_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/mihomo/managed"
)

type syntheticStreamReader struct {
	remaining    int64
	seed         byte
	readCalls    int
	maxChunkSize int
	totalRead    int64
}

func (r *syntheticStreamReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	r.readCalls++
	if n > r.maxChunkSize {
		r.maxChunkSize = n
	}
	for i := 0; i < n; i++ {
		p[i] = byte((r.totalRead + int64(i) + int64(r.seed)) % 251)
	}
	r.totalRead += int64(n)
	r.remaining -= int64(n)
	return n, nil
}

func (r *syntheticStreamReader) Close() error { return nil }

type syntheticFileInfo struct {
	name string
	size int64
	dir  bool
}

func (fi syntheticFileInfo) Name() string { return fi.name }
func (fi syntheticFileInfo) Size() int64  { return fi.size }
func (fi syntheticFileInfo) Mode() fs.FileMode {
	if fi.dir {
		return fs.ModeDir | 0o750
	}
	return 0o640
}
func (fi syntheticFileInfo) ModTime() time.Time { return time.Unix(1700000000, 0) }
func (fi syntheticFileInfo) IsDir() bool        { return fi.dir }
func (fi syntheticFileInfo) Sys() any           { return nil }

type syntheticDirEntry struct {
	name string
}

func (d syntheticDirEntry) Name() string               { return d.name }
func (d syntheticDirEntry) IsDir() bool                { return false }
func (d syntheticDirEntry) Type() fs.FileMode          { return 0 }
func (d syntheticDirEntry) Info() (fs.FileInfo, error) { return syntheticFileInfo{name: d.name}, nil }

// streamingOnlyFS 不在内存中保存任何文件正文，Open 返回按需生成的流式 reader，
// ReadFile 一律失败，用于证明流式哈希既不调用 ReadFile 也不会把大文件整体缓存在堆上。
type streamingOnlyFS struct {
	mu          sync.Mutex
	configPath  string
	provDir     string
	provFiles   map[string]byte // filename -> seed
	fileSize    int64
	readers     map[string]*syntheticStreamReader
	readFileHit int
}

func (f *streamingOnlyFS) Open(path string) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if path == f.configPath {
		r := &syntheticStreamReader{remaining: f.fileSize, seed: 7}
		f.readers[path] = r
		return r, nil
	}
	base := filepath.Base(path)
	if filepath.Dir(path) == f.provDir {
		if seed, ok := f.provFiles[base]; ok {
			r := &syntheticStreamReader{remaining: f.fileSize, seed: seed}
			f.readers[path] = r
			return r, nil
		}
	}
	return nil, os.ErrNotExist
}

func (f *streamingOnlyFS) ReadFile(string) ([]byte, error) {
	f.mu.Lock()
	f.readFileHit++
	f.mu.Unlock()
	return nil, errors.New("ReadFile must not be called by streaming hash")
}

func (f *streamingOnlyFS) Lstat(path string) (os.FileInfo, error) {
	if path == f.configPath {
		return syntheticFileInfo{name: filepath.Base(path), size: f.fileSize}, nil
	}
	if path == f.provDir {
		return syntheticFileInfo{name: filepath.Base(path), dir: true}, nil
	}
	base := filepath.Base(path)
	if filepath.Dir(path) == f.provDir {
		if _, ok := f.provFiles[base]; ok {
			return syntheticFileInfo{name: base, size: f.fileSize}, nil
		}
	}
	return nil, os.ErrNotExist
}

func (f *streamingOnlyFS) ReadDir(path string) ([]os.DirEntry, error) {
	if path != f.provDir {
		return nil, os.ErrNotExist
	}
	out := make([]os.DirEntry, 0, len(f.provFiles))
	for name := range f.provFiles {
		out = append(out, syntheticDirEntry{name: name})
	}
	return out, nil
}

func (f *streamingOnlyFS) MkdirAll(string, os.FileMode) error { return nil }
func (f *streamingOnlyFS) Remove(string) error                { return nil }
func (f *streamingOnlyFS) SyncDir(string) error               { return nil }
func (f *streamingOnlyFS) AtomicWritePreserveMode(string, []byte, os.FileMode, int, int, bool) error {
	return nil
}

func expectedSyntheticSHA256(size int64, seed byte) string {
	r := &syntheticStreamReader{remaining: size, seed: seed}
	h := sha256.New()
	_, _ = io.Copy(h, r)
	return hex.EncodeToString(h.Sum(nil))
}

func TestHashRegularConfigAndProvidersStreamLargeInputWithoutRetainingContent(t *testing.T) {
	const fileSize = 32 * 1024 * 1024 // 32 MiB 虚拟流，全程不占底层存储与全量堆缓冲
	cfgPath := filepath.Join("/virtual-mihomo", "config.yaml")
	provDir := filepath.Join("/virtual-mihomo", managed.ManagedProvidersDirName)
	fsMock := &streamingOnlyFS{
		configPath: cfgPath,
		provDir:    provDir,
		provFiles:  map[string]byte{"large-sub.yaml": 19},
		fileSize:   fileSize,
		readers:    make(map[string]*syntheticStreamReader),
	}

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	gotCfgSHA, info, err := managed.HashRegularConfigWithFS(fsMock, cfgPath)
	if err != nil {
		t.Fatalf("HashRegularConfigWithFS: %v", err)
	}
	if info.Size() != fileSize {
		t.Fatalf("unexpected config size: %d", info.Size())
	}
	gotProvSHAs, err := managed.HashAllManagedProviderFiles(fsMock, cfgPath)
	if err != nil {
		t.Fatalf("HashAllManagedProviderFiles: %v", err)
	}

	runtime.ReadMemStats(&after)

	if fsMock.readFileHit != 0 {
		t.Fatalf("streaming hash called ReadFile %d times", fsMock.readFileHit)
	}
	if want := expectedSyntheticSHA256(fileSize, 7); gotCfgSHA != want {
		t.Fatalf("config SHA mismatch: got %s want %s", gotCfgSHA, want)
	}
	if want := expectedSyntheticSHA256(fileSize, 19); gotProvSHAs["large-sub.yaml"] != want {
		t.Fatalf("provider SHA mismatch: got %s want %s", gotProvSHAs["large-sub.yaml"], want)
	}

	// 验证每个流都按小块（<= 64 KiB）分多次读取，且堆分配增量远小于 64 MiB 总数据量（证明未保留文件内容）。
	for path, r := range fsMock.readers {
		if r.totalRead != fileSize {
			t.Fatalf("%s totalRead=%d want %d", path, r.totalRead, fileSize)
		}
		if r.readCalls < 100 || r.maxChunkSize > 64*1024 {
			t.Fatalf("%s was not streamed in bounded chunks: calls=%d maxChunk=%d", path, r.readCalls, r.maxChunkSize)
		}
	}
	if after.TotalAlloc-before.TotalAlloc > 16*1024*1024 {
		t.Fatalf("streaming 64 MiB allocated too much heap: %d bytes", after.TotalAlloc-before.TotalAlloc)
	}
}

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

	// 验证 OpNoop 时 ExecuteProxyFull 复核磁盘哈希同样走流式 Open，不调用 ReadFile。
	origCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	origProv, err := os.ReadFile(filepath.Join(provDir, "src1.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	rfs.mu.Lock()
	rfs.readFileCalls = 0
	rfs.openCalls = 0
	rfs.mu.Unlock()
	if _, err := svc.ExecuteProxyFull(ctx, "admin", "127.0.0.1", managed.ProxyFullApplySpec{
		InstanceID:             instID,
		Mode:                   "apply",
		ExpectedConfigSHA256:   wantCfgSHA,
		ExpectedProviderSHA256: wantProvSHAs,
		NewConfigBytes:         origCfg,
		DesiredProviderFiles:   map[string][]byte{"src1.yaml": origProv},
	}); err != nil {
		t.Fatalf("ExecuteProxyFull OpNoop: %v", err)
	}
	rfs.mu.Lock()
	noopReadFileCalls := rfs.readFileCalls
	noopOpenCalls := rfs.openCalls
	rfs.mu.Unlock()
	if noopReadFileCalls != 0 {
		t.Fatalf("ExecuteProxyFull OpNoop must not call ReadFile, got %d calls", noopReadFileCalls)
	}
	if noopOpenCalls < 2 {
		t.Fatalf("expected >= 2 streaming Open calls during OpNoop re-hash, got %d", noopOpenCalls)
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
