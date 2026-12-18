package traffic

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

var testValidPNG = []byte{
	0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
	0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
	0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
	0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41,
	0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
	0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00,
	0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
	0x42, 0x60, 0x82,
}

func assertLedgerMatchesDisk(t *testing.T, p *faviconProxy) (diskFiles int, diskBytes int64) {
	t.Helper()
	p.diskMu.RLock()
	ledgerCount := len(p.ledger)
	ledgerBytes := p.ledgerBytes
	ledgerCopy := make(map[string]int64, len(p.ledger))
	for k, v := range p.ledger {
		ledgerCopy[k] = v.size
	}
	p.diskMu.RUnlock()

	entries, err := os.ReadDir(p.cacheDir)
	if err != nil {
		if os.IsNotExist(err) && ledgerCount == 0 && ledgerBytes == 0 {
			return 0, 0
		}
		t.Fatalf("readdir %s: %v", p.cacheDir, err)
	}
	byStem := make(map[string]int64)
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		diskFiles++
		info, err := ent.Info()
		if err != nil {
			t.Fatal(err)
		}
		diskBytes += info.Size()
		name := ent.Name()
		switch {
		case strings.HasSuffix(name, ".bin"):
			byStem[strings.TrimSuffix(name, ".bin")] += info.Size()
		case strings.HasSuffix(name, ".meta"):
			byStem[strings.TrimSuffix(name, ".meta")] += info.Size()
		default:
			t.Fatalf("unexpected leftover non-cache file on disk: %s", name)
		}
	}
	if len(byStem) != ledgerCount || diskBytes != ledgerBytes {
		t.Fatalf("ledger mismatch with disk: ledger=(%d stems, %d bytes) disk=(%d stems, %d files, %d bytes)",
			ledgerCount, ledgerBytes, len(byStem), diskFiles, diskBytes)
	}
	for stem, sz := range byStem {
		if ledgerCopy[stem] != sz {
			t.Fatalf("stem %s size mismatch: ledger=%d disk=%d", stem, ledgerCopy[stem], sz)
		}
	}
	return diskFiles, diskBytes
}

// TestFaviconLedgerNoFullDirScanOnSteadyStateWrites 验证：
//  1. 连续 N=30 次写入（含超限淘汰、过期淘汰、重复覆盖）仅在首次建账扫描 1 次目录，
//     稳态写入绝不触发 N 次 ReadDir 或全量 .meta 读取；
//  2. 账本字节数与磁盘实际文件严格一致，容量上限与 TTL 优先清理规则精确保持。
func TestFaviconLedgerNoFullDirScanOnSteadyStateWrites(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(testValidPNG)
	}))
	defer srv.Close()

	var nowMu sync.Mutex
	curTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return curTime }
	advance := func(d time.Duration) { nowMu.Lock(); curTime = curTime.Add(d); nowMu.Unlock() }

	cacheDir := filepath.Join(t.TempDir(), "favicons")
	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	p := newFaviconProxy(FaviconProxyOptions{
		CacheDir:        cacheDir,
		NetMgr:          netMgr,
		Now:             nowFn,
		CacheTTL:        time.Hour,
		MaxCacheBytes:   800, // 约容纳 6~7 条（每条 67B bin + ~50B meta ≈ 117B）
		MaxReqPerMinute: 1000,
		FaviconIMBase:   srv.URL,
	})
	defer p.Stop()

	var dirScans atomic.Int64
	var writeMetaReads atomic.Int64
	var inWrite atomic.Bool

	p.readDirFn = func(dir string) ([]os.DirEntry, error) {
		dirScans.Add(1)
		return os.ReadDir(dir)
	}
	p.readFileFn = func(name string) ([]byte, error) {
		if inWrite.Load() && strings.HasSuffix(name, ".meta") {
			writeMetaReads.Add(1)
		}
		return os.ReadFile(name)
	}

	// 连续写入 30 个不同域名，触发多次超限淘汰与增量账本更新
	for i := 0; i < 30; i++ {
		advance(time.Second)
		inWrite.Store(true)
		p.writeDiskCache(FaviconProviderFaviconIM, fmt.Sprintf("site-%02d.example.com", i), testValidPNG, "image/png", p.clearGen.Load())
		inWrite.Store(false)
	}

	// 重复覆盖同一域名 5 次（账本字节数不得重复累加）
	for i := 0; i < 5; i++ {
		advance(time.Second)
		inWrite.Store(true)
		p.writeDiskCache(FaviconProviderFaviconIM, "site-29.example.com", testValidPNG, "image/png", p.clearGen.Load())
		inWrite.Store(false)
	}

	// 仅允许首次初始化扫描 1 次目录，稳态 35 次写入中 0 次全量 ReadDir、0 次扫描 .meta
	if got := dirScans.Load(); got != 1 {
		t.Fatalf("expected exactly 1 initial ReadDir scan across 35 writes, got %d", got)
	}
	if got := writeMetaReads.Load(); got != 0 {
		t.Fatalf("expected 0 .meta file reads during steady-state writes on empty initial dir, got %d", got)
	}
	_, diskBytes := assertLedgerMatchesDisk(t, p)
	if diskBytes > 800 || diskBytes == 0 {
		t.Fatalf("expected diskBytes in (0, 800], got %d", diskBytes)
	}

	// 推进超过 TTL（2 小时）后写入 1 个新域名：旧条目应全部按过期优先清除，只留最新 1 条
	advance(2 * time.Hour)
	p.writeDiskCache(FaviconProviderFaviconIM, "fresh-only.example.com", testValidPNG, "image/png", p.clearGen.Load())
	if got := dirScans.Load(); got != 1 {
		t.Fatalf("expected no extra ReadDir on TTL eviction write, got %d", got)
	}
	files, _ := assertLedgerMatchesDisk(t, p)
	if files != 2 {
		t.Fatalf("expected only 1 fresh pair (2 files) remaining after TTL expiry, got %d files", files)
	}
}

// TestFaviconLedgerMidWriteFailureLeftoverOrphansAndRestartRecovery 验证：
// 1. 两文件写中途（.bin 成功、.meta 失败）不残留单边文件且账实一致（含覆盖已有条目场景）；
// 2. 重启后重建账本会清理上次异常遗留的单边 .bin/.meta、损坏 .meta 及 .fav-* 临时文件，保留有效条目。
func TestFaviconLedgerMidWriteFailureLeftoverOrphansAndRestartRecovery(t *testing.T) {
	curTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return curTime }
	cacheDir := filepath.Join(t.TempDir(), "favicons")

	p1 := newFaviconProxy(FaviconProxyOptions{
		CacheDir:      cacheDir,
		Now:           nowFn,
		CacheTTL:      24 * time.Hour,
		MaxCacheBytes: 10 * 1024,
	})
	defer p1.Stop()

	// 先成功写入两条有效记录
	p1.writeDiskCache(FaviconProviderFaviconIM, "keep-a.example.com", testValidPNG, "image/png", p1.clearGen.Load())
	p1.writeDiskCache(FaviconProviderFaviconIM, "overwrite-fail.example.com", testValidPNG, "image/png", p1.clearGen.Load())
	assertLedgerMatchesDisk(t, p1)

	// 注入 .meta 写入失败（覆盖已有条目与写入全新条目两种情况）
	p1.atomicWriteFn = func(path string, data []byte) error {
		if strings.HasSuffix(path, ".meta") {
			return errors.New("simulated disk full on .meta")
		}
		return atomicWriteFile(path, data)
	}
	p1.writeDiskCache(FaviconProviderFaviconIM, "overwrite-fail.example.com", testValidPNG, "image/png", p1.clearGen.Load())
	p1.writeDiskCache(FaviconProviderFaviconIM, "brand-new-fail.example.com", testValidPNG, "image/png", p1.clearGen.Load())

	// 两次中途失败均不得残留单边 .bin 或旧 .meta，且账实一致（只剩 keep-a）
	files, _ := assertLedgerMatchesDisk(t, p1)
	if files != 2 {
		t.Fatalf("expected only keep-a (2 files) after mid-write failures, got %d files", files)
	}

	// 模拟崩溃后磁盘遗留的单边孤儿文件、损坏 .meta 和 .fav-* 临时文件
	if err := os.WriteFile(filepath.Join(cacheDir, "orphan-bin.bin"), testValidPNG, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "orphan-meta.meta"), []byte(`{"content_type":"image/png","cached_at_unix":1797595200}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "corrupt.bin"), testValidPNG, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "corrupt.meta"), []byte(`{broken-json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, ".fav-temp-leftover"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 重启构造新的 faviconProxy 实例，首次写入应触发 1 次恢复扫描并自动清理全部异常文件
	var restartScans atomic.Int64
	p2 := newFaviconProxy(FaviconProxyOptions{
		CacheDir:      cacheDir,
		Now:           nowFn,
		CacheTTL:      24 * time.Hour,
		MaxCacheBytes: 10 * 1024,
	})
	defer p2.Stop()
	p2.readDirFn = func(dir string) ([]os.DirEntry, error) {
		restartScans.Add(1)
		return os.ReadDir(dir)
	}

	p2.writeDiskCache(FaviconProviderFaviconIM, "after-restart.example.com", testValidPNG, "image/png", p2.clearGen.Load())
	if restartScans.Load() != 1 {
		t.Fatalf("expected 1 recovery scan on restart, got %d", restartScans.Load())
	}
	files2, _ := assertLedgerMatchesDisk(t, p2)
	if files2 != 4 { // keep-a + after-restart = 2 pairs = 4 files
		t.Fatalf("expected 4 valid files after restart recovery, got %d", files2)
	}
	if cached, ok := p2.readDiskCache(FaviconProviderFaviconIM, "keep-a.example.com"); !ok || cached == nil {
		t.Fatal("expected pre-restart valid entry keep-a to survive recovery")
	}
}

// TestFaviconLedgerParallelReadAndReverifyBeforeExpireDelete 验证：
// 1. 多个读命中可真正并行执行（不因写互斥锁串行化）；
// 2. 过期读从 RLock 切换到 Lock 删除前重新核验，绝不误删并发刚换新的缓存文件。
func TestFaviconLedgerParallelReadAndReverifyBeforeExpireDelete(t *testing.T) {
	var nowMu sync.Mutex
	curTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return curTime }
	advance := func(d time.Duration) { nowMu.Lock(); curTime = curTime.Add(d); nowMu.Unlock() }

	cacheDir := filepath.Join(t.TempDir(), "favicons")
	p := newFaviconProxy(FaviconProxyOptions{
		CacheDir:      cacheDir,
		Now:           nowFn,
		CacheTTL:      time.Hour,
		MaxCacheBytes: 10 * 1024,
	})
	defer p.Stop()

	p.writeDiskCache(FaviconProviderFaviconIM, "parallel.example.com", testValidPNG, "image/png", p.clearGen.Load())

	// 1. 屏障验证两个读命中同时处于 readFileFn 内（若使用 Mutex 必然超时死锁）
	bothReading := make(chan struct{})
	var readersInFlight atomic.Int32
	p.readFileFn = func(path string) ([]byte, error) {
		if strings.HasSuffix(path, ".bin") {
			if readersInFlight.Add(1) == 2 {
				close(bothReading)
			}
			select {
			case <-bothReading:
			case <-time.After(2 * time.Second):
				t.Errorf("readDiskCache calls did not execute in parallel under RLock")
			}
		}
		return os.ReadFile(path)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			res, ok := p.readDiskCache(FaviconProviderFaviconIM, "parallel.example.com")
			if !ok || res == nil || len(res.Data) != len(testValidPNG) {
				t.Errorf("parallel readDiskCache failed: ok=%v res=%+v", ok, res)
			}
		}()
	}
	wg.Wait()
	p.readFileFn = os.ReadFile

	// 2. 过期读在释放 RLock 后、加 Lock 删除前，并发写入替换了新鲜文件 -> 必须重新核验且保留新文件！
	advance(2 * time.Hour)
	refreshedPNG := append(append([]byte(nil), testValidPNG...), 0x00)
	var swapped atomic.Bool
	p.beforeExpireDeleteHook = func() {
		if swapped.CompareAndSwap(false, true) {
			p.writeDiskCache(FaviconProviderFaviconIM, "parallel.example.com", refreshedPNG, "image/png", p.clearGen.Load())
		}
	}

	res, ok := p.readDiskCache(FaviconProviderFaviconIM, "parallel.example.com")
	if !ok || res == nil || len(res.Data) != len(refreshedPNG) {
		t.Fatalf("expected re-verified fresh favicon after concurrent replace, got ok=%v res=%+v", ok, res)
	}
	files, _ := assertLedgerMatchesDisk(t, p)
	if files != 2 {
		t.Fatalf("freshly replaced favicon must NOT be deleted by stale expire-reader, files=%d", files)
	}
}

// TestFaviconClearCacheBlocksStaleInflightRepublish 验证：
// ClearCache 并发执行时，清空前已发出的在途上游抓取返回后不得重新把旧图标发布到磁盘缓存。
func TestFaviconClearCacheBlocksStaleInflightRepublish(t *testing.T) {
	upstreamEntered := make(chan struct{})
	releaseUpstream := make(chan struct{})
	var upstreamHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit := upstreamHits.Add(1)
		if hit == 1 {
			close(upstreamEntered)
			<-releaseUpstream
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(testValidPNG)
	}))
	defer srv.Close()

	cacheDir := filepath.Join(t.TempDir(), "favicons")
	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
	p := newFaviconProxy(FaviconProxyOptions{
		CacheDir:        cacheDir,
		NetMgr:          netMgr,
		CacheTTL:        time.Hour,
		MaxCacheBytes:   10 * 1024,
		MaxReqPerMinute: 100,
		FaviconIMBase:   srv.URL,
	})
	defer p.Stop()

	// 先有一条既有缓存
	p.writeDiskCache(FaviconProviderFaviconIM, "existing.example.com", testValidPNG, "image/png", p.clearGen.Load())

	// 启动在途抓取
	fetchDone := make(chan error, 1)
	go func() {
		_, err := p.Fetch(context.Background(), FaviconProviderFaviconIM, "inflight.example.com")
		fetchDone <- err
	}()
	<-upstreamEntered

	// 在上游抓取途中执行 ClearCache（模拟用户关闭 favicon 代理）
	p.ClearCache()

	// 放行旧在途抓取并等待其结束
	close(releaseUpstream)
	if err := <-fetchDone; err != nil {
		t.Fatalf("inflight fetch returned unexpected error: %v", err)
	}

	// 旧在途请求绝不得把缓存重新写入磁盘目录或账本
	files, bytesOnDisk := assertLedgerMatchesDisk(t, p)
	if files != 0 || bytesOnDisk != 0 {
		t.Fatalf("stale inflight fetch republished cache after ClearCache: files=%d bytes=%d", files, bytesOnDisk)
	}

	// 清空之后的新请求应正常写入并维护账本
	res, err := p.Fetch(context.Background(), FaviconProviderFaviconIM, "after-clear.example.com")
	if err != nil || res == nil || res.FromCache {
		t.Fatalf("fresh fetch after ClearCache failed: res=%+v err=%v", res, err)
	}
	files2, _ := assertLedgerMatchesDisk(t, p)
	if files2 != 2 {
		t.Fatalf("expected 2 files for fresh fetch after ClearCache, got %d", files2)
	}
}
