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
	heapLen := len(p.ledgerHeap)
	ledgerBytes := p.ledgerBytes
	ledgerCopy := make(map[string]int64, len(p.ledger))
	for k, v := range p.ledger {
		ledgerCopy[k] = v.size
	}
	for i, ent := range p.ledgerHeap {
		if ent == nil {
			p.diskMu.RUnlock()
			t.Fatalf("nil entry in ledgerHeap at index %d", i)
		}
		if ent.heapIdx != i {
			p.diskMu.RUnlock()
			t.Fatalf("ledgerHeap[%d] stem=%s has mismatched heapIdx=%d", i, ent.stem, ent.heapIdx)
		}
		if cur, ok := p.ledger[ent.stem]; !ok || cur != ent {
			p.diskMu.RUnlock()
			t.Fatalf("stale or orphaned entry in ledgerHeap at index %d: stem=%s", i, ent.stem)
		}
		if l := 2*i + 1; l < heapLen && p.ledgerHeap.Less(l, i) {
			p.diskMu.RUnlock()
			t.Fatalf("min-heap invariant violated between parent %d and left child %d", i, l)
		}
		if r := 2*i + 2; r < heapLen && p.ledgerHeap.Less(r, i) {
			p.diskMu.RUnlock()
			t.Fatalf("min-heap invariant violated between parent %d and right child %d", i, r)
		}
	}
	p.diskMu.RUnlock()
	if heapLen != ledgerCount {
		t.Fatalf("ledgerHeap len=%d does not match ledger map len=%d (stale entries present)", heapLen, ledgerCount)
	}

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
	if cached, ok := p2.readDiskCache(FaviconProviderFaviconIM, "keep-a.example.com", p2.clearGen.Load()); !ok || cached == nil {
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
			res, ok := p.readDiskCache(FaviconProviderFaviconIM, "parallel.example.com", p.clearGen.Load())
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

	res, ok := p.readDiskCache(FaviconProviderFaviconIM, "parallel.example.com", p.clearGen.Load())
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

// TestFaviconLedgerRecoversAfterDirectoryReadError 验证：
// 首次枚举目录失败时绝不把 ledgerLoaded 置真，也不在低估账本下继续写盘扩容；
// 故障恢复后下一次写盘重新扫描已有目录并精确执行容量淘汰，账实与堆索引完全一致。
func TestFaviconLedgerRecoversAfterDirectoryReadError(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "favicons")
	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})

	var nowMu sync.Mutex
	curTime := time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return curTime }
	advance := func(d time.Duration) { nowMu.Lock(); curTime = curTime.Add(d); nowMu.Unlock() }

	// 1. 先由旧实例在目录中写入一对有效缓存文件（约 117-123B）。
	p1 := newFaviconProxy(FaviconProxyOptions{
		CacheDir:      cacheDir,
		NetMgr:        netMgr,
		Now:           nowFn,
		CacheTTL:      time.Hour,
		MaxCacheBytes: 170,
	})
	p1.writeDiskCache(FaviconProviderFaviconIM, "existing.example.com", testValidPNG, "image/png", p1.clearGen.Load())
	filesBefore, bytesBefore := assertLedgerMatchesDisk(t, p1)
	if filesBefore != 2 || bytesBefore <= 0 || bytesBefore > 170 {
		t.Fatalf("unexpected initial disk state: files=%d bytes=%d", filesBefore, bytesBefore)
	}
	p1.Stop()

	// 2. 重开同目录的新实例，令首次 readDirFn 返回瞬时 I/O 错误，随后恢复正常。
	p2 := newFaviconProxy(FaviconProxyOptions{
		CacheDir:      cacheDir,
		NetMgr:        netMgr,
		Now:           nowFn,
		CacheTTL:      time.Hour,
		MaxCacheBytes: 170,
	})
	defer p2.Stop()

	var dirCalls atomic.Int32
	p2.readDirFn = func(dir string) ([]os.DirEntry, error) {
		if dirCalls.Add(1) == 1 {
			return nil, errors.New("simulated transient directory read failure")
		}
		return os.ReadDir(dir)
	}

	// 首次写盘遇到目录读取失败：绝不得置 ledgerLoaded=true，也不得盲目追加写入突破 170B 上限。
	advance(time.Minute)
	p2.writeDiskCache(FaviconProviderFaviconIM, "blocked.example.com", testValidPNG, "image/png", p2.clearGen.Load())

	p2.diskMu.RLock()
	loadedAfterErr := p2.ledgerLoaded
	p2.diskMu.RUnlock()
	if loadedAfterErr {
		t.Fatal("ledgerLoaded must remain false after readDir error")
	}
	if p2.ledgerRecoveryFailures.Load() != 1 {
		t.Fatalf("expected 1 observable recovery failure, got %d", p2.ledgerRecoveryFailures.Load())
	}
	// 磁盘上必须仍是原有的 2 个文件（未扩张为 4 个文件 / ~246B）。
	entsAfterErr, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entsAfterErr) != 2 {
		t.Fatalf("disk expanded while directory scan failed: got %d files, want 2", len(entsAfterErr))
	}

	// 目录读取恢复后再次写盘：必须重新枚举（dirCalls==2），恢复旧条目并淘汰最旧项，保持磁盘与账本均 <= 170B。
	advance(time.Minute)
	p2.writeDiskCache(FaviconProviderFaviconIM, "recovered.example.com", testValidPNG, "image/png", p2.clearGen.Load())

	if got := dirCalls.Load(); got != 2 {
		t.Fatalf("expected 2 directory scans (1 failed + 1 recovered), got %d", got)
	}
	filesAfter, bytesAfter := assertLedgerMatchesDisk(t, p2)
	if filesAfter != 2 || bytesAfter > 170 {
		t.Fatalf("after recovery expected 2 files <= 170B, got files=%d bytes=%d", filesAfter, bytesAfter)
	}
	if _, ok := p2.readDiskCache(FaviconProviderFaviconIM, "existing.example.com", p2.clearGen.Load()); ok {
		t.Fatal("expected older existing.example.com to be evicted once ledger recovered")
	}
	if _, ok := p2.readDiskCache(FaviconProviderFaviconIM, "recovered.example.com", p2.clearGen.Load()); !ok {
		t.Fatal("expected recovered.example.com to be cached")
	}
}

// TestFaviconLedgerHandlesRemoveFailureAndPartialClear 验证：
//  1. 淘汰删除失败时绝不扣减仍在磁盘的字节，并标脏待恢复；故障解除后下次写盘自动收敛；
//  2. ClearCache 遇到目录读取失败或部分删除失败时绝不将未清空目录视为已加载空目录，恢复后仍受容量上限约束。
func TestFaviconLedgerHandlesRemoveFailureAndPartialClear(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "favicons")
	netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})

	var nowMu sync.Mutex
	curTime := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return curTime }
	advance := func(d time.Duration) { nowMu.Lock(); curTime = curTime.Add(d); nowMu.Unlock() }

	p := newFaviconProxy(FaviconProxyOptions{
		CacheDir:      cacheDir,
		NetMgr:        netMgr,
		Now:           nowFn,
		CacheTTL:      time.Hour,
		MaxCacheBytes: 170, // 仅容 1 对文件
	})
	defer p.Stop()

	p.writeDiskCache(FaviconProviderFaviconIM, "first.example.com", testValidPNG, "image/png", p.clearGen.Load())
	_, singlePairBytes := assertLedgerMatchesDisk(t, p)

	// 1. 淘汰删除失败：不能从账本扣掉仍在磁盘上的 first.example.com，且标记 ledgerLoaded=false。
	var failRemove atomic.Bool
	failRemove.Store(true)
	p.removeFileFn = func(path string) error {
		if failRemove.Load() {
			return errors.New("simulated unlink failure")
		}
		return os.Remove(path)
	}

	advance(time.Minute)
	p.writeDiskCache(FaviconProviderFaviconIM, "second.example.com", testValidPNG, "image/png", p.clearGen.Load())

	p.diskMu.RLock()
	loadedAfterPruneErr := p.ledgerLoaded
	bytesAfterPruneErr := p.ledgerBytes
	countAfterPruneErr := len(p.ledger)
	p.diskMu.RUnlock()
	if loadedAfterPruneErr {
		t.Fatal("expected ledgerLoaded=false after remove failure during prune")
	}
	if countAfterPruneErr != 2 || bytesAfterPruneErr != 2*singlePairBytes {
		t.Fatalf("remove failure wrongly subtracted still-on-disk bytes: count=%d bytes=%d (want 2, %d)",
			countAfterPruneErr, bytesAfterPruneErr, 2*singlePairBytes)
	}
	if p.ledgerRemoveFailures.Load() == 0 {
		t.Fatal("expected observable ledgerRemoveFailures > 0")
	}

	// 2. ClearCache 期间删除失败：返回错误，保留 clearPending=true，绝不将残留文件的目录标记为 ledgerLoaded=true。
	if err := p.ClearCache(); err == nil {
		t.Fatal("expected ClearCache to return error when file removal fails")
	}
	p.diskMu.RLock()
	loadedAfterPartialClear := p.ledgerLoaded
	pendingAfterPartialClear := p.clearPending
	p.diskMu.RUnlock()
	if loadedAfterPartialClear || !pendingAfterPartialClear {
		t.Fatalf("ClearCache failure must keep ledgerLoaded=false and clearPending=true, got loaded=%v pending=%v", loadedAfterPartialClear, pendingAfterPartialClear)
	}

	// 3. 恢复删除能力后写入新项：先彻底清除遗留旧文件与待清理标记，再写入 third.example.com（绝不恢复旧缓存）。
	failRemove.Store(false)
	advance(time.Minute)
	p.writeDiskCache(FaviconProviderFaviconIM, "third.example.com", testValidPNG, "image/png", p.clearGen.Load())

	files, bytesOnDisk := assertLedgerMatchesDisk(t, p)
	if files != 2 || bytesOnDisk > 170 {
		t.Fatalf("expected ledger recovery to converge disk to 2 files <= 170B, got files=%d bytes=%d", files, bytesOnDisk)
	}
	if _, ok := p.readDiskCache(FaviconProviderFaviconIM, "first.example.com", p.clearGen.Load()); ok {
		t.Fatal("old first.example.com must not survive failed ClearCache after recovery")
	}
	if _, ok := p.readDiskCache(FaviconProviderFaviconIM, "second.example.com", p.clearGen.Load()); ok {
		t.Fatal("old second.example.com must not survive failed ClearCache after recovery")
	}
	if _, ok := p.readDiskCache(FaviconProviderFaviconIM, "third.example.com", p.clearGen.Load()); !ok {
		t.Fatal("expected third.example.com retained after recovery")
	}
}

// TestFaviconClearCacheBlocksStaleFailureCooldownWithBarrier 使用确定性屏障验证：
// 即使 ClearCache 在释放 p.mu 后、进入 p.diskMu 之前暂停，清空前发起并失败的上游请求
// 也绝不能把旧失败冷却写入 p.failed，ClearCache 后的下一次抓取必须立即重新访问上游。
func TestFaviconClearCacheBlocksStaleFailureCooldownWithBarrier(t *testing.T) {
	upstreamEntered := make(chan struct{})
	releaseFailResp := make(chan struct{})
	var upstreamHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if upstreamHits.Add(1) == 1 {
			close(upstreamEntered)
			<-releaseFailResp
			http.Error(w, "temporary upstream failure", http.StatusBadGateway)
			return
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
		FailCooldown:    10 * time.Minute,
		MaxCacheBytes:   10 * 1024,
		MaxReqPerMinute: 100,
		FaviconIMBase:   srv.URL,
	})
	defer p.Stop()

	clearPaused := make(chan struct{})
	resumeClear := make(chan struct{})
	p.afterClearFailedHook = func() {
		close(clearPaused)
		<-resumeClear
	}

	fetchDone := make(chan error, 1)
	go func() {
		_, err := p.Fetch(context.Background(), FaviconProviderFaviconIM, "race-fail.example.com")
		fetchDone <- err
	}()
	<-upstreamEntered

	clearDone := make(chan struct{})
	go func() {
		p.ClearCache()
		close(clearDone)
	}()
	// ClearCache 已完成 p.mu 临界区（推进 clearGen 并清 failed），此刻正停在 p.diskMu 之前。
	<-clearPaused

	// 在这个精确窗口放行失败的上游响应，让旧 Fetch 协程抢到 p.mu 尝试写失败冷却。
	close(releaseFailResp)
	if err := <-fetchDone; !errors.Is(err, ErrFaviconUpstream) {
		t.Fatalf("expected upstream error for first fetch, got %v", err)
	}

	// 放行 ClearCache 完成磁盘清理。
	close(resumeClear)
	<-clearDone

	p.mu.Lock()
	failedLen := len(p.failed)
	p.mu.Unlock()
	if failedLen != 0 {
		t.Fatalf("stale failed fetch published cooldown across ClearCache: failed=%d", failedLen)
	}

	// ClearCache 之后立即再次请求同一域名：不得命中旧失败冷却，必须正常访问上游并返回 200 PNG。
	res, err := p.Fetch(context.Background(), FaviconProviderFaviconIM, "race-fail.example.com")
	if err != nil || res == nil || len(res.Data) != len(testValidPNG) {
		t.Fatalf("expected fresh fetch after ClearCache to bypass old failure cooldown, got res=%+v err=%v", res, err)
	}
	if got := upstreamHits.Load(); got != 2 {
		t.Fatalf("expected 2 upstream requests, got %d", got)
	}
}

// TestFaviconFailedClearDoesNotServeOrRestoreOldCacheAndPersistsAcrossRestart 验证：
//  1. ClearCache 期间目录枚举失败时，返回错误并写入 .clear-pending；故障未解除前旧缓存绝不命中；
//  2. 目录恢复后即使先写入其他域名，也会先彻底删除旧缓存并清理标记（绝不降级成普通账本重建并承认遗留文件）；
//  3. 若清理失败后进程重启（重开同目录新实例），新实例识别持久化 .clear-pending 标记，
//     既不会把旧缓存当作有效命中，也会在恢复后完成清理而不是采纳旧文件。
func TestFaviconFailedClearDoesNotServeOrRestoreOldCacheAndPersistsAcrossRestart(t *testing.T) {
	t.Run("failed_clear_dir_enum_blocks_old_reads_and_purges_on_next_write", func(t *testing.T) {
		cacheDir := filepath.Join(t.TempDir(), "favicons")
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
		p := newFaviconProxy(FaviconProxyOptions{
			CacheDir:      cacheDir,
			NetMgr:        netMgr,
			CacheTTL:      time.Hour,
			MaxCacheBytes: 10 * 1024, // 远大于两对文件，证明不是靠容量淘汰而是靠待清理机制删除旧文件
		})
		defer p.Stop()

		p.writeDiskCache(FaviconProviderFaviconIM, "old-private.example.com", testValidPNG, "image/png", p.clearGen.Load())
		if _, ok := p.readDiskCache(FaviconProviderFaviconIM, "old-private.example.com", p.clearGen.Load()); !ok {
			t.Fatal("expected initial cache hit")
		}

		// 注入目录枚举失败，触发 ClearCache 失败。
		var failReadDir atomic.Bool
		failReadDir.Store(true)
		p.readDirFn = func(dir string) ([]os.DirEntry, error) {
			if failReadDir.Load() {
				return nil, errors.New("simulated EACCES on cache dir")
			}
			return os.ReadDir(dir)
		}
		if err := p.ClearCache(); err == nil {
			t.Fatal("expected ClearCache error on readDir failure")
		}
		// 故障仍在期间读取旧域名：绝不得命中旧缓存。
		if res, ok := p.readDiskCache(FaviconProviderFaviconIM, "old-private.example.com", p.clearGen.Load()); ok || res != nil {
			t.Fatalf("old cache hit while clearPending still active: %+v", res)
		}

		// 目录恢复后先写入另一不同域名：必须先完成彻底清理，再仅写入新域名。
		failReadDir.Store(false)
		p.writeDiskCache(FaviconProviderFaviconIM, "other-new.example.com", testValidPNG, "image/png", p.clearGen.Load())

		// 旧域名必须已彻底删除且未恢复进账本，磁盘仅剩 other-new.example.com 一对文件且无 .clear-pending。
		if res, ok := p.readDiskCache(FaviconProviderFaviconIM, "old-private.example.com", p.clearGen.Load()); ok || res != nil {
			t.Fatalf("old cache restored after failed clear recovery: %+v", res)
		}
		if res, ok := p.readDiskCache(FaviconProviderFaviconIM, "other-new.example.com", p.clearGen.Load()); !ok || res == nil {
			t.Fatal("expected other-new.example.com cached cleanly")
		}
		if _, statErr := os.Stat(filepath.Join(cacheDir, faviconClearMarkerName)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected .clear-pending marker removed after recovery, statErr=%v", statErr)
		}
		files, _ := assertLedgerMatchesDisk(t, p)
		if files != 2 {
			t.Fatalf("expected exactly 2 files (only new domain) after pending clear recovery, got %d", files)
		}
	})

	t.Run("failed_clear_persists_marker_across_restart", func(t *testing.T) {
		for _, mode := range []string{"read_first_after_restart", "write_first_after_restart"} {
			t.Run(mode, func(t *testing.T) {
				cacheDir := filepath.Join(t.TempDir(), "favicons")
				netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
				p1 := newFaviconProxy(FaviconProxyOptions{
					CacheDir:      cacheDir,
					NetMgr:        netMgr,
					CacheTTL:      time.Hour,
					MaxCacheBytes: 10 * 1024,
				})
				p1.writeDiskCache(FaviconProviderFaviconIM, "pre-restart.example.com", testValidPNG, "image/png", p1.clearGen.Load())

				p1.removeFileFn = func(string) error { return errors.New("simulated EBUSY unlink") }
				if err := p1.ClearCache(); err == nil {
					t.Fatal("expected ClearCache error on unlink failure")
				}
				p1.Stop()

				// 重开新实例：.clear-pending 仍在磁盘上，不得将旧文件当有效缓存或重启后误以为清空成功。
				p2 := newFaviconProxy(FaviconProxyOptions{
					CacheDir:      cacheDir,
					NetMgr:        netMgr,
					CacheTTL:      time.Hour,
					MaxCacheBytes: 10 * 1024,
				})
				defer p2.Stop()

				if mode == "read_first_after_restart" {
					if res, ok := p2.readDiskCache(FaviconProviderFaviconIM, "pre-restart.example.com", p2.clearGen.Load()); ok || res != nil {
						t.Fatalf("restarted instance served pre-clear cache: %+v", res)
					}
					files, bytesOnDisk := assertLedgerMatchesDisk(t, p2)
					if files != 0 || bytesOnDisk != 0 {
						t.Fatalf("expected restarted read to purge leftover files, got files=%d bytes=%d", files, bytesOnDisk)
					}
				} else {
					p2.writeDiskCache(FaviconProviderFaviconIM, "post-restart.example.com", testValidPNG, "image/png", p2.clearGen.Load())
					if res, ok := p2.readDiskCache(FaviconProviderFaviconIM, "pre-restart.example.com", p2.clearGen.Load()); ok || res != nil {
						t.Fatalf("restarted instance restored pre-clear cache on write: %+v", res)
					}
					files, _ := assertLedgerMatchesDisk(t, p2)
					if files != 2 {
						t.Fatalf("expected only post-restart.example.com (2 files), got %d", files)
					}
				}
			})
		}
	})
}

// TestFaviconClearBarriersCoverReadRegisterAndUpstreamPaths 使用确定性固定屏障分别覆盖：
//  1. 读盘路径屏障：请求停在 readDiskCache 期间发生 ClearCache -> 不得认领新代次、不发起上游抓取、磁盘保持 0 文件；
//  2. 单飞登记屏障：请求停在读盘 miss 之后、登记单飞之前发生 ClearCache -> 不得加入新代次单飞或回写旧结果；
//  3. 上游抓取屏障：旧请求停在上游期间发生 ClearCache，新请求必须启动独立新代次抓取而不被旧请求污染。
func TestFaviconClearBarriersCoverReadRegisterAndUpstreamPaths(t *testing.T) {
	t.Run("clear_while_disk_lookup_pending_rejects_old_publication", func(t *testing.T) {
		var upstreamHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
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

		// 先确保 clearMarkerChecked 已就绪（写后清一次），再在目标域名的 readDiskCache 读 .meta 时暂停。
		if err := p.ClearCache(); err != nil {
			t.Fatal(err)
		}
		targetStem := faviconCacheStem(FaviconProviderFaviconIM, "lookup-race.example.com")
		lookupEntered := make(chan struct{})
		releaseLookup := make(chan struct{})
		var enteredOnce sync.Once
		p.readFileFn = func(path string) ([]byte, error) {
			if strings.Contains(path, targetStem+".meta") {
				enteredOnce.Do(func() { close(lookupEntered) })
				<-releaseLookup
			}
			return os.ReadFile(path)
		}

		fetchErrCh := make(chan error, 1)
		go func() {
			_, err := p.Fetch(context.Background(), FaviconProviderFaviconIM, "lookup-race.example.com")
			fetchErrCh <- err
		}()

		select {
		case <-lookupEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for disk lookup barrier")
		}

		// 在读盘持 RLock 暂停期间，并发触发 ClearCache（通过 afterClearFailedHook 确认 clearGen 已递增并推进到 diskMu 前）。
		clearGenBumped := make(chan struct{})
		p.afterClearFailedHook = func() {
			close(clearGenBumped)
		}
		clearErrCh := make(chan error, 1)
		go func() {
			clearErrCh <- p.ClearCache()
		}()
		select {
		case <-clearGenBumped:
		case <-time.After(2 * time.Second):
			close(releaseLookup)
			t.Fatal("timed out waiting for ClearCache to advance clearGen during disk lookup")
		}

		// 放行读盘（释放 RLock 并返回 miss），等待 ClearCache 与旧请求均完成：
		// 旧请求必须发现 clearGen 变更而立即拒绝，绝不发上游也不写盘！
		close(releaseLookup)
		if cErr := <-clearErrCh; cErr != nil {
			t.Fatalf("ClearCache during disk lookup: %v", cErr)
		}
		err := <-fetchErrCh
		if !errors.Is(err, ErrFaviconDisabled) {
			t.Fatalf("expected ErrFaviconDisabled for request invalidated during disk lookup, got %v", err)
		}
		if got := upstreamHits.Load(); got != 0 {
			t.Fatalf("invalidated lookup request must not call upstream, got %d hits", got)
		}
		files, bytesOnDisk := assertLedgerMatchesDisk(t, p)
		if files != 0 || bytesOnDisk != 0 {
			t.Fatalf("invalidated lookup request published cache files after ClearCache: files=%d bytes=%d", files, bytesOnDisk)
		}
	})

	t.Run("clear_between_disk_miss_and_singleflight_register_blocks_joining_new_gen", func(t *testing.T) {
		var upstreamHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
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

		missEntered := make(chan struct{})
		releaseMiss := make(chan struct{})
		var pauseFirst atomic.Bool
		pauseFirst.Store(true)
		p.afterDiskMissHook = func() {
			if pauseFirst.CompareAndSwap(true, false) {
				close(missEntered)
				<-releaseMiss
			}
		}

		req1ErrCh := make(chan error, 1)
		go func() {
			_, err := p.Fetch(context.Background(), FaviconProviderFaviconIM, "reg-race.example.com")
			req1ErrCh <- err
		}()
		<-missEntered

		if err := p.ClearCache(); err != nil {
			close(releaseMiss)
			t.Fatalf("ClearCache during register barrier: %v", err)
		}

		// 新代次请求独立拉取并成功落盘。
		res2, err2 := p.Fetch(context.Background(), FaviconProviderFaviconIM, "reg-race.example.com")
		if err2 != nil || res2 == nil {
			close(releaseMiss)
			t.Fatalf("post-clear Fetch failed: res=%+v err=%v", res2, err2)
		}

		// 放行旧请求：绝不加入新代、不扣配额、直接返回 ErrFaviconDisabled。
		close(releaseMiss)
		if err1 := <-req1ErrCh; !errors.Is(err1, ErrFaviconDisabled) {
			t.Fatalf("expected ErrFaviconDisabled for pre-clear request at registration barrier, got %v", err1)
		}
		if got := upstreamHits.Load(); got != 1 {
			t.Fatalf("expected exactly 1 upstream hit (from post-clear req2 only), got %d", got)
		}
		files, _ := assertLedgerMatchesDisk(t, p)
		if files != 2 {
			t.Fatalf("expected 2 files from post-clear req2, got %d", files)
		}
	})

	t.Run("post_clear_request_does_not_join_pre_clear_upstream_inflight", func(t *testing.T) {
		oldPNG := testValidPNG
		newPNG := append(append([]byte(nil), testValidPNG...), 0x01)
		req1InUpstream := make(chan struct{})
		releaseReq1 := make(chan struct{})
		var hits atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n := hits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			if n == 1 {
				close(req1InUpstream)
				<-releaseReq1
				_, _ = w.Write(oldPNG)
				return
			}
			_, _ = w.Write(newPNG)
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

		req1Done := make(chan error, 1)
		go func() {
			_, err := p.Fetch(context.Background(), FaviconProviderFaviconIM, "upstream-split.example.com")
			req1Done <- err
		}()
		<-req1InUpstream

		if err := p.ClearCache(); err != nil {
			close(releaseReq1)
			t.Fatalf("ClearCache: %v", err)
		}

		// ClearCache 之后的新请求必须立即启动独立新代抓取拿到 newPNG，不得等待或复用旧代 req1。
		res2, err2 := p.Fetch(context.Background(), FaviconProviderFaviconIM, "upstream-split.example.com")
		if err2 != nil || res2 == nil || len(res2.Data) != len(newPNG) {
			close(releaseReq1)
			t.Fatalf("expected fresh post-clear fetch returning newPNG, got res=%+v err=%v", res2, err2)
		}

		// 放行旧 req1：不得覆盖磁盘上的 newPNG。
		close(releaseReq1)
		if err1 := <-req1Done; err1 != nil {
			t.Fatalf("req1 error: %v", err1)
		}
		cached, ok := p.readDiskCache(FaviconProviderFaviconIM, "upstream-split.example.com", p.clearGen.Load())
		if !ok || cached == nil || len(cached.Data) != len(newPNG) {
			t.Fatalf("stale pre-clear req1 overwrote post-clear disk cache: ok=%v res=%+v", ok, cached)
		}
	})
}

func BenchmarkFaviconLedgerSteadyStateWrite(b *testing.B) {
	for _, seedCount := range []int{50, 2000} {
		b.Run(fmt.Sprintf("entries_%d", seedCount), func(b *testing.B) {
			cacheDir := filepath.Join(b.TempDir(), "favicons")
			netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
			now := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)
			p := newFaviconProxy(FaviconProxyOptions{
				CacheDir:      cacheDir,
				NetMgr:        netMgr,
				Now:           func() time.Time { return now },
				CacheTTL:      24 * time.Hour,
				MaxCacheBytes: 50 * 1024 * 1024,
			})
			defer p.Stop()
			// 仅度量账本与最小堆增量维护工作量（剥离底层文件系统写延迟）
			p.readDirFn = func(string) ([]os.DirEntry, error) { return nil, os.ErrNotExist }
			p.atomicWriteFn = func(string, []byte) error { return nil }
			p.removeFileFn = func(string) error { return nil }

			for i := 0; i < seedCount; i++ {
				now = now.Add(time.Second)
				p.writeDiskCache(FaviconProviderFaviconIM, fmt.Sprintf("seed-%04d.example.com", i), testValidPNG, "image/png", p.clearGen.Load())
			}

			b.ReportAllocs()
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				now = now.Add(time.Second)
				p.writeDiskCache(FaviconProviderFaviconIM, fmt.Sprintf("seed-%04d.example.com", n%seedCount), testValidPNG, "image/png", p.clearGen.Load())
			}
		})
	}
}
