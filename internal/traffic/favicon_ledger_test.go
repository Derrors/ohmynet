package traffic

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/core/collections"
	"github.com/Derrors/ohmynet/internal/netx"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
	upstreamEntered := make(chan struct{})
	releaseUpstream := make(chan struct{})
	var upstreamHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit := upstreamHits.Add(1)
		if hit == 1 {
			close(upstreamEntered)
			select {
			case <-releaseUpstream:
			case <-r.Context().Done():
				return
			}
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

	// 先有一条既有缓存并记录清空前的旧代次。
	staleGen := p.clearGen.Load()
	p.writeDiskCache(FaviconProviderFaviconIM, "existing.example.com", testValidPNG, "image/png", staleGen)

	// 启动在途抓取
	fetchDone := make(chan error, 1)
	go func() {
		_, err := p.Fetch(context.Background(), FaviconProviderFaviconIM, "inflight.example.com")
		fetchDone <- err
	}()
	<-upstreamEntered

	// 在上游抓取途中执行 ClearCache（模拟用户关闭 favicon 代理）：取消旧代上下文并推进 clearGen。
	if err := p.ClearCache(); err != nil {
		close(releaseUpstream)
		t.Fatalf("ClearCache: %v", err)
	}

	// 放行旧在途抓取并等待其结束：旧代上下文被取消。
	close(releaseUpstream)
	if err := <-fetchDone; err == nil || (!errors.Is(err, context.Canceled) && !errors.Is(err, ErrFaviconDisabled)) {
		t.Fatalf("expected in-flight fetch cancelled by ClearCache, got %v", err)
	}
	// 即使旧代请求在取消前刚拿到响应体再尝试写盘，也必须被 clearGen 拦截。
	p.writeDiskCache(FaviconProviderFaviconIM, "inflight.example.com", testValidPNG, "image/png", staleGen)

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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

	// 在这个精确窗口放行失败的上游响应，让旧 Fetch 协程抢到 p.mu 尝试写失败冷却；
	// 因 ClearCache 已推进代次，旧代结果交付必须返回 ErrFaviconDisabled 且不得写入失败冷却。
	close(releaseFailResp)
	if err := <-fetchDone; !errors.Is(err, ErrFaviconDisabled) {
		t.Fatalf("expected ErrFaviconDisabled after ClearCache invalidated generation, got %v", err)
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
	t.Parallel()
	t.Run("failed_clear_dir_enum_blocks_old_reads_and_purges_on_next_write", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "favicons")
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
		var nowMu sync.Mutex
		curNow := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
		nowFn := func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return curNow
		}
		advance := func(d time.Duration) {
			nowMu.Lock()
			curNow = curNow.Add(d)
			nowMu.Unlock()
		}

		p := newFaviconProxy(FaviconProxyOptions{
			CacheDir:      cacheDir,
			NetMgr:        netMgr,
			Now:           nowFn,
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
		var readDirCalls atomic.Int32
		failReadDir.Store(true)
		p.readDirFn = func(dir string) ([]os.DirEntry, error) {
			readDirCalls.Add(1)
			if failReadDir.Load() {
				return nil, errors.New("simulated EACCES on cache dir")
			}
			return os.ReadDir(dir)
		}
		if err := p.ClearCache(); err == nil {
			t.Fatal("expected ClearCache error on readDir failure")
		}
		if got := readDirCalls.Load(); got != 1 {
			t.Fatalf("expected 1 readDir call from failed ClearCache, got %d", got)
		}
		// 故障仍在且处于退避窗口内：多次读 miss 与写回均不得命中旧缓存，也不得每次重复扫描目录。
		for i := 0; i < 5; i++ {
			if res, ok := p.readDiskCache(FaviconProviderFaviconIM, "old-private.example.com", p.clearGen.Load()); ok || res != nil {
				t.Fatalf("old cache hit while clearPending still active: %+v", res)
			}
			p.writeDiskCache(FaviconProviderFaviconIM, fmt.Sprintf("blocked-%d.example.com", i), testValidPNG, "image/png", p.clearGen.Load())
		}
		if got := readDirCalls.Load(); got != 1 {
			t.Fatalf("expected bounded retry backoff to avoid per-request dir scans while failing, got %d readDir calls", got)
		}

		// 目录恢复且退避期过后先写入另一不同域名：必须先完成彻底清理，再仅写入新域名。
		failReadDir.Store(false)
		advance(faviconClearRetryInitial + time.Second)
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
		t.Parallel()
		for _, mode := range []string{"read_first_after_restart", "write_first_after_restart"} {
			t.Run(mode, func(t *testing.T) {
				t.Parallel()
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
	t.Parallel()
	t.Run("clear_while_disk_lookup_pending_rejects_old_publication", func(t *testing.T) {
		t.Parallel()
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
		t.Parallel()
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
		t.Parallel()
		oldPNG := testValidPNG
		newPNG := append(append([]byte(nil), testValidPNG...), 0x01)
		req1InUpstream := make(chan struct{})
		releaseReq1 := make(chan struct{})
		var hits atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := hits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			if n == 1 {
				close(req1InUpstream)
				select {
				case <-releaseReq1:
				case <-r.Context().Done():
					return
				}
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

		// ClearCache 会取消旧代上下文，旧 req1 立即中止且不阻塞新代；新请求独立抓取并落盘 newPNG。
		res2, err2 := p.Fetch(context.Background(), FaviconProviderFaviconIM, "upstream-split.example.com")
		if err2 != nil || res2 == nil || len(res2.Data) != len(newPNG) {
			close(releaseReq1)
			t.Fatalf("expected fresh post-clear fetch returning newPNG, got res=%+v err=%v", res2, err2)
		}

		close(releaseReq1)
		err1 := <-req1Done
		if err1 == nil || (!errors.Is(err1, context.Canceled) && !errors.Is(err1, ErrFaviconDisabled)) {
			t.Fatalf("expected old-gen req1 cancelled by ClearCache, got %v", err1)
		}
		cached, ok := p.readDiskCache(FaviconProviderFaviconIM, "upstream-split.example.com", p.clearGen.Load())
		if !ok || cached == nil || len(cached.Data) != len(newPNG) {
			t.Fatalf("stale pre-clear req1 overwrote post-clear disk cache: ok=%v res=%+v", ok, cached)
		}
	})

	t.Run("registered_inflight_cancelled_before_upstream_start_on_disable", func(t *testing.T) {
		t.Parallel()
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
		if err := p.SetProvider(FaviconProviderFaviconIM); err != nil {
			t.Fatalf("SetProvider(faviconim): %v", err)
		}

		registeredBarrier := make(chan struct{})
		releaseBarrier := make(chan struct{})
		p.beforeUpstreamStartHook = func() {
			close(registeredBarrier)
			<-releaseBarrier
		}

		fetchErrCh := make(chan error, 1)
		go func() {
			_, err := p.Fetch(context.Background(), "", "pending-start.example.com")
			fetchErrCh <- err
		}()

		select {
		case <-registeredBarrier:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for post-registration pre-upstream barrier")
		}

		// 在已登记单飞但尚未发出上游请求时关闭代理，必须取消该代上下文使上游请求绝不启动。
		if err := p.SetProvider(FaviconProviderOff); err != nil {
			close(releaseBarrier)
			t.Fatalf("SetProvider(off): %v", err)
		}
		close(releaseBarrier)

		if err := <-fetchErrCh; !errors.Is(err, ErrFaviconDisabled) {
			t.Fatalf("expected ErrFaviconDisabled for registered-but-not-started fetch after disable, got %v", err)
		}
		if got := upstreamHits.Load(); got != 0 {
			t.Fatalf("disabled generation started upstream fetch: hits=%d", got)
		}
	})
}

// TestFaviconReadOnlyClearSurvivesRestart 验证缓存目录只读导致 .clear-pending 写失败且删除同时返回 EROFS 时：
//   - 同进程内拒绝旧缓存命中、禁止越过失败清理启用，且重试扫描受有界退避保护；
//   - 重启后仍故障时保持待清理、拒绝启用与旧命中；
//   - 重启后目录恢复并重新启用时先彻底删除旧文件，绝不采纳旧缓存；
//   - Service + HTTP 接口清晰区分已启用 / 已禁用且清空 / 已禁用且待清理三种状态，且配置与代理切换原子可见。
func TestFaviconReadOnlyClearSurvivesRestart(t *testing.T) {
	t.Parallel()
	t.Run("standalone_proxy_same_process_restart_still_faulted_and_recovery", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "favicons")
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})

		var nowMu sync.Mutex
		curNow := time.Date(2026, 12, 19, 11, 0, 0, 0, time.UTC)
		nowFn := func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return curNow
		}

		// 进程 1：启用并缓存合法旧文件，随后目录变为只读（写标记和删除均返回 EROFS）。
		p1 := newFaviconProxy(FaviconProxyOptions{
			CacheDir:      cacheDir,
			NetMgr:        netMgr,
			Now:           nowFn,
			CacheTTL:      time.Hour,
			MaxCacheBytes: 10 * 1024,
		})
		if err := p1.SetProvider(FaviconProviderFaviconIM); err != nil {
			t.Fatalf("p1 enable: %v", err)
		}
		p1.writeDiskCache(FaviconProviderFaviconIM, "ro-old.example.com", testValidPNG, "image/png", p1.clearGen.Load())
		if _, ok := p1.readDiskCache(FaviconProviderFaviconIM, "ro-old.example.com", p1.clearGen.Load()); !ok {
			t.Fatal("expected initial cache hit before EROFS")
		}

		var p1ReadDirs atomic.Int32
		p1.readDirFn = func(dir string) ([]os.DirEntry, error) {
			p1ReadDirs.Add(1)
			return os.ReadDir(dir)
		}
		p1.atomicWriteFn = func(string, []byte) error { return syscall.EROFS }
		p1.removeFileFn = func(string) error { return syscall.EROFS }
		if err := p1.SetProvider(FaviconProviderOff); err != nil {
			t.Fatalf("p1 SetProvider(off): %v", err)
		}
		if err := p1.ClearCache(); !errors.Is(err, syscall.EROFS) {
			t.Fatalf("expected EROFS from ClearCache, got %v", err)
		}
		if !p1.ClearPending() {
			t.Fatal("expected p1.ClearPending() == true after EROFS clear")
		}
		// 同进程故障期间：禁止启用、禁止旧命中，且多次读/写回在退避期内不再触发重复目录扫描。
		if err := p1.SetProvider(FaviconProviderFaviconIM); !errors.Is(err, ErrFaviconClearPending) {
			t.Fatalf("expected ErrFaviconClearPending when enabling p1 on EROFS dir, got %v", err)
		}
		scansAfterExplicitEnable := p1ReadDirs.Load()
		for i := 0; i < 6; i++ {
			if res, ok := p1.readDiskCache(FaviconProviderFaviconIM, "ro-old.example.com", p1.clearGen.Load()); ok || res != nil {
				t.Fatalf("process 1 served old cache after EROFS clear: %+v", res)
			}
			p1.writeDiskCache(FaviconProviderFaviconIM, fmt.Sprintf("ro-new-%d.example.com", i), testValidPNG, "image/png", p1.clearGen.Load())
		}
		if got := p1ReadDirs.Load(); got != scansAfterExplicitEnable {
			t.Fatalf("expected 0 extra dir scans within backoff window, before=%d after=%d", scansAfterExplicitEnable, got)
		}
		p1.Stop()

		// 确认磁盘上没有 .clear-pending 标记，但旧 .bin/.meta 仍滞留。
		if _, statErr := os.Stat(filepath.Join(cacheDir, faviconClearMarkerName)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected no .clear-pending marker on EROFS dir, statErr=%v", statErr)
		}

		// 进程 2（重启后仍故障）：先按持久设置设 off，故障未解除时尝试启用必须失败且拒绝旧命中。
		p2 := newFaviconProxy(FaviconProxyOptions{
			CacheDir:      cacheDir,
			NetMgr:        netMgr,
			Now:           nowFn,
			CacheTTL:      time.Hour,
			MaxCacheBytes: 10 * 1024,
		})
		p2.atomicWriteFn = func(string, []byte) error { return syscall.EROFS }
		p2.removeFileFn = func(string) error { return syscall.EROFS }
		if err := p2.SetProvider(FaviconProviderOff); err != nil {
			t.Fatalf("p2 SetProvider(off): %v", err)
		}
		if err := p2.SetProvider(FaviconProviderFaviconIM); !errors.Is(err, ErrFaviconClearPending) {
			t.Fatalf("expected ErrFaviconClearPending when restarted dir is still EROFS, got %v", err)
		}
		if !p2.ClearPending() {
			t.Fatal("expected p2.ClearPending() == true while restarted dir still EROFS")
		}
		if res, ok := p2.readDiskCache(FaviconProviderFaviconIM, "ro-old.example.com", p2.clearGen.Load()); ok || res != nil {
			t.Fatalf("restarted proxy served old cache while EROFS persists: %+v", res)
		}
		p2.Stop()

		// 进程 3（重启后目录恢复再启用）：按持久设置先设 off，随后恢复可写并启用 -> 旧文件被彻底清除，绝不命中旧图标。
		p3 := newFaviconProxy(FaviconProxyOptions{
			CacheDir:      cacheDir,
			NetMgr:        netMgr,
			Now:           nowFn,
			CacheTTL:      time.Hour,
			MaxCacheBytes: 10 * 1024,
		})
		defer p3.Stop()
		if err := p3.SetProvider(FaviconProviderOff); err != nil {
			t.Fatalf("p3 SetProvider(off): %v", err)
		}
		if err := p3.SetProvider(FaviconProviderFaviconIM); err != nil {
			t.Fatalf("p3 SetProvider(faviconim) after recovery failed: %v", err)
		}
		if p3.ClearPending() {
			t.Fatal("expected p3.ClearPending() == false after clean recovery")
		}
		if res, ok := p3.readDiskCache(FaviconProviderFaviconIM, "ro-old.example.com", p3.clearGen.Load()); ok || res != nil {
			t.Fatalf("restarted proxy served stale pre-off cache after EROFS clear: %+v", res)
		}
		files, bytesOnDisk := assertLedgerMatchesDisk(t, p3)
		if files != 0 || bytesOnDisk != 0 {
			t.Fatalf("expected old cache files purged before re-enabling after restart, got files=%d bytes=%d", files, bytesOnDisk)
		}
	})

	t.Run("service_http_three_states_restart_persistence_and_atomic_visibility", func(t *testing.T) {
		t.Parallel()
		var upstreamHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(testValidPNG)
		}))
		defer srv.Close()

		rootDir := t.TempDir()
		cacheDir := filepath.Join(rootDir, "favicons")
		dbPath := filepath.Join(rootDir, "traffic.db")
		pbDir := filepath.Join(rootDir, "pb_data")

		app := core.NewBaseApp(core.BaseAppConfig{DataDir: pbDir})
		if err := app.Bootstrap(); err != nil {
			t.Fatal(err)
		}
		if err := app.RunAllMigrations(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = app.ClearBootstrap()
		})

		usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
		if err != nil {
			t.Fatal(err)
		}
		adminRec := core.NewRecord(usersCol)
		adminRec.SetEmail("fav-ro-admin@example.com")
		adminRec.SetPassword("StrongPass123!")
		adminRec.Set("role", "admin")
		if err := app.Save(adminRec); err != nil {
			t.Fatal(err)
		}
		adminTok, err := adminRec.NewAuthToken()
		if err != nil {
			t.Fatal(err)
		}

		// 用确定性 I/O 故障注入替代 chmod 0500，避免在具备 DAC 覆盖能力的容器环境中权限位被跳过而导致断言失真；
		// 错误携带真实文件路径以同时检验 503 响应不会泄露本地缓存目录。
		var dirReadOnly atomic.Bool
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.168.1.10")})
		newSvcAndMux := func() (*Service, http.Handler) {
			svc, err := NewService(ServiceConfig{
				App:         app,
				DataRootDir: rootDir,
				DBPath:      dbPath,
				NetMgr:      netMgr,
				UserLookup:  func(string) (string, bool, error) { return "", true, nil },
				FaviconOptions: &FaviconProxyOptions{
					CacheDir:        cacheDir,
					CacheTTL:        time.Hour,
					MaxCacheBytes:   10 * 1024,
					MaxReqPerMinute: 200,
					FaviconIMBase:   srv.URL,
					clearRetryBase:  time.Hour,
					clearRetryMax:   time.Hour,
					atomicWriteFn: func(path string, data []byte) error {
						if dirReadOnly.Load() {
							return &os.PathError{Op: "open", Path: path, Err: syscall.EROFS}
						}
						return atomicWriteFile(path, data)
					},
					removeFileFn: func(path string) error {
						if dirReadOnly.Load() {
							return &os.PathError{Op: "remove", Path: path, Err: syscall.EROFS}
						}
						return os.Remove(path)
					},
				},
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			router, err := apis.NewRouter(app)
			if err != nil {
				svc.Stop()
				t.Fatal(err)
			}
			svc.RegisterRoutes(&core.ServeEvent{App: app, Router: router})
			mux, err := router.BuildMux()
			if err != nil {
				svc.Stop()
				t.Fatal(err)
			}
			return svc, mux
		}
		doReq := func(mux http.Handler, method, path, body string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+adminTok)
			if body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			return rec
		}

		// 1. 实例 1：启用 -> 拉取并落盘旧缓存 -> 校验状态 1（enabled=true, cache_clear_pending=false）。
		svc1, mux1 := newSvcAndMux()
		if rec := doReq(mux1, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("enable faviconim: %d %s", rec.Code, rec.Body.String())
		}
		if rec := doReq(mux1, http.MethodGet, "/api/traffic/favicon?domain=persist.example.com", ""); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("initial favicon fetch: %d %s", rec.Code, rec.Body.String())
		}
		if upstreamHits.Load() != 1 {
			svc1.Stop()
			t.Fatalf("expected 1 upstream hit, got %d", upstreamHits.Load())
		}
		if cfg := svc1.GetFaviconConfig(); !cfg.Enabled || cfg.CacheClearPending {
			svc1.Stop()
			t.Fatalf("expected enabled && !clearPending, got %+v", cfg)
		}

		// 2. 注入只读文件系统故障（不可写 .clear-pending 且不可删除文件，但旧文件仍可读）。
		dirReadOnly.Store(true)

		// 关闭代理：返回 200 且显式报告 favicon_cache_clear_pending=true（状态 3：已禁用但清理待完成）。
		recOff := doReq(mux1, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"off"}`)
		if recOff.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("disable on readonly dir: %d %s", recOff.Code, recOff.Body.String())
		}
		var offResp SettingsResponse
		if err := json.Unmarshal(recOff.Body.Bytes(), &offResp); err != nil {
			svc1.Stop()
			t.Fatal(err)
		}
		if offResp.FaviconProvider != FaviconProviderOff || !offResp.FaviconCacheClearPending {
			svc1.Stop()
			t.Fatalf("expected provider=off and favicon_cache_clear_pending=true, got %+v", offResp)
		}
		if cfg := svc1.GetFaviconConfig(); cfg.Enabled || cfg.Provider != FaviconProviderOff || !cfg.CacheClearPending {
			svc1.Stop()
			t.Fatalf("expected FaviconConfigView disabled+clear_pending, got %+v", cfg)
		}
		if rec := doReq(mux1, http.MethodGet, "/api/traffic/favicon?domain=persist.example.com", ""); rec.Code != http.StatusForbidden {
			svc1.Stop()
			t.Fatalf("expected 403 while disabled+clear_pending, got %d", rec.Code)
		}
		// 故障未解除时尝试重新启用：返回 503 Service Unavailable 并保持关闭，且绝不泄露本地缓存路径。
		recRe := doReq(mux1, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`)
		if recRe.Code != http.StatusServiceUnavailable {
			svc1.Stop()
			t.Fatalf("expected 503 when re-enabling before pending clear succeeds, got %d %s", recRe.Code, recRe.Body.String())
		}
		if strings.Contains(recRe.Body.String(), cacheDir) {
			svc1.Stop()
			t.Fatalf("503 response leaked local filesystem path: %s", recRe.Body.String())
		}
		var reBody map[string]any
		if err := json.Unmarshal(recRe.Body.Bytes(), &reBody); err != nil {
			svc1.Stop()
			t.Fatalf("decode 503 body: %v", err)
		}
		if reBody["code"] != "favicon_cache_clear_pending" || reBody["favicon_cache_clear_pending"] != true {
			svc1.Stop()
			t.Fatalf("expected structured favicon_cache_clear_pending fields in 503 body, got %+v", reBody)
		}
		svc1.Stop()

		// 3. 实例 2（重启时目录仍只读）：持久待清理状态跨重启生效，仍拒绝启用与旧命中。
		svc2, mux2 := newSvcAndMux()
		if cfg := svc2.GetFaviconConfig(); cfg.Enabled || cfg.Provider != FaviconProviderOff || !cfg.CacheClearPending {
			svc2.Stop()
			t.Fatalf("restarted service lost clear_pending on still-readonly dir: %+v", cfg)
		}
		if recRe := doReq(mux2, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); recRe.Code != http.StatusServiceUnavailable {
			svc2.Stop()
			t.Fatalf("expected 503 on restarted service while dir still readonly, got %d %s", recRe.Code, recRe.Body.String())
		}

		// 4. 解除只读故障并重新启用：旧缓存先被物理清除，重新请求必须重新打上游（hits=2）。
		dirReadOnly.Store(false)
		recRecovered := doReq(mux2, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`)
		if recRecovered.Code != http.StatusOK {
			svc2.Stop()
			t.Fatalf("expected 200 after directory recovered, got %d %s", recRecovered.Code, recRecovered.Body.String())
		}
		var recovResp SettingsResponse
		if err := json.Unmarshal(recRecovered.Body.Bytes(), &recovResp); err != nil {
			svc2.Stop()
			t.Fatal(err)
		}
		if recovResp.FaviconProvider != FaviconProviderFaviconIM || recovResp.FaviconCacheClearPending {
			svc2.Stop()
			t.Fatalf("expected enabled and favicon_cache_clear_pending=false after recovery, got %+v", recovResp)
		}
		if rec := doReq(mux2, http.MethodGet, "/api/traffic/favicon?domain=persist.example.com", ""); rec.Code != http.StatusOK {
			svc2.Stop()
			t.Fatalf("refetch after recovery: %d %s", rec.Code, rec.Body.String())
		}
		if got := upstreamHits.Load(); got != 2 {
			svc2.Stop()
			t.Fatalf("restarted service served stale cache instead of refetching after recovery: hits=%d want=2", got)
		}

		// 5. 健康目录下关闭：验证状态 2（已禁用且物理清空完成：enabled=false, cache_clear_pending=false）。
		recCleanOff := doReq(mux2, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"off"}`)
		if recCleanOff.Code != http.StatusOK {
			svc2.Stop()
			t.Fatalf("clean disable: %d %s", recCleanOff.Code, recCleanOff.Body.String())
		}
		var cleanOffResp SettingsResponse
		if err := json.Unmarshal(recCleanOff.Body.Bytes(), &cleanOffResp); err != nil {
			svc2.Stop()
			t.Fatal(err)
		}
		if cleanOffResp.FaviconProvider != FaviconProviderOff || cleanOffResp.FaviconCacheClearPending {
			svc2.Stop()
			t.Fatalf("expected clean disabled state (off, clear_pending=false), got %+v", cleanOffResp)
		}

		// 6. 确定性固定屏障检验设置可见性：在 UpdateSettings 持有 settingsMu 写锁且刚完成代理切换的临界点暂停，
		//    此时 FetchFavicon 必须已立即拒绝（ErrFaviconDisabled），且 GetFaviconConfig 等待同一把锁直至配置一并可见。
		enSet := svc2.GetSettings().Settings
		enSet.FaviconProvider = FaviconProviderFaviconIM
		if _, err := svc2.UpdateSettings(context.Background(), "admin", "192.0.2.1", enSet); err != nil {
			svc2.Stop()
			t.Fatalf("enable before visibility barrier: %v", err)
		}
		if _, err := svc2.FetchFavicon(context.Background(), "barrier-vis.example.com"); err != nil {
			svc2.Stop()
			t.Fatalf("warm cache before visibility barrier: %v", err)
		}
		lockEntered := make(chan struct{})
		releaseLock := make(chan struct{})
		svc2.beforeSettingsUnlockHook = func() {
			close(lockEntered)
			<-releaseLock
		}
		updDone := make(chan error, 1)
		go func() {
			offSet := enSet
			offSet.FaviconProvider = FaviconProviderOff
			_, err := svc2.UpdateSettings(context.Background(), "admin", "192.0.2.1", offSet)
			updDone <- err
		}()
		select {
		case <-lockEntered:
		case <-time.After(2 * time.Second):
			svc2.Stop()
			t.Fatal("timed out waiting for settings visibility barrier")
		}
		// 临界区内配置尚未解锁发布，但代理已同步切到 off，FetchFavicon 立即返回 ErrFaviconDisabled 且不阻塞在 settingsMu。
		if res, err := svc2.FetchFavicon(context.Background(), "barrier-vis.example.com"); !errors.Is(err, ErrFaviconDisabled) || res != nil {
			close(releaseLock)
			svc2.Stop()
			t.Fatalf("proxy accepted request while disable transition in progress: res=%+v err=%v", res, err)
		}
		cfgCh := make(chan FaviconConfigView, 1)
		go func() {
			cfgCh <- svc2.GetFaviconConfig()
		}()
		close(releaseLock)
		if err := <-updDone; err != nil {
			svc2.Stop()
			t.Fatalf("disable under visibility barrier failed: %v", err)
		}
		svc2.beforeSettingsUnlockHook = nil
		cfgAfter := <-cfgCh
		if cfgAfter.Enabled || cfgAfter.Provider != FaviconProviderOff {
			svc2.Stop()
			t.Fatalf("expected GetFaviconConfig to observe off immediately on unlock, got %+v", cfgAfter)
		}

		// 7. 并发配置可见性检验：在反复开关切换期间，任何读到 GetFaviconConfig().Enabled==false 的调用方
		//    紧接着调用 FetchFavicon 绝不得再命中旧 provider（只能收到 ErrFaviconDisabled）。
		var visibilityViolation atomic.Bool
		for round := 0; round < 20; round++ {
			cur := svc2.GetSettings().Settings
			cur.FaviconProvider = FaviconProviderFaviconIM
			if _, err := svc2.UpdateSettings(context.Background(), "admin", "192.0.2.1", cur); err != nil {
				svc2.Stop()
				t.Fatalf("round %d enable: %v", round, err)
			}
			// 预热一条缓存，使若存在可见性裂口会立刻表现为旧 provider 命中。
			if _, err := svc2.FetchFavicon(context.Background(), "vis.example.com"); err != nil {
				svc2.Stop()
				t.Fatalf("round %d warm fetch: %v", round, err)
			}

			var wg sync.WaitGroup
			start := make(chan struct{})
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				offSet := svc2.GetSettings().Settings
				offSet.FaviconProvider = FaviconProviderOff
				_, _ = svc2.UpdateSettings(context.Background(), "admin", "192.0.2.1", offSet)
			}()
			go func() {
				defer wg.Done()
				<-start
				for i := 0; i < 64; i++ {
					if !svc2.GetFaviconConfig().Enabled {
						res, err := svc2.FetchFavicon(context.Background(), "vis.example.com")
						if !errors.Is(err, ErrFaviconDisabled) || res != nil {
							visibilityViolation.Store(true)
						}
						return
					}
				}
			}()
			close(start)
			wg.Wait()
			if visibilityViolation.Load() {
				svc2.Stop()
				t.Fatalf("round %d: observed GetFaviconConfig().Enabled==false while FetchFavicon still accepted old provider", round)
			}
		}
		svc2.Stop()
	})
}

func TestFaviconEnabledProviderSwitchCancelsQueuedOldProviderAndPreservesSameProvider(t *testing.T) {
	t.Parallel()
	newStubServer := func(t *testing.T, payload []byte) (*httptest.Server, *atomic.Int32) {
		t.Helper()
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(payload)
		}))
		t.Cleanup(srv.Close)
		return srv, &hits
	}

	pngA := append([]byte(nil), testValidPNG...)
	pngB := append(append([]byte(nil), testValidPNG...), byte('B'))

	t.Run("switch_A_to_B_cancels_queued_before_upstream_start_via_service_settings", func(t *testing.T) {
		t.Parallel()
		srvA, hitsA := newStubServer(t, pngA)
		srvB, hitsB := newStubServer(t, pngB)

		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})
		now := time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)
		svc, err := NewService(ServiceConfig{
			DBPath:      filepath.Join(t.TempDir(), "traffic.db"),
			DataRootDir: t.TempDir(),
			Clock:       func() time.Time { return now },
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				NetMgr:        netMgr,
				Now:           func() time.Time { return now },
				FaviconIMBase: srvA.URL,
				GoogleBase:    srvB.URL,
			},
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		defer svc.Stop()

		// 预热 B 命名空间缓存，随后切换到 A：确认 A->B 无需清空 B 的独立命名空间缓存。
		sB := svc.GetSettings().Settings
		sB.FaviconProvider = FaviconProviderGoogle
		if _, err := svc.UpdateSettings(context.Background(), "admin", "192.0.2.1", sB); err != nil {
			t.Fatalf("enable B: %v", err)
		}
		if res, err := svc.FetchFavicon(context.Background(), "prewarmed-b.example.com"); err != nil || !bytes.Equal(res.Data, pngB) {
			t.Fatalf("warm B failed: res=%+v err=%v", res, err)
		}
		if hitsB.Load() != 1 {
			t.Fatalf("expected 1 hit on B during warm, got %d", hitsB.Load())
		}

		sA := svc.GetSettings().Settings
		sA.FaviconProvider = FaviconProviderFaviconIM
		if _, err := svc.UpdateSettings(context.Background(), "admin", "192.0.2.1", sA); err != nil {
			t.Fatalf("switch to A: %v", err)
		}

		// 在已登记单飞但尚未发起上游请求的屏障处暂停发往 A 的请求。
		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		var hooked atomic.Bool
		svc.favicon.beforeUpstreamStartHook = func() {
			if hooked.CompareAndSwap(false, true) {
				entered <- struct{}{}
				<-release
			}
		}

		type fetchOutcome struct {
			res *FaviconResult
			err error
		}
		oldReqDone := make(chan fetchOutcome, 1)
		go func() {
			res, fErr := svc.FetchFavicon(context.Background(), "queued-old.example.com")
			oldReqDone <- fetchOutcome{res: res, err: fErr}
		}()

		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for queued A request at beforeUpstreamStartHook")
		}

		// 切换启用服务商 A -> B；配置与新代次原子生效并取消旧代上下文。
		if _, err := svc.UpdateSettings(context.Background(), "admin", "192.0.2.1", sB); err != nil {
			close(release)
			t.Fatalf("switch A -> B: %v", err)
		}
		close(release)

		oldOut := <-oldReqDone
		if !errors.Is(oldOut.err, ErrFaviconDisabled) || oldOut.res != nil {
			t.Fatalf("expected queued request for previous provider A to be cancelled, got res=%+v err=%v", oldOut.res, oldOut.err)
		}
		if hitsA.Load() != 0 {
			t.Fatalf("previous provider A must not be contacted after A->B switch, got %d hits", hitsA.Load())
		}

		// 切换至 B 后：原 B 命名空间缓存保持可复用（不因 A->B 强清），且新域名走 B。
		if res, err := svc.FetchFavicon(context.Background(), "prewarmed-b.example.com"); err != nil || !res.FromCache || !bytes.Equal(res.Data, pngB) {
			t.Fatalf("expected B namespace cache retained after A->B switch, got res=%+v err=%v", res, err)
		}
		if res, err := svc.FetchFavicon(context.Background(), "fresh-b.example.com"); err != nil || res.FromCache || !bytes.Equal(res.Data, pngB) {
			t.Fatalf("expected fresh domain fetched from B, got res=%+v err=%v", res, err)
		}
		if hitsA.Load() != 0 || hitsB.Load() != 2 {
			t.Fatalf("unexpected upstream hit counts: A=%d (want 0), B=%d (want 2)", hitsA.Load(), hitsB.Load())
		}
	})

	t.Run("switch_A_to_B_at_disk_read_and_registration_barriers", func(t *testing.T) {
		t.Parallel()
		srvA, hitsA := newStubServer(t, pngA)
		srvB, hitsB := newStubServer(t, pngB)
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})
		now := time.Date(2026, 12, 19, 14, 10, 0, 0, time.UTC)

		p := newFaviconProxy(FaviconProxyOptions{
			CacheDir:      filepath.Join(t.TempDir(), "favicons"),
			NetMgr:        netMgr,
			Now:           func() time.Time { return now },
			FaviconIMBase: srvA.URL,
			GoogleBase:    srvB.URL,
		})
		defer p.Stop()

		if err := p.SetProvider(FaviconProviderFaviconIM); err != nil {
			t.Fatalf("SetProvider A: %v", err)
		}
		// 1. 读盘屏障：先为 A 写入磁盘缓存，在 readFileFn 期间切换 A->B，旧代不得返回 A 缓存也不得拨号 A。
		p.writeDiskCache(FaviconProviderFaviconIM, "disk-switch.example.com", pngA, "image/png", p.clearGen.Load())
		readEntered := make(chan struct{}, 1)
		readRelease := make(chan struct{})
		origRead := p.readFileFn
		var pausedRead atomic.Bool
		p.readFileFn = func(name string) ([]byte, error) {
			if strings.HasSuffix(name, ".meta") && pausedRead.CompareAndSwap(false, true) {
				readEntered <- struct{}{}
				<-readRelease
			}
			return origRead(name)
		}
		diskDone := make(chan error, 1)
		go func() {
			_, err := p.Fetch(context.Background(), "", "disk-switch.example.com")
			diskDone <- err
		}()
		select {
		case <-readEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for disk read barrier")
		}
		if err := p.SetProvider(FaviconProviderGoogle); err != nil {
			close(readRelease)
			t.Fatalf("SetProvider B during disk read: %v", err)
		}
		close(readRelease)
		if err := <-diskDone; !errors.Is(err, ErrFaviconDisabled) {
			t.Fatalf("expected stale disk read during A->B switch rejected with ErrFaviconDisabled, got %v", err)
		}
		if hitsA.Load() != 0 {
			t.Fatalf("expected 0 hits on A after disk-read barrier switch, got %d", hitsA.Load())
		}
		p.readFileFn = origRead

		// 2. 登记单飞前屏障（afterDiskMissHook）：切回 A 发起 miss，在登记前切换 A->B，旧请求必须被拒绝且零命中 A。
		if err := p.SetProvider(FaviconProviderFaviconIM); err != nil {
			t.Fatalf("SetProvider A(2): %v", err)
		}
		missEntered := make(chan struct{}, 1)
		missRelease := make(chan struct{})
		var pausedMiss atomic.Bool
		p.afterDiskMissHook = func() {
			if pausedMiss.CompareAndSwap(false, true) {
				missEntered <- struct{}{}
				<-missRelease
			}
		}
		regDone := make(chan error, 1)
		go func() {
			_, err := p.Fetch(context.Background(), "", "reg-switch.example.com")
			regDone <- err
		}()
		select {
		case <-missEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for registration barrier")
		}
		if err := p.SetProvider(FaviconProviderGoogle); err != nil {
			close(missRelease)
			t.Fatalf("SetProvider B during registration: %v", err)
		}
		close(missRelease)
		if err := <-regDone; !errors.Is(err, ErrFaviconDisabled) {
			t.Fatalf("expected stale request at registration barrier rejected with ErrFaviconDisabled, got %v", err)
		}
		if hitsA.Load() != 0 {
			t.Fatalf("expected 0 hits on A after registration barrier switch, got %d", hitsA.Load())
		}
		p.afterDiskMissHook = nil

		// 切换到 B 后新请求正常命中 B。
		if res, err := p.Fetch(context.Background(), "", "after-barriers.example.com"); err != nil || !bytes.Equal(res.Data, pngB) {
			t.Fatalf("expected fetch under B to succeed, got res=%+v err=%v", res, err)
		}
		if hitsB.Load() != 1 {
			t.Fatalf("expected 1 hit on B, got %d", hitsB.Load())
		}
	})

	t.Run("resave_same_provider_does_not_interrupt_inflight_request", func(t *testing.T) {
		t.Parallel()
		srvA, hitsA := newStubServer(t, pngA)
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})
		now := time.Date(2026, 12, 19, 14, 20, 0, 0, time.UTC)

		svc, err := NewService(ServiceConfig{
			DBPath:      filepath.Join(t.TempDir(), "traffic.db"),
			DataRootDir: t.TempDir(),
			Clock:       func() time.Time { return now },
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				NetMgr:        netMgr,
				Now:           func() time.Time { return now },
				FaviconIMBase: srvA.URL,
			},
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		defer svc.Stop()

		sA := svc.GetSettings().Settings
		sA.FaviconProvider = FaviconProviderFaviconIM
		if _, err := svc.UpdateSettings(context.Background(), "admin", "192.0.2.1", sA); err != nil {
			t.Fatalf("enable A: %v", err)
		}
		genBefore := svc.favicon.clearGen.Load()

		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		var paused atomic.Bool
		svc.favicon.beforeUpstreamStartHook = func() {
			if paused.CompareAndSwap(false, true) {
				entered <- struct{}{}
				<-release
			}
		}

		type fetchOutcome struct {
			res *FaviconResult
			err error
		}
		done := make(chan fetchOutcome, 1)
		go func() {
			res, fErr := svc.FetchFavicon(context.Background(), "same-provider.example.com")
			done <- fetchOutcome{res: res, err: fErr}
		}()

		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting at beforeUpstreamStartHook")
		}

		// 重复保存相同服务商（仅调整其他无关配置项）：不得递增代次，不得打断在途请求。
		sameA := svc.GetSettings().Settings
		sameA.RetentionMinuteDays = 10
		if _, err := svc.UpdateSettings(context.Background(), "admin", "192.0.2.1", sameA); err != nil {
			close(release)
			t.Fatalf("re-save same provider: %v", err)
		}
		if gotGen := svc.favicon.clearGen.Load(); gotGen != genBefore {
			close(release)
			t.Fatalf("re-saving same provider unexpectedly bumped clearGen from %d to %d", genBefore, gotGen)
		}
		close(release)

		out := <-done
		if out.err != nil || out.res == nil || !bytes.Equal(out.res.Data, pngA) {
			t.Fatalf("re-saving same provider interrupted valid fetch: res=%+v err=%v", out.res, out.err)
		}
		if hitsA.Load() != 1 {
			t.Fatalf("expected exactly 1 upstream hit on A, got %d", hitsA.Load())
		}
		// 同一服务商磁盘缓存正常复用。
		if res, err := svc.FetchFavicon(context.Background(), "same-provider.example.com"); err != nil || !res.FromCache {
			t.Fatalf("expected cache reuse under same provider, got res=%+v err=%v", res, err)
		}
		if hitsA.Load() != 1 {
			t.Fatalf("expected no second upstream hit on cached domain, got %d", hitsA.Load())
		}
	})
}

func TestFaviconClearRecoveryWhileOffCommitConsistencyAndMarkerUnverified(t *testing.T) {
	t.Parallel()
	newPBAppAndAdmin := func(t *testing.T, pbDir string) (core.App, string) {
		t.Helper()
		app := core.NewBaseApp(core.BaseAppConfig{DataDir: pbDir})
		if err := app.Bootstrap(); err != nil {
			t.Fatalf("Bootstrap: %v", err)
		}
		if err := app.RunAllMigrations(); err != nil {
			t.Fatalf("RunAllMigrations: %v", err)
		}
		t.Cleanup(func() { _ = app.ClearBootstrap() })

		usersCol, err := app.FindCollectionByNameOrId(collections.CollectionUsers)
		if err != nil {
			t.Fatalf("find users col: %v", err)
		}
		adminRec := core.NewRecord(usersCol)
		adminRec.SetEmail("fav-recovery-admin@example.com")
		adminRec.SetPassword("StrongPass123!")
		adminRec.Set("role", "admin")
		if err := app.Save(adminRec); err != nil {
			t.Fatalf("save admin: %v", err)
		}
		tok, err := adminRec.NewAuthToken()
		if err != nil {
			t.Fatalf("admin token: %v", err)
		}
		return app, tok
	}

	buildMux := func(t *testing.T, app core.App, svc *Service) http.Handler {
		t.Helper()
		router, err := apis.NewRouter(app)
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		svc.RegisterRoutes(&core.ServeEvent{App: app, Router: router})
		mux, err := router.BuildMux()
		if err != nil {
			t.Fatalf("BuildMux: %v", err)
		}
		return mux
	}

	doJSON := func(mux http.Handler, tok, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	t.Run("staying_off_converges_to_physical_clear_when_filesystem_recovers", func(t *testing.T) {
		t.Parallel()
		var upstreamHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(testValidPNG)
		}))
		defer srv.Close()

		rootDir := t.TempDir()
		cacheDir := filepath.Join(rootDir, "favicons")
		dbPath := filepath.Join(rootDir, "traffic.db")
		app, tok := newPBAppAndAdmin(t, filepath.Join(rootDir, "pb_data"))
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})
		fixedNow := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)

		var fsFaulted atomic.Bool
		svc, err := NewService(ServiceConfig{
			App:         app,
			DataRootDir: rootDir,
			DBPath:      dbPath,
			NetMgr:      netMgr,
			Clock:       func() time.Time { return fixedNow },
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				CacheDir:       cacheDir,
				FaviconIMBase:  srv.URL,
				Now:            func() time.Time { return fixedNow },
				clearRetryBase: 10 * time.Millisecond,
				clearRetryMax:  30 * time.Millisecond,
				atomicWriteFn: func(path string, data []byte) error {
					if fsFaulted.Load() {
						return &os.PathError{Op: "open", Path: path, Err: syscall.EROFS}
					}
					return atomicWriteFile(path, data)
				},
				removeFileFn: func(path string) error {
					if fsFaulted.Load() {
						return &os.PathError{Op: "remove", Path: path, Err: syscall.EROFS}
					}
					return os.Remove(path)
				},
			},
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		defer svc.Stop()
		mux := buildMux(t, app, svc)

		if rec := doJSON(mux, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
			t.Fatalf("enable faviconim: %d %s", rec.Code, rec.Body.String())
		}
		if rec := doJSON(mux, tok, http.MethodGet, "/api/traffic/favicon?domain=stay-off.example.com", ""); rec.Code != http.StatusOK {
			t.Fatalf("warm cache fetch: %d %s", rec.Code, rec.Body.String())
		}
		if upstreamHits.Load() != 1 {
			t.Fatalf("expected 1 upstream hit, got %d", upstreamHits.Load())
		}

		// 注入只读故障后关闭代理：返回 200 且显式报告 pending=true，traffic_meta 同步持久化。
		fsFaulted.Store(true)
		recOff := doJSON(mux, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"off"}`)
		if recOff.Code != http.StatusOK {
			t.Fatalf("disable on EROFS: %d %s", recOff.Code, recOff.Body.String())
		}
		var offResp SettingsResponse
		if err := json.Unmarshal(recOff.Body.Bytes(), &offResp); err != nil {
			t.Fatal(err)
		}
		if offResp.FaviconProvider != FaviconProviderOff || !offResp.FaviconCacheClearPending {
			t.Fatalf("expected off + pending=true, got %+v", offResp)
		}
		if dbPending, err := svc.DB().GetFaviconClearPending(context.Background()); err != nil || !dbPending {
			t.Fatalf("expected traffic_meta favicon_clear_pending=true, got %v err=%v", dbPending, err)
		}

		// 解除文件系统故障并保持 off（零外发、零设置写）：后台单实例退避协程必须自动物理清空并收敛。
		fsFaulted.Store(false)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if !svc.favicon.ClearPending() {
				if dbPending, err := svc.DB().GetFaviconClearPending(context.Background()); err == nil && !dbPending {
					break
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		if svc.favicon.ClearPending() {
			t.Fatal("staying off never converged from ClearPending=true to physically cleared after filesystem recovery")
		}
		if dbPending, err := svc.DB().GetFaviconClearPending(context.Background()); err != nil || dbPending {
			t.Fatalf("expected traffic_meta cleared to false after background recovery, got %v err=%v", dbPending, err)
		}
		recGet := doJSON(mux, tok, http.MethodGet, "/api/traffic/settings", "")
		if recGet.Code != http.StatusOK {
			t.Fatalf("GET settings after recovery: %d %s", recGet.Code, recGet.Body.String())
		}
		var getResp SettingsResponse
		if err := json.Unmarshal(recGet.Body.Bytes(), &getResp); err != nil {
			t.Fatal(err)
		}
		if getResp.FaviconProvider != FaviconProviderOff || getResp.FaviconCacheClearPending {
			t.Fatalf("expected off + pending=false via GET settings after recovery, got %+v", getResp)
		}
		if cfg := svc.GetFaviconConfig(); cfg.Enabled || cfg.Provider != FaviconProviderOff || cfg.CacheClearPending {
			t.Fatalf("expected FaviconConfigView off + pending=false after recovery, got %+v", cfg)
		}
		ents, err := os.ReadDir(cacheDir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ReadDir after recovery: %v", err)
		}
		if len(ents) != 0 {
			t.Fatalf("expected cache dir physically empty after background recovery, got %d files", len(ents))
		}
		if upstreamHits.Load() != 1 {
			t.Fatalf("expected zero additional outbound requests while staying off, got hits=%d", upstreamHits.Load())
		}
	})

	t.Run("failed_settings_save_leaves_zero_clear_side_effect_across_restart", func(t *testing.T) {
		t.Parallel()
		var upstreamHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(testValidPNG)
		}))
		defer srv.Close()

		rootDir := t.TempDir()
		cacheDir := filepath.Join(rootDir, "favicons")
		dbPath := filepath.Join(rootDir, "traffic.db")
		app, tok := newPBAppAndAdmin(t, filepath.Join(rootDir, "pb_data"))
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})

		newSvc := func() (*Service, http.Handler) {
			svc, err := NewService(ServiceConfig{
				App:         app,
				DataRootDir: rootDir,
				DBPath:      dbPath,
				NetMgr:      netMgr,
				UserLookup:  func(string) (string, bool, error) { return "", true, nil },
				FaviconOptions: &FaviconProxyOptions{
					CacheDir:      cacheDir,
					FaviconIMBase: srv.URL,
				},
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			return svc, buildMux(t, app, svc)
		}

		svc1, mux1 := newSvc()
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("enable faviconim: %d %s", rec.Code, rec.Body.String())
		}
		if rec := doJSON(mux1, tok, http.MethodGet, "/api/traffic/favicon?domain=keep-on-fail.example.com", ""); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("initial fetch: %d %s", rec.Code, rec.Body.String())
		}
		if upstreamHits.Load() != 1 {
			svc1.Stop()
			t.Fatalf("expected 1 hit, got %d", upstreamHits.Load())
		}

		// 注入正式设置持久化失败（返回 500）：不得提前写入 traffic_meta，不得修改运行态，重启后也不得误清有效缓存。
		svc1.saveSettingsFn = func(Settings) error {
			return errors.New("simulated pocketbase _params write error")
		}
		recFail := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"off"}`)
		if recFail.Code != http.StatusInternalServerError {
			svc1.Stop()
			t.Fatalf("expected 500 on failed settings save, got %d %s", recFail.Code, recFail.Body.String())
		}
		if cfg := svc1.GetFaviconConfig(); !cfg.Enabled || cfg.Provider != FaviconProviderFaviconIM || cfg.CacheClearPending {
			svc1.Stop()
			t.Fatalf("failed save mutated active favicon config: %+v", cfg)
		}
		if dbPending, err := svc1.DB().GetFaviconClearPending(context.Background()); err != nil || dbPending {
			svc1.Stop()
			t.Fatalf("failed save leaked uncommitted favicon_clear_pending=true into traffic_meta: %v err=%v", dbPending, err)
		}
		svc1.Stop()

		// 重启实例 2：正式设置仍为 faviconim 且无未提交清理意图，应保持启用并直接命中既有磁盘缓存（hits 仍为 1）。
		svc2, mux2 := newSvc()
		defer svc2.Stop()
		if cfg := svc2.GetFaviconConfig(); !cfg.Enabled || cfg.Provider != FaviconProviderFaviconIM || cfg.CacheClearPending {
			t.Fatalf("restarted service unexpectedly degraded or cleared after failed save: %+v", cfg)
		}
		if rec := doJSON(mux2, tok, http.MethodGet, "/api/traffic/favicon?domain=keep-on-fail.example.com", ""); rec.Code != http.StatusOK {
			t.Fatalf("cached fetch after restart: %d %s", rec.Code, rec.Body.String())
		}
		if upstreamHits.Load() != 1 {
			t.Fatalf("restarted service wiped valid cache after failed disable save: hits=%d want=1", upstreamHits.Load())
		}
	})

	t.Run("startup_marker_io_error_reports_pending_and_recovers_without_wiping_clean_cache", func(t *testing.T) {
		t.Parallel()
		var upstreamHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(testValidPNG)
		}))
		defer srv.Close()

		rootDir := t.TempDir()
		cacheDir := filepath.Join(rootDir, "favicons")
		dbPath := filepath.Join(rootDir, "traffic.db")
		app, tok := newPBAppAndAdmin(t, filepath.Join(rootDir, "pb_data"))
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})

		// 实例 1：正常启用并缓存文件，无 .clear-pending 标记。
		svc1, err := NewService(ServiceConfig{
			App:         app,
			DataRootDir: rootDir,
			DBPath:      dbPath,
			NetMgr:      netMgr,
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				CacheDir:      cacheDir,
				FaviconIMBase: srv.URL,
			},
		})
		if err != nil {
			t.Fatalf("NewService 1: %v", err)
		}
		mux1 := buildMux(t, app, svc1)
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("enable: %d %s", rec.Code, rec.Body.String())
		}
		if rec := doJSON(mux1, tok, http.MethodGet, "/api/traffic/favicon?domain=marker-clean.example.com", ""); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("fetch: %d %s", rec.Code, rec.Body.String())
		}
		svc1.Stop()

		// 实例 2：启动时核验 .clear-pending 遇到瞬时 EIO：必须禁用并诚实报告 pending=true，不得谎报清空完成，也不得伪造 traffic_meta 清理意图。
		var markerIOFault atomic.Bool
		markerIOFault.Store(true)
		svc2, err := NewService(ServiceConfig{
			App:         app,
			DataRootDir: rootDir,
			DBPath:      dbPath,
			NetMgr:      netMgr,
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				CacheDir:       cacheDir,
				FaviconIMBase:  srv.URL,
				clearRetryBase: 10 * time.Millisecond,
				clearRetryMax:  30 * time.Millisecond,
				readFileFn: func(path string) ([]byte, error) {
					if markerIOFault.Load() && strings.HasSuffix(path, faviconClearMarkerName) {
						return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EIO}
					}
					return os.ReadFile(path)
				},
			},
		})
		if err != nil {
			t.Fatalf("NewService 2: %v", err)
		}
		defer svc2.Stop()
		mux2 := buildMux(t, app, svc2)

		if cfg := svc2.GetFaviconConfig(); cfg.Enabled || cfg.Provider != FaviconProviderOff || !cfg.CacheClearPending {
			t.Fatalf("expected off + cache_clear_pending=true on startup marker EIO, got %+v", cfg)
		}
		if st := svc2.GetSettings(); st.FaviconProvider != FaviconProviderFaviconIM || !st.FaviconCacheClearPending {
			t.Fatalf("expected committed settings provider=faviconim + favicon_cache_clear_pending=true during startup marker EIO, got %+v", st)
		}
		if dbPending, err := svc2.DB().GetFaviconClearPending(context.Background()); err != nil || dbPending {
			t.Fatalf("marker inspection EIO must not fabricate committed traffic_meta clear intent: %v err=%v", dbPending, err)
		}
		if rec := doJSON(mux2, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 while marker remains unverified, got %d %s", rec.Code, rec.Body.String())
		}

		// 解除 EIO（无 .clear-pending 存在，且管理员不手工写设置）：后台恢复核验通过后应自动恢复原已授权的 faviconim，
		// 绝不得停留在 enabled=false, provider=off, cache_clear_pending=false 却仍留存合法 .bin 缓存的矛盾状态。
		markerIOFault.Store(false)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			cfg := svc2.GetFaviconConfig()
			if cfg.Enabled && cfg.Provider == FaviconProviderFaviconIM && !cfg.CacheClearPending {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if cfg := svc2.GetFaviconConfig(); !cfg.Enabled || cfg.Provider != FaviconProviderFaviconIM || cfg.CacheClearPending {
			t.Fatalf("expected automatic restoration to enabled faviconim after clean marker EIO recovery without manual settings write, got %+v", cfg)
		}
		if st := svc2.GetSettings(); st.FaviconProvider != FaviconProviderFaviconIM || st.FaviconCacheClearPending {
			t.Fatalf("expected settings faviconim + pending=false after recovery, got %+v", st)
		}
		if rec := doJSON(mux2, tok, http.MethodGet, "/api/traffic/favicon?domain=marker-clean.example.com", ""); rec.Code != http.StatusOK {
			t.Fatalf("fetch cached domain after automatic marker verification recovery: %d %s", rec.Code, rec.Body.String())
		}
		if upstreamHits.Load() != 1 {
			t.Fatalf("clean cache should remain intact when no .clear-pending existed: hits=%d want=1", upstreamHits.Load())
		}
	})

	t.Run("startup_marker_io_error_with_existing_marker_physically_clears_upon_recovery", func(t *testing.T) {
		t.Parallel()
		var upstreamHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(testValidPNG)
		}))
		defer srv.Close()

		rootDir := t.TempDir()
		cacheDir := filepath.Join(rootDir, "favicons")
		dbPath := filepath.Join(rootDir, "traffic.db")
		app, tok := newPBAppAndAdmin(t, filepath.Join(rootDir, "pb_data"))
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})

		svc1, err := NewService(ServiceConfig{
			App:         app,
			DataRootDir: rootDir,
			DBPath:      dbPath,
			NetMgr:      netMgr,
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				CacheDir:      cacheDir,
				FaviconIMBase: srv.URL,
			},
		})
		if err != nil {
			t.Fatalf("NewService 1: %v", err)
		}
		mux1 := buildMux(t, app, svc1)
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("enable: %d %s", rec.Code, rec.Body.String())
		}
		if rec := doJSON(mux1, tok, http.MethodGet, "/api/traffic/favicon?domain=marker-stale.example.com", ""); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("fetch: %d %s", rec.Code, rec.Body.String())
		}
		svc1.Stop()

		// 磁盘上实际存在遗留 .clear-pending 标记，但启动核验时遭遇瞬时 EIO。
		if err := os.WriteFile(filepath.Join(cacheDir, faviconClearMarkerName), []byte("pending\n"), 0o600); err != nil {
			t.Fatalf("seed .clear-pending: %v", err)
		}
		var markerIOFault atomic.Bool
		markerIOFault.Store(true)
		svc2, err := NewService(ServiceConfig{
			App:         app,
			DataRootDir: rootDir,
			DBPath:      dbPath,
			NetMgr:      netMgr,
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				CacheDir:       cacheDir,
				FaviconIMBase:  srv.URL,
				clearRetryBase: 10 * time.Millisecond,
				clearRetryMax:  30 * time.Millisecond,
				readFileFn: func(path string) ([]byte, error) {
					if markerIOFault.Load() && strings.HasSuffix(path, faviconClearMarkerName) {
						return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EIO}
					}
					return os.ReadFile(path)
				},
			},
		})
		if err != nil {
			t.Fatalf("NewService 2: %v", err)
		}
		defer svc2.Stop()

		if !svc2.favicon.ClearPending() {
			t.Fatal("expected ClearPending()==true while marker EIO active")
		}

		// 解除 EIO 后，后台恢复发现 .clear-pending 后必须物理清空目录、确认持久标记并按原已提交设置自动恢复 faviconim。
		markerIOFault.Store(false)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			cfg := svc2.GetFaviconConfig()
			if cfg.Enabled && cfg.Provider == FaviconProviderFaviconIM && !cfg.CacheClearPending {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if cfg := svc2.GetFaviconConfig(); !cfg.Enabled || cfg.Provider != FaviconProviderFaviconIM || cfg.CacheClearPending {
			t.Fatalf("expected physical clear followed by automatic restoration of faviconim, got %+v", cfg)
		}
		ents, err := os.ReadDir(cacheDir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ReadDir: %v", err)
		}
		if len(ents) != 0 {
			t.Fatalf("expected stale cache and marker physically removed, got %d entries", len(ents))
		}
		// 再次请求必须重新抓取上游（hits=2），绝不命中已被清除的旧缓存。
		mux2 := buildMux(t, app, svc2)
		if rec := doJSON(mux2, tok, http.MethodGet, "/api/traffic/favicon?domain=marker-stale.example.com", ""); rec.Code != http.StatusOK {
			t.Fatalf("refetch after marker-triggered clear: %d %s", rec.Code, rec.Body.String())
		}
		if upstreamHits.Load() != 2 {
			t.Fatalf("expected fresh upstream fetch after marker-triggered clear, got hits=%d want=2", upstreamHits.Load())
		}
	})

	t.Run("stop_cancels_active_clear_recovery_worker_promptly", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "favicons")
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})
		p := newFaviconProxy(FaviconProxyOptions{
			CacheDir:       cacheDir,
			NetMgr:         netMgr,
			clearRetryBase: 30 * time.Second,
			clearRetryMax:  60 * time.Second,
			atomicWriteFn:  func(string, []byte) error { return syscall.EROFS },
			readDirFn:      func(string) ([]os.DirEntry, error) { return nil, syscall.EROFS },
			removeFileFn:   func(string) error { return syscall.EROFS },
		})

		if err := p.ClearCache(); err == nil {
			p.Stop()
			t.Fatal("expected ClearCache error on EROFS")
		}
		p.diskMu.RLock()
		running := p.clearWorkerRunning
		p.diskMu.RUnlock()
		if !running {
			p.Stop()
			t.Fatal("expected background recovery worker running after failed ClearCache")
		}

		start := time.Now()
		p.Stop()
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("Stop() blocked waiting for recovery backoff instead of canceling promptly: %v", elapsed)
		}
	})

	t.Run("startup_marker_io_error_concurrent_explicit_disable_supersedes_auto_resume", func(t *testing.T) {
		t.Parallel()
		var upstreamHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(testValidPNG)
		}))
		defer srv.Close()

		rootDir := t.TempDir()
		cacheDir := filepath.Join(rootDir, "favicons")
		dbPath := filepath.Join(rootDir, "traffic.db")
		app, tok := newPBAppAndAdmin(t, filepath.Join(rootDir, "pb_data"))
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})

		svc1, err := NewService(ServiceConfig{
			App:         app,
			DataRootDir: rootDir,
			DBPath:      dbPath,
			NetMgr:      netMgr,
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				CacheDir:      cacheDir,
				FaviconIMBase: srv.URL,
			},
		})
		if err != nil {
			t.Fatalf("NewService 1: %v", err)
		}
		mux1 := buildMux(t, app, svc1)
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("enable: %d %s", rec.Code, rec.Body.String())
		}
		if rec := doJSON(mux1, tok, http.MethodGet, "/api/traffic/favicon?domain=concurrent-off.example.com", ""); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("fetch: %d %s", rec.Code, rec.Body.String())
		}
		svc1.Stop()

		var markerIOFault atomic.Bool
		markerIOFault.Store(true)
		var removeFault atomic.Bool
		removeFault.Store(true)
		svc2, err := NewService(ServiceConfig{
			App:         app,
			DataRootDir: rootDir,
			DBPath:      dbPath,
			NetMgr:      netMgr,
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				CacheDir:       cacheDir,
				FaviconIMBase:  srv.URL,
				clearRetryBase: 10 * time.Millisecond,
				clearRetryMax:  30 * time.Millisecond,
				readFileFn: func(path string) ([]byte, error) {
					if markerIOFault.Load() && strings.HasSuffix(path, faviconClearMarkerName) {
						return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EIO}
					}
					return os.ReadFile(path)
				},
				removeFileFn: func(path string) error {
					if removeFault.Load() {
						return &os.PathError{Op: "remove", Path: path, Err: syscall.EROFS}
					}
					return os.Remove(path)
				},
			},
		})
		if err != nil {
			t.Fatalf("NewService 2: %v", err)
		}
		defer svc2.Stop()
		mux2 := buildMux(t, app, svc2)

		// 启动处于临时暂停期间，管理员显式提交关闭决策（off）：后续故障恢复必须尊重新的 off 决策并物理清空，绝不恢复旧的 faviconim。
		if rec := doJSON(mux2, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"off"}`); rec.Code != http.StatusOK {
			t.Fatalf("explicit off during startup pause: %d %s", rec.Code, rec.Body.String())
		}
		markerIOFault.Store(false)
		removeFault.Store(false)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && svc2.favicon.ClearPending() {
			time.Sleep(10 * time.Millisecond)
		}
		if svc2.favicon.ClearPending() {
			t.Fatal("explicit off failed to converge to physically cleared after faults resolved")
		}
		if cfg := svc2.GetFaviconConfig(); cfg.Enabled || cfg.Provider != FaviconProviderOff || cfg.CacheClearPending {
			t.Fatalf("explicit off decision was overwritten by startup auto-resume: %+v", cfg)
		}
		if st := svc2.GetSettings(); st.FaviconProvider != FaviconProviderOff || st.FaviconCacheClearPending {
			t.Fatalf("expected persisted settings to stay off + pending=false, got %+v", st)
		}
		ents, err := os.ReadDir(cacheDir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ReadDir: %v", err)
		}
		if len(ents) != 0 {
			t.Fatalf("expected cache dir physically empty after explicit off recovery, got %d files", len(ents))
		}
	})

	t.Run("physical_clear_succeeded_but_meta_confirm_failed_retries_confirm_without_rescan_and_gates_reenable", func(t *testing.T) {
		t.Parallel()
		var upstreamHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(testValidPNG)
		}))
		defer srv.Close()

		rootDir := t.TempDir()
		cacheDir := filepath.Join(rootDir, "favicons")
		dbPath := filepath.Join(rootDir, "traffic.db")
		app, tok := newPBAppAndAdmin(t, filepath.Join(rootDir, "pb_data"))
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})

		var dirFaulted atomic.Bool
		var readDirCalls atomic.Int32
		newSvc := func() (*Service, http.Handler) {
			svc, err := NewService(ServiceConfig{
				App:         app,
				DataRootDir: rootDir,
				DBPath:      dbPath,
				NetMgr:      netMgr,
				UserLookup:  func(string) (string, bool, error) { return "", true, nil },
				FaviconOptions: &FaviconProxyOptions{
					CacheDir:       cacheDir,
					FaviconIMBase:  srv.URL,
					clearRetryBase: 15 * time.Millisecond,
					clearRetryMax:  30 * time.Millisecond,
					readDirFn: func(dir string) ([]os.DirEntry, error) {
						readDirCalls.Add(1)
						return os.ReadDir(dir)
					},
					atomicWriteFn: func(path string, data []byte) error {
						if dirFaulted.Load() {
							return &os.PathError{Op: "open", Path: path, Err: syscall.EROFS}
						}
						return atomicWriteFile(path, data)
					},
					removeFileFn: func(path string) error {
						if dirFaulted.Load() {
							return &os.PathError{Op: "remove", Path: path, Err: syscall.EROFS}
						}
						return os.Remove(path)
					},
				},
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			return svc, buildMux(t, app, svc)
		}

		svc1, mux1 := newSvc()
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("enable: %d %s", rec.Code, rec.Body.String())
		}
		if rec := doJSON(mux1, tok, http.MethodGet, "/api/traffic/favicon?domain=confirm-gate.example.com", ""); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("warm fetch: %d %s", rec.Code, rec.Body.String())
		}

		// 1. 缓存目录只读下关闭 -> traffic_meta 写入 favicon_clear_pending='1'。
		dirFaulted.Store(true)
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"off"}`); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("disable on EROFS: %d %s", rec.Code, rec.Body.String())
		}

		// 2. 在真实 traffic.db 上暂时阻断清除 favicon_clear_pending 的 DELETE，再恢复缓存目录：
		//    物理删除应当成功，但确认写失败 -> 必须保持 ClearPending()==true 且 503 拒绝重新启用（且不得重扫目录）。
		if err := svc1.DB().WithWriteTx(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`CREATE TRIGGER test_block_favicon_meta_clear BEFORE DELETE ON traffic_meta WHEN OLD.key = 'favicon_clear_pending' BEGIN SELECT RAISE(ABORT, 'simulated meta confirm failure'); END;`)
			return err
		}); err != nil {
			svc1.Stop()
			t.Fatalf("install meta delete trigger: %v", err)
		}

		dirFaulted.Store(false)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if !svc1.favicon.ClearIntentPending() {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if svc1.favicon.ClearIntentPending() {
			svc1.Stop()
			t.Fatal("expected physical clear intent to complete once directory recovered")
		}
		if ents, err := os.ReadDir(cacheDir); err == nil && len(ents) != 0 {
			svc1.Stop()
			t.Fatalf("expected physical cache files removed once dir recovered, still have %d entries", len(ents))
		}
		// 物理删除已完成，但持久确认仍未完成：不得允许重新启用（必须返回 503），且重试确认不得再次扫描目录。
		scansAfterPhysicalClear := readDirCalls.Load()
		if !svc1.favicon.ClearPending() {
			svc1.Stop()
			t.Fatal("expected ClearPending()==true while traffic_meta confirmation write is failing")
		}
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusServiceUnavailable {
			svc1.Stop()
			t.Fatalf("expected 503 while stale traffic_meta clear intent remains unconfirmed, got %d %s", rec.Code, rec.Body.String())
		}
		if gotScans := readDirCalls.Load(); gotScans != scansAfterPhysicalClear {
			svc1.Stop()
			t.Fatalf("confirm retry unexpectedly re-scanned cache dir: before=%d after=%d", scansAfterPhysicalClear, gotScans)
		}

		// 3. 恢复 SQLite 确认写（保持 off，零额外设置写）：后台退避协程仅重试确认写（零目录扫描）并收敛。
		if err := svc1.DB().WithWriteTx(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`DROP TRIGGER test_block_favicon_meta_clear`)
			return err
		}); err != nil {
			svc1.Stop()
			t.Fatalf("drop meta delete trigger: %v", err)
		}

		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if !svc1.favicon.ClearPending() {
				if dbPending, err := svc1.DB().GetFaviconClearPending(context.Background()); err == nil && !dbPending {
					break
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		if svc1.favicon.ClearPending() {
			svc1.Stop()
			t.Fatal("background confirm retry failed to clear ClearPending after SQLite recovered")
		}
		if dbPending, err := svc1.DB().GetFaviconClearPending(context.Background()); err != nil || dbPending {
			svc1.Stop()
			t.Fatalf("expected traffic_meta confirmed false after recovery, got %v err=%v", dbPending, err)
		}
		if gotScans := readDirCalls.Load(); gotScans != scansAfterPhysicalClear {
			svc1.Stop()
			t.Fatalf("background confirm recovery re-scanned cache dir: before=%d after=%d", scansAfterPhysicalClear, gotScans)
		}

		// 4. 确认完成后重新启用并写入新缓存，随后重启验证不会被残留旧意图误清。
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("re-enable after confirm succeeded: %d %s", rec.Code, rec.Body.String())
		}
		if rec := doJSON(mux1, tok, http.MethodGet, "/api/traffic/favicon?domain=after-confirm.example.com", ""); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("fetch after confirm: %d %s", rec.Code, rec.Body.String())
		}
		if upstreamHits.Load() != 2 {
			svc1.Stop()
			t.Fatalf("expected 2 upstream hits before restart, got %d", upstreamHits.Load())
		}
		svc1.Stop()

		svc2, mux2 := newSvc()
		defer svc2.Stop()
		if cfg := svc2.GetFaviconConfig(); !cfg.Enabled || cfg.Provider != FaviconProviderFaviconIM || cfg.CacheClearPending {
			t.Fatalf("restarted service unexpectedly degraded after confirmed clear: %+v", cfg)
		}
		if rec := doJSON(mux2, tok, http.MethodGet, "/api/traffic/favicon?domain=after-confirm.example.com", ""); rec.Code != http.StatusOK {
			t.Fatalf("fetch cached domain after restart: %d %s", rec.Code, rec.Body.String())
		}
		if upstreamHits.Load() != 2 {
			t.Fatalf("restarted service wiped newly cached favicon due to unconfirmed stale intent: hits=%d want=2", upstreamHits.Load())
		}
	})

	t.Run("stale_generation_queued_result_not_delivered_to_leader_or_follower", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []string{"clear_cache", "provider_switch_A_to_B"} {
			t.Run(mode, func(t *testing.T) {
				t.Parallel()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "image/png")
					_, _ = w.Write(testValidPNG)
				}))
				defer srv.Close()

				netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})
				p := newFaviconProxy(FaviconProxyOptions{
					CacheDir:        filepath.Join(t.TempDir(), "favicons"),
					NetMgr:          netMgr,
					FaviconIMBase:   srv.URL,
					GoogleBase:      srv.URL,
					MaxReqPerMinute: 100,
				})
				defer p.Stop()
				if err := p.SetProvider(FaviconProviderFaviconIM); err != nil {
					t.Fatalf("SetProvider A: %v", err)
				}

				finishEntered := make(chan struct{})
				releaseFinish := make(chan struct{})
				var releaseFinishOnce sync.Once
				unlockFinish := func() { releaseFinishOnce.Do(func() { close(releaseFinish) }) }
				defer unlockFinish()

				var finishOnce sync.Once
				p.beforeFinishHook = func() {
					finishOnce.Do(func() { close(finishEntered) })
					<-releaseFinish
				}

				// 先等上游取回结果并停在 beforeFinishHook（此时 call 仍在 inflight 已摘除前？不，此时已在 close(call.done) 之前）。
				// 为确保 follower 也加入同一 singleflight，使用 beforeUpstreamStartHook 协调 follower 先登记再继续至 beforeFinishHook。
				upstreamReady := make(chan struct{})
				releaseUpstream := make(chan struct{})
				var releaseUpstreamOnce sync.Once
				unlockUpstream := func() { releaseUpstreamOnce.Do(func() { close(releaseUpstream) }) }
				defer unlockUpstream()
				var upstreamOnce sync.Once
				p.beforeUpstreamStartHook = func() {
					upstreamOnce.Do(func() { close(upstreamReady) })
					<-releaseUpstream
				}
				followerJoined := make(chan struct{})
				var joinOnce sync.Once
				p.onInflightJoinHook = func() {
					joinOnce.Do(func() { close(followerJoined) })
				}

				type outcome struct {
					res *FaviconResult
					err error
				}
				leaderCh := make(chan outcome, 1)
				followerCh := make(chan outcome, 1)

				go func() {
					res, err := p.Fetch(context.Background(), "", "queued-delivery.example.com")
					leaderCh <- outcome{res: res, err: err}
				}()
				select {
				case <-upstreamReady:
				case <-time.After(2 * time.Second):
					t.Fatal("leader did not reach beforeUpstreamStartHook")
				}

				go func() {
					res, err := p.Fetch(context.Background(), "", "queued-delivery.example.com")
					followerCh <- outcome{res: res, err: err}
				}()
				select {
				case <-followerJoined:
				case <-time.After(2 * time.Second):
					t.Fatal("follower did not join singleflight")
				}

				// 放行上游抓取，让结果已取回并停在 close(call.done) 前的固定屏障。
				unlockUpstream()
				select {
				case <-finishEntered:
				case <-time.After(2 * time.Second):
					t.Fatal("fetch goroutine did not reach beforeFinishHook")
				}

				// 在结果交付前执行 ClearCache 或切换至 provider B，使旧代次失效。
				if mode == "clear_cache" {
					if err := p.ClearCache(); err != nil {
						t.Fatalf("ClearCache: %v", err)
					}
				} else {
					if err := p.SetProvider(FaviconProviderGoogle); err != nil {
						t.Fatalf("SetProvider B: %v", err)
					}
				}

				// 放行屏障，验证主请求与单飞等待者两条交付路径均绝不返回旧代成功结果。
				unlockFinish()
				leaderOut := <-leaderCh
				followerOut := <-followerCh
				if !errors.Is(leaderOut.err, ErrFaviconDisabled) || leaderOut.res != nil {
					t.Fatalf("%s: leader delivered stale-generation result after invalidation: res=%+v err=%v", mode, leaderOut.res, leaderOut.err)
				}
				if !errors.Is(followerOut.err, ErrFaviconDisabled) || followerOut.res != nil {
					t.Fatalf("%s: singleflight follower delivered stale-generation result after invalidation: res=%+v err=%v", mode, followerOut.res, followerOut.err)
				}
			})
		}
	})

	t.Run("startup_marker_eio_recovers_before_constructor_returns", func(t *testing.T) {
		t.Parallel()
		var upstreamHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(testValidPNG)
		}))
		defer srv.Close()

		rootDir := t.TempDir()
		cacheDir := filepath.Join(rootDir, "favicons")
		dbPath := filepath.Join(rootDir, "traffic.db")
		app, tok := newPBAppAndAdmin(t, filepath.Join(rootDir, "pb_data"))
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})

		svc1, err := NewService(ServiceConfig{
			App:         app,
			DataRootDir: rootDir,
			DBPath:      dbPath,
			NetMgr:      netMgr,
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				CacheDir:      cacheDir,
				FaviconIMBase: srv.URL,
			},
		})
		if err != nil {
			t.Fatalf("NewService 1: %v", err)
		}
		mux1 := buildMux(t, app, svc1)
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("enable: %d %s", rec.Code, rec.Body.String())
		}
		if rec := doJSON(mux1, tok, http.MethodGet, "/api/traffic/favicon?domain=fast-recover.example.com", ""); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("warm cache: %d %s", rec.Code, rec.Body.String())
		}
		if upstreamHits.Load() != 1 {
			svc1.Stop()
			t.Fatalf("expected 1 upstream hit, got %d", upstreamHits.Load())
		}
		svc1.Stop()

		// 仅首次标记核验返回 EIO，随后立即恢复；在构造打印启动暂挂告警时等待后台恢复回调真正执行完毕（事件屏障，零固定延时），
		// 确定性复现「后台恢复回调早于构造返回完成」时序，验证零竞态且不丢失恢复通知。
		var markerCalls atomic.Int32
		settledDoneCh := make(chan struct{})
		var settledOnce sync.Once
		logger := slog.New(&testBlockingLogHandler{
			onWarn: func(msg string) {
				if strings.Contains(msg, "temporarily paused at startup") {
					select {
					case <-settledDoneCh:
					case <-time.After(2 * time.Second):
					}
				}
			},
		})

		svc2, err := NewService(ServiceConfig{
			App:         app,
			DataRootDir: rootDir,
			DBPath:      dbPath,
			NetMgr:      netMgr,
			Logger:      logger,
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				CacheDir:       cacheDir,
				FaviconIMBase:  srv.URL,
				clearRetryBase: time.Millisecond,
				clearRetryMax:  5 * time.Millisecond,
				afterRecoverySettledHook: func() {
					settledOnce.Do(func() { close(settledDoneCh) })
				},
				readFileFn: func(path string) ([]byte, error) {
					if strings.HasSuffix(path, faviconClearMarkerName) {
						if markerCalls.Add(1) == 1 {
							return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EIO}
						}
						return os.ReadFile(path)
					}
					return os.ReadFile(path)
				},
			},
		})
		if err != nil {
			t.Fatalf("NewService 2: %v", err)
		}
		defer svc2.Stop()
		mux2 := buildMux(t, app, svc2)

		select {
		case <-settledDoneCh:
		default:
			t.Fatal("background recovery settled callback did not finish before constructor returned")
		}
		if cfg := svc2.GetFaviconConfig(); !cfg.Enabled || cfg.Provider != FaviconProviderFaviconIM || cfg.CacheClearPending {
			t.Fatalf("fast startup recovery before constructor returned lost resume notification: %+v", cfg)
		}
		if st := svc2.GetSettings(); st.FaviconProvider != FaviconProviderFaviconIM || st.FaviconCacheClearPending {
			t.Fatalf("expected settings enabled + pending=false after fast recovery, got %+v", st)
		}
		// 有效磁盘缓存必须完好复用（零额外上游请求）。
		if rec := doJSON(mux2, tok, http.MethodGet, "/api/traffic/favicon?domain=fast-recover.example.com", ""); rec.Code != http.StatusOK {
			t.Fatalf("fetch cached favicon after fast recovery: %d %s", rec.Code, rec.Body.String())
		}
		if upstreamHits.Load() != 1 {
			t.Fatalf("expected cached favicon reused without upstream refetch, hits=%d want=1", upstreamHits.Load())
		}
	})

	t.Run("sync_ensure_clear_succeeds_but_settings_save_fails_restores_committed_provider", func(t *testing.T) {
		t.Parallel()
		var upstreamHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(testValidPNG)
		}))
		defer srv.Close()

		rootDir := t.TempDir()
		cacheDir := filepath.Join(rootDir, "favicons")
		dbPath := filepath.Join(rootDir, "traffic.db")
		app, tok := newPBAppAndAdmin(t, filepath.Join(rootDir, "pb_data"))
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})

		svc1, err := NewService(ServiceConfig{
			App:         app,
			DataRootDir: rootDir,
			DBPath:      dbPath,
			NetMgr:      netMgr,
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				CacheDir:      cacheDir,
				FaviconIMBase: srv.URL,
			},
		})
		if err != nil {
			t.Fatalf("NewService 1: %v", err)
		}
		mux1 := buildMux(t, app, svc1)
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("enable: %d %s", rec.Code, rec.Body.String())
		}
		if rec := doJSON(mux1, tok, http.MethodGet, "/api/traffic/favicon?domain=sync-fail.example.com", ""); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("warm cache: %d %s", rec.Code, rec.Body.String())
		}
		svc1.Stop()

		// 启动遇标记 EIO 进入临时暂挂，设长退避保证由同步 UpdateSettings 消耗最后一个 pending。
		var markerIOFault atomic.Bool
		markerIOFault.Store(true)
		svc2, err := NewService(ServiceConfig{
			App:         app,
			DataRootDir: rootDir,
			DBPath:      dbPath,
			NetMgr:      netMgr,
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				CacheDir:       cacheDir,
				FaviconIMBase:  srv.URL,
				GoogleBase:     srv.URL,
				clearRetryBase: 10 * time.Second,
				clearRetryMax:  30 * time.Second,
				readFileFn: func(path string) ([]byte, error) {
					if markerIOFault.Load() && strings.HasSuffix(path, faviconClearMarkerName) {
						return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EIO}
					}
					return os.ReadFile(path)
				},
			},
		})
		if err != nil {
			t.Fatalf("NewService 2: %v", err)
		}
		defer svc2.Stop()
		mux2 := buildMux(t, app, svc2)

		if cfg := svc2.GetFaviconConfig(); cfg.Enabled || cfg.Provider != FaviconProviderOff || !cfg.CacheClearPending {
			t.Fatalf("expected paused startup state with pending=true, got %+v", cfg)
		}

		// 目录核验恢复，但紧接着设置持久化失败：同步 EnsureClearCompleted 消耗 pending 后仍必须自动恢复旧已授权的 faviconim。
		markerIOFault.Store(false)
		svc2.saveSettingsFn = func(Settings) error {
			return errors.New("simulated pocketbase save error")
		}
		recFail := doJSON(mux2, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"google"}`)
		if recFail.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 on simulated settings save failure, got %d %s", recFail.Code, recFail.Body.String())
		}
		if cfg := svc2.GetFaviconConfig(); !cfg.Enabled || cfg.Provider != FaviconProviderFaviconIM || cfg.CacheClearPending {
			t.Fatalf("sync EnsureClearCompleted + failed settings save left favicon stuck disabled: %+v", cfg)
		}
		if st := svc2.GetSettings(); st.FaviconProvider != FaviconProviderFaviconIM || st.FaviconCacheClearPending {
			t.Fatalf("expected settings to keep committed faviconim + pending=false, got %+v", st)
		}
		if rec := doJSON(mux2, tok, http.MethodGet, "/api/traffic/favicon?domain=sync-fail.example.com", ""); rec.Code != http.StatusOK {
			t.Fatalf("fetch cached favicon after failed update: %d %s", rec.Code, rec.Body.String())
		}
		if upstreamHits.Load() != 1 {
			t.Fatalf("expected existing favicon cache intact, hits=%d want=1", upstreamHits.Load())
		}
	})

	t.Run("startup_recovery_observation_window_never_reports_disabled_clean", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(testValidPNG)
		}))
		defer srv.Close()

		rootDir := t.TempDir()
		cacheDir := filepath.Join(rootDir, "favicons")
		dbPath := filepath.Join(rootDir, "traffic.db")
		app, tok := newPBAppAndAdmin(t, filepath.Join(rootDir, "pb_data"))
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})

		svc1, err := NewService(ServiceConfig{
			App:         app,
			DataRootDir: rootDir,
			DBPath:      dbPath,
			NetMgr:      netMgr,
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				CacheDir:      cacheDir,
				FaviconIMBase: srv.URL,
			},
		})
		if err != nil {
			t.Fatalf("NewService 1: %v", err)
		}
		mux1 := buildMux(t, app, svc1)
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("enable: %d %s", rec.Code, rec.Body.String())
		}
		svc1.Stop()

		var markerIOFault atomic.Bool
		markerIOFault.Store(true)
		svc2, err := NewService(ServiceConfig{
			App:         app,
			DataRootDir: rootDir,
			DBPath:      dbPath,
			NetMgr:      netMgr,
			UserLookup:  func(string) (string, bool, error) { return "", true, nil },
			FaviconOptions: &FaviconProxyOptions{
				CacheDir:       cacheDir,
				FaviconIMBase:  srv.URL,
				clearRetryBase: 5 * time.Millisecond,
				clearRetryMax:  15 * time.Millisecond,
				readFileFn: func(path string) ([]byte, error) {
					if markerIOFault.Load() && strings.HasSuffix(path, faviconClearMarkerName) {
						return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EIO}
					}
					return os.ReadFile(path)
				},
			},
		})
		if err != nil {
			t.Fatalf("NewService 2: %v", err)
		}
		defer svc2.Stop()
		mux2 := buildMux(t, app, svc2)

		// 冻结在「底层 favicon.ClearPending() 已翻为 false、但 resumeStartupFaviconLocked 尚未获取 settingsWriteMu 发布有效 provider」的精确窗口内：
		// 对外只读配置与设置视图仍必须报告 pending=true，绝不可提前出现 {Enabled:false, Provider:off, CacheClearPending:false}。
		svc2.settingsWriteMu.Lock()
		markerIOFault.Store(false)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && svc2.favicon.ClearPending() {
			time.Sleep(5 * time.Millisecond)
		}
		if svc2.favicon.ClearPending() {
			svc2.settingsWriteMu.Unlock()
			t.Fatal("underlying favicon.ClearPending did not clear after marker EIO resolved")
		}

		midCfg := svc2.GetFaviconConfig()
		midSettings := svc2.GetSettings()
		recMid := doJSON(mux2, tok, http.MethodGet, "/api/traffic/favicon/config", "")
		var httpMid FaviconConfigView
		if err := json.Unmarshal(recMid.Body.Bytes(), &httpMid); err != nil {
			svc2.settingsWriteMu.Unlock()
			t.Fatalf("decode mid config: %v", err)
		}

		// 在释放 settingsWriteMu 的同时并发高频轮询，确保整个跃迁过程无任何一帧出现关闭且无待处理的假状态。
		stopPoll := make(chan struct{})
		var badObserved atomic.Bool
		var pollWG sync.WaitGroup
		pollWG.Add(1)
		go func() {
			defer pollWG.Done()
			for {
				select {
				case <-stopPoll:
					return
				default:
					c := svc2.GetFaviconConfig()
					if !c.Enabled && c.Provider == FaviconProviderOff && !c.CacheClearPending {
						badObserved.Store(true)
					}
				}
			}
		}()

		svc2.settingsWriteMu.Unlock()

		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if cfg := svc2.GetFaviconConfig(); cfg.Enabled && cfg.Provider == FaviconProviderFaviconIM && !cfg.CacheClearPending {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		close(stopPoll)
		pollWG.Wait()

		if !midCfg.CacheClearPending || !httpMid.CacheClearPending || !midSettings.FaviconCacheClearPending {
			t.Fatalf("observation window prematurely cleared pending before effective provider resumed: cfg=%+v http=%+v settingsPending=%v",
				midCfg, httpMid, midSettings.FaviconCacheClearPending)
		}
		if badObserved.Load() {
			t.Fatal("concurrent reader observed transient {Enabled:false, Provider:off, CacheClearPending:false} during startup recovery")
		}
		if finalCfg := svc2.GetFaviconConfig(); !finalCfg.Enabled || finalCfg.Provider != FaviconProviderFaviconIM || finalCfg.CacheClearPending {
			t.Fatalf("expected final resumed state, got %+v", finalCfg)
		}
	})

	t.Run("empty_cachedir_confirm_failure_retries_in_background_and_gates_reenable", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(testValidPNG)
		}))
		defer srv.Close()

		rootDir := t.TempDir()
		dbPath := filepath.Join(rootDir, "traffic.db")
		app, tok := newPBAppAndAdmin(t, filepath.Join(rootDir, "pb_data"))
		netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})

		// 仅传 DBPath、不提供 DataRootDir / CacheDir（cacheDir==""），验证确认专用后台退避重试同样生效。
		newNoDirSvc := func() (*Service, http.Handler) {
			svc, err := NewService(ServiceConfig{
				App:        app,
				DBPath:     dbPath,
				NetMgr:     netMgr,
				UserLookup: func(string) (string, bool, error) { return "", true, nil },
				FaviconOptions: &FaviconProxyOptions{
					FaviconIMBase:  srv.URL,
					clearRetryBase: 10 * time.Millisecond,
					clearRetryMax:  30 * time.Millisecond,
				},
			})
			if err != nil {
				t.Fatalf("NewService(no cacheDir): %v", err)
			}
			return svc, buildMux(t, app, svc)
		}

		svc1, mux1 := newNoDirSvc()
		if svc1.favicon.cacheDir != "" {
			svc1.Stop()
			t.Fatalf("expected empty cacheDir, got %q", svc1.favicon.cacheDir)
		}
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("enable faviconim: %d %s", rec.Code, rec.Body.String())
		}

		// 阻断 SQLite traffic_meta 删除以模拟无目录模式下的持久确认失败。
		if err := svc1.DB().WithWriteTx(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`CREATE TRIGGER test_block_empty_dir_meta_clear BEFORE DELETE ON traffic_meta WHEN OLD.key = 'favicon_clear_pending' BEGIN SELECT RAISE(ABORT, 'simulated empty-dir meta confirm failure'); END;`)
			return err
		}); err != nil {
			svc1.Stop()
			t.Fatalf("install trigger: %v", err)
		}

		recOff := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"off"}`)
		if recOff.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("disable off: %d %s", recOff.Code, recOff.Body.String())
		}
		if cfg := svc1.GetFaviconConfig(); cfg.Enabled || cfg.Provider != FaviconProviderOff || !cfg.CacheClearPending {
			svc1.Stop()
			t.Fatalf("expected pending=true while empty-dir confirmation is blocked, got %+v", cfg)
		}
		// 确认未完成期间必须阻断重新启用（503）。
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusServiceUnavailable {
			svc1.Stop()
			t.Fatalf("expected 503 while empty-dir meta confirm pending, got %d %s", rec.Code, rec.Body.String())
		}

		// 解除 SQLite 故障并保持 off（零额外写操作）：确认专用后台协程必须自动收敛。
		if err := svc1.DB().WithWriteTx(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`DROP TRIGGER test_block_empty_dir_meta_clear`)
			return err
		}); err != nil {
			svc1.Stop()
			t.Fatalf("drop trigger: %v", err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if !svc1.favicon.ClearPending() {
				if dbPending, err := svc1.DB().GetFaviconClearPending(context.Background()); err == nil && !dbPending {
					break
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		if svc1.favicon.ClearPending() {
			svc1.Stop()
			t.Fatal("empty cacheDir background confirm worker failed to converge after SQLite recovered")
		}
		if dbPending, err := svc1.DB().GetFaviconClearPending(context.Background()); err != nil || dbPending {
			svc1.Stop()
			t.Fatalf("expected traffic_meta false after empty-dir recovery, got %v err=%v", dbPending, err)
		}

		// 确认收敛后可重新启用；进一步模拟「无目录 + 已有待确认标志重启」也能自动收敛并恢复已授权 provider。
		if rec := doJSON(mux1, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
			svc1.Stop()
			t.Fatalf("re-enable after confirm: %d %s", rec.Code, rec.Body.String())
		}
		if err := svc1.DB().SetFaviconClearPending(context.Background(), true); err != nil {
			svc1.Stop()
			t.Fatalf("seed db clear pending: %v", err)
		}
		if err := svc1.DB().WithWriteTx(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`CREATE TRIGGER test_block_empty_dir_meta_clear BEFORE DELETE ON traffic_meta WHEN OLD.key = 'favicon_clear_pending' BEGIN SELECT RAISE(ABORT, 'simulated startup empty-dir confirm failure'); END;`)
			return err
		}); err != nil {
			svc1.Stop()
			t.Fatalf("re-install trigger: %v", err)
		}
		svc1.Stop()

		svc2, _ := newNoDirSvc()
		defer svc2.Stop()
		if cfg := svc2.GetFaviconConfig(); cfg.Enabled || cfg.Provider != FaviconProviderOff || !cfg.CacheClearPending {
			t.Fatalf("expected startup pause on empty-dir confirm failure, got %+v", cfg)
		}
		if err := svc2.DB().WithWriteTx(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`DROP TRIGGER test_block_empty_dir_meta_clear`)
			return err
		}); err != nil {
			t.Fatalf("drop startup trigger: %v", err)
		}
		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if cfg := svc2.GetFaviconConfig(); cfg.Enabled && cfg.Provider == FaviconProviderFaviconIM && !cfg.CacheClearPending {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if cfg := svc2.GetFaviconConfig(); !cfg.Enabled || cfg.Provider != FaviconProviderFaviconIM || cfg.CacheClearPending {
			t.Fatalf("empty-dir startup confirm recovery failed to restore authorized provider: %+v", cfg)
		}
	})

	t.Run("old_confirmation_cannot_clear_new_disable_intent", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []string{"new_disable_before_confirm_callback", "new_disable_during_confirm_callback"} {
			t.Run(mode, func(t *testing.T) {
				t.Parallel()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "image/png")
					_, _ = w.Write(testValidPNG)
				}))
				defer srv.Close()

				rootDir := t.TempDir()
				cacheDir := filepath.Join(rootDir, "favicons")
				dbPath := filepath.Join(rootDir, "traffic.db")
				app, tok := newPBAppAndAdmin(t, filepath.Join(rootDir, "pb_data"))
				netMgr := netx.NewManager(netx.Config{OverrideSourceV4: netip.MustParseAddr("192.0.2.10")})

				var readDirCalls atomic.Int32
				var barrierArmed atomic.Bool
				entered := make(chan struct{})
				exited := make(chan struct{})
				release := make(chan struct{})
				var releaseOnce sync.Once
				unlock := func() { releaseOnce.Do(func() { close(release) }) }
				var hookedOnce sync.Once
				var exitedOnce sync.Once
				var observedOutcome atomic.Int32

				// 在构造期、任何后台恢复协程启动之前安装确认屏障包装器，杜绝运行期并发改写函数字段；
				// 同时响应 ctx.Done() 并在 defer 中严格按 LIFO 顺序先解除屏障、再 Stop 服务，防止失败路径自死锁。
				svc, err := NewService(ServiceConfig{
					App:         app,
					DataRootDir: rootDir,
					DBPath:      dbPath,
					NetMgr:      netMgr,
					UserLookup:  func(string) (string, bool, error) { return "", true, nil },
					FaviconOptions: &FaviconProxyOptions{
						CacheDir:       cacheDir,
						FaviconIMBase:  srv.URL,
						clearRetryBase: 10 * time.Second,
						clearRetryMax:  30 * time.Second,
						readDirFn: func(name string) ([]os.DirEntry, error) {
							readDirCalls.Add(1)
							return os.ReadDir(name)
						},
						confirmClearWrap: func(orig func(context.Context, uint64) (clearConfirmOutcome, error)) func(context.Context, uint64) (clearConfirmOutcome, error) {
							return func(ctx context.Context, expectedEpoch uint64) (clearConfirmOutcome, error) {
								if !barrierArmed.Load() {
									return orig(ctx, expectedEpoch)
								}
								defer exitedOnce.Do(func() { close(exited) })
								if mode == "new_disable_before_confirm_callback" {
									hookedOnce.Do(func() { close(entered) })
									select {
									case <-release:
									case <-ctx.Done():
										return clearConfirmFailed, ctx.Err()
									}
									out, cErr := orig(ctx, expectedEpoch)
									observedOutcome.Store(int32(out))
									return out, cErr
								}
								out, cErr := orig(ctx, expectedEpoch)
								observedOutcome.Store(int32(out))
								hookedOnce.Do(func() { close(entered) })
								select {
								case <-release:
								case <-ctx.Done():
									return clearConfirmFailed, ctx.Err()
								}
								return out, cErr
							}
						},
					},
				})
				if err != nil {
					t.Fatalf("NewService: %v", err)
				}
				// 在单个有序 defer 中先释放屏障并有界等待并发确认协程退出，再 Stop 服务：
				// 既保证任意提前失败分支不会自死锁，也防止回调之外的异常回归把局部超时拖成整包超时。
				var confirmStarted atomic.Bool
				confirmExited := make(chan struct{})
				defer func() {
					barrierArmed.Store(false)
					unlock()
					exitedBeforeStop := !confirmStarted.Load()
					if !exitedBeforeStop {
						select {
						case <-confirmExited:
							exitedBeforeStop = true
						case <-time.After(2 * time.Second):
							t.Errorf("%s: cleanup timed out waiting for EnsureClearCompleted goroutine before Stop", mode)
						}
					}
					svc.Stop()
					if !exitedBeforeStop {
						select {
						case <-confirmExited:
						case <-time.After(2 * time.Second):
							t.Errorf("%s: EnsureClearCompleted goroutine remained blocked after Stop", mode)
						}
					}
				}()
				mux := buildMux(t, app, svc)

				if rec := doJSON(mux, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"faviconim"}`); rec.Code != http.StatusOK {
					t.Fatalf("enable: %d %s", rec.Code, rec.Body.String())
				}
				if rec := doJSON(mux, tok, http.MethodGet, "/api/traffic/favicon?domain=old-confirm.example.com", ""); rec.Code != http.StatusOK {
					t.Fatalf("warm cache: %d %s", rec.Code, rec.Body.String())
				}

				// 1. 阻断首次确认写，让上一轮物理清理完成并停留在 clearConfirmPending=true。
				if err := svc.DB().WithWriteTx(context.Background(), func(tx *sql.Tx) error {
					_, err := tx.Exec(`CREATE TRIGGER test_block_old_confirm_meta_clear BEFORE DELETE ON traffic_meta WHEN OLD.key = 'favicon_clear_pending' BEGIN SELECT RAISE(ABORT, 'simulated confirm block'); END;`)
					return err
				}); err != nil {
					t.Fatalf("install trigger: %v", err)
				}
				if rec := doJSON(mux, tok, http.MethodPut, "/api/traffic/settings", `{"favicon_provider":"off"}`); rec.Code != http.StatusOK {
					t.Fatalf("first disable off: %d %s", rec.Code, rec.Body.String())
				}
				if !svc.favicon.ClearPending() || svc.favicon.ClearIntentPending() {
					t.Fatalf("expected physical clear done + confirm pending: clearPending=%v intent=%v",
						svc.favicon.ClearPending(), svc.favicon.ClearIntentPending())
				}
				if err := svc.DB().WithWriteTx(context.Background(), func(tx *sql.Tx) error {
					_, err := tx.Exec(`DROP TRIGGER test_block_old_confirm_meta_clear`)
					return err
				}); err != nil {
					t.Fatalf("drop trigger: %v", err)
				}

				// 2. 开启预先安装的确认屏障（零函数字段改写），验证旧确认期间不得重扫目录且不得擦掉新关闭意图。
				scansBeforeConfirm := readDirCalls.Load()
				barrierArmed.Store(true)

				confirmDone := make(chan error, 1)
				confirmStarted.Store(true)
				go func() {
					defer close(confirmExited)
					confirmDone <- svc.favicon.EnsureClearCompleted()
				}()

				select {
				case <-entered:
				case <-time.After(2 * time.Second):
					t.Fatalf("%s: old confirmation did not reach barrier", mode)
				}

				// 3. 在旧确认尚未返回（且新 ClearCache 尚未推进 clearConfirmGen）时同步发布新一轮关闭意图与持久标记。
				svc.favicon.disableSyncLocked()
				svc.persistFaviconClearIntent(context.Background())

				// 4. 放行旧确认并等待回调离开屏障与 EnsureClearCompleted 返回；EnsureClearCompleted 亦不得对已被取代的确认返回 nil。
				unlock()
				select {
				case <-exited:
				case <-time.After(2 * time.Second):
					t.Fatalf("%s: confirmation callback did not exit after barrier release", mode)
				}
				var ensureErr error
				select {
				case ensureErr = <-confirmDone:
				case <-time.After(2 * time.Second):
					t.Fatalf("%s: EnsureClearCompleted did not return after barrier release", mode)
				}
				if !errors.Is(ensureErr, ErrFaviconClearPending) {
					t.Fatalf("%s: expected ErrFaviconClearPending when confirmation superseded by new disable, got %v", mode, ensureErr)
				}

				// 5. 核对三态回报、零目录重扫与新关闭意图/持久标记完整保留。
				wantOutcome := clearConfirmSuperseded
				if mode == "new_disable_during_confirm_callback" {
					wantOutcome = clearConfirmDone
				}
				if gotOut := clearConfirmOutcome(observedOutcome.Load()); gotOut != wantOutcome {
					t.Fatalf("%s: unexpected confirm callback outcome = %v, want %v", mode, gotOut, wantOutcome)
				}
				if gotScans := readDirCalls.Load(); gotScans != scansBeforeConfirm {
					t.Fatalf("%s: confirmation unexpectedly re-scanned cache dir: before=%d after=%d", mode, scansBeforeConfirm, gotScans)
				}
				if dbPending, err := svc.DB().GetFaviconClearPending(context.Background()); err != nil || !dbPending {
					t.Fatalf("%s: expected persisted traffic_meta pending=true preserved for new disable, got %v err=%v", mode, dbPending, err)
				}
				if !svc.favicon.ClearIntentPending() {
					t.Fatalf("%s: old confirmation cleared new disable ClearIntentPending()", mode)
				}
				if !svc.favicon.ClearPending() {
					t.Fatalf("%s: old confirmation cleared new disable ClearPending()", mode)
				}
				if cfg := svc.GetFaviconConfig(); cfg.Enabled || cfg.Provider != FaviconProviderOff || !cfg.CacheClearPending {
					t.Fatalf("%s: old confirmation prematurely cleared visible CacheClearPending: %+v", mode, cfg)
				}

				// 6. 解除屏障并执行新关闭的 ClearCache，验证同代清理与确认最终正常收敛。
				barrierArmed.Store(false)
				if err := svc.favicon.ClearCache(); err != nil {
					t.Fatalf("%s: final ClearCache for new disable: %v", mode, err)
				}
				if svc.favicon.ClearPending() || svc.favicon.ClearIntentPending() {
					t.Fatalf("%s: expected converged after final ClearCache: pending=%v intent=%v",
						mode, svc.favicon.ClearPending(), svc.favicon.ClearIntentPending())
				}
				if dbPending, err := svc.DB().GetFaviconClearPending(context.Background()); err != nil || dbPending {
					t.Fatalf("%s: expected traffic_meta=false after final ClearCache, got %v err=%v", mode, dbPending, err)
				}
			})
		}
	})

	t.Run("older_physical_clear_superseded_by_newer_disable_returns_pending_not_nil", func(t *testing.T) {
		t.Parallel()
		for _, withConfirm := range []bool{false, true} {
			name := "without_confirm_cb"
			if withConfirm {
				name = "with_confirm_cb"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				cacheDir := filepath.Join(t.TempDir(), "favicons")
				if err := os.MkdirAll(cacheDir, 0o700); err != nil {
					t.Fatal(err)
				}
				stem := faviconCacheStem(FaviconProviderFaviconIM, "superseded-clear.example.com")
				if err := os.WriteFile(filepath.Join(cacheDir, stem+".bin"), testValidPNG, 0o600); err != nil {
					t.Fatal(err)
				}
				metaBytes, _ := json.Marshal(faviconCacheMeta{ContentType: "image/png", CachedAt: time.Now().Unix()})
				if err := os.WriteFile(filepath.Join(cacheDir, stem+".meta"), metaBytes, 0o600); err != nil {
					t.Fatal(err)
				}

				var p *faviconProxy
				var injectOnce atomic.Bool
				injectOnce.Store(true)
				p = newFaviconProxy(FaviconProxyOptions{
					CacheDir:       cacheDir,
					clearRetryBase: 10 * time.Second,
					clearRetryMax:  30 * time.Second,
					readDirFn: func(dir string) ([]os.DirEntry, error) {
						ents, err := os.ReadDir(dir)
						if injectOnce.CompareAndSwap(true, false) {
							// 在目录枚举过程中同步发布更新一轮关闭意图：早期物理清理不得返回 nil。
							p.disableSyncLocked()
						}
						return ents, err
					},
				})
				if withConfirm {
					p.confirmClearFn = func(context.Context, uint64) (clearConfirmOutcome, error) {
						return clearConfirmDone, nil
					}
				}
				defer p.Stop()

				err := p.ClearCache()
				if !errors.Is(err, ErrFaviconClearPending) {
					t.Fatalf("%s: superseded ClearCache returned err=%v, want ErrFaviconClearPending", name, err)
				}
				if !p.ClearPending() || !p.ClearIntentPending() {
					t.Fatalf("%s: expected newer disable intent to remain pending after superseded ClearCache: pending=%v intent=%v",
						name, p.ClearPending(), p.ClearIntentPending())
				}

				// 随后执行新一轮干净 ClearCache 必须正常收敛并返回 nil。
				if err := p.ClearCache(); err != nil {
					t.Fatalf("%s: follow-up clean ClearCache failed: %v", name, err)
				}
				if p.ClearPending() || p.ClearIntentPending() {
					t.Fatalf("%s: expected converged after follow-up ClearCache: pending=%v intent=%v",
						name, p.ClearPending(), p.ClearIntentPending())
				}
			})
		}
	})

	t.Run("ledger_rebuild_superseded_by_newer_disable_rejects_write_and_returns_not_loaded", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []string{"normal_ledger_scan", "scan_finds_marker", "pending_clear_in_write", "provider_switch_during_ledger_scan"} {
			t.Run(mode, func(t *testing.T) {
				t.Parallel()
				cacheDir := filepath.Join(t.TempDir(), "favicons")
				if err := os.MkdirAll(cacheDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if mode == "scan_finds_marker" {
					if err := os.WriteFile(filepath.Join(cacheDir, faviconClearMarkerName), []byte("pending\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}

				var p *faviconProxy
				var readDirCount atomic.Int32
				var eventFired atomic.Bool
				p = newFaviconProxy(FaviconProxyOptions{
					CacheDir:       cacheDir,
					clearRetryBase: 10 * time.Second,
					clearRetryMax:  30 * time.Second,
					readDirFn: func(dir string) ([]os.DirEntry, error) {
						ents, err := os.ReadDir(dir)
						n := readDirCount.Add(1)
						shouldTrigger := (mode == "scan_finds_marker" && n == 2) ||
							(mode != "scan_finds_marker" && n == 1)
						if shouldTrigger && eventFired.CompareAndSwap(false, true) {
							// 在 writeDiskCache 通过入口代次门控之后、目录扫描/内嵌物理清理过程中推进逻辑代次，
							// 专门验证账本恢复后的最终落盘前门控与物理取代判定。
							if mode == "provider_switch_during_ledger_scan" {
								p.setEnabledProviderSync(FaviconProviderGoogle)
							} else {
								p.disableSyncLocked()
							}
						}
						return ents, err
					},
				})
				defer p.Stop()

				if mode == "provider_switch_during_ledger_scan" {
					p.setEnabledProviderSync(FaviconProviderFaviconIM)
				}

				// 构造与真实调用一致的当前有效代次：让 writeDiskCache 真实通过入口门控并进入目录扫描/物理清理路径。
				p.diskMu.Lock()
				p.clearMarkerChecked = true
				if mode == "pending_clear_in_write" {
					p.advanceDiskClearIntentLocked()
				}
				p.diskMu.Unlock()
				curGen := p.clearGen.Load()

				domain := "mid-scan-write-" + mode + ".example.com"
				p.writeDiskCache(FaviconProviderFaviconIM, domain, testValidPNG, "image/png", curGen)

				if !eventFired.Load() {
					t.Fatalf("%s: writeDiskCache did not reach readDirFn after passing entry gate", mode)
				}
				p.diskMu.RLock()
				ledgerLoaded := p.ledgerLoaded
				p.diskMu.RUnlock()
				if mode == "provider_switch_during_ledger_scan" {
					// 同启用目录切换 provider 时账本重建允许成功，但写盘前统一代次门控仍须阻断旧 provider 落盘。
					if !ledgerLoaded {
						t.Fatalf("%s: expected ledgerLoaded=true for enabled provider switch without disable", mode)
					}
					if p.ClearPending() || p.ClearIntentPending() {
						t.Fatalf("%s: unexpected ClearPending=%v ClearIntentPending=%v on enabled provider switch",
							mode, p.ClearPending(), p.ClearIntentPending())
					}
				} else {
					if ledgerLoaded {
						t.Fatalf("%s: ledgerLoaded became true despite newer disable intent during writeDiskCache scan", mode)
					}
					if !p.ClearPending() || !p.ClearIntentPending() {
						t.Fatalf("%s: expected ClearPending & ClearIntentPending true after superseded writeDiskCache scan", mode)
					}
				}

				stem := faviconCacheStem(FaviconProviderFaviconIM, domain)
				if _, statErr := os.Stat(filepath.Join(cacheDir, stem+".bin")); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("%s: post-ledger gate failed to block .bin write after mid-scan generation advance: statErr=%v", mode, statErr)
				}
				if _, statErr := os.Stat(filepath.Join(cacheDir, stem+".meta")); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("%s: post-ledger gate failed to block .meta write after mid-scan generation advance: statErr=%v", mode, statErr)
				}
			})
		}
	})

	t.Run("refreshed_expired_read_cannot_deliver_hit_when_disabled_during_recheck", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "favicons")
		if err := os.MkdirAll(cacheDir, 0o700); err != nil {
			t.Fatal(err)
		}
		now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
		domain := "expired-recheck.example.com"
		stem := faviconCacheStem(FaviconProviderFaviconIM, domain)
		binPath := filepath.Join(cacheDir, stem+".bin")
		metaPath := filepath.Join(cacheDir, stem+".meta")

		// 1. 预置一条已过期缓存。
		expiredMeta, _ := json.Marshal(faviconCacheMeta{
			ContentType: "image/png",
			CachedAt:    now.Add(-48 * time.Hour).Unix(),
		})
		if err := os.WriteFile(binPath, testValidPNG, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(metaPath, expiredMeta, 0o600); err != nil {
			t.Fatal(err)
		}

		var p *faviconProxy
		var armDisableOnBinRecheck atomic.Bool
		var disableTriggered atomic.Bool
		p = newFaviconProxy(FaviconProxyOptions{
			CacheDir:       cacheDir,
			Now:            func() time.Time { return now },
			CacheTTL:       24 * time.Hour,
			clearRetryBase: 10 * time.Second,
			clearRetryMax:  30 * time.Second,
			readFileFn: func(path string) ([]byte, error) {
				data, err := os.ReadFile(path)
				if armDisableOnBinRecheck.Load() && path == binPath && disableTriggered.CompareAndSwap(false, true) {
					// 在过期删除前的二次读取中同步停用代理（推进 clearGen 与 clearIntentEpoch）。
					p.disableSyncLocked()
				}
				return data, err
			},
		})
		defer p.Stop()
		if err := p.SetProvider(FaviconProviderFaviconIM); err != nil {
			t.Fatalf("SetProvider: %v", err)
		}

		// 2. 初始读命中过期后在进入 handleExpiredReadDiskCache 前覆盖为新鲜缓存，并在二次读取 .bin 时触发禁用。
		p.beforeExpireDeleteHook = func() {
			freshMeta, _ := json.Marshal(faviconCacheMeta{
				ContentType: "image/png",
				CachedAt:    now.Unix(),
			})
			_ = os.WriteFile(metaPath, freshMeta, 0o600)
			_ = os.WriteFile(binPath, testValidPNG, 0o600)
			armDisableOnBinRecheck.Store(true)
		}

		res, err := p.Fetch(context.Background(), "", domain)
		if !disableTriggered.Load() {
			t.Fatal("expected disable to be triggered during expired recheck read")
		}
		if !errors.Is(err, ErrFaviconDisabled) || res != nil {
			t.Fatalf("refreshed expired read delivered stale hit after disable: res=%+v err=%v, want ErrFaviconDisabled", res, err)
		}
	})
}

type testBlockingLogHandler struct {
	onWarn func(msg string)
}

func (h *testBlockingLogHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *testBlockingLogHandler) Handle(_ context.Context, r slog.Record) error {
	if h.onWarn != nil && r.Level >= slog.LevelWarn {
		h.onWarn(r.Message)
	}
	return nil
}
func (h *testBlockingLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *testBlockingLogHandler) WithGroup(string) slog.Handler      { return h }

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
