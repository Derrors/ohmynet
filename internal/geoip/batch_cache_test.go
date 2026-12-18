package geoip_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
)

type spyBatchCacheStore struct {
	mu           sync.Mutex
	items        map[string]geoip.CacheEntry
	singleCalls  int
	batchCalls   int
	batchSizes   []int
	pruneCalls   int
	failNextErr  error
	onBatchWrite func(ctx context.Context, entries []geoip.CacheEntry) error
}

func newSpyBatchCacheStore() *spyBatchCacheStore {
	return &spyBatchCacheStore{
		items: make(map[string]geoip.CacheEntry),
	}
}

func (s *spyBatchCacheStore) GetGeoIPCache(_ context.Context, ip string) (*geoip.Location, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.items[ip]
	if !ok || ent.Location == nil {
		return nil, nil
	}
	cp := *ent.Location
	return &cp, nil
}

func (s *spyBatchCacheStore) SaveGeoIPCache(_ context.Context, ip string, loc *geoip.Location) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.singleCalls++
	cp := *loc
	s.items[ip] = geoip.CacheEntry{IP: ip, Location: &cp, QueriedAt: time.Now().UTC()}
	return nil
}

func (s *spyBatchCacheStore) SaveGeoIPCacheBatch(ctx context.Context, entries []geoip.CacheEntry) error {
	s.mu.Lock()
	hook := s.onBatchWrite
	failErr := s.failNextErr
	s.failNextErr = nil
	s.mu.Unlock()

	if hook != nil {
		if err := hook(ctx, entries); err != nil {
			return err
		}
	}
	if failErr != nil {
		return failErr
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.batchCalls++
	s.batchSizes = append(s.batchSizes, len(entries))
	for _, ent := range entries {
		if ent.Location == nil {
			continue
		}
		if prev, ok := s.items[ent.IP]; ok && prev.QueriedAt.After(ent.QueriedAt) {
			continue
		}
		cp := *ent.Location
		s.items[ent.IP] = geoip.CacheEntry{IP: ent.IP, Location: &cp, QueriedAt: ent.QueriedAt}
	}
	return nil
}

func (s *spyBatchCacheStore) PruneGeoIPCache(_ context.Context, cutoff time.Time, maxEntries int) (int64, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneCalls++
	var expired, evicted int64
	if !cutoff.IsZero() {
		for ip, ent := range s.items {
			if ent.QueriedAt.Before(cutoff) {
				delete(s.items, ip)
				expired++
			}
		}
	}
	if maxEntries > 0 && len(s.items) > maxEntries {
		all := make([]geoip.CacheEntry, 0, len(s.items))
		for _, ent := range s.items {
			all = append(all, ent)
		}
		slices.SortFunc(all, func(a, b geoip.CacheEntry) int {
			if a.QueriedAt.Before(b.QueriedAt) {
				return -1
			}
			if a.QueriedAt.After(b.QueriedAt) {
				return 1
			}
			return strings.Compare(a.IP, b.IP)
		})
		for i := 0; i < len(all)-maxEntries; i++ {
			delete(s.items, all[i].IP)
			evicted++
		}
	}
	return expired, evicted, nil
}

func (s *spyBatchCacheStore) stats() (singleCalls, batchCalls, itemCount, pruneCalls int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.singleCalls, s.batchCalls, len(s.items), s.pruneCalls
}

func writeTestMMDBPair(t *testing.T, dir, country, countryName, city, asnOrg string, asn uint32) {
	t.Helper()
	cityBytes := buildTestCityMMDB(country, countryName, city, "NA", "North America")
	asnBytes := buildTestASNMMDB(asn, asnOrg)
	if err := os.WriteFile(filepath.Join(dir, geoip.CityMMDBFile), cityBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, geoip.ASNMMDBFile), asnBytes, 0o600); err != nil {
		t.Fatal(err)
	}
}

func allowRFC5737AsPublic(raw string) (geoip.IPClass, netip.Addr) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return geoip.IPClassInvalid, netip.Addr{}
	}
	return geoip.IPClassPublic, addr.Unmap()
}

// TestGeoIPBatchPersistCoalescesLocalHitsAndPrunesOnBatchBoundary 验证：
// 1. N 次本地 MMDB 命中按 IP 合并并批量落盘，单 IP 不再独占写事务；
// 2. 重复 IP 在待落盘缓冲中合并，不会放大写入批次；
// 3. 写入流达到批次边界时自动触发磁盘缓存收敛，Close 有界排空尾批。
func TestGeoIPBatchPersistCoalescesLocalHitsAndPrunesOnBatchBoundary(t *testing.T) {
	mmdbDir := t.TempDir()
	writeTestMMDBPair(t, mmdbDir, "US", "United States", "Austin", "Example Transit", 64512)

	baseTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curTime := baseTime

	store := newSpyBatchCacheStore()
	svc := geoip.NewService(geoip.ServiceOptions{
		Config: geoip.Config{
			Mode:    geoip.ModeLocal,
			MMDBDir: mmdbDir,
		},
		NetMgr:                  newTestNetMgr(),
		Cache:                   store,
		Now:                     func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return curTime },
		PersistBatchSize:        25,
		PersistFlushInterval:    5 * time.Second,
		PersistMaxPending:       256,
		PersistPruneEveryWrites: 40,
		DiskCacheMaxAge:         24 * time.Hour,
		DiskCacheMaxEntries:     60,
	})
	svc.SetClassifyIPForTest(allowRFC5737AsPublic)

	// 100 个唯一 RFC 5737 地址，每个重复查 3 次 -> 共 300 次 Lookup。
	for round := 0; round < 3; round++ {
		for i := 1; i <= 100; i++ {
			clockMu.Lock()
			curTime = curTime.Add(time.Millisecond)
			clockMu.Unlock()
			ip := fmt.Sprintf("192.0.2.%d", i)
			loc := svc.Lookup(context.Background(), ip)
			if loc == nil || loc.Country != "US" || loc.ASN != "AS64512" {
				t.Fatalf("unexpected local MMDB lookup for %s: %+v", ip, loc)
			}
		}
	}

	// Close 应有界排空所有剩余待落盘条目。
	svc.Close()

	singleCalls, batchCalls, itemCount, pruneCalls := store.stats()
	if singleCalls != 0 {
		t.Fatalf("expected 0 single-IP SaveGeoIPCache calls when BatchCacheStore is active, got %d", singleCalls)
	}
	if batchCalls == 0 || batchCalls > 8 {
		t.Fatalf("expected 100 unique hits to coalesce into <= 8 batch txs, got %d", batchCalls)
	}
	if pruneCalls == 0 {
		t.Fatalf("expected batch-boundary pruning to trigger at least once")
	}
	if itemCount > 60 {
		t.Fatalf("expected disk cache bounded to <= 60 entries after batch-boundary pruning, got %d", itemCount)
	}
}

// TestGeoIPBatchPersistFailureOverflowAndBoundedClose 验证：
// 1. 批次写入失败时记录可观测告警、不阻塞 Lookup、不无限重试，后续正常批次仍可落盘；
// 2. 写库卡顿导致待落盘缓冲满时，按有界退化策略丢弃最旧可重建条目并记录告警，绝不阻塞 Lookup；
// 3. 写库阻塞期间调用 Close，必须在 PersistCloseTimeout 内有界返回。
func TestGeoIPBatchPersistFailureOverflowAndBoundedClose(t *testing.T) {
	mmdbDir := t.TempDir()
	writeTestMMDBPair(t, mmdbDir, "JP", "Japan", "Tokyo", "Example JP Net", 64513)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	store := newSpyBatchCacheStore()
	firstBatchStarted := make(chan struct{})
	releaseFirstBatch := make(chan struct{})
	var firstDone atomic.Bool
	store.onBatchWrite = func(ctx context.Context, _ []geoip.CacheEntry) error {
		if firstDone.CompareAndSwap(false, true) {
			close(firstBatchStarted)
			select {
			case <-releaseFirstBatch:
				return errors.New("simulated sqlite busy error")
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}

	svc := geoip.NewService(geoip.ServiceOptions{
		Config: geoip.Config{
			Mode:    geoip.ModeLocal,
			MMDBDir: mmdbDir,
		},
		NetMgr:               newTestNetMgr(),
		Cache:                store,
		Logger:               logger,
		MemoryCacheMax:       4, // 较小内存缓存，强制触发多次落盘排队
		PersistBatchSize:     4,
		PersistMaxPending:    6,
		PersistFlushInterval: 5 * time.Second,
		PersistWriteTimeout:  2 * time.Second,
		PersistCloseTimeout:  120 * time.Millisecond,
	})
	svc.SetClassifyIPForTest(allowRFC5737AsPublic)

	// 触发第 1 批（4 个 IP）进入阻塞写库。
	for i := 1; i <= 4; i++ {
		if loc := svc.Lookup(context.Background(), fmt.Sprintf("198.51.100.%d", i)); loc == nil {
			t.Fatalf("lookup %d returned nil", i)
		}
	}
	<-firstBatchStarted

	// 在写库阻塞期间快速写入 12 个新 IP（超过 PersistMaxPending=6）：Lookup 必须立即返回不阻塞。
	for i := 10; i < 22; i++ {
		if loc := svc.Lookup(context.Background(), fmt.Sprintf("198.51.100.%d", i)); loc == nil {
			t.Fatalf("lookup %d returned nil under backpressure", i)
		}
	}

	// 放行第 1 批并注入失败，随后关闭以排空队列中剩余的新条目。
	close(releaseFirstBatch)
	svc.Close()

	_, batchCalls, itemCount, _ := store.stats()
	if batchCalls == 0 || itemCount == 0 {
		t.Fatalf("expected subsequent batches to succeed after first batch failure; batchCalls=%d items=%d", batchCalls, itemCount)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "dropping oldest rebuildable cache entry") {
		t.Fatalf("expected observable drop warning in logs, got: %s", logs)
	}
	if !strings.Contains(logs, "failed to persist geoip cache batch") {
		t.Fatalf("expected observable batch error warning in logs, got: %s", logs)
	}

	// 额外验证：写库永久阻塞时 Close 在 PersistCloseTimeout 内有界退出。
	stallStore := newSpyBatchCacheStore()
	stallEntered := make(chan struct{})
	stallStore.onBatchWrite = func(ctx context.Context, _ []geoip.CacheEntry) error {
		select {
		case <-stallEntered:
		default:
			close(stallEntered)
		}
		<-ctx.Done()
		return ctx.Err()
	}
	svcStall := geoip.NewService(geoip.ServiceOptions{
		Config:               geoip.Config{Mode: geoip.ModeLocal, MMDBDir: mmdbDir},
		NetMgr:               newTestNetMgr(),
		Cache:                stallStore,
		Logger:               logger,
		PersistBatchSize:     2,
		PersistMaxPending:    8,
		PersistFlushInterval: 5 * time.Second,
		PersistWriteTimeout:  10 * time.Second,
		PersistCloseTimeout:  80 * time.Millisecond,
	})
	svcStall.SetClassifyIPForTest(allowRFC5737AsPublic)
	_ = svcStall.Lookup(context.Background(), "203.0.113.1")
	_ = svcStall.Lookup(context.Background(), "203.0.113.2")
	<-stallEntered

	closedDone := make(chan struct{})
	go func() {
		svcStall.Close()
		close(closedDone)
	}()
	select {
	case <-closedDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Close() did not return within bounded PersistCloseTimeout while batch write stalled")
	}
}

type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type countingRealSQLiteGeoStore struct {
	*storage.DB
	singleCalls atomic.Int64
	batchCalls  atomic.Int64
	pruneCalls  atomic.Int64
}

func (c *countingRealSQLiteGeoStore) SaveGeoIPCache(ctx context.Context, ip string, loc *geoip.Location) error {
	c.singleCalls.Add(1)
	return c.DB.SaveGeoIPCache(ctx, ip, loc)
}

func (c *countingRealSQLiteGeoStore) SaveGeoIPCacheBatch(ctx context.Context, entries []geoip.CacheEntry) error {
	c.batchCalls.Add(1)
	return c.DB.SaveGeoIPCacheBatch(ctx, entries)
}

func (c *countingRealSQLiteGeoStore) PruneGeoIPCache(ctx context.Context, cutoff time.Time, maxEntries int) (int64, int64, error) {
	c.pruneCalls.Add(1)
	return c.DB.PruneGeoIPCache(ctx, cutoff, maxEntries)
}

// TestGeoIPRealSQLiteBatchCoalescingCloseTimeoutClockSkewAndErrorRedaction 在真实临时 SQLite 上，
// 全部使用 RFC 5737 保留地址与本地伪 MMDB 验证：
//  1. 30 次本地查询（6 个唯一 IP）合并为单次 SQLite 批量写事务并在批次边界收敛，且严格 local 缺失不触发在线请求；
//  2. 独立 SQLite 写事务占住写锁时，Close() 必须在释放占锁事务之前因 PersistCloseTimeout 取消写锁等待而返回，
//     且正常无争用关停仍可完整排空；
//  3. 时钟超前写入 OLD 后校时回拨再写 NEW，磁盘正确替换为 NEW，显式清理能回收异常未来时间，
//     正常时序下旧批仍不得覆盖新值；
//  4. SQLite 写失败错误与告警日志绝不包含原始目的 IP，仍保留批大小与错误原因。
func TestGeoIPRealSQLiteBatchCoalescingCloseTimeoutClockSkewAndErrorRedaction(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "traffic.db")

	var clockMu sync.Mutex
	curNow := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	db, err := storage.OpenWithClock(dbPath, nowFn)
	if err != nil {
		t.Fatalf("open traffic.db: %v", err)
	}
	defer db.Close()

	mmdbDir := filepath.Join(tmpDir, "mmdb")
	if err := os.MkdirAll(mmdbDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestMMDBPair(t, mmdbDir, "US", "United States", "Seattle", "Example Backbone", 64520)

	var onlineHits atomic.Int64
	onlineSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		onlineHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"country":"FR","country_name":"France","city":"Paris","asn":"AS64555","as_name":"ExampleSpy"}`))
	}))
	defer onlineSrv.Close()

	// 1. 预置 5 条已过期缓存（40 天前）和 1 条边界缓存（正好 30 天前），随后用 6 个 RFC 5737 保留地址查 5 轮。
	oldTime := curNow.Add(-40 * 24 * time.Hour)
	boundaryTime := curNow.Add(-30 * 24 * time.Hour)
	seed := make([]geoip.CacheEntry, 0, 6)
	for i := 1; i <= 5; i++ {
		seed = append(seed, geoip.CacheEntry{
			IP:        fmt.Sprintf("203.0.113.%d", i),
			Location:  &geoip.Location{Country: "DE", CountryName: "Germany", City: "Old", ASN: "AS64501", ASName: "OldOrg"},
			QueriedAt: oldTime,
		})
	}
	seed = append(seed, geoip.CacheEntry{
		IP:        "203.0.113.100",
		Location:  &geoip.Location{Country: "GB", CountryName: "United Kingdom", City: "Boundary", ASN: "AS64502", ASName: "BoundaryOrg"},
		QueriedAt: boundaryTime,
	})
	if err := db.SaveGeoIPCacheBatch(ctx, seed); err != nil {
		t.Fatalf("seed old geoip_cache: %v", err)
	}

	wrapped := &countingRealSQLiteGeoStore{DB: db}
	svc := geoip.NewService(geoip.ServiceOptions{
		Config: geoip.Config{
			Mode:         geoip.ModeLocal,
			MMDBDir:      mmdbDir,
			OnlineAPIURL: onlineSrv.URL,
		},
		NetMgr:                  newTestNetMgr(),
		Cache:                   wrapped,
		Now:                     nowFn,
		PersistBatchSize:        6,
		PersistFlushInterval:    5 * time.Second,
		PersistMaxPending:       64,
		PersistPruneEveryWrites: 6,
		DiskCacheMaxAge:         30 * 24 * time.Hour,
		DiskCacheMaxEntries:     4,
	})
	svc.SetClassifyIPForTest(allowRFC5737AsPublic)

	testIPs := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6"}
	for round := 0; round < 5; round++ {
		for _, ip := range testIPs {
			clockMu.Lock()
			curNow = curNow.Add(time.Second)
			clockMu.Unlock()
			loc := svc.Lookup(ctx, ip)
			if loc == nil || loc.Country != "US" || loc.ASN != "AS64520" {
				t.Fatalf("unexpected local lookup for %s: %+v", ip, loc)
			}
		}
	}
	svc.Close()

	if got := wrapped.singleCalls.Load(); got != 0 {
		t.Fatalf("expected 0 single writes, got %d", got)
	}
	if got := wrapped.batchCalls.Load(); got != 1 {
		t.Fatalf("expected 6 unique RFC 5737 lookups (30 total) to coalesce into 1 batch tx, got %d", got)
	}
	if wrapped.pruneCalls.Load() == 0 {
		t.Fatal("expected batch-boundary prune to execute")
	}
	var cacheRows int
	if err := db.ReadDB().QueryRow(`SELECT COUNT(*) FROM geoip_cache`).Scan(&cacheRows); err != nil {
		t.Fatal(err)
	}
	if cacheRows != 4 {
		t.Fatalf("expected exactly 4 geoip_cache rows after prune, got %d", cacheRows)
	}

	// 验证严格 local 模式在无 MMDB 且磁盘未命中时绝不发往在线接口，并用完全相同的合成地址与依赖
	// 在 ModeLocalFirst 下做正对照，证明拦截来自严格 local 开关而非保留地址过滤器。
	emptyMMDBDir := filepath.Join(tmpDir, "empty-mmdb")
	if err := os.MkdirAll(emptyMMDBDir, 0o755); err != nil {
		t.Fatal(err)
	}
	allowLoopbackTarget := func(netip.Addr) error { return nil }
	strictLocal := geoip.NewService(geoip.ServiceOptions{
		Config: geoip.Config{
			Mode:         geoip.ModeLocal,
			MMDBDir:      emptyMMDBDir,
			OnlineAPIURL: onlineSrv.URL,
		},
		NetMgr: newTestNetMgr(),
		Cache:  db,
		Now:    nowFn,
	})
	strictLocal.SetClassifyIPForTest(allowRFC5737AsPublic)
	strictLocal.SetCheckTargetIPForTest(allowLoopbackTarget)
	defer strictLocal.Close()
	if loc := strictLocal.Lookup(ctx, "192.0.2.250"); loc != nil {
		t.Fatalf("expected nil on strict local cache+MMDB miss, got %+v", loc)
	}
	if onlineHits.Load() != 0 {
		t.Fatalf("strict local mode must never issue online requests, got %d hits", onlineHits.Load())
	}

	// 正对照：同地址、同分类器、同空 MMDB 与同 spy，在允许在线回退（ModeLocalFirst）时必能命中 spy。
	onlineControl := geoip.NewService(geoip.ServiceOptions{
		Config: geoip.Config{
			Mode:         geoip.ModeLocalFirst,
			MMDBDir:      emptyMMDBDir,
			OnlineAPIURL: onlineSrv.URL,
		},
		NetMgr: newTestNetMgr(),
		Now:    nowFn,
	})
	onlineControl.SetClassifyIPForTest(allowRFC5737AsPublic)
	onlineControl.SetCheckTargetIPForTest(allowLoopbackTarget)
	defer onlineControl.Close()
	controlLoc := onlineControl.Lookup(ctx, "192.0.2.250")
	if controlLoc == nil || controlLoc.Country != "FR" {
		t.Fatalf("positive control under ModeLocalFirst expected spy response FR, got %+v", controlLoc)
	}
	if onlineHits.Load() != 1 {
		t.Fatalf("positive control under ModeLocalFirst expected 1 online spy hit, got %d", onlineHits.Load())
	}

	// 2. 验证占住真实 SQLite 写锁时，Close() 在 PersistCloseTimeout 到期后于释放占锁事务之前退出。
	lockHeld := make(chan struct{})
	releaseLock := make(chan struct{})
	holderDone := make(chan error, 1)
	go func() {
		holderDone <- db.WithWriteTx(ctx, func(_ *sql.Tx) error {
			close(lockHeld)
			<-releaseLock
			return nil
		})
	}()
	<-lockHeld

	var lockLogBuf lockedLogBuffer
	lockLogger := slog.New(slog.NewTextHandler(&lockLogBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	svcLocked := geoip.NewService(geoip.ServiceOptions{
		Config:               geoip.Config{Mode: geoip.ModeLocal, MMDBDir: mmdbDir},
		NetMgr:               newTestNetMgr(),
		Cache:                db,
		Logger:               lockLogger,
		Now:                  nowFn,
		PersistBatchSize:     1,
		PersistFlushInterval: 5 * time.Second,
		PersistWriteTimeout:  10 * time.Second,
		PersistCloseTimeout:  150 * time.Millisecond,
	})
	svcLocked.SetClassifyIPForTest(allowRFC5737AsPublic)
	// 查一个磁盘未命中的 IP 触发批写入竞争 SQLite 写锁。
	if loc := svcLocked.Lookup(ctx, "198.51.100.11"); loc == nil {
		t.Fatal("expected local MMDB hit")
	}

	closeStart := time.Now()
	closeDone := make(chan struct{})
	go func() {
		svcLocked.Close()
		close(closeDone)
	}()

	// 必须在 releaseLock 尚未关闭前就完成退出！
	select {
	case <-closeDone:
	case <-time.After(1500 * time.Millisecond):
		close(releaseLock)
		t.Fatal("Close() blocked on SQLite write lock instead of aborting on PersistCloseTimeout")
	}
	if elapsed := time.Since(closeStart); elapsed > 1200*time.Millisecond {
		close(releaseLock)
		t.Fatalf("Close() took too long while SQLite write lock was held: %v", elapsed)
	}

	// 现在才释放占锁事务；且关闭后绝无后台遗留写入把 198.51.100.11 偷偷落盘。
	close(releaseLock)
	if err := <-holderDone; err != nil {
		t.Fatalf("lock holder tx failed: %v", err)
	}
	if cached, err := db.GetGeoIPCache(ctx, "198.51.100.11"); err != nil || cached != nil {
		t.Fatalf("expected cancelled close write not to linger after Close(), got cached=%+v err=%v", cached, err)
	}

	// 3. 固定时钟模拟「先超前写 OLD、后校时写 NEW」与「显式清理回收异常未来时间」以及「正常时序旧批不覆盖新值」。
	baseNow := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)
	clockMu.Lock()
	curNow = baseNow.Add(24 * time.Hour) // 时钟超前 24 小时
	clockMu.Unlock()

	if err := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
		{IP: "198.51.100.20", Location: &geoip.Location{Country: "US", City: "OLD"}, QueriedAt: nowFn()},
		{IP: "198.51.100.21", Location: &geoip.Location{Country: "US", City: "FUTURE_ONLY"}, QueriedAt: nowFn()},
	}); err != nil {
		t.Fatalf("write future-skewed OLD rows: %v", err)
	}

	// 校时回退至真实当前时间。
	clockMu.Lock()
	curNow = baseNow
	clockMu.Unlock()

	// 写入当前有效 NEW：必须替换掉超前遗留的 OLD。
	if err := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
		{IP: "198.51.100.20", Location: &geoip.Location{Country: "JP", City: "NEW"}, QueriedAt: nowFn()},
	}); err != nil {
		t.Fatalf("write corrected NEW row: %v", err)
	}
	gotNew, err := db.GetGeoIPCache(ctx, "198.51.100.20")
	if err != nil || gotNew == nil || gotNew.City != "NEW" || gotNew.Country != "JP" {
		t.Fatalf("expected corrected NEW to replace future-skewed OLD on disk, got %+v err=%v", gotNew, err)
	}

	// 正常时序下，较旧有效批次（baseNow - 10m）仍绝不得覆写较新有效记录（baseNow）。
	if err := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
		{IP: "198.51.100.20", Location: &geoip.Location{Country: "XX", City: "STALE"}, QueriedAt: baseNow.Add(-10 * time.Minute)},
	}); err != nil {
		t.Fatalf("write older valid batch: %v", err)
	}
	gotStillNew, err := db.GetGeoIPCache(ctx, "198.51.100.20")
	if err != nil || gotStillNew == nil || gotStillNew.City != "NEW" {
		t.Fatalf("older valid batch must not overwrite newer valid row, got %+v err=%v", gotStillNew, err)
	}

	// 显式收敛必须回收尚未被覆写的异常未来记录 198.51.100.21（expired >= 1），并保留有效记录 198.51.100.20。
	expDel, _, err := db.PruneGeoIPCache(ctx, baseNow.Add(-30*24*time.Hour), 1000)
	if err != nil || expDel < 1 {
		t.Fatalf("expected PruneGeoIPCache to expire future-skewed row, expDel=%d err=%v", expDel, err)
	}
	if gotFuture, err := db.GetGeoIPCache(ctx, "198.51.100.21"); err != nil || gotFuture != nil {
		t.Fatalf("expected future-skewed row 198.51.100.21 expired, got %+v err=%v", gotFuture, err)
	}
	if gotKept, err := db.GetGeoIPCache(ctx, "198.51.100.20"); err != nil || gotKept == nil || gotKept.City != "NEW" {
		t.Fatalf("expected valid row 198.51.100.20 retained, got %+v err=%v", gotKept, err)
	}

	// 3b. 跨批、同批双向与队列排空统一「时钟有效性优先，再按真实时间」全序：
	//     先存异常未来 JP -> 校时后有效 DE 覆盖 -> 迟到独立批次的异常未来 JP 绝不得把 DE 覆写回 JP！
	futureSkew := baseNow.Add(24 * time.Hour)
	const crossBatchIP = "198.51.100.22"
	if err := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
		{IP: crossBatchIP, Location: &geoip.Location{Country: "JP", City: "SkewFuture"}, QueriedAt: futureSkew},
	}); err != nil {
		t.Fatalf("seed cross-batch future skew: %v", err)
	}
	if err := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
		{IP: crossBatchIP, Location: &geoip.Location{Country: "DE", City: "ValidNow"}, QueriedAt: baseNow},
	}); err != nil {
		t.Fatalf("overwrite future skew with valid DE: %v", err)
	}
	if err := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
		{IP: crossBatchIP, Location: &geoip.Location{Country: "JP", City: "LateFutureBatch"}, QueriedAt: futureSkew.Add(time.Hour)},
	}); err != nil {
		t.Fatalf("late future skew batch: %v", err)
	}
	if got, err := db.GetGeoIPCache(ctx, crossBatchIP); err != nil || got == nil || got.Country != "DE" || got.City != "ValidNow" {
		t.Fatalf("late future-skew batch overwrote valid DE row: got %+v err=%v", got, err)
	}

	// 同批内两种排列：[future, valid] 与 [valid, future] 均保留 valid；正常新旧顺序旧不覆盖新。
	if err := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
		{IP: "198.51.100.23", Location: &geoip.Location{Country: "JP", City: "BatchFutureFirst"}, QueriedAt: futureSkew},
		{IP: "198.51.100.23", Location: &geoip.Location{Country: "DE", City: "BatchValidSecond"}, QueriedAt: baseNow},
		{IP: "198.51.100.24", Location: &geoip.Location{Country: "DE", City: "BatchValidFirst"}, QueriedAt: baseNow},
		{IP: "198.51.100.24", Location: &geoip.Location{Country: "JP", City: "BatchFutureSecond"}, QueriedAt: futureSkew},
		{IP: "198.51.100.25", Location: &geoip.Location{Country: "GB", City: "ValidNewer"}, QueriedAt: baseNow},
		{IP: "198.51.100.25", Location: &geoip.Location{Country: "FR", City: "ValidOlder"}, QueriedAt: baseNow.Add(-10 * time.Minute)},
	}); err != nil {
		t.Fatalf("same-batch ordering check: %v", err)
	}
	for ip, want := range map[string]string{
		"198.51.100.23": "DE",
		"198.51.100.24": "DE",
		"198.51.100.25": "GB",
	} {
		if got, err := db.GetGeoIPCache(ctx, ip); err != nil || got == nil || got.Country != want {
			t.Fatalf("same-batch ordering for %s = %+v (err=%v), want Country=%s", ip, got, err, want)
		}
	}

	// 待写队列与 Close() 排空路径：两种入队顺序（未来→有效、有效→迟到未来）与正常新→旧均严格一致。
	svcQueue := geoip.NewService(geoip.ServiceOptions{
		Config:               geoip.Config{Mode: geoip.ModeLocal, MMDBDir: mmdbDir},
		NetMgr:               newTestNetMgr(),
		Cache:                db,
		Now:                  nowFn,
		PersistBatchSize:     64,
		PersistFlushInterval: time.Hour,
	})
	svcQueue.EnqueuePersistForTest("198.51.100.26", &geoip.Location{Country: "JP", City: "QFutureFirst"}, futureSkew)
	svcQueue.EnqueuePersistForTest("198.51.100.26", &geoip.Location{Country: "DE", City: "QValidSecond"}, baseNow)
	svcQueue.EnqueuePersistForTest("198.51.100.27", &geoip.Location{Country: "DE", City: "QValidFirst"}, baseNow)
	svcQueue.EnqueuePersistForTest("198.51.100.27", &geoip.Location{Country: "JP", City: "QLateFuture"}, futureSkew.Add(time.Hour))
	svcQueue.EnqueuePersistForTest("198.51.100.28", &geoip.Location{Country: "GB", City: "QNewerValid"}, baseNow)
	svcQueue.EnqueuePersistForTest("198.51.100.28", &geoip.Location{Country: "FR", City: "QOlderValid"}, baseNow.Add(-5*time.Minute))
	svcQueue.Close()
	for ip, want := range map[string]string{
		"198.51.100.26": "DE",
		"198.51.100.27": "DE",
		"198.51.100.28": "GB",
	} {
		if got, err := db.GetGeoIPCache(ctx, ip); err != nil || got == nil || got.Country != want {
			t.Fatalf("persist queue drain ordering for %s = %+v (err=%v), want Country=%s", ip, got, err, want)
		}
	}

	// 4. 合成 SQLite 写失败：错误与告警日志中不得出现原始目的 IP（192.0.2.99），仍可观测批大小与失败原因。
	if _, err := db.WriteDB().Exec(`CREATE TEMP TRIGGER fail_geoip_insert BEFORE INSERT ON geoip_cache BEGIN SELECT RAISE(ABORT, 'simulated sqlite write fault'); END;`); err != nil {
		t.Fatalf("install failure trigger: %v", err)
	}
	const secretDestIP = "192.0.2.99"
	writeErr := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
		{IP: secretDestIP, Location: &geoip.Location{Country: "US", City: "ErrTest"}, QueriedAt: baseNow},
	})
	if writeErr == nil {
		t.Fatal("expected simulated sqlite write fault")
	}
	if strings.Contains(writeErr.Error(), secretDestIP) {
		t.Fatalf("SaveGeoIPCacheBatch error leaked destination IP %s: %v", secretDestIP, writeErr)
	}
	if !strings.Contains(writeErr.Error(), "size=1") || !strings.Contains(writeErr.Error(), "simulated sqlite write fault") {
		t.Fatalf("expected batch size and fault cause in error, got: %v", writeErr)
	}

	var warnBuf lockedLogBuffer
	warnLogger := slog.New(slog.NewTextHandler(&warnBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	svcErr := geoip.NewService(geoip.ServiceOptions{
		Config:               geoip.Config{Mode: geoip.ModeLocal, MMDBDir: mmdbDir},
		NetMgr:               newTestNetMgr(),
		Cache:                db,
		Logger:               warnLogger,
		Now:                  nowFn,
		PersistBatchSize:     1,
		PersistFlushInterval: 5 * time.Second,
	})
	svcErr.SetClassifyIPForTest(allowRFC5737AsPublic)
	_ = svcErr.Lookup(ctx, secretDestIP)
	svcErr.Close()

	warnLogs := warnBuf.String()
	if !strings.Contains(warnLogs, "failed to persist geoip cache batch") || !strings.Contains(warnLogs, "batch_size=1") {
		t.Fatalf("expected batch failure warning with batch_size in logs, got: %s", warnLogs)
	}
	if strings.Contains(warnLogs, secretDestIP) {
		t.Fatalf("warning log leaked destination IP %s: %s", secretDestIP, warnLogs)
	}
}
