package geoip_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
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
