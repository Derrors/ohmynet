package traffic_test

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Derrors/ohmynet/internal/geoip"
	"github.com/Derrors/ohmynet/internal/traffic/query"
	"github.com/Derrors/ohmynet/internal/traffic/realtime"
	"github.com/Derrors/ohmynet/internal/traffic/storage"
	"github.com/Derrors/ohmynet/internal/traffic/writer"
)

// TestGeoIPSQLiteBatchPruneSharedIPAndStatsIntegrity 在真实临时 SQLite traffic.db 上（全部使用 RFC 5737 保留地址）验证：
//  1. 批量写入在单事务内按 IP 合并去重，并在过期清理（含校时遗留未来时间）与容量上限淘汰后精确收敛；
//  2. 两个实例共用同一 IP 时共享 geoip_cache；清理缓存导致缺失后，两实例的流量统计行完整保留；
//  3. SQLite 写锁被独立事务占住时，传入带超时的 ctx 调用 SaveGeoIPCacheBatch / PruneGeoIPCache 会在释放写锁前取消退出。
func TestGeoIPSQLiteBatchPruneSharedIPAndStatsIntegrity(t *testing.T) {
	t.Parallel()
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

	// 1. 预置 5 条已过期缓存（40 天前）和 1 条边界缓存（正好 30 天前）+ 1 条异常未来时间缓存（+12h），
	//    再通过单次批量写入覆盖 6 个 RFC 5737 地址的重复更新并执行 PruneGeoIPCache(maxEntries=4)。
	oldTime := curNow.Add(-40 * 24 * time.Hour)
	// 后续 2 轮 × 6 个 IP 将时钟推进 12s，使 boundaryTime 恰好落在 PruneGeoIPCache 时的 30 天边界上并保留。
	boundaryTime := curNow.Add(-30*24*time.Hour + 12*time.Second)
	seedEntries := make([]geoip.CacheEntry, 0, 7)
	for i := 1; i <= 5; i++ {
		seedEntries = append(seedEntries, geoip.CacheEntry{
			IP:        fmt.Sprintf("203.0.113.%d", i),
			Location:  &geoip.Location{Country: "DE", CountryName: "Germany", City: "Old", ASN: "AS64501", ASName: "OldOrg"},
			QueriedAt: oldTime,
		})
	}
	seedEntries = append(seedEntries,
		geoip.CacheEntry{
			IP:        "203.0.113.100",
			Location:  &geoip.Location{Country: "GB", CountryName: "United Kingdom", City: "Boundary", ASN: "AS64502", ASName: "BoundaryOrg"},
			QueriedAt: boundaryTime,
		},
		geoip.CacheEntry{
			IP:        "203.0.113.200",
			Location:  &geoip.Location{Country: "AU", CountryName: "Australia", City: "FutureSkew", ASN: "AS64503", ASName: "FutureOrg"},
			QueriedAt: curNow.Add(12 * time.Hour),
		},
	)
	if err := db.SaveGeoIPCacheBatch(ctx, seedEntries); err != nil {
		t.Fatalf("seed geoip_cache: %v", err)
	}

	batchEntries := make([]geoip.CacheEntry, 0, 12)
	for round := 0; round < 2; round++ {
		for i := 1; i <= 6; i++ {
			clockMu.Lock()
			curNow = curNow.Add(time.Second)
			ts := curNow
			clockMu.Unlock()
			batchEntries = append(batchEntries, geoip.CacheEntry{
				IP:        fmt.Sprintf("192.0.2.%d", i),
				Location:  &geoip.Location{Country: "US", CountryName: "United States", City: fmt.Sprintf("Round-%d", round), ASN: "AS64520", ASName: "Example Backbone"},
				QueriedAt: ts,
			})
		}
	}
	if err := db.SaveGeoIPCacheBatch(ctx, batchEntries); err != nil {
		t.Fatalf("SaveGeoIPCacheBatch: %v", err)
	}

	expDel, evictDel, err := db.PruneGeoIPCache(ctx, curNow.Add(-30*24*time.Hour), 4)
	if err != nil {
		t.Fatalf("PruneGeoIPCache: %v", err)
	}
	// 5 条 40 天前过期 + 1 条 12 小时未来异常时间 = 6 条过期清理；剩余 7 条按最旧淘汰 3 条收敛至 4 条。
	if expDel != 6 || evictDel != 3 {
		t.Fatalf("PruneGeoIPCache = (expired=%d, evicted=%d), want (6, 3)", expDel, evictDel)
	}
	var cacheRows int
	if err := db.ReadDB().QueryRow(`SELECT COUNT(*) FROM geoip_cache`).Scan(&cacheRows); err != nil {
		t.Fatal(err)
	}
	if cacheRows != 4 {
		t.Fatalf("expected exactly 4 geoip_cache entries after prune, got %d", cacheRows)
	}
	if latest, err := db.GetGeoIPCache(ctx, "192.0.2.6"); err != nil || latest == nil || latest.City != "Round-1" {
		t.Fatalf("expected deduplicated newest batch entry retained, got %+v err=%v", latest, err)
	}

	// 2. 两个实例共用同一 RFC 5737 IP：写入共享缓存并校验两实例查询均能通过 LEFT JOIN 获得归属信息，
	//    随后清理 geoip_cache 制造缓存缺失，校验两实例流量统计行完整保留。
	const sharedIP = "198.51.100.77"
	w := writer.New(db, nowFn)
	defer w.Close()
	for _, inst := range []string{"inst-one", "inst-two"} {
		if err := w.WriteTrafficBatch(ctx, inst, []writer.TrafficUpdate{{
			Domain:      "shared.example.com",
			IP:          sharedIP,
			Chain:       "NodeA > Proxy",
			Chains:      []string{"NodeA", "Proxy"},
			Rule:        "RULE-SET",
			RulePayload: "Apps",
			Upload:      1234,
			Download:    5678,
			SourceIP:    "192.168.1.20",
			TimestampMS: nowFn().UnixMilli(),
		}}); err != nil {
			t.Fatalf("write traffic for %s: %v", inst, err)
		}
	}
	if err := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{{
		IP:        sharedIP,
		Location:  &geoip.Location{Country: "JP", CountryName: "Japan", City: "Tokyo", ASN: "AS64577", ASName: "Shared ISP"},
		QueriedAt: nowFn().Add(-35 * 24 * time.Hour),
	}}); err != nil {
		t.Fatal(err)
	}

	repo := query.NewRepository(db, nowFn)
	for _, inst := range []string{"inst-one", "inst-two"} {
		page, err := repo.GetIPStatsPaginated(ctx, inst, realtime.PageOptions{Limit: 10}, "", "")
		if err != nil {
			t.Fatalf("GetIPStatsPaginated(%s) before prune: %v", inst, err)
		}
		if len(page.Data) != 1 || page.Data[0].IP != sharedIP || page.Data[0].ASN != "AS64577" || page.Data[0].GeoIP == nil || page.Data[0].GeoIP.CountryCode != "JP" {
			t.Fatalf("expected shared geoip_cache hit for %s, got %+v", inst, page.Data)
		}
	}

	expShared, _, err := db.PruneGeoIPCache(ctx, nowFn().Add(-30*24*time.Hour), 100000)
	if err != nil || expShared < 1 {
		t.Fatalf("expected sharedIP cache row expired and pruned, expShared=%d err=%v", expShared, err)
	}

	for _, inst := range []string{"inst-one", "inst-two"} {
		page, err := repo.GetIPStatsPaginated(ctx, inst, realtime.PageOptions{Limit: 10}, "", "")
		if err != nil {
			t.Fatalf("GetIPStatsPaginated(%s) after prune: %v", inst, err)
		}
		if len(page.Data) != 1 || page.Data[0].IP != sharedIP || page.Data[0].TotalUpload != 1234 || page.Data[0].TotalDownload != 5678 || page.Data[0].TotalConnections != 1 {
			t.Fatalf("traffic stats lost or corrupted after geoip_cache prune for %s: %+v", inst, page.Data)
		}
		if page.Data[0].GeoIP != nil {
			t.Fatalf("expected nil GeoIP on cache miss for %s, got %+v", inst, page.Data)
		}
	}

	// 3. 验证写锁等待支持 ctx 取消：在独立事务占住写锁期间，带超时的写请求必须在释放锁前返回 context.DeadlineExceeded。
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

	waitCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	saveErr := db.SaveGeoIPCacheBatch(waitCtx, []geoip.CacheEntry{{
		IP:        "198.51.100.88",
		Location:  &geoip.Location{Country: "US"},
		QueriedAt: nowFn(),
	}})
	if saveErr == nil || waitCtx.Err() == nil {
		close(releaseLock)
		t.Fatalf("expected SaveGeoIPCacheBatch to abort on ctx timeout while write lock held, got %v", saveErr)
	}

	close(releaseLock)
	if err := <-holderDone; err != nil {
		t.Fatalf("lock holder tx failed: %v", err)
	}
}

// TestGeoIPBatchSamplesCutoffAfterAcquiringSQLiteWriteLock 验证等待 SQLite 写入口期间发生正向或反向校时时，
// SaveGeoIPCacheBatch 的批内去重与 SQL 条件更新使用在真正取得写权限后采样的同一参考时刻，
// 且 PruneGeoIPCache 的异常未来时间清理同样在获写锁后采样参考时刻。
func TestGeoIPBatchSamplesCutoffAfterAcquiringSQLiteWriteLock(t *testing.T) {
	t.Parallel()
	t.Run("forward_clock_step_while_waiting_accepts_newly_valid_entry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx := context.Background()
			var clockMu sync.Mutex
			curNow := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
			nowFn := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return curNow
			}
			setNow := func(ts time.Time) {
				clockMu.Lock()
				curNow = ts
				clockMu.Unlock()
			}

			db, err := storage.OpenWithClock(":memory:", nowFn)
			if err != nil {
				t.Fatalf("open memory traffic.db: %v", err)
			}
			defer db.Close()

			t1200 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
			t1202 := time.Date(2026, 12, 19, 12, 2, 0, 0, time.UTC)
			if err := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
				{IP: "203.0.113.10", Location: &geoip.Location{Country: "JP", City: "Tokyo"}, QueriedAt: t1200},
				{IP: "203.0.113.11", Location: &geoip.Location{Country: "JP", City: "Osaka"}, QueriedAt: t1200},
			}); err != nil {
				t.Fatalf("seed JP: %v", err)
			}

			// 占住写锁，使待测批次确定性阻塞在写入口等待。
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

			saveDone := make(chan error, 1)
			go func() {
				// 此时时钟仍为 12:00；包含单条 12:02 DE 与同批冲突 (12:00 JP vs 12:02 DE)。
				saveDone <- db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
					{IP: "203.0.113.10", Location: &geoip.Location{Country: "DE", City: "Berlin"}, QueriedAt: t1202},
					{IP: "203.0.113.11", Location: &geoip.Location{Country: "JP", City: "OldDup"}, QueriedAt: t1200},
					{IP: "203.0.113.11", Location: &geoip.Location{Country: "DE", City: "Munich"}, QueriedAt: t1202},
				})
			}()
			synctest.Wait()

			// 在等待写锁期间时钟正向校正至 12:02，再放行写锁。
			setNow(t1202)
			close(releaseLock)

			if err := <-holderDone; err != nil {
				t.Fatalf("lock holder failed: %v", err)
			}
			if err := <-saveDone; err != nil {
				t.Fatalf("SaveGeoIPCacheBatch failed: %v", err)
			}

			for _, ip := range []string{"203.0.113.10", "203.0.113.11"} {
				got, err := db.GetGeoIPCache(ctx, ip)
				if err != nil {
					t.Fatalf("GetGeoIPCache(%s): %v", ip, err)
				}
				if got == nil || got.Country != "DE" {
					t.Fatalf("expected %s updated to DE after forward clock correction during lock wait, got %+v", ip, got)
				}
			}
		})
	})

	t.Run("backward_clock_step_while_waiting_rejects_future_skewed_entry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx := context.Background()
			var clockMu sync.Mutex
			t1200 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
			t1205 := time.Date(2026, 12, 19, 12, 5, 0, 0, time.UTC)
			curNow := t1200
			nowFn := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return curNow
			}
			setNow := func(ts time.Time) {
				clockMu.Lock()
				curNow = ts
				clockMu.Unlock()
			}

			db, err := storage.OpenWithClock(":memory:", nowFn)
			if err != nil {
				t.Fatalf("open memory traffic.db: %v", err)
			}
			defer db.Close()

			if err := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
				{IP: "198.51.100.20", Location: &geoip.Location{Country: "US", City: "Valid"}, QueriedAt: t1200},
				{IP: "198.51.100.21", Location: &geoip.Location{Country: "US", City: "Valid2"}, QueriedAt: t1200},
			}); err != nil {
				t.Fatalf("seed US: %v", err)
			}

			// 模拟批次进入时时钟偏快为 12:05。
			setNow(t1205)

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

			saveDone := make(chan error, 1)
			go func() {
				saveDone <- db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
					{IP: "198.51.100.20", Location: &geoip.Location{Country: "FR", City: "FutureSkew"}, QueriedAt: t1205},
					{IP: "198.51.100.21", Location: &geoip.Location{Country: "FR", City: "FutureSkew2"}, QueriedAt: t1205},
					{IP: "198.51.100.21", Location: &geoip.Location{Country: "GB", City: "ValidNew"}, QueriedAt: t1200},
				})
			}()
			synctest.Wait()

			// 等待写锁期间时钟反向回拨至真实时间 12:00，再放行写锁。
			setNow(t1200)
			close(releaseLock)

			if err := <-holderDone; err != nil {
				t.Fatalf("lock holder failed: %v", err)
			}
			if err := <-saveDone; err != nil {
				t.Fatalf("SaveGeoIPCacheBatch failed: %v", err)
			}

			got20, err := db.GetGeoIPCache(ctx, "198.51.100.20")
			if err != nil || got20 == nil || got20.Country != "US" {
				t.Fatalf("expected 198.51.100.20 to preserve valid US against future-skewed FR after backward step, got %+v err=%v", got20, err)
			}
			got21, err := db.GetGeoIPCache(ctx, "198.51.100.21")
			if err != nil || got21 == nil || got21.Country != "GB" {
				t.Fatalf("expected 198.51.100.21 to select valid GB over future-skewed FR in batch after backward step, got %+v err=%v", got21, err)
			}
		})
	})

	t.Run("prune_future_cutoff_sampled_at_write_lock", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx := context.Background()
			var clockMu sync.Mutex
			t1200 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
			t1202 := time.Date(2026, 12, 19, 12, 2, 0, 0, time.UTC)
			curNow := t1202
			nowFn := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return curNow
			}
			setNow := func(ts time.Time) {
				clockMu.Lock()
				curNow = ts
				clockMu.Unlock()
			}

			db, err := storage.OpenWithClock(":memory:", nowFn)
			if err != nil {
				t.Fatalf("open memory traffic.db: %v", err)
			}
			defer db.Close()

			if err := db.SaveGeoIPCacheBatch(ctx, []geoip.CacheEntry{
				{IP: "192.0.2.55", Location: &geoip.Location{Country: "NL"}, QueriedAt: t1202},
			}); err != nil {
				t.Fatalf("seed NL: %v", err)
			}

			setNow(t1200)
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

			type pruneOut struct {
				exp int64
				err error
			}
			pruneDone := make(chan pruneOut, 1)
			go func() {
				exp, _, pErr := db.PruneGeoIPCache(ctx, t1200.Add(-30*24*time.Hour), 100)
				pruneDone <- pruneOut{exp: exp, err: pErr}
			}()
			synctest.Wait()

			// Prune 等待写锁期间时钟推进至 12:02，12:02 记录届时处于合法窗口不得被误删。
			setNow(t1202)
			close(releaseLock)

			if err := <-holderDone; err != nil {
				t.Fatalf("lock holder failed: %v", err)
			}
			out := <-pruneDone
			if out.err != nil {
				t.Fatalf("PruneGeoIPCache failed: %v", out.err)
			}
			if out.exp != 0 {
				t.Fatalf("expected 0 rows pruned after forward step to 12:02, got %d", out.exp)
			}
			got, err := db.GetGeoIPCache(ctx, "192.0.2.55")
			if err != nil || got == nil || got.Country != "NL" {
				t.Fatalf("expected 192.0.2.55 NL preserved, got %+v err=%v", got, err)
			}
		})
	})
}
