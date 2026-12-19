// Ported in part from foru17/neko-master@a45e01de4f78 (MIT License):
// apps/collector/src/modules/geo/geo.service.ts
package geoip

import (
	"container/list"
	"context"
	"strings"
	"time"
)

type unknownCacheEntry struct {
	ip        string
	loc       *Location
	expiresAt time.Time
	elem      *list.Element
}

func (s *Service) saveCaches(ctx context.Context, ip string, loc *Location) {
	if loc == nil {
		return
	}
	if !isUnknownCountry(loc) {
		s.clearFailed(ip)
		s.deleteUnknownCache(ip)
	}
	s.putMemCache(ip, loc)
	if s.batchCache != nil {
		s.enqueuePersist(ip, loc)
		return
	}
	if s.cache != nil {
		if err := s.cache.SaveGeoIPCache(ctx, ip, loc); err != nil {
			s.logger.Warn("failed to persist geoip cache", "error", err)
		}
	}
}

// enqueuePersist 将可重建的 GeoIP 持久缓存写入按 IP 合并到有界缓冲，绝不阻塞采集热路径。
// 若底层写库持续失败或慢写导致缓冲满，按 FIFO 丢弃最旧待落盘项并节流记录告警。
func (s *Service) enqueuePersist(ip string, loc *Location) {
	s.enqueuePersistWithTime(ip, loc, time.Time{})
}

func (s *Service) enqueuePersistWithTime(ip string, loc *Location, queriedAt time.Time) {
	if ip == "" || loc == nil {
		return
	}
	cp := *loc

	s.persistMu.Lock()
	if s.persistClosed {
		s.persistMu.Unlock()
		return
	}
	// 在持锁临界区内读取统一参考时钟，确保队列新旧分类与到达顺序严格一致，
	// 避免锁前读取时间戳引发异常未来条目在时钟回调后反向覆盖当前有效条目。
	refNow := s.now().UTC()
	ts := queriedAt.UTC()
	if queriedAt.IsZero() {
		ts = refNow
	}
	if existing, ok := s.persistPending[ip]; ok {
		if ShouldReplaceCacheTimestamp(existing.QueriedAt, ts, refNow) {
			s.persistPending[ip] = CacheEntry{IP: ip, Location: &cp, QueriedAt: ts}
		}
		s.persistMu.Unlock()
		return
	}

	var shouldLogDrop bool
	var droppedTotal uint64
	if len(s.persistPending) >= s.persistMaxPending && len(s.persistOrder) > 0 {
		oldest := s.persistOrder[0]
		s.persistOrder[0] = ""
		s.persistOrder = s.persistOrder[1:]
		delete(s.persistPending, oldest)
		if cap(s.persistOrder) > 64 && len(s.persistOrder)*2 < cap(s.persistOrder) {
			compacted := make([]string, len(s.persistOrder))
			copy(compacted, s.persistOrder)
			s.persistOrder = compacted
		}
		s.persistDropped++
		droppedTotal = s.persistDropped
		if s.persistLastDropLog.IsZero() || refNow.Sub(s.persistLastDropLog) >= 10*time.Second || droppedTotal == 1 {
			s.persistLastDropLog = refNow
			shouldLogDrop = true
		}
	}

	s.persistOrder = append(s.persistOrder, ip)
	s.persistPending[ip] = CacheEntry{IP: ip, Location: &cp, QueriedAt: ts}
	s.persistMu.Unlock()

	if shouldLogDrop {
		s.logger.Warn("geoip cache persist buffer full; dropping oldest rebuildable cache entry",
			"max_pending", s.persistMaxPending,
			"dropped_total", droppedTotal,
		)
	}

	select {
	case s.persistWake <- struct{}{}:
	default:
	}
}

func (s *Service) popPersistBatch(max int) (batch []CacheEntry, remaining int) {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()

	if len(s.persistOrder) == 0 {
		return nil, 0
	}
	n := len(s.persistOrder)
	if n > max {
		n = max
	}
	batch = make([]CacheEntry, 0, n)
	for i := 0; i < n; i++ {
		ip := s.persistOrder[i]
		s.persistOrder[i] = ""
		if ent, ok := s.persistPending[ip]; ok {
			delete(s.persistPending, ip)
			batch = append(batch, ent)
		}
	}
	s.persistOrder = s.persistOrder[n:]
	if len(s.persistOrder) == 0 {
		s.persistOrder = nil
	} else if cap(s.persistOrder) > 64 && len(s.persistOrder)*2 < cap(s.persistOrder) {
		compacted := make([]string, len(s.persistOrder))
		copy(compacted, s.persistOrder)
		s.persistOrder = compacted
	}
	return batch, len(s.persistOrder)
}

func (s *Service) pendingPersistCount() int {
	s.persistMu.Lock()
	n := len(s.persistOrder)
	s.persistMu.Unlock()
	return n
}

func (s *Service) flushPersistBatch(ctx context.Context, batch []CacheEntry, persistedSincePrune *int) {
	if len(batch) == 0 {
		return
	}
	writeCtx, cancel := context.WithTimeout(ctx, s.persistWriteTimeout)
	err := s.batchCache.SaveGeoIPCacheBatch(writeCtx, batch)
	cancel()
	if err != nil {
		// geoip_cache 为可重建缓存：单批落盘失败后告警并丢弃该批，不无限重试以免积压阻塞。
		s.logger.Warn("failed to persist geoip cache batch", "batch_size", len(batch), "error", err)
		return
	}
	*persistedSincePrune += len(batch)
	if s.prunableCache != nil && s.persistPruneEveryWrites > 0 && *persistedSincePrune >= s.persistPruneEveryWrites {
		*persistedSincePrune = 0
		pruneCtx, pruneCancel := context.WithTimeout(ctx, s.persistWriteTimeout)
		if _, _, pErr := s.PruneDiskCache(pruneCtx); pErr != nil && pruneCtx.Err() == nil {
			s.logger.Warn("failed to prune geoip disk cache on batch boundary", "error", pErr)
		}
		pruneCancel()
	}
}

func (s *Service) runPersistWorker() {
	defer s.persistWG.Done()

	var (
		timer               *time.Timer
		timerC              <-chan time.Time
		persistedSincePrune int
	)
	stopTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timerC = nil
	}
	armTimer := func() {
		if timerC != nil {
			return
		}
		if timer == nil {
			timer = time.NewTimer(s.persistFlushInterval)
		} else {
			timer.Reset(s.persistFlushInterval)
		}
		timerC = timer.C
	}
	defer stopTimer()

	drainOnStop := func() {
		stopTimer()
		drainCtx, cancel := context.WithTimeout(s.persistCtx, s.persistCloseTimeout)
		for drainCtx.Err() == nil {
			batch, _ := s.popPersistBatch(s.persistBatchSize)
			if len(batch) == 0 {
				break
			}
			s.flushPersistBatch(drainCtx, batch, &persistedSincePrune)
		}
		if rem := s.pendingPersistCount(); rem > 0 {
			s.logger.Warn("geoip cache persist drain timed out on close; dropping remaining rebuildable entries", "remaining", rem)
		}
		cancel()
	}

	for {
		select {
		case <-s.persistStopCh:
			drainOnStop()
			return

		case <-s.persistWake:
			for s.pendingPersistCount() >= s.persistBatchSize {
				select {
				case <-s.persistStopCh:
					drainOnStop()
					return
				default:
				}
				batch, _ := s.popPersistBatch(s.persistBatchSize)
				if len(batch) == 0 {
					break
				}
				s.flushPersistBatch(s.persistCtx, batch, &persistedSincePrune)
			}
			if s.pendingPersistCount() > 0 {
				armTimer()
			} else {
				stopTimer()
			}

		case <-timerC:
			timerC = nil
			toDrain := s.pendingPersistCount()
			maxChunks := (toDrain + s.persistBatchSize - 1) / s.persistBatchSize
			for i := 0; i < maxChunks; i++ {
				select {
				case <-s.persistStopCh:
					drainOnStop()
					return
				default:
				}
				batch, _ := s.popPersistBatch(s.persistBatchSize)
				if len(batch) == 0 {
					break
				}
				s.flushPersistBatch(s.persistCtx, batch, &persistedSincePrune)
			}
			if s.pendingPersistCount() > 0 {
				armTimer()
			}
		}
	}
}

func (s *Service) getMemCache(ip string) *Location {
	s.memMu.Lock()
	defer s.memMu.Unlock()
	loc := s.memCache[ip]
	if loc == nil {
		return nil
	}
	cp := *loc
	return &cp
}

func (s *Service) putMemCache(ip string, loc *Location) {
	if loc == nil {
		return
	}
	cp := *loc
	s.memMu.Lock()
	defer s.memMu.Unlock()
	if _, exists := s.memCache[ip]; !exists {
		s.memOrder = append(s.memOrder, ip)
	}
	s.memCache[ip] = &cp

	popped := false
	for len(s.memCache) > s.memCacheMax && len(s.memOrder) > 0 {
		oldest := s.memOrder[0]
		s.memOrder[0] = ""
		s.memOrder = s.memOrder[1:]
		popped = true
		delete(s.memCache, oldest)
	}
	if popped {
		if len(s.memOrder) == 0 {
			s.memOrder = nil
		} else if cap(s.memOrder) > 64 && len(s.memOrder)*2 < cap(s.memOrder) {
			compacted := make([]string, len(s.memOrder))
			copy(compacted, s.memOrder)
			s.memOrder = compacted
		}
	}
}

func mergeFallbackLocationFields(primary, fallback *Location) *Location {
	if primary == nil {
		if fallback == nil {
			return nil
		}
		cp := *fallback
		return &cp
	}
	out := *primary
	if fallback == nil {
		return &out
	}
	if out.City == "" {
		out.City = fallback.City
	}
	if out.ASN == "" {
		out.ASN = fallback.ASN
	}
	if out.ASName == "" {
		out.ASName = fallback.ASName
	}
	if out.ASDomain == "" {
		out.ASDomain = fallback.ASDomain
	}
	if (out.Continent == "" || out.Continent == "Unknown") && fallback.Continent != "" && fallback.Continent != "Unknown" {
		out.Continent = fallback.Continent
	}
	if (out.ContinentName == "" || out.ContinentName == "Unknown") && fallback.ContinentName != "" && fallback.ContinentName != "Unknown" {
		out.ContinentName = fallback.ContinentName
	}
	return &out
}

func (s *Service) removeUnknownLocked(ip string) {
	ent, ok := s.unknownCache[ip]
	if !ok {
		return
	}
	if ent.elem != nil && s.unknownOrder != nil {
		s.unknownOrder.Remove(ent.elem)
		ent.elem = nil
	}
	delete(s.unknownCache, ip)
}

func (s *Service) getUnknownCache(ip string) *Location {
	now := s.now()
	s.memMu.Lock()
	defer s.memMu.Unlock()
	ent, ok := s.unknownCache[ip]
	if !ok || ent == nil || ent.loc == nil {
		return nil
	}
	if !now.Before(ent.expiresAt) {
		s.removeUnknownLocked(ip)
		return nil
	}
	cp := *ent.loc
	return &cp
}

func (s *Service) putUnknownCache(ip string, loc *Location) {
	if loc == nil {
		return
	}
	cp := *loc
	exp := s.now().Add(s.unknownCacheTTL)
	s.memMu.Lock()
	defer s.memMu.Unlock()
	if s.unknownOrder == nil {
		s.unknownOrder = list.New()
	}
	if ent, exists := s.unknownCache[ip]; exists && ent != nil {
		ent.loc = &cp
		ent.expiresAt = exp
		if ent.elem != nil {
			s.unknownOrder.MoveToBack(ent.elem)
		} else {
			ent.elem = s.unknownOrder.PushBack(ent)
		}
	} else {
		ent = &unknownCacheEntry{
			ip:        ip,
			loc:       &cp,
			expiresAt: exp,
		}
		ent.elem = s.unknownOrder.PushBack(ent)
		s.unknownCache[ip] = ent
	}

	for len(s.unknownCache) > s.memCacheMax && s.unknownOrder.Len() > 0 {
		front := s.unknownOrder.Front()
		if front == nil {
			break
		}
		s.unknownOrder.Remove(front)
		if oldest, ok := front.Value.(*unknownCacheEntry); ok && oldest != nil {
			oldest.elem = nil
			delete(s.unknownCache, oldest.ip)
		}
	}
}

func (s *Service) deleteUnknownCache(ip string) {
	s.memMu.Lock()
	s.removeUnknownLocked(ip)
	s.memMu.Unlock()
}

func (s *Service) purgeUnknownFromMemCache() {
	s.memMu.Lock()
	defer s.memMu.Unlock()
	s.unknownCache = make(map[string]*unknownCacheEntry)
	if s.unknownOrder != nil {
		s.unknownOrder.Init()
	} else {
		s.unknownOrder = list.New()
	}
	prevLen := len(s.memOrder)
	kept := s.memOrder[:0]
	for _, ip := range s.memOrder {
		loc := s.memCache[ip]
		if loc == nil || isUnknownCountry(loc) {
			delete(s.memCache, ip)
			continue
		}
		kept = append(kept, ip)
	}
	for i := len(kept); i < prevLen; i++ {
		s.memOrder[i] = ""
	}
	if len(kept) == 0 {
		s.memOrder = nil
	} else if cap(kept) > 64 && len(kept)*2 < cap(kept) {
		compacted := make([]string, len(kept))
		copy(compacted, kept)
		s.memOrder = compacted
	} else {
		s.memOrder = kept
	}
}

func (s *Service) isInFailCooldown(ip string) bool {
	s.memMu.Lock()
	defer s.memMu.Unlock()
	failedAt, ok := s.failedIPs[ip]
	if !ok {
		return false
	}
	return s.now().Sub(failedAt) < s.failCooldown
}

func (s *Service) markFailed(ip string) {
	s.memMu.Lock()
	s.failedIPs[ip] = s.now()
	s.memMu.Unlock()
}

func (s *Service) clearFailed(ip string) {
	s.memMu.Lock()
	delete(s.failedIPs, ip)
	s.memMu.Unlock()
}

func (s *Service) maybeCleanupFailedIPs() {
	now := s.now()
	s.memMu.Lock()
	defer s.memMu.Unlock()
	if now.Sub(s.lastFailGC) < failedCleanupPeriod {
		return
	}
	s.lastFailGC = now
	for ip, failedAt := range s.failedIPs {
		if now.Sub(failedAt) >= s.failCooldown {
			delete(s.failedIPs, ip)
		}
	}
	for ip, ent := range s.unknownCache {
		if ent == nil || !now.Before(ent.expiresAt) {
			s.removeUnknownLocked(ip)
		}
	}
}

func isUnknownCountry(loc *Location) bool {
	if loc == nil {
		return true
	}
	c := strings.TrimSpace(loc.Country)
	return c == "" || strings.EqualFold(c, "unknown")
}
