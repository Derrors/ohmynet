package traffic

import (
	"container/heap"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (p *faviconProxy) readDiskCache(provider, domain string, expectedGen uint64) (*FaviconResult, bool) {
	if p.cacheDir == "" {
		return nil, false
	}
	stem := faviconCacheStem(provider, domain)
	binPath := filepath.Join(p.cacheDir, stem+".bin")
	metaPath := filepath.Join(p.cacheDir, stem+".meta")

	// 0. 快速检查是否存在未完成的待清理状态或首次启动标记；常态已核验且无待清理时完全走并发 RLock。
	//    若正处于持久失败后的有界重试退避期内，直接拒绝旧缓存命中且不触发目录扫描。
	p.diskMu.RLock()
	pending := p.clearPending || p.clearMarkerUnverified || p.clearConfirmPending || p.ClearIntentPending() || p.ClearPending()
	needClearCheck := !p.clearMarkerChecked || pending
	if !needClearCheck {
		if !p.canAccessDiskGenLocked(expectedGen) {
			p.diskMu.RUnlock()
			return nil, false
		}
		res, expired, ok := p.readDiskFilesLocked(provider, binPath, metaPath)
		validGen := p.canAccessDiskGenLocked(expectedGen)
		p.diskMu.RUnlock()
		if !validGen {
			return nil, false
		}
		if ok {
			return res, true
		}
		if !expired {
			return nil, false
		}
		return p.handleExpiredReadDiskCache(provider, stem, binPath, metaPath, expectedGen)
	}
	if p.inClearRetryBackoffLocked() {
		p.diskMu.RUnlock()
		return nil, false
	}
	p.diskMu.RUnlock()

	// 1. 慢路径：首次启动核验 .clear-pending 标记，或在退避期满后合并重试完成待清理/持久确认；
	//    待清理或待确认期间绝不命中任何旧文件。
	var confirmTok clearConfirmToken
	p.diskMu.Lock()
	p.absorbPendingDisableLocked()
	if (!p.clearMarkerChecked || p.clearPending || p.clearConfirmPending) && p.inClearRetryBackoffLocked() {
		p.diskMu.Unlock()
		return nil, false
	}
	if !p.checkClearMarkerLocked() {
		p.recordClearFailureLocked()
		p.ensureClearRetryWorkerLocked()
		p.diskMu.Unlock()
		return nil, false
	}
	if p.clearPending {
		outcome, clearedNow, tok, _ := p.completePendingClearLocked()
		p.diskMu.Unlock()
		if outcome == physicalClearDone && clearedNow && tok.valid() {
			_, _ = p.runClearConfirm(tok)
		}
		return nil, false
	}
	if p.clearConfirmPending {
		confirmTok = clearConfirmToken{
			confirmGen:  p.clearConfirmGen,
			intentEpoch: p.clearConfirmIntentEpoch,
		}
	}
	p.diskMu.Unlock()

	if confirmTok.valid() {
		if _, err := p.runClearConfirm(confirmTok); err != nil {
			return nil, false
		}
	}

	// 标记已核验且无待清理/待确认，回落至常规并发读路径。
	p.diskMu.RLock()
	if !p.canAccessDiskGenLocked(expectedGen) {
		p.diskMu.RUnlock()
		return nil, false
	}
	res, expired, ok := p.readDiskFilesLocked(provider, binPath, metaPath)
	validGen := p.canAccessDiskGenLocked(expectedGen)
	p.diskMu.RUnlock()
	if !validGen {
		return nil, false
	}
	if ok {
		return res, true
	}
	if !expired {
		return nil, false
	}
	return p.handleExpiredReadDiskCache(provider, stem, binPath, metaPath, expectedGen)
}

func (p *faviconProxy) handleExpiredReadDiskCache(provider, stem, binPath, metaPath string, expectedGen uint64) (*FaviconResult, bool) {
	if hook := p.beforeExpireDeleteHook; hook != nil {
		hook()
	}

	// 从读切换到删除必须重新核验：读前与读后均执行统一代次/清理状态门控，
	// 防止并发刷新文件在二次读取期间遇到停用/清空却仍作为旧请求命中交付或误删。
	p.diskMu.Lock()
	defer p.diskMu.Unlock()
	if !p.canAccessDiskGenLocked(expectedGen) {
		return nil, false
	}
	freshRes, stillExpired, freshOK := p.readDiskFilesLocked(provider, binPath, metaPath)
	if !p.canAccessDiskGenLocked(expectedGen) {
		return nil, false
	}
	if freshOK {
		return freshRes, true
	}
	if !stillExpired {
		return nil, false
	}
	if p.removeCachePairLocked(stem) {
		if p.ledgerLoaded {
			p.removeLedgerEntryLocked(stem)
		}
	} else {
		p.ledgerLoaded = false
	}
	return nil, false
}

func (p *faviconProxy) readDiskFilesLocked(provider, binPath, metaPath string) (res *FaviconResult, expired bool, ok bool) {
	rawMeta, err := p.readFileFn(metaPath)
	if err != nil {
		return nil, false, false
	}
	var meta faviconCacheMeta
	if err := json.Unmarshal(rawMeta, &meta); err != nil {
		return nil, false, false
	}
	cachedAt := time.Unix(meta.CachedAt, 0)
	if p.now().Sub(cachedAt) > p.cacheTTL {
		return nil, true, false
	}
	if !isAllowedFaviconContentType(meta.ContentType) {
		return nil, false, false
	}
	data, err := p.readFileFn(binPath)
	if err != nil || len(data) == 0 || len(data) > faviconMaxBodyBytes {
		return nil, false, false
	}
	return &FaviconResult{
		Data:        data,
		ContentType: meta.ContentType,
		Provider:    provider,
		FromCache:   true,
	}, false, true
}

func (p *faviconProxy) writeDiskCache(provider, domain string, data []byte, contentType string, expectedGen uint64) {
	if p.cacheDir == "" || len(data) == 0 || len(data) > faviconMaxBodyBytes {
		return
	}

	p.diskMu.Lock()
	// 若清空缓存发生在本次请求绑定代次之后，拒绝把旧结果重新发布到磁盘缓存。
	if p.clearGen.Load() != expectedGen {
		p.diskMu.Unlock()
		return
	}
	p.absorbPendingDisableLocked()
	if (p.clearPending || p.clearConfirmPending || !p.clearMarkerChecked) && p.inClearRetryBackoffLocked() {
		p.diskMu.Unlock()
		return
	}
	if err := os.MkdirAll(p.cacheDir, 0o700); err != nil {
		p.diskMu.Unlock()
		return
	}
	// 先核验未完成清理标记；若此前 ClearCache 尚未完成，必须先彻底删除旧缓存文件并完成持久确认再写入新项，
	// 绝不允许把待清理目录降级为普通账本重建并采纳遗留文件，也不得带未确认旧清理意图打开新缓存。
	if !p.checkClearMarkerLocked() {
		p.recordClearFailureLocked()
		p.ensureClearRetryWorkerLocked()
		p.diskMu.Unlock()
		return
	}
	var pendingConfirmTok clearConfirmToken
	if p.clearPending {
		outcome, clearedNow, tok, _ := p.completePendingClearLocked()
		if outcome != physicalClearDone {
			p.diskMu.Unlock()
			return
		}
		if clearedNow && tok.valid() {
			pendingConfirmTok = tok
		}
	} else if p.clearConfirmPending {
		pendingConfirmTok = clearConfirmToken{
			confirmGen:  p.clearConfirmGen,
			intentEpoch: p.clearConfirmIntentEpoch,
		}
	}
	if pendingConfirmTok.valid() {
		p.diskMu.Unlock()
		if _, err := p.runClearConfirm(pendingConfirmTok); err != nil {
			return
		}
		p.diskMu.Lock()
		if !p.canAccessDiskGenLocked(expectedGen) {
			p.diskMu.Unlock()
			return
		}
	}
	// 仅在账本成功重建后才允许落盘写入，避免在目录枚举失败、账本低估或被新清理取代的状态下继续扩张磁盘缓存。
	loaded, ledgerConfirmTok := p.ensureLedgerLoadedLocked()
	if ledgerConfirmTok.valid() {
		p.diskMu.Unlock()
		if _, err := p.runClearConfirm(ledgerConfirmTok); err != nil {
			return
		}
		if !loaded {
			return
		}
		p.diskMu.Lock()
	} else if !loaded {
		p.diskMu.Unlock()
		return
	}
	// 无论是否经过确认 token 路径，最终落盘前均执行同一代次与待清理状态复核。
	if !p.canAccessDiskGenLocked(expectedGen) || !p.ledgerLoaded {
		p.diskMu.Unlock()
		return
	}
	defer p.diskMu.Unlock()

	stem := faviconCacheStem(provider, domain)
	binPath := filepath.Join(p.cacheDir, stem+".bin")
	metaPath := filepath.Join(p.cacheDir, stem+".meta")
	nowSec := p.now().Unix()

	metaBytes, err := json.Marshal(faviconCacheMeta{
		ContentType: contentType,
		CachedAt:    nowSec,
	})
	if err != nil {
		return
	}
	if err := p.atomicWriteFn(binPath, data); err != nil {
		return
	}
	if err := p.atomicWriteFn(metaPath, metaBytes); err != nil {
		// 两文件写入中途失败：尝试清理已写入的 .bin 与可能残留的旧 .meta；
		// 仅当删除成功时才从账本移除，若删除失败则标脏待下次重建，绝不扣掉仍留在磁盘的字节。
		if p.removeCachePairLocked(stem) {
			p.removeLedgerEntryLocked(stem)
		} else {
			p.ledgerLoaded = false
		}
		return
	}

	// 稳态仅对该项做 O(log N) 增量账本与最小堆更新，未到期且未超额时 O(1) 窥视堆顶即返回，
	// 绝不触发全目录 ReadDir、全量 .meta 读取或全账本扫描排序。
	newSize := int64(len(data)) + int64(len(metaBytes))
	p.upsertLedgerEntryLocked(stem, newSize, time.Unix(nowSec, 0))
	p.pruneLedgerLocked()
}

func (p *faviconProxy) resetLedgerLocked() {
	p.ledger = make(map[string]*faviconLedgerEntry)
	p.ledgerHeap = nil
	p.ledgerBytes = 0
}

func (p *faviconProxy) upsertLedgerEntryLocked(stem string, size int64, cachedAt time.Time) {
	if prev, exists := p.ledger[stem]; exists {
		p.ledgerBytes += size - prev.size
		if p.ledgerBytes < 0 {
			p.ledgerBytes = 0
		}
		prev.size = size
		prev.cachedAt = cachedAt
		heap.Fix(&p.ledgerHeap, prev.heapIdx)
		return
	}
	ent := &faviconLedgerEntry{
		stem:     stem,
		size:     size,
		cachedAt: cachedAt,
	}
	p.ledger[stem] = ent
	p.ledgerBytes += size
	heap.Push(&p.ledgerHeap, ent)
}

func (p *faviconProxy) removeLedgerEntryLocked(stem string) {
	if prev, exists := p.ledger[stem]; exists {
		if prev.heapIdx >= 0 && prev.heapIdx < len(p.ledgerHeap) {
			heap.Remove(&p.ledgerHeap, prev.heapIdx)
		}
		p.ledgerBytes -= prev.size
		if p.ledgerBytes < 0 {
			p.ledgerBytes = 0
		}
		delete(p.ledger, stem)
	}
}

func (p *faviconProxy) removeCachePairLocked(stem string) bool {
	binErr := p.removeFileFn(filepath.Join(p.cacheDir, stem+".bin"))
	metaErr := p.removeFileFn(filepath.Join(p.cacheDir, stem+".meta"))
	binGone := binErr == nil || errors.Is(binErr, os.ErrNotExist)
	metaGone := metaErr == nil || errors.Is(metaErr, os.ErrNotExist)
	if binGone && metaGone {
		return true
	}
	p.ledgerRemoveFailures.Add(1)
	p.logger.Warn("failed to remove favicon cache entry; marking ledger for rebuild",
		"stem", stem, "bin_err", binErr, "meta_err", metaErr)
	return false
}

func atomicWriteFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".fav-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// ensureLedgerLoadedLocked 仅在首次写盘或重启/故障恢复时扫描一次目录，清理上次异常中断遗留的临时文件
// 与单边孤儿文件（仅 .bin 或仅 .meta），重建有界磁盘账本与最小堆并按 TTL/容量收敛。
// 仅当目录枚举与基础清理全部成功时才将 ledgerLoaded 置真；失败时保持未加载以便后续自动重试恢复。
func (p *faviconProxy) ensureLedgerLoadedLocked() (loaded bool, tok clearConfirmToken) {
	if !p.checkClearMarkerLocked() {
		return false, clearConfirmToken{}
	}
	if p.clearPending {
		outcome, _, cTok, _ := p.completePendingClearLocked()
		return outcome == physicalClearDone && p.ledgerLoaded, cTok
	}
	if p.clearConfirmPending {
		return false, clearConfirmToken{
			confirmGen:  p.clearConfirmGen,
			intentEpoch: p.clearConfirmIntentEpoch,
		}
	}
	if p.clearIntentEpoch.Load() != p.absorbedIntentEpoch.Load() {
		p.absorbPendingDisableLocked()
		p.syncClearPendingAtomicLocked()
		return false, clearConfirmToken{}
	}
	if p.ledgerLoaded {
		return true, clearConfirmToken{}
	}
	p.resetLedgerLocked()

	entries, err := p.readDirFn(p.cacheDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if p.clearIntentEpoch.Load() != p.absorbedIntentEpoch.Load() {
				p.absorbPendingDisableLocked()
				p.syncClearPendingAtomicLocked()
				return false, clearConfirmToken{}
			}
			p.ledgerLoaded = true
			return true, clearConfirmToken{}
		}
		p.ledgerRecoveryFailures.Add(1)
		p.logger.Warn("failed to scan favicon cache directory; deferring disk cache writes until recovery",
			"error", err)
		return false, clearConfirmToken{}
	}

	type scannedPair struct {
		hasBin   bool
		hasMeta  bool
		binSize  int64
		metaSize int64
		cachedAt time.Time
		valid    bool
	}
	byStem := make(map[string]*scannedPair)
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if name == faviconClearMarkerName {
			// 扫描中意外发现遗留待清理标记：立刻转入待清理流程而非采纳旧文件；
			// 若物理清理被更新关闭意图取代或失败，必须返回 loaded=false。
			p.advanceDiskClearIntentLocked()
			outcome, _, cTok, _ := p.completePendingClearLocked()
			return outcome == physicalClearDone && p.ledgerLoaded, cTok
		}
		if strings.HasPrefix(name, ".fav-") {
			if rErr := p.removeFileFn(filepath.Join(p.cacheDir, name)); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
				p.ledgerRemoveFailures.Add(1)
				p.logger.Warn("failed to remove leftover favicon temp file; deferring ledger load",
					"file", name, "error", rErr)
				return false, clearConfirmToken{}
			}
			continue
		}
		var stem string
		var isBin, isMeta bool
		switch {
		case strings.HasSuffix(name, ".bin"):
			stem = strings.TrimSuffix(name, ".bin")
			isBin = true
		case strings.HasSuffix(name, ".meta"):
			stem = strings.TrimSuffix(name, ".meta")
			isMeta = true
		default:
			continue
		}
		info, infoErr := ent.Info()
		if infoErr != nil {
			if errors.Is(infoErr, os.ErrNotExist) {
				continue
			}
			p.ledgerRecoveryFailures.Add(1)
			p.logger.Warn("failed to stat favicon cache file during ledger rebuild",
				"file", name, "error", infoErr)
			return false, clearConfirmToken{}
		}
		sp := byStem[stem]
		if sp == nil {
			sp = &scannedPair{cachedAt: info.ModTime()}
			byStem[stem] = sp
		}
		if isBin {
			sp.hasBin = true
			sp.binSize = info.Size()
		}
		if isMeta {
			sp.hasMeta = true
			sp.metaSize = info.Size()
			if raw, rErr := p.readFileFn(filepath.Join(p.cacheDir, name)); rErr == nil {
				var m faviconCacheMeta
				if json.Unmarshal(raw, &m) == nil && m.CachedAt > 0 && isAllowedFaviconContentType(m.ContentType) {
					sp.cachedAt = time.Unix(m.CachedAt, 0)
					sp.valid = true
				}
			}
		}
	}

	p.ledgerHeap = make(faviconLedgerHeap, 0, len(byStem))
	for stem, sp := range byStem {
		if !sp.hasBin || !sp.hasMeta || !sp.valid || sp.binSize <= 0 || sp.binSize > faviconMaxBodyBytes {
			// 清理上次中断遗留的单边孤儿文件或损坏元数据；若删除失败则不宣称已加载，防止低估实际磁盘占用。
			if !p.removeCachePairLocked(stem) {
				p.resetLedgerLocked()
				return false, clearConfirmToken{}
			}
			continue
		}
		sz := sp.binSize + sp.metaSize
		ent := &faviconLedgerEntry{
			stem:     stem,
			size:     sz,
			cachedAt: sp.cachedAt,
			heapIdx:  len(p.ledgerHeap),
		}
		p.ledger[stem] = ent
		p.ledgerHeap = append(p.ledgerHeap, ent)
		p.ledgerBytes += sz
	}
	// 扫描与孤儿清理期间若同步发布了新关闭意图，拒绝宣称账本已加载并立刻吸收新代次。
	if p.clearIntentEpoch.Load() != p.absorbedIntentEpoch.Load() {
		p.resetLedgerLocked()
		p.absorbPendingDisableLocked()
		p.syncClearPendingAtomicLocked()
		return false, clearConfirmToken{}
	}
	heap.Init(&p.ledgerHeap)
	p.ledgerLoaded = true
	p.pruneLedgerLocked()
	return p.ledgerLoaded, clearConfirmToken{}
}

// pruneLedgerLocked 基于最小堆执行「先清过期、超限再按 (cachedAt ASC, stem ASC) 确定性淘汰」：
// 常态未到期且未超额时 O(1) 窥视堆顶即返回，不逐项遍历账本；删除文件失败时保留账本字节并标脏触发重建。
func (p *faviconProxy) pruneLedgerLocked() {
	now := p.now()
	for len(p.ledgerHeap) > 0 {
		oldest := p.ledgerHeap[0]
		if now.Sub(oldest.cachedAt) <= p.cacheTTL {
			break
		}
		if !p.removeCachePairLocked(oldest.stem) {
			p.ledgerLoaded = false
			return
		}
		p.removeLedgerEntryLocked(oldest.stem)
	}
	for p.ledgerBytes > p.maxCacheBytes && len(p.ledgerHeap) > 0 {
		oldest := p.ledgerHeap[0]
		if !p.removeCachePairLocked(oldest.stem) {
			p.ledgerLoaded = false
			return
		}
		p.removeLedgerEntryLocked(oldest.stem)
	}
}
