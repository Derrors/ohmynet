package traffic

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

func (p *faviconProxy) syncClearPendingAtomicLocked() {
	p.diskClearIntentAtomic.Store(p.clearPending)
	p.diskClearPendingAtomic.Store(p.clearPending || p.clearMarkerUnverified || p.clearConfirmPending)
}

// advanceDiskClearIntentLocked 在 p.diskMu 写锁下开启新一轮带单调逻辑代次的待清理状态，
// 先发布 diskClearIntentAtomic/diskClearPendingAtomic=true 再写入 absorbedIntentEpoch，
// 确保无锁并发读与任何尚未返回的旧确认绝不误清本轮状态。
func (p *faviconProxy) advanceDiskClearIntentLocked() {
	p.clearPending = true
	p.clearMarkerUnverified = false
	p.clearConfirmPending = false
	p.clearConfirmGen++
	p.clearConfirmIntentEpoch = 0
	p.diskClearIntentAtomic.Store(true)
	p.diskClearPendingAtomic.Store(true)
	cur := p.clearIntentEpoch.Add(1)
	p.absorbedIntentEpoch.Store(cur)
}

func (p *faviconProxy) absorbPendingDisableLocked() {
	curEpoch := p.clearIntentEpoch.Load()
	if curEpoch != p.absorbedIntentEpoch.Load() {
		p.clearPending = true
		p.clearMarkerUnverified = false
		p.clearConfirmPending = false
		p.clearConfirmGen++
		p.clearConfirmIntentEpoch = 0
		p.ledgerLoaded = false
		p.resetLedgerLocked()
		p.diskClearIntentAtomic.Store(true)
		p.diskClearPendingAtomic.Store(true)
		p.absorbedIntentEpoch.Store(curEpoch)
	}
}

func (p *faviconProxy) signalClearWorker() {
	if p.clearRetryCh == nil {
		return
	}
	select {
	case p.clearRetryCh <- struct{}{}:
	default:
	}
}

func (p *faviconProxy) ensureClearRetryWorkerLocked() {
	if p.diskClosed || p.clearWorkerRunning || !p.needsClearRecoveryLocked() {
		return
	}
	// 无磁盘缓存目录时仅允许为待持久确认（clearConfirmPending）拉起确认专用退避协程。
	if p.cacheDir == "" && !p.clearConfirmPending {
		return
	}
	p.clearWorkerRunning = true
	p.wg.Add(1)
	go p.runClearRecoveryLoop()
}

func (p *faviconProxy) runClearRecoveryLoop() {
	defer p.wg.Done()
	for {
		p.diskMu.Lock()
		if p.diskClosed || !p.needsClearRecoveryLocked() {
			p.clearWorkerRunning = false
			p.diskMu.Unlock()
			return
		}
		delay := p.lastClearRetryDelay
		if delay <= 0 {
			delay = p.clearRetryBase
			if delay <= 0 {
				delay = faviconClearRetryInitial
			}
		}
		p.diskMu.Unlock()

		timer := time.NewTimer(delay)
		select {
		case <-p.ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			p.diskMu.Lock()
			p.clearWorkerRunning = false
			p.diskMu.Unlock()
			return
		case <-p.clearRetryCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			continue
		case <-timer.C:
		}

		p.tryRecoverClearStep()
	}
}

// runClearConfirm 在不持有 p.diskMu 的前提下按逻辑代次向持久存储确认旧清理意图已完成清除（零目录扫描）。
// 严格区分「同代确认成功」「因新关闭意图产生而跳过（superseded）」「底层写失败」三种结果：
// 若期间产生新的关闭意图或清理代次推进，旧确认绝不擦除新代待清理状态或发布完成通知。
func (p *faviconProxy) runClearConfirm(tok clearConfirmToken) (confirmedNow bool, err error) {
	if !tok.valid() {
		return false, nil
	}
	if p.confirmClearFn == nil {
		p.diskMu.Lock()
		if p.clearConfirmPending && p.clearConfirmGen == tok.confirmGen &&
			p.clearConfirmIntentEpoch == tok.intentEpoch &&
			p.clearIntentEpoch.Load() == tok.intentEpoch &&
			p.absorbedIntentEpoch.Load() == tok.intentEpoch {
			p.clearConfirmPending = false
			p.syncClearPendingAtomicLocked()
			if !p.needsClearRecoveryLocked() {
				p.clearFailStreak = 0
				p.nextClearRetryAt = time.Time{}
				p.lastClearRetryDelay = 0
				p.signalClearWorker()
				confirmedNow = true
			}
		} else {
			p.absorbPendingDisableLocked()
			p.syncClearPendingAtomicLocked()
		}
		p.diskMu.Unlock()
		return confirmedNow, nil
	}
	confirmCtx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
	defer cancel()
	outcome, confirmErr := p.confirmClearFn(confirmCtx, tok.intentEpoch)
	switch outcome {
	case clearConfirmSuperseded:
		p.diskMu.Lock()
		p.absorbPendingDisableLocked()
		p.syncClearPendingAtomicLocked()
		p.diskMu.Unlock()
		return false, nil
	case clearConfirmFailed:
		p.diskMu.Lock()
		if !p.diskClosed && p.clearConfirmPending && p.clearConfirmGen == tok.confirmGen &&
			p.clearConfirmIntentEpoch == tok.intentEpoch &&
			p.clearIntentEpoch.Load() == tok.intentEpoch &&
			p.absorbedIntentEpoch.Load() == tok.intentEpoch {
			p.recordClearFailureLocked()
			p.ensureClearRetryWorkerLocked()
			p.syncClearPendingAtomicLocked()
		} else {
			p.absorbPendingDisableLocked()
			p.syncClearPendingAtomicLocked()
		}
		p.diskMu.Unlock()
		p.logger.Warn("failed to confirm persisted favicon clear completion; retrying confirmation with backoff", "error", confirmErr)
		return false, confirmErr
	default:
		p.diskMu.Lock()
		if p.clearConfirmPending && p.clearConfirmGen == tok.confirmGen &&
			p.clearConfirmIntentEpoch == tok.intentEpoch &&
			p.clearIntentEpoch.Load() == tok.intentEpoch &&
			p.absorbedIntentEpoch.Load() == tok.intentEpoch {
			p.clearConfirmPending = false
			p.syncClearPendingAtomicLocked()
			if !p.needsClearRecoveryLocked() {
				p.clearFailStreak = 0
				p.nextClearRetryAt = time.Time{}
				p.lastClearRetryDelay = 0
				p.signalClearWorker()
				confirmedNow = true
			}
		} else {
			p.absorbPendingDisableLocked()
			p.syncClearPendingAtomicLocked()
		}
		p.diskMu.Unlock()
		return confirmedNow, nil
	}
}

func (p *faviconProxy) notifyRecoverySettled() {
	if cb := p.onRecoverySettled; cb != nil {
		cb()
	}
	if hook := p.afterRecoverySettledHook; hook != nil {
		hook()
	}
}

func (p *faviconProxy) tryRecoverClearStep() {
	p.diskMu.Lock()
	if p.diskClosed || !p.needsClearRecoveryLocked() {
		p.diskMu.Unlock()
		return
	}
	p.absorbPendingDisableLocked()
	if !p.clearMarkerChecked {
		if err := p.checkClearMarkerErrLocked(); err != nil {
			p.recordClearFailureLocked()
			p.diskMu.Unlock()
			return
		}
	}
	var (
		confirmTok clearConfirmToken
		settledNow bool
	)
	switch {
	case p.clearPending:
		outcome, clearedNow, tok, _ := p.completePendingClearLocked()
		if outcome != physicalClearDone {
			p.diskMu.Unlock()
			return
		}
		if clearedNow && tok.valid() {
			confirmTok = tok
		} else {
			settledNow = !p.needsClearRecoveryLocked()
		}
	case p.clearConfirmPending:
		// 物理目录已清空，仅重试持久确认写，绝不重新扫描目录。
		confirmTok = clearConfirmToken{
			confirmGen:  p.clearConfirmGen,
			intentEpoch: p.clearConfirmIntentEpoch,
		}
	default:
		p.clearMarkerUnverified = false
		p.syncClearPendingAtomicLocked()
		p.clearFailStreak = 0
		p.nextClearRetryAt = time.Time{}
		p.lastClearRetryDelay = 0
		settledNow = !p.needsClearRecoveryLocked()
	}
	p.diskMu.Unlock()

	if confirmTok.valid() {
		confirmed, _ := p.runClearConfirm(confirmTok)
		settledNow = confirmed
	}
	if settledNow {
		p.notifyRecoverySettled()
	}
}

func (p *faviconProxy) markClearPendingLocked() {
	p.advanceDiskClearIntentLocked()
	p.ledgerLoaded = false
	p.resetLedgerLocked()
	p.clearFailStreak = 0
	p.nextClearRetryAt = time.Time{}
	p.lastClearRetryDelay = 0
}

func (p *faviconProxy) MarkClearPending() {
	p.diskMu.Lock()
	p.markClearPendingLocked()
	p.diskMu.Unlock()
}

func (p *faviconProxy) recordClearFailureLocked() {
	p.clearFailStreak++
	shift := p.clearFailStreak - 1
	if shift > 3 {
		shift = 3
	}
	base := p.clearRetryBase
	if base <= 0 {
		base = faviconClearRetryInitial
	}
	maxDelay := p.clearRetryMax
	if maxDelay <= 0 {
		maxDelay = faviconClearRetryMax
	}
	if maxDelay < base {
		maxDelay = base
	}
	delay := base << shift
	if delay > maxDelay {
		delay = maxDelay
	}
	p.lastClearRetryDelay = delay
	p.nextClearRetryAt = p.now().Add(delay)
}

func (p *faviconProxy) inClearRetryBackoffLocked() bool {
	return !p.nextClearRetryAt.IsZero() && p.now().Before(p.nextClearRetryAt)
}

// EnsureClearCompleted 在启用代理前同步确认不存在未完成的待清理、待核验或待持久确认状态（绕过读/写退避窗口立即重试）。
// 若物理清理已成功但持久确认尚未完成，则仅重试持久确认写（绝不重新扫描目录）；
// 任一步骤失败均返回错误、保持 ClearPending()==true 并驱动后台退避恢复，绝不带可生效的旧清理意图打开新缓存。
func (p *faviconProxy) EnsureClearCompleted() error {
	p.diskMu.RLock()
	if p.clearMarkerChecked && !p.clearPending && !p.clearMarkerUnverified && !p.clearConfirmPending && !p.ClearIntentPending() && !p.ClearPending() {
		p.diskMu.RUnlock()
		return nil
	}
	p.diskMu.RUnlock()

	p.diskMu.Lock()
	p.absorbPendingDisableLocked()
	if !p.clearMarkerChecked {
		if err := p.checkClearMarkerErrLocked(); err != nil {
			p.recordClearFailureLocked()
			p.ensureClearRetryWorkerLocked()
			p.diskMu.Unlock()
			return err
		}
	}
	var (
		confirmTok clearConfirmToken
		clearErr   error
	)
	switch {
	case p.clearPending:
		var (
			outcome    physicalClearOutcome
			clearedNow bool
		)
		outcome, clearedNow, confirmTok, clearErr = p.completePendingClearLocked()
		if outcome == physicalClearSuperseded {
			clearErr = ErrFaviconClearPending
			confirmTok = clearConfirmToken{}
		} else if outcome != physicalClearDone || !clearedNow {
			confirmTok = clearConfirmToken{}
		}
	case p.clearConfirmPending:
		confirmTok = clearConfirmToken{
			confirmGen:  p.clearConfirmGen,
			intentEpoch: p.clearConfirmIntentEpoch,
		}
	case p.clearMarkerUnverified:
		p.clearMarkerUnverified = false
		p.syncClearPendingAtomicLocked()
		p.clearFailStreak = 0
		p.nextClearRetryAt = time.Time{}
		p.lastClearRetryDelay = 0
		p.signalClearWorker()
	}
	p.diskMu.Unlock()

	if clearErr != nil {
		return clearErr
	}
	if confirmTok.valid() {
		confirmed, err := p.runClearConfirm(confirmTok)
		if err != nil {
			return err
		}
		if !confirmed && (p.ClearPending() || p.ClearIntentPending()) {
			return ErrFaviconClearPending
		}
		return nil
	}
	if p.ClearPending() || p.ClearIntentPending() {
		return ErrFaviconClearPending
	}
	return nil
}

// ClearCache 清空磁盘缓存目录、内存账本、在途单飞表与失败冷却表（关闭 favicon 代理时调用）。
//   - 在 p.mu 内先推进 clearGen、取消旧代上下文再清空 failed 与 inflight，确保清空前已启动或已登记的旧请求
//     均无法启动上游抓取、无法加入新代、无法回写旧文件，也无法发布旧失败冷却；
//   - 在 p.diskMu 内先置 clearPending=true 并尽力持久化 .clear-pending 标记，仅当目录内旧文件与标记全部清理成功后才结束待清理状态；
//     若枚举或删除失败，则返回错误、设置退避窗口并保留待清理状态，旧缓存绝不继续命中，也不会被普通账本重建重新承认。
func (p *faviconProxy) ClearCache() error {
	p.mu.Lock()
	p.advanceGenerationLocked()
	hook := p.afterClearFailedHook
	p.mu.Unlock()

	if hook != nil {
		hook()
	}

	p.diskMu.Lock()
	p.resetLedgerLocked()

	if p.cacheDir == "" {
		p.advanceDiskClearIntentLocked()
		outcome, clearedNow, confirmTok, err := p.completePendingClearLocked()
		p.diskMu.Unlock()
		if outcome == physicalClearSuperseded {
			return ErrFaviconClearPending
		}
		if err != nil {
			return err
		}
		if clearedNow && confirmTok.valid() {
			confirmed, cErr := p.runClearConfirm(confirmTok)
			if cErr != nil {
				return cErr
			}
			if !confirmed && (p.ClearPending() || p.ClearIntentPending()) {
				return ErrFaviconClearPending
			}
		}
		if p.ClearPending() || p.ClearIntentPending() {
			return ErrFaviconClearPending
		}
		return nil
	}
	p.advanceDiskClearIntentLocked()
	p.clearMarkerChecked = true
	p.clearFailStreak = 0
	p.nextClearRetryAt = time.Time{}
	p.lastClearRetryDelay = 0
	markerPath := filepath.Join(p.cacheDir, faviconClearMarkerName)
	if err := p.atomicWriteFn(markerPath, []byte("pending\n")); err != nil && !errors.Is(err, os.ErrNotExist) {
		p.logger.Warn("failed to persist favicon pending clear marker; keeping durable clear barrier",
			"error", err)
	}
	outcome, clearedNow, confirmTok, err := p.completePendingClearLocked()
	if outcome != physicalClearDone {
		p.signalClearWorker()
	}
	p.diskMu.Unlock()
	if outcome == physicalClearSuperseded {
		return ErrFaviconClearPending
	}
	if err != nil {
		return err
	}
	if clearedNow && confirmTok.valid() {
		confirmed, cErr := p.runClearConfirm(confirmTok)
		if cErr != nil {
			return cErr
		}
		if !confirmed && (p.ClearPending() || p.ClearIntentPending()) {
			return ErrFaviconClearPending
		}
	}
	if p.ClearPending() || p.ClearIntentPending() {
		return ErrFaviconClearPending
	}
	return nil
}

// checkClearMarkerErrLocked 在首次访问磁盘缓存目录时核验是否存在未完成的 .clear-pending 标记。
// 返回非 nil 错误表示标记状态因底层 I/O 异常无法核验，调用方必须保守拒绝对旧缓存的读取或账本采纳，
// 同时置 clearMarkerUnverified=true 使 ClearPending() 诚实报告待完成状态，绝不谎报物理清空完成。
func (p *faviconProxy) checkClearMarkerErrLocked() error {
	if p.clearMarkerChecked {
		return nil
	}
	if p.cacheDir == "" {
		wasUnverified := p.clearMarkerUnverified
		p.clearMarkerChecked = true
		p.clearMarkerUnverified = false
		p.syncClearPendingAtomicLocked()
		if wasUnverified && !p.clearPending {
			p.clearFailStreak = 0
			p.nextClearRetryAt = time.Time{}
			p.lastClearRetryDelay = 0
			p.signalClearWorker()
		}
		return nil
	}
	markerPath := filepath.Join(p.cacheDir, faviconClearMarkerName)
	_, err := p.readFileFn(markerPath)
	if err == nil {
		p.advanceDiskClearIntentLocked()
		p.clearMarkerChecked = true
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		wasUnverified := p.clearMarkerUnverified
		p.clearMarkerChecked = true
		p.clearMarkerUnverified = false
		p.syncClearPendingAtomicLocked()
		if wasUnverified && !p.clearPending {
			p.clearFailStreak = 0
			p.nextClearRetryAt = time.Time{}
			p.lastClearRetryDelay = 0
			p.signalClearWorker()
		}
		return nil
	}
	p.clearMarkerUnverified = true
	p.syncClearPendingAtomicLocked()
	p.ledgerRecoveryFailures.Add(1)
	p.logger.Warn("failed to inspect favicon pending clear marker; deferring disk cache access", "error", err)
	return err
}

func (p *faviconProxy) checkClearMarkerLocked() bool {
	return p.checkClearMarkerErrLocked() == nil
}

func (p *faviconProxy) finishPhysicalClearLocked() (outcome physicalClearOutcome, clearedNow bool, tok clearConfirmToken) {
	absorbed := p.absorbedIntentEpoch.Load()
	if p.clearIntentEpoch.Load() != absorbed {
		// 物理删除期间同步发布了更新一轮关闭意图：立刻吸收新代次、保持待清理并显式回报 physicalClearSuperseded，
		// 绝不把已被取代的旧物理步骤当作完成。
		p.absorbPendingDisableLocked()
		p.syncClearPendingAtomicLocked()
		p.ensureClearRetryWorkerLocked()
		p.signalClearWorker()
		return physicalClearSuperseded, false, clearConfirmToken{}
	}
	wasPending := p.clearPending || p.clearMarkerUnverified || p.clearConfirmPending || p.diskClearIntentAtomic.Load() || p.diskClearPendingAtomic.Load()
	p.clearPending = false
	p.clearMarkerUnverified = false
	p.clearMarkerChecked = true
	p.ledgerLoaded = true
	if wasPending && p.confirmClearFn != nil {
		p.clearConfirmPending = true
		p.clearConfirmGen++
		p.clearConfirmIntentEpoch = absorbed
		p.syncClearPendingAtomicLocked()
		return physicalClearDone, true, clearConfirmToken{
			confirmGen:  p.clearConfirmGen,
			intentEpoch: absorbed,
		}
	}
	p.clearConfirmPending = false
	p.clearConfirmIntentEpoch = 0
	p.syncClearPendingAtomicLocked()
	p.clearFailStreak = 0
	p.nextClearRetryAt = time.Time{}
	p.lastClearRetryDelay = 0
	p.signalClearWorker()
	return physicalClearDone, wasPending, clearConfirmToken{}
}

// completePendingClearLocked 在 p.diskMu 写锁下执行待清理目录的彻底清除，显式返回三态物理结果：
//   - physicalClearDone：本代旧文件与 .clear-pending 标记全部清理完成（配置了 confirmClearFn 时同时进入待持久确认态）；
//   - physicalClearSuperseded：物理清理期间同步发布了更新一轮关闭意图，已吸收新代次且返回 ErrFaviconClearPending；
//   - physicalClearFailed：底层目录枚举或删除出现真实 I/O 失败，保持 clearPending=true 并启动后台退避恢复。
func (p *faviconProxy) completePendingClearLocked() (outcome physicalClearOutcome, clearedNow bool, tok clearConfirmToken, err error) {
	if p.cacheDir == "" {
		outcome, clearedNow, tok = p.finishPhysicalClearLocked()
		if outcome == physicalClearSuperseded {
			return outcome, false, clearConfirmToken{}, ErrFaviconClearPending
		}
		return outcome, clearedNow, tok, nil
	}
	p.resetLedgerLocked()
	entries, err := p.readDirFn(p.cacheDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			outcome, clearedNow, tok = p.finishPhysicalClearLocked()
			if outcome == physicalClearSuperseded {
				return outcome, false, clearConfirmToken{}, ErrFaviconClearPending
			}
			return outcome, clearedNow, tok, nil
		}
		p.clearPending = true
		p.clearMarkerUnverified = false
		p.syncClearPendingAtomicLocked()
		p.ledgerLoaded = false
		p.recordClearFailureLocked()
		p.ensureClearRetryWorkerLocked()
		p.ledgerRecoveryFailures.Add(1)
		p.logger.Warn("failed to enumerate favicon cache directory during pending clear; old cache remains blocked",
			"error", err)
		return physicalClearFailed, false, clearConfirmToken{}, err
	}
	var firstErr error
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if name == faviconClearMarkerName {
			continue
		}
		if rErr := p.removeFileFn(filepath.Join(p.cacheDir, name)); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = rErr
			}
			p.ledgerRemoveFailures.Add(1)
			p.logger.Warn("failed to remove favicon cache file during pending clear; old cache remains blocked",
				"file", name, "error", rErr)
		}
	}
	if firstErr != nil {
		p.clearPending = true
		p.clearMarkerUnverified = false
		p.syncClearPendingAtomicLocked()
		p.ledgerLoaded = false
		p.recordClearFailureLocked()
		p.ensureClearRetryWorkerLocked()
		return physicalClearFailed, false, clearConfirmToken{}, firstErr
	}
	markerPath := filepath.Join(p.cacheDir, faviconClearMarkerName)
	if rErr := p.removeFileFn(markerPath); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
		p.clearPending = true
		p.clearMarkerUnverified = false
		p.syncClearPendingAtomicLocked()
		p.ledgerLoaded = false
		p.recordClearFailureLocked()
		p.ensureClearRetryWorkerLocked()
		p.ledgerRemoveFailures.Add(1)
		p.logger.Warn("failed to remove favicon pending clear marker after clearing files", "error", rErr)
		return physicalClearFailed, false, clearConfirmToken{}, rErr
	}
	outcome, clearedNow, tok = p.finishPhysicalClearLocked()
	if outcome == physicalClearSuperseded {
		return outcome, false, clearConfirmToken{}, ErrFaviconClearPending
	}
	return outcome, clearedNow, tok, nil
}
