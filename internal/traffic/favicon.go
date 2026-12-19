package traffic

import (
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Derrors/ohmynet/internal/netx"
)

const (
	// FaviconProviderOff 默认关闭网站图标代理，绝不向第三方泄露访问过的域名。
	FaviconProviderOff = "off"
	// FaviconProviderFaviconIM 通过 favicon.im 后端代理获取图标。
	FaviconProviderFaviconIM = "faviconim"
	// FaviconProviderGoogle 通过 Google s2 后端代理获取图标。
	FaviconProviderGoogle = "google"

	defaultFaviconIMBaseURL     = "https://favicon.im"
	defaultFaviconGoogleBaseURL = "https://www.google.com/s2/favicons"

	faviconCacheSubdir         = "favicons"
	faviconClearMarkerName     = ".clear-pending"
	faviconMaxBodyBytes        = 64 * 1024 // 单图标上限 64 KiB
	faviconDefaultCacheTTL     = 7 * 24 * time.Hour
	faviconDefaultMaxCacheSize = 50 * 1024 * 1024 // 磁盘缓存总量上限 50 MiB
	faviconDefaultFailCooldown = 10 * time.Minute
	faviconDefaultRatePerMin   = 60
	faviconHTTPTimeout         = 5 * time.Second
	faviconClearRetryInitial   = 5 * time.Second
	faviconClearRetryMax       = 30 * time.Second
)

var (
	// ErrFaviconDisabled 表示网站图标代理当前处于关闭状态。
	ErrFaviconDisabled = errors.New("favicon proxy is disabled")
	// ErrFaviconClearPending 表示此前关闭网站图标代理时的磁盘缓存清理尚未完成，
	// 在文件系统恢复并彻底清除旧缓存前禁止重新启用代理或重建旧缓存。
	ErrFaviconClearPending = errors.New("favicon cache clear is still pending")
	// ErrFaviconInvalidDomain 表示传入的域名不合法或属于本地/IP 地址，禁止发往第三方。
	ErrFaviconInvalidDomain = errors.New("invalid domain for favicon lookup")
	// ErrFaviconRateLimited 表示超过每分钟上游抓取速率限制。
	ErrFaviconRateLimited = errors.New("favicon proxy rate limit exceeded")
	// ErrFaviconProviderMismatch 表示客户端显式携带的缓存分区 provider 参数与服务端当前生效服务商不一致。
	ErrFaviconProviderMismatch = errors.New("favicon provider mismatch")
	// ErrFaviconUpstream 表示上游服务商返回失败、非图片或超限响应。
	ErrFaviconUpstream = errors.New("favicon upstream fetch failed")
)

// FaviconRateLimitError 携带按滑动窗口计算的精确退避秒数。
type FaviconRateLimitError struct {
	RetryAfterSeconds int
}

func (e *FaviconRateLimitError) Error() string { return ErrFaviconRateLimited.Error() }
func (e *FaviconRateLimitError) Unwrap() error { return ErrFaviconRateLimited }

// FaviconProviderMismatchError 携带服务端当前实际生效的服务商标识，用于告知旧页面放弃归属并重新校验配置。
type FaviconProviderMismatchError struct {
	EffectiveProvider string
}

func (e *FaviconProviderMismatchError) Error() string { return ErrFaviconProviderMismatch.Error() }
func (e *FaviconProviderMismatchError) Unwrap() error { return ErrFaviconProviderMismatch }

// allowedFaviconContentTypes 仅允许常见位图与 ico 图标类型，显式拒绝 SVG 等脚本化图片格式。
var allowedFaviconContentTypes = map[string]bool{
	"image/png":                true,
	"image/x-icon":             true,
	"image/vnd.microsoft.icon": true,
	"image/jpeg":               true,
	"image/gif":                true,
	"image/webp":               true,
	"image/bmp":                true,
	"image/avif":               true,
}

func isAllowedFaviconContentType(mediaType string) bool {
	return allowedFaviconContentTypes[strings.ToLower(strings.TrimSpace(mediaType))]
}

// FaviconConfigView 返回给已登录用户（含 viewer）的只读网站图标配置视图（零出网）。
// CacheClearPending 为 true 表示代理已禁用但磁盘缓存清理因文件系统异常仍在等待完成。
type FaviconConfigView struct {
	Enabled           bool   `json:"enabled"`
	Provider          string `json:"provider"`
	CacheClearPending bool   `json:"cache_clear_pending"`
}

// FaviconResult 为后端代理返回的图片字节、规范化 Content-Type 与实际生效的服务商标识。
type FaviconResult struct {
	Data        []byte
	ContentType string
	Provider    string
	FromCache   bool
}

// FaviconProxyOptions 配置网站图标代理（零值均采用安全生产默认值）。
type FaviconProxyOptions struct {
	CacheDir        string
	NetMgr          *netx.Manager
	Now             func() time.Time
	CacheTTL        time.Duration
	MaxCacheBytes   int64
	FailCooldown    time.Duration
	MaxReqPerMinute int
	FaviconIMBase   string
	GoogleBase      string

	// 以下未导出字段仅供同包测试在启动与重启前注入确定性 I/O 故障、退避基线与同步屏障。
	clearRetryBase           time.Duration
	clearRetryMax            time.Duration
	afterRecoverySettledHook func()
	confirmClearWrap         func(func(context.Context, uint64) (clearConfirmOutcome, error)) func(context.Context, uint64) (clearConfirmOutcome, error)
	readDirFn                func(string) ([]os.DirEntry, error)
	readFileFn               func(string) ([]byte, error)
	atomicWriteFn            func(string, []byte) error
	removeFileFn             func(string) error
}

type physicalClearOutcome int

const (
	physicalClearDone physicalClearOutcome = iota
	physicalClearSuperseded
	physicalClearFailed
)

type clearConfirmOutcome int

const (
	clearConfirmDone clearConfirmOutcome = iota
	clearConfirmSuperseded
	clearConfirmFailed
)

type clearConfirmToken struct {
	confirmGen  uint64
	intentEpoch uint64
}

func (t clearConfirmToken) valid() bool { return t.confirmGen > 0 }

type faviconCacheMeta struct {
	ContentType string `json:"content_type"`
	CachedAt    int64  `json:"cached_at_unix"`
}

type faviconInflight struct {
	done chan struct{}
	res  *FaviconResult
	err  error
}

type faviconLedgerEntry struct {
	stem     string
	size     int64
	cachedAt time.Time
	heapIdx  int // 在 faviconLedgerHeap 中的实时下标，支持 O(log N) 原地更新与删除，不产生陈旧条目
}

// faviconLedgerHeap 按 (cachedAt ASC, stem ASC) 维护有界最小堆，
// 使常态未到期、未超额写入只需 O(1) 窥视堆顶，过期与淘汰仅对实际移除的 k 项付出 O(k log N)。
type faviconLedgerHeap []*faviconLedgerEntry

func (h faviconLedgerHeap) Len() int { return len(h) }

func (h faviconLedgerHeap) Less(i, j int) bool {
	if !h[i].cachedAt.Equal(h[j].cachedAt) {
		return h[i].cachedAt.Before(h[j].cachedAt)
	}
	return h[i].stem < h[j].stem
}

func (h faviconLedgerHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIdx = i
	h[j].heapIdx = j
}

func (h *faviconLedgerHeap) Push(x any) {
	ent := x.(*faviconLedgerEntry)
	ent.heapIdx = len(*h)
	*h = append(*h, ent)
}

func (h *faviconLedgerHeap) Pop() any {
	old := *h
	n := len(old)
	ent := old[n-1]
	old[n-1] = nil
	ent.heapIdx = -1
	*h = old[:n-1]
	return ent
}

type faviconProxy struct {
	cacheDir      string
	netMgr        *netx.Manager
	logger        *slog.Logger
	now           func() time.Time
	cacheTTL      time.Duration
	maxCacheBytes int64
	failCooldown  time.Duration
	maxReqPerMin  int
	faviconIMBase string
	googleBase    string

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu                 sync.Mutex
	closed             bool
	configuredProvider string
	genCtx             context.Context
	genCancel          context.CancelFunc
	failed             map[string]time.Time
	rateHits           []time.Time
	inflight           map[string]*faviconInflight

	clearGen                atomic.Uint64
	clearIntentEpoch        atomic.Uint64
	absorbedIntentEpoch     atomic.Uint64
	diskClearIntentAtomic   atomic.Bool
	diskClearPendingAtomic  atomic.Bool
	diskMu                  sync.RWMutex
	diskClosed              bool
	clearMarkerChecked      bool
	clearMarkerUnverified   bool
	clearPending            bool
	clearConfirmPending     bool
	clearConfirmGen         uint64
	clearConfirmIntentEpoch uint64
	clearRetryBase          time.Duration
	clearRetryMax           time.Duration
	clearFailStreak         int
	nextClearRetryAt        time.Time
	lastClearRetryDelay     time.Duration
	clearWorkerRunning      bool
	clearRetryCh            chan struct{}
	confirmClearFn          func(context.Context, uint64) (clearConfirmOutcome, error)
	onRecoverySettled       func()
	ledgerLoaded            bool
	ledger                  map[string]*faviconLedgerEntry
	ledgerHeap              faviconLedgerHeap
	ledgerBytes             int64
	ledgerRecoveryFailures  atomic.Int64
	ledgerRemoveFailures    atomic.Int64

	// 以下钩子仅在同包测试中用于确定性并发屏障与 I/O 计数；生产路径均保持默认实现或 nil。
	beforeFinishHook         func()
	beforeUpstreamStartHook  func()
	onInflightJoinHook       func()
	beforeExpireDeleteHook   func()
	afterClearFailedHook     func()
	afterDiskMissHook        func()
	afterRecoverySettledHook func()
	readDirFn                func(string) ([]os.DirEntry, error)
	readFileFn               func(string) ([]byte, error)
	atomicWriteFn            func(string, []byte) error
	removeFileFn             func(string) error
}

func newFaviconProxy(opts FaviconProxyOptions) *faviconProxy {
	netMgr := opts.NetMgr
	if netMgr == nil {
		netMgr = netx.NewManager(netx.Config{})
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	ttl := opts.CacheTTL
	if ttl <= 0 {
		ttl = faviconDefaultCacheTTL
	}
	maxCache := opts.MaxCacheBytes
	if maxCache <= 0 {
		maxCache = faviconDefaultMaxCacheSize
	}
	cooldown := opts.FailCooldown
	if cooldown <= 0 {
		cooldown = faviconDefaultFailCooldown
	}
	rateLimit := opts.MaxReqPerMinute
	if rateLimit <= 0 {
		rateLimit = faviconDefaultRatePerMin
	}
	fimBase := strings.TrimRight(strings.TrimSpace(opts.FaviconIMBase), "/")
	if fimBase == "" {
		fimBase = defaultFaviconIMBaseURL
	}
	gBase := strings.TrimRight(strings.TrimSpace(opts.GoogleBase), "/")
	if gBase == "" {
		gBase = defaultFaviconGoogleBaseURL
	}
	retryBase := opts.clearRetryBase
	if retryBase <= 0 {
		retryBase = faviconClearRetryInitial
	}
	retryMax := opts.clearRetryMax
	if retryMax <= 0 {
		retryMax = faviconClearRetryMax
	}
	if retryMax < retryBase {
		retryMax = retryBase
	}
	readDirFn := opts.readDirFn
	if readDirFn == nil {
		readDirFn = os.ReadDir
	}
	readFileFn := opts.readFileFn
	if readFileFn == nil {
		readFileFn = os.ReadFile
	}
	atomicWriteFn := opts.atomicWriteFn
	if atomicWriteFn == nil {
		atomicWriteFn = atomicWriteFile
	}
	removeFileFn := opts.removeFileFn
	if removeFileFn == nil {
		removeFileFn = os.Remove
	}
	pCtx, pCancel := context.WithCancel(context.Background())
	gCtx, gCancel := context.WithCancel(pCtx)
	return &faviconProxy{
		cacheDir:                 strings.TrimSpace(opts.CacheDir),
		netMgr:                   netMgr,
		logger:                   slog.Default(),
		now:                      nowFn,
		cacheTTL:                 ttl,
		maxCacheBytes:            maxCache,
		failCooldown:             cooldown,
		maxReqPerMin:             rateLimit,
		faviconIMBase:            fimBase,
		googleBase:               gBase,
		ctx:                      pCtx,
		cancel:                   pCancel,
		genCtx:                   gCtx,
		genCancel:                gCancel,
		clearRetryBase:           retryBase,
		clearRetryMax:            retryMax,
		clearRetryCh:             make(chan struct{}, 1),
		failed:                   make(map[string]time.Time),
		inflight:                 make(map[string]*faviconInflight),
		ledger:                   make(map[string]*faviconLedgerEntry),
		afterRecoverySettledHook: opts.afterRecoverySettledHook,
		readDirFn:                readDirFn,
		readFileFn:               readFileFn,
		atomicWriteFn:            atomicWriteFn,
		removeFileFn:             removeFileFn,
	}
}

// Stop 取消全部在途上游图标抓取及后台缓存清理恢复并等待退出（可安全重复调用）。
func (p *faviconProxy) Stop() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	genCancel := p.genCancel
	p.mu.Unlock()

	p.diskMu.Lock()
	p.diskClosed = true
	p.diskMu.Unlock()

	if genCancel != nil {
		genCancel()
	}
	p.cancel()
	p.wg.Wait()
}

// normalizeFaviconDomain 严格校验域名：拒绝 IP 字面量、URL/路径、单标签主机、
// 全数字尾标签（如 192.168.1、127.1）及局域网/基础设施保留后缀。
// IDN 需由调用方先行转为 punycode（xn--...）后再请求。
func normalizeFaviconDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	if d == "" || len(d) > 253 {
		return "", ErrFaviconInvalidDomain
	}
	if strings.ContainsAny(d, "/\\:@?# \t\r\n") {
		return "", ErrFaviconInvalidDomain
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", ErrFaviconInvalidDomain
	}
	if !strings.Contains(d, ".") {
		return "", ErrFaviconInvalidDomain
	}
	for _, suffix := range []string{".local", ".lan", ".arpa", ".internal", ".localhost", ".localdomain"} {
		if strings.HasSuffix(d, suffix) {
			return "", ErrFaviconInvalidDomain
		}
	}
	labels := strings.Split(d, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", ErrFaviconInvalidDomain
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", ErrFaviconInvalidDomain
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !valid {
				return "", ErrFaviconInvalidDomain
			}
		}
	}
	// 拒绝最后一段全为数字的主机名（避免 192.168.1、127.1 等简写/不完整内网地址泄露给第三方）。
	lastLabel := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(lastLabel); i++ {
		if lastLabel[i] < '0' || lastLabel[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", ErrFaviconInvalidDomain
	}
	return d, nil
}

func (p *faviconProxy) advanceGenerationLocked() {
	p.clearGen.Add(1)
	if p.genCancel != nil {
		p.genCancel()
	}
	if !p.closed {
		p.genCtx, p.genCancel = context.WithCancel(p.ctx)
	}
	clear(p.failed)
	clear(p.inflight)
}

func (p *faviconProxy) EffectiveProvider() string {
	p.mu.Lock()
	prov := p.configuredProvider
	p.mu.Unlock()
	if prov == "" {
		return FaviconProviderOff
	}
	return prov
}

func (p *faviconProxy) ClearPending() bool {
	absorbed := p.absorbedIntentEpoch.Load()
	if p.diskClearPendingAtomic.Load() {
		return true
	}
	return p.clearIntentEpoch.Load() != absorbed
}

// ClearIntentPending 仅在存在已提交的关闭/清理意图（含尚未被 diskMu 吸收的同步关闭或磁盘 .clear-pending 标记）
// 尚未完成物理删除时返回 true，不包含「初次核验标记因 I/O 失败」或「物理删除已完成仅待持久确认」的情形。
func (p *faviconProxy) ClearIntentPending() bool {
	absorbed := p.absorbedIntentEpoch.Load()
	if p.diskClearIntentAtomic.Load() {
		return true
	}
	return p.clearIntentEpoch.Load() != absorbed
}

func (p *faviconProxy) ClearIntentEpoch() uint64 {
	return p.clearIntentEpoch.Load()
}

func (p *faviconProxy) needsClearRecoveryLocked() bool {
	return p.clearPending || p.clearMarkerUnverified || p.clearConfirmPending || p.clearIntentEpoch.Load() != p.absorbedIntentEpoch.Load()
}

// canAccessDiskGenLocked 在持有 p.diskMu（读锁或写锁）时统一校验当前请求代次是否仍有效且不存在任何待清理、
// 待核验、待持久确认或尚未吸收的新关闭意图。供所有磁盘读命中交付（含过期复核二次读取）与最终写盘前共用。
func (p *faviconProxy) canAccessDiskGenLocked(expectedGen uint64) bool {
	return !p.diskClosed &&
		!p.clearPending &&
		!p.clearMarkerUnverified &&
		!p.clearConfirmPending &&
		!p.ClearIntentPending() &&
		!p.ClearPending() &&
		p.clearGen.Load() == expectedGen
}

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

// disableSyncLocked 供 Service.UpdateSettings 在持有 s.settingsMu 写锁期间调用（零磁盘 I/O）：
// 在配置对外部可见变为 off 的同一临界区内原子停用服务商、推进代次、取消旧代上下文并立起待清理状态，
// 消除「配置已 off 但代理仍按旧 provider 接收请求」或旧代已登记请求继续启动上游的窗口。
func (p *faviconProxy) disableSyncLocked() {
	p.mu.Lock()
	p.configuredProvider = FaviconProviderOff
	p.advanceGenerationLocked()
	// 单调推进未吸收关闭代次（无需持 diskMu），使无锁读者与任何尚未返回的旧代确认立即感知新关闭意图。
	p.clearIntentEpoch.Add(1)
	p.mu.Unlock()
}

// setEnabledProviderSync 供 Service.UpdateSettings 在确认旧缓存已彻底清理并持久化设置后，
// 在持有 s.settingsMu 写锁期间原子发布已启用的服务商（零磁盘 I/O）。
// 当服务商实际发生变化（如 A -> B 或 off -> B）时同步推进代次并取消旧代上下文，
// 使旧服务商已登记但尚未发出的请求无法继续拨号；重复保存相同服务商不打断在途请求。
func (p *faviconProxy) setEnabledProviderSync(provider string) {
	prov := strings.ToLower(strings.TrimSpace(provider))
	if prov != FaviconProviderFaviconIM && prov != FaviconProviderGoogle {
		prov = FaviconProviderOff
	}
	p.mu.Lock()
	if p.configuredProvider != prov {
		p.configuredProvider = prov
		p.advanceGenerationLocked()
	}
	p.mu.Unlock()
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

// SetProvider 原子更新生效的网站图标服务商配置：
//   - 切换为 off 时同步递增 clearGen、取消旧代上下文、清空失败冷却与在途单飞表，并标记 clearPending=true，
//     使持久 off 状态即使在只读缓存目录无法写入 .clear-pending 时仍能在重启与再次启用前保证彻底补清理；
//   - 切换为启用服务商前必须先完成全部待清理工作，若清理仍失败则拒绝启用并返回 ErrFaviconClearPending；
//   - 启用服务商实际变化（如 A -> B）同样推进代次并取消旧代上下文，阻止旧代未发请求继续发往旧服务商；
//     重复设置相同服务商不打断在途请求与缓存复用。
func (p *faviconProxy) SetProvider(provider string) error {
	prov := strings.ToLower(strings.TrimSpace(provider))
	if prov != FaviconProviderFaviconIM && prov != FaviconProviderGoogle {
		prov = FaviconProviderOff
	}
	if prov == FaviconProviderOff {
		p.mu.Lock()
		p.configuredProvider = FaviconProviderOff
		p.advanceGenerationLocked()
		p.mu.Unlock()

		p.diskMu.Lock()
		p.markClearPendingLocked()
		p.diskMu.Unlock()
		return nil
	}
	if err := p.EnsureClearCompleted(); err != nil {
		return fmt.Errorf("%w: %w", ErrFaviconClearPending, err)
	}
	p.mu.Lock()
	if p.configuredProvider != prov {
		p.configuredProvider = prov
		p.advanceGenerationLocked()
	}
	p.mu.Unlock()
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

func (p *faviconProxy) Fetch(ctx context.Context, provider, rawDomain string) (*FaviconResult, error) {
	return p.fetch(ctx, provider, "", rawDomain)
}

func (p *faviconProxy) FetchMatching(ctx context.Context, expectedProvider, rawDomain string) (*FaviconResult, error) {
	return p.fetch(ctx, "", expectedProvider, rawDomain)
}

func (p *faviconProxy) fetch(ctx context.Context, provider, expectedProvider, rawDomain string) (*FaviconResult, error) {
	// 0. 在进入缓存读与单飞登记之前，先在 p.mu 下原子绑定生效配置与 clearGen 代次；
	//    若客户端显式附带了缓存分区 provider 参数且与服务端实际生效服务商不符，直接拒绝而不触发磁盘读或上游请求。
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, context.Canceled
	}
	prov := strings.ToLower(strings.TrimSpace(provider))
	if prov == "" {
		prov = p.configuredProvider
	}
	startGen := p.clearGen.Load()
	p.mu.Unlock()

	if prov != FaviconProviderFaviconIM && prov != FaviconProviderGoogle {
		return nil, ErrFaviconDisabled
	}
	if exp := strings.ToLower(strings.TrimSpace(expectedProvider)); exp != "" && exp != prov {
		return nil, &FaviconProviderMismatchError{EffectiveProvider: prov}
	}

	domain, err := normalizeFaviconDomain(rawDomain)
	if err != nil {
		return nil, err
	}

	// 1. 优先命中磁盘缓存（不消耗上游速率配额）；若期间发生 ClearCache 或处于待清理状态则绝不返回旧缓存。
	if cached, ok := p.readDiskCache(prov, domain, startGen); ok {
		if p.clearGen.Load() != startGen || p.ClearPending() || p.ClearIntentPending() {
			return nil, ErrFaviconDisabled
		}
		return cached, nil
	}

	if hook := p.afterDiskMissHook; hook != nil {
		hook()
	}

	cacheKey := prov + ":" + domain

	// 2. 合并同域名的并发上游抓取，并检查代次有效性与失败冷却。
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, context.Canceled
	}
	// 若请求进入磁盘读之后、登记单飞之前发生了 ClearCache 或关闭开关，旧代次请求立即终止，
	// 既不得加入新代次单飞，也不得发起上游抓取或回写磁盘缓存。
	if p.clearGen.Load() != startGen {
		p.mu.Unlock()
		return nil, ErrFaviconDisabled
	}
	if until, cooling := p.failed[cacheKey]; cooling {
		if p.now().Before(until) {
			p.mu.Unlock()
			return nil, fmt.Errorf("%w: domain in failure cooldown", ErrFaviconUpstream)
		}
		delete(p.failed, cacheKey)
	}
	if call, exists := p.inflight[cacheKey]; exists {
		hook := p.onInflightJoinHook
		p.mu.Unlock()
		if hook != nil {
			hook()
		}
		select {
		case <-call.done:
			if p.clearGen.Load() != startGen {
				return nil, ErrFaviconDisabled
			}
			return call.res, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		p.mu.Unlock()
		return nil, err
	}

	// 3. 校验每分钟上游请求速率上限（顺带清理过期失败冷却项）
	if retryAfterSec, allowed := p.allowUpstreamRateLocked(); !allowed {
		p.mu.Unlock()
		return nil, &FaviconRateLimitError{RetryAfterSeconds: retryAfterSec}
	}

	call := &faviconInflight{done: make(chan struct{})}
	genCtx := p.genCtx
	p.inflight[cacheKey] = call
	p.wg.Add(1)
	p.mu.Unlock()

	// 合并抓取运行在当前代次的子上下文（派生自 faviconProxy 生命周期上下文而非首个调用方 ctx）：
	// 既防止首个调用方取消连带中断其余等待者或错误写入失败冷却，又确保关闭开关或 ClearCache 时立即取消该代待发与在途请求。
	go func() {
		defer p.wg.Done()
		defer close(call.done)

		if hook := p.beforeUpstreamStartHook; hook != nil {
			hook()
		}
		if p.clearGen.Load() != startGen || genCtx.Err() != nil {
			p.mu.Lock()
			if p.inflight[cacheKey] == call {
				delete(p.inflight, cacheKey)
			}
			p.mu.Unlock()
			call.err = ErrFaviconDisabled
			if hook := p.beforeFinishHook; hook != nil {
				hook()
			}
			return
		}

		fetchCtx, fetchCancel := context.WithTimeout(genCtx, faviconHTTPTimeout)
		defer fetchCancel()

		res, fetchErr := p.fetchFromUpstream(fetchCtx, prov, domain)

		p.mu.Lock()
		if p.inflight[cacheKey] == call {
			delete(p.inflight, cacheKey)
		}
		if fetchErr != nil && !errors.Is(fetchErr, context.Canceled) && p.clearGen.Load() == startGen && !p.closed {
			p.failed[cacheKey] = p.now().Add(p.failCooldown)
		}
		p.mu.Unlock()

		if fetchErr == nil && res != nil && p.clearGen.Load() == startGen {
			p.writeDiskCache(prov, domain, res.Data, res.ContentType, startGen)
		}

		if hook := p.beforeFinishHook; hook != nil {
			hook()
		}
		// 若结果在交付前遭遇 ClearCache、关闭开关或服务商切换（代次递增），严禁将旧代成功结果交付给任何调用方。
		if p.clearGen.Load() != startGen {
			call.res = nil
			call.err = ErrFaviconDisabled
		} else {
			call.res = res
			call.err = fetchErr
		}
	}()

	select {
	case <-call.done:
		if p.clearGen.Load() != startGen {
			return nil, ErrFaviconDisabled
		}
		return call.res, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *faviconProxy) allowUpstreamRateLocked() (retryAfterSec int, allowed bool) {
	now := p.now()
	// 顺带清理过期的失败冷却表，避免长期运行堆积旧域名条目。
	for k, until := range p.failed {
		if !now.Before(until) {
			delete(p.failed, k)
		}
	}
	cutoff := now.Add(-time.Minute)
	kept := p.rateHits[:0]
	for _, ts := range p.rateHits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	p.rateHits = kept
	if len(p.rateHits) >= p.maxReqPerMin {
		retrySec := 60
		if len(p.rateHits) > 0 {
			rem := p.rateHits[0].Add(time.Minute).Sub(now)
			if sec := int(math.Ceil(rem.Seconds())); sec > 0 && sec <= 60 {
				retrySec = sec
			} else if sec <= 0 {
				retrySec = 1
			}
		}
		return retrySec, false
	}
	p.rateHits = append(p.rateHits, now)
	return 0, true
}

func (p *faviconProxy) upstreamURL(provider, domain string) string {
	switch provider {
	case FaviconProviderGoogle:
		return p.googleBase + "?domain=" + url.QueryEscape(domain) + "&sz=128"
	default: // FaviconProviderFaviconIM
		return p.faviconIMBase + "/" + url.PathEscape(domain) + "?larger=true"
	}
}

func (p *faviconProxy) fetchFromUpstream(ctx context.Context, provider, domain string) (*FaviconResult, error) {
	targetURL := p.upstreamURL(provider, domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: build request: %w", ErrFaviconUpstream, err)
	}
	req.Header.Set("Accept", "image/png,image/x-icon,image/vnd.microsoft.icon,image/webp,image/jpeg,image/gif,image/avif,*/*;q=0.1")

	// 严格经由 netx 客户端出网且禁用重定向
	client := p.netMgr.NewHTTPClient(netx.HTTPClientOptions{
		Timeout:         faviconHTTPTimeout,
		DisableRedirect: true,
	})
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: request failed: %w", ErrFaviconUpstream, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: upstream returned HTTP %d", ErrFaviconUpstream, resp.StatusCode)
	}

	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || !isAllowedFaviconContentType(mediaType) {
		return nil, fmt.Errorf("%w: unsupported content-type %q", ErrFaviconUpstream, resp.Header.Get("Content-Type"))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, faviconMaxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read body: %w", ErrFaviconUpstream, err)
	}
	if len(body) == 0 {
		return nil, fmt.Errorf("%w: empty favicon body", ErrFaviconUpstream)
	}
	if len(body) > faviconMaxBodyBytes {
		return nil, fmt.Errorf("%w: favicon exceeds %d bytes limit", ErrFaviconUpstream, faviconMaxBodyBytes)
	}
	// 防止恶意/错误上游以位图头返回 HTML 或 XML/SVG 文档
	sniffed := strings.ToLower(http.DetectContentType(body))
	if strings.HasPrefix(sniffed, "text/html") || strings.HasPrefix(sniffed, "text/xml") || strings.HasPrefix(sniffed, "application/xml") {
		return nil, fmt.Errorf("%w: response body sniffed as %s", ErrFaviconUpstream, sniffed)
	}
	trimmedHead := strings.ToLower(strings.TrimSpace(string(body[:min(len(body), 512)])))
	if strings.Contains(trimmedHead, "<svg") {
		return nil, fmt.Errorf("%w: response body contains SVG markup", ErrFaviconUpstream)
	}

	return &FaviconResult{
		Data:        body,
		ContentType: strings.ToLower(mediaType),
		Provider:    provider,
		FromCache:   false,
	}, nil
}

func faviconCacheStem(provider, domain string) string {
	sum := sha256.Sum256([]byte(provider + "\x00" + domain))
	return provider + "-" + hex.EncodeToString(sum[:16])
}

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
