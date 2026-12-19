package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	go p.runInflightFetch(call, cacheKey, prov, domain, startGen, genCtx)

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

func (p *faviconProxy) runInflightFetch(call *faviconInflight, cacheKey, prov, domain string, startGen uint64, genCtx context.Context) {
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
